//! Schedule commands over the Lambda event source mapping API.

use std::{collections::BTreeMap, ffi::OsString};

use http::{Method, Request};
use model::{Error, Result, encoding::uri_encode};
use serde_json::{Value, json};
use transport::{
    http_client::Bytes,
    public_client::{PublicClient, ServiceId},
};

use crate::{
    output::{OutputFormat, print_output},
    text,
};

const MAPPINGS: &str = "/2015-03-31/event-source-mappings";
pub(crate) const USAGE: &[&str] = &[
    "function schedule create <schedule-arn> <function> <expression> [--timezone <iana>] [--input <json>] [--flexible-window-minutes <0..15>] --addr <url>",
    "function schedule list [--marker <uuid>] --addr <url>",
    "function schedule delete <mapping-uuid> --addr <url>",
];

pub(crate) fn run(
    args: &[OsString],
    ca_file: Option<&std::path::Path>,
    format: OutputFormat,
) -> Result<()> {
    if matches!(args, [family, help] if family == "schedule" && matches!(help.to_str(), Some("--help" | "-h" | "help")))
    {
        println!("{}", USAGE.join("\n"));
        return Ok(());
    }
    let [family, command, args @ ..] = args else {
        return Err(usage());
    };
    if family != "schedule" {
        return Err(usage());
    }
    let command = text(command)?;
    let (mut options, positionals) = options(args)?;
    let endpoint = options.remove("--addr").ok_or_else(usage)?;
    let client = crate::edge_client(endpoint, ca_file)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(async {
        match (command, positionals.as_slice()) {
            ("create", &[arn, target, expression]) => {
                let mut body = json!({
                    "EventSourceArn": arn,
                    "FunctionName": target,
                    "ScheduleExpression": expression,
                });
                if let Some(timezone) = options.remove("--timezone") {
                    body["ScheduleExpressionTimezone"] = json!(timezone);
                }
                if let Some(input) = options.remove("--input") {
                    body["Input"] = serde_json::from_str(input).map_err(|err| {
                        Error::InvalidArgument(format!("Invalid --input JSON: {err}").into())
                    })?;
                }
                if let Some(window) = options.remove("--flexible-window-minutes") {
                    let window: u32 = window.parse().map_err(|_| usage())?;
                    body["FlexibleTimeWindowMinutes"] = json!(window);
                }
                no_options(&options)?;
                let arn = contracts::authz::parse_arn(arn)?;
                if arn.partition != contracts::authz::Partition::Gamja || arn.service != "scheduler"
                {
                    return Err(Error::InvalidArgument(
                        "Expected a Gamja schedule ARN".into(),
                    ));
                }
                call(&client, Method::POST, MAPPINGS, Some(&body)).await
            }
            ("list", []) => {
                let marker = options.remove("--marker");
                no_options(&options)?;
                let path = match marker {
                    Some(marker) => format!("{MAPPINGS}?Marker={}", uri_encode(marker.as_bytes())),
                    None => MAPPINGS.to_owned(),
                };
                let mut response = call(&client, Method::GET, &path, None).await?;
                let mappings = response["EventSourceMappings"]
                    .as_array_mut()
                    .ok_or_else(|| {
                        Error::backend_message("Invalid ListEventSourceMappings response")
                    })?;
                mappings.retain(is_schedule);
                Ok(response)
            }
            ("delete", &[uuid]) => {
                no_options(&options)?;
                let path = format!("{MAPPINGS}/{}", uri_encode(uuid.as_bytes()));
                delete_schedule(|method| call(&client, method, &path, None)).await
            }
            _ => Err(usage()),
        }
    })?;
    print_output(format, &result)
}

fn options(args: &[OsString]) -> Result<(BTreeMap<&str, &str>, Vec<&str>)> {
    let mut opts = BTreeMap::new();
    let mut positionals = Vec::new();
    let mut args = args.iter();
    while let Some(arg) = args.next().map(|arg| text(arg)).transpose()? {
        if arg.starts_with("--") {
            let value = args
                .next()
                .ok_or_else(usage)
                .and_then(|value| text(value))?;
            if opts.insert(arg, value).is_some() {
                return Err(usage());
            }
        } else {
            positionals.push(arg);
        }
    }
    Ok((opts, positionals))
}

fn no_options(opts: &BTreeMap<&str, &str>) -> Result<()> {
    if opts.is_empty() {
        Ok(())
    } else {
        Err(usage())
    }
}

async fn delete_schedule<F>(call: impl Fn(Method) -> F) -> Result<Value>
where
    F: std::future::Future<Output = Result<Value>>,
{
    let mapping = call(Method::GET).await?;
    if !is_schedule(&mapping) {
        return Err(Error::InvalidArgument(
            "Expected a schedule mapping UUID".into(),
        ));
    }
    call(Method::DELETE).await
}

fn is_schedule(mapping: &Value) -> bool {
    mapping["ScheduleExpression"].is_string()
}

fn usage() -> Error {
    Error::InvalidArgument(USAGE.join("\n").into())
}

async fn call(
    client: &PublicClient,
    method: Method,
    path: &str,
    body: Option<&Value>,
) -> Result<Value> {
    let mut request = Request::builder().method(method).uri(path);
    let body = if let Some(body) = body {
        request = request.header("content-type", "application/json");
        Bytes::from(serde_json::to_vec(body).map_err(Error::backend)?)
    } else {
        Bytes::new()
    };
    let request = request.body(body).map_err(Error::backend)?;
    let response = client
        .call(ServiceId::Lambda, request)
        .await
        .map_err(Error::backend)?;
    serde_json::from_slice(&response.body).map_err(Error::backend)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, future::ready};

    #[tokio::test]
    async fn schedule_delete_refuses_sqs_mapping_and_leaves_it_intact() {
        let record = json!({
            "UUID": "48996045-4b19-4385-81a5-1e870c20e1b1",
            "EventSourceArn": "arn:aws:sqs:us-east-1:123456789012:input"
        });
        let mapping = RefCell::new(Some(record.clone()));
        let error = delete_schedule(|method| {
            ready(match method {
                Method::GET => Ok(mapping.borrow().clone().unwrap()),
                Method::DELETE => Ok(mapping.take().unwrap()),
                _ => panic!("unexpected method: {method}"),
            })
        })
        .await
        .unwrap_err();
        assert!(matches!(error, Error::InvalidArgument(_)));
        assert_eq!(mapping.into_inner(), Some(record));
    }
}
