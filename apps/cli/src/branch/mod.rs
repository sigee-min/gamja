//! Stack operations always use the public signed data surface.
use crate::{output::OutputFormat, text};
use contracts::{
    branch::{AsOfPoint, MergeStrategy},
    branch_stack::*,
};
use model::{Error, Result};
use std::ffi::OsString;
use transport::{http_client::Bytes, public_client::PublicClient};

pub(crate) const USAGE: &[&str] = &[
    "branch create <name> [--at now|<rfc3339>|<point>] --include <svc:resource>... --addr <url>",
    "branch list [--prefix <prefix>] --addr <url>",
    "branch get <name> --addr <url>",
    "branch diff <name> [--member <svc:resource>] [--format table|json] --addr <url>",
    "branch merge <name> [--strategy fail|prefer-branch|prefer-main] --addr <url>",
    "branch promote <name> --addr <url>",
    "branch rollback <svc:resource>... --to <point|rfc3339> --addr <url>",
    "branch restore-point create <point> --include <svc:resource>... --addr <url>",
    "branch restore-point list --include <svc:resource>... --addr <url>",
    "branch restore-point delete <point> --include <svc:resource>... --addr <url>",
    "branch delete <name> --addr <url>",
];
fn usage() -> Error {
    Error::InvalidArgument(USAGE.join("\n").into())
}

fn member(s: &str) -> Result<MemberSpec> {
    let (svc, resource) = s.split_once(':').ok_or_else(usage)?;
    let spec = MemberSpec::new(MemberService::parse(svc).map_err(Error::from)?, resource);
    spec.validate().map_err(Error::from)?;
    Ok(spec)
}

fn timestamp(s: &str) -> Result<Option<u64>> {
    if !s.contains(':') {
        return Ok(None);
    }
    let seconds = model::time::parse_rfc3339_utc(s)?;
    let fraction = s
        .split_once('.')
        .map(|(_, digits)| digits.trim_end_matches('Z'))
        .unwrap_or("");
    let millis = (0..3).fold(0u64, |n, i| {
        n * 10
            + fraction
                .as_bytes()
                .get(i)
                .map_or(0, |d| u64::from(d - b'0'))
    });
    Ok(Some(
        seconds
            .checked_mul(1000)
            .and_then(|n| n.checked_add(millis))
            .ok_or_else(usage)?,
    ))
}

pub(crate) fn run(
    args: &[OsString],
    ca_file: Option<&std::path::Path>,
    mut format: OutputFormat,
) -> Result<()> {
    let mut args = args.iter().map(text).collect::<Result<Vec<_>>>()?;
    if matches!(args.as_slice(), ["help" | "--help" | "-h"]) {
        for line in USAGE {
            println!("gamja {line}")
        }
        return Ok(());
    }
    let addr = args.iter().position(|a| *a == "--addr").ok_or_else(usage)?;
    args.remove(addr);
    let endpoint = *args.get(addr).ok_or_else(usage)?;
    args.remove(addr);
    if let ["diff", _, ..] = args.as_slice()
        && let Some(pos) = args.iter().position(|a| *a == "--format")
    {
        args.remove(pos);
        format = OutputFormat::parse(args.get(pos).ok_or_else(usage)?)?;
        args.remove(pos);
    }
    let client = crate::edge_client(endpoint, ca_file)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(execute(&client, &args, format))
}

async fn call<T: serde::de::DeserializeOwned>(
    client: &PublicClient,
    req: BranchRequest,
) -> Result<T> {
    let response = client
        .branch_call(Bytes::from(
            serde_json::to_vec(&req).map_err(Error::backend)?,
        ))
        .await
        .map_err(Error::backend)?;
    if response.status == http::StatusCode::CONFLICT {
        if let Ok(StackBranchError::MergeConflict { keys, .. }) =
            serde_json::from_slice(&response.body)
        {
            eprintln!("{}", serde_json::to_string(&keys).map_err(Error::backend)?);
        }
        return Err(Error::conflict("branch operation conflict"));
    }
    serde_json::from_slice(&response.body).map_err(Error::backend)
}

async fn points(client: &PublicClient, members: &[MemberSpec]) -> Result<Vec<RestorePoint>> {
    let mut all = Vec::new();
    let mut cursor = None;
    loop {
        let page: Page<RestorePoint> = call(
            client,
            BranchRequest::ListRestorePoints {
                members: members.to_vec(),
                request: ListRestorePoints {
                    page: PageReq {
                        cursor,
                        limit: None,
                    },
                },
            },
        )
        .await?;
        all.extend(page.items);
        cursor = page.next_cursor;
        if cursor.is_none() {
            return Ok(all);
        }
    }
}
async fn point_id(client: &PublicClient, members: &[MemberSpec], name: &str) -> Result<String> {
    points(client, members)
        .await?
        .into_iter()
        .find(|p| p.name == name)
        .map(|p| p.stack_id)
        .ok_or(Error::NotFound)
}

fn members(args: &[&str]) -> Result<Vec<MemberSpec>> {
    let specs = args
        .iter()
        .filter(|s| **s != "--include")
        .map(|s| member(s))
        .collect::<Result<Vec<_>>>()?;
    MainScope::new(specs.clone()).map_err(Error::from)?;
    Ok(specs)
}
fn progress(stack: &StackRef) {
    eprintln!(
        "{} {} {}/{}",
        stack.name,
        stack.state,
        stack.step,
        stack.members.len()
    );
}

async fn execute(client: &PublicClient, args: &[&str], format: OutputFormat) -> Result<()> {
    use BranchRequest as B;
    match args {
        ["create", name, opts @ ..] => {
            let (at, include) = match opts {
                ["--at", at, "--include", rest @ ..] => (*at, rest),
                ["--include", rest @ .., "--at", at] => (*at, rest),
                ["--include", rest @ ..] => ("now", rest),
                _ => return Err(usage()),
            };
            let members = members(include)?;
            let name = (*name).to_owned();
            let request = match at {
                "now" => B::CreateBranch(CreateStackReq {
                    name,
                    members,
                    as_of: AsOfPoint::Latest,
                    creation_token: None,
                }),
                _ => match timestamp(at)? {
                    Some(ms) => B::CreateBranch(CreateStackReq {
                        name,
                        members,
                        as_of: AsOfPoint::TimestampMs(ms),
                        creation_token: None,
                    }),
                    None => {
                        let stack_id = point_id(client, &members, at).await?;
                        B::CreateBranchFromPoint {
                            members,
                            request: ForkRestorePoint {
                                destination: name,
                                point: at.into(),
                                stack_id,
                            },
                        }
                    }
                },
            };
            let stack: StackRef = call(client, request).await?;
            progress(&stack);
            for m in &stack.members {
                let key = match m.service {
                    MemberService::S3 => "x-gamja-branch: ",
                    MemberService::Table | MemberService::Vector => "BranchName=",
                    MemberService::Rdb => "branch=",
                    MemberService::Kv => {
                        eprintln!("kv:{} {}@{}", m.resource, m.resource, stack.name);
                        continue;
                    }
                };
                eprintln!("{}:{} {key}{}", m.service, m.resource, m.branch_id.as_str());
            }
            format.present(&stack)
        }
        ["get", name] => {
            let stack: StackRef = call(client, B::GetBranch((*name).into())).await?;
            progress(&stack);
            format.present(&stack)
        }
        ["list"] | ["list", "--prefix", _] => {
            let mut cursor = None;
            let mut all = Vec::new();
            loop {
                let page: Page<StackRef> = call(
                    client,
                    B::ListBranches(ListStackReq {
                        prefix: args.get(2).map(|s| s.to_string()),
                        page: PageReq {
                            limit: None,
                            cursor,
                        },
                    }),
                )
                .await?;
                all.extend(page.items);
                cursor = page.next_cursor;
                if cursor.is_none() {
                    return format.present(&all);
                }
            }
        }
        ["delete", name] => call(client, B::DeleteBranch(DeleteStackReq::by_name(*name))).await,
        ["rollback", specs @ .., "--to", to] => {
            let request = match timestamp(to)? {
                Some(ms) => RollbackReq::AsOfMs(ms),
                None => RollbackReq::RestorePoint((*to).into()),
            };
            format.present(
                &call::<RollbackReport>(
                    client,
                    B::RollbackBranch {
                        members: members(specs)?,
                        request,
                    },
                )
                .await?,
            )
        }
        ["restore-point", "create", name, "--include", rest @ ..] => format.present(
            &call::<RestorePoint>(
                client,
                B::CreateRestorePoint {
                    members: members(rest)?,
                    request: CreateRestorePoint {
                        name: (*name).into(),
                        ttl_secs: None,
                    },
                },
            )
            .await?,
        ),
        ["restore-point", "list", "--include", rest @ ..] => {
            format.present(&points(client, &members(rest)?).await?)
        }
        ["restore-point", "delete", name, "--include", rest @ ..] => {
            let members = members(rest)?;
            let stack_id = point_id(client, &members, name).await?;
            call(
                client,
                B::DeleteRestorePoint {
                    members,
                    request: DeleteRestorePoint {
                        name: (*name).into(),
                        stack_id,
                    },
                },
            )
            .await
        }
        [cmd @ ("merge" | "diff" | "promote"), name, opts @ ..] => {
            let stack: StackRef = call(client, B::GetBranch((*name).into())).await?;
            progress(&stack);
            let scope = StackScope::from_stack(&stack);
            match (*cmd, opts) {
                ("promote", []) => call(client, B::PromoteBranch(scope)).await,
                ("merge", [] | ["--strategy", _]) => {
                    let strategy = match opts.get(1).copied().unwrap_or("fail") {
                        "fail" => MergeStrategy::FailOnConflict,
                        "prefer-branch" => MergeStrategy::PreferBranch,
                        "prefer-main" => MergeStrategy::PreferMain,
                        _ => return Err(usage()),
                    };
                    let merged: StackRef = call(
                        client,
                        B::MergeBranch(
                            scope,
                            MergeReq {
                                merge_id: stack.stack_id,
                                strategy,
                            },
                        ),
                    )
                    .await?;
                    progress(&merged);
                    format.present(&merged)
                }
                ("diff", [] | ["--member", _]) => {
                    let selected = opts.get(1).map(|s| member(s)).transpose()?;
                    let index = match &selected {
                        Some(m) => scope
                            .members
                            .iter()
                            .position(|v| v == m)
                            .ok_or(Error::NotFound)?,
                        None => 0,
                    };
                    let mut req = StackDiffReq {
                        detail: false,
                        member: index as u32,
                        cursor: None,
                        limit: None,
                    };
                    let mut entries = Vec::new();
                    loop {
                        let page: StackDiffPage =
                            call(client, B::DiffBranch(scope.clone(), req)).await?;
                        entries.extend(page.page.entries);
                        match page.next {
                            Some(next) if selected.is_none() || next.member as usize == index => {
                                req = next
                            }
                            _ => return format.present(&entries),
                        }
                    }
                }
                _ => Err(usage()),
            }
        }
        _ => Err(usage()),
    }
}
