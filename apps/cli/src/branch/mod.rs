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
    req: &BranchRequest,
) -> Result<T> {
    let response = client
        .branch_call(Bytes::from(
            serde_json::to_vec(req).map_err(Error::backend)?,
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

async fn pages<T: serde::de::DeserializeOwned>(
    client: &PublicClient,
    mut req: BranchRequest,
    mut on_page: impl FnMut(Vec<T>),
) -> Result<()> {
    loop {
        let page: Page<T> = call(client, &req).await?;
        on_page(page.items);
        match (&mut req, page.next_cursor) {
            (_, None) => return Ok(()),
            (BranchRequest::ListBranches(r), next) => r.page.cursor = next,
            (BranchRequest::ListRestorePoints { request, .. }, next) => request.page.cursor = next,
            _ => unreachable!("pages only supports list requests"),
        }
    }
}
fn points_req(members: Vec<MemberSpec>) -> BranchRequest {
    let request = ListRestorePoints {
        page: PageReq::default(),
    };
    BranchRequest::ListRestorePoints { members, request }
}
async fn find_point(client: &PublicClient, members: &[MemberSpec], name: &str) -> Result<String> {
    let mut hit = None;
    let req = points_req(members.to_vec());
    pages(client, req, |items: Vec<RestorePoint>| {
        if hit.is_none() {
            let p = items.into_iter().find(|p| p.name == name);
            hit = p.map(|p| p.stack_id);
        }
    })
    .await?;
    hit.ok_or(Error::NotFound)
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
            let as_of = match at {
                "now" => Some(AsOfPoint::Latest),
                _ => timestamp(at)?.map(AsOfPoint::TimestampMs),
            };
            let request = match as_of {
                Some(as_of) => B::CreateBranch(CreateStackReq {
                    name,
                    members,
                    as_of,
                    creation_token: None,
                }),
                None => {
                    let stack_id = find_point(client, &members, at).await?;
                    B::CreateBranchFromPoint {
                        members,
                        request: ForkRestorePoint {
                            destination: name,
                            point: at.into(),
                            stack_id,
                        },
                    }
                }
            };
            let stack: StackRef = call(client, &request).await?;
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
            let stack: StackRef = call(client, &B::GetBranch((*name).into())).await?;
            progress(&stack);
            format.present(&stack)
        }
        ["list"] | ["list", "--prefix", _] => {
            let prefix = args.get(2).map(|s| (*s).to_owned());
            let mut all = Vec::new();
            let req = B::ListBranches(ListStackReq {
                prefix,
                ..Default::default()
            });
            pages(client, req, |p: Vec<StackRef>| all.extend(p)).await?;
            format.present(&all)
        }
        ["delete", name] => call(client, &B::DeleteBranch(DeleteStackReq::by_name(*name))).await,
        ["rollback", specs @ .., "--to", to] => {
            let request = match timestamp(to)? {
                Some(ms) => RollbackReq::AsOfMs(ms),
                None => RollbackReq::RestorePoint((*to).into()),
            };
            format.present(
                &call::<RollbackReport>(
                    client,
                    &B::RollbackBranch {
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
                &B::CreateRestorePoint {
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
            let mut all = Vec::new();
            let req = points_req(members(rest)?);
            pages(client, req, |p: Vec<RestorePoint>| all.extend(p)).await?;
            format.present(&all)
        }
        ["restore-point", "delete", name, "--include", rest @ ..] => {
            let members = members(rest)?;
            let stack_id = find_point(client, &members, name).await?;
            call(
                client,
                &B::DeleteRestorePoint {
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
            let stack: StackRef = call(client, &B::GetBranch((*name).into())).await?;
            progress(&stack);
            let scope = StackScope::from_stack(&stack);
            match (*cmd, opts) {
                ("promote", []) => call(client, &B::PromoteBranch(scope)).await,
                ("merge", [] | ["--strategy", _]) => {
                    let strategy = match opts.get(1).copied().unwrap_or("fail") {
                        "fail" => MergeStrategy::FailOnConflict,
                        "prefer-branch" => MergeStrategy::PreferBranch,
                        "prefer-main" => MergeStrategy::PreferMain,
                        _ => return Err(usage()),
                    };
                    let merged: StackRef = call(
                        client,
                        &B::MergeBranch(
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
                    let first = StackDiffReq {
                        detail: false,
                        member: index as u32,
                        cursor: None,
                        limit: None,
                    };
                    let mut req = B::DiffBranch(scope, first);
                    let mut entries = Vec::new();
                    loop {
                        let page: StackDiffPage = call(client, &req).await?;
                        entries.extend(page.page.entries);
                        if let (B::DiffBranch(_, cur), Some(next)) = (&mut req, page.next)
                            && (selected.is_none() || next.member as usize == index)
                        {
                            *cur = next;
                        } else {
                            return format.present(&entries);
                        }
                    }
                }
                _ => Err(usage()),
            }
        }
        _ => Err(usage()),
    }
}
