//! CLI argument parsing for `gamja up`, `gamja down`, and local `gamja status`.

use super::spec::{OptionalService, StackProfile};
use crate::{ArgCursor, split_csv};
use model::{Error, Result};
use std::{ffi::OsString, path::PathBuf};

pub(crate) const DEFAULT_WAIT_TIMEOUT_SECS: u64 = 180;

pub(crate) const UP_USAGE: &str = "Usage:
  gamja up [--profile default|ha|direct|autopilot] [--dir <state-dir>] [--with kvstore,rdb,...] [--compose-dir <dir>] [--project <name>] [--timeout <secs>]";

pub(crate) const DOWN_USAGE: &str = "Usage:
  gamja down [--volumes] [--purge] [--dir <state-dir>] [--profile default|ha|direct|autopilot] [--compose-dir <dir>] [--project <name>]";

pub(crate) const STATUS_USAGE: &str = "Usage:
  gamja status [--dir <state-dir>] [--compose-dir <dir>] [--project <name>]
  gamja status [--controller <url> --pki-dir <dir> | --agent <host:port>]";

#[derive(Clone, Debug)]
pub struct UpArgs {
    pub profile: Option<StackProfile>,
    pub state_dir: Option<PathBuf>,
    pub with: Vec<OptionalService>,
    pub compose_dir: Option<PathBuf>,
    pub project: Option<String>,
    pub timeout_secs: u64,
}

#[derive(Clone, Debug, Default)]
pub struct DownArgs {
    pub volumes: bool,
    pub purge: bool,
    pub state_dir: Option<PathBuf>,
    pub profile: Option<StackProfile>,
    pub compose_dir: Option<PathBuf>,
    pub project: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct StatusArgs {
    pub state_dir: Option<PathBuf>,
    pub compose_dir: Option<PathBuf>,
    pub project: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Verb {
    Up,
    Down,
    Status,
}

struct LocalArgs {
    up: UpArgs,
    volumes: bool,
    purge: bool,
}

fn parse_local(args: &[OsString], verb: Verb) -> Result<Option<LocalArgs>> {
    let (mut volumes, mut purge) = (false, false);
    let mut up = UpArgs {
        profile: None,
        state_dir: None,
        with: Vec::new(),
        compose_dir: None,
        project: None,
        timeout_secs: DEFAULT_WAIT_TIMEOUT_SECS,
    };
    let mut c = ArgCursor::new(args);
    while let Some(flag) = c.next_flag()? {
        match flag {
            "--help" | "-h" => return Ok(None),
            "--dir" => up.state_dir = Some(c.next_path("--dir requires a state directory path")?),
            "--compose-dir" => {
                up.compose_dir = Some(c.next_path("--compose-dir requires a directory path")?)
            }
            "--project" => {
                let name = c.next_string("--project requires a project name")?;
                if verb == Verb::Up && name.trim().is_empty() {
                    return Err(Error::InvalidArgument("--project must not be empty".into()));
                }
                up.project = Some(name);
            }
            "--profile" if verb != Verb::Status => {
                up.profile = Some(c.next_parsed(
                    "--profile requires default|ha|direct|autopilot",
                    StackProfile::parse,
                )?);
            }
            "--with" if verb == Verb::Up => {
                for item in split_csv(c.next_str("--with requires a comma-separated service list")?)
                {
                    up.with.push(OptionalService::parse(&item)?);
                }
            }
            "--timeout" if verb == Verb::Up => {
                up.timeout_secs = c.next_num("--timeout requires seconds")?;
                if up.timeout_secs == 0 {
                    return Err(Error::InvalidArgument(
                        "--timeout must be greater than zero".into(),
                    ));
                }
            }
            "--volumes" | "-v" if verb == Verb::Down => volumes = true,
            "--purge" if verb == Verb::Down => purge = true,
            other => {
                let (cmd, usage) = match verb {
                    Verb::Up => ("up", UP_USAGE),
                    Verb::Down => ("down", DOWN_USAGE),
                    Verb::Status => ("status", STATUS_USAGE),
                };
                let msg = format!("unknown flag `{other}` for `gamja {cmd}`\n{usage}");
                return Err(Error::InvalidArgument(msg.into()));
            }
        }
    }
    Ok(Some(LocalArgs { up, volumes, purge }))
}

pub(crate) fn parse_up_args(args: &[OsString]) -> Result<Option<UpArgs>> {
    Ok(parse_local(args, Verb::Up)?.map(|l| l.up))
}

pub(crate) fn parse_down_args(args: &[OsString]) -> Result<Option<DownArgs>> {
    Ok(parse_local(args, Verb::Down)?.map(|l| DownArgs {
        volumes: l.volumes,
        purge: l.purge,
        state_dir: l.up.state_dir,
        profile: l.up.profile,
        compose_dir: l.up.compose_dir,
        project: l.up.project,
    }))
}

pub(crate) fn parse_status_args(args: &[OsString]) -> Result<Option<StatusArgs>> {
    Ok(parse_local(args, Verb::Status)?.map(|l| StatusArgs {
        state_dir: l.up.state_dir,
        compose_dir: l.up.compose_dir,
        project: l.up.project,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_args_contract() {
        let v = |s: &str| s.split(' ').map(OsString::from).collect::<Vec<_>>();
        let (up, dn, st) = (parse_up_args, parse_down_args, parse_status_args);
        let e = |r: Result<()>| r.unwrap_err().to_string();
        assert!(up(&v("--project  --help")).is_err() && st(&v("--project ")).is_ok());
        assert!(dn(&v("--project ")).unwrap().unwrap().project.as_deref() == Some(""));
        assert!(e(up(&v("--volumes")).map(drop)).contains(UP_USAGE));
        assert!(e(dn(&v("--with nfs")).map(drop)).contains(DOWN_USAGE));
        assert!(e(st(&v("-v")).map(drop)).contains(STATUS_USAGE));
        assert!(dn(&v("--timeout 9")).is_err() && st(&v("--purge")).is_err());
        assert!(st(&v("--profile ha")).is_err() && up(&v("--help --bogus")).unwrap().is_none());
        assert!(up(&v("--dir --help")).unwrap().unwrap().state_dir == Some("--help".into()));
    }
}
