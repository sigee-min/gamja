use super::{client, invalid, validate};
use contracts::validation::{validate_bucket_label, validate_bucket_name};
use http::{Request, StatusCode};
use model::{Error, Result, fs::read_bounded};
use serde_json::json;
use stack::{
    package::{MAX_ENTRIES, pack_readers},
    spec::{CodeSource, PreviewDuration, PreviewSpec, StackSpec, validate_preview},
    target::BranchName,
};
use std::{
    fs, io,
    path::{Path, PathBuf},
    process::ExitCode,
};
use transport::{
    http_client::Bytes,
    public_client::{PublicApiError, PublicClient, ServiceId},
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Kind {
    #[default]
    Stack,
    Preview,
}

#[derive(Default)]
pub(super) struct Options {
    pub kind: Kind,
    pub name: Option<String>,
    pub namespace: Option<String>,
    pub role: Option<String>,
    pub bucket: Option<String>,
    pub base: Option<String>,
    pub branch: Option<BranchName>,
    pub app_service_account: Option<String>,
    pub ttl: Option<PreviewDuration>,
    pub check: Option<PathBuf>,
}

fn label(s: &str) -> bool {
    validate_bucket_label(s, "invalid DNS label").is_ok()
        && !s.contains('.')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

pub(super) fn has_local_code(input: &StackSpec) -> bool {
    input
        .functions
        .values()
        .any(|f| matches!(f.code, CodeSource::Path { .. }))
}

impl Options {
    pub async fn emit(
        self,
        mut input: StackSpec,
        file: &Path,
        context: Option<&str>,
        ca_file: Option<&Path>,
    ) -> Result<ExitCode> {
        if self.kind == Kind::Stack
            && (self.base.is_some()
                || self.branch.is_some()
                || self.app_service_account.is_some()
                || self.ttl.is_some())
        {
            return Err(invalid("preview export options require --kind preview"));
        }
        let name = self.name.unwrap_or_else(|| input.name.clone());
        let namespace = self.namespace.as_deref().unwrap_or("default");
        if name.len() > 253 || !name.split('.').all(label) || !label(namespace) {
            return Err(invalid("invalid Kubernetes name or namespace"));
        }
        if let Some(role) = self.role {
            input.role_arn = Some(role);
        }
        if let Some(role) = &input.role_arn {
            let (account, _) = contracts::authz::arn::canonical_role_key(role)
                .map_err(|_| invalid("invalid role ARN"))?;
            if input.account.as_ref().is_some_and(|a| a != &account) {
                return Err(invalid("role ARN account mismatch"));
            }
        }
        if has_local_code(&input) {
            let bucket = self
                .bucket
                .as_deref()
                .ok_or_else(|| invalid("local function code requires --package-bucket"))?;
            validate(&input)?;
            if self.check.is_some() {
                package_offline(&mut input, file, bucket)?;
            } else {
                package(&mut input, file, bucket, client(context, ca_file)?.as_ref()).await?;
            }
        }
        let doc = match self.kind {
            Kind::Stack => {
                let stack = validate(&input)?;
                json!({
                    "apiVersion": stack.as_spec().api_version,
                    "kind": "GamjaStack",
                    "metadata": {"name": name, "namespace": namespace},
                    "spec": stack.as_spec()
                })
            }
            Kind::Preview => {
                let app_service_account = self
                    .app_service_account
                    .unwrap_or_else(|| input.name.clone());
                let preview = PreviewSpec {
                    stack: input,
                    base: self.base,
                    branch: self.branch,
                    app_service_account,
                    ttl: self.ttl,
                };
                let validated = validate_preview(&preview, &name).map_err(|errors| {
                    Error::InvalidArgument(format!("invalid preview ({:?})", errors[0].kind).into())
                })?;
                json!({
                    "apiVersion": validated.stack.as_spec().api_version,
                    "kind": "GamjaPreview",
                    "metadata": {"name": name, "namespace": namespace},
                    "spec": preview
                })
            }
        };
        let rendered = contracts::yaml::emit_yaml(&doc);
        if let Some(check_path) = self.check {
            let existing = match read_bounded(&check_path, 4 << 20) {
                Ok(bytes) => bytes,
                Err(_) => {
                    eprintln!("stale exported manifest: {}", check_path.display());
                    return Ok(ExitCode::from(1));
                }
            };
            if existing != rendered.as_bytes() {
                eprintln!("stale exported manifest: {}", check_path.display());
                return Ok(ExitCode::from(1));
            }
            return Ok(ExitCode::SUCCESS);
        }
        print!("{rendered}");
        Ok(ExitCode::SUCCESS)
    }
}

fn pack_local_function(file: &Path, path: &str) -> Result<stack::package::Package> {
    let root = file.parent().unwrap_or(Path::new(".")).join(path);
    let mut files = Vec::new();
    discover(&root, &mut files)?;
    files.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    pack_readers(
        files
            .into_iter()
            .map(|(name, len, path)| (name, len, move || open_regular(&path))),
    )
    .map_err(Into::into)
}

fn package_offline(input: &mut StackSpec, file: &Path, bucket: &str) -> Result<()> {
    validate_bucket_name(bucket)?;
    for function in input.functions.values_mut() {
        let CodeSource::Path { path } = &function.code else {
            continue;
        };
        let archive = pack_local_function(file, path)?;
        let key = format!("gamja/functions/{}.zip", archive.sha256);
        function.code = CodeSource::S3 {
            bucket: bucket.into(),
            key,
        };
    }
    Ok(())
}

pub(super) async fn package(
    input: &mut StackSpec,
    file: &Path,
    bucket: &str,
    api: &PublicClient,
) -> Result<()> {
    validate_bucket_name(bucket)?;
    for function in input.functions.values_mut() {
        let CodeSource::Path { path } = &function.code else {
            continue;
        };
        let archive = pack_local_function(file, path)?;
        let key = format!("gamja/functions/{}.zip", archive.sha256);
        let uri = format!("/{bucket}/{key}");
        let head = Request::head(&uri)
            .body(Bytes::new())
            .map_err(Error::backend)?;
        match api.call(ServiceId::S3, head).await {
            Ok(_) => (),
            Err(PublicApiError::Response {
                status: StatusCode::NOT_FOUND,
                ..
            }) => {
                let put = Request::put(&uri)
                    .body(archive.bytes.into())
                    .map_err(Error::backend)?;
                api.call(ServiceId::S3, put).await.map_err(Error::backend)?;
            }
            Err(e) => return Err(Error::backend(e)),
        }
        function.code = CodeSource::S3 {
            bucket: bucket.into(),
            key,
        };
    }
    Ok(())
}

fn open_regular(path: &Path) -> io::Result<fs::File> {
    #[cfg(unix)]
    let file = {
        use rustix::fs::{CWD, Mode, OFlags, openat};
        fs::File::from(openat(
            CWD,
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY,
            Mode::empty(),
        )?)
    };
    #[cfg(not(unix))]
    let file = fs::File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected regular function file",
        ));
    }
    Ok(file)
}

// Bound metadata discovery; stack::package enforces byte limits and streams entries.
fn discover(root: &Path, files: &mut Vec<(String, u64, PathBuf)>) -> Result<()> {
    let mut dirs = vec![root.to_path_buf()];
    while let Some(path) = dirs.pop() {
        let meta = fs::symlink_metadata(&path)?;
        let kind = meta.file_type();
        if kind.is_dir() {
            for entry in fs::read_dir(&path)? {
                dirs.push(entry?.path());
            }
        } else if kind.is_file() {
            if files.len() > MAX_ENTRIES {
                return Err(invalid("function package exceeds limits"));
            }
            let name = if root == path {
                path.file_name().and_then(|s| s.to_str())
            } else {
                path.strip_prefix(root).ok().and_then(Path::to_str)
            }
            .ok_or_else(|| invalid("invalid package path"))?;
            files.push((
                name.replace(std::path::MAIN_SEPARATOR, "/"),
                meta.len(),
                path,
            ));
        } else {
            return Err(invalid("expected regular function files"));
        }
    }
    Ok(())
}
