use super::{client, invalid, validate};
use contracts::validation::{validate_bucket_label, validate_bucket_name};
use http::{Request, StatusCode};
use model::{Error, Result, fs::read_bounded};
use serde_json::json;
use stack::{
    package::pack,
    spec::{CodeSource, StackSpec},
};
use std::{fs, path::Path, process::ExitCode};
use transport::{
    http_client::Bytes,
    public_client::{PublicApiError, PublicClient, ServiceId},
};

#[derive(Default)]
pub(super) struct Options {
    pub name: Option<String>,
    pub namespace: Option<String>,
    pub role: Option<String>,
    pub bucket: Option<String>,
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
    ) -> Result<ExitCode> {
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
            package(&mut input, file, bucket, client(context)?.as_ref()).await?;
        }
        let stack = validate(&input)?;
        let doc = json!({
            "apiVersion": stack.as_spec().api_version,
            "kind": "GamjaStack",
            "metadata": {"name": name, "namespace": namespace},
            "spec": stack.as_spec()
        });
        print!("{}", contracts::yaml::emit_yaml(&doc));
        Ok(ExitCode::SUCCESS)
    }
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
        let root = file.parent().unwrap_or(Path::new(".")).join(path);
        let mut files = Vec::new();
        collect(&root, &root, &mut files, &mut (50 << 20))?;
        let archive = pack(
            files
                .iter()
                .map(|(name, bytes)| (name.as_str(), bytes.as_slice())),
        )?;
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

// Bound discovery before handing the sorted ZIP writer the file contents.
fn collect(
    root: &Path,
    path: &Path,
    files: &mut Vec<(String, Vec<u8>)>,
    remaining: &mut usize,
) -> Result<()> {
    let kind = fs::symlink_metadata(path)?.file_type();
    if kind.is_dir() {
        for entry in fs::read_dir(path)? {
            collect(root, &entry?.path(), files, remaining)?;
        }
    } else if kind.is_file() && files.len() < 4096 {
        let name = if root == path {
            path.file_name().and_then(|s| s.to_str())
        } else {
            path.strip_prefix(root).ok().and_then(Path::to_str)
        }
        .ok_or_else(|| invalid("invalid package path"))?;
        let data = read_bounded(path, (*remaining).min(32 << 20))?;
        *remaining -= data.len();
        files.push((name.replace(std::path::MAIN_SEPARATOR, "/"), data));
    } else {
        return Err(invalid("expected at most 4096 regular function files"));
    }
    Ok(())
}
