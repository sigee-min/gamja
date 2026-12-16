//! Anti-traversal, fail-closed IAM policy variable compilation and literal substitution.

use super::principal::Principal;
use model::{Error, Result};

/// Maximum number of `${...}` variables permitted in a single pattern/value string.
pub const MAX_VARS_PER_STRING: usize = 8;
/// Maximum total expanded variants permitted per statement evaluation.
pub const MAX_EXPANSIONS_PER_STMT: usize = 4_096;

/// Context indicating whether path/ARN segment anti-traversal rules apply to variable values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TemplateContext {
    /// `Resource`/`NotResource` ARNs and `s3:prefix` / `dynamodb:LeadingKeys` conditions.
    PathOrArn,
    /// General condition strings (e.g. `gamja:issuer`, `gamja:sub`, `sts:RoleSessionName`).
    PlainValue,
}

/// Supported IAM policy variable references.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VarRef {
    AwsUserId,
    PrincipalTag(String),
    StsRoleSessionName,
    GamjaSub,
    GamjaIssuer,
    GamjaAud,
    GamjaNamespace,
    GamjaClaim(String),
    GamjaTargetRoleName,
}

/// Token inside a compiled [`VarTemplate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TemplatePart {
    Literal(String),
    Star,
    AnyChar,
    Var(VarRef),
}

/// Token produced after resolving variables; substituted values are always [`ResolvedToken::Literal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolvedToken<'a> {
    Literal(&'a str),
    Star,
    AnyChar,
}

/// Result of resolving a [`VarTemplate`] against runtime principal/request context.
#[derive(Clone, Debug)]
pub enum ResolveOutcome<'a> {
    Resolved(Vec<Vec<ResolvedToken<'a>>>),
    Unresolved,
}

/// Pre-compiled template supporting `*`/`?` wildcards, `${*}`/`${?}`/`${$}` escapes, and `${...}` vars.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VarTemplate {
    pub raw: String,
    pub context: TemplateContext,
    pub parts: Vec<TemplatePart>,
    pub var_count: usize,
    pub has_wildcards: bool,
}

impl VarTemplate {
    /// Parse and validate a template string (rejecting unknown vars, `${s3:prefix}`, and `> 8` vars).
    pub fn compile(raw: &str, context: TemplateContext) -> Result<Self> {
        let mut parts = Vec::new();
        let mut literal_buf = String::new();
        let mut var_count = 0usize;
        let mut has_wildcards = false;
        let mut rest = raw;

        while !rest.is_empty() {
            if let Some(after_open) = rest.strip_prefix("${") {
                let Some(close) = after_open.find('}') else {
                    return Err(Error::InvalidArgument(
                        "unclosed '${' in IAM policy variable".into(),
                    ));
                };
                let inner = &after_open[..close];
                rest = &after_open[close + 1..];
                match inner {
                    "*" => literal_buf.push('*'),
                    "?" => literal_buf.push('?'),
                    "$" => literal_buf.push('$'),
                    _ => {
                        var_count += 1;
                        if var_count > MAX_VARS_PER_STRING {
                            return Err(Error::InvalidArgument(
                                "IAM policy string exceeds 8 variables".into(),
                            ));
                        }
                        if !literal_buf.is_empty() {
                            parts.push(TemplatePart::Literal(std::mem::take(&mut literal_buf)));
                        }
                        parts.push(TemplatePart::Var(parse_var_ref(inner)?));
                    }
                }
                continue;
            }
            let ch = rest.chars().next().ok_or_else(|| {
                Error::InvalidArgument("invalid UTF-8 boundary in template".into())
            })?;
            rest = &rest[ch.len_utf8()..];
            match ch {
                '*' => {
                    has_wildcards = true;
                    if !literal_buf.is_empty() {
                        parts.push(TemplatePart::Literal(std::mem::take(&mut literal_buf)));
                    }
                    if !matches!(parts.last(), Some(TemplatePart::Star)) {
                        parts.push(TemplatePart::Star);
                    }
                }
                '?' => {
                    has_wildcards = true;
                    if !literal_buf.is_empty() {
                        parts.push(TemplatePart::Literal(std::mem::take(&mut literal_buf)));
                    }
                    parts.push(TemplatePart::AnyChar);
                }
                _ => literal_buf.push(ch),
            }
        }
        if !literal_buf.is_empty() {
            parts.push(TemplatePart::Literal(literal_buf));
        }
        Ok(Self {
            raw: raw.to_owned(),
            context,
            parts,
            var_count,
            has_wildcards,
        })
    }

    /// Resolve variables against `principal` and `target_role_name`, failing closed on unsafe values.
    pub fn resolve<'a>(
        &'a self,
        principal: &'a Principal,
        target_role_name: Option<&'a str>,
        max_expansions: usize,
    ) -> ResolveOutcome<'a> {
        let mut variants: Vec<Vec<ResolvedToken<'a>>> = vec![Vec::with_capacity(self.parts.len())];
        for part in &self.parts {
            match part {
                TemplatePart::Literal(lit) => {
                    for v in &mut variants {
                        v.push(ResolvedToken::Literal(lit.as_str()));
                    }
                }
                TemplatePart::Star => {
                    for v in &mut variants {
                        v.push(ResolvedToken::Star);
                    }
                }
                TemplatePart::AnyChar => {
                    for v in &mut variants {
                        v.push(ResolvedToken::AnyChar);
                    }
                }
                TemplatePart::Var(var_ref) => {
                    let Some(values) = resolve_var_values(principal, target_role_name, var_ref)
                    else {
                        return ResolveOutcome::Unresolved;
                    };
                    if values.is_empty()
                        || values
                            .iter()
                            .any(|val| !is_safe_var_value(val, self.context))
                    {
                        return ResolveOutcome::Unresolved;
                    }
                    if values.len() == 1 {
                        let val = values[0];
                        for v in &mut variants {
                            v.push(ResolvedToken::Literal(val));
                        }
                    } else {
                        let next_count = variants.len().saturating_mul(values.len());
                        if next_count > max_expansions || next_count > MAX_EXPANSIONS_PER_STMT {
                            return ResolveOutcome::Unresolved;
                        }
                        let mut expanded = Vec::with_capacity(next_count);
                        for existing in &variants {
                            for val in &values {
                                let mut cloned = existing.clone();
                                cloned.push(ResolvedToken::Literal(val));
                                expanded.push(cloned);
                            }
                        }
                        variants = expanded;
                    }
                }
            }
        }
        ResolveOutcome::Resolved(variants)
    }

    /// Resolve this template into plain literal strings (used by non-wildcard operators).
    pub fn resolve_strings(
        &self,
        principal: &Principal,
        target_role_name: Option<&str>,
        max_expansions: usize,
    ) -> Option<Vec<String>> {
        let ResolveOutcome::Resolved(variants) =
            self.resolve(principal, target_role_name, max_expansions)
        else {
            return None;
        };
        let mut out = Vec::with_capacity(variants.len());
        for tokens in variants {
            let mut s = String::new();
            for tok in tokens {
                match tok {
                    ResolvedToken::Literal(lit) => s.push_str(lit),
                    ResolvedToken::Star => s.push('*'),
                    ResolvedToken::AnyChar => s.push('?'),
                }
            }
            out.push(s);
        }
        Some(out)
    }
}

fn parse_var_ref(inner: &str) -> Result<VarRef> {
    if inner.eq_ignore_ascii_case("s3:prefix") {
        return Err(Error::InvalidArgument(
            "${s3:prefix} is forbidden as a policy variable".into(),
        ));
    }
    if inner.eq_ignore_ascii_case("aws:userid") {
        return Ok(VarRef::AwsUserId);
    }
    if inner.eq_ignore_ascii_case("sts:RoleSessionName") {
        return Ok(VarRef::StsRoleSessionName);
    }
    if inner.eq_ignore_ascii_case("gamja:sub") {
        return Ok(VarRef::GamjaSub);
    }
    if inner.eq_ignore_ascii_case("gamja:issuer") {
        return Ok(VarRef::GamjaIssuer);
    }
    if inner.eq_ignore_ascii_case("gamja:aud") {
        return Ok(VarRef::GamjaAud);
    }
    if inner.eq_ignore_ascii_case("gamja:namespace") {
        return Ok(VarRef::GamjaNamespace);
    }
    if inner.eq_ignore_ascii_case("gamja:target_role_name") {
        return Ok(VarRef::GamjaTargetRoleName);
    }
    if let Some((prefix, key)) = inner.split_once('/') {
        if key.is_empty() || key.chars().any(char::is_control) {
            return Err(Error::InvalidArgument(
                "empty or control-char IAM variable key".into(),
            ));
        }
        if prefix.eq_ignore_ascii_case("aws:PrincipalTag") {
            return Ok(VarRef::PrincipalTag(key.to_owned()));
        }
        if prefix.eq_ignore_ascii_case("gamja:claim") {
            return Ok(VarRef::GamjaClaim(key.to_owned()));
        }
    }
    Err(Error::InvalidArgument(
        format!("unsupported IAM policy variable '${{{inner}}}'").into(),
    ))
}

fn resolve_var_values<'a>(
    principal: &'a Principal,
    target_role_name: Option<&'a str>,
    var_ref: &VarRef,
) -> Option<Vec<&'a str>> {
    match var_ref {
        VarRef::AwsUserId => Some(vec![principal.userid()]),
        VarRef::PrincipalTag(key) => principal.tags().get(key).map(|v| vec![v.as_str()]),
        VarRef::StsRoleSessionName => principal.role_session_name().map(|v| vec![v]),
        VarRef::GamjaSub => principal.sub().map(|v| vec![v]),
        VarRef::GamjaIssuer => principal.issuer().map(|v| vec![v]),
        VarRef::GamjaAud => {
            if principal.aud().is_empty() {
                None
            } else {
                Some(principal.aud().iter().map(String::as_str).collect())
            }
        }
        VarRef::GamjaNamespace => Some(vec![principal.namespace()]),
        VarRef::GamjaClaim(name) => principal
            .claims()
            .get(name)
            .filter(|vals| !vals.is_empty())
            .map(|vals| vals.iter().map(String::as_str).collect()),
        VarRef::GamjaTargetRoleName => target_role_name.map(|v| vec![v]),
    }
}

/// Anti-traversal check applied to every substituted variable value before matching.
pub fn is_safe_var_value(value: &str, context: TemplateContext) -> bool {
    if value.is_empty() || value.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    if value == "." || value == ".." {
        return false;
    }
    if value.split('/').any(|seg| seg == "." || seg == "..") {
        return false;
    }
    if context == TemplateContext::PathOrArn
        && (value.starts_with('/') || value.ends_with('/') || value.contains("//"))
    {
        return false;
    }
    true
}

/// Match a slice of [`ResolvedToken`]s against `candidate` (`Literal` tokens never expand globs).
pub fn match_tokens(
    tokens: &[ResolvedToken<'_>],
    candidate: &str,
    allow_wildcards: bool,
    ignore_ascii_case: bool,
) -> bool {
    match_tokens_at(tokens, candidate, allow_wildcards, ignore_ascii_case)
}

fn strip_prefix_str<'a>(text: &'a str, prefix: &str, ignore_ascii_case: bool) -> Option<&'a str> {
    if ignore_ascii_case {
        (text.len() >= prefix.len()
            && text.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes()))
        .then(|| &text[prefix.len()..])
    } else {
        text.strip_prefix(prefix)
    }
}

fn match_tokens_at(
    tokens: &[ResolvedToken<'_>],
    text: &str,
    allow_wildcards: bool,
    ignore_ascii_case: bool,
) -> bool {
    let mut t_idx = 0usize;
    let mut pos = 0usize;
    let mut star: Option<(usize, usize)> = None;

    while pos < text.len() {
        if t_idx < tokens.len() {
            match tokens[t_idx] {
                ResolvedToken::Literal(lit) => {
                    if let Some(rest) = strip_prefix_str(&text[pos..], lit, ignore_ascii_case) {
                        pos = text.len() - rest.len();
                        t_idx += 1;
                        continue;
                    }
                }
                ResolvedToken::AnyChar => {
                    if allow_wildcards {
                        if let Some(ch) = text[pos..].chars().next() {
                            pos += ch.len_utf8();
                            t_idx += 1;
                            continue;
                        }
                    } else if let Some(rest) =
                        strip_prefix_str(&text[pos..], "?", ignore_ascii_case)
                    {
                        pos = text.len() - rest.len();
                        t_idx += 1;
                        continue;
                    }
                }
                ResolvedToken::Star => {
                    if allow_wildcards {
                        t_idx += 1;
                        star = Some((t_idx, pos));
                        continue;
                    } else if let Some(rest) =
                        strip_prefix_str(&text[pos..], "*", ignore_ascii_case)
                    {
                        pos = text.len() - rest.len();
                        t_idx += 1;
                        continue;
                    }
                }
            }
        }
        if let Some((star_t, star_pos)) = star
            && let Some(skip) = text[star_pos..].chars().next()
        {
            let next_pos = star_pos + skip.len_utf8();
            star = Some((star_t, next_pos));
            pos = next_pos;
            t_idx = star_t;
            continue;
        }
        return false;
    }

    while t_idx < tokens.len()
        && ((allow_wildcards && matches!(tokens[t_idx], ResolvedToken::Star))
            || matches!(tokens[t_idx], ResolvedToken::Literal("")))
    {
        t_idx += 1;
    }
    t_idx == tokens.len()
}

/// Match a resolved token pattern against a candidate ARN with section-aware dual partition,
/// canonical service-alias, and root namespace normalization.
pub fn match_arn_tokens(
    tokens: &[ResolvedToken<'_>],
    candidate: &str,
    allow_wildcards: bool,
) -> bool {
    if allow_wildcards && tokens.len() == 1 && matches!(tokens[0], ResolvedToken::Star) {
        return true;
    }
    let Some(c_parts) = super::arn::split_arn_parts(candidate) else {
        return match_tokens(tokens, candidate, allow_wildcards, false);
    };
    let Some(split) = split_arn_tokens(tokens) else {
        return match_tokens(tokens, candidate, allow_wildcards, false);
    };
    let pat_header = [
        split.sections[0].as_str(),
        split.sections[1].as_str(),
        split.sections[2].as_str(),
        split.sections[3].as_str(),
        split.sections[4].as_str(),
    ];
    let cand_header = [c_parts[0], c_parts[1], c_parts[2], c_parts[3], c_parts[4]];
    if !super::arn::match_arn_header(pat_header, cand_header, allow_wildcards) {
        return false;
    }
    match_tokens(&split.resource, c_parts[5], allow_wildcards, false)
}

struct SplitArnTokens<'a> {
    sections: [String; 5],
    resource: Vec<ResolvedToken<'a>>,
}

fn split_arn_tokens<'a>(tokens: &[ResolvedToken<'a>]) -> Option<SplitArnTokens<'a>> {
    let mut sections: [String; 5] = Default::default();
    let mut sec_idx = 0usize;
    let mut resource = Vec::new();

    for (t_idx, tok) in tokens.iter().enumerate() {
        if sec_idx == 5 {
            resource.push(tok.clone());
            continue;
        }
        match tok {
            ResolvedToken::Literal(lit) => {
                let mut rem = *lit;
                while sec_idx < 5 {
                    if let Some((head, tail)) = rem.split_once(':') {
                        sections[sec_idx].push_str(head);
                        sec_idx += 1;
                        rem = tail;
                    } else {
                        sections[sec_idx].push_str(rem);
                        rem = "";
                        break;
                    }
                }
                if sec_idx == 5 {
                    if !rem.is_empty() {
                        resource.push(ResolvedToken::Literal(rem));
                    }
                    resource.extend(tokens[t_idx + 1..].iter().cloned());
                    break;
                }
            }
            ResolvedToken::Star => {
                sections[sec_idx].push('*');
            }
            ResolvedToken::AnyChar => {
                sections[sec_idx].push('?');
            }
        }
    }
    if sec_idx < 5 {
        return None;
    }
    Some(SplitArnTokens { sections, resource })
}
