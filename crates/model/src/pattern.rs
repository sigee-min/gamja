//! Zero-allocation wildcard and glob matching primitives.

/// Match `value` against `pattern` supporting `*` (zero or more scalar values) and `?`
/// (exactly one Unicode scalar value) with zero heap allocations.
pub fn glob_match(pattern: &str, value: &str) -> bool {
    let (mut p, mut v, mut star, mut checkpoint) = (0usize, 0usize, None, 0usize);
    while let Some(vc) = value[v..].chars().next() {
        let pc = pattern[p..].chars().next();
        if let Some(ch) = pc
            && (ch == '?' || ch == vc)
        {
            p += ch.len_utf8();
            v += vc.len_utf8();
        } else if pc == Some('*') {
            star = Some(p);
            p += 1;
            checkpoint = v;
        } else if let Some(star_pos) = star {
            let Some(skip) = value[checkpoint..].chars().next() else {
                return false;
            };
            checkpoint += skip.len_utf8();
            v = checkpoint;
            p = star_pos + 1;
        } else {
            return false;
        }
    }
    while pattern[p..].starts_with('*') {
        p += 1;
    }
    p == pattern.len()
}

/// Match `value` against `pattern` supporting `*` wildcards only (`?` is treated literally)
/// in linear time with zero heap allocations.
pub fn glob_star_match(pattern: &str, value: &str) -> bool {
    if !pattern.contains('*') {
        return pattern == value;
    }
    let mut parts = pattern.split('*').peekable();
    let Some(first) = parts.next() else {
        return false;
    };
    let mut rest = if pattern.starts_with('*') {
        value
    } else {
        let Some(stripped) = value.strip_prefix(first) else {
            return false;
        };
        stripped
    };
    while let Some(part) = parts.next() {
        if parts.peek().is_none() {
            return pattern.ends_with('*') || rest.ends_with(part);
        }
        if part.is_empty() {
            continue;
        }
        let Some(pos) = rest.find(part) else {
            return false;
        };
        rest = &rest[pos + part.len()..];
    }
    true
}

