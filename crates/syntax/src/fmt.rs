//! Comment-preserving canonical formatter for `.realm` files (`realmspec fmt` & LSP formatting).
//!
//! Normalizes 2-space indentation, aligns consecutive `=` / `+=` assignments like
//! `terraform fmt`, collapses redundant blank lines, and preserves raw `hcl { ... }`
//! bodies cleanly without mangling embedded HCL syntax.

/// Format a `.realm` source file canonically. Idempotent: `format_source(&format_source(s)) == format_source(s)`.
pub fn format_source(src: &str) -> String {
    let mut lines: Vec<FormattedLine> = Vec::new();
    let mut depth: usize = 0;
    let mut raw_hcl_start_depth: Option<usize> = None;
    let mut in_block_comment = false;
    let mut heredoc_delim: Option<String> = None;

    for raw_line in src.lines() {
        // Inside an HCL heredoc (`<<EOF` / `<<-EOF`), preserve lines verbatim until delimiter
        if let Some(delim) = &heredoc_delim {
            if raw_line.trim() == delim {
                heredoc_delim = None;
            }
            lines.push(FormattedLine::Verbatim(raw_line.to_string()));
            continue;
        }

        let trimmed = raw_line.trim();

        if trimmed.is_empty() {
            lines.push(FormattedLine::Blank);
            continue;
        }

        // Track raw `hcl { ... }` / `hcl_resource { ... }` blocks cleanly
        if let Some(base_depth) = raw_hcl_start_depth {
            let leading_closes = if in_block_comment {
                0
            } else {
                count_leading_closers(trimmed)
            };
            let line_depth = depth.saturating_sub(leading_closes);
            let (delta, opened_heredoc) = brace_delta(trimmed, &mut in_block_comment);
            depth = (depth as isize + delta).max(0) as usize;
            if depth <= base_depth {
                raw_hcl_start_depth = None;
            } else if let Some(delim) = opened_heredoc {
                heredoc_delim = Some(delim);
            }
            lines.push(FormattedLine::Raw {
                indent: line_depth,
                text: trimmed.to_string(),
            });
            continue;
        }

        let leading_closes = if in_block_comment {
            0
        } else {
            count_leading_closers(trimmed)
        };
        let line_depth = depth.saturating_sub(leading_closes);

        let is_comment = trimmed.starts_with("//");
        let opens_raw_hcl = !is_comment && !in_block_comment && line_opens_raw_hcl(trimmed);

        if !is_comment {
            if !in_block_comment && let Some((lhs, op, rhs)) = split_alignable_assign(trimmed) {
                lines.push(FormattedLine::Assign {
                    indent: line_depth,
                    lhs: lhs.to_string(),
                    op,
                    rhs: rhs.to_string(),
                });
            } else {
                lines.push(FormattedLine::Text {
                    indent: line_depth,
                    text: trimmed.to_string(),
                });
            }
            let (delta, _) = brace_delta(trimmed, &mut in_block_comment);
            let new_depth = (depth as isize + delta).max(0) as usize;
            if opens_raw_hcl && new_depth > depth {
                raw_hcl_start_depth = Some(depth);
            }
            depth = new_depth;
        } else {
            lines.push(FormattedLine::Comment {
                indent: line_depth,
                text: trimmed.to_string(),
            });
        }
    }

    // Emit lines, aligning contiguous assignment runs at the same indent level
    let mut out = String::with_capacity(src.len() + 32);
    let mut i = 0;
    let mut prev_blank = true;

    while i < lines.len() {
        match &lines[i] {
            FormattedLine::Blank => {
                // Skip leading blank lines, duplicate blank lines, and blanks right before a closer
                let next_is_closer = lines.get(i + 1).is_some_and(|l| l.starts_with_closer());
                if !prev_blank && !next_is_closer && !out.ends_with("{\n") && !out.ends_with("[\n")
                {
                    out.push('\n');
                    prev_blank = true;
                }
                i += 1;
            }
            FormattedLine::Assign { indent, .. } => {
                let run_indent = *indent;
                let mut end = i;
                let mut max_lhs = 0usize;
                while end < lines.len() {
                    if let FormattedLine::Assign {
                        indent: ind, lhs, ..
                    } = &lines[end]
                    {
                        if *ind == run_indent {
                            max_lhs = max_lhs.max(lhs.len());
                            end += 1;
                            continue;
                        }
                    }
                    break;
                }
                for item in &lines[i..end] {
                    if let FormattedLine::Assign {
                        indent,
                        lhs,
                        op,
                        rhs,
                    } = item
                    {
                        push_indent(&mut out, *indent);
                        out.push_str(lhs);
                        for _ in 0..(max_lhs - lhs.len()) {
                            out.push(' ');
                        }
                        out.push(' ');
                        out.push_str(op);
                        out.push(' ');
                        out.push_str(rhs);
                        out.push('\n');
                        prev_blank = false;
                    }
                }
                i = end;
            }
            FormattedLine::Verbatim(raw) => {
                out.push_str(raw);
                out.push('\n');
                prev_blank = false;
                i += 1;
            }
            FormattedLine::Text { indent, text }
            | FormattedLine::Comment { indent, text }
            | FormattedLine::Raw { indent, text } => {
                push_indent(&mut out, *indent);
                out.push_str(text);
                out.push('\n');
                prev_blank = false;
                i += 1;
            }
        }
    }

    while out.ends_with("\n\n") {
        out.pop();
    }
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

enum FormattedLine {
    Blank,
    Verbatim(String),
    Comment {
        indent: usize,
        text: String,
    },
    Text {
        indent: usize,
        text: String,
    },
    Raw {
        indent: usize,
        text: String,
    },
    Assign {
        indent: usize,
        lhs: String,
        op: &'static str,
        rhs: String,
    },
}

impl FormattedLine {
    fn starts_with_closer(&self) -> bool {
        match self {
            FormattedLine::Text { text, .. } | FormattedLine::Raw { text, .. } => {
                text.starts_with('}') || text.starts_with(']') || text.starts_with(')')
            }
            _ => false,
        }
    }
}

fn push_indent(out: &mut String, level: usize) {
    for _ in 0..level {
        out.push_str("  ");
    }
}

fn count_leading_closers(line: &str) -> usize {
    line.bytes()
        .take_while(|b| matches!(b, b'}' | b']' | b')'))
        .count()
}

fn line_opens_raw_hcl(trimmed: &str) -> bool {
    let code = strip_trailing_comment(trimmed).trim_end();
    if !code.ends_with('{') {
        return false;
    }
    code.starts_with("hcl ")
        || code == "hcl{"
        || code.starts_with("hcl_resource ")
        || code == "hcl_resource{"
}

fn strip_trailing_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_str = false;
    let mut escaped = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if b == b'\\' && in_str {
            escaped = true;
        } else if b == b'"' {
            in_str = !in_str;
        } else if !in_str && b == b'/' && matches!(bytes.get(i + 1), Some(b'/') | Some(b'*')) {
            return &line[..i];
        }
        i += 1;
    }
    line
}

/// Split `key = value` or `key += value` when it's a single-line assignment (not a block header).
fn split_alignable_assign(line: &str) -> Option<(&str, &'static str, &str)> {
    // Do not align lines that open a block/list or contain `->` (mappers)
    if line.ends_with('{') || line.ends_with('[') || line.contains("->") {
        return None;
    }
    let bytes = line.as_bytes();
    let mut in_str = false;
    let mut escaped = false;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut brace_depth = 0usize;

    for i in 0..bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' && in_str {
            escaped = true;
            continue;
        }
        if b == b'"' {
            in_str = !in_str;
            continue;
        }
        if in_str {
            continue;
        }
        match b {
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b'{' => brace_depth += 1,
            b'}' => brace_depth = brace_depth.saturating_sub(1),
            b'+' if paren_depth == 0
                && bracket_depth == 0
                && brace_depth == 0
                && bytes.get(i + 1) == Some(&b'=') =>
            {
                let lhs = line[..i].trim();
                let rhs = line[i + 2..].trim();
                if !lhs.is_empty() && !lhs.contains(' ') && !rhs.is_empty() {
                    return Some((lhs, "+=", rhs));
                }
                return None;
            }
            b'-' if paren_depth == 0
                && bracket_depth == 0
                && brace_depth == 0
                && bytes.get(i + 1) == Some(&b'=') =>
            {
                let lhs = line[..i].trim();
                let rhs = line[i + 2..].trim();
                if !lhs.is_empty() && !lhs.contains(' ') && !rhs.is_empty() {
                    return Some((lhs, "-=", rhs));
                }
                return None;
            }
            b'=' if paren_depth == 0
                && bracket_depth == 0
                && brace_depth == 0
                && bytes.get(i + 1) != Some(&b'=')
                && (i == 0 || !matches!(bytes[i - 1], b'!' | b'=' | b'+' | b'-')) =>
            {
                let lhs = line[..i].trim();
                let rhs = line[i + 1..].trim();
                let alignable_lhs = !lhs.is_empty()
                    && (!lhs.contains(' ')
                        || lhs
                            .strip_prefix("let ")
                            .is_some_and(|rest| !rest.is_empty() && !rest.contains(' ')));
                if alignable_lhs && !rhs.is_empty() {
                    return Some((lhs, "=", rhs));
                }
                return None;
            }
            _ => {}
        }
    }
    None
}

fn brace_delta(line: &str, in_block_comment: &mut bool) -> (isize, Option<String>) {
    let bytes = line.as_bytes();
    let mut delta = 0isize;
    let mut in_str = false;
    let mut escaped = false;
    let mut heredoc: Option<String> = None;
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if *in_block_comment {
            if b == b'*' && bytes.get(i + 1) == Some(&b'/') {
                *in_block_comment = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if b == b'\\' && in_str {
            escaped = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = !in_str;
            i += 1;
            continue;
        }
        if !in_str {
            if b == b'#' || (b == b'/' && bytes.get(i + 1) == Some(&b'/')) {
                break;
            }
            if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
                *in_block_comment = true;
                i += 2;
                continue;
            }
            // Detect HCL heredoc start (`<<EOF` or `<<-EOF`)
            if b == b'<' && bytes.get(i + 1) == Some(&b'<') {
                let mut start = i + 2;
                if bytes.get(start) == Some(&b'-') {
                    start += 1;
                }
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                if end > start {
                    heredoc = Some(line[start..end].to_string());
                    i = end;
                    continue;
                }
            }
            match b {
                b'{' | b'[' | b'(' => delta += 1,
                b'}' | b']' | b')' => delta -= 1,
                _ => {}
            }
        }
        i += 1;
    }
    (delta, heredoc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_indentation_alignment_comments_and_is_idempotent() {
        let messy = r#"
// Top comment
realm "core" {
display_name="acme.example"
reset_password = true


    client "grafana" : web {
        name = "Grafana"
        redirect = [
        "https://grafana.acme.example/callback",
        ]
        hcl {
          lifecycle {
            ignore_changes = [client_secret]
          }
        }
    }
}
"#;
        let once = format_source(messy);
        let twice = format_source(&once);
        assert_eq!(once, twice, "formatter must be idempotent");
        assert!(once.contains("  display_name   = \"acme.example\""));
        assert!(once.contains("  reset_password = true"));
        assert!(once.contains("// Top comment"));
        assert!(
            once.contains("      lifecycle {\n        ignore_changes = [client_secret]\n      }")
        );
    }

    #[test]
    fn formats_let_declarations_and_is_idempotent() {
        let src = r#"
let domain = "acme.example"
let smtp_host = "smtp.acme.example"

realm "core" {
let base = "https://core.${let.domain}"
let local_ports = [
"http://localhost:5173/*",
]
}
"#;
        let once = format_source(src);
        let twice = format_source(&once);
        assert_eq!(once, twice);
        assert!(once.contains("let domain    = \"acme.example\""));
        assert!(once.contains("let smtp_host = \"smtp.acme.example\""));
        assert!(once.contains("  let base = \"https://core.${let.domain}\""));
    }

    #[test]
    fn formats_compound_operators_doc_comments_and_nested_hcl_idempotently() {
        let messy = r#"
/// Realm-level flow doc
realm "core" {
/// Flow doc
flow "f" {
required auth.cookie
}
client "web" : spa {
redirect+=["https://a.example/*"]
default_scopes-=[acr]
}
}
"#;
        let once = format_source(messy);
        let twice = format_source(&once);
        assert_eq!(once, twice, "formatter must be idempotent");
        assert!(once.contains("  /// Flow doc\n  flow \"f\" {"));
        assert!(once.contains("    redirect       += [\"https://a.example/*\"]"));
        assert!(once.contains("    default_scopes -= [acr]"));
    }
}
