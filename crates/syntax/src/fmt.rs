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

    for raw_line in src.lines() {
        let trimmed = raw_line.trim();

        if trimmed.is_empty() {
            lines.push(FormattedLine::Blank);
            continue;
        }

        // Track raw `hcl { ... }` / `hcl_resource { ... }` blocks verbatim (re-indented cleanly)
        if let Some(base_depth) = raw_hcl_start_depth {
            let leading_closes = count_leading_closers(trimmed);
            let line_depth = depth.saturating_sub(leading_closes);
            let delta = brace_delta(trimmed);
            depth = (depth as isize + delta).max(0) as usize;
            if depth <= base_depth {
                raw_hcl_start_depth = None;
            }
            lines.push(FormattedLine::Raw {
                indent: line_depth,
                text: trimmed.to_string(),
            });
            continue;
        }

        let leading_closes = count_leading_closers(trimmed);
        let line_depth = depth.saturating_sub(leading_closes);

        let is_comment = trimmed.starts_with('#') || trimmed.starts_with("//");
        let opens_raw_hcl = !is_comment && line_opens_raw_hcl(trimmed);

        if !is_comment {
            if let Some((lhs, op, rhs)) = split_alignable_assign(trimmed) {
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
            let delta = brace_delta(trimmed);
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
    if !trimmed.ends_with('{') {
        return false;
    }
    trimmed.starts_with("hcl ")
        || trimmed == "hcl{"
        || trimmed.starts_with("hcl_resource ")
        || trimmed == "hcl_resource{"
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
            b'=' if paren_depth == 0
                && bracket_depth == 0
                && brace_depth == 0
                && bytes.get(i + 1) != Some(&b'=')
                && (i == 0 || !matches!(bytes[i - 1], b'!' | b'=' | b'+')) =>
            {
                let lhs = line[..i].trim();
                let rhs = line[i + 1..].trim();
                if !lhs.is_empty() && !lhs.contains(' ') && !rhs.is_empty() {
                    return Some((lhs, "=", rhs));
                }
                return None;
            }
            _ => {}
        }
    }
    None
}

fn brace_delta(line: &str) -> isize {
    let bytes = line.as_bytes();
    let mut delta = 0isize;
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
            match b {
                b'{' | b'[' | b'(' => delta += 1,
                b'}' | b']' | b')' => delta -= 1,
                _ => {}
            }
        }
        i += 1;
    }
    delta
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_indentation_alignment_comments_and_is_idempotent() {
        let messy = r#"
# Top comment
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
        assert!(once.contains("# Top comment"));
        assert!(
            once.contains("      lifecycle {\n        ignore_changes = [client_secret]\n      }")
        );
    }
}
