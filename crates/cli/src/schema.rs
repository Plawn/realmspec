use realmspec_hir::BlockKind;
use realmspec_hir::catalogue::{
    AUTHENTICATORS, BUILTIN_OIDC_SCOPES, CLAIM_VALUE_TYPES, CLIENT_ARCHETYPES, IDP_PROVIDER_KINDS,
    VAR_TYPES,
};
use realmspec_source::DIAGNOSTIC_CODES;
use serde::Serialize;
use serde_json::Value;

#[derive(Serialize)]
struct AttrEntry {
    name: &'static str,
    aliases: &'static [&'static str],
    doc: &'static str,
}

#[derive(Serialize)]
struct NameDoc {
    name: &'static str,
    doc: &'static str,
}

#[derive(Serialize)]
struct AuthParamEntry {
    name: &'static str,
    keycloak_key: &'static str,
    doc: &'static str,
}

#[derive(Serialize)]
struct AuthEntry {
    dsl: &'static str,
    keycloak_id: &'static str,
    doc: &'static str,
    params: Vec<AuthParamEntry>,
}

#[derive(Serialize)]
struct DiagnosticEntry {
    code: &'static str,
    severity: String,
    description: &'static str,
}

#[derive(Serialize)]
struct SingleBlockSchema<'a> {
    version: &'static str,
    block: &'a str,
    found: bool,
    attributes: Vec<AttrEntry>,
}

#[derive(Serialize)]
struct FullSchema {
    version: &'static str,
    top_level_blocks: &'static [&'static str],
    blocks: std::collections::BTreeMap<&'static str, Vec<AttrEntry>>,
    client_archetypes: Vec<NameDoc>,
    idp_kinds: Vec<NameDoc>,
    var_types: Vec<NameDoc>,
    claim_value_types: Vec<NameDoc>,
    builtin_scopes: Vec<NameDoc>,
    authenticators: Vec<AuthEntry>,
    diagnostics: Vec<DiagnosticEntry>,
}

pub fn build_schema_json(block_filter: Option<&str>) -> Value {
    if let Some(block) = block_filter {
        let attrs = BlockKind::parse(block)
            .and_then(BlockKind::specs)
            .map(|specs| {
                specs
                    .iter()
                    .map(|s| AttrEntry {
                        name: s.canonical,
                        aliases: s.aliases,
                        doc: s.doc,
                    })
                    .collect::<Vec<_>>()
            });
        let payload = SingleBlockSchema {
            version: env!("CARGO_PKG_VERSION"),
            block,
            found: attrs.is_some(),
            attributes: attrs.unwrap_or_default(),
        };
        return serde_json::to_value(payload).unwrap_or(Value::Null);
    }

    let mut blocks = std::collections::BTreeMap::new();
    for &block in BlockKind::DOCUMENTED {
        if let Some(specs) = block.specs() {
            let list = specs
                .iter()
                .map(|s| AttrEntry {
                    name: s.canonical,
                    aliases: s.aliases,
                    doc: s.doc,
                })
                .collect();
            blocks.insert(block.as_str(), list);
        }
    }

    let full = FullSchema {
        version: env!("CARGO_PKG_VERSION"),
        top_level_blocks: &[
            "provider keycloak { ... }",
            "var <name>: <type> [= <default>]",
            "extern idp <name> : <kind> { ... }",
            "extern scope <alias> [= \"<wire-name>\"]",
            "extern claim <alias> [= \"<wire-name>\"] [{ values... }]",
            "template realm <name> [: bases...] { ... }",
            "template client <name> [: bases...] { ... }",
            "template flow <name>(params...) { ... }",
            "realm \"<name>\" [: templates...] { ... }",
            "moved { from, to }",
            "import { to, id }",
            "hcl { ... }",
        ],
        blocks,
        client_archetypes: CLIENT_ARCHETYPES
            .iter()
            .map(|&(name, doc)| NameDoc { name, doc })
            .collect(),
        idp_kinds: IDP_PROVIDER_KINDS
            .iter()
            .map(|&(name, doc)| NameDoc { name, doc })
            .collect(),
        var_types: VAR_TYPES
            .iter()
            .map(|&(name, doc)| NameDoc { name, doc })
            .collect(),
        claim_value_types: CLAIM_VALUE_TYPES
            .iter()
            .map(|&(name, doc)| NameDoc { name, doc })
            .collect(),
        builtin_scopes: BUILTIN_OIDC_SCOPES
            .iter()
            .map(|&(name, doc)| NameDoc { name, doc })
            .collect(),
        authenticators: AUTHENTICATORS
            .iter()
            .map(|a| AuthEntry {
                dsl: a.dsl_path,
                keycloak_id: a.keycloak_id,
                doc: a.doc,
                params: a
                    .params
                    .iter()
                    .map(|p| AuthParamEntry {
                        name: p.dsl_name,
                        keycloak_key: p.keycloak_key,
                        doc: p.doc,
                    })
                    .collect(),
            })
            .collect(),
        diagnostics: DIAGNOSTIC_CODES
            .iter()
            .map(|d| DiagnosticEntry {
                code: d.code,
                severity: d.severity.to_string(),
                description: d.summary,
            })
            .collect(),
    };

    serde_json::to_value(full).unwrap_or(Value::Null)
}

pub fn render_schema_markdown(block_filter: Option<&str>) -> String {
    let mut out = String::new();

    if let Some(block) = block_filter {
        out.push_str(&format!("# RealmSpec Block `{block}`\n\n"));
        match BlockKind::parse(block).and_then(BlockKind::specs) {
            Some(specs) => {
                for s in specs {
                    let alias_str = if s.aliases.is_empty() {
                        String::new()
                    } else {
                        format!(" (aliases: `{}`)", s.aliases.join("`, `"))
                    };
                    out.push_str(&format!("- `{}`{alias_str}: {}\n", s.canonical, s.doc));
                }
            }
            None => {
                let available: Vec<&str> =
                    BlockKind::DOCUMENTED.iter().map(|b| b.as_str()).collect();
                out.push_str(&format!(
                    "Unknown block `{block}`. Available blocks: `{}`.\n",
                    available.join("`, `")
                ));
            }
        }
        return out;
    }

    out.push_str(&format!(
        "# RealmSpec DSL Schema (v{})\n\n",
        env!("CARGO_PKG_VERSION")
    ));

    out.push_str("## Client Archetypes\n");
    for (name, doc) in CLIENT_ARCHETYPES {
        out.push_str(&format!("- `{name}`: {doc}\n"));
    }

    out.push_str("\n## Identity Provider Kinds\n");
    for (name, doc) in IDP_PROVIDER_KINDS {
        out.push_str(&format!("- `{name}`: {doc}\n"));
    }

    out.push_str("\n## OpenTofu Variable Types\n");
    for (name, doc) in VAR_TYPES {
        out.push_str(&format!("- `{name}`: {doc}\n"));
    }

    out.push_str("\n## Claim Value Types\n");
    for (name, doc) in CLAIM_VALUE_TYPES {
        out.push_str(&format!("- `{name}`: {doc}\n"));
    }

    out.push_str("\n## Block Attributes\n");
    for &block in BlockKind::DOCUMENTED {
        if let Some(specs) = block.specs() {
            out.push_str(&format!("\n### `{block}`\n"));
            for s in specs {
                let alias_str = if s.aliases.is_empty() {
                    String::new()
                } else {
                    format!(" (aliases: `{}`)", s.aliases.join("`, `"))
                };
                out.push_str(&format!("- `{}`{alias_str}: {}\n", s.canonical, s.doc));
            }
        }
    }

    out.push_str("\n## Authenticators (`flow` / `template flow`)\n");
    for a in AUTHENTICATORS {
        out.push_str(&format!(
            "- `{}` (`{}`): {}",
            a.dsl_path, a.keycloak_id, a.doc
        ));
        if !a.params.is_empty() {
            let ps: Vec<String> = a
                .params
                .iter()
                .map(|p| format!("`{}`", p.dsl_name))
                .collect();
            out.push_str(&format!(" Params: {}", ps.join(", ")));
        }
        out.push('\n');
    }

    out.push_str("\n## Built-in OIDC Scopes\n");
    for (s, doc) in BUILTIN_OIDC_SCOPES {
        out.push_str(&format!("- `{s}`: {doc}\n"));
    }

    out.push_str("\n## Diagnostics & Static Lints\n");
    for d in DIAGNOSTIC_CODES {
        out.push_str(&format!(
            "- **{}** ({}): {}\n",
            d.code, d.severity, d.summary
        ));
    }

    out
}

#[cfg(test)]
mod tests {
    use realmspec_codegen_hcl::emit;
    use realmspec_hir::lower;
    use realmspec_source::{DIAGNOSTIC_CODES, DiagnosticBag, SourceDb, filter_diagnostics};
    use realmspec_syntax::parse_file;

    fn assert_markdown_snippets_compile(label: &str, doc: &str, min_snippets: usize) {
        let mut snippets: Vec<(usize, String)> = Vec::new();
        let mut in_block = false;
        let mut start_line = 0;
        let mut buf = String::new();

        for (idx, line) in doc.lines().enumerate() {
            if !in_block {
                if line.trim() == "```realmspec" {
                    in_block = true;
                    start_line = idx + 1;
                    buf.clear();
                }
            } else if line.trim() == "```" {
                in_block = false;
                snippets.push((start_line, buf.clone()));
            } else {
                buf.push_str(line);
                buf.push('\n');
            }
        }

        assert!(
            snippets.len() >= min_snippets,
            "expected >= {min_snippets} runnable realmspec snippets in {label}, found {}",
            snippets.len()
        );

        for (line_no, src) in snippets {
            let mut db = SourceDb::new();
            let fid = db.add_file(format!("{label}:{line_no}"), &src);
            let parsed = parse_file(&db, fid).expect("file exists");
            let mut diags = DiagnosticBag::new();
            diags.extend(parsed.diagnostics);
            let lowered = lower(&[parsed.ast]);
            diags.extend(lowered.diagnostics.items().iter().cloned());
            let diags = filter_diagnostics(&db, diags, &[]);

            assert_eq!(
                diags.error_count(),
                0,
                "{label} snippet at line {line_no} had errors: {:#?}",
                diags.items()
            );
            assert_eq!(
                diags.warning_count(),
                0,
                "{label} snippet at line {line_no} had warnings: {:#?}",
                diags.items()
            );
            let generated = emit(&lowered.program);
            assert!(
                !generated.files.is_empty(),
                "{label} snippet at line {line_no} emitted no files"
            );
        }
    }

    #[test]
    fn all_diagnostic_codes_are_documented_in_diagnostics_book() {
        let doc = include_str!("../../../book/src/diagnostics.md");
        for spec in DIAGNOSTIC_CODES {
            let heading = format!("### {}", spec.code);
            assert!(
                doc.lines().any(|l| l.trim() == heading),
                "diagnostic code `{}` is missing `{heading}` section in book/src/diagnostics.md",
                spec.code
            );
        }
    }

    #[test]
    fn language_doc_examples_compile_with_zero_errors_and_zero_warnings() {
        assert_markdown_snippets_compile(
            "docs/LANGUAGE.md",
            include_str!("../../../docs/LANGUAGE.md"),
            6,
        );
        assert_markdown_snippets_compile("README.md", include_str!("../../../README.md"), 1);
        assert_markdown_snippets_compile(
            "book/src/getting-started.md",
            include_str!("../../../book/src/getting-started.md"),
            1,
        );
        assert_markdown_snippets_compile(
            "book/src/concepts.md",
            include_str!("../../../book/src/concepts.md"),
            1,
        );
        assert_markdown_snippets_compile(
            "book/src/realms-and-clients.md",
            include_str!("../../../book/src/realms-and-clients.md"),
            2,
        );
        assert_markdown_snippets_compile(
            "book/src/flows-and-access-gates.md",
            include_str!("../../../book/src/flows-and-access-gates.md"),
            3,
        );
        assert_markdown_snippets_compile(
            "book/src/federation.md",
            include_str!("../../../book/src/federation.md"),
            3,
        );
        assert_markdown_snippets_compile(
            "book/src/security-and-ops.md",
            include_str!("../../../book/src/security-and-ops.md"),
            3,
        );
        assert_markdown_snippets_compile(
            "book/src/diagnostics.md",
            include_str!("../../../book/src/diagnostics.md"),
            1,
        );
    }
}
