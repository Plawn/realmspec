use realmspec_hir::catalogue::{AUTHENTICATORS, BUILTIN_OIDC_SCOPES, CLIENT_ARCHETYPES};
use realmspec_hir::{DOCUMENTED_BLOCKS, specs_for_block};
use serde_json::{Value, json};

pub const LINTS: &[(&str, &str, &str)] = &[
    (
        "E101",
        "error",
        "Unknown template, mixin, flow template, or client archetype",
    ),
    ("E102", "error", "Duplicate top-level definition"),
    (
        "E103",
        "error",
        "Unresolved reference (`role.*`, `group.*`, `client.*`, `realm.*`, `flow.*`, `var.*`)",
    ),
    (
        "E104",
        "error",
        "Unknown flow authenticator or unknown parameter",
    ),
    (
        "E201",
        "error",
        "Scope declared in both `default_scopes` and `optional_scopes`",
    ),
    (
        "E203",
        "error",
        "Cross-realm IdP references unknown source realm",
    ),
    ("E205", "error", "Audience mapper references unknown client"),
    (
        "E206",
        "error",
        "Unknown OIDC client scope (not built-in and not declared via `client_scope`)",
    ),
    ("E207", "error", "Cyclic composite role inheritance"),
    (
        "W101",
        "warning",
        "Unknown attribute in block (includes Levenshtein typo suggestion)",
    ),
    ("W102", "warning", "Unknown protocol mapper flag or option"),
    ("W202", "warning", "Public client defines a `secret`"),
    (
        "W203",
        "warning",
        "`service_account_roles` set while `service_accounts` is false",
    ),
    (
        "W204",
        "warning",
        "IdP maps users into `realm-management.*` group with `allow_admin_role_mapping = false`",
    ),
    (
        "W205",
        "warning",
        "Realm sets `verify_email = true` without an `smtp` block",
    ),
    (
        "W301",
        "warning",
        "Hardcoded secret/password literal instead of a sensitive `var.*`",
    ),
    (
        "W302",
        "warning",
        "Dangerous global wildcard (`*`, `http://*`, `https://*`) in `redirect` or `origins`",
    ),
    ("W303", "warning", "Realm disables TLS (`ssl = none`)"),
    (
        "W304",
        "warning",
        "Public OIDC client disables PKCE (`pkce = none`)",
    ),
    (
        "W305",
        "warning",
        "Legacy OAuth2 grant enabled (`implicit_flow` or `direct_access_grants`)",
    ),
    (
        "W306",
        "warning",
        "OIDC client enables `standard_flow = true` with an empty `redirect` list",
    ),
    (
        "W307",
        "warning",
        "`smtp` configured without TLS (`ssl = false` and `starttls = false`)",
    ),
    (
        "W308",
        "warning",
        "Inconsistent `tokens` durations (`access > session_idle` or `session_idle > session_max`)",
    ),
    (
        "W309",
        "warning",
        "Self-registration enabled (`registration = true`) without `verify_email = true`",
    ),
    (
        "W310",
        "warning",
        "Confidential client omits `secret` (Keycloak will auto-generate a state-only secret)",
    ),
    (
        "W401",
        "warning",
        "Variable `var` declared but never referenced",
    ),
    (
        "W402",
        "warning",
        "`client_scope` or `flow` declared but never referenced",
    ),
    (
        "I204",
        "info",
        "Auto-enabled `allowAdminRoleMapping = \"true\"` on IdP granting `realm-management.*`",
    ),
];

pub fn build_schema_json(block_filter: Option<&str>) -> Value {
    if let Some(block) = block_filter {
        let attrs = specs_for_block(block).map(|specs| {
            specs
                .iter()
                .map(|s| {
                    json!({
                        "name": s.canonical,
                        "aliases": s.aliases,
                        "doc": s.doc,
                    })
                })
                .collect::<Vec<_>>()
        });
        return json!({
            "version": env!("CARGO_PKG_VERSION"),
            "block": block,
            "found": attrs.is_some(),
            "attributes": attrs.unwrap_or_default(),
        });
    }

    let mut block_attrs = serde_json::Map::new();
    for &block in DOCUMENTED_BLOCKS {
        if let Some(specs) = specs_for_block(block) {
            let list: Vec<Value> = specs
                .iter()
                .map(|s| {
                    json!({
                        "name": s.canonical,
                        "aliases": s.aliases,
                        "doc": s.doc,
                    })
                })
                .collect();
            block_attrs.insert(block.to_string(), Value::Array(list));
        }
    }

    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "top_level_blocks": [
            "provider keycloak { ... }",
            "var \"<name>\" { type, default, sensitive, description }",
            "template realm <name> { ... }",
            "mixin client <name> { ... }",
            "flow template <name>(params...) { ... }",
            "realm \"<name>\" [: templates...] { ... }",
            "moved { from, to }",
            "import { to, id }",
            "hcl [in realm.<name>] { ... }"
        ],
        "blocks": block_attrs,
        "client_archetypes": CLIENT_ARCHETYPES.iter().map(|(k, d)| json!({ "name": k, "doc": d })).collect::<Vec<_>>(),
        "builtin_scopes": BUILTIN_OIDC_SCOPES.iter().map(|(k, d)| json!({ "name": k, "doc": d })).collect::<Vec<_>>(),
        "authenticators": AUTHENTICATORS.iter().map(|a| json!({
            "dsl": a.dsl_path,
            "keycloak_id": a.keycloak_id,
            "doc": a.doc,
            "params": a.params.iter().map(|p| json!({
                "name": p.dsl_name,
                "keycloak_key": p.keycloak_key,
                "doc": p.doc
            })).collect::<Vec<_>>()
        })).collect::<Vec<_>>(),
        "lints": LINTS.iter().map(|(c, s, m)| json!({ "code": c, "severity": s, "description": m })).collect::<Vec<_>>()
    })
}

pub fn render_schema_markdown(block_filter: Option<&str>) -> String {
    let mut out = String::new();

    if let Some(block) = block_filter {
        out.push_str(&format!("# RealmSpec Block `{block}`\n\n"));
        match specs_for_block(block) {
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
                out.push_str(&format!(
                    "Unknown block `{block}`. Available blocks: `{}`.\n",
                    DOCUMENTED_BLOCKS.join("`, `")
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

    out.push_str("\n## Block Attributes\n");
    for &block in DOCUMENTED_BLOCKS {
        if let Some(specs) = specs_for_block(block) {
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

    out.push_str("\n## Authenticators (`flow` / `flow template`)\n");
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
        out.push_str(&format!("- `\"{s}\"`: {doc}\n"));
    }

    out.push_str("\n## Static Lints\n");
    for (code, sev, desc) in LINTS {
        out.push_str(&format!("- **{code}** ({sev}): {desc}\n"));
    }

    out
}

#[cfg(test)]
mod tests {
    use realmspec_codegen_hcl::emit;
    use realmspec_hir::lower;
    use realmspec_source::{DiagnosticBag, SourceDb, filter_diagnostics};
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
