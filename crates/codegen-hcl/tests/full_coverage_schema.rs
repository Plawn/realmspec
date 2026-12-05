use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use realmspec_codegen_hcl::emit;
use realmspec_hir::lower;
use realmspec_source::SourceDb;
use realmspec_syntax::{format_source, parse_file};
use serde_json::Value;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

/// Every `keycloak_*` resource type that `crates/codegen-hcl` can emit.
/// Keeping this in sync with the source files ensures adding a new resource to
/// `codegen-hcl` requires covering it in `tests/fixtures/full_coverage/main.realm`.
const ALL_EMITTED_RESOURCES: &[&str] = &[
    "keycloak_authentication_bindings",
    "keycloak_authentication_execution",
    "keycloak_authentication_execution_config",
    "keycloak_authentication_flow",
    "keycloak_authentication_subflow",
    "keycloak_custom_identity_provider_mapper",
    "keycloak_default_groups",
    "keycloak_default_roles",
    "keycloak_generic_role_mapper",
    "keycloak_group",
    "keycloak_group_roles",
    "keycloak_ldap_group_mapper",
    "keycloak_ldap_user_attribute_mapper",
    "keycloak_ldap_user_federation",
    "keycloak_oidc_github_identity_provider",
    "keycloak_oidc_google_identity_provider",
    "keycloak_oidc_identity_provider",
    "keycloak_openid_audience_protocol_mapper",
    "keycloak_openid_client",
    "keycloak_openid_client_authorization_permission",
    "keycloak_openid_client_authorization_resource",
    "keycloak_openid_client_authorization_scope",
    "keycloak_openid_client_default_scopes",
    "keycloak_openid_client_optional_scopes",
    "keycloak_openid_client_role_policy",
    "keycloak_openid_client_scope",
    "keycloak_openid_client_service_account_realm_role",
    "keycloak_openid_client_service_account_role",
    "keycloak_openid_group_membership_protocol_mapper",
    "keycloak_openid_hardcoded_claim_protocol_mapper",
    "keycloak_openid_user_attribute_protocol_mapper",
    "keycloak_openid_user_client_role_protocol_mapper",
    "keycloak_openid_user_property_protocol_mapper",
    "keycloak_openid_user_realm_role_protocol_mapper",
    "keycloak_organization",
    "keycloak_realm",
    "keycloak_realm_events",
    "keycloak_realm_localization",
    "keycloak_realm_user_profile",
    "keycloak_required_action",
    "keycloak_role",
    "keycloak_saml_client",
    "keycloak_saml_identity_provider",
    "keycloak_user",
    "keycloak_user_groups",
    "keycloak_user_roles",
];

const ALL_EMITTED_DATA_SOURCES: &[&str] = &["keycloak_openid_client", "keycloak_role"];

/// Minimal structural representation of an emitted HCL block (`resource`/`data`/nested block).
#[derive(Debug)]
struct HclBlock {
    kind: String,
    labels: Vec<String>,
    attrs: BTreeSet<String>,
    blocks: Vec<HclBlock>,
}

/// Parse top-level `resource` and `data` blocks from RealmSpec-emitted deterministic HCL.
fn parse_hcl_top_blocks(src: &str) -> Vec<HclBlock> {
    let lines: Vec<&str> = src.lines().collect();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < lines.len() {
        let trimmed = lines[i].trim();
        if let Some(rest) = trimmed.strip_prefix("resource ") {
            if let Some((labels, blk, next_i)) = parse_labeled_block(&lines, i, "resource", rest) {
                let mut blk = blk;
                blk.labels = labels;
                out.push(blk);
                i = next_i;
                continue;
            }
        } else if let Some(rest) = trimmed.strip_prefix("data ") {
            if let Some((labels, blk, next_i)) = parse_labeled_block(&lines, i, "data", rest) {
                let mut blk = blk;
                blk.labels = labels;
                out.push(blk);
                i = next_i;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn parse_labeled_block(
    lines: &[&str],
    start: usize,
    kind: &str,
    rest: &str,
) -> Option<(Vec<String>, HclBlock, usize)> {
    let before_brace = rest.strip_suffix('{')?.trim();
    let labels = extract_quoted_labels(before_brace);
    let (attrs, blocks, next_i) = parse_block_body(lines, start + 1);
    Some((
        labels,
        HclBlock {
            kind: kind.to_string(),
            labels: Vec::new(),
            attrs,
            blocks,
        },
        next_i,
    ))
}

fn extract_quoted_labels(s: &str) -> Vec<String> {
    let mut labels = Vec::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '"' {
            let mut val = String::new();
            for ch in chars.by_ref() {
                if ch == '"' {
                    break;
                }
                val.push(ch);
            }
            labels.push(val);
        }
    }
    labels
}

fn parse_block_body(lines: &[&str], mut i: usize) -> (BTreeSet<String>, Vec<HclBlock>, usize) {
    let mut attrs = BTreeSet::new();
    let mut blocks = Vec::new();

    while i < lines.len() {
        let trimmed = lines[i].trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            i += 1;
            continue;
        }
        if trimmed == "}" {
            return (attrs, blocks, i + 1);
        }

        // Attribute assignment: `key = ...` (possibly multi-line `[` or `{` map value)
        if let Some((lhs, rhs)) = split_top_level_eq(trimmed) {
            let key = lhs.trim().trim_matches('"').to_string();
            attrs.insert(key);
            let rhs = rhs.trim();
            if rhs.ends_with('[') || rhs.ends_with('{') {
                let (open, close) = if rhs.ends_with('[') {
                    ('[', ']')
                } else {
                    ('{', '}')
                };
                let mut depth = 1usize;
                i += 1;
                while i < lines.len() && depth > 0 {
                    for ch in strip_hcl_strings(lines[i]).chars() {
                        if ch == open {
                            depth += 1;
                        } else if ch == close {
                            depth = depth.saturating_sub(1);
                        }
                    }
                    i += 1;
                }
                continue;
            }
            i += 1;
            continue;
        }

        // Nested block: `block_type {` or `dynamic "block_type" {`
        if let Some(header) = trimmed.strip_suffix('{') {
            let header = header.trim();
            if let Some(rest) = header.strip_prefix("dynamic ") {
                let labels = extract_quoted_labels(rest);
                let (sub_attrs, sub_blocks, next_i) = parse_block_body(lines, i + 1);
                blocks.push(HclBlock {
                    kind: "dynamic".to_string(),
                    labels,
                    attrs: sub_attrs,
                    blocks: sub_blocks,
                });
                i = next_i;
                continue;
            }
            let kind = header.split_whitespace().next().unwrap_or("").to_string();
            let labels = extract_quoted_labels(header);
            let (sub_attrs, sub_blocks, next_i) = parse_block_body(lines, i + 1);
            blocks.push(HclBlock {
                kind,
                labels,
                attrs: sub_attrs,
                blocks: sub_blocks,
            });
            i = next_i;
            continue;
        }

        i += 1;
    }

    (attrs, blocks, i)
}

fn split_top_level_eq(line: &str) -> Option<(&str, &str)> {
    let mut in_str = false;
    let mut escaped = false;
    let bytes = line.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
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
        if !in_str && b == b'=' {
            // Avoid matching `==` or `!=`
            let prev = idx.checked_sub(1).map(|p| bytes[p]);
            let next = bytes.get(idx + 1).copied();
            if prev != Some(b'!') && prev != Some(b'=') && next != Some(b'=') {
                return Some((&line[..idx], &line[idx + 1..]));
            }
        }
    }
    None
}

fn strip_hcl_strings(line: &str) -> String {
    let mut out = String::new();
    let mut in_str = false;
    let mut escaped = false;
    for ch in line.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_str {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_str = !in_str;
            continue;
        }
        if !in_str {
            out.push(ch);
        }
    }
    out
}

fn validate_block_against_schema(
    ctx: &str,
    block: &HclBlock,
    schema: &Value,
    allow_meta_args: bool,
) -> Vec<String> {
    let mut errors = Vec::new();
    let schema_attrs = schema["attributes"].as_object();
    let schema_blocks = schema["block_types"].as_object();

    const META_ARGS: &[&str] = &["count", "for_each", "depends_on", "provider"];
    const META_BLOCKS: &[&str] = &["lifecycle", "provisioner"];

    for attr in &block.attrs {
        if allow_meta_args && META_ARGS.contains(&attr.as_str()) {
            continue;
        }
        match schema_attrs.and_then(|m| m.get(attr)) {
            None => errors.push(format!("{ctx}: unknown attribute `{attr}`")),
            Some(spec) => {
                if spec["read_only"].as_bool() == Some(true) {
                    errors.push(format!("{ctx}: attribute `{attr}` is read-only/computed"));
                }
            }
        }
    }

    if let Some(attrs_map) = schema_attrs {
        for (req_name, spec) in attrs_map {
            if spec["required"].as_bool() == Some(true) && !block.attrs.contains(req_name) {
                errors.push(format!("{ctx}: missing required attribute `{req_name}`"));
            }
        }
    }

    let mut present_block_types = BTreeSet::new();
    for sub in &block.blocks {
        if allow_meta_args && META_BLOCKS.contains(&sub.kind.as_str()) {
            continue;
        }
        if sub.kind == "dynamic" {
            let Some(dyn_name) = sub.labels.first() else {
                errors.push(format!("{ctx}: `dynamic` block without label"));
                continue;
            };
            present_block_types.insert(dyn_name.clone());
            match schema_blocks.and_then(|m| m.get(dyn_name)) {
                None => errors.push(format!("{ctx}: unknown dynamic block `{dyn_name}`")),
                Some(sub_schema) => {
                    if let Some(content) = sub.blocks.iter().find(|b| b.kind == "content") {
                        errors.extend(validate_block_against_schema(
                            &format!("{ctx}.dynamic({dyn_name})"),
                            content,
                            sub_schema,
                            false,
                        ));
                    }
                }
            }
            continue;
        }

        present_block_types.insert(sub.kind.clone());
        match schema_blocks.and_then(|m| m.get(&sub.kind)) {
            None => errors.push(format!("{ctx}: unknown nested block `{}`", sub.kind)),
            Some(sub_schema) => {
                errors.extend(validate_block_against_schema(
                    &format!("{ctx}.{}", sub.kind),
                    sub,
                    sub_schema,
                    false,
                ));
            }
        }
    }

    if let Some(blocks_map) = schema_blocks {
        for (req_blk, spec) in blocks_map {
            if spec["required"].as_bool() == Some(true) && !present_block_types.contains(req_blk) {
                errors.push(format!("{ctx}: missing required nested block `{req_blk}`"));
            }
        }
    }

    errors
}

fn validate_files_against_provider_schema(
    files: &BTreeMap<String, String>,
    schema: &Value,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let res_schemas = schema["resource_schemas"].as_object().unwrap();
    let data_schemas = schema["data_source_schemas"].as_object().unwrap();

    let mut seen_resources = BTreeSet::new();
    let mut seen_data = BTreeSet::new();
    let mut errors = Vec::new();

    for (filename, content) in files {
        for blk in parse_hcl_top_blocks(content) {
            let tf_type = blk.labels.first().cloned().unwrap_or_default();
            let tf_name = blk.labels.get(1).cloned().unwrap_or_default();
            let ctx = format!("{filename}: {} \"{tf_type}\" \"{tf_name}\"", blk.kind);

            match blk.kind.as_str() {
                "resource" => {
                    seen_resources.insert(tf_type.clone());
                    match res_schemas.get(&tf_type) {
                        None => errors.push(format!("{ctx}: unknown provider resource type")),
                        Some(rschema) => {
                            errors.extend(validate_block_against_schema(&ctx, &blk, rschema, true));
                        }
                    }
                }
                "data" => {
                    seen_data.insert(tf_type.clone());
                    match data_schemas.get(&tf_type) {
                        None => errors.push(format!("{ctx}: unknown provider data source type")),
                        Some(dschema) => {
                            errors.extend(validate_block_against_schema(&ctx, &blk, dschema, true));
                        }
                    }
                }
                _ => {}
            }
        }
    }

    assert!(
        errors.is_empty(),
        "Provider schema compliance violations:\n{}",
        errors.join("\n")
    );

    (seen_resources, seen_data)
}

#[test]
fn full_coverage_emits_all_46_resources_and_passes_provider_schema() {
    let root = repo_root();
    let fixture_path = root
        .join("tests")
        .join("fixtures")
        .join("full_coverage")
        .join("main.realm");
    let src = fs::read_to_string(&fixture_path).expect("full_coverage fixture must exist");

    // 1. Formatter idempotence on the full-coverage fixture
    let formatted = format_source(&src);
    assert_eq!(
        formatted,
        format_source(&formatted),
        "formatter must be idempotent on full_coverage/main.realm"
    );

    // 2. Parse + lower with 0 errors, 0 warnings, 0 unresolved symbol refs
    let mut db = SourceDb::new();
    let fid = db.add_file(&fixture_path, src);
    let parsed = parse_file(&db, fid).unwrap();
    assert!(
        parsed.diagnostics.is_empty(),
        "parse errors: {:?}",
        parsed.diagnostics
    );

    let lowered = lower(&[parsed.ast]);
    assert!(
        !lowered.diagnostics.has_errors(),
        "hir errors: {:?}",
        lowered.diagnostics.items()
    );
    assert_eq!(
        lowered.diagnostics.warning_count(),
        0,
        "unexpected warnings: {:?}",
        lowered.diagnostics.items()
    );
    assert!(
        lowered.program.symbols.unresolved_refs().is_empty(),
        "dangling refs: {:?}",
        lowered.program.symbols.unresolved_refs()
    );

    // 3. Deterministic HCL emission
    let gen1 = emit(&lowered.program);
    let gen2 = emit(&lowered.program);
    assert_eq!(gen1.files, gen2.files, "HCL emission must be deterministic");

    // 4. Validate every emitted resource & data block against keycloak/keycloak provider schema
    let schema_path = root
        .join("tests")
        .join("fixtures")
        .join("keycloak-provider-schema.json");
    let schema: Value = serde_json::from_str(&fs::read_to_string(&schema_path).unwrap()).unwrap();

    let (seen_resources, seen_data) = validate_files_against_provider_schema(&gen1.files, &schema);

    let expected_resources: BTreeSet<String> = ALL_EMITTED_RESOURCES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let expected_data: BTreeSet<String> = ALL_EMITTED_DATA_SOURCES
        .iter()
        .map(|s| (*s).to_string())
        .collect();

    assert_eq!(
        seen_resources, expected_resources,
        "full_coverage fixture must exercise every emitted keycloak_* resource type"
    );
    assert_eq!(
        seen_data, expected_data,
        "full_coverage fixture must exercise every emitted keycloak_* data source"
    );

    // 5. Cross-check ALL_EMITTED_RESOURCES against crates/codegen-hcl/src/*.rs
    //    so adding a new resource to codegen-hcl cannot silently escape schema testing.
    let src_dir = root.join("crates").join("codegen-hcl").join("src");
    let mut codegen_types = BTreeSet::new();
    for entry in fs::read_dir(&src_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) != Some("rs")
            || path.file_name().and_then(|s| s.to_str()) == Some("tests.rs")
        {
            continue;
        }
        let body = fs::read_to_string(&path).unwrap();
        let mut cursor = body.as_str();
        while let Some(pos) = cursor.find("\"keycloak_") {
            let after = &cursor[pos + 1..];
            if let Some(end) = after.find('"') {
                let candidate = &after[..end];
                if candidate
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                {
                    codegen_types.insert(candidate.to_string());
                }
                cursor = &after[end + 1..];
            } else {
                break;
            }
        }
    }
    let all_tested: BTreeSet<String> = expected_resources.union(&expected_data).cloned().collect();
    let missing_from_test: Vec<&String> = codegen_types.difference(&all_tested).collect();
    assert!(
        missing_from_test.is_empty(),
        "codegen-hcl emits keycloak_* types not covered by full_coverage: {missing_from_test:?}"
    );
}

#[test]
fn baseline_generated_files_pass_provider_schema() {
    let root = repo_root();
    let schema_path = root
        .join("tests")
        .join("fixtures")
        .join("keycloak-provider-schema.json");
    let schema: Value = serde_json::from_str(&fs::read_to_string(&schema_path).unwrap()).unwrap();

    let gen_dir = root.join("baseline").join("generated");
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(&gen_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) == Some("tf") {
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            files.insert(name, fs::read_to_string(&path).unwrap());
        }
    }
    assert!(files.len() >= 5);
    let (seen_resources, _) = validate_files_against_provider_schema(&files, &schema);
    assert!(seen_resources.len() >= 16);
}
