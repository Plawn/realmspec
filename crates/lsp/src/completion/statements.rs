//! Header, clause, and statement completions (`:`, `idp from`, flow steps, `map`, `claim`, `gate`).

use std::collections::BTreeSet;

use realmspec_hir::catalogue::{
    AUTHENTICATORS, CLIENT_ARCHETYPES, IDP_PROVIDER_KINDS, STANDARD_OIDC_CLAIMS, VAR_TYPES,
};
use realmspec_hir::{BlockKind, SymbolKind};

use super::paths::{authenticator_snippet, client_kind_label, format_authenticator_doc};
use super::{CompletionEnv, CompletionList};
use crate::protocol::CompletionItemKind;

/// Complete headers, compound keywords, flow steps, `map`, `claim`, `idp from`, and `gate` clauses.
/// Returns `true` if the cursor position belongs to a header/statement clause and was handled.
pub(crate) fn complete_statement_or_header(
    env: &CompletionEnv<'_>,
    out: &mut CompletionList,
) -> bool {
    let trimmed = env.ctx.prefix_before_partial.trim();

    // 1. Colon / comma base-type lists (`var x: `, `client "x" : spa, `, `realm "x" : `, `extern idp x : `)
    if !trimmed.contains('{')
        && !trimmed.contains('=')
        && (trimmed.ends_with(':') || trimmed.ends_with(','))
        && complete_colon_header(env, trimmed, out)
    {
        return true;
    }

    // 1b. `var <name>: <type> = <cursor>` -> literal default completions (never `var.*` refs)
    if trimmed.starts_with("var ") && trimmed.ends_with('=') {
        complete_var_default(trimmed, out);
        return true;
    }

    // 1c. `extern scope/claim <alias> = <cursor>` or `scope/claim <alias> = <cursor>` in `extern idp`
    if (trimmed.starts_with("extern scope ")
        || trimmed.starts_with("extern claim ")
        || (env.effective_block == Some(BlockKind::ExternIdp)
            && (trimmed.starts_with("scope ") || trimmed.starts_with("claim "))))
        && trimmed.ends_with('=')
    {
        return true;
    }

    // 2. `idp from <cursor>`
    if trimmed.starts_with("idp ") && trimmed.ends_with("from") {
        complete_idp_from(env, out);
        return true;
    }

    // 3. Top-level compound keywords (`template <cursor>`, `extern <cursor>`, `provider <cursor>`)
    if env.effective_block.is_none() && complete_top_level_compound(trimmed, out) {
        return true;
    }

    // 4. Inside `flow` / `subflow`: after `required ` / `alternative ` / `conditional ` / `disabled `
    if matches!(
        env.effective_block,
        Some(BlockKind::Flow | BlockKind::Subflow)
    ) && matches!(
        trimmed,
        "required" | "alternative" | "conditional" | "disabled"
    ) {
        complete_flow_step(trimmed, out);
        return true;
    }

    // 5. After `claim ` -> offer deduplicated OIDC / extern claims
    if ends_with_word(trimmed, "claim") {
        complete_claim_symbols(env, out);
        return true;
    }

    // 6. Inside `client` / `template_client` / `client_scope`: `map ...` statement
    if matches!(
        env.effective_block,
        Some(BlockKind::Client | BlockKind::TemplateClient | BlockKind::ClientScope)
    ) && (trimmed == "map" || trimmed.starts_with("map "))
    {
        complete_client_map_clause(trimmed, out);
        return true;
    }

    // 7. Inside `idp` / `saml_idp`: `map ...` statement
    if matches!(
        env.effective_block,
        Some(BlockKind::Idp | BlockKind::SamlIdp)
    ) && (trimmed == "map" || trimmed.starts_with("map "))
    {
        complete_idp_map_clause(env, trimmed, out);
        return true;
    }

    // 8. Inside `access_gate`: `gate ...` statement
    if env.effective_block == Some(BlockKind::AccessGate)
        && (trimmed == "gate" || trimmed.starts_with("gate "))
    {
        complete_gate_clause(env, trimmed, out);
        return true;
    }

    // 9. Suppress garbage completions when the user is mid-header (e.g. `realm "demo" `, `client "app" `)
    if is_incomplete_block_or_decl_header(trimmed) {
        if trimmed.starts_with("idp ") && !trimmed.contains("from") && !trimmed.contains(':') {
            out.add(
                "from",
                CompletionItemKind::KEYWORD,
                0,
                Some("Consume an `extern idp` or intra-instance `realm.<name>`".into()),
                None,
                Some("from ".into()),
                true,
            );
        }
        return true;
    }

    false
}

fn complete_var_default(trimmed: &str, out: &mut CompletionList) {
    let before_eq = trimmed.trim_end_matches('=').trim();
    if let Some((_, ty)) = before_eq.split_once(':') {
        match ty.trim() {
            "bool" => {
                for &b in &["true", "false"] {
                    out.simple(
                        b,
                        CompletionItemKind::VALUE,
                        0,
                        Some("bool default".into()),
                        None,
                    );
                }
            }
            "duration" => {
                for &(dur, doc) in &[
                    ("5m", "5 minutes"),
                    ("15m", "15 minutes"),
                    ("14d", "14 days"),
                    ("60d", "60 days"),
                ] {
                    out.simple(
                        dur,
                        CompletionItemKind::VALUE,
                        0,
                        Some("duration default".into()),
                        Some(doc.into()),
                    );
                }
            }
            _ => {}
        }
    }
}

fn complete_top_level_compound(trimmed: &str, out: &mut CompletionList) -> bool {
    match trimmed {
        "template" => {
            out.snippet(
                "realm",
                CompletionItemKind::KEYWORD,
                0,
                Some("Reusable realm template".into()),
                Some("Declare a reusable realm template (`template realm <name> { ... }`).".into()),
                "realm ${1:standard} {\n  $0\n}",
            );
            out.snippet(
                "client",
                CompletionItemKind::KEYWORD,
                0,
                Some("Reusable client template".into()),
                Some(
                    "Declare a reusable client template (`template client <name> { ... }`).".into(),
                ),
                "client ${1:name} {\n  $0\n}",
            );
            out.snippet(
                "flow",
                CompletionItemKind::KEYWORD,
                0,
                Some("Parameterized authentication flow template".into()),
                Some(
                    "Declare a reusable flow template (`template flow <name>(params...) { ... }`)."
                        .into(),
                ),
                "flow ${1:gated}(${2:required_role, label}) {\n  $0\n}",
            );
            true
        }
        "extern" => {
            out.snippet(
                "idp",
                CompletionItemKind::KEYWORD,
                0,
                Some("External Identity Provider contract".into()),
                Some(
                    "Declare a reusable external IdP contract (`extern idp <name> : <kind> { ... }`)."
                        .into(),
                ),
                "idp ${1:name} : ${2|oidc,keycloak_oidc,github,google,gitlab,microsoft,saml|} {\n  $0\n}",
            );
            out.snippet(
                "scope",
                CompletionItemKind::KEYWORD,
                0,
                Some("External OIDC scope alias".into()),
                Some(
                    "Declare an external OIDC scope symbol (`extern scope <alias> = \"<wire>\"`)."
                        .into(),
                ),
                "scope ${1:alias} = \"${2:wire:name}\"",
            );
            out.snippet(
                "claim",
                CompletionItemKind::KEYWORD,
                0,
                Some("External JWT claim alias".into()),
                Some(
                    "Declare an external JWT claim symbol (`extern claim <alias> = \"<wire>\"`)."
                        .into(),
                ),
                "claim ${1:alias} = \"${2:https://example.com/claim}\"",
            );
            true
        }
        "provider" => {
            out.add(
                "keycloak",
                CompletionItemKind::KEYWORD,
                0,
                Some("Keycloak OpenTofu provider".into()),
                Some("Configure `provider keycloak { ... }`.".into()),
                Some(
                    "keycloak {\n  required_version = \">= 1.11\"\n  version          = \"~> 5.10\"\n  url              = ${1:var.keycloak_url}\n  realm            = \"master\"\n  client_id        = \"admin-cli\"\n  username         = ${2:var.admin_username}\n  password         = ${3:var.admin_password}\n}"
                        .into(),
                ),
                true,
            );
            true
        }
        _ => false,
    }
}

fn complete_flow_step(requirement: &str, out: &mut CompletionList) {
    out.snippet(
        "subflow",
        CompletionItemKind::KEYWORD,
        0,
        Some("Nested authentication subflow".into()),
        Some("Group steps into a nested authentication subflow.".into()),
        "subflow \"${1:name}\" {\n  $0\n}",
    );
    for spec in AUTHENTICATORS {
        let prefer_cond = requirement == "conditional" && spec.dsl_path.starts_with("cond.");
        let tier = if prefer_cond { 0 } else { 1 };
        out.add(
            spec.dsl_path,
            CompletionItemKind::FUNCTION,
            tier,
            Some(format!("Keycloak `{}`", spec.keycloak_id)),
            Some(format_authenticator_doc(spec)),
            authenticator_snippet(spec.dsl_path, spec),
            false,
        );
    }
    out.simple(
        "raw.",
        CompletionItemKind::KEYWORD,
        2,
        Some("Raw Keycloak authenticator ID".into()),
        Some(
            "Reference any Keycloak authenticator directly (`raw.<authenticator-id>(...)`).".into(),
        ),
    );
}

fn complete_client_map_clause(trimmed: &str, out: &mut CompletionList) {
    if trimmed == "map" {
        let sources: &[(&str, &str, &str, &str)] = &[
            (
                "realm_roles",
                "Realm role mapper",
                "Emit user's realm roles into a JWT claim.",
                "realm_roles -> claim ${1:roles} (${2:id, access, userinfo})",
            ),
            (
                "client_roles",
                "Client role mapper",
                "Emit user's client-scoped roles into a JWT claim.",
                "client_roles -> claim ${1:roles} (client = client.${2:id}, ${3:access})",
            ),
            (
                "groups",
                "Group membership mapper",
                "Emit user's group memberships into a JWT claim.",
                "groups -> claim ${1:groups} (full_path = ${2|false,true|}, ${3:id, access})",
            ),
            (
                "user_attribute",
                "User attribute mapper",
                "Emit a custom Keycloak user attribute into a JWT claim.",
                "user_attribute \"${1:attr}\" -> claim ${2:claim} (${3:id, access, userinfo})",
            ),
            (
                "user_property",
                "User property mapper",
                "Emit a built-in Keycloak user property (`email`, `username`, `firstName`, `lastName`) into a JWT claim.",
                "user_property \"${1:email}\" -> claim ${2:email} (${3:id, access, userinfo})",
            ),
            (
                "hardcoded",
                "Hardcoded claim mapper",
                "Emit a static constant value into a JWT claim.",
                "hardcoded \"${1:value}\" -> claim ${2:claim} (${3:access})",
            ),
        ];
        for &(label, detail, doc, snip) in sources {
            out.snippet(
                label,
                CompletionItemKind::KEYWORD,
                0,
                Some(detail.into()),
                Some(doc.into()),
                snip,
            );
        }
        return;
    }
    if trimmed.ends_with("->") {
        out.add(
            "claim",
            CompletionItemKind::KEYWORD,
            0,
            Some("Target JWT claim".into()),
            Some("Specify the target JWT claim symbol (`-> claim <symbol>`).".into()),
            Some("claim ${1:roles} (${2:id, access, userinfo})".into()),
            true,
        );
        return;
    }
    if !trimmed.contains("->") {
        out.add(
            "->",
            CompletionItemKind::KEYWORD,
            0,
            Some("Map source to target JWT claim".into()),
            None,
            Some("-> claim ${1:name} (${2:id, access, userinfo})".into()),
            true,
        );
    }
}

fn complete_idp_map_clause(env: &CompletionEnv<'_>, trimmed: &str, out: &mut CompletionList) {
    if trimmed == "map" {
        out.snippet(
            "claim",
            CompletionItemKind::KEYWORD,
            0,
            Some("Map an upstream JWT claim to a role or group".into()),
            Some("Example: `map claim roles == roles.admin -> role.admin (sync = force)`".into()),
            "claim ${1:roles} == ${2:value} -> ${3:role.admin} (sync = ${4|force,import,legacy|})",
        );
        if let Some(src_realm) = env.ctx.enclosing_idp_realm_source.as_deref()
            && let Some(r) = env.program.realms.get(src_realm)
        {
            for g in r.groups.values() {
                let dotted = g.path.replace('/', ".");
                let path = format!("realm.{src_realm}.group.{dotted}");
                out.snippet(
                    path.clone(),
                    CompletionItemKind::STRUCT,
                    0,
                    Some(format!("group `/{}` in source realm `{src_realm}`", g.path)),
                    None,
                    format!("{path} -> group.${{1:target}} (sync = ${{2|force,import,legacy|}})"),
                );
            }
        }
        if let Some(ext_name) = env.ctx.enclosing_idp_extern_source.as_deref()
            && let Some(ext) = env.program.extern_idps.get(ext_name)
        {
            for gp in ext.groups.keys() {
                let dotted = gp.replace('/', ".");
                let path = format!("extern.idp.{ext_name}.group.{dotted}");
                out.snippet(
                    path.clone(),
                    CompletionItemKind::STRUCT,
                    0,
                    Some(format!("group `/{gp}` in `extern idp {ext_name}`")),
                    None,
                    format!("{path} -> group.${{1:target}} (sync = ${{2|force,import,legacy|}})"),
                );
            }
        }
        return;
    }
    if trimmed.ends_with("==") {
        complete_idp_claim_equality_rhs(env, trimmed, out);
        return;
    }
    if trimmed.ends_with("->") {
        for r in &env.target_realms {
            for g in r.groups.values() {
                let dotted = g.path.replace('/', ".");
                out.snippet(
                    format!("group.{dotted}"),
                    CompletionItemKind::STRUCT,
                    0,
                    Some(format!("group `/{}` in `{}`", g.path, r.name)),
                    None,
                    format!("group.{dotted} (sync = ${{1|force,import,legacy|}})"),
                );
            }
            for role in r.roles.values() {
                out.snippet(
                    format!("role.{}", role.name),
                    CompletionItemKind::ENUM_MEMBER,
                    1,
                    Some(format!("realm `{}` role", r.name)),
                    role.description.clone(),
                    format!("role.{} (sync = ${{1|force,import,legacy|}})", role.name),
                );
            }
        }
        return;
    }
    if trimmed.starts_with("map claim ") && !trimmed.contains("==") && !trimmed.contains("->") {
        out.add(
            "==",
            CompletionItemKind::KEYWORD,
            0,
            Some("Match claim value".into()),
            None,
            Some("== ${1:value} -> ${2:role.admin} (sync = ${3|force,import,legacy|})".into()),
            true,
        );
        return;
    }
    if !trimmed.contains("->") {
        out.add(
            "->",
            CompletionItemKind::KEYWORD,
            0,
            Some("Map to target realm role or group".into()),
            None,
            Some("-> ${1:group.admins} (sync = ${2|force,import,legacy|})".into()),
            true,
        );
        return;
    }
    if !trimmed.contains('(') {
        out.snippet(
            "(sync = force)",
            CompletionItemKind::SNIPPET,
            0,
            Some("IdP mapper sync option".into()),
            Some("Configure synchronization mode for this IdP mapper.".into()),
            "(sync = ${1|force,import,legacy|})",
        );
    }
}

fn complete_gate_clause(env: &CompletionEnv<'_>, trimmed: &str, out: &mut CompletionList) {
    if trimmed == "gate" {
        for r in &env.target_realms {
            for c in r.clients.values() {
                let kind_label = client_kind_label(c.is_broker, c.public);
                out.snippet(
                    format!("client.{}", c.id),
                    CompletionItemKind::CLASS,
                    0,
                    Some(format!("{kind_label} client in `{}`", r.name)),
                    c.name.clone(),
                    format!("client.{} as \"${{1:{}}}\"", c.id, c.id),
                );
            }
        }
        return;
    }
    if trimmed.starts_with("gate client.") && !trimmed.contains(" as ") {
        out.add(
            "as",
            CompletionItemKind::KEYWORD,
            0,
            Some("Gate app slug".into()),
            Some(
                "Define the access-gate slug (`as \"<app>\"`, generating `role.access-<app>` and `group.apps.<app>`)."
                    .into(),
            ),
            Some("as \"${1:app}\"".into()),
            true,
        );
        return;
    }
    if trimmed.contains(" as \"") && !trimmed.contains(" label ") {
        out.snippet(
            "label",
            CompletionItemKind::KEYWORD,
            0,
            Some("Optional human-readable label".into()),
            Some("Optional display label passed to the flow template (`label \"My App\"`).".into()),
            "label \"${1:App Name}\"",
        );
    }
}

fn complete_colon_header(env: &CompletionEnv<'_>, trimmed: &str, out: &mut CompletionList) -> bool {
    let Some((before_colon, after_colon)) = trimmed.split_once(':') else {
        return false;
    };
    let head = before_colon.trim();

    if head.starts_with("var ") {
        for &(ty, doc) in VAR_TYPES {
            let (label, snippet) = match ty {
                "map" => (
                    "map(secret)".into(),
                    Some("map(${1|secret,string,number,bool|})".into()),
                ),
                "list" => (
                    "list(string)".into(),
                    Some("list(${1|string,number,bool,secret|})".into()),
                ),
                "set" => (
                    "set(string)".into(),
                    Some("set(${1|string,number,bool|})".into()),
                ),
                "object" => (
                    "object({ key = string })".into(),
                    Some("object({ ${1:key} = ${2:string} })".into()),
                ),
                "tuple" => (
                    "tuple([string, number])".into(),
                    Some("tuple([${1:string}, ${2:number}])".into()),
                ),
                _ => (ty.to_string(), None),
            };
            let tier = if matches!(ty, "string" | "secret" | "url" | "bool" | "map") {
                0
            } else {
                1
            };
            out.add(
                label,
                CompletionItemKind::TYPE_PARAMETER,
                tier,
                Some("RealmSpec variable type".into()),
                Some(doc.into()),
                snippet,
                false,
            );
        }
        return true;
    }

    if head.starts_with("extern idp ") || head.starts_with("idp ") {
        for &(kind, doc) in IDP_PROVIDER_KINDS {
            out.simple(
                kind,
                CompletionItemKind::TYPE_PARAMETER,
                0,
                Some("Identity Provider kind".into()),
                Some(doc.into()),
            );
        }
        return true;
    }

    let existing_bases: BTreeSet<&str> = after_colon
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();

    if head.starts_with("realm ") || head.starts_with("template realm ") {
        for sym in &env.program.symbols.symbols {
            if sym.kind == SymbolKind::RealmTemplate {
                let short = sym
                    .qualified_name
                    .rsplit('.')
                    .next()
                    .unwrap_or(&sym.qualified_name);
                if !existing_bases.contains(short) {
                    out.simple(
                        short,
                        CompletionItemKind::INTERFACE,
                        0,
                        Some("realm template".into()),
                        sym.doc.clone(),
                    );
                }
            }
        }
        return true;
    }

    if head.starts_with("client ") || head.starts_with("template client ") {
        let is_first_base = existing_bases.is_empty();
        if is_first_base {
            for &(arch, doc) in CLIENT_ARCHETYPES {
                out.simple(
                    arch,
                    CompletionItemKind::TYPE_PARAMETER,
                    0,
                    Some("client archetype".into()),
                    Some(doc.into()),
                );
            }
        }
        for sym in &env.program.symbols.symbols {
            if sym.kind == SymbolKind::ClientTemplate {
                let short = sym
                    .qualified_name
                    .rsplit('.')
                    .next()
                    .unwrap_or(&sym.qualified_name);
                if !existing_bases.contains(short) {
                    out.simple(
                        short,
                        CompletionItemKind::INTERFACE,
                        if is_first_base { 1 } else { 0 },
                        Some("client template".into()),
                        sym.doc.clone(),
                    );
                }
            }
        }
        return true;
    }

    false
}

fn complete_idp_from(env: &CompletionEnv<'_>, out: &mut CompletionList) {
    out.simple(
        "realm.",
        CompletionItemKind::KEYWORD,
        0,
        Some("intra-instance Keycloak realm".into()),
        Some("Broker authentication from another realm declared in this workspace.".into()),
    );
    out.simple(
        "extern.idp.",
        CompletionItemKind::KEYWORD,
        0,
        Some("external IdP contract".into()),
        Some("Consume a top-level `extern idp <name> : <kind>` contract.".into()),
    );
    for r in env.program.realms.values() {
        if env.ctx.enclosing_realm.as_deref() == Some(r.name.as_str()) {
            continue;
        }
        out.simple(
            format!("realm.{}", r.name),
            CompletionItemKind::MODULE,
            0,
            Some(
                r.display_name
                    .clone()
                    .unwrap_or_else(|| "intra-instance realm".into()),
            ),
            None,
        );
    }
    for ext in env.program.extern_idps.values() {
        out.simple(
            format!("extern.idp.{}", ext.name),
            CompletionItemKind::INTERFACE,
            0,
            Some(format!("extern idp : {}", ext.kind)),
            ext.doc.clone(),
        );
    }
}

fn complete_claim_symbols(env: &CompletionEnv<'_>, out: &mut CompletionList) {
    if let Some(ext_name) = env.ctx.enclosing_idp_extern_source.as_deref()
        && let Some(ext_idp) = env.program.extern_idps.get(ext_name)
    {
        for ext in ext_idp.claims.values() {
            out.simple(
                &ext.name,
                CompletionItemKind::CONSTANT,
                0,
                Some(format!(
                    "claim on `extern idp {ext_name}` (\"{}\")",
                    ext.wire_name
                )),
                ext.doc.clone(),
            );
        }
    }
    for ext in env.program.extern_claims.values() {
        out.simple(
            &ext.name,
            CompletionItemKind::CONSTANT,
            1,
            Some(format!("extern claim (\"{}\")", ext.wire_name)),
            ext.doc.clone(),
        );
    }
    for &(claim, doc) in STANDARD_OIDC_CLAIMS {
        out.simple(
            claim,
            CompletionItemKind::CONSTANT,
            2,
            Some("standard OIDC claim".into()),
            Some(doc.into()),
        );
    }
}

fn complete_idp_claim_equality_rhs(
    env: &CompletionEnv<'_>,
    trimmed: &str,
    out: &mut CompletionList,
) {
    let Some(after_claim) = trimmed
        .strip_prefix("map")
        .map(str::trim)
        .and_then(|s| s.strip_prefix("claim"))
    else {
        return;
    };
    let claim_sym = after_claim.trim_end_matches("==").trim();
    if claim_sym.is_empty() {
        return;
    }
    let idp_claim = env
        .ctx
        .enclosing_idp_extern_source
        .as_deref()
        .and_then(|e| env.program.extern_idps.get(e))
        .and_then(|e| e.claims.get(claim_sym));
    let ext = idp_claim.or_else(|| env.program.extern_claims.get(claim_sym));
    if let Some(ext) = ext {
        for v in ext.values.values() {
            out.simple(
                format!("{claim_sym}.{}", v.name),
                CompletionItemKind::ENUM_MEMBER,
                0,
                Some(format!("\"{}\"", v.wire_value)),
                v.doc.clone(),
            );
        }
    }
}

fn ends_with_word(s: &str, word: &str) -> bool {
    let Some(rest) = s.strip_suffix(word) else {
        return false;
    };
    rest.is_empty()
        || !rest
            .as_bytes()
            .last()
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
}

fn is_incomplete_block_or_decl_header(trimmed: &str) -> bool {
    if trimmed.is_empty() || trimmed.contains('=') || trimmed.contains('{') {
        return false;
    }
    let mut parts = trimmed.split_whitespace();
    let Some(first) = parts.next() else {
        return false;
    };
    parts.next().is_some()
        && matches!(
            first,
            "realm"
                | "client"
                | "client_scope"
                | "group"
                | "flow"
                | "subflow"
                | "idp"
                | "var"
                | "extern"
                | "template"
                | "required_action"
                | "attribute"
                | "locale"
                | "organization"
                | "ldap"
                | "user"
                | "resource"
                | "role_policy"
                | "permission"
        )
}
