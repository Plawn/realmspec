//! Header, clause, and statement completions (`:`, `idp from`, flow steps, `map`, `claim`, `gate`).

mod headers;

use realmspec_hir::BlockKind;
use realmspec_hir::catalogue::{AUTHENTICATORS, STANDARD_OIDC_CLAIMS};

use super::paths::{authenticator_snippet, client_kind_label, format_authenticator_doc};
use super::{CompletionEnv, CompletionList};
use crate::protocol::CompletionItemKind;

use headers::{
    complete_colon_header, complete_idp_from, complete_top_level_compound, complete_var_default,
    ends_with_word, is_incomplete_block_or_decl_header,
};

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
