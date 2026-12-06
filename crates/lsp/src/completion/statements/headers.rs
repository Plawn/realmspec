//! Declaration & block header completions (`var`, `template`, `extern`, `provider`, `:`, `idp from`).

use std::collections::BTreeSet;

use realmspec_hir::catalogue::{CLIENT_ARCHETYPES, IDP_PROVIDER_KINDS, VAR_TYPES};
use realmspec_hir::{BlockKind, SymbolKind};

use super::super::{CompletionEnv, CompletionList};
use crate::protocol::CompletionItemKind;

pub(super) fn complete_var_default(trimmed: &str, out: &mut CompletionList) {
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

pub(super) fn complete_top_level_compound(trimmed: &str, out: &mut CompletionList) -> bool {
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

pub(super) fn complete_colon_header(
    env: &CompletionEnv<'_>,
    trimmed: &str,
    out: &mut CompletionList,
) -> bool {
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

pub(super) fn complete_idp_from(env: &CompletionEnv<'_>, out: &mut CompletionList) {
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

pub(super) fn ends_with_word(s: &str, word: &str) -> bool {
    let Some(rest) = s.strip_suffix(word) else {
        return false;
    };
    rest.is_empty()
        || !rest
            .as_bytes()
            .last()
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
}

pub(super) fn is_incomplete_block_or_decl_header(trimmed: &str) -> bool {
    if trimmed.is_empty() || trimmed.contains('=') || trimmed.contains('{') {
        return false;
    }
    let mut parts = trimmed.split_whitespace();
    let Some(first) = parts.next() else {
        return false;
    };
    parts.next().is_some() && (first == "var" || BlockKind::is_header_keyword(first))
}
