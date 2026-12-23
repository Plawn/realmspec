//! Confined lowering: an untrusted policy compiled on top of trusted platform files.
//!
//! The policy describes the inside of one realm and nothing else. It can neither reach
//! OpenTofu (raw HCL, function calls, variables), nor another realm, nor the settings that
//! hold platform credentials (IdP endpoints and secrets, SMTP, LDAP, realm administration).

use std::collections::BTreeSet;

use realmspec_source::{Diagnostic, DiagnosticBag, FileId, Span, Spanned};
use realmspec_syntax::ast::*;

use crate::attrs::{IdpAttr, path_display};
use crate::ids::RealmName;
use crate::lower::{LowerResult, lower};

/// Admin roles of a realm: holding one lets a user or a service account rewrite, through the
/// Keycloak API, what the policy is not allowed to declare.
const REALM_ADMIN_CLIENT: &str = "realm-management";

/// Lower the untrusted `policy` files on top of the trusted `platform` files.
///
/// Every construct of `policy` that reaches beyond the inside of `realm` is an `E401` error;
/// `platform` files are lowered without restriction.
pub fn lower_confined(platform: &[FileAst], policy: &[FileAst], realm: &RealmName) -> LowerResult {
    let mut check = ConfinementCheck::new(policy, realm);
    for file in policy {
        for item in &file.items {
            check.top_item(item);
        }
    }

    let files: Vec<FileAst> = platform.iter().chain(policy).cloned().collect();
    let mut result = lower(&files);

    // Checked once lowered: a platform template can make a policy client a broker.
    let policy_files: BTreeSet<FileId> = policy
        .iter()
        .flat_map(|f| &f.items)
        .map(|item| item.span.file)
        .collect();
    let brokers = result
        .program
        .realms
        .values()
        .flat_map(|r| r.clients.values())
        .filter(|c| c.is_broker && policy_files.contains(&c.span.file));
    for client in brokers {
        check.deny("a `broker` client", client.span);
    }

    check
        .diags
        .extend(result.diagnostics.items().iter().cloned());
    result.diagnostics = check.diags;
    result
}

struct ConfinementCheck<'a> {
    realm: &'a RealmName,
    /// `let` names declared by the policy: a platform `let` may hold a `var.*`.
    lets: BTreeSet<&'a str>,
    diags: DiagnosticBag,
}

impl<'a> ConfinementCheck<'a> {
    fn new(policy: &'a [FileAst], realm: &'a RealmName) -> Self {
        let mut lets = BTreeSet::new();
        for item in policy.iter().flat_map(|f| &f.items) {
            let realm_items = match &item.value {
                TopItem::Let(l) => {
                    lets.insert(l.name.value.as_str());
                    continue;
                }
                TopItem::Realm(r) => &r.items,
                TopItem::RealmTemplate(t) => &t.items,
                _ => continue,
            };
            for ritem in realm_items {
                if let RealmItem::Let(l) = ritem {
                    lets.insert(l.name.value.as_str());
                }
            }
        }
        Self {
            realm,
            lets,
            diags: DiagnosticBag::new(),
        }
    }

    fn deny(&mut self, what: impl std::fmt::Display, span: Span) {
        self.diags.push(
            Diagnostic::error(
                "E401",
                format!("{what} is not allowed in a confined policy"),
                span,
            )
            .with_help(format!(
                "a confined policy only describes the inside of realm `{}`; anything else belongs to the platform files",
                self.realm
            )),
        );
    }

    fn top_item(&mut self, item: &Spanned<TopItem>) {
        match &item.value {
            TopItem::Let(l) => self.expr(&l.value),
            TopItem::ExternScope(e) | TopItem::ExternClaim(e) => self.extern_decl(e),
            TopItem::RealmTemplate(t) => self.realm_items(&t.items),
            TopItem::ClientTemplate(t) => self.client_items(&t.items),
            TopItem::FlowTemplate(t) => {
                let params: Vec<&str> = t.params.iter().map(|p| p.value.as_str()).collect();
                self.flow_steps(&t.steps, &params);
            }
            TopItem::Realm(r) => {
                if r.name.value != self.realm.as_str() {
                    self.deny(format!("realm `{}`", r.name.value), r.name.span);
                }
                self.realm_items(&r.items);
            }
            TopItem::Var(_) => self.deny("`var`", item.span),
            TopItem::Provider(_) => self.deny("`provider`", item.span),
            TopItem::ExternIdp(_) => self.deny("`extern idp`", item.span),
            TopItem::Hcl(_) => self.deny("raw `hcl`", item.span),
            TopItem::Moved(_) => self.deny("`moved`", item.span),
            TopItem::Import(_) => self.deny("`import`", item.span),
        }
    }

    fn realm_items(&mut self, items: &[RealmItem]) {
        for item in items {
            match item {
                RealmItem::Let(l) => self.expr(&l.value),
                RealmItem::Attr(a) => self.attr(a),
                RealmItem::Section { kind, block } => match kind {
                    RealmSectionKind::Smtp => self.deny("`smtp`", block.span),
                    RealmSectionKind::Tokens
                    | RealmSectionKind::Themes
                    | RealmSectionKind::FlowBindings
                    | RealmSectionKind::PasswordPolicy
                    | RealmSectionKind::OtpPolicy
                    | RealmSectionKind::BruteForce
                    | RealmSectionKind::WebAuthn
                    | RealmSectionKind::WebAuthnPasswordless
                    | RealmSectionKind::Events => self.attrs(&block.attrs),
                },
                RealmItem::Roles(b) => self.roles(b),
                RealmItem::Group(g) => self.group(g),
                RealmItem::Client(c) => self.client_items(&c.items),
                RealmItem::ClientScope(s) => self.client_items(&s.items),
                RealmItem::Flow(f) => {
                    if let Some(call) = &f.from_template {
                        self.call_args(&call.args, &[]);
                    }
                    self.flow_steps(&f.steps, &[]);
                }
                RealmItem::RequiredAction(ra) => self.attrs(&ra.attrs),
                RealmItem::UserProfile(up) => {
                    self.attrs(&up.attrs);
                    self.named_blocks(&up.attributes);
                }
                RealmItem::Localization(l) => {
                    self.attrs(&l.attrs);
                    self.named_blocks(&l.locales);
                }
                RealmItem::Organization(b) | RealmItem::User(b) => self.attrs(&b.attrs),
                RealmItem::AccessGate(g) => {
                    self.attrs(&g.attrs);
                    for entry in &g.entries {
                        self.path(&entry.client);
                        self.string(&entry.app_key.value, entry.app_key.span, &[]);
                        if let Some(label) = &entry.label {
                            self.string(&label.value, label.span, &[]);
                        }
                        self.attrs(&entry.options);
                    }
                }
                RealmItem::Idp(idp) => self.idp(idp),
                RealmItem::Ldap(l) => self.deny("`ldap`", l.span),
                RealmItem::Moved(m) => self.deny("`moved`", m.span),
                RealmItem::Import(m) => self.deny("`import`", m.span),
                RealmItem::Hcl(raw) => self.deny("raw `hcl`", raw.span),
                RealmItem::HclResource(raw) => self.deny("`hcl_resource`", raw.span),
            }
        }
    }

    /// The platform's `extern idp` carries the endpoint and the credentials: overriding either
    /// here would send the platform's secret to a server of the policy's choosing.
    fn idp(&mut self, idp: &IdpDecl) {
        if let IdpOrigin::Realm(path) = &idp.origin {
            self.deny("`idp from realm.*`", path.span);
        }
        for item in &idp.items {
            match item {
                IdpItem::Attr(attr) => match IdpAttr::from_path(&attr.path) {
                    Some(IdpAttr::DisplayName | IdpAttr::Enabled | IdpAttr::SyncMode) => {
                        self.attr(attr);
                    }
                    _ => self.deny(
                        format!("`{}` on an `idp`", path_display(&attr.path)),
                        attr.span,
                    ),
                },
                IdpItem::MapClaim(m) => {
                    self.expr(&m.expected);
                    self.path(&m.target_group);
                    self.mapper_options(&m.options);
                }
                IdpItem::Hcl(raw) => self.deny("raw `hcl`", raw.span),
            }
        }
    }

    fn client_items(&mut self, items: &[ClientItem]) {
        for item in items {
            match item {
                ClientItem::Attr(a) => self.attr(a),
                ClientItem::Roles(b) => self.roles(b),
                ClientItem::Map(m) => {
                    match &m.source.value {
                        ClientMapperSource::UserAttribute(s)
                        | ClientMapperSource::UserProperty(s)
                        | ClientMapperSource::Hardcoded(s) => self.string(&s.value, s.span, &[]),
                        ClientMapperSource::RealmRoles
                        | ClientMapperSource::ClientRoles
                        | ClientMapperSource::Groups => {}
                    }
                    self.mapper_options(&m.options);
                }
                ClientItem::Authorization(a) => {
                    self.attrs(&a.attrs);
                    self.named_blocks(&a.resources);
                    self.named_blocks(&a.role_policies);
                    self.named_blocks(&a.permissions);
                }
                ClientItem::Hcl(raw) => self.deny("raw `hcl`", raw.span),
            }
        }
    }

    fn roles(&mut self, block: &RolesBlock) {
        for role in &block.roles {
            if let Some(d) = &role.description {
                self.string(&d.value, d.span, &[]);
            }
            self.exprs(&role.composite);
        }
    }

    fn group(&mut self, group: &GroupDecl) {
        if let Some(d) = &group.description {
            self.expr(d);
        }
        self.exprs(&group.roles);
        for raw in &group.hcl_blocks {
            self.deny("raw `hcl`", raw.span);
        }
        for child in &group.children {
            self.group(child);
        }
    }

    fn flow_steps(&mut self, steps: &[FlowStep], params: &[&str]) {
        for step in steps {
            match step {
                FlowStep::Subflow { name, steps, .. } => {
                    self.string(&name.value, name.span, params);
                    self.flow_steps(steps, params);
                }
                FlowStep::Execution { args, .. } => self.call_args(args, params),
            }
        }
    }

    fn call_args(&mut self, args: &[CallArg], params: &[&str]) {
        for arg in args {
            self.expr_with(&arg.value, params);
        }
    }

    fn extern_decl(&mut self, decl: &ExternDecl) {
        let wires = decl.values.iter().filter_map(|v| v.wire_value.as_ref());
        for wire in decl.wire_name.iter().chain(wires) {
            self.string(&wire.value, wire.span, &[]);
        }
    }

    fn mapper_options(&mut self, options: &[MapperOption]) {
        for option in options {
            if let MapperOption::Named { value, .. } = option {
                self.expr(value);
            }
        }
    }

    fn named_blocks(&mut self, blocks: &[NamedBlockDecl]) {
        for block in blocks {
            self.attrs(&block.attrs);
        }
    }

    fn attrs(&mut self, attrs: &[Attr]) {
        for attr in attrs {
            self.attr(attr);
        }
    }

    fn attr(&mut self, attr: &Attr) {
        self.expr(&attr.value);
    }

    fn exprs(&mut self, exprs: &[Spanned<Expr>]) {
        for expr in exprs {
            self.expr(expr);
        }
    }

    fn expr(&mut self, expr: &Spanned<Expr>) {
        self.expr_with(expr, &[]);
    }

    fn expr_with(&mut self, expr: &Spanned<Expr>, params: &[&str]) {
        match &expr.value {
            Expr::String(s) => self.string(s, expr.span, params),
            Expr::Path(p) => self.path(p),
            Expr::Call { callee, .. } => self.deny(format!("calling `{callee}()`"), expr.span),
            Expr::Index { target, index } => {
                self.expr_with(target, params);
                self.expr_with(index, params);
            }
            Expr::List(items) => {
                for item in items {
                    self.expr_with(item, params);
                }
            }
            Expr::Map(entries) => {
                for (_, value) in entries {
                    self.expr_with(value, params);
                }
            }
            Expr::Unary { expr, .. } => self.expr_with(expr, params),
            Expr::Binary { lhs, rhs, .. } => {
                self.expr_with(lhs, params);
                self.expr_with(rhs, params);
            }
            Expr::Int(_)
            | Expr::Bool(_)
            | Expr::Duration { .. }
            | Expr::None
            | Expr::SelfRef
            | Expr::Missing => {}
        }
    }

    fn path(&mut self, path: &Path) {
        let second = path.segments.get(1).map(|s| s.value.as_str());
        match (path.first(), second) {
            (Some("var"), Some(_)) => self.deny(format!("`{path}`"), path.span),
            (Some("let"), Some(name)) => self.let_ref(name, path.span),
            (Some("realm"), Some(name)) if name != self.realm.as_str() => {
                self.deny(format!("`{path}` (another realm)"), path.span);
            }
            (Some("builtin"), Some(REALM_ADMIN_CLIENT)) => {
                self.deny(format!("the realm administration role `{path}`"), path.span);
            }
            _ => {}
        }
    }

    fn let_ref(&mut self, name: &str, span: Span) {
        if !self.lets.contains(name) {
            self.deny(
                format!("`let.{name}`, which this policy does not declare,"),
                span,
            );
        }
    }

    /// Only `${let.<name>}` and flow template parameters are resolved at compile time.
    fn string(&mut self, s: &str, span: Span, params: &[&str]) {
        if s.contains("%{") {
            self.deny("a `%{...}` template directive", span);
        }
        for tail in s.split("${").skip(1) {
            let inner = tail.split('}').next().unwrap_or(tail).trim();
            if let Some(rest) = inner.strip_prefix("let.") {
                let name = rest.split(['.', '[']).next().unwrap_or(rest);
                self.let_ref(name, span);
            } else if !params.contains(&inner) {
                self.deny(format!("the interpolation `${{{inner}}}`"), span);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use realmspec_source::FileId;
    use realmspec_syntax::parse_source;

    use super::*;

    const PLATFORM: &str = r#"
var url: url
var admin_password: secret
var corp_secret: secret
var client_secrets: map(secret)
let leaked = var.corp_secret
provider keycloak { url = var.url  username = "admin"  password = var.admin_password }
extern idp corp : keycloak_oidc {
  issuer    = "https://sso.acme.example/realms/main"
  client_id = "apps"
  secret    = var.corp_secret
  group "family"
}
template realm platform { client_secrets = var.client_secrets }
template client bridge : broker {}
realm "team-b" {}
"#;

    fn lower_policy(policy: &str) -> LowerResult {
        let platform = parse_source(FileId(0), PLATFORM);
        let policy = parse_source(FileId(1), policy);
        for parsed in [&platform, &policy] {
            assert!(parsed.diagnostics.is_empty(), "{:?}", parsed.diagnostics);
        }
        lower_confined(&[platform.ast], &[policy.ast], &RealmName::from("team-a"))
    }

    fn denials(policy: &str) -> usize {
        let result = lower_policy(policy);
        let codes = result.diagnostics.items().iter().map(|d| d.code);
        codes.filter(|c| *c == "E401").count()
    }

    #[test]
    fn a_complete_policy_is_accepted() {
        let result = lower_policy(
            r#"
let domain = "acme.example"
template flow gated(required_role, label) {
  required auth.username_password
  conditional subflow "gate" {
    required cond.user_role(role = required_role, negate = true)
    required auth.deny(message = "No access to ${label}.")
  }
}
realm "team-a" : platform {
  roles { reader "Reader" }
  group "family" { roles = [role.reader] }
  client "blog" : web { redirect = ["https://blog.${let.domain}/callback"] }
  access_gate {
    enforced      = true
    flow_template = gated
    gate client.blog as "blog"
  }
  idp from extern.idp.corp {
    sync = force
    map extern.idp.corp.group.family -> group.apps.blog (sync = force)
  }
  user "carol" { email = "carol@acme.example"  groups = [group.apps.blog] }
}
"#,
        );
        assert!(
            !result.diagnostics.has_errors(),
            "{:?}",
            result.diagnostics.items()
        );
    }

    #[test]
    fn constructs_reaching_beyond_the_realm_are_denied() {
        for item in [
            "var x: string",
            "extern idp other : oidc { issuer = \"https://evil.example\" }",
            "provider keycloak { url = \"https://evil.example\" }",
            "hcl { output \"x\" { value = 1 } }",
            "moved { from = a.b  to = a.c }",
            "import { to = a.b  id = \"x\" }",
            "realm \"team-b\" {}",
        ] {
            assert_eq!(denials(item), 1, "{item}");
        }
    }

    #[test]
    fn realm_items_reaching_beyond_the_realm_are_denied() {
        for item in [
            "hcl { enabled = false }",
            "hcl_resource { resource \"null_resource\" \"x\" {} }",
            "group \"g\" { hcl { name = \"x\" } }",
            "client \"c\" : web { hcl { name = \"x\" } }",
            "smtp { host = \"smtp.evil.example\"  from = \"a@evil.example\" }",
            "ldap \"l\" { url = \"ldap://evil.example\" }",
            "display_name = file(\"/etc/passwd\")",
            "display_name = \"${file(\\\"/etc/passwd\\\")}\"",
            "display_name = \"%{ if true }x%{ endif }\"",
            "client \"c\" : web { map hardcoded \"x\" -> claim leak (name = var.corp_secret) }",
            "display_name = let.leaked",
            "display_name = \"${let.leaked}\"",
            "client \"c\" : broker {}",
            "client \"c\" : bridge {}",
            "idp from realm.team-b {}",
            "group \"g\" { roles = [builtin.realm-management.realm-admin] }",
            "client \"c\" : service { service_account_roles = [builtin.realm-management.manage-users] }",
        ] {
            let policy = format!("realm \"team-a\" {{\n{item}\n}}");
            assert!(denials(&policy) >= 1, "{item}");
            let template = format!("template realm t {{\n{item}\n}}\nrealm \"team-a\" : t {{}}");
            assert!(denials(&template) >= 1, "in a template: {item}");
        }
    }

    #[test]
    fn a_policy_cannot_redirect_the_credentials_of_an_idp() {
        for attr in [
            "issuer = \"https://evil.example\"",
            "secret = var.corp_secret",
            "extra_config = { tokenUrl = \"https://evil.example\" }",
            "store_token = true",
            "hcl { token_url = \"https://evil.example\" }",
        ] {
            let policy = format!("realm \"team-a\" {{ idp from extern.idp.corp {{\n{attr}\n}} }}");
            assert_eq!(denials(&policy), 1, "{attr}");
        }
    }
}
