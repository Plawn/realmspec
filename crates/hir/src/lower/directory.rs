use std::collections::{BTreeMap, HashMap};

use realmspec_source::Diagnostic;
use realmspec_syntax::ast::*;

use crate::attrs::{LdapAttr, LdapGroupSyncAttr, OrgAttr, UserAttr};
use crate::ids::RealmName;
use crate::lower::LowerCtx;
use crate::model::*;

impl LowerCtx {
    pub(super) fn lower_organization(&mut self, realm_name: &str, decl: &NamedBlockDecl) {
        let name = decl.name.value.clone();
        let mut alias = name.clone();
        let mut description = None;
        let mut enabled = true;
        let mut domains = Vec::new();
        for attr in &decl.attrs {
            match OrgAttr::from_path(&attr.path) {
                Some(OrgAttr::Alias) => {
                    if let Some(s) = self.expect_string_val(&attr.value) {
                        alias = s;
                    }
                }
                Some(OrgAttr::Description) => description = self.expect_string_val(&attr.value),
                Some(OrgAttr::Enabled) => {
                    if let Some(b) = self.expect_bool_val(&attr.value) {
                        enabled = b;
                    }
                }
                Some(OrgAttr::Domains) => {
                    if let Some(l) = self.expect_string_list(&attr.value) {
                        domains = l;
                    }
                }
                None => self.warn_unknown_attr(
                    &attr.path,
                    &format!("organization `{name}`"),
                    OrgAttr::SPECS,
                ),
            }
        }
        if let Some(realm) = self.program.realms.get_mut(realm_name) {
            realm.organizations.insert(
                name.clone(),
                Organization {
                    name,
                    alias,
                    description,
                    enabled,
                    domains,
                    span: decl.span,
                },
            );
        }
    }

    pub(super) fn lower_ldap(&mut self, realm_name: &str, decl: &LdapDecl) {
        let name = decl.name.value.clone();
        let mut connection_url = String::new();
        let mut users_dn = String::new();
        let mut bind_dn = None;
        let mut bind_credential = None;
        let mut vendor = "other".to_string();
        let mut edit_mode = "READ_ONLY".to_string();
        let mut username_attr = "uid".to_string();
        let mut rdn_attr = "uid".to_string();
        let mut uuid_attr = "entryUUID".to_string();
        let mut user_object_classes = vec![
            "inetOrgPerson".to_string(),
            "organizationalPerson".to_string(),
        ];

        for attr in &decl.attrs {
            match LdapAttr::from_path(&attr.path) {
                Some(LdapAttr::ConnectionUrl) => {
                    if let Some(s) = self.expect_string_val(&attr.value) {
                        connection_url = s;
                    }
                }
                Some(LdapAttr::UsersDn) => {
                    if let Some(s) = self.expect_string_val(&attr.value) {
                        users_dn = s;
                    }
                }
                Some(LdapAttr::BindDn) => bind_dn = self.expect_string_val(&attr.value),
                Some(LdapAttr::BindCredential) => {
                    bind_credential = Some(self.lower_hcl_expr(&attr.value, &HashMap::new()))
                }
                Some(LdapAttr::Vendor) => {
                    if let Some(s) = self.expect_ident_or_string_val(&attr.value) {
                        vendor = s;
                    }
                }
                Some(LdapAttr::EditMode) => {
                    if let Some(s) = self.expect_ident_or_string_val(&attr.value) {
                        edit_mode = s;
                    }
                }
                Some(LdapAttr::UsernameAttr) => {
                    if let Some(s) = self.expect_string_val(&attr.value) {
                        username_attr = s;
                    }
                }
                Some(LdapAttr::RdnAttr) => {
                    if let Some(s) = self.expect_string_val(&attr.value) {
                        rdn_attr = s;
                    }
                }
                Some(LdapAttr::UuidAttr) => {
                    if let Some(s) = self.expect_string_val(&attr.value) {
                        uuid_attr = s;
                    }
                }
                Some(LdapAttr::UserClasses) => {
                    if let Some(l) = self.expect_string_list(&attr.value) {
                        user_object_classes = l;
                    }
                }
                None => {
                    self.warn_unknown_attr(&attr.path, &format!("ldap `{name}`"), LdapAttr::SPECS)
                }
            }
        }

        let attr_mappers = decl
            .attr_mappers
            .iter()
            .map(|m| (m.ldap_attr.value.clone(), m.user_attr.value.clone()))
            .collect();

        let sync_groups = decl.sync_groups.as_ref().map(|sg| {
            let mut groups_dn = String::new();
            let mut mode = "READ_ONLY".to_string();
            let mut group_name_attr = "cn".to_string();
            let mut group_object_classes = vec!["groupOfNames".to_string()];
            let mut membership_attr = "member".to_string();
            for attr in &sg.attrs {
                match LdapGroupSyncAttr::from_path(&attr.path) {
                    Some(LdapGroupSyncAttr::GroupsDn) => {
                        if let Some(s) = self.expect_string_val(&attr.value) {
                            groups_dn = s;
                        }
                    }
                    Some(LdapGroupSyncAttr::Mode) => {
                        if let Some(s) = self.expect_ident_or_string_val(&attr.value) {
                            mode = s;
                        }
                    }
                    Some(LdapGroupSyncAttr::GroupNameAttr) => {
                        if let Some(s) = self.expect_string_val(&attr.value) {
                            group_name_attr = s;
                        }
                    }
                    Some(LdapGroupSyncAttr::GroupClasses) => {
                        if let Some(l) = self.expect_string_list(&attr.value) {
                            group_object_classes = l;
                        }
                    }
                    Some(LdapGroupSyncAttr::MembershipAttr) => {
                        if let Some(s) = self.expect_string_val(&attr.value) {
                            membership_attr = s;
                        }
                    }
                    None => {
                        self.warn_unknown_attr(&attr.path, "sync_groups", LdapGroupSyncAttr::SPECS)
                    }
                }
            }
            LdapGroupSync {
                groups_dn,
                mode,
                group_name_attr,
                group_object_classes,
                membership_attr,
            }
        });

        if let Some(realm) = self.program.realms.get_mut(realm_name) {
            realm.ldap_providers.insert(
                name.clone(),
                LdapProvider {
                    name,
                    connection_url,
                    users_dn,
                    bind_dn,
                    bind_credential,
                    vendor,
                    edit_mode,
                    username_attr,
                    rdn_attr,
                    uuid_attr,
                    user_object_classes,
                    attr_mappers,
                    sync_groups,
                    span: decl.span,
                },
            );
        }
    }

    pub(super) fn lower_user(&mut self, realm_name: &str, decl: &NamedBlockDecl) {
        let username = decl.name.value.clone();
        let mut user = DeclarativeUser {
            username: username.clone(),
            email: None,
            first_name: None,
            last_name: None,
            enabled: true,
            email_verified: false,
            initial_password: None,
            temporary_password: false,
            roles: Vec::new(),
            groups: Vec::new(),
            attributes: BTreeMap::new(),
            span: decl.span,
        };
        for attr in &decl.attrs {
            match UserAttr::from_path(&attr.path) {
                Some(UserAttr::Email) => user.email = self.expect_string_val(&attr.value),
                Some(UserAttr::FirstName) => user.first_name = self.expect_string_val(&attr.value),
                Some(UserAttr::LastName) => user.last_name = self.expect_string_val(&attr.value),
                Some(UserAttr::Enabled) => {
                    if let Some(b) = self.expect_bool_val(&attr.value) {
                        user.enabled = b;
                    }
                }
                Some(UserAttr::EmailVerified) => {
                    if let Some(b) = self.expect_bool_val(&attr.value) {
                        user.email_verified = b;
                    }
                }
                Some(UserAttr::InitialPassword) => {
                    user.initial_password = Some(self.lower_hcl_expr(&attr.value, &HashMap::new()))
                }
                Some(UserAttr::Temporary) => {
                    if let Some(b) = self.expect_bool_val(&attr.value) {
                        user.temporary_password = b;
                    }
                }
                Some(UserAttr::Roles) => {
                    if let Expr::List(items) = &attr.value.value {
                        for it in items {
                            self.pending_user_roles.push((
                                RealmName::from(realm_name),
                                username.clone(),
                                it.clone(),
                            ));
                        }
                    } else {
                        self.diags.push(Diagnostic::error(
                            "E105",
                            "user `roles` must be a list of role references",
                            attr.value.span,
                        ));
                    }
                }
                Some(UserAttr::Groups) => {
                    if let Expr::List(items) = &attr.value.value {
                        for it in items {
                            self.pending_user_groups.push((
                                RealmName::from(realm_name),
                                username.clone(),
                                it.clone(),
                            ));
                        }
                    } else {
                        self.diags.push(Diagnostic::error(
                            "E105",
                            "user `groups` must be a list of group references",
                            attr.value.span,
                        ));
                    }
                }
                Some(UserAttr::Attributes) => {
                    if let Some(map) = self.expect_string_map(&attr.value) {
                        user.attributes.extend(map);
                    }
                }
                None => self.warn_unknown_attr(
                    &attr.path,
                    &format!("user `{username}`"),
                    UserAttr::SPECS,
                ),
            }
        }
        if let Some(realm) = self.program.realms.get_mut(realm_name) {
            realm.users.insert(username, user);
        }
    }
}
