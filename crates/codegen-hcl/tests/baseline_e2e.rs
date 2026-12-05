use std::fs;
use std::path::PathBuf;

use realmspec_codegen_hcl::emit;
use realmspec_hir::lower;
use realmspec_source::SourceDb;
use realmspec_syntax::parse_file;

fn baseline_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("baseline")
}

#[test]
fn baseline_config_compiles_cleanly_and_matches_committed_artifacts() {
    let base = baseline_dir();
    let cfg_dir = base.join("config");
    let gen_dir = base.join("generated");

    let mut paths: Vec<PathBuf> = fs::read_dir(&cfg_dir)
        .expect("baseline/config must exist")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("realm"))
        .collect();
    paths.sort();
    assert_eq!(paths.len(), 4);

    let mut db = SourceDb::new();
    let mut asts = Vec::new();
    for path in paths {
        let text = fs::read_to_string(&path).unwrap();
        let fid = db.add_file(&path, text);
        let parsed = parse_file(&db, fid).unwrap();
        assert!(
            parsed.diagnostics.is_empty(),
            "parse diagnostics: {:?}",
            parsed.diagnostics
        );
        asts.push(parsed.ast);
    }

    let lowered = lower(&asts);
    assert!(
        !lowered.diagnostics.has_errors(),
        "hir errors: {:?}",
        lowered.diagnostics.items()
    );
    assert_eq!(lowered.diagnostics.warning_count(), 0);
    assert!(
        lowered.program.symbols.unresolved_refs().is_empty(),
        "dangling symbol refs in baseline: {:?}",
        lowered.program.symbols.unresolved_refs()
    );
    assert!(
        lowered.diagnostics.items().iter().any(|d| d.code == "I204"),
        "expected I204 info diagnostic for auto-enabled allow_admin_role_mapping"
    );

    let generated = emit(&lowered.program);
    let expected_files = [
        "providers.gen.tf",
        "variables.gen.tf",
        "core.gen.tf",
        "orbit.gen.tf",
        "ledger.gen.tf",
    ];
    for name in expected_files {
        let actual = generated
            .files
            .get(name)
            .unwrap_or_else(|| panic!("missing generated file {name}"));
        let committed = fs::read_to_string(gen_dir.join(name))
            .unwrap_or_else(|e| panic!("failed to read baseline/generated/{name}: {e}"));
        assert_eq!(
            actual, &committed,
            "generated {name} drifted from baseline/generated/{name}"
        );
    }

    // Key cross-realm & Keycloak-specific invariants
    assert!(generated.files["ledger.gen.tf"].contains("allow_admin_role_mapping = true"));
    assert!(
        generated.files["ledger.gen.tf"]
            .contains("data \"keycloak_role\" \"ledger__builtin__realm_management__realm_admin\"")
    );
    assert!(
        generated.files["orbit.gen.tf"]
            .contains("count = var.partner_client_secret != \"\" ? 1 : 0")
    );
    assert!(generated.files["core.gen.tf"]
        .contains("keycloak_openid_group_membership_protocol_mapper\" \"core__client__ledger_broker__groups__groups__1\""));
    assert!(
        generated.files["core.gen.tf"]
            .contains("depends_on = [keycloak_role.core__client__orbit_broker__role__access]")
    );
}
