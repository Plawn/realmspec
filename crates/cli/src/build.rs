use std::fs;
use std::path::Path;
use std::process::ExitCode;

use realmspec_codegen_hcl::emit;

use crate::{ConfineArgs, load_and_compile, print_diagnostics};

pub(crate) fn cmd_build(
    input: &Path,
    out_dir: &Path,
    clean: bool,
    dry_run: bool,
    allow: &[String],
    confine: &ConfineArgs,
    use_color: bool,
) -> ExitCode {
    let (db, _asts, program, diags) = match load_and_compile(input, allow, confine) {
        Ok(res) => res,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::FAILURE;
        }
    };

    print_diagnostics(&db, &diags, use_color);
    if diags.has_errors() {
        eprintln!(
            "aborting due to {} error(s) ({} warning(s))",
            diags.error_count(),
            diags.warning_count()
        );
        return ExitCode::FAILURE;
    }

    let generated = emit(&program);

    if dry_run {
        for (name, content) in &generated.files {
            println!("=== {name} ===\n{content}");
        }
        return ExitCode::SUCCESS;
    }

    if let Err(e) = fs::create_dir_all(out_dir) {
        eprintln!(
            "error: failed to create output dir {}: {e}",
            out_dir.display()
        );
        return ExitCode::FAILURE;
    }

    if clean && let Ok(entries) = fs::read_dir(out_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".gen.tf"))
            {
                let _ = fs::remove_file(&path);
            }
        }
    }

    for (name, content) in &generated.files {
        let dest = out_dir.join(name);
        if let Err(e) = fs::write(&dest, content) {
            eprintln!("error: failed to write {}: {e}", dest.display());
            return ExitCode::FAILURE;
        }
        println!("wrote {}", dest.display());
    }

    println!(
        "ok: generated {} file(s) for {} realm(s) ({} warning(s))",
        generated.files.len(),
        program.realms.len(),
        diags.warning_count()
    );
    ExitCode::SUCCESS
}
