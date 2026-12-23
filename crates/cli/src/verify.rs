use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::ValueEnum;
use realmspec_codegen_hcl::emit;

use crate::{ConfineArgs, load_and_compile, print_diagnostics};

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum VerifyEngine {
    /// Prefer `tofu`, fall back to `terraform`
    Auto,
    Tofu,
    Terraform,
}

pub struct VerifyOptions<'a> {
    pub input: &'a Path,
    pub engine: VerifyEngine,
    pub deny_warnings: bool,
    pub allow: &'a [String],
    pub confine: &'a ConfineArgs,
    pub no_init: bool,
    pub skip_if_missing: bool,
    pub keep_dir: Option<&'a Path>,
    pub use_color: bool,
}

struct TempDirGuard {
    path: PathBuf,
    keep: bool,
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if !self.keep {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

pub fn cmd_verify(opts: VerifyOptions<'_>) -> ExitCode {
    let (db, _asts, program, diags) = match load_and_compile(opts.input, opts.allow, opts.confine) {
        Ok(res) => res,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::FAILURE;
        }
    };

    print_diagnostics(&db, &diags, opts.use_color);
    let failed_compile = diags.has_errors() || (opts.deny_warnings && diags.warning_count() > 0);
    if failed_compile {
        eprintln!(
            "verify aborted: {} error(s), {} warning(s)",
            diags.error_count(),
            diags.warning_count()
        );
        return ExitCode::FAILURE;
    }

    let generated = emit(&program);

    let bin = match resolve_engine(opts.engine) {
        Some(b) => b,
        None => {
            let wanted = match opts.engine {
                VerifyEngine::Auto => "`tofu` or `terraform`",
                VerifyEngine::Tofu => "`tofu`",
                VerifyEngine::Terraform => "`terraform`",
            };
            if opts.skip_if_missing {
                eprintln!(
                    "warning: {wanted} not found in PATH — skipping HCL validation (RealmSpec check passed: {} file(s), {} realm(s))",
                    generated.files.len(),
                    program.realms.len()
                );
                return ExitCode::SUCCESS;
            }
            eprintln!(
                "error: {wanted} not found in PATH (pass `--skip-if-missing` to skip OpenTofu validation)"
            );
            return ExitCode::FAILURE;
        }
    };

    let (work_dir, keep) = match opts.keep_dir {
        Some(dir) => {
            if let Err(e) = fs::create_dir_all(dir) {
                eprintln!(
                    "error: failed to create verification directory {}: {e}",
                    dir.display()
                );
                return ExitCode::FAILURE;
            }
            (dir.to_path_buf(), true)
        }
        None => match create_unique_temp_dir("realmspec-verify") {
            Ok(dir) => (dir, false),
            Err(e) => {
                eprintln!("error: failed to create temporary verification directory: {e}");
                return ExitCode::FAILURE;
            }
        },
    };
    let _guard = TempDirGuard {
        path: work_dir.clone(),
        keep,
    };

    for (name, content) in &generated.files {
        let dest = work_dir.join(name);
        if let Err(e) = fs::write(&dest, content) {
            eprintln!("error: failed to write {}: {e}", dest.display());
            return ExitCode::FAILURE;
        }
    }

    if !opts.no_init {
        println!(
            "running `{bin} init -backend=false -input=false` in {}...",
            work_dir.display()
        );
        let init_status = Command::new(bin)
            .args(["init", "-backend=false", "-input=false"])
            .current_dir(&work_dir)
            .status();
        match init_status {
            Ok(s) if s.success() => {}
            Ok(s) => {
                eprintln!("error: `{bin} init` exited with {s}");
                return ExitCode::FAILURE;
            }
            Err(e) => {
                eprintln!("error: failed to execute `{bin} init`: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    println!("running `{bin} validate`...");
    let validate_status = Command::new(bin)
        .args(["validate"])
        .current_dir(&work_dir)
        .status();
    match validate_status {
        Ok(s) if s.success() => {
            println!(
                "ok: verified {} generated file(s) across {} realm(s) with `{bin}`",
                generated.files.len(),
                program.realms.len()
            );
            ExitCode::SUCCESS
        }
        Ok(s) => {
            eprintln!("error: `{bin} validate` exited with {s}");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("error: failed to execute `{bin} validate`: {e}");
            ExitCode::FAILURE
        }
    }
}

pub fn resolve_engine(engine: VerifyEngine) -> Option<&'static str> {
    let candidates: &[&str] = match engine {
        VerifyEngine::Auto => &["tofu", "terraform"],
        VerifyEngine::Tofu => &["tofu"],
        VerifyEngine::Terraform => &["terraform"],
    };
    candidates.iter().copied().find(|bin| find_in_path(bin))
}

fn create_unique_temp_dir(prefix: &str) -> std::io::Result<PathBuf> {
    let base = env::temp_dir();
    let pid = std::process::id();
    for attempt in 0..32u32 {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = base.join(format!("{prefix}-{pid}-{stamp}-{attempt}"));
        match fs::create_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "exhausted attempts creating unique temp directory",
    ))
}

fn find_in_path(binary: &str) -> bool {
    let Some(path_var) = env::var_os("PATH") else {
        return false;
    };
    for dir in env::split_paths(&path_var) {
        if is_executable(&dir.join(binary)) {
            return true;
        }
        #[cfg(windows)]
        {
            for ext in ["exe", "cmd", "bat"] {
                if is_executable(&dir.join(format!("{binary}.{ext}"))) {
                    return true;
                }
            }
        }
    }
    false
}

fn is_executable(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temp_dir_guard_cleans_up_when_not_kept() {
        let dir = env::temp_dir().join(format!("realmspec-guard-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        assert!(dir.is_dir());
        {
            let _g = TempDirGuard {
                path: dir.clone(),
                keep: false,
            };
        }
        assert!(!dir.exists());
    }

    #[test]
    fn find_in_path_handles_missing_binary() {
        assert!(!find_in_path("__definitely_not_a_real_realmspec_binary__"));
    }
}
