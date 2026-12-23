mod build;
mod check;
mod schema;
mod verify;

use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use realmspec_hir::{Program, RealmName, lower, lower_confined};
use realmspec_source::{
    DiagnosticBag, SourceDb, collect_realm_files, filter_diagnostics, render_diagnostic,
};
use realmspec_syntax::{FileAst, format_source, parse_file};
use serde::Serialize;

use crate::build::cmd_build;
use crate::check::{OutputFormat, cmd_check};
use crate::schema::{build_schema_json, render_schema_markdown};
use crate::verify::{VerifyEngine, VerifyOptions, cmd_verify};

/// Keycloak-native DSL compiler targeting OpenTofu / Terraform HCL (`keycloak/keycloak ~> 5.x`).
#[derive(Debug, Parser)]
#[command(name = "realmspec", version, about)]
struct Cli {
    /// Disable ANSI color in diagnostics
    #[arg(long, global = true)]
    no_color: bool,

    #[command(subcommand)]
    command: Command,
}

/// Compile `input` as an untrusted policy limited to one realm.
#[derive(Debug, Default, Args)]
pub(crate) struct ConfineArgs {
    /// Treat `input` as an untrusted policy that may only describe the inside of this realm (`E401`)
    #[arg(long, value_name = "REALM")]
    confine: Option<String>,

    /// Trusted `.realm` file or directory the confined policy builds on (repeatable)
    #[arg(long, value_name = "PATH", requires = "confine")]
    platform: Vec<PathBuf>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Compile `.realm` source file(s) into deterministic `.gen.tf` files (one per realm).
    Build {
        /// Input `.realm` file or directory containing `.realm` files
        input: PathBuf,

        /// Output directory where `*.gen.tf` files will be written
        #[arg(short, long)]
        out: PathBuf,

        /// Remove stale `*.gen.tf` files in the output directory before writing
        #[arg(long)]
        clean: bool,

        /// Print generated files to stdout instead of writing them to disk
        #[arg(long)]
        dry_run: bool,

        /// Suppress specific warning/info codes (comma-separated or repeated, e.g. `--allow W303,W305`)
        #[arg(long, value_delimiter = ',')]
        allow: Vec<String>,

        #[command(flatten)]
        confine: ConfineArgs,
    },

    /// Parse, resolve, and run static Keycloak lints without writing any files.
    Check {
        /// Input `.realm` file or directory containing `.realm` files
        input: PathBuf,

        /// Exit with non-zero status if any warning is emitted
        #[arg(long)]
        deny_warnings: bool,

        /// Suppress specific warning/info codes (comma-separated or repeated, e.g. `--allow W303,W305`)
        #[arg(long, value_delimiter = ',')]
        allow: Vec<String>,

        #[command(flatten)]
        confine: ConfineArgs,

        /// Output format (`text` for terminal, `json` for CI/LLMs, `sarif` for SARIF 2.1.0 / GitHub Code Scanning)
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },

    /// Compile `.realm` to a temporary directory and validate the generated HCL with `tofu` / `terraform`.
    Verify {
        /// Input `.realm` file or directory containing `.realm` files
        input: PathBuf,

        /// HCL engine to invoke (`auto` tries `tofu` then `terraform`)
        #[arg(long, value_enum, default_value_t = VerifyEngine::Auto)]
        engine: VerifyEngine,

        /// Exit with non-zero status if any RealmSpec warning is emitted
        #[arg(long)]
        deny_warnings: bool,

        /// Suppress specific warning/info codes (comma-separated or repeated, e.g. `--allow W303,W305`)
        #[arg(long, value_delimiter = ',')]
        allow: Vec<String>,

        #[command(flatten)]
        confine: ConfineArgs,

        /// Skip `<engine> init -backend=false` (useful with `--keep-dir` already initialized)
        #[arg(long)]
        no_init: bool,

        /// Succeed with a warning if neither `tofu` nor `terraform` is found in PATH
        #[arg(long)]
        skip_if_missing: bool,

        /// Write generated files into this directory instead of a temporary directory (and keep it)
        #[arg(long)]
        keep_dir: Option<PathBuf>,
    },

    /// Format `.realm` source file(s) canonically (preserving comments and `hcl { ... }` blocks).
    Fmt {
        /// Input `.realm` file or directory containing `.realm` files
        input: PathBuf,

        /// Check whether files are formatted without modifying them (exits non-zero if unformatted)
        #[arg(long)]
        check: bool,
    },

    /// Print the live RealmSpec DSL reference (blocks, attributes, archetypes, authenticators, scopes, lints).
    /// Useful as ground-truth context for humans and LLMs.
    Schema {
        /// Output format (`markdown` or `json`)
        #[arg(long, value_enum, default_value_t = SchemaFormat::Markdown)]
        format: SchemaFormat,

        /// Optional block keyword filter (e.g. `client`, `smtp`, `idp`, `realm`)
        #[arg(long)]
        block: Option<String>,
    },

    /// Print the complete RealmSpec language reference (`docs/LANGUAGE.md`) for humans & LLMs.
    Doc,

    /// Inspect internal compiler representations (useful for debugging and LSP work).
    Inspect {
        #[arg(value_enum)]
        stage: InspectStage,

        /// Input `.realm` file or directory containing `.realm` files
        input: PathBuf,
    },

    /// Start the Language Server Protocol (LSP 3.17) server over stdio.
    Lsp,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum InspectStage {
    Ast,
    Ir,
    Symbols,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SchemaFormat {
    Markdown,
    Json,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let use_color = !cli.no_color && std::io::stderr().is_terminal();

    match cli.command {
        Command::Build {
            input,
            out,
            clean,
            dry_run,
            allow,
            confine,
        } => cmd_build(&input, &out, clean, dry_run, &allow, &confine, use_color),
        Command::Check {
            input,
            deny_warnings,
            allow,
            confine,
            format,
        } => cmd_check(&input, deny_warnings, &allow, &confine, format, use_color),
        Command::Verify {
            input,
            engine,
            deny_warnings,
            allow,
            confine,
            no_init,
            skip_if_missing,
            keep_dir,
        } => cmd_verify(VerifyOptions {
            input: &input,
            engine,
            deny_warnings,
            allow: &allow,
            confine: &confine,
            no_init,
            skip_if_missing,
            keep_dir: keep_dir.as_deref(),
            use_color,
        }),
        Command::Fmt { input, check } => cmd_fmt(&input, check),
        Command::Schema { format, block } => {
            match format {
                SchemaFormat::Json => {
                    let payload = build_schema_json(block.as_deref());
                    print_json(&payload);
                }
                SchemaFormat::Markdown => {
                    print!("{}", render_schema_markdown(block.as_deref()));
                }
            }
            ExitCode::SUCCESS
        }
        Command::Doc => {
            print!("{}", include_str!("../../../docs/LANGUAGE.md"));
            ExitCode::SUCCESS
        }
        Command::Inspect { stage, input } => cmd_inspect(stage, &input, use_color),
        Command::Lsp => {
            let mut server = realmspec_lsp::LspServer::new();
            match server.run_stdio() {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("realmspec lsp error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

pub(crate) fn print_json<T: Serialize>(value: &T) {
    match serde_json::to_string_pretty(value) {
        Ok(s) => println!("{s}"),
        Err(e) => eprintln!("error: failed to serialize JSON output: {e}"),
    }
}

fn parse_path(
    path: &Path,
    db: &mut SourceDb,
    diags: &mut DiagnosticBag,
) -> Result<Vec<FileAst>, String> {
    let paths = collect_realm_files(path)?;
    if paths.is_empty() {
        return Err(format!("no `.realm` files found in {}", path.display()));
    }
    let mut asts = Vec::with_capacity(paths.len());
    for path in paths {
        let text = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        let file_id = db.add_file(&path, text);
        if let Some(parsed) = parse_file(db, file_id) {
            diags.extend(parsed.diagnostics);
            asts.push(parsed.ast);
        }
    }
    Ok(asts)
}

pub(crate) fn load_and_compile(
    input: &Path,
    cli_allow: &[String],
    confine: &ConfineArgs,
) -> Result<(SourceDb, Vec<FileAst>, Program, DiagnosticBag), String> {
    let mut db = SourceDb::new();
    let mut diags = DiagnosticBag::new();
    let asts = parse_path(input, &mut db, &mut diags)?;

    let lowered = match &confine.confine {
        Some(realm) => {
            let mut platform = Vec::new();
            for path in &confine.platform {
                platform.extend(parse_path(path, &mut db, &mut diags)?);
            }
            lower_confined(&platform, &asts, &RealmName::from(realm.clone()))
        }
        None => lower(&asts),
    };
    diags.extend(lowered.diagnostics.items().iter().cloned());
    let diags = filter_diagnostics(&db, diags, cli_allow);

    Ok((db, asts, lowered.program, diags))
}

pub(crate) fn print_diagnostics(db: &SourceDb, diags: &DiagnosticBag, color: bool) {
    for d in diags.items() {
        eprint!("{}", render_diagnostic(db, d, color));
    }
}

fn cmd_fmt(input: &Path, check: bool) -> ExitCode {
    let paths = match collect_realm_files(input) {
        Ok(p) if !p.is_empty() => p,
        Ok(_) => {
            eprintln!("error: no `.realm` files found in {}", input.display());
            return ExitCode::FAILURE;
        }
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::FAILURE;
        }
    };

    let mut changed = 0usize;
    for path in &paths {
        let orig = match fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error: failed to read {}: {e}", path.display());
                return ExitCode::FAILURE;
            }
        };
        let formatted = format_source(&orig);
        if formatted != orig {
            changed += 1;
            if check {
                eprintln!("needs formatting: {}", path.display());
            } else if let Err(e) = fs::write(path, &formatted) {
                eprintln!("error: failed to write {}: {e}", path.display());
                return ExitCode::FAILURE;
            } else {
                println!("formatted {}", path.display());
            }
        }
    }

    if check && changed > 0 {
        eprintln!("{changed} file(s) need formatting (run `realmspec fmt`)");
        ExitCode::FAILURE
    } else {
        if !check && changed == 0 {
            println!("ok: {} file(s) already formatted", paths.len());
        }
        ExitCode::SUCCESS
    }
}

fn cmd_inspect(stage: InspectStage, input: &Path, use_color: bool) -> ExitCode {
    let (db, asts, program, diags) = match load_and_compile(input, &[], &ConfineArgs::default()) {
        Ok(res) => res,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::FAILURE;
        }
    };
    print_diagnostics(&db, &diags, use_color);

    match stage {
        InspectStage::Ast => println!("{asts:#?}"),
        InspectStage::Ir => println!("{program:#?}"),
        InspectStage::Symbols => {
            for sym in &program.symbols.symbols {
                let loc = db
                    .get(sym.def_span.file)
                    .map(|f| {
                        let lc = f.lines.line_col(sym.def_span.start);
                        format!("{}:{}:{}", f.path.display(), lc.line + 1, lc.col + 1)
                    })
                    .unwrap_or_else(|| "<generated>".to_string());
                println!(
                    "{:?}\t{}\tdef={}\trefs={}",
                    sym.kind,
                    sym.qualified_name,
                    loc,
                    sym.references.len()
                );
            }
        }
    }

    if diags.has_errors() {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
