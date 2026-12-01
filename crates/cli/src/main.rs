mod mcp;
mod schema;
mod verify;

use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use realmspec_codegen_hcl::emit;
use realmspec_hir::{Program, lower};
use realmspec_source::{DiagnosticBag, Severity, SourceDb, filter_diagnostics, render_diagnostic};
use realmspec_syntax::{FileAst, format_source, parse_file};
use serde_json::json;

use crate::schema::{LINTS, build_schema_json, render_schema_markdown};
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

    /// Start the Model Context Protocol (MCP) stdio JSON-RPC server for AI agents.
    Mcp,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum InspectStage {
    Ast,
    Ir,
    Symbols,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
    Sarif,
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
        } => cmd_build(&input, &out, clean, dry_run, &allow, use_color),
        Command::Check {
            input,
            deny_warnings,
            allow,
            format,
        } => cmd_check(&input, deny_warnings, &allow, format, use_color),
        Command::Verify {
            input,
            engine,
            deny_warnings,
            allow,
            no_init,
            skip_if_missing,
            keep_dir,
        } => cmd_verify(VerifyOptions {
            input: &input,
            engine,
            deny_warnings,
            allow: &allow,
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
                    println!("{}", serde_json::to_string_pretty(&payload).unwrap());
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
        Command::Mcp => match mcp::McpServer::run_stdio() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("realmspec mcp error: {e}");
                ExitCode::FAILURE
            }
        },
    }
}

pub(crate) fn load_and_compile(
    input: &Path,
    cli_allow: &[String],
) -> Result<(SourceDb, Vec<FileAst>, Program, DiagnosticBag), String> {
    let paths = collect_realm_files(input)?;
    if paths.is_empty() {
        return Err(format!("no `.realm` files found in {}", input.display()));
    }

    let mut db = SourceDb::new();
    let mut asts = Vec::with_capacity(paths.len());
    let mut diags = DiagnosticBag::new();

    for path in paths {
        let text = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        let file_id = db.add_file(&path, text);
        if let Some(parsed) = parse_file(&db, file_id) {
            diags.extend(parsed.diagnostics);
            asts.push(parsed.ast);
        }
    }

    let lowered = lower(&asts);
    diags.extend(lowered.diagnostics.items().iter().cloned());
    let diags = filter_diagnostics(&db, diags, cli_allow);

    Ok((db, asts, lowered.program, diags))
}

fn collect_realm_files(input: &Path) -> Result<Vec<PathBuf>, String> {
    if input.is_file() {
        return Ok(vec![input.to_path_buf()]);
    }
    if !input.is_dir() {
        return Err(format!("input path does not exist: {}", input.display()));
    }
    let mut files = Vec::new();
    collect_recursive(input, &mut files)?;
    files.sort();
    Ok(files)
}

fn collect_recursive(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("failed to read directory {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("directory entry error: {e}"))?;
        let path = entry.path();
        if path.is_dir() {
            collect_recursive(&path, out)?;
        } else if path.extension().and_then(|s| s.to_str()) == Some("realm") {
            out.push(path);
        }
    }
    Ok(())
}

pub(crate) fn print_diagnostics(db: &SourceDb, diags: &DiagnosticBag, color: bool) {
    for d in diags.items() {
        eprint!("{}", render_diagnostic(db, d, color));
    }
}

fn cmd_build(
    input: &Path,
    out_dir: &Path,
    clean: bool,
    dry_run: bool,
    allow: &[String],
    use_color: bool,
) -> ExitCode {
    let (db, _asts, program, diags) = match load_and_compile(input, allow) {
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

    if clean {
        if let Ok(entries) = fs::read_dir(out_dir) {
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

fn cmd_check(
    input: &Path,
    deny_warnings: bool,
    allow: &[String],
    format: OutputFormat,
    use_color: bool,
) -> ExitCode {
    let (db, _asts, program, diags) = match load_and_compile(input, allow) {
        Ok(res) => res,
        Err(msg) => {
            match format {
                OutputFormat::Text => eprintln!("error: {msg}"),
                OutputFormat::Json => println!("{}", json!({ "ok": false, "error": msg })),
                OutputFormat::Sarif => eprintln!("error: {msg}"),
            }
            return ExitCode::FAILURE;
        }
    };

    let failed = diags.has_errors() || (deny_warnings && diags.warning_count() > 0);

    match format {
        OutputFormat::Text => {
            print_diagnostics(&db, &diags, use_color);
            if failed {
                eprintln!(
                    "check failed: {} error(s), {} warning(s)",
                    diags.error_count(),
                    diags.warning_count()
                );
                return ExitCode::FAILURE;
            }
            println!(
                "ok: checked {} file(s), {} realm(s), {} symbol(s) ({} warning(s))",
                db.files().len(),
                program.realms.len(),
                program.symbols.symbols.len(),
                diags.warning_count()
            );
        }
        OutputFormat::Json => {
            let items: Vec<_> = diags
                .items()
                .iter()
                .map(|d| {
                    let loc = db.get(d.primary_span.file).map(|f| {
                        let start = f.lines.line_col(d.primary_span.start);
                        let end = f.lines.line_col(d.primary_span.end);
                        (
                            f.path.display().to_string(),
                            start.line + 1,
                            start.col + 1,
                            end.line + 1,
                            end.col + 1,
                        )
                    });
                    json!({
                        "code": d.code,
                        "severity": d.severity.to_string(),
                        "message": d.message,
                        "help": d.help,
                        "file": loc.as_ref().map(|l| &l.0),
                        "line": loc.as_ref().map(|l| l.1),
                        "column": loc.as_ref().map(|l| l.2),
                        "end_line": loc.as_ref().map(|l| l.3),
                        "end_column": loc.as_ref().map(|l| l.4),
                    })
                })
                .collect();
            let payload = json!({
                "ok": !failed,
                "files": db.files().len(),
                "realms": program.realms.len(),
                "symbols": program.symbols.symbols.len(),
                "errors": diags.error_count(),
                "warnings": diags.warning_count(),
                "diagnostics": items
            });
            println!("{}", serde_json::to_string_pretty(&payload).unwrap());
        }
        OutputFormat::Sarif => {
            let rules: Vec<_> = LINTS
                .iter()
                .map(|(code, sev, desc)| {
                    let level = match *sev {
                        "error" => "error",
                        "warning" => "warning",
                        _ => "note",
                    };
                    json!({
                        "id": code,
                        "shortDescription": { "text": desc },
                        "helpUri": format!(
                            "https://plawn.github.io/realmspec/diagnostics.html#{}",
                            code.to_ascii_lowercase()
                        ),
                        "defaultConfiguration": { "level": level }
                    })
                })
                .collect();
            let results: Vec<_> = diags
                .items()
                .iter()
                .map(|d| {
                    let level = match d.severity {
                        Severity::Error => "error",
                        Severity::Warning => "warning",
                        Severity::Info => "note",
                    };
                    let mut text = d.message.clone();
                    if let Some(help) = &d.help {
                        text.push_str(&format!("\nhelp: {help}"));
                    }
                    let mut entry = json!({
                        "ruleId": d.code,
                        "level": level,
                        "message": { "text": text }
                    });
                    if let Some(f) = db.get(d.primary_span.file) {
                        let start = f.lines.line_col(d.primary_span.start);
                        let end = f.lines.line_col(d.primary_span.end);
                        entry["locations"] = json!([{
                            "physicalLocation": {
                                "artifactLocation": { "uri": f.path.display().to_string() },
                                "region": {
                                    "startLine": start.line + 1,
                                    "startColumn": start.col + 1,
                                    "endLine": end.line + 1,
                                    "endColumn": end.col + 1
                                }
                            }
                        }]);
                    }
                    entry
                })
                .collect();
            let sarif = json!({
                "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                "version": "2.1.0",
                "runs": [{
                    "tool": {
                        "driver": {
                            "name": "realmspec",
                            "version": env!("CARGO_PKG_VERSION"),
                            "informationUri": "https://github.com/Plawn/realmspec",
                            "rules": rules
                        }
                    },
                    "results": results
                }]
            });
            println!("{}", serde_json::to_string_pretty(&sarif).unwrap());
        }
    }

    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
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
    let (db, asts, program, diags) = match load_and_compile(input, &[]) {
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
