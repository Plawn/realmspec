mod schema;
mod verify;

use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use realmspec_codegen_hcl::emit;
use realmspec_hir::{Program, lower};
use realmspec_source::{
    DIAGNOSTIC_CODES, DiagnosticBag, Severity, SourceDb, collect_realm_files, filter_diagnostics,
    render_diagnostic,
};
use realmspec_syntax::{FileAst, format_source, parse_file};
use serde::Serialize;
use url::Url;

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

fn print_json<T: Serialize>(value: &T) {
    match serde_json::to_string_pretty(value) {
        Ok(s) => println!("{s}"),
        Err(e) => eprintln!("error: failed to serialize JSON output: {e}"),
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

// ── Typed JSON & SARIF 2.1.0 output models ──────────────────────────────────

#[derive(Serialize)]
struct JsonErrorOutput<'a> {
    ok: bool,
    error: &'a str,
}

#[derive(Serialize)]
struct JsonDiagnosticItem {
    code: &'static str,
    severity: String,
    message: String,
    help: Option<String>,
    file: Option<String>,
    line: Option<u32>,
    column: Option<u32>,
    end_line: Option<u32>,
    end_column: Option<u32>,
}

#[derive(Serialize)]
struct JsonCheckOutput {
    ok: bool,
    files: usize,
    realms: usize,
    symbols: usize,
    errors: usize,
    warnings: usize,
    diagnostics: Vec<JsonDiagnosticItem>,
}

#[derive(Serialize)]
struct SarifLog {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: Vec<SarifRun>,
}

#[derive(Serialize)]
struct SarifRun {
    tool: SarifTool,
    results: Vec<SarifResult>,
}

#[derive(Serialize)]
struct SarifTool {
    driver: SarifDriver,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifDriver {
    name: &'static str,
    version: &'static str,
    information_uri: &'static str,
    rules: Vec<SarifRule>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRule {
    id: &'static str,
    short_description: SarifText,
    help_uri: String,
    default_configuration: SarifRuleConfig,
}

#[derive(Serialize)]
struct SarifRuleConfig {
    level: &'static str,
}

#[derive(Serialize)]
struct SarifText {
    text: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult {
    rule_id: &'static str,
    level: &'static str,
    message: SarifText,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    locations: Vec<SarifLocation>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifLocation {
    physical_location: SarifPhysicalLocation,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifPhysicalLocation {
    artifact_location: SarifArtifactLocation,
    region: SarifRegion,
}

#[derive(Serialize)]
struct SarifArtifactLocation {
    uri: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRegion {
    start_line: u32,
    start_column: u32,
    end_line: u32,
    end_column: u32,
}

fn sarif_level(sev: Severity) -> &'static str {
    match sev {
        Severity::Error => "error",
        Severity::Warning => "warning",
        Severity::Info => "note",
    }
}

fn sarif_rules() -> Vec<SarifRule> {
    DIAGNOSTIC_CODES
        .iter()
        .map(|d| SarifRule {
            id: d.code,
            short_description: SarifText {
                text: d.summary.to_string(),
            },
            help_uri: format!(
                "https://plawn.github.io/realmspec/diagnostics.html#{}",
                d.code.to_ascii_lowercase()
            ),
            default_configuration: SarifRuleConfig {
                level: sarif_level(d.severity),
            },
        })
        .collect()
}

fn path_to_sarif_uri(path: &Path) -> String {
    if path.is_absolute() {
        if let Ok(url) = Url::from_file_path(path) {
            return url.to_string();
        }
    }
    path.to_string_lossy().replace('\\', "/")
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
                OutputFormat::Json => print_json(&JsonErrorOutput {
                    ok: false,
                    error: &msg,
                }),
                OutputFormat::Sarif => {
                    let log = SarifLog {
                        schema: "https://json.schemastore.org/sarif-2.1.0.json",
                        version: "2.1.0",
                        runs: vec![SarifRun {
                            tool: SarifTool {
                                driver: SarifDriver {
                                    name: "realmspec",
                                    version: env!("CARGO_PKG_VERSION"),
                                    information_uri: "https://github.com/Plawn/realmspec",
                                    rules: sarif_rules(),
                                },
                            },
                            results: vec![SarifResult {
                                rule_id: "E001",
                                level: "error",
                                message: SarifText { text: msg },
                                locations: Vec::new(),
                            }],
                        }],
                    };
                    print_json(&log);
                }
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
            let items = diags
                .items()
                .iter()
                .map(|d| {
                    let loc = db.get(d.primary_span.file).map(|f| {
                        let (sl, sc) = f.lines.utf16_line_col(d.primary_span.start, &f.text);
                        let (el, ec) = f.lines.utf16_line_col(d.primary_span.end, &f.text);
                        (f.path.display().to_string(), sl + 1, sc + 1, el + 1, ec + 1)
                    });
                    JsonDiagnosticItem {
                        code: d.code,
                        severity: d.severity.to_string(),
                        message: d.message.clone(),
                        help: d.help.clone(),
                        file: loc.as_ref().map(|l| l.0.clone()),
                        line: loc.as_ref().map(|l| l.1),
                        column: loc.as_ref().map(|l| l.2),
                        end_line: loc.as_ref().map(|l| l.3),
                        end_column: loc.as_ref().map(|l| l.4),
                    }
                })
                .collect();
            print_json(&JsonCheckOutput {
                ok: !failed,
                files: db.files().len(),
                realms: program.realms.len(),
                symbols: program.symbols.symbols.len(),
                errors: diags.error_count(),
                warnings: diags.warning_count(),
                diagnostics: items,
            });
        }
        OutputFormat::Sarif => {
            let results = diags
                .items()
                .iter()
                .map(|d| {
                    let mut text = d.message.clone();
                    if let Some(help) = &d.help {
                        text.push_str(&format!("\nhelp: {help}"));
                    }
                    let locations = db
                        .get(d.primary_span.file)
                        .map(|f| {
                            let (sl, sc) = f.lines.utf16_line_col(d.primary_span.start, &f.text);
                            let (el, ec) = f.lines.utf16_line_col(d.primary_span.end, &f.text);
                            vec![SarifLocation {
                                physical_location: SarifPhysicalLocation {
                                    artifact_location: SarifArtifactLocation {
                                        uri: path_to_sarif_uri(&f.path),
                                    },
                                    region: SarifRegion {
                                        start_line: sl + 1,
                                        start_column: sc + 1,
                                        end_line: el + 1,
                                        end_column: ec + 1,
                                    },
                                },
                            }]
                        })
                        .unwrap_or_default();
                    SarifResult {
                        rule_id: d.code,
                        level: sarif_level(d.severity),
                        message: SarifText { text },
                        locations,
                    }
                })
                .collect();
            let sarif = SarifLog {
                schema: "https://json.schemastore.org/sarif-2.1.0.json",
                version: "2.1.0",
                runs: vec![SarifRun {
                    tool: SarifTool {
                        driver: SarifDriver {
                            name: "realmspec",
                            version: env!("CARGO_PKG_VERSION"),
                            information_uri: "https://github.com/Plawn/realmspec",
                            rules: sarif_rules(),
                        },
                    },
                    results,
                }],
            };
            print_json(&sarif);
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
