use std::path::Path;
use std::process::ExitCode;

use clap::ValueEnum;
use realmspec_source::{DIAGNOSTIC_CODES, Severity};
use serde::Serialize;
use url::Url;

use crate::{ConfineArgs, load_and_compile, print_diagnostics, print_json};

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum OutputFormat {
    Text,
    Json,
    Sarif,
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

fn build_sarif_log(results: Vec<SarifResult>) -> SarifLog {
    SarifLog {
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
    }
}

fn path_to_sarif_uri(path: &Path) -> String {
    if path.is_absolute()
        && let Ok(url) = Url::from_file_path(path)
    {
        return url.to_string();
    }
    path.to_string_lossy().replace('\\', "/")
}

pub(crate) fn cmd_check(
    input: &Path,
    deny_warnings: bool,
    allow: &[String],
    confine: &ConfineArgs,
    format: OutputFormat,
    use_color: bool,
) -> ExitCode {
    let (db, _asts, program, diags) = match load_and_compile(input, allow, confine) {
        Ok(res) => res,
        Err(msg) => {
            match format {
                OutputFormat::Text => eprintln!("error: {msg}"),
                OutputFormat::Json => print_json(&JsonErrorOutput {
                    ok: false,
                    error: &msg,
                }),
                OutputFormat::Sarif => {
                    print_json(&build_sarif_log(vec![SarifResult {
                        rule_id: "E001",
                        level: "error",
                        message: SarifText { text: msg },
                        locations: Vec::new(),
                    }]));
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
            print_json(&build_sarif_log(results));
        }
    }

    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
