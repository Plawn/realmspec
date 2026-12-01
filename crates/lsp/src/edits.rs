use std::collections::BTreeMap;

use realmspec_source::Span;
use realmspec_syntax::format_source;

use crate::protocol::{
    CodeAction, CodeActionParams, DiagnosticFixData, DocumentFormattingParams, Position, Range,
    RenameParams, TextEdit, WorkspaceEdit,
};
use crate::server::LspServer;
use crate::util::{path_to_uri, span_to_lsp_range, uri_to_path};

impl LspServer {
    pub(crate) fn handle_formatting(&self, params: &DocumentFormattingParams) -> Vec<TextEdit> {
        let Some(snap) = self.snapshot.as_ref() else {
            return Vec::new();
        };
        let Some(path) = uri_to_path(&params.text_document.uri) else {
            return Vec::new();
        };
        let Some(&fid) = snap.path_to_file.get(&path) else {
            return Vec::new();
        };
        let Some(file) = snap.db.get(fid) else {
            return Vec::new();
        };
        let formatted = format_source(&file.text);
        if formatted == file.text {
            return Vec::new();
        }
        let (end_line, end_col) = file.lines.utf16_line_col(file.text.len(), &file.text);
        vec![TextEdit {
            range: Range {
                start: Position {
                    line: 0,
                    character: 0,
                },
                end: Position {
                    line: end_line,
                    character: end_col,
                },
            },
            new_text: formatted,
        }]
    }

    pub(crate) fn handle_rename(&self, params: &RenameParams) -> Option<WorkspaceEdit> {
        let (fid, offset) = self.resolve_position(&params.text_document.uri, params.position)?;
        let snap = self.snapshot.as_ref()?;
        let sym = snap.program.symbols.symbol_at(fid, offset)?;

        let mut changes: BTreeMap<String, Vec<TextEdit>> = BTreeMap::new();
        let mut all_spans = Vec::with_capacity(1 + sym.references.len());
        if !sym.def_span.is_dummy() {
            all_spans.push(sym.def_span);
        }
        all_spans.extend(sym.references.iter().copied());

        for span in all_spans {
            let Some(file) = snap.db.get(span.file) else {
                continue;
            };
            let Some(uri) = path_to_uri(&file.path) else {
                continue;
            };
            let slice = file.text.get(span.start..span.end).unwrap_or("");
            let edit_span = if slice.starts_with('"') && slice.ends_with('"') && slice.len() >= 2 {
                // Keep surrounding quotes on string definition spans like `"grafana"`
                Span::new(span.file, span.start + 1, span.end - 1)
            } else if let Some(dot_idx) = slice.rfind('.') {
                // Replace only the leaf identifier in `role.grafana-admin` or `realm.core.group.foo`
                Span::new(span.file, span.start + dot_idx + 1, span.end)
            } else {
                span
            };
            changes.entry(uri).or_default().push(TextEdit {
                range: span_to_lsp_range(&snap.db, edit_span),
                new_text: params.new_name.clone(),
            });
        }

        Some(WorkspaceEdit { changes })
    }

    pub(crate) fn handle_code_action(&self, params: &CodeActionParams) -> Vec<CodeAction> {
        let uri = &params.text_document.uri;
        let mut actions = Vec::new();

        for diag in &params.context.diagnostics {
            let Some(fix) = &diag.data else {
                continue;
            };
            let (title, is_preferred, edit) = match fix {
                DiagnosticFixData::ReplacePrimary { title, replacement } => (
                    title.clone(),
                    Some(true),
                    TextEdit {
                        range: diag.range,
                        new_text: replacement.clone(),
                    },
                ),
                DiagnosticFixData::InsertAfterLine {
                    title,
                    text,
                    preferred,
                } => {
                    let pos = Position {
                        line: diag.range.start.line + 1,
                        character: 0,
                    };
                    (
                        title.clone(),
                        preferred.then_some(true),
                        TextEdit {
                            range: Range {
                                start: pos,
                                end: pos,
                            },
                            new_text: text.clone(),
                        },
                    )
                }
                DiagnosticFixData::InsertBeforeLine {
                    title,
                    text,
                    preferred,
                } => {
                    let pos = Position {
                        line: diag.range.start.line,
                        character: 0,
                    };
                    (
                        title.clone(),
                        preferred.then_some(true),
                        TextEdit {
                            range: Range {
                                start: pos,
                                end: pos,
                            },
                            new_text: text.clone(),
                        },
                    )
                }
            };

            let mut changes = BTreeMap::new();
            changes.insert(uri.clone(), vec![edit]);
            actions.push(CodeAction {
                title,
                kind: "quickfix",
                is_preferred,
                diagnostics: vec![diag.clone()],
                edit: WorkspaceEdit { changes },
            });
        }

        actions
    }
}
