//! Shared filesystem helpers for discovering `.realm` files (CLI & LSP).

use std::fs;
use std::path::{Path, PathBuf};

/// Collect all `.realm` files from a single file path or recursively from a directory,
/// skipping hidden directories (`.git`, etc.), `target/`, and `node_modules/`.
/// Returns paths sorted deterministically.
pub fn collect_realm_files(input: &Path) -> Result<Vec<PathBuf>, String> {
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
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name.starts_with('.') || name == "target" || name == "node_modules" {
                continue;
            }
            collect_recursive(&path, out)?;
        } else if path.extension().and_then(|s| s.to_str()) == Some("realm") {
            out.push(path);
        }
    }
    Ok(())
}
