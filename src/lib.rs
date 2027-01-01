//! AtlasBase: checks for Supabase projects.
//!
//! The main feature is a migration linter: point it at `supabase/migrations`
//! and it reports risky SQL before it reaches your database.

pub mod lint;
pub mod sql;

use lint::{check_filenames, finish, lint_source, Finding, Severity, State};
use serde::Serialize;
use std::path::Path;

#[derive(Debug, Serialize)]
pub struct Report {
    pub files: usize,
    pub errors: usize,
    pub warnings: usize,
    pub findings: Vec<Finding>,
}

impl Report {
    fn from(files: usize, mut findings: Vec<Finding>) -> Self {
        findings.sort_by(|a, b| (&a.file, a.line, a.rule).cmp(&(&b.file, b.line, b.rule)));
        let errors = findings
            .iter()
            .filter(|f| f.severity == Severity::Error)
            .count();
        Report {
            files,
            errors,
            warnings: findings.len() - errors,
            findings,
        }
    }

    /// Leaves out the rules a project has decided not to follow.
    pub fn disable(&mut self, rules: &[String]) {
        self.findings.retain(|f| !rules.iter().any(|r| r == f.rule));
        *self = Report::from(self.files, std::mem::take(&mut self.findings));
    }

    /// Exit code: 1 for errors, or for warnings in strict mode.
    pub fn failed(&self, strict: bool) -> bool {
        self.errors > 0 || (strict && self.warnings > 0)
    }
}

/// Lints a single SQL text (used by tests and stdin).
pub fn lint_text(name: &str, source: &str) -> Report {
    let mut state = State::default();
    let mut findings = lint_source(name, source, &mut state);
    findings.extend(finish(&state));
    Report::from(1, findings)
}

/// Lints every `.sql` file in a migrations folder, in file-name order, or a single file.
pub fn lint_path(path: &Path) -> std::io::Result<Report> {
    if path.is_file() {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        return Ok(lint_text(&name, &std::fs::read_to_string(path)?));
    }
    let mut names: Vec<String> = std::fs::read_dir(path)?
        .filter_map(Result::ok)
        .filter(|e| e.path().is_file())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".sql"))
        .collect();
    names.sort();

    // `supabase/` or the project folder would otherwise look clean.
    if names.is_empty() {
        let inside = ["migrations", "supabase/migrations"]
            .iter()
            .map(|folder| path.join(folder))
            .find(|folder| folder.is_dir());
        if let Some(folder) = inside {
            return Err(std::io::Error::other(format!(
                "it holds no .sql files; did you mean {}?",
                folder.display()
            )));
        }
    }

    let mut state = State::default();
    let mut findings = check_filenames(&names);
    for name in &names {
        let source = std::fs::read_to_string(path.join(name))?;
        findings.extend(lint_source(name, &source, &mut state));
    }
    findings.extend(finish(&state));
    Ok(Report::from(names.len(), findings))
}

/// Checks for `atlasbase doctor`. Never returns or prints the key itself.
pub fn valid_project_url(value: &str) -> bool {
    reqwest::Url::parse(value)
        .ok()
        .is_some_and(|url| matches!(url.scheme(), "https" | "http") && url.host_str().is_some())
}

pub fn valid_key(value: &str) -> bool {
    let value = value.trim();
    value.len() >= 20 && !value.chars().any(char::is_whitespace)
}

/// Default location of migrations in a Supabase project.
pub const DEFAULT_MIGRATIONS: &str = "supabase/migrations";
