//! GitHub Actions output and "only what this change touches" filtering.

use atlasbase::lint::{Finding, Severity};
use atlasbase::Report;
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

fn escape_data(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

fn escape_property(s: &str) -> String {
    escape_data(s).replace(':', "%3A").replace(',', "%2C")
}

/// A workflow command that GitHub shows on the line of the pull request.
/// `target` is the file or folder that was linted.
pub fn annotation(target: &Path, finding: &Finding) -> String {
    let level = match finding.severity {
        Severity::Error => "error",
        Severity::Warning => "warning",
    };
    let file = if target.is_dir() {
        target.join(&finding.file)
    } else {
        target.to_path_buf()
    };
    let file = file.to_string_lossy().replace('\\', "/");
    format!(
        "::{level} file={},line={},title={}::{}",
        escape_property(file.trim_start_matches("./")),
        finding.line,
        escape_property(&format!("atlasbase: {}", finding.rule)),
        escape_data(&format!("{} {}", finding.message, finding.hint)),
    )
}

/// The findings as a table that can be pasted into a pull request.
pub fn markdown(report: &Report) -> String {
    let cell = |s: &str| s.replace(['\r', '\n'], " ").replace('|', "\\|");
    if report.findings.is_empty() {
        return format!("No problems in {} checked file(s).\n", report.files);
    }
    let mut out = String::from("| Level | Where | Rule | Finding |\n|---|---|---|---|\n");
    for f in &report.findings {
        let level = match f.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        out.push_str(&format!(
            "| {level} | {}:{} | {} | {} {} |\n",
            cell(&f.file),
            f.line,
            f.rule,
            cell(&f.message),
            cell(f.hint),
        ));
    }
    out.push_str(&format!(
        "\n{} file(s) checked: {} error(s), {} warning(s).\n",
        report.files, report.errors, report.warnings
    ));
    out
}

/// Names of the files under `target` that were added or changed since `base`.
fn changed_files(target: &Path, base: &str) -> Result<BTreeSet<String>, String> {
    let (folder, only) = if target.is_dir() {
        (target, ".".to_string())
    } else {
        let parent = target.parent().filter(|p| !p.as_os_str().is_empty());
        let name = target.file_name().unwrap_or_default().to_string_lossy();
        (parent.unwrap_or(Path::new(".")), name.into_owned())
    };
    let output = Command::new("git")
        .arg("-C")
        .arg(folder)
        .args([
            "diff",
            "--name-only",
            "-z",
            "--diff-filter=ACMR",
            "--relative",
        ])
        .args(["--end-of-options", &format!("{base}...HEAD"), "--", &only])
        .output()
        .map_err(|e| format!("couldn't run git: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "couldn't compare with `{base}` (in GitHub Actions, check out with fetch-depth: 0): {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .split('\0')
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .collect())
}

/// Keeps only findings in files changed since `base`. Every file is still read,
/// so row level security added in another migration is still seen.
pub fn keep_changed(report: &mut Report, target: &Path, base: &str) -> Result<(), String> {
    let changed = changed_files(target, base)?;
    report.findings.retain(|f| changed.contains(&f.file));
    report.errors = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Error)
        .count();
    report.warnings = report.findings.len() - report.errors;
    Ok(())
}
