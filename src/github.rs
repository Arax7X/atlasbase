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
    let file = source_file(target, &finding.file);
    format!(
        "::{level} file={},line={},title={}::{}",
        escape_property(&file),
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

/// SARIF 2.1.0, which GitHub code scanning reads.
pub fn sarif(target: &Path, report: &Report) -> serde_json::Value {
    let rules: Vec<_> = atlasbase::lint::RULES
        .iter()
        .map(|r| serde_json::json!({ "id": r.id, "shortDescription": { "text": r.summary }, "help": { "text": r.hint } }))
        .collect();
    let results: Vec<_> = report
        .findings
        .iter()
        .map(|f| {
            let level = match f.severity {
                Severity::Error => "error",
                Severity::Warning => "warning",
            };
            serde_json::json!({
                "ruleId": f.rule,
                "level": level,
                "message": { "text": format!("{} {}", f.message, f.hint) },
                "locations": [{ "physicalLocation": {
                    "artifactLocation": { "uri": uri(&source_file(target, &f.file)) },
                    "region": { "startLine": f.line.max(1) },
                } }],
            })
        })
        .collect();
    serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{ "tool": { "driver": { "name": "atlasbase", "rules": rules } }, "results": results }],
    })
}

/// A path as a URI reference: spaces and other odd characters are percent-encoded.
fn uri(path: &str) -> String {
    path.bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'/' | b'.' | b'-' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Where a finding's file is, seen from the folder the command ran in.
fn source_file(target: &Path, name: &str) -> String {
    let file = if target.is_dir() {
        target.join(name)
    } else if target.as_os_str() == "-" {
        Path::new("stdin").to_path_buf()
    } else {
        target.to_path_buf()
    };
    let file = file.to_string_lossy().replace('\\', "/");
    file.trim_start_matches("./").to_string()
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
    let run = |args: &[&str]| -> Result<Vec<String>, String> {
        let output = Command::new("git")
            .arg("-C")
            .arg(folder)
            .args(args)
            .args(["--", &only])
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
    };
    // Compared with the working files, so that a migration not committed yet counts.
    let mut changed = run(&[
        "diff",
        "--name-only",
        "-z",
        "--diff-filter=ACMR",
        "--relative",
        "--merge-base",
        "--end-of-options",
        base,
    ])?;
    // A new file that Git does not follow yet is in no diff.
    changed.extend(run(&["ls-files", "-z", "--others", "--exclude-standard"])?);
    Ok(changed.into_iter().collect())
}

/// Keeps only findings in files changed since `base`. Every file is still read,
/// so row level security added in another migration is still seen.
pub fn keep_changed(report: &mut Report, target: &Path, base: &str) -> Result<(), String> {
    let changed = changed_files(target, base)?;
    // A shared timestamp is reported on whichever name sorts second, which may be
    // the old file although the new one made the clash.
    for finding in &mut report.findings {
        if finding.rule != "duplicate-version" || changed.contains(&finding.file) {
            continue;
        }
        let version = finding.file.split('_').next().unwrap_or_default();
        let newer = changed.iter().find(|name| {
            name.starts_with(&format!("{version}_"))
                && name.ends_with(".sql")
                && !name.contains('/')
        });
        if let Some(newer) = newer {
            finding.message = format!("{newer} has the same timestamp as {}.", finding.file);
            finding.file = newer.clone();
        }
    }
    report
        .findings
        .sort_by(|a, b| (&a.file, a.line, a.rule).cmp(&(&b.file, b.line, b.rule)));
    report.findings.retain(|f| changed.contains(&f.file));
    report.errors = report
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Error)
        .count();
    report.warnings = report.findings.len() - report.errors;
    Ok(())
}
