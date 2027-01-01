mod github;

/// `println!`, except that a reader that stops early, as `head` does, ends the
/// program quietly instead of with a panic.
macro_rules! println {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        if let Err(error) = writeln!(std::io::stdout(), $($arg)*) {
            if error.kind() == std::io::ErrorKind::BrokenPipe {
                std::process::exit(141);
            }
            panic!("failed printing to stdout: {error}");
        }
    }};
}

/// `print!`, except that a reader that stops early, as `head` does, ends the
/// program quietly instead of with a panic.
macro_rules! print {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        if let Err(error) = write!(std::io::stdout(), $($arg)*) {
            if error.kind() == std::io::ErrorKind::BrokenPipe {
                std::process::exit(141);
            }
            panic!("failed printing to stdout: {error}");
        }
    }};
}

use atlasbase::lint::{Severity, RULES};
use atlasbase::{lint_path, lint_text, valid_key, valid_project_url, Report, DEFAULT_MIGRATIONS};
use clap::{Parser, Subcommand};
use reqwest::{Client, StatusCode};
use serde::Serialize;
use std::io::{IsTerminal, Read};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "atlasbase", version)]
#[command(about = "Catch risky Supabase migrations before they reach your database")]
struct Cli {
    /// Emit machine-readable JSON
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Check migration files for risky SQL (default folder: supabase/migrations; use - for stdin)
    Lint {
        path: Option<PathBuf>,
        /// Fail on warnings too
        #[arg(long)]
        strict: bool,
        /// Print findings as GitHub Actions annotations
        #[arg(long, conflicts_with = "json")]
        github: bool,
        /// Print the findings as a table for a pull request comment
        #[arg(long, conflicts_with_all = ["json", "github"])]
        markdown: bool,
        /// Print SARIF 2.1.0 for GitHub code scanning
        #[arg(long, conflicts_with_all = ["json", "github", "markdown"])]
        sarif: bool,
        /// Only report files added or changed since this Git commit or branch
        #[arg(long, value_name = "REF")]
        changed_since: Option<String>,
        /// Turn a rule off for the whole run (repeat, or separate with commas)
        #[arg(long, value_name = "RULE", value_delimiter = ',')]
        disable: Vec<String>,
    },
    /// List the lint rules
    Rules,
    /// Show whether SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY are set and valid
    Doctor,
    /// Check that the configured project's REST API responds
    Status,
}

#[derive(Serialize)]
struct Diagnostic {
    name: &'static str,
    configured: bool,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Lint {
            path,
            strict,
            github,
            markdown,
            sarif,
            changed_since,
            disable,
        } => {
            // A mistyped name must not look like the rule was turned off.
            let unknown = disable
                .iter()
                .map(|d| d.trim())
                .find(|d| !d.is_empty() && RULES.iter().all(|r| r.id != *d));
            if let Some(name) = unknown {
                eprintln!("Unknown rule `{name}`. Run `atlasbase rules` to list them.");
                return ExitCode::from(2);
            }
            let disable: Vec<String> = disable.iter().map(|d| d.trim().to_string()).collect();
            let format = if sarif {
                Format::Sarif
            } else if markdown {
                Format::Markdown
            } else if github {
                Format::Github
            } else if cli.json {
                Format::Json
            } else {
                Format::Text
            };
            lint(path, strict, format, changed_since, &disable)
        }
        Commands::Rules => rules(cli.json),
        Commands::Doctor => doctor(cli.json),
        Commands::Status => status(cli.json).await,
    }
}

fn paint(code: &str, text: &str) -> String {
    if std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none() {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Format {
    Text,
    Json,
    Github,
    Markdown,
    Sarif,
}

fn lint(
    path: Option<PathBuf>,
    strict: bool,
    format: Format,
    changed_since: Option<String>,
    disable: &[String],
) -> ExitCode {
    let annotate = format == Format::Github;
    let from_stdin = path.as_deref().is_some_and(|p| p.to_str() == Some("-"));
    if from_stdin && (annotate || changed_since.is_some()) {
        eprintln!("--github and --changed-since need files, not standard input");
        return ExitCode::from(2);
    }
    let target = path
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_MIGRATIONS));
    let mut report: Report = match path.as_deref().map(|p| p.to_str() == Some("-")) {
        Some(true) => {
            let mut source = String::new();
            if let Err(e) = std::io::stdin().read_to_string(&mut source) {
                eprintln!("Couldn't read standard input: {e}");
                return ExitCode::from(2);
            }
            lint_text("stdin", &source)
        }
        _ => {
            let path = path.unwrap_or_else(|| PathBuf::from(DEFAULT_MIGRATIONS));
            match lint_path(&path) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("Couldn't read {}: {e}", path.display());
                    return ExitCode::from(2);
                }
            }
        }
    };

    report.disable(disable);

    if let Some(base) = &changed_since {
        if let Err(e) = github::keep_changed(&mut report, &target, base) {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    }

    if annotate {
        for f in &report.findings {
            println!("{}", github::annotation(&target, f));
        }
        println!(
            "{} file(s) checked: {} error(s), {} warning(s).",
            report.files, report.errors, report.warnings
        );
    } else if format == Format::Sarif {
        let log = github::sarif(&target, &report);
        println!(
            "{}",
            serde_json::to_string_pretty(&log).expect("serializable")
        );
    } else if format == Format::Markdown {
        print!("{}", github::markdown(&report));
    } else if format == Format::Json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("serializable")
        );
    } else {
        for f in &report.findings {
            let level = match f.severity {
                Severity::Error => paint("31;1", "error"),
                Severity::Warning => paint("33;1", "warning"),
            };
            println!("{}:{}: {level} [{}] {}", f.file, f.line, f.rule, f.message);
            println!("  {}", paint("2", f.hint));
        }
        let files = if report.files == 1 { "file" } else { "files" };
        if report.findings.is_empty() {
            println!(
                "{} {} {files} checked, no problems found.",
                paint("32;1", "✓"),
                report.files
            );
        } else {
            println!(
                "\n{} {files} checked: {} error(s), {} warning(s).",
                report.files, report.errors, report.warnings
            );
        }
    }
    if report.failed(strict) {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn rules(json: bool) -> ExitCode {
    if json {
        let list: Vec<_> = RULES.iter().map(|r| serde_json::json!({ "id": r.id, "severity": r.severity, "summary": r.summary, "hint": r.hint })).collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&list).expect("serializable")
        );
    } else {
        for r in RULES {
            let level = if r.severity == Severity::Error {
                "error  "
            } else {
                "warning"
            };
            println!("{level}  {:<30} {}", r.id, r.summary);
        }
        println!("\nSilence a rule for one statement with a comment just above it:\n  -- atlasbase: allow drop-table");
    }
    ExitCode::SUCCESS
}

fn doctor(json: bool) -> ExitCode {
    let url_valid = std::env::var("SUPABASE_URL")
        .ok()
        .as_deref()
        .is_some_and(valid_project_url);
    let key_valid = std::env::var("SUPABASE_SERVICE_ROLE_KEY")
        .ok()
        .as_deref()
        .is_some_and(valid_key);
    let migrations = std::path::Path::new(DEFAULT_MIGRATIONS).is_dir();
    let ready = url_valid && key_valid;
    if json {
        let diagnostics = [
            Diagnostic {
                name: "SUPABASE_URL",
                configured: url_valid,
            },
            Diagnostic {
                name: "SUPABASE_SERVICE_ROLE_KEY",
                configured: key_valid,
            },
            Diagnostic {
                name: DEFAULT_MIGRATIONS,
                configured: migrations,
            },
        ];
        println!(
            "{}",
            serde_json::json!({ "ready": ready, "diagnostics": diagnostics })
        );
    } else {
        println!("AtlasBase project check");
        for (name, ok) in [
            ("SUPABASE_URL", url_valid),
            ("SUPABASE_SERVICE_ROLE_KEY", key_valid),
            (DEFAULT_MIGRATIONS, migrations),
        ] {
            let mark = if ok {
                paint("32", "✓")
            } else {
                paint("31", "✗")
            };
            let note = if ok {
                "found"
            } else if name == DEFAULT_MIGRATIONS {
                "not found (run from your project folder)"
            } else {
                "missing or invalid"
            };
            println!("  {mark} {name}: {note}");
        }
    }
    if ready {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

async fn status(json: bool) -> ExitCode {
    let url = std::env::var("SUPABASE_URL")
        .ok()
        .filter(|v| valid_project_url(v));
    let key = std::env::var("SUPABASE_SERVICE_ROLE_KEY")
        .ok()
        .filter(|v| valid_key(v));
    let (Some(url), Some(key)) = (url, key) else {
        eprintln!("Run `atlasbase doctor` and set valid SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY values.");
        return ExitCode::FAILURE;
    };
    let endpoint = format!("{}/rest/v1/", url.trim_end_matches('/'));
    match Client::new()
        .get(&endpoint)
        .header("apikey", &key)
        .header("Authorization", format!("Bearer {key}"))
        .send()
        .await
    {
        Ok(response) => {
            let reachable = matches!(
                response.status(),
                StatusCode::OK | StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
            );
            if json {
                println!(
                    "{}",
                    serde_json::json!({ "reachable": reachable, "status": response.status().as_u16() })
                );
            } else {
                println!(
                    "Supabase REST endpoint: {endpoint}\nHTTP status: {}",
                    response.status()
                );
            }
            if reachable {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(error) => {
            eprintln!("Unable to reach the Supabase REST endpoint: {error}");
            ExitCode::FAILURE
        }
    }
}
