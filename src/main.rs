use clap::{Parser, Subcommand};
use reqwest::{Client, StatusCode, Url};
use serde::Serialize;

#[derive(Parser)]
#[command(name = "atlasbase")]
#[command(about = "A focused CLI for Supabase project health and migration workflows")]
struct Cli {
    /// Emit machine-readable JSON
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Show whether required Supabase configuration is available
    Doctor,
    /// Check whether the configured Supabase REST endpoint responds
    Status,
    /// Print an ordered migration workflow
    Plan,
}

#[derive(Serialize)]
struct Diagnostic {
    name: &'static str,
    configured: bool,
}

#[derive(Serialize)]
struct DoctorReport {
    ready: bool,
    diagnostics: Vec<Diagnostic>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Doctor => {
            let url = std::env::var("SUPABASE_URL").ok();
            let key = std::env::var("SUPABASE_SERVICE_ROLE_KEY").ok();
            let url_valid = url.as_deref().is_some_and(valid_project_url);
            let key_valid = key.as_deref().is_some_and(valid_key);
            let ready = url_valid && key_valid;

            if cli.json {
                let report = DoctorReport {
                    ready,
                    diagnostics: vec![
                        Diagnostic {
                            name: "SUPABASE_URL",
                            configured: url_valid,
                        },
                        Diagnostic {
                            name: "SUPABASE_SERVICE_ROLE_KEY",
                            configured: key_valid,
                        },
                    ],
                };
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("AtlasBase project diagnostics");
                print_setting("SUPABASE_URL", url_valid);
                print_setting("SUPABASE_SERVICE_ROLE_KEY", key_valid);
            }

            if !ready {
                std::process::exit(1);
            }
        }
        Commands::Status => {
            let url = std::env::var("SUPABASE_URL")
                .ok()
                .filter(|value| valid_project_url(value));
            let key = std::env::var("SUPABASE_SERVICE_ROLE_KEY")
                .ok()
                .filter(|value| valid_key(value));

            let (Some(url), Some(key)) = (url, key) else {
                eprintln!("Run `atlasbase doctor` and configure valid SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY values.");
                std::process::exit(1);
            };

            let endpoint = format!("{}/rest/v1/", url.trim_end_matches('/'));
            let response = Client::new()
                .get(&endpoint)
                .header("apikey", &key)
                .header("Authorization", format!("Bearer {key}"))
                .send()
                .await;

            match response {
                Ok(response) => {
                    let reachable = matches!(
                        response.status(),
                        StatusCode::OK | StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
                    );
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::json!({
                                "reachable": reachable,
                                "status": response.status().as_u16()
                            })
                        );
                    } else {
                        println!("Supabase REST endpoint: {}", endpoint);
                        println!("HTTP status: {}", response.status());
                    }
                    if !reachable {
                        std::process::exit(1);
                    }
                }
                Err(error) => {
                    eprintln!("Unable to reach Supabase REST endpoint: {error}");
                    std::process::exit(1);
                }
            }
        }
        Commands::Plan => {
            let steps = [
                "Create a timestamped SQL migration",
                "Review SQL and destructive operations",
                "Apply the migration to staging",
                "Run integrity checks",
                "Promote the migration to production",
            ];

            if cli.json {
                println!("{}", serde_json::to_string_pretty(&steps)?);
            } else {
                for (index, step) in steps.iter().enumerate() {
                    println!("{}. {step}", index + 1);
                }
            }
        }
    }

    Ok(())
}

fn print_setting(name: &str, configured: bool) {
    if configured {
        println!("  {name}: configured");
    } else {
        println!("  {name}: missing or invalid");
    }
}

fn valid_project_url(value: &str) -> bool {
    Url::parse(value)
        .ok()
        .is_some_and(|url| matches!(url.scheme(), "https" | "http") && url.host_str().is_some())
}

fn valid_key(value: &str) -> bool {
    let value = value.trim();
    value.len() >= 20 && !value.chars().any(char::is_whitespace)
}

#[cfg(test)]
mod tests {
    use super::{valid_key, valid_project_url};

    #[test]
    fn accepts_https_project_urls() {
        assert!(valid_project_url("https://project.supabase.co"));
        assert!(!valid_project_url("not-a-url"));
        assert!(!valid_project_url("ftp://project.supabase.co"));
    }

    #[test]
    fn validates_keys_without_exposing_them() {
        assert!(valid_key("test-service-role-key-123456"));
        assert!(!valid_key("short"));
        assert!(!valid_key("key with whitespace"));
    }
}
