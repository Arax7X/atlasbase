use clap::{Parser, Subcommand};
use std::process;

#[derive(Parser)]
#[command(name = "atlasbase")]
#[command(about = "A focused CLI for Supabase project health and migration workflows")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Show whether required Supabase configuration is available
    Doctor,
    /// Print an ordered migration workflow
    Plan,
}

fn main() {
    let cli = Cli::parse();

    match cli.command {
        Commands::Doctor => {
            let url = std::env::var("SUPABASE_URL").ok();
            let key = std::env::var("SUPABASE_SERVICE_ROLE_KEY").ok();

            println!("AtlasBase project diagnostics");
            print_setting("SUPABASE_URL", url.as_deref());
            print_setting("SUPABASE_SERVICE_ROLE_KEY", key.as_deref());

            if !configuration_ready(url.as_deref(), key.as_deref()) {
                process::exit(1);
            }
        }
        Commands::Plan => {
            println!("1. Create a timestamped SQL migration");
            println!("2. Review generated SQL and destructive operations");
            println!("3. Apply migrations to a staging project");
            println!("4. Run integrity checks");
            println!("5. Promote the migration to production");
        }
    }
}

fn print_setting(name: &str, value: Option<&str>) {
    match value {
        Some(_) => println!("  {name}: configured"),
        None => println!("  {name}: missing"),
    }
}

fn configuration_ready(url: Option<&str>, key: Option<&str>) -> bool {
    url.is_some() && key.is_some()
}

#[cfg(test)]
mod tests {
    use super::configuration_ready;

    #[test]
    fn missing_configuration_is_not_ready() {
        assert!(!configuration_ready(None, None));
        assert!(!configuration_ready(Some("https://example.supabase.co"), None));
        assert!(!configuration_ready(None, Some("secret")));
    }

    #[test]
    fn complete_configuration_is_ready() {
        assert!(configuration_ready(
            Some("https://example.supabase.co"),
            Some("secret")
        ));
    }
}
