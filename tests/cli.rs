use std::io::Write;
use std::process::{Command, Stdio};

fn atlasbase() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_atlasbase"));
    c.env("NO_COLOR", "1")
        .env_remove("SUPABASE_URL")
        .env_remove("SUPABASE_SERVICE_ROLE_KEY");
    c
}

#[test]
fn lint_reports_and_fails_on_errors() {
    let out = atlasbase()
        .args(["lint", "examples/supabase/migrations"])
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(text.contains("20261205140000_create_orders.sql:1: error [rls-missing] public.orders is created without row level security."));
    assert!(text.ends_with("3 files checked: 2 error(s), 5 warning(s).\n"));
}

#[test]
fn lint_json_output() {
    let out = atlasbase()
        .args(["--json", "lint", "examples/supabase/migrations"])
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["files"], 3);
    assert_eq!(v["errors"], 2);
    assert_eq!(v["findings"][0]["rule"], "rls-missing");
    assert_eq!(v["findings"][0]["severity"], "error");
}

#[test]
fn clean_migration_passes_and_strict_fails_on_warnings() {
    let ok = atlasbase()
        .args([
            "lint",
            "examples/supabase/migrations/20261201090000_create_profiles.sql",
        ])
        .output()
        .unwrap();
    assert!(ok.status.success());
    assert!(String::from_utf8(ok.stdout)
        .unwrap()
        .contains("no problems found"));

    let mut child = atlasbase()
        .args(["lint", "-", "--strict"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"create index i on t (a);")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8(out.stdout)
        .unwrap()
        .contains("stdin:1: warning [index-not-concurrent]"));
}

#[test]
fn missing_folder_is_a_clear_error() {
    let out = atlasbase()
        .args(["lint", "no/such/folder"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8(out.stderr)
        .unwrap()
        .starts_with("Couldn't read no/such/folder"));
}

#[test]
fn rules_lists_every_rule() {
    let out = atlasbase().arg("rules").output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    for id in [
        "rls-missing",
        "unbounded-write",
        "index-not-concurrent",
        "security-definer-search-path",
    ] {
        assert!(text.contains(id), "{id}");
    }
}

#[test]
fn doctor_never_prints_the_key() {
    let key = "super-secret-service-role-key-123";
    let out = atlasbase()
        .arg("doctor")
        .env("SUPABASE_URL", "https://abc.supabase.co")
        .env("SUPABASE_SERVICE_ROLE_KEY", key)
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(out.status.success());
    assert!(!text.contains(key));
    let missing = atlasbase().args(["--json", "doctor"]).output().unwrap();
    assert_eq!(missing.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_slice(&missing.stdout).unwrap();
    assert_eq!(v["ready"], false);
}
