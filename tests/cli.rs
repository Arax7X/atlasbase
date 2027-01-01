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

#[test]
fn github_annotations_cover_only_changed_migrations() {
    let dir = std::env::temp_dir().join(format!("atlasbase-gh-{}", std::process::id()));
    let migrations = dir.join("supabase/migrations");
    std::fs::create_dir_all(&migrations).unwrap();
    let git = |args: &[&str]| {
        let done = std::process::Command::new("git")
            .current_dir(&dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.test"])
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .status()
            .unwrap();
        assert!(done.success(), "git {args:?}");
    };
    git(&["init", "-q"]);
    std::fs::write(migrations.join("20260101000000_old.sql"), "truncate a;\n").unwrap();
    git(&["add", "-A"]);
    git(&["commit", "-qm", "old"]);
    std::fs::write(
        migrations.join("20260102000000_new.sql"),
        "\ndrop table b;\n",
    )
    .unwrap();
    git(&["add", "-A"]);
    git(&["commit", "-qm", "new"]);

    let run = |base: &str| {
        std::process::Command::new(env!("CARGO_BIN_EXE_atlasbase"))
            .current_dir(&dir)
            .args(["lint", "--github", "--changed-since", base])
            .output()
            .unwrap()
    };
    let out = run("HEAD~1");
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(
        text.contains("::error file=supabase/migrations/20260102000000_new.sql,line=2,title=atlasbase%3A drop-table::"),
        "{text}"
    );
    assert!(!text.contains("_old.sql"), "{text}");
    // A base that doesn't exist must never look like a clean result.
    assert_eq!(run("no-such-ref").status.code(), Some(2));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn lint_markdown_table() {
    let out = atlasbase()
        .args(["lint", "--markdown", "examples/supabase/migrations"])
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text.starts_with("| Level | Where | Rule | Finding |\n"),
        "{text}"
    );
    assert!(text.contains("| error | 20261205140000_create_orders.sql:1 | rls-missing |"));
}

#[test]
fn lint_sarif_log() {
    let out = atlasbase()
        .args(["lint", "--sarif", "examples/supabase/migrations"])
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let run = &v["runs"][0];
    assert_eq!(run["results"].as_array().unwrap().len(), 7);
    let first = &run["results"][0];
    assert_eq!(first["ruleId"], "rls-missing");
    assert_eq!(
        first["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "examples/supabase/migrations/20261205140000_create_orders.sql"
    );
}

#[test]
fn rules_can_be_turned_off_for_a_run() {
    let run = |rules: &str| {
        atlasbase()
            .args(["--json", "lint", "examples/supabase/migrations"])
            .args(["--disable", rules])
            .output()
            .unwrap()
    };
    let out = run("rls-missing, unbounded-write");
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["errors"], 0);
    assert_eq!(v["warnings"], 5);
    assert!(out.status.success());
    let typo = run("rls-mising");
    assert_eq!(typo.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&typo.stderr).contains("rls-mising"));
}

#[test]
fn the_folder_above_the_migrations_is_not_reported_as_clean() {
    let dir = std::env::temp_dir().join(format!("atlasbase-above-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("supabase/migrations")).unwrap();
    for folder in [dir.clone(), dir.join("supabase")] {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_atlasbase"))
            .arg("lint")
            .arg(&folder)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains("did you mean"));
    }
    let _ = std::fs::remove_dir_all(&dir);
}
