use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// A repository with one committed migration on `main`, checked out on a branch.
fn project(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("atlasbase-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("supabase/migrations")).unwrap();
    git(&dir, &["init", "-q"]);
    write(&dir, "20260101000000_zebra.sql", "select 1;\n");
    commit(&dir);
    git(&dir, &["branch", "base"]);
    dir
}

fn git(dir: &Path, args: &[&str]) {
    let done = Command::new("git")
        .current_dir(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.test"])
        .args(["-c", "commit.gpgsign=false"])
        .args(args)
        .status()
        .unwrap();
    assert!(done.success(), "git {args:?}");
}

fn write(dir: &Path, name: &str, sql: &str) {
    std::fs::write(dir.join("supabase/migrations").join(name), sql).unwrap();
}

fn commit(dir: &Path) {
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "-qm", "change"]);
}

fn lint_changed(dir: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_atlasbase"))
        .current_dir(dir)
        .args(["lint", "--changed-since", "base"])
        .output()
        .unwrap()
}

#[test]
fn work_not_committed_yet_is_checked() {
    let dir = project("uncommitted");
    write(&dir, "20260101000000_zebra.sql", "truncate a;\n");
    write(&dir, "20260102000000_staged.sql", "drop table b;\n");
    git(
        &dir,
        &["add", "supabase/migrations/20260102000000_staged.sql"],
    );
    write(&dir, "20260103000000_untracked.sql", "drop table c;\n");
    let out = lint_changed(&dir);
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{text}");
    for file in ["_zebra.sql", "_staged.sql", "_untracked.sql"] {
        assert!(text.contains(file), "{text}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_shared_timestamp_is_reported_on_the_changed_migration() {
    let dir = project("duplicate");
    // Sorted first, so the whole-folder report names the older file.
    write(&dir, "20260101000000_apple.sql", "select 2;\n");
    commit(&dir);
    let out = lint_changed(&dir);
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(
        text.contains(
            "20260101000000_apple.sql has the same timestamp as 20260101000000_zebra.sql"
        ),
        "{text}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
