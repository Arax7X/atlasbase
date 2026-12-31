use std::process::Command;

fn reported(sql: &str) -> bool {
    let dir = std::env::temp_dir().join(format!("atlasbase-volatile-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("20260101000000_change.sql");
    std::fs::write(&file, sql).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_atlasbase"))
        .args(["lint", file.to_str().unwrap()])
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    String::from_utf8(out.stdout)
        .unwrap()
        .contains("[table-rewrite]")
}

#[test]
fn reports_only_the_slow_forms() {
    for sql in [
        "alter table t add column k uuid default gen_random_uuid();",
        "alter table t add column r float default random();",
    ] {
        assert!(reported(sql), "{sql}");
    }
    for sql in [
        "alter table t add column c timestamptz default now();",
        "create table n (id int);\nalter table n add column k uuid default gen_random_uuid();",
    ] {
        assert!(!reported(sql), "{sql}");
    }
}
