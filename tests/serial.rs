use std::process::Command;

fn reported(sql: &str) -> bool {
    let dir = std::env::temp_dir().join(format!("atlasbase-serial-{}", std::process::id()));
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
        "alter table t add column id bigserial;",
        "alter table t add column id int generated always as identity;",
        "alter table t add column g int generated always as (a * 2) stored;",
    ] {
        assert!(reported(sql), "{sql}");
    }
    for sql in [
        "alter table t add column a int;",
        "alter table t add column a int default 0;",
    ] {
        assert!(!reported(sql), "{sql}");
    }
}
