use atlasbase::lint_text;

fn rules(sql: &str) -> Vec<&'static str> {
    lint_text("m.sql", sql)
        .findings
        .iter()
        .map(|f| f.rule)
        .collect()
}

#[test]
fn a_numbered_alias_does_not_hide_an_unbounded_update() {
    for sql in [
        "update users u1 set active = false;",
        "update users as u2 set active = false;",
        "with x as (update users u1 set n = 1 returning *) select * from x;",
    ] {
        assert_eq!(rules(sql), ["unbounded-write"], "{sql}");
    }
    assert!(rules("update users u1 set n = 1 where u1.id = 2;").is_empty());
}

#[test]
fn quoted_and_non_english_names_are_read_whole() {
    for name in [
        "\"my-table\"",
        "\"a.b\"",
        "\"Użytkownicy\"",
        "\"2024 (old)\"",
        "zamówienia",
    ] {
        let secured =
            format!("create table {name} (id int); alter table {name} enable row level security;");
        assert!(rules(&secured).is_empty(), "{secured}");
        let open = format!("create table public.{name} (id int);");
        assert_eq!(rules(&open), ["rls-missing"], "{open}");
    }
    assert_eq!(rules("alter table t drop \"é\";"), ["drop-column"]);
    assert_eq!(
        rules("alter table t alter \"año\" type bigint;"),
        ["column-type-change"]
    );
}

#[test]
fn security_invoker_may_be_written_as_yes() {
    assert!(rules("create view v with (security_invoker = yes) as select 1;").is_empty());
    assert!(
        rules("create view v as select 1; alter view v set (security_invoker=yes);").is_empty()
    );
}
