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
