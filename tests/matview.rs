use atlasbase::lint_text;

fn reported(sql: &str) -> bool {
    lint_text("m.sql", sql)
        .findings
        .iter()
        .any(|f| f.rule == "materialized-view-exposed")
}

#[test]
fn a_materialized_view_is_reported_while_the_api_can_read_it() {
    let create = "create materialized view public.totals as select 1;";
    for after in [
        "",
        "revoke all on public.totals from anon;",
        "revoke insert on totals from anon, authenticated;",
        "alter materialized view totals rename to sums;",
    ] {
        assert!(reported(&format!("{create}{after}")), "{after}");
    }
    for after in [
        "revoke all on public.totals from anon, authenticated;",
        "revoke select on table totals from anon; revoke select on totals from authenticated;",
        "revoke all on all tables in schema public from anon, authenticated;",
        "alter materialized view totals set schema private;",
        "drop materialized view totals;",
    ] {
        assert!(!reported(&format!("{create}{after}")), "{after}");
    }
    assert!(!reported(
        "create materialized view private.totals as select 1;"
    ));
}
