use atlasbase::lint::{Severity, RULES};
use atlasbase::{lint_path, lint_text};
use std::fs;
use std::path::PathBuf;

fn rules_hit(sql: &str) -> Vec<&'static str> {
    lint_text("test.sql", sql)
        .findings
        .iter()
        .map(|f| f.rule)
        .collect()
}

fn hits(sql: &str, rule: &str) -> bool {
    rules_hit(sql).contains(&rule)
}

#[test]
fn rls_missing_and_fixed() {
    assert!(hits("create table public.notes (id int);", "rls-missing"));
    assert!(
        hits("create table notes (id int);", "rls-missing"),
        "unqualified tables are in public"
    );
    assert!(!hits(
        "create table notes (id int); alter table notes enable row level security;",
        "rls-missing"
    ));
    assert!(
        hits(
            "create table public.notes (id int); alter table public.notes force row level security;",
            "rls-missing"
        ),
        "force only applies to the owner and does not turn it on"
    );
    assert!(
        !hits("create table private.audit (id int);", "rls-missing"),
        "non-exposed schemas are fine"
    );
    assert!(!hits(
        "-- atlasbase: allow rls-missing\ncreate table public.lookup (id int);",
        "rls-missing"
    ));
}

#[test]
fn rls_disabled() {
    assert!(hits(
        "alter table public.notes disable row level security;",
        "rls-disabled"
    ));
}

#[test]
fn unbounded_writes() {
    assert!(hits("delete from orders;", "unbounded-write"));
    assert!(hits("update orders set status = 'x';", "unbounded-write"));
    assert!(!hits("delete from orders where id = 1;", "unbounded-write"));
    assert!(!hits(
        "update orders o set status = 'x' where o.id = 1;",
        "unbounded-write"
    ));
    assert!(
        hits("update orders set note = 'where is it';", "unbounded-write"),
        "a WHERE inside a string doesn't count"
    );
}

#[test]
fn destructive_changes() {
    assert!(hits("truncate table orders;", "truncate"));
    assert!(hits("drop table orders;", "drop-table"));
    assert!(hits("alter table orders drop column note;", "drop-column"));
    assert!(hits("alter table orders drop note;", "drop-column"));
    assert!(!hits(
        "alter table orders drop constraint orders_pkey;",
        "drop-column"
    ));
    assert!(!hits(
        "alter table orders alter column note drop default;",
        "drop-column"
    ));
    assert!(!hits(
        "alter table orders alter column note drop not null;",
        "drop-column"
    ));
}

#[test]
fn locking_changes() {
    assert!(hits(
        "alter table orders alter column total type numeric;",
        "column-type-change"
    ));
    assert!(hits(
        "alter table orders alter total set data type bigint;",
        "column-type-change"
    ));
    assert!(hits(
        "alter table orders add column a text not null;",
        "not-null-without-default"
    ));
    assert!(!hits(
        "alter table orders add column a text not null default '';",
        "not-null-without-default"
    ));
    assert!(!hits(
        "alter table orders add column a text;",
        "not-null-without-default"
    ));
    assert!(
        !hits(
            "create table orders (id int); alter table orders add column a text not null;",
            "not-null-without-default"
        ),
        "new tables are empty"
    );
    assert!(hits(
        "create index i on orders (a);",
        "index-not-concurrent"
    ));
    assert!(!hits(
        "create index concurrently i on orders (a);",
        "index-not-concurrent"
    ));
    assert!(!hits(
        "create table orders (a int); create unique index i on public.orders (a);",
        "index-not-concurrent"
    ));
}

#[test]
fn permissions_and_functions() {
    assert!(hits("grant select on orders to anon;", "grant-to-anon"));
    assert!(hits(
        "grant all on orders to authenticated, anon;",
        "grant-to-anon"
    ));
    assert!(hits(
        "grant usage on schema api to public;",
        "grant-to-anon"
    ));
    assert!(!hits(
        "grant select on orders to authenticated;",
        "grant-to-anon"
    ));
    let definer =
        "create function f() returns int language sql security definer as $$ select 1 $$;";
    assert!(hits(definer, "security-definer-search-path"));
    assert!(!hits("create function f() returns int language sql security definer set search_path = '' as $$ select 1 $$;", "security-definer-search-path"));
    assert!(!hits(
        "create function f() returns int language sql as $$ select 1 $$;",
        "security-definer-search-path"
    ));
}

#[test]
fn ignores_sql_inside_bodies_and_comments() {
    let sql = "-- drop table orders;\n/* delete from orders; */\ncreate function wipe() returns void language plpgsql set search_path = '' as $$ begin delete from public.orders; end $$;";
    assert_eq!(rules_hit(sql), Vec::<&str>::new());
}

#[test]
fn allow_comments_and_line_numbers() {
    let report = lint_text(
        "m.sql",
        "select 1;\n\n-- atlasbase: allow drop-table\ndrop table a;\ndrop table b;",
    );
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].line, 5);
    assert!(rules_hit("-- atlasbase: allow all\ntruncate t;").is_empty());
}

#[test]
fn every_rule_is_documented() {
    for r in RULES {
        assert!(!r.summary.is_empty() && !r.hint.is_empty(), "{}", r.id);
    }
    let ids: std::collections::HashSet<_> = RULES.iter().map(|r| r.id).collect();
    assert_eq!(ids.len(), RULES.len(), "rule ids are unique");
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("atlasbase-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn rls_can_be_enabled_in_a_later_migration() {
    let dir = temp_dir("later");
    fs::write(
        dir.join("20260101000000_table.sql"),
        "create table notes (id int);",
    )
    .unwrap();
    fs::write(
        dir.join("20260102000000_rls.sql"),
        "alter table public.notes enable row level security;",
    )
    .unwrap();
    let report = lint_path(&dir).unwrap();
    assert_eq!(report.files, 2);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn checks_file_names_and_duplicate_versions() {
    let dir = temp_dir("names");
    fs::write(dir.join("20260101000000_a.sql"), "select 1;").unwrap();
    fs::write(dir.join("20260101000000_b.sql"), "select 1;").unwrap();
    fs::write(dir.join("add_users.sql"), "select 1;").unwrap();
    fs::write(dir.join("README.md"), "not sql").unwrap();
    let report = lint_path(&dir).unwrap();
    let rules: Vec<_> = report
        .findings
        .iter()
        .map(|f| (f.file.as_str(), f.rule))
        .collect();
    assert!(rules.contains(&("add_users.sql", "filename")));
    assert!(rules.contains(&("20260101000000_b.sql", "duplicate-version")));
    assert_eq!(report.files, 3);
}

#[test]
fn example_project_report() {
    let report = lint_path(&PathBuf::from("examples/supabase/migrations")).unwrap();
    let got: Vec<_> = report
        .findings
        .iter()
        .map(|f| (f.file.as_str(), f.line, f.rule))
        .collect();
    assert_eq!(
        got,
        vec![
            ("20261205140000_create_orders.sql", 1, "rls-missing"),
            ("20261210110000_cleanup.sql", 1, "not-null-without-default"),
            ("20261210110000_cleanup.sql", 3, "column-type-change"),
            ("20261210110000_cleanup.sql", 5, "index-not-concurrent"),
            ("20261210110000_cleanup.sql", 7, "unbounded-write"),
            (
                "20261210110000_cleanup.sql",
                12,
                "security-definer-search-path"
            ),
            ("20261210110000_cleanup.sql", 17, "grant-to-anon"),
        ]
    );
    assert_eq!((report.errors, report.warnings), (2, 5));
    assert!(report.failed(false));
    assert_eq!(
        report
            .findings
            .iter()
            .filter(|f| f.severity == Severity::Error)
            .count(),
        2
    );
}

#[test]
fn quoted_names_with_spaces_are_not_cut_short() {
    let sql = "create table \"User Data\" (id int);\n\
               alter table \"User\" enable row level security;";
    assert!(hits(sql, "rls-missing"));
    let fixed = "create table \"User Data\" (id int);\n\
                 alter table \"User Data\" enable row level security;";
    assert!(!hits(fixed, "rls-missing"));
}

#[test]
fn no_force_is_not_disable() {
    assert!(!hits(
        "alter table notes no force row level security;",
        "rls-disabled"
    ));
    assert!(hits(
        "alter table notes disable row level security;",
        "rls-disabled"
    ));
}

#[test]
fn where_inside_a_subquery_does_not_count() {
    assert!(hits(
        "update t set a = (select b from u where u.id = 1);",
        "unbounded-write"
    ));
    assert!(!hits("delete from t where(id = 1);", "unbounded-write"));
}

#[test]
fn dropping_a_schema_is_reported() {
    assert!(hits("drop schema app cascade;", "drop-table"));
    assert!(hits("drop database old;", "drop-table"));
}

#[test]
fn a_dropped_column_beside_a_constraint_is_found() {
    assert!(hits(
        "alter table t drop constraint c, drop column a;",
        "drop-column"
    ));
    assert!(!hits(
        "alter table t alter column a drop not null;",
        "drop-column"
    ));
}

#[test]
fn adding_a_check_is_not_adding_a_column() {
    assert!(!hits(
        "alter table t add check (a is not null);",
        "not-null-without-default"
    ));
}

#[test]
fn escaped_quote_does_not_hide_the_next_statement() {
    assert!(hits("select E'it\\'s'; drop table t;", "drop-table"));
}

#[test]
fn views_need_security_invoker() {
    let rule = "view-without-security-invoker";
    assert!(hits("create view v as select 1;", rule));
    assert!(!hits(
        "create view v with (security_invoker = true) as select 1;",
        rule
    ));
    assert!(!hits("create view private.v as select 1;", rule));
}

#[test]
fn write_policies_open_to_everyone_are_errors() {
    let rule = "open-write-policy";
    assert!(hits(
        "create policy p on t for insert with check (true);",
        rule
    ));
    assert!(hits("create policy p on t to anon using (true);", rule));
    assert!(!hits("create policy p on t for select using (true);", rule));
    assert!(!hits(
        "create policy p on t for insert to authenticated with check (true);",
        rule
    ));
    assert!(!hits(
        "create policy p on t for delete using (auth.uid() = owner);",
        rule
    ));
}

#[test]
fn renames_are_flagged() {
    assert!(hits("alter table t rename to u;", "rename"));
    assert!(hits("alter table t rename column a to b;", "rename"));
    assert!(hits("alter table t rename a to b;", "rename"));
    assert!(!hits("alter table t rename constraint a to b;", "rename"));
}

#[test]
fn foreign_keys_should_be_validated_later() {
    let add = "alter table t add constraint f foreign key (u) references u (id)";
    assert!(hits(&format!("{add};"), "foreign-key-locks"));
    assert!(!hits(&format!("{add} not valid;"), "foreign-key-locks"));
}

#[test]
fn unique_constraints_should_use_an_existing_index() {
    let rule = "constraint-builds-index";
    assert!(hits("alter table t add constraint k unique (a);", rule));
    assert!(hits("alter table t add primary key (id);", rule));
    assert!(!hits(
        "alter table t add constraint k unique using index k_idx;",
        rule
    ));
}

#[test]
fn full_vacuum_and_cluster_are_flagged() {
    assert!(hits("vacuum full t;", "table-rewrite"));
    assert!(hits("cluster t using t_pkey;", "table-rewrite"));
    assert!(!hits("vacuum analyze t;", "table-rewrite"));
}

#[test]
fn refresh_should_be_concurrent() {
    assert!(hits("refresh materialized view m;", "refresh-blocks-reads"));
    assert!(!hits(
        "refresh materialized view concurrently m;",
        "refresh-blocks-reads"
    ));
}

#[test]
fn a_new_unique_column_builds_an_index() {
    assert!(hits(
        "alter table t add column c int unique;",
        "constraint-builds-index"
    ));
    assert!(!hits(
        "alter table t add column c int;",
        "constraint-builds-index"
    ));
}

#[test]
fn set_not_null_on_an_existing_table() {
    assert!(hits(
        "alter table users alter column name set not null;",
        "set-not-null-scans"
    ));
    assert!(!hits(
        "alter table users alter column name drop not null;",
        "set-not-null-scans"
    ));
    assert!(!hits(
        "create table users (name text); alter table users alter name set not null;",
        "set-not-null-scans"
    ));
}

#[test]
fn check_constraint_needs_not_valid() {
    let rule = "check-constraint-locks";
    assert!(hits(
        "alter table t add constraint positive check (n > 0);",
        rule
    ));
    assert!(!hits(
        "alter table t add constraint positive check (n > 0) not valid;",
        rule
    ));
}

#[test]
fn cascade_is_reported_only_for_drops() {
    assert!(hits("drop function f() cascade;", "drop-cascade"));
    assert!(!hits(
        "alter table a add foreign key (b) references b on delete cascade not valid;",
        "drop-cascade"
    ));
}

#[test]
fn disabled_triggers_are_reported() {
    assert!(hits(
        "alter table t disable trigger all;",
        "trigger-disabled"
    ));
    assert!(!hits(
        "alter table t enable trigger all;",
        "trigger-disabled"
    ));
}

#[test]
fn replacing_a_foreign_key_is_not_a_cascading_drop() {
    let sql = "alter table a drop constraint f, add constraint f foreign key (b) references b on delete cascade not valid;";
    assert!(!hits(sql, "drop-cascade"));
}

#[test]
fn a_validated_check_makes_set_not_null_safe() {
    let add = "alter table users add constraint c check (name is not null) not valid;";
    let validate = "alter table users validate constraint c;";
    let set = "alter table users alter column name set not null;";
    assert!(!hits(
        &format!("{add}{validate}{set}"),
        "set-not-null-scans"
    ));
    assert!(
        hits(&format!("{add}{set}"), "set-not-null-scans"),
        "not validated yet"
    );
}

#[test]
fn check_on_a_new_column_is_reported() {
    assert!(hits(
        "alter table t add column n int check (n > 0);",
        "check-constraint-locks"
    ));
}

#[test]
fn reindex_not_concurrent() {
    for sql in ["reindex index notes_idx;", "reindex table public.notes;"] {
        assert!(hits(sql, "reindex-not-concurrent"), "{sql}");
    }
    for sql in [
        "reindex index concurrently notes_idx;",
        "reindex (verbose) table concurrently notes;",
    ] {
        assert!(!hits(sql, "reindex-not-concurrent"), "{sql}");
    }
}

#[test]
fn explicit_lock() {
    for sql in [
        "lock table notes;",
        "lock table public.notes in exclusive mode;",
    ] {
        assert!(hits(sql, "explicit-lock"), "{sql}");
    }
    for sql in [
        "select * from notes for update;",
        "create table locks (id int);",
    ] {
        assert!(!hits(sql, "explicit-lock"), "{sql}");
    }
}

#[test]
fn drop_index_not_concurrent() {
    for sql in [
        "drop index notes_idx;",
        "drop index if exists public.notes_idx;",
    ] {
        assert!(hits(sql, "drop-index-not-concurrent"), "{sql}");
    }
    for sql in [
        "drop index concurrently notes_idx;",
        "drop index concurrently if exists notes_idx;",
    ] {
        assert!(!hits(sql, "drop-index-not-concurrent"), "{sql}");
    }
}

#[test]
fn lock_without_table_keyword() {
    assert!(hits("lock notes in exclusive mode;", "explicit-lock"));
}

#[test]
fn writes_inside_with_clauses_need_where() {
    for sql in [
        "with gone as (delete from logs returning *) select count(*) from gone;",
        "with a as (select 1), b as ( update notes set seen = true returning id) select * from b;",
    ] {
        assert!(hits(sql, "unbounded-write"), "{sql}");
    }
    for sql in [
        "with gone as (delete from logs where id = 1 returning *) select * from gone;",
        "with a as (update notes set n = (select 1) where id = 2 returning id) select * from a;",
    ] {
        assert!(!hits(sql, "unbounded-write"), "{sql}");
    }
}

#[test]
fn schema_usage_grant_is_not_flagged() {
    assert!(!hits(
        "grant usage on schema public to anon, authenticated;",
        "grant-to-anon"
    ));
    assert!(hits(
        "grant create on schema public to anon;",
        "grant-to-anon"
    ));
    assert!(hits("grant select on notes to anon;", "grant-to-anon"));
}

#[test]
fn dropping_a_table_made_in_the_same_migration_is_fine() {
    for sql in [
        "create temp table scratch (id int); drop table scratch;",
        "create temporary table if not exists a (id int); create temp table b (id int); drop table if exists a, b cascade;",
        "create table staging (id int); drop table public.staging;",
    ] {
        assert!(!hits(sql, "drop-table"), "{sql}");
    }
    for sql in [
        "drop table notes; create table notes (id int);",
        "create temp table a (id int); drop table a, notes;",
    ] {
        assert!(hits(sql, "drop-table"), "{sql}");
    }
}

#[test]
fn row_level_security_follows_dropped_and_renamed_tables() {
    for sql in [
        "create table old (id int); drop table old;",
        "create table a (id int); alter table a rename to b; alter table b enable row level security;",
        "create table a (id int); alter table a set schema private;",
    ] {
        assert!(!hits(sql, "rls-missing"), "{sql}");
    }
    for sql in [
        "create table a (id int); alter table a rename to b;",
        "create table a (id int); alter table a enable row level security; drop table a; create table a (id int);",
    ] {
        assert!(hits(sql, "rls-missing"), "{sql}");
    }
}

#[test]
fn each_added_column_is_checked_for_its_own_default() {
    let rule = "not-null-without-default";
    assert!(hits(
        "alter table t add column a int default 0, add column b int not null;",
        rule
    ));
    for sql in [
        "alter table t add column a text, alter column b set not null;",
        "alter table t add column a text, alter column b drop not null;",
        "alter table t add column a text check (a is not null);",
        "alter table t add column id bigserial not null;",
        "alter table t add column a numeric(10, 2) not null default 0;",
    ] {
        assert!(!hits(sql, rule), "{sql}");
    }
}

#[test]
fn row_level_security_is_seen_among_other_actions() {
    assert!(!hits(
        "create table t (id int); alter table t add column a int, enable row level security;",
        "rls-missing"
    ));
    assert!(hits(
        "alter table t add column a int, disable row level security;",
        "rls-disabled"
    ));
}

#[test]
fn a_view_fixed_or_dropped_later_is_not_flagged() {
    let rule = "view-without-security-invoker";
    for sql in [
        "create view v as select 1; alter view v set (security_invoker = true);",
        "create view v as select 1; drop view if exists v;",
        "create view v as select 1; create or replace view v with (security_invoker = true) as select 1;",
    ] {
        assert!(!hits(sql, rule), "{sql}");
    }
    assert!(hits(
        "create view v as select 1; alter view v set (security_invoker = false);",
        rule
    ));
}

#[test]
fn writing_to_a_table_made_in_the_same_migration_is_fine() {
    for sql in [
        "create temp table tmp (id int); update tmp set id = 1; delete from tmp;",
        "create table private.staging (id int); truncate table private.staging;",
    ] {
        assert!(rules_hit(sql).is_empty(), "{sql}: {:?}", rules_hit(sql));
    }
    for sql in [
        "create table if not exists private.notes (id int); delete from private.notes;",
        "create temp table tmp (id int); truncate tmp, notes;",
        "create temp table tmp (id int); delete from notes;",
    ] {
        assert!(!rules_hit(sql).is_empty(), "{sql}");
    }
}

#[test]
fn a_do_block_runs_so_it_is_checked() {
    let report = lint_text(
        "t.sql",
        "do $$\nbegin\n  -- clear it\n  delete from notes;\n  if true then\n    drop table old;\n  end if;\nend $$;",
    );
    let found: Vec<_> = report.findings.iter().map(|f| (f.rule, f.line)).collect();
    assert_eq!(found, [("unbounded-write", 4), ("drop-table", 6)]);
    assert!(!hits(
        "create table t (id int); do $x$ begin alter table t enable row level security; end $x$;",
        "rls-missing"
    ));
    assert!(
        rules_hit("-- atlasbase: allow drop-table\ndo $$ begin drop table old; end $$;").is_empty()
    );
    assert!(rules_hit(
        "create function f() returns void language plpgsql as $$ begin delete from notes; end $$;"
    )
    .is_empty());
}

#[test]
fn a_byte_order_mark_does_not_hide_the_first_statement() {
    assert!(hits(
        "\u{feff}create table public.notes (id int);",
        "rls-missing"
    ));
    assert!(hits("\u{feff}truncate notes;", "truncate"));
}

#[test]
fn lock_timeout_answers_the_explicit_lock_warning() {
    for set in [
        "set lock_timeout = '2s';",
        "set local lock_timeout to '500ms';",
        "SET lock_timeout=3000;",
    ] {
        assert!(
            !hits(&format!("{set} lock table t;"), "explicit-lock"),
            "{set}"
        );
    }
    for set in [
        "set lock_timeout = 0;",
        "set lock_timeout to default;",
        "set lock_timeout = '2s'; reset lock_timeout;",
        "set statement_timeout = '2s';",
    ] {
        assert!(
            hits(&format!("{set} lock table t;"), "explicit-lock"),
            "{set}"
        );
    }
}

#[test]
fn default_privileges_for_anon_are_a_grant_too() {
    assert!(hits(
        "alter default privileges in schema public grant all on tables to anon;",
        "grant-to-anon"
    ));
    assert!(hits(
        "ALTER DEFAULT PRIVILEGES FOR ROLE \"postgres\" IN SCHEMA \"public\" GRANT ALL ON FUNCTIONS TO \"anon\";",
        "grant-to-anon"
    ));
    assert!(!hits(
        "alter default privileges in schema public grant all on tables to authenticated;",
        "grant-to-anon"
    ));
    assert!(!hits(
        "alter default privileges in schema public revoke all on tables from anon;",
        "grant-to-anon"
    ));
}

#[test]
fn a_quoted_index_name_does_not_hide_the_index() {
    for sql in [
        "create index \"users-email-idx\" on public.users (email);",
        "create unique index \"Users Email\" on users (email);",
        "create index if not exists \"a.b\" on users using btree (email);",
    ] {
        assert!(hits(sql, "index-not-concurrent"), "{sql}");
    }
    assert!(!hits(
        "create index concurrently \"users-email-idx\" on users (email);",
        "index-not-concurrent"
    ));
}

#[test]
fn a_public_storage_bucket_is_reported() {
    for sql in [
        "insert into storage.buckets (id, name, public) values ('a', 'a', true);",
        "insert into \"storage\".\"buckets\" (id, name, public) values ('a','a',false), ('b','b',true);",
        "update storage.buckets set public = true where id = 'a';",
    ] {
        assert!(hits(sql, "public-bucket"), "{sql}");
    }
    for sql in [
        "insert into storage.buckets (id, name, public) values ('a', 'a', false);",
        "insert into storage.buckets (id, name, public, avif_autodetection) values ('a','a',false,true);",
        "update storage.buckets set public = false where public = true;",
    ] {
        assert!(!hits(sql, "public-bucket"), "{sql}");
    }
}

#[test]
fn security_definer_procedures_need_a_search_path_too() {
    let sql =
        "create or replace procedure public.p() language sql security definer as $$ select 1 $$;";
    let report = atlasbase::lint_text("x.sql", sql);
    assert_eq!(report.findings.len(), 1, "{:?}", report.findings);
    assert_eq!(report.findings[0].rule, "security-definer-search-path");
    let fixed = sql.replace("definer", "definer set search_path = ''");
    assert!(atlasbase::lint_text("x.sql", &fixed).findings.is_empty());
}

#[test]
fn a_quoted_false_does_not_turn_security_invoker_on() {
    for value in ["'false'", "'off'"] {
        let sql = format!("create view public.v with (security_invoker = {value}) as select 1;");
        let report = atlasbase::lint_text("x.sql", &sql);
        assert_eq!(report.findings.len(), 1, "{value}: {:?}", report.findings);
    }
    let on = r#"create view public.v with ("security_invoker"='on') as select 1;"#;
    assert!(atlasbase::lint_text("x.sql", on).findings.is_empty());
}

#[test]
fn update_only_with_an_alias_still_needs_a_where() {
    for sql in [
        "update only public.t as x set id = 1;",
        "update only public.t x set id = 1;",
    ] {
        let report = atlasbase::lint_text("x.sql", sql);
        assert_eq!(report.findings.len(), 1, "{sql}");
        assert_eq!(report.findings[0].rule, "unbounded-write");
    }
}

#[test]
fn password_in_migration_is_reported() {
    assert!(
        hits(
            r#"create role app with login password 'hunter2';"#,
            "password-in-migration"
        ),
        r#"create role app with login password 'hunter2';"#
    );
    assert!(
        hits(r#"alter user app password 'x';"#, "password-in-migration"),
        r#"alter user app password 'x';"#
    );
    assert!(
        !hits(r#"alter role app password null;"#, "password-in-migration"),
        r#"alter role app password null;"#
    );
    assert!(
        !hits(
            r#"select 'create role a password';"#,
            "password-in-migration"
        ),
        r#"select 'create role a password';"#
    );
}

#[test]
fn superuser_role_is_reported() {
    assert!(
        hits(r#"alter role app superuser;"#, "superuser-role"),
        r#"alter role app superuser;"#
    );
    assert!(
        hits(
            r#"create role worker with login bypassrls;"#,
            "superuser-role"
        ),
        r#"create role worker with login bypassrls;"#
    );
    assert!(
        !hits(r#"alter role app nosuperuser;"#, "superuser-role"),
        r#"alter role app nosuperuser;"#
    );
    assert!(
        !hits(r#"create role app nobypassrls login;"#, "superuser-role"),
        r#"create role app nobypassrls login;"#
    );
}

#[test]
fn function_dropped_is_reported() {
    assert!(
        hits(r#"drop function public.total(int);"#, "function-dropped"),
        r#"drop function public.total(int);"#
    );
    assert!(
        hits(r#"drop procedure if exists tidy;"#, "function-dropped"),
        r#"drop procedure if exists tidy;"#
    );
    assert!(
        !hits(
            r#"create function f() returns int language sql as 'select 1';"#,
            "function-dropped"
        ),
        r#"create function f() returns int language sql as 'select 1';"#
    );
}

#[test]
fn enum_value_added_is_reported() {
    assert!(
        hits(r#"alter type mood add value 'calm';"#, "enum-value-added"),
        r#"alter type mood add value 'calm';"#
    );
    assert!(
        !hits(r#"create type mood as enum ('a');"#, "enum-value-added"),
        r#"create type mood as enum ('a');"#
    );
    assert!(
        !hits(r#"alter type mood rename to feeling;"#, "enum-value-added"),
        r#"alter type mood rename to feeling;"#
    );
}

#[test]
fn select_into_makes_a_table_that_needs_rls() {
    let d = std::env::temp_dir().join(format!("atlasbase-into-{}.sql", std::process::id()));
    let run = |sql: &str| {
        std::fs::write(&d, sql).unwrap();
        let o = std::process::Command::new(env!("CARGO_BIN_EXE_atlasbase"))
            .args(["lint", d.to_str().unwrap()])
            .output()
            .unwrap();
        String::from_utf8_lossy(&o.stdout).into_owned()
    };
    assert!(run("select a into public.backup from public.n;")
        .contains("public.backup is created without"));
    assert!(!run("select * into temp scratch from public.n;").contains("rls-missing"));
    assert!(
        !run("do $$ declare x int; begin select a into x from public.n; end $$;")
            .contains("rls-missing")
    );
}

#[test]
fn a_private_search_path_keeps_unqualified_tables_out_of_public() {
    for path in ["set search_path = app;", "SET search_path TO app, public;"] {
        let sql = format!("{path}\ncreate table notes (id int);");
        assert!(!hits(&sql, "rls-missing"), "{sql}");
        let named = format!("{path}\ncreate table public.notes (id int);");
        assert!(hits(&named, "rls-missing"), "{named}");
    }
    for path in [
        "set search_path = public, extensions;",
        "set search_path = app; set search_path to default;",
        "create function f() returns int language sql set search_path = app as $$ select 1 $$;",
    ] {
        let sql = format!("{path}\ncreate table notes (id int);");
        assert!(hits(&sql, "rls-missing"), "{sql}");
    }
}
