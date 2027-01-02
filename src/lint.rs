//! Rules for Supabase / Postgres migrations.

use crate::sql::{split, Statement};
use regex::Regex;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub file: String,
    pub line: usize,
    pub rule: &'static str,
    pub severity: Severity,
    pub message: String,
    pub hint: &'static str,
}

pub struct Rule {
    pub id: &'static str,
    pub severity: Severity,
    pub summary: &'static str,
    pub hint: &'static str,
}

pub const RULES: &[Rule] = &[
    Rule { id: "rls-missing", severity: Severity::Error, summary: "Table in an exposed schema without row level security", hint: "Add `alter table <name> enable row level security;` and policies for who may read and write." },
    Rule { id: "rls-disabled", severity: Severity::Error, summary: "Row level security turned off", hint: "Anyone with the anon key can then read and change every row. Keep RLS on and adjust the policies instead." },
    Rule { id: "unbounded-write", severity: Severity::Error, summary: "DELETE or UPDATE without WHERE", hint: "Add a WHERE clause. If you really mean every row, say so with `where true` or an allow comment." },
    Rule { id: "truncate", severity: Severity::Error, summary: "TRUNCATE removes every row", hint: "Use a backup or a scoped DELETE, or add `-- atlasbase: allow truncate` if this is intended." },
    Rule { id: "drop-table", severity: Severity::Error, summary: "Table dropped", hint: "Data is gone for good. Rename it first and drop it in a later release, or add an allow comment." },
    Rule { id: "drop-column", severity: Severity::Error, summary: "Column dropped", hint: "Deploy code that stops using the column first, then drop it in a later migration." },
    Rule { id: "column-type-change", severity: Severity::Warning, summary: "Column type changed", hint: "Add a new column, backfill it, then switch your code over." },
    Rule { id: "not-null-without-default", severity: Severity::Warning, summary: "NOT NULL column added without a default", hint: "Add a DEFAULT, or add the column as nullable, backfill it, then set NOT NULL." },
    Rule { id: "index-not-concurrent", severity: Severity::Warning, summary: "Index built without CONCURRENTLY", hint: "Use `create index concurrently` in its own migration." },
    Rule { id: "grant-to-anon", severity: Severity::Warning, summary: "Privileges granted to anon or public", hint: "Signed-out users get this access. Make sure row level security policies limit what they can do." },
    Rule { id: "security-definer-search-path", severity: Severity::Warning, summary: "SECURITY DEFINER function without a fixed search_path", hint: "Add `set search_path = ''` (and schema-qualify names) so the function can't be tricked into running someone else's objects." },
    Rule { id: "view-without-security-invoker", severity: Severity::Warning, summary: "View that runs with its owner's rights", hint: "Add `with (security_invoker = true)` so the reader's row level security policies apply." },
    Rule { id: "materialized-view-exposed", severity: Severity::Warning, summary: "Materialized view that anyone can read through the API", hint: "Row level security does not work on materialized views. Put it in a schema that is not exposed, or `revoke all on <name> from anon, authenticated;`." },
    Rule { id: "open-write-policy", severity: Severity::Error, summary: "Write policy that allows everyone", hint: "Name who may write with `to authenticated` and compare rows with `auth.uid()`." },
    Rule { id: "rename", severity: Severity::Warning, summary: "Table or column renamed", hint: "Code that is still running uses the old name. Add the new one first, move your code, then remove the old one." },
    Rule { id: "foreign-key-locks", severity: Severity::Warning, summary: "Foreign key checked while the table is locked", hint: "Add it with `not valid`, then run `alter table ... validate constraint` in a later migration." },
    Rule { id: "constraint-builds-index", severity: Severity::Warning, summary: "Unique or primary key built while the table is locked", hint: "Create a unique index concurrently first, then add the constraint with `using index`." },
    Rule { id: "table-rewrite", severity: Severity::Warning, summary: "Whole table rewritten under an exclusive lock", hint: "Nothing can read the table while this runs. Do it outside a deploy, or use pg_repack." },
    Rule { id: "refresh-blocks-reads", severity: Severity::Warning, summary: "Materialized view refreshed without CONCURRENTLY", hint: "Use `refresh materialized view concurrently`, which needs a unique index on the view." },
    Rule { id: "set-not-null-scans", severity: Severity::Warning, summary: "NOT NULL set while the table is locked", hint: "First: `alter table t add constraint c check (col is not null) not valid;`. In a later migration: `alter table t validate constraint c;` then `alter table t alter column col set not null;`." },
    Rule { id: "check-constraint-locks", severity: Severity::Warning, summary: "Check constraint validated while the table is locked", hint: "First: `alter table t add constraint c check (...) not valid;`. In a later migration: `alter table t validate constraint c;`." },
    Rule { id: "drop-cascade", severity: Severity::Warning, summary: "DROP with CASCADE", hint: "Run it without CASCADE first: Postgres lists what depends on it. Then drop those by name." },
    Rule { id: "public-bucket", severity: Severity::Warning, summary: "Storage bucket open to everyone", hint: "Anyone with the address can download the files. Keep the bucket private and hand out signed URLs." },
    Rule { id: "trigger-disabled", severity: Severity::Warning, summary: "Triggers turned off", hint: "Disable only the one you need: `alter table t disable trigger name;` and `alter table t enable trigger name;` in the same migration." },
    Rule { id: "reindex-not-concurrent", severity: Severity::Warning, summary: "Index rebuilt without CONCURRENTLY", hint: "Use `reindex index concurrently`, in its own migration." },
    Rule { id: "explicit-lock", severity: Severity::Warning, summary: "Table locked by hand", hint: "Let the statement take the lock it needs, or set `lock_timeout` so a busy table cannot stall the deploy." },
    Rule { id: "drop-index-not-concurrent", severity: Severity::Warning, summary: "Index dropped without CONCURRENTLY", hint: "Use `drop index concurrently`, in its own migration." },
    Rule { id: "password-in-migration", severity: Severity::Error, summary: "Password written into a migration", hint: "Migrations are kept in git. Set the password outside the migration, from a secret." },
    Rule { id: "superuser-role", severity: Severity::Error, summary: "Role that bypasses all protection", hint: "Give the role only what it needs; superuser and bypassrls ignore row level security." },
    Rule { id: "function-dropped", severity: Severity::Warning, summary: "Function dropped", hint: "Code that is still running may call it. Remove the calls first, then drop it in a later migration." },
    Rule { id: "enum-value-added", severity: Severity::Warning, summary: "Value added to an enum inside a migration", hint: "Before Postgres 12 this fails in a transaction, and the new value cannot be used until the transaction ends. Add it in its own migration." },
    Rule { id: "detach-not-concurrent", severity: Severity::Warning, summary: "Partition detached without CONCURRENTLY", hint: "Use `detach partition ... concurrently`, in its own migration." },
    Rule { id: "filename", severity: Severity::Error, summary: "Migration file name isn't `<14-digit timestamp>_<name>.sql`", hint: "Supabase applies migrations in timestamp order, e.g. 20261226120000_add_profiles.sql." },
    Rule { id: "duplicate-version", severity: Severity::Error, summary: "Two migrations share a timestamp", hint: "Give each migration its own timestamp so the order is clear." },
];

/// Schemas Supabase exposes through its API by default.
const EXPOSED: &[&str] = &["public"];

/// The comma separated parts of a list, up to the bracket that closes it.
fn list_items(list: &str) -> (Vec<&str>, &str) {
    let (mut depth, mut start, mut items) = (0, 0, Vec::new());
    for (at, c) in list.char_indices() {
        match c {
            '(' | '[' => depth += 1,
            ')' | ']' if depth > 0 => depth -= 1,
            ')' => {
                items.push(list[start..at].trim());
                return (items, &list[at + 1..]);
            }
            ',' if depth == 0 => {
                items.push(list[start..at].trim());
                start = at + 1;
            }
            _ => {}
        }
    }
    (items, "")
}

/// Whether a statement creates a public Storage bucket or makes one public.
fn makes_bucket_public(s: &str) -> bool {
    if s.starts_with("update storage.buckets ") {
        let changes = s.split(" where ").next().unwrap_or_default();
        return changes.contains(" public = true") || changes.contains(" public=true");
    }
    let Some(rest) = s.strip_prefix("insert into storage.buckets") else {
        return false;
    };
    let Some(open) = rest.find('(') else {
        return false;
    };
    let (columns, rest) = list_items(&rest[open + 1..]);
    let Some(position) = columns.iter().position(|column| *column == "public") else {
        return false;
    };
    let Some((_, mut rows)) = rest.split_once("values") else {
        return false;
    };
    while let Some(open) = rows.find('(') {
        let (values, after) = list_items(&rows[open + 1..]);
        if values.get(position).is_some_and(|v| *v == "true") {
            return true;
        }
        rows = after;
        if !rows.trim_start().starts_with(',') {
            break;
        }
    }
    false
}

pub fn rule(id: &str) -> &'static Rule {
    RULES.iter().find(|r| r.id == id).expect("known rule")
}

macro_rules! re {
    ($name:ident, $pat:expr) => {
        static $name: LazyLock<Regex> = LazyLock::new(|| Regex::new($pat).unwrap());
    };
}

/// One name. A quoted name may hold letters of any language and signs such as a
/// hyphen; `sql::split` has already hidden the signs that would end it.
macro_rules! name {
    () => {
        r"[^ .(),;=']+"
    };
}
const IDENT: &str = concat!(r"((?:", name!(), r"\.)?", name!(), ")");
re!(
    CREATE_TABLE,
    &format!(r"^create (?:unlogged )?table (?:if not exists )?{IDENT}")
);
re!(
    CREATE_TEMP,
    &format!(r"^create (?:global |local )?temp(?:orary)? table (?:if not exists )?{IDENT}")
);
// `select ... into name` makes a table too, outside PL/pgSQL.
re!(
    SELECT_INTO,
    &format!(r"^select .*? into (temp |temporary )?(?:unlogged )?(?:table )?{IDENT}")
);
re!(
    DROP_TABLE_NAMES,
    r"^drop table (?:if exists )?(.+?)(?: cascade| restrict)?$"
);
re!(DELETE, r"^(?:with .* )?delete from ");
re!(
    UPDATE,
    r"^(?:with .* )?update (?:only )?[^ ]+(?: as [^ ]+| [^ ]+)? set "
);
re!(WHERE, r"\bwhere\b");
re!(
    CTE_WRITE,
    r"\( ?(?:delete from |update [^ ()]+(?: as [^ ()]+| [^ ()]+)? set )"
);
re!(TRUNCATE, r"^truncate ");
re!(DOLLAR_TAG, r"\$[A-Za-z0-9_]*\$");
re!(
    BLOCK_LEAD,
    r"^(?:begin |else |loop |declare .*? begin |(?:if|elsif|exception when|when) .*? then |(?:for|foreach|while) .*? loop )"
);
// A statement that writes to exactly one table.
re!(
    WRITE_TARGET,
    &format!(
        r"^(?:delete from |update |truncate (?:table )?)(?:only )?{IDENT}(?: restart identity| cascade| restrict| where | set | as | [^ ]+ set |$)"
    )
);
re!(DROP_TABLE, r"^drop (?:table|schema|database) ");
re!(
    DROP_COLUMN,
    concat!(r"\bdrop (?:column )?(?:if exists )?(", name!(), ")")
);
re!(
    TYPE_CHANGE,
    concat!(
        r"^alter table .* alter (?:column )?",
        name!(),
        r" (?:set data )?type "
    )
);
re!(
    ADD_COLUMN,
    r"^alter table .* add (?:column )?(?:if not exists )?[^ (),;=']"
);
re!(
    ADDS_COLUMN,
    r"^add (?:column )?(?:if not exists )?[^ (),;=']"
);
re!(
    ADDS_CONSTRAINT,
    r"^add (?:constraint|check|unique|primary key|foreign key|exclude)\b"
);
re!(NOT_NULL, r" not null");
re!(SERIAL, r" (?:small|big)?serial[248]?\b");
re!(DEFAULT, r" default ");
re!(GENERATED, r" generated ");
re!(
    CREATE_INDEX,
    &format!(
        r"^create (?:unique )?index (concurrently )?(?:if not exists )?(?:[^ (]+ )?on (?:only )?{IDENT}"
    )
);
re!(
    GRANT_ANON,
    r"^(?:alter default privileges .*?)?grant .* to (?:.*, ?)?(anon|public)\b"
);
re!(
    DEFINER,
    r"^create (?:or replace )?(function|procedure) .* security definer"
);
re!(SEARCH_PATH, r" set search_path");
re!(
    SET_SCHEMA,
    r"^set (?:session |local )?search_path ?(?:=| to ) ?([a-z_]\w*)"
);
re!(LOCK_TIMEOUT, r"^set (?:local |session )?lock_timeout\b");
re!(REFRESH, r"^refresh materialized view ");
re!(REWRITE, r"^(?:vacuum (?:full|\([^)]*full)|cluster )");
re!(
    ADD_UNIQUE,
    r" add (?:constraint [^ ]+ )?(?:unique|primary key)"
);
re!(ADD_FOREIGN_KEY, r" add (?:constraint [^ ]+ )?foreign key");
re!(
    ALTERED,
    &format!(r"^alter table (?:if exists )?(?:only )?{IDENT}")
);
re!(
    MOVE_TABLE,
    &format!(
        r"^alter table (?:if exists )?(?:only )?{IDENT} (rename to|set schema) ([^ .(),;=']+)"
    )
);
re!(RENAME, r" rename (?:to|column|[^ ]+ to) ");
re!(
    OPEN_POLICY,
    r"^create policy .*(?:using|with check) ?\( ?true ?\)"
);
re!(POLICY_ROLE, r" to ([^()=';]+?)(?: using| with check|$)");
re!(
    CREATE_VIEW,
    &format!(r"^create (?:or replace )?view (?:if not exists )?{IDENT}")
);
re!(ALTER_VIEW, &format!(r"^alter view (?:if exists )?{IDENT}"));
re!(
    DROP_VIEW,
    r"^drop view (?:if exists )?(.+?)(?: cascade| restrict)?$"
);
re!(
    SECURITY_INVOKER,
    r"security_invoker(?: ?= ?(?:true|yes|on|1|'')| ?[,)])"
);
re!(
    CREATE_MATVIEW,
    &format!(r"^create materialized view (?:if not exists )?{IDENT}")
);
re!(
    DROP_MATVIEW,
    r"^drop materialized view (?:if exists )?(.+?)(?: cascade| restrict)?$"
);
re!(
    MOVE_MATVIEW,
    &format!(
        r"^alter materialized view (?:if exists )?{IDENT} (rename to|set schema) ([^ .(),;=']+)"
    )
);
re!(
    REVOKE_READ,
    r"^revoke (?:all(?: privileges)?|(?:[a-z]+, ?)*select(?:, ?[a-z]+)*) on (?:table )?(.+?) from (.+?)(?: cascade| restrict)?$"
);
// Looked for in the statement as written: masking hides what a quoted value says.
re!(
    INVOKER_OFF,
    r#"(?i)security_invoker"? ?= ?'(?:false|off|no|0)'"#
);
re!(ADD_CHECK, r" add (?:constraint [^ ]+ )?check ?\(");
re!(COLUMN_CHECK, r" check ?\(");
re!(DROP_CASCADE, r"^(?:drop |alter table .* drop ).* cascade\b");
re!(DISABLE_TRIGGER, r"^alter table .* disable trigger ");
re!(ADD_ENUM_VALUE, r#"^alter type .* add value "#);
re!(DROP_FUNCTION, r#"^drop (?:function|procedure) "#);
re!(
    POWERFUL_ROLE,
    r#"^(?:create|alter) (?:role|user) .* (?:superuser|bypassrls)\b"#
);
re!(
    ROLE_PASSWORD,
    r#"^(?:create|alter) (?:role|user) .*password ?'"#
);
re!(
    NOT_NULL_CHECK,
    concat!(
        r" add constraint (",
        name!(),
        r") check ?\( ?(",
        name!(),
        r") is not null ?\)"
    )
);
re!(VALIDATE, concat!(r" validate constraint (", name!(), ")"));
re!(
    NOT_NULL_COLUMN,
    concat!(r" alter (?:column )?(", name!(), ") set not null")
);
re!(FILENAME, r"^(\d{14})_[A-Za-z0-9_\-]+\.sql$");

/// Whether the statement turns `security_invoker` on.
fn runs_as_invoker(stmt: &Statement) -> bool {
    SECURITY_INVOKER.is_match(&stmt.masked) && !INVOKER_OFF.is_match(&stmt.text)
}

/// The text from an opening bracket up to the bracket that closes it.
fn inside_bracket(s: &str) -> &str {
    let mut depth = 0usize;
    for (i, c) in s.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return &s[1..i];
                }
            }
            _ => {}
        }
    }
    s.get(1..).unwrap_or("")
}

/// The statement without anything in brackets, such as subqueries.
fn outside_brackets(s: &str) -> String {
    let mut depth = 0usize;
    s.chars()
        .filter(|&c| {
            match c {
                '(' => depth += 1,
                ')' => depth = depth.saturating_sub(1),
                _ => return depth == 0,
            }
            depth == 1 && c == '('
        })
        .collect()
}

/// The comma-separated actions of one `alter table`.
fn actions(rest: &str) -> Vec<&str> {
    let mut depth = 0usize;
    rest.split(|c| {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ => {}
        }
        c == ',' && depth == 0
    })
    .map(str::trim)
    .collect()
}

fn table_key(name: &str) -> String {
    if name.contains('.') {
        name.to_string()
    } else {
        format!("public.{name}")
    }
}

fn schema_of(key: &str) -> &str {
    key.split('.').next().unwrap_or("public")
}

/// Lints one migration. `rls_state` carries table names across files:
/// created tables waiting for RLS, and tables that already have it.
#[derive(Default)]
pub struct State {
    pending_rls: BTreeMap<String, (String, usize)>,
    /// Views still running with their owner's rights.
    owner_views: BTreeMap<String, (String, usize)>,
    /// Materialized views the API roles can still read, and who has lost access.
    matviews: BTreeMap<String, Matview>,
    has_rls: BTreeSet<String>,
    /// Tables this migration certainly made, so their rows are its own.
    fresh: BTreeSet<String>,
    /// `check (col is not null)` constraints by table and name, until validated.
    unproven: BTreeMap<(String, String), String>,
    /// Columns a validated check already covers, so SET NOT NULL skips the scan.
    proven: BTreeSet<(String, String)>,
    /// This migration set `lock_timeout`, so waiting for a lock gives up.
    lock_timeout: bool,
    /// Where `set search_path` puts this migration's unqualified new tables,
    /// when that is a schema the API does not serve.
    private_path: bool,
}

#[derive(Default)]
struct Matview {
    file: String,
    line: usize,
    anon_revoked: bool,
    authenticated_revoked: bool,
}

/// Follows what makes a materialized view readable or not through the API.
fn follow_matviews(file: &str, stmt: &Statement, state: &mut State) {
    let s = stmt.masked.as_str();
    if let Some(c) = CREATE_MATVIEW.captures(s) {
        let key = table_key(&c[1]);
        let allowed = stmt
            .allow
            .iter()
            .any(|a| a == "materialized-view-exposed" || a == "all");
        if EXPOSED.contains(&schema_of(&key)) && !allowed {
            let view = Matview {
                file: file.to_string(),
                line: stmt.line,
                ..Matview::default()
            };
            state.matviews.insert(key, view);
        }
    }
    if let Some(c) = DROP_MATVIEW.captures(s) {
        for name in c[1].split(',') {
            state.matviews.remove(&table_key(name.trim()));
        }
    }
    if let Some(c) = MOVE_MATVIEW.captures(s) {
        let old = table_key(&c[1]);
        if let Some(view) = state.matviews.remove(&old) {
            let new = match &c[2] {
                "rename to" => format!("{}.{}", schema_of(&old), &c[3]),
                _ => format!("{}.{}", &c[3], old.rsplit('.').next().unwrap_or_default()),
            };
            if EXPOSED.contains(&schema_of(&new)) {
                state.matviews.insert(new, view);
            }
        }
    }
    if let Some(c) = REVOKE_READ.captures(s) {
        let roles: Vec<&str> = c[2].split(',').map(str::trim).collect();
        let targets: Vec<String> = c[1].split(',').map(|t| table_key(t.trim())).collect();
        let everything = c[1].strip_prefix("all tables in schema ");
        for (key, view) in &mut state.matviews {
            let named = targets.contains(key)
                || everything.is_some_and(|list| {
                    list.split(',')
                        .any(|schema| schema.trim() == schema_of(key))
                });
            if named {
                view.anon_revoked |= roles.contains(&"anon");
                view.authenticated_revoked |= roles.contains(&"authenticated");
            }
        }
        state
            .matviews
            .retain(|_, view| !(view.anon_revoked && view.authenticated_revoked));
    }
}

pub fn lint_source(file: &str, source: &str, state: &mut State) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut created_here = BTreeSet::new();
    state.fresh.clear();
    state.lock_timeout = false;
    state.private_path = false;
    for stmt in split(source) {
        if let Some(c) = SET_SCHEMA.captures(&stmt.masked) {
            // "$user" and quoted lists stay unknown, so they count as public.
            let schema = c.get(1).map_or("public", |m| m.as_str());
            state.private_path = schema != "default" && !EXPOSED.contains(&schema);
        }
        check(file, &stmt, state, &mut created_here, &mut findings);
        // Only at the top level: in PL/pgSQL, `select into` fills a variable.
        select_into(file, &stmt, state, &mut created_here);
        // A `do` block runs right away, so what is inside it counts too.
        for inner in do_block(&stmt) {
            check(file, &inner, state, &mut created_here, &mut findings);
        }
    }
    findings
}

fn select_into(
    file: &str,
    stmt: &Statement,
    state: &mut State,
    created_here: &mut BTreeSet<String>,
) {
    let s = outside_brackets(&stmt.masked);
    let Some(c) = SELECT_INTO.captures(&s) else {
        return;
    };
    let key = table_key(&c[2]);
    created_here.insert(key.clone());
    state.fresh.insert(key.clone());
    if c.get(1).is_none()
        && EXPOSED.contains(&schema_of(&key))
        && !(state.private_path && !c[2].contains('.'))
        && !state.has_rls.contains(&key)
        && !stmt.allow.iter().any(|a| a == "rls-missing" || a == "all")
    {
        state.pending_rls.insert(key, (file.to_string(), stmt.line));
    }
}

/// The statements a `do $$ ... $$` block runs, with their lines in the file.
fn do_block(stmt: &Statement) -> Vec<Statement> {
    if !stmt.masked.starts_with("do ") {
        return Vec::new();
    }
    let Some(tag) = DOLLAR_TAG.find(&stmt.text) else {
        return Vec::new();
    };
    let body = &stmt.text[tag.end()..];
    let body = &body[..body.find(tag.as_str()).unwrap_or(body.len())];
    let first = stmt.line + stmt.text[..tag.end()].matches('\n').count();
    let mut inner = split(body);
    for part in &mut inner {
        // `begin delete from t` and `if x then drop table t` arrive as one
        // piece: take the control words off the front.
        let mut rest = part.masked.as_str();
        while let Some(lead) = BLOCK_LEAD.find(rest) {
            rest = &rest[lead.end()..];
        }
        // Point at the line of the statement itself, not of the word before it.
        let word = rest.split(' ').next().unwrap_or_default();
        let skipped = part
            .text
            .lines()
            .take_while(|l| l.trim_start().starts_with("--") || !l.to_lowercase().contains(word))
            .count();
        let skipped = if skipped < part.text.lines().count() {
            skipped
        } else {
            0
        };
        part.line += first - 1 + skipped;
        part.masked = rest.to_string();
        part.allow.extend(stmt.allow.iter().cloned());
    }
    inner
}

fn push(
    findings: &mut Vec<Finding>,
    file: &str,
    stmt: &Statement,
    id: &'static str,
    message: String,
) {
    if stmt.allow.iter().any(|a| a == id || a == "all") {
        return;
    }
    let r = rule(id);
    findings.push(Finding {
        file: file.to_string(),
        line: stmt.line,
        rule: id,
        severity: r.severity,
        message,
        hint: r.hint,
    });
}

fn check(
    file: &str,
    stmt: &Statement,
    state: &mut State,
    created_here: &mut BTreeSet<String>,
    findings: &mut Vec<Finding>,
) {
    let s = stmt.masked.as_str();

    if let Some(c) = CREATE_TABLE.captures(s) {
        let key = table_key(&c[1]);
        created_here.insert(key.clone());
        if !s.contains(" if not exists ") {
            state.fresh.insert(key.clone());
        }
        if EXPOSED.contains(&schema_of(&key))
            && !(state.private_path && !c[1].contains('.'))
            && !state.has_rls.contains(&key)
            && !stmt.allow.iter().any(|a| a == "rls-missing")
        {
            state.pending_rls.insert(key, (file.to_string(), stmt.line));
        }
    }
    if let Some(c) = CREATE_TEMP.captures(s) {
        created_here.insert(table_key(&c[1]));
        state.fresh.insert(table_key(&c[1]));
    }
    follow_tables(s, state, created_here);
    follow_matviews(file, stmt, state);
    if let Some(c) = ALTERED.captures(s) {
        let key = table_key(&c[1]);
        for action in actions(&s[c[0].len()..]) {
            if action.starts_with("enable row level security") {
                state.pending_rls.remove(&key);
                state.has_rls.insert(key.clone());
            } else if action.starts_with("disable row level security") {
                state.has_rls.remove(&key);
                push(
                    findings,
                    file,
                    stmt,
                    "rls-disabled",
                    format!("Row level security is turned off for {key}."),
                );
            }
        }
    }
    let own_rows = WRITE_TARGET
        .captures(s)
        .is_some_and(|c| state.fresh.contains(&table_key(&c[1])));
    if (DELETE.is_match(s) || UPDATE.is_match(s))
        && !WHERE.is_match(&outside_brackets(s))
        && !own_rows
    {
        let verb = if DELETE.is_match(s) {
            "DELETE"
        } else {
            "UPDATE"
        };
        push(
            findings,
            file,
            stmt,
            "unbounded-write",
            format!("{verb} without WHERE changes every row."),
        );
    }
    // A `with x as (delete from ...)` step writes too, whatever comes after it.
    for found in CTE_WRITE.find_iter(s) {
        let inner = inside_bracket(&s[found.start()..]);
        if !WHERE.is_match(&outside_brackets(inner)) {
            let verb = if inner.trim_start().starts_with("delete") {
                "DELETE"
            } else {
                "UPDATE"
            };
            push(
                findings,
                file,
                stmt,
                "unbounded-write",
                format!("{verb} without WHERE changes every row."),
            );
            break;
        }
    }
    if TRUNCATE.is_match(s) && !own_rows {
        push(
            findings,
            file,
            stmt,
            "truncate",
            "TRUNCATE removes every row.".into(),
        );
    }
    // Dropping a table this same migration made loses no data.
    let only_own_tables = DROP_TABLE_NAMES.captures(s).is_some_and(|c| {
        c[1].split(',')
            .all(|name| created_here.contains(&table_key(name.trim())))
    });
    if DROP_TABLE.is_match(s) && !only_own_tables {
        push(
            findings,
            file,
            stmt,
            "drop-table",
            "This drops a table, schema or database and its data.".into(),
        );
    }
    if s.starts_with("alter table ")
        && DROP_COLUMN.captures_iter(s).any(|c| {
            !matches!(
                &c[1],
                "constraint" | "default" | "not" | "expression" | "identity"
            )
        })
    {
        push(
            findings,
            file,
            stmt,
            "drop-column",
            "This drops a column and its data.".into(),
        );
    }
    if TYPE_CHANGE.is_match(s) {
        push(
            findings,
            file,
            stmt,
            "column-type-change",
            "Changing a column's type can lock and rewrite the table.".into(),
        );
    }
    if let Some(c) = ALTERED.captures(s) {
        // Each action is judged alone: a DEFAULT on one column says nothing
        // about the next one.
        let needs_value = actions(&s[c[0].len()..]).iter().any(|action| {
            let plain = outside_brackets(action);
            ADDS_COLUMN.is_match(&plain)
                && !ADDS_CONSTRAINT.is_match(&plain)
                && NOT_NULL.is_match(&plain)
                && !DEFAULT.is_match(&plain)
                && !GENERATED.is_match(&plain)
                && !SERIAL.is_match(&plain)
        });
        if needs_value && !created_here.contains(&table_key(&c[1])) {
            push(
                findings,
                file,
                stmt,
                "not-null-without-default",
                "Adding a NOT NULL column without a default fails on a table that has rows.".into(),
            );
        }
    }
    if let Some(c) = CREATE_INDEX.captures(s) {
        let key = table_key(&c[2]);
        if c.get(1).is_none() && !created_here.contains(&key) {
            push(
                findings,
                file,
                stmt,
                "index-not-concurrent",
                format!("Building this index locks writes to {key} while it runs."),
            );
        }
    }
    // Supabase grants USAGE on `public` by default; it lets a role look inside, not read rows.
    let schema_usage = s.starts_with("grant usage on schema public to ");
    if let Some(c) = GRANT_ANON.captures(s).filter(|_| !schema_usage) {
        push(
            findings,
            file,
            stmt,
            "grant-to-anon",
            format!("Grants privileges to the `{}` role.", &c[1]),
        );
    }
    // Like row level security, this can be put right by a later statement.
    if let Some(c) = CREATE_VIEW.captures(s) {
        let key = table_key(&c[1]);
        if !EXPOSED.contains(&schema_of(&key))
            || runs_as_invoker(stmt)
            || stmt
                .allow
                .iter()
                .any(|a| a == "view-without-security-invoker" || a == "all")
        {
            state.owner_views.remove(&key);
        } else {
            state.owner_views.insert(key, (file.to_string(), stmt.line));
        }
    }
    if let Some(c) = ALTER_VIEW.captures(s) {
        if s.contains(" set (") && runs_as_invoker(stmt) {
            state.owner_views.remove(&table_key(&c[1]));
        }
    }
    if let Some(c) = DROP_VIEW.captures(s) {
        for name in c[1].split(',') {
            state.owner_views.remove(&table_key(name.trim()));
        }
    }
    if OPEN_POLICY.is_match(s) && !s.contains(" for select") && !s.contains(" as restrictive") {
        let anyone = POLICY_ROLE.captures(s).map_or(true, |c| {
            c[1].split(',')
                .any(|role| matches!(role.trim(), "anon" | "public"))
        });
        if anyone {
            push(
                findings,
                file,
                stmt,
                "open-write-policy",
                "This policy lets signed-out users change rows.".into(),
            );
        }
    }
    if let Some(c) = ALTERED.captures(s) {
        if RENAME.is_match(s)
            && !s.contains(" rename constraint ")
            && !created_here.contains(&table_key(&c[1]))
        {
            push(
                findings,
                file,
                stmt,
                "rename",
                "Renaming breaks code that still uses the old name.".into(),
            );
        }
    }
    if let Some(c) = ALTERED.captures(s) {
        if ADD_FOREIGN_KEY.is_match(s)
            && !s.contains(" not valid")
            && !created_here.contains(&table_key(&c[1]))
        {
            push(
                findings,
                file,
                stmt,
                "foreign-key-locks",
                "Checking every row blocks writes to both tables.".into(),
            );
        }
    }
    if let Some(c) = ALTERED.captures(s) {
        let on_new_column = ADD_COLUMN.is_match(s)
            && !s.contains(" add constraint")
            && (s.contains(" unique") || s.contains(" primary key"));
        if (ADD_UNIQUE.is_match(s) || on_new_column)
            && !s.contains(" using index ")
            && !created_here.contains(&table_key(&c[1]))
        {
            push(
                findings,
                file,
                stmt,
                "constraint-builds-index",
                "Adding this constraint blocks writes while its index is built.".into(),
            );
        }
    }
    if REWRITE.is_match(s) {
        push(
            findings,
            file,
            stmt,
            "table-rewrite",
            "This locks the table against reads and writes until it is done.".into(),
        );
    }
    if let Some(c) = ALTERED.captures(s) {
        let found = actions(&s[c[0].len()..]).iter().any(|action| {
            let plain = outside_brackets(action);
            ADDS_COLUMN.is_match(&plain)
                && !ADDS_CONSTRAINT.is_match(&plain)
                && (SERIAL.is_match(&plain)
                    || plain.contains(" as identity")
                    || (plain.contains(" generated ") && plain.ends_with(" stored")))
        });
        if found && !created_here.contains(&table_key(&c[1])) {
            push(
                findings,
                file,
                stmt,
                "table-rewrite",
                "Adding a column that is numbered or computed per row rewrites the table.".into(),
            );
        }
    }
    if let Some(c) = ALTERED.captures(s) {
        let found = actions(&s[c[0].len()..]).iter().any(|action| {
            let plain = outside_brackets(action);
            ADDS_COLUMN.is_match(&plain)
                && !ADDS_CONSTRAINT.is_match(&plain)
                && plain.contains(" default ")
                && [
                    "gen_random_uuid(",
                    "uuid_generate_v4(",
                    "random(",
                    "clock_timestamp(",
                    "nextval(",
                ]
                .iter()
                .any(|f| action.contains(f))
        });
        if found && !created_here.contains(&table_key(&c[1])) {
            push(
                findings,
                file,
                stmt,
                "table-rewrite",
                "A default that differs per row rewrites the table.".into(),
            );
        }
    }
    if let Some(c) = ALTERED.captures(s) {
        let found = actions(&s[c[0].len()..]).iter().any(|action| {
            let plain = outside_brackets(action);
            plain.starts_with("set tablespace ") || plain == "set logged" || plain == "set unlogged"
        });
        if found && !created_here.contains(&table_key(&c[1])) {
            push(
                findings,
                file,
                stmt,
                "table-rewrite",
                "Moving or changing the storage of a table rewrites it.".into(),
            );
        }
    }
    if let Some(c) = ALTERED.captures(s) {
        let found = actions(&s[c[0].len()..]).iter().any(|action| {
            let plain = outside_brackets(action);
            plain.starts_with("detach partition ")
                && !plain.ends_with(" concurrently")
                && !plain.ends_with(" finalize")
        });
        if found && !created_here.contains(&table_key(&c[1])) {
            push(
                findings,
                file,
                stmt,
                "detach-not-concurrent",
                "Detaching a partition locks the whole table.".into(),
            );
        }
    }
    if REFRESH.is_match(s) && !s.contains(" concurrently ") && !s.contains(" with no data") {
        push(
            findings,
            file,
            stmt,
            "refresh-blocks-reads",
            "Readers wait until the refresh finishes.".into(),
        );
    }
    if let Some(c) = ALTERED.captures(s) {
        let table = table_key(&c[1]);
        for check in NOT_NULL_CHECK.captures_iter(s) {
            let column = check[2].to_string();
            state
                .unproven
                .insert((table.clone(), check[1].to_string()), column);
        }
        for valid in VALIDATE.captures_iter(s) {
            if let Some(column) = state
                .unproven
                .remove(&(table.clone(), valid[1].to_string()))
            {
                state.proven.insert((table.clone(), column));
            }
        }
        let scans = NOT_NULL_COLUMN
            .captures_iter(s)
            .any(|n| !state.proven.contains(&(table.clone(), n[1].to_string())));
        if scans && !created_here.contains(&table) {
            push(
                findings,
                file,
                stmt,
                "set-not-null-scans",
                "Every row is checked while reads and writes wait.".into(),
            );
        }
    }
    if let Some(c) = ALTERED.captures(s) {
        let on_new_column = ADD_COLUMN.is_match(s)
            && !s.contains(" add constraint")
            && !s.contains(" add check")
            && COLUMN_CHECK.is_match(s);
        if (ADD_CHECK.is_match(s) || on_new_column)
            && !s.contains(" not valid")
            && !created_here.contains(&table_key(&c[1]))
        {
            push(
                findings,
                file,
                stmt,
                "check-constraint-locks",
                "Writes wait while every row is checked.".into(),
            );
        }
    }
    let without_actions = s
        .replace(" on delete cascade", "")
        .replace(" on update cascade", "");
    if DROP_CASCADE.is_match(&without_actions) {
        push(
            findings,
            file,
            stmt,
            "drop-cascade",
            "CASCADE also removes everything that depends on this.".into(),
        );
    }
    if s.starts_with("reindex ") && !s.contains("concurrently") {
        push(
            findings,
            file,
            stmt,
            "reindex-not-concurrent",
            "Writes wait while the index is rebuilt.".into(),
        );
    }
    if let Some(limited) = lock_timeout(stmt) {
        state.lock_timeout = limited;
    }
    if s.starts_with("lock ") && !state.lock_timeout {
        push(
            findings,
            file,
            stmt,
            "explicit-lock",
            "Other sessions wait until the migration commits.".into(),
        );
    }
    if s.starts_with("drop index ") && !s.starts_with("drop index concurrently ") {
        push(
            findings,
            file,
            stmt,
            "drop-index-not-concurrent",
            "Reads and writes on the table wait for the drop.".into(),
        );
    }
    if makes_bucket_public(s) {
        push(
            findings,
            file,
            stmt,
            "public-bucket",
            "Files in this bucket can be downloaded without signing in.".into(),
        );
    }
    if ROLE_PASSWORD.is_match(s) {
        push(
            findings,
            file,
            stmt,
            "password-in-migration",
            "A role password is written in the file.".into(),
        );
    }
    if POWERFUL_ROLE.is_match(s) {
        push(
            findings,
            file,
            stmt,
            "superuser-role",
            "The role ignores row level security.".into(),
        );
    }
    if DROP_FUNCTION.is_match(s) {
        push(
            findings,
            file,
            stmt,
            "function-dropped",
            "Callers of this function will start failing.".into(),
        );
    }
    if ADD_ENUM_VALUE.is_match(s) {
        push(
            findings,
            file,
            stmt,
            "enum-value-added",
            "The new value cannot be used until this migration is committed.".into(),
        );
    }
    if DISABLE_TRIGGER.is_match(s) {
        push(
            findings,
            file,
            stmt,
            "trigger-disabled",
            "Triggers on this table no longer run.".into(),
        );
    }
    if let Some(c) = DEFINER.captures(s).filter(|_| !SEARCH_PATH.is_match(s)) {
        push(
            findings,
            file,
            stmt,
            "security-definer-search-path",
            format!("SECURITY DEFINER {} without `set search_path`.", &c[1]),
        );
    }
}

/// Whether this statement turns `lock_timeout` on or off. `None` if it is
/// about something else.
fn lock_timeout(stmt: &Statement) -> Option<bool> {
    if stmt.masked == "reset lock_timeout" || stmt.masked == "reset all" {
        return Some(false);
    }
    if !LOCK_TIMEOUT.is_match(&stmt.masked) {
        return None;
    }
    // The value may be quoted, so it is read from the statement as written.
    let text = stmt.text.to_lowercase();
    let value = &text[text.find("lock_timeout")? + "lock_timeout".len()..];
    let value = value.trim_start();
    let value = value
        .strip_prefix('=')
        .or_else(|| value.strip_prefix("to "))
        .unwrap_or(value)
        .trim_start_matches([' ', '\'']);
    // Zero and `default` mean wait for ever.
    let number: String = value
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    Some(number.parse::<f64>().is_ok_and(|n| n > 0.0))
}

/// Keeps the row level security bookkeeping right when a table is dropped,
/// renamed or moved to another schema.
fn follow_tables(s: &str, state: &mut State, created_here: &mut BTreeSet<String>) {
    if let Some(c) = DROP_TABLE_NAMES.captures(s) {
        for name in c[1].split(',') {
            let key = table_key(name.trim());
            state.pending_rls.remove(&key);
            state.has_rls.remove(&key);
        }
    }
    let Some(c) = MOVE_TABLE.captures(s) else {
        return;
    };
    let old = table_key(&c[1]);
    let bare = old.rsplit('.').next().unwrap_or_default();
    let new = match &c[2] {
        "rename to" => format!("{}.{}", schema_of(&old), &c[3]),
        _ => format!("{}.{bare}", &c[3]),
    };
    if let Some(at) = state.pending_rls.remove(&old) {
        if EXPOSED.contains(&schema_of(&new)) {
            state.pending_rls.insert(new.clone(), at);
        }
    }
    if state.has_rls.remove(&old) {
        state.has_rls.insert(new.clone());
    }
    if created_here.remove(&old) {
        created_here.insert(new);
    }
}

/// Findings for tables that never got row level security, reported where they were created.
pub fn finish(state: &State) -> Vec<Finding> {
    let missing = |id, pending: &BTreeMap<String, (String, usize)>, what: &str| {
        let r = rule(id);
        pending
            .iter()
            .map(|(name, (file, line))| Finding {
                file: file.clone(),
                line: *line,
                rule: r.id,
                severity: r.severity,
                message: format!("{name} {what}"),
                hint: r.hint,
            })
            .collect::<Vec<_>>()
    };
    let mut findings = missing(
        "rls-missing",
        &state.pending_rls,
        "is created without row level security.",
    );
    findings.extend(missing(
        "view-without-security-invoker",
        &state.owner_views,
        "ignores the row level security of the person reading it.",
    ));
    let matview = rule("materialized-view-exposed");
    findings.extend(state.matviews.iter().map(|(name, view)| Finding {
        file: view.file.clone(),
        line: view.line,
        rule: matview.id,
        severity: matview.severity,
        message: format!("{name} can be read by anyone with the anon key."),
        hint: matview.hint,
    }));
    findings
}

/// Checks migration file names and their order.
pub fn check_filenames(names: &[String]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    for name in names {
        match FILENAME.captures(name) {
            None => {
                let r = rule("filename");
                findings.push(Finding {
                    file: name.clone(),
                    line: 1,
                    rule: r.id,
                    severity: r.severity,
                    message: format!("{name} doesn't follow the `<timestamp>_<name>.sql` pattern."),
                    hint: r.hint,
                });
            }
            Some(c) => {
                let version = c[1].to_string();
                if let Some(first) = seen.get(&version) {
                    let r = rule("duplicate-version");
                    findings.push(Finding {
                        file: name.clone(),
                        line: 1,
                        rule: r.id,
                        severity: r.severity,
                        message: format!("{name} has the same timestamp as {first}."),
                        hint: r.hint,
                    });
                } else {
                    seen.insert(version, name.clone());
                }
            }
        }
    }
    findings
}
