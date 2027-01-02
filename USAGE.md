# AtlasBase

Catch risky Supabase migrations before they reach your database.

`atlasbase lint` reads your `supabase/migrations` folder and flags the mistakes that cause real damage: tables anyone can read because row level security was never turned on, a `DELETE` with no `WHERE`, dropped columns, and index builds that lock a busy table. It runs offline, needs no database connection, and fits in CI.

```console
$ atlasbase lint examples/supabase/migrations
20261205140000_create_orders.sql:1: error [rls-missing] public.orders is created without row level security.
  Add `alter table <name> enable row level security;` and policies for who may read and write.
20261210110000_cleanup.sql:1: warning [not-null-without-default] Adding a NOT NULL column without a default fails on a table that has rows.
  Add a DEFAULT, or add the column as nullable, backfill it, then set NOT NULL.
20261210110000_cleanup.sql:3: warning [column-type-change] Changing a column's type can lock and rewrite the table.
  Add a new column, backfill it, then switch your code over.
20261210110000_cleanup.sql:5: warning [index-not-concurrent] Building this index locks writes to public.orders while it runs.
  Use `create index concurrently` in its own migration.
20261210110000_cleanup.sql:7: error [unbounded-write] DELETE without WHERE changes every row.
  Add a WHERE clause. If you really mean every row, say so with `where true` or an allow comment.
20261210110000_cleanup.sql:12: warning [security-definer-search-path] SECURITY DEFINER function without `set search_path`.
  Add `set search_path = ''` (and schema-qualify names) so the function can't be tricked into running someone else's objects.
20261210110000_cleanup.sql:17: warning [grant-to-anon] Grants privileges to the `anon` role.
  Signed-out users get this access. Make sure row level security policies limit what they can do.

3 files checked: 2 error(s), 5 warning(s).
```

## Install

```bash
cargo install --git https://github.com/Arax7X/atlasbase
```

## Use

```bash
atlasbase lint                      # checks ./supabase/migrations
atlasbase lint path/to/file.sql     # one file
cat change.sql | atlasbase lint -   # from standard input
atlasbase lint --strict             # fail on warnings too
atlasbase lint --changed-since main # only migrations changed on this branch, committed or not
atlasbase --json lint               # machine-readable report
atlasbase rules                     # list every rule
```

It exits with 0 when there are no problems, 1 when it finds problems, and 2 when it can't read the files.

## Rules

| Rule | Level | Catches |
| --- | --- | --- |
| `rls-missing` | error | A table in `public` that never gets `enable row level security`, in that migration or a later one |
| `rls-disabled` | error | `disable row level security` |
| `unbounded-write` | error | `DELETE` or `UPDATE` without `WHERE` |
| `truncate` | error | `TRUNCATE` |
| `drop-table` | error | `DROP TABLE` |
| `drop-column` | error | `ALTER TABLE … DROP COLUMN` |
| `filename` | error | Files not named `<14-digit timestamp>_<name>.sql` |
| `duplicate-version` | error | Two migrations with the same timestamp |
| `column-type-change` | warning | `ALTER COLUMN … TYPE`, which can rewrite and lock the table |
| `not-null-without-default` | warning | Adding a `NOT NULL` column with no default to an existing table |
| `index-not-concurrent` | warning | `CREATE INDEX` without `CONCURRENTLY` on an existing table |
| `grant-to-anon` | warning | `GRANT … TO anon` or `TO public` |
| `security-definer-search-path` | warning | `SECURITY DEFINER` functions without `set search_path` |

Comments, strings and function bodies (`$$ … $$`) are understood, so SQL inside them is never flagged. `do` blocks are the exception: they run during the migration, so their statements are checked.

When a change is intentional, allow it for one statement with a comment just above it:

```sql
-- atlasbase: allow drop-table
drop table if exists public.legacy_carts;
```

## In GitHub Actions

Risky lines are marked directly on the pull request. Add `.github/workflows/atlasbase.yml`:

```yaml
name: Check migrations
on: pull_request
permissions:
  contents: read
jobs:
  atlasbase:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0   # needed to see which migrations the pull request changes
      - uses: Arax7X/atlasbase@v0.3.0
```

On a pull request only the migrations it adds or changes are reported, so old files don't
block new work. Options, under `with:`:

| Option | Default | Meaning |
| --- | --- | --- |
| `path` | `supabase/migrations` | Folder or file to check |
| `strict` | `false` | Fail on warnings too |
| `only-changed` | `true` | On pull requests, report changed migrations only |

The first run builds AtlasBase from source, which takes a few minutes.

## Project checks

```bash
export SUPABASE_URL="https://your-project.supabase.co"
export SUPABASE_SERVICE_ROLE_KEY="..."
atlasbase doctor   # are the settings present and valid? (the key is never printed)
atlasbase status   # does the project's REST API respond?
```

## Development

```bash
cargo test
cargo fmt --check
cargo clippy --all-targets -- -D warnings
```

## License

MIT

## Newer rules

Also checks views without `security_invoker`, write policies open to everyone, renames, locking constraints, `VACUUM FULL` and blocking refreshes.

## Newer lock and safety rules

`set-not-null-scans`, `check-constraint-locks`, `drop-cascade` and `trigger-disabled` are warnings. Silence one statement with `-- atlasbase: allow <rule>`.

`password-in-migration`: password written into a migration.

`superuser-role`: role that bypasses all protection.

`function-dropped`: function dropped.

`enum-value-added`: value added to an enum inside a migration.

`reindex-not-concurrent`, `drop-index-not-concurrent`, `explicit-lock` warn about statements that can stall a busy database. Silence one with `-- atlasbase: allow <rule>`. `explicit-lock` stays quiet after `set lock_timeout` in the same migration.

## Markdown report

`atlasbase lint --markdown` prints the findings as a table, ready for a pull request comment or a review note.

## GitHub code scanning

```yaml
- run: atlasbase lint --sarif > atlasbase.sarif
  continue-on-error: true
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: atlasbase.sarif
```

The job needs the `security-events: write` permission.

## Turning rules off

`atlasbase lint --disable rename,grant-to-anon` leaves those rules out of the whole run, for every output format. A rule name it does not know stops the run with exit code 2. To allow just one statement, use the `-- atlasbase: allow <rule>` comment instead. The GitHub Action takes the same list as `disable:` (use `Arax7X/atlasbase@main` until the next release).

`materialized-view-exposed` warns about a materialized view in `public` unless a later statement revokes access from both `anon` and `authenticated`: row level security does not apply to it.

`public-bucket` warns when a migration creates a Storage bucket that anyone can download from, or makes one public.
