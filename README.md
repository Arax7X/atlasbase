# AtlasBase

![Rust CI](https://github.com/Arax7X/atlasbase/actions/workflows/rust.yml/badge.svg)
![GitHub license](https://img.shields.io/github/license/Arax7X/atlasbase)

AtlasBase is an original Rust CLI for safer Supabase project workflows.

## Goals

- Surface missing project configuration clearly
- Give teams a consistent migration checklist
- Keep operational output concise and automation-friendly
- Avoid storing service credentials or secrets in source files

## Commands

```bash
cargo run -- doctor
cargo run -- status
cargo run -- plan
cargo run -- --json doctor
cargo run -- --json status
cargo run -- --json plan
cargo run -- --help
```

## Supabase configuration

```bash
export SUPABASE_URL="https://your-project.supabase.co"
export SUPABASE_SERVICE_ROLE_KEY="your-service-role-key"
atlasbase doctor
atlasbase status
```

AtlasBase never prints a configured key. Use server-side or CI credentials carefully, and do not commit secrets.

## Development

```bash
cargo test
cargo fmt --check
cargo clippy -- -D warnings
```

## Status

This is an early implementation scaffold. It is not an SDK clone and does not yet call the Supabase API.
