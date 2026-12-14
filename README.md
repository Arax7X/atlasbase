# AtlasBase

AtlasBase is an original Rust CLI for safer Supabase project workflows.

## Goals

- Surface missing project configuration clearly
- Give teams a consistent migration checklist
- Keep operational output concise and automation-friendly
- Avoid storing service credentials or secrets in source files

## Commands

```bash
cargo run -- doctor
cargo run -- plan
cargo run -- --help
```

## Development

```bash
cargo test
cargo fmt --check
cargo clippy -- -D warnings
```

## Status

This is an early implementation scaffold. It is not an SDK clone and does not yet call the Supabase API.
