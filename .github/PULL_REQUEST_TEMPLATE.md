## Summary

<!-- What does this change do, and why? -->

## Checklist

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`
- [ ] `cargo deny check`
- [ ] Updated `CHANGELOG.md` under `Unreleased` for user-visible changes
- [ ] Followed [AGENTS.md](../AGENTS.md); added or superseded an ADR in `docs/decisions` if the change is architecture-significant
- [ ] No secrets or `config.yaml` committed
