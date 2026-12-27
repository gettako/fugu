## Summary

<!-- What this changes and why, in a few sentences. One issue per pull request. -->

Closes #

## How it was verified

<!-- Tests you ran and their result. "CI will check" is not verification. -->

- [ ] `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` and `cargo test` pass
- [ ] `./e2e/run.sh` passes, if a request passes through the change

## Checklist

- [ ] A bug fix has a test that failed before it
- [ ] No event, log line or error can hold a body, cookie or auth header, or the query of a request that matched nothing
- [ ] `CHANGELOG.md` updated under **Unreleased**, if a user would notice
- [ ] Docs match the change
- [ ] `docs/TESTING.md` updated, if something still needs a test by hand
- [ ] No invented data, and no claims the code does not back up
- [ ] Changes to the policy file or to the fail policy are named in the summary
