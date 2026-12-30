# Fugu

Fugu is an optional WAF add-on for [Tako](https://github.com/gettako/tako). It sits between
Traefik and a protected service, asks CrowdSec AppSec for a verdict, then allows, blocks and logs.

Status: early releases. Tako installs it on a node as an experiment.

## Read first

- `docs/decisions.md`: why it is built this way.
- `docs/contract.md`: how Tako's agent carries policy and events.
- `docs/installation.md`: setting it up with `deploy/`. Follow it once after changing either.
- `docs/configuration.md`: environment, policy file and events.
- `docs/limitations.md`: what Fugu lets through or wrongly refuses. Keep it true.
- `docs/TESTING.md`: what is not proven yet. Add what your change leaves untested.

## Project rules

- **The decisions in `docs/decisions.md` are settled.** Do not reopen them in passing.
  If evidence contradicts one, show the evidence and ask the owner.
- **Fugu is a bridge and a handler.** It writes no detection rules; those belong to CrowdSec.
- **Tako's part lives in Tako's repository.** Never merge there for Fugu without the owner's word.
- **Nothing on the request path depends on Tako.** Tako supplies policy, never per-request answers.
- **Fugu never ships, manages or relays CrowdSec keys, code or list data.** Operators bring their own.
- **CrowdSec is a third party.** Its image, rules and data come straight from CrowdSec. Never copy them
  into this repository, an image or a release, never enrol a server in someone else's account, and never
  suggest a partnership or use their logo. What is sent to them is explained in the docs. If a design
  needs their data in the product, stop and ask the owner.
- **Use as few resources as possible.** Every dependency, buffer, copy and background task needs a
  reason. No resource benchmark is required before building.
- **State minimum requirements only from a real measurement** of the finished product. Until then the
  docs give no number, not even an estimate.
- **Simplicity wins over completeness.** Build the smallest thing that works; delete before adding.

## Language

- Product code is **Rust**.
- Docs, code, comments and commits are in plain English.

## Commands

- `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test`
- `./e2e/run.sh` runs Fugu with a real Traefik and CrowdSec. Run it for every request-path change.

## Engineering

- Fix root causes: reproduce first, then write the failing test, then fix.
- Auth, parsing, body limits, fail policy and concurrency need automated tests.
- Do not swallow errors. Do not report success before checking it.
- Pin dependencies and images to exact versions.
- Never commit secrets, keys, certificates or real visitor data.

## Commits

[Conventional Commits](https://www.conventionalcommits.org/), all lowercase:

```text
<type>(<scope>): <imperative description>
```

- Types: `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `build`, `ci`, `chore`, `revert`.
- The scope is optional. No capital letters and no final period in the subject.
- One logical change per commit. Keep history linear, without merge commits.
- No AI co-author or attribution trailers in commits or PRs.
- The root commit, `initial commit`, is the only exception to the format.
- A change that users notice gets a line in `CHANGELOG.md`, under `Unreleased`.
- A release is the owner's decision: set the version in `Cargo.toml` and `Cargo.lock`, name it in
  `CHANGELOG.md`, then push the tag `v<version>`. The workflow tests, packs and publishes it.
- Commit finished, tested parts and push them to `main`; no pull request is needed for now.
- Force push only when the owner asks for it in that request, and use `--force-with-lease`.

## Skills

Skills live in `.agents/skills/`. `.claude/skills/` links to them, so edit only the originals.
Read the matching file before starting that kind of work:

- Specifying, writing or reviewing anything a request passes through:
  `.agents/skills/request-path/SKILL.md`
- Before claiming work is done: `.agents/skills/verify-before-done/SKILL.md`
