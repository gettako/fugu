# Contributing to Fugu

Thank you for your interest in contributing. Please follow the
[Code of Conduct](CODE_OF_CONDUCT.md), and open an issue before you start on anything larger than a
fix.

## Repository

```text
src/            the proxy
  proxy.rs      the path every request takes
  engine.rs     the question to CrowdSec AppSec, with the time budget and circuit breaker
  headers.rs    the visitor's address, upgrades and what goes on to the backend
  body.rs       holds the inspected part of a body, streams the rest
  rules.rs      the matched rules in CrowdSec's answer
  policy.rs     the policy file
  exclusion.rs  rules that are switched off for a path
  custom.rs     the rules of the operator, which come before the engine
  list.rs       long lists of addresses for those rules
  connect.rs    connections with one deadline for the name, TCP and TLS
  recent.rs     refusals of the last seconds, so that a repeat costs no check
  took.rs       how long the checks took, for the log
  budget.rs     limits the memory for requests that are sending a body
  ban.rs        addresses that are shut out for a while
  log.rs        events as JSON lines
  page.rs       what a refused visitor sees
page/           the source of that page. `page/build.sh` turns it into src/page.html
crowdsec/       the CrowdSec hooks Fugu needs. Tako has a copy in agent/internal/fugu/crowdsec
tests/          Fugu between a fake engine and a fake backend
e2e/            Fugu with a real Traefik and CrowdSec
deploy/         the stack the installation guide sets up
docs/           installation, configuration, decisions and testing
.agents/skills  skills for AI coding agents (see AGENTS.md)
```

## Development

You need Rust 1.100 or later. The end-to-end run also needs Docker with Compose, curl and Python 3.
Changing the block page needs Node: edit `page/`, never `src/page.html`, and run `page/build.sh`.

```bash
cargo test
```

```bash
./e2e/run.sh
```

The second command builds the image, starts the stack on `127.0.0.1:18480`, checks the behaviour
and removes the stack again. It downloads CrowdSec's rules, so the first minute is quiet.

With [Rune](https://github.com/octopyid/rune) 1.6 or later these have short names, such as `rune test`, `rune check` and `rune dev`,
which keeps the stack running until `rune dev:stop`. Run `rune` for the list. It is optional.

## Standards

The project rules are in [AGENTS.md](AGENTS.md) and apply to people as well. The short version:

- Solve the problem with the smallest change that works. A new dependency needs a reason.
- A bug fix starts with a test that fails because of the bug.
- Anything a request passes through also runs through `e2e/run.sh`. The fail policy is in the
  [request-path skill](.agents/skills/request-path/SKILL.md).
- Handle errors or pass them on. `unsafe` code is not allowed.
- Write docs, code and comments in plain English, without promotion or claims you cannot show.

## Commits

[Conventional Commits](https://www.conventionalcommits.org/), all lowercase:

```text
fix(engine): count a refused connection as down
```

## Pull Requests

1. Branch from `main`, with one issue per pull request.
2. Run what CI runs:

   ```bash
   cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test && ./e2e/run.sh
   ```

3. If users will notice the change, add a line to [CHANGELOG.md](CHANGELOG.md). If it needs a test by
   hand, add a row to [docs/TESTING.md](docs/TESTING.md).
4. Keep history linear. We squash a pull request into one commit, or rebase it when its commits are
   worth keeping.

By contributing you agree that your work is licensed under [Apache 2.0](LICENSE).
