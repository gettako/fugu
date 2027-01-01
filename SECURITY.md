# Security Policy

Fugu stands in front of other people's services, so a way around it is a vulnerability too. Thank
you for reporting one privately.

## Supported versions

Only the newest release and the current `main` branch receive security fixes.

## Report a vulnerability

**Please do not open a public issue, pull request or discussion.**

1. **GitHub (preferred):** [report it privately](https://github.com/gettako/fugu/security/advisories/new).
   The same form is under **Security → Report a vulnerability** in this repository. Only you and the
   maintainer can read the report.
2. **Email,** if you cannot use GitHub: [security@octopy.dev](mailto:security@octopy.dev)

A good report contains:

- The version or commit of Fugu, and the versions of Traefik and CrowdSec.
- The policy of the service involved: mode, profile and allowed addresses.
- The steps to reproduce it, or a minimal proof of concept.
- The impact: what an attacker can do, and what they need for it.

Leave out real secrets and the addresses of real visitors.

## Scope

In scope are Fugu itself, the files in `deploy/` and the official image, `ghcr.io/gettako/fugu`.
For example:

- A request that reaches the backend without being inspected, or one the engine judges differently
  from what the backend receives.
- A slow verdict that lets a request through in block mode.
- A forged client address or service name.
- A body, cookie or auth header in a log, or the query of a request that matched no rule.
- A single visitor who can stop Fugu or exhaust its memory, shown on your own installation.

Out of scope:

- CrowdSec itself. An attack that no CrowdSec rule recognizes belongs to the
  [CrowdSec hub](https://github.com/crowdsecurity/hub/issues). How Fugu asks CrowdSec and what it
  does with the answer is in scope.
- Traefik, and other third-party software and services.
- The application behind Fugu.
- Social engineering, phishing and physical access.
- Floods of traffic, and denial of service against our websites and servers.
- What [Limitations](docs/limitations.md) already describes. For example, requests pass unchecked
  while Fugu or CrowdSec is down unless the service refuses them, only the first 128 KB of a body are
  inspected, and WebSocket messages are not inspected after the request that opens the connection.

How Tako installs and configures Fugu belongs to the
[Tako security policy](https://github.com/gettako/tako/blob/main/SECURITY.md). If you are not sure
which of the two it is, report it here.

## What you can expect

One person maintains Fugu. These are targets and not guarantees, and there is no SLA.

- **First reply:** within 7 days. If you hear nothing by then, please send a reminder.
- **Assessment:** within 14 days after that reply, whether we can confirm it and how severe it is.
- **Updates:** at least every 2 weeks until the report is closed.
- **Fix:** the more severe, the sooner. We do not promise a date in advance.
- **Disclosure:** please keep the details private until a fix is released, or until 90 days after
  your report, whichever comes first. If either of us needs another date, we agree on it together. If
  attackers already use the problem, we warn users sooner.
- **Credit:** we name you in the advisory and the release notes, unless you ask us not to.

## Rewards

There is no bug bounty yet, because we do not have a budget for one. We know that good research takes
real work, and we would like to reward it once we can. For now we offer our thanks and credit in the
advisory and the release notes.

## Safe harbor

We consider research in good faith under this policy to be authorized, and we will not take legal
action over it. That means you:

- Test only installations of your own, with data of your own.
- Avoid harm to the privacy, the data and the services of others.
- Go no further than it takes to show that the problem exists.
- Report it privately and follow the disclosure dates above.

We can only speak for ourselves. Your hosting provider, CrowdSec and other third parties have rules
of their own.
