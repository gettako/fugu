# Security Policy

Fugu stands in front of other people's services, so a way around it is a vulnerability too. Thank
you for reporting one privately.

## Supported Versions

Only the newest release and the current `main` branch receive security fixes.

## Reporting a Vulnerability

**Please do not open a public GitHub issue, pull request, or discussion.** Use one of these
channels instead:

1. **GitHub Security Advisory (preferred):** open the **Security** tab of this repository, click
   **Advisories** and select **Report a vulnerability**.
2. **Email:** [security@octopy.dev](mailto:security@octopy.dev)

Please include:

- What an attacker can do, and what they need for it.
- Steps to reproduce it, or a minimal proof of concept.
- The version or commit of Fugu, and the versions of Traefik and CrowdSec.
- The policy of the service involved: mode, profile and allowed addresses.

### What counts

- A request that reaches the backend without being inspected, or one the engine judges differently
  from what the backend receives.
- A slow verdict that lets a request through in block mode.
- A forged client address or service name.
- A body, cookie or auth header in a log, or the query of a request that matched no rule.
- A single visitor who can stop Fugu or exhaust its memory.

These are known. [Limitations](docs/limitations.md) has the full list:

- Requests pass unchecked while Fugu or CrowdSec is down. A service can refuse them
  instead.
- Only the first 128 KB of a body are inspected.
- WebSocket messages are not inspected, only the request that opens the connection.

An attack that no CrowdSec rule recognizes belongs to
[CrowdSec](https://github.com/crowdsecurity/hub/issues). Problems in Tako itself go through the
[Tako security policy](https://github.com/gettako/tako/blob/main/SECURITY.md).

### Response and Disclosure

- **Acknowledgement:** within 48 hours.
- **Assessment:** within 5 business days we confirm the finding and rate its severity.
- **Fix and advisory:** we aim for 30 days after the assessment.
- **Disclosure:** please keep the details private until a fix is available.

## Safe Harbor

We consider security research conducted in good faith under this policy to be authorized. We will
not pursue legal action against researchers who:

- Make a good faith effort to avoid privacy violations, destruction of data, and service
  interruptions.
- Only interact with test environments or accounts they own.
- Do not exploit a vulnerability beyond what is needed to prove its existence.
- Follow the reporting process above.
