<p align="center">
  <img src="brand/png/lockup-horizontal/light/fugu-lockup-horizontal-light-h128.png#gh-light-mode-only" alt="Fugu" width="212" />
  <img src="brand/png/lockup-horizontal/dark/fugu-lockup-horizontal-dark-h128.png#gh-dark-mode-only" alt="Fugu" width="212" />
</p>

<p align="center"><strong>Friendly until threatened.</strong></p>

<p align="center">
  Fugu is an optional web application firewall (WAF) for
  <a href="https://github.com/gettako/tako">Tako</a>, the self-hosted deploy
  platform. It stands between Traefik and your service, asks
  <a href="https://docs.crowdsec.net/docs/appsec/intro">CrowdSec AppSec</a>
  about each request, then lets it through or blocks it.
</p>

<p align="center">
  <img alt="Status: early release" src="https://img.shields.io/badge/status-early_release-c25a3c?style=for-the-badge" />
  <a href="LICENSE"><img alt="License: Apache 2.0" src="https://img.shields.io/badge/license-Apache_2.0-1d3b4f?style=for-the-badge" /></a>
  <a href="Cargo.toml"><img alt="Written in Rust" src="https://img.shields.io/badge/rust-1.100-1d3b4f?style=for-the-badge&logo=rust" /></a>
</p>

<p align="center">
  <a href="docs/installation.md">Installation</a> ·
  <a href="docs/configuration.md">Configuration</a> ·
  <a href="docs/limitations.md">Limitations</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="https://gettako.dev">Tako</a>
</p>

> [!WARNING]
> Fugu is young: start every service in monitor mode, and read its [limitations](docs/limitations.md).
> In Tako it is an experiment. A release of Tako installs one fixed version of Fugu, and its nightly
> channel the newest build of this repository.

<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/requests-dark.png"><img src="docs/images/requests-light.png" alt="The requests that Fugu caught, from all services, in the Tako console" width="100%"></picture>
</p>

## What it does

- **Watches first.** A new service only logs what would have been blocked, until you switch it to
  block mode.
- **Keeps your service up.** When Fugu or CrowdSec is down, requests go through unchecked. You can
  choose to refuse them instead.
- **Cannot be slowed down to get in.** In block mode, a request that CrowdSec cannot judge in time
  is refused.
- **Lets you correct it.** Switch a single rule off for one path of one service.
- **Shuts out repeat attackers,** if you turn that on for a service.
- **Follows your own rules.** Allow or refuse requests by address, path, host, user agent or method,
  before CrowdSec is asked.
- **Logs little.** An event names the address and the rule that matched, with the query and the user
  agent but without passwords and tokens. It never holds a body, a cookie or an auth header.

## How it works

<p align="center">
  <img src="docs/assets/how-it-works/how-it-works-light.gif#gh-light-mode-only" width="806" alt="Animation: a visitor's request passes Traefik and Fugu, which asks CrowdSec and lets it in. An attacker's SQL injection is flagged by CrowdSec and Fugu answers 403. When Fugu is down, Traefik sends traffic around it to the service, unchecked." />
  <img src="docs/assets/how-it-works/how-it-works-dark.gif#gh-dark-mode-only" width="806" alt="Animation: a visitor's request passes Traefik and Fugu, which asks CrowdSec and lets it in. An attacker's SQL injection is flagged by CrowdSec and Fugu answers 403. When Fugu is down, Traefik sends traffic around it to the service, unchecked." />
</p>

<details>
<summary>The same flow as a diagram</summary>

```mermaid
flowchart LR
    Visitor --> Traefik
    subgraph Node["Tako node"]
        Traefik -->|protected service| Fugu
        Fugu <-->|verdict| CrowdSec["CrowdSec AppSec"]
        Fugu -->|allowed| App["Your service"]
        Traefik -.->|Fugu is down| App
    end
    Master["Tako master"] <-->|"policy, events"| Fugu
```

</details>

Fugu and CrowdSec run on each node where you install them. The rules are CrowdSec's; Fugu
writes none of its own. Tako's master sets the policy but takes no part in requests, so protection
continues while it is unreachable. Without Tako, Fugu reads its policy from a file.

## In the Tako console

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>Inspect a request</strong><br>
      <picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/inspect-dark.png"><img src="docs/images/inspect-light.png" alt="One blocked request with its sender, the part that matched and the rules" width="100%"></picture>
    </td>
    <td width="50%" valign="top">
      <strong>Set it up for each service</strong><br>
      <picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/service-dark.png"><img src="docs/images/service-light.png" alt="The settings of one service: mode, detection, outages, bans and rules" width="100%"></picture>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>Skip a rule that is wrong</strong><br>
      <picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/skip-rule-dark.png"><img src="docs/images/skip-rule-light.png" alt="The dialog that skips a rule in one field of a path" width="100%"></picture>
    </td>
    <td width="50%" valign="top">
      <strong>What a blocked visitor sees</strong><br>
      <picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/block-page-dark.png"><img src="docs/images/block-page-light.png" alt="The block page with the status, the address of the visitor and a request ID" width="100%"></picture>
    </td>
  </tr>
</table>

<sub>A test installation with sample attacks. The console is part of Tako: Fugu on its own has none.</sub>

## Install

With Tako, follow [its guide](https://docs.gettako.dev/fugu/install). Without it, the
[installation guide](docs/installation.md) sets up Fugu, CrowdSec and Traefik on one server.

To only see it work, run this with Docker, curl and Python 3. It starts everything on
`127.0.0.1:18480`, sends attacks, causes outages, and removes it all again:

```bash
./e2e/run.sh
```

## Documentation

- [Installation](docs/installation.md)
- [Configuration](docs/configuration.md): policy file, events and limits
- [Limitations](docs/limitations.md): what it lets through, and which honest requests it refuses
- [Testing](docs/TESTING.md): what has not been proven yet
- [Decisions](docs/decisions.md): why it is built this way
- [Contract](docs/contract.md): how it works with Tako

## Help and contributing

- Questions: [SUPPORT.md](SUPPORT.md)
- Security problems: report them privately, as the [security policy](SECURITY.md) describes
- Code: [CONTRIBUTING.md](CONTRIBUTING.md) covers the setup, the repository layout and what CI checks.
- We follow a [Code of Conduct](CODE_OF_CONDUCT.md).

## License

[Apache 2.0](LICENSE). The Fugu name and logo are not covered by the license.
