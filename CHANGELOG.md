# Changelog

All notable changes to Fugu are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0-rc.1] - 2027-01-02

A release candidate, to be tested with Tako before 0.3.0. Each archive below holds the image
`fugu:0.3.0-rc.1` for one architecture. `docker load` reads it as it is.

### Added

- **Try `strict` without blocking.** With `try_strict_until` in the policy, a service on `standard` stays
  protected as it is, and the log says which requests `strict` would have refused. The check runs after the
  request went on, so no visitor waits for it. (gettako/tako#526)

## [0.2.1] - 2027-01-02

Each archive below holds the image `fugu:0.2.1` for one architecture. `docker load` reads it as it is.

### Fixed

- **A flood no longer sends attacks around Fugu.** Traefik gave its health check 500 ms. With 1,000
  requests at once on a small server Fugu answered later, so Traefik took it for down. Set
  `timeout: 10s` and `dialTimeout: 5s` in your route file, as in `deploy/config.example`. (#3)
- **A slow service no longer gets `504` after 60 seconds.** It may take as long to begin its answer as it
  does without Fugu. Remove `responseHeaderTimeout` from your route file, as in `deploy/config.example`.
  Fugu now also notices a backend whose server is gone while a visitor waits. (gettako/tako#690)

## [0.2.0] - 2026-12-31

Each archive below holds the image `fugu:0.2.0` for one architecture. `docker load` reads it as it is.

### Added

- **Rules can take long lists of addresses.** `lists` in the policy holds them under a name, packed, and
  the condition `"field": "ip", "is": "list"` takes them.
- **The image is on GHCR** as `ghcr.io/gettako/fugu:0.2.0`, for amd64 and arm64.

## [0.1.0] - 2026-12-31

The first release. Start every service in monitor mode, and read
[what Fugu cannot do](https://github.com/gettako/fugu/blob/v0.1.0/docs/limitations.md) before you rely
on it.

Each archive below holds the image `fugu:0.1.0` for one architecture. `docker load` reads it as it is.

### Added

- **Requests are checked before they reach a service.** Fugu sits behind Traefik, asks CrowdSec
  AppSec about each request, and allows or blocks it.
- **Monitor mode**, the default for a new service, only reports what it would block.
- **Two profiles.** `standard` blocks known holes, `strict` adds the OWASP Core Rule Set.
- **Outages do not take the service down.** Requests pass while CrowdSec or Fugu is down. A verdict
  that takes too long is refused in block mode, so slowing Fugu down is not a way in.
- **CrowdSec can be replaced without a gap.** Fugu asks again when the engine closes a connection
  while a request is on its way.
- **`fail_closed`** refuses requests while CrowdSec is down, for services that must never answer an
  unchecked one.
- **REST APIs work with `strict`.** `PUT`, `PATCH` and `DELETE` are no longer refused.
- **Up to 10,000 fields** in a request with `standard`. CrowdSec alone stops at 1,000.
- **A repeated attack costs no check.** When the same request is refused again within 5 seconds,
  Fugu uses the last verdict instead of asking CrowdSec. It is still refused, logged and counted for
  bans.
- **Services on another server.** A route can name a backend with `https://`, and the `Host` that it
  wants.
- **An exclusion can name a field**, so a rule is skipped for a text editor and still protects the rest of
  the page.
- **How long checks take** is logged for each service once a minute, over all requests.
- **Events as JSON lines** name the rules that matched. They hold the query
  and user agent of a request that matched, without passwords and tokens, and never bodies, cookies or
  auth headers.
- **A page for each refusal** shows the status, the visitor's address and a request ID to send to the
  site owner, and never the rule. A ban says when it ends, and a service that does not answer has a
  page too. They fit phones, follow the light or dark theme and load nothing else.
- **Programs get JSON** instead of the page when they ask for it.
- **`branding`** in the policy leaves the names Fugu and Tako off the pages.
- **Exclusions** switch a rule off for one path of one service.
- **Rules of your own.** Allow or refuse requests by address, network, path, host, method and user agent,
  for one service or all, with AND, OR and NOT. They cost no question to CrowdSec, and the log counts
  how many requests each one decided.
- **Bans** shut out an address after 10 matches in a minute. Off by default, set per service. The
  policy can add bans, lift one, and carry them over a restart.
- **Limits on memory.** Requests that are sending a body share 64 MB, with 8 MB for each visitor.
- **CrowdSec gets 8 requests at once**, and 3 from one visitor. A request that waits too long for its
  place is refused in block mode, so CrowdSec works on answers that still arrive in time.
- **Large requests cannot block small ones** with `strict`.
- **Text, forms and JSON over 32 KB are refused** with `strict` and a clear message, because CrowdSec
  cannot judge them in time. File uploads and `standard` keep 128 KB.
- **Routes can name the backends** of a service in `X-Fugu-Backend`, so that a new container needs no
  new policy.
- **The CrowdSec configuration Fugu needs** in `crowdsec/`. It goes into CrowdSec's own image, v1.8.3 or
  newer.
- WebSocket connections pass after their first request was checked.
- An [installation guide](https://github.com/gettako/fugu/blob/v0.1.0/docs/installation.md) with a ready stack in `deploy/`.
