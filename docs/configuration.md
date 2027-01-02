# Configuration

Fugu reads a few environment variables at the start and its policy from a JSON file. With
Tako, its agent writes that file. To set up Fugu without it, start with the
[installation](installation.md).

## Environment

| Variable | Default | Meaning |
| --- | --- | --- |
| `FUGU_APPSEC_URL` | required | CrowdSec AppSec listener for the `standard` profile |
| `FUGU_APPSEC_KEY` | required | CrowdSec bouncer key |
| `FUGU_APPSEC_STRICT_URL` | none | Listener for the `strict` profile, required once a service uses or [tries](#trying-strict) it |
| `FUGU_POLICY` | `/etc/fugu/policy.json` | Path of the policy file |
| `FUGU_LISTEN` | `0.0.0.0:8480` | Address Fugu listens on |

Only Traefik should be able to reach Fugu: it trusts the headers Traefik sets.

## Policy

```json
{
  "revision": 1,
  "trusted_proxies": ["203.0.113.0/24"],
  "rules": [
    { "id": "office", "action": "allow", "any": [[{ "field": "ip", "is": "in", "values": ["198.51.100.7/32"] }]] }
  ],
  "services": {
    "shop": {
      "backend": "http://tako-app-shop:3000",
      "mode": "block",
      "profile": "standard",
      "exclusions": [{ "path": "/notes/*", "rule": "native_rule:942100" }],
      "ban": "4h"
    }
  }
}
```

| Field | Default | Meaning |
| --- | --- | --- |
| `revision` | required | A number that appears in each event |
| `trusted_proxies` | none | Proxies in front of Traefik, such as a CDN, when finding the visitor's address |
| `branding` | `true` | Whether the [pages](#pages) name Fugu and Tako |
| `rules` | none | Whom to let in or refuse before CrowdSec is asked, see [Rules](#rules) |
| `lists` | none | Addresses under a name, for the rules, see [Lists](#lists) |
| `backend` | from the route | `http://host:port` or `https://host` of the service. Without it the route has to name it, see [Traefik](#traefik) |
| `mode` | `monitor` | `off`, `monitor` (only report) or `block` |
| `profile` | `standard` | `standard` or `strict` |
| `try_strict_until` | never | Until when to log what `strict` would refuse, in seconds since 1970, see [Trying strict](#trying-strict) |
| `exclusions` | none | Rules that do not apply to a path of this service, or to one field on it |
| `fail_closed` | `false` | Whether requests are refused with `503` while CrowdSec is down, in block mode |
| `ban` | never | How long to shut out an address that keeps attacking, such as `30m` or `4h` |
| `bans` | none | Addresses to shut out now, see [Bans](#bans) |
| `lifted` | none | The ids of bans that end now, see [Bans](#bans) |

`SIGHUP` loads the file again. A policy with a mistake is refused and the current one stays.

`trusted_proxies` only works if Traefik passes the proxy's `X-Forwarded-For` on, which needs
`forwardedHeaders.trustedIPs` on its entry point.

### Pages

A visitor whose request is refused, or whose service does not answer, gets a page with the status, a
reason and what to send to the site owner. It never says which rule matched. A client that asks for
`application/json` ahead of `text/html` gets the same as JSON:

```json
{
  "status": 403,
  "state": "blocked",
  "error": "This request was blocked. If this is a mistake, send these details to the site owner.",
  "ip": "192.0.2.7",
  "request_id": "01MAVQNGM4TPEQ0NK0BCSMP17M"
}
```

| `state` | Status | Also has |
| --- | --- | --- |
| `blocked` | `403` | |
| `banned` | `403` | `until`, when the ban ends |
| `too_large` | `413` | |
| `unchecked` | `503` | no `request_id` when the request was not logged |
| `unreachable` | `502` | `domain` and `time` instead of `ip` and `request_id` |

`request_id` is the `id` of the event.

### Trying strict

With `try_strict_until`, a service on `standard` stays as protected as it is, and the log says what
`strict` would have refused:

| `action` | `strict` would have answered |
| --- | --- |
| `strict_would_block` | `403`, with the `rules` that matched |
| `strict_body_too_large` | `413` |
| `strict_timeout` | `503`, because the check took longer than 150 ms |

Every request that passed `standard` is checked a second time, after it went on to the service. No visitor
waits for that, and it counts for no ban. Your exclusions apply, and requests that a [rule](#rules)
allows or watches are left out. CrowdSec needs the memory and CPU of `strict` meanwhile. Only one of
these checks runs at a time and 32 wait, so on a busy service some requests are not tried.

### Exclusions

When a rule blocks an honest request, take the `path` and the `name` of the rule from the event and
add them here. All other rules still apply to that path, and the rule still applies to all others.
One request can match several rules; each needs its own entry. A name with `protocol error` is not a
rule and cannot be excluded, see [Limitations](limitations.md).

`/notes` covers exactly that path. `/notes/*` covers everything below it, but not `/notes` itself.
Paths that could lead elsewhere, such as `/notes/../login`, never get an exclusion.

With a `field`, the rule is skipped in that field only, and still applies to the rest of the request.
Take the name from the `variables` of the event. This suits a text editor whose content may look like
an attack:

```json
{ "path": "/posts/*", "rule": "native_rule:941100", "field": "ARGS.content" }
```

Only names with a dot are fields. `ARGS` alone in an event stands for a field whose name Fugu does
not show, and cannot be excluded. CrowdSec cannot skip a rule for one field, so Fugu asks it a second
time without the rule, and only when the rule matched nothing else. The time limit is for both.

### Bans

With `ban` set, an address whose requests match a rule 10 times within a minute gets `403` for
everything it sends to that service, until the time is over. Requests that CrowdSec could not judge
do not count. In monitor mode Fugu only reports whom it would ban. IPv6 addresses are banned as a
whole `/64`, which is usually one customer.

- **An address can belong to many people**, such as an office or a mobile network. One attacker
  shuts all of them out. Another website can also make a visitor's browser send the attacks.
- **Behind a CDN, set `trusted_proxies` first.** Otherwise the CDN's address counts as the visitor.
- **To ban an address yourself,** add it to `bans` with letters and digits as its `id`, and the end in
  seconds since 1970: `{ "id": "scanner1", "address": "203.0.113.7", "until": 1798761600 }`. It
  needs block mode, but not `ban`. The page shows the visitor the `id`.
- **To ban a network, or an address from all services,** write a [rule](#rules).
- **To end one ban early,** take it out of `bans`, or add the `id` of its `banned` event to `lifted`,
  and load the policy. To end all bans that Fugu began for a service, change or remove its `ban`.
- **Fugu keeps the bans it began in memory only,** so a restart ends them. The ones in `bans` hold.
- An address that a rule allows is never banned.
- An open WebSocket stays open when its address is banned.

### Rules

Rules decide before bans and CrowdSec do. Fugu takes the first one that matches, so their order counts.
This one refuses the admin pages to everybody outside the office, and a scanner everywhere:

```json
{
  "id": "admin1",
  "action": "deny",
  "service": "shop",
  "any": [
    [
      { "field": "path", "is": "below", "values": ["/admin"] },
      { "field": "ip", "is": "in", "not": true, "values": ["198.51.100.0/24"] }
    ],
    [{ "field": "user_agent", "is": "contains", "values": ["sqlmap"] }]
  ]
}
```

| Field | Meaning |
| --- | --- |
| `id` | Letters and digits |
| `action` | `allow`: not refused and not inspected. `watch`: not refused, but inspected and reported as in monitor mode. `deny`: `403` |
| `service` | The only service it is for. Without it, all |
| `until` | When it ends, in seconds since 1970. Without it, never |
| `any` | Groups of conditions. All conditions of one group have to hold |

A condition holds when one of its `values` fits. `"not": true` turns it around.

| `field` | `is` |
| --- | --- |
| `ip` | `in`, with networks such as `203.0.113.7/32`, or `list`, with names of [lists](#lists) |
| `path` | `equal`, `below` (it or a page below it), `contains` |
| `user_agent`, `host` | `equal`, `contains` |
| `method` | `equal` |

- **Disguises do not help.** A rule that refuses `/wp-admin` also refuses `/WP-Admin` and
  `/x/../wp-admin`. A rule that allows it takes only the plain path, so nobody gets in with one.
- **Do not allow by user agent alone.** Anyone can send the one you allow.
- **In monitor mode** a refused request passes, and is logged as `would_block` without being inspected.
- **A `deny` with nothing but `ip` is a ban.** Its requests are not logged, or a banned address could fill
  the log. It does not count for a trusted proxy that names no visitor.
- **A condition with `list` never holds for such a proxy,** with `not` neither: nobody knows whether the
  visitor behind it is on the list.
- Requests that a rule refuses do not count towards a `ban`.

#### Lists

A list is for more networks than fit in `values`, such as those of a country. Tako writes them. It has
to be short, so it is packed: base64 without padding, holding unsigned LEB128 numbers.

1. The first number says how many IPv4 ranges there are. IPv6 ranges follow until the end.
2. Each range has two numbers: how many addresses are between it and the range before, or the first
   address there is, and its size less one. Ranges are in order and do not overlap.
3. IPv6 counts in networks of `/64`, not in addresses.

`203.0.113.0/24` alone is one range after 3,405,803,776 addresses, with a size of 256:

```json
"lists": { "home": "AYDigdgM/wE" }
```

## Traefik

Traefik names the service in `X-Fugu-Service`, checks Fugu at `/healthz`, and falls back to the
service when Fugu is down. For a service that fails closed, leave out the fallback and set
`fail_closed`, which covers CrowdSec. See
[`e2e/routes.yml`](../e2e/routes.yml).

Keep the `timeout` of the health check at `10s` and the `dialTimeout` at `5s`. One missed check sends
requests around Fugu, and a flood can keep it busy for seconds. A Fugu that stopped is noticed within
about a second all the same.

Do not set a `responseHeaderTimeout`. Without it a service may take as long to begin its answer as it
does without Fugu. With it, a visitor gets `504` from Traefik when the service needs more time.

A route can also name the backends of a service that has none in the policy, separated by spaces.
Fugu takes turns between them:

```yaml
X-Fugu-Service: shop
X-Fugu-Backend: http://shop-1:3000 http://shop-2:3000
```

A backend can also be on another server:

```yaml
X-Fugu-Backend: host=panel.example.com https://panel.example.com
```

- **`https://`** needs a certificate from a public authority for the name in the address. Fugu refuses
  any other one with `502`.
- **`host=`** comes first and is the `Host` that the backends get. Without it they get the one of the
  visitor. The check, the rules and the log always use the one of the visitor.

**Set both headers in the same middleware.** Traefik then replaces what a visitor sent. If only
`X-Fugu-Service` were set, a visitor could choose where Fugu sends the request.

## Events

Fugu writes JSON lines to stdout.

| `action` | Request passed |
| --- | --- |
| `blocked` | no, `403` |
| `would_block` | yes, monitor mode |
| `engine_timeout_blocked` | no, `503` |
| `engine_timeout` | yes, monitor mode |
| `engine_unavailable_blocked` | no, `503`, with `fail_closed` |
| `engine_unavailable` | yes |
| `banned` | no, and neither do further ones from this address |
| `would_ban` | yes, monitor mode |
| `memory_full_blocked` | no, `503` |
| `memory_full` | yes, monitor mode |
| `body_too_large_blocked` | no, `413` |
| `body_too_large` | yes and unchecked, monitor mode |
| `body_truncated` | yes, only the first 128 KB were inspected |
| `strict_would_block`, `strict_body_too_large`, `strict_timeout` | yes, see [Trying strict](#trying-strict) |

A ban is logged once, when it begins. The requests it refuses are not logged; their page shows the
`id` of the ban and when it ends.

`rules` lists what matched, with the names of the fields and never their content:

```json
"rules": [{ "name": "native_rule:942100", "variables": ["ARGS.id"] }]
```

For a request that one of your [rules](#rules) refused, the name is `fugu:` and the `id` of the rule.

`query` is there when a rule matched, as the visitor sent it and cut after 2 KB:

```json
"path": "/login", "query": "id=1%27%20OR%201=1&token=***", "user_agent": "sqlmap/1.9"
```

`user_agent` comes with it, cut after 512 bytes.

Values are replaced by `***` when the name of the parameter looks like a credential, such as
`password`, `token`, `code` or `signature`. Other values can still be personal, like an email address.

`engine_ms` is how long CrowdSec took. It is missing when the very same request, from the same
address to the same service, was refused less than 5 seconds before: that verdict is used again, so
a scanner that repeats an attack costs no check. A new policy forgets these verdicts. An allowed
request is always checked.

`checks` comes for each service once a minute, with the first request after it. It counts all
checks by the milliseconds they took at most, those of requests that passed too, and says nothing
about who sent them. The time includes the wait for a free place at CrowdSec, and `250` also holds what
was slower:

```json
{ "action": "checks", "service": "shop", "took_ms": [[3, 812], [5, 90], [20, 4]] }
```

`rule_matches` counts the requests that each of your [rules](#rules) decided, by the `id` of the
rule. That includes the ones a ban refused, which have no event of their own. It comes with a request
for `/healthz`, at most every 10 seconds, and only when a rule matched:

```json
{ "action": "rule_matches", "matches": { "01SCANNER": 42 } }
```

`engine_down` and `engine_up` mark an outage of CrowdSec. Requests during it are not logged one by
one; `engine_up` gives their number. Other lines concern Fugu itself: `started`, `policy_applied`,
`policy_refused`, `backend_error`, `accept_error` and `events_dropped`.

## Limits

These are fixed and need no setting. What Fugu lets through or wrongly refuses is in
[Limitations](limitations.md).

| What | Limit | Beyond it |
| --- | --- | --- |
| Inspected part of a body | 128 KB | The rest passes unseen, with a `body_truncated` event |
| Text, form, JSON or XML with `strict` | 32 KB, less on a [small or busy CPU](limitations.md#honest-requests-it-refuses) | `413` in block mode, with a `body_too_large_blocked` event |
| Headers of a request | 32 KB | `431` |
| Time to send the inspected part of a body | 60 seconds | `408` |
| Time for a verdict | 150 ms | `503` in block mode |
| Requests with CrowdSec at once, for each profile | 8, and 3 per visitor | They wait for a place |
| Large requests with CrowdSec at once | 2 with `strict` | They wait for a place |
| Time to wait for a place, part of the time for a verdict | 75 ms | `503` in block mode |
| Memory for requests that are sending a body | 64 MB, and 8 MB per visitor | `503` in block mode |
| Refused requests whose verdict is used again | 256, for 5 seconds each | The engine is asked |

A request is large when its address, cookies and inspected body have 2 KB or more together.

A body without a `Content-Type` is not searched by CrowdSec's rules. An application that reads such
a body anyway, for example as JSON, must refuse it itself.

## CrowdSec

Copy [`crowdsec/fugu.yaml`](../crowdsec/fugu.yaml) to
`/etc/crowdsec/appsec-configs/` and add `fugu/bridge` to the `appsec_configs` of each
listener. Without it Fugu still blocks, but events have no `rules` and exclusions have no
effect. Add [`many-fields.yaml`](../crowdsec/many-fields.yaml) as `fugu/many-fields` to the `standard`
listener only, or CrowdSec refuses requests with more than 1,000 fields. Set `routines` above
its default of 1, or one slow body holds up all other requests. See
[`e2e/acquis.yaml`](../e2e/acquis.yaml).

CrowdSec keeps its own alerts for 7 days, and those do hold query values and matched text.
