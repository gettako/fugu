# Limitations

**Fugu and CrowdSec lower the risk from common attacks. They do not make your application 100% safe.** An
attack can pass, and an honest request can be refused. Keep your application and its dependencies up to
date, and fix its holes as if Fugu were not there. This page lists what is known, so that you can decide before you rely on it.

Each entry was tried with Traefik, Fugu and CrowdSec v1.8.3 on 2026-12-27, unless it says
**from the code**.

## Where a limit comes from

- **CrowdSec and its rules** decide what an attack is. `standard` has CrowdSec's own rules for known
  holes, `strict` adds the [OWASP Core Rule Set](https://coreruleset.org/). Fugu writes no rules. It can
  only leave one out, with an exclusion.
- **Fugu** decides what CrowdSec gets to see, how long it waits for the verdict, and what happens without
  one.

On 2027-01-02 the limits listed under CrowdSec were the same when it was asked without Fugu.

## Honest requests it refuses

Start every service in `monitor` and look at its events before you switch to `block`. Before you switch a
service that blocks from `standard` to `strict`, [try it](configuration.md#trying-strict).

### Because of CrowdSec and its rules

| Request | Profile | Answer | What you can do |
| --- | --- | --- | --- |
| More than 10,000 fields in one JSON body or form | `standard` | `403` `too_many_args` | **No exclusion helps.** Send smaller parts, or use `monitor` or `allow` |
| More than 1,000 fields | `strict` | `403` `too_many_args` | The same, or use `standard` |
| Bodies of other types: `text/plain`, `application/octet-stream`, `application/vnd.api+json`, `application/graphql`, `application/x-protobuf` | `strict` | `403` `native_rule:920420` | Exclude the rule for the path that needs it, not for `/*`: such a body is [not searched](#attacks-it-lets-through) |
| A body sent with `Content-Encoding: gzip` | `strict` | `403` `native_rule:920450` | Send it uncompressed |
| Text that contains SQL or HTML, as in a blog editor or a documentation tool | `strict` | `403` | Exclude the rules in the event for that path, or for that field only |

CrowdSec stops at 1,000 fields by itself. Fugu's [`many-fields.yaml`](../crowdsec/many-fields.yaml) raises
that to 10,000 for `standard`. The rules with a number, `920420` and `920450`, are from the Core Rule Set.

### Because of Fugu

Fugu waits 150 ms for a verdict. In block mode it refuses what CrowdSec could not judge by then, or a slow
request would be a way in. With `strict`, CrowdSec took 107 ms for 31 KB of JSON, 212 ms for 64 KB and
413 ms for 120 KB, on a desktop on 2027-01-02. So Fugu refuses long text at once.

| Request | Profile | Answer | What you can do |
| --- | --- | --- | --- |
| Text, a form, JSON or XML of more than 32 KB | `strict` | `413` | Use `standard` for that service. File uploads as `multipart/form-data` may be larger |
| Text, a form, JSON or XML below 32 KB, on a small or busy CPU. On 2026-12-29 JSON of 20 KB was refused with half a CPU for CrowdSec, and at times JSON of 31 KB on a fast desktop | `strict` | `503`, no verdict within 150 ms | Send smaller parts, give the server more CPU, or use `standard` for that service |
| One long text field in an upload | `strict` | `503`, no verdict within 150 ms | Use `standard` for that service |

## Attacks it lets through

### Because of CrowdSec and its rules

- **`standard` does not stop ordinary SQL injection or cross-site scripting.** It blocks known holes
  in known software. For the rest, choose `strict`.
- **Encoded attacks.** The same SQL injection passed `strict` once it was written in Base64.
- **Headers of your own.** It passed in `X-Custom` too. In a cookie it was blocked.
- **A body without a `Content-Type`.**
- **A body of another type, where you excluded `native_rule:920420`.** CrowdSec does not search it. On
  2027-01-02 JSON with an SQL injection passed `strict` as `text/plain`, and many applications read such
  a body as JSON all the same.
- **Files.** A PHP script in an upload named `.jpg` passed `strict`; named `.php` it was blocked.
  Neither CrowdSec nor Fugu is a virus scanner.

### Because of Fugu

- **Everything after the first 128 KB of a body.** Fugu does not send it to CrowdSec. The event
  `body_truncated` tells you.
- **Messages in a WebSocket.** Only the request that opens it is checked. **From the code.**
- **What your service answers.** Fugu does not look for leaked data in responses. **From the code.**
- **Guessed passwords.** Fugu has no limit on attempts to sign in.

### Because it is a WAF on your server

- **No WAF rule replaces a check in your code.** Reading another user's order by changing its number
  looks like an ordinary request.
- **Floods.** Fugu does not absorb a denial of service attack. That needs a network in front of your
  server.

## When protection is off

- While Fugu or CrowdSec is down, requests pass. A service that fails closed answers `503` instead.
  In monitor mode only Fugu itself being down has this effect.
- Traefik takes a Fugu that does not answer its health check within 10 seconds for down. A flood that
  keeps Fugu busy for longer lets requests pass. Let a service fail closed if that must not happen.
- New rules need a reload of CrowdSec, which does not answer meanwhile. In a test with Tako, requests passed unchecked for 3.2 seconds.
  A service that fails closed refuses them during that time.
- A request that reaches the container without Traefik is not checked, for example through a port you
  published.
- Bans that Fugu began are kept in memory. They end when Fugu restarts, unless the policy carries them
  as `bans`. Each node counts on its own.

## What it does not work with

These come from Fugu, not from CrowdSec.

- **gRPC,** because it needs HTTP/2 up to the service and Fugu speaks HTTP/1.1. **From the code.**
- **Anything but HTTP,** such as a database port.
- **Upgrades other than WebSocket.** **From the code.**

## What it costs

- **Two more programs on each node** with a protected service. CrowdSec takes far more memory than
  Fugu. Keep at least 512 MB of memory free, better 2 GB. Measured on a desktop with 12 cores, not on
  a small server: see [Testing](TESTING.md).
- **Refused requests when it is full.** A request that finds no place with CrowdSec within 75 ms gets
  `503` in block mode. With `strict`, only 2 large requests are checked at once, so large forms are
  the first to be refused.
- **Time.** Each checked request waits for a verdict, up to 150 ms in block mode before it is refused.
- **Personal data.** Events hold visitor addresses and paths, and the query and user agent of a request
  that matched a rule. An honest request stopped by mistake is one of those. CrowdSec's own alerts also hold
  matched text, for 7 days.

## What nobody knows yet

Fugu is young, and how often it is wrong with real visitors is unknown. With public samples `standard`
refused none of 33,094 honest requests and stopped 1.6% of the attacks. `strict` refused 14.2% and stopped
69.6%. [Testing](TESTING.md) has the details, and lists everything else that is not proven.

Found a way around it that is not on this page? Report it privately, as the
[security policy](../SECURITY.md) describes.
