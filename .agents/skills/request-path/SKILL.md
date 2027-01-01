---
name: request-path
description: "Keep Fugu's request path safe. Use when specifying, writing or reviewing proxying, client IP, body inspection, engine calls, timeouts, fail policy, block pages or event logs."
---
# request-path

Every protected request passes through this code. A mistake is either a bypass or an outage.
The reasons are in `docs/decisions.md`.

## Fail policy

| Situation | Block mode | Monitor mode |
| --- | --- | --- |
| Engine says block | `403` and an event | allow, log `would_block` |
| Engine exceeds its budget | `503` and an event, never allow | allow, log `engine_timeout` |
| Engine down or erroring | allow, log `engine_unavailable`, open the circuit | same |
| No memory left to hold a body | `503` and an event | allow, log `memory_full` |
| Fugu down | Traefik falls back to the backend; `503` if `fail_closed` | same |

A timeout must not fail open: padding the body is enough to cause one, which makes it a bypass.

## Check each change

- **Client IP** comes from the connection Traefik saw or a configured trusted proxy, never from a
  client-supplied `X-Forwarded-For`.
- **Service identity** comes from the header Traefik sets. Strip client copies; reject a missing or
  unknown value.
- **Bodies** are buffered up to the limit (128 KB) and the rest is streamed. Memory per request
  stays bounded whatever the client sends.
- **Protocol**: `Host`, hop-by-hop headers, HTTP/2, WebSocket upgrades and ambiguous framing
  (`Content-Length` with `Transfer-Encoding`) each need a test.
- **Waits** all have a limit: engine, connecting to a backend, idle connections. Only the answer of a
  backend has none, as without Fugu. TCP keep-alive notices a backend whose server is gone.
- **Events** hold the path. Only a request that matched a rule adds its user agent, and its query
  through `log::shown`, which leaves out credentials. Never store bodies, cookies, auth headers or matched values.
- **Pages and JSON answers** show a request id and no rule details. Nothing a visitor sent goes into
  them unchecked.

For each fail-policy row a change touches, add a test that breaks when the row is violated.
