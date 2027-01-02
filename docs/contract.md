# Contract between Tako and Fugu

The path is D10 in [Decisions](decisions.md).

```text
master ──gRPC mTLS──▶ agent ──policy.json, SIGHUP──▶ fugu
master ◀─heartbeat─── agent ◀──log, JSON lines────── fugu
```

| Part | Does |
| --- | --- |
| CrowdSec | Owns the detection rules |
| Master | Stores what the operator chose and writes one policy for each node from it |
| Agent | Runs the two containers, carries the policy and the log, writes the routes |
| Fugu | Checks the policy, enforces it and logs |

Requests of visitors never pass through the agent.

## Where things are

- **Policy:** the settings of each service, in the format of [configuration.md](configuration.md).
  It has no `backend`, so a deploy, a move or a new replica never changes it.
- **Route:** the addresses of the containers. Traefik sets `X-Fugu-Service` and `X-Fugu-Backend` on
  each protected route, and replaces what a visitor sent under these names. Failing closed
  is in both: the route covers Fugu being down, and `fail_closed` in the policy CrowdSec.
- **Heartbeat:** `fugu_log` with the lines of the log, and `fugu_status`.

Names of services are unique on a node, not in a cluster, so each node gets only its own services
and those that move to it.

## A change

The master sends the agent one request, `fugu:` and JSON: images, policy, and the services whose
routes go through Fugu. The agent

1. starts CrowdSec and Fugu, or leaves them alone when they already run like this;
2. copies the policy into Fugu's volume, sends `SIGHUP` and waits for `policy_applied` or
   `policy_refused`. After a refusal, or without an answer, it puts the old file back;
3. notes which routes go through Fugu, and answers with those that are still written the old way.

The master then sends these routes again. An installation, a change of settings, a reconnect and a
repair are all this one request. Removing Fugu goes the other way: first the routes, then the
containers.

## Rules

1. **Protection never waits for the master or the agent.** Fugu enforces the last good policy, also
   after a restart.
2. **Policy before route.** Fugu answers `421` for a service it does not know, and Traefik only falls
   back when Fugu is unhealthy. So a service stays in the policy with `off` after it was switched
   off, and a deploy sends the policy before it writes a route.
3. **A new setting needs a new master and a new Fugu, not a new agent.**
4. **A revision may go down**, after a restore from a snapshot.
5. **Lines may arrive twice, and a few may be lost.** The agent repeats a line until a heartbeat with
   it is acknowledged; the `id` removes doubles. Lines are lost when Docker rotates the log, or
   replaces the container, before the agent has read them.
6. **Events hold personal data:** the visitor's address, and paths and queries that can contain a
   name or a reset code. `path` never includes `query`. The master keeps them for 14 days (D6),
   or as long as chosen in the console or with `TAKO_FUGU_EVENT_DAYS`, 100,000 at most. The agent
   does not write them to its own log.

## Bans

Fugu begins bans by itself and reports each with an `id`. The master sends the bans that should hold
back as `bans`, so that they last over a restart, together with the ones an operator adds and, with
Tako Pro, those that began on two other services. Their `id` may be that of a ban of another
service. To lift one it leaves it out and names its `id` in `lifted`, until the ban would have
ended. The `rules` of the policy come from the operator only, and Fugu never learns what a list of
addresses in `lists` stands for. Neither needs the clocks of the servers to agree on when a ban
began.

Behind a CDN, a ban would count the CDN as the visitor. The master therefore writes `trusted_proxies`
from its environment variable `TAKO_FUGU_TRUSTED_PROXIES`.
