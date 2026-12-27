# Decisions

Why Fugu is built this way. These are settled: if evidence speaks against one, open an issue with the
evidence before you change the code.

| | Decision | Why |
| --- | --- | --- |
| D1 | CrowdSec AppSec judges the requests. Fugu writes no rules | Detection needs a team that follows new attacks. Fugu connects it and acts on the verdict |
| D2 | Fugu is a proxy behind a Traefik `failover` service, not `forwardAuth` and not a plugin | Traefik sends requests around Fugu when it is down |
| D3 | A new service starts in `monitor` | The owner sees what would be blocked before anything is |
| D4 | An address on a shared blocklist never blocks a request on its own | Many people can share one address |
| D5 | A service may move to a node without Fugu, with a warning. One that fails closed may not | Moving must not break a service, and must not silently end a protection someone asked for |
| D6 | Events are kept for 14 days by default | They hold visitor addresses, and nodes are small |
| D8 | Rust | Low memory use, and no pauses to collect garbage |
| D9 | No budget for resources before building | Fugu uses as little as possible, and the docs state what was measured on the finished program |
| D10 | Tako's agent carries the policy and the log | Fugu needs no key or certificate for Tako. See [Contract](contract.md) |

Also:

- Each node checks its own requests. Nothing on the way of a request depends on Tako's master.
- A verdict that comes too late refuses the request in block mode. Otherwise a slow request would be a
  way in. An engine that is down lets requests pass, unless the service fails closed.
- Fugu keeps the last good policy, also after a restart.
- Events never hold bodies, cookies or auth headers. Since 2026-12-27 a request that matched a rule
  keeps its query and user agent, because an attack cannot be studied or reported without it. Values of parameters
  that look like credentials are left out.
- There is no challenge page.

D7 and D11 are not about the program.
