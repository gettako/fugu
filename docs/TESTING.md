# Testing

`cargo test` and [`e2e/run.sh`](../e2e/run.sh) run in CI for every change. This file lists what they
do not prove.

- A change that needs a test by hand adds a row here.
- A row that passed moves to **Passed by hand**, with the date.
- A pass older than the code it covered is a claim, not evidence: put the row back.

## Not tested yet

| Area | What is left |
| --- | --- |
| Real traffic | A service with real visitors in monitor mode: which honest requests match a rule |
| Real traffic | Trying `strict`: how many requests are left out on a busy service, and what it costs a small server |
| Real traffic | Whether 10 matches in a minute is the right limit for a ban. It is an estimate |
| Real traffic | Whether 8 MB per visitor is enough for many people behind one address who upload at once |
| Real traffic | How much a real scanner's repeats save with remembered refusals, and whether 5 seconds and 256 are right. Both are estimates |
| Load | 1,000 requests at once on a real server with 1 vCPU, with the health check of 10 seconds. On 2027-01-01 a desktop CPU held to about a third of one core let nothing pass and gave no `502` or `504`, in 4 runs on `strict` |
| Installation | HTTPS with a certificate resolver |
| Installation | An existing Traefik instead of the one in `deploy/` |
| Installation | Updating to a newer version with `git checkout` |
| Proxies | A real CDN in front of Traefik with `trusted_proxies` |
| Visitors | IPv6 through Traefik. Unit tests cover the `/64` |
| Platforms | ARM64 on a server. The tests run on it for every release |
| Resources | The requirements of 2026-12-27 on a small server, CPU included |
| Tako | Two real servers and Let's Encrypt itself. By hand the second node was a Docker inside Docker, and the certificates came from Pebble |
| Tako | Images from a registry on the internet, and the daily rule update over several days |
| Resources | How far memory rises for a moment when thousands upload at once. On 2026-12-31, 800 unfinished uploads from one address took up to 55 MB for about a second, and 73 MB in buffers of the kernel, then 9 MB in all |
| Endurance | Days of running: memory, open connections and a full log disk |

## Passed by hand

The rows of 2026-12-27 are older than the first public commit.

| Date | What ran | What |
| --- | --- | --- |
| 2027-01-02 | Fugu | The 33,669 samples of [blazehttp](https://github.com/chaitin/blazehttp) at commit `dde33c98`, 575 attacks and 33,094 honest requests, through Traefik v3.8.3, Fugu 0.2.1 and CrowdSec v1.8.3 with the files of Tako v0.10.0 and the rules of that day, in block mode without bans. `standard` stopped 9 attacks (1.57%) and refused no honest request. `strict` stopped 400 (69.57%) and refused 4,585 honest requests with `403` (13.85%), 106 with `413` and 10 with `503`. `native_rule:920420` matched 3,573 of the 4,585. Without it 1,254 were left (3.79%) and the same 400 attacks were stopped, but the samples hardly try attacks in other body types, see [Limitations](limitations.md#attacks-it-lets-through). About 107 of the 175 attacks that passed `strict` have nothing hostile in their address or body. Most of the samples are requests to large websites and attacks on a practice application, not the traffic of a small service |
| 2026-12-27 | Tako and Fugu | Two real servers, 2 vCPU with 4 GB and 1 vCPU with 2 GB, with Tako `nightly+2169abc`, CrowdSec v1.8.3 and Fugu built from its source on each. Passed: both profiles, Monitor and Block, a skipped rule, failing open and closed with CrowdSec and with Fugu stopped, a restart of the servers, a ban, an update over the air, both ways to uninstall, the console, and HTTPS with Let's Encrypt. Real scanners from the internet attacked the test domain, and all of the attacks that were seen were blocked. The block page of that day was replaced after it |
| 2026-12-27 | Fugu | Memory with the limits Tako sets, without swap, two runs each. Ryzen 5 7640HS, kernel 7.0, Docker 29.10. Ordinary pages and JSON, no attacks, 240 to 1,000 requests a second from the same machine. CrowdSec, highest with file cache: `standard` 151 to 170 MB, `strict` 227 to 312 MB. In use while idle: 57 and 94 to 171 MB. Fugu: 14 MB at most. A rule update peaked at 138 and 244 MB. No container ran out of memory |
| 2026-12-27 | Fugu | About 60 honest and hostile requests in different forms, on both profiles, and outages of CrowdSec and Fugu. The field limit, the methods and failing closed were changed after it and are in `e2e/run.sh`. The results are in [Limitations](limitations.md) |
| 2026-12-27 | Tako and Fugu | New rules: CrowdSec reloads them with a signal. Requests passed unchecked for 3.2 seconds, against 18.6 with a restart of its container. Its memory stayed at about 102 MB after 7 reloads |
| 2026-12-27 | Tako and Fugu | HTTPS with certificates from an ACME server: over HTTP/2, new ones while the service fails closed and while Fugu is down, and 945 of 945 requests answered during a deploy. Preview addresses go through Fugu too |
| 2026-12-27 | Tako and Fugu | A Compose stack with two web services on two domains: both are checked, forged `X-Fugu-*` and `X-Forwarded-For` headers do not arrive, and no attack passed during a deploy. While Fugu is down it answers 503 failing closed and works failing open |
| 2026-12-27 | Tako and Fugu | Two nodes: a service that fails closed cannot move to a node without Fugu. Moving between two nodes with it, both ways, let no attack pass. A change made while an agent was away applied 2 seconds after it came back, and its events of that time arrived. Deleting everything on one node left the other alone |
| 2026-12-27 | Tako and Fugu | The page with the requests of all services: every filter, search, older requests, refresh, empty and failed. Uninstalling with the data kept, installing again with it, and deleting everything: no container, volume, image, key, setting or event was left. The site answered after each removal |
| 2026-12-27 | Tako and Fugu | Switching Fugu on for a service takes 2.1 seconds, 3 of 3 times. Tako now says so after 3.0 seconds, before it did after 0.05 |
| 2026-12-27 | Tako and Fugu | The console against a real Tako: install, remove, all settings, a skipped rule and its return, and older requests, in light and dark, on phone and desktop. Also an account without admin rights, a database, an offline node, a stopped Fugu and a failed request |
| 2026-12-27 | Tako and Fugu | Master, agent, Traefik, Fugu and CrowdSec in Docker: install, monitor, block, exclusion, ban, `strict`, fail closed, and Fugu repaired within a minute of being stopped. No request failed under load during a deploy, a change of profile, switching on and off, and 8 removals. A killed Fugu cost 60 of 5,437 requests |
| 2026-12-27 | Fugu | 24 malformed variants of an attack through Traefik: all refused, and none made Fugu take CrowdSec for down |
| 2026-12-27 | Fugu | An SQL injection in broken, cut short and deeply nested JSON is blocked. Without a `Content-Type` it passes, see [Limits](configuration.md#limits) |
| 2026-12-27 | Fugu | The [installation guide](installation.md) from an empty folder: own service, `strict` profile, rule update and removal |
