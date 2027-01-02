# Installation

This sets up Fugu, CrowdSec and Traefik on one server with Docker, protects an example service, and
then your own.

> [!WARNING]
> Fugu is young. Try it on a server where an outage does no harm. Do not add it by hand to a server that Tako manages: Tako writes its own Traefik files and
> [installs Fugu itself](https://docs.gettako.dev/fugu/install).

You need Linux, Docker with Compose, `git`, `curl` and `openssl`, and port 80 free.

## 1. Get Fugu

```bash
git clone --branch v0.2.1 https://github.com/gettako/fugu.git && cd fugu/deploy
```

All further commands run in this `deploy` folder. Your settings go into `.env` and `config/`, which
git ignores:

```bash
cp -r config.example config
```

```bash
(umask 077 && echo "FUGU_APPSEC_KEY=$(openssl rand -hex 32)" > .env)
```

The key lets Fugu, and nothing else, ask CrowdSec for a verdict. Both read it from `.env`.

## 2. Start it

```bash
docker compose up -d --build
```

| Container | Does | Settings |
| --- | --- | --- |
| `traefik` | receives the visitors | `config/traefik/` |
| `fugu` | asks CrowdSec, then allows or blocks | `config/fugu/policy.json` |
| `crowdsec` | holds the rules and gives the verdict | `config/crowdsec/acquis.yaml` |
| `whoami` | is the example service | |

If port 80 is taken, put `HTTP_PORT=8080` or another port in `.env` and use it in the addresses
below.

CrowdSec downloads its rules at the first start. It is ready when this prints a line with `7422`:

```bash
docker compose logs crowdsec | grep 'Appsec listening'
```

## 3. Check it

An ordinary request reaches the example:

```bash
curl -i -H 'Host: whoami.localhost' http://127.0.0.1/
```

So does an attack, because a new service starts in monitor mode. Fugu only reports it:

```bash
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: whoami.localhost' http://127.0.0.1/.env
```

```bash
docker compose logs fugu | grep would_block
```

Now set `"mode": "block"` in `config/fugu/policy.json`, raise `revision`, and load it:

```bash
docker compose kill -s HUP fugu
```

The attack gets `403`, the ordinary request still gets `200`. If the file has a mistake, Fugu keeps
the old policy and says why:

```bash
docker compose logs fugu | grep '"action":"policy_'
```

## 4. Protect your own service

1. Connect its container to the network `fugu_default`. In its Compose file:

   ```yaml
   services:
     shop:
       networks: [default, fugu]
   networks:
     fugu:
       name: fugu_default
       external: true
   ```

2. Add it to `config/fugu/policy.json`, without `mode` so that it starts in monitor mode, and load
   the file as above:

   ```json
   "shop": { "backend": "http://shop:3000" }
   ```

3. Copy `config/traefik/whoami.yml` to `config/traefik/shop.yml`. Replace each `whoami` with `shop`,
   set your domain, and give `shop-direct` the same address as `backend`. Traefik loads the file by
   itself.

Load the policy before you add the route: Fugu answers `421` for a service it does not know.

Watch the `would_block` events for a few days. When an honest request is among them, add an
[exclusion](configuration.md#exclusions). Then switch to `block`.

HTTPS is Traefik's job and works as without Fugu: add an entry point for port 443 and a
[certificate resolver](https://doc.traefik.io/traefik/https/acme/).

### You already run Traefik

Remove `traefik` from `compose.yaml`, connect your Traefik to `fugu_default`, and give its file
provider `config/traefik/fugu.yml` and one file per service.

Behind Cloudflare or another proxy, Fugu sees the proxy's address as the visitor's. See
`trusted_proxies` in the [configuration](configuration.md#policy).

## The strict profile

`standard` blocks known holes with few mistakes. `strict` adds the OWASP Core Rule Set, which also
stops generic SQL injection and cross-site scripting. It costs more memory and time, makes more
mistakes, and does not suit services that receive large JSON. The docs of Tako
[compare the two by attack](https://docs.gettako.dev/fugu/protect#detection). See also
[Limitations](limitations.md).

1. In `compose.yaml`, add `crowdsecurity/appsec-crs-inband` to `COLLECTIONS`, and to `fugu`:

   ```yaml
   FUGU_APPSEC_STRICT_URL: http://crowdsec:7423/
   ```

2. Add a second listener at the end of `config/crowdsec/acquis.yaml`:

   ```yaml
   ---
   source: appsec
   name: strict
   listen_addr: 0.0.0.0:7423
   appsec_configs: [crowdsecurity/appsec-default, crowdsecurity/crs-inband, fugu/bridge]
   routines: 4
   labels: {type: appsec}
   ```

3. Start the changed containers. Requests pass unchecked while CrowdSec restarts:

   ```bash
   docker compose up -d && docker compose restart crowdsec
   ```

4. Set `"profile": "strict"` for the service in `config/fugu/policy.json` and load it.

## Upkeep

New rules, for example once a day. Requests pass unchecked while CrowdSec restarts:

```bash
docker compose exec crowdsec sh -c 'cscli hub update && cscli hub upgrade' && docker compose restart crowdsec
```

A new version of Fugu, here `v0.2.1`. The [releases](https://github.com/gettako/fugu/releases) name the
newest one:

```bash
git fetch --tags && git checkout v0.2.1 && docker compose up -d --build
```

CrowdSec keeps its alerts, which hold query values and matched text, for 7 days. List them with
`docker compose exec crowdsec cscli alerts list`. Fugu does not use the CrowdSec console or its
blocklists, so the online API is off and nothing about your visitors leaves the server. CrowdSec does
see the address of the server and the version of the engine when it downloads rules from
`cdn-hub.crowdsec.net` and `hub-data.crowdsec.net`, and looks for its newest version at
`version.crowdsec.net`.

To remove everything, first point the routes of your own services straight at them and take their
containers off `fugu_default`. Then:

```bash
docker compose down --volumes
```

## When something is wrong

| You see | Reason |
| --- | --- |
| `403` for ordinary requests too | The address is [banned](configuration.md#bans) |
| `421` | The service is not in the policy, or its name differs from `X-Fugu-Service` |
| `502` | Fugu cannot reach `backend`; `docker compose logs fugu` shows `backend_error` |
| `503` with a page from Fugu | CrowdSec was too slow. Often `strict` with a large body |
| Attacks pass, `engine_unavailable` in the log | CrowdSec is not running, or `status 401`: the key differs |
| Attacks pass, nothing in the log | The route skips Fugu, the mode is `off`, or no rule matches |
| Events without `rules` | `fugu/bridge` is missing in `acquis.yaml` |
