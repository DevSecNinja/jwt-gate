# jwt-gate

A small ForwardAuth server for [Traefik](https://doc.traefik.io/traefik/middlewares/http/forwardauth/).
For each protected route it validates an OAuth 2.0 bearer JWT, checks the
audience and a required scope, and can swap the client's token for a static
upstream token. It also serves the
[RFC 9728](https://www.rfc-editor.org/rfc/rfc9728) Protected Resource Metadata
that MCP clients and other OAuth clients use to discover the authorization
server.

It was written for [Pocket ID](https://pocket-id.org) API access tokens in
front of MCP servers that only accept a static bearer, but it is not specific
to either: any issuer with OpenID discovery and a JWKS works, and any HTTP API
behind Traefik can be gated.

## How It Works

```mermaid
sequenceDiagram
    participant C as Client
    participant T as Traefik
    participant G as jwt-gate
    participant U as Upstream
    C->>T: POST /mcp (Authorization: Bearer JWT)
    T->>G: GET /verify/route (original headers)
    alt valid JWT, aud and scope
        G-->>T: 200, Authorization: Bearer upstream token
        T->>U: POST /mcp with the upstream token
    else missing or invalid
        G-->>T: 401 or 403 with WWW-Authenticate
        T-->>C: 401 or 403 with WWW-Authenticate
    end
```

- **Signature:** keys come from the issuer's JWKS, found through
  `<issuer>/.well-known/openid-configuration` (or `jwks_url`). The keys are
  refreshed every 15 minutes (or at half of `jwks_max_staleness` when that is
  sooner), and a token with an unknown key ID triggers
  one refetch, at most once a minute; requests that arrive meanwhile
  wait for it, at most 5 seconds. Redirects are never followed and responses are capped at 1 MiB.
  Only signing keys with a `kid`, an allowed `alg` and a matching key type
  are used (RSA of at least 2048 bits); keys sharing a `kid` are dropped.
  When refreshes keep failing, the last good keys stay in use until they
  are older than `jwks_max_staleness`.
- **Token type:** only [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068)
  access tokens: the header must have `typ` `at+jwt` and a `kid`, and
  `crit`, `jwk`, `jku`, `x5u` and `x5c` headers are refused, so an ID token
  or logout token from the same issuer never passes.
- **Claims:** `iss` must equal the configured issuer, `aud` must contain the
  route's `resource`, `exp` and `iat` are required, and `nbf` is checked
  when present, all with the configured leeway. `exp - iat` may not exceed
  `max_token_lifetime`. `sub` and `client_id` are required, and every route
  limits `client_id` with `allowed_clients`. Only the configured asymmetric
  algorithms are accepted (default `RS256`); HMAC and `none` cannot be
  configured.
- **Scope:** the route's scope must be one of the space-separated values of
  the `scope` claim. `scp` is not read.
- **Trusted proxy:** `/verify` answers only connections from
  `trusted_proxies`, the addresses of the reverse proxy that runs the
  ForwardAuth middleware. Any other source gets 403 without a challenge,
  before the route is looked up, so a caller that reaches the gate directly
  cannot trade a valid token for the upstream token.
- **Forwarded headers:** `X-Forwarded-Host` and `X-Forwarded-Proto`, which
  Traefik adds to every ForwardAuth request, are required, exactly once.
  `X-Forwarded-Host` must be the host of the route's `resource`, so a
  middleware attached to the wrong router denies, and `X-Forwarded-Proto`
  must be `https`. A missing or wrong header is 403 without a challenge.
- **Token source:** only the `Authorization` header, exactly once, with the
  `Bearer` scheme followed by one or more spaces. Query strings, form
  bodies and cookies are never read.
- **Refusals** carry an [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750)
  challenge pointing at the route's metadata, for example
  `Bearer resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/mcp", scope="read:metrics", error="invalid_token"`.
  A request without a token gets the challenge without an error code.
- **Fail closed:** until the signing keys are loaded, every verification
  answers 503 with `Retry-After`. There is no fallback to another credential.
- **Logging:** one JSON line per decision on stdout, with the route, the
  forwarded method, host, URI and client IP, and for verified tokens `sub`,
  `client_id` and `jti`. Tokens are never logged.

## How I Use It

I built jwt-gate for my home lab, which runs as Docker Compose stacks from
[DevSecNinja/truenas-apps](https://github.com/DevSecNinja/truenas-apps). The
wiring there is still being reviewed, so this describes the setup I'm rolling
out.

- **What it guards:** MCP servers that I want AI clients to reach. The first
  are the read-only VictoriaMetrics and VictoriaLogs MCP servers, at
  `https://victoria-metrics.${DOMAINNAME}/mcp` and
  `https://victoria-logs.${DOMAINNAME}/mcp`. They are reachable from my LAN
  and VPN only.
- **Issuer:** [Pocket ID](https://pocket-id.org) with its APIs feature. Each
  MCP server is its own API, with the resource URL as the audience and one
  read permission (`read:metrics`, `read:logs`) as the scope. A token for one
  server is useless on the other. Access tokens last 5 minutes, and each
  consuming app gets its own Pocket ID client.
- **Traefik:** every MCP router has a ForwardAuth middleware that calls
  `/verify/<route>` on jwt-gate. On success the gate returns the MCP server's
  own static token in `Authorization`, so my Pocket ID token never reaches
  the server, and the server keeps its simple bearer check.
- **Discovery:** a separate Traefik router sends each host's
  `/.well-known/oauth-protected-resource/mcp` to jwt-gate. MCP clients such as
  the GitHub Copilot app and VS Code follow the 401's `resource_metadata` to
  that document, find Pocket ID, and run the sign-in themselves.
- **Image:** I pin the image by semver release tag plus digest. Renovate only
  proposes a new release after it has been public for 14 days, measured by
  [DevSecNinja/image-release-ledger](https://github.com/DevSecNinja/image-release-ledger),
  and I merge each update by hand.

## Endpoints

| Path                                               | Purpose                                                                                                                                                                                                     |
| -------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/verify/<route>`                                  | ForwardAuth target. 200 on success, 401/403 with a challenge, 403 for an untrusted source or a missing or unfitting forwarded host or scheme, 404 for an unknown route, 503 while keys are missing or stale |
| `GET /.well-known/oauth-protected-resource/<path>` | RFC 9728 metadata. The resource is rebuilt from the `Host` header and the path, and must match a route. Sent with `Access-Control-Allow-Origin: *`                                                          |
| `GET /healthz`                                     | Liveness, used by the image's `HEALTHCHECK`                                                                                                                                                                 |
| `GET /readyz`                                      | 200 while signing keys are loaded and not older than `jwks_max_staleness`                                                                                                                                   |

## Configuration

A JSON file, `/config/jwt-gate.json` by default (`-config`). Unknown fields
and data after the JSON object are rejected. After parsing, `${VAR}` in any
string value is replaced from the environment, and an unset variable is an
error; a bare `$VAR` is left as it is. The server refuses to start on any
invalid value, and `jwt-gate check-config -config <file>` runs the same
checks without starting it.

| Field                               | Required | Meaning                                                                                                                                                                                        |
| ----------------------------------- | -------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `issuer`                            | yes      | Exact `iss` value and discovery base, `https` only                                                                                                                                             |
| `jwks_url`                          | no       | JWKS URL instead of discovery                                                                                                                                                                  |
| `algorithms`                        | no       | Allowed signing algorithms; default `["RS256"]`                                                                                                                                                |
| `leeway`                            | no       | Clock skew for `exp`, `nbf` and `iat`; default `30s`, at most `5m`, `0s` for none                                                                                                              |
| `max_token_lifetime`                | no       | Longest accepted `exp - iat`; default `1h`, between `1m` and `24h`                                                                                                                             |
| `jwks_max_staleness`                | no       | How long the last good keys stay in use when refreshes fail; default `1h`, between `15m` and `24h`                                                                                             |
| `trusted_proxies`                   | yes      | IP addresses or CIDR prefixes of the reverse proxy that calls `/verify`; `0.0.0.0/0` and `::/0` are refused                                                                                    |
| `routes.<name>.resource`            | yes      | Resource URL: required in `aud`, and the `resource` in the metadata. Canonical form only: `https`, lowercase host, no port, clean unescaped path, no trailing slash. Never the `issuer` itself |
| `routes.<name>.scope`               | yes      | One scope the token must carry                                                                                                                                                                 |
| `routes.<name>.resource_name`       | no       | Name in the metadata                                                                                                                                                                           |
| `routes.<name>.allowed_clients`     | yes      | `client_id` values allowed on the route; any other client of the issuer is refused                                                                                                             |
| `routes.<name>.upstream_token_file` | one of   | Absolute path of a file (a Docker secret) with the upstream token; one trailing newline is trimmed                                                                                             |
| `routes.<name>.upstream_token_env`  | one of   | Environment variable with the upstream token                                                                                                                                                   |

Every route needs exactly one upstream token source: the gate never passes
the client's token through. The token must have at least 32 visible ASCII
characters. On success the gate returns it as `Authorization: Bearer <token>`.

Route names are lowercase letters, digits and dashes. See
[`examples/jwt-gate.json`](examples/jwt-gate.json).

## Traefik

ForwardAuth middleware per route, with `Authorization` copied back from the
gate so the client's JWT never reaches the upstream:

```yaml
http:
  middlewares:
    api-jwt:
      forwardAuth:
        address: http://jwt-gate:8080/verify/my-api
        authResponseHeaders:
          - Authorization
```

Route the metadata path of each protected host to the gate:

```yaml
http:
  routers:
    my-api-metadata:
      rule: Host(`api.example.com`) && Path(`/.well-known/oauth-protected-resource/mcp`) && Method(`GET`)
      service: jwt-gate
```

Always list `Authorization` in `authResponseHeaders`. Traefik removes every
listed header from the forwarded request before it copies the gate's values,
so the upstream receives the upstream token and never the client's JWT.

Keep `trustForwardHeader` off (the default), so Traefik sets the forwarded
headers itself. Put the gate on a network that only Traefik joins, publish
no port, and give Traefik a fixed address on that network to list in
`trusted_proxies`. Do not list the network's whole subnet: its gateway is
the Docker host.

## Deployment Isolation

The gate hands each route's upstream token to any caller that presents a
valid token for that route, so it must be reachable only through the reverse
proxy that runs the ForwardAuth middleware:

- Run it on its own network that only the proxy joins (for Docker, an
  `internal` network), and publish no port.
- Keep one outbound path to the key source. The gate fetches the issuer's
  discovery document and then its `jwks_uri` at startup and on every
  refresh; with `jwks_url` set it skips discovery and fetches only that URL.
  Without the keys it stays unready and answers 503. A Docker `internal`
  network has no route out, so either let the proxy carry those hostnames on
  that network (a network alias on the proxy, when the proxy also serves
  them) or attach a separate egress network or proxy restricted to the
  issuer's host and the JWKS host, when that differs.
- Give the proxy a fixed address on that network and list only that address
  in `trusted_proxies`. The gate refuses every other peer with 403, but a
  caller on the proxy's address could still send forged forwarded headers.
- Keep `trustForwardHeader` off in Traefik, so it overwrites any
  `X-Forwarded-*` header the client sends.

`trusted_proxies` and the required forwarded headers are a second line of
defence, not a replacement for the network isolation.

## Running

```sh
docker run --read-only --cap-drop ALL --security-opt no-new-privileges \
    -v ./jwt-gate.json:/config/jwt-gate.json:ro \
    -v ./secrets/my_api_token:/run/secrets/my_api_token:ro \
    -e DOMAINNAME=example.com \
    -e COPILOT_APP_CLIENT_ID=<client ID of the Copilot app client> \
    ghcr.io/devsecninja/jwt-gate:<X.Y.Z>@sha256:<digest>
```

The image runs as `65532:65532` on a Docker Hardened static base and needs
no writable path.

## Image

`.github/workflows/build.yml` runs the tests, builds the image, gates on
Trivy (any fixable HIGH or CRITICAL finding fails the build) and publishes
`ghcr.io/devsecninja/jwt-gate` with SBOM and provenance attestations. Pushes
to `main` and pull requests only build and scan (pull requests also run a
publish dry run), so every published image is a release.

Releases are semver and come from
[release-please](https://github.com/googleapis/release-please): every push
to `main` updates a release PR from the Conventional Commits since the last
release. Merging it creates a draft GitHub Release with the
[changelog](CHANGELOG.md) entry and pushes the `vX.Y.Z` tag. The tag run
builds and scans again, publishes the image as `X.Y.Z` plus its commit tag,
attests it, moves `latest` unless a newer release holds it, and only then
publishes the draft release with the image digest. `X.Y.Z` never moves. This
repository does not soak; consumers pin by digest and soak new tags. Verify an image with:

```sh
gh attestation verify oci://ghcr.io/devsecninja/jwt-gate@sha256:<digest> --owner DevSecNinja
```

## Development

```sh
mise exec -- go test -race ./...
mise exec -- golangci-lint run
mise exec -- go test -run 'Threats/T[0-9]+' -v ./...   # threat-model tests
mise exec -- go test -run '^$' -bench Verify ./internal/gate/   # one decision with a cached key
```

The specification, plan and threat model are in
[`specs/001-jwt-gate-first-version`](specs/001-jwt-gate-first-version).
Every threat in the threat model has a test named after its ID, and
`TestThreatModelCoverage` fails when one is missing.

## License

[MIT](LICENSE)
