# Feature Specification: jwt-gate first version

**Feature Branch**: `feat/first-version` (spec directory `specs/001-jwt-gate-first-version`)

**Created**: 2026-12-21

**Status**: Clarified

**Input**: User description: "jwt-gate: a small first-party Traefik ForwardAuth validator, out of
process, on golang-jwt with keyfunc. It gates HTTP APIs, starting with the read-only
VictoriaMetrics and VictoriaLogs MCP servers, using access tokens from Pocket ID v2.19.3 (APIs
feature). The first consumer is the GitHub Copilot app signing in over OAuth with one Pocket ID
client per consuming app. Enforce audience and scope per route, inject the upstream token, serve
the RFC 9728 metadata itself, no silent fallback, 5-minute access tokens, 7-day refresh tokens."

## Clarifications

### Session 2026-12-21

The owner's design decisions (edge JWT as the outer gate, out-of-process validator, two Pocket ID
APIs, 5-minute access tokens, one client per consuming app) settle most of the design. The clarify
scan raised the questions below; each answer follows the constitution and the design review of
the first implementation (#2) against an independent clean-room build.

- Q: How does the gate know which protected resource a request is for?
  → A: From the forwardAuth URL itself: each Traefik middleware calls `/verify/<route>`, and the
  route name selects the resource. The gate does not parse `X-Forwarded-Uri` to pick a route.
  When Traefik sends `X-Forwarded-Host`, it must match the route's resource host, so a middleware
  attached to the wrong router denies instead of checking the wrong audience. Reasoning: routing on
  client-influenced headers is a route-confusion risk; Traefik's own router already matched host
  and path.

- Q: What does the gate answer while it is not ready (no keys yet, or keys too stale)?
  → A: `503 Service Unavailable` with `Retry-After`, no `WWW-Authenticate`. A 401 would push the
  client into a sign-in loop that cannot succeed; 503 still denies, because Traefik forwards only
  on 2xx.

- Q: How is the upstream credential delivered, and can a route pass the caller's token through?
  → A: Every route must have an upstream token, read at startup from a file (Docker secret) or an
  environment variable. On allow the gate returns `Authorization: Bearer <upstream token>`; Traefik
  lists `Authorization` in `authResponseHeaders`, deletes the caller's header and copies the
  gate's. A route without an upstream token is a configuration error, so the caller's Pocket ID
  token never reaches the API (the MCP authorization spec forbids token passthrough).

- Q: Which token profile is accepted?
  → A: RFC 9068 JWT access tokens only: `typ` `at+jwt` (or `application/at+jwt`), a non-empty
  `kid`, and `iss`, `aud`, `exp`, `iat`, `sub`, `client_id` and `jti` present. Headers that ask the
  verifier to fetch or trust embedded keys (`jwk`, `jku`, `x5u`, `x5c`) or that carry `crit` are
  refused. The required scope is read from the `scope` claim (space-delimited), not `scp`.

- Q: How is token replay bounded?
  → A: No `jti` cache (a token is legitimately reused for many requests). Replay is bounded by the
  audience and scope binding, a required `exp`, an `iat` that is not in the future, and a maximum
  token lifetime (`exp - iat`, default 1 hour; the reference config uses 10 minutes for the
  5-minute Pocket ID tokens). Longer-lived tokens are rejected.

- Q: How long are old keys trusted if the issuer becomes unreachable?
  → A: The last good key set stays in use until it is older than `jwks_max_staleness` (default
  1 hour). After that the gate is not ready and denies with 503 until a refresh succeeds.

## User Scenarios & Testing _(mandatory)_

### User Story 1 - Valid token reaches the API (Priority: P1)

The owner signs in to the Copilot app with Pocket ID. The app sends an access token for the
metrics API with the `read:metrics` permission. Traefik asks jwt-gate before forwarding the
request to the metrics MCP server. jwt-gate verifies the token and allows it, and the MCP server
receives its own upstream token instead of the owner's token.

**Why this priority**: this is the purpose of the gate; without it nothing is reachable.

**Independent Test**: with a test signing key and one configured route, a correctly signed token
returns 200 and the route's upstream `Authorization` header.

**Acceptance Scenarios**:

1. **Given** a route whose resource is `https://victoria-metrics.${DOMAINNAME}/mcp` with scope
   `read:metrics`, **When** a request arrives with a valid token carrying that audience and scope,
   **Then** the gate answers 200 with `Authorization: Bearer <metrics upstream token>`.
2. **Given** the same route, **When** the token's `aud` list also contains the issuer (because
   OIDC scopes were requested), **Then** the request is still allowed.
3. **Given** an allow, **When** the decision is logged, **Then** the log line contains the route,
   `sub`, `client_id` and `jti`, but not the token, the upstream token or the query string.

---

### User Story 2 - Everything else is denied (Priority: P1)

Any request that is not provably authorised is refused: missing, forged or tampered token, wrong
token type, wrong issuer, wrong audience (a logs token on the metrics route), missing scope,
expired, not yet valid or too long-lived token, missing claims, a client that is not allowed, an
unknown route, a forwarded host that does not belong to the route, or a gate without fresh keys.

**Why this priority**: fail closed is constitution principle I; it ships with the allow path.

**Independent Test**: a table of hostile requests, each expecting a specific status and never the
upstream token.

**Acceptance Scenarios**:

1. **Given** a configured gate, **When** a request has no `Authorization` header, **Then** it
   answers 401 with `WWW-Authenticate: Bearer resource_metadata="...", scope="..."` and no error
   code.
2. **Given** a configured gate, **When** the token is invalid in any way (signature, algorithm,
   type, header, issuer, audience, time claims, lifetime, required claims, client), **Then** it
   answers 401 with `error="invalid_token"` and the resource metadata URL.
3. **Given** a valid token for the right audience, **When** it lacks the route's scope, **Then** it
   answers 403 with `error="insufficient_scope"`, the required `scope` and the metadata URL.
4. **Given** a configured gate, **When** `/verify/<route>` names no configured route, **Then** it
   answers 404; **When** the forwarded host or scheme does not fit the route, **Then** it answers
   403 without a challenge.
5. **Given** the gate has no key set, or only a stale one, **When** any verification arrives,
   **Then** it answers 503, `/readyz` answers 503 and `/healthz` answers 200.

---

### User Story 3 - The Copilot app discovers how to sign in (Priority: P2)

The Copilot app calls the MCP endpoint without a token, receives a 401 that points to the
protected resource metadata, fetches it, learns the Pocket ID issuer and the scope, and starts the
OAuth flow with the right resource indicator.

**Why this priority**: the first consumer needs it, but the gate is testable without it.

**Independent Test**: request `/.well-known/oauth-protected-resource/mcp` with the metrics host
and compare the JSON with the URL in a 401 challenge.

**Acceptance Scenarios**:

1. **Given** the metrics route, **When** a client requests its metadata URL, **Then** the gate
   returns JSON with `resource`, `authorization_servers` (the issuer), `scopes_supported` and
   `bearer_methods_supported: ["header"]`.
2. **Given** an unknown host or path under the well-known prefix, **When** it is requested,
   **Then** the gate answers 404.

---

### User Story 4 - Operable, hardened deployment (Priority: P3)

The owner deploys jwt-gate next to Traefik with a config file and upstream token secrets, checks
the config before rollout, relies on the image's health check, and updates the image through
Renovate after the consumer's soak.

**Why this priority**: needed for production; follows from the behaviour above.

**Independent Test**: `jwt-gate check-config` exits non-zero on a broken config; the image runs
read-only as UID 65532 and its health check passes.

**Acceptance Scenarios**:

1. **Given** a config with an error (unknown field, trailing data, unset `${VAR}`, missing upstream
   token, duplicate resource, non-HTTPS issuer, out-of-range duration), **When** the gate starts or
   `check-config` runs, **Then** it exits non-zero naming the problem without printing a secret.
2. **Given** the image, **When** inspected, **Then** it runs as `65532:65532`, has no shell and
   works with a read-only root filesystem.

---

### Edge Cases

- `alg: none`, HMAC signed with the public key, an algorithm outside the allowlist, or a token
  `alg` that differs from the key's declared `alg`.
- No `kid`, an unknown `kid` (one rate-limited key set refresh, then deny), embedded key headers
  or `crit`.
- An ID token or logout token from the same issuer (`typ` mismatch).
- JWE or JSON-serialised JWS; an oversized token; several `Authorization` headers; `bearer` in any
  case and several spaces before the token; tokens in a query string or cookie.
- `aud` as a string or a list; `scope` containing the required scope only as a substring; scope
  only in `scp`.
- Forwarded host with a port, uppercase or a trailing dot; repeated `X-Forwarded-Host`.
- Pocket ID rotates its key (new `kid` fetched on demand); key set endpoint down longer than the
  staleness limit (not ready, deny).
- A key set that redirects, is too large, is not JSON, is empty, or holds only symmetric,
  encryption-only or `alg`-less keys, or several keys with one `kid`.

## Requirements _(mandatory)_

### Functional Requirements

Authorization decision

- **FR-001**: The gate MUST expose `/verify/<route>` for Traefik forwardAuth and answer 200 to
  allow, 401 or 403 to deny, 404 for an unknown route and 503 while not ready. No other path
  allows.
- **FR-002**: The gate MUST deny with 403 when `X-Forwarded-Host` is missing, repeated or not
  equal to the route's resource host (case-insensitive, port and trailing dot ignored), and when
  `X-Forwarded-Proto` is missing, repeated or not `https`. Before any other check, it MUST deny
  with 403 a request whose connection does not come from one of the configured
  `trusted_proxies`, which are mandatory and never every address.
- **FR-003**: The gate MUST read the token from exactly one `Authorization` header with the
  `Bearer` scheme (case-insensitive) followed by one or more spaces, and MUST NOT read tokens from
  query strings, cookies, bodies or other headers. Tokens over 8 KiB are refused.

Token validation

- **FR-004**: The gate MUST verify the signature with the issuer's key selected by `kid`, and MUST
  require the token `alg` to be on the configured asymmetric allowlist (default `RS256`) and equal
  to the key's declared `alg`.
- **FR-005**: The gate MUST require `typ` `at+jwt` or `application/at+jwt` (case-insensitive) and a
  non-empty string `kid`, and MUST reject tokens with a `crit`, `jwk`, `jku`, `x5u` or `x5c`
  header, and anything other than a compact JWS.
- **FR-006**: The gate MUST require `iss` to equal the configured issuer exactly and the route's
  resource to be one of the `aud` values (string or list), compared exactly.
- **FR-007**: The gate MUST require `exp` (not passed), `iat` (present, not in the future) and,
  when present, `nbf` (not in the future), each with the configured leeway, and MUST reject tokens
  whose `exp - iat` exceeds `max_token_lifetime`.
- **FR-008**: The gate MUST require non-empty string `sub`, `client_id` and `jti` claims (RFC 9068
  section 2.2), and MUST deny when the token's `client_id` is not on the route's `allowed_clients`,
  which every route MUST list. `jti` is required but not tracked: there is no replay cache.
- **FR-009**: The gate MUST require the route's scope as a whole space-delimited value of the
  `scope` claim; a missing scope yields 403 `insufficient_scope`, a `scope` claim that is not a
  string yields 401 `invalid_token`.

Keys and readiness

- **FR-010**: The gate MUST load the key set before it is ready, find it through OpenID discovery
  (with an exact issuer match) unless `jwks_url` is set, refresh it every 15 minutes or at half
  of `jwks_max_staleness` when that is sooner, refresh at
  most once a minute when an unknown `kid` arrives, keep the last good set when a refresh fails,
  and become not ready when the set is older than `jwks_max_staleness`.
- **FR-011**: Discovery and key set fetches MUST NOT follow redirects, MUST be bounded by a timeout
  and a 1 MiB response limit, and MUST keep only keys with `use` `sig` or absent, `key_ops`
  including `verify` when present, a `kid`, an allowlisted `alg` and a key type and size that fit
  that `alg` (RSA at least 2048 bits). Keys sharing a `kid` are dropped. A set without a usable key
  is a failed load.
- **FR-012**: The gate MUST serve `/healthz` (liveness) and `/readyz` (200 only with a usable,
  non-stale key set), and the binary MUST offer `healthcheck` and `check-config` subcommands that
  work in a shell-less image.

Upstream token and metadata

- **FR-013**: Every route MUST have an upstream token from exactly one of `upstream_token_file`
  and `upstream_token_env`: at least 32 characters, no whitespace or control characters. On allow
  the gate MUST return it as `Authorization: Bearer <token>` and MUST NOT return it on any other
  response.
- **FR-014**: The gate MUST serve RFC 9728 metadata for each route at the well-known path derived
  from its resource (for `https://host/mcp`: `/.well-known/oauth-protected-resource/mcp` on that
  host), selected by the request `Host`, with `Access-Control-Allow-Origin: *`, and answer 404
  otherwise.
- **FR-015**: Every 401 and 403 for a known route MUST carry
  `WWW-Authenticate: Bearer resource_metadata="<metadata URL>", scope="<scope>"`, plus `error` as
  required by RFC 6750, except the forwarded-header denials of FR-002.

Configuration, logging and hardening

- **FR-016**: The gate MUST read one JSON object, reject unknown fields and trailing data, expand
  only `${VAR}` references in string values after decoding (failing on unset variables), validate
  everything at startup and exit non-zero on any error.
- **FR-017**: The gate MUST log one structured line per decision and MUST NOT log tokens, upstream
  tokens, query strings or key material. Issuer and key set URLs cannot carry a query string or
  user info (FR-016), so fetch errors that name the URL are safe to log; token validation errors
  name the failed check, never token content.
- **FR-018**: The server MUST set header, read, write and idle timeouts and a header size limit,
  shut down gracefully on SIGTERM, and run as a non-root user on a read-only root filesystem.

### Key Entities

- **Issuer**: the Pocket ID instance: issuer URL, optional JWKS URL, allowed algorithms, leeway,
  maximum token lifetime, key set staleness limit.
- **Route**: one protected API: name (used in `/verify/<route>`), resource URI (equals the Pocket
  ID API identifier and the token audience), scope, optional resource name and allowed clients,
  upstream token source.
- **Key set**: the filtered public keys with their load time.
- **Decision**: allow or deny with status and reason, logged with non-secret token metadata.

## Success Criteria _(mandatory)_

### Measurable Outcomes

- **SC-001**: Every threat in [threat-model.md](./threat-model.md) has an automated test named after
  its ID, and the test fails when its defence is removed.
- **SC-002**: With a valid token the Copilot app reaches both MCP servers; a metrics token cannot
  reach the logs server and vice versa.
- **SC-003**: No test log capture contains a token, an upstream token or a query string.
- **SC-004**: A decision with a cached key takes under 5 ms at the 99th percentile on the home lab
  host. A Go benchmark bounds the per-decision cost before release; the p99 on the host is
  measured after rollout.
- **SC-005**: The published image has no known fixable HIGH or CRITICAL vulnerability at build
  time and carries SBOM and provenance attestations.

## Assumptions

- Pocket ID v2.19.3 issues RFC 9068 access tokens: header `typ: at+jwt` with `kid`; claims `iss`,
  `sub`, `client_id`, `aud` (a list with the API identifier, plus the issuer when OIDC scopes were
  requested), `scope` (space-delimited), `scp`, `jti`, `iat` and `exp`. It signs with RS256 by
  default and publishes `alg` and `use: sig` on each key in its JWKS.
- Pocket ID APIs: `https://victoria-metrics.${DOMAINNAME}/mcp` with `read:metrics` and
  `https://victoria-logs.${DOMAINNAME}/mcp` with `read:logs`. The "Copilot app" client is a
  public PKCE client granted both APIs on behalf of people, with 5-minute access tokens and 7-day
  refresh tokens. Clients are registered in Pocket ID, not in the gate.
- Only Traefik can reach the gate (internal Docker network), and Traefik overwrites client
  `X-Forwarded-*` headers (`trustForwardHeader: false`). The gate does not rely on the network
  alone: it answers only Traefik's address (`trusted_proxies`) and requires the forwarded headers. A separate Traefik router sends each
  metadata path to the gate without forwardAuth.
- Token introspection and revocation are out of scope; the token lifetime bounds revocation
  delay (at most `max_token_lifetime`; Pocket ID issues 5-minute access tokens). Rate limiting and a metrics endpoint are out of scope for this version.
