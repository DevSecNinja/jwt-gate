# Research: jwt-gate first version

Phase 0 output for [plan.md](./plan.md). Each entry: decision, rationale, alternatives.

## R1. JWT and key libraries

- **Decision**: `github.com/golang-jwt/jwt/v5` (v5.4.0) for JWS verification and claim checks;
  `github.com/MicahParks/keyfunc/v3` (v3.9.2) as the `kid` to key resolver over a
  `github.com/MicahParks/jwkset` (v0.13.0) memory store that the gate fills itself.
- **Rationale**: golang-jwt is the most used Go JWT library. `WithValidMethods` runs before key
  lookup, and its typed verifiers refuse a key of the wrong type, so an RSA public key can never
  serve as an HMAC secret. keyfunc enforces `JWK.alg == token.alg` when the key declares `alg`;
  jwkset parses and validates each JWK. The owner chose "golang-jwt plus keyfunc or jwx".
- **Why the gate fetches the key set itself**: jwkset's HTTP storage (v0.13.0) uses the client as
  given (redirects followed), decodes the body without a size limit and has no staleness limit;
  keyfunc tries every key when a token has no `kid`, and its `use` filter is off unless
  `UseWhitelist` is set. The gate therefore fetches with a no-redirect client and a 1 MiB cap,
  filters the keys, requires `kid`, and builds a fresh memory store per refresh.
- **Alternatives**: `lestrrat-go/jwx` (complete JOSE stack; much more surface than needed);
  hand-written JWK parsing (rejected: key parsing is where a vetted library helps).

## R2. Pocket ID v2.19.3 token shape

- **Decision**: validate the RFC 9068 shape that Pocket ID v2.19.3 issues for API access tokens.
- **Facts**: header `typ: at+jwt`, `alg`, `kid`. Claims `iss`, `sub`, `client_id`, `aud` (a list
  with the API identifier, plus the issuer when OIDC scopes were requested), `scope`
  (space-delimited), `scp` (list), `jti`, `iat`, `exp`; no `nbf`. JWKS at
  `<issuer>/.well-known/jwks.json` through discovery, each key with `alg` and `use: sig`. RS256 by
  default.
- **Consequences**: require `typ`, `kid`, `iat`, `sub`, `client_id` and `jti` (all REQUIRED by
  RFC 9068 section 2.2); treat `aud` as a list;
  read `scope` only, because two scope sources could disagree.

## R3. Key set lifecycle

- **Decision**: discovery (exact issuer match) unless `jwks_url` is set; first load with retry and
  backoff up to a minute; refresh every 15 minutes, or at half of `jwks_max_staleness` when that
  is sooner; unknown `kid` refresh at most once a minute;
  keep the last good set on failure; not ready when the last success is older than
  `jwks_max_staleness` (default 1 hour, at least the refresh interval); 10 second timeout; 1 MiB
  limit; no redirects.
- **Rationale**: on-demand refresh makes Pocket ID key rotation seamless; the rate limit keeps a
  flood of random `kid` values from turning the gate into a request amplifier; the staleness limit
  bounds how long a removed key stays trusted during an outage.
- **Alternatives**: no staleness limit (a removed key would stay valid as long as the outage
  lasts); following redirects to HTTPS only (still lets the issuer side move trust elsewhere,
  and Pocket ID does not redirect).

## R4. Key filtering

- **Decision**: keep a key only when `use` is `sig` or absent, `key_ops` contains `verify` when
  present, `kid` is set, `alg` is on the allowlist, and the key fits the algorithm: RSA of at
  least 2048 bits for RS* and PS*, EC P-256, P-384 and P-521 for ES256, ES384 and ES512, OKP
  Ed25519 for EdDSA. Keys with `x5u` are dropped so the parser never fetches a certificate. When
  two keys share a `kid`, both are dropped.
- **Rationale**: each rule closes a confusion: encryption keys verifying tokens, keyfunc skipping
  its `alg` check for `alg`-less keys, weak RSA, and lookup ambiguity.

## R5. Upstream token injection

- **Decision**: every route has an upstream token from `upstream_token_file` (Docker secret) or
  `upstream_token_env`, read at startup (file at most 64 KiB, one trailing newline trimmed), at
  least 32 characters, no whitespace or control characters. On allow the gate returns
  `Authorization: Bearer <token>`.
- **Rationale**: Traefik's forwardAuth deletes the headers listed in `authResponseHeaders` from the
  forwarded request before copying the auth response's values, so the caller's token is replaced.
  Making the token mandatory removes the passthrough configuration entirely. A file keeps the
  value out of the container environment (`docker inspect`).
- **Alternatives**: a configurable header name (no consumer needs it; `Authorization` is what the
  MCP servers read); optional upstream tokens with passthrough (forbidden by the MCP authorization
  spec).

## R6. Route binding

- **Decision**: the route is the path segment of the forwardAuth URL (`/verify/<route>`), set per
  Traefik middleware. `X-Forwarded-Host`, when present, must equal the route's resource host;
  `X-Forwarded-Proto`, when present, must be `https`.
- **Rationale**: Traefik's router already matched host and path; the gate does not repeat that
  matching on headers a client could influence. The host cross-check catches a middleware attached
  to the wrong router.
- **Alternatives**: host and path prefix matching on `X-Forwarded-*` (route confusion depends on
  Traefik's `trustForwardHeader` setting and on path normalisation differences).

## R7. Status codes and challenges

- **Decision**: 401 for a missing or invalid token, 403 for insufficient scope and forwarded-header
  denials, 404 for an unknown route, 503 when not ready (with `Retry-After`). 401 and 403 for a
  known route carry `WWW-Authenticate: Bearer resource_metadata="...", scope="..."`, plus
  `error="invalid_request"`, `"invalid_token"` or `"insufficient_scope"` (RFC 6750 section 3.1); a
  missing token carries no error. Forwarded-header denials carry no challenge, since a new token
  would not help. All responses have `Cache-Control: no-store`, except the metadata.
- **Rationale**: RFC 6750 and RFC 9728 section 5.1, and the MCP authorization flow.

## R8. Protected resource metadata

- **Decision**: serve RFC 9728 metadata at `/.well-known/oauth-protected-resource<resource path>`,
  selected by the request `Host`. Document: `resource`, `authorization_servers: [issuer]`,
  `scopes_supported`, `bearer_methods_supported: ["header"]`, optional `resource_name`. Headers
  `Cache-Control: public, max-age=300` and `Access-Control-Allow-Origin: *` (the document is
  public and browser-based MCP clients fetch it cross-origin).
- **Deployment**: a second Traefik router per host matches `Path(<metadata path>) && Method(GET)`
  without forwardAuth and targets the gate.

## R9. Configuration format

- **Decision**: JSON with the standard library, `DisallowUnknownFields`, and a check that nothing
  follows the object. `${VAR}` is expanded after decoding, only in string values, and an unset
  variable is an error; a bare `$VAR` stays literal.
- **Rationale**: no extra dependency; expanding after decoding means an environment value can
  never inject JSON, and an unset `${DOMAINNAME}` cannot turn the issuer into `https://id.`.
- **Alternatives**: YAML (a new dependency for comments only); expanding before decoding (the
  first version's behaviour: injection and silent empty values).

## R10. Container image and CI

- **Decision**: keep the first version's pipeline: a build job without write tokens (tests with
  `-race`, build to an OCI archive, Trivy per platform), a publish job that runs no repository code
  (crane push by digest, attestation, a `YYYY.MM.DD` tag that never moves, `latest`), and a PR
  publish dry run. Builder `golang:1.27-alpine` and runtime `dhi.io/static` (Alpine 3.23, the
  newest Alpine Trivy 0.77.0 can detect) are pinned by digest. Lint reuses the shared
  `lint.yml` with every linter on.
