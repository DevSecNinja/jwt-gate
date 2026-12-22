# Implementation Plan: jwt-gate first version

**Branch**: `feat/first-version` | **Date**: 2026-12-21 | **Spec**: [spec.md](./spec.md)

## Summary

One Go binary answers Traefik forwardAuth requests at `/verify/<route>`. The route name selects a
protected resource. The gate verifies the bearer access token from Pocket ID (signature from the
issuer's key set, RFC 9068 profile, issuer, audience, scope, time claims, lifetime, client) and on
success returns the route's upstream token as `Authorization: Bearer ...`, which Traefik copies
into the forwarded request in place of the caller's token. It also serves RFC 9728 metadata and
separate liveness and readiness endpoints. Everything not positively allowed is denied.

## Technical Context

**Language/Version**: Go 1.27.5

**Primary Dependencies**: `github.com/golang-jwt/jwt/v5` v5.4.0, `github.com/MicahParks/keyfunc/v3`
v3.9.2 with `github.com/MicahParks/jwkset` v0.13.0, `golang.org/x/time/rate`. Everything else is
the standard library. See [research.md](./research.md) R1.

**Storage**: none; config and upstream token files are read at startup, keys live in memory.

**Testing**: `go test -race` with table-driven tests, an `httptest` issuer (discovery and JWKS) and
generated RSA and ECDSA keys. `golangci-lint` v2.16.0 with the security linters enabled.

**Target Platform**: Linux container (amd64), `dhi.io/static` base, UID 65532, read-only root.

**Project Type**: single web service (CLI binary with server and helper subcommands).

**Performance Goals**: under 5 ms p99 per decision with a cached key (SC-004).

**Constraints**: fail closed; no secret in logs; no outbound calls except discovery and the key set.

**Scale/Scope**: two routes at launch; a handful later.

## Constitution Check

_GATE: Must pass before Phase 0 research. Re-checked after Phase 1 design._

| Principle                            | Check                                                                                                                                                           | Status                     |
| ------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------- |
| I. Security First and Fail Closed    | Deny by default on route, forwarded headers, token and readiness; config errors exit; token only on 200; cached keys bounded by `jwks_max_staleness` (see note) | Pass with amendment (T022) |
| II. Hardened, Pinned Supply Chain    | DHI static by digest, actions by SHA, tools in `.mise.toml`, Trivy gate, SBOM and provenance, fixed tags                                                        | Pass                       |
| III. No Secrets in Logs or Artifacts | Metadata-only logs, query stripped, URLs without query or user info, config errors name sources; upstream tokens from env or files (see note)                   | Pass with amendment (T022) |
| IV. Tests Before Merge               | [threat-model.md](./threat-model.md) T01 to T45, each with a named test; race, lint and hooks before commit                                                     | Pass                       |
| V. Small, Spec-Driven Changes        | Spec Kit artifacts in this directory; delivery in four stacked PRs (see Delivery)                                                                               | Pass                       |
| VI. Opsec in Everything Public       | `example.com`, `example.test` and `${DOMAINNAME}` only                                                                                                          | Pass                       |

Note on I: the constitution says a check that cannot run because the issuer is unreachable
denies. This design keeps the last good keys for a bounded time (`jwks_max_staleness`, default
1 hour) when a refresh fails, then denies with 503. Without that bound every Pocket ID restart
would lock out all clients for its duration. The PR that adds the staleness limit's last piece
amends principle I (MINOR) to "keys not loaded or older than the staleness limit".

Note on III: the constitution currently says upstream tokens come from the environment. Reading
them from a file (Docker secret) keeps them out of `docker inspect`; the same amendment says "from
the environment or a file".

Post-design re-check: unchanged.

## Project Structure

### Documentation (this feature)

```text
specs/001-jwt-gate-first-version/
├── spec.md
├── plan.md
├── research.md
├── threat-model.md
├── data-model.md
├── quickstart.md
├── contracts/http-api.md
├── checklists/requirements.md
└── tasks.md
```

### Source Code (repository root)

```text
cmd/jwt-gate/          main: server, healthcheck and check-config subcommands
internal/gate/
├── config.go          JSON schema, ${VAR} expansion, validation, upstream token loading
├── keys.go            discovery, bounded key set fetch, filtering, refresh, staleness
├── token.go           bearer parsing and token validation (header, claims, scope)
├── gate.go            HTTP handlers: /verify, metadata, health; decision logging
└── server.go          http.Server with timeouts
examples/jwt-gate.json reference config for the VictoriaMetrics and VictoriaLogs MCP servers
Dockerfile             golang builder, DHI static runtime, UID 65532, HEALTHCHECK
.github/workflows/     build.yml (test, build, scan, publish), lint.yml (shared workflow)
```

**Structure Decision**: one Go module with one `internal/gate` package, split by concern into
files. At this size a single package keeps the request path readable; each file has its own
`_test.go`.

## Design Notes

- **Request flow** (`/verify/<route>`): trusted proxy (403) -> route lookup (404) -> forwarded headers (403) -> readiness
  (503) -> bearer extraction (401) -> token validation (401) -> scope (403) -> allow (200 with the
  upstream token). Each step returns a reason code for the log.
- **Token validation**: (1) `jwt.Parser` with `WithValidMethods`, `WithIssuer`, `WithAudience`,
  `WithExpirationRequired`, `WithIssuedAt`, `WithLeeway` and `WithStrictDecoding`; (2) the keyfunc
  first checks the JOSE header (`typ`, `kid`, no `crit`/`jwk`/`jku`/`x5u`/`x5c`), then looks up
  the key; (3) post-checks: `iat` present, `exp - iat <= max_token_lifetime`, `sub`, `client_id`
  and `jti`, `allowed_clients`; (4) scope from `scope`.
- **Key set**: an `atomic.Pointer` to an immutable snapshot (keyfunc over a jwkset memory store,
  plus its load time). The fetcher uses an HTTP client that refuses redirects, reads at most
  1 MiB, and keeps only usable signing keys. A refresh loop runs every 15 minutes, or at half of
  `jwks_max_staleness` when that is sooner, so keys never go stale between healthy refreshes. An
  unknown `kid` triggers one refresh per minute; the limiter decision and the in-flight refresh
  are registered together, and concurrent callers wait for that refresh instead of starting their
  own.
- **Forwarded headers**: `X-Forwarded-Host` and `X-Forwarded-Proto` are required; Traefik
  always sends them, so a request without them did not come through ForwardAuth. The peer
  address must be in `trusted_proxies` (fail-closed hardening after the first review).
- **Errors and logging**: `log/slog` JSON on stdout. Library error strings appear only in the
  `reason` of denials and in key set fetch errors (URL and status, never bodies or tokens).

## Delivery

The constitution asks for reviewable PRs, so the feature lands as a stack:

1. Spec PR: this directory.
2. #2, the first version, with its review fixes (redirects, encryption keys, trailing config data,
   `1*SP` after `Bearer`).
3. Token profile and request checks: FR-002, FR-005, FR-007 to FR-009, T07 to T09, T12 to T20,
   T24, T25, T29 to T36.
4. Key set, config and upstream hardening: FR-010 to FR-013, FR-016, T10, T11, T26, T39 to T45,
   `check-config`, `cmd` tests and the stricter `golangci-lint` set.

## Complexity Tracking

| Deviation                                          | Why Needed                                                     | Simpler Alternative Rejected Because                                                       |
| -------------------------------------------------- | -------------------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| Own key set fetcher instead of jwkset HTTP storage | No redirects, size cap, key filtering, staleness and readiness | jwkset's HTTP storage follows redirects, reads unbounded bodies and has no staleness limit |
