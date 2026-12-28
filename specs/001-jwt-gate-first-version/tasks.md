# Tasks: jwt-gate first version

**Input**: Design documents from `specs/001-jwt-gate-first-version/`
**Prerequisites**: plan.md, spec.md, research.md, threat-model.md, data-model.md, contracts/

**Tests**: required by constitution principle IV. Threat-model tests carry the threat ID (T01 to
T45) in their name. For each security check the test comes first and must fail before the check
lands.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: can run in parallel (different files, no dependency on incomplete tasks)
- **[Story]**: user story from spec.md (US1 to US4)
- **PR**: the delivery step from plan.md that completes the task (#2, then hardening 1 and 2)

## Phase 1: Setup (#2)

- [x] T001 Initialise the Go module `github.com/DevSecNinja/jwt-gate` (go 1.27.5) with golang-jwt, keyfunc, jwkset and x/time pinned in go.mod
- [x] T002 [P] Dockerfile: golang builder and `dhi.io/static` runtime by digest, UID 65532, `HEALTHCHECK` with the `healthcheck` subcommand
- [x] T003 [P] .github/workflows/build.yml: tests with `-race`, OCI build, Trivy gate, SBOM and provenance, publish by digest, `YYYY.MM.DD` tag, PR dry run
- [x] T004 [P] Renovate rules for the golang digest, DHI tags and manual merges of the JWT libraries in renovate.json5

## Phase 2: Foundational (#2, blocks all stories)

- [x] T005 Test issuer in internal/gate/gate_test.go: discovery and JWKS server, RSA key rotation, token minting with claim overrides
- [x] T006 Config parsing and validation in internal/gate/config.go: issuer, algorithms, leeway, routes, canonical resources
- [x] T007 Key loading through discovery with an issuer match and periodic refresh in internal/gate/gate.go

**Checkpoint**: config and keys load; nothing is served yet.

## Phase 3: User Story 1 - Valid token reaches the API (P1) MVP

- [x] T008 [US1] Allow test: 200 and `Authorization: Bearer <upstream token>` in internal/gate/gate_test.go (#2)
- [x] T009 [US1] `/verify/<route>` handler, bearer extraction and upstream token injection in internal/gate/gate.go (#2)
- [x] T010 [US1] Decision log test: route, `sub`, `client_id`, `jti` present; token, upstream token and query absent (T38) (#2)

**Checkpoint**: MVP allows valid requests.

## Phase 4: User Story 2 - Everything else is denied (P1)

- [x] T011 [US2] Deny table: no token, Basic, two headers, garbage, wrong audience, cross-route, missing scope, expiry, no `exp`, `nbf`, future `iat`, wrong issuer, other issuer's key, `alg: none`, HMAC with the public key, ES256 not allowed, query and cookie tokens, unknown route, 503 before keys load (#2)
- [x] T012 [US2] Review fixes with tests: no redirects for discovery and JWKS (T42), encryption-only keys unusable (T11), trailing config data rejected (T44), `Bearer 1*SP` accepted and tab rejected (T29) (#2)
- [x] T013 [P] [US2] Tests T07, T08, T09, T12, T13, T14, T15, T20, T24, T25 in internal/gate/token_test.go (hardening 1)
- [x] T014 [US2] JOSE header pre-checks (`typ`, `kid`, `crit`, embedded keys) and claim post-checks (`iat`, lifetime, `sub`, `client_id`, `jti`, `allowed_clients`) in internal/gate/token.go; `max_token_lifetime` and `allowed_clients` in config.go (hardening 1)
- [x] T015 [US2] Tests T19 and scope read from `scope` only, as whole space-delimited values (hardening 1)
- [x] T016 [P] [US2] Tests T31 to T36 and forwarded host and scheme checks in internal/gate/gate.go (hardening 1)
- [x] T017 [US2] Name the existing deny tests after their threats (T01 to T06, T16 to T18, T21 to T23, T27, T28, T30, T37, T41) (hardening 1)
- [x] T018 [P] [US2] Key set tests T10, T11, T26, T42: unknown-`kid` flood, key filtering, staleness, oversized, non-JSON, empty, duplicate `kid` in internal/gate/keys_test.go (hardening 2)
- [x] T019 [US2] Own key set fetcher in internal/gate/keys.go: no redirects, 1 MiB cap, filtering, memory store per refresh, staleness, shared unknown-`kid` refresh, `Retry-After` on 503 (hardening 2)
- [x] T020 [P] [US2] Config tests T39, T40, T44, T45: secrets absent from errors, bad upstream tokens, unset variables, missing upstream token (hardening 2)
- [x] T021 [US2] Config: expand `${VAR}` after decoding and fail on unset variables, `upstream_token_file`, mandatory upstream token, `jwks_max_staleness` (hardening 2)
- [x] T022 [US2] Amend the constitution (MINOR): principle I denies once keys are older than the staleness limit (bounded cached keys), principle III allows upstream tokens from the environment or a file (hardening 2)

**Checkpoint**: every threat in threat-model.md has a passing test.

## Phase 5: User Story 3 - The Copilot app discovers how to sign in (P2)

- [x] T023 [US3] Metadata test and handler: document fields, host selection, 404s, challenge URL equals the served URL (#2)
- [x] T024 [US3] `Access-Control-Allow-Origin: *` on the metadata (hardening 1)

## Phase 6: User Story 4 - Operable, hardened deployment (P3)

- [x] T025 [US4] `/healthz`, `/readyz` and the `healthcheck` subcommand (#2)
- [x] T026 [P] [US4] Server construction with timeouts in internal/gate/server.go and test T43 (hardening 2)
- [x] T027 [US4] `check-config` subcommand and cmd/jwt-gate/main_test.go for `check-config` and `healthcheck` exit codes (hardening 2)
- [x] T028 [P] [US4] Stricter .golangci.yml: gosec, errorlint, noctx, bodyclose and friends (hardening 2)
- [x] T029 [P] [US4] README and examples/jwt-gate.json: upstream token files, no passthrough advice, new fields (hardening 2)

## Phase 7: Polish and cross-cutting

- [x] T030 Confirm every threat ID in threat-model.md appears in a test name (hardening 2)
- [x] T032 [US4] BenchmarkVerify in internal/gate: a cached-key decision, recorded in the PR against SC-004's 5 ms; the owner measures p99 on the host after rollout (hardening 2)
- [x] T031 Run `mise exec -- lefthook run pre-commit --all-files`, `go test -race -cover ./...` and the image build; record coverage in the PR (every PR)

## Phase 8: Fail-closed hardening before 0.1.0

- [x] T033 [US2] Mandatory `trusted_proxies`, checked before the route lookup; required
      `X-Forwarded-Host` and `X-Forwarded-Proto`; mandatory `allowed_clients`; tests T46 to T48 in
      internal/gate (owner decision, 2026-12-22)

- [x] T034 [US4] Reject a route whose resource is the issuer (T49); README deployment
      isolation note; threat-model lifetime wording matches `max_token_lifetime` (owner decision
      D115, 2026-12-22)

## Dependencies

- Phase 2 blocks all stories. T009 blocks the rest of US1 and US2.
- Hardening 1 (T013 to T017, T024) needs #2. Hardening 2 (T018 to T022, T026 to T030) needs
  hardening 1, because both change token and config validation.
- T030 runs last.

## Parallel opportunities

- T002 to T004 in parallel. T013, T016 and T018, T020 in parallel within their PRs.

## MVP scope

Phases 1 to 3 (#2). Shipping to the consumer needs Phase 4 as well, because the token profile,
key hygiene and mandatory upstream token are part of the agreed design.
