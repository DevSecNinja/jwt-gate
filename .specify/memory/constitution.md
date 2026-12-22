<!--
Sync Impact Report
Version change: 1.1.0 -> 1.2.0 (MINOR): principle II replaces the
`YYYY.MM.DD` image release tags with semver releases cut by release-please.
Templates checked: no edits needed. Follow-up TODOs: none.

Previous report:
Version change: 1.0.0 -> 1.1.0 (MINOR): principle I bounds how long cached
keys are trusted when the issuer is unreachable (jwks_max_staleness) instead
of denying at once; principle III allows upstream tokens from a file and
requires one on every route (no token passthrough).
Templates checked: no edits needed. Follow-up TODOs: none.

Previous report:
Version change: template -> 1.0.0 (initial ratification)
Principles added: I. Security First and Fail Closed; II. Hardened, Pinned
Supply Chain; III. No Secrets in Logs or Artifacts; IV. Tests Before Merge
(non-negotiable); V. Small, Spec-Driven Changes; VI. Opsec in Everything
Public.
Sections added: Security and Platform Constraints; Development Workflow and
Quality Gates; Governance.
Templates checked: .specify/templates/plan-template.md (Constitution Check
reads these principles), spec-template.md, tasks-template.md: no edits needed.
Follow-up TODOs: none.
-->

# jwt-gate Constitution

jwt-gate decides who reaches the APIs behind it. Every principle below serves
that responsibility. These principles apply the org-wide DevSecNinja
guidelines (`DevSecNinja/.github` `.github/copilot-instructions.md` and the
synced `.github/instructions/`) to this repository; where they differ, the
stricter rule wins.

## Core Principles

### I. Security First and Fail Closed

- Every request is denied unless every check passes: signature against the
    issuer's keys, exact issuer, audience, expiry, not-before, issued-at and
    the route's required scope. A check that cannot run (keys not loaded,
    keys older than the configured staleness limit, configuration invalid)
    denies or refuses to start. While the issuer is unreachable, the last
    good keys stay in use only up to that limit.
- There is no fallback credential, no bypass flag and no "permissive" mode.
    Only asymmetric signing algorithms from an explicit allowlist are
    accepted; `none` and HMAC are never configurable.
- Tokens are read only from the `Authorization` header with the `Bearer`
    scheme. Query strings, form bodies and cookies are never credential
    sources.
- Short-lived access tokens are the revocation boundary: the reference
    deployment uses 5-minute access tokens and binds each token to one API's
    audience.

Rationale: an edge gate that fails open is worse than no gate, because it
hides the exposure.

### II. Hardened, Pinned Supply Chain

- The image runs as non-root `65532:65532` on a Docker Hardened Image static
    base, with no shell or package manager, and needs no writable path.
- Every image is pinned by digest, every GitHub Action by full commit SHA
    with a version comment, and every tool in `.mise.toml`. Renovate keeps
    them current; updates to the JWT and JWKS libraries merge by hand.
- The build gates on Trivy (any fixable HIGH or CRITICAL finding fails the
    run), publishes an SBOM and build provenance, and attests every pushed
    digest. Releases are semver: release-please cuts `vX.Y.Z` from
    Conventional Commits, the image gets the release tag `X.Y.Z`, which
    never moves, and the GitHub Release is published only after the image
    is attested.
- New dependencies need a reason, a maintained upstream and a mainstream
    choice over a niche one.

### III. No Secrets in Logs or Artifacts

- Bearer tokens, upstream tokens and credential-bearing query strings are
    never logged, echoed in responses, or written to disk. Decision logs
    carry only the route, request metadata without the query string, the
    outcome and, for verified tokens, `sub`, `client_id` and `jti`.
- Upstream tokens come from a file (a Docker secret) or the environment at
    startup and must be present and well-formed, or the gate refuses to
    start. Every route has one: the client's token is never passed through.
- Plaintext secrets are never committed. Tests build their fixtures at run
    time.

### IV. Tests Before Merge (Non-Negotiable)

- Every behaviour change ships with tests, and every security check has a
    negative test that proves it rejects: wrong audience, cross-route token,
    missing scope, expiry, unknown issuer or key, `alg: none`, HMAC key
    confusion, tokens outside the header, and startup failures.
- `go test -race ./...`, `golangci-lint` and the lefthook pre-commit hooks
    pass locally before every commit; CI runs them again and is the gate.

### V. Small, Spec-Driven Changes

- Feature work follows Spec Kit: specify, clarify, plan, tasks, implement.
    The `specs/<NNN>-<name>/` artifacts ship in the feature PR.
- Pull requests stay reviewable (one logical change, roughly 200 to 400
    hand-written lines), use Conventional Commit titles, link an issue and
    get a GitHub Copilot review. The owner merges; agents never merge.
- Behaviour that a consumer relies on (the HTTP endpoints, response codes,
    challenge headers and configuration fields) is a contract: a breaking
    change needs a major version note and a migration path.

### VI. Opsec in Everything Public

- Code, tests, documentation, issues and PRs use `example.com`,
    `example.test` or `${DOMAINNAME}`; never a real domain, host name, IP
    address or account identifier.
- Public issues and PRs stay generic about security weaknesses; details go
    to a private repository.

## Security and Platform Constraints

- Language and runtime: Go (current stable), standard library first. JWT
    handling uses `github.com/golang-jwt/jwt/v5`; JWKS handling uses
    `github.com/MicahParks/keyfunc/v3` and `jwkset`.
- Deployment: one container behind Traefik's ForwardAuth middleware, on an
    internal network. The gate itself serves plain HTTP on that network and
    reaches the issuer over HTTPS only.
- Standards: OAuth 2.0 bearer tokens (RFC 6750 challenges), JWT access
    tokens, RFC 8707 resource indicators as the audience, and RFC 9728
    Protected Resource Metadata.
- The reference issuer is Pocket ID (v2.19.3 with the APIs feature), with
    one public client per consuming application and APIs granted per
    service. The gate must stay issuer-agnostic: anything with OpenID
    discovery and a JWKS works.

## Development Workflow and Quality Gates

1. Open or link an issue. For features, run the Spec Kit skills one by one:
    `/speckit-specify`, then `/speckit-clarify` until no question is open,
    then `/speckit-plan`, `/speckit-tasks` and `/speckit-implement`. The
    bundled `.specify/workflows/speckit` workflow goes from spec review
    straight to planning, so it is not used here. Run `/speckit-specify`
    only for a new feature: it starts from the template and would replace
    an existing `spec.md`. Change an existing spec by editing it or with
    `/speckit-clarify`.
2. Implement against the tasks, tests first for security checks.
3. Run `mise exec -- lefthook run pre-commit` (formatters, linters,
    gitleaks, trivy, zizmor, checkov, golangci-lint, `go test -race`).
4. Commit signed, with a Conventional Commit message. Before every push to
    a PR branch, check for conflicts with `git merge-tree` against the
    freshly fetched base.
5. Open the PR, request a Copilot review, and fix or answer every finding
    before reporting it ready.

## Governance

This constitution supersedes other practices in this repository. The
`/speckit-plan` Constitution Check reviews every plan against it, and every
PR review verifies compliance. Amendments go through a PR that explains the
change and updates the version: MAJOR for removing or redefining a
principle, MINOR for adding one or materially expanding guidance, PATCH for
clarifications. Runtime guidance for agents lives in
`.github/copilot-instructions.md`.

**Version**: 1.2.0 | **Ratified**: 2026-12-21 | **Last Amended**: 2026-12-21
