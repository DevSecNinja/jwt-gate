# Copilot Instructions: jwt-gate

These supplement the org-wide
[DevSecNinja instructions](https://github.com/DevSecNinja/.github/blob/main/.github/copilot-instructions.md)
and the files in `.github/instructions/`.

## Repository

`jwt-gate` is a Traefik ForwardAuth server written in Go. Per route it
validates an OAuth 2.0 bearer JWT (signature, issuer, audience, expiry and a
required scope), can swap in a static upstream token, and serves RFC 9728
Protected Resource Metadata. It ships as a container image on a Docker
Hardened static base. Its first consumer is DevSecNinja/truenas-apps.

## Rules

- **Security first.** This code decides who reaches the gated APIs. Fail
  closed on any doubt, never log tokens or credential-bearing query strings,
  and never add a fallback credential.
- **Feature work uses Spec Kit** (specify, clarify, plan, tasks, implement).
  Ship the `specs/<NNN>-<name>/` artifacts in the feature PR and follow the
  constitution in `.specify/memory/constitution.md`.
- **Tests before merge.** Every behaviour change comes with tests, including
  the negative cases. Run `go test -race ./...` and
  `mise exec -- lefthook run pre-commit` before committing.
- **Pins.** Images by digest, actions by full commit SHA with a version
  comment, tools in `.mise.toml`. Renovate keeps them current.
- **Opsec.** Examples use `example.com` or `${DOMAINNAME}`, never a real
  domain, host name or address.

## Tool Chain

All tools run through mise: `mise exec -- <tool>`. Go code is formatted with
`gofmt` and linted with `golangci-lint` (`.golangci.yml`).
