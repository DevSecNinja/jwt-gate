# Threat Model: jwt-gate first version

Assets: access to the APIs behind the gate (first the read-only metrics and logs MCP servers), the
upstream tokens the gate holds, and the integrity of each allow decision.

Trust boundaries: client -> Traefik (TLS, LAN or VPN) -> jwt-gate (internal Docker network) ->
issuer (Pocket ID) for discovery and keys. Traefik overwrites client `X-Forwarded-*` headers. The
deployment lets only Traefik reach the gate, and the gate enforces it with `trusted_proxies`.

Attacker: anyone who can reach Traefik, possibly holding a legitimate token for another API, an
ID token, an expired token, or a token for another client of the same Pocket ID.

Every threat has at least one test in a `Test...Threats` function, named after its ID (for
example `TestTokenThreats/T01_alg_none`), so `go test -run 'Threats/T01' ./...` finds it. Routing differs from a host-and-path router by design: the
route comes from the forwardAuth URL (`/verify/<route>`), so path-confusion attacks on the gate
itself do not apply; T30 to T36 cover what remains.

## Token forgery

| ID  | Threat                                                   | Defence                                             | Result               |
| --- | -------------------------------------------------------- | --------------------------------------------------- | -------------------- |
| T01 | `alg: none` token                                        | Asymmetric allowlist before key lookup              | 401                  |
| T02 | HS256 signed with the RSA public key as secret           | Allowlist; typed verifier                           | 401                  |
| T03 | Token signed by an attacker key, reusing a real `kid`    | Signature verification                              | 401                  |
| T04 | Valid token with a modified payload                      | Signature verification                              | 401                  |
| T05 | Algorithm outside the configured allowlist               | `WithValidMethods`                                  | 401                  |
| T06 | Token `alg` differs from the key's declared `alg`        | keyfunc `alg` match; keys without `alg` dropped     | 401                  |
| T07 | Embedded key headers `jwk`, `jku`, `x5u`, `x5c`          | Rejected before key lookup                          | 401                  |
| T08 | `crit` header                                            | Rejected before key lookup                          | 401                  |
| T09 | No `kid`, or a `kid` that is not a string                | `kid` required                                      | 401                  |
| T10 | Flood of unknown `kid` values                            | One refresh per minute, concurrent callers share it | 401, fetches bounded |
| T11 | Symmetric, encryption-only or `alg`-less keys in the set | Filtered out at load                                | not usable           |
| T12 | JWE or JSON-serialised JWS instead of a compact JWS      | Parser shape check, strict base64url                | 401                  |
| T13 | Oversized token                                          | 8 KiB limit                                         | 401                  |

## Token confusion

| ID  | Threat                                                               | Defence                                 | Result     |
| --- | -------------------------------------------------------------------- | --------------------------------------- | ---------- |
| T14 | ID token from the same issuer used as an access token                | `typ` must be `at+jwt`; audience        | 401        |
| T15 | Logout token (`logout+jwt`) or a token without `typ`                 | `typ` check                             | 401        |
| T16 | Token from another issuer or an issuer spelling variant              | Exact `iss` match; key from that issuer | 401        |
| T17 | Logs token used on the metrics route (cross-resource)                | Per-route audience                      | 401        |
| T18 | Audience that only shares a prefix with the resource URI             | Exact `aud` element match               | 401        |
| T19 | Scope only as a substring, only in `scp`, or not a string            | Whole-value match on `scope`            | 403 or 401 |
| T20 | Missing `sub`, `client_id` or `jti`; client not allowed on the route | Required claims, `allowed_clients`      | 401        |

## Time and replay

| ID  | Threat                                                  | Defence                         | Result |
| --- | ------------------------------------------------------- | ------------------------------- | ------ |
| T21 | Expired token                                           | `exp` with leeway               | 401    |
| T22 | Token without `exp`                                     | `exp` required                  | 401    |
| T23 | `nbf` in the future                                     | `nbf` checked when present      | 401    |
| T24 | `iat` in the future or missing                          | `iat` required and checked      | 401    |
| T25 | Long-lived token (wide replay window)                   | `exp - iat` capped              | 401    |
| T26 | Key set unreachable for long; removed key still trusted | Staleness limit, then not ready | 503    |

Bearer tokens are replayable within their lifetime by design (RFC 6750). The gate bounds that
lifetime with `max_token_lifetime` (`exp - iat`; default 1 hour, between 1 minute and 24 hours;
the reference config uses 10 minutes). The issuer sets the actual lifetime: the reference Pocket ID
client issues 5-minute tokens. The audience binding and TLS complete the bound. A `jti` cache is
not used (spec clarification).

## Transport and routing

| ID  | Threat                                                                  | Defence                                                                                                 | Result |
| --- | ----------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------- | ------ |
| T27 | Token in a query string, cookie or other header                         | Only `Authorization` read                                                                               | 401    |
| T28 | Several `Authorization` headers (parser differential)                   | Exactly one required                                                                                    | 401    |
| T29 | Malformed scheme (`Basic`, empty token, tab, token with spaces)         | Strict `Bearer 1*SP token` parsing                                                                      | 401    |
| T30 | Unknown route name                                                      | Deny by default                                                                                         | 404    |
| T31 | Middleware attached to the wrong router (other forwarded host)          | `X-Forwarded-Host` must equal the route host                                                            | 403    |
| T32 | Repeated `X-Forwarded-Host` or `X-Forwarded-Proto`                      | Exactly one when present                                                                                | 403    |
| T33 | Forwarded host spelling variants (case, port, trailing dot)             | Normalised before the exact match                                                                       | match  |
| T34 | Request over plain HTTP                                                 | `X-Forwarded-Proto` must be `https`                                                                     | 403    |
| T35 | Route name smuggling (encoded slash, dot segments, uppercase)           | Exact route name lookup                                                                                 | 404    |
| T36 | Client-influenced `X-Forwarded-Uri` or method changes the outcome       | Not used for decisions, only logged sanitised                                                           | same   |
| T46 | Direct caller, bypassing Traefik, trades a token for the upstream token | Peer address must be in `trusted_proxies`, checked first; the list is mandatory and never every address | 403    |
| T47 | Request without the forwarded headers (not through ForwardAuth)         | `X-Forwarded-Host` and `X-Forwarded-Proto` required                                                     | 403    |

## Secrets

| ID  | Threat                                                        | Defence                                    | Result            |
| --- | ------------------------------------------------------------- | ------------------------------------------ | ----------------- |
| T37 | Upstream token leaks on a deny response                       | Header set only on 200                     | absent            |
| T38 | Token, upstream token or query string in logs                 | Metadata-only logging; URI without query   | absent            |
| T39 | Secret printed in a config error                              | Errors name the source, never the value    | absent            |
| T40 | Upstream token with whitespace or control characters          | Validation at startup                      | config error      |
| T45 | Route without an upstream token passes the caller's token     | Upstream token mandatory on every route    | config error      |
| T48 | Another client of the issuer obtains a token for the resource | `allowed_clients` mandatory on every route | config error, 401 |

## Availability and configuration

| ID  | Threat                                                                        | Defence                                                           | Result        |
| --- | ----------------------------------------------------------------------------- | ----------------------------------------------------------------- | ------------- |
| T41 | Requests before keys load                                                     | Not ready, deny                                                   | 503           |
| T42 | Key set response redirected, huge, not JSON, empty or with duplicate kids     | No redirects, 1 MiB cap, parse errors, dedup, no usable key fails | load fails    |
| T43 | Slow clients holding connections                                              | Header, read, write and idle timeouts, header cap                 | bounded       |
| T44 | Unsafe config (HTTP issuer, unknown fields, trailing data, unset variables)   | Strict validation at startup                                      | exit non-zero |
| T49 | Route resource equal to the issuer, so a token audienced to the issuer passes | Resource must differ from the issuer                              | exit non-zero |

## Out of scope

- Compromise of Pocket ID or its signing key, of Traefik, or of the host.
- Token theft from the client device; revocation before expiry (bounded by the token's lifetime: at
  most `max_token_lifetime`, in practice the issuer's 5-minute access tokens).
- Denial of service beyond connection timeouts and the unknown-`kid` rate limit.
