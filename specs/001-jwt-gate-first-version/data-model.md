# Data Model: jwt-gate first version

jwt-gate is stateless apart from the in-memory key set. The entities below are the validated
configuration (one JSON object) and the per-request decision.

## Config (root)

| Field                | Type              | Required | Default     | Rules                                                            |
| -------------------- | ----------------- | -------- | ----------- | ---------------------------------------------------------------- |
| `issuer`             | string            | yes      |             | `https`, no user info, query or fragment; exact `iss`            |
| `jwks_url`           | string            | no       | discovery   | `https`, no user info, query or fragment; skips OpenID discovery |
| `algorithms`         | list of string    | no       | `["RS256"]` | subset of RS256/384/512, PS256/384/512, ES256/384/512, EdDSA     |
| `leeway`             | duration          | no       | `30s`       | 0 to 5m; `0s` means none                                         |
| `max_token_lifetime` | duration          | no       | `1h`        | 1m to 24h; caps `exp - iat`                                      |
| `jwks_max_staleness` | duration          | no       | `1h`        | 15m to 24h; older keys make the gate not ready                   |
| `allow_http_issuer`  | bool              | no       | false       | tests only: permits `http` issuer and JWKS URLs                  |
| `trusted_proxies`    | list of string    | yes      |             | IP addresses or CIDR prefixes; not empty, never `/0`             |
| `routes`             | map name -> Route | yes      |             | at least one; names match `^[a-z0-9][a-z0-9-]{0,62}$`            |

Durations are Go duration strings (`"30s"`, `"10m"`).

## Route

| Field                 | Type           | Required | Rules                                                                                             |
| --------------------- | -------------- | -------- | ------------------------------------------------------------------------------------------------- |
| `resource`            | string         | yes      | `https`, lowercase host, no port, clean unescaped path, no trailing slash; unique; not the issuer |
| `scope`               | string         | yes      | one RFC 6749 scope token                                                                          |
| `resource_name`       | string         | no       | shown in the metadata                                                                             |
| `allowed_clients`     | list of string | yes      | `client_id` must be on it; not empty, entries non-empty and unique                                |
| `upstream_token_file` | string         | one of   | absolute path, read at startup, at most 64 KiB, one trailing newline trimmed                      |
| `upstream_token_env`  | string         | one of   | environment variable name                                                                         |

Exactly one of `upstream_token_file` and `upstream_token_env`. The token must have at least 32
characters and no whitespace or control characters. It is held in memory and never logged.

Derived: `metadata_url` = resource scheme and host + `/.well-known/oauth-protected-resource` +
resource path.

## Variable expansion

After decoding, `${NAME}` in any string value is replaced by the environment variable `NAME`.
`NAME` matches `[A-Za-z_][A-Za-z0-9_]*`. An unset variable is a configuration error; a set but
empty one is allowed and caught by the field's own validation. A bare `$NAME` is not expanded.

## Key set (runtime)

- Keys: jwkset memory store of usable public keys (see research R4), wrapped by keyfunc.
- `loaded_at`: time of the last successful fetch. Ready when keys exist and
  `now - loaded_at <= jwks_max_staleness`.
- Unknown-`kid` limiter: one refresh per minute; a mutex lets concurrent callers wait for the
  refresh in progress.

## Decision (per request, logged)

| Field                     | Notes                                                                                                               |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| `msg`                     | `allowed` or `denied`                                                                                               |
| `status`, `reason`        | HTTP status and a short reason (deny only); never token content                                                     |
| `route`                   | route name from the URL                                                                                             |
| `method`, `host`, `uri`   | forwarded values; `uri` without query string or fragment                                                            |
| `client_ip`               | first `X-Forwarded-For` value (informational; Traefik sets it)                                                      |
| `peer`                    | address of the connection: the trusted proxy, or the refused direct caller                                          |
| `sub`, `client_id`, `jti` | only after the signature verified                                                                                   |
| `reason` (deny)           | fixed text naming the failed check, never token content; fetch errors name the URL, which has no query or user info |
