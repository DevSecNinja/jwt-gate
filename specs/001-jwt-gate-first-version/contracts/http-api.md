# Contract: jwt-gate HTTP interface

One listener (default `:8080`) on the internal network. Every response carries
`X-Content-Type-Options: nosniff`, and every response except the metadata carries
`Cache-Control: no-store`.

## `/verify/<route>` (any method): forwardAuth decision

Called by Traefik's forwardAuth middleware with the original request headers.

| Header                                                     | Use                                                                |
| ---------------------------------------------------------- | ------------------------------------------------------------------ |
| `Authorization`                                            | `Bearer 1*SP <compact JWS>`; zero or one header                    |
| `X-Forwarded-Host`                                         | optional; when present, exactly once and equal to the route's host |
| `X-Forwarded-Proto`                                        | optional; when present, exactly once and `https`                   |
| `X-Forwarded-Method`, `X-Forwarded-Uri`, `X-Forwarded-For` | logged only (URI without query string)                             |

| Case                                   | Status | Headers                                                                                           |
| -------------------------------------- | ------ | ------------------------------------------------------------------------------------------------- |
| Allowed                                | 200    | `Authorization: Bearer <upstream token>`                                                          |
| No token                               | 401    | `WWW-Authenticate: Bearer resource_metadata="<url>", scope="<scope>"`                             |
| Malformed `Authorization` header       | 401    | `WWW-Authenticate: Bearer resource_metadata="<url>", scope="<scope>", error="invalid_request"`    |
| Invalid token                          | 401    | `WWW-Authenticate: Bearer resource_metadata="<url>", scope="<scope>", error="invalid_token"`      |
| Missing scope                          | 403    | `WWW-Authenticate: Bearer resource_metadata="<url>", scope="<scope>", error="insufficient_scope"` |
| Forwarded host or scheme does not fit  | 403    | none                                                                                              |
| Unknown route                          | 404    | none                                                                                              |
| Not ready (no keys, or keys too stale) | 503    | `Retry-After: 5`                                                                                  |

The body is the plain-text status line. The upstream token is present on 200 only.

## `GET /.well-known/oauth-protected-resource<resource path>`

Selected by the request `Host` (`:443` ignored). Unknown host or path: 404.

```json
{
  "resource": "https://victoria-metrics.example.com/mcp",
  "authorization_servers": ["https://id.example.com"],
  "scopes_supported": ["read:metrics"],
  "bearer_methods_supported": ["header"],
  "resource_name": "VictoriaMetrics MCP"
}
```

Headers: `Content-Type: application/json`, `Cache-Control: public, max-age=300`,
`Access-Control-Allow-Origin: *`.

## `GET /healthz` and `GET /readyz`

- `/healthz`: 200 while the process serves HTTP.
- `/readyz`: 200 with a usable key set no older than `jwks_max_staleness`; 503 otherwise.

## CLI

```text
jwt-gate [-config /config/jwt-gate.json] [-listen :8080]   run the server
jwt-gate check-config [-config /config/jwt-gate.json]     validate config and upstream tokens; exit 0 or 1
jwt-gate healthcheck [-url http://127.0.0.1:8080/healthz] exit 0 when the endpoint answers 200
```
