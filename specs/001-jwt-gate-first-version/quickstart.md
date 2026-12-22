# Quickstart: jwt-gate first version

Validates the feature end to end. Domains use `${DOMAINNAME}`.

## 1. Pocket ID (v2.19.3)

1. Enable **APIs** under Administration, Configuration, Features.
2. Add the API "VictoriaMetrics MCP" with identifier `https://victoria-metrics.${DOMAINNAME}/mcp`
   and permission `read:metrics`, and "VictoriaLogs MCP" with identifier
   `https://victoria-logs.${DOMAINNAME}/mcp` and permission `read:logs`.
3. Add the client "Copilot app": public, PKCE, access tokens 5 minutes, refresh tokens 7 days.
4. On each API, grant the client "on behalf of people" with that API's permission.

## 2. jwt-gate

```sh
cp examples/jwt-gate.json config/jwt-gate.json
jwt-gate check-config -config config/jwt-gate.json
```

Run the image read-only with the config mounted at `/config/jwt-gate.json`, `DOMAINNAME` set,
`COPILOT_APP_CLIENT_ID` set to the client ID Pocket ID shows for the "Copilot app" client (the
example config's `allowed_clients`), `trusted_proxies` set to Traefik's fixed address on the gate's
network, and the upstream tokens as Docker secrets at the paths in the config. Wait for `/readyz`.

## 3. Traefik

The gate only acts once Traefik calls it. Per protected route, add a ForwardAuth middleware on the
API's router, and a separate router without it for the metadata path:

```yaml
http:
  middlewares:
    victoria-metrics-jwt:
      forwardAuth:
        address: http://jwt-gate:8080/verify/victoria-metrics
        authResponseHeaders:
          - Authorization
  routers:
    victoria-metrics-mcp:
      rule: Host(`victoria-metrics.${DOMAINNAME}`) && PathPrefix(`/mcp`)
      middlewares: [victoria-metrics-jwt]
      service: victoria-metrics-mcp
    victoria-metrics-mcp-metadata:
      rule: Host(`victoria-metrics.${DOMAINNAME}`) && Path(`/.well-known/oauth-protected-resource/mcp`) && Method(`GET`)
      service: jwt-gate
```

`authResponseHeaders: [Authorization]` makes Traefik replace the client's token with the upstream
token. Repeat both for `victoria-logs`.

## 4. Checks

```sh
curl -si https://victoria-metrics.${DOMAINNAME}/mcp | grep -i www-authenticate
curl -s https://victoria-metrics.${DOMAINNAME}/.well-known/oauth-protected-resource/mcp
```

Expected: a 401 with
`resource_metadata="https://victoria-metrics.${DOMAINNAME}/.well-known/oauth-protected-resource/mcp"`
and a metadata document naming the Pocket ID issuer.

Then add `https://victoria-metrics.${DOMAINNAME}/mcp` as an MCP server in the Copilot app, sign in
with Pocket ID and list tools. A metrics token sent to the logs host must get a 401.

## 5. Local tests

```sh
mise exec -- go test -race -cover ./...
mise exec -- golangci-lint run
mise exec -- go test -run 'Threats/T[0-9]+' -v ./...   # threat-model tests only
```
