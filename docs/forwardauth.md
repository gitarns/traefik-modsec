# ForwardAuth

`/v1/forwardauth` runs the same check for Traefik's built-in
[ForwardAuth](https://doc.traefik.io/traefik/reference/routing-configuration/http/middlewares/forwardauth/)
middleware. Nothing has to be loaded into Traefik. Enable it with
`WAF_FORWARDAUTH=true` (chart: `forwardAuth: true`).

```yaml
http:
  middlewares:
    waf:
      forwardAuth:
        address: http://traefik-modsec.waf.svc:8080/v1/forwardauth?policy=api
        trustForwardHeader: false   # required
        forwardBody: true
        maxBodySize: 1048576
  # and on the entry point (static configuration):
  # entryPoints.websecure.http.encodeQuerySemicolons: true
```

- **`trustForwardHeader: false`** is required. Traefik then drops
  client-supplied `X-Forwarded-*` headers before setting its own, which
  describe the request to check. With `true`, a client could describe a
  different request than the one it sends.
- **`?policy=`** chooses the policy (default: `default_policy`).
  **`?token=`** carries the shared token if the service requires one
  (ForwardAuth cannot add headers).
- **`forwardBody: true`** sends the body to inspect. Traefik refuses bodies
  above `maxBodySize` with 401 itself. Below it, the service inspects the
  first `body_limit` bytes. Without `forwardBody`, only the headers and URI
  are checked.

## Plugin or ForwardAuth

| | Plugin | ForwardAuth |
|---|---|---|
| Installation | Traefik loads the plugin (local or catalog) | built in |
| Service down, timeout, overload | `failMode`: open (default) or closed | always closed: Traefik returns the error |
| Bodies above the limit | `bodyOverflow`: truncate, skip or reject | rejected by Traefik (401) |
| Paths and methods to skip | `skipPaths`, `skipMethods`, `skipContentTypes` | none (use separate routers) |
| Detect-only score to the backend | `forwardScoreHeader` | `X-Waf-Score`, `X-Waf-Action` via `authResponseHeaders` |
| CRS corpus end to end | 5,089 of 5,102 harness passes | 5,086 of 5,102 |

ForwardAuth cannot fail open: if the service is unreachable or overloaded,
every request on the router is refused. Choose it where blocking is
preferable to passing unchecked, or where loading a plugin into Traefik is
not an option.

## What the service sees

Traefik calls the endpoint with the original headers (minus hop-by-hop ones)
and these:

| Header | Becomes |
|---|---|
| `X-Forwarded-Method` | the method (required) |
| `X-Forwarded-Uri` | the URI (required) |
| `X-Forwarded-Host` | `Host`, first, as the plugin sends it (absent if empty) |
| `X-Forwarded-Proto`, `-Port` | TLS and server port |
| `X-Forwarded-For` | the client IP: its last entry, the peer Traefik saw |

These control headers, `X-Real-Ip` and the token are dropped. The rest
is canonicalised and sorted, as the plugin sends it.

Three things are lost on the way. These are the 3 extra corpus failures
(`tests/ftw/known-gaps-forwardauth.txt`):
- **The client's HTTP version.** ForwardAuth always calls over HTTP/1.1,
  so rules on the version (920430) cannot fire.
- **An empty header versus a missing one.** Go's client omits empty header
  values: an empty `User-Agent` arrives as a missing one (920320 instead of
  920330).
- **The absence of `Accept-Encoding`.** Go's client adds
  `Accept-Encoding: gzip` when the request has none.

### Semicolons in the query

By default Traefik's entry points turn `;` into `&` in the query before
routing. Both the backend and ForwardAuth's `X-Forwarded-Uri` get the
rewritten form. The CRS parses `;` as part of a value. Without the setting
below, about 19 corpus tests fail through ForwardAuth (`a=1;b` is checked
as two arguments).

`entryPoints.<name>.http.encodeQuerySemicolons: true` makes Traefik encode
`;` as `%3B` instead. Then:
- the backend receives the same arguments the WAF inspected;
- the ForwardAuth view matches the plugin's.

It is recommended with the plugin too. The plugin inspects the request line
as sent, but without the setting the backend still receives `&`.
