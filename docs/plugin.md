# Traefik plugin

The plugin has its own repository,
[gitarns/traefik-modsec-plugin](https://github.com/gitarns/traefik-modsec-plugin).
Its README covers installing it in Traefik, its configuration and its
behaviour. It implements [protocol v1](protocol.md).

## Versions

`plugin.lock` pins the plugin commit this repository's end-to-end tests run
(compose stack, go-ftw corpus, kind). `scripts/fetch-plugin.sh` checks it out
into `.cache/plugin`. To test a local checkout instead:

```sh
PLUGIN_DIR=../traefik-modsec-plugin tests/e2e/smoke.sh
```

The plugin's CI runs this repository's smoke and resilience checks (service
from `main`) with each plugin commit. A protocol change therefore goes:
1. the service accepts both forms;
2. the plugin moves, and its CI passes against the service;
3. `plugin.lock` is bumped here.

## Traefik settings that matter

On the entry points that use the plugin:

```yaml
entryPoints:
  websecure:
    http:
      encodeQuerySemicolons: true
```

Without it Traefik forwards `;` in queries as `&`, so the backend splits
arguments differently from what the WAF inspected ([conformance.md](conformance.md)).

The Helm chart can create the plugin's `Middleware` objects (values
`middlewares.items`, [operations.md](operations.md)).
