# Client IP on prod-saas

CRS uses `REMOTE_ADDR` in a few rules and in every audit record, and IP-based
exclusions depend on it. The plugin sends Traefik's view of the client
(`clientIpSource`, PLAN.md §7), so that view has to be the real client.

## What we found (2026-12-05)

- The Traefik Service on prod-saas has `externalTrafficPolicy: Local`, so
  kube-proxy does not SNAT: the source address Traefik sees is whatever the
  Scaleway load balancer forwards with.
- The Service has no `service.beta.kubernetes.io/scw-loadbalancer-proxy-protocol-v2`
  annotation, and Traefik has no `proxyProtocol` on its entry points.
- Traefik's access log is off, so we have not looked at what source addresses
  actually arrive.

Not verified: whether the Scaleway LB preserves the client address without
proxy protocol. If it does not, every request looks like it comes from the LB.

## How to check

Enable the Traefik access log for a few minutes (or run `whoami` behind a test
route) and compare `ClientHost` with your own public address.

## If the address is the LB's

1. Annotate the Service with `service.beta.kubernetes.io/scw-loadbalancer-proxy-protocol-v2: "*"`
   (the annotation takes `*` or a list of node ports).
2. Set `entryPoints.<name>.proxyProtocol.trustedIPs` to the LB's private
   range on the same rollout. The two must change together: with one and not
   the other, every connection fails.
3. Keep `clientIpSource: remote` in the plugin. Use `xff` only behind a
   proxy that we control and that overwrites `X-Forwarded-For`.
