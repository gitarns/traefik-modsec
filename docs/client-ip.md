# Client IP behind a cloud load balancer

CRS uses `REMOTE_ADDR` in a few rules and in every audit record, and IP-based
exclusions depend on it. The plugin sends Traefik's view of the client
(`clientIpSource`, PLAN.md §7), so that view has to be the real client.

## What we found (2026-12-05)

- The Traefik Service in production has `externalTrafficPolicy: Local`, so
  kube-proxy does not SNAT: the source address Traefik sees is whatever the
  cloud load balancer forwards with.
- The Service has no annotation enabling proxy protocol on the load balancer,
  and Traefik has no `proxyProtocol` on its entry points.
- Traefik's access log is off, so we have not looked at what source addresses
  actually arrive.

Not verified: whether the load balancer preserves the client address without
proxy protocol. If it does not, every request looks like it comes from the LB.

## How to check

Enable the Traefik access log for a few minutes (or run `whoami` behind a test
route) and compare `ClientHost` with your own public address.

## If the address is the LB's

1. Enable proxy protocol v2 on the load balancer, usually with an annotation
   on the Service (see the cloud provider's documentation).
2. Set `entryPoints.<name>.proxyProtocol.trustedIPs` to the LB's private
   range on the same rollout. The two must change together: with one and not
   the other, every connection fails.
3. Keep `clientIpSource: remote` in the plugin. Use `xff` only behind a
   proxy that we control and that overwrites `X-Forwarded-For`.
