# Reviewed cloud rotation bindings

`warden run httpx https://example.com --rotation binding.yaml` routes mediated
HTTP through an already deployed FireProx or FlareProx gateway. Only use an
origin and cloud provider explicitly approved for the engagement. Warden does
not provision AWS/Cloudflare accounts or infrastructure.

```yaml
provider: fireprox
origin: https://example.com
endpoints:
  - https://REPLACE.execute-api.REGION.amazonaws.com/fireprox
cloud_approved: true
client_signoff: ENGAGEMENT-APPROVAL-REFERENCE
redirects_disabled: true
upstream_tls_verified: true
headers_preserved: true
```

Replace the placeholder with a real reviewed endpoint. The loader accepts
regional API Gateway `/fireprox` stages for FireProx. FlareProx uses
`provider: flareprox` and reviewed `https://NAME.workers.dev/` endpoints; it
passes the scoped original URL in `X-Target-URL`. Up to 32 endpoints rotate in
round-robin order. Each binding is restricted to one original scheme/host/port.

The boolean fields are operator assertions about the deployed gateway, not
capabilities inferred from its name. Inspect the actual upstream TLS validation,
redirect behavior and preservation of required headers before asserting them.
A stock deployment may need changes to meet this contract. A false assertion
cannot be detected by local validation alone.

Warden checks the original destination's scope and request policy and acquires
its request token before rewriting it for the gateway. Credentials for the
target are still target data processed by the selected cloud provider. The
local request meter must remain in the route; gateway rotation does not bypass
it or authorize additional destinations.

Local route/contract tests exist. Live end-to-end acceptance still requires a
reviewed deployed gateway and its client sign-off. No live cloud compatibility
claim is made by accepting a binding file.
