# gateway-authz

Gateway-agnostic Envoy gRPC v3 (`:9001`) and HTTP (`:8080`) `ext_authz` service for Kubernetes Gateway API (`HTTPRoute` / `GRPCRoute`) providing:

1. **Per-route Authentication** (`Basic` / `Bearer` + `X-Api-Key`) via standard `HTTPRoute` / `GRPCRoute` annotations.
2. **Namespace / Route / Service IP CIDR Access Control** via the `HTTPAccessPolicy` CRD (`auth.scclabs.dev/v1alpha1`, aligned with `sshgw`'s `SSHAccessPolicy`).

Works identically with **agentgateway**, **Istio**, and **Envoy Gateway**: attach one `ext_authz` policy at the `Gateway` level (gRPC `ext_authz` v3 on port `9001` is recommended so `auth.scclabs.dev/strip-authorization` natively removes `Authorization` / `X-Api-Key` headers before forwarding upstream).

## Per-Route Auth Annotations

| Annotation | Values | Description |
| --- | --- | --- |
| `auth.scclabs.dev/mode` | `basic` \| `bearer` | Presence enables gateway-level private auth; omitted passes through (with all `X-Auth-*` headers cleared). |
| `auth.scclabs.dev/secret` | `<secret-name>` | Same-namespace `Opaque` Secret labeled `auth.scclabs.dev/credentials=true`. |
| `auth.scclabs.dev/strip-authorization` | `true` \| `false` | Removes `Authorization` / `X-Api-Key` upstream (defaults to `true` for `bearer`, `false` for `basic`). |

### Secret Formats

Secrets watched by default must be `Opaque` and carry label `auth.scclabs.dev/credentials=true` (configurable via `--secret-label-selector`):

- **`basic`**: `htpasswd` (bcrypt lines `user:$2a$...`) or `username` + `password` keys.
- **`bearer`**: `tokens` (multiline `key-id:token` or `token`, supports multi-key rotation) or `token` key. Accepts both `Authorization: Bearer <token>` and `X-Api-Key: <token>`.

## IP Access Control (`HTTPAccessPolicy`)

Install the CRD (`deploy/crds/auth.scclabs.dev_httpaccesspolicies.yaml`) and create namespaced `HTTPAccessPolicy` (`hap`) resources:

- **`mode`**: `AllowList` (default, fail-closed when empty/expired/malformed) or `DenyOnly`.
- **`allowedCIDRs` / `deniedCIDRs`**: IPv4/IPv6 CIDR entries with optional `comment` and `expiresAt` (RFC 3339). `deniedCIDRs` always takes precedence over `allowedCIDRs`.
- **`targetRouteNames` / `targetServiceNames`**: optionally scope the policy to specific routes or same-namespace core backend `Service` names; omit both to apply namespace-wide.
- **`disabled`**: temporarily suspend a policy without deleting it.

## Key Runtime Flags

- `--gateway-refs=<ns>/<name>[,...]`: restrict indexed routes and `Accepted` status evaluation to specific `Gateway` parentRefs (recommended on multi-gateway clusters).
- `--unknown-host-policy=deny|allow`: fail closed (`deny`, default) or pass through (`allow`) when no route matches the request host.
- `--trusted-client-ip-header=<header>`: optional gateway-overwritten client IP header for HTTP `ext_authz` (e.g. `X-Client-IP`). In gRPC `ext_authz` v3, `AttributeContext.Source.Address` is used automatically.
