# gateway-authz

Gateway-agnostic HTTP `ext_authz` service for Kubernetes Gateway API (`HTTPRoute` / `GRPCRoute`) providing:

1. **Per-route Authentication** (`Basic` / `Bearer` + `X-Api-Key`) via standard `HTTPRoute` annotations.
2. **Namespace / Route / Service IP CIDR Access Control** via the `HTTPAccessPolicy` CRD (`auth.scclabs.dev/v1alpha1`, aligned with `sshgw`'s `SSHAccessPolicy`).

Works identically with **agentgateway**, **Istio**, and **Envoy Gateway**: attach one `ext_authz` policy at the `Gateway` level.

## Per-Route Auth Annotations

| Annotation | Values | Description |
| --- | --- | --- |
| `auth.scclabs.dev/mode` | `basic` \| `bearer` | Presence enables gateway-level private auth; omitted passes through. |
| `auth.scclabs.dev/secret` | `<secret-name>` | Same-namespace Secret containing credentials. |
| `auth.scclabs.dev/strip-authorization` | `true` \| `false` | Optional hint for upstream header stripping. |

### Secret Formats

- **`basic`**: `htpasswd` (bcrypt lines `user:$2a$...`) or `username` + `password` keys.
- **`bearer`**: `tokens` (multiline `key-id:token` or `token`, supports multi-key rotation) or `token` key. Accepts both `Authorization: Bearer <token>` and `X-Api-Key: <token>`.

## IP Access Control (`HTTPAccessPolicy`)

Install the CRD (`deploy/crds/auth.scclabs.dev_httpaccesspolicies.yaml`) and create namespaced `HTTPAccessPolicy` (`hap`) resources:

- **`mode`**: `AllowList` (default, fail-closed when empty/expired) or `DenyOnly`.
- **`allowedCIDRs` / `deniedCIDRs`**: IPv4/IPv6 CIDR entries with optional `comment` and `expiresAt` (RFC 3339). `deniedCIDRs` always takes precedence over `allowedCIDRs`.
- **`targetRouteNames` / `targetServiceNames`**: optionally scope the policy to specific routes or backend Services in the namespace; omit both to apply namespace-wide.
- **`disabled`**: temporarily suspend a policy without deleting it.
