# gateway-authz

Gateway-agnostic HTTP `ext_authz` service for Kubernetes Gateway API (`HTTPRoute` / `GRPCRoute`).

Works identically with **agentgateway**, **Istio**, and **Envoy Gateway**: attach one `ext_authz` policy at the `Gateway` level, and declare per-route authentication via annotations on each `HTTPRoute`:

| Annotation | Values | Description |
| --- | --- | --- |
| `auth.scclabs.dev/mode` | `basic` \| `bearer` | Presence enables gateway-level private auth; omitted passes through. |
| `auth.scclabs.dev/secret` | `<secret-name>` | Same-namespace Secret containing credentials. |
| `auth.scclabs.dev/strip-authorization` | `true` \| `false` | Optional hint for upstream header stripping. |

## Secret Formats

- **`basic`**: `htpasswd` (bcrypt lines `user:$2a$...`) or `username` + `password` keys.
- **`bearer`**: `tokens` (multiline `key-id:token` or `token`, supports multi-key rotation) or `token` key. Accepts both `Authorization: Bearer <token>` and `X-Api-Key: <token>`.
