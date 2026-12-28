# gateway-authz

Gateway-agnostic Envoy gRPC v3 (`:9001`) and HTTP (`:8080`) `ext_authz` service for Kubernetes Gateway API (`HTTPRoute` / `GRPCRoute`) providing:

1. **Per-route Authentication** (`Basic` / `Bearer` + `X-Api-Key`) via standard `HTTPRoute` / `GRPCRoute` annotations.
2. **Namespace / Route / Service IP CIDR Access Control** via the `HTTPAccessPolicy` CRD (`auth.scclabs.dev/v1alpha1`, aligned with `sshgw`'s `SSHAccessPolicy`).

Works identically with **agentgateway**, **Istio**, and **Envoy Gateway**: attach one `ext_authz` policy at the `Gateway` level (gRPC `ext_authz` v3 on port `9001` is recommended so `auth.scclabs.dev/strip-authorization` natively removes `Authorization` / `X-Api-Key` headers before forwarding upstream).

## Installation (Helm)

```bash
helm upgrade --install gateway-authz oci://ghcr.io/scclabs/charts/gateway-authz \
  --version 0.3.0 \
  --namespace gateway-system \
  --create-namespace
```

To install from a local checkout:

```bash
helm upgrade --install gateway-authz ./charts/gateway-authz \
  --namespace gateway-system \
  --create-namespace
```

Raw manifests are also available under `deploy/crds/auth.scclabs.dev_httpaccesspolicies.yaml` and `deploy/install.yaml`.

## Per-Route Auth Annotations

| Annotation | Values | Description |
| --- | --- | --- |
| `auth.scclabs.dev/mode` | `basic` \| `bearer` | Presence enables gateway-level private auth; omitted passes through (with all `X-Auth-*` headers cleared). |
| `auth.scclabs.dev/secret` | `<secret-name>` | Same-namespace `Opaque` Secret labeled `auth.scclabs.dev/credentials=true`. |
| `auth.scclabs.dev/strip-authorization` | `true` \| `false` | Removes `Authorization` / `X-Api-Key` upstream (defaults to `true` for `bearer`, `false` for `basic`). |

### Secret Formats

Secrets watched by default must be `Opaque` and carry label `auth.scclabs.dev/credentials=true` (configurable via `--secret-label-selector`):

- **`basic`**: `htpasswd` (bcrypt lines `user:$2a$...`) or `username` + `password` keys.
- **`bearer`**: `tokens` (multiline entries supporting `key-id:token`, `key-id:sha256:<64-hex>`, `sha256:<64-hex>`, or bare `token`, plus optional space-separated `expires=<RFC3339>` / `expiresAt=<RFC3339>` per-key expiry) or `token` key. Accepts both `Authorization: Bearer <token>` and `X-Api-Key: <token>` and returns OpenAI-compatible JSON `401`/`403` errors.
  - Generate a hashed key entry without storing plaintext in Kubernetes Secrets:
    ```bash
    printf 'app-web:sha256:%s expires=2027-01-01T00:00:00Z\n' "$(printf '%s' "$API_KEY" | sha256sum | awk '{print $1}')"
    ```

## IP Access Control (`HTTPAccessPolicy`)

Install the CRD (`deploy/crds/auth.scclabs.dev_httpaccesspolicies.yaml`) and create namespaced `HTTPAccessPolicy` (`hap`) resources:

- **`mode`**: `AllowList` (default, fail-closed when empty/expired/malformed) or `DenyOnly`.
- **`allowedCIDRs` / `deniedCIDRs`**: IPv4/IPv6 CIDR entries with optional `comment` and `expiresAt` (RFC 3339). `deniedCIDRs` always takes precedence over `allowedCIDRs`.
- **`targetRouteNames` / `targetServiceNames` / `targetInferencePoolNames`**: optionally scope the policy to specific routes, same-namespace core `Service` backends, or same-namespace GAIE `InferencePool` (`inference.networking.k8s.io`) backends; omit all three to apply namespace-wide.
- **`disabled`**: temporarily suspend a policy without deleting it.

## Key Runtime Flags

- `--gateway-refs=<ns>/<name>[,...]`: restrict indexed routes and `Accepted` status evaluation to specific `Gateway` parentRefs (recommended on multi-gateway clusters).
- `--unknown-host-policy=deny|allow`: fail closed (`deny`, default) or pass through (`allow`) when no route matches the request host.
- `--trusted-client-ip-header=<header>`: optional gateway-overwritten client IP header for HTTP `ext_authz` (e.g. `X-Client-IP`). In gRPC `ext_authz` v3, `AttributeContext.Source.Address` is used automatically.
- `--shutdown-delay=<duration>`: optional grace delay after flipping `/readyz` to `503` on `SIGTERM` before closing listeners (e.g. `2s` in Kubernetes for `EndpointSlice` propagation).

## Testing

- **Unit + Process-Level Full-Lifecycle E2E Suite** (spawns the compiled `gateway-authz` binary against a mock Kubernetes API server with race detection):
  ```bash
  go test -v -race -count=1 ./...
  ```
- **Live Kubernetes Cluster E2E Suite** (runs end-to-end against `agentgateway` + live `gateway-authz` pods in `bz1-dev1`, including HA pod-deletion failover and orphan cleanup):
  ```bash
  go test -v -tags=e2e_cluster -run '^TestClusterE2E_' -count=1 -timeout 10m ./test/e2e/...
  ```
