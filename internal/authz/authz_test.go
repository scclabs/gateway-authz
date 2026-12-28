package authz

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/grpc/codes"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func makeRoute(ns, name, host, svc, mode, secret string) *unstructured.Unstructured {
	ann := map[string]string{}
	if mode != "" {
		ann[AnnotationMode] = mode
	}
	if secret != "" {
		ann[AnnotationSecret] = secret
	}
	var hostnames []any
	if host != "" {
		hostnames = []any{host}
	}
	u := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "gateway.networking.k8s.io/v1",
			"kind":       "HTTPRoute",
			"metadata": map[string]any{
				"name":      name,
				"namespace": ns,
			},
			"spec": map[string]any{
				"hostnames": hostnames,
				"rules": []any{
					map[string]any{
						"backendRefs": []any{
							map[string]any{"name": svc, "port": int64(8080)},
						},
					},
				},
			},
		},
	}
	if len(ann) > 0 {
		u.SetAnnotations(ann)
	}
	return u
}

func withParentStatus(u *unstructured.Unstructured, gwNS, gwName, acceptedStatus string) *unstructured.Unstructured {
	_ = unstructured.SetNestedSlice(u.Object, []any{
		map[string]any{
			"namespace": gwNS,
			"name":      gwName,
		},
	}, "spec", "parentRefs")
	if acceptedStatus != "" {
		_ = unstructured.SetNestedSlice(u.Object, []any{
			map[string]any{
				"parentRef": map[string]any{
					"namespace": gwNS,
					"name":      gwName,
				},
				"conditions": []any{
					map[string]any{
						"type":   "Accepted",
						"status": acceptedStatus,
					},
				},
			},
		}, "status", "parents")
	}
	return u
}

func makeAccessPolicy(ns, name string, spec map[string]any) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "auth.scclabs.dev/v1alpha1",
			"kind":       "HTTPAccessPolicy",
			"metadata": map[string]any{
				"name":      name,
				"namespace": ns,
			},
			"spec": spec,
		},
	}
}

func TestAuthzHandlerModesAndIsolation(t *testing.T) {
	store := NewStore()
	h := &Handler{Store: store, Realm: "DevBox"}

	hash, err := bcrypt.GenerateFromPassword([]byte("s3cr3t-basic"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	store.UpsertSecret(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "jupyter-auth", ResourceVersion: "1"},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{"htpasswd": []byte("devbox:" + string(hash) + "\n")},
	})
	store.UpsertSecret(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "vllm-auth", ResourceVersion: "1"},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{"tokens": []byte("k1:tok-alpha\nk2:tok-beta\n")},
	})

	store.UpsertRoute(makeRoute("default", "pub", "pub.example.com", "svc-pub", "", ""))
	store.UpsertRoute(makeRoute("default", "jup", "jup.example.com", "svc-jup", "basic", "jupyter-auth"))
	store.UpsertRoute(makeRoute("default", "vllm", "vllm.example.com", "svc-vllm", "bearer", "vllm-auth"))
	store.UpsertRoute(makeRoute("default", "broken", "broken.example.com", "svc-broken", "bearer", "missing-secret"))

	check := func(host, authHeader, apiKey string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "http://"+host+":2233/v1/models", nil)
		if authHeader != "" {
			req.Header.Set("Authorization", authHeader)
		}
		if apiKey != "" {
			req.Header.Set("X-Api-Key", apiKey)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Public route passes without credentials and clears X-Auth-* headers.
	rec := check("pub.example.com", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("public route status = %d, want 200", rec.Code)
	}
	for _, hdr := range authIdentityHeaders {
		if _, exists := rec.Header()[http.CanonicalHeaderKey(hdr)]; !exists {
			t.Fatalf("public route should explicitly clear %s header", hdr)
		}
		if got := rec.Header().Get(hdr); got != "" {
			t.Fatalf("public route %s = %q, want empty", hdr, got)
		}
	}

	// 2. Basic route rejects missing/wrong creds with WWW-Authenticate, accepts valid creds.
	rec = check("jup.example.com", "", "")
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Header().Get("WWW-Authenticate"), "Basic") {
		t.Fatalf("basic missing creds = %d (%q), want 401 Basic", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
	badBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte("devbox:wrong"))
	if rec := check("jup.example.com", badBasic, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("basic wrong creds = %d, want 401", rec.Code)
	}
	unknownUserBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte("ghost:wrong"))
	if rec := check("jup.example.com", unknownUserBasic, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("basic unknown user = %d, want 401", rec.Code)
	}
	goodBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte("devbox:s3cr3t-basic"))
	rec = check("jup.example.com", goodBasic, "")
	if rec.Code != http.StatusOK || rec.Header().Get("X-Auth-User") != "devbox" {
		t.Fatalf("basic valid creds = %d user=%q, want 200 devbox", rec.Code, rec.Header().Get("X-Auth-User"))
	}
	// Second call hits in-memory basic cache.
	rec = check("jup.example.com", goodBasic, "")
	if rec.Code != http.StatusOK || rec.Header().Get("X-Auth-User") != "devbox" {
		t.Fatalf("basic cached creds = %d user=%q, want 200 devbox", rec.Code, rec.Header().Get("X-Auth-User"))
	}

	// 3. Bearer route rejects missing/wrong token with JSON 401, accepts Bearer and X-Api-Key.
	rec = check("vllm.example.com", "", "")
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("bearer missing token = %d ct=%q, want 401 json", rec.Code, rec.Header().Get("Content-Type"))
	}
	if rec := check("vllm.example.com", goodBasic, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("basic creds on bearer route = %d, want 401", rec.Code)
	}
	rec = check("vllm.example.com", "Bearer tok-alpha", "")
	if rec.Code != http.StatusOK || rec.Header().Get("X-Auth-Key-Id") != "k1" {
		t.Fatalf("bearer k1 = %d keyId=%q, want 200 k1", rec.Code, rec.Header().Get("X-Auth-Key-Id"))
	}
	rec = check("vllm.example.com", "", "tok-beta")
	if rec.Code != http.StatusOK || rec.Header().Get("X-Auth-Key-Id") != "k2" {
		t.Fatalf("x-api-key k2 = %d keyId=%q, want 200 k2", rec.Code, rec.Header().Get("X-Auth-Key-Id"))
	}

	// 4. Missing secret fails closed.
	if rec := check("broken.example.com", "Bearer tok-alpha", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing secret = %d, want 401", rec.Code)
	}
}

func TestConflictSafeRouteElectionAndGatewayRefs(t *testing.T) {
	refs, err := ParseGatewayRefs("gateway-system/shared")
	if err != nil {
		t.Fatalf("ParseGatewayRefs: %v", err)
	}
	store := NewStoreWithOptions(StoreOptions{GatewayRefs: refs})
	h := &Handler{Store: store, Realm: "Gateway"}

	store.UpsertSecret(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "victim", Name: "app-auth", ResourceVersion: "1"},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{"token": []byte("victim-secret")},
	})

	// Victim's accepted private route.
	victim := withParentStatus(makeRoute("victim", "app", "app.dev.example.com", "svc-app", "bearer", "app-auth"), "gateway-system", "shared", "True")
	victim.SetCreationTimestamp(metav1.NewTime(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)))
	store.UpsertRoute(victim)

	// Attacker creates conflicting public route with same hostname (rejected by Gateway).
	attacker := withParentStatus(makeRoute("attacker", "hijack", "app.dev.example.com", "svc-evil", "", ""), "gateway-system", "shared", "False")
	attacker.SetCreationTimestamp(metav1.NewTime(time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC))) // even older!
	store.UpsertRoute(attacker)

	// Attacker also creates a route attached to a different Gateway (must be ignored).
	otherGW := withParentStatus(makeRoute("attacker", "other-gw", "app.dev.example.com", "svc-evil", "", ""), "other-ns", "other-gw", "True")
	store.UpsertRoute(otherGW)

	// Unauthenticated request MUST still be denied (victim route wins over rejected & wrong-GW routes).
	req := httptest.NewRequest(http.MethodGet, "http://app.dev.example.com/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("hijack attempt got %d, want 401", rec.Code)
	}

	// Attacker deletes their conflicting route -> victim route MUST remain intact.
	store.DeleteRouteObject(attacker)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("after attacker delete got %d, want 401", rec.Code)
	}

	// Valid victim token still succeeds.
	reqAuth := httptest.NewRequest(http.MethodGet, "http://app.dev.example.com/", nil)
	reqAuth.Header.Set("Authorization", "Bearer victim-secret")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqAuth)
	if rec.Code != http.StatusOK || rec.Header().Get("X-Auth-Namespace") != "victim" {
		t.Fatalf("victim auth got %d ns=%q, want 200 victim", rec.Code, rec.Header().Get("X-Auth-Namespace"))
	}

	// Standalone explicitly rejected route cannot serve traffic (fail-closed 403).
	onlyRejected := withParentStatus(makeRoute("attacker", "solo-rejected", "rejected.example.com", "svc", "", ""), "gateway-system", "shared", "False")
	store.UpsertRoute(onlyRejected)
	reqRej := httptest.NewRequest(http.MethodGet, "http://rejected.example.com/", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqRej)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("rejected-only route got %d, want 403", rec.Code)
	}
}

func TestReadinessWildcardAndUnknownHostPolicy(t *testing.T) {
	store := NewStore()
	var ready atomic.Bool
	h := &Handler{
		Store: store,
		Ready: ready.Load,
	}

	store.UpsertSecret(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "wild-tok", ResourceVersion: "1"},
		Data:       map[string][]byte{"token": []byte("w-tok")},
	})
	store.UpsertRoute(makeRoute("default", "exact", "exact.dev.example.com", "svc", "", ""))
	store.UpsertRoute(makeRoute("default", "wild-dev", "*.dev.example.com", "svc", "bearer", "wild-tok"))
	store.UpsertRoute(makeRoute("default", "wild-root", "*.example.com", "svc", "", ""))

	// 1. While not ready, all requests return 503 Service Unavailable.
	req := httptest.NewRequest(http.MethodGet, "http://exact.dev.example.com/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("not ready got %d, want 503", rec.Code)
	}

	ready.Store(true)

	// 2. Exact match beats *.dev.example.com (public exact route allows).
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("exact match got %d, want 200", rec.Code)
	}

	// 3. Longest wildcard *.dev.example.com beats *.example.com (requires bearer token).
	reqWild := httptest.NewRequest(http.MethodGet, "http://foo.dev.example.com/", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqWild)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("*.dev.example.com without token got %d, want 401", rec.Code)
	}
	reqWild.Header.Set("Authorization", "Bearer w-tok")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqWild)
	if rec.Code != http.StatusOK {
		t.Fatalf("*.dev.example.com with token got %d, want 200", rec.Code)
	}

	// 4. *.example.com does NOT match bare example.com -> unknown host -> denied by default (403).
	reqApex := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqApex)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("apex host not matched by wildcard got %d, want 403", rec.Code)
	}

	// 5. Unknown host policy "allow" allows unknown host and clears X-Auth-* headers.
	h.UnknownHostPolicy = UnknownHostPolicyAllow
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqApex)
	if rec.Code != http.StatusOK || rec.Header().Get("X-Auth-User") != "" {
		t.Fatalf("unknown-host-policy=allow got %d, want 200", rec.Code)
	}

	// 6. Hostless default route matches when no exact/wildcard matches.
	h.UnknownHostPolicy = UnknownHostPolicyDeny
	store.UpsertRoute(makeRoute("default", "catchall", "", "svc", "bearer", "wild-tok"))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqApex)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("hostless route without token got %d, want 401", rec.Code)
	}
}

func TestHTTPAccessPolicyIPControlAndHardening(t *testing.T) {
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	store := NewStore()
	h := &Handler{
		Store:             store,
		Realm:             "Gateway",
		Now:               func() time.Time { return now },
		XFFNumTrustedHops: 1,
	}

	store.UpsertSecret(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "vllm-tok", ResourceVersion: "1"},
		Data:       map[string][]byte{"token": []byte("tok-1")},
	})
	store.UpsertRoute(makeRoute("team-a", "route-a", "a.example.com", "svc-a", "", ""))
	store.UpsertRoute(makeRoute("team-a", "route-b", "b.example.com", "svc-b", "bearer", "vllm-tok"))
	store.UpsertRoute(makeRoute("team-b", "route-c", "c.example.com", "svc-c", "", ""))

	// 1. Namespace-wide AllowList with deniedCIDRs precedence, IPv4-mapped IPv6 CIDR, and expiresAt.
	store.UpsertAccessPolicy(makeAccessPolicy("team-a", "ns-office", map[string]any{
		"mode": "AllowList",
		"allowedCIDRs": []any{
			map[string]any{"cidr": "::ffff:203.0.113.0/120"},
			map[string]any{"cidr": "198.51.100.5/32", "expiresAt": "2026-12-09T09:00:00Z"}, // expired
			map[string]any{"cidr": "198.51.100.6/32", "expiresAt": "2026-12-09T11:00:00Z"}, // active
		},
		"deniedCIDRs": []any{
			map[string]any{"cidr": "203.0.113.99/32"},
		},
	}))

	// Spoofed X-Client-IP MUST be ignored by default; X-Forwarded-For right-to-left (hops=1) is used.
	reqSpoof := httptest.NewRequest(http.MethodGet, "http://a.example.com/", nil)
	reqSpoof.Header.Set("X-Client-IP", "203.0.113.10")
	reqSpoof.Header.Set("X-Forwarded-For", "203.0.113.10, 10.0.0.1") // leftmost spoofed, rightmost real client
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, reqSpoof)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("spoofed X-Client-IP + leftmost XFF got %d, want 403", rec.Code)
	}

	// Real IP in rightmost XFF (hops=1) is allowed (also tests IPv4-mapped IPv6 CIDR unmapping).
	reqReal := httptest.NewRequest(http.MethodGet, "http://a.example.com/", nil)
	reqReal.Header.Set("X-Forwarded-For", "10.0.0.1, 203.0.113.10")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqReal)
	if rec.Code != http.StatusOK {
		t.Fatalf("rightmost XFF allowed CIDR got %d, want 200", rec.Code)
	}

	// Spoofed X-Envoy-External-Address MUST be ignored by default unless TrustXEnvoyExternalAddress is set.
	reqEnvoySpoof := httptest.NewRequest(http.MethodGet, "http://a.example.com/", nil)
	reqEnvoySpoof.Header.Set("X-Envoy-External-Address", "198.51.100.6")
	reqEnvoySpoof.Header.Set("X-Forwarded-For", "10.0.0.1")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqEnvoySpoof)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("spoofed X-Envoy-External-Address got %d, want 403", rec.Code)
	}

	// Multiple X-Forwarded-For header lines must be combined (attacker first line must NOT win).
	reqMultiXFF := httptest.NewRequest(http.MethodGet, "http://a.example.com/", nil)
	reqMultiXFF.Header.Add("X-Forwarded-For", "203.0.113.10")
	reqMultiXFF.Header.Add("X-Forwarded-For", "10.0.0.1")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqMultiXFF)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("multi-header spoofed X-Forwarded-For got %d, want 403", rec.Code)
	}

	// Malformed XFF in HTTP ext_authz must fail closed (must NOT fall back to proxy r.RemoteAddr!).
	store.UpsertAccessPolicy(makeAccessPolicy("team-b", "allow-httptest-proxy-ip", map[string]any{
		"mode": "AllowList",
		"allowedCIDRs": []any{
			map[string]any{"cidr": "192.0.2.0/24"}, // httptest.NewRequest default RemoteAddr 192.0.2.1:1234
		},
	}))
	reqBadXFF := httptest.NewRequest(http.MethodGet, "http://c.example.com/", nil)
	reqBadXFF.Header.Set("X-Forwarded-For", "not-an-ip")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqBadXFF)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("malformed XFF fell back to proxy r.RemoteAddr: got %d, want 403", rec.Code)
	}

	// When TrustXEnvoyExternalAddress is explicitly enabled, X-Envoy-External-Address takes precedence over XFF.
	hEnvoy := &Handler{
		Store:                      store,
		Realm:                      "Gateway",
		Now:                        func() time.Time { return now },
		TrustXEnvoyExternalAddress: true,
		XFFNumTrustedHops:          1,
	}
	reqEnvoy := httptest.NewRequest(http.MethodGet, "http://a.example.com/", nil)
	reqEnvoy.Header.Set("X-Envoy-External-Address", "198.51.100.6")
	reqEnvoy.Header.Set("X-Forwarded-For", "10.0.0.1")
	rec = httptest.NewRecorder()
	hEnvoy.ServeHTTP(rec, reqEnvoy)
	if rec.Code != http.StatusOK {
		t.Fatalf("X-Envoy-External-Address active CIDR got %d, want 200", rec.Code)
	}

	// Denied CIDR takes precedence.
	reqDeny := httptest.NewRequest(http.MethodGet, "http://a.example.com/", nil)
	reqDeny.Header.Set("X-Envoy-External-Address", "203.0.113.99")
	rec = httptest.NewRecorder()
	hEnvoy.ServeHTTP(rec, reqDeny)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("denied CIDR got %d, want 403", rec.Code)
	}

	// Expired allow CIDR is denied.
	reqExp := httptest.NewRequest(http.MethodGet, "http://a.example.com/", nil)
	reqExp.Header.Set("X-Envoy-External-Address", "198.51.100.5")
	rec = httptest.NewRecorder()
	hEnvoy.ServeHTTP(rec, reqExp)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expired allow CIDR got %d, want 403", rec.Code)
	}

	// Explicit TrustedClientIPHeader enables reading X-Client-IP.
	hTrusted := &Handler{
		Store:                 store,
		Now:                   func() time.Time { return now },
		TrustedClientIPHeader: "X-Client-IP",
	}
	reqTrusted := httptest.NewRequest(http.MethodGet, "http://a.example.com/", nil)
	reqTrusted.Header.Set("X-Client-IP", "203.0.113.10:54321")
	rec = httptest.NewRecorder()
	hTrusted.ServeHTTP(rec, reqTrusted)
	if rec.Code != http.StatusOK {
		t.Fatalf("trusted X-Client-IP got %d, want 200", rec.Code)
	}

	// Malformed CIDR in deniedCIDRs fails closed (DenyAll) even for previously allowed IP!
	store.UpsertAccessPolicy(makeAccessPolicy("team-a", "bad-cidr", map[string]any{
		"mode": "DenyOnly",
		"deniedCIDRs": []any{
			map[string]any{"cidr": "not-a-cidr"},
		},
	}))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqReal)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("malformed deniedCIDRs must fail closed, got %d, want 403", rec.Code)
	}
	store.DeleteAccessPolicy("team-a", "bad-cidr")

	// Malformed expiresAt also fails closed (DenyAll).
	store.UpsertAccessPolicy(makeAccessPolicy("team-a", "bad-exp", map[string]any{
		"mode": "DenyOnly",
		"deniedCIDRs": []any{
			map[string]any{"cidr": "192.0.2.1/32", "expiresAt": "not-a-timestamp"},
		},
	}))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqReal)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("malformed expiresAt must fail closed, got %d, want 403", rec.Code)
	}
}

func TestHostTrustAndNormalization(t *testing.T) {
	store := NewStore()
	store.UpsertSecret(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "priv-tok", ResourceVersion: "1"},
		Data:       map[string][]byte{"token": []byte("secret")},
	})
	store.UpsertRoute(makeRoute("default", "pub", "pub.example.com", "svc-pub", "", ""))
	store.UpsertRoute(makeRoute("default", "priv", "priv.example.com", "svc-priv", "bearer", "priv-tok"))

	h := &Handler{Store: store}

	// Client spoofs X-Forwarded-Host: pub.example.com while requesting priv.example.com -> MUST NOT bypass auth!
	req := httptest.NewRequest(http.MethodGet, "http://priv.example.com/", nil)
	req.Header.Set("X-Forwarded-Host", "pub.example.com")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("spoofed X-Forwarded-Host bypassed auth: got %d, want 401", rec.Code)
	}

	// Multiple trailing dots are stripped cleanly.
	reqDots := httptest.NewRequest(http.MethodGet, "http://priv.example.com.../", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqDots)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("multi-dot host got %d, want 401", rec.Code)
	}

	// OwnHosts fallback allows X-Forwarded-Host only when r.Host is gateway-authz itself.
	h.OwnHosts = []string{"gateway-authz.gateway-system.svc.cluster.local"}
	reqOwn := httptest.NewRequest(http.MethodGet, "http://gateway-authz.gateway-system.svc.cluster.local:8080/", nil)
	reqOwn.Header.Set("X-Forwarded-Host", "priv.example.com")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqOwn)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("own-host fallback got %d, want 401", rec.Code)
	}

	// Portless IPv6 normalization.
	if got := normalizeHost("[::1]"); got != "::1" {
		t.Fatalf("normalizeHost([::1]) = %q, want ::1", got)
	}
	if got := normalizeHost("[::1]:8080"); got != "::1" {
		t.Fatalf("normalizeHost([::1]:8080) = %q, want ::1", got)
	}
	if got := normalizeHost("Example.COM..."); got != "example.com" {
		t.Fatalf("normalizeHost(Example.COM...) = %q, want example.com", got)
	}
}

func TestRejectNonOpaqueSecrets(t *testing.T) {
	store := NewStore()
	store.UpsertRoute(makeRoute("default", "sa-probe", "probe.example.com", "svc", "bearer", "sa-token"))
	store.UpsertSecret(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "sa-token", ResourceVersion: "1"},
		Type:       corev1.SecretTypeServiceAccountToken,
		Data:       map[string][]byte{"token": []byte("eyJhbGciOiJSUzI1NiJ9.secret")},
	})

	h := &Handler{Store: store}
	req := httptest.NewRequest(http.MethodGet, "http://probe.example.com/", nil)
	req.Header.Set("Authorization", "Bearer eyJhbGciOiJSUzI1NiJ9.secret")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("service-account-token secret must be rejected, got %d, want 401", rec.Code)
	}
}

func TestGRPCExtAuthzV3StripAuthorization(t *testing.T) {
	store := NewStore()
	store.UpsertSecret(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "tok", ResourceVersion: "1"},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{"token": []byte("super-secret")},
	})

	// Bearer defaults to strip-authorization=true.
	store.UpsertRoute(makeRoute("default", "strip-on", "strip.example.com", "svc", "bearer", "tok"))

	// Explicit strip-authorization=false keeps Authorization header.
	noStrip := makeRoute("default", "strip-off", "nostrip.example.com", "svc", "bearer", "tok")
	ann := noStrip.GetAnnotations()
	ann[AnnotationStripAuthorization] = "false"
	noStrip.SetAnnotations(ann)
	store.UpsertRoute(noStrip)

	store.UpsertRoute(makeRoute("default", "pub", "pub.example.com", "svc", "", ""))

	srv := &GRPCServer{Handler: &Handler{Store: store}}

	makeCheck := func(host, auth string) *authv3.CheckRequest {
		hdrs := map[string]string{}
		if auth != "" {
			hdrs["authorization"] = auth
		}
		return &authv3.CheckRequest{
			Attributes: &authv3.AttributeContext{
				Request: &authv3.AttributeContext_Request{
					Http: &authv3.AttributeContext_HttpRequest{
						Host:    host,
						Headers: hdrs,
					},
				},
				Source: &authv3.AttributeContext_Peer{
					Address: &corev3.Address{
						Address: &corev3.Address_SocketAddress{
							SocketAddress: &corev3.SocketAddress{Address: "203.0.113.10"},
						},
					},
				},
			},
		}
	}

	// 1. strip-authorization=true removes authorization & x-api-key.
	resp, err := srv.Check(context.Background(), makeCheck("strip.example.com", "Bearer super-secret"))
	if err != nil {
		t.Fatalf("gRPC Check: %v", err)
	}
	if resp.GetStatus().GetCode() != int32(codes.OK) {
		t.Fatalf("strip-on code = %d, want OK", resp.GetStatus().GetCode())
	}
	okResp := resp.GetOkResponse()
	if !slices.Contains(okResp.GetHeadersToRemove(), "authorization") {
		t.Fatalf("strip-on HeadersToRemove = %v, want authorization included", okResp.GetHeadersToRemove())
	}
	if !slices.Contains(okResp.GetHeadersToRemove(), "x-api-key") {
		t.Fatalf("strip-on HeadersToRemove = %v, want x-api-key included", okResp.GetHeadersToRemove())
	}

	// 2. strip-authorization=false does NOT remove authorization.
	resp, err = srv.Check(context.Background(), makeCheck("nostrip.example.com", "Bearer super-secret"))
	if err != nil {
		t.Fatalf("gRPC Check: %v", err)
	}
	if resp.GetStatus().GetCode() != int32(codes.OK) {
		t.Fatalf("strip-off code = %d, want OK", resp.GetStatus().GetCode())
	}
	if slices.Contains(resp.GetOkResponse().GetHeadersToRemove(), "authorization") {
		t.Fatalf("strip-off should not remove authorization: %v", resp.GetOkResponse().GetHeadersToRemove())
	}

	// 2b. Empty strip-authorization="" on bearer route keeps safe default (true).
	emptyStrip := makeRoute("default", "strip-empty", "emptystrip.example.com", "svc", "bearer", "tok")
	annEmpty := emptyStrip.GetAnnotations()
	annEmpty[AnnotationStripAuthorization] = ""
	emptyStrip.SetAnnotations(annEmpty)
	store.UpsertRoute(emptyStrip)
	resp, err = srv.Check(context.Background(), makeCheck("emptystrip.example.com", "Bearer super-secret"))
	if err != nil || !slices.Contains(resp.GetOkResponse().GetHeadersToRemove(), "authorization") {
		t.Fatalf("empty strip-authorization should still strip authorization on bearer route: err=%v remove=%v", err, resp.GetOkResponse().GetHeadersToRemove())
	}

	// 3. Public route strips all X-Auth-* headers.
	resp, err = srv.Check(context.Background(), makeCheck("pub.example.com", ""))
	if err != nil {
		t.Fatalf("gRPC Check: %v", err)
	}
	for _, h := range []string{"x-auth-user", "x-auth-key-id", "x-auth-namespace", "x-auth-route"} {
		if !slices.Contains(resp.GetOkResponse().GetHeadersToRemove(), h) {
			t.Fatalf("public route gRPC HeadersToRemove = %v, missing %s", resp.GetOkResponse().GetHeadersToRemove(), h)
		}
	}

	// 4. Denied bearer returns Unauthenticated + HTTP 401.
	resp, err = srv.Check(context.Background(), makeCheck("strip.example.com", "Bearer wrong"))
	if err != nil {
		t.Fatalf("gRPC Check: %v", err)
	}
	if resp.GetStatus().GetCode() != int32(codes.Unauthenticated) {
		t.Fatalf("denied bearer gRPC code = %d, want Unauthenticated", resp.GetStatus().GetCode())
	}
	if resp.GetDeniedResponse().GetStatus().GetCode() != typev3.StatusCode_Unauthorized {
		t.Fatalf("denied bearer HTTP status = %v, want 401", resp.GetDeniedResponse().GetStatus().GetCode())
	}
}

func TestBcryptConcurrencyLimit(t *testing.T) {
	store := NewStore()
	hash, _ := bcrypt.GenerateFromPassword([]byte("pw"), bcrypt.MinCost)
	store.UpsertSecret(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "b-auth", ResourceVersion: "1"},
		Data:       map[string][]byte{"htpasswd": []byte("alice:" + string(hash))},
	})
	store.UpsertRoute(makeRoute("default", "b", "b.example.com", "svc", "basic", "b-auth"))

	h := &Handler{Store: store, MaxConcurrentBcrypt: 1}
	// Pre-fill the single semaphore slot to deterministically test 429 saturation.
	sem := h.getBcryptSem()
	sem <- struct{}{}
	defer func() { <-sem }()

	req := httptest.NewRequest(http.MethodGet, "http://b.example.com/", nil)
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("alice:pw")))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("saturated bcrypt semaphore got %d, want 429", rec.Code)
	}

	// Unauthenticated/missing Authorization header MUST still get 401 Basic prompt even when bcrypt semaphore is saturated.
	reqNoAuth := httptest.NewRequest(http.MethodGet, "http://b.example.com/", nil)
	recNoAuth := httptest.NewRecorder()
	h.ServeHTTP(recNoAuth, reqNoAuth)
	if recNoAuth.Code != http.StatusUnauthorized || !strings.Contains(recNoAuth.Header().Get("WWW-Authenticate"), "Basic") {
		t.Fatalf("missing auth under saturated bcrypt got %d (%q), want 401 Basic", recNoAuth.Code, recNoAuth.Header().Get("WWW-Authenticate"))
	}
}

func TestSecurityRegressionsGRPCIPRouteGenerationAndScoping(t *testing.T) {
	refs, _ := ParseGatewayRefs("gateway-system/shared")
	store := NewStoreWithOptions(StoreOptions{GatewayRefs: refs})
	h := &Handler{Store: store, Realm: "Gateway"}
	grpcSrv := &GRPCServer{Handler: h}

	store.UpsertSecret(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "sec-a", ResourceVersion: "1"},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{"username": []byte("alice"), "password": []byte("pass1")},
	})

	// 1. Stale observedGeneration route hijack prevention:
	// Victim owns accepted private route created on Jan 2.
	victim := withParentStatus(makeRoute("team-a", "priv", "priv.dev.example.com", "svc-a", "basic", "sec-a"), "gateway-system", "shared", "True")
	victim.SetGeneration(1)
	_ = unstructured.SetNestedField(victim.Object, int64(1), "status", "parents") // replaced cleanly below
	victim = withParentStatus(makeRoute("team-a", "priv", "priv.dev.example.com", "svc-a", "basic", "sec-a"), "gateway-system", "shared", "True")
	victim.SetGeneration(1)
	parents, _, _ := unstructured.NestedSlice(victim.Object, "status", "parents")
	pm := parents[0].(map[string]any)
	conds, _, _ := unstructured.NestedSlice(pm, "conditions")
	conds[0].(map[string]any)["observedGeneration"] = int64(1)
	_ = unstructured.SetNestedSlice(pm, conds, "conditions")
	_ = unstructured.SetNestedSlice(victim.Object, parents, "status", "parents")
	victim.SetCreationTimestamp(metav1.NewTime(time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)))
	store.UpsertRoute(victim)

	// Attacker owns an OLDER route (created Jan 1, Accepted at generation 1) and patches it (generation 2)
	// to victim's hostname without auth before the Gateway controller updates status.
	attacker := withParentStatus(makeRoute("team-b", "older", "priv.dev.example.com", "svc-b", "", ""), "gateway-system", "shared", "True")
	attacker.SetGeneration(2)
	aParents, _, _ := unstructured.NestedSlice(attacker.Object, "status", "parents")
	aPM := aParents[0].(map[string]any)
	aConds, _, _ := unstructured.NestedSlice(aPM, "conditions")
	aConds[0].(map[string]any)["observedGeneration"] = int64(1) // stale!
	_ = unstructured.SetNestedSlice(aPM, aConds, "conditions")
	_ = unstructured.SetNestedSlice(attacker.Object, aParents, "status", "parents")
	attacker.SetCreationTimestamp(metav1.NewTime(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)))
	store.UpsertRoute(attacker)

	req := httptest.NewRequest(http.MethodGet, "http://priv.dev.example.com/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("stale observedGeneration route hijacked victim route: got %d, want 401", rec.Code)
	}

	// 2. Pending exact route in team-b must NOT shadow Accepted wildcard route in team-a.
	wildVictim := withParentStatus(makeRoute("team-a", "wild", "*.team-a.example.com", "svc-a", "basic", "sec-a"), "gateway-system", "shared", "True")
	store.UpsertRoute(wildVictim)
	pendingHijack := withParentStatus(makeRoute("team-b", "pending-exact", "api.team-a.example.com", "svc-b", "", ""), "gateway-system", "shared", "")
	store.UpsertRoute(pendingHijack)

	reqWild := httptest.NewRequest(http.MethodGet, "http://api.team-a.example.com/", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqWild)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("pending cross-namespace exact route shadowed accepted wildcard: got %d, want 401", rec.Code)
	}

	// 3. gRPC ext_authz v3 MUST use AttributeContext.Source.Address and ignore spoofed X-Forwarded-For / X-Envoy-External-Address.
	pubRoute := withParentStatus(makeRoute("team-a", "ip-guarded", "ip.dev.example.com", "svc-local", "", ""), "gateway-system", "shared", "True")
	store.UpsertRoute(pubRoute)
	store.UpsertAccessPolicy(makeAccessPolicy("team-a", "allow-office", map[string]any{
		"mode": "AllowList",
		"allowedCIDRs": []any{
			map[string]any{"cidr": "203.0.113.0/24"},
		},
	}))

	grpcSpoofReq := &authv3.CheckRequest{
		Attributes: &authv3.AttributeContext{
			Request: &authv3.AttributeContext_Request{
				Http: &authv3.AttributeContext_HttpRequest{
					Host: "ip.dev.example.com",
					Headers: map[string]string{
						"x-forwarded-for":          "203.0.113.10",
						"x-envoy-external-address": "203.0.113.10",
					},
				},
			},
			Source: &authv3.AttributeContext_Peer{
				Address: &corev3.Address{
					Address: &corev3.Address_SocketAddress{
						SocketAddress: &corev3.SocketAddress{Address: "198.51.100.77"},
					},
				},
			},
		},
	}
	gResp, err := grpcSrv.Check(context.Background(), grpcSpoofReq)
	if err != nil {
		t.Fatalf("gRPC Check: %v", err)
	}
	if gResp.GetStatus().GetCode() != int32(codes.PermissionDenied) {
		t.Fatalf("gRPC spoofed XFF/X-Envoy-External-Address bypassed IP policy: code=%d, want PermissionDenied", gResp.GetStatus().GetCode())
	}

	// Real allowed Source.Address succeeds in gRPC.
	grpcSpoofReq.Attributes.Source.Address.GetSocketAddress().Address = "203.0.113.42"
	gResp, err = grpcSrv.Check(context.Background(), grpcSpoofReq)
	if err != nil || gResp.GetStatus().GetCode() != int32(codes.OK) {
		t.Fatalf("gRPC allowed Source.Address failed: err=%v code=%v", err, gResp.GetStatus().GetCode())
	}

	// 4. Cross-namespace backendRef must NOT match same-namespace targetServiceNames, and empty targetRouteNames[""] must fail closed.
	crossNSRoute := withParentStatus(makeRoute("team-a", "cross-svc", "wake.dev.example.com", "devbox-wake", "", ""), "gateway-system", "shared", "True")
	_ = unstructured.SetNestedSlice(crossNSRoute.Object, []any{
		map[string]any{
			"backendRefs": []any{
				map[string]any{"name": "devbox-wake", "namespace": "devbox-system", "port": int64(8082)},
			},
		},
	}, "spec", "rules")
	store.UpsertRoute(crossNSRoute)
	store.DeleteAccessPolicy("team-a", "allow-office")
	store.UpsertAccessPolicy(makeAccessPolicy("team-a", "deny-local-wake-only", map[string]any{
		"mode":               "DenyOnly",
		"targetServiceNames": []any{"devbox-wake"},
		"deniedCIDRs":        []any{map[string]any{"cidr": "0.0.0.0/0"}},
	}))
	// Cross-namespace service devbox-system/devbox-wake is not team-a/devbox-wake, so policy does not match.
	gResp, _ = grpcSrv.Check(context.Background(), &authv3.CheckRequest{
		Attributes: &authv3.AttributeContext{
			Request: &authv3.AttributeContext_Request{
				Http: &authv3.AttributeContext_HttpRequest{Host: "wake.dev.example.com"},
			},
			Source: &authv3.AttributeContext_Peer{
				Address: &corev3.Address{
					Address: &corev3.Address_SocketAddress{SocketAddress: &corev3.SocketAddress{Address: "203.0.113.42"}},
				},
			},
		},
	})
	if gResp.GetStatus().GetCode() != int32(codes.OK) {
		t.Fatalf("cross-namespace backendRef matched local targetServiceNames: code=%d, want OK", gResp.GetStatus().GetCode())
	}

	// Empty string in targetRouteNames fails closed (DenyAll) when matching route via malformed spec.
	store.UpsertAccessPolicy(makeAccessPolicy("team-a", "empty-target-fail-closed", map[string]any{
		"mode":             "AllowList",
		"targetRouteNames": []any{"cross-svc", ""},
		"allowedCIDRs":     []any{map[string]any{"cidr": "0.0.0.0/0"}},
	}))
	gResp, _ = grpcSrv.Check(context.Background(), &authv3.CheckRequest{
		Attributes: &authv3.AttributeContext{
			Request: &authv3.AttributeContext_Request{
				Http: &authv3.AttributeContext_HttpRequest{Host: "wake.dev.example.com"},
			},
			Source: &authv3.AttributeContext_Peer{
				Address: &corev3.Address{
					Address: &corev3.Address_SocketAddress{SocketAddress: &corev3.SocketAddress{Address: "203.0.113.42"}},
				},
			},
		},
	})
	if gResp.GetStatus().GetCode() != int32(codes.PermissionDenied) {
		t.Fatalf("empty targetRouteNames entry must fail closed: code=%d, want PermissionDenied", gResp.GetStatus().GetCode())
	}
	store.DeleteAccessPolicy("team-a", "empty-target-fail-closed")

	// 5. Host comma-injection, X-Forwarded-Host rightmost hop, dual Authorization rejection, and basicCache purge on Secret update.
	if got := normalizeHost("pub.example.com, priv.example.com"); got != "" {
		t.Fatalf("normalizeHost with comma = %q, want empty (fail-closed)", got)
	}
	hXFH := &Handler{Store: store, TrustXForwardedHost: true}
	reqXFH := httptest.NewRequest(http.MethodGet, "http://gateway-authz:8080/", nil)
	reqXFH.Header.Add("X-Forwarded-Host", "wake.dev.example.com")
	reqXFH.Header.Add("X-Forwarded-Host", "priv.dev.example.com")
	rec = httptest.NewRecorder()
	hXFH.ServeHTTP(rec, reqXFH)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("appended X-Forwarded-Host allowed leftmost spoofed host: got %d, want 401", rec.Code)
	}

	// Dual Authorization headers must be rejected.
	goodAlice := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:pass1"))
	reqDual := httptest.NewRequest(http.MethodGet, "http://priv.dev.example.com/", nil)
	reqDual.Header.Add("Authorization", goodAlice)
	reqDual.Header.Add("Authorization", "Bearer smuggled")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqDual)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("dual Authorization headers got %d, want 401", rec.Code)
	}

	// Populate basicCache with empty ResourceVersion, then rotate password with empty ResourceVersion -> cache must be purged!
	store.UpsertSecret(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "sec-a"},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{"username": []byte("alice"), "password": []byte("pass1")},
	})
	reqAlice := httptest.NewRequest(http.MethodGet, "http://priv.dev.example.com/", nil)
	reqAlice.Header.Set("Authorization", goodAlice)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqAlice)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid alice auth got %d, want 200", rec.Code)
	}
	store.UpsertSecret(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "sec-a"},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{"username": []byte("alice"), "password": []byte("pass2-rotated")},
	})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqAlice)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("stale basicCache entry survived Secret rotation: got %d, want 401", rec.Code)
	}

	// 6. Control characters in Secret username or keyID and empty keyID ":token" must be rejected.
	badCreds := parseSecretCredentials(map[string][]byte{
		"username": []byte("evil\r\nX-Admin: 1"),
		"password": []byte("pw"),
		"tokens":   []byte(":empty-id-tok\nbad\x00id:tok1\ngood-id:tok2\n"),
	})
	if len(badCreds.BasicUsers) != 0 {
		t.Fatalf("username with CRLF must be rejected, got %v", badCreds.BasicUsers)
	}
	if len(badCreds.BearerKeys) != 1 || badCreds.BearerKeys[0].keyID != "good-id" {
		t.Fatalf("BearerKeys filtering failed, got %+v", badCreds.BearerKeys)
	}
}

func TestBearerSHA256HashedTokensAndExpiry(t *testing.T) {
	store := NewStore()
	route := makeRoute("team-a", "ideploy-route-llm", "llm.team-a.example.com", "team-a-llm", ModeBearer, "llm-auth")
	store.UpsertRoute(route)

	activeKey := "sk-live-active-0123456789abcdef"
	expiredKey := "sk-live-expired-fedcba9876543210"
	anonHashKey := "sk-anon-hashed-1122334455667788"
	singleHashKey := "sk-single-hashed-aabbccddeeff0011"

	sumHex := func(s string) string {
		sum := sha256.Sum256([]byte(s))
		return hex.EncodeToString(sum[:])
	}

	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	tokens := strings.Join([]string{
		"# comment line",
		"app-active:sha256:" + sumHex(activeKey) + " expires=2027-01-01T00:00:00Z",
		"app-expired:sha256:" + sumHex(expiredKey) + " expiresAt=2026-12-01T00:00:00Z",
		"sha256:" + sumHex(anonHashKey),
		"bad-hex:sha256:not-valid-hex",
		"bad-len:sha256:abcd",
		"bad-exp:sk-must-not-load expires=not-a-timestamp",
		"bad-attr:sk-must-not-load unknown=1",
		"dup-exp:sk-must-not-load expires=2027-01-01T00:00:00Z expiresAt=2027-01-02T00:00:00Z",
	}, "\n")

	store.UpsertSecret(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "llm-auth"},
		Type:       corev1.SecretTypeOpaque,
		Data: map[string][]byte{
			"tokens": []byte(tokens),
			"token":  []byte("sha256:" + sumHex(singleHashKey) + " expires=2027-01-01T00:00:00Z"),
		},
	})

	h := &Handler{
		Store: store,
		Now:   func() time.Time { return now },
	}

	// 1. Active SHA-256 hashed key succeeds via Authorization: Bearer and sets X-Auth-Key-Id.
	dec := h.Evaluate(context.Background(), CheckRequest{
		Host:          "llm.team-a.example.com",
		Authorization: "Bearer " + activeKey,
	})
	if !dec.Allowed || dec.StatusCode != http.StatusOK {
		t.Fatalf("active sha256 key via Bearer: allowed=%v status=%d", dec.Allowed, dec.StatusCode)
	}
	if dec.HeadersToSet[HeaderAuthKeyID] != "app-active" {
		t.Fatalf("X-Auth-Key-Id = %q, want app-active", dec.HeadersToSet[HeaderAuthKeyID])
	}
	if !slices.Contains(dec.HeadersToRemove, "authorization") || !slices.Contains(dec.HeadersToRemove, "x-api-key") {
		t.Fatalf("expected strip-authorization default true for bearer, remove=%v", dec.HeadersToRemove)
	}

	// 2. Active SHA-256 hashed key succeeds via X-Api-Key.
	dec = h.Evaluate(context.Background(), CheckRequest{
		Host:    "llm.team-a.example.com",
		XAPIKey: activeKey,
	})
	if !dec.Allowed || dec.HeadersToSet[HeaderAuthKeyID] != "app-active" {
		t.Fatalf("active sha256 key via X-Api-Key failed: %+v", dec)
	}

	// 3. Anonymous sha256:<hex> key in tokens and single token field both work with keyID=default.
	for _, k := range []string{anonHashKey, singleHashKey} {
		dec = h.Evaluate(context.Background(), CheckRequest{
			Host:          "llm.team-a.example.com",
			Authorization: "Bearer " + k,
		})
		if !dec.Allowed || dec.HeadersToSet[HeaderAuthKeyID] != "default" {
			t.Fatalf("hashed default key failed: %+v", dec)
		}
	}

	// 4. Expired key is rejected with OpenAI-compatible 401 JSON.
	dec = h.Evaluate(context.Background(), CheckRequest{
		Host:          "llm.team-a.example.com",
		Authorization: "Bearer " + expiredKey,
	})
	if dec.Allowed || dec.StatusCode != http.StatusUnauthorized || !strings.Contains(dec.JSONBody, "authentication_error") {
		t.Fatalf("expired key got %+v, want 401 authentication_error", dec)
	}

	// 5. Malformed sha256 / attribute lines NEVER fall back to literal plaintext matching.
	for _, forbidden := range []string{
		"sha256:not-valid-hex",
		"sha256:abcd",
		"sk-must-not-load",
		"sha256:" + sumHex(activeKey), // Passing the stored digest string itself must NOT authenticate!
	} {
		dec = h.Evaluate(context.Background(), CheckRequest{
			Host:          "llm.team-a.example.com",
			Authorization: "Bearer " + forbidden,
		})
		if dec.Allowed || dec.StatusCode != http.StatusUnauthorized {
			t.Fatalf("forbidden token %q unexpectedly allowed: %+v", forbidden, dec)
		}
	}

	// 6. Advancing clock past activeKey's expiresAt immediately rejects it.
	now = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	dec = h.Evaluate(context.Background(), CheckRequest{
		Host:          "llm.team-a.example.com",
		Authorization: "Bearer " + activeKey,
	})
	if dec.Allowed || dec.StatusCode != http.StatusUnauthorized {
		t.Fatalf("key at exact expiresAt boundary should be expired: %+v", dec)
	}
}

func TestHTTPAccessPolicyTargetInferencePoolNames(t *testing.T) {
	store := NewStore()

	makePoolRoute := func(ns, name, host, poolNS, poolName string) *unstructured.Unstructured {
		backendRef := map[string]any{
			"group": "inference.networking.k8s.io",
			"kind":  "InferencePool",
			"name":  poolName,
			"port":  int64(8000),
		}
		if poolNS != "" {
			backendRef["namespace"] = poolNS
		}
		return &unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "gateway.networking.k8s.io/v1",
				"kind":       "HTTPRoute",
				"metadata": map[string]any{
					"name":      name,
					"namespace": ns,
				},
				"spec": map[string]any{
					"hostnames": []any{host},
					"rules": []any{
						map[string]any{"backendRefs": []any{backendRef}},
					},
				},
			},
		}
	}

	store.UpsertRoute(makePoolRoute("team-a", "ideploy-route-qwen", "qwen.team-a.example.com", "team-a", "ipool-qwen"))
	store.UpsertRoute(makePoolRoute("team-a", "ideploy-route-other", "other.team-a.example.com", "team-a", "ipool-other"))
	store.UpsertRoute(makePoolRoute("team-a", "ideploy-route-cross", "cross.team-a.example.com", "team-b", "ipool-qwen"))

	store.UpsertAccessPolicy(makeAccessPolicy("team-a", "pool-allowlist", map[string]any{
		"mode":                     "AllowList",
		"targetInferencePoolNames": []any{"ipool-qwen"},
		"allowedCIDRs":             []any{map[string]any{"cidr": "203.0.113.0/24"}},
	}))

	h := &Handler{Store: store}

	// 1. Matching same-namespace InferencePool route enforces AllowList.
	if dec := h.Evaluate(context.Background(), CheckRequest{Host: "qwen.team-a.example.com", SourcePeerIP: "198.51.100.5"}); dec.Allowed || dec.StatusCode != http.StatusForbidden {
		t.Fatalf("blocked IP on matching InferencePool got %+v, want 403", dec)
	}
	if dec := h.Evaluate(context.Background(), CheckRequest{Host: "qwen.team-a.example.com", SourcePeerIP: "203.0.113.10"}); !dec.Allowed {
		t.Fatalf("allowed IP on matching InferencePool got %+v, want 200", dec)
	}

	// 2. Non-matching InferencePool in same namespace is unaffected (policy is NOT namespace-wide).
	if dec := h.Evaluate(context.Background(), CheckRequest{Host: "other.team-a.example.com", SourcePeerIP: "198.51.100.5"}); !dec.Allowed {
		t.Fatalf("non-matching InferencePool route unexpectedly blocked: %+v", dec)
	}

	// 3. Cross-namespace InferencePool backendRef must NOT match local targetInferencePoolNames.
	if dec := h.Evaluate(context.Background(), CheckRequest{Host: "cross.team-a.example.com", SourcePeerIP: "198.51.100.5"}); !dec.Allowed {
		t.Fatalf("cross-namespace InferencePool unexpectedly matched local policy: %+v", dec)
	}

	// 4. Malformed empty targetInferencePoolNames entry fails closed (DenyAll).
	store.UpsertAccessPolicy(makeAccessPolicy("team-a", "bad-pool-target", map[string]any{
		"mode":                     "AllowList",
		"targetInferencePoolNames": []any{"ipool-qwen", ""},
		"allowedCIDRs":             []any{map[string]any{"cidr": "0.0.0.0/0"}},
	}))
	if dec := h.Evaluate(context.Background(), CheckRequest{Host: "qwen.team-a.example.com", SourcePeerIP: "203.0.113.10"}); dec.Allowed || dec.StatusCode != http.StatusForbidden {
		t.Fatalf("malformed targetInferencePoolNames must fail closed: %+v", dec)
	}
}
