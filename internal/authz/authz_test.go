package authz

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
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
	u := &unstructured.Unstructured{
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
		Data:       map[string][]byte{"htpasswd": []byte("devbox:" + string(hash) + "\n")},
	})
	store.UpsertSecret(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "vllm-auth", ResourceVersion: "1"},
		Data:       map[string][]byte{"tokens": []byte("k1:tok-alpha\nk2:tok-beta\n")},
	})

	store.UpsertRoute(makeRoute("default", "pub", "pub.example.com", "svc-pub", "", ""))
	store.UpsertRoute(makeRoute("default", "jup", "jup.example.com", "svc-jup", "basic", "jupyter-auth"))
	store.UpsertRoute(makeRoute("default", "vllm", "vllm.example.com", "svc-vllm", "bearer", "vllm-auth"))
	store.UpsertRoute(makeRoute("default", "broken", "broken.example.com", "svc-broken", "bearer", "missing-secret"))

	check := func(host, authHeader, apiKey string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "http://"+host+"/v1/models", nil)
		req.Header.Set("X-Forwarded-Host", host+":2233")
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

	// 1. Public route passes without credentials.
	if rec := check("pub.example.com", "", ""); rec.Code != http.StatusOK {
		t.Fatalf("public route status = %d, want 200", rec.Code)
	}

	// 2. Basic route rejects missing/wrong creds with WWW-Authenticate, accepts valid creds.
	rec := check("jup.example.com", "", "")
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Header().Get("WWW-Authenticate"), "Basic") {
		t.Fatalf("basic missing creds = %d (%q), want 401 Basic", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
	badBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte("devbox:wrong"))
	if rec := check("jup.example.com", badBasic, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("basic wrong creds = %d, want 401", rec.Code)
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

func TestHTTPAccessPolicyIPControl(t *testing.T) {
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	store := NewStore()
	h := &Handler{
		Store: store,
		Realm: "Gateway",
		Now:   func() time.Time { return now },
	}

	store.UpsertSecret(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "vllm-tok", ResourceVersion: "1"},
		Data:       map[string][]byte{"token": []byte("tok-1")},
	})
	store.UpsertRoute(makeRoute("team-a", "route-a", "a.example.com", "svc-a", "", ""))
	store.UpsertRoute(makeRoute("team-a", "route-b", "b.example.com", "svc-b", "bearer", "vllm-tok"))
	store.UpsertRoute(makeRoute("team-b", "route-c", "c.example.com", "svc-c", "", ""))

	checkIP := func(host, ip, auth string) int {
		req := httptest.NewRequest(http.MethodGet, "http://"+host+"/", nil)
		req.Header.Set("X-Forwarded-Host", host)
		if ip != "" {
			req.Header.Set("X-Client-IP", ip)
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	// 1. Namespace-wide AllowList with deniedCIDRs precedence and expiresAt.
	store.UpsertAccessPolicy(makeAccessPolicy("team-a", "ns-office", map[string]any{
		"mode": "AllowList",
		"allowedCIDRs": []any{
			map[string]any{"cidr": "203.0.113.0/24"},
			map[string]any{"cidr": "198.51.100.5/32", "expiresAt": "2026-12-09T09:00:00Z"}, // expired
			map[string]any{"cidr": "198.51.100.6/32", "expiresAt": "2026-12-09T11:00:00Z"}, // active
		},
		"deniedCIDRs": []any{
			map[string]any{"cidr": "203.0.113.99/32"},
		},
	}))

	if code := checkIP("a.example.com", "203.0.113.10:54321", ""); code != http.StatusOK {
		t.Fatalf("allowed CIDR got %d, want 200", code)
	}
	if code := checkIP("a.example.com", "203.0.113.99", ""); code != http.StatusForbidden {
		t.Fatalf("denied CIDR got %d, want 403", code)
	}
	if code := checkIP("a.example.com", "198.51.100.5", ""); code != http.StatusForbidden {
		t.Fatalf("expired allow CIDR got %d, want 403", code)
	}
	if code := checkIP("a.example.com", "198.51.100.6", ""); code != http.StatusOK {
		t.Fatalf("active temp allow CIDR got %d, want 200", code)
	}
	if code := checkIP("a.example.com", "10.0.0.1", ""); code != http.StatusForbidden {
		t.Fatalf("unlisted IP got %d, want 403", code)
	}
	// Other namespace is unaffected.
	if code := checkIP("c.example.com", "10.0.0.1", ""); code != http.StatusOK {
		t.Fatalf("other namespace got %d, want 200", code)
	}
	// Combined IP + Bearer: blocked IP gets 403 even with valid token; allowed IP without token gets 401; both valid gets 200.
	if code := checkIP("b.example.com", "10.0.0.1", "Bearer tok-1"); code != http.StatusForbidden {
		t.Fatalf("blocked IP with valid bearer got %d, want 403", code)
	}
	if code := checkIP("b.example.com", "203.0.113.10", ""); code != http.StatusUnauthorized {
		t.Fatalf("allowed IP without bearer got %d, want 401", code)
	}
	if code := checkIP("b.example.com", "203.0.113.10", "Bearer tok-1"); code != http.StatusOK {
		t.Fatalf("allowed IP with valid bearer got %d, want 200", code)
	}

	// 2. Route/Service-scoped DenyOnly policy blocks only targeted route/service.
	store.UpsertAccessPolicy(makeAccessPolicy("team-a", "block-b-only", map[string]any{
		"mode":               "DenyOnly",
		"targetServiceNames": []any{"svc-b"},
		"deniedCIDRs": []any{
			map[string]any{"cidr": "203.0.113.10/32"},
		},
	}))
	if code := checkIP("b.example.com", "203.0.113.10", "Bearer tok-1"); code != http.StatusForbidden {
		t.Fatalf("svc-b targeted deny got %d, want 403", code)
	}
	if code := checkIP("a.example.com", "203.0.113.10", ""); code != http.StatusOK {
		t.Fatalf("svc-a should not be affected by svc-b policy, got %d", code)
	}

	// 3. Disabled policy is suspended.
	store.UpsertAccessPolicy(makeAccessPolicy("team-a", "block-b-only", map[string]any{
		"mode":               "DenyOnly",
		"disabled":           true,
		"targetServiceNames": []any{"svc-b"},
		"deniedCIDRs": []any{
			map[string]any{"cidr": "203.0.113.10/32"},
		},
	}))
	if code := checkIP("b.example.com", "203.0.113.10", "Bearer tok-1"); code != http.StatusOK {
		t.Fatalf("disabled policy should allow, got %d", code)
	}
}
