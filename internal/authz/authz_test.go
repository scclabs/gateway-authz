package authz

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func makeRoute(ns, name, host, mode, secret string) *unstructured.Unstructured {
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
			},
		},
	}
	if len(ann) > 0 {
		u.SetAnnotations(ann)
	}
	return u
}

func TestAuthzHandlerModesAndIsolation(t *testing.T) {
	store := NewStore()
	h := &Handler{Store: store, Realm: "DevBox"}

	hash, err := bcrypt.GenerateFromPassword([]byte("s3cr3t-basic"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	store.UpsertSecret(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "jupyter-auth"},
		Data:       map[string][]byte{"htpasswd": []byte("devbox:" + string(hash) + "\n")},
	})
	store.UpsertSecret(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "vllm-auth"},
		Data:       map[string][]byte{"tokens": []byte("k1:tok-alpha\nk2:tok-beta\n")},
	})

	store.UpsertRoute(makeRoute("default", "pub", "pub.example.com", "", ""))
	store.UpsertRoute(makeRoute("default", "jup", "jup.example.com", "basic", "jupyter-auth"))
	store.UpsertRoute(makeRoute("default", "vllm", "vllm.example.com", "bearer", "vllm-auth"))
	store.UpsertRoute(makeRoute("default", "broken", "broken.example.com", "bearer", "missing-secret"))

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
