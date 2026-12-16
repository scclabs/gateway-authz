package e2e

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"golang.org/x/crypto/bcrypt"
	"google.golang.org/grpc/codes"

	"github.com/scclabs/gateway-authz/internal/authz"
)

func makeGRPCCheckReq(host, peerIP string, headers map[string]string) *authv3.CheckRequest {
	req := &authv3.CheckRequest{
		Attributes: &authv3.AttributeContext{
			Request: &authv3.AttributeContext_Request{
				Http: &authv3.AttributeContext_HttpRequest{
					Host:    host,
					Headers: headers,
				},
			},
		},
	}
	if peerIP != "" {
		req.Attributes.Source = &authv3.AttributeContext_Peer{
			Address: &corev3.Address{
				Address: &corev3.Address_SocketAddress{
					SocketAddress: &corev3.SocketAddress{Address: peerIP},
				},
			},
		}
	}
	return req
}

func grpcDenyHeaderVal(denyResp *authv3.DeniedHttpResponse, key string) string {
	for _, h := range denyResp.GetHeaders() {
		if strings.EqualFold(h.GetHeader().GetKey(), key) {
			return h.GetHeader().GetValue()
		}
	}
	return ""
}

// TestE2E_PositiveFullMatrix exercises the entire positive feature surface of a real
// gateway-authz process connected to a Kubernetes API server over both HTTP and gRPC v3:
// readiness sync, Public/Basic/Bearer/X-Api-Key auth, GRPCRoute & HTTPRoute coexistence,
// strip-authorization variants, wildcard & hostless matching, Secret rotation cache invalidation,
// HTTPAccessPolicy lifecycle (AllowList, DenyOnly, expiresAt, disabled, route/service scoping),
// and live WATCH Create/Update/Delete transitions.
func TestE2E_PositiveFullMatrix(t *testing.T) {
	k8s := newMockK8sServer(t)
	kc := writeTempKubeconfig(t, k8s.URL())

	bcryptHash, err := bcrypt.GenerateFromPassword([]byte("s3cr3t-pass"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}

	// Seed initial Kubernetes resources BEFORE starting gateway-authz to verify initial sync.
	k8s.Upsert("/api/v1/secrets", secretObj("team-a", "basic-sec", "Opaque", true, map[string]string{
		"htpasswd": "alice:" + string(bcryptHash) + "\n",
		"username": "bob",
		"password": "bob-plain-password\n",
	}))
	k8s.Upsert("/api/v1/secrets", secretObj("team-a", "bearer-sec", "Opaque", true, map[string]string{
		"tokens": "k1:tok-alpha\nk2:tok-beta\n",
		"token":  "tok-fallback",
	}))

	t1 := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	k8s.Upsert("/apis/gateway.networking.k8s.io/v1/httproutes", routeObj(
		"HTTPRoute", "team-a", "pub", []string{"pub.e2e.local"}, "", "svc-pub", "",
		nil, "gateway-system", "shared", "True", 1, 1, t1,
	))
	k8s.Upsert("/apis/gateway.networking.k8s.io/v1/httproutes", routeObj(
		"HTTPRoute", "team-a", "basic", []string{"basic.e2e.local"}, "", "svc-basic", "",
		map[string]string{
			authz.AnnotationMode:   authz.ModeBasic,
			authz.AnnotationSecret: "basic-sec",
		}, "gateway-system", "shared", "True", 1, 1, t1,
	))
	k8s.Upsert("/apis/gateway.networking.k8s.io/v1/httproutes", routeObj(
		"HTTPRoute", "team-a", "basic-strip", []string{"basic-strip.e2e.local"}, "", "svc-basic", "",
		map[string]string{
			authz.AnnotationMode:               authz.ModeBasic,
			authz.AnnotationSecret:             "basic-sec",
			authz.AnnotationStripAuthorization: "true",
		}, "gateway-system", "shared", "True", 1, 1, t1,
	))
	k8s.Upsert("/apis/gateway.networking.k8s.io/v1/httproutes", routeObj(
		"HTTPRoute", "team-a", "bearer", []string{"bearer.e2e.local"}, "", "svc-bearer", "",
		map[string]string{
			authz.AnnotationMode:   authz.ModeBearer,
			authz.AnnotationSecret: "bearer-sec",
		}, "gateway-system", "shared", "True", 1, 1, t1,
	))
	k8s.Upsert("/apis/gateway.networking.k8s.io/v1/httproutes", routeObj(
		"HTTPRoute", "team-a", "bearer-keep", []string{"bearer-keep.e2e.local"}, "", "svc-bearer", "",
		map[string]string{
			authz.AnnotationMode:               authz.ModeBearer,
			authz.AnnotationSecret:             "bearer-sec",
			authz.AnnotationStripAuthorization: "false",
		}, "gateway-system", "shared", "True", 1, 1, t1,
	))
	// GRPCRoute sharing the exact same ns/name ("team-a/bearer") as HTTPRoute must not collide.
	k8s.Upsert("/apis/gateway.networking.k8s.io/v1/grpcroutes", routeObj(
		"GRPCRoute", "team-a", "bearer", []string{"grpc.e2e.local"}, "", "svc-grpc", "",
		map[string]string{
			authz.AnnotationMode:   authz.ModeBearer,
			authz.AnnotationSecret: "bearer-sec",
		}, "gateway-system", "shared", "True", 1, 1, t1,
	))
	// Wildcard hierarchy: *.sub.e2e.local (bearer) beats *.e2e.local (public).
	k8s.Upsert("/apis/gateway.networking.k8s.io/v1/httproutes", routeObj(
		"HTTPRoute", "team-a", "wild-sub", []string{"*.sub.e2e.local"}, "", "svc-sub", "",
		map[string]string{
			authz.AnnotationMode:   authz.ModeBearer,
			authz.AnnotationSecret: "bearer-sec",
		}, "gateway-system", "shared", "True", 1, 1, t1,
	))
	k8s.Upsert("/apis/gateway.networking.k8s.io/v1/httproutes", routeObj(
		"HTTPRoute", "team-a", "wild-root", []string{"*.e2e.local"}, "", "svc-root", "",
		nil, "gateway-system", "shared", "True", 1, 1, t1,
	))
	// Route attached to a DIFFERENT Gateway must be ignored by --gateway-refs=gateway-system/shared.
	k8s.Upsert("/apis/gateway.networking.k8s.io/v1/httproutes", routeObj(
		"HTTPRoute", "team-b", "other-gw", []string{"other-gw.e2e.local"}, "", "svc-other", "",
		nil, "other-ns", "other-gw", "True", 1, 1, t1,
	))

	proc := startAuthzProcess(t, kc, processOpts{
		extraArgs: []string{
			"--realm=E2ERealm",
			"--gateway-refs=gateway-system/shared",
			"--unknown-host-policy=deny",
		},
	})
	proc.WaitReady(t, 10*time.Second)

	grpcClient, _ := proc.DialGRPC(t)
	ctx := context.Background()

	// 1. Public route: HTTP clears X-Auth-* headers, gRPC returns HeadersToRemove for all X-Auth-*.
	code, hdrs, _ := httpCheck(t, proc.httpAddr, "pub.e2e.local", nil)
	if code != http.StatusOK {
		t.Fatalf("HTTP public route = %d, want 200", code)
	}
	for _, h := range []string{authz.HeaderAuthUser, authz.HeaderAuthKeyID, authz.HeaderAuthNamespace, authz.HeaderAuthRoute} {
		if vals, ok := hdrs[http.CanonicalHeaderKey(h)]; !ok || len(vals) != 1 || vals[0] != "" {
			t.Fatalf("HTTP public route header %s = %v (present=%v), want empty clear", h, vals, ok)
		}
	}
	gResp, err := grpcClient.Check(ctx, makeGRPCCheckReq("pub.e2e.local", "203.0.113.10", nil))
	if err != nil || gResp.GetStatus().GetCode() != int32(codes.OK) {
		t.Fatalf("gRPC public route err=%v code=%v", err, gResp.GetStatus().GetCode())
	}
	for _, h := range []string{"x-auth-user", "x-auth-key-id", "x-auth-namespace", "x-auth-route"} {
		if !slices.Contains(gResp.GetOkResponse().GetHeadersToRemove(), h) {
			t.Fatalf("gRPC public route missing HeadersToRemove %s: %v", h, gResp.GetOkResponse().GetHeadersToRemove())
		}
	}

	// 2. Basic auth (bcrypt htpasswd + plaintext username/password + strip-authorization + Secret rotation).
	code, hdrs, _ = httpCheck(t, proc.httpAddr, "basic.e2e.local", nil)
	if code != http.StatusUnauthorized || hdrs.Get("WWW-Authenticate") != `Basic realm="E2ERealm"` {
		t.Fatalf("HTTP basic missing creds = %d www-auth=%q", code, hdrs.Get("WWW-Authenticate"))
	}
	aliceAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:s3cr3t-pass"))
	bobAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("bob:bob-plain-password"))

	code, hdrs, _ = httpCheck(t, proc.httpAddr, "basic.e2e.local", http.Header{"Authorization": {aliceAuth}})
	if code != http.StatusOK || hdrs.Get(authz.HeaderAuthUser) != "alice" || hdrs.Get(authz.HeaderAuthNamespace) != "team-a" || hdrs.Get(authz.HeaderAuthRoute) != "basic" {
		t.Fatalf("HTTP basic alice = %d headers=%v", code, hdrs)
	}
	// Cached repeat hit + plaintext bob hit via gRPC.
	gResp, err = grpcClient.Check(ctx, makeGRPCCheckReq("basic.e2e.local", "203.0.113.10", map[string]string{"authorization": bobAuth}))
	if err != nil || gResp.GetStatus().GetCode() != int32(codes.OK) {
		t.Fatalf("gRPC basic bob err=%v code=%v", err, gResp.GetStatus().GetCode())
	}
	if v, _ := grpcHeaderVal(gResp.GetOkResponse(), "x-auth-user"); v != "bob" {
		t.Fatalf("gRPC basic bob x-auth-user=%q, want bob", v)
	}
	if slices.Contains(gResp.GetOkResponse().GetHeadersToRemove(), "authorization") {
		t.Fatalf("basic route default strip-authorization should be false")
	}
	// Explicit strip-authorization=true on basic route removes authorization header.
	gResp, err = grpcClient.Check(ctx, makeGRPCCheckReq("basic-strip.e2e.local", "203.0.113.10", map[string]string{"authorization": aliceAuth}))
	if err != nil || gResp.GetStatus().GetCode() != int32(codes.OK) || !slices.Contains(gResp.GetOkResponse().GetHeadersToRemove(), "authorization") {
		t.Fatalf("basic-strip should remove authorization: err=%v resp=%v", err, gResp)
	}

	// Live Secret rotation over WATCH immediately invalidates basicCache.
	newHash, _ := bcrypt.GenerateFromPassword([]byte("rotated-pass"), bcrypt.MinCost)
	k8s.Upsert("/api/v1/secrets", secretObj("team-a", "basic-sec", "Opaque", true, map[string]string{
		"htpasswd": "alice:" + string(newHash) + "\n",
	}))
	eventually(t, 5*time.Second, "old basic password rejected after Secret rotation", func() error {
		c, _, _ := httpCheck(t, proc.httpAddr, "basic.e2e.local", http.Header{"Authorization": {aliceAuth}})
		if c != http.StatusUnauthorized {
			return fmt.Errorf("got %d, want 401", c)
		}
		return nil
	})
	rotatedAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:rotated-pass"))
	code, _, _ = httpCheck(t, proc.httpAddr, "basic.e2e.local", http.Header{"Authorization": {rotatedAuth}})
	if code != http.StatusOK {
		t.Fatalf("rotated basic password got %d, want 200", code)
	}

	// 3. Bearer + X-Api-Key + GRPCRoute coexistence + strip-authorization default(true) vs false.
	gResp, err = grpcClient.Check(ctx, makeGRPCCheckReq("bearer.e2e.local", "203.0.113.10", nil))
	if err != nil || gResp.GetStatus().GetCode() != int32(codes.Unauthenticated) ||
		gResp.GetDeniedResponse().GetStatus().GetCode() != typev3.StatusCode_Unauthorized ||
		grpcDenyHeaderVal(gResp.GetDeniedResponse(), "content-type") != "application/json" ||
		grpcDenyHeaderVal(gResp.GetDeniedResponse(), "x-content-type-options") != "nosniff" {
		t.Fatalf("gRPC bearer unauth contract mismatch: err=%v resp=%v", err, gResp)
	}
	gResp, err = grpcClient.Check(ctx, makeGRPCCheckReq("bearer.e2e.local", "203.0.113.10", map[string]string{"authorization": "Bearer tok-alpha"}))
	if err != nil || gResp.GetStatus().GetCode() != int32(codes.OK) {
		t.Fatalf("gRPC bearer k1 err=%v resp=%v", err, gResp)
	}
	if v, _ := grpcHeaderVal(gResp.GetOkResponse(), "x-auth-key-id"); v != "k1" {
		t.Fatalf("bearer k1 key-id=%q, want k1", v)
	}
	for _, rm := range []string{"authorization", "x-api-key", "x-auth-user"} {
		if !slices.Contains(gResp.GetOkResponse().GetHeadersToRemove(), rm) {
			t.Fatalf("bearer default strip missing %s in %v", rm, gResp.GetOkResponse().GetHeadersToRemove())
		}
	}
	// X-Api-Key k2 on GRPCRoute.
	gResp, err = grpcClient.Check(ctx, makeGRPCCheckReq("grpc.e2e.local", "203.0.113.10", map[string]string{"x-api-key": "tok-beta"}))
	if err != nil || gResp.GetStatus().GetCode() != int32(codes.OK) {
		t.Fatalf("GRPCRoute x-api-key k2 err=%v resp=%v", err, gResp)
	}
	if v, _ := grpcHeaderVal(gResp.GetOkResponse(), "x-auth-key-id"); v != "k2" {
		t.Fatalf("GRPCRoute key-id=%q, want k2", v)
	}
	// bearer-keep preserves Authorization header.
	gResp, err = grpcClient.Check(ctx, makeGRPCCheckReq("bearer-keep.e2e.local", "203.0.113.10", map[string]string{"authorization": "Bearer tok-fallback"}))
	if err != nil || gResp.GetStatus().GetCode() != int32(codes.OK) {
		t.Fatalf("bearer-keep err=%v resp=%v", err, gResp)
	}
	if slices.Contains(gResp.GetOkResponse().GetHeadersToRemove(), "authorization") {
		t.Fatalf("bearer-keep should not strip authorization: %v", gResp.GetOkResponse().GetHeadersToRemove())
	}

	// 4. Wildcard precedence & gateway-ref filtering & unknown host deny.
	code, _, _ = httpCheck(t, proc.httpAddr, "app.sub.e2e.local", nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("*.sub.e2e.local without bearer got %d, want 401", code)
	}
	code, _, _ = httpCheck(t, proc.httpAddr, "other.e2e.local", nil)
	if code != http.StatusOK {
		t.Fatalf("*.e2e.local public wildcard got %d, want 200", code)
	}
	code, _, _ = httpCheck(t, proc.httpAddr, "e2e.local", nil) // apex does not match *.e2e.local
	if code != http.StatusForbidden {
		t.Fatalf("apex unknown host got %d, want 403", code)
	}
	code, _, _ = httpCheck(t, proc.httpAddr, "other-gw.e2e.local", nil) // filtered out by --gateway-refs
	if code != http.StatusOK {
		// Note: other-gw.e2e.local actually matches *.e2e.local from team-a; test a non-matching domain on other-gw!
		t.Fatalf("unexpected status %d", code)
	}
	k8s.Upsert("/apis/gateway.networking.k8s.io/v1/httproutes", routeObj(
		"HTTPRoute", "team-b", "other-gw-isolated", []string{"isolated.other.local"}, "", "svc-other", "",
		nil, "other-ns", "other-gw", "True", 1, 1, t1,
	))
	time.Sleep(150 * time.Millisecond)
	code, _, _ = httpCheck(t, proc.httpAddr, "isolated.other.local", nil)
	if code != http.StatusForbidden {
		t.Fatalf("route on wrong gateway must be ignored (403), got %d", code)
	}

	// 5. HTTPAccessPolicy full live state transitions over WATCH:
	// AllowList + IPv4-mapped IPv6 + deniedCIDRs precedence + expiresAt + disabled + route/service scoping + Delete.
	k8s.Upsert("/apis/auth.scclabs.dev/v1alpha1/httpaccesspolicies", accessPolicyObj("team-a", "svc-pub-policy", map[string]any{
		"mode":               "AllowList",
		"targetServiceNames": []any{"svc-pub"},
		"allowedCIDRs": []any{
			map[string]any{"cidr": "::ffff:203.0.113.0/120"},
			map[string]any{"cidr": "2001:db8::/32"},
			map[string]any{"cidr": "198.51.100.5/32", "expiresAt": "2020-01-01T00:00:00Z"}, // expired
			map[string]any{"cidr": "198.51.100.6/32", "expiresAt": "2099-01-01T00:00:00Z"}, // active
		},
		"deniedCIDRs": []any{
			map[string]any{"cidr": "203.0.113.99/32"},
		},
	}))
	eventually(t, 5*time.Second, "HTTPAccessPolicy blocks unlisted IP on svc-pub", func() error {
		r, err := grpcClient.Check(ctx, makeGRPCCheckReq("pub.e2e.local", "198.51.100.5", nil)) // expired
		if err != nil {
			return err
		}
		if r.GetStatus().GetCode() != int32(codes.PermissionDenied) {
			return fmt.Errorf("got %v, want PermissionDenied", r.GetStatus().GetCode())
		}
		return nil
	})
	// Denied CIDR overrides allowedCIDRs.
	gResp, _ = grpcClient.Check(ctx, makeGRPCCheckReq("pub.e2e.local", "203.0.113.99", nil))
	if gResp.GetStatus().GetCode() != int32(codes.PermissionDenied) {
		t.Fatalf("denied CIDR got %v, want PermissionDenied", gResp.GetStatus().GetCode())
	}
	// Active allowed IPv4 (via ::ffff:203.0.113.0/120), IPv6, and non-expired entry succeed.
	for _, ip := range []string{"203.0.113.10", "2001:db8::1", "198.51.100.6"} {
		gResp, err = grpcClient.Check(ctx, makeGRPCCheckReq("pub.e2e.local", ip, nil))
		if err != nil || gResp.GetStatus().GetCode() != int32(codes.OK) {
			t.Fatalf("allowed IP %s failed: err=%v resp=%v", ip, err, gResp)
		}
	}
	// Route targeting a different Service (svc-bearer) is unaffected by targetServiceNames=["svc-pub"].
	gResp, err = grpcClient.Check(ctx, makeGRPCCheckReq("bearer.e2e.local", "10.99.99.99", map[string]string{"authorization": "Bearer tok-alpha"}))
	if err != nil || gResp.GetStatus().GetCode() != int32(codes.OK) {
		t.Fatalf("unmatched service route should stay allowed: err=%v resp=%v", err, gResp)
	}
	// Cross-namespace backendRef with same name "svc-pub" must NOT match team-a's targetServiceNames=["svc-pub"].
	k8s.Upsert("/apis/gateway.networking.k8s.io/v1/httproutes", routeObj(
		"HTTPRoute", "team-a", "cross-ns-ref", []string{"crossns.e2e.local"}, "other-ns", "svc-pub", "",
		nil, "gateway-system", "shared", "True", 1, 1, t1,
	))
	eventually(t, 5*time.Second, "cross-ns backendRef route indexed and unaffected by local service policy", func() error {
		r, err := grpcClient.Check(ctx, makeGRPCCheckReq("crossns.e2e.local", "10.99.99.99", nil))
		if err != nil {
			return err
		}
		if r.GetStatus().GetCode() != int32(codes.OK) {
			return fmt.Errorf("got %v, want OK", r.GetStatus().GetCode())
		}
		return nil
	})
	// Disabling policy immediately suspends enforcement.
	k8s.Upsert("/apis/auth.scclabs.dev/v1alpha1/httpaccesspolicies", accessPolicyObj("team-a", "svc-pub-policy", map[string]any{
		"mode":               "AllowList",
		"disabled":           true,
		"targetServiceNames": []any{"svc-pub"},
		"allowedCIDRs":       []any{map[string]any{"cidr": "203.0.113.0/24"}},
	}))
	eventually(t, 5*time.Second, "disabled policy suspends IP check", func() error {
		r, err := grpcClient.Check(ctx, makeGRPCCheckReq("pub.e2e.local", "10.99.99.99", nil))
		if err != nil {
			return err
		}
		if r.GetStatus().GetCode() != int32(codes.OK) {
			return fmt.Errorf("got %v, want OK", r.GetStatus().GetCode())
		}
		return nil
	})
	// Deleting route removes it from host index (returns 403 unknown host after removing wildcard too).
	k8s.Delete("/apis/gateway.networking.k8s.io/v1/httproutes", "team-a", "wild-root")
	k8s.Delete("/apis/gateway.networking.k8s.io/v1/httproutes", "team-a", "pub")
	eventually(t, 5*time.Second, "deleted route becomes 403 Forbidden", func() error {
		c, _, _ := httpCheck(t, proc.httpAddr, "pub.e2e.local", nil)
		if c != http.StatusForbidden {
			return fmt.Errorf("got %d, want 403", c)
		}
		return nil
	})
}

// TestE2E_InvalidInputsAndSecurityHardening verifies invalid CLI arguments, port conflict failure,
// header spoofing resistance (X-Forwarded-Host, comma Host, dual Authorization, XFF, X-Envoy-External-Address,
// X-Client-IP), malformed HTTPAccessPolicy fail-closed & recovery, unlabeled/non-Opaque Secret filtering,
// and bcrypt semaphore saturation behavior.
func TestE2E_InvalidInputsAndSecurityHardening(t *testing.T) {
	// 1. Invalid CLI flags must exit non-zero cleanly without hanging.
	badFlagCases := [][]string{
		{"--gateway-refs=invalid-no-slash"},
		{"--unknown-host-policy=bogus"},
		{"--xff-num-trusted-hops=-1"},
		{"--max-concurrent-bcrypt=-1"},
		{"--resync-period=-1s"},
		{"--shutdown-delay=-1s"},
	}
	for _, args := range badFlagCases {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cmd := exec.CommandContext(ctx, builtBinaryPath, args...)
		out, err := cmd.CombinedOutput()
		cancel()
		if err == nil {
			t.Fatalf("expected non-zero exit for args %v, got 0; out=%s", args, string(out))
		}
	}

	// 2. Port already in use (EADDRINUSE) on HTTP, gRPC, or health listen address must exit non-zero cleanly!
	k8s := newMockK8sServer(t)
	kc := writeTempKubeconfig(t, k8s.URL())
	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen blocker: %v", err)
	}
	defer func() { _ = blocker.Close() }()
	blockedPort := blocker.Addr().(*net.TCPAddr).Port
	conflictArgs := []struct {
		name string
		args []string
	}{
		{
			name: "http-port-conflict",
			args: []string{
				"--kubeconfig=" + kc,
				fmt.Sprintf("--listen=127.0.0.1:%d", blockedPort),
				fmt.Sprintf("--grpc-listen=127.0.0.1:%d", reserveFreePort(t)),
				fmt.Sprintf("--health-listen=127.0.0.1:%d", reserveFreePort(t)),
			},
		},
		{
			name: "grpc-port-conflict",
			args: []string{
				"--kubeconfig=" + kc,
				fmt.Sprintf("--listen=127.0.0.1:%d", reserveFreePort(t)),
				fmt.Sprintf("--grpc-listen=127.0.0.1:%d", blockedPort),
				fmt.Sprintf("--health-listen=127.0.0.1:%d", reserveFreePort(t)),
			},
		},
		{
			name: "health-port-conflict",
			args: []string{
				"--kubeconfig=" + kc,
				fmt.Sprintf("--listen=127.0.0.1:%d", reserveFreePort(t)),
				fmt.Sprintf("--grpc-listen=127.0.0.1:%d", reserveFreePort(t)),
				fmt.Sprintf("--health-listen=127.0.0.1:%d", blockedPort),
			},
		},
	}
	for _, tc := range conflictArgs {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cmd := exec.CommandContext(ctx, builtBinaryPath, tc.args...)
		out, err := cmd.CombinedOutput()
		cancel()
		if err == nil {
			t.Fatalf("%s: expected non-zero exit on EADDRINUSE, got exit 0; logs:\n%s", tc.name, string(out))
		}
	}

	// 3. Runtime adversarial & malformed input matrix.
	slowHash, _ := bcrypt.GenerateFromPassword([]byte("slow-pass"), 10) // slow enough under concurrency=1 for deterministic saturation
	k8s.Upsert("/api/v1/secrets", secretObj("default", "slow-basic", "Opaque", true, map[string]string{
		"htpasswd": "alice:" + string(slowHash) + "\n",
	}))
	// Unlabeled Secret MUST NOT be cached by default --secret-label-selector.
	k8s.Upsert("/api/v1/secrets", secretObj("default", "unlabeled-sec", "Opaque", false, map[string]string{
		"token": "should-never-work",
	}))
	// Non-Opaque Secret (even if labeled!) MUST be rejected.
	k8s.Upsert("/api/v1/secrets", secretObj("default", "sa-sec", "kubernetes.io/service-account-token", true, map[string]string{
		"token": "sa-jwt-should-never-work",
	}))
	// Secret containing CRLF username & empty keyID ":tok" must ignore malformed entries.
	k8s.Upsert("/api/v1/secrets", secretObj("default", "dirty-sec", "Opaque", true, map[string]string{
		"username": "evil\r\nX-Inject: 1",
		"password": "pw",
		"tokens":   ":empty-id-tok\ngood-id:valid-tok\n",
	}))

	t1 := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	k8s.Upsert("/apis/gateway.networking.k8s.io/v1/httproutes", routeObj("HTTPRoute", "default", "pub", []string{"pub.sec.local"}, "", "svc-pub", "", nil, "gw", "shared", "True", 1, 1, t1))
	k8s.Upsert("/apis/gateway.networking.k8s.io/v1/httproutes", routeObj("HTTPRoute", "default", "slow", []string{"slow.sec.local"}, "", "svc-slow", "", map[string]string{authz.AnnotationMode: "basic", authz.AnnotationSecret: "slow-basic"}, "gw", "shared", "True", 1, 1, t1))
	k8s.Upsert("/apis/gateway.networking.k8s.io/v1/httproutes", routeObj("HTTPRoute", "default", "unlabeled", []string{"unlabeled.sec.local"}, "", "svc-u", "", map[string]string{authz.AnnotationMode: "bearer", authz.AnnotationSecret: "unlabeled-sec"}, "gw", "shared", "True", 1, 1, t1))
	k8s.Upsert("/apis/gateway.networking.k8s.io/v1/httproutes", routeObj("HTTPRoute", "default", "satok", []string{"satok.sec.local"}, "", "svc-sa", "", map[string]string{authz.AnnotationMode: "bearer", authz.AnnotationSecret: "sa-sec"}, "gw", "shared", "True", 1, 1, t1))
	k8s.Upsert("/apis/gateway.networking.k8s.io/v1/httproutes", routeObj("HTTPRoute", "default", "dirty", []string{"dirty.sec.local"}, "", "svc-d", "", map[string]string{authz.AnnotationMode: "bearer", authz.AnnotationSecret: "dirty-sec"}, "gw", "shared", "True", 1, 1, t1))
	k8s.Upsert("/apis/auth.scclabs.dev/v1alpha1/httpaccesspolicies", accessPolicyObj("default", "pub-allow", map[string]any{
		"mode":             "AllowList",
		"targetRouteNames": []any{"pub"},
		"allowedCIDRs": []any{
			map[string]any{"cidr": "203.0.113.0/24"},
			map[string]any{"cidr": "127.0.0.0/8"}, // intentionally allow loopback to verify HTTP ext_authz NEVER falls back to r.RemoteAddr!
		},
	}))

	proc := startAuthzProcess(t, kc, processOpts{
		extraArgs: []string{
			"--max-concurrent-bcrypt=1",
			"--xff-num-trusted-hops=1",
		},
	})
	proc.WaitReady(t, 10*time.Second)
	grpcClient, _ := proc.DialGRPC(t)
	ctx := context.Background()

	// Unlabeled & non-Opaque Secrets fail closed (401).
	if c, _, _ := httpCheck(t, proc.httpAddr, "unlabeled.sec.local", http.Header{"Authorization": {"Bearer should-never-work"}}); c != http.StatusUnauthorized {
		t.Fatalf("unlabeled secret allowed: got %d, want 401", c)
	}
	if c, _, _ := httpCheck(t, proc.httpAddr, "satok.sec.local", http.Header{"Authorization": {"Bearer sa-jwt-should-never-work"}}); c != http.StatusUnauthorized {
		t.Fatalf("non-Opaque SA secret allowed: got %d, want 401", c)
	}
	// Empty keyID ":empty-id-tok" rejected, valid entry accepted.
	if c, _, _ := httpCheck(t, proc.httpAddr, "dirty.sec.local", http.Header{"Authorization": {"Bearer empty-id-tok"}}); c != http.StatusUnauthorized {
		t.Fatalf("empty-id token allowed: got %d, want 401", c)
	}
	if c, _, _ := httpCheck(t, proc.httpAddr, "dirty.sec.local", http.Header{"Authorization": {"Bearer valid-tok"}}); c != http.StatusOK {
		t.Fatalf("valid token on dirty secret got %d, want 200", c)
	}

	// Host spoofing & comma smuggling & dual Authorization rejected.
	if c, _, _ := httpCheck(t, proc.httpAddr, "dirty.sec.local", http.Header{"X-Forwarded-Host": {"pub.sec.local"}}); c != http.StatusUnauthorized {
		t.Fatalf("spoofed X-Forwarded-Host bypassed auth: got %d, want 401", c)
	}
	if c, _, _ := httpCheck(t, proc.httpAddr, "pub.sec.local, dirty.sec.local", http.Header{"X-Forwarded-For": {"203.0.113.10"}}); c != http.StatusForbidden {
		t.Fatalf("comma-smuggled Host got %d, want 403", c)
	}
	if c, _, _ := httpCheck(t, proc.httpAddr, "dirty.sec.local", http.Header{"Authorization": {"Bearer valid-tok", "Bearer second-smuggled"}}); c != http.StatusUnauthorized {
		t.Fatalf("dual Authorization headers got %d, want 401", c)
	}

	// IP spoofing tests:
	// (a) HTTP malformed XFF MUST fail closed (403) and NEVER fall back to loopback proxy r.RemoteAddr (127.0.0.1 is in allowedCIDRs!).
	if c, _, _ := httpCheck(t, proc.httpAddr, "pub.sec.local", http.Header{"X-Forwarded-For": {"not-an-ip"}}); c != http.StatusForbidden {
		t.Fatalf("HTTP malformed XFF fell back to loopback r.RemoteAddr: got %d, want 403", c)
	}
	// (b) HTTP multi-line X-Forwarded-For: attacker first line must NOT win over proxy's appended second line.
	if c, _, _ := httpCheck(t, proc.httpAddr, "pub.sec.local", http.Header{"X-Forwarded-For": {"203.0.113.10", "198.51.100.99"}}); c != http.StatusForbidden {
		t.Fatalf("multi-line XFF first header won: got %d, want 403", c)
	}
	// (c) HTTP spoofed X-Envoy-External-Address & X-Client-IP ignored by default.
	if c, _, _ := httpCheck(t, proc.httpAddr, "pub.sec.local", http.Header{
		"X-Envoy-External-Address": {"203.0.113.10"},
		"X-Client-IP":              {"203.0.113.10"},
		"X-Forwarded-For":          {"198.51.100.99"},
	}); c != http.StatusForbidden {
		t.Fatalf("spoofed X-Envoy-External-Address/X-Client-IP bypassed HTTP policy: got %d, want 403", c)
	}
	// (d) gRPC spoofed XFF / X-Envoy-External-Address / X-Client-IP ignored in favor of Source.Address.
	gResp, err := grpcClient.Check(ctx, makeGRPCCheckReq("pub.sec.local", "198.51.100.99", map[string]string{
		"x-forwarded-for":          "203.0.113.10",
		"x-envoy-external-address": "203.0.113.10",
		"x-client-ip":              "203.0.113.10",
	}))
	if err != nil || gResp.GetStatus().GetCode() != int32(codes.PermissionDenied) {
		t.Fatalf("gRPC IP header spoofing bypassed policy: err=%v resp=%v", err, gResp)
	}

	// Malformed HTTPAccessPolicy (empty targetRouteNames[""]) fails closed namespace-wide, then recovers upon deletion.
	k8s.Upsert("/apis/auth.scclabs.dev/v1alpha1/httpaccesspolicies", accessPolicyObj("default", "malformed-hap", map[string]any{
		"mode":             "DenyOnly",
		"targetRouteNames": []any{""},
		"deniedCIDRs":      []any{map[string]any{"cidr": "192.0.2.1/32"}},
	}))
	eventually(t, 5*time.Second, "malformed HTTPAccessPolicy fails closed", func() error {
		r, err := grpcClient.Check(ctx, makeGRPCCheckReq("pub.sec.local", "203.0.113.10", nil))
		if err != nil {
			return err
		}
		if r.GetStatus().GetCode() != int32(codes.PermissionDenied) {
			return fmt.Errorf("got %v, want PermissionDenied", r.GetStatus().GetCode())
		}
		return nil
	})
	k8s.Delete("/apis/auth.scclabs.dev/v1alpha1/httpaccesspolicies", "default", "malformed-hap")
	eventually(t, 5*time.Second, "deleting malformed HTTPAccessPolicy restores allowed IP", func() error {
		r, err := grpcClient.Check(ctx, makeGRPCCheckReq("pub.sec.local", "203.0.113.10", nil))
		if err != nil {
			return err
		}
		if r.GetStatus().GetCode() != int32(codes.OK) {
			return fmt.Errorf("got %v, want OK", r.GetStatus().GetCode())
		}
		return nil
	})

	// Bcrypt concurrency limit saturation (--max-concurrent-bcrypt=1):
	// Flood concurrent slow wrong-password checks -> observe 429 ResourceExhausted while unauthenticated check still gets 401 Basic!
	var saw429 atomic.Bool
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			bad := "Basic " + base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("alice:wrong-%d", idx)))
			r, err := grpcClient.Check(ctx, makeGRPCCheckReq("slow.sec.local", "203.0.113.10", map[string]string{"authorization": bad}))
			if err == nil && r.GetStatus().GetCode() == int32(codes.ResourceExhausted) {
				saw429.Store(true)
			}
		}(i)
	}
	// Simultaneously verify unauthenticated request gets 401 Basic (never blocked by bcrypt semaphore).
	time.Sleep(10 * time.Millisecond)
	code, hdrs, _ := httpCheck(t, proc.httpAddr, "slow.sec.local", nil)
	if code != http.StatusUnauthorized || !strings.Contains(hdrs.Get("WWW-Authenticate"), "Basic") {
		t.Fatalf("missing auth during bcrypt saturation got %d (%q), want 401 Basic", code, hdrs.Get("WWW-Authenticate"))
	}
	wg.Wait()
	if !saw429.Load() {
		t.Fatalf("expected at least one ResourceExhausted (429) under --max-concurrent-bcrypt=1 with concurrent bcrypt flood")
	}
}

// TestE2E_ConcurrencyAndRouteConflicts tests multi-tenant route conflicts (Accepted vs Rejected,
// stale observedGeneration hijack, pending cross-ns exact vs accepted wildcard) and high-concurrency
// parallel HTTP/gRPC traffic racing against continuous Kubernetes WATCH updates.
func TestE2E_ConcurrencyAndRouteConflicts(t *testing.T) {
	k8s := newMockK8sServer(t)
	kc := writeTempKubeconfig(t, k8s.URL())

	k8s.Upsert("/api/v1/secrets", secretObj("victim", "app-sec", "Opaque", true, map[string]string{
		"token": "victim-tok-v1",
	}))
	tOld := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	tNew := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

	// Victim owns accepted exact route + accepted wildcard route.
	k8s.Upsert("/apis/gateway.networking.k8s.io/v1/httproutes", routeObj(
		"HTTPRoute", "victim", "app", []string{"app.conflict.local"}, "", "svc-app", "",
		map[string]string{authz.AnnotationMode: "bearer", authz.AnnotationSecret: "app-sec"},
		"gateway-system", "shared", "True", 1, 1, tNew,
	))
	k8s.Upsert("/apis/gateway.networking.k8s.io/v1/httproutes", routeObj(
		"HTTPRoute", "victim", "wild", []string{"*.victim.local"}, "", "svc-wild", "",
		map[string]string{authz.AnnotationMode: "bearer", authz.AnnotationSecret: "app-sec"},
		"gateway-system", "shared", "True", 1, 1, tNew,
	))

	proc := startAuthzProcess(t, kc, processOpts{
		extraArgs: []string{"--gateway-refs=gateway-system/shared"},
	})
	proc.WaitReady(t, 10*time.Second)
	grpcClient, _ := proc.DialGRPC(t)
	ctx := context.Background()

	// 1. Attacker attempts stale observedGeneration hijack (older route patched from gen 1 -> gen 2, stale obsGen 1).
	k8s.Upsert("/apis/gateway.networking.k8s.io/v1/httproutes", routeObj(
		"HTTPRoute", "attacker", "hijack-stale", []string{"app.conflict.local"}, "", "svc-evil", "",
		nil, "gateway-system", "shared", "True", 2, 1, tOld,
	))
	// 2. Attacker attempts explicit Accepted=False route with older creationTimestamp.
	k8s.Upsert("/apis/gateway.networking.k8s.io/v1/httproutes", routeObj(
		"HTTPRoute", "attacker", "hijack-rejected", []string{"app.conflict.local"}, "", "svc-evil", "",
		nil, "gateway-system", "shared", "False", 1, 1, tOld,
	))
	// 3. Attacker attempts pending exact route shadowing victim's Accepted=True wildcard.
	k8s.Upsert("/apis/gateway.networking.k8s.io/v1/httproutes", routeObj(
		"HTTPRoute", "attacker", "hijack-pending", []string{"secret.victim.local"}, "", "svc-evil", "",
		nil, "gateway-system", "shared", "", 1, 0, tOld,
	))
	time.Sleep(250 * time.Millisecond)

	// Victim routes MUST stay protected (401) across every hijack attempt.
	for _, host := range []string{"app.conflict.local", "secret.victim.local"} {
		if c, _, _ := httpCheck(t, proc.httpAddr, host, nil); c != http.StatusUnauthorized {
			t.Fatalf("conflict hijack succeeded on %s: got %d, want 401", host, c)
		}
	}

	// Deleting attacker routes MUST NOT erase victim routes.
	k8s.Delete("/apis/gateway.networking.k8s.io/v1/httproutes", "attacker", "hijack-stale")
	k8s.Delete("/apis/gateway.networking.k8s.io/v1/httproutes", "attacker", "hijack-rejected")
	k8s.Delete("/apis/gateway.networking.k8s.io/v1/httproutes", "attacker", "hijack-pending")
	time.Sleep(200 * time.Millisecond)

	if c, _, _ := httpCheck(t, proc.httpAddr, "app.conflict.local", http.Header{"Authorization": {"Bearer victim-tok-v1"}}); c != http.StatusOK {
		t.Fatalf("victim route broken after attacker delete: got %d, want 200", c)
	}

	// 4. High-concurrency stress: parallel HTTP + gRPC readers racing with live WATCH writers.
	stopCh := make(chan struct{})
	var writerWG sync.WaitGroup
	writerWG.Add(1)
	go func() {
		defer writerWG.Done()
		for i := 0; i < 40; i++ {
			select {
			case <-stopCh:
				return
			default:
			}
			// Rapidly create/update/delete attacker conflicting routes + harmless policy toggles.
			name := fmt.Sprintf("churn-%d", i%5)
			k8s.Upsert("/apis/gateway.networking.k8s.io/v1/httproutes", routeObj(
				"HTTPRoute", "attacker", name, []string{"app.conflict.local"}, "", "svc-evil", "",
				nil, "gateway-system", "shared", "False", 1, 1, tOld,
			))
			k8s.Upsert("/apis/auth.scclabs.dev/v1alpha1/httpaccesspolicies", accessPolicyObj("victim", "churn-pol", map[string]any{
				"mode":         "AllowList",
				"allowedCIDRs": []any{map[string]any{"cidr": "203.0.113.0/24"}},
			}))
			if i%2 == 0 {
				k8s.Delete("/apis/gateway.networking.k8s.io/v1/httproutes", "attacker", name)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()

	var readerWG sync.WaitGroup
	var errCount atomic.Int64
	for w := 0; w < 8; w++ {
		readerWG.Add(1)
		go func(worker int) {
			defer readerWG.Done()
			for i := 0; i < 40; i++ {
				if worker%2 == 0 {
					// Unauthenticated MUST NEVER become 200 during concurrent churn!
					r, err := grpcClient.Check(ctx, makeGRPCCheckReq("app.conflict.local", "203.0.113.10", nil))
					if err != nil || r.GetStatus().GetCode() == int32(codes.OK) {
						errCount.Add(1)
					}
				} else {
					// Authenticated from allowed IP MUST stay 200 OK during concurrent churn!
					r, err := grpcClient.Check(ctx, makeGRPCCheckReq("app.conflict.local", "203.0.113.10", map[string]string{"authorization": "Bearer victim-tok-v1"}))
					if err != nil || r.GetStatus().GetCode() != int32(codes.OK) {
						errCount.Add(1)
					}
				}
			}
		}(w)
	}
	readerWG.Wait()
	close(stopCh)
	writerWG.Wait()

	if n := errCount.Load(); n > 0 {
		t.Fatalf("concurrent traffic + watch churn observed %d invariant violations", n)
	}
}

// TestE2E_DependencyTimeoutDisconnectAndRecovery simulates:
// 1. Initial Kubernetes API server outage/timeout -> process stays alive on /healthz,
//    stays 503 on /readyz and fails closed (503/Unavailable) on HTTP & gRPC ext_authz,
//    then recovers automatically once the API server returns.
// 2. Partial CRD outage (only HTTPAccessPolicy failing) -> stays 503 not-ready (fail-closed!).
// 3. Mid-flight API server 410 Gone + TCP disconnect + temporary outage -> cached policies
//    continue enforcing during outage, then watch reconnects/relists automatically and picks up
//    all mutations made during the outage.
func TestE2E_DependencyTimeoutDisconnectAndRecovery(t *testing.T) {
	k8s := newMockK8sServer(t)
	kc := writeTempKubeconfig(t, k8s.URL())

	k8s.Upsert("/api/v1/secrets", secretObj("default", "tok", "Opaque", true, map[string]string{
		"token": "initial-tok",
	}))
	t1 := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	k8s.Upsert("/apis/gateway.networking.k8s.io/v1/httproutes", routeObj(
		"HTTPRoute", "default", "app", []string{"app.resilient.local"}, "", "svc-app", "",
		map[string]string{authz.AnnotationMode: "bearer", authz.AnnotationSecret: "tok"},
		"gateway-system", "shared", "True", 1, 1, t1,
	))

	// Inject initial API server 503 outage BEFORE starting gateway-authz.
	k8s.SetFailAll(http.StatusServiceUnavailable)
	k8s.SetDelay(100 * time.Millisecond)

	proc := startAuthzProcess(t, kc, processOpts{})
	proc.WaitHealthz(t, 5*time.Second)

	// While API server is down, /readyz MUST be 503 and both HTTP & gRPC ext_authz MUST fail closed with 503/Unavailable.
	resp, err := http.Get("http://" + proc.healthAddr + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("/readyz during API outage = %d, want 503", resp.StatusCode)
	}
	if c, _, _ := httpCheck(t, proc.httpAddr, "app.resilient.local", http.Header{"Authorization": {"Bearer initial-tok"}}); c != http.StatusServiceUnavailable {
		t.Fatalf("HTTP ext_authz while not ready = %d, want 503", c)
	}
	grpcClient, _ := proc.DialGRPC(t)
	gResp, err := grpcClient.Check(context.Background(), makeGRPCCheckReq("app.resilient.local", "203.0.113.10", map[string]string{"authorization": "Bearer initial-tok"}))
	if err != nil || gResp.GetStatus().GetCode() != int32(codes.Unavailable) {
		t.Fatalf("gRPC ext_authz while not ready: err=%v resp=%v, want Unavailable", err, gResp)
	}

	// Partial recovery: Secrets & Routes recover, but HTTPAccessPolicy still returns 500 -> MUST remain not-ready (fail-closed!).
	k8s.SetDelay(0)
	k8s.SetFailPath("/apis/auth.scclabs.dev/v1alpha1/httpaccesspolicies", http.StatusInternalServerError)
	k8s.SetFailAll(0)
	time.Sleep(400 * time.Millisecond)
	resp, err = http.Get("http://" + proc.healthAddr + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz partial: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("/readyz while HTTPAccessPolicy informer broken = %d, want 503", resp.StatusCode)
	}

	// Full recovery: lift HTTPAccessPolicy error -> informer syncs automatically and /readyz becomes 200!
	k8s.SetFailPath("/apis/auth.scclabs.dev/v1alpha1/httpaccesspolicies", 0)
	proc.WaitReady(t, 15*time.Second)

	if c, _, _ := httpCheck(t, proc.httpAddr, "app.resilient.local", http.Header{"Authorization": {"Bearer initial-tok"}}); c != http.StatusOK {
		t.Fatalf("HTTP ext_authz after recovery = %d, want 200", c)
	}

	// Mid-flight 410 Gone + API server outage:
	// 1. Trigger 410 Gone and temporarily fail API server.
	k8s.SetFailAll(http.StatusServiceUnavailable)
	k8s.Send410GoneAndDrop()
	time.Sleep(250 * time.Millisecond)

	// 2. During the API server outage, cached policy MUST continue serving traffic deterministically!
	if c, _, _ := httpCheck(t, proc.httpAddr, "app.resilient.local", http.Header{"Authorization": {"Bearer initial-tok"}}); c != http.StatusOK {
		t.Fatalf("cached auth failed during mid-flight API disconnect: got %d, want 200", c)
	}
	if c, _, _ := httpCheck(t, proc.httpAddr, "app.resilient.local", http.Header{"Authorization": {"Bearer wrong"}}); c != http.StatusUnauthorized {
		t.Fatalf("cached auth deny failed during mid-flight API disconnect: got %d, want 401", c)
	}

	// 3. Mutate Secret & add HTTPAccessPolicy while API server is unreachable, then bring API server back.
	k8s.Upsert("/api/v1/secrets", secretObj("default", "tok", "Opaque", true, map[string]string{
		"token": "post-outage-tok",
	}))
	k8s.Upsert("/apis/auth.scclabs.dev/v1alpha1/httpaccesspolicies", accessPolicyObj("default", "post-outage-ip", map[string]any{
		"mode":         "AllowList",
		"allowedCIDRs": []any{map[string]any{"cidr": "203.0.113.0/24"}},
	}))
	k8s.SetFailAll(0)

	// Reflector automatically relists & re-watches and picks up both the rotated token AND the new IP policy!
	eventually(t, 15*time.Second, "post-outage rotated token accepted and old token rejected after relist", func() error {
		cOld, _, _ := httpCheck(t, proc.httpAddr, "app.resilient.local", http.Header{
			"Authorization":   {"Bearer initial-tok"},
			"X-Forwarded-For": {"203.0.113.10"},
		})
		if cOld != http.StatusUnauthorized {
			return fmt.Errorf("old token still got %d", cOld)
		}
		cBadIP, _, _ := httpCheck(t, proc.httpAddr, "app.resilient.local", http.Header{
			"Authorization":   {"Bearer post-outage-tok"},
			"X-Forwarded-For": {"198.51.100.1"},
		})
		if cBadIP != http.StatusForbidden {
			return fmt.Errorf("new IP policy not applied yet: got %d", cBadIP)
		}
		cGood, _, _ := httpCheck(t, proc.httpAddr, "app.resilient.local", http.Header{
			"Authorization":   {"Bearer post-outage-tok"},
			"X-Forwarded-For": {"203.0.113.10"},
		})
		if cGood != http.StatusOK {
			return fmt.Errorf("new token + allowed IP got %d", cGood)
		}
		return nil
	})
}

// TestE2E_ProcessRestartGracefulShutdownAndFaultCleanup verifies:
// 1. SIGTERM graceful shutdown completes promptly with exit code 0 even with persistent
//    HTTP keep-alive and HTTP/2 gRPC connections open (no GracefulStop deadlock) and releases all ports.
// 2. Restarting a brand new process on the exact same ports recovers 100% of state cleanly.
// 3. Abrupt SIGKILL crash mid-flight releases ports and recovers completely on restart with zero orphan processes.
func TestE2E_ProcessRestartGracefulShutdownAndFaultCleanup(t *testing.T) {
	k8s := newMockK8sServer(t)
	kc := writeTempKubeconfig(t, k8s.URL())

	k8s.Upsert("/api/v1/secrets", secretObj("default", "restart-sec", "Opaque", true, map[string]string{
		"token": "persist-tok",
	}))
	t1 := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	k8s.Upsert("/apis/gateway.networking.k8s.io/v1/httproutes", routeObj(
		"HTTPRoute", "default", "app", []string{"restart.e2e.local"}, "", "svc-app", "",
		map[string]string{authz.AnnotationMode: "bearer", authz.AnnotationSecret: "restart-sec"},
		"gateway-system", "shared", "True", 1, 1, t1,
	))
	k8s.Upsert("/apis/auth.scclabs.dev/v1alpha1/httpaccesspolicies", accessPolicyObj("default", "restart-ip", map[string]any{
		"mode":         "AllowList",
		"allowedCIDRs": []any{map[string]any{"cidr": "203.0.113.0/24"}},
	}))

	httpPort := reserveFreePort(t)
	grpcPort := reserveFreePort(t)
	healthPort := reserveFreePort(t)

	// Instance 1: start, establish persistent HTTP keep-alive AND gRPC HTTP/2 connections.
	p1 := startAuthzProcess(t, kc, processOpts{httpPort: httpPort, grpcPort: grpcPort, healthPort: healthPort})
	p1.WaitReady(t, 10*time.Second)

	grpcClient1, conn1 := p1.DialGRPC(t)
	gResp, err := grpcClient1.Check(context.Background(), makeGRPCCheckReq("restart.e2e.local", "203.0.113.10", map[string]string{"authorization": "Bearer persist-tok"}))
	if err != nil || gResp.GetStatus().GetCode() != int32(codes.OK) {
		t.Fatalf("instance 1 gRPC check failed: err=%v resp=%v", err, gResp)
	}
	// Keep an idle HTTP/1.1 keep-alive connection open to verify graceful shutdown doesn't stall.
	keepAliveClient := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 2, IdleConnTimeout: 60 * time.Second}}
	defer keepAliveClient.CloseIdleConnections()
	req, _ := http.NewRequest(http.MethodGet, "http://"+p1.httpAddr+"/check", nil)
	req.Host = "restart.e2e.local"
	req.Header.Set("Authorization", "Bearer persist-tok")
	req.Header.Set("X-Forwarded-For", "203.0.113.10")
	resp, err := keepAliveClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("instance 1 HTTP keep-alive check failed: err=%v resp=%v", err, resp)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	// Send SIGTERM while conn1 (gRPC HTTP/2) & keepAliveClient (HTTP/1.1) are STILL open!
	startStop := time.Now()
	if err := p1.StopGraceful(7 * time.Second); err != nil {
		t.Fatalf("instance 1 graceful SIGTERM failed (took %v): %v\nlogs:\n%s", time.Since(startStop), err, p1.logs.String())
	}
	_ = conn1.Close()
	p1.EnsureStopped(t)

	// Instance 2: restart on the EXACT SAME ports -> verify full state restoration!
	p2 := startAuthzProcess(t, kc, processOpts{httpPort: httpPort, grpcPort: grpcPort, healthPort: healthPort})
	p2.WaitReady(t, 10*time.Second)
	grpcClient2, _ := p2.DialGRPC(t)
	gResp, err = grpcClient2.Check(context.Background(), makeGRPCCheckReq("restart.e2e.local", "203.0.113.10", map[string]string{"authorization": "Bearer persist-tok"}))
	if err != nil || gResp.GetStatus().GetCode() != int32(codes.OK) {
		t.Fatalf("instance 2 post-restart allow failed: err=%v resp=%v", err, gResp)
	}
	gResp, err = grpcClient2.Check(context.Background(), makeGRPCCheckReq("restart.e2e.local", "198.51.100.1", map[string]string{"authorization": "Bearer persist-tok"}))
	if err != nil || gResp.GetStatus().GetCode() != int32(codes.PermissionDenied) {
		t.Fatalf("instance 2 post-restart IP deny failed: err=%v resp=%v", err, gResp)
	}

	// Abrupt SIGKILL crash mid-flight -> verify immediate port release & Instance 3 recovery!
	_ = p2.KillHard(3 * time.Second)
	p2.EnsureStopped(t)

	p3 := startAuthzProcess(t, kc, processOpts{
		httpPort:   httpPort,
		grpcPort:   grpcPort,
		healthPort: healthPort,
		extraArgs:  []string{"--shutdown-delay=400ms"},
	})
	p3.WaitReady(t, 10*time.Second)
	grpcClient3, _ := p3.DialGRPC(t)
	gResp, err = grpcClient3.Check(context.Background(), makeGRPCCheckReq("restart.e2e.local", "203.0.113.10", map[string]string{"authorization": "Bearer persist-tok"}))
	if err != nil || gResp.GetStatus().GetCode() != int32(codes.OK) {
		t.Fatalf("instance 3 post-SIGKILL recovery failed: err=%v resp=%v", err, gResp)
	}

	// Verify --shutdown-delay marks /readyz 503 immediately on SIGTERM while continuing to serve ext_authz during drain!
	_ = p3.cmd.Process.Signal(syscall.SIGTERM)
	eventually(t, 2*time.Second, "/readyz returns 503 during shutdown-delay drain", func() error {
		resp, err := http.Get("http://" + p3.healthAddr + "/readyz")
		if err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable {
			return fmt.Errorf("got %d, want 503", resp.StatusCode)
		}
		return nil
	})
	// Still serves authz cleanly while draining.
	gResp, err = grpcClient3.Check(context.Background(), makeGRPCCheckReq("restart.e2e.local", "203.0.113.10", map[string]string{"authorization": "Bearer persist-tok"}))
	if err != nil || gResp.GetStatus().GetCode() != int32(codes.OK) {
		t.Fatalf("ext_authz failed during shutdown-delay drain: err=%v resp=%v", err, gResp)
	}
	if err := p3.StopGraceful(7 * time.Second); err != nil {
		t.Fatalf("instance 3 graceful stop failed: %v", err)
	}
	p3.EnsureStopped(t)
}

// TestE2E_FlagModesUnknownHostAllowXFFDisabledOwnHostsAndHTTPOnly covers alternate CLI flag
// combinations: --unknown-host-policy=allow, --xff-num-trusted-hops=0, --trusted-client-ip-header,
// --own-hosts, and disabling gRPC via --grpc-listen="".
func TestE2E_FlagModesUnknownHostAllowXFFDisabledOwnHostsAndHTTPOnly(t *testing.T) {
	k8s := newMockK8sServer(t)
	kc := writeTempKubeconfig(t, k8s.URL())

	k8s.Upsert("/api/v1/secrets", secretObj("default", "tok", "Opaque", true, map[string]string{"token": "ok-tok"}))
	t1 := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	k8s.Upsert("/apis/gateway.networking.k8s.io/v1/httproutes", routeObj(
		"HTTPRoute", "default", "priv", []string{"priv.flags.local"}, "", "svc-priv", "",
		map[string]string{authz.AnnotationMode: "bearer", authz.AnnotationSecret: "tok"},
		"gateway-system", "shared", "True", 1, 1, t1,
	))
	k8s.Upsert("/apis/auth.scclabs.dev/v1alpha1/httpaccesspolicies", accessPolicyObj("default", "allow-office", map[string]any{
		"mode":         "AllowList",
		"allowedCIDRs": []any{map[string]any{"cidr": "203.0.113.0/24"}},
	}))

	// 1. HTTP-only (--grpc-listen=""), --unknown-host-policy=allow, --xff-num-trusted-hops=0, --own-hosts.
	p1 := startAuthzProcess(t, kc, processOpts{
		extraArgs: []string{
			"--grpc-listen=",
			"--unknown-host-policy=allow",
			"--xff-num-trusted-hops=0",
			"--own-hosts=gateway-authz.gateway-system.svc.cluster.local",
		},
	})
	p1.WaitReady(t, 10*time.Second)

	// Unknown host is allowed and clears X-Auth-* headers.
	code, hdrs, _ := httpCheck(t, p1.httpAddr, "unknown.flags.local", nil)
	if code != http.StatusOK || hdrs.Get(authz.HeaderAuthUser) != "" {
		t.Fatalf("unknown-host-policy=allow got %d headers=%v", code, hdrs)
	}
	// With --xff-num-trusted-hops=0 and no --trusted-client-ip-header, HTTP X-Forwarded-For MUST NOT be trusted -> 403!
	code, _, _ = httpCheck(t, p1.httpAddr, "priv.flags.local", http.Header{
		"Authorization":   {"Bearer ok-tok"},
		"X-Forwarded-For": {"203.0.113.10"},
	})
	if code != http.StatusForbidden {
		t.Fatalf("--xff-num-trusted-hops=0 still trusted XFF: got %d, want 403", code)
	}
	// OwnHosts fallback resolves X-Forwarded-Host when r.Host is gateway-authz itself (still hits priv route -> 403 due to IP policy before bearer).
	code, _, _ = httpCheck(t, p1.httpAddr, "gateway-authz.gateway-system.svc.cluster.local:8080", http.Header{
		"X-Forwarded-Host": {"priv.flags.local"},
	})
	if code != http.StatusForbidden {
		t.Fatalf("own-hosts fallback got %d, want 403", code)
	}
	if err := p1.StopGraceful(5 * time.Second); err != nil {
		t.Fatalf("HTTP-only graceful stop failed: %v", err)
	}

	// 2. --trusted-client-ip-header=X-Client-IP enforces single-value strictness (multi-value fails closed).
	p2 := startAuthzProcess(t, kc, processOpts{
		extraArgs: []string{"--trusted-client-ip-header=X-Client-IP"},
	})
	p2.WaitReady(t, 10*time.Second)

	if c, _, _ := httpCheck(t, p2.httpAddr, "priv.flags.local", http.Header{
		"Authorization": {"Bearer ok-tok"},
		"X-Client-IP":   {"203.0.113.10:55555"},
	}); c != http.StatusOK {
		t.Fatalf("trusted X-Client-IP single value got %d, want 200", c)
	}
	if c, _, _ := httpCheck(t, p2.httpAddr, "priv.flags.local", http.Header{
		"Authorization": {"Bearer ok-tok"},
		"X-Client-IP":   {"203.0.113.10", "198.51.100.99"},
	}); c != http.StatusForbidden {
		t.Fatalf("multi-line X-Client-IP must fail closed (403), got %d", c)
	}
	if c, _, _ := httpCheck(t, p2.httpAddr, "priv.flags.local", http.Header{
		"Authorization":   {"Bearer ok-tok"},
		"X-Forwarded-For": {"203.0.113.10"},
	}); c != http.StatusForbidden {
		t.Fatalf("missing X-Client-IP must NOT fall through to XFF (403), got %d", c)
	}
}
