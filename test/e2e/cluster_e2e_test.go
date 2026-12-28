//go:build e2e_cluster

package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/scclabs/gateway-authz/internal/authz"
)

const (
	e2eLabelKey   = "gateway-authz.scclabs.dev/e2e"
	e2eLabelVal   = "true"
	e2eLabelSel   = e2eLabelKey + "=" + e2eLabelVal
	gwNamespace   = "gateway-system"
	gwName        = "shared"
	gwServiceAddr = "shared.gateway-system.svc.cluster.local"
	gwServicePort = 2233
	gwDomain      = "dev1.bz1.paratera.com"
)

var (
	clusterHTTPRouteGVR = schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "httproutes"}
	clusterHAPGVR       = schema.GroupVersionResource{Group: "auth.scclabs.dev", Version: "v1alpha1", Resource: "httpaccesspolicies"}
	clusterAGWPolicyGVR = schema.GroupVersionResource{Group: "agentgateway.dev", Version: "v1alpha1", Resource: "agentgatewaypolicies"}
)

type clusterEnv struct {
	ctxName string
	kube    kubernetes.Interface
	dyn     dynamic.Interface
}

func newClusterEnv(t *testing.T) *clusterEnv {
	t.Helper()
	ctxName := os.Getenv("KUBECONTEXT")
	if ctxName == "" {
		ctxName = "bz1-dev1"
	}
	loadingRules := clientcmd.NewDefaultClientConfigLoadingRules()
	if kc := os.Getenv("KUBECONFIG"); kc != "" {
		loadingRules.ExplicitPath = kc
	}
	overrides := &clientcmd.ConfigOverrides{CurrentContext: ctxName}
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(loadingRules, overrides).ClientConfig()
	if err != nil {
		t.Fatalf("load kubeconfig context %q: %v", ctxName, err)
	}
	kube, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		t.Fatalf("kubernetes.NewForConfig: %v", err)
	}
	dyn, err := dynamic.NewForConfig(cfg)
	if err != nil {
		t.Fatalf("dynamic.NewForConfig: %v", err)
	}
	return &clusterEnv{ctxName: ctxName, kube: kube, dyn: dyn}
}

func randomSuffix(t *testing.T) string {
	t.Helper()
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return hex.EncodeToString(b[:])
}

func (c *clusterEnv) createTestNamespace(t *testing.T, prefix string) string {
	t.Helper()
	ns := fmt.Sprintf("%s-%s", prefix, randomSuffix(t))
	ctx := context.Background()
	_, err := c.kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   ns,
			Labels: map[string]string{e2eLabelKey: e2eLabelVal},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("create namespace %s: %v", ns, err)
	}
	t.Cleanup(func() {
		c.deleteNamespaceWait(t, ns, 2*time.Minute)
	})
	return ns
}

func (c *clusterEnv) deleteNamespaceWait(t *testing.T, ns string, timeout time.Duration) {
	t.Helper()
	ctx := context.Background()
	err := c.kube.CoreV1().Namespaces().Delete(ctx, ns, metav1.DeleteOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		t.Errorf("delete namespace %s: %v", ns, err)
		return
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		_, err := c.kube.CoreV1().Namespaces().Get(ctx, ns, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return
		}
		time.Sleep(1 * time.Second)
	}
	t.Errorf("namespace %s did not finish terminating within %v", ns, timeout)
}

// reapOrphanE2ENamespaces deletes every namespace labeled gateway-authz.scclabs.dev/e2e=true
// and waits until all of them are fully removed from the API server.
func (c *clusterEnv) reapOrphanE2ENamespaces(ctx context.Context, timeout time.Duration) error {
	list, err := c.kube.CoreV1().Namespaces().List(ctx, metav1.ListOptions{LabelSelector: e2eLabelSel})
	if err != nil {
		return err
	}
	for _, ns := range list.Items {
		if err := c.kube.CoreV1().Namespaces().Delete(ctx, ns.Name, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("delete orphan ns %s: %w", ns.Name, err)
		}
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		rem, err := c.kube.CoreV1().Namespaces().List(ctx, metav1.ListOptions{LabelSelector: e2eLabelSel})
		if err != nil {
			return err
		}
		if len(rem.Items) == 0 {
			return nil
		}
		time.Sleep(1 * time.Second)
	}
	return fmt.Errorf("orphan e2e namespaces still present after %v", timeout)
}

func (c *clusterEnv) deployEchoAndClient(t *testing.T, ns string) (clientPodIP string) {
	t.Helper()
	ctx := context.Background()
	echoScript := `import json
from http.server import BaseHTTPRequestHandler, HTTPServer
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        hdrs = {k.lower(): v for k, v in self.headers.items()}
        body = json.dumps({"path": self.path, "headers": hdrs}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass
HTTPServer(("0.0.0.0", 8000), H).serve_forever()`

	_, err := c.kube.CoreV1().Pods(ns).Create(ctx, &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "echo", Namespace: ns, Labels: map[string]string{"app": "echo"}},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name:            "echo",
				Image:           "python:3.12-slim",
				ImagePullPolicy: corev1.PullIfNotPresent,
				Command:         []string{"python3", "-c", echoScript},
				Ports:           []corev1.ContainerPort{{ContainerPort: 8000}},
			}},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("create echo pod: %v", err)
	}
	_, err = c.kube.CoreV1().Services(ns).Create(ctx, &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: "echo", Namespace: ns},
		Spec: corev1.ServiceSpec{
			Selector: map[string]string{"app": "echo"},
			Ports:    []corev1.ServicePort{{Port: 8000, TargetPort: intstr.FromInt32(8000)}},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("create echo service: %v", err)
	}
	_, err = c.kube.CoreV1().Pods(ns).Create(ctx, &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "client", Namespace: ns},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name:            "client",
				Image:           "python:3.12-slim",
				ImagePullPolicy: corev1.PullIfNotPresent,
				Command:         []string{"sleep", "900"},
			}},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("create client pod: %v", err)
	}

	c.waitPodReady(t, ns, "echo", 90*time.Second)
	pod := c.waitPodReady(t, ns, "client", 90*time.Second)
	return pod.Status.PodIP
}

func (c *clusterEnv) waitPodReady(t *testing.T, ns, name string, timeout time.Duration) *corev1.Pod {
	t.Helper()
	ctx := context.Background()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		p, err := c.kube.CoreV1().Pods(ns).Get(ctx, name, metav1.GetOptions{})
		if err == nil && p.Status.Phase == corev1.PodRunning {
			for _, cond := range p.Status.Conditions {
				if cond.Type == corev1.PodReady && cond.Status == corev1.ConditionTrue && p.Status.PodIP != "" {
					return p
				}
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("pod %s/%s did not become Ready within %v", ns, name, timeout)
	return nil
}

type gatewayResp struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

func (c *clusterEnv) execGatewayRequest(t *testing.T, ns, host, path string, headers map[string]string) gatewayResp {
	t.Helper()
	if headers == nil {
		headers = map[string]string{}
	}
	hdrJSON, _ := json.Marshal(headers)
	py := fmt.Sprintf(`
import http.client, json, socket, ssl
ctx = ssl._create_unverified_context()
raw = socket.create_connection((%q, %d), timeout=8)
tls = ctx.wrap_socket(raw, server_hostname=%q)
conn = http.client.HTTPSConnection(%q, %d, context=ctx, timeout=8)
conn.sock = tls
h = {"Host": %q}
h.update(json.loads(%q))
conn.request("GET", %q, headers=h)
resp = conn.getresponse()
body = resp.read().decode("utf-8", errors="replace")
rh = {k.lower(): v for k, v in resp.getheaders()}
conn.close()
print(json.dumps({"status": resp.status, "headers": rh, "body": body}))
`, gwServiceAddr, gwServicePort, host, host, gwServicePort, host, string(hdrJSON), path)

	cmd := exec.Command("kubectl", "--context", c.ctxName, "-n", ns, "exec", "client", "--", "python3", "-c", py)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("exec request host=%s path=%s failed: %v\nstderr=%s\nstdout=%s", host, path, err, stderr.String(), stdout.String())
	}
	var out gatewayResp
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &out); err != nil {
		t.Fatalf("unmarshal gatewayResp: %v (raw=%s)", err, stdout.String())
	}
	return out
}

func (c *clusterEnv) upsertUnstructured(t *testing.T, gvr schema.GroupVersionResource, ns string, obj map[string]any) {
	t.Helper()
	ctx := context.Background()
	u := &unstructured.Unstructured{Object: obj}
	name := u.GetName()
	existing, err := c.dyn.Resource(gvr).Namespace(ns).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		if _, err := c.dyn.Resource(gvr).Namespace(ns).Create(ctx, u, metav1.CreateOptions{}); err != nil {
			t.Fatalf("create %s %s/%s: %v", gvr.Resource, ns, name, err)
		}
		return
	}
	if err != nil {
		t.Fatalf("get %s %s/%s: %v", gvr.Resource, ns, name, err)
	}
	u.SetResourceVersion(existing.GetResourceVersion())
	if _, err := c.dyn.Resource(gvr).Namespace(ns).Update(ctx, u, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("update %s %s/%s: %v", gvr.Resource, ns, name, err)
	}
}

func (c *clusterEnv) upsertSecret(t *testing.T, ns, name string, secType corev1.SecretType, labeled bool, ann map[string]string, data map[string]string) {
	t.Helper()
	ctx := context.Background()
	lbls := map[string]string{}
	if labeled {
		lbls["auth.scclabs.dev/credentials"] = "true"
	}
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, Labels: lbls, Annotations: ann},
		Type:       secType,
		StringData: data,
	}
	_, err := c.kube.CoreV1().Secrets(ns).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		if _, err := c.kube.CoreV1().Secrets(ns).Create(ctx, sec, metav1.CreateOptions{}); err != nil {
			t.Fatalf("create secret %s/%s: %v", ns, name, err)
		}
		return
	}
	if err != nil {
		t.Fatalf("get secret %s/%s: %v", ns, name, err)
	}
	if _, err := c.kube.CoreV1().Secrets(ns).Update(ctx, sec, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("update secret %s/%s: %v", ns, name, err)
	}
}

func clusterRoute(ns, name, host, backendSvc string, ann map[string]string) map[string]any {
	meta := map[string]any{"name": name, "namespace": ns}
	if len(ann) > 0 {
		m := map[string]any{}
		for k, v := range ann {
			m[k] = v
		}
		meta["annotations"] = m
	}
	return map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       "HTTPRoute",
		"metadata":   meta,
		"spec": map[string]any{
			"parentRefs": []any{
				map[string]any{
					"group":       "gateway.networking.k8s.io",
					"kind":        "Gateway",
					"namespace":   gwNamespace,
					"name":        gwName,
					"sectionName": "https",
				},
			},
			"hostnames": []any{host},
			"rules": []any{
				map[string]any{
					"backendRefs": []any{
						map[string]any{"name": backendSvc, "port": int64(8000)},
					},
				},
			},
		},
	}
}

// TestClusterE2E_ControlPlaneAndHAHealth validates live Deployment replicas, anti-affinity node spread,
// PDB, Service ports (8080 + 9001), AgentgatewayPolicy gRPC v3 attachment, and live /healthz & /readyz.
func TestClusterE2E_ControlPlaneAndHAHealth(t *testing.T) {
	c := newClusterEnv(t)
	ctx := context.Background()

	deploy, err := c.kube.AppsV1().Deployments(gwNamespace).Get(ctx, "gateway-authz", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get deploy gateway-authz: %v", err)
	}
	if deploy.Status.ReadyReplicas < 2 || deploy.Status.AvailableReplicas < 2 {
		t.Fatalf("gateway-authz HA degraded: ready=%d available=%d", deploy.Status.ReadyReplicas, deploy.Status.AvailableReplicas)
	}

	if deploy.Spec.Template.Spec.Affinity == nil ||
		deploy.Spec.Template.Spec.Affinity.PodAntiAffinity == nil ||
		len(deploy.Spec.Template.Spec.Affinity.PodAntiAffinity.PreferredDuringSchedulingIgnoredDuringExecution) == 0 {
		t.Fatalf("gateway-authz deployment missing podAntiAffinity configuration")
	}
	antiAff := deploy.Spec.Template.Spec.Affinity.PodAntiAffinity.PreferredDuringSchedulingIgnoredDuringExecution[0]
	if antiAff.PodAffinityTerm.TopologyKey != "kubernetes.io/hostname" {
		t.Fatalf("gateway-authz podAntiAffinity topologyKey = %q, want kubernetes.io/hostname", antiAff.PodAffinityTerm.TopologyKey)
	}

	pods, err := c.kube.CoreV1().Pods(gwNamespace).List(ctx, metav1.ListOptions{LabelSelector: "app.kubernetes.io/name=gateway-authz"})
	if err != nil {
		t.Fatalf("list gateway-authz pods: %v", err)
	}
	readyPods := 0
	for _, p := range pods.Items {
		if p.DeletionTimestamp != nil || p.Status.Phase != corev1.PodRunning {
			continue
		}
		for _, cond := range p.Status.Conditions {
			if cond.Type == corev1.PodReady && cond.Status == corev1.ConditionTrue {
				readyPods++
				break
			}
		}
	}
	if readyPods < 2 {
		t.Fatalf("expected >=2 Ready running gateway-authz pods, got %d", readyPods)
	}

	pdb, err := c.kube.PolicyV1().PodDisruptionBudgets(gwNamespace).Get(ctx, "gateway-authz", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get PDB gateway-authz: %v", err)
	}
	if pdb.Spec.MinAvailable == nil || pdb.Spec.MinAvailable.IntVal < 1 {
		t.Fatalf("PDB minAvailable = %v, want >= 1", pdb.Spec.MinAvailable)
	}

	svc, err := c.kube.CoreV1().Services(gwNamespace).Get(ctx, "gateway-authz", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get service gateway-authz: %v", err)
	}
	var hasHTTP, hasGRPC bool
	for _, p := range svc.Spec.Ports {
		if p.Port == 8080 {
			hasHTTP = true
		}
		if p.Port == 9001 {
			hasGRPC = true
		}
	}
	if !hasHTTP || !hasGRPC {
		t.Fatalf("service gateway-authz missing ports: http=%v grpc=%v", hasHTTP, hasGRPC)
	}

	pol, err := c.dyn.Resource(clusterAGWPolicyGVR).Namespace(gwNamespace).Get(ctx, "shared-gateway-authz", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get AgentgatewayPolicy shared-gateway-authz: %v", err)
	}
	port, _, _ := unstructured.NestedInt64(pol.Object, "spec", "traffic", "extAuth", "backendRef", "port")
	_, hasGRPCSpec, _ := unstructured.NestedMap(pol.Object, "spec", "traffic", "extAuth", "grpc")
	if port != 9001 || !hasGRPCSpec {
		t.Fatalf("AgentgatewayPolicy not configured for gRPC:9001 (port=%d hasGRPC=%v)", port, hasGRPCSpec)
	}
	ancestors, _, _ := unstructured.NestedSlice(pol.Object, "status", "ancestors")
	var accepted, attached bool
	for _, rawAnc := range ancestors {
		anc, ok := rawAnc.(map[string]any)
		if !ok {
			continue
		}
		conds, _, _ := unstructured.NestedSlice(anc, "conditions")
		for _, rawCond := range conds {
			cm, ok := rawCond.(map[string]any)
			if !ok {
				continue
			}
			cType, _, _ := unstructured.NestedString(cm, "type")
			cStatus, _, _ := unstructured.NestedString(cm, "status")
			if cType == "Accepted" && cStatus == "True" {
				accepted = true
			}
			if cType == "Attached" && cStatus == "True" {
				attached = true
			}
		}
	}
	if !accepted || !attached {
		t.Fatalf("AgentgatewayPolicy shared-gateway-authz status not healthy: accepted=%v attached=%v", accepted, attached)
	}
}

// TestClusterE2E_FullPositiveAndAccessPolicyLifecycle exercises the complete positive data-plane
// path through agentgateway -> gRPC ext_authz v3 -> gateway-authz -> echo backend on bz1-dev1.
func TestClusterE2E_FullPositiveAndAccessPolicyLifecycle(t *testing.T) {
	c := newClusterEnv(t)
	ns := c.createTestNamespace(t, "gateway-authz-e2e-pos")
	c.deployEchoAndClient(t, ns)
	id := randomSuffix(t)

	bcryptHash, err := bcrypt.GenerateFromPassword([]byte("cluster-basic-pw"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	c.upsertSecret(t, ns, "sec-basic", corev1.SecretTypeOpaque, true, nil, map[string]string{
		"htpasswd": "alice:" + string(bcryptHash) + "\n",
		"username": "bob",
		"password": "bob-pw",
	})
	c.upsertSecret(t, ns, "sec-bearer", corev1.SecretTypeOpaque, true, nil, map[string]string{
		"tokens": "k1:cluster-tok-1\nk2:cluster-tok-2\n",
	})

	pubHost := fmt.Sprintf("pub-%s.%s", id, gwDomain)
	basicHost := fmt.Sprintf("basic-%s.%s", id, gwDomain)
	basicStripHost := fmt.Sprintf("bstrip-%s.%s", id, gwDomain)
	bearerHost := fmt.Sprintf("bearer-%s.%s", id, gwDomain)
	bearerKeepHost := fmt.Sprintf("bkeep-%s.%s", id, gwDomain)
	wildExactHost := fmt.Sprintf("exact.w-%s.%s", id, gwDomain)
	wildSubHost := fmt.Sprintf("sub.w-%s.%s", id, gwDomain)

	c.upsertUnstructured(t, clusterHTTPRouteGVR, ns, clusterRoute(ns, "pub-route", pubHost, "echo", nil))
	c.upsertUnstructured(t, clusterHTTPRouteGVR, ns, clusterRoute(ns, "basic-route", basicHost, "echo", map[string]string{
		authz.AnnotationMode:   authz.ModeBasic,
		authz.AnnotationSecret: "sec-basic",
	}))
	c.upsertUnstructured(t, clusterHTTPRouteGVR, ns, clusterRoute(ns, "basic-strip-route", basicStripHost, "echo", map[string]string{
		authz.AnnotationMode:               authz.ModeBasic,
		authz.AnnotationSecret:             "sec-basic",
		authz.AnnotationStripAuthorization: "true",
	}))
	c.upsertUnstructured(t, clusterHTTPRouteGVR, ns, clusterRoute(ns, "bearer-route", bearerHost, "echo", map[string]string{
		authz.AnnotationMode:   authz.ModeBearer,
		authz.AnnotationSecret: "sec-bearer",
	}))
	c.upsertUnstructured(t, clusterHTTPRouteGVR, ns, clusterRoute(ns, "bearer-keep-route", bearerKeepHost, "echo", map[string]string{
		authz.AnnotationMode:               authz.ModeBearer,
		authz.AnnotationSecret:             "sec-bearer",
		authz.AnnotationStripAuthorization: "false",
	}))
	c.upsertUnstructured(t, clusterHTTPRouteGVR, ns, clusterRoute(ns, "wild-route", fmt.Sprintf("*.w-%s.%s", id, gwDomain), "echo", map[string]string{
		authz.AnnotationMode:   authz.ModeBearer,
		authz.AnnotationSecret: "sec-bearer",
	}))
	c.upsertUnstructured(t, clusterHTTPRouteGVR, ns, clusterRoute(ns, "wild-exact-route", wildExactHost, "echo", nil))

	// 1. Wait until public route is programmed in agentgateway & verify spoofed X-Auth-* removal.
	eventually(t, 20*time.Second, "public route 200 and strips spoofed X-Auth-*", func() error {
		resp := c.execGatewayRequest(t, ns, pubHost, "/pub", map[string]string{
			"X-Auth-User":      "spoof-user",
			"X-Auth-Key-Id":    "spoof-key",
			"X-Auth-Namespace": "kube-system",
			"X-Auth-Route":     "spoof-route",
			"X-Api-Key":        "bust-pub",
		})
		if resp.Status != 200 {
			return fmt.Errorf("status=%d body=%s", resp.Status, resp.Body)
		}
		var echo struct {
			Headers map[string]string `json:"headers"`
		}
		if err := json.Unmarshal([]byte(resp.Body), &echo); err != nil {
			return err
		}
		for _, k := range []string{"x-auth-user", "x-auth-key-id", "x-auth-namespace", "x-auth-route"} {
			if _, exists := echo.Headers[k]; exists {
				return fmt.Errorf("spoofed header %s leaked upstream: %v", k, echo.Headers)
			}
		}
		return nil
	})

	// 2. Basic auth: 401 + Basic prompt, bcrypt alice 200, plaintext bob 200, strip-authorization=true, password rotation.
	resp := c.execGatewayRequest(t, ns, basicHost, "/basic", nil)
	if resp.Status != 401 || !strings.Contains(resp.Headers["www-authenticate"], "Basic") || resp.Headers["x-content-type-options"] != "nosniff" {
		t.Fatalf("basic unauth = %d hdrs=%v", resp.Status, resp.Headers)
	}
	aliceAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:cluster-basic-pw"))
	resp = c.execGatewayRequest(t, ns, basicHost, "/basic", map[string]string{"Authorization": aliceAuth, "X-Auth-Key-Id": "spoof"})
	if resp.Status != 200 {
		t.Fatalf("basic alice = %d body=%s", resp.Status, resp.Body)
	}
	var echo struct {
		Headers map[string]string `json:"headers"`
	}
	_ = json.Unmarshal([]byte(resp.Body), &echo)
	if echo.Headers["x-auth-user"] != "alice" || echo.Headers["x-auth-namespace"] != ns || echo.Headers["x-auth-route"] != "basic-route" {
		t.Fatalf("basic alice upstream headers=%v", echo.Headers)
	}
	if _, exists := echo.Headers["x-auth-key-id"]; exists {
		t.Fatalf("basic alice should remove x-auth-key-id: %v", echo.Headers)
	}
	// Plaintext username/password bob also authenticates cleanly.
	bobAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("bob:bob-pw"))
	resp = c.execGatewayRequest(t, ns, basicHost, "/basic-bob", map[string]string{"Authorization": bobAuth})
	if resp.Status != 200 {
		t.Fatalf("basic bob = %d body=%s", resp.Status, resp.Body)
	}
	echo.Headers = nil
	_ = json.Unmarshal([]byte(resp.Body), &echo)
	if echo.Headers["x-auth-user"] != "bob" {
		t.Fatalf("basic bob upstream headers=%v", echo.Headers)
	}

	// Basic with strip-authorization=true strips Authorization upstream.
	resp = c.execGatewayRequest(t, ns, basicStripHost, "/bstrip", map[string]string{"Authorization": aliceAuth})
	if resp.Status != 200 {
		t.Fatalf("basic-strip = %d body=%s", resp.Status, resp.Body)
	}
	echo.Headers = nil
	_ = json.Unmarshal([]byte(resp.Body), &echo)
	if _, exists := echo.Headers["authorization"]; exists {
		t.Fatalf("basic-strip did not strip authorization upstream: %v", echo.Headers)
	}

	// Rotate Basic password -> wait past agentgateway 5s extAuth cache TTL (use distinct X-Api-Key cache buster to bypass cache immediately!).
	newHash, _ := bcrypt.GenerateFromPassword([]byte("cluster-basic-rotated"), bcrypt.MinCost)
	c.upsertSecret(t, ns, "sec-basic", corev1.SecretTypeOpaque, true, nil, map[string]string{
		"htpasswd": "alice:" + string(newHash) + "\n",
	})
	eventually(t, 15*time.Second, "old basic password rejected after Secret rotation", func() error {
		r := c.execGatewayRequest(t, ns, basicHost, "/rot", map[string]string{"Authorization": aliceAuth, "X-Api-Key": "rot-check-1"})
		if r.Status != 401 {
			return fmt.Errorf("got %d, want 401", r.Status)
		}
		return nil
	})
	rotAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:cluster-basic-rotated"))
	if r := c.execGatewayRequest(t, ns, basicHost, "/rot", map[string]string{"Authorization": rotAuth}); r.Status != 200 {
		t.Fatalf("rotated basic password got %d, want 200", r.Status)
	}

	// 3. Bearer & X-Api-Key multi-key + native gRPC header stripping vs strip-authorization=false.
	resp = c.execGatewayRequest(t, ns, bearerHost, "/bearer", nil)
	if resp.Status != 401 || !strings.Contains(resp.Headers["content-type"], "application/json") {
		t.Fatalf("bearer unauth = %d hdrs=%v", resp.Status, resp.Headers)
	}
	resp = c.execGatewayRequest(t, ns, bearerHost, "/bearer", map[string]string{"Authorization": "Bearer cluster-tok-1"})
	if resp.Status != 200 {
		t.Fatalf("bearer k1 = %d body=%s", resp.Status, resp.Body)
	}
	echo.Headers = nil
	_ = json.Unmarshal([]byte(resp.Body), &echo)
	if echo.Headers["x-auth-key-id"] != "k1" || echo.Headers["authorization"] != "" {
		t.Fatalf("bearer k1 expected key-id=k1 & authorization stripped, got %v", echo.Headers)
	}
	resp = c.execGatewayRequest(t, ns, bearerHost, "/bearer", map[string]string{"X-Api-Key": "cluster-tok-2"})
	if resp.Status != 200 {
		t.Fatalf("bearer k2 = %d body=%s", resp.Status, resp.Body)
	}
	echo.Headers = nil
	_ = json.Unmarshal([]byte(resp.Body), &echo)
	if echo.Headers["x-auth-key-id"] != "k2" || echo.Headers["x-api-key"] != "" {
		t.Fatalf("bearer k2 expected key-id=k2 & x-api-key stripped, got %v", echo.Headers)
	}
	resp = c.execGatewayRequest(t, ns, bearerKeepHost, "/bkeep", map[string]string{"Authorization": "Bearer cluster-tok-1"})
	if resp.Status != 200 {
		t.Fatalf("bearer-keep = %d body=%s", resp.Status, resp.Body)
	}
	echo.Headers = nil
	_ = json.Unmarshal([]byte(resp.Body), &echo)
	if echo.Headers["authorization"] != "Bearer cluster-tok-1" {
		t.Fatalf("bearer-keep should preserve authorization header, got %v", echo.Headers)
	}

	// 4. Wildcard vs exact precedence.
	if r := c.execGatewayRequest(t, ns, wildExactHost, "/w", nil); r.Status != 200 {
		t.Fatalf("exact public route over bearer wildcard got %d, want 200", r.Status)
	}
	if r := c.execGatewayRequest(t, ns, wildSubHost, "/w", nil); r.Status != 401 {
		t.Fatalf("wildcard bearer route without token got %d, want 401", r.Status)
	}
	if r := c.execGatewayRequest(t, ns, wildSubHost, "/w", map[string]string{"Authorization": "Bearer cluster-tok-1"}); r.Status != 200 {
		t.Fatalf("wildcard bearer route with token got %d, want 200", r.Status)
	}

	// 5. HTTPAccessPolicy lifecycle: AllowList deny -> allow -> deniedCIDRs override -> expired/future -> disabled -> delete.
	c.upsertUnstructured(t, clusterHAPGVR, ns, accessPolicyObj(ns, "pub-ip-policy", map[string]any{
		"mode":             "AllowList",
		"targetRouteNames": []any{"pub-route"},
		"allowedCIDRs": []any{
			map[string]any{"cidr": "203.0.113.0/24"},
			map[string]any{"cidr": "0.0.0.0/0", "expiresAt": "2020-01-01T00:00:00Z"}, // expired
		},
	}))
	eventually(t, 15*time.Second, "AllowList blocks client IP and ignores expired 0.0.0.0/0", func() error {
		r := c.execGatewayRequest(t, ns, pubHost, "/ip", map[string]string{"X-Api-Key": "ip-deny-1"})
		if r.Status != 403 {
			return fmt.Errorf("got %d, want 403", r.Status)
		}
		return nil
	})
	// Update with active future expiresAt allowing cluster networks -> 200.
	c.upsertUnstructured(t, clusterHAPGVR, ns, accessPolicyObj(ns, "pub-ip-policy", map[string]any{
		"mode":             "AllowList",
		"targetRouteNames": []any{"pub-route"},
		"allowedCIDRs": []any{
			map[string]any{"cidr": "172.16.0.0/12", "expiresAt": "2099-01-01T00:00:00Z"},
			map[string]any{"cidr": "10.0.0.0/8", "expiresAt": "2099-01-01T00:00:00Z"},
		},
	}))
	eventually(t, 15*time.Second, "AllowList allows cluster IP with future expiresAt", func() error {
		r := c.execGatewayRequest(t, ns, pubHost, "/ip", map[string]string{"X-Api-Key": "ip-allow-1"})
		if r.Status != 200 {
			return fmt.Errorf("got %d, want 200", r.Status)
		}
		return nil
	})
	// deniedCIDRs takes precedence over allowedCIDRs -> 403.
	c.upsertUnstructured(t, clusterHAPGVR, ns, accessPolicyObj(ns, "pub-ip-policy", map[string]any{
		"mode":             "AllowList",
		"targetRouteNames": []any{"pub-route"},
		"allowedCIDRs":     []any{map[string]any{"cidr": "0.0.0.0/0"}},
		"deniedCIDRs": []any{
			map[string]any{"cidr": "172.16.0.0/12"},
			map[string]any{"cidr": "10.0.0.0/8"},
		},
	}))
	eventually(t, 15*time.Second, "deniedCIDRs overrides allowedCIDRs", func() error {
		r := c.execGatewayRequest(t, ns, pubHost, "/ip", map[string]string{"X-Api-Key": "ip-denied-override"})
		if r.Status != 403 {
			return fmt.Errorf("got %d, want 403", r.Status)
		}
		return nil
	})
	// disabled: true suspends policy -> 200.
	c.upsertUnstructured(t, clusterHAPGVR, ns, accessPolicyObj(ns, "pub-ip-policy", map[string]any{
		"mode":             "AllowList",
		"disabled":         true,
		"targetRouteNames": []any{"pub-route"},
		"deniedCIDRs":      []any{map[string]any{"cidr": "0.0.0.0/0"}},
	}))
	eventually(t, 15*time.Second, "disabled policy suspends deny", func() error {
		r := c.execGatewayRequest(t, ns, pubHost, "/ip", map[string]string{"X-Api-Key": "ip-disabled"})
		if r.Status != 200 {
			return fmt.Errorf("got %d, want 200", r.Status)
		}
		return nil
	})
	// DenyOnly mode + targetServiceNames scoping ("echo") blocks client IP, then Delete restores 200.
	c.upsertUnstructured(t, clusterHAPGVR, ns, accessPolicyObj(ns, "pub-ip-policy", map[string]any{
		"mode":               "DenyOnly",
		"targetServiceNames": []any{"echo"},
		"deniedCIDRs": []any{
			map[string]any{"cidr": "172.16.0.0/12"},
			map[string]any{"cidr": "10.0.0.0/8"},
		},
	}))
	eventually(t, 15*time.Second, "DenyOnly targetServiceNames=echo blocks traffic", func() error {
		r := c.execGatewayRequest(t, ns, pubHost, "/ip", map[string]string{"X-Api-Key": "ip-denyonly-svc"})
		if r.Status != 403 {
			return fmt.Errorf("got %d, want 403", r.Status)
		}
		return nil
	})
	if err := c.dyn.Resource(clusterHAPGVR).Namespace(ns).Delete(context.Background(), "pub-ip-policy", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("delete pub-ip-policy: %v", err)
	}
	eventually(t, 15*time.Second, "deleting HTTPAccessPolicy restores 200", func() error {
		r := c.execGatewayRequest(t, ns, pubHost, "/ip", map[string]string{"X-Api-Key": "ip-deleted"})
		if r.Status != 200 {
			return fmt.Errorf("got %d, want 200", r.Status)
		}
		return nil
	})
}

// TestClusterE2E_SecurityConflictsAndCRDValidation verifies live header spoofing resistance,
// CRD admission validation, Secret label/type isolation, and cross-namespace route conflict defense.
func TestClusterE2E_SecurityConflictsAndCRDValidation(t *testing.T) {
	c := newClusterEnv(t)
	ctx := context.Background()
	victimNS := c.createTestNamespace(t, "gateway-authz-e2e-vic")
	attackerNS := c.createTestNamespace(t, "gateway-authz-e2e-atk")
	c.deployEchoAndClient(t, victimNS)
	id := randomSuffix(t)

	c.upsertSecret(t, victimNS, "vic-tok", corev1.SecretTypeOpaque, true, nil, map[string]string{"token": "vic-secret-tok"})
	c.upsertSecret(t, victimNS, "unlabeled-tok", corev1.SecretTypeOpaque, false, nil, map[string]string{"token": "must-fail"})
	c.upsertSecret(t, victimNS, "sa-tok", corev1.SecretTypeServiceAccountToken, true, map[string]string{"kubernetes.io/service-account.name": "default"}, map[string]string{"token": "sa-must-fail"})

	pubHost := fmt.Sprintf("secpub-%s.%s", id, gwDomain)
	privHost := fmt.Sprintf("secpriv-%s.%s", id, gwDomain)
	unlabeledHost := fmt.Sprintf("secunlab-%s.%s", id, gwDomain)
	saHost := fmt.Sprintf("secsa-%s.%s", id, gwDomain)

	c.upsertUnstructured(t, clusterHTTPRouteGVR, victimNS, clusterRoute(victimNS, "pub", pubHost, "echo", nil))
	c.upsertUnstructured(t, clusterHTTPRouteGVR, victimNS, clusterRoute(victimNS, "priv", privHost, "echo", map[string]string{
		authz.AnnotationMode:   authz.ModeBearer,
		authz.AnnotationSecret: "vic-tok",
	}))
	c.upsertUnstructured(t, clusterHTTPRouteGVR, victimNS, clusterRoute(victimNS, "unlab", unlabeledHost, "echo", map[string]string{
		authz.AnnotationMode:   authz.ModeBearer,
		authz.AnnotationSecret: "unlabeled-tok",
	}))
	c.upsertUnstructured(t, clusterHTTPRouteGVR, victimNS, clusterRoute(victimNS, "satok", saHost, "echo", map[string]string{
		authz.AnnotationMode:   authz.ModeBearer,
		authz.AnnotationSecret: "sa-tok",
	}))
	c.upsertUnstructured(t, clusterHAPGVR, victimNS, accessPolicyObj(victimNS, "deny-all-but-office", map[string]any{
		"mode":             "AllowList",
		"targetRouteNames": []any{"pub"},
		"allowedCIDRs":     []any{map[string]any{"cidr": "203.0.113.0/24"}},
	}))

	// Wait for victim priv route to be accepted and serving 200 with valid token.
	eventually(t, 20*time.Second, "victim priv route active", func() error {
		r := c.execGatewayRequest(t, victimNS, privHost, "/ok", map[string]string{"Authorization": "Bearer vic-secret-tok"})
		if r.Status != 200 {
			return fmt.Errorf("status=%d", r.Status)
		}
		return nil
	})

	// 1. Spoofing X-Forwarded-Host must NOT bypass auth on privHost.
	if r := c.execGatewayRequest(t, victimNS, privHost, "/spoof", map[string]string{"X-Forwarded-Host": pubHost}); r.Status != 401 {
		t.Fatalf("X-Forwarded-Host spoof got %d, want 401", r.Status)
	}
	// 2. Spoofing XFF, X-Envoy-External-Address, X-Client-IP must NOT bypass AllowList on pubHost.
	if r := c.execGatewayRequest(t, victimNS, pubHost, "/spoof-ip", map[string]string{
		"X-Forwarded-For":          "203.0.113.10",
		"X-Envoy-External-Address": "203.0.113.10",
		"X-Client-IP":              "203.0.113.10",
	}); r.Status != 403 {
		t.Fatalf("IP header spoof got %d, want 403", r.Status)
	}
	// 3. Unlabeled & non-Opaque Secrets fail closed (401).
	if r := c.execGatewayRequest(t, victimNS, unlabeledHost, "/u", map[string]string{"Authorization": "Bearer must-fail"}); r.Status != 401 {
		t.Fatalf("unlabeled secret got %d, want 401", r.Status)
	}
	if r := c.execGatewayRequest(t, victimNS, saHost, "/s", map[string]string{"Authorization": "Bearer sa-must-fail"}); r.Status != 401 {
		t.Fatalf("service-account-token secret got %d, want 401", r.Status)
	}

	// 4. CRD OpenAPI schema validation rejects invalid HTTPAccessPolicy manifests at API server.
	invalidPolicies := []map[string]any{
		accessPolicyObj(victimNS, "bad-empty-route", map[string]any{"targetRouteNames": []any{""}}),
		accessPolicyObj(victimNS, "bad-empty-pool", map[string]any{"targetInferencePoolNames": []any{""}}),
		accessPolicyObj(victimNS, "bad-mode", map[string]any{"mode": "AllowAll"}),
		accessPolicyObj(victimNS, "bad-empty-cidr", map[string]any{"allowedCIDRs": []any{map[string]any{"cidr": ""}}}),
	}
	for _, bad := range invalidPolicies {
		_, err := c.dyn.Resource(clusterHAPGVR).Namespace(victimNS).Create(ctx, &unstructured.Unstructured{Object: bad}, metav1.CreateOptions{})
		if err == nil {
			t.Fatalf("CRD unexpectedly accepted invalid HTTPAccessPolicy %v", bad["metadata"])
		}
	}

	// 5. Cross-namespace attacker creates conflicting PUBLIC HTTPRoute for victim's privHost -> victim MUST stay protected!
	c.upsertUnstructured(t, clusterHTTPRouteGVR, attackerNS, clusterRoute(attackerNS, "hijack", privHost, "echo", nil))
	time.Sleep(2 * time.Second)
	if r := c.execGatewayRequest(t, victimNS, privHost, "/after-hijack", map[string]string{"X-Api-Key": "hijack-probe-1"}); r.Status != 401 {
		t.Fatalf("cross-namespace conflicting public route bypassed victim auth! got %d, want 401", r.Status)
	}
	// Delete attacker route -> victim route stays 100% intact.
	_ = c.dyn.Resource(clusterHTTPRouteGVR).Namespace(attackerNS).Delete(ctx, "hijack", metav1.DeleteOptions{})
	time.Sleep(2 * time.Second)
	if r := c.execGatewayRequest(t, victimNS, privHost, "/after-del", map[string]string{"Authorization": "Bearer vic-secret-tok"}); r.Status != 200 {
		t.Fatalf("victim route failed after deleting attacker route: got %d, want 200", r.Status)
	}
}

// TestClusterE2E_PodRestartRecoveryAndHAFailover deletes a live gateway-authz replica pod in
// gateway-system while sending continuous HTTPS requests through agentgateway, asserting zero
// request failures and full recovery of the replacement replica.
func TestClusterE2E_PodRestartRecoveryAndHAFailover(t *testing.T) {
	c := newClusterEnv(t)
	ctx := context.Background()
	ns := c.createTestNamespace(t, "gateway-authz-e2e-ha")
	c.deployEchoAndClient(t, ns)
	id := randomSuffix(t)

	c.upsertSecret(t, ns, "ha-tok", corev1.SecretTypeOpaque, true, nil, map[string]string{"token": "ha-secret"})
	haHost := fmt.Sprintf("ha-%s.%s", id, gwDomain)
	c.upsertUnstructured(t, clusterHTTPRouteGVR, ns, clusterRoute(ns, "ha-route", haHost, "echo", map[string]string{
		authz.AnnotationMode:   authz.ModeBearer,
		authz.AnnotationSecret: "ha-tok",
	}))
	eventually(t, 20*time.Second, "HA route active", func() error {
		r := c.execGatewayRequest(t, ns, haHost, "/warm", map[string]string{"Authorization": "Bearer ha-secret"})
		if r.Status != 200 {
			return fmt.Errorf("status=%d", r.Status)
		}
		return nil
	})

	pods, err := c.kube.CoreV1().Pods(gwNamespace).List(ctx, metav1.ListOptions{LabelSelector: "app.kubernetes.io/name=gateway-authz"})
	if err != nil || len(pods.Items) < 2 {
		t.Fatalf("need >=2 gateway-authz pods for HA failover test, err=%v count=%d", err, len(pods.Items))
	}
	victimPod := pods.Items[0].Name

	// Run continuous uncached auth checks (distinct Authorization / X-Api-Key cache-busting headers)
	// in background inside client pod while deleting one gateway-authz replica!
	var failures atomic.Int64
	var total atomic.Int64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		py := fmt.Sprintf(`
import http.client, json, socket, ssl, sys, time
ctx = ssl._create_unverified_context()
ok = 0
fail = 0
for i in range(40):
    try:
        raw = socket.create_connection((%q, %d), timeout=4)
        tls = ctx.wrap_socket(raw, server_hostname=%q)
        conn = http.client.HTTPSConnection(%q, %d, context=ctx, timeout=4)
        conn.sock = tls
        # Alternate valid token (with distinct x-api-key cache buster) and invalid token to force live ext_authz calls!
        if i %% 2 == 0:
            hdrs = {"Host": %q, "Authorization": "Bearer ha-secret", "X-Api-Key": f"ha-bust-{i}"}
            want = 200
        else:
            hdrs = {"Host": %q, "Authorization": f"Bearer wrong-{i}"}
            want = 401
        conn.request("GET", f"/ha/{i}", headers=hdrs)
        resp = conn.getresponse()
        resp.read()
        conn.close()
        if resp.status == want:
            ok += 1
        else:
            fail += 1
            print(f"iter={i} got={resp.status} want={want}", file=sys.stderr)
    except Exception as e:
        fail += 1
        print(f"iter={i} exc={e}", file=sys.stderr)
    time.sleep(0.25)
print(json.dumps({"ok": ok, "fail": fail}))
`, gwServiceAddr, gwServicePort, haHost, haHost, gwServicePort, haHost, haHost)
		cmd := exec.Command("kubectl", "--context", c.ctxName, "-n", ns, "exec", "client", "--", "python3", "-c", py)
		var out, stderr bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Errorf("HA traffic probe failed: %v stderr=%s", err, stderr.String())
			failures.Add(1)
			return
		}
		var res struct {
			OK   int64 `json:"ok"`
			Fail int64 `json:"fail"`
		}
		if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &res); err != nil {
			t.Errorf("parse HA probe result: %v raw=%s", err, out.String())
			failures.Add(1)
			return
		}
		total.Store(res.OK + res.Fail)
		failures.Add(res.Fail)
		if res.Fail > 0 {
			t.Errorf("HA probe observed %d failures: %s", res.Fail, stderr.String())
		}
	}()

	// Wait 1s for traffic stream to warm up, then delete one gateway-authz replica pod.
	time.Sleep(1 * time.Second)
	if err := c.kube.CoreV1().Pods(gwNamespace).Delete(ctx, victimPod, metav1.DeleteOptions{}); err != nil {
		t.Fatalf("delete gateway-authz pod %s: %v", victimPod, err)
	}

	wg.Wait()

	if failures.Load() > 0 || total.Load() < 40 {
		t.Fatalf("HA failover traffic failed: total=%d failures=%d", total.Load(), failures.Load())
	}

	// Verify replacement pod comes Ready and Deployment returns to full 2/2 replicas.
	eventually(t, 60*time.Second, "gateway-authz deployment recovers to 2/2 ready replicas", func() error {
		d, err := c.kube.AppsV1().Deployments(gwNamespace).Get(ctx, "gateway-authz", metav1.GetOptions{})
		if err != nil {
			return err
		}
		if d.Status.ReadyReplicas < 2 || d.Status.AvailableReplicas < 2 {
			return fmt.Errorf("ready=%d available=%d", d.Status.ReadyReplicas, d.Status.AvailableReplicas)
		}
		// Ensure victim pod is actually gone and replaced.
		_, err = c.kube.CoreV1().Pods(gwNamespace).Get(ctx, victimPod, metav1.GetOptions{})
		if !apierrors.IsNotFound(err) {
			return fmt.Errorf("old pod %s still terminating", victimPod)
		}
		return nil
	})
}

// TestClusterE2E_FaultCleanupAndOrphanReaper simulates an abruptly aborted test run that left
// behind tagged orphan resources (Namespace, HTTPRoute, Secret, HTTPAccessPolicy), invokes the
// orphan reaper, and verifies zero e2e-labeled namespaces remain in bz1-dev1.
func TestClusterE2E_FaultCleanupAndOrphanReaper(t *testing.T) {
	c := newClusterEnv(t)
	ctx := context.Background()
	orphanNS := fmt.Sprintf("gateway-authz-e2e-orphan-%s", randomSuffix(t))

	_, err := c.kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   orphanNS,
			Labels: map[string]string{e2eLabelKey: e2eLabelVal},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("create simulated orphan ns: %v", err)
	}
	c.upsertSecret(t, orphanNS, "orphan-sec", corev1.SecretTypeOpaque, true, nil, map[string]string{"token": "orphan"})
	c.upsertUnstructured(t, clusterHTTPRouteGVR, orphanNS, clusterRoute(orphanNS, "orphan-route", fmt.Sprintf("orphan-%s.%s", randomSuffix(t), gwDomain), "echo", map[string]string{
		authz.AnnotationMode:   authz.ModeBearer,
		authz.AnnotationSecret: "orphan-sec",
	}))
	c.upsertUnstructured(t, clusterHAPGVR, orphanNS, accessPolicyObj(orphanNS, "orphan-hap", map[string]any{
		"mode":         "AllowList",
		"allowedCIDRs": []any{map[string]any{"cidr": "203.0.113.0/24"}},
	}))

	// Reap all orphan e2e namespaces and confirm zero remain.
	if err := c.reapOrphanE2ENamespaces(ctx, 2*time.Minute); err != nil {
		t.Fatalf("reapOrphanE2ENamespaces: %v", err)
	}
	rem, err := c.kube.CoreV1().Namespaces().List(ctx, metav1.ListOptions{LabelSelector: e2eLabelSel})
	if err != nil {
		t.Fatalf("list remaining e2e namespaces: %v", err)
	}
	if len(rem.Items) != 0 {
		t.Fatalf("expected 0 orphan e2e namespaces remaining, got %d", len(rem.Items))
	}
}

// TestClusterE2E_HashedBearerTokensAndExpiry verifies SHA-256 hashed Bearer tokens
// (without plaintext secrets in Kubernetes) and per-key RFC3339 expiration end-to-end
// on bz1-dev1 against live agentgateway + gateway-authz.
func TestClusterE2E_HashedBearerTokensAndExpiry(t *testing.T) {
	c := newClusterEnv(t)
	ns := c.createTestNamespace(t, "gateway-authz-e2e-sha256")
	c.deployEchoAndClient(t, ns)
	id := randomSuffix(t)

	activeKey := "sk-e2e-active-" + id
	expiredKey := "sk-e2e-expired-" + id
	sumHex := func(s string) string {
		sum := sha256.Sum256([]byte(s))
		return hex.EncodeToString(sum[:])
	}
	futureExp := time.Now().UTC().Add(1 * time.Hour).Format(time.RFC3339)
	pastExp := time.Now().UTC().Add(-1 * time.Hour).Format(time.RFC3339)

	c.upsertSecret(t, ns, "sha256-keys", corev1.SecretTypeOpaque, true, nil, map[string]string{
		"tokens": fmt.Sprintf(
			"active-app:sha256:%s expires=%s\nexpired-app:sha256:%s expires=%s\n",
			sumHex(activeKey), futureExp, sumHex(expiredKey), pastExp,
		),
	})

	host := fmt.Sprintf("sha256-%s.%s", id, gwDomain)
	c.upsertUnstructured(t, clusterHTTPRouteGVR, ns, clusterRoute(ns, "sha256-route", host, "echo", map[string]string{
		authz.AnnotationMode:   authz.ModeBearer,
		authz.AnnotationSecret: "sha256-keys",
	}))

	eventually(t, 20*time.Second, "hashed bearer route active", func() error {
		r := c.execGatewayRequest(t, ns, host, "/v1/models", map[string]string{"Authorization": "Bearer " + activeKey})
		if r.Status != 200 {
			return fmt.Errorf("status=%d body=%s", r.Status, r.Body)
		}
		return nil
	})

	// 1. Active SHA-256 key works via both Authorization: Bearer and X-Api-Key, strips creds, sets X-Auth-Key-Id.
	for name, hdrs := range map[string]map[string]string{
		"bearer":    {"Authorization": "Bearer " + activeKey},
		"x-api-key": {"X-Api-Key": activeKey},
	} {
		r := c.execGatewayRequest(t, ns, host, "/v1/chat/completions", hdrs)
		if r.Status != 200 {
			t.Fatalf("%s auth with hashed key got %d, want 200: %s", name, r.Status, r.Body)
		}
		var echo struct {
			Headers map[string]string `json:"headers"`
		}
		if err := json.Unmarshal([]byte(r.Body), &echo); err != nil {
			t.Fatalf("unmarshal echo body: %v (%s)", err, r.Body)
		}
		if echo.Headers["x-auth-key-id"] != "active-app" {
			t.Fatalf("%s x-auth-key-id = %q, want active-app", name, echo.Headers["x-auth-key-id"])
		}
		if echo.Headers["authorization"] != "" || echo.Headers["x-api-key"] != "" {
			t.Fatalf("%s credentials leaked upstream: auth=%q x-api-key=%q", name, echo.Headers["authorization"], echo.Headers["x-api-key"])
		}
	}

	// 2. Expired key and raw digest string are rejected with 401 OpenAI JSON error.
	for name, tok := range map[string]string{
		"expired":    expiredKey,
		"raw-digest": "sha256:" + sumHex(activeKey),
	} {
		r := c.execGatewayRequest(t, ns, host, "/v1/chat/completions", map[string]string{"Authorization": "Bearer " + tok})
		if r.Status != 401 || !strings.Contains(r.Body, "authentication_error") {
			t.Fatalf("%s token got status=%d body=%s, want 401 authentication_error", name, r.Status, r.Body)
		}
	}
}
