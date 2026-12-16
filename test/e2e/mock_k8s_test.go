package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
)

var builtBinaryPath string

func TestMain(m *testing.M) {
	tmpDir, err := os.MkdirTemp("", "gateway-authz-e2e-bin-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to create temp dir for binary: %v\n", err)
		os.Exit(1)
	}
	builtBinaryPath = filepath.Join(tmpDir, "gateway-authz")

	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to resolve repo root: %v\n", err)
		_ = os.RemoveAll(tmpDir)
		os.Exit(1)
	}

	cmd := exec.Command("go", "build", "-race", "-o", builtBinaryPath, "./cmd/gateway-authz")
	cmd.Dir = repoRoot
	if out, err := cmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "failed to build gateway-authz binary: %v\n%s\n", err, string(out))
		_ = os.RemoveAll(tmpDir)
		os.Exit(1)
	}

	code := m.Run()
	_ = os.RemoveAll(tmpDir)
	os.Exit(code)
}

type watchEvent struct {
	Type   string         `json:"type"`
	Object map[string]any `json:"object"`
}

type watchSub struct {
	ch       chan watchEvent
	cancel   context.CancelFunc
	selector labels.Selector
}

type resourceSpec struct {
	apiVersion string
	kind       string
	listKind   string
}

var supportedResources = map[string]resourceSpec{
	"/api/v1/secrets": {
		apiVersion: "v1",
		kind:       "Secret",
		listKind:   "SecretList",
	},
	"/apis/gateway.networking.k8s.io/v1/httproutes": {
		apiVersion: "gateway.networking.k8s.io/v1",
		kind:       "HTTPRoute",
		listKind:   "HTTPRouteList",
	},
	"/apis/gateway.networking.k8s.io/v1/grpcroutes": {
		apiVersion: "gateway.networking.k8s.io/v1",
		kind:       "GRPCRoute",
		listKind:   "GRPCRouteList",
	},
	"/apis/auth.scclabs.dev/v1alpha1/httpaccesspolicies": {
		apiVersion: "auth.scclabs.dev/v1alpha1",
		kind:       "HTTPAccessPolicy",
		listKind:   "HTTPAccessPolicyList",
	},
}

// mockK8sServer implements an in-memory Kubernetes API server supporting LIST,
// streaming WATCH, WatchList (sendInitialEvents + BOOKMARK), labelSelector
// filtering, and fault injection (outage, delay, 410 Gone, forced disconnect).
type mockK8sServer struct {
	srv *httptest.Server

	mu         sync.Mutex
	rv         int64
	objects    map[string]map[string]map[string]any // path -> "ns/name" -> deep-copied object
	watchers   map[string]map[*watchSub]struct{}    // path -> active watchers
	failStatus int                                  // if != 0, return this HTTP error on all requests
	failByPath map[string]int                       // optional per-path HTTP error injection
	delay      time.Duration                        // optional artificial latency on LIST/WATCH
	listCount  atomic.Int64
	watchCount atomic.Int64
}

func newMockK8sServer(t *testing.T) *mockK8sServer {
	t.Helper()
	m := &mockK8sServer{
		rv:         1,
		objects:    map[string]map[string]map[string]any{},
		watchers:   map[string]map[*watchSub]struct{}{},
		failByPath: map[string]int{},
	}
	for path := range supportedResources {
		m.objects[path] = map[string]map[string]any{}
		m.watchers[path] = map[*watchSub]struct{}{}
	}
	m.srv = httptest.NewServer(http.HandlerFunc(m.handleHTTP))
	t.Cleanup(func() {
		m.DropAllWatchers()
		m.srv.Close()
	})
	return m
}

func (m *mockK8sServer) URL() string {
	return m.srv.URL
}

func (m *mockK8sServer) SetFailAll(status int) {
	m.mu.Lock()
	m.failStatus = status
	m.mu.Unlock()
}

func (m *mockK8sServer) SetFailPath(path string, status int) {
	m.mu.Lock()
	if status == 0 {
		delete(m.failByPath, path)
	} else {
		m.failByPath[path] = status
	}
	m.mu.Unlock()
}

func (m *mockK8sServer) SetDelay(d time.Duration) {
	m.mu.Lock()
	m.delay = d
	m.mu.Unlock()
}

func (m *mockK8sServer) DropAllWatchers() {
	m.mu.Lock()
	var cancels []context.CancelFunc
	for _, subs := range m.watchers {
		for sub := range subs {
			cancels = append(cancels, sub.cancel)
		}
	}
	m.mu.Unlock()
	for _, c := range cancels {
		c()
	}
}

func (m *mockK8sServer) Send410GoneAndDrop() {
	m.mu.Lock()
	ev := watchEvent{
		Type: "ERROR",
		Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "Status",
			"status":     "Failure",
			"reason":     "Expired",
			"message":    "too old resource version",
			"code":       410,
		},
	}
	var subs []*watchSub
	for _, set := range m.watchers {
		for sub := range set {
			subs = append(subs, sub)
		}
	}
	m.mu.Unlock()
	for _, sub := range subs {
		select {
		case sub.ch <- ev:
		default:
		}
		sub.cancel()
	}
}

func deepCopyMap(src map[string]any) map[string]any {
	b, _ := json.Marshal(src)
	var dst map[string]any
	_ = json.Unmarshal(b, &dst)
	return dst
}

func objectKey(obj map[string]any) string {
	u := &unstructured.Unstructured{Object: obj}
	return u.GetNamespace() + "/" + u.GetName()
}

func matchesSelector(obj map[string]any, sel labels.Selector) bool {
	if sel == nil || sel.Empty() {
		return true
	}
	u := &unstructured.Unstructured{Object: obj}
	return sel.Matches(labels.Set(u.GetLabels()))
}

// Upsert inserts or updates an object in the mock API server and broadcasts an ADDED/MODIFIED event.
func (m *mockK8sServer) Upsert(path string, obj map[string]any) {
	m.mu.Lock()
	m.rv++
	rvStr := strconv.FormatInt(m.rv, 10)
	cp := deepCopyMap(obj)
	meta, _ := cp["metadata"].(map[string]any)
	if meta == nil {
		meta = map[string]any{}
		cp["metadata"] = meta
	}
	meta["resourceVersion"] = rvStr
	if _, ok := meta["uid"]; !ok {
		meta["uid"] = path + ":" + objectKey(cp)
	}
	key := objectKey(cp)
	prev, existed := m.objects[path][key]
	m.objects[path][key] = cp

	for sub := range m.watchers[path] {
		prevMatch := existed && matchesSelector(prev, sub.selector)
		currMatch := matchesSelector(cp, sub.selector)
		var ev *watchEvent
		switch {
		case !prevMatch && currMatch:
			ev = &watchEvent{Type: "ADDED", Object: deepCopyMap(cp)}
		case prevMatch && currMatch:
			ev = &watchEvent{Type: "MODIFIED", Object: deepCopyMap(cp)}
		case prevMatch && !currMatch:
			ev = &watchEvent{Type: "DELETED", Object: deepCopyMap(prev)}
		}
		if ev != nil {
			select {
			case sub.ch <- *ev:
			default:
			}
		}
	}
	m.mu.Unlock()
}

// Delete removes an object from the mock API server and broadcasts a DELETED event.
func (m *mockK8sServer) Delete(path, ns, name string) {
	m.mu.Lock()
	key := ns + "/" + name
	prev, ok := m.objects[path][key]
	if !ok {
		m.mu.Unlock()
		return
	}
	m.rv++
	rvStr := strconv.FormatInt(m.rv, 10)
	delete(m.objects[path], key)
	cp := deepCopyMap(prev)
	if meta, ok := cp["metadata"].(map[string]any); ok {
		meta["resourceVersion"] = rvStr
	}
	for sub := range m.watchers[path] {
		if matchesSelector(cp, sub.selector) {
			select {
			case sub.ch <- watchEvent{Type: "DELETED", Object: deepCopyMap(cp)}:
			default:
			}
		}
	}
	m.mu.Unlock()
}

func (m *mockK8sServer) handleHTTP(w http.ResponseWriter, r *http.Request) {
	spec, ok := supportedResources[r.URL.Path]
	if !ok {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"apiVersion": "v1",
			"kind":       "Status",
			"status":     "Failure",
			"reason":     "NotFound",
			"code":       404,
		})
		return
	}

	m.mu.Lock()
	fail := m.failStatus
	if fail == 0 {
		fail = m.failByPath[r.URL.Path]
	}
	delay := m.delay
	m.mu.Unlock()

	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
	}

	if fail != 0 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(fail)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"apiVersion": "v1",
			"kind":       "Status",
			"status":     "Failure",
			"message":    fmt.Sprintf("injected failure %d", fail),
			"code":       fail,
		})
		return
	}

	var sel labels.Selector
	if rawSel := r.URL.Query().Get("labelSelector"); rawSel != "" {
		parsed, err := labels.Parse(rawSel)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		sel = parsed
	}

	if r.URL.Query().Get("watch") == "true" {
		m.handleWatch(w, r, spec, sel)
		return
	}
	m.handleList(w, r, spec, sel)
}

func (m *mockK8sServer) handleList(w http.ResponseWriter, r *http.Request, spec resourceSpec, sel labels.Selector) {
	m.listCount.Add(1)
	m.mu.Lock()
	rvStr := strconv.FormatInt(m.rv, 10)
	items := make([]map[string]any, 0, len(m.objects[r.URL.Path]))
	for _, obj := range m.objects[r.URL.Path] {
		if matchesSelector(obj, sel) {
			items = append(items, deepCopyMap(obj))
		}
	}
	m.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"apiVersion": spec.apiVersion,
		"kind":       spec.listKind,
		"metadata":   map[string]any{"resourceVersion": rvStr},
		"items":      items,
	})
}

func (m *mockK8sServer) handleWatch(w http.ResponseWriter, r *http.Request, spec resourceSpec, sel labels.Selector) {
	m.watchCount.Add(1)
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	watchCtx, cancel := context.WithCancel(r.Context())
	defer cancel()

	sub := &watchSub{
		ch:       make(chan watchEvent, 256),
		cancel:   cancel,
		selector: sel,
	}

	sendInitial := r.URL.Query().Get("sendInitialEvents") == "true"

	m.mu.Lock()
	rvStr := strconv.FormatInt(m.rv, 10)
	var initial []map[string]any
	if sendInitial {
		for _, obj := range m.objects[r.URL.Path] {
			if matchesSelector(obj, sel) {
				initial = append(initial, deepCopyMap(obj))
			}
		}
	}
	m.watchers[r.URL.Path][sub] = struct{}{}
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		delete(m.watchers[r.URL.Path], sub)
		m.mu.Unlock()
	}()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	enc := json.NewEncoder(w)
	if sendInitial {
		for _, obj := range initial {
			if err := enc.Encode(watchEvent{Type: "ADDED", Object: obj}); err != nil {
				return
			}
		}
		bookmark := watchEvent{
			Type: "BOOKMARK",
			Object: map[string]any{
				"apiVersion": spec.apiVersion,
				"kind":       spec.kind,
				"metadata": map[string]any{
					"resourceVersion": rvStr,
					"annotations": map[string]any{
						"k8s.io/initial-events-end": "true",
					},
				},
			},
		}
		if err := enc.Encode(bookmark); err != nil {
			return
		}
		flusher.Flush()
	}

	for {
		select {
		case <-watchCtx.Done():
			return
		case ev := <-sub.ch:
			if err := enc.Encode(ev); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func writeTempKubeconfig(t *testing.T, serverURL string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "kubeconfig")
	content := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: mock
  cluster:
    server: %s
contexts:
- name: mock
  context:
    cluster: mock
    user: mock
current-context: mock
users:
- name: mock
  user:
    token: mock-token
`, serverURL)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write kubeconfig: %v", err)
	}
	return path
}

func reserveFreePort(t *testing.T) int {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	port := lis.Addr().(*net.TCPAddr).Port
	_ = lis.Close()
	return port
}

type authzProcess struct {
	cmd        *exec.Cmd
	httpAddr   string
	grpcAddr   string
	healthAddr string
	logs       *lockedBuffer
	exited     chan error

	stopOnce sync.Once
	exitErr  error
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type processOpts struct {
	httpPort   int
	grpcPort   int
	healthPort int
	extraArgs  []string
}

func startAuthzProcess(t *testing.T, kubeconfig string, opts processOpts) *authzProcess {
	t.Helper()
	if opts.httpPort == 0 {
		opts.httpPort = reserveFreePort(t)
	}
	if opts.grpcPort == 0 {
		opts.grpcPort = reserveFreePort(t)
	}
	if opts.healthPort == 0 {
		opts.healthPort = reserveFreePort(t)
	}

	httpAddr := fmt.Sprintf("127.0.0.1:%d", opts.httpPort)
	grpcAddr := fmt.Sprintf("127.0.0.1:%d", opts.grpcPort)
	healthAddr := fmt.Sprintf("127.0.0.1:%d", opts.healthPort)

	args := []string{
		"--kubeconfig=" + kubeconfig,
		"--listen=" + httpAddr,
		"--grpc-listen=" + grpcAddr,
		"--health-listen=" + healthAddr,
		"--resync-period=30s",
	}
	args = append(args, opts.extraArgs...)

	logs := &lockedBuffer{}
	cmd := exec.Command(builtBinaryPath, args...)
	cmd.Stdout = logs
	cmd.Stderr = logs

	if err := cmd.Start(); err != nil {
		t.Fatalf("start gateway-authz: %v", err)
	}

	p := &authzProcess{
		cmd:        cmd,
		httpAddr:   httpAddr,
		grpcAddr:   grpcAddr,
		healthAddr: healthAddr,
		logs:       logs,
		exited:     make(chan error, 1),
	}
	go func() {
		p.exited <- cmd.Wait()
	}()

	t.Cleanup(func() {
		p.EnsureStopped(t)
	})
	return p
}

func (p *authzProcess) StopGraceful(timeout time.Duration) error {
	var err error
	p.stopOnce.Do(func() {
		_ = p.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case err = <-p.exited:
		case <-time.After(timeout):
			_ = p.cmd.Process.Kill()
			<-p.exited
			err = fmt.Errorf("process did not exit within %v after SIGTERM", timeout)
		}
		p.exitErr = err
	})
	return p.exitErr
}

func (p *authzProcess) KillHard(timeout time.Duration) error {
	var err error
	p.stopOnce.Do(func() {
		_ = p.cmd.Process.Kill()
		select {
		case err = <-p.exited:
		case <-time.After(timeout):
			err = fmt.Errorf("process did not exit within %v after SIGKILL", timeout)
		}
		p.exitErr = err
	})
	return p.exitErr
}

func (p *authzProcess) EnsureStopped(t *testing.T) {
	t.Helper()
	_ = p.StopGraceful(6 * time.Second)
	// Confirm process is genuinely gone (signal 0 fails) and ports are closed.
	if p.cmd.Process != nil {
		if err := p.cmd.Process.Signal(syscall.Signal(0)); err == nil {
			t.Errorf("orphan gateway-authz process still alive: pid=%d", p.cmd.Process.Pid)
		}
	}
	for _, addr := range []string{p.httpAddr, p.grpcAddr, p.healthAddr} {
		if conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond); err == nil {
			_ = conn.Close()
			t.Errorf("port %s still listening after process stop", addr)
		}
	}
}

func (p *authzProcess) WaitHealthz(t *testing.T, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	client := &http.Client{Timeout: 500 * time.Millisecond}
	for time.Now().Before(deadline) {
		resp, err := client.Get("http://" + p.healthAddr + "/healthz")
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for /healthz on %s; logs:\n%s", p.healthAddr, p.logs.String())
}

func (p *authzProcess) WaitReady(t *testing.T, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	client := &http.Client{Timeout: 500 * time.Millisecond}
	for time.Now().Before(deadline) {
		resp, err := client.Get("http://" + p.healthAddr + "/readyz")
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for /readyz on %s; logs:\n%s", p.healthAddr, p.logs.String())
}

func (p *authzProcess) DialGRPC(t *testing.T) (authv3.AuthorizationClient, *grpc.ClientConn) {
	t.Helper()
	conn, err := grpc.NewClient(p.grpcAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("grpc.NewClient(%s): %v", p.grpcAddr, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return authv3.NewAuthorizationClient(conn), conn
}

func eventually(t *testing.T, timeout time.Duration, desc string, fn func() error) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		if err := fn(); err == nil {
			return
		} else {
			lastErr = err
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("condition %q did not succeed within %v: %v", desc, timeout, lastErr)
}

func httpCheck(t *testing.T, addr, host string, hdrs http.Header) (int, http.Header, string) {
	t.Helper()
	client := &http.Client{Timeout: 5 * time.Second}
	req, err := http.NewRequest(http.MethodGet, "http://"+addr+"/check", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Host = host
	for k, vals := range hdrs {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("http check %s: %v", host, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(body)
}

// K8s unstructured object builders for tests.

func secretObj(ns, name, secretType string, labeled bool, data map[string]string) map[string]any {
	b64 := map[string]any{}
	for k, v := range data {
		b64[k] = []byte(v) // json.Marshal base64-encodes []byte automatically
	}
	lbls := map[string]any{}
	if labeled {
		lbls["auth.scclabs.dev/credentials"] = "true"
	}
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata": map[string]any{
			"namespace": ns,
			"name":      name,
			"labels":    lbls,
		},
		"type": secretType,
		"data": b64,
	}
}

func routeObj(kind, ns, name string, hosts []string, backendNS, backendSvc, backendGroup string, ann map[string]string, gwNS, gwName, acceptedStatus string, generation, obsGen int64, created time.Time) map[string]any {
	meta := map[string]any{
		"namespace": ns,
		"name":      name,
	}
	if len(ann) > 0 {
		m := map[string]any{}
		for k, v := range ann {
			m[k] = v
		}
		meta["annotations"] = m
	}
	if generation > 0 {
		meta["generation"] = generation
	}
	if !created.IsZero() {
		meta["creationTimestamp"] = created.UTC().Format(time.RFC3339)
	}

	ref := map[string]any{"name": backendSvc, "port": int64(8080)}
	if backendNS != "" {
		ref["namespace"] = backendNS
	}
	if backendGroup != "" {
		ref["group"] = backendGroup
		ref["kind"] = "Service"
	}

	spec := map[string]any{
		"rules": []any{
			map[string]any{
				"backendRefs": []any{ref},
			},
		},
	}
	if len(hosts) > 0 {
		hs := make([]any, 0, len(hosts))
		for _, h := range hosts {
			hs = append(hs, h)
		}
		spec["hostnames"] = hs
	}
	if gwName != "" {
		spec["parentRefs"] = []any{
			map[string]any{
				"group":     "gateway.networking.k8s.io",
				"kind":      "Gateway",
				"namespace": gwNS,
				"name":      gwName,
			},
		}
	}

	obj := map[string]any{
		"apiVersion": "gateway.networking.k8s.io/v1",
		"kind":       kind,
		"metadata":   meta,
		"spec":       spec,
	}
	if acceptedStatus != "" {
		cond := map[string]any{
			"type":   "Accepted",
			"status": acceptedStatus,
		}
		if obsGen > 0 {
			cond["observedGeneration"] = obsGen
		}
		obj["status"] = map[string]any{
			"parents": []any{
				map[string]any{
					"parentRef": map[string]any{
						"group":     "gateway.networking.k8s.io",
						"kind":      "Gateway",
						"namespace": gwNS,
						"name":      gwName,
					},
					"conditions": []any{cond},
				},
			},
		}
	}
	return obj
}

func accessPolicyObj(ns, name string, spec map[string]any) map[string]any {
	return map[string]any{
		"apiVersion": "auth.scclabs.dev/v1alpha1",
		"kind":       "HTTPAccessPolicy",
		"metadata": map[string]any{
			"namespace": ns,
			"name":      name,
		},
		"spec": spec,
	}
}

func grpcHeaderVal(okResp *authv3.OkHttpResponse, key string) (string, bool) {
	for _, h := range okResp.GetHeaders() {
		if strings.EqualFold(h.GetHeader().GetKey(), key) {
			return h.GetHeader().GetValue(), true
		}
	}
	return "", false
}
