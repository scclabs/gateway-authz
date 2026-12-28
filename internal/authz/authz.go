package authz

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

const (
	AnnotationMode               = "auth.scclabs.dev/mode"
	AnnotationSecret             = "auth.scclabs.dev/secret"
	AnnotationStripAuthorization = "auth.scclabs.dev/strip-authorization"

	DefaultSecretLabelSelector = "auth.scclabs.dev/credentials=true"

	ModeBasic  = "basic"
	ModeBearer = "bearer"

	inferencePoolGroup = "inference.networking.k8s.io"
	bearerSHA256Prefix = "sha256:"

	AccessModeAllowList = "AllowList"
	AccessModeDenyOnly  = "DenyOnly"

	UnknownHostPolicyDeny  = "deny"
	UnknownHostPolicyAllow = "allow"

	HeaderAuthUser      = "X-Auth-User"
	HeaderAuthKeyID     = "X-Auth-Key-Id"
	HeaderAuthNamespace = "X-Auth-Namespace"
	HeaderAuthRoute     = "X-Auth-Route"

	maxBasicCacheEntries = 4096
)

var (
	authIdentityHeaders = []string{
		HeaderAuthUser,
		HeaderAuthKeyID,
		HeaderAuthNamespace,
		HeaderAuthRoute,
	}

	dummyBcryptOnce sync.Once
	dummyBcryptHash []byte
)

func getDummyBcryptHash() []byte {
	dummyBcryptOnce.Do(func() {
		h, err := bcrypt.GenerateFromPassword([]byte("gateway-authz-dummy-timing-equalizer"), bcrypt.DefaultCost)
		if err != nil {
			// Fallback to MinCost only if DefaultCost somehow fails.
			h, _ = bcrypt.GenerateFromPassword([]byte("gateway-authz-dummy-timing-equalizer"), bcrypt.MinCost)
		}
		dummyBcryptHash = h
	})
	return dummyBcryptHash
}

// GatewayRef identifies a Gateway resource (namespace/name) that routes must attach to.
type GatewayRef struct {
	Namespace string
	Name      string
}

// ParseGatewayRefs parses a comma-separated list of "<namespace>/<name>" Gateway references.
func ParseGatewayRefs(raw string) ([]GatewayRef, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	refs := make([]GatewayRef, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		ns, name, ok := strings.Cut(part, "/")
		ns = strings.TrimSpace(ns)
		name = strings.TrimSpace(name)
		if !ok || ns == "" || name == "" {
			return nil, fmt.Errorf("invalid gateway ref %q: expected <namespace>/<name>", part)
		}
		refs = append(refs, GatewayRef{Namespace: ns, Name: name})
	}
	return refs, nil
}

// StoreOptions configures Store route filtering behavior.
type StoreOptions struct {
	// GatewayRefs restricts indexed routes to those referencing one of these Gateways
	// in spec.parentRefs. When empty, all routes are considered.
	GatewayRefs []GatewayRef
}

// RoutePolicy holds the parsed authentication policy for one HTTPRoute/GRPCRoute.
type RoutePolicy struct {
	Kind                  string
	Namespace             string
	Name                  string
	Hostnames             []string
	BackendServices       []string
	BackendInferencePools []string
	Mode                  string
	SecretName            string
	StripAuthorization    bool
	Accepted              bool
	Rejected              bool
	CreationTimestamp     time.Time
}

// CIDRRule is a parsed IPv4/IPv6 CIDR entry with an optional expiry timestamp.
type CIDRRule struct {
	Prefix    netip.Prefix
	ExpiresAt *time.Time
}

func (r CIDRRule) activeAt(now time.Time) bool {
	return r.ExpiresAt == nil || now.Before(*r.ExpiresAt)
}

// AccessPolicy holds a parsed HTTPAccessPolicy for IP CIDR access control.
type AccessPolicy struct {
	Namespace                string
	Name                     string
	Mode                     string // AllowList (default) or DenyOnly
	Disabled                 bool
	DenyAll                  bool // true if any CIDR/expiresAt/mode failed to parse (fail-closed)
	TargetRouteNames         []string
	TargetServiceNames       []string
	TargetInferencePoolNames []string
	AllowedCIDRs             []CIDRRule
	DeniedCIDRs              []CIDRRule
}

func (p AccessPolicy) matchesRoute(pol RoutePolicy) bool {
	if p.Disabled {
		return false
	}
	if len(p.TargetRouteNames) == 0 && len(p.TargetServiceNames) == 0 && len(p.TargetInferencePoolNames) == 0 {
		return true
	}
	if slices.Contains(p.TargetRouteNames, pol.Name) {
		return true
	}
	for _, svc := range pol.BackendServices {
		if slices.Contains(p.TargetServiceNames, svc) {
			return true
		}
	}
	for _, pool := range pol.BackendInferencePools {
		if slices.Contains(p.TargetInferencePoolNames, pool) {
			return true
		}
	}
	return false
}

// SecretCredentials holds pre-parsed credentials from a Kubernetes Secret.
type SecretCredentials struct {
	ResourceVersion string
	BasicUsers      map[string]basicEntry // username -> entry
	BearerKeys      []bearerEntry
}

type basicEntry struct {
	bcryptHash []byte
	plaintext  []byte
}

type bearerEntry struct {
	keyID     string
	tokenHash [32]byte
	expiresAt *time.Time
}

func (e bearerEntry) activeAt(now time.Time) bool {
	return e.expiresAt == nil || now.Before(*e.expiresAt)
}

type basicCacheKey struct {
	secretKey string
	rv        string
	authHash  [32]byte
}

// Store maintains an in-memory, concurrency-safe index of routes by hostname,
// IP access policies by namespace, and credentials by namespace/secretName.
type Store struct {
	gatewayRefs []GatewayRef

	mu             sync.RWMutex
	routesByKey    map[string]RoutePolicy             // "kind/ns/name" -> policy
	hostCandidates map[string]map[string]RoutePolicy  // normalized host ("" for hostless) -> routeKey -> policy
	hostIndex      map[string]RoutePolicy             // normalized host ("" for hostless) -> elected winner
	secrets        map[string]SecretCredentials       // "ns/name" -> credentials
	policiesByNS   map[string]map[string]AccessPolicy // ns -> name -> policy

	basicCacheMu sync.RWMutex
	basicCache   map[basicCacheKey]string // key -> verified username
}

// NewStore creates an empty Store with default options.
func NewStore() *Store {
	return NewStoreWithOptions(StoreOptions{})
}

// NewStoreWithOptions creates an empty Store with the given options.
func NewStoreWithOptions(opts StoreOptions) *Store {
	refs := make([]GatewayRef, len(opts.GatewayRefs))
	copy(refs, opts.GatewayRefs)
	return &Store{
		gatewayRefs:    refs,
		routesByKey:    map[string]RoutePolicy{},
		hostCandidates: map[string]map[string]RoutePolicy{},
		hostIndex:      map[string]RoutePolicy{},
		secrets:        map[string]SecretCredentials{},
		policiesByNS:   map[string]map[string]AccessPolicy{},
		basicCache:     map[basicCacheKey]string{},
	}
}

func routeKey(kind, ns, name string) string {
	if kind == "" {
		kind = "HTTPRoute"
	}
	return kind + "/" + ns + "/" + name
}

func hostKeysForPolicy(pol RoutePolicy) []string {
	if len(pol.Hostnames) == 0 {
		return []string{""}
	}
	return pol.Hostnames
}

// UpsertRoute updates the store from an unstructured HTTPRoute or GRPCRoute.
func (s *Store) UpsertRoute(u *unstructured.Unstructured) {
	if u == nil {
		return
	}
	kind := u.GetKind()
	if kind == "" {
		kind = "HTTPRoute"
	}
	ns, name := u.GetNamespace(), u.GetName()
	key := routeKey(kind, ns, name)

	if len(s.gatewayRefs) > 0 && !routeMatchesGatewayRefs(u, ns, s.gatewayRefs) {
		s.deleteRouteByKey(key)
		return
	}

	ann := u.GetAnnotations()
	mode := strings.ToLower(strings.TrimSpace(ann[AnnotationMode]))
	secretName := strings.TrimSpace(ann[AnnotationSecret])
	strip := mode == ModeBearer
	if raw, ok := ann[AnnotationStripAuthorization]; ok {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "":
			// Keep mode default when annotation value is empty.
		case "true":
			strip = true
		case "false":
			strip = false
		default:
			slog.Warn("Invalid strip-authorization annotation; keeping safe default",
				"namespace", ns, "name", name, "value", raw)
		}
	}

	rawHosts, _, _ := unstructured.NestedStringSlice(u.Object, "spec", "hostnames")
	hosts := make([]string, 0, len(rawHosts))
	for _, h := range rawHosts {
		if nh := normalizeHost(h); nh != "" && !slices.Contains(hosts, nh) {
			hosts = append(hosts, nh)
		}
	}

	accepted, rejected := extractRouteAcceptance(u, ns, s.gatewayRefs)

	pol := RoutePolicy{
		Kind:                  kind,
		Namespace:             ns,
		Name:                  name,
		Hostnames:             hosts,
		BackendServices:       extractBackendServices(u),
		BackendInferencePools: extractBackendInferencePools(u),
		Mode:                  mode,
		SecretName:            secretName,
		StripAuthorization:    strip,
		Accepted:              accepted,
		Rejected:              rejected,
		CreationTimestamp:     u.GetCreationTimestamp().Time,
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	affectedHosts := map[string]struct{}{}
	if prev, ok := s.routesByKey[key]; ok {
		for _, h := range hostKeysForPolicy(prev) {
			if cands := s.hostCandidates[h]; cands != nil {
				delete(cands, key)
				if len(cands) == 0 {
					delete(s.hostCandidates, h)
				}
			}
			affectedHosts[h] = struct{}{}
		}
	}

	s.routesByKey[key] = pol
	for _, h := range hostKeysForPolicy(pol) {
		if s.hostCandidates[h] == nil {
			s.hostCandidates[h] = map[string]RoutePolicy{}
		}
		s.hostCandidates[h][key] = pol
		affectedHosts[h] = struct{}{}
	}

	for h := range affectedHosts {
		s.recomputeHostWinnerLocked(h)
	}
}

// DeleteRouteObject removes an HTTPRoute or GRPCRoute from the store using its Kind, Namespace, and Name.
func (s *Store) DeleteRouteObject(u *unstructured.Unstructured) {
	if u == nil {
		return
	}
	s.deleteRouteByKey(routeKey(u.GetKind(), u.GetNamespace(), u.GetName()))
}

// DeleteRoute removes all routes matching ns/name from the store and recomputes host winners.
func (s *Store) DeleteRoute(ns, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var keys []string
	for k, pol := range s.routesByKey {
		if pol.Namespace == ns && pol.Name == name {
			keys = append(keys, k)
		}
	}
	for _, k := range keys {
		s.deleteRouteByKeyLocked(k)
	}
}

func (s *Store) deleteRouteByKey(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deleteRouteByKeyLocked(key)
}

func (s *Store) deleteRouteByKeyLocked(key string) {
	prev, ok := s.routesByKey[key]
	if !ok {
		return
	}
	delete(s.routesByKey, key)
	for _, h := range hostKeysForPolicy(prev) {
		if cands := s.hostCandidates[h]; cands != nil {
			delete(cands, key)
			if len(cands) == 0 {
				delete(s.hostCandidates, h)
			}
		}
		s.recomputeHostWinnerLocked(h)
	}
}

func (s *Store) recomputeHostWinnerLocked(h string) {
	cands := s.hostCandidates[h]
	if len(cands) == 0 {
		delete(s.hostIndex, h)
		return
	}
	winner, ok := electWinner(cands)
	if !ok {
		delete(s.hostIndex, h)
		return
	}
	s.hostIndex[h] = winner
}

// electWinner deterministically selects the winning RoutePolicy for a hostname:
//  1. Accepted=True beats pending status, which beats explicitly Rejected (Accepted=False).
//     If all candidates are explicitly Rejected, no route wins (fail-closed).
//  2. Oldest non-zero CreationTimestamp wins.
//  3. Lexicographically smallest namespace, then name, then kind wins.
func electWinner(cands map[string]RoutePolicy) (RoutePolicy, bool) {
	var best RoutePolicy
	hasBest := false
	for _, cand := range cands {
		if cand.Rejected && !cand.Accepted {
			// Explicitly rejected routes cannot win.
			continue
		}
		if !hasBest || routePrecedes(cand, best) {
			best = cand
			hasBest = true
		}
	}
	return best, hasBest
}

func routePrecedes(a, b RoutePolicy) bool {
	if a.Accepted != b.Accepted {
		return a.Accepted
	}
	aHasTS := !a.CreationTimestamp.IsZero()
	bHasTS := !b.CreationTimestamp.IsZero()
	if aHasTS && bHasTS && !a.CreationTimestamp.Equal(b.CreationTimestamp) {
		return a.CreationTimestamp.Before(b.CreationTimestamp)
	}
	if aHasTS != bHasTS {
		return aHasTS
	}
	if a.Namespace != b.Namespace {
		return a.Namespace < b.Namespace
	}
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	return a.Kind < b.Kind
}

func routeMatchesGatewayRefs(u *unstructured.Unstructured, routeNS string, refs []GatewayRef) bool {
	parentRefs, _, _ := unstructured.NestedSlice(u.Object, "spec", "parentRefs")
	for _, raw := range parentRefs {
		pr, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if parentRefMatchesAny(pr, routeNS, refs) {
			return true
		}
	}
	return false
}

func parentRefMatchesAny(pr map[string]any, routeNS string, refs []GatewayRef) bool {
	group, _, _ := unstructured.NestedString(pr, "group")
	if group != "" && group != "gateway.networking.k8s.io" {
		return false
	}
	kind, _, _ := unstructured.NestedString(pr, "kind")
	if kind != "" && kind != "Gateway" {
		return false
	}
	ns, _, _ := unstructured.NestedString(pr, "namespace")
	if ns == "" {
		ns = routeNS
	}
	name, _, _ := unstructured.NestedString(pr, "name")
	for _, ref := range refs {
		if ref.Namespace == ns && ref.Name == name {
			return true
		}
	}
	return false
}

func extractRouteAcceptance(u *unstructured.Unstructured, routeNS string, refs []GatewayRef) (accepted bool, rejected bool) {
	routeGen := u.GetGeneration()
	parents, _, _ := unstructured.NestedSlice(u.Object, "status", "parents")
	sawMatchingStatus := false
	for _, raw := range parents {
		p, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if len(refs) > 0 {
			pr, ok, _ := unstructured.NestedMap(p, "parentRef")
			if !ok || !parentRefMatchesAny(pr, routeNS, refs) {
				continue
			}
		}
		conds, _, _ := unstructured.NestedSlice(p, "conditions")
		for _, rawCond := range conds {
			c, ok := rawCond.(map[string]any)
			if !ok {
				continue
			}
			cType, _, _ := unstructured.NestedString(c, "type")
			if cType != "Accepted" {
				continue
			}
			if obsGen, hasObsGen, _ := unstructured.NestedInt64(c, "observedGeneration"); hasObsGen && routeGen > 0 && obsGen != routeGen {
				// Stale status from an earlier spec generation; treat as pending reconciliation.
				continue
			}
			sawMatchingStatus = true
			status, _, _ := unstructured.NestedString(c, "status")
			if status == "True" {
				return true, false
			}
		}
	}
	if sawMatchingStatus {
		return false, true
	}
	return false, false
}

// UpsertSecret parses and stores credentials from a Kubernetes Secret.
// Non-Opaque Secrets (e.g. service-account-token, dockerconfigjson, tls) are rejected.
func (s *Store) UpsertSecret(sec *corev1.Secret) {
	if sec == nil {
		return
	}
	key := sec.Namespace + "/" + sec.Name
	if sec.Type != "" && sec.Type != corev1.SecretTypeOpaque {
		slog.Warn("Rejected non-Opaque Secret", "namespace", sec.Namespace, "name", sec.Name, "type", string(sec.Type))
		s.mu.Lock()
		delete(s.secrets, key)
		s.mu.Unlock()
		s.purgeBasicCache(key)
		return
	}
	creds := parseSecretCredentials(sec.Data)
	creds.ResourceVersion = sec.ResourceVersion
	s.mu.Lock()
	s.secrets[key] = creds
	s.mu.Unlock()
	s.purgeBasicCache(key)
}

// DeleteSecret removes a Secret from the store.
func (s *Store) DeleteSecret(ns, name string) {
	key := ns + "/" + name
	s.mu.Lock()
	delete(s.secrets, key)
	s.mu.Unlock()
	s.purgeBasicCache(key)
}

// UpsertAccessPolicy parses and stores an unstructured HTTPAccessPolicy.
// Any unparseable field, CIDR, expiresAt, empty target name, or unknown mode marks the policy DenyAll (fail-closed).
func (s *Store) UpsertAccessPolicy(u *unstructured.Unstructured) {
	if u == nil {
		return
	}
	ns, name := u.GetNamespace(), u.GetName()
	denyAll := false

	mode, _, modeErr := unstructured.NestedString(u.Object, "spec", "mode")
	if modeErr != nil {
		slog.Warn("Failed to parse HTTPAccessPolicy mode; failing closed", "namespace", ns, "name", name, "error", modeErr)
		denyAll = true
	}
	mode = strings.TrimSpace(mode)
	if mode == "" {
		mode = AccessModeAllowList
	} else if mode != AccessModeAllowList && mode != AccessModeDenyOnly {
		slog.Warn("Invalid HTTPAccessPolicy mode; failing closed", "namespace", ns, "name", name, "mode", mode)
		denyAll = true
	}

	disabled, _, disabledErr := unstructured.NestedBool(u.Object, "spec", "disabled")
	if disabledErr != nil {
		slog.Warn("Failed to parse HTTPAccessPolicy disabled; failing closed", "namespace", ns, "name", name, "error", disabledErr)
		disabled = false
		denyAll = true
	}

	targetRoutes, routesErr := parseNonEmptyStringSlice(u, "targetRouteNames")
	if routesErr != nil {
		slog.Warn("Invalid HTTPAccessPolicy targetRouteNames; failing closed", "namespace", ns, "name", name, "error", routesErr)
		denyAll = true
	}
	targetSvcs, svcsErr := parseNonEmptyStringSlice(u, "targetServiceNames")
	if svcsErr != nil {
		slog.Warn("Invalid HTTPAccessPolicy targetServiceNames; failing closed", "namespace", ns, "name", name, "error", svcsErr)
		denyAll = true
	}
	targetPools, poolsErr := parseNonEmptyStringSlice(u, "targetInferencePoolNames")
	if poolsErr != nil {
		slog.Warn("Invalid HTTPAccessPolicy targetInferencePoolNames; failing closed", "namespace", ns, "name", name, "error", poolsErr)
		denyAll = true
	}

	allowedRules, allowedErr := parseCIDRRules(u, "allowedCIDRs")
	deniedRules, deniedErr := parseCIDRRules(u, "deniedCIDRs")
	if allowedErr != nil {
		slog.Warn("Failed to parse HTTPAccessPolicy allowedCIDRs; failing closed", "namespace", ns, "name", name, "error", allowedErr)
		denyAll = true
	}
	if deniedErr != nil {
		slog.Warn("Failed to parse HTTPAccessPolicy deniedCIDRs; failing closed", "namespace", ns, "name", name, "error", deniedErr)
		denyAll = true
	}

	pol := AccessPolicy{
		Namespace:                ns,
		Name:                     name,
		Mode:                     mode,
		Disabled:                 disabled,
		DenyAll:                  denyAll,
		TargetRouteNames:         targetRoutes,
		TargetServiceNames:       targetSvcs,
		TargetInferencePoolNames: targetPools,
		AllowedCIDRs:             allowedRules,
		DeniedCIDRs:              deniedRules,
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.policiesByNS[ns] == nil {
		s.policiesByNS[ns] = map[string]AccessPolicy{}
	}
	s.policiesByNS[ns][name] = pol
}

// DeleteAccessPolicy removes an HTTPAccessPolicy from the store.
func (s *Store) DeleteAccessPolicy(ns, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m := s.policiesByNS[ns]; m != nil {
		delete(m, name)
		if len(m) == 0 {
			delete(s.policiesByNS, ns)
		}
	}
}

func (s *Store) lookup(host string) (RoutePolicy, []AccessPolicy, SecretCredentials, bool, bool) {
	nh := normalizeHost(host)
	s.mu.RLock()
	defer s.mu.RUnlock()

	pol, ok := s.matchHostLocked(nh)
	if !ok {
		return RoutePolicy{}, nil, SecretCredentials{}, false, false
	}

	var matchedPolicies []AccessPolicy
	for _, ap := range s.policiesByNS[pol.Namespace] {
		if ap.matchesRoute(pol) {
			matchedPolicies = append(matchedPolicies, ap)
		}
	}

	if pol.SecretName == "" {
		return pol, matchedPolicies, SecretCredentials{}, true, false
	}
	creds, secOK := s.secrets[pol.Namespace+"/"+pol.SecretName]
	return pol, matchedPolicies, creds, true, secOK
}

// matchHostLocked implements Gateway API hostname matching precedence:
//  1. Exact match (foo.dev.example.com)
//  2. Longest wildcard suffix match (*.dev.example.com before *.example.com)
//  3. Hostless listener-level default route ("")
//
// An unaccepted (pending) more-specific route from another namespace cannot shadow an
// already Accepted=True wildcard/default route in a different namespace.
func (s *Store) matchHostLocked(nh string) (RoutePolicy, bool) {
	var pendingCandidate *RoutePolicy
	consider := func(pol RoutePolicy) (RoutePolicy, bool) {
		if pol.Accepted {
			if pendingCandidate != nil && pendingCandidate.Namespace == pol.Namespace {
				return *pendingCandidate, true
			}
			return pol, true
		}
		if pendingCandidate == nil {
			cp := pol
			pendingCandidate = &cp
		}
		return RoutePolicy{}, false
	}

	if nh != "" {
		if pol, ok := s.hostIndex[nh]; ok {
			if win, done := consider(pol); done {
				return win, true
			}
		}
		// Walk progressively shorter suffixes for wildcard match.
		// Gateway API *.example.com matches a.example.com and a.b.example.com,
		// but never example.com itself.
		rest := nh
		for {
			dot := strings.IndexByte(rest, '.')
			if dot < 0 || dot+1 >= len(rest) {
				break
			}
			rest = rest[dot+1:]
			if pol, ok := s.hostIndex["*."+rest]; ok {
				if win, done := consider(pol); done {
					return win, true
				}
			}
		}
	}
	if pol, ok := s.hostIndex[""]; ok {
		if win, done := consider(pol); done {
			return win, true
		}
	}
	if pendingCandidate != nil {
		return *pendingCandidate, true
	}
	return RoutePolicy{}, false
}

func (s *Store) lookupBasicCache(key basicCacheKey) (string, bool) {
	s.basicCacheMu.RLock()
	user, ok := s.basicCache[key]
	s.basicCacheMu.RUnlock()
	return user, ok
}

func (s *Store) storeBasicCache(key basicCacheKey, user string) {
	s.basicCacheMu.Lock()
	if len(s.basicCache) >= maxBasicCacheEntries {
		clear(s.basicCache)
	}
	s.basicCache[key] = user
	s.basicCacheMu.Unlock()
}

func (s *Store) purgeBasicCache(secretKey string) {
	s.basicCacheMu.Lock()
	for k := range s.basicCache {
		if k.secretKey == secretKey {
			delete(s.basicCache, k)
		}
	}
	s.basicCacheMu.Unlock()
}

// CheckRequest holds the normalized inputs for a single ext_authz check (HTTP or gRPC).
type CheckRequest struct {
	Host                  string
	XForwardedHost        string
	XEnvoyExternalAddress string
	XForwardedFor         string
	TrustedClientIPValue  string
	// SourcePeerIP is the gateway-verified downstream client peer IP from gRPC
	// AttributeContext.Source.Address.SocketAddress.Address (never HTTP proxy RemoteAddr).
	SourcePeerIP string
	Authorization string
	XAPIKey       string
	// InvalidAuthHeaders marks requests carrying multiple Authorization or X-Api-Key headers.
	InvalidAuthHeaders bool
}

// Decision represents the outcome of evaluating an ext_authz check.
type Decision struct {
	Allowed         bool
	StatusCode      int
	WWWAuthenticate string
	JSONBody        string
	TextBody        string
	HeadersToSet    map[string]string
	HeadersToRemove []string
}

// Handler implements HTTP (and backs gRPC) ext_authz backed by a Store.
type Handler struct {
	Store *Store
	Realm string
	Now   func() time.Time

	// Ready, when non-nil, must return true before checks are evaluated.
	// While false, Evaluate/ServeHTTP fails closed with 503 Service Unavailable.
	Ready func() bool

	// UnknownHostPolicy controls behavior when no route matches the request host:
	// "deny" (default, returns 403 Forbidden) or "allow" (returns 200 OK with auth headers cleared).
	UnknownHostPolicy string

	// TrustXForwardedHost, when true, prefers X-Forwarded-Host over r.Host (:authority).
	// Defaults to false so clients cannot spoof X-Forwarded-Host to bypass auth.
	TrustXForwardedHost bool

	// OwnHosts lists normalized hostnames of gateway-authz itself. When TrustXForwardedHost
	// is false and r.Host matches an own service host, X-Forwarded-Host is used as fallback.
	OwnHosts []string

	// TrustedClientIPHeader optionally names a gateway-overwritten header (e.g. "X-Client-IP")
	// to trust for client IP extraction. Empty by default (X-Client-IP is NOT trusted).
	TrustedClientIPHeader string

	// TrustXEnvoyExternalAddress, when true, trusts X-Envoy-External-Address for client IP
	// extraction. Disabled by default so non-Envoy gateways cannot be bypassed via header spoofing.
	TrustXEnvoyExternalAddress bool

	// XFFNumTrustedHops is the number of trusted proxies appending to X-Forwarded-For,
	// extracted right-to-left in HTTP ext_authz. Defaults to 1 when <= 0 unless XFFDisabled is true.
	XFFNumTrustedHops int

	// XFFDisabled disables X-Forwarded-For client IP extraction entirely (e.g. --xff-num-trusted-hops=0).
	XFFDisabled bool

	// GRPCTrustXFF, when true, prefers X-Forwarded-For over gRPC AttributeContext.Source.Address.
	// Disabled by default because gateways populate AttributeContext.Source with the verified peer IP.
	GRPCTrustXFF bool

	// MaxConcurrentBcrypt bounds concurrent bcrypt verifications to prevent CPU DoS.
	// Defaults to max(4, runtime.NumCPU()*2) when <= 0.
	MaxConcurrentBcrypt int

	bcryptOnce sync.Once
	bcryptSem  chan struct{}
}

func (h *Handler) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

func (h *Handler) getBcryptSem() chan struct{} {
	h.bcryptOnce.Do(func() {
		limit := h.MaxConcurrentBcrypt
		if limit <= 0 {
			limit = max(4, runtime.NumCPU()*2)
		}
		h.bcryptSem = make(chan struct{}, limit)
	})
	return h.bcryptSem
}

func (h *Handler) resolveHost(req CheckRequest) string {
	if h.TrustXForwardedHost {
		if xfh := lastCSVToken(req.XForwardedHost); xfh != "" {
			return xfh
		}
		return req.Host
	}
	host := req.Host
	if len(h.OwnHosts) > 0 {
		if xfh := lastCSVToken(req.XForwardedHost); xfh != "" {
			nh := normalizeHost(host)
			if nh != "" {
				for _, own := range h.OwnHosts {
					if nh == normalizeHost(own) {
						return xfh
					}
				}
			}
		}
	}
	return host
}

func (h *Handler) unknownHostPolicy() string {
	if strings.EqualFold(strings.TrimSpace(h.UnknownHostPolicy), UnknownHostPolicyAllow) {
		return UnknownHostPolicyAllow
	}
	return UnknownHostPolicyDeny
}

// Evaluate runs the full ext_authz policy evaluation and returns a Decision.
func (h *Handler) Evaluate(ctx context.Context, req CheckRequest) Decision {
	if h == nil || h.Store == nil || (h.Ready != nil && !h.Ready()) {
		return Decision{
			Allowed:    false,
			StatusCode: http.StatusServiceUnavailable,
			TextBody:   "Service Unavailable",
		}
	}

	host := h.resolveHost(req)
	pol, accessPolicies, creds, routeFound, secretFound := h.Store.lookup(host)
	if !routeFound {
		if h.unknownHostPolicy() == UnknownHostPolicyAllow {
			return Decision{
				Allowed:         true,
				StatusCode:      http.StatusOK,
				HeadersToRemove: slices.Clone(authIdentityHeaders),
			}
		}
		return Decision{
			Allowed:    false,
			StatusCode: http.StatusForbidden,
			TextBody:   "Forbidden",
		}
	}

	// 1. Evaluate IP CIDR access policies before Basic/Bearer auth.
	if len(accessPolicies) > 0 {
		clientIP, ok := h.extractClientIP(req)
		if !ok || !evaluateIPAccess(clientIP, accessPolicies, h.now()) {
			return denyIPDecision(pol.Mode == ModeBearer)
		}
	}

	// 2. Presence of auth.scclabs.dev/mode enables private auth; omitted passes through
	//    with all X-Auth-* identity headers cleared so clients cannot spoof them.
	if pol.Mode == "" || pol.Mode == "none" {
		return Decision{
			Allowed:         true,
			StatusCode:      http.StatusOK,
			HeadersToRemove: slices.Clone(authIdentityHeaders),
		}
	}

	realm := h.Realm
	if realm == "" {
		realm = "Gateway"
	}

	switch pol.Mode {
	case ModeBasic:
		if !secretFound || req.InvalidAuthHeaders || len(creds.BasicUsers) == 0 {
			return denyBasicDecision(realm)
		}
		rawUser, rawPass, syntaxOK := parseBasicCredentials(req.Authorization)
		if !syntaxOK {
			return denyBasicDecision(realm)
		}
		ck := basicCacheKey{
			secretKey: pol.Namespace + "/" + pol.SecretName,
			rv:        creds.ResourceVersion,
			authHash:  sha256.Sum256([]byte(req.Authorization)),
		}
		user, ok := h.Store.lookupBasicCache(ck)
		if !ok {
			sem := h.getBcryptSem()
			select {
			case sem <- struct{}{}:
				user, ok = verifyBasicCredentials(rawUser, rawPass, creds)
				<-sem
			case <-ctx.Done():
				return Decision{
					Allowed:    false,
					StatusCode: http.StatusServiceUnavailable,
					TextBody:   "Service Unavailable",
				}
			default:
				return Decision{
					Allowed:    false,
					StatusCode: http.StatusTooManyRequests,
					TextBody:   "Too Many Requests",
				}
			}
			if ok {
				h.Store.storeBasicCache(ck, user)
			}
		}
		if !ok {
			return denyBasicDecision(realm)
		}
		remove := []string{HeaderAuthKeyID}
		if pol.StripAuthorization {
			remove = append(remove, "authorization")
		}
		return Decision{
			Allowed:    true,
			StatusCode: http.StatusOK,
			HeadersToSet: map[string]string{
				HeaderAuthUser:      user,
				HeaderAuthNamespace: pol.Namespace,
				HeaderAuthRoute:     pol.Name,
			},
			HeadersToRemove: remove,
		}

	case ModeBearer:
		if !secretFound || req.InvalidAuthHeaders {
			return denyBearerDecision()
		}
		keyID, ok := verifyBearer(req.Authorization, req.XAPIKey, creds, h.now())
		if !ok {
			return denyBearerDecision()
		}
		remove := []string{HeaderAuthUser}
		if pol.StripAuthorization {
			remove = append(remove, "authorization", "x-api-key")
		}
		return Decision{
			Allowed:    true,
			StatusCode: http.StatusOK,
			HeadersToSet: map[string]string{
				HeaderAuthKeyID:     keyID,
				HeaderAuthNamespace: pol.Namespace,
				HeaderAuthRoute:     pol.Name,
			},
			HeadersToRemove: remove,
		}

	default:
		// Unknown auth mode fails closed.
		return Decision{
			Allowed:    false,
			StatusCode: http.StatusForbidden,
			TextBody:   "Forbidden",
		}
	}
}

// ServeHTTP evaluates IP access policies and gateway authentication for an incoming HTTP ext_authz check.
// Note: r.RemoteAddr in HTTP ext_authz is the Gateway proxy pod's TCP socket (not the end-user client),
// so SourcePeerIP is intentionally left empty here.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	authVals := r.Header.Values("Authorization")
	apiKeyVals := r.Header.Values("X-Api-Key")
	req := CheckRequest{
		Host:                  r.Host,
		XForwardedHost:        joinHeaderValues(r.Header.Values("X-Forwarded-Host")),
		XEnvoyExternalAddress: joinHeaderValues(r.Header.Values("X-Envoy-External-Address")),
		XForwardedFor:         joinHeaderValues(r.Header.Values("X-Forwarded-For")),
		Authorization:         r.Header.Get("Authorization"),
		XAPIKey:               r.Header.Get("X-Api-Key"),
		InvalidAuthHeaders:    len(authVals) > 1 || len(apiKeyVals) > 1,
	}
	if h != nil && h.TrustedClientIPHeader != "" {
		req.TrustedClientIPValue = joinHeaderValues(r.Header.Values(h.TrustedClientIPHeader))
	}

	dec := h.Evaluate(r.Context(), req)
	if dec.Allowed {
		// Always clear identity headers that are not set on this decision so Envoy's
		// headersToUpstreamOnAllow overwrites any client-spoofed values.
		for _, hdr := range authIdentityHeaders {
			w.Header().Set(hdr, "")
		}
		for k, v := range dec.HeadersToSet {
			w.Header().Set(k, v)
		}
		w.WriteHeader(http.StatusOK)
		return
	}

	if dec.WWWAuthenticate != "" {
		w.Header().Set("WWW-Authenticate", dec.WWWAuthenticate)
	}
	if dec.JSONBody != "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(dec.StatusCode)
		_, _ = w.Write([]byte(dec.JSONBody))
		return
	}
	http.Error(w, dec.TextBody, dec.StatusCode)
}

func evaluateIPAccess(ip netip.Addr, policies []AccessPolicy, now time.Time) bool {
	// Any malformed policy fails closed (DenyAll).
	for _, ap := range policies {
		if ap.DenyAll {
			return false
		}
	}
	// Denied CIDRs take precedence across all matching policies.
	for _, ap := range policies {
		for _, rule := range ap.DeniedCIDRs {
			if rule.activeAt(now) && rule.Prefix.Contains(ip) {
				return false
			}
		}
	}
	// Every matching AllowList policy must permit the IP (fail-closed if empty/expired).
	for _, ap := range policies {
		if ap.Mode == AccessModeDenyOnly {
			continue
		}
		allowed := false
		for _, rule := range ap.AllowedCIDRs {
			if rule.activeAt(now) && rule.Prefix.Contains(ip) {
				allowed = true
				break
			}
		}
		if !allowed {
			return false
		}
	}
	return true
}

func (h *Handler) extractClientIP(req CheckRequest) (netip.Addr, bool) {
	if h.TrustedClientIPHeader != "" {
		if strings.TrimSpace(req.TrustedClientIPValue) != "" {
			return parseSingleIP(req.TrustedClientIPValue)
		}
		if strings.TrimSpace(req.SourcePeerIP) != "" {
			return parseSingleIP(req.SourcePeerIP)
		}
		return netip.Addr{}, false
	}
	if h.TrustXEnvoyExternalAddress {
		if strings.TrimSpace(req.XEnvoyExternalAddress) != "" {
			return parseSingleIP(req.XEnvoyExternalAddress)
		}
	}
	if strings.TrimSpace(req.SourcePeerIP) != "" && !h.GRPCTrustXFF {
		return parseSingleIP(req.SourcePeerIP)
	}
	if !h.XFFDisabled {
		if xff := strings.TrimSpace(req.XForwardedFor); xff != "" {
			parts := strings.Split(xff, ",")
			hops := h.XFFNumTrustedHops
			if hops <= 0 {
				hops = 1
			}
			idx := len(parts) - hops
			if idx >= 0 && idx < len(parts) {
				if addr, ok := parseSingleIP(parts[idx]); ok {
					return addr, true
				}
			}
			return netip.Addr{}, false
		}
	}
	if strings.TrimSpace(req.SourcePeerIP) != "" {
		return parseSingleIP(req.SourcePeerIP)
	}
	return netip.Addr{}, false
}

func joinHeaderValues(vals []string) string {
	if len(vals) == 0 {
		return ""
	}
	if len(vals) == 1 {
		return vals[0]
	}
	return strings.Join(vals, ", ")
}

func lastCSVToken(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if idx := strings.LastIndexByte(raw, ','); idx >= 0 {
		return strings.TrimSpace(raw[idx+1:])
	}
	return raw
}

func parseSingleIP(raw string) (netip.Addr, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return netip.Addr{}, false
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	raw = strings.TrimPrefix(strings.TrimSuffix(raw, "]"), "[")
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func denyIPDecision(jsonResp bool) Decision {
	if jsonResp {
		return Decision{
			Allowed:    false,
			StatusCode: http.StatusForbidden,
			JSONBody:   `{"error":{"message":"IP address not allowed","type":"access_denied"}}` + "\n",
		}
	}
	return Decision{
		Allowed:    false,
		StatusCode: http.StatusForbidden,
		TextBody:   "Forbidden",
	}
}

func denyBasicDecision(realm string) Decision {
	return Decision{
		Allowed:         false,
		StatusCode:      http.StatusUnauthorized,
		WWWAuthenticate: `Basic realm="` + strings.ReplaceAll(realm, `"`, "") + `"`,
		TextBody:        "Unauthorized",
	}
}

func denyBearerDecision() Decision {
	return Decision{
		Allowed:    false,
		StatusCode: http.StatusUnauthorized,
		JSONBody:   `{"error":{"message":"Unauthorized","type":"authentication_error"}}` + "\n",
	}
}

// constantTimeEqual compares SHA-256 digests in constant time to avoid leaking secret length.
func constantTimeEqual(a, b []byte) bool {
	ha := sha256.Sum256(a)
	hb := sha256.Sum256(b)
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

func parseBasicCredentials(authHeader string) (string, string, bool) {
	const prefix = "Basic "
	if len(authHeader) <= len(prefix) || !strings.EqualFold(authHeader[:len(prefix)], prefix) {
		return "", "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(authHeader[len(prefix):]))
	if err != nil {
		return "", "", false
	}
	user, pass, ok := strings.Cut(string(decoded), ":")
	if !ok || user == "" || hasControlChars(user) {
		return "", "", false
	}
	return user, pass, true
}

func verifyBasicCredentials(user, pass string, creds SecretCredentials) (string, bool) {
	if len(creds.BasicUsers) == 0 {
		return "", false
	}
	entry, exists := creds.BasicUsers[user]
	if !exists {
		// Equalize timing for unknown usernames so attackers cannot enumerate valid users.
		_ = bcrypt.CompareHashAndPassword(getDummyBcryptHash(), []byte(pass))
		return "", false
	}
	if len(entry.bcryptHash) > 0 {
		if bcrypt.CompareHashAndPassword(entry.bcryptHash, []byte(pass)) == nil {
			return user, true
		}
		return "", false
	}
	if len(entry.plaintext) > 0 && constantTimeEqual(entry.plaintext, []byte(pass)) {
		return user, true
	}
	return "", false
}

func verifyBearer(authHeader, apiKeyHeader string, creds SecretCredentials, now time.Time) (string, bool) {
	if len(creds.BearerKeys) == 0 {
		return "", false
	}
	var candidate string
	const prefix = "Bearer "
	if len(authHeader) > len(prefix) && strings.EqualFold(authHeader[:len(prefix)], prefix) {
		candidate = strings.TrimSpace(authHeader[len(prefix):])
	} else if trimmed := strings.TrimSpace(apiKeyHeader); trimmed != "" {
		candidate = trimmed
	}
	if candidate == "" {
		return "", false
	}
	candHash := sha256.Sum256([]byte(candidate))
	matched := false
	matchedID := ""
	for _, entry := range creds.BearerKeys {
		// Always execute constant-time comparison across all entries so timing
		// does not reveal key position or expiration state.
		hashMatch := subtle.ConstantTimeCompare(entry.tokenHash[:], candHash[:]) == 1
		if hashMatch && entry.activeAt(now) {
			matched = true
			matchedID = entry.keyID
		}
	}
	return matchedID, matched
}

func extractBackendServices(u *unstructured.Unstructured) []string {
	return extractBackendRefNames(u, func(group, kind string) bool {
		return (group == "" || group == "core") && (kind == "" || kind == "Service")
	})
}

func extractBackendInferencePools(u *unstructured.Unstructured) []string {
	return extractBackendRefNames(u, func(group, kind string) bool {
		return group == inferencePoolGroup && kind == "InferencePool"
	})
}

func extractBackendRefNames(u *unstructured.Unstructured, match func(group, kind string) bool) []string {
	routeNS := u.GetNamespace()
	rules, _, _ := unstructured.NestedSlice(u.Object, "spec", "rules")
	var out []string
	for _, rawRule := range rules {
		rule, ok := rawRule.(map[string]any)
		if !ok {
			continue
		}
		refs, _, _ := unstructured.NestedSlice(rule, "backendRefs")
		for _, rawRef := range refs {
			ref, ok := rawRef.(map[string]any)
			if !ok {
				continue
			}
			group, _, err := unstructured.NestedString(ref, "group")
			if err != nil {
				continue
			}
			kind, _, err := unstructured.NestedString(ref, "kind")
			if err != nil {
				continue
			}
			if !match(group, kind) {
				continue
			}
			refNS, _, err := unstructured.NestedString(ref, "namespace")
			if err != nil || (refNS != "" && refNS != routeNS) {
				continue
			}
			name, _, err := unstructured.NestedString(ref, "name")
			if err != nil {
				continue
			}
			name = strings.TrimSpace(name)
			if name != "" && !slices.Contains(out, name) {
				out = append(out, name)
			}
		}
	}
	return out
}

func parseNonEmptyStringSlice(u *unstructured.Unstructured, field string) ([]string, error) {
	items, found, err := unstructured.NestedStringSlice(u.Object, "spec", field)
	if err != nil {
		return nil, err
	}
	if !found || len(items) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(items))
	for i, item := range items {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" {
			return nil, fmt.Errorf("%s[%d]: must not be empty", field, i)
		}
		if !slices.Contains(out, trimmed) {
			out = append(out, trimmed)
		}
	}
	return out, nil
}

func parseCIDRRules(u *unstructured.Unstructured, field string) ([]CIDRRule, error) {
	items, _, err := unstructured.NestedSlice(u.Object, "spec", field)
	if err != nil {
		return nil, err
	}
	out := make([]CIDRRule, 0, len(items))
	for i, raw := range items {
		m, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s[%d]: expected object", field, i)
		}
		cidrStr, _, err := unstructured.NestedString(m, "cidr")
		if err != nil {
			return nil, fmt.Errorf("%s[%d].cidr: %w", field, i, err)
		}
		prefix, err := parsePrefixOrAddr(cidrStr)
		if err != nil {
			return nil, fmt.Errorf("%s[%d].cidr %q: %w", field, i, cidrStr, err)
		}
		rule := CIDRRule{Prefix: prefix}
		expStr, _, err := unstructured.NestedString(m, "expiresAt")
		if err != nil {
			return nil, fmt.Errorf("%s[%d].expiresAt: %w", field, i, err)
		}
		if strings.TrimSpace(expStr) != "" {
			t, err := time.Parse(time.RFC3339, strings.TrimSpace(expStr))
			if err != nil {
				return nil, fmt.Errorf("%s[%d].expiresAt %q: %w", field, i, expStr, err)
			}
			rule.ExpiresAt = &t
		}
		out = append(out, rule)
	}
	return out, nil
}

func parsePrefixOrAddr(raw string) (netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if p, err := netip.ParsePrefix(raw); err == nil {
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked(), nil
		}
		return p.Masked(), nil
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Prefix{}, err
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func parseSecretCredentials(data map[string][]byte) SecretCredentials {
	out := SecretCredentials{
		BasicUsers: map[string]basicEntry{},
	}
	if raw := strings.TrimSpace(string(data["htpasswd"])); raw != "" {
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			user, hash, ok := strings.Cut(line, ":")
			user = strings.TrimSpace(user)
			hash = strings.TrimSpace(hash)
			if !ok || user == "" || hash == "" || hasControlChars(user) {
				continue
			}
			if strings.HasPrefix(hash, "$2a$") || strings.HasPrefix(hash, "$2b$") || strings.HasPrefix(hash, "$2y$") {
				out.BasicUsers[user] = basicEntry{bcryptHash: []byte(hash)}
			} else {
				out.BasicUsers[user] = basicEntry{plaintext: []byte(hash)}
			}
		}
	}
	if u := strings.TrimSpace(string(data["username"])); u != "" && !hasControlChars(u) && len(data["password"]) > 0 {
		if _, exists := out.BasicUsers[u]; !exists {
			if pw := strings.TrimRight(string(data["password"]), "\r\n"); pw != "" {
				out.BasicUsers[u] = basicEntry{plaintext: []byte(pw)}
			}
		}
	}
	if raw := strings.TrimSpace(string(data["tokens"])); raw != "" {
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if entry, ok := parseBearerTokenLine(line); ok {
				out.BearerKeys = append(out.BearerKeys, entry)
			}
		}
	}
	if raw := strings.TrimSpace(string(data["token"])); raw != "" {
		if entry, ok := parseBearerSingleToken(raw); ok {
			dup := false
			for _, existing := range out.BearerKeys {
				if subtle.ConstantTimeCompare(existing.tokenHash[:], entry.tokenHash[:]) == 1 {
					dup = true
					break
				}
			}
			if !dup {
				out.BearerKeys = append(out.BearerKeys, entry)
			}
		}
	}
	return out
}

func parseBearerTokenLine(line string) (bearerEntry, bool) {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return bearerEntry{}, false
	}
	expiresAt, ok := parseBearerAttributes(fields[1:])
	if !ok {
		return bearerEntry{}, false
	}

	credPart := fields[0]
	keyID := "default"
	tokenSpec := credPart
	if !strings.HasPrefix(credPart, bearerSHA256Prefix) {
		if id, rest, hasColon := strings.Cut(credPart, ":"); hasColon {
			id = strings.TrimSpace(id)
			rest = strings.TrimSpace(rest)
			if id == "" || rest == "" || hasControlChars(id) {
				return bearerEntry{}, false
			}
			keyID = id
			tokenSpec = rest
		}
	}

	digest, ok := parseBearerTokenDigest(tokenSpec)
	if !ok {
		return bearerEntry{}, false
	}
	return bearerEntry{
		keyID:     keyID,
		tokenHash: digest,
		expiresAt: expiresAt,
	}, true
}

func parseBearerSingleToken(raw string) (bearerEntry, bool) {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return bearerEntry{}, false
	}
	expiresAt, ok := parseBearerAttributes(fields[1:])
	if !ok {
		return bearerEntry{}, false
	}
	digest, ok := parseBearerTokenDigest(fields[0])
	if !ok {
		return bearerEntry{}, false
	}
	return bearerEntry{
		keyID:     "default",
		tokenHash: digest,
		expiresAt: expiresAt,
	}, true
}

func parseBearerAttributes(attrs []string) (*time.Time, bool) {
	var expiresAt *time.Time
	for _, attr := range attrs {
		k, v, ok := strings.Cut(attr, "=")
		if !ok || strings.TrimSpace(v) == "" {
			slog.Warn("Invalid bearer token attribute; skipping entry", "attribute", attr)
			return nil, false
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "expires", "expiresat":
			if expiresAt != nil {
				slog.Warn("Duplicate bearer token expiration attribute; skipping entry")
				return nil, false
			}
			t, err := time.Parse(time.RFC3339, strings.TrimSpace(v))
			if err != nil {
				slog.Warn("Invalid bearer token expiration timestamp; skipping entry", "value", v, "error", err)
				return nil, false
			}
			expiresAt = &t
		default:
			slog.Warn("Unknown bearer token attribute; skipping entry", "key", k)
			return nil, false
		}
	}
	return expiresAt, true
}

func parseBearerTokenDigest(tokenSpec string) ([32]byte, bool) {
	if tokenSpec == "" {
		return [32]byte{}, false
	}
	if strings.HasPrefix(tokenSpec, bearerSHA256Prefix) {
		hexPart := tokenSpec[len(bearerSHA256Prefix):]
		if len(hexPart) != 64 {
			slog.Warn("Invalid sha256 bearer token length; skipping entry", "length", len(hexPart))
			return [32]byte{}, false
		}
		decoded, err := hex.DecodeString(hexPart)
		if err != nil || len(decoded) != 32 {
			slog.Warn("Invalid sha256 bearer token hex; skipping entry", "error", err)
			return [32]byte{}, false
		}
		var out [32]byte
		copy(out[:], decoded)
		return out, true
	}
	return sha256.Sum256([]byte(tokenSpec)), true
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func normalizeHost(raw string) string {
	h := strings.TrimSpace(raw)
	if h == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	h = strings.ToLower(strings.TrimRight(h, "."))
	if h == "" {
		return ""
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if c <= 0x20 || c >= 0x7f || c == ',' || c == '/' || c == '\\' || c == '@' || c == '?' || c == '#' {
			return ""
		}
	}
	if strings.Contains(h, ":") {
		if _, err := netip.ParseAddr(h); err != nil {
			return ""
		}
	}
	return h
}
