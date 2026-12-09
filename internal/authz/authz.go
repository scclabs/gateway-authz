package authz

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net"
	"net/http"
	"net/netip"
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

	ModeBasic  = "basic"
	ModeBearer = "bearer"

	AccessModeAllowList = "AllowList"
	AccessModeDenyOnly  = "DenyOnly"

	maxBasicCacheEntries = 4096
)

// RoutePolicy holds the parsed authentication policy for one HTTPRoute/GRPCRoute.
type RoutePolicy struct {
	Namespace          string
	Name               string
	Hostnames          []string
	BackendServices    []string
	Mode               string
	SecretName         string
	StripAuthorization bool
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
	Namespace          string
	Name               string
	Mode               string // AllowList (default) or DenyOnly
	Disabled           bool
	TargetRouteNames   []string
	TargetServiceNames []string
	AllowedCIDRs       []CIDRRule
	DeniedCIDRs        []CIDRRule
}

func (p AccessPolicy) matchesRoute(pol RoutePolicy) bool {
	if p.Disabled {
		return false
	}
	if len(p.TargetRouteNames) == 0 && len(p.TargetServiceNames) == 0 {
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
	keyID string
	token []byte
}

type basicCacheKey struct {
	secretKey string
	rv        string
	authHash  [32]byte
}

// Store maintains an in-memory, concurrency-safe index of routes by hostname,
// IP access policies by namespace, and credentials by namespace/secretName.
type Store struct {
	mu           sync.RWMutex
	routesByKey  map[string]RoutePolicy             // "ns/name" -> policy
	hostIndex    map[string]RoutePolicy             // normalized host -> policy
	secrets      map[string]SecretCredentials       // "ns/name" -> credentials
	policiesByNS map[string]map[string]AccessPolicy // ns -> name -> policy

	basicCacheMu sync.RWMutex
	basicCache   map[basicCacheKey]string // key -> verified username
}

// NewStore creates an empty Store.
func NewStore() *Store {
	return &Store{
		routesByKey:  map[string]RoutePolicy{},
		hostIndex:    map[string]RoutePolicy{},
		secrets:      map[string]SecretCredentials{},
		policiesByNS: map[string]map[string]AccessPolicy{},
		basicCache:   map[basicCacheKey]string{},
	}
}

// UpsertRoute updates the store from an unstructured HTTPRoute or GRPCRoute.
func (s *Store) UpsertRoute(u *unstructured.Unstructured) {
	if u == nil {
		return
	}
	ns, name := u.GetNamespace(), u.GetName()
	key := ns + "/" + name
	ann := u.GetAnnotations()
	mode := strings.ToLower(strings.TrimSpace(ann[AnnotationMode]))
	secretName := strings.TrimSpace(ann[AnnotationSecret])
	strip := mode == ModeBearer
	if raw, ok := ann[AnnotationStripAuthorization]; ok {
		strip = strings.EqualFold(strings.TrimSpace(raw), "true")
	}

	rawHosts, _, _ := unstructured.NestedStringSlice(u.Object, "spec", "hostnames")
	hosts := make([]string, 0, len(rawHosts))
	for _, h := range rawHosts {
		if nh := normalizeHost(h); nh != "" {
			hosts = append(hosts, nh)
		}
	}

	pol := RoutePolicy{
		Namespace:          ns,
		Name:               name,
		Hostnames:          hosts,
		BackendServices:    extractBackendServices(u),
		Mode:               mode,
		SecretName:         secretName,
		StripAuthorization: strip,
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if prev, ok := s.routesByKey[key]; ok {
		for _, h := range prev.Hostnames {
			if cur, exists := s.hostIndex[h]; exists && cur.Namespace == ns && cur.Name == name {
				delete(s.hostIndex, h)
			}
		}
	}
	s.routesByKey[key] = pol
	for _, h := range hosts {
		s.hostIndex[h] = pol
	}
}

// DeleteRoute removes an HTTPRoute or GRPCRoute from the store.
func (s *Store) DeleteRoute(ns, name string) {
	key := ns + "/" + name
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, ok := s.routesByKey[key]
	if !ok {
		return
	}
	delete(s.routesByKey, key)
	for _, h := range prev.Hostnames {
		if cur, exists := s.hostIndex[h]; exists && cur.Namespace == ns && cur.Name == name {
			delete(s.hostIndex, h)
		}
	}
}

// UpsertSecret parses and stores credentials from a Kubernetes Secret.
func (s *Store) UpsertSecret(sec *corev1.Secret) {
	if sec == nil {
		return
	}
	creds := parseSecretCredentials(sec.Data)
	creds.ResourceVersion = sec.ResourceVersion
	key := sec.Namespace + "/" + sec.Name
	s.mu.Lock()
	s.secrets[key] = creds
	s.mu.Unlock()
}

// DeleteSecret removes a Secret from the store.
func (s *Store) DeleteSecret(ns, name string) {
	s.mu.Lock()
	delete(s.secrets, ns+"/"+name)
	s.mu.Unlock()
}

// UpsertAccessPolicy parses and stores an unstructured HTTPAccessPolicy.
func (s *Store) UpsertAccessPolicy(u *unstructured.Unstructured) {
	if u == nil {
		return
	}
	ns, name := u.GetNamespace(), u.GetName()
	mode, _, _ := unstructured.NestedString(u.Object, "spec", "mode")
	if strings.TrimSpace(mode) == "" {
		mode = AccessModeAllowList
	}
	disabled, _, _ := unstructured.NestedBool(u.Object, "spec", "disabled")
	targetRoutes, _, _ := unstructured.NestedStringSlice(u.Object, "spec", "targetRouteNames")
	targetSvcs, _, _ := unstructured.NestedStringSlice(u.Object, "spec", "targetServiceNames")

	pol := AccessPolicy{
		Namespace:          ns,
		Name:               name,
		Mode:               mode,
		Disabled:           disabled,
		TargetRouteNames:   targetRoutes,
		TargetServiceNames: targetSvcs,
		AllowedCIDRs:       parseCIDRRules(u, "allowedCIDRs"),
		DeniedCIDRs:        parseCIDRRules(u, "deniedCIDRs"),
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
	pol, ok := s.hostIndex[nh]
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

// Handler implements HTTP ext_authz backed by a Store.
type Handler struct {
	Store *Store
	Realm string
	Now   func() time.Time
}

func (h *Handler) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

// ServeHTTP evaluates IP access policies and gateway authentication for an incoming ext_authz check.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := r.Header.Get("X-Forwarded-Host")
	if strings.TrimSpace(host) == "" {
		host = r.Host
	}
	pol, accessPolicies, creds, routeFound, secretFound := h.Store.lookup(host)
	if !routeFound {
		w.WriteHeader(http.StatusOK)
		return
	}

	// 1. Evaluate IP CIDR access policies before Basic/Bearer auth.
	if len(accessPolicies) > 0 {
		clientIP, ok := extractClientIP(r)
		if !ok || !evaluateIPAccess(clientIP, accessPolicies, h.now()) {
			denyIP(w, pol.Mode == ModeBearer)
			return
		}
	}

	// 2. Presence of auth.scclabs.dev/mode enables private auth; omitted passes through.
	if pol.Mode == "" || pol.Mode == "none" {
		w.WriteHeader(http.StatusOK)
		return
	}

	realm := h.Realm
	if realm == "" {
		realm = "Gateway"
	}

	switch pol.Mode {
	case ModeBasic:
		if !secretFound {
			denyBasic(w, realm)
			return
		}
		authHeader := r.Header.Get("Authorization")
		ck := basicCacheKey{
			secretKey: pol.Namespace + "/" + pol.SecretName,
			rv:        creds.ResourceVersion,
			authHash:  sha256.Sum256([]byte(authHeader)),
		}
		user, ok := h.Store.lookupBasicCache(ck)
		if !ok {
			user, ok = verifyBasic(authHeader, creds)
			if ok {
				h.Store.storeBasicCache(ck, user)
			}
		}
		if !ok {
			denyBasic(w, realm)
			return
		}
		w.Header().Set("X-Auth-User", user)
		w.Header().Set("X-Auth-Namespace", pol.Namespace)
		w.Header().Set("X-Auth-Route", pol.Name)
		w.WriteHeader(http.StatusOK)

	case ModeBearer:
		if !secretFound {
			denyBearer(w)
			return
		}
		keyID, ok := verifyBearer(r.Header.Get("Authorization"), r.Header.Get("X-Api-Key"), creds)
		if !ok {
			denyBearer(w)
			return
		}
		w.Header().Set("X-Auth-Key-Id", keyID)
		w.Header().Set("X-Auth-Namespace", pol.Namespace)
		w.Header().Set("X-Auth-Route", pol.Name)
		w.WriteHeader(http.StatusOK)

	default:
		// Unknown auth mode fails closed.
		http.Error(w, "Forbidden", http.StatusForbidden)
	}
}

func evaluateIPAccess(ip netip.Addr, policies []AccessPolicy, now time.Time) bool {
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

func extractClientIP(r *http.Request) (netip.Addr, bool) {
	candidates := []string{
		r.Header.Get("X-Client-IP"),
		r.Header.Get("X-Forwarded-For"),
		r.RemoteAddr,
	}
	for _, raw := range candidates {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if first, _, ok := strings.Cut(raw, ","); ok {
			raw = strings.TrimSpace(first)
		}
		if host, _, err := net.SplitHostPort(raw); err == nil {
			raw = host
		}
		raw = strings.Trim(raw, "[]")
		if addr, err := netip.ParseAddr(raw); err == nil {
			return addr.Unmap(), true
		}
	}
	return netip.Addr{}, false
}

func denyIP(w http.ResponseWriter, jsonResp bool) {
	if jsonResp {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"message":"IP address not allowed","type":"access_denied"}}` + "\n"))
		return
	}
	http.Error(w, "Forbidden", http.StatusForbidden)
}

func denyBasic(w http.ResponseWriter, realm string) {
	w.Header().Set("WWW-Authenticate", `Basic realm="`+strings.ReplaceAll(realm, `"`, "")+`"`)
	http.Error(w, "Unauthorized", http.StatusUnauthorized)
}

func denyBearer(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(`{"error":{"message":"Unauthorized","type":"authentication_error"}}` + "\n"))
}

func verifyBasic(authHeader string, creds SecretCredentials) (string, bool) {
	if len(creds.BasicUsers) == 0 {
		return "", false
	}
	const prefix = "Basic "
	if len(authHeader) <= len(prefix) || !strings.EqualFold(authHeader[:len(prefix)], prefix) {
		return "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(authHeader[len(prefix):]))
	if err != nil {
		return "", false
	}
	user, pass, ok := strings.Cut(string(decoded), ":")
	if !ok || user == "" {
		return "", false
	}
	entry, exists := creds.BasicUsers[user]
	if !exists {
		return "", false
	}
	if len(entry.bcryptHash) > 0 {
		if bcrypt.CompareHashAndPassword(entry.bcryptHash, []byte(pass)) == nil {
			return user, true
		}
		return "", false
	}
	if len(entry.plaintext) > 0 && subtle.ConstantTimeCompare(entry.plaintext, []byte(pass)) == 1 {
		return user, true
	}
	return "", false
}

func verifyBearer(authHeader, apiKeyHeader string, creds SecretCredentials) (string, bool) {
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
	candBytes := []byte(candidate)
	matched := false
	matchedID := ""
	for _, entry := range creds.BearerKeys {
		if len(entry.token) == 0 {
			continue
		}
		if subtle.ConstantTimeCompare(entry.token, candBytes) == 1 {
			matched = true
			matchedID = entry.keyID
		}
	}
	return matchedID, matched
}

func extractBackendServices(u *unstructured.Unstructured) []string {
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
			kind, _, _ := unstructured.NestedString(ref, "kind")
			if kind != "" && kind != "Service" {
				continue
			}
			name, _, _ := unstructured.NestedString(ref, "name")
			name = strings.TrimSpace(name)
			if name != "" && !slices.Contains(out, name) {
				out = append(out, name)
			}
		}
	}
	return out
}

func parseCIDRRules(u *unstructured.Unstructured, field string) []CIDRRule {
	items, _, _ := unstructured.NestedSlice(u.Object, "spec", field)
	out := make([]CIDRRule, 0, len(items))
	for _, raw := range items {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		cidrStr, _, _ := unstructured.NestedString(m, "cidr")
		prefix, err := parsePrefixOrAddr(cidrStr)
		if err != nil {
			continue
		}
		rule := CIDRRule{Prefix: prefix}
		if expStr, _, _ := unstructured.NestedString(m, "expiresAt"); strings.TrimSpace(expStr) != "" {
			if t, err := time.Parse(time.RFC3339, strings.TrimSpace(expStr)); err == nil {
				rule.ExpiresAt = &t
			}
		}
		out = append(out, rule)
	}
	return out
}

func parsePrefixOrAddr(raw string) (netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if p, err := netip.ParsePrefix(raw); err == nil {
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
			if !ok || user == "" || hash == "" {
				continue
			}
			if strings.HasPrefix(hash, "$2a$") || strings.HasPrefix(hash, "$2b$") || strings.HasPrefix(hash, "$2y$") {
				out.BasicUsers[user] = basicEntry{bcryptHash: []byte(hash)}
			} else {
				out.BasicUsers[user] = basicEntry{plaintext: []byte(hash)}
			}
		}
	}
	if u := strings.TrimSpace(string(data["username"])); u != "" && len(data["password"]) > 0 {
		if _, exists := out.BasicUsers[u]; !exists {
			out.BasicUsers[u] = basicEntry{plaintext: []byte(strings.TrimRight(string(data["password"]), "\r\n"))}
		}
	}
	if raw := strings.TrimSpace(string(data["tokens"])); raw != "" {
		for _, line := range strings.Split(raw, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if id, tok, ok := strings.Cut(line, ":"); ok && tok != "" {
				out.BearerKeys = append(out.BearerKeys, bearerEntry{keyID: strings.TrimSpace(id), token: []byte(strings.TrimSpace(tok))})
			} else {
				out.BearerKeys = append(out.BearerKeys, bearerEntry{keyID: "default", token: []byte(line)})
			}
		}
	}
	if tok := strings.TrimSpace(string(data["token"])); tok != "" {
		dup := false
		for _, existing := range out.BearerKeys {
			if subtle.ConstantTimeCompare(existing.token, []byte(tok)) == 1 {
				dup = true
				break
			}
		}
		if !dup {
			out.BearerKeys = append(out.BearerKeys, bearerEntry{keyID: "default", token: []byte(tok)})
		}
	}
	return out
}

func normalizeHost(raw string) string {
	h := strings.TrimSpace(raw)
	if h == "" {
		return ""
	}
	if first, _, ok := strings.Cut(h, ","); ok {
		h = strings.TrimSpace(first)
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}
