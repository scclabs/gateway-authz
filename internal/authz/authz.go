package authz

import (
	"crypto/subtle"
	"encoding/base64"
	"net"
	"net/http"
	"strings"
	"sync"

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
)

// RoutePolicy holds the parsed authentication policy for one HTTPRoute/GRPCRoute.
type RoutePolicy struct {
	Namespace          string
	Name               string
	Hostnames          []string
	Mode               string
	SecretName         string
	StripAuthorization bool
}

// SecretCredentials holds pre-parsed credentials from a Kubernetes Secret.
type SecretCredentials struct {
	BasicUsers  map[string]basicEntry // username -> entry
	BearerKeys  []bearerEntry
}

type basicEntry struct {
	bcryptHash []byte
	plaintext  []byte
}

type bearerEntry struct {
	keyID string
	token []byte
}

// Store maintains an in-memory, concurrency-safe index of routes by hostname
// and credentials by namespace/secretName.
type Store struct {
	mu          sync.RWMutex
	routesByKey map[string]RoutePolicy       // "ns/name" -> policy
	hostIndex   map[string]RoutePolicy       // normalized host -> policy
	secrets     map[string]SecretCredentials // "ns/name" -> credentials
}

// NewStore creates an empty Store.
func NewStore() *Store {
	return &Store{
		routesByKey: map[string]RoutePolicy{},
		hostIndex:   map[string]RoutePolicy{},
		secrets:     map[string]SecretCredentials{},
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

func (s *Store) lookup(host string) (RoutePolicy, SecretCredentials, bool, bool) {
	nh := normalizeHost(host)
	s.mu.RLock()
	defer s.mu.RUnlock()
	pol, ok := s.hostIndex[nh]
	if !ok {
		return RoutePolicy{}, SecretCredentials{}, false, false
	}
	if pol.SecretName == "" {
		return pol, SecretCredentials{}, true, false
	}
	creds, secOK := s.secrets[pol.Namespace+"/"+pol.SecretName]
	return pol, creds, true, secOK
}

// Handler implements HTTP ext_authz backed by a Store.
type Handler struct {
	Store *Store
	Realm string
}

// ServeHTTP evaluates gateway authentication for an incoming ext_authz check.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := r.Header.Get("X-Forwarded-Host")
	if strings.TrimSpace(host) == "" {
		host = r.Host
	}
	pol, creds, routeFound, secretFound := h.Store.lookup(host)
	// Presence of auth.scclabs.dev/mode enables private auth; omitted passes through.
	if !routeFound || pol.Mode == "" || pol.Mode == "none" {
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
		user, ok := verifyBasic(r.Header.Get("Authorization"), creds)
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
