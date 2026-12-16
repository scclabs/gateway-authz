package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/scclabs/gateway-authz/internal/authz"
)

var (
	httpRouteGVR    = schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "httproutes"}
	grpcRouteGVR    = schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "grpcroutes"}
	accessPolicyGVR = schema.GroupVersionResource{Group: "auth.scclabs.dev", Version: "v1alpha1", Resource: "httpaccesspolicies"}
)

func main() {
	var (
		listenAddr                 string
		grpcListenAddr             string
		healthAddr                 string
		realm                      string
		kubeconfig                 string
		resyncPeriod               time.Duration
		gatewayRefsRaw             string
		unknownHostPolicy          string
		trustXForwardedHost        bool
		ownHostsRaw                string
		trustedClientIPHeader      string
		trustXEnvoyExternalAddress bool
		xffNumTrustedHops          int
		grpcTrustXFF               bool
		secretLabelSelector        string
		maxConcurrentBcrypt        int
		shutdownDelay              time.Duration
	)
	flag.StringVar(&listenAddr, "listen", ":8080", "Address to serve HTTP ext_authz checks on.")
	flag.StringVar(&grpcListenAddr, "grpc-listen", ":9001", "Address to serve Envoy gRPC ext_authz v3 checks on (empty to disable).")
	flag.StringVar(&healthAddr, "health-listen", ":8081", "Address to serve /healthz and /readyz on.")
	flag.StringVar(&realm, "realm", "Gateway", "WWW-Authenticate Basic realm.")
	flag.StringVar(&kubeconfig, "kubeconfig", "", "Optional kubeconfig path; defaults to in-cluster config.")
	flag.DurationVar(&resyncPeriod, "resync-period", 10*time.Minute, "Informer resync period.")
	flag.StringVar(&gatewayRefsRaw, "gateway-refs", "", "Optional comma-separated list of <namespace>/<name> Gateways to filter route spec.parentRefs.")
	flag.StringVar(&unknownHostPolicy, "unknown-host-policy", authz.UnknownHostPolicyDeny, "Policy for hosts not matching any route: deny (default) or allow.")
	flag.BoolVar(&trustXForwardedHost, "trust-x-forwarded-host", false, "Trust X-Forwarded-Host over :authority/Host (enable only when gateway overwrites it).")
	flag.StringVar(&ownHostsRaw, "own-hosts", "", "Optional comma-separated service hostnames of gateway-authz itself to allow X-Forwarded-Host fallback when r.Host matches.")
	flag.StringVar(&trustedClientIPHeader, "trusted-client-ip-header", "", "Optional gateway-overwritten client IP header (e.g. X-Client-IP). Disabled by default.")
	flag.BoolVar(&trustXEnvoyExternalAddress, "trust-x-envoy-external-address", false, "Trust X-Envoy-External-Address for client IP extraction (enable only behind Envoy with use_remote_address).")
	flag.IntVar(&xffNumTrustedHops, "xff-num-trusted-hops", 1, "Number of trusted hops to strip right-to-left in X-Forwarded-For for HTTP ext_authz (0 disables XFF).")
	flag.BoolVar(&grpcTrustXFF, "grpc-trust-xff", false, "Prefer X-Forwarded-For over gRPC AttributeContext.Source.Address (disabled by default).")
	flag.StringVar(&secretLabelSelector, "secret-label-selector", authz.DefaultSecretLabelSelector, "Label selector restricting which Secrets are watched and cached.")
	flag.IntVar(&maxConcurrentBcrypt, "max-concurrent-bcrypt", 0, "Max concurrent bcrypt verifications (0 defaults to max(4, 2*NumCPU)).")
	flag.DurationVar(&shutdownDelay, "shutdown-delay", 0, "Optional delay after marking /readyz not-ready before closing listeners on SIGTERM.")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	gatewayRefs, err := authz.ParseGatewayRefs(gatewayRefsRaw)
	if err != nil {
		logger.Error("Invalid --gateway-refs flag", "error", err)
		os.Exit(1)
	}
	if unknownHostPolicy != authz.UnknownHostPolicyDeny && unknownHostPolicy != authz.UnknownHostPolicyAllow {
		logger.Error("Invalid --unknown-host-policy flag", "value", unknownHostPolicy)
		os.Exit(1)
	}
	if xffNumTrustedHops < 0 {
		logger.Error("Invalid --xff-num-trusted-hops flag: must be >= 0", "value", xffNumTrustedHops)
		os.Exit(1)
	}
	if maxConcurrentBcrypt < 0 {
		logger.Error("Invalid --max-concurrent-bcrypt flag: must be >= 0", "value", maxConcurrentBcrypt)
		os.Exit(1)
	}
	if resyncPeriod < 0 {
		logger.Error("Invalid --resync-period flag: must be >= 0", "value", resyncPeriod)
		os.Exit(1)
	}
	if shutdownDelay < 0 {
		logger.Error("Invalid --shutdown-delay flag: must be >= 0", "value", shutdownDelay)
		os.Exit(1)
	}

	var ownHosts []string
	for _, part := range strings.Split(ownHostsRaw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			ownHosts = append(ownHosts, trimmed)
		}
	}

	cfg, err := loadKubeConfig(kubeconfig)
	if err != nil {
		logger.Error("Failed to load Kubernetes config", "error", err)
		os.Exit(1)
	}

	kubeClient, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		logger.Error("Failed to create Kubernetes client", "error", err)
		os.Exit(1)
	}
	dynClient, err := dynamic.NewForConfig(cfg)
	if err != nil {
		logger.Error("Failed to create dynamic Kubernetes client", "error", err)
		os.Exit(1)
	}

	store := authz.NewStoreWithOptions(authz.StoreOptions{GatewayRefs: gatewayRefs})
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var coreOpts []informers.SharedInformerOption
	if sel := strings.TrimSpace(secretLabelSelector); sel != "" {
		coreOpts = append(coreOpts, informers.WithTweakListOptions(func(opts *metav1.ListOptions) {
			opts.LabelSelector = sel
		}))
	}
	coreFactory := informers.NewSharedInformerFactoryWithOptions(kubeClient, resyncPeriod, coreOpts...)
	secretInf := coreFactory.Core().V1().Secrets().Informer()
	secretReg, err := secretInf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(obj any) { upsertSecret(store, obj) },
		UpdateFunc: func(_, obj any) { upsertSecret(store, obj) },
		DeleteFunc: func(obj any) { deleteSecret(store, obj) },
	})
	if err != nil {
		logger.Error("Failed to register Secret event handler", "error", err)
		os.Exit(1)
	}

	dynFactory := dynamicinformer.NewDynamicSharedInformerFactory(dynClient, resyncPeriod)
	httpInf := dynFactory.ForResource(httpRouteGVR).Informer()
	httpReg, err := registerRouteHandlers(store, httpInf)
	if err != nil {
		logger.Error("Failed to register HTTPRoute event handler", "error", err)
		os.Exit(1)
	}
	grpcInf := dynFactory.ForResource(grpcRouteGVR).Informer()
	grpcReg, err := registerRouteHandlers(store, grpcInf)
	if err != nil {
		logger.Error("Failed to register GRPCRoute event handler", "error", err)
		os.Exit(1)
	}
	policyInf := dynFactory.ForResource(accessPolicyGVR).Informer()
	policyReg, err := registerAccessPolicyHandlers(store, policyInf)
	if err != nil {
		logger.Error("Failed to register HTTPAccessPolicy event handler", "error", err)
		os.Exit(1)
	}

	// Bind all listeners synchronously before starting informers so port conflicts
	// fail fast with a non-zero exit code and leave no leaked sockets.
	healthLis, err := net.Listen("tcp", healthAddr)
	if err != nil {
		logger.Error("Failed to listen for health server", "addr", healthAddr, "error", err)
		os.Exit(1)
	}
	authLis, err := net.Listen("tcp", listenAddr)
	if err != nil {
		_ = healthLis.Close()
		logger.Error("Failed to listen for HTTP ext_authz server", "addr", listenAddr, "error", err)
		os.Exit(1)
	}
	var grpcLis net.Listener
	if strings.TrimSpace(grpcListenAddr) != "" {
		grpcLis, err = net.Listen("tcp", grpcListenAddr)
		if err != nil {
			_ = authLis.Close()
			_ = healthLis.Close()
			logger.Error("Failed to listen for gRPC ext_authz server", "addr", grpcListenAddr, "error", err)
			os.Exit(1)
		}
	}

	coreFactory.Start(ctx.Done())
	dynFactory.Start(ctx.Done())

	var ready atomic.Bool
	var draining atomic.Bool
	go func() {
		// Wait for event handler registrations (not just informer caches) so every initial
		// LIST object has already been indexed in store before marking ready.
		syncFuncs := []cache.InformerSynced{
			secretReg.HasSynced,
			httpReg.HasSynced,
			grpcReg.HasSynced,
			policyReg.HasSynced,
		}
		warnTimer := time.AfterFunc(15*time.Second, func() {
			if !ready.Load() {
				logger.Warn("Informer caches still syncing after 15s; verify Gateway API and HTTPAccessPolicy CRDs and RBAC permissions")
			}
		})
		defer warnTimer.Stop()
		if cache.WaitForCacheSync(ctx.Done(), syncFuncs...) {
			ready.Store(true)
			logger.Info("Informer caches synced")
		}
	}()

	authHandler := &authz.Handler{
		Store:                      store,
		Realm:                      realm,
		Ready:                      ready.Load,
		UnknownHostPolicy:          unknownHostPolicy,
		TrustXForwardedHost:        trustXForwardedHost,
		OwnHosts:                   ownHosts,
		TrustedClientIPHeader:      trustedClientIPHeader,
		TrustXEnvoyExternalAddress: trustXEnvoyExternalAddress,
		XFFNumTrustedHops:          xffNumTrustedHops,
		XFFDisabled:                xffNumTrustedHops == 0,
		GRPCTrustXFF:               grpcTrustXFF,
		MaxConcurrentBcrypt:        maxConcurrentBcrypt,
	}

	healthMux := http.NewServeMux()
	healthMux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	healthMux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !ready.Load() || draining.Load() {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	authSrv := &http.Server{
		Addr:              listenAddr,
		Handler:           authHandler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32768,
	}
	healthSrv := &http.Server{
		Addr:              healthAddr,
		Handler:           healthMux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32768,
	}

	var serverFailed atomic.Bool
	var grpcSrv *grpc.Server
	if grpcLis != nil {
		grpcSrv = grpc.NewServer(grpc.MaxRecvMsgSize(1 << 20))
		authv3.RegisterAuthorizationServer(grpcSrv, &authz.GRPCServer{Handler: authHandler})
		go func() {
			logger.Info("Starting ext_authz gRPC v3 server", "addr", grpcListenAddr)
			if err := grpcSrv.Serve(grpcLis); err != nil {
				logger.Error("gRPC authz server exited", "error", err)
				serverFailed.Store(true)
				stop()
			}
		}()
	}

	go func() {
		logger.Info("Starting health server", "addr", healthAddr)
		if err := healthSrv.Serve(healthLis); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("Health server exited", "error", err)
			serverFailed.Store(true)
			stop()
		}
	}()
	go func() {
		logger.Info("Starting ext_authz HTTP server", "addr", listenAddr)
		if err := authSrv.Serve(authLis); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("Authz server exited", "error", err)
			serverFailed.Store(true)
			stop()
		}
	}()

	<-ctx.Done()
	draining.Store(true)
	if shutdownDelay > 0 && !serverFailed.Load() {
		logger.Info("Draining before shutdown", "delay", shutdownDelay.String())
		time.Sleep(shutdownDelay)
	}
	logger.Info("Shutting down servers")
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = authSrv.Shutdown(shutCtx)
	}()
	go func() {
		defer wg.Done()
		_ = healthSrv.Shutdown(shutCtx)
	}()
	if grpcSrv != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			done := make(chan struct{})
			go func() {
				grpcSrv.GracefulStop()
				close(done)
			}()
			select {
			case <-done:
			case <-shutCtx.Done():
				grpcSrv.Stop()
			}
		}()
	}
	wg.Wait()
	if serverFailed.Load() {
		os.Exit(1)
	}
}

func loadKubeConfig(kubeconfig string) (*rest.Config, error) {
	if kubeconfig != "" {
		return clientcmd.BuildConfigFromFlags("", kubeconfig)
	}
	if cfg, err := rest.InClusterConfig(); err == nil {
		return cfg, nil
	}
	loadingRules := clientcmd.NewDefaultClientConfigLoadingRules()
	return clientcmd.NewNonInteractiveDeferredLoadingClientConfig(loadingRules, &clientcmd.ConfigOverrides{}).ClientConfig()
}

func registerRouteHandlers(store *authz.Store, inf cache.SharedIndexInformer) (cache.ResourceEventHandlerRegistration, error) {
	return inf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(obj any) { upsertRoute(store, obj) },
		UpdateFunc: func(_, obj any) { upsertRoute(store, obj) },
		DeleteFunc: func(obj any) { deleteRoute(store, obj) },
	})
}

func upsertRoute(store *authz.Store, obj any) {
	if u, ok := obj.(*unstructured.Unstructured); ok {
		store.UpsertRoute(u)
	}
}

func deleteRoute(store *authz.Store, obj any) {
	if tombstone, ok := obj.(cache.DeletedFinalStateUnknown); ok {
		obj = tombstone.Obj
	}
	if u, ok := obj.(*unstructured.Unstructured); ok {
		store.DeleteRouteObject(u)
	}
}

func upsertSecret(store *authz.Store, obj any) {
	if sec, ok := obj.(*corev1.Secret); ok {
		store.UpsertSecret(sec)
	}
}

func deleteSecret(store *authz.Store, obj any) {
	if tombstone, ok := obj.(cache.DeletedFinalStateUnknown); ok {
		obj = tombstone.Obj
	}
	if sec, ok := obj.(*corev1.Secret); ok {
		store.DeleteSecret(sec.Namespace, sec.Name)
	}
}

func registerAccessPolicyHandlers(store *authz.Store, inf cache.SharedIndexInformer) (cache.ResourceEventHandlerRegistration, error) {
	return inf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(obj any) { upsertAccessPolicy(store, obj) },
		UpdateFunc: func(_, obj any) { upsertAccessPolicy(store, obj) },
		DeleteFunc: func(obj any) { deleteAccessPolicy(store, obj) },
	})
}

func upsertAccessPolicy(store *authz.Store, obj any) {
	if u, ok := obj.(*unstructured.Unstructured); ok {
		store.UpsertAccessPolicy(u)
	}
}

func deleteAccessPolicy(store *authz.Store, obj any) {
	if tombstone, ok := obj.(cache.DeletedFinalStateUnknown); ok {
		obj = tombstone.Obj
	}
	if u, ok := obj.(*unstructured.Unstructured); ok {
		store.DeleteAccessPolicy(u.GetNamespace(), u.GetName())
	}
}
