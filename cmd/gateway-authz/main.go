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
		listenAddr            string
		grpcListenAddr        string
		healthAddr            string
		realm                 string
		kubeconfig            string
		resyncPeriod          time.Duration
		gatewayRefsRaw        string
		unknownHostPolicy     string
		trustXForwardedHost   bool
		ownHostsRaw           string
		trustedClientIPHeader string
		xffNumTrustedHops     int
		secretLabelSelector   string
		maxConcurrentBcrypt   int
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
	flag.IntVar(&xffNumTrustedHops, "xff-num-trusted-hops", 1, "Number of trusted hops to strip from right-to-left in X-Forwarded-For.")
	flag.StringVar(&secretLabelSelector, "secret-label-selector", authz.DefaultSecretLabelSelector, "Label selector restricting which Secrets are watched and cached.")
	flag.IntVar(&maxConcurrentBcrypt, "max-concurrent-bcrypt", 0, "Max concurrent bcrypt verifications (0 defaults to max(4, 2*NumCPU)).")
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
	_, _ = secretInf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(obj any) { upsertSecret(store, obj) },
		UpdateFunc: func(_, obj any) { upsertSecret(store, obj) },
		DeleteFunc: func(obj any) { deleteSecret(store, obj) },
	})

	dynFactory := dynamicinformer.NewDynamicSharedInformerFactory(dynClient, resyncPeriod)
	httpInf := dynFactory.ForResource(httpRouteGVR).Informer()
	registerRouteHandlers(store, httpInf)
	grpcInf := dynFactory.ForResource(grpcRouteGVR).Informer()
	registerRouteHandlers(store, grpcInf)
	policyInf := dynFactory.ForResource(accessPolicyGVR).Informer()
	registerAccessPolicyHandlers(store, policyInf)

	coreFactory.Start(ctx.Done())
	dynFactory.Start(ctx.Done())

	var ready atomic.Bool
	go func() {
		syncFuncs := []cache.InformerSynced{secretInf.HasSynced, httpInf.HasSynced, policyInf.HasSynced}
		if grpcInf != nil {
			syncFuncs = append(syncFuncs, grpcInf.HasSynced)
		}
		if cache.WaitForCacheSync(ctx.Done(), syncFuncs...) {
			ready.Store(true)
			logger.Info("Informer caches synced")
		}
	}()

	authHandler := &authz.Handler{
		Store:                 store,
		Realm:                 realm,
		Ready:                 ready.Load,
		UnknownHostPolicy:     unknownHostPolicy,
		TrustXForwardedHost:   trustXForwardedHost,
		OwnHosts:              ownHosts,
		TrustedClientIPHeader: trustedClientIPHeader,
		XFFNumTrustedHops:     xffNumTrustedHops,
		MaxConcurrentBcrypt:   maxConcurrentBcrypt,
	}

	healthMux := http.NewServeMux()
	healthMux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	healthMux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !ready.Load() {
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
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32768,
	}
	healthSrv := &http.Server{
		Addr:              healthAddr,
		Handler:           healthMux,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32768,
	}

	var grpcSrv *grpc.Server
	if strings.TrimSpace(grpcListenAddr) != "" {
		lis, err := net.Listen("tcp", grpcListenAddr)
		if err != nil {
			logger.Error("Failed to listen for gRPC ext_authz server", "addr", grpcListenAddr, "error", err)
			os.Exit(1)
		}
		grpcSrv = grpc.NewServer()
		authv3.RegisterAuthorizationServer(grpcSrv, &authz.GRPCServer{Handler: authHandler})
		go func() {
			logger.Info("Starting ext_authz gRPC v3 server", "addr", grpcListenAddr)
			if err := grpcSrv.Serve(lis); err != nil {
				logger.Error("gRPC authz server exited", "error", err)
				stop()
			}
		}()
	}

	go func() {
		logger.Info("Starting health server", "addr", healthAddr)
		if err := healthSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("Health server exited", "error", err)
			stop()
		}
	}()
	go func() {
		logger.Info("Starting ext_authz HTTP server", "addr", listenAddr)
		if err := authSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("Authz server exited", "error", err)
			stop()
		}
	}()

	<-ctx.Done()
	logger.Info("Shutting down servers")
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = authSrv.Shutdown(shutCtx)
	_ = healthSrv.Shutdown(shutCtx)
	if grpcSrv != nil {
		grpcSrv.GracefulStop()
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

func registerRouteHandlers(store *authz.Store, inf cache.SharedIndexInformer) {
	_, _ = inf.AddEventHandler(cache.ResourceEventHandlerFuncs{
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

func registerAccessPolicyHandlers(store *authz.Store, inf cache.SharedIndexInformer) {
	_, _ = inf.AddEventHandler(cache.ResourceEventHandlerFuncs{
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
