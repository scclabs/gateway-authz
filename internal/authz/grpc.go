package authz

import (
	"context"
	"net/http"
	"slices"
	"strings"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
)

// GRPCServer implements Envoy's envoy.service.auth.v3.Authorization gRPC service.
// Using gRPC ext_authz v3 enables native OkHttpResponse.HeadersToRemove so
// auth.scclabs.dev/strip-authorization removes Authorization/X-Api-Key before upstream delivery.
type GRPCServer struct {
	authv3.UnimplementedAuthorizationServer
	Handler *Handler
}

// Check evaluates an Envoy ext_authz v3 CheckRequest.
func (g *GRPCServer) Check(ctx context.Context, req *authv3.CheckRequest) (*authv3.CheckResponse, error) {
	httpReq := req.GetAttributes().GetRequest().GetHttp()
	headers := httpReq.GetHeaders()

	getHeader := func(name string) string {
		if len(headers) == 0 {
			return ""
		}
		if v, ok := headers[name]; ok {
			return v
		}
		lower := strings.ToLower(name)
		if v, ok := headers[lower]; ok {
			return v
		}
		for k, v := range headers {
			if strings.EqualFold(k, name) {
				return v
			}
		}
		return ""
	}

	host := httpReq.GetHost()
	if host == "" {
		host = getHeader(":authority")
	}
	if host == "" {
		host = getHeader("host")
	}

	remoteAddr := ""
	if sock := req.GetAttributes().GetSource().GetAddress().GetSocketAddress(); sock != nil {
		remoteAddr = sock.GetAddress()
	}

	checkReq := CheckRequest{
		Host:                  host,
		XForwardedHost:        getHeader("x-forwarded-host"),
		XEnvoyExternalAddress: getHeader("x-envoy-external-address"),
		XForwardedFor:         getHeader("x-forwarded-for"),
		RemoteAddr:            remoteAddr,
		Authorization:         getHeader("authorization"),
		XAPIKey:               getHeader("x-api-key"),
	}
	if g.Handler.TrustedClientIPHeader != "" {
		checkReq.TrustedClientIPValue = getHeader(g.Handler.TrustedClientIPHeader)
	}

	dec := g.Handler.Evaluate(ctx, checkReq)
	if dec.Allowed {
		var hdrs []*corev3.HeaderValueOption
		keys := make([]string, 0, len(dec.HeadersToSet))
		for k := range dec.HeadersToSet {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			hdrs = append(hdrs, &corev3.HeaderValueOption{
				Header: &corev3.HeaderValue{
					Key:   strings.ToLower(k),
					Value: dec.HeadersToSet[k],
				},
				AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
			})
		}

		remove := make([]string, 0, len(dec.HeadersToRemove))
		for _, r := range dec.HeadersToRemove {
			lr := strings.ToLower(r)
			if !slices.Contains(remove, lr) {
				remove = append(remove, lr)
			}
		}

		return &authv3.CheckResponse{
			Status: &rpcstatus.Status{Code: int32(codes.OK)},
			HttpResponse: &authv3.CheckResponse_OkResponse{
				OkResponse: &authv3.OkHttpResponse{
					Headers:         hdrs,
					HeadersToRemove: remove,
				},
			},
		}, nil
	}

	var denyHdrs []*corev3.HeaderValueOption
	if dec.WWWAuthenticate != "" {
		denyHdrs = append(denyHdrs, &corev3.HeaderValueOption{
			Header: &corev3.HeaderValue{Key: "www-authenticate", Value: dec.WWWAuthenticate},
		})
	}
	body := dec.TextBody
	if dec.JSONBody != "" {
		denyHdrs = append(denyHdrs, &corev3.HeaderValueOption{
			Header: &corev3.HeaderValue{Key: "content-type", Value: "application/json"},
		})
		body = dec.JSONBody
	}

	return &authv3.CheckResponse{
		Status: &rpcstatus.Status{Code: int32(httpStatusToGRPCCode(dec.StatusCode))},
		HttpResponse: &authv3.CheckResponse_DeniedResponse{
			DeniedResponse: &authv3.DeniedHttpResponse{
				Status:  &typev3.HttpStatus{Code: httpStatusToEnvoyCode(dec.StatusCode)},
				Headers: denyHdrs,
				Body:    body,
			},
		},
	}, nil
}

func httpStatusToGRPCCode(status int) codes.Code {
	switch status {
	case http.StatusUnauthorized:
		return codes.Unauthenticated
	case http.StatusForbidden:
		return codes.PermissionDenied
	case http.StatusTooManyRequests:
		return codes.ResourceExhausted
	case http.StatusServiceUnavailable:
		return codes.Unavailable
	default:
		return codes.PermissionDenied
	}
}

func httpStatusToEnvoyCode(status int) typev3.StatusCode {
	switch status {
	case http.StatusUnauthorized:
		return typev3.StatusCode_Unauthorized
	case http.StatusForbidden:
		return typev3.StatusCode_Forbidden
	case http.StatusTooManyRequests:
		return typev3.StatusCode_TooManyRequests
	case http.StatusServiceUnavailable:
		return typev3.StatusCode_ServiceUnavailable
	default:
		return typev3.StatusCode_Forbidden
	}
}
