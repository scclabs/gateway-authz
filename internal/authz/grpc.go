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
	if g == nil || g.Handler == nil {
		return deniedGRPCResponse(Decision{
			StatusCode: http.StatusServiceUnavailable,
			TextBody:   "Service Unavailable",
		}), nil
	}

	httpReq := req.GetAttributes().GetRequest().GetHttp()
	headers := httpReq.GetHeaders()

	getHeader := func(name string) (string, int) {
		if len(headers) == 0 {
			return "", 0
		}
		lower := strings.ToLower(name)
		// Fast path when only canonical lowercase key exists.
		val, hasLower := headers[lower]
		count := 0
		var extras []string
		for k, v := range headers {
			if strings.EqualFold(k, name) {
				count++
				if !hasLower || k != lower {
					extras = append(extras, v)
				}
			}
		}
		if count == 0 {
			return "", 0
		}
		if hasLower && len(extras) == 0 {
			return val, 1
		}
		slices.Sort(extras)
		if hasLower {
			return val + ", " + strings.Join(extras, ", "), count
		}
		return strings.Join(extras, ", "), count
	}

	host := httpReq.GetHost()
	if host == "" {
		host, _ = getHeader(":authority")
	}
	if host == "" {
		host, _ = getHeader("host")
	}

	sourcePeerIP := ""
	if sock := req.GetAttributes().GetSource().GetAddress().GetSocketAddress(); sock != nil {
		sourcePeerIP = sock.GetAddress()
	}

	xfh, _ := getHeader("x-forwarded-host")
	xeea, _ := getHeader("x-envoy-external-address")
	xff, _ := getHeader("x-forwarded-for")
	authHdr, authCount := getHeader("authorization")
	apiKeyHdr, apiKeyCount := getHeader("x-api-key")

	checkReq := CheckRequest{
		Host:                  host,
		XForwardedHost:        xfh,
		XEnvoyExternalAddress: xeea,
		XForwardedFor:         xff,
		SourcePeerIP:          sourcePeerIP,
		Authorization:         authHdr,
		XAPIKey:               apiKeyHdr,
		InvalidAuthHeaders:    authCount > 1 || apiKeyCount > 1,
	}
	if g.Handler.TrustedClientIPHeader != "" {
		checkReq.TrustedClientIPValue, _ = getHeader(g.Handler.TrustedClientIPHeader)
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

	return deniedGRPCResponse(dec), nil
}

func deniedGRPCResponse(dec Decision) *authv3.CheckResponse {
	denyHdrs := []*corev3.HeaderValueOption{
		{
			Header: &corev3.HeaderValue{Key: "x-content-type-options", Value: "nosniff"},
		},
	}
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
	} else {
		denyHdrs = append(denyHdrs, &corev3.HeaderValueOption{
			Header: &corev3.HeaderValue{Key: "content-type", Value: "text/plain; charset=utf-8"},
		})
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
	}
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
