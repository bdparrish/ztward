package key_manager

import (
	"context"
	"slices"
	"strings"

	"github.com/bdparrish/ztward/go/pkg/auth"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

type caller int

const (
	// callerAuthenticated: any verified token. These handlers either return
	// public material or scope themselves to the token's subject.
	callerAuthenticated caller = iota
	// callerAdmin: the token must carry the admin role.
	callerAdmin
	// callerDEKService: the token must have been issued to a trusted service
	// client (key-access). That service is the only caller that has evaluated
	// the ABAC policy, so nothing else may ask for a DEK to be unwrapped.
	callerDEKService
	// callerAdminOrDEKService: service key metadata (rotation policy, usage,
	// source paths) is for operators and for key-access, not end users.
	callerAdminOrDEKService
)

// methodCallers is the authorization rule for every KeyManagerService RPC.
// A method missing from this map is denied.
var methodCallers = map[string]caller{
	KeyManagerService_CreateKey_FullMethodName:         callerAdmin,
	KeyManagerService_DeleteKey_FullMethodName:         callerAdmin,
	KeyManagerService_RotateKey_FullMethodName:         callerAdmin,
	KeyManagerService_ListClients_FullMethodName:       callerAdmin,
	KeyManagerService_UnwrapDEK_FullMethodName:         callerDEKService,
	KeyManagerService_RewrapClientDEK_FullMethodName:   callerDEKService,
	KeyManagerService_GetKey_FullMethodName:            callerAdminOrDEKService,
	KeyManagerService_ListKeys_FullMethodName:          callerAdminOrDEKService,
	KeyManagerService_ListProviders_FullMethodName:     callerAuthenticated,
	KeyManagerService_GetProviderInfo_FullMethodName:   callerAuthenticated,
	KeyManagerService_RegisterClientKey_FullMethodName: callerAuthenticated,
	KeyManagerService_GetClientKey_FullMethodName:      callerAuthenticated,
	KeyManagerService_ListClientKeys_FullMethodName:    callerAuthenticated,
	KeyManagerService_RevokeClientKey_FullMethodName:   callerAuthenticated,
}

// AuthzInterceptor enforces methodCallers. It must be chained after the auth
// interceptor, which puts the verified claims on the context. dekClients are
// the OIDC client IDs (the token's azp claim) allowed to call the DEK methods.
// With requireClientCert, such a token only counts when the connection also
// presented a verified TLS client certificate, so a leaked client secret is
// not enough on its own. A non-empty certNames further requires that
// certificate to be issued for one of those DNS names, so another service's
// certificate from the same CA does not count.
func AuthzInterceptor(dekClients []string, requireClientCert bool, certNames []string) grpc.UnaryServerInterceptor {
	prefix := "/" + KeyManagerService_ServiceDesc.ServiceName + "/"
	return func(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
		if !strings.HasPrefix(info.FullMethod, prefix) {
			return handler(ctx, req)
		}
		need, ok := methodCallers[info.FullMethod]
		if !ok {
			return nil, status.Error(codes.PermissionDenied, "method is not permitted")
		}
		claims, err := auth.GetUserFromContext(ctx)
		if err != nil {
			return nil, status.Error(codes.Unauthenticated, "authentication required")
		}

		// The empty check stops a blank list entry from trusting tokens with no azp.
		isDEKService := claims.AuthorizedParty != "" && slices.Contains(dekClients, claims.AuthorizedParty) &&
			(!requireClientCert || hasVerifiedClientCert(ctx, certNames))
		allowed := true
		switch need {
		case callerAdmin:
			allowed = claims.IsAdmin()
		case callerDEKService:
			allowed = isDEKService
		case callerAdminOrDEKService:
			allowed = isDEKService || claims.IsAdmin()
		}
		if !allowed {
			logger.Warn("Denied %s for subject %s (client %s)", info.FullMethod, claims.Sub, claims.AuthorizedParty)
			return nil, status.Error(codes.PermissionDenied, "caller is not permitted to call this method")
		}
		return handler(ctx, req)
	}
}

// hasVerifiedClientCert reports whether the caller's TLS connection presented
// a client certificate that chains to the server's client CA and, when names
// is non-empty, carries one of those names as an exact DNS SAN.
func hasVerifiedClientCert(ctx context.Context, names []string) bool {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return false
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(tlsInfo.State.VerifiedChains) == 0 || len(tlsInfo.State.VerifiedChains[0]) == 0 {
		return false
	}
	if len(names) == 0 {
		return true
	}
	// Exact comparison, not VerifyHostname: a wildcard certificate must not match.
	leaf := tlsInfo.State.VerifiedChains[0][0]
	return slices.ContainsFunc(leaf.DNSNames, func(san string) bool {
		return slices.ContainsFunc(names, func(name string) bool { return strings.EqualFold(san, name) })
	})
}
