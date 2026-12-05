package key_manager

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"testing"

	"github.com/bdparrish/ztward/go/pkg/auth"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

func TestAuthzInterceptor(t *testing.T) {
	user := &auth.UserClaims{Sub: "u1", Roles: []string{"user"}, AuthorizedParty: "ztward-cli"}
	admin := &auth.UserClaims{Sub: "a1", Roles: []string{"admin"}, AuthorizedParty: "ztward-cli"}
	kas := &auth.UserClaims{Sub: "svc", AuthorizedParty: "ztward-key-access"}

	tests := []struct {
		name   string
		method string
		claims *auth.UserClaims
		want   codes.Code
	}{
		{"user cannot unwrap directly", KeyManagerService_UnwrapDEK_FullMethodName, user, codes.PermissionDenied},
		{"admin cannot unwrap directly", KeyManagerService_UnwrapDEK_FullMethodName, admin, codes.PermissionDenied},
		{"key-access can unwrap", KeyManagerService_UnwrapDEK_FullMethodName, kas, codes.OK},
		{"user cannot rewrap directly", KeyManagerService_RewrapClientDEK_FullMethodName, user, codes.PermissionDenied},
		{"key-access can rewrap", KeyManagerService_RewrapClientDEK_FullMethodName, kas, codes.OK},
		{"user cannot create keys", KeyManagerService_CreateKey_FullMethodName, user, codes.PermissionDenied},
		{"user cannot delete keys", KeyManagerService_DeleteKey_FullMethodName, user, codes.PermissionDenied},
		{"user cannot rotate keys", KeyManagerService_RotateKey_FullMethodName, user, codes.PermissionDenied},
		{"user cannot list all clients", KeyManagerService_ListClients_FullMethodName, user, codes.PermissionDenied},
		{"key-access is not an admin", KeyManagerService_DeleteKey_FullMethodName, kas, codes.PermissionDenied},
		{"admin can rotate keys", KeyManagerService_RotateKey_FullMethodName, admin, codes.OK},
		{"user cannot read service key metadata", KeyManagerService_GetKey_FullMethodName, user, codes.PermissionDenied},
		{"user cannot list service keys", KeyManagerService_ListKeys_FullMethodName, user, codes.PermissionDenied},
		{"key-access can read service keys", KeyManagerService_GetKey_FullMethodName, kas, codes.OK},
		{"admin can list service keys", KeyManagerService_ListKeys_FullMethodName, admin, codes.OK},
		{"user can list providers", KeyManagerService_ListProviders_FullMethodName, user, codes.OK},
		{"user can register a client key", KeyManagerService_RegisterClientKey_FullMethodName, user, codes.OK},
		{"token without azp cannot unwrap", KeyManagerService_UnwrapDEK_FullMethodName, &auth.UserClaims{Sub: "x"}, codes.PermissionDenied},
		{"unlisted method is denied", "/key_manager.KeyManagerService/Future", admin, codes.PermissionDenied},
		{"missing claims are rejected", KeyManagerService_GetKey_FullMethodName, nil, codes.Unauthenticated},
		{"other services pass through", "/grpc.health.v1.Health/Check", nil, codes.OK},
	}

	interceptor := AuthzInterceptor([]string{"ztward-key-access", ""}, false, nil)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			if tt.claims != nil {
				ctx = context.WithValue(ctx, "user_claims", tt.claims)
			}
			_, err := interceptor(ctx, nil, &grpc.UnaryServerInfo{FullMethod: tt.method},
				func(context.Context, interface{}) (interface{}, error) { return nil, nil })
			if got := status.Code(err); got != tt.want {
				t.Fatalf("code = %v, want %v (err: %v)", got, tt.want, err)
			}
		})
	}
}

// Every RPC must have an explicit rule so a new method cannot ship unprotected.
func TestAuthzCoversEveryMethod(t *testing.T) {
	for _, m := range KeyManagerService_ServiceDesc.Methods {
		full := "/" + KeyManagerService_ServiceDesc.ServiceName + "/" + m.MethodName
		if _, ok := methodCallers[full]; !ok {
			t.Errorf("no authorization rule for %s", full)
		}
	}
}

// With the certificate requirement on, the key-access token alone is not
// enough: a stolen client secret must not be sufficient to unwrap DEKs.
func TestAuthzInterceptor_DEKServiceNeedsClientCert(t *testing.T) {
	kas := &auth.UserClaims{Sub: "svc", AuthorizedParty: "ztward-key-access"}
	admin := &auth.UserClaims{Sub: "a1", Roles: []string{"admin"}, AuthorizedParty: "ztward-cli"}
	withPeer := func(state tls.ConnectionState) context.Context {
		return peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: state}})
	}
	certFor := func(name string) tls.ConnectionState {
		return tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{DNSNames: []string{name}}}}}
	}
	verified := certFor("key-access")

	tests := []struct {
		name   string
		ctx    context.Context
		method string
		claims *auth.UserClaims
		want   codes.Code
	}{
		{"token without certificate is denied", withPeer(tls.ConnectionState{}), KeyManagerService_UnwrapDEK_FullMethodName, kas, codes.PermissionDenied},
		{"token over plaintext is denied", context.Background(), KeyManagerService_RewrapClientDEK_FullMethodName, kas, codes.PermissionDenied},
		{"token with verified certificate is allowed", withPeer(verified), KeyManagerService_UnwrapDEK_FullMethodName, kas, codes.OK},
		{"certificate for another service is denied", withPeer(certFor("platform")), KeyManagerService_UnwrapDEK_FullMethodName, kas, codes.PermissionDenied},
		{"certificate name matches case-insensitively", withPeer(certFor("Key-Access")), KeyManagerService_UnwrapDEK_FullMethodName, kas, codes.OK},
		{"certificate without the service token is denied", withPeer(verified), KeyManagerService_UnwrapDEK_FullMethodName, admin, codes.PermissionDenied},
		{"admin needs no certificate for admin methods", context.Background(), KeyManagerService_RotateKey_FullMethodName, admin, codes.OK},
	}

	interceptor := AuthzInterceptor([]string{"ztward-key-access"}, true, []string{"key-access"})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.WithValue(tt.ctx, "user_claims", tt.claims)
			_, err := interceptor(ctx, nil, &grpc.UnaryServerInfo{FullMethod: tt.method},
				func(context.Context, interface{}) (interface{}, error) { return nil, nil })
			if got := status.Code(err); got != tt.want {
				t.Fatalf("code = %v, want %v (err: %v)", got, tt.want, err)
			}
		})
	}
}

// A wildcard certificate covers every service in the namespace, so it must
// not stand in for key-access.
func TestHasVerifiedClientCert_RejectsWildcard(t *testing.T) {
	ctx := peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{
		VerifiedChains: [][]*x509.Certificate{{{DNSNames: []string{"*.ztward.svc"}}}},
	}}})
	if hasVerifiedClientCert(ctx, []string{"key-access.ztward.svc"}) {
		t.Fatal("wildcard certificate was accepted")
	}
}
