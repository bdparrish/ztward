package key_manager

import (
	"context"
	"testing"

	"github.com/bdparrish/ztward/go/pkg/auth"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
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

	interceptor := AuthzInterceptor([]string{"ztward-key-access", ""})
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
