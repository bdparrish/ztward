package platform

import (
	"context"
	"encoding/base64"
	"testing"

	"github.com/bdparrish/ztward/go/pkg/auth"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// unsignedJWT builds a token the way the auth interceptor leaves it on the
// context: already verified, so only its claims are read here.
func unsignedJWT(claimsJSON string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none"}`)) + "." + enc([]byte(claimsJSON)) + ".sig"
}

func TestSubjectInterceptor(t *testing.T) {
	userToken := unsignedJWT(`{"sub":"user123","role":"developer","department":"engineering"}`)
	user := &auth.UserClaims{Sub: "user123"}
	admin := &auth.UserClaims{Sub: "admin456", Roles: []string{"admin"}}
	pep := &auth.UserClaims{Sub: "svc", AuthorizedParty: "research-api"}
	forged := StringMapToValueMap(map[string]string{"sub": "admin456", "role": "admin"})

	tests := []struct {
		name     string
		claims   *auth.UserClaims
		wantRole string
		wantCode codes.Code
	}{
		{"user gets their own token's attributes", user, "developer", codes.OK},
		{"admin may ask about another subject", admin, "admin", codes.OK},
		{"trusted client may ask about another subject", pep, "admin", codes.OK},
		{"no claims is rejected", nil, "", codes.Unauthenticated},
	}

	interceptor := SubjectInterceptor([]string{"research-api"})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.WithValue(context.Background(), "user_token", userToken)
			if tt.claims != nil {
				ctx = context.WithValue(ctx, "user_claims", tt.claims)
			}
			decision := &GetDecisionRequest{SubjectAttributes: forged, Action: "read"}
			entitlements := &GetEntitlementsRequest{Subject: forged}
			for _, req := range []interface{}{decision, entitlements} {
				_, err := interceptor(ctx, req, &grpc.UnaryServerInfo{}, func(context.Context, interface{}) (interface{}, error) { return nil, nil })
				if got := status.Code(err); got != tt.wantCode {
					t.Fatalf("code = %v, want %v (err: %v)", got, tt.wantCode, err)
				}
			}
			if tt.wantCode != codes.OK {
				return
			}
			if got := decision.SubjectAttributes["role"].GetStringValue(); got != tt.wantRole {
				t.Errorf("GetDecision role = %q, want %q", got, tt.wantRole)
			}
			if got := entitlements.Subject["role"].GetStringValue(); got != tt.wantRole {
				t.Errorf("GetEntitlements role = %q, want %q", got, tt.wantRole)
			}
		})
	}
}
