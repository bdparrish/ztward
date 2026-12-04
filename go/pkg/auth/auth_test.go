package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"github.com/bdparrish/ztward/go/config"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestNewAuthService_NilConfig(t *testing.T) {
	_, err := NewAuthService(nil)
	if err == nil {
		t.Error("Expected error when config is nil")
	}
	if err.Error() != "OIDC config is required" {
		t.Errorf("Expected 'OIDC config is required' error, got: %v", err)
	}
}

func TestExtractTokenFromMetadata_NoMetadata(t *testing.T) {
	ctx := context.Background()
	_, err := ExtractTokenFromMetadata(ctx)

	if err == nil {
		t.Fatal("Expected error when metadata is missing")
	}

	st, ok := status.FromError(err)
	if !ok {
		t.Fatal("Error is not a status error")
	}

	if st.Code() != codes.Unauthenticated {
		t.Errorf("Expected Unauthenticated code, got %v", st.Code())
	}

	if st.Message() != "missing metadata" {
		t.Errorf("Expected 'missing metadata' message, got: %s", st.Message())
	}
}

func TestExtractTokenFromMetadata_NoAuthorizationHeader(t *testing.T) {
	md := metadata.New(map[string]string{
		"other-header": "value",
	})
	ctx := metadata.NewIncomingContext(context.Background(), md)

	_, err := ExtractTokenFromMetadata(ctx)

	if err == nil {
		t.Fatal("Expected error when authorization header is missing")
	}

	st, ok := status.FromError(err)
	if !ok {
		t.Fatal("Error is not a status error")
	}

	if st.Code() != codes.Unauthenticated {
		t.Errorf("Expected Unauthenticated code, got %v", st.Code())
	}

	if st.Message() != "missing authorization header" {
		t.Errorf("Expected 'missing authorization header' message, got: %s", st.Message())
	}
}

func TestExtractTokenFromMetadata_InvalidFormat(t *testing.T) {
	md := metadata.New(map[string]string{
		"authorization": "InvalidToken",
	})
	ctx := metadata.NewIncomingContext(context.Background(), md)

	_, err := ExtractTokenFromMetadata(ctx)

	if err == nil {
		t.Fatal("Expected error when authorization format is invalid")
	}

	st, ok := status.FromError(err)
	if !ok {
		t.Fatal("Error is not a status error")
	}

	if st.Code() != codes.Unauthenticated {
		t.Errorf("Expected Unauthenticated code, got %v", st.Code())
	}

	if st.Message() != "invalid authorization format" {
		t.Errorf("Expected 'invalid authorization format' message, got: %s", st.Message())
	}
}

func TestExtractTokenFromMetadata_Success(t *testing.T) {
	expectedToken := "test-token-123"
	md := metadata.New(map[string]string{
		"authorization": "Bearer " + expectedToken,
	})
	ctx := metadata.NewIncomingContext(context.Background(), md)

	token, err := ExtractTokenFromMetadata(ctx)

	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	if token != expectedToken {
		t.Errorf("Expected token %s, got %s", expectedToken, token)
	}
}

func TestIsPublicMethod(t *testing.T) {
	tests := []struct {
		name     string
		method   string
		expected bool
	}{
		{
			name:     "private method",
			method:   "/api.Service/PrivateMethod",
			expected: false,
		},
		{
			name:     "another private method",
			method:   "/api.Service/SecretMethod",
			expected: false,
		},
		{
			name:     "empty method",
			method:   "",
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := isPublicMethod(tt.method)
			if result != tt.expected {
				t.Errorf("isPublicMethod(%s) = %v, want %v", tt.method, result, tt.expected)
			}
		})
	}
}

func TestGetUserFromContext_NotFound(t *testing.T) {
	ctx := context.Background()
	_, err := GetUserFromContext(ctx)

	if err == nil {
		t.Fatal("Expected error when user claims not found")
	}

	if err.Error() != "user claims not found in context" {
		t.Errorf("Expected 'user claims not found in context', got: %v", err)
	}
}

func TestGetUserFromContext_Success(t *testing.T) {
	expectedClaims := &UserClaims{
		Sub:               "user123",
		Email:             "user@example.com",
		EmailVerified:     true,
		PreferredUsername: "testuser",
		Name:              "Test User",
	}

	ctx := context.WithValue(context.Background(), "user_claims", expectedClaims)

	claims, err := GetUserFromContext(ctx)

	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	if claims.Sub != expectedClaims.Sub {
		t.Errorf("Expected Sub %s, got %s", expectedClaims.Sub, claims.Sub)
	}

	if claims.Email != expectedClaims.Email {
		t.Errorf("Expected Email %s, got %s", expectedClaims.Email, claims.Email)
	}
}

// TestGetRealmRoles verifies extraction of nested Keycloak realm roles from the
// realm_access.roles claim, tolerating absent/malformed shapes (fail-safe: nil).
func TestGetRealmRoles(t *testing.T) {
	tests := []struct {
		name     string
		claims   jwt.MapClaims
		expected []string
	}{
		{
			name: "valid nested realm roles",
			claims: jwt.MapClaims{
				"realm_access": map[string]interface{}{
					"roles": []interface{}{"admin", "user"},
				},
			},
			expected: []string{"admin", "user"},
		},
		{
			name:     "no realm_access claim",
			claims:   jwt.MapClaims{"roles": []interface{}{"user"}},
			expected: nil,
		},
		{
			name: "realm_access wrong type",
			claims: jwt.MapClaims{
				"realm_access": "not-a-map",
			},
			expected: nil,
		},
		{
			name: "realm_access without roles",
			claims: jwt.MapClaims{
				"realm_access": map[string]interface{}{"other": "value"},
			},
			expected: nil,
		},
		{
			name: "roles wrong type",
			claims: jwt.MapClaims{
				"realm_access": map[string]interface{}{"roles": "admin"},
			},
			expected: nil,
		},
		{
			name: "roles with non-string entries dropped",
			claims: jwt.MapClaims{
				"realm_access": map[string]interface{}{
					"roles": []interface{}{"admin", 123, "user"},
				},
			},
			expected: []string{"admin", "user"},
		},
		{
			name:     "nil claims",
			claims:   jwt.MapClaims{},
			expected: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := getRealmRoles(tt.claims)
			if len(got) != len(tt.expected) {
				t.Fatalf("getRealmRoles() = %v, want %v", got, tt.expected)
			}
			for i := range got {
				if got[i] != tt.expected[i] {
					t.Errorf("getRealmRoles()[%d] = %q, want %q", i, got[i], tt.expected[i])
				}
			}
		})
	}
}

// TestDedupeStrings verifies the order-preserving dedupe helper used to union
// flat and realm role claims.
func TestDedupeStrings(t *testing.T) {
	tests := []struct {
		name     string
		input    []string
		expected []string
	}{
		{"no duplicates", []string{"admin", "user"}, []string{"admin", "user"}},
		{"with duplicates preserves order", []string{"admin", "user", "admin"}, []string{"admin", "user"}},
		{"all duplicates", []string{"a", "a", "a"}, []string{"a"}},
		{"empty", []string{}, []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := dedupeStrings(tt.input)
			if len(got) != len(tt.expected) {
				t.Fatalf("dedupeStrings() = %v, want %v", got, tt.expected)
			}
			for i := range got {
				if got[i] != tt.expected[i] {
					t.Errorf("dedupeStrings()[%d] = %q, want %q", i, got[i], tt.expected[i])
				}
			}
		})
	}
}

// containsRole is a small test helper (avoids importing slices in test).
func containsRole(roles []string, role string) bool {
	for _, r := range roles {
		if r == role {
			return true
		}
	}
	return false
}

func TestAuthInterceptor_MissingToken(t *testing.T) {
	authService := &AuthService{
		config:   &config.OIDCConfig{},
		verifier: nil,
	}

	interceptor := authService.AuthInterceptor()

	called := false
	handler := func(ctx context.Context, req interface{}) (interface{}, error) {
		called = true
		return "response", nil
	}

	// Context without authorization header
	ctx := metadata.NewIncomingContext(context.Background(), metadata.New(map[string]string{}))

	_, err := interceptor(ctx, "request", &grpc.UnaryServerInfo{
		FullMethod: "/api.Service/TestMethod",
	}, handler)

	if err == nil {
		t.Fatal("Expected error when token is missing")
	}

	if called {
		t.Error("Handler should not be called when authentication fails")
	}

	st, ok := status.FromError(err)
	if !ok {
		t.Fatal("Error is not a status error")
	}

	if st.Code() != codes.Unauthenticated {
		t.Errorf("Expected Unauthenticated code, got %v", st.Code())
	}
}

func TestUserClaims_Structure(t *testing.T) {
	claims := &UserClaims{
		Sub:               "test-sub",
		Email:             "test@example.com",
		EmailVerified:     true,
		PreferredUsername: "testuser",
		Name:              "Test User",
		GivenName:         "Test",
		FamilyName:        "User",
		Roles:             []string{"admin", "user"},
		Groups:            []string{"group1", "group2"},
		Scope:             "openid profile email",
		Classification:    "PUBLIC",
	}

	// Verify all fields are set correctly
	if claims.Sub != "test-sub" {
		t.Errorf("Sub mismatch")
	}
	if claims.Email != "test@example.com" {
		t.Errorf("Email mismatch")
	}
	if !claims.EmailVerified {
		t.Errorf("EmailVerified should be true")
	}
	if claims.PreferredUsername != "testuser" {
		t.Errorf("PreferredUsername mismatch")
	}
	if claims.Name != "Test User" {
		t.Errorf("Name mismatch")
	}
	if claims.GivenName != "Test" {
		t.Errorf("GivenName mismatch")
	}
	if claims.FamilyName != "User" {
		t.Errorf("FamilyName mismatch")
	}
	if len(claims.Roles) != 2 {
		t.Errorf("Expected 2 roles")
	}
	if len(claims.Groups) != 2 {
		t.Errorf("Expected 2 groups")
	}
	if claims.Scope != "openid profile email" {
		t.Errorf("Scope mismatch")
	}
	if claims.Classification != "PUBLIC" {
		t.Errorf("Classification mismatch")
	}
}

func TestOIDCConfig_Structure(t *testing.T) {
	cfg := &OIDCConfig{
		IssuerURL:    "https://auth.example.com",
		ClientID:     "test-client",
		ClientSecret: "test-secret",
		RedirectURL:  "http://localhost/callback",
		Scopes:       []string{"profile", "email"},
	}

	if cfg.IssuerURL != "https://auth.example.com" {
		t.Errorf("IssuerURL mismatch")
	}
	if cfg.ClientID != "test-client" {
		t.Errorf("ClientID mismatch")
	}
	if cfg.ClientSecret != "test-secret" {
		t.Errorf("ClientSecret mismatch")
	}
	if cfg.RedirectURL != "http://localhost/callback" {
		t.Errorf("RedirectURL mismatch")
	}
	if len(cfg.Scopes) != 2 {
		t.Errorf("Expected 2 scopes")
	}
}

func TestAuthConfig_Structure(t *testing.T) {
	cfg := &AuthConfig{
		IssuerURL:    "https://auth.example.com",
		ClientID:     "client123",
		ClientSecret: "secret456",
		Username:     "user",
		Password:     "pass",
		TokenFile:    "/path/to/token.json",
	}

	if cfg.IssuerURL != "https://auth.example.com" {
		t.Errorf("IssuerURL mismatch")
	}
	if cfg.ClientID != "client123" {
		t.Errorf("ClientID mismatch")
	}
	if cfg.ClientSecret != "secret456" {
		t.Errorf("ClientSecret mismatch")
	}
	if cfg.Username != "user" {
		t.Errorf("Username mismatch")
	}
	if cfg.Password != "pass" {
		t.Errorf("Password mismatch")
	}
	if cfg.TokenFile != "/path/to/token.json" {
		t.Errorf("TokenFile mismatch")
	}
}

// Helper function to create a mock OIDC server
func createMockOIDCServer(t *testing.T) (*httptest.Server, *rsa.PrivateKey) {
	// Generate RSA key pair for signing JWTs
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}

	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			// OIDC discovery endpoint
			config := map[string]interface{}{
				"issuer":                                server.URL,
				"authorization_endpoint":                server.URL + "/auth",
				"token_endpoint":                        server.URL + "/token",
				"jwks_uri":                              server.URL + "/jwks",
				"userinfo_endpoint":                     server.URL + "/userinfo",
				"id_token_signing_alg_values_supported": []string{"RS256"},
				"response_types_supported":              []string{"code", "id_token", "token id_token"},
				"subject_types_supported":               []string{"public"},
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(config)

		case "/jwks":
			// JWKS endpoint with public key
			n := base64.RawURLEncoding.EncodeToString(privateKey.N.Bytes())
			e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(privateKey.E)).Bytes())

			jwks := map[string]interface{}{
				"keys": []map[string]interface{}{
					{
						"kty": "RSA",
						"use": "sig",
						"kid": "test-key-1",
						"n":   n,
						"e":   e,
						"alg": "RS256",
					},
				},
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(jwks)

		default:
			http.NotFound(w, r)
		}
	}))

	return server, privateKey
}

// Helper function to create a signed JWT token
func createSignedJWT(t *testing.T, privateKey *rsa.PrivateKey, issuer string, claims map[string]interface{}) string {
	// Set standard claims
	now := time.Now()
	tokenClaims := jwt.MapClaims{
		"iss": issuer,
		"iat": now.Unix(),
		"exp": now.Add(1 * time.Hour).Unix(),
		"aud": "test-client",
	}

	// Add custom claims
	for k, v := range claims {
		tokenClaims[k] = v
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, tokenClaims)
	token.Header["kid"] = "test-key-1"

	tokenString, err := token.SignedString(privateKey)
	if err != nil {
		t.Fatalf("Failed to sign JWT: %v", err)
	}

	return tokenString
}

func TestNewAuthService_WithMockOIDCServer(t *testing.T) {
	server, _ := createMockOIDCServer(t)
	defer server.Close()

	cfg := &config.OIDCConfig{
		IssuerURL:    server.URL,
		ClientID:     "test-client",
		ClientSecret: "test-secret",
		RedirectURL:  "http://localhost/callback",
		Scopes:       []string{"profile", "email"},
	}

	authService, err := NewAuthService(cfg)
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	if authService == nil {
		t.Fatal("Expected non-nil auth service")
	}

	if authService.provider == nil {
		t.Error("Expected provider to be initialized")
	}

	if authService.verifier == nil {
		t.Error("Expected verifier to be initialized")
	}

	if authService.config == nil {
		t.Error("Expected config to be set")
	}

	if authService.oauth2Config == nil {
		t.Error("Expected oauth2Config to be initialized")
	}

	// Verify oauth2 config is set correctly
	if authService.oauth2Config.ClientID != cfg.ClientID {
		t.Errorf("Expected ClientID %s, got %s", cfg.ClientID, authService.oauth2Config.ClientID)
	}

	if authService.oauth2Config.RedirectURL != cfg.RedirectURL {
		t.Errorf("Expected RedirectURL %s, got %s", cfg.RedirectURL, authService.oauth2Config.RedirectURL)
	}
}

func TestNewAuthService_InvalidIssuer(t *testing.T) {
	cfg := &config.OIDCConfig{
		IssuerURL:    "http://invalid-issuer-that-does-not-exist.local:99999",
		ClientID:     "test-client",
		ClientSecret: "test-secret",
	}

	_, err := NewAuthService(cfg)
	if err == nil {
		t.Fatal("Expected error when issuer is invalid")
	}

	if err.Error() != "failed to create OIDC provider: Get \"http://invalid-issuer-that-does-not-exist.local:99999/.well-known/openid-configuration\": dial tcp: lookup invalid-issuer-that-does-not-exist.local: no such host" {
		// Error message may vary, just check it contains the expected parts
		if !contains(err.Error(), "failed to create OIDC provider") {
			t.Errorf("Expected error about OIDC provider, got: %v", err)
		}
	}
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(substr) == 0 || (len(s) > 0 && (s[0:len(substr)] == substr || contains(s[1:], substr))))
}

func TestValidateToken_Success(t *testing.T) {
	server, privateKey := createMockOIDCServer(t)
	defer server.Close()

	cfg := &config.OIDCConfig{
		IssuerURL: server.URL,
		ClientID:  "test-client",
	}

	authService, err := NewAuthService(cfg)
	if err != nil {
		t.Fatalf("Failed to create auth service: %v", err)
	}

	// Create a valid signed JWT
	tokenString := createSignedJWT(t, privateKey, server.URL, map[string]interface{}{
		"sub":                "test-user-123",
		"email":              "test@example.com",
		"email_verified":     true,
		"preferred_username": "testuser",
		"name":               "Test User",
	})

	// Give the OIDC provider time to cache the JWKS
	time.Sleep(100 * time.Millisecond)

	claims, err := authService.ValidateToken(context.Background(), tokenString)
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	if claims.Sub != "test-user-123" {
		t.Errorf("Expected Sub 'test-user-123', got %s", claims.Sub)
	}

	if claims.Email != "test@example.com" {
		t.Errorf("Expected Email 'test@example.com', got %s", claims.Email)
	}

	if !claims.EmailVerified {
		t.Error("Expected EmailVerified to be true")
	}
}

func TestValidateToken_InvalidToken(t *testing.T) {
	server, _ := createMockOIDCServer(t)
	defer server.Close()

	cfg := &config.OIDCConfig{
		IssuerURL: server.URL,
		ClientID:  "test-client",
	}

	authService, err := NewAuthService(cfg)
	if err != nil {
		t.Fatalf("Failed to create auth service: %v", err)
	}

	// Try to validate an invalid token
	_, err = authService.ValidateToken(context.Background(), "invalid-token")
	if err == nil {
		t.Fatal("Expected error when validating invalid token")
	}

	if !contains(err.Error(), "failed to verify token") {
		t.Errorf("Expected error about token verification, got: %v", err)
	}
}

func TestValidateToken_MissingSubClaim(t *testing.T) {
	server, privateKey := createMockOIDCServer(t)
	defer server.Close()

	cfg := &config.OIDCConfig{
		IssuerURL: server.URL,
		ClientID:  "test-client",
	}

	authService, err := NewAuthService(cfg)
	if err != nil {
		t.Fatalf("Failed to create auth service: %v", err)
	}

	// Create a JWT without sub claim
	tokenString := createSignedJWT(t, privateKey, server.URL, map[string]interface{}{
		"email": "test@example.com",
	})

	// Give the OIDC provider time to cache the JWKS
	time.Sleep(100 * time.Millisecond)

	_, err = authService.ValidateToken(context.Background(), tokenString)
	if err == nil {
		t.Fatal("Expected error when sub claim is missing")
	}

	if err.Error() != "missing subject claim" {
		t.Errorf("Expected 'missing subject claim' error, got: %v", err)
	}
}

func TestAuthInterceptor_PublicMethod(t *testing.T) {
	authService := &AuthService{
		config:   &config.OIDCConfig{},
		verifier: nil,
	}

	interceptor := authService.AuthInterceptor()

	handler := func(ctx context.Context, req interface{}) (interface{}, error) {
		return "response", nil
	}

	// Test with an empty public methods list - method should not be public
	ctx := context.Background()

	_, err := interceptor(ctx, "request", &grpc.UnaryServerInfo{
		FullMethod: "/grpc.health.v1.Health/Check",
	}, handler)

	// Should fail because no authorization header
	if err == nil {
		t.Fatal("Expected error when token is missing for non-public method")
	}
}

func TestAuthInterceptor_WithValidOIDCToken(t *testing.T) {
	server, privateKey := createMockOIDCServer(t)
	defer server.Close()

	cfg := &config.OIDCConfig{
		IssuerURL: server.URL,
		ClientID:  "test-client",
	}

	authService, err := NewAuthService(cfg)
	if err != nil {
		t.Fatalf("Failed to create auth service: %v", err)
	}

	// Create a valid signed JWT
	tokenString := createSignedJWT(t, privateKey, server.URL, map[string]interface{}{
		"sub":                "oidc-user-456",
		"email":              "oidc@example.com",
		"email_verified":     true,
		"preferred_username": "oidcuser",
		"name":               "OIDC User",
	})

	// Give the OIDC provider time to cache the JWKS
	time.Sleep(100 * time.Millisecond)

	interceptor := authService.AuthInterceptor()

	called := false
	handler := func(ctx context.Context, req interface{}) (interface{}, error) {
		called = true

		// Verify user claims were added to context
		claims, err := GetUserFromContext(ctx)
		if err != nil {
			t.Errorf("Failed to get user from context: %v", err)
		}

		// Should have OIDC claims
		if claims.Sub != "oidc-user-456" {
			t.Errorf("Expected Sub 'oidc-user-456', got %s", claims.Sub)
		}

		if claims.Email != "oidc@example.com" {
			t.Errorf("Expected Email 'oidc@example.com', got %s", claims.Email)
		}

		return "response", nil
	}

	md := metadata.New(map[string]string{
		"authorization": "Bearer " + tokenString,
	})
	ctx := metadata.NewIncomingContext(context.Background(), md)

	resp, err := interceptor(ctx, "request", &grpc.UnaryServerInfo{
		FullMethod: "/api.Service/TestMethod",
	}, handler)

	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	if !called {
		t.Error("Handler was not called")
	}

	if resp != "response" {
		t.Errorf("Expected response 'response', got %v", resp)
	}
}

// assertInterceptorDenies runs the interceptor with the given bearer token and fails the test
// unless the call is rejected as Unauthenticated without reaching the handler.
func assertInterceptorDenies(t *testing.T, authService *AuthService, token string) {
	t.Helper()
	handler := func(ctx context.Context, req interface{}) (interface{}, error) {
		t.Errorf("handler reached with unverified token %q", token)
		return nil, nil
	}
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("authorization", "Bearer "+token))
	_, err := authService.AuthInterceptor()(ctx, "request", &grpc.UnaryServerInfo{FullMethod: "/api.Service/TestMethod"}, handler)
	if status.Code(err) != codes.Unauthenticated {
		t.Errorf("token %q: got %v, want Unauthenticated", token, err)
	}
}

// forgedJWT returns an attacker-signed token claiming an admin identity.
func forgedJWT(t *testing.T) string {
	t.Helper()
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub":   "victim",
		"roles": []string{"admin"},
		"exp":   time.Now().Add(time.Hour).Unix(),
	}).SignedString([]byte("attacker-key"))
	if err != nil {
		t.Fatalf("failed to sign forged token: %v", err)
	}
	return token
}

// A token that fails OIDC verification must be rejected, never re-parsed unverified.
func TestAuthInterceptor_FailsClosedOnUnverifiedToken(t *testing.T) {
	server, _ := createMockOIDCServer(t)
	defer server.Close()

	authService, err := NewAuthService(&config.OIDCConfig{IssuerURL: server.URL, ClientID: "test-client"})
	if err != nil {
		t.Fatalf("Failed to create auth service: %v", err)
	}

	for _, token := range []string{"admin-token", "user-token", "anything", forgedJWT(t)} {
		assertInterceptorDenies(t, authService, token)
	}
}

// An auth service without a verifier must reject every token.
func TestAuthInterceptor_FailsClosedWithoutVerifier(t *testing.T) {
	authService := &AuthService{config: &config.OIDCConfig{}}
	for _, token := range []string{"admin-token", forgedJWT(t)} {
		assertInterceptorDenies(t, authService, token)
	}
}

// Services that require authentication must not start with OIDC off or half-configured.
func TestNewRequiredAuthService_RejectsDisabledOrIncomplete(t *testing.T) {
	tests := []struct {
		name string
		cfg  *config.OIDCConfig
	}{
		{"nil config", nil},
		{"disabled", &config.OIDCConfig{IssuerURL: "http://127.0.0.1:1", ClientID: "c"}},
		{"missing issuer", &config.OIDCConfig{Enabled: true, ClientID: "c"}},
		{"missing client id", &config.OIDCConfig{Enabled: true, IssuerURL: "http://127.0.0.1:1"}},
		{"unreachable provider", &config.OIDCConfig{Enabled: true, IssuerURL: "http://127.0.0.1:1", ClientID: "c"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, err := NewRequiredAuthService(tt.cfg)
			if err == nil || svc != nil {
				t.Fatalf("got service=%v err=%v, want nil service and an error", svc, err)
			}
		})
	}
}

// Keycloak puts realm roles under realm_access.roles; a verified token must
// yield the deduplicated union of those and the flat roles claim, so IsAdmin
// works for real tokens.
func TestValidateToken_MergesRealmRoles(t *testing.T) {
	server, privateKey := createMockOIDCServer(t)
	defer server.Close()

	authService, err := NewAuthService(&config.OIDCConfig{IssuerURL: server.URL, ClientID: "test-client"})
	if err != nil {
		t.Fatalf("Failed to create auth service: %v", err)
	}

	tokenString := createSignedJWT(t, privateKey, server.URL, map[string]interface{}{
		"sub":          "admin456",
		"roles":        []string{"user"},
		"realm_access": map[string]interface{}{"roles": []string{"admin", "user"}},
	})

	claims, err := authService.ValidateToken(context.Background(), tokenString)
	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	if got := strings.Join(claims.Roles, ","); got != "user,admin" {
		t.Errorf("Roles = %q, want %q", got, "user,admin")
	}
	if !claims.IsAdmin() {
		t.Error("IsAdmin() = false for a token with the admin realm role")
	}
}
