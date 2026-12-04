package key_manager

import (
	"testing"

	"github.com/bdparrish/ztward/go/config"
)

// OIDC that is switched on but cannot be initialised must be a startup error,
// never a silently unauthenticated server.
func TestCreateAuthServiceFromConfig_FailsClosed(t *testing.T) {
	tests := []struct {
		name string
		oidc config.OIDCConfig
	}{
		{"missing issuer", config.OIDCConfig{Enabled: true, ClientID: "ztward-key-manager"}},
		{"missing client id", config.OIDCConfig{Enabled: true, IssuerURL: "http://127.0.0.1:1/realms/ztward"}},
		{"unreachable provider", config.OIDCConfig{Enabled: true, IssuerURL: "http://127.0.0.1:1/realms/ztward", ClientID: "ztward-key-manager"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, err := createAuthServiceFromConfig(&config.Config{OIDC: tt.oidc})
			if err == nil || svc != nil {
				t.Fatalf("got service=%v err=%v, want nil service and an error", svc, err)
			}
		})
	}
}
