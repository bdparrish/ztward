package pap

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestRequireAdmin(t *testing.T) {
	gin.SetMode(gin.TestMode)

	// Claims are decoded from JSON so the test also covers Keycloak's nested
	// realm_access.roles claim shape.
	tests := []struct {
		name   string
		claims string // "" means the auth middleware set nothing
		want   int
	}{
		{"admin is allowed", `{"sub":"a","realm_access":{"roles":["user","admin"]}}`, http.StatusOK},
		{"plain user is forbidden", `{"sub":"u","realm_access":{"roles":["user"]}}`, http.StatusForbidden},
		{"token without roles is forbidden", `{"sub":"u"}`, http.StatusForbidden},
		{"missing claims are forbidden", "", http.StatusForbidden},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := gin.New()
			r.Use(func(c *gin.Context) {
				if tt.claims != "" {
					var claims UserClaims
					if err := json.Unmarshal([]byte(tt.claims), &claims); err != nil {
						t.Fatalf("unmarshal claims: %v", err)
					}
					c.Set("user_claims", &claims)
				}
			}, requireAdmin())
			r.GET("/x", func(c *gin.Context) { c.Status(http.StatusOK) })

			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/x", nil))
			if w.Code != tt.want {
				t.Fatalf("status = %d, want %d", w.Code, tt.want)
			}
		})
	}
}
