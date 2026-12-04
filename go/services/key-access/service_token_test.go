package key_access

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/grpc/metadata"
)

func TestAsService_ReplacesForwardedUserToken(t *testing.T) {
	s := &Server{serviceToken: func() (string, error) { return "svc-token", nil }}
	ctx := metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer user-token", "x-trace", "1")

	out, err := s.asService(ctx)
	if err != nil {
		t.Fatalf("asService: %v", err)
	}
	md, _ := metadata.FromOutgoingContext(out)
	if got := md.Get("authorization"); len(got) != 1 || got[0] != "Bearer svc-token" {
		t.Fatalf("authorization = %v, want only the service token", got)
	}
	if got := md.Get("x-trace"); len(got) != 1 {
		t.Fatalf("other metadata was dropped: %v", md)
	}
	// The caller's context still carries the user token for the policy call.
	orig, _ := metadata.FromOutgoingContext(ctx)
	if got := orig.Get("authorization"); len(got) != 1 || got[0] != "Bearer user-token" {
		t.Fatalf("caller context was mutated: %v", got)
	}
}

func TestAsService_FailsWhenTokenUnavailable(t *testing.T) {
	s := &Server{serviceToken: func() (string, error) { return "", errors.New("keycloak down") }}
	if _, err := s.asService(context.Background()); err == nil {
		t.Fatal("expected an error when the service token cannot be obtained")
	}
}
