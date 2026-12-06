package grpcutil

import (
	"context"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestRecoveryInterceptor_TurnsPanicIntoInternal(t *testing.T) {
	handler := func(ctx context.Context, req any) (any, error) {
		var s []int
		return s[len(s)-1], nil // index out of range
	}
	_, err := RecoveryInterceptor()(context.Background(), nil, &grpc.UnaryServerInfo{FullMethod: "/svc/Method"}, handler)
	if status.Code(err) != codes.Internal {
		t.Fatalf("err = %v, want Internal", err)
	}
	if msg := status.Convert(err).Message(); msg != "internal error" {
		t.Errorf("message = %q, must not carry panic detail", msg)
	}
}

func TestPageBounds(t *testing.T) {
	tests := []struct {
		name               string
		start, size, total int
		wantStart, wantEnd int
	}{
		{"first page", 0, 2, 5, 0, 2},
		{"last partial page", 4, 2, 5, 4, 5},
		{"negative start", -1, 2, 5, 0, 2},
		{"start past end", 9, 2, 5, 5, 5},
		{"negative size", 1, -3, 5, 1, 1},
		{"size overflow", 1, int(^uint(0) >> 1), 5, 1, 5},
		{"empty", 0, 10, 0, 0, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			start, end := PageBounds(tt.start, tt.size, tt.total)
			if start != tt.wantStart || end != tt.wantEnd {
				t.Errorf("PageBounds(%d, %d, %d) = %d, %d; want %d, %d", tt.start, tt.size, tt.total, start, end, tt.wantStart, tt.wantEnd)
			}
		})
	}
}

func TestRecoveryStreamInterceptor_TurnsPanicIntoInternal(t *testing.T) {
	handler := func(srv any, stream grpc.ServerStream) error { panic("boom") }
	err := RecoveryStreamInterceptor()(nil, nil, &grpc.StreamServerInfo{FullMethod: "/svc/Stream"}, handler)
	if status.Code(err) != codes.Internal {
		t.Fatalf("err = %v, want Internal", err)
	}
}
