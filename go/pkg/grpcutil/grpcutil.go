// Package grpcutil holds small helpers shared by the gRPC servers.
package grpcutil

import (
	"context"
	"log"
	"runtime/debug"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// RecoveryInterceptor turns a panic in a handler into codes.Internal, so one
// malformed request cannot take the process down for everyone. Chain it first.
// The panic and stack are logged; the caller gets no detail.
func RecoveryInterceptor() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (resp any, err error) {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("panic in %s: %v\n%s", info.FullMethod, r, debug.Stack())
				resp, err = nil, status.Error(codes.Internal, "internal error")
			}
		}()
		return handler(ctx, req)
	}
}

// RecoveryStreamInterceptor is RecoveryInterceptor for streaming RPCs.
func RecoveryStreamInterceptor() grpc.StreamServerInterceptor {
	return func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) (err error) {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("panic in %s: %v\n%s", info.FullMethod, r, debug.Stack())
				err = status.Error(codes.Internal, "internal error")
			}
		}()
		return handler(srv, stream)
	}
}

// PageBounds clamps a caller-supplied start index and page size to a valid
// slice range [start:end] over total items. Both come from the request, so
// neither a negative value nor an overflow may reach a slice expression.
func PageBounds(start, size, total int) (int, int) {
	start = min(max(start, 0), total)
	size = min(max(size, 0), total-start)
	return start, start + size
}
