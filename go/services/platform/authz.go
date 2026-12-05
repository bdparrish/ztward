package platform

import (
	"context"
	"slices"

	"github.com/bdparrish/ztward/go/pkg/auth"
	"github.com/bdparrish/ztward/go/pkg/extractors"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

// SubjectInterceptor stops callers from asking for decisions about a subject
// they made up. The subject attributes in a request are only honoured from
// admins and from trustedClients (OIDC client IDs, the token's azp claim, of
// enforcement points that decide on behalf of their users). For every other
// caller they are replaced with the claims of the caller's own verified token.
// It must be chained after the auth interceptor.
func SubjectInterceptor(trustedClients []string) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
		decision, isDecision := req.(*GetDecisionRequest)
		entitlements, isEntitlements := req.(*GetEntitlementsRequest)
		if !isDecision && !isEntitlements {
			return handler(ctx, req)
		}

		claims, err := auth.GetUserFromContext(ctx)
		if err != nil {
			return nil, status.Error(codes.Unauthenticated, "authentication required")
		}
		// The empty check stops a blank list entry from trusting tokens with no azp.
		if claims.IsAdmin() || (claims.AuthorizedParty != "" && slices.Contains(trustedClients, claims.AuthorizedParty)) {
			return handler(ctx, req)
		}

		own, err := ownSubjectAttributes(ctx)
		if err != nil {
			logger.Error("Failed to read subject attributes from the token of %s: %v", claims.Sub, err)
			return nil, status.Error(codes.Internal, "failed to read subject attributes from token")
		}
		if isDecision {
			decision.SubjectAttributes = own
		} else {
			entitlements.Subject = own
		}
		return handler(ctx, req)
	}
}

// ownSubjectAttributes returns the claims of the caller's token, which the
// auth interceptor has already verified, as subject attributes.
func ownSubjectAttributes(ctx context.Context) (map[string]*structpb.Value, error) {
	token, _ := ctx.Value("user_token").(string)
	attributes, err := (&extractors.JWTClaimsExtractor{}).ExtractSubjectAttributes(token)
	if err != nil {
		return nil, err
	}
	asStruct, err := structpb.NewStruct(attributes)
	if err != nil {
		return nil, err
	}
	return asStruct.Fields, nil
}
