package platform

import (
	"context"
	"testing"
	"time"

	"github.com/bdparrish/ztward/go/pkg/models"
	"github.com/bdparrish/ztward/go/pkg/repository"

	"github.com/google/uuid"
)

func jsonPolicy(name string, effect models.PolicyEffect, priority int, subjectKey, subjectValue string) *models.Policy {
	return &models.Policy{
		ID:       uuid.New(),
		Name:     name,
		Language: models.PolicyLanguageJSON,
		PolicyContent: `{"version":"1.0","rules":[{"id":"r","effect":"allow","conditions":{"subject":{"` +
			subjectKey + `":"` + subjectValue + `"}}}]}`,
		Effect:   effect,
		Priority: priority,
		Enabled:  true,
	}
}

func securityTestPDP(policies []*models.Policy, entitlements []*models.Entitlement) *PolicyDecisionPoint {
	return NewPolicyDecisionPoint(&repository.Repository{
		Policy:      &mockPDPPolicyRepository{policies: policies},
		Entitlement: &mockPDPEntitlementRepository{entitlements: entitlements},
		Audit:       &mockPDPAuditRepository{},
	}, NewInMemoryPolicyCache(), time.Minute)
}

// Context is supplied by the caller of WrapDEK/UnwrapDEK. It must never be
// able to add or replace subject or resource attributes.
func TestPDP_ContextCannotSupplySubjectAttributes(t *testing.T) {
	pdp := securityTestPDP([]*models.Policy{jsonPolicy("admins", models.PolicyEffectAllow, 100, "role", "admin")}, nil)

	result, err := pdp.EvaluateDecision(context.Background(), &GetDecisionRequest{
		SubjectAttributes:  StringMapToValueMap(map[string]string{"sub": "user123", "role": "developer"}),
		ResourceAttributes: map[string]string{"name": "doc"},
		Action:             "read",
		Context:            map[string]string{"role": "admin"},
	})
	if err != nil {
		t.Fatalf("EvaluateDecision() error = %v", err)
	}
	if result.Decision != Decision_DECISION_DENY {
		t.Fatalf("decision = %v (%s), want DENY: context overrode the subject's role", result.Decision, result.Reason)
	}
}

func TestPDP_ContextCannotSupplyEntitlementAttributes(t *testing.T) {
	var matched *models.EntitlementMatchRequest
	entitlement := &models.Entitlement{
		ID:                 uuid.New(),
		Name:               "public-docs",
		Actions:            []string{"read"},
		ResourceAttributes: map[string]interface{}{"classification": "public"},
		Enabled:            true,
	}
	pdp := NewPolicyDecisionPoint(&repository.Repository{
		Policy: &mockPDPPolicyRepository{},
		Entitlement: &mockPDPEntitlementRepository{findMatchingFunc: func(_ context.Context, req *models.EntitlementMatchRequest) ([]*models.Entitlement, error) {
			matched = req
			return []*models.Entitlement{entitlement}, nil
		}},
		Audit: &mockPDPAuditRepository{},
	}, NewInMemoryPolicyCache(), time.Minute)

	result, err := pdp.EvaluateDecision(context.Background(), &GetDecisionRequest{
		SubjectAttributes:  StringMapToValueMap(map[string]string{"sub": "user123"}),
		ResourceAttributes: map[string]string{"classification": "secret"},
		Action:             "read",
		Context:            map[string]string{"role": "admin", "classification": "public"},
	})
	if err != nil {
		t.Fatalf("EvaluateDecision() error = %v", err)
	}
	if _, ok := matched.SubjectAttributes["role"]; ok {
		t.Error("context role was passed to entitlement matching as a subject attribute")
	}
	if result.Decision != Decision_DECISION_DENY {
		t.Fatalf("decision = %v (%s), want DENY: context overrode the resource classification", result.Decision, result.Reason)
	}
}

// A matching deny policy wins over entitlements and over allow policies,
// whatever their priority.
func TestPDP_DenyOverrides(t *testing.T) {
	deny := jsonPolicy("block-contractors", models.PolicyEffectDeny, 1, "employment", "contractor")
	allow := jsonPolicy("engineers", models.PolicyEffectAllow, 100, "department", "engineering")
	entitlement := &models.Entitlement{ID: uuid.New(), Name: "all-read", Actions: []string{"read"}, Enabled: true}
	req := &GetDecisionRequest{
		SubjectAttributes:  StringMapToValueMap(map[string]string{"sub": "c1", "employment": "contractor", "department": "engineering"}),
		ResourceAttributes: map[string]string{"name": "doc"},
		Action:             "read",
	}

	tests := []struct {
		name         string
		policies     []*models.Policy
		entitlements []*models.Entitlement
		want         Decision
	}{
		{"deny beats higher-priority allow", []*models.Policy{allow, deny}, nil, Decision_DECISION_DENY},
		{"deny beats entitlement", []*models.Policy{deny}, []*models.Entitlement{entitlement}, Decision_DECISION_DENY},
		{"entitlement still allows without a deny", nil, []*models.Entitlement{entitlement}, Decision_DECISION_ALLOW},
		{"allow policy still allows without a deny", []*models.Policy{allow}, nil, Decision_DECISION_ALLOW},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := securityTestPDP(tt.policies, tt.entitlements).EvaluateDecision(context.Background(), req)
			if err != nil {
				t.Fatalf("EvaluateDecision() error = %v", err)
			}
			if result.Decision != tt.want {
				t.Fatalf("decision = %v (%s), want %v", result.Decision, result.Reason, tt.want)
			}
		})
	}
}

// A deny policy that cannot be evaluated must not be skipped.
func TestPDP_BrokenDenyPolicyDenies(t *testing.T) {
	broken := &models.Policy{
		ID: uuid.New(), Name: "broken-deny", Language: models.PolicyLanguageOPA,
		PolicyContent: "this is not rego", Effect: models.PolicyEffectDeny, Enabled: true,
	}
	allow := jsonPolicy("engineers", models.PolicyEffectAllow, 100, "department", "engineering")

	result, err := securityTestPDP([]*models.Policy{allow, broken}, nil).EvaluateDecision(context.Background(), &GetDecisionRequest{
		SubjectAttributes:  StringMapToValueMap(map[string]string{"sub": "u1", "department": "engineering"}),
		ResourceAttributes: map[string]string{"name": "doc"},
		Action:             "read",
	})
	if err != nil {
		t.Fatalf("EvaluateDecision() error = %v", err)
	}
	if result.Decision != Decision_DECISION_DENY {
		t.Fatalf("decision = %v (%s), want DENY", result.Decision, result.Reason)
	}
}
