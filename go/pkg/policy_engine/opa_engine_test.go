package policy_engine

import (
	"context"
	"testing"

	"github.com/bdparrish/ztward/go/pkg/models"
)

// Policies must not reach the network or read the server's environment.
func TestOPAEngine_RejectsUnsafeBuiltins(t *testing.T) {
	policies := map[string]string{
		"http.send":   "package ztward.authz\nimport rego.v1\nallow if http.send({\"method\": \"get\", \"url\": \"http://169.254.169.254/\"}).status_code == 200\n",
		"opa.runtime": "package ztward.authz\nimport rego.v1\nallow if opa.runtime().env.HOME != \"\"\n",
	}
	engine := NewOPAEngine()
	for name, content := range policies {
		t.Run(name, func(t *testing.T) {
			if err := engine.ValidatePolicy(context.Background(), content, models.PolicyLanguageOPA); err == nil {
				t.Error("ValidatePolicy() accepted the policy")
			}
			policy := &models.Policy{Name: "p", Language: models.PolicyLanguageOPA, PolicyContent: content}
			if _, err := engine.Evaluate(context.Background(), policy, &EvaluationInput{}); err == nil {
				t.Error("Evaluate() ran the policy")
			}
		})
	}
}

// A builtin error must surface as an evaluation error so the PDP can fail
// closed on a deny policy, rather than the rule silently not matching.
func TestOPAEngine_BuiltinErrorIsAnError(t *testing.T) {
	policy := &models.Policy{
		Name: "p", Language: models.PolicyLanguageOPA,
		PolicyContent: "package ztward.authz\nimport rego.v1\nallow if to_number(input.environment.risk) > 5\n",
	}
	input := &EvaluationInput{Environment: map[string]interface{}{"risk": "not-a-number"}}
	if _, err := NewOPAEngine().Evaluate(context.Background(), policy, input); err == nil {
		t.Fatal("Evaluate() returned no error for a failing builtin")
	}
}
