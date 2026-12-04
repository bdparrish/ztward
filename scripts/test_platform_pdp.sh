#!/bin/bash

# Test script for Platform Service with Policy Decision Point
set -e

# Colors for output
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Configuration
PLATFORM_ADDR="${PLATFORM_ADDR:-localhost:50051}"
PAP_URL="${PAP_URL:-https://localhost:8090}"
# Services run with TLS using the local dev CA (config/examples/certs)
CA_CERT="${CA_CERT:-$(cd "$(dirname "$0")/.." && pwd)/config/examples/certs/ca.crt}"
export CURL_CA_BUNDLE="${CURL_CA_BUNDLE:-$CA_CERT}"
GRPCURL_TLS_FLAGS="${GRPCURL_TLS_FLAGS:--cacert $CA_CERT}"
KEYCLOAK_URL="${KEYCLOAK_URL:-http://localhost:8080}"

echo -e "${YELLOW}=== Platform Service PDP Integration Test ===${NC}\n"

# Function to get access token
get_token() {
    local username=$1
    local password=$2
    local client_id=${3:-ztward-pap}
    local client_secret=${4-ztward-pap-secret} # pass "" for a public client

    response=$(curl -s -X POST \
        "${KEYCLOAK_URL}/realms/ztward/protocol/openid-connect/token" \
        -H "Content-Type: application/x-www-form-urlencoded" \
        -d "client_id=${client_id}" \
        ${client_secret:+-d "client_secret=${client_secret}"} \
        -d "grant_type=password" \
        -d "username=${username}" \
        -d "password=${password}")

    echo $response | jq -r '.access_token'
}

echo -e "${YELLOW}Step 1: Create test policy in PAP${NC}"
TOKEN=$(get_token "admin456" "admin123")

if [ -z "$TOKEN" ] || [ "$TOKEN" = "null" ]; then
    echo -e "${RED}Failed to get access token. Is Keycloak running?${NC}"
    exit 1
fi

# Create an OPA policy that allows admin users
POLICY_JSON=$(cat <<'EOF'
{
  "name": "admin-full-access-test",
  "description": "Test policy: Administrators have full access",
  "language": "opa",
  "policy_content": "package ztward.authz\n\ndefault allow = false\n\nallow {\n    input.subject.role == \"admin\"\n}",
  "effect": "allow",
  "priority": 100,
  "enabled": true
}
EOF
)

echo "Creating policy..."
POLICY_RESPONSE=$(curl -s -X POST "${PAP_URL}/api/v1/policies" \
    -H "Authorization: Bearer ${TOKEN}" \
    -H "Content-Type: application/json" \
    -d "$POLICY_JSON")

POLICY_ID=$(echo $POLICY_RESPONSE | jq -r '.id')

if [ "$POLICY_ID" = "null" ] || [ -z "$POLICY_ID" ]; then
    echo -e "${RED}Failed to create policy${NC}"
    echo "$POLICY_RESPONSE" | jq '.'
    exit 1
fi

echo -e "${GREEN}✓ Policy created: $POLICY_ID${NC}"

# Create an entitlement for engineering department
echo -e "\n${YELLOW}Step 2: Create test entitlement in PAP${NC}"

ENTITLEMENT_JSON=$(cat <<'EOF'
{
  "name": "engineering-document-access",
  "description": "Engineering can access engineering documents",
  "subject_attributes": {
    "department": "engineering"
  },
  "resource_attributes": {
    "type": "document"
  },
  "actions": ["read", "write"],
  "enabled": true
}
EOF
)

echo "Creating entitlement..."
ENTITLEMENT_RESPONSE=$(curl -s -X POST "${PAP_URL}/api/v1/entitlements" \
    -H "Authorization: Bearer ${TOKEN}" \
    -H "Content-Type: application/json" \
    -d "$ENTITLEMENT_JSON")

ENTITLEMENT_ID=$(echo $ENTITLEMENT_RESPONSE | jq -r '.id')

if [ "$ENTITLEMENT_ID" = "null" ] || [ -z "$ENTITLEMENT_ID" ]; then
    echo -e "${RED}Failed to create entitlement${NC}"
    echo "$ENTITLEMENT_RESPONSE" | jq '.'
else
    echo -e "${GREEN}✓ Entitlement created: $ENTITLEMENT_ID${NC}"
fi

# Test platform service GetDecision
echo -e "\n${YELLOW}Step 3: Test Platform Service GetDecision${NC}"

FAILURES=0

# The platform service authenticates every call and checks the token audience
# (ztward-key-access). ztward-pap tokens do not carry it; ztward-cli tokens do.
PLATFORM_TOKEN=$(get_token "admin456" "admin123" "ztward-cli" "")
if [ -z "$PLATFORM_TOKEN" ] || [ "$PLATFORM_TOKEN" = "null" ]; then
    echo -e "${RED}Failed to get platform access token from the ztward-cli client${NC}"
    exit 1
fi

# check_decision NAME EXPECTED REQUEST_JSON
check_decision() {
    local name=$1 expected=$2 request=$3
    echo -e "\n${YELLOW}${name}${NC}"
    local response decision
    response=$(grpcurl ${GRPCURL_TLS_FLAGS} -H "Authorization: Bearer ${PLATFORM_TOKEN}" -d "$request" ${PLATFORM_ADDR} platform.PlatformService/GetDecision 2>&1) || true
    # grpcurl errors are not JSON; without "|| true" jq's exit 5 aborts the script silently
    decision=$(echo "$response" | jq -r '.decision // empty' 2>/dev/null) || true
    if [ "$decision" = "$expected" ]; then
        echo -e "${GREEN}✓ ${decision}: $(echo "$response" | jq -r '.reason')${NC}"
    else
        echo -e "${RED}✗ expected ${expected}, got: ${response}${NC}"
        FAILURES=$((FAILURES + 1))
    fi
}

# Test 1: Admin user (should be allowed by policy)
check_decision "Test 1: Admin user access" DECISION_ALLOW '{
  "subject_attributes": {"sub": "admin456", "role": "admin", "department": "administration"},
  "resource_attributes": {"name": "test-resource"},
  "action": "read"
}'

# Test 2: Engineering user with matching entitlement
check_decision "Test 2: Engineering user with entitlement" DECISION_ALLOW '{
  "subject_attributes": {"sub": "user123", "role": "developer", "department": "engineering"},
  "resource_attributes": {"name": "engineering-doc", "type": "document"},
  "action": "read"
}'

# Test 3: Regular user without permissions (should be denied)
check_decision "Test 3: Regular user without permissions" DECISION_DENY '{
  "subject_attributes": {"sub": "test-user", "role": "tester", "department": "qa"},
  "resource_attributes": {"name": "secret-resource"},
  "action": "delete"
}'

# Check audit logs
echo -e "\n${YELLOW}Step 4: Check audit logs${NC}"
curl -s -H "Authorization: Bearer ${TOKEN}" \
    "${PAP_URL}/api/v1/audit-logs?action=evaluate&limit=5" | jq '.audit_logs[] | {timestamp, actor, result}'

# Cleanup
echo -e "\n${YELLOW}Step 5: Cleanup${NC}"
echo "Deleting test policy..."
curl -s -X DELETE "${PAP_URL}/api/v1/policies/${POLICY_ID}" \
    -H "Authorization: Bearer ${TOKEN}" > /dev/null

if [ -n "$ENTITLEMENT_ID" ] && [ "$ENTITLEMENT_ID" != "null" ]; then
    echo "Deleting test entitlement..."
    curl -s -X DELETE "${PAP_URL}/api/v1/entitlements/${ENTITLEMENT_ID}" \
        -H "Authorization: Bearer ${TOKEN}" > /dev/null
fi

echo -e "\n${GREEN}=== Test Complete ===${NC}"
echo -e "${YELLOW}Summary:${NC}"
echo "- Created and tested OPA policy for admin access"
echo "- Created and tested entitlement for engineering department"
echo "- Verified policy decision point integration"
echo "- Checked audit logging"
echo "- Cleaned up test resources"

if [ "$FAILURES" -gt 0 ]; then
    echo -e "${RED}${FAILURES} decision check(s) failed${NC}"
    exit 1
fi
