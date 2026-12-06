// Key Access Service Client Example
//
// This client demonstrates how to interact with the Key Access Service,
// which provides DEK (Data Encryption Key) wrapping and unwrapping with ABAC.
//
// Authentication:
// The service requires a real OIDC access token in the Authorization header;
// there are no mock tokens. Obtain one from Keycloak (for example with
// `ztdf-client login`) and pass it with -token.
//
// Usage:
//
//	go run main.go -addr=localhost:50053 -token="$TOKEN"
//	go run main.go -addr=localhost:50053 -token="$ADMIN_TOKEN" -admin
package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	keyAccess "github.com/bdparrish/ztward/go/services/key-access"
	keyManager "github.com/bdparrish/ztward/go/services/key-manager"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
)

var (
	addr         = flag.String("addr", "localhost:50053", "the address to connect to")
	token        = flag.String("token", "", "OIDC access token issued by Keycloak (required)")
	runAdmin     = flag.Bool("admin", false, "also run the admin example (the token must belong to an admin user)")
	clientKeyID  = flag.String("client-key-id", "", "client key ID registered with the key manager")
	clientKeyPEM = flag.String("client-key-file", "", "path to the client's RSA private key PEM file")
	policyB64    = flag.String("policy", "", "base64-encoded ZTDF policy (optional)")
)

func main() {
	flag.Parse()

	if *clientKeyID == "" || *clientKeyPEM == "" {
		log.Fatalf("client-key-id and client-key-file must be provided")
	}

	// Loaded only to fail early on a bad key file; wrapping no longer uses it.
	_, err := loadRSAPrivateKey(*clientKeyPEM)
	if err != nil {
		log.Fatalf("failed to load client private key: %v", err)
	}

	// Set up a connection to the server
	conn, err := grpc.NewClient(*addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		log.Fatalf("did not connect: %v", err)
	}
	defer conn.Close()

	// Create client
	client := keyAccess.NewKeyAccessServiceClient(conn)

	// Set up context with timeout and authentication token
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Add JWT token to context metadata
	ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+*token)
	log.Printf("Using authentication token: %s", *token)

	// Example 1: Test WrapDEK
	log.Println("=== Testing WrapDEK ===")

	// Generate a mock DEK (32 bytes for AES-256)
	mockDEK := make([]byte, 32)
	_, err = rand.Read(mockDEK)
	if err != nil {
		log.Fatalf("Failed to generate mock DEK: %v", err)
	}

	// Encrypt the DEK to the service key, so only key-manager can read it.
	wrappingKey, err := client.GetWrappingKey(ctx, &keyAccess.GetWrappingKeyRequest{})
	if err != nil {
		log.Fatalf("failed to get the service wrapping key: %v", err)
	}
	encryptedDEK, err := keyManager.EncryptDEKToServiceKey(wrappingKey.PublicKeyPem, wrappingKey.KeyType, mockDEK)
	if err != nil {
		log.Fatalf("failed to encrypt DEK to the service key: %v", err)
	}

	wrapReq := &keyAccess.WrapDEKRequest{
		Resource:     "test-resource",
		EncryptedDek: encryptedDEK,
		KeyId:        wrappingKey.KeyId,
		Action:       "wrap_dek",
		ClientKeyId:  *clientKeyID,
		Policy:       *policyB64,
		Context: map[string]string{
			"department":  "engineering",
			"environment": "development",
		},
	}

	wrapResp, err := client.WrapDEK(ctx, wrapReq)
	if err != nil {
		log.Fatalf("WrapDEK failed: %v", err)
	}

	log.Printf("Wrap Access Granted: %t", wrapResp.AccessGranted)
	log.Printf("Wrap Access Reason: %s", wrapResp.AccessReason)
	log.Printf("Applied Rules: %v", wrapResp.AppliedRules)
	log.Printf("Key ID Used: %s", wrapResp.KeyId)

	if wrapResp.AccessGranted {
		log.Printf("Wrapped DEK length: %d bytes", len(wrapResp.WrappedDek))
	}

	// Example 2: Test UnwrapDEK (only if wrap succeeded)
	if wrapResp.AccessGranted && len(wrapResp.WrappedDek) > 0 {
		log.Println("=== Testing UnwrapDEK ===")

		unwrapReq := &keyAccess.UnwrapDEKRequest{
			Resource:   "test-resource",
			WrappedDek: wrapResp.WrappedDek,
			KeyId:      wrapResp.KeyId,
			Policy:     *policyB64,
			Action:     "unwrap_dek",
			Context: map[string]string{
				"department":  "engineering",
				"environment": "development",
			},
		}

		unwrapResp, err := client.UnwrapDEK(ctx, unwrapReq)
		if err != nil {
			log.Fatalf("UnwrapDEK failed: %v", err)
		}

		log.Printf("Unwrap Access Granted: %t", unwrapResp.AccessGranted)
		log.Printf("Unwrap Access Reason: %s", unwrapResp.AccessReason)
		log.Printf("Applied Rules: %v", unwrapResp.AppliedRules)

		if unwrapResp.AccessGranted {
			log.Printf("DEK for Subject length: %d bytes", len(unwrapResp.DekForSubject))
		}
	}

	// Example 3: Test with unauthorized resource
	log.Println("=== Testing WrapDEK with Unauthorized Resource ===")

	unauthorizedReq := &keyAccess.WrapDEKRequest{
		Resource:     "secret-resource",
		EncryptedDek: encryptedDEK,
		KeyId:        wrappingKey.KeyId,
		Action:       "wrap_dek",
		ClientKeyId:  *clientKeyID,
		Policy:       *policyB64,
		Context: map[string]string{
			"department": "unknown",
		},
	}

	unauthorizedResp, err := client.WrapDEK(ctx, unauthorizedReq)
	if err != nil {
		log.Fatalf("Unauthorized WrapDEK failed: %v", err)
	}

	log.Printf("Unauthorized Access Granted: %t", unauthorizedResp.AccessGranted)
	log.Printf("Unauthorized Access Reason: %s", unauthorizedResp.AccessReason)

	// Example 4: Test with admin user (requires the -admin flag and an admin's token)
	log.Println("=== Admin User Testing ===")
	if *runAdmin {
		log.Println("Running admin example")

		adminWrapReq := &keyAccess.WrapDEKRequest{
			Resource:     "admin-resource",
			EncryptedDek: encryptedDEK,
			KeyId:        wrappingKey.KeyId,
			Action:       "wrap_dek",
			ClientKeyId:  *clientKeyID,
			Policy:       *policyB64,
			Context: map[string]string{
				"role":        "admin",
				"environment": "production",
			},
		}

		adminWrapResp, err := client.WrapDEK(ctx, adminWrapReq)
		if err != nil {
			log.Fatalf("Admin WrapDEK failed: %v", err)
		}

		log.Printf("Admin Wrap Access Granted: %t", adminWrapResp.AccessGranted)
		log.Printf("Admin Wrap Access Reason: %s", adminWrapResp.AccessReason)
		log.Printf("Admin Applied Rules: %v", adminWrapResp.AppliedRules)
	} else {
		log.Println("Skipping admin tests (pass -admin with an admin user's token to run them)")
	}

	log.Println("=== Key Access Client Example Completed Successfully ===")
	log.Println("NOTE: To test different users, pass each user's Keycloak access token with -token")
}

func loadRSAPrivateKey(path string) (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM file")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	rsaKey, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("parsed PKCS#8 key is %T, want *rsa.PrivateKey", parsed)
	}
	return rsaKey, nil
}
