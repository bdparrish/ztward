package key_manager

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"testing"

	"github.com/bdparrish/ztward/go/pkg/security/encryption"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// The client encrypts the DEK to the service key; nothing readable crosses the wire.
func TestRewrapClientDEK_ServiceEncryptedDEK(t *testing.T) {
	server := newTestKeyManagerServerWithFIPS(t, encryption.RSA2048, false)
	server.allowLegacyClientWrap = false
	ctx := context.Background()

	created, err := server.CreateKey(ctx, &CreateKeyRequest{Name: "svc", KeyType: KeyType_KEY_TYPE_RSA_2048, ProviderType: KeyProviderType_KEY_PROVIDER_TYPE_SOFTWARE})
	if err != nil {
		t.Fatalf("CreateKey: %v", err)
	}
	block, _ := pem.Decode([]byte(created.Key.PublicKeyPem))
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse service public key: %v", err)
	}
	servicePub := parsed.(*rsa.PublicKey)

	if err := server.clientKeyStore.RegisterKey(ctx, &Key{
		KeyId: "client-key-1", ClientId: "subject-1", KeyType: KeyType_KEY_TYPE_RSA_2048,
		Status: KeyStatus_KEY_STATUS_ACTIVE, PublicKeyPem: created.Key.PublicKeyPem, CreatedAt: timestamppb.Now(),
	}); err != nil {
		t.Fatalf("register client key: %v", err)
	}

	encrypt := func(plain []byte) []byte {
		out, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, servicePub, plain, nil)
		if err != nil {
			t.Fatalf("encrypt: %v", err)
		}
		return out
	}
	req := func(blob, legacy []byte) *RewrapClientDEKRequest {
		return &RewrapClientDEKRequest{
			Subject: "subject-1", ClientKeyId: "client-key-1", ServiceKeyId: created.Key.KeyId,
			Resource: "doc", ServiceEncryptedDek: blob, ClientWrappedDek: legacy,
		}
	}

	dek := []byte("0123456789abcdef0123456789abcdef")
	resp, err := server.RewrapClientDEK(ctx, req(encrypt(dek), nil))
	if err != nil {
		t.Fatalf("RewrapClientDEK: %v", err)
	}
	provider, _ := server.providerFactory.GetProvider(KeyProviderType_KEY_PROVIDER_TYPE_SOFTWARE)
	got, err := provider.Decrypt(ctx, created.Key.KeyId, resp.ServiceWrappedDek)
	if err != nil || !bytes.Equal(got, dek) {
		t.Fatalf("service-wrapped DEK does not decrypt to the DEK: %v", err)
	}

	for name, blob := range map[string][]byte{
		"not a ciphertext":  bytes.Repeat([]byte{7}, 256),
		"not a DEK length":  encrypt([]byte("short")),
		"raw plaintext DEK": dek,
	} {
		if _, err := server.RewrapClientDEK(ctx, req(blob, nil)); status.Code(err) != codes.InvalidArgument {
			t.Errorf("%s: err = %v, want InvalidArgument", name, err)
		}
	}

	// Every rejection reads the same to the caller.
	_, errA := server.RewrapClientDEK(ctx, req(bytes.Repeat([]byte{7}, 256), nil))
	_, errB := server.RewrapClientDEK(ctx, req(encrypt([]byte("short")), nil))
	if errA == nil || errB == nil || errA.Error() != errB.Error() {
		t.Errorf("rejections differ: %v / %v", errA, errB)
	}
	if _, err := server.RewrapClientDEK(ctx, req(make([]byte, maxServiceEncryptedDEKSize+1), nil)); status.Code(err) != codes.InvalidArgument {
		t.Errorf("oversized blob: err = %v, want InvalidArgument", err)
	}

	// A key that is no longer active must not receive new DEKs.
	stored, err := server.keyStore.GetKey(ctx, created.Key.KeyId)
	if err != nil {
		t.Fatalf("GetKey: %v", err)
	}
	setStatus := func(keyStatus KeyStatus) {
		stored.Status = keyStatus
		if err := server.keyStore.UpdateKey(ctx, stored); err != nil {
			t.Fatalf("UpdateKey: %v", err)
		}
	}
	setStatus(KeyStatus_KEY_STATUS_INACTIVE)
	if _, err := server.RewrapClientDEK(ctx, req(encrypt(dek), nil)); status.Code(err) != codes.InvalidArgument {
		t.Errorf("inactive service key: err = %v, want InvalidArgument", err)
	}
	setStatus(KeyStatus_KEY_STATUS_ACTIVE)

	// The reversible private-key "wrap" is refused unless the server opts in.
	if _, err := server.RewrapClientDEK(ctx, req(nil, dek)); status.Code(err) != codes.FailedPrecondition {
		t.Errorf("legacy client_wrapped_dek: err = %v, want FailedPrecondition", err)
	}
}

func TestEncryptDEKToServiceKey_RoundTripsThroughProvider(t *testing.T) {
	server := newTestKeyManagerServerWithFIPS(t, encryption.RSA2048, false)
	ctx := context.Background()
	provider, _ := server.providerFactory.GetProvider(KeyProviderType_KEY_PROVIDER_TYPE_SOFTWARE)
	dek := []byte("0123456789abcdef0123456789abcdef")
	for _, keyType := range []KeyType{KeyType_KEY_TYPE_RSA_2048, KeyType_KEY_TYPE_ECC_P256} {
		created, err := server.CreateKey(ctx, &CreateKeyRequest{Name: "svc", KeyType: keyType, ProviderType: KeyProviderType_KEY_PROVIDER_TYPE_SOFTWARE})
		if err != nil {
			t.Fatalf("%s: CreateKey: %v", keyType, err)
		}
		blob, err := EncryptDEKToServiceKey(created.Key.PublicKeyPem, created.Key.KeyType.String(), dek)
		if err != nil {
			t.Fatalf("%s: EncryptDEKToServiceKey: %v", keyType, err)
		}
		got, err := provider.Decrypt(ctx, created.Key.KeyId, blob)
		if err != nil || !bytes.Equal(got, dek) {
			t.Errorf("%s: provider could not decrypt the client-encrypted DEK: %v", keyType, err)
		}
	}
	if _, err := EncryptDEKToServiceKey("", "KEY_TYPE_NOPE", dek); err == nil {
		t.Error("unknown key type accepted")
	}
}
