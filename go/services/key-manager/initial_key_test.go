package key_manager

import (
	"context"
	"errors"
	"testing"

	"github.com/bdparrish/ztward/go/config"
	"github.com/bdparrish/ztward/go/pkg/security/encryption"
)

func countKeysOfType(t *testing.T, srv *Server, kt KeyType) int {
	t.Helper()
	keys, err := srv.keyStore.ListKeys(context.Background(), map[string]interface{}{})
	if err != nil {
		t.Fatalf("ListKeys: %v", err)
	}
	n := 0
	for _, k := range keys {
		if k.KeyType == kt {
			n++
		}
	}
	return n
}

// Issue #7: restarts must not mint another initial key.
func TestCreateInitialKey_IdempotentAcrossRestarts(t *testing.T) {
	srv := newTestKeyManagerServer(t, encryption.RSA2048)
	for i := 0; i < 3; i++ { // three "startups"
		srv.createInitialKey(&config.Config{}, KeyType_KEY_TYPE_RSA_3072)
	}
	if n := countKeysOfType(t, srv, KeyType_KEY_TYPE_RSA_3072); n != 1 {
		t.Fatalf("got %d RSA-3072 keys after 3 startups, want 1", n)
	}
}

// Changing the configured algorithm still yields one key of the new type.
func TestCreateInitialKey_CreatesForNewDefaultType(t *testing.T) {
	srv := newTestKeyManagerServer(t, encryption.RSA2048)
	srv.createInitialKey(&config.Config{}, KeyType_KEY_TYPE_RSA_3072)
	srv.createInitialKey(&config.Config{}, KeyType_KEY_TYPE_ECC_P256)
	srv.createInitialKey(&config.Config{}, KeyType_KEY_TYPE_ECC_P256)
	if n := countKeysOfType(t, srv, KeyType_KEY_TYPE_ECC_P256); n != 1 {
		t.Fatalf("got %d ECC-P256 keys, want 1", n)
	}
}

// An inactive key of the default type does not count: a usable key is created.
func TestCreateInitialKey_IgnoresInactiveKeys(t *testing.T) {
	srv := newTestKeyManagerServer(t, encryption.RSA2048)
	srv.createInitialKey(&config.Config{}, KeyType_KEY_TYPE_RSA_3072)
	keys, _ := srv.keyStore.ListKeys(context.Background(), map[string]interface{}{})
	for _, k := range keys {
		k.Status = KeyStatus_KEY_STATUS_REVOKED
		if err := srv.keyStore.UpdateKey(context.Background(), k); err != nil {
			t.Fatalf("UpdateKey: %v", err)
		}
	}
	srv.createInitialKey(&config.Config{}, KeyType_KEY_TYPE_RSA_3072)
	if n := countKeysOfType(t, srv, KeyType_KEY_TYPE_RSA_3072); n != 2 {
		t.Fatalf("got %d RSA-3072 keys, want 2 (revoked + new active)", n)
	}
}

type listFailingKeyStore struct{ *InMemoryKeyStore }

func (listFailingKeyStore) ListKeys(context.Context, map[string]interface{}) ([]*Key, error) {
	return nil, errors.New("db unavailable")
}

// A failed existence check must not be treated as "no keys".
func TestCreateInitialKey_SkipsOnStoreError(t *testing.T) {
	srv := newTestKeyManagerServer(t, encryption.RSA2048)
	mem := srv.keyStore.(*InMemoryKeyStore)
	srv.keyStore = listFailingKeyStore{mem}

	srv.createInitialKey(&config.Config{}, KeyType_KEY_TYPE_RSA_3072)

	srv.keyStore = mem
	if n := countKeysOfType(t, srv, KeyType_KEY_TYPE_RSA_3072); n != 0 {
		t.Fatalf("created %d keys despite store error, want 0", n)
	}
}
