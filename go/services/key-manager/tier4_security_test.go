package key_manager

import (
	"context"
	"strings"
	"testing"

	"github.com/bdparrish/ztward/go/pkg/security/encryption"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestCreateKey_RejectsProviderSettingsFromCaller(t *testing.T) {
	server := newTestKeyManagerServerWithFIPS(t, encryption.RSA2048, false)
	for _, key := range []string{"piv_tool_path", "ykman_path", "pkcs11_library", "reader_backend", "fips_enabled"} {
		_, err := server.CreateKey(context.Background(), &CreateKeyRequest{
			Name:           "k",
			KeyType:        KeyType_KEY_TYPE_RSA_2048,
			ProviderType:   KeyProviderType_KEY_PROVIDER_TYPE_SMART_CARD,
			ProviderConfig: map[string]string{key: "/tmp/evil"},
		})
		if status.Code(err) != codes.InvalidArgument || !strings.Contains(err.Error(), key) {
			t.Errorf("provider_config[%q]: err = %v, want InvalidArgument naming the key", key, err)
		}
	}
}

func TestCreateKey_RequestCannotConfigureSharedProvider(t *testing.T) {
	server := newTestKeyManagerServerWithFIPS(t, encryption.RSA2048, false)
	ctx := context.Background()
	req := func(cfg map[string]string) *CreateKeyRequest {
		return &CreateKeyRequest{Name: "k", KeyType: KeyType_KEY_TYPE_RSA_2048, ProviderType: KeyProviderType_KEY_PROVIDER_TYPE_SMART_CARD, ProviderConfig: cfg}
	}
	for _, cfg := range []map[string]string{{"pin": "1234"}, {"device_id": "mock-device-1"}, {"slot": "9d; rm -rf /"}} {
		if _, err := server.CreateKey(ctx, req(cfg)); status.Code(err) != codes.InvalidArgument {
			t.Errorf("provider_config %v: err = %v, want InvalidArgument", cfg, err)
		}
	}
	// A valid slot is a per-key option: it must not unlock or re-point the
	// provider, which the server has not configured here.
	if _, err := server.CreateKey(ctx, req(map[string]string{"slot": "9d"})); err == nil {
		t.Error("CreateKey succeeded on a smart card provider the server never configured")
	}
	provider, err := server.providerFactory.GetProvider(KeyProviderType_KEY_PROVIDER_TYPE_SMART_CARD)
	if err != nil {
		t.Fatal(err)
	}
	if isYubiKeyCardReader(provider.(*SmartCardKeyProvider).cardReader) {
		t.Fatal("a request's slot switched the shared provider to the hardware reader")
	}
}

func TestConfigureProviders(t *testing.T) {
	factory := NewDefaultProviderFactory(encryption.RSA2048)
	if err := configureProviders(factory, map[string]map[string]string{"smart_card": {"device_id": "mock-device-1", "pin": "1234"}}); err != nil {
		t.Fatalf("configureProviders: %v", err)
	}
	provider, _ := factory.GetProvider(KeyProviderType_KEY_PROVIDER_TYPE_SMART_CARD)
	if !provider.IsAvailable() {
		t.Error("smart card provider not available after server-side configuration")
	}
	if err := configureProviders(factory, map[string]map[string]string{"floppy": {}}); err == nil {
		t.Error("unknown provider name accepted")
	}
}

func TestRegisterClientKey_PlainEnvelopeFlagNeedsServerOptIn(t *testing.T) {
	meta := map[string]string{"client_key_provider": "yubikey", "yubikey_touch_required": "true"}
	if err := checkClientKeyMetadata(meta, false); err == nil {
		t.Error("touch-required YubiKey registration accepted without the server opt-in")
	}
	if err := checkClientKeyMetadata(meta, true); err != nil {
		t.Errorf("with the opt-in: %v", err)
	}
	if err := checkClientKeyMetadata(map[string]string{"client_key_provider": "yubikey", "yubikey_touch_required": "false"}, false); err != nil {
		t.Errorf("ordinary YubiKey registration rejected: %v", err)
	}
}

func TestListClientKeys_BadPageDoesNotPanic(t *testing.T) {
	server := newTestKeyManagerServerWithFIPS(t, encryption.RSA2048, false)
	ctx := context.Background()
	for _, req := range []*ListClientKeysRequest{
		{ClientId: "c", PageToken: "-1"},
		{ClientId: "c", PageSize: -5},
	} {
		if _, err := server.ListClientKeys(ctx, req); err != nil {
			t.Logf("ListClientKeys(%v) returned %v", req, err)
		}
	}
	for _, req := range []*ListClientsRequest{{PageToken: "-1"}, {PageSize: -5}} {
		if _, err := server.ListClients(ctx, req); err != nil {
			t.Logf("ListClients(%v) returned %v", req, err)
		}
	}
}

func TestYubiKeyPlainEnvelope_OffByDefault(t *testing.T) {
	key := &Key{Metadata: map[string]string{"client_key_provider": "yubikey", "yubikey_touch_required": "true"}}
	d := &DEKUnwrappingService{}
	if _, _, err := d.encryptDEKForSubject(key, nil, []byte("0123456789abcdef0123456789abcdef"), "user"); err == nil {
		t.Fatal("DEK was released in a plain envelope without key_manager.allow_plain_client_envelope")
	}
	d.allowPlainEnvelope = true
	if out, _, err := d.encryptDEKForSubject(key, nil, []byte("0123456789abcdef0123456789abcdef"), "user"); err != nil || !strings.Contains(string(out), yubiKeyPlainDEKEnvelopeVersion) {
		t.Fatalf("with the opt-in: out=%s err=%v", out, err)
	}
}
