package key_manager

// No build tag: ML-KEM must work in both fips and !fips builds.

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"testing"

	"github.com/bdparrish/ztward/go/pkg/security/encryption"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// FIPS 203 keyGen known-answer test. Vectors from NIST ACVP-Server
// gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json
// (tcId 26 = ML-KEM-768, tcId 51 = ML-KEM-1024). The private key is stored as
// the d||z seed, so checking seed -> encapsulation key also checks our storage form.
func TestMLKEM_KeyGenKAT(t *testing.T) {
	tests := []struct {
		keyType     KeyType
		d, z        string
		ekSHA256Hex string // SHA-256 of the expected ek in the vector file
	}{
		{
			keyType:     KeyType_KEY_TYPE_ML_KEM_768,
			d:           "662F991D44C84D2580DD89393968EC2DDD33B905195C3596EC5293CD714F78CB",
			z:           "C843F5583D31B7593C28859DA3A127764D124352B6A7CC5B87D74FFC22894E05",
			ekSHA256Hex: "1d36fae0368a910719b0a7f18524d0c4d4bad9f531a6b83d1b61ad2c37e1b165",
		},
		{
			keyType:     KeyType_KEY_TYPE_ML_KEM_1024,
			d:           "7C8871D318C2C067887104C7E51C86D10F91CE1EBBFDC1C05584468E878D1114",
			z:           "EF0634E59C78932B723A17FD4053A08B61CEAA9ABEF3B2B16E0D4BABEE33A2A0",
			ekSHA256Hex: "0dd1df69dfe2385da4c63d10126fac981f52e36658bdc95e1c718c6a34294fc7",
		},
	}
	for _, tt := range tests {
		t.Run(tt.keyType.String(), func(t *testing.T) {
			seed, err := hex.DecodeString(tt.d + tt.z)
			if err != nil {
				t.Fatal(err)
			}
			dk, err := deserializeMLKEMPrivateKey(seed, tt.keyType)
			if err != nil {
				t.Fatalf("deserializeMLKEMPrivateKey: %v", err)
			}
			var ek []byte
			switch k := dk.(type) {
			case *mlkem.DecapsulationKey768:
				ek = k.EncapsulationKey().Bytes()
			case *mlkem.DecapsulationKey1024:
				ek = k.EncapsulationKey().Bytes()
			}
			sum := sha256.Sum256(ek)
			if got := hex.EncodeToString(sum[:]); got != tt.ekSHA256Hex {
				t.Fatalf("ek sha256 = %s, want %s", got, tt.ekSHA256Hex)
			}
		})
	}
}

func TestMLKEM_ProviderRoundTrip(t *testing.T) {
	for _, kt := range []KeyType{KeyType_KEY_TYPE_ML_KEM_768, KeyType_KEY_TYPE_ML_KEM_1024} {
		t.Run(kt.String(), func(t *testing.T) {
			ctx := context.Background()
			keyStore := NewInMemoryKeyStore()
			provider := NewSoftwareKeyProvider(nil)
			provider.SetKeyStore(keyStore)

			kp, err := provider.GenerateKeyPair(ctx, kt, "mlkem-"+kt.String(), nil)
			if err != nil {
				t.Fatalf("GenerateKeyPair: %v", err)
			}
			if err := keyStore.StoreKeyPair(ctx, kp); err != nil {
				t.Fatalf("StoreKeyPair: %v", err)
			}

			dek := bytes.Repeat([]byte{0x42}, 32)
			wrapped, err := provider.Encrypt(ctx, kp.KeyID, dek)
			if err != nil {
				t.Fatalf("Encrypt: %v", err)
			}
			got, err := provider.Decrypt(ctx, kp.KeyID, wrapped)
			if err != nil {
				t.Fatalf("Decrypt: %v", err)
			}
			if !bytes.Equal(got, dek) {
				t.Fatalf("round trip mismatch")
			}

			// Any flipped byte (KEM ciphertext, nonce or tag) must fail.
			for _, i := range []int{0, len(wrapped) - 1} {
				bad := bytes.Clone(wrapped)
				bad[i] ^= 1
				if _, err := provider.Decrypt(ctx, kp.KeyID, bad); err == nil {
					t.Fatalf("Decrypt accepted ciphertext tampered at byte %d", i)
				}
			}
			if _, err := provider.Decrypt(ctx, kp.KeyID, wrapped[:10]); err == nil {
				t.Fatal("Decrypt accepted truncated ciphertext")
			}
		})
	}
}

// Keys must survive persistence: private seed bytes, private PEM, public PEM.
func TestMLKEM_KeyPersistence(t *testing.T) {
	for _, kt := range []KeyType{KeyType_KEY_TYPE_ML_KEM_768, KeyType_KEY_TYPE_ML_KEM_1024} {
		t.Run(kt.String(), func(t *testing.T) {
			pub, priv, err := generateMLKEMKeyPair(kt)
			if err != nil {
				t.Fatal(err)
			}

			seed, err := serializePrivateKey(priv, kt)
			if err != nil {
				t.Fatalf("serializePrivateKey: %v", err)
			}
			if len(seed) != mlkem.SeedSize {
				t.Fatalf("stored private key is %d bytes, want %d-byte seed", len(seed), mlkem.SeedSize)
			}
			restored, err := deserializePrivateKey(seed, kt)
			if err != nil {
				t.Fatalf("deserializePrivateKey: %v", err)
			}

			pemValue, gotType, ok := mlkemPublicKeyToPEM(pub)
			if !ok || gotType != kt {
				t.Fatalf("mlkemPublicKeyToPEM = %v %v", gotType, ok)
			}
			if inferred, err := inferKeyTypeFromPEM(pemValue); err != nil || inferred != kt {
				t.Fatalf("inferKeyTypeFromPEM = %v, %v", inferred, err)
			}
			block, _ := pem.Decode([]byte(pemValue))
			parsedPub, ok, err := ParseMLKEMPublicKey(block.Bytes, kt)
			if !ok || err != nil {
				t.Fatalf("ParseMLKEMPublicKey: ok=%v err=%v", ok, err)
			}

			// Wrap to the parsed public key, unwrap with the restored private key.
			dek := []byte("0123456789abcdef0123456789abcdef")
			wrapped, _, err := WrapDEKWithMLKEM(parsedPub, dek)
			if err != nil {
				t.Fatal(err)
			}
			got, ok, err := unwrapDEKWithMLKEM(restored, wrapped)
			if !ok || err != nil || !bytes.Equal(got, dek) {
				t.Fatalf("unwrap after persistence: ok=%v err=%v", ok, err)
			}

			privPEM, err := ConvertPrivateKeyToPEM(priv, kt)
			if err != nil {
				t.Fatalf("ConvertPrivateKeyToPEM: %v", err)
			}
			if b, _ := pem.Decode([]byte(privPEM)); b == nil || !bytes.Equal(b.Bytes, seed) {
				t.Fatal("private PEM does not carry the seed")
			}
		})
	}
}

func TestMLKEM_ParseRejectsWrongSize(t *testing.T) {
	if _, ok, err := ParseMLKEMPublicKey(make([]byte, 10), KeyType_KEY_TYPE_ML_KEM_1024); !ok || err == nil {
		t.Fatalf("ParseMLKEMPublicKey(short) ok=%v err=%v, want error", ok, err)
	}
	if _, ok, _ := ParseMLKEMPublicKey(nil, KeyType_KEY_TYPE_RSA_2048); ok {
		t.Fatal("ParseMLKEMPublicKey claimed a non-ML-KEM key type")
	}
}

func TestCreateKey_RejectsKyber(t *testing.T) {
	s := &Server{}
	for _, kt := range []KeyType{KeyType_KEY_TYPE_KYBER_512, KeyType_KEY_TYPE_KYBER_768, KeyType_KEY_TYPE_KYBER_1024} {
		err := s.validateCreateKeyRequest(&CreateKeyRequest{
			Name: "k", KeyType: kt, ProviderType: KeyProviderType_KEY_PROVIDER_TYPE_SOFTWARE,
		})
		if !errors.Is(err, errKyberDecryptOnly) {
			t.Errorf("validateCreateKeyRequest(%v) = %v, want errKyberDecryptOnly", kt, err)
		}
	}
	if err := s.validateCreateKeyRequest(&CreateKeyRequest{
		Name: "k", KeyType: KeyType_KEY_TYPE_ML_KEM_1024, ProviderType: KeyProviderType_KEY_PROVIDER_TYPE_SOFTWARE,
	}); err != nil {
		t.Errorf("validateCreateKeyRequest(ML-KEM-1024) = %v", err)
	}
}

func TestMLKEM_FIPSAllowed(t *testing.T) {
	for _, kt := range []KeyType{KeyType_KEY_TYPE_ML_KEM_768, KeyType_KEY_TYPE_ML_KEM_1024} {
		if !isFIPSKeyTypeAllowed(kt) || !isFIPSClientKeyTypeAllowed(kt) {
			t.Errorf("%v should be allowed in FIPS mode", kt)
		}
	}
}

// End to end in FIPS mode: ML-KEM-1024 service key (also the configured default)
// unwraps a DEK and re-wraps it for an ML-KEM-1024 client key.
func TestUnwrapDEK_FIPSDeliversDEKToMLKEMClientKey(t *testing.T) {
	ctx := context.Background()
	srv := newTestKeyManagerServerWithFIPS(t, encryption.MLKEM1024, true)

	created, err := srv.CreateKey(ctx, &CreateKeyRequest{
		Name:         "pq-service-key",
		KeyType:      KeyType_KEY_TYPE_ML_KEM_1024,
		ProviderType: KeyProviderType_KEY_PROVIDER_TYPE_SOFTWARE,
	})
	if err != nil {
		t.Fatalf("CreateKey: %v", err)
	}
	provider, _ := srv.providerFactory.GetProvider(KeyProviderType_KEY_PROVIDER_TYPE_SOFTWARE)
	dek := []byte("test-dek-32-bytes-padding-xyz123")
	encryptedDEK, err := provider.Encrypt(ctx, created.Key.KeyId, dek)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	clientPub, clientPriv, err := generateMLKEMKeyPair(KeyType_KEY_TYPE_ML_KEM_1024)
	if err != nil {
		t.Fatal(err)
	}
	pemStr, _, _ := mlkemPublicKeyToPEM(clientPub)
	if err := srv.clientKeyStore.RegisterKey(ctx, &Key{
		KeyId: "pq-client-key", ClientId: "alice", PublicKeyPem: pemStr,
		KeyType: KeyType_KEY_TYPE_ML_KEM_1024, Status: KeyStatus_KEY_STATUS_ACTIVE,
		CreatedAt: timestamppb.Now(), Metadata: map[string]string{},
	}); err != nil {
		t.Fatalf("RegisterKey: %v", err)
	}

	resp, err := srv.dekService.UnwrapDEK(ctx, &UnwrapDEKRequest{
		Subject: "alice", Resource: "r1", KeyId: created.Key.KeyId,
		ClientKeyId: "pq-client-key", EncryptedDek: encryptedDEK,
		Policy: testPolicy, PolicyBinding: testPolicyBinding(dek),
	})
	if err != nil || !resp.AccessGranted {
		t.Fatalf("UnwrapDEK for ML-KEM client in FIPS mode: %v %s", err, resp.GetAccessReason())
	}
	got, _, err := unwrapDEKWithMLKEM(clientPriv, resp.EncryptedDekForSubject)
	if err != nil || !bytes.Equal(got, dek) {
		t.Fatalf("client could not recover the DEK: %v", err)
	}
}

// Regression: PostgresKeyStore.GetKeyPair parses stored public keys with
// parsePublicKeyFromPEM, which used to accept only PKIX (found by the Docker smoke test).
func TestParsePublicKeyFromPEM_MLKEM(t *testing.T) {
	for _, kt := range []KeyType{KeyType_KEY_TYPE_ML_KEM_768, KeyType_KEY_TYPE_ML_KEM_1024} {
		pub, _, err := generateMLKEMKeyPair(kt)
		if err != nil {
			t.Fatal(err)
		}
		pemValue, _, _ := mlkemPublicKeyToPEM(pub)
		got, err := parsePublicKeyFromPEM(pemValue, kt)
		if err != nil {
			t.Fatalf("parsePublicKeyFromPEM(%v): %v", kt, err)
		}
		if _, ok, err := WrapDEKWithMLKEM(got, []byte("dek")); !ok || err != nil {
			t.Fatalf("parsed %v key is not usable: ok=%v err=%v", kt, ok, err)
		}
	}
}
