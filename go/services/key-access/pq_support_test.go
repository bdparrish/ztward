package key_access

// No build tag: ML-KEM wrapping must work in both fips and !fips builds.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/pem"
	"testing"

	keyManager "github.com/bdparrish/ztward/go/services/key-manager"
)

// TestEncryptDEK_MLKEM1024_WireFormat parses a client ML-KEM-1024 PEM, wraps a
// DEK through the KAS path, and unwraps it with an independent implementation
// of the documented format:
//
//	KEM ct || nonce || AES-256-GCM(dek, aad = KEM ct), key = HKDF-SHA256(ss, "ztward/ml-kem/dek-wrap/v1")
func TestEncryptDEK_MLKEM1024_WireFormat(t *testing.T) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		t.Fatal(err)
	}
	pemStr := string(pem.EncodeToMemory(&pem.Block{
		Type: "ML-KEM-1024 PUBLIC KEY", Bytes: dk.EncapsulationKey().Bytes(),
	}))

	srv := newTestServer()
	pub, err := srv.parsePublicKeyPEM(pemStr, keyManager.KeyType_KEY_TYPE_ML_KEM_1024)
	if err != nil {
		t.Fatalf("parsePublicKeyPEM: %v", err)
	}
	dek := bytes.Repeat([]byte{7}, 32)
	wrapped, err := srv.encryptDEK(pub, dek)
	if err != nil {
		t.Fatalf("encryptDEK: %v", err)
	}

	kemCT := wrapped[:mlkem.CiphertextSize1024]
	ss, err := dk.Decapsulate(kemCT)
	if err != nil {
		t.Fatal(err)
	}
	key, err := hkdf.Key(sha256.New, ss, nil, "ztward/ml-kem/dek-wrap/v1", 32)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	rest := wrapped[mlkem.CiphertextSize1024:]
	got, err := gcm.Open(nil, rest[:gcm.NonceSize()], rest[gcm.NonceSize():], kemCT)
	if err != nil {
		t.Fatalf("independent unwrap failed: %v", err)
	}
	if !bytes.Equal(got, dek) {
		t.Fatal("unwrapped DEK mismatch")
	}
}

func TestParsePQPublicKey_RejectsKyber(t *testing.T) {
	for _, kt := range []keyManager.KeyType{
		keyManager.KeyType_KEY_TYPE_KYBER_512,
		keyManager.KeyType_KEY_TYPE_KYBER_768,
		keyManager.KeyType_KEY_TYPE_KYBER_1024,
	} {
		if _, ok, err := parsePQPublicKey([]byte("x"), kt); !ok || err == nil {
			t.Errorf("parsePQPublicKey(%v): ok=%v err=%v, want rejection", kt, ok, err)
		}
	}
	if _, ok, _ := parsePQPublicKey(nil, keyManager.KeyType_KEY_TYPE_RSA_2048); ok {
		t.Error("parsePQPublicKey claimed an RSA key")
	}
}
