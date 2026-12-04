//go:build !fips

package key_manager

// Round-3 Kyber is decrypt-only in production code. These fixtures create
// "legacy" Kyber keys and Kyber-wrapped DEKs so the decrypt path stays tested.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	"testing"
	"time"

	"github.com/cloudflare/circl/kem/kyber/kyber1024"
	"github.com/cloudflare/circl/kem/kyber/kyber512"
	"github.com/cloudflare/circl/kem/kyber/kyber768"
)

// legacyKyberKeyPair builds a KeyPair the way the pre-ML-KEM provider did.
func legacyKyberKeyPair(t *testing.T, s *SoftwareKeyProvider, keyType KeyType, keyID string) *KeyPair {
	t.Helper()
	pub, priv, err := s.generateKyberKeyPair(keyType)
	if err != nil {
		t.Fatalf("generateKyberKeyPair(%v): %v", keyType, err)
	}
	pemValue, err := s.publicKeyToPEM(pub)
	if err != nil {
		t.Fatalf("publicKeyToPEM: %v", err)
	}
	return &KeyPair{
		KeyID:        keyID,
		KeyType:      keyType,
		ProviderType: s.GetProviderType(),
		PublicKey:    pub,
		PrivateKey:   priv,
		PublicKeyPEM: pemValue,
		CreatedAt:    time.Now(),
		Metadata:     map[string]string{},
	}
}

func (s *SoftwareKeyProvider) generateKyberKeyPair(keyType KeyType) (any, any, error) {
	switch keyType {
	case KeyType_KEY_TYPE_KYBER_512:
		pub, priv, err := kyber512.GenerateKeyPair(rand.Reader)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to generate KYBER-512 key: %w", err)
		}
		return pub, priv, nil
	case KeyType_KEY_TYPE_KYBER_768:
		pub, priv, err := kyber768.GenerateKeyPair(rand.Reader)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to generate KYBER-768 key: %w", err)
		}
		return pub, priv, nil
	case KeyType_KEY_TYPE_KYBER_1024:
		pub, priv, err := kyber1024.GenerateKeyPair(rand.Reader)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to generate KYBER-1024 key: %w", err)
		}
		return pub, priv, nil
	default:
		return nil, nil, fmt.Errorf("unsupported Kyber key type: %v", keyType)
	}
}

func (s *SoftwareKeyProvider) encryptWithKyber(publicKey any, plaintext []byte) ([]byte, bool, error) {
	switch key := publicKey.(type) {
	case *kyber512.PublicKey:
		ciphertext, sharedSecret, err := kyber512.Scheme().Encapsulate(key)
		if err != nil {
			return nil, true, fmt.Errorf("KYBER-512 encapsulation failed: %w", err)
		}
		encrypted, err := s.encryptDEKWithSharedSecret(plaintext, sharedSecret, ciphertext)
		return encrypted, true, err
	case *kyber768.PublicKey:
		ciphertext, sharedSecret, err := kyber768.Scheme().Encapsulate(key)
		if err != nil {
			return nil, true, fmt.Errorf("KYBER-768 encapsulation failed: %w", err)
		}
		encrypted, err := s.encryptDEKWithSharedSecret(plaintext, sharedSecret, ciphertext)
		return encrypted, true, err
	case *kyber1024.PublicKey:
		ciphertext, sharedSecret, err := kyber1024.Scheme().Encapsulate(key)
		if err != nil {
			return nil, true, fmt.Errorf("KYBER-1024 encapsulation failed: %w", err)
		}
		encrypted, err := s.encryptDEKWithSharedSecret(plaintext, sharedSecret, ciphertext)
		return encrypted, true, err
	default:
		return nil, false, nil
	}
}

// The legacy Kyber wrap: raw shared secret as the AES key, no AAD. Test-only.
// encryptDEKWithSharedSecret encrypts a DEK using a KEM shared secret
func (s *SoftwareKeyProvider) encryptDEKWithSharedSecret(dek, sharedSecret, kemCiphertext []byte) ([]byte, error) {
	if len(sharedSecret) < 32 {
		return nil, fmt.Errorf("shared secret too short for AES-256 key derivation")
	}

	block, err := aes.NewCipher(sharedSecret[:32])
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("failed to generate nonce: %w", err)
	}

	encryptedDEK := gcm.Seal(nonce, nonce, dek, nil)

	return append(kemCiphertext, encryptedDEK...), nil
}

// Regression: legacy Kyber keys stored in Postgres must load so their DEKs decrypt.
func TestParsePublicKeyFromPEM_LegacyKyber(t *testing.T) {
	s := NewSoftwareKeyProvider(nil)
	for _, kt := range []KeyType{KeyType_KEY_TYPE_KYBER_512, KeyType_KEY_TYPE_KYBER_768, KeyType_KEY_TYPE_KYBER_1024} {
		kp := legacyKyberKeyPair(t, s, kt, "k")
		if _, err := parsePublicKeyFromPEM(kp.PublicKeyPEM, kt); err != nil {
			t.Fatalf("parsePublicKeyFromPEM(%v): %v", kt, err)
		}
	}
}
