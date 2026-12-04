package key_manager

// FIPS 203 ML-KEM support built on the standard library's crypto/mlkem, which
// is part of the Go Cryptographic Module. It is therefore available in both
// fips and !fips builds and carries no build tag.
//
// Wrapped DEK layout:
//
//	KEM ciphertext || nonce(12) || AES-256-GCM(DEK, aad = KEM ciphertext)
//
// The AES key is HKDF-SHA256(shared secret, info = mlkemWrapInfo). The raw
// shared secret is never used as a key. The label separates this use from
// other uses of the key, and the AAD binds the sealed DEK to its encapsulation.

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/pem"
	"errors"
	"fmt"
)

const mlkemWrapInfo = "ztward/ml-kem/dek-wrap/v1"

// errKyberDecryptOnly is returned when anything would create a new round-3
// Kyber key or wrap new data to one. Existing Kyber-wrapped DEKs still decrypt.
var errKyberDecryptOnly = errors.New(
	"round-3 Kyber is deprecated and decrypt-only: use KEY_TYPE_ML_KEM_1024 (CNSA 2.0) or KEY_TYPE_ML_KEM_768")

func isMLKEMKeyType(kt KeyType) bool {
	return kt == KeyType_KEY_TYPE_ML_KEM_768 || kt == KeyType_KEY_TYPE_ML_KEM_1024
}

func mlkemName(kt KeyType) string {
	if kt == KeyType_KEY_TYPE_ML_KEM_768 {
		return "ML-KEM-768"
	}
	return "ML-KEM-1024"
}

func generateMLKEMKeyPair(kt KeyType) (pub, priv any, err error) {
	switch kt {
	case KeyType_KEY_TYPE_ML_KEM_768:
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, nil, fmt.Errorf("failed to generate ML-KEM-768 key: %w", err)
		}
		return dk.EncapsulationKey(), dk, nil
	case KeyType_KEY_TYPE_ML_KEM_1024:
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, nil, fmt.Errorf("failed to generate ML-KEM-1024 key: %w", err)
		}
		return dk.EncapsulationKey(), dk, nil
	default:
		return nil, nil, fmt.Errorf("unsupported ML-KEM key type: %v", kt)
	}
}

// mlkemPublicKeyToPEM encodes an ML-KEM encapsulation key. ok is false for
// any other key type.
func mlkemPublicKeyToPEM(pub any) (pemValue string, kt KeyType, ok bool) {
	var raw []byte
	switch k := pub.(type) {
	case *mlkem.EncapsulationKey768:
		kt, raw = KeyType_KEY_TYPE_ML_KEM_768, k.Bytes()
	case *mlkem.EncapsulationKey1024:
		kt, raw = KeyType_KEY_TYPE_ML_KEM_1024, k.Bytes()
	default:
		return "", KeyType_KEY_TYPE_UNSPECIFIED, false
	}
	block := &pem.Block{Type: mlkemName(kt) + " PUBLIC KEY", Bytes: raw}
	return string(pem.EncodeToMemory(block)), kt, true
}

// mlkemKeyTypeFromPEMLabel maps an ML-KEM PEM block type to its key type.
func mlkemKeyTypeFromPEMLabel(label string) (KeyType, bool) {
	switch label {
	case "ML-KEM-768 PUBLIC KEY":
		return KeyType_KEY_TYPE_ML_KEM_768, true
	case "ML-KEM-1024 PUBLIC KEY":
		return KeyType_KEY_TYPE_ML_KEM_1024, true
	default:
		return KeyType_KEY_TYPE_UNSPECIFIED, false
	}
}

// ParseMLKEMPublicKey parses a raw FIPS 203 encapsulation key. ok is false
// when kt is not an ML-KEM key type.
func ParseMLKEMPublicKey(raw []byte, kt KeyType) (pub crypto.PublicKey, ok bool, err error) {
	switch kt {
	case KeyType_KEY_TYPE_ML_KEM_768:
		pub, err = mlkem.NewEncapsulationKey768(raw)
	case KeyType_KEY_TYPE_ML_KEM_1024:
		pub, err = mlkem.NewEncapsulationKey1024(raw)
	default:
		return nil, false, nil
	}
	if err != nil {
		return nil, true, fmt.Errorf("invalid %s public key: %w", mlkemName(kt), err)
	}
	return pub, true, nil
}

// serializeMLKEMPrivateKey returns the 64-byte (d || z) seed, the FIPS 203
// recommended private key storage form.
func serializeMLKEMPrivateKey(priv any) ([]byte, error) {
	switch k := priv.(type) {
	case *mlkem.DecapsulationKey768:
		return k.Bytes(), nil
	case *mlkem.DecapsulationKey1024:
		return k.Bytes(), nil
	default:
		return nil, fmt.Errorf("expected ML-KEM decapsulation key, got %T", priv)
	}
}

func deserializeMLKEMPrivateKey(seed []byte, kt KeyType) (any, error) {
	var (
		dk  any
		err error
	)
	switch kt {
	case KeyType_KEY_TYPE_ML_KEM_768:
		dk, err = mlkem.NewDecapsulationKey768(seed)
	case KeyType_KEY_TYPE_ML_KEM_1024:
		dk, err = mlkem.NewDecapsulationKey1024(seed)
	default:
		return nil, fmt.Errorf("unsupported ML-KEM key type: %v", kt)
	}
	if err != nil {
		return nil, fmt.Errorf("invalid %s private key seed: %w", mlkemName(kt), err)
	}
	return dk, nil
}

func convertMLKEMPrivateKeyToPEM(priv any, kt KeyType) (string, error) {
	seed, err := serializeMLKEMPrivateKey(priv)
	if err != nil {
		return "", err
	}
	block := &pem.Block{Type: mlkemName(kt) + " PRIVATE KEY", Bytes: seed}
	return string(pem.EncodeToMemory(block)), nil
}

// mlkemAEAD derives the DEK-wrapping AEAD from an ML-KEM shared secret.
// NewGCMWithRandomNonce is the FIPS 140-3 approved GCM mode: it generates and
// prepends the 12-byte nonce on Seal and reads it back on Open.
func mlkemAEAD(sharedSecret []byte) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, sharedSecret, nil, mlkemWrapInfo, 32)
	if err != nil {
		return nil, fmt.Errorf("failed to derive ML-KEM wrap key: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// WrapDEKWithMLKEM encapsulates to pub and seals dek under the derived key.
// ok is false when pub is not an ML-KEM encapsulation key.
func WrapDEKWithMLKEM(pub crypto.PublicKey, dek []byte) (wrapped []byte, ok bool, err error) {
	var sharedSecret, kemCiphertext []byte
	switch k := pub.(type) {
	case *mlkem.EncapsulationKey768:
		sharedSecret, kemCiphertext = k.Encapsulate()
	case *mlkem.EncapsulationKey1024:
		sharedSecret, kemCiphertext = k.Encapsulate()
	default:
		return nil, false, nil
	}

	aead, err := mlkemAEAD(sharedSecret)
	if err != nil {
		return nil, true, err
	}
	out := make([]byte, len(kemCiphertext), len(kemCiphertext)+aead.NonceSize()+len(dek)+aead.Overhead())
	copy(out, kemCiphertext)
	return aead.Seal(out, nil, dek, kemCiphertext), true, nil
}

// unwrapDEKWithMLKEM reverses WrapDEKWithMLKEM. ok is false when priv is not
// an ML-KEM decapsulation key.
func unwrapDEKWithMLKEM(priv any, wrapped []byte) (dek []byte, ok bool, err error) {
	var (
		ctSize int
		decap  func([]byte) ([]byte, error)
	)
	switch k := priv.(type) {
	case *mlkem.DecapsulationKey768:
		ctSize, decap = mlkem.CiphertextSize768, k.Decapsulate
	case *mlkem.DecapsulationKey1024:
		ctSize, decap = mlkem.CiphertextSize1024, k.Decapsulate
	default:
		return nil, false, nil
	}

	if len(wrapped) < ctSize {
		return nil, true, fmt.Errorf("ciphertext too short: expected at least %d bytes, got %d", ctSize, len(wrapped))
	}
	kemCiphertext := wrapped[:ctSize]

	sharedSecret, err := decap(kemCiphertext)
	if err != nil {
		return nil, true, fmt.Errorf("ML-KEM decapsulation failed: %w", err)
	}
	aead, err := mlkemAEAD(sharedSecret)
	if err != nil {
		return nil, true, err
	}
	dek, err = aead.Open(nil, nil, wrapped[ctSize:], kemCiphertext)
	if err != nil {
		return nil, true, fmt.Errorf("failed to decrypt DEK: %w", err)
	}
	return dek, true, nil
}
