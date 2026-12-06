package key_manager

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"fmt"
)

// EncryptDEKToServiceKey encrypts a DEK to a service key's public half, in the
// format the key's provider decrypts. Clients use it so the DEK they send to
// WrapDEK is readable only by key-manager. keyTypeName is a KeyType enum name
// such as "KEY_TYPE_RSA_2048".
func EncryptDEKToServiceKey(publicKeyPEM, keyTypeName string, dek []byte) ([]byte, error) {
	keyType, ok := KeyType_value[keyTypeName]
	if !ok {
		return nil, fmt.Errorf("unknown service key type %q", keyTypeName)
	}
	publicKey, err := parsePublicKeyFromPEM(publicKeyPEM, KeyType(keyType))
	if err != nil {
		return nil, fmt.Errorf("failed to parse service public key: %w", err)
	}
	switch pub := publicKey.(type) {
	case *rsa.PublicKey:
		return rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, dek, nil)
	case *ecdsa.PublicKey:
		return encryptDEKWithECCPublicKey(pub, dek)
	default:
		if ciphertext, ok, err := WrapDEKWithMLKEM(pub, dek); ok {
			return ciphertext, err
		}
		return nil, fmt.Errorf("service key type %s cannot be encrypted to", keyTypeName)
	}
}
