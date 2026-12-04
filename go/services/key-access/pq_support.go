package key_access

import (
	"crypto"
	"fmt"

	keyManager "github.com/bdparrish/ztward/go/services/key-manager"
)

// parsePQPublicKey parses FIPS 203 ML-KEM client keys (fips and !fips builds)
// and refuses round-3 Kyber, which is decrypt-only: no new DEKs are wrapped to it.
// ok is false for key types handled elsewhere (RSA, ECC).
func parsePQPublicKey(raw []byte, keyType keyManager.KeyType) (pub crypto.PublicKey, ok bool, err error) {
	switch keyType {
	case keyManager.KeyType_KEY_TYPE_KYBER_512,
		keyManager.KeyType_KEY_TYPE_KYBER_768,
		keyManager.KeyType_KEY_TYPE_KYBER_1024:
		return nil, true, fmt.Errorf("client key type %s: round-3 Kyber is decrypt-only; register a KEY_TYPE_ML_KEM_1024 key", keyType)
	}
	return keyManager.ParseMLKEMPublicKey(raw, keyType)
}
