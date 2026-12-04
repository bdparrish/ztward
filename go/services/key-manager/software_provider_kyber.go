//go:build !fips

package key_manager

import (
	"fmt"

	"github.com/cloudflare/circl/kem/kyber/kyber1024"
	"github.com/cloudflare/circl/kem/kyber/kyber512"
	"github.com/cloudflare/circl/kem/kyber/kyber768"
)

func (s *SoftwareKeyProvider) decryptWithKyber(privateKey any, ciphertext []byte) ([]byte, bool, error) {
	switch key := privateKey.(type) {
	case *kyber512.PrivateKey:
		plaintext, err := s.decryptWithKyber512(key, ciphertext)
		return plaintext, true, err
	case *kyber768.PrivateKey:
		plaintext, err := s.decryptWithKyber768(key, ciphertext)
		return plaintext, true, err
	case *kyber1024.PrivateKey:
		plaintext, err := s.decryptWithKyber1024(key, ciphertext)
		return plaintext, true, err
	default:
		return nil, false, nil
	}
}

func (s *SoftwareKeyProvider) publicKeyToPEMForKyber(publicKey any) (string, bool, error) {
	switch pub := publicKey.(type) {
	case *kyber512.PublicKey:
		keyBytes, err := pub.MarshalBinary()
		if err != nil {
			return "", true, err
		}
		return encodeKyberPublicKeyPEM("KYBER-512 PUBLIC KEY", keyBytes), true, nil
	case *kyber768.PublicKey:
		keyBytes, err := pub.MarshalBinary()
		if err != nil {
			return "", true, err
		}
		return encodeKyberPublicKeyPEM("KYBER-768 PUBLIC KEY", keyBytes), true, nil
	case *kyber1024.PublicKey:
		keyBytes, err := pub.MarshalBinary()
		if err != nil {
			return "", true, err
		}
		return encodeKyberPublicKeyPEM("KYBER-1024 PUBLIC KEY", keyBytes), true, nil
	default:
		return "", false, nil
	}
}

// decryptWithKyber512 decrypts data encrypted with KYBER-512 KEM.
func (s *SoftwareKeyProvider) decryptWithKyber512(privateKey *kyber512.PrivateKey, ciphertext []byte) ([]byte, error) {
	kemCiphertextSize := kyber512.Scheme().CiphertextSize()
	if len(ciphertext) < kemCiphertextSize {
		return nil, fmt.Errorf("ciphertext too short: expected at least %d bytes, got %d", kemCiphertextSize, len(ciphertext))
	}

	kemCiphertext := ciphertext[:kemCiphertextSize]
	encryptedDEK := ciphertext[kemCiphertextSize:]

	sharedSecret, err := kyber512.Scheme().Decapsulate(privateKey, kemCiphertext)
	if err != nil {
		return nil, fmt.Errorf("KYBER-512 decapsulation failed: %w", err)
	}

	return s.decryptDEKWithSharedSecret(encryptedDEK, sharedSecret)
}

// decryptWithKyber768 decrypts data encrypted with KYBER-768 KEM.
func (s *SoftwareKeyProvider) decryptWithKyber768(privateKey *kyber768.PrivateKey, ciphertext []byte) ([]byte, error) {
	kemCiphertextSize := kyber768.Scheme().CiphertextSize()
	if len(ciphertext) < kemCiphertextSize {
		return nil, fmt.Errorf("ciphertext too short: expected at least %d bytes, got %d", kemCiphertextSize, len(ciphertext))
	}

	kemCiphertext := ciphertext[:kemCiphertextSize]
	encryptedDEK := ciphertext[kemCiphertextSize:]

	sharedSecret, err := kyber768.Scheme().Decapsulate(privateKey, kemCiphertext)
	if err != nil {
		return nil, fmt.Errorf("KYBER-768 decapsulation failed: %w", err)
	}

	return s.decryptDEKWithSharedSecret(encryptedDEK, sharedSecret)
}

// decryptWithKyber1024 decrypts data encrypted with KYBER-1024 KEM.
func (s *SoftwareKeyProvider) decryptWithKyber1024(privateKey *kyber1024.PrivateKey, ciphertext []byte) ([]byte, error) {
	kemCiphertextSize := kyber1024.Scheme().CiphertextSize()
	if len(ciphertext) < kemCiphertextSize {
		return nil, fmt.Errorf("ciphertext too short: expected at least %d bytes, got %d", kemCiphertextSize, len(ciphertext))
	}

	kemCiphertext := ciphertext[:kemCiphertextSize]
	encryptedDEK := ciphertext[kemCiphertextSize:]

	sharedSecret, err := kyber1024.Scheme().Decapsulate(privateKey, kemCiphertext)
	if err != nil {
		return nil, fmt.Errorf("KYBER-1024 decapsulation failed: %w", err)
	}

	return s.decryptDEKWithSharedSecret(encryptedDEK, sharedSecret)
}
