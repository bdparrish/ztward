//go:build fips

package key_manager

func (s *SoftwareKeyProvider) decryptWithKyber(_ any, _ []byte) ([]byte, bool, error) {
	return nil, false, nil
}

func (s *SoftwareKeyProvider) publicKeyToPEMForKyber(_ any) (string, bool, error) {
	return "", false, nil
}
