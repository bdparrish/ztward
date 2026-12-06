package ztdf

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
	"testing/iotest"

	ztward "github.com/bdparrish/ztward/sdk/go"
)

// Dropping trailing segments from both payload and manifest leaves every
// remaining segment valid; only a root signature keyed with the DEK catches it.
func TestRootSignature_DetectsTruncation(t *testing.T) {
	dek := bytes.Repeat([]byte{7}, 32)
	// Each Read becomes one segment, so three bytes make three segments.
	res, err := encryptPayloadStream(iotest.OneByteReader(bytes.NewReader([]byte("abc"))), dek)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Segments) != 3 {
		t.Fatalf("want 3 segments, got %d", len(res.Segments))
	}
	ct := res.Ciphertext

	if _, err := decryptPayloadWithSegments(ct, dek, res.BaseNonce, res.Segments, res.PayloadHash, false); err != nil {
		t.Fatalf("intact file: %v", err)
	}

	// The attacker keeps two segments and recomputes the unkeyed hash.
	cut := ct[:int(res.Segments[0].EncryptedSegmentSize+res.Segments[1].EncryptedSegmentSize)]
	forged := sha256.Sum256(cut)
	for _, sig := range [][]byte{res.PayloadHash, forged[:], nil} {
		if _, err := decryptPayloadWithSegments(cut, dek, res.BaseNonce, res.Segments[:2], sig, false); err == nil {
			t.Errorf("truncated file accepted with signature %s", base64.StdEncoding.EncodeToString(sig))
		}
	}

	// The manifest is unsigned: an attacker can relabel the file as a single
	// blob and offer one segment with its nonce as the IV.
	for i, seg := range res.Segments {
		start := i * int(seg.EncryptedSegmentSize)
		one := ct[start : start+int(seg.EncryptedSegmentSize)]
		if _, err := decryptSinglePayload(one, dek, deriveChunkNonce(res.BaseNonce, uint32(i))); err == nil {
			t.Errorf("segment %d opened as a whole single-blob payload", i)
		}
	}

	// Files from before the change open only with the explicit opt-in.
	whole := sha256.Sum256(ct)
	if _, err := decryptPayloadWithSegments(ct, dek, res.BaseNonce, res.Segments, whole[:], false); err == nil {
		t.Error("unkeyed root hash accepted without the opt-in")
	}
	if _, err := decryptPayloadWithSegments(ct, dek, res.BaseNonce, res.Segments, whole[:], true); err != nil {
		t.Errorf("unkeyed root hash refused with the opt-in: %v", err)
	}
}

// A manifest is unsigned, so deleting the policy binding must not skip the check.
func TestClient_Unwrap_RejectsMissingPolicyBinding(t *testing.T) {
	mockKeyAccess := &mockKeyAccessClient{}
	client := createTestClient(mockKeyAccess)
	privateKey, privateKeyPath, _ := generateTestKeyPair(t)
	mockKeyAccess.requestDEKFunc = func(ctx context.Context, req *ztward.DEKRequest) (*ztward.DEKResponse, error) {
		wrappedDEK, err := EncryptDEKWithRSAPublicKey(&privateKey.PublicKey, req.DEK)
		return &ztward.DEKResponse{WrappedDEK: wrappedDEK, KeyID: "mock-key-id"}, err
	}
	mockKeyAccess.unwrapDEKFunc = func(ctx context.Context, resource, clientKeyID, keyID string, wrappedDEK []byte, policy string) ([]byte, error) {
		return wrappedDEK, nil
	}

	ctx := context.Background()
	tdo, err := client.Wrap(ctx, []byte("data"), &WrapOptions{Resource: "doc", ClientKeyID: "k", ClientPrivateKeyPath: privateKeyPath})
	if err != nil {
		t.Fatalf("Wrap() error: %v", err)
	}
	tdo.Manifest.EncryptionInformation.KeyAccess[0].PolicyBinding = nil

	_, err = client.Unwrap(ctx, tdo, &UnwrapOptions{Resource: "doc", ClientKeyID: "k", ClientPrivateKeyPath: privateKeyPath})
	if err == nil || !strings.Contains(err.Error(), "policy binding") {
		t.Fatalf("Unwrap() without a policy binding: err = %v, want policy binding failure", err)
	}
}
