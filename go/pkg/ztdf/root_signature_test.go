package ztdf

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"testing"
	"testing/iotest"
)

// Dropping trailing segments from both payload and manifest leaves every
// remaining segment valid; only a root signature keyed with the DEK catches it.
func TestRootSignature_DetectsTruncation(t *testing.T) {
	dek := bytes.Repeat([]byte{7}, 32)
	var payload bytes.Buffer
	// Each Read becomes one segment, so three bytes make three segments.
	res, err := encryptPayloadToWriter(iotest.OneByteReader(bytes.NewReader([]byte("abc"))), dek, &payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Segments) != 3 {
		t.Fatalf("want 3 segments, got %d", len(res.Segments))
	}
	ct := payload.Bytes()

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

	// Files from before the change open only with the explicit opt-in.
	whole := sha256.Sum256(ct)
	if _, err := decryptPayloadWithSegments(ct, dek, res.BaseNonce, res.Segments, whole[:], false); err == nil {
		t.Error("unkeyed root hash accepted without the opt-in")
	}
	if _, err := decryptPayloadWithSegments(ct, dek, res.BaseNonce, res.Segments, whole[:], true); err != nil {
		t.Errorf("unkeyed root hash refused with the opt-in: %v", err)
	}
}
