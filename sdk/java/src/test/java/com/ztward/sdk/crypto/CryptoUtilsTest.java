package com.ztward.sdk.crypto;

import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class CryptoUtilsTest {

    @Test
    void encryptDekToServiceKeyIsOaepSha256TheServiceKeyCanDecrypt() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair serviceKey = generator.generateKeyPair();
        byte[] dek = CryptoUtils.generateDek();

        byte[] blob = CryptoUtils.encryptDekToServiceKey(dek, PemUtils.publicKeyToPem(serviceKey.getPublic()), "KEY_TYPE_RSA_2048");

        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPPadding");
        cipher.init(Cipher.DECRYPT_MODE, serviceKey.getPrivate(), new javax.crypto.spec.OAEPParameterSpec(
                "SHA-256", "MGF1", java.security.spec.MGF1ParameterSpec.SHA256, javax.crypto.spec.PSource.PSpecified.DEFAULT));
        assertThat(cipher.doFinal(blob)).isEqualTo(dek);
        org.assertj.core.api.Assertions.assertThatThrownBy(
                () -> CryptoUtils.encryptDekToServiceKey(dek, "", "KEY_TYPE_ECC_P256")).hasMessageContaining("RSA only");
    }

    @Test
    void roundTripEncryptDecrypt() {
        byte[] dek = CryptoUtils.generateDek();
        byte[] iv = CryptoUtils.generateIv();
        byte[] plaintext = "hello ztward".getBytes(StandardCharsets.UTF_8);

        var result = CryptoUtils.encryptPayload(plaintext, dek, iv);
        byte[] decrypted = CryptoUtils.decryptPayload(result.ciphertext(), dek, iv);

        assertThat(decrypted).isEqualTo(plaintext);
    }

    @Test
    void segmentedDecryptMatchesPlaintext() throws Exception {
        byte[] dek = CryptoUtils.generateDek();
        byte[] baseNonce = CryptoUtils.generateIv();
        byte[][] chunks = {
                "alpha".getBytes(StandardCharsets.UTF_8),
                "beta".getBytes(StandardCharsets.UTF_8),
                "gamma".getBytes(StandardCharsets.UTF_8)
        };

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        SecretKeySpec key = new SecretKeySpec(dek, "AES");
        MessageDigest chunkHasher = MessageDigest.getInstance("SHA-256");
        ByteArrayOutputStream payloadBuffer = new ByteArrayOutputStream();
        List<com.ztward.sdk.ztdf.IntegritySegment> segments = new ArrayList<>();
        MessageDigest rootHasher = MessageDigest.getInstance("SHA-256");

        for (int i = 0; i < chunks.length; i++) {
            byte[] nonce = deriveNonce(baseNonce, i);
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce));
            byte[] cipherChunk = cipher.doFinal(chunks[i]);
            payloadBuffer.write(cipherChunk);
            rootHasher.update(cipherChunk);
            byte[] hash = chunkHasher.digest(cipherChunk);
            segments.add(new com.ztward.sdk.ztdf.IntegritySegment(
                    Base64.getEncoder().encodeToString(hash),
                    chunks[i].length,
                    cipherChunk.length
            ));
            chunkHasher.reset();
        }

        byte[] expectedRoot = rootHasher.digest();
        byte[] decrypted = CryptoUtils.decryptSegmentedPayload(
                payloadBuffer.toByteArray(),
                dek,
                baseNonce,
                segments,
                expectedRoot,
                true // the bare hash older writers stored
        );

        ByteArrayOutputStream concatenated = new ByteArrayOutputStream();
        for (byte[] chunk : chunks) {
            concatenated.writeBytes(chunk);
        }

        assertThat(decrypted).isEqualTo(concatenated.toByteArray());
    }

    @Test
    void policyBindingRoundTrip() {
        byte[] dek = CryptoUtils.generateDek();
        String policyBase64 = Base64.getEncoder().encodeToString("policy".getBytes(StandardCharsets.UTF_8));
        byte[] binding = CryptoUtils.calculatePolicyBinding(dek, policyBase64);
        boolean valid = CryptoUtils.verifyPolicyBinding(
                dek,
                policyBase64,
                Base64.getEncoder().encodeToString(binding)
        );
        assertThat(valid).isTrue();
        // unwrap passes null when the manifest has no binding; that must not verify
        assertThat(CryptoUtils.verifyPolicyBinding(dek, policyBase64, null)).isFalse();
        assertThat(CryptoUtils.verifyPolicyBinding(dek, null, "")).isFalse();
    }

    @Test
    void decryptDekRoundTrip() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair clientKeyPair = generator.generateKeyPair();

        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        cipher.init(Cipher.ENCRYPT_MODE, clientKeyPair.getPublic());

        byte[] dek = CryptoUtils.generateDek();
        byte[] ciphertext = cipher.doFinal(dek);

        byte[] decrypted = CryptoUtils.decryptDek(ciphertext, clientKeyPair.getPrivate());
        assertThat(decrypted).isEqualTo(dek);
    }

    private static byte[] deriveNonce(byte[] base, int index) {
        byte[] nonce = base.clone();
        ByteBuffer buffer = ByteBuffer.wrap(nonce).order(ByteOrder.BIG_ENDIAN);
        buffer.position(nonce.length - 4);
        buffer.putInt(index);
        return nonce;
    }

    // A three-segment file written by the Go client ("abc", one byte per segment).
    @Test
    void keyedRootSignatureDetectsTruncation() throws Exception {
        byte[] dek = new byte[32];
        java.util.Arrays.fill(dek, (byte) 7);
        byte[] nonce = Base64.getDecoder().decode("bURWkPmbflOlN7F1");
        byte[] payload = Base64.getDecoder().decode(
                "PKU2h4oNFwitH1UwNjuFdAQaKWti7rH3kuaU2hqIAua4zCKGhqO0iTB9SGA4jKwIo6zV");
        byte[] root = Base64.getDecoder().decode("hycP1EOq5L0q38R0z+JnHjczFOHQyFfrbCiYJ7NAND8=");
        List<com.ztward.sdk.ztdf.IntegritySegment> segments = new ArrayList<>();
        for (String hash : List.of(
                "s7uquOWqIL1IA75aBAvpusGeQn1+UPEHuUI5zccCQJ0=",
                "ZXUY9e/eWgcv6MvmUKJKw8+CSzM4mGLPPD253S3kqFo=",
                "SfypDsCTeQcuTwULl28rIRelG8DyV+zVh1DIgw7rUhU=")) {
            segments.add(new com.ztward.sdk.ztdf.IntegritySegment(hash, 1, 17));
        }

        assertThat(CryptoUtils.decryptSegmentedPayload(payload, dek, nonce, segments, root))
                .isEqualTo("abc".getBytes(StandardCharsets.UTF_8));

        // Two segments kept; the attacker can recompute an unkeyed hash but not the keyed one.
        byte[] cut = java.util.Arrays.copyOf(payload, 34);
        byte[] forged = MessageDigest.getInstance("SHA-256").digest(cut);
        for (byte[] sig : new byte[][]{root, forged, null}) {
            org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                    CryptoUtils.decryptSegmentedPayload(cut, dek, nonce, segments.subList(0, 2), sig)
            ).hasMessageContaining("root signature");
        }

        // The manifest is unsigned: an attacker can relabel the file as a single blob and offer the
        // first segment with its nonce as the IV.
        byte[] firstNonce = java.util.Arrays.copyOf(nonce, 12);
        java.util.Arrays.fill(firstNonce, 8, 12, (byte) 0);
        org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                CryptoUtils.decryptPayload(java.util.Arrays.copyOf(payload, 17), dek, firstNonce)
        ).isInstanceOf(RuntimeException.class);

        // Files from before the change open only with the opt-in.
        byte[] whole = MessageDigest.getInstance("SHA-256").digest(payload);
        org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                CryptoUtils.decryptSegmentedPayload(payload, dek, nonce, segments, whole)
        ).hasMessageContaining("root signature");
        assertThat(CryptoUtils.decryptSegmentedPayload(payload, dek, nonce, segments, whole, true))
                .isEqualTo("abc".getBytes(StandardCharsets.UTF_8));
    }
}
