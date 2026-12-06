package com.ztward.sdk.client;

import com.google.protobuf.ByteString;
import key_access.KeyAccessServiceGrpc;
import key_access.KeyAccess;

import java.util.Map;

public final class KeyAccessClient {
    private final KeyAccessServiceGrpc.KeyAccessServiceBlockingStub stub;

    public KeyAccessClient(io.grpc.ManagedChannel channel, TokenProvider tokenProvider) {
        this.stub = KeyAccessServiceGrpc.newBlockingStub(channel)
                .withCallCredentials(new BearerTokenCallCredentials(tokenProvider));
    }

    /**
     * Wraps a DEK. The DEK is encrypted to the service key before it is sent,
     * so only key-manager can read it.
     */
    public WrapDekResult wrapDek(byte[] dek,
                                 String resource,
                                 String action,
                                 Map<String, String> context,
                                 String policyBase64,
                                 String clientKeyId) {
        KeyAccess.GetWrappingKeyResponse wrappingKey =
                stub.getWrappingKey(KeyAccess.GetWrappingKeyRequest.getDefaultInstance());
        byte[] encryptedDek = com.ztward.sdk.crypto.CryptoUtils.encryptDekToServiceKey(
                dek, wrappingKey.getPublicKeyPem(), wrappingKey.getKeyType());
        KeyAccess.WrapDEKRequest request = KeyAccess.WrapDEKRequest.newBuilder()
                .setResource(resource)
                .setEncryptedDek(ByteString.copyFrom(encryptedDek))
                .setKeyId(wrappingKey.getKeyId())
                .setAction(action)
                .putAllContext(context)
                .setPolicy(policyBase64 == null ? "" : policyBase64)
                .setClientKeyId(clientKeyId)
                .build();
        KeyAccess.WrapDEKResponse response = stub.wrapDEK(request);
        return new WrapDekResult(
                response.getWrappedDek().toByteArray(),
                response.getKeyId(),
                response.getAccessGranted(),
                response.getAccessReason()
        );
    }

    public UnwrapDekResult unwrapDek(byte[] wrappedDek,
                                     String resource,
                                     String keyId,
                                     String action,
                                     Map<String, String> context,
                                     String policyBase64,
                                     String policyBinding,
                                     String clientKeyId) {
        KeyAccess.UnwrapDEKRequest request = KeyAccess.UnwrapDEKRequest.newBuilder()
                .setResource(resource)
                .setWrappedDek(ByteString.copyFrom(wrappedDek))
                .setKeyId(keyId)
                .setAction(action)
                .putAllContext(context)
                .setPolicy(policyBase64 == null ? "" : policyBase64)
                // From the manifest's key access object. The server releases the
                // DEK only if it proves the policy is the one the DEK was created with.
                .setPolicyBinding(policyBinding == null ? "" : policyBinding)
                .setClientKeyId(clientKeyId)
                .build();
        KeyAccess.UnwrapDEKResponse response = stub.unwrapDEK(request);
        return new UnwrapDekResult(
                response.getDekForSubject().toByteArray(),
                response.getAccessGranted(),
                response.getAccessReason()
        );
    }

    public record WrapDekResult(byte[] wrappedDek, String keyId, boolean accessGranted, String accessReason) {}
    public record UnwrapDekResult(byte[] encryptedDekForSubject, boolean accessGranted, String accessReason) {}
}
