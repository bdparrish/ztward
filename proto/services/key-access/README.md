# Key Access Service

The Key Access Service is a dedicated gRPC service that provides secure Data Encryption Key (DEK) wrapping and unwrapping operations with ABAC (Attribute-Based Access Control) verification.

## Features

- **DEK Wrapping**: Encrypts data encryption keys using the current encryption key from the Key Manager
- **DEK Unwrapping**: Decrypts wrapped DEKs and re-encrypts them with the subject's public key
- **ABAC Integration**: Verifies that subjects have proper entitlements, conditions, and actions before allowing operations
- **Security First**: Only exposes wrap/unwrap endpoints - no key management operations
- **Subject Key Management**: Manages public keys for subjects to enable secure DEK delivery

## Architecture

```
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│   Client App    │───▶│  Key Access     │───▶│  Key Manager    │
│                 │    │   Service       │    │   Service       │
│                 │    │  (Port 50053)   │    │  (Port 50052)   │
└─────────────────┘    └─────────────────┘    └─────────────────┘
                              │
                              ▼
                       ┌─────────────────┐
                       │ ABAC Evaluator  │
                       │  (Platform)     │
                       └─────────────────┘
```

## API Endpoints

### GetWrappingKey
Returns the public half of the service key a client encrypts its DEK to before calling WrapDEK.

**Request:**
- `key_id`: Optional service key ID (the current key if omitted)

**Response:**
- `key_id`: The service key ID; send it as `WrapDEKRequest.key_id`
- `public_key_pem`: The public key, PEM encoded
- `key_type`: The key type, e.g. `KEY_TYPE_RSA_2048`

### WrapDEK
Checks that the caller may protect data under the given policy, then confirms with Key Manager that `encrypted_dek` is a DEK encrypted to the named service key. The DEK is encrypted on the client, so neither the network nor Key Access sees it.

For an RSA service key, encrypt with RSA-OAEP, SHA-256 (hash and MGF1), no label. The Go client in this repository also supports ECC and ML-KEM service keys; the Go, JavaScript, Python and Java SDKs support RSA service keys only.

The older `dek` field carried the DEK "wrapped" with the client's private key, which anyone holding the client's public key can reverse. It is refused unless Key Manager sets `key_manager.allow_legacy_client_wrap: true` (migration only, refused in production).

**Request:**
- `subject`: The subject requesting the wrap operation
- `resource`: The resource the DEK will protect
- `encrypted_dek`: The DEK encrypted to the service key from GetWrappingKey
- `key_id`: The service key the DEK was encrypted to (required with `encrypted_dek`)
- `client_key_id`: The caller's registered client key
- `dek`: Deprecated, see above
- `action`: Action being performed (defaults to "wrap_dek")
- `context`: Additional context for ABAC evaluation

**Response:**
- `wrapped_dek`: The DEK encrypted with the Key Manager's encryption key
- `key_id`: The key ID tracked for this operation
- `access_granted`: Whether access was granted
- `access_reason`: Reason for the access decision
- `applied_rules`: ABAC rules that were applied

**Note:** The service accepts a DEK that was encrypted with the subject's private key. It uses the subject's public key to decrypt the DEK, then re-encrypts it with the current Key Manager encryption key for secure storage.

### UnwrapDEK
Unwraps a Data Encryption Key and returns it encrypted with the subject's public key.

**Request:**
- `subject`: The subject requesting the unwrap operation
- `resource`: The resource the DEK protects
- `wrapped_dek`: The encrypted DEK to be unwrapped
- `key_id`: The key ID used for wrapping
- `action`: Action being performed (defaults to "unwrap_dek")
- `context`: Additional context for ABAC evaluation
- `policy`: The base64 ZTDF policy from the manifest; access is evaluated against it
- `policy_binding`: The policy binding hash from the manifest's key access object (base64 of HMAC-SHA256 over the base64 policy string, keyed with the DEK). **Required.** After decrypting the DEK, key-manager recomputes the binding and refuses the unwrap if it does not match. Without this, anyone holding a wrapped DEK could present it with a policy of their own that they satisfy. Only someone who held the DEK when the file was created can produce a valid binding.

Clients older than this check send no binding and are refused. For a migration window, `key_manager.allow_unbound_policy: true` on key-manager accepts requests without a binding (a binding that is present is always verified). It is refused when `service.environment` is `production`.

**Response:**
- `dek_for_subject`: The DEK encrypted with the subject's public key
- `subject_key_id`: The subject's key ID used for encryption
- `access_granted`: Whether access was granted
- `access_reason`: Reason for the access decision
- `applied_rules`: ABAC rules that were applied

## ABAC Rules

The service includes default ABAC rules:

1. **Admin Full Access**: Admin users (`admin456`) have full access to all operations
2. **User DEK Access**: Regular users (`user123`, `test-user`) can wrap/unwrap DEKs for specific resources
3. **Service Account Access**: Service accounts have access to wrap/unwrap operations

## Security Features

1. **Minimal Attack Surface**: Only exposes wrap/unwrap endpoints
2. **ABAC Verification**: All operations require proper authorization
3. **Subject Key Encryption**: Unwrapped DEKs are encrypted with subject's public key
4. **Audit Logging**: All access decisions are logged
5. **Request Validation**: Comprehensive input validation

## Usage

### Starting the Service

```bash
# Start Key Manager first (required dependency)
make run-key-manager-server

# Start Key Access Service
make run-key-access-server
```

### Running the Example Client

```bash
make run-key-access-client
```

### Building

```bash
# Build just the key access service
make build-key-access

# Build all services
make build
```

### Testing

```bash
# Test just the key access service
make test-key-access

# Test all services
make test
```

## Configuration

The service can be configured with the following flags:

- `--port`: Server port (default: 50053)
- `--key-manager`: Key Manager service address (default: "localhost:50052")

## Example Usage

```go
// Connect to the service
conn, err := grpc.NewClient("localhost:50053", grpc.WithTransportCredentials(insecure.NewCredentials()))
client := keyAccess.NewKeyAccessServiceClient(conn)

// Generate a DEK and encrypt it to the service key
dek := make([]byte, 32)
rand.Read(dek)
wrappingKey, err := client.GetWrappingKey(ctx, &keyAccess.GetWrappingKeyRequest{})
encryptedDEK, err := keyManager.EncryptDEKToServiceKey(wrappingKey.PublicKeyPem, wrappingKey.KeyType, dek)

// Wrap the DEK (the caller is taken from the bearer token)
wrapResp, err := client.WrapDEK(ctx, &keyAccess.WrapDEKRequest{
    Resource:     "document-service",
    EncryptedDek: encryptedDEK,
    KeyId:        wrappingKey.KeyId,
    ClientKeyId:  clientKeyID,
    Policy:       policyBase64,
    Action:   "wrap_dek",
    Context: map[string]string{
        "department": "engineering",
    },
})

if wrapResp.AccessGranted {
    // The wrapped DEK is now encrypted with the Key Manager's encryption key
    // It can be unwrapped by authorized subjects through the UnwrapDEK operation
    wrappedDek := wrapResp.WrappedDek

    // Optional: UnwrapDEK can be used for key sharing scenarios
    // where you want to decrypt and re-encrypt for another subject
    unwrapResp, err := client.UnwrapDEK(ctx, &keyAccess.UnwrapDEKRequest{
        Subject:    "user123",
        Resource:   "document-service",
        WrappedDek: wrapResp.WrappedDek,
        KeyId:      wrapResp.KeyId,
        Action:     "unwrap_dek",
    })

    if unwrapResp.AccessGranted {
        // DEK is decrypted and re-encrypted with subject's public key
        reEncryptedDek := unwrapResp.DekForSubject
    }
}
```

## Dependencies

- **Key Manager Service**: Must be running for DEK operations
- **gRPC**: Communication protocol
- **Protocol Buffers**: Message serialization

## Ports

- Key Access Service: 50053
- Key Manager Service: 50052 (dependency)
- Platform Service: 50051 (for ABAC in production)