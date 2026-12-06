from types import SimpleNamespace

from ztward_sdk.grpc_clients.key_access import KeyAccessClient


def test_unwrap_dek_sends_policy_binding():
    """The server refuses to release a DEK without the manifest's policy binding."""
    sent = {}

    def unwrap(request, metadata=None):
        sent["request"] = request
        return SimpleNamespace(dek_for_subject=b"dek", access_granted=True, access_reason="", applied_rules=[])

    client = KeyAccessClient.__new__(KeyAccessClient)
    client._token_provider = None
    client._stub = SimpleNamespace(UnwrapDEK=unwrap)

    client.unwrap_dek(
        resource="doc",
        wrapped_dek=b"wrapped",
        key_id="kid",
        client_key_id="ckid",
        policy="cG9saWN5",
        policy_binding="YmluZGluZw==",
    )

    assert sent["request"].policy == "cG9saWN5"
    assert sent["request"].policy_binding == "YmluZGluZw=="


def test_wrap_dek_sends_only_ciphertext_for_the_service_key():
    """The DEK goes out encrypted to the service key, never in a reversible form."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    from ztward_sdk.grpc_clients.key_access import WrapDEKRequest

    service_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = service_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    sent = {}

    def wrap(request, metadata=None):
        sent["request"] = request
        return SimpleNamespace(wrapped_dek=request.encrypted_dek, key_id=request.key_id, access_granted=True, access_reason="")

    client = KeyAccessClient.__new__(KeyAccessClient)
    client._token_provider = None
    client._stub = SimpleNamespace(
        GetWrappingKey=lambda request, metadata=None: SimpleNamespace(
            key_id="svc-1", public_key_pem=pem, key_type="KEY_TYPE_RSA_2048"
        ),
        WrapDEK=wrap,
    )

    dek = bytes(range(32))
    client.wrap_dek(WrapDEKRequest(resource="doc", dek=dek, client_key_id="ckid", policy="cG9saWN5"))

    request = sent["request"]
    assert request.dek == b"" and request.key_id == "svc-1"
    oaep = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    assert service_key.decrypt(request.encrypted_dek, oaep) == dek
