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
