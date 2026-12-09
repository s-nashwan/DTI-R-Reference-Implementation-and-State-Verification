from dtir.device import Device
from dtir.server import Decision, Server

from helpers import CounterNonce

ID = b"device-0001"
X0 = bytes(range(32))


def test_device_restart_before_bar_reconstructs_far():
    device = Device(ID, X0)
    far = device.prepare_far()
    restored = Device.restore(device.snapshot())
    assert restored.prepare_far().to_bytes() == far.to_bytes()


def test_server_restart_with_pending_returns_same_stored_bar():
    device = Device(ID, X0)
    server = Server(ID, X0, nonce_source=CounterNonce(1000))
    far = device.prepare_far()
    first = server.process_far(far)
    restored = Server.restore(server.snapshot(), nonce_source=CounterNonce(2000))
    retry = restored.process_far(far)
    assert retry.decision is Decision.EXACT_RETRY
    assert retry.bar.to_bytes() == first.bar.to_bytes()


def test_device_restart_after_bar_preserves_advanced_state_and_allows_implicit_recovery():
    device = Device(ID, X0)
    server = Server(ID, X0, nonce_source=CounterNonce(1000))
    far = device.prepare_far()
    response = server.process_far(far)
    device.accept_bar(response.bar)  # AKA intentionally lost.

    advanced_state = device.state
    restored = Device.restore(device.snapshot())
    assert restored.state == advanced_state
    next_far = restored.prepare_far()
    result = server.process_far(next_far)
    assert result.decision is Decision.IMPLICIT_COMMIT


def test_server_restart_after_explicit_promotion_keeps_confirmed_and_no_pending():
    device = Device(ID, X0)
    server = Server(ID, X0, nonce_source=CounterNonce(1000))
    far = device.prepare_far()
    response = server.process_far(far)
    accepted = device.accept_bar(response.bar)
    assert server.process_aka(accepted.aka).accepted

    snapshot = server.snapshot()
    restored = Server.restore(snapshot, nonce_source=CounterNonce(2000))
    assert restored.confirmed == server.confirmed
    assert restored.pending is None

def test_device_restart_recovers_exact_pending_transaction_without_nonce_cache():
    device = Device(ID, X0)
    server = Server(ID, X0, nonce_source=CounterNonce(1000))
    far = device.prepare_far()
    first = server.process_far(far)
    pending = server.pending
    snapshot = device.snapshot()
    assert set(snapshot) == {"record_version", "real_id", "state"}
    restored = Device.restore(snapshot)
    assert restored.in_flight is None
    reconstructed = restored.prepare_far()
    assert reconstructed.to_bytes() == far.to_bytes()
    retry = server.process_far(reconstructed)
    assert retry.decision is Decision.EXACT_RETRY
    assert retry.bar.to_bytes() == first.bar.to_bytes()
    assert server.pending is pending
    accepted = restored.accept_bar(retry.bar)
    assert accepted.k_sess == pending.k_sess
    assert server.process_aka(accepted.aka).accepted
    assert restored.state == server.confirmed.state
    assert server.pending is None


def test_joint_restart_recovers_same_response_without_far_cache():
    device = Device(ID, X0)
    server = Server(ID, X0, nonce_source=CounterNonce(1000))
    far = device.prepare_far()
    first = server.process_far(far)
    recovered_device = Device.restore(device.snapshot())
    recovered_server = Server.restore(server.snapshot(), nonce_source=CounterNonce(2000))
    retry = recovered_server.process_far(recovered_device.prepare_far())
    assert retry.decision is Decision.EXACT_RETRY
    assert retry.bar.to_bytes() == first.bar.to_bytes()


def test_legacy_device_snapshot_is_not_silently_treated_as_revised():
    import pytest
    snapshot = {"real_id": ID, "state": X0}
    with pytest.raises(ValueError, match="not from the revised profile"):
        Device.restore(snapshot)
