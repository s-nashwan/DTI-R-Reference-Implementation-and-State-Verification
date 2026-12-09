# Reproduced DTI-R Results

The results below were generated from the implementation in this repository.

## Deterministic validation

- Overall deterministic validation: **PASS**
- `aka_loss_implicit_commit`: **PASS**
- `bar_loss_exact_retry_recovery`: **PASS**
- `competing_far_rejected`: **PASS**
- `exact_far_retry`: **PASS**
- `late_aka_rejected_after_implicit_commit`: **PASS**
- `lost_far_cache_pending_recovery`: **PASS**
- `restart_boundaries`: **PASS**
- `retired_dti_replay_rejected`: **PASS**
- `sequential_1000_rounds`: **PASS**

## State verification

- Reachable abstract states: 3 (`S0, S1, S2`)
- Length-seven sequences: 16,384
- Invariant violations: 0
- Final-state distribution: S0=5,462, S1=5,461, S2=5,461

## Protocol costs

- FAR: 48 bytes
- BAR: 32 bytes
- AKA: 32 bytes
- Complete exchange: 112 bytes
- Device state: 32 bytes
- Confirmed + minimum pending + cached BAR: 160 bytes
- This reference implementation's confirmed + pending byte-string payload: 224 bytes (Python object overhead excluded)
- Device operation accounting: 10 HMAC-SHA-256 + 1 SHA-256 + no random device nonce draw
- Server operation accounting: 8 HMAC-SHA-256 + 1 SHA-256 + one 128-bit fresh nonce

## Host-side benchmark

- `aka_tag_generation`: median 3.537 us (IQR 3.370-3.632 us)
- `bar_tag_generation`: median 3.316 us (IQR 3.148-3.466 us)
- `complete_far_bar_aka_exchange`: median 63.871 us (IQR 62.248-67.011 us)
- `device_nonce_derivation`: median 2.333 us (IQR 2.234-2.425 us)
- `dti_generation`: median 2.382 us (IQR 2.208-2.605 us)
- `far_tag_generation`: median 2.667 us (IQR 2.556-2.941 us)
- `hkdf_schedule_96_bytes`: median 11.452 us (IQR 11.002-11.875 us)

Environment: Python 3.12.16; OpenSSL 3.5.9 29 Sep 2026; INTEL(R) XEON(R) PLATINUM 8573C; kernel 6.18.64; pinned logical CPU 0.

The timing values are host-side reproducibility measurements, not constrained-device performance claims.
