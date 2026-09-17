# Cross-Layer BLE + LoRaWAN Medical IoT — Proof-of-Concept Scripts

Proof-of-concept tooling accompanying the paper *Cross-Layer Threat Modeling of a
BLE + LoRaWAN Medical IoT Wearable*. The scripts exercise the LoRaWAN join
procedure of a ChirpStack network server via the Semtech UDP packet-forwarder
protocol, to demonstrate the impact of AppKey compromise (the downstream half of
the modeled cross-layer chain).

## Scripts

| File | What it does |
|------|--------------|
| `lorawan_impersonation_attack.py` | Sends a fresh, validly-signed JoinRequest (valid AES-CMAC MIC) to show that possession of the AppKey is sufficient to impersonate the device and obtain a JoinAccept. |
| `lorawan_replay_attack.py` | Sends replayed and forged-MIC JoinRequests as negative controls, confirming the server's DevNonce tracking and MIC verification. |
| `devnonce_window_measure.py` | Ramps a batch of fresh nonces to probe whether the server ages out used DevNonces (bounded replay window). |

## Requirements

```bash
pip install pycryptodome
```

Python 3.8+.

## Configuration — required before running

Each script has a `CONFIGURATION` block at the top with placeholder values.
Fill in your **own** testbed's values:

- `CHIRPSTACK_HOST` — your network-server / gateway IP
- `GATEWAY_EUI`, `JOIN_EUI`, `DEV_EUI` — your device and gateway identifiers
- `APP_KEY` — your device's AppKey
- `TARGET_NONCE`, `CAPTURED_NONCES`, `MIC_ORIGINAL` — from your own captures

> The published scripts ship with **zeroed placeholders**. Never commit a real
> AppKey or device identifiers to a public repository. Consider keeping your real
> values in a local, untracked file.

## Ethics

These scripts are for security research on a testbed you own and control. All
results in the paper were produced on the authors' own devices, keys, and
network server. Do not use against any system you do not own or have explicit
permission to test.
