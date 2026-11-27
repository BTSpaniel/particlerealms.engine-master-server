# Changelog

## 2026.11.27-r8 · 27 November 2026

### Server source

- Published the R8 application and settlement modules. State Channels support bounded replay and publication batches. The authenticated game directory supports room reservations through a single issuer.
- Added the opt-in SQLite settlement service and its signed wallet operation receipts. Settlement configuration, funding and validator admission remain operator decisions.
- Updated the Ubuntu installer to select the hash-locked dependencies for Ubuntu 24.04 x86_64 and CPython 3.12.

### Discovery and relay

- Moved public discovery from the Raspberry Pi to the Ubuntu 24.04 VPS. The previous master was fenced at cutover. The public V2 and V3 manifests verified against the existing signing identity, so clients can keep their current pin.
- Verified delivery over Cloudflare Realtime TURN using UDP and TLS on port 443, including relay-only browser traffic and separate cross-network probes.

### Recovery

- Verified that the master, nginx edge and Cloudflare tunnel are enabled at boot and configured to restart on failure.
- Enabled a 60-second reboot delay after a kernel panic and verified the running and boot-time settings.
- Configured Ubuntu unattended upgrades to schedule required reboots for 04:00 UTC after checking for logged-in OS users. This policy applies to the hosted deployment.

### Verification

- Passport, Wallet, Watch Party and SecureMesh passed their functional, latency and cleanup checks in private staging on R8.
- Public health and readiness both returned HTTP 204 after the recovery configuration changed. A full VPS reboot, a restrictive-network relay test and population capacity are outside the scope of those checks.
