# Changelog

## 5 December 2026 - TCP relay quotas and reboot verification

- The hosted TCP relay reserves its remaining daily budget before forwarding on either stream direction. Two concurrent streams competing for a 775-byte allowance stopped at exactly 775 bytes for the Passport, address and global limits in three separate private-staging cases. Each limit survived a graceful restart. The local relay suite passed all 25 cases.
- Mixed staging traffic completed 256/256 authenticated discovery lookups and 32/32 relayed HTTPS requests. Scheduled-start p95/p99 were 1.6/3.2 ms for discovery, 10.8/154.8 ms for TCP open, and 79.5/218.4 ms for complete HTTPS. These small samples are exploratory.
- After a full live VPS reboot, the master, edge and Cloudflare tunnel were active within 11 seconds of boot, with zero service restarts. The public manifest returned with the same signing identity 37.8 seconds after monitoring began. Four Passport counters, one address counter and the global counter all persisted. A pre-reboot revoked device was refused, its valid sibling received HTTPS 204 through the relay, and two authenticated peers discovered each other.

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
