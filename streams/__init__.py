# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
#
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha

"""
Masterserver/streams — the stream relay: TCP connections opened on a browser's behalf.

A browser page has no sockets. A Linux guest running in one (see
``MD/webgpu-os/linux-machine-plan.md``, "The network path", step N4) asks this
relay to open each connection for it: one WebSocket carries many streams.

The relay is off unless ``PARTICLE_STREAM_RELAY_CONFIG_FILE`` names its
configuration. When it is on it adds one route, ``/v3/streams``.

What it will and will not do:

- **Who.** A session must hold a V3 admission grant, prove its device key, and
  show a Passport lineage and a device grant from that Passport for that key.
- **Where.** Only the hosts and ports the configuration lists. Nothing else.
- **Never inward.** A name is resolved here, every address it resolves to must
  be a public IPv4 address, and the connection is made to that address. So a
  listed name that points at this host's own network is refused.
- **How much.** A daily volume per Passport, per client address and in total,
  kept in a small SQLite file so a restart does not reset it; a rate per
  Passport; a cap on streams and sessions.

Modules: ``frames`` (the wire format), ``addresses`` (the address check),
``policy`` (the configuration), ``usage`` (the daily counts), ``passport`` (who
a session is), ``relay`` (the streams) and ``router`` (the route).
"""
