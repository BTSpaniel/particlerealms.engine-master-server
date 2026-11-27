# SPDX-FileCopyrightText: 2026 Jake Wehmeier (BTSpaniel) <https://github.com/BTSpaniel>
# SPDX-License-Identifier: LicenseRef-ParticleRealms-Alpha
"""Interrupt blocking HTTP reads at their absolute request deadline."""
import socket


def abort_connection(connection):
    connection_socket = getattr(connection, "sock", None)
    if connection_socket is not None:
        try:
            connection_socket.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
    try:
        connection.close()
    except OSError:
        pass
