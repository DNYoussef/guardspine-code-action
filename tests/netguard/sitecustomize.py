"""Loopback-only network guard for subprocess runs of the Action in tests.

Put this directory on PYTHONPATH and Python imports it at startup. Exactly
these calls are wrapped: socket.socket.connect, socket.socket.connect_ex,
socket.getaddrinfo, socket.gethostbyname and socket.gethostbyname_ex. Each
refuses a host other than 127.0.0.1, ::1 or localhost before a packet
leaves and writes the marker OUTBOUND-BLOCKED to stderr so the test can
count attempts. Not covered: reverse lookups (gethostbyaddr, getnameinfo)
and any other resolver call, sendto/sendmsg on an unconnected socket, code
that ran before this module (user-site .pth files), and child processes
that are not Python or do not inherit this PYTHONPATH.
"""
import socket
import sys

_LOOPBACK = ("127.0.0.1", "::1", "localhost")


def _check(host):
    if host not in _LOOPBACK:
        sys.stderr.write(f"OUTBOUND-BLOCKED {host}\n")
        sys.stderr.flush()
        raise OSError("outbound network blocked by tests/netguard")


def _host(address):
    return address[0] if isinstance(address, tuple) else str(address)


def _guard(real, host_of):
    def guarded(*args, **kwargs):
        _check(host_of(*args, **kwargs))
        return real(*args, **kwargs)
    return guarded


socket.socket.connect = _guard(socket.socket.connect, lambda self, address: _host(address))
socket.socket.connect_ex = _guard(socket.socket.connect_ex, lambda self, address: _host(address))
# A name lookup is itself a network request (DNS).
socket.getaddrinfo = _guard(socket.getaddrinfo, lambda host, *a, **k: host)
socket.gethostbyname = _guard(socket.gethostbyname, lambda host: host)
socket.gethostbyname_ex = _guard(socket.gethostbyname_ex, lambda host: host)
