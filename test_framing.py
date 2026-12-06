"""Unit tests: partial-read framing and direction-specific nonce prefixes. Run: python test_framing.py"""
import sys
import types

sys.modules.setdefault("fcntl", types.ModuleType("fcntl"))  # allow import on non-Linux

import client
import server


class DripSock:
    """Returns at most one byte per recv, like a worst-case TCP stream."""
    def __init__(self, data):
        self.data = data

    def recv(self, n):
        out, self.data = self.data[:1], self.data[1:]
        return out


for mod in (client, server):
    assert mod.recv_exact(DripSock(b"\x01\x02rest"), 2) == b"\x01\x02"
    try:
        mod.recv_exact(DripSock(b"\x01"), 2)
        raise SystemExit("expected ConnectionError on EOF")
    except ConnectionError:
        pass

assert client.TX_PREFIX == server.RX_PREFIX and client.RX_PREFIX == server.TX_PREFIX
assert client.TX_PREFIX != client.RX_PREFIX
assert not hasattr(client, "PRE_SHARED_KEY") and not hasattr(server, "PRE_SHARED_KEY")
print("ok")
