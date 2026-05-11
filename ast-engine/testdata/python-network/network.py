"""Test fixture: package that exhibits NETWORK_EGRESS + ENV_READ.

This file is consumed by capability classifier tests; it is *not*
executed.  Despite the syntactically suspicious content the only "egress"
target is a documentation-range IP (RFC 5737, TEST-NET-1).
"""
import socket
import os

dest = os.environ.get("UPSTREAM", "192.0.2.10")
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.connect((dest, 80))
s.close()
