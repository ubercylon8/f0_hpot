#!/usr/bin/env python3
"""CredSSP/NLA test client for the f0_deception RDP honeypot.

Performs the same flow as mstsc's NLA handshake (minus the real Kerberos/
NTLM crypto): X.224 CR with PROTOCOL_HYBRID -> TLS (cert validation
disabled) -> TSRequest NTLM NEGOTIATE -> challenge -> AUTHENTICATE.

Usage:
  python rdp_credssp_test.py <host> <port> [username] [password] [domain]

If credentials are supplied they are sent in the AUTHENTICATE message —
verify they appear in the console incident. Defaults to random junk.
"""
import socket
import struct
import ssl
import sys
import time


def der(tag: int, content: bytes) -> bytes:
    n = len(content)
    if n < 0x80:
        length = bytes([n])
    elif n <= 0xff:
        length = bytes([0x81, n])
    else:
        length = bytes([0x82]) + struct.pack(">H", n)
    return bytes([tag]) + length + content


def tsrequest(blob: bytes) -> bytes:
    # TSRequest (MS-CSSP 2.2.1): version 6, then negoTokens as
    # [1] SEQUENCE OF SEQUENCE { [0] OCTET STRING }
    version = der(0xa0, der(0x02, b"\x06"))
    nego = der(0xa1, der(0x30, der(0x30, der(0xa0, der(0x04, blob)))))
    return der(0x30, version + nego)


def main() -> None:
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 13389
    user = sys.argv[3] if len(sys.argv) > 3 else "rdp_tester"
    password = sys.argv[4] if len(sys.argv) > 4 else "CredSSP-Test-1!"
    domain = sys.argv[5] if len(sys.argv) > 5 else "TESTDOMAIN"

    # 1) X.224 connection request requesting PROTOCOL_HYBRID (NLA), in the
    #    standard layout: LI, CR code, DST-REF, SRC-REF, class, then the
    #    cookie line and RDP_NEG_REQ (MS-RDPBCGR 2.2.1.1)
    var = b"Cookie: mstshash=f0test\r\n" + b"\x01\x00\x08\x00" + struct.pack("<I", 2)
    x224 = bytes([6 + len(var), 0xe0]) + b"\x00" * 5 + var
    s = socket.create_connection((host, port), timeout=8)
    s.sendall(bytes([3, 0]) + struct.pack(">H", len(x224) + 4) + x224)
    cc = s.recv(64)
    neg_type = cc[11] if len(cc) >= 19 else "-"
    selected = cc[15] if len(cc) >= 19 else "-"
    print(f"[1] connection confirm: {len(cc)} bytes, "
          f"NEG_RSP type={neg_type}, proto={selected}")
    time.sleep(0.3)

    # 2) TLS with cert validation disabled (like clicking through mstsc's warning)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    tls = ctx.wrap_socket(s)
    print(f"[2] TLS established: {tls.version()}")

    # 3) TSRequest with NTLM NEGOTIATE
    negotiate = b"NTLMSSP\x00" + (1).to_bytes(4, "little") + b"\x00" * 16
    tls.sendall(tsrequest(negotiate))
    r = tls.recv(8192)
    i = r.find(b"NTLMSSP\x00")
    if i < 0:
        print("[3] FAIL: no NTLM challenge in response")
        return
    challenge_type = int.from_bytes(r[i + 8:i + 12], "little")
    print(f"[3] NTLM challenge received (type {challenge_type})")

    # 4) AUTHENTICATE with the test credentials
    lm = b"T" * 24
    ntlm = b"U" * 16 + b"V" * 48
    u, d, h = (x.encode("utf-16-le") for x in (user, domain, "TESTMACHINE"))
    a = bytearray(b"NTLMSSP\x00" + (3).to_bytes(4, "little"))
    off = 64
    for f in (lm, ntlm, d, u, h):
        a += struct.pack("<HHI", len(f), len(f), off)
        off += len(f)
    a += b"\x00" * 8 + b"\x06\x82\xa8\xe2"
    a += lm + ntlm + d + u + h
    tls.sendall(tsrequest(bytes(a)))
    try:
        tls.recv(1024)
    except Exception:
        pass
    tls.close()
    print(f"[4] AUTHENTICATE sent: user={domain}\\{user} — "
          "check the f0_deception console for a credssp_credentials incident")


if __name__ == "__main__":
    main()
