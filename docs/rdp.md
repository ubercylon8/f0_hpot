# RDP

**The request.** The sensor reads one X.224 Connection Request as
MS-RDPBCGR gives it: the TPKT header, the length indicator, the CR code,
the source reference, then an optional cookie line and an optional
`RDP_NEG_REQ`. The cookie line is `Cookie: mstshash=<name>`, whose name is
reported as `cookie_user` (its first 64 bytes, each byte outside printable
ASCII shown as `?`), or a routing token, `Cookie: msts=…`, reported as
`routing_cookie: true` without its value.

The PDU is at most 1 024 bytes
and must arrive within 5 seconds. Anything that is not such a request is
closed without a report; that includes the layout earlier versions of the
sensor took, with the type byte where the length indicator belongs.

**The answer.** Each request is reported as `connection_request`, with the
protocols it offers (`requested_protocols`) and the one the sensor selects
(`selected`). To a request that carries an `RDP_NEG_REQ` the sensor
answers with one of three:

- an `RDP_NEG_RSP` selecting CredSSP (`selected: "credssp"`) when the
  client offers it;
- an `RDP_NEG_RSP` selecting TLS (`selected: "tls"`) when it offers TLS
  and not CredSSP;
- an `RDP_NEG_FAILURE` (`selected: "none"`) when it offers neither, with
  the code `SSL_REQUIRED_BY_SERVER`.

A sensor that could not make or load its certificate (its start then logs
"no certificate … NLA credential capture disabled") selects nothing: it
answers every request with an `RDP_NEG_REQ` with `RDP_NEG_FAILURE`, the
code `SSL_CERT_NOT_ON_SERVER` when the request offers TLS or CredSSP and
`SSL_REQUIRED_BY_SERVER` otherwise.

A request without an `RDP_NEG_REQ` gets a bare Connection Confirm and is
closed. The report is `medium` when a protocol is selected and `high`
otherwise.

**After the answer.** With CredSSP or TLS selected the connection is taken
into TLS (1.2 or 1.3) with the sensor's certificate. With TLS alone the
sensor reads the client's next PDU and closes; nothing is captured. With
CredSSP the sensor runs the NTLM exchange in the client's own wrapping,
SPNEGO or bare, and asks a client that leads with another mechanism for
NTLM.

It reports the response as `credssp_credentials` with a hashcat line
(to the credential vault) once it has sent its own challenge on that
connection; an AUTHENTICATE that answers no challenge of the sensor's is
reported with its names and no hashcat line, as the SMB sensor does.

User
and domain names outside the Basic Multilingual Plane are kept as sent,
so a breadcrumb's right password still verifies. It answers a logon failure to a client of CredSSP
version 3 or later, and closes. The exchange has at most three rounds and
15 seconds.

**The certificate.** The sensor makes an RSA-2048 key and a self-signed
certificate at its first start and keeps both in the
[key store](keystore.md). The certificate has the shape of
the one a Windows host makes for Remote Desktop: subject and issuer are a
CN alone, with no subject alternative name; it is signed SHA-256 with RSA
and has a 16-byte serial and two extensions, both not critical, in this
order: extended key usage `serverAuth`, then key usage `keyEncipherment`
and `dataEncipherment`.

The CN is, for a persona with no domain
(`WORKGROUP`), the computer name as NetBIOS has it: upper case, at most 15
characters; for a persona with a domain, the host's DNS name in that
domain. It is valid from 24 hours before it was made for exactly 183 days
(15 811 200 seconds).

The sensor checks it at each handshake and, in its
last 7 days or when the host name changes, issues a new one for the same
key, so a client that pinned the key sees no change. A stored value of
another shape is replaced by a new key.

When the key store cannot be read
or written, the certificate is kept in memory until the agent restarts,
and that is logged once. The certificate was compared with one Windows
host's own; the domain-joined form was not compared
([`docs/SECURITY-OVERVIEW.md`](limits.md)).
