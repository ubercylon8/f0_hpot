# Personas and protocol limits

## Server personas (`smb` and `rdp`)

A persona (`agent/internal/sensors/persona.go`) is a coherent bundle of
everything the `smb` and `rdp` sensors advertise about the host they are
pretending to be — native OS string, NetBIOS/LanMan version fields, and
DNS suffix — so that no one wire field can contradict another (the defect
this replaced was a Samba server reporting a Windows build number that
never existed, with its NetBIOS domain equal to its own computer name).

`Resolve(cfg, kind)` builds an `Identity` from three config keys, each
read defensively with a default:

- `persona` — which shipped persona to use; defaults to
  `windows-server-2019`.
- `domain` — the NetBIOS/DNS domain the host claims to belong to;
  defaults to `WORKGROUP`.
- `hostname` — the host's own name; defaults to the agent's own
  hostname.

Four personas ship (`Personas()` in `persona.go`): `windows-server-2019`,
`windows-server-2022`, `windows-11`, and `samba-ubuntu-2204`. The Samba
persona sets no version block at all (`HasVersion: false`), matching real
Samba, which never sends `NTLMSSP_NEGOTIATE_VERSION`. An unrecognized
`persona` value falls back to the default and logs a message rather than
failing the sensor.

Setting `domain` to a real Active Directory domain name is what makes
these honeypots convincing inside an enterprise: a server claiming
membership in a domain that is not the intruder's own is discounted
immediately, while `windows-server-2019` inside `WORKGROUP` reads as
just another unmanaged box.

One limitation is intentional and recorded here so it isn't "fixed" by
accident: Windows has shipped with SMB1 disabled by default since 2017,
so a host that answers SMB1 while claiming a modern Windows persona is
mildly implausible. The SMB1 path (`agent/internal/sensors/smb1.go`)
exists deliberately anyway, because it is what captures NTLMv1 responses
from legacy clients that still speak it.

## Known protocol gaps

Defects in the SMB and NTLM wire encodings that are known and deliberately
deferred are recorded here, because a honeypot whose whole premise is "no
wire field may lie about another" should not keep its own known lies in a
private file.

The three listed in the previous release are closed: the SMB2 negotiate
response puts its security buffer where MS-SMB2 places it
(`TestSMB2NegotiateSelects21AndPutsTheSecurityBufferAt128`), the SMB1
legacy negotiate response carries the domain and computer names after the
challenge (`TestSMB1LegacyNegotiateResponseHasTheNTLMLayout`), and the
NTLM CHALLENGE sets `TARGET_TYPE_DOMAIN` or `TARGET_TYPE_SERVER`
(`TestChallengeFlagsAreTheOnesClientsRequire`).

One is open:

- **The SMB1 extended-security negotiate response sets `ChallengeLength`
  to the length of its security blob**, where MS-CIFS wants zero
  (`buildSMB1NegotiateResponse`, `agent/internal/sensors/smb1.go`).
