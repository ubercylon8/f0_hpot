# Glossary

| Term | Meaning |
|---|---|
| **Token** | a deception artifact (URL, file, hostname, credentials…) tied to an alert |
| **Incident** | one recorded trigger of a token, with evidence (IP, headers, DNS query…) |
| **Incident group** | the incidents of one token from one source while the hits keep coming: it closes 24 hours after its last hit, and is acknowledged as one |
| **Tag, owner, placement, review date** | how you organise tokens: tags to filter and route alerts by, who answers for a token, where and how it was planted, and when to check it is still there |
| **Known network** | a network you name (a scanner, an office, a VPN range); incidents from inside it carry its label |
| **Suppression** | for a set time, the incidents from one network are recorded without alerting: it stops alerts, never detection |
| **Gateway** | public listener that catches token triggers (HTTP / DNS / SMTP) |
| **Agent** | endpoint software running honeypot sensors + local canary detectors |
| **Sensor** | one deception component on an agent (SSH, SMB, planted credential…) |
| **Access key** | a named credential for a person or an integration, with a role and an optional expiry |
| **Role** | what a person or key may do: `viewer`, `analyst`, `operator` or `admin` (see [permissions](API.md)) |

**Golden rule:** every sensor references a *managed token id*, so all
detections — network or agent-side — appear in the same incident feed and can
be revoked/alerted centrally.
