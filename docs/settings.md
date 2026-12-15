# Audit and settings

## Audit

Administrators can see who did what: changes made through a provider session,
access key or admin token, every action refused for lack of
permission, sign-ins and failed sign-ins, credential
reveals, agent enrollments and refused agent reports and enrollments,
newest first, filtered by action, actor, outcome and time range.

## Settings

**Access keys** shows who created each key and when it
was last used. Administrators can revoke keys and create new ones with
a label, role and optional expiry in days. Creation requires confirmation
within the last five minutes. Copy the key when shown. **Security**
(administrators): whether stored secrets are encrypted at rest, with the
steps to turn it on, whether the API runs in open mode, when
`F0_ADMIN_TOKEN` was last used, and how long credentials, incidents and
audit entries are kept.

**Server status**: GeoIP, enrollment, throttle.
Administrators also see a standing banner while the API runs in open
mode or without encryption at rest.
