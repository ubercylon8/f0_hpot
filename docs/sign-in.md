# Sign in and confirm actions

If your administrator enabled [single sign-on](SSO.md#what-you-see), choose
**Sign in with** your provider. Your name or email and role appear at the
foot of the sidebar. The optional **f0_csv** link opens ProjectAchilles.
Access-key sign-in is off by default with single sign-on. **Use the admin
token** opens the emergency sign-in form.

A provider sign-in without a fresh authentication time lets you use
the console but asks for confirmation on the first sensitive action.
For provider confirmation, choose **Confirm**, sign in
through the provider with the same account and repeat the action within
five minutes. The console takes you back to the page you left.

**Settings → People** lets administrators end a person's sessions or
disable their account immediately. Confirm by clicking the action again.
**Enable** lets them sign in again. You cannot disable your own account.

For key sign-in, open the console URL printed by the installer and sign in with your access key (an
administrator creates one for you on the Settings page; the first one can
be made with `F0_ADMIN_TOKEN`). Signing in exchanges the key for a session
that lasts 12 hours; the browser keeps only the session cookie, never the
key, so you sign in again after 12 hours or after **Sign out**. The
sidebar shows who you are signed in as and your role.

What you can do depends on your role. Controls your role does not
allow are hidden or disabled, and an action refused by the API shows
"Your role does not allow this".

| Role | Can |
|---|---|
| `viewer` | see tokens, incidents, agents, alert channels, access keys (never a key itself) and server status; not captured credential values or the audit log |
| `analyst` | as viewer, plus acknowledge and annotate incidents and incident groups, and reveal captured credentials |
| `operator` | as viewer, plus acknowledge and annotate incidents and incident groups, manage tokens, agents, alert channels, known networks and suppressions; cannot reveal credentials |
| `admin` | everything, including access keys, releases and signing keys, and the audit log |

The console has a sidebar with ten pages (Audit appears for
administrators only); press `?` anywhere for keyboard shortcuts (`1–6`
jump to Dashboard, Tokens, Incidents, Agents, Alert Channels and
Settings, skipping Sources, Coverage, Breadcrumbs and Audit; `/`
focuses the search box).

**Confirming your key (step-up).** For a key session, showing a secret (a captured
credential, a breadcrumb's password, a cloud decoy's module or credentials
file), creating an access key, allowing an agent's re-enrollment or
approving an agent that waits for approval needs
your session to have confirmed its access key within the last 5 minutes.

Signing in confirms it; after that the console asks "Confirm your access
key", naming what you were doing, when you next do one of those things,
and does it once you type the key you signed in with. The key is
sent once and not kept.

Cancel, and nothing is revealed or created. A
session opened before this release is asked on its first reveal, and a
console tab still running the earlier release shows the sign-in screen
instead: sign in again. Confirming does not lengthen the session. Scripts
and the MCP server, which send their key with every request, are never
asked.
