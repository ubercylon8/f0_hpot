# Manage alert channels

Choose **Add channel** to configure a webhook, email, syslog, Elasticsearch or Loki destination.

![Alert Channels before the first destination is added](img/doc-channels.png)

## Preview email alerts

Choose **Preview emails** to inspect the incident, single-source digest, multiple-source digest, system alert and channel test in HTML or plain text. These examples use fictional data and the default subject prefix. Links are inactive. To verify SMTP delivery, use **test** on the configured email channel.

## Test or edit a destination

Every channel has **edit**, a **test** button, and an enable switch
(disabling resets the failure counter); failing channels show a failure
badge. The edit form shows a stored secret as an empty field marked
"unchanged": leave it empty to keep the stored value, or type a new one
to replace it.

Changing where a channel sends (its URL, or the SMTP host
or port) needs the secret typed again, and the form says so under the
secret field: a kept secret is never sent to a new destination. A viewer
or analyst sees a channel's URL as its scheme, host and port only
(`https://hooks.example.com/…`); operators and admins see all of it.

Each webhook shows how it proves itself to its receiver: "HMAC
signature" or "Legacy secret header". A legacy webhook offers **Switch
to HMAC**; update the receiver to verify `x-f0-signature-256` first
(`docs/ALERTING.md`, "Moving a webhook to HMAC"). A new webhook is
always HMAC. **Token tags (any of)** limits a channel to the incidents
and digests of tokens that carry at least one of up to 32 tags, so a
team can receive only the alerts of the decoys it owns; the card names
them.

System alerts are not held back by it. Turning a channel off,
deleting it, pointing it elsewhere or narrowing what it takes is
announced to the channels that took system alerts before the change
(`channel_changed`); keep more than one channel with system alerts on,
since the last one has nobody left to tell.

## Read an email alert

The subject includes the channel prefix, severity and activity. A digest
such as **[HIGH] 6 more hits on SMB honeypot** counts additional hits
after the initial notification. Its UTC window covers those additional
hits. The latest sensor and ATT&CK techniques describe the latest event.
A digest covering multiple addresses shows the distinct count and the
most frequent sources.

Incident emails can show a reporting agent, a breadcrumb match or cloud
evidence. The source address is the one observed by the listener. A local
tunnel can make a remote connection appear to come from loopback.

Set `F0_CONSOLE_URL` to the HTTPS origin of the console to include a
review link. The link requires normal console access and carries only the
incident identifier. A digest links to its latest incident. System and
channel test messages have no incident link.

Each message includes HTML and plain text. The HTML uses inline styles
and no external images. The plain text retains the event summary and
protocol fields. Choose **test** to check delivery without creating an incident.
