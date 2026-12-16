# Your first incident

Start the [local demo](quick-start.md). You’ll create a tracking pixel, load it once and inspect the request.

## Create a Web Bug

1. Open **Tokens → New token**.
2. Keep **Web Bug** selected. Enter a memo such as `Local pixel test`.
3. Choose **Create token** and copy the tracking pixel URL.

For a preview before creation, choose **Guided setup** in the dialog. Select the type, choose **Configure token**, and enter its details. **Review artifact** shows the expected output and placement. Use **Back** to edit the draft. The console generates the token when you choose **Create token**.

![New token dialog with the Web Bug type selected](img/new-token.png)

## Trigger and verify

Open the copied URL in a new tab on the demo machine. The image is one pixel wide, so the page may look empty.

Return to **Incidents → Groups**. Expand the group for your memo. Look for a **medium** incident with the time and source of your request.

![Incident groups with severity and the number of unacknowledged hits](img/console-incidents.png)

If nothing appears, check that the URL points at the local gateway on port 18080. Then check [delivery troubleshooting](troubleshooting.md).

## Finish the exercise

Choose **ack** on the group. This acknowledges the hits you saw. A new hit will need a fresh review.

Stop the three demo processes with Ctrl+C. The API discards the in-memory database when it stops.

Next, [compare token types](TOKEN-TYPES.md) or [prepare a production server](production.md).
