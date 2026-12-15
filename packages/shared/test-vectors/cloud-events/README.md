# Cloud event bodies

Two bodies a cloud provider posts when a cloud decoy's identity is used, read
by the gateway's body reader tests, the API's ingest tests and the end-to-end
script. Both are taken from the providers' public documentation. Nothing here
was captured from a live account, and nothing is ever exercised against one.

Every address is moved to the RFC 5737 documentation ranges. Account,
subscription and tenant ids are the providers' own documented placeholders
(`123456789012`, the `aaaa0a0a-…` and `cccc2222-…` GUIDs, the zero GUID). The
only real domains are the service names the provider itself writes in an
event (`sts.amazonaws.com`, `portal.azure.com`, `api.loganalytics.io`), kept
because they identify the provider, not an operator. Access key ids keep the
documented `…EXAMPLE` suffix.

## `aws-cloudtrail-api-call.json`

An "AWS API Call via CloudTrail" event as EventBridge delivers it to an API
destination: the envelope around one CloudTrail record.

Sources:

- Envelope: Amazon EventBridge Events Reference, "AWS service event
  metadata" (`https://docs.aws.amazon.com/eventbridge/latest/ref/events-structure.html`):
  the field list and the example event's `version` and `id`.
- `detail-type`: Amazon EventBridge User Guide, "AWS service events delivered
  via AWS CloudTrail" (`…/eventbridge/latest/userguide/eb-service-event-cloudtrail.html`).
- `detail`: AWS CloudTrail User Guide, "CloudTrail log file examples"
  (`https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-examples.html`),
  the first Amazon EC2 example (IAM user `Mateo`, `StartInstances`).
- `userAgent` and the host: AWS STS API Reference, "GetCallerIdentity"
  (`https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html`),
  example 1's request.

Changed from the sources:

| Field | Documented | Here | Why |
|---|---|---|---|
| `source` | `aws.ec2` (example) | `aws.sts` | the call is an STS call |
| `account` | `111122223333` (envelope example) | `123456789012` | the record's own account |
| `time` | `2017-12-22T18:43:48Z` | `2023-07-19T21:17:28Z` | the record's `eventTime` |
| `region` | `us-west-1` | `us-east-1` | the record's `awsRegion` |
| `resources` | an instance ARN | `[]` | "API calls with AWS CloudTrail do not include resource ARNs" (same page) |
| `detail.userIdentity.sessionContext` | present (console session) | removed | an access key call has no console session |
| `detail.sessionCredentialFromConsole` | `"true"` | removed | as above |
| `detail.eventSource` | `ec2.amazonaws.com` | `sts.amazonaws.com` | the decoy's first call is `sts:GetCallerIdentity`, which needs no permission (STS page) |
| `detail.eventName` | `StartInstances` | `GetCallerIdentity` | as above |
| `detail.sourceIPAddress` | `192.0.2.0` | `203.0.113.10` | a host address in an RFC 5737 range, distinct from the gateway's in tests |
| `detail.userAgent` | an AWS CloudShell CLI string | the STS page's CLI string | a caller outside AWS |
| `detail.requestParameters`, `responseElements` | instance sets | `null` | `GetCallerIdentity` takes no parameters; read-only calls record no response |
| `detail.readOnly` | `false` | `true` | `GetCallerIdentity` is read-only |
| `detail.tlsDetails.clientProvidedHostHeader` | `ec2.us-east-1.amazonaws.com` | `sts.amazonaws.com` | the STS page's request host |

No `errorCode`: `GetCallerIdentity` succeeds whatever the identity's
permissions. Tests that need one add it to a copy.

## `azure-log-alert-v2.json`

A common alert schema notification from a log search alert rule (API version
2020-05-01 and later, "Log Alerts V2"), as an action group's webhook posts it.

Source: Azure Monitor, "Sample alert payloads"
(`https://learn.microsoft.com/azure/azure-monitor/alerts/alerts-payload-samples`),
section "Sample test action `Log alert V2`". Field meanings: "Common alert
schema" (`https://learn.microsoft.com/azure/azure-monitor/alerts/alerts-common-schema`).

Changed from the source:

| Field | Documented | Here | Why |
|---|---|---|---|
| `allOf[0].searchQuery` | `Heartbeat` | a query on `AADServicePrincipalSignInLogs` for the zero GUID | the decoy alerts on its service principal's sign-ins |
| `allOf[0].dimensions` | `Computer: test-computer` | `AppId` (zero GUID), `IPAddress: 198.51.100.7`, `ResultType: "0"`, `ResourceDisplayName: "Microsoft Graph"`, `CreatedDateTime: 2025-04-15T17:58:41.512Z` | the dimensions the module splits on; the sign-in precedes `firedDateTime` |
| `allOf[0].metricValue` | `3.0` | `1.0` | one sign-in |

Kept as documented although they no longer match the query: the four
`linkTo…` URLs (they still name `Heartbeat` and `test-computer`) and
`configurationItems`. The reader takes nothing from them.
