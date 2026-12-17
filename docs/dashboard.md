# Dashboard

The dashboard opens in **Triage**. Switch to **Overview** for trends and agent availability. The console remembers the choice in this browser when local storage is available.

![Triage view with severity links, unacknowledged incidents and a daily chart](img/console-dashboard.png)

## First campaign

The checklist tracks gateway health, an alert channel, an approved agent, a deployed file and a verified incident with delivery. Open [First campaign](coverage.md#first-campaign) to set up the test. Review [client evidence](client-evidence.md) to distinguish discovery from a tool request.

## Investigate a hit

1. Check **Needs review**. The counts include all unacknowledged incidents, even when a row is older than the newest page.
2. Choose a severity to open the matching [single incidents](incidents.md). Choose **View all** for the full unacknowledged list.
3. Open an incident to review the evidence before acknowledging it. The priority list shows up to five events on desktop and three on a phone. Within a severity, the newest appear first.

Check gateway warnings, offline agents and delayed deliveries before treating a quiet dashboard as evidence that nothing happened. The oldest pending alert may be much older than the other alerts in the queue.

## Review the trend

**Overview** puts the last 24 hours, active tokens and agent availability beside the review count. The availability indicator measures recent agent heartbeats. It cannot tell you whether every important host has an agent.

Choose **7D** or **30D**. The chart uses UTC calendar days, including today so far. In the seven-day overview, the dashed line shows the previous week. Expand **Daily totals** for individual counts without having to hover. The rolling 24-hour and seven-day counters can differ from calendar totals.

![Overview on a phone with the incident trend and delivery warning](img/dashboard-mobile-overview.png)

## Find the source

Select an address under **Top source IPs** to filter incidents. **Sources → Show world map** loads the incident origins map. With GeoIP enabled, **World map** is also available from the dashboard. Addresses can reflect a proxy, tunnel or scanner. The country totals on an upgraded database can take a few minutes to fill in.

The token leaderboard links to the six most active tokens. Source, token type and severity rankings cover all retained incidents. Changing the chart period only affects the chart.

## When figures update

While the tab is visible, the dashboard polls every 15 seconds and the console checks server status every 30 seconds. The API caches shared dashboard figures for up to five seconds. A critical incident invalidates the cache immediately. Allow a refresh after acknowledging an incident.

## Save an executive report

Choose **Executive report** on the dashboard. The preview takes a snapshot of open incidents, agent health, coverage and overdue reviews. **Refresh** replaces the snapshot. If either statistics or coverage is unavailable, refresh when both are available.

The chart compares the last seven complete UTC days with the preceding seven. Its four weekly totals exclude today and the partial day at the start of the dashboard series. Incident retention and collection gaps can affect these counts.

Choose **Print / Save PDF** and select **Save as PDF** in the browser. Disable browser headers and footers to omit the console address. The report contains aggregate counts and dates. Review it before sharing because it describes coverage gaps.
