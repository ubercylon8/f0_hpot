# Dashboard

Start with unacknowledged incidents. Check the 24-hour and seven-day counters for changes in activity, then open [Incidents](incidents.md) to investigate a group.

![Dashboard showing incident trends, token counts and fleet status](img/console-dashboard.png)

## What to check

| Question | Where to look |
|---|---|
| What needs attention? | Recent incidents and agents waiting for approval |
| Is activity changing? | 30-day timeline, severity mix and incidents by token type |
| Where are hits coming from? | Top source addresses and countries |
| Which decoys are busiest? | The six tokens with the most hits |
| What is deployed? | Active tokens and online agents |

## When figures update

The API computes shared dashboard figures at most once every five seconds. Allow that interval plus the next poll after an acknowledgement, suppression or non-critical hit. A critical incident invalidates the cached figures immediately.

After upgrading an older database, country totals fill in as the background worker processes batches over the first few minutes.
