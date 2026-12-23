# Ticketing and notifications

Itopsy can open tickets in **Jira** (Cloud or Data Center / Server) and **ServiceNow** for findings, follow them, and verify fixes: when a ticket is closed, the next data collection checks whether the finding is really gone. A **webhook** posts the same events to a chat or an automation.

Everything runs on the hub, so it works while nobody is signed in. Set it up in the UI under **Integrations → Ticketing and notifications** (administrators only).

## Requirements

- The UI must reach the hub (`ITOPSY_ADMIN_TOKEN`).
- The hub needs `ITOPSY_SECRETS_KEY` to store credentials. They are encrypted with it (AES-256-GCM) in `secrets.json` in the hub's data directory, and the API never returns them ([configuration.md](configuration.md)).
- The hub must reach the tracker. In an air-gapped network that means an on-premises Jira Data Center or ServiceNow instance, or a proxy.

## How it works

1. **Findings snapshots.** After each ingestion (and at least every 15 minutes), the UI sends the current findings to the hub. The hub keeps the last 100 distinct snapshots ([api.md](api.md)).
2. **Tickets.** An administrator clicks **Create Jira ticket** or **Create ServiceNow ticket** on a finding in **Mitigations**, or an automatic rule opens tickets for findings at least as severe as a chosen level. A finding gets at most one ticket per tracker.
3. **Status sync.** Every few minutes (10 by default), the hub reads the status of each ticket.
4. **Verification.** After each snapshot and each sync, the hub compares tickets with the latest findings and comments on the ticket when something changes:

| State | Meaning | What Itopsy does |
| --- | --- | --- |
| Open | Ticket open, finding still detected | Nothing |
| No longer detected | Ticket open, finding gone | Comments: close the ticket once the fix is confirmed |
| Closed, awaiting verification | Ticket closed, no data collected since | Waits for the next collection round |
| Verified fixed | Ticket closed, finding gone | Comments: verified fixed; sends `verified` |
| Regressed | Finding detected after the ticket was closed and a collection round ran | Reopens the ticket and comments, or only comments if the tracker refuses; sends `regressed` |

A ticket counts as regressed only if an ingestion job finished **after** the ticket was closed and the finding was still in the snapshot taken after that job. Any successful ingestion counts as a collection round, including one from another agent: if a fix needs a specific machine to be re-scanned, run that agent (or wait for its next round) before closing the ticket.

A verified ticket whose finding comes back later is marked regressed and reopened.

Itopsy never closes tickets itself.

## Jira

| Setting | |
| --- | --- |
| Deployment | **Jira Cloud** (REST API v3, descriptions in Atlassian Document Format) or **Jira Data Center / Server** (REST API v2) |
| URL | e.g. `https://example.atlassian.net` or `https://jira.example.com` |
| Account email | Cloud only: the account the API token belongs to |
| Token | Cloud: an [API token](https://id.atlassian.com/manage-profile/security/api-tokens). Data Center: a personal access token |
| Project key, issue type | Where tickets are created; the issue type defaults to `Task` |
| Extra labels | Added to every ticket, besides `itopsy` and a per-finding label `itopsy-<hash>` |
| Priority per severity | Jira priority names, e.g. Critical → `Highest`. Leave empty if the project's create screen has no priority field |
| Reopen transition | Name of the transition that reopens an issue. Empty: the first transition that leads out of the Done category |

The account needs permission to create, comment on and transition issues in the project. **Test** checks the credentials and the project.

## ServiceNow

| Setting | |
| --- | --- |
| URL | e.g. `https://example.service-now.com` |
| User and password, or OAuth token | Basic authentication, or a bearer access token |
| Table | `incident` (default), or `sn_vul_vulnerable_item` where Vulnerability Response is installed |
| Assignment group, category | Optional fields of new records |
| Reopen state | The `state` value a reopened record gets, e.g. `2` (In Progress) for incidents. Empty: Itopsy only comments |

Records get `urgency` and `impact` from the severity (Critical 1/1, High 1/2, Medium 2/2, Low 3/3), `correlation_id` = `itopsy-<hash>` of the finding, and comments as work notes. A record counts as closed when it is no longer `active`. The account needs the rights to create, read and update records in the table (for example `itil` for incidents).

## Automatic tickets

Per tracker: **Create tickets automatically for findings at least** a severity, and **at most per day** (20 by default, counted per UTC day). After each new snapshot, the hub creates tickets for matching findings that have none, most severe first, until the daily cap. If the tracker refuses one, it stops and tries again with the next snapshot.

## Webhook

Posts events to a URL:

| Event | When |
| --- | --- |
| `new` | A finding appears (not on the very first snapshot) |
| `resolved` | A finding disappears |
| `verified` | A ticket is verified fixed |
| `regressed` | A ticket regressed |

Choose the events and a minimum severity. Formats:

- **Generic JSON**: `{"event", "message", "finding", "ticket", "snapshot", "time"}`. With a signing secret, the header `X-Itopsy-Signature: sha256=<hex>` carries the HMAC-SHA256 of the body; `X-Itopsy-Event` names the event. Use it with automation tools, SOAR platforms, or Microsoft Teams through a Power Automate flow.
- **Slack-compatible**: `{"text": "<message>"}`, for Slack incoming webhooks and compatible chats such as Mattermost or Rocket.Chat.

The webhook URL is stored as a secret, because chat webhook URLs work as credentials. Deliveries are attempted three times and never delay ingestion. **Test** sends a `test` event even while the webhook is disabled.

## Files

The hub keeps the settings in `integrations.json`, the tickets (with their last 20 events) in `tickets.json` and the snapshots in `findings/`, all in its data directory.
