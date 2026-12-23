# Change tracking and scheduled reports

Itopsy keeps a history of its findings and inventory, shows what changed between two points in time, and can email a summary on a schedule.

## Snapshots

After each ingestion (and at least every 15 minutes), the UI computes the findings and sends them to the hub with the inventory counts (hosts, devices, users, components and so on). The hub stores a new snapshot only when a finding or a count changed, and keeps the last 100 in `findings/` in its data directory. Set `ITOPSY_SNAPSHOTS=off` on the UI to stop this ([configuration.md](configuration.md)).

Each finding is compared by its id. A finding is:

- **new** when it was not in the older snapshot;
- **resolved** when it is no longer in the newer one;
- **changed** when its severity, title or the set of affected objects changed.

## What changed

The **What changed** page (in the menu, for every signed-in user) compares two snapshots: by default the previous and the latest. Pick other snapshots from the lists to compare any two. It shows new, resolved and changed findings, with links to Mitigations, and the inventory types whose counts changed.

MCP clients get the same data from the `findings_diff` tool ([mcp.md](mcp.md)), and automation from `GET /api/v1/findings/diff` ([api.md](api.md)).

## Scheduled report

The hub emails a report daily or weekly. It works while nobody is signed in, and recipients don't need an Itopsy account. The report contains:

- the number of findings by severity;
- new and resolved findings since the previous report (up to 20 of each);
- inventory changes;
- the most severe current findings (up to 25), at least as severe as the level you choose, with their first remediation step;
- the tickets by state, and the regressed ones ([ticketing.md](ticketing.md)).

The first report has no change section. Reports are in English.

### Set up

1. Configure SMTP on the hub (below) and restart it.
2. In the UI, open **Integrations → Ticketing and notifications → Scheduled report** (administrators only).
3. Enter the recipients, the schedule and the minimum severity, and enable the report. **Preview** shows the report as it would be sent now; **Send now** sends it immediately.

The hour is in the hub's time zone (`TZ` in `.env`, UTC by default). If the hub is down at the scheduled time, it sends the report when it comes back, up to two hours late; after that it waits for the next occurrence. If sending fails, the error is shown in the settings and the hub tries again at the next occurrence.

### SMTP

| Environment variable | Default | Meaning |
|---|---|---|
| `ITOPSY_SMTP_HOST` | | Mail server. Reports are off while it is unset |
| `ITOPSY_SMTP_PORT` | `587` (`465` with `tls`) | Port |
| `ITOPSY_SMTP_TLS` | `starttls` | `starttls` (required: sending fails if the server doesn't offer it), `tls` (implicit TLS, usually port 465) or `none` (only for a relay on a trusted network) |
| `ITOPSY_SMTP_USERNAME`, `ITOPSY_SMTP_PASSWORD` | | Credentials, if the server needs them (PLAIN authentication, only over TLS) |
| `ITOPSY_SMTP_FROM` | | Sender address, e.g. `Itopsy <itopsy@example.com>` |
| `ITOPSY_PUBLIC_URL` | | The UI's address, e.g. `https://itopsy.example.com`: the report links to it. Without it, the report has no links |

In an air-gapped network, use an internal mail relay.

### Security notes

- The report contains finding titles and affected object names: send it only to addresses that may see them, and prefer an internal mail server.
- Finding text from the graph (for example AD descriptions or package names) is escaped in the HTML, and the preview is served with a Content-Security-Policy that blocks scripts.
- The SMTP password is an environment variable of the hub, like its other secrets. Keep `.env` private.
