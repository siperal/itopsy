# Security

Itopsy collects exactly the information an attacker wants: where your machines are, what they run, which accounts lead to Domain Admins. Treat an Itopsy installation as a tier-0 system, and read this page before you deploy beyond a lab.

## Authorised use only

The agent runs active network scans, collects Active Directory data and runs privilege-escalation audit scripts. Use it only on networks and systems you own or are explicitly authorised to assess. Inform your security operations team before deployment: nmap, RustHound-CE and PEASS are designed to look like an attacker's reconnaissance and will, correctly, trigger detections.

## Trust boundaries

| Component | Holds | Protect with |
|---|---|---|
| UI (port 3000) | Full read access to the graph; uploads and tool management through the hub proxy | Keycloak sign-in with `viewer` and `admin` roles ([authentication.md](authentication.md)); TLS in front of it for remote users |
| Keycloak (port 8080) | User accounts, passwords, sessions | A strong `KEYCLOAK_ADMIN_PASSWORD`, replaced by a permanent administrator; TLS; the admin console reachable only by administrators |
| Hub (port 8090) | Write access to the graph; the tool store agents execute from | TLS in front of it; strong, separate agent and admin tokens; network access only from agents and the UI |
| Memgraph (port 7687) | All data | Credentials (`MEMGRAPH_PASSWORD`); published on `127.0.0.1` only. Remove the port mapping if nothing outside the compose network needs it |
| Agents | Credentials in `collector.yaml` (agent token, optional domain account) | File permissions; a least-privileged domain account |
| Ollama (port 11434) | Questions and graph context while answering | Published on `127.0.0.1` only |
| Another model server (`ITOPSY_OPENAI_URL`), if configured | The same | Your responsibility: use one you trust with this data, and TLS if it is on another machine |

## Hardening checklist

- [ ] Replace every `CHANGE_ME` in `.env` with a random value (`openssl rand -hex 32`).
- [ ] Keep `ITOPSY_AUTH=keycloak`. Give most users the `viewer` role only; `admin` can import data and change the tools agents run.
- [ ] Before users connect from other machines, put the UI and Keycloak behind a TLS reverse proxy and set `ITOPSY_PUBLIC_URL` and `KEYCLOAK_URL` to the `https://` URLs.
- [ ] Replace Keycloak's bootstrap administrator with a permanent one, and consider requiring two-factor authentication for `itopsy-admins`.
- [ ] Before setting `HUB_BIND=0.0.0.0`, terminate TLS in front of the hub (reverse proxy or load balancer) and give agents an `https://` URL. Do not use `server.insecure` outside a lab.
- [ ] Restrict the hub port to agent networks with a firewall.
- [ ] Use a dedicated, read-only domain account for RustHound-CE, and protect `collector.yaml` (`chmod 600`).
- [ ] Rotate the agent token if an agent machine is compromised: set a new `ITOPSY_AGENT_TOKEN`, restart the hub, redeploy agents.
- [ ] Back up the `itopsy_hub_data` and `itopsy_memgraph_data` volumes, and protect the backups like the live data.

## What the code does to limit risk

- **Sign-in on every request.** The proxy in front of all pages and API routes requires a valid session and re-validates it with Keycloak every 5 minutes; each API route checks the role again. With a setting missing, the UI refuses every request instead of running open.
- **CSRF protection.** Session cookies are SameSite=Lax, and POST and DELETE requests from another origin are refused, also with sign-in turned off.
- **Separate tokens.** Agents can only upload results and download tools. Imports, tool management and status need the admin token, which stays on the UI server and never reaches the browser.
- **Narrow UI proxy.** The browser can reach only an allowlist of hub endpoints, with validated parameters.
- **Read-only graph access from the UI.** The UI runs a fixed set of queries in read-only sessions; it never executes Cypher from the browser or from the language model.
- **Upload checks.** Bundles are extracted with an allowlist of file names, regular files only and size limits; path traversal is refused.
- **Tool integrity.** The hub downloads tools only from URLs built from its catalog, verifies vendor checksums where vendors publish them, and refuses mismatches. Agents verify every file against the hub's SHA-256 before replacing anything. See [tools.md](tools.md).
- **Short-lived uploads.** The hub deletes an upload once it is in the graph, and failed ones after 7 days. They can contain credentials found by PEASS.
- **Serial writes.** One ingestion at a time, so concurrent uploads cannot interleave partial writes.
- **Local AI.** The assistant calls only the model server you configure: Ollama, or one with an OpenAI-style API. It has no tools, is limited to the security of your environment, and treats scan data as untrusted. See [assistant.md](assistant.md#what-it-will-and-will-not-do).

- **No placeholder secrets.** The hub, the UI and Keycloak refuse to start, or to serve requests, with a `CHANGE_ME` value.
- **Private results on agents.** The `intel/` folder and the files the agent writes there are readable by the agent's user only, and command lines with credentials are never logged.

## Known limitations

- Text planted in scan data can still mislead the assistant. Check its answers against the graph views before you act on them.
- There are two roles only, and no per-device or per-domain restrictions: a viewer sees the whole graph.
- The UI writes sign-in and sign-out events to its log, but keeps no audit log of who viewed what. Keycloak can record login events (**Realm settings → Events**).
- Hub tokens are not tied to users: the UI uses the admin token on behalf of every administrator.
- Hub tokens are static shared secrets, not per-agent credentials. A leaked agent token lets its holder upload fabricated results and download the tools the hub stores.
- The hub does not terminate TLS itself; use a reverse proxy.
- PEASS publishes no checksums. Its files are pinned by hash on first download, which protects agents from later tampering on the hub but not from a compromised vendor release.

Contributions in these areas are especially welcome.

## Reporting vulnerabilities

See [SECURITY.md](../SECURITY.md).
