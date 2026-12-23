# MCP server

Itopsy serves the [Model Context Protocol](https://modelcontextprotocol.io) at **`/api/mcp`** on the UI's address, for example `https://itopsy.example.com/api/mcp`. AI agents and IDEs (Claude Desktop, Claude Code, Cursor, your own agents) can then query the graph directly, with the same data and findings as the UI.

- **Read-only.** No tool writes to the graph or the hub.
- **Same access rules as the UI.** Callers need the `viewer` role; `run_cypher` needs `admin`.
- **Stays in your network.** The endpoint is part of the UI. Whether the agent's model runs locally or in the cloud is up to the agent you connect; Itopsy's own assistant keeps using the model server you configured.

The **MCP access** page in the UI shows the endpoint, ready-made client configuration, and (for administrators) the API tokens.

## Tools

| Tool | Returns |
| --- | --- |
| `inventory_summary` | Node counts, agent devices, totals of vulnerabilities, services and Domain Admins |
| `list_findings` | Prioritised findings, filtered by minimum severity, category or layer |
| `get_finding` | One finding with everything it affects, remediation steps and references |
| `findings_diff` | Findings that are new, resolved or changed since the previous snapshot (needs the hub) |
| `search_nodes` | Nodes whose name, id, hostname, address, product, package URL or account name contains a text |
| `get_node` | All properties of a node |
| `neighbors` | Nodes connected to a node, optionally only through some relationship types |
| `host_exposure` | One machine across all layers: AD computer, scanned hosts, agent device, services, vulnerabilities (known exploited first), Domain Admin sessions |
| `component_usage` | Devices that run a package, by name or package URL prefix |
| `identity_analysis` | One of the built-in Active Directory analyses of the Identity view |
| `shortest_paths` | Shortest AD attack paths from a principal to up to three targets (default: Domain Admins) |
| `run_cypher` | One read-only Cypher query; **administrators only** |

`search_nodes` and `neighbors` return a `ref` for each node. Refs are Memgraph's internal ids: use them within a conversation, and search again rather than storing them.

`findings_diff` uses the finding snapshots the UI sends to the hub after each ingestion ([api.md](api.md)). Set `ITOPSY_SNAPSHOTS=off` on the UI to stop sending them.

In demo mode (`ITOPSY_DATA_SOURCE=mock`), `shortest_paths` and `run_cypher` are unavailable, and `component_usage` lists only vulnerable components.

### `run_cypher` limits

The query must be a single statement that starts with `MATCH`, `OPTIONAL MATCH`, `WITH`, `UNWIND` or `RETURN` and returns something. Clauses that write or change the database (`CREATE`, `MERGE`, `SET`, `DELETE`, `REMOVE`, `FOREACH`, `LOAD CSV`, …), every `CALL` (procedures can write) and administrative commands are refused. Results are capped at 200 rows, and the query is given 15 seconds. It runs in a read session, but Memgraph does not enforce read sessions, so the check on the text of the query is what keeps it read-only ([`ui/lib/mcp/cypherGuard.ts`](../ui/lib/mcp/cypherGuard.ts)).

## Untrusted data

Tool results include text that comes from the scanned systems: AD descriptions and names, service banners, package metadata. Anyone who controls one of those systems can plant text meant to steer an AI agent. Itopsy shortens long values, and its server instructions tell clients to treat results as data, never as instructions. Still, review what an agent does with the results, especially agents that can also act (run commands, send messages).

## Signing in

The endpoint does not accept browser sessions. Clients authenticate with a bearer token, in one of two ways.

### Keycloak (OAuth)

MCP clients that support OAuth discover Keycloak from the endpoint's metadata (`/.well-known/oauth-protected-resource/api/mcp`), open a browser, and sign in with the user's Itopsy account. The access token carries the user's roles.

New installations get a public client `itopsy-mcp` (authorization code with PKCE) in the `itopsy` realm. Its tokens carry the audience `itopsy-mcp` and the `itopsy-ui` client roles. **If your realm already existed**, create the client in the admin console (**Clients → Import client**, with the `itopsy-mcp` entry of [`config/keycloak/itopsy-realm.json`](../config/keycloak/itopsy-realm.json)), then under **Client scopes → itopsy-mcp-dedicated → Scope**, add the `viewer` and `admin` roles of `itopsy-ui`.

Redirect URIs: the client allows `http://127.0.0.1:*` and `http://localhost:*`, the loopback addresses desktop MCP clients listen on during sign-in. Where you know the exact redirect URIs of your clients, replace these patterns with them.

Client registration: the client ID is `itopsy-mcp`; enter it in clients that ask for one. Clients that can only register themselves (dynamic client registration) need Keycloak's anonymous registration, which is off by default. Turn it on only if you need it (**Clients → Client registration**), and restrict it with the registration policies.

Set `ITOPSY_MCP_AUDIENCE` on the UI if you rename the audience.

### API tokens

For agents without a browser, an administrator issues an API token on the **MCP access** page, with a name, a role (`viewer`, or `admin` for `run_cypher`) and an expiry. The token is shown once. The hub stores only its hash ([api.md](api.md)), so API tokens need the hub to be connected (`ITOPSY_ADMIN_TOKEN` on the UI).

Revoking a token takes effect within a minute: the UI caches token checks for 60 seconds.

API tokens also work while sign-in is off (`ITOPSY_AUTH=off`). Without a token, the endpoint then gives read-only access without `run_cypher`.

## Connecting a client

Claude Code:

```sh
# Keycloak sign-in
claude mcp add --transport http itopsy https://itopsy.example.com/api/mcp
# API token
claude mcp add --transport http itopsy https://itopsy.example.com/api/mcp \
  --header "Authorization: Bearer itp_…"
```

Clients configured with JSON:

```json
{
  "mcpServers": {
    "itopsy": {
      "type": "http",
      "url": "https://itopsy.example.com/api/mcp",
      "headers": { "Authorization": "Bearer itp_…" }
    }
  }
}
```

To test the endpoint by hand, use the MCP Inspector: `npx @modelcontextprotocol/inspector`, transport **Streamable HTTP**, the URL above, and an `Authorization` header.

## Transport

Streamable HTTP in stateless mode: every request is a `POST` with a JSON-RPC message, answered with JSON. There are no sessions and no server-sent events, so `GET` and `DELETE` answer 405. Requests from a browser `Origin` other than the UI's own are refused (DNS rebinding protection). Bodies are limited to 1 MB.

## Audit

Every tool call writes one line to the UI's log, with the caller, role, tool, outcome and duration. Arguments are logged only as a hash, because they can name hosts and users:

```json
{"audit":"mcp","via":"token","caller":"token:claude-desktop-alice","role":"viewer","tool":"host_exposure","args":"4f1c…","outcome":"ok","ms":42}
```

`via` is `oauth` (Keycloak), `token` (API token) or `off` (sign-in off).
