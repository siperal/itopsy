# ad: BloodHound CE JSON → Memgraph

This package imports BloodHound Community Edition JSON, as written by RustHound-CE or SharpHound, into Memgraph. Its schema matches BloodHound CE's, so existing BloodHound Cypher queries work on Itopsy's graph without changes.

`IngestAd(ctx, dir, session)` reads every `*.json` file in `<dir>/ad`, detects the object type from each file's `meta.type`, and imports it. The hub calls it for agent bundles and for `type=ad` imports (a zip of the JSON files).

## Files

| File | Contents |
|---|---|
| `models.go` | JSON shapes. `Properties` is passed through as-is (`SET n += props`); everything needed for edges is typed |
| `files.go` | Detects the type of one file and dispatches it to the importer |
| `importer.go` | Collects nodes and edges across all files, then `Flush()` writes stub nodes before any relationship, so file and edge order never matter. Every query is batched with `UNWIND $rows`, 2,000 rows at a time |
| `cypher.go` | Query templates, `labelFor` and `sanitizeIdentifier` |
| `ingest.go` | `IngestAd`, the entry point |

An ACE's `RightName` becomes the relationship type. Cypher cannot take a relationship type as a parameter, so the name is restricted to `[A-Za-z0-9_]` and then built into the query string.

## Schema

Nodes carry `:Base` plus a type label: `User`, `Computer`, `Group`, `Domain`, `OU`, `GPO`, `Container`, `EnterpriseCA`, `RootCA`, `AIACA`, `NTAuthStore`, `CertTemplate`. They are keyed on `objectid`.

Relationships:

- every ACE `RightName` (except `GetChanges` and `GetChangesAll`, which are folded into `DCSync`);
- `Contains`, `MemberOf` (group members and primary group), `GPLink`;
- `AllowedToDelegate`, `AllowedToAct`, `HasSIDHistory`, `SQLAdmin`, `DumpSMSAPassword`;
- `HasSession` (sessions, privileged sessions and registry sessions);
- `DCSync`, derived when one principal holds both `GetChanges` and `GetChangesAll` on the same object;
- `AdminTo`, `CanRDP`, `ExecuteDCOM`, `CanPSRemote`, expanded from GPO changes onto the computers they affect;
- `PublishedTo`, `HostsCAService`, `RootCAFor`, `NTAuthStoreFor`;
- `TrustedBy`.

References to objects outside the export (foreign-domain SIDs, well-known SIDs, objects outside the collection scope) get a stub `:Base` node labelled from `PrincipalType` or `ObjectType`. Stubs never overwrite a real node's properties.

After the AD import, `internal/correlate` links `Computer` nodes to the `Device` and `Host` nodes of the same machine with `SAME_AS` (see [docs/correlation.md](../../../docs/correlation.md)).

## Limitations

1. **Trusts use the legacy model.** BloodHound CE 7.4 and later replace `TrustedBy` with `SameForestTrust` and `CrossForestTrust`, whose abuse conditions depend on SID filtering, quarantine and trust type. This importer keeps the older `TrustedBy` edge, which points in the direction of access (opposite to the trust direction), built from the raw `TrustDirection` field. Check the mapping in `ImportDomains` against a trust you know before relying on cross-domain paths.
2. **AD CS is imported as base objects only.** There is no `IssuedSignedBy` edge (it needs certificate-chain matching) and no ESC1–ESC13 edges yet.
3. **Large exports.** Watch the `flushing N stub node(s)` line in the log. A stub count much larger than the number of real objects usually means the export is incomplete or references another domain.
