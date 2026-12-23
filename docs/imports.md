# Imports

You do not need agents to use Itopsy. Existing scan results can be uploaded on the **Agents & Imports** page, or posted to the hub API. Each upload becomes an ingestion job, exactly like an agent bundle, and correlation runs afterwards.

| Type | File | Device name | Produce it with |
|---|---|---|---|
| `nmap` | nmap XML, or an Itopsy `nmap.json` | optional | `nmap -sV -O -oX scan.xml <targets>` |
| `cyclonedx` | CycloneDX JSON SBOM | **required** | `syft dir:/srv -o cyclonedx-json` |
| `spdx` | SPDX JSON SBOM | **required** | `syft dir:/srv -o spdx-json` |
| `grype` | Grype JSON report | recommended | `grype sbom:bom.json -o json` |
| `vex` | OpenVEX or CycloneDX VEX JSON | no | `vexctl create`, or your vendor's VEX documents |
| `ad` | BloodHound-format `.zip` or one `.json` | no | SharpHound, RustHound-CE, or another BloodHound CE-compatible collector |
| `azurehound` | AzureHound `.json` | no | `azurehound list az-ad -t <tenant> -a <app id> -o entra.json`, secret in `AZUREHOUND_SECRET` |
| `aws` | Itopsy AWS snapshot `.json` | no | `itopsy-collector` with `collect: aws` (writes `intel/aws/<account>.json`) |
| `azure` | Itopsy Azure snapshot `.json` | no | `itopsy-collector` with `collect: azure` (writes `intel/azurerm/<tenant>.json`) |
| `gcp` | Itopsy GCP snapshot `.json` | no | `itopsy-collector` with `collect: gcp` (writes `intel/gcp/<service account>.json`) |
| `opengraph` | BloodHound OpenGraph `.json`, or a `.zip` of them | no | Any OpenGraph collector (GitHub, Okta, Jamf, SQL Server…) |
| `bundle` | An agent's intel `.tar.gz` | from the bundle | A collector run without upload |

## The device name

SBOMs and Grype reports describe software *on a machine*, so they need a device name. It becomes the `Device` node that the software hangs off. Use the machine's hostname: correlation then links the device to its Active Directory computer and to the host nmap found ([correlation.md](correlation.md)).

Upload the CycloneDX SBOM before the Grype report of the same device. Grype matches are attached to the components the SBOM created.

## VEX

A VEX (Vulnerability Exploitability eXchange) document says whether a product is really affected by a vulnerability. Import one to stop matches that don't apply from cluttering the findings, for example a vulnerable function your application never calls. Itopsy reads [OpenVEX](https://openvex.dev) and CycloneDX VEX (a CycloneDX JSON document with a `vulnerabilities` array and `analysis`).

- Each statement names a vulnerability (CVE, GHSA… or an alias) and packages by package URL. Qualifiers such as `?arch=amd64` are ignored, and a package URL without a version covers every version.
- Statements are global: they apply to every device with a matching package, also to matches found later.
- `not_affected` and `fixed` remove the match from the findings; it is listed in the *suppressed by VEX* finding instead ([findings.md](findings.md)). `affected` and `under_investigation` keep it.
- A statement replaces an older one for the same vulnerability and package, by timestamp. To bring a match back, import a newer statement with status `affected`.
- CycloneDX states map to: `not_affected` and `false_positive` → not affected, `resolved` → fixed, `exploitable` → affected, `in_triage` → under investigation.

An agent bundle may carry a `vex.json` too.

## OpenGraph

[BloodHound OpenGraph](https://bloodhound.specterops.io/opengraph/developer/graph-data) is a generic format for nodes and edges, used by collectors for systems Itopsy has no connector for. Itopsy imports it into the same graph:

- Each node becomes an `OpenGraph` node keyed by its `id`. Its kinds and the payload's `source_kind` become labels (`GH_User`, `GitHub`), so they can be queried directly. A kind that Itopsy uses itself (`User`, `Computer`, `Host`…) is kept in the `og_kinds` property only, so imported data never passes for AD objects or scan results.
- Each edge becomes a relationship of its `kind`. Kinds that Itopsy uses itself, including the AD attack edges (`MemberOf`, `AdminTo`, `GenericAll`…), are refused.
- Edge endpoints resolve to OpenGraph nodes first, then to existing Active Directory objects: `match_by: id` against the `objectid` (SID or GUID), `name` and `property` against their properties. A GitHub or Okta collector can therefore point at your AD users and groups. An endpoint that matches nothing, or more than one node, is skipped and counted as unresolved in the job result.
- Properties may be strings, numbers, booleans or arrays of one of those; anything else is dropped with a warning in the hub log. `name`, `operatingsystem`, `distinguishedname` and `environmentid` are uppercased, as BloodHound does.
- A re-import updates nodes and edges and adds new ones; it never deletes. Each node and edge carries `lastseen`.

An agent bundle may carry payloads as `opengraph/*.json`. Imported nodes appear in search, the node details panel, the MCP tools and Cypher queries; the attack-path analyses do not traverse OpenGraph edges yet.

## Entra ID (AzureHound)

[AzureHound](https://github.com/SpecterOps/AzureHound) collects Entra ID over Microsoft Graph. Upload the JSON file of `azurehound list az-ad`, or of `azurehound list` (which adds Azure resources). See [connectors.md](connectors.md#entra-id) for the app registration it needs; the hub can also run it on a schedule.

- Tenants, users, groups, devices, applications, service principals and directory roles become `AZ` nodes, with group membership, ownership and role assignments ([data-model.md](data-model.md#entra-id-azurehound)).
- Azure resource kinds (`AZVM`, `AZKeyVault`, `AZSubscription`…) are skipped for now and counted as `not-ingested` in the job result.
- A role assignment whose principal is not in the export (a deleted or foreign principal) is counted as `unresolved`.
- An import replaces the tenant's objects: anything the previous export of the same tenant had and this one lacks is removed.

An agent bundle may carry exports as `azure/*.json`.

## AWS

The AWS snapshot is Itopsy's own format (`"format": "itopsy-aws"`), one file per account, written by the collector ([connectors.md](connectors.md#aws)). To collect without a hub, for example in an air-gapped setup, run the agent on a machine that can reach AWS with `collect: aws`, `serialize: "!"` and no `server.url`, then upload `intel/aws/<account>.json`.

The import replaces the account's objects, except in parts the snapshot records as unreadable (its `errors` list: a failed region, denied IAM or S3 calls). An agent bundle may carry snapshots as `aws/*.json`.

## Azure

The Azure snapshot is Itopsy's own format (`"format": "itopsy-azure"`), one file per tenant, written by the collector ([connectors.md](connectors.md#azure)). It is not an AzureHound file: AzureHound exports go to the `azurehound` type. To collect without a hub, run the agent on a machine that can reach Azure with `collect: azure`, `serialize: "!"` and no `server.url`, then upload `intel/azurerm/<tenant>.json`.

The import replaces the objects of the subscriptions it lists, except in parts the snapshot records as unreadable (its `errors` list, e.g. a denied key vault listing). An agent bundle may carry snapshots as `azurerm/*.json`.

## GCP

The GCP snapshot is Itopsy's own format (`"format": "itopsy-gcp"`), one file per collecting identity, written by the collector ([connectors.md](connectors.md#gcp)). To collect without a hub, run the agent on a machine that can reach Google Cloud with `collect: gcp`, `serialize: "!"` and no `server.url`, then upload `intel/gcp/<service account>.json`.

The import replaces the objects of the projects it lists and the IAM bindings of the policies it read, except in parts the snapshot records as unreadable (its `errors` list). An agent bundle may carry snapshots as `gcp/*.json`.

## Tips

- **nmap**: keep reverse DNS on (do not pass `-n`) so hosts get names; that is what links them to AD computers. Use `-sV` for service versions; without it, services cannot be matched to vulnerabilities, and an unfingerprinted scan never overwrites a fingerprinted one.
- **Active Directory**: upload the whole collector zip at once. Relationships between objects in different files of the same export are resolved together.
- **Size**: uploads are limited to 2 GiB.

## From the command line

```sh
curl -H "Authorization: Bearer $ITOPSY_ADMIN_TOKEN" \
     --data-binary @scan.xml \
     "https://itopsy-hub.example.internal:8090/api/v1/import?type=nmap"

curl -H "Authorization: Bearer $ITOPSY_ADMIN_TOKEN" \
     --data-binary @bom.json \
     "https://itopsy-hub.example.internal:8090/api/v1/import?type=cyclonedx&device=web-01"
```

The response is the queued job. Poll `GET /api/v1/jobs` for its result; see [api.md](api.md).
