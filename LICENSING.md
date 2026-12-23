# Licensing

Itopsy is open source. Different parts use different licenses, chosen so that the agent you install on many machines is as permissive as possible, and the server-side product stays open when someone offers it as a service.

| Path | License | Covers |
|---|---|---|
| `collector/` | [Apache-2.0](collector/LICENSE) | The agent (`itopsy-collector`), the ingestion and correlation code, and the tool catalog |
| `collector/internal/hub/`, `collector/cmd/server/` | [AGPL-3.0-or-later](LICENSE) | The hub (`itopsy-server`) |
| `ui/` | [AGPL-3.0-or-later](LICENSE) | The web interface |
| `keycloak/` | [AGPL-3.0-or-later](LICENSE) | The Keycloak sign-in theme |
| Everything else (docs, compose files, samples, config) | [AGPL-3.0-or-later](LICENSE) | |

Every source file names its license in an `SPDX-License-Identifier` header. When the table and a header disagree, the header wins.

The AGPL parts carry one additional term, described under [Attribution](#attribution).

## What this means for you

- **Using Itopsy unmodified** inside your organisation carries no obligations.
- **Modifying the hub or UI for internal use** does not oblige you to publish your changes to the world. The AGPL does require you to offer the modified source code to the people who use that version over a network, which can include employees and contractors.
- **Embedding the agent** (or the ingestion code) in another product is allowed under Apache-2.0, with attribution (see [collector/NOTICE](collector/NOTICE)).
- **Offering a modified hub or UI to others over a network**, for example as a hosted service, requires you to offer those users the modified source code under the AGPL, and to keep the attribution.

This is a summary, not legal advice. The license texts are authoritative.

## Attribution

Under section 7(b) of the AGPL, modified versions of the AGPL parts, and works containing them, must keep this line in the source code and in the legal notices of their user interface:

> Based on Itopsy by Siperal Bilisim LTD, https://www.siperal.com

The binding text is in [NOTICE](NOTICE). The UI shows the line on its **Legal** page, linked from the sidebar, so a modified version complies by leaving that page and link in place. If you run a modified version, also point `SOURCE_URL` in [ui/lib/legal.ts](ui/lib/legal.ts) at your source code.

The Apache-2.0 parts have no additional term: keep the copyright notices and [collector/NOTICE](collector/NOTICE), as that license requires.

If you use Itopsy unmodified, or mention it in a report, talk or article, you owe no credit, but we appreciate a mention of "Itopsy by Siperal" with a link to <https://www.siperal.com>.

## No license fees

Itopsy has no paid edition, license keys or usage limits. Every feature is in the open-source code under the licenses above, for commercial and non-commercial use alike. Siperal Bilisim LTD funds the project by selling services around it: implementation, air-gapped deployment, maintenance, technical support with agreed response times, custom development and training (see [docs/support.md](docs/support.md)). Buying these services does not change the license you receive, and the licenses let anyone else offer the same services.

## Bundled components

The fonts in `ui/public/fonts/` are under the SIL Open Font License 1.1, with their license texts next to them. Container images carry the licenses of the libraries compiled into them in `/licenses`; the UI also lists its own on the **Legal** page.

## Third-party tools

Itopsy does not include or redistribute the scanners it runs. The hub downloads them from their vendors when an operator asks it to (see [docs/tools.md](docs/tools.md)), and each tool stays under its own license:

| Tool | License |
|---|---|
| [Syft](https://github.com/anchore/syft), [Grype](https://github.com/anchore/grype) | Apache-2.0 |
| Grype vulnerability database | Public advisory data compiled by Anchore; see Anchore's terms and those of the advisory sources |
| [RustHound-CE](https://github.com/g0h4n/RustHound-CE) | MIT |
| [PEASS-ng](https://github.com/peass-ng/PEASS-ng) | MIT |
| [Nmap](https://nmap.org) | Nmap Public Source License (installed from your OS packages) |

Review these licenses before you deploy the tools, especially the Nmap license if you build a commercial product on top of Itopsy.

The same applies to the services the compose file starts from their official images (for Keycloak, with the Itopsy sign-in theme added): [Memgraph](https://memgraph.com) (the graph database), [Keycloak](https://www.keycloak.org) (sign-in, Apache-2.0) with [PostgreSQL](https://www.postgresql.org) (PostgreSQL License) and, optionally, [Ollama](https://ollama.com) and the language model you pull into it. They are not part of Itopsy and come with their own license terms, which matter most if you plan to offer Itopsy as a hosted service.

## Trademarks

"Itopsy" and the Itopsy logo identify the project published by Siperal Bilisim LTD. The open-source licenses do not grant rights to use them for other products. Names of third-party products are trademarks of their owners and are used only to describe compatibility; their mention does not imply endorsement.
