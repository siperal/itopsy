# Licensing

Itopsy is open source under the [Apache License 2.0](LICENSE): the agent, the hub, the web interface, the Keycloak theme and the documentation. Every source file names its license in an `SPDX-License-Identifier` header.

## What this means for you

- **Use, change and embed** Itopsy freely, including in commercial and closed-source products and hosted services.
- **When you distribute it**, modified or not, include the license and the [NOTICE](NOTICE) file, keep the copyright notices, and mark the files you changed.
- **Patents**: contributors grant you a patent license for their contributions, as described in section 3 of the license.

This is a summary, not legal advice. The license text is authoritative.

If you mention Itopsy in a report, talk or article, we appreciate a mention of "Itopsy by Siperal" with a link to <https://www.siperal.com>.

## Earlier versions

Release v0.1.0 was published with the hub, web interface and Keycloak theme under AGPL-3.0-or-later with an attribution term. Copies of that release keep that license.

## No license fees

Itopsy has no paid edition, license keys or usage limits. Every feature is in the open-source code under the license above, for commercial and non-commercial use alike. Siperal Bilisim LTD funds the project by selling services around it: implementation, air-gapped deployment, maintenance, technical support with agreed response times, custom development and training (see [docs/support.md](docs/support.md)). Buying these services does not change the license you receive, and the license lets anyone else offer the same services.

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

"Itopsy" and the Itopsy logo identify the project published by Siperal Bilisim LTD. The open-source license does not grant rights to use them for other products. Names of third-party products are trademarks of their owners and are used only to describe compatibility; their mention does not imply endorsement.
