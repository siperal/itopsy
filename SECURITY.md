# Security policy

Itopsy stores sensitive information about the networks it maps, and its agents run with elevated rights. We take vulnerabilities in it seriously.

## Reporting a vulnerability

Please **do not** open a public issue, pull request or discussion for a security problem.

Report it privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Include:

- the affected component (agent, hub, UI) and version or commit;
- what an attacker can do, and what access they need first;
- steps to reproduce, or a proof of concept;
- any suggestion for a fix.

We aim to acknowledge a report within 5 working days and to agree on a disclosure timeline with you. We will credit you in the release notes unless you prefer otherwise.

## Scope

In scope: the code in this repository (agent, hub, UI, ingestion, correlation, the tool distribution mechanism) and the images built from it.

Out of scope, but please report them upstream:

- vulnerabilities in the third-party tools Itopsy runs (nmap, Syft, Grype, RustHound-CE, PEASS-ng) or in Memgraph and Ollama;
- findings that require an already authenticated administrator to attack their own installation, unless they cross a documented trust boundary.

Known limitations, such as the hub's static shared tokens, are listed in [docs/security.md](docs/security.md). Reports that show a practical way to make them worse are still welcome.

## Supported versions

Itopsy is in its 0.x series. Security fixes go into the latest release only; upgrade to receive them.
