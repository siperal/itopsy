# Contributing to Itopsy

Thank you for helping. Bug reports, documentation fixes, new finding rules, collectors and correlation improvements are all welcome.

## Before you start

- **Bugs**: open an issue with what you did, what you expected and what happened. Include the hub log, the job result from the Agents page, or `intel/debrief.log` from the agent, with secrets and internal names removed.
- **Security issues**: do not open a public issue. Follow [SECURITY.md](SECURITY.md).
- **Larger changes** (a new data source, schema changes, new dependencies): open an issue first, so we can agree on the approach before you invest time.

## Community and commercial support

Questions and bug reports in the issue tracker are answered on a best-effort basis by maintainers and contributors. If you need guaranteed response times, help with a deployment, or custom development, see [docs/support.md](docs/support.md). Contributions are reviewed the same way whether or not they come from a customer.

## Making a change

1. Fork the repository and create a branch.
2. Set up a development environment as described in [docs/development.md](docs/development.md).
3. Keep the change focused. Add or update tests: Go tests live next to the code (`*_test.go`), and correlation and tool-handling logic is designed to be testable without a database or network.
4. Run the checks:

   ```sh
   cd collector && gofmt -l . && go vet ./... && go test ./...
   cd ../ui && npx next typegen && npx tsc --noEmit && npx prettier --check app components lib
   ```

5. Update the documentation in `docs/` when behaviour, configuration or the data model changes.
6. Start every new source file with the SPDX header of its directory (see [docs/development.md](docs/development.md#license-headers)).
7. Open a pull request that explains the problem and the solution.

## Guidelines

- **Correlation and findings must stay conservative.** A false link or a false Critical finding costs users more than a missing one. Explain the evidence a new rule relies on.
- **No new network calls without need.** Itopsy must keep working in air-gapped networks. Anything that reaches the internet belongs on the hub, behind an explicit operator action, and needs an offline alternative.
- **Third-party tools are downloaded, never vendored.** Do not add tool binaries or scripts to the repository or the images.
- **Respect the reader's time.** Clear names and short comments that explain *why* over clever code.

## Sign your commits

Contributions are accepted under the license of the directory they change, including the [attribution term](LICENSING.md#attribution) of the AGPL parts (see [LICENSING.md](LICENSING.md)). To certify that you have the right to submit your work under that license, sign off every commit according to the [Developer Certificate of Origin](https://developercertificate.org/):

```sh
git commit -s -m "Describe the change"
```

This adds a `Signed-off-by: Your Name <you@example.com>` line to the commit message.

## Code of conduct

Everyone taking part in the project is expected to follow the [code of conduct](CODE_OF_CONDUCT.md).
