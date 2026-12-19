# Contributing to kubectl-agentguard

Thanks for taking the time. Wrong findings and Kubernetes or AWS behaviour that the rules get wrong are as welcome as code.

## Before you start

- For a bug, open an issue with the command, the output and the smallest manifest or policy that reproduces it. Remove private names and account IDs first.
- For a feature, a new rule or a change of behaviour, open an issue first, so we can agree on the shape before you write the code. The rule IDs, the JSON report, the SARIF fingerprints and the exit codes are public contracts.
- For a vulnerability, or a manifest that evades a rule, do not open an issue: see [SECURITY.md](SECURITY.md).

The tool is read-only. A change that writes to a cluster, reads Secrets or uses the network in offline mode will not be accepted.

## Development

Everything runs in Docker; the host needs only `docker` and `make`.

```sh
make check             # gofmt, vet, golangci-lint, tests with -race, shellcheck and actionlint
make cover             # coverage with an 80 % floor
make test-integration  # against a real kube-apiserver and etcd (envtest)
make e2e               # the built binary on the examples
make vuln              # govulncheck
make release-dry-run   # everything a release builds, without publishing
```

`make check` must pass before a pull request is reviewed. Run `make test-integration` and `make e2e` when you change the live mode, a rule or the output.

[examples/README.md](examples/README.md) says how to update the expected output of the examples. A changed golden file is a changed output: say why in the pull request.

Design and the reasons behind it: [docs/architecture.md](docs/architecture.md).

## Pull requests

- One change per pull request, with a test that fails without it.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/): `feat: …`, `fix: …`, `docs: …`, `test: …`, `ci: …`, `chore: …`.
- Update the README when behaviour that a user sees changes.
- No new dependency without a reason.

By contributing, you agree that your contribution is licensed under the [Apache License 2.0](LICENSE), as the rest of the project is.

## Code of conduct

Participation is governed by the [Code of Conduct](CODE_OF_CONDUCT.md).
