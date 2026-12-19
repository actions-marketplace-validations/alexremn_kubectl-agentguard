# Security Policy

## Supported versions

kubectl-agentguard is pre-1.0; only the latest released minor receives fixes.

## Reporting a vulnerability

Please report security issues **privately** via a GitHub Security Advisory:

https://github.com/alexremn/kubectl-agentguard/security/advisories/new

or by email to **security@doneright.dev**.

Do **not** open a public issue for a suspected vulnerability.

We aim to acknowledge reports within **7 days** and to provide a remediation
plan or fix timeline shortly after triage.

## Scope

### Live mode: list requests only

Without `-f`, `audit`, `explain` and `suggest` send only `list` requests, and
only to the API server named in your kubeconfig: Roles, ClusterRoles,
RoleBindings, ClusterRoleBindings, ServiceAccounts and the pod-running workload
kinds. They never read Secrets and never create, change or delete anything.
There is no telemetry and no background service. A credential plugin configured
in your kubeconfig runs as it does for `kubectl`.

`suggest` prints a proposed role to standard output. It applies nothing; review
the proposal before you do.

### Offline mode: untrusted manifests, no network

With `-f`, the tool reads only the files and directories given to `-f` and
`--iam-dir`. It does not load a kubeconfig and makes no network calls.

Those files are treated as hostile, because in a pull request anyone can write
them. Their content is parsed, never executed; symbolic links inside a given
directory are not followed; and a file named by a manifest or a Terraform file
is not read. Control characters in names are replaced before they reach a
terminal.

### GitHub Action

The Action downloads a release with `gh` from this repository and verifies the
archive against the `checksums.txt` of the same release. That detects a
corrupted or swapped archive, not a compromised release. The token goes to `gh`
only, not to the audit. While the tool prints, workflow commands are disabled,
so text in a manifest cannot act as one.

### What we want to hear about

- Any request to a cluster other than `list`, or any read of a Secret.
- Any path where the tool sends data **anywhere other than** the configured API
  server, or uses the network in offline mode.
- Manifest, Terraform or JSON input that makes the tool execute something, read
  a file outside the given paths, crash, or run without bound.
- Input that injects terminal escape sequences, GitHub workflow commands, or
  YAML beyond the proposed roles into the output.
- Leakage of credentials, tokens or kubeconfig contents into output, logs or
  error messages.
- A way around the Action's input validation or checksum verification.
- A dangerous permission that a rule (AG001-AG008) documents but misses, where
  the manifest is written to evade it: for a gate, a false negative is a
  security bug. The gaps listed under "Limits" in the README are known.
