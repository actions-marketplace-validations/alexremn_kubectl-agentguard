#!/usr/bin/env bash
# The script of the composite action in action.yml: installs the released
# kubectl-agentguard (or takes the binary it is given), writes the audit as
# SARIF to a file and prints it as a table to the log. Exits with the exit
# code of the audit: 0 clean, 2 findings at or above fail-on, 1 error.
#
# Environment: the AGENTGUARD_* variables and GH_TOKEN from action.yml, and
# the runner's RUNNER_OS, RUNNER_ARCH, RUNNER_TEMP and GITHUB_OUTPUT.
# Runs on the bash 3.2 of macOS runners too.

set -euo pipefail

# The token is for the download alone: no other program gets it.
gh_token="${GH_TOKEN:-}"
unset GH_TOKEN GH_ENTERPRISE_TOKEN

work=
trap '[[ -z "$work" ]] || rm -rf "$work"' EXIT

# esc keeps untrusted text inside one workflow command: the runner reads
# every output line that starts with "::" as a command.
esc() {
  local s="${1//%/%25}"
  s="${s//$'\r'/%0D}"
  printf '%s' "${s//$'\n'/%0A}"
}

fail() {
  printf '::error::%s\n' "$(esc "$*")"
  exit 1
}

# parse_inputs checks the inputs and fills args, the arguments of both runs.
parse_inputs() {
  local path paths=0
  args=(audit)
  while IFS= read -r path; do
    [[ "$path" =~ [^[:space:]] ]] || continue
    [[ "$path" != - ]] || fail "input paths must name files or directories: '-' (standard input) is not supported"
    args+=(-f "$path")
    paths=$((paths + 1))
  done <<<"$AGENTGUARD_PATHS"
  ((paths > 0)) || fail "input paths is empty: name at least one manifest file or directory"

  [[ -z "$AGENTGUARD_IAM_DIR" ]] || args+=(--iam-dir "$AGENTGUARD_IAM_DIR")
  [[ -z "$AGENTGUARD_NAMESPACE" ]] || args+=(-n "$AGENTGUARD_NAMESPACE")

  case "$AGENTGUARD_ALL_SUBJECTS" in
    true | false) ;;
    *) fail "input all-subjects must be true or false, not '$AGENTGUARD_ALL_SUBJECTS'" ;;
  esac
  # The tool accepts only one of the two, and all-subjects is on by default.
  if [[ -n "$AGENTGUARD_AGENT_LABEL" ]]; then
    args+=(--agent-label "$AGENTGUARD_AGENT_LABEL")
  elif [[ "$AGENTGUARD_ALL_SUBJECTS" == true ]]; then
    args+=(--all-subjects)
  fi

  case "$AGENTGUARD_FAIL_ON" in
    low | medium | high | critical) args+=(--fail-on "$AGENTGUARD_FAIL_ON") ;;
    *) fail "input fail-on must be low, medium, high or critical, not '$AGENTGUARD_FAIL_ON'" ;;
  esac

  # A line break would add an output of its own to $GITHUB_OUTPUT.
  sarif_file="$AGENTGUARD_SARIF_FILE"
  [[ -n "$sarif_file" && "$sarif_file" != *[$'\n\r']* ]] || fail "input sarif-file must be a path on one line"
  [[ ! -d "$sarif_file" ]] || fail "input sarif-file '$sarif_file' is a directory"
}

# use_given_binary takes a relative path from the workspace and never looks
# it up in PATH, so the file checked here is the file that runs.
use_given_binary() {
  bin="$AGENTGUARD_BINARY"
  [[ "$bin" == /* ]] || bin="$PWD/$bin"
  [[ -f "$bin" && -x "$bin" ]] || fail "input binary: '$AGENTGUARD_BINARY' is not an executable file"
}

# detect_platform sets os, arch and sha256 for the runner.
detect_platform() {
  case "${RUNNER_OS:-}" in
    Linux)
      os=linux
      sha256=(sha256sum)
      ;;
    macOS)
      os=darwin
      sha256=(shasum -a 256)
      ;;
    *) fail "unsupported runner OS '${RUNNER_OS:-}'; supported: Linux, macOS" ;;
  esac
  case "${RUNNER_ARCH:-}" in
    X64) arch=amd64 ;;
    ARM64) arch=arm64 ;;
    *) fail "unsupported runner architecture '${RUNNER_ARCH:-}'; supported: X64, ARM64" ;;
  esac
}

# download fetches one archive and checksums.txt of the release into $work
# and verifies the archive before anything is extracted.
#
# That detects an archive that was corrupted or swapped relative to
# checksums.txt. It does not detect a compromised release: whoever can
# replace the archive there can replace checksums.txt too.
download() {
  local version="$1" archive="$2" repo="$AGENTGUARD_REPOSITORY" server="$AGENTGUARD_SERVER_URL"
  local repo_re='^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$' server_re='^https://[A-Za-z0-9][A-Za-z0-9.-]*$'
  local expected actual
  [[ "$repo" =~ $repo_re ]] || fail "repository '$repo' is not owner/name"
  [[ "$server" =~ $server_re ]] || fail "server URL '$server' is not https://<host>"

  # gh talks to github.com unless GH_HOST names another host, and reads the
  # token of a GitHub Enterprise Server host from GH_ENTERPRISE_TOKEN. The
  # token belongs to the instance this runner serves, so it goes only there.
  GH_HOST="${server#https://}" GH_TOKEN="$gh_token" GH_ENTERPRISE_TOKEN="$gh_token" \
    gh release download "$version" --repo "$repo" --pattern "$archive" --pattern checksums.txt --dir "$work" ||
    fail "could not download $archive and checksums.txt from release $version of $repo"
  # gh succeeds when any one pattern matches.
  [[ -f "$work/$archive" && -f "$work/checksums.txt" ]] || fail "release $version lacks $archive or checksums.txt"

  # The name is compared as a string with the second field, so a line for
  # another file whose name contains this one cannot match.
  expected="$(awk -v name="$archive" '$2 == name { n++; hash = $1 } END { if (n == 1) print hash }' "$work/checksums.txt")"
  [[ "$expected" =~ ^[0-9a-f]{64}$ ]] ||
    fail "checksums.txt of $version must list $archive exactly once with a SHA-256"
  actual="$("${sha256[@]}" <"$work/$archive")"
  [[ "${actual%% *}" == "$expected" ]] || fail "the SHA-256 of $archive does not match checksums.txt of $version"
}

# install_release installs the release for this job step and sets bin.
install_release() {
  local version="$AGENTGUARD_VERSION" archive printed
  # The tags the release workflow publishes: vMAJOR.MINOR.PATCH[-prerelease].
  local version_re='^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$'
  [[ "$version" =~ $version_re ]] ||
    fail "version '$version' is not a release tag like v1.2.3: set the version input (its default, the ref the action is used at, is no release tag when that ref is a branch or a commit)"
  detect_platform
  archive="kubectl-agentguard_${os}_${arch}.tar.gz"
  download "$version" "$archive"

  mkdir "$work/bin"
  bin="$work/bin/kubectl-agentguard"
  tar -xzf "$work/$archive" -C "$work/bin" kubectl-agentguard || fail "$archive holds no kubectl-agentguard"
  # tar extracts a link as a link, and running it would follow it.
  [[ -f "$bin" && ! -L "$bin" ]] || fail "the kubectl-agentguard in $archive is not a regular file"
  printed="$("$bin" version)" || fail "the kubectl-agentguard of $archive does not run on this runner"
  printed="${printed%%$'\n'*}"
  [[ "$printed" == "kubectl-agentguard ${version#v}" ]] ||
    fail "the kubectl-agentguard of $archive reports '$printed' instead of ${version#v}"
  echo "installed kubectl-agentguard $version"
}

# without_commands runs a command with both streams in the log while the
# runner ignores workflow commands: the tool prints names from the manifests,
# which the author of a pull request chooses. The token that enables commands
# again must be unguessable.
without_commands() {
  local token code=0
  token="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
  [[ "$token" =~ ^[0-9a-f]{32}$ ]] || fail "could not read a random token from /dev/urandom"
  echo "::stop-commands::$token"
  "$@" 2>&1 || code=$?
  # The leading line break keeps the marker on a line of its own.
  printf '\n::%s::\n' "$token"
  return "$code"
}

audit_failed() {
  echo "exit-code=1" >>"$GITHUB_OUTPUT"
  fail "$*"
}

parse_inputs
# A file that is already there is not this run's result, whatever happens
# next, and a link in the checkout must not redirect the write below.
rm -f -- "$sarif_file" || fail "could not replace '$sarif_file'"
work="$(mktemp -d "$RUNNER_TEMP/agentguard.XXXXXX")"
if [[ -n "$AGENTGUARD_BINARY" ]]; then
  use_given_binary
else
  install_release
fi

sarif=0 table=0
"$bin" "${args[@]}" -o sarif >"$work/result.sarif" 2>"$work/stderr" || sarif=$?
if [[ "$sarif" != 0 && "$sarif" != 2 ]]; then
  without_commands cat "$work/stderr"
  audit_failed "the audit failed (exit code $sarif); its message is above"
fi
# This run repeats the warnings of the first one, so those are not shown twice.
without_commands "$bin" "${args[@]}" -o table || table=$?
[[ "$table" == "$sarif" ]] ||
  audit_failed "the two runs of the audit disagree (exit codes: sarif $sarif, table $table)"

mv -f -- "$work/result.sarif" "$sarif_file" || audit_failed "could not write '$sarif_file'"
{
  echo "exit-code=$sarif"
  echo "sarif-file=$sarif_file"
} >>"$GITHUB_OUTPUT"
exit "$sarif"
