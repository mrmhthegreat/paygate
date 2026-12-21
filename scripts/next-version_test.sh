#!/usr/bin/env bash
# Tests next-version.sh in a throwaway repository.
set -euo pipefail

script="$(cd "$(dirname "$0")" && pwd)/next-version.sh"
dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT
cd "$dir"
git init -q
git config user.name test
git config user.email test@example.com
git config commit.gpgsign false
git config tag.gpgsign false

commit() { git commit -q --allow-empty -m "$1"; }
expect() {
  local got
  got="$(bash "$script" 2>/dev/null || echo error)"
  if [[ "$got" != "$1" ]]; then
    echo "FAIL $2: got '$got', want '$1'"
    exit 1
  fi
  echo "ok   $2"
}

commit "first"
expect v0.1.0 "no tag yet"
git tag v0.1.0
expect "" "nothing new"
commit "docs: typo"
commit "ci(release): faster"
expect "" "only quiet commits"
commit "Update stripe.go"
expect v0.1.1 "free-form message"
commit "feat(gateways): add one"
commit "fix: something"
expect v0.2.0 "feature wins over fix"
git tag v0.2.0
commit "fix: rename a setting

BREAKING CHANGE: the old name is gone"
expect v0.3.0 "breaking before 1.0"
git tag v1.4.9
commit "fix: x"
expect v1.4.10 "patch"
commit "refactor!: drop a method"
expect error "breaking after 1.0"
