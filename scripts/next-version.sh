#!/usr/bin/env bash
# Prints the version to release for the commits since the last tag, or nothing
# when none of them needs a release. CONTRIBUTING.md documents the rules.
set -euo pipefail

last="$(git describe --tags --abbrev=0 --match 'v[0-9]*.[0-9]*.[0-9]*' 2>/dev/null || true)"
if [[ -z "$last" ]]; then
  echo "v0.1.0"
  exit 0
fi
if [[ ! "$last" =~ ^v([0-9]+)\.([0-9]+)\.([0-9]+)$ ]]; then
  echo "cannot parse the tag $last" >&2
  exit 1
fi
major="${BASH_REMATCH[1]}" minor="${BASH_REMATCH[2]}" patch="${BASH_REMATCH[3]}"

bump=0 # 0 none, 1 patch, 2 minor, 3 breaking
raise() { if (($1 > bump)); then bump=$1; fi; }

quiet='^(docs|chore|ci|test|style|build)(\([^)]*\))?: '
feature='^feat(\([^)]*\))?: '
breaking='^[a-z]+(\([^)]*\))?!: '
while IFS= read -r commit; do
  [[ -n "$commit" ]] || continue
  subject="$(git log -1 --format=%s "$commit")"
  body="$(git log -1 --format=%b "$commit")"
  if [[ "$subject" =~ $breaking ]] || grep -qE '^BREAKING[ -]CHANGE: ' <<<"$body"; then
    raise 3
  elif [[ "$subject" =~ $feature ]]; then
    raise 2
  elif [[ ! "$subject" =~ $quiet ]]; then
    raise 1
  fi
done < <(git rev-list --no-merges "$last..HEAD")

if ((bump == 3 && major > 0)); then
  echo "breaking change after v1: change the module path to /v$((major + 1)) and tag it by hand" >&2
  exit 1
fi
case "$bump" in
  0) ;;
  1) echo "v$major.$minor.$((patch + 1))" ;;
  *) echo "v$major.$((minor + 1)).0" ;;
esac
