#!/usr/bin/env bash
# Derive a PEP 440-ish version from git tags (uv-dynamic-versioning style).
#
# Usage:
#   ./scripts/git-version.sh           # prints: VERSION COMMIT DATE
#   ./scripts/git-version.sh version   # VERSION only
#   ./scripts/git-version.sh commit    # short commit only
#   ./scripts/git-version.sh date      # commit/build date (UTC ISO-8601)
#
# Examples:
#   tag v1.2.3 at HEAD, clean  -> 1.2.3
#   4 commits after v1.2.3     -> 1.2.3.dev4+gabcdef0
#   dirty tree                 -> …+gabcdef0.dirty  (or 1.2.3+dirty on exact tag)
set -euo pipefail

field="${1:-all}"

utc_now() { date -u +%Y-%m-%dT%H:%M:%SZ; }

fallback() {
	local version="0.0.0+unknown"
	local commit="none"
	local date
	date="$(utc_now)"
	case "$field" in
		version) printf '%s\n' "$version" ;;
		commit)  printf '%s\n' "$commit" ;;
		date)    printf '%s\n' "$date" ;;
		*)       printf '%s %s %s\n' "$version" "$commit" "$date" ;;
	esac
}

if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
	fallback
	exit 0
fi
if ! git rev-parse HEAD >/dev/null 2>&1; then
	fallback
	exit 0
fi

commit="$(git rev-parse --short=7 HEAD)"

# Prefer the commit's own timestamp when available.
if date="$(git show -s --format=%cI HEAD 2>/dev/null)"; then
	# Normalize to …Z when git gives an offset.
	if command -v date >/dev/null; then
		date="$(date -u -d "$date" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || printf '%s' "$date")"
	fi
else
	date="$(utc_now)"
fi

dirty=0
if ! git diff --quiet 2>/dev/null || ! git diff --cached --quiet 2>/dev/null; then
	dirty=1
fi
# Also treat untracked files as dirty when they would be part of a release tree.
if [[ -n "$(git ls-files --others --exclude-standard 2>/dev/null)" ]]; then
	dirty=1
fi

describe="$(git describe --tags --long --match 'v[0-9]*' 2>/dev/null || true)"

if [[ -z "$describe" ]]; then
	# No matching tag yet: 0.0.0.devN+gHASH
	count="$(git rev-list --count HEAD)"
	version="0.0.0.dev${count}+g${commit}"
	if [[ "$dirty" -eq 1 ]]; then
		version="${version}.dirty"
	fi
else
	# v1.2.3-0-gabcdef0  or  v1.2.3-4-gabcdef0
	tag="${describe%-*-g*}"
	rest="${describe#"$tag"-}"
	distance="${rest%%-g*}"
	base="${tag#v}"

	if [[ "$distance" == "0" ]]; then
		version="$base"
		if [[ "$dirty" -eq 1 ]]; then
			version="${version}+dirty"
		fi
	else
		version="${base}.dev${distance}+g${commit}"
		if [[ "$dirty" -eq 1 ]]; then
			version="${version}.dirty"
		fi
	fi
fi

case "$field" in
	version) printf '%s\n' "$version" ;;
	commit)  printf '%s\n' "$commit" ;;
	date)    printf '%s\n' "$date" ;;
	*)       printf '%s %s %s\n' "$version" "$commit" "$date" ;;
esac
