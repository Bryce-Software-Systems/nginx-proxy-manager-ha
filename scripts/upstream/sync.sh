#!/usr/bin/env bash
# Bring new upstream commits into a dedicated integration branch. Never pushes, never merges into develop, never
# rewrites history. See docs/src/ha/UPSTREAM.md.
#
#   sync.sh --check               report new upstream commits and likely security fixes
#   sync.sh [--base REF]          create sync/upstream-<sha> from REF (default origin/develop) and merge
#   sync.sh --record              after resolving conflicts: update the baseline and commit the merge
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
# shellcheck source=config
. scripts/upstream/config

fail() {
	echo "$*" >&2
	exit 1
}

# The baseline describes the upstream commit that the current merge brings in
record() {
	local head
	head=$(git rev-parse -q --verify MERGE_HEAD) || fail "No merge in progress"
	cat >scripts/upstream/baseline <<BASELINE
# Upstream code contained in this tree. Updated by sync.sh; recorded in every release image.
UPSTREAM_BRANCH=$UPSTREAM_BRANCH
UPSTREAM_COMMIT=$head
UPSTREAM_VERSION=$(git show "$head:.version")
BASELINE
	git add scripts/upstream/baseline
	[[ -z $(git diff --name-only --diff-filter=U) ]] || fail "Resolve and stage the remaining conflicts first"
	git commit --no-edit
}

mode=merge
base=origin/develop
while (($#)); do
	case $1 in
	--check) mode=check ;;
	--record) mode=record ;;
	--base)
		base=${2:?--base needs a ref}
		shift
		;;
	*) fail "Usage: sync.sh [--check | --record | --base REF]" ;;
	esac
	shift
done

if [[ $mode == record ]]; then
	record
	exit
fi

current=$(git remote get-url upstream 2>/dev/null || true)
if [[ -z $current ]]; then
	git remote add upstream "$UPSTREAM_URL"
elif [[ ${current%.git} != "${UPSTREAM_URL%.git}" ]]; then
	fail "The upstream remote points to $current, not $UPSTREAM_URL"
fi
git remote set-url --push upstream DISABLED

default=$(git ls-remote --symref upstream HEAD | sed -n 's|^ref: refs/heads/\([^[:space:]]*\).*|\1|p')
[[ $default == "$UPSTREAM_BRANCH" ]] ||
	echo "WARNING: upstream's default branch is now '$default' but '$UPSTREAM_BRANCH' is tracked. Review scripts/upstream/config." >&2

git fetch --tags upstream "$UPSTREAM_BRANCH"
git fetch origin
target=$(git rev-parse "upstream/$UPSTREAM_BRANCH")

# upstream-sync mirrors upstream exactly: it only ever fast-forwards
if git show-ref -q --verify refs/heads/upstream-sync; then
	git merge-base --is-ancestor upstream-sync "$target" ||
		fail "upstream-sync is not an ancestor of upstream/$UPSTREAM_BRANCH. It has local commits, or upstream rewrote history. Investigate before continuing."
elif git show-ref -q --verify refs/remotes/origin/upstream-sync; then
	git merge-base --is-ancestor origin/upstream-sync "$target" || fail "origin/upstream-sync has diverged from upstream"
fi
[[ $(git branch --show-current) != upstream-sync ]] || fail "Switch away from upstream-sync first"
git branch -f upstream-sync "$target"

new=$(git rev-list --count "$base..$target")
if ((new == 0)); then
	echo "Up to date: $base contains upstream/$UPSTREAM_BRANCH ($(git rev-parse --short "$target"))."
	exit 0
fi
echo "$new new upstream commit(s) not in $base:"
git log --format='  %h %ad %s' --date=short "$base..$target"
security=$(git log -i -E --grep='security|CVE-|GHSA-|vulnerab|xss|csrf|injection|traversal|auth[a-z]* bypass' \
	--format='  %h %s' "$base..$target")
[[ -z $security ]] || printf '\nLikely security fixes (read every commit anyway):\n%s\n' "$security"
echo
echo "To mirror upstream on the fork: git push origin upstream-sync"
[[ $mode == merge ]] || exit 0

[[ -z $(git status --porcelain) ]] || fail "The working tree is not clean"
branch=sync/upstream-$(git rev-parse --short "$target")
git show-ref -q --verify "refs/heads/$branch" && fail "$branch already exists"
git cat-file -e "$base:scripts/upstream/baseline" 2>/dev/null ||
	fail "$base has no sync tooling yet. Use --base with a branch that does."
git switch -c "$branch" "$base"
if git merge --no-ff --no-commit upstream-sync; then
	record
	echo "Merged into $branch. Now run scripts/upstream/verify.sh, then open a pull request into develop."
else
	echo "Conflicts in:" >&2
	git diff --name-only --diff-filter=U >&2
	echo "Resolve them (see scripts/upstream/inventory.tsv), git add, then run scripts/upstream/sync.sh --record." >&2
	exit 1
fi
