#!/usr/bin/env bash
# Build the committed HEAD and, with --push, publish it to Nexus as sha-<commit> (never overwritten) and latest.
# Running it again for a published commit keeps that image and only points latest at it.
# The last line printed is the published digest.
# Authenticate first with `docker login <registry>`. This script never reads credentials.
set -euo pipefail
: "${NEXUS_IMAGE:?Set the repository, as registry/path/name without a tag}"
[[ $NEXUS_IMAGE =~ ^[a-z0-9.-]+(:[0-9]+)?/[a-z0-9._/-]+$ ]] || { echo "Invalid NEXUS_IMAGE" >&2; exit 2; }
push=false
case ${1:-} in
  --push) push=true ;;
  '') ;;
  *) echo "Usage: publish.sh [--push]" >&2; exit 2 ;;
esac
cd "$(git rev-parse --show-toplevel)"
sha=$(git rev-parse HEAD)
tag=$NEXUS_IMAGE:sha-$sha
upstream_commit=$(git show "$sha:scripts/upstream/baseline" | sed -n 's/^UPSTREAM_COMMIT=//p')
upstream_version=$(git show "$sha:scripts/upstream/baseline" | sed -n 's/^UPSTREAM_VERSION=//p')
[[ -n $upstream_commit && -n $upstream_version ]] || { echo "Missing upstream baseline" >&2; exit 1; }
source=$(mktemp -d)
trap 'rm -rf -- "$source"' EXIT
git archive HEAD | tar -x -C "$source"
docker run --rm -v "$source/frontend:/app/frontend" -w /app/frontend \
  --user "$(id -u):$(id -g)" -e HOME=/tmp -e CI=true \
  node:24-bookworm bash -ec 'yarn install --frozen-lockfile && yarn locale-compile && yarn build'
DOCKER_BUILDKIT=1 docker build --pull --platform linux/amd64 -f "$source/docker/Dockerfile" \
  --build-arg TARGETPLATFORM=linux/amd64 --build-arg BUILD_COMMIT="$sha" \
  --build-arg BUILD_VERSION="sha-$sha" --build-arg BUILD_DATE="$(date -u +%FT%TZ)" \
  --label "org.opencontainers.image.revision=$sha" \
  --label "io.npm-ha.upstream.commit=$upstream_commit" --label "io.npm-ha.upstream.version=$upstream_version" -t "$tag" "$source"
if [[ $push != true ]]; then
  echo "Built $tag. Not pushed."
  exit 0
fi
# Push only when the registry says the tag is missing. Any other failure stops here rather than overwriting it.
if existing=$(docker pull -q "$tag" 2>&1); then
  # A repeated run for the same commit keeps the published image and only brings latest up to date
  [[ $(docker image inspect "$tag" --format '{{index .Config.Labels "org.opencontainers.image.revision"}}') == "$sha" ]] ||
    { echo "$tag exists but was not built from this commit. Refusing to overwrite it." >&2; exit 1; }
  echo "$tag already exists. Keeping it." >&2
elif grep -qiE 'manifest unknown|name unknown|not found' <<<"$existing"; then
  docker push "$tag"
else
  echo "Cannot tell whether $tag exists: $existing" >&2
  exit 1
fi
digest=$(docker image inspect "$tag" --format '{{index .RepoDigests 0}}')
docker tag "$tag" "$NEXUS_IMAGE:latest"
docker push "$NEXUS_IMAGE:latest"

# Read back from the registry: both tags must give this digest, built from this commit
docker image rm "$tag" "$NEXUS_IMAGE:latest" >/dev/null
for published in "$tag" "$NEXUS_IMAGE:latest"; do
  docker pull -q "$published" >/dev/null
  docker image inspect "$published" --format '{{join .RepoDigests "\n"}}' | grep -qxF "$digest" ||
    { echo "$published does not have digest $digest" >&2; exit 1; }
done
[[ $(docker image inspect "$digest" --format '{{index .Config.Labels "org.opencontainers.image.revision"}}') == "$sha" ]] ||
  { echo "$digest was not built from $sha" >&2; exit 1; }
echo "$digest"
