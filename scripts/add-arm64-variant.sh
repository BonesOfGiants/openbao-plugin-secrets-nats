#!/bin/bash
# Rewrites a pushed multi-platform image index so its arm64 entries carry the
# explicit "v8" variant (linux/arm64 -> linux/arm64/v8).
#
# Why: OpenBao's declarative OCI plugin downloader requests the host platform
# exactly as containerd reports it, which on arm64 is linux/arm64/v8, and it
# does not treat a variant-less arm64 entry as a match. buildx normalises
# arm64/v8 to plain arm64 when building, so the variant is added after the push.
#
# Only the index changes: the per-platform manifests (and so the plugin
# binaries and their sha256sums) are untouched.
#
# Usage: add-arm64-variant.sh <image:tag>
set -euo pipefail

IMAGE="${1:?usage: add-arm64-variant.sh <image:tag>}"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

docker buildx imagetools inspect --raw "$IMAGE" > "$work/index.json"

media_type=$(jq -r '.mediaType' "$work/index.json")
case "$media_type" in
  application/vnd.oci.image.index.v1+json|application/vnd.docker.distribution.manifest.list.v2+json) ;;
  *) echo "error: $IMAGE is not a multi-platform index (mediaType: $media_type)" >&2; exit 1 ;;
esac

args=()
count=$(jq '.manifests | length' "$work/index.json")
for i in $(seq 0 $((count - 1))); do
  jq ".manifests[$i]
      | if .platform.architecture == \"arm64\" and ((.platform.variant // \"\") == \"\")
        then .platform.variant = \"v8\" else . end" \
    "$work/index.json" > "$work/desc-$i.json"
  args+=(-f "$work/desc-$i.json")
done

# Keep index-level annotations (e.g. org.opencontainers.image.source).
while IFS= read -r annotation; do
  [ -n "$annotation" ] && args+=(--annotation "index:$annotation")
done < <(jq -r '.annotations // {} | to_entries[] | "\(.key)=\(.value)"' "$work/index.json")

docker buildx imagetools create -t "$IMAGE" "${args[@]}"

echo "platforms now published for $IMAGE:"
docker buildx imagetools inspect --raw "$IMAGE" \
  | jq -r '.manifests[] | .platform | select(.os != "unknown") | [.os, .architecture, .variant] | map(select(. != null)) | join("/")'
