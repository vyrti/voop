#!/bin/sh
# Push an image built with Apple `container` to a Forgejo/Gitea registry by
# talking to the registry API directly (no `container image push`, no keychain).
#
# Why not `container image push`: it uploads the per-platform manifest under the
# tag and then the image index under the same tag. Forgejo keeps one manifest per
# tag, so the platform manifest (and its blobs) are dropped and clusters fail
# with "manifest not found". Here blobs and platform manifests are uploaded by
# digest first, then the index under the tag, which is what docker buildx does.
#
# usage: REGISTRY_USER=... REGISTRY_PASSWORD=<write:package token> \
#          scripts/push.sh git.seamon.eu/voop/voop:0.3.0
#
# Credentials reach curl through a config file in a private temporary
# directory, never as arguments, which other local users can see in `ps`.
set -eu
umask 077

ref=${1:?usage: $0 registry/owner/name:tag}
registry=${ref%%/*}
path=${ref#*/}
repo=${path%:*}
tag=${path##*:}
: "${REGISTRY_USER:?set REGISTRY_USER}" "${REGISTRY_PASSWORD:?set REGISTRY_PASSWORD}"
# The values go into a curl config file: no line breaks or other control
# characters, which could start a new directive, and no ':' in the user name,
# which would move the user/password split.
case "$REGISTRY_USER$REGISTRY_PASSWORD" in
  *[[:cntrl:]]*) echo "REGISTRY_USER and REGISTRY_PASSWORD must not contain control characters" >&2; exit 1 ;;
esac
case "$REGISTRY_USER" in
  *:*) echo "REGISTRY_USER must not contain ':'" >&2; exit 1 ;;
esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
container image save -o "$tmp/image.tar" "$ref" >/dev/null
tar -xf "$tmp/image.tar" -C "$tmp"

# curl config strings are double-quoted; escape backslashes and quotes.
quote() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }
printf 'user = "%s:%s"\n' "$(quote "$REGISTRY_USER")" "$(quote "$REGISTRY_PASSWORD")" > "$tmp/login.conf"
token=$(curl -fsS -K "$tmp/login.conf" \
  "https://$registry/v2/token?service=container_registry&scope=repository:$repo:pull,push" |
  python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
rm -f "$tmp/login.conf"
case "$token" in
  "" | *[!A-Za-z0-9._~+/=-]*) echo "unexpected token from the registry" >&2; exit 1 ;;
esac
printf 'header = "Authorization: Bearer %s"\n' "$token" > "$tmp/auth.conf"
auth="$tmp/auth.conf"
base="https://$registry/v2/$repo"

# Lines: "blob <digest>" | "manifest <digest> <mediaType>" | "index <digest> <mediaType>"
python3 - "$tmp" <<'PY' > "$tmp/plan"
import json, sys, os
root = sys.argv[1]
def load(d): return json.load(open(os.path.join(root, "blobs", *d.split(":"))))
for top in json.load(open(os.path.join(root, "index.json")))["manifests"]:
    index = load(top["digest"])
    for m in index.get("manifests", []):
        man = load(m["digest"])
        print("blob", man["config"]["digest"])
        for layer in man["layers"]:
            print("blob", layer["digest"])
        print("manifest", m["digest"], m["mediaType"])
    print("index", top["digest"], top["mediaType"])
PY

file() { echo "$tmp/blobs/sha256/${1#sha256:}"; }
while read -r kind digest media; do
  case $kind in
    blob)
      if ! curl -fsS -o /dev/null -I -K "$auth" "$base/blobs/$digest" 2>/dev/null; then
        curl -fsS -o /dev/null -X POST -K "$auth" -H "Content-Type: application/octet-stream" \
          --data-binary "@$(file "$digest")" "$base/blobs/uploads/?digest=$digest"
        echo "uploaded blob $digest"
      fi ;;
    manifest)
      curl -fsS -o /dev/null -X PUT -K "$auth" -H "Content-Type: $media" \
        --data-binary "@$(file "$digest")" "$base/manifests/$digest"
      echo "uploaded platform manifest $digest" ;;
    index)
      curl -fsS -o /dev/null -X PUT -K "$auth" -H "Content-Type: $media" \
        --data-binary "@$(file "$digest")" "$base/manifests/$tag"
      echo "tagged $tag -> $digest" ;;
  esac
done < "$tmp/plan"
echo "pushed $ref"
