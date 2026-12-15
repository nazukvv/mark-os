#!/bin/bash
# Require a valid Cosign (sigstore) signature for Mark-OS updates.
#
# build.yml signs every pushed digest with cosign.pub's private key
# (legacy sigstore attachment "sha256-<digest>.sig"). bootc/ostree-ext fetch
# updates through skopeo's image proxy, which enforces containers-policy.json
# for every image. The policy inherited from Aurora rejects by default but has
# a docker "" scope of insecureAcceptAnything, so ghcr.io/nazukvv/mark-os was
# accepted unsigned. This adds only a scope for our repository; nothing else
# in the policy changes.
set -euo pipefail

MARKOS_REPO="ghcr.io/nazukvv/mark-os" # keep in sync with image-template.env and disk_config/iso.toml
KEY_SRC="/ctx/cosign.pub"
KEY_DST="/usr/lib/pki/containers/mark-os.pub"

install -D -m 0644 "$KEY_SRC" "$KEY_DST"

# Same policy search order as containers/image and ostree-ext:
# /etc/containers/policy.json, then /usr/share/containers/policy.json.
updated=0
for policy in /etc/containers/policy.json /usr/share/containers/policy.json; do
    [ -f "$policy" ] || continue
    tmp="$(mktemp)"
    jq --arg repo "$MARKOS_REPO" --arg key "$KEY_DST" '
        .transports.docker[$repo] = [{
            "type": "sigstoreSigned",
            "keyPaths": [$key],
            "signedIdentity": {"type": "matchRepository"}
        }]' "$policy" > "$tmp"
    # Nothing but our scope may change, and the default must stay non-permissive.
    if ! diff <(jq -S --arg repo "$MARKOS_REPO" 'del(.transports.docker[$repo])' "$tmp") \
              <(jq -S --arg repo "$MARKOS_REPO" 'del(.transports.docker[$repo])' "$policy") > /dev/null; then
        echo "ERROR: unexpected change in $policy" >&2
        exit 1
    fi
    jq -e '.default | length > 0 and all(.[]; .type != "insecureAcceptAnything")' "$tmp" > /dev/null
    cat "$tmp" > "$policy"
    rm -f "$tmp"
    echo "Added sigstoreSigned scope $MARKOS_REPO to $policy"
    updated=$((updated + 1))
done
[ "$updated" -gt 0 ] || { echo "ERROR: no containers policy.json found" >&2; exit 1; }

# Fetch the Cosign signature from the registry as an OCI attachment.
install -D -m 0644 /dev/stdin /etc/containers/registries.d/mark-os.yaml <<EOF
docker:
  $MARKOS_REPO:
    use-sigstore-attachments: true
EOF
