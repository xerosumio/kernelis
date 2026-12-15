#!/bin/bash
# Sign an agent release. Servers upgrade themselves (kernelis-update) only to a release signed with
# the release key, so a compromised titan cannot push code to them. The private key stays with
# the person who releases; it is never on titan or in the repository.
#
# Once, on your own computer:
#   ssh-keygen -t ed25519 -f ~/.ssh/axioryn-release -C axioryn-release
#   bash farsight/sign-release.sh --init ~/.ssh/axioryn-release.pub
#
# Every time install.sh or a collector changed:
#   bash farsight/sign-release.sh ~/.ssh/axioryn-release
#   git add farsight/collectors/release.* && git commit && git push
#
#   bash farsight/sign-release.sh --check     # is the signed release the current files? (exit 1 if not)
#
# install.sh pins the key's fingerprint (RELEASE_KEY_FP): a release.pub downloaded from the platform
# is trusted only if it matches. --init writes it; --check fails if it does not match release.pub.
# The signing identity and namespace below are legacy names; every installed agent verifies with
# them, so they stay.
#
# release.txt lists the sha256 of install.sh and of every collector it installs; the signature
# covers release.txt. Needs OpenSSH 8.1+ (ssh-keygen -Y), also on Windows (Git Bash).
set -euo pipefail
cd "$(dirname "$0")"
NS=huluwa-agent
ID=huluwa-release
OUT=collectors/release.txt

fingerprint() {  # release.pub -> SHA256:... (as ssh-keygen -lf prints it)
  awk '{print $3, $4}' "$1" | ssh-keygen -lf - | awk '{print $2}'
}

manifest() {
  local cols f
  cols=$(sed -n 's/^  local COLLECTORS="\(.*\)"$/\1/p' install.sh | head -n 1)
  [ -n "$cols" ] || { echo "no COLLECTORS list in install.sh" >&2; exit 1; }
  echo "huluwa-agent-release 1"
  for f in install.sh $(for c in $cols; do echo "collectors/$c"; done); do
    # servers get the files from titan's Linux checkout: Windows line endings would never match
    if grep -q $'\r' "$f"; then echo "$f has Windows line endings (CRLF); convert it to LF first" >&2; exit 1; fi
    printf '%s %s\n' "$(sha256sum <"$f" | cut -c1-64)" "${f#collectors/}"
  done
}

case "${1:-}" in
  --init)
    pub=${2:?"usage: $0 --init <public key file>"}
    read -r type key _ <"$pub"
    [ "$type" = ssh-ed25519 ] || { echo "expected an ssh-ed25519 public key" >&2; exit 1; }
    printf '%s namespaces="%s" %s %s\n' "$ID" "$NS" "$type" "$key" >collectors/release.pub
    fp=$(fingerprint collectors/release.pub)
    sed -i "s|^  local RELEASE_KEY_FP=\".*\"|  local RELEASE_KEY_FP=\"$fp\"|" install.sh
    grep -q "RELEASE_KEY_FP=\"$fp\"" install.sh || { echo "could not pin $fp in install.sh" >&2; exit 1; }
    echo "wrote farsight/collectors/release.pub and pinned $fp in install.sh; commit both, then sign a release"
    echo "servers installed with another key only take releases signed with it: re-run install.sh on them by hand"
    ;;
  --check)
    [ -f "$OUT" ] && [ -f "$OUT.sig" ] || { echo "no signed release (farsight/$OUT)"; exit 1; }
    if [ -f collectors/release.pub ]; then
      fp=$(fingerprint collectors/release.pub)
      grep -q "^  local RELEASE_KEY_FP=\"$fp\"$" install.sh || { echo "install.sh does not pin the key in collectors/release.pub ($fp)"; exit 1; }
    fi
    if [ "$(manifest)" != "$(cat "$OUT")" ]; then
      echo "install.sh or a collector changed since the last signed release: servers will not upgrade until it is signed"
      exit 1
    fi
    if [ -f collectors/release.pub ]; then
      ssh-keygen -Y verify -f collectors/release.pub -I "$ID" -n "$NS" -s "$OUT.sig" <"$OUT" >/dev/null 2>&1 \
        || { echo "release.txt.sig does not match release.pub"; exit 1; }
    fi
    echo "signed release is up to date"
    ;;
  ""|-h|--help)
    sed -n '2,22p' "$0"
    ;;
  *)
    key=$1
    [ -f "$key" ] || { echo "no private key at $key" >&2; exit 1; }
    [ -f collectors/release.pub ] || { echo "no collectors/release.pub: run --init with the public key first" >&2; exit 1; }
    manifest >"$OUT.new"
    mv -f "$OUT.new" "$OUT"
    rm -f "$OUT.sig"
    ssh-keygen -Y sign -q -f "$key" -n "$NS" "$OUT"
    ssh-keygen -Y verify -f collectors/release.pub -I "$ID" -n "$NS" -s "$OUT.sig" <"$OUT" >/dev/null \
      || { echo "the signature does not verify with collectors/release.pub (another key?)" >&2; exit 1; }
    echo "signed: farsight/$OUT ($(($(wc -l <"$OUT") - 1)) files) + .sig"
    echo "commit both files and push; servers pick the release up within a day"
    ;;
esac
