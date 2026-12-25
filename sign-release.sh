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
#   git add farsight/collectors/kernelis-release.* && git commit && git push
#
#   bash farsight/sign-release.sh --check     # is the signed release the current files? (exit 1 if not)
#
# install.sh pins the key's fingerprint (RELEASE_KEY_FP): a release.pub downloaded from the platform
# is trusted only if it matches. --init writes it; --check fails if it does not match release.pub.
#
# kernelis-release.txt lists the sha256 of install.sh and of every collector it installs; the
# signature (.sig, identity kernelis-release, namespace kernelis-agent) covers it. Signing asks for the
# key's passphrase (an ssh-agent with the key loaded does not). Needs OpenSSH 8.1+ (ssh-keygen -Y),
# also on Windows (Git Bash).
set -euo pipefail
cd "$(dirname "$0")"
ID=kernelis-release NS=kernelis-agent HEADER="kernelis-agent-release 1" OUT=collectors/kernelis-release.txt

fingerprint() {  # release.pub -> SHA256:... (as ssh-keygen -lf prints it)
  awk '{print $3, $4}' "$1" | ssh-keygen -lf - | awk '{print $2}'
}

manifest() {  # HEADER
  local cols f
  cols=$(sed -n 's/^  local COLLECTORS="\(.*\)"$/\1/p' install.sh | head -n 1)
  [ -n "$cols" ] || { echo "no COLLECTORS list in install.sh" >&2; exit 1; }
  echo "$1"
  for f in install.sh $(for c in $cols; do echo "collectors/$c"; done); do
    # servers get the files from titan's Linux checkout: Windows line endings would never match.
    # Counted with tr, not grep: Git Bash's grep drops the CR at line ends and never finds one.
    if [ "$(tr -cd '\r' <"$f" | wc -c)" -gt 0 ]; then echo "$f has Windows line endings (CRLF); convert it to LF first" >&2; exit 1; fi
    printf '%s %s\n' "$(sha256sum <"$f" | cut -c1-64)" "${f#collectors/}"
  done
}

verify() {  # LIST IDENTITY NAMESPACE: is LIST.sig a signature of LIST by the key in release.pub?
  local allowed rc=0
  allowed=$(mktemp)
  printf '%s namespaces="%s" ssh-ed25519 %s\n' "$2" "$3" "$(awk '{print $4}' collectors/release.pub)" >"$allowed"
  ssh-keygen -Y verify -f "$allowed" -I "$2" -n "$3" -s "$1.sig" <"$1" >/dev/null 2>&1 || rc=1
  rm -f "$allowed"
  return $rc
}

sign() {  # KEY LIST HEADER IDENTITY NAMESPACE
  manifest "$3" >"$2.new"
  mv -f "$2.new" "$2"
  rm -f "$2.sig"
  ssh-keygen -Y sign -q -f "$1" -n "$5" "$2"
  verify "$2" "$4" "$5" || { echo "the signature of $2 does not verify with collectors/release.pub (another key?)" >&2; exit 1; }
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
    if [ "$(manifest "$HEADER")" != "$(cat "$OUT")" ]; then
      echo "install.sh or a collector changed since the last signed release: servers will not upgrade until it is signed"
      exit 1
    fi
    if [ -f collectors/release.pub ]; then
      verify "$OUT" "$ID" "$NS" || { echo "$OUT.sig does not match release.pub"; exit 1; }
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
    sign "$key" "$OUT" "$HEADER" "$ID" "$NS"
    echo "signed: farsight/$OUT ($(($(wc -l <"$OUT") - 1)) files) + .sig"
    echo "commit both files and push; servers pick the release up within a day"
    ;;
esac
