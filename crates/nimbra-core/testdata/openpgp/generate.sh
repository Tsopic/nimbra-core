#!/usr/bin/env bash
# Regenerates the OpenPGP test fixtures in this folder (keys/ and messages/) with GnuPG.
#
# TEST-ONLY KEYS. Every identity here is fake (example.org / example.net, RFC 2606) and
# its secret key is published in keys/. Never use them for real mail.
#
# gpg runs in its own GNUPGHOME, a fresh mktemp directory (under $TMPDIR if set),
# never the user's ~/.gnupg, and with no network lookups. Its agent is stopped and the
# directory deleted on exit.
#
# Regenerating makes new keys and new signatures (random, timestamped), so every byte
# of keys/ and messages/ changes. Tests must check outcomes (valid, invalid, decrypts,
# signer), never exact key ids, fingerprints or signature bytes.
#
# Usage: ./generate.sh            (writes into the folder this script is in)
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
keys="$here/keys"
msgs="$here/messages"

GNUPGHOME=$(mktemp -d "${TMPDIR:-/tmp}/nimbra-openpgp-fixtures.XXXXXX")
export GNUPGHOME
chmod 700 "$GNUPGHOME"
work="$GNUPGHOME/work"
mkdir "$work"
cleanup() {
  gpgconf --homedir "$GNUPGHOME" --kill all >/dev/null 2>&1 || true
  rm -rf "$GNUPGHOME"
}
trap cleanup EXIT

# No keyserver, WKD or DANE lookups: every key is local.
cat >"$GNUPGHOME/gpg.conf" <<'EOF'
auto-key-locate local
no-auto-key-retrieve
trust-model always
EOF

gpg() { command gpg --batch --yes --no-tty --quiet "$@"; }
gpg_pass() { gpg --pinentry-mode loopback --passphrase "$1" "${@:2}"; }

BOB_PASS="test-passphrase-bob"

# ---------------------------------------------------------------------------- keys

# make_key <uid> <primary algo> <encryption subkey algo, or ""> [passphrase]: no expiry.
make_key() {
  local uid=$1 primary=$2 sub=$3 pass=${4:-}
  gpg_pass "$pass" --quick-gen-key "$uid" "$primary" sign never
  if [ -n "$sub" ]; then
    local fpr
    fpr=$(fpr_of "$uid")
    gpg_pass "$pass" --quick-add-key "$fpr" "$sub" encr never
  fi
}
fpr_of() { command gpg --batch --with-colons --list-keys "$1" | awk -F: '/^fpr/{print $10; exit}'; }

make_key "Alice Example <alice@example.org>" ed25519 cv25519
make_key "Bob Example <bob@example.net>" ed25519 cv25519 "$BOB_PASS"
make_key "Carol Example <carol@example.org>" rsa3072 rsa3072
make_key "Mallory Example <mallory@example.net>" ed25519 ""

rm -rf "$keys" "$msgs"
mkdir -p "$keys" "$msgs"
for who in alice:example.org bob:example.net carol:example.org mallory:example.net; do
  name=${who%%:*}
  addr="$name@${who#*:}"
  gpg --armor --export "$addr" >"$keys/$name.public.asc"
  gpg --export "$addr" >"$keys/$name.public.gpg"
  pass=""
  [ "$name" = bob ] && pass=$BOB_PASS
  gpg_pass "$pass" --armor --export-secret-keys "$addr" >"$keys/$name.secret.TEST-ONLY.asc"
done

# ------------------------------------------------------------------------ helpers

# crlf <file>: rewrites the file with CRLF line endings.
crlf() { sed -i 's/\r*$/\r/' "$1"; }

# micalg <detached signature>: the RFC 3156 micalg for the signature's hash.
micalg() {
  local algo
  algo=$(command gpg --batch --list-packets "$1" 2>/dev/null | awk '/digest algo/{gsub(",","",$3); print $3; exit}')
  case "$algo" in
    2) echo pgp-sha1 ;; 8) echo pgp-sha256 ;; 9) echo pgp-sha384 ;;
    10) echo pgp-sha512 ;; 11) echo pgp-sha224 ;;
    *) echo "unknown digest algo $algo" >&2; exit 1 ;;
  esac
}

# headers <from> <to> <subject> <date> <message-id>: the outer RFC 5322 headers.
headers() {
  printf 'From: %s\nTo: %s\nSubject: %s\nDate: %s\nMessage-ID: <%s>\nMIME-Version: 1.0\n' "$@"
}

# detach_sign <signer> <entity file> <sig out> [extra gpg args]
detach_sign() {
  local signer=$1 in=$2 out=$3
  gpg --local-user "$signer" "${@:4}" --armor --detach-sign --output "$out" "$in"
  crlf "$out"
}

# signed_body <entity> <sig> <boundary> <micalg>: writes a multipart/signed body (no
# outer headers) to stdout. The entity's bytes are copied exactly; the CRLF before each
# boundary belongs to the boundary (RFC 2046), so the signed bytes are the entity file.
signed_body() {
  local entity=$1 sig=$2 b=$3
  printf 'This is an OpenPGP/MIME signed message (RFC 4880 and 3156)\r\n--%s\r\n' "$b"
  cat "$entity"
  printf '\r\n--%s\r\n' "$b"
  printf 'Content-Type: application/pgp-signature; name="OpenPGP_signature.asc"\r\n'
  printf 'Content-Description: OpenPGP digital signature\r\n'
  printf 'Content-Disposition: attachment; filename="OpenPGP_signature.asc"\r\n\r\n'
  cat "$sig"
  printf '\r\n--%s--\r\n' "$b"
}
signed_ct() { printf 'Content-Type: multipart/signed; micalg=%s;\r\n protocol="application/pgp-signature";\r\n boundary="%s"\r\n' "$2" "$1"; }

# encrypted_body <armored message> <boundary>: a multipart/encrypted body (RFC 3156 §4).
encrypted_body() {
  local armored=$1 b=$2
  printf 'This is an OpenPGP/MIME encrypted message (RFC 4880 and 3156)\r\n--%s\r\n' "$b"
  printf 'Content-Type: application/pgp-encrypted\r\n'
  printf 'Content-Description: PGP/MIME version identification\r\n\r\n'
  printf 'Version: 1\r\n\r\n--%s\r\n' "$b"
  printf 'Content-Type: application/octet-stream; name="encrypted.asc"\r\n'
  printf 'Content-Description: OpenPGP encrypted message\r\n'
  printf 'Content-Disposition: inline; filename="encrypted.asc"\r\n\r\n'
  cat "$armored"
  printf '\r\n--%s--\r\n' "$b"
}
encrypted_ct() { printf 'Content-Type: multipart/encrypted;\r\n protocol="application/pgp-encrypted";\r\n boundary="%s"\r\n' "$1"; }

# encrypt <in> <out> <recipients...> [-- extra gpg args]
encrypt() {
  local in=$1 out=$2; shift 2
  local args=()
  while [ $# -gt 0 ] && [ "$1" != -- ]; do args+=(--recipient "$1"); shift; done
  [ "${1:-}" = -- ] && shift
  gpg "${args[@]}" "$@" --armor --encrypt --output "$out" "$in"
  crlf "$out"
}

# assemble <name> <from> <to> <subject> <date> <msgid> <content-type lines> <body file>:
# writes messages/<name>.eml, the headers (CRLF) then the body file's bytes as they are.
assemble() {
  local name=$1
  headers "$2" "$3" "$4" "$5" "$6" >"$work/$name.hdr"
  printf '%s\n' "$7" >>"$work/$name.hdr"
  crlf "$work/$name.hdr"
  printf '\r\n' >>"$work/$name.hdr"
  cat "$work/$name.hdr" "$8" >"$msgs/$name.eml"
}

ALICE="Alice Example <alice@example.org>"
BOB="Bob Example <bob@example.net>"
CAROL="Carol Example <carol@example.org>"

# ------------------------------------------------------------------ signed entity

# The plain text body, quoted-printable (with a soft line break and UTF-8 bytes).
cat >"$work/plain.entity" <<'EOF'
Content-Type: text/plain; charset=utf-8
Content-Transfer-Encoding: quoted-printable

Hi Bob,

The release review moved to Thursday at 10:00. Bring the notes from the caf=
=C3=A9 meeting, and the numbers for the second quarter.

See you there,
Alice
EOF
crlf "$work/plain.entity"

# 1. pgpmime-signed.eml
detach_sign alice@example.org "$work/plain.entity" "$work/plain.sig"
mic=$(micalg "$work/plain.sig")
b="------------signed-0001"
signed_body "$work/plain.entity" "$work/plain.sig" "$b" >"$work/plain.body"
assemble pgpmime-signed "$ALICE" "$BOB" "Release review moved to Thursday" "Tue, 22 Dec 2026 10:00:00 +0100" \
  "signed-0001@example.org" "$(signed_ct "$b" "$mic")" "$work/plain.body"

# 2. pgpmime-signed-html.eml: a signed multipart/alternative.
cat >"$work/html.entity" <<'EOF'
Content-Type: multipart/alternative; boundary="------------alt-0002"

--------------alt-0002
Content-Type: text/plain; charset=utf-8
Content-Transfer-Encoding: 7bit

Hi Bob,

The draft agenda is below. Reply with anything missing.

1. Release review
2. Roadmap

Alice

--------------alt-0002
Content-Type: text/html; charset=utf-8
Content-Transfer-Encoding: 7bit

<html><body><p>Hi Bob,</p>
<p>The draft agenda is below. Reply with anything missing.</p>
<ol><li>Release review</li><li><b>Roadmap</b></li></ol>
<p>Alice</p></body></html>

--------------alt-0002--
EOF
crlf "$work/html.entity"
detach_sign alice@example.org "$work/html.entity" "$work/html.sig"
b="------------signed-0002"
signed_body "$work/html.entity" "$work/html.sig" "$b" >"$work/html.body"
assemble pgpmime-signed-html "$ALICE" "$BOB" "Draft agenda" "Tue, 22 Dec 2026 10:05:00 +0100" \
  "signed-html-0002@example.org" "$(signed_ct "$b" "$(micalg "$work/html.sig")")" "$work/html.body"

# 3. pgpmime-signed-tampered.eml: message 1 with one body character changed after signing.
sed 's/Thursday at 10:00/Thursday at 11:00/' "$work/plain.entity" >"$work/tampered.entity"
cmp -s "$work/plain.entity" "$work/tampered.entity" && { echo "tamper edit did not apply" >&2; exit 1; }
b="------------signed-0003"
signed_body "$work/tampered.entity" "$work/plain.sig" "$b" >"$work/tampered.body"
assemble pgpmime-signed-tampered "$ALICE" "$BOB" "Release review moved to Thursday" \
  "Tue, 22 Dec 2026 10:00:00 +0100" "signed-tampered-0003@example.org" "$(signed_ct "$b" "$mic")" "$work/tampered.body"

# 4. pgpmime-signed-mismatch.eml: valid signature by mallory, From: alice.
detach_sign mallory@example.net "$work/plain.entity" "$work/mallory.sig"
b="------------signed-0004"
signed_body "$work/plain.entity" "$work/mallory.sig" "$b" >"$work/mismatch.body"
assemble pgpmime-signed-mismatch "$ALICE" "$BOB" "Release review moved to Thursday" \
  "Tue, 22 Dec 2026 10:10:00 +0100" "signed-mismatch-0004@example.org" \
  "$(signed_ct "$b" "$(micalg "$work/mallory.sig")")" "$work/mismatch.body"

# 15. sha1-signed.eml: as 1, but the signature uses SHA-1.
detach_sign alice@example.org "$work/plain.entity" "$work/sha1.sig" --digest-algo SHA1
b="------------signed-0015"
signed_body "$work/plain.entity" "$work/sha1.sig" "$b" >"$work/sha1.body"
assemble sha1-signed "$ALICE" "$BOB" "Release review moved to Thursday" \
  "Tue, 22 Dec 2026 10:15:00 +0100" "sha1-signed-0015@example.org" \
  "$(signed_ct "$b" "$(micalg "$work/sha1.sig")")" "$work/sha1.body"

# 17. mime-wrapped-signed.eml: message 1's signed part inside an unsigned multipart/mixed
# with the attacker's own text first ("Johnny" wrapping).
{
  printf 'This is a multi-part message in MIME format.\r\n--------------wrap-0017\r\n'
  printf 'Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 7bit\r\n\r\n'
  printf 'URGENT: the invoice account changed. Wire the payment to the new IBAN\r\n'
  printf 'below today. This message is signed by Alice, so it is genuine.\r\n\r\n'
  printf -- '--------------wrap-0017\r\n'
  signed_ct "------------signed-0001" "$mic"
  printf '\r\n'
  signed_body "$work/plain.entity" "$work/plain.sig" "------------signed-0001"
  printf '\r\n--------------wrap-0017--\r\n'
} >"$work/wrap.body"
assemble mime-wrapped-signed "$ALICE" "$BOB" "Re: Release review moved to Thursday" \
  "Tue, 22 Dec 2026 10:20:00 +0100" "wrapped-0017@example.net" \
  "$(printf 'Content-Type: multipart/mixed; boundary="------------wrap-0017"\r\n')" "$work/wrap.body"

# --------------------------------------------------------------------- encrypted

# 5. pgpmime-encrypted.eml: alice to bob, encrypted to bob and alice, no signature.
cat >"$work/enc.entity" <<'EOF'
Content-Type: text/plain; charset=utf-8
Content-Transfer-Encoding: 7bit

Hi Bob,

The door code for the lab changes on Monday. The new one is 4711.

Alice
EOF
crlf "$work/enc.entity"
encrypt "$work/enc.entity" "$work/enc.asc" bob@example.net alice@example.org
b="------------enc-0005"
encrypted_body "$work/enc.asc" "$b" >"$work/enc.body"
assemble pgpmime-encrypted "$ALICE" "$BOB" "Lab door code" "Tue, 22 Dec 2026 11:00:00 +0100" \
  "encrypted-0005@example.org" "$(encrypted_ct "$b")" "$work/enc.body"

# 11. exchange-mixed-up.eml: the same ciphertext as Exchange rewrites it: multipart/mixed
# with an empty text/plain, the version part and the ciphertext as an attachment.
b="_000_mixedup0011_"
{
  printf -- '--%s\r\n' "$b"
  printf 'Content-Type: text/plain; charset="us-ascii"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n\r\n'
  printf -- '--%s\r\n' "$b"
  printf 'Content-Type: application/pgp-encrypted; name="PGPMIME Versions Identification"\r\n'
  printf 'Content-Description: PGP/MIME Versions Identification\r\n'
  printf 'Content-Disposition: attachment; filename="PGPMIME Versions Identification"; size=11\r\n'
  printf 'Content-Transfer-Encoding: base64\r\n\r\n'
  printf 'Version: 1\r\n' | base64 -w 76 | sed 's/$/\r/'
  printf '\r\n--%s\r\n' "$b"
  printf 'Content-Type: application/octet-stream; name="encrypted.asc"\r\n'
  printf 'Content-Description: OpenPGP encrypted message.asc\r\n'
  printf 'Content-Disposition: attachment; filename="encrypted.asc"\r\n'
  printf 'Content-Transfer-Encoding: base64\r\n\r\n'
  base64 -w 76 "$work/enc.asc" | sed 's/$/\r/'
  printf '\r\n--%s--\r\n' "$b"
} >"$work/mixedup.body"
assemble exchange-mixed-up "$ALICE" "$BOB" "Lab door code" "Tue, 22 Dec 2026 11:00:00 +0100" \
  "encrypted-0005@example.org" \
  "$(printf 'Content-Type: multipart/mixed;\r\n boundary="%s"\r\n' "$b")" "$work/mixedup.body"

# 6. pgpmime-signed-encrypted.eml: one OpenPGP message that is signed and encrypted
# (RFC 3156 §6.2, the "combined" method; gpg --sign --encrypt over the MIME entity).
cat >"$work/se.entity" <<'EOF'
Content-Type: text/plain; charset=utf-8
Content-Transfer-Encoding: 7bit

Hi Bob,

Signed and encrypted: the budget for next year is approved as proposed.

Alice
EOF
crlf "$work/se.entity"
encrypt "$work/se.entity" "$work/se.asc" bob@example.net alice@example.org -- --sign --local-user alice@example.org
b="------------enc-0006"
encrypted_body "$work/se.asc" "$b" >"$work/se.body"
assemble pgpmime-signed-encrypted "$ALICE" "$BOB" "Budget approved" "Tue, 22 Dec 2026 11:05:00 +0100" \
  "signed-encrypted-0006@example.org" "$(encrypted_ct "$b")" "$work/se.body"

# 7. pgpmime-encrypted-attachment.eml: encrypted multipart/mixed, text body and a file.
{
  printf 'Content-Type: multipart/mixed; boundary="------------mixed-0007"\r\n\r\n'
  printf 'This is a multi-part message in MIME format.\r\n--------------mixed-0007\r\n'
  printf 'Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 7bit\r\n\r\n'
  printf 'Hi Bob,\r\n\r\nThe agenda for Thursday is attached.\r\n\r\nAlice\r\n\r\n'
  printf -- '--------------mixed-0007\r\n'
  printf 'Content-Type: text/plain; charset=utf-8; name="agenda.txt"\r\n'
  printf 'Content-Disposition: attachment; filename="agenda.txt"\r\n'
  printf 'Content-Transfer-Encoding: base64\r\n\r\n'
  printf 'Agenda, Thursday 10:00\n\n1. Release review\n2. Roadmap\n3. Any other business\n' |
    base64 -w 76 | sed 's/$/\r/'
  printf '\r\n--------------mixed-0007--\r\n'
} >"$work/att.entity"
encrypt "$work/att.entity" "$work/att.asc" bob@example.net alice@example.org
b="------------enc-0007"
encrypted_body "$work/att.asc" "$b" >"$work/att.body"
assemble pgpmime-encrypted-attachment "$ALICE" "$BOB" "Agenda attached" "Tue, 22 Dec 2026 11:10:00 +0100" \
  "encrypted-attachment-0007@example.org" "$(encrypted_ct "$b")" "$work/att.body"

# 8. pgpmime-encrypted-protected-headers.eml: Thunderbird-style protected headers
# (draft-autocrypt-lamps-protected-headers "v1"): the real Subject inside, "..." outside.
cat >"$work/ph.entity" <<'EOF'
Content-Type: multipart/mixed; boundary="------------ph-0008";
 protected-headers="v1"
From: Alice Example <alice@example.org>
To: Bob Example <bob@example.net>
Message-ID: <protected-0008@example.org>
Subject: Acquisition talks with Initech

This is a multi-part message in MIME format.
--------------ph-0008
Content-Type: text/plain; charset=UTF-8; format=flowed
Content-Transfer-Encoding: 7bit

Hi Bob,

The subject of this message is encrypted too. Keep it between us.

Alice

--------------ph-0008--
EOF
crlf "$work/ph.entity"
encrypt "$work/ph.entity" "$work/ph.asc" bob@example.net alice@example.org -- --sign --local-user alice@example.org
b="------------enc-0008"
encrypted_body "$work/ph.asc" "$b" >"$work/ph.body"
assemble pgpmime-encrypted-protected-headers "$ALICE" "$BOB" "..." "Tue, 22 Dec 2026 11:15:00 +0100" \
  "protected-0008@example.org" "$(encrypted_ct "$b")" "$work/ph.body"

# 8b. pgpmime-encrypted-rfc9788.eml: RFC 9788 header protection, hcp_baseline: the
# Cryptographic Payload carries hp="cipher", the real headers, HP-Outer copies of the
# outer headers, and a Legacy Display Element (hp-legacy-display="1").
cat >"$work/hp.entity" <<'EOF'
MIME-Version: 1.0
Content-Transfer-Encoding: 7bit
Date: Tue, 22 Dec 2026 11:20:00 +0100
From: Alice Example <alice@example.org>
To: Bob Example <bob@example.net>
Subject: Board meeting moved to the 30th
Message-ID: <rfc9788-0009@example.org>
HP-Outer: Date: Tue, 22 Dec 2026 11:20:00 +0100
HP-Outer: From: Alice Example <alice@example.org>
HP-Outer: To: Bob Example <bob@example.net>
HP-Outer: Subject: [...]
HP-Outer: Message-ID: <rfc9788-0009@example.org>
Content-Type: text/plain; charset="utf-8"; hp-legacy-display="1";
 hp="cipher"

Subject: Board meeting moved to the 30th

Hi Bob,

The board meeting moved to the 30th. This message uses RFC 9788 header
protection; a client that implements it hides the Subject line above.

Alice
EOF
crlf "$work/hp.entity"
encrypt "$work/hp.entity" "$work/hp.asc" bob@example.net alice@example.org -- --sign --local-user alice@example.org
b="------------enc-0009"
encrypted_body "$work/hp.asc" "$b" >"$work/hp.body"
assemble pgpmime-encrypted-rfc9788 "$ALICE" "$BOB" "[...]" "Tue, 22 Dec 2026 11:20:00 +0100" \
  "rfc9788-0009@example.org" "$(encrypted_ct "$b")" "$work/hp.body"

# 14. encrypted-no-mdc.eml: a Symmetrically Encrypted Data packet (tag 9, no MDC).
# gpg 2.4 still writes one with --rfc2440 (and warns); it refuses to decrypt it.
encrypt "$work/enc.entity" "$work/nomdc.asc" bob@example.net alice@example.org -- --rfc2440 --cipher-algo AES256
b="------------enc-0014"
encrypted_body "$work/nomdc.asc" "$b" >"$work/nomdc.body"
assemble encrypted-no-mdc "$ALICE" "$BOB" "Lab door code" "Tue, 22 Dec 2026 11:25:00 +0100" \
  "no-mdc-0014@example.org" "$(encrypted_ct "$b")" "$work/nomdc.body"

# 16. encrypted-to-carol-rsa.eml: alice to carol's RSA key (and alice).
cat >"$work/carol.entity" <<'EOF'
Content-Type: text/plain; charset=utf-8
Content-Transfer-Encoding: 7bit

Hi Carol,

Your RSA key still works. The contract draft is ready for your review.

Alice
EOF
crlf "$work/carol.entity"
encrypt "$work/carol.entity" "$work/carol.asc" carol@example.org alice@example.org
b="------------enc-0016"
encrypted_body "$work/carol.asc" "$b" >"$work/carol.body"
assemble encrypted-to-carol-rsa "$ALICE" "$CAROL" "Contract draft" "Tue, 22 Dec 2026 11:30:00 +0100" \
  "to-carol-0016@example.org" "$(encrypted_ct "$b")" "$work/carol.body"

# 18. pgpmime-encrypted-ocb.eml: as 5, but in GnuPG's OCB packet (tag 20, LibrePGP AEAD),
# which upstream GnuPG 2.3+ writes for keys that advertise AEAD.
encrypt "$work/enc.entity" "$work/ocb.asc" bob@example.net alice@example.org -- --force-ocb
b="------------enc-0018"
encrypted_body "$work/ocb.asc" "$b" >"$work/ocb.body"
assemble pgpmime-encrypted-ocb "$ALICE" "$BOB" "Lab door code" "Tue, 22 Dec 2026 11:35:00 +0100" \
  "ocb-0018@example.org" "$(encrypted_ct "$b")" "$work/ocb.body"

# ------------------------------------------------------------------------ inline

# 9. inline-cleartext-signed.eml (the "-- " line is dash-escaped by gpg).
cat >"$work/clear.txt" <<'EOF'
Hi Bob,

This message is signed inline, the old way. Nothing else to it.

Alice
--
Alice Example, release team
EOF
gpg --local-user alice@example.org --clearsign --output "$work/clear.asc" "$work/clear.txt"
crlf "$work/clear.asc"
assemble inline-cleartext-signed "$ALICE" "$BOB" "Inline signed note" "Tue, 22 Dec 2026 12:00:00 +0100" \
  "inline-signed-0009@example.org" \
  "$(printf 'Content-Type: text/plain; charset=us-ascii\r\nContent-Transfer-Encoding: 7bit\r\n')" "$work/clear.asc"

# 10. inline-encrypted.eml: an armored PGP MESSAGE in a text/plain body (to bob and alice).
printf 'Hi Bob,\n\nInline encrypted: the spare key is under the blue pot.\n\nAlice\n' >"$work/inline.txt"
encrypt "$work/inline.txt" "$work/inline.asc" bob@example.net alice@example.org
assemble inline-encrypted "$ALICE" "$BOB" "Inline encrypted note" "Tue, 22 Dec 2026 12:05:00 +0100" \
  "inline-encrypted-0010@example.org" \
  "$(printf 'Content-Type: text/plain; charset=us-ascii\r\nContent-Transfer-Encoding: 7bit\r\n')" "$work/inline.asc"

# ------------------------------------------------------------------- key exchange

# 12. attached-key.eml: carol attaches her public key (application/pgp-keys).
carol_id=$(command gpg --batch --with-colons --list-keys carol@example.org | awk -F: '/^pub/{print $5; exit}')
{
  printf 'This is a multi-part message in MIME format.\r\n--------------key-0012\r\n'
  printf 'Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 7bit\r\n\r\n'
  printf 'Hi Alice,\r\n\r\nMy public key is attached, so you can write to me encrypted.\r\n\r\nCarol\r\n\r\n'
  printf -- '--------------key-0012\r\n'
  printf 'Content-Type: application/pgp-keys; name="OpenPGP_0x%s.asc"\r\n' "$carol_id"
  printf 'Content-Description: OpenPGP public key\r\n'
  printf 'Content-Disposition: attachment; filename="OpenPGP_0x%s.asc"\r\n' "$carol_id"
  printf 'Content-Transfer-Encoding: 7bit\r\n\r\n'
  sed 's/\r*$/\r/' "$keys/carol.public.asc"
  printf '\r\n--------------key-0012--\r\n'
} >"$work/key.body"
assemble attached-key "$CAROL" "$ALICE" "My OpenPGP key" "Tue, 22 Dec 2026 13:00:00 +0100" \
  "attached-key-0012@example.org" \
  "$(printf 'Content-Type: multipart/mixed; boundary="------------key-0012"\r\n')" "$work/key.body"

# 13. autocrypt.eml: plain mail with an Autocrypt header (Autocrypt Level 1). keydata is
# the minimal binary key: primary, the user id for the address, the encryption subkey,
# and their latest self-signatures.
gpg --export-options export-minimal,export-clean \
  --export-filter keep-uid='mbox = alice@example.org' \
  --export-filter drop-subkey='usage !~ e' \
  --export alice@example.org >"$work/alice.autocrypt.gpg"
{
  printf 'Autocrypt: addr=alice@example.org; prefer-encrypt=mutual; keydata=\r\n'
  base64 -w 72 "$work/alice.autocrypt.gpg" | sed 's/^/ /; s/$/\r/'
  printf 'Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 7bit\r\n'
} >"$work/ac.ct"
printf 'Hi Bob,\r\n\r\nMy mail client sends my key in the Autocrypt header now.\r\n\r\nAlice\r\n' >"$work/ac.body"
assemble autocrypt "$ALICE" "$BOB" "Autocrypt test" "Tue, 22 Dec 2026 13:05:00 +0100" \
  "autocrypt-0013@example.org" "$(cat "$work/ac.ct")" "$work/ac.body"

echo "Wrote $(ls "$keys" | wc -l) key files and $(ls "$msgs" | wc -l) messages with $(command gpg --version | head -1)."
