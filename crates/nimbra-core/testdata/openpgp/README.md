# OpenPGP interoperability fixtures

Mail signed and encrypted by GnuPG, for testing how Nimbra's engine reads OpenPGP mail.

> **TEST-ONLY KEYS.** Every key in `keys/` was generated for these fixtures, belongs to a
> fake identity on the RFC 2606 domains `example.org` and `example.net`, and has its
> secret key published here. They are not anyone's keys and are never used for real mail.
> The secret keys are named `*.secret.TEST-ONLY.asc` so no scanner or reader mistakes them
> for a leak.

Regenerate everything with `./generate.sh` (GnuPG 2.4 or newer). It runs gpg in its own
throwaway `GNUPGHOME` (a `mktemp` directory, never `~/.gnupg`), with no keyserver or WKD
lookups, and deletes it afterwards. **Regenerating changes every byte**: keys are new and
signatures carry timestamps and random nonces. Tests check outcomes (decrypts, valid,
invalid, who signed), never fingerprints, key ids or signature bytes; find a key's id by
reading `keys/`, not by hardcoding it.

Generated with:

```
gpg (GnuPG) 2.4.9
libgcrypt 1.12.4
```

(Arch Linux package `gnupg 2.4.9-4`.)

## Keys

| Identity | Keys | Passphrase | Files |
| --- | --- | --- | --- |
| `Alice Example <alice@example.org>` | Ed25519 (EdDSA, sign+certify) + Cv25519 (ECDH, encrypt) | none | `alice.public.asc`, `alice.public.gpg`, `alice.secret.TEST-ONLY.asc` |
| `Bob Example <bob@example.net>` | Ed25519 + Cv25519 | `test-passphrase-bob` | `bob.public.asc`, `bob.public.gpg`, `bob.secret.TEST-ONLY.asc` |
| `Carol Example <carol@example.org>` | RSA 3072 (sign+certify) + RSA 3072 (encrypt) | none | `carol.public.asc`, `carol.public.gpg`, `carol.secret.TEST-ONLY.asc` |
| `Mallory Example <mallory@example.net>` | Ed25519 only (sign), used to forge | none | `mallory.public.asc`, `mallory.public.gpg`, `mallory.secret.TEST-ONLY.asc` |

No key expires. `.public.asc` is armored, `.public.gpg` is the same key in binary.

## Messages

Every message is RFC 5322 with CRLF line endings (`.gitattributes` keeps git from
converting them). "gpg says" is what `gpg --verify` / `gpg --decrypt` reported on the
parts cut out of the `.eml` bytes.

| File | What it is | A correct client | gpg says |
| --- | --- | --- | --- |
| `pgpmime-signed.eml` | RFC 3156 `multipart/signed` by alice, `micalg=pgp-sha512`, text/plain quoted-printable body (soft line break, UTF-8 `é`). The signed part ends with CRLF, then a CRLF that belongs to the boundary. | Valid signature by alice, matches From. | Good signature, alice, EdDSA, SHA-512, class 0x00 |
| `pgpmime-signed-html.eml` | As above over a `multipart/alternative` (text + HTML). | Valid signature by alice. | Good signature, alice |
| `pgpmime-signed-tampered.eml` | `pgpmime-signed.eml` with "10:00" changed to "11:00" after signing; same signature. | Invalid (bad) signature. | BAD signature from alice |
| `pgpmime-signed-mismatch.eml` | Valid signature by mallory over the same body, `From: alice`. | Signature valid, but signer does not match From: not shown as signed by alice. | Good signature, mallory |
| `pgpmime-encrypted.eml` | RFC 3156 `multipart/encrypted` with the `Version: 1` control part, encrypted (not signed) to bob and alice. | Bob decrypts it: text/plain, door code 4711; no signature. | Decrypts (SEIPD v1 + MDC, AES-256) |
| `pgpmime-signed-encrypted.eml` | Signed and encrypted in one OpenPGP message (RFC 3156 §6.2, `gpg --sign --encrypt` over the MIME entity). | Decrypts; valid signature by alice. | Decrypts, Good signature, alice |
| `pgpmime-encrypted-attachment.eml` | Encrypted `multipart/mixed`: text body and `agenda.txt` (base64) inside. | Decrypts; shows the body and one attachment. | Decrypts |
| `pgpmime-encrypted-protected-headers.eml` | Thunderbird-style protected headers (`protected-headers="v1"`, draft-autocrypt-lamps-protected-headers): outer `Subject: ...`, the inner part has the real Subject, From, To, Message-ID. Signed and encrypted. | Shows the inner Subject "Acquisition talks with Initech". | Decrypts, Good signature |
| `pgpmime-encrypted-rfc9788.eml` | RFC 9788 header protection (hcp_baseline): outer `Subject: [...]`; the inner text/plain has `hp="cipher"`, the real headers, `HP-Outer:` copies of every outer header, and a Legacy Display Element (`hp-legacy-display="1"`, a `Subject:` line at the top of the body). Signed and encrypted. | Shows the inner Subject "Board meeting moved to the 30th" and hides the Legacy Display line. | Decrypts, Good signature |
| `pgpmime-encrypted-ocb.eml` | As `pgpmime-encrypted.eml`, but in GnuPG's OCB packet (tag 20, LibrePGP AEAD, AES-256/OCB, chunk size 16), made with `--force-ocb`. Upstream GnuPG 2.3+ writes this to keys that advertise AEAD. Not part of RFC 9580. | Decrypts it, or says clearly that the format is not supported. Never treats it as unencrypted. | Decrypts (AEAD OCB) |
| `inline-cleartext-signed.eml` | text/plain body that is a `-----BEGIN PGP SIGNED MESSAGE-----` clearsign by alice (`Hash: SHA512`); the `-- ` signature separator is dash-escaped (`- --`; gpg also drops its trailing space). | Valid signature by alice over the text. | Good signature, alice, class 0x01 (text) |
| `inline-encrypted.eml` | text/plain body that is an armored `PGP MESSAGE` to bob and alice, not signed. | Bob decrypts it. | Decrypts |
| `exchange-mixed-up.eml` | The ciphertext of `pgpmime-encrypted.eml` as Exchange rewrites it: `multipart/mixed` with an empty text/plain, `application/pgp-encrypted` ("PGPMIME Versions Identification", base64 `Version: 1`) and `application/octet-stream` `encrypted.asc` (base64). | Repairs it (as Thunderbird/Enigmail do) and decrypts it like `pgpmime-encrypted.eml`. | Decrypts (after base64-decoding the attachment) |
| `attached-key.eml` | Plain mail from carol with her public key attached as `application/pgp-keys` (`OpenPGP_0x<keyid>.asc`). | Offers to import carol's key; never imports silently. | One RSA 3072 key, carol, encryption subkey |
| `autocrypt.eml` | Plain mail from alice with `Autocrypt: addr=alice@example.org; prefer-encrypt=mutual; keydata=...`. keydata is the minimal binary key (primary, the alice user id, the encryption subkey and their self-signatures, 414 bytes). | Records alice's Autocrypt key for alice@example.org. | Key parses: Ed25519 primary, alice uid, Cv25519 subkey |
| `encrypted-no-mdc.eml` | Encrypted to bob and alice in a Symmetrically Encrypted Data packet (tag 9): no integrity protection. Made with `--rfc2440 --cipher-algo AES256`, which gpg 2.4 still writes (with a warning). | Refuses to show the content. | "message was not integrity protected", "decryption forced to fail!" (exit 2) |
| `sha1-signed.eml` | As `pgpmime-signed.eml`, signed with `--digest-algo SHA1`, `micalg=pgp-sha1`. | Rejects the signature (SHA-1 is not collision resistant; RFC 9580 forbids new SHA-1 signatures). | **Good signature**: gpg 2.4.9 still accepts SHA-1 data signatures, so the rejection is the client's own rule |
| `mime-wrapped-signed.eml` | `pgpmime-signed.eml`'s signed part, unchanged, nested inside an unsigned `multipart/mixed` after a text part with the attacker's own text ("wire the payment"). | Does not show the message as signed by alice (at most the nested part, clearly marked, never the attacker's text). | The nested part alone: Good signature, alice |

## What GnuPG 2.4.9 produced

From `gpg --list-packets` on the keys and messages:

- **Keys are v4.** Ed25519 is the legacy EdDSA algorithm 22 (curve OID 1.3.6.1.4.1.11591.15.1),
  Cv25519 is ECDH algorithm 18 (OID 1.3.6.1.4.1.3029.1.5.1), RSA is algorithm 1. No v5 or v6
  keys, and no RFC 9580 Ed25519 (27) or X25519 (25). Self-signatures are v4, SHA-512.
- **No AEAD advertised.** The self-signatures carry `features: 01` (SEIPD v1 / MDC only),
  `pref-sym-algos: 9 8 7 2` (AES-256, AES-192, AES-128, 3DES), `pref-hash-algos: 10 9 8 11 2`
  (SHA-512, 384, 256, 224, SHA-1) and no AEAD preference subpacket. So, without
  `--force-ocb`, gpg encrypted every message here as **SEIPD v1 with MDC (tag 18), AES-256**,
  ZLIB-compressed (tag 8). Only `pgpmime-encrypted-ocb.eml` has the OCB packet (tag 20).
  No message is RFC 9580 SEIPD v2: gpg 2.4 can't write one.
- **PKESK packets are v3**, one per recipient (bob and alice), with ECDH (18) or RSA (1).
- **Signatures are v4**, EdDSA (22) over SHA-512 by default (`micalg=pgp-sha512`), with an
  issuer fingerprint subpacket (33) and a Signer's User ID subpacket (28) naming the
  address. Signed+encrypted messages use a v3 one-pass signature packet, and gpg writes
  their encrypted packet with **partial body lengths** (`partial new-ctb`).
- Bob's secret key is protected with iterated+salted S2K (SHA-1, count 65011712) and
  AES-128 CFB (S2K usage 254, SHA-1 checksum); the others are unprotected.
- No `--rfc4880` or other compatibility switch was needed for any fixture except the two
  that are meant to be odd: `--rfc2440` (no MDC) and `--force-ocb` (OCB).

Note: this Arch build advertises no AEAD in new keys. Stock upstream GnuPG 2.3/2.4 builds
are known to set the AEAD feature bit and an OCB preference in new keys, and then encrypt
to such keys with the OCB packet by default. That is what `pgpmime-encrypted-ocb.eml`
stands in for; a client reading mail from GnuPG users will meet it.

## Scanners

- The workspace pre-commit hook (`scripts/hooks/pre-commit` in nimbra-mail/workspace) looks
  for `-----BEGIN [A-Z ]*PRIVATE KEY-----`. An OpenPGP secret key starts
  `-----BEGIN PGP PRIVATE KEY BLOCK-----`, so it does not match (" BLOCK" comes between
  "KEY" and the dashes), and none of the file names here end in `.key` or `.pem`. Its other
  token patterns (`AKIA…`, `AIza…`) could in theory turn up by chance in base64 after a
  regeneration; nothing does now. That hook is for the workspace repo; core has no hook
  and its CI has no secret scanner.
- GitHub secret scanning or other tools may still flag the `PGP PRIVATE KEY BLOCK` files.
  They are published on purpose: see the warning at the top.
