# imap-proto 0.16.7, patched for Nimbra

The `imap` crate (3.0.0-alpha.15, the latest) depends on `imap-proto` 0.16, whose parser
rejects a `BODYSTRUCTURE` whose transfer encoding is `NIL`. iCloud sends exactly that for a
part with no `Content-Transfer-Encoding` header, so one such message failed a whole FETCH
(reported by `imap` as a BYE), and an iCloud account could not load its mail.

The one change, backported from imap-proto 0.17 (which accepts `NIL` as `7BIT`):
`body_encoding` in `src/parser/rfc3501/body_structure.rs`, with a test.

And one addition: the `PREVIEW` fetch attribute (RFC 8970), which no imap-proto release
reads, so a server's message previews can be asked for (`src/parser/rfc8970.rs`,
`AttributeValue::Preview`). Without it a FETCH reply with one fails to parse.

And one fix: a quoted mailbox name in LIST and LSUB has its escapes undone (`unescaped`,
`mailbox_name` in `src/parser/rfc3501/mod.rs`, with a test). Upstream kept `\"` and `\\`
in the name, so the `imap` crate, which escapes a name again when it sends one, asked
for a folder that does not exist: a Proton Mail Bridge label named `Say "hi"` never
loaded.

And three allowances for what Proton Mail Bridge (its IMAP server, gluon) writes in a
`BODYSTRUCTURE`, each of which failed the whole FETCH (`src/parser/rfc3501/body_structure.rs`,
with tests): an attached message's body right after its envelope with no space
(`body_type_message`); an empty parameter list `()` for none, as a disposition with no
parameters comes (`body_param`); and `NIL NIL` for a type it could not read, taken as
text/plain (`media_name`).

And the `NAMESPACE` response (RFC 2342), which no imap-proto release reads
(`src/parser/rfc2342.rs`, `Response::Namespace`, with tests). The `imap` crate takes a line
it cannot read for a BYE and stops in the middle of the reply, so asking where a server
keeps shared mailboxes broke the connection.

And three allowances for what QQ Mail sends in a FETCH reply, each of which failed it
whole (with tests in `src/parser/tests.rs`): raw 8-bit bytes in a quoted string, as
IMAP4rev2 allows UTF-8 there (`quoted` in `src/parser/core.rs`; a CR or LF still is not
one); `INTERNALDATE NIL`, read as an empty date instead of a panic (`msg_att_internal_date`);
and a body section's partial range echoed whole, `<0.2048>`, read as its start
(`msg_att_body_section` in `src/parser/rfc3501/body.rs`).

And one allowance for Gmail: a label in `X-GM-LABELS` may come as a literal
(`{6}\r\nab"c d`), as an astring can, not only as an atom or a quoted string
(`gmail_label_list` in `src/parser/gmail.rs`, with a test in `src/parser/tests.rs`). A
message with such a label failed its whole FETCH, even asked alone, so it was passed over.

And one allowance for Dovecot: a file name its message wrote in raw Latin-1 comes so in a
`BODYSTRUCTURE`, and is read as that when it is not UTF-8 (`string_text` in
`src/parser/core.rs`, with a test in `src/parser/rfc3501/body_structure.rs`). One umlaut in
an attachment's name failed the whole FETCH.

And one limit: a `BODYSTRUCTURE` nests at most 32 levels (`MAX_DEPTH` in
`src/parser/rfc3501/body_structure.rs`, with a test), and so do the lists of a body
extension. Upstream calls itself once a level, and the sender chooses the levels: a message
with 80 others attached one in another ran a 512 KiB thread out of stack, and the app ended
each time it read the folder. Deeper, the reply is an error, and the engine asks for
the messages without their structure.

Used through `[patch.crates-io]` in this workspace and in the desktop app. Remove this
folder and both patches once `imap` depends on an imap-proto that does all of this.

Upstream: https://github.com/djc/tokio-imap (MIT OR Apache-2.0, see the license files).
