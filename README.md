# nimbra-core

<p align="center">
  <img src=".github/assets/showcase.png" alt="One mail engine, every app: Nimbra's mail engine in Rust, one core for Mac, iPhone and Android. The nimbra-core card lists what is inside (providers, the encrypted store, sending, snooze, blocked senders, address suggestions, brand logos, signatures and preferences), between the Mac app using the Rust crate and the Swift and Kotlin bindings for the phones." />
</p>

The mail engine behind the Nimbra email client, without any UI: Gmail, Microsoft and IMAP/SMTP accounts, MIME, server discovery, the
encrypted on-device store, sending (undo send and send later), snooze and reminders, blocked senders, address
suggestions, people search and the `with:` search word, Apple Contacts (handed over by the app), sender and
account pictures (Apple Contacts, BIMI, Gravatar, website icons and Google's copy of them), signatures and preferences. Both Nimbra apps run it: the macOS app ([desktop](https://github.com/nimbra-mail/desktop))
as a Rust crate, and the iOS app ([ios](https://github.com/nimbra-mail/ios)) as a Swift package.

Private by default: mail and sign-ins stay on the device. Secrets live only in the Keychain, the store is encrypted
with a key kept there, and nothing secret is logged or put into an error.

## Layout

| Path | What |
| --- | --- |
| `crates/nimbra-core` | The engine: the mail model and the `Provider` interface (`mail.rs`), the providers (Gmail, Microsoft, IMAP and SMTP), the encrypted store and the mailboxes kept in it, sending, snooze, signatures, suggestions and Apple Contacts (handed over by the app), and the shared preferences. Its `lib.rs` lists every module with what it does. |
| `crates/nimbra-ffi` | The engine for Swift and Kotlin, through [UniFFI](https://mozilla.github.io/uniffi-rs): one `Engine` object, a `SecretStore` the app implements, and a few free functions. |
| `Package.swift`, `Sources/NimbraCore` | The Swift package iOS uses: the generated Swift API (kept in git, never edited by hand) over `NimbraFFI.xcframework`. |
| `scripts/build-ios-core.sh` | Builds the XCFramework (iPhone and Apple silicon simulator) and generates the Swift API. |
| `scripts/build-android-core.sh`, `android/kotlin` | Builds the shared libraries for Android (arm64-v8a, x86_64) and generates the Kotlin API (kept in git, never edited by hand). |
| `scripts/release` | Releases a version: checks, the XCFramework zip, `Package.swift`, the tag and the GitHub Release. |
| `docs/testing.md` | The live IMAP and SMTP tests against local servers. |
| `docs/swift.md` | The engine in Swift: setting it up in the app, and every call by area. |
| `docs/push.md` | Push for new mail on iOS: the push server's client, the Gmail watch and Graph subscription, and what the notification extension reads. |
| `CHANGELOG.md`, `docs/releasing.md` | What changed in each version, and how a release is made. |

## Checking a change

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets
cargo test --workspace
```

Tests use sample data and `example.com` addresses. They never touch the network, a real mailbox, the Keychain or
the Mac app's own folders.

## How the apps use it

Both apps use a published release, and both have `scripts/local-core.sh` to build against a checkout of this repo
next to them (`../core`) while trying a change: `on` switches to it, `off` goes back to the release (run it before
committing there), and `status` says which one is in use.

**macOS** ([desktop](https://github.com/nimbra-mail/desktop)) depends on the crate by its release tag, in
`Cargo.toml`:

```toml
nimbra-core = { git = "https://github.com/nimbra-mail/core", tag = "v<version>" }
```

The app brings the modules in by name (`use nimbra_core::{mail, gmail, …}`), so its code reads `crate::mail` as
before. The `test-support` feature gives the app's own tests temporary stores. The Mac app keeps its folders where
they have always been (`~/Library/Application Support/Nimbra`).

**iOS** ([ios](https://github.com/nimbra-mail/ios)) depends on the Swift package by this repo's URL and an exact version; SwiftPM takes the release's prebuilt XCFramework, so the app builds without Rust. [The engine in Swift](docs/swift.md) has the setup and every call, by area.

**Android** ([android](https://github.com/nimbra-mail/android)) downloads the release's `NimbraCoreAndroid.zip` (the
shared libraries and the Kotlin API) at a pinned version and checksum, so it too builds without Rust.

## Building for iOS

Needs Xcode and rustup with the iOS targets:

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim   # once
./scripts/build-ios-core.sh
```

This writes `NimbraFFI.xcframework` (not in git) and `Sources/NimbraCore/NimbraCore.swift` (in git, so a change to
the API shows in review: commit it with the Rust change). `Package.swift` uses the local XCFramework when it is
there.

## Building for Android

Needs the Android NDK (Android Studio's SDK Manager, or `ANDROID_NDK_HOME`), cargo-ndk and rustup with the Android
targets:

```sh
rustup target add aarch64-linux-android x86_64-linux-android   # once
cargo install cargo-ndk                                        # once
./scripts/build-android-core.sh
```

This writes `android/jniLibs` (not in git) and `android/kotlin/com/riangle/nimbra/core/nimbra_ffi.kt` (in git: commit
it with the Rust change, as the Swift API). The Android app's `scripts/local-core.sh on` builds against it.

## Releasing

`./scripts/release <version>` checks the engine, builds the XCFramework zip, points `Package.swift` at it, tags the
version and publishes the GitHub Release with the [CHANGELOG.md](CHANGELOG.md) section as its notes. A release carries
the XCFramework, so that iOS can depend on the package by URL and checksum without building Rust.
[docs/releasing.md](docs/releasing.md) has the details.

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) has how to work on it and the commit style
([Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/)). Found a security problem? Report it
privately: see [SECURITY.md](SECURITY.md).
Questions or ideas? Talk to us on [Discord](https://nimbra.me/discord).

## License

[MIT](LICENSE)
