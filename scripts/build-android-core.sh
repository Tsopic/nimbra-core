#!/usr/bin/env bash
# Builds the mail engine for Android: crates/nimbra-ffi as a shared library per ABI plus
# its Kotlin bindings, into android/ at this repo's root.
#
#   ./scripts/build-android-core.sh                 # release build, for the Android app
#   ./scripts/build-android-core.sh --release-zip   # the same, plus the zip and checksum a
#                                                   # GitHub release carries
#   NIMBRA_ANDROID_PROFILE=debug ./scripts/build-android-core.sh
#
# Writes, at the repo root:
#   android/jniLibs/<abi>/libnimbra_ffi.so               the engine (ignored by git)
#   android/kotlin/com/riangle/nimbra/core/nimbra_ffi.kt  the generated Kotlin API (kept in
#                                                         git, to review)
#   NimbraCoreAndroid.zip                                 with --release-zip only (ignored)
#
# Needs the Android NDK (Android Studio's SDK Manager, or ANDROID_NDK_HOME), cargo-ndk
# (`cargo install cargo-ndk`) and rustup with the Android targets
# (`rustup target add aarch64-linux-android x86_64-linux-android`). SQLCipher's OpenSSL is
# built from source, which needs perl. It builds with rustup's stable toolchain even when
# another Rust (Homebrew's) comes first on PATH.
set -euo pipefail
cd "$(dirname "$0")/.."

ZIP=0
for arg in "$@"; do
  case "$arg" in
    --release-zip) ZIP=1 ;;
    *) echo "error: unknown option $arg" >&2; exit 1 ;;
  esac
done
PROFILE="${NIMBRA_ANDROID_PROFILE:-release}"
# Phones (arm64-v8a) and the emulator on Intel machines and CI (x86_64). The emulator on
# Apple silicon is arm64-v8a.
ABIS=(arm64-v8a x86_64)
TARGETS=(aarch64-linux-android x86_64-linux-android)
# The Android app's minSdk (android/app/build.gradle.kts).
API_LEVEL="${NIMBRA_ANDROID_API:-29}"
OUT=android

# The Android engine is given its sign-in clients by the app at run time: nothing is built in.
unset NIMBRA_BUILTIN_GOOGLE_CLIENT_ID NIMBRA_BUILTIN_GOOGLE_CLIENT_SECRET NIMBRA_BUILTIN_MICROSOFT_CLIENT_ID

command -v rustup >/dev/null || { echo "error: rustup is needed (https://rustup.rs)" >&2; exit 1; }
# rustup's own cargo and rustc, named outright, as in build-ios-core.sh.
CARGO_BIN="$(rustup which --toolchain stable cargo)"
export RUSTC="$(rustup which --toolchain stable rustc)"
cargo() { "$CARGO_BIN" "$@"; }
installed=$'\n'"$(rustup target list --toolchain stable --installed)"$'\n'
for target in "${TARGETS[@]}"; do
  [[ "$installed" == *$'\n'"$target"$'\n'* ]] || {
    echo "error: missing Rust target $target: rustup target add ${TARGETS[*]}" >&2
    exit 1
  }
done
cargo ndk --version >/dev/null 2>&1 || { echo "error: cargo-ndk is needed: cargo install cargo-ndk" >&2; exit 1; }

# The NDK: ANDROID_NDK_HOME, else the newest one in the Android SDK.
if [ -z "${ANDROID_NDK_HOME:-}" ]; then
  SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}}"
  NDK="$(ls -d "$SDK"/ndk/* 2>/dev/null | sort -V | tail -1 || true)"
  [ -n "$NDK" ] || { echo "error: no Android NDK: install one with Android Studio's SDK Manager, or set ANDROID_NDK_HOME" >&2; exit 1; }
  export ANDROID_NDK_HOME="$NDK"
fi

# Its own target folder: the Mac and iOS builds use others.
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-target/android}"
flags=()
[ "$PROFILE" = "release" ] && flags+=(--release)
# The Android build strips the libraries with the NDK when it packages the app; stripping
# here needs rustup's rust-objcopy, which not every toolchain install can run.
export CARGO_PROFILE_RELEASE_STRIP=false

rm -rf "$OUT/jniLibs"
abi_flags=()
for abi in "${ABIS[@]}"; do abi_flags+=(-t "$abi"); done
echo "Building nimbra-ffi for ${ABIS[*]} ($PROFILE)"
cargo ndk "${abi_flags[@]}" -P "$API_LEVEL" -o "$OUT/jniLibs" build -p nimbra-ffi --lib "${flags[@]}"

# The bindings come from the library's own metadata, read from a host build of it.
echo "Generating the Kotlin bindings"
HOST_TARGET_DIR="target/ios"
CARGO_TARGET_DIR="$HOST_TARGET_DIR" cargo build -p nimbra-ffi --lib "${flags[@]}"
HOST_LIB="$HOST_TARGET_DIR/$PROFILE/libnimbra_ffi.dylib"
[ -f "$HOST_LIB" ] || HOST_LIB="$HOST_TARGET_DIR/$PROFILE/libnimbra_ffi.so"
GENERATED="$CARGO_TARGET_DIR/kotlin"
rm -rf "$GENERATED"
CARGO_TARGET_DIR="$HOST_TARGET_DIR" cargo run -q -p nimbra-ffi --features bindgen --bin uniffi-bindgen -- \
  generate --library "$HOST_LIB" --language kotlin --no-format --out-dir "$GENERATED"
rm -rf "$OUT/kotlin"
mkdir -p "$OUT"
cp -R "$GENERATED" "$OUT/kotlin"

if [ "$ZIP" = "1" ]; then
  rm -f NimbraCoreAndroid.zip
  # Stored paths start at jniLibs/ and kotlin/, as the app's Gradle build expects.
  (cd "$OUT" && zip -qrX ../NimbraCoreAndroid.zip jniLibs kotlin)
  echo "Release zip: $PWD/NimbraCoreAndroid.zip"
  echo "Checksum: $(shasum -a 256 NimbraCoreAndroid.zip | cut -d' ' -f1)"
fi
echo "Done: $PWD/$OUT"
