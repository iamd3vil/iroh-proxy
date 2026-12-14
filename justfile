# Build a signed Android release APK using the encrypted signing bundle.
android-release:
    #!/usr/bin/env bash
    set -euo pipefail
    cd android
    identity=${ANDROID_SIGNING_IDENTITY:-"$HOME/.ssh/id_ed25519"}
    signing_dir=$(mktemp -d "${TMPDIR:-/tmp}/iroh-proxy-signing.XXXXXXXX")
    trap 'rm -rf -- "$signing_dir"' EXIT
    trap 'exit 1' HUP INT TERM

    age --decrypt --identity "$identity" release-signing.tar.age \
        | tar -xf - -C "$signing_dir" keystore.properties release.jks
    ./gradlew --no-daemon --no-configuration-cache \
        -PandroidSigningProperties="$signing_dir/keystore.properties" :app:assembleRelease
