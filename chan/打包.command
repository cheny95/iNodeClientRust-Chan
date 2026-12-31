#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"
project=$PWD
log="$project/../Chan构建日志-10.txt"
(
set -euo pipefail
trap 'echo "构建失败，详情见 $log"' ERR
[[ "$(uname -m)" == arm64 ]] || { echo '需要 Apple Silicon 原生终端'; exit 1; }
export MACOSX_DEPLOYMENT_TARGET=14.0
cache="${TMPDIR:?}/iNodeARM-internal-$UID"
mkdir -p "$cache"
[[ -O "$cache" && ! -L "$cache" ]] || exit 1
export CARGO_HOME="$cache/registry-home"
mkdir -p "$CARGO_HOME"
rustc -V
./scripts/check-locales
stage=$(mktemp -d /private/tmp/chan-inode.XXXXXXXX)
trap 'rm -rf "$stage"' EXIT
rustc --edition 2024 --test src/handshake.rs -o "$stage/handshake-check"
"$stage/handshake-check"
target=aarch64-apple-darwin
echo '正在准备 Rust 依赖和 OpenVPN 组件'
./scripts/cargo fetch --locked --target "$target"
./scripts/build-openvpn3
sep=$(printf '\037')
export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$HOME=/build/home${sep}--remap-path-prefix=$PWD=/build/project${sep}--remap-path-prefix=$CARGO_HOME=/build/cargo"
./scripts/cargo build --locked --release --features openvpn3 --target "$target" --bin inode-rs
app="$stage/iNodeClientRust.app"
contents="$app/Contents"
mkdir -p "$contents"/{MacOS,Helpers,Resources/Locales}
swiftc -swift-version 5 -module-cache-path "$stage/modules" -O -target arm64-apple-macosx14.0 -parse-as-library -warnings-as-errors \
  macos/Application.swift macos/ClientView.swift macos/SettingsView.swift macos/AboutView.swift \
  macos/AppUpdater.swift macos/Localization.swift macos/Engine.swift macos/TunnelAuthorization.swift \
  macos/AdvancedSettings.swift macos/CertificateReview.swift macos/ConnectionLog.swift \
  macos/CopyMessageButton.swift macos/PasswordInput.swift macos/Profiles.swift macos/LocalConfig.swift \
  macos/OpenVPN.swift macos/ManualOpenVPN.swift macos/OVPNProfile.swift -o "$contents/MacOS/iNodeClientRust"
engine="$contents/Helpers/inode-rs"
cp -X "target/$target/release/inode-rs" "$engine"
strip -S -x "$engine"
codesign --force --sign - --identifier io.github.mozkoe.inode.engine --options runtime --timestamp=none "$engine"
codesign --verify --strict "$engine"
hash=$(codesign -dvvv "$engine" 2>&1 | awk -F= '/^CDHash=/ {print $2}')
[[ "$hash" =~ ^[a-f0-9]{40}$ ]] || exit 1
"$engine" self-test
version=$("$engine" --service-version | awk '$1=="inode-helper" {print $2}')
[[ -n "$version" ]] || exit 1
cp -X chan/Info.plist "$contents/"
plutil -replace VPNEngineCDHash -string "$hash" "$contents/Info.plist"
plutil -replace VPNServiceVersion -string "$version" "$contents/Info.plist"
plutil -replace CFBundleShortVersionString -string 0.3.1.10 "$contents/Info.plist"
plutil -replace CFBundleVersion -string 30110 "$contents/Info.plist"
plutil -replace VPNBuildDate -string "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$contents/Info.plist"
cp -X chan/VPN.icns LICENSE "$contents/Resources/"
cp -X target/ovpn3-build/CREDITS.txt "$contents/Resources/OpenVPN-CREDITS.txt"
cp -X target/ovpn3-build/LICENSE.txt "$contents/Resources/OpenVPN-LICENSE.txt"
./scripts/third-party-notices > "$contents/Resources/THIRD-PARTY-NOTICES.txt"
cp -X macos/Locales/*.json "$contents/Resources/Locales/"
codesign --force --sign - --options runtime --timestamp=none "$app"
codesign --verify --deep --strict "$app"
name=iNodeClientRust-Chan-0.3.1.10-arm64.zip
ditto -c -k --norsrc --noextattr --keepParent "$app" "$stage/$name"
ditto -x -k "$stage/$name" "$stage/check"
verify="$stage/check/iNodeClientRust.app"
codesign --verify --deep --strict "$verify"
cmp "$engine" "$verify/Contents/Helpers/inode-rs"
for f in "$verify/Contents/MacOS/iNodeClientRust" "$verify/Contents/Helpers/inode-rs"; do
  [[ "$(lipo -archs "$f")" == arm64 ]]
done
cp "$stage/$name" "../$name"
shasum -a 256 "../$name"
echo "构建成功 $project/../$name"
) 2>&1 | tee "$log"
