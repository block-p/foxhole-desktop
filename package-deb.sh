#!/usr/bin/env bash
set -euo pipefail

repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
workspace="$(cd -- "$repo/../.." && pwd)"
mkdir -p "$workspace/work" "$repo/dist"

cargo build --release --locked --manifest-path "$repo/Cargo.toml"

version="$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$repo/Cargo.toml" | head -n 1)"
arch="$(dpkg --print-architecture)"
stage="$(mktemp -d "$workspace/work/foxhole-deb.XXXXXX")"
trap 'rm -rf "$stage"' EXIT

install -D -m 0755 "$repo/target/release/foxhole-rs" "$stage/usr/bin/foxhole-rs"
install -D -m 0644 "$repo/foxray.desktop" "$stage/usr/share/applications/foxray.desktop"
install -D -m 0644 "$repo/foxray.svg" "$stage/usr/share/icons/hicolor/scalable/apps/foxray.svg"
install -D -m 0644 "$repo/README.md" "$stage/usr/share/doc/foxray/README.md"
install -D -m 0644 "$repo/LICENSE" "$stage/usr/share/doc/foxray/copyright"
find "$stage" -type d -exec chmod 0755 {} +

mkdir -p "$stage/DEBIAN"
chmod 0755 "$stage/DEBIAN"
cat > "$stage/DEBIAN/control" <<EOF
Package: foxray
Version: $version
Section: net
Priority: optional
Architecture: $arch
Maintainer: Foxray contributors
Provides: foxhole-rs
Conflicts: foxhole-rs
Replaces: foxhole-rs
Depends: libc6, libgcc-s1, libxcb1, libxcb-xkb1, libxkbcommon0, libxkbcommon-x11-0, libx11-6, libx11-xcb1, libvulkan1, libwayland-client0, libwayland-cursor0, libwayland-egl1, libfontconfig1, libfreetype6
Recommends: iproute2, nftables, util-linux, policykit-1 | polkitd
Description: Foxray desktop client for Firefox VPN
 Foxray provides Mozilla account authorization, VPN region selection,
 proxy and system tunnel modes, IP information, traffic counters, and a
 tray icon that keeps the app available when its window is closed.
EOF

package="$repo/dist/foxray_${version}_${arch}.deb"
rm -f "$package"
dpkg-deb --root-owner-group --build "$stage" "$package"
