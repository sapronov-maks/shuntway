#!/bin/sh
# Сборка AppImage из готового target/release/shuntway (сначала `cargo build --release`).
# Запуск из корня проекта: res/linux/build-appimage.sh <путь к appimagetool>
# Результат в корне: shuntway-x86_64.AppImage и shuntway-x86_64.AppImage.sha256 (их ищет самообновление).
set -eu
TOOL="$1"
ARCH=x86_64
OUT="shuntway-$ARCH.AppImage"
APPDIR="$(mktemp -d)/Shuntway.AppDir"
trap 'rm -rf "$(dirname "$APPDIR")"' EXIT

install -Dm755 target/release/shuntway "$APPDIR/usr/bin/shuntway"
install -Dm644 res/linux/shuntway.desktop "$APPDIR/usr/share/applications/shuntway.desktop"
install -Dm644 res/linux/shuntway.png "$APPDIR/usr/share/icons/hicolor/256x256/apps/shuntway.png"
cp res/linux/shuntway.desktop res/linux/shuntway.png "$APPDIR/"
ln -s usr/bin/shuntway "$APPDIR/AppRun"

# appimagetool сам — AppImage; без FUSE (сборочные машины) — распаковка и запуск.
APPIMAGE_EXTRACT_AND_RUN=1 ARCH=$ARCH "$TOOL" --no-appstream "$APPDIR" "$OUT"
sha256sum "$OUT" > "$OUT.sha256"
echo "$OUT"
