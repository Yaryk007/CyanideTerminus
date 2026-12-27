#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
rm -rf .build xtool
xtool dev build
mkdir -p dist xtool/Payload
cp -a xtool/CyanideTerminus.app xtool/Payload/
( cd xtool && zip -qr ../dist/CyanideTerminus.ipa Payload/ )
rm -rf xtool/Payload
echo "IPA → dist/CyanideTerminus.ipa ($(du -h dist/CyanideTerminus.ipa | cut -f1))"
