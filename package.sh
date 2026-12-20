#!/bin/sh
set -eu
mkdir -p dist
for arch in 386 amd64; do
  case "$arch" in
    386) target=x86 ;;
    amd64) target=x64 ;;
  esac
  folder="dist/Space-Analyzer-$target"
  mkdir -p "$folder"
  GOOS=windows GOARCH="$arch" CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$folder/Space-Analyzer.exe" .
  cp README.md LICENSE windows.ps1 "$folder/"
  (cd "$folder" && zip -q -j "../Space-Analyzer-$target.zip" Space-Analyzer.exe README.md LICENSE windows.ps1)
done
(cd dist && sha256sum Space-Analyzer-*.zip > SHA256SUMS)
