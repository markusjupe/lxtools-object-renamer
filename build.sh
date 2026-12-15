#!/bin/bash
# Build the iApps LX RPM:  ./build.sh [version] [release]
set -euo pipefail
VERSION="${1:-1.0.0}"
RELEASE="${2:-1}"
HERE="$(cd "$(dirname "$0")" && pwd)"
TOP="$HERE/build/rpmbuild"
rm -rf "$TOP" && mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}

rpmbuild -bb \
  --define "main $HERE" \
  --define "_topdir $TOP" \
  --define "_version $VERSION" \
  --define "_release $RELEASE" \
  --define "_binary_payload w9.gzdio" \
  "$HERE/lxtools-object-renamer.spec"

mkdir -p "$HERE/dist"
cp "$TOP"/RPMS/noarch/*.rpm "$HERE/dist/"
( cd "$HERE/dist" && sha256sum *.rpm > SHA256SUMS )
ls -l "$HERE/dist"
