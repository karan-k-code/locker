#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

VERSION="$(grep -oP '(?<=<Version>)[^<]+' locker.csproj | head -n1)"
if [[ -z "$VERSION" ]]; then
  echo "Failed to detect Version from locker.csproj" >&2
  exit 1
fi
echo "Building Debian packages and APT repo for locker v$VERSION"

WORK_DIR="$ROOT_DIR/dist-apt"
DEB_DIR="$WORK_DIR/debs"
SITE_DIR="$WORK_DIR/site"
rm -rf "$WORK_DIR"
mkdir -p "$DEB_DIR" "$SITE_DIR/pool/main/l/locker" \
  "$SITE_DIR/dists/stable/main/binary-amd64" \
  "$SITE_DIR/dists/stable/main/binary-arm64"

build_deb() {
  local rid="$1"
  local deb_arch="$2"
  local pub_dir="$WORK_DIR/pub-$rid"
  local pkg_dir="$WORK_DIR/pkg-$deb_arch"

  dotnet publish locker.csproj -c Release -r "$rid" --self-contained true \
    -p:PublishSingleFile=true -p:PublishTrimmed=true -p:EnableCompressionInSingleFile=true \
    -p:DebugType=none -p:DebugSymbols=false -o "$pub_dir"

  mkdir -p "$pkg_dir/DEBIAN" "$pkg_dir/usr/bin" "$pkg_dir/usr/share/doc/locker"
  install -m 0755 "$pub_dir/locker" "$pkg_dir/usr/bin/locker"
  install -m 0644 "$ROOT_DIR/LICENSE" "$pkg_dir/usr/share/doc/locker/copyright"
  install -m 0644 "$ROOT_DIR/README.md" "$pkg_dir/usr/share/doc/locker/README.md"

  local installed_size
  installed_size="$(du -sk "$pkg_dir/usr" | awk '{print $1}')"

  cat > "$pkg_dir/DEBIAN/control" <<EOF
Package: locker
Version: $VERSION
Section: utils
Priority: optional
Architecture: $deb_arch
Installed-Size: $installed_size
Maintainer: Karan Kumar <kitmoindia@gmail.com>
Homepage: https://github.com/karan-k-code/locker
Description: Cross-platform CLI folder locker using AES-256-CBC + HMAC-SHA256
 Compress and encrypt folders into password-protected .locked archives
 with authenticated encryption (AES-256-CBC + HMAC-SHA256) and PBKDF2-SHA256.
EOF
  chmod 0644 "$pkg_dir/DEBIAN/control"

  local deb_file="$DEB_DIR/locker_${VERSION}_${deb_arch}.deb"
  dpkg-deb --build --root-owner-group "$pkg_dir" "$deb_file"
  dpkg-deb --info "$deb_file"
  cp "$deb_file" "$SITE_DIR/pool/main/l/locker/"
}

build_deb "linux-x64" "amd64"
build_deb "linux-arm64" "arm64"

(
  cd "$SITE_DIR"
  dpkg-scanpackages --multiversion --arch amd64 pool /dev/null > dists/stable/main/binary-amd64/Packages
  gzip -9c dists/stable/main/binary-amd64/Packages > dists/stable/main/binary-amd64/Packages.gz

  dpkg-scanpackages --multiversion --arch arm64 pool /dev/null > dists/stable/main/binary-arm64/Packages
  gzip -9c dists/stable/main/binary-arm64/Packages > dists/stable/main/binary-arm64/Packages.gz

  apt-ftparchive \
    -o APT::FTPArchive::Release::Origin="konshu" \
    -o APT::FTPArchive::Release::Label="locker" \
    -o APT::FTPArchive::Release::Suite="stable" \
    -o APT::FTPArchive::Release::Codename="stable" \
    -o APT::FTPArchive::Release::Architectures="amd64 arm64" \
    -o APT::FTPArchive::Release::Components="main" \
    -o APT::FTPArchive::Release::Description="APT repository for locker CLI" \
    release dists/stable > "$WORK_DIR/Release"
  mv "$WORK_DIR/Release" dists/stable/Release
)

install -m 0644 "$ROOT_DIR/install.sh" "$SITE_DIR/install.sh"
bash -n "$SITE_DIR/install.sh"

cat > "$SITE_DIR/index.html" <<EOF
<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>locker APT Repository</title></head>
<body>
  <h1>locker APT Repository (v$VERSION)</h1>
  <p>Quick install (Ubuntu / Debian):</p>
  <pre>curl -fsSL https://karan-k-code.github.io/locker/install.sh | bash</pre>
  <p>Or manually:</p>
  <pre>echo "deb [trusted=yes] https://karan-k-code.github.io/locker stable main" | sudo tee /etc/apt/sources.list.d/locker.list
sudo apt update
sudo apt install -y locker</pre>
</body>
</html>
EOF

# Verify generated APT repository end-to-end with apt-get
python3 -m http.server 8787 --directory "$SITE_DIR" >/dev/null 2>&1 &
HTTP_PID=$!
cleanup_test() {
  kill "$HTTP_PID" >/dev/null 2>&1 || true
  sudo rm -f /etc/apt/sources.list.d/locker-ci-test.list
}
trap cleanup_test EXIT

sleep 2
echo "deb [trusted=yes] http://127.0.0.1:8787 stable main" | sudo tee /etc/apt/sources.list.d/locker-ci-test.list >/dev/null
sudo apt-get update -o Dir::Etc::sourcelist="sources.list.d/locker-ci-test.list" -o Dir::Etc::sourceparts="-" -o APT::Get::List-Cleanup="0"
sudo apt-get install -y locker
INSTALLED_VER="$(locker --version)"
echo "Verified installed binary output: $INSTALLED_VER"
if [[ "$INSTALLED_VER" != "locker $VERSION" ]]; then
  echo "Version mismatch: expected 'locker $VERSION', got '$INSTALLED_VER'" >&2
  exit 1
fi
sudo apt-get remove -y locker
