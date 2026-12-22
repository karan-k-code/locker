#!/usr/bin/env bash
set -euo pipefail

# One-line Linux installer for locker via the GitHub Pages APT repository.
if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
  SUDO=""
elif command -v sudo >/dev/null 2>&1; then
  SUDO="sudo"
else
  echo "Error: Please run as root or install sudo." >&2
  exit 1
fi

if ! command -v apt-get >/dev/null 2>&1 || ! command -v dpkg >/dev/null 2>&1; then
  echo "Error: This installer requires Debian/Ubuntu (apt-get and dpkg)." >&2
  exit 1
fi

ARCH="$(dpkg --print-architecture)"
if [[ "$ARCH" != "amd64" && "$ARCH" != "arm64" ]]; then
  echo "Error: Unsupported architecture '$ARCH' (supported: amd64, arm64)." >&2
  exit 1
fi

LIST_FILE="/etc/apt/sources.list.d/locker.list"
REPO_LINE="deb [arch=${ARCH} trusted=yes] https://karan-k-code.github.io/locker stable main"

echo "Adding locker APT repository ($ARCH)..."
echo "$REPO_LINE" | $SUDO tee "$LIST_FILE" >/dev/null

echo "Updating locker package index and installing locker..."
$SUDO apt-get update -o Dir::Etc::sourcelist="sources.list.d/locker.list" -o Dir::Etc::sourceparts="-" -o APT::Get::List-Cleanup="0"
$SUDO apt-get install -y locker

echo "Success! Installed: $(locker --version)"
