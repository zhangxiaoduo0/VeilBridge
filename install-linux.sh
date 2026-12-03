#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $(uname -s) != Linux || $EUID == 0 || $# -gt 1 ]]; then
  printf '%s\n' 'Run as the intended Linux service user: bash install-linux.sh [cover-stats-binary]' >&2
  exit 1
fi

case $(uname -m) in
  x86_64)
    arch=amd64
    checksum=7e4c47f94540e8f23fc362252e87bb7650fa033910ef3c3ac528360125972a7d
    ;;
  aarch64)
    arch=arm64
    checksum=69580e4903fbf0c7f405fb2000b625f7b497aaa65a77251bf062ad5f237bd6b6
    ;;
  *) printf '%s\n' 'Supported architectures: x86_64, aarch64' >&2; exit 1 ;;
esac

project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
stage=$(mktemp -d)
trap 'rm -f -- "$stage/archive" "$stage/cover" "$stage/LICENSE" "$stage/cover-stats"; rmdir -- "$stage"' EXIT
version=0.3.0

curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  --connect-timeout 15 --max-time 180 \
  "https://github.com/DavidCarliez/cover/releases/download/v${version}/cover_${version}_linux_${arch}.tar.gz" \
  --output "$stage/archive"
printf '%s  %s\n' "$checksum" "$stage/archive" | sha256sum --check --status
tar -xOzf "$stage/archive" cover > "$stage/cover"
tar -xOzf "$stage/archive" LICENSE > "$stage/LICENSE"
if [[ $# -eq 1 ]]; then
  install -m 0755 -- "$1" "$stage/cover-stats"
else
  (cd "$project_dir" && CGO_ENABLED=0 go build -o "$stage/cover-stats" .)
fi

bin_dir="$HOME/.local/bin"
config_dir="$HOME/.config/cover"
state_dir="$HOME/.local/share/cover"
unit_dir="$HOME/.config/systemd/user"
mkdir -p -- "$bin_dir" "$config_dir" "$state_dir" "$unit_dir"
install -m 0755 -- "$stage/cover" "$stage/cover-stats" "$bin_dir/"
install -m 0644 -- "$stage/LICENSE" "$state_dir/LICENSE"
install -m 0644 -- "$project_dir/deploy/cover.service" "$project_dir/deploy/cover-stats.service" "$project_dir/deploy/cover-agent.service" "$project_dir/deploy/cover-manager.service" "$unit_dir/"
if [[ ! -e "$config_dir/config.yaml" && ! -L "$config_dir/config.yaml" ]]; then
  install -m 0600 -- "$project_dir/deploy/config.example.yaml" "$config_dir/config.yaml"
fi
printf '%s\n' 'Installed Cover and Cover Stats. Review ~/.config/cover/config.yaml before starting.'
