#!/usr/bin/env bash
# TechStack CVE Watch - Read-Only Linux Host Inventory Collector
# Purpose: Safely collect OS identity and exact installed package versions
#          from an authorized Linux host without installing any agents or
#          making any system modifications.
# Usage:   bash collect_linux_inventory.sh > host_inventory.json

set -euo pipefail

json_escape() {
  printf '%s' "${1:-UNKNOWN}" | sed 's/\\/\\\\/g; s/"/\\"/g; s/\t/\\t/g; s/\r//g' | tr -d '\n'
}

COLLECTION_DATE="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
HOSTNAME_VAL="$(json_escape "$(hostname 2>/dev/null || echo UNKNOWN)")"
ARCH_VAL="$(json_escape "$(uname -m 2>/dev/null || echo UNKNOWN)")"
KERNEL_VAL="$(json_escape "$(uname -r 2>/dev/null || echo UNKNOWN)")"

DIST_NAME="UNKNOWN"
DIST_VERSION="UNKNOWN"
CODENAME="UNKNOWN"

if [ -r /etc/os-release ]; then
  read_os_field() {
    grep -E "^$1=" /etc/os-release 2>/dev/null | head -n1 | cut -d= -f2- | sed 's/^"//; s/"$//' || true
  }
  NAME_RAW="$(read_os_field NAME)"
  ID_RAW="$(read_os_field ID)"
  VER_RAW="$(read_os_field VERSION_ID)"
  CODE_RAW="$(read_os_field VERSION_CODENAME)"
  DIST_NAME="$(json_escape "${NAME_RAW:-${ID_RAW:-UNKNOWN}}")"
  DIST_VERSION="$(json_escape "${VER_RAW:-UNKNOWN}")"
  CODENAME="$(json_escape "${CODE_RAW:-UNKNOWN}")"
fi

PKG_MGR="UNKNOWN"
RAW_ITEMS=""

if command -v dpkg-query >/dev/null 2>&1; then
  PKG_MGR="dpkg"
  RAW_ITEMS="$(dpkg-query -W -f='{"name":"${Package}","version":"${Version}","architecture":"${Architecture}","ecosystem":"dpkg"}\n' | sed 's/\\/\\\\/g' || true)"
elif command -v rpm >/dev/null 2>&1; then
  PKG_MGR="rpm"
  RAW_ITEMS="$(rpm -qa --qf '{"name":"%{NAME}","version":"%{EVR}","architecture":"%{ARCH}","ecosystem":"rpm"}\n' | sed 's/\\/\\\\/g' || true)"
elif command -v apk >/dev/null 2>&1; then
  PKG_MGR="apk"
  RAW_ITEMS="$(apk info -v | awk '{ n=split($0, a, "-"); if (n>=3) { ver=a[n-1]"-"a[n]; name=""; for (i=1;i<=n-2;i++) name=(i==1?a[i]:name"-"a[i]); } else if (n==2) { name=a[1]; ver=a[2]; } else { name=$0; ver="UNKNOWN"; } gsub(/\\/, "\\\\", name); gsub(/"/, "\\\"", name); gsub(/\\/, "\\\\", ver); gsub(/"/, "\\\"", ver); printf "{\"name\":\"%s\",\"version\":\"%s\",\"architecture\":\"UNKNOWN\",\"ecosystem\":\"apk\"}\n", name, ver }' || true)"
fi

if [ -z "${RAW_ITEMS}" ]; then
  PACKAGES_JSON="[]"
else
  PACKAGES_JSON="[$(printf '%s\n' "${RAW_ITEMS}" | paste -sd, -)]"
fi

cat <<EOF
{
  "collection_date": "${COLLECTION_DATE}",
  "hostname": "${HOSTNAME_VAL}",
  "operating_system": {
    "distribution_name": "${DIST_NAME}",
    "distribution_version": "${DIST_VERSION}",
    "release_codename": "${CODENAME}",
    "architecture": "${ARCH_VAL}",
    "kernel_version": "${KERNEL_VAL}",
    "package_manager": "${PKG_MGR}"
  },
  "packages": ${PACKAGES_JSON}
}
EOF
