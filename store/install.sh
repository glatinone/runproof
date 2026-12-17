#!/usr/bin/env bash
# Pinned npm dependencies. No git checkout or third-party binary fetch.
# Validated on Linux x64, Node 24 and npm 11 with a native C/C++ toolchain.
set -eu
cd "$(dirname "$0")"
export npm_config_registry=https://registry.npmjs.org
export npm_config_update_notifier=false
export npm_config_audit=false
export npm_config_fund=false
npm ci --ignore-scripts
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
headers="$tmp/package"
version=$(node -p "process.versions.node")
arch=$(node -p "process.platform+'-'+process.arch")
npm pack "node-${arch}@${version}" --ignore-scripts --silent --pack-destination "$tmp"
tar xzf "$tmp/node-${arch}-${version}.tgz" -C "$tmp" package/include
gyp="$(dirname "$(readlink -f "$(command -v npm)")")/../node_modules/node-gyp/bin/node-gyp.js"
if [ ! -r "$gyp" ]; then
    echo 'Use the node-gyp bundled with a standard npm installation.' >&2
    exit 1
fi
(cd node_modules/sqlite3; node "$gyp" rebuild -j4 --nodedir="$headers")
node -e "console.log('sqlite', require('sqlite3').VERSION); require('arlocal'); require('arbundles');"
