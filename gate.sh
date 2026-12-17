#!/usr/bin/env bash
# No dependency installation, no publishing, no remote requests.
set -eu
cd "$(dirname "$0")"
umask 077
export PYTHONDONTWRITEBYTECODE=1
exec python3 -m chain.gate
