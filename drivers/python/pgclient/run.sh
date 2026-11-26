#!/bin/sh
# N2a slice 3b: PostgreSQL's own Python drivers (psycopg 3, asyncpg) as test clients of imagedb's PostgreSQL front end
# (the user's yes, 2026-11-26: test-only; never imagedb's driver, never run by drivers/python/run_tests.sh). A virtual
# environment on the SSD (IMDB_PGCLIENT_VENV) from pinned wheels alone, each held to SHA256SUMS beside this script (the
# wheels' SHA-256, PyPI's published digests, checked 2026-11-26): a wheel of another hash is refused, the file never
# rewritten; skips (exit 0, said) when python3 or the wheels cannot be had.
#   drivers/python/pgclient/run.sh PROGRAM [ARGS...]   (PROGRAM: a .py beside this script)
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
V=${IMDB_PGCLIENT_VENV:-/media/developer/HIKSEMI/imagedb-claude-work/toolchains/pyvenv-pgclient}
W=${IMDB_PGCLIENT_WHEELS:-/media/developer/HIKSEMI/imagedb-claude-work/toolchains/wheels-pgclient}
command -v python3 > /dev/null || { echo "pgclient: no python3: skipped"; exit 0; }
export PIP_CACHE_DIR="$W/pip-cache" PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONDONTWRITEBYTECODE=1
held() { (cd "$W" && sha256sum --quiet --strict -c "$HERE/SHA256SUMS") || { echo "pgclient: a wheel not of its SHA-256: refused"; exit 1; }; }
if [ ! -e "$V/.pgclient-ok" ]; then
  mkdir -p "$W"
  python3 -m pip download --only-binary :all: --no-deps -d "$W" psycopg==3.2.3 psycopg-binary==3.2.3 asyncpg==0.30.0 \
    typing_extensions==4.12.2 async-timeout==4.0.3 > "$W/download.log" 2>&1 || { echo "pgclient: the wheels could not be had: skipped"; exit 0; }
  held
  [ -x "$V/bin/python" ] || python3 -m venv "$V" || { echo "pgclient: no venv module: skipped"; exit 0; }
  "$V/bin/pip" install --no-index --find-links "$W" psycopg==3.2.3 psycopg-binary==3.2.3 asyncpg==0.30.0 > "$W/install.log" 2>&1 ||
    { echo "pgclient: the install failed: skipped (see $W/install.log)"; exit 0; }
  touch "$V/.pgclient-ok"
fi
held
prog=$1; shift
exec "$V/bin/python" -B "$HERE/$prog" "$@"
