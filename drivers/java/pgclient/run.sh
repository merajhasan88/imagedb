#!/bin/sh
# N2a slice 3b: pgjdbc 42.7.5 (PostgreSQL's JDBC driver) as a test client of imagedb's PostgreSQL front end (the user's yes,
# 2026-11-26: test-only; never imagedb's driver, never run by drivers/java/run_tests.sh). The jar from the SSD's toolchains
# folder (IMDB_PGJDBC_JAR), held to SHA256SUMS beside this script (its SHA-1 Maven Central's published one, checked
# 2026-11-26; Central publishes no SHA-256 for it): a jar of another hash refused, the file never rewritten. PgClient.java
# runs from its source (java's source launch: nothing compiled to disk); a JDK 17 or later (IMDB_PGJDBC_JDK, else the
# SSD's jdk-25). Skips (exit 0, said) without the JDK or the jar.
#   drivers/java/pgclient/run.sh MODE ARGS...   (PgClient.java's modes)
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
TC=${IMDB_DRV_TOOLCHAINS:-/media/developer/HIKSEMI/imagedb-claude-work/toolchains}
JDK=${IMDB_PGJDBC_JDK:-$TC/jdk-25}
JAR=${IMDB_PGJDBC_JAR:-$TC/pgjdbc-42.7.5/postgresql-42.7.5.jar}
[ -x "$JDK/bin/java" ] || { echo "pgclient: no JDK at $JDK: skipped"; exit 0; }
[ -f "$JAR" ] || { echo "pgclient: no pgjdbc jar at $JAR: skipped"; exit 0; }
(cd "$(dirname "$JAR")" && sha256sum --quiet --strict -c "$HERE/SHA256SUMS") || { echo "pgclient: the jar is not of its SHA-256: refused"; exit 1; }
exec "$JDK/bin/java" -Xshare:auto -cp "$JAR" "$HERE/PgClient.java" "$@"
