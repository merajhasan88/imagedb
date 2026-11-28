#!/usr/bin/env bash
# N1d-2: imagedb-client against imagedb sql (docs/n1-design.md §8d). One corpus run through `imagedb sql` on one copy of a
# database and through `imagedb-client` against `imagedb-server` on another, over the socket and over TCP with TLS (the
# pin): each run's stdout and stderr the same but the access path (not on the wire: taken off the CLI's status and
# row-count lines), its exit code the same, and the two copies' rows and counts equal at the end. What only the binaries show:
# -c, -f, piped stdin, COPY both ways with inline data, errors part way and the exit codes they give, --csv, a session
# zone across New York's spring change, and the line an open transaction leaves at exit. (The rebuilt results
# themselves, every type at its edges: t_conv's conv_render.)
#   tests/integration/client.sh [path/to/imagedb]   (imagedb-server and imagedb-client beside it)
set -euo pipefail

BIN=${1:-build/imagedb}
DIR=$(dirname "$BIN")
SRV=$DIR/imagedb-server
CLI=$DIR/imagedb-client
WORK=$(mktemp -d "${IMDB_TEST_TMP:-/tmp}/imdb-cl.XXXXXX")
[ ${#WORK} -le 100 ] || { echo "FAIL: $WORK is too long for a Unix socket's path (107 bytes): a shorter IMDB_TEST_TMP" >&2; rm -rf "$WORK"; exit 1; }
spid=""
cleanup() {
  if [ -n "$spid" ]; then kill -TERM "$spid" 2>/dev/null || true; wait "$spid" 2>/dev/null || true; fi
  rm -rf "$WORK"
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
E=$WORK/emb
N=$WORK/net

"$BIN" init "$E" >/dev/null
"$BIN" sql "$E" --nosync -c "CREATE ROLE admin LOGIN SUPERUSER PASSWORD 'pw-client'" >/dev/null
cp -a "$E" "$N"
mkdir -m 700 "$WORK/sd"
pin=$("$SRV" cert "$WORK/sd" | awk '{ print $NF }')
# (--disk-headroom 0: the test machine's file systems may be near full; the headroom has its own tests, t_server's)
"$SRV" "$N" --socket "$WORK/s" --server-dir "$WORK/sd" --tcp 127.0.0.1:0 --nosync --disk-headroom 0 --mem-limit 512M > "$WORK/srv.out" 2>&1 &
spid=$!
port=""
for _ in $(seq 100); do
  port=$(awk '/listening on tcp port/ { print $6 }' "$WORK/srv.out")
  [ -n "$port" ] && break
  sleep 0.1
done
[ -n "$port" ] || fail "the server did not start: $(cat "$WORK/srv.out")"
export IMAGEDB_PASSWORD=pw-client

# the CLI's lines without the access path: "(2 rows)  [scan]  at commit 3", "UPDATE 1  [index t_pk]"
nopath() { sed -E 's/^(\([0-9]+ rows?\))  \[[^]]*\]/\1/; s/^([A-Z][A-Z_ ]*( [0-9]+)*)  \[[^]]*\]$/\1/'; }

n=0
# same NAME TRANSPORT [STDIN-FILE] -- ARGS...: the run through both, compared
same() {
  local name=$1 via=$2 in=$3
  shift 4
  n=$((n + 1))
  local ec=0 nc=0
  "$BIN" sql "$E" --nosync "$@" < "$in" > "$WORK/e.out" 2> "$WORK/e.err" || ec=$?
  if [ "$via" = tcp ]; then
    "$CLI" --host 127.0.0.1 --port "$port" --pin "$pin" --user admin "$@" < "$in" > "$WORK/n.out" 2> "$WORK/n.err" || nc=$?
  else
    "$CLI" --socket "$WORK/s" --user admin "$@" < "$in" > "$WORK/n.out" 2> "$WORK/n.err" || nc=$?
  fi
  nopath < "$WORK/e.out" > "$WORK/e.np"
  [ "$ec" = "$nc" ] || fail "$name: exit $ec embedded, $nc through the server"
  cmp -s "$WORK/e.np" "$WORK/n.out" || fail "$name: stdout differs:
$(diff "$WORK/e.np" "$WORK/n.out" | head -20)"
  cmp -s "$WORK/e.err" "$WORK/n.err" || fail "$name: stderr differs:
$(diff "$WORK/e.err" "$WORK/n.err" | head -20)"
}
none=/dev/null

same "every type, -c" sock $none -- -c "CREATE TYPE mood AS ENUM ('sad', 'ok', 'happy');
CREATE TABLE a (id INT64 PRIMARY KEY, s SMALLINT, n INTEGER, d DECIMAL(10,2), w DECIMAL(38,6), f FLOAT64, b BOOL, t TEXT,
  v VARCHAR(5), ts TIMESTAMP, tz TIMESTAMPTZ, dt DATE, tm TIME, u UUID, bb BYTEA, iv INTERVAL, m mood);
INSERT INTO a VALUES (1, 32767, 2147483647, 99999999.99, 99999999999999999999999999999999.999999, 1.5e0, TRUE, 'hé|x',
  'abcde', TIMESTAMP '0001-01-01 00:00:00', TIMESTAMPTZ '2026-03-08 06:30:00+00', DATE '0001-01-01', TIME '23:59:59.999999',
  UUID 'ffffffff-ffff-ffff-ffff-ffffffffffff', '\\x00ff', INTERVAL '1 day 02:03:04', 'happy');
INSERT INTO a VALUES (2, -32768, -2147483648, -99999999.99, -99999999999999999999999999999999.999999, -2.5e300, FALSE, '',
  '', TIMESTAMP '9999-12-31 23:59:59.999999', TIMESTAMPTZ '2026-03-08 07:30:00+00', DATE '9999-12-31', TIME '00:00:00',
  UUID '00000000-0000-0000-0000-000000000000', '\\x', INTERVAL '-3 months', 'sad');
INSERT INTO a (id) VALUES (3);
SELECT * FROM a ORDER BY id;
SELECT COUNT(*), SUM(d), SUM(w), AVG(d), MIN(t), MAX(m) FROM a;
CREATE TABLE big (id INT64 PRIMARY KEY, x INT64);
INSERT INTO big VALUES (1, 9223372036854775807), (2, 9223372036854775807), (3, 5);
SELECT SUM(x) FROM big;
SELECT id, SUM(x) OVER (ORDER BY id) FROM big;
UPDATE big SET x = x - 1 WHERE id = 3;
DELETE FROM big WHERE id = 2;
SHOW TABLES;
EXPLAIN SELECT * FROM a WHERE id = 1;
SELECT 1/0;
SELECT 'never reached';"
same "the same, --csv" sock $none -- --csv -c "SELECT * FROM a ORDER BY id; SELECT m, COUNT(*) FROM a GROUP BY m"
for path in sock tcp; do # s89: statements that commit as they go (UNIQUE's indexes, a DROP list with CASCADE), block comments
  same "s89 over $path" $path $none -- -c "/* a block comment; a ; inside */ CREATE TABLE u (id INT64 PRIMARY KEY, a TEXT UNIQUE, b INT64, UNIQUE (b));
CREATE VIEW uv AS SELECT id /* -- */ FROM u;
CREATE TABLE uc (id INT64 PRIMARY KEY, u_id INT64 REFERENCES u (id));
INSERT INTO u VALUES (1, 'x', 1), (2, 'y', 2);
INSERT INTO uc VALUES (5, 1);
SHOW INDEXES;
DROP TABLE IF EXISTS u, nosuch CASCADE;
SELECT current_schema(), current_database(), version();
SELECT id, u_id FROM uc;
DROP TABLE uc;
INSERT INTO a (id) VALUES (3);"
done
same "a zone across New York's spring change" sock $none -- -c "SET TIME ZONE 'America/New_York';
SELECT id, tz FROM a ORDER BY id; SHOW TIME ZONE; SET TIME ZONE 'UTC'; SELECT id, tz FROM a ORDER BY id"
printf '%s\n' "CREATE TABLE c (id INT64 PRIMARY KEY, name TEXT, v INT64);" "COPY c FROM STDIN;" '1,one,10' '2,"t,wo",20' \
  '3,"th""ree",30' '\.' "SELECT * FROM c ORDER BY id;" "COPY c TO STDOUT;" "COPY (SELECT id, v FROM c WHERE id > 1) TO STDOUT;" \
  "COPY c FROM STDIN;" '4,four,40' '5,five,notanumber' '\.' "SELECT COUNT(*) FROM c;" > "$WORK/s1.sql"
same "-f: COPY's inline data both ways, an error part way" sock $none -- -f "$WORK/s1.sql"
same "the same over TCP with TLS" tcp $none -- -c "SELECT COUNT(*), SUM(v) FROM c" -c "COPY c TO STDOUT"
printf '6,six,60\n7,seven,70\n' > "$WORK/data"
same "-c COPY with its data on stdin" sock "$WORK/data" -- -c "COPY c FROM STDIN"
printf '%s\n' "SELECT 7;" "COPY c FROM STDIN;" '8,eight,80' '\.' "SELECT id FROM c WHERE id >= 6 ORDER BY id;" > "$WORK/s2.sql"
same "piped stdin" sock "$WORK/s2.sql" --
same "piped stdin over TCP" tcp "$WORK/s2.sql" -- -c "DELETE FROM c WHERE id = 8"
printf '%s\n' "/* an ORM's comment; a ; in it */ COPY c FROM STDIN; /* after it */" '31,thirty-one,31' '\.' \
  "/* x */ SELECT id, name FROM c WHERE id = 31;" "DELETE FROM c WHERE id = 31;" > "$WORK/s3.sql" # s89 (M5)
same "-f: a COPY behind a block comment" sock $none -- -f "$WORK/s3.sql"
same "an open transaction at exit" sock $none -- -c "BEGIN; INSERT INTO c VALUES (9, 'nine', 90); SELECT COUNT(*) FROM c"
same "errors' words" sock $none -- -c "SELEC 1" -c "INSERT INTO c VALUES (1, 'dup', 1)" -c "SELECT missing FROM c"
printf '10,ten,100\n' > "$WORK/data2"
same "E4: COPY public.c with its data on stdin, public.c read" sock "$WORK/data2" -- -c "COPY public.c FROM STDIN" \
  -c "SELECT COUNT(*) FROM public.c"
same "E4: the catalog views (a superuser's)" sock $none -- --csv -c "SELECT table_name, table_type FROM information_schema.tables" \
  -c "SELECT table_name, column_name, ordinal_position, data_type, is_nullable FROM information_schema.columns WHERE table_name = 'c'" \
  -c "SELECT constraint_name, constraint_type FROM information_schema.table_constraints WHERE table_name = 'c'" \
  -c "SELECT indexname, indexdef FROM pg_catalog.pg_indexes" \
  -c "COPY (SELECT table_name, column_name FROM information_schema.columns WHERE table_name = 'c') TO STDOUT"
same "E4: the catalog over TCP with TLS" tcp $none -- -c "SELECT COUNT(*) FROM information_schema.columns AS c JOIN information_schema.tables t ON t.table_name = c.table_name"
# N2a slice 3a: READ ONLY blocks and defaults, the session statements' lines, SHOW of a setting, code 17's line, by both
same "3a: a READ ONLY block's refused write" sock $none -- -c "BEGIN READ ONLY; SHOW transaction_read_only; INSERT INTO c VALUES (99, 'nn', 9)"
same "3a: START TRANSACTION, SET TRANSACTION, SHOW" sock $none -- -c "START TRANSACTION ISOLATION LEVEL SERIALIZABLE, READ ONLY; SET TRANSACTION READ ONLY; SHOW transaction_isolation; COMMIT"
same "3a: the session's defaults over TCP with TLS" tcp $none -- -c "SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY; SHOW default_transaction_read_only; DELETE FROM c WHERE id = 99"
same "3a: SHOW of settings, a name imagedb has not" sock $none -- -c "SET statement_timeout = 90000; SHOW statement_timeout; SHOW DateStyle; SHOW TRANSACTION ISOLATION LEVEL; SHOW nosuch"
same "the copies agree" sock $none -- -c "SELECT COUNT(*), SUM(v) FROM c" -c "SELECT COUNT(*) FROM a"

# N1e stage two: the client's own commands (imagedb sql has none). A client holds a session open, reading a FIFO; another
# lists the sessions (\sessions, --csv), terminates the held one by its id, then finds no such session to cancel
net() { "$CLI" --socket "$WORK/s" --user admin "$@"; }
mkfifo "$WORK/hold"
net -f "$WORK/hold" > "$WORK/held.out" 2>&1 &
hpid=$!
exec 7<>"$WORK/hold" # (read and write: never blocks, so a held client that failed cannot hang this script)
for _ in $(seq 200); do
  net --csv -c '\sessions' > "$WORK/ss" 2>&1 || fail "\\sessions: $(cat "$WORK/ss")"
  [ "$(grep -c ',"admin",socket,idle,' "$WORK/ss")" = 2 ] && break
  sleep 0.05
done
[ "$(grep -c ',"admin",socket,idle,' "$WORK/ss")" = 2 ] || fail "\\sessions: not the held session and its own: $(cat "$WORK/ss")"
head -n 1 "$WORK/ss" | grep -qx 'id,role,name,via,state,age_ms,self' || fail "\\sessions --csv's header: $(cat "$WORK/ss")"
# the SESSION frame (§4): exactly one row is the lister's own, and it is not the held session
[ "$(awk -F, 'NR > 1 && $NF == 1' "$WORK/ss" | wc -l)" = 1 ] && [ "$(awk -F, 'NR == 2 { print $NF }' "$WORK/ss")" = 0 ] ||
  fail "\\sessions: not exactly one row its own, or the held one marked: $(cat "$WORK/ss")"
held=$(awk -F, 'NR == 2 { print $1 }' "$WORK/ss") # ids increase: the held client's came first
net -c "\\terminate $held" > "$WORK/k" 2>&1 || fail "\\terminate $held: $(cat "$WORK/k")"
grep -qx "terminated session $held" "$WORK/k" || fail "\\terminate's line: $(cat "$WORK/k")"
gone=0
for _ in $(seq 200); do # its session's end runs on the engine thread
  rc=0
  net -c "\\cancel $held" > "$WORK/k" 2>&1 || rc=$?
  if [ "$rc" = 1 ] && grep -q 'no such session' "$WORK/k"; then gone=1; break; fi
  sleep 0.05
done
[ "$gone" = 1 ] || fail "a terminated session still found: $(cat "$WORK/k")"
exec 7>&-
wait "$hpid" || true
rc=0
net -c '\cancel 0' > "$WORK/k" 2>&1 || rc=$?
[ "$rc" = 1 ] && grep -q "a session's id is 1 or more" "$WORK/k" || fail "\\cancel 0: exit $rc: $(cat "$WORK/k")"
echo "client.sh: \\sessions, \\terminate and \\cancel through imagedb-client"

# 2c, logins open: a role that is not a superuser logs in to a server with a memory budget (--mem-limit 512M above), its
# privileges holding it: a read of what it was granted answered, a write it holds no privilege for refused. The same two
# statements on the embedded copy, so the copies end at the same commit
for st in "CREATE ROLE reader LOGIN PASSWORD 'pw-reader'" "GRANT SELECT ON c TO reader"; do
  net -c "$st" > "$WORK/k" 2>&1 || fail "$st (server): $(cat "$WORK/k")"
  "$BIN" sql "$E" --nosync -c "$st" > "$WORK/k" 2>&1 || fail "$st (embedded): $(cat "$WORK/k")"
done
rd() { IMAGEDB_PASSWORD=pw-reader "$CLI" --socket "$WORK/s" --user reader "$@"; }
rd -c "SELECT COUNT(*) FROM c" > "$WORK/k" 2>&1 || fail "the role's read: $(cat "$WORK/k")"
rc=0
rd -c "INSERT INTO c VALUES (100, 'x', 1)" > "$WORK/k" 2>&1 || rc=$?
[ "$rc" != 0 ] && grep -q "permission denied" "$WORK/k" || fail "the role's write: exit $rc: $(cat "$WORK/k")"
# E4: the role's catalog through the server, by PostgreSQL 14's rules: the table it may read and its columns, no view's
# definition, no CHECK clause (an owner's), every index (as SHOW INDEXES)
rd --csv -c "SELECT table_name FROM information_schema.tables" -c "SELECT COUNT(*) FROM information_schema.columns" \
  -c "SELECT COUNT(*) FROM information_schema.check_constraints" > "$WORK/k" 2>&1 || fail "the role's catalog: $(cat "$WORK/k")"
printf 'table_name\n"c"\ncount\n3\ncount\n0\n' | cmp -s - "$WORK/k" || fail "the role's catalog: $(cat "$WORK/k")"
echo "client.sh: a role logs in to a server with --mem-limit, its privileges holding it"
echo "client.sh: E4's catalog views through the server, a superuser's and a role's"

kill -TERM "$spid"
sc=0
wait "$spid" || sc=$?
spid=""
# the server's own verdict: a clean stop, and (a sanitizer build) no report in what it wrote
[ "$sc" = 0 ] || fail "imagedb-server exited $sc at its stop:
$(cat "$WORK/srv.out")"
! grep -qE "runtime error|AddressSanitizer|LeakSanitizer|ThreadSanitizer" "$WORK/srv.out" || fail "imagedb-server's sanitizer:
$(cat "$WORK/srv.out")"
# the copies agree: each table's rows (COPY TO) and SHOW DIGEST's counts and commit. Not the digests: each row's commitment
# carries a salt drawn by the statement that wrote it, so two copies written apart never share one (a replica does: its
# salts come with the log)
for t in a big c; do
  [ "$("$BIN" sql "$E" -c "COPY $t TO STDOUT" 2>&1)" = "$("$BIN" sql "$N" -c "COPY $t TO STDOUT" 2>&1)" ] ||
    fail "table $t differs between the copies"
done
counts() { "$BIN" sql "$1" -c "SHOW DIGEST" | awk -F'|' 'NR > 2 && NF >= 3 { print $1, $2, $3 }'; }
[ "$(counts "$E")" = "$(counts "$N")" ] || fail "the copies' counts differ:
$(counts "$E")
$(counts "$N")"
echo "client.sh: $n runs alike through imagedb sql and imagedb-client (socket and TCP); the copies' rows equal"

# group commit (docs/txn-design.md §6): refused with --nosync (exit 2, its words); a server with it takes four clients'
# commits at once (each answered once its group is durable), its counters show the groups' syncs, it stops cleanly, and
# the copy verifies
G=$WORK/gdb
"$BIN" init "$G" > /dev/null
"$BIN" sql "$G" --nosync -c "CREATE ROLE admin LOGIN SUPERUSER PASSWORD 'pw-client'" \
  -c "CREATE TABLE g (id INT64 PRIMARY KEY, v INT64)" > /dev/null || fail "the group commit copy's setup"
gsc=0
"$SRV" "$G" --socket "$WORK/gs" --server-dir "$WORK/sd" --nosync --group-commit --disk-headroom 0 > "$WORK/gsrv.out" 2>&1 || gsc=$?
[ "$gsc" = 2 ] && grep -q "needs synchronous commits" "$WORK/gsrv.out" ||
  fail "--nosync --group-commit: exit $gsc: $(cat "$WORK/gsrv.out")"
"$SRV" "$G" --socket "$WORK/gs" --server-dir "$WORK/sd" --group-commit --disk-headroom 0 > "$WORK/gsrv.out" 2>&1 &
gpid=$!
spid=$gpid # (the trap's cleanup stops it on a failure)
for _ in $(seq 100); do [ -S "$WORK/gs" ] && break; sleep 0.1; done
[ -S "$WORK/gs" ] || fail "the group commit server did not start: $(cat "$WORK/gsrv.out")"
gpids=""
for c in 1 2 3 4; do
  awk -v c="$c" 'BEGIN { for (i = 0; i < 25; i++) printf "INSERT INTO g VALUES (%d, %d);\n", c * 1000 + i, i }' > "$WORK/g$c.sql"
  "$CLI" --socket "$WORK/gs" --user admin -f "$WORK/g$c.sql" > "$WORK/g$c.out" 2>&1 &
  gpids="$gpids $!"
done
for p in $gpids; do wait "$p" || fail "a group commit client failed: $(cat "$WORK"/g*.out)"; done
[ "$("$CLI" --socket "$WORK/gs" --user admin --csv -c "SELECT COUNT(*) FROM g" | tail -1)" = 100 ] ||
  fail "the group commit server's rows"
gs=$("$CLI" --socket "$WORK/gs" --user admin --csv -c "SHOW STATS" | awk -F, '{ gsub(/"/, "", $1) } $1 == "server.group.syncs" { print $2 }')
[ "${gs:-0}" -ge 1 ] || fail "server.group.syncs: ${gs:-none}"
"$CLI" --socket "$WORK/gs" --user admin -c "CREATE TABLE gu (id INT64 PRIMARY KEY, a INT64 UNIQUE); CREATE VIEW guv AS SELECT id FROM gu; DROP TABLE gu CASCADE; SELECT COUNT(*) FROM g" > "$WORK/gu.out" 2>&1 ||
  fail "s89: a statement that commits as it goes under --group-commit: $(cat "$WORK/gu.out")" # its commits each synced in turn
kill -TERM "$gpid"
gsc=0
wait "$gpid" || gsc=$?
spid=""
[ "$gsc" = 0 ] || fail "the group commit server exited $gsc at its stop: $(cat "$WORK/gsrv.out")"
! grep -qE "runtime error|AddressSanitizer|LeakSanitizer|ThreadSanitizer" "$WORK/gsrv.out" ||
  fail "the group commit server's sanitizer: $(cat "$WORK/gsrv.out")"
"$BIN" verify "$G" > "$WORK/gverify" 2>&1 || fail "the group commit copy's verify: $(cat "$WORK/gverify")"
echo "client.sh: --group-commit refused with --nosync; with it, 100 commits from four clients, $gs group syncs, verified"
echo "ALL CLIENT CHECKS PASSED"
