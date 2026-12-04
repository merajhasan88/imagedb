#!/usr/bin/env bash
# Builds seed corpora for the fuzzers from a real database (so the fuzzers
# start from valid frames, segments, manifests and DVs instead of having to
# discover magic numbers).   fuzz/make_corpus.sh [path/to/imagedb] [outdir]
set -euo pipefail
BIN=${1:-build/imagedb}
OUT=${2:-build-fuzz/corpus}
WORK=$(mktemp -d "${IMDB_TEST_TMP:-/tmp}/imdb-corpus.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
D=$WORK/db
"$BIN" init "$D" >/dev/null
# fw, fu and fe must stay the fourth, fifth and sixth tables made (ids 3, 4 and 5), fmood the first type (id 1):
# fuzz_common.h's fourth to sixth schemas are theirs, so their segment seeds parse whole (a seed's first byte is its
# table id; another id meets another schema)
SQL="
CREATE TABLE txns (id INT64 PRIMARY KEY, user_id INT64 SUBJECT, amount DECIMAL(12,2) NOT NULL, memo TEXT NOT NULL, at TIMESTAMP NOT NULL);
CREATE TABLE flags (k TEXT PRIMARY KEY SUBJECT, b BOOL NOT NULL, n INT64 NOT NULL);
CREATE TABLE meas (id INT64 PRIMARY KEY, u INT64 SUBJECT, x FLOAT64, note TEXT, ok BOOL NOT NULL);
CREATE TABLE fw (id DECIMAL(38,0) PRIMARY KEY, w DECIMAL(30,4) DEFAULT 18446744073709551616.0001, n DECIMAL(10,2));
CREATE TABLE fu (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), b BYTEA, n INT64, iv INTERVAL);
CREATE TYPE fmood AS ENUM ('sad', 'ok', 'happy', '');
CREATE TABLE fe (m fmood PRIMARY KEY, n fmood NOT NULL DEFAULT 'ok', w INT64);
INSERT INTO fe VALUES ('sad', 'happy', 1), ('', 'sad', NULL);
INSERT INTO txns VALUES (1, 42, 19.99, 'coffee', '2026-10-01 08:00:00'), (2, 42, -5.25, 'café', '2026-10-01 08:05:00.5'), (3, 7, 100.00, '', '1970-01-01');
INSERT INTO flags VALUES ('a', true, 1), ('bb', false, -2);
INSERT INTO meas VALUES (1, 42, 1.5, NULL, true), (2, 42, -2.5e-3, 'n', false), (3, 7, NULL, NULL, true), (4, 9, 6.02e23, 'x', false);
INSERT INTO meas (id, u, ok) VALUES (5, 9, true);
CHECKPOINT;
CREATE INDEX txns_amount ON txns (amount);
CREATE INDEX meas_x ON meas (x);
CREATE UNIQUE INDEX txns_um ON txns (user_id, memo);
CREATE INDEX meas_ux ON meas (u, x, note);
UPDATE txns SET amount = 20.00 WHERE id = 1;
DELETE FROM txns WHERE id = 3;
UPDATE meas SET x = NULL, note = 'was 1.5' WHERE id = 1;
DELETE FROM meas WHERE id = 4;
CREATE TABLE fp (id INT64 PRIMARY KEY, n TEXT DEFAULT 'x', d DATE DEFAULT CURRENT_DATE, CHECK (id > 0));
CREATE TABLE fc (id INT64 PRIMARY KEY, pid INT64 REFERENCES fp ON DELETE CASCADE, w INT64 GENERATED ALWAYS AS (id * 2) STORED, s INT64 GENERATED ALWAYS AS IDENTITY);
CREATE SEQUENCE sq START 5;
INSERT INTO fp (id, n) VALUES (1, 'a'), (2, 'b');
INSERT INTO fc (id, pid) VALUES (10, 1), (11, 2);
ALTER TABLE fc ADD CONSTRAINT fc_two FOREIGN KEY (pid) REFERENCES fp;
ALTER TABLE fc ADD COLUMN z INT64 DEFAULT 5;
ALTER TABLE fp ADD CONSTRAINT fp_n CHECK (LENGTH(n) < 9);
DELETE FROM fp WHERE id = 2;
ALTER TABLE fc DROP CONSTRAINT fc_two;
SELECT nextval('sq');
INSERT INTO fu (b, n, iv) VALUES ('\x0000ff', 1, '1 mon -2 days 03:00:00.5'), ('\x', 2, NULL), (NULL, 3, '-178956970 years -8 mons');
CREATE INDEX fu_b ON fu (b);
INSERT INTO fw VALUES (99999999999999999999999999999999999999, -99999999999999999999999999.9999, 1.5), (-18446744073709551616, NULL, NULL);
INSERT INTO fw (id) VALUES (18446744073709551617);
ALTER TYPE fmood ADD VALUE 'ecstatic';
INSERT INTO fe (m, w) VALUES ('ecstatic', 3);
CREATE TYPE fgone AS ENUM ('g');
DROP TYPE fgone;
CREATE VIEW fev AS SELECT m, CAST('ok' AS fmood) AS k FROM fe;
CREATE ROLE fr LOGIN PASSWORD 'fuzz-pw';
CREATE ROLE fstaff;
GRANT SELECT, INSERT ON txns TO fstaff;
GRANT fstaff TO fr;
ALTER ROLE fr PASSWORD 'fuzz-pw2';
ALTER ROLE fstaff RENAME TO fcrew;
CREATE ROLE fgoner PASSWORD 'fuzz-gone';
DROP ROLE fgoner;
CHECKPOINT;
DROP INDEX meas_x;
ERASE SUBJECT 7;
ERASE ROLE fgoner;
ERASE ROLE fr;
COMPACT txns PURGE BEFORE 3;
"
"$BIN" sql "$D" --nosync -c "$SQL" >/dev/null
mkdir -p "$OUT"/{frame,stream,segment,manifest,sql,codec,ed25519}
"${FORGE:-$(dirname "$BIN")/imdb-forge}" corpus "$D" "$OUT"   # frames, stream seeds, objects, rows
cp "$D/DURABLE" "$OUT/frame/durable"                            # the watermark record (fuzz_frame decodes it too)
# the same database again (once digest_alg 1's and 2's; format 1 keeps 2 alone), its seeds prefixed: forge names its
# seeds by a counter
D2=$WORK/db2; O2=$WORK/db2-out
"$BIN" init "$D2" >/dev/null
"$BIN" sql "$D2" --nosync -c "$SQL" >/dev/null
mkdir -p "$O2"/{frame,stream,segment,manifest,sql,codec,ed25519}
"${FORGE:-$(dirname "$BIN")/imdb-forge}" corpus "$D2" "$O2"
for d in frame stream segment manifest codec; do for f in "$O2/$d"/*; do [ -e "$f" ] && cp "$f" "$OUT/$d/alg2-$(basename "$f")"; done; done
# tagged log segments for fuzz_tseg: 8 bytes naming the first seq (the harness takes them mod 1000, plus 1),
# then the segment as the writer left it (--nosync: groups of many frames; the last keeps its fill)
mkdir -p "$OUT/tseg"
for f in "$D"/log/*.ilg "$D2"/log/*.ilg; do
  first=$(basename "$f" .ilg | sed "s/^0*//"); v=$(( (first - 1) % 1000 )); i=0
  { while [ $i -lt 8 ]; do printf "\\$(printf %03o $(( (v >> (8 * i)) & 255 )))"; i=$((i + 1)); done; cat "$f"; }     > "$OUT/tseg/$(basename "$(dirname "$(dirname "$f")")")-$(basename "$f")"
done
# writer epochs: a key rotation, then a promotion (a kind-3 frame, root-certified) on a replica
E=$WORK/epochs; ER=$WORK/epochs-r; EO=$WORK/epochs-out
ROOT=$("$BIN" root-key "$WORK/root.key" 2>/dev/null)
"$BIN" init "$E" --root "$ROOT" >/dev/null
"$BIN" sql "$E" --nosync -c "CREATE TABLE t (id INT64 PRIMARY KEY, u INT64 SUBJECT, s TEXT); INSERT INTO t VALUES (1, 42, 'a');" >/dev/null
"$BIN" rotate-key "$E" >/dev/null
"$BIN" sql "$E" --nosync -c "INSERT INTO t VALUES (2, 7, 'b');" >/dev/null
"$BIN" init-replica "$ER" "$E" >/dev/null
"$BIN" ship "$E" | "$BIN" apply "$ER" >/dev/null 2>&1
"$BIN" promote "$ER" --root-key "$WORK/root.key" --old-writer-stopped >/dev/null
"$BIN" sql "$ER" --nosync -c "INSERT INTO t VALUES (3, 42, 'c');" >/dev/null
mkdir -p "$EO"
"${FORGE:-$(dirname "$BIN")/imdb-forge}" corpus "$ER" "$EO"
for d in frame stream; do for f in "$EO/$d"/*; do cp "$f" "$OUT/$d/epochs-$(basename "$f")"; done; done
cp "$ER/WRITERS" "$OUT/frame/writers"
i=0
for q in "SELECT COUNT(*), SUM(amount) FROM txns AS OF 3 WHERE user_id = 42 AND amount BETWEEN 1 AND 2.5" \
         "INSERT INTO t (a, b) VALUES (1, 'x''y'), (-2, TIMESTAMP '2026-01-01'), (\$1, true)" \
         "CREATE TABLE t (id INT64 PRIMARY KEY, u BIGINT SUBJECT, d DECIMAL(18,4), s TEXT, b BOOL, ts TIMESTAMP)" \
         "UPDATE t SET a = 1.5, s = 'x' WHERE id != 3 AND s >= 'a'" "ERASE FROM t WHERE memo = 'pii'" \
         "SHOW DIGEST t SUBJECT 'alice' AS OF 9" "COMPACT t PURGE BEFORE 10" "SELECT u, MAX(s) FROM t GROUP BY u LIMIT 5" \
         "CREATE TABLE m (id INT64 PRIMARY KEY, x DOUBLE PRECISION NOT NULL, y FLOAT, s TEXT NULL)" \
         "SELECT COUNT(x), SUM(x) FROM m WHERE s IS NULL AND y IS NOT NULL AND x BETWEEN -1e300 AND 2.5E-3" \
         "INSERT INTO m VALUES (1, 6.02e23, NULL, NULL), (2, -0.0, 1e-320, 'z')" \
         "CREATE INDEX m_y ON m (y)" "DROP INDEX m_y" "SHOW INDEXES" "CREATE UNIQUE INDEX m_sx ON m (s, x)" \
         "SELECT COUNT(*), MIN(x) FROM m WHERE s = 'z' AND x BETWEEN -1 AND 1" \
         "SELECT a.id, b.s FROM t AS a LEFT OUTER JOIN m AS b ON a.id = b.id AS OF 4 WHERE a.u = 42 AND b.s IS NULL LIMIT 3" \
         "SELECT x.u, COUNT(*), MAX(y.s) FROM t AS x INNER JOIN t AS y ON x.u = y.u GROUP BY x.u" \
         "SELECT * FROM t WITH (NOLOCK) JOIN m ON t.id = m.id" "SELECT * FROM t RIGHT JOIN m ON t.id = m.id" \
         "SET join_plan = index" "SET join_plan = hash" "SET join_plan = nested" \
         "UPDATE acct SET balance = balance - 100, n = -(n % 7) WHERE id = 7 AND balance * 2 >= 1.5e0 + \$1" \
         "SELECT g, SUM(qty * price) / COUNT(*), MAX(a - b) * 1.0, -9223372036854775808 / -1 FROM s GROUP BY g" \
         "INSERT INTO t VALUES (1 + 2 * 3, (4 - 5) / 6, 0.0000000000000000000000000000000000001 * 10, -(-(1)))" \
         "SELECT ((((a)))) + 1, b * 2 - c / 3 FROM t WHERE a + b IS NOT NULL AND 7 = id AND g <= -1.25 AND a BETWEEN b * 2 AND c / 3" \
         "SELECT a > 1 OR NOT k, NOT (b BETWEEN 1 AND 2) FROM t WHERE (a = 0 OR 10 / a > 1) AND NOT (k OR b IS NULL) OR TRUE" \
         "SELECT DISTINCT g, a * 2 FROM t WHERE a > 0 ORDER BY 2 DESC NULLS FIRST, g ASC NULLS LAST LIMIT 5 OFFSET 2" \
         "SELECT g, AVG(price), COUNT(*) FROM s GROUP BY g HAVING AVG(qty) > 1.5 OR NOT COUNT(*) < 2 ORDER BY SUM(qty) OFFSET 1" \
         "SELECT id, UPPER(TRIM(s)) AS who, COALESCE(s, '-'), CASE WHEN a > 1 THEN 'x' ELSE 'y' END, CAST(a AS TEXT) || 'z' FROM t WHERE s LIKE 'a%' ESCAPE '!' AND g NOT IN (1, 2, 3)" \
         "SELECT 1 + 2, ROUND(2.5, 1), LENGTH('abc'), CASE g WHEN 1 THEN NULLIF(a, 0) END AS c" \
         "SELECT g, LOWER(s), COUNT(DISTINCT a), SUM(a) FILTER (WHERE a > 0) FROM t GROUP BY g, LOWER(s) HAVING COUNT(*) > 1" \
         "SELECT * FROM t FULL OUTER JOIN u USING (id, g)" "SELECT t.id FROM t CROSS JOIN u" \
         "SELECT t.id FROM t, u WHERE t.id = u.tid AND t.g = u.v" "SELECT t.id FROM t RIGHT JOIN u ON t.id = u.tid AND (t.g > u.v OR u.v IS NULL)" \
         "WITH a AS (SELECT id, g FROM t WHERE g > 1), b AS (SELECT g, COUNT(*) AS n FROM a GROUP BY g) SELECT * FROM b JOIN (SELECT id AS g FROM u) AS c ON b.g = c.g" \
         "SELECT id FROM t WHERE id IN (SELECT tid FROM u WHERE EXISTS (SELECT 1 FROM w WHERE w.x = (SELECT MAX(x) FROM w))) AND NOT EXISTS (SELECT 1 FROM u) OR a > (SELECT AVG(a) FROM t)" \
         "UPDATE t SET g = (SELECT MAX(g) FROM t) WHERE id NOT IN (SELECT tid FROM u)" "INSERT INTO t VALUES ((SELECT MAX(id) FROM t) + 1, 'x')" \
         "DELETE FROM t WHERE g = (SELECT MIN(g) FROM (SELECT g FROM t) AS q)" "EXPLAIN SELECT COUNT(*) FROM (SELECT id FROM t) AS q" \
         "SELECT * FROM (SELECT * FROM (SELECT * FROM (SELECT * FROM (SELECT * FROM t) AS a) AS b) AS c) AS d" \
         "SELECT c.id FROM c WHERE NOT EXISTS (SELECT 1 FROM o WHERE o.cust = c.id AND o.v > (SELECT MAX(v) FROM o AS p WHERE p.cust = o.cust))" \
         "SELECT a FROM t UNION ALL SELECT b FROM u INTERSECT SELECT c FROM w EXCEPT (SELECT d FROM x ORDER BY 1 LIMIT 2) ORDER BY a DESC LIMIT 3 OFFSET 1" \
         "WITH RECURSIVE r(n, d) AS (SELECT 1, 0 UNION ALL SELECT e.dst, r.d + 1 FROM r JOIN e ON e.src = r.n WHERE r.d < 9) SELECT d, COUNT(*) FROM r GROUP BY d" \
         "SELECT id, ROW_NUMBER() OVER (PARTITION BY g ORDER BY x DESC NULLS LAST, id), LAG(s, 2, x) OVER (ORDER BY id) FROM t" \
         "SELECT g, SUM(x) OVER (ORDER BY id ROWS BETWEEN 3 PRECEDING AND 1 FOLLOWING), RANK() OVER (ORDER BY SUM(x) DESC) FROM t GROUP BY g" \
         "INSERT INTO t (id, s) SELECT id + 1000, s || 'x' FROM t WHERE g = 1 ON CONFLICT DO NOTHING RETURNING id, s" \
         "INSERT INTO t (id, x) VALUES (1, 2), (3, 4) ON CONFLICT (id) DO UPDATE SET x = excluded.x + t.x WHERE excluded.x > t.x" \
         "UPDATE t SET x = t.x + u.x FROM t AS u WHERE u.id = t.id + 1 RETURNING *" \
         "DELETE FROM t USING t AS u WHERE u.g = t.g AND u.id < t.id RETURNING id" \
         "PREPARE p (INT64, TEXT) AS SELECT id, s FROM t WHERE id > \$1 AND s <> \$2" \
         "EXECUTE p (3, 'x')" \
         "DEALLOCATE ALL" \
         "((((((((((((((((((((((((((((((((((((((((SELECT 1))))))))))))))))))))))))))))))))))))))))" \
         "SELECT id, (SELECT COUNT(*) FROM u WHERE u.tid = t.id) FROM t WHERE g IN (SELECT v FROM u AS ci WHERE ci.tid = t.id)" \
         "CREATE TYPE mood AS ENUM ('sad', 'ok', '', 'it''s')" "ALTER TYPE mood ADD VALUE IF NOT EXISTS 'x' BEFORE 'ok'" \
         "DROP TYPE IF EXISTS mood CASCADE" "CREATE TABLE e (m mood PRIMARY KEY, n mood NOT NULL DEFAULT 'ok')" \
         "SELECT CAST(m AS TEXT), CAST('ok' AS mood) FROM e WHERE m > 'sad' AND n IN ('ok', '')" \
         "PREPARE q (mood, TEXT) AS SELECT m FROM e WHERE m = \$1 AND CAST(n AS TEXT) <> \$2" \
         "SELECT t.table_name, c.column_name FROM information_schema.tables t JOIN information_schema.columns AS c ON c.table_name = t.table_name WHERE t.table_type = 'VIEW' ORDER BY 1" \
         "SELECT * FROM pg_catalog.pg_indexes x, information_schema.referential_constraints r WHERE x.indexname = r.unique_constraint_name" \
         "INSERT INTO public.t SELECT id + 1, s FROM public.t x WHERE x.id > 0 RETURNING id" "DELETE FROM public.t USING public.u y WHERE y.tid = t.id" \
         "COPY public.t FROM STDIN" "SELECT * FROM information_schema.referential_constraints_aaaaaaaaaaaaaaaaaaaaaaaaaaaa" \
         "SELECT * FROM information_schema.tables AS OF 1 WHERE table_name IN (SELECT table_name FROM information_schema.views)" \
         "CREATE VIEW cv AS SELECT x.id FROM public.t x" "SELECT * FROM foo.t, pg_catalog.pg_class" \
         "SELECT * FROM information_schema.referential_constraints_aaaaaaaaaaaaaaaaaaaa" "SELECT * FROM information_schema.referential_constraints_aaaaaaaaaaaaaaaaaaaaa" \
         "SELECT AVG(f) FROM t HAVING COUNT(*) BETWEEN 1 AND 10 OFFSET 0 LIMIT 0"; do
  printf '%s' "$q" > "$OUT/sql/q$i"; i=$((i+1))
done
# expr seeds (fuzz_expr.c): type a, type b, scale a, scale b, 16 bytes each, op, a column's type, precision, scale,
# then a DECIMAL literal's text: INT64_MIN / -1; two 38-digit DECIMALs added; a FLOAT64 by an INT64 past 2^53
mkdir -p "$OUT/expr"
printf '\0\0\0\0\0\0\0\0\0\0\0\200\0\0\0\0\0\0\0\0\377\377\377\377\377\377\377\377\377\377\377\377\377\377\377\377\3\0\5\2-12.345' > "$OUT/expr/min-div"
printf '\1\1\46\46\377\377\377\377\377\377\377\377\377\377\377\377\377\377\377\177\377\377\377\377\377\377\377\377\377\377\377\377\377\377\377\177\0\1\21\2.5' > "$OUT/expr/dec-add"
printf '\2\100\0\0\0\0\0\0\0\0\360\77\0\0\0\0\0\0\0\0\1\0\0\0\0\0\40\0\0\0\0\0\0\0\0\0\2\2\5\1-0' > "$OUT/expr/flt-int"
printf '2026-10-20 13:45:00.123456' > "$OUT/codec/ts"; printf -- '-922337203685477.5808' > "$OUT/codec/dec"
printf '1.7976931348623157e308' > "$OUT/codec/f64max"; printf -- '-4.9e-324' > "$OUT/codec/f64sub"
printf 'caf\xc3\xa9 \xf0\x9f\x98\x80 \xed\x9f\xbf' > "$OUT/codec/utf8"
# ed25519 seeds: RFC 8032 test 1 to verify (valid, and with S's high bits cleared), the
# same seed to sign, and the identity as key and R with S = 0 (an edge encoding)
hx() { printf "$(printf '%s' "$1" | sed 's/../\\x&/g')"; }
pk=d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a
sig=e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b
seed=9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60
id=0100000000000000000000000000000000000000000000000000000000000000
{ hx 00; hx $pk; hx $sig; } > "$OUT/ed25519/verify"
{ hx 02; hx $pk; hx $sig; printf 'x'; } > "$OUT/ed25519/verify-low-s"
{ hx 01; hx $seed; hx $sig; printf 'commit descriptor'; } > "$OUT/ed25519/sign"
{ hx 00; hx $id; hx $id; hx $(printf '%064d' 0); printf 'x'; } > "$OUT/ed25519/identity"
# batch seeds (mode bit 2): 9 valid signatures from a seed (records of zeros: nothing XORed), and
# the same with one corrupted byte in record 5
zeros=$(printf '%0128d' 0)
brec() { for i in $(seq 0 8); do if [ "$i" = "$1" ]; then hx 01; hx "$(printf '%0126d' 0)"; else hx "$zeros"; fi; hx "$(printf '%016x' "$i")"; done; }
{ hx 05; hx $seed; brec -1; } > "$OUT/ed25519/batch-valid"
{ hx 05; hx $seed; brec 5; } > "$OUT/ed25519/batch-one-bad"
echo "ed25519 seeds: $(ls "$OUT/ed25519" | wc -l)"
# WRITERS for fuzz_frame: the keys its entries are proven from (writer, root), then the file
idt=$("$BIN" identity "$ER")
{ hx "$(printf '%s\n' "$idt" | awk '/^writer /{print $2}')"; hx "$(printf '%s\n' "$idt" | awk '/^root /{print $2}')"
  cat "$ER/WRITERS"; } > "$OUT/frame/writers"
# a backup for fuzz_backup, made with its fixed key (32 bytes of 'B'): the prologue, sealed chunks, two parts (a snapshot's
# seed, then the commits after it) and the summary
mkdir -p "$OUT/backup"
printf 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB' > "$WORK/fuzz-backup.key"
chmod 0400 "$WORK/fuzz-backup.key"
rm -f "$OUT/backup/full.bak" # a backup never writes over a name: a second make fuzz-run would stop here
"$BIN" backup "$D" --key "$WORK/fuzz-backup.key" --out "$OUT/backup/full.bak" >/dev/null
# P2 S10: CSV streams for fuzz_csv (its first byte a read's size less one, its second the delimiter: 0 a comma, 1 a
# semicolon, 2 a tab, 3 a bar; bit 2 PostgreSQL's text format (f2next task 6), bits 3-4 its NULL string (\N, '', NULL),
# bit 5 the delimiter A instead), each a rule of src/csv.h: quotes, "" inside them, CR LF, a newline and a \\. line
# inside quotes, a trailing delimiter at the end, the refusals; integ: the text format's escapes, NULL strings, the \.
# line, CR LF, a delimiter that is a hex digit, its refusals
mkdir -p "$OUT/csv"
printf '\006\006id\ts\n1\tplain\n2\t\\N\n3\t\n4\ttab\\there\\\\x\\nnl\n\\.\n' > "$OUT/csv/text-tab"
printf '\002\006a\\101\\x42\\x4z\t\\b\\f\\r\\v\\\t\n\\.' > "$OUT/csv/text-escapes"
printf '\001\017''1||\n|x\n' > "$OUT/csv/text-null-empty"
printf '\003\024''1,NULL\n2,a\\,b\n' > "$OUT/csv/text-null-word"
printf '\000\044''3A\\x4AAr\n' > "$OUT/csv/text-a"
printf '\004\006''1\tSECRET\\q\n' > "$OUT/csv/text-bad-escape"
printf '\004\006''1\ta\n\\.\n2\tb\n' > "$OUT/csv/text-after-end"
printf '\004\006''1\ta\r\n\\.\r\n' > "$OUT/csv/text-crlf"
printf '\006\000id,s,d\n1,plain,1.50\n2,"a, ""q""\nline",-0.01\n3,,\n4,"",0' > "$OUT/csv/lf"
printf '\002\000a,b\r\n"x\r\ny",2\r\n,\r\n' > "$OUT/csv/crlf"
printf '\377\001a;"b;c";\n"\\.";1;\n' > "$OUT/csv/semicolon"
printf '\000\002x\ty\n"tab\there"\t\n' > "$OUT/csv/tab"
printf '\003\003a|b|\n|\n' > "$OUT/csv/bar"
printf '\001\000\357\273\277a,b\n' > "$OUT/csv/bom"
printf '\004\000a,"b\n' > "$OUT/csv/open-quote"
printf '\004\000a,b\r2,c\n' > "$OUT/csv/bare-cr"
printf '\004\000a,b\n1,2\r\n' > "$OUT/csv/mixed"
# P2 S7b: view texts for fuzz_abind (its catalog: tables t (id, g, d, f, s, k, ts, e) and u (id, tid, v, s, d), the view w
# (id, m); fuzz/fuzz_abind.c), one of each form the binder types
mkdir -p "$OUT/abind"
printf 'SELECT id, g + d AS x, d / e AS q, ROUND(e, 2) AS r FROM t' > "$OUT/abind/arith"
printf "SELECT CASE WHEN k THEN ts ELSE '2026-01-01 00:00:00' END AS a, COALESCE(NULL, d) AS b FROM t" > "$OUT/abind/case"
printf 'WITH RECURSIVE r (n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 5) SELECT n FROM r' > "$OUT/abind/recursive"
printf 'SELECT t.id, u.v FROM t JOIN u USING (id) -- c\n WHERE EXISTS (SELECT * FROM w)' > "$OUT/abind/join"
printf 'SELECT g FROM t UNION SELECT v FROM u INTERSECT (SELECT tid FROM u ORDER BY 1 LIMIT 3)' > "$OUT/abind/setop"
printf 'SELECT id, LAG(d, 1, 0.5) OVER (PARTITION BY g ORDER BY id ROWS BETWEEN 1 PRECEDING AND CURRENT ROW) AS l FROM t' > "$OUT/abind/window"
printf 'SELECT id, (SELECT MAX(u.d) FROM u WHERE u.tid = t.id) AS m FROM (SELECT id, g FROM t) AS t' > "$OUT/abind/nested"
# L: fuzz_role's three readers (fuzz/fuzz_role.c: the first byte picks one): RFC 7677's verifier as PostgreSQL's text, the
# same as a payload entry's bytes, and a roles section of one role whose name is in the roles object (its commitment
# SHA-256("IMDBROL1" | u32 role | u8 what | salt | u32 len | bytes)), the section's length first
mkdir -p "$OUT/role"
V='SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ==$WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU='
{ printf '\000'; printf '%s' "$V"; } > "$OUT/role/text"
{ printf '\001\000\020\000\000\020'; printf 'W22ZaJ0SNY7soEsUEjb6gQ==' | base64 -d
  printf 'WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=' | base64 -d; printf 'wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU=' | base64 -d
} > "$OUT/role/bytes"
SALT=00112233445566778899aabbccddeeff
CM=$( { printf 'IMDBROL1'; printf '01000000' | xxd -r -p; printf '01' | xxd -r -p; printf '%s' "$SALT" | xxd -r -p
        printf '05000000' | xxd -r -p; printf 'alice'; } | sha256sum | cut -c1-64)
OBJ=494d4442524c4f31010000000100000001${SALT}05000000616c696365
S5=$(printf '%064d' 0)01000000010000000100000001000000000000000000000000000000000000000100000000000000${CM}000000000000
{ printf '\002'; printf '%08x' $(( ${#S5} / 2 )) | sed 's/\(..\)\(..\)\(..\)\(..\)/\4\3\2\1/' | xxd -r -p
  printf '%s%s' "$S5" "$OBJ" | xxd -r -p; } > "$OUT/role/section"
# F5: Parquet files for fuzz_parquet, written by the writer itself (the harness's seed mode: a byte picking its set of
# shapes, then the file), each set at 1, 7, 9 and 40 rows
mkdir -p "$OUT/parquet"
if [ -x build-fuzz/fuzz_parquet ]; then
    IMDB_FUZZ_PARQUET_SEEDS="$OUT/parquet" setarch "$(uname -m)" -R build-fuzz/fuzz_parquet > /dev/null 2>&1 || true
    mkdir -p "$OUT/apq" && cp "$OUT"/parquet/* "$OUT/apq/" 2>/dev/null || true # fuzz_apq: the same seeds
fi
# N1a: fuzz_wire's seeds, written by the codec itself (the harness's seed mode: a byte picking the decoder, then its bytes)
mkdir -p "$OUT/wire"
if [ -x build-fuzz/fuzz_wire ]; then
    IMDB_FUZZ_WIRE_SEEDS="$OUT/wire" setarch "$(uname -m)" -R build-fuzz/fuzz_wire > /dev/null 2>&1 || true
fi
# N2a: fuzz_pgfe's seeds, written by the harness itself (its seed mode: a well-formed input for each of its nine modes)
mkdir -p "$OUT/pgfe"
if [ -x build-fuzz/fuzz_pgfe ]; then
    IMDB_FUZZ_PGFE_SEEDS="$OUT/pgfe" setarch "$(uname -m)" -R build-fuzz/fuzz_pgfe > /dev/null 2>&1 || true
fi
# P1: fuzz_pgsp's seeds, written by the harness itself: a real spool's frames (a database of its own at IMDB_FUZZ_PGSP_DB, a
# statement's result made into frames by the server's conversion a row at a time, as pgsp_hold writes a spool file), at
# each first buffer, one torn, and hand-made frames and refusals
mkdir -p "$OUT/pgsp"
if [ -x build-fuzz/fuzz_pgsp ]; then
    IMDB_FUZZ_PGSP_SEEDS="$OUT/pgsp" IMDB_FUZZ_PGSP_DB="$WORK/pgsp" setarch "$(uname -m)" -R build-fuzz/fuzz_pgsp > /dev/null 2>&1 || true
fi
# F5c: fuzz_aice's readers (fuzz/fuzz_aice.c: the first byte picks one): a layer's files as the CLI writes them (its
# table metadata JSON, its manifest lists and manifests, its Puffin files and a vector's blob), and two round-trip seeds
mkdir -p "$OUT/aice"
I=$WORK/ice
"$BIN" init "$I" >/dev/null
"$BIN" sql "$I" --nosync --iceberg -c "CREATE TABLE t (id INT64 PRIMARY KEY, x TEXT, b BYTEA); INSERT INTO t VALUES (1, 'a', '\x00ff'), (2, 'b', NULL), (3, 'c', '\x01'); CHECKPOINT; DELETE FROM t WHERE id = 2; ALTER TABLE t ADD COLUMN d DATE DEFAULT DATE '2026-11-14'; INSERT INTO t (id, x) VALUES (4, 'd'); CHECKPOINT;" >/dev/null
k=0
for f in "$I"/iceberg/*/metadata/*; do
    case "$f" in
    *.json) sel='\000' ;;
    *.avro) sel='\001' ;;
    *.puffin) sel='\002' ;;
    *) continue ;;
    esac
    k=$((k + 1))
    { printf "$sel"; cat "$f"; } > "$OUT/aice/seed$k"
    if [ "$sel" = '\002' ]; then # its blob: at offset 4, the footer's length
        len=$(grep -ao '"length":[0-9]*' "$f" | head -1 | cut -d: -f2)
        [ -n "$len" ] && { printf '\003'; tail -c +5 "$f" | head -c "$len"; } > "$OUT/aice/blob$k"
    fi
done
printf '\004\001\000\000\002\000\000\377\377\377' > "$OUT/aice/round-dv"
printf '\005caf\303\251 "quoted" \\ \001' > "$OUT/aice/round-json"
echo "corpus: $(find "$OUT" -type f | wc -l) seeds in $OUT"
