# imagedb

A C11 and x86-64 assembly database prototype in which the database and the
data lake are one storage: a signed, hash-chained commit log drives an MVCC
row store, deterministic columnar lake snapshots, replicas and an independent
C auditor. One authoritative history drives every representation.

**Status:** round 3, with the external review of 2026-10-22 and focused fixes
(docs/review-2026-10-22.md); an experimental engine, not a production database.
The review records current validation and remaining risks, including overlapping
writers during promotion and recovery with a stale watermark.
docs/review-2026-10-27.md integrates the review of 2026-10-26; deferred.md tracks
future work, and design.md explains the design. These documents are kept by the
author, not in this repository (below).

**The on-disk format is format 1** (2026-11-15; below, Format stability): later versions read a database
made by this one, and this one refuses a later format's by name, writing nothing into it.

## Consistency contract

Compare views at the **same commit of the same database**. Every view of one
commit (index and scan paths, the lake files, a replica at that commit, the
auditor) holds exactly the same row versions, and a 32-byte digest shows it.
But views are not all at the latest commit:

- the lake segments describe the last published `LAKE_HEAD`, which lags the
  live database until the next CHECKPOINT (or never, with `imagedb sql
  --lake-sync`, which checkpoints after every change: priced, see
  docs/plan-round3.md);
- a replica is at the last commit it applied;
- engine `cross_check` compares two access paths of the engine, in memory; it
  is not an independent read of the files.

SELECT results print the commit they were answered at (`at commit N`); `SET
identity = on` prints the whole read point (database, commit, its hash and
state digest, the lake snapshot), and C callers find it in `imdb_result`. `SET
min_commit = N` makes a session's reads refuse a copy that has not reached N
(read-your-writes across a primary and its replicas). The auditor answers
*from files only* at the latest durable commit: the lake snapshot plus the
authenticated log tail after it (`--as-of N` for another commit, `--lake` for
the snapshot alone), and says which. Readers of the lake files (a read-only
open, the auditor) pin the generation they read (`pins/`, a lock the kernel
drops when they exit), so the writer's GC keeps it while they read, within
bounds; an ERASE revokes pins of older generations, and a reader whose
generation went starts again at the current one. A digest alone does not identify the
database, schema or history; the **view token** does: `SHOW IDENTITY` (engine)
and `imagedb-audit identity` (files) print SHA-256 over the db id, commit,
chain head and each table's schema, history horizon, live count and digest, so
equal tokens check this equivalence subject to the digest's cryptographic
assumptions. They do not prove that the commit is the newest or that erased
bytes are absent from every storage location.
Signatures prove who wrote a commit; the auditor checks that what was written
is right.

## Build and quickstart

```sh
make                    # gcc or clang, make, NASM; the engine links only libc and pthread
make NOASM=1            # without the NASM kernels (make clean when switching)
make install            # PREFIX=/usr/local, DESTDIR to stage; make uninstall
build/imagedb init /data/p
build/imagedb sql /data/p
build/imagedb sql /data/p -f script.sql   # or piped: each statement runs as it is read, any size
```

```sql
CREATE TABLE txns (id INT64 PRIMARY KEY, user_id INT64 SUBJECT,
                   amount DECIMAL(12,2), memo TEXT, at TIMESTAMP);
INSERT INTO txns VALUES (1, 42, 19.99, 'coffee', '2026-10-01 08:00:00');
CHECKPOINT;
SET cross_check = on;
SELECT COUNT(*), SUM(amount) FROM txns WHERE user_id = 42;
SELECT * FROM txns AS OF 2;
SHOW DIGEST txns SUBJECT 42;
ERASE SUBJECT 42;
VERIFY;
```

Commits are fdatasynced by default. `--nosync` drops that promise until a
clean close (which syncs them; `imagedb sql` exits 1 and says so when the
closing sync could not run, and `imdb_close` returns `IMDB_ERR_IO`) or a
CHECKPOINT (the lake never names a commit the log could lose); a crash can lose
recent commits, and the next open says which.

The database lives in memory (the log and the lake are its durable copies).
`--mem-limit BYTES` (K, M or G suffix) gives it a budget: a write that would
grow it past the budget less a query's share (a quarter of the budget, at most
1 GiB: a query's default limit, below) is refused before anything is written,
so the database and one query fit in the budget together; DELETE,
CHECKPOINT, COMPACT ... PURGE and ERASE are never refused, and an open always
succeeds. `SHOW MEMORY` shows what it holds by kind. A replica (apply, follow) is never refused a commit its primary
took: it checks the budget between commits and stops before the next one once past it, consistent (reopen it with a
larger budget); the commit it takes is read whole before that check and may carry it past the budget, so the budget
holds a replica to within one commit of it, not to a hard ceiling (the 2026-11-18 review). The budget is what the
engine charges (its kinds in SHOW MEMORY), not the process's RSS: the allocator's slack, thread stacks and the
server's own buffers are outside it (the 2026-11-24 review).

A query (SELECT, joins included, and SHOW) has a hard memory limit: everything
it allocates, its result, sort keys, groups and join pairs alike, is counted
before it is allocated, and a query that would pass the limit fails with
"statement memory" and changes nothing (narrow it, or add LIMIT). `SET
statement_memory = BYTES` sets it for the session (1 MiB to 16 GiB); by default
it is a quarter of the budget (at least one byte, at most 1 GiB), or 1 GiB without a budget.
Segment images are outside this limit. Eligible scans release an image as they
leave it; other plans (including nested or cross-checked reads) can retain images
until the operation ends. The cache targets retained images, not peak process RSS. A write's reading is under the same limit: its nested SELECTs, INSERT's query,
RETURNING's rows, and the rows an UPDATE or DELETE selects (8 bytes each, a list
that doubles as it grows: at most about statement_memory / 16 rows, 65,536 at the
1 MiB minimum, far past a transaction's 1,048,576 operations at the default). What
a write writes is bounded by the budget and the transaction's limits, not by this
limit, and nothing spills to disk.

`SET statement_timeout = MS` stops any statement of the session that runs longer
(0, the default, is none), and Ctrl-C in `imagedb sql` stops the running statement:
either fails it with "cancelled", and nothing it did stays (its writes are undone;
a transaction goes on). COMMIT, CREATE, DROP TABLE, DROP INDEX, ALTER, CHECKPOINT, COMPACT, ERASE and VERIFY always run
to their end. From C, `imdb_session_cancel` does the same from another thread.

`SET transaction_timeout = MS` and `SET idle_in_transaction_timeout = MS` (0, the
default, is none; taken at the next BEGIN) end a transaction that runs longer, or
sits between its statements longer: its next statement fails ("transaction
timeout", "idle in transaction") and it can only roll back. Another session's
statement ends an idle one too and frees what it held at once, so a session that
never comes back does not keep its writes in memory.

`SET statement_row_limit = N` (0, the default, is none) fails a statement that
tests more than N rows with a limit error, leaving nothing, as a timeout does.
A row is tested when it is visible and past the predicates an index or a scan
applies, before the rest of WHERE; a join's rows are the pairs it forms.
Every plan and every placement of the versions (memory or the lake) tests the
same rows, so unlike a timeout the limit trips at the same point on every copy
and on every run.

History is kept per table. `CREATE TABLE ... RETENTION 30 DAYS` (SECONDS, MINUTES,
HOURS or DAYS, up to a century; 24 HOURS by default) or `RETENTION FOREVER` says
how long AS OF can read a table's past; `ALTER TABLE t SET RETENTION ...` changes
it, and `SHOW RETENTION` shows each table's and the commit its readable history
starts at. On the primary, history older than that expires, by a logged EXPIRE
that replicas replay; AS OF below it is an error, never a partial answer. Once
every table's history has expired past a log segment, RETIRE drops the versions
ended before it from memory and the lake and cuts the log below it (a replica
heard from within 24 hours holds it back).

`DROP TABLE t` ends every row of t in one commit and frees its name and its
index names. Its history stays readable with AS OF before the drop, by the
same paths as any table's, until it expires by the table's retention; a table
kept FOREVER is dropped with a retention for that history (`DROP TABLE t
RETENTION 30 DAYS`). DROP TABLE commits on its own, outside an explicit
transaction, and a transaction that wrote or locked rows of the table can then
only roll back. `SHOW TABLES` lists a dropped table with the commit that
dropped it (`dropped_at`); ERASE SUBJECT still reaches its history.

`DROP TABLE [IF EXISTS] a, b, ... [CASCADE | RESTRICT]` and `DROP VIEW` of a list (64 names at most) answer as
PostgreSQL 14's: under IF EXISTS a missing name is skipped (PostgreSQL's NOTICE is not sent), another kind's name
is refused even so (`"v" is not a table: DROP VIEW drops it`), a name twice is dropped once, and a list is dropped
children first, a view or FOREIGN KEY among the list itself no obstacle (a cycle of FOREIGN KEYs refused). CASCADE
drops first every view naming a listed table or view (and the views naming those) and every FOREIGN KEY of an
unlisted table referencing a listed one; the child table stays. DROP INDEX, DROP SEQUENCE, DROP TYPE and DROP ROLE
take IF EXISTS too. Every rule is checked before anything is dropped, but each drop (a table, a view, a FOREIGN
KEY) is its own commit, so such a statement commits as it goes and runs only outside an explicit transaction; a
failure part way (a full disk) says which drops committed (at least: when a commit's sync fails, the handle
stops and that drop may be in the log too; a reopen shows it). PostgreSQL's is one transaction; imagedb's will be one
with a later format step.

`TRUNCATE [TABLE] [ONLY] t [*] [, ...] [CONTINUE IDENTITY] [CASCADE | RESTRICT]` deletes every row of each listed table (64 at
most) that the statement sees, as one DELETE of all of them: the rows' deletes in the statement's transaction (one
commit outside a block, rolled back with one), AS OF before it still reading them, a replica and the auditor taking
them as deletes. Its cost is a delete a row, so tables past the transaction's room (1,048,576 rows at the default) are
refused, nothing of the statement kept (delete them in parts); PostgreSQL's TRUNCATE is O(1). It is MVCC: a row another
session committed after the statement's snapshot is not seen and stays, where PostgreSQL's lock would wait for it.
Names answer as PostgreSQL 14's (`no table t`, 42P01; `"v" is not a table` for a view, a sequence, an index or a catalog
view, 42809); ONLY and `*` name the table itself (imagedb has no inheritance); a name twice is truncated once. A table
that an unlisted table's FOREIGN KEY references is refused, whether or not any row references it (`cannot truncate a
table referenced in a foreign key constraint: Table "c" references "p"`, 0A000): list the referencing tables too, or
write `CASCADE`, which truncates every table referencing the set too, round by round as PostgreSQL's does (a PostgreSQL
client receives `truncate cascades to table "c"` for each). No ON DELETE action runs (each table's rows are deleted as
they are). Not in imagedb yet: RESTART IDENTITY (format 1's log takes a sequence's reset beside no row write; CONTINUE
IDENTITY is the default, and `setval` after the TRUNCATE commits resets a sequence). A superuser's statement for a server
session (format 1's privileges have no TRUNCATE), refused in a READ ONLY transaction, on a replica and on a read-only open.

PostgreSQL's small statements that its tools send are taken: `END [TRANSACTION | WORK]` is COMMIT (its tag COMMIT; an
aborted block's is its ROLLBACK). `VACUUM [FULL] [FREEZE] [VERBOSE] [ANALYZE] [t, ...]`, `VACUUM (option, ...) [t, ...]`
and `ANALYZE [VERBOSE] [t, ...]` (PostgreSQL 14's option names and values) check their names (`no table t`, 42P01; a
view, a sequence or an index is skipped, as PostgreSQL skips it) and do nothing: imagedb's own upkeep (eviction,
expiry, RETIRE, CHECKPOINT and COMPACT) runs by its policy, and its planner keeps no statistics to gather. VACUUM runs
outside a transaction block only (`VACUUM cannot run inside a transaction block`), ANALYZE anywhere; both are anyone's
and run in a READ ONLY transaction. A column list (`ANALYZE t (a)`) is refused. CREATE TABLE takes `WITH (fillfactor =
n)`, n from 10 to 100, and keeps nothing of it (rows live in a memtable and immutable columnar segments: there is no
page to leave room in); any other storage parameter is refused by name. pgbench's setup needs format 2 (`char(n)`, a
table without a primary key, `ALTER TABLE ... ADD PRIMARY KEY`), built behind its tests' switch (`IMDB_FORMAT2_TESTS=1`):
on such a copy `pgbench -i` (its default steps, and `-I dtGvp`) and its TPC-B run go through; no released copy is format
2 yet. Its client-side load is one COPY of pgbench_accounts, held in the store as it is written: at `--mem-limit 512M`,
-s 2 loads and -s 5 is refused by name ("memory budget: this write needs ... nothing was written; reopen with a larger
budget"); its server-side load is one INSERT ... SELECT, which holds its source in the statement's workspace (`SET
statement_memory`).

**Install.** `make install` puts `imagedb` and `imagedb-audit` in `PREFIX/bin`,
`libimagedb.a` in `PREFIX/lib` and this README and the licence in
`PREFIX/share/doc/imagedb` (`PREFIX=/usr/local` by default; `DESTDIR` stages
it, for a package); `make uninstall` removes them. A sanitizer build is never
installed.

**Reproducible builds.** Two clean builds of the same tree with the same tools
give byte-identical `imagedb`, `imagedb-audit` and `libimagedb.a`, from any
path: the build maps the tree's path to `.` (`-ffile-prefix-map`), so no path
is in the outputs.

**Platforms.** Linux on x86-64. The kernels are chosen at run time: AVX2 where
the CPU has it, their C references elsewhere (`IMDB_NO_SIMD=1` forces those;
the test matrix runs both); `make NOASM=1` builds without NASM. Tested here:
Linux 6.8 (Ubuntu 22.04) on an Intel Core i7-8550U, gcc 11.4 (the builds) and
clang 14 (the ThreadSanitizer, MemorySanitizer and fuzz builds), NASM 2.15;
data directories on ext4 (power cuts replayed through dm-log-writes) and tmpfs.
Untested: other systems and architectures, other file systems (XFS, btrfs,
network file systems), a CPU without AVX2 (its code path runs only under
`IMDB_NO_SIMD=1`), AVX-512 and SHA-NI machines.

## Server and client

`imagedb-server` serves one database over imagedb's own protocol (IMDBWIR1) on a
Unix-domain socket and, if asked, on TCP with TLS 1.3. `imagedb-client` is its
shell, and `build/libimagedb-client.a` (header `client/imagedb_client.h`) the C
client. They link OpenSSL 3, so `make server` builds them and `make
install-server` installs them; `make` and `make install` stay the engine's, which
links only libc and pthread.

```sh
make server             # build/imagedb-server, build/imagedb-client, build/libimagedb-client.a
build/imagedb sql /data/p -c "CREATE ROLE admin LOGIN SUPERUSER PASSWORD 'secret'"
mkdir -m 700 /srv/imagedb
build/imagedb-server cert /srv/imagedb --name db.example.com   # a private CA and the server's certificate; prints the pin
build/imagedb-server /data/p --socket /run/imagedb/s --server-dir /srv/imagedb --tcp 0.0.0.0:5544
IMAGEDB_PASSWORD=secret build/imagedb-client --socket /run/imagedb/s --user admin -f script.sql
build/imagedb-client --host db.example.com --port 5544 --ca /srv/imagedb/tls/ca.crt --user admin
```

The server also accepts `--mem-limit BYTES`, `--seg-cache BYTES|all`, `--anchor FILE` and
`--iceberg`. The first is a store admission budget, not a process memory limit.
Iceberg publication is opt-in; external readers see a published table snapshot,
which can lag SQL commits. Use `imagedb verify` to check a current layer.

- **Logins** are SCRAM-SHA-256 against the database's roles (`CREATE ROLE ...
  PASSWORD`). Privileges are enforced on every statement (N1e). A role that is not a SUPERUSER logs in only when the
  server has a memory budget (`--mem-limit`): its bounds (a query's share, the replies' room, the statement memory) are
  charged against it; without one, SUPERUSER roles alone log in (the start says so). The first role is made with the
  embedded CLI, whose access is the file system's. An unknown name and a wrong password are refused alike.
- **TCP** is TLS 1.3 alone (ALPN `imdbwir1`): no plaintext, no fallback to the
  socket. The client names the CA's certificate (`ca.crt`, the host checked against
  the server certificate's names) or pins the server's key (`--pin`, the 64 hex
  digits `cert` prints). The login's proof is bound to its TLS session (RFC 9266's
  exporter), so a relay that terminates TLS cannot use it, even one holding the server's
  key. `--channel-binding any` also takes tls-server-end-point (RFC 5929, PostgreSQL's
  binding: the certificate's hash), for drivers whose platform TLS lacks the exporter;
  a relay holding the server's key passes that one. `cert --renew` signs the same key again (the pin
  and `ca.crt` keep working); the server warns at its start when under 30 days are
  left. From one address, at most 8 connections authenticate at once and at most a
  quarter of `--max-conns` wait or authenticate (the rest are closed unread); the
  socket keeps 16 connections TCP cannot take.
- **imagedb-client** runs scripts as `imagedb sql` does (`-c`, `-f`, piped stdin,
  COPY's inline data to a line `\.`, the REPL) and prints each result as it does but
  the access path (`[scan]` after a row count or a status), which the protocol does
  not carry. Ctrl-C cancels the running statement. The password comes from
  `IMAGEDB_PASSWORD` or the terminal. A TIMESTAMPTZ is shown in the session's zone
  by the client's own zone files (`--zoneinfo`): the server sends the instant.
- **Sessions:** at the REPL or with `-c`, `\sessions` lists the server's sessions (a
  superuser's all, a role's its own role's: id, role, name, socket or tcp, state, age;
  `--csv` too), `\cancel ID` cancels what a session runs (each statement of its
  request, even one still queued behind another session's), and `\terminate ID` ends
  it (its open transaction rolled back). They are answered without waiting for the
  engine, so a superuser who logs in while a long statement runs can stop it. In a
  script (`-f`, piped input) a backslash line goes to the server as SQL.
- **COPY** through the server is spooled, so the engine, whose one thread runs every
  session's statements, never waits on a client's network. COPY ... FROM STDIN's data
  is held whole in an unnamed file under the spool directory (`--spool-dir`, by
  default the server directory's `spool/`) before the statement runs, so an error in
  the data is reported after the whole upload. A superuser's COPY ... TO STDOUT runs into a
  ring of `--copy-ring` bytes its client drains; a client reading slower than that past it
  makes the engine wait at most `--copy-wait` in all, then the statement fails. A role's
  never makes the engine wait: its output goes as a large result's does (below).
  Every spool's bytes held at once are bounded by `--copy-spool`. A COPY whose data
  stops arriving for `--copy-idle` (30 s) ends its connection: type COPY's data at
  the REPL within that, or pipe it.
- **Large results:** a result's frames past its connection's room in memory (`--conn-cap`, its role's
  `--role-reply-bytes`, the server's `--reply-budget`) go to a file in the spool directory, so a client that reads
  slowly never holds them in the server's memory nor makes the engine wait. The file gives back what has been sent, a
  MiB at a time, so it holds the unread part: a reply of any size streams to a client that keeps up. A read whose unread
  part passes that room and the spools (`--copy-spool`, its role's `--role-copy-spool`, a quarter of it) fails by name:
  read as it comes, or in parts (a role's export: `COPY (SELECT ... WHERE a key range) TO STDOUT`). On a file system
  that cannot punch holes the whole file counts until it is sent. A write's RETURNING is always delivered with its commit.
- **A filling disk** (`--disk-headroom`, 1 GiB by default): the server reads the free space of every file system the
  database writes (its directory, `log/`, `objects/`: the least counts) and of the spool directory's. Below the line on
  the database's, a role's INSERT, UPDATE, DELETE and COPY FROM are refused at their start by name (a DELETE frees
  nothing here: it adds history); reads, SET, BEGIN, ROLLBACK and a COMMIT of writes made above it run. Below it on the
  spool's, nothing spools, a superuser's included: an upload and a result past its connection's room are refused (a
  write's reply is kept in memory with its commit), and a superuser's COPY TO streams through its ring, grown no further
  (64 KiB when it starts below the line), at its client's pace. A superuser's statements run, so the operator gives
  space back: `ALTER TABLE t SET RETENTION` shorter,
  `DROP TABLE t RETENTION ...` of what is not needed, `COMPACT t PURGE BEFORE n`, then `CHECKPOINT` (RETIRE then cuts
  the log once every table's history has expired past a segment); or grows the file system. Each crossing is a line on
  stderr and a `disk_headroom` event. A commit that still meets a full disk fails alone and the server goes on.
- **Shutdown:** SIGTERM takes no new connection, lets running statements end, rolls
  back open transactions and closes the database durable; a second signal cancels
  the running statements. A failed sync stops the server with exit status 1 for its
  supervisor to restart it (the reopen decides, as the watermark rules say).

### Drivers

Drivers for imagedb-server's own protocol (IMDBWIR1) live under `drivers/`, each in its language with its standard
library alone (the one exception optional: on a JDK before 25, Java's driver takes the TLS exporter from BouncyCastle
through a bridge built apart), each held to the C client's byte rules and `tests/unit/t_wire.c`'s vectors:

| Driver | API | TCP binding | Tests |
|---|---|---|---|
| `drivers/python` | PEP 249 (DB-API 2.0) and the protocol level, Python 3.10+ | tls-server-end-point (its ssl has no exporter) | `sh run_tests.sh` |
| `drivers/js` | TypeScript: an async client and the protocol level | the TLS exporter | `sh run_tests.sh` (tsc, node) |
| `drivers/java` | a native API and the protocol level (not JDBC), JDK 17+ | the exporter on JDK 25 (or BouncyCastle's on 17), else tls-server-end-point | `sh run_tests.sh` |
| `drivers/go` | `database/sql` and the protocol level | the exporter | `sh run_tests.sh` (plain and `-race`) |
| `drivers/csharp` | ADO.NET and the protocol level, .NET 10 | tls-server-end-point (no exporter in .NET 10) | `sh run_tests.sh` |
| `drivers/rust` | a client over the socket (stage 1: TCP with TLS later) | none yet | `sh run_tests.sh` |

A driver that binds by tls-server-end-point logs in over TCP only to a server run with `--channel-binding any`; on the
Unix-domain socket every driver logs in to any server. Each `run_tests.sh` takes the repository's `build/` (after `make`
and `make server`; `IMDB_DRV_BIN` overrides), starts its own servers on databases under its `tmp/`, and stops them.

Each driver reads its session's own id at the login (the server's SESSION frame) and offers it (`session_id` in
Python and Rust, `sessionId` in JavaScript and Java, `SessionID()` in Go, `SessionId` in C#): the id `SESSIONS`
lists the session by and `KILL` takes. A driver of this commit and an older server do not meet: the driver waits for
the SESSION the older server never sends.

IMDBWIR1 is not yet frozen: until the first release of a driver, a change to the protocol lands in one commit with
the server, the C client and all six drivers (the head's version stays 1), so a driver from an older commit may refuse
a newer server; after that release, any change is a version step.

### PostgreSQL clients

imagedb-server also speaks PostgreSQL's protocol 3.0 on a Unix-domain socket of its own (`--pg-socket-dir DIR`:
`DIR/.s.PGSQL.PORT`, the name libpq looks for), so `psql "host=DIR user=ROLE dbname=imagedb"` and libpq-based
clients log in with SCRAM-SHA-256 and run the simple query protocol and the extended one (Parse, Bind, Describe,
Execute, Close, Sync) in text and binary formats, a portal fetched in parts by an Execute's row count (its rows held
between Executes; past 16 MiB a connection or the server's reply budget, in a spool file of the portal's own in the
spool directory, sent from it at each Execute, within `--copy-spool` and the role's share, at most 4 a connection, gone
with the portal; without a spool directory such a portal is refused by name: fetch it whole). Verified with psql 14 and libpq programs; psycopg 3.2, asyncpg 0.30 and
Npgsql 8.0 (with `Server Compatibility Mode=NoTypeLoading`: below), each on the socket and over TLS, log in, take their
startup settings, bind a parameter and cancel their own statements; pgjdbc 42.7 over TLS (below) runs a typed round trip
of every type it binds (past its `prepareThreshold`, a named statement with binary results), a batch, `setQueryTimeout`,
`setReadOnly` and `setTransactionIsolation`, each answer PostgreSQL 14's but the version and the default level. A Describe's
RowDescription names each plain column's table OID and attribute number (pg_catalog.pg_attribute's numbers), as
PostgreSQL's does: a table's column through a join, a derived table or a WITH, a view's the view's own; 0 for an expression,
an aggregate, a window function or a set operation's column (PostgreSQL's too), and in a simple Query's (PostgreSQL's names
one there: a difference). A base
table's SMALLINT, INTEGER, VARCHAR(n) and NUMERIC(p,s) columns go as int2, int4, varchar(n) and numeric(p,s) (an expression
over them as int8, text or numeric), and a prepared statement whose columns DDL has changed since its Describe is refused
at its Execute with 0A000, `cached plan must not change result type`, as PostgreSQL's. EXPLAIN goes through the extended
protocol too (its columns described unrun, its plan made at the Execute), and an unaliased call of current_database(),
current_schema(), version() or pg_get_expr() is named by its function, as PostgreSQL names it. Values are PostgreSQL 14's text and binary forms (held byte for byte to
a PostgreSQL 14 through libpq), with its CommandComplete tags, its SQLSTATEs and its transaction-block rule (an error aborts the block: 25P02 until
ROLLBACK). An error carries PostgreSQL's SQLSTATE for its condition, not its class alone: 23505 a duplicate key, 23503 a
foreign key, 23502 NOT NULL, 23514 CHECK, 42P01 a missing table, view or sequence, 42703 a missing column, 42883 an
unknown function ('function f does not exist', no longer a syntax error), 42704 a missing index, role, type or setting,
42P07 a name taken, 2BP01 RESTRICT's dependents, 42809 another kind's name, 22012, 22003, 22P02, 22008, 22007 and 22001
for values, 40001 a serialization conflict; each one PostgreSQL 14 gives for the same statement (48 measured), so a
driver's and a framework's exception classes are PostgreSQL's (psycopg's UniqueViolation, asyncpg's UniqueViolationError,
Spring's DuplicateKeyException). Three differences known: a comparison of two types (PostgreSQL's 42883, imagedb's 22000), a
table renamed under a view (PostgreSQL takes it; imagedb refuses, 2BP01), and a string literal for a number's column
(PostgreSQL reads '42' as its number; imagedb refuses it as 22P02: values are never reinterpreted). imagedb's own protocol carries the same SQLSTATE
in its ERROR beside the engine's code (every driver's error exposes it). READ ONLY blocks and the session's defaults (`BEGIN READ ONLY`,
`SET SESSION CHARACTERISTICS`: a write refused with 25006), and `SHOW` of a setting by either protocol (Parse
describes it: one text column). A client's startup settings are taken as their SETs would be (`TimeZone`,
`DateStyle`, `application_name`, `extra_float_digits`, `client_encoding`, libpq's `PGOPTIONS` and an `options` of `-c
NAME=VALUE` or `--NAME=VALUE`, applied before the startup's pairs as PostgreSQL does): each checked by the role's
privileges where its session opens, a refused one a FATAL before anything runs (a role that is not a superuser sets
what its SET may; another switch in `options` is refused). TimeZone, DateStyle, application_name and
default_transaction_read_only are reported by ParameterStatus at the login and before each ReadyForQuery after they
change (PostgreSQL 14's rule); the startup's own values come just after the login, before the first reply.
Over TCP (`--pg-tcp`) a client asks for TLS by an SSLRequest and gets TLS 1.3 alone, by the server directory's
certificate; a startup in plaintext is refused before any SASL (28000, as PostgreSQL's hostssl lines refuse one), and
bytes sent behind an SSLRequest are refused before its answer (08P01). SCRAM-SHA-256-PLUS (tls-server-end-point,
PostgreSQL 14's binding) is offered first: libpq (psql, psycopg), Npgsql and pgjdbc bind by default, asyncpg never;
`--pg-channel-binding require` offers PLUS alone. psql 14's verify-full needs the certificate's DNS name (libpq 14
matches no address in it: `host=NAME hostaddr=ADDR`). Held to PostgreSQL 14 by a raw client's 19 cases (each verdict,
code and words) and by psql, psycopg 3.2, asyncpg 0.30, Npgsql 8.0 and pgjdbc 42.7 over TLS against both. The logins are counted by
binding (`server.pg.logins_tls_plus`, `.logins_tls_unbound`, `.binding_refused`). A CancelRequest, in plaintext or inside TLS,
cancels the statement its session runs (pgjdbc's `setQueryTimeout`, libpq's `PQcancel` and `cancel_safe`, Npgsql's
`CommandTimeout`, asyncpg's timeouts: 57014); one that lands between statements cancels nothing, as PostgreSQL's. A
Bind's text for a TIMESTAMP, TIME or DATE may carry a numeric offset after the value, ignored as PostgreSQL's input
ignores it (pgjdbc's `setTimestamp`, `setTime` and `setDate` send the JVM's); a TIMESTAMPTZ applies its offset; the same
literal in SQL text is still refused. A Parse's declared parameter types come back as declared in ParameterDescription.
Not yet: COPY
FROM (COPY TO sends imagedb's CSV, not PostgreSQL's text format), npgsql's type loading (`pg_type`), SMALLINT and INTEGER results as int2 and int4 (they go as int8). A
session prepares at most 512 statements, and a role's session at most its prepared bytes (`--role-prepared-bytes`,
by default 64 MiB over `--role-conns`: about 45 statements at 32 connections), so a client caching server-prepared
statements (pgjdbc's `preparedStatementCacheQueries`, 256 by default) needs that cap raised or its cache lowered.

PostgreSQL's notices reach a PostgreSQL client (the v3 front end) as its NoticeResponse before the statement's
CommandComplete: `DROP TABLE IF EXISTS x` of a missing name sends `table "x" does not exist, skipping` (00000; views,
indexes, sequences, types and roles alike), a DROP ... CASCADE `drop cascades to view v` (several: `drop cascades to N
other objects` with a DETAIL line each), a TRUNCATE ... CASCADE `truncate cascades to table "c"` per table, a VACUUM or
ANALYZE of a view, a sequence or an index `skipping "v" --- cannot vacuum non-tables or special system tables` (a WARNING,
01000). At most 64 a statement. IMDBWIR1's clients and `imagedb sql` receive none (the protocol carries no notice frame,
and the shell prints the status alone); a statement that fails sends its error alone.

## Durability and recovery

- The writer keeps a **durable watermark** (`DURABLE`): the last commit whose
  fdatasync returned. It decides what the end of the log means. A short or
  zero-filled final frame is an append that never finished and is truncated
  at the next writable open. A complete final frame that fails its checksum
  at or below the watermark is damage to an acknowledged commit: every open
  refuses, with every byte kept. A log that ends before the watermark has
  lost acknowledged commits and is refused too.
- By default DURABLE is not fsynced per commit, so after an OS crash it can
  lag an acknowledged commit. A complete but damaged final frame **past** it
  is therefore either an append that never finished or an acknowledged commit
  damaged later, and nothing can tell which: every open refuses it (read-only
  too) and `imagedb recover` decides. Nothing is dropped automatically.
- `--durable-ack` (`sql`, `apply`; `imdb_open_opts.durable_ack`) syncs DURABLE
  before each commit returns (by fdatasync, once the handle has fsynced it at
  its open) and marks it strict. A damaged final frame past a strict watermark
  was never acknowledged, and the next writable open truncates it. It costs one
  more device flush per commit: two, the log's and DURABLE's, against a plain
  synced commit's one (counted in /proc/diskstats). If the DURABLE write fails,
  the commit returns an error (it reached the log but is not acknowledged) and
  the handle stops.
- `--group-commit` (imagedb-server): a commit of row ops alone defers its sync
  into a group, made durable by one fdatasync of the log and one of DURABLE with
  the commits beside it; every reply made after such a commit is held until its
  group is durable, so no client of the server sees a commit before it is. A
  read-only open of the directory (`dump`, `sql --read-only`) replays to the
  log's end and may read one between its write and its group's sync, as it may
  between any commit's write and its sync; `ship` and `backup` stop at DURABLE.
  DURABLE is strict from the start, as under `--durable-ack`. A group costs two device flushes,
  so it pays once more than two commits share a sync (measured here: 3.8 at
  four clients, 15.7 at sixteen) and costs a lone writer one flush more than a
  plain synced commit. Off by default; refused with `--nosync`.
- A read-only open beside a live writer (`dump`, `sql --read-only`) reads the log while it is
  written. A buffered read takes no lock against a write, so the last sector can read part way
  through an append: a damaged tail in the last segment is read again, up to three times 10 ms
  apart, until two reads agree, and only a tail that stays the same is refused. A writable open
  holds the directory's lock, so nothing writes beside it, and reads once.
- `imagedb recover <dir>` shows such damage. Restore the segment from a
  replica to keep the commits, or run
  `imagedb recover <dir> --discard-tail --save FILE` to drop them explicitly
  (their bytes go to FILE first; put FILE outside the data directory, since a
  stray file in `log/` stops the next open). If a dropped commit was an ERASE whose
  redaction had already run, only restoring it from a replica works: the log
  would hold redactions that nothing authorises. A replica that had already
  received the dropped commits now holds commits the primary does not: its
  next apply fails the chain check (it is detected, never silent), so rebuild
  that replica, or restore the primary from it instead.
- A writable open fdatasyncs whatever a crashed writer left past the
  watermark before treating it as committed, and removes a log rewrite's
  `.tmp` left by a crash (readers skip it). A failed fsync or fdatasync stops
  the handle (fail-stop): reopen, and the open decides from the disk.
- CHECKPOINT and COMPACT that committed but could not publish the lake return
  success with a warning and mark the handle failed: reopen; do not retry as
  if they had rolled back. A GC that cannot remove old lake objects only
  warns; it is retried at the next publication and at open.
- `--anchor FILE` (on another device or host) makes open, VERIFY and the auditor
  check the directory against the retained signed anchor; an older or conflicting
  history is refused, and `--accept-rollback` continues from it deliberately.
  The anchor is not fsynced per commit and can lag. An absent anchor at open
  provides no rollback evidence. An active writer stops if its anchor
  becomes unreadable or invalid. A writable open with `--anchor FILE` also
  holds a lock on `FILE.lock` for its lifetime: one writer per anchor on a
  host (a second one, or a promotion, is refused while it runs).
- Snapshot open authenticates the published manifest and replays the log
  tail. Older history (AS OF TIMESTAMP, SHOW LOG) is authenticated by its
  hash chain up to the signed snapshot commit. VERIFY and the auditor check
  the whole log.

## Format stability

The on-disk format is frozen as **format 1** (2026-11-15; `imagedb info` prints it): META 5, the log's version 3
in tagged segments, manifests of version 21, segments in imagedb's Parquet subset (imagedb.format "2"), the state
digest's algorithm 2. A later imagedb reads a format-1 database and, until a logged format step, writes format 1
into it byte for byte, so that every copy re-derives each publication exactly; a format step also raises META's
version and comes with an upgrade of format-1 copies.

This version refuses a later format's files by name ("written by a later imagedb"), never as damage, and writes
nothing into such a directory but a reader's lease in pins/: no repair (recover's cut, a watermark rewritten, a
lake made again) runs over them. A log frame stamped with a later version is called a later imagedb's only under
a valid signature; otherwise its signature is what fails. The formats before format 1 (digest_alg 1, untagged log
segments, earlier logs, manifests and segments) are refused by name too.

## Replication and auditing

```sh
build/imagedb init-replica /data/r /data/p
build/imagedb ship /data/p | build/imagedb apply /data/r      # or --follow, over ssh
build/imagedb-audit count /data/r txns user_id=42    # COUNT(*) and SUM of the value columns, from files only
build/imagedb-audit verify /data/r
```

The auditor's FLOAT64 sums are exact, like the engine's, by a different method
(Shewchuk partials in extended precision against the engine's integer
superaccumulator). The two agree bit for bit, out-of-range results included.

- Commits are signed with Ed25519. Only the primary holds `signing.key`;
  replicas pin the public key from META and cannot forge commits. The stream
  reader authenticates each frame's signed descriptor before decoding it.
  Replay and VERIFY check signatures in batches of 64 (about 4.8x fewer cycles
  per signature; a failed batch is rechecked one by one, so rejections are exact).
- The state digest's algorithm is digest_alg 2 (elements by ChaCha20, the digest a tree of SHA-256, see
  design.md §4), the one format 1 keeps: digest_alg 1 (MGF1-SHA256, the default until 2026-10-26) was dropped
  before the freeze, and a META, commit, identity or backup naming it is refused by name. META and every commit
  name the algorithm, a replica takes its primary's, and a commit naming another is refused everywhere.
  `imagedb info` prints it.
- `ship` sends nothing past the primary's durable watermark. With normal sync,
  those frames have passed fdatasync. Under `--nosync` the watermark does not
  wait for the disk, so a replica can hold commits the primary loses in a crash.
- A replica appends a commit to its log before publishing its lake objects,
  LAKE_HEAD or GC.
- A stream can carry rows whose payload was erased, ahead of the ERASE that
  authorises it. If the stream stops in between, apply returns
  `IMDB_ERR_AUTH`, keeps what it applied, publishes no lake and refuses reads
  until the next apply resumes from the replica's commit.
- Read-only handles cannot apply streams. C callers must call
  `imdb_check_history` before snapshot lookups or scans.
- `follow` keeps a replica applying and acknowledging, signed with the
  replica's own key; the primary allowlists it once:

  ```sh
  build/imagedb replica-add /data/p r1 "$(build/imagedb replica-key /data/r)"
  build/imagedb follow /data/r -- ssh p imagedb ship /data/p --follow --acks --after {after}
  build/imagedb sql /data/p -c "SET sync_replicas = 1;" -c "INSERT ..."   # waits; the status says the outcome
  build/imagedb sql /data/p -c "SHOW REPLICAS;" -c "SHOW ERASURE;"
  ```

  An acknowledgement says the replica holds the commit durably and through
  which commit its ERASE cleanup is complete. It is signed over the shipping
  session's random challenge, so one from another session never counts. A
  replica with another history is recorded and refused. A synchronous commit
  reports its outcome in the statement's status and in `SHOW REPLICATION`:
  confirmed by k replicas, or unknown after `sync_timeout_ms` (default 10 s,
  with a warning; the commit stands, it is durable here). Query a following
  replica with `imagedb sql /data/r --read-only`.
- A following replica knows when its primary went quiet. `ship --follow --acks`
  sends a keep-alive when it has had nothing to send for a second
  (`--keepalive MS`): the primary's durable commit and head, under the session's
  challenge. The replica records when it last heard any record and the commit its
  primary last named (`SHOW STATS`: `replication.last_heard_ms`,
  `replication.primary_seq`). `follow` drops a connection that says nothing for
  10 s once its session began (`--silent-after MS`) and makes it again: a
  half-open connection, or a stopped shipper, never leaves it waiting for ever.
  `imagedb health /data/r --stats FILE` exits 1, stale, when the replica has not
  heard its primary for 10 s (`--silent-after MS`), the export's own age counted.
  A keep-alive says the primary's host and shipper are there, not that a writer
  runs: watch the writer through its own export. A keep-alive is advisory, as the
  acknowledgements are: nothing is promoted or applied on its word.
- Acknowledgements are statements about the past: `SHOW REPLICAS` and `SHOW
  ERASURE` give each one's age. A replica restored from an older copy keeps its
  key but has lost acknowledged commits: re-enrol it with
  `imagedb replica-key /data/r --new` and `replica-add ... --replace`. If you
  do not, its next acknowledgement goes back and the primary refuses it ("went
  back") until you do. `SHOW ERASURE` keeps the completion states apart: this
  database, each replica's last report, backups and copies (not tracked), and
  freed disk blocks (not guaranteed).
- Writer keys rotate and replicas get promoted through logged commits that every
  verifier follows:

  ```sh
  build/imagedb rotate-key /data/p                          # a new key, signed in by the old one
  build/imagedb root-key /offline/root.key                  # once, at setup; prints its public key
  build/imagedb init /data/p --root <that key>              # promotions need the root key in META
  build/imagedb promote /data/r --root-key /offline/root.key --anchor /shared/p.anchor
  build/imagedb promote /data/r --root-key /offline/root.key --old-writer-stopped  # no anchor
  ```

  A follower of the promoted writer refuses the old key from then on. With
  `--anchor`, promotion takes the anchor's writer lock, so it is refused while
  the old writer runs on that host; it refuses an anchor that shows another
  promotion, and old-writer commits past its cut unless `--abandon` drops them;
  it then publishes the new epoch to the anchor, and the old directory no longer
  opens with it. Without an anchor, `--old-writer-stopped` is your word, and
  nothing checks it. The root key's ledger (`root.key.ledger`, keep it with the
  key) locks and durably reserves each epoch once. Even an identical retry is
  refused: a restored copy has the same replica identity but could generate a
  different writer key. After an interrupted attempt, establish that no copy
  completed the promotion, stop all promoters, then remove the unused reservation
  by hand. Never replace or unlink a live ledger. The
  lock is per host: across hosts sharing an anchor, an old writer still running
  elsewhere is stopped at its next commit that reads the new epoch, but the
  window is not closed. **Stop and fence off the old writer before promoting**;
  this implementation does not provide exclusive failover across hosts.
- A copy that diverged (the old writer after a promotion, with commits the
  promoted replica never had; a replica that applied them) is put back on its
  primary's history by `rewind`, never automatically:

  ```sh
  build/imagedb rewind /data/old-p --save /safe/old-p.frames --demote -- \
      ssh r imagedb ship /data/r --hashes --after {after}
  build/imagedb replica-add /data/r old-p "$(build/imagedb replica-key /data/old-p)"
  build/imagedb follow /data/old-p -- ssh r imagedb ship /data/r --follow --acks --after {after}
  ```

  It compares the commits' hashes with the primary's (`ship --hashes`: no row
  leaves it) to find the fork, the last commit both hold. It writes every commit
  past the fork to FILE (made new, synced with its directory before anything is
  cut: a stream `imagedb apply` takes on a copy at the fork, to reconcile what
  those commits held), then cuts the log back to the fork. A lake published past
  it is rebuilt from the log. The copy gets a new replica key (it lost commits it
  may have acknowledged), so enrol it again. `--demote` turns an old primary into
  a replica, its signing key kept aside as `signing.key.demoted`. It is refused,
  the copy untouched, when there is nothing to rewind, when an ERASE or a RETIRE
  comes past the fork (seed it again), and when its log is cut below the fork.
  It starts at most 1,000,000 commits below the copy's last; `--from N` goes
  further. Stop the copy's writer, follower and readers first.

## Backup and restore

```sh
build/imagedb backup-key /safe/backup.key            # once: 32 random bytes (0400); prints the key's id
build/imagedb backup /data/p --key /safe/backup.key --out /backups/p-20261101.bak
build/imagedb backup /data/p --key /safe/backup.key --out /backups/p-1.bak --after /backups/p-20261101.bak
build/imagedb backup /data/p --key /safe/backup.key --out /backups/p-2.bak --after /backups/p-1.bak
build/imagedb backup-verify --key /safe/backup.key --scratch /tmp/check /backups/p-20261101.bak
build/imagedb restore /data/p2 --key /safe/backup.key /backups/p-20261101.bak /backups/p-1.bak /backups/p-2.bak
build/imagedb restore /data/p3 --key /safe/backup.key --until-time '2026-11-04 12:00:00' \
    /backups/p-20261101.bak /backups/p-1.bak /backups/p-2.bak       # the full one first, then in order
build/imagedb promote /data/p2 --root-key /offline/root.key --old-writer-stopped   # to write to the copy
```

- A backup runs beside the database, from its files: the last published snapshot (the manifest and lake objects of
  the last CHECKPOINT, with that commit's signed header and the writer keys up to it, as a new replica is seeded) and
  every commit after it that is durable when the backup ends. A database that never published a snapshot is backed
  up as its log from commit 1.
- The file is sealed with XChaCha20-Poly1305 under the key, in chunks of 1 MiB whose place in the file is bound into
  each tag: a damaged, moved, missing or added chunk is refused, and a file that ends before its summary is
  incomplete, never a shorter backup. Without the key a backup cannot be read or restored: keep the key apart from
  the backups (and the root key apart from both).
- It is written as FILE.tmp, synced, then renamed: a crash leaves FILE.tmp (remove it before the next backup), never
  a partial FILE. When the database publishes and retires its log under a running backup, the backup starts again
  from the newer snapshot (three attempts).
- `--after PREV` makes an incremental backup: the commits after PREV's last, checked to continue PREV's history
  (the source's next commit must name PREV's last as the one before it). Refused: nothing new since PREV (no file
  is written), a PREV of another database, and a source whose log no longer holds the commits after PREV (RETIRE cut
  it): take a full backup then, and take fulls at least as often as RETIRE runs. A restore takes a full backup and
  then its incrementals in order; a gap or another history is refused before anything is written.
- `backup-verify` is a test restore: the backup restored into a new directory under `--scratch`, VERIFY run on it,
  the directory removed. Run it after each backup: `backup` checks its own seal and frames, but only a restore reads
  the snapshot's seed.
- `restore` reads every file whole first (a damaged one is refused before anything is written), then applies the
  backup as a replica applies a stream, every commit's signature, chain and digest checked, into DEST.tmp, makes it
  durable and renames it to DEST. A restore that fails removes DEST.tmp; a crash leaves it: remove it and restore
  again.
- `--until N` restores through commit N, `--until-time 'YYYY-MM-DD HH:MM:SS[.ffffff]'` (UTC) through the last
  commit made at or before it: the apply stops before the next commit, as at a stream's end (the copy's state
  checked), and the copy is the database as it was there (its head is that commit's hash). A point the backups do
  not hold (before the full backup's snapshot, past the last commit, before the first commit's time) is refused
  before anything is written. A point where the copy would hold a payload that an ERASE after it redacted (an
  incremental made after the erasure, holding a row, or a role's name or verifier, made between the full backup and
  that ERASE) is refused when the apply reaches it, leaving no destination: such a copy could never be served. End
  at or past the erasure, or restore from backups made before it (their debt: --reerase, --accept-erased).
- **The copy** is a replica seeded at the snapshot's commit S, holding the database as it was at the backup's last
  commit (the same view token). Its history starts at S: VERIFY and the auditor start there, and `AS OF` an earlier
  commit is refused on it ("commit N is in no log segment"), where the source, which holds its whole log, answers.
- **No secret is in a backup**: the writer key stays with the primary. The copy becomes writable by promotion with
  the offline root key (a new signed epoch; the root key's ledger lets each epoch be taken once, so two restores
  cannot both become writers). A database made without `init --root` restores to a copy that stays read-only.
  Not in a backup: `replicas/` (enrol replicas again with `replica-add`), the anchor (give the copy a new one), pins.
- What is lost when the database is: the commits after the last backup's last commit, so the RPO is the interval
  between backups (incrementals make that interval short and cheap: each holds only the commits since the one
  before), or a replica's lag with `follow` (none with `SET sync_replicas`). A restore's time (the RTO) follows
  the snapshot's size and the commits after it, not the history: a database of 373,510 commits (200,000 live rows,
  380 MB) restored in 20 s from its snapshot and the 13,509 commits after it, against 151 s to replay its whole log
  (a USB SSD, 2026-11-01; its backup took 3.4 s); one of 10^6 rows of ~420 bytes (949 MB on disk) backed up in 5.6 s
  to a 492 MB file and restored in 15.5 s, opening in 6.2 s more, with the source's view token (the internal SSD,
  2026-11-04).
- An ERASE after a backup does not reach the backup (a backup is the past, sealed): it holds what the erasure
  removed until the file is destroyed or its key is (every backup sealed under a key becomes unreadable with
  it). The **catalogue** is how that debt is kept in sight, and the production default:

  ```sh
  build/imagedb backup /data/p --key /safe/backup.key --out /backups/p-1.bak --expires 30 --catalogue /backups/catalogue
  build/imagedb backups /backups/catalogue --debt /data/p      # expired backups, each erasure's debt; exit 1 if any
  build/imagedb backups /backups/catalogue --forget /backups/p-1.bak   # after destroying it
  build/imagedb restore /data/p2 --key /safe/backup.key --catalogue /backups/catalogue --reerase /data/p \
      /backups/p-1.bak
  ```

  `--expires DAYS` is sealed in the backup (its prologue is part of every chunk's tag). The catalogue, an
  append-only file at your path, lists each catalogued backup (its commits, when it was made and expires) and the
  erasures in the database's log (each ERASE's commit, never its subject), noted at each catalogued backup and by
  `backups --debt DIR`. `backups` lists the expired backups and, for each erasure, the listed backups made before
  it: they hold what it removed. A restore with `--catalogue` (or `--reerase PRIMARY`, which reads the
  primary's log itself) refuses a copy that would end before an erasure, unless `--reerase PRIMARY` (the copy
  then applies the primary's commits through the last such erasure, so it holds none of what they removed) or
  `--accept-erased` (it keeps the data, recorded in the copy's ERASE_DEBT, which `info` and `health` report
  until the copy applies those erasures). Without either source the restore says the debt is unknown.
  `SHOW ERASURE` counts backups among the copies it does not track.

## Erasure

DELETE keeps history. COMPACT ... PURGE removes old payloads from the lake but
keeps tombstones and the log. ERASE removes the targeted payloads from every
file imagedb manages (log, lake objects) and from its memory (buffers grow by
copy-and-wipe, never `realloc`; doomed transactions drop their writes), and a
replica applies the same ERASE. It reports cleanup as pending until the log
rewrite, the lake publication and the GC have all finished. It cannot reach
backups, exported results, disconnected replicas, freed device blocks or what
a client holds.

`ERASE ROLE r` does the same for a role's names and verifiers (Roles and grants, under Supported scope): the live role
r's earlier ones, and every dropped role whose last name was r whole, which then leaves the catalog (its id is never
given again). A name no role holds is an error (a renamed role goes by its current name); one with nothing left
commits nothing. A backup made before it owes it, as any ERASE (the catalogue's erasure debt).

## Monitoring

`SHOW STATS` gives what a copy has done since its open, one `name value` row each,
always the same rows: statements by class (read, write, transaction, ddl,
physical, show, other) with their p50, p99 and largest latency in
microseconds; failures by kind (conflict, limit, cancelled, other); commits
and their latency (a replica's applied commits apart: `commits.applied`),
rollbacks (`rollbacks.serializable`: the commits the SERIALIZABLE check refused), the statements a privilege gate
refused (`privilege.refused.read` and `.write` by the read and write gates, `.kind` every other: a statement's kind, a
SET past a cap, the sequence functions, SHOW GRANTS FOR another; each also an event "privilege" in the event log
with the role's id, the gate, the relation's id and the statement's shape, at most four a second a role, the rest
counted in `privilege.events_dropped`), the log's bytes; the segment cache's hits and
loads; each CHECKPOINT, COMPACT, EXPIRE, RETIRE and eviction's count and time;
the open's time and the commits it replayed; the open transactions and the
oldest's age; the bytes on disk of the log and the lake; the running
statement and how long it has run. Syncs (`process.syncs.*`) are the process's,
every database it opened. A statement's latency runs from the end of its parse to
its own end: the parse is not in it, swapping its session's transaction in is.
Latencies are read from buckets four to an octave:
a quantile is at most a quarter above the true one. Under imagedb-server, `SHOW STATS` and the `--stats` export also
carry the server's own rows after the engine's, `server.*`: connections (accepted, live, and ended by cause:
`server.connections.ended.left`, `.send`, `.kill`, `.idle`, `.startup` (a PostgreSQL client's startup setting refused), `.cancel` (a CancelRequest's) and the rest), logins (ok, refused, a role's refused by its
caps, by binding type), requests, statements, cancels and KILLs, the queues' and replies' bounds (`server.replies.*`,
`server.queue.*`), spilled results (`server.results.*`), COPY (`server.copy.*`), group commit (`server.group.syncs`,
`.held_replies`, `.failed`), the spools' bytes, and the disk
headroom's refusals (with `--disk-headroom`, the free bytes and whether each directory is below it).
`SHOW TRANSACTIONS` lists
every open transaction: its state (active, parked, doomed, begun), isolation,
age, time since its last statement, writes and locks.

`--stats FILE` (on `sql`, `apply` and `follow`) has the copy write the same rows
to FILE, outside the data directory, with its pid, time, commit and whether its
handle failed, at most once a second (a replica's apply too) and at its close,
and at once when its handle fails: rewritten in place,
never synced, a CRC on its last line; a FILE that is not an export is left as
it is (the copy keeps no export and says why). `imagedb stats FILE` prints it with its
age. `imagedb health DIR [--stats FILE] [--max-statement-s N] [--silent-after MS]`
checks the
directory without opening it (META, DURABLE, no replica incident recorded) and
the export: exit 0 healthy, 1 a statement running past N seconds (60), a
following replica that has not heard its primary for MS (10000: stale) or an
unreadable export or a directory of a format this version does not read (a later imagedb's, or one before
format 1), 2 the handle failed (reopen it), 3 the directory damaged or
a replica incident recorded. An idle copy writes no export until its next
statement: an old export with nothing running is idle, not hung.

`--events FILE` (on `sql`, `apply` and `follow`) appends one JSON object a line
to FILE, outside the data directory, each with `time_us` (the wall clock) and
`ev`: the open and its end (its time, the snapshot's commit, the commits
replayed) with its progress at most once a second; each CHECKPOINT, COMPACT,
EXPIRE, RETIRE and eviction with its time; each warning; the handle's failure,
once, with its reason; slow statements; the close. Lines are appended whole and
never synced: the log is advisory (a failed append is counted in
`events.errors`, never an error; a crash can tear the last line, and the next
open appends after it: a reader skips a line that does not parse). Past 64 MiB,
FILE becomes FILE.1 (an older FILE.1 replaced, never a file that is not an event log) and a new FILE begins.
A FILE that is not an event log is left as it is (the copy keeps no log and
says why). Give each process its own FILE. `SET slow_statement_ms = N` logs
each of the session's statements that runs N milliseconds or more: its class,
time, access path, rows tested, outcome and shape, the statement with every
literal (number, string, TRUE, FALSE) a `?` and its comments dropped, so no
value reaches the log, cut at 1 KiB. An open that passes two seconds prints
its progress on stderr: the lake's segments loaded, the commits replayed.

## Options and settings

Every command-line option, session setting and environment variable, in one
place; the sections above say more. `make lint` checks that each one the code
reads is listed here.

A session setting (`SET name = value`) is transactional as PostgreSQL's: one made inside a block is undone by its ROLLBACK
(or a ROLLBACK TO a savepoint made before it) and kept by its COMMIT; `SET LOCAL name = value` lasts until the block ends
(outside a block it is a WARNING and changes nothing); `SET SESSION name = value` is the plain SET.
`RESET name`, `RESET ALL` and `SET name TO DEFAULT` put a setting back to its value at the session's start (a
PostgreSQL-protocol client's startup settings included), and `DISCARD ALL` (what pgbouncer sends when it releases a
connection; refused inside a block) resets every setting, deallocates every prepared statement and forgets `currval`;
`DISCARD PLANS`, `SEQUENCES` and `TEMP` are taken too.

Command-line options (`imagedb` with no arguments prints the commands):

| Option | Commands | What it does | Default |
|---|---|---|---|
| `-c SQL` | sql | runs SQL; repeatable | |
| `-f FILE` | sql | runs a script, each statement as it is read, any size | |
| `--csv` | sql | prints results as CSV | a table |
| `--cross-check` | sql | `SET cross_check = on` for the session | off |
| `--nosync` | sql | commits are not fdatasynced until a clean close | synced |
| `--lake-sync` | sql | a CHECKPOINT after every change (priced) | off |
| `--iceberg` | sql, apply, follow, imagedb-server | F5c: write the Iceberg v3 layer per copy (`iceberg/<table id>/metadata/`) after every publish, so Iceberg readers (DuckDB's iceberg extension is the tested one) see each table's current rows and the generation kept beside them; derived, never shipped, a failure only a warning; a publication writes only the changed tables' layers (Supported scope) | off |
| `--durable-ack` | sql, apply | DURABLE synced before each commit returns (fdatasync after the open's fsync) | off |
| `--read-only` | sql | opens without writing anything (a replica's reads) | writable |
| `--anchor FILE` | sql, verify, promote, imagedb-server | an external anchor: a log rolled back behind it is refused | none |
| `--accept-rollback` | sql | continues from a log behind the anchor, rewriting it | off |
| `--mem-limit BYTES` | sql, apply, follow, imagedb-server | the memory budget (K, M or G); imagedb-server: a role that is not a superuser logs in only with one | none |
| `--mem-window SECONDS\|none` | sql, apply, follow | versions ended within it stay in memory | 600 |
| `--seg-cache BYTES\|all` | sql, apply, follow, imagedb-server | the lake's segment images kept in memory (a segment whose image is larger is read whole again by every operation that reads it: CHECKPOINT and the open warn) | 256 MB |
| `--stats FILE` | sql, apply, follow | writes the stats export (Monitoring) | none |
| `--stats FILE` | health | reads that export too | the directory only |
| `--events FILE` | sql, apply, follow | the event log (Monitoring) | none |
| `--zoneinfo DIR` | sql | the IANA zone files SET TIME ZONE, AT TIME ZONE and TIMESTAMPTZ literals name (Time zones) | `/usr/share/zoneinfo` |
| `--root KEY` | init | a root key that may certify a promotion | none |
| `--identity FILE` | init-replica | a replica from a primary's identity file | |
| `--after N` | ship | the commits after N | 0 |
| `--batch N` | dump | each table's `COPY ... FROM STDIN (FORMAT csv, BATCH N)`: rows a restore commits at once | 10000 |
| `--role-passwords` | dump | each role's SCRAM-SHA-256 verifier in its `CREATE ROLE` (an offline-guessing target: keep such a dump as a secret); without it the roles come without passwords | off |
| `--after PREV` | backup | an incremental backup after backup PREV | a full one |
| `--follow` | ship | keeps shipping new commits | stops at the end |
| `--acks` | ship | reads the replica's acknowledgements on stdin | off |
| `--keepalive MS` | ship | with `--follow --acks`: a keep-alive once nothing was sent for MS (0: none) | 1000 |
| `--silent-after MS` | follow | a connection silent this long past its session is dropped and made again (0: never) | 10000 |
| `--new` | replica-key | a new replica key: a new incarnation | the existing key |
| `--replace` | replica-add | gives an allowlisted replica a new key | refused |
| `--max-statement-s N` | health | a statement running longer is unhealthy (exit 1) | 60 |
| `--silent-after MS` | health | a following replica that has not heard its primary this long is stale (exit 1; 0: never) | 10000 |
| `--discard-tail` | recover | cuts the damaged end of the log | inspect only |
| `--format 2` | upgrade | the step to format 2 (docs/format-2-step.md): a FORMAT_STEP committed, then META 6; a format-1 imagedb no longer opens the copy (tests only until the step is finished: IMDB_FORMAT2_TESTS=1) | none |
| `--save FILE` | recover | the cut bytes, saved first | |
| `--save FILE` | rewind | the commits past the fork, saved first (required; never written over) | |
| `--demote` | rewind | an old primary becomes a replica of the history it is rewound onto | refused for a primary |
| `--from N` | rewind | the comparison starts at commit N | 1,000,000 below the copy's last, or its lowest point |
| `--hashes` | ship | only each commit's hash after N, for `rewind` | the commits |
| `--key FILE` | backup, backup-verify, restore | the backup key | |
| `--out FILE` | backup | the backup's file | |
| `--scratch DIR` | backup-verify | where the test restore runs | |
| `--until N` | restore | through commit N | the last |
| `--until-time TS` | restore | through the last commit at or before TS | the last |
| `--expires DAYS` | backup | sealed in the backup: it expires DAYS after it began (1 to 36500) | never |
| `--catalogue FILE` | backup, restore | backup: list it there once durable, with the erasures its database logged; restore: refuse a copy ending before an erasure it lists | none |
| `--reerase DIR` | restore | past the erasures: DIR's commits applied through the last erasure after the copy's end | refused |
| `--accept-erased` | restore | keep what the erasures removed, recorded in the copy's ERASE_DEBT | refused |
| `--debt DIR` | backups | first list the erasures in DIR's log past the catalogue's | |
| `--forget FILE` | backups | FILE was destroyed: listed no longer, owing nothing | |
| `--root-key FILE` | promote | the root key certifying the promotion | |
| `--abandon` | promote | with `--anchor`: drops old-writer commits past its cut | refused |
| `--old-writer-stopped` | promote | without an anchor: your word that the old writer is stopped | |
| `--socket PATH` | imagedb-server, imagedb-client | the server's Unix-domain socket (made 0600; its directory is yours to keep 0700) | required (the server) |
| `--server-dir SDIR` | imagedb-server | the server's directory: its secret (made once, 0600), `tls/` (`cert`) and `spool/` | required |
| `--tcp ADDR:PORT` | imagedb-server | TLS 1.3 on TCP beside the socket (`[::1]:5544` for IPv6; port 0: any, printed) | none |
| `--pg-socket-dir DIR` | imagedb-server | PostgreSQL's protocol 3.0 on a Unix socket DIR/.s.PGSQL.PORT, the name libpq looks for (`psql "host=DIR port=PORT user=ROLE"`): SCRAM-SHA-256, the simple and extended query protocols (no TLS on the socket; no COPY FROM yet) | none |
| `--pg-port N` | imagedb-server | the port in the v3 socket's name (no TCP: libpq's naming) | 5432 |
| `--pg-tcp ADDR:PORT` | imagedb-server | PostgreSQL's protocol on TCP: an SSLRequest answered S, then TLS 1.3 by the server directory's certificate (`imagedb-server cert`); a plaintext startup refused (28000); SCRAM-SHA-256-PLUS (tls-server-end-point) offered before SCRAM-SHA-256 (`psql "host=NAME port=PORT sslmode=verify-full sslrootcert=SDIR/tls/ca.crt"`) | none |
| `--pg-channel-binding prefer\|require` | imagedb-server | `--pg-tcp`'s logins: SCRAM-SHA-256-PLUS offered and plain SCRAM-SHA-256 taken too, or PLUS alone (a client that cannot bind, asyncpg, refused); require needs `--pg-tcp` | prefer |
| `--max-conns N` | imagedb-server | connections at once; one past it is closed unread. Each may hold 8 file descriptors (its socket, a wake pipe, up to 4 reply spools and a COPY's), and with a PostgreSQL listener (`--pg-socket-dir` or `--pg-tcp`) and a spool directory 12 (a v3 connection's portals hold up to 4 spool files more), so the server needs about 8 N + 448 of them (12 N + 448 with a PostgreSQL listener): it raises its soft `RLIMIT_NOFILE` to the hard limit, and refuses to start when the hard limit is lower (the default 256 needs 2,496, or 3,520 with a PostgreSQL listener: a unit's `LimitNOFILE=`) | 256 |
| `--spool-dir DIR` | imagedb-server | where COPY's spool files go (0700; unnamed files) | SDIR/spool |
| `--copy-spool BYTES` | imagedb-server | every spool's bytes at once (K, M or G), each file by its size until freed: COPY FROM's data, COPY TO's rings, the results spooled past their connection's room and a PostgreSQL client's portals held between their Executes past 16 MiB or the reply budget; a COPY FROM's data past it fails at once, a read's result or portal past it fails by name, a write's never | 4G |
| `--copy-ring BYTES` | imagedb-server | a COPY TO's output held before its client takes it | 256M |
| `--copy-wait MS` | imagedb-server | the engine's waits for a slow COPY TO reader, in all for one statement | 60000 |
| `--copy-idle MS` | imagedb-server | a COPY's data arriving at none this long ends its connection | 30000 |
| `--channel-binding exporter\|any` | imagedb-server | a TCP login's channel binding: the TLS exporter alone (RFC 9266), or tls-server-end-point too (RFC 5929, PostgreSQL's: for drivers whose platform TLS lacks the exporter; a relay holding the server's key passes it; the certificate must be signed with SHA-256; such logins and refused types are said in the event log) | exporter |
| `--role-statement-timeout MS` | imagedb-server | a statement of a role that is not a superuser runs at most this long; the role may SET a lower `statement_timeout`, never none or a higher one (0: none) | 60000 |
| `--role-transaction-timeout MS` | imagedb-server | a transaction of such a role at most this old (`transaction_timeout`, held as above; 0: none) | 600000 |
| `--role-idle-in-transaction MS` | imagedb-server | such a role's transaction idle at most this long (`idle_in_transaction_timeout`, held as above; 0: none) | 60000 |
| `--role-idle-session MS` | imagedb-server | a role's session with nothing to do (no request queued or running, no reply waiting, no COPY data due; a PING not counted) this long is ended: an ERROR naming the option, then the close, its transaction rolled back (0: none; else at least 1000; a superuser's exempt) | 0 |
| `--role-slow-statement-ms MS` | imagedb-server | a role's sessions' `slow_statement_ms`: their statements past it are events in the log (`--events`); a role cannot SET it (0: none) | 0 |
| `--role-row-limit N` | imagedb-server | the rows a statement of such a role may test (`statement_row_limit`, held as above; 0: none) | none |
| `--role-prepared-bytes BYTES` | imagedb-server | a session of such a role holds at most this in prepared statements | 64M / `--role-conns` (2M), at least 64K |
| `--role-conns N` | imagedb-server | one such role's connections at once; a login past it is answered, then refused (0: none) | 32 |
| `--superuser-reserve N` | imagedb-server | the last N connection slots are a superuser's alone (0: none) | 4 |
| `--role-queue-bytes BYTES` | imagedb-server | one such role's queued requests, past which its connections are not read (0: none) | 64M |
| `--role-reply-bytes BYTES` | imagedb-server | one such role's replies not yet sent (in memory, and results spooled past their room), past which none of its statements starts (0: none) | 64M |
| `--role-copy-spool BYTES` | imagedb-server | one role's spooled bytes at once: its COPY FROM spools, COPY TO rings, the results spooled past their connection's room and its portals' spools (0: none; a superuser's exempt) | a quarter of `--copy-spool` |
| `--disk-headroom BYTES` | imagedb-server | the free bytes kept on the database's file systems (its directory, `log/`, `objects/`: the least) and the spool directory's: below it on the database's a role's row writes (INSERT, UPDATE, DELETE, COPY FROM) are refused at their start, a superuser's statements run; on the spool's every upload and result past its connection's room is refused (a write's reply kept in memory), a superuser's COPY TO streaming through its ring, grown no further; reads run; each crossing a line on stderr and a `disk_headroom` event (0: none); see "A filling disk" | 1 GiB (the API: none) |
| `--group-commit` | imagedb-server | a commit of row ops alone defers its sync into a group, made durable by one fdatasync with the commits beside it (at idle, a 2 ms age, 256 commits or 4 MiB, or the next synced commit); every reply made after such a commit held until its group is durable, so no client of the server sees a commit before it is (a read-only open of the directory may: it replays to the log's end); DURABLE strict from the start and synced with each group (as `--durable-ack`'s); refused with `--nosync` | off |
| `--preauth-max N` | imagedb-server | connections authenticating at once on each listener; the rest wait in the listen queue | 32 |
| `--preauth-timeout MS` | imagedb-server | a whole authentication exchange (TLS's handshake included) | 10000 |
| `--preauth-per-addr N` | imagedb-server | TCP connections authenticating at once from one address (twice it may wait) | 8 |
| `--socket-reserve N` | imagedb-server | connections TCP leaves to the Unix socket (at most half `--max-conns`) | 16 |
| `--slice-ms MS` | imagedb-server | a session in a transaction runs on this long while others wait | 10 |
| `--queue-max N` | imagedb-server | a connection's requests queued before its socket is read again | 64 |
| `--send-timeout MS` | imagedb-server | a connection that takes fewer than 1 KiB of its waiting replies (or all of them) in this long is dropped | 30000 |
| `--conn-cap BYTES` | imagedb-server | a connection's replies held in memory unsent: past it a result's frames go to the spool, and (with its spooled ones) its next statement waits | 32M |
| `--reply-budget BYTES` | imagedb-server | every connection's unsent replies in memory: never past it (but a chunk a connection, and the frame one draining a spool reads), and past it only a connection (a role) with none in memory starts a statement | 256M |
| `--name NAME` | imagedb-server cert | another name in the certificate's subjectAltName (localhost, 127.0.0.1, ::1 always); repeatable | |
| `--renew` | imagedb-server cert | the same key signed again by the same CA (the pin kept) | |
| `--host HOST`, `--port PORT` | imagedb-client | TCP with TLS 1.3 | |
| `--ca FILE` | imagedb-client | the CA's certificate (`tls/ca.crt`): the server's names checked | one of the two |
| `--pin HEX` | imagedb-client | the server key's SPKI SHA-256, as `cert` printed it | one of the two |
| `--user NAME` | imagedb-client | the role to log in as | required |
| `--identity` | imagedb-client | each read point's line, as `SET identity = on` prints it in `imagedb sql` | off |
| `--zoneinfo DIR` | imagedb-client | the zone files a session's zone is shown by | `/usr/share/zoneinfo` |
| `-c SQL`, `-f FILE`, `--csv` | imagedb-client | as in `imagedb sql` | |

Session settings (`SET name = value`; each session's own, from the next
statement):

| Setting | Values | Default | What it does |
|---|---|---|---|
| `cross_check` | on, off | off | runs each read along a second path too and fails on any difference |
| `access_path` | auto, index, scan, store, ordered | auto | forces a table's read path (EXPLAIN shows it) |
| `join_plan` | auto, hash, index | auto | forces a join's plan |
| `identity` | on, off | off | a read's result also names the database, its head, digest and manifest |
| `min_commit` | a commit number | 0 (none) | a read on a copy not yet at that commit is refused |
| `statement_timeout` | 0 to 86,400,000 ms | 0 (none) | cancels a statement that runs longer |
| `transaction_timeout` | 0 to 86,400,000 ms | 0 (none) | a transaction older than it can only roll back (from the next BEGIN) |
| `idle_in_transaction_timeout` | 0 to 86,400,000 ms | 0 (none) | a transaction idle that long can only roll back (from the next BEGIN) |
| `default_transaction_isolation` | serializable, snapshot (or 'repeatable read'), 'read committed' (or 'read uncommitted') | snapshot | a BEGIN's level when it names none |
| `default_transaction_read_only` | on, off | off | a BEGIN's access mode when it names none, and every autocommit statement's (READ ONLY: below) |
| `max_index_keys` | read only: 8 | 8 | SHOW and pg_settings give the most columns a key or an index may hold (PostgreSQL's preset option, 32 there; pgjdbc reads it); SET and RESET refuse it |
| `statement_memory` | 0, or 1 MiB to 16 GiB | 0: a quarter of the budget, or 1 GiB | a statement's hard memory limit for what it reads (a write's too) |
| `statement_row_limit` | 0 to 2^62 rows | 0 (none) | the rows a statement may test |
| `slow_statement_ms` | 0 to 86,400,000 ms | 0 (none) | statements at least that long go to the event log |
| `sync_replicas` | 0 to 64 | 0 | a commit waits for that many replicas' acknowledgements (a primary's) |
| `sync_timeout_ms` | 1 to 3,600,000 ms | 10,000 | how long a commit waits for them |
| `timezone` | a zone's name as a string, DEFAULT or LOCAL (`SET TIME ZONE 'Europe/London'`), or a POSIX offset (`'GMT-05:00'`: five hours east) | UTC, never the process's TZ | the zone TIMESTAMPTZ values show in and literals without an offset are read in (Time zones) |
| `application_name` | a string (PostgreSQL's rule: each byte outside printable ASCII a `?`, cut at 63 bytes; not DEFAULT) | '' (the front end: the client's startup) | the client's name, for SHOW and a PostgreSQL client's ParameterStatus |
| `extra_float_digits` | 1 to 3 | 1 | PostgreSQL's float text setting: a FLOAT64's text always reads back (the front end writes PostgreSQL 14's at 1 to 3, the shortest; the engine's own, the fewest of 15 to 17 digits); 0 and below, which round it, refused |
| `datestyle` | ISO with an order: MDY, DMY or YMD (US, NonEuropean, European) | ISO, MDY | the order SHOW and a PostgreSQL client see; dates are written ISO alone (SQL, Postgres and German refused) |
| `client_encoding` | UTF8 (PostgreSQL's spellings: `utf-8`, `Utf8`) | UTF8 | the one encoding (another refused) |
| `standard_conforming_strings` | on | on | taken as SET (s109): a backslash in a string is a character (off refused) |
| `intervalstyle` | postgres | postgres | taken as SET (s109): an INTERVAL's text (another refused) |
| `search_path` | a list of `"$user"`, `public` and `pg_catalog` (or `''`) | `"$user", public` | taken (s109): imagedb has one schema, public (another name refused) |
| `client_min_messages` | debug5 to debug1, log, notice, warning, error | notice | taken, no effect (s109): NOTICEs and WARNINGs are sent whatever it says |
| `lock_timeout`, `idle_in_transaction_session_timeout` | 0 to 86,400,000 ms | 0 | taken, no effect (s109): imagedb waits for no lock; its own idle limit is `idle_in_transaction_timeout` |
| `synchronous_commit` | on, off, local, remote_write, remote_apply | on | taken, no effect (s109): a commit is as durable as the database's options make it, never less |
| `row_security`, `check_function_bodies` | on or off | on | taken, no effect (s109): no row security policies, no functions |
| `xmloption` | content or document | content | taken, no effect (s109) |
| `default_tablespace` | `''` or pg_default | `''` | taken, no effect (s109): one tablespace |
| `default_table_access_method` | heap | heap | taken, no effect (s109): imagedb's own storage |

Through the server, a role that is not a SUPERUSER sets each of these but `slow_statement_ms`, `cross_check`,
`sync_replicas` and `sync_timeout_ms` (a superuser's: each reaches past its session), and `statement_memory` only
up to its default.

`BEGIN` or `START TRANSACTION` takes PostgreSQL's modes, commas between them optional: `ISOLATION LEVEL SERIALIZABLE
| SNAPSHOT | REPEATABLE READ | READ COMMITTED | READ UNCOMMITTED`, `READ ONLY | READ WRITE` and `[NOT] DEFERRABLE`
(a mode named twice or contradicted is refused; PostgreSQL takes the last). The level is SNAPSHOT by default (or
`default_transaction_isolation`'s); REPEATABLE READ is SNAPSHOT, READ UNCOMMITTED is READ COMMITTED (uncommitted
data is never visible; `SHOW transaction_isolation` names the level as it was asked for). `SET TRANSACTION`
takes the same modes by PostgreSQL's rules: READ ONLY at any point of the block, READ WRITE and another level
only before its first statement.  `SET SESSION CHARACTERISTICS AS TRANSACTION ...` sets the session's defaults
(`default_transaction_isolation`, `default_transaction_read_only`). A READ ONLY transaction, or an autocommit statement
while `default_transaction_read_only` is on, refuses every write (error `read-only`, code 17; PostgreSQL's 25006)
whatever it would touch: INSERT, UPDATE, DELETE and COPY FROM (once a table holds the name, a zero-row one too),
TRUNCATE (whatever it names), SELECT ... FOR UPDATE, nextval and setval, every DDL, role and grant statement, ERASE and
COMPACT ... PURGE BEFORE;
it runs reads, EXPLAIN, PREPARE (its EXECUTE of a write refused), CHECKPOINT, COMPACT, VERIFY, VACUUM and ANALYZE. DEFERRABLE is
refused where it would bind (a SERIALIZABLE READ ONLY transaction: imagedb has no wait for a safe snapshot) and
as a session default.

`SHOW name` answers one row of one TEXT column named by the setting: each name in the table above but `timezone` (`SHOW
TIME ZONE`; a time in PostgreSQL's units: `30s`, `1500ms`); a role's `statement_timeout` and `statement_row_limit` as
its statements run under them, the server's cap where it sets none or more, `transaction_isolation` (`SHOW TRANSACTION
ISOLATION LEVEL`), `transaction_read_only`, and the fixed ones a PostgreSQL client reads (`server_version`,
`server_version_num`, `server_encoding`, `IntervalStyle`, `integer_datetimes`,
`standard_conforming_strings`, `max_identifier_length`, `is_superuser`, `in_hot_standby`); on a copy that cannot
write (a replica, a read-only open) `transaction_read_only` is on, and on a replica `in_hot_standby` too; another name
is refused (42704 through the front end).
A SET of one of the fixed ones is refused (0A000 through the front end; PostgreSQL's 55P02), and so are RESET and SET name = DEFAULT
(taken for `timezone` alone).

Environment variables:

| Variable | What it does |
|---|---|
| `IMAGEDB_PASSWORD` | imagedb-client: the role's password (else asked for on the terminal, without echo) |
| `IMDB_THREADS=N` | the worker pool's size (default: the CPUs the process may use); 1 runs every parallel loop inline |
| `IMDB_NO_SIMD=1` | the C reference kernels and the reference Ed25519, whatever the CPU |
| `IMDB_FORMAT2_TESTS=1` | the tests' switch for format 2 (`imagedb upgrade DIR --format 2`) while the step is built: nothing else should set it |
| `IMDB_EVICT=eager` | a test mode: every publish evicts what it can (reads below the floor go to the lake) |
| `IMDB_SEGCACHE=tiny` | a test mode: no segment image is kept between operations |

## Supported scope

One process and principal, one engine thread with worker parallelism, many
interleaved sessions. SNAPSHOT, READ COMMITTED and SERIALIZABLE transactions, statement
rollback, savepoints, `WITH (NOLOCK)` and optimistic `SELECT ... FOR UPDATE`
(first committer wins, without fairness: a long transaction can lose every
round to short ones writing the same row, so retry with backoff). At every level,
READ COMMITTED included, a transaction that wrote a row which another session then
commits first is refused (CONFLICT) at its next statement or its COMMIT, where
PostgreSQL's row lock would make the other session wait: every application that
writes in transactions needs a retry loop. Under SNAPSHOT
write skew is possible. SERIALIZABLE (stage 1, by tables): a SERIALIZABLE
transaction that wrote commits only if no commit since its snapshot wrote a table
it read (rows, or DDL on it) or changed the catalog (any DDL: views and types resolve
by the snapshot, so a view dropped or a label added since could change what it saw),
else it is refused with CONFLICT ("could not
serialize access": retry it), so the SERIALIZABLE writers run as if one at a time
in commit order; a read-only one reads its snapshot and is not refused for what
others wrote since (this implementation's behaviour, not a promise), but an ERASE
of a table it read refuses its next statement, and one after its snapshot refuses
its first read of a table the ERASE touched, on the primary and a replica alike.
A table or view created after its snapshot, or a table altered since (a read takes
a table's last shape), is refused at its next read (SNAPSHOT reads such a table as
empty, or in its last shape), so a read-only one sees only its snapshot's catalog.
The guarantee holds among SERIALIZABLE transactions: a SNAPSHOT or READ COMMITTED
writer is not checked, while a SERIALIZABLE one is checked against every commit.
By tables, any concurrent write of a table it read refuses it, whether or not the
rows met (keys and ranges are a later stage); `SHOW STATS`' `rollbacks.serializable`
counts the commits that check refused.

Types: INT64 (BIGINT, INT8), INTEGER (INT, INT4: 32 bits), SMALLINT (INT2: 16 bits),
DECIMAL(p,s) (NUMERIC(p,s): p 1 to 38), TEXT, VARCHAR(n), BOOL, TIMESTAMP, TIMESTAMPTZ, DATE, TIME, UUID, BYTEA, INTERVAL,
ENUM types (CREATE TYPE), and in a format-2 copy (behind its tests' switch) CHAR(n) (CHARACTER(n), BPCHAR(n); CHARACTER
alone is CHAR(1)),
finite FLOAT64 (exact SUM, rounded once) and nullable non-key columns. A DECIMAL of up to 18 digits is held in 64 bits
and one of 19 to 38 in 128 (16 bytes a value); both compare, join and group with each other by value. Not yet on a
DECIMAL past 18 digits: CREATE INDEX on it, a FOREIGN KEY between it and one of 18 or fewer, and SET TYPE across 18
digits (within either side it widens as metadata). SMALLINT and INTEGER are INT64 values checked
against their range at every write (INSERT, UPDATE, COPY, a DEFAULT) and in
`CAST(x AS SMALLINT)`; arithmetic over them is INT64's (a SMALLINT sum past 32767
is a value until it is written back). INT and INTEGER were INT64 before; they are
32 bits now. `ALTER TABLE ... ALTER COLUMN c TYPE INTEGER` widens a SMALLINT (and
either to BIGINT) as metadata. DATE (0001-01-01 to 9999-12-31) and TIME (00:00:00 to
23:59:59.999999) take `DATE '2026-11-09'`, `TIME '12:30:00.5'` and plain strings beside them;
`d + 7`, `d - 1` and `d2 - d1` (days) and `d + t` (a TIMESTAMP) compute, CAST converts each
way with TEXT, TIMESTAMP and TIMESTAMPTZ (the session's zone), and a DATE compares only
with a DATE (CAST a TIMESTAMP first). VARCHAR(n) (CHARACTER VARYING(n)) is a TEXT whose
values are refused past n characters at every write and in CAST(x AS VARCHAR(n)), never
cut; SET TYPE lengthens it or makes it TEXT. CHAR(n) holds its value blank-padded to n characters (PostgreSQL's
bpchar): it compares, keys, groups and joins without its trailing blanks; a longer value is refused at every write
(22001) unless its excess is blanks, which are cut, and a CAST cuts it; a format-1 copy refuses the type (0A000). A bare
CHAR or BPCHAR names an ENUM type of that name, as format 1 takes them (CREATE TYPE char AS ENUM ...), never CHAR(1): write
CHAR(1) or CHARACTER. Not yet on a CHAR: a CHECK or a generated column reading one, a FOREIGN KEY of one, SET TYPE to,
from or within one. UUID holds 16 bytes, written `'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11'`
(either case; the 32 digits without hyphens too) and ordered by its bytes; BYTEA holds
any bytes, written in PostgreSQL's hex form `'\x00ff'` (`'\x'` empty) and ordered by
its bytes, a shorter prefix first. Strings beside either are read as one, `UUID '...'` and
`BYTEA '...'` type a literal, CAST converts each way with TEXT; LENGTH and OCTET_LENGTH
of a BYTEA count bytes and `||` joins two. `gen_random_uuid()` draws a version-4 UUID,
and `id UUID PRIMARY KEY DEFAULT gen_random_uuid()` draws one for every row written
(not as an ADD COLUMN's DEFAULT: add the column, fill it, then SET DEFAULT). Not yet:
UUID or BYTEA in a CHECK or a generated column, ENCODE, DECODE, a UUID SUBJECT.
INTERVAL is PostgreSQL's: months, days and microseconds, written and read as PostgreSQL 14 writes and reads
it (`INTERVAL '1 year 2 mons -3 days +04:05:06.5'`, `'@ 1 day ago'`, `'1.5 hours'`; strings beside one are
read as one). It compares and sorts by its span, a month 30 days: `'1 mon' = '30 days'` is true, though
`ts + '1 mon'` and `ts + '30 days'` differ (the month moves the calendar, its last day clamped). `iv + iv`,
`iv - iv`, `-iv`, `ts + iv`, `ts - iv`, `d + iv` (a TIMESTAMP) and `ts1 - ts2` (an INTERVAL) compute; MIN, MAX
(of equal spans the least, `720:00:00` before `30 days` before `1 mon`), SUM and COUNT aggregate; CAST converts
each way with TEXT; COPY and the dump carry it. Not yet: GROUP BY, DISTINCT, UNION (UNION ALL works), a window's
PARTITION BY or ORDER BY over one, a key or an index on one, a CHECK or a generated column reading one, `*`, `/`,
AVG, EXTRACT, ISO 8601 or SQL-standard input, `INTERVAL YEAR TO MONTH`, and TIMESTAMPTZ or TIME with one.
ENUM types: `CREATE TYPE mood AS ENUM ('sad', 'ok', 'happy')` (up to 1,024 labels of up to 63 bytes, byte-exact),
`ALTER TYPE mood ADD VALUE [IF NOT EXISTS] 'ecstatic'` (appended at the end), `DROP TYPE [IF EXISTS] mood`
(refused while any table, a dropped one too, has had a column of it, or a view CASTs to it); a column of the type
(`m mood DEFAULT 'ok'`), a key, an index, a FOREIGN KEY within one type. A string beside one is one of its labels
(`m = 'happy'`; not a label is an error); values compare, sort, group, join and union in declaration order and
only with values of the same type; `CAST(m AS TEXT)` gives the label and `CAST('ok' AS mood)` reads one. An AS OF read
sees the labels as they were then. `PREPARE p (mood) AS ...` declares an ENUM parameter by its type's name; the API
passes an `imdb_value` of type ENUM with its type's id. COPY, the CSV output and the dump write a label as TEXT
(`""` the empty one). Not yet: ADD VALUE BEFORE or AFTER, RENAME VALUE, CASCADE, enum_range and enum_first, a cast
between two ENUM types, `||` of one (CAST it to TEXT), one in a CHECK or a generated column, SET TYPE to or from one.
Comparisons with NULL, including NULL parameters, are refused: use IS NULL / IS NOT
NULL.

Time zones: TIMESTAMPTZ (`TIMESTAMP WITH TIME ZONE`) holds an instant (UTC
microseconds) and shows it in the session's zone, `SET TIME ZONE
'Europe/London'` (or `SET timezone = '...'`, `DEFAULT` and `LOCAL` meaning UTC;
`SHOW TIME ZONE`), UTC by default whatever the process's TZ. TIMESTAMP keeps no
zone. A TIMESTAMPTZ literal takes an offset (`'2026-03-29 01:30:00+01'`, `Z`,
`+05:30`), a zone's name (`'2026-03-29 01:30:00 Europe/London'`) or neither (the
session's zone); a time in a spring-forward gap takes the offset before it and
one in a fall-back overlap the later instant, as PostgreSQL. `x AT TIME ZONE
'Asia/Tokyo'` turns a TIMESTAMPTZ into Tokyo's wall clock (a TIMESTAMP) and a
TIMESTAMP into an instant; `date_trunc('day', x [, 'zone'])` truncates in the
session's zone or the one given (units microseconds to millennium); CAST between
the two types uses the session's zone. The two types are never compared or
assigned across without one of these. Zones are the IANA names of the files
under `--zoneinfo` (`/usr/share/zoneinfo`), read by imagedb's own reader, each
name exact (UTC, Etc/UTC, GMT and Etc/GMT in any case, with no file needed).
The session's zone (SET TIME ZONE, a PostgreSQL client's startup TimeZone) may also be a POSIX TZ string of one fixed
offset, PostgreSQL's last try when no zone file names the value: `'GMT-05:00'` is five hours east of UTC (POSIX counts
west, as PostgreSQL reads it; pgjdbc sends one for a JVM in a custom GMT offset), `'EST5'` five hours west, at most
24:59:59 either way; SHOW and the v3 ParameterStatus give it as written. One with daylight time
(`'CET-1CEST,M3.5.0,M10.5.0/3'`) is refused by name: name the zone. `AT TIME ZONE` and a literal's zone take zone
files' names alone (a view's constant zone must answer alike on every binary that reads the database).
Output: `2026-03-29 02:30:00+01`, `+05:45`, `-02:30`; COPY TO writes the session's
zone, a dump UTC. A GROUP BY of `date_trunc(...)` over a column, in any zone,
takes the grouped fast path (a cached span of instants a row). Not yet:
EXTRACT, INTERVAL, zone names in any case.

The clock: `now()` and `CURRENT_TIMESTAMP` (a TIMESTAMPTZ), `LOCALTIMESTAMP` (a
TIMESTAMP, the session zone's wall clock), `CURRENT_DATE` and `LOCALTIME` (the
same zone's date and time of day). Each is the transaction's start, or an
autocommit statement's own, so one value through a transaction, as PostgreSQL's
now(). `CURRENT_TIME` (a time with a zone) and a precision (`CURRENT_TIMESTAMP(3)`)
are refused.

DEFAULTs: CREATE TABLE takes `c type ... DEFAULT v` on any column, a key's too,
where v is a literal of the column's type (`DEFAULT NULL` is none) or a clock its
type takes: `now()` or `CURRENT_TIMESTAMP` for a TIMESTAMPTZ (or a TIMESTAMP, its
wall clock), `LOCALTIMESTAMP` for a TIMESTAMP, `CURRENT_DATE` for a DATE,
`LOCALTIME` for a TIME. An INSERT, INSERT ... SELECT or COPY that leaves the
column out writes it, a clock's value read at the write (the statement's, the
transaction's start). `VALUES (..., DEFAULT, ...)` and `DEFAULT VALUES` take the
DEFAULTs. Not yet: an expression as a DEFAULT, `UPDATE ... SET c = DEFAULT`.

Sequences: `CREATE SEQUENCE s [AS SMALLINT | INTEGER | BIGINT] [INCREMENT [BY] n]
[MINVALUE n] [MAXVALUE n] [START [WITH] n]`, `DROP SEQUENCE s` (refused while a
column takes values from it), `nextval('s')`, `currval('s')`, `lastval()` and
`setval('s', v [, called])` (outside a transaction). A column `GENERATED ALWAYS AS
IDENTITY` or `GENERATED BY DEFAULT AS IDENTITY` (with the same options in
parentheses), or of type `SERIAL`, `BIGSERIAL` or `SMALLSERIAL`, gets a sequence
`t_c_seq` of its own; `DEFAULT nextval('s')` takes a named one. An INSERT, INSERT
... SELECT or COPY leaving the column out takes the next value for each row; an
ALWAYS identity refuses a value given unless `OVERRIDING SYSTEM VALUE`, and is
never updated. Values a rolled-back transaction took are gaps; a committed value
never comes again, through a crash or a restart. Not yet: CYCLE, CACHE past 1,
ALTER SEQUENCE, OWNED BY, an IDENTITY added by ALTER TABLE.

Roles and grants (N1e: enforced for the server's sessions; the embedded API and the CLI keep a superuser's rights):
`CREATE ROLE
r [WITH] [LOGIN | NOLOGIN] [SUPERUSER | NOSUPERUSER] [[ENCRYPTED] PASSWORD 'pw' | PASSWORD NULL]` (`CREATE USER`
the same, LOGIN by default), `ALTER ROLE r ...` (the same options; `RENAME TO s`), `DROP ROLE [IF EXISTS] r`
(refused while it holds a privilege or a membership either way), `GRANT SELECT, INSERT, UPDATE, DELETE | ALL ON [TABLE]
t, v TO r, s`, `REVOKE ... FROM ...`, `GRANT g TO r` and `REVOKE g FROM r` (memberships, no cycle), `SHOW ROLES`, `SHOW
GRANTS [FOR r]`. A password is stored as PostgreSQL's SCRAM-SHA-256 verifier (4,096 iterations, a 16-byte salt), never
as itself; a verifier's text (`SCRAM-SHA-256$...`) is taken as it is; an MD5 one, and a password past printable ASCII,
are refused. Each name and verifier is a payload under a salted commitment, as a row is, so `ERASE ROLE r` removes
the earlier names and verifiers of the live role r, and everything a dropped role last named r held, from every file
(the role's grants and its current name and verifier stay while it is live). A view reads with its reader's rights (no
owner); DROP TABLE and DROP VIEW end their grants; AS OF reads the grants as they are now. A dump writes the roles,
their memberships and their grants, the verifiers only with `--role-passwords`. Not yet: WITH GRANT OPTION, column
privileges, PUBLIC, an owner, CREATEDB, CREATEROLE, VALID UNTIL, IN ROLE, ALTER DEFAULT PRIVILEGES, a login.

Privileges through the server (N1e): each statement runs with its login's role, read from the catalog at the
statement's start, so a GRANT, a REVOKE or an ALTER ROLE another session commits counts from the next statement. A
SUPERUSER passes every check. Otherwise a statement needs SELECT on every table and view it reads, wherever it names
it (joins, subqueries, derived tables, WITH, set operations, COPY TO, SHOW HISTORY, AS OF, a view's body with the
reader's rights), a CTE nothing reads and a branch no row reaches included; FOR UPDATE needs UPDATE too; a write
needs INSERT, UPDATE or DELETE on its target (COPY FROM: INSERT, checked before the data is asked for) and SELECT on
it too when it can read a column of it (a WHERE, RETURNING, a FROM or USING, an expression in SET, ON CONFLICT). A
role holds its groups' privileges too (memberships, transitively; SUPERUSER never). DDL, TRUNCATE (PostgreSQL's
TRUNCATE privilege is a later format step's), the role statements, GRANT
and REVOKE, ERASE, CHECKPOINT, COMPACT, VERIFY, ALTER ... RETENTION, nextval and the other sequence functions (an
IDENTITY's or a SERIAL's value in an INSERT aside), SHOW ROLES, SHOW TRANSACTIONS and the database-wide SHOWs are a
superuser's; SHOW GRANTS shows a role its own; SHOW TABLES and SHOW RETENTION give counts and history only for the
tables it reads. A refusal is code 16, `permission denied for table t` (or view v), naming the relation alone; the
statement did nothing. PREPARE checks nothing, each EXECUTE at its run. Where this differs from PostgreSQL 14:
docs/n1-design.md §8e. The roles govern the server's sessions alone: the database's files (its log, the lake's
segments, which are Parquet any reader opens, and its Iceberg layer) are read by whoever the file system lets read them,
so their directories' permissions are the operator's part of the same policy.

CHECK constraints: a column's or a table's `[CONSTRAINT name] CHECK (condition)` in
CREATE TABLE, `ALTER TABLE t ADD [CONSTRAINT name] CHECK (condition)` (every row
there must pass) and `ALTER TABLE t DROP CONSTRAINT name`. A row passes when the
condition is TRUE or NULL; FALSE refuses the write (`new row for table t violates
check constraint t_a_check`), named as PostgreSQL names them when no name is
given. A condition reads the row's columns with literals, arithmetic, comparisons,
BETWEEN, IN, IS NULL, LIKE, AND, OR, NOT, CASE, COALESCE, NULLIF, LENGTH, ABS,
LOWER, UPPER and `||`; every replica and the auditor recompute it, so a clock, a
sequence, a zone, a FLOAT64 value, a TIMESTAMPTZ literal, a subquery and CAST are
refused. A column a CHECK names is not renamed or dropped until the CHECK is
dropped. Not yet: NOT VALID, the other functions.

Generated columns: `c type GENERATED ALWAYS AS (expression) STORED` in CREATE TABLE.
The expression reads the row's other columns by CHECK's rules (the same literals,
operators and functions; no other generated column) and its value is of a type the
column takes; every INSERT, UPDATE, ON CONFLICT and COPY computes it once the row
is otherwise whole, assigns it as an INSERT would (a DECIMAL rounded, a VARCHAR's
length, NOT NULL), then checks the CHECKs. A value given it is refused (but
`DEFAULT` in VALUES), as is `SET c = ...`; COPY without a column list leaves it
out both ways, and the dump's restore computes it again. Every replica and the
auditor recompute it for every row. A column an expression names is not renamed
or dropped until the generated column is dropped. Not yet: VIRTUAL, ADD COLUMN ...
GENERATED, a FLOAT64 generated column.

FOREIGN KEYs: a column's `REFERENCES parent [(col)]` or a table's `[CONSTRAINT
name] FOREIGN KEY (cols) REFERENCES parent [(cols)]` in CREATE TABLE, `ALTER TABLE
t ADD [CONSTRAINT name] FOREIGN KEY ...` (every row there must reference a live
parent) and `ALTER TABLE t DROP CONSTRAINT name`, named as PostgreSQL names them
(`t_pid_fkey`). The referenced columns are the parent's whole primary key, each
paired with a column of its type. A child row whose key has a NULL is not checked
(MATCH SIMPLE). `ON DELETE NO ACTION` (the default), `RESTRICT`, `CASCADE`, `SET
NULL` and `SET DEFAULT` act on every DELETE; ON UPDATE takes NO ACTION or RESTRICT
(no UPDATE changes a key). Each write statement is checked at its end, so one
statement may insert a child before its parent, and each commit again: a key
another session's commit removed or added since the transaction began is a
conflict to retry (`could not serialize access`), what the transaction itself can
see a violation (`violates foreign key constraint t_pid_fkey`). A parent another
table references is not dropped, nor a column a FOREIGN KEY names; ERASE SUBJECT
runs no action. Every replica and the auditor hold every commit to the keys. The
API's `imdb_delete` runs no action (the commit refuses a parent left referenced).
DROP TABLE parent CASCADE drops the FOREIGN KEYs referencing it (each child kept).
Not yet: a reference to a UNIQUE index, ON UPDATE CASCADE, MATCH FULL, DEFERRABLE.

Primary keys: every table has one, of one column (`id INT64 PRIMARY KEY`) or of
up to eight (`PRIMARY KEY (region, day)`, a table constraint anywhere among the
columns), each NOT NULL and of any type but FLOAT64. Rows come in the key's
order when no ORDER BY says otherwise. An equality on every key column reads the
key's map; a part of the key is a scan unless an index serves it (`CREATE
INDEX`). No UPDATE changes a key column (DELETE and INSERT instead); `ON
CONFLICT` names the key's columns, in any order; `SHOW HISTORY t (v1, v2)`
lists a key's versions.

ALTER TABLE: `ADD [COLUMN] c type [NULL | NOT NULL] [DEFAULT v]` (NOT NULL
needs a DEFAULT; the rows already there read it, or NULL, and an INSERT or COPY
that leaves the column out writes it; `DEFAULT now()` and the other clocks: the rows
already there read the ALTER's value, a write the clock's), `DROP [COLUMN] c`, `ALTER [COLUMN] c` with
`SET NOT NULL` (every row must hold a value), `DROP NOT NULL`, `SET DEFAULT
v` (a literal or a clock: what later INSERTs and COPYs write; the rows already there keep what
they read), `DROP DEFAULT` or `[SET DATA] TYPE t` (a widening alone: a DECIMAL to a wider precision of
the same scale, an integer to a wider one), `RENAME [COLUMN] a TO b`, `RENAME TO u`, and `SET
RETENTION`; each alone, outside a transaction, a metadata change that rewrites no
row. A table has at most 256 schema versions and 64 column positions (a dropped
column keeps its own). A key column and the SUBJECT are never dropped and stay
NOT NULL; a column an index names is not dropped (drop the index first). A
rename of a table a view names is refused, as are an ADD and a DROP of a name a
view reading the table uses (drop the view, alter, create it again). An ADD is refused, too, where a view joins the
table and the join would then hold more than 64 columns: a view's join holds 64 at most (format 1's binders read 64),
so that view and the 65th column cannot stand together until a format step. A
transaction that wrote the table before an ALTER cannot commit after it. AS OF
reads the current schema: older rows read an added column's DEFAULT (or NULL), a
renamed column by its new name, and a dropped column is in no read, past ones
included. DROP COLUMN erases nothing: the values stay in the history (the log and
the lake) until those versions are retired or erased, as any row's do; to remove a
person's data use ERASE SUBJECT. A dump writes each table's columns in its CREATE
TABLE, each with its DEFAULT.

TEXT is UTF-8, validated, without NUL, and compared and ordered byte by byte: there
are no collations. Platforms: see Build and quickstart.

Arithmetic: `+ - * / %`, unary minus and parentheses in SELECT lists, WHERE,
UPDATE ... SET and VALUES, aggregates included:

```sql
UPDATE accounts SET balance = balance - 100 WHERE id = 7;
SELECT region, SUM(qty * price), SUM(qty) * 1.0 / COUNT(*) FROM sales GROUP BY region;
SELECT id FROM t WHERE a + b > 10;
```

Every operation is checked: an INT64 overflow, a zero divisor or a DECIMAL past
38 digits is an error, never a wrapped or silently rounded value; a SUM is
exact until it ends, so only its total is held to 38 digits, whatever order its
rows came in. INT64 `/`
truncates toward zero; a DECIMAL quotient keeps six more decimal places than
its operands, rounded half away from zero; an INT64 joins a FLOAT64 expression
only when exact (|v| ≤ 2^53). A computed value stored into a DECIMAL column is
rounded to its scale; a literal that would round is refused. design.md §5
("Expressions") has the rules.

Conditions: `AND`, `OR`, `NOT` and parentheses, with SQL's three-valued logic
(a comparison with a NULL is unknown, and WHERE keeps only what is true);
comparisons may be SELECT items or a BOOL column's value. Within a condition,
AND and OR are evaluated left to right and stop once decided, so
`a = 0 OR 10 / a > 1` does not divide by zero. design.md §5 ("Conditions").

Order: `ORDER BY` expressions or item positions, `ASC`/`DESC` and `NULLS
FIRST`/`LAST` (NULLs last for ascending keys by default, as in PostgreSQL),
`OFFSET` and `LIMIT`, and `SELECT DISTINCT`. Without ORDER BY rows come in
primary-key order (groups in their key's order); with it, that order breaks
ties, so every result's order is total. design.md §5 ("Order").

Aggregates: `COUNT`, `SUM`, `MIN`, `MAX` and `AVG`, of columns or expressions,
and `HAVING` over the groups (or over the one aggregate row). `AVG(a)` of an
INT64 is a DECIMAL with six decimal places, rounded half away from zero, while
`SUM(a) / COUNT(*)` stays an INT64 division and truncates; of a DECIMAL it keeps
six more places than the column. design.md §5 ("Aggregates").

Grouping: `GROUP BY` takes up to eight keys, each a column or an expression
(`GROUP BY region, LOWER(name)`); a select item outside an aggregate must be a
key or built from keys. Aggregates take `DISTINCT` and `FILTER (WHERE ...)`:

```sql
SELECT region, amount >= 1000 AS large, COUNT(DISTINCT customer),
       SUM(amount) FILTER (WHERE status = 'paid')
FROM orders GROUP BY region, amount >= 1000;
```

Groups come in their keys' order (each ascending, NULL last). A key must read a
column: `GROUP BY 1` is refused (no positions yet). design.md §5 ("Grouping").

Functions and forms, wherever a value stands:

```sql
SELECT id, UPPER(TRIM(name)) AS who, COALESCE(nick, '-'),
       CASE WHEN qty > 10 THEN 'bulk' ELSE 'unit' END, ROUND(price * 1.07, 2)
FROM orders WHERE status IN ('open', 'held') AND name LIKE 'A%' ORDER BY who;
SELECT CAST('42' AS INT64), 'a' || CAST(7 AS TEXT), LENGTH('héllo');   -- no FROM: one row
```

- Numbers: `ABS`, `SIGN`, `ROUND(x [, places])`, `CEIL`/`CEILING`, `FLOOR`,
  `MOD` (as `%`). ROUND rounds half away from zero; a FLOAT64 rounds to an
  integer only.
- Text, in characters (UTF-8 code points), never bytes: `LENGTH`
  (`CHAR_LENGTH`), `SUBSTR`/`SUBSTRING(s, start [, len])`, `POSITION(a IN b)`,
  `TRIM`/`LTRIM`/`RTRIM` (spaces), `REPLACE`, `LOWER`/`UPPER` (ASCII letters
  only for now) and `||` (TEXT only: CAST a number first).
- `CASE` (searched and simple), `COALESCE` and `NULLIF`; `x [NOT] IN (list)`
  with three-valued logic; `[NOT] LIKE` (`%`, `_` one character, case-sensitive;
  no default escape: write `ESCAPE '!'`); `NOT BETWEEN`.
- `~`, `~*`, `!~` and `!~*` (s100), PostgreSQL's regular expression match: a search anywhere in the text (anchor with
  `^` and `$`), `~*` folding ASCII letters. The subset PostgreSQL's dialect and POSIX ERE share: characters, `.`, `^`,
  `$`, `|`, `( )`, `*`, `+`, `?`, brackets (`[a-z]`, `[^x]`), and `\` before any character that is not a letter or a
  digit. Refused by name, never read another way: `\` before a letter or a digit but `\d` and `\D` (PostgreSQL's
  other escapes and back-references; s104 takes bounds `{m}`, `{m,}` and `{m,n}` to 255, an NFA of at most 2,048 more
  states, and `\d` and `\D` as `[0-9]` and `[^0-9]`), `[:alpha:]` and the other classes, `(?...)`, non-greedy `*?`, `\`
  inside brackets; a pattern of more than 512 bytes; a non-ASCII character in a `~*` pattern. imagedb's own matcher,
  which never backtracks (a match costs at most the text's characters times the pattern's states) and which a
  statement's timeout or cancel stops inside one match. A residual on every row: no index serves it. Not in a view, a
  CHECK or a generated column (format 1's binders read none).
- `x = ANY (current_schemas(true))` and `(current_schemas(true))[1]` (s100: pgjdbc's TypeInfoCache and getSchemas):
  PostgreSQL 14's lists, `{pg_catalog, public}` for true and `{public}` for false. imagedb has no arrays, so `current_schemas`
  stands in those two forms alone, and every other array form (`ARRAY[...]`, a subscript, `<> ANY`, `= ALL`) is refused by
  name. Not in a view, a CHECK or a generated column.
- `CAST(x AS type)` is exact or refused: a DECIMAL to fewer places rounds half
  away from zero, but a fraction cast to INT64 is an error (ROUND, FLOOR or CEIL
  it first), and a TEXT converts only when it is a valid literal of the type.
- PostgreSQL's `x::type` is `CAST(x AS type)`, with the same type names and rules, binding tighter than every operator
  as PostgreSQL's does (`-1::INT` is `-(1::INT)`, `a + b::TEXT` casts b alone; `x::TEXT::INT64` casts twice). An
  item written so is named as PostgreSQL names it (`SELECT id::TEXT` is column `id`, `SELECT 1::INT` is `int4`); a
  CAST item, and a RETURNING item, keep their text as their name. `'name'::regclass` and `'name'::regtype` (s100)
  give the relation's or type's OID as its catalog views show it, an INT64, at the statement's read point
  (`d.classoid = 'pg_class'::regclass`, pgjdbc's getTables): a string literal's name, PostgreSQL's rules (`public.t`,
  `pg_catalog.pg_type`, `"t"` exactly, others folded; pg_catalog's relations first, by PostgreSQL 14's fixed OIDs; a type's
  SQL spellings, `integer`, `character varying(10)`); a missing one 42P01 or 42704. PostgreSQL prints a regclass as its
  name: imagedb prints the number. `::oid` and the other object identifier types are refused by name. It is the front ends' form: a view, a CHECK and a generated column write
  `CAST(x AS type)` (or nothing: a CHECK takes no cast), each refusing `::` by name, since their texts are stored and read
  again by format 1's binders. A DEFAULT takes a literal, not `'x'::text`.
- A select item may be named, `expr AS name` (or `expr name`), and ORDER BY may
  use the name. `SELECT` without `FROM` computes one row.
- A quoted name, PostgreSQL's (s100): `SELECT current_database() AS "TABLE_CAT"` names the column `TABLE_CAT`, its
  case and bytes kept (`""` a quote; 1 to 63 bytes: a longer one is refused, where PostgreSQL cuts it), and ORDER BY may
  name it (`ORDER BY "TABLE_SCHEM"`, by its exact bytes): how pgjdbc's metadata calls name their columns. For now it
  stands there alone: a quoted table, column or other name is refused by name, and so is any in a view's, a CHECK's or a
  generated column's text (format 1's binders read none). The name goes to a client as written, over IMDBWIR1 and in v3's
  RowDescription.
- `current_schema()` (`public`), `current_database()` (`imagedb`) and `version()` (`PostgreSQL 14.0 (imagedb)`,
  the PostgreSQL front end's server_version): what PostgreSQL's clients ask first. Not in a view, a CHECK or a
  generated column.
- `pg_catalog.f(...)` calls `f` (s100: pgjdbc writes `pg_catalog.pg_get_expr(...)`), for every function and aggregate
  imagedb has; `pg_catalog.coalesce`, `.nullif`, `.position`, `.trim` and `.cast` are refused by name (PostgreSQL's grammar
  makes them syntax, not functions), and another qualifier names no function (42883). Not in a view, a CHECK or a generated
  column.
- Comments: `-- to the line's end` and `/* ... */`, nested as PostgreSQL's (64 levels), anywhere between tokens;
  a `;` inside one ends nothing. A view's, a CHECK's and a generated column's text holds none (each is stored as
  written and read again by format 1's binders), nor a `::` cast.
- New reserved words: `CASE WHEN THEN ELSE END CAST IN LIKE ESCAPE`.
- IN and LIKE are tested on each row read: no index serves them yet.
  design.md §5 ("Functions, CASE, CAST, IN, LIKE").

The
lake's segments are files in a canonical subset of Parquet, which DuckDB reads (`make parquet-check`, which
links its library, test-only, outside the matrix); no other Parquet reader is tested yet. A segment holds every
version of its rows, not a table's current state: ended versions, erased rows as stubs (zero or NULL where their
values were) and imagedb's system columns (imdb$vid, imdb$begin, imdb$flags, imdb$salt, imdb$commit) beside the
table's columns. A segment's file name is the SHA-256 of its tail (its footer, the footer's length and the closing
`PAR1`), which lists each column chunk's SHA-256: `tail -c $((N + 8)) FILE | sha256sum`, N the little-endian u32
before the closing magic, gives its name, and every load checks the tail, the frame and each chunk. A DECIMAL is
stored as Iceberg maps it (INT32 to 9 digits, INT64 to 18, past them the fewest bytes that hold its precision), and
imdb$vid and imdb$begin carry Iceberg v3's row-lineage field ids. With `--iceberg` (off by default), each copy
writes an Iceberg v3 table per live table under `iceberg/<table id>/metadata/` after every publication: its metadata
(`v<K>.metadata.json`, `version-hint.text`), a snapshot of the table at the lake's head and, where the table changed
there and the copy holds that generation above the table's horizon, one of the generation kept beside it (manifest
lists and manifests in Avro), and a deletion vector per segment holding rows not visible at a snapshot (Puffin
files); the data files are the segments themselves, so a reader sees each table's rows at that snapshot without a
copy. A snapshot's id is the publication that last changed its table, and names that table state: its rows are the
same in every metadata file holding it (an ERASE changes every table and keeps no generation, so no id outlives
one), while its parent and
first-row-id are the file's own (a row's id is its stored imdb$vid, never derived). Tested with DuckDB's iceberg
extension (`make iceberg-check`, test-only, outside the matrix): every snapshot of a table of every type, with updates,
deletes, columns added with DEFAULTs, an ERASE, a rename, a drop, a COMPACT and a PURGE BEFORE, and of a table left
unchanged, read by its id, and the current one by its directory, each equal to imagedb's own answer `AS OF` its
read point, each id read again giving the same rows; no other Iceberg reader is tested. VERIFY and the auditor check a
current layer against the lake; `iceberg/LAYER` names the head and location it was written for, and a stale one is
reported, not checked. INTERVAL and ENUM columns are left out of the Iceberg schema. A publication writes only the
layers of the tables it changed (measured on this machine's SSD: a CHECKPOINT touching one of 200 tables made 20 syncs
in 27 to 82 ms, against 7 in 9 to 24 ms with the layer off); an outside reader holds no pin, so a publication may
remove the files of the snapshot it is reading. Other platforms and the desktop client are deferred (deferred.md).

Ordered indexes:

```sql
CREATE INDEX t_amount ON t (amount);
CREATE INDEX t_user_at ON t (user_id, at);      -- up to 4 columns, in key order
CREATE UNIQUE INDEX t_email ON t (email);
DROP INDEX t_amount;
SHOW INDEXES;
```

- An index covers 1 to 4 columns of any types, and index names are unique per
  database.
- CREATE INDEX and DROP INDEX each commit on their own, outside an explicit
  transaction.
- An index serves equalities on its first columns and, after them, an equality
  or a range on the next one (`=`, `<`, `<=`, `>`, `>=`, `BETWEEN`); an index on
  `(user_id, at)` serves `user_id = 7 AND at >= '2026-10-01'`, not `at` alone.
  Such a query reads through it (path `index(ordered)`) when no primary-key or
  subject equality applies, the index with the most equalities first. Each
  row it returns passes the usual visibility and predicate checks.
- When every predicate and every item reads columns the index holds, and the
  query asks only for COUNT(*) or aggregates of them (COUNT, SUM, MIN, MAX),
  plain or grouped by one of them, the index answers alone (path
  `index(ordered, only)`): no row is read. Not for a TEXT column, whose index
  key is an 8-byte prefix, nor for a nullable column after the first, whose
  NULL the key cannot tell from the type's lowest value (declare it NOT NULL).
- The one exception: a plain SUM or COUNT over a range that covers much of a
  checkpointed table runs on the vectorised scan (path `scan`) when that is
  estimated to be cheaper. `SET access_path = ordered` forces the index.
- `EXPLAIN SELECT ...`, `EXPLAIN UPDATE ...` and `EXPLAIN DELETE ...` show the
  plan without running it, one `item | detail` row each: the table and the
  snapshot; the path the statement would report and why (an equality, the
  prices compared, `SET access_path`, a read below this copy's memory floor);
  the index and how it is used; the conditions it serves and those tested on
  each row read; an upper bound of the versions read (there are no
  statistics); the segments a scan reads and those its zone maps skip; what
  the statement makes of the rows. A join's: its plan (`join(build N)`,
  `join(index N)`) and why, the prices of the hash join and of each
  orientation of the index join, each side's path. No row is read (but a
  statement's derived tables, WITHs and a write's subqueries, which run
  first: see Subqueries; and a join of three or more relations' steps before
  the last, which run first too: their rows are what each later step is
  planned over, so each step's plan is named as the run takes it, one
  `step N` row each, and the last step's rows are a join's above; so such an
  EXPLAIN is bounded as its run is, by the statement's timeout, its memory
  limit and a role's row cap, and under cross_check it runs both plans of each
  step), nothing is
  written or locked. The plan is this copy's: two replicas may explain a
  statement differently (their memory floors differ) and answer it the same.
  An UPDATE or DELETE reports the path that found its rows
  (`UPDATE 3  [index(primary key)]`).
- Negations (`!=`), `IS NULL` and `IS NOT NULL` are never what chooses an
  index: alone they use the scan, and next to a predicate an index serves they
  are checked on each row it returns. A row whose first indexed column is NULL
  is not in the index; one with a NULL in a later column is, so
  `user_id = 7` finds the rows whose `at` is NULL.
- **UNIQUE:** no two live rows may hold the same key. A row with a NULL in any
  of the columns is exempt, as in SQL. A duplicate is refused at the
  statement (`CONSTRAINT`); a key that another session committed after this
  transaction's snapshot fails the statement with `CONFLICT`, so a retry sees
  it. CREATE UNIQUE INDEX over live duplicates is refused (SHOW INDEXES says
  `yes` or `no` in its TEXT column `unique`). Every replay
  (open, replica) and the independent auditor check it again.
- **UNIQUE in CREATE TABLE:** a column's `UNIQUE`, a table's `UNIQUE (a, b)` and `CONSTRAINT name UNIQUE (...)`
  make UNIQUE indexes, named by the constraint or as PostgreSQL names them (`t_a_key`, `t_a_b_key`, then `t_a_key1`
  while another index holds the name). Each is checked by CREATE INDEX's rules before the table is made, but each is
  its own commit after the table's (outside an explicit transaction), so a crash between them leaves the table
  without the indexes still to come: CREATE UNIQUE INDEX makes one by hand. The catalog views list them as indexes,
  not as UNIQUE constraints. `CONSTRAINT name PRIMARY KEY (...)` is taken; the key keeps no name (`t_pkey`).
- An index's columns take ASC; DESC is refused (the ordered structure ascends and serves either direction).
- The index structures are rebuilt at open and kept current on replicas; only
  the definitions are logged.

Joins:

```sql
SELECT o.id, c.name FROM orders AS o JOIN customers AS c ON o.cust = c.id WHERE o.amount > 10;
SELECT c.name, COUNT(*) FROM customers AS c LEFT JOIN orders AS o ON c.id = o.cust GROUP BY c.name;
SELECT c.id FROM customers AS c LEFT JOIN orders AS o ON c.id = o.cust WHERE o.id IS NULL;
```

- Two tables: `[INNER] JOIN`, `LEFT | RIGHT | FULL [OUTER] JOIN`, `CROSS JOIN`
  and `FROM a, b` (whose WHERE equalities between the two become the join's
  keys). ON takes any condition: its equalities of a column of each table
  (one type, a DECIMAL's scale included) are the keys, up to eight, and the
  rest decide which pairs match, so under LEFT a row they reject is kept
  NULL-extended. `USING (c, ...)` names key columns by name (unqualified, one is
  the first table's, the second's under RIGHT, refused under FULL; `SELECT *` with
  USING lists each merged column once, then each table's other columns, as
  PostgreSQL's does, but under FULL, whose merged column is COALESCE's, and in a
  view, whose text format 1's binders read). A NULL
  key matches nothing. Qualify a column by its table or its alias (`AS`) when
  both tables have it. FOR UPDATE with a join is refused. Two tables may hold more than 64 columns together: such a
  join carries only the columns the statement reads, 64 at most (SELECT * reads every one; a view of such a join is
  refused, format 1's binders reading 64).
- Three or more relations (up to 64: tables, views, derived tables, catalog views), joined left to right as written:
  each JOIN's ON may name any relation before it, `FROM a, b, c` takes its WHERE equalities as each step's keys, and a
  comma binds looser than JOIN, as PostgreSQL's (`a, b LEFT JOIN c ON b.x = c.x` is a x (b LEFT JOIN c): its ON may not
  name a; RIGHT and FULL JOIN after a comma are refused, being no such fold). Each WHERE condition applies at the first
  step holding every relation it names, unless a RIGHT or FULL JOIN follows (then after it), so `a JOIN b JOIN c WHERE
  a.id = 5` joins one row of a. Each step is the two-table join above, its own plan and cross_check's; the rows of the
  steps before the last are held in memory (the statement's memory limit counts them), carrying only the columns the
  statement reads (at most 64); each step reads at most 64 of its two sides' columns. A column two relations hold is
  qualified. USING works at every step, as PostgreSQL's: its left column is the one column an earlier USING merged, or
  the one relation of its comma item holding the name (none, or two, is refused); a bare USING column is the merged one
  (the left relation's after INNER and LEFT, the right's after RIGHT). Not yet: a FULL JOIN's merged column (COALESCE's)
  named bare, used again or under `SELECT *`, LATERAL, a view of three
  or more relations or of a join past 64 columns (format 1's binders read two relations of 64), UPDATE ... FROM and
  DELETE ... USING of tables past 64 columns together.
- Both tables are read at one snapshot (AS OF too). Each uses its own index or
  scan for its own WHERE predicates; a predicate on a table a join NULL-extends (LEFT's second,
  RIGHT's first, FULL's both) applies after the join, so the third query lists the customers
  without orders.
- Without ORDER BY, rows come in the first table's primary-key order, then the second's, a
  NULL-extended row last (a row with no first-table match after all the others). Aggregates and
  GROUP BY work as on one table. FULL and CROSS joins run as the hash join (ON's other
  conditions run under either plan); a RIGHT join's index join looks up the first table for each
  row of the second.
- Two plans. The hash join (path `join(build 2)`) hashes the second table after
  its own predicates and probes it with the first table's rows. The index
  nested-loop join (`join(index 2)`) looks up, for each row of the first
  table, the matching rows of the second through its primary key, its subject
  column or an index whose first column is the join column, so
  `WHERE o.id = 5` reads one order and one customer. An INNER join may also
  look up the first table for each row of the second (`join(index 1)`).
- The planner takes the index join when an upper bound of its lookups costs
  less than hashing; there are no statistics, so a predicate the structures
  cannot count (a scan's filter) counts as the whole table, and a lookup is
  priced at its first match (where one key matches many rows, the index join
  can be taken where hashing is faster; the answer is the same). `SET join_plan =
  hash` or `index` forces one (index falls back to the hash join where no such
  index exists; the path says which ran).
- With `SET cross_check = on` a second plan must agree: the hash join building
  the first table, with each table read whole (by a scan, or by the version
  store where the first plan scanned it), so it shares no lookup with the
  first plan.
- The hash, the kept columns and the kept rows have a cap equal to the
  result's, and the result its own, so a join holds at most half of a memory
  budget, three quarters under cross_check (the first plan's result is kept
  while the second runs).

Subqueries and derived tables:

```sql
SELECT name FROM customers WHERE id IN (SELECT cust FROM orders WHERE amount > 100);
SELECT id FROM orders WHERE amount > (SELECT AVG(amount) FROM orders);
SELECT c.name FROM customers AS c WHERE NOT EXISTS (SELECT 1 FROM orders AS o WHERE o.cust = c.id);
WITH big AS (SELECT cust, SUM(amount) AS total FROM orders GROUP BY cust)
  SELECT c.name, b.total FROM big AS b JOIN customers AS c ON c.id = b.cust;
```

- A SELECT may stand in FROM or as a join's side (`(SELECT ...) AS name`, the
  name required), before a statement (`WITH name AS (SELECT ...), ...`, a
  later one reading an earlier one), and in a condition or a value:
  `x [NOT] IN (SELECT y ...)`, `[NOT] EXISTS (SELECT ...)`, `(SELECT v ...)`,
  in SELECT, UPDATE, DELETE and INSERT's VALUES. A derived table may hold a
  join and join another (`FROM (SELECT ... FROM a JOIN b ON ...) AS ab JOIN c ON ...`), or the three join directly.
- `generate_series(start, stop [, step])` stands in FROM or as a join's side (`generate_series(1, 10) AS g`, or
  `AS t(g)`), over integers (SMALLINT and INTEGER arguments as BIGINT), by PostgreSQL's rules: a zero step refused, a NULL
  argument no row, start past stop with a positive step none, nothing past BIGINT's ends. Its arguments read no column
  (another FROM item's or an outer row's: LATERAL is a later step). Its rows are held in the statement's workspace
  (`SET statement_memory`), at most 2^28, each counted by the row limit, a timeout and a cancel stopping it; EXPLAIN
  names it. Not in a view, a CHECK, a generated column, a DEFAULT or a SELECT list (refused by name).
- A derived table or a WITH runs first, once, at the statement's snapshot (a
  transaction's own writes included) and under its timeout, row limit and
  memory ceiling. A subquery in an expression (`IN`, `EXISTS`, a value) runs
  the first time a row needs it, once (or once per distinct set of the
  outer values it reads, below): `CASE WHEN x = 1 THEN 7 ELSE (SELECT ...)
  END` never runs its SELECT for rows with x = 1, `COALESCE(a, (SELECT ...))`
  only where a is NULL, and a subquery no row reaches costs nothing and
  raises nothing; its names and types are still checked first, wherever it
  stands. A write's subqueries all run before it writes anything: they read
  the statement's snapshot, never its own writes. A derived table's
  path is `nested`: its rows in their order, no index. A value subquery with
  no row is NULL, with two rows an error. `x IN (SELECT ...)` is UNKNOWN when
  x is NULL, or when nothing matches and the set holds a NULL, so `NOT IN`
  over a set with a NULL keeps no row, as in SQL.
- `EXISTS` asks only whether a row qualifies: its SELECT list, DISTINCT,
  ORDER BY and GROUP BY are not computed (with an aggregate, HAVING, OFFSET,
  a window function or UNION and the like, it runs as written), LIMIT 0 is
  false, and it stops at the first qualifying row when its WHERE holds only
  comparisons of a column with a value (an expression there is tested on
  every row, so whether it fails never depends on the order rows are read).
- A derived table's name is a name for its own statement's columns, not a
  table: a subquery's `FROM d` reads the table d, or a WITH named d, never a
  derived table `AS d` around it (as in SQL).
- A correlated subquery reads the columns of the statement directly around
  it from its conditions and expressions (`o.cust = c.id` above): it is
  computed on each row, once per distinct set of the outer values it reads
  (the answers kept for the statement, under its memory ceiling), and a
  comparison of its table's column with an outer column is a lookup when an
  index serves the column. It stands in WHERE (of SELECT, UPDATE and
  DELETE), a SELECT list or ORDER BY returning plain rows, or an aggregate's
  argument; elsewhere (UPDATE's SET, HAVING, a grouped list) it is refused
  with the reason. Its names and types are checked when the statement is
  bound, so such an error never depends on the data (a value subquery that
  returns two rows for some row is that run's error, as in SQL).
- At most 8 nested SELECTs in a statement, nested 4 deep. Not yet: a
  reference two statements out, LATERAL, `ANY` and `ALL`, AS OF with a nested
  SELECT, FOR UPDATE of a derived table.
- EXPLAIN runs a statement's derived tables and WITHs (the rest is planned
  over their rows), and a write's subqueries, and lists each with its row
  count; a SELECT's subquery in an expression is named, not run (it runs when
  a row needs it); nothing else runs.

Set operations and recursive queries:

```sql
SELECT id FROM customers UNION SELECT cust FROM orders ORDER BY 1 LIMIT 10;
SELECT cust FROM orders WHERE amount > 100 INTERSECT SELECT id FROM customers WHERE region = 'eu';
WITH RECURSIVE chain(id, depth) AS (
  SELECT id, 0 FROM staff WHERE boss IS NULL
  UNION ALL
  SELECT s.id, c.depth + 1 FROM chain AS c JOIN staff AS s ON s.boss = c.id)
SELECT depth, COUNT(*) FROM chain GROUP BY depth;
```

- `UNION`, `INTERSECT` and `EXCEPT`, each `[ALL | DISTINCT]`, wherever a query
  stands (a statement, a derived table, WITH, a subquery); INTERSECT binds
  tighter; a parenthesized query keeps its own ORDER BY and LIMIT. The whole
  one's ORDER BY names an output column or its position, then LIMIT and OFFSET.
- Each column takes one type in every SELECT (INT64 with DECIMAL makes a
  DECIMAL, so `1` and `1.00` are one row); anything else is refused, an untyped
  `NULL` included (CAST it). NULLs count as alike. Without ORDER BY the rows come
  in a fixed order: the first SELECT's, then the second's.
- `WITH RECURSIVE name [(c1, ...)] AS (base UNION [ALL] step)`: the step reads
  name as the rows the last round added, until a round adds none. UNION drops a
  row alike to an earlier one, so a cycle ends; UNION ALL does not, and stops at
  a limit: 1,000,000 rounds, or the statement's row limit, memory ceiling or
  timeout. The step reads name once, in its own FROM, with no aggregate,
  GROUP BY, DISTINCT, ORDER BY or LIMIT (PostgreSQL's rules). A column list
  renames any WITH's columns.
- At most 64 SELECTs in one statement's set operations, parenthesized at most
  32 deep; FOR UPDATE belongs to a statement's top level. Not yet: a set
  operation whose SELECTs read the statement around it (correlated), more than
  one base or step in a recursive WITH, SEARCH and CYCLE.

Views:

```sql
CREATE VIEW big_orders (id, cust, amt) AS SELECT id, cust, amount FROM orders WHERE amount > 1000;
CREATE VIEW big_eu AS SELECT o.id, c.name FROM big_orders AS o JOIN customers AS c ON o.cust = c.id WHERE c.region = 'eu';
SELECT * FROM big_eu ORDER BY id;
SHOW VIEWS;
DROP VIEW big_eu;
```

- A view is its query's text, kept as written (logged with its columns and the tables and views it names), parsed
  again in each statement that names it and read as a derived table: at that statement's snapshot, under its limits.
  Its query may be any a derived table takes: joins, WITH, set operations, windows, subqueries.
- Its columns are named by the list, else by the query: an expression needs AS or a list. `*` is refused but in an
  EXISTS (a view's columns stay what its creation saw), and so are FOR UPDATE, AS OF and `$n` in its query, AS OF on
  a view, writes through one (INSERT, UPDATE, DELETE, COPY) and UPDATE ... FROM one.
- RESTRICT, as PostgreSQL has it: DROP TABLE or DROP VIEW of what a live view names is refused, naming the view; drop
  that first, or name it in the same DROP, or say CASCADE. Tables and views share one name space. CREATE VIEW and
  DROP VIEW commit on their own, outside a transaction; DROP VIEW takes IF EXISTS, a list and CASCADE; OR REPLACE and
  IF NOT EXISTS are not supported. A view's text holds no block comment and none of current_schema(),
  current_database() and version(): format 1's binders read neither (refused at the CREATE).
- A transaction reads the views of its snapshot: one older than a DROP VIEW still reads the view; one older than a
  CREATE VIEW reads it at its own snapshot, as a table created since answers.
- Views inside views at most 4 deep; a view's text at most 64 KiB; 1,024 views a database, dropped ones counted.
- A view's text is the operator's, like a table's name: ERASE SUBJECT does not reach a literal in it. The log holds it
  until a RETIRE cuts below its commit; a dropped view leaves its name and commits in the manifest, not its text.

Catalog views (E4), PostgreSQL 14's columns, built at the statement's read point from the catalog (nothing stored):

```sql
SELECT table_name, table_type FROM information_schema.tables;
SELECT column_name, data_type, is_nullable FROM information_schema.columns WHERE table_name = 'orders' ORDER BY ordinal_position;
SELECT c.constraint_name, k.column_name FROM information_schema.table_constraints AS c
  JOIN information_schema.key_column_usage AS k ON k.constraint_name = c.constraint_name WHERE c.constraint_type = 'PRIMARY KEY';
SELECT indexname, indexdef FROM pg_catalog.pg_indexes WHERE tablename = 'orders';
```

- information_schema's tables, columns, views, table_constraints, key_column_usage, check_constraints,
  referential_constraints and sequences, and pg_catalog's pg_indexes, pg_namespace, pg_class, pg_attribute, pg_type,
  pg_enum, pg_attrdef (adbin a DEFAULT's or a generated column's text as column_default spells it, which
  `pg_get_expr(adbin, adrelid)` returns as is) and pg_description (empty: imagedb keeps no COMMENT ON), (s100) pg_database (the one database, `imagedb`: datallowconn true, encoding UTF8, collation C) and (chain13) pg_constraint and pg_index (PostgreSQL 14's scalar columns; their array columns, conkey, confkey, indkey and the vectors, not built: imagedb has no arrays, so pgjdbc's key and index metadata calls and psql's \d do not work yet), each with the columns tools read, named and meant as PostgreSQL 14's (pg_catalog's rows everyone's, as
  PostgreSQL's catalog is public: a role sees every relation's and column's name there, as in PostgreSQL, while
  information_schema shows it only what it holds a privilege on; each object's OID fixed by its kind and id, user objects from 16384; an oid an int8;
  enumsortorder the label's ordinal; dropped and system columns not listed); in FROM and JOIN (a SELECT's, a nested one's, WITH's), by its last part (`tables.table_name`) or AS;
  AS OF reads the catalog at that commit (a table that existed then, in its last shape, as every read: its columns and
  indexes as they are now, never as they were at that commit; a dropped view's name alone, its text gone with its
  drop). Every table and view is in schema `public` (table_catalog `imagedb`): `public.t` names t
  in a read and as the target of INSERT, UPDATE, DELETE and COPY (not yet in DDL). FROM takes an alias without AS
  (`FROM t x`). A view's query keeps format 1's grammar: its tables unqualified, its aliases with AS (the auditor and
  a format-1 binary re-bind every view's text), and no catalog view.
- As PostgreSQL 14: a NOT NULL is a CHECK constraint (named 2200_TABLE_POSITION_not_null with imagedb's own numbers,
  check_clause `x IS NOT NULL`); ordinal_position a column's place as PostgreSQL's attnum (a dropped column a
  gap); the key is t_pkey (t_pkey1, t_pkey2, ... where a
  relation or one of the table's CHECKs or FOREIGN KEYs holds that name, PostgreSQL's choice; PostgreSQL fixes it when
  the key is made and then refuses an index or a constraint of that name, while imagedb stores none and takes both, so
  here it is chosen at each read and may change when such an object is made or dropped) and pg_indexes lists it; a FOREIGN KEY t_col_fkey; an IDENTITY's
  sequence is not in sequences. Not as PostgreSQL: a text (column_default, a CHECK's, a generated column's, a view's
  definition) is as written, PostgreSQL's its deparse; a SERIAL column is an IDENTITY here (is_identity YES); a view's
  columns keep no length, width or precision (text, bigint, numeric); indexdef says USING btree for imagedb's ordered
  index, the spelling tools parse.
- A role's session (imagedb-server, a role that is no superuser) sees what PostgreSQL 14 shows a role owning nothing:
  tables and views it holds any privilege on; their columns and key columns with SELECT, INSERT or UPDATE; their
  constraints with INSERT, UPDATE or DELETE; no CHECK clause, sequence or view definition (an owner's: here a
  superuser's); every index in pg_indexes, which says no more than SHOW TABLES (each key's columns) and SHOW
  INDEXES (the rest) already tell anyone.
- Read only (a write naming one is refused by name, as an UPDATE ... FROM or DELETE ... USING one), never FOR UPDATE,
  never in a view's query; a SERIALIZABLE transaction reading one after DDL committed past its snapshot is refused
  (CONFLICT), as for a table altered since. Its rows are the statement's memory, under statement_memory, built whole
  once a statement whatever a WHERE or LIMIT keeps (the ceiling's "narrow it, or add LIMIT" does not shrink a catalog
  view: a large catalog under a small ceiling wants statement_memory raised).
Window functions:

```sql
SELECT cust, amount, RANK() OVER (PARTITION BY cust ORDER BY amount DESC) AS r FROM orders;
SELECT id, SUM(amount) OVER (ORDER BY id ROWS BETWEEN 6 PRECEDING AND CURRENT ROW) AS week FROM sales;
SELECT id, amount - prev AS change
  FROM (SELECT id, amount, LAG(amount) OVER (ORDER BY id) AS prev FROM sales) AS q;
```

- ROW_NUMBER, RANK, DENSE_RANK, NTILE(n), LAG and LEAD (value, offset,
  default), FIRST_VALUE, LAST_VALUE, and COUNT, SUM, AVG, MIN and MAX, each
  `OVER ([PARTITION BY ...] [ORDER BY ...] [ROWS | RANGE ...])`, as a SELECT
  item of its own (to compute on one, select it from a derived table, as the
  third query does), also over a grouped statement
  (`RANK() OVER (ORDER BY SUM(x) DESC)`).
- Frames: the default is the whole partition, or with ORDER BY its start to the
  current row's last peer; ROWS takes `n PRECEDING`, `CURRENT ROW`,
  `n FOLLOWING` and UNBOUNDED; RANGE takes UNBOUNDED and CURRENT ROW (not an
  offset yet). Rows that tie in a window's ORDER BY keep the statement's own
  order, so ROW_NUMBER, LAG and the like are deterministic even among ties.
  A frame that moves slides over its partition, each row added once and taken
  out once, so a 1,000-row moving frame costs about what a 1-row one does.
- The statement's ORDER BY, DISTINCT, OFFSET and LIMIT apply after the
  windows, so every row the windows read is held first (LIMIT does not
  shorten that work; the statement's memory ceiling bounds it). At most 8
  window functions in a SELECT. Not yet: a window function
  inside an expression, named windows, PERCENT_RANK, CUME_DIST, NTH_VALUE.

Writes from a query, and the rows they wrote:

```sql
INSERT INTO archive SELECT * FROM orders WHERE placed < '2026-01-01';
INSERT INTO totals (cust, n) SELECT cust, COUNT(*) FROM orders GROUP BY cust;
UPDATE accounts SET balance = balance - 100 WHERE id = 7 RETURNING balance;
DELETE FROM sessions WHERE expires < '2026-11-01' RETURNING id, user_id;
INSERT INTO counters (k, n) VALUES (7, 1)
  ON CONFLICT (k) DO UPDATE SET n = counters.n + excluded.n RETURNING n;
UPDATE stock SET qty = stock.qty - o.qty FROM orders AS o WHERE o.item = stock.item AND o.day = 5;
DELETE FROM sessions USING users WHERE users.id = sessions.user_id AND users.banned;
```

- `INSERT INTO t [(columns)]` takes any query: a SELECT, a set operation, one
  in parentheses (`INSERT INTO t (SELECT ...)`: a column list names columns),
  `WITH ... SELECT`, and `WITH ... INSERT` reads its names too. The query runs
  whole at the statement's snapshot before the first row is written, so an
  INSERT reading its own table never reads its own rows. Values go to columns
  by position, assigned as UPDATE's SET assigns: an integer into a DECIMAL
  exactly, a DECIMAL rounded half away from zero to the column's places, a
  number into a FLOAT64, nothing else converted (a fraction into an integer or
  a string into a TIMESTAMP is refused: CAST it). A query of more rows than
  the transaction has room for is refused before any is written.
- `RETURNING * | expression [[AS] name], ...` on INSERT, UPDATE and DELETE:
  each row as written (INSERT's and UPDATE's new values, DELETE's old ones),
  in the order written: INSERT's in its rows' order (with ON CONFLICT too),
  UPDATE's and DELETE's by version, oldest first, not by key (with FROM or
  USING, by t's key). Its rows are a result, under the statement's memory
  limit. Not yet in it: an aggregate, a window function, a nested SELECT.
- `INSERT ... ON CONFLICT [(key)] DO NOTHING` keeps the existing row of a
  proposed row's primary key; `ON CONFLICT (key) DO UPDATE SET c = v, ...`
  `[WHERE condition]` writes it instead, reading the existing row by the
  table's name and the proposed one as `excluded` (a column of both,
  unqualified, is refused as ambiguous, as PostgreSQL refuses it). A key the
  statement itself wrote is not written twice: DO NOTHING keeps the first,
  DO UPDATE refuses the statement. The conflict is found in the statement's
  view: under SNAPSHOT isolation a key another session committed after the
  transaction began is not in it, and the statement fails with "could not
  serialize access" (retry), never a second row; under READ COMMITTED each
  statement sees what was committed before it, and resolves it. The target is
  the primary key, and DO NOTHING without one resolves the primary key alone
  (a row whose unique index's key is taken fails as a plain INSERT does, where
  PostgreSQL would skip it); a unique index's columns as the target are a later
  step. RETURNING gives the rows inserted or updated, and the count is theirs.
- `UPDATE t SET ... FROM u [AS a] [WHERE ...]` and `DELETE FROM t USING u
  [AS a] [WHERE ...]`: t joined with one other table (an inner join, the
  WHERE its condition), run whole at the statement's snapshot before the first
  write; SET reads both rows, an unqualified column of both refused as
  ambiguous. Each t row is changed once: an UPDATE whose t row two rows of u
  match is refused (PostgreSQL would take one of them, which one unspecified);
  DELETE removes it once. RETURNING reads both rows too, as PostgreSQL's does
  (`*` is t's columns then u's; a name in both must be qualified). The rows
  are written, and RETURNING's rows come, in t's key order. Several tables
  after FROM or USING (`FROM u, v WHERE ...`) join t with each, the WHERE
  applying at the first step holding every table it names, as a FROM of
  three or more relations does (64 columns at most together); `*` is then
  t's columns, then each table's in order. Not yet: a nested SELECT after
  FROM or USING, EXPLAIN of either.
- RETURNING, WITH and ON are reserved words; a SELECT item that is
  NULL is a TEXT NULL, with FROM or without.

Prepared statements:

```sql
PREPARE by_id (INT64) AS SELECT * FROM orders WHERE id = $1;
EXECUTE by_id (42);
PREPARE add (INT64, DECIMAL(12,2), TIMESTAMP) AS
  INSERT INTO orders (id, amount, placed) VALUES ($1, $2, $3);
EXECUTE add (43, 19.5, '2026-11-05 10:00:00');
SHOW PREPARED;
DEALLOCATE by_id;
```

- `PREPARE name [(type, ...)] AS statement` parses a query, INSERT, UPDATE or
  DELETE once, for the session; `EXECUTE name [(value, ...)]` runs it with the
  values as its `$1`, `$2`, ...: a declared type converts its value as a
  column of that type would (a string into a TIMESTAMP, `19.5` into
  DECIMAL(12,2)) or refuses it; an undeclared one is the literal's own type
  (an integer, a DECIMAL with its own places, a string, a boolean), and a
  NULL or an expression needs a declared type. `DEALLOCATE name | ALL`; `SHOW
  PREPARED` lists them with their runs (those that ran to their end).
- Names and types bind at each EXECUTE, as written out they would: a table
  dropped and made again is the new one, and a statement whose table is gone
  fails (PostgreSQL binds at PREPARE and plans again after a change; the
  answers are the same). EXECUTE runs as its statement: its transaction,
  statement memory, timeout, statistics and slow-statement event (which names
  the prepared statement and gives the prepared text's shape) are the
  statement's own.
- At most 512 prepared statements a session (past pgjdbc's default cache of 256;
  a role's session at most its prepared bytes: PostgreSQL clients, above), and
  64 MiB of their texts and parses together, counted against the memory
  budget; they last until DEALLOCATE or the session's end, never only a
  transaction (SHOW MEMORY's
  `prepared` row: every session's). The C API has the
  same: `imdb_prepare`, `imdb_execute` (parameters as `imdb_value`s; an
  EXECUTE without values takes the API's as given),
  `imdb_deallocate`, and `imdb_describe` (a prepared statement's result
  columns and each `$n`'s type, read at the session's read point without
  reading a row or changing its transaction; `imdb_prepare_ex` declares the
  types, as PREPARE name (type, ...) does: a TEXT's width 1 declares a VARCHAR,
  which beside a CHAR(n) column compares as a CHAR, PostgreSQL's varchar). Not
  yet: EXPLAIN EXECUTE. In a format-2 copy `imdb_insert` takes a CHAR(n) value
  already padded to n characters: an unpadded one is refused by name (pad it,
  or write it through SQL, which pads).

Import and export, CSV (COPY):

```sh
imagedb sql DIR -c "COPY orders FROM STDIN (HEADER)" < orders.csv
imagedb sql DIR -c "COPY orders TO STDOUT (HEADER)" > orders.csv
imagedb sql DIR -c "COPY (SELECT id, amount FROM orders WHERE amount > 100 ORDER BY id) TO STDOUT" > big.csv
```

In a script (`-f`, piped input) or the REPL, the data follows the statement, from the next line to a line `\.`:

```sql
COPY orders (id, amount) FROM STDIN;
1,19.50
2,"7.25"
\.
SELECT COUNT(*) FROM orders;
```

- `COPY t [(cols)] FROM STDIN [(option, ...)]` and `COPY t [(cols)] | (query) TO STDOUT [(option, ...)]`. No file name
  in SQL, ever (a statement's text may come from anyone who can send SQL): the operator's files go through the CLI's
  redirections, a script's inline data, or the C API's stream (`imdb_session_copy_io`, a reader and a writer).
- CSV (RFC 4180), strictly: a field quoted or not, `""` a quote inside quotes, a newline only inside quotes; records end
  with LF or CR LF, one style a stream, the last with the stream if it has no line end. An unquoted empty field is
  NULL, a quoted one (`""`) the empty string. Each value by its column's literal rules, exact or refused: INT64, DECIMAL
  to the column's places, FLOAT64, TEXT (strict UTF-8, no NUL), BOOL `true` or `false`, TIMESTAMP
  `YYYY-MM-DD HH:MM:SS[.ffffff]`. A byte-order mark is refused. An error names the line and the column, never a value.
  A script's data ends at a line that is exactly `\.` (a quoted `"\."` is data, and `\. ` with a space is data too).
- Options: `HEADER [TRUE | FALSE]` (the first record names the columns, in order, any case: checked, never used to
  reorder); `DELIMITER 'c'` (one ASCII byte, not a quote, CR or LF); `FORMAT csv | text` (PostgreSQL's text format: a tab, `\N`, its escapes, and `NULL 's'`; a bare COPY is CSV, but text through the PostgreSQL front end, PostgreSQL's default); `BATCH n` and `SKIP n`
  (FROM).
- One transaction by default, inside BEGIN ... COMMIT the transaction's own rows. A load larger than one transaction
  (1,048,576 rows, 768 MiB) needs `BATCH n`: a commit every n rows, outside a transaction; a failure then says how many
  rows earlier batches committed and the `SKIP n` that resumes after them (SKIP counts data records, after the header).
  Rows go through INSERT's own path: the same checks, the same log records (no new op); a replica applies them as any.
- COPY TO writes the header under HEADER, then each row as SELECT renders its values; a field is quoted when it holds the
  delimiter, a quote, CR or LF, is empty, or is `\.`; NULL is the empty unquoted field. Its count goes to stderr, so
  stdout is the data alone. A table's rows (`COPY t [(cols)] TO STDOUT`, any of its columns) are walked, never held:
  a table of any size is exported within the segment cache's budget and a 64 KiB buffer, whatever `statement_memory`
  says. They come in the lake's order, the same on every copy at a commit: the table's segments, then the rows not yet
  in one, each row where its current version was written (a changed row after the rest; a CHECKPOINT keeps the order,
  a COMPACT may change it), as PostgreSQL's COPY writes its heap's order. For an order, a query: `COPY (SELECT ...
  ORDER BY id) TO STDOUT`, whose rows are its result, under `statement_memory` (a larger one is refused: export it in
  key ranges). A COPY TO that fails part way (a cancel, the writer, a segment's load) leaves what it wrote, and the
  statement fails: what the client holds is not the table.

Logical dump (`imagedb dump`): every table and view at one commit, as one script that `imagedb sql -f` restores into an empty
database, of either digest algorithm:

```sh
imagedb dump DIR > dump.sql      # a live primary's or a replica's: it opens read-only
imagedb init NEW && imagedb sql NEW -f dump.sql
```

- The first line names the commit (and its head and the database's digest algorithm); then each live table by name:
  its `CREATE TABLE` (types, PRIMARY KEY, SUBJECT, NOT NULL, RETENTION), its rows as `COPY t FROM STDIN (FORMAT csv, BATCH n)` data
  ended by `\.` (walked, as COPY TO's), its indexes; after the tables, each live view by id (`CREATE VIEW v (cols) AS
  query`, its text as written); the last line the totals. A dump cut short has no totals line.
- A dump holds the tables' current rows: no history, no dropped table, no key, no retention clock. A replica's dump at
  its primary's commit is the primary's, byte for byte.
- `--batch N` (default 10,000) is each table's `BATCH`: a restore commits every N rows, so a table larger than one
  transaction restores; a batch must fit one (1,048,576 rows, 768 MiB). A restore that fails part way leaves the
  batches it committed: remove the database and start again.
- The `COPY` lines name `FORMAT csv` (from 2026-11-30): a bare `COPY` (no `FORMAT`) is CSV in `imagedb sql`, through
  IMDBWIR1 and at the API, but PostgreSQL's text format through the PostgreSQL front end (psql, pgbench, any v3 client),
  as PostgreSQL's own default. A dump written before then has bare `COPY` lines: restore it with `imagedb sql -f`, never
  through psql, where its CSV NULLs (an empty field) would read as empty strings.
- Refused: a table whose retention is not a whole number of seconds (an API's may be finer; `RETENTION` cannot spell it).

## Validation

```sh
make test        # lint, unit suite in two modes (SIMD; scalar + one thread), integration + rejection scripts
make san         # the same under ASan + UBSan + LeakSanitizer
make tsan        # ThreadSanitizer (clang): pool tests and the unit suite
make faults      # every fault point of the crash scenarios (t_fault.c), on the build disk
make ct          # constant-time check of Ed25519 signing (clang MemorySanitizer)
make fuzz-run    # libFuzzer, 60 s per decoder, seeds from a real database
make bench       # kernels and engine; sync=0, so commit times are not durable latency
make whole       # root, a quiet machine: imagedb, SQLite and PostgreSQL at equal durability (docs/bench-2026-10-24.md)
make oracle      # build/oracle: imagedb's answers against reference engines (tests/oracle)
build/test_unit vectors   # the format's canonical vectors (fixed inputs), and build/imagedb-audit vectors derives them again
bash tests/oracle/run.sh build/oracle --seeds 1-100   # root, docker: SQLite, PostgreSQL, MySQL, MariaDB, SQL Server
build/test_unit review                                 # the regressions of the 2026-10-21 review
build/test_unit round3                                 # the regressions of the 2026-10-22 review
bash tests/integration/audit_reject.sh build/imagedb   # cases A-Y
IMDB_CRASH_OK=1 bash tests/crash/power_cut.sh build/imagedb   # root: real power-cut states (dm-log-writes on a
                                                             # loop device; a udev rule in /run hides the devices
                                                             # from the desktop and is removed at exit)
```

The unit tests use OpenSSL as an independent oracle, and the benchmark driver
(`make whole`) links SQLite and libpq; the engine links none of them. The SQL
oracle (`make oracle`, tests/oracle) runs the same generated statements on imagedb and on SQLite,
PostgreSQL, MySQL, MariaDB and SQL Server (the four servers in private containers) and compares every
answer after normalisation; it links their client libraries, the engine does not. Current
review results and unavailable validation targets are recorded in
docs/review-2026-10-22.md. Earlier full matrix runs
in the plan documents (not published: below) apply to their frozen source versions, not automatically
to the latest code. Performance numbers there were measured on a laptop, mostly
under the powersave governor. The comparison with SQLite and PostgreSQL at equal
durability is docs/bench-2026-10-23.md: one machine,
one client, its caveats next to its numbers. The head-to-head after CREATE INDEX,
with ordered access on the key in all three engines, is
docs/bench-2026-10-24.md.

## License

imagedb is licensed under the [Apache License 2.0](LICENSE). The vendored Monocypher 4.0.3
(`src/vendor/monocypher`) keeps its own licence, BSD-2-Clause or CC0-1.0 at your choice
([LICENCE.md](src/vendor/monocypher/LICENCE.md)).

## Not in this repository

Kept by the author, on purpose:
- The documents: every Markdown file but this README and Monocypher's, so design.md, proposals.md,
  deferred.md, alternatives.md, CLAUDE.md and the reports under docs/ (the reviews, the benchmark
  reports, the CVE study). The code and the tests cite them. The raw runs and scripts beside the
  reports under docs/ are here.
- The ten-configuration head-to-head of 2026-10-26 (`docs/bench-2026-10-26-ten.md` and its raw
  runs). It includes SQL Server, whose licence requires Microsoft's prior written approval to publish
  benchmark results. Other documents still cite it.
- The working records: the session plan logs (`docs/plan-round2.md`, `docs/plan-round3.md`, which other
  documents cite as the plan log) and the two external reviews (`docs/imagedb-feedback-*.md`).
