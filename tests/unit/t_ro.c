/* N2a slice 3a: READ ONLY transactions (BEGIN, START TRANSACTION, SET TRANSACTION, SET SESSION CHARACTERISTICS,
 * default_transaction_read_only), held to PostgreSQL 14's answers (.work/scratch/fe/pgro: pgro.sql, pgro2.sql): every
 * write form refused (IMDB_ERR_READ_ONLY, 25006) whatever it would touch, nothing logged; what PostgreSQL takes taken; the
 * order of the refusals (a missing name first, then the access mode, then a privilege); SET TRANSACTION's rules; SHOW of a
 * setting; every statement kind classified; the backstop behind the gates and its lifetime (an expiry's commit after a
 * read-only statement, another session's write, a parked transaction). */
#include <stdlib.h>

#include "../../src/db_internal.h"
#include "../../src/sql.h"
#include "../../src/sql_internal.h"
#include "thelp.h"

static int srun(imdb_session *s, const char *sql)
{
    imdb_result r;
    imdb_err_clear(&g_e);
    int rc = imdb_exec_one(s, sql, strlen(sql), NULL, 0, &r, &g_e);
    if (!rc) imdb_result_free(&r);
    return rc;
}

/* a one-row, one-column result's text (SHOW's), or "" */
static const char *stext(imdb_session *s, const char *sql, char *out, size_t n)
{
    imdb_result r;
    imdb_err_clear(&g_e);
    out[0] = 0;
    if (imdb_exec_one(s, sql, strlen(sql), NULL, 0, &r, &g_e)) return out;
    if (r.nrows == 1 && r.ncols == 1 && !r.cells[0].null)
        snprintf(out, n, "%.*s", (int)r.cells[0].v.len, (const char *)r.cells[0].v.s);
    imdb_result_free(&r);
    return out;
}

static int64_t sval(imdb_session *s, const char *sql)
{
    imdb_result r;
    imdb_err_clear(&g_e);
    if (imdb_exec_one(s, sql, strlen(sql), NULL, 0, &r, &g_e) || r.nrows != 1) return INT64_MIN;
    int64_t v = r.cells[0].null ? INT64_MIN : r.cells[0].v.i;
    imdb_result_free(&r);
    return v;
}

#define SRUN(s, sql)                                                                                                   \
    do {                                                                                                               \
        if (srun(s, sql)) {                                                                                            \
            char m_[900];                                                                                              \
            snprintf(m_, sizeof m_, "%s -> %s", sql, g_e.msg);                                                         \
            test_fail(__FILE__, __LINE__, m_);                                                                         \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

/* sql fails with want (and logs nothing), or the test fails */
#define WANT(s, sql, want)                                                                                             \
    do {                                                                                                               \
        uint64_t q_ = (s)->db->seq;                                                                                    \
        int rc_ = srun(s, sql);                                                                                        \
        if (rc_ != (want) || (s)->db->seq != q_) {                                                                     \
            char m_[900];                                                                                              \
            snprintf(m_, sizeof m_, "%s: want %d, got %d (%s), commits %llu -> %llu", sql, want, rc_, g_e.msg,         \
                     (unsigned long long)q_, (unsigned long long)(s)->db->seq);                                        \
            test_fail(__FILE__, __LINE__, m_);                                                                         \
        }                                                                                                              \
    } while (0)

#define SHOWS(s, sql, want)                                                                                            \
    do {                                                                                                               \
        char b_[128];                                                                                                  \
        if (strcmp(stext(s, sql, b_, sizeof b_), want)) {                                                              \
            char m_[600];                                                                                              \
            snprintf(m_, sizeof m_, "%s: want '%s', got '%s' (%s)", sql, want, b_, g_e.msg);                           \
            test_fail(__FILE__, __LINE__, m_);                                                                         \
        }                                                                                                              \
    } while (0)

static long cp_rd(void *arg, char *buf, size_t cap)
{
    int *k = arg;
    static const char rows[] = "9,nine\n";
    if ((*k)++ || cap < sizeof rows) return 0;
    memcpy(buf, rows, sizeof rows - 1);
    return (long)(sizeof rows - 1);
}

static int cp_wr(void *arg, const char *buf, size_t len)
{
    (void)arg, (void)buf, (void)len;
    return 0;
}

static int g_cpk;

static imdb_db *ro_setup(imdb_session *a, imdb_session *b)
{
    const char *dir = test_tmpdir();
    imdb_err e = {0};
    if (imdb_init(dir, false, NULL, &e)) return NULL;
    imdb_open_opts o = {.sync = 0};
    imdb_db *db = NULL;
    if (imdb_open(dir, &o, &db, &e)) return NULL;
    imdb_session_init(a, db);
    imdb_session_init(b, db);
    g_cpk = 0;
    imdb_session_copy_io(a, cp_rd, cp_wr, &g_cpk);
    if (srun(a, "CREATE TABLE t (id INT64 PRIMARY KEY, v TEXT)") || srun(a, "CREATE INDEX t_v ON t (v)") ||
        srun(a, "CREATE SEQUENCE s") || srun(a, "INSERT INTO t VALUES (1, 'a'), (2, 'b')") ||
        srun(a, "CREATE TABLE e (id INT64 PRIMARY KEY)") || srun(a, "CREATE ROLE r")) {
        imdb_close(db);
        return NULL;
    }
    return db;
}

static void ro_close(imdb_db *db, imdb_session *a, imdb_session *b)
{
    imdb_session_close(a);
    imdb_session_close(b);
    imdb_close(db);
}

/* every statement kind classified (a later kind refused until it is) */
static void t_ro_kinds(void)
{
    for (int k = 1; k < ST__END; k++) {
        if (imdb_ro_kind_need(k) < 0) {
            char m[64];
            snprintf(m, sizeof m, "statement kind %d not classified", k);
            test_fail(__FILE__, __LINE__, m);
        }
    }
    SOFT(imdb_ro_kind_need(ST__END) < 0 && imdb_ro_kind_need(0) < 0);
}

/* the write forms, each refused in a READ ONLY block and under the session's default, nothing logged and the block going
 * on (PostgreSQL's: a refused statement aborts its block; imagedb's engine keeps it, its server's front end aborts it) */
static const char *const g_writes[] = {
    "INSERT INTO t VALUES (3, 'c')",
    "INSERT INTO t SELECT id + 10, v FROM t WHERE id > 99", /* of no row */
    "INSERT INTO t VALUES (1, 'a') ON CONFLICT (id) DO NOTHING",
    "UPDATE t SET v = 'x' WHERE id = 99", /* of no row */
    "UPDATE t SET v = 'x'",
    "DELETE FROM t WHERE id = 99",
    "DELETE FROM t",
    "UPDATE t SET v = 'x' FROM e WHERE t.id = e.id",
    "DELETE FROM t USING e WHERE t.id = e.id",
    "WITH q AS (SELECT 5 AS id) INSERT INTO t SELECT id, 'q' FROM q",
    "INSERT INTO t VALUES (4, 'd') RETURNING id",
    "COPY t FROM STDIN",
    "SELECT * FROM t FOR UPDATE",
    "SELECT * FROM t WHERE id = 99 FOR UPDATE", /* matching nothing */
    "SELECT nextval('s')",
    "SELECT id, nextval('s') FROM t",
    "CREATE TABLE u (id INT64 PRIMARY KEY)",
    "CREATE INDEX t_v2 ON t (v)",
    "DROP INDEX t_v",
    "DROP TABLE e",
    "ALTER TABLE t ADD COLUMN z INT64",
    "ALTER TABLE t SET RETENTION 7 DAYS",
    "CREATE VIEW tv AS SELECT id FROM t",
    "CREATE SEQUENCE s2",
    "DROP SEQUENCE s",
    "CREATE TYPE mood AS ENUM ('a', 'b')",
    "CREATE ROLE r2",
    "ALTER ROLE r LOGIN",
    "DROP ROLE r",
    "GRANT SELECT ON t TO r",
    "REVOKE SELECT ON t FROM r",
    "ERASE SUBJECT 'x'",
    "ERASE FROM t WHERE id = 1",
    "ERASE ROLE r",
    "COMPACT t PURGE BEFORE 1",
    "INSERT INTO public.t VALUES (30, 'pt')", /* E4's qualified target: the name resolves to t first */
    "UPDATE public.t SET v = 'x' WHERE id = 99",
    "DELETE FROM public.t WHERE id = 99",
    "COPY public.t FROM STDIN",
    "TRUNCATE t", /* s94: refused at its start, whatever it names (PostgreSQL's PreventCommandIfReadOnly) */
    "TRUNCATE TABLE e, public.t",
    "TRUNCATE nosuch",
};

static void t_ro_writes(void)
{
    imdb_session a, b;
    imdb_db *db = ro_setup(&a, &b);
    CHECK(db);
    if (!db) return;
    int n = (int)(sizeof g_writes / sizeof *g_writes);
    for (int mode = 0; mode < 2; mode++) {
        if (mode) SRUN(&a, "SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY");
        for (int i = 0; i < n; i++) {
            /* the statements that commit on their own run outside a block (in one, imagedb's "commits on its own"
             * would answer: the access mode decides first, so both modes refuse them by it) */
            if (!mode) SRUN(&a, "BEGIN READ ONLY");
            WANT(&a, g_writes[i], IMDB_ERR_READ_ONLY);
            if (!mode) {
                CHECK(a.txn.open && !a.txn.doomed);
                SRUN(&a, "ROLLBACK");
            }
            CHECK(!db->ro_stmt);
        }
        CHECK(sval(&a, "SELECT COUNT(*) FROM t") == 2 && g_cpk == 0); /* COPY asked for no data */
    }
    /* the server's question before a COPY's upload: refused under the mode for any session (an enforced one's gate_write too) */
    CHECK(!imdb_copy_in_open(&a, "COPY t FROM STDIN", 17));
    SRUN(&a, "SET SESSION CHARACTERISTICS AS TRANSACTION READ WRITE");
    CHECK(imdb_copy_in_open(&a, "COPY t FROM STDIN", 17));
    SRUN(&a, "INSERT INTO t VALUES (3, 'c')");
    CHECK(sval(&a, "SELECT COUNT(*) FROM t") == 3);
    ro_close(db, &a, &b);
}

/* what a read-only transaction takes (PostgreSQL 14 takes each, or imagedb's own reads) */
static void t_ro_taken(void)
{
    imdb_session a, b;
    imdb_db *db = ro_setup(&a, &b);
    CHECK(db);
    if (!db) return;
    static const char *const in_block[] = {
        "SELECT * FROM t", "SELECT COUNT(*) FROM t", "SELECT CASE WHEN 1 = 0 THEN nextval('s') END AS x",
        "EXPLAIN UPDATE t SET v = 'y'", "EXPLAIN DELETE FROM t", "EXPLAIN SELECT * FROM t FOR UPDATE",
        "PREPARE w AS INSERT INTO t VALUES (6, 'f')", "DEALLOCATE w", "SAVEPOINT p", "ROLLBACK TO p", "RELEASE p",
        "SET statement_timeout = 1000", "SET statement_timeout = 0", "SHOW TABLES", "SHOW transaction_read_only",
        "COPY t TO STDOUT", "SELECT * FROM t AS OF 3", "SET TRANSACTION READ ONLY",
        "ANALYZE t", "ANALYZE", /* s97: of no effect (VACUUM: no block's, below) */
    };
    SRUN(&a, "BEGIN READ ONLY");
    for (size_t i = 0; i < sizeof in_block / sizeof *in_block; i++) {
        uint64_t q = db->seq;
        if (srun(&a, in_block[i]) || db->seq != q) {
            char m[600];
            snprintf(m, sizeof m, "%s: %s", in_block[i], g_e.msg);
            test_fail(__FILE__, __LINE__, m);
        }
    }
    SRUN(&a, "PREPARE w AS INSERT INTO t VALUES (6, 'f')"); /* PostgreSQL's: PREPARE taken, its EXECUTE refused */
    WANT(&a, "EXECUTE w", IMDB_ERR_READ_ONLY);
    SRUN(&a, "COMMIT");
    SRUN(&a, "DEALLOCATE w");
    /* autocommit under the session's default: CHECKPOINT, COMPACT and VERIFY run (no answer changes) */
    SRUN(&a, "SET default_transaction_read_only = on");
    {
        uint64_t q0 = db->seq; /* a statement calling nextval writes by its shape: its unreached call, nothing logged */
        SRUN(&a, "SELECT CASE WHEN 1 = 0 THEN nextval('s') END AS x");
        CHECK(db->seq == q0 && !db->ro_stmt);
    }
    SRUN(&a, "CHECKPOINT");
    SRUN(&a, "COMPACT t");
    SRUN(&a, "VERIFY");
    SRUN(&a, "VACUUM ANALYZE t"); /* s97: PostgreSQL 14's COMMAND_OK_IN_READ_ONLY_TXN; nothing logged */
    SRUN(&a, "VACUUM");
    SRUN(&a, "SELECT * FROM t");
    SRUN(&a, "SET default_transaction_read_only = 'off'");
    SRUN(&a, "INSERT INTO t VALUES (3, 'c')");
    ro_close(db, &a, &b);
}

/* PostgreSQL 14's order (pgro2-pg.out): a name no table holds first (its own error), then the access mode, then a
 * privilege the role lacks; a sequence's name before nextval's mode */
static void t_ro_order(void)
{
    imdb_session a, b;
    imdb_db *db = ro_setup(&a, &b);
    CHECK(db);
    if (!db) return;
    SRUN(&a, "BEGIN READ ONLY");
    WANT(&a, "INSERT INTO nosuch VALUES (1)", IMDB_ERR_NOTFOUND);
    WANT(&a, "SELECT nextval('nosuch')", IMDB_ERR_NOTFOUND);
    WANT(&a, "SELECT * FROM nosuch FOR UPDATE", IMDB_ERR_NOTFOUND);
    SRUN(&a, "ROLLBACK");
    b.enforce = true; /* a role holding nothing: the access mode first */
    b.role = imdb_role_by_name(db, "r")->id;
    SRUN(&b, "BEGIN READ ONLY");
    WANT(&b, "INSERT INTO t VALUES (7, 'g')", IMDB_ERR_READ_ONLY);
    WANT(&b, "CREATE TABLE u (id INT64 PRIMARY KEY)", IMDB_ERR_READ_ONLY); /* before Gate A's superuser rule */
    WANT(&b, "SELECT * FROM t", IMDB_ERR_PRIVILEGE); /* a read: its privilege */
    SRUN(&b, "ROLLBACK");
    WANT(&b, "INSERT INTO t VALUES (7, 'g')", IMDB_ERR_PRIVILEGE); /* read-write: the privilege */
    ro_close(db, &a, &b);
}

/* the modes' grammar and SET TRANSACTION's rules (PostgreSQL 14's, but a mode named twice or contradicted refused) */
static void t_ro_modes(void)
{
    imdb_session a, b;
    imdb_db *db = ro_setup(&a, &b);
    CHECK(db);
    if (!db) return;
    static const char *const taken[] = {
        "BEGIN READ ONLY", "BEGIN READ WRITE", "BEGIN TRANSACTION READ ONLY", "BEGIN WORK ISOLATION LEVEL SERIALIZABLE",
        "START TRANSACTION", "START TRANSACTION READ ONLY, ISOLATION LEVEL SERIALIZABLE",
        "START TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY", "BEGIN NOT DEFERRABLE", "BEGIN DEFERRABLE",
        "BEGIN ISOLATION LEVEL SERIALIZABLE, DEFERRABLE", "BEGIN READ ONLY DEFERRABLE",
        "BEGIN ISOLATION LEVEL READ UNCOMMITTED, READ ONLY, NOT DEFERRABLE",
    };
    for (size_t i = 0; i < sizeof taken / sizeof *taken; i++) {
        SRUN(&a, taken[i]);
        SRUN(&a, "ROLLBACK");
    }
    static const char *const syntax[] = {
        "BEGIN READ ONLY,", "BEGIN READ ONLY READ ONLY", "BEGIN READ ONLY, READ WRITE",
        "BEGIN ISOLATION LEVEL SERIALIZABLE ISOLATION LEVEL READ COMMITTED", "BEGIN DEFERRABLE NOT DEFERRABLE",
        "BEGIN READ", "BEGIN , READ ONLY", "START TRANSACTION READ", "SET SESSION CHARACTERISTICS AS TRANSACTION",
        "SET SESSION CHARACTERISTICS TRANSACTION READ ONLY", "SET TRANSACTION", "SHOW TRANSACTION ISOLATION LEVEL x",
        "SHOW",
    };
    for (size_t i = 0; i < sizeof syntax / sizeof *syntax; i++) WANT(&a, syntax[i], IMDB_ERR_SYNTAX);
    /* DEFERRABLE where it binds: refused by name */
    WANT(&a, "BEGIN ISOLATION LEVEL SERIALIZABLE, READ ONLY, DEFERRABLE", IMDB_ERR_UNSUPPORTED);
    CHECK(!a.txn.open);
    WANT(&a, "SET SESSION CHARACTERISTICS AS TRANSACTION DEFERRABLE", IMDB_ERR_UNSUPPORTED);
    SRUN(&a, "BEGIN ISOLATION LEVEL SERIALIZABLE, DEFERRABLE");
    WANT(&a, "SET TRANSACTION READ ONLY", IMDB_ERR_UNSUPPORTED);
    SRUN(&a, "ROLLBACK");
    /* SET TRANSACTION READ ONLY keeps the level (the advisor's 18:1x: st->iso 0 had reset it) */
    SRUN(&a, "BEGIN ISOLATION LEVEL SERIALIZABLE");
    SRUN(&a, "SET TRANSACTION READ ONLY");
    CHECK(a.txn.iso == IMDB_ISO_SERIALIZABLE && a.txn.ro);
    SHOWS(&a, "SHOW TRANSACTION ISOLATION LEVEL", "serializable");
    SRUN(&a, "ROLLBACK");
    /* READ ONLY at any point; the writes before it commit */
    SRUN(&a, "BEGIN");
    SRUN(&a, "INSERT INTO t VALUES (3, 'c')");
    SRUN(&a, "SELECT nextval('s')");
    SRUN(&a, "SET TRANSACTION READ ONLY");
    WANT(&a, "INSERT INTO t VALUES (4, 'd')", IMDB_ERR_READ_ONLY);
    WANT(&a, "SELECT nextval('s')", IMDB_ERR_READ_ONLY);
    WANT(&a, "SET TRANSACTION READ WRITE", IMDB_ERR_STATE); /* after a statement: PostgreSQL's 25001 */
    uint64_t q = db->seq;
    SRUN(&a, "COMMIT");
    CHECK(db->seq == q + 1 && sval(&a, "SELECT COUNT(*) FROM t") == 3 && sval(&a, "SELECT currval('s')") == 1);
    /* READ WRITE before any statement; a level after one only if it is the same */
    SRUN(&a, "BEGIN READ ONLY");
    SRUN(&a, "SET TRANSACTION READ WRITE");
    SRUN(&a, "INSERT INTO t VALUES (4, 'd')");
    SRUN(&a, "SET TRANSACTION READ WRITE"); /* already: taken */
    SRUN(&a, "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"); /* its own level (the default's) */
    WANT(&a, "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE", IMDB_ERR_STATE);
    SRUN(&a, "ROLLBACK");
    WANT(&a, "SET TRANSACTION READ ONLY", IMDB_ERR_STATE); /* outside a block (PostgreSQL warns and does nothing) */
    /* the session's defaults: a block naming none and every autocommit statement */
    SRUN(&a, "SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL SERIALIZABLE, READ ONLY");
    SRUN(&a, "BEGIN");
    CHECK(a.txn.iso == IMDB_ISO_SERIALIZABLE && a.txn.ro);
    SRUN(&a, "ROLLBACK");
    SRUN(&a, "BEGIN READ WRITE"); /* named: wins */
    SRUN(&a, "INSERT INTO t VALUES (5, 'e')");
    SRUN(&a, "COMMIT");
    SRUN(&a, "SET default_transaction_read_only = off");
    SRUN(&a, "SET default_transaction_isolation = 'read uncommitted'");
    SRUN(&a, "BEGIN");
    CHECK(a.txn.iso == IMDB_ISO_READ_COMMITTED && a.txn.iso_unc && !a.txn.ro);
    SHOWS(&a, "SHOW transaction_isolation", "read uncommitted");
    SRUN(&a, "COMMIT");
    WANT(&a, "SET default_transaction_read_only = maybe", IMDB_ERR_INVALID);
    ro_close(db, &a, &b);
}

/* SHOW name: the settings SET takes, the modes, PostgreSQL's fixed ones (the front end's ParameterStatus: t_server ties
 * them); a time in PostgreSQL's units; an unknown name NOTFOUND */
static void t_ro_show(void)
{
    imdb_session a, b;
    imdb_db *db = ro_setup(&a, &b);
    CHECK(db);
    if (!db) return;
    SHOWS(&a, "SHOW transaction_isolation", "repeatable read"); /* imagedb's default: snapshot isolation */
    SHOWS(&a, "SHOW TRANSACTION ISOLATION LEVEL", "repeatable read");
    SHOWS(&a, "SHOW default_transaction_isolation", "repeatable read");
    SHOWS(&a, "SHOW transaction_read_only", "off");
    SHOWS(&a, "SHOW default_transaction_read_only", "off");
    SRUN(&a, "START TRANSACTION ISOLATION LEVEL READ COMMITTED, READ ONLY");
    SHOWS(&a, "SHOW transaction_isolation", "read committed");
    SHOWS(&a, "SHOW transaction_read_only", "on");
    SHOWS(&a, "SHOW default_transaction_read_only", "off");
    SRUN(&a, "ROLLBACK");
    static const struct { uint32_t ms; const char *text; } tm[] = {
        {0, "0"}, {1, "1ms"}, {1500, "1500ms"}, {30000, "30s"}, {90000, "90s"}, {60000, "1min"}, {3600000, "1h"},
        {86400000, "1d"}, {5400000, "90min"}, {7200000, "2h"},
    };
    for (size_t i = 0; i < sizeof tm / sizeof *tm; i++) {
        char set[96];
        snprintf(set, sizeof set, "SET statement_timeout = %u", tm[i].ms);
        SRUN(&a, set);
        SHOWS(&a, "SHOW statement_timeout", tm[i].text);
    }
    SRUN(&a, "SET statement_timeout = 0");
    SRUN(&a, "SET idle_in_transaction_timeout = 2000");
    SHOWS(&a, "SHOW idle_in_transaction_timeout", "2s");
    SRUN(&a, "SET statement_row_limit = 77");
    SHOWS(&a, "SHOW statement_row_limit", "77");
    SRUN(&a, "SET access_path = scan");
    SHOWS(&a, "SHOW access_path", "scan");
    SHOWS(&a, "SHOW join_plan", "auto");
    SHOWS(&a, "SHOW cross_check", "off");
    SHOWS(&a, "SHOW server_version", "14.0 (imagedb)");
    SHOWS(&a, "SHOW server_version_num", "140000");
    SHOWS(&a, "SHOW DateStyle", "ISO, MDY");
    SHOWS(&a, "SHOW datestyle", "ISO, MDY");
    SHOWS(&a, "SHOW IntervalStyle", "postgres");
    SHOWS(&a, "SHOW integer_datetimes", "on");
    SHOWS(&a, "SHOW standard_conforming_strings", "on");
    SHOWS(&a, "SHOW server_encoding", "UTF8");
    SHOWS(&a, "SHOW client_encoding", "UTF8");
    SHOWS(&a, "SHOW max_identifier_length", "63");
    SHOWS(&a, "SHOW is_superuser", "on"); /* the embedded caller, the CLI */
    b.enforce = true;
    b.role = imdb_role_by_name(db, "r")->id;
    SHOWS(&b, "SHOW is_superuser", "off");
    SHOWS(&b, "SHOW transaction_read_only", "off"); /* a role's: its own session */
    b.caps.stmt_ms = 5000, b.caps.row_limit = 1000; /* the server's caps for a role (its own settings 0) */
    SHOWS(&b, "SHOW statement_timeout", "5s");
    SHOWS(&b, "SHOW statement_row_limit", "1000");
    SHOWS(&a, "SHOW statement_timeout", "0"); /* the embedded caller: no cap */
    b.caps.stmt_ms = 0, b.caps.row_limit = 0;
    SHOWS(&a, "SHOW TIME ZONE", "UTC");
    /* the column by the setting's own spelling */
    imdb_result r;
    CHECK(imdb_exec_one(&a, "SHOW datestyle", 14, NULL, 0, &r, &g_e) == 0);
    CHECK(r.ncols == 1 && !strcmp(r.names[0], "DateStyle"));
    imdb_result_free(&r);
    CHECK(imdb_exec_one(&a, "SHOW TRANSACTION ISOLATION LEVEL", 32, NULL, 0, &r, &g_e) == 0);
    CHECK(r.ncols == 1 && !strcmp(r.names[0], "transaction_isolation"));
    imdb_result_free(&r);
    WANT(&a, "SHOW nosuch_setting", IMDB_ERR_NOTFOUND);
    SHOWS(&a, "SHOW search_path", "\"$user\", public"); /* s109: PostgreSQL's default, taken as SET is (one schema) */
    SHOWS(&a, "SHOW application_name", ""); /* slice 3b: a setting now (the CLI's and the API's none) */
    /* the describe the front end's Parse asks for: the run's column, no row, nothing run */
    imdb_result d;
    imdb_result_init(&d);
    CHECK(imdb_show_describe(&a, "SHOW DateStyle", 14, &d, &g_e) == 0);
    CHECK(d.has_rows && d.ncols == 1 && d.nrows == 0 && !strcmp(d.names[0], "DateStyle"));
    imdb_result_free(&d);
    imdb_result_init(&d);
    CHECK(imdb_show_describe(&a, "SHOW nosuch", 11, &d, &g_e) == IMDB_ERR_NOTFOUND);
    imdb_result_free(&d);
    ro_close(db, &a, &b);
}

/* a pool's role (enforced, not a superuser): every new statement its own session's (Gate A's NEED_ANY, set_open's), a
 * read on a granted table in a READ ONLY block, its writes refused by the mode before its privileges */
static void t_ro_role(void)
{
    imdb_session a, b;
    imdb_db *db = ro_setup(&a, &b);
    CHECK(db);
    if (!db) return;
    SRUN(&a, "GRANT SELECT ON t TO r");
    b.enforce = true;
    b.role = imdb_role_by_name(db, "r")->id;
    SRUN(&b, "SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL SERIALIZABLE, READ ONLY");
    SHOWS(&b, "SHOW default_transaction_read_only", "on");
    SHOWS(&b, "SHOW default_transaction_isolation", "serializable");
    CHECK(sval(&b, "SELECT COUNT(*) FROM t") == 2);
    WANT(&b, "INSERT INTO t VALUES (8, 'h')", IMDB_ERR_READ_ONLY);
    SRUN(&b, "SET default_transaction_read_only = off");
    SRUN(&b, "SET default_transaction_isolation = 'read committed'");
    WANT(&b, "INSERT INTO t VALUES (8, 'h')", IMDB_ERR_PRIVILEGE);
    SRUN(&b, "START TRANSACTION ISOLATION LEVEL SERIALIZABLE, READ ONLY");
    SHOWS(&b, "SHOW TRANSACTION ISOLATION LEVEL", "serializable");
    CHECK(sval(&b, "SELECT COUNT(*) FROM t") == 2);
    SRUN(&b, "SET TRANSACTION READ ONLY");
    WANT(&b, "DELETE FROM t", IMDB_ERR_READ_ONLY);
    SRUN(&b, "ROLLBACK");
    SRUN(&b, "BEGIN");
    SRUN(&b, "SET TRANSACTION READ ONLY");
    SHOWS(&b, "SHOW transaction_read_only", "on");
    SRUN(&b, "COMMIT");
    ro_close(db, &a, &b);
}

/* a READ ONLY block holding writes (PostgreSQL's: SET TRANSACTION READ ONLY after them), parked while another session
 * writes and replayed under the mode at its next statement: its own row seen, its next write refused, its COMMIT
 * committing the writes made before the mode (the advisor's 20:4x: the flag set after the swap-in, not before) */
static void t_ro_parked(void)
{
    imdb_session a, b;
    imdb_db *db = ro_setup(&a, &b);
    CHECK(db);
    if (!db) return;
    SRUN(&a, "BEGIN");
    SRUN(&a, "INSERT INTO t VALUES (20, 'p')");
    SRUN(&a, "SET TRANSACTION READ ONLY");
    SRUN(&b, "INSERT INTO t VALUES (21, 'q')"); /* parks a */
    CHECK(sval(&a, "SELECT COUNT(*) FROM t WHERE id = 20") == 1); /* its own row, its ops replayed */
    WANT(&a, "INSERT INTO t VALUES (22, 'r')", IMDB_ERR_READ_ONLY);
    SRUN(&b, "UPDATE t SET v = 'z' WHERE id = 21");
    CHECK(!db->ro_stmt);
    uint64_t q = db->seq;
    SRUN(&a, "COMMIT");
    CHECK(db->seq == q + 1);
    CHECK(sval(&b, "SELECT COUNT(*) FROM t WHERE id IN (20, 21)") == 2 && sval(&b, "SELECT COUNT(*) FROM t WHERE id = 22") == 0);
    ro_close(db, &a, &b);
}

/* a copy that cannot write (a replica, a read-only open) says so: transaction_read_only on whatever the session's mode,
 * in_hot_standby on for a replica alone (PostgreSQL's standby's answers; the advisor's 21:1x) */
static void t_ro_copies(void)
{
    const char *dir = test_tmpdir();
    char p[700], r[700];
    snprintf(p, sizeof p, "%s/p", dir);
    snprintf(r, sizeof r, "%s/r", dir);
    imdb_err e = {0};
    CHECK(imdb_init(p, false, NULL, &e) == 0 && imdb_init(r, true, p, &e) == 0);
    imdb_open_opts o = {.sync = 0};
    imdb_db *db = NULL;
    CHECK(imdb_open(p, &o, &db, &e) == 0);
    if (!db) return;
    imdb_session a;
    imdb_session_init(&a, db);
    SHOWS(&a, "SHOW transaction_read_only", "off");
    SHOWS(&a, "SHOW in_hot_standby", "off");
    SRUN(&a, "CREATE TABLE t (id INT64 PRIMARY KEY)");
    imdb_session_close(&a);
    imdb_close(db);
    imdb_open_opts ro = {.sync = 0, .read_only = true};
    db = NULL;
    CHECK(imdb_open(p, &ro, &db, &e) == 0);
    if (!db) return;
    imdb_session_init(&a, db);
    SHOWS(&a, "SHOW transaction_read_only", "on");
    SHOWS(&a, "SHOW in_hot_standby", "off");
    SHOWS(&a, "SHOW default_transaction_read_only", "off"); /* the setting itself */
    imdb_session_close(&a);
    imdb_close(db);
    db = NULL;
    CHECK(imdb_open(r, &o, &db, &e) == 0);
    if (!db) return;
    imdb_session_init(&a, db);
    SHOWS(&a, "SHOW transaction_read_only", "on");
    SHOWS(&a, "SHOW in_hot_standby", "on");
    imdb_session_close(&a);
    imdb_close(db);
}


/* a describe in a READ ONLY block (the extended protocol's Parse and Describe): taken for a write and a FOR UPDATE, as
 * PostgreSQL 14's (its Execute refuses); the run refused. Bind takes a describe's refusal as none, so only a describe
 * itself shows the exemption (the advisor's 22:4x) */
static void t_ro_describe(void)
{
    imdb_session a, b;
    imdb_db *db = ro_setup(&a, &b);
    CHECK(db);
    if (!db) return;
    imdb_err e = {0};
    static const char *const q[] = {"UPDATE t SET v = $1 WHERE id = $2", "SELECT id FROM t WHERE id = 1 FOR UPDATE",
                                    "DELETE FROM t WHERE id = $1", "INSERT INTO t VALUES ($1, 'x')"};
    SRUN(&a, "BEGIN READ ONLY");
    for (size_t i = 0; i < sizeof q / sizeof *q; i++) {
        char nm[8];
        snprintf(nm, sizeof nm, "w%zu", i);
        CHECK(imdb_prepare(&a, nm, q[i], strlen(q[i]), &e) == 0);
        imdb_result d;
        imdb_param_desc pd[IMDB_MAX_PARAMS];
        uint16_t np = 0;
        imdb_err ed = {0};
        int drc = imdb_describe(&a, nm, &d, pd, &np, &ed);
        if (drc) {
            char m[300];
            snprintf(m, sizeof m, "%s: the describe refused (%s)", q[i], ed.msg);
            test_fail(__FILE__, __LINE__, m);
        } else {
            imdb_result_free(&d);
        }
        imdb_value pv[2];
        memset(pv, 0, sizeof pv);
        for (uint16_t k = 0; k < np && k < 2; k++) {
            pv[k].type = pd[k].type ? pd[k].type : IMDB_T_TEXT;
            if (pv[k].type == IMDB_T_TEXT) pv[k].s = (const uint8_t *)"z", pv[k].len = 1;
            else pv[k].i = 1;
        }
        imdb_result r;
        imdb_err ex = {0};
        uint64_t seq0 = db->seq;
        CHECK(imdb_execute(&a, nm, pv, np, &r, &ex) == IMDB_ERR_READ_ONLY && db->seq == seq0);
    }
    SRUN(&a, "ROLLBACK");
    ro_close(db, &a, &b);
}


/* nextval and setval through a prepared statement in a READ ONLY block: SQL's EXECUTE and the API's imdb_execute (the
 * extended protocol's Execute) refused, the sequence and the log unmoved (the advisor's 23:1x) */
static void t_ro_prepared(void)
{
    imdb_session a, b;
    imdb_db *db = ro_setup(&a, &b);
    CHECK(db);
    if (!db) return;
    imdb_err e = {0};
    SRUN(&a, "SELECT nextval('s')"); /* 1 */
    SRUN(&a, "PREPARE n AS SELECT nextval('s')");
    CHECK(imdb_prepare(&a, "napi", "SELECT nextval('s') AS v", 24, &e) == 0);
    SRUN(&a, "BEGIN READ ONLY");
    uint64_t q = db->seq;
    WANT(&a, "EXECUTE n", IMDB_ERR_READ_ONLY);
    imdb_result r;
    imdb_err ex = {0};
    CHECK(imdb_execute(&a, "napi", NULL, 0, &r, &ex) == IMDB_ERR_READ_ONLY && db->seq == q);
    SRUN(&a, "ROLLBACK");
    SRUN(&a, "SET default_transaction_read_only = on"); /* autocommit under the default: the same */
    WANT(&a, "EXECUTE n", IMDB_ERR_READ_ONLY);
    imdb_err ey = {0};
    CHECK(imdb_execute(&a, "napi", NULL, 0, &r, &ey) == IMDB_ERR_READ_ONLY);
    SRUN(&a, "SET default_transaction_read_only = off");
    CHECK(sval(&a, "SELECT nextval('s')") == 2); /* unmoved by the refusals */
    ro_close(db, &a, &b);
}

/* N2a slice 3b, the advisor's 2: a StartupMessage's setting (imdb_session_startup_set: an ST_SET built without the
 * parser) against its SET written out (SET name = 'value', each quote doubled), each on a fresh session, an embedded
 * caller's and a role's (enforced): one code (taken, or refused alike) and one SHOW, for every name SET takes at edge values. The intended differences, by name: a
 * value over 63 bytes refused by both, the parser by its own message (a code apart: kept as both refused);
 * application_name's cut at 63 by both; a startup name outside an identifier's characters refused there alone (42704) */
static void t_ro_startup_twin(void)
{
    imdb_session a, b;
    imdb_db *db = ro_setup(&a, &b);
    CHECK(db);
    if (!db) return;
    imdb_session_close(&a);
    imdb_session_close(&b);
    static const char *const names[] = {"timezone", "access_path", "join_plan", "identity", "statement_memory",
                                        "statement_row_limit", "transaction_timeout", "idle_in_transaction_timeout",
                                        "statement_timeout", "default_transaction_isolation", "min_commit",
                                        "default_transaction_read_only", "application_name", "extra_float_digits", "datestyle",
                                        "client_encoding", "cross_check", "slow_statement_ms", "sync_replicas",
                                        "sync_timeout_ms", "is_superuser", "server_version", "nosuch"};
    char l63[64], l64[65];
    memset(l63, 'x', 63), l63[63] = 0;
    memset(l64, 'x', 64), l64[64] = 0;
    const char *vals[] = {"", "on", "OFF", "0", "2", "3", "-1", "1000", "auto", "Scan", "hash", "ISO, DMY", "European",
                          "sql", "utf-8", "LATIN1", "DEFAULT", "local", "UTC", "America/New_York", "Nowhere/Bogus",
                          "read committed", "SERIALIZABLE", "O'Brien", "caf\xc3\xa9", "1 MiB", l63, l64};
    int n = 0, taken = 0, diff = 0, gated = 0;
    uint32_t rid = imdb_role_by_name(db, "r")->id;
    for (int mode = 0; mode < 2; mode++) /* an embedded caller's sessions, then a role's (enforced: Gate A's set_open) */
    for (size_t i = 0; i < sizeof names / sizeof *names; i++)
        for (size_t j = 0; j < sizeof vals / sizeof *vals; j++) {
            imdb_session_init(&a, db);
            imdb_session_init(&b, db);
            if (mode) a.enforce = b.enforce = true, a.role = b.role = rid;
            imdb_err ea = {0};
            int ra = imdb_session_startup_set(&a, names[i], strlen(names[i]), vals[j], strlen(vals[j]), &ea);
            char sql[256];
            size_t k = (size_t)snprintf(sql, sizeof sql, "SET %s = '", names[i]);
            for (const char *v = vals[j]; *v && k < sizeof sql - 4; v++) {
                if (*v == '\'') sql[k++] = '\'';
                sql[k++] = *v;
            }
            sql[k++] = '\'', sql[k] = 0;
            int rb = srun(&b, sql);
            char sa[128], sb[128], show[96];
            snprintf(show, sizeof show, !strcmp(names[i], "timezone") ? "SHOW TIME ZONE" : "SHOW %s", names[i]);
            stext(&a, show, sa, sizeof sa);
            stext(&b, show, sb, sizeof sb);
            n++, taken += !ra, gated += mode && ra == IMDB_ERR_PRIVILEGE;
            /* one code, but a value over 63 bytes (the parser's own refusal; application_name's cut by both) */
            bool apart = vals[j] == l64 && strcmp(names[i], "application_name");
            if ((apart ? !ra != !rb : ra != rb) || strcmp(sa, sb)) {
                diff++;
                char m[900];
                snprintf(m, sizeof m, "%s%s = '%s': startup %d (%s) SHOW '%s'; SET %d (%s) SHOW '%s'", mode ? "a role's " : "", names[i],
                         vals[j], ra, ea.msg, sa, rb, g_e.msg, sb);
                test_fail(__FILE__, __LINE__, m);
            }
            imdb_session_close(&a);
            imdb_session_close(&b);
        }
    CHECK(n == 2 * 23 * 28 && taken > 120 && gated >= 7 * 27 && !diff); /* (a role: the superuser's and unknown names gated) */
    if (gated < 7 * 27) fprintf(stderr, "    gated %d (want 189 or more)\n", gated);
    /* a name outside an identifier's characters: the startup's 42704, as an unknown name (SET's parser never reaches one) */
    static const char *const odd[] = {"x.y", "time zone", "9lives", "a-b", "Nosuch.Param"};
    imdb_session_init(&a, db);
    for (size_t i = 0; i < sizeof odd / sizeof *odd; i++) {
        imdb_err e = {0};
        CHECK(imdb_session_startup_set(&a, odd[i], strlen(odd[i]), "1", 1, &e) == IMDB_ERR_NOTFOUND);
    }
    imdb_err e = {0};
    CHECK(imdb_session_startup_set(&a, "TimeZone", 8, "Europe/Paris", 12, &e) == 0); /* a name in any case */
    char z[64];
    CHECK(!strcmp(stext(&a, "SHOW TIME ZONE", z, sizeof z), "Europe/Paris"));
    imdb_session_close(&a);
    imdb_close(db);
}

/* the backstop behind the gates (db->ro_stmt): every logged change, a row lock and a sequence's marks refused while it is
 * set; never set past its statement, so an expiry's commit after a read-only statement, another session's write and a
 * parked transaction's replay run */
static void t_ro_backstop(void)
{
    imdb_session a, b;
    imdb_db *db = ro_setup(&a, &b);
    CHECK(db);
    if (!db) return;
    imdb_err e = {0};
    CHECK(imdb_begin(db, &e) == 0);
    db->ro_stmt = true;
    CHECK(imdb_tx_push(db, &e) == NULL && e.code == IMDB_ERR_READ_ONLY);
    imdb_err_clear(&e);
    int64_t v = 0;
    imdb_sequence *sq = imdb_seq_by_name(db, "s");
    CHECK(sq && imdb_seq_next(db, sq, &v, &e) == IMDB_ERR_READ_ONLY);
    imdb_err_clear(&e);
    CHECK(imdb_seq_set(db, sq, 5, true, &e) == IMDB_ERR_READ_ONLY);
    db->ro_stmt = false;
    imdb_rollback(db);
    /* a parked writer (b) and a read-only reader (a) on one handle, in turns */
    SRUN(&b, "BEGIN");
    SRUN(&b, "INSERT INTO t VALUES (10, 'j')");
    SRUN(&a, "SET default_transaction_read_only = on");
    CHECK(sval(&a, "SELECT COUNT(*) FROM t") == 2 && !db->ro_stmt);
    SRUN(&b, "INSERT INTO t VALUES (11, 'k')"); /* its replay after a's read-only statement */
    SRUN(&b, "COMMIT");
    CHECK(sval(&a, "SELECT COUNT(*) FROM t") == 4 && !db->ro_stmt);
    SRUN(&a, "BEGIN READ ONLY");
    CHECK(sval(&a, "SELECT COUNT(*) FROM t") == 4);
    SRUN(&b, "INSERT INTO t VALUES (12, 'l')"); /* a read-only block parked: b writes */
    CHECK(sval(&a, "SELECT COUNT(*) FROM t") == 4); /* its snapshot */
    SRUN(&a, "COMMIT");
    ro_close(db, &a, &b);
}

/* an expiry's commit (the policy between statements) after a read-only statement: logged, the flag already put back
 * (t_retain's expire: a table kept 10 seconds, two segments, the clock moved 15 seconds) */
static void t_ro_policy(void)
{
    imdb_clock_freeze(imdb_now_us()); /* the offset below moves it exactly */
    imdb_session a, b;
    imdb_db *db = ro_setup(&a, &b);
    CHECK(db);
    if (!db) return;
    SRUN(&a, "CREATE TABLE k (id INT64 PRIMARY KEY, v INT64) RETENTION 10 SECONDS");
    SRUN(&a, "INSERT INTO k VALUES (1, 1)");
    SRUN(&a, "UPDATE k SET v = 2 WHERE id = 1");
    SRUN(&a, "CHECKPOINT");
    SRUN(&a, "INSERT INTO k VALUES (2, 2)");
    SRUN(&a, "UPDATE k SET v = 3 WHERE id = 1");
    SRUN(&a, "CHECKPOINT");
    SRUN(&a, "SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY");
    uint64_t q = db->seq;
    CHECK(sval(&a, "SELECT COUNT(*) FROM k") == 2 && db->seq == q);
    imdb_clock_offset(15 * 1000000ll);
    CHECK(sval(&a, "SELECT COUNT(*) FROM k") == 2);
    CHECK(db->seq == q + 1 && !db->ro_stmt); /* the EXPIRE committed after the read-only SELECT */
    imdb_table *k = imdb_table_by_name(db, "k");
    CHECK(k && k->horizon > 0);
    ro_close(db, &a, &b);
}

/* s102 (D40 #15): SET inside a block undone by its ROLLBACK and kept by its COMMIT; SET LOCAL until the block ends; the two
 * together by PostgreSQL 14's rules (guc.c: a SET LOCAL over a SET masks it, a SET over a SET LOCAL replaces it);
 * savepoints (ROLLBACK TO undoes what came after, RELEASE merges down: a LOCAL over an outer SET migrates down); SET LOCAL
 * outside a block a WARNING and no change; SET SESSION CHARACTERISTICS too; a POSIX offset zone a level holds kept alive and
 * freed at the end (the heap's counter: a leak or a double free fails the test) */
static void t_ro_set_txn(void)
{
    imdb_session a, b;
    imdb_db *db = ro_setup(&a, &b);
    CHECK(db);
    if (!db) return;
    SRUN(&a, "SET statement_row_limit = 1000");
    SRUN(&a, "BEGIN");
    SRUN(&a, "SET statement_row_limit = 2000");
    SHOWS(&a, "SHOW statement_row_limit", "2000");
    SRUN(&a, "ROLLBACK");
    SHOWS(&a, "SHOW statement_row_limit", "1000"); /* undone */
    SRUN(&a, "BEGIN");
    SRUN(&a, "SET SESSION statement_row_limit = 2000");
    SRUN(&a, "COMMIT");
    SHOWS(&a, "SHOW statement_row_limit", "2000"); /* kept */
    SRUN(&a, "BEGIN");
    SRUN(&a, "SET LOCAL statement_row_limit = 3000");
    SHOWS(&a, "SHOW statement_row_limit", "3000");
    SRUN(&a, "COMMIT");
    SHOWS(&a, "SHOW statement_row_limit", "2000"); /* a SET LOCAL ends with its block */
    SRUN(&a, "BEGIN");
    SRUN(&a, "SET statement_row_limit = 4000");
    SRUN(&a, "SET LOCAL statement_row_limit = 5000");
    SHOWS(&a, "SHOW statement_row_limit", "5000");
    SRUN(&a, "COMMIT");
    SHOWS(&a, "SHOW statement_row_limit", "4000"); /* the SET's value, masked by the SET LOCAL */
    SRUN(&a, "BEGIN");
    SRUN(&a, "SET LOCAL statement_row_limit = 6000");
    SRUN(&a, "SET statement_row_limit = 7000");
    SRUN(&a, "COMMIT");
    SHOWS(&a, "SHOW statement_row_limit", "7000"); /* a SET over a SET LOCAL replaces it */
    SRUN(&a, "SET statement_row_limit = 1000");
    SRUN(&a, "BEGIN");
    SRUN(&a, "SAVEPOINT p");
    SRUN(&a, "SET statement_row_limit = 2000");
    SRUN(&a, "ROLLBACK TO p");
    SHOWS(&a, "SHOW statement_row_limit", "1000"); /* what came after the savepoint undone */
    SRUN(&a, "SET statement_row_limit = 3000");
    SRUN(&a, "RELEASE p");
    SRUN(&a, "COMMIT");
    SHOWS(&a, "SHOW statement_row_limit", "3000");
    SRUN(&a, "BEGIN");
    SRUN(&a, "SET statement_row_limit = 2000");
    SRUN(&a, "SAVEPOINT p");
    SRUN(&a, "SET LOCAL statement_row_limit = 9000");
    SRUN(&a, "RELEASE p");
    SHOWS(&a, "SHOW statement_row_limit", "9000");
    SRUN(&a, "COMMIT");
    SHOWS(&a, "SHOW statement_row_limit", "2000"); /* the LOCAL migrated down over the block's SET */
    SRUN(&a, "BEGIN");
    SRUN(&a, "SAVEPOINT p");
    SRUN(&a, "SAVEPOINT q");
    SRUN(&a, "SET LOCAL statement_row_limit = 9000");
    SRUN(&a, "RELEASE p"); /* p and q: relabelled down to the block */
    SRUN(&a, "COMMIT");
    SHOWS(&a, "SHOW statement_row_limit", "2000");
    SRUN(&a, "BEGIN");
    SRUN(&a, "SAVEPOINT p");
    SRUN(&a, "SET statement_row_limit = 8000");
    SRUN(&a, "ROLLBACK");
    SHOWS(&a, "SHOW statement_row_limit", "2000"); /* a whole ROLLBACK undoes every level */
    { /* SET LOCAL outside a block: PostgreSQL 14's WARNING, no change */
        imdb_result r;
        imdb_err e = {0};
        CHECK(imdb_exec_one(&a, "SET LOCAL statement_row_limit = 5000", 36, NULL, 0, &r, &e) == 0 && r.nnotes == 1);
        imdb_result_free(&r);
        SHOWS(&a, "SHOW statement_row_limit", "2000");
    }
    SRUN(&a, "BEGIN");
    SRUN(&a, "SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY");
    SHOWS(&a, "SHOW default_transaction_read_only", "on");
    SRUN(&a, "ROLLBACK");
    SHOWS(&a, "SHOW default_transaction_read_only", "off");
    /* zones: a POSIX offset's own zone held by a level's prior, freed when nothing holds it */
    SRUN(&a, "SET TIME ZONE 'Europe/London'");
    SRUN(&a, "BEGIN");
    SRUN(&a, "SET TIME ZONE 'GMT-05:00'");
    SRUN(&a, "SET TIME ZONE 'GMT-03:00'"); /* the first offset's zone freed: nothing holds it */
    SHOWS(&a, "SHOW TIME ZONE", "GMT-03:00");
    SRUN(&a, "ROLLBACK");
    SHOWS(&a, "SHOW TIME ZONE", "Europe/London");
    SRUN(&a, "SET TIME ZONE 'GMT-05:00'");
    SRUN(&a, "BEGIN");
    SRUN(&a, "SET LOCAL TIME ZONE 'GMT-03:00'");
    SRUN(&a, "SAVEPOINT p");
    SRUN(&a, "SET TIME ZONE 'GMT-02:00'");
    SRUN(&a, "RELEASE p");
    SHOWS(&a, "SHOW TIME ZONE", "GMT-02:00");
    SRUN(&a, "COMMIT"); /* the block's LOCAL then a SET merged in: SET, kept */
    SHOWS(&a, "SHOW TIME ZONE", "GMT-02:00");
    SRUN(&a, "BEGIN");
    SRUN(&a, "SET TIME ZONE 'GMT-04:00'");
    SRUN(&a, "SET LOCAL TIME ZONE 'GMT-06:00'");
    SRUN(&a, "COMMIT");
    SHOWS(&a, "SHOW TIME ZONE", "GMT-04:00"); /* masked: the SET's offset zone kept alive by the level */
    { /* a SET LOCAL governs its own block's COMMIT (PostgreSQL's SET LOCAL synchronous_commit): the replica wait reads it */
        SRUN(&a, "BEGIN");
        SRUN(&a, "SET LOCAL sync_replicas = 1");
        SRUN(&a, "SET LOCAL sync_timeout_ms = 1");
        SRUN(&a, "INSERT INTO e VALUES (100)");
        imdb_result r;
        imdb_err e = {0};
        int rc = imdb_exec_one(&a, "COMMIT", 6, NULL, 0, &r, &e);
        CHECK(rc == 0 && strstr(r.status, "of 1 replicas"));
        if (!rc) imdb_result_free(&r);
        CHECK(a.sync_replicas == 0 && a.sync_wait_ms == 0); /* then back */
    }
    SRUN(&a, "BEGIN");
    SRUN(&a, "SET TIME ZONE 'GMT-07:00'"); /* left open: the session's close undoes and frees */
    ro_close(db, &a, &b);
}

/* s107: RESET, SET ... TO DEFAULT and DISCARD (PostgreSQL's; pgbouncer sends DISCARD ALL at each release): a setting's start
 * value is the session's first statement's, then each startup setting's (a POSIX offset zone among them, kept alive by the
 * start: the heap's counter fails a leak or a double free); a block's RESET undone by its ROLLBACK; DISCARD ALL refused in
 * a block, outside one every setting its start value, every prepared statement gone, currval forgotten */
static void t_ro_reset_discard(void)
{
    imdb_session a, b, c;
    imdb_db *db = ro_setup(&a, &b);
    CHECK(db);
    if (!db) return;
    SRUN(&a, "SET statement_row_limit = 5");
    SHOWS(&a, "SHOW statement_row_limit", "5");
    SRUN(&a, "RESET statement_row_limit");
    SHOWS(&a, "SHOW statement_row_limit", "0");
    SRUN(&a, "SET statement_row_limit = 6");
    SRUN(&a, "SET statement_row_limit TO DEFAULT");
    SHOWS(&a, "SHOW statement_row_limit", "0");
    SRUN(&a, "SET statement_row_limit = 7");
    SRUN(&a, "BEGIN");
    SRUN(&a, "RESET statement_row_limit");
    SHOWS(&a, "SHOW statement_row_limit", "0");
    SRUN(&a, "ROLLBACK");
    SHOWS(&a, "SHOW statement_row_limit", "7"); /* a block's RESET undone */
    SRUN(&a, "SET TIME ZONE 'GMT-05:00'");
    SRUN(&a, "RESET TIME ZONE");
    SHOWS(&a, "SHOW TIME ZONE", "UTC");
    SRUN(&a, "SET access_path = scan");
    SRUN(&a, "RESET ALL");
    SHOWS(&a, "SHOW access_path", "auto");
    SHOWS(&a, "SHOW statement_row_limit", "0");
    WANT(&a, "RESET no_such_setting", IMDB_ERR_NOTFOUND);
    WANT(&a, "RESET server_version", IMDB_ERR_UNSUPPORTED);
    SRUN(&a, "RESET client_encoding");
    /* a startup's settings are the reset values: a POSIX offset zone, an application_name */
    imdb_session_init(&c, db);
    imdb_err e = {0};
    CHECK(imdb_session_startup_set(&c, "TimeZone", 8, "GMT-03:00", 9, &e) == 0);
    CHECK(imdb_session_startup_set(&c, "application_name", 16, "pool", 4, &e) == 0);
    SRUN(&c, "SET TIME ZONE 'Europe/London'");
    SRUN(&c, "SET application_name = 'other'");
    SRUN(&c, "RESET TimeZone");
    SHOWS(&c, "SHOW TIME ZONE", "GMT-03:00");
    SRUN(&c, "SET TIME ZONE 'GMT-07:00'");
    SRUN(&c, "SET TIME ZONE DEFAULT"); /* PostgreSQL's zone_value DEFAULT: a RESET */
    SHOWS(&c, "SHOW TIME ZONE", "GMT-03:00");
    SRUN(&c, "SET application_name = DEFAULT");
    SHOWS(&c, "SHOW application_name", "pool");
    SRUN(&c, "SET TIME ZONE 'GMT-08:00'");
    SRUN(&c, "SET application_name = 'x'");
    SRUN(&c, "PREPARE pd AS SELECT 1 AS one");
    SRUN(&c, "SELECT nextval('s')");
    SRUN(&c, "SELECT currval('s')");
    SRUN(&c, "BEGIN");
    WANT(&c, "DISCARD ALL", IMDB_ERR_STATE); /* PostgreSQL's 25001: never in a block */
    SRUN(&c, "ROLLBACK");
    SRUN(&c, "DISCARD ALL");
    SHOWS(&c, "SHOW TIME ZONE", "GMT-03:00");
    SHOWS(&c, "SHOW application_name", "pool");
    WANT(&c, "EXECUTE pd", IMDB_ERR_NOTFOUND); /* every prepared statement gone */
    CHECK(srun(&c, "SELECT currval('s')") != 0); /* currval forgotten */
    SRUN(&c, "SELECT nextval('s')");
    SRUN(&c, "DISCARD SEQUENCES");
    CHECK(srun(&c, "SELECT currval('s')") != 0);
    SRUN(&c, "DISCARD PLANS");
    SRUN(&c, "DISCARD TEMP");
    SRUN(&c, "BEGIN");
    SRUN(&c, "DISCARD PLANS"); /* PLANS, SEQUENCES and TEMP run in a block, as PostgreSQL's do */
    SRUN(&c, "ROLLBACK");
    WANT(&c, "DISCARD everything", IMDB_ERR_SYNTAX);
    imdb_session_close(&c);
    { /* the API's startup TimeZone twice (the v3 front end refuses a name twice): the first offset zone let go, not leaked */
        imdb_session d;
        imdb_session_init(&d, db);
        CHECK(imdb_session_startup_set(&d, "TimeZone", 8, "GMT-03:00", 9, &e) == 0);
        CHECK(imdb_session_startup_set(&d, "TimeZone", 8, "GMT-04:00", 9, &e) == 0);
        SHOWS(&d, "SHOW TIME ZONE", "GMT-04:00");
        imdb_session_close(&d);
    }
    ro_close(db, &a, &b);
}

/* s109: the settings PostgreSQL's clients send that change nothing here: PostgreSQL's defaults in SHOW, each taken value given
 * back, the values that would mean something imagedb does not do refused by name; pg_dump's preamble whole; transactional and
 * RESET as every setting */
static void t_ro_passive(void)
{
    imdb_session a, b;
    imdb_db *db = ro_setup(&a, &b);
    CHECK(db);
    if (!db) return;
    SHOWS(&a, "SHOW client_min_messages", "notice");
    SHOWS(&a, "SHOW search_path", "\"$user\", public");
    SHOWS(&a, "SHOW lock_timeout", "0");
    SHOWS(&a, "SHOW synchronous_commit", "on");
    SHOWS(&a, "SHOW default_table_access_method", "heap");
    static const char *const dump[] = {"SET statement_timeout = 0", "SET lock_timeout = 0",
                                       "SET idle_in_transaction_session_timeout = 0", "SET client_encoding = 'UTF8'",
                                       "SET standard_conforming_strings = on", "SET check_function_bodies = false",
                                       "SET xmloption = content", "SET client_min_messages = warning", "SET row_security = off",
                                       "SET default_tablespace = ''", "SET default_table_access_method = heap"};
    for (size_t i = 0; i < sizeof dump / sizeof *dump; i++) SRUN(&a, dump[i]); /* pg_dump 14's preamble */
    SHOWS(&a, "SHOW client_min_messages", "warning");
    SHOWS(&a, "SHOW row_security", "off");
    SHOWS(&a, "SHOW check_function_bodies", "off");
    SRUN(&a, "SET client_min_messages TO 'ERROR'");
    SHOWS(&a, "SHOW client_min_messages", "error");
    WANT(&a, "SET client_min_messages = info", IMDB_ERR_INVALID); /* (not a client level in PostgreSQL either) */
    SRUN(&a, "SET search_path TO \"$user\", public");
    SHOWS(&a, "SHOW search_path", "\"$user\", public");
    SRUN(&a, "SET search_path = pg_catalog, PUBLIC");
    SHOWS(&a, "SHOW search_path", "pg_catalog, public");
    SRUN(&a, "SET search_path = ''");
    SHOWS(&a, "SHOW search_path", "\"\"");
    SRUN(&a, "SET search_path = \"public\"");
    SHOWS(&a, "SHOW search_path", "public");
    WANT(&a, "SET search_path = myschema", IMDB_ERR_UNSUPPORTED);
    WANT(&a, "SET search_path = public, myschema", IMDB_ERR_UNSUPPORTED);
    SRUN(&a, "SET lock_timeout = 5000");
    SHOWS(&a, "SHOW lock_timeout", "5s");
    SRUN(&a, "SET synchronous_commit = off");
    SHOWS(&a, "SHOW synchronous_commit", "off");
    SRUN(&a, "SET synchronous_commit = local");
    WANT(&a, "SET synchronous_commit = sometimes", IMDB_ERR_INVALID);
    WANT(&a, "SET default_table_access_method = columnar", IMDB_ERR_UNSUPPORTED);
    WANT(&a, "SET default_tablespace = fast", IMDB_ERR_UNSUPPORTED);
    WANT(&a, "SET standard_conforming_strings = off", IMDB_ERR_UNSUPPORTED);
    SRUN(&a, "SET intervalstyle = postgres");
    WANT(&a, "SET intervalstyle = iso_8601", IMDB_ERR_UNSUPPORTED);
    WANT(&a, "SET xmloption = html", IMDB_ERR_INVALID);
    SRUN(&a, "BEGIN"); /* transactional, as every setting */
    SRUN(&a, "SET lock_timeout = 9000");
    SRUN(&a, "SET LOCAL search_path = public");
    SRUN(&a, "ROLLBACK");
    SHOWS(&a, "SHOW lock_timeout", "5s");
    SHOWS(&a, "SHOW search_path", "public");
    SRUN(&a, "RESET lock_timeout");
    SHOWS(&a, "SHOW lock_timeout", "0");
    SRUN(&a, "RESET ALL");
    SHOWS(&a, "SHOW client_min_messages", "notice");
    { /* the 22:4x review: a startup search_path (pgjdbc's currentSchema, options -c search_path=...) held to the same rule */
        imdb_session c;
        imdb_session_init(&c, db);
        imdb_err e = {0};
        CHECK(imdb_session_startup_set(&c, "search_path", 11, "\"$user\", public", 15, &e) == 0);
        SHOWS(&c, "SHOW search_path", "\"$user\", public");
        CHECK(imdb_session_startup_set(&c, "search_path", 11, "myschema", 8, &e) == IMDB_ERR_UNSUPPORTED);
        CHECK(imdb_session_startup_set(&c, "search_path", 11, "PUBLIC", 6, &e) == 0);
        SHOWS(&c, "SHOW search_path", "public");
        imdb_session_close(&c);
    }
    SHOWS(&a, "SHOW search_path", "\"$user\", public");
    ro_close(db, &a, &b);
}

const test_case ro_tests[] = {
    {"ro_kinds", t_ro_kinds}, {"ro_writes", t_ro_writes},       {"ro_taken", t_ro_taken}, {"ro_order", t_ro_order},
    {"ro_modes", t_ro_modes}, {"ro_show", t_ro_show},           {"ro_backstop", t_ro_backstop},
    {"ro_policy", t_ro_policy}, {"ro_role", t_ro_role}, {"ro_parked", t_ro_parked}, {"ro_copies", t_ro_copies}, {"ro_describe", t_ro_describe}, {"ro_startup_twin", t_ro_startup_twin}, {"ro_prepared", t_ro_prepared},
    {"ro_set_txn", t_ro_set_txn},
    {"ro_reset_discard", t_ro_reset_discard},
    {"ro_passive", t_ro_passive},
};
const size_t ro_ntests = sizeof ro_tests / sizeof *ro_tests;
