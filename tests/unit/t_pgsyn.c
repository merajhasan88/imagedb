/* s97: PostgreSQL's syntax that its clients send (deferred.md D40 #20, #22; pgbench's setup and loop). PostgreSQL's
 * postfix cast x::type, CAST(x AS type) by its node and rules: its precedence (above a sign: -1::INT64 is -(1::INT64)),
 * chains, every statement form that takes an expression, prepared and described, the result column's name by PostgreSQL's
 * rule; the object identifier types refused by name; and never in a stored text (a view's, a CHECK's, a generated
 * column's: format 1's binders read none), a string's or a comment's :: no cast. Written 2026-11-28 and NOT YET RUN. */
#include <stdlib.h>

#include "../../src/db_internal.h"
#include "../../src/sql.h"
#include "../../src/sql_internal.h"
#include "../../src/tz.h"
#include "thelp.h"

static imdb_session g_s;
static char g_out[1 << 15];

/* a statement's answer as text: its rows as CSV (a header line first), its status when it has none, "ERR words" when it
 * fails */
static const char *csv_in(imdb_session *s, const char *sql)
{
    imdb_result r;
    imdb_err_clear(&g_e);
    if (imdb_exec_one(s, sql, strlen(sql), NULL, 0, &r, &g_e)) {
        snprintf(g_out, sizeof g_out, "ERR %s", g_e.msg);
        return g_out;
    }
    imdb_buf b;
    imdb_buf_init(&b);
    if (r.has_rows) imdb_result_render(&r, true, &b);
    else imdb_buf_put_str(&b, r.status);
    if (imdb_buf_check(&b, &g_e)) snprintf(g_out, sizeof g_out, "ERR render");
    else snprintf(g_out, sizeof g_out, "%.*s", (int)b.len, (const char *)b.p);
    imdb_buf_free(&b);
    imdb_result_free(&r);
    return g_out;
}

static int run(const char *sql)
{
    imdb_result r;
    imdb_err_clear(&g_e);
    int rc = imdb_exec_one(&g_s, sql, strlen(sql), NULL, 0, &r, &g_e);
    if (!rc) imdb_result_free(&r);
    return rc;
}

/* sql answers want exactly, or (want "ERR words") fails with words in its message */
#define EXPECT(sql, want)                                                                                              \
    do {                                                                                                               \
        const char *got_ = csv_in(&g_s, (sql));                                                                        \
        bool ok_ = !strncmp((want), "ERR ", 4) ? !strncmp(got_, "ERR ", 4) && strstr(got_ + 4, (want) + 4) != NULL     \
                                               : !strcmp(got_, (want));                                                \
        if (!ok_) {                                                                                                    \
            char m_[1600];                                                                                             \
            snprintf(m_, sizeof m_, "%s\n      want: %s\n      got:  %.600s", (sql), (want), got_);                    \
            test_fail(__FILE__, __LINE__, m_);                                                                         \
        }                                                                                                              \
    } while (0)

/* refused with code_ (and its words), no commit made */
#define REFUSED(sql, code_, words)                                                                                     \
    do {                                                                                                               \
        uint64_t q0_ = g_s.db->seq;                                                                                    \
        int rc_ = run(sql);                                                                                            \
        if (rc_ != (code_) || !strstr(g_e.msg, (words)) || g_s.db->seq != q0_) {                                       \
            char m_[1200];                                                                                             \
            snprintf(m_, sizeof m_, "%s: want %d '%s', got %d '%s'", (sql), (code_), (words), rc_, g_e.msg);           \
            test_fail(__FILE__, __LINE__, m_);                                                                         \
        }                                                                                                              \
    } while (0)

#define TAKEN(sql)                                                                                                     \
    do {                                                                                                               \
        if (run(sql)) {                                                                                                \
            char m_[900];                                                                                              \
            snprintf(m_, sizeof m_, "%s -> %s", (sql), g_e.msg);                                                       \
            test_fail(__FILE__, __LINE__, m_);                                                                         \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

static imdb_db *open_at(const char *dir, bool full_replay)
{
    imdb_open_opts o = {.sync = 0, .full_replay = full_replay};
    imdb_db *db = NULL;
    imdb_err e = {0};
    if (imdb_open(dir, &o, &db, &e)) return NULL;
    imdb_session_init(&g_s, db);
    return db;
}

static imdb_db *open_fresh(const char *dir)
{
    imdb_err e = {0};
    if (imdb_init(dir, false, NULL, &e)) return NULL;
    return open_at(dir, false);
}

static void done(imdb_db *db)
{
    imdb_session_close(&g_s);
    imdb_close(db);
}

static int audit_ok(const char *dir) /* 1: no auditor in this build (IMDB_AUDIT_BIN) */
{
    const char *bin = getenv("IMDB_AUDIT_BIN");
    if (!bin || !*bin) return 1;
    char cmd[1600];
    snprintf(cmd, sizeof cmd, "'%s' verify '%s' >/dev/null 2>&1", bin, dir);
    return system(cmd) == 0;
}

static int verify_db(imdb_db *db)
{
    imdb_verify_report vr;
    memset(&vr, 0, sizeof vr);
    imdb_err_clear(&g_e);
    return imdb_verify(db, &vr, &g_e);
}

static int cast_setup(void)
{
    static const char *const st[] = {
        "CREATE TYPE mood AS ENUM ('sad', 'ok')",
        "CREATE TABLE t (id INT64 PRIMARY KEY, a INT64, s TEXT, d DECIMAL(10,2), ts TIMESTAMP, m mood)",
        "INSERT INTO t VALUES (1, 10, 'x', 1.25, '2026-11-28 10:00:00', 'ok'), (2, -20, '20', -3.5, NULL, NULL), "
        "(3, NULL, NULL, NULL, '2000-01-01 00:00:00', 'sad')",
    };
    for (size_t i = 0; i < sizeof st / sizeof *st; i++)
        if (run(st[i])) return -1;
    return 0;
}

/* ---- x::type answers as CAST(x AS type) does, value and error alike, at PostgreSQL's precedence ---- */
static void t_pgsyn_cast_values(void)
{
    imdb_db *db = open_fresh(test_tmpdir());
    CHECK(db);
    CHECK(cast_setup() == 0);
    static const struct {
        const char *pg, *sql;
    } k[] = {
        {"a::TEXT", "CAST(a AS TEXT)"},
        {"s::INT64", "CAST(s AS INT64)"}, /* 'x' refused alike */
        {"-1::INT64", "-(CAST(1 AS INT64))"},
        {"-a::TEXT", "-(CAST(a AS TEXT))"}, /* the cast first: a TEXT negated, refused alike */
        {"-'5'::INT64", "-(CAST('5' AS INT64))"},
        {"a + id::TEXT", "a + (CAST(id AS TEXT))"},
        {"2 + 3::INT64 * 4", "2 + CAST(3 AS INT64) * 4"},
        {"(2 + a)::TEXT", "CAST((2 + a) AS TEXT)"},
        {"a::TEXT::INT64", "CAST(CAST(a AS TEXT) AS INT64)"},
        {"d::INT64", "CAST(d AS INT64)"},
        {"a::DECIMAL(12,3)", "CAST(a AS DECIMAL(12,3))"},
        {"a::NUMERIC(5,1)", "CAST(a AS NUMERIC(5,1))"},
        {"s::VARCHAR(1)", "CAST(s AS VARCHAR(1))"},
        {"s::CHARACTER VARYING(4)", "CAST(s AS CHARACTER VARYING(4))"},
        {"ts::DATE", "CAST(ts AS DATE)"},
        {"ts::TIMESTAMP WITH TIME ZONE", "CAST(ts AS TIMESTAMP WITH TIME ZONE)"},
        {"ts::TIMESTAMPTZ::TEXT", "CAST(CAST(ts AS TIMESTAMPTZ) AS TEXT)"},
        {"'2026-11-28'::DATE", "CAST('2026-11-28' AS DATE)"},
        {"'12:30:00'::TIME", "CAST('12:30:00' AS TIME)"},
        {"NULL::INT64", "CAST(NULL AS INT64)"},
        {"a::DOUBLE PRECISION", "CAST(a AS DOUBLE PRECISION)"},
        {"a::FLOAT8", "CAST(a AS FLOAT8)"},
        {"(a * 1000)::SMALLINT", "CAST((a * 1000) AS SMALLINT)"},
        {"(a * 1000000000)::INTEGER", "CAST((a * 1000000000) AS INTEGER)"},
        {"a::INT4", "CAST(a AS INT4)"},
        {"a::INT8", "CAST(a AS INT8)"},
        {"a::INT2", "CAST(a AS INT2)"},
        {"a::BOOL", "CAST(a AS BOOL)"},
        {"'ok'::mood", "CAST('ok' AS mood)"},
        {"m::TEXT", "CAST(m AS TEXT)"},
        {"s::mood", "CAST(s AS mood)"},
        {"CAST(a AS TEXT)::INT64", "CAST(CAST(a AS TEXT) AS INT64)"},
        {"abs(a)::TEXT", "CAST(abs(a) AS TEXT)"},
        {"a::TEXT || 'x'", "CAST(a AS TEXT) || 'x'"},
        {"a::TEXT = '10'", "CAST(a AS TEXT) = '10'"},
        {"a::TEXT LIKE '1%'", "CAST(a AS TEXT) LIKE '1%'"},
        {"a::TEXT IN ('10', '-20')", "CAST(a AS TEXT) IN ('10', '-20')"},
        {"a::TEXT IS NULL", "CAST(a AS TEXT) IS NULL"},
        {"COALESCE(s::INT64, 0)", "COALESCE(CAST(s AS INT64), 0)"},
        {"CASE WHEN a > 0 THEN 'p' END::TEXT", "CAST(CASE WHEN a > 0 THEN 'p' END AS TEXT)"},
        {"- 9223372036854775807::INT64", "-(CAST(9223372036854775807 AS INT64))"},
        {"-9223372036854775808::INT64", "-(CAST(9223372036854775808 AS INT64))"}, /* PostgreSQL's: out of range */
        {"ts AT TIME ZONE 'UTC'::TEXT", "ts AT TIME ZONE (CAST('UTC' AS TEXT))"},
        {"(SELECT MAX(a) FROM t)::TEXT", "CAST((SELECT MAX(a) FROM t) AS TEXT)"},
    };
    for (size_t i = 0; i < sizeof k / sizeof *k; i++) {
        char q1[400], q2[400], a1[sizeof g_out];
        snprintf(q1, sizeof q1, "SELECT id, %s AS v FROM t ORDER BY id", k[i].pg);
        snprintf(q2, sizeof q2, "SELECT id, %s AS v FROM t ORDER BY id", k[i].sql);
        snprintf(a1, sizeof a1, "%s", csv_in(&g_s, q1));
        const char *a2 = csv_in(&g_s, q2);
        if (strcmp(a1, a2)) {
            char m[1800];
            snprintf(m, sizeof m, "%s\n      ::   %.600s\n      CAST %.600s", k[i].pg, a1, a2);
            test_fail(__FILE__, __LINE__, m);
        }
    }
    /* a few by value, the precedence where it decides */
    EXPECT("SELECT -'5'::INT64 AS v", "v\n-5\n");
    EXPECT("SELECT 2 + 3::INT64 * 4 AS v", "v\n14\n");
    EXPECT("SELECT 12::TEXT::INT64 + 1 AS v", "v\n13\n");
    EXPECT("SELECT 1::INT64::TEXT || 'a' AS v", "v\n\"1a\"\n");
    EXPECT("SELECT -9223372036854775808::INT64 AS v", "ERR ");
    EXPECT("SELECT (-9223372036854775807 - 1)::INT64 AS v", "v\n-9223372036854775808\n");
    EXPECT("SELECT 40000::SMALLINT AS v", "ERR ");
    /* every form that takes an expression */
    EXPECT("SELECT COUNT(*) FROM t WHERE id = 2::INT64", "count\n1\n");
    EXPECT("SELECT id FROM t WHERE a::TEXT = '-20'", "id\n2\n");
    EXPECT("SELECT id FROM t WHERE ts::DATE = '2000-01-01'::DATE", "id\n3\n");
    EXPECT("INSERT INTO t VALUES (9::INT64, '90'::INT64, 'nine'::TEXT, 1.5::DECIMAL(10,2), NULL, 'ok'::mood)", "INSERT 1");
    EXPECT("SELECT a, s, d, m FROM t WHERE id = 9", "a,s,d,m\n90,\"nine\",1.50,\"ok\"\n");
    EXPECT("UPDATE t SET a = '91'::INT64, s = a::TEXT WHERE id = 9::INT64", "UPDATE 1");
    EXPECT("SELECT a, s FROM t WHERE id = 9", "a,s\n91,\"90\"\n");
    EXPECT("SELECT id FROM t ORDER BY a::TEXT DESC LIMIT 1", "id\n3\n"); /* DESC: a NULL first */
    EXPECT("SELECT id FROM t ORDER BY a::TEXT DESC NULLS LAST LIMIT 1", "id\n9\n");
    EXPECT("SELECT a::TEXT AS k, COUNT(*) AS n FROM t GROUP BY a::TEXT HAVING COUNT(*)::INT64 > 0 ORDER BY k", "k,n\n\"-20\",1\n\"10\",1\n\"91\",1\n,1\n");
    EXPECT("SELECT x.id FROM t AS x JOIN t AS y ON x.id::TEXT = y.s ORDER BY x.id", "id\n");
    EXPECT("DELETE FROM t WHERE id = '9'::INT64 RETURNING id::TEXT AS k", "k\n\"9\"\n");
    EXPECT("SELECT COUNT(*) FROM (SELECT a::TEXT FROM t) AS q WHERE q.a = '10'", "count\n1\n"); /* its name: a */
    EXPECT("WITH w AS (SELECT id::TEXT FROM t) SELECT COUNT(*) FROM w WHERE id = '3'", "count\n1\n");
    EXPECT("SELECT id FROM t WHERE id = 1 UNION ALL SELECT 2::INT64 ORDER BY 1", "id\n1\n2\n");
    /* prepared, its parameter cast; and described: the cast types the parameter */
    TAKEN("PREPARE q1 (INT64) AS SELECT $1::TEXT AS v");
    EXPECT("EXECUTE q1 (5)", "v\n\"5\"\n"); /* a TEXT, quoted in CSV */
    TAKEN("PREPARE q2 AS SELECT COUNT(*) FROM t WHERE id = $1::INT64");
    EXPECT("EXECUTE q2 (3)", "count\n1\n");
    imdb_err e = {0};
    CHECK(imdb_prepare(&g_s, "q3", "SELECT $1::INT64 + 1 AS v", 25, &e) == 0);
    imdb_result d;
    imdb_param_desc pd[IMDB_MAX_PARAMS];
    uint16_t np = 0;
    CHECK(imdb_describe(&g_s, "q3", &d, pd, &np, &e) == 0);
    SOFT(np == 1 && pd[0].type == IMDB_T_INT64 && d.ncols == 1 && d.ctype[0] == IMDB_T_INT64);
    imdb_result_free(&d);
    SOFT(verify_db(db) == 0);
    done(db);
}

/* ---- the result column's name, PostgreSQL's rule for a :: item; a CAST item's as before ---- */
static void t_pgsyn_cast_names(void)
{
    imdb_db *db = open_fresh(test_tmpdir());
    CHECK(db);
    CHECK(cast_setup() == 0);
    EXPECT("SELECT id::TEXT FROM t WHERE id = 1", "id\n\"1\"\n");
    EXPECT("SELECT t.id::TEXT FROM t WHERE id = 1", "id\n\"1\"\n");
    EXPECT("SELECT (id::TEXT) FROM t WHERE id = 1", "id\n\"1\"\n");
    EXPECT("SELECT id::TEXT::INT64 FROM t WHERE id = 1", "id\n1\n");
    EXPECT("SELECT CAST(id AS TEXT)::INT64 FROM t WHERE id = 1", "id\n1\n");
    EXPECT("SELECT id::TEXT AS k FROM t WHERE id = 1", "k\n\"1\"\n");
    EXPECT("SELECT COUNT(*)::TEXT FROM t", "count\n\"3\"\n");
    EXPECT("SELECT lower(s)::TEXT FROM t WHERE id = 1", "lower\n\"x\"\n");
    EXPECT("SELECT (a + 1)::TEXT FROM t WHERE id = 1", "text\n\"11\"\n");
    EXPECT("SELECT CASE WHEN a > 0 THEN 'p' END::TEXT FROM t WHERE id = 1", "case\n\"p\"\n");
    EXPECT("SELECT CAST(lower(s) AS TEXT)::TEXT FROM t WHERE id = 1", "lower\n\"x\"\n"); /* past CAST's own word */
    EXPECT("UPDATE t SET a = a WHERE id = 1 RETURNING id::TEXT", "id::TEXT\n\"1\"\n"); /* RETURNING: the text's name (a deviation) */
    EXPECT("SELECT 1::INT", "int4\n1\n");
    EXPECT("SELECT 1::INTEGER", "int4\n1\n");
    EXPECT("SELECT 1::BIGINT", "int8\n1\n");
    EXPECT("SELECT 1::INT64", "int8\n1\n");
    EXPECT("SELECT 1::SMALLINT", "int2\n1\n");
    EXPECT("SELECT 'x'::TEXT", "text\n\"x\"\n");
    EXPECT("SELECT 'x'::VARCHAR(3)", "varchar\n\"x\"\n");
    EXPECT("SELECT 2.5::NUMERIC(3,1)", "numeric\n2.5\n");
    SOFT(!strncmp(csv_in(&g_s, "SELECT 1::DOUBLE PRECISION"), "float8\n", 7)); /* (its value's text aside) */
    EXPECT("SELECT '2026-01-01'::DATE", "date\n2026-01-01\n");
    EXPECT("SELECT 'ok'::mood", "mood\n\"ok\"\n");
    EXPECT("SELECT NULL::INT64", "int8\n\n");
    /* CAST's items keep their text's name (a view's logged columns are named so) */
    EXPECT("SELECT CAST(id AS TEXT) FROM t WHERE id = 1", "CAST(id AS TEXT)\n\"1\"\n");
    done(db);
}

/* ---- refusals: the object identifier types by name; what CAST refuses, refused alike; the lexer's edges ---- */
static void t_pgsyn_cast_refusals(void)
{
    imdb_db *db = open_fresh(test_tmpdir());
    CHECK(db);
    CHECK(cast_setup() == 0);
    REFUSED("SELECT 1::regproc", IMDB_ERR_UNSUPPORTED, "::regproc: of PostgreSQL's object identifier types imagedb takes regclass and regtype alone"); /* s100: those two pgsyn_regclass's */
    REFUSED("SELECT 1::oid", IMDB_ERR_UNSUPPORTED, "::oid");
    REFUSED("SELECT id FROM t WHERE 'x'::regrole IS NULL", IMDB_ERR_UNSUPPORTED, "::regrole");
    REFUSED("SELECT a:TEXT FROM t", IMDB_ERR_SYNTAX, "unexpected character");
    REFUSED("SELECT a: :TEXT FROM t", IMDB_ERR_SYNTAX, "unexpected character");
    REFUSED("SELECT a:: FROM t", IMDB_ERR_SYNTAX, "");
    REFUSED("SELECT a::TEXT[] FROM t", IMDB_ERR_UNSUPPORTED, "imagedb has no arrays"); /* s100: [ lexed, refused by name */
    REFUSED("SELECT a::NUMERIC FROM t", IMDB_ERR_SYNTAX, ""); /* CAST's rule: a DECIMAL's precision named */
    REFUSED("SELECT a::REAL FROM t", IMDB_ERR_UNSUPPORTED, "REAL");
    REFUSED("SELECT ts::TIME WITH TIME ZONE FROM t", IMDB_ERR_INVALID, "TIME WITH TIME ZONE");
    REFUSED("SELECT ::TEXT", IMDB_ERR_SYNTAX, "");
    REFUSED("SELECT 1 ::: INT64", IMDB_ERR_SYNTAX, "");
    /* an unknown type's name refused as CAST's (an ENUM by its name) */
    char a1[sizeof g_out];
    snprintf(a1, sizeof a1, "%s", csv_in(&g_s, "SELECT a::nosuch FROM t"));
    SOFT(!strncmp(a1, "ERR ", 4) && !strcmp(a1, csv_in(&g_s, "SELECT CAST(a AS nosuch) FROM t")));
    /* COPY, SHOW and a DEFAULT take no expression: :: there is what it was (refused) */
    REFUSED("CREATE TABLE dd (id INT64 PRIMARY KEY, a INT64 DEFAULT 5::INT64)", IMDB_ERR_SYNTAX, "");
    done(db);
}

/* ---- never in a stored text: a view's, a CHECK's, a generated column's (format 1's binders read none); a string's or a
 * comment's :: is no cast, and stays taken; the copies re-bind what was taken ---- */
static void t_pgsyn_cast_stored(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = open_fresh(dir);
    CHECK(db);
    CHECK(cast_setup() == 0);
    REFUSED("CREATE VIEW v1 AS SELECT id::TEXT AS k FROM t", IMDB_ERR_UNSUPPORTED, "a view's query holds no :: cast");
    REFUSED("CREATE VIEW v2 AS SELECT id FROM t WHERE a = (SELECT MAX(a)::INT64 FROM t)", IMDB_ERR_UNSUPPORTED,
            "a view's query holds no :: cast");
    REFUSED("CREATE VIEW v2 AS SELECT id FROM t UNION SELECT 1::INT64", IMDB_ERR_UNSUPPORTED, "holds no :: cast");
    REFUSED("CREATE VIEW v2 (k) AS WITH w AS (SELECT id::TEXT AS k FROM t) SELECT k FROM w", IMDB_ERR_UNSUPPORTED,
            "holds no :: cast");
    REFUSED("CREATE TABLE c1 (id INT64 PRIMARY KEY, a INT64 CHECK (a::INT64 > 0))", IMDB_ERR_UNSUPPORTED, "holds no :: cast");
    REFUSED("CREATE TABLE c1 (id INT64 PRIMARY KEY, a INT64, CONSTRAINT c1_k CHECK (a > 0::INT64))", IMDB_ERR_UNSUPPORTED,
            "holds no :: cast");
    REFUSED("ALTER TABLE t ADD CHECK (a::INT64 > -100)", IMDB_ERR_UNSUPPORTED, "holds no :: cast");
    REFUSED("CREATE TABLE g1 (id INT64 PRIMARY KEY, a INT64, g INT64 GENERATED ALWAYS AS (a::INT64 * 2) STORED)",
            IMDB_ERR_UNSUPPORTED, "holds no :: cast");
    CHECK(!imdb_table_by_name(db, "c1") && !imdb_table_by_name(db, "g1"));
    /* a string's and a comment's :: : no token, taken as before */
    TAKEN("CREATE VIEW v3 AS SELECT id, 'a::b' AS s FROM t");
    TAKEN("CREATE VIEW v4 AS SELECT id FROM t -- x::y\n");
    TAKEN("CREATE TABLE c2 (id INT64 PRIMARY KEY, s TEXT CHECK (s <> 'a::b'))");
    TAKEN("CREATE TABLE g2 (id INT64 PRIMARY KEY, s TEXT, g TEXT GENERATED ALWAYS AS (s || '::') STORED)");
    TAKEN("INSERT INTO g2 (id, s) VALUES (1, 'q')");
    EXPECT("SELECT s FROM v3 WHERE id = 1", "s\n\"a::b\"\n");
    EXPECT("SELECT g FROM g2", "g\n\"q::\"\n");
    REFUSED("INSERT INTO c2 VALUES (1, 'a::b')", IMDB_ERR_CONSTRAINT, "violates check constraint");
    /* a statement reading the views may cast with :: (the statement's text is not stored) */
    EXPECT("SELECT COUNT(*)::TEXT AS n FROM v4", "n\n\"3\"\n");
    SOFT(verify_db(db) == 0);
    done(db);
    for (int pass = 0; pass < 2; pass++) { /* a snapshot open after a CHECKPOINT, then a full replay: the texts re-bind */
        db = open_at(dir, pass == 1);
        CHECK(db);
        if (!pass) SOFT(run("CHECKPOINT") == 0);
        EXPECT("SELECT s FROM v3 WHERE id = 1", "s\n\"a::b\"\n");
        EXPECT("SELECT COUNT(*) FROM v4", "count\n3\n");
        EXPECT("SELECT g FROM g2", "g\n\"q::\"\n");
        SOFT(verify_db(db) == 0);
        done(db);
    }
    CHECK(audit_ok(dir));
}

/* ---- pgbench's statements: END, COMMIT's synonym; VACUUM and ANALYZE, taken and of no effect; CREATE TABLE's WITH
 * (fillfactor = n), taken and kept nowhere ---- */
static void t_pgsyn_end(void)
{
    imdb_db *db = open_fresh(test_tmpdir());
    CHECK(db);
    TAKEN("CREATE TABLE t (id INT64 PRIMARY KEY, a INT64)");
    static const char *const ends[] = {"END", "END TRANSACTION", "END WORK", "end;"};
    for (size_t i = 0; i < sizeof ends / sizeof *ends; i++) {
        char ins[96];
        snprintf(ins, sizeof ins, "INSERT INTO t VALUES (%zu, 1)", i + 1);
        uint64_t q0 = db->seq;
        TAKEN("BEGIN");
        TAKEN(ins);
        imdb_result r;
        imdb_err e = {0};
        int rc = imdb_exec_one(&g_s, ends[i], strlen(ends[i]), NULL, 0, &r, &e);
        SOFT(rc == 0 && !strncmp(r.status, "COMMIT", 6) && !strcmp(r.verb, "COMMIT") && db->seq == q0 + 1 && !g_s.txn.open);
        if (!rc) imdb_result_free(&r);
    }
    EXPECT("SELECT COUNT(*) FROM t", "count\n4\n");
    REFUSED("END", IMDB_ERR_STATE, "no transaction is open"); /* as COMMIT's (PostgreSQL's a WARNING: D40) */
    REFUSED("END TRANSACTION AND CHAIN", IMDB_ERR_SYNTAX, "");
    /* a doomed block's END is its ROLLBACK, as COMMIT's: the conflict's words */
    imdb_session b;
    imdb_session_init(&b, db);
    TAKEN("BEGIN");
    TAKEN("UPDATE t SET a = 2 WHERE id = 1");
    imdb_result r;
    imdb_err e = {0};
    CHECK(imdb_exec_one(&b, "UPDATE t SET a = 3 WHERE id = 1", 31, NULL, 0, &r, &e) == 0);
    imdb_result_free(&r);
    SOFT(run("END") == IMDB_ERR_CONFLICT); /* its words a COMMIT's */
    if (g_s.txn.open) TAKEN("ROLLBACK");
    EXPECT("SELECT a FROM t WHERE id = 1", "a\n3\n");
    imdb_session_close(&b);
    done(db);
}

static void t_pgsyn_vacuum(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = open_fresh(dir);
    CHECK(db);
    TAKEN("CREATE TABLE t (id INT64 PRIMARY KEY, a INT64)");
    TAKEN("CREATE TABLE u (id INT64 PRIMARY KEY)");
    TAKEN("CREATE VIEW v AS SELECT id FROM t");
    TAKEN("CREATE SEQUENCE sq");
    TAKEN("CREATE INDEX t_a ON t (a)");
    TAKEN("INSERT INTO t VALUES (1, 1), (2, 2)");
    CHECK(imdb_priv_kind_need(ST_VACUUM) == 0 && imdb_priv_kind_need(ST_ANALYZE) == 0 &&
          imdb_ro_kind_need(ST_VACUUM) == IMDB_RO_TAKEN && imdb_ro_kind_need(ST_ANALYZE) == IMDB_RO_TAKEN &&
          !strcmp(imdb_stmt_verb(ST_VACUUM), "VACUUM") && !strcmp(imdb_stmt_verb(ST_ANALYZE), "ANALYZE"));
    uint8_t d0[32], d1[32];
    imdb_lthash_digest(db->meta.digest_alg, &db->global, d0);
    static const struct {
        const char *sql, *status;
    } ok[] = {
        {"VACUUM", "VACUUM"}, {"VACUUM t", "VACUUM"}, {"VACUUM ANALYZE t", "VACUUM"}, {"VACUUM ANALYSE t", "VACUUM"},
        {"VACUUM FULL FREEZE VERBOSE ANALYZE t, u", "VACUUM"}, {"VACUUM FULL", "VACUUM"}, {"VACUUM VERBOSE public.t", "VACUUM"},
        {"VACUUM (ANALYZE, VERBOSE) t", "VACUUM"}, {"VACUUM (FULL true, FREEZE off, INDEX_CLEANUP auto, PARALLEL 2) t", "VACUUM"},
        {"VACUUM (SKIP_LOCKED 1, DISABLE_PAGE_SKIPPING 0, PROCESS_TOAST, TRUNCATE false) t", "VACUUM"},
        {"vacuum analyze t;", "VACUUM"}, {"VACUUM t, t", "VACUUM"},
        {"VACUUM v", "VACUUM"}, {"VACUUM sq", "VACUUM"}, {"VACUUM t_a", "VACUUM"}, {"VACUUM information_schema.tables", "VACUUM"},
        {"ANALYZE", "ANALYZE"}, {"ANALYZE t", "ANALYZE"}, {"ANALYSE VERBOSE t, u", "ANALYZE"}, {"ANALYZE (VERBOSE) t", "ANALYZE"},
        {"ANALYZE (SKIP_LOCKED true, VERBOSE off) u", "ANALYZE"},
    };
    for (size_t i = 0; i < sizeof ok / sizeof *ok; i++) {
        uint64_t q0 = db->seq;
        imdb_result r;
        imdb_err e = {0};
        int rc = imdb_exec_one(&g_s, ok[i].sql, strlen(ok[i].sql), NULL, 0, &r, &e);
        if (rc || strcmp(r.status, ok[i].status) || strcmp(r.verb, ok[i].status) || db->seq != q0) {
            char m[700];
            snprintf(m, sizeof m, "%s: %d (%s) status '%s'", ok[i].sql, rc, e.msg, rc ? "" : r.status);
            test_fail(__FILE__, __LINE__, m);
        }
        if (!rc) imdb_result_free(&r);
    }
    imdb_lthash_digest(db->meta.digest_alg, &db->global, d1);
    CHECK(!memcmp(d0, d1, 32)); /* nothing changed */
    /* the refusals: PostgreSQL's (42P01, its option words), a block's VACUUM, imagedb's no column list */
    REFUSED("VACUUM nosuch", IMDB_ERR_NOTFOUND, "no table nosuch");
    REFUSED("ANALYZE t, nosuch", IMDB_ERR_NOTFOUND, "no table nosuch");
    REFUSED("VACUUM other.t", IMDB_ERR_NOTFOUND, "no schema other");
    REFUSED("VACUUM information_schema.nosuch", IMDB_ERR_NOTFOUND, "no table information_schema.nosuch");
    REFUSED("VACUUM (nosuch) t", IMDB_ERR_SYNTAX, "unrecognized \"VACUUM\" option \"nosuch\"");
    REFUSED("ANALYZE (FULL) t", IMDB_ERR_SYNTAX, "unrecognized \"ANALYZE\" option \"full\"");
    REFUSED("VACUUM (FULL maybe) t", IMDB_ERR_INVALID, "full requires a Boolean value");
    REFUSED("VACUUM (INDEX_CLEANUP sometimes) t", IMDB_ERR_INVALID, "index_cleanup");
    REFUSED("VACUUM (PARALLEL 2000) t", IMDB_ERR_INVALID, "between 0 and 1024");
    REFUSED("VACUUM (PARALLEL) t", IMDB_ERR_INVALID, "parallel option requires a value");
    REFUSED("VACUUM t (a)", IMDB_ERR_UNSUPPORTED, "VACUUM of named columns");
    REFUSED("ANALYZE t (a, id)", IMDB_ERR_UNSUPPORTED, "ANALYZE of named columns");
    REFUSED("VACUUM ONLY t", IMDB_ERR_SYNTAX, ""); /* (no ONLY in VACUUM's grammar: a name only, then t) */
    REFUSED("VACUUM t *", IMDB_ERR_SYNTAX, "");
    REFUSED("VACUUM FREEZE FULL t", IMDB_ERR_SYNTAX, ""); /* the legacy words in PostgreSQL's order */
    REFUSED("VACUUM ()", IMDB_ERR_SYNTAX, "");
    TAKEN("BEGIN");
    REFUSED("VACUUM", IMDB_ERR_STATE, "VACUUM cannot run inside a transaction block");
    REFUSED("VACUUM ANALYZE t", IMDB_ERR_STATE, "VACUUM cannot run inside a transaction block");
    CHECK(g_s.txn.open && !g_s.txn.doomed);
    TAKEN("ANALYZE t"); /* PostgreSQL's ANALYZE runs inside one */
    TAKEN("INSERT INTO t VALUES (3, 3)");
    TAKEN("COMMIT");
    EXPECT("SELECT COUNT(*) FROM t", "count\n3\n");
    /* explain, prepare: neither takes it */
    REFUSED("EXPLAIN VACUUM t", IMDB_ERR_INVALID, "EXPLAIN explains");
    REFUSED("PREPARE p AS ANALYZE t", IMDB_ERR_INVALID, "PREPARE takes");
    done(db);
    /* a read-only open and a full replay: taken, of no effect */
    imdb_open_opts o = {.sync = 0, .read_only = true};
    imdb_err e = {0};
    db = NULL;
    CHECK(imdb_open(dir, &o, &db, &e) == 0);
    imdb_session_init(&g_s, db);
    TAKEN("VACUUM ANALYZE t");
    TAKEN("ANALYZE");
    done(db);
    CHECK(audit_ok(dir));
}

static void t_pgsyn_fillfactor(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = open_fresh(dir);
    CHECK(db);
    static const char *const ok[] = {
        "CREATE TABLE f1 (id INT64 PRIMARY KEY, a INT64) WITH (fillfactor = 100)",
        "CREATE TABLE f2 (id INT64 PRIMARY KEY) WITH (fillfactor=10) RETENTION 7 DAYS",
        "CREATE TABLE f3 (id INT64 PRIMARY KEY) RETENTION 7 DAYS WITH (FILLFACTOR = '90')",
        "create table f4 (id int primary key) with (fillfactor=100)",
    };
    for (size_t i = 0; i < sizeof ok / sizeof *ok; i++) TAKEN(ok[i]);
    REFUSED("CREATE TABLE g1 (id INT64 PRIMARY KEY) WITH (fillfactor = 9)", IMDB_ERR_INVALID, "out of bounds for option \"fillfactor\"");
    REFUSED("CREATE TABLE g1 (id INT64 PRIMARY KEY) WITH (fillfactor = 101)", IMDB_ERR_INVALID, "out of bounds");
    REFUSED("CREATE TABLE g1 (id INT64 PRIMARY KEY) WITH (fillfactor = 'x')", IMDB_ERR_INVALID, "invalid value for integer option");
    REFUSED("CREATE TABLE g1 (id INT64 PRIMARY KEY) WITH (fillfactor = 50, fillfactor = 60)", IMDB_ERR_INVALID,
            "specified more than once");
    REFUSED("CREATE TABLE g1 (id INT64 PRIMARY KEY) WITH (autovacuum_enabled = false)", IMDB_ERR_UNSUPPORTED,
            "storage parameter autovacuum_enabled");
    REFUSED("CREATE TABLE g1 (id INT64 PRIMARY KEY) WITH (toast.autovacuum_enabled = false)", IMDB_ERR_UNSUPPORTED,
            "storage parameter toast");
    REFUSED("CREATE TABLE g1 (id INT64 PRIMARY KEY) WITH ()", IMDB_ERR_SYNTAX, "");
    REFUSED("CREATE TABLE g1 (id INT64 PRIMARY KEY) WITH (fillfactor)", IMDB_ERR_SYNTAX, "");
    REFUSED("CREATE TABLE g1 (id INT64 PRIMARY KEY) WITH OIDS", IMDB_ERR_SYNTAX, "");
    REFUSED("CREATE TABLE g1 (id INT64 PRIMARY KEY) WITH (fillfactor = 70) WITH (fillfactor = 70)", IMDB_ERR_SYNTAX, "");
    REFUSED("CREATE TABLE g1 (id INT64 PRIMARY KEY) RETENTION 7 DAYS RETENTION 7 DAYS", IMDB_ERR_SYNTAX, "");
    CHECK(!imdb_table_by_name(db, "g1"));
    TAKEN("INSERT INTO f1 VALUES (1, 1)");
    EXPECT("SELECT COUNT(*) FROM f1", "count\n1\n");
    imdb_table *f2 = imdb_table_by_name(db, "f2");
    CHECK(f2 && f2->retention_us == 7ull * 86400 * 1000000);
    imdb_table *f3 = imdb_table_by_name(db, "f3");
    CHECK(f3 && f3->retention_us == 7ull * 86400 * 1000000);
    SOFT(verify_db(db) == 0);
    done(db);
    db = open_at(dir, true); /* kept nowhere: the log's CREATE is its schema's fields, so a full replay makes the same table */
    CHECK(db);
    EXPECT("SELECT COUNT(*) FROM f1", "count\n1\n");
    done(db);
    CHECK(audit_ok(dir));
}

/* ---- D40 #20: a TimeZone given as a POSIX offset, PostgreSQL's last try (east of UTC for a minus): the session's alone,
 * at SET and at the startup; AT TIME ZONE keeps tzdata's names (a stored view's answers must not change between binaries)
 * ---- */
static void t_pgsyn_tz_posix(void)
{
    static const struct {
        const char *s;
        int rc;
        int32_t off;
    } k[] = {
        {"GMT-05:00", 0, 5 * 3600}, {"GMT+05:30", 0, -(5 * 3600 + 1800)}, {"EST5", 0, -5 * 3600}, {"UTC+3", 0, -3 * 3600},
        {"<+0530>-05:30", 0, 5 * 3600 + 1800}, {"GMT-24:59:59", 0, 89999}, {"GMT+0", 0, 0},
        {"CET-1CEST,M3.5.0,M10.5.0/3", IMDB_ERR_UNSUPPORTED, 0}, {"EST5EDT", IMDB_ERR_INVALID, 0},
        {"+05:30", IMDB_ERR_INVALID, 0}, {"GMT-25:00", IMDB_ERR_INVALID, 0}, {"", IMDB_ERR_INVALID, 0}, {"GM-05", IMDB_ERR_INVALID, 0},
        {"GMT-05:00x", IMDB_ERR_INVALID, 0}, {"Europe/London", IMDB_ERR_INVALID, 0},
    };
    for (size_t i = 0; i < sizeof k / sizeof *k; i++) {
        imdb_tz *z = NULL;
        imdb_err e = {0};
        int rc = imdb_tz_posix_fixed(k[i].s, strlen(k[i].s), &z, &e);
        if (rc != k[i].rc || (!rc && (!z || z->off0 != k[i].off || strcmp(z->name, k[i].s) ||
                                      imdb_tz_offset(z, 1700000000000000ll) != k[i].off ||
                                      imdb_tz_utc_of_local(z, 1700000000000000ll) != 1700000000000000ll - (int64_t)k[i].off * 1000000))) {
            char m[300];
            snprintf(m, sizeof m, "%s: rc %d want %d, offset %d want %d (%s)", k[i].s, rc, k[i].rc, z ? z->off0 : 0, k[i].off, e.msg);
            test_fail(__FILE__, __LINE__, m);
        }
        if (z) {
            imdb_tz_free(z);
            imdb_free(z);
        }
    }
    const char *dir = test_tmpdir();
    imdb_db *db = open_fresh(dir);
    CHECK(db);
    TAKEN("CREATE TABLE z (id INT64 PRIMARY KEY, at TIMESTAMPTZ)");
    TAKEN("SET TIME ZONE 'GMT-05:00'");
    EXPECT("SHOW TIME ZONE", "TimeZone\n\"GMT-05:00\"\n");
    EXPECT("SELECT CAST(CAST('2026-01-01 00:00:00+00' AS TIMESTAMPTZ) AS TIMESTAMP) AS w", "w\n2026-01-01 05:00:00\n");
    TAKEN("INSERT INTO z VALUES (1, '2026-01-01 05:00:00')"); /* a literal without an offset: read in the session's zone */
    TAKEN("SET TIME ZONE 'GMT+05:30'");
    EXPECT("SELECT CAST(at AS TIMESTAMP) AS w FROM z", "w\n2025-12-31 18:30:00\n");
    TAKEN("SET timezone = 'EST5'");
    EXPECT("SHOW timezone", "TimeZone\n\"EST5\"\n");
    REFUSED("SET TIME ZONE 'CET-1CEST,M3.5.0,M10.5.0/3'", IMDB_ERR_UNSUPPORTED, "daylight time");
    REFUSED("SET TIME ZONE 'Nowhere/Land'", IMDB_ERR_INVALID, "");
    REFUSED("SET TIME ZONE 'GMT-25:00'", IMDB_ERR_INVALID, "");
    EXPECT("SHOW TIME ZONE", "TimeZone\n\"EST5\"\n"); /* each refusal left the zone */
    /* AT TIME ZONE keeps tzdata's names: a constant zone a stored view may hold must answer alike on every binary */
    EXPECT("SELECT at AT TIME ZONE 'GMT-05:00' FROM z", "ERR ");
    TAKEN("SET TIME ZONE 'America/New_York'"); /* a tzdata zone after an offset: the offset's zone freed */
    EXPECT("SHOW TIME ZONE", "TimeZone\n\"America/New_York\"\n");
    TAKEN("SET TIME ZONE 'GMT-01:00'");
    TAKEN("SET TIME ZONE DEFAULT");
    EXPECT("SHOW TIME ZONE", "TimeZone\n\"UTC\"\n");
    EXPECT("SELECT CAST(at AS TIMESTAMP) AS w FROM z", "w\n2026-01-01 00:00:00\n"); /* the instant the write read */
    /* the startup's entry, the v3 front end's: the same SET */
    imdb_err e = {0};
    CHECK(imdb_session_startup_set(&g_s, "TimeZone", 8, "GMT-05:30", 9, &e) == 0);
    SOFT(!strcmp(imdb_session_param(&g_s, "TimeZone"), "GMT-05:30"));
    EXPECT("SELECT CAST(at AS TIMESTAMP) AS w FROM z", "w\n2026-01-01 05:30:00\n");
    imdb_err e2 = {0};
    SOFT(imdb_session_startup_set(&g_s, "TimeZone", 8, "CET-1CEST,M3.5.0,M10.5.0/3", 26, &e2) == IMDB_ERR_UNSUPPORTED);
    SOFT(!strcmp(imdb_session_param(&g_s, "TimeZone"), "GMT-05:30"));
    done(db); /* the session's own zone freed at its close (the harness's heap counter) */
    db = open_at(dir, true); /* the log holds the instant, not the zone */
    CHECK(db);
    EXPECT("SELECT CAST(at AS TIMESTAMP) AS w FROM z", "w\n2026-01-01 00:00:00\n");
    done(db);
}

/* ---- D40 #27: PostgreSQL's notices, kept in the result for the v3 front end (the CLI and IMDBWIR1 show none): a DROP ... IF
 * EXISTS of nothing, CASCADE's dependents, a VACUUM's or ANALYZE's skip ---- */
typedef struct note {
    bool warning;
    char msg[256], det[1100];
} note;

/* sql run; its notices into out (at most n), their count, or -1 on its failure */
static int notes_of(const char *sql, note *out, int n)
{
    imdb_result r;
    imdb_err e = {0};
    if (imdb_exec_one(&g_s, sql, strlen(sql), NULL, 0, &r, &e)) {
        snprintf(g_errmsg, sizeof g_errmsg, "%s", e.msg);
        return -1;
    }
    int k = 0;
    size_t at = 0;
    for (; k < r.nnotes && k < n && at < r.notes.len; k++) {
        out[k].warning = r.notes.p[at++] == 1;
        snprintf(out[k].msg, sizeof out[k].msg, "%s", (const char *)r.notes.p + at);
        at += strlen((const char *)r.notes.p + at) + 1;
        snprintf(out[k].det, sizeof out[k].det, "%s", (const char *)r.notes.p + at);
        at += strlen((const char *)r.notes.p + at) + 1;
    }
    int total = r.nnotes;
    imdb_result_free(&r);
    return k == total ? k : -2;
}

#define NOTES(sql, want_n, ...)                                                                                        \
    do {                                                                                                               \
        note nt_[8];                                                                                                   \
        static const char *const w_[] = {__VA_ARGS__};                                                                 \
        int got_ = notes_of((sql), nt_, 8);                                                                            \
        bool ok_ = got_ == (want_n);                                                                                   \
        for (int i_ = 0; ok_ && i_ < got_; i_++) ok_ = !strcmp(nt_[i_].msg, w_[i_]);                                   \
        if (!ok_) {                                                                                                    \
            char m_[900];                                                                                              \
            snprintf(m_, sizeof m_, "%s: %d notices, want %d; first '%s' (%s)", (sql), got_, (want_n),                \
                     got_ > 0 ? nt_[0].msg : "", g_errmsg);                                                            \
            test_fail(__FILE__, __LINE__, m_);                                                                         \
        }                                                                                                              \
    } while (0)

static void t_pgsyn_notices(void)
{
    imdb_db *db = open_fresh(test_tmpdir());
    CHECK(db);
    TAKEN("CREATE TABLE a (id INT64 PRIMARY KEY)");
    TAKEN("CREATE TABLE b (id INT64 PRIMARY KEY)");
    TAKEN("CREATE VIEW va AS SELECT id FROM a");
    TAKEN("CREATE SEQUENCE sq");
    TAKEN("CREATE INDEX a_id2 ON a (id)");
    /* DROP ... IF EXISTS of nothing: one NOTICE a name, in the written order; none for a name dropped */
    NOTES("DROP TABLE IF EXISTS b, nosuch1, nosuch2", 2, "table \"nosuch1\" does not exist, skipping",
          "table \"nosuch2\" does not exist, skipping");
    NOTES("DROP TABLE IF EXISTS nosuch3", 1, "table \"nosuch3\" does not exist, skipping");
    NOTES("DROP VIEW IF EXISTS novw", 1, "view \"novw\" does not exist, skipping");
    NOTES("DROP INDEX IF EXISTS noix", 1, "index \"noix\" does not exist, skipping");
    NOTES("DROP SEQUENCE IF EXISTS nosq", 1, "sequence \"nosq\" does not exist, skipping");
    NOTES("DROP TYPE IF EXISTS noty", 1, "type \"noty\" does not exist, skipping");
    NOTES("DROP ROLE IF EXISTS noro", 1, "role \"noro\" does not exist, skipping");
    NOTES("DROP TABLE b2", -1, ""); /* (refused: no notice, the error) */
    TAKEN("CREATE TABLE b2 (id INT64 PRIMARY KEY)");
    NOTES("DROP TABLE IF EXISTS b2", 0, "");
    /* the status the CLI prints is unchanged by them */
    imdb_result r;
    imdb_err e = {0};
    CHECK(imdb_exec_one(&g_s, "DROP TABLE IF EXISTS gone1", 26, NULL, 0, &r, &e) == 0);
    SOFT(!strcmp(r.status, "DROP TABLE") && r.nnotes == 1);
    imdb_result_free(&r);
    /* CASCADE: one dependent named, several counted with a DETAIL line each (the dependents alone, never a listed one) */
    TAKEN("CREATE TABLE p (id INT64 PRIMARY KEY)");
    TAKEN("CREATE TABLE c (id INT64 PRIMARY KEY, pid INT64 REFERENCES p)");
    TAKEN("CREATE VIEW vp AS SELECT id FROM p");
    note nt[4];
    int n = notes_of("DROP TABLE p CASCADE", nt, 4);
    SOFT(n == 1 && !strcmp(nt[0].msg, "drop cascades to 2 other objects") &&
         !strcmp(nt[0].det, "drop cascades to view vp\ndrop cascades to constraint c_pid_fkey on table c"));
    TAKEN("CREATE VIEW vb AS SELECT id FROM a");
    TAKEN("CREATE VIEW vbb AS SELECT id FROM vb");
    NOTES("DROP VIEW vb CASCADE", 1, "drop cascades to view vbb");
    TAKEN("CREATE VIEW vc AS SELECT id FROM a");
    NOTES("DROP VIEW vc CASCADE", 0, ""); /* nothing depends on it */
    /* VACUUM's and ANALYZE's skip: PostgreSQL's WARNING */
    n = notes_of("VACUUM va, a, sq", nt, 4);
    SOFT(n == 2 && nt[0].warning && !strcmp(nt[0].msg, "skipping \"va\" --- cannot vacuum non-tables or special system tables") &&
         nt[1].warning && !strcmp(nt[1].msg, "skipping \"sq\" --- cannot vacuum non-tables or special system tables"));
    NOTES("ANALYZE a_id2", 1, "skipping \"a_id2\" --- cannot analyze non-tables or special system tables");
    NOTES("VACUUM information_schema.tables", 1, "skipping \"tables\" --- cannot vacuum non-tables or special system tables");
    /* the bound: a DROP of 64 missing names, 64 notices */
    char big[2048];
    size_t at = (size_t)snprintf(big, sizeof big, "DROP TABLE IF EXISTS m0");
    for (int i = 1; i < 64; i++) at += (size_t)snprintf(big + at, sizeof big - at, ", m%d", i);
    CHECK(imdb_exec_one(&g_s, big, at, NULL, 0, &r, &e) == 0);
    SOFT(r.nnotes == 64 && r.nnotes <= IMDB_MAX_NOTICES);
    imdb_result_free(&r);
    done(db);
}

/* ---- s100 (0): quoted identifiers, PostgreSQL's, as an output column's alias and an ORDER BY key naming one ---- */

/* the names of sql's result columns, joined by '|', or "ERR words" */
static const char *names_of(const char *sql)
{
    imdb_result r;
    imdb_err_clear(&g_e);
    if (imdb_exec_one(&g_s, sql, strlen(sql), NULL, 0, &r, &g_e)) {
        snprintf(g_out, sizeof g_out, "ERR %s", g_e.msg);
        return g_out;
    }
    size_t at = 0;
    g_out[0] = 0;
    for (uint16_t c = 0; c < r.ncols && at < sizeof g_out; c++)
        at += (size_t)snprintf(g_out + at, sizeof g_out - at, "%s%s", c ? "|" : "", r.names[c]);
    imdb_result_free(&r);
    return g_out;
}

#define NAMES(sql, want)                                                                                               \
    do {                                                                                                               \
        const char *got_ = names_of(sql);                                                                              \
        if (strcmp(got_, (want))) {                                                                                    \
            char m_[1200];                                                                                             \
            snprintf(m_, sizeof m_, "%s\n      want names: %s\n      got:        %.600s", (sql), (want), got_);        \
            test_fail(__FILE__, __LINE__, m_);                                                                         \
        }                                                                                                              \
    } while (0)

typedef struct {
    size_t n, len[8];
} splits;

static int split_note(void *arg, const char *sql, size_t len)
{
    (void)sql;
    splits *s = arg;
    if (s->n < 8) s->len[s->n] = len;
    s->n++;
    return IMDB_OK;
}

static void t_pgsyn_quoted(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = open_fresh(dir);
    CHECK(db);
    CHECK(cast_setup() == 0);
    /* the name's bytes as written: case, a space, "" a quote, UTF-8; with AS and without */
    NAMES("SELECT id AS \"TABLE_CAT\", a \"Mixed Case\", s AS \"a\"\"b\", 1 AS \"\xc3\xa9t\xc3\xa9\" FROM t WHERE id = 1",
          "TABLE_CAT|Mixed Case|a\"b|\xc3\xa9t\xc3\xa9");
    NAMES("SELECT 1 AS \"X\"", "X");
    NAMES("SELECT 1 AS \"select\"", "select"); /* a reserved word, quoted, is a name */
    char name63[80] = "SELECT 1 AS \"", name64[80];
    for (int i = 0; i < 63; i++) strcat(name63, "q");
    snprintf(name64, sizeof name64, "%sq\"", name63);
    strcat(name63, "\"");
    char q63[64];
    memset(q63, 'q', 63);
    q63[63] = 0;
    NAMES(name63, q63);
    REFUSED(name64, IMDB_ERR_LIMIT, "longer than 63 bytes"); /* PostgreSQL cuts it with a NOTICE */
    /* ORDER BY a quoted alias: the output column's, by its exact bytes (getTables' ORDER BY "TABLE_TYPE","TABLE_SCHEM") */
    EXPECT("SELECT id AS \"K\", a AS \"A\" FROM t WHERE a IS NOT NULL ORDER BY \"A\" DESC,\"K\"", "K,A\n1,10\n2,-20\n");
    EXPECT("SELECT id AS \"K\" FROM t ORDER BY \"K\" DESC LIMIT 1", "K\n3\n");
    NAMES("SELECT * FROM (SELECT 1 AS \"TABLE_CAT\") AS q", "TABLE_CAT"); /* a derived table keeps the name */
    /* refused by name everywhere else */
    REFUSED("SELECT \"id\" FROM t", IMDB_ERR_UNSUPPORTED, "a quoted identifier (\"x\", at offset 7)");
    REFUSED("SELECT * FROM \"t\"", IMDB_ERR_UNSUPPORTED, "names an output column (AS \"x\") alone");
    REFUSED("SELECT id FROM t AS \"x\"", IMDB_ERR_UNSUPPORTED, "a quoted identifier");
    REFUSED("SELECT q.\"TABLE_CAT\" FROM (SELECT 1 AS \"TABLE_CAT\") AS q", IMDB_ERR_UNSUPPORTED, "a quoted identifier");
    REFUSED("CREATE TABLE \"Q\" (id INT64 PRIMARY KEY)", IMDB_ERR_UNSUPPORTED, "a quoted identifier");
    REFUSED("INSERT INTO t (\"id\") VALUES (7)", IMDB_ERR_UNSUPPORTED, "a quoted identifier");
    REFUSED("SELECT id AS \"K\" FROM t ORDER BY \"k\"", IMDB_ERR_UNSUPPORTED, "names no output column"); /* bytes, not case */
    REFUSED("SELECT id FROM t ORDER BY \"id\"", IMDB_ERR_UNSUPPORTED, "names no output column");
    REFUSED("SELECT 1 AS \"\"", IMDB_ERR_SYNTAX, "zero-length delimited identifier");
    REFUSED("SELECT 1 AS \"x", IMDB_ERR_SYNTAX, "unterminated quoted identifier");
    EXPECT("SELECT s.table_cat FROM (SELECT 1 AS \"TABLE_CAT\") AS s", "ERR "); /* unquoted folds: no such column */
    /* a string's or a comment's quote is no identifier */
    EXPECT("SELECT '\"x\"' AS v", "v\n\"\"\"x\"\"\"\n");
    EXPECT("SELECT 1 AS v -- \"x\n", "v\n1\n");
    /* the splitters: a quoted name's semicolon, comment openers and quote are its own (imdb_split_statements; the
     * stream's form, cut at every byte) */
    static const char sp[] = "SELECT 1 AS \"a;b\"; SELECT 2 AS \"it's\"; SELECT 3 AS \"a--b\"; SELECT 4 AS \"a/*b\"; "
                             "SELECT 5 AS \"x\"\";\"";
    splits all = {0};
    imdb_err_clear(&g_e);
    CHECK(imdb_split_statements(sp, sizeof sp - 1, split_note, &all, &g_e) == 0);
    SOFT(all.n == 5);
    for (size_t cut = 0; cut <= sizeof sp - 1; cut++) {
        splits part = {0};
        size_t used = 0;
        imdb_err_clear(&g_e);
        SOFT(imdb_split_complete(sp, cut, split_note, &part, &used, &g_e) == 0);
        size_t end = 0, want = 0; /* every statement ending (its ;) within the cut, and no other */
        for (size_t k = 0; k < all.n && k < 4; k++) {
            end += all.len[k];
            if (end <= cut) want++;
        }
        SOFT(part.n == want);
        for (size_t k = 0; k < part.n && k < 8; k++) SOFT(part.len[k] == all.len[k]);
    }
    imdb_err_clear(&g_e);
    SOFT(imdb_split_statements("SELECT 1 AS \"a;", 15, split_note, &all, &g_e) == IMDB_ERR_SYNTAX);
    for (int i = 0; i < 4; i++) { /* each statement runs whole (its name holds the semicolon, the opener or the quote) */
        static const char *const one[] = {"SELECT 1 AS \"a;b\"", "SELECT 2 AS \"it's\"", "SELECT 3 AS \"a--b\"",
                                          "SELECT 4 AS \"a/*b\""};
        static const char *const nm[] = {"a;b", "it's", "a--b", "a/*b"};
        NAMES(one[i], nm[i]);
    }
    /* the event log's shape keeps the name as written (a name, never a value) */
    char shape[256];
    imdb_sql_shape("SELECT 1 AS \"TABLE_CAT\"", 23, shape, sizeof shape);
    SOFT(!strcmp(shape, "SELECT ? AS \"TABLE_CAT\""));
    /* prepared and described: the column's name */
    TAKEN("PREPARE pq AS SELECT id AS \"ID\" FROM t WHERE id = $1");
    NAMES("EXECUTE pq (1)", "ID");
    /* never in a stored text (format 1's binders lex no "): the doors refuse it by name */
    REFUSED("CREATE VIEW vq AS SELECT id AS \"K\" FROM t", IMDB_ERR_UNSUPPORTED, "a view's query holds no quoted identifier");
    REFUSED("CREATE VIEW vq AS SELECT id FROM t WHERE id IN (SELECT id AS \"K\" FROM t)", IMDB_ERR_UNSUPPORTED,
            "holds no quoted identifier");
    REFUSED("CREATE VIEW vq AS SELECT id AS k FROM t ORDER BY \"k\"", IMDB_ERR_UNSUPPORTED, "holds no quoted identifier"); /* k's bytes */
    REFUSED("CREATE TABLE cq (id INT64 PRIMARY KEY, a INT64 CHECK (\"a\" > 0))", IMDB_ERR_UNSUPPORTED, "a quoted identifier");
    REFUSED("CREATE TABLE gq (id INT64 PRIMARY KEY, a INT64, g INT64 GENERATED ALWAYS AS (\"a\" * 2) STORED)",
            IMDB_ERR_UNSUPPORTED, "a quoted identifier");
    CHECK(!imdb_table_by_name(db, "cq") && !imdb_table_by_name(db, "gq") && !imdb_view_by_name(db, "vq"));
    TAKEN("CREATE VIEW vq2 AS SELECT id, '\"K\"' AS s FROM t"); /* a string's quotes: as before */
    EXPECT("SELECT s FROM vq2 WHERE id = 1", "s\n\"\"\"K\"\"\"\n");
    SOFT(verify_db(db) == 0);
    done(db);
    CHECK(audit_ok(dir));
}

/* ---- s100 (0b): pg_catalog.f(...) calls f itself; never in a stored text ---- */
static void t_pgsyn_qcall(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = open_fresh(dir);
    CHECK(db);
    CHECK(cast_setup() == 0);
    TAKEN("CREATE SEQUENCE sq");
    EXPECT("SELECT pg_catalog.lower(s) AS v FROM t WHERE id = 1", "v\n\"x\"\n");
    EXPECT("SELECT PG_CATALOG.Lower(s) AS v FROM t WHERE id = 1", "v\n\"x\"\n"); /* unquoted: folded */
    EXPECT("SELECT pg_catalog.abs(a) AS v FROM t WHERE id = 2", "v\n20\n");
    EXPECT("SELECT pg_catalog.count(*) AS n FROM t", "n\n3\n");
    EXPECT("SELECT pg_catalog.sum(a) AS n, pg_catalog.max(id) AS m FROM t", "n,m\n-10,3\n");
    EXPECT("SELECT pg_catalog.current_database() AS d, pg_catalog.current_schema() AS s", "d,s\n\"imagedb\",\"public\"\n");
    EXPECT("SELECT id, pg_catalog.row_number() OVER (ORDER BY id DESC) AS r FROM t ORDER BY id", "id,r\n1,3\n2,2\n3,1\n");
    EXPECT("SELECT pg_catalog.nextval('sq') AS v", "v\n1\n"); /* a write, as nextval's */
    EXPECT("SELECT id FROM t WHERE pg_catalog.length(s) = 2", "id\n2\n");
    EXPECT("SELECT pg_catalog.lower(s)::TEXT FROM t WHERE id = 1", "lower\n\"x\"\n"); /* a :: item: the function's name */
    TAKEN("PREPARE pc AS SELECT pg_catalog.abs(a) AS v FROM t WHERE id = $1");
    EXPECT("EXECUTE pc (2)", "v\n20\n");
    /* refused by name: PostgreSQL's syntax forms, other qualifiers, a function imagedb has not */
    REFUSED("SELECT pg_catalog.coalesce(a, 0) FROM t", IMDB_ERR_UNSUPPORTED, "PostgreSQL's grammar reads coalesce as syntax");
    REFUSED("SELECT pg_catalog.cast(a) FROM t", IMDB_ERR_UNSUPPORTED, "reads cast as syntax");
    REFUSED("SELECT pg_catalog.nosuch(1)", IMDB_ERR_NOTFOUND, "function nosuch does not exist");
    REFUSED("SELECT public.lower(s) FROM t", IMDB_ERR_NOTFOUND, "function public.lower does not exist");
    REFUSED("SELECT information_schema._pg_expandarray(a) FROM t", IMDB_ERR_NOTFOUND,
            "function information_schema._pg_expandarray does not exist");
    EXPECT("SELECT pg_catalog.lower FROM t", "ERR "); /* no ( : a qualified column, of no such relation */
    /* never in a stored text (a format-1 binder reads s.f( as a column then a syntax error) */
    REFUSED("CREATE VIEW vc AS SELECT pg_catalog.lower(s) AS l FROM t", IMDB_ERR_UNSUPPORTED,
            "a view's query holds no pg_catalog.f(...) call");
    REFUSED("CREATE VIEW vc AS SELECT id FROM t WHERE EXISTS (SELECT 1 FROM t AS u WHERE pg_catalog.abs(u.a) > 0)",
            IMDB_ERR_UNSUPPORTED, "holds no pg_catalog.f(...) call");
    REFUSED("CREATE TABLE cc (id INT64 PRIMARY KEY, a INT64 CHECK (pg_catalog.abs(a) < 100))", IMDB_ERR_UNSUPPORTED,
            "a CHECK's or a generated column's text holds no pg_catalog.f(...) call");
    REFUSED("ALTER TABLE t ADD CHECK (pg_catalog.abs(a) < 100)", IMDB_ERR_UNSUPPORTED, "holds no pg_catalog.f(...) call");
    REFUSED("CREATE TABLE gc (id INT64 PRIMARY KEY, a INT64, g INT64 GENERATED ALWAYS AS (pg_catalog.abs(a)) STORED)",
            IMDB_ERR_UNSUPPORTED, "holds no pg_catalog.f(...) call");
    CHECK(!imdb_table_by_name(db, "cc") && !imdb_table_by_name(db, "gc") && !imdb_view_by_name(db, "vc"));
    TAKEN("CREATE VIEW vc2 AS SELECT id, abs(a) AS v FROM t"); /* unqualified: as before */
    EXPECT("SELECT v FROM vc2 WHERE id = 2", "v\n20\n");
    SOFT(verify_db(db) == 0);
    done(db);
    CHECK(audit_ok(dir));
}

/* ---- s100 (1): 'name'::regclass and 'name'::regtype, a name's OID (an INT64) at the statement's read point ---- */
static void t_pgsyn_regclass(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = open_fresh(dir);
    CHECK(db);
    CHECK(cast_setup() == 0);
    TAKEN("CREATE INDEX t_a ON t (a)");
    TAKEN("CREATE VIEW tv AS SELECT id FROM t");
    TAKEN("CREATE SEQUENCE tsq");
    /* pg_catalog's relations: PostgreSQL 14's bootstrap OIDs, unqualified (pg_catalog first) or qualified, any case */
    EXPECT("SELECT 'pg_class'::regclass AS c, 'pg_catalog.pg_type'::regclass AS t, 'PG_NAMESPACE'::regclass AS n",
           "c,t,n\n1259,1247,2615\n");
    EXPECT("SELECT 'pg_attribute'::regclass AS a, 'pg_description'::regclass AS d, 'pg_attrdef'::regclass AS f, "
           "'pg_enum'::regclass AS e, 'pg_index'::regclass AS i, 'pg_database'::regclass AS b",
           "a,d,f,e,i,b\n1249,2609,2604,3501,2610,1262\n");
    /* every relation of public: its name cast is pg_class's own oid (a table, its key's index, an index, a view, a
     * sequence) */
    imdb_result r;
    imdb_err_clear(&g_e);
    static const char rq[] = "SELECT relname, oid FROM pg_catalog.pg_class";
    CHECK(imdb_exec_one(&g_s, rq, sizeof rq - 1, NULL, 0, &r, &g_e) == 0);
    SOFT(r.nrows == 5); /* t, t_pkey, t_a, tv, tsq */
    for (uint64_t i = 0; i < r.nrows; i++) {
        char q[160], want[64];
        snprintf(q, sizeof q, "SELECT '%.*s'::regclass AS o", (int)r.cells[i * 2].v.len, (const char *)r.cells[i * 2].v.s);
        snprintf(want, sizeof want, "o\n%lld\n", (long long)r.cells[i * 2 + 1].v.i);
        EXPECT(q, want);
    }
    imdb_result_free(&r);
    EXPECT("SELECT 'public.t'::regclass = 't'::regclass AS a, '\"t\"'::regclass = 't'::regclass AS b, "
           "' T '::regclass = 't'::regclass AS c, 't_pkey'::regclass - 't'::regclass AS d",
           "a,b,c,d\ntrue,true,true,1\n");
    EXPECT("SELECT NULL::regclass IS NULL AS a, NULL::regtype IS NULL AS b", "a,b\ntrue,true\n");
    /* getTables' join (d.classoid = 'pg_class'::regclass): pg_description is empty, so the LEFT JOIN keeps t's row */
    EXPECT("SELECT COUNT(*) FROM pg_catalog.pg_class c LEFT JOIN pg_catalog.pg_description d ON (c.oid = d.objoid AND "
           "d.objsubid = 0 and d.classoid = 'pg_class'::regclass) WHERE c.relname = 't'", "count\n1\n");
    EXPECT("SELECT relname FROM pg_catalog.pg_class WHERE oid = 'tv'::regclass", "relname\n\"tv\"\n");
    NAMES("SELECT 'pg_class'::regclass, 'int4'::regtype", "regclass|regtype"); /* PostgreSQL's names */
    /* refused, PostgreSQL's words where it has them */
    REFUSED("SELECT 'nosuch'::regclass", IMDB_ERR_NOTFOUND, "relation \"nosuch\" does not exist");
    REFUSED("SELECT 'public.nosuch'::regclass", IMDB_ERR_NOTFOUND, "relation \"public.nosuch\" does not exist");
    REFUSED("SELECT 'pg_catalog.t'::regclass", IMDB_ERR_NOTFOUND, "relation \"pg_catalog.t\" does not exist");
    REFUSED("SELECT 'other.t'::regclass", IMDB_ERR_NOTFOUND, "schema \"other\" does not exist");
    REFUSED("SELECT 'a.b.c'::regclass", IMDB_ERR_SYNTAX, "improper relation name (too many dotted names)");
    REFUSED("SELECT 'pg_indexes'::regclass", IMDB_ERR_UNSUPPORTED, "the catalog view pg_catalog.pg_indexes");
    REFUSED("SELECT 'information_schema.tables'::regclass", IMDB_ERR_UNSUPPORTED, "the catalog view information_schema.tables");
    REFUSED("SELECT '1259'::regclass", IMDB_ERR_UNSUPPORTED, "::regclass of a number");
    REFUSED("SELECT ''::regclass", IMDB_ERR_INVALID, "invalid name syntax");
    REFUSED("SELECT 't.'::regclass", IMDB_ERR_INVALID, "invalid name syntax");
    REFUSED("SELECT '\"t'::regclass", IMDB_ERR_INVALID, "invalid name syntax");
    REFUSED("SELECT s::regclass FROM t", IMDB_ERR_UNSUPPORTED, "::regclass takes a string literal");
    REFUSED("SELECT ('t' || '')::regclass", IMDB_ERR_UNSUPPORTED, "::regclass takes a string literal");
    SOFT(run("PREPARE pr AS SELECT $1::regclass AS o") != 0 || run("EXECUTE pr ('t')") == IMDB_ERR_UNSUPPORTED);
    /* a bind-only pass resolves nothing (a deviation: PostgreSQL's Parse fails at once); the run does */
    SOFT(run("PREPARE pn AS SELECT 'nosuch'::regclass AS o") == 0);
    REFUSED("EXECUTE pn", IMDB_ERR_NOTFOUND, "relation \"nosuch\" does not exist");
    TAKEN("PREPARE py AS SELECT 't'::regclass = $1 AS same");
    EXPECT("EXECUTE py (16384)", "same\ntrue\n"); /* t is table 0: imdb_pg_oid's first */
    /* types: PostgreSQL's names and spellings through imdb_pg_type_oid; an ENUM by name; a quoted name pg_type's typname */
    EXPECT("SELECT 'int4'::regtype AS a, 'integer'::regtype AS b, 'INT'::regtype AS c, 'pg_catalog.int8'::regtype AS d, "
           "'double  precision'::regtype AS e, 'varchar(10)'::regtype AS f, 'numeric(10, 2)'::regtype AS g, "
           "'timestamp with time zone'::regtype AS h, 'boolean'::regtype AS i, '\"int4\"'::regtype AS j",
           "a,b,c,d,e,f,g,h,i,j\n23,23,23,20,701,1043,1700,1184,16,23\n");
    static const char *const tn[] = {"bool", "bytea", "int8", "int2", "int4", "text", "float8", "varchar", "date", "time",
                                     "timestamp", "timestamptz", "interval", "numeric", "uuid", "mood"};
    for (size_t i = 0; i < sizeof tn / sizeof *tn; i++) { /* each is pg_type's own row */
        char q[200];
        snprintf(q, sizeof q, "SELECT '%s'::regtype = (SELECT oid FROM pg_catalog.pg_type WHERE typname = '%s') AS same",
                 tn[i], tn[i]);
        EXPECT(q, "same\ntrue\n");
    }
    EXPECT("SELECT 'public.mood'::regtype = 'mood'::regtype AS same", "same\ntrue\n");
    REFUSED("SELECT '\"integer\"'::regtype", IMDB_ERR_NOTFOUND, "type \"integer\" does not exist"); /* quoted: typname alone */
    REFUSED("SELECT 'nosuch'::regtype", IMDB_ERR_NOTFOUND, "type \"nosuch\" does not exist");
    REFUSED("SELECT 'real'::regtype", IMDB_ERR_NOTFOUND, "type \"real\" does not exist"); /* none in imagedb's pg_type */
    REFUSED("SELECT 'int4[]'::regtype", IMDB_ERR_UNSUPPORTED, "::regtype of an array type");
    REFUSED("SELECT 'pg_catalog.mood'::regtype", IMDB_ERR_NOTFOUND, "type \"pg_catalog.mood\" does not exist");
    /* CAST(x AS regclass) keeps CAST's rule: an ENUM named regclass, of which there is none */
    EXPECT("SELECT CAST('pg_class' AS regclass) AS c", "ERR no type regclass");
    /* the read point: a snapshot that began before a CREATE does not see it; SERIALIZABLE's past DDL refused */
    imdb_session s2;
    imdb_session_init(&s2, db);
    TAKEN("BEGIN");
    EXPECT("SELECT COUNT(*) FROM t", "count\n3\n"); /* the snapshot taken */
    SOFT(!strcmp(csv_in(&s2, "CREATE TABLE late (id INT64 PRIMARY KEY)"), "CREATE TABLE late"));
    REFUSED("SELECT 'late'::regclass", IMDB_ERR_NOTFOUND, "relation \"late\" does not exist");
    EXPECT("SELECT COUNT(*) FROM pg_catalog.pg_class WHERE relname = 'late'", "count\n0\n"); /* pg_class agrees */
    TAKEN("ROLLBACK");
    EXPECT("SELECT 'late'::regclass - 't'::regclass AS d", "d\n32\n"); /* table 1: a block of 32 past table 0 */
    TAKEN("BEGIN ISOLATION LEVEL SERIALIZABLE");
    EXPECT("SELECT COUNT(*) FROM t", "count\n3\n");
    SOFT(!strcmp(csv_in(&s2, "CREATE TABLE late2 (id INT64 PRIMARY KEY)"), "CREATE TABLE late2"));
    REFUSED("SELECT 't'::regclass", IMDB_ERR_CONFLICT, "the catalog changed after this SERIALIZABLE transaction's snapshot");
    TAKEN("ROLLBACK");
    imdb_session_close(&s2);
    /* a table of public named pg_class: pg_catalog's first unqualified, as PostgreSQL's search path; public.pg_class its own */
    if (run("CREATE TABLE pg_class (id INT64 PRIMARY KEY)") == 0) {
        EXPECT("SELECT 'pg_class'::regclass AS c", "c\n1259\n");
        EXPECT("SELECT 'public.pg_class'::regclass = (SELECT oid FROM pg_catalog.pg_class WHERE relname = 'pg_class') AS same",
               "same\ntrue\n");
    }
    /* never in a stored text: s97's :: door */
    REFUSED("CREATE VIEW vr AS SELECT 'pg_class'::regclass AS c", IMDB_ERR_UNSUPPORTED, "a view's query holds no :: cast");
    REFUSED("CREATE TABLE cr (id INT64 PRIMARY KEY, a INT64 CHECK (a <> 'pg_class'::regclass))", IMDB_ERR_UNSUPPORTED,
            "holds no :: cast");
    done(db);
}

/* ---- s100 (2): ~, ~*, !~ and !~*: PostgreSQL's answers over the subset, every refusal by name, never in a stored text,
 * and the matcher against a backtracking reference over every short pattern ---- */

/* the reference: the subset's grammar by recursive descent (its own validity rules: a quantifier after an atom or a
 * group alone, once; parentheses balanced), then a backtracking match by continuations over code points */
enum { RN_EMPTY = 1, RN_CHAR, RN_ANY, RN_SETAB, RN_NSETA, RN_BOL, RN_EOL, RN_CAT, RN_ALT, RN_STAR, RN_QUEST };
typedef struct {
    int t, a, b;
    uint32_t c;
} rnode;
typedef struct {
    const char *const *tok;
    int n, i, nn;
    rnode nd[64];
} rparse;
typedef struct rk {
    int node, minpos; /* minpos >= 0: a star's repeat, taken only past minpos */
    const struct rk *next;
} rk;

static int rnew(rparse *p, int t, int a, int b, uint32_t c)
{
    if (p->nn >= 64) return -1;
    p->nd[p->nn] = (rnode){t, a, b, c};
    return p->nn++;
}

static int ralt(rparse *p);

static int rpiece(rparse *p)
{
    if (p->i >= p->n) return -1;
    const char *t = p->tok[p->i++];
    int x;
    bool anchor = false;
    if (!strcmp(t, "(")) {
        x = ralt(p);
        if (x < 0 || p->i >= p->n || strcmp(p->tok[p->i], ")")) return -1;
        p->i++;
    } else if (!strcmp(t, "*") || !strcmp(t, "+") || !strcmp(t, "?")) return -1;
    else if (!strcmp(t, "^")) x = rnew(p, RN_BOL, 0, 0, 0), anchor = true;
    else if (!strcmp(t, "$")) x = rnew(p, RN_EOL, 0, 0, 0), anchor = true;
    else if (!strcmp(t, ".")) x = rnew(p, RN_ANY, 0, 0, 0);
    else if (!strcmp(t, "[ab]")) x = rnew(p, RN_SETAB, 0, 0, 0);
    else if (!strcmp(t, "[^a]")) x = rnew(p, RN_NSETA, 0, 0, 0);
    else x = rnew(p, RN_CHAR, 0, 0, (uint32_t)t[0]);
    if (x < 0 || p->i >= p->n) return x;
    const char *q = p->tok[p->i];
    bool qa = !strcmp(q, "*"), qp = !strcmp(q, "+"), qq = !strcmp(q, "?");
    if (!qa && !qp && !qq) return x;
    if (anchor) return -1;
    p->i++;
    if (p->i < p->n && (!strcmp(p->tok[p->i], "*") || !strcmp(p->tok[p->i], "+") || !strcmp(p->tok[p->i], "?"))) return -1;
    if (qq) return rnew(p, RN_QUEST, x, 0, 0);
    int s = rnew(p, RN_STAR, x, 0, 0);
    return qa || s < 0 ? s : rnew(p, RN_CAT, x, s, 0); /* x+ as x x* */
}

static int rcat(rparse *p)
{
    int x = rnew(p, RN_EMPTY, 0, 0, 0);
    while (x >= 0 && p->i < p->n && strcmp(p->tok[p->i], "|") && strcmp(p->tok[p->i], ")")) {
        int y = rpiece(p);
        x = y < 0 ? -1 : p->nd[x].t == RN_EMPTY ? y : rnew(p, RN_CAT, x, y, 0);
    }
    return x;
}

static int ralt(rparse *p)
{
    int x = rcat(p);
    while (x >= 0 && p->i < p->n && !strcmp(p->tok[p->i], "|")) {
        p->i++;
        int y = rcat(p);
        x = y < 0 ? -1 : rnew(p, RN_ALT, x, y, 0);
    }
    return x;
}

static uint32_t rother(uint32_t c) { return c >= 'a' && c <= 'z' ? c - 32 : c >= 'A' && c <= 'Z' ? c + 32 : c; }

typedef struct {
    const rparse *p;
    const uint32_t *s;
    int len;
    bool icase;
} rctx;

static bool rm(const rctx *x, int n, int pos, const rk *k);

static bool rcont(const rctx *x, int pos, const rk *k)
{
    if (!k) return true;
    if (k->minpos >= 0) return pos > k->minpos && rm(x, k->node, pos, k->next); /* a star's repeat: progress or none */
    return rm(x, k->node, pos, k->next);
}

static bool rm(const rctx *x, int n, int pos, const rk *k)
{
    const rnode *d = &x->p->nd[n];
    uint32_t c = pos < x->len ? x->s[pos] : 0;
    bool more = pos < x->len;
    switch (d->t) {
    case RN_EMPTY: return rcont(x, pos, k);
    case RN_CHAR: return more && (c == d->c || (x->icase && rother(c) == d->c)) && rcont(x, pos + 1, k);
    case RN_ANY: return more && rcont(x, pos + 1, k);
    case RN_SETAB: {
        bool in = c == 'a' || c == 'b' || (x->icase && (rother(c) == 'a' || rother(c) == 'b'));
        return more && in && rcont(x, pos + 1, k);
    }
    case RN_NSETA: {
        bool in = c == 'a' || (x->icase && rother(c) == 'a');
        return more && !in && rcont(x, pos + 1, k);
    }
    case RN_BOL: return pos == 0 && rcont(x, pos, k);
    case RN_EOL: return pos == x->len && rcont(x, pos, k);
    case RN_CAT: {
        rk nk = {d->b, -1, k};
        return rm(x, d->a, pos, &nk);
    }
    case RN_ALT: return rm(x, d->a, pos, k) || rm(x, d->b, pos, k);
    case RN_QUEST: return rm(x, d->a, pos, k) || rcont(x, pos, k);
    default: { /* RN_STAR */
        rk nk = {n, pos, k};
        return rcont(x, pos, k) || rm(x, d->a, pos, &nk);
    }
    }
}

static void t_pgsyn_regex_reference(void)
{
    static const char *const toks[] = {"a", "b", ".", "*", "+", "?", "|", "(", ")", "^", "$", "[ab]", "[^a]"};
    const int nt = (int)(sizeof toks / sizeof *toks);
    static const char *const subj_cs[] = {"a", "b", "\xc3\xa9"}, *const subj_ci[] = {"a", "A", "b"};
    static const uint32_t cp_cs[] = {'a', 'b', 0xE9}, cp_ci[] = {'a', 'A', 'b'};
    long checked = 0, bad = 0;
    for (int len = 0; len <= 3; len++) {
        int combos = 1;
        for (int q = 0; q < len; q++) combos *= nt;
        for (int pc = 0; pc < combos; pc++) {
            const char *pt[3];
            char pat[32] = "";
            for (int q = 0, v = pc; q < len; q++, v /= nt) {
                pt[q] = toks[v % nt];
                strcat(pat, pt[q]);
            }
            rparse rp = {.tok = pt, .n = len};
            int root = ralt(&rp);
            if (root >= 0 && rp.i != rp.n) root = -1; /* a ) left over */
            for (int icase = 0; icase < 2; icase++) {
                imdb_err e = {0};
                int vrc = imdb_x_regex(NULL, 0, (const uint8_t *)pat, (uint32_t)strlen(pat), icase, NULL, NULL, &e);
                if ((vrc == 0) != (root >= 0)) {
                    if (bad++ < 10) fprintf(stderr, "    pattern '%s' (icase %d): engine %d, reference %s\n", pat, icase, vrc,
                                            root >= 0 ? "takes it" : "refuses it");
                    continue;
                }
                if (root < 0) continue;
                for (int sl = 0; sl <= 3; sl++) {
                    int sc = 1;
                    for (int q = 0; q < sl; q++) sc *= 3;
                    for (int si = 0; si < sc; si++) {
                        char sb[16] = "";
                        uint32_t cps[3];
                        for (int q = 0, v = si; q < sl; q++, v /= 3) {
                            strcat(sb, icase ? subj_ci[v % 3] : subj_cs[v % 3]);
                            cps[q] = icase ? cp_ci[v % 3] : cp_cs[v % 3];
                        }
                        rctx rx = {&rp, cps, sl, icase};
                        bool want = false;
                        for (int st = 0; st <= sl && !want; st++) want = rm(&rx, root, st, NULL);
                        bool got = false;
                        imdb_err_clear(&e);
                        int rc = imdb_x_regex((const uint8_t *)sb, (uint32_t)strlen(sb), (const uint8_t *)pat,
                                              (uint32_t)strlen(pat), icase, NULL, &got, &e);
                        checked++;
                        if (rc || got != want) {
                            if (bad++ < 10) fprintf(stderr, "    '%s' %s '%s': engine %d/%d, reference %d\n", sb,
                                                    icase ? "~*" : "~", pat, rc, got, want);
                        }
                    }
                }
            }
        }
    }
    SOFT(bad == 0);
    SOFT(checked > 10000); /* (the valid patterns of 2,380, each over 40 texts, twice: the pairs it compared) */
    printf("    regex reference: %ld pairs compared\n", checked);
}

static void t_pgsyn_regex(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = open_fresh(dir);
    CHECK(db);
    CHECK(cast_setup() == 0);
    /* PostgreSQL 14's answers (a search, not a whole-string match; anchors; ~* folds ASCII) */
    EXPECT("SELECT 'abc' ~ 'b' AS a, 'abc' ~ '^b' AS b, 'abc' ~ 'c$' AS c, 'abc' ~ '^abc$' AS d, 'ABC' ~ 'b' AS e, "
           "'ABC' ~* 'b' AS f, 'abc' !~ 'x' AS g, 'abc' !~* 'B' AS h",
           "a,b,c,d,e,f,g,h\ntrue,false,true,true,false,true,true,false\n");
    EXPECT("SELECT '' ~ '' AS a, '' ~ '^$' AS b, 'x' ~ '' AS c, 'aaa' ~ '^a+$' AS d, 'aab' ~ '^a*$' AS e, 'ab' ~ '^a?b$' AS f, "
           "'ac' ~ 'a(b|c)' AS g, 'ad' ~ 'a(b|c)$' AS h, 'q' ~ 'a|' AS i, 'x' ~ '()' AS j",
           "a,b,c,d,e,f,g,h,i,j\ntrue,true,true,true,false,true,true,false,true,true\n");
    EXPECT("SELECT 'b' ~ '[abc]' AS a, 'd' ~ '[^abc]' AS b, 'B' ~* '[^b]' AS c, ']' ~ '[]a]' AS d, '-' ~ '[a-]' AS e, "
           "'q' ~ '[a-z]' AS f, 'Q' ~ '[a-z]' AS g, 'Q' ~* '[a-z]' AS h, '^' ~ '[]^]' AS i",
           "a,b,c,d,e,f,g,h,i\ntrue,true,false,true,true,true,false,true,true\n");
    EXPECT("SELECT 'a.b' ~ 'a\\.b' AS a, 'axb' ~ 'a\\.b' AS b, 'a(b' ~ 'a\\(b' AS c, '\\' ~ '\\\\' AS d, 'a{' ~ 'a\\{' AS e, "
           "'}' ~ '}' AS f, ']' ~ ']' AS g",
           "a,b,c,d,e,f,g\ntrue,false,true,true,true,true,true\n");
    /* s104: bounds (by the rules: {m} exactly, {m,} at least, {m,n} between; a group's copies; {0} the empty string) and \d,
     * \D (0-9 alone) */
    EXPECT("SELECT 'abc' ~ '^[a-c]{3}$' AS a, 'ab' ~ '^[a-c]{3}$' AS b, 'aaa' ~ '^a{2,}$' AS c, 'a' ~ '^a{2,}$' AS d, "
           "'aaaa' ~ '^a{1,3}$' AS e, 'aa' ~ '^a{1,3}$' AS f, '' ~ '^a{0}$' AS g, 'abab' ~ '^(ab){2}$' AS h, "
           "'x1' ~ '^x\\d$' AS i, 'x1' ~ '^x\\D$' AS j, 'b' ~ '^a{0,0}b$' AS k, 'aaaaaa' ~ '^(a{2}){3}$' AS l",
           "a,b,c,d,e,f,g,h,i,j,k,l\ntrue,false,true,false,false,true,true,true,true,false,true,true\n");
    /* characters, not bytes: one é is one . (^.+.+$ meets 'é' in no way: PostgreSQL's answer) */
    EXPECT("SELECT '\xc3\xa9' ~ '^.$' AS a, '\xc3\xa9' ~ '^..$' AS b, '\xc3\xa9' ~ '^.+.+$' AS c, '\xc3\xa9x' ~ '^[^a]x$' AS d, "
           "'\xc3\xa9' ~ '[\xc3\xa0-\xc3\xbc]' AS e, '\xc3\xa9' ~ '\xc3\xa9' AS f, '\xc3\x89' ~* 'x' AS g",
           "a,b,c,d,e,f,g\ntrue,false,false,true,true,true,false\n");
    /* a NULL operand: a typed one gives NULL; an untyped NULL literal is refused, imagedb's rule for every comparison */
    EXPECT("SELECT CAST(NULL AS TEXT) ~ 'a' IS NULL AS a, 'a' ~ CAST(NULL AS TEXT) IS NULL AS b, NOT 'a' ~ 'b' AS c, "
           "'a' ~ 'a' = TRUE AS d", "a,b,c,d\ntrue,true,true,true\n");
    REFUSED("SELECT NULL ~ 'a'", IMDB_ERR_INVALID, "NULL cannot be an operand");
    /* precedence: || and ~ one level, left to right; :: and a sign bind first; NOT, AND and = below */
    EXPECT("SELECT 'a' || 'b' ~ 'ab' AS a, 1::TEXT ~ '1' AS b, ('a' ~ 'a') AND ('b' !~ 'a') AS c", "a,b,c\ntrue,true,true\n");
    REFUSED("SELECT -1 ~ 'x'", IMDB_ERR_INVALID, "takes TEXT values"); /* (-1) ~ 'x': an INT64 */
    REFUSED("SELECT 'a' ~ 'b' || 'c'", IMDB_ERR_INVALID, ""); /* ('a' ~ 'b') || 'c': a BOOL to || */
    REFUSED("SELECT 'a' ~ 'b' ~ 'c'", IMDB_ERR_INVALID, "takes TEXT values"); /* ('a' ~ 'b') ~ 'c' */
    /* in WHERE (a residual on every path), with a column's pattern too */
    EXPECT("SELECT id FROM t WHERE s ~ '^x' ORDER BY id", "id\n1\n");
    EXPECT("SELECT id FROM t WHERE s !~ 'x' ORDER BY id", "id\n2\n"); /* the NULL s: neither */
    EXPECT("SELECT id FROM t WHERE s ~* 'X' ORDER BY id", "id\n1\n");
    EXPECT("SELECT id FROM t WHERE 'x20' ~ s ORDER BY id", "id\n1\n2\n");
    EXPECT("SELECT COUNT(*) FROM t AS a JOIN t AS b ON a.s ~ b.s", "count\n2\n"); /* x ~ x, 20 ~ 20 */
    TAKEN("PREPARE pr AS SELECT $1 ~ $2 AS m");
    EXPECT("EXECUTE pr ('abc', 'b')", "m\ntrue\n");
    /* refused by name, before any row (a literal pattern is checked at the bind) */
    static const struct {
        const char *pat;
        int code;
        const char *words;
    } bad[] = {{"\\w", IMDB_ERR_UNSUPPORTED, "before a letter or a digit"},
               {"a{256}", IMDB_ERR_INVALID, "bound past 255"},
               {"a{2", IMDB_ERR_INVALID, "is not {m}, {m,} or {m,n}"},
               {"a{,2}", IMDB_ERR_INVALID, "is not {m}, {m,} or {m,n}"},
               {"a{3,2}", IMDB_ERR_INVALID, "m past n"},
               {"{2}", IMDB_ERR_INVALID, "bounds nothing"},
               {"(abcdefgh){255}", IMDB_ERR_LIMIT, "more than 2048 states"},
               {"a*{2}", IMDB_ERR_UNSUPPORTED, "bound after a quantifier"},
               {"(a)\\1", IMDB_ERR_UNSUPPORTED, "back-references are not taken"},
               {"(?:a)", IMDB_ERR_UNSUPPORTED, "(? at offset 0"},
               {"a*?", IMDB_ERR_UNSUPPORTED, "quantifier after a quantifier"},
               {"a**", IMDB_ERR_UNSUPPORTED, "quantifier after a quantifier"},
               {"*a", IMDB_ERR_INVALID, "quantifies nothing"},
               {"^*", IMDB_ERR_INVALID, "quantifies nothing"},
               {"a|*", IMDB_ERR_INVALID, "quantifies nothing"},
               {"[[:alpha:]]", IMDB_ERR_UNSUPPORTED, "[:class:]"},
               {"[[.a.]]", IMDB_ERR_UNSUPPORTED, "[.x.]"},
               {"[\\d]", IMDB_ERR_UNSUPPORTED, "inside a regular expression's bracket"},
               {"***:a", IMDB_ERR_UNSUPPORTED, "*** director"},
               {"(a", IMDB_ERR_INVALID, "( is not closed"},
               {"a)", IMDB_ERR_INVALID, "closes no ("},
               {"[a", IMDB_ERR_INVALID, "is not closed"},
               {"[z-a]", IMDB_ERR_INVALID, "out of order"},
               {"a\\", IMDB_ERR_INVALID, "ends in \\"}};
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        char q[200];
        snprintf(q, sizeof q, "SELECT id FROM t WHERE id < 0 AND s ~ '%s'", bad[i].pat); /* no row reaches it */
        REFUSED(q, bad[i].code, bad[i].words);
    }
    REFUSED("SELECT 'x' ~* '\xc3\xa9'", IMDB_ERR_UNSUPPORTED, "holds ASCII alone");
    char big[700] = "SELECT 'x' ~ '";
    for (int i = 0; i < 513; i++) strcat(big, "a");
    strcat(big, "'");
    REFUSED(big, IMDB_ERR_LIMIT, "of more than 512 bytes");
    REFUSED("SELECT 1 ~ 'x'", IMDB_ERR_INVALID, "takes TEXT values");
    REFUSED("SELECT 1 ! 2", IMDB_ERR_SYNTAX, "unexpected character"); /* ! alone as before */
    /* a column's pattern refused at its row: a row's ( */
    TAKEN("INSERT INTO t (id, s) VALUES (4, '(')");
    REFUSED("SELECT COUNT(*) FROM t WHERE 'a' ~ s", IMDB_ERR_INVALID, "( is not closed");
    /* never in a stored text (format 1's binders lex no ~): the doors refuse it by name */
    REFUSED("CREATE VIEW vx AS SELECT id FROM t WHERE s ~ 'x'", IMDB_ERR_UNSUPPORTED,
            "a view's query holds no regular expression operator");
    REFUSED("CREATE VIEW vx AS SELECT id, s !~* 'x' AS m FROM t", IMDB_ERR_UNSUPPORTED, "holds no regular expression operator");
    REFUSED("CREATE TABLE cx (id INT64 PRIMARY KEY, s TEXT CHECK (s ~ '^[a-z]'))", IMDB_ERR_UNSUPPORTED,
            "a CHECK's or a generated column's text holds no regular expression operator");
    REFUSED("ALTER TABLE t ADD CHECK (s !~ 'zz')", IMDB_ERR_UNSUPPORTED, "holds no regular expression operator");
    REFUSED("CREATE TABLE gx (id INT64 PRIMARY KEY, s TEXT, g BOOL GENERATED ALWAYS AS (s ~ 'x') STORED)", IMDB_ERR_UNSUPPORTED,
            "holds no regular expression operator");
    CHECK(!imdb_table_by_name(db, "cx") && !imdb_table_by_name(db, "gx") && !imdb_view_by_name(db, "vx"));
    TAKEN("CREATE VIEW vx2 AS SELECT id, '~' AS s FROM t"); /* a string's ~: no token, as before */
    EXPECT("SELECT s FROM vx2 WHERE id = 1", "s\n\"~\"\n");
    SOFT(verify_db(db) == 0);
    done(db);
    CHECK(audit_ok(dir));
}

/* ---- s100 (3): = ANY (current_schemas(b)) and (current_schemas(b))[k], PostgreSQL 14's lists ({pg_catalog, public},
 * {public}); every other array form refused by name; never in a stored text ---- */
static void t_pgsyn_schemas(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = open_fresh(dir);
    CHECK(db);
    CHECK(cast_setup() == 0);
    EXPECT("SELECT 'public' = ANY (current_schemas(true)) AS a, 'pg_catalog' = ANY(current_schemas(TRUE)) AS b, "
           "'pg_catalog' = ANY (current_schemas(false)) AS c, 'x' = SOME (pg_catalog.current_schemas(true)) AS d, "
           "(CAST(NULL AS TEXT) = ANY (current_schemas(true))) IS NULL AS e, 'public' = ANY (current_schemas(false)) AS f",
           "a,b,c,d,e,f\ntrue,true,false,false,true,true\n");
    EXPECT("SELECT (current_schemas(true))[1] AS a, (current_schemas(true))[2] AS b, (current_schemas(false))[1] AS c, "
           "(pg_catalog.current_schemas(false))[2] IS NULL AS d, (current_schemas(true))[0] IS NULL AS e, "
           "(current_schemas(true))[3] IS NULL AS f",
           "a,b,c,d,e,f\n\"pg_catalog\",\"public\",\"public\",true,true,true\n");
    EXPECT("SELECT nspname FROM pg_catalog.pg_namespace WHERE nspname = ANY (current_schemas(true)) ORDER BY nspname",
           "nspname\n\"pg_catalog\"\n\"public\"\n");
    EXPECT("SELECT replace((pg_catalog.current_schemas(true))[1], 'pg_', 'x_') AS r", "r\n\"x_catalog\"\n");
    EXPECT("SELECT id FROM t WHERE s = ANY (current_schemas(true)) OR id = 2 ORDER BY id", "id\n2\n");
    TAKEN("PREPARE ps AS SELECT n.nspname = ANY (current_schemas(true)) AS m FROM pg_catalog.pg_namespace AS n WHERE n.oid = $1");
    EXPECT("EXECUTE ps (2200)", "m\ntrue\n");
    EXPECT("EXECUTE ps (13000)", "m\nfalse\n"); /* information_schema: on no search path */
    /* refused by name */
    REFUSED("SELECT current_schemas(true)", IMDB_ERR_UNSUPPORTED, "current_schemas(...) returns an array");
    REFUSED("SELECT pg_catalog.current_schemas(false)", IMDB_ERR_UNSUPPORTED, "returns an array");
    REFUSED("SELECT (current_schemas(true))", IMDB_ERR_UNSUPPORTED, "returns an array");
    REFUSED("SELECT 'a' = ANY (ARRAY['a'])", IMDB_ERR_UNSUPPORTED, "takes current_schemas(TRUE | FALSE) alone");
    REFUSED("SELECT 'a' = ANY (SELECT s FROM t)", IMDB_ERR_UNSUPPORTED, "takes current_schemas(TRUE | FALSE) alone");
    REFUSED("SELECT 'a' = ANY (current_schemas($1))", IMDB_ERR_UNSUPPORTED, "takes current_schemas(TRUE | FALSE) alone");
    REFUSED("SELECT 'a' <> ANY (current_schemas(true))", IMDB_ERR_UNSUPPORTED, "ANY, SOME and ALL at offset");
    REFUSED("SELECT 'a' = ALL (current_schemas(true))", IMDB_ERR_UNSUPPORTED, "ANY, SOME and ALL at offset");
    REFUSED("SELECT (current_schemas(true))[id] FROM t", IMDB_ERR_UNSUPPORTED, "takes an integer literal k");
    REFUSED("SELECT ARRAY[1]", IMDB_ERR_UNSUPPORTED, "imagedb has no arrays");
    REFUSED("SELECT s[1] FROM t", IMDB_ERR_UNSUPPORTED, "imagedb has no arrays");
    /* never in a stored text */
    REFUSED("CREATE VIEW vs AS SELECT id FROM t WHERE 'public' = ANY (current_schemas(true))", IMDB_ERR_UNSUPPORTED,
            "a view's query holds no current_schemas(...)");
    REFUSED("CREATE VIEW vs AS SELECT (current_schemas(true))[1] AS s", IMDB_ERR_UNSUPPORTED, "holds no current_schemas(...)");
    REFUSED("CREATE TABLE cs (id INT64 PRIMARY KEY, s TEXT CHECK (s = ANY (current_schemas(false))))", IMDB_ERR_UNSUPPORTED,
            "a CHECK's or a generated column's text holds no current_schemas(...)");
    REFUSED("CREATE TABLE gs (id INT64 PRIMARY KEY, g TEXT GENERATED ALWAYS AS ((current_schemas(true))[1]) STORED)",
            IMDB_ERR_UNSUPPORTED, "holds no current_schemas(...)");
    CHECK(!imdb_table_by_name(db, "cs") && !imdb_table_by_name(db, "gs") && !imdb_view_by_name(db, "vs"));
    SOFT(verify_db(db) == 0);
    done(db);
    CHECK(audit_ok(dir));
}

/* ---- s100 (0c): pgjdbc 42.7.5's metadata texts verbatim, as PgDatabaseMetaData.java and TypeInfoCache.java build them
 * for a PostgreSQL 14 server (standard_conforming_strings on: no E''; hideUnprivilegedObjects off; catalog null), over a
 * small catalog: the rows where every form they use exists, else the refusal of the first missing form. Each expectation
 * flips in the patch that adds its form, so the suite names what is still missing ---- */

/* getTables(null, "public", "%", types): types NULL, or {"TABLE"} (its "SCHEMAS" clause) */
#define PGJ_TABLES_SELECT                                                                                              \
    "SELECT current_database() AS \"TABLE_CAT\", n.nspname AS \"TABLE_SCHEM\", c.relname AS \"TABLE_NAME\", "          \
    " CASE n.nspname ~ '^pg_' OR n.nspname = 'information_schema' "                                                    \
    " WHEN true THEN CASE "                                                                                            \
    " WHEN n.nspname = 'pg_catalog' OR n.nspname = 'information_schema' THEN CASE c.relkind "                          \
    "  WHEN 'r' THEN 'SYSTEM TABLE' "                                                                                  \
    "  WHEN 'v' THEN 'SYSTEM VIEW' "                                                                                   \
    "  WHEN 'i' THEN 'SYSTEM INDEX' "                                                                                  \
    "  ELSE NULL "                                                                                                     \
    "  END "                                                                                                           \
    " WHEN n.nspname = 'pg_toast' THEN CASE c.relkind "                                                                \
    "  WHEN 'r' THEN 'SYSTEM TOAST TABLE' "                                                                            \
    "  WHEN 'i' THEN 'SYSTEM TOAST INDEX' "                                                                            \
    "  ELSE NULL "                                                                                                     \
    "  END "                                                                                                           \
    " ELSE CASE c.relkind "                                                                                            \
    "  WHEN 'r' THEN 'TEMPORARY TABLE' "                                                                               \
    "  WHEN 'p' THEN 'TEMPORARY TABLE' "                                                                               \
    "  WHEN 'i' THEN 'TEMPORARY INDEX' "                                                                               \
    "  WHEN 'S' THEN 'TEMPORARY SEQUENCE' "                                                                            \
    "  WHEN 'v' THEN 'TEMPORARY VIEW' "                                                                                \
    "  ELSE NULL "                                                                                                     \
    "  END "                                                                                                           \
    " END "                                                                                                            \
    " WHEN false THEN CASE c.relkind "                                                                                 \
    " WHEN 'r' THEN 'TABLE' "                                                                                          \
    " WHEN 'p' THEN 'PARTITIONED TABLE' "                                                                              \
    " WHEN 'i' THEN 'INDEX' "                                                                                          \
    " WHEN 'P' then 'PARTITIONED INDEX' "                                                                              \
    " WHEN 'S' THEN 'SEQUENCE' "                                                                                       \
    " WHEN 'v' THEN 'VIEW' "                                                                                           \
    " WHEN 'c' THEN 'TYPE' "                                                                                           \
    " WHEN 'f' THEN 'FOREIGN TABLE' "                                                                                  \
    " WHEN 'm' THEN 'MATERIALIZED VIEW' "                                                                              \
    " ELSE NULL "                                                                                                      \
    " END "                                                                                                            \
    " ELSE NULL "                                                                                                      \
    " END "                                                                                                            \
    " AS \"TABLE_TYPE\", d.description AS \"REMARKS\", "                                                               \
    " '' as \"TYPE_CAT\", '' as \"TYPE_SCHEM\", '' as \"TYPE_NAME\", "                                                 \
    "'' AS \"SELF_REFERENCING_COL_NAME\", '' AS \"REF_GENERATION\" "                                                   \
    " FROM pg_catalog.pg_namespace n, pg_catalog.pg_class c "                                                          \
    " LEFT JOIN pg_catalog.pg_description d ON (c.oid = d.objoid AND d.objsubid = 0  and d.classoid = "               \
    "'pg_class'::regclass) "                                                                                           \
    " WHERE c.relnamespace = n.oid "                                                                                   \
    " AND n.nspname LIKE 'public'"                                                                                     \
    " AND c.relname LIKE '%'"
static const char pgj_tables[] = PGJ_TABLES_SELECT " ORDER BY \"TABLE_TYPE\",\"TABLE_SCHEM\",\"TABLE_NAME\" ";
static const char pgj_tables_t[] = PGJ_TABLES_SELECT
    " AND (false  OR ( c.relkind = 'r' AND n.nspname !~ '^pg_' AND n.nspname <> 'information_schema' ) ) "
    " ORDER BY \"TABLE_TYPE\",\"TABLE_SCHEM\",\"TABLE_NAME\" ";

/* getColumns(null, "public", "%", "%") (server 14: the window's attnum, attidentity, attgenerated) */
static const char pgj_columns[] =
    "SELECT * FROM ("
    "SELECT current_database(), n.nspname,c.relname,a.attname,a.atttypid,a.attnotnull "
    " OR (t.typtype = 'd' AND t.typnotnull) AS attnotnull,a.atttypmod,a.attlen,t.typtypmod,"
    "row_number() OVER (PARTITION BY a.attrelid ORDER BY a.attnum) AS attnum, "
    "nullif(a.attidentity, '') as attidentity,"
    "nullif(a.attgenerated, '') as attgenerated,"
    "pg_catalog.pg_get_expr(def.adbin, def.adrelid) AS adsrc,dsc.description,t.typbasetype,t.typtype "
    " FROM pg_catalog.pg_namespace n "
    " JOIN pg_catalog.pg_class c ON (c.relnamespace = n.oid) "
    " JOIN pg_catalog.pg_attribute a ON (a.attrelid=c.oid) "
    " JOIN pg_catalog.pg_type t ON (a.atttypid = t.oid) "
    " LEFT JOIN pg_catalog.pg_attrdef def ON (a.attrelid=def.adrelid AND a.attnum = def.adnum) "
    " LEFT JOIN pg_catalog.pg_description dsc ON (c.oid=dsc.objoid AND a.attnum = dsc.objsubid) "
    " LEFT JOIN pg_catalog.pg_class dc ON (dc.oid=dsc.classoid AND dc.relname='pg_class') "
    " LEFT JOIN pg_catalog.pg_namespace dn ON (dc.relnamespace=dn.oid AND dn.nspname='pg_catalog') "
    " WHERE c.relkind in ('r','p','v','f','m') and a.attnum > 0 AND NOT a.attisdropped "
    " AND n.nspname LIKE 'public'"
    " AND c.relname LIKE '%'"
    ") c WHERE true "
    " AND attname LIKE '%'"
    " ORDER BY nspname,c.relname,attnum ";

/* getSchemas(null, null) */
static const char pgj_schemas[] =
    "SELECT nspname AS \"TABLE_SCHEM\", current_database() AS \"TABLE_CATALOG\" FROM pg_catalog.pg_namespace "
    " WHERE nspname <> 'pg_toast' AND (nspname !~ '^pg_temp_' "
    " OR nspname = (pg_catalog.current_schemas(true))[1]) AND (nspname !~ '^pg_toast_temp_' "
    " OR nspname = replace((pg_catalog.current_schemas(true))[1], 'pg_temp_', 'pg_toast_temp_')) "
    " ORDER BY \"TABLE_SCHEM\"";

/* getCatalogs() */
static const char pgj_catalogs[] = "SELECT datname AS \"TABLE_CAT\" FROM pg_catalog.pg_database"
                                   " WHERE datallowconn = true"
                                   " ORDER BY datname";

/* getPrimaryKeys(null, "public", "p") (server 14: indnkeyatts) */
static const char pgj_pkeys[] =
    "SELECT "
    "       result.TABLE_CAT AS \"TABLE_CAT\", "
    "       result.TABLE_SCHEM AS \"TABLE_SCHEM\", "
    "       result.TABLE_NAME AS \"TABLE_NAME\", "
    "       result.COLUMN_NAME AS \"COLUMN_NAME\", "
    "       result.KEY_SEQ AS \"KEY_SEQ\", "
    "       result.PK_NAME AS \"PK_NAME\""
    "FROM "
    "     ("
    "SELECT current_database() AS TABLE_CAT, n.nspname AS TABLE_SCHEM, "
    "  ct.relname AS TABLE_NAME, a.attname AS COLUMN_NAME, "
    "  (information_schema._pg_expandarray(i.indkey)).n AS KEY_SEQ, ci.relname AS PK_NAME, "
    "  information_schema._pg_expandarray(i.indkey) AS KEYS, a.attnum AS A_ATTNUM, "
    "i.indnkeyatts as KEY_COUNT "
    "FROM pg_catalog.pg_class ct "
    "  JOIN pg_catalog.pg_attribute a ON (ct.oid = a.attrelid) "
    "  JOIN pg_catalog.pg_namespace n ON (ct.relnamespace = n.oid) "
    "  JOIN pg_catalog.pg_index i ON ( a.attrelid = i.indrelid) "
    "  JOIN pg_catalog.pg_class ci ON (ci.oid = i.indexrelid) "
    "WHERE true "
    " AND n.nspname = 'public'"
    " AND ct.relname = 'p'"
    " AND i.indisprimary "
    " ) result"
    " where "
    " result.A_ATTNUM = (result.KEYS).x AND result.KEY_SEQ <= KEY_COUNT "
    " ORDER BY result.table_name, result.pk_name, result.key_seq";

/* TypeInfoCache: getNameStatement, and getOidStatementComplexNonArray (pgjdbc's ? its $n; PREPARE stands for its Parse) */
static const char pgj_typename[] = "PREPARE tn AS SELECT n.nspname = ANY(current_schemas(true)), n.nspname, t.typname "
                                   "FROM pg_catalog.pg_type t "
                                   "JOIN pg_catalog.pg_namespace n ON t.typnamespace = n.oid WHERE t.oid = $1";
static const char pgj_typeoid[] = "PREPARE to1 (TEXT, TEXT, BOOL) AS SELECT t.oid, t.typname " /* (types declared, as a Parse naming its parameters' OIDs declares them; D40 33 (a)) */
                                  "  FROM pg_catalog.pg_type t"
                                  "  JOIN pg_catalog.pg_namespace n ON t.typnamespace = n.oid"
                                  " WHERE t.typname = $1 AND (n.nspname = $2 OR $3 AND n.nspname = ANY (current_schemas(true)))"
                                  " ORDER BY t.oid DESC LIMIT 1";

static const char *rows_sorted(const char *sql); /* below */

static void t_pgsyn_pgjdbc(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = open_fresh(dir);
    CHECK(db);
    TAKEN("CREATE TABLE p (id INT64 PRIMARY KEY, n VARCHAR(8), a INT64 DEFAULT 5)");
    TAKEN("CREATE INDEX p_n ON p (n)");
    TAKEN("CREATE VIEW pv AS SELECT id FROM p");
    TAKEN("CREATE SEQUENCE sq");
    /* getTables: every form there (s100: the quoted names, ::regclass, ~ and !~); TABLE_TYPE's order, then the names' */
    EXPECT(pgj_tables,
           "TABLE_CAT,TABLE_SCHEM,TABLE_NAME,TABLE_TYPE,REMARKS,TYPE_CAT,TYPE_SCHEM,TYPE_NAME,SELF_REFERENCING_COL_NAME,"
           "REF_GENERATION\n"
           "\"imagedb\",\"public\",\"p_n\",\"INDEX\",,\"\",\"\",\"\",\"\",\"\"\n"
           "\"imagedb\",\"public\",\"p_pkey\",\"INDEX\",,\"\",\"\",\"\",\"\",\"\"\n"
           "\"imagedb\",\"public\",\"sq\",\"SEQUENCE\",,\"\",\"\",\"\",\"\",\"\"\n"
           "\"imagedb\",\"public\",\"p\",\"TABLE\",,\"\",\"\",\"\",\"\",\"\"\n"
           "\"imagedb\",\"public\",\"pv\",\"VIEW\",,\"\",\"\",\"\",\"\",\"\"\n");
    EXPECT(pgj_tables_t,
           "TABLE_CAT,TABLE_SCHEM,TABLE_NAME,TABLE_TYPE,REMARKS,TYPE_CAT,TYPE_SCHEM,TYPE_NAME,SELF_REFERENCING_COL_NAME,"
           "REF_GENERATION\n"
           "\"imagedb\",\"public\",\"p\",\"TABLE\",,\"\",\"\",\"\",\"\",\"\"\n");
    /* getColumns: every form there (s96's catalog, s100's pg_catalog.pg_get_expr) */
    EXPECT(pgj_columns,
           "current_database,nspname,relname,attname,atttypid,attnotnull,atttypmod,attlen,typtypmod,attnum,attidentity,"
           "attgenerated,adsrc,description,typbasetype,typtype\n"
           "\"imagedb\",\"public\",\"p\",\"id\",20,true,-1,8,-1,1,,,,,0,\"b\"\n"
           "\"imagedb\",\"public\",\"p\",\"n\",1043,false,12,-1,-1,2,,,,,0,\"b\"\n"
           "\"imagedb\",\"public\",\"p\",\"a\",20,false,-1,8,-1,3,,,\"5\",,0,\"b\"\n"
           "\"imagedb\",\"public\",\"pv\",\"id\",20,false,-1,8,-1,1,,,,,0,\"b\"\n");
    /* s104: PostgreSQL names an unaliased call by its function (FigureColname: current_database), and imagedb does for a
     * call no stored text holds (pgonly_name), so pgjdbc's rs.getBytes("current_database") finds its column */
    NAMES(pgj_columns, "current_database|nspname|relname|attname|atttypid|attnotnull|atttypmod|attlen|typtypmod|attnum|"
                       "attidentity|attgenerated|adsrc|description|typbasetype|typtype");
    /* getSchemas: every form there (s100: quoted names, !~, (pg_catalog.current_schemas(true))[1]) */
    EXPECT(pgj_schemas, "TABLE_SCHEM,TABLE_CATALOG\n\"information_schema\",\"imagedb\"\n\"pg_catalog\",\"imagedb\"\n"
                        "\"public\",\"imagedb\"\n");
    /* getCatalogs: pg_database (s100) */
    EXPECT(pgj_catalogs, "TABLE_CAT\n\"imagedb\"\n");
    /* getPrimaryKeys: information_schema._pg_expandarray, a set-returning function of a composite type (far: DRIVER-METADATA.md) */
    REFUSED(pgj_pkeys, IMDB_ERR_NOTFOUND, "function information_schema._pg_expandarray does not exist");
    /* TypeInfoCache: every form there (s100: = ANY (current_schemas(true))); its rows by position (pgjdbc reads them so) */
    TAKEN(pgj_typename);
    SOFT(!strcmp(rows_sorted("EXECUTE tn (23)"), "true,\"pg_catalog\",\"int4\"\n"));
    SOFT(!strcmp(rows_sorted("EXECUTE tn (1043)"), "true,\"pg_catalog\",\"varchar\"\n"));
    SOFT(!strcmp(rows_sorted("EXECUTE tn (999999)"), ""));
    TAKEN(pgj_typeoid);
    {
        const char *g1 = rows_sorted("EXECUTE to1 ('int4', NULL, true)");
        if (strcmp(g1, "23,\"int4\"\n")) fprintf(stderr, "      to1 with a NULL schema: %s\n", g1);
        SOFT(!strcmp(g1, "23,\"int4\"\n"));
    }
    SOFT(!strcmp(rows_sorted("EXECUTE to1 ('int4', 'pg_catalog', false)"), "23,\"int4\"\n"));
    SOFT(!strcmp(rows_sorted("EXECUTE to1 ('int4', 'public', false)"), ""));
    done(db);
}

/* sql's rows without its header line (an unaliased item's name is its text: not what is checked here), their order
 * sorted (a query with no ORDER BY), or "ERR words" */
static const char *rows_sorted(const char *sql)
{
    const char *got = csv_in(&g_s, sql);
    if (!strncmp(got, "ERR ", 4)) return got;
    const char *b = strchr(got, '\n');
    static char buf[sizeof g_out];
    char *line[64];
    int n = 0;
    snprintf(buf, sizeof buf, "%s", b ? b + 1 : "");
    for (char *s = buf; *s && n < 64;) {
        line[n++] = s;
        char *nl = strchr(s, '\n');
        if (!nl) break;
        *nl = 0;
        s = nl + 1;
    }
    for (int i = 1; i < n; i++) /* (a few rows: an insertion sort) */
        for (int j = i; j > 0 && strcmp(line[j - 1], line[j]) > 0; j--) {
            char *t = line[j];
            line[j] = line[j - 1];
            line[j - 1] = t;
        }
    static char out[sizeof g_out];
    size_t at = 0;
    out[0] = 0;
    for (int i = 0; i < n; i++) at += (size_t)snprintf(out + at, sizeof out - at, "%s\n", line[i]);
    return out;
}

/* pgjdbc's PgResultSetMetaData.fetchFieldMetaData (isNullable, isAutoIncrement: server 14's form), filled for two columns
 * of one table by the table OID and attnums a Describe's RowDescription carries */
static void t_pgsyn_pgjdbc_fields(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = open_fresh(dir);
    CHECK(db);
    TAKEN("CREATE SEQUENCE sq");
    TAKEN("CREATE TABLE q (id INT64 GENERATED ALWAYS AS IDENTITY PRIMARY KEY, k INT64 DEFAULT nextval('sq'), v TEXT, "
          "w INT64 NOT NULL DEFAULT 5)");
    const imdb_table *q = imdb_table_by_name(db, "q");
    CHECK(q != NULL);
    if (!q) {
        done(db);
        return;
    }
    uint32_t oid = imdb_pg_oid(IMDB_PGOID_TABLE, q->s.id, 0);
    static const char head[] =
        "SELECT c.oid, a.attnum, a.attname, c.relname, n.nspname, "
        "a.attnotnull OR (t.typtype = 'd' AND t.typnotnull), "
        "a.attidentity != '' OR pg_catalog.pg_get_expr(d.adbin, d.adrelid) LIKE '%nextval(%' "
        "FROM pg_catalog.pg_class c "
        "JOIN pg_catalog.pg_namespace n ON (c.relnamespace = n.oid) "
        "JOIN pg_catalog.pg_attribute a ON (c.oid = a.attrelid) "
        "JOIN pg_catalog.pg_type t ON (a.atttypid = t.oid) "
        "LEFT JOIN pg_catalog.pg_attrdef d ON (d.adrelid = a.attrelid AND d.adnum = a.attnum) "
        "JOIN (";
    char sql[2048], want[512];
    for (int pair = 0; pair < 2; pair++) { /* attnums 1 and 2 (an IDENTITY, a nextval DEFAULT), then 3 and 4 */
        int a1 = 1 + 2 * pair, a2 = 2 + 2 * pair;
        snprintf(sql, sizeof sql,
                 "%sSELECT %u AS oid , %d AS attnum UNION ALL SELECT %u, %d) vals ON (c.oid = vals.oid AND a.attnum = "
                 "vals.attnum) where c.oid in (%u)",
                 head, oid, a1, oid, a2, oid);
        if (!pair) /* id: NOT NULL (the key), its identity; k: nullable, adbin nextval('sq') LIKE '%nextval(%' */
            snprintf(want, sizeof want, "%u,1,\"id\",\"q\",\"public\",true,true\n%u,2,\"k\",\"q\",\"public\",false,true\n", oid,
                     oid);
        else /* v: nullable, no DEFAULT: '' != '' OR NULL LIKE ... is NULL; w: NOT NULL, adbin 5: FALSE */
            snprintf(want, sizeof want, "%u,3,\"v\",\"q\",\"public\",false,\n%u,4,\"w\",\"q\",\"public\",true,false\n", oid, oid);
        const char *got = rows_sorted(sql);
        if (strcmp(got, want)) {
            char m[1600];
            snprintf(m, sizeof m, "fetchFieldMetaData %d:\n      want: %s\n      got:  %.600s", pair, want, got);
            test_fail(__FILE__, __LINE__, m);
        }
    }
    done(db);
}

/* ---- D42 #6 (arrays slice A4): PostgreSQL's & of integers (pgjdbc's getIndexInfo: indoption[k] & 1::smallint), every
 * answer PostgreSQL 14.24's on the same text (.work/scratch/arrays/pg14.out, pg14b.out): its level (PostgreSQL's "any
 * other operator": below + - * /, above the comparisons, left to right), two's complement, a column's and a WHERE's; a run of
 * operator characters holding & one operator of its own (&-, &&: 42883, never & then a sign); every other type refused
 * (42883: PostgreSQL has no & of a numeric, a float, a boolean or a text, and imagedb converts no value); a bare NULL
 * refused as imagedb refuses one in arithmetic (PostgreSQL's NULL); never in a stored text ---- */
static void t_pgsyn_bitand(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = open_fresh(dir);
    CHECK(db);
    CHECK(cast_setup() == 0);
    EXPECT("SELECT 3 & 1 AS a, 5 & 3 AS b, -1 & 255 AS c, -8 & -3 AS d, 1&1 AS e, 4 & - 1 AS f",
           "a,b,c,d,e,f\n1,1,255,-8,1,4\n");
    EXPECT("SELECT 3 & 1 = 1 AS e, 1 + 2 & 3 AS p, 6 & 3 + 1 AS q, 2 & 3 * 2 AS m, 7 & 6 & 3 AS l, -3 & 1 AS n",
           "e,p,q,m,l,n\ntrue,3,4,2,2,1\n");
    EXPECT("SELECT 3 & 1 < 2 AS lt, NOT 1 & 1 = 1 AS nt, 3 & 1 IS NULL AS isn, 3 & 1 BETWEEN 0 AND 2 AS bt, 3 & 1 IN (1) AS inn",
           "lt,nt,isn,bt,inn\ntrue,false,false,true,true\n");
    EXPECT("SELECT 9223372036854775807 & -1 AS a, (-9223372036854775807 - 1) & -1 AS b, 3::smallint & 1::smallint AS c",
           "a,b,c\n9223372036854775807,-9223372036854775808,1\n");
    EXPECT("SELECT CASE 3::smallint & 1::smallint WHEN 1 THEN 'D' ELSE 'A' END AS w", "w\n\"D\"\n"); /* getIndexInfo's form */
    EXPECT("SELECT 3 &/* c */1 AS a, 3 &--c\n1 AS b", "a,b\n1,1\n"); /* a comment ends the operator's run */
    EXPECT("SELECT id, a & 6 AS x FROM t ORDER BY id", "id,x\n1,2\n2,4\n3,\n"); /* 10 & 6, -20 & 6, NULL */
    EXPECT("SELECT id FROM t WHERE a & 2 = 2 ORDER BY id", "id\n1\n");
    EXPECT("SELECT SUM(a) & 1 AS s FROM t", "s\n0\n"); /* -10 & 1 */
    REFUSED("SELECT 4 &-1", IMDB_ERR_NOTFOUND, "operator does not exist: &-");
    REFUSED("SELECT 1 && 1", IMDB_ERR_NOTFOUND, "operator does not exist: &&");
    REFUSED("SELECT 1 &= 1", IMDB_ERR_NOTFOUND, "operator does not exist: &=");
    REFUSED("SELECT 1.5 & 1", IMDB_ERR_NOTFOUND, "operator does not exist: DECIMAL & INT64");
    REFUSED("SELECT CAST(1.5 AS FLOAT64) & 1", IMDB_ERR_NOTFOUND, "operator does not exist: FLOAT64 & INT64");
    REFUSED("SELECT true & 1", IMDB_ERR_NOTFOUND, "operator does not exist: BOOL & INT64");
    REFUSED("SELECT 1 & '1'", IMDB_ERR_NOTFOUND, "operator does not exist: INT64 & TEXT"); /* (PostgreSQL's unknown literal 1) */
    REFUSED("SELECT s & 1 FROM t", IMDB_ERR_NOTFOUND, "operator does not exist: TEXT & INT64");
    REFUSED("SELECT d & 1 FROM t", IMDB_ERR_NOTFOUND, "operator does not exist: DECIMAL & INT64");
    REFUSED("SELECT NULL & 1", IMDB_ERR_INVALID, "NULL cannot be an operand");
    REFUSED("SELECT 1 &", IMDB_ERR_SYNTAX, "syntax error");
    REFUSED("SELECT & 1", IMDB_ERR_SYNTAX, "syntax error");
    /* never in a stored text (format 1's binders lex no &): each door by name; a DEFAULT takes a literal alone */
    REFUSED("CREATE VIEW vb AS SELECT id, a & 1 AS b FROM t", IMDB_ERR_UNSUPPORTED, "a view's query holds no & operator");
    REFUSED("CREATE VIEW vb AS SELECT id FROM t WHERE a & 1 = 0", IMDB_ERR_UNSUPPORTED, "holds no & operator");
    REFUSED("CREATE TABLE cb (id INT64 PRIMARY KEY, a INT64 CHECK (a & 1 = 0))", IMDB_ERR_UNSUPPORTED,
            "a CHECK's or a generated column's text holds no & operator");
    REFUSED("ALTER TABLE t ADD CHECK (a & 1 = 0)", IMDB_ERR_UNSUPPORTED, "holds no & operator");
    REFUSED("CREATE TABLE gb (id INT64 PRIMARY KEY, a INT64, g INT64 GENERATED ALWAYS AS (a & 3) STORED)", IMDB_ERR_UNSUPPORTED,
            "holds no & operator");
    REFUSED("CREATE TABLE db2 (id INT64 PRIMARY KEY, a INT64 DEFAULT 6 & 3)", IMDB_ERR_SYNTAX, "syntax error");
    CHECK(!imdb_table_by_name(db, "cb") && !imdb_table_by_name(db, "gb") && !imdb_table_by_name(db, "db2") &&
          !imdb_view_by_name(db, "vb"));
    TAKEN("CREATE VIEW vb2 AS SELECT id, '&' AS s FROM t"); /* a string's &: no token, as before */
    EXPECT("SELECT s FROM vb2 WHERE id = 1", "s\n\"&\"\n");
    SOFT(verify_db(db) == 0);
    done(db);
    CHECK(audit_ok(dir));
}

/* ---- D42 #6 (pgjdbc's getIndexInfo: trim(both '"' from pg_get_indexdef(...))): PostgreSQL's TRIM forms, [BOTH | LEADING |
 * TRAILING] [chars] FROM x and trim(x, chars), and ltrim and rtrim of two arguments, PostgreSQL 14.24's answers on the same
 * texts (.work/scratch/arrays/pg14e.out): a set of characters, by characters (UTF-8's too), off one end or both; an empty set
 * takes nothing; a column named both stays a column; trim(x) as before; every new form refused in a stored text ---- */
static void t_pgsyn_trim(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = open_fresh(dir);
    CHECK(db);
    CHECK(cast_setup() == 0);
    EXPECT("SELECT trim(both '\"' from '\"a\"b\"') AS b, trim(leading 'x' from 'xxaxx') AS l, trim(trailing 'x' from 'xxaxx') AS t, "
           "trim(both from '  a  ') AS bf, trim('  a  ') AS one, trim(from '  a  ') AS f, trim('xy' from 'yxaxy') AS nolead, "
           "ltrim('xxa', 'x') AS lt, rtrim('axx', 'x') AS rt, trim('xxaxx', 'x') AS two",
           "b,l,t,bf,one,f,nolead,lt,rt,two\n\"a\"\"b\",\"axx\",\"xxa\",\"a\",\"a\",\"a\",\"a\",\"a\",\"a\",\"a\"\n");
    EXPECT("SELECT trim(both '' from 'a') AS e, trim(both 'ab' from 'abcba') AS s2, trim(BOTH 'x' FROM 'xxx') AS al, "
           "trim(leading from '  a  ') || '|' AS lf, trim(trailing from '  a  ') || '|' AS tf",
           "e,s2,al,lf,tf\n\"a\",\"c\",\"\",\"a  |\",\"  a|\"\n");
    EXPECT("SELECT trim(both '\xc3\xa9' from '\xc3\xa9" "a\xc3\xa9') AS u, trim(both '\xc3\xa9\"' from '\"\xc3\xa9\"a\xc3\xa9') AS v, "
           "trim(both '\xc3\xa9' from '\xc3\xa8" "a') AS w",
           "u,v,w\n\"a\",\"a\",\"\xc3\xa8" "a\"\n"); /* (\xc3\xa8 shares no character with the set, though a byte) */
    EXPECT("SELECT id, trim(both 'x' from s) AS r FROM t ORDER BY id", "id,r\n1,\"\"\n2,\"20\"\n3,\n");
    EXPECT("SELECT trim(both '\"' from pg_catalog.replace('\"q\"', 'q', 'r')) AS p", "p\n\"r\"\n");
    TAKEN("CREATE TABLE tb (id INT64 PRIMARY KEY, both TEXT, leading TEXT)"); /* format 1 takes these names */
    TAKEN("INSERT INTO tb VALUES (1, '  q  ', 'zz')");
    EXPECT("SELECT trim(both) AS a, trim(both || 'z') AS b, trim(leading) AS c, trim(both from both) || '|' AS d FROM tb",
           "a,b,c,d\n\"q\",\"q  z\",\"zz\",\"q|\"\n");
    REFUSED("SELECT trim(both 1 from 'a')", IMDB_ERR_INVALID, "TRIM takes its characters as a TEXT value");
    REFUSED("SELECT trim(1)", IMDB_ERR_INVALID, "TRIM takes a TEXT value");
    REFUSED("SELECT trim('a', 'b', 'c')", IMDB_ERR_INVALID, "TRIM takes 1 to 2 arguments");
    REFUSED("SELECT trim(both 'a' from 'b', 'c')", IMDB_ERR_INVALID, "TRIM takes 1 to 2 arguments");
    REFUSED("SELECT ltrim('a', 'b', 'c')", IMDB_ERR_INVALID, "LTRIM takes 1 to 2 arguments");
    /* never in a stored text (format 1's TRIM takes one argument, spaces alone): trim(x) is taken as before */
    REFUSED("CREATE VIEW vt AS SELECT trim(both 'x' from s) AS r FROM t", IMDB_ERR_UNSUPPORTED,
            "a view's query holds no TRIM(... FROM ...)");
    REFUSED("CREATE VIEW vt AS SELECT ltrim(s, 'x') AS r FROM t", IMDB_ERR_UNSUPPORTED, "holds no TRIM(... FROM ...)");
    REFUSED("CREATE VIEW vt AS SELECT trim(from s) AS r FROM t", IMDB_ERR_UNSUPPORTED, "holds no TRIM(... FROM ...)");
    REFUSED("CREATE TABLE ct (id INT64 PRIMARY KEY, s TEXT CHECK (trim(both 'x' from s) <> ''))", IMDB_ERR_UNSUPPORTED,
            "a CHECK's or a generated column's text holds no TRIM(... FROM ...)");
    CHECK(!imdb_table_by_name(db, "ct") && !imdb_view_by_name(db, "vt"));
    TAKEN("CREATE VIEW vt1 AS SELECT id, trim(s) AS r FROM t");
    EXPECT("SELECT r FROM vt1 WHERE id = 2", "r\n\"20\"\n");
    SOFT(verify_db(db) == 0);
    done(db);
    CHECK(audit_ok(dir));
}

/* ---- D42 #6 (the coordinator's 16:5x review): on a format-1 copy, columns named both, leading and trailing stay columns
 * inside trim(...) wherever format 1 read them so (a direction word is one only where FROM or an operand follows it):
 * trim(both), trim(leading || 'x'), trim(trailing), in a SELECT list and a WHERE, each its column's trimmed value as main's
 * binary answers (spaces off both ends); a view over trim(both) and trim(leading || 'x') re-bound at a reopen and at a full
 * replay, its answers kept, VERIFY and the auditor taking the copy ---- */
static void t_pgsyn_trim_names(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = open_fresh(dir);
    CHECK(db);
    if (!db) return;
    TAKEN("CREATE TABLE tw (id INT64 PRIMARY KEY, both TEXT, leading TEXT, trailing TEXT)");
    TAKEN("INSERT INTO tw VALUES (1, '  q  ', ' l ', '  t'), (2, 'r', 'm', 'u  '), (3, NULL, NULL, NULL)");
    static const char *const sel = "SELECT id, trim(both) AS b, trim(leading || 'x') AS l, trim(trailing) AS t FROM tw ORDER BY id";
    static const char *const want = "id,b,l,t\n1,\"q\",\"l x\",\"t\"\n2,\"r\",\"mx\",\"u\"\n3,,,\n";
    EXPECT(sel, want);
    EXPECT("SELECT id FROM tw WHERE trim(both) = 'q' OR trim(trailing) = 'u' ORDER BY id", "id\n1\n2\n");
    EXPECT("SELECT id FROM tw WHERE trim(leading || 'x') = 'mx'", "id\n2\n");
    TAKEN("CREATE VIEW vw AS SELECT id, trim(both) AS b, trim(leading || 'x') AS l, trim(trailing) AS t FROM tw");
    EXPECT("SELECT id, b, l, t FROM vw ORDER BY id", want);
    SOFT(verify_db(db) == 0);
    done(db);
    for (int full = 0; full < 2; full++) { /* the view's text re-bound by the open, then by a full replay */
        db = open_at(dir, full == 1);
        CHECK(db);
        if (!db) return;
        EXPECT("SELECT id, b, l, t FROM vw ORDER BY id", want);
        EXPECT(sel, want);
        SOFT(verify_db(db) == 0);
        done(db);
    }
    CHECK(audit_ok(dir));
}

/* ---- D42 #6 (the coordinator's 16:5x review): every stored text's door refuses each new form by name: a view's query, a
 * CHECK (CREATE TABLE's and ALTER TABLE ... ADD CHECK's) and a generated column, each holding a & b,
 * TRIM(LEADING 'x' FROM s), ltrim(s, 'x') and pg_get_indexdef(...); nothing made ---- */
static void t_pgsyn_stored_forms(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = open_fresh(dir);
    CHECK(db);
    if (!db) return;
    TAKEN("CREATE TABLE t2 (a INT64 PRIMARY KEY, b INT64, s TEXT)");
    static const struct {
        const char *f, *type, *form;
    } k[] = {{"a & b", "INT64", "& operator"},
             {"TRIM(LEADING 'x' FROM s)", "TEXT", "TRIM(... FROM ...)"},
             {"ltrim(s, 'x')", "TEXT", "TRIM(... FROM ...)"},
             {"pg_get_indexdef(a)", "TEXT", "pg_get_indexdef(...) call"}};
    for (size_t i = 0; i < sizeof k / sizeof *k; i++) {
        char q[400], w[200];
        snprintf(q, sizeof q, "CREATE VIEW vf%zu AS SELECT a, %s AS x FROM t2", i, k[i].f);
        snprintf(w, sizeof w, "a view's query holds no %s", k[i].form);
        REFUSED(q, IMDB_ERR_UNSUPPORTED, w);
        snprintf(q, sizeof q, "CREATE VIEW vf%zu AS SELECT a FROM t2 WHERE %s IS NOT NULL", i, k[i].f);
        REFUSED(q, IMDB_ERR_UNSUPPORTED, w);
        snprintf(w, sizeof w, "a CHECK's or a generated column's text holds no %s", k[i].form);
        snprintf(q, sizeof q, "CREATE TABLE cf%zu (a INT64 PRIMARY KEY, b INT64, s TEXT, CHECK (%s IS NOT NULL))", i, k[i].f);
        REFUSED(q, IMDB_ERR_UNSUPPORTED, w);
        snprintf(q, sizeof q, "ALTER TABLE t2 ADD CHECK (%s IS NOT NULL)", k[i].f);
        REFUSED(q, IMDB_ERR_UNSUPPORTED, w);
        snprintf(q, sizeof q, "CREATE TABLE gf%zu (a INT64 PRIMARY KEY, b INT64, s TEXT, g %s GENERATED ALWAYS AS (%s) STORED)", i,
                 k[i].type, k[i].f);
        REFUSED(q, IMDB_ERR_UNSUPPORTED, w);
        char n[3][16];
        snprintf(n[0], sizeof n[0], "vf%zu", i);
        snprintf(n[1], sizeof n[1], "cf%zu", i);
        snprintf(n[2], sizeof n[2], "gf%zu", i);
        CHECK(!imdb_view_by_name(db, n[0]) && !imdb_table_by_name(db, n[1]) && !imdb_table_by_name(db, n[2]));
    }
    const imdb_table *t2 = imdb_table_by_name(db, "t2");
    CHECK(t2 && t2->hist.nchk == 0); /* no CHECK added */
    SOFT(verify_db(db) == 0);
    done(db);
    CHECK(audit_ok(dir));
}

/* ---- psql4 (psql 14's \d: c.relname OPERATOR(pg_catalog.~) '^(t)$' COLLATE pg_catalog.default): the qualified operator
 * form, PostgreSQL's (its schema pg_catalog or none; ~'s family alone here, at ~'s level: a || b OPERATOR(pg_catalog.~) c is
 * (a || b) ~ c), and COLLATE "default", "C", "POSIX" (imagedb's one collation, C's: each the value itself), every other
 * operator in the form, schema or collation refused by name ---- */
static void t_pgsyn_psql_forms(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = open_fresh(dir);
    CHECK(db);
    if (!db) return;
    TAKEN("CREATE TABLE tp (id INT64 PRIMARY KEY, s TEXT)");
    TAKEN("INSERT INTO tp VALUES (1, 'c1'), (2, 'c12'), (3, 'C1'), (4, NULL)");
    EXPECT("SELECT id FROM tp WHERE s OPERATOR(pg_catalog.~) '^(c1)$' ORDER BY id", "id\n1\n");
    EXPECT("SELECT id FROM tp WHERE s OPERATOR(~) '^c1' ORDER BY id", "id\n1\n2\n");
    EXPECT("SELECT id FROM tp WHERE s OPERATOR(pg_catalog.~*) '^(c1)$' ORDER BY id", "id\n1\n3\n");
    EXPECT("SELECT id FROM tp WHERE s OPERATOR(pg_catalog.!~) '^c1' ORDER BY id", "id\n3\n");
    EXPECT("SELECT id FROM tp WHERE s OPERATOR(pg_catalog.!~*) '^c1' ORDER BY id", "id\n");
    EXPECT("SELECT id FROM tp WHERE s OPERATOR(pg_catalog.~) '^(c1)$' COLLATE pg_catalog.default ORDER BY id", "id\n1\n");
    EXPECT("SELECT id FROM tp WHERE s || 'x' OPERATOR(pg_catalog.~) '2x$' ORDER BY id", "id\n2\n"); /* (s || 'x') ~ '2x$' */
    EXPECT("SELECT s COLLATE \"C\" AS a, s COLLATE \"POSIX\" AS b, s COLLATE pg_catalog.\"default\" AS c FROM tp WHERE id = 1",
           "a,b,c\n\"c1\",\"c1\",\"c1\"\n");
    EXPECT("SELECT id FROM tp WHERE s COLLATE \"default\" < 'c2' ORDER BY s", "id\n3\n1\n2\n"); /* (bytes: C1 c1 c12) */
    REFUSED("SELECT id FROM tp WHERE s OPERATOR(pg_catalog.=) 'c1'", IMDB_ERR_NOTFOUND, "the regular expression operators alone");
    REFUSED("SELECT id FROM tp WHERE s OPERATOR(public.~) 'c1'", IMDB_ERR_NOTFOUND, "the regular expression operators alone");
    REFUSED("SELECT s COLLATE \"en_US\" FROM tp", IMDB_ERR_NOTFOUND, "collation \"en_US\" for encoding \"UTF8\" does not exist");
    REFUSED("SELECT s COLLATE pg_catalog.c FROM tp", IMDB_ERR_NOTFOUND, "collation \"c\" for encoding");
    REFUSED("SELECT id COLLATE \"C\" FROM tp", IMDB_ERR_INVALID, "collations are not supported by type");
    done(db);
}

/* ---- psql4: on a format-1 copy, columns and aliases named operator and collate stay names wherever format 1 read them so
 * (each form above is one only where its whole shape follows: OPERATOR ( ... ), COLLATE "x" or COLLATE pg_catalog.x): a
 * SELECT list, a bare alias, a WHERE, a view over them re-bound at a reopen and at a full replay, VERIFY and the auditor
 * taking the copy ---- */
static void t_pgsyn_psql_names(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = open_fresh(dir);
    CHECK(db);
    if (!db) return;
    TAKEN("CREATE TABLE fo (id INT64 PRIMARY KEY, operator INT64, collate TEXT)");
    TAKEN("INSERT INTO fo VALUES (1, 10, 'a'), (2, 20, 'b')");
    static const char *const sel = "SELECT id, operator, collate FROM fo ORDER BY id";
    static const char *const want = "id,operator,collate\n1,10,\"a\"\n2,20,\"b\"\n";
    EXPECT(sel, want);
    EXPECT("SELECT id operator, collate collate FROM fo WHERE operator = 20", "operator,collate\n2,\"b\"\n");
    EXPECT("SELECT f.operator + 1 AS o FROM fo AS f WHERE f.collate = 'a' AND operator < 15", "o\n11\n");
    EXPECT("SELECT operator FROM fo AS collate WHERE collate.id = 1", "operator\n10\n");
    /* (the coordinator's 18:5x) each word an alias: bare and with AS, of a column of another name and of its own */
    static const char *const sel2 = "SELECT id collate, id AS operator, operator AS collate2, collate AS operator2 FROM fo ORDER BY id";
    static const char *const want2 = "collate,operator,collate2,operator2\n1,1,10,\"a\"\n2,2,20,\"b\"\n";
    EXPECT(sel2, want2);
    EXPECT("SELECT operator collate FROM fo WHERE id = 2", "collate\n20\n");
    EXPECT("SELECT collate operator FROM fo WHERE id = 1", "operator\n\"a\"\n");
    TAKEN("CREATE VIEW vo AS SELECT id, operator, collate FROM fo");
    /* the aliases with AS in one view, bare in another (a refusal of either by a binder points at its form) */
    TAKEN("CREATE VIEW vo2 AS SELECT id AS collate, id AS operator, operator AS collate2, collate AS operator2 FROM fo");
    TAKEN("CREATE VIEW vo3 AS SELECT id collate, id operator, operator collate2, collate operator2 FROM fo");
    static const char *const sel3 = "SELECT collate, operator, collate2, operator2 FROM vo2 ORDER BY collate";
    static const char *const sel4 = "SELECT collate, operator, collate2, operator2 FROM vo3 ORDER BY collate";
    EXPECT("SELECT id, operator, collate FROM vo ORDER BY id", want);
    EXPECT(sel3, want2);
    EXPECT(sel4, want2);
    SOFT(verify_db(db) == 0);
    done(db);
    for (int full = 0; full < 2; full++) { /* the views' texts re-bound by the open, then by a full replay */
        db = open_at(dir, full == 1);
        CHECK(db);
        if (!db) return;
        EXPECT("SELECT id, operator, collate FROM vo ORDER BY id", want);
        EXPECT(sel3, want2);
        EXPECT(sel4, want2);
        EXPECT(sel, want);
        EXPECT(sel2, want2);
        SOFT(verify_db(db) == 0);
        done(db);
    }
    CHECK(audit_ok(dir));
}

/* ---- psql4: every stored text's door refuses each new form by name: a view's query, a CHECK (CREATE TABLE's and ALTER
 * TABLE ... ADD CHECK's) and a generated column, each holding OPERATOR(pg_catalog.~), COLLATE, a catalog function
 * (pg_table_is_visible, format_type, pg_get_constraintdef, pg_relation_is_publishable) or x::regclass::text (a :: cast
 * first); nothing made ---- */
static void t_pgsyn_psql_stored(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = open_fresh(dir);
    CHECK(db);
    if (!db) return;
    TAKEN("CREATE TABLE t2 (a INT64 PRIMARY KEY, b INT64, s TEXT)");
    static const struct {
        const char *f, *type, *form;
    } k[] = {{"s OPERATOR(pg_catalog.~) 'x'", "BOOL", "OPERATOR(...) operator"},
             {"s COLLATE \"C\"", "TEXT", "COLLATE"},
             {"pg_table_is_visible(a)", "BOOL", "pg_table_is_visible, pg_relation_is_publishable, format_type"},
             {"format_type(a, -1)", "TEXT", "pg_table_is_visible, pg_relation_is_publishable, format_type"},
             {"pg_get_constraintdef(a)", "TEXT", "pg_table_is_visible, pg_relation_is_publishable, format_type"},
             {"pg_relation_is_publishable(a)", "BOOL", "pg_table_is_visible, pg_relation_is_publishable, format_type"},
             {"a::regclass::text", "TEXT", ":: cast"},
             {"a::pg_catalog.int8", "INT64", ":: cast"}}; /* (arrays5: a qualified type name, read by :: alone) */
    for (size_t i = 0; i < sizeof k / sizeof *k; i++) {
        char q[400], w[200];
        snprintf(q, sizeof q, "CREATE VIEW vf%zu AS SELECT a, %s AS x FROM t2", i, k[i].f);
        snprintf(w, sizeof w, "a view's query holds no %s", k[i].form);
        REFUSED(q, IMDB_ERR_UNSUPPORTED, w);
        snprintf(q, sizeof q, "CREATE VIEW vf%zu AS SELECT a FROM t2 WHERE %s IS NOT NULL", i, k[i].f);
        REFUSED(q, IMDB_ERR_UNSUPPORTED, w);
        snprintf(w, sizeof w, "a CHECK's or a generated column's text holds no %s", k[i].form);
        snprintf(q, sizeof q, "CREATE TABLE cf%zu (a INT64 PRIMARY KEY, b INT64, s TEXT, CHECK (%s IS NOT NULL))", i, k[i].f);
        REFUSED(q, IMDB_ERR_UNSUPPORTED, w);
        snprintf(q, sizeof q, "ALTER TABLE t2 ADD CHECK (%s IS NOT NULL)", k[i].f);
        REFUSED(q, IMDB_ERR_UNSUPPORTED, w);
        snprintf(q, sizeof q, "CREATE TABLE gf%zu (a INT64 PRIMARY KEY, b INT64, s TEXT, g %s GENERATED ALWAYS AS (%s) STORED)", i,
                 k[i].type, k[i].f);
        REFUSED(q, IMDB_ERR_UNSUPPORTED, w);
        char n[3][16];
        snprintf(n[0], sizeof n[0], "vf%zu", i);
        snprintf(n[1], sizeof n[1], "cf%zu", i);
        snprintf(n[2], sizeof n[2], "gf%zu", i);
        CHECK(!imdb_view_by_name(db, n[0]) && !imdb_table_by_name(db, n[1]) && !imdb_table_by_name(db, n[2]));
    }
    /* (arrays5) ::pg_catalog.type is read by the :: cast alone (sql_parse.c postfix's qcat); CAST(... AS pg_catalog.int8)
     * stays refused as before (CAST's and the column definitions' type reader, col_type, takes no schema: a syntax error at
     * its dot), so no stored text, which holds no ::, ever holds a qualified type name the auditor cannot read */
    SOFT(run("SELECT CAST(a AS pg_catalog.int8) FROM t2") != 0);
    SOFT(run("CREATE VIEW vq AS SELECT CAST(a AS pg_catalog.int8) AS x FROM t2") != 0 && !imdb_view_by_name(db, "vq"));
    SOFT(run("ALTER TABLE t2 ADD CHECK (CAST(a AS pg_catalog.int8) > 0)") != 0);
    SOFT(run("CREATE TABLE tq (a pg_catalog.int8 PRIMARY KEY)") != 0 && !imdb_table_by_name(db, "tq"));
    EXPECT("SELECT a::pg_catalog.int8 AS x, s::pg_catalog.text AS y FROM t2", "x,y\n"); /* (taken in a statement) */
    const imdb_table *t2 = imdb_table_by_name(db, "t2");
    CHECK(t2 && t2->hist.nchk == 0); /* no CHECK added */
    SOFT(verify_db(db) == 0);
    done(db);
    CHECK(audit_ok(dir));
}

const test_case pgsyn_tests[] = {
    {"pgsyn_cast_values", t_pgsyn_cast_values},
    {"pgsyn_cast_names", t_pgsyn_cast_names},
    {"pgsyn_cast_refusals", t_pgsyn_cast_refusals},
    {"pgsyn_cast_stored", t_pgsyn_cast_stored},
    {"pgsyn_end", t_pgsyn_end},
    {"pgsyn_vacuum", t_pgsyn_vacuum},
    {"pgsyn_fillfactor", t_pgsyn_fillfactor},
    {"pgsyn_tz_posix", t_pgsyn_tz_posix},
    {"pgsyn_notices", t_pgsyn_notices},
    {"pgsyn_quoted", t_pgsyn_quoted}, /* s100 */
    {"pgsyn_qcall", t_pgsyn_qcall},
    {"pgsyn_regclass", t_pgsyn_regclass},
    {"pgsyn_regex", t_pgsyn_regex},
    {"pgsyn_regex_reference", t_pgsyn_regex_reference},
    {"pgsyn_schemas", t_pgsyn_schemas},
    {"pgsyn_pgjdbc", t_pgsyn_pgjdbc},
    {"pgsyn_pgjdbc_fields", t_pgsyn_pgjdbc_fields},
    {"pgsyn_bitand", t_pgsyn_bitand}, /* D42 #6 (arrays A4) */
    {"pgsyn_trim", t_pgsyn_trim},     /* D42 #6 (pgjdbc's getIndexInfo) */
    {"pgsyn_trim_names", t_pgsyn_trim_names}, {"pgsyn_stored_forms", t_pgsyn_stored_forms}, /* (the coordinator's 16:5x) */
    {"pgsyn_psql_forms", t_pgsyn_psql_forms}, {"pgsyn_psql_names", t_pgsyn_psql_names}, /* psql4 */
    {"pgsyn_psql_stored", t_pgsyn_psql_stored},
};
const size_t pgsyn_ntests = sizeof pgsyn_tests / sizeof *pgsyn_tests;
