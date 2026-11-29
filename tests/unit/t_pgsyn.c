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
    EXPECT("SELECT 1::INT64::TEXT || 'a' AS v", "v\n1a\n");
    EXPECT("SELECT -9223372036854775808::INT64 AS v", "ERR ");
    EXPECT("SELECT (-9223372036854775807 - 1)::INT64 AS v", "v\n-9223372036854775808\n");
    EXPECT("SELECT 40000::SMALLINT AS v", "ERR ");
    /* every form that takes an expression */
    EXPECT("SELECT COUNT(*) FROM t WHERE id = 2::INT64", "count\n1\n");
    EXPECT("SELECT id FROM t WHERE a::TEXT = '-20'", "id\n2\n");
    EXPECT("SELECT id FROM t WHERE ts::DATE = '2000-01-01'::DATE", "id\n3\n");
    EXPECT("INSERT INTO t VALUES (9::INT64, '90'::INT64, 'nine'::TEXT, 1.5::DECIMAL(10,2), NULL, 'ok'::mood)", "INSERT 1");
    EXPECT("SELECT a, s, d, m FROM t WHERE id = 9", "a,s,d,m\n90,nine,1.50,ok\n");
    EXPECT("UPDATE t SET a = '91'::INT64, s = a::TEXT WHERE id = 9::INT64", "UPDATE 1");
    EXPECT("SELECT a, s FROM t WHERE id = 9", "a,s\n91,90\n");
    EXPECT("SELECT id FROM t ORDER BY a::TEXT DESC LIMIT 1", "id\n3\n"); /* DESC: a NULL first */
    EXPECT("SELECT id FROM t ORDER BY a::TEXT DESC NULLS LAST LIMIT 1", "id\n9\n");
    EXPECT("SELECT a::TEXT AS k, COUNT(*) AS n FROM t GROUP BY a::TEXT HAVING COUNT(*)::INT64 > 0 ORDER BY k", "k,n\n-20,1\n10,1\n91,1\n,1\n");
    EXPECT("SELECT x.id FROM t AS x JOIN t AS y ON x.id::TEXT = y.s ORDER BY x.id", "id\n");
    EXPECT("DELETE FROM t WHERE id = '9'::INT64 RETURNING id::TEXT AS k", "k\n9\n");
    EXPECT("SELECT COUNT(*) FROM (SELECT a::TEXT FROM t) AS q WHERE q.a = '10'", "count\n1\n"); /* its name: a */
    EXPECT("WITH w AS (SELECT id::TEXT FROM t) SELECT COUNT(*) FROM w WHERE id = '3'", "count\n1\n");
    EXPECT("SELECT id FROM t WHERE id = 1 UNION ALL SELECT 2::INT64 ORDER BY 1", "id\n1\n2\n");
    /* prepared, its parameter cast; and described: the cast types the parameter */
    TAKEN("PREPARE q1 (INT64) AS SELECT $1::TEXT AS v");
    EXPECT("EXECUTE q1 (5)", "v\n5\n");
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
    EXPECT("SELECT id::TEXT FROM t WHERE id = 1", "id\n1\n");
    EXPECT("SELECT t.id::TEXT FROM t WHERE id = 1", "id\n1\n");
    EXPECT("SELECT (id::TEXT) FROM t WHERE id = 1", "id\n1\n");
    EXPECT("SELECT id::TEXT::INT64 FROM t WHERE id = 1", "id\n1\n");
    EXPECT("SELECT CAST(id AS TEXT)::INT64 FROM t WHERE id = 1", "id\n1\n");
    EXPECT("SELECT id::TEXT AS k FROM t WHERE id = 1", "k\n1\n");
    EXPECT("SELECT COUNT(*)::TEXT FROM t", "count\n3\n");
    EXPECT("SELECT lower(s)::TEXT FROM t WHERE id = 1", "lower\nx\n");
    EXPECT("SELECT (a + 1)::TEXT FROM t WHERE id = 1", "text\n11\n");
    EXPECT("SELECT CASE WHEN a > 0 THEN 'p' END::TEXT FROM t WHERE id = 1", "case\np\n");
    EXPECT("SELECT CAST(lower(s) AS TEXT)::TEXT FROM t WHERE id = 1", "lower\nx\n"); /* past CAST's own word */
    EXPECT("UPDATE t SET a = a WHERE id = 1 RETURNING id::TEXT", "id::TEXT\n1\n"); /* RETURNING: the text's name (a deviation) */
    EXPECT("SELECT 1::INT", "int4\n1\n");
    EXPECT("SELECT 1::INTEGER", "int4\n1\n");
    EXPECT("SELECT 1::BIGINT", "int8\n1\n");
    EXPECT("SELECT 1::INT64", "int8\n1\n");
    EXPECT("SELECT 1::SMALLINT", "int2\n1\n");
    EXPECT("SELECT 'x'::TEXT", "text\nx\n");
    EXPECT("SELECT 'x'::VARCHAR(3)", "varchar\nx\n");
    EXPECT("SELECT 2.5::NUMERIC(3,1)", "numeric\n2.5\n");
    SOFT(!strncmp(csv_in(&g_s, "SELECT 1::DOUBLE PRECISION"), "float8\n", 7)); /* (its value's text aside) */
    EXPECT("SELECT '2026-01-01'::DATE", "date\n2026-01-01\n");
    EXPECT("SELECT 'ok'::mood", "mood\nok\n");
    EXPECT("SELECT NULL::INT64", "int8\n\n");
    /* CAST's items keep their text's name (a view's logged columns are named so) */
    EXPECT("SELECT CAST(id AS TEXT) FROM t WHERE id = 1", "CAST(id AS TEXT)\n1\n");
    done(db);
}

/* ---- refusals: the object identifier types by name; what CAST refuses, refused alike; the lexer's edges ---- */
static void t_pgsyn_cast_refusals(void)
{
    imdb_db *db = open_fresh(test_tmpdir());
    CHECK(db);
    CHECK(cast_setup() == 0);
    REFUSED("SELECT 'pg_class'::regclass", IMDB_ERR_UNSUPPORTED, "::regclass: PostgreSQL's object identifier types");
    REFUSED("SELECT 1::oid", IMDB_ERR_UNSUPPORTED, "::oid");
    REFUSED("SELECT id FROM t WHERE 'int4'::regtype IS NULL", IMDB_ERR_UNSUPPORTED, "::regtype");
    REFUSED("SELECT a:TEXT FROM t", IMDB_ERR_SYNTAX, "unexpected character");
    REFUSED("SELECT a: :TEXT FROM t", IMDB_ERR_SYNTAX, "unexpected character");
    REFUSED("SELECT a:: FROM t", IMDB_ERR_SYNTAX, "");
    REFUSED("SELECT a::TEXT[] FROM t", IMDB_ERR_SYNTAX, "");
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
    EXPECT("SELECT s FROM v3 WHERE id = 1", "s\na::b\n");
    EXPECT("SELECT g FROM g2", "g\nq::\n");
    REFUSED("INSERT INTO c2 VALUES (1, 'a::b')", IMDB_ERR_CONSTRAINT, "violates check constraint");
    /* a statement reading the views may cast with :: (the statement's text is not stored) */
    EXPECT("SELECT COUNT(*)::TEXT AS n FROM v4", "n\n3\n");
    SOFT(verify_db(db) == 0);
    done(db);
    for (int pass = 0; pass < 2; pass++) { /* a snapshot open after a CHECKPOINT, then a full replay: the texts re-bind */
        db = open_at(dir, pass == 1);
        CHECK(db);
        if (!pass) SOFT(run("CHECKPOINT") == 0);
        EXPECT("SELECT s FROM v3 WHERE id = 1", "s\na::b\n");
        EXPECT("SELECT COUNT(*) FROM v4", "count\n3\n");
        EXPECT("SELECT g FROM g2", "g\nq::\n");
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
    EXPECT("SHOW TIME ZONE", "TimeZone\nGMT-05:00\n");
    EXPECT("SELECT CAST(CAST('2026-01-01 00:00:00+00' AS TIMESTAMPTZ) AS TIMESTAMP) AS w", "w\n2026-01-01 05:00:00\n");
    TAKEN("INSERT INTO z VALUES (1, '2026-01-01 05:00:00')"); /* a literal without an offset: read in the session's zone */
    TAKEN("SET TIME ZONE 'GMT+05:30'");
    EXPECT("SELECT CAST(at AS TIMESTAMP) AS w FROM z", "w\n2025-12-31 18:30:00\n");
    TAKEN("SET timezone = 'EST5'");
    EXPECT("SHOW timezone", "TimeZone\nEST5\n");
    REFUSED("SET TIME ZONE 'CET-1CEST,M3.5.0,M10.5.0/3'", IMDB_ERR_UNSUPPORTED, "daylight time");
    REFUSED("SET TIME ZONE 'Nowhere/Land'", IMDB_ERR_INVALID, "");
    REFUSED("SET TIME ZONE 'GMT-25:00'", IMDB_ERR_INVALID, "");
    EXPECT("SHOW TIME ZONE", "TimeZone\nEST5\n"); /* each refusal left the zone */
    /* AT TIME ZONE keeps tzdata's names: a constant zone a stored view may hold must answer alike on every binary */
    EXPECT("SELECT at AT TIME ZONE 'GMT-05:00' FROM z", "ERR ");
    TAKEN("SET TIME ZONE 'America/New_York'"); /* a tzdata zone after an offset: the offset's zone freed */
    EXPECT("SHOW TIME ZONE", "TimeZone\nAmerica/New_York\n");
    TAKEN("SET TIME ZONE 'GMT-01:00'");
    TAKEN("SET TIME ZONE DEFAULT");
    EXPECT("SHOW TIME ZONE", "TimeZone\nUTC\n");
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
};
const size_t pgsyn_ntests = sizeof pgsyn_tests / sizeof *pgsyn_tests;
