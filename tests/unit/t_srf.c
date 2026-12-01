/* D42 #6: generate_series(start, stop [, step]) in FROM (pgbench -i -I G's INSERT ... SELECT). A row set on P2 S4's
 * machinery (srf_rows in rset_prepare): PostgreSQL 14's answers recorded by the genser agent (its SERP.md: its values,
 * names, NULLs, a zero step, INT64's ends), every relation form against a twin table holding the same integers (joins of
 * every kind under both plans and every access path, cross-checked, in memory and from the lake), the writes, the limits
 * (IMDB_MAX_SERIES_ROWS and the workspace before any row, the row limit, a timeout and a cancel inside a long series), a
 * describe, EXPLAIN, and every stored text and expression refusing it by name (format 1's binders read none). */
#include <stdlib.h>

#include "../../src/db_internal.h"
#include "../../src/sql.h"
#include "../../src/sql_internal.h"
#include "thelp.h"

static imdb_session g_s;
static char g_out[1 << 16], g_out2[1 << 16];

/* a statement's answer as text: its rows as CSV (a header line first), its status when it has none, "ERR words" when it
 * fails */
static const char *csv_to(const char *sql, char *out, size_t cap)
{
    imdb_result r;
    imdb_err_clear(&g_e);
    if (imdb_exec_one(&g_s, sql, strlen(sql), NULL, 0, &r, &g_e)) {
        snprintf(out, cap, "ERR %s", g_e.msg);
        return out;
    }
    imdb_buf b;
    imdb_buf_init(&b);
    if (r.has_rows) imdb_result_render(&r, true, &b);
    else imdb_buf_put_str(&b, r.status);
    if (imdb_buf_check(&b, &g_e)) snprintf(out, cap, "ERR render");
    else snprintf(out, cap, "%.*s", (int)b.len, (const char *)b.p);
    imdb_buf_free(&b);
    imdb_result_free(&r);
    return out;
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
        const char *got_ = csv_to((sql), g_out, sizeof g_out);                                                         \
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

/* ---- PostgreSQL 14's answers (SERP.md): values, steps, NULLs, a zero step, INT64's ends, names ---- */
static void t_srf_values(void)
{
    imdb_db *db = open_fresh(test_tmpdir());
    CHECK(db);
    EXPECT("SELECT * FROM generate_series(1, 3)", "generate_series\n1\n2\n3\n");
    EXPECT("SELECT * FROM generate_series(1, 10, 3)", "generate_series\n1\n4\n7\n10\n");
    EXPECT("SELECT * FROM generate_series(10, 1, -3)", "generate_series\n10\n7\n4\n1\n");
    EXPECT("SELECT * FROM generate_series(3, 1)", "generate_series\n");
    EXPECT("SELECT * FROM generate_series(1, 3, -1)", "generate_series\n");
    REFUSED("SELECT * FROM generate_series(1, 3, 0)", IMDB_ERR_INVALID, "step size cannot equal zero");
    EXPECT("SELECT * FROM generate_series(1, NULL)", "generate_series\n");
    EXPECT("SELECT * FROM generate_series(NULL, 3)", "generate_series\n");
    EXPECT("SELECT * FROM generate_series(1, 3, NULL)", "generate_series\n");
    EXPECT("SELECT * FROM generate_series(1, CAST(NULL AS INT64))", "generate_series\n");
    EXPECT("SELECT * FROM generate_series(1, 1)", "generate_series\n1\n");
    EXPECT("SELECT * FROM generate_series(-2, 2)", "generate_series\n-2\n-1\n0\n1\n2\n");
    /* INT64's ends: PostgreSQL stops, nothing wraps */
    EXPECT("SELECT * FROM generate_series(9223372036854775806, 9223372036854775807)",
           "generate_series\n9223372036854775806\n9223372036854775807\n");
    EXPECT("SELECT * FROM generate_series(-9223372036854775807, -9223372036854775807 - 1, -1)",
           "generate_series\n-9223372036854775807\n-9223372036854775808\n");
    EXPECT("SELECT * FROM generate_series(9223372036854775800, 9223372036854775807, 5)",
           "generate_series\n9223372036854775800\n9223372036854775805\n");
    EXPECT("SELECT * FROM generate_series(2147483646, 2147483647)", "generate_series\n2147483646\n2147483647\n");
    EXPECT("SELECT * FROM generate_series(-9223372036854775807 - 1, 9223372036854775807, 9223372036854775807)",
           "generate_series\n-9223372036854775808\n-1\n9223372036854775806\n");
    EXPECT("SELECT COUNT(*) FROM generate_series(-9223372036854775807 - 1, 9223372036854775807, 4611686018427387904)",
           "count\n4\n");
    EXPECT("SELECT * FROM generate_series(9223372036854775807, -9223372036854775807 - 1, -9223372036854775807 - 1)",
           "generate_series\n9223372036854775807\n-1\n");
    EXPECT("SELECT * FROM generate_series(5, 5, -9223372036854775807 - 1)", "generate_series\n5\n");
    /* the arguments: expressions, a scalar subquery, widths widened */
    EXPECT("SELECT * FROM generate_series(1 + 1, 2 * 2)", "generate_series\n2\n3\n4\n");
    EXPECT("SELECT * FROM generate_series(CAST(1 AS SMALLINT), CAST(2 AS INTEGER))", "generate_series\n1\n2\n");
    TAKEN("CREATE TABLE t (id INT64 PRIMARY KEY, n INT64)");
    TAKEN("INSERT INTO t VALUES (1, 2), (2, 3), (3, NULL)");
    EXPECT("SELECT * FROM generate_series(1, (SELECT MAX(n) FROM t)) ORDER BY 1", "generate_series\n1\n2\n3\n");
    /* names: the alias names the relation and its column; AS t(g) names them apart */
    EXPECT("SELECT * FROM generate_series(1, 2) AS g", "g\n1\n2\n");
    EXPECT("SELECT g FROM generate_series(1, 2) AS g", "g\n1\n2\n");
    EXPECT("SELECT g.g FROM generate_series(1, 2) AS g", "g\n1\n2\n");
    EXPECT("SELECT * FROM generate_series(1, 2) g", "g\n1\n2\n");
    EXPECT("SELECT * FROM generate_series(1, 2) AS t2(g)", "g\n1\n2\n");
    EXPECT("SELECT t2.g FROM generate_series(1, 2) AS t2(g)", "g\n1\n2\n");
    EXPECT("SELECT generate_series FROM generate_series(1, 2)", "generate_series\n1\n2\n");
    EXPECT("SELECT generate_series.generate_series FROM generate_series(1, 2)", "generate_series\n1\n2\n");
    EXPECT("SELECT * FROM pg_catalog.generate_series(1, 2) AS g", "g\n1\n2\n");
    REFUSED("SELECT * FROM generate_series(1, 2) AS t2(a, b)", IMDB_ERR_INVALID,
            "table \"t2\" has 1 columns available but 2 columns specified");
    REFUSED("SELECT * FROM generate_series(1, 2), generate_series(3, 4)", IMDB_ERR_INVALID,
            "table name \"generate_series\" specified more than once");
    EXPECT("SELECT * FROM generate_series(1, 2) AS a, generate_series(3, 4) AS b ORDER BY 1, 2", "a,b\n1,3\n1,4\n2,3\n2,4\n");
    EXPECT("SELECT * FROM generate_series(1, 3) AS t2(g) JOIN generate_series(2, 4) AS u(g) USING (g) ORDER BY 1", "g\n2\n3\n");
    /* arguments PostgreSQL's integer generate_series does not take, and counts it has no function for */
    REFUSED("SELECT * FROM generate_series(1)", IMDB_ERR_NOTFOUND, "of 1 argument does not exist");
    REFUSED("SELECT * FROM generate_series(1, 2, 3, 4)", IMDB_ERR_NOTFOUND, "of more than 3 arguments does not exist");
    REFUSED("SELECT * FROM generate_series('a', 3)", IMDB_ERR_NOTFOUND, "argument 1 is TEXT");
    REFUSED("SELECT * FROM generate_series(1, TRUE)", IMDB_ERR_NOTFOUND, "argument 2 is BOOL");
    REFUSED("SELECT * FROM generate_series(NULL, NULL)", IMDB_ERR_INVALID, "is not unique");
    done(db);
}

/* ---- every relation form against a twin table of the same integers: joins of every kind under both plans and every
 * access path, cross-checked, in memory and (pass 1) with t and the twin from the lake ---- */
static void subst(char *out, size_t cap, const char *q, const char *g)
{
    size_t o = 0, gl = strlen(g);
    for (const char *p = q; *p && o + 1 < cap;) {
        if (p[0] == '@' && p[1] == 'G') {
            if (o + gl + 1 >= cap) break;
            memcpy(out + o, g, gl);
            o += gl;
            p += 2;
        } else {
            out[o++] = *p++;
        }
    }
    out[o] = 0;
}

static void t_srf_relation(void)
{
    imdb_db *db = open_fresh(test_tmpdir());
    CHECK(db);
    TAKEN("CREATE TABLE t (id INT64 PRIMARY KEY, n INT64, s TEXT)");
    TAKEN("CREATE INDEX t_n ON t (n)");
    TAKEN("CREATE TABLE gs (g INT64 PRIMARY KEY)");
    char sql[512];
    for (int i = 1; i <= 400; i++) {
        snprintf(sql, sizeof sql, "INSERT INTO t VALUES (%d, %d, '%c%d')", i * 2, i % 7 ? i % 50 : -1, 'a' + i % 5, i % 3);
        TAKEN(sql);
        if (i <= 300) {
            snprintf(sql, sizeof sql, "INSERT INTO gs VALUES (%d)", i);
            TAKEN(sql);
        }
    }
    TAKEN("UPDATE t SET n = NULL WHERE id % 11 = 0");
    static const char *const q[] = {
        "SELECT g FROM @G WHERE g % 7 = 3 ORDER BY g",
        "SELECT g, t.id, t.n FROM @G JOIN t ON t.id = g WHERE g < 50 ORDER BY g",
        "SELECT g, t.id FROM @G LEFT JOIN t ON t.n = g ORDER BY g, t.id",
        "SELECT g, t.id FROM @G RIGHT JOIN t ON t.id = g * 3 ORDER BY t.id, g",
        "SELECT g, t.id FROM @G FULL JOIN t ON t.id = g + 500 ORDER BY g, t.id",
        "SELECT g, t.id FROM @G CROSS JOIN t WHERE t.id < 6 AND g < 4 ORDER BY g, t.id",
        "SELECT g, t.s FROM @G, t WHERE t.n = g AND t.s LIKE 'b%' ORDER BY g, t.s",
        "SELECT g, t.id FROM t JOIN @G ON g = t.n AND g > t.id / 20 ORDER BY t.id, g",
        "SELECT COUNT(*), SUM(g), MIN(g), MAX(g), AVG(g) FROM @G",
        "SELECT g % 3 AS k, COUNT(*), SUM(g) FROM @G GROUP BY g % 3 ORDER BY 1",
        "SELECT t.n, COUNT(g) FROM t LEFT JOIN @G ON g = t.id GROUP BY t.n HAVING COUNT(g) > 2 ORDER BY 1",
        "SELECT DISTINCT g / 10 FROM @G ORDER BY 1 DESC LIMIT 5 OFFSET 2",
        "SELECT id, n FROM t WHERE id IN (SELECT g FROM @G WHERE g % 5 = 0) ORDER BY id",
        "SELECT id FROM t WHERE n NOT IN (SELECT g FROM @G WHERE g > 10) ORDER BY id",
        "SELECT id FROM t WHERE EXISTS (SELECT 1 FROM @G WHERE g = t.n) ORDER BY id",
        "SELECT id, (SELECT MAX(g) FROM @G WHERE g < t.id) AS m FROM t WHERE id < 30 ORDER BY id",
        "SELECT g FROM @G EXCEPT SELECT id FROM t ORDER BY 1 LIMIT 6",
        "SELECT g FROM @G INTERSECT SELECT n FROM t ORDER BY 1",
        "SELECT g FROM @G WHERE g > 295 UNION ALL SELECT id FROM t WHERE id < 5 ORDER BY 1",
        "WITH w AS (SELECT g FROM @G WHERE g % 2 = 0) SELECT COUNT(*) FROM w JOIN t ON t.id = w.g",
        "SELECT x.g FROM (SELECT g FROM @G WHERE g > 290) AS x ORDER BY x.g DESC",
        "SELECT g, t.id, u.id FROM @G JOIN t ON t.id = g JOIN t AS u ON u.n = g WHERE g < 12 ORDER BY 1, 2, 3",
        "SELECT g, SUM(g) OVER (ORDER BY g ROWS BETWEEN 1 PRECEDING AND CURRENT ROW) FROM @G WHERE g <= 6 ORDER BY g",
        "SELECT g FROM @G JOIN (SELECT id AS g FROM t) AS tt USING (g) ORDER BY 1",
    };
    static const char *const paths[] = {"auto", "scan", "store", "ordered"};
    char a[640], b[640];
    TAKEN("SET cross_check = on");
    for (int pass = 0; pass < 2; pass++) {
        for (int plan = 0; plan < 2; plan++)
            for (size_t p = 0; p < sizeof paths / sizeof *paths; p++) {
                snprintf(sql, sizeof sql, "SET access_path = %s", paths[p]);
                TAKEN(sql);
                TAKEN(plan ? "SET join_plan = index" : "SET join_plan = hash");
                for (size_t i = 0; i < sizeof q / sizeof *q; i++) {
                    subst(a, sizeof a, q[i], "generate_series(1, 300) AS g");
                    subst(b, sizeof b, q[i], "gs AS g");
                    csv_to(a, g_out, sizeof g_out);
                    csv_to(b, g_out2, sizeof g_out2);
                    if (strcmp(g_out, g_out2) || !strncmp(g_out, "ERR", 3)) {
                        char m[2000];
                        snprintf(m, sizeof m, "pass %d plan %d path %s: %s\n      series: %.300s\n      twin:   %.300s", pass,
                                 plan, paths[p], a, g_out, g_out2);
                        test_fail(__FILE__, __LINE__, m);
                    }
                }
            }
        if (!pass) TAKEN("CHECKPOINT");
    }
    TAKEN("SET access_path = auto");
    TAKEN("SET join_plan = auto");
    /* PostgreSQL's answers over its own three rows (SERP.md) */
    TAKEN("CREATE TABLE p (id INT64 PRIMARY KEY, n INT64)");
    TAKEN("INSERT INTO p VALUES (1, 2), (2, 3), (3, NULL)");
    EXPECT("SELECT g, p.id FROM generate_series(1, 4) AS g LEFT JOIN p ON p.id = g ORDER BY 1", "g,id\n1,1\n2,2\n3,3\n4,\n");
    EXPECT("SELECT g, p.id FROM generate_series(1, 2) AS g FULL JOIN p ON p.id = g ORDER BY 1, 2", "g,id\n1,1\n2,2\n,3\n");
    EXPECT("SELECT g, p.id FROM generate_series(2, 5) AS g RIGHT JOIN p ON p.id = g ORDER BY 2", "g,id\n,1\n2,2\n3,3\n");
    EXPECT("SELECT g % 2 AS k, COUNT(*), SUM(g) FROM generate_series(1, 10) AS g GROUP BY g % 2 ORDER BY 1",
           "k,count,sum_g\n0,5,30\n1,5,25\n");
    EXPECT("SELECT * FROM generate_series(1, 3) UNION SELECT id FROM p ORDER BY 1", "generate_series\n1\n2\n3\n");
    EXPECT("SELECT * FROM generate_series(1, 5) INTERSECT SELECT id FROM p ORDER BY 1", "generate_series\n1\n2\n3\n");
    EXPECT("SELECT * FROM generate_series(1, 5) EXCEPT SELECT id FROM p ORDER BY 1", "generate_series\n4\n5\n");
    EXPECT("WITH s AS (SELECT * FROM generate_series(1, 3) AS g) SELECT SUM(g) FROM s", "sum_g\n6\n");
    EXPECT("SELECT * FROM p WHERE id IN (SELECT * FROM generate_series(2, 3)) ORDER BY 1", "id,n\n2,3\n3,\n");
    EXPECT("SELECT p.id, (SELECT COUNT(*) FROM generate_series(1, 3) AS g WHERE g <= p.n) AS c FROM p ORDER BY 1",
           "id,c\n1,2\n2,3\n3,0\n");
    /* EXPLAIN names it (EXPLAIN runs a FROM's row sets, as every derived table's: its rows are what the rest is planned over) */
    csv_to("EXPLAIN SELECT * FROM generate_series(1, 3) AS g JOIN p ON p.id = g", g_out, sizeof g_out);
    if (!strstr(g_out, "g (generate_series) 3 rows")) test_fail(__FILE__, __LINE__, g_out);
    done(db);
}

/* ---- writes: pgbench -i -I G's INSERT ... SELECT, RETURNING, a transaction; UPDATE ... FROM and DELETE ... USING
 * refused by name (a later piece) ---- */
static void t_srf_writes(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = open_fresh(dir);
    CHECK(db);
    TAKEN("CREATE TABLE pgbench_accounts (aid INTEGER PRIMARY KEY, bid INTEGER, abalance INTEGER, filler TEXT)");
    EXPECT("insert into pgbench_accounts(aid,bid,abalance,filler) select aid, (aid - 1) / 100000 + 1, 0, '' from "
           "generate_series(1, 100000) as aid",
           "INSERT 100000");
    EXPECT("SELECT COUNT(*), MIN(aid), MAX(aid), MIN(bid), MAX(bid), SUM(abalance) FROM pgbench_accounts",
           "count,min_aid,max_aid,min_bid,max_bid,sum_abalance\n100000,1,100000,1,1,0\n");
    TAKEN("CREATE TABLE t (id INT64 PRIMARY KEY, n INT64)");
    EXPECT("INSERT INTO t SELECT g, g * 10 FROM generate_series(1, 3) AS g RETURNING id, n", "id,n\n1,10\n2,20\n3,30\n");
    TAKEN("BEGIN");
    TAKEN("INSERT INTO t SELECT g, 0 FROM generate_series(10, 14) AS g");
    EXPECT("SELECT COUNT(*) FROM t", "count\n8\n");
    TAKEN("ROLLBACK");
    EXPECT("SELECT COUNT(*) FROM t", "count\n3\n");
    EXPECT("UPDATE t SET n = n + 1 WHERE id IN (SELECT g FROM generate_series(1, 2) AS g)", "UPDATE 2");
    EXPECT("DELETE FROM t WHERE id IN (SELECT g FROM generate_series(3, 3) AS g)", "DELETE 1");
    EXPECT("SELECT * FROM t ORDER BY id", "id,n\n1,11\n2,21\n");
    REFUSED("UPDATE t SET n = 0 FROM generate_series(1, 2) AS g WHERE t.id = g", IMDB_ERR_UNSUPPORTED,
            "UPDATE ... FROM generate_series(...): a later piece");
    REFUSED("DELETE FROM t USING generate_series(1, 2) AS g WHERE t.id = g", IMDB_ERR_UNSUPPORTED,
            "DELETE ... USING generate_series(...): a later piece");
    REFUSED("DELETE FROM t USING p, generate_series(1, 2) AS g WHERE t.id = g", IMDB_ERR_UNSUPPORTED,
            "DELETE ... USING generate_series(...): a later piece");
    /* the rows are the log's: a full replay reads them back */
    done(db);
    db = open_at(dir, true);
    CHECK(db);
    EXPECT("SELECT COUNT(*), SUM(aid) FROM pgbench_accounts", "count,sum_aid\n100000,5000050000\n");
    EXPECT("SELECT * FROM t ORDER BY id", "id,n\n1,11\n2,21\n");
    done(db);
}

/* ---- G3: no stored text holds one (a view's, a CHECK's, a generated column's, a DEFAULT), nor any expression (a SELECT
 * list's set-returning call, a condition); its arguments read no column (LATERAL is a later piece); nothing committed ---- */
static void t_srf_refused(void)
{
    imdb_db *db = open_fresh(test_tmpdir());
    CHECK(db);
    TAKEN("CREATE TABLE t (id INT64 PRIMARY KEY, n INT64)");
    TAKEN("INSERT INTO t VALUES (1, 2), (2, 3), (3, NULL)");
    REFUSED("CREATE VIEW v AS SELECT g FROM generate_series(1, 3) AS g", IMDB_ERR_UNSUPPORTED,
            "a view's query holds no generate_series(...) in FROM");
    REFUSED("CREATE VIEW v AS SELECT x.g FROM (SELECT g FROM generate_series(1, 3) AS g) AS x", IMDB_ERR_UNSUPPORTED,
            "a view's query holds no generate_series(...) in FROM");
    REFUSED("CREATE VIEW v AS SELECT id FROM t WHERE id IN (SELECT g FROM generate_series(1, 3) AS g)", IMDB_ERR_UNSUPPORTED,
            "a view's query holds no generate_series(...) in FROM");
    REFUSED("CREATE VIEW v AS WITH w AS (SELECT g FROM generate_series(1, 3) AS g) SELECT g FROM w", IMDB_ERR_UNSUPPORTED,
            "a view's query holds no generate_series(...) in FROM");
    REFUSED("CREATE VIEW v AS SELECT id FROM t WHERE EXISTS (SELECT 1 FROM generate_series(1, 3) AS g WHERE g = 2)",
            IMDB_ERR_UNSUPPORTED, "a view's query holds no generate_series(...) in FROM");
    REFUSED("CREATE VIEW v AS SELECT id FROM t UNION SELECT g FROM generate_series(1, 3) AS g", IMDB_ERR_UNSUPPORTED,
            "a view's query holds no generate_series(...) in FROM");
    REFUSED("CREATE TABLE c0 (a INT64 PRIMARY KEY CHECK (a IN (SELECT g FROM generate_series(1, 2) AS g)))", IMDB_ERR_UNSUPPORTED,
            "holds no generate_series(...) in FROM");
    REFUSED("ALTER TABLE t ADD CONSTRAINT ck0 CHECK (EXISTS (SELECT 1 FROM generate_series(1, 2) AS g WHERE g = n))",
            IMDB_ERR_UNSUPPORTED, "holds no generate_series(...) in FROM"); /* its WHERE reads the row: still the series first */
    REFUSED("ALTER TABLE t ADD CONSTRAINT ck1 CHECK (EXISTS (SELECT 1 FROM generate_series(1, 2) AS g WHERE g = 1))",
            IMDB_ERR_UNSUPPORTED, "holds no generate_series(...) in FROM");
    REFUSED("CREATE TABLE c4 (a INT64 PRIMARY KEY, b INT64 GENERATED ALWAYS AS ((SELECT MAX(g) FROM generate_series(1, 2) AS g)) "
            "STORED)", IMDB_ERR_UNSUPPORTED, "holds no generate_series(...) in FROM");
    REFUSED("CREATE TABLE c1 (a INT64 PRIMARY KEY CHECK (a < generate_series(1, 2)))", IMDB_ERR_UNSUPPORTED,
            "set-returning function generate_series stands in FROM alone");
    REFUSED("ALTER TABLE t ADD CONSTRAINT ck CHECK (n < generate_series(1, 2))", IMDB_ERR_UNSUPPORTED,
            "set-returning function generate_series stands in FROM alone");
    REFUSED("CREATE TABLE c2 (a INT64 PRIMARY KEY, b INT64 GENERATED ALWAYS AS (generate_series(1, a)) STORED)",
            IMDB_ERR_UNSUPPORTED, "set-returning function generate_series stands in FROM alone");
    REFUSED("CREATE TABLE c3 (a INT64 PRIMARY KEY, b INT64 DEFAULT generate_series(1, 2))", IMDB_ERR_UNSUPPORTED,
            "not in a DEFAULT");
    REFUSED("ALTER TABLE t ADD COLUMN b INT64 DEFAULT generate_series(1, 2)", IMDB_ERR_UNSUPPORTED, "not in a DEFAULT");
    REFUSED("ALTER TABLE t ALTER COLUMN n SET DEFAULT generate_series(1, 2)", IMDB_ERR_UNSUPPORTED, "not in a DEFAULT");
    REFUSED("SELECT generate_series(1, 3)", IMDB_ERR_UNSUPPORTED, "stands in FROM alone");
    REFUSED("SELECT id FROM t WHERE id IN (SELECT generate_series(1, 3))", IMDB_ERR_UNSUPPORTED, "stands in FROM alone");
    REFUSED("SELECT id FROM t WHERE id = generate_series(1, 3)", IMDB_ERR_UNSUPPORTED, "stands in FROM alone");
    REFUSED("SELECT t.id, g FROM t, generate_series(1, t.n) AS g", IMDB_ERR_UNSUPPORTED,
            "generate_series's arguments read no column (t.n)");
    REFUSED("SELECT t.id, g FROM t LEFT JOIN generate_series(1, n) AS g ON TRUE", IMDB_ERR_UNSUPPORTED,
            "generate_series's arguments read no column (n)");
    REFUSED("SELECT * FROM t WHERE EXISTS (SELECT 1 FROM generate_series(1, t.n) AS g WHERE g = 3)", IMDB_ERR_UNSUPPORTED,
            "LATERAL");
    REFUSED("SELECT t.id, g FROM t, LATERAL generate_series(1, t.n) AS g", IMDB_ERR_UNSUPPORTED, "LATERAL is a later piece");
    REFUSED("SELECT * FROM generate_series(1, (SELECT COUNT(*) FROM t) + MAX(1))", IMDB_ERR_INVALID, "needs FROM");
    done(db);
}

/* ---- the limits: IMDB_MAX_SERIES_ROWS and the workspace before any row, the row limit counting each row made, a
 * timeout and a cancel inside a long series; a describe and a bind-only pass make no row ---- */
static void t_srf_limits(void)
{
    imdb_db *db = open_fresh(test_tmpdir());
    CHECK(db);
    char want[160];
    snprintf(want, sizeof want, "the most one makes");
    REFUSED("SELECT COUNT(*) FROM generate_series(1, 300000000)", IMDB_ERR_LIMIT, want);
    REFUSED("SELECT COUNT(*) FROM generate_series(-9223372036854775807 - 1, 9223372036854775807)", IMDB_ERR_LIMIT,
            "generate_series of 18446744073709551615 rows"); /* 2^64 rows: held at the count's top */
    REFUSED("SELECT COUNT(*) FROM generate_series(9223372036854775807, -9223372036854775807 - 1, -1)", IMDB_ERR_LIMIT, want);
    TAKEN("SET statement_memory = 1048576");
    REFUSED("SELECT COUNT(*) FROM generate_series(1, 30000)", IMDB_ERR_LIMIT, "past the statement's workspace");
    EXPECT("SELECT COUNT(*) FROM generate_series(1, 10000)", "count\n10000\n");
    TAKEN("SET statement_memory = 0");
    /* the row limit: each row made is tested, whether or not a condition keeps it, then each the path reads */
    TAKEN("SET statement_row_limit = 1000");
    REFUSED("SELECT * FROM generate_series(1, 1001) AS g WHERE g < 0", IMDB_ERR_LIMIT, "statement row limit");
    EXPECT("SELECT * FROM generate_series(1, 1000) AS g WHERE g < 0", "g\n");
    EXPECT("SELECT COUNT(*) FROM generate_series(1, 400)", "count\n400\n");
    REFUSED("SELECT COUNT(*) FROM generate_series(1, 600)", IMDB_ERR_LIMIT, "statement row limit");
    TAKEN("SET statement_row_limit = 0");
    /* a timeout and a cancel stop it inside the series (its rows a check's cadence) */
    TAKEN("SET statement_timeout = 1");
    REFUSED("SELECT COUNT(*) FROM generate_series(1, 2000000) AS g WHERE g < 0", IMDB_ERR_CANCELLED, "");
    TAKEN("SET statement_timeout = 0");
    imdb_session_cancel_held(&g_s, true);
    REFUSED("SELECT COUNT(*) FROM generate_series(1, 1000000) AS g WHERE g < 0", IMDB_ERR_CANCELLED, "");
    imdb_session_cancel_held(&g_s, false);
    EXPECT("SELECT COUNT(*) FROM generate_series(1, 1000000) AS g WHERE g < 0", "count\n0\n");
    /* prepared: declared, undeclared beside an integer, two undeclared (PostgreSQL's 42725 at its PREPARE: imagedb's describe) */
    TAKEN("PREPARE p1 (INT64, INT64) AS SELECT * FROM generate_series($1, $2) AS g");
    EXPECT("EXECUTE p1 (1, 3)", "g\n1\n2\n3\n");
    TAKEN("PREPARE p2 AS SELECT * FROM generate_series(1, $1) AS g");
    EXPECT("EXECUTE p2 (2)", "g\n1\n2\n");
    TAKEN("PREPARE p3 AS SELECT * FROM generate_series($1, $2, $3)");
    EXPECT("EXECUTE p3 (1, 7, 3)", "generate_series\n1\n4\n7\n");
    imdb_result d;
    imdb_param_desc pd[IMDB_MAX_PARAMS];
    uint16_t np = 0;
    imdb_err_clear(&g_e);
    imdb_result_init(&d);
    CHECK(imdb_describe(&g_s, "p2", &d, pd, &np, &g_e) == 0);
    SOFT(d.ncols == 1 && d.ctype[0] == IMDB_T_INT64 && !strcmp(d.names[0], "g") && d.nrows == 0);
    SOFT(np == 1 && pd[0].type == IMDB_T_INT64);
    imdb_result_free(&d);
    imdb_result_init(&d);
    CHECK(imdb_describe(&g_s, "p1", &d, pd, &np, &g_e) == 0);
    SOFT(d.ncols == 1 && d.ctype[0] == IMDB_T_INT64 && d.nrows == 0 && np == 2 && pd[0].type == IMDB_T_INT64);
    imdb_result_free(&d);
    imdb_result_init(&d);
    SOFT(imdb_describe(&g_s, "p3", &d, pd, &np, &g_e) != 0 && strstr(g_e.msg, "is not unique"));
    imdb_result_free(&d);
    /* a describe makes no row: one of 2^28 + 1 rows describes, as it would be refused only when run */
    TAKEN("PREPARE p4 AS SELECT * FROM generate_series(0, 268435456) AS g");
    imdb_result_init(&d);
    imdb_err_clear(&g_e);
    SOFT(imdb_describe(&g_s, "p4", &d, pd, &np, &g_e) == 0 && d.ncols == 1 && d.nrows == 0);
    imdb_result_free(&d);
    REFUSED("EXECUTE p4", IMDB_ERR_LIMIT, want);
    done(db);
}

/* ---- EXPLAIN runs a FROM's series as it runs every derived table (its rows are what the rest is planned over): under
 * the row limit and a cancel, as the statement would be; it names it ---- */
static void t_srf_explain(void)
{
    imdb_db *db = open_fresh(test_tmpdir());
    CHECK(db);
    TAKEN("CREATE TABLE p (id INT64 PRIMARY KEY, n INT64)");
    TAKEN("INSERT INTO p VALUES (1, 2), (2, 3), (3, NULL)");
    csv_to("EXPLAIN SELECT * FROM generate_series(1, 3) AS g JOIN p ON p.id = g", g_out, sizeof g_out);
    if (!strstr(g_out, "g (generate_series) 3 rows")) test_fail(__FILE__, __LINE__, g_out);
    csv_to("EXPLAIN SELECT COUNT(*) FROM generate_series(1, 5) AS g WHERE g > 2", g_out, sizeof g_out);
    if (!strstr(g_out, "g (generate_series) 5 rows") || !strstr(g_out, "nested")) test_fail(__FILE__, __LINE__, g_out);
    TAKEN("SET statement_row_limit = 1000");
    REFUSED("EXPLAIN SELECT * FROM generate_series(1, 1001) AS g WHERE g < 0", IMDB_ERR_LIMIT, "statement row limit");
    csv_to("EXPLAIN SELECT * FROM generate_series(1, 1000) AS g WHERE g < 0", g_out, sizeof g_out);
    if (!strstr(g_out, "g (generate_series) 1000 rows")) test_fail(__FILE__, __LINE__, g_out);
    TAKEN("SET statement_row_limit = 0");
    REFUSED("EXPLAIN SELECT * FROM generate_series(1, 300000000) AS g", IMDB_ERR_LIMIT, "the most one makes");
    imdb_session_cancel_held(&g_s, true);
    REFUSED("EXPLAIN SELECT COUNT(*) FROM generate_series(1, 1000000) AS g", IMDB_ERR_CANCELLED, "");
    imdb_session_cancel_held(&g_s, false);
    TAKEN("SET statement_timeout = 1");
    REFUSED("EXPLAIN SELECT COUNT(*) FROM generate_series(1, 2000000) AS g", IMDB_ERR_CANCELLED, "");
    TAKEN("SET statement_timeout = 0");
    done(db);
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

/* ---- format 1: a column named generate_series, read bare and qualified, in a CHECK, an index and a view, through a
 * reopen, a full replay (the view re-bound, the CHECK compiled again), VERIFY and the auditor: the word alone is a name,
 * only generate_series( is the function ---- */
static void t_srf_format1_column(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = open_fresh(dir);
    CHECK(db);
    TAKEN("CREATE TABLE tg (id INT64 PRIMARY KEY, generate_series INT64 CHECK (generate_series >= 0))");
    TAKEN("CREATE INDEX tg_gs ON tg (generate_series)");
    TAKEN("INSERT INTO tg VALUES (1, 10), (2, 20), (3, 0)");
    TAKEN("CREATE VIEW vg AS SELECT id, generate_series FROM tg WHERE generate_series > 5");
    TAKEN("CREATE VIEW vg2 AS SELECT tg.generate_series + 1 AS n FROM tg");
    REFUSED("INSERT INTO tg VALUES (4, -1)", IMDB_ERR_CONSTRAINT, "");
    /* a table named lateral, first in FROM, as format 1 takes it (the 22:4x review: the bare word was refused) */
    TAKEN("CREATE TABLE lateral (a INT64 PRIMARY KEY, generate_series INT64)");
    TAKEN("INSERT INTO lateral VALUES (1, 5), (2, 6)");
    TAKEN("CREATE VIEW vl AS SELECT a FROM lateral WHERE a > 1");
    TAKEN("CREATE VIEW vl2 AS SELECT l.generate_series FROM lateral AS l");
    REFUSED("SELECT * FROM lateral (SELECT 1 AS a) AS x", IMDB_ERR_UNSUPPORTED, "LATERAL is a later piece");
    REFUSED("SELECT * FROM lateral generate_series(1, 2) AS g", IMDB_ERR_UNSUPPORTED, "LATERAL is a later piece");
    REFUSED("SELECT * FROM lateral pg_catalog.generate_series(1, 2) AS g", IMDB_ERR_UNSUPPORTED, "LATERAL is a later piece");
    static const char *const q[][2] = {
        {"SELECT a FROM lateral ORDER BY a", "a\n1\n2\n"},
        {"SELECT * FROM vl", "a\n2\n"},
        {"SELECT generate_series FROM vl2 ORDER BY 1", "generate_series\n5\n6\n"},
        {"SELECT lateral.a FROM lateral, tg WHERE lateral.a = tg.id ORDER BY 1", "a\n1\n2\n"},
        {"SELECT generate_series FROM tg ORDER BY id", "generate_series\n10\n20\n0\n"},
        {"SELECT * FROM vg ORDER BY id", "id,generate_series\n1,10\n2,20\n"},
        {"SELECT n FROM vg2 ORDER BY n", "n\n1\n11\n21\n"},
        {"SELECT tg.id, g FROM tg JOIN generate_series(0, 15, 5) AS g ON tg.generate_series = g ORDER BY 1",
         "id,g\n1,10\n3,0\n"},
        {"SELECT generate_series FROM generate_series(1, 3)", "generate_series\n1\n2\n3\n"},
    };
    for (int round = 0; round < 3; round++) {
        for (size_t i = 0; i < sizeof q / sizeof *q; i++) EXPECT(q[i][0], q[i][1]);
        SOFT(verify_db(db) == 0);
        if (round == 1) TAKEN("CHECKPOINT");
        done(db);
        SOFT(audit_ok(dir));
        db = open_at(dir, round == 0); /* round 0: a full replay, then reopens from the snapshot */
        CHECK(db);
    }
    EXPECT("UPDATE tg SET generate_series = generate_series + 1 WHERE id = 3", "UPDATE 1");
    EXPECT("SELECT * FROM vg ORDER BY id", "id,generate_series\n1,10\n2,20\n");
    done(db);
    SOFT(audit_ok(dir));
}


/* genser's gap: an enforced role (N1e) reading a series. A series reads no table, so a role with no grant reads it; a
 * series beside a table the role holds no grant on is refused by that table's privilege, nothing read */
static void t_srf_role(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = open_fresh(dir);
    CHECK(db);
    if (!db) return;
    TAKEN("CREATE TABLE t (id INT64 PRIMARY KEY, n INT64)");
    TAKEN("INSERT INTO t VALUES (1, 2)");
    TAKEN("CREATE ROLE r");
    imdb_session sr;
    imdb_session_init(&sr, db);
    sr.enforce = true;
    imdb_role *r = imdb_role_by_name(db, "r");
    CHECK(r);
    if (r) sr.role = r->id;
    static const char *const q[][2] = { /* the role's answer, rendered (an error: "ERR code message") */
        {"SELECT COUNT(*) AS n, MAX(g) AS m FROM generate_series(1, 4) AS g", "n,m\n4,4\n"},
        {"SELECT t.id, g FROM t JOIN generate_series(1, 3) AS g ON g = t.n", "ERR -"}, /* t's privilege: refused */
    };
    for (size_t i = 0; i < sizeof q / sizeof *q; i++) {
        imdb_result res;
        imdb_err e = {0};
        char got[600];
        int rc = imdb_exec_one(&sr, q[i][0], strlen(q[i][0]), NULL, 0, &res, &e);
        if (rc) {
            snprintf(got, sizeof got, "ERR %d %s", rc, e.msg);
        } else {
            imdb_buf b;
            imdb_buf_init(&b);
            if (res.has_rows) imdb_result_render(&res, true, &b);
            else imdb_buf_put_str(&b, res.status);
            snprintf(got, sizeof got, "%.*s", (int)b.len, (const char *)b.p);
            imdb_buf_free(&b);
            imdb_result_free(&res);
        }
        bool ok = !strncmp(q[i][1], "ERR ", 4) ? rc == IMDB_ERR_PRIVILEGE : !strcmp(got, q[i][1]);
        if (!ok) {
            char m[1400];
            snprintf(m, sizeof m, "role r: %s\n      want: %s\n      got:  %s", q[i][0], q[i][1], got);
            test_fail(__FILE__, __LINE__, m);
        }
    }
    imdb_session_close(&sr);
    done(db);
}

/* genser's gap: a series through PREPARE, its describe and its runs (the engine's side of Parse, Describe and Bind):
 * declared BIGINT parameters type both arguments and the column INT64; each run its own bounds */
static void t_srf_prepared(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = open_fresh(dir);
    CHECK(db);
    if (!db) return;
    TAKEN("PREPARE ps (BIGINT, BIGINT) AS SELECT g FROM generate_series($1, $2) AS g");
    imdb_param_desc pd[IMDB_MAX_PARAMS];
    uint16_t np = 0;
    imdb_result dr;
    imdb_err e = {0};
    int rc = imdb_describe(&g_s, "ps", &dr, pd, &np, &e);
    CHECK(rc == 0 && np == 2 && pd[0].type == IMDB_T_INT64 && pd[1].type == IMDB_T_INT64 && dr.ncols == 1 &&
          dr.ctype[0] == IMDB_T_INT64);
    if (!rc) imdb_result_free(&dr);
    for (int k = 0; k < 2; k++) {
        imdb_value pv[2] = {{.type = IMDB_T_INT64, .i = k ? 5 : 1}, {.type = IMDB_T_INT64, .i = k ? 7 : 3}};
        imdb_result r;
        rc = imdb_execute(&g_s, "ps", pv, 2, &r, &e);
        CHECK(rc == 0 && r.nrows == 3 && r.cells[0].v.i == (k ? 5 : 1) && r.cells[2].v.i == (k ? 7 : 3));
        if (!rc) imdb_result_free(&r);
    }
    done(db);
}


const test_case srf_tests[] = {
    {"srf_role", t_srf_role}, /* chain12 gap test */
    {"srf_prepared", t_srf_prepared}, /* chain12 gap test */
    {"srf_values", t_srf_values},
    {"srf_relation", t_srf_relation},
    {"srf_writes", t_srf_writes},
    {"srf_refused", t_srf_refused},
    {"srf_limits", t_srf_limits},
    {"srf_explain", t_srf_explain},
    {"srf_format1_column", t_srf_format1_column},
};
const size_t srf_ntests = sizeof srf_tests / sizeof *srf_tests;
