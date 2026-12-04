/* N2a: imdb_describe, a prepared statement's columns without running it (the PostgreSQL front end's Describe;
 * .work/scratch/fe/describe-plan.md). The differential: for each statement of a corpus, the COLUMNS frame conv.c makes of
 * the describe's result is the one it makes of the executed result, byte for byte (what a client's RowDescription must
 * match: names, types, scales, widths, ENUM labels, a top-level SUM's width); and the describe reads nothing: no row
 * tested, no segment image loaded (the lake's rows alone, a cache of none), the view token unchanged. */
#include <stdlib.h>
#include <time.h>

#include "../../server/conv.h"
#include "../../src/db_internal.h"
#include "../../src/role.h"
#include "../../src/sql.h"
#include "../../src/sql_internal.h"
#include "thelp.h"

static imdb_session g_s;

static int run_d(const char *sql)
{
    imdb_result r;
    imdb_err_clear(&g_e);
    int rc = imdb_exec_one(&g_s, sql, strlen(sql), NULL, 0, &r, &g_e);
    if (!rc) imdb_result_free(&r);
    return rc;
}

/* a result's COLUMNS frame as the server sends it (none for a result without rows) */
static bool columns_bytes(const imdb_result *r, imdbw_buf *b, imdb_err *e)
{
    imdbw_buf_reset(b);
    if (!r->has_rows || !r->ncols) return true;
    imdbw_msg cols;
    memset(&cols, 0, sizeof cols);
    bool ok = imdbw_columns_of(r, &cols, e) == 0;
    if (ok) imdbw_msg_put(b, &cols, NULL);
    imdbw_msg_free(&cols);
    return ok && !b->err;
}

static imdb_db *d_setup(uint64_t seg_cache)
{
    const char *dir = test_tmpdir();
    imdb_err e = {0};
    if (imdb_init(dir, false, NULL, &e)) return NULL;
    imdb_open_opts o = {.sync = 0, .seg_cache_bytes = seg_cache};
    imdb_db *db = NULL;
    if (imdb_open(dir, &o, &db, &e)) return NULL;
    imdb_session_init(&g_s, db);
    static const char *const ddl[] = {
        "CREATE TYPE mood AS ENUM ('sad', 'ok', 'happy')",
        "CREATE TABLE t (id INT64 PRIMARY KEY, g SMALLINT, n INTEGER, s VARCHAR(8), d DECIMAL(10,2), w DECIMAL(38,6), "
        "f FLOAT64, b BOOL, ts TIMESTAMPTZ, tl TIMESTAMP, dt DATE, tm TIME, m mood, u UUID, bb BYTEA, iv INTERVAL)",
        "CREATE TABLE u (id INT64 PRIMARY KEY, tid INT64, x TEXT)",
        "CREATE VIEW v (id, s, d) AS SELECT id, s, d FROM t WHERE g > 0",
        "INSERT INTO t VALUES (1, 1, 10, 'one', 1.50, 123456789012345678901234567890.123456, 1.5, TRUE, "
        "TIMESTAMPTZ '2026-11-24 10:00:00+00', TIMESTAMP '2026-11-24 10:00:00', DATE '2026-11-24', TIME '10:00:00', "
        "'ok', UUID '00000000-0000-0000-0000-000000000001', '\\x00ff', INTERVAL '1 day')",
        "INSERT INTO t (id, g, s) VALUES (2, 2, 'two'), (3, -1, NULL)",
        "INSERT INTO u VALUES (1, 1, 'a'), (2, 1, 'b'), (3, 3, NULL)",
        "CHECKPOINT",
    };
    for (size_t i = 0; i < sizeof ddl / sizeof *ddl; i++)
        if (run_d(ddl[i])) {
            fprintf(stderr, "d_setup: %s -> %s\n", ddl[i], g_e.msg);
            imdb_session_close(&g_s);
            imdb_close(db);
            return NULL;
        }
    return db;
}

/* SELECTs without parameters, each kind of column a result can hold and each shape that types one */
static const char *const k_corpus[] = {
    "SELECT * FROM t",
    "SELECT id, s, d, w FROM t WHERE g > 1 ORDER BY id",
    "SELECT SUM(id), SUM(d), SUM(w), COUNT(*), AVG(d), MIN(s), MAX(m), MIN(ts), MAX(iv) FROM t",
    "SELECT g, SUM(w), COUNT(DISTINCT s) FROM t GROUP BY g",
    "SELECT t.id, u.tid, u.x FROM t JOIN u ON t.id = u.tid",
    "SELECT t.id, u.x FROM t LEFT JOIN u ON t.id = u.tid",
    "SELECT * FROM v",
    "SELECT id + 1 AS x, s || 'a' AS y, CAST(d AS TEXT) AS z, d * 2 AS dd, f / 3 AS ff FROM t",
    "SELECT (SELECT MAX(id) FROM u) AS mx, EXISTS (SELECT 1 FROM u WHERE u.tid = t.id) AS e FROM t",
    "SELECT id, ROW_NUMBER() OVER (ORDER BY id) AS r, SUM(d) OVER (ORDER BY id) AS rs FROM t",
    "SELECT id FROM t UNION SELECT tid FROM u",
    "WITH x AS (SELECT id, s FROM t) SELECT * FROM x",
    "SELECT id, SUM(g) OVER (ORDER BY id) AS w FROM t",
    "SELECT id, SUM(g) OVER (ORDER BY id) AS w FROM t UNION ALL SELECT id, g FROM t",
    "SELECT 1 AS a, 'a' AS b, 1.5 AS c, NULL AS d, TRUE AS e",
    "SELECT m, COUNT(*) FROM t GROUP BY m",
    "SELECT CASE WHEN b THEN 1 ELSE 2 END AS c, COALESCE(s, 'none') AS s2 FROM t",
    "SELECT table_name, ordinal_position FROM information_schema.columns WHERE table_name = 't'",
    "SELECT ts AT TIME ZONE 'UTC' AS l, dt + 1 AS dn, tl - INTERVAL '1 hour' AS tm1 FROM t",
    "SELECT id FROM t AS OF 3",
    "SELECT x.id FROM (SELECT id FROM t WHERE id > 1) AS x",
    "SELECT * FROM pg_catalog.pg_constraint", /* chain13: P3's catalogs, described as they run (the 09:5x review) */
    "SELECT * FROM pg_catalog.pg_index",
    "SELECT c.conname, i.indisunique FROM pg_catalog.pg_constraint AS c JOIN pg_catalog.pg_index AS i ON i.indexrelid = c.conindid",
    /* D42 #6 (arrays slice A): pg_class's appended columns, pg_am, pg_settings, &, TRIM's forms, pg_get_indexdef (named by
     * PostgreSQL's rule unaliased) */
    "SELECT * FROM pg_catalog.pg_class",
    "SELECT * FROM pg_catalog.pg_am",
    "SELECT * FROM pg_catalog.pg_settings",
    "SELECT 3 & 1 AS a, g & 1 AS b, id & n AS c FROM t",
    "SELECT trim(both 'o' from s) AS r, ltrim(s, 'o') AS l, trim(leading from s) AS f FROM t",
    "SELECT pg_get_indexdef(c.oid) AS d, pg_get_indexdef(c.oid, 1, false) FROM pg_catalog.pg_class AS c WHERE c.relkind = 'i'",
    /* D42 #6 (catalog arrays, stage 1): subscripts (an int2vector's and a smallint[]'s elements), SELECT * leaving the arrays out */
    "SELECT x.indkey[0], x.indoption[1] AS o FROM pg_catalog.pg_index AS x",
    "SELECT conname, conkey[1] AS k1, confkey[1] FROM pg_catalog.pg_constraint",
    "SELECT * FROM (SELECT conname, conkey FROM pg_catalog.pg_constraint) AS s",
    /* psql4 (psql 14's \d): its lookup as sent, the catalog functions (named by PostgreSQL's rule unaliased), x::regclass::text,
     * pg_collation and an empty catalog */
    "SELECT c.oid, n.nspname, c.relname FROM pg_catalog.pg_class c LEFT JOIN pg_catalog.pg_namespace n ON n.oid = "
    "c.relnamespace WHERE c.relname OPERATOR(pg_catalog.~) '^(t)$' COLLATE pg_catalog.default AND "
    "pg_catalog.pg_table_is_visible(c.oid) ORDER BY 2, 3",
    "SELECT format_type(a.atttypid, a.atttypmod), a.atttypid::regtype::text AS t FROM pg_catalog.pg_attribute AS a WHERE "
    "a.attrelid = '16384'",
    "SELECT pg_get_constraintdef(oid, true), conrelid::regclass::text AS r, pg_relation_is_publishable(conrelid) AS p FROM "
    "pg_catalog.pg_constraint",
    "SELECT * FROM pg_catalog.pg_collation",
    "SELECT * FROM pg_catalog.pg_trigger",
};

static bool describe_matches(const char *sql, char *why, size_t n)
{
    imdb_err e = {0}, de = {0}; /* de: the DEALLOCATE's, after the label (a declaration there is no C11) */
    imdb_result d, r;
    imdb_result_init(&d);
    imdb_result_init(&r);
    imdbw_buf bd, br;
    imdbw_buf_init(&bd);
    imdbw_buf_init(&br);
    bool ok = false;
    imdb_mem_report m0, m1;
    uint8_t t0[32], t1[32];
    if (imdb_prepare(&g_s, "q", sql, strlen(sql), &e)) {
        snprintf(why, n, "prepare: %s", e.msg);
        goto out;
    }
    uint64_t c0 = imdb_heap_ceiling();
    imdb_mem(g_s.db, &m0);
    if (imdb_view_token(g_s.db, t0, &e) || imdb_describe(&g_s, "q", &d, NULL, NULL, &e)) {
        snprintf(why, n, "describe: %s", e.msg);
        goto out;
    }
    imdb_mem(g_s.db, &m1);
    if (imdb_view_token(g_s.db, t1, &e)) goto out;
    if (imdb_heap_ceiling() != c0) {
        snprintf(why, n, "the statement memory ceiling moved");
        goto out;
    }
    if (g_s.rows_tested || m1.seg_loads != m0.seg_loads || memcmp(t0, t1, 32)) {
        snprintf(why, n, "describe read: %llu rows tested, %llu images loaded, token %s", (unsigned long long)g_s.rows_tested,
                 (unsigned long long)(m1.seg_loads - m0.seg_loads), memcmp(t0, t1, 32) ? "changed" : "kept");
        goto out;
    }
    if (d.nrows) {
        snprintf(why, n, "describe gave %llu rows", (unsigned long long)d.nrows);
        goto out;
    }
    if (imdb_execute(&g_s, "q", NULL, 0, &r, &e)) {
        snprintf(why, n, "execute: %s", e.msg);
        goto out;
    }
    if (!columns_bytes(&d, &bd, &e) || !columns_bytes(&r, &br, &e)) {
        snprintf(why, n, "COLUMNS: %s", e.msg);
        goto out;
    }
    if (d.has_rows != r.has_rows || d.ncols != r.ncols || bd.len != br.len || (bd.len && memcmp(bd.p, br.p, bd.len))) {
        snprintf(why, n, "COLUMNS differ: describe %u columns (%zu bytes), the run %u (%zu bytes)", d.ncols, bd.len, r.ncols, br.len);
        goto out;
    }
    ok = true;
out:
    (void)imdb_deallocate(&g_s, "q", &de);
    imdb_result_free(&d);
    imdb_result_free(&r);
    imdbw_buf_free(&bd);
    imdbw_buf_free(&br);
    return ok;
}

static void d_corpus(uint64_t seg_cache)
{
    imdb_db *db = d_setup(seg_cache);
    CHECK(db);
    if (!db) return;
    for (size_t i = 0; i < sizeof k_corpus / sizeof *k_corpus; i++) {
        char why[600];
        if (!describe_matches(k_corpus[i], why, sizeof why)) {
            char m[900];
            snprintf(m, sizeof m, "%s: %s", k_corpus[i], why);
            test_fail(__FILE__, __LINE__, m);
        }
    }
    imdb_session_close(&g_s);
    imdb_close(db);
}

/* the corpus in memory, and from the lake alone at a cache of none (every image read again at its use: a describe that
 * loaded one would say so) */
static void t_describe_corpus(void) { d_corpus(0); }
static void t_describe_lake(void) { d_corpus(1); }

/* what describes no column, and what is refused */
static void t_describe_rules(void)
{
    imdb_db *db = d_setup(0);
    CHECK(db);
    if (!db) return;
    imdb_err e = {0};
    imdb_result d;
    CHECK(imdb_describe(&g_s, "nope", &d, NULL, NULL, &e) == IMDB_ERR_NOTFOUND);
    imdb_result_free(&d);
    static const char *const nocols[] = {"INSERT INTO u VALUES (9, 9, 'z')", "UPDATE u SET x = 'q' WHERE id = 1",
                                         "DELETE FROM u WHERE id = 2"};
    for (size_t i = 0; i < sizeof nocols / sizeof *nocols; i++) {
        CHECK(imdb_prepare(&g_s, "w", nocols[i], strlen(nocols[i]), &e) == 0);
        CHECK(imdb_describe(&g_s, "w", &d, NULL, NULL, &e) == 0 && !d.has_rows && !d.ncols);
        imdb_result_free(&d);
        CHECK(imdb_deallocate(&g_s, "w", &e) == 0);
    }
    /* refusals leave the session as it was: the statement memory ceiling (process-wide, a write sets it) back to its value */
    uint64_t c0 = imdb_heap_ceiling();
    static const char *const refused[] = {"UPDATE t SET d = ROUND(d, $1) WHERE id = 1", "SELECT * FROM gone_x"};
    CHECK(run_d("CREATE TABLE gone_x (id INT64 PRIMARY KEY)") == 0);
    for (size_t i = 0; i < sizeof refused / sizeof *refused; i++) {
        CHECK(imdb_prepare(&g_s, "w", refused[i], strlen(refused[i]), &e) == 0);
        if (i == 1) CHECK(run_d("DROP TABLE gone_x") == 0);
        CHECK(imdb_describe(&g_s, "w", &d, NULL, NULL, &e) != 0 && !d.ncols && imdb_heap_ceiling() == c0);
        imdb_result_free(&d);
        CHECK(imdb_deallocate(&g_s, "w", &e) == 0);
    }
    /* a $n no use decides: described (unknown), never refused: a run with a number takes it */
    imdb_param_desc pd[IMDB_MAX_PARAMS];
    uint16_t np = 9;
    CHECK(imdb_prepare(&g_s, "w", "SELECT -$1 AS n", 15, &e) == 0);
    CHECK(imdb_describe(&g_s, "w", &d, pd, &np, &e) == 0 && np == 1 && pd[0].type == 0);
    imdb_result_free(&d);
    CHECK(imdb_deallocate(&g_s, "w", &e) == 0);
    CHECK(run_d("SELECT COUNT(*) FROM u") == 0); /* the describes wrote nothing */
    imdb_result r;
    CHECK(imdb_exec_one(&g_s, "SELECT COUNT(*) FROM u", 22, NULL, 0, &r, &e) == 0 && r.nrows == 1 && r.cells[0].v.i == 3);
    imdb_result_free(&r);
    imdb_session_close(&g_s);
    imdb_close(db);
}


/* parameters: each $n typed at its use (a column it meets, an operator's other operand, LIMIT's INT64), unknown where
 * nothing decides; the run with a value of each described type accepted, its COLUMNS the describe's */
typedef struct pcase {
    const char *sql;
    uint16_t n;
    imdb_param_desc want[3];
} pcase;

static const pcase k_params[] = {
    {"SELECT id, s FROM t WHERE id = $1", 1, {{IMDB_T_INT64, 0, 0, 0}}},
    {"SELECT id FROM t WHERE s = $1", 1, {{IMDB_T_TEXT, 0, 0, 0}}},
    {"SELECT id FROM t WHERE d > $1", 1, {{IMDB_T_DECIMAL, 2, 0, 0}}},
    {"SELECT id FROM t WHERE g = $1", 1, {{IMDB_T_INT64, 0, 16, 0}}},
    {"SELECT id FROM t WHERE id IN ($1, $2)", 2, {{IMDB_T_INT64, 0, 0, 0}, {IMDB_T_INT64, 0, 0, 0}}},
    {"SELECT id FROM t WHERE s LIKE $1", 1, {{IMDB_T_TEXT, 0, 0, 0}}},
    {"SELECT id / $1 AS q FROM t", 1, {{IMDB_T_INT64, 0, 0, 0}}},
    /* (LIMIT $1: imagedb's LIMIT takes an integer literal alone today: the front end's plan lists it) */
    {"SELECT $1 AS x", 1, {{0, 0, 0, 0}}},
    {"SELECT id FROM t WHERE id = $1 AND s = $2", 2, {{IMDB_T_INT64, 0, 0, 0}, {IMDB_T_TEXT, 0, 0, 0}}},
    {"SELECT (SELECT MAX(tid) FROM u WHERE u.tid > $1) AS mx FROM t", 1, {{IMDB_T_INT64, 0, 0, 0}}},
    {"SELECT id FROM t WHERE id + $1 > 2", 1, {{IMDB_T_INT64, 0, 0, 0}}},
    {"SELECT id FROM t WHERE m = $1", 1, {{IMDB_T_ENUM, 0, 0, 0}}},
    {"SELECT id FROM t WHERE w = $1", 1, {{IMDB_T_DECIMAL, 6, 0, 0}}},
    {"SELECT id FROM t WHERE u = $1", 1, {{IMDB_T_UUID, 0, 0, 0}}},
    {"SELECT id FROM t WHERE b = $1", 1, {{IMDB_T_BOOL, 0, 0, 0}}},
    {"SELECT id FROM t WHERE ts > $1", 1, {{IMDB_T_TIMESTAMPTZ, 0, 0, 0}}},
    {"SELECT id FROM t WHERE $1 = id", 1, {{IMDB_T_INT64, 0, 0, 0}}},
    {"SELECT id FROM t WHERE $1 = g OR id < 0", 1, {{IMDB_T_INT64, 0, 16, 0}}},
    {"SELECT id FROM t WHERE id BETWEEN $1 AND $2", 2, {{IMDB_T_INT64, 0, 0, 0}, {IMDB_T_INT64, 0, 0, 0}}},
    {"SELECT $1 || 'a' AS c", 1, {{IMDB_T_TEXT, 0, 0, 0}}},
    {"SELECT id FROM t WHERE $1 AND b", 1, {{IMDB_T_BOOL, 0, 0, 0}}},
    {"SELECT id FROM t WHERE NOT $1", 1, {{IMDB_T_BOOL, 0, 0, 0}}},
    {"SELECT id FROM t WHERE g = $1 UNION SELECT id FROM u WHERE tid = $2", 2, {{IMDB_T_INT64, 0, 16, 0}, {IMDB_T_INT64, 0, 0, 0}}},
    {"WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + $1 FROM r WHERE n < $2) SELECT n FROM r", 2,
     {{IMDB_T_INT64, 0, 0, 0}, {IMDB_T_INT64, 0, 0, 0}}},
    {"SELECT id FROM v WHERE d = $1", 1, {{IMDB_T_DECIMAL, 2, 0, 0}}},
    {"SELECT NULLIF(d, $1) AS c FROM t", 1, {{IMDB_T_DECIMAL, 2, 0, 0}}},
    {"SELECT id, NTILE($1) OVER (ORDER BY id) AS n FROM t", 1, {{IMDB_T_INT64, 0, 0, 0}}},
    {"SELECT id, LAG(id, $1) OVER (ORDER BY id) AS l FROM t", 1, {{IMDB_T_INT64, 0, 0, 0}}},
    {"SELECT id, LEAD(s, 1, $1) OVER (ORDER BY id) AS l FROM t", 1, {{IMDB_T_TEXT, 0, 0, 0}}},
    {"SELECT id FROM t WHERE $1 IS NULL OR s = $1", 1, {{IMDB_T_TEXT, 0, 0, 0}}},
    {"SELECT id FROM t WHERE s = $1 OR $1 IS NULL", 1, {{IMDB_T_TEXT, 0, 0, 0}}},
    {"SELECT id FROM t WHERE ($1 OR b) AND id > 0", 1, {{IMDB_T_BOOL, 0, 0, 0}}},
    {"SELECT id, (b OR $1) AS c FROM t", 1, {{IMDB_T_BOOL, 0, 0, 0}}},
    {"SELECT LENGTH($1) AS l", 1, {{IMDB_T_TEXT, 0, 0, 0}}},
};

/* a value of a described type, as a driver would send one (an ENUM as its label, TEXT; unknown as TEXT) */
static void value_of(const imdb_param_desc *p, imdb_value *v)
{
    memset(v, 0, sizeof *v);
    switch (p->type) {
    case IMDB_T_INT64: v->type = IMDB_T_INT64, v->i = 1; break;
    case IMDB_T_DECIMAL: v->type = IMDB_T_DECIMAL, v->scale = p->scale, v->i = 150; break;
    case IMDB_T_ENUM: v->type = IMDB_T_TEXT, v->s = (const uint8_t *)"ok", v->len = 2; break;
    case IMDB_T_UUID: {
        static const uint8_t u16[16] = {1};
        v->type = IMDB_T_UUID, v->s = u16, v->len = 16;
        break;
    }
    case IMDB_T_BOOL: v->type = IMDB_T_BOOL, v->i = 1; break;
    case IMDB_T_FLOAT64: v->type = IMDB_T_FLOAT64, v->i = imdb_f64_key(1.5); break;
    case IMDB_T_TIMESTAMPTZ: v->type = IMDB_T_TIMESTAMPTZ, v->i = 1000000; break;
    default: v->type = IMDB_T_TEXT, v->s = (const uint8_t *)"ok", v->len = 2; break; /* a label of mood too */
    }
}

static void t_describe_params(void)
{
    imdb_db *db = d_setup(0);
    CHECK(db);
    if (!db) return;
    uint32_t mood = 0;
    for (uint32_t i = 0; i < db->nenums; i++) /* the type m holds */
        if (imdb_enum_def(db, i + 1) && !strcmp(imdb_enum_def(db, i + 1)->name, "mood")) mood = i + 1;
    for (size_t i = 0; i < sizeof k_params / sizeof *k_params; i++) {
        const pcase *c = &k_params[i];
        imdb_err e = {0};
        imdb_result d, r;
        imdb_result_init(&r);
        imdb_param_desc got[IMDB_MAX_PARAMS];
        uint16_t n = 0;
        char m[900];
        if (imdb_prepare(&g_s, "q", c->sql, strlen(c->sql), &e) || imdb_describe(&g_s, "q", &d, got, &n, &e)) {
            snprintf(m, sizeof m, "%s: %s", c->sql, e.msg);
            test_fail(__FILE__, __LINE__, m);
            (void)imdb_deallocate(&g_s, "q", &e);
            continue;
        }
        bool same = n == c->n && !g_s.rows_tested;
        for (uint16_t k = 0; same && k < n; k++)
            same = got[k].type == c->want[k].type && got[k].scale == c->want[k].scale && got[k].width == c->want[k].width;
        if (!same) {
            snprintf(m, sizeof m, "%s: %u parameters (want %u), $1 type %u scale %u width %u", c->sql, n, c->n, n ? got[0].type : 0,
                     n ? got[0].scale : 0, n ? got[0].width : 0);
            test_fail(__FILE__, __LINE__, m);
        }
        for (uint16_t k = 0; k < n; k++)
            if (got[k].type == IMDB_T_ENUM) CHECK(got[k].eid == mood);
        imdb_value pv[3];
        for (uint16_t k = 0; k < n && k < 3; k++) value_of(&got[k], &pv[k]);
        imdbw_buf bd, br;
        imdbw_buf_init(&bd);
        imdbw_buf_init(&br);
        if (imdb_execute(&g_s, "q", pv, n, &r, &e)) {
            snprintf(m, sizeof m, "%s: a run with the described types refused: %s", c->sql, e.msg);
            test_fail(__FILE__, __LINE__, m);
        } else if (!columns_bytes(&d, &bd, &e) || !columns_bytes(&r, &br, &e) || bd.len != br.len ||
                   (bd.len && memcmp(bd.p, br.p, bd.len))) {
            snprintf(m, sizeof m, "%s: COLUMNS differ (%zu bytes described, %zu run)", c->sql, bd.len, br.len);
            test_fail(__FILE__, __LINE__, m);
        }
        imdbw_buf_free(&bd);
        imdbw_buf_free(&br);
        imdb_result_free(&d);
        imdb_result_free(&r);
        (void)imdb_deallocate(&g_s, "q", &e);
    }
    imdb_session_close(&g_s);
    imdb_close(db);
}

/* writes: each $n typed at its use (a column assigned or compared, an operand), RETURNING's columns as the run's, and the
 * describe writes nothing (the rows counted, a sequence's next value unmoved by a VALUES (DEFAULT)) */
static const pcase k_writes[] = {
    {"INSERT INTO u VALUES ($1, $2, $3)", 3, {{IMDB_T_INT64, 0, 0, 0}, {IMDB_T_INT64, 0, 0, 0}, {IMDB_T_TEXT, 0, 0, 0}}},
    {"INSERT INTO u (id, x) VALUES ($1, $2) RETURNING id, x", 2, {{IMDB_T_INT64, 0, 0, 0}, {IMDB_T_TEXT, 0, 0, 0}}},
    {"UPDATE u SET x = $1 WHERE id = $2", 2, {{IMDB_T_TEXT, 0, 0, 0}, {IMDB_T_INT64, 0, 0, 0}}},
    {"UPDATE u SET tid = tid + $1 WHERE id = $2 RETURNING id, tid", 2, {{IMDB_T_INT64, 0, 0, 0}, {IMDB_T_INT64, 0, 0, 0}}},
    {"DELETE FROM u WHERE id = $1 RETURNING x", 1, {{IMDB_T_INT64, 0, 0, 0}}},
    {"DELETE FROM u WHERE tid IN (SELECT id FROM t WHERE g > $1)", 1, {{IMDB_T_INT64, 0, 16, 0}}},
    {"INSERT INTO u SELECT id + 100, tid, x FROM u WHERE id = $1", 1, {{IMDB_T_INT64, 0, 0, 0}}},
    {"INSERT INTO u SELECT id + 100, tid, x FROM u WHERE x = $1", 1, {{IMDB_T_TEXT, 0, 0, 0}}},
    {"INSERT INTO u SELECT id + 200, tid, x FROM (SELECT * FROM u WHERE tid = $1) AS d", 1, {{IMDB_T_INT64, 0, 0, 0}}},
    {"INSERT INTO sn VALUES ($1, DEFAULT) RETURNING w", 1, {{IMDB_T_INT64, 0, 0, 0}}},
    {"INSERT INTO u VALUES ($1 + 1, 1, 'x')", 1, {{IMDB_T_INT64, 0, 0, 0}}},
    {"INSERT INTO u VALUES ($1, 1, 'a'), ($2, 2, $3)", 3, {{IMDB_T_INT64, 0, 0, 0}, {IMDB_T_INT64, 0, 0, 0}, {IMDB_T_TEXT, 0, 0, 0}}},
    {"INSERT INTO u VALUES ($1, 1, 'x') ON CONFLICT (id) DO UPDATE SET x = $2 WHERE u.tid = $3", 3,
     {{IMDB_T_INT64, 0, 0, 0}, {IMDB_T_TEXT, 0, 0, 0}, {IMDB_T_INT64, 0, 0, 0}}},
    {"INSERT INTO u VALUES ($1, 1, 'x') ON CONFLICT DO NOTHING RETURNING id", 1, {{IMDB_T_INT64, 0, 0, 0}}},
    {"INSERT INTO si DEFAULT VALUES RETURNING id, v", 0, {{0, 0, 0, 0}}},
    {"INSERT INTO si (v) VALUES ($1) RETURNING id, v", 1, {{IMDB_T_TEXT, 0, 0, 0}}},
    {"INSERT INTO si (id, v) OVERRIDING SYSTEM VALUE VALUES ($1, $2) RETURNING id", 2, {{IMDB_T_INT64, 0, 0, 0}, {IMDB_T_TEXT, 0, 0, 0}}},
    /* UPDATE ... FROM and DELETE ... USING: SET's values, the join's WHERE and RETURNING (both tables' columns) typed by the probe */
    {"UPDATE u SET x = $1 FROM t WHERE t.id = u.tid AND t.g > $2", 2, {{IMDB_T_TEXT, 0, 0, 0}, {IMDB_T_INT64, 0, 16, 0}}},
    {"UPDATE u SET tid = t.n + $1 FROM t WHERE t.id = u.tid AND u.id = $2 RETURNING u.id, t.s", 2,
     {{IMDB_T_INT64, 0, 32, 0}, {IMDB_T_INT64, 0, 0, 0}}},
    {"DELETE FROM u USING t WHERE t.id = u.tid AND u.x = $1 RETURNING u.id, t.d", 1, {{IMDB_T_TEXT, 0, 0, 0}}},
    {"DELETE FROM u USING t WHERE t.id = u.tid AND u.id = $1", 1, {{IMDB_T_INT64, 0, 0, 0}}},
};

static int64_t count_of(const char *sql)
{
    imdb_result r;
    imdb_err e = {0};
    if (imdb_exec_one(&g_s, sql, strlen(sql), NULL, 0, &r, &e) || r.nrows != 1) return -1;
    int64_t v = r.cells[0].v.i;
    imdb_result_free(&r);
    return v;
}

static void d_writes(uint64_t seg_cache)
{
    imdb_db *db = d_setup(seg_cache);
    CHECK(db);
    if (!db) return;
    CHECK(run_d("CREATE SEQUENCE sq") == 0 && run_d("CREATE TABLE sn (id INT64 PRIMARY KEY, w INT64 DEFAULT nextval('sq'))") == 0);
    CHECK(run_d("CREATE TABLE si (id INT64 GENERATED ALWAYS AS IDENTITY PRIMARY KEY, v TEXT)") == 0);
    for (size_t i = 0; i < sizeof k_writes / sizeof *k_writes; i++) {
        const pcase *c = &k_writes[i];
        imdb_err e = {0};
        imdb_result d, r;
        imdb_result_init(&r);
        imdb_param_desc got[IMDB_MAX_PARAMS];
        uint16_t n = 0;
        char m[900];
        int64_t nu = count_of("SELECT COUNT(*) FROM u"), nsn = count_of("SELECT COUNT(*) FROM sn"), nsi = count_of("SELECT COUNT(*) FROM si");
        imdb_mem_report m0, m1;
        uint8_t t0[32], t1[32];
        uint64_t c0 = imdb_heap_ceiling();
        CHECK(imdb_view_token(g_s.db, t0, &e) == 0);
        imdb_mem(g_s.db, &m0);
        int drc = imdb_prepare(&g_s, "q", c->sql, strlen(c->sql), &e) || imdb_describe(&g_s, "q", &d, got, &n, &e);
        uint64_t tested = g_s.rows_tested; /* the describe's own, before any other statement */
        imdb_mem(g_s.db, &m1);
        CHECK(imdb_view_token(g_s.db, t1, &e) == 0);
        CHECK(imdb_heap_ceiling() == c0);
        if (!drc && (tested || m1.seg_loads != m0.seg_loads || memcmp(t0, t1, 32))) {
            snprintf(m, sizeof m, "%s: the describe read: %llu rows tested, %llu images loaded, token %s", c->sql,
                     (unsigned long long)tested, (unsigned long long)(m1.seg_loads - m0.seg_loads), memcmp(t0, t1, 32) ? "changed" : "kept");
            test_fail(__FILE__, __LINE__, m);
        }
        if (drc) {
            snprintf(m, sizeof m, "%s: %s", c->sql, e.msg);
            test_fail(__FILE__, __LINE__, m);
            (void)imdb_deallocate(&g_s, "q", &e);
            continue;
        }
        CHECK(count_of("SELECT COUNT(*) FROM u") == nu && count_of("SELECT COUNT(*) FROM sn") == nsn && count_of("SELECT COUNT(*) FROM si") == nsi);
        bool same = n == c->n;
        for (uint16_t k = 0; same && k < n; k++)
            same = got[k].type == c->want[k].type && got[k].scale == c->want[k].scale && got[k].width == c->want[k].width;
        if (!same) {
            snprintf(m, sizeof m, "%s: %u parameters (want %u), $1 type %u width %u", c->sql, n, c->n, n ? got[0].type : 0,
                     n ? got[0].width : 0);
            test_fail(__FILE__, __LINE__, m);
        }
        imdb_value pv[3];
        for (uint16_t k = 0; k < n && k < 3; k++) value_of(&got[k], &pv[k]);
        if (n >= 1 && got[0].type == IMDB_T_INT64) pv[0].i = 1000 * ((int64_t)i + 1) + 7; /* a key no row holds yet, nor $1 + 1, nor a copy at + 100 or + 200 */
        for (uint16_t k = 1; k < n && k < 3; k++)
            if (got[k].type == IMDB_T_INT64) pv[k].i = 150 + 3 * (int64_t)i + k; /* another key no row holds */
        imdbw_buf bd, br;
        imdbw_buf_init(&bd);
        imdbw_buf_init(&br);
        if (imdb_execute(&g_s, "q", pv, n, &r, &e)) {
            snprintf(m, sizeof m, "%s: a run with the described types refused: %s", c->sql, e.msg);
            test_fail(__FILE__, __LINE__, m);
        } else if (!columns_bytes(&d, &bd, &e) || !columns_bytes(&r, &br, &e) || bd.len != br.len ||
                   (bd.len && memcmp(bd.p, br.p, bd.len))) {
            snprintf(m, sizeof m, "%s: COLUMNS differ (%zu bytes described, %zu run)", c->sql, bd.len, br.len);
            test_fail(__FILE__, __LINE__, m);
        }
        imdbw_buf_free(&bd);
        imdbw_buf_free(&br);
        imdb_result_free(&d);
        imdb_result_free(&r);
        (void)imdb_deallocate(&g_s, "q", &e);
    }
    CHECK(count_of("SELECT nextval('sq')") == 2); /* one run's DEFAULT took 1: the describe took none */
    CHECK(count_of("SELECT nextval('si_id_seq')") == 3); /* two runs took one each (DEFAULT VALUES, a v alone): no describe */
    imdb_session_close(&g_s);
    imdb_close(db);
}

static void t_describe_writes(void) { d_writes(0); }
static void t_describe_writes_lake(void) { d_writes(1); } /* every image read again at its use: a describe that loaded one says so */

/* a transaction's state as the tests compare it (a describe leaves it as it was) */
typedef struct txst {
    bool open, started, doomed, rd_any, in_txn;
    uint64_t snap, stmt_snap, nops;
    uint32_t rd0;
    const imdb_txn *active;
} txst;
static txst txst_of(const imdb_session *s)
{
    txst t = {s->txn.open, s->txn.started, s->txn.doomed, s->txn.rd_any, s->db->in_txn, s->txn.snap, s->txn.stmt_snap,
              s->txn.nops, s->txn.rd[0], s->db->active};
    return t;
}
static bool txst_eq(const txst *a, const txst *b)
{
    return a->open == b->open && a->started == b->started && a->doomed == b->doomed && a->rd_any == b->rd_any &&
           a->in_txn == b->in_txn && a->snap == b->snap && a->stmt_snap == b->stmt_snap && a->nops == b->nops && a->rd0 == b->rd0 && a->active == b->active;
}

/* the gates and the transaction: a role describes only what it may read (Gate B in read_table, the probe's too), a
 * write's target by Gate C; a doomed transaction refuses a describe (it takes only ROLLBACK) */
static void t_describe_gates(void)
{
    imdb_db *db = d_setup(0);
    CHECK(db);
    if (!db) return;
    imdb_err e = {0};
    imdb_result d;
    CHECK(run_d("CREATE ROLE r") == 0 && run_d("GRANT SELECT ON u TO r") == 0);
    CHECK(run_d("GRANT UPDATE ON u TO r") == 0 && run_d("GRANT DELETE ON u TO r") == 0); /* a join write's target its own */
    imdb_session rs;
    imdb_session_init(&rs, db);
    rs.enforce = true;
    rs.role = imdb_role_by_name(db, "r")->id;
    static const char *const ok_r[] = {"SELECT id, x FROM u WHERE id = $1"};
    static const char *const no_r[] = {"SELECT id FROM t WHERE id = $1", "INSERT INTO u VALUES ($1, 1, 'x')",
                                       "SELECT id FROM u WHERE tid IN (SELECT id FROM t)",
                                       /* a join write's other table read by the probe: Gate B, its target's gate passed */
                                       "UPDATE u SET x = t.s FROM t WHERE t.id = u.tid AND u.id = $1",
                                       "DELETE FROM u USING t WHERE t.id = u.tid AND u.id = $1"};
    CHECK(imdb_prepare(&rs, "q", ok_r[0], strlen(ok_r[0]), &e) == 0 && imdb_describe(&rs, "q", &d, NULL, NULL, &e) == 0 && d.ncols == 2);
    imdb_result_free(&d);
    CHECK(imdb_deallocate(&rs, "q", &e) == 0);
    for (size_t i = 0; i < sizeof no_r / sizeof *no_r; i++) {
        CHECK(imdb_prepare(&rs, "q", no_r[i], strlen(no_r[i]), &e) == 0);
        int rc = imdb_describe(&rs, "q", &d, NULL, NULL, &e);
        if (rc != IMDB_ERR_PRIVILEGE) {
            char m[600];
            snprintf(m, sizeof m, "%s: a role's describe gave %d (%s), want a privilege refusal", no_r[i], rc, e.msg);
            test_fail(__FILE__, __LINE__, m);
        }
        imdb_result_free(&d);
        CHECK(imdb_deallocate(&rs, "q", &e) == 0);
    }
    /* the disk headroom (2b-3): a role's row write refused below it, its describe not (it writes nothing) */
    CHECK(run_d("CREATE TABLE dk (id INT64 PRIMARY KEY)") == 0 && run_d("GRANT INSERT ON dk TO r") == 0);
    imdb_param_desc pd[IMDB_MAX_PARAMS];
    uint16_t np = 0;
    rs.disk_low = true;
    CHECK(imdb_prepare(&rs, "k", "INSERT INTO dk VALUES ($1)", 26, &e) == 0);
    CHECK(imdb_describe(&rs, "k", &d, pd, &np, &e) == 0 && np == 1 && pd[0].type == IMDB_T_INT64);
    imdb_result_free(&d);
    imdb_value kv;
    memset(&kv, 0, sizeof kv);
    kv.type = IMDB_T_INT64, kv.i = 1;
    CHECK(imdb_execute(&rs, "k", &kv, 1, &d, &e) != 0 && count_of("SELECT COUNT(*) FROM dk") == 0); /* the gate is on */
    imdb_result_free(&d);
    rs.disk_low = false;
    imdb_session_close(&rs);
    /* a doomed transaction: SERIALIZABLE, a catalog read, DDL by another session, the read again */
    imdb_session b;
    imdb_session_init(&b, db);
    CHECK(run_d("BEGIN ISOLATION LEVEL SERIALIZABLE") == 0 && run_d("SELECT count(*) FROM information_schema.tables") == 0);
    imdb_result r;
    imdb_err eb = {0};
    CHECK(imdb_exec_one(&b, "CREATE TABLE late (id INT64 PRIMARY KEY)", 40, NULL, 0, &r, &eb) == 0);
    imdb_result_free(&r);
    CHECK(run_d("SELECT count(*) FROM information_schema.tables") != 0 && g_s.txn.doomed);
    CHECK(imdb_prepare(&g_s, "q", "SELECT id FROM u", 16, &e) == 0);
    CHECK(imdb_describe(&g_s, "q", &d, NULL, NULL, &e) == IMDB_ERR_CONFLICT);
    imdb_result_free(&d);
    CHECK(run_d("ROLLBACK") == 0 && imdb_describe(&g_s, "q", &d, NULL, NULL, &e) == 0 && d.ncols == 1);
    imdb_result_free(&d);
    CHECK(imdb_deallocate(&g_s, "q", &e) == 0);
    imdb_session_close(&b);
    /* an expired transaction (idle past its timeout): refused, not expired by the describe; its next statement expires it */
    CHECK(imdb_prepare(&g_s, "q", "SELECT id FROM u", 16, &e) == 0);
    CHECK(run_d("SET idle_in_transaction_timeout = 20") == 0 && run_d("BEGIN") == 0 && run_d("SELECT COUNT(*) FROM u") == 0);
    struct timespec ts = {0, 60 * 1000000L};
    nanosleep(&ts, NULL);
    txst x0 = txst_of(&g_s);
    imdb_err ei = {0};
    int irc = imdb_describe(&g_s, "q", &d, NULL, NULL, &ei);
    if (irc != IMDB_ERR_CANCELLED || !strstr(ei.msg, "idle in transaction")) fprintf(stderr, "    expired: %d %s\n", irc, ei.msg);
    CHECK(irc == IMDB_ERR_CANCELLED && strstr(ei.msg, "idle in transaction"));
    imdb_result_free(&d);
    txst x1 = txst_of(&g_s);
    CHECK(txst_eq(&x0, &x1) && !g_s.txn.doomed);
    CHECK(run_d("SELECT COUNT(*) FROM u") == IMDB_ERR_CANCELLED && g_s.txn.doomed);
    CHECK(run_d("ROLLBACK") == 0 && run_d("SET idle_in_transaction_timeout = 0") == 0);
    /* a failed handle: refused, as every statement */
    db->failed = true;
    CHECK(imdb_describe(&g_s, "q", &d, NULL, NULL, &e) == IMDB_ERR_STATE);
    imdb_result_free(&d);
    db->failed = false;
    /* a catalog view described: its columns, no row of it built (E4's count) */
    CHECK(imdb_deallocate(&g_s, "q", &e) == 0);
    unsigned long ib = imdb_test_info_builds();
    {
        static const char *const iq = "SELECT table_name FROM information_schema.tables WHERE table_name = $1";
        CHECK(imdb_prepare(&g_s, "q", iq, strlen(iq), &e) == 0);
    }
    CHECK(imdb_describe(&g_s, "q", &d, NULL, NULL, &e) == 0 && d.ncols == 1 && imdb_test_info_builds() == ib);
    imdb_result_free(&d);
    CHECK(imdb_deallocate(&g_s, "q", &e) == 0);
    imdb_session_close(&g_s);
    imdb_close(db);
}

/* the gate (the advisor's): t_bind's every position (VALUES, SET, a predicate, the key, UPDATE's and DELETE's WHERE,
 * BETWEEN, IN, a join's ON) over each column type it binds into; a run with a value of the column's type is accepted in
 * every one, so the describe must succeed, give $1 the column's type, and a run with a value of that type be accepted */
static void t_describe_positions(void)
{
    imdb_db *db = d_setup(0);
    CHECK(db);
    if (!db) return;
    static const char *const cols[] = {"INT64", "SMALLINT", "DECIMAL(10,2)", "DECIMAL(38,6)", "FLOAT64", "TEXT", "DECIMAL(38,37)"};
    static const imdb_param_desc want[] = {{IMDB_T_INT64, 0, 0, 0},   {IMDB_T_INT64, 0, 16, 0},  {IMDB_T_DECIMAL, 2, 0, 0},
                                           {IMDB_T_DECIMAL, 6, 0, 0}, {IMDB_T_FLOAT64, 0, 0, 0}, {IMDB_T_TEXT, 0, 0, 0},
                                           {IMDB_T_DECIMAL, 37, 0, 0}};
    static const bool keyable[] = {true, true, true, true, false, true, true};
    enum { NC = sizeof cols / sizeof *cols };
    char sql[512];
    for (int c = 0; c < NC; c++) {
        snprintf(sql, sizeof sql, "CREATE TABLE p%d (id INT64 PRIMARY KEY, c %s)", c, cols[c]);
        CHECK(run_d(sql) == 0);
        if (keyable[c]) {
            snprintf(sql, sizeof sql, "CREATE TABLE kp%d (c %s PRIMARY KEY, x INT64)", c, cols[c]);
            CHECK(run_d(sql) == 0);
        }
    }
    int cells = 0, id = 100;
    for (int c = 0; c < NC; c++)
        for (int p = 0; p < 9; p++) {
            if (p == 3 && !keyable[c]) continue;
            switch (p) {
            case 0: snprintf(sql, sizeof sql, "INSERT INTO p%d VALUES (%d, $1)", c, id++); break;
            case 1: snprintf(sql, sizeof sql, "UPDATE p%d SET c = $1 WHERE id = 1", c); break;
            case 2: snprintf(sql, sizeof sql, "SELECT id FROM p%d WHERE c = $1", c); break;
            case 3: snprintf(sql, sizeof sql, "SELECT x FROM kp%d WHERE c = $1", c); break;
            case 4: snprintf(sql, sizeof sql, "UPDATE p%d SET c = c WHERE c = $1", c); break;
            case 5: snprintf(sql, sizeof sql, "DELETE FROM p%d WHERE c = $1 AND id < 0", c); break;
            case 6: snprintf(sql, sizeof sql, "SELECT id FROM p%d WHERE c BETWEEN $1 AND $1", c); break;
            case 7: snprintf(sql, sizeof sql, "SELECT id FROM p%d WHERE c IN ($1)", c); break;
            default: snprintf(sql, sizeof sql, "SELECT a.id FROM p%d AS a JOIN p%d AS b ON a.id = b.id AND a.c = $1", c, c); break;
            }
            imdb_err e = {0};
            imdb_result d, r;
            imdb_result_init(&r);
            imdb_param_desc got[IMDB_MAX_PARAMS];
            uint16_t n = 0;
            char m[900];
            cells++;
            if (imdb_prepare(&g_s, "q", sql, strlen(sql), &e) || imdb_describe(&g_s, "q", &d, got, &n, &e)) {
                snprintf(m, sizeof m, "%s: refused: %s", sql, e.msg);
                test_fail(__FILE__, __LINE__, m);
                (void)imdb_deallocate(&g_s, "q", &e);
                continue;
            }
            if (n != 1 || got[0].type != want[c].type || got[0].scale != want[c].scale || got[0].width != want[c].width) {
                snprintf(m, sizeof m, "%s: $1 described as type %u scale %u width %u (%u parameters)", sql, got[0].type,
                         got[0].scale, got[0].width, n);
                test_fail(__FILE__, __LINE__, m);
            }
            imdb_value pv;
            memset(&pv, 0, sizeof pv);
            pv.type = got[0].type;
            pv.scale = got[0].scale;
            if (pv.type == IMDB_T_TEXT) pv.s = (const uint8_t *)"7", pv.len = 1;
            else if (pv.type == IMDB_T_FLOAT64) pv.i = imdb_f64_key(1.5);
            else pv.i = 7;
            if (imdb_execute(&g_s, "q", &pv, 1, &r, &e)) {
                snprintf(m, sizeof m, "%s: a run with the described type refused: %s", sql, e.msg);
                test_fail(__FILE__, __LINE__, m);
            }
            imdb_result_free(&d);
            imdb_result_free(&r);
            (void)imdb_deallocate(&g_s, "q", &e);
        }
    CHECK(cells == 62);
    imdb_session_close(&g_s);
    imdb_close(db);
}

/* declared types (PREPARE p (types); imdb_prepare_ex's): each $n bound at its uses as a run's value of its declared type
 * would be, so the describe's verdict is a run's: it refuses a declaration every run refuses at its use and takes what a
 * run takes, reporting the declared type; a run with a value of the declared type agrees each time */
typedef struct dclcase {
    const char *sql;
    bool ok;
    uint16_t n;
    imdb_param_desc want[2]; /* the described types; refused: the declared ones, for the run's value */
} dclcase;
static const dclcase k_declared[] = {
    {"PREPARE q (INT64) AS SELECT id FROM t WHERE id = $1", true, 1, {{IMDB_T_INT64, 0, 0, 0}}},
    {"PREPARE q (TEXT) AS SELECT id FROM t WHERE id = $1", false, 1, {{IMDB_T_TEXT, 0, 0, 0}}},
    {"PREPARE q (INT64) AS SELECT id FROM t WHERE d = $1", true, 1, {{IMDB_T_INT64, 0, 0, 0}}},
    {"PREPARE q (DECIMAL(10,2)) AS SELECT id FROM t WHERE g = $1", true, 1, {{IMDB_T_DECIMAL, 2, 0, 0}}},
    {"PREPARE q (DECIMAL(10,2)) AS INSERT INTO u VALUES ($1, 1, 'x')", false, 1, {{IMDB_T_DECIMAL, 2, 0, 0}}},
    {"PREPARE q (FLOAT64) AS INSERT INTO u VALUES ($1, 1, 'x')", false, 1, {{IMDB_T_FLOAT64, 0, 0, 0}}},
    {"PREPARE q (FLOAT64) AS SELECT id FROM t WHERE id = $1", true, 1, {{IMDB_T_FLOAT64, 0, 0, 0}}},
    {"PREPARE q (mood) AS SELECT id FROM t WHERE m = $1", true, 1, {{IMDB_T_ENUM, 0, 0, 0}}},
    {"PREPARE q (TEXT) AS SELECT id FROM t WHERE m = $1", true, 1, {{IMDB_T_TEXT, 0, 0, 0}}},
    {"PREPARE q (TEXT) AS SELECT id FROM t WHERE id + $1 > 2", false, 1, {{IMDB_T_TEXT, 0, 0, 0}}},
    {"PREPARE q (INT64) AS SELECT id FROM t WHERE id + $1 > 2", true, 1, {{IMDB_T_INT64, 0, 0, 0}}},
    {"PREPARE q (INT64) AS SELECT id, NTILE($1) OVER (ORDER BY id) AS n FROM t", true, 1, {{IMDB_T_INT64, 0, 0, 0}}},
    {"PREPARE q (TEXT) AS SELECT id, NTILE($1) OVER (ORDER BY id) AS n FROM t", false, 1, {{IMDB_T_TEXT, 0, 0, 0}}},
    {"PREPARE q (INT64) AS SELECT id, LAG(id, $1) OVER (ORDER BY id) AS l FROM t", true, 1, {{IMDB_T_INT64, 0, 0, 0}}},
    {"PREPARE q (TEXT) AS SELECT id FROM t WHERE $1 IS NULL OR s = $1", true, 1, {{IMDB_T_TEXT, 0, 0, 0}}},
    {"PREPARE q (INT64) AS SELECT id FROM t WHERE id = $1 AND s = $2", true, 2, {{IMDB_T_INT64, 0, 0, 0}, {IMDB_T_TEXT, 0, 0, 0}}},
    {"PREPARE q (SMALLINT) AS UPDATE u SET tid = $1 WHERE id = 1", true, 1, {{IMDB_T_INT64, 0, 16, 0}}},
    {"PREPARE q (TEXT) AS SELECT id FROM u WHERE id IN (SELECT id FROM t WHERE g = $1)", false, 1, {{IMDB_T_TEXT, 0, 0, 0}}},
};

static void t_describe_declared(void)
{
    imdb_db *db = d_setup(0);
    CHECK(db);
    if (!db) return;
    uint32_t mood = 0;
    for (uint32_t i = 0; i < db->nenums; i++)
        if (imdb_enum_def(db, i + 1) && !strcmp(imdb_enum_def(db, i + 1)->name, "mood")) mood = i + 1;
    for (size_t i = 0; i < sizeof k_declared / sizeof *k_declared; i++) {
        const dclcase *c = &k_declared[i];
        imdb_err e = {0};
        imdb_result d, r;
        imdb_result_init(&d);
        imdb_result_init(&r);
        imdb_param_desc got[IMDB_MAX_PARAMS];
        uint16_t n = 0;
        char m[900];
        if (run_d(c->sql)) {
            snprintf(m, sizeof m, "%s: PREPARE refused: %s", c->sql, g_e.msg);
            test_fail(__FILE__, __LINE__, m);
            continue;
        }
        uint64_t c0 = imdb_heap_ceiling();
        int drc = imdb_describe(&g_s, "q", &d, got, &n, &e);
        CHECK(imdb_heap_ceiling() == c0 && !g_s.rows_tested);
        if ((drc == 0) != c->ok) {
            snprintf(m, sizeof m, "%s: described %s (%s), want %s", c->sql, drc ? "refused" : "taken", drc ? e.msg : "",
                     c->ok ? "taken" : "refused");
            test_fail(__FILE__, __LINE__, m);
        }
        if (!drc) {
            bool same = n == c->n;
            for (uint16_t k = 0; same && k < n; k++)
                same = got[k].type == c->want[k].type && got[k].scale == c->want[k].scale && got[k].width == c->want[k].width &&
                       (got[k].type != IMDB_T_ENUM || got[k].eid == mood);
            if (!same) {
                snprintf(m, sizeof m, "%s: %u parameters, $1 type %u scale %u width %u", c->sql, n, got[0].type, got[0].scale,
                         got[0].width);
                test_fail(__FILE__, __LINE__, m);
            }
        }
        imdb_value pv[2];
        imdb_param_desc w[2];
        memcpy(w, c->want, sizeof w);
        for (uint16_t k = 0; k < c->n; k++) {
            if (w[k].type == IMDB_T_ENUM) w[k].eid = (uint16_t)mood;
            value_of(&w[k], &pv[k]);
        }
        imdb_err er = {0};
        CHECK(run_d("BEGIN") == 0);
        int xrc = imdb_execute(&g_s, "q", pv, c->n, &r, &er);
        CHECK(run_d("ROLLBACK") == 0);
        if ((xrc == 0) != c->ok) {
            snprintf(m, sizeof m, "%s: a run with the declared type %s (%s): the describe disagrees", c->sql,
                     xrc ? "refused" : "taken", xrc ? er.msg : "");
            test_fail(__FILE__, __LINE__, m);
        }
        imdb_result_free(&d);
        imdb_result_free(&r);
        CHECK(run_d("DEALLOCATE q") == 0);
    }
    imdb_session_close(&g_s);
    imdb_close(db);
}

/* the session's transaction: a describe reads at the read point its EXECUTE would (the transaction's snapshot, READ
 * COMMITTED's newest commit, a begun one's newest without starting it), gives the run's verdict (SERIALIZABLE's catalog
 * rules, a table made after the snapshot) and leaves every transaction as it was: none started, swapped, doomed or noted */

/* tpl with each @ the number k (the build takes literal formats alone) */
static void subst_at(char *out, size_t n, const char *tpl, int k)
{
    size_t o = 0;
    for (const char *p = tpl; *p && o + 12 < n; p++)
        if (*p == '@') o += (size_t)snprintf(out + o, n - o, "%d", k);
        else out[o++] = *p;
    out[o] = 0;
}

static void t_describe_txn(void)
{
    imdb_db *db = d_setup(0);
    CHECK(db);
    if (!db) return;
    imdb_session b;
    imdb_session_init(&b, db);
    imdb_err e = {0};
    imdb_result d, r;
    char m[900], sql[200];
    /* a begun transaction stays begun: its snapshot is its first statement's */
    CHECK(run_d("BEGIN") == 0 && imdb_prepare(&g_s, "q", "SELECT id FROM u", 16, &e) == 0);
    txst s0 = txst_of(&g_s);
    CHECK(imdb_describe(&g_s, "q", &d, NULL, NULL, &e) == 0 && d.ncols == 1);
    imdb_result_free(&d);
    txst s1 = txst_of(&g_s);
    CHECK(txst_eq(&s0, &s1) && !g_s.txn.started);
    CHECK(run_d("ROLLBACK") == 0 && imdb_deallocate(&g_s, "q", &e) == 0);
    /* each isolation level, each statement in its own transaction, started, then DDL by another session */
    static const char *const iso[] = {"BEGIN", "BEGIN ISOLATION LEVEL SERIALIZABLE", "BEGIN ISOLATION LEVEL READ COMMITTED"};
    static const char *const stm[] = {"SELECT * FROM u", "SELECT * FROM late@", "SELECT * FROM u WHERE tid IN (SELECT id FROM late@)",
                                      "SELECT * FROM information_schema.tables", "INSERT INTO u (id, tid, x) VALUES ($1, 1, 'z')",
                                      "UPDATE u SET x = $1 WHERE id = 1", "INSERT INTO late@ VALUES ($1)", "SELECT * FROM re@",
                                      "SELECT * FROM lv@"};
    int k = 0, agreed = 0, rowerrs = 0;
    for (size_t i = 0; i < sizeof iso / sizeof *iso; i++)
        for (size_t j = 0; j < sizeof stm / sizeof *stm; j++, k++) {
            imdb_err eb = {0};
            snprintf(sql, sizeof sql, "CREATE TABLE re%d (id INT64 PRIMARY KEY, a INT64)", k); /* before the snapshot */
            CHECK(imdb_exec_one(&b, sql, strlen(sql), NULL, 0, &r, &eb) == 0);
            imdb_result_free(&r);
            CHECK(run_d(iso[i]) == 0 && run_d("SELECT COUNT(*) FROM t") == 0); /* started: its snapshot taken */
            /* after it: re@ dropped and made again in another shape (a READ COMMITTED run reads the new one, an older
             * snapshot the old), a view made */
            snprintf(sql, sizeof sql, "DROP TABLE re%d", k);
            CHECK(imdb_exec_one(&b, sql, strlen(sql), NULL, 0, &r, &eb) == 0);
            imdb_result_free(&r);
            snprintf(sql, sizeof sql, "CREATE TABLE re%d (id INT64 PRIMARY KEY, z TEXT, q DATE)", k);
            CHECK(imdb_exec_one(&b, sql, strlen(sql), NULL, 0, &r, &eb) == 0);
            imdb_result_free(&r);
            snprintf(sql, sizeof sql, "CREATE VIEW lv%d AS SELECT id, s FROM t", k);
            CHECK(imdb_exec_one(&b, sql, strlen(sql), NULL, 0, &r, &eb) == 0);
            imdb_result_free(&r);
            snprintf(sql, sizeof sql, "CREATE TABLE late%d (id INT64 PRIMARY KEY)", k);
            CHECK(imdb_exec_one(&b, sql, strlen(sql), NULL, 0, &r, &eb) == 0);
            imdb_result_free(&r);
            snprintf(sql, sizeof sql, "ALTER TABLE u ADD COLUMN y%d INT64", k);
            CHECK(imdb_exec_one(&b, sql, strlen(sql), NULL, 0, &r, &eb) == 0);
            imdb_result_free(&r);
            subst_at(sql, sizeof sql, stm[j], k);
            CHECK(imdb_prepare(&g_s, "q", sql, strlen(sql), &e) == 0);
            imdb_param_desc pd[IMDB_MAX_PARAMS];
            uint16_t np = 0;
            txst a0 = txst_of(&g_s);
            imdb_err ed = {0}, ex = {0};
            int drc = imdb_describe(&g_s, "q", &d, pd, &np, &ed);
            txst a1 = txst_of(&g_s);
            if (!txst_eq(&a0, &a1)) {
                snprintf(m, sizeof m, "%s, %s: the describe changed the transaction", iso[i], sql);
                test_fail(__FILE__, __LINE__, m);
            }
            imdb_value pv;
            memset(&pv, 0, sizeof pv);
            if (np) pv.type = pd[0].type ? pd[0].type : IMDB_T_INT64, pv.i = 900 + k;
            if (np && pv.type == IMDB_T_TEXT) pv.s = (const uint8_t *)"z", pv.len = 1;
            int xrc = imdb_execute(&g_s, "q", &pv, np, &r, &ex);
            imdbw_buf bd, br;
            imdbw_buf_init(&bd);
            imdbw_buf_init(&br);
            /* a write's row meeting the table's ALTER after the snapshot (db.c altered_since): a row's refusal, as a key's or a
             * CHECK's, which a run writing no row never meets (an UPDATE matching none): the EXECUTE's, never the describe's */
            bool row_err = !drc && xrc == IMDB_ERR_CONFLICT && j >= 4 && strstr(ex.msg, "was altered after this transaction began");
            rowerrs += row_err;
            bool same = drc == xrc || row_err;
            if (same && !drc && (j < 4 || j >= 7))
                same = columns_bytes(&d, &bd, &e) && columns_bytes(&r, &br, &e) && bd.len == br.len && !memcmp(bd.p, br.p, bd.len);
            if (!same) {
                snprintf(m, sizeof m, "%s, %s: described %d (%s), run %d (%s)", iso[i], sql, drc, ed.msg, xrc, ex.msg);
                test_fail(__FILE__, __LINE__, m);
            }
            agreed += same;
            imdbw_buf_free(&bd);
            imdbw_buf_free(&br);
            imdb_result_free(&d);
            imdb_result_free(&r);
            CHECK(run_d("ROLLBACK") == 0 && imdb_deallocate(&g_s, "q", &e) == 0);
        }
    fprintf(stderr, "    %d of %d agreed (%d a row's conflict at the run)\n", agreed, k, rowerrs);
    CHECK(agreed == k && rowerrs == 3);
    /* another session's transaction active (its pending row in the store): an autocommit describe swaps nothing, and both
     * go on to commit */
    imdb_err eb = {0};
    CHECK(imdb_exec_one(&b, "BEGIN", 5, NULL, 0, &r, &eb) == 0);
    imdb_result_free(&r);
    CHECK(imdb_exec_one(&b, "INSERT INTO u (id, tid, x) VALUES (50, 1, 'b')", 46, NULL, 0, &r, &eb) == 0);
    imdb_result_free(&r);
    static const char *const ac[] = {"SELECT id, x FROM u WHERE id = $1", "INSERT INTO u (id, tid, x) VALUES ($1, 1, 'a')",
                                      "UPDATE u SET x = $1 WHERE id = 50", "DELETE FROM u WHERE id = $1 RETURNING x"};
    for (size_t i = 0; i < sizeof ac / sizeof *ac; i++) {
        txst a0 = txst_of(&g_s), b0 = txst_of(&b);
        CHECK(imdb_prepare(&g_s, "q", ac[i], strlen(ac[i]), &e) == 0 && imdb_describe(&g_s, "q", &d, NULL, NULL, &e) == 0);
        txst a1 = txst_of(&g_s), b1 = txst_of(&b);
        CHECK(txst_eq(&a0, &a1) && txst_eq(&b0, &b1) && db->active == &b.txn);
        imdb_result_free(&d);
        CHECK(imdb_deallocate(&g_s, "q", &e) == 0);
    }
    CHECK(imdb_exec_one(&b, "INSERT INTO u (id, tid, x) VALUES (51, 1, 'b')", 46, NULL, 0, &r, &eb) == 0);
    imdb_result_free(&r);
    CHECK(imdb_exec_one(&b, "COMMIT", 6, NULL, 0, &r, &eb) == 0);
    imdb_result_free(&r);
    CHECK(run_d("INSERT INTO u (id, tid, x) VALUES (61, 1, 'a')") == 0);
    CHECK(count_of("SELECT COUNT(*) FROM u WHERE id IN (50, 51, 61)") == 3);
    imdb_session_close(&b);
    imdb_session_close(&g_s);
    imdb_close(db);
}

/* the 11-25 finding (pgx/pqser.c): a describe before a SERIALIZABLE block's first statement had its catalog rules held to
 * snapshot 0 (every table, view and catalog view refused, 40001). Now held to the snapshot its run takes: a table, a view
 * and a catalog view described, the block left unstarted and undoomed, then run; once started, a table made after its
 * snapshot is refused by the describe as by the run, the block still undoomed by the describe */
static void t_describe_ser_unstarted(void)
{
    imdb_db *db = d_setup(0);
    CHECK(db);
    if (!db) return;
    imdb_session b;
    imdb_session_init(&b, db);
    imdb_err e = {0};
    imdb_result d, r;
    static const char *const q[] = {"SELECT id, x FROM u", "SELECT id, s FROM v",
                                    "SELECT table_name FROM information_schema.tables"};
    for (size_t i = 0; i < sizeof q / sizeof *q; i++) {
        CHECK(run_d("BEGIN ISOLATION LEVEL SERIALIZABLE") == 0);
        CHECK(imdb_prepare(&g_s, "q", q[i], strlen(q[i]), &e) == 0);
        txst s0 = txst_of(&g_s);
        imdb_err ed = {0};
        int drc = imdb_describe(&g_s, "q", &d, NULL, NULL, &ed);
        if (drc) {
            char m[300];
            snprintf(m, sizeof m, "%s: %s", q[i], ed.msg);
            test_fail(__FILE__, __LINE__, m);
        } else {
            CHECK(d.has_rows && d.ncols >= 1);
            imdb_result_free(&d);
        }
        txst s1 = txst_of(&g_s);
        CHECK(txst_eq(&s0, &s1) && !g_s.txn.started && !g_s.txn.doomed);
        CHECK(imdb_execute(&g_s, "q", NULL, 0, &r, &e) == 0);
        imdb_result_free(&r);
        CHECK(run_d("COMMIT") == 0 && imdb_deallocate(&g_s, "q", &e) == 0);
    }
    /* started: a table made after its snapshot refused by the describe (the run's verdict), the block not doomed by it */
    CHECK(run_d("BEGIN ISOLATION LEVEL SERIALIZABLE") == 0 && run_d("SELECT COUNT(*) FROM t") == 0);
    imdb_err eb = {0};
    CHECK(imdb_exec_one(&b, "CREATE TABLE late (id INT64 PRIMARY KEY)", 40, NULL, 0, &r, &eb) == 0);
    imdb_result_free(&r);
    CHECK(imdb_prepare(&g_s, "q", "SELECT id FROM late", 19, &e) == 0);
    imdb_err ed = {0};
    CHECK(imdb_describe(&g_s, "q", &d, NULL, NULL, &ed) == IMDB_ERR_CONFLICT);
    CHECK(!g_s.txn.doomed);
    CHECK(run_d("ROLLBACK") == 0 && imdb_deallocate(&g_s, "q", &e) == 0);
    imdb_session_close(&b);
    imdb_session_close(&g_s);
    imdb_close(db);
}

/* a $n where a run binds its value as a constant (date_trunc's unit, a zone, ROUND's places, an operand beside an ENUM, a
 * divisor): in a SELECT and in an UPDATE's SET and WHERE (no probe there), declared and not; the rule one way: a run with
 * a value accepted, the describe taken, its COLUMNS the run's; ROUND's places alone refused by name (they fix the result's
 * scale at each run: no one answer) */
typedef struct ccase {
    const char *sel, *set, *where; /* a SELECT, an UPDATE's SET and WHERE, each with one $1 */
    uint8_t type;                  /* the run's value's type (TEXT or INT64) */
    const char *text;              /* its TEXT */
    bool named;                    /* refused by name, whatever runs take */
} ccase;
static const ccase k_consts[] = {
    {"SELECT date_trunc($1, ts) AS c FROM t", "UPDATE t SET ts = date_trunc($1, ts) WHERE id = 1",
     "UPDATE t SET b = b WHERE date_trunc($1, ts) <= ts", IMDB_T_TEXT, "day", false},
    {"SELECT date_trunc('day', ts, $1) AS c FROM t", "UPDATE t SET ts = date_trunc('day', ts, $1) WHERE id = 1",
     "UPDATE t SET b = b WHERE date_trunc('day', ts, $1) <= ts", IMDB_T_TEXT, "UTC", false},
    {"SELECT ts AT TIME ZONE $1 AS c FROM t", "UPDATE t SET tl = ts AT TIME ZONE $1 WHERE id = 1",
     "UPDATE t SET b = b WHERE ts AT TIME ZONE $1 >= tl", IMDB_T_TEXT, "UTC", false},
    {"SELECT id FROM t WHERE m = $1 OR id < 0", "UPDATE t SET m = COALESCE(m, $1) WHERE id = 1",
     "UPDATE t SET b = b WHERE m = $1 OR id < 0", IMDB_T_TEXT, "ok", false},
    {"SELECT id FROM t WHERE m IN ($1)", "UPDATE t SET b = m IN ($1) WHERE id = 1", "UPDATE t SET b = b WHERE m IN ($1, 'sad')",
     IMDB_T_TEXT, "ok", false},
    {"SELECT x.id FROM t AS x JOIN t AS y ON x.id = y.id AND x.m = $1", "UPDATE t SET b = (m = $1) WHERE id = 1",
     "UPDATE t SET b = b WHERE NOT (m = $1)", IMDB_T_TEXT, "ok", false},
    {"SELECT d / $1 AS c FROM t", "UPDATE t SET d = d / $1 WHERE id = 1", "UPDATE t SET b = b WHERE d % $1 = 0", IMDB_T_INT64,
     NULL, false},
    {"SELECT f / $1 AS c FROM t", "UPDATE t SET f = f / $1 WHERE id = 1", "UPDATE t SET b = b WHERE NOT ($1 > g)", IMDB_T_INT64,
     NULL, false},
    {"SELECT ROUND(d, $1) AS c FROM t", "UPDATE t SET d = ROUND(d, $1) WHERE id = 1", "UPDATE t SET b = b WHERE ROUND(d, $1) > 0",
     IMDB_T_INT64, NULL, true},
};

static void t_describe_consts(void)
{
    imdb_db *db = d_setup(0);
    CHECK(db);
    if (!db) return;
    int taken = 0, cells = 0;
    for (size_t i = 0; i < sizeof k_consts / sizeof *k_consts; i++)
        for (int f = 0; f < 3; f++)
            for (int decl = 0; decl < 2; decl++) {
                const ccase *c = &k_consts[i];
                const char *q = f == 0 ? c->sel : f == 1 ? c->set : c->where;
                char sql[400], m[900];
                imdb_err e = {0}, ed = {0}, ex = {0};
                imdb_result d, r;
                imdb_result_init(&d);
                imdb_result_init(&r);
                if (decl) {
                    snprintf(sql, sizeof sql, "PREPARE q (%s) AS %s", c->type == IMDB_T_TEXT ? "TEXT" : "INT64", q);
                    CHECK(run_d(sql) == 0);
                } else {
                    CHECK(imdb_prepare(&g_s, "q", q, strlen(q), &e) == 0);
                }
                uint64_t c0 = imdb_heap_ceiling();
                int drc = imdb_describe(&g_s, "q", &d, NULL, NULL, &ed);
                CHECK(imdb_heap_ceiling() == c0 && !g_s.rows_tested);
                imdb_value pv;
                memset(&pv, 0, sizeof pv);
                pv.type = c->type;
                if (c->text) pv.s = (const uint8_t *)c->text, pv.len = strlen(c->text);
                else pv.i = 2;
                CHECK(run_d("BEGIN") == 0);
                int xrc = imdb_execute(&g_s, "q", &pv, 1, &r, &ex);
                CHECK(run_d("ROLLBACK") == 0);
                cells++;
                bool ok;
                if (c->named) ok = drc == IMDB_ERR_UNSUPPORTED && strstr(ed.msg, "ROUND");
                else ok = xrc || !drc;
                if (ok && !drc && !xrc && f == 0) {
                    imdbw_buf bd, br;
                    imdbw_buf_init(&bd);
                    imdbw_buf_init(&br);
                    ok = columns_bytes(&d, &bd, &e) && columns_bytes(&r, &br, &e) && bd.len == br.len && !memcmp(bd.p, br.p, bd.len);
                    imdbw_buf_free(&bd);
                    imdbw_buf_free(&br);
                }
                if (!ok) {
                    snprintf(m, sizeof m, "%s%s: described %d (%s), run %d (%s)", decl ? "declared: " : "", q, drc, ed.msg, xrc,
                             ex.msg);
                    test_fail(__FILE__, __LINE__, m);
                }
                taken += !drc;
                imdb_result_free(&d);
                imdb_result_free(&r);
                CHECK(imdb_deallocate(&g_s, "q", &e) == 0);
            }
    fprintf(stderr, "    %d cells, %d described\n", cells, taken);
    imdb_session_close(&g_s);
    imdb_close(db);
}

/* the gate for declared types (the advisor's): each declared type x each column type x t_bind's nine positions, runs with
 * t_bind's values of the declared type (as a front end decodes them: its type, its scale): whenever one run is accepted
 * the describe is taken, reporting the declared type; a describe refused, every run refused too */
static void pd_val(imdb_value *v, uint8_t t, uint8_t s, int k)
{
    memset(v, 0, sizeof *v);
    v->type = t;
    v->scale = s;
    static const int64_t ints[] = {7, 0, -7, 100000, INT64_MAX};
    static const double fl[] = {1.5, 7.0, -0.1, 0.0, 1e300};
    static const char *const tx[] = {"7", "ok", "", "1.50", "x"};
    if (t == IMDB_T_INT64) v->i = ints[k];
    else if (t == IMDB_T_FLOAT64) v->i = imdb_f64_key(fl[k]);
    else if (t == IMDB_T_TEXT) v->s = (const uint8_t *)tx[k], v->len = strlen(tx[k]);
    else { /* a DECIMAL at the declared scale: 7, 0, -0.07 (its last place), a wide one past 18 digits, 1 */
        __int128 one = imdb_pow10_128(s), w = imdb_pow10_128(20) + 3;
        __int128 x = k == 0 ? 7 * one : k == 1 ? 0 : k == 2 ? -7 : k == 3 ? w : one;
        imdb_dec_set(v, x, imdb_dec_wide(38));
    }
}

static void t_describe_positions_declared(void)
{
    imdb_db *db = d_setup(0);
    CHECK(db);
    if (!db) return;
    static const char *const cols[] = {"INT64", "SMALLINT", "DECIMAL(10,2)", "DECIMAL(38,6)", "FLOAT64", "TEXT", "DECIMAL(38,37)"};
    static const uint8_t ct[] = {IMDB_T_INT64, IMDB_T_INT64, IMDB_T_DECIMAL, IMDB_T_DECIMAL, IMDB_T_FLOAT64, IMDB_T_TEXT, IMDB_T_DECIMAL};
    static const uint8_t cs[] = {0, 0, 2, 6, 0, 0, 37};
    static const uint8_t cw[] = {0, 16, 0, 0, 0, 0, 0};
    static const bool keyable[] = {true, true, true, true, false, true, true};
    enum { NC = sizeof cols / sizeof *cols };
    char sql[600], m[1000];
    for (int c = 0; c < NC; c++) {
        snprintf(sql, sizeof sql, "CREATE TABLE p%d (id INT64 PRIMARY KEY, c %s)", c, cols[c]);
        CHECK(run_d(sql) == 0);
        snprintf(sql, sizeof sql, "INSERT INTO p%d (id) VALUES (1)", c);
        CHECK(run_d(sql) == 0);
        if (keyable[c]) {
            snprintf(sql, sizeof sql, "CREATE TABLE kp%d (c %s PRIMARY KEY, x INT64)", c, cols[c]);
            CHECK(run_d(sql) == 0);
        }
    }
    int cells = 0, taken = 0, vacuous = 0;
    for (int dc = 0; dc < NC; dc++) /* the declared type */
        for (int c = 0; c < NC; c++)
            for (int p = 0; p < 9; p++) {
                if (p == 3 && !keyable[c]) continue;
                char body[300];
                switch (p) {
                case 0: snprintf(body, sizeof body, "INSERT INTO p%d VALUES (500, $1)", c); break;
                case 1: snprintf(body, sizeof body, "UPDATE p%d SET c = $1 WHERE id = 1", c); break;
                case 2: snprintf(body, sizeof body, "SELECT id FROM p%d WHERE c = $1", c); break;
                case 3: snprintf(body, sizeof body, "SELECT x FROM kp%d WHERE c = $1", c); break;
                case 4: snprintf(body, sizeof body, "UPDATE p%d SET c = c WHERE c = $1", c); break;
                case 5: snprintf(body, sizeof body, "DELETE FROM p%d WHERE c = $1 AND id < 0", c); break;
                case 6: snprintf(body, sizeof body, "SELECT id FROM p%d WHERE c BETWEEN $1 AND $1", c); break;
                case 7: snprintf(body, sizeof body, "SELECT id FROM p%d WHERE c IN ($1)", c); break;
                default: snprintf(body, sizeof body, "SELECT a.id FROM p%d AS a JOIN p%d AS b ON a.id = b.id AND a.c = $1", c, c); break;
                }
                snprintf(sql, sizeof sql, "PREPARE q (%s) AS %s", cols[dc], body);
                CHECK(run_d(sql) == 0);
                imdb_err e = {0}, ed = {0};
                imdb_result d;
                imdb_param_desc got[IMDB_MAX_PARAMS];
                uint16_t n = 0;
                int drc = imdb_describe(&g_s, "q", &d, got, &n, &ed);
                imdb_result_free(&d);
                int runs_ok = 0;
                char first[300] = "";
                for (int k = 0; k < 5; k++) {
                    imdb_value pv;
                    imdb_result r;
                    imdb_err ex = {0};
                    pd_val(&pv, ct[dc], cs[dc], k);
                    CHECK(run_d("BEGIN") == 0);
                    int xrc = imdb_execute(&g_s, "q", &pv, 1, &r, &ex);
                    imdb_result_free(&r);
                    (void)run_d("ROLLBACK");
                    if (!xrc) runs_ok++;
                    else if (!first[0]) snprintf(first, sizeof first, "%s", ex.msg);
                }
                cells++;
                taken += !drc;
                vacuous += !drc && !runs_ok;
                if (drc && runs_ok) {
                    snprintf(m, sizeof m, "declared %s, %s: refused (%s) though %d of 5 runs were accepted", cols[dc], body, ed.msg,
                             runs_ok);
                    test_fail(__FILE__, __LINE__, m);
                } else if (!drc && (n != 1 || got[0].type != ct[dc] || got[0].scale != cs[dc] || got[0].width != cw[dc])) {
                    snprintf(m, sizeof m, "declared %s, %s: $1 described as type %u scale %u width %u", cols[dc], body, got[0].type,
                             got[0].scale, got[0].width);
                    test_fail(__FILE__, __LINE__, m);
                }
                CHECK(imdb_deallocate(&g_s, "q", &e) == 0);
            }
    fprintf(stderr, "    %d cells, %d described, %d of them refused by every run (a row's or a value's refusal)\n", cells, taken,
            vacuous);
    CHECK(cells == 7 * 62);
    imdb_session_close(&g_s);
    imdb_close(db);
}

/* the gate past numbers and TEXT (the advisor's): every other type of column x the tree positions (IN, OR, a join's ON,
 * a simple CASE's WHEN, NULLIF, COALESCE, || beside a BYTEA, IS NULL OR) and VALUES and SET, each $1 undeclared, declared
 * as the column's type and declared TEXT; runs with two values of the mode's type: a run accepted, the describe taken;
 * undeclared, the column's type described */
static void ty_val(imdb_value *v, uint8_t t, uint16_t eid, int k)
{
    static const uint8_t u16[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const char *const tx[] = {"2026-11-24 10:00:00", "ok"};
    memset(v, 0, sizeof *v);
    v->type = t;
    switch (t) {
    case IMDB_T_UUID: v->s = u16, v->len = 16; break;
    case IMDB_T_BYTEA: v->s = (const uint8_t *)"\xff", v->len = k ? 1 : 0; break;
    case IMDB_T_TEXT: v->s = (const uint8_t *)tx[k], v->len = strlen(tx[k]); break;
    case IMDB_T_ENUM: /* the API's form (its type's id and the ordinal of 'ok'), then the wire's (a label as TEXT) */
        if (!k) v->eid = eid, v->i = 1;
        else v->type = IMDB_T_TEXT, v->s = (const uint8_t *)"sad", v->len = 3;
        break;
    case IMDB_T_INTERVAL: v->i = k ? 1000000 : 0, v->iv.mon = k, v->iv.day = 2; break;
    case IMDB_T_BOOL: v->i = k; break;
    case IMDB_T_DATE: v->i = k ? 20000 : 0; break;
    case IMDB_T_TIME: v->i = k ? 3600000000LL : 0; break;
    default: v->i = k ? 1700000000000000LL : 0; break; /* TIMESTAMP, TIMESTAMPTZ */
    }
}

static void t_describe_types(void)
{
    imdb_db *db = d_setup(0);
    CHECK(db);
    if (!db) return;
    uint32_t mood = 0;
    for (uint32_t i = 0; i < db->nenums; i++)
        if (imdb_enum_def(db, i + 1) && !strcmp(imdb_enum_def(db, i + 1)->name, "mood")) mood = i + 1;
    static const char *const col[] = {"tl", "ts", "dt", "tm", "u", "bb", "b", "iv", "m"};
    static const char *const tyn[] = {"TIMESTAMP", "TIMESTAMPTZ", "DATE", "TIME", "UUID", "BYTEA", "BOOL", "INTERVAL", "mood"};
    static const uint8_t ty[] = {IMDB_T_TIMESTAMP, IMDB_T_TIMESTAMPTZ, IMDB_T_DATE, IMDB_T_TIME, IMDB_T_UUID, IMDB_T_BYTEA,
                                 IMDB_T_BOOL, IMDB_T_INTERVAL, IMDB_T_ENUM};
    static const char *const pos[] = {"SELECT id FROM t WHERE @ IN ($1)", "SELECT id FROM t WHERE @ = $1 OR id < 0",
                                      "SELECT a.id FROM t AS a JOIN t AS b ON a.id = b.id AND a.@ = $1",
                                      "SELECT CASE @ WHEN $1 THEN 1 ELSE 0 END AS k FROM t", "SELECT NULLIF(@, $1) AS k FROM t",
                                      "SELECT COALESCE(@, $1) AS k FROM t", "SELECT id FROM t WHERE $1 IS NULL OR @ = $1",
                                      "SELECT id FROM t WHERE @ = $1", "INSERT INTO t (id, @) VALUES (900, $1)",
                                      "UPDATE t SET @ = $1 WHERE id = 1", "SELECT @ || $1 AS k FROM t"};
    int cells = 0, taken = 0, vacuous = 0;
    char q[300], sql[400], m[1000];
    for (size_t c = 0; c < sizeof col / sizeof *col; c++)
        for (size_t p = 0; p < sizeof pos / sizeof *pos; p++)
            for (int mode = 0; mode < 3; mode++) { /* undeclared, declared the column's type, declared TEXT */
                if (p == 10 && ty[c] != IMDB_T_BYTEA) continue;
                { /* @ -> the column's name */
                    size_t o = 0;
                    for (const char *s = pos[p]; *s && o + 8 < sizeof q; s++)
                        if (*s == '@') o += (size_t)snprintf(q + o, sizeof q - o, "%s", col[c]);
                        else q[o++] = *s;
                    q[o] = 0;
                }
                if (mode) snprintf(sql, sizeof sql, "PREPARE q (%s) AS %s", mode == 1 ? tyn[c] : "TEXT", q);
                else snprintf(sql, sizeof sql, "PREPARE q AS %s", q);
                CHECK(run_d(sql) == 0);
                imdb_err e = {0}, ed = {0};
                imdb_result d;
                imdb_param_desc got[IMDB_MAX_PARAMS];
                uint16_t n = 0;
                int drc = imdb_describe(&g_s, "q", &d, got, &n, &ed);
                imdb_result_free(&d);
                int ok = 0;
                char why[300] = "";
                for (int k = 0; k < 2; k++) {
                    imdb_value pv;
                    imdb_result r;
                    imdb_err ex = {0};
                    ty_val(&pv, mode == 2 ? IMDB_T_TEXT : ty[c], (uint16_t)mood, k);
                    CHECK(run_d("BEGIN") == 0);
                    int xrc = imdb_execute(&g_s, "q", &pv, 1, &r, &ex);
                    imdb_result_free(&r);
                    (void)run_d("ROLLBACK");
                    ok += !xrc;
                    if (xrc && !why[0]) snprintf(why, sizeof why, "%s", ex.msg);
                }
                cells++;
                taken += !drc;
                if (!drc && !ok) vacuous++, fprintf(stderr, "    taken, every run refused: %s (%s)\n", sql, why);
                if (drc && ok) {
                    snprintf(m, sizeof m, "%s: refused (%s) though %d of 2 runs were accepted", sql, ed.msg, ok);
                    test_fail(__FILE__, __LINE__, m);
                } else if (!drc && mode == 0 && (n != 1 || got[0].type != ty[c] || (ty[c] == IMDB_T_ENUM && got[0].eid != mood))) {
                    snprintf(m, sizeof m, "%s: $1 described as type %u (the column's %u)", sql, n ? got[0].type : 0, ty[c]);
                    test_fail(__FILE__, __LINE__, m);
                }
                CHECK(imdb_deallocate(&g_s, "q", &e) == 0);
            }
    fprintf(stderr, "    %d cells, %d described, %d taken where every run was refused\n", cells, taken, vacuous);
    imdb_session_close(&g_s);
    imdb_close(db);
}

/* imdb_prepare_ex (the extended protocol's Parse): each field rule refused by name with nothing prepared; a hole (type
 * 0) left to its uses, SHOW PREPARED's "unknown"; an ENUM by its id, kept by its name and resolved again at each use; the
 * declared corpus through it, one verdict each with PREPARE's */
static int ex_types(const char *decl, uint32_t mood, imdb_param_desc *d)
{
    memset(d, 0, sizeof *d);
    if (!strcmp(decl, "INT64")) d->type = IMDB_T_INT64;
    else if (!strcmp(decl, "SMALLINT")) d->type = IMDB_T_INT64, d->width = 16;
    else if (!strcmp(decl, "TEXT")) d->type = IMDB_T_TEXT;
    else if (!strcmp(decl, "FLOAT64")) d->type = IMDB_T_FLOAT64;
    else if (!strcmp(decl, "DECIMAL(10,2)")) d->type = IMDB_T_DECIMAL, d->scale = 2;
    else if (!strcmp(decl, "mood")) d->type = IMDB_T_ENUM, d->eid = (uint16_t)mood;
    else return -1;
    return 0;
}

/* the session's prepared statements, as SHOW PREPARED lists them */
static int64_t prep_count(void)
{
    imdb_result r;
    imdb_err e = {0};
    if (imdb_exec_one(&g_s, "SHOW PREPARED", 13, NULL, 0, &r, &e)) return -1;
    int64_t n = (int64_t)r.nrows;
    imdb_result_free(&r);
    return n;
}

static void t_describe_prepare_ex(void)
{
    imdb_db *db = d_setup(0);
    CHECK(db);
    if (!db) return;
    uint32_t mood = 0;
    for (uint32_t i = 0; i < db->nenums; i++)
        if (imdb_enum_def(db, i + 1) && !strcmp(imdb_enum_def(db, i + 1)->name, "mood")) mood = i + 1;
    imdb_err e = {0};
    imdb_result d;
    char m[900];
    const char *q1 = "SELECT id FROM t WHERE id = $1";
    CHECK(run_d("CREATE TYPE gone_e AS ENUM ('a')") == 0);
    uint32_t gone = 0;
    for (uint32_t i = 0; i < db->nenums; i++)
        if (imdb_enum_def(db, i + 1) && !strcmp(imdb_enum_def(db, i + 1)->name, "gone_e")) gone = i + 1;
    CHECK(gone && run_d("DROP TYPE gone_e") == 0);
    const imdb_param_desc bad[] = {{99, 0, 0, 0}, {IMDB_T_INT64, 2, 0, 0}, {IMDB_T_DECIMAL, 2, 16, 0}, {IMDB_T_INT64, 0, 8, 0},
                                   {IMDB_T_DECIMAL, 39, 0, 0}, {IMDB_T_TEXT, 0, 0, 1}, {IMDB_T_ENUM, 0, 0, 999},
                                   {0, 1, 0, 0}, {IMDB_T_ENUM, 0, 0, (uint16_t)gone}, {IMDB_T_ENUM, 0, 0, 0}};
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        imdb_err eb = {0};
        int rc = imdb_prepare_ex(&g_s, "q", q1, strlen(q1), &bad[i], 1, &eb);
        int64_t np = count_of("SELECT 1") >= 0 ? prep_count() : -1;
        if (!rc || !strstr(eb.msg, "parameter $1") || np) {
            snprintf(m, sizeof m, "bad type %zu: %d (%s), %lld prepared", i, rc, eb.msg, (long long)np);
            test_fail(__FILE__, __LINE__, m);
            (void)imdb_deallocate(&g_s, "q", &eb);
        }
    }
    {
        imdb_err eb = {0};
        imdb_param_desc many[IMDB_MAX_PARAMS + 1];
        memset(many, 0, sizeof many);
        CHECK(imdb_prepare_ex(&g_s, "q", q1, strlen(q1), many, IMDB_MAX_PARAMS + 1, &eb) == IMDB_ERR_LIMIT);
        CHECK(imdb_prepare_ex(&g_s, "Q", q1, strlen(q1), NULL, 0, &eb) != 0); /* the name's rules, PREPARE's */
    }
    /* a hole: $2 by its use (g SMALLINT), the others as declared */
    const imdb_param_desc h[] = {{IMDB_T_INT64, 0, 0, 0}, {0, 0, 0, 0}, {IMDB_T_TEXT, 0, 0, 0}};
    const char *q3 = "SELECT id FROM t WHERE id = $1 AND g = $2 AND s = $3";
    imdb_param_desc got[IMDB_MAX_PARAMS];
    uint16_t n = 0;
    CHECK(imdb_prepare_ex(&g_s, "q", q3, strlen(q3), h, 3, &e) == 0);
    CHECK(imdb_describe(&g_s, "q", &d, got, &n, &e) == 0 && n == 3 && got[0].type == IMDB_T_INT64 && got[1].type == IMDB_T_INT64 &&
          got[1].width == 16 && got[2].type == IMDB_T_TEXT);
    imdb_result_free(&d);
    imdb_value pv[3];
    for (int k = 0; k < 3; k++) value_of(&got[k], &pv[k]);
    imdb_result r;
    CHECK(imdb_execute(&g_s, "q", pv, 3, &r, &e) == 0 && r.nrows == 0); /* id 1 has g 1 and s 'one': 'ok' matches none */
    imdb_result_free(&r);
    CHECK(run_d("EXECUTE q (1, 1, 'one')") == 0); /* the hole's literal by its own type */
    CHECK(count_of("SELECT COUNT(*) FROM t WHERE id = 1 AND g = 1 AND s = 'one'") == 1);
    imdb_result sp;
    imdb_err es = {0};
    CHECK(imdb_exec_one(&g_s, "SHOW PREPARED", 13, NULL, 0, &sp, &es) == 0 && sp.nrows == 1 && sp.cells[1].v.len == 20 &&
          !memcmp(sp.cells[1].v.s, "INT64, unknown, TEXT", 20));
    imdb_result_free(&sp);
    CHECK(imdb_deallocate(&g_s, "q", &e) == 0);
    /* an ENUM by its id; SHOW PREPARED names it; after its type is dropped and made again, the new one by its name */
    CHECK(run_d("CREATE TYPE tmp_e AS ENUM ('x', 'y')") == 0);
    uint32_t te = 0;
    for (uint32_t i = 0; i < db->nenums; i++) {
        const imdb_enumdef *ed = imdb_enum_def(db, i + 1);
        if (ed && !strcmp(ed->name, "tmp_e")) te = i + 1;
    }
    const imdb_param_desc en[] = {{IMDB_T_ENUM, 0, 0, (uint16_t)te}};
    const char *qe = "SELECT CAST($1 AS TEXT) AS c";
    CHECK(imdb_prepare_ex(&g_s, "q", qe, strlen(qe), en, 1, &e) == 0);
    CHECK(imdb_describe(&g_s, "q", &d, got, &n, &e) == 0 && n == 1 && got[0].type == IMDB_T_ENUM && got[0].eid == te);
    imdb_result_free(&d);
    CHECK(imdb_exec_one(&g_s, "SHOW PREPARED", 13, NULL, 0, &sp, &es) == 0 && sp.nrows == 1 && sp.cells[1].v.len == 5 &&
          !memcmp(sp.cells[1].v.s, "tmp_e", 5));
    imdb_result_free(&sp);
    CHECK(run_d("DROP TYPE tmp_e") == 0 && run_d("CREATE TYPE tmp_e AS ENUM ('z')") == 0);
    uint32_t te2 = 0;
    for (uint32_t i = 0; i < db->nenums; i++) {
        const imdb_enumdef *ed = imdb_enum_def(db, i + 1);
        if (ed && !strcmp(ed->name, "tmp_e") && i + 1 != te) te2 = i + 1;
    }
    CHECK(te2 && imdb_describe(&g_s, "q", &d, got, &n, &e) == 0 && got[0].eid == te2);
    imdb_result_free(&d);
    {
        imdb_err eo = {0}; /* the old id: its name now another type's */
        const imdb_param_desc old[] = {{IMDB_T_ENUM, 0, 0, (uint16_t)te}};
        CHECK(imdb_prepare_ex(&g_s, "q2", qe, strlen(qe), old, 1, &eo) == IMDB_ERR_NOTFOUND && strstr(eo.msg, "parameter $1"));
    }
    imdb_value ev;
    memset(&ev, 0, sizeof ev);
    ev.type = IMDB_T_ENUM, ev.eid = (uint16_t)te2, ev.i = 0;
    CHECK(imdb_execute(&g_s, "q", &ev, 1, &r, &e) == 0 && r.nrows == 1);
    imdb_result_free(&r);
    CHECK(imdb_deallocate(&g_s, "q", &e) == 0);
    /* the declared corpus: PREPARE's verdict and types through imdb_prepare_ex */
    int same = 0;
    for (size_t i = 0; i < sizeof k_declared / sizeof *k_declared; i++) {
        const dclcase *c = &k_declared[i];
        const char *lp = strchr(c->sql, '('), *as = strstr(c->sql, ") AS ");
        char decl[40];
        snprintf(decl, sizeof decl, "%.*s", (int)(as - lp - 1), lp + 1);
        imdb_param_desc dt[2];
        if (strchr(decl, ',') && strncmp(decl, "DECIMAL", 7)) continue; /* one declared type alone */
        if (ex_types(decl, mood, &dt[0])) {
            snprintf(m, sizeof m, "%s: no descriptor for %s", c->sql, decl);
            test_fail(__FILE__, __LINE__, m);
            continue;
        }
        const char *body = as + 5;
        imdb_err ed = {0};
        CHECK(imdb_prepare_ex(&g_s, "q", body, strlen(body), dt, 1, &e) == 0);
        int drc = imdb_describe(&g_s, "q", &d, got, &n, &ed);
        imdb_result_free(&d);
        bool ok = (drc == 0) == c->ok && (drc || (n == c->n && got[0].type == c->want[0].type && got[0].scale == c->want[0].scale &&
                                                  got[0].width == c->want[0].width));
        if (!ok) {
            snprintf(m, sizeof m, "imdb_prepare_ex %s: described %d (%s), PREPARE's %s", c->sql, drc, ed.msg, c->ok ? "taken" : "refused");
            test_fail(__FILE__, __LINE__, m);
        }
        same += ok;
        CHECK(imdb_deallocate(&g_s, "q", &e) == 0);
    }
    fprintf(stderr, "    %d of the declared corpus through imdb_prepare_ex as through PREPARE\n", same);
    imdb_session_close(&g_s);
    imdb_close(db);
}

/* a write's describe over a table whose rows a write computes and checks (a generated column 100 / v, a CHECK v > 0, a
 * FOREIGN KEY, a VARCHAR(4)): typed, nothing computed on the placeholders (a zero v would divide by zero), each run with
 * values taken; the bound of $n: $256 described, $257 and $65535 refused at PREPARE */
static void t_describe_constraints(void)
{
    imdb_db *db = d_setup(0);
    CHECK(db);
    if (!db) return;
    CHECK(run_d("CREATE TABLE ck (id INT64 PRIMARY KEY, v INT64 CHECK (v > 0), g INT64 GENERATED ALWAYS AS (100 / v) STORED, "
                "r INT64 REFERENCES u (id), s VARCHAR(4))") == 0);
    CHECK(run_d("INSERT INTO ck (id, v, r, s) VALUES (1, 5, 1, 'a')") == 0);
    static const pcase k[] = {
        {"INSERT INTO ck (id, v, r, s) VALUES ($1, $2, $3, $4)", 4,
         {{IMDB_T_INT64, 0, 0, 0}, {IMDB_T_INT64, 0, 0, 0}, {IMDB_T_INT64, 0, 0, 0}}},
        {"UPDATE ck SET v = $1 WHERE id = 1", 1, {{IMDB_T_INT64, 0, 0, 0}}},
        {"UPDATE ck SET s = $1, r = $2 WHERE id = $3 RETURNING g", 3, {{IMDB_T_TEXT, 0, 0, 0}, {IMDB_T_INT64, 0, 0, 0}, {IMDB_T_INT64, 0, 0, 0}}},
        {"INSERT INTO ck (id, v) VALUES ($1, $2 * 2) RETURNING g", 2, {{IMDB_T_INT64, 0, 0, 0}, {IMDB_T_INT64, 0, 0, 0}}},
        {"DELETE FROM u WHERE id = $1", 1, {{IMDB_T_INT64, 0, 0, 0}}}, /* a parent: the FOREIGN KEY's check a run's */
    };
    char m[900];
    for (size_t i = 0; i < sizeof k / sizeof *k; i++) {
        imdb_err e = {0}, ex = {0};
        imdb_result d, r;
        imdb_result_init(&r);
        imdb_param_desc got[IMDB_MAX_PARAMS];
        uint16_t n = 0;
        int drc = imdb_prepare(&g_s, "q", k[i].sql, strlen(k[i].sql), &e) || imdb_describe(&g_s, "q", &d, got, &n, &e);
        if (drc || g_s.rows_tested) {
            snprintf(m, sizeof m, "%s: %s (%llu rows tested)", k[i].sql, e.msg, (unsigned long long)g_s.rows_tested);
            test_fail(__FILE__, __LINE__, m);
            (void)imdb_deallocate(&g_s, "q", &e);
            continue;
        }
        bool same = n == k[i].n;
        for (uint16_t j = 0; same && j < n && j < 3; j++) same = got[j].type == k[i].want[j].type;
        if (n == 4) same = same && got[3].type == IMDB_T_TEXT;
        if (!same) {
            snprintf(m, sizeof m, "%s: %u parameters, $1 type %u", k[i].sql, n, n ? got[0].type : 0);
            test_fail(__FILE__, __LINE__, m);
        }
        imdb_value pv[4];
        for (uint16_t j = 0; j < n && j < 4; j++) value_of(&got[j], &pv[j]);
        if (i == 0 || i == 3) pv[0].i = 700 + (int64_t)i; /* a new key; v 1, r 1 (u's), s 'ok' */
        if (i == 2) pv[2].i = 1;
        if (i == 4) pv[0].i = 1; /* u's row 1, which ck references: the run refused by its FOREIGN KEY, a row's refusal */
        CHECK(run_d("BEGIN") == 0);
        int xrc = imdb_execute(&g_s, "q", pv, n, &r, &ex);
        (void)run_d("ROLLBACK");
        if ((i == 4) != (xrc != 0)) {
            snprintf(m, sizeof m, "%s: a run %s (%s)", k[i].sql, xrc ? "refused" : "taken", ex.msg);
            test_fail(__FILE__, __LINE__, m);
        }
        imdb_result_free(&d);
        imdb_result_free(&r);
        CHECK(imdb_deallocate(&g_s, "q", &e) == 0);
    }
    /* declared past the greatest $n: each listed, as PostgreSQL's ParameterDescription lists them */
    {
        imdb_err ed = {0};
        imdb_result dd;
        imdb_param_desc pd[IMDB_MAX_PARAMS];
        uint16_t np = 0;
        CHECK(run_d("PREPARE pp (INT64, TEXT, DATE) AS SELECT id FROM t WHERE id = $1") == 0);
        CHECK(imdb_describe(&g_s, "pp", &dd, pd, &np, &ed) == 0 && np == 3 && pd[1].type == IMDB_T_TEXT && pd[2].type == IMDB_T_DATE);
        imdb_result_free(&dd);
        CHECK(imdb_deallocate(&g_s, "pp", &ed) == 0);
    }
    /* the bound: $256 the last, its descriptor the array's last entry; past it refused at PREPARE */
    imdb_err e = {0};
    imdb_result d;
    imdb_param_desc got[IMDB_MAX_PARAMS];
    uint16_t n = 0;
    CHECK(imdb_prepare(&g_s, "b", "SELECT id FROM t WHERE id = $256", 32, &e) == 0);
    CHECK(imdb_describe(&g_s, "b", &d, got, &n, &e) == 0 && n == IMDB_MAX_PARAMS && got[255].type == IMDB_T_INT64 && !got[0].type);
    imdb_result_free(&d);
    CHECK(imdb_describe(&g_s, "b", &d, NULL, &n, &e) == 0 && n == IMDB_MAX_PARAMS); /* its own array */
    imdb_result_free(&d);
    CHECK(imdb_deallocate(&g_s, "b", &e) == 0);
    imdb_err e2 = {0}, e3 = {0};
    CHECK(imdb_prepare(&g_s, "b", "SELECT id FROM t WHERE id = $257", 32, &e2) != 0 && strstr(e2.msg, "$1..$256"));
    CHECK(imdb_prepare(&g_s, "b", "SELECT id FROM t WHERE id = $65535", 34, &e3) != 0);
    CHECK(prep_count() == 0);
    imdb_session_close(&g_s);
    imdb_close(db);
}

/* an undecided $n (no use gives it a type: described 0, unknown) is answered as bound TEXT (the front end's rule for an
 * unknown parameter where nothing decides; CASE's and COALESCE's of them alone TEXT, as PostgreSQL resolves its unknowns):
 * a run with TEXT values taken, the describe taken and its COLUMNS the run's; a run with another type may differ (an API
 * caller's INT64 into SELECT $1 is an INT64 column: the describe cannot know it, the oracle's check exempts it) */
static void t_describe_unknown(void)
{
    imdb_db *db = d_setup(0);
    CHECK(db);
    if (!db) return;
    static const char *const q[] = {"SELECT $1 + $2 AS c", "SELECT id FROM t WHERE $1 = $2", "SELECT id FROM t WHERE $1 BETWEEN $2 AND $3",
                                    "SELECT CASE WHEN id > 0 THEN $1 ELSE $2 END AS c FROM t", "SELECT COALESCE($1, $2) AS c",
                                    "SELECT $1 AS c", "SELECT $1 * 2 AS c", "SELECT -$1 AS c", "SELECT ABS($1) AS c",
                                    "SELECT $1 < $2 AS c", "SELECT id FROM t WHERE $1 IN ($2, $3)", "SELECT NULLIF($1, $2) AS c",
                                    "SELECT $1 || $2 AS c", "SELECT CASE $1 WHEN $2 THEN 1 END AS c", "SELECT COALESCE($1, $2, s) AS c FROM t",
                                    "SELECT LENGTH($1) + $2 AS c", "SELECT $1 AS a, $1 AS b"};
    char m[900];
    int agreed = 0;
    for (size_t i = 0; i < sizeof q / sizeof *q; i++) {
        imdb_err e = {0}, ed = {0}, ex = {0};
        imdb_result d, r;
        imdb_result_init(&d);
        imdb_result_init(&r);
        imdb_param_desc got[IMDB_MAX_PARAMS];
        uint16_t n = 0;
        CHECK(imdb_prepare(&g_s, "q", q[i], strlen(q[i]), &e) == 0);
        int drc = imdb_describe(&g_s, "q", &d, got, &n, &ed);
        imdb_value pv[3];
        static const char *const tv[] = {"3", "4", "5"};
        for (int k = 0; k < 3; k++) { /* each undecided one TEXT; a decided one its type's value */
            if (!drc && k < n && got[k].type && got[k].type != IMDB_T_TEXT) value_of(&got[k], &pv[k]);
            else memset(&pv[k], 0, sizeof pv[k]), pv[k].type = IMDB_T_TEXT, pv[k].s = (const uint8_t *)tv[k], pv[k].len = 1;
        }
        int xrc = imdb_execute(&g_s, "q", pv, n, &r, &ex);
        imdbw_buf bd, br;
        imdbw_buf_init(&bd);
        imdbw_buf_init(&br);
        bool ok = xrc || (!drc && columns_bytes(&d, &bd, &e) && columns_bytes(&r, &br, &e) && bd.len == br.len && !memcmp(bd.p, br.p, bd.len));
        if (!ok) {
            snprintf(m, sizeof m, "%s: described %d (%s) col %u, a run of TEXT values %d (%s) col %u", q[i], drc, ed.msg,
                     d.ncols ? d.ctype[0] : 0, xrc, ex.msg, r.ncols ? r.ctype[0] : 0);
            test_fail(__FILE__, __LINE__, m);
        }
        for (uint16_t k = 0; !drc && k < n; k++) /* undecided or TEXT: the client binds it as TEXT */
            if (got[k].type && got[k].type != IMDB_T_TEXT && got[k].type != IMDB_T_INT64 && got[k].type != IMDB_T_BOOL) {
                snprintf(m, sizeof m, "%s: $%u described as %u", q[i], k + 1u, got[k].type);
                test_fail(__FILE__, __LINE__, m);
            }
        agreed += ok;
        imdbw_buf_free(&bd);
        imdbw_buf_free(&br);
        imdb_result_free(&d);
        imdb_result_free(&r);
        CHECK(imdb_deallocate(&g_s, "q", &e) == 0);
    }
    CHECK(agreed == (int)(sizeof q / sizeof *q));
    imdb_session_close(&g_s);
    imdb_close(db);
}

/* N2a slice 2: a $n's text by its described type (imdb_param_desc: the front end's text-format parameters): each type's
 * text forms, run against row 1 of t (each finds it, as its literal twin does), BOOL's PostgreSQL forms, an undecided $n
 * TEXT, and the refusals (a digit past the scale, no BOOL, no number, an empty text for a number) */
static void t_describe_text_params(void)
{
    imdb_db *db = d_setup(0);
    CHECK(db);
    if (!db) return;
    static const struct { const char *q, *txt; bool ok; } k[] = {
        {"SELECT id FROM t WHERE id = $1", "1", true},          {"SELECT id FROM t WHERE id = $1", " 1", false},
        {"SELECT id FROM t WHERE g = $1", "1", true},           {"SELECT id FROM t WHERE n = $1", "10", true},
        {"SELECT id FROM t WHERE d = $1", "1.50", true},        {"SELECT id FROM t WHERE d = $1", "1.5", true},
        {"SELECT id FROM t WHERE d = $1", "1.505", false},      {"SELECT id FROM t WHERE w = $1", "123456789012345678901234567890.123456", true},
        {"SELECT id FROM t WHERE f = $1", "1.5", true},         {"SELECT id FROM t WHERE b = $1", "t", true},
        {"SELECT id FROM t WHERE b = $1", "TRUE", true},        {"SELECT id FROM t WHERE b = $1", "yes", true},
        {"SELECT id FROM t WHERE b = $1", "on", true},          {"SELECT id FROM t WHERE b = $1", "1", true},
        {"SELECT id FROM t WHERE b = $1", " tr ", true},        {"SELECT id FROM t WHERE b = $1", "maybe", false},
        {"SELECT id FROM t WHERE b = $1", "o", false},          {"SELECT id FROM t WHERE ts = $1", "2026-11-24 10:00:00+00", true},
        {"SELECT id FROM t WHERE tl = $1", "2026-11-24 10:00:00", true}, {"SELECT id FROM t WHERE dt = $1", "2026-11-24", true},
        {"SELECT id FROM t WHERE tm = $1", "10:00:00", true},   {"SELECT id FROM t WHERE m = $1", "ok", true},
        {"SELECT id FROM t WHERE m = $1", "meh", false},        {"SELECT id FROM t WHERE u = $1", "00000000-0000-0000-0000-000000000001", true},
        {"SELECT id FROM t WHERE bb = $1", "\\x00ff", true},     {"SELECT id FROM t WHERE iv = $1", "1 day", true},
        {"SELECT id FROM t WHERE s = $1", "one", true},         {"SELECT id FROM t WHERE id = $1", "x", false},
        {"SELECT id FROM t WHERE id = $1", "", false},
    };
    char m[600];
    for (size_t i = 0; i < sizeof k / sizeof *k; i++) {
        imdb_err e = {0}, et = {0}, ex = {0};
        imdb_result d, r;
        imdb_result_init(&r);
        imdb_param_desc pd[IMDB_MAX_PARAMS];
        uint16_t n = 0;
        CHECK(imdb_prepare(&g_s, "q", k[i].q, strlen(k[i].q), &e) == 0 && imdb_describe(&g_s, "q", &d, pd, &n, &e) == 0 && n == 1);
        imdb_result_free(&d);
        uint8_t buf[256];
        imdb_value v;
        int trc = imdb_param_from_text(&g_s, &pd[0], k[i].txt, (uint32_t)strlen(k[i].txt), buf, &v, &et);
        int xrc = trc ? trc : imdb_execute(&g_s, "q", &v, 1, &r, &ex);
        bool found = !xrc && r.nrows == 1 && r.cells[0].v.i == 1;
        if (found != k[i].ok) {
            snprintf(m, sizeof m, "%s with '%s': %s (%s%s), want %s", k[i].q, k[i].txt, found ? "found row 1" : "not", et.msg, ex.msg,
                     k[i].ok ? "row 1" : "a refusal");
            test_fail(__FILE__, __LINE__, m);
        }
        imdb_result_free(&r);
        CHECK(imdb_deallocate(&g_s, "q", &e) == 0);
    }
    /* an undecided $n: TEXT */
    imdb_err e = {0};
    imdb_result d, r;
    imdb_param_desc pd[IMDB_MAX_PARAMS];
    uint16_t n = 0;
    CHECK(imdb_prepare(&g_s, "q", "SELECT $1 AS c", 14, &e) == 0 && imdb_describe(&g_s, "q", &d, pd, &n, &e) == 0 && !pd[0].type);
    imdb_result_free(&d);
    imdb_value v;
    uint8_t buf[8];
    CHECK(imdb_param_from_text(&g_s, &pd[0], "42", 2, buf, &v, &e) == 0 && v.type == IMDB_T_TEXT);
    CHECK(imdb_execute(&g_s, "q", &v, 1, &r, &e) == 0 && r.nrows == 1 && r.ctype[0] == IMDB_T_TEXT && r.cells[0].v.len == 2);
    imdb_result_free(&r);
    CHECK(imdb_deallocate(&g_s, "q", &e) == 0);
    imdb_session_close(&g_s);
    imdb_close(db);
}
/* s101 (D40 #22): a describe's columns' origins, RowDescription's table OID and attribute number: a plain column of one
 * base table its table's imdb_pg_oid and its position + 1 (pg_attribute's numbers), a star's every column; s106: a join's
 * column its side's, a derived table's and a WITH's carried from inside, a view's the view's own (PostgreSQL's rules); an
 * expression, an aggregate, a window function and a set operation's column none (0) */
static bool origins_are(const char *sql, uint16_t n, const uint32_t *rel, const uint16_t *att)
{
    imdb_err e = {0};
    imdb_result d;
    imdb_result_init(&d);
    bool ok = !imdb_prepare(&g_s, "o", sql, strlen(sql), &e) && !imdb_describe(&g_s, "o", &d, NULL, NULL, &e) && d.ncols == n;
    for (uint16_t i = 0; ok && i < n; i++) ok = d.corel[i] == rel[i] && d.catt[i] == att[i];
    if (!ok) {
        fprintf(stderr, "    origins of %s: %s (%u columns)", sql, e.msg, (unsigned)d.ncols);
        for (uint16_t i = 0; i < d.ncols && i < 8; i++) fprintf(stderr, " %u.%u", d.corel[i], (unsigned)d.catt[i]);
        fprintf(stderr, "\n");
    }
    imdb_result_free(&d);
    imdb_deallocate(&g_s, "o", &e);
    return ok;
}

static void t_describe_origins(void)
{
    imdb_db *db = d_setup(0);
    CHECK(db);
    if (!db) return;
    const imdb_table *t = imdb_table_by_name(db, "t"), *u = imdb_table_by_name(db, "u");
    CHECK(t && u);
    if (t && u) {
        uint32_t to = imdb_pg_oid(IMDB_PGOID_TABLE, t->s.id, 0), uo = imdb_pg_oid(IMDB_PGOID_TABLE, u->s.id, 0);
        const uint32_t r1[] = {to, to, 0}, r2[] = {uo, uo, uo}, z[] = {0, 0, 0};
        const uint16_t a1[] = {4, 1, 0}, a2[] = {1, 2, 3}, za[] = {0, 0, 0};
        CHECK(origins_are("SELECT s, id, g + 1 FROM t", 3, r1, a1));
        CHECK(origins_are("SELECT * FROM u", 3, r2, a2));
        CHECK(origins_are("SELECT COUNT(*), MAX(id) FROM t", 2, z, za));
        uint32_t vo = 0;
        for (uint32_t i = 0; i < db->nviews; i++)
            if (!strcmp(db->views[i].name, "v")) vo = imdb_pg_oid(IMDB_PGOID_VIEW, db->views[i].id, 0);
        CHECK(vo != 0);
        const uint32_t rv[] = {vo, vo}, rj[] = {to, uo}, rq[] = {uo};
        const uint16_t av[] = {1, 2}, aj[] = {1, 3}, aq[] = {3}, aw1[] = {1};
        CHECK(origins_are("SELECT id, s FROM v", 2, rv, av)); /* s106: the view's own */
        CHECK(origins_are("SELECT t.id, u.x FROM t JOIN u ON u.tid = t.id", 2, rj, aj)); /* s106: each side's */
        CHECK(origins_are("SELECT x FROM (SELECT x FROM u) AS q", 1, rq, aq)); /* s106: carried from inside */
        const uint32_t rw[] = {to, 0};
        const uint16_t aw[] = {1, 0};
        CHECK(origins_are("SELECT id, ROW_NUMBER() OVER (ORDER BY id) FROM t", 2, rw, aw)); /* the window's column none */
        CHECK(origins_are("SELECT id FROM t UNION SELECT id FROM u", 1, z, za));
        const uint32_t rwu[] = {uo};
        CHECK(origins_are("WITH w AS (SELECT id FROM u) SELECT id FROM w", 1, rwu, aw1)); /* s106: carried */
        CHECK(origins_are("SELECT q.n FROM (SELECT id + 1 AS n FROM u) AS q", 1, z, za)); /* an expression inside: none */
    }
    imdb_session_close(&g_s);
    imdb_close(db);
}

const test_case describe_tests[] = {
    {"describe_corpus", t_describe_corpus},
    {"describe_lake", t_describe_lake},
    {"describe_rules", t_describe_rules},
    {"describe_params", t_describe_params},
    {"describe_writes", t_describe_writes},
    {"describe_writes_lake", t_describe_writes_lake},
    {"describe_gates", t_describe_gates},
    {"describe_positions", t_describe_positions},
    {"describe_positions_declared", t_describe_positions_declared},
    {"describe_declared", t_describe_declared},
    {"describe_txn", t_describe_txn},
    {"describe_ser_unstarted", t_describe_ser_unstarted},
    {"describe_consts", t_describe_consts},
    {"describe_types", t_describe_types},
    {"describe_prepare_ex", t_describe_prepare_ex},
    {"describe_constraints", t_describe_constraints},
    {"describe_unknown", t_describe_unknown},
    {"describe_text_params", t_describe_text_params},
    {"describe_origins", t_describe_origins},
};
const size_t describe_ntests = sizeof describe_tests / sizeof *describe_tests;
