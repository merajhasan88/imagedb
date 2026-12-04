/* format 2, slice 2 (docs/keyless-design.md): tables without a PRIMARY KEY. Each against an answer it does not derive: a
 * twin w keyed by a hidden counter of the test's own (id, never read by a query), given the same writes, the queries over
 * the visible columns alone ordered by all of them (a keyless row's default order is its version's, insertion order; the
 * twin's its key's: so every answer is ordered whole), under each access path with cross_check, in memory, after a
 * CHECKPOINT, a reopen from the snapshot and a full replay; then a replica, VERIFY and the auditor; and the refusals. */
#include <errno.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

#include "../../server/wire.h"
#include "../../src/db_internal.h"
#include "../../src/sql.h"
#include "thelp.h"

static imdb_session g_s;
static char g_out[1 << 20];
static int64_t g_id; /* the twin's hidden key */

static const char *csv(const char *sql)
{
    imdb_result r;
    imdb_err_clear(&g_e);
    if (imdb_exec_one(&g_s, sql, strlen(sql), NULL, 0, &r, &g_e)) {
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
    if (rc) fprintf(stderr, "    %s: %s\n", sql, g_e.msg);
    if (!rc) imdb_result_free(&r);
    return rc;
}

#define REFUSED(sql, words)                                                                                        \
    do {                                                                                                           \
        const char *got_ = csv(sql);                                                                               \
        if (strncmp(got_, "ERR ", 4) || !strstr(got_, (words))) {                                                  \
            char m_[1200];                                                                                         \
            snprintf(m_, sizeof m_, "%s\n      want a refusal holding: %s\n      got:  %.500s", (sql), (words), got_); \
            test_fail(__FILE__, __LINE__, m_);                                                                     \
        }                                                                                                          \
    } while (0)

static imdb_db *kopen(const char *dir, bool full_replay)
{
    imdb_open_opts o = {.sync = 0, .full_replay = full_replay};
    imdb_db *db = NULL;
    imdb_err_clear(&g_e);
    if (imdb_open(dir, &o, &db, &g_e)) {
        fprintf(stderr, "    open %s: %s\n", dir, g_e.msg);
        return NULL;
    }
    imdb_session_init(&g_s, db);
    return db;
}

static void kclose(imdb_db *db)
{
    imdb_session_close(&g_s);
    imdb_close(db);
}

static int audit_dir(const char *dir) /* 1: no auditor in this build */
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
    int rc = imdb_verify(db, &vr, &g_e);
    if (rc) fprintf(stderr, "    verify: %s\n", g_e.msg);
    return rc;
}

static void qfor(const char *tmpl, const char *tbl, char *out, size_t n)
{
    size_t o = 0;
    for (const char *p = tmpl; *p && o + 1 < n; p++) {
        if (p[0] == '{' && p[1] == 'T' && p[2] == '}') {
            for (const char *q = tbl; *q && o + 1 < n; q++) out[o++] = *q;
            p += 2;
        } else {
            out[o++] = *p;
        }
    }
    out[o] = 0;
}

/* the visible columns alone, every answer ordered whole */
static const char *const kQueries[] = {
    "SELECT a, b, c, d FROM {T} ORDER BY a, b, c, d",
    "SELECT a, b FROM {T} WHERE a = 7 ORDER BY a, b",
    "SELECT a, b FROM {T} WHERE a > 40 ORDER BY a, b",
    "SELECT a, c FROM {T} WHERE a BETWEEN 10 AND 20 ORDER BY a, c",
    "SELECT b, COUNT(*) FROM {T} WHERE b IS NULL GROUP BY b",
    "SELECT a, b FROM {T} WHERE b LIKE 'r1%' ORDER BY a, b",
    "SELECT a FROM {T} WHERE d ORDER BY a",
    "SELECT COUNT(*), COUNT(b), SUM(a), SUM(c), MIN(a), MAX(b) FROM {T}",
    "SELECT a, COUNT(*), SUM(c) FROM {T} GROUP BY a ORDER BY a",
    "SELECT DISTINCT a, b FROM {T} ORDER BY a, b",
    "SELECT a, b FROM {T} ORDER BY a DESC, b LIMIT 25",
    "SELECT x.a, x.b, y.b FROM {T} x JOIN {T} y ON x.a = y.a AND x.b < y.b ORDER BY x.a, x.b, y.b",
    "SELECT a, SUM(c) OVER (PARTITION BY a) AS s FROM {T} ORDER BY a, s",
    "SELECT a, b FROM {T} WHERE a IN (SELECT a FROM {T} WHERE c > 50) ORDER BY a, b",
    "SELECT COUNT(*) FROM (SELECT a, b FROM {T} WHERE a < 30 UNION ALL SELECT a, b FROM {T} WHERE a >= 30) q",
    "SELECT a, b, c FROM {T} WHERE a = 3 OR b = 'r5' ORDER BY a, b, c",
};

static void compare_all(const char *phase)
{
    static const char *const paths[] = {"auto", "scan", "store", "index"};
    char qh[700], qw[700], set[64];
    OK(run("SET cross_check = on"));
    for (size_t pi = 0; pi < sizeof paths / sizeof *paths; pi++) {
        snprintf(set, sizeof set, "SET access_path = %s", paths[pi]);
        OK(run(set));
        for (size_t i = 0; i < sizeof kQueries / sizeof *kQueries; i++) {
            qfor(kQueries[i], "h", qh, sizeof qh);
            qfor(kQueries[i], "w", qw, sizeof qw);
            char *ta = strdup(csv(qh));
            const char *b = csv(qw);
            if (!ta || strcmp(ta, b) != 0 || !strncmp(b, "ERR ", 4)) {
                char m[1800];
                snprintf(m, sizeof m, "%s, access_path %s: %s\n      h: %.500s\n      w: %.500s", phase, paths[pi], qh,
                         ta ? ta : "?", b);
                test_fail(__FILE__, __LINE__, m);
            }
            free(ta);
        }
    }
    OK(run("SET access_path = auto"));
    OK(run("SET cross_check = off"));
}

/* the same rows into both: rows [lo, hi), each twice when i % 7 == 0 (a keyless table's duplicates) */
static void put_rows(int lo, int hi)
{
    char q[400];
    for (int i = lo; i < hi; i++) {
        int reps = i % 7 == 0 ? 2 : 1;
        for (int k = 0; k < reps; k++) {
            int a = i % 50;
            const char *bn = i % 11 == 0 ? "NULL" : NULL;
            char bv[32];
            snprintf(bv, sizeof bv, "'r%d'", i % 13);
            snprintf(q, sizeof q, "INSERT INTO h VALUES (%d, %s, %d.%02d, %s)", a, bn ? bn : bv, i % 97, i % 100,
                     i % 3 ? "TRUE" : "FALSE");
            OK(run(q));
            snprintf(q, sizeof q, "INSERT INTO w VALUES (%lld, %d, %s, %d.%02d, %s)", (long long)++g_id, a, bn ? bn : bv,
                     i % 97, i % 100, i % 3 ? "TRUE" : "FALSE");
            OK(run(q));
        }
    }
}

static imdb_db *make_twins(const char *dir) /* NULL on a failure, said (CHECK and OK return no value) */
{
    imdb_err e = {0};
    if (imdb_init(dir, false, NULL, &e)) {
        fprintf(stderr, "    init %s: %s\n", dir, e.msg);
        return NULL;
    }
    imdb_db *db = kopen(dir, false);
    if (!db) return NULL;
    setenv("IMDB_FORMAT2_TESTS", "1", 1);
    int rc = imdb_upgrade(db, 2, &e);
    unsetenv("IMDB_FORMAT2_TESTS");
    if (rc || run("CREATE TABLE h (a INT64, b TEXT, c DECIMAL(10,2), d BOOL)") ||
        run("CREATE TABLE w (id INT64 PRIMARY KEY, a INT64, b TEXT, c DECIMAL(10,2), d BOOL)") ||
        run("CREATE INDEX ha ON h (a)") || run("CREATE INDEX wa ON w (a)")) {
        if (rc) fprintf(stderr, "    upgrade: %s\n", e.msg);
        kclose(db);
        return NULL;
    }
    g_id = 0;
    return db;
}

/* the same writes on both: updates, deletes, an INSERT ... SELECT, in a transaction and alone */
static void same_writes(void)
{
    OK(run("UPDATE h SET b = 'upd' WHERE a % 5 = 0"));
    OK(run("UPDATE w SET b = 'upd' WHERE a % 5 = 0"));
    OK(run("DELETE FROM h WHERE a = 13 AND d"));
    OK(run("DELETE FROM w WHERE a = 13 AND d"));
    OK(run("BEGIN"));
    OK(run("UPDATE h SET c = c + 1 WHERE b IS NULL"));
    OK(run("DELETE FROM h WHERE a = 44"));
    OK(run("COMMIT"));
    OK(run("BEGIN"));
    OK(run("UPDATE w SET c = c + 1 WHERE b IS NULL"));
    OK(run("DELETE FROM w WHERE a = 44"));
    OK(run("COMMIT"));
    OK(run("BEGIN"));
    OK(run("UPDATE h SET a = a + 100 WHERE a = 1"));
    OK(run("ROLLBACK")); /* undone: a keyless row's undo */
    /* INSERT ... SELECT: h's own rows again (a keyless table takes them; w needs keys: its counter) */
    char q[300];
    int64_t n = 0;
    {
        imdb_result r;
        imdb_err_clear(&g_e);
        const char *s = "SELECT COUNT(*) FROM h WHERE a = 2";
        if (!imdb_exec_one(&g_s, s, strlen(s), NULL, 0, &r, &g_e)) {
            n = r.nrows == 1 ? r.cells[0].v.i : 0;
            imdb_result_free(&r);
        }
    }
    OK(run("INSERT INTO h SELECT a, b, c, d FROM h WHERE a = 2"));
    snprintf(q, sizeof q, "INSERT INTO w SELECT id + %lld, a, b, c, d FROM w WHERE a = 2", (long long)(g_id + 1000));
    OK(run(q));
    g_id += 1000 + n + 1000; /* past every key the copy took */
}

static void t_keyless_twins(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = make_twins(dir);
    CHECK(db);
    if (!db) return;
    put_rows(0, 300);
    compare_all("in memory");
    OK(run("CHECKPOINT"));
    compare_all("after a CHECKPOINT");
    same_writes();
    put_rows(300, 360);
    compare_all("after the writes");
    OK(run("CHECKPOINT"));
    compare_all("after the second CHECKPOINT");
    CHECK(verify_db(db) == 0);
    kclose(db);
    CHECK(audit_dir(dir));
    db = kopen(dir, false); /* the snapshot open */
    CHECK(db && db->format == 2);
    if (!db) return;
    compare_all("after a reopen");
    put_rows(360, 380);
    compare_all("after rows past the snapshot");
    kclose(db);
    db = kopen(dir, true); /* a full replay */
    CHECK(db);
    if (!db) return;
    compare_all("after a full replay");
    CHECK(verify_db(db) == 0);
    kclose(db);
    CHECK(audit_dir(dir));
}

/* a replica of the twins: the primary's log byte for byte, the same answers */
static void t_keyless_replica(void)
{
    const char *tmp = test_tmpdir();
    char p[700], r[700], st[700], why[300] = "";
    snprintf(p, sizeof p, "%s/p", tmp);
    snprintf(r, sizeof r, "%s/r", tmp);
    snprintf(st, sizeof st, "%s/stream", tmp);
    imdb_db *db = make_twins(p);
    CHECK(db);
    if (!db) return;
    put_rows(0, 120);
    OK(run("CHECKPOINT"));
    same_writes();
    kclose(db);
    OK(imdb_init(r, true, p, E));
    OK(ship_to_file(p, 0, st, E));
    imdb_open_opts o = {.sync = 0};
    imdb_db *rd = NULL;
    OK(imdb_open(r, &o, &rd, E));
    if (!rd) return;
    uint64_t applied = 0;
    OK(apply_file(rd, st, &applied, E));
    imdb_close(rd);
    char lp[720], lr[720];
    snprintf(lp, sizeof lp, "%s/log", p);
    snprintf(lr, sizeof lr, "%s/log", r);
    CHECK(logs_identical(lp, lr, why, sizeof why));
    if (why[0]) fprintf(stderr, "    %s\n", why);
    rd = kopen(r, false);
    CHECK(rd && rd->format == 2);
    if (!rd) return;
    compare_all("on the replica");
    CHECK(verify_db(rd) == 0);
    kclose(rd);
    CHECK(audit_dir(r));
}

/* what a keyless table refuses, in PostgreSQL's words where it has them; and format 1's refusal of one */
static void t_keyless_refusals(void)
{
    const char *tmp = test_tmpdir();
    char d1[700], d2[700];
    snprintf(d1, sizeof d1, "%s/f2", tmp);
    snprintf(d2, sizeof d2, "%s/f1", tmp);
    imdb_db *db = make_twins(d1);
    CHECK(db);
    if (!db) return;
    put_rows(0, 10);
    REFUSED("INSERT INTO h VALUES (1, 'x', 1.00, TRUE) ON CONFLICT (a) DO NOTHING", /* a target: 42P10 (no target: an INSERT) */
            "no unique or exclusion constraint matching the ON CONFLICT specification");
    REFUSED("SHOW HISTORY h (1)", "has no PRIMARY KEY to name a row by");
    REFUSED("UPDATE h SET b = w.b FROM w, h AS h2 WHERE h.a = w.a AND h2.a = w.a", "it changes each row once"); /* f2keys K4: the keyed rule */
    OK(run("DELETE FROM h USING w, h AS h2 WHERE h.a = w.a AND h2.a = w.a AND w.a = 3"));
    REFUSED("CREATE TABLE c (x INT64 PRIMARY KEY, a INT64 REFERENCES h (a))",
            "there is no unique constraint matching given keys for referenced table");
    OK(run("UPDATE w SET b = h.b FROM h WHERE w.a = h.a AND w.a = 3")); /* a keyless table as the source: taken */
    kclose(db);
    imdb_err e = {0};
    CHECK(imdb_init(d2, false, NULL, &e) == 0);
    db = kopen(d2, false);
    CHECK(db);
    if (!db) return;
    REFUSED("CREATE TABLE h (a INT64)", "needs a PRIMARY KEY in format 1");
    kclose(db);
}

/* the 19:0x review's gaps: a UNIQUE index on a keyless table, two sessions writing one row, ERASE SUBJECT (its bytes gone,
 * VERIFY and the auditor), and a replica fed the redacted log */
static void t_keyless_more(void)
{
    const char *tmp = test_tmpdir();
    char p[700], r[700], st[700];
    snprintf(p, sizeof p, "%s/p", tmp);
    snprintf(r, sizeof r, "%s/r", tmp);
    snprintf(st, sizeof st, "%s/stream", tmp);
    imdb_db *db = make_twins(p);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE TABLE hu (a INT64, b TEXT)"));
    OK(run("CREATE UNIQUE INDEX hub ON hu (b)"));
    OK(run("INSERT INTO hu VALUES (1, 'x'), (1, 'y'), (2, NULL), (2, NULL)")); /* NULLs never collide, PostgreSQL's */
    REFUSED("INSERT INTO hu VALUES (3, 'x')", "duplicate");
    REFUSED("UPDATE hu SET b = 'x' WHERE b = 'y'", "duplicate");
    OK(run("DELETE FROM hu WHERE b = 'x'"));
    OK(run("INSERT INTO hu VALUES (3, 'x')")); /* free again */
    CHECK(strstr(csv("SELECT COUNT(*) FROM hu"), "4") != NULL);
    /* two sessions, one row: the first committer wins */
    imdb_session s2;
    imdb_session_init(&s2, db);
    OK(run("BEGIN"));
    OK(run("UPDATE hu SET a = 10 WHERE b = 'y'"));
    imdb_result rr;
    imdb_err e2 = {0};
    const char *b2 = "BEGIN", *r2 = "SELECT COUNT(*) FROM hu", *u2 = "UPDATE hu SET a = 20 WHERE b = 'y'";
    CHECK(imdb_exec_one(&s2, b2, strlen(b2), NULL, 0, &rr, &e2) == 0);
    if (!e2.code) imdb_result_free(&rr);
    CHECK(imdb_exec_one(&s2, r2, strlen(r2), NULL, 0, &rr, &e2) == 0); /* its snapshot, before the first commits */
    if (!e2.code) imdb_result_free(&rr);
    OK(run("COMMIT"));
    imdb_err_clear(&e2);
    int rc = imdb_exec_one(&s2, u2, strlen(u2), NULL, 0, &rr, &e2);
    if (!rc) imdb_result_free(&rr);
    if (rc != IMDB_ERR_CONFLICT) fprintf(stderr, "    second writer: %d %s\n", rc, e2.msg);
    CHECK(rc == IMDB_ERR_CONFLICT); /* its snapshot's row ended by a later commit */
    imdb_session_close(&s2);
    CHECK(strstr(csv("SELECT a FROM hu WHERE b = 'y'"), "10") != NULL);
    /* ERASE SUBJECT over a keyless table, then a replica of the redacted log */
    OK(run("CREATE TABLE hs (u INT64 SUBJECT, m TEXT)"));
    OK(run("INSERT INTO hs VALUES (42, 'keyless-secret-1'), (7, 'plain'), (42, 'keyless-secret-1')"));
    OK(run("CHECKPOINT"));
    OK(run("UPDATE hs SET m = 'keyless-secret-2' WHERE u = 42"));
    OK(run("ERASE SUBJECT 42"));
    CHECK(strstr(csv("SELECT COUNT(*) FROM hs"), "1") != NULL);
    CHECK(verify_db(db) == 0);
    kclose(db);
    CHECK(!tree_contains(p, "keyless-secret-1") && !tree_contains(p, "keyless-secret-2"));
    CHECK(audit_dir(p));
    OK(imdb_init(r, true, p, E));
    OK(ship_to_file(p, 0, st, E));
    imdb_open_opts o = {.sync = 0};
    imdb_db *rd = NULL;
    OK(imdb_open(r, &o, &rd, E));
    if (!rd) return;
    uint64_t applied = 0;
    OK(apply_file(rd, st, &applied, E));
    CHECK(verify_db(rd) == 0);
    imdb_close(rd);
    CHECK(!tree_contains(r, "keyless-secret-1") && !tree_contains(r, "keyless-secret-2"));
    CHECK(audit_dir(r));
}

static int64_t count_of(const char *sql)
{
    imdb_result r;
    imdb_err_clear(&g_e);
    if (imdb_exec_one(&g_s, sql, strlen(sql), NULL, 0, &r, &g_e)) {
        fprintf(stderr, "    %s: %s\n", sql, g_e.msg);
        return -1;
    }
    int64_t v = r.nrows == 1 && r.ncols == 1 && !r.cells[0].null ? r.cells[0].v.i : -1;
    imdb_result_free(&r);
    return v;
}

/* AS OF c below the key's ADD on every access path, cross-checked: the rows the table then held, two of one value */
static void as_of_below(uint64_t c1, const char *phase)
{
    static const char *const paths[] = {"auto", "scan", "store", "index", "ordered"};
    char q[300], set[64];
    OK(run("SET cross_check = on"));
    for (size_t i = 0; i < sizeof paths / sizeof *paths; i++) {
        snprintf(set, sizeof set, "SET access_path = %s", paths[i]);
        OK(run(set));
        snprintf(q, sizeof q, "SELECT COUNT(*) FROM g AS OF %llu WHERE a = 1", (unsigned long long)c1);
        int64_t n = count_of(q);
        if (n != 2) {
            char m[400];
            snprintf(m, sizeof m, "%s, access_path %s: AS OF the duplicates, %lld rows of a = 1 (want 2)", phase, paths[i], (long long)n);
            test_fail(__FILE__, __LINE__, m);
        }
        snprintf(q, sizeof q, "SELECT COUNT(*) FROM g WHERE a = 1");
        CHECK(count_of(q) == 1); /* now: the key */
    }
    OK(run("SET access_path = auto"));
    OK(run("SET cross_check = off"));
}

/* slice 3: ADD PRIMARY KEY (PostgreSQL's rules) over a keyless table, reads below it as of a keyless table, DROP CONSTRAINT */
static void t_keyless_add_pk(void)
{
    const char *tmp = test_tmpdir();
    char p[700], r[700], st[700], f1[700];
    snprintf(p, sizeof p, "%s/p", tmp);
    snprintf(r, sizeof r, "%s/r", tmp);
    snprintf(st, sizeof st, "%s/stream", tmp);
    snprintf(f1, sizeof f1, "%s/f1", tmp);
    imdb_db *db = make_twins(p);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE TABLE g (a INT64, b TEXT)"));
    OK(run("CREATE INDEX ga ON g (a)"));
    OK(run("INSERT INTO g VALUES (1, 'x'), (1, 'y'), (2, 'z'), (3, NULL)"));
    uint64_t c1 = db->seq;
    REFUSED("ALTER TABLE g ADD PRIMARY KEY (a)", "is duplicated"); /* 23505 */
    OK(run("DELETE FROM g WHERE b = 'y'"));
    OK(run("INSERT INTO g VALUES (NULL, 'n')"));
    REFUSED("ALTER TABLE g ADD PRIMARY KEY (a)", "NULL"); /* 23502 */
    OK(run("DELETE FROM g WHERE a IS NULL"));
    OK(run("ALTER TABLE g ADD PRIMARY KEY (a)"));
    REFUSED("ALTER TABLE g ADD PRIMARY KEY (b)", "multiple primary keys for table"); /* 42P16 */
    REFUSED("INSERT INTO g VALUES (1, 'q')", "duplicate primary key");
    REFUSED("INSERT INTO g VALUES (NULL, 'q')", "NULL");
    CHECK(strstr(csv("SELECT b FROM g WHERE a = 2"), "z") != NULL);
    OK(run("INSERT INTO g VALUES (1, 'w') ON CONFLICT (a) DO NOTHING")); /* the key now: ON CONFLICT taken */
    CHECK(count_of("SELECT COUNT(*) FROM g") == 3);
    as_of_below(c1, "in memory");
    OK(run("CHECKPOINT"));
    as_of_below(c1, "after a CHECKPOINT");
    CHECK(verify_db(db) == 0);
    kclose(db);
    CHECK(audit_dir(p));
    db = kopen(p, false);
    CHECK(db && db->t[2]->s.npk == 1);
    if (!db) return;
    as_of_below(c1, "after a reopen");
    kclose(db);
    db = kopen(p, true);
    CHECK(db);
    if (!db) return;
    as_of_below(c1, "after a full replay");
    CHECK(verify_db(db) == 0);
    /* DROP CONSTRAINT of the key: keyless again, duplicates taken, ON CONFLICT refused again */
    REFUSED("ALTER TABLE g DROP CONSTRAINT nosuch", "does not exist");
    OK(run("ALTER TABLE g DROP CONSTRAINT g_pkey"));
    OK(run("INSERT INTO g VALUES (1, 'again')"));
    CHECK(count_of("SELECT COUNT(*) FROM g WHERE a = 1") == 2);
    REFUSED("INSERT INTO g VALUES (5, 'x') ON CONFLICT (a) DO NOTHING", "no unique or exclusion constraint");
    OK(run("DELETE FROM g WHERE b = 'again'"));
    OK(run("ALTER TABLE g ADD CONSTRAINT g_key2 PRIMARY KEY (a)")); /* a name of its own */
    OK(run("ALTER TABLE g DROP CONSTRAINT g_key2"));
    CHECK(verify_db(db) == 0);
    kclose(db);
    CHECK(audit_dir(p));
    OK(imdb_init(r, true, p, E)); /* a replica: the ADD and the DROPs replayed by its rules */
    OK(ship_to_file(p, 0, st, E));
    imdb_open_opts o = {.sync = 0};
    imdb_db *rd = NULL;
    OK(imdb_open(r, &o, &rd, E));
    if (!rd) return;
    uint64_t applied = 0;
    OK(apply_file(rd, st, &applied, E));
    CHECK(verify_db(rd) == 0);
    imdb_close(rd);
    CHECK(audit_dir(r));
    /* format 1: no ADD or DROP of a key */
    imdb_err e = {0};
    CHECK(imdb_init(f1, false, NULL, &e) == 0);
    db = kopen(f1, false);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE TABLE t (id INT64 PRIMARY KEY)"));
    REFUSED("ALTER TABLE t DROP CONSTRAINT t_pkey", "format 2");
    kclose(db);
}

/* the key map's rule at every builder (the 20:0x review): reopened holding every version (the reindex meets the duplicate
 * that ended before the ADD), then an eviction: the live row's entry stays, the key path finds it, a duplicate is refused */
static void t_keyless_add_pk_evict(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = make_twins(dir);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE TABLE g (a INT64, b TEXT)"));
    OK(run("INSERT INTO g VALUES (1, 'x'), (1, 'y'), (2, 'z')"));
    OK(run("DELETE FROM g WHERE b = 'y'"));
    OK(run("ALTER TABLE g ADD PRIMARY KEY (a)"));
    OK(run("INSERT INTO g VALUES (3, 'w')"));
    OK(run("CHECKPOINT"));
    kclose(db);
    imdb_open_opts o = {.sync = 0, .mem_window_us = UINT64_MAX}; /* every version held: the ended duplicate too */
    db = NULL;
    imdb_err_clear(&g_e);
    CHECK(imdb_open(dir, &o, &db, &g_e) == 0);
    if (!db) return;
    imdb_session_init(&g_s, db);
    OK(imdb_evict(db, db->lake_seq, E)); /* the duplicate, ended at or before the floor, leaves */
    OK(run("SET cross_check = on"));
    CHECK(count_of("SELECT COUNT(*) FROM g WHERE a = 1") == 1);
    CHECK(strstr(csv("SELECT b FROM g WHERE a = 1"), "x") != NULL);
    REFUSED("INSERT INTO g VALUES (1, 'dup')", "duplicate primary key");
    OK(run("SET cross_check = off"));
    CHECK(verify_db(db) == 0);
    kclose(db);
}

static const char kKeyName[] =
    "SELECT constraint_name FROM information_schema.table_constraints WHERE table_name = 'n' AND constraint_type = 'PRIMARY KEY'";

/* op 40: a CREATE's CONSTRAINT name PRIMARY KEY kept in format 2 (the catalogs, DROP CONSTRAINT by it, through a CHECKPOINT,
 * a reopen, a full replay and a replica, VERIFY and the auditor); the default name is no op; format 1 keeps no name (D40 #28) */
static void t_keyless_key_name(void)
{
    const char *tmp = test_tmpdir();
    char p[700], r[700], st[700], f1[700];
    snprintf(p, sizeof p, "%s/p", tmp);
    snprintf(r, sizeof r, "%s/r", tmp);
    snprintf(st, sizeof st, "%s/stream", tmp);
    snprintf(f1, sizeof f1, "%s/f1", tmp);
    imdb_db *db = make_twins(p);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE TABLE n (a INT64, b TEXT, CONSTRAINT nk PRIMARY KEY (a))"));
    OK(run("CREATE TABLE d (a INT64, CONSTRAINT d_pkey PRIMARY KEY (a))")); /* its default: no op 40 */
    {   /* f2probe's TASK1 b3, b3b: a 63-byte table's default key name cut to 63 bytes (PostgreSQL's makeObjectName), in the
         * catalogs as DROP CONSTRAINT takes it, a CREATE's key and an ADD's */
        static const char l63[] = "abcdefghij_abcdefghij_abcdefghij_abcdefghij_abcdefghij_abcdefgh";
        char q[400], want[80];
        snprintf(want, sizeof want, "%.58s_pkey", l63);
        snprintf(q, sizeof q, "CREATE TABLE %s (a INT64 PRIMARY KEY)", l63);
        OK(run(q));
        for (int pass = 0; pass < 2; pass++) {
            snprintf(q, sizeof q, "SELECT constraint_name FROM information_schema.table_constraints WHERE table_name = '%s'", l63);
            CHECK(strstr(csv(q), want) != NULL);
            snprintf(q, sizeof q, "SELECT indexname FROM pg_catalog.pg_indexes WHERE tablename = '%s'", l63);
            CHECK(strstr(csv(q), want) != NULL);
            snprintf(q, sizeof q, "ALTER TABLE %s DROP CONSTRAINT %s", l63, want);
            OK(run(q));
            snprintf(q, sizeof q, "ALTER TABLE %s ADD PRIMARY KEY (a)", l63);
            OK(run(q));
        }
    }
    CHECK(strstr(csv(kKeyName), "nk") != NULL);
    OK(run("INSERT INTO n VALUES (1, 'x'), (2, 'y')"));
    OK(run("CHECKPOINT"));
    CHECK(verify_db(db) == 0);
    kclose(db);
    CHECK(audit_dir(p));
    db = kopen(p, false);
    CHECK(db);
    if (!db) return;
    CHECK(strstr(csv(kKeyName), "nk") != NULL); /* from the manifest 22\x27s byte */
    kclose(db);
    db = kopen(p, true);
    CHECK(db);
    if (!db) return;
    CHECK(strstr(csv(kKeyName), "nk") != NULL); /* from op 40 */
    REFUSED("ALTER TABLE n DROP CONSTRAINT n_pkey", "does not exist");
    OK(run("ALTER TABLE n DROP CONSTRAINT nk"));
    CHECK(strstr(csv(kKeyName), "nk") == NULL);
    CHECK(verify_db(db) == 0);
    kclose(db);
    CHECK(audit_dir(p));
    OK(imdb_init(r, true, p, E));
    OK(ship_to_file(p, 0, st, E));
    imdb_open_opts o = {.sync = 0};
    imdb_db *rd = NULL;
    OK(imdb_open(r, &o, &rd, E));
    if (!rd) return;
    uint64_t applied = 0;
    OK(apply_file(rd, st, &applied, E));
    CHECK(verify_db(rd) == 0);
    imdb_close(rd);
    CHECK(audit_dir(r));
    imdb_err e = {0};
    CHECK(imdb_init(f1, false, NULL, &e) == 0);
    db = kopen(f1, false);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE TABLE n (a INT64, CONSTRAINT nk PRIMARY KEY (a))")); /* format 1: taken, the name not kept */
    CHECK(strstr(csv(kKeyName), "n_pkey") != NULL);
    kclose(db);
}

/* the 20:2x review's gaps: (a) one format-2 CREATE with every companion op at once (SERIAL, a DEFAULT, a CHECK, a FOREIGN
 * KEY, a UNIQUE and a named key: op 40 last after ops 16, 23, 28, 29 and the UNIQUE's index); (b) rows that ended before an
 * ADD PRIMARY KEY holding a NULL or a duplicate in the key's columns, a composite key, then ERASE SUBJECT and an expiry over
 * them: no key is made for them, VERIFY and the auditor take the copy, a full replay too */
static void t_keyless_companions(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = make_twins(dir);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE TABLE par (id INT64 PRIMARY KEY)"));
    OK(run("INSERT INTO par VALUES (1), (2)"));
    OK(run("CREATE TABLE ch (id SERIAL, v INT64 DEFAULT 7 CHECK (v > 0), p INT64 REFERENCES par (id), u TEXT UNIQUE, "
           "CONSTRAINT chk PRIMARY KEY (id))"));
    OK(run("INSERT INTO ch (p, u) VALUES (1, 'a'), (2, 'b')"));
    REFUSED("INSERT INTO ch (p, u) VALUES (3, 'c')", "foreign key");
    REFUSED("INSERT INTO ch (v, p, u) VALUES (0, 1, 'd')", "check");
    REFUSED("INSERT INTO ch (p, u) VALUES (1, 'a')", "duplicate");
    OK(run("INSERT INTO ch (p, u) VALUES (2, 'e')")); /* a mark logged: the refusals' unlogged advances (SEQ-BUG.md, s117) */
    CHECK(strstr(csv("SELECT constraint_name FROM information_schema.table_constraints WHERE table_name = 'ch' AND "
                     "constraint_type = 'PRIMARY KEY'"), "chk") != NULL);
    CHECK(count_of("SELECT COUNT(*) FROM ch WHERE v = 7") == 3);
    /* (b): a composite key added over rows some of which ended holding a NULL or a duplicate in its columns */
    OK(run("CREATE TABLE ek (s INT64 SUBJECT, a INT64, b TEXT, m TEXT) RETENTION 10 SECONDS"));
    OK(run("INSERT INTO ek VALUES (42, 1, 'x', 'gone-secret'), (42, 1, 'x', 'dup-secret'), (7, NULL, 'y', 'n'), (7, 2, 'z', 'k')"));
    OK(run("DELETE FROM ek WHERE m = 'dup-secret' OR a IS NULL")); /* the duplicate and the NULL end before the ADD */
    OK(run("ALTER TABLE ek ADD PRIMARY KEY (a, b)"));
    OK(run("INSERT INTO ek VALUES (42, 3, 'w', 'after-secret')"));
    OK(run("CHECKPOINT"));
    OK(run("ERASE SUBJECT 42"));
    CHECK(count_of("SELECT COUNT(*) FROM ek") == 1);
    CHECK(verify_db(db) == 0);
    imdb_clock_offset(30 * 1000000LL); /* past the retention: the policy expires the ended rows' history */
    CHECK(count_of("SELECT COUNT(*) FROM ek") == 1);
    OK(run("CHECKPOINT"));
    CHECK(verify_db(db) == 0);
    kclose(db);
    CHECK(!tree_contains(dir, "gone-secret") && !tree_contains(dir, "dup-secret") && !tree_contains(dir, "after-secret"));
    CHECK(audit_dir(dir));
    db = kopen(dir, true); /* a full replay of every rule */
    CHECK(db);
    if (!db) return;
    CHECK(count_of("SELECT COUNT(*) FROM ek") == 1 && count_of("SELECT COUNT(*) FROM ch") == 3);
    CHECK(verify_db(db) == 0);
    kclose(db);
}

/* the codec's format-2 rules on real header bytes (the 20:2x review's (d)): op 40 in a version-4 commit last after its CREATE
 * taken, in a version-3 one or out of place never encoded nor decoded; ALTER kinds 15 and 16 a version-4 commit's alone */
static int enc(imdb_op *ops, uint32_t n, uint8_t lver, imdb_buf *b)
{
    imdb_commit_rec c;
    memset(&c, 0, sizeof c);
    c.seq = 2;
    c.alg = IMDB_DIGEST_ALG_LTHASH16_TREE;
    c.time_us = 2;
    c.lver = lver;
    c.ops = ops;
    c.nops = n;
    imdb_buf_init(b);
    imdb_commit_encode_header(&c, b);
    imdb_err_clear(E);
    return imdb_buf_check(b, E);
}

static int dec(const imdb_buf *b, uint8_t force_ver)
{
    uint8_t *w = malloc(b->len);
    if (!w) return -1;
    memcpy(w, b->p, b->len);
    if (force_ver) w[0] = force_ver; /* the log version byte, the header's first */
    imdb_commit_rec d;
    memset(&d, 0, sizeof d);
    imdb_err_clear(E);
    int rc = imdb_commit_decode_header(w, b->len, &d, E);
    imdb_commit_free(&d);
    free(w);
    return rc;
}

static void t_keyless_codec(void)
{
    imdb_schema sc;
    txn_schema(&sc);
    sc.id = 0;
    char kn[] = "kk";
    imdb_op ops[3];
    memset(ops, 0, sizeof ops);
    ops[0].code = IMDB_OP_CREATE_TABLE;
    ops[0].schema = &sc;
    ops[1].code = IMDB_OP_SET_RETENTION;
    ops[1].retention_us = IMDB_RETAIN_DEFAULT_US;
    ops[2].code = IMDB_OP_TABLE_KEY_NAME;
    ops[2].aname = kn;
    imdb_buf b;
    CHECK(enc(ops, 3, IMDB_LOG_VERSION_F2, &b) == 0);
    CHECK(dec(&b, 0) == 0);
    CHECK(dec(&b, IMDB_LOG_VERSION) == IMDB_ERR_CORRUPT && strstr(g_e.msg, "in a version-4"));
    imdb_buf_free(&b);
    CHECK(enc(ops, 3, IMDB_LOG_VERSION, &b) != 0); /* never encoded in a version-3 commit */
    imdb_buf_free(&b);
    ops[2].table = 1; /* another table's: out of place */
    CHECK(enc(ops, 3, IMDB_LOG_VERSION_F2, &b) != 0);
    imdb_buf_free(&b);
    ops[2].table = 0;
    /* f2keys, the coordinator's Q2: a keyed CREATE of a version-4 commit always names its key (its default too): without op 40
     * never encoded, and its bytes (a version-3 commit's, read as version 4) never decoded; with the default name taken */
    CHECK(enc(ops, 2, IMDB_LOG_VERSION_F2, &b) != 0);
    imdb_buf_free(&b);
    CHECK(enc(ops, 2, IMDB_LOG_VERSION, &b) == 0);
    CHECK(dec(&b, IMDB_LOG_VERSION_F2) == IMDB_ERR_CORRUPT && strstr(g_e.msg, "without its TABLE_KEY_NAME"));
    imdb_buf_free(&b);
    char dkn[] = "txns_pkey";
    ops[2].aname = dkn;
    CHECK(enc(ops, 3, IMDB_LOG_VERSION_F2, &b) == 0);
    CHECK(dec(&b, 0) == 0);
    imdb_buf_free(&b);
    ops[2].aname = kn;
    imdb_op a;
    memset(&a, 0, sizeof a);
    a.code = IMDB_OP_ALTER_TABLE;
    a.akind = IMDB_ALTER_ADD_PRIMARY_KEY;
    a.akn = 1;
    a.akp[0] = 0;
    a.aname = kn;
    CHECK(enc(&a, 1, IMDB_LOG_VERSION_F2, &b) == 0);
    CHECK(dec(&b, 0) == 0);
    CHECK(dec(&b, IMDB_LOG_VERSION) == IMDB_ERR_CORRUPT && strstr(g_e.msg, "unknown ALTER TABLE kind 15"));
    imdb_buf_free(&b);
    a.akind = IMDB_ALTER_DROP_PRIMARY_KEY;
    a.aname = NULL;
    CHECK(enc(&a, 1, IMDB_LOG_VERSION_F2, &b) == 0);
    CHECK(dec(&b, 0) == 0);
    CHECK(dec(&b, IMDB_LOG_VERSION) == IMDB_ERR_CORRUPT && strstr(g_e.msg, "unknown ALTER TABLE kind 16"));
    imdb_buf_free(&b);
    a.akind = IMDB_ALTER_ADD_PRIMARY_KEY; /* a column twice, refused by the encoder */
    a.akn = 2;
    a.akp[1] = 0;
    a.aname = kn;
    CHECK(enc(&a, 1, IMDB_LOG_VERSION_F2, &b) != 0);
    imdb_buf_free(&b);
}

/* the auditor's count of table g (its own reader of the lake and the log): the output holds want (1: no auditor here) */
static int audit_count(const char *dir, const char *args, const char *want)
{
    const char *bin = getenv("IMDB_AUDIT_BIN");
    if (!bin || !*bin) return 1;
    char cmd[1800];
    snprintf(cmd, sizeof cmd, "'%s' count '%s' g %s 2>&1 | grep -q '%s'", bin, dir, args, want);
    int rc = system(cmd);
    if (rc) fprintf(stderr, "    imagedb-audit count g %s: not %s\n", args, want);
    return rc == 0;
}

/* the 21:0x review: the lake published while the table held duplicates (a snapshot of a keyless table), then deduplicated and
 * ADDed with no later CHECKPOINT: the snapshot open's replay past it, VERIFY, the auditor (its lake check at the lake's
 * commit, where the table had no key; --lake and --as-of), a replica */
static void t_keyless_add_pk_after_snapshot(void)
{
    const char *tmp = test_tmpdir();
    char p[700], r[700], st[700], aso[64];
    snprintf(p, sizeof p, "%s/p", tmp);
    snprintf(r, sizeof r, "%s/r", tmp);
    snprintf(st, sizeof st, "%s/stream", tmp);
    imdb_db *db = make_twins(p);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE TABLE g (a INT64, b TEXT)"));
    OK(run("INSERT INTO g VALUES (1, 'x'), (1, 'y'), (2, 'z')"));
    OK(run("CHECKPOINT")); /* the lake: g keyless, two live rows of a = 1 */
    uint64_t c1 = db->lake_seq;
    OK(run("DELETE FROM g WHERE b = 'y'"));
    OK(run("ALTER TABLE g ADD PRIMARY KEY (a)"));
    OK(run("INSERT INTO g VALUES (3, 'w')"));
    CHECK(verify_db(db) == 0);
    kclose(db);
    CHECK(audit_dir(p));
    CHECK(audit_count(p, "a=1 --lake", "count=2 ")); /* the lake's commit: keyless there, two rows of a = 1 */
    snprintf(aso, sizeof aso, "a=1 --as-of %llu", (unsigned long long)c1);
    CHECK(audit_count(p, aso, "count=2 "));
    CHECK(audit_count(p, "a=1", "count=1 ")); /* the latest: the key */
    db = kopen(p, false); /* the snapshot is the keyless one: the ADD replayed past it */
    CHECK(db && db->t[2]->s.npk == 1 && db->snapshot_seq == c1);
    if (!db) return;
    CHECK(count_of("SELECT COUNT(*) FROM g WHERE a = 1") == 1);
    REFUSED("INSERT INTO g VALUES (1, 'dup')", "duplicate primary key");
    char q[200];
    snprintf(q, sizeof q, "SELECT COUNT(*) FROM g AS OF %llu WHERE a = 1", (unsigned long long)c1);
    CHECK(count_of(q) == 2);
    CHECK(verify_db(db) == 0);
    kclose(db);
    OK(imdb_init(r, true, p, E));
    OK(ship_to_file(p, 0, st, E));
    imdb_open_opts o = {.sync = 0};
    imdb_db *rd = NULL;
    OK(imdb_open(r, &o, &rd, E));
    if (!rd) return;
    uint64_t applied = 0;
    OK(apply_file(rd, st, &applied, E));
    CHECK(verify_db(rd) == 0);
    imdb_close(rd);
    CHECK(audit_dir(r));
}

/* each refusal's code, its condition's SQLSTATE as the front ends send it (L2's one table, server/wire.c) and its words:
 * PostgreSQL 14's for the same statement (f2probe's TASK1, recorded in a private postgres:14) */
static void refused_as(const char *sql, int code, const char *state, const char *words, int line)
{
    imdb_result r;
    imdb_err_clear(&g_e);
    int rc = imdb_exec_one(&g_s, sql, strlen(sql), NULL, 0, &r, &g_e);
    if (!rc) imdb_result_free(&r);
    uint8_t s[5] = {0};
    if (rc) imdbw_sqlstate((uint32_t)-rc, g_e.cond, s);
    if (rc != code || memcmp(s, state, 5) || !strstr(g_e.msg, words)) {
        char m[1200];
        snprintf(m, sizeof m, "%s\n      want %d %s holding: %s\n      got:  %d %.5s %.500s", sql, code, state, words, rc,
                 rc ? (const char *)s : "-----", rc ? g_e.msg : "(taken)");
        test_fail(__FILE__, line, m);
    }
}
#define REFUSED_AS(sql, code, state, words) refused_as((sql), (code), (state), (words), __LINE__)

static void t_keyless_conditions(void)
{
    imdb_db *db = make_twins(test_tmpdir());
    CHECK(db);
    if (!db) return;
    OK(run("CREATE TABLE g (a INT64, b TEXT, u INT64, CONSTRAINT gc CHECK (a > 0))"));
    OK(run("CREATE UNIQUE INDEX gu ON g (u)"));
    OK(run("CREATE TABLE kd (a INT64 PRIMARY KEY, b INT64)"));
    /* ADD PRIMARY KEY: a second key (42P16), a column twice (42701), its name a relation's (42P07) or a constraint's of
     * the table (42710) */
    REFUSED_AS("ALTER TABLE kd ADD PRIMARY KEY (b)", IMDB_ERR_INVALID, "42P16", "multiple primary keys for table \"kd\" are not allowed");
    REFUSED_AS("ALTER TABLE g ADD PRIMARY KEY (a, a)", IMDB_ERR_INVALID, "42701", "column \"a\" appears twice in primary key constraint");
    REFUSED_AS("ALTER TABLE g ADD CONSTRAINT gu PRIMARY KEY (a)", IMDB_ERR_INVALID, "42P07", "relation \"gu\" already exists");
    REFUSED_AS("ALTER TABLE g ADD CONSTRAINT ha PRIMARY KEY (a)", IMDB_ERR_INVALID, "42P07", "relation \"ha\" already exists");
    REFUSED_AS("ALTER TABLE g ADD CONSTRAINT gc PRIMARY KEY (a)", IMDB_ERR_CONSTRAINT, "42710",
               "constraint \"gc\" for relation \"g\" already exists");
    REFUSED_AS("ALTER TABLE g ADD PRIMARY KEY (nosuch)", IMDB_ERR_INVALID, "42703", "column \"nosuch\" of relation \"g\" does not exist");
    /* a CREATE's (format 1's words, PostgreSQL's conditions) */
    REFUSED_AS("CREATE TABLE k2 (a INT64, PRIMARY KEY (a, a))", IMDB_ERR_INVALID, "42701", "names column a twice");
    REFUSED_AS("CREATE TABLE k2 (a INT64 PRIMARY KEY, b INT64 PRIMARY KEY)", IMDB_ERR_INVALID, "42P16", "a table has one PRIMARY KEY");
    REFUSED_AS("CREATE TABLE k2 (a INT64 PRIMARY KEY, b INT64, PRIMARY KEY (b))", IMDB_ERR_INVALID, "42P16", "a table has one PRIMARY KEY");
    /* a FOREIGN KEY to a keyless table: no columns named (42704), columns no UNIQUE index holds (42830); a UNIQUE index's
     * columns PostgreSQL takes: a later step here */
    REFUSED_AS("CREATE TABLE c (x INT64 PRIMARY KEY, y INT64 REFERENCES g)", IMDB_ERR_INVALID, "42704",
               "there is no primary key for referenced table \"g\"");
    REFUSED_AS("CREATE TABLE c (x INT64 PRIMARY KEY, y INT64 REFERENCES g (a))", IMDB_ERR_INVALID, "42830",
               "there is no unique constraint matching given keys for referenced table \"g\"");
    REFUSED_AS("CREATE TABLE c (x INT64 PRIMARY KEY, y INT64 REFERENCES g (u))", IMDB_ERR_UNSUPPORTED, "0A000",
               "a FOREIGN KEY to unique index gu of table g");
    OK(run("CREATE TABLE c (x INT64 PRIMARY KEY, y INT64)"));
    REFUSED_AS("ALTER TABLE c ADD FOREIGN KEY (y) REFERENCES g (a)", IMDB_ERR_INVALID, "42830",
               "there is no unique constraint matching given keys for referenced table \"g\"");
    /* ON CONFLICT on a keyless table: a target no UNIQUE index holds (42P10); one a UNIQUE index holds, or none beside one:
     * PostgreSQL arbitrates by the index, as here since f2keys K3 */
    REFUSED_AS("INSERT INTO g VALUES (1, 'x', 1) ON CONFLICT (a) DO NOTHING", IMDB_ERR_INVALID, "42P10",
               "there is no unique or exclusion constraint matching the ON CONFLICT specification");
    REFUSED_AS("INSERT INTO g VALUES (1, 'x', 1) ON CONFLICT (a) DO UPDATE SET b = 'y'", IMDB_ERR_INVALID, "42P10",
               "there is no unique or exclusion constraint matching the ON CONFLICT specification");
    CHECK(count_of("SELECT COUNT(*) FROM g") == 0); /* nothing written */
    OK(run("INSERT INTO g VALUES (1, 'x', 1) ON CONFLICT (u) DO NOTHING")); /* f2keys K3: gu arbitrates (PostgreSQL's) */
    OK(run("INSERT INTO g VALUES (2, 'y', 1) ON CONFLICT DO NOTHING"));
    CHECK(count_of("SELECT COUNT(*) FROM g") == 1);
    kclose(db);
}

/* ON CONFLICT DO NOTHING with no target on a keyless table holding no UNIQUE index: PostgreSQL 14 inserts every row (no
 * arbiter; f2probe's TASK1 d1, x6): h by it, its twin w by plain INSERTs, the same rows; VALUES, INSERT ... SELECT of its
 * own rows with RETURNING, inside a transaction; in memory, after a CHECKPOINT, a full replay, VERIFY and the auditor */
static void t_keyless_onconflict_plain(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = make_twins(dir);
    CHECK(db);
    if (!db) return;
    put_rows(0, 40);
    char q[400];
    for (int i = 0; i < 3; i++) { /* the same row three times: each inserted */
        OK(run("INSERT INTO h VALUES (7, 'dup', 1.50, TRUE) ON CONFLICT DO NOTHING"));
        snprintf(q, sizeof q, "INSERT INTO w VALUES (%lld, 7, 'dup', 1.50, TRUE)", (long long)++g_id);
        OK(run(q));
    }
    int64_t n2 = count_of("SELECT COUNT(*) FROM h WHERE a = 2");
    CHECK(n2 > 0);
    const char *ret = csv("INSERT INTO h SELECT a, b, c, d FROM h WHERE a = 2 ON CONFLICT DO NOTHING RETURNING a");
    CHECK(strncmp(ret, "ERR ", 4) != 0);
    snprintf(q, sizeof q, "INSERT INTO w SELECT id + %lld, a, b, c, d FROM w WHERE a = 2", (long long)(g_id + 1000));
    OK(run(q));
    g_id += 1000 + n2 + 1000;
    CHECK(count_of("SELECT COUNT(*) FROM h WHERE a = 2") == 2 * n2);
    OK(run("BEGIN"));
    OK(run("INSERT INTO h VALUES (8, NULL, 2.00, FALSE), (8, NULL, 2.00, FALSE) ON CONFLICT DO NOTHING"));
    OK(run("COMMIT"));
    snprintf(q, sizeof q, "INSERT INTO w VALUES (%lld, 8, NULL, 2.00, FALSE), (%lld, 8, NULL, 2.00, FALSE)", (long long)(g_id + 1),
             (long long)(g_id + 2));
    OK(run(q));
    g_id += 2;
    compare_all("ON CONFLICT DO NOTHING, in memory");
    OK(run("CHECKPOINT"));
    compare_all("ON CONFLICT DO NOTHING, after a CHECKPOINT");
    CHECK(verify_db(db) == 0);
    kclose(db);
    CHECK(audit_dir(dir));
    db = kopen(dir, true);
    CHECK(db);
    if (!db) return;
    compare_all("ON CONFLICT DO NOTHING, after a full replay");
    CHECK(verify_db(db) == 0);
    kclose(db);
}

/* ---- f2keys K1 (D42 #9): the key's name as PostgreSQL 14 fixes it (.work/scratch/f2keys/KEYSP.md, k1a-k1q) ---- */

/* table tbl's key as the catalogs show it: table_constraints' PRIMARY KEY row named want ("" none), key_column_usage and
 * pg_indexes holding that name for tbl, and pg_class one relation of it */
static void key_is(const char *tbl, const char *want, const char *phase, int line)
{
    char q[400], exp[200], m[1400];
    snprintf(q, sizeof q, "SELECT constraint_name FROM information_schema.table_constraints WHERE table_name = '%s' AND "
                          "constraint_type = 'PRIMARY KEY'", tbl);
    if (want[0]) snprintf(exp, sizeof exp, "constraint_name\n\"%s\"\n", want);
    else snprintf(exp, sizeof exp, "constraint_name\n");
    const char *got = csv(q);
    if (strcmp(got, exp)) {
        snprintf(m, sizeof m, "%s: table %s's key\n      want: %s\n      got:  %.500s", phase, tbl, exp, got);
        test_fail(__FILE__, line, m);
        return;
    }
    if (!want[0]) return;
    snprintf(q, sizeof q, "SELECT COUNT(*) FROM information_schema.key_column_usage WHERE table_name = '%s' AND constraint_name = '%s'",
             tbl, want);
    int64_t n1 = count_of(q);
    snprintf(q, sizeof q, "SELECT COUNT(*) FROM pg_catalog.pg_indexes WHERE tablename = '%s' AND indexname = '%s'", tbl, want);
    int64_t n2 = count_of(q);
    snprintf(q, sizeof q, "SELECT COUNT(*) FROM pg_catalog.pg_class WHERE relname = '%s'", want);
    int64_t n3 = count_of(q);
    if (n1 < 1 || n2 != 1 || n3 != 1) {
        snprintf(m, sizeof m, "%s: table %s's key %s: key_column_usage %lld rows, pg_indexes %lld, pg_class %lld (want >= 1, 1, 1)",
                 phase, tbl, want, (long long)n1, (long long)n2, (long long)n3);
        test_fail(__FILE__, line, m);
    }
}
#define KEY_IS(tbl, want, phase) key_is((tbl), (want), (phase), __LINE__)

static const char kL58a[] = "abcdefghij_abcdefghij_abcdefghij_abcdefghij_abcdefghij_abcdefgh"; /* 63 bytes, the first 58 shared */
static const char kL58b[] = "abcdefghij_abcdefghij_abcdefghij_abcdefghij_abcdefghij_abcdefgx";
static const char kL58c[] = "abcdefghij_abcdefghij_abcdefghij_abcdefghij_abcdefghij_abcdefgy";

/* every key's name the choices below made, checked at each copy */
static void key_choices(const char *phase)
{
    char a[80], b[80], c[80];
    KEY_IS("t2", "t_pkey", phase);   /* k1a: version 1's name across a RENAME (op 40, f2keys Q2) */
    KEY_IS("t", "t_pkey1", phase);   /* k1b: t2's key a relation */
    KEY_IS("x", "x_pkey2", phase);   /* k1c: an index x_pkey, a table x_pkey1 */
    KEY_IS("y", "y_pkey1", phase);   /* k1f: another table's CHECK */
    KEY_IS("z", "z_pkey1", phase);   /* k1f3: another table's FOREIGN KEY */
    KEY_IS("c1", "c1_pkey1", phase); /* k1f2: its own CHECK */
    KEY_IS("k1", "k1_pkey2", phase); /* k1e: ADD past a view and a sequence */
    KEY_IS("q2", "q2_b_key", phase); /* k1o: a given name; the UNIQUE's past it */
    CHECK(count_of("SELECT COUNT(*) FROM pg_catalog.pg_indexes WHERE indexname = 'q2_b_key1'") == 1);
    KEY_IS("r2", "r2_pkey", phase);  /* k1p: an ADD's from the name the table has then */
    KEY_IS("d9", "d9_pkey", phase);  /* a given name (op 40), its table renamed so that it is the new name's default */
    KEY_IS("txns", "txns_pkey1", phase); /* the C API's imdb_create_table beside an index txns_pkey (the coordinator's 5.) */
    KEY_IS("q9", "u9_pkey", phase);  /* a given name, and a RENAME onto its default: t9's key keeps t9_pkey */
    KEY_IS("u9", "t9_pkey", phase);
    snprintf(a, sizeof a, "%.58s_pkey", kL58a);
    snprintf(b, sizeof b, "%.57s_pkey1", kL58a);
    snprintf(c, sizeof c, "%.57s_pkey2", kL58a);
    KEY_IS(kL58a, a, phase); /* k1i */
    KEY_IS(kL58b, b, phase);
    KEY_IS(kL58c, c, phase);
    /* PostgreSQL's one name space: no two relations of one name */
    const char *dup = csv("SELECT relname, COUNT(*) FROM pg_catalog.pg_class GROUP BY relname HAVING COUNT(*) > 1");
    if (strcmp(dup, "relname,count\n")) {
        char m[800];
        snprintf(m, sizeof m, "%s: relations sharing a name: %.600s", phase, dup);
        test_fail(__FILE__, __LINE__, m);
    }
}

/* format 2: each choice and refusal of KEYSP.md, then the names through a CHECKPOINT, VERIFY, the auditor, a snapshot open, a
 * full replay and a replica */
static void t_keyless_key_choice(void)
{
    const char *tmp = test_tmpdir();
    char p[700], r[700], st[700], q[400];
    snprintf(p, sizeof p, "%s/p", tmp);
    snprintf(r, sizeof r, "%s/r", tmp);
    snprintf(st, sizeof st, "%s/stream", tmp);
    imdb_db *db = make_twins(p);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE TABLE t (a INT64 PRIMARY KEY, b TEXT)"));
    OK(run("ALTER TABLE t RENAME TO t2"));
    REFUSED_AS("ALTER TABLE t2 DROP CONSTRAINT t2_pkey", IMDB_ERR_NOTFOUND, "42704", "does not exist"); /* k1a: PostgreSQL's */
    OK(run("CREATE TABLE t (a INT64 PRIMARY KEY)"));
    OK(run("CREATE TABLE u1 (x INT64 PRIMARY KEY)"));
    OK(run("CREATE INDEX x_pkey ON u1 (x)"));
    OK(run("CREATE TABLE x_pkey1 (z INT64 PRIMARY KEY)"));
    OK(run("CREATE TABLE x (a INT64 PRIMARY KEY)"));
    OK(run("CREATE TABLE u2 (x INT64 PRIMARY KEY, CONSTRAINT y_pkey CHECK (x > 0))"));
    OK(run("CREATE TABLE y (a INT64 PRIMARY KEY)"));
    OK(run("CREATE TABLE u3 (x INT64 PRIMARY KEY, CONSTRAINT z_pkey FOREIGN KEY (x) REFERENCES u1 (x))"));
    OK(run("CREATE TABLE z (a INT64 PRIMARY KEY)"));
    OK(run("CREATE TABLE c1 (a INT64 PRIMARY KEY, CONSTRAINT c1_pkey CHECK (a > 0))"));
    OK(run("CREATE TABLE k1 (a INT64, b INT64)"));
    OK(run("CREATE VIEW k1_pkey AS SELECT x FROM u1"));
    OK(run("CREATE SEQUENCE k1_pkey1"));
    OK(run("ALTER TABLE k1 ADD PRIMARY KEY (a)"));
    OK(run("CREATE TABLE q2 (a INT64, b INT64 UNIQUE, CONSTRAINT q2_b_key PRIMARY KEY (a))"));
    OK(run("CREATE TABLE r1 (a INT64 PRIMARY KEY)"));
    OK(run("ALTER TABLE r1 RENAME TO r2"));
    OK(run("ALTER TABLE r2 DROP CONSTRAINT r1_pkey"));
    OK(run("ALTER TABLE r2 ADD PRIMARY KEY (a)"));
    OK(run("CREATE TABLE d3 (a INT64, CONSTRAINT d9_pkey PRIMARY KEY (a))"));
    OK(run("ALTER TABLE d3 RENAME TO d9"));
    OK(run("CREATE TABLE q9 (a INT64, CONSTRAINT u9_pkey PRIMARY KEY (a))")); /* the advisor's: a RENAME onto a stored name's */
    OK(run("CREATE TABLE t9 (a INT64 PRIMARY KEY)"));
    OK(run("ALTER TABLE t9 RENAME TO u9")); /* its key t9_pkey kept (op 40) */
    OK(run("CREATE INDEX txns_pkey ON u1 (x)"));
    OK(make_table(db, E)); /* imdb_create_table of txns: its key txns_pkey1, op 40 */
    snprintf(q, sizeof q, "CREATE TABLE %s (a INT64 PRIMARY KEY)", kL58a);
    OK(run(q));
    snprintf(q, sizeof q, "CREATE TABLE %s (a INT64 PRIMARY KEY)", kL58b);
    OK(run(q));
    snprintf(q, sizeof q, "CREATE TABLE %s (a INT64)", kL58c);
    OK(run(q));
    snprintf(q, sizeof q, "ALTER TABLE %s ADD PRIMARY KEY (a)", kL58c);
    OK(run(q));
    /* a given name a relation holds (k1g): a table, a view, a sequence, another table's key, the table itself; 42P07 */
    REFUSED_AS("CREATE TABLE e1 (a INT64, CONSTRAINT u1 PRIMARY KEY (a))", IMDB_ERR_INVALID, "42P07", "relation \"u1\" already exists");
    REFUSED_AS("CREATE TABLE e1 (a INT64, CONSTRAINT k1_pkey PRIMARY KEY (a))", IMDB_ERR_INVALID, "42P07", "relation \"k1_pkey\" already exists");
    REFUSED_AS("CREATE TABLE e1 (a INT64, CONSTRAINT t_pkey PRIMARY KEY (a))", IMDB_ERR_INVALID, "42P07", "relation \"t_pkey\" already exists");
    REFUSED_AS("CREATE TABLE e1 (a INT64, CONSTRAINT e1 PRIMARY KEY (a))", IMDB_ERR_INVALID, "42P07", "relation \"e1\" already exists");
    OK(run("CREATE TABLE e2 (a INT64, b INT64)"));
    REFUSED_AS("ALTER TABLE e2 ADD CONSTRAINT k1_pkey1 PRIMARY KEY (a)", IMDB_ERR_INVALID, "42P07", "relation \"k1_pkey1\" already exists");
    REFUSED_AS("ALTER TABLE e2 ADD CONSTRAINT u1_pkey PRIMARY KEY (a)", IMDB_ERR_INVALID, "42P07", "relation \"u1_pkey\" already exists");
    REFUSED_AS("ALTER TABLE e2 ADD CONSTRAINT x_pkey1 PRIMARY KEY (a)", IMDB_ERR_INVALID, "42P07", "relation \"x_pkey1\" already exists");
    /* a later relation named as a key (k1h, k1j), and format 2's one name space for an index's name too: 42P07 */
    REFUSED_AS("CREATE TABLE t_pkey (z INT64 PRIMARY KEY)", IMDB_ERR_INVALID, "42P07", "relation \"t_pkey\" already exists");
    REFUSED_AS("CREATE VIEW t_pkey AS SELECT x FROM u1", IMDB_ERR_INVALID, "42P07", "relation \"t_pkey\" already exists");
    REFUSED_AS("CREATE SEQUENCE t_pkey", IMDB_ERR_INVALID, "42P07", "relation \"t_pkey\" already exists");
    REFUSED_AS("CREATE INDEX t_pkey ON u1 (x)", IMDB_ERR_INVALID, "42P07", "relation \"t_pkey\" already exists");
    REFUSED_AS("CREATE INDEX u2 ON u1 (x)", IMDB_ERR_INVALID, "42P07", "relation \"u2\" already exists");
    REFUSED_AS("CREATE TABLE ha (z INT64 PRIMARY KEY)", IMDB_ERR_INVALID, "42P07", "relation \"ha\" already exists");
    REFUSED_AS("CREATE TABLE e3 (a INT64 PRIMARY KEY, b INT64, CONSTRAINT t_pkey UNIQUE (b))", IMDB_ERR_INVALID, "42P07",
               "relation \"t_pkey\" already exists");
    REFUSED_AS("CREATE TABLE e3 (a INT64 PRIMARY KEY, b INT64, CONSTRAINT e3_pkey UNIQUE (b))", IMDB_ERR_INVALID, "42P07",
               "relation \"e3_pkey\" already exists"); /* k1o: the key named first */
    REFUSED_AS("ALTER TABLE u2 RENAME TO t_pkey", IMDB_ERR_INVALID, "42P07", "relation \"t_pkey\" already exists");
    REFUSED_AS("ALTER TABLE u2 RENAME TO ha", IMDB_ERR_INVALID, "42P07", "relation \"ha\" already exists");
    /* a constraint of the table named as its key (k1l, k1q): 42710; another table's CHECK of that name taken (k1h) */
    REFUSED_AS("ALTER TABLE t2 ADD CONSTRAINT t_pkey CHECK (a > 0)", IMDB_ERR_CONSTRAINT, "42710",
               "constraint \"t_pkey\" for relation \"t2\" already exists");
    REFUSED_AS("ALTER TABLE t2 ADD CONSTRAINT t_pkey FOREIGN KEY (a) REFERENCES u1 (x)", IMDB_ERR_CONSTRAINT, "42710",
               "constraint \"t_pkey\" for relation \"t2\" already exists");
    REFUSED_AS("CREATE TABLE e3 (a INT64, CONSTRAINT kk PRIMARY KEY (a), CONSTRAINT kk CHECK (a > 0))", IMDB_ERR_CONSTRAINT, "42710",
               "constraint \"kk\" for relation \"e3\" already exists");
    REFUSED_AS("CREATE TABLE e3 (a INT64 PRIMARY KEY, b INT64, CONSTRAINT e3_pkey FOREIGN KEY (b) REFERENCES u1 (x))",
               IMDB_ERR_CONSTRAINT, "42710", "constraint \"e3_pkey\" for relation \"e3\" already exists");
    CHECK(count_of("SELECT COUNT(*) FROM information_schema.tables WHERE table_name IN ('e1', 'e3', 't_pkey')") == 0);
    OK(run("ALTER TABLE u2 ADD CONSTRAINT t_pkey CHECK (x > 0)"));
    key_choices("in memory");
    OK(run("CHECKPOINT"));
    key_choices("after a CHECKPOINT");
    CHECK(verify_db(db) == 0);
    kclose(db);
    CHECK(audit_dir(p));
    db = kopen(p, false);
    CHECK(db);
    if (!db) return;
    key_choices("after a snapshot open");
    kclose(db);
    db = kopen(p, true);
    CHECK(db);
    if (!db) return;
    key_choices("after a full replay");
    OK(run("ALTER TABLE t2 DROP CONSTRAINT t_pkey")); /* k1a: the name the catalogs show */
    KEY_IS("t2", "", "the key dropped");
    CHECK(verify_db(db) == 0);
    kclose(db);
    CHECK(audit_dir(p));
    OK(imdb_init(r, true, p, E));
    OK(ship_to_file(p, 0, st, E));
    imdb_open_opts o = {.sync = 0};
    imdb_db *rd = NULL;
    OK(imdb_open(r, &o, &rd, E));
    if (!rd) return;
    uint64_t applied = 0;
    OK(apply_file(rd, st, &applied, E));
    CHECK(verify_db(rd) == 0);
    imdb_close(rd);
    CHECK(audit_dir(r));
    db = kopen(r, false);
    CHECK(db);
    if (!db) return;
    KEY_IS("t", "t_pkey1", "on the replica");
    KEY_IS("x", "x_pkey2", "on the replica");
    KEY_IS("d9", "d9_pkey", "on the replica");
    KEY_IS("t2", "", "on the replica");
    kclose(db);
}

/* names format 1 took and PostgreSQL would refuse (a key's default beside a relation of its name, two keys of one name: a
 * RENAME then a CREATE, two 63-byte tables): the copy opens, replays from zero, VERIFYs and audits, its catalogs' answers
 * format 1's (the name the table has now, a number past a clash: sql_info.c); then upgraded, the same of the format-2 copy
 * and a replica, each key's name then its fixed one, version 1's (a pre-step clash stays: the report's difference), each
 * DROP CONSTRAINT by it taken. The writer's rules are format 2's alone: none in replay, VERIFY or the auditor */
static void t_keyless_key_names_format1(void)
{
    const char *tmp = test_tmpdir();
    char f[700], r[700], st[700], q[400], a[80];
    snprintf(f, sizeof f, "%s/f1", tmp);
    snprintf(r, sizeof r, "%s/r", tmp);
    snprintf(st, sizeof st, "%s/stream", tmp);
    imdb_err e = {0};
    CHECK(imdb_init(f, false, NULL, &e) == 0);
    imdb_db *db = kopen(f, false);
    CHECK(db && db->log_format == 1);
    if (!db) return;
    OK(run("CREATE TABLE t (a INT64 PRIMARY KEY)"));
    OK(run("ALTER TABLE t RENAME TO t2"));
    OK(run("CREATE TABLE t (a INT64 PRIMARY KEY)"));
    OK(run("CREATE TABLE u (x INT64 PRIMARY KEY)"));
    OK(run("CREATE INDEX v_pkey ON u (x)"));
    OK(run("CREATE TABLE v (a INT64 PRIMARY KEY)"));
    OK(run("CREATE TABLE w_pkey (z INT64 PRIMARY KEY)"));
    OK(run("CREATE TABLE w (a INT64 PRIMARY KEY)"));
    OK(run("CREATE INDEX t2 ON u (x)")); /* format 1: an index named as a table */
    snprintf(q, sizeof q, "CREATE TABLE %s (a INT64 PRIMARY KEY)", kL58a);
    OK(run(q));
    snprintf(q, sizeof q, "CREATE TABLE %s (a INT64 PRIMARY KEY)", kL58b);
    OK(run(q));
    OK(run("INSERT INTO t2 VALUES (1)"));
    OK(run("CREATE TABLE pu (a INT64 PRIMARY KEY, b INT64 UNIQUE)")); /* a pre-step UNIQUE: no mark */
    OK(run("CREATE TABLE rr (a INT64 PRIMARY KEY)")); /* a pre-step table renamed: format 1's name, the name now */
    OK(run("ALTER TABLE rr RENAME TO rr2"));
    for (int pass = 0; pass < 3; pass++) {
        const char *ph = pass == 0 ? "format 1" : pass == 1 ? "format 1, a full replay" : "format 1, a snapshot open";
        CHECK(strstr(csv("SELECT constraint_name FROM information_schema.table_constraints WHERE table_name = 't2' AND "
                         "constraint_type = 'PRIMARY KEY'"), "\"t2_pkey\"") != NULL); /* format 1's: the name now */
        CHECK(strstr(csv("SELECT constraint_name FROM information_schema.table_constraints WHERE table_name = 'v' AND "
                         "constraint_type = 'PRIMARY KEY'"), "\"v_pkey1\"") != NULL); /* past a clash, at the read */
        CHECK(strstr(csv("SELECT constraint_name FROM information_schema.table_constraints WHERE table_name = 'w' AND "
                         "constraint_type = 'PRIMARY KEY'"), "\"w_pkey1\"") != NULL);
        REFUSED("ALTER TABLE t2 DROP CONSTRAINT t2_pkey", "format 2"); /* the catalogs' name: format 2's statement */
        if (pass == 0) OK(run("CHECKPOINT"));
        CHECK(verify_db(db) == 0);
        kclose(db);
        CHECK(audit_dir(f));
        db = kopen(f, pass == 0);
        CHECK(db);
        if (!db) return;
        (void)ph;
    }
    setenv("IMDB_FORMAT2_TESTS", "1", 1);
    int urc = imdb_upgrade(db, 2, &e);
    unsetenv("IMDB_FORMAT2_TESTS");
    CHECK(urc == 0 && db->log_format == 2);
    kclose(db);
    for (int pass = 0; pass < 2; pass++) {
        db = kopen(f, pass == 0); /* a full replay of format 1's commits and the step, then a snapshot open */
        CHECK(db && db->log_format == 2);
        if (!db) return;
        snprintf(a, sizeof a, "%.58s_pkey", kL58a);
        snprintf(q, sizeof q, "SELECT COUNT(*) FROM information_schema.table_constraints WHERE constraint_name = '%s'", a);
        CHECK(count_of(q) == 2); /* both: the pre-step clash format 1 took (no op 40 names either) */
        KEY_IS("t2", "t2_pkey", "upgraded"); /* the coordinator's 1.: two keys, distinct, today's names (format 1's rule) */
        KEY_IS("t", "t_pkey", "upgraded");
        CHECK(strstr(csv("SELECT constraint_name FROM information_schema.table_constraints WHERE table_name = 'v' AND "
                         "constraint_type = 'PRIMARY KEY'"), "\"v_pkey1\"") != NULL); /* past the index v_pkey, at the read */
        CHECK(verify_db(db) == 0);
        kclose(db);
        CHECK(audit_dir(f));
    }
    db = kopen(f, false);
    CHECK(db);
    if (!db) return;
    OK(run("ALTER TABLE t2 DROP CONSTRAINT t2_pkey")); /* each table's own key by the name shown */
    OK(run("ALTER TABLE v DROP CONSTRAINT v_pkey1"));
    KEY_IS("t", "t_pkey", "upgraded, t2's key dropped");
    OK(run("CREATE TABLE n (a INT64 PRIMARY KEY)")); /* the writer's rules from the step on */
    KEY_IS("n", "n_pkey", "upgraded");
    OK(run("CREATE TABLE p2 (a INT64 PRIMARY KEY)")); /* a post-step table renamed: its op 40's name, PostgreSQL's */
    OK(run("ALTER TABLE p2 RENAME TO p3"));
    for (int pass = 0; pass < 3; pass++) { /* beside it, the pre-step rr2: format 1's answer; in memory, a snapshot open, a full replay */
        KEY_IS("p3", "p2_pkey", "post-step, renamed");
        KEY_IS("rr2", "rr2_pkey", "pre-step, renamed");
        if (pass == 2) break;
        if (!pass) OK(run("CHECKPOINT"));
        kclose(db);
        db = kopen(f, pass == 1);
        CHECK(db);
        if (!db) return;
    }
    OK(run("ALTER TABLE p3 DROP CONSTRAINT p2_pkey"));
    OK(run("ALTER TABLE rr2 DROP CONSTRAINT rr2_pkey"));
    /* a pre-step CREATE TABLE's UNIQUE carries no mark (format 1 had none): no table_constraints row, DROP CONSTRAINT 42704, DROP
     * INDEX taken (PostgreSQL 14 would show a UNIQUE row, drop it by DROP CONSTRAINT and refuse DROP INDEX: a byte, the report's) */
    CHECK(count_of("SELECT COUNT(*) FROM information_schema.table_constraints WHERE table_name = 'pu' AND constraint_type = 'UNIQUE'") == 0);
    REFUSED_AS("ALTER TABLE pu DROP CONSTRAINT pu_b_key", IMDB_ERR_NOTFOUND, "42704", "does not exist");
    OK(run("DROP INDEX pu_b_key"));
    REFUSED_AS("CREATE INDEX w_pkey ON u (x)", IMDB_ERR_INVALID, "42P07", "relation \"w_pkey\" already exists"); /* a table's */
    REFUSED_AS("CREATE SEQUENCE t_pkey", IMDB_ERR_INVALID, "42P07", "relation \"t_pkey\" already exists");
    CHECK(verify_db(db) == 0);
    kclose(db);
    CHECK(audit_dir(f));
    OK(imdb_init(r, true, f, E)); /* a replica of it all: format 1's names, the step, format 2's */
    OK(ship_to_file(f, 0, st, E));
    imdb_open_opts o = {.sync = 0};
    imdb_db *rd = NULL;
    OK(imdb_open(r, &o, &rd, E));
    if (!rd) return;
    uint64_t applied = 0;
    OK(apply_file(rd, st, &applied, E));
    CHECK(rd->log_format == 2);
    CHECK(verify_db(rd) == 0);
    imdb_close(rd);
    CHECK(audit_dir(r));
}


/* ---- f2keys K2 (D42 #8): the UNIQUE constraint mark (IMDB_INDEX_CONSTRAINT), KEYSP.md k2a-k2h ---- */

static const char kUniqCons[] = "SELECT table_name, constraint_name FROM information_schema.table_constraints WHERE constraint_type = "
                                "'UNIQUE' ORDER BY 1, 2";
static const char kUniqKcu[] = "SELECT k.table_name, k.constraint_name, k.column_name, k.ordinal_position FROM "
                               "information_schema.key_column_usage k JOIN information_schema.table_constraints c ON "
                               "c.constraint_name = k.constraint_name AND c.table_name = k.table_name WHERE c.constraint_type = "
                               "'UNIQUE' ORDER BY 1, 2, 4";

static void same_text(const char *sql, const char *want, const char *phase, int line)
{
    const char *got = csv(sql);
    if (strcmp(got, want)) {
        char m[2400];
        snprintf(m, sizeof m, "%s: %s\n      want: %.900s\n      got:  %.900s", phase, sql, want, got);
        test_fail(__FILE__, line, m);
    }
}
#define SAME_TEXT(sql, want, phase) same_text((sql), (want), (phase), __LINE__)

static const char kUniqWant[] = "table_name,constraint_name\n\"kt\",\"kt_v_key\"\n\"t9\",\"n2\"\n\"t9\",\"t_a_b_key\"\n\"t9\",\"t_b_key1\"\n"
                                "\"t9\",\"tu\"\n";
static const char kUniqKcuWant[] = "table_name,constraint_name,column_name,ordinal_position\n\"kt\",\"kt_v_key\",\"v\",1\n"
                                   "\"t9\",\"n2\",\"a\",1\n\"t9\",\"n2\",\"b\",2\n\"t9\",\"t_a_b_key\",\"a\",1\n\"t9\",\"t_a_b_key\",\"b\",2\n"
                                   "\"t9\",\"t_b_key1\",\"b\",1\n\"t9\",\"tu\",\"c\",1\n\"t9\",\"tu\",\"a\",2\n";

/* format 2: CREATE TABLE's UNIQUE and ALTER TABLE ADD [CONSTRAINT n] UNIQUE marked, shown by table_constraints and
 * key_column_usage (a CREATE UNIQUE INDEX's not), DROP CONSTRAINT dropping one, DROP INDEX of one (and of a key: K5) refused
 * 2BP01, the names' rules; through a CHECKPOINT, VERIFY, the auditor, a snapshot open, a full replay and a replica; format 1
 * unchanged (no row, ADD UNIQUE refused by name) */
static void t_keyless_unique_constraint(void)
{
    const char *tmp = test_tmpdir();
    char p[700], r[700], st[700], f1[700];
    snprintf(p, sizeof p, "%s/p", tmp);
    snprintf(r, sizeof r, "%s/r", tmp);
    snprintf(st, sizeof st, "%s/stream", tmp);
    snprintf(f1, sizeof f1, "%s/f1", tmp);
    imdb_db *db = make_twins(p);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE TABLE t (a INT64, b INT64 UNIQUE, c INT64, CONSTRAINT tu UNIQUE (c, a))")); /* keyless (k2a) */
    OK(run("CREATE UNIQUE INDEX ti ON t (a)"));
    OK(run("CREATE TABLE kt (id INT64 PRIMARY KEY, v INT64 UNIQUE)"));
    OK(run("ALTER TABLE t ADD UNIQUE (b)")); /* k2b: t_b_key taken: t_b_key1 */
    OK(run("ALTER TABLE t ADD CONSTRAINT n2 UNIQUE (a, b)"));
    OK(run("ALTER TABLE t ADD UNIQUE (a, b)"));
    OK(run("ALTER TABLE t DROP CONSTRAINT t_b_key")); /* k2c */
    REFUSED_AS("ALTER TABLE t DROP CONSTRAINT ti", IMDB_ERR_NOTFOUND, "42704", "constraint ti of table t does not exist");
    REFUSED_AS("DROP INDEX t_b_key1", IMDB_ERR_INVALID, "2BP01", "cannot drop index t_b_key1 because constraint t_b_key1 on table t requires it");
    REFUSED_AS("DROP INDEX tu", IMDB_ERR_INVALID, "2BP01", "cannot drop index tu because constraint tu on table t requires it");
    REFUSED_AS("DROP INDEX kt_pkey", IMDB_ERR_INVALID, "2BP01", "cannot drop index kt_pkey because constraint kt_pkey on table kt requires it");
    OK(run("DROP INDEX ti")); /* a CREATE UNIQUE INDEX's: no constraint's */
    OK(run("CREATE TABLE k (z INT64 PRIMARY KEY)"));
    REFUSED_AS("ALTER TABLE t ADD CONSTRAINT k UNIQUE (c)", IMDB_ERR_INVALID, "42P07", "relation \"k\" already exists"); /* k2e */
    REFUSED_AS("ALTER TABLE t ADD CONSTRAINT tu UNIQUE (c)", IMDB_ERR_INVALID, "42P07", "relation \"tu\" already exists");
    REFUSED_AS("ALTER TABLE t ADD CONSTRAINT k_pkey UNIQUE (c)", IMDB_ERR_INVALID, "42P07", "relation \"k_pkey\" already exists");
    REFUSED_AS("ALTER TABLE t ADD CONSTRAINT tu CHECK (a > 0)", IMDB_ERR_CONSTRAINT, "42710", /* k2f */
               "constraint \"tu\" for relation \"t\" already exists");
    REFUSED_AS("ALTER TABLE t ADD UNIQUE (nosuch)", IMDB_ERR_INVALID, "42703", "column \"nosuch\" named in key does not exist");
    OK(run("ALTER TABLE t ADD CONSTRAINT tc CHECK (c > 0)"));
    REFUSED_AS("ALTER TABLE t ADD CONSTRAINT tc UNIQUE (c)", IMDB_ERR_CONSTRAINT, "42710", "constraint \"tc\" for relation \"t\" already exists");
    OK(run("ALTER TABLE t DROP CONSTRAINT tc"));
    REFUSED_AS("CREATE TABLE e (a INT64, CONSTRAINT ec CHECK (a > 0), CONSTRAINT ec UNIQUE (a))", IMDB_ERR_CONSTRAINT, "42710",
               "constraint \"ec\" for relation \"e\" already exists");
    OK(run("INSERT INTO t VALUES (1, 1, 1), (2, 2, 2), (NULL, 3, NULL), (NULL, 4, NULL)"));
    REFUSED("INSERT INTO t VALUES (5, 1, 5)", "t_b_key1"); /* the UNIQUE constraint holds */
    OK(run("INSERT INTO t VALUES (5, 5, 6), (6, 6, 6)"));
    REFUSED("ALTER TABLE t ADD UNIQUE (c)", "unique index t_c_key"); /* over duplicates (CREATE UNIQUE INDEX's words) */
    OK(run("ALTER TABLE t RENAME TO t9")); /* k2g: the names kept */
    SAME_TEXT(kUniqCons, kUniqWant, "in memory");
    SAME_TEXT(kUniqKcu, kUniqKcuWant, "in memory");
    OK(run("CHECKPOINT"));
    SAME_TEXT(kUniqCons, kUniqWant, "after a CHECKPOINT");
    CHECK(verify_db(db) == 0);
    kclose(db);
    CHECK(audit_dir(p));
    db = kopen(p, false);
    CHECK(db);
    if (!db) return;
    SAME_TEXT(kUniqCons, kUniqWant, "after a snapshot open"); /* manifest 22's index flags */
    SAME_TEXT(kUniqKcu, kUniqKcuWant, "after a snapshot open");
    REFUSED_AS("DROP INDEX n2", IMDB_ERR_INVALID, "2BP01", "cannot drop index n2 because constraint n2 on table t9 requires it");
    kclose(db);
    db = kopen(p, true);
    CHECK(db);
    if (!db) return;
    SAME_TEXT(kUniqCons, kUniqWant, "after a full replay"); /* op 14's flags */
    OK(run("ALTER TABLE t9 DROP CONSTRAINT n2"));
    CHECK(count_of("SELECT COUNT(*) FROM pg_catalog.pg_indexes WHERE indexname = 'n2'") == 0);
    CHECK(verify_db(db) == 0);
    kclose(db);
    CHECK(audit_dir(p));
    OK(imdb_init(r, true, p, E));
    OK(ship_to_file(p, 0, st, E));
    imdb_open_opts o = {.sync = 0};
    imdb_db *rd = NULL;
    OK(imdb_open(r, &o, &rd, E));
    if (!rd) return;
    uint64_t applied = 0;
    OK(apply_file(rd, st, &applied, E));
    CHECK(verify_db(rd) == 0);
    imdb_close(rd);
    CHECK(audit_dir(r));
    db = kopen(r, false);
    CHECK(db);
    if (!db) return;
    CHECK(count_of("SELECT COUNT(*) FROM information_schema.table_constraints WHERE constraint_type = 'UNIQUE'") == 4);
    kclose(db);
    /* format 1: its UNIQUEs as they are (an index, no constraint's row), ADD UNIQUE refused by name */
    imdb_err e = {0};
    CHECK(imdb_init(f1, false, NULL, &e) == 0);
    db = kopen(f1, false);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE TABLE f (a INT64 PRIMARY KEY, b INT64 UNIQUE)"));
    CHECK(count_of("SELECT COUNT(*) FROM information_schema.table_constraints WHERE constraint_type = 'UNIQUE'") == 0);
    CHECK(count_of("SELECT COUNT(*) FROM pg_catalog.pg_indexes WHERE indexname = 'f_b_key'") == 1);
    REFUSED_AS("ALTER TABLE f ADD UNIQUE (a)", IMDB_ERR_UNSUPPORTED, "0A000", "needs format 2");
    REFUSED_AS("ALTER TABLE f DROP CONSTRAINT f_b_key", IMDB_ERR_NOTFOUND, "42704", "does not exist");
    OK(run("DROP INDEX f_b_key"));
    kclose(db);
}

static const char kIdxOf[] = "SELECT tablename, indexname, indexdef FROM pg_catalog.pg_indexes ORDER BY 1, 2";

/* the coordinator's 1.: a dump restored keeps every key's name the catalogs show. Format 1 stores none and answers the name
 * the table has now, so its restore answers the same; format 2 spells a name a restore's CREATE would not choose (CONSTRAINT
 * name PRIMARY KEY: a RENAME's version-1 name, a choice past a clash, a given one) */
typedef struct kdump {
    char *p;
    size_t n, cap;
} kdump;

static int kdump_write(void *arg, const char *b, size_t n)
{
    kdump *o = arg;
    if (o->n + n + 1 > o->cap) {
        size_t c = (o->n + n + 1) * 2;
        char *q = realloc(o->p, c);
        if (!q) return -1;
        o->p = q;
        o->cap = c;
    }
    memcpy(o->p + o->n, b, n);
    o->n += n;
    o->p[o->n] = 0;
    return 0;
}

/* the dump's statements run in order (its tables are empty here: a COPY's data, none, skipped to its \. line) */
static int kdump_restore(const char *s)
{
    static char line[1 << 14];
    bool data = false;
    for (const char *at = s; *at;) {
        const char *eol = strchr(at, '\n');
        size_t ll = eol ? (size_t)(eol - at) : strlen(at);
        if (ll >= sizeof line) return -1;
        memcpy(line, at, ll);
        line[ll] = 0;
        at += ll + (eol ? 1 : 0);
        if (data) {
            data = strcmp(line, "\\.") != 0;
            continue;
        }
        if (!ll || !strncmp(line, "--", 2)) continue;
        if (!strncmp(line, "COPY ", 5)) {
            data = true;
            continue;
        }
        if (run(line)) return -1;
    }
    return 0;
}

static char *kdump_of(imdb_db *db)
{
    kdump d = {0};
    imdb_err e = {0};
    if (imdb_dump(db, 1000, kdump_write, &d, &e) || !d.p) {
        fprintf(stderr, "    dump: %s\n", e.msg);
        free(d.p);
        return NULL;
    }
    return d.p;
}

static const char kAllKeys[] = "SELECT table_name, constraint_name FROM information_schema.table_constraints WHERE constraint_type = "
                               "'PRIMARY KEY' ORDER BY 1, 2";

static void t_keyless_key_name_dump(void)
{
    const char *tmp = test_tmpdir();
    char a[700], b[700], c[700], d[700];
    snprintf(a, sizeof a, "%s/f1a", tmp);
    snprintf(b, sizeof b, "%s/f1b", tmp);
    snprintf(c, sizeof c, "%s/f2c", tmp);
    snprintf(d, sizeof d, "%s/f2d", tmp);
    imdb_err e = {0};
    /* format 1: the name now, before and after a dump restored */
    CHECK(imdb_init(a, false, NULL, &e) == 0);
    imdb_db *db = kopen(a, false);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE TABLE t (a INT64 PRIMARY KEY, b TEXT)"));
    OK(run("ALTER TABLE t RENAME TO t2"));
    OK(run("CREATE TABLE m (a INT64, b INT64, PRIMARY KEY (b, a))"));
    OK(run("ALTER TABLE m RENAME TO m2"));
    char *before = strdup(csv(kAllKeys));
    CHECK(before && strstr(before, "\"t2\",\"t2_pkey\"") && strstr(before, "\"m2\",\"m2_pkey\""));
    char *dump = kdump_of(db);
    CHECK(dump && !strstr(dump, "CONSTRAINT")); /* format 1 spells no key's name */
    kclose(db);
    CHECK(imdb_init(b, false, NULL, &e) == 0);
    db = kopen(b, false);
    CHECK(db);
    if (!db || !dump || !before) return;
    CHECK(kdump_restore(dump) == 0);
    CHECK(!strcmp(csv(kAllKeys), before)); /* format 1, a dump restored: the same answers */
    kclose(db);
    free(dump);
    free(before);
    /* format 2: version 1's names across RENAMEs (op 40, f2keys Q2), a choice past a clash (op 40), given names (op 40, kind 15), the UNIQUE constraints' marks (the
     * coordinator's 15:2x point 2), through a dump restored into format 2: table_constraints, key_column_usage and pg_indexes
     * the same */
    db = make_twins(c);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE TABLE t (a INT64 PRIMARY KEY, b TEXT)"));
    OK(run("ALTER TABLE t RENAME TO t2"));               /* t_pkey kept (op 40) */
    OK(run("CREATE TABLE t (a INT64 PRIMARY KEY)"));     /* t_pkey1 */
    OK(run("CREATE TABLE m (a INT64, b INT64, PRIMARY KEY (b, a))"));
    OK(run("CREATE INDEX z_pkey ON m (a)"));
    OK(run("CREATE TABLE z (a INT64 PRIMARY KEY)"));     /* z_pkey1, op 40 */
    OK(run("CREATE TABLE n (a INT64, CONSTRAINT nk PRIMARY KEY (a))"));
    OK(run("CREATE TABLE q (a INT64)"));
    OK(run("ALTER TABLE q ADD CONSTRAINT qk PRIMARY KEY (a)"));
    OK(run("CREATE TABLE plain (a INT64 PRIMARY KEY)")); /* the default: no CONSTRAINT spelled */
    OK(run("CREATE TABLE uq (a INT64 PRIMARY KEY, b INT64 UNIQUE, c INT64, CONSTRAINT uqc UNIQUE (c, b))"));
    OK(run("ALTER TABLE uq ADD UNIQUE (c)"));
    OK(run("CREATE UNIQUE INDEX uqi ON uq (b, c)")); /* no constraint's: a CREATE UNIQUE INDEX again */
    before = strdup(csv(kAllKeys));
    char *bcons = strdup(csv(kUniqCons)), *bkcu = strdup(csv(kUniqKcu)), *bidx = strdup(csv(kIdxOf));
    CHECK(before && strstr(before, "\"t2\",\"t_pkey\"") && strstr(before, "\"t\",\"t_pkey1\"") && strstr(before, "\"z\",\"z_pkey1\""));
    CHECK(bcons && strstr(bcons, "\"uq\",\"uq_b_key\"") && strstr(bcons, "\"uq\",\"uq_c_key\"") && strstr(bcons, "\"uq\",\"uqc\"") &&
          !strstr(bcons, "uqi"));
    dump = kdump_of(db);
    CHECK(dump && strstr(dump, "CONSTRAINT t_pkey PRIMARY KEY (a)") && strstr(dump, "CONSTRAINT t_pkey1 PRIMARY KEY (a)") && strstr(dump, "CONSTRAINT z_pkey1 PRIMARY KEY (a)") &&
          strstr(dump, "CONSTRAINT nk PRIMARY KEY (a)") && strstr(dump, "CONSTRAINT qk PRIMARY KEY (a)") &&
          strstr(dump, "CREATE TABLE plain (a INT64 PRIMARY KEY)") && strstr(dump, "ALTER TABLE uq ADD CONSTRAINT uq_b_key UNIQUE (b);") &&
          strstr(dump, "ALTER TABLE uq ADD CONSTRAINT uqc UNIQUE (c, b);") && strstr(dump, "CREATE UNIQUE INDEX uqi ON uq (b, c);"));
    kclose(db);
    db = make_twins(d);
    CHECK(db);
    if (!db || !dump || !before || !bcons || !bkcu || !bidx) return;
    OK(run("DROP TABLE h")); /* the dump makes the twins itself */
    OK(run("DROP TABLE w"));
    CHECK(kdump_restore(dump) == 0);
    CHECK(!strcmp(csv(kAllKeys), before)); /* format 2, a dump restored: the same names */
    CHECK(!strcmp(csv(kUniqCons), bcons));
    CHECK(!strcmp(csv(kUniqKcu), bkcu));
    CHECK(!strcmp(csv(kIdxOf), bidx));
    CHECK(verify_db(db) == 0);
    kclose(db);
    CHECK(audit_dir(d));
    free(dump);
    free(before);
    free(bcons);
    free(bkcu);
    free(bidx);
}

/* ---- f2keys K3 (D42 #8): a keyless table's UNIQUE index as ON CONFLICT's arbiter, KEYSP.md k3a-k3e ---- */

/* sql run on a session, its outcome as text: the rendered rows or status, or "ERR <code> <msg>" */
static const char *outcome(imdb_session *s, const char *sql)
{
    imdb_result r;
    imdb_err_clear(&g_e);
    int rc = imdb_exec_one(s, sql, strlen(sql), NULL, 0, &r, &g_e);
    if (rc) {
        snprintf(g_out, sizeof g_out, "ERR %d %s", rc, g_e.msg);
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

/* the same statement ({T} the table) on the keyless hu, whose UNIQUE index on a arbitrates, and on its twin wu keyed by a:
 * one outcome (a refusal's code alike, its words but the table's name and the index's) */
static void twin_step(imdb_session *s, const char *tmpl, int line)
{
    char qh[600], qw[600];
    qfor(tmpl, "hu", qh, sizeof qh);
    qfor(tmpl, "wu", qw, sizeof qw);
    char *a = strdup(outcome(s, qh));
    const char *b = outcome(s, qw);
    bool same = a && (!strcmp(a, b) || (!strncmp(a, "ERR ", 4) && !strncmp(b, "ERR ", 4) && atoi(a + 4) == atoi(b + 4)));
    if (!same) {
        char m[2000];
        snprintf(m, sizeof m, "%s\n      hu: %.700s\n      wu: %.700s", tmpl, a ? a : "?", b);
        test_fail(__FILE__, line, m);
    }
    free(a);
}
#define TWIN(tmpl) twin_step(&g_s, (tmpl), __LINE__)

static void twins_hold_the_same(const char *phase)
{
    static const char *const qs[] = {"SELECT a, b, c FROM {T} ORDER BY a, b, c", "SELECT COUNT(*), SUM(c), MIN(b), MAX(b) FROM {T}",
                                     "SELECT b, c FROM {T} WHERE a = 1", "SELECT a FROM {T} WHERE a > 3 ORDER BY a"};
    static const char *const paths[] = {"auto", "scan", "store", "index"};
    char set[64], qh[300], qw[300];
    OK(run("SET cross_check = on"));
    for (size_t pi = 0; pi < sizeof paths / sizeof *paths; pi++) {
        snprintf(set, sizeof set, "SET access_path = %s", paths[pi]);
        OK(run(set));
        for (size_t i = 0; i < sizeof qs / sizeof *qs; i++) {
            qfor(qs[i], "hu", qh, sizeof qh);
            qfor(qs[i], "wu", qw, sizeof qw);
            char *a = strdup(csv(qh));
            const char *b = csv(qw);
            if (!a || strcmp(a, b) || !strncmp(b, "ERR ", 4)) {
                char m[1800];
                snprintf(m, sizeof m, "%s, %s: %s\n      hu: %.600s\n      wu: %.600s", phase, paths[pi], qs[i], a ? a : "?", b);
                test_fail(__FILE__, __LINE__, m);
            }
            free(a);
        }
    }
    OK(run("SET access_path = auto"));
    OK(run("SET cross_check = off"));
}

/* the arbiter against a twin keyed by a (the key path's answers, PostgreSQL's for these: KEYSP.md k3a): DO NOTHING, DO UPDATE
 * with EXCLUDED, WHERE and RETURNING, two proposals of one key, INSERT ... SELECT, a transaction's own row, no target; two
 * sessions; then the keyless table's own: NULLs, two unique indexes, a target's order, DO UPDATE moving the arbiter's column;
 * through a CHECKPOINT, VERIFY, the auditor, a full replay and a replica */
static void t_keyless_onconflict_unique(void)
{
    const char *tmp = test_tmpdir();
    char p[700], r[700], st[700];
    snprintf(p, sizeof p, "%s/p", tmp);
    snprintf(r, sizeof r, "%s/r", tmp);
    snprintf(st, sizeof st, "%s/stream", tmp);
    imdb_db *db = make_twins(p);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE TABLE hu (a INT64, b TEXT, c INT64)"));
    OK(run("CREATE UNIQUE INDEX hua ON hu (a)"));
    OK(run("CREATE TABLE wu (a INT64 PRIMARY KEY, b TEXT, c INT64)"));
    TWIN("INSERT INTO {T} VALUES (1, 'x', 10), (2, 'y', 20)");
    TWIN("INSERT INTO {T} VALUES (1, 'n', 11) ON CONFLICT (a) DO NOTHING RETURNING a, b");
    TWIN("INSERT INTO {T} VALUES (1, 'u', 12) ON CONFLICT (a) DO UPDATE SET b = EXCLUDED.b, c = {T}.c + EXCLUDED.c RETURNING a, b, c");
    TWIN("INSERT INTO {T} VALUES (3, 'z', 30) ON CONFLICT (a) DO UPDATE SET b = EXCLUDED.b RETURNING a, b, c");
    TWIN("INSERT INTO {T} VALUES (2, 'w', 0) ON CONFLICT (a) DO UPDATE SET b = EXCLUDED.b WHERE {T}.c > 100 RETURNING a, b");
    TWIN("INSERT INTO {T} VALUES (4, 'p', 1), (4, 'q', 2) ON CONFLICT (a) DO NOTHING");
    TWIN("INSERT INTO {T} VALUES (5, 'p', 1), (5, 'q', 2) ON CONFLICT (a) DO UPDATE SET b = EXCLUDED.b"); /* twice: refused */
    TWIN("INSERT INTO {T} SELECT a + 2, b, c FROM {T} ON CONFLICT (a) DO NOTHING RETURNING a");
    TWIN("INSERT INTO {T} VALUES (1, 'r', 0), (9, 'r', 9) ON CONFLICT DO NOTHING");
    OK(run("BEGIN")); /* both in one transaction: its own row arbitrates */
    TWIN("INSERT INTO {T} VALUES (12, 't', 1)");
    TWIN("INSERT INTO {T} VALUES (12, 't2', 2) ON CONFLICT (a) DO UPDATE SET c = {T}.c + EXCLUDED.c RETURNING a, b, c");
    OK(run("COMMIT"));
    twins_hold_the_same("in memory");
    OK(run("CHECKPOINT"));
    TWIN("INSERT INTO {T} VALUES (3, 'cp', 3) ON CONFLICT (a) DO UPDATE SET b = EXCLUDED.b RETURNING a, b"); /* a row in the lake */
    twins_hold_the_same("after a CHECKPOINT");
    /* two sessions: s2 meets a key g_s's open transaction holds once it commits (the first committer wins), and a key committed
     * after its snapshot (CONFLICT), each alike on both */
    imdb_session s2;
    imdb_session_init(&s2, db);
    const char *const twin2[][2] = {{"g", "BEGIN"}, {"g", "INSERT INTO {T} VALUES (7, 's1', 0)"},
                                    {"s", "INSERT INTO {T} VALUES (7, 's2', 0) ON CONFLICT (a) DO NOTHING"}, {"g", "COMMIT"},
                                    {"s", "BEGIN"}, {"s", "SELECT COUNT(*) FROM {T}"}, {"g", "INSERT INTO {T} VALUES (8, 'g', 0)"},
                                    {"s", "INSERT INTO {T} VALUES (8, 's', 0) ON CONFLICT (a) DO UPDATE SET b = 's'"},
                                    {"s", "INSERT INTO {T} VALUES (8, 's', 0) ON CONFLICT (a) DO NOTHING"}, {"s", "ROLLBACK"}};
    enum { NTW = sizeof twin2 / sizeof *twin2 };
    char *got[2][NTW];
    for (int tw = 0; tw < 2; tw++)
        for (size_t i = 0; i < NTW; i++) {
            char q[300];
            qfor(twin2[i][1], tw ? "wu" : "hu", q, sizeof q);
            got[tw][i] = strdup(outcome(twin2[i][0][0] == 'g' ? &g_s : &s2, q));
        }
    for (size_t i = 0; i < NTW; i++) {
        const char *a = got[0][i] ? got[0][i] : "?", *b = got[1][i] ? got[1][i] : "!";
        bool same = !strcmp(a, b) || (!strncmp(a, "ERR ", 4) && !strncmp(b, "ERR ", 4) && atoi(a + 4) == atoi(b + 4));
        if (!same) {
            char m[900];
            snprintf(m, sizeof m, "two sessions, %s: hu %.300s, wu %.300s", twin2[i][1], a, b);
            test_fail(__FILE__, __LINE__, m);
        }
        free(got[0][i]);
        free(got[1][i]);
    }
    CHECK(strstr(csv("SELECT 1 FROM hu WHERE a = 7"), "1") != NULL);
    imdb_session_close(&s2);
    CHECK(strstr(csv("SELECT b FROM hu WHERE a = 7"), "s2") != NULL);
    twins_hold_the_same("after two sessions");
    /* the coordinator's 3.: an open transaction's DELETE of the arbiter's row. Another session meets the row live (a parked
     * transaction's writes are its own: imdb_unique_lookup's walk never sees them), then the DELETE rolled back, then one
     * committed; and the deleting transaction's own ON CONFLICT on the key (its ended version breaks the walk: no arbiter, the
     * insert); each step alike on the keyed twin, and never two live rows of one key */
    const char *const del[][2] = {{"g", "BEGIN"}, {"g", "DELETE FROM {T} WHERE a = 1"},
                                  {"s", "INSERT INTO {T} VALUES (1, 'd1', 0) ON CONFLICT (a) DO NOTHING"},
                                  {"s", "INSERT INTO {T} VALUES (1, 'd2', 0) ON CONFLICT (a) DO UPDATE SET b = 'd2'"},
                                  {"g", "ROLLBACK"}, {"g", "BEGIN"}, {"g", "DELETE FROM {T} WHERE a = 1"},
                                  {"s", "INSERT INTO {T} VALUES (1, 'd4', 0) ON CONFLICT (a) DO UPDATE SET b = 'd4'"},
                                  {"g", "COMMIT"}, /* the first committer wins: g's DELETE refused */
                                  {"g", "BEGIN"}, {"g", "DELETE FROM {T} WHERE a = 2"},
                                  {"s", "INSERT INTO {T} VALUES (2, 'd3', 0) ON CONFLICT (a) DO NOTHING"}, {"g", "COMMIT"},
                                  {"g", "BEGIN"}, {"g", "DELETE FROM {T} WHERE a = 3"},
                                  {"g", "INSERT INTO {T} VALUES (3, 'own', 0) ON CONFLICT (a) DO NOTHING"},
                                  {"g", "INSERT INTO {T} VALUES (3, 'own2', 0) ON CONFLICT (a) DO UPDATE SET b = 'own3'"},
                                  {"g", "COMMIT"}, {"s", "SELECT a, b FROM {T} WHERE a <= 3 ORDER BY a, b"},
                                  {"s", "SELECT a, COUNT(*) FROM {T} GROUP BY a HAVING COUNT(*) > 1"}};
    enum { NDEL = sizeof del / sizeof *del };
    imdb_session_init(&s2, db);
    char *dg[2][NDEL];
    for (int tw = 0; tw < 2; tw++) /* the whole sequence on hu, then on wu */
        for (size_t i = 0; i < NDEL; i++) {
            char q[300];
            qfor(del[i][1], tw ? "wu" : "hu", q, sizeof q);
            dg[tw][i] = strdup(outcome(del[i][0][0] == 'g' ? &g_s : &s2, q));
        }
    for (size_t i = 0; i < NDEL; i++) {
        const char *a = dg[0][i] ? dg[0][i] : "?", *b = dg[1][i] ? dg[1][i] : "!";
        bool same = !strcmp(a, b) || (!strncmp(a, "ERR ", 4) && !strncmp(b, "ERR ", 4) && atoi(a + 4) == atoi(b + 4));
        if (!strncmp(a, "COMMIT", 6) && !strncmp(b, "COMMIT", 6)) same = true; /* its commit's number */
        if (getenv("IMDB_F2KEYS_SHOW")) fprintf(stderr, "    [%s] %s\n      hu: %.200s\n      wu: %.200s\n", del[i][0], del[i][1], a, b);
        if (!same) {
            char m[900];
            snprintf(m, sizeof m, "a deleting transaction, %s: hu %.300s, wu %.300s", del[i][1], a, b);
            test_fail(__FILE__, __LINE__, m);
        }
        free(dg[0][i]);
        free(dg[1][i]);
    }
    imdb_session_close(&s2);
    CHECK(!strcmp(csv("SELECT a, COUNT(*) FROM hu GROUP BY a HAVING COUNT(*) > 1"), "a,count\n"));
    CHECK(strstr(csv("SELECT b FROM hu WHERE a = 3"), "own3") != NULL);
    twins_hold_the_same("after a deleting transaction");
    /* the keyless table's own: NULLs never conflict; two unique indexes (no target: either arbitrates; a target: its own, the
     * other's duplicate refused 23505); a target in another order or of other columns; DO UPDATE moving the arbiter's column */
    OK(run("INSERT INTO hu VALUES (NULL, 'n1', 0), (NULL, 'n2', 0) ON CONFLICT (a) DO NOTHING"));
    CHECK(count_of("SELECT COUNT(*) FROM hu WHERE a IS NULL") == 2);
    OK(run("DELETE FROM hu WHERE a IS NULL")); /* the twin holds none: the twins alike again */
    OK(run("CREATE TABLE g (a INT64, b TEXT, c INT64)"));
    OK(run("CREATE UNIQUE INDEX ga ON g (a)"));
    OK(run("CREATE UNIQUE INDEX gc ON g (c)"));
    OK(run("INSERT INTO g VALUES (1, 'x', 10)"));
    OK(run("INSERT INTO g VALUES (2, 'k', 10) ON CONFLICT DO NOTHING")); /* gc arbitrates: nothing */
    CHECK(count_of("SELECT COUNT(*) FROM g") == 1);
    REFUSED_AS("INSERT INTO g VALUES (2, 'k', 10) ON CONFLICT (a) DO NOTHING", IMDB_ERR_CONSTRAINT, "23505", "unique index gc");
    REFUSED_AS("INSERT INTO g VALUES (2, 'k', 10) ON CONFLICT (b) DO NOTHING", IMDB_ERR_INVALID, "42P10",
               "there is no unique or exclusion constraint matching the ON CONFLICT specification");
    OK(run("CREATE TABLE u2 (a INT64, b INT64, v TEXT)"));
    OK(run("CREATE UNIQUE INDEX uab ON u2 (a, b)"));
    OK(run("CREATE INDEX uv ON u2 (v)"));
    OK(run("INSERT INTO u2 VALUES (1, 1, 'x')"));
    OK(run("INSERT INTO u2 VALUES (1, 1, 'y') ON CONFLICT (b, a) DO UPDATE SET v = EXCLUDED.v"));
    CHECK(strstr(csv("SELECT v FROM u2"), "y") != NULL && count_of("SELECT COUNT(*) FROM u2") == 1);
    REFUSED_AS("INSERT INTO u2 VALUES (1, 1, 'z') ON CONFLICT (a) DO NOTHING", IMDB_ERR_INVALID, "42P10", "no unique or exclusion");
    REFUSED_AS("INSERT INTO u2 VALUES (1, 1, 'z') ON CONFLICT (a, b, v) DO NOTHING", IMDB_ERR_INVALID, "42P10", "no unique or exclusion");
    REFUSED_AS("INSERT INTO u2 VALUES (1, 1, 'z') ON CONFLICT (v) DO NOTHING", IMDB_ERR_INVALID, "42P10", "no unique or exclusion");
    REFUSED_AS("INSERT INTO u2 VALUES (1, 1, 'z') ON CONFLICT (a, a) DO NOTHING", IMDB_ERR_INVALID, "42P10", "no unique or exclusion");
    OK(run("CREATE TABLE w2 (a INT64, b TEXT, CONSTRAINT w2a UNIQUE (a))")); /* a UNIQUE constraint arbitrates as well */
    OK(run("INSERT INTO w2 VALUES (1, 'x')"));
    OK(run("INSERT INTO w2 VALUES (1, 'y') ON CONFLICT (a) DO UPDATE SET a = 2"));
    OK(run("INSERT INTO w2 VALUES (2, 'y') ON CONFLICT (a) DO UPDATE SET a = EXCLUDED.a + 10, b = 'moved'"));
    CHECK(strstr(csv("SELECT a, b FROM w2"), "12,\"moved\"") != NULL && count_of("SELECT COUNT(*) FROM w2") == 1);
    OK(run("CHECKPOINT"));
    CHECK(verify_db(db) == 0);
    kclose(db);
    CHECK(audit_dir(p));
    db = kopen(p, true);
    CHECK(db);
    if (!db) return;
    twins_hold_the_same("after a full replay");
    TWIN("INSERT INTO {T} VALUES (2, 'rp', 0) ON CONFLICT (a) DO UPDATE SET b = EXCLUDED.b RETURNING a, b");
    CHECK(verify_db(db) == 0);
    kclose(db);
    CHECK(audit_dir(p));
    OK(imdb_init(r, true, p, E));
    OK(ship_to_file(p, 0, st, E));
    imdb_open_opts o = {.sync = 0};
    imdb_db *rd = NULL;
    OK(imdb_open(r, &o, &rd, E));
    if (!rd) return;
    uint64_t applied = 0;
    OK(apply_file(rd, st, &applied, E));
    CHECK(verify_db(rd) == 0);
    imdb_close(rd);
    CHECK(audit_dir(r));
    db = kopen(r, false);
    CHECK(db);
    if (!db) return;
    twins_hold_the_same("on the replica");
    kclose(db);
}

/* ---- f2keys K4 (D42 #8): UPDATE ... FROM and DELETE ... USING of a keyless target, by version (KEYSP.md k4a-k4c) ---- */

static int line_cmp(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

/* s's lines sorted in place (a RETURNING's rows come in the target's order: h's by version, w's by its key, and an UPDATE
 * moves a version: the twins' rows alike as sets) */
static void lines_sorted(char *s)
{
    static char *ln[4096];
    static char out[1 << 20];
    size_t n = 0, o = 0, cap = strlen(s); /* the result kept within s (a last line without its newline gains one) */
    for (char *p = strtok(s, "\n"); p && n < sizeof ln / sizeof *ln; p = strtok(NULL, "\n")) ln[n++] = p;
    qsort(ln, n, sizeof *ln, line_cmp);
    for (size_t i = 0; i < n && o + strlen(ln[i]) + 2 < sizeof out; i++) o += (size_t)snprintf(out + o, sizeof out - o, "%s\n", ln[i]);
    if (o > cap) o = cap;
    memcpy(s, out, o);
    s[o] = 0;
}

/* one write on h and on its twin w ({T}), its outcome alike (a RETURNING's rows as a set), then the twins on every path */
static void twin_write(const char *tmpl, const char *phase, int line)
{
    char qh[600], qw[600];
    qfor(tmpl, "h", qh, sizeof qh);
    qfor(tmpl, "w", qw, sizeof qw);
    char *a = strdup(csv(qh));
    char *b = strdup(csv(qw));
    if (a && b) lines_sorted(a), lines_sorted(b);
    if (!a || !b || strcmp(a, b) || !strncmp(b, "ERR ", 4)) {
        char m[2000];
        snprintf(m, sizeof m, "%s: %s\n      h: %.700s\n      w: %.700s", phase, tmpl, a ? a : "?", b ? b : "?");
        test_fail(__FILE__, line, m);
    }
    free(a);
    free(b);
}
#define TWIN_WRITE(tmpl, phase) twin_write((tmpl), (phase), __LINE__)

static void t_keyless_join_write(void)
{
    const char *tmp = test_tmpdir();
    char p[700], r[700], st[700];
    snprintf(p, sizeof p, "%s/p", tmp);
    snprintf(r, sizeof r, "%s/r", tmp);
    snprintf(st, sizeof st, "%s/stream", tmp);
    imdb_db *db = make_twins(p);
    CHECK(db);
    if (!db) return;
    put_rows(0, 200); /* every 7th row twice: equal keyless rows */
    OK(run("CREATE TABLE src (a INT64 PRIMARY KEY, d INT64, e TEXT)"));
    OK(run("INSERT INTO src VALUES (0, 1, 'z0'), (1, 2, 'z1'), (7, 3, 'z7'), (14, 4, 'z14'), (21, 5, 'z21'), (35, 6, 'z35'), (49, 7, 'z49')"));
    /* k4a: each row a pair names updated once, equal rows each; RETURNING both sides */
    TWIN_WRITE("UPDATE {T} SET c = c + src.d FROM src WHERE {T}.a = src.a AND src.d <= 3 RETURNING {T}.a AS ra, {T}.b AS rb, {T}.c AS rc, src.e", "in memory");
    compare_all("after UPDATE ... FROM");
    TWIN_WRITE("UPDATE {T} SET b = src.e FROM src WHERE src.a = {T}.a AND {T}.d", "in memory");
    compare_all("after a second UPDATE ... FROM");
    TWIN_WRITE("DELETE FROM {T} USING src WHERE {T}.a = src.a AND src.d = 4 RETURNING {T}.a AS ra, {T}.c AS rc, src.e", "in memory");
    compare_all("after DELETE ... USING");
    OK(run("BEGIN")); /* in a transaction, then rolled back */
    TWIN_WRITE("UPDATE {T} SET a = {T}.a + 1000 FROM src WHERE {T}.a = src.a", "in a transaction");
    OK(run("ROLLBACK"));
    compare_all("after a rolled-back UPDATE ... FROM");
    OK(run("BEGIN")); /* its own rows first */
    TWIN_WRITE("UPDATE {T} SET c = 0 WHERE a = 21", "in a transaction");
    TWIN_WRITE("UPDATE {T} SET c = c + src.d FROM src WHERE {T}.a = src.a AND src.a = 21 RETURNING {T}.c AS rc", "in a transaction");
    OK(run("COMMIT"));
    compare_all("after a transaction's UPDATE ... FROM");
    OK(run("CHECKPOINT")); /* rows from the lake */
    TWIN_WRITE("UPDATE {T} SET c = c * 2 FROM src WHERE {T}.a = src.a RETURNING {T}.a AS ra, {T}.c AS rc", "after a CHECKPOINT");
    TWIN_WRITE("DELETE FROM {T} USING src WHERE {T}.a = src.a AND src.d = 7", "after a CHECKPOINT");
    compare_all("after writes over the lake");
    /* the coordinator's 15:5x point 3: a source of several tables, the target's versions riding the chain's row sets */
    OK(run("CREATE TABLE src2 (a INT64 PRIMARY KEY, f INT64)"));
    OK(run("INSERT INTO src2 VALUES (0, 5), (1, 2), (7, 9), (21, 4), (49, 2)"));
    TWIN_WRITE("UPDATE {T} SET c = c + src2.f FROM src, src2 WHERE {T}.a = src.a AND src.a = src2.a RETURNING {T}.a AS ra, {T}.c AS rc, src.e",
               "from two tables");
    TWIN_WRITE("UPDATE {T} SET b = src.e FROM src2, src WHERE src.a = src2.a AND {T}.a = src2.a AND src2.f = 4", "from two tables");
    TWIN_WRITE("DELETE FROM {T} USING src, src2 WHERE {T}.a = src.a AND src2.a = src.a AND src2.f = 9 RETURNING {T}.a AS ra",
               "from two tables");
    compare_all("after writes from two tables");
    OK(run("SET cross_check = on")); /* both plans of the source's join: one pairs' list (vid0hold reset per run) */
    TWIN_WRITE("UPDATE {T} SET c = c + 1 FROM src WHERE {T}.a = src.a RETURNING {T}.a AS ra, {T}.c AS rc", "under cross_check");
    TWIN_WRITE("UPDATE {T} SET c = c + 2 FROM src, src2 WHERE {T}.a = src.a AND src.a = src2.a", "under cross_check, from two tables");
    TWIN_WRITE("DELETE FROM {T} USING src WHERE {T}.a = src.a AND src.d = 5", "under cross_check");
    OK(run("SET cross_check = off"));
    compare_all("after writes under cross_check");
    /* k4b, k4c: a row two pairs name. The keyed twin's rule refuses an UPDATE of it (format 1's, unchanged) and the keyless
     * target gives the same verdict (the coordinator's 16:2x: one verdict, whichever plan: SET join_plan hash and index, each
     * with cross_check running the other too); a DELETE removes it once (PostgreSQL's); equal rows each written once */
    OK(run("CREATE TABLE s2 (a INT64, d INT64)"));
    OK(run("INSERT INTO s2 VALUES (35, 100), (35, 200), (28, 7)"));
    OK(run("CREATE INDEX s2a ON s2 (a)")); /* a probe for the index plan */
    int64_t n35 = count_of("SELECT COUNT(*) FROM h WHERE a = 35"), n28 = count_of("SELECT COUNT(*) FROM h WHERE a = 28");
    CHECK(n35 >= 1 && n28 >= 2); /* a = 28: i = 28 (twice, 28 % 7 = 0), 78, ...: equal rows */
    static const char *const plans[] = {"hash", "index"};
    char want[64];
    OK(run("SET cross_check = on"));
    for (int pl = 0; pl < 2; pl++) {
        char set[64];
        snprintf(set, sizeof set, "SET join_plan = %s", plans[pl]);
        OK(run(set));
        REFUSED("UPDATE h SET c = s2.d FROM s2 WHERE h.a = s2.a AND h.a = 35", "it changes each row once");
        REFUSED("UPDATE w SET c = s2.d FROM s2 WHERE w.a = s2.a AND w.a = 35", "it changes each row once");
        snprintf(want, sizeof want, "UPDATE %lld", (long long)n28);
        CHECK(!strcmp(csv("UPDATE h SET c = c + s2.d FROM s2 WHERE h.a = s2.a AND h.a = 28"), want)); /* each equal row once */
        CHECK(!strcmp(csv("UPDATE w SET c = c + s2.d FROM s2 WHERE w.a = s2.a AND w.a = 28"), want));
    }
    OK(run("SET join_plan = auto"));
    OK(run("SET cross_check = off"));
    compare_all("after UPDATE ... FROM by each plan");
    snprintf(want, sizeof want, "DELETE %lld", (long long)n35);
    CHECK(!strcmp(csv("DELETE FROM h USING s2 WHERE h.a = s2.a AND h.a = 35"), want));
    CHECK(!strcmp(csv("DELETE FROM w USING s2 WHERE w.a = s2.a AND w.a = 35"), want));
    CHECK(count_of("SELECT COUNT(*) FROM h WHERE a = 35") == 0);
    compare_all("after a row two pairs name");
    CHECK(verify_db(db) == 0);
    kclose(db);
    CHECK(audit_dir(p));
    db = kopen(p, true); /* a full replay of the writes, by version */
    CHECK(db);
    if (!db) return;
    compare_all("after a full replay");
    TWIN_WRITE("UPDATE {T} SET c = c + 1 FROM src WHERE {T}.a = src.a", "after a full replay");
    compare_all("after a write past the replay");
    CHECK(verify_db(db) == 0);
    kclose(db);
    CHECK(audit_dir(p));
    OK(imdb_init(r, true, p, E));
    OK(ship_to_file(p, 0, st, E));
    imdb_open_opts o = {.sync = 0};
    imdb_db *rd = NULL;
    OK(imdb_open(r, &o, &rd, E));
    if (!rd) return;
    uint64_t applied = 0;
    OK(apply_file(rd, st, &applied, E));
    CHECK(verify_db(rd) == 0);
    imdb_close(rd);
    CHECK(audit_dir(r));
    db = kopen(r, false);
    CHECK(db);
    if (!db) return;
    compare_all("on the replica");
    kclose(db);
}

/* ---- f2keys K5 (D42 #8): DROP CONSTRAINT ... CASCADE and IF EXISTS, DROP INDEX of the key, the catalogs AS OF (KEYSP.md k5) ---- */

/* sql's first notice (message, then " | " and its detail when it has one), or "" for none; "ERR ..." on a refusal */
static const char *notice_of(const char *sql)
{
    imdb_result r;
    imdb_err_clear(&g_e);
    if (imdb_exec_one(&g_s, sql, strlen(sql), NULL, 0, &r, &g_e)) {
        snprintf(g_out, sizeof g_out, "ERR %s", g_e.msg);
        return g_out;
    }
    g_out[0] = 0;
    if (r.nnotes && r.notes.len > 1) {
        const char *m = (const char *)r.notes.p + 1, *d = m + strlen(m) + 1;
        snprintf(g_out, sizeof g_out, "%s%s%s", m, *d ? " | " : "", d);
    }
    imdb_result_free(&r);
    return g_out;
}

static void keys_at(uint64_t at, const char *want_kcu, int line)
{
    char q[400];
    snprintf(q, sizeof q, "SELECT constraint_name, column_name, ordinal_position FROM information_schema.key_column_usage AS OF %llu "
                          "WHERE table_name = 'g' ORDER BY 1, 3", (unsigned long long)at);
    const char *got = csv(q);
    if (strcmp(got, want_kcu)) {
        char m[900];
        snprintf(m, sizeof m, "AS OF %llu: key_column_usage\n      want: %s\n      got:  %.500s", (unsigned long long)at, want_kcu, got);
        test_fail(__FILE__, line, m);
    }
}

static void t_keyless_drop_constraint(void)
{
    const char *tmp = test_tmpdir();
    char p[700], r[700], st[700], f1[700], q[500];
    snprintf(p, sizeof p, "%s/p", tmp);
    snprintf(r, sizeof r, "%s/r", tmp);
    snprintf(st, sizeof st, "%s/stream", tmp);
    snprintf(f1, sizeof f1, "%s/f1", tmp);
    imdb_db *db = make_twins(p);
    CHECK(db);
    if (!db) return;
    /* k5a: a key two FOREIGN KEYs reference: RESTRICT refused (2BP01), CASCADE drops them, then the key */
    OK(run("CREATE TABLE t (a INT64 PRIMARY KEY, b INT64)"));
    OK(run("CREATE TABLE c (x INT64 PRIMARY KEY, y INT64 REFERENCES t (a))"));
    OK(run("CREATE TABLE c2 (x INT64 PRIMARY KEY, y INT64, CONSTRAINT c2y FOREIGN KEY (y) REFERENCES t)"));
    OK(run("INSERT INTO t VALUES (1, 1), (2, 2)"));
    OK(run("INSERT INTO c VALUES (10, 1)"));
    OK(run("INSERT INTO c2 VALUES (20, 2)"));
    REFUSED_AS("ALTER TABLE t DROP CONSTRAINT t_pkey", IMDB_ERR_INVALID, "2BP01", "c_y_fkey");
    REFUSED_AS("ALTER TABLE t DROP CONSTRAINT t_pkey RESTRICT", IMDB_ERR_INVALID, "2BP01", "c_y_fkey");
    OK(run("BEGIN"));
    REFUSED("ALTER TABLE t DROP CONSTRAINT t_pkey CASCADE", "commits on its own"); /* in a block: refused, nothing dropped */
    OK(run("ROLLBACK"));
    CHECK(count_of("SELECT COUNT(*) FROM information_schema.table_constraints WHERE constraint_type = 'FOREIGN KEY' AND table_name "
                   "IN ('c', 'c2')") == 2);
    CHECK(!strcmp(notice_of("ALTER TABLE t DROP CONSTRAINT t_pkey CASCADE"),
                  "drop cascades to 2 other objects | drop cascades to constraint c_y_fkey on table c\n"
                  "drop cascades to constraint c2y on table c2"));
    CHECK(count_of("SELECT COUNT(*) FROM information_schema.table_constraints WHERE constraint_type IN ('FOREIGN KEY', 'PRIMARY KEY') "
                   "AND table_name IN ('t', 'c', 'c2')") == 2); /* c's and c2's keys alone */
    OK(run("INSERT INTO t VALUES (1, 9)")); /* keyless now: a duplicate taken */
    OK(run("INSERT INTO c VALUES (11, 99)")); /* no FOREIGN KEY now */
    /* k5e: a self-reference */
    OK(run("CREATE TABLE sr (id INT64 PRIMARY KEY, pr INT64 REFERENCES sr (id))"));
    CHECK(!strcmp(notice_of("ALTER TABLE sr DROP CONSTRAINT sr_pkey CASCADE"), "drop cascades to constraint sr_pr_fkey on table sr"));
    CHECK(count_of("SELECT COUNT(*) FROM information_schema.table_constraints WHERE table_name = 'sr' AND constraint_type <> 'CHECK'") == 0);
    /* k5b: CASCADE of a key nothing references, of a CHECK, of a FOREIGN KEY, of a UNIQUE constraint: taken, no notice */
    OK(run("CREATE TABLE s (a INT64 PRIMARY KEY, b INT64 CONSTRAINT sb CHECK (b > 0), c INT64 REFERENCES c (x), d INT64 UNIQUE)"));
    CHECK(!strcmp(notice_of("ALTER TABLE s DROP CONSTRAINT s_pkey CASCADE"), ""));
    CHECK(!strcmp(notice_of("ALTER TABLE s DROP CONSTRAINT sb CASCADE"), ""));
    CHECK(!strcmp(notice_of("ALTER TABLE s DROP CONSTRAINT s_c_fkey CASCADE"), ""));
    CHECK(!strcmp(notice_of("ALTER TABLE s DROP CONSTRAINT s_d_key CASCADE"), ""));
    CHECK(count_of("SELECT COUNT(*) FROM information_schema.table_constraints WHERE table_name = 's' AND constraint_type <> 'CHECK'") == 0);
    /* k5c: IF EXISTS */
    CHECK(!strcmp(notice_of("ALTER TABLE s DROP CONSTRAINT IF EXISTS nosuch"), "constraint \"nosuch\" of relation \"s\" does not exist, skipping"));
    CHECK(!strcmp(notice_of("ALTER TABLE s DROP CONSTRAINT IF EXISTS nosuch CASCADE"),
                  "constraint \"nosuch\" of relation \"s\" does not exist, skipping"));
    REFUSED_AS("ALTER TABLE s DROP CONSTRAINT nosuch", IMDB_ERR_NOTFOUND, "42704", "does not exist");
    OK(run("ALTER TABLE c ADD CONSTRAINT cpos CHECK (x > 0)"));
    OK(run("ALTER TABLE c DROP CONSTRAINT IF EXISTS cpos")); /* one there: dropped */
    CHECK(count_of("SELECT COUNT(*) FROM information_schema.check_constraints WHERE constraint_name = 'cpos'") == 0);
    /* k5d: DROP INDEX of a key, in every form: 2BP01 */
    REFUSED_AS("DROP INDEX c_pkey", IMDB_ERR_INVALID, "2BP01", "cannot drop index c_pkey because constraint c_pkey on table c requires it");
    REFUSED_AS("DROP INDEX IF EXISTS c_pkey", IMDB_ERR_INVALID, "2BP01", "cannot drop index c_pkey because constraint c_pkey on table c requires it");
    REFUSED_AS("DROP INDEX c_pkey CASCADE", IMDB_ERR_INVALID, "2BP01", "cannot drop index c_pkey because constraint c_pkey on table c requires it");
    /* the catalogs AS OF: keyless below an ADD, k1 between, keyless after its DROP, k2 after the second ADD, a key column renamed */
    OK(run("CREATE TABLE g (a INT64, b TEXT)"));
    OK(run("INSERT INTO g VALUES (1, 'x'), (1, 'y')"));
    uint64_t c0 = db->seq;
    OK(run("DELETE FROM g WHERE b = 'y'"));
    OK(run("ALTER TABLE g ADD CONSTRAINT k1 PRIMARY KEY (a)"));
    uint64_t c1 = db->seq;
    OK(run("ALTER TABLE g DROP CONSTRAINT k1"));
    uint64_t c2 = db->seq;
    OK(run("ALTER TABLE g RENAME COLUMN a TO aa"));
    OK(run("ALTER TABLE g ADD CONSTRAINT k2 PRIMARY KEY (aa, b)"));
    uint64_t c3 = db->seq;
    for (int pass = 0; pass < 3; pass++) {
        keys_at(c0, "constraint_name,column_name,ordinal_position\n", __LINE__);
        keys_at(c1, "constraint_name,column_name,ordinal_position\n\"k1\",\"a\",1\n", __LINE__);
        keys_at(c2, "constraint_name,column_name,ordinal_position\n", __LINE__);
        keys_at(c3, "constraint_name,column_name,ordinal_position\n\"k2\",\"aa\",1\n\"k2\",\"b\",2\n", __LINE__);
        snprintf(q, sizeof q, "SELECT COUNT(*) FROM information_schema.table_constraints AS OF %llu WHERE table_name = 'g' AND "
                              "constraint_type = 'PRIMARY KEY'", (unsigned long long)c0);
        CHECK(count_of(q) == 0);
        snprintf(q, sizeof q, "SELECT indexdef FROM pg_catalog.pg_indexes AS OF %llu WHERE tablename = 'g'", (unsigned long long)c1);
        CHECK(strstr(csv(q), "CREATE UNIQUE INDEX k1 ON public.g USING btree (a)") != NULL);
        snprintf(q, sizeof q, "SELECT COUNT(*) FROM pg_catalog.pg_class AS OF %llu WHERE relname IN ('k1', 'k2')", (unsigned long long)c2);
        CHECK(count_of(q) == 0);
        snprintf(q, sizeof q, "SELECT COUNT(*) FROM pg_catalog.pg_class AS OF %llu WHERE relname = 'k1'", (unsigned long long)c1);
        CHECK(count_of(q) == 1);
        if (pass == 0) OK(run("CHECKPOINT"));
        CHECK(verify_db(db) == 0);
        kclose(db);
        CHECK(audit_dir(p));
        db = kopen(p, pass == 0); /* a full replay, then a snapshot open */
        CHECK(db);
        if (!db) return;
    }
    kclose(db);
    OK(imdb_init(r, true, p, E));
    OK(ship_to_file(p, 0, st, E));
    imdb_open_opts o = {.sync = 0};
    imdb_db *rd = NULL;
    OK(imdb_open(r, &o, &rd, E));
    if (!rd) return;
    uint64_t applied = 0;
    OK(apply_file(rd, st, &applied, E));
    CHECK(verify_db(rd) == 0);
    imdb_close(rd);
    CHECK(audit_dir(r));
    /* format 1: CASCADE of a CHECK taken (it had been 0A000), a key's refused by name, its AS OF answers the last shape's */
    imdb_err e = {0};
    CHECK(imdb_init(f1, false, NULL, &e) == 0);
    db = kopen(f1, false);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE TABLE f (a INT64 PRIMARY KEY, b INT64 CONSTRAINT fb CHECK (b > 0))"));
    uint64_t f0 = db->seq;
    OK(run("ALTER TABLE f RENAME COLUMN a TO aa"));
    OK(run("ALTER TABLE f DROP CONSTRAINT fb CASCADE"));
    REFUSED("ALTER TABLE f DROP CONSTRAINT f_pkey CASCADE", "format 2");
    snprintf(q, sizeof q, "SELECT column_name FROM information_schema.key_column_usage AS OF %llu WHERE table_name = 'f'", (unsigned long long)f0);
    CHECK(!strcmp(csv(q), "column_name\n\"aa\"\n")); /* the last shape, as before */
    kclose(db);
}

/* the coordinator's 16:2x point 1: op 40 is written by db.c imdb_create_table_key_name, which the SQL layer's CREATE and the C
 * API's imdb_create_table both call in a format-2 copy (its default name too, Q2). Through the C API alone: a keyed table made,
 * committed, then a snapshot open, a full replay, VERIFY, the auditor and a replica, its key txns_pkey each time */
static void t_keyless_api_create(void)
{
    const char *tmp = test_tmpdir();
    char p[700], r[700], st[700];
    snprintf(p, sizeof p, "%s/p", tmp);
    snprintf(r, sizeof r, "%s/r", tmp);
    snprintf(st, sizeof st, "%s/stream", tmp);
    imdb_err e = {0};
    CHECK(imdb_init(p, false, NULL, &e) == 0);
    imdb_open_opts o = {.sync = 0};
    imdb_db *db = NULL;
    OK(imdb_open(p, &o, &db, E));
    if (!db) return;
    setenv("IMDB_FORMAT2_TESTS", "1", 1);
    int urc = imdb_upgrade(db, 2, &e);
    unsetenv("IMDB_FORMAT2_TESTS");
    CHECK(urc == 0 && db->log_format == 2);
    OK(make_table(db, E)); /* imdb_begin, imdb_create_table (txns, keyed by id), imdb_commit */
    imdb_table *t = imdb_table_by_name(db, "txns");
    CHECK(t && !strcmp(t->hist.kname0, "txns_pkey")); /* op 40 of the default name */
    OK(ins1(db, 1, 7, 100, "api"));
    OK(imdb_checkpoint(db, E));
    imdb_close(db);
    CHECK(audit_dir(p));
    for (int pass = 0; pass < 2; pass++) {
        db = kopen(p, pass == 1); /* a snapshot open (manifest 22's byte), then a full replay (op 40) */
        CHECK(db);
        if (!db) return;
        KEY_IS("txns", "txns_pkey", pass ? "the C API's, a full replay" : "the C API's, a snapshot open");
        CHECK(count_of("SELECT COUNT(*) FROM txns") == 1);
        CHECK(verify_db(db) == 0);
        kclose(db);
    }
    OK(imdb_init(r, true, p, E));
    OK(ship_to_file(p, 0, st, E));
    imdb_db *rd = NULL;
    OK(imdb_open(r, &o, &rd, E));
    if (!rd) return;
    uint64_t applied = 0;
    OK(apply_file(rd, st, &applied, E));
    CHECK(verify_db(rd) == 0);
    imdb_close(rd);
    CHECK(audit_dir(r));
}

/* the coordinator's 16:2x point 4: pre-step names against format 2's 42P07 rules. A format-1 copy holding a table t and an
 * index t_pkey (on u), so t's key shows t_pkey1 (format 1's rule, at the read), a rename-then-recreate pair, upgraded, dumped
 * (a pre-step key's numbered name spelled CONSTRAINT t_pkey1 PRIMARY KEY), and restored into a fresh format-2 copy: the
 * restore succeeds, the keys' names and the indexes the same */
static void t_keyless_prestep_dump(void)
{
    const char *tmp = test_tmpdir();
    char f[700], d[700];
    snprintf(f, sizeof f, "%s/f1", tmp);
    snprintf(d, sizeof d, "%s/f2", tmp);
    imdb_err e = {0};
    CHECK(imdb_init(f, false, NULL, &e) == 0);
    imdb_db *db = kopen(f, false);
    CHECK(db && db->log_format == 1);
    if (!db) return;
    OK(run("CREATE TABLE u (x INT64 PRIMARY KEY)"));
    OK(run("CREATE INDEX t_pkey ON u (x)"));
    OK(run("CREATE TABLE t (a INT64 PRIMARY KEY, b TEXT)"));
    OK(run("CREATE TABLE r (a INT64 PRIMARY KEY)"));
    OK(run("ALTER TABLE r RENAME TO r2"));
    OK(run("CREATE TABLE r (a INT64 PRIMARY KEY)"));
    setenv("IMDB_FORMAT2_TESTS", "1", 1);
    int urc = imdb_upgrade(db, 2, &e);
    unsetenv("IMDB_FORMAT2_TESTS");
    CHECK(urc == 0);
    char *keys = strdup(csv(kAllKeys)), *idx = strdup(csv(kIdxOf));
    CHECK(keys && strstr(keys, "\"t\",\"t_pkey1\"") && strstr(keys, "\"r2\",\"r2_pkey\"") && strstr(keys, "\"r\",\"r_pkey\""));
    char *dump = kdump_of(db);
    CHECK(dump && strstr(dump, "CONSTRAINT t_pkey1 PRIMARY KEY (a)") && !strstr(dump, "CONSTRAINT r"));
    kclose(db);
    db = make_twins(d);
    CHECK(db);
    if (!db || !dump || !keys || !idx) return;
    OK(run("DROP TABLE h"));
    OK(run("DROP TABLE w"));
    CHECK(kdump_restore(dump) == 0); /* each CREATE taken: the pre-step clash spelled as its catalogs' name */
    CHECK(!strcmp(csv(kAllKeys), keys));
    CHECK(!strcmp(csv(kIdxOf), idx));
    CHECK(verify_db(db) == 0);
    kclose(db);
    CHECK(audit_dir(d));
    free(dump);
    free(keys);
    free(idx);
}

/* the coordinator's 16:2x point 5: CASCADE commits as it goes, each FOREIGN KEY's drop its own commit, then the key's (what a
 * replay sees between them: the FOREIGN KEYs gone one by one, the key still there); a failure part way, a log write failed
 * (the io hooks) at each place in turn until one lands after the first FOREIGN KEY's commit: dlog's words, and the copy
 * reopened by a full replay holding exactly the committed prefix, VERIFY and the auditor taking it */
static long g_wfail_at, g_wcount;
static long wfail_before(imdb_io_call *c, void *ctx)
{
    (void)ctx;
    if (c->op == IMDB_IO_WRITE && ++g_wcount == g_wfail_at) {
        errno = EIO;
        return -1;
    }
    return 0;
}

static void t_keyless_cascade_partway(void)
{
    const char *tmp = test_tmpdir();
    char p[700];
    bool found = false;
    for (long w = 1; w <= 16 && !found; w++) {
        snprintf(p, sizeof p, "%s/w%ld", tmp, w);
        imdb_db *db = make_twins(p);
        CHECK(db);
        if (!db) return;
        OK(run("CREATE TABLE t (a INT64 PRIMARY KEY)"));
        OK(run("CREATE TABLE c (x INT64 PRIMARY KEY, y INT64 REFERENCES t (a))"));
        OK(run("CREATE TABLE c2 (x INT64 PRIMARY KEY, y INT64, CONSTRAINT c2y FOREIGN KEY (y) REFERENCES t)"));
        uint64_t s0 = db->seq;
        imdb_io_hooks hk = {.before = wfail_before};
        g_wcount = 0, g_wfail_at = w;
        imdb_io_set_hooks(&hk);
        char *got = strdup(csv("ALTER TABLE t DROP CONSTRAINT t_pkey CASCADE"));
        imdb_io_set_hooks(NULL);
        if (got && strncmp(got, "ERR ", 4) != 0) { /* taken: the writes came short of w */
            CHECK(got && db->seq == s0 + 3); /* three commits: two FOREIGN KEYs, then the key */
            free(got);
            kclose(db);
            break;
        }
        found = strstr(got, "committed before it: foreign key c_y_fkey") != NULL;
        free(got);
        kclose(db);
        if (!found) continue;
        db = kopen(p, true);
        CHECK(db);
        if (!db) return;
        CHECK(count_of("SELECT COUNT(*) FROM information_schema.table_constraints WHERE constraint_name = 'c_y_fkey'") == 0);
        CHECK(count_of("SELECT COUNT(*) FROM information_schema.table_constraints WHERE constraint_name IN ('c2y', 't_pkey')") == 2);
        CHECK(verify_db(db) == 0);
        kclose(db);
        CHECK(audit_dir(p));
    }
    CHECK(found);
}

/* the coordinator's 16:5x: the name checks' cost at the worst, measured (IMDB_F2KEYS_MEASURE=1 alone; printed): 1,022 pre-step
 * tables, each keyed (no stored name: format 1's rule, numbered at the read) with two indexes, made in a format-1 copy and
 * upgraded; then a CREATE TABLE (create_key_name's choice, imdb_create_table_ex's index and key checks: every table's key name)
 * and a CREATE INDEX (imdb_index_check's imdb_relation_named) timed, and the two walks alone a hundred times; beside the same in
 * a fresh format-2 copy of one table */
static double now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e3 + (double)ts.tv_nsec / 1e6;
}

static void name_cost_run(imdb_db *db, const char *what)
{
    double t0 = now_ms();
    OK(run("CREATE TABLE late (a INT64 PRIMARY KEY, b INT64)"));
    double t1 = now_ms();
    OK(run("CREATE INDEX late_b ON late (b)"));
    double t2 = now_ms();
    for (int i = 0; i < 100; i++) CHECK(!imdb_relation_named(db, "nosuch_name"));
    double t3 = now_ms();
    char kn[IMDB_MAX_IDENT + 1];
    for (int i = 0; i < 100; i++) imdb_key_choose_name(db, "late2", NULL, 0, kn);
    double t4 = now_ms();
    fprintf(stderr, "    name cost, %s (%u tables): CREATE TABLE %.3f ms, CREATE INDEX %.3f ms; imdb_relation_named %.3f ms a call, "
                    "imdb_key_choose_name %.3f ms a call (100 each)\n", what, db->nt, t1 - t0, t2 - t1, (t3 - t2) / 100, (t4 - t3) / 100);
}

static void t_keyless_name_cost(void)
{
    if (!getenv("IMDB_F2KEYS_MEASURE")) return;
    const char *tmp = test_tmpdir();
    char f[700], s[700], q[200];
    snprintf(f, sizeof f, "%s/pre", tmp);
    snprintf(s, sizeof s, "%s/small", tmp);
    imdb_err e = {0};
    CHECK(imdb_init(f, false, NULL, &e) == 0);
    imdb_db *db = kopen(f, false);
    CHECK(db);
    if (!db) return;
    for (int i = 0; i < 1022; i++) {
        snprintf(q, sizeof q, "CREATE TABLE pre%04d (a INT64 PRIMARY KEY, b INT64, c INT64)", i);
        OK(run(q));
        snprintf(q, sizeof q, "CREATE INDEX pre%04d_b ON pre%04d (b)", i, i);
        OK(run(q));
        snprintf(q, sizeof q, "CREATE INDEX pre%04d_c ON pre%04d (c)", i, i);
        OK(run(q));
    }
    setenv("IMDB_FORMAT2_TESTS", "1", 1);
    int urc = imdb_upgrade(db, 2, &e);
    unsetenv("IMDB_FORMAT2_TESTS");
    CHECK(urc == 0);
    name_cost_run(db, "1,022 pre-step tables, two indexes each");
    kclose(db);
    db = make_twins(s);
    CHECK(db);
    if (!db) return;
    name_cost_run(db, "a fresh format-2 copy");
    kclose(db);
}

/* the coordinator's 17:2x point 2: imdb_key_named's prefix filter (a pre-step key's numbered name begins with its table's name,
 * cut no shorter than 50 bytes) against the plain walk (every live table's imdb_key_name, in id order) on 63-byte table names
 * sharing 50 to 58 bytes: pre-step keys at their default and numbered past an index (two of them one name, format 1's cut),
 * stored ones (a post-step CREATE past the same names, op 40; an ADD's, kind 15) and probe names around each; one answer each */
static const imdb_table *plain_key_named(imdb_db *db, const char *name)
{
    char kn[IMDB_MAX_IDENT + 1];
    for (uint32_t i = 0; i < db->nt; i++)
        if (!db->t[i]->dropped_at && imdb_key_name(db, db->t[i], kn) && !strcmp(kn, name)) return db->t[i];
    return NULL;
}

static void t_keyless_key_named_filter(void)
{
    const char *tmp = test_tmpdir();
    char f[700], q[300];
    snprintf(f, sizeof f, "%s/f", tmp);
    imdb_err e = {0};
    CHECK(imdb_init(f, false, NULL, &e) == 0);
    imdb_db *db = kopen(f, false);
    CHECK(db);
    if (!db) return;
    /* 63 bytes each: P (50 bytes) then 13 of their own; A and B share 58, A and E 57, A and C 55, A and D 50 */
    static const char *const nm[] = {
        "abcdefghij_abcdefghij_abcdefghij_abcdefghij_abcdefghijklmnopqrs", /* A */
        "abcdefghij_abcdefghij_abcdefghij_abcdefghij_abcdefghijklmnxxxxx", /* B */
        "abcdefghij_abcdefghij_abcdefghij_abcdefghij_abcdefghijkyyyyyyyy", /* C */
        "abcdefghij_abcdefghij_abcdefghij_abcdefghij_abcdefzzzzzzzzzzzzz", /* D */
        "abcdefghij_abcdefghij_abcdefghij_abcdefghij_abcdefghijklmwwwwww", /* E */
        "abcdefghij_abcdefghij_abcdefghij_abcdefghij_abcdefghijklmnqqqqq", /* F: post-step, shares 58 with A */
        "abcdefghij_abcdefghij_abcdefghij_abcdefghij_abcdefghijklmnoppp0", /* G: post-step keyless, then ADD PRIMARY KEY */
    };
    OK(run("CREATE TABLE holder (x INT64 PRIMARY KEY)"));
    snprintf(q, sizeof q, "CREATE INDEX %.58s_pkey ON holder (x)", nm[0]); /* A's default held: A's and B's keys numbered */
    OK(run(q));
    for (int i = 0; i < 5; i++) {
        snprintf(q, sizeof q, "CREATE TABLE %s (a INT64 PRIMARY KEY)", nm[i]);
        OK(run(q));
    }
    setenv("IMDB_FORMAT2_TESTS", "1", 1);
    int urc = imdb_upgrade(db, 2, &e);
    unsetenv("IMDB_FORMAT2_TESTS");
    CHECK(urc == 0);
    snprintf(q, sizeof q, "CREATE TABLE %s (a INT64 PRIMARY KEY)", nm[5]); /* past the index and A's and B's numbered key */
    OK(run(q));
    snprintf(q, sizeof q, "CREATE TABLE %s (a INT64)", nm[6]);
    OK(run(q));
    snprintf(q, sizeof q, "ALTER TABLE %s ADD PRIMARY KEY (a)", nm[6]);
    OK(run(q));
    char a57p1[80], probes[64][80];
    int np = 0, hits = 0;
    snprintf(a57p1, sizeof a57p1, "%.57s_pkey1", nm[0]);
    CHECK(plain_key_named(db, a57p1) != NULL); /* A's key numbered: the case the filter's cut must keep */
    for (uint32_t i = 0; i < db->nt && np < 40; i++) /* every key's name, and the table names */
        if (imdb_key_name(db, db->t[i], probes[np])) np++;
    for (int i = 0; i < 7; i++) snprintf(probes[np++], sizeof probes[0], "%s", nm[i]);
    static const char *const lab[] = {"pkey", "pkey1", "pkey2", "pkey9", "pkey12"};
    for (int i = 0; i < 5 && np < 63; i++)
        for (int cut = 48; cut <= 58 && np < 63; cut += 5) {
            snprintf(probes[np++], sizeof probes[0], "%.*s_%s", cut, nm[0], lab[i]);
        }
    for (int i = 0; i < np; i++) {
        const imdb_table *a = imdb_key_named(db, probes[i]), *b = plain_key_named(db, probes[i]);
        hits += b != NULL;
        if (a != b) {
            char m[300];
            snprintf(m, sizeof m, "probe %s: the filter's %s, the plain walk's %s", probes[i], a ? a->s.name : "none", b ? b->s.name : "none");
            test_fail(__FILE__, __LINE__, m);
        }
    }
    CHECK(hits >= 8); /* the keys found: each table's, A's numbered one among them */
    kclose(db);
}

/* the coordinator's handback checks (fe/v123/F2KEYS-CHECKLIST.md, 11-30): what format 1's statements answer now. Changed by
 * f2keys K5, PostgreSQL 14's answers (main 56cff30 refused each: IF EXISTS a 42601, CASCADE of a CHECK or a FOREIGN KEY
 * 0A000); unchanged from main (its answers recorded 11-30 19:2x by its own binary): DROP INDEX of a key's default name, its
 * IF EXISTS, DROP CONSTRAINT of a key (format 2's), a CREATE or RENAME onto a table's name (IMDB_ERR_CONSTRAINT, 42P07) */
static void t_keyless_format1_drops(void)
{
    char p[700];
    snprintf(p, sizeof p, "%s/f1", test_tmpdir());
    imdb_err e = {0};
    CHECK(imdb_init(p, false, NULL, &e) == 0);
    imdb_db *db = kopen(p, false);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE TABLE p (a INT64 PRIMARY KEY, b INT64, CONSTRAINT pc CHECK (b > 0))"));
    OK(run("CREATE TABLE c (x INT64 PRIMARY KEY, a INT64, CONSTRAINT cf FOREIGN KEY (a) REFERENCES p (a))"));
    CHECK(strstr(notice_of("ALTER TABLE p DROP CONSTRAINT IF EXISTS nosuch"), "does not exist, skipping") != NULL);
    REFUSED("INSERT INTO p VALUES (1, -1)", "pc");
    OK(run("ALTER TABLE p DROP CONSTRAINT pc CASCADE"));
    OK(run("INSERT INTO p VALUES (1, -1)")); /* the CHECK gone */
    REFUSED("INSERT INTO c VALUES (1, 999)", "cf");
    OK(run("ALTER TABLE c DROP CONSTRAINT cf CASCADE"));
    OK(run("INSERT INTO c VALUES (1, 999)")); /* the FOREIGN KEY gone */
    REFUSED("DROP INDEX p_pkey", "no index p_pkey");
    OK(run("DROP INDEX IF EXISTS p_pkey"));
    REFUSED("ALTER TABLE p DROP CONSTRAINT p_pkey", "format 2's");
    REFUSED_AS("CREATE TABLE p (z INT64 PRIMARY KEY)", IMDB_ERR_CONSTRAINT, "42P07", "table p already exists");
    REFUSED_AS("ALTER TABLE c RENAME TO p", IMDB_ERR_CONSTRAINT, "42P07", "a table or view p already exists");
    kclose(db);
}

/* the coordinator's handback check 3: ON CONFLICT's arbiter when another session COMMITS a DELETE, or an UPDATE, of the
 * arbiter's row after this transaction's snapshot. The keyless table hu (a UNIQUE index arbitrating: imdb_unique_lookup)
 * answers as PostgreSQL 14 at REPEATABLE READ does (fe/v123/pg/rr.out: the DELETE frees the key, the UPDATE is 40001); its
 * keyed twin wu takes format 1's path, which looks the key up at the snapshot: after the DELETE, D42 9b's 40001 (decided
 * 12-01: the key freed since; the block doomed, so DO UPDATE and COMMIT answer the same words); after the UPDATE, DO NOTHING
 * skips (the UPDATE half, held for D42 #7).
 * Each table's answer is asserted at each step; neither ever holds two live rows of one key. An expected answer ending in
 * '*' is a prefix */
static void t_keyless_arbiter_after_snapshot(void)
{
    char p[700];
    snprintf(p, sizeof p, "%s/p", test_tmpdir());
    imdb_db *db = make_twins(p);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE TABLE hu (a INT64, b TEXT, c INT64)"));
    OK(run("CREATE UNIQUE INDEX hua ON hu (a)"));
    OK(run("CREATE TABLE wu (a INT64 PRIMARY KEY, b TEXT, c INT64)"));
    imdb_session s2;
#define CHG_ "ERR -14 row 1: could not serialize access: a concurrent commit changed the row*"
#define HUA_ "ERR -14 row 1: could not serialize access: a concurrent commit holds the key of unique index hua*"
#define DEL_ "ERR -14 row 1: could not serialize access: a concurrent commit deleted the row of this primary key in table wu*"
    /* who, statement, hu's answer (PostgreSQL's), wu's answer (format 1's keyed path) */
    const char *const seq[][4] = {
        {"g", "INSERT INTO {T} VALUES (40, 'x', 0), (41, 'y', 0)", "INSERT 2", "INSERT 2"},
        {"s", "BEGIN", "BEGIN", "BEGIN"},
        {"s", "SELECT COUNT(*) FROM {T}", "count\n2\n", "count\n2\n"},
        {"g", "DELETE FROM {T} WHERE a = 40", "DELETE 1", "DELETE 1"},
        {"s", "INSERT INTO {T} VALUES (40, 'k1', 0) ON CONFLICT (a) DO NOTHING", "INSERT 1", DEL_},
        {"s", "INSERT INTO {T} VALUES (40, 'k2', 0) ON CONFLICT (a) DO UPDATE SET b = 'k2'", "INSERT 1", DEL_},
        {"s", "COMMIT", "COMMIT (commit *", DEL_},
        {"s", "SELECT a, b FROM {T} WHERE a = 40", "a,b\n40,\"k2\"\n", "a,b\n"},
        {"s", "BEGIN", "BEGIN", "BEGIN"},
        {"s", "SELECT COUNT(*) FROM {T}", "count\n2\n", "count\n1\n"},
        {"g", "UPDATE {T} SET b = 'g41' WHERE a = 41", "UPDATE 1", "UPDATE 1"},
        {"s", "INSERT INTO {T} VALUES (41, 'k3', 0) ON CONFLICT (a) DO NOTHING", HUA_, "INSERT 0"},
        {"s", "INSERT INTO {T} VALUES (41, 'k4', 0) ON CONFLICT (a) DO UPDATE SET b = 'k4'", HUA_, CHG_},
        {"s", "ROLLBACK", "ROLLBACK", "ROLLBACK"},
        {"s", "SELECT a, b FROM {T} WHERE a >= 40 ORDER BY a, b", "a,b\n40,\"k2\"\n41,\"g41\"\n", "a,b\n41,\"g41\"\n"},
        {"s", "SELECT a, COUNT(*) FROM {T} GROUP BY a HAVING COUNT(*) > 1", "a,count\n", "a,count\n"}};
#undef CHG_
#undef HUA_
#undef DEL_
    enum { NS = sizeof seq / sizeof *seq };
    for (int tw = 0; tw < 2; tw++) {
        imdb_session_init(&s2, db);
        for (size_t i = 0; i < NS; i++) {
            char q[300];
            qfor(seq[i][1], tw ? "wu" : "hu", q, sizeof q);
            const char *got = outcome(seq[i][0][0] == 'g' ? &g_s : &s2, q), *want = seq[i][2 + tw];
            size_t wl = strlen(want);
            bool ok = wl && want[wl - 1] == '*' ? !strncmp(got, want, wl - 1) : !strcmp(got, want);
            fprintf(stderr, "    [%s] %s\n      %s: %.200s\n", seq[i][0], seq[i][1], tw ? "wu" : "hu", got);
            if (!ok) {
                char m[900];
                snprintf(m, sizeof m, "after the snapshot, %s, %s: got %.300s, want %.300s", tw ? "wu" : "hu", seq[i][1], got,
                         want);
                test_fail(__FILE__, __LINE__, m);
            }
        }
        imdb_session_close(&s2);
    }
    CHECK(!strcmp(csv("SELECT a, COUNT(*) FROM hu GROUP BY a HAVING COUNT(*) > 1"), "a,count\n"));
    kclose(db);
}

/* the coordinator's handback check 5: a keyless target's three-table UPDATE ... FROM (its versions riding exec_chain's
 * steps, vid0hold) stopped by the row limit at every point, step 1, step 2 and the write: each refused whole or taken, the
 * table as before after each ROLLBACK, no heap drift (the harness's check) and no leak (SAN) */
static void t_keyless_chain_stop(void)
{
    char p[700];
    snprintf(p, sizeof p, "%s/p", test_tmpdir());
    imdb_db *db = make_twins(p);
    CHECK(db);
    if (!db) return;
    put_rows(0, 120);
    OK(run("CREATE TABLE s1 (a INT64 PRIMARY KEY, d INT64)"));
    OK(run("CREATE TABLE s2 (d INT64 PRIMARY KEY, e INT64)"));
    char q[200];
    for (int i = 0; i < 50; i++) {
        snprintf(q, sizeof q, "INSERT INTO s1 VALUES (%d, %d)", i, i % 10);
        OK(run(q));
    }
    for (int i = 0; i < 10; i++) {
        snprintf(q, sizeof q, "INSERT INTO s2 VALUES (%d, %d)", i, i + 1);
        OK(run(q));
    }
    char before[1 << 14];
    snprintf(before, sizeof before, "%s", csv("SELECT a, b, c, d FROM h ORDER BY a, b, c, d"));
    int taken = 0, refused = 0;
    for (int lim = 10; lim <= 2400; lim += 23) {
        snprintf(q, sizeof q, "SET statement_row_limit = %d", lim);
        OK(run(q));
        OK(run("BEGIN"));
        const char *r = csv("UPDATE h SET c = c + s2.e FROM s1, s2 WHERE h.a = s1.a AND s1.d = s2.d");
        if (!strncmp(r, "ERR ", 4)) {
            CHECK(strstr(r, "statement row limit") != NULL);
            refused++;
        } else {
            taken++;
        }
        OK(run("ROLLBACK"));
    }
    OK(run("SET statement_row_limit = 0"));
    CHECK(taken > 0 && refused > 0);
    CHECK(!strcmp(csv("SELECT a, b, c, d FROM h ORDER BY a, b, c, d"), before));
    kclose(db);
}


/* F2KEYS-CHECKLIST item 4: imdb_create_table_ex names no key (imdb_create_table and SQL's CREATE call
 * imdb_create_table_key_name; the tests' and benches' _ex callers run format 1). On a format-2 copy a keyed _ex CREATE
 * must end one of two ways, either taken with op 40's default name, or refused by name; never a stopped handle. Either
 * way a named CREATE (imdb_create_table) still commits after it, and the copy verifies and audits */
static void t_keyless_api_ex_unnamed(void)
{
    char p[700];
    snprintf(p, sizeof p, "%s/p", test_tmpdir());
    imdb_err e = {0};
    CHECK(imdb_init(p, false, NULL, &e) == 0);
    imdb_open_opts o = {.sync = 0};
    imdb_db *db = NULL;
    OK(imdb_open(p, &o, &db, E));
    if (!db) return;
    setenv("IMDB_FORMAT2_TESTS", "1", 1);
    int urc = imdb_upgrade(db, 2, &e);
    unsetenv("IMDB_FORMAT2_TESTS");
    CHECK(urc == 0 && db->log_format == 2);
    imdb_schema s;
    txn_schema(&s);
    snprintf(s.name, sizeof s.name, "%s", "exk");
    int rc = imdb_begin(db, &e);
    if (!rc) rc = imdb_create_table_ex(db, &s, IMDB_RETAIN_DEFAULT_US, &e);
    if (!rc) rc = imdb_commit(db, &e);
    else imdb_rollback(db);
    fprintf(stderr, "    _ex on format 2: rc %d%s%s\n", rc, rc ? ": " : "", rc ? e.msg : "");
    /* observed 12-01 (first128): refused at the commit's encoder, IMDB_ERR_INVALID, nothing made, the handle usable; its
     * words were the encoder's ("buffer: invalid"), not a name. D42 9c: refused at _ex by name, before anything is pushed
     * (the key's name defaulted there instead is a decision, not taken) */
    CHECK(rc == IMDB_ERR_INVALID && imdb_table_by_name(db, "exk") == NULL);
    CHECK(strstr(e.msg, "a keyed CREATE in format 2 names its key: imdb_create_table_key_name") != NULL);
    CHECK(!db->failed);
    CHECK(!db->in_txn); /* (the rollback above: _ex pushed nothing to undo) */
    /* the way the words name: imdb_create_table_defs (no DEFAULT), then imdb_create_table_key_name, one transaction */
    imdb_schema s2;
    txn_schema(&s2);
    snprintf(s2.name, sizeof s2.name, "%s", "exk2");
    imdb_err_clear(&e); /* (_defs answers e->code: the refusal above cleared first) */
    rc = imdb_begin(db, &e);
    if (!rc) rc = imdb_create_table_defs(db, &s2, IMDB_RETAIN_DEFAULT_US, NULL, 0, &e);
    if (!rc) rc = imdb_create_table_key_name(db, s2.id, "exk2_named", &e);
    if (!rc) rc = imdb_commit(db, &e);
    else imdb_rollback(db);
    CHECK(rc == 0 && imdb_table_by_name(db, "exk2") != NULL);
    OK(make_table(db, E)); /* a named CREATE after it: the handle usable */
    CHECK(verify_db(db) == 0);
    kclose(db);
    CHECK(audit_dir(p));
}


const test_case keyless_tests[] = {
    {"keyless_api_ex_unnamed", t_keyless_api_ex_unnamed}, /* chain12 gap test */
    {"keyless_format1_drops", t_keyless_format1_drops}, /* the coordinator's handback checks */
    {"keyless_arbiter_after_snapshot", t_keyless_arbiter_after_snapshot},
    {"keyless_chain_stop", t_keyless_chain_stop},
    {"keyless_key_named_filter", t_keyless_key_named_filter},
    {"keyless_name_cost", t_keyless_name_cost},
    {"keyless_cascade_partway", t_keyless_cascade_partway},
    {"keyless_prestep_dump", t_keyless_prestep_dump},
    {"keyless_api_create", t_keyless_api_create},
    {"keyless_drop_constraint", t_keyless_drop_constraint},
    {"keyless_join_write", t_keyless_join_write},
    {"keyless_onconflict_unique", t_keyless_onconflict_unique},
    {"keyless_key_name_dump", t_keyless_key_name_dump},
    {"keyless_unique_constraint", t_keyless_unique_constraint},
    {"keyless_key_names_format1", t_keyless_key_names_format1},
    {"keyless_key_choice", t_keyless_key_choice},
    {"keyless_onconflict_plain", t_keyless_onconflict_plain},
    {"keyless_conditions", t_keyless_conditions},
    {"keyless_add_pk_after_snapshot", t_keyless_add_pk_after_snapshot},
    {"keyless_codec", t_keyless_codec},
    {"keyless_companions", t_keyless_companions},
    {"keyless_key_name", t_keyless_key_name},
    {"keyless_add_pk_evict", t_keyless_add_pk_evict},
    {"keyless_add_pk", t_keyless_add_pk},
    {"keyless_more", t_keyless_more},
    {"keyless_twins", t_keyless_twins},
    {"keyless_replica", t_keyless_replica},
    {"keyless_refusals", t_keyless_refusals},
};
const size_t keyless_ntests = sizeof keyless_tests / sizeof *keyless_tests;
