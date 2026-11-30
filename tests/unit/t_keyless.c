/* format 2, slice 2 (docs/keyless-design.md): tables without a PRIMARY KEY. Each against an answer it does not derive: a
 * twin w keyed by a hidden counter of the test's own (id, never read by a query), given the same writes, the queries over
 * the visible columns alone ordered by all of them (a keyless row's default order is its version's, insertion order; the
 * twin's its key's: so every answer is ordered whole), under each access path with cross_check, in memory, after a
 * CHECKPOINT, a reopen from the snapshot and a full replay; then a replica, VERIFY and the auditor; and the refusals. */
#include <stdlib.h>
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
    REFUSED("UPDATE h SET b = w.b FROM w WHERE h.a = w.a", "which has no PRIMARY KEY: not yet");
    REFUSED("DELETE FROM h USING w WHERE h.a = w.a", "which has no PRIMARY KEY: not yet");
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
    REFUSED_AS("ALTER TABLE g ADD CONSTRAINT gu PRIMARY KEY (a)", IMDB_ERR_CONSTRAINT, "42P07", "relation \"gu\" already exists");
    REFUSED_AS("ALTER TABLE g ADD CONSTRAINT ha PRIMARY KEY (a)", IMDB_ERR_CONSTRAINT, "42P07", "relation \"ha\" already exists");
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
     * PostgreSQL arbitrates by the index, a later step here */
    REFUSED_AS("INSERT INTO g VALUES (1, 'x', 1) ON CONFLICT (a) DO NOTHING", IMDB_ERR_INVALID, "42P10",
               "there is no unique or exclusion constraint matching the ON CONFLICT specification");
    REFUSED_AS("INSERT INTO g VALUES (1, 'x', 1) ON CONFLICT (a) DO UPDATE SET b = 'y'", IMDB_ERR_INVALID, "42P10",
               "there is no unique or exclusion constraint matching the ON CONFLICT specification");
    REFUSED_AS("INSERT INTO g VALUES (1, 'x', 1) ON CONFLICT (u) DO NOTHING", IMDB_ERR_UNSUPPORTED, "0A000",
               "ON CONFLICT on unique index gu of table g");
    REFUSED_AS("INSERT INTO g VALUES (1, 'x', 1) ON CONFLICT DO NOTHING", IMDB_ERR_UNSUPPORTED, "0A000",
               "ON CONFLICT on unique index gu of table g");
    CHECK(count_of("SELECT COUNT(*) FROM g") == 0); /* nothing written */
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

const test_case keyless_tests[] = {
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
