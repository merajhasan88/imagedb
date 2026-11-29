/* s94: TRUNCATE [TABLE] [ONLY] name [*] [, ...] [CONTINUE IDENTITY] [CASCADE | RESTRICT] (design.md §5, TRUNCATE): a
 * delete of every row the statement's view sees in each listed table, logged as format 1's row deletes (op 3 each) in the
 * statement's transaction: one commit outside a block, rolled back with one. PostgreSQL 14's forms and refusals (a missing
 * name 42P01, another relation's 42809, a table an unlisted table's FOREIGN KEY references 0A000 by the constraint, rows or
 * none), RESTART IDENTITY refused by name, CASCADE (s97) closing the set as PostgreSQL's (a NOTICE a table), no ON DELETE
 * action run (the tables referencing each other all listed, the statement's end's FK check holding), a name twice
 * truncated once. A superuser's at Gate A (format 1's grants hold no TRUNCATE bit), refused in a READ ONLY transaction
 * before any name, refused on a replica and a read-only open; AS OF before it reads the rows; a replica, a snapshot open, a
 * full replay, VERIFY and the auditor take it as DELETEs. */
#include <stdlib.h>

#include "../../src/db_internal.h"
#include "../../src/role.h"
#include "../../src/sql.h"
#include "../../src/sql_internal.h"
#include "thelp.h"

/* a statement's answer: its code, condition and words, and on success its status, tag and count flag */
typedef struct ans {
    int rc;
    uint8_t cond;
    char msg[256];
    char status[512];
    char verb[24];
    bool has_count;
    uint16_t nnotes; /* s97: its notices (CASCADE's), the first three's messages */
    char note[3][256];
} ans;

static ans q(imdb_session *s, const char *sql)
{
    ans a;
    memset(&a, 0, sizeof a);
    imdb_result r;
    imdb_err e = {0};
    a.rc = imdb_exec_one(s, sql, strlen(sql), NULL, 0, &r, &e);
    a.cond = e.cond;
    snprintf(a.msg, sizeof a.msg, "%s", e.msg);
    snprintf(a.verb, sizeof a.verb, "%s", r.verb); /* (kept on a failure too: N2a slice 1) */
    if (!a.rc) {
        snprintf(a.status, sizeof a.status, "%s", r.status);
        a.has_count = r.has_count;
        a.nnotes = r.nnotes;
        for (size_t at = 0, k = 0; k < r.nnotes && k < 3 && at < r.notes.len; k++) { /* a severity byte, the message, its detail */
            snprintf(a.note[k], sizeof a.note[k], "%s", (const char *)r.notes.p + at + 1);
            at += 1 + strlen((const char *)r.notes.p + at + 1) + 1;
            at += strlen((const char *)r.notes.p + at) + 1;
        }
        imdb_result_free(&r);
    }
    return a;
}

/* the first cell of a one-row answer as an integer; INT64_MIN for an error, a NULL or anything else */
static int64_t one(imdb_session *s, const char *sql)
{
    imdb_result r;
    imdb_err e = {0};
    if (imdb_exec_one(s, sql, strlen(sql), NULL, 0, &r, &e)) return INT64_MIN;
    const imdb_cell *c = r.nrows == 1 ? &r.cells[0] : NULL;
    int64_t v = !c || c->null ? INT64_MIN : c->wide ? (int64_t)c->i128 : c->v.i; /* (a SUM's cell may be wide) */
    imdb_result_free(&r);
    return v;
}

static int64_t one_at(imdb_session *s, const char *pre, uint64_t seq, const char *post) /* pre seq post */
{
    char sql[300];
    snprintf(sql, sizeof sql, "%s%llu%s", pre, (unsigned long long)seq, post);
    return one(s, sql);
}

#define TAKEN(s, sql)                                                                                                  \
    do {                                                                                                               \
        ans a_ = q((s), (sql));                                                                                        \
        if (a_.rc) {                                                                                                   \
            char m_[900];                                                                                              \
            snprintf(m_, sizeof m_, "%s -> %d (%s)", (sql), a_.rc, a_.msg);                                            \
            test_fail(__FILE__, __LINE__, m_);                                                                         \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

/* refused with code_ and condition cond_ (IMDB_COND_NONE: none), its words holding words, no commit made */
#define REFUSED(s, sql, code_, cond_, words)                                                                           \
    do {                                                                                                               \
        uint64_t q0_ = (s)->db->seq;                                                                                   \
        ans a_ = q((s), (sql));                                                                                        \
        if (a_.rc != (code_) || a_.cond != (cond_) || !strstr(a_.msg, (words)) || (s)->db->seq != q0_) {               \
            char m_[1400];                                                                                             \
            snprintf(m_, sizeof m_, "%s: want %d/%d '%s', got %d/%d '%s', commits %llu -> %llu", (sql), (code_),       \
                     (cond_), (words), a_.rc, a_.cond, a_.msg, (unsigned long long)q0_,                                \
                     (unsigned long long)(s)->db->seq);                                                                \
            test_fail(__FILE__, __LINE__, m_);                                                                         \
        }                                                                                                              \
    } while (0)

static imdb_db *topen(const char *dir, bool full_replay)
{
    imdb_open_opts o = {.sync = 0, .full_replay = full_replay};
    imdb_db *db = NULL;
    imdb_err e = {0};
    return imdb_open(dir, &o, &db, &e) ? NULL : db;
}

static imdb_db *tfresh(const char *dir)
{
    imdb_err e = {0};
    if (imdb_init(dir, false, NULL, &e)) return NULL;
    return topen(dir, false);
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
    imdb_err_clear(E);
    return imdb_verify(db, &vr, E);
}

/* ---- every form PostgreSQL 14's grammar takes, each one commit of the rows' deletes; a list, a name twice ---- */
static void t_trunc_forms(void)
{
    imdb_db *db = tfresh(test_tmpdir());
    CHECK(db);
    imdb_session s;
    imdb_session_init(&s, db);
    TAKEN(&s, "CREATE TABLE t (id INT64 PRIMARY KEY, v TEXT)");
    TAKEN(&s, "CREATE INDEX t_v ON t (v)");
    TAKEN(&s, "CREATE UNIQUE INDEX t_id2 ON t (id, v)");
    TAKEN(&s, "CREATE TABLE u (id INT64 PRIMARY KEY)");
    CHECK(imdb_priv_kind_need(ST_TRUNCATE) == 2 && imdb_ro_kind_need(ST_TRUNCATE) == IMDB_RO_REFUSED &&
          !strcmp(imdb_stmt_verb(ST_TRUNCATE), "TRUNCATE TABLE"));
    static const char *const forms[] = {
        "TRUNCATE t", "TRUNCATE TABLE t", "truncate table T;", "TRUNCATE ONLY t", "TRUNCATE TABLE ONLY (t)",
        "TRUNCATE t *", "TRUNCATE public.t", "TRUNCATE ONLY public.t", "TRUNCATE t CONTINUE IDENTITY", "TRUNCATE t RESTRICT",
        "TRUNCATE TABLE t CONTINUE IDENTITY RESTRICT", "TRUNCATE t, t", "TRUNCATE t, public.t *, ONLY (t)",
        "TRUNCATE /* a comment */ t -- and another\n", "TRUNCATE t CASCADE", "TRUNCATE TABLE t CONTINUE IDENTITY CASCADE", /* s97 */
    };
    for (size_t i = 0; i < sizeof forms / sizeof *forms; i++) {
        TAKEN(&s, "INSERT INTO t VALUES (1, 'a'), (2, 'b'), (3, NULL)");
        uint64_t q0 = db->seq;
        uint64_t nver = imdb_table_by_name(db, "t")->nver;
        ans a = q(&s, forms[i]);
        if (a.rc || strcmp(a.status, "TRUNCATE TABLE t") || strcmp(a.verb, "TRUNCATE TABLE") || a.has_count ||
            db->seq != q0 + 1 || one(&s, "SELECT COUNT(*) FROM t") != 0 || imdb_table_by_name(db, "t")->nver != nver) {
            char m[900];
            snprintf(m, sizeof m, "%s: %d (%s) status '%s' verb '%s' count %d commits %llu -> %llu", forms[i], a.rc, a.msg,
                     a.status, a.verb, a.has_count, (unsigned long long)q0, (unsigned long long)db->seq);
            test_fail(__FILE__, __LINE__, m);
        }
        /* the indexes too: by the key, by v, by the unique pair */
        SOFT(one(&s, "SELECT COUNT(*) FROM t WHERE id = 1") == 0 && one(&s, "SELECT COUNT(*) FROM t WHERE v = 'a'") == 0 &&
             one(&s, "SELECT COUNT(*) FROM t WHERE id = 2 AND v = 'b'") == 0);
        SOFT(one_at(&s, "SELECT COUNT(*) FROM t AS OF ", q0, "") == 3); /* AS OF before it reads the rows */
    }
    /* nothing to delete: taken, no commit */
    uint64_t q0 = db->seq;
    ans a = q(&s, "TRUNCATE t, u");
    CHECK(a.rc == 0 && !strcmp(a.status, "TRUNCATE TABLE t, u") && db->seq == q0);
    /* a list: one commit, every listed table's rows, the status in the written order, a name twice once */
    TAKEN(&s, "INSERT INTO t VALUES (1, 'a'), (2, 'b')");
    TAKEN(&s, "INSERT INTO u VALUES (1), (2), (3)");
    q0 = db->seq;
    a = q(&s, "TRUNCATE TABLE u, t, u, ONLY public.t");
    CHECK(a.rc == 0 && !strcmp(a.status, "TRUNCATE TABLE u, t") && db->seq == q0 + 1);
    CHECK(one(&s, "SELECT COUNT(*) FROM u") == 0 && one(&s, "SELECT COUNT(*) FROM t") == 0);
    CHECK(one_at(&s, "SELECT COUNT(*) FROM u AS OF ", q0, "") == 3 && one_at(&s, "SELECT SUM(id) FROM t AS OF ", q0, "") == 3);
    /* rows written again after it, and its keys reused */
    TAKEN(&s, "INSERT INTO t VALUES (1, 'again')");
    CHECK(one(&s, "SELECT COUNT(*) FROM t WHERE v = 'again'") == 1);
    OK(verify_db(db));
    /* last (a refusal of the name here leaves the forms above tested): ONLY is no reserved word, a lookahead decides
     * it, so a table named only is TRUNCATE only alone and TRUNCATE ONLY only */
    a = q(&s, "CREATE TABLE only (id INT64 PRIMARY KEY)");
    SOFT(a.rc == 0);
    if (!a.rc) {
        SOFT(q(&s, "INSERT INTO only VALUES (7)").rc == 0);
        a = q(&s, "TRUNCATE TABLE u, ONLY only");
        SOFT(a.rc == 0 && !strcmp(a.status, "TRUNCATE TABLE u, only") && one(&s, "SELECT COUNT(*) FROM only") == 0);
        SOFT(q(&s, "INSERT INTO only VALUES (8)").rc == 0);
        a = q(&s, "TRUNCATE only");
        SOFT(a.rc == 0 && !strcmp(a.status, "TRUNCATE TABLE only") && one(&s, "SELECT COUNT(*) FROM only") == 0);
    }
    imdb_session_close(&s);
    imdb_close(db);
}

/* ---- every refusal: its code, condition and words, nothing deleted and no commit ---- */
static void t_trunc_refusals(void)
{
    imdb_db *db = tfresh(test_tmpdir());
    CHECK(db);
    imdb_session s;
    imdb_session_init(&s, db);
    TAKEN(&s, "CREATE TABLE t (id INT64 PRIMARY KEY, v TEXT)");
    TAKEN(&s, "CREATE INDEX t_v ON t (v)");
    TAKEN(&s, "CREATE VIEW v AS SELECT id FROM t");
    TAKEN(&s, "CREATE SEQUENCE sq");
    TAKEN(&s, "CREATE TABLE gone (id INT64 PRIMARY KEY)");
    TAKEN(&s, "DROP TABLE gone");
    TAKEN(&s, "CREATE TABLE w (id INT64 GENERATED ALWAYS AS IDENTITY PRIMARY KEY, x INT64)");
    TAKEN(&s, "INSERT INTO t VALUES (1, 'a'), (2, 'b'), (3, 'c')");
    TAKEN(&s, "INSERT INTO w (x) VALUES (1), (2)");
    /* names, by PostgreSQL 14's words and conditions (42P01, 42809) */
    REFUSED(&s, "TRUNCATE nosuch", IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_TABLE, "no table nosuch");
    REFUSED(&s, "TRUNCATE gone", IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_TABLE, "no table gone"); /* a tombstone's name is free */
    REFUSED(&s, "TRUNCATE v", IMDB_ERR_INVALID, IMDB_COND_WRONG_OBJECT_TYPE, "\"v\" is not a table");
    REFUSED(&s, "TRUNCATE sq", IMDB_ERR_INVALID, IMDB_COND_WRONG_OBJECT_TYPE, "\"sq\" is not a table");
    REFUSED(&s, "TRUNCATE t_v", IMDB_ERR_INVALID, IMDB_COND_WRONG_OBJECT_TYPE, "\"t_v\" is not a table");
    REFUSED(&s, "TRUNCATE information_schema.tables", IMDB_ERR_INVALID, IMDB_COND_WRONG_OBJECT_TYPE, "\"tables\" is not a table");
    REFUSED(&s, "TRUNCATE pg_catalog.pg_indexes", IMDB_ERR_INVALID, IMDB_COND_WRONG_OBJECT_TYPE, "\"pg_indexes\" is not a table");
    REFUSED(&s, "TRUNCATE information_schema.nosuch", IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_TABLE,
            "no table information_schema.nosuch");
    REFUSED(&s, "TRUNCATE other.t", IMDB_ERR_NOTFOUND, IMDB_COND_NONE, "no schema other");
    /* every name known before the first row goes */
    REFUSED(&s, "TRUNCATE t, nosuch", IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_TABLE, "no table nosuch");
    REFUSED(&s, "TRUNCATE t, v", IMDB_ERR_INVALID, IMDB_COND_WRONG_OBJECT_TYPE, "\"v\" is not a table");
    /* RESTART IDENTITY by name (a sequence's setval beside the deletes: the format step's), whatever the tables hold, with
     * CASCADE too (s97: CASCADE alone is taken) */
    REFUSED(&s, "TRUNCATE w RESTART IDENTITY", IMDB_ERR_UNSUPPORTED, IMDB_COND_NONE, "RESTART IDENTITY");
    REFUSED(&s, "TRUNCATE t RESTART IDENTITY", IMDB_ERR_UNSUPPORTED, IMDB_COND_NONE, "RESTART IDENTITY");
    REFUSED(&s, "TRUNCATE t RESTART IDENTITY CASCADE", IMDB_ERR_UNSUPPORTED, IMDB_COND_NONE, "RESTART IDENTITY");
    /* the grammar's edges */
    static const char *const bad[] = {"TRUNCATE", "TRUNCATE TABLE", "TRUNCATE t,", "TRUNCATE ONLY t *", "TRUNCATE ONLY (t",
                                      "TRUNCATE (t)", "TRUNCATE t RESTRICT CONTINUE IDENTITY", "TRUNCATE t CONTINUE",
                                      "TRUNCATE t RESTART", "TRUNCATE t WHERE id = 1", "TRUNCATE t AS OF 1", "TRUNCATE t * *",
                                      "TRUNCATE TABLE TABLE t", "TRUNCATE public.", "TRUNCATE t RETURNING id",
                                      "TRUNCATE t CASCADE RESTRICT", "TRUNCATE t RESTRICT CASCADE", "TRUNCATE t CASCADE CASCADE"};
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) REFUSED(&s, bad[i], IMDB_ERR_SYNTAX, IMDB_COND_NONE, "");
    REFUSED(&s, "EXPLAIN TRUNCATE t", IMDB_ERR_INVALID, IMDB_COND_NONE, "EXPLAIN explains");
    REFUSED(&s, "PREPARE p AS TRUNCATE t", IMDB_ERR_INVALID, IMDB_COND_NONE, "PREPARE takes");
    /* a list of more than 64 */
    char big[2048];
    size_t at = (size_t)snprintf(big, sizeof big, "TRUNCATE t");
    for (int i = 0; i < 64; i++) at += (size_t)snprintf(big + at, sizeof big - at, ", t");
    REFUSED(&s, big, IMDB_ERR_LIMIT, IMDB_COND_NONE, "more than 64");
    big[at - 3] = 0; /* 64: taken (a name twice once) */
    ans a = q(&s, big);
    CHECK(a.rc == 0 && !strcmp(a.status, "TRUNCATE TABLE t") && one(&s, "SELECT COUNT(*) FROM t") == 0);
    CHECK(one(&s, "SELECT COUNT(*) FROM w") == 2); /* every refusal above left everything */
    /* CONTINUE IDENTITY: the identity's sequence goes on after a TRUNCATE (PostgreSQL's default) */
    TAKEN(&s, "TRUNCATE w");
    TAKEN(&s, "INSERT INTO w (x) VALUES (3)");
    CHECK(one(&s, "SELECT id FROM w") == 3);
    imdb_session_close(&s);
    imdb_close(db);
}

/* ---- FOREIGN KEYs: PostgreSQL's rule by the constraint, no ON DELETE action run, the statement's end's check ---- */
static void t_trunc_fk(void)
{
    imdb_db *db = tfresh(test_tmpdir());
    CHECK(db);
    imdb_session s, b;
    imdb_session_init(&s, db);
    imdb_session_init(&b, db);
    TAKEN(&s, "CREATE TABLE p (id INT64 PRIMARY KEY)");
    TAKEN(&s, "CREATE TABLE c (id INT64 PRIMARY KEY, pid INT64 REFERENCES p ON DELETE CASCADE)");
    /* g's SET NULL would break its CHECK: an action run anywhere fails the statement */
    TAKEN(&s, "CREATE TABLE g (id INT64 PRIMARY KEY, cid INT64 REFERENCES c ON DELETE SET NULL, CHECK (cid IS NOT NULL))");
    TAKEN(&s, "CREATE TABLE e (id INT64 PRIMARY KEY, pid INT64 REFERENCES p)"); /* empty, its constraint alone */
    TAKEN(&s, "CREATE TABLE x (id INT64 PRIMARY KEY, v INT64)");                /* references nothing */
    TAKEN(&s, "CREATE TABLE sr (id INT64 PRIMARY KEY, up INT64 REFERENCES sr ON DELETE SET NULL)");
    TAKEN(&s, "INSERT INTO p VALUES (1), (2), (3)");
    TAKEN(&s, "INSERT INTO c VALUES (10, 1), (11, 2), (12, 2)");
    TAKEN(&s, "INSERT INTO g VALUES (100, 10), (101, 11), (102, 12)");
    TAKEN(&s, "INSERT INTO x VALUES (1, 1), (2, 2)");
    TAKEN(&s, "INSERT INTO sr VALUES (1, NULL), (2, 1), (3, 2)");
    /* the DELETE path runs the actions (its CASCADE reaches g's SET NULL, which the CHECK refuses): TRUNCATE's must not */
    REFUSED(&s, "DELETE FROM p WHERE id = 1", IMDB_ERR_CONSTRAINT, IMDB_COND_CHECK_VIOLATION, "violates check constraint");
    /* referenced from outside the list: refused (0A000, PostgreSQL's words), rows or none */
    REFUSED(&s, "TRUNCATE p", IMDB_ERR_UNSUPPORTED, IMDB_COND_NONE,
            "cannot truncate a table referenced in a foreign key constraint: Table \"c\" references \"p\". Truncate table "
            "\"c\" at the same time");
    REFUSED(&s, "TRUNCATE p, c", IMDB_ERR_UNSUPPORTED, IMDB_COND_NONE, "Table \"g\" references \"c\"");
    REFUSED(&s, "TRUNCATE p, c, g", IMDB_ERR_UNSUPPORTED, IMDB_COND_NONE, "Table \"e\" references \"p\""); /* e is empty */
    REFUSED(&s, "TRUNCATE c", IMDB_ERR_UNSUPPORTED, IMDB_COND_NONE, "Table \"g\" references \"c\"");
    CHECK(one(&s, "SELECT COUNT(*) FROM p") == 3 && one(&s, "SELECT COUNT(*) FROM c") == 3 && one(&s, "SELECT COUNT(*) FROM g") == 3);
    /* a child alone, a referencing table's own: taken (deleting a child breaks no key) */
    TAKEN(&s, "INSERT INTO e VALUES (50, 3)");
    TAKEN(&s, "TRUNCATE e");
    CHECK(one(&s, "SELECT COUNT(*) FROM e") == 0 && one(&s, "SELECT COUNT(*) FROM p") == 3);
    /* the tables referencing each other listed, the parent first: no action runs (g's rows are deleted, never set NULL:
     * no version made), x untouched, one commit */
    uint64_t q0 = db->seq, gver = imdb_table_by_name(db, "g")->nver, cver = imdb_table_by_name(db, "c")->nver;
    ans a = q(&s, "TRUNCATE p, c, g, e");
    CHECK(a.rc == 0 && !strcmp(a.status, "TRUNCATE TABLE p, c, g, e") && db->seq == q0 + 1);
    CHECK(one(&s, "SELECT COUNT(*) FROM p") == 0 && one(&s, "SELECT COUNT(*) FROM c") == 0 &&
          one(&s, "SELECT COUNT(*) FROM g") == 0 && one(&s, "SELECT COUNT(*) FROM x") == 2);
    CHECK(imdb_table_by_name(db, "g")->nver == gver && imdb_table_by_name(db, "c")->nver == cver);
    CHECK(one_at(&s, "SELECT cid FROM g AS OF ", q0, " WHERE id = 100") == 10); /* never NULLed */
    CHECK(one_at(&s, "SELECT COUNT(*) FROM c AS OF ", q0, "") == 3);
    /* a self-reference goes with its table (its SET NULL not run either) */
    uint64_t sver = imdb_table_by_name(db, "sr")->nver;
    TAKEN(&s, "TRUNCATE sr");
    CHECK(one(&s, "SELECT COUNT(*) FROM sr") == 0 && imdb_table_by_name(db, "sr")->nver == sver);
    /* a cycle of two: each alone refused, both together taken */
    TAKEN(&s, "CREATE TABLE ca (id INT64 PRIMARY KEY, bid INT64)");
    TAKEN(&s, "CREATE TABLE cb (id INT64 PRIMARY KEY, aid INT64 REFERENCES ca)");
    TAKEN(&s, "ALTER TABLE ca ADD CONSTRAINT ca_b FOREIGN KEY (bid) REFERENCES cb");
    TAKEN(&s, "INSERT INTO ca VALUES (1, NULL)");
    TAKEN(&s, "INSERT INTO cb VALUES (1, 1)");
    TAKEN(&s, "UPDATE ca SET bid = 1 WHERE id = 1");
    REFUSED(&s, "TRUNCATE ca", IMDB_ERR_UNSUPPORTED, IMDB_COND_NONE, "Table \"cb\" references \"ca\"");
    REFUSED(&s, "TRUNCATE cb", IMDB_ERR_UNSUPPORTED, IMDB_COND_NONE, "Table \"ca\" references \"cb\"");
    TAKEN(&s, "TRUNCATE cb, ca");
    CHECK(one(&s, "SELECT COUNT(*) FROM ca") == 0 && one(&s, "SELECT COUNT(*) FROM cb") == 0);
    /* a child the statement cannot see (committed after its transaction's snapshot) referencing a parent it deletes:
     * the statement's end's FK check refuses it, CONFLICT, nothing of it stays */
    TAKEN(&s, "INSERT INTO p VALUES (1)");
    TAKEN(&s, "INSERT INTO c VALUES (10, 1)");
    TAKEN(&s, "BEGIN");
    CHECK(one(&s, "SELECT COUNT(*) FROM p") == 1); /* its snapshot */
    TAKEN(&b, "INSERT INTO c VALUES (20, 1)");
    a = q(&s, "TRUNCATE g, c, p, e");
    SOFT(a.rc == IMDB_ERR_CONFLICT);
    TAKEN(&s, "ROLLBACK");
    CHECK(one(&s, "SELECT COUNT(*) FROM p") == 1 && one(&s, "SELECT COUNT(*) FROM c") == 2);
    /* inside a transaction a refused TRUNCATE is refused alone; one taken rolls back with it */
    TAKEN(&s, "BEGIN");
    TAKEN(&s, "INSERT INTO c VALUES (30, 1)");
    REFUSED(&s, "TRUNCATE p", IMDB_ERR_UNSUPPORTED, IMDB_COND_NONE, "Table \"c\" references \"p\"");
    CHECK(s.txn.open && !s.txn.doomed);
    TAKEN(&s, "TRUNCATE p, c, g, e");
    CHECK(one(&s, "SELECT COUNT(*) FROM c") == 0);
    TAKEN(&s, "ROLLBACK");
    CHECK(one(&s, "SELECT COUNT(*) FROM p") == 1 && one(&s, "SELECT COUNT(*) FROM c") == 2);
    /* s97: CASCADE, PostgreSQL's closure: every table referencing the set truncated too, round by round (the tables
     * referencing p, then those referencing them), a NOTICE each in that order; still no ON DELETE action (g's SET NULL
     * under its CHECK would refuse one; no version made); the status the listed names' */
    TAKEN(&s, "INSERT INTO g VALUES (100, 10)");
    TAKEN(&s, "INSERT INTO e VALUES (50, 1)");
    uint64_t q1 = db->seq, gv1 = imdb_table_by_name(db, "g")->nver;
    a = q(&s, "TRUNCATE p CASCADE");
    SOFT(a.rc == 0 && !strcmp(a.status, "TRUNCATE TABLE p") && db->seq == q1 + 1 && a.nnotes == 3 &&
         !strcmp(a.note[0], "truncate cascades to table \"c\"") && !strcmp(a.note[1], "truncate cascades to table \"e\"") &&
         !strcmp(a.note[2], "truncate cascades to table \"g\""));
    CHECK(one(&s, "SELECT COUNT(*) FROM p") == 0 && one(&s, "SELECT COUNT(*) FROM c") == 0 &&
          one(&s, "SELECT COUNT(*) FROM g") == 0 && one(&s, "SELECT COUNT(*) FROM e") == 0 &&
          one(&s, "SELECT COUNT(*) FROM x") == 2 && imdb_table_by_name(db, "g")->nver == gv1);
    CHECK(one_at(&s, "SELECT COUNT(*) FROM c AS OF ", q1, "") == 2);
    a = q(&s, "TRUNCATE g CASCADE"); /* nothing references g: g alone, no notice */
    SOFT(a.rc == 0 && a.nnotes == 0);
    a = q(&s, "TRUNCATE c, p CASCADE"); /* listed ones never noticed; g and e added */
    SOFT(a.rc == 0 && a.nnotes == 2 && !strcmp(a.note[0], "truncate cascades to table \"g\"") &&
         !strcmp(a.note[1], "truncate cascades to table \"e\""));
    TAKEN(&s, "INSERT INTO sr VALUES (1, NULL), (2, 1)");
    a = q(&s, "TRUNCATE sr CASCADE"); /* a self-reference adds nothing */
    SOFT(a.rc == 0 && a.nnotes == 0 && one(&s, "SELECT COUNT(*) FROM sr") == 0);
    TAKEN(&s, "INSERT INTO ca VALUES (1, NULL)");
    TAKEN(&s, "INSERT INTO cb VALUES (1, 1)");
    TAKEN(&s, "UPDATE ca SET bid = 1 WHERE id = 1");
    a = q(&s, "TRUNCATE ca CASCADE"); /* a cycle: cb added, then nothing new */
    SOFT(a.rc == 0 && a.nnotes == 1 && !strcmp(a.note[0], "truncate cascades to table \"cb\"") &&
         one(&s, "SELECT COUNT(*) FROM ca") == 0 && one(&s, "SELECT COUNT(*) FROM cb") == 0);
    REFUSED(&s, "TRUNCATE p RESTART IDENTITY CASCADE", IMDB_ERR_UNSUPPORTED, IMDB_COND_NONE, "RESTART IDENTITY");
    /* inside a block, rolled back with it */
    TAKEN(&s, "INSERT INTO p VALUES (1)");
    TAKEN(&s, "INSERT INTO c VALUES (10, 1)");
    TAKEN(&s, "BEGIN");
    TAKEN(&s, "TRUNCATE p CASCADE");
    CHECK(one(&s, "SELECT COUNT(*) FROM c") == 0);
    TAKEN(&s, "ROLLBACK");
    CHECK(one(&s, "SELECT COUNT(*) FROM p") == 1 && one(&s, "SELECT COUNT(*) FROM c") == 1);
    OK(verify_db(db));
    imdb_session_close(&b);
    imdb_session_close(&s);
    imdb_close(db);
}

/* ---- transactions: its own writes, ROLLBACK, a savepoint, other sessions' snapshots, SERIALIZABLE ---- */
static void t_trunc_txn(void)
{
    imdb_db *db = tfresh(test_tmpdir());
    CHECK(db);
    imdb_session s, b;
    imdb_session_init(&s, db);
    imdb_session_init(&b, db);
    TAKEN(&s, "CREATE TABLE t (id INT64 PRIMARY KEY, v TEXT)");
    TAKEN(&s, "INSERT INTO t VALUES (1, 'a'), (2, 'b'), (3, 'c')");
    /* the transaction's own rows go too; a key reused after it; ROLLBACK puts everything back, no commit */
    uint64_t q0 = db->seq;
    TAKEN(&s, "BEGIN");
    TAKEN(&s, "INSERT INTO t VALUES (4, 'd')");
    TAKEN(&s, "TRUNCATE t");
    CHECK(one(&s, "SELECT COUNT(*) FROM t") == 0);
    CHECK(one(&b, "SELECT COUNT(*) FROM t") == 3); /* another session sees the committed rows */
    TAKEN(&s, "INSERT INTO t VALUES (1, 'new')");
    CHECK(one(&s, "SELECT COUNT(*) FROM t") == 1);
    TAKEN(&s, "ROLLBACK");
    CHECK(db->seq == q0 && one(&s, "SELECT COUNT(*) FROM t") == 3 && one(&s, "SELECT COUNT(*) FROM t WHERE v = 'a'") == 1);
    /* a savepoint: ROLLBACK TO puts its rows back, the TRUNCATE after it commits once */
    TAKEN(&s, "BEGIN");
    TAKEN(&s, "SAVEPOINT a");
    TAKEN(&s, "TRUNCATE t");
    TAKEN(&s, "ROLLBACK TO a");
    CHECK(one(&s, "SELECT COUNT(*) FROM t") == 3);
    TAKEN(&s, "TRUNCATE t");
    TAKEN(&s, "COMMIT");
    CHECK(db->seq == q0 + 1 && one(&s, "SELECT COUNT(*) FROM t") == 0);
    CHECK(one_at(&s, "SELECT COUNT(*) FROM t AS OF ", q0, "") == 3);
    /* MVCC: a snapshot older than the TRUNCATE reads on; its write of a truncated row is a conflict */
    TAKEN(&s, "INSERT INTO t VALUES (1, 'a'), (2, 'b'), (3, 'c')");
    TAKEN(&b, "BEGIN");
    CHECK(one(&b, "SELECT COUNT(*) FROM t") == 3);
    TAKEN(&s, "TRUNCATE t");
    CHECK(one(&b, "SELECT COUNT(*) FROM t") == 3 && one(&s, "SELECT COUNT(*) FROM t") == 0);
    ans a = q(&b, "UPDATE t SET v = 'z' WHERE id = 1");
    SOFT(a.rc == IMDB_ERR_CONFLICT);
    TAKEN(&b, "ROLLBACK");
    CHECK(one(&s, "SELECT COUNT(*) FROM t") == 0);
    /* the rows its view sees, no more: a row another session committed after its snapshot survives it (PostgreSQL's
     * TRUNCATE waits for its lock instead) */
    TAKEN(&s, "INSERT INTO t VALUES (1, 'a'), (2, 'b')");
    TAKEN(&s, "BEGIN");
    CHECK(one(&s, "SELECT COUNT(*) FROM t") == 2);
    TAKEN(&b, "INSERT INTO t VALUES (9, 'nine')");
    TAKEN(&s, "TRUNCATE t");
    TAKEN(&s, "COMMIT");
    CHECK(one(&s, "SELECT COUNT(*) FROM t") == 1 && one(&s, "SELECT COUNT(*) FROM t WHERE id = 9") == 1);
    /* SERIALIZABLE: it reads its tables, so a commit to one after its snapshot refuses it (here or at its COMMIT) */
    TAKEN(&s, "INSERT INTO t VALUES (1, 'a'), (2, 'b')");
    TAKEN(&s, "BEGIN ISOLATION LEVEL SERIALIZABLE");
    CHECK(one(&s, "SELECT COUNT(*) FROM t") == 3);
    TAKEN(&b, "INSERT INTO t VALUES (8, 'eight')");
    a = q(&s, "TRUNCATE t");
    if (!a.rc) a = q(&s, "COMMIT");
    SOFT(a.rc == IMDB_ERR_CONFLICT);
    if (s.txn.open) TAKEN(&s, "ROLLBACK");
    CHECK(one(&s, "SELECT COUNT(*) FROM t") == 4);
    /* two SERIALIZABLE TRUNCATEs of one table: the second to commit refused */
    TAKEN(&s, "BEGIN ISOLATION LEVEL SERIALIZABLE");
    TAKEN(&b, "BEGIN ISOLATION LEVEL SERIALIZABLE");
    TAKEN(&s, "TRUNCATE t");
    a = q(&b, "TRUNCATE t");
    if (!a.rc) {
        TAKEN(&s, "COMMIT");
        a = q(&b, "COMMIT");
        SOFT(a.rc == IMDB_ERR_CONFLICT);
    } else {
        SOFT(a.rc == IMDB_ERR_CONFLICT);
        TAKEN(&s, "COMMIT");
    }
    if (b.txn.open) TAKEN(&b, "ROLLBACK");
    CHECK(one(&s, "SELECT COUNT(*) FROM t") == 0);
    OK(verify_db(db));
    imdb_session_close(&b);
    imdb_session_close(&s);
    imdb_close(db);
}

/* ---- the limits a DELETE meets: the work limit, the transaction's room (refused before its first delete, said) ---- */
static void t_trunc_limits(void)
{
    const char *dir = test_tmpdir();
    imdb_err e = {0};
    CHECK(imdb_init(dir, false, NULL, &e) == 0);
    imdb_open_opts o = {.sync = 0, .txn_ops = 4};
    imdb_db *db = NULL;
    CHECK(imdb_open(dir, &o, &db, &e) == 0);
    imdb_session s;
    imdb_session_init(&s, db);
    TAKEN(&s, "CREATE TABLE a (id INT64 PRIMARY KEY)");
    TAKEN(&s, "CREATE TABLE b (id INT64 PRIMARY KEY)");
    TAKEN(&s, "INSERT INTO a VALUES (1), (2), (3)");
    TAKEN(&s, "INSERT INTO b VALUES (1), (2)");
    /* 3 + 2 rows past a room of 4: refused at b, before its first delete; a's deletes undone with the statement */
    REFUSED(&s, "TRUNCATE a, b", IMDB_ERR_LIMIT, IMDB_COND_NONE, "TRUNCATE b: its 2 rows pass the transaction's room (4 operations, 3 used)");
    CHECK(one(&s, "SELECT COUNT(*) FROM a") == 3 && one(&s, "SELECT COUNT(*) FROM b") == 2);
    TAKEN(&s, "BEGIN");
    TAKEN(&s, "INSERT INTO b VALUES (3)");
    TAKEN(&s, "INSERT INTO b VALUES (4)");
    REFUSED(&s, "TRUNCATE a", IMDB_ERR_LIMIT, IMDB_COND_NONE, "TRUNCATE a: its 3 rows pass"); /* the transaction's 2 counted */
    CHECK(s.txn.open && !s.txn.doomed && one(&s, "SELECT COUNT(*) FROM b") == 4);
    TAKEN(&s, "ROLLBACK");
    TAKEN(&s, "TRUNCATE a"); /* within it: taken */
    CHECK(one(&s, "SELECT COUNT(*) FROM a") == 0);
    /* the work limit: rows tested, as a DELETE's */
    TAKEN(&s, "SET statement_row_limit = 1");
    ans r = q(&s, "TRUNCATE b");
    SOFT(r.rc == IMDB_ERR_LIMIT);
    TAKEN(&s, "SET statement_row_limit = 0"); /* before the count: under a limit of 1 its own SELECT would be refused */
    SOFT(one(&s, "SELECT COUNT(*) FROM b") == 2);
    TAKEN(&s, "TRUNCATE b");
    CHECK(one(&s, "SELECT COUNT(*) FROM b") == 0);
    /* s97: CASCADE's tables count in the same room, each refused before its first delete */
    TAKEN(&s, "CREATE TABLE pa (id INT64 PRIMARY KEY)");
    TAKEN(&s, "CREATE TABLE ch (id INT64 PRIMARY KEY, pid INT64 REFERENCES pa)");
    TAKEN(&s, "INSERT INTO pa VALUES (1), (2)");
    TAKEN(&s, "INSERT INTO ch VALUES (1, 1), (2, 1), (3, 2)");
    REFUSED(&s, "TRUNCATE pa CASCADE", IMDB_ERR_LIMIT, IMDB_COND_NONE,
            "TRUNCATE ch: its 3 rows pass the transaction's room (4 operations, 2 used)");
    CHECK(one(&s, "SELECT COUNT(*) FROM pa") == 2 && one(&s, "SELECT COUNT(*) FROM ch") == 3);
    imdb_session_close(&s);
    imdb_close(db);
}

/* ---- privileges (N1e) and access modes: a superuser's at Gate A; READ ONLY refused before any name; a replica and a
 * read-only open refuse it as a DELETE ---- */
static void t_trunc_gates(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = tfresh(dir);
    CHECK(db);
    imdb_session a, r;
    imdb_session_init(&a, db);
    imdb_session_init(&r, db);
    TAKEN(&a, "CREATE TABLE t (id INT64 PRIMARY KEY, v TEXT)");
    TAKEN(&a, "INSERT INTO t VALUES (1, 'a'), (2, 'b')");
    TAKEN(&a, "CREATE ROLE ro");
    TAKEN(&a, "GRANT ALL ON t TO ro"); /* DELETE among them: not TRUNCATE's */
    TAKEN(&a, "CREATE ROLE su SUPERUSER");
    r.enforce = true;
    r.role = imdb_role_by_name(db, "ro")->id;
    REFUSED(&r, "TRUNCATE t", IMDB_ERR_PRIVILEGE, IMDB_COND_NONE, "needs a superuser");
    REFUSED(&r, "TRUNCATE nosuch", IMDB_ERR_PRIVILEGE, IMDB_COND_NONE, "needs a superuser"); /* Gate A first */
    TAKEN(&r, "DELETE FROM t WHERE id = 2"); /* its DELETE privilege is a DELETE's */
    TAKEN(&a, "INSERT INTO t VALUES (2, 'b')");
    r.role = imdb_role_by_name(db, "su")->id;
    TAKEN(&r, "TRUNCATE t");
    CHECK(one(&a, "SELECT COUNT(*) FROM t") == 0);
    TAKEN(&a, "INSERT INTO t VALUES (1, 'a')");
    TAKEN(&a, "ALTER ROLE su NOSUPERUSER");
    REFUSED(&r, "TRUNCATE t", IMDB_ERR_PRIVILEGE, IMDB_COND_NONE, "needs a superuser");
    /* READ ONLY: PostgreSQL's words, before any name; the block goes on */
    TAKEN(&a, "BEGIN READ ONLY");
    REFUSED(&a, "TRUNCATE t", IMDB_ERR_READ_ONLY, IMDB_COND_NONE, "cannot execute TRUNCATE TABLE in a read-only transaction");
    REFUSED(&a, "TRUNCATE nosuch", IMDB_ERR_READ_ONLY, IMDB_COND_NONE, "cannot execute TRUNCATE TABLE");
    CHECK(a.txn.open && !a.txn.doomed);
    TAKEN(&a, "ROLLBACK");
    TAKEN(&a, "SET default_transaction_read_only = on");
    REFUSED(&a, "TRUNCATE t", IMDB_ERR_READ_ONLY, IMDB_COND_NONE, "cannot execute TRUNCATE TABLE in a read-only transaction");
    TAKEN(&a, "SET default_transaction_read_only = off");
    TAKEN(&a, "BEGIN");
    TAKEN(&a, "SET TRANSACTION READ ONLY");
    REFUSED(&a, "TRUNCATE t", IMDB_ERR_READ_ONLY, IMDB_COND_NONE, "read-only transaction");
    TAKEN(&a, "ROLLBACK");
    CHECK(one(&a, "SELECT COUNT(*) FROM t") == 1 && !db->ro_stmt);
    imdb_session_close(&r);
    imdb_session_close(&a);
    imdb_close(db);
    /* a read-only open */
    imdb_open_opts o = {.sync = 0, .read_only = true};
    imdb_err e = {0};
    db = NULL;
    CHECK(imdb_open(dir, &o, &db, &e) == 0);
    imdb_session_init(&a, db);
    REFUSED(&a, "TRUNCATE t", IMDB_ERR_STATE, IMDB_COND_NONE, "read-only");
    CHECK(one(&a, "SELECT COUNT(*) FROM t") == 1);
    imdb_session_close(&a);
    imdb_close(db);
}

/* ---- the copies: lake rows and memtable rows truncated, a CHECKPOINT on both sides; VERIFY, a snapshot open and a full
 * replay at the same digest and AS OF; a replica fed the stream at the primary's digest, refusing a TRUNCATE itself; the
 * auditor ---- */
static void t_trunc_copies(void)
{
    const char *dir = test_tmpdir();
    char p[700], rq[700], sf[700];
    snprintf(p, sizeof p, "%s/p", dir);
    snprintf(rq, sizeof rq, "%s/q", dir);
    snprintf(sf, sizeof sf, "%s/stream", dir);
    imdb_err e = {0};
    CHECK(imdb_init(p, false, NULL, &e) == 0 && imdb_init(rq, true, p, &e) == 0);
    imdb_db *db = topen(p, false);
    CHECK(db);
    imdb_session s;
    imdb_session_init(&s, db);
    TAKEN(&s, "CREATE TABLE p (id INT64 PRIMARY KEY, s TEXT)");
    TAKEN(&s, "CREATE TABLE c (id INT64 PRIMARY KEY, pid INT64 REFERENCES p ON DELETE CASCADE, n INT64)");
    TAKEN(&s, "CREATE INDEX c_n ON c (n)");
    TAKEN(&s, "CREATE TABLE k (id INT64 PRIMARY KEY)");
    for (int i = 1; i <= 50; i++) {
        char sql[160];
        snprintf(sql, sizeof sql, "INSERT INTO p VALUES (%d, 'p%d')", i, i);
        TAKEN(&s, sql);
        snprintf(sql, sizeof sql, "INSERT INTO c VALUES (%d, %d, %d)", 1000 + i, i, i % 7);
        TAKEN(&s, sql);
    }
    TAKEN(&s, "INSERT INTO k VALUES (1), (2), (3)");
    TAKEN(&s, "CHECKPOINT"); /* the rows in segments */
    TAKEN(&s, "INSERT INTO p VALUES (51, 'p51'), (52, 'p52')"); /* and in the memtable */
    TAKEN(&s, "UPDATE p SET s = 'moved' WHERE id = 3");
    uint64_t before = db->seq;
    TAKEN(&s, "TRUNCATE c, p");
    uint64_t tseq = db->seq;
    CHECK(tseq == before + 1 && one(&s, "SELECT COUNT(*) FROM p") == 0 && one(&s, "SELECT COUNT(*) FROM c") == 0);
    CHECK(one_at(&s, "SELECT COUNT(*) FROM p AS OF ", before, "") == 52 &&
          one_at(&s, "SELECT COUNT(*) FROM c AS OF ", before, " WHERE n = 3") == 7);
    TAKEN(&s, "CHECKPOINT"); /* the deletion vectors */
    TAKEN(&s, "INSERT INTO p VALUES (1, 'again')");
    OK(verify_db(db));
    uint8_t dg[32];
    imdb_lthash_digest(db->meta.digest_alg, &db->global, dg);
    imdb_session_close(&s);
    imdb_close(db);
    CHECK(audit_ok(p));
    for (int pass = 0; pass < 2; pass++) { /* a snapshot open, then a full replay */
        db = topen(p, pass == 1);
        CHECK(db);
        uint8_t d2[32];
        imdb_lthash_digest(db->meta.digest_alg, &db->global, d2);
        SOFT(memcmp(d2, dg, 32) == 0);
        imdb_session_init(&s, db);
        SOFT(one(&s, "SELECT COUNT(*) FROM p") == 1 && one(&s, "SELECT COUNT(*) FROM c") == 0 &&
             one(&s, "SELECT COUNT(*) FROM k") == 3);
        SOFT(one_at(&s, "SELECT COUNT(*) FROM p AS OF ", before, "") == 52 &&
             one_at(&s, "SELECT COUNT(*) FROM p AS OF ", tseq, "") == 0);
        SOFT(verify_db(db) == 0);
        imdb_session_close(&s);
        imdb_close(db);
    }
    OK(ship_to_file(p, 0, sf, &g_e)); /* a replica by the stream */
    imdb_open_opts o = {.sync = 0};
    imdb_db *qdb = NULL;
    CHECK(imdb_open(rq, &o, &qdb, &e) == 0);
    uint64_t qa = 0;
    int arc = apply_file(qdb, sf, &qa, &g_e);
    SOFT(arc == 0);
    uint8_t rd[32];
    imdb_lthash_digest(qdb->meta.digest_alg, &qdb->global, rd);
    SOFT(memcmp(rd, dg, 32) == 0);
    imdb_session_init(&s, qdb);
    SOFT(one(&s, "SELECT COUNT(*) FROM p") == 1 && one_at(&s, "SELECT COUNT(*) FROM p AS OF ", before, "") == 52);
    REFUSED(&s, "TRUNCATE k", IMDB_ERR_STATE, IMDB_COND_NONE, "replicas are read-only");
    SOFT(one(&s, "SELECT COUNT(*) FROM k") == 3);
    imdb_session_close(&s);
    imdb_close(qdb);
    CHECK(audit_ok(rq));
}

const test_case trunc_tests[] = {
    {"trunc_forms", t_trunc_forms},
    {"trunc_refusals", t_trunc_refusals},
    {"trunc_fk", t_trunc_fk},
    {"trunc_txn", t_trunc_txn},
    {"trunc_limits", t_trunc_limits},
    {"trunc_gates", t_trunc_gates},
    {"trunc_copies", t_trunc_copies},
};
const size_t trunc_ntests = sizeof trunc_tests / sizeof *trunc_tests;
