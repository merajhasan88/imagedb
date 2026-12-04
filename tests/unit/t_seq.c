/* F2a-2: sequences (design.md section 5, Sequences; docs/plan-p2.md 2026-11-09 15:3x). CREATE and DROP SEQUENCE,
 * nextval, currval, setval and lastval, GENERATED ALWAYS and BY DEFAULT AS IDENTITY and SERIAL (an owned sequence each),
 * DEFAULT nextval('s'), OVERRIDING SYSTEM and USER VALUE, DEFAULT VALUES and VALUES (DEFAULT). A commit whose
 * transaction called nextval logs each sequence's mark (op 26), so after any reopen the next value is past every
 * committed one; a rolled-back transaction's values are gaps. Each against values it states, through a CHECKPOINT
 * (manifest 10), a snapshot open, a full replay, a parked transaction, a replica, a seed past a RETIRE, a backup's
 * restore and a dump's, VERIFY and the auditor. */
#include <errno.h>
#include <stdlib.h>


#include "../../src/backup.h"
#include "../../src/db_internal.h"
#include "../../src/lake.h"
#include "../../src/log.h"
#include "../../src/sql.h"
#include "../../src/writer.h"
#include "thelp.h"

static imdb_session g_s;
static char g_out[1 << 16];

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
    if (!rc) imdb_result_free(&r);
    return rc;
}

#define EXPECT(sql, want)                                                                                          \
    do {                                                                                                           \
        const char *got_ = csv(sql);                                                                               \
        bool ok_ = !strncmp((want), "ERR ", 4) ? !strncmp(got_, "ERR ", 4) && strstr(got_ + 4, (want) + 4) != NULL \
                                               : !strcmp(got_, (want));                                            \
        if (!ok_) {                                                                                                \
            char m_[1600];                                                                                         \
            snprintf(m_, sizeof m_, "%s\n      want: %s\n      got:  %.600s", (sql), (want), got_);                \
            test_fail(__FILE__, __LINE__, m_);                                                                     \
        }                                                                                                          \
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

static int audit_dir(const char *dir)
{
    const char *bin = getenv("IMDB_AUDIT_BIN");
    if (!bin || !*bin) return 0; /* no auditor in this build: said by vectors_auditor */
    char cmd[1600];
    snprintf(cmd, sizeof cmd, "'%s' verify '%s' >/dev/null 2>&1", bin, dir);
    return system(cmd) == 0 ? 0 : 1;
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

/* a dump's text, gathered (test memory, not the engine's) */
typedef struct dumpbuf {
    char *p;
    size_t n, cap;
} dumpbuf;

static int dumpbuf_write(void *arg, const char *b, size_t n)
{
    dumpbuf *o = arg;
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

/* the dump of db from its second line (the first names the head), or NULL */
static char *dump_body(imdb_db *db)
{
    dumpbuf d = {0};
    imdb_err e = {0};
    if (imdb_dump(db, 1000, dumpbuf_write, &d, &e) || !d.p) {
        free(d.p);
        return NULL;
    }
    const char *nl = strchr(d.p, '\n');
    char *out = nl ? strdup(nl + 1) : NULL;
    free(d.p);
    return out;
}

/* the first cell of a one-row, one-column answer, as text */
static const char *one(const char *sql)
{
    const char *got = csv(sql);
    const char *nl = strchr(got, '\n');
    static char v[256];
    if (!nl || !strncmp(got, "ERR ", 4)) return got;
    snprintf(v, sizeof v, "%.*s", (int)strcspn(nl + 1, "\n"), nl + 1);
    return v;
}

/* the statements and the options: PostgreSQL's defaults, ascending and descending, the bounds, the refusals, one name
 * space with tables and views */
static void t_seq_basic(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = open_fresh(dir);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE SEQUENCE s"));
    EXPECT("SELECT nextval('s'), nextval('s'), nextval('S')", "nextval('s'),nextval('s'),nextval('S')\n1,2,3\n");
    EXPECT("SELECT currval('s'), lastval()", "currval('s'),lastval()\n3,3\n");
    OK(run("CREATE SEQUENCE d AS SMALLINT INCREMENT BY -10 MINVALUE -25 MAXVALUE 10 START WITH 5"));
    CHECK(!strcmp(one("SELECT nextval('d')"), "5"));
    CHECK(!strcmp(one("SELECT nextval('d')"), "-5"));
    CHECK(!strcmp(one("SELECT nextval('d')"), "-15"));
    CHECK(!strcmp(one("SELECT nextval('d')"), "-25"));
    EXPECT("SELECT nextval('d')", "ERR reached its minimum value (-25)");
    CHECK(!strcmp(one("SELECT lastval()"), "-25"));
    OK(run("CREATE SEQUENCE m MAXVALUE 2"));
    OK(run("SELECT nextval('m'), nextval('m')"));
    EXPECT("SELECT nextval('m')", "ERR reached its maximum value (2)");
    EXPECT("SELECT currval('x')", "ERR no sequence x");
    OK(run("CREATE SEQUENCE fresh"));
    EXPECT("SELECT currval('fresh')", "ERR no nextval of it in this session yet");
    static const struct {
        const char *sql, *err;
    } bad[] = {
        {"CREATE SEQUENCE b CYCLE", "ERR CYCLE"},
        {"CREATE SEQUENCE b CACHE 20", "ERR CACHE 20"},
        {"CREATE SEQUENCE b OWNED BY t.id", "ERR OWNED BY"},
        {"CREATE SEQUENCE b INCREMENT BY 0", "ERR INCREMENT must not be zero"},
        {"CREATE SEQUENCE b MINVALUE 5 MAXVALUE 5", "ERR MINVALUE below MAXVALUE"},
        {"CREATE SEQUENCE b START WITH 0", "ERR START between them"},
        {"CREATE SEQUENCE b AS SMALLINT MAXVALUE 40000", "ERR within its type"},
        {"CREATE SEQUENCE s", "ERR a table, view or sequence s exists already"},
        {"CREATE TABLE s (id INT64 PRIMARY KEY)", "ERR sequence s exists already"},
        {"CREATE VIEW s AS SELECT 1 AS one", "ERR sequence s exists already"},
        {"DROP SEQUENCE nosuch", "ERR no sequence nosuch"},
        {"DROP SEQUENCE s CASCADE", "ERR CASCADE"},
        {"EXPLAIN SELECT nextval('s')", "ERR EXPLAIN of a statement calling nextval"},
        {"CREATE VIEW vs AS SELECT nextval('s') AS n", "ERR a view's query calls no nextval"},
    };
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) EXPECT(bad[i].sql, bad[i].err);
    CHECK(db->nseqs == 4);
    OK(run("CREATE TABLE t (id INT64 PRIMARY KEY)"));
    EXPECT("CREATE SEQUENCE t", "ERR a table, view or sequence t exists already");
    EXPECT("DROP SEQUENCE m", "DROP SEQUENCE m");
    EXPECT("SELECT nextval('m')", "ERR no sequence m");
    OK(run("CREATE SEQUENCE m START WITH 7")); /* the name is free again; a new id */
    CHECK(!strcmp(one("SELECT nextval('m')"), "7") && db->nseqs == 5);
    CHECK(verify_db(db) == 0);
    done(db);
    CHECK(audit_dir(dir) == 0);
}

/* the marks: a transaction's values, a rollback's gaps, a parked transaction's sequences kept (its commit logs them),
 * setval's states (autocommit alone; called or not), each through a reopen, a CHECKPOINT and a full replay */
static void t_seq_txn(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = open_fresh(dir);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE SEQUENCE s"));
    OK(run("CREATE TABLE t (id INT64 PRIMARY KEY, v INT64)"));
    OK(run("BEGIN"));
    OK(run("INSERT INTO t VALUES (nextval('s'), 1), (nextval('s'), 2)"));
    OK(run("COMMIT"));
    OK(run("BEGIN"));
    OK(run("SELECT nextval('s')")); /* 3: rolled back, a gap */
    OK(run("ROLLBACK"));
    CHECK(!strcmp(one("SELECT nextval('s')"), "4")); /* an autocommit SELECT (within the ROLLBACK's reserve 35: no commit) */
    EXPECT("BEGIN", "BEGIN");
    EXPECT("SELECT setval('s', 100)", "ERR setval commits on its own");
    OK(run("ROLLBACK"));
    /* a parked transaction: A takes 5 and 6 and writes, B's statement parks A, A commits: its marks are logged */
    imdb_session b;
    imdb_session_init(&b, db);
    OK(run("BEGIN"));
    OK(run("INSERT INTO t VALUES (nextval('s'), 3)"));
    OK(run("SELECT nextval('s')"));
    imdb_result r;
    imdb_err_clear(&g_e);
    const char *q = "INSERT INTO t VALUES (1000, 0)";
    CHECK(imdb_exec_one(&b, q, strlen(q), NULL, 0, &r, &g_e) == 0); /* parks A */
    if (!g_e.code) imdb_result_free(&r);
    OK(run("COMMIT"));
    imdb_session_close(&b);
    EXPECT("SELECT id FROM t ORDER BY id", "id\n1\n2\n5\n1000\n");
    done(db);
    db = open_at(dir, false);
    CHECK(db);
    if (!db) return;
    CHECK(!strcmp(one("SELECT nextval('s')"), "7")); /* past 6, the parked transaction's last */
    OK(run("SELECT nextval('s'), setval('s', 10, false)")); /* 8, then the state 10 uncalled: its SEQ_SET is the state */
    done(db);
    for (int pass = 0; pass < 3; pass++) {
        db = open_at(dir, pass == 2);
        CHECK(db);
        if (!db) return;
        if (pass == 0) {
            CHECK(!strcmp(one("SELECT nextval('s')"), "10"));
            OK(run("SELECT setval('s', 20)"));
            OK(run("CHECKPOINT"));
        } else {
            char want[8];
            snprintf(want, sizeof want, "%d", 20 + pass);
            CHECK(!strcmp(one("SELECT nextval('s')"), want));
        }
        CHECK(verify_db(db) == 0);
        done(db);
    }
    CHECK(audit_dir(dir) == 0);
}

/* IDENTITY and SERIAL: their sequences, the values each row takes on every write path, the ALWAYS rules, OVERRIDING,
 * DEFAULT VALUES and VALUES (DEFAULT); an owned sequence lives and dies with its column or table; DROP SEQUENCE's
 * RESTRICT; the DEFAULT rules on an identity; cross_check runs a nextval statement's plan once */
static void t_seq_identity(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = open_fresh(dir);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE TABLE a (id BIGINT GENERATED ALWAYS AS IDENTITY (START WITH 100 INCREMENT BY 10) PRIMARY KEY, v TEXT)"));
    OK(run("CREATE TABLE b (id SERIAL PRIMARY KEY, k SMALLSERIAL, v TEXT)"));
    OK(run("CREATE SEQUENCE g START WITH 1000"));
    OK(run("CREATE TABLE c (id INT64 GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY, x BIGINT DEFAULT nextval('g'), v TEXT)"));
    CHECK(imdb_seq_by_name(db, "a_id_seq") && imdb_seq_by_name(db, "b_id_seq") && imdb_seq_by_name(db, "b_k_seq") &&
          imdb_seq_by_name(db, "c_id_seq"));
    OK(run("INSERT INTO a (v) VALUES ('x'), ('y')"));
    EXPECT("INSERT INTO a VALUES (1, 'z')", "ERR GENERATED ALWAYS AS IDENTITY");
    EXPECT("INSERT INTO a OVERRIDING SYSTEM VALUE VALUES (1, 'z')", "INSERT 1");
    EXPECT("INSERT INTO a OVERRIDING USER VALUE VALUES (7, 'w')", "INSERT 1"); /* the 7 goes, the sequence's comes */
    EXPECT("UPDATE a SET id = 5 WHERE v = 'x'", "ERR primary key");
    OK(run("CREATE TABLE e (k INT64 PRIMARY KEY, n BIGINT GENERATED ALWAYS AS IDENTITY)"));
    OK(run("INSERT INTO e (k) VALUES (1)"));
    EXPECT("UPDATE e SET n = 5", "ERR it is not updated");
    EXPECT("SELECT id, v FROM a ORDER BY id", "id,v\n1,\"z\"\n100,\"x\"\n110,\"y\"\n120,\"w\"\n");
    OK(run("INSERT INTO b DEFAULT VALUES"));
    OK(run("INSERT INTO b VALUES (DEFAULT, DEFAULT, 'two'), (50, DEFAULT, 'given')"));
    OK(run("INSERT INTO b (v) SELECT v FROM a WHERE id >= 110"));
    EXPECT("SELECT id, k, v FROM b ORDER BY id", "id,k,v\n1,1,\n2,2,\"two\"\n3,4,\"y\"\n4,5,\"w\"\n50,3,\"given\"\n");
    OK(run("INSERT INTO c (v) VALUES ('p')"));
    OK(run("INSERT INTO c VALUES (DEFAULT, 5, 'q')"));
    EXPECT("SELECT id, x, v FROM c ORDER BY id", "id,x,v\n1,1000,\"p\"\n2,5,\"q\"\n");
    EXPECT("SELECT currval('a_id_seq'), currval('b_k_seq'), lastval()", "currval('a_id_seq'),currval('b_k_seq'),lastval()\n120,5,2\n");
    /* cross_check: the statement's one plan hands out the values */
    OK(run("SET cross_check = on"));
    OK(run("INSERT INTO c (v) SELECT v FROM a"));
    OK(run("SET cross_check = off"));
    EXPECT("SELECT COUNT(*), MIN(id), MAX(id), MAX(x) FROM c", "count,min_id,max_id,max_x\n6,1,6,1004\n");
    /* the rules */
    EXPECT("ALTER TABLE a ALTER COLUMN id DROP DEFAULT", "ERR is an IDENTITY");
    EXPECT("ALTER TABLE a ALTER COLUMN id SET DEFAULT 5", "ERR is an IDENTITY");
    EXPECT("DROP SEQUENCE a_id_seq", "ERR takes its values from sequence a_id_seq");
    EXPECT("DROP SEQUENCE g", "ERR takes its values from sequence g");
    EXPECT("CREATE TABLE z (id TEXT GENERATED ALWAYS AS IDENTITY PRIMARY KEY)", "ERR an IDENTITY is SMALLINT, INTEGER or BIGINT");
    EXPECT("CREATE TABLE z (id INT64 PRIMARY KEY, n INT64 NULL GENERATED BY DEFAULT AS IDENTITY)", "ERR an IDENTITY is NOT NULL");
    OK(run("ALTER TABLE c ALTER COLUMN x DROP DEFAULT"));
    EXPECT("DROP SEQUENCE g", "DROP SEQUENCE g");
    OK(run("ALTER TABLE b DROP COLUMN k")); /* its sequence with it */
    CHECK(!imdb_seq_by_name(db, "b_k_seq"));
    OK(run("DROP TABLE a RETENTION 1 DAYS")); /* and a table's */
    CHECK(!imdb_seq_by_name(db, "a_id_seq"));
    OK(run("CREATE SEQUENCE a_id_seq")); /* its name free */
    OK(run("CHECKPOINT"));
    CHECK(verify_db(db) == 0);
    done(db);
    for (int pass = 0; pass < 2; pass++) {
        db = open_at(dir, pass == 1);
        CHECK(db);
        if (!db) return;
        char ins[64], want[64];
        snprintf(ins, sizeof ins, "INSERT INTO b (v) VALUES ('r%d')", pass);
        OK(run(ins));
        snprintf(want, sizeof want, "%d", 5 + pass);
        CHECK(!strcmp(one("SELECT MAX(id) FROM b WHERE id < 50"), want));
        CHECK(verify_db(db) == 0);
        done(db);
    }
    CHECK(audit_dir(dir) == 0);
}

/* every copy holds the sequences: a replica by the stream, one seeded past a RETIRE whose cut drops the CREATE's commit
 * (FLOOR's manifest), a backup's restore, a dump restored; each at the primary's digest and states, and each copy's
 * next value past every committed one when it writes (the restore and the dump's) */
static void t_seq_copies(void)
{
    const char *dir = test_tmpdir();
    char p[700], r[700], q[700], sf[700], kf[700], bk[700], dest[700];
    snprintf(p, sizeof p, "%s/p", dir);
    snprintf(r, sizeof r, "%s/r", dir);
    snprintf(q, sizeof q, "%s/q", dir);
    snprintf(sf, sizeof sf, "%s/stream", dir);
    snprintf(kf, sizeof kf, "%s/key", dir);
    snprintf(bk, sizeof bk, "%s/full.bak", dir);
    snprintf(dest, sizeof dest, "%s/restored", dir);
    imdb_err e = {0};
    CHECK(imdb_init(p, false, NULL, &e) == 0 && imdb_init(r, true, p, &e) == 0 && imdb_init(q, true, p, &e) == 0);
    imdb_open_opts o = {.sync = 0, .floor_stride = 1};
    imdb_db *db = NULL;
    if (imdb_open(p, &o, &db, &e)) return;
    imdb_session_init(&g_s, db);
    db->no_auto_retire = true;
    imdb_clock_freeze(1772953198ull * 1000000ull);
    OK(run("CREATE SEQUENCE s START WITH 5 INCREMENT BY 3"));
    OK(run("CREATE TABLE t (id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY, x BIGINT DEFAULT nextval('s'), v TEXT) "
           "RETENTION 10 SECONDS"));
    OK(run("INSERT INTO t (v) VALUES ('a'), ('b')"));
    OK(run("CHECKPOINT"));
    uint64_t first = db->seq + 1;
    OK(run("INSERT INTO t (v) VALUES ('c')"));
    OK(run("SELECT setval('s', 50)"));
    OK(run("CHECKPOINT"));
    uint64_t qseq = 0;
    OK(ship_to_file(p, qseq, sf, &g_e));
    imdb_db *qdb = NULL;
    CHECK(imdb_open(q, &o, &qdb, &e) == 0);
    if (qdb) {
        uint64_t qa = 0;
        OK(apply_file(qdb, sf, &qa, &g_e));
        qseq = qdb->seq;
        imdb_close(qdb);
    }
    imdb_clock_offset(15 * 1000000ll);
    OK(run("SELECT COUNT(*) FROM t"));
    imdb_err_clear(&g_e);
    OK(imdb_retire(db, first - 1, &g_e));
    OK(run("INSERT INTO t (v) VALUES ('d')"));
    EXPECT("SELECT id, x, v FROM t ORDER BY id", "id,x,v\n1,5,\"a\"\n2,8,\"b\"\n3,11,\"c\"\n4,53,\"d\"\n");
    uint8_t kid[32], key[IMDB_BACKUP_KEY_LEN];
    imdb_backup_info bi;
    OK(imdb_backup_key_create(kf, kid, &g_e));
    OK(imdb_backup_key_load(kf, key, &g_e));
    OK(imdb_backup_full(p, bk, key, &bi, &g_e));
    uint8_t dg[32];
    imdb_lthash_digest(db->meta.digest_alg, &db->global, dg);
    char *pd = dump_body(db);
    CHECK(pd && strstr(pd, "CREATE SEQUENCE s AS INT64 INCREMENT BY 3 MINVALUE 1 MAXVALUE 9223372036854775807 START WITH 5;\n") &&
          strstr(pd, "id INT64 PRIMARY KEY GENERATED BY DEFAULT AS IDENTITY (INCREMENT BY 1") &&
          strstr(pd, "x INT64 DEFAULT nextval('s')") && strstr(pd, "SELECT setval('s', 53, true);\n") &&
          strstr(pd, "SELECT setval('t_id_seq', 4, true);\n"));
    CHECK(verify_db(db) == 0);
    done(db);
    CHECK(audit_dir(p) == 0);
    imdb_db *copies[3] = {NULL, NULL, NULL};
    uint64_t qa = 0;
    OK(ship_to_file(p, qseq, sf, &g_e));
    if (imdb_open(q, &o, &copies[0], &e) == 0) OK(apply_file(copies[0], sf, &qa, &g_e));
    OK(ship_to_file(p, 0, sf, &g_e));
    imdb_db *rdb = NULL;
    CHECK(imdb_open(r, &o, &rdb, &e) == 0);
    if (rdb) {
        uint64_t ra = 0;
        OK(apply_file(rdb, sf, &ra, &g_e));
        uint64_t S = rdb->seeded;
        CHECK(S && rdb->failed);
        imdb_close(rdb);
        rdb = NULL;
        CHECK(imdb_open(r, &o, &rdb, &e) == 0);
        OK(ship_to_file(p, S, sf, &g_e));
        if (rdb) OK(apply_file(rdb, sf, &ra, &g_e));
        copies[1] = rdb;
    }
    const char *files[1] = {bk};
    imdb_backup_info ri;
    OK(imdb_restore(dest, key, files, 1, &ri, &g_e));
    CHECK(imdb_open(dest, &o, &copies[2], &e) == 0);
    const char *dirs[3] = {q, r, dest};
    for (int k = 0; k < 3; k++) {
        imdb_db *c = copies[k];
        CHECK(c);
        if (!c) continue;
        uint8_t cd[32];
        imdb_lthash_digest(c->meta.digest_alg, &c->global, cd);
        CHECK(memcmp(cd, dg, 32) == 0);
        imdb_sequence *cs = imdb_seq_by_name(c, "s"), *ct = imdb_seq_by_name(c, "t_id_seq");
        CHECK(cs && cs->last == 53 && cs->called && cs->base == 50 && ct && ct->last == 4 && ct->owner == 0);
        char *cdump = dump_body(c);
        CHECK(pd && cdump && !strcmp(pd, cdump));
        free(cdump);
        CHECK(verify_db(c) == 0);
        imdb_close(c);
        CHECK(audit_dir(dirs[k]) == 0);
    }
    free(pd);
}

/* the codec: ops 24 to 27 round trip; their places (SEQ_ADVANCEs last and by sequence, DROP alone, SEQ_SET beside no
 * row op) refused by the encoder and the decoder alike; a definition's rules; every bit of op 24 flipped: refused or
 * another commit that encodes to exactly those bytes; a manifest of version 9 refused by name */
static void t_seq_codec(void)
{
    imdb_seqdef d = {.id = 0, .width = 32, .inc = 2, .min = 1, .max = 100, .start = 5};
    snprintf(d.name, sizeof d.name, "sq");
    CHECK(imdb_seqdef_ok(&d));
    imdb_seqdef bad[5];
    for (int k = 0; k < 5; k++) bad[k] = d;
    bad[0].inc = 0;
    bad[1].min = 100;
    bad[2].start = 101;
    bad[3].width = 8;
    bad[4].max = (int64_t)INT32_MAX + 1;
    for (int k = 0; k < 5; k++) CHECK(!imdb_seqdef_ok(&bad[k]));
    imdb_op cs = {.code = IMDB_OP_CREATE_SEQUENCE, .sdef = &d, .seq = 0};
    imdb_op adv = {.code = IMDB_OP_SEQ_ADVANCE, .seq = 0, .sval = 7};
    imdb_op adv1 = {.code = IMDB_OP_SEQ_ADVANCE, .seq = 1, .sval = 9};
    imdb_op set = {.code = IMDB_OP_SEQ_SET, .seq = 0, .sval = 11, .scalled = 1};
    imdb_op drop = {.code = IMDB_OP_DROP_SEQUENCE, .seq = 0};
    imdb_op ret = {.code = IMDB_OP_SET_RETENTION, .table = 0, .retention_us = IMDB_RETAIN_DEFAULT_US};
    struct {
        imdb_op ops[3];
        uint32_t n;
        bool ok;
    } cases[] = {
        {{cs}, 1, true},          {{cs, adv}, 2, true},       {{adv, adv1}, 2, true},  {{set, adv}, 2, true},
        {{drop}, 1, true},        {{adv, cs}, 2, false},      {{adv1, adv}, 2, false}, {{adv, adv}, 2, false},
        {{drop, adv}, 2, false},  {{set, ret}, 2, false},     {{set, set}, 2, false},  {{cs, drop}, 2, false},
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        imdb_commit_rec c = {.seq = 1, .alg = IMDB_DIGEST_ALG_LTHASH16_TREE, .ops = cases[i].ops, .nops = cases[i].n};
        imdb_buf b;
        imdb_buf_init(&b);
        imdb_commit_encode_header(&c, &b);
        CHECK((b.err == 0) == cases[i].ok);
        if (cases[i].ok && !b.err) {
            imdb_commit_rec dc;
            memset(&dc, 0, sizeof dc);
            OK(imdb_commit_decode_header(b.p, b.len, &dc, E));
            CHECK(dc.nops == cases[i].n && dc.ops[0].code == cases[i].ops[0].code && dc.ops[0].seq == cases[i].ops[0].seq &&
                  dc.ops[0].sval == cases[i].ops[0].sval);
            if (dc.ops[0].code == IMDB_OP_CREATE_SEQUENCE)
                CHECK(dc.ops[0].sdef && !strcmp(dc.ops[0].sdef->name, "sq") && dc.ops[0].sdef->inc == 2 &&
                      dc.ops[0].sdef->start == 5 && dc.ops[0].sdef->width == 32);
            imdb_commit_free(&dc);
        }
        imdb_buf_free(&b);
    }
    /* the decoder alike: SEQ_ADVANCE before CREATE, built by hand from two encodings */
    imdb_commit_rec c1 = {.seq = 1, .alg = IMDB_DIGEST_ALG_LTHASH16_TREE, .ops = &cs, .nops = 1};
    imdb_commit_rec c2 = {.seq = 1, .alg = IMDB_DIGEST_ALG_LTHASH16_TREE, .ops = &adv, .nops = 1};
    imdb_buf b1, b2, h;
    imdb_buf_init(&b1);
    imdb_buf_init(&b2);
    imdb_buf_init(&h);
    imdb_commit_encode_header(&c1, &b1);
    imdb_commit_encode_header(&c2, &b2);
    OK(imdb_buf_check(&b1, E));
    OK(imdb_buf_check(&b2, E));
    imdb_buf_put(&h, b1.p, 50);
    imdb_buf_put_u32(&h, 2);
    imdb_buf_put(&h, b2.p + 54, b2.len - 54 - 32); /* the ADVANCE */
    imdb_buf_put(&h, b1.p + 54, b1.len - 54 - 32); /* then the CREATE */
    imdb_buf_put(&h, b1.p + b1.len - 32, 32);
    OK(imdb_buf_check(&h, E));
    imdb_commit_rec dc;
    memset(&dc, 0, sizeof dc);
    imdb_err_clear(E);
    CHECK(imdb_commit_decode_header(h.p, h.len, &dc, E) == IMDB_ERR_CORRUPT && strstr(g_e.msg, "sequence ops out of their place"));
    imdb_commit_free(&dc);
    /* every bit of op 24's bytes */
    size_t lo = 54, hi = b1.len - 32;
    uint32_t refused = 0, other = 0;
    for (size_t i = lo; i < hi; i++)
        for (int bit = 0; bit < 8; bit++) {
            imdb_buf m;
            imdb_buf_init(&m);
            imdb_buf_put(&m, b1.p, b1.len);
            m.p[i] ^= (uint8_t)(1u << bit);
            memset(&dc, 0, sizeof dc);
            imdb_err e2 = {0};
            if (imdb_commit_decode_header(m.p, m.len, &dc, &e2)) {
                refused++;
            } else {
                imdb_buf re;
                imdb_buf_init(&re);
                imdb_commit_encode_header(&dc, &re);
                CHECK(!re.err && re.len == m.len && !memcmp(re.p, m.p, m.len));
                imdb_buf_free(&re);
                other++;
            }
            imdb_commit_free(&dc);
            imdb_buf_free(&m);
        }
    CHECK(refused > 0 && refused + other == (hi - lo) * 8);
    imdb_buf_free(&b1);
    imdb_buf_free(&b2);
    imdb_buf_free(&h);
    /* a manifest of version 9 (before sequences): refused by name */
    const char *dir = test_tmpdir();
    imdb_db *db = open_fresh(dir);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE SEQUENCE s"));
    OK(run("CREATE TABLE t (id INT64 PRIMARY KEY)"));
    OK(run("CHECKPOINT"));
    char hex[65], path[900];
    imdb_hex(db->lake_manifest, 32, hex);
    snprintf(path, sizeof path, "%s/objects/%s.man", dir, hex);
    done(db);
    FILE *f = fopen(path, "rb");
    CHECK(f);
    if (!f) return;
    static uint8_t man[1 << 16];
    size_t mn = fread(man, 1, sizeof man, f);
    fclose(f);
    imdb_manifest m;
    CHECK(mn > 16 && imdb_manifest_parse(man, mn, &m, E) == 0 && m.nsq == 1 && !strcmp(m.sq[0].d.name, "s"));
    imdb_manifest_free(&m);
    man[8] = 9;
    imdb_err_clear(E);
    CHECK(imdb_manifest_parse(man, mn, &m, E) == IMDB_ERR_UNSUPPORTED && strstr(g_e.msg, "manifest version 9") &&
          strstr(g_e.msg, "sequences"));
}

/* the advisor's two states (16:4x): a ROLLBACK TO SAVEPOINT taken before a CREATE of an IDENTITY table whose sequence a
 * row then used (the sequence leaves the transaction's set with its undo: the commit logs no mark of it); and a sequence
 * published uncalled, then called once and published again (its manifest's state at the start, called) */
static void t_seq_states(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = open_fresh(dir);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE SEQUENCE s"));
    OK(run("CREATE TABLE t (id INT64 PRIMARY KEY, v INT64)"));
    EXPECT("BEGIN", "BEGIN");
    EXPECT("CREATE SEQUENCE z", "ERR CREATE SEQUENCE commits on its own"); /* DDL, as CREATE TABLE is */
    OK(run("ROLLBACK"));
    /* the engine's: a savepoint before a CREATE SEQUENCE whose value the transaction took, restored */
    OK(imdb_begin(db, E));
    int64_t v = 0;
    OK(imdb_seq_next(db, imdb_seq_by_name(db, "s"), &v, E));
    imdb_savepoint sp = imdb_savepoint_take(db);
    imdb_seqdef qd = {.width = 0, .inc = 1, .min = 1, .max = 100, .start = 1};
    snprintf(qd.name, sizeof qd.name, "q_id_seq");
    OK(imdb_create_sequence(db, &qd, E));
    OK(imdb_seq_next(db, imdb_seq_by_name(db, "q_id_seq"), &v, E));
    CHECK(db->ntxseq == 2);
    imdb_savepoint_restore(db, sp);
    CHECK(db->ntxseq == 1 && db->txseq[0] == 0 && !imdb_seq_by_name(db, "q_id_seq") && db->nseqs == 1);
    OK(imdb_commit(db, E));
    OK(run("INSERT INTO t VALUES (nextval('s'), 2)"));
    OK(run("CREATE SEQUENCE u0 START WITH 4"));
    OK(run("CHECKPOINT")); /* u0 uncalled at the snapshot */
    CHECK(!strcmp(one("SELECT nextval('u0')"), "4"));
    OK(run("CHECKPOINT")); /* called at its start */
    CHECK(verify_db(db) == 0);
    done(db);
    for (int pass = 0; pass < 2; pass++) {
        db = open_at(dir, pass == 1);
        CHECK(db);
        if (!db) return;
        char want[8];
        snprintf(want, sizeof want, "%d", 5 + pass);
        CHECK(!strcmp(one("SELECT nextval('u0')"), want));
        snprintf(want, sizeof want, "%d", 3 + pass); /* 1 the savepoint's transaction's, 2 the INSERT's */
        CHECK(!strcmp(one("SELECT nextval('s')"), want));
        CHECK(!imdb_seq_by_name(db, "q_id_seq") && db->nseqs == 2);
        CHECK(verify_db(db) == 0);
        done(db);
    }
    CHECK(audit_dir(dir) == 0);
}

/* s117 (s114/SEQ-BUG.md): a nextval's advance the log has not recorded (a statement refused after it, a block rolled back, a
 * transaction still open) never reaches a derived byte: VERIFY on the live handle, then a CHECKPOINT that a full replay and
 * a replica re-derive byte for byte; a setval rolled back likewise; the values handed out stay handed out in the session */
static void t_seq_unlogged(void)
{
    const char *dir = test_tmpdir();
    char p[700], r[700], st[700];
    snprintf(p, sizeof p, "%s/p", dir);
    snprintf(r, sizeof r, "%s/r", dir);
    snprintf(st, sizeof st, "%s/stream", dir);
    imdb_db *db = open_fresh(p);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE TABLE par (id INT64 PRIMARY KEY)"));
    OK(run("INSERT INTO par VALUES (1)"));
    OK(run("CREATE TABLE ch (id SERIAL PRIMARY KEY, p INT64 REFERENCES par (id))"));
    OK(run("CREATE SEQUENCE s"));
    OK(run("INSERT INTO ch (p) VALUES (1)"));
    CHECK(run("INSERT INTO ch (p) VALUES (3)") != 0); /* refused after its nextval: the advance unlogged */
    CHECK(verify_db(db) == 0);                        /* the live handle: the log's state, not the engine's */
    OK(run("BEGIN"));
    CHECK(!strcmp(one("SELECT nextval('s')"), "1"));
    OK(run("ROLLBACK")); /* a block rolled back: its value stays handed out */
    CHECK(!strcmp(one("SELECT nextval('s')"), "2"));
    CHECK(run("BEGIN") == 0 && run("SELECT setval('s', 100)") != 0); /* a setval in a block: refused (it commits alone) */
    OK(run("ROLLBACK"));
    imdb_session s2; /* a transaction left open with a nextval while another session publishes */
    imdb_session_init(&s2, db);
    imdb_result rr;
    imdb_err e2 = {0};
    const char *b2 = "BEGIN", *n2 = "SELECT nextval('s')";
    CHECK(imdb_exec_one(&s2, b2, strlen(b2), NULL, 0, &rr, &e2) == 0);
    if (!e2.code) imdb_result_free(&rr);
    CHECK(imdb_exec_one(&s2, n2, strlen(n2), NULL, 0, &rr, &e2) == 0);
    if (!e2.code) imdb_result_free(&rr);
    CHECK(run("INSERT INTO ch (p) VALUES (4)") != 0); /* and another refusal on the SERIAL */
    OK(run("CHECKPOINT")); /* its manifest: the logged state of both sequences */
    CHECK(verify_db(db) == 0);
    const char *rb = "ROLLBACK";
    CHECK(imdb_exec_one(&s2, rb, strlen(rb), NULL, 0, &rr, &e2) == 0);
    if (!e2.code) imdb_result_free(&rr);
    imdb_session_close(&s2);
    OK(run("INSERT INTO ch (p) VALUES (1)")); /* the session goes on: no value twice in it */
    CHECK(!strcmp(one("SELECT COUNT(DISTINCT id) FROM ch"), "2"));
    done(db);
    CHECK(audit_dir(p) == 0);
    rm_lake(p); /* a full replay publishes the CHECKPOINT again from the log alone: its manifest the one recorded */
    db = open_at(p, false);
    CHECK(db != NULL);
    if (db) {
        CHECK(verify_db(db) == 0);
        done(db);
    }
    OK(imdb_init(r, true, p, E)); /* a replica re-derives it as well */
    OK(ship_to_file(p, 0, st, E));
    imdb_open_opts o = {.sync = 0};
    imdb_db *rd = NULL;
    OK(imdb_open(r, &o, &rd, E));
    if (!rd) return;
    uint64_t applied = 0;
    OK(apply_file(rd, st, &applied, E));
    CHECK(verify_db(rd) == 0);
    imdb_close(rd);
    CHECK(audit_dir(r) == 0);
}

/* ---- s117 part B: a sequence never hands a value out twice, a restart and a promotion included, by reserving ahead -----
 * (log.h op 26: a commit of the drawing transaction logs the exact last value; draws that lose their commit, or wait in
 * a block still open, get a reserve, IMDB_SEQ_RESERVE increments past the last value, capped at the bound; a clean
 * close's SEQ_SETs put the exact state back). Each value below is derived from those rules by hand, never read back
 * from the engine. */

/* a statement of another session, its rc */
static int srun(imdb_session *s, const char *sql)
{
    imdb_result r;
    imdb_err_clear(&g_e);
    int rc = imdb_exec_one(s, sql, strlen(sql), NULL, 0, &r, &g_e);
    if (!rc) imdb_result_free(&r);
    return rc;
}

static int64_t lg_of(imdb_db *db, const char *name)
{
    const imdb_sequence *s = imdb_seq_by_name(db, name);
    return s ? s->lg_last : INT64_MIN;
}

/* PostgreSQL's answers (fe/engines/SUMMARY.md, the engines' (b) rows) where imagedb's were 4 then 4 and 5 then 5: a value
 * rolled back in a block or drawn by a refused INSERT, then a clean restart: the next one past it, with no gap. A commit
 * of the drawing transaction logs the exact value (no reserve outstanding: its close commits nothing); draws that lost
 * their commit get a reserve, by a commit of it alone, and the close logs the exact state back */
static void t_seq_reserve_restart(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = open_fresh(dir);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE SEQUENCE s"));
    OK(run("CREATE TABLE t (id SERIAL PRIMARY KEY, v INT64)"));
    OK(run("CREATE TABLE c (id SERIAL PRIMARY KEY, k INT64 CHECK (k > 0))"));
    CHECK(!strcmp(one("SELECT nextval('s')"), "1")); /* its own commit logs 1 */
    CHECK(!strcmp(one("INSERT INTO t (v) VALUES (1) RETURNING id"), "1"));
    CHECK(lg_of(db, "s") == 1 && lg_of(db, "t_id_seq") == 1);
    OK(run("BEGIN"));
    CHECK(!strcmp(one("SELECT nextval('s')"), "2"));
    CHECK(!strcmp(one("INSERT INTO t (v) VALUES (2) RETURNING id"), "2"));
    OK(run("ROLLBACK")); /* then a commit of the reserves alone: 2 + 32 each */
    CHECK(lg_of(db, "s") == 34 && lg_of(db, "t_id_seq") == 34);
    uint64_t s0 = db->seq;
    CHECK(!strcmp(one("SELECT nextval('s')"), "3")); /* within 34: no mark, so no commit at all */
    CHECK(db->seq == s0);
    CHECK(!strcmp(one("INSERT INTO t (v) VALUES (3) RETURNING id"), "3"));
    OK(run("INSERT INTO c (k) VALUES (1)")); /* id 1: its own commit logs 1 */
    CHECK(lg_of(db, "c_id_seq") == 1);
    s0 = db->seq;
    CHECK(run("INSERT INTO c (k) VALUES (0)") != 0 && strstr(g_e.msg, "check constraint")); /* draws 2: its reserve 34 alone */
    CHECK(db->seq == s0 + 1 && lg_of(db, "c_id_seq") == 34);
    for (int i = 0; i < 32; i++) OK(run("INSERT INTO c (k) VALUES (5)")); /* ids 3 to 34, within: one commit each, no mark */
    CHECK(db->seq == s0 + 33 && lg_of(db, "c_id_seq") == 34);
    OK(run("INSERT INTO c (k) VALUES (5)")); /* 35: past the reserve, its own commit logs exactly 35 */
    CHECK(db->seq == s0 + 34 && lg_of(db, "c_id_seq") == 35);
    CHECK(run("INSERT INTO c (k) VALUES (0)") != 0); /* 36 drawn and refused: its reserve 68 */
    CHECK(db->seq == s0 + 35 && lg_of(db, "c_id_seq") == 68);
    done(db); /* the close: s and t at 3 (reserve 34), c at 36 (68): one commit of SEQ_SETs */
    /* a new process: 4 rolled back (the engines' row: then 4 again) */
    db = open_at(dir, false);
    CHECK(db);
    if (!db) return;
    OK(run("BEGIN"));
    CHECK(!strcmp(one("SELECT nextval('s')"), "4"));
    CHECK(!strcmp(one("INSERT INTO t (v) VALUES (4) RETURNING id"), "4"));
    OK(run("ROLLBACK")); /* reserves 36 */
    CHECK(!strcmp(one("INSERT INTO c (k) VALUES (1) RETURNING id"), "37")); /* past the refused 36, no gap: logs 37 */
    done(db); /* s and t at 4 put back; c at its logged 37: nothing for it */
    db = open_at(dir, false);
    CHECK(db);
    if (!db) return;
    CHECK(!strcmp(one("SELECT nextval('s')"), "5"));
    CHECK(!strcmp(one("INSERT INTO t (v) VALUES (5) RETURNING id"), "5"));
    uint64_t before = db->seq;
    done(db); /* nothing outstanding: no commit */
    /* the server's way (group commit; the engines' row: 5 then 5): 6 rolled back, its clean stop, then 7 */
    imdb_open_opts so = {.sync = 1};
    db = NULL;
    OK(imdb_open(dir, &so, &db, E));
    if (!db) return;
    imdb_session_init(&g_s, db);
    CHECK(db->seq == before);
    OK(imdb_set_group_commit(db, true, E));
    CHECK(db->group_ok);
    OK(run("BEGIN"));
    CHECK(!strcmp(one("SELECT nextval('s')"), "6"));
    CHECK(!strcmp(one("INSERT INTO t (v) VALUES (6) RETURNING id"), "6"));
    OK(run("ROLLBACK")); /* reserves 38: a commit of them alone, deferred with the group */
    before = db->seq;
    done(db); /* one commit of SEQ_SETs: s and t_id_seq at 6, their reserves unspent */
    db = open_at(dir, false);
    CHECK(db);
    if (!db) return;
    CHECK(db->seq == before + 1);
    CHECK(!strcmp(one("SELECT nextval('s')"), "7"));
    CHECK(!strcmp(one("INSERT INTO t (v) VALUES (7) RETURNING id"), "7"));
    CHECK(verify_db(db) == 0);
    before = db->seq;
    done(db);
    db = open_at(dir, true); /* a full replay: the close above logged nothing (7 and 7 are the log's) */
    CHECK(db);
    if (!db) return;
    CHECK(db->seq == before);
    CHECK(!strcmp(one("SELECT nextval('s')"), "8"));
    CHECK(!strcmp(one("INSERT INTO t (v) VALUES (8) RETURNING id"), "8"));
    CHECK(!strcmp(one("INSERT INTO c (k) VALUES (1) RETURNING id"), "38"));
    CHECK(verify_db(db) == 0);
    done(db);
    CHECK(audit_dir(dir) == 0);
}

/* a crash (the directory copied while its writer is open, t_fault's way): every value handed out is below the next one,
 * a gap of IMDB_SEQ_RESERVE at most; from the log alone and from a snapshot (the manifest holds the reserve); ascending,
 * descending and at a bound (the reserve capped there: the sequence is spent after the crash, a gap, as PostgreSQL's) */
static void t_seq_reserve_crash(void)
{
    const char *dir = test_tmpdir();
    char p[700], c1[700], c2[700], c3[700];
    snprintf(p, sizeof p, "%s/p", dir);
    snprintf(c1, sizeof c1, "%s/crash-log", dir);
    snprintf(c2, sizeof c2, "%s/crash-snap", dir);
    snprintf(c3, sizeof c3, "%s/crash-replay", dir);
    imdb_db *db = open_fresh(p);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE SEQUENCE s"));
    OK(run("CREATE SEQUENCE d INCREMENT BY -5 MINVALUE -1000 MAXVALUE 0 START WITH 0"));
    OK(run("CREATE SEQUENCE m MAXVALUE 10"));
    OK(run("CREATE TABLE c (id SERIAL PRIMARY KEY, k INT64 CHECK (k > 0))"));
    char want[32];
    for (int i = 1; i <= 40; i++) { /* each an autocommit SELECT's own commit: the exact value */
        snprintf(want, sizeof want, "%d", i);
        CHECK(!strcmp(one("SELECT nextval('s')"), want));
    }
    OK(run("BEGIN"));
    CHECK(!strcmp(one("SELECT nextval('s')"), "41"));
    OK(run("ROLLBACK")); /* the reserve 73 */
    for (int i = 0; i < 35; i++) CHECK(run("INSERT INTO c (k) VALUES (0)") != 0); /* 1 and 34: a reserve each, 33 and 66 */
    CHECK(!strcmp(one("INSERT INTO c (k) VALUES (1) RETURNING id"), "36")); /* within 66 */
    CHECK(!strcmp(one("INSERT INTO c (k) VALUES (2) RETURNING id"), "37"));
    OK(run("BEGIN"));
    CHECK(!strcmp(one("SELECT nextval('d'), nextval('d'), nextval('d')"), "0,-5,-10"));
    CHECK(!strcmp(one("SELECT nextval('m'), nextval('m'), nextval('m')"), "1,2,3"));
    OK(run("ROLLBACK")); /* the reserves: -10 less 32 * 5, -170; 3 + 32 capped at 10 */
    CHECK(lg_of(db, "s") == 73 && lg_of(db, "c_id_seq") == 66 && lg_of(db, "d") == -170 && lg_of(db, "m") == 10);
    CHECK(copy_tree(p, c1) == 0 && copy_tree(p, c3) == 0); /* the crash: no close, so no exact state logged */
    OK(run("CHECKPOINT"));                                 /* a snapshot of the reserves */
    CHECK(copy_tree(p, c2) == 0);
    done(db);
    const char *dirs[3] = {c1, c2, c3};
    for (int k = 0; k < 3; k++) {
        db = open_at(dirs[k], k == 2);
        CHECK(db);
        if (!db) continue;
        CHECK(k == 1 ? db->snapshot_seq != 0 : true);
        CHECK(!strcmp(one("SELECT nextval('s')"), "74")); /* past 41: 32 values skipped */
        CHECK(!strcmp(one("INSERT INTO c (k) VALUES (3) RETURNING id"), "67")); /* past 37 */
        CHECK(!strcmp(one("SELECT nextval('d')"), "-175")); /* past -10 */
        EXPECT("SELECT nextval('m')", "ERR reached its maximum value (10)"); /* 4 to 10 a gap, none handed out twice */
        CHECK(verify_db(db) == 0);
        done(db);
        CHECK(audit_dir(dirs[k]) == 0);
    }
    db = open_at(p, false); /* the original, cleanly closed: exact */
    CHECK(db);
    if (!db) return;
    CHECK(!strcmp(one("SELECT nextval('s')"), "42"));
    CHECK(!strcmp(one("INSERT INTO c (k) VALUES (3) RETURNING id"), "38"));
    CHECK(!strcmp(one("SELECT nextval('d')"), "-15"));
    CHECK(!strcmp(one("SELECT nextval('m')"), "4"));
    done(db);
}

/* a block past its reserve (no park: its draws are logged at its end): its COMMIT carries the mark, its ROLLBACK is
 * followed by a commit of the mark alone, its session's close likewise; another session's commit meanwhile carries the
 * block's draws (PostgreSQL's busy case: a crash after it hands out none of them again); a crash with the block open and
 * no commit after its draws is THE WINDOW (db.h): the next value after recovery is one the open block drew */
static void t_seq_reserve_block(void)
{
    const char *dir = test_tmpdir();
    char p[700], busy[700], quiet[700];
    snprintf(p, sizeof p, "%s/p", dir);
    snprintf(busy, sizeof busy, "%s/crash-busy", dir);
    snprintf(quiet, sizeof quiet, "%s/crash-quiet", dir);
    imdb_db *db = open_fresh(p);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE TABLE t (id SERIAL PRIMARY KEY, v INT64)"));
    OK(run("CREATE TABLE u (k INT64 PRIMARY KEY)"));
    char q[64];
    /* its COMMIT: 1 to 40 drawn inside, none logged there; the commit logs its own last value, 40 */
    uint64_t s0 = db->seq;
    OK(run("BEGIN"));
    for (int i = 1; i <= 40; i++) {
        snprintf(q, sizeof q, "INSERT INTO t (v) VALUES (%d)", i);
        OK(run(q));
    }
    CHECK(db->seq == s0 && lg_of(db, "t_id_seq") == 1 && db->active == &g_s.txn);
    OK(run("COMMIT"));
    CHECK(db->seq == s0 + 1 && lg_of(db, "t_id_seq") == 40);
    /* its ROLLBACK: 41 to 80 (past 40), then a commit of the reserve alone: 80 + 32 */
    OK(run("BEGIN"));
    for (int i = 41; i <= 80; i++) OK(run("INSERT INTO t (v) VALUES (0)"));
    CHECK(db->seq == s0 + 1 && lg_of(db, "t_id_seq") == 40);
    OK(run("ROLLBACK"));
    CHECK(db->seq == s0 + 2 && lg_of(db, "t_id_seq") == 112);
    /* its session's close with it open: 81 to 120, then the mark alone: 152 */
    imdb_session x;
    imdb_session_init(&x, db);
    CHECK(srun(&x, "BEGIN") == 0);
    for (int i = 81; i <= 120; i++) CHECK(srun(&x, "INSERT INTO t (v) VALUES (0)") == 0);
    CHECK(db->seq == s0 + 2);
    imdb_session_close(&x);
    CHECK(db->seq == s0 + 3 && lg_of(db, "t_id_seq") == 152);
    /* busy: 121 to 160 (153 past 152) in an open block; another session's INSERT into u, drawing nothing, carries 192 */
    imdb_session b;
    imdb_session_init(&b, db);
    OK(run("BEGIN"));
    for (int i = 121; i <= 160; i++) OK(run("INSERT INTO t (v) VALUES (0)"));
    CHECK(srun(&b, "INSERT INTO u VALUES (1)") == 0);
    CHECK(db->seq == s0 + 4 && lg_of(db, "t_id_seq") == 192 && !db->seq_past);
    CHECK(copy_tree(p, busy) == 0); /* a crash now: the block open, 160 drawn, a commit after it */
    /* quiet: 161 to 200 (193 past 192) in the same block, no commit after: a crash now is the window */
    for (int i = 161; i <= 200; i++) OK(run("INSERT INTO t (v) VALUES (0)"));
    CHECK(db->seq == s0 + 4 && lg_of(db, "t_id_seq") == 192 && db->seq_past);
    CHECK(copy_tree(p, quiet) == 0);
    OK(run("COMMIT")); /* the block's 80 rows, and its own last value, 200 */
    CHECK(db->seq == s0 + 5 && lg_of(db, "t_id_seq") == 200);
    EXPECT("SELECT COUNT(*), MAX(id) FROM t", "count,max_id\n120,200\n");
    imdb_session_close(&b);
    CHECK(verify_db(db) == 0);
    done(db);
    CHECK(audit_dir(p) == 0);
    db = open_at(busy, false);
    CHECK(db);
    if (!db) return;
    CHECK(!strcmp(one("INSERT INTO t (v) VALUES (0) RETURNING id"), "193")); /* past 160, every value the block drew */
    CHECK(verify_db(db) == 0);
    done(db);
    CHECK(audit_dir(busy) == 0);
    db = open_at(quiet, false);
    CHECK(db);
    if (!db) return;
    /* THE WINDOW, asserted as the window: 193 to 200 were drawn by the block still open at the crash, no commit after
     * them; 193 is handed out again (PostgreSQL 14 quiet: 5 of 5, fe/engines/pg-openblock.out) */
    CHECK(!strcmp(one("INSERT INTO t (v) VALUES (0) RETURNING id"), "193"));
    CHECK(verify_db(db) == 0);
    done(db);
    CHECK(audit_dir(quiet) == 0);
}

/* which commits carry another's mark (point 5, log.h): row ops, marks and setvals alone; every other kind stands alone in
 * its commit (log.c's decoder refuses a SEQ_ADVANCE beside it), so a DDL commit and a CHECKPOINT's carry none: a parked
 * block's draw past its reserve is logged by the commit of its marks alone at that statement's end (no engine
 * transaction open there); replay, VERIFY and the auditor take each. An API caller's own engine transaction: a
 * statement's end never commits inside it, its ROLLBACK's draws are logged at the next statement's end, its COMMIT
 * carries its own mark beside its DDL (as before) */
static void t_seq_reserve_kinds(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = open_fresh(dir);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE SEQUENCE s"));
    OK(run("CREATE TABLE t (id INT64 PRIMARY KEY, v INT64)"));
    imdb_session b;
    imdb_session_init(&b, db);
    CHECK(srun(&b, "BEGIN") == 0);
    CHECK(srun(&b, "SELECT nextval('s')") == 0); /* 1, past the start: an open block's, not logged at its end */
    uint64_t s0 = db->seq;
    CHECK(db->seq_past && lg_of(db, "s") == 1);
    OK(run("CREATE INDEX tv ON t (v)")); /* parks b's block; the index's commit alone, then the mark's alone: 33 */
    CHECK(db->seq == s0 + 2 && lg_of(db, "s") == 33 && !db->seq_past);
    for (int i = 2; i <= 34; i++) CHECK(srun(&b, "SELECT nextval('s')") == 0); /* 34 past 33, inside the block */
    CHECK(db->seq == s0 + 2 && db->seq_past);
    OK(run("CHECKPOINT")); /* its commit alone (its manifest the logged 33), then the mark's alone: 66 */
    CHECK(db->seq == s0 + 4 && lg_of(db, "s") == 66 && !db->seq_past);
    OK(run("INSERT INTO t VALUES (1, 1)"));
    CHECK(srun(&b, "ROLLBACK") == 0);
    CHECK(db->seq == s0 + 5); /* nothing past: no commit after the ROLLBACK */
    imdb_session_close(&b);
    imdb_sequence *s = imdb_seq_by_name(db, "s");
    int64_t v = 0;
    s0 = db->seq;
    OK(imdb_begin(db, E)); /* an API caller's transaction: DDL, then draws to 67, past 66 */
    imdb_seqdef qd = {.width = 0, .inc = 1, .min = 1, .max = 100, .start = 1};
    snprintf(qd.name, sizeof qd.name, "q");
    OK(imdb_create_sequence(db, &qd, E));
    for (int i = 35; i <= 67; i++) OK(imdb_seq_next(db, s, &v, E));
    OK(run("SELECT 1")); /* its end leaves the caller's transaction as it is */
    CHECK(v == 67 && db->seq == s0 && db->in_txn && lg_of(db, "s") == 66);
    imdb_rollback(db);
    OK(run("SELECT 1")); /* the next statement's end: the mark alone, 99 */
    CHECK(db->seq == s0 + 1 && lg_of(db, "s") == 99 && !imdb_seq_by_name(db, "q"));
    OK(imdb_begin(db, E)); /* DDL and draws past 99, committed: its own exact mark, 100, beside its CREATE */
    OK(imdb_create_sequence(db, &qd, E));
    for (int i = 68; i <= 100; i++) OK(imdb_seq_next(db, s, &v, E));
    OK(imdb_commit(db, E));
    CHECK(db->seq == s0 + 2 && lg_of(db, "s") == 100 && imdb_seq_by_name(db, "q"));
    CHECK(verify_db(db) == 0);
    done(db); /* nothing outstanding: no commit */
    CHECK(audit_dir(dir) == 0);
    db = open_at(dir, true); /* a full replay of every kind */
    CHECK(db);
    if (!db) return;
    CHECK(!strcmp(one("SELECT nextval('s')"), "101"));
    CHECK(verify_db(db) == 0);
    done(db);
    CHECK(audit_dir(dir) == 0);
}

/* a commit of marks alone is no table write and no DDL, nor is another's mark in a commit of rows: SERIALIZABLE blocks
 * beside them commit */
static void t_seq_reserve_serializable(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = open_fresh(dir);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE TABLE t (id SERIAL PRIMARY KEY, v INT64)"));
    OK(run("CREATE TABLE c (id SERIAL PRIMARY KEY, k INT64 CHECK (k > 0))"));
    OK(run("CREATE TABLE u (id INT64 PRIMARY KEY)"));
    OK(run("CREATE TABLE w (id INT64 PRIMARY KEY)"));
    OK(run("INSERT INTO t (v) VALUES (1)"));
    imdb_session b;
    imdb_session_init(&b, db);
    OK(run("BEGIN ISOLATION LEVEL SERIALIZABLE"));
    CHECK(!strcmp(one("SELECT COUNT(*) FROM t"), "1"));
    OK(run("INSERT INTO u VALUES (1)"));
    uint64_t s0 = db->seq;
    CHECK(srun(&b, "INSERT INTO c (k) VALUES (0)") != 0); /* B's refused draw: a commit of its mark alone */
    CHECK(db->seq == s0 + 1);
    OK(run("COMMIT")); /* taken */
    OK(run("BEGIN ISOLATION LEVEL SERIALIZABLE")); /* its own draws past the reserve, carried by B's commit of w */
    CHECK(!strcmp(one("SELECT COUNT(*) FROM u"), "1"));
    s0 = db->seq;
    for (int i = 0; i < 33; i++) OK(run("INSERT INTO t (v) VALUES (2)")); /* 2 to 34: 34 past 33 */
    CHECK(db->seq == s0 && db->seq_past);
    CHECK(srun(&b, "INSERT INTO w VALUES (1)") == 0);
    CHECK(db->seq == s0 + 1 && lg_of(db, "t_id_seq") == 66);
    OK(run("COMMIT"));
    CHECK(!strcmp(one("SELECT COUNT(*) FROM t"), "34"));
    imdb_session_close(&b);
    CHECK(verify_db(db) == 0);
    done(db);
}

/* every copy at one state: VERIFY on the live writer (the logged state, the reserve), a replica (its state the reserve), the
 * auditor, a full replay; a replica promoted after its primary stopped without its close goes on past the reserve, never a
 * value the primary handed out; one shipped after the close is at the exact state */
static void t_seq_reserve_copies(void)
{
    const char *dir = test_tmpdir();
    char p[700], r1[700], r2[700], st[700];
    snprintf(p, sizeof p, "%s/p", dir);
    snprintf(r1, sizeof r1, "%s/r1", dir);
    snprintf(r2, sizeof r2, "%s/r2", dir);
    snprintf(st, sizeof st, "%s/stream", dir);
    uint8_t seed[IMDB_SEED_LEN];
    test_rand_bytes(seed, sizeof seed);
    imdb_signer root;
    imdb_signer_init(&root, seed);
    OK(imdb_init_primary(p, root.pk, E));
    OK(imdb_init(r1, true, p, E));
    OK(imdb_init(r2, true, p, E));
    imdb_db *db = open_at(p, false);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE TABLE c (id SERIAL PRIMARY KEY, k INT64 CHECK (k > 0))"));
    OK(run("CREATE SEQUENCE s INCREMENT BY 10"));
    for (int i = 0; i < 3; i++) CHECK(run("INSERT INTO c (k) VALUES (0)") != 0); /* 1, 2, 3 refused: 1 logs 33 */
    CHECK(!strcmp(one("INSERT INTO c (k) VALUES (1) RETURNING id"), "4"));
    OK(run("BEGIN"));
    CHECK(!strcmp(one("SELECT nextval('s')"), "1")); /* logs 1 + 320 */
    OK(run("ROLLBACK"));
    CHECK(verify_db(db) == 0); /* the logged state: the reserves */
    OK(ship_to_file(p, 0, st, E)); /* what a replica holds when its primary stops here (no close) */
    imdb_open_opts o = {.sync = 0};
    imdb_db *rd = NULL;
    OK(imdb_open(r1, &o, &rd, E));
    if (rd) {
        uint64_t applied = 0;
        OK(apply_file(rd, st, &applied, E));
        CHECK(lg_of(rd, "c_id_seq") == 33 && imdb_seq_by_name(rd, "c_id_seq")->last == 33 && lg_of(rd, "s") == 321);
        CHECK(verify_db(rd) == 0);
        imdb_close(rd);
    }
    done(db); /* the exact state logged: c at 4, s at 1 */
    CHECK(audit_dir(p) == 0 && audit_dir(r1) == 0);
    OK(ship_to_file(p, 0, st, E));
    rd = NULL;
    OK(imdb_open(r2, &o, &rd, E));
    if (rd) {
        uint64_t applied = 0;
        OK(apply_file(rd, st, &applied, E));
        const imdb_sequence *rc = imdb_seq_by_name(rd, "c_id_seq"), *rs = imdb_seq_by_name(rd, "s");
        CHECK(rc && rc->last == 4 && rc->called && rc->lg_last == 4 && rs && rs->last == 1 && rs->called);
        CHECK(verify_db(rd) == 0);
        imdb_close(rd);
    }
    CHECK(audit_dir(r2) == 0);
    rm_lake(p);
    db = open_at(p, true); /* a full replay: the exact state */
    CHECK(db);
    if (db) {
        CHECK(!strcmp(one("INSERT INTO c (k) VALUES (1) RETURNING id"), "5"));
        CHECK(!strcmp(one("SELECT nextval('s')"), "11"));
        CHECK(verify_db(db) == 0);
        imdb_session_close(&g_s);
        imdb_close(db); /* stopped: r1 is promoted in its place */
    }
    imdb_promote_opts po = {.old_writer_stopped = true};
    imdb_promote_result pr;
    OK(imdb_promote(r1, seed, &po, &pr, E));
    db = open_at(r1, false);
    CHECK(db && !db->replica);
    if (db) {
        CHECK(!strcmp(one("INSERT INTO c (k) VALUES (1) RETURNING id"), "34"));  /* past 4, every value its primary drew */
        CHECK(!strcmp(one("SELECT nextval('s')"), "331"));                         /* past 1 */
        CHECK(verify_db(db) == 0);
        done(db);
    }
    CHECK(audit_dir(r1) == 0);
    imdb_signer_wipe(&root);
}

/* group commit: a commit of marks alone defers its sync as any commit of row ops does (the group's age the window); the
 * close's SEQ_SETs sync, and with them the group */
static void t_seq_reserve_group(void)
{
    const char *dir = test_tmpdir();
    imdb_err e = {0};
    CHECK(imdb_init(dir, false, NULL, &e) == 0);
    imdb_open_opts so = {.sync = 1};
    imdb_db *db = NULL;
    OK(imdb_open(dir, &so, &db, E));
    if (!db) return;
    imdb_session_init(&g_s, db);
    OK(run("CREATE TABLE c (id SERIAL PRIMARY KEY, k INT64 CHECK (k > 0))"));
    OK(imdb_set_group_commit(db, true, E));
    uint64_t s0 = db->seq;
    CHECK(run("INSERT INTO c (k) VALUES (0)") != 0);
    CHECK(db->seq == s0 + 1 && imdb_group_pending(db) == db->seq && db->dur.seq < db->seq); /* deferred */
    OK(imdb_group_sync(db, E));
    CHECK(imdb_group_pending(db) == 0 && db->dur.seq == db->seq);
    CHECK(run("INSERT INTO c (k) VALUES (0)") != 0); /* 2: within 33 */
    CHECK(!strcmp(one("INSERT INTO c (k) VALUES (1) RETURNING id"), "3"));
    CHECK(imdb_group_pending(db) == db->seq); /* the INSERT's commit, deferred */
    uint64_t before = db->seq;
    done(db); /* the close's SEQ_SET: synced, the group with it */
    db = open_at(dir, false);
    CHECK(db);
    if (!db) return;
    CHECK(db->seq == before + 1 && db->dur.seq == db->seq);
    CHECK(!strcmp(one("INSERT INTO c (k) VALUES (1) RETURNING id"), "4"));
    done(db);
}

/* a mark's commit that fails: the statement's own error stays its own (the CHECK's), the failure a warning, a failed
 * fdatasync stopping the handle (fail-stop); the close's SEQ_SET failing at its sync is a warning, never the close's rc */
static int g_fail_sync; /* the fdatasyncs to let through before the one that fails; -1: none fails */

static long fail_sync_before(imdb_io_call *c, void *ctx)
{
    (void)ctx;
    if (c->op != IMDB_IO_FDATASYNC || g_fail_sync < 0) return 0;
    if (g_fail_sync-- > 0) return 0;
    errno = EIO;
    return -1;
}

static const imdb_io_hooks g_fail_sync_hooks = {fail_sync_before, NULL, NULL};

static void t_seq_reserve_failed(void)
{
    const char *dir = test_tmpdir();
    imdb_err e = {0};
    CHECK(imdb_init(dir, false, NULL, &e) == 0);
    imdb_open_opts so = {.sync = 1};
    imdb_db *db = NULL;
    OK(imdb_open(dir, &so, &db, E));
    if (!db) return;
    imdb_session_init(&g_s, db);
    OK(run("CREATE TABLE c (id SERIAL PRIMARY KEY, k INT64 CHECK (k > 0))"));
    db->warning[0] = 0;
    g_fail_sync = 0;
    imdb_io_set_hooks(&g_fail_sync_hooks);
    int rc = run("INSERT INTO c (k) VALUES (0)"); /* the CHECK refuses 1; the mark's commit fails at its fdatasync */
    imdb_io_set_hooks(NULL);
    g_fail_sync = -1;
    CHECK(rc != 0 && strstr(g_e.msg, "check constraint") && db->failed && strstr(db->warning, "new reserve could not be logged"));
    done(db);
    db = NULL;
    /* the tagged log put the mark's frame back (a failed fdatasync's rule: never a frame the disk may not hold) and the
     * handle stopped: no reserve reached the log, so the refused statement's 1 is handed out again, THE WINDOW of a
     * mark whose own commit fails (as any value whose mark never reached the log), asserted as the window */
    OK(imdb_open(dir, &so, &db, E));
    if (!db) return;
    imdb_session_init(&g_s, db);
    SOFT(!strcmp(one("INSERT INTO c (k) VALUES (1) RETURNING id"), "1")); /* its own commit logs exactly 1 */
    SOFT(run("INSERT INTO c (k) VALUES (0)") != 0); /* 2 drawn and refused: its reserve 34, by a commit of it alone */
    imdb_session_close(&g_s);
    g_fail_sync = 0; /* the close's SEQ_SET (2, below its reserve 34) fails at its fdatasync: put back, a warning */
    imdb_io_set_hooks(&g_fail_sync_hooks);
    int crc = imdb_close(db);
    imdb_io_set_hooks(NULL);
    g_fail_sync = -1;
    CHECK(crc == IMDB_OK); /* the 11-18 rule: the close's rc is its own syncs', made before this commit */
    db = open_at(dir, false); /* the reserve stays: past every value handed out, a gap */
    CHECK(db);
    if (!db) return;
    SOFT(!strcmp(one("INSERT INTO c (k) VALUES (1) RETURNING id"), "35"));
    SOFT(verify_db(db) == 0);
    done(db);
    CHECK(audit_dir(dir) == 0);
}

/* the three changes together (the coordinator, the merged tree p2s145): a SERIALIZABLE block's SERIAL draw whose INSERT
 * is refused as a UNIQUE duplicate (D44: the refusal is a read of d), another session writing d and committing (point 5:
 * its commit carries every sequence past its reserve), the block's COMMIT refused (40001: d was written since it read it),
 * and after a clean reopen the drawn value is never handed out again (s117 part B) */
static void t_seq_cross_ser_refused(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = open_fresh(dir);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE TABLE d (id SERIAL PRIMARY KEY, u INT64 UNIQUE)"));
    OK(run("CREATE TABLE w (id INT64 PRIMARY KEY)"));
    OK(run("INSERT INTO d (u) VALUES (7)")); /* id 1 */
    imdb_session b;
    imdb_session_init(&b, db);
    OK(run("BEGIN ISOLATION LEVEL SERIALIZABLE"));
    CHECK(run("INSERT INTO d (u) VALUES (7)") != 0); /* draws id 2, then refused: a duplicate of u (the block goes on) */
    CHECK(!strcmp(one("SELECT currval('d_id_seq')"), "2"));
    CHECK(srun(&b, "INSERT INTO d (u) VALUES (8)") == 0); /* B writes d (id 3) and commits */
    OK(run("INSERT INTO w VALUES (1)"));
    CHECK(run("COMMIT") == IMDB_ERR_CONFLICT); /* A read d by its refusal; d written since: no serial order */
    imdb_session_close(&b);
    CHECK(verify_db(db) == 0);
    done(db);
    db = open_at(dir, false); /* a clean reopen */
    CHECK(db);
    if (!db) return;
    const char *nv = one("SELECT nextval('d_id_seq')");
    CHECK(strtoll(nv, NULL, 10) > 3); /* past A's 2 and B's 3: no value handed out twice */
    CHECK(!strcmp(one("SELECT COUNT(*) FROM d"), "2"));
    CHECK(!strcmp(one("SELECT COUNT(*) FROM w"), "0"));
    CHECK(verify_db(db) == 0);
    done(db);
    CHECK(audit_dir(dir) == 0);
}

const test_case seq_tests[] = {
    {"seq_unlogged", t_seq_unlogged},
    {"seq_basic", t_seq_basic}, {"seq_txn", t_seq_txn},   {"seq_identity", t_seq_identity},
    {"seq_copies", t_seq_copies}, {"seq_codec", t_seq_codec}, {"seq_states", t_seq_states},
    /* s117 part B: reserving ahead */
    {"seq_reserve_restart", t_seq_reserve_restart}, {"seq_reserve_crash", t_seq_reserve_crash},
    {"seq_reserve_block", t_seq_reserve_block}, {"seq_reserve_kinds", t_seq_reserve_kinds},
    {"seq_reserve_serializable", t_seq_reserve_serializable}, {"seq_reserve_copies", t_seq_reserve_copies},
    {"seq_cross_ser_refused", t_seq_cross_ser_refused}, /* the three changes together (p2s145) */
    {"seq_reserve_group", t_seq_reserve_group}, {"seq_reserve_failed", t_seq_reserve_failed},
};
const size_t seq_ntests = sizeof seq_tests / sizeof *seq_tests;
