/* P2 S10 (docs/plan-p2.md): COPY ... FROM STDIN and COPY ... TO STDOUT through the session's stream
 * (imdb_session_copy_io), served here from memory in pieces of every size, so a record is cut at every byte. A round
 * trip of every type with NULLs, empty strings, quotes, delimiters, CR LF and LF streams, newlines inside quotes and
 * UTF-8 at its limits gives back the same bytes; each refusal names its line and field and no value, and leaves the
 * table as it was; BATCH commits as it goes and SKIP resumes after it; inside a transaction the rows are its own; a
 * replica applying a COPY's commits ends at the primary's digest, VERIFY passing on both; a query's rows; a cancel;
 * every refused form. */
#include <stdlib.h>

#include "../../src/db.h"
#include "../../src/sql.h"
#include "thelp.h"

static imdb_session g_s;
static char g_out[1 << 18];

/* the stream: COPY FROM reads in (at most piece bytes a read: 0 any), COPY TO writes into out */
typedef struct mem_io {
    const char *in;
    size_t inlen, inpos, piece;
    char *out;
    size_t outlen, outcap;
    bool fail_read, fail_write;
    size_t cancel_at; /* a byte count: the session is cancelled once the reads pass it (0: never) */
    bool cancel_on_write; /* P2 S17: the session is cancelled at the writer's first call */
} mem_io;
static mem_io g_io;

static long mem_read(void *arg, char *buf, size_t cap)
{
    mem_io *m = arg;
    if (m->fail_read && m->inpos) return -1;
    size_t k = m->inlen - m->inpos;
    if (k > cap) k = cap;
    if (m->piece && k > m->piece) k = m->piece;
    if (k) memcpy(buf, m->in + m->inpos, k); /* in is NULL for a stream given no data: memcpy wants a pointer even for 0 */
    m->inpos += k;
    if (m->cancel_at && m->inpos >= m->cancel_at) imdb_session_cancel(&g_s);
    return (long)k;
}

static int mem_write(void *arg, const char *b, size_t n)
{
    mem_io *m = arg;
    if (m->cancel_on_write) imdb_session_cancel(&g_s);
    if (m->fail_write || m->outlen + n > m->outcap) return -1;
    if (n) memcpy(m->out + m->outlen, b, n);
    m->outlen += n;
    return 0;
}

static const char *res_text(int rc, imdb_result *r, char *out, size_t cap)
{
    if (rc) {
        snprintf(out, cap, "ERR %s", g_e.msg);
        return out;
    }
    imdb_buf b;
    imdb_buf_init(&b);
    if (r->has_rows) imdb_result_render(r, true, &b);
    else imdb_buf_put_str(&b, r->status);
    if (imdb_buf_check(&b, &g_e)) snprintf(out, cap, "ERR render");
    else snprintf(out, cap, "%.*s", (int)b.len, (const char *)b.p);
    imdb_buf_free(&b);
    imdb_result_free(r);
    return out;
}

static const char *csv(const char *sql)
{
    imdb_result r;
    imdb_err_clear(&g_e);
    int rc = imdb_exec_one(&g_s, sql, strlen(sql), NULL, 0, &r, &g_e);
    return res_text(rc, &r, g_out, sizeof g_out);
}

static int run(const char *sql)
{
    imdb_result r;
    imdb_err_clear(&g_e);
    int rc = imdb_exec_one(&g_s, sql, strlen(sql), NULL, 0, &r, &g_e);
    if (!rc) imdb_result_free(&r);
    return rc;
}

/* COPY ... FROM STDIN with data, read in pieces of piece bytes: its status ("COPY n") or "ERR ..." */
static const char *copy_in(const char *stmt, const char *data, size_t len, size_t piece)
{
    g_io.in = data;
    g_io.inlen = len;
    g_io.inpos = 0;
    g_io.piece = piece;
    return csv(stmt);
}

/* COPY ... TO STDOUT: the bytes it wrote, NUL-ended in g_io.out, or "ERR ..." */
static const char *copy_out(const char *stmt)
{
    g_io.outlen = 0;
    const char *st = csv(stmt);
    if (!strncmp(st, "ERR ", 4)) return st;
    if (g_io.outlen == g_io.outcap) return "ERR full";
    g_io.out[g_io.outlen] = 0;
    return g_io.out;
}

static imdb_db *open_at(const char *dir)
{
    imdb_err e = {0};
    imdb_open_opts o = {.sync = 0};
    imdb_db *db = NULL;
    if (imdb_open(dir, &o, &db, &e)) return NULL;
    imdb_session_init(&g_s, db);
    imdb_session_copy_io(&g_s, mem_read, mem_write, &g_io);
    return db;
}

static imdb_db *open_fresh(void)
{
    const char *dir = test_tmpdir();
    imdb_err e = {0};
    if (imdb_init(dir, false, NULL, &e)) return NULL;
    memset(&g_io, 0, sizeof g_io);
    g_io.outcap = 8u << 20;
    if (!(g_io.out = malloc(g_io.outcap + 1))) return NULL;
    return open_at(dir);
}

static void done(imdb_db *db)
{
    imdb_session_close(&g_s);
    imdb_close(db);
    free(g_io.out);
    g_io.out = NULL;
}

#define EXPECT(got, want)                                                                                          \
    do {                                                                                                           \
        const char *g_ = (got), *w_ = (want);                                                                      \
        bool ok_ = !strncmp(w_, "ERR ", 4) ? !strncmp(g_, "ERR ", 4) && strstr(g_ + 4, w_ + 4) != NULL : !strcmp(g_, w_); \
        if (!ok_) {                                                                                                \
            char m_[1600];                                                                                         \
            snprintf(m_, sizeof m_, "\n      want: %.700s\n      got:  %.700s", w_, g_);                            \
            test_fail(__FILE__, __LINE__, m_);                                                                     \
        }                                                                                                          \
    } while (0)

#define SCHEMA                                                                                                     \
    "(id INT64 PRIMARY KEY, s TEXT NULL, d DECIMAL(18,3) NULL, f FLOAT64 NULL, b BOOL NULL, ts TIMESTAMP NULL, "    \
    "dd DATE NULL, tm TIME NULL, vs VARCHAR(10) NULL)" /* F3b: a DATE and a TIME; F3c: a VARCHAR(10) */

/* every type at its edges, NULLs and the empty string, quotes, delimiters, a newline and a CR inside quotes, UTF-8 of
 * every length; LF ends (eol 1) or CR LF (eol 2) */
static size_t edge_data(char *out, size_t cap, int eol, bool header)
{
    const char *nl = eol == 2 ? "\r\n" : "\n";
    size_t n = 0;
#define PUT(...) (n += (size_t)snprintf(out + n, cap - n, __VA_ARGS__))
    if (header) PUT("id,s,d,f,b,ts,dd,tm,vs%s", nl);
    PUT("-9223372036854775808,plain,-999999999999999.999,-1.7976931348623157e+308,true,0001-01-01 00:00:00,0001-01-01,"
        "00:00:00,\xc3\xa9\xc3\xa9\xe6\x97\xa5\xe6\x97\xa5\xf0\x9f\x98\x80\xf0\x9f\x98\x80" "abcd%s", nl); /* ten characters */
    PUT("9223372036854775807,\"\",999999999999999.999,1.7976931348623157e+308,false,9999-12-31 23:59:59.999999,"
        "9999-12-31,23:59:59.999999,\"\"%s", nl);
    PUT("0,,,,,,,,%s", nl);
    PUT("1,\"a, comma; and \"\"quotes\"\"\",0.001,0.1,true,2026-11-05 13:45:00.500000,2026-11-05,13:45:00.500000,\"a,b\"%s", nl);
    PUT("2,\"line one\nline two\r\nline three\",-0.001,1e-300,false,1970-01-01 00:00:00,1969-12-31,00:00:00.000001,x%s", nl);
    PUT("3,\xc3\xa9\xe6\x97\xa5\xf0\x9f\x98\x80 \x7f end,12.345,-2.5,,,,,%s", nl);
    PUT("4,\"\\.\",1.000,1,true,2000-02-29 12:00:00,2000-02-29,12:00:00,\"\\.\"%s", nl);
    PUT("5, spaces kept ,0.000,0,false,2026-01-01 00:00:00.000001,2026-01-01,23:00:00, ten kept %s", nl); /* ten characters, its spaces kept */
#undef PUT
    return n;
}

static char g_d1[1 << 16], g_d2[1 << 16], g_t1[1 << 16];

static void t_copy_round_trip(void)
{
    imdb_db *db = open_fresh();
    CHECK(db);
    CHECK(run("CREATE TABLE t " SCHEMA) == 0 && run("CREATE TABLE t2 " SCHEMA) == 0);
    size_t n = edge_data(g_d1, sizeof g_d1, 1, true);
    EXPECT(copy_in("COPY t FROM STDIN (HEADER)", g_d1, n, 0), "COPY 8");
    /* the same bytes back: every value written as the input wrote it (each already in its canonical form) */
    const char *o = copy_out("COPY t TO STDOUT (HEADER)");
    snprintf(g_t1, sizeof g_t1, "%s", o);
    char sorted[1 << 16];
    snprintf(sorted, sizeof sorted, "%s", g_d1);
    CHECK(strlen(g_t1) == n);
    /* the export is in key order: the input's rows sorted by id; compare by loading it again */
    EXPECT(copy_in("COPY t2 FROM STDIN (HEADER)", g_t1, strlen(g_t1), 0), "COPY 8");
    EXPECT(copy_out("COPY t2 TO STDOUT (HEADER)"), g_t1);
    char a[1 << 16];
    snprintf(a, sizeof a, "%s", csv("SELECT * FROM t ORDER BY id"));
    EXPECT(csv("SELECT * FROM t2 ORDER BY id"), a);
    EXPECT(csv("SELECT COUNT(*) FROM t WHERE s IS NULL"), "count\n1\n");
    EXPECT(csv("SELECT COUNT(*) FROM t WHERE s = ''"), "count\n1\n");
    EXPECT(csv("SELECT s FROM t WHERE id = 4"), "s\n\"\\.\"\n");
    EXPECT(csv("SELECT LENGTH(s) AS n FROM t WHERE id = 5"), "n\n13\n");
    /* every piece size: a record cut at every byte, the same table */
    static const size_t pieces[] = {1, 2, 3, 5, 7, 64, 4096};
    for (size_t k = 0; k < sizeof pieces / sizeof pieces[0]; k++) {
        CHECK(run("DELETE FROM t2") == 0);
        EXPECT(copy_in("COPY t2 FROM STDIN (HEADER)", g_d1, n, pieces[k]), "COPY 8");
        EXPECT(copy_out("COPY t2 TO STDOUT (HEADER)"), g_t1);
    }
    /* a CR LF stream: the same rows (a CR LF inside quotes is data either way) */
    CHECK(run("DELETE FROM t2") == 0);
    size_t n2 = edge_data(g_d2, sizeof g_d2, 2, true);
    EXPECT(copy_in("COPY t2 FROM STDIN (HEADER)", g_d2, n2, 3), "COPY 8");
    EXPECT(copy_out("COPY t2 TO STDOUT (HEADER)"), g_t1);
    /* another delimiter, both ways; no header */
    const char *semi = copy_out("COPY t TO STDOUT (DELIMITER ';')");
    snprintf(g_d2, sizeof g_d2, "%s", semi);
    CHECK(strstr(g_d2, "id;s") == NULL && strstr(g_d2, "\"a, comma; and \"\"quotes\"\"\"") != NULL);
    CHECK(run("DELETE FROM t2") == 0);
    EXPECT(copy_in("COPY t2 FROM STDIN (DELIMITER ';')", g_d2, strlen(g_d2), 0), "COPY 8");
    EXPECT(copy_out("COPY t2 TO STDOUT (HEADER)"), g_t1);
    const char *tab = copy_out("COPY t TO STDOUT (DELIMITER '\t', HEADER FALSE)");
    snprintf(g_d2, sizeof g_d2, "%s", tab);
    CHECK(run("DELETE FROM t2") == 0);
    EXPECT(copy_in("COPY t2 FROM STDIN (DELIMITER '\t')", g_d2, strlen(g_d2), 0), "COPY 8");
    EXPECT(copy_out("COPY t2 TO STDOUT (HEADER)"), g_t1);
    /* a column list: the rest NULL; the last record without its line end */
    CHECK(run("DELETE FROM t2") == 0);
    EXPECT(copy_in("COPY t2 (b, id) FROM STDIN", "true,7\nfalse,8", 14, 1), "COPY 2");
    EXPECT(copy_out("COPY t2 (id, b, s) TO STDOUT (HEADER)"), "id,b,s\n7,true,\n8,false,\n");
    CHECK(run("DELETE FROM t2") == 0); /* a CR LF stream whose last record has no line end */
    EXPECT(copy_in("COPY t2 (b, id) FROM STDIN", "true,7\r\nfalse,8", 15, 2), "COPY 2");
    EXPECT(copy_out("COPY t2 (id, b, s) TO STDOUT (HEADER)"), "id,b,s\n7,true,\n8,false,\n");
    /* a TEXT of the longest: 65,535 bytes, read whole in pieces */
    char *big = malloc(70000);
    CHECK(big);
    size_t m = (size_t)snprintf(big, 70000, "9,");
    memset(big + m, 'x', IMDB_MAX_TEXT);
    m += IMDB_MAX_TEXT;
    big[m++] = '\n';
    EXPECT(copy_in("COPY t2 (id, s) FROM STDIN", big, m, 4093), "COPY 1");
    EXPECT(csv("SELECT LENGTH(s) AS n FROM t2 WHERE id = 9"), "n\n65535\n");
    free(big);
    CHECK(run("VERIFY") == 0);
    done(db);
}

/* a refused load: its message names the line and field and no value, and the table is as it was */
typedef struct refusal {
    const char *data;
    const char *msg;
} refusal;

static const refusal g_refusals[] = {
    {"1,SECRET\n2\n", "COPY line 2: 1 fields, the columns are 2"},
    {"1,SECRET\n2,a,b\n", "COPY line 2: 3 fields, the columns are 2"},
    {"x1,SECRET\n", "COPY line 1, column id: invalid integer literal"},
    {"1,SECRET\n99999999999999999999,a\n", "COPY line 2, column id: integer literal out of INT64 range"},
    {"1,\"SECRET\n", "COPY line 1, field 2: a quoted field the data ends inside"},
    {"1,SE\"CRET\n", "COPY line 1, field 2: a quote inside an unquoted field"},
    {"1,\"SECRET\"x\n", "COPY line 1, field 2: a byte after a closing quote"},
    {"1,SECRET\r2,a\n", "COPY line 1, field 2: a CR outside quotes not followed by LF"},
    {"1,SECRET\n2,a\r\n", "COPY line 2, field 2: line ends mixed"},
    {"\xEF\xBB\xBF" "1,SECRET\n", "COPY line 1, field 1: the data begins with a byte-order mark"},
    {"\xEF\xBB\xBF\"1\",SECRET\n", "COPY line 1, field 1: the data begins with a byte-order mark"},
    {"1,SECRET\n2,\xC3\x28\n", "COPY line 2, column s: TEXT that is not UTF-8, or holds a NUL, at byte 1"},
    {"1,SECRET\n1,again\n", "COPY line 2:"}, /* the key: INSERT's own refusal */
    {",SECRET\n", "COPY line 1, column id: NULL (an empty field) in a NOT NULL column"},
    {"1,SECRET\r\n2,a\r", "COPY line 2, field 2: a CR outside quotes not followed by LF"}, /* a bare CR at the end */
};

static void t_copy_refusals(void)
{
    imdb_db *db = open_fresh();
    CHECK(db);
    CHECK(run("CREATE TABLE r (id INT64 PRIMARY KEY, s TEXT NULL)") == 0 && run("INSERT INTO r VALUES (100, 'kept')") == 0);
    char before[4096];
    snprintf(before, sizeof before, "%s", csv("SELECT * FROM r ORDER BY id"));
    for (size_t i = 0; i < sizeof g_refusals / sizeof g_refusals[0]; i++) {
        for (size_t piece = 0; piece <= 3; piece += 3) {
            const char *got = copy_in("COPY r FROM STDIN", g_refusals[i].data, strlen(g_refusals[i].data), piece);
            char want[300];
            snprintf(want, sizeof want, "ERR %s", g_refusals[i].msg);
            EXPECT(got, want);
            CHECK(strstr(got, "SECRET") == NULL && strstr(got, "again") == NULL);
            EXPECT(csv("SELECT * FROM r ORDER BY id"), before);
        }
    }
    /* a NUL inside TEXT, and a TEXT one byte past the longest */
    static const char nul[] = "1,a\0b\n";
    EXPECT(copy_in("COPY r FROM STDIN", nul, sizeof nul - 1, 0), "ERR COPY line 1, column s: TEXT that is not UTF-8, or holds a NUL, at byte 2");
    char *big = malloc(70000);
    CHECK(big);
    size_t m = (size_t)snprintf(big, 70000, "1,");
    memset(big + m, 'y', IMDB_MAX_TEXT + 1);
    m += IMDB_MAX_TEXT + 1;
    EXPECT(copy_in("COPY r FROM STDIN", big, m, 0), "ERR COPY line 1, field 2: a field longer than 65535 bytes");
    free(big);
    /* more fields than a table may have columns */
    char wide[400];
    size_t w = 0;
    for (int k = 0; k <= (int)IMDB_MAX_COLS; k++) w += (size_t)snprintf(wide + w, sizeof wide - w, "%s1", k ? "," : "");
    EXPECT(copy_in("COPY r FROM STDIN", wide, w, 0), "ERR COPY line 1, field 64: more than 64 fields");
    /* HEADER: the names, in order, every one; an empty stream has none */
    EXPECT(copy_in("COPY r FROM STDIN (HEADER)", "s,id\n1,a\n", 9, 0), "ERR COPY line 1: the header's field 1 is not column id");
    EXPECT(copy_in("COPY r FROM STDIN (HEADER)", "id\n1\n", 5, 0), "ERR COPY line 1: the header has 1 fields, the columns are 2");
    EXPECT(copy_in("COPY r FROM STDIN (HEADER)", "", 0, 0), "ERR COPY ... HEADER: the data is empty, with no header line");
    EXPECT(copy_in("COPY r FROM STDIN (HEADER)", "ID,S\n7,x\n", 9, 0), "COPY 1"); /* names as identifiers: any case */
    EXPECT(copy_in("COPY r FROM STDIN", "", 0, 0), "COPY 0");
    /* the stream's own failure, mid-way */
    g_io.fail_read = true;
    EXPECT(copy_in("COPY r FROM STDIN", "8,a\n9,b\n", 8, 4), "ERR COPY line 2: reading the data failed");
    g_io.fail_read = false;
    g_io.fail_write = true;
    EXPECT(copy_out("COPY r TO STDOUT"), "ERR COPY ... TO STDOUT: writing the data failed");
    g_io.fail_write = false;
    EXPECT(csv("SELECT COUNT(*) FROM r"), "count\n2\n");
    CHECK(run("VERIFY") == 0);
    done(db);
}

static char g_batch[1 << 16];

static void t_copy_batch(void)
{
    imdb_db *db = open_fresh();
    CHECK(db);
    CHECK(run("CREATE TABLE b (id INT64 PRIMARY KEY, v INT64)") == 0);
    /* ten rows, then a bad eleventh: BATCH 4 commits two batches, rolls back the third */
    size_t n = 0;
    for (int i = 1; i <= 10; i++) n += (size_t)snprintf(g_batch + n, sizeof g_batch - n, "%d,%d\n", i, i * 10);
    n += (size_t)snprintf(g_batch + n, sizeof g_batch - n, "11,bad\n12,120\n");
    uint64_t seq0 = db->seq;
    EXPECT(copy_in("COPY b FROM STDIN (BATCH 4)", g_batch, n, 0),
           "ERR COPY line 11, column v: invalid integer literal; earlier batches committed 8 rows: SKIP 8 resumes after them");
    EXPECT(csv("SELECT COUNT(*), MAX(id) FROM b"), "count,max_id\n8,8\n");
    CHECK(db->seq == seq0 + 2);
    /* the resume: the same data, the bad value put right, SKIP 8 */
    char *bad = strstr(g_batch, "11,bad");
    CHECK(bad);
    memcpy(bad, "11,110", 6);
    EXPECT(copy_in("COPY b FROM STDIN (BATCH 4, SKIP 8)", g_batch, n, 5), "COPY 4");
    EXPECT(csv("SELECT COUNT(*), SUM(v) FROM b"), "count,sum_v\n12,780\n");
    /* SKIP past the end: nothing; BATCH larger than the data: one commit */
    EXPECT(copy_in("COPY b FROM STDIN (SKIP 100)", g_batch, n, 0), "COPY 0");
    CHECK(run("DELETE FROM b") == 0);
    uint64_t seq1 = db->seq;
    EXPECT(copy_in("COPY b FROM STDIN (BATCH 1000)", g_batch, n, 0), "COPY 12");
    CHECK(db->seq == seq1 + 1);
    /* BATCH commits as it goes: refused inside a transaction, and a COPY TO has none */
    CHECK(run("BEGIN") == 0);
    EXPECT(copy_in("COPY b FROM STDIN (BATCH 2)", "100,1\n", 6, 0), "ERR COPY ... BATCH commits as it goes: run it outside an explicit transaction");
    CHECK(run("ROLLBACK") == 0);
    EXPECT(csv("COPY b TO STDOUT (BATCH 2)"), "ERR BATCH is COPY ... FROM's");
    EXPECT(csv("COPY b FROM STDIN (BATCH 0)"), "ERR BATCH is 1 to 1048576 rows a commit");
    CHECK(run("VERIFY") == 0);
    done(db);
}

static void t_copy_txn(void)
{
    imdb_db *db = open_fresh();
    CHECK(db);
    CHECK(run("CREATE TABLE x (id INT64 PRIMARY KEY, v INT64 NULL)") == 0);
    CHECK(run("BEGIN") == 0);
    EXPECT(copy_in("COPY x FROM STDIN", "1,1\n2,2\n3,3\n", 12, 2), "COPY 3");
    EXPECT(csv("SELECT COUNT(*) FROM x"), "count\n3\n"); /* its own rows */
    CHECK(run("ROLLBACK") == 0);
    EXPECT(csv("SELECT COUNT(*) FROM x"), "count\n0\n");
    /* a refused COPY inside a transaction: its own rows undone, the transaction's earlier ones kept */
    CHECK(run("BEGIN") == 0);
    CHECK(run("INSERT INTO x VALUES (10, 10)") == 0);
    EXPECT(copy_in("COPY x FROM STDIN", "4,4\n5,oops\n", 11, 0), "ERR COPY line 2, column v: invalid integer literal");
    EXPECT(copy_in("COPY x FROM STDIN", "6,6\n", 4, 0), "COPY 1");
    CHECK(run("COMMIT") == 0);
    EXPECT(csv("SELECT id FROM x ORDER BY id"), "id\n6\n10\n");
    /* an autocommit COPY refused part way leaves nothing */
    EXPECT(copy_in("COPY x FROM STDIN", "20,1\n21,1\n6,dup\n", 17, 1), "ERR COPY line 3");
    EXPECT(csv("SELECT COUNT(*) FROM x"), "count\n2\n");
    CHECK(run("VERIFY") == 0);
    done(db);
}

/* the rows a COPY wrote are commits like any: a replica applying them ends at the primary's digest and head */
static void t_copy_replica(void)
{
    const char *base = test_tmpdir();
    char p[600], r[600], s[600];
    snprintf(p, sizeof p, "%s/primary", base);
    snprintf(r, sizeof r, "%s/replica", base);
    snprintf(s, sizeof s, "%s/stream", base);
    OK(imdb_init(p, false, NULL, E));
    OK(imdb_init(r, true, p, E));
    memset(&g_io, 0, sizeof g_io);
    g_io.outcap = 8u << 20;
    g_io.out = malloc(g_io.outcap + 1);
    CHECK(g_io.out);
    imdb_db *db = open_at(p);
    CHECK(db);
    CHECK(run("CREATE TABLE c (id INT64 PRIMARY KEY, s TEXT NULL, d DECIMAL(9,2) NULL)") == 0);
    size_t n = 0;
    for (int i = 1; i <= 500; i++)
        n += (size_t)snprintf(g_batch + n, sizeof g_batch - n, "%d,\"r%d, \"\"q\"\"\",%d.%02d\n", i, i, i, i % 100);
    EXPECT(copy_in("COPY c FROM STDIN (BATCH 100)", g_batch, n, 997), "COPY 500");
    /* P2 S17: rows moved in the lake's order (a changed row after the rest, a segment, the rows after it): the replica's
     * walk writes the same bytes */
    CHECK(run("UPDATE c SET s = 'changed' WHERE id = 7") == 0 && run("CHECKPOINT") == 0 &&
          run("UPDATE c SET d = 1.25 WHERE id = 3") == 0);
    CHECK(run("VERIFY") == 0);
    char want[1 << 16];
    snprintf(want, sizeof want, "%s", copy_out("COPY c TO STDOUT"));
    imdb_session_close(&g_s);
    OK(ship_to_file(p, 0, s, E));
    imdb_db *rep = NULL;
    imdb_open_opts o = {.sync = 0};
    OK(imdb_open(r, &o, &rep, E));
    uint64_t applied = 0;
    OK(apply_file(rep, s, &applied, E));
    CHECK(rep->seq == db->seq && memcmp(rep->head, db->head, 32) == 0 && memcmp(&rep->global, &db->global, sizeof db->global) == 0);
    imdb_close(db);
    imdb_session_init(&g_s, rep);
    imdb_session_copy_io(&g_s, mem_read, mem_write, &g_io);
    EXPECT(copy_out("COPY c TO STDOUT"), want);
    CHECK(run("VERIFY") == 0);
    imdb_session_close(&g_s);
    imdb_close(rep);
    free(g_io.out);
    g_io.out = NULL;
}

static void t_copy_query(void)
{
    imdb_db *db = open_fresh();
    CHECK(db);
    CHECK(run("CREATE TABLE q (id INT64 PRIMARY KEY, g INT64, s TEXT NULL)") == 0 &&
          run("INSERT INTO q VALUES (1, 1, 'a'), (2, 1, NULL), (3, 2, 'c,d'), (4, 2, '')") == 0);
    EXPECT(copy_out("COPY (SELECT id, s FROM q WHERE id > 1 ORDER BY id DESC) TO STDOUT (HEADER)"),
           "id,s\n4,\"\"\n3,\"c,d\"\n2,\n");
    EXPECT(copy_out("COPY (SELECT g, COUNT(*) AS n, MIN(s) AS lo FROM q GROUP BY g ORDER BY g) TO STDOUT (HEADER)"),
           "g,n,lo\n1,2,a\n2,2,\"\"\n");
    EXPECT(copy_out("COPY (WITH w AS (SELECT id FROM q WHERE g = 2) SELECT id * 10 AS t FROM w ORDER BY t) TO STDOUT"), "30\n40\n");
    EXPECT(copy_out("COPY q (s, id) TO STDOUT"), "a,1\n,2\n\"c,d\",3\n\"\",4\n"); /* the lake's order (P2 S17): written in key order */
    EXPECT(csv("COPY (SELECT nosuch FROM q) TO STDOUT"), "ERR nosuch");
    /* a read: no commit, and SET min_commit holds it as it holds a SELECT */
    uint64_t seq = db->seq;
    CHECK(strncmp(copy_out("COPY q TO STDOUT"), "ERR", 3) != 0 && db->seq == seq);
    CHECK(run("SET min_commit = 1000") == 0);
    EXPECT(csv("COPY q TO STDOUT"), "ERR the session requires commit 1000");
    CHECK(run("SET min_commit = 0") == 0);
    done(db);
}

static void t_copy_cancel(void)
{
    imdb_db *db = open_fresh();
    CHECK(db);
    CHECK(run("CREATE TABLE k (id INT64 PRIMARY KEY, v INT64)") == 0);
    size_t n = 0;
    for (int i = 1; i <= 5000; i++) n += (size_t)snprintf(g_batch + n, sizeof g_batch - n, "%d,%d\n", i, i);
    g_io.cancel_at = n / 2;
    const char *got = copy_in("COPY k FROM STDIN", g_batch, n, 512);
    g_io.cancel_at = 0;
    CHECK(!strncmp(got, "ERR ", 4) && strstr(got, "cancel") != NULL);
    EXPECT(csv("SELECT COUNT(*) FROM k"), "count\n0\n");
    EXPECT(copy_in("COPY k FROM STDIN", g_batch, n, 0), "COPY 5000");
    CHECK(run("VERIFY") == 0);
    done(db);
}

static void t_copy_forms(void)
{
    imdb_db *db = open_fresh();
    CHECK(db);
    CHECK(run("CREATE TABLE f (id INT64 PRIMARY KEY, s TEXT NOT NULL)") == 0);
    EXPECT(csv("COPY f FROM 'data.csv'"), "ERR expected STDIN (COPY reads the client's stream; no file names)");
    EXPECT(csv("COPY f TO '/tmp/out.csv'"), "ERR expected STDOUT (COPY writes to the client's stream; no file names)");
    EXPECT(csv("COPY (SELECT 1) FROM STDIN"), "ERR expected TO STDOUT after COPY's query");
    EXPECT(csv("COPY f FROM STDIN (FORMAT text)"), "COPY 0"); /* f2next task 6: PostgreSQL's text format (copy_text) */
    EXPECT(csv("COPY f FROM STDIN (FORMAT binary)"), "ERR expected CSV or TEXT after FORMAT");
    EXPECT(csv("COPY f FROM STDIN (HEADER, HEADER)"), "ERR a COPY option given twice");
    EXPECT(csv("COPY f FROM STDIN (QUOTE '\"')"), "ERR expected a COPY option");
    EXPECT(csv("COPY f FROM STDIN (DELIMITER '\"')"), "ERR COPY's DELIMITER is one ASCII byte, not a quote, CR or LF");
    EXPECT(csv("COPY f FROM STDIN (DELIMITER 'ab')"), "ERR COPY's DELIMITER is one ASCII byte");
    EXPECT(csv("COPY f FROM STDIN WITH"), "ERR expected ( after WITH");
    EXPECT(csv("COPY f FROM STDIN (SKIP 1, FORMAT CSV, HEADER FALSE, DELIMITER '|')"), "COPY 0");
    EXPECT(csv("COPY nosuch FROM STDIN"), "ERR no table nosuch");
    EXPECT(csv("COPY f (id, nope) FROM STDIN"), "ERR no column nope in table f");
    EXPECT(csv("COPY f (id) FROM STDIN"), "ERR column s needs a value: it is NOT NULL");
    EXPECT(csv("COPY f (id, id) FROM STDIN"), "ERR column id listed twice");
    EXPECT(csv("PREPARE p AS COPY f TO STDOUT"), "ERR ");
    EXPECT(csv("EXPLAIN COPY f TO STDOUT"), "ERR ");
    CHECK(imdb_copy_in_stmt("COPY f FROM STDIN;", 18) && imdb_copy_in_stmt("copy f (id, s) from stdin with (header)", 39));
    CHECK(!imdb_copy_in_stmt("COPY f TO STDOUT", 16) && !imdb_copy_in_stmt("SELECT 1", 8) && !imdb_copy_in_stmt("COPY f FROM", 11));
    /* a session with no stream */
    imdb_session_copy_io(&g_s, NULL, NULL, NULL);
    EXPECT(csv("COPY f FROM STDIN"), "ERR COPY ... FROM STDIN reads the client's stream, and this session has none");
    EXPECT(csv("COPY f TO STDOUT"), "ERR COPY ... TO STDOUT writes the client's stream, and this session has none");
    done(db);
}

/* ---- P2 S17: a table's COPY TO walked, and the logical dump (deferred.md D10) ------------------------------------ */

/* rows from..to of (id, g, s): g = id % 7, s len letters; INSERTs of 500 rows */
static int fill(const char *table, int from, int to, int len)
{
    size_t cap = 500u * (size_t)(len + 48) + 64;
    char *q = malloc(cap);
    if (!q) return -1;
    int rc = 0;
    for (int at = from; at <= to && !rc; at += 500) {
        size_t k = (size_t)snprintf(q, cap, "INSERT INTO %s VALUES ", table);
        for (int i = at; i < at + 500 && i <= to; i++) {
            k += (size_t)snprintf(q + k, cap - k, "%s(%d, %d, '", i > at ? ", " : "", i, i % 7);
            for (int c = 0; c < len; c++) q[k++] = (char)('a' + (i + c) % 26);
            q[k++] = '\'';
            q[k++] = ')';
        }
        q[k] = 0;
        rc = run(q);
    }
    free(q);
    return rc;
}

/* a table's COPY writes the lake's order whatever the planner would choose: the segments in the table's order, then
 * the rows not yet in one, each where its version was written (a changed row after the rest); a column list may leave
 * a NOT NULL column out (S10 refused it: FROM's rule); a transaction's own rows where its versions are */
static void t_copy_walk_order(void)
{
    imdb_db *db = open_fresh();
    CHECK(db);
    CHECK(run("CREATE TABLE t (id INT64 PRIMARY KEY, v INT64 NOT NULL, w TEXT)") == 0);
    CHECK(run("INSERT INTO t VALUES (5, 50, 'e'), (1, 10, 'a'), (6, 60, 'f'), (3, 30, 'c'), (2, 20, 'b'), (4, 40, 'd')") == 0);
    CHECK(run("UPDATE t SET v = 21 WHERE id = 2") == 0);
    EXPECT(copy_out("COPY t TO STDOUT"), "5,50,e\n1,10,a\n6,60,f\n3,30,c\n4,40,d\n2,21,b\n");
    CHECK(run("CHECKPOINT") == 0 && run("UPDATE t SET v = 41 WHERE id = 4") == 0);
    const char *want = "5,50,e\n1,10,a\n6,60,f\n3,30,c\n2,21,b\n4,41,d\n";
    EXPECT(copy_out("COPY t TO STDOUT"), want);
    EXPECT(copy_out("COPY t (w, id) TO STDOUT (HEADER)"), "w,id\ne,5\na,1\nf,6\nc,3\nb,2\nd,4\n");
    EXPECT(copy_in("COPY t (w) FROM STDIN", "z\n", 2, 0), "ERR column id needs a value: it is NOT NULL");
    static const char *const paths[] = {"SET access_path = store", "SET access_path = scan", "SET access_path = auto"};
    for (int i = 0; i < 3; i++) {
        CHECK(run(paths[i]) == 0);
        EXPECT(copy_out("COPY t TO STDOUT"), want);
    }
    CHECK(run("BEGIN") == 0 && run("INSERT INTO t VALUES (7, 70, 'g')") == 0 && run("UPDATE t SET v = 11 WHERE id = 1") == 0);
    EXPECT(copy_out("COPY t TO STDOUT"), "5,50,e\n6,60,f\n3,30,c\n2,21,b\n4,41,d\n7,70,g\n1,11,a\n");
    CHECK(run("ROLLBACK") == 0);
    EXPECT(copy_out("COPY t TO STDOUT"), want);
    done(db);
}

/* a table larger than the statement's memory is exported whole: the walk holds no row, so a 1 MiB ceiling never meets
 * it, where the same rows as a query's result are refused under it (key order here: written in key order) */
static void t_copy_walk_ceiling(void)
{
    imdb_db *db = open_fresh();
    CHECK(db);
    CHECK(run("CREATE TABLE big (id INT64 PRIMARY KEY, g INT64, s TEXT)") == 0);
    CHECK(fill("big", 1, 8000, 150) == 0 && run("CHECKPOINT") == 0 && fill("big", 8001, 12000, 150) == 0);
    char *keyed = strdup(copy_out("COPY (SELECT id, g, s FROM big ORDER BY id) TO STDOUT"));
    CHECK(keyed && strlen(keyed) > (1u << 20));
    CHECK(run("SET statement_memory = 1048576") == 0);
    EXPECT(copy_out("COPY big TO STDOUT"), keyed);
    const char *q = copy_out("COPY (SELECT id, g, s FROM big) TO STDOUT");
    if (strncmp(q, "ERR ", 4) || !strstr(q, "1048576")) fprintf(stderr, "    the query form under 1 MiB: %.200s\n", q);
    CHECK(!strncmp(q, "ERR ", 4) && strstr(q, "1048576") != NULL); /* the result's cap or the heap's ceiling: the 1 MiB */
    CHECK(run("SET statement_memory = 0") == 0);
    free(keyed);
    done(db);
}

/* a failure part way leaves what was written, a prefix of the table's text: the client's writer failing at its second
 * piece (the first 64 KiB written) and a cancel the writer makes (seen at the walk's next check); the session runs
 * the next statement */
static void t_copy_walk_fail(void)
{
    imdb_db *db = open_fresh();
    CHECK(db);
    CHECK(run("CREATE TABLE big (id INT64 PRIMARY KEY, g INT64, s TEXT)") == 0);
    CHECK(fill("big", 1, 12000, 150) == 0);
    char *all = strdup(copy_out("COPY big TO STDOUT"));
    CHECK(all);
    size_t len = strlen(all), cap = g_io.outcap;
    g_io.outcap = 100000; /* the second piece does not fit */
    EXPECT(copy_out("COPY big TO STDOUT"), "ERR COPY ... TO STDOUT: writing the data failed");
    CHECK(g_io.outlen == IMDB_COPY_BUF && !memcmp(g_io.out, all, IMDB_COPY_BUF));
    g_io.outcap = cap;
    g_io.cancel_on_write = true;
    const char *got = copy_out("COPY big TO STDOUT");
    g_io.cancel_on_write = false;
    CHECK(!strncmp(got, "ERR ", 4) && strstr(got, "cancel") != NULL);
    CHECK(g_io.outlen >= IMDB_COPY_BUF && g_io.outlen < len && !memcmp(g_io.out, all, g_io.outlen));
    EXPECT(copy_out("COPY big TO STDOUT"), all);
    free(all);
    done(db);
}

/* the walk lets each image go behind it while the cache is over its budget: the same bytes at a budget of every image,
 * of one and of none, holding at most the budget and the image in hand */
static void t_copy_walk_images(void)
{
    imdb_db *db = open_fresh();
    CHECK(db);
    CHECK(run("CREATE TABLE big (id INT64 PRIMARY KEY, g INT64, s TEXT)") == 0);
    for (int k = 0; k < 8; k++) CHECK(fill("big", k * 600 + 1, (k + 1) * 600, 120) == 0 && run("CHECKPOINT") == 0);
    CHECK(fill("big", 4801, 5000, 120) == 0);
    imdb_table *t = imdb_table_by_name(db, "big");
    CHECK(t && t->nseg >= 8);
    db->segcache.budget = UINT64_MAX;
    char *want = strdup(copy_out("COPY big TO STDOUT"));
    CHECK(want);
    uint64_t largest = 0; /* every image loaded and kept: the size of each known */
    for (uint32_t k = 0; k < t->nseg; k++)
        if (imdb_seg_image_bytes(t->seg[k]) > largest) largest = imdb_seg_image_bytes(t->seg[k]);
    CHECK(largest > 0);
    static const uint64_t times[] = {1, 0};
    for (int b = 0; b < 2; b++) {
        db->segcache.budget = times[b] * largest;
        CHECK(run("SELECT 1") == 0); /* an operation's end trims the cache to the new budget */
        uint64_t rel = db->segcache.released;
        db->segcache.peak = db->segcache.resident;
        EXPECT(copy_out("COPY big TO STDOUT"), want);
        if (db->segcache.peak > (times[b] + 1) * largest)
            fprintf(stderr, "    budget %llu: peak %llu, largest %llu, %u segments, released %llu\n",
                    (unsigned long long)db->segcache.budget, (unsigned long long)db->segcache.peak, (unsigned long long)largest,
                    t->nseg, (unsigned long long)(db->segcache.released - rel));
        CHECK(db->segcache.peak <= (times[b] + 1) * largest);
        CHECK(db->segcache.released > rel);
    }
    free(want);
    done(db);
}

/* a dump's bytes, as a writer of the dump gets them */
typedef struct outb {
    char *p;
    size_t n, cap;
    size_t limit; /* a writer that fails past this many bytes (0: none) */
} outb;

static int outb_write(void *arg, const char *b, size_t n)
{
    outb *o = arg;
    if (o->limit && o->n + n > o->limit) return -1;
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

/* a dump restored as imagedb sql -f restores it (main.c's runner, in small): each line a statement, a comment line
 * skipped, and a COPY's data the lines after it up to a \. line outside quotes */
static int restore_text(const char *s, size_t n)
{
    static char line[1 << 14];
    size_t at = 0;
    while (at < n) {
        size_t eol = at;
        while (eol < n && s[eol] != '\n') eol++;
        size_t ll = eol - at;
        if (ll >= sizeof line) return -1;
        memcpy(line, s + at, ll);
        line[ll] = 0;
        at = eol < n ? eol + 1 : n;
        if (!ll || !strncmp(line, "--", 2)) continue;
        if (strncmp(line, "COPY ", 5)) {
            if (run(line)) return -1;
            continue;
        }
        size_t k = at;
        bool bol = true, inq = false;
        for (; k < n; k++) {
            if (bol && !inq && s[k] == '\\' && k + 1 < n && s[k + 1] == '.' && (k + 2 == n || s[k + 2] == '\n')) break;
            if (s[k] == '"') inq = !inq;
            bol = s[k] == '\n';
        }
        if (k >= n || strncmp(copy_in(line, s + at, k - at, 0), "COPY ", 5)) return -1;
        at = k + 2 < n ? k + 3 : n;
    }
    return 0;
}

static const char *const g_dump_tables[] = {"a", "big", "people", "z"};

/* each table's rows in key order */
static char *keyed_rows(void)
{
    outb o = {0};
    for (size_t i = 0; i < sizeof g_dump_tables / sizeof *g_dump_tables; i++) {
        char q[160];
        snprintf(q, sizeof q, "COPY (SELECT * FROM %s ORDER BY %s) TO STDOUT", g_dump_tables[i], i == 3 ? "k" : "id");
        const char *got = copy_out(q);
        if (outb_write(&o, got, strlen(got))) return NULL;
    }
    return o.p;
}

/* a dump names its commit first and its totals last, and leaves the dropped table out; a replica's at the primary's
 * commit is the primary's, byte for byte; restored into an empty database of the other digest algorithm (each table
 * in batches of 1,000 rows) and dumped again it is the same text past its first line, each table's rows the same in key
 * order, VERIFY passing */
static void t_copy_dump(void)
{
    const char *base = test_tmpdir();
    char p[600], r[600], q[600], sf[600];
    snprintf(p, sizeof p, "%s/primary", base);
    snprintf(r, sizeof r, "%s/replica", base);
    snprintf(q, sizeof q, "%s/restored", base);
    snprintf(sf, sizeof sf, "%s/stream", base);
    OK(imdb_init(p, false, NULL, E));
    OK(imdb_init(r, true, p, E));
    memset(&g_io, 0, sizeof g_io);
    g_io.outcap = 8u << 20;
    g_io.out = malloc(g_io.outcap + 1);
    CHECK(g_io.out);
    imdb_db *db = open_at(p);
    CHECK(db);
    static const char *const setup[] = {
        "CREATE TABLE people (id INT64 PRIMARY KEY, who INT64 SUBJECT, name TEXT NOT NULL, bal DECIMAL(12,2), f FLOAT64, "
        "ok BOOL, at TIMESTAMP) RETENTION 7 DAYS",
        "CREATE TABLE a (id INT64 PRIMARY KEY, s TEXT) RETENTION FOREVER",
        "CREATE TABLE z (k INT64 PRIMARY KEY, v INT64 NOT NULL) RETENTION 90 MINUTES",
        "CREATE TABLE gone (id INT64 PRIMARY KEY)",
        "CREATE TABLE big (id INT64 PRIMARY KEY, g INT64, s TEXT)",
        "INSERT INTO people VALUES (2, 7, 'Ann \"A\", jr.', 12.50, -0.1, true, '2026-11-06 16:30:00'), (1, 8, 'line1\nline2', "
        "NULL, 1e300, NULL, NULL), (3, 7, '\\.', -0.01, 0, false, '1970-01-01 00:00:00')",
        "INSERT INTO a VALUES (1, ''), (2, NULL), (3, 'x,y')",
        "INSERT INTO z VALUES (5, 50), (6, 60)",
        "INSERT INTO gone VALUES (1)",
        "CREATE UNIQUE INDEX zv ON z (v)",
        "CREATE INDEX pn ON people (who, name)",
        "UPDATE people SET bal = 13.00 WHERE id = 2",
        "CHECKPOINT",
        "UPDATE a SET s = 'moved' WHERE id = 1",
        "INSERT INTO people VALUES (4, 8, 'late', 1.00, 2.5, true, '2026-11-06 17:00:00')",
        "ERASE SUBJECT 8", /* id 1 in a segment and id 4 in the memtable: stubs the walk skips */
        "DROP TABLE gone",
    };
    for (size_t i = 0; i < sizeof setup / sizeof *setup; i++) CHECK(run(setup[i]) == 0);
    CHECK(fill("big", 1, 2500, 40) == 0);
    char *keyed = keyed_rows();
    CHECK(keyed);
    outb d1 = {0}, d2 = {0}, d3 = {0};
    OK(imdb_dump(db, 1000, outb_write, &d1, E));
    char head[120], tail[120];
    snprintf(head, sizeof head, "-- imagedb dump of commit %llu (head ", (unsigned long long)db->seq);
    snprintf(tail, sizeof tail, "\\.\nCREATE UNIQUE INDEX zv ON z (v);\n-- the end of the dump: 4 tables, 0 views, %d rows\n", 3 + 2500 + 2 + 2);
    if (!d1.p || strncmp(d1.p, head, strlen(head)) || d1.n <= strlen(tail) || strcmp(d1.p + d1.n - strlen(tail), tail))
        fprintf(stderr, "    the dump: %.160s ... %s\n", d1.p ? d1.p : "(none)", d1.p && d1.n > 120 ? d1.p + d1.n - 120 : "");
    CHECK(d1.p && !strncmp(d1.p, head, strlen(head)) && d1.n > strlen(tail) && !strcmp(d1.p + d1.n - strlen(tail), tail));
    CHECK(!strstr(d1.p, "gone") && strstr(d1.p, "COPY big FROM STDIN (FORMAT csv, BATCH 1000);\n"));
    CHECK(!strstr(d1.p, "line1") && !strstr(d1.p, "late") && strstr(d1.p, "jr.")); /* the erased rows' texts gone */
    imdb_session_close(&g_s);
    OK(ship_to_file(p, 0, sf, E));
    imdb_db *rep = NULL;
    imdb_open_opts o = {.sync = 0};
    OK(imdb_open(r, &o, &rep, E));
    uint64_t applied = 0;
    OK(apply_file(rep, sf, &applied, E));
    CHECK(rep->seq == db->seq);
    OK(imdb_dump(rep, 1000, outb_write, &d2, E));
    CHECK(d2.n == d1.n && !memcmp(d1.p, d2.p, d1.n));
    imdb_close(rep);
    imdb_close(db);
    OK(imdb_init_primary(q, NULL, E));
    imdb_db *dst = open_at(q);
    CHECK(dst);
    CHECK(restore_text(d1.p, d1.n) == 0);
    OK(imdb_dump(dst, 1000, outb_write, &d3, E));
    const char *a1 = strchr(d1.p, '\n'), *a3 = d3.p ? strchr(d3.p, '\n') : NULL;
    CHECK(a1 && a3 && !strcmp(a1, a3));
    char *keyed2 = keyed_rows();
    CHECK(keyed2 && !strcmp(keyed, keyed2));
    CHECK(run("VERIFY") == 0);
    done(dst);
    free(keyed);
    free(keyed2);
    free(d1.p);
    free(d2.p);
    free(d3.p);
}

/* a retention RETENTION cannot spell (whole seconds; the API's may be finer) refuses the dump, which ends without its
 * totals; nothing is written for that table */
static void t_copy_dump_refused(void)
{
    imdb_db *db = open_fresh();
    CHECK(db);
    CHECK(run("CREATE TABLE a (id INT64 PRIMARY KEY)") == 0 && run("INSERT INTO a VALUES (1)") == 0);
    imdb_schema s;
    memset(&s, 0, sizeof s);
    snprintf(s.name, sizeof s.name, "b");
    s.ncols = 1;
    snprintf(s.cols[0].name, sizeof s.cols[0].name, "id");
    s.cols[0].type = IMDB_T_INT64;
    s.cols[0].flags = IMDB_COL_PK;
    s.npk = 1;
    s.subject = -1;
    OK(imdb_begin(db, E));
    OK(imdb_create_table_ex(db, &s, 1500000, E));
    OK(imdb_commit(db, E));
    outb d = {0};
    CHECK(imdb_dump(db, 0, outb_write, &d, E) == IMDB_ERR_UNSUPPORTED && strstr(g_e.msg, "whole seconds"));
    CHECK(d.p && strstr(d.p, "COPY a FROM STDIN (FORMAT csv, BATCH 10000);\n1\n\\.\n") && !strstr(d.p, "CREATE TABLE b") &&
          !strstr(d.p, "the end of the dump"));
    CHECK(imdb_dump(db, IMDB_MAX_OPS_PER_COMMIT + 1u, outb_write, &d, E) == IMDB_ERR_INVALID);
    /* a writer failing inside a table's COPY: the dump fails there, without its totals, and leaves nothing held (the
     * harness's heap check: its session's transaction rolled back, its table list freed) */
    CHECK(run("DROP TABLE b") == 0); /* the refusal's table goes: a dropped table is not dumped */
    CHECK(run("CREATE TABLE c (id INT64 PRIMARY KEY, g INT64, s TEXT)") == 0 && fill("c", 1, 3000, 60) == 0);
    outb w = {.limit = 100000};
    int wrc = imdb_dump(db, 0, outb_write, &w, E);
    CHECK(wrc == IMDB_ERR_IO && w.p && w.n <= w.limit && strstr(w.p, "COPY c FROM STDIN") && !strstr(w.p, "the end of the dump"));
    free(w.p);
    free(d.p);
    done(db);
}

/* F4: a key of several columns is dumped as the table's constraint after its columns, and restored (into the other
 * digest algorithm) to the same key, rows and dump; its rows in the key's order, NULLs kept */
static void t_copy_dump_ckey(void)
{
    const char *base = test_tmpdir();
    char p[600], q[600];
    snprintf(p, sizeof p, "%s/primary", base);
    snprintf(q, sizeof q, "%s/restored", base);
    OK(imdb_init(p, false, NULL, E));
    memset(&g_io, 0, sizeof g_io);
    g_io.outcap = 1u << 20;
    g_io.out = malloc(g_io.outcap + 1);
    CHECK(g_io.out);
    imdb_db *db = open_at(p);
    CHECK(db);
    if (!db || !g_io.out) return;
    CHECK(run("CREATE TABLE pair (v INT64, b TEXT, a INT64, PRIMARY KEY (a, b)) RETENTION FOREVER") == 0);
    CHECK(run("INSERT INTO pair VALUES (1, 'y', 2), (2, 'x', 2), (3, '', -1), (NULL, 'z', 0)") == 0);
    outb d1 = {0}, d2 = {0};
    OK(imdb_dump(db, 0, outb_write, &d1, E));
    CHECK(d1.p && strstr(d1.p, "CREATE TABLE pair (v INT64, b TEXT, a INT64, PRIMARY KEY (a, b)) RETENTION FOREVER;\n"));
    CHECK(d1.p && strstr(d1.p, " (FORMAT csv, BATCH 10000);\n1,y,2\n2,x,2\n3,\"\",-1\n,z,0\n\\.\n")); /* as the scan walks them, NULL empty */
    imdb_session_close(&g_s);
    imdb_close(db);
    OK(imdb_init_primary(q, NULL, E));
    imdb_db *dst = open_at(q);
    CHECK(dst);
    if (!dst) return;
    CHECK(restore_text(d1.p, d1.n) == 0);
    imdb_table *t = imdb_table_by_name(dst, "pair");
    CHECK(t && t->s.npk == 2 && t->s.key[0] == 2 && t->s.key[1] == 1);
    OK(imdb_dump(dst, 0, outb_write, &d2, E));
    const char *a1 = d1.p ? strchr(d1.p, '\n') : NULL, *a2 = d2.p ? strchr(d2.p, '\n') : NULL;
    CHECK(a1 && a2 && !strcmp(a1, a2)); /* past the first line (the commit), the same dump */
    CHECK(run("VERIFY") == 0);
    done(dst);
    free(d1.p);
    free(d2.p);
}

/* F2a: COPY FROM leaving columns out writes their DEFAULTs, a clock's the statement's value (BATCH's commits inside it
 * too: one statement, one value); the dump spells each DEFAULT in CREATE TABLE, and the restored table writes them */
static void t_copy_defaults(void)
{
    const char *base = test_tmpdir();
    char p[600], q[600];
    snprintf(p, sizeof p, "%s/primary", base);
    snprintf(q, sizeof q, "%s/restored", base);
    OK(imdb_init(p, false, NULL, E));
    memset(&g_io, 0, sizeof g_io);
    g_io.outcap = 1u << 20;
    g_io.out = malloc(g_io.outcap + 1);
    CHECK(g_io.out);
    imdb_db *db = open_at(p);
    CHECK(db);
    if (!db || !g_io.out) return;
    imdb_clock_freeze(1772953198ull * 1000000ull); /* 2026-03-08 06:59:58 UTC */
    CHECK(run("CREATE TABLE d (id INT64 PRIMARY KEY, s TEXT DEFAULT 'x,y', at TIMESTAMPTZ DEFAULT now(), "
              "n INT64 NOT NULL DEFAULT 3, cd DATE DEFAULT CURRENT_DATE) RETENTION FOREVER") == 0);
    EXPECT(copy_in("COPY d (id) FROM STDIN", "1\n2\n", 4, 1), "COPY 2");
    imdb_clock_offset(1000000);
    EXPECT(copy_in("COPY d (id, s) FROM STDIN (BATCH 1)", "3,a\n4,\n", 7, 3), "COPY 2"); /* each row its own commit */
    imdb_clock_offset(2000000);
    CHECK(run("INSERT INTO d (id, n) VALUES (5, 0)") == 0);
    const char *want = "id,s,at,n,cd\n1,\"x,y\",2026-03-08 06:59:58+00,3,2026-03-08\n"
                       "2,\"x,y\",2026-03-08 06:59:58+00,3,2026-03-08\n3,\"a\",2026-03-08 06:59:59+00,3,2026-03-08\n"
                       "4,,2026-03-08 06:59:59+00,3,2026-03-08\n5,\"x,y\",2026-03-08 07:00:00+00,0,2026-03-08\n";
    EXPECT(csv("SELECT * FROM d ORDER BY id"), want);
    outb d1 = {0}, d2 = {0};
    OK(imdb_dump(db, 0, outb_write, &d1, E));
    CHECK(d1.p && strstr(d1.p, "CREATE TABLE d (id INT64 PRIMARY KEY, s TEXT DEFAULT 'x,y', at TIMESTAMPTZ DEFAULT "
                               "CURRENT_TIMESTAMP, n INT64 NOT NULL DEFAULT 3, cd DATE DEFAULT CURRENT_DATE) RETENTION "
                               "FOREVER;\n"));
    imdb_session_close(&g_s);
    imdb_close(db);
    OK(imdb_init(q, false, NULL, E));
    imdb_db *dst = open_at(q);
    CHECK(dst);
    if (!dst) return;
    imdb_clock_offset(3000000);
    CHECK(restore_text(d1.p, d1.n) == 0); /* the rows whole: their values, not the clock's now */
    EXPECT(csv("SELECT * FROM d ORDER BY id"), want);
    OK(imdb_dump(dst, 0, outb_write, &d2, E));
    const char *a1 = d1.p ? strchr(d1.p, '\n') : NULL, *a2 = d2.p ? strchr(d2.p, '\n') : NULL;
    CHECK(a1 && a2 && !strcmp(a1, a2));
    EXPECT(copy_in("COPY d (id) FROM STDIN", "6\n", 2, 2), "COPY 1");
    EXPECT(csv("SELECT * FROM d WHERE id = 6"), "id,s,at,n,cd\n6,\"x,y\",2026-03-08 07:00:01+00,3,2026-03-08\n");
    CHECK(run("VERIFY") == 0);
    done(dst);
    free(d1.p);
    free(d2.p);
}

/* the format's fixtures (tests/fixtures: tables kept FOREVER, a dropped one kept a century), each opened read-only:
 * the primary's dump is its replica's at the same commit and names no dropped table; restored into an empty database,
 * it dumps again the same past its first line, VERIFY passing (the other digest algorithm until format 1 kept one) */
static void t_copy_dump_fixtures(void)
{
    static const char *const tgz[] = {"tests/fixtures/alg2-20261114b.tar.gz"};
    for (int f = 0; f < 1; f++) {
        char dir[600], cmd[1600], p[700], r[700], q[700];
        snprintf(dir, sizeof dir, "%s", test_tmpdir());
        snprintf(cmd, sizeof cmd, "tar -xzf '%s' -C '%s'", tgz[f], dir);
        CHECK(system(cmd) == 0);
        snprintf(p, sizeof p, "%s/primary", dir);
        snprintf(r, sizeof r, "%s/replica", dir);
        snprintf(q, sizeof q, "%s/restored", dir);
        imdb_open_opts o = {.sync = 0, .read_only = true};
        imdb_db *db = NULL, *rdb = NULL;
        OK(imdb_open(p, &o, &db, E));
        outb d1 = {0}, d2 = {0}, d3 = {0};
        OK(imdb_dump(db, 0, outb_write, &d1, E));
        uint32_t live = 0, made = 0;
        for (uint32_t i = 0; i < db->nt; i++) live += !db->t[i]->dropped_at;
        for (const char *at = d1.p; (at = strstr(at, "\nCREATE TABLE ")) != NULL; at++) made++;
        CHECK(live > 0 && live < db->nt && made == live); /* a dropped table there, and not in the dump */
        uint32_t vlive = 0, vmade = 0; /* P2 S7: the live views, and the dropped one left out */
        for (uint32_t i = 0; i < db->nviews; i++) vlive += !db->views[i].dropped_at;
        for (const char *at = d1.p; (at = strstr(at, "\nCREATE VIEW ")) != NULL; at++) vmade++;
        CHECK(vlive > 1 && vlive < db->nviews && vmade == vlive);
        imdb_close(db);
        OK(imdb_open(r, &o, &rdb, E));
        OK(imdb_dump(rdb, 0, outb_write, &d2, E));
        imdb_close(rdb);
        CHECK(d1.n == d2.n && !memcmp(d1.p, d2.p, d1.n));
        OK(imdb_init_primary(q, NULL, E));
        memset(&g_io, 0, sizeof g_io);
        imdb_db *dst = open_at(q);
        CHECK(dst);
        CHECK(restore_text(d1.p, d1.n) == 0);
        OK(imdb_dump(dst, 0, outb_write, &d3, E));
        CHECK(d3.p && !strcmp(strchr(d1.p, '\n'), strchr(d3.p, '\n')));
        CHECK(run("VERIFY") == 0);
        imdb_session_close(&g_s);
        imdb_close(dst);
        free(d1.p);
        free(d2.p);
        free(d3.p);
    }
}


/* P2: TIMESTAMPTZ through COPY: fields with an offset, a zone's name and none (the session's zone), read in pieces of
 * every size; COPY TO writes the session's zone, and those bytes read back anywhere are the same instants; the dump
 * writes UTC (+00) whatever the session's zone, and its restore holds the same rows */
static void t_copy_tz(void)
{
    imdb_db *db = open_fresh();
    CHECK(db);
    CHECK(run("CREATE TABLE z (id INT64 PRIMARY KEY, tz TIMESTAMPTZ NULL, w TIMESTAMP NULL)") == 0);
    CHECK(run("SET TIME ZONE 'Asia/Kolkata'") == 0);
    const char *data = "1,2026-01-01 10:00:00+05:30,2026-01-01 10:00:00\n2,2026-01-01 10:00:00,2026-01-01 10:00:00\n"
                       "3,2026-01-01 10:00:00 Europe/London,\n4,,\n5,2026-03-29 01:30:00 Europe/London,2026-03-29 01:30:00\n"
                       "6,\"2026-06-01 12:00:00.5-04\",\n";
    for (size_t piece = 1; piece <= strlen(data); piece += 1 + piece / 8) {
        CHECK(run("DELETE FROM z") == 0);
        EXPECT(copy_in("COPY z FROM STDIN", data, strlen(data), piece), "COPY 6");
    }
    const char *utc = "1,2026-01-01 04:30:00+00,2026-01-01 10:00:00\n2,2026-01-01 04:30:00+00,2026-01-01 10:00:00\n"
                      "3,2026-01-01 10:00:00+00,\n4,,\n5,2026-03-29 01:30:00+00,2026-03-29 01:30:00\n"
                      "6,2026-06-01 16:00:00.500000+00,\n";
    CHECK(run("SET TIME ZONE 'UTC'") == 0);
    EXPECT(copy_out("COPY (SELECT * FROM z ORDER BY id) TO STDOUT"), utc);
    CHECK(run("SET TIME ZONE 'America/St_Johns'") == 0);
    EXPECT(copy_out("COPY (SELECT id, tz FROM z WHERE id IN (1, 6) ORDER BY id) TO STDOUT"),
           "1,2026-01-01 01:00:00-03:30\n6,2026-06-01 13:30:00.500000-02:30\n");
    char *back = strdup(copy_out("COPY z TO STDOUT"));
    CHECK(back);
    CHECK(run("CREATE TABLE z2 (id INT64 PRIMARY KEY, tz TIMESTAMPTZ NULL, w TIMESTAMP NULL)") == 0);
    CHECK(run("SET TIME ZONE 'Pacific/Chatham'") == 0);
    EXPECT(copy_in("COPY z2 FROM STDIN", back, strlen(back), 7), "COPY 6");
    free(back);
    CHECK(run("SET TIME ZONE 'UTC'") == 0);
    EXPECT(copy_out("COPY (SELECT * FROM z2 ORDER BY id) TO STDOUT"), utc);
    /* the dump: its own read in UTC, whatever this session says */
    CHECK(run("SET TIME ZONE 'Asia/Tokyo'") == 0);
    outb d = {0};
    OK(imdb_dump(db, 1000, outb_write, &d, E));
    CHECK(d.p && strstr(d.p, "tz TIMESTAMPTZ") && strstr(d.p, "1,2026-01-01 04:30:00+00,2026-01-01 10:00:00\n") &&
          !strstr(d.p, "+09"));
    imdb_session_close(&g_s);
    imdb_close(db);
    char q[600];
    snprintf(q, sizeof q, "%s/restored", test_tmpdir());
    OK(imdb_init(q, false, NULL, E));
    db = open_at(q);
    CHECK(db);
    CHECK(run("SET TIME ZONE 'America/Los_Angeles'") == 0 && restore_text(d.p, d.n) == 0);
    CHECK(run("SET TIME ZONE 'UTC'") == 0);
    EXPECT(copy_out("COPY (SELECT * FROM z ORDER BY id) TO STDOUT"), utc);
    EXPECT(copy_out("COPY (SELECT * FROM z2 ORDER BY id) TO STDOUT"), utc);
    CHECK(run("VERIFY") == 0);
    free(d.p);
    done(db);
}

/* f2next task 6: COPY in PostgreSQL's text format (FORMAT text), both ways. Every type's round trip (the CSV edge rows
 * loaded, written as text, read back in pieces of every size: the same table); PostgreSQL 14's bytes for the escapes,
 * NULL and the empty string, both ways (f2next/copy/pg_text.out); NULL and DELIMITER; the line \. that ends the data; a
 * query's rows; BATCH; every refusal by line and field, no value in it, the table unchanged; the options' rules */
static const refusal g_text_refusals[] = {
    {"1\tSECRET\\q\n", "COPY line 1, field 2: an escape the text format does not define"},
    {"1\tSECRET\\xg\n", "COPY line 1, field 2: \\x without a hex digit"},
    {"1\tSECRET\\400\n", "COPY line 1, field 2: an octal escape past \\377"},
    {"1\tSECRET\\\n2\tb\n", "COPY line 1, field 2: a backslash before a line end"},
    {"1\tSECRET\\", "COPY line 1, field 2: a backslash the data ends with"},
    {"\\", "COPY line 1, field 1: a backslash the data ends with"}, /* fuzz_csv's find: a record's first byte, the data's last */
    {"1\tSECRET\n\\", "COPY line 2, field 1: a backslash the data ends with"},
    {"1\tSE\\.CRET\n", "COPY line 1, field 2: \\. inside a line"},
    {"1\tSECRET\n\\.\n2\tb\n", "COPY line 3: data after the line \\. that ends it"},
    {"\\.SECRET\n", "COPY line 1: \\. then more on its line"},
    {"1\tSECRET\r2\tb\n", "COPY line 1, field 2: a CR not followed by LF"},
    {"1\tSECRET\n2\tb\r\n", "COPY line 2, field 2: line ends mixed"},
    {"1\tSECRET\tmore\n", "COPY line 1: 3 fields, the columns are 2"},
    {"1\tSECRET\\0\n", "COPY line 1, column s: TEXT that is not UTF-8, or holds a NUL"},
    {"1\tSECRET\\377\n", "COPY line 1, column s: TEXT that is not UTF-8, or holds a NUL"},
    {"\\N\tSECRET\n", "COPY line 1, column id: NULL (the NULL string) in a NOT NULL column"},
    {"x1\tSECRET\n", "COPY line 1, column id: invalid integer literal"},
    {"\xEF\xBB\xBF" "1\tSECRET\n", "COPY line 1, field 1: the data begins with a byte-order mark"},
};

static void t_copy_text(void)
{
    imdb_db *db = open_fresh();
    CHECK(db);
    if (!db) return;
    CHECK(run("CREATE TABLE t " SCHEMA) == 0 && run("CREATE TABLE t2 " SCHEMA) == 0);
    /* every type: the edge rows (NULLs, '', a newline and a CR LF in TEXT, delimiters, quotes, \., UTF-8) as text */
    size_t n = edge_data(g_d1, sizeof g_d1, 1, true);
    EXPECT(copy_in("COPY t FROM STDIN (HEADER)", g_d1, n, 0), "COPY 8");
    snprintf(g_t1, sizeof g_t1, "%s", copy_out("COPY t TO STDOUT (HEADER)")); /* the CSV form to compare by */
    snprintf(g_d2, sizeof g_d2, "%s", copy_out("COPY t TO STDOUT (FORMAT text)"));
    CHECK(strstr(g_d2, "line one\\nline two\\r\\nline three") != NULL && strstr(g_d2, "\t\\N\t") != NULL);
    static const size_t pieces[] = {0, 1, 2, 3, 5, 7, 64, 4096};
    for (size_t k = 0; k < sizeof pieces / sizeof *pieces; k++) {
        CHECK(run("DELETE FROM t2") == 0);
        EXPECT(copy_in("COPY t2 FROM STDIN (FORMAT text)", g_d2, strlen(g_d2), pieces[k]), "COPY 8");
        EXPECT(copy_out("COPY t2 TO STDOUT (HEADER)"), g_t1);
        EXPECT(copy_out("COPY t2 TO STDOUT (FORMAT text)"), g_d2);
    }
    char a[1 << 16];
    snprintf(a, sizeof a, "%s", csv("SELECT * FROM t ORDER BY id"));
    EXPECT(csv("SELECT * FROM t2 ORDER BY id"), a);
    EXPECT(csv("SELECT COUNT(*) FROM t2 WHERE s IS NULL"), "count\n1\n");
    EXPECT(csv("SELECT COUNT(*) FROM t2 WHERE s = ''"), "count\n1\n");
    /* the other types: TIMESTAMPTZ, UUID, BYTEA (its text begins with a backslash, written \\x...), INTERVAL, an ENUM, a
     * wide DECIMAL, a TEXT of backslashes and a TEXT \N (written \\N: never NULL); a NULL of each */
    CHECK(run("CREATE TYPE mood AS ENUM ('sad', 'ok')") == 0);
    static const char oschema[] = "(id INT64 PRIMARY KEY, tz TIMESTAMPTZ NULL, u UUID NULL, b BYTEA NULL, iv INTERVAL NULL, m mood "
                                  "NULL, w DECIMAL(38,10) NULL, s TEXT NULL)";
    char oq[400];
    snprintf(oq, sizeof oq, "CREATE TABLE o %s", oschema);
    CHECK(run(oq) == 0);
    snprintf(oq, sizeof oq, "CREATE TABLE o2 %s", oschema);
    CHECK(run(oq) == 0);
    CHECK(run("INSERT INTO o VALUES (1, '2026-03-08 07:30:00+00', '00000000-0000-0000-0000-000000000000', '\\x', "
              "'1 year 2 mons 3 days 04:05:06.789', 'sad', 1234567890123456789012345678.0123456789, 'a\\b\\\\c'), "
              "(2, '9999-12-31 23:59:59.999999+00', 'ffffffff-ffff-ffff-ffff-ffffffffffff', '\\x00ff10', '-1 days', 'ok', "
              "-9999999999999999999999999999.9999999999, '\\N'), (3, NULL, NULL, NULL, NULL, NULL, NULL, NULL)") == 0);
    snprintf(g_d2, sizeof g_d2, "%s", copy_out("COPY o TO STDOUT (FORMAT text)"));
    CHECK(strstr(g_d2, "\t\\\\x00ff10\t") != NULL && strstr(g_d2, "\ta\\\\b\\\\\\\\c\n") != NULL && strstr(g_d2, "\t\\\\N\n") != NULL);
    char orows[4096];
    snprintf(orows, sizeof orows, "%s", csv("SELECT * FROM o ORDER BY id"));
    for (size_t k = 0; k < sizeof pieces / sizeof *pieces; k++) {
        CHECK(run("DELETE FROM o2") == 0);
        EXPECT(copy_in("COPY o2 FROM STDIN (FORMAT text)", g_d2, strlen(g_d2), pieces[k]), "COPY 3");
        EXPECT(copy_out("COPY o2 TO STDOUT (FORMAT text)"), g_d2);
        EXPECT(csv("SELECT * FROM o2 ORDER BY id"), orows);
    }
    EXPECT(csv("SELECT s IS NULL AS n, LENGTH(s) AS l FROM o2 WHERE id = 2"), "n,l\nfalse,2\n");
    /* a delimiter that is a hex digit: \x4A reads A as a digit (PostgreSQL 14: id 3, J, r) */
    CHECK(run("CREATE TABLE ca (id INT64 PRIMARY KEY, t TEXT NULL, u TEXT NULL)") == 0);
    EXPECT(copy_in("COPY ca FROM STDIN (FORMAT text, DELIMITER 'A')", "3A\\x4AAr\n", 9, 0), "COPY 1");
    EXPECT(csv("SELECT t, u FROM ca"), "t,u\n\"J\",\"r\"\n");
    /* PostgreSQL 14's bytes: the escapes written, NULL as \N, the empty string empty */
    CHECK(run("CREATE TABLE x (id INT64 PRIMARY KEY, s TEXT NULL)") == 0);
    static const char in[] = "1\tplain\n2\t\\N\n3\t\n4\ttab\\there\n5\tnl\\nback\\\\slash\n6\toct\\101\\x42\\x4z\n"
                             "7\tesc \\b\\f\\r\\v\n8\tdelim\\\tx\n";
    static const char out[] = "1\tplain\n2\t\\N\n3\t\n4\ttab\\there\n5\tnl\\nback\\\\slash\n6\toctAB\x04z\n"
                              "7\tesc \\b\\f\\r\\v\n8\tdelim\\tx\n";
    for (size_t k = 0; k < sizeof pieces / sizeof *pieces; k++) {
        CHECK(run("DELETE FROM x") == 0);
        EXPECT(copy_in("COPY x FROM STDIN (FORMAT text)", in, sizeof in - 1, pieces[k]), "COPY 8");
        EXPECT(copy_out("COPY x TO STDOUT (FORMAT text)"), out);
    }
    EXPECT(csv("SELECT id, LENGTH(s) AS n FROM x WHERE id IN (2, 3, 4, 5, 6, 7, 8) ORDER BY id"),
           "id,n\n2,\n3,0\n4,8\n5,13\n6,7\n7,8\n8,7\n");
    /* the end of the data: \. on its own line (LF or CR LF), or the stream's end; an empty stream */
    CHECK(run("DELETE FROM x") == 0);
    EXPECT(copy_in("COPY x FROM STDIN (FORMAT text)", "1\ta\n\\.\n", 7, 1), "COPY 1");
    EXPECT(copy_in("COPY x FROM STDIN (FORMAT text)", "2\tb\r\n\\.\r\n", 9, 2), "COPY 1");
    EXPECT(copy_in("COPY x FROM STDIN (FORMAT text)", "3\tc\n\\.", 6, 0), "COPY 1");
    EXPECT(copy_in("COPY x FROM STDIN (FORMAT text)", "\\.\n", 3, 0), "COPY 0");
    EXPECT(copy_in("COPY x FROM STDIN (FORMAT text)", "", 0, 0), "COPY 0");
    EXPECT(copy_in("COPY x FROM STDIN (FORMAT text)", "4\tlast", 6, 1), "COPY 1"); /* no line end */
    EXPECT(copy_in("COPY x FROM STDIN (FORMAT text)", "5\t", 2, 0), "COPY 1");     /* a delimiter, then the end: '' */
    EXPECT(csv("SELECT id, s FROM x ORDER BY id"), "id,s\n1,\"a\"\n2,\"b\"\n3,\"c\"\n4,\"last\"\n5,\"\"\n");
    /* NULL 'x' and DELIMITER '|', both ways; a value written as the NULL string refused, never lost */
    CHECK(run("DELETE FROM x") == 0);
    EXPECT(copy_in("COPY x FROM STDIN (FORMAT text, DELIMITER '|', NULL 'NULL')", "1|NULL\n2|a\\|b\n3|\n", 17, 1), "COPY 3");
    EXPECT(csv("SELECT id, s IS NULL AS n, s FROM x ORDER BY id"), "id,n,s\n1,true,\n2,false,\"a|b\"\n3,false,\"\"\n");
    EXPECT(copy_out("COPY x TO STDOUT (FORMAT text, DELIMITER '|', NULL 'NULL')"), "1|NULL\n2|a\\|b\n3|\n");
    EXPECT(copy_in("COPY x FROM STDIN (FORMAT text, NULL 'NULL')", "4\t\\N\n", 5, 0), "ERR an escape the text format does not define");
    EXPECT(copy_out("COPY x TO STDOUT (FORMAT text, NULL '')"), "ERR a value is written as the NULL string");
    CHECK(run("INSERT INTO x VALUES (9, 'NULL')") == 0);
    EXPECT(copy_out("COPY x TO STDOUT (FORMAT text, NULL 'NULL')"), "ERR a value is written as the NULL string");
    EXPECT(copy_out("COPY x TO STDOUT (FORMAT text)"), "1\t\\N\n2\ta|b\n3\t\n9\tNULL\n");
    CHECK(run("DELETE FROM x") == 0);
    EXPECT(copy_in("COPY x FROM STDIN (FORMAT text, NULL '')", "1\t\n2\t\\N\n", 8, 0), "ERR an escape the text format does not define");
    EXPECT(copy_in("COPY x FROM STDIN (FORMAT text, NULL '')", "1\t\n", 3, 0), "COPY 1");
    EXPECT(csv("SELECT COUNT(*) FROM x WHERE s IS NULL"), "count\n1\n");
    /* a query's rows; BATCH */
    EXPECT(copy_out("COPY (SELECT 1 AS a, 'x\ty' AS b, NULL AS c) TO STDOUT (FORMAT text)"), "1\tx\\ty\t\\N\n");
    CHECK(run("DELETE FROM x") == 0);
    EXPECT(copy_in("COPY x FROM STDIN (FORMAT text, BATCH 2)", "1\ta\n2\tb\n3\tc\n", 12, 1), "COPY 3");
    /* every refusal by line and field, never a value, the table as it was */
    CHECK(run("DELETE FROM x") == 0 && run("INSERT INTO x VALUES (100, 'kept')") == 0);
    CHECK(run("CREATE TABLE r (id INT64 PRIMARY KEY, s TEXT NULL)") == 0 && run("INSERT INTO r VALUES (100, 'kept')") == 0);
    char before[4096];
    snprintf(before, sizeof before, "%s", csv("SELECT * FROM r ORDER BY id"));
    for (size_t i = 0; i < sizeof g_text_refusals / sizeof g_text_refusals[0]; i++) {
        for (size_t piece = 0; piece <= 3; piece += 3) {
            const char *got = copy_in("COPY r FROM STDIN (FORMAT text)", g_text_refusals[i].data, strlen(g_text_refusals[i].data), piece);
            char want[300];
            snprintf(want, sizeof want, "ERR %s", g_text_refusals[i].msg);
            EXPECT(got, want);
            CHECK(strstr(got, "SECRET") == NULL);
            EXPECT(csv("SELECT * FROM r ORDER BY id"), before);
        }
    }
    char *big = malloc(70000);
    CHECK(big);
    if (big) {
        size_t m = (size_t)snprintf(big, 70000, "1\t");
        memset(big + m, 'y', IMDB_MAX_TEXT + 1);
        m += IMDB_MAX_TEXT + 1;
        EXPECT(copy_in("COPY r FROM STDIN (FORMAT text)", big, m, 0), "ERR COPY line 1, field 2: a field longer than 65535 bytes");
        free(big);
    }
    /* the options: PostgreSQL 14's rules for text (HEADER CSV's alone; the delimiter's bytes; NULL's), NULL text's alone */
    EXPECT(csv("COPY r FROM STDIN (FORMAT text, HEADER)"), "ERR HEADER is FORMAT csv's");
    EXPECT(csv("COPY r FROM STDIN (FORMAT text, DELIMITER '\\')"), "ERR not a backslash, a period, a lowercase letter, a digit");
    EXPECT(csv("COPY r FROM STDIN (DELIMITER 'a', FORMAT text)"), "ERR not a backslash, a period, a lowercase letter, a digit");
    EXPECT(csv("COPY r FROM STDIN (FORMAT text, DELIMITER '.')"), "ERR not a backslash, a period");
    EXPECT(csv("COPY r FROM STDIN (FORMAT text, DELIMITER '1')"), "ERR not a backslash, a period");
    EXPECT(csv("COPY r FROM STDIN (FORMAT text, DELIMITER '|', NULL 'a|b')"), "ERR COPY's NULL string holds no delimiter");
    EXPECT(csv("COPY r FROM STDIN (FORMAT text, NULL 'a\nb')"), "ERR COPY's NULL string holds no CR or LF");
    EXPECT(csv("COPY r FROM STDIN (NULL 'x')"), "ERR NULL is FORMAT text's");
    EXPECT(csv("COPY r FROM STDIN (FORMAT binary)"), "ERR expected CSV or TEXT after FORMAT");
    EXPECT(csv("COPY r FROM STDIN (FORMAT text, FORMAT csv)"), "ERR a COPY option given twice");
    EXPECT(copy_in("COPY r FROM STDIN (FORMAT text, DELIMITER 'Z')", "7Zz\n", 4, 0), "COPY 1");
    EXPECT(copy_in("COPY r FROM STDIN (FORMAT text, DELIMITER '\"')", "8\"q\n", 4, 0), "COPY 1");
    EXPECT(copy_in("COPY r FROM STDIN (FORMAT csv)", "9,c\n", 4, 0), "COPY 1");
    CHECK(run("VERIFY") == 0);
    done(db);
}

/* integ (I1): the text format both ways on a format-2 keyless table (IMDB_FORMAT2_TESTS=1, as t_keyless makes one): rows
 * repeated whole and NULLs kept, written back in the order they came (a keyless row's default order its version's), read in
 * pieces into a second keyless table and written again the same, in memory, after a CHECKPOINT and after a full replay; a
 * query's rows; a refusal leaving the table as it was; a value written as the NULL string refused; VERIFY and the auditor */
/* integ I2 (the coordinator's 16:5x decision): a session whose bare COPY is text (copy_text_default: the PostgreSQL front
 * end's) reads and writes PostgreSQL's text format for a COPY naming no FORMAT, held to text's rules; FORMAT csv written
 * stays CSV; every other session's bare COPY stays CSV, so a dump written before the dump named its format (a bare COPY of
 * CSV lines: a NULL the empty field, '' quoted) restores to the same rows */
static void t_copy_session_text(void)
{
    imdb_db *db = open_fresh();
    CHECK(db);
    if (!db) return;
    CHECK(run("CREATE TABLE k (a INT64 PRIMARY KEY, s TEXT NULL)") == 0);
    static const char old[] = "1,\n2,\"\"\n3,x\n"; /* an old dump's lines: NULL, '', x */
    EXPECT(copy_in("COPY k FROM STDIN (BATCH 10000)", old, sizeof old - 1, 0), "COPY 3");
    EXPECT(csv("SELECT a, s IS NULL AS n, s FROM k ORDER BY a"), "a,n,s\n1,true,\n2,false,\"\"\n3,false,\"x\"\n");
    EXPECT(copy_out("COPY k TO STDOUT"), old);
    g_s.copy_text_default = true; /* the PostgreSQL front end's session */
    CHECK(run("DELETE FROM k") == 0);
    static const char txt[] = "1\t\\N\n2\t\n3\tx\n"; /* pgbench -i's form: tab-separated, \N a NULL */
    EXPECT(copy_in("COPY k FROM STDIN", txt, sizeof txt - 1, 1), "COPY 3");
    EXPECT(csv("SELECT a, s IS NULL AS n, s FROM k ORDER BY a"), "a,n,s\n1,true,\n2,false,\"\"\n3,false,\"x\"\n");
    EXPECT(copy_out("COPY k TO STDOUT"), txt);
    EXPECT(copy_out("COPY (SELECT a, s FROM k WHERE a > 1) TO STDOUT"), "2\t\n3\tx\n");
    EXPECT(copy_out("COPY k TO STDOUT (DELIMITER '|')"), "1|\\N\n2|\n3|x\n");
    EXPECT(copy_out("COPY k TO STDOUT (FORMAT csv)"), old); /* written: CSV */
    CHECK(run("DELETE FROM k") == 0);
    EXPECT(copy_in("COPY k FROM STDIN (FORMAT csv)", old, sizeof old - 1, 0), "COPY 3");
    EXPECT(csv("SELECT a, s IS NULL AS n, s FROM k ORDER BY a"), "a,n,s\n1,true,\n2,false,\"\"\n3,false,\"x\"\n");
    EXPECT(copy_out("COPY k TO STDOUT (HEADER)"), "ERR COPY's HEADER is FORMAT csv's (PostgreSQL's rule)");
    EXPECT(copy_out("COPY k TO STDOUT (DELIMITER 'a')"), "ERR COPY's DELIMITER in FORMAT text is one ASCII byte, not a "
                                                       "backslash, a period, a lowercase letter, a digit, CR or LF");
    /* the difference kept narrow on purpose: the parser holds a bare COPY to CSV's rules, so a NULL string needs FORMAT text */
    EXPECT(copy_out("COPY k TO STDOUT (NULL 'x')"), "ERR COPY's NULL is FORMAT text's (CSV's NULL is the unquoted empty field)");
    EXPECT(copy_out("COPY k TO STDOUT (FORMAT text, NULL 'nil')"), "1\tnil\n2\t\n3\tx\n");
    g_s.copy_text_default = false; /* every other session: CSV again */
    EXPECT(copy_out("COPY k TO STDOUT"), old);
    done(db);
}

static void t_copy_text_keyless(void)
{
    imdb_db *db = open_fresh();
    CHECK(db);
    if (!db) return;
    char dir[600]; /* open_fresh's (test_tmpdir gives a new directory at each call) */
    snprintf(dir, sizeof dir, "%s", db->path);
    imdb_err e = {0};
    setenv("IMDB_FORMAT2_TESTS", "1", 1);
    int rc = imdb_upgrade(db, 2, &e);
    unsetenv("IMDB_FORMAT2_TESTS");
    CHECK(rc == 0);
    if (rc) {
        fprintf(stderr, "    upgrade: %s\n", e.msg);
        done(db);
        return;
    }
    CHECK(run("CREATE TABLE k (a INT64 NULL, s TEXT NULL, ts TIMESTAMP NULL)") == 0);
    CHECK(run("CREATE TABLE k2 (a INT64 NULL, s TEXT NULL, ts TIMESTAMP NULL)") == 0);
    static const char in[] = "1\tdup\t2026-01-01 00:00:00\n1\tdup\t2026-01-01 00:00:00\n\\N\t\\N\t\\N\n"
                             "2\ttab\\there\\\\x\\nnl\t\\N\n1\tdup\t2026-01-01 00:00:00\n3\t\t1999-12-31 23:59:59\n";
    static const size_t pieces[] = {0, 1, 2, 7};
    EXPECT(copy_in("COPY k FROM STDIN (FORMAT text)", in, sizeof in - 1, 1), "COPY 6");
    EXPECT(copy_out("COPY k TO STDOUT (FORMAT text)"), in);
    EXPECT(csv("SELECT COUNT(*) AS n, COUNT(a) AS na, COUNT(s) AS ns FROM k"), "n,na,ns\n6,5,5\n");
    EXPECT(csv("SELECT LENGTH(s) AS l FROM k WHERE a = 2"), "l\n13\n");
    for (size_t i = 0; i < sizeof pieces / sizeof *pieces; i++) {
        CHECK(run("DELETE FROM k2") == 0);
        snprintf(g_d2, sizeof g_d2, "%s", copy_out("COPY k TO STDOUT (FORMAT text)"));
        EXPECT(copy_in("COPY k2 FROM STDIN (FORMAT text)", g_d2, strlen(g_d2), pieces[i]), "COPY 6");
        EXPECT(copy_out("COPY k2 TO STDOUT (FORMAT text)"), in);
    }
    EXPECT(copy_out("COPY (SELECT a, s FROM k WHERE a = 1) TO STDOUT (FORMAT text)"), "1\tdup\n1\tdup\n1\tdup\n");
    EXPECT(copy_out("COPY k (s, a) TO STDOUT (FORMAT text, DELIMITER '|', NULL 'nil')"),
           "dup|1\ndup|1\nnil|nil\ntab\\there\\\\x\\nnl|2\ndup|1\n|3\n");
    EXPECT(copy_out("COPY k TO STDOUT (FORMAT text, NULL '')"), "ERR a value is written as the NULL string");
    EXPECT(copy_in("COPY k FROM STDIN (FORMAT text)", "4\tok\t\\N\n5\tbad\\q\t\\N\n", 19, 0),
           "ERR COPY line 2, field 2: an escape the text format does not define");
    EXPECT(csv("SELECT COUNT(*) AS n FROM k"), "n\n6\n");
    CHECK(run("CHECKPOINT") == 0);
    EXPECT(copy_out("COPY k TO STDOUT (FORMAT text)"), in);
    EXPECT(copy_in("COPY k FROM STDIN (FORMAT text, NULL 'x')", "1\tdup\tx\n", 8, 3), "COPY 1"); /* past the CHECKPOINT: the log's */
    char want[512];
    snprintf(want, sizeof want, "%s1\tdup\t\\N\n", in);
    EXPECT(copy_out("COPY k TO STDOUT (FORMAT text)"), want);
    CHECK(run("VERIFY") == 0);
    char dig[512];
    snprintf(dig, sizeof dig, "%s", csv("SHOW DIGEST"));
    imdb_session_close(&g_s);
    imdb_close(db);
    imdb_open_opts o = {.sync = 0, .full_replay = true}; /* the log alone: COPY's rows as the writer took them */
    db = NULL;
    CHECK(imdb_open(dir, &o, &db, &e) == 0);
    if (!db) {
        free(g_io.out);
        g_io.out = NULL;
        return;
    }
    imdb_session_init(&g_s, db);
    imdb_session_copy_io(&g_s, mem_read, mem_write, &g_io);
    CHECK(db->format == 2);
    EXPECT(copy_out("COPY k TO STDOUT (FORMAT text)"), want);
    EXPECT(csv("SHOW DIGEST"), dig);
    CHECK(run("VERIFY") == 0);
    done(db);
    const char *bin = getenv("IMDB_AUDIT_BIN");
    if (bin && *bin) {
        char cmd[1600];
        snprintf(cmd, sizeof cmd, "'%s' verify '%s' >/dev/null 2>&1", bin, dir);
        CHECK(system(cmd) == 0);
    }
}

const test_case copy_tests[] = {
    {"copy_text_keyless", t_copy_text_keyless}, /* integ (I1) */
    {"copy_session_text", t_copy_session_text}, /* integ (I2) */
    {"copy_text", t_copy_text},
    {"copy_round_trip", t_copy_round_trip},
    {"copy_refusals", t_copy_refusals},
    {"copy_batch", t_copy_batch},
    {"copy_txn", t_copy_txn},
    {"copy_replica", t_copy_replica},
    {"copy_query", t_copy_query},
    {"copy_cancel", t_copy_cancel},
    {"copy_forms", t_copy_forms},
    {"copy_walk_order", t_copy_walk_order},
    {"copy_walk_ceiling", t_copy_walk_ceiling},
    {"copy_walk_fail", t_copy_walk_fail},
    {"copy_walk_images", t_copy_walk_images},
    {"copy_dump", t_copy_dump},
    {"copy_dump_refused", t_copy_dump_refused},
    {"copy_dump_fixtures", t_copy_dump_fixtures},
    {"copy_dump_ckey", t_copy_dump_ckey},
    {"copy_defaults", t_copy_defaults}, /* F2a */
    {"copy_tz", t_copy_tz}, /* P2 */
};
const size_t copy_ntests = sizeof copy_tests / sizeof copy_tests[0];
