/* format 2, slice 5 (docs/format-2-step.md, "CHAR(n)"): CHAR(n), a stored type of format 2 (tag 14, n in the schema's
 * precision and scale bytes), each value padded with blanks to exactly n characters at every write and decode (another
 * length refused at the decode), compared, keyed and grouped without its trailing blanks (PostgreSQL 14's bpchar: its
 * answers recorded in f2char's CHARP.md and CHARN.md). In a format-1 copy a refusal by name. Each write path's stored
 * bytes, the codec's strictness, then the copies: a CHECKPOINT, a reopen, a full replay, VERIFY, the auditor and a
 * replica at the primary's digest. */
#include <stdlib.h>
#include <unistd.h>

#include "../../server/conv.h"
#include "../../server/pgfe.h"
#include "../../server/wire.h"
#include "../../src/backup.h"
#include "../../src/codec.h"
#include "../../src/db_internal.h"
#include "../../src/sql.h"
#include "thelp.h"

static imdb_session g_s;
static char g_out[1 << 18];

static struct {
    const char *in;
    size_t inlen, inpos;
} g_io;

static long mem_read(void *arg, char *buf, size_t cap)
{
    (void)arg;
    size_t n = g_io.inlen - g_io.inpos < cap ? g_io.inlen - g_io.inpos : cap;
    memcpy(buf, g_io.in + g_io.inpos, n);
    g_io.inpos += n;
    return (long)n;
}

static int mem_write(void *arg, const char *buf, size_t len)
{
    (void)arg, (void)buf, (void)len;
    return 0;
}

static const char *res_text(int rc, imdb_result *r)
{
    if (rc) {
        snprintf(g_out, sizeof g_out, "ERR %s", g_e.msg);
        return g_out;
    }
    imdb_buf b;
    imdb_buf_init(&b);
    if (r->has_rows) imdb_result_render(r, true, &b);
    else imdb_buf_put_str(&b, r->status);
    if (imdb_buf_check(&b, &g_e)) snprintf(g_out, sizeof g_out, "ERR render");
    else snprintf(g_out, sizeof g_out, "%.*s", (int)b.len, (const char *)b.p);
    imdb_buf_free(&b);
    imdb_result_free(r);
    return g_out;
}

static const char *csv(const char *sql)
{
    imdb_result r;
    imdb_err_clear(&g_e);
    int rc = imdb_exec_one(&g_s, sql, strlen(sql), NULL, 0, &r, &g_e);
    return res_text(rc, &r);
}

static const char *csvp(const char *sql, const imdb_value *p, uint32_t np)
{
    imdb_result r;
    imdb_err_clear(&g_e);
    int rc = imdb_exec_one(&g_s, sql, strlen(sql), p, np, &r, &g_e);
    return res_text(rc, &r);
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

static const char *copy_in(const char *stmt, const char *data)
{
    g_io.in = data;
    g_io.inlen = strlen(data);
    g_io.inpos = 0;
    return csv(stmt);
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

/* a refusal with its code and condition (0: any) and words */
#define REFUSED(sql, wcode, wcond, words)                                                                            \
    do {                                                                                                           \
        const char *got_ = csv(sql);                                                                               \
        if (strncmp(got_, "ERR ", 4) || !strstr(got_, (words)) || g_e.code != (wcode) || ((wcond) && g_e.cond != (wcond))) { \
            char m_[1600];                                                                                         \
            snprintf(m_, sizeof m_, "%s\n      want a refusal %d/%d holding: %s\n      got (%d/%d): %.600s", (sql), (wcode), \
                     (wcond), (words), g_e.code, g_e.cond, got_);                                                   \
            test_fail(__FILE__, __LINE__, m_);                                                                     \
        }                                                                                                          \
    } while (0)

static imdb_db *open_at(const char *dir, bool full_replay)
{
    imdb_open_opts o = {.sync = 0, .full_replay = full_replay};
    imdb_db *db = NULL;
    imdb_err e = {0};
    if (imdb_open(dir, &o, &db, &e)) {
        fprintf(stderr, "    open %s: %s\n", dir, e.msg);
        return NULL;
    }
    imdb_session_init(&g_s, db);
    imdb_session_copy_io(&g_s, mem_read, mem_write, NULL);
    return db;
}

static void done(imdb_db *db)
{
    imdb_session_close(&g_s);
    imdb_close(db);
}

static int audit_dir(const char *dir) /* 0: taken, or no auditor in this build */
{
    const char *bin = getenv("IMDB_AUDIT_BIN");
    if (!bin || !*bin) return 0;
    char cmd[1600];
    snprintf(cmd, sizeof cmd, "'%s' verify '%s' >/dev/null 2>&1", bin, dir);
    return system(cmd) == 0 ? 0 : 1;
}

/* a fresh copy of format 1 (f2 false) or format 2 (upgraded: the step's tests-only switch) */
static imdb_db *fresh_at(const char *dir, bool f2)
{
    imdb_err e = {0};
    if (imdb_init(dir, false, NULL, &e)) return NULL;
    imdb_db *db = open_at(dir, false);
    if (!db || !f2) return db;
    setenv("IMDB_FORMAT2_TESTS", "1", 1);
    int rc = imdb_upgrade(db, 2, &e);
    unsetenv("IMDB_FORMAT2_TESTS");
    if (rc) {
        fprintf(stderr, "    upgrade: %s\n", e.msg);
        done(db);
        return NULL;
    }
    return db;
}

static imdb_db *fresh(bool f2) { return fresh_at(test_tmpdir(), f2); }

/* ---- C1: the type and its bytes ---- */

/* the spellings and SHOW TABLES; n's bounds and bare BPCHAR refused; the schema's encoding: n in the precision and scale
 * bytes, read back into vlen; a format-1 container refuses the tag */
static void t_charn_types(void)
{
    imdb_db *db = fresh(true);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE TABLE c (id INT64 PRIMARY KEY, a CHAR(5), b CHARACTER(3), c CHAR(1), d BPCHAR(4), e CHARACTER, "
           "f character(300), v CHARACTER VARYING(7))"));
    EXPECT("SHOW TABLES", "table,columns,live_rows,versions,segments,history_from,dropped_at\n\"c\",\"id INT64 PK, a CHAR(5), "
                          "b CHAR(3), c CHAR(1), d CHAR(4), e CHAR(1), f CHAR(300), v VARCHAR(7)\",0,0,0,0,\n");
    REFUSED("CREATE TABLE z (id INT64 PRIMARY KEY, a CHAR(0))", IMDB_ERR_INVALID, 0, "CHAR(n) needs 1 <= n <= 65535");
    REFUSED("CREATE TABLE z (id INT64 PRIMARY KEY, a CHAR(65536))", IMDB_ERR_INVALID, 0, "CHAR(n) needs 1 <= n <= 65535");
    /* a bare CHAR or BPCHAR an ENUM type's name, as format 1 made it (charn_enum_names): none here */
    REFUSED("CREATE TABLE z (id INT64 PRIMARY KEY, a BPCHAR)", IMDB_ERR_NOTFOUND, 0, "no type bpchar");
    REFUSED("CREATE TABLE z (id INT64 PRIMARY KEY, a CHAR)", IMDB_ERR_NOTFOUND, 0, "no type char");
    REFUSED("ALTER TABLE c ALTER COLUMN a TYPE CHAR(6)", IMDB_ERR_UNSUPPORTED, 0, "SET TYPE to, from or within CHAR(n)");
    REFUSED("ALTER TABLE c ALTER COLUMN v TYPE CHAR(9)", IMDB_ERR_UNSUPPORTED, 0, "SET TYPE to, from or within CHAR(n)");
    REFUSED("ALTER TABLE c ALTER COLUMN a TYPE TEXT", IMDB_ERR_UNSUPPORTED, 0, "SET TYPE to, from or within CHAR(n)");
    imdb_table *t = imdb_table_by_name(db, "c");
    CHECK(t && t->s.cols[1].type == IMDB_T_CHAR && t->s.cols[1].vlen == 5 && t->s.cols[3].vlen == 1 && t->s.cols[6].vlen == 300 &&
          !t->s.cols[1].precision && !t->s.cols[1].scale && t->s.cols[7].type == IMDB_T_TEXT && t->s.cols[7].vlen == 7);
    if (t) {
        imdb_buf b;
        imdb_buf_init(&b);
        imdb_schema_encode(&t->s, &b);
        imdb_err e = {0};
        CHECK(imdb_buf_check(&b, &e) == 0);
        imdb_rd r;
        imdb_rd_init(&r, b.p, b.len);
        imdb_schema back;
        CHECK(imdb_schema_decode(&r, &back, 2, &e) == 0 && back.cols[1].type == IMDB_T_CHAR && back.cols[1].vlen == 5 &&
              back.cols[6].vlen == 300 && !back.cols[6].precision && !back.cols[6].scale);
        imdb_rd_init(&r, b.p, b.len); /* a format-1 container (a version-3 commit, a manifest 21) refuses the tag */
        CHECK(imdb_schema_decode(&r, &back, 1, &e) == IMDB_ERR_CORRUPT && strstr(e.msg, "CHAR(n) is a type of format 2"));
        CHECK(imdb_schema_check(&t->s, 1, &e) == IMDB_ERR_UNSUPPORTED);
        imdb_schema bad = t->s;
        bad.cols[1].vlen = 0; /* no length */
        CHECK(imdb_schema_check(&bad, 2, &e) != 0);
        imdb_buf_free(&b);
    }
    EXPECT("SELECT data_type, character_maximum_length FROM information_schema.columns WHERE table_name = 'c' AND "
           "column_name IN ('a', 'c', 'v') ORDER BY column_name",
           "data_type,character_maximum_length\n\"character\",5\n\"character\",1\n\"character varying\",7\n");
    done(db);
}

/* a format-1 copy refuses the type by name, 0A000 (IMDB_ERR_UNSUPPORTED): CREATE TABLE, ADD COLUMN, a CAST */
static void t_charn_format1(void)
{
    imdb_db *db = fresh(false);
    CHECK(db);
    if (!db) return;
    REFUSED("CREATE TABLE c (id INT64 PRIMARY KEY, a CHAR(5))", IMDB_ERR_UNSUPPORTED, 0, "CHAR(n) is a type of format 2");
    REFUSED("CREATE TABLE c (id INT64 PRIMARY KEY, a char)", IMDB_ERR_NOTFOUND, 0, "no type char"); /* main's answer: an ENUM's name */
    OK(run("CREATE TABLE t (id INT64 PRIMARY KEY)"));
    REFUSED("ALTER TABLE t ADD a CHARACTER(2)", IMDB_ERR_UNSUPPORTED, 0, "CHAR(n) is a type of format 2");
    REFUSED("SELECT CAST('ab' AS CHAR(3))", IMDB_ERR_UNSUPPORTED, 0, "CHAR(n) is a type of format 2");
    REFUSED("SELECT 'ab'::char(3)", IMDB_ERR_UNSUPPORTED, 0, "CHAR(n) is a type of format 2");
    EXPECT("SHOW TABLES", "table,columns,live_rows,versions,segments,history_from,dropped_at\n\"t\",\"id INT64 PK\",0,0,0,0,\n");
    done(db);
}

/* every write path pads to n (INSERT, UPDATE, INSERT ... SELECT, ON CONFLICT, a DEFAULT, an added column's DEFAULT, COPY,
 * an API parameter, EXECUTE): excess blanks cut, a longer value 22001 (the statement refused whole), RETURNING padded;
 * octet_length counts the stored bytes */
static void t_charn_writes(void)
{
    imdb_db *db = fresh(true);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE TABLE t (id INT64 PRIMARY KEY, a CHAR(5) NOT NULL DEFAULT 'd', s TEXT, n CHAR(3))"));
    EXPECT("INSERT INTO t VALUES (1, 'ab', 'abcde   ', NULL), (2, 'abcde   ', 'x', 'é') RETURNING a, octet_length(a) AS o, n",
           "a,o,n\n\"ab   \",5,\n\"abcde\",5,\"\xc3\xa9  \"\n");
    REFUSED("INSERT INTO t VALUES (3, 'abcdef', NULL, NULL)", IMDB_ERR_LIMIT, IMDB_COND_STRING_TRUNCATION,
            "value too long for type character(5)");
    REFUSED("INSERT INTO t VALUES (3, 'ab', NULL, NULL), (4, 'abcd  x', NULL, NULL)", IMDB_ERR_LIMIT,
            IMDB_COND_STRING_TRUNCATION, "character(5)");
    EXPECT("SELECT COUNT(*) AS c FROM t", "c\n2\n"); /* refused whole */
    EXPECT("INSERT INTO t (id) VALUES (4)", "INSERT 1");
    EXPECT("UPDATE t SET a = 'x' WHERE id = 1", "UPDATE 1");
    REFUSED("UPDATE t SET a = s || 'yyyyy' WHERE id = 2", IMDB_ERR_LIMIT, IMDB_COND_STRING_TRUNCATION, "character(5)");
    EXPECT("UPDATE t SET a = s, n = a WHERE id = 1", "UPDATE 1"); /* s 'abcde   ': blanks cut; a 'x    ' to CHAR(3): 'x  ' */
    EXPECT("INSERT INTO t (id, a) SELECT id + 10, s FROM t WHERE id = 1", "INSERT 1");
    EXPECT("INSERT INTO t (id, a) VALUES (2, 'q') ON CONFLICT (id) DO UPDATE SET a = EXCLUDED.a, n = 'zz ' RETURNING a, n",
           "a,n\n\"q    \",\"zz \"\n");
    EXPECT("INSERT INTO t (id, a) VALUES (5, 'abcdefgh') ON CONFLICT (id) DO NOTHING", "ERR character(5)");
    EXPECT("ALTER TABLE t ADD k CHAR(4) DEFAULT 'ab'", "ALTER TABLE t");
    REFUSED("ALTER TABLE t ADD k2 CHAR(2) DEFAULT 'abc'", IMDB_ERR_LIMIT, IMDB_COND_STRING_TRUNCATION, "character(2)");
    const char *got = copy_in("COPY t (id, a, n) FROM STDIN", "20,ab,\n21,abcde  ,c\n");
    CHECK(!strcmp(got, "COPY 2"));
    CHECK(strstr(copy_in("COPY t (id, a) FROM STDIN", "22,abc\n23,abcdef\n"), "character(5)") && g_e.cond == IMDB_COND_STRING_TRUNCATION);
    imdb_value p[2] = {{.type = IMDB_T_INT64, .i = 30}, {.type = IMDB_T_TEXT, .s = (const uint8_t *)"zz", .len = 2}};
    got = csvp("INSERT INTO t (id, a) VALUES ($1, $2) RETURNING a", p, 2);
    CHECK(!strcmp(got, "a\n\"zz   \"\n"));
    OK(run("PREPARE ins (INT64, TEXT) AS INSERT INTO t (id, a, n) VALUES ($1, $2, $2)"));
    EXPECT("EXECUTE ins (31, 'w')", "INSERT 1");
    EXPECT("SELECT id, a, octet_length(a) AS o, n, k FROM t ORDER BY id",
           "id,a,o,n,k\n1,\"abcde\",5,\"x  \",\"ab  \"\n2,\"q    \",5,\"zz \",\"ab  \"\n4,\"d    \",5,,\"ab  \"\n"
           "11,\"abcde\",5,,\"ab  \"\n20,\"ab   \",5,,\"ab  \"\n21,\"abcde\",5,\"c  \",\"ab  \"\n30,\"zz   \",5,,\"ab  \"\n"
           "31,\"w    \",5,\"w  \",\"ab  \"\n");
    done(db);
}

/* what this slice refuses by name: a FOREIGN KEY of a CHAR column, a CHECK or a generated column reading one (the
 * coordinator's decision, 11-30), a generated CHAR column, a SUBJECT of one */
static void t_charn_refusals(void)
{
    imdb_db *db = fresh(true);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE TABLE p (k CHAR(3) PRIMARY KEY, v INT64)"));
    OK(run("CREATE TABLE o (id INT64 PRIMARY KEY, t TEXT)"));
    REFUSED("CREATE TABLE ch (id INT64 PRIMARY KEY, pk CHAR(3) REFERENCES p (k))", IMDB_ERR_UNSUPPORTED, 0,
            "a FOREIGN KEY of a CHAR column");
    OK(run("CREATE TABLE ch (id INT64 PRIMARY KEY, pk CHAR(3))"));
    REFUSED("ALTER TABLE ch ADD CONSTRAINT f FOREIGN KEY (pk) REFERENCES p (k)", IMDB_ERR_UNSUPPORTED, 0,
            "a FOREIGN KEY of a CHAR column");
    REFUSED("CREATE TABLE ck (id INT64 PRIMARY KEY, c CHAR(3) CHECK (c <> 'x'))", IMDB_ERR_UNSUPPORTED, 0, "reads no CHAR(n) value");
    REFUSED("ALTER TABLE ch ADD CONSTRAINT c1 CHECK (pk <> 'x')", IMDB_ERR_UNSUPPORTED, 0, "reads no CHAR(n) value");
    REFUSED("CREATE TABLE g (id INT64 PRIMARY KEY, c CHAR(3), l INT64 GENERATED ALWAYS AS (length(c)) STORED)",
            IMDB_ERR_UNSUPPORTED, 0, "reads no CHAR(n) value");
    EXPECT("CREATE TABLE g (id INT64 PRIMARY KEY, t TEXT, c CHAR(3) GENERATED ALWAYS AS (t) STORED)", "ERR ");
    REFUSED("CREATE TABLE s (id INT64 PRIMARY KEY, c CHAR(3) SUBJECT)", IMDB_ERR_INVALID, 0, "SUBJECT column must be INT64 or TEXT");
    done(db);
}

/* the codec: the row codec takes a CHAR of exactly n characters alone (a padded one encodes; another length is refused at
 * the encode, at the decode CORRUPT); compared, hashed and keyed stripped of trailing blanks, never of a tab */
static void t_charn_codec(void)
{
    imdb_schema s;
    memset(&s, 0, sizeof s);
    snprintf(s.name, sizeof s.name, "t");
    s.ncols = 2;
    s.npk = 1;
    s.subject = -1;
    snprintf(s.cols[0].name, sizeof s.cols[0].name, "id");
    s.cols[0].type = IMDB_T_INT64;
    s.cols[0].flags = IMDB_COL_PK;
    snprintf(s.cols[1].name, sizeof s.cols[1].name, "c");
    s.cols[1].type = IMDB_T_CHAR;
    s.cols[1].vlen = 3;
    imdb_err e = {0};
    CHECK(imdb_schema_check(&s, 2, &e) == 0);
    imdb_value v[2] = {{.type = IMDB_T_INT64, .i = 1}, {.type = IMDB_T_CHAR, .s = (const uint8_t *)"ab ", .len = 3}};
    imdb_buf b;
    imdb_buf_init(&b);
    CHECK(imdb_row_encode(&s, v, &b, &e) == 0 && b.len == 8 + 4 + 3);
    imdb_value d[2];
    CHECK(imdb_row_decode(&s, b.p, b.len, d, &e) == 0 && d[1].type == IMDB_T_CHAR && d[1].len == 3 && !memcmp(d[1].s, "ab ", 3));
    v[1].len = 2; /* unpadded: never encoded */
    b.len = 0;
    CHECK(imdb_row_encode(&s, v, &b, &e) == IMDB_ERR_INVALID && strstr(e.msg, "not padded to 3 characters"));
    /* a stored value of 2 characters, and of 4: refused at the decode */
    uint8_t row[8 + 4 + 4];
    imdb_le64(row, 1);
    imdb_le32(row + 8, 2);
    memcpy(row + 12, "ab", 2);
    CHECK(imdb_row_decode(&s, row, 14, d, &e) == IMDB_ERR_CORRUPT && strstr(e.msg, "not padded"));
    imdb_le32(row + 8, 4);
    memcpy(row + 12, "abcd", 4);
    CHECK(imdb_row_decode(&s, row, 16, d, &e) == IMDB_ERR_CORRUPT);
    imdb_le32(row + 8, 3);
    memcpy(row + 12, "\xc3\xa9 ", 3); /* 'é ' is two characters, three bytes */
    CHECK(imdb_row_decode(&s, row, 15, d, &e) == IMDB_ERR_CORRUPT);
    memcpy(row + 12, "\xc3\xa9", 2), memcpy(row + 14, "  ", 2); /* 'é  ': three characters, four bytes */
    imdb_le32(row + 8, 4);
    CHECK(imdb_row_decode(&s, row, 16, d, &e) == 0);
    imdb_buf_free(&b);
    /* stripped: 'ab   ' (CHAR(5)) = 'ab ' (CHAR(3)), one hash; 'ab' before 'ab\t', where padded bytes put it after */
    imdb_value a5 = {.type = IMDB_T_CHAR, .s = (const uint8_t *)"ab   ", .len = 5};
    imdb_value a3 = {.type = IMDB_T_CHAR, .s = (const uint8_t *)"ab ", .len = 3};
    imdb_value t3 = {.type = IMDB_T_CHAR, .s = (const uint8_t *)"ab\t", .len = 3};
    CHECK(imdb_value_cmp(&a5, &a3) == 0 && imdb_value_hash(&a5, 7) == imdb_value_hash(&a3, 7));
    CHECK(imdb_value_cmp(&a3, &t3) < 0 && imdb_value_cmp(&t3, &a5) > 0);
    imdb_schema ks = s;
    ks.key[0] = 1;
    ks.cols[0].flags = 0;
    ks.cols[1].flags = IMDB_COL_PK;
    uint8_t k5[16], k3[16], kt[16];
    size_t n5 = imdb_key_len(&ks, &a5), n3 = imdb_key_len(&ks, &a3), nt = imdb_key_len(&ks, &t3);
    CHECK(n5 == 4 && n3 == 4 && nt == 5);
    imdb_key_write(&ks, &a5, k5);
    imdb_key_write(&ks, &a3, k3);
    imdb_key_write(&ks, &t3, kt);
    CHECK(!memcmp(k5, k3, 4) && memcmp(k3, kt, 4) < 0);
}

/* the copies: the lake (segments of the padded strings), a reopen from the snapshot, a full replay, VERIFY, the auditor
 * and a replica at the primary's digest; every answer the same */
static void t_charn_copies(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = fresh_at(dir, true);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE TABLE t (id INT64 PRIMARY KEY, a CHAR(5) NOT NULL, b CHAR(2), s TEXT)"));
    OK(run("CREATE TABLE k (c CHAR(4) PRIMARY KEY, v INT64)"));
    OK(run("CREATE INDEX tb ON t (b)"));
    char q[200];
    for (int i = 0; i < 60; i++) {
        snprintf(q, sizeof q, "INSERT INTO t VALUES (%d, 'r%d', %s, 's%d')", i, i % 7, i % 3 ? "'x'" : "NULL", i);
        OK(run(q));
        snprintf(q, sizeof q, "INSERT INTO k VALUES ('%d', %d)", i, i);
        OK(run(q));
    }
    OK(run("CHECKPOINT"));
    OK(run("UPDATE t SET a = 'upd' WHERE id % 5 = 0"));
    OK(run("DELETE FROM k WHERE v % 4 = 1"));
    OK(run("ALTER TABLE t ADD z CHAR(3) DEFAULT 'zz'"));
    OK(run("INSERT INTO t VALUES (100, 'last', 'yy', NULL, 'q')"));
    const char *qs[] = {"SELECT * FROM t ORDER BY id", "SELECT * FROM k ORDER BY c",
                        "SELECT a, COUNT(*) AS n FROM t GROUP BY a ORDER BY a", "SELECT v FROM k WHERE c = '18'",
                        "SELECT id FROM t WHERE b = 'x ' ORDER BY id", "SELECT id, octet_length(a) AS o FROM t WHERE a = 'r3' ORDER BY id"};
    enum { NQ = sizeof qs / sizeof *qs };
    char *want[NQ];
    for (int i = 0; i < NQ; i++) want[i] = strdup(csv(qs[i]));
    CHECK(!strcmp(want[3], "v\n18\n") && strstr(want[0], "100,\"last \",\"yy\",,\"q  \"") && strstr(want[0], "1,\"r1   \",\"x \",\"s1\",\"zz \""));
    OK(run("CHECKPOINT"));
    for (int i = 0; i < NQ; i++) EXPECT(qs[i], want[i]);
    CHECK(imdb_verify(db, &(imdb_verify_report){0}, &g_e) == 0);
    char dig[2048];
    snprintf(dig, sizeof dig, "%s", csv("SHOW DIGEST"));
    done(db);
    CHECK(audit_dir(dir) == 0);
    for (int full = 0; full < 2; full++) {
        db = open_at(dir, full);
        CHECK(db);
        if (!db) break;
        for (int i = 0; i < NQ; i++) EXPECT(qs[i], want[i]);
        CHECK(imdb_verify(db, &(imdb_verify_report){0}, &g_e) == 0);
        done(db);
    }
    char rp[700], sf[760];
    snprintf(rp, sizeof rp, "%s-replica", dir);
    snprintf(sf, sizeof sf, "%s-stream", dir);
    imdb_identity id;
    OK(imdb_identity_read(dir, &id, NULL, &g_e));
    OK(imdb_init_replica(rp, &id, &g_e));
    OK(ship_to_file(dir, 0, sf, &g_e));
    imdb_db *rep = NULL;
    imdb_open_opts ro = {.sync = 0};
    imdb_err e = {0};
    CHECK(imdb_open(rp, &ro, &rep, &e) == 0);
    if (rep) {
        uint64_t applied = 0;
        OK(apply_file(rep, sf, &applied, &g_e));
        imdb_session_init(&g_s, rep);
        for (int i = 0; i < NQ; i++) EXPECT(qs[i], want[i]);
        CHECK(!strcmp(csv("SHOW DIGEST"), dig));
        done(rep);
        CHECK(audit_dir(rp) == 0);
    }
    for (int i = 0; i < NQ; i++) free(want[i]);
}

/* ---- C2: its semantics against PostgreSQL 14's answers (CHARP.md: postgres:14, recorded 2026-11-30) ---- */

/* the probe's table c, in a twin of PostgreSQL's (x CHAR(5), y CHAR(3), v VARCHAR(5), t TEXT), and k, a CHAR key */
static int sem_rows(void)
{
    return run("CREATE TABLE c (id INT64 PRIMARY KEY, x CHAR(5), y CHAR(3), v VARCHAR(5), t TEXT)") ||
           run("CREATE INDEX cx ON c (x)") ||
           run("INSERT INTO c VALUES (1, 'ab', 'ab', 'ab', 'ab'), (2, 'ab   ', 'ab ', 'ab   ', 'ab   '), (3, '', '', '', ''), "
               "(4, ' a', ' a', ' a', ' a'), (5, NULL, NULL, NULL, NULL), (6, 'ab\t', 'ab\t', 'ab\t', 'ab\t'), (7, 'b', 'b', 'b', 'b')") ||
           run("CREATE TABLE k (c CHAR(5) PRIMARY KEY, n INT64)") || run("INSERT INTO k VALUES ('ab', 1), ('ab\t', 3)") ||
           run("CREATE TABLE u (id INT64 PRIMARY KEY, c CHAR(4))") || run("CREATE UNIQUE INDEX uc ON u (c)") ||
           run("INSERT INTO u VALUES (1, 'x')");
}

/* each query and PostgreSQL 14's answer in imagedb's CSV (a NULL empty, a string quoted) */
static const char *const kSem[][2] = {
    {"SELECT id, x, y FROM c ORDER BY id",
     "id,x,y\n1,\"ab   \",\"ab \"\n2,\"ab   \",\"ab \"\n3,\"     \",\"   \"\n4,\" a   \",\" a \"\n5,,\n6,\"ab\t  \",\"ab\t\"\n7,\"b    \",\"b  \"\n"},
    {"SELECT id FROM c WHERE x = 'ab' ORDER BY id", "id\n1\n2\n"},
    {"SELECT id FROM c WHERE x = 'ab  ' ORDER BY id", "id\n1\n2\n"},
    {"SELECT id FROM c WHERE 'ab  ' = x ORDER BY id", "id\n1\n2\n"},
    {"SELECT id FROM c WHERE x < 'ab ' ORDER BY id", "id\n3\n4\n"},
    {"SELECT id FROM c WHERE x > 'ab' ORDER BY id", "id\n6\n7\n"},
    {"SELECT id FROM c WHERE x BETWEEN 'ab' AND 'ab  ' ORDER BY id", "id\n1\n2\n"},
    {"SELECT id FROM c WHERE x = 'ab' OR id = 7 ORDER BY id", "id\n1\n2\n7\n"},
    {"SELECT id FROM c WHERE x = y ORDER BY id", "id\n1\n2\n3\n4\n6\n7\n"},
    {"SELECT id FROM c WHERE x = t ORDER BY id", "id\n1\n3\n4\n6\n7\n"},
    {"SELECT id FROM c WHERE t = x ORDER BY id", "id\n1\n3\n4\n6\n7\n"},
    {"SELECT id FROM c WHERE x IN ('ab', 'b  ') ORDER BY id", "id\n1\n2\n7\n"},
    {"SELECT id, x FROM c ORDER BY x, id",
     "id,x\n3,\"     \"\n4,\" a   \"\n1,\"ab   \"\n2,\"ab   \"\n6,\"ab\t  \"\n7,\"b    \"\n5,\n"},
    {"SELECT id FROM c ORDER BY x DESC NULLS LAST, id", "id\n7\n6\n1\n2\n4\n3\n5\n"},
    {"SELECT x, COUNT(*) AS n FROM c GROUP BY x ORDER BY x",
     "x,n\n\"     \",1\n\" a   \",1\n\"ab   \",2\n\"ab\t  \",1\n\"b    \",1\n,1\n"},
    {"SELECT COUNT(DISTINCT x) AS dx FROM c", "dx\n5\n"},
    {"SELECT DISTINCT x FROM c WHERE id < 3", "x\n\"ab   \"\n"},
    {"SELECT MIN(x) AS mn, MAX(x) AS mx, octet_length(MIN(x)) AS omn, MIN(y) AS mny FROM c", "mn,mx,omn,mny\n\"     \",\"b    \",5,\"   \"\n"},
    {"SELECT id FROM c WHERE x LIKE 'ab   ' ORDER BY id", "id\n1\n2\n"},
    {"SELECT id FROM c WHERE x LIKE 'ab' ORDER BY id", "id\n"},
    {"SELECT id FROM c WHERE x LIKE 'ab%' ORDER BY id", "id\n1\n2\n6\n"},
    {"SELECT id FROM c WHERE x LIKE 'ab_' OR x LIKE '%b' ORDER BY id", "id\n"},
    {"SELECT id FROM c WHERE x NOT LIKE 'a%' ORDER BY id", "id\n3\n4\n7\n"},
    {"SELECT id, x || 'z' AS c1, x || x AS c2, 'z' || x AS c3, x || y AS c4 FROM c WHERE id IN (1, 3, 4) ORDER BY id",
     "id,c1,c2,c3,c4\n1,\"abz\",\"abab\",\"zab\",\"abab\"\n3,\"z\",\"\",\"z\",\"\"\n4,\" az\",\" a a\",\"z a\",\" a a\"\n"},
    {"SELECT id, length(x) AS l, char_length(x) AS cl, octet_length(x) AS o, length(y) AS ly, octet_length(y) AS oy FROM c ORDER BY id",
     "id,l,cl,o,ly,oy\n1,2,2,5,2,3\n2,2,2,5,2,3\n3,0,0,5,0,3\n4,2,2,5,2,3\n5,,,,,\n6,3,3,5,3,3\n7,1,1,5,1,3\n"},
    {"SELECT id, upper(x) || '|' AS u, lower(x) || '|' AS lo, substr(x, 1, 4) || '|' AS s, trim(x) || '|' AS tr, "
     "replace(x, 'a', 'q') || '|' AS rp, POSITION('b' IN x) AS p FROM c WHERE id IN (1, 4) ORDER BY id",
     "id,u,lo,s,tr,rp,p\n1,\"AB|\",\"ab|\",\"ab|\",\"ab|\",\"qb|\",2\n4,\" A|\",\" a|\",\" a|\",\"a|\",\" q|\",0\n"},
    {"SELECT CAST('ab  ' AS CHAR(5)) AS a, octet_length(CAST('ab  ' AS CHAR(5))) AS oa, CAST('abcdefg' AS CHAR(3)) AS b, "
     "CAST(12 AS CHAR(4)) AS c, octet_length(CAST(12 AS CHAR(4))) AS oc, CAST(x AS TEXT) || '|' AS d, CAST(x AS VARCHAR(3)) || '|' AS f, "
     "octet_length(CAST(x AS TEXT)) AS od FROM c WHERE id = 1",
     "a,oa,b,c,oc,d,f,od\n\"ab   \",5,\"abc\",\"12  \",4,\"ab|\",\"ab|\",2\n"},
    {"SELECT CAST(CAST('12' AS CHAR(4)) AS INT64) + 1 AS i, CAST(CAST('ab' AS CHAR(4)) AS CHAR(2)) AS cc, "
     "CAST(CAST('a' AS CHAR(4)) AS CHAR(6)) AS cw, octet_length(CAST(CAST('a' AS CHAR(4)) AS CHAR(6))) AS ocw",
     "i,cc,cw,ocw\n13,\"ab\",\"a     \",6\n"},
    {"SELECT id, CASE WHEN id = 1 THEN x ELSE 'q' END AS cs, COALESCE(x, 'zz') AS co, octet_length(COALESCE(x, 'zz')) AS oco "
     "FROM c WHERE id IN (1, 5) ORDER BY id",
     "id,cs,co,oco\n1,\"ab   \",\"ab   \",5\n5,\"q\",\"zz\",2\n"},
    {"SELECT a.id AS i, b.id AS j FROM c a JOIN c b ON a.x = b.y ORDER BY a.id, b.id",
     "i,j\n1,1\n1,2\n2,1\n2,2\n3,3\n4,4\n6,6\n7,7\n"},
    {"SELECT a.id AS i, b.id AS j FROM c a JOIN c b ON a.x = b.t ORDER BY a.id, b.id", "i,j\n1,1\n2,1\n3,3\n4,4\n6,6\n7,7\n"},
    {"SELECT a.id AS i, b.id AS j FROM c a JOIN c b ON a.x = b.v ORDER BY a.id, b.id", /* a VARCHAR: bpchar, PostgreSQL's */
     "i,j\n1,1\n1,2\n2,1\n2,2\n3,3\n4,4\n6,6\n7,7\n"},
    {"SELECT id FROM c WHERE x = v ORDER BY id", "id\n1\n2\n3\n4\n6\n7\n"},
    {"SELECT x FROM c WHERE id = 1 UNION SELECT y FROM c WHERE id = 2", "x\n\"ab   \"\n"},
    {"SELECT x FROM c WHERE id = 1 UNION ALL SELECT y FROM c WHERE id = 2", "x\n\"ab   \"\n\"ab \"\n"},
    {"SELECT n FROM k WHERE c = 'ab   '", "n\n1\n"},
    {"SELECT n FROM k WHERE c = 'ab'", "n\n1\n"},
    {"SELECT n FROM k ORDER BY c", "n\n1\n3\n"},
    {"SELECT id FROM u WHERE c = 'x  '", "id\n1\n"},
    {"SELECT q.x FROM (SELECT x FROM c WHERE id < 3) q WHERE q.x = 'ab ' ORDER BY q.x", "x\n\"ab   \"\n\"ab   \"\n"},
    /* an untyped literal beside a CHAR is a CHAR; a TEXT (a cast) makes it a text comparison */
    {"SELECT id FROM c WHERE x = 'ab  '::text ORDER BY id", "id\n"},
    {"SELECT id FROM c WHERE x = CAST('ab  ' AS TEXT) ORDER BY id", "id\n"},
    {"SELECT id FROM c WHERE x = 'ab  ' OR id = 99 ORDER BY id", "id\n1\n2\n"},
    /* 'ab' and 'ab\t': stripped, 'ab' first (padded bytes would put it after), in every encoding of a value */
    {"SELECT DISTINCT x FROM c WHERE id IN (1, 6) ORDER BY x", "x\n\"ab   \"\n\"ab\t  \"\n"},
    {"SELECT id FROM c WHERE x IN (SELECT y FROM c WHERE id IN (2, 6)) ORDER BY id", "id\n1\n2\n6\n"},
    {"SELECT id, (SELECT COUNT(*) FROM c d WHERE d.y = c.x) AS n FROM c ORDER BY id", "id,n\n1,2\n2,2\n3,1\n4,1\n5,0\n6,1\n7,1\n"},
    {"SELECT id FROM c WHERE EXISTS (SELECT 1 FROM c d WHERE d.y = c.x AND d.id <> c.id) ORDER BY id", "id\n1\n2\n"},
    {"SELECT id FROM c ORDER BY y, id", "id\n3\n4\n1\n2\n6\n7\n5\n"},
    {"SELECT MAX(x) || '|' AS m FROM c WHERE id IN (1, 6)", "m\n\"ab\t|\"\n"},
    {"SELECT y, COUNT(*) AS n FROM c GROUP BY y ORDER BY y", "y,n\n\"   \",1\n\" a \",1\n\"ab \",2\n\"ab\t\",1\n\"b  \",1\n,1\n"},
    {"SELECT id, COUNT(*) OVER (PARTITION BY x) AS n FROM c ORDER BY id", "id,n\n1,2\n2,2\n3,1\n4,1\n5,1\n6,1\n7,1\n"},
    {"SELECT a.id AS i, b.id AS j FROM c a, c b WHERE a.x = b.y AND a.id < b.id ORDER BY a.id, b.id", "i,j\n1,2\n"},
    /* the catalogs: bpchar, n + 4 */
    {"SELECT attname, atttypid, atttypmod FROM pg_catalog.pg_attribute WHERE attrelid = 'c'::regclass AND attnum > 0 ORDER BY attnum",
     "attname,atttypid,atttypmod\n\"id\",20,-1\n\"x\",1042,9\n\"y\",1042,7\n\"v\",1043,9\n\"t\",25,-1\n"},
    {"SELECT oid, typname, typlen, typcategory FROM pg_catalog.pg_type WHERE oid = 1042", "oid,typname,typlen,typcategory\n1042,\"bpchar\",-1,\"S\"\n"},
    {"SELECT column_name, data_type, character_maximum_length FROM information_schema.columns WHERE table_name = 'c' "
     "ORDER BY ordinal_position",
     "column_name,data_type,character_maximum_length\n\"id\",\"bigint\",\n\"x\",\"character\",5\n\"y\",\"character\",3\n"
     "\"v\",\"character varying\",5\n\"t\",\"text\",\n"},
};

static void sem_all(const char *phase)
{
    static const char *const paths[] = {"auto", "scan", "store", "index"};
    char set[64];
    OK(run("SET cross_check = on"));
    for (size_t pi = 0; pi < sizeof paths / sizeof *paths; pi++) {
        snprintf(set, sizeof set, "SET access_path = %s", paths[pi]);
        OK(run(set));
        for (size_t i = 0; i < sizeof kSem / sizeof *kSem; i++) {
            const char *got = csv(kSem[i][0]);
            if (strcmp(got, kSem[i][1])) {
                char m[2400];
                snprintf(m, sizeof m, "%s, access_path %s: %s\n      want: %s\n      got:  %.700s", phase, paths[pi], kSem[i][0],
                         kSem[i][1], got);
                test_fail(__FILE__, __LINE__, m);
            }
        }
    }
    OK(run("SET access_path = auto"));
    OK(run("SET cross_check = off"));
}

/* every answer PostgreSQL's, under each access path cross-checked, in memory, after a CHECKPOINT (the lake's), after a
 * reopen and a full replay; the key's and the unique index's duplicates refused (23505) */
static void t_charn_semantics(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = fresh_at(dir, true);
    CHECK(db);
    if (!db) return;
    CHECK(sem_rows() == 0);
    REFUSED("INSERT INTO k VALUES ('ab ', 2)", IMDB_ERR_CONSTRAINT, IMDB_COND_UNIQUE_VIOLATION, "");
    REFUSED("INSERT INTO u VALUES (2, 'x  ')", IMDB_ERR_CONSTRAINT, IMDB_COND_UNIQUE_VIOLATION, "");
    sem_all("in memory");
    OK(run("CHECKPOINT"));
    sem_all("after a CHECKPOINT");
    done(db);
    for (int full = 0; full < 2; full++) {
        db = open_at(dir, full);
        CHECK(db);
        if (!db) return;
        sem_all(full ? "after a full replay" : "after a reopen");
        CHECK(imdb_verify(db, &(imdb_verify_report){0}, &g_e) == 0);
        done(db);
    }
    CHECK(audit_dir(dir) == 0);
}

/* an API parameter (a TEXT: the wire's one string type) beside a CHAR column is a CHAR, PostgreSQL's untyped $n: in the
 * key path, in a residual tree, in a write; PREPARE's declared TEXT likewise (PostgreSQL's p(text) would compare as text: a
 * difference, CHARP.md) */
static void t_charn_params(void)
{
    imdb_db *db = fresh(true);
    CHECK(db);
    if (!db) return;
    CHECK(sem_rows() == 0);
    imdb_value p[1] = {{.type = IMDB_T_TEXT, .s = (const uint8_t *)"ab  ", .len = 4}};
    const char *got = csvp("SELECT id FROM c WHERE x = $1 ORDER BY id", p, 1);
    CHECK(!strcmp(got, "id\n1\n2\n"));
    got = csvp("SELECT id FROM c WHERE x = $1 OR id = 99 ORDER BY id", p, 1);
    CHECK(!strcmp(got, "id\n1\n2\n"));
    got = csvp("SELECT n FROM k WHERE c = $1", p, 1);
    CHECK(!strcmp(got, "n\n1\n"));
    imdb_value p2[2] = {{.type = IMDB_T_TEXT, .s = (const uint8_t *)"q", .len = 1}, {.type = IMDB_T_INT64, .i = 9}};
    got = csvp("INSERT INTO k VALUES ($1, $2) RETURNING c, octet_length(c) AS o", p2, 2);
    CHECK(!strcmp(got, "c,o\n\"q    \",5\n"));
    imdb_value p3[1] = {{.type = IMDB_T_TEXT, .s = (const uint8_t *)"abcdef", .len = 6}};
    got = csvp("SELECT id FROM c WHERE x = $1", p3, 1); /* a comparison, never 22001 */
    CHECK(!strcmp(got, "id\n"));
    got = csvp("UPDATE c SET x = $1 WHERE id = 7", p3, 1);
    CHECK(!strncmp(got, "ERR ", 4) && strstr(got, "character(5)"));
    /* a parameter of type 14 (a CHAR value from the C API; the wire has none): into a CHAR column padded as a TEXT's string,
     * compared stripped beside a CHAR; beside or into a TEXT column its text without the padding (bpchar to text:
     * PostgreSQL's), so t = 'ab  '::bpchar finds row 1 alone (row 2's t keeps its blanks) */
    imdb_value pc[1] = {{.type = IMDB_T_CHAR, .s = (const uint8_t *)"ab  ", .len = 4}};
    got = csvp("SELECT id FROM c WHERE x = $1 ORDER BY id", pc, 1);
    CHECK(!strcmp(got, "id\n1\n2\n"));
    got = csvp("SELECT id FROM c WHERE x = $1 OR id = 99 ORDER BY id", pc, 1);
    CHECK(!strcmp(got, "id\n1\n2\n"));
    got = csvp("SELECT id FROM c WHERE t = $1 ORDER BY id", pc, 1);
    CHECK(!strcmp(got, "id\n1\n"));
    got = csvp("INSERT INTO k VALUES ($1, 10) RETURNING c, octet_length(c) AS o", pc, 1);
    CHECK(!strncmp(got, "ERR ", 4)); /* 'ab' is k's key already: refused (its padding no other key) */
    imdb_value pc2[1] = {{.type = IMDB_T_CHAR, .s = (const uint8_t *)"w  ", .len = 3}};
    got = csvp("INSERT INTO k VALUES ($1, 11) RETURNING c, octet_length(c) AS o", pc2, 1);
    CHECK(!strcmp(got, "c,o\n\"w    \",5\n"));
    got = csvp("UPDATE c SET t = $1, v = $1 WHERE id = 7 RETURNING t || '|' AS t, v || '|' AS v", pc2, 1);
    CHECK(!strcmp(got, "t,v\n\"w|\",\"w|\"\n"));
    /* an undeclared $1 = 'ab  ' against a stored 'ab': TRUE (PostgreSQL's untyped $n is bpchar); declared TEXT: FALSE (its
     * p(text) compares as text), in the key and predicate path and in a residual tree, by EXECUTE and the C API's
     * imdb_execute (CHARP.md) */
    OK(run("PREPARE pu AS SELECT id FROM c WHERE x = $1 ORDER BY id"));
    OK(run("PREPARE pt (TEXT) AS SELECT id FROM c WHERE x = $1 ORDER BY id"));
    OK(run("PREPARE pu2 AS SELECT id FROM c WHERE x = $1 OR id = 99 ORDER BY id"));
    OK(run("PREPARE pt2 (TEXT) AS SELECT id FROM c WHERE x = $1 OR id = 99 ORDER BY id"));
    EXPECT("EXECUTE pu ('ab  ')", "id\n1\n2\n");
    EXPECT("EXECUTE pt ('ab  ')", "id\n");
    EXPECT("EXECUTE pu2 ('ab  ')", "id\n1\n2\n");
    EXPECT("EXECUTE pt2 ('ab  ')", "id\n");
    EXPECT("EXECUTE pt ('ab')", "id\n1\n2\n"); /* text 'ab' = the CHAR's stripped 'ab' */
    OK(run("PREPARE pv (VARCHAR(10)) AS SELECT id FROM c WHERE x = $1 ORDER BY id")); /* p(varchar): a CHAR (PostgreSQL's) */
    OK(run("PREPARE pv2 (CHARACTER VARYING) AS SELECT id FROM c WHERE x = $1 OR id = 99 ORDER BY id"));
    /* the advisor's 16:5x: a declared TEXT $n beside a CHAR key, an indexed CHAR, BETWEEN, inside a nested SELECT and a UNION
     * arm, each its tree's residual (never the key, index or zone path); IN's list a CHAR whatever is declared; each in
     * memory, cross-checked and after a CHECKPOINT (PostgreSQL 14's answers: pg/c2g.out, c2i.out) */
    OK(run("CREATE INDEX cxi ON c (x)"));
    OK(run("PREPARE pk1 (TEXT) AS SELECT n FROM k WHERE c = $1"));
    OK(run("PREPARE pk2 AS SELECT n FROM k WHERE c = $1"));
    OK(run("PREPARE pb (TEXT, TEXT) AS SELECT id FROM c WHERE x BETWEEN $1 AND $2 ORDER BY id"));
    OK(run("PREPARE pbu AS SELECT id FROM c WHERE x BETWEEN $1 AND $2 ORDER BY id"));
    OK(run("PREPARE pn (TEXT) AS SELECT id FROM c WHERE id IN (SELECT id FROM c WHERE x = $1) ORDER BY id"));
    OK(run("PREPARE pun (TEXT) AS SELECT id FROM c WHERE x = $1 UNION SELECT 99 ORDER BY id"));
    OK(run("PREPARE pin (TEXT) AS SELECT id FROM c WHERE x IN ($1, 'zz') ORDER BY id"));
    for (int pass = 0; pass < 3; pass++) {
        if (pass == 1) OK(run("SET cross_check = on"));
        if (pass == 2) {
            OK(run("SET cross_check = off"));
            OK(run("CHECKPOINT"));
        }
        EXPECT("EXECUTE pk1 ('ab  ')", "n\n");
        EXPECT("EXECUTE pk1 ('ab')", "n\n1\n");
        EXPECT("EXECUTE pk2 ('ab  ')", "n\n1\n");
        EXPECT("EXECUTE pt ('ab  ')", "id\n"); /* x indexed now */
        EXPECT("EXECUTE pu ('ab  ')", "id\n1\n2\n");
        EXPECT("EXECUTE pb ('ab ', 'ab ')", "id\n");
        EXPECT("EXECUTE pb ('ab', 'ab')", "id\n1\n2\n");
        EXPECT("EXECUTE pbu ('ab ', 'ab ')", "id\n1\n2\n");
        EXPECT("EXECUTE pn ('ab  ')", "id\n");
        EXPECT("EXECUTE pun ('ab  ')", "id\n99\n");
        EXPECT("EXECUTE pin ('ab  ')", "id\n1\n2\n");
    }
    /* the coordinator's 17:2x (1): the refusal bind_pred makes for falls_back ("a CHAR compared with a parameter declared
     * TEXT") never answers: reversed, a join's WHERE and ON, UPDATE's and DELETE's WHERE, a describe (EXPLAIN is not
     * preparable: PREPARE takes a query, INSERT, UPDATE or DELETE) */
    OK(run("PREPARE pr (TEXT) AS SELECT id FROM c WHERE $1 = x ORDER BY id"));
    OK(run("PREPARE pj1 (TEXT) AS SELECT a.id FROM c AS a JOIN k ON a.x = k.c WHERE a.x = $1 ORDER BY a.id"));
    OK(run("PREPARE pj2 (TEXT) AS SELECT a.id FROM c AS a JOIN k ON a.x = k.c AND a.x = $1 ORDER BY a.id"));
    OK(run("PREPARE pu1 (TEXT) AS UPDATE c SET t = t WHERE x = $1 RETURNING id"));
    OK(run("PREPARE pd1 (TEXT) AS DELETE FROM c WHERE x = $1 RETURNING id"));
    for (int pass = 0; pass < 2; pass++) {
        if (pass == 1) OK(run("SET cross_check = on"));
        EXPECT("EXECUTE pr ('ab  ')", "id\n");
        EXPECT("EXECUTE pr ('ab')", "id\n1\n2\n");
        EXPECT("EXECUTE pj1 ('ab  ')", "id\n");
        EXPECT("EXECUTE pj1 ('ab')", "id\n1\n2\n");
        EXPECT("EXECUTE pj2 ('ab  ')", "id\n");
        EXPECT("EXECUTE pj2 ('ab')", "id\n1\n2\n");
        EXPECT("EXECUTE pu1 ('ab  ')", "id\n");
        EXPECT("EXECUTE pd1 ('ab  ')", "id\n");
    }
    OK(run("SET cross_check = off"));
    {
        const char *dn[5] = {"pt", "pk1", "pb", "pj1", "pu1"};
        for (int k = 0; k < 5; k++) {
            imdb_result dr;
            imdb_param_desc pd[IMDB_MAX_PARAMS];
            uint16_t npd = 0;
            imdb_err_clear(&g_e);
            int rc = imdb_describe(&g_s, dn[k], &dr, pd, &npd, &g_e);
            CHECK(rc == 0 && npd >= 1 && pd[0].type == IMDB_T_TEXT);
            if (rc) fprintf(stderr, "    describe %s: %s\n", dn[k], g_e.msg);
            else imdb_result_free(&dr);
        }
    }
    /* the coordinator's 17:2x (2): a VARCHAR column, a CAST to VARCHAR (with and without n, ::, CHARACTER VARYING) and a
     * VARCHAR-declared $n beside a CHAR, one rule (PostgreSQL 14's: pg/c2j.out, its EXPLAIN's ::bpchar); TEXT apart */
    EXPECT("SELECT id FROM c WHERE x = 'ab  '::varchar ORDER BY id", "id\n1\n2\n");
    EXPECT("SELECT id FROM c WHERE x = 'ab  '::varchar(10) ORDER BY id", "id\n1\n2\n");
    EXPECT("SELECT id FROM c WHERE x = CAST('ab  ' AS VARCHAR(10)) ORDER BY id", "id\n1\n2\n");
    EXPECT("SELECT id FROM c WHERE x = CAST('ab  ' AS CHARACTER VARYING) ORDER BY id", "id\n1\n2\n");
    EXPECT("SELECT id FROM c WHERE CAST('ab  ' AS VARCHAR) = x ORDER BY id", "id\n1\n2\n");
    EXPECT("SELECT id FROM c WHERE x = 'ab  '::text ORDER BY id", "id\n");
    EXPECT("SELECT id FROM c WHERE x = CAST('ab  ' AS TEXT) ORDER BY id", "id\n");
    EXPECT("SELECT id FROM c WHERE x = v ORDER BY id", "id\n1\n2\n3\n4\n6\n"); /* row 7: v 'w' since the UPDATE above, x 'b' */
    EXPECT("SELECT id FROM c WHERE id = 2 AND x = v AND v = 'ab   ' AND x = 'ab'", "id\n2\n"); /* v's blanks stripped beside x */
    /* the v3 front end's declared OIDs (srv.c pg_parse: pgfe_oid_type, then imdb_prepare_ex): varchar and bpchar a
     * VARCHAR's mark (width 1 on a TEXT: beside a CHAR a CHAR), text a TEXT */
    {
        uint8_t bt = 0, bw = 0;
        pgfe_oid_type(1043, &bt, &bw);
        CHECK(bt == IMDB_T_TEXT && bw == 1);
        pgfe_oid_type(1042, &bt, &bw);
        CHECK(bt == IMDB_T_TEXT && bw == 1);
        pgfe_oid_type(25, &bt, &bw);
        CHECK(bt == IMDB_T_TEXT && bw == 0);
        const char *q3 = "SELECT id FROM c WHERE x = $1 ORDER BY id";
        imdb_param_desc vd[1] = {{.type = IMDB_T_TEXT, .width = 1}};
        OK(imdb_prepare_ex(&g_s, "av", q3, strlen(q3), vd, 1, &g_e));
        EXPECT("EXECUTE av ('ab  ')", "id\n1\n2\n");
        imdb_param_desc bd[2] = {{.type = IMDB_T_BOOL, .width = 1}, {.type = IMDB_T_TEXT, .width = 2}}; /* refused: a width elsewhere */
        imdb_err_clear(&g_e);
        CHECK(imdb_prepare_ex(&g_s, "ab1", q3, strlen(q3), &bd[0], 1, &g_e) != 0);
        imdb_err_clear(&g_e);
        CHECK(imdb_prepare_ex(&g_s, "ab2", q3, strlen(q3), &bd[1], 1, &g_e) != 0);
        imdb_err_clear(&g_e);
    }
    EXPECT("EXECUTE pv ('ab  ')", "id\n1\n2\n");
    EXPECT("EXECUTE pv2 ('ab  ')", "id\n1\n2\n");
    {
        const char *q1 = "SELECT id FROM c WHERE x = $1 ORDER BY id", *q2 = "SELECT id FROM c WHERE x = $1 OR id = 99 ORDER BY id";
        imdb_param_desc td[1] = {{.type = IMDB_T_TEXT}};
        OK(imdb_prepare(&g_s, "au", q1, strlen(q1), &g_e));
        OK(imdb_prepare_ex(&g_s, "at", q1, strlen(q1), td, 1, &g_e));
        OK(imdb_prepare_ex(&g_s, "at2", q2, strlen(q2), td, 1, &g_e));
        const char *want[3] = {"id\n1\n2\n", "id\n", "id\n"};
        const char *nm[3] = {"au", "at", "at2"};
        for (int k = 0; k < 3; k++) {
            imdb_result rr;
            imdb_err_clear(&g_e);
            int rc = imdb_execute(&g_s, nm[k], p, 1, &rr, &g_e); /* p: TEXT 'ab  ' */
            got = res_text(rc, &rr);
            if (strcmp(got, want[k])) {
                char m[400];
                snprintf(m, sizeof m, "imdb_execute %s: want %s got %s", nm[k], want[k], got);
                test_fail(__FILE__, __LINE__, m);
            }
        }
    }
    imdb_value bad15[1] = {{.type = IMDB_T_LAST + 1, .s = (const uint8_t *)"w", .len = 1}};
    got = csvp("SELECT id FROM c WHERE x = $1", bad15, 1);
    CHECK(!strncmp(got, "ERR ", 4)); /* tag 15: no type */
    done(db);
}

/* views over CHAR columns: bound by the engine's binder and the auditor's alike (a CHAR column of the view, a CAST to
 * CHAR(n), MIN, ||), read live, after a reopen (the re-bind at the snapshot open) and a full replay, VERIFY, the auditor; a
 * view's CHAR column keeps the n all its sources agree on (op 20; PostgreSQL's typmod rule: CHARP.md), else none; a CASE
 * or COALESCE of a CHAR and a VARCHAR column refused by both binders (a VARCHAR is a TEXT to each) */
static void t_charn_views(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = fresh_at(dir, true);
    CHECK(db);
    if (!db) return;
    CHECK(sem_rows() == 0);
    OK(run("CREATE VIEW vw AS SELECT id, x, y, x || '|' AS xs FROM c"));
    OK(run("CREATE VIEW vc AS SELECT id, CAST(t AS CHAR(3)) AS c3, length(x) AS lx FROM c WHERE x = 'ab  '"));
    OK(run("CREATE VIEW vm AS SELECT MIN(x) AS mn, COUNT(*) AS n FROM c GROUP BY y"));
    OK(run("CREATE VIEW vv AS SELECT id FROM c WHERE x = v")); /* a VARCHAR beside a CHAR in a comparison: both binders */
    REFUSED("SELECT COALESCE(x, v) AS q FROM c", IMDB_ERR_INVALID, 0, "COALESCE of CHAR and TEXT");
    REFUSED("CREATE VIEW vq AS SELECT CASE WHEN id = 1 THEN x ELSE v END AS q FROM c", IMDB_ERR_INVALID, 0, "a CASE of CHAR and TEXT");
    /* a view's CHAR column's n (op 20, the coordinator's rule: PostgreSQL's typmod): the n every source agrees on, else none */
    OK(run("CREATE VIEW vn1 AS SELECT x, y FROM c"));
    OK(run("CREATE VIEW vn2 AS SELECT CASE WHEN id = 1 THEN y ELSE y END AS q FROM c"));
    OK(run("CREATE VIEW vn3 AS SELECT CASE WHEN id = 1 THEN x ELSE y END AS q FROM c"));
    OK(run("CREATE VIEW vn4 AS SELECT x AS q FROM c UNION SELECT y FROM c"));
    OK(run("CREATE VIEW vn5 AS SELECT CAST(t AS CHAR(7)) AS q FROM c"));
    OK(run("CREATE VIEW vn6 AS SELECT MIN(x) AS q FROM c"));
    OK(run("CREATE VIEW vn7 AS SELECT COALESCE(y, y) AS q FROM c"));
    OK(run("CREATE VIEW vn8 AS SELECT y AS q FROM c UNION ALL SELECT y FROM c"));
    OK(run("CREATE VIEW vn9 AS SELECT q FROM vn1 JOIN vn2 ON vn1.y = vn2.q")); /* a view over views: their n */
    /* PostgreSQL 14's (pg/c2d.out, c2e.out): a NULL or a string literal among the values, a window function: no n; NULLIF
     * the first's, a derived table's and a scalar subquery's column theirs, INTERSECT of one n, CAST(x AS CHAR) 1 */
    OK(run("CREATE VIEW vo1 AS SELECT CASE WHEN id = 1 THEN y ELSE NULL END AS q FROM c"));
    OK(run("CREATE VIEW vo2 AS SELECT COALESCE(y, 'q') AS q FROM c"));
    OK(run("CREATE VIEW vo3 AS SELECT COALESCE(y, NULL) AS q FROM c"));
    OK(run("CREATE VIEW vo5 AS SELECT CASE WHEN id = 1 THEN y ELSE 'q' END AS q FROM c"));
    OK(run("CREATE VIEW vo6 AS SELECT NULLIF(y, 'q') AS q FROM c"));
    OK(run("CREATE VIEW vo7 AS SELECT q FROM (SELECT y AS q FROM c) s"));
    OK(run("CREATE VIEW vp1 AS SELECT LAG(y) OVER (ORDER BY id) AS q FROM c"));
    OK(run("CREATE VIEW vp2 AS SELECT (SELECT y FROM c WHERE id = 1) AS q FROM c"));
    OK(run("CREATE VIEW vp3 AS SELECT MIN(y) OVER (ORDER BY id) AS q FROM c"));
    OK(run("CREATE VIEW vp4 AS SELECT FIRST_VALUE(y) OVER (ORDER BY id) AS q FROM c"));
    OK(run("CREATE VIEW vp5 AS SELECT y AS q FROM c INTERSECT SELECT y FROM c"));
    OK(run("CREATE VIEW vp7 AS SELECT CAST(x AS CHARACTER) AS q FROM c")); /* bare CHARACTER: CHAR(1) (a bare CHAR an ENUM's name) */
    /* the advisor's 16:5x: more shapes for the two binders (audit_dir below) against PostgreSQL 14's (pg/c2g.out) */
    OK(run("CREATE VIEW vs1 AS SELECT c.x, c.y FROM c")); /* (a view's SELECT * refused: an existing rule) */
    OK(run("CREATE VIEW vs2 AS SELECT a.x, b.y FROM c AS a JOIN c AS b ON a.id = b.id"));
    OK(run("CREATE VIEW vs3 AS SELECT x, y FROM vn1"));
    OK(run("CREATE VIEW vs4 AS SELECT y FROM c AS a JOIN c AS b USING (y)"));
    OK(run("CREATE VIEW vs5 AS WITH w AS (SELECT y FROM c) SELECT y FROM w"));
    OK(run("CREATE VIEW vs6 AS SELECT y FROM c GROUP BY y"));
    OK(run("CREATE VIEW vs7 AS SELECT CASE WHEN id = 1 THEN y WHEN id = 2 THEN x ELSE x END AS q FROM c"));
    OK(run("CREATE VIEW vs8 AS SELECT CASE WHEN id = 1 THEN 'q' ELSE y END AS q FROM c"));
    OK(run("CREATE VIEW vs9 AS SELECT COALESCE(NULL, y) AS q FROM c"));
    OK(run("CREATE VIEW vsa AS SELECT (SELECT COALESCE(a.y, a.y) FROM c AS b WHERE b.id = a.id) AS q FROM c AS a")); /* an outer
                                                                                    * CHAR (a bare outer item: a later step) */
    OK(run("CREATE VIEW vsb AS SELECT CASE WHEN id = 1 THEN x WHEN id = 2 THEN x ELSE x END AS q FROM c"));
    OK(run("CREATE VIEW vsc AS SELECT CAST(t AS CHAR(65535)) AS q FROM c")); /* a CAST's n past the text's length */
    const char *qs[][2] = {
        {"SELECT id, x, xs FROM vw WHERE x = 'ab' ORDER BY id", "id,x,xs\n1,\"ab   \",\"ab|\"\n2,\"ab   \",\"ab|\"\n"},
        {"SELECT id, c3, lx FROM vc ORDER BY id", "id,c3,lx\n1,\"ab \",2\n2,\"ab \",2\n"},
        {"SELECT id FROM vv ORDER BY id", "id\n1\n2\n3\n4\n6\n7\n"},
        {"SELECT table_name, column_name, character_maximum_length FROM information_schema.columns WHERE table_name IN "
         "('vn1', 'vn2', 'vn3', 'vn4', 'vn5', 'vn6', 'vn7', 'vn8', 'vn9') ORDER BY table_name, ordinal_position",
         "table_name,column_name,character_maximum_length\n\"vn1\",\"x\",5\n\"vn1\",\"y\",3\n\"vn2\",\"q\",3\n\"vn3\",\"q\",\n"
         "\"vn4\",\"q\",\n\"vn5\",\"q\",7\n\"vn6\",\"q\",\n\"vn7\",\"q\",3\n\"vn8\",\"q\",3\n\"vn9\",\"q\",3\n"},
        {"SELECT atttypmod FROM pg_catalog.pg_attribute WHERE attrelid = 'vn5'::regclass AND attnum = 1", "atttypmod\n11\n"},
        {"SELECT table_name, column_name, character_maximum_length FROM information_schema.columns WHERE table_name LIKE 'vs%' "
         "AND data_type = 'character' ORDER BY table_name, ordinal_position",
         "table_name,column_name,character_maximum_length\n\"vs1\",\"x\",5\n\"vs1\",\"y\",3\n\"vs2\",\"x\",5\n\"vs2\",\"y\",3\n"
         "\"vs3\",\"x\",5\n\"vs3\",\"y\",3\n\"vs4\",\"y\",3\n\"vs5\",\"y\",3\n\"vs6\",\"y\",3\n\"vs7\",\"q\",\n"
         "\"vs8\",\"q\",\n\"vs9\",\"q\",\n\"vsa\",\"q\",3\n\"vsb\",\"q\",5\n\"vsc\",\"q\",65535\n"},
        {"SELECT table_name, character_maximum_length FROM information_schema.columns WHERE table_name IN ('vo1', 'vo2', "
         "'vo3', 'vo5', 'vo6', 'vo7', 'vp1', 'vp2', 'vp3', 'vp4', 'vp5', 'vp7') ORDER BY table_name",
         "table_name,character_maximum_length\n\"vo1\",\n\"vo2\",\n\"vo3\",\n\"vo5\",\n\"vo6\",3\n\"vo7\",3\n\"vp1\",\n"
         "\"vp2\",3\n\"vp3\",\n\"vp4\",\n\"vp5\",3\n\"vp7\",1\n"},
        {"SELECT mn, n FROM vm ORDER BY mn", "mn,n\n\"     \",1\n\" a   \",1\n\"ab   \",2\n\"ab\t  \",1\n\"b    \",1\n,1\n"},
        {"SELECT column_name, data_type, character_maximum_length FROM information_schema.columns WHERE table_name = 'vw' "
         "ORDER BY ordinal_position",
         "column_name,data_type,character_maximum_length\n\"id\",\"bigint\",\n\"x\",\"character\",5\n\"y\",\"character\",3\n"
         "\"xs\",\"text\",\n"},
    };
    for (size_t i = 0; i < sizeof qs / sizeof *qs; i++) EXPECT(qs[i][0], qs[i][1]);
    OK(run("CHECKPOINT"));
    done(db);
    CHECK(audit_dir(dir) == 0);
    for (int full = 0; full < 2; full++) {
        db = open_at(dir, full);
        CHECK(db);
        if (!db) return;
        for (size_t i = 0; i < sizeof qs / sizeof *qs; i++) EXPECT(qs[i][0], qs[i][1]);
        CHECK(imdb_verify(db, &(imdb_verify_report){0}, &g_e) == 0);
        done(db);
    }
}

/* n's bounds (the column's 16 bits and TEXT's 65,535 bytes): CHAR(0), CHAR(65536) and CHAR(65537) refused by name, CHAR(65535)
 * taken; a CHAR(65535) of an ASCII character pads to 65,535 bytes, of a two-byte one to 65,536: refused by name, never cut */
static void t_charn_bounds(void)
{
    imdb_db *db = fresh(true);
    CHECK(db);
    if (!db) return;
    REFUSED("CREATE TABLE z (id INT64 PRIMARY KEY, a CHAR(0))", IMDB_ERR_INVALID, 0, "CHAR(n) needs 1 <= n <= 65535");
    REFUSED("CREATE TABLE z (id INT64 PRIMARY KEY, a CHAR(65536))", IMDB_ERR_INVALID, 0, "CHAR(n) needs 1 <= n <= 65535");
    REFUSED("CREATE TABLE z (id INT64 PRIMARY KEY, a CHAR(65537))", IMDB_ERR_INVALID, 0, "CHAR(n) needs 1 <= n <= 65535");
    REFUSED("SELECT CAST('a' AS CHAR(65536))", IMDB_ERR_INVALID, 0, "CHAR(n) needs 1 <= n <= 65535");
    OK(run("CREATE TABLE z (id INT64 PRIMARY KEY, a CHAR(65535))"));
    EXPECT("INSERT INTO z VALUES (1, 'a')", "INSERT 1");
    EXPECT("SELECT octet_length(a) AS o, length(a) AS l FROM z", "o,l\n65535,1\n");
    REFUSED("INSERT INTO z VALUES (2, '\xc3\xa9')", IMDB_ERR_LIMIT, 0, "longer than 65535 bytes once padded");
    REFUSED("UPDATE z SET a = '\xc3\xa9' WHERE id = 1", IMDB_ERR_LIMIT, 0, "longer than 65535 bytes once padded");
    EXPECT("SELECT octet_length(CAST('\xc3\xa9' AS CHAR(30000))) AS o", "o\n30001\n");
    REFUSED("SELECT CAST('\xc3\xa9' AS CHAR(65535))", IMDB_ERR_LIMIT, 0, "longer than 65535 bytes once padded");
    OK(run("CHECKPOINT"));
    EXPECT("SELECT octet_length(a) AS o FROM z", "o\n65535\n");
    done(db);
}

/* ---- C3 and C4: the lake and its readers, the surfaces ---- */

static int dump_write(void *arg, const char *b, size_t n)
{
    char *o = arg;
    size_t have = strlen(o);
    if (have + n + 1 > (1u << 16)) return -1;
    memcpy(o + have, b, n);
    o[have + n] = 0;
    return 0;
}

/* ERASE SUBJECT over CHAR cells (in a segment and in memory), a COMPACT, the Iceberg layer (string columns, the padded
 * initial-default), a reopen and a full replay at one digest, a replica of the redacted log, a backup restored, the dump
 * (char(n) and its padded rows), VERIFY and the auditor on each */
static void t_charn_lake(void)
{
    const char *dir = test_tmpdir();
    char p[700], q[700], sf[760], kf[760], bk[760], rs[760];
    snprintf(p, sizeof p, "%s/p", dir);
    snprintf(q, sizeof q, "%s/q", dir);
    snprintf(sf, sizeof sf, "%s/stream", dir);
    snprintf(kf, sizeof kf, "%s/key", dir);
    snprintf(bk, sizeof bk, "%s/full.bak", dir);
    snprintf(rs, sizeof rs, "%s/restored", dir);
    imdb_err e = {0};
    CHECK(imdb_init(p, false, NULL, &e) == 0);
    imdb_open_opts io = {.sync = 0, .iceberg = true};
    imdb_db *db = NULL;
    CHECK(imdb_open(p, &io, &db, &e) == 0);
    if (!db) return;
    imdb_session_init(&g_s, db);
    imdb_session_copy_io(&g_s, mem_read, mem_write, NULL);
    setenv("IMDB_FORMAT2_TESTS", "1", 1);
    int urc = imdb_upgrade(db, 2, &e);
    unsetenv("IMDB_FORMAT2_TESTS");
    CHECK(urc == 0);
    OK(run("CREATE TABLE s (id INT64 PRIMARY KEY, u INT64 SUBJECT, c CHAR(4), d CHAR(2) NOT NULL)"));
    OK(run("INSERT INTO s VALUES (1, 7, 'ab', 'x'), (2, 7, NULL, 'y'), (3, 8, 'ab\t', 'z'), (4, 9, 'q', 'w'), (5, 9, '', 'v')"));
    OK(run("CHECKPOINT"));
    OK(run("ALTER TABLE s ADD COLUMN j CHAR(3) DEFAULT 'k'"));
    OK(run("INSERT INTO s VALUES (6, 7, 'r', 's', 'jj'), (7, 8, 'cd', 'e', NULL)"));
    OK(run("ERASE SUBJECT 7")); /* rows 1 and 2 in the segment, 6 in memory */
    OK(run("CHECKPOINT"));
    OK(run("ERASE SUBJECT 8")); /* row 3 in the older segment, 7 in the newer */
    static const char *const want = "id,c,d,j,o\n4,\"q   \",\"w \",\"k  \",4\n5,\"    \",\"v \",\"k  \",4\n";
    const char *const qy = "SELECT id, c, d, j, octet_length(c) AS o FROM s ORDER BY id";
    EXPECT(qy, want);
    EXPECT("SELECT id FROM s WHERE c = 'q' AND j = 'k  '", "id\n4\n");
    OK(run("COMPACT s"));
    EXPECT(qy, want);
    char dig[2048];
    snprintf(dig, sizeof dig, "%s", csv("SHOW DIGEST"));
    imdb_verify_report vr;
    memset(&vr, 0, sizeof vr);
    CHECK(imdb_verify(db, &vr, &g_e) == 0 && vr.iceberg && !vr.iceberg_stale); /* the layer made again and compared */
    char out[1 << 16];
    out[0] = 0;
    OK(imdb_dump(db, 1000, dump_write, out, &g_e));
    CHECK(strstr(out, "c CHAR(4)") && strstr(out, "d CHAR(2)") && strstr(out, "j CHAR(3)") && strstr(out, "4,9,q   ,w ,k  ") &&
          strstr(out, "5,9,    ,v ,k  "));
    done(db);
    CHECK(audit_dir(p) == 0);
    for (int full = 0; full < 2; full++) {
        db = open_at(p, full);
        CHECK(db);
        if (!db) return;
        EXPECT(qy, want);
        CHECK(!strcmp(csv("SHOW DIGEST"), dig));
        done(db);
    }
    imdb_identity id;
    OK(imdb_identity_read(p, &id, NULL, &g_e));
    OK(imdb_init_replica(q, &id, &g_e));
    OK(ship_to_file(p, 0, sf, &g_e)); /* the redacted log: the erased rows stubs from their INSERTs */
    imdb_open_opts ro = {.sync = 0};
    imdb_db *rep = NULL;
    CHECK(imdb_open(q, &ro, &rep, &e) == 0);
    if (rep) {
        uint64_t applied = 0;
        OK(apply_file(rep, sf, &applied, &g_e));
        imdb_session_init(&g_s, rep);
        EXPECT(qy, want);
        CHECK(!strcmp(csv("SHOW DIGEST"), dig));
        done(rep);
    }
    CHECK(audit_dir(q) == 0);
    uint8_t kid[32], key[IMDB_BACKUP_KEY_LEN];
    OK(imdb_backup_key_create(kf, kid, &g_e));
    OK(imdb_backup_key_load(kf, key, &g_e));
    imdb_backup_info bi;
    OK(imdb_backup_full(p, bk, key, &bi, &g_e));
    const char *files[1] = {bk};
    OK(imdb_restore(rs, key, files, 1, &bi, &g_e));
    db = open_at(rs, false);
    CHECK(db);
    if (!db) return;
    EXPECT(qy, want);
    CHECK(!strcmp(csv("SHOW DIGEST"), dig));
    done(db);
    CHECK(audit_dir(rs) == 0);
}

static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

/* the server's COLUMNS (the coordinator's decision: a TEXT of VARCHAR length n, the padded value) and the v3 front end's
 * RowDescription made from it (varchar 1043, typmod n + 4: PostgreSQL's bpchar 1042 a known difference) and its rows */
static void t_charn_wire(void)
{
    imdb_db *db = fresh(true);
    CHECK(db);
    if (!db) return;
    CHECK(sem_rows() == 0);
    imdb_result r;
    imdb_err_clear(&g_e);
    const char *q = "SELECT id, x, y || '|' AS ys FROM c WHERE id IN (1, 4) ORDER BY id";
    OK(imdb_exec_one(&g_s, q, strlen(q), NULL, 0, &r, &g_e));
    imdbw_msg cols;
    imdb_err ce = {0};
    CHECK(imdbw_columns_of(&r, &cols, &ce) == 0);
    CHECK(cols.ncols == 3 && cols.cols[1].type == IMDBW_T_TEXT && cols.cols[1].precision == 5 && cols.cols[2].type == IMDBW_T_TEXT &&
          cols.cols[2].precision == 0);
    imdbw_value v;
    CHECK(imdbw_value_of(&r, 0, 1, &cols.cols[1], &v, &ce) == 0 && v.type == IMDBW_T_TEXT && v.len == 5 && !memcmp(v.s, "ab   ", 5));
    CHECK(imdbw_value_of(&r, 1, 1, &cols.cols[1], &v, &ce) == 0 && v.len == 5 && !memcmp(v.s, " a   ", 5));
    imdbw_buf b;
    imdbw_buf_init(&b);
    uint64_t next = 0;
    CHECK(imdbw_rows_of(&r, &cols, &next, 1 << 16, 0, &b, &ce) == 0 && next == 2 && !b.err); /* ROWS held to COLUMNS: n characters */
    imdbw_buf_reset(&b);
    pgfe_put_rowdesc(&b, &cols);
    /* 'T', length, field count, then each field: name NUL, table OID, attnum, type OID, size, typmod, format */
    const uint8_t *p = b.p + 7;
    uint32_t oid[3] = {0}, mod[3] = {0};
    for (int i = 0; i < 3 && !b.err && b.len > 7; i++) {
        while (*p) p++;
        p++;
        oid[i] = be32(p + 6);
        mod[i] = be32(p + 12);
        p += 18;
    }
    CHECK(b.len > 7 && b.p[0] == 'T' && oid[0] == 20 && oid[1] == 1043 && mod[1] == 9 && oid[2] == 25);
    imdbw_buf_free(&b);
    imdbw_msg_free(&cols);
    imdb_result_free(&r);
    done(db);
}

/* no zone map for a CHAR column (lake.c: a byte string's, seg_bytes; no Parquet statistics, p->stats): segments whose
 * padded and stripped orders differ ('ab' and 'ab\t' each a segment of its own), every predicate answered by the stripped
 * order, the key path and the scan alike (the matrix's tiny cache and eager eviction read them from the lake) */
static void t_charn_zones(void)
{
    imdb_db *db = fresh(true);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE TABLE z (c CHAR(3) PRIMARY KEY, n INT64)"));
    OK(run("INSERT INTO z VALUES ('ab', 1)"));
    OK(run("CHECKPOINT"));
    OK(run("INSERT INTO z VALUES ('ab\t', 2)"));
    OK(run("CHECKPOINT"));
    OK(run("INSERT INTO z VALUES ('a', 3)"));
    OK(run("CHECKPOINT"));
    imdb_table *t = imdb_table_by_name(db, "z");
    CHECK(t && t->nseg >= 3);
    for (uint32_t k = 0; t && k < t->nseg; k++) {
        imdb_segzone zt;
        const imdb_segzone *zz = imdb_seg_zone(t, t->seg[k], 0, &zt);
        CHECK(!zz->has); /* none kept: a CHAR's zone would be over its padded bytes */
    }
    static const char *const paths[] = {"auto", "scan", "store", "index"};
    char set[64];
    OK(run("SET cross_check = on"));
    for (size_t pi = 0; pi < sizeof paths / sizeof *paths; pi++) {
        snprintf(set, sizeof set, "SET access_path = %s", paths[pi]);
        OK(run(set));
        EXPECT("SELECT n FROM z WHERE c < 'ab\t' ORDER BY n", "n\n1\n3\n");
        EXPECT("SELECT n FROM z WHERE c > 'ab' ORDER BY n", "n\n2\n");
        EXPECT("SELECT n FROM z WHERE c = 'ab' ORDER BY n", "n\n1\n");
        EXPECT("SELECT n FROM z WHERE c = 'a  ' ORDER BY n", "n\n3\n");
        EXPECT("SELECT n FROM z WHERE c BETWEEN 'a' AND 'ab ' ORDER BY n", "n\n1\n3\n");
        EXPECT("SELECT n FROM z ORDER BY c", "n\n3\n1\n2\n");
    }
    done(db);
}

/* the writes the first pass left without a CHAR test (UPDATE ... FROM, SET DEFAULT), a composite key looked up by an
 * unpadded literal (imdb_key_write's strip decides it), a describe's $n types (a CHAR column's: 1042 to the front end),
 * the refusal's SQLSTATE (0A000), and a CHAR against a VARCHAR column: the VARCHAR read as a CHAR (PostgreSQL converts it
 * to bpchar, CHARP.md: x = v true on row 2), a TEXT column compared as text (x = t false there) */
static void t_charn_more(void)
{
    imdb_db *db = fresh(true);
    CHECK(db);
    if (!db) return;
    CHECK(sem_rows() == 0);
    EXPECT("SELECT id FROM c WHERE x = v ORDER BY id", "id\n1\n2\n3\n4\n6\n7\n"); /* the VARCHAR as a bpchar: PostgreSQL's */
    EXPECT("SELECT id FROM c WHERE v = x OR id = 99 ORDER BY id", "id\n1\n2\n3\n4\n6\n7\n");
    OK(run("CREATE TABLE src (id INT64 PRIMARY KEY, s TEXT)"));
    OK(run("INSERT INTO src VALUES (1, 'u'), (7, 'w   ')"));
    EXPECT("UPDATE c SET x = src.s FROM src WHERE c.id = src.id", "UPDATE 2");
    EXPECT("SELECT id, x, octet_length(x) AS o FROM c WHERE id IN (1, 7) ORDER BY id", "id,x,o\n1,\"u    \",5\n7,\"w    \",5\n");
    OK(run("ALTER TABLE c ALTER COLUMN y SET DEFAULT 'd'"));
    OK(run("INSERT INTO c (id) VALUES (8)"));
    EXPECT("SELECT y, octet_length(y) AS o FROM c WHERE id = 8", "y,o\n\"d  \",3\n");
    REFUSED("ALTER TABLE c ALTER COLUMN y SET DEFAULT 'dddd'", IMDB_ERR_LIMIT, IMDB_COND_STRING_TRUNCATION, "character(3)");
    OK(run("CREATE TABLE ck (c CHAR(4), n INT64, v INT64, PRIMARY KEY (c, n))"));
    OK(run("INSERT INTO ck VALUES ('ab', 1, 10), ('ab\t', 1, 20), ('a', 2, 30)"));
    REFUSED("INSERT INTO ck VALUES ('ab ', 1, 99)", IMDB_ERR_CONSTRAINT, IMDB_COND_UNIQUE_VIOLATION, "");
    EXPECT("SELECT v FROM ck WHERE c = 'ab' AND n = 1", "v\n10\n");
    EXPECT("SELECT v FROM ck WHERE c = 'ab  ' AND n = 1", "v\n10\n");
    EXPECT("SELECT v FROM ck ORDER BY c, n", "v\n30\n10\n20\n"); /* 'a', 'ab', 'ab\t' */
    EXPECT("INSERT INTO ck VALUES ('ab', 1, 0) ON CONFLICT (c, n) DO UPDATE SET v = ck.v + 1 RETURNING c, v", "c,v\n\"ab  \",11\n");
    OK(run("PREPARE dq AS SELECT id FROM c WHERE x = $1"));
    OK(run("PREPARE di AS INSERT INTO c (id, x, y) VALUES ($1, $2, $3)"));
    imdb_param_desc pd[IMDB_MAX_PARAMS];
    uint16_t np = 0;
    imdb_result d;
    CHECK(imdb_describe(&g_s, "dq", &d, pd, &np, &g_e) == 0 && np == 1 && pd[0].type == IMDB_T_CHAR);
    imdb_result_free(&d);
    CHECK(imdb_describe(&g_s, "di", &d, pd, &np, &g_e) == 0 && np == 3 && pd[1].type == IMDB_T_CHAR && pd[2].type == IMDB_T_CHAR);
    imdb_result_free(&d);
    CHECK(pgfe_param_oid(IMDB_T_CHAR, 0) == 1042);
    done(db);
    db = fresh(false); /* 0A000 by name in a format-1 copy */
    CHECK(db);
    if (!db) return;
    REFUSED("CREATE TABLE c1 (id INT64 PRIMARY KEY, a CHAR(5))", IMDB_ERR_UNSUPPORTED, 0, "CHAR(n) is a type of format 2");
    uint8_t ss[5];
    imdbw_sqlstate((uint32_t)-g_e.code, g_e.cond, ss);
    CHECK(!memcmp(ss, "0A000", 5));
    done(db);
}

/* the coordinator's post-handback item 2 (PostgreSQL 14's answers: pg/c2l.out): a set operation of a CHAR with a NULL arm or
 * a string literal's, refused (each arm a TEXT to the set operation: PostgreSQL resolves both to bpchar, a difference); an
 * outer (correlated) VARCHAR beside a CHAR compared as a bpchar, as the statement's own VARCHAR column is (one rule), a TEXT
 * as text; an outer CHAR beside an inner VARCHAR likewise */
static void t_charn_gaps(void)
{
    imdb_db *db = fresh(true);
    CHECK(db);
    if (!db) return;
    CHECK(sem_rows() == 0);
    REFUSED("SELECT x AS q FROM c WHERE id = 1 UNION SELECT NULL", IMDB_ERR_INVALID, 0, "values are not converted");
    REFUSED("SELECT x AS q FROM c WHERE id = 1 UNION ALL SELECT NULL", IMDB_ERR_INVALID, 0, "values are not converted");
    REFUSED("SELECT x AS q FROM c WHERE id = 1 UNION SELECT 'ab'", IMDB_ERR_INVALID, 0, "values are not converted");
    REFUSED("SELECT 'ab' AS q UNION SELECT x FROM c WHERE id = 1", IMDB_ERR_INVALID, 0, "values are not converted");
    REFUSED("SELECT x AS q FROM c WHERE id IN (1, 2) INTERSECT SELECT 'ab  '", IMDB_ERR_INVALID, 0, "values are not converted");
    for (int pass = 0; pass < 3; pass++) {
        if (pass == 1) OK(run("SET cross_check = on"));
        if (pass == 2) {
            OK(run("SET cross_check = off"));
            OK(run("CHECKPOINT"));
        }
        EXPECT("SELECT a.id FROM c AS a WHERE EXISTS (SELECT 1 FROM c AS b WHERE b.x = a.v AND b.id = 1) ORDER BY a.id", "id\n1\n2\n");
        EXPECT("SELECT a.id FROM c AS a WHERE EXISTS (SELECT 1 FROM c AS b WHERE b.x = a.t AND b.id = 1) ORDER BY a.id", "id\n1\n");
        EXPECT("SELECT a.id FROM c AS a WHERE EXISTS (SELECT 1 FROM c AS b WHERE b.v = a.x AND b.id = 2) ORDER BY a.id", "id\n1\n2\n");
        EXPECT("SELECT a.id, (SELECT COUNT(*) FROM c AS b WHERE b.x = a.v) AS n FROM c AS a WHERE a.id IN (1, 2, 4) ORDER BY a.id",
               "id,n\n1,2\n2,2\n4,1\n");
    }
    done(db);
}

/* the coordinator's 21:2x and 21:5x: a describe of a $1 beside an outer (correlated) SMALLINT, INTEGER and VARCHAR(5) column,
 * and beside the statement's own, on a format-1 copy and a format-2 one: the type and width main's binary reports (its
 * library against the fork's, dprobe: byte-equal); the VARCHAR's mark never leaves the binder (a describe keeps a width
 * for an INT64 alone: dparam_note) */
static void t_charn_describe_outer(void)
{
    static const struct {
        const char *q;
        uint8_t type, width;
    } D[] = {
        {"SELECT id FROM t AS a WHERE EXISTS (SELECT 1 FROM t AS b WHERE a.g = $1)", IMDB_T_INT64, 0}, /* main's 0 (bigint),
                                                                                                         * not int2: an outer column carries no width */
        {"SELECT id FROM t AS a WHERE EXISTS (SELECT 1 FROM t AS b WHERE a.h = $1)", IMDB_T_INT64, 0},
        {"SELECT id FROM t AS a WHERE EXISTS (SELECT 1 FROM t AS b WHERE a.v = $1)", IMDB_T_TEXT, 0},
        {"SELECT id FROM t WHERE g = $1", IMDB_T_INT64, 16},
        {"SELECT id FROM t WHERE h = $1", IMDB_T_INT64, 32},
        {"SELECT id FROM t WHERE v = $1", IMDB_T_TEXT, 0},
    };
    for (int f2 = 0; f2 < 2; f2++) {
        imdb_db *db = fresh(f2);
        CHECK(db);
        if (!db) return;
        OK(run("CREATE TABLE t (id INT64 PRIMARY KEY, g SMALLINT, h INTEGER, v VARCHAR(5))"));
        for (size_t i = 0; i < sizeof D / sizeof *D; i++) {
            char nm[16], m[600];
            snprintf(nm, sizeof nm, "do%zu", i);
            imdb_err_clear(&g_e);
            OK(imdb_prepare(&g_s, nm, D[i].q, strlen(D[i].q), &g_e));
            imdb_param_desc pd[IMDB_MAX_PARAMS];
            uint16_t np = 0;
            imdb_result dr;
            int rc = imdb_describe(&g_s, nm, &dr, pd, &np, &g_e);
            if (!rc) imdb_result_free(&dr);
            if (rc || np != 1 || pd[0].type != D[i].type || pd[0].width != D[i].width) {
                snprintf(m, sizeof m, "format %d: %s: describe %d, %u parameters, $1 type %u width %u (want %u, %u)", f2 ? 2 : 1,
                         D[i].q, rc, np, np ? pd[0].type : 0u, np ? pd[0].width : 0u, D[i].type, D[i].width);
                test_fail(__FILE__, __LINE__, m);
            }
        }
        done(db);
    }
}

/* the coordinator's 23:5x review: format 1 takes CREATE TYPE char (and bpchar) AS ENUM, a column of that type and a view's
 * CAST(s AS char), so a bare CHAR or BPCHAR stays an ENUM type's name in both formats and format 1's stored texts bind as
 * main's did (its answers recorded with main's binary): a reopen, a full replay, VERIFY and the auditor, then the step
 * to format 2, where CHAR(n) and CHARACTER beside such a type are CHAR's */
static void t_charn_enum_names(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = fresh_at(dir, false);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE TYPE char AS ENUM ('x', 'y')"));
    OK(run("CREATE TYPE bpchar AS ENUM ('p', 'q')"));
    OK(run("CREATE TABLE te (id INT64 PRIMARY KEY, s TEXT, e char, f bpchar)"));
    OK(run("INSERT INTO te VALUES (1, 'x', 'y', 'p'), (2, 'y', 'x', 'q')"));
    OK(run("CREATE VIEW ve AS SELECT id, CAST(s AS char) AS c, CAST('q' AS bpchar) AS b, e FROM te"));
    EXPECT("SHOW TABLES", "table,columns,live_rows,versions,segments,history_from,dropped_at\n"
                          "\"te\",\"id INT64 PK, s TEXT, e char, f bpchar\",2,2,0,0,\n");
    OK(run("PREPARE pe (char) AS SELECT id FROM te WHERE e = $1"));
    EXPECT("EXECUTE pe ('y')", "id\n1\n");
    static const char *const q[][2] = {
        {"SELECT * FROM ve ORDER BY id", "id,c,b,e\n1,\"x\",\"q\",\"y\"\n2,\"y\",\"q\",\"x\"\n"},
        {"SELECT id FROM te WHERE e = CAST('x' AS char)", "id\n2\n"},
        {"SELECT 'y'::char AS k", "k\n\"y\"\n"},
        {"SELECT CAST('z' AS char) AS k", "ERR CAST: a text that is not a label of type char"},
    };
    REFUSED("SELECT CAST('ab' AS character) AS k", IMDB_ERR_UNSUPPORTED, 0, "CHAR(n) is a type of format 2"); /* main: "no type
                                                                                * character" (refused either way) */
    for (int round = 0; round < 3; round++) {
        for (size_t i = 0; i < sizeof q / sizeof *q; i++) EXPECT(q[i][0], q[i][1]);
        CHECK(imdb_verify(db, &(imdb_verify_report){0}, &g_e) == 0);
        if (round == 1) OK(run("CHECKPOINT"));
        done(db);
        CHECK(audit_dir(dir) == 0);
        db = open_at(dir, round == 0); /* round 0: a full replay, then reopens from the snapshot */
        CHECK(db);
        if (!db) return;
    }
    imdb_err e = {0}; /* the step: the ENUMs keep their names */
    setenv("IMDB_FORMAT2_TESTS", "1", 1);
    int rc = imdb_upgrade(db, 2, &e);
    unsetenv("IMDB_FORMAT2_TESTS");
    CHECK(rc == 0);
    OK(run("CREATE TABLE tf (id INT64 PRIMARY KEY, e char, g char(2), h character)"));
    OK(run("INSERT INTO tf VALUES (1, 'x', 'a', 'b')"));
    EXPECT("INSERT INTO tf VALUES (2, 'z', 'a', 'b')", "ERR "); /* not a label of the ENUM char */
    static const char *const q2[][2] = {
        {"SELECT * FROM ve ORDER BY id", "id,c,b,e\n1,\"x\",\"q\",\"y\"\n2,\"y\",\"q\",\"x\"\n"},
        {"SELECT 'y'::char AS k", "k\n\"y\"\n"},
        {"SELECT CAST('ab' AS char(3)) AS k", "k\n\"ab \"\n"},
        {"SELECT CAST('ab' AS character) AS k", "k\n\"a\"\n"},
        {"SELECT e, g, h FROM tf", "e,g,h\n\"x\",\"a \",\"b\"\n"},
    };
    for (int round = 0; round < 2; round++) {
        for (size_t i = 0; i < sizeof q2 / sizeof *q2; i++) EXPECT(q2[i][0], q2[i][1]);
        CHECK(imdb_verify(db, &(imdb_verify_report){0}, &g_e) == 0);
        done(db);
        CHECK(audit_dir(dir) == 0);
        db = open_at(dir, round == 0);
        CHECK(db);
        if (!db) return;
    }
    done(db);
}

/* chain12's cross test (the coordinator's, 2026-12-01; inserted into the merged tree's tests/unit/t_charn.c before its test
 * table, registered as {"charn_cross", t_charn_cross}): the pieces meet in one keyless table, a format-2 copy's: I1's
 * assignment cast (a TIMESTAMPTZ into a TIMESTAMP in the session's zone), f2keys's keyless writes (a UNIQUE index as
 * ON CONFLICT's arbiter, UPDATE ... FROM a keyless target), f2char's CHAR(n) (padded at every write, compared and grouped
 * without its blanks), I2's COPY text format; every answer PostgreSQL 14's (fe/cross/cross.sql, cross-pg.out), read under
 * each access path with cross_check, after a CHECKPOINT, a reopen and a full replay, VERIFY and the auditor. Then the
 * arbiter's in-transaction read (fe/v123/pg/rr2.out): after another session's committed DELETE of key 40, this
 * transaction's DO NOTHING inserts it, and its snapshot sees two rows of key 40, its own and the deleted one, by the index
 * and by the scan alike; one after its COMMIT */
static void t_charn_cross(void)
{
    const char *dir = test_tmpdir();
    imdb_db *db = fresh_at(dir, true);
    CHECK(db);
    if (!db) return;
    OK(run("SET TIME ZONE 'Europe/Berlin'"));
    OK(run("CREATE TABLE src (a INT64 PRIMARY KEY, c TEXT, t TIMESTAMPTZ)"));
    OK(run("INSERT INTO src VALUES (2, 'xy', '2026-07-01 00:00:00+00'), (3, 'abcde', '2026-01-31 23:30:00+00'), "
           "(5, 'abcdef', '2026-05-05 05:05:05+00')"));
    OK(run("CREATE TABLE kc (a INT64, c CHAR(5), t TIMESTAMP)"));
    OK(run("CREATE UNIQUE INDEX kca ON kc (a)"));
    EXPECT("INSERT INTO kc VALUES (1, 'ab', CAST('2026-01-15 12:00:00+00' AS TIMESTAMPTZ))", "INSERT 1");      /* w1 */
    EXPECT("INSERT INTO kc SELECT a, c, t FROM src WHERE a IN (2, 3)", "INSERT 2");                            /* w2 */
    CHECK(strstr(csv("INSERT INTO kc SELECT a, c, t FROM src WHERE a = 5"), "character(5)") &&                  /* w3 */
          g_e.cond == IMDB_COND_STRING_TRUNCATION); /* PostgreSQL's 22001 "value too long for type character(5)" */
    EXPECT("INSERT INTO kc VALUES (1, 'zz', CAST('2026-02-01 00:00:00+00' AS TIMESTAMPTZ)) ON CONFLICT (a) DO UPDATE SET "
           "c = EXCLUDED.c, t = EXCLUDED.t", "INSERT 1");                                                    /* w4 */
    EXPECT("INSERT INTO kc VALUES (2, 'no', CAST('2026-02-01 00:00:00+00' AS TIMESTAMPTZ)) ON CONFLICT (a) DO NOTHING",
           "INSERT 0");                                                                                       /* w5 */
    EXPECT("UPDATE kc SET c = 'q', t = CAST('2026-03-01 00:00:00+00' AS TIMESTAMPTZ) WHERE a = 2", "UPDATE 1"); /* w6 */
    EXPECT("UPDATE kc SET c = src.c, t = src.t FROM src WHERE kc.a = src.a AND src.a = 3", "UPDATE 1");        /* w7 */
    {                                                                                                          /* w8 */
        g_s.copy_text_default = true; /* I2: a v3 session's bare COPY is PostgreSQL's text format */
        const char *got = copy_in("COPY kc FROM STDIN", "4\tq\t2026-04-01 10:00:00\n6\t\\N\t\\N\n");
        g_s.copy_text_default = false;
        if (strcmp(got, "COPY 2")) {
            char m[700];
            snprintf(m, sizeof m, "w8 COPY text: want COPY 2, got %.500s", got);
            test_fail(__FILE__, __LINE__, m);
        }
    }
    static const char *const q[][2] = {
        {"SELECT a, c, t, octet_length(c) AS n FROM kc ORDER BY a",
         "a,c,t,n\n1,\"zz   \",2026-02-01 01:00:00,5\n2,\"q    \",2026-03-01 01:00:00,5\n3,\"abcde\",2026-02-01 00:30:00,5\n"
         "4,\"q    \",2026-04-01 10:00:00,5\n6,,,\n"},                                                           /* r1 */
        {"SELECT a FROM kc WHERE c = 'q' ORDER BY a", "a\n2\n4\n"},                                            /* r2 */
        {"SELECT a FROM kc WHERE c = 'q    ' ORDER BY a", "a\n2\n4\n"},
        {"SELECT a, c FROM kc WHERE a = 1", "a,c\n1,\"zz   \"\n"},                                              /* r3 */
        {"SELECT c, COUNT(*) AS n FROM kc GROUP BY c ORDER BY c", "c,n\n\"abcde\",1\n\"q    \",2\n\"zz   \",1\n,1\n"}, /* r4 */
    };
    static const char *const paths[] = {"auto", "scan", "store", "index"};
    for (int round = 0; round < 4; round++) {
        OK(run("SET cross_check = on"));
        for (size_t pi = 0; pi < sizeof paths / sizeof *paths; pi++) {
            char set[64];
            snprintf(set, sizeof set, "SET access_path = %s", paths[pi]);
            OK(run(set));
            for (size_t i = 0; i < sizeof q / sizeof *q; i++) EXPECT(q[i][0], q[i][1]);
        }
        OK(run("SET access_path = auto"));
        OK(run("SET cross_check = off"));
        if (round == 3) break;
        if (round == 0) {
            OK(run("CHECKPOINT")); /* round 1 reads the lake */
            continue;
        }
        CHECK(imdb_verify(db, &(imdb_verify_report){0}, &g_e) == 0);
        done(db);
        CHECK(audit_dir(dir) == 0);
        db = open_at(dir, round == 1); /* round 2: after a full replay; round 3: a reopen from the snapshot */
        CHECK(db);
        if (!db) return;
        OK(run("SET TIME ZONE 'Europe/Berlin'"));
    }
    /* w9: a COPY of a held key: refused whole (PostgreSQL's 23505), nothing taken */
    CHECK(!strncmp(copy_in("COPY kc FROM STDIN (FORMAT text)", "7\tr\t2026-04-01 10:00:00\n1\tdup\t2026-04-01 10:00:00\n"),
                   "ERR ", 4) &&
          g_e.cond == IMDB_COND_UNIQUE_VIOLATION);
    EXPECT("SELECT COUNT(*) AS n FROM kc", "n\n5\n");

    /* the arbiter's in-transaction read (rr2.out), a keyless table hu with a UNIQUE index */
    OK(run("CREATE TABLE hu (a INT64, b TEXT, c INT64)"));
    OK(run("CREATE UNIQUE INDEX hua ON hu (a)"));
    OK(run("INSERT INTO hu VALUES (40, 'x', 0), (41, 'y', 0)"));
    imdb_session s2;
    imdb_session_init(&s2, db);
    OK(run("BEGIN"));
    EXPECT("SELECT COUNT(*) AS n FROM hu", "n\n2\n"); /* the snapshot */
    {
        imdb_result r;
        imdb_err e2 = {0};
        CHECK(imdb_exec_one(&s2, "DELETE FROM hu WHERE a = 40", 27, NULL, 0, &r, &e2) == 0); /* another session, committed */
        imdb_result_free(&r);
    }
    EXPECT("INSERT INTO hu VALUES (40, 'k1', 0) ON CONFLICT (a) DO NOTHING", "INSERT 1");
    OK(run("SET cross_check = on"));
    for (size_t pi = 0; pi < sizeof paths / sizeof *paths; pi++) {
        char set[64];
        snprintf(set, sizeof set, "SET access_path = %s", paths[pi]);
        OK(run(set));
        EXPECT("SELECT a, b FROM hu WHERE a = 40 ORDER BY b", "a,b\n40,\"k1\"\n40,\"x\"\n");
        EXPECT("SELECT a, COUNT(*) AS n FROM hu GROUP BY a ORDER BY a", "a,n\n40,2\n41,1\n");
    }
    OK(run("SET access_path = auto"));
    OK(run("SET cross_check = off"));
    EXPECT("INSERT INTO hu VALUES (40, 'k2', 0) ON CONFLICT (a) DO UPDATE SET b = 'k2'", "INSERT 1");
    EXPECT("SELECT a, b FROM hu WHERE a = 40 ORDER BY b", "a,b\n40,\"k2\"\n40,\"x\"\n");
    OK(run("COMMIT"));
    EXPECT("SELECT a, b FROM hu WHERE a = 40 ORDER BY b", "a,b\n40,\"k2\"\n");
    imdb_session_close(&s2);
    CHECK(imdb_verify(db, &(imdb_verify_report){0}, &g_e) == 0);
    done(db);
    CHECK(audit_dir(dir) == 0);
}


/* f2char's gap: the C API's imdb_insert takes a CHAR(n) value only padded to n characters (the row codec's one encoding);
 * an unpadded one and a TEXT are refused by name, nothing written; a padded one taken. (API callers pad: README's C API) */
static void t_charn_api_unpadded(void)
{
    imdb_db *db = fresh(true);
    CHECK(db);
    if (!db) return;
    OK(run("CREATE TABLE cc (id INT64 PRIMARY KEY, c CHAR(3))"));
    imdb_table *t = imdb_table_by_name(db, "cc");
    CHECK(t);
    if (!t) {
        done(db);
        return;
    }
    static const uint8_t ab[] = "ab", abp[] = "ab ";
    imdb_value v[2] = {{.type = IMDB_T_INT64, .i = 1}, {.type = IMDB_T_CHAR, .len = 2, .s = ab}};
    imdb_err e = {0};
    OK(imdb_begin(db, &e));
    CHECK(imdb_insert(db, t, v, &e) != 0 && strstr(e.msg, "padded"));
    imdb_rollback(db);
    v[1] = (imdb_value){.type = IMDB_T_TEXT, .len = 3, .s = abp};
    OK(imdb_begin(db, &e));
    CHECK(imdb_insert(db, t, v, &e) != 0); /* a TEXT into a CHAR: a tag mismatch, never reinterpreted */
    imdb_rollback(db);
    v[1] = (imdb_value){.type = IMDB_T_CHAR, .len = 3, .s = abp};
    OK(imdb_begin(db, &e));
    OK(imdb_insert(db, t, v, &e));
    OK(imdb_commit(db, &e));
    EXPECT("SELECT id, c FROM cc", "id,c\n1,\"ab \"\n");
    done(db);
}

const test_case charn_tests[] = {
    {"charn_api_unpadded", t_charn_api_unpadded}, /* chain12 gap test */
    {"charn_cross", t_charn_cross}, /* chain12 cross test */
    {"charn_enum_names", t_charn_enum_names},
    {"charn_zones", t_charn_zones},
    {"charn_more", t_charn_more},
    {"charn_wire", t_charn_wire},
    {"charn_lake", t_charn_lake},
    {"charn_params", t_charn_params},
    {"charn_views", t_charn_views},
    {"charn_bounds", t_charn_bounds},
    {"charn_semantics", t_charn_semantics},
    {"charn_types", t_charn_types},
    {"charn_format1", t_charn_format1},
    {"charn_writes", t_charn_writes},
    {"charn_refusals", t_charn_refusals},
    {"charn_codec", t_charn_codec},
    {"charn_gaps", t_charn_gaps},
    {"charn_describe_outer", t_charn_describe_outer},
    {"charn_copies", t_charn_copies},
};
const size_t charn_ntests = sizeof charn_tests / sizeof *charn_tests;
