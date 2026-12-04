/* P1 (chain13's stated gap: "pgsp_part's frame parse is not fuzzed"): a spooled portal's frames on any bytes. The input is
 * a selector byte then a spool file's contents; the file is walked as server/srv.c's pgsp_part walks one, through the one
 * parse it reads with (server/spool.c imdbsp_frame): a read of the buffer's size from the next frame's start (the selector
 * picks the first buffer: 16 bytes, 64, 4 KiB or pgsp_part's 64 KiB), each frame there taken whole (a ROWS frame or a
 * PGO_TZ one), one longer than the buffer read again into a buffer of its size, a file ending inside a frame the refusal
 * pgsp_part names, a frame of another kind or of a length of none or past IMDBW_FRAME_MAX the parse's own by name. Each read
 * an exact-size copy, so ASan stops at any byte read past it; every frame taken lies within its read, its length 4 + its
 * head's, its kind one of the two; the walk ends (each read takes a frame, grows the buffer once, or stops). A
 * disagreement aborts. IMDB_FUZZ_PGSP_SEEDS=DIR writes seeds there and exits (fuzz/make_corpus.sh): a real spool's frames,
 * made by the server's own path (imdbw_columns_of, then imdbw_rows_of a row at a time with PGO_TZ, as pgsp_hold writes them)
 * over a statement's result in a database at IMDB_FUZZ_PGSP_DB (TIMESTAMPTZ values in a zone of its own, NULLs, two TEXTs of
 * 40,000 bytes in one row: a frame past pgsp_part's 64 KiB read), and the four ways a file is refused */
#include <stdio.h>

#include "../server/conv.h"
#include "../server/pgfe.h"
#include "../server/spool.h"
#include "../server/wire.h"
#include "../src/sql.h"
#include "fuzz_common.h"

static const size_t kCaps[4] = {16, 64, 4096, 64u << 10};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1) return 0;
    size_t cap = kCaps[data[0] & 3];
    const uint8_t *file = data + 1;
    size_t w = size - 1, off = 0;
    for (;;) {
        if (off >= w) break; /* (pgsp_part reads while rows are owed: past the file's end, its "ends before its rows") */
        size_t want = w - off < cap ? w - off : cap;
        uint8_t *rb = malloc(want);
        if (!rb) abort();
        memcpy(rb, file + off, want);
        size_t used = 0, need = 0;
        bool refused = false;
        while (want - used >= IMDBW_HEAD) {
            size_t fl = 0;
            uint8_t ty = 0;
            imdb_err e = {0};
            int fr = imdbsp_frame(rb + used, want - used, PGO_TZ, &fl, &ty, &e);
            if (fr < 0) { /* refused by name, nothing taken */
                if (!strstr(e.msg, "a portal's spool file holds a frame of another kind")) abort();
                refused = true;
                break;
            }
            uint32_t len = (uint32_t)rb[used] | (uint32_t)rb[used + 1] << 8 | (uint32_t)rb[used + 2] << 16 |
                           (uint32_t)rb[used + 3] << 24;
            if (fl != 4u + (size_t)len || len < 1 || len > IMDBW_FRAME_MAX) abort(); /* its head's length, within the bound */
            if (!fr) { /* runs past this read */
                if (fl <= want - used) abort();
                need = fl;
                break;
            }
            if (fl > want - used || (ty != IMDBW_ROWS && ty != PGO_TZ) || ty != rb[used + 4]) abort();
            used += fl;
        }
        if (want - used < IMDBW_HEAD && want - used) { /* a head's bytes cut short: the parse says none whole */
            size_t fl = 1;
            uint8_t ty = 0;
            imdb_err e = {0};
            if (imdbsp_frame(rb + used, want - used, PGO_TZ, &fl, &ty, &e) != 0 || fl) abort();
        }
        free(rb);
        if (refused) break;
        if (!used) { /* no frame whole: one longer than the buffer (read again into one of its size), else the refusal */
            if (need <= cap || off + need > w) break;
            cap = need;
            continue;
        }
        off += used;
    }
    return 0;
}

/* ---- seeds ---- */

static void put_seed(const char *dir, const char *name, uint8_t sel, const uint8_t *p, size_t n)
{
    char path[512];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "wb");
    if (!f) return;
    fputc(sel, f);
    if (n) fwrite(p, 1, n, f);
    fclose(f);
}

static void put_frame(imdbw_buf *b, uint8_t type, const uint8_t *body, uint32_t n)
{
    uint8_t h[IMDBW_HEAD] = {(uint8_t)(n + 1), (uint8_t)((n + 1) >> 8), (uint8_t)((n + 1) >> 16), (uint8_t)((n + 1) >> 24), type};
    imdbw_put(b, h, sizeof h);
    if (n) imdbw_put(b, body, n);
}

/* the server's own spool bytes for a statement's result: each row its frames, as pgsp_hold writes them (one row a call,
 * the zone's offsets before a ROWS frame holding a TIMESTAMPTZ) */
static bool spool_of(const char *dbdir, imdbw_buf *out)
{
    imdb_err e = {0};
    if (imdb_init(dbdir, false, NULL, &e)) return false;
    imdb_open_opts o = {.sync = 0};
    imdb_db *db = NULL;
    if (imdb_open(dbdir, &o, &db, &e)) return false;
    imdb_session s;
    imdb_session_init(&s, db);
    size_t big = 40000, qn = 2 * big + 200; /* two TEXTs of 40,000 bytes (IMDB_MAX_TEXT is 65,535): one row's frame past 64 KiB */
    char *q = malloc(qn);
    if (!q) abort();
    size_t at = (size_t)snprintf(q, qn, "INSERT INTO t VALUES (4, '");
    memset(q + at, 'x', big);
    at += big;
    at += (size_t)snprintf(q + at, qn - at, "', NULL, 4.5, '");
    memset(q + at, 'y', big);
    at += big;
    snprintf(q + at, qn - at, "')");
    static const char *const ddl[] = {"CREATE TABLE t (id INT64 PRIMARY KEY, s TEXT, ts TIMESTAMPTZ, f FLOAT64, s2 TEXT)",
                                      "INSERT INTO t VALUES (1, 'a', TIMESTAMPTZ '2026-03-08 07:00:00+00', 1.5, NULL), "
                                      "(2, NULL, TIMESTAMPTZ '2026-11-01 00:30:00+00', NULL, 'b'), (3, 'h\xc3\xa9', NULL, -2.0, NULL)",
                                      NULL, "SET TIME ZONE 'Asia/Kolkata'"};
    bool ok = true;
    for (size_t i = 0; ok && i < sizeof ddl / sizeof *ddl; i++) {
        const char *sql = ddl[i] ? ddl[i] : q;
        imdb_result r;
        imdb_err_clear(&e);
        if (imdb_exec_one(&s, sql, strlen(sql), NULL, 0, &r, &e)) ok = false;
        else imdb_result_free(&r);
    }
    free(q);
    imdb_result res;
    imdb_err_clear(&e);
    static const char sel[] = "SELECT id, s, ts, f, s2 FROM t ORDER BY id";
    if (ok && imdb_exec_one(&s, sel, strlen(sel), NULL, 0, &res, &e)) ok = false;
    if (ok) {
        imdbw_msg cols;
        memset(&cols, 0, sizeof cols);
        if (imdbw_columns_of(&res, &cols, &e)) ok = false;
        imdbw_buf one;
        imdbw_buf_init(&one);
        for (uint64_t next = 0; ok && next < res.nrows;) { /* (pgsp_hold's loop: a row a call, into a buffer of its own) */
            imdbw_buf_reset(&one);
            if (imdbw_rows_of(&res, &cols, &next, 1, PGO_TZ, &one, &e)) ok = false;
            else imdbw_put(out, one.p, one.len);
        }
        imdbw_buf_free(&one);
        imdbw_msg_free(&cols);
        imdb_result_free(&res);
    }
    imdb_session_close(&s);
    imdb_close(db);
    return ok && !out->err;
}

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    const char *dir = getenv("IMDB_FUZZ_PGSP_SEEDS");
    if (!dir) return 0;
    imdbw_buf f;
    imdbw_buf_init(&f);
    const char *dbdir = getenv("IMDB_FUZZ_PGSP_DB");
    if (dbdir && spool_of(dbdir, &f) && f.len) {
        put_seed(dir, "spool_64k", 3, f.p, f.len);   /* pgsp_part's buffer: the 80,000-byte row's frame grows it */
        put_seed(dir, "spool_16", 0, f.p, f.len);    /* every frame past the first buffer */
        put_seed(dir, "spool_4k", 2, f.p, f.len);
        put_seed(dir, "spool_torn", 3, f.p, f.len - 3); /* the file ends inside its last frame: refused */
    }
    /* hand-made: a ROWS frame and a PGO_TZ one (their bodies are not the parse's), then the refusals */
    static const uint8_t body[] = {1, 2, 3, 4, 5, 6, 7, 8};
    imdbw_buf h;
    imdbw_buf_init(&h);
    put_frame(&h, PGO_TZ, body, 4);
    put_frame(&h, IMDBW_ROWS, body, sizeof body);
    put_seed(dir, "tz_rows", 1, h.p, h.len);
    put_frame(&h, IMDBW_DONE, body, 2); /* a frame of another kind after them */
    put_seed(dir, "other_kind", 3, h.p, h.len);
    imdbw_buf_reset(&h);
    put_frame(&h, IMDBW_ROWS, NULL, 0); /* (its length 1: the type alone) */
    uint8_t zero[IMDBW_HEAD] = {0, 0, 0, 0, IMDBW_ROWS}; /* a length of none */
    imdbw_put(&h, zero, sizeof zero);
    put_seed(dir, "zero_length", 3, h.p, h.len);
    imdbw_buf_reset(&h);
    uint8_t huge[IMDBW_HEAD] = {0x01, 0x00, 0x00, 0x01, IMDBW_ROWS}; /* 16 MiB + 1: past IMDBW_FRAME_MAX */
    imdbw_put(&h, huge, sizeof huge);
    put_seed(dir, "past_max", 3, h.p, h.len);
    imdbw_buf_free(&h);
    imdbw_buf_free(&f);
    exit(0);
}
