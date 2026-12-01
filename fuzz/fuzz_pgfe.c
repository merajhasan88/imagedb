/* N2a slice 1: server/pgfe.c on any bytes. The first byte picks what the rest is: 0 a startup packet's bytes after its
 * length, 1 a SASLInitialResponse's body then (past a 0xff byte) a SASLResponse's (the server's check against a fixed
 * verifier: a drawn proof never proven), 2 a client's v3 stream fed in pieces of the second byte's size (each IMDBWIR1
 * frame it makes decodes as a client's and encodes back to its bytes), 3 a server's IMDBWIR1 stream fed in pieces (the v3
 * it makes is whole messages, each a type and a length at least 4, ending exactly); slice 2: 4 to 7, an extended message's
 * body (Parse, Bind, Describe or Close, Execute) through its decoder: each name UTF-8 within its bound, every value inside the
 * body, and a Parse, a Describe or an Execute taken encodes back to its bytes. 8 (slice 2b): a binary value by a drawn OID: whatever
 * is taken encodes back (a fixed width to its bytes, a numeric to its value and scale, a string to its bytes). No block of the wire's is left
 * (imdbw_live_blocks). A disagreement aborts. PGCOPY: mode 2's copy-in messages (CopyData streamed a piece at a time, the
 * codec's one state): the COPY_DATA bytes framed a prefix of the CopyData bodies joined, by a walk of the lengths alone. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../server/pgfe.h"
#include "../src/codec.h"
#include "../server/wire.h"
#include "fuzz_common.h"

/* a decoded name: NUL-terminated within 64 bytes, UTF-8 */
static void name_ok(const char *s)
{
    size_t l = strnlen(s, 64);
    if (l >= 64 || !imdb_utf8_valid((const uint8_t *)s, l, NULL)) abort();
}
static void be32(uint8_t *b, uint32_t v)
{
    b[0] = (uint8_t)(v >> 24), b[1] = (uint8_t)(v >> 16), b[2] = (uint8_t)(v >> 8), b[3] = (uint8_t)v;
}

static void v3_whole(const uint8_t *p, size_t n)
{
    size_t at = 0;
    while (at < n) {
        if (n - at < 5) abort();
        uint32_t len = (uint32_t)p[at + 1] << 24 | (uint32_t)p[at + 2] << 16 | (uint32_t)p[at + 3] << 8 | p[at + 4];
        if (len < 4 || len > n - at - 1) abort();
        at += 1 + (size_t)len;
    }
}


/* the seed mode (IMDB_FUZZ_PGFE_SEEDS=DIR, fuzz/make_corpus.sh's): a well-formed input for each of the nine modes, the
 * mode's byte first, then the harness exits; so `make fuzz-run` starts fuzz_pgfe from the protocol's real shapes */
static void put_seed(const char *dir, const char *name, uint8_t sel, const uint8_t *p, size_t n)
{
    char path[512];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "wb");
    if (!f) return;
    fputc(sel, f);
    fwrite(p, 1, n, f);
    fclose(f);
}

static size_t put_cstr(uint8_t *b, size_t o, const char *s)
{
    size_t l = strlen(s) + 1;
    memcpy(b + o, s, l);
    return o + l;
}

static size_t put16(uint8_t *b, size_t o, uint16_t v)
{
    b[o] = (uint8_t)(v >> 8), b[o + 1] = (uint8_t)v;
    return o + 2;
}

static size_t put_msg(uint8_t *b, size_t o, char type, const uint8_t *body, size_t n)
{
    b[o++] = (uint8_t)type;
    be32(b + o, (uint32_t)(n + 4)), o += 4;
    if (n) memcpy(b + o, body, n); /* (a Sync's or a Terminate's body: none, NULL) */
    return o + n;
}

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc, (void)argv;
    const char *dir = getenv("IMDB_FUZZ_PGFE_SEEDS");
    if (!dir) return 0;
    uint8_t b[1024], q[256], s[2048];
    size_t o, n;
    /* 0: a startup packet after its length word: protocol 3.0, user, database, application_name */
    be32(b, 196608), o = 4;
    o = put_cstr(b, o, "user"), o = put_cstr(b, o, "alice"), o = put_cstr(b, o, "database"), o = put_cstr(b, o, "imagedb");
    o = put_cstr(b, o, "application_name"), o = put_cstr(b, o, "psql");
    b[o++] = 0;
    put_seed(dir, "startup", 0, b, o);
    /* slice 3b: settings, options of each form (a backslash, a dash for an underscore) and a pair after them */
    be32(b, 196608), o = 4;
    o = put_cstr(b, o, "user"), o = put_cstr(b, o, "alice"), o = put_cstr(b, o, "TimeZone"), o = put_cstr(b, o, "Europe/Paris");
    o = put_cstr(b, o, "options"), o = put_cstr(b, o, "-c datestyle=ISO,\\ DMY --application-name=x -cextra_float_digits=3");
    o = put_cstr(b, o, "client_encoding"), o = put_cstr(b, o, "'utf-8'");
    b[o++] = 0;
    put_seed(dir, "startup-settings", 0, b, o);
    /* 1: a SASLInitialResponse's body, 0xff, a SASLResponse (RFC 7677's client messages) */
    static const char first[] = "n,,n=,r=rOprNGfwEbeRWgbNEkqO", final[] =
        "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
    o = put_cstr(b, 0, "SCRAM-SHA-256");
    be32(b + o, sizeof first - 1), o += 4;
    memcpy(b + o, first, sizeof first - 1), o += sizeof first - 1;
    b[o++] = 0xff;
    memcpy(b + o, final, sizeof final - 1), o += sizeof final - 1;
    put_seed(dir, "sasl", 1, b, o);
    /* slice 3b: PLUS's: p=tls-server-end-point, its c= the gs2 header and mode 1's endpoint (7, then zeros) */
    static const char pfirst[] = "p=tls-server-end-point,,n=,r=rOprNGfwEbeRWgbNEkqO",
                      pfinal[] = "c=cD10bHMtc2VydmVyLWVuZC1wb2ludCwsBwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=,r=rOprNGfwEbeRWgbNEkqO,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
    o = put_cstr(b, 0, "SCRAM-SHA-256-PLUS");
    be32(b + o, sizeof pfirst - 1), o += 4;
    memcpy(b + o, pfirst, sizeof pfirst - 1), o += sizeof pfirst - 1;
    b[o++] = 0xff;
    memcpy(b + o, pfinal, sizeof pfinal - 1), o += sizeof pfinal - 1;
    put_seed(dir, "sasl-plus", 1, b, o);
    /* the extended protocol's bodies (modes 4 to 7 alone, and inside mode 2's stream) */
    uint8_t parse[128], bind[64], desc[8], exec[16];
    size_t np = put_cstr(parse, 0, "s");
    np = put_cstr(parse, np, "SELECT $1 AS a, $2 AS b");
    np = put16(parse, np, 2);
    be32(parse + np, 20), np += 4;
    be32(parse + np, 0), np += 4;
    size_t nb = put_cstr(bind, 0, "");
    nb = put_cstr(bind, nb, "s");
    nb = put16(bind, nb, 2), nb = put16(bind, nb, 0), nb = put16(bind, nb, 1); /* text, then binary */
    nb = put16(bind, nb, 2);
    be32(bind + nb, 1), nb += 4, bind[nb++] = '5';
    be32(bind + nb, 8), nb += 4, memset(bind + nb, 0, 7), bind[nb + 7] = 9, nb += 8;
    nb = put16(bind, nb, 1), nb = put16(bind, nb, 1); /* results binary */
    size_t nd = 0;
    desc[nd++] = 'P', nd = put_cstr(desc, nd, "");
    size_t ne = put_cstr(exec, 0, "");
    be32(exec + ne, 10), ne += 4;
    put_seed(dir, "parse", 4, parse, np);
    put_seed(dir, "bind", 5, bind, nb);
    put_seed(dir, "describe", 6, desc, nd);
    put_seed(dir, "execute", 7, exec, ne);
    /* 2: a client's stream in pieces of 7: Query, Parse, Bind, Describe, Execute, Sync, Close, Terminate */
    o = 0;
    s[o++] = 6;
    n = put_cstr(q, 0, "SELECT 1; BEGIN READ ONLY; SHOW transaction_isolation; ROLLBACK");
    o = put_msg(s, o, 'Q', q, n);
    o = put_msg(s, o, 'P', parse, np), o = put_msg(s, o, 'B', bind, nb), o = put_msg(s, o, 'D', desc, nd);
    o = put_msg(s, o, 'E', exec, ne), o = put_msg(s, o, 'S', NULL, 0);
    uint8_t cl[4] = {'S', 's', 0};
    o = put_msg(s, o, 'C', cl, 3), o = put_msg(s, o, 'X', NULL, 0);
    put_seed(dir, "stream", 2, s, o);
    /* PGCOPY: copy-in's messages in pieces of 3: CopyData cutting a row, Flush, Sync, an empty CopyData, CopyDone, CopyFail */
    o = 0;
    s[o++] = 2;
    o = put_msg(s, o, 'd', (const uint8_t *)"1,one\n2,t", 9), o = put_msg(s, o, 'd', (const uint8_t *)"wo\n", 3);
    o = put_msg(s, o, 'H', NULL, 0), o = put_msg(s, o, 'S', NULL, 0), o = put_msg(s, o, 'd', NULL, 0);
    o = put_msg(s, o, 'c', NULL, 0), o = put_msg(s, o, 'f', (const uint8_t *)"why", 4), o = put_msg(s, o, 'X', NULL, 0);
    put_seed(dir, "stream-copy", 2, s, o);
    /* 3: a server's IMDBWIR1 stream in pieces of 5: DONE, ERROR, READY */
    imdbw_buf w;
    imdbw_buf_init(&w);
    imdbw_text et[1] = {{(const uint8_t *)"cannot execute INSERT in a read-only transaction", 48}};
    imdbw_msg m[3] = {{.type = IMDBW_DONE, .status = {(const uint8_t *)"SELECT 1", 8}},
                      {.type = IMDBW_ERROR, .code = 17, .index = 0, .texts = et, .ntexts = 1},
                      {.type = IMDBW_READY, .state = IMDBW_IN_TXN}};
    imdbw_sqlstate(m[1].code, 0, m[1].sqlstate); /* L2: every ERROR its SQLSTATE */
    for (int i = 0; i < 3; i++) imdbw_msg_put(&w, &m[i], NULL);
    if (!w.err && w.len + 1 <= sizeof s) {
        s[0] = 4;
        memcpy(s + 1, w.p, w.len);
        put_seed(dir, "server", 3, s, w.len + 1);
    }
    imdbw_buf_free(&w);
    { /* s88 (J): COLUMNS (id, z TIMESTAMPTZ), a PGO_TZ of -05 and +05:30, its ROWS, DONE */
        imdbw_buf tb;
        imdbw_buf_init(&tb);
        imdbw_col zc[2];
        memset(zc, 0, sizeof zc);
        snprintf(zc[0].name, sizeof zc[0].name, "id"), zc[0].type = IMDBW_T_INT64;
        snprintf(zc[1].name, sizeof zc[1].name, "z"), zc[1].type = IMDBW_T_TIMESTAMPTZ;
        imdbw_msg cm = {.type = IMDBW_COLUMNS, .cols = zc, .ncols = 2};
        imdbw_msg_put(&tb, &cm, NULL);
        static const uint8_t tzb[12] = {2, 0, 0, 0, 0xb0, 0xb9, 0xff, 0xff, 0x58, 0x4d, 0, 0};
        pgfe_put_frame(&tb, PGO_TZ, tzb, sizeof tzb);
        imdbw_rows rw;
        imdbw_rows_begin(&rw, &tb, &cm);
        imdbw_value id = {.type = IMDBW_T_INT64, .i = 1}, z = {.type = IMDBW_T_TIMESTAMPTZ, .i = 1772953199500000LL};
        imdbw_rows_value(&rw, &id), imdbw_rows_value(&rw, &z), imdbw_rows_value(&rw, &id), imdbw_rows_value(&rw, &z);
        imdbw_rows_end(&rw);
        imdbw_msg dn = {.type = IMDBW_DONE, .status = {(const uint8_t *)"SELECT 2", 8}, .count = 2};
        imdbw_msg_put(&tb, &dn, NULL);
        if (!tb.err && tb.len + 1 <= sizeof s) {
            s[0] = 4;
            memcpy(s + 1, tb.p, tb.len);
            put_seed(dir, "server-tz", 3, s, tb.len + 1);
        }
        imdbw_buf_free(&tb);
    }
    { /* L2 (s90): an ERROR carrying a unique violation's SQLSTATE, then READY */
        imdbw_buf cb;
        imdbw_buf_init(&cb);
        imdbw_text ct[1] = {{(const uint8_t *)"duplicate key in unique index t_a_key (table t)", 47}};
        imdbw_msg em = {.type = IMDBW_ERROR, .code = 6, .index = 0, .texts = ct, .ntexts = 1};
        imdbw_sqlstate(em.code, IMDB_COND_UNIQUE_VIOLATION, em.sqlstate);
        imdbw_msg rm = {.type = IMDBW_READY, .state = IMDBW_IDLE};
        imdbw_msg_put(&cb, &em, NULL);
        imdbw_msg_put(&cb, &rm, NULL);
        if (!cb.err && cb.len + 1 <= sizeof s) {
            s[0] = 4;
            memcpy(s + 1, cb.p, cb.len);
            put_seed(dir, "server-cond", 3, s, cb.len + 1);
        }
        imdbw_buf_free(&cb);
    }
    /* 8: a binary value by each OID with a form (the index into the mode's table, then PostgreSQL's send bytes) */
    static const struct { uint8_t k, n; uint8_t v[20]; } bin[] = {
        {0, 1, {1}},                                         /* bool */
        {1, 3, {0, 0xff, 'a'}},                              /* bytea */
        {2, 8, {0x80, 0, 0, 0, 0, 0, 0, 0}},                 /* int8, INT64_MIN */
        {3, 2, {0x7f, 0xff}},                                /* int2 */
        {4, 4, {0xff, 0xff, 0xff, 0xfe}},                    /* int4 -2 */
        {5, 3, {'h', 0xc3, 0xa9}},                           /* text */
        {7, 8, {0x3f, 0xf8, 0, 0, 0, 0, 0, 0}},              /* float8 1.5 */
        {8, 4, {0, 0, 0x26, 0xe0}},                          /* date */
        {9, 8, {0, 0, 0, 0x14, 0x1d, 0xd7, 0x60, 0}},        /* time */
        {10, 8, {0, 2, 0xd1, 0x3e, 0x70, 0x60, 0x40, 0}},    /* timestamp */
        {11, 8, {0xff, 0xfd, 0x2e, 0xc1, 0x8f, 0x9f, 0xc0, 0}}, /* timestamptz */
        {12, 16, {0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3}}, /* interval: us, days, months */
        {13, 12, {0, 2, 0, 0, 0, 0, 0, 2, 0, 12, 0x13, 0x88}}, /* numeric 12.50 */
        {14, 16, {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}}, /* uuid */
    };
    for (size_t i = 0; i < sizeof bin / sizeof *bin; i++) {
        uint8_t v[24];
        char name[32];
        v[0] = bin[i].k;
        memcpy(v + 1, bin[i].v, bin[i].n);
        snprintf(name, sizeof name, "bin-%u", (unsigned)bin[i].k);
        put_seed(dir, name, 8, v, (size_t)bin[i].n + 1);
    }
    exit(0);
}
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2) return 0;
    int64_t live = imdbw_live_blocks();
    const uint8_t *p = data + 1;
    size_t n = size - 1;
    imdb_err e = {0};
    switch (data[0] % 9) {
    case 0: {
        pgfe_startup st;
        if (n <= PGFE_STARTUP_MAX && pgfe_startup_get(p, (uint32_t)n, &st, &e) == 0 && st.code == PGFE_PROTO_30) {
            if (!st.user[0] || strnlen(st.user, sizeof st.user) == sizeof st.user) abort(); /* a user, NUL-terminated */
            if (st.nset > PGFE_STARTUP_SETS) abort(); /* slice 3b: its settings within their bounds, each as framed */
            for (uint8_t k = 0; k < st.nset; k++) {
                size_t nl = strnlen(st.setn[k], sizeof st.setn[k]);
                if (!nl || nl > 63 || st.setvl[k] >= PGFE_SET_VALUE || strnlen(st.setv[k], PGFE_SET_VALUE) != st.setvl[k]) abort();
            }
        }
        break;
    }
    case 1: {
        static const uint8_t salt[16] = {1, 2, 3}, stored[32] = {5}, server_key[32] = {6};
        const uint8_t *cut = memchr(p, 0xff, n);
        size_t fn = cut ? (size_t)(cut - p) : n;
        static const uint8_t ep[32] = {7}; /* slice 3b: PLUS offered (a TLS session's endpoint) and not */
        for (int k = 0; k < 2; k++) {
            pgfe_scram st;
            imdb_err e1 = {0};
            if (pgfe_scram_first(&st, p, fn, salt, sizeof salt, 4096, k ? ep : NULL, &e1) != 0) continue;
            if (st.flen != strlen(st.first) || st.blen > PGFE_SASL_MAX || st.glen > sizeof st.gs2 || (st.plus && !k)) abort();
            if (st.plus && (st.glen != 24 || memcmp(st.cbind, ep, 32))) abort(); /* PLUS: tls-server-end-point and this hash */
            if (cut) {
                bool proven = true;
                char sfinal[64];
                imdb_err e2 = {0};
                if (pgfe_scram_final(&st, cut + 1, n - fn - 1, stored, server_key, &proven, sfinal, &e2) == 0 && proven)
                    abort(); /* a drawn proof against a fixed StoredKey: never proven */
            }
        }
        break;
    }
    case 2: {
        size_t piece = n ? (size_t)p[0] % 64 + 1 : 1;
        pgfe *f = pgfe_new(1, 2, "u", "a", false);
        if (!f) break;
        imdbw_buf got;
        imdbw_buf_init(&got);
        for (size_t at = 1; at < n; at += piece) {
            size_t k = piece < n - at ? piece : n - at;
            uint8_t tmp[4096];
            while (pgfe_in_pending(f)) {
                size_t t = pgfe_in_take(f, tmp, sizeof tmp);
                imdbw_put(&got, tmp, t);
            }
            if (pgfe_in_room(f)) pgfe_in_feed(f, p + at, k);
        }
        uint8_t tmp[4096];
        while (pgfe_in_pending(f)) {
            size_t t = pgfe_in_take(f, tmp, sizeof tmp);
            imdbw_put(&got, tmp, t);
        }
        imdbw_buf cd; /* PGCOPY: the COPY_DATA frames' bytes joined: a prefix of the stream's CopyData bodies joined */
        imdbw_buf_init(&cd);
        size_t at = 0; /* every frame it made: a client's, decoded and encoded back the same */
        while (!got.err && at < got.len) {
            uint32_t len;
            uint8_t type;
            imdb_err e3 = {0};
            if (got.len - at < IMDBW_HEAD) abort();
            len = (uint32_t)got.p[at] | (uint32_t)got.p[at + 1] << 8 | (uint32_t)got.p[at + 2] << 16 | (uint32_t)got.p[at + 3] << 24;
            type = got.p[at + 4];
            if (!(type >= PGI_PARSE && type <= PGI_LAST) && imdbw_head_get(got.p + at, false, &len, &type, &e3)) abort();
            if (!len || (size_t)len - 1 > got.len - at - IMDBW_HEAD) abort();
            if (type >= PGI_PARSE && type <= PGI_LAST) { /* slice 2: an extended message whole (its v3 body) */
                at += IMDBW_HEAD + len - 1;
                continue;
            }
            imdbw_msg m;
            memset(&m, 0, sizeof m);
            if (imdbw_msg_get(type, got.p + at + IMDBW_HEAD, len - 1, NULL, &m, &e3)) abort();
            imdbw_buf again;
            imdbw_buf_init(&again);
            imdbw_msg_put(&again, &m, NULL);
            if (again.err || again.len != IMDBW_HEAD + len - 1 || memcmp(again.p, got.p + at, again.len)) abort();
            imdbw_buf_free(&again);
            if (type == IMDBW_COPY_DATA) imdbw_put(&cd, m.data, m.dlen);
            imdbw_msg_free(&m);
            at += IMDBW_HEAD + len - 1;
        }
        { /* PGCOPY: the stream walked by its lengths alone (each type's bound pgfe's), its CopyData bodies joined: what pgfe
           * framed is a prefix of them (it stops at a malformed message, the walk at a length past its bound alone) */
            imdbw_buf ref;
            imdbw_buf_init(&ref);
            for (size_t w = 1; n - w >= 5 && !got.err && !cd.err;) {
                uint8_t ty = p[w];
                uint32_t len = (uint32_t)p[w + 1] << 24 | (uint32_t)p[w + 2] << 16 | (uint32_t)p[w + 3] << 8 | p[w + 4];
                uint32_t max = ty == 'Q' || ty == 'P' || ty == 'B' ? PGFE_MSG_MAX : ty == 'd' ? PGFE_COPY_DATA_MAX : PGFE_SMALL_MAX;
                if (len < 4 || len - 4 > max) break;
                size_t have = n - w - 5 < (size_t)len - 4 ? n - w - 5 : (size_t)len - 4;
                if (ty == 'd') imdbw_put(&ref, p + w + 5, have); /* (a CopyData streamed: its arrived part framed) */
                if (have < (size_t)len - 4) break;
                w += 1 + (size_t)len;
            }
            if (!got.err && !cd.err && !ref.err && (cd.len > ref.len || (cd.len && memcmp(cd.p, ref.p, cd.len)))) abort();
            imdbw_buf_free(&ref);
        }
        imdbw_buf_free(&cd);
        size_t on;
        const uint8_t *op = pgfe_out_peek(f, &on);
        v3_whole(op, on); /* its errors (the FATAL of a malformed stream) whole messages */
        imdbw_buf_free(&got);
        pgfe_free(f);
        break;
    }
    case 4: {
        static pgfe_parse pp;
        if (n > UINT32_MAX || pgfe_parse_get(p, (uint32_t)n, &pp, &e)) break;
        name_ok(pp.name);
        size_t nl = strlen(pp.name);
        if ((const uint8_t *)pp.query != p + nl + 1 || pp.ntypes > IMDB_MAX_PARAMS) abort();
        uint8_t *b = malloc(n);
        if (!b) break;
        size_t o = 0;
        memcpy(b, pp.name, nl + 1), o += nl + 1;
        memcpy(b + o, pp.query, pp.qlen), o += pp.qlen, b[o++] = 0;
        b[o++] = (uint8_t)(pp.ntypes >> 8), b[o++] = (uint8_t)pp.ntypes;
        for (uint16_t i = 0; i < pp.ntypes; i++) be32(b + o, pp.oids[i]), o += 4;
        if (o != n || memcmp(b, p, n)) abort();
        free(b);
        break;
    }
    case 5: {
        static pgfe_bind bd;
        if (n > UINT32_MAX || pgfe_bind_get(p, (uint32_t)n, &bd, &e)) break;
        name_ok(bd.portal), name_ok(bd.stmt);
        if (bd.nv > IMDB_MAX_PARAMS) abort();
        for (uint16_t i = 0; i < bd.nv; i++) {
            if (bd.len[i] < -1 || (bd.len[i] == -1) != !bd.val[i]) abort();
            if (bd.val[i] && (bd.val[i] < p || (size_t)(bd.val[i] - p) + (size_t)bd.len[i] > n)) abort();
        }
        break;
    }
    case 6: {
        char kind, name[64];
        if (n > UINT32_MAX || pgfe_target_get(p, (uint32_t)n, &kind, name, &e)) break;
        name_ok(name);
        if ((kind != 'S' && kind != 'P') || n != strlen(name) + 2 || p[0] != (uint8_t)kind || memcmp(p + 1, name, n - 1)) abort();
        break;
    }
    case 7: {
        char name[64];
        int32_t mx = 0;
        if (n > UINT32_MAX || pgfe_execute_get(p, (uint32_t)n, name, &mx, &e)) break;
        name_ok(name);
        size_t nl = strlen(name);
        uint8_t t[4];
        be32(t, (uint32_t)mx);
        if (n != nl + 5 || memcmp(p, name, nl + 1) || memcmp(p + nl + 1, t, 4)) abort();
        break;
    }
    case 8: {
        static const uint32_t oids[] = {16, 17, 20, 21, 23, 25, 700, 701, 1082, 1083, 1114, 1184, 1186, 1700, 2950, 0, 114};
        static const uint8_t wt[] = {IMDBW_T_BOOL, IMDBW_T_BYTEA, IMDBW_T_INT64, IMDBW_T_INT64, IMDBW_T_INT64, IMDBW_T_TEXT,
                                     IMDBW_T_FLOAT64, IMDBW_T_FLOAT64, IMDBW_T_DATE, IMDBW_T_TIME, IMDBW_T_TIMESTAMP,
                                     IMDBW_T_TIMESTAMPTZ, IMDBW_T_INTERVAL, IMDBW_T_DECIMAL, IMDBW_T_UUID, IMDBW_T_TEXT, 0};
        if (!n) break;
        size_t k = p[0] % (sizeof oids / sizeof *oids);
        const uint8_t *b = p + 1;
        uint32_t bn = (uint32_t)(n - 1);
        imdb_value v;
        imdb_err e2 = {0};
        if (pgfe_bin_param(oids[k], b, bn, &v, &e2)) break;
        if (!wt[k]) abort(); /* an OID with no binary form taken */
        imdbw_value w;
        memset(&w, 0, sizeof w);
        w.type = wt[k];
        if (v.type == IMDB_T_DECIMAL) w.d = imdb_dec_value(&v), w.scale = v.scale;
        else if (v.type == IMDB_T_DATE) w.day = (int32_t)v.i;
        else if (v.type == IMDB_T_INTERVAL) w.i = v.i, w.day = v.iv.day, w.mon = v.iv.mon;
        else if (v.type == IMDB_T_TEXT || v.type == IMDB_T_BYTEA || v.type == IMDB_T_UUID) w.s = v.s, w.len = v.len;
        else if (v.type == IMDB_T_FLOAT64 && oids[k] == 701)
            for (int j = 0; j < 8; j++) w.f = w.f << 8 | b[j];
        else w.i = v.i;
        if (v.type == IMDB_T_FLOAT64 && oids[k] == 700) break; /* widened: its own bytes are a float4's */
        imdbw_col col;
        memset(&col, 0, sizeof col);
        col.type = wt[k], col.precision = oids[k] == 21 ? 16 : oids[k] == 23 ? 32 : 0;
        imdbw_buf o;
        imdbw_buf_init(&o);
        pgfe_bin(&w, &col, &o);
        if (o.err) abort();
        if (v.type == IMDB_T_DECIMAL) { /* the value and scale again (an input may hold zero groups the encoding drops) */
            imdb_value v2;
            if (pgfe_bin_param(1700, o.p, (uint32_t)o.len, &v2, &e2) || v2.scale != v.scale || imdb_dec_value(&v2) != imdb_dec_value(&v))
                abort();
        } else if (o.len != bn || (bn && memcmp(o.p, b, bn))) {
            abort();
        }
        imdbw_buf_free(&o);
        break;
    }
    case 3: {
        size_t piece = n ? (size_t)p[0] % 64 + 1 : 1;
        pgfe *f = pgfe_new(1, 2, "u", "a", false);
        if (!f) break;
        imdbw_buf out;
        imdbw_buf_init(&out);
        size_t at = 1;
        while (at < n && !pgfe_failed(f)) {
            size_t k = piece < n - at ? piece : n - at;
            size_t took = pgfe_out_feed(f, p + at, k);
            size_t on;
            const uint8_t *op = pgfe_out_peek(f, &on);
            imdbw_put(&out, op, on);
            pgfe_out_drop(f, on);
            if (!took && !pgfe_failed(f)) abort(); /* the output drained: input is taken */
            at += took;
        }
        if (!pgfe_failed(f)) v3_whole(out.p, out.len);
        imdbw_buf_free(&out);
        pgfe_free(f);
        break;
    }
    }
    if (imdbw_live_blocks() != live) abort(); /* a block of the wire's left */
    return 0;
}
