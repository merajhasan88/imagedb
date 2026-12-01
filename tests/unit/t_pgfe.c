/* N2a slice 1: server/pgfe.c, the PostgreSQL protocol's pieces apart from the server: each type's text output against
 * PostgreSQL 14's (the libpq smoke in build/oracle holds them to a running PostgreSQL), the OIDs and tags, the startup's
 * every rule, SCRAM against RFC 7677's exchange, and both streams fed in pieces of every size. */
#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>

#include "../../server/pgfe.h"
#include "../../src/scram.h"
#include "../../src/sql.h"
#include "../../src/sql_internal.h"
#include "test.h"

static void text_is(const imdbw_value *v, const char *want, int line)
{
    imdbw_buf b;
    imdbw_buf_init(&b);
    pgfe_text(v, &b);
    if (b.err || b.len != strlen(want) || memcmp(b.p, want, b.len)) {
        char m[300];
        snprintf(m, sizeof m, "line %d: %.*s, want %s", line, (int)b.len, b.p ? (const char *)b.p : "", want);
        test_fail(__FILE__, line, m);
    }
    imdbw_buf_free(&b);
}
#define TXT(v, w) text_is(&(v), (w), __LINE__)

static imdbw_value iv(uint8_t t) { return (imdbw_value){.type = t}; }

static void t_pgfe_text(void)
{
    imdbw_value v = iv(IMDBW_T_INT64);
    v.i = INT64_MIN, TXT(v, "-9223372036854775808");
    v.i = 42, TXT(v, "42");
    v = iv(IMDBW_T_BOOL), v.i = 1, TXT(v, "t");
    v.i = 0, TXT(v, "f");
    static const struct { double d; const char *t; } fl[] = {
        {1.5, "1.5"}, {0.1, "0.1"}, {-0.5, "-0.5"}, {100, "100"}, {1e15, "1e+15"}, {123456789012345.0, "123456789012345"},
        {1e-5, "1e-05"}, {0.0001, "0.0001"}, {1e300, "1e+300"}, {0, "0"}, {1.0 / 3, "0.3333333333333333"}, {2.5e-310, "2.5e-310"},
        {-1e100, "-1e+100"}, {12345.678, "12345.678"},
    };
    for (size_t i = 0; i < sizeof fl / sizeof *fl; i++) {
        v = iv(IMDBW_T_FLOAT64);
        memcpy(&v.f, &fl[i].d, 8);
        TXT(v, fl[i].t);
    }
    v = iv(IMDBW_T_DECIMAL), v.scale = 2, v.d = 150, TXT(v, "1.50");
    v.d = -7, TXT(v, "-0.07");
    v.d = 0, TXT(v, "0.00");
    v.scale = 0, v.d = (__int128)1 << 100, TXT(v, "1267650600228229401496703205376");
    v.scale = 37, v.d = 5, TXT(v, "0.0000000000000000000000000000000000005");
    v = iv(IMDBW_T_TIMESTAMP), v.i = 1764000000000000LL, TXT(v, "2025-11-24 16:00:00");
    v.i = 500000, TXT(v, "1970-01-01 00:00:00.5");
    v.i = -1, TXT(v, "1969-12-31 23:59:59.999999");
    v.i = -62135596800000000LL, TXT(v, "0001-01-01 00:00:00");
    v = iv(IMDBW_T_TIMESTAMPTZ), v.i = 1764000000123000LL, TXT(v, "2025-11-24 16:00:00.123+00");
    v = iv(IMDBW_T_DATE), v.day = 0, TXT(v, "1970-01-01");
    v.day = 11016, TXT(v, "2000-02-29");
    v.day = -719162, TXT(v, "0001-01-01");
    v.day = 2932896, TXT(v, "9999-12-31");
    v = iv(IMDBW_T_TIME), v.i = 0, TXT(v, "00:00:00");
    v.i = 86399999999LL, TXT(v, "23:59:59.999999");
    v.i = 3723000000LL, TXT(v, "01:02:03");
    static const uint8_t u16[16] = {0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0, 1, 2, 3, 4, 5, 6, 7};
    v = iv(IMDBW_T_UUID), v.s = u16, v.len = 16, TXT(v, "12345678-9abc-def0-0001-020304050607");
    v = iv(IMDBW_T_BYTEA), v.s = (const uint8_t *)"\x00\xff", v.len = 2, TXT(v, "\\x00ff");
    v.len = 0, TXT(v, "\\x");
    v = iv(IMDBW_T_TEXT), v.s = (const uint8_t *)"h\xc3\xa9", v.len = 3, TXT(v, "h\xc3\xa9");
    static const struct { int32_t mon, day; int64_t us; const char *t; } ivs[] = {
        {0, 1, 0, "1 day"}, {0, -1, 7200000000LL, "-1 days +02:00:00"}, {1, 0, 0, "1 mon"}, {2, 0, 0, "2 mons"},
        {0, 0, 0, "00:00:00"}, {-14, 0, 0, "-1 years -2 mons"}, {11, 0, 0, "11 mons"}, {0, 0, -14706000000LL, "-04:05:06"},
        {0, 1, -14706000000LL, "1 day -04:05:06"}, {0, -1, 14706000000LL, "-1 days +04:05:06"}, {0, 0, 90000000000LL, "25:00:00"},
        {0, 0, 1500000, "00:00:01.5"}, {14, 3, 14706000000LL, "1 year 2 mons 3 days 04:05:06"}, {-1, 1, 0, "-1 mons +1 day"},
    };
    for (size_t i = 0; i < sizeof ivs / sizeof *ivs; i++) {
        v = iv(IMDBW_T_INTERVAL), v.mon = ivs[i].mon, v.day = ivs[i].day, v.i = ivs[i].us;
        TXT(v, ivs[i].t);
    }
}

static void t_pgfe_oids_tags(void)
{
    static const struct { uint8_t type; uint16_t prec, scale; uint32_t oid; int16_t size; int32_t typmod; } k[] = {
        {IMDBW_T_INT64, 0, 0, 20, 8, -1},    {IMDBW_T_INT64, 16, 0, 21, 2, -1},  {IMDBW_T_INT64, 32, 0, 23, 4, -1},
        {IMDBW_T_FLOAT64, 0, 0, 701, 8, -1}, {IMDBW_T_BOOL, 0, 0, 16, 1, -1},    {IMDBW_T_TEXT, 0, 0, 25, -1, -1},
        {IMDBW_T_TEXT, 8, 0, 1043, -1, 12},  {IMDBW_T_DECIMAL, 10, 2, 1700, -1, (10 << 16 | 2) + 4},
        {IMDBW_T_DECIMAL, 0, 0, 1700, -1, -1}, {IMDBW_T_TIMESTAMP, 0, 0, 1114, 8, -1}, {IMDBW_T_TIMESTAMPTZ, 0, 0, 1184, 8, -1},
        {IMDBW_T_DATE, 0, 0, 1082, 4, -1},   {IMDBW_T_TIME, 0, 0, 1083, 8, -1},  {IMDBW_T_UUID, 0, 0, 2950, 16, -1},
        {IMDBW_T_BYTEA, 0, 0, 17, -1, -1},   {IMDBW_T_INTERVAL, 0, 0, 1186, 16, -1}, {IMDBW_T_ENUM, 0, 0, 25, -1, -1},
        {IMDBW_T_NONE, 0, 0, 25, -1, -1},
    };
    for (size_t i = 0; i < sizeof k / sizeof *k; i++) {
        imdbw_col c;
        memset(&c, 0, sizeof c);
        c.type = k[i].type, c.precision = k[i].prec, c.scale = k[i].scale;
        int16_t size;
        int32_t typmod;
        CHECK(pgfe_oid(&c, &size, &typmod) == k[i].oid && size == k[i].size && typmod == k[i].typmod);
    }
    static const struct { const char *verb; uint64_t n; const char *tag; } t[] = {
        {"SELECT", 3, "SELECT 3"}, {"INSERT", 1, "INSERT 0 1"}, {"UPDATE", 0, "UPDATE 0"}, {"DELETE", 7, "DELETE 7"},
        {"COPY", 12, "COPY 12"}, {"CREATE TABLE", 0, "CREATE TABLE"}, {"BEGIN", 0, "BEGIN"}, {"", 0, ""},
        {"TRUNCATE TABLE", 9, "TRUNCATE TABLE"}, /* s94: PostgreSQL's tag carries no count */
    };
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        char out[64];
        pgfe_tag(t[i].verb, t[i].n, out, sizeof out);
        CHECK(!strcmp(out, t[i].tag));
    }
    for (int kind = 1; kind < ST__END; kind++) { /* every statement kind has its verb, an empty one an empty statement's alone */
        const char *vb = imdb_stmt_verb(kind);
        CHECK(vb && (!!vb[0] || kind == ST_EMPTY));
    }
    CHECK(!imdb_stmt_verb(0) && !imdb_stmt_verb(ST__END));
}

/* a startup packet's bytes after its length word */
static size_t startup(uint8_t *p, uint32_t code, const char *const *kv, size_t n)
{
    size_t o = 0;
    p[o++] = (uint8_t)(code >> 24), p[o++] = (uint8_t)(code >> 16), p[o++] = (uint8_t)(code >> 8), p[o++] = (uint8_t)code;
    for (size_t i = 0; i < n; i++) {
        memcpy(p + o, kv[i], strlen(kv[i]) + 1);
        o += strlen(kv[i]) + 1;
    }
    p[o++] = 0;
    return o;
}

static void t_pgfe_startup(void)
{
    uint8_t p[8192];
    pgfe_startup st;
    imdb_err e = {0};
    static const char *const ok[] = {"user", "alice", "database", "imagedb", "application_name", "psql", "client_encoding", "UTF8",
                                     "DateStyle", "ISO"};
    size_t n = startup(p, PGFE_PROTO_30, ok, 10);
    CHECK(pgfe_startup_get(p, (uint32_t)n, &st, &e) == 0 && !strcmp(st.user, "alice") && !strcmp(st.database, "imagedb") &&
          st.nset == 2 && !strcmp(st.setn[0], "application_name") && !strcmp(st.setv[0], "psql") && st.setvl[0] == 4 &&
          !strcmp(st.setn[1], "DateStyle") && !strcmp(st.setv[1], "ISO")); /* slice 3b: settings framed, as they came */
    /* slice 3b: client_encoding by PostgreSQL's clean rule, its name in any case (asyncpg's 'utf-8', npgsql's UTF8); a zone's
     * value kept as written; a setting named twice in two cases refused; the bounds */
    static const char *const enc[] = {"user", "a", "CLIENT_ENCODING", "'utf-8'", "TimeZone", "America/New_York"};
    n = startup(p, PGFE_PROTO_30, enc, 6);
    CHECK(pgfe_startup_get(p, (uint32_t)n, &st, &e) == 0 && st.nset == 1 && !strcmp(st.setv[0], "America/New_York"));
    static const char *const twice[] = {"user", "a", "timezone", "UTC", "TimeZone", "UTC"};
    n = startup(p, PGFE_PROTO_30, twice, 6);
    imdb_err e2 = {0};
    CHECK(pgfe_startup_get(p, (uint32_t)n, &st, &e2) != 0);
    {
        char nm[PGFE_STARTUP_SETS + 1][8];
        const char *kv[2 + 2 * (PGFE_STARTUP_SETS + 1)] = {"user", "a"};
        for (int i = 0; i <= PGFE_STARTUP_SETS; i++) snprintf(nm[i], sizeof nm[i], "s%d", i), kv[2 + 2 * i] = nm[i], kv[3 + 2 * i] = "1";
        n = startup(p, PGFE_PROTO_30, kv, 2 + 2 * PGFE_STARTUP_SETS);
        imdb_err e3 = {0};
        CHECK(pgfe_startup_get(p, (uint32_t)n, &st, &e3) == 0 && st.nset == PGFE_STARTUP_SETS); /* at the bound: taken */
        n = startup(p, PGFE_PROTO_30, kv, 2 + 2 * (PGFE_STARTUP_SETS + 1));
        CHECK(pgfe_startup_get(p, (uint32_t)n, &st, &e3) == IMDB_ERR_LIMIT); /* one past it */
        char lname[65], lval[PGFE_SET_VALUE + 1];
        memset(lname, 'n', 64), lname[64] = 0;
        memset(lval, 'v', PGFE_SET_VALUE), lval[PGFE_SET_VALUE] = 0;
        const char *ln[] = {"user", "a", lname, "1"}, *lv[] = {"user", "a", "x", lval};
        n = startup(p, PGFE_PROTO_30, ln, 4);
        CHECK(pgfe_startup_get(p, (uint32_t)n, &st, &e3) != 0); /* a name of 64 bytes */
        n = startup(p, PGFE_PROTO_30, lv, 4);
        CHECK(pgfe_startup_get(p, (uint32_t)n, &st, &e3) != 0); /* a value of PGFE_SET_VALUE bytes */
        lval[PGFE_SET_VALUE - 1] = 0;
        n = startup(p, PGFE_PROTO_30, lv, 4);
        CHECK(pgfe_startup_get(p, (uint32_t)n, &st, &e3) == 0 && st.setvl[0] == PGFE_SET_VALUE - 1); /* one under: taken */
    }
    /* slice 3b: options as PostgreSQL 14 reads them: -c NAME=VALUE, -cNAME=VALUE, --NAME=VALUE (a dash an underscore), a
     * backslash taking the next byte, a later one of a name replacing an earlier, each before the pairs (a pair wins) */
    {
        static const char *const o1[] = {"user", "a", "TimeZone", "Europe/Paris", "options",
                                         " -c datestyle=ISO,\\ DMY\t-capplication_name=x --search-path=s -c application_name=y "};
        n = startup(p, PGFE_PROTO_30, o1, 6);
        imdb_err e4 = {0};
        CHECK(pgfe_startup_get(p, (uint32_t)n, &st, &e4) == 0 && st.nset == 4);
        CHECK(!strcmp(st.setn[0], "datestyle") && !strcmp(st.setv[0], "ISO, DMY") && st.setvl[0] == 8);
        CHECK(!strcmp(st.setn[1], "application_name") && !strcmp(st.setv[1], "y"));
        CHECK(!strcmp(st.setn[2], "search_path") && !strcmp(st.setv[2], "s"));
        CHECK(!strcmp(st.setn[3], "TimeZone") && !strcmp(st.setv[3], "Europe/Paris"));
        static const char *const o2[] = {"user", "a", "options", "-c timezone=UTC", "TIMEZONE", "Asia/Tokyo"};
        n = startup(p, PGFE_PROTO_30, o2, 6);
        CHECK(pgfe_startup_get(p, (uint32_t)n, &st, &e4) == 0 && st.nset == 2 && !strcmp(st.setv[0], "UTC") &&
              !strcmp(st.setv[1], "Asia/Tokyo")); /* the options' first, wherever they came: the pair wins */
        static const char *const o3[] = {"user", "a", "options", "  "};
        n = startup(p, PGFE_PROTO_30, o3, 4);
        CHECK(pgfe_startup_get(p, (uint32_t)n, &st, &e4) == 0 && st.nset == 0);
        static const char *const ob[][2] = {{"options", "-c"}, {"options", "-c x"}, {"options", "--=v"}, {"options", "-d 5"},
                                            {"options", "x=1"}, {"options", "-c x=1 -c"}};
        for (size_t k = 0; k < sizeof ob / sizeof *ob; k++) {
            const char *kv[] = {"user", "a", ob[k][0], ob[k][1]};
            n = startup(p, PGFE_PROTO_30, kv, 4);
            imdb_err e5 = {0};
            CHECK(pgfe_startup_get(p, (uint32_t)n, &st, &e5) != 0);
        }
        static const char *const o4[] = {"user", "a", "options", "-c a=1", "options", "-c b=2"};
        n = startup(p, PGFE_PROTO_30, o4, 6);
        CHECK(pgfe_startup_get(p, (uint32_t)n, &st, &e4) != 0); /* options twice */
    }
    uint8_t q[16] = {0x04, 0xd2, 0x16, 0x2f};
    CHECK(pgfe_startup_get(q, 4, &st, &e) == 0 && st.code == PGFE_SSL_REQUEST);
    uint8_t c[12] = {0x04, 0xd2, 0x16, 0x2e, 0, 0, 0, 7, 0xde, 0xad, 0xbe, 0xef};
    CHECK(pgfe_startup_get(c, 12, &st, &e) == 0 && st.code == PGFE_CANCEL_REQUEST && st.cancel_pid == 7 && st.cancel_key == 0xdeadbeefu);
    static const char *const bad[][4] = {
        {"database", "x", NULL, NULL},          /* no user */
        {"user", "", NULL, NULL},               /* an empty user */
        {"user", "a", "user", "b"},             /* a name twice */
        {"user", "a", "client_encoding", "LATIN1"}, {"user", "a", "options", "-B 8"}, {"user", "a", "replication", "true"},
        {"user", "a", "_pq_.x", "1"},
    };
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        size_t k = bad[i][2] ? 4 : 2;
        n = startup(p, PGFE_PROTO_30, bad[i], k);
        imdb_err eb = {0};
        CHECK(pgfe_startup_get(p, (uint32_t)n, &st, &eb) != 0);
    }
    n = startup(p, PGFE_PROTO_30, ok, 2);
    imdb_err eb = {0};
    CHECK(pgfe_startup_get(p, (uint32_t)n - 1, &st, &eb) != 0); /* not ended by its NUL */
    p[n] = 'x';
    CHECK(pgfe_startup_get(p, (uint32_t)n + 1, &st, &eb) != 0); /* a byte past its end */
    n = startup(p, 0x00020000, ok, 2);
    CHECK(pgfe_startup_get(p, (uint32_t)n, &st, &eb) == IMDB_ERR_UNSUPPORTED); /* protocol 2 */
    CHECK(pgfe_startup_get(q, 8, &st, &eb) != 0);                               /* a request with trailing bytes */
    CHECK(pgfe_startup_get(p, PGFE_STARTUP_MAX, &st, &eb) != 0);                 /* past the bound */
}

/* a SASLInitialResponse's body: the mechanism, its NUL, the message's length, the message */
static size_t sasl_init(uint8_t *out, const char *mech, const char *msg)
{
    size_t o = strlen(mech) + 1, n = strlen(msg);
    memcpy(out, mech, o);
    out[o] = (uint8_t)(n >> 24), out[o + 1] = (uint8_t)(n >> 16), out[o + 2] = (uint8_t)(n >> 8), out[o + 3] = (uint8_t)n;
    memcpy(out + o + 4, msg, n);
    return o + 4 + n;
}

/* RFC 7677 §3's exchange: user "user", password "pencil", the client's nonce and the server's, salt and 4096 iterations */
static void t_pgfe_scram(void)
{
    imdb_err e = {0};
    imdb_scram v;
    uint8_t salt[16];
    static const uint8_t salt_b[] = {0x5b, 0x6d, 0x99, 0x68, 0x9d, 0x12, 0x35, 0x8e, 0xec, 0xa0, 0x4b, 0x14, 0x12, 0x36, 0xfa, 0x81};
    memcpy(salt, salt_b, 16); /* W22ZaJ0SNY7soEsUEjb6gQ== */
    CHECK(imdb_scram_make("pencil", 6, 4096, salt, 16, &v, &e) == 0);
    uint8_t first[256];
    size_t fn = sasl_init(first, "SCRAM-SHA-256", "n,,n=user,r=rOprNGfwEbeRWgbNEkqO");
    pgfe_scram st;
    CHECK(pgfe_scram_first(&st, first, fn, salt, 16, 4096, NULL, &e) == 0);
    /* the RFC's server nonce in this exchange's place (the server's own is fresh) */
    snprintf(st.nonce, sizeof st.nonce, "%s", "rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0");
    st.flen = (size_t)snprintf(st.first, sizeof st.first, "r=%s,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096", st.nonce);
    static const char fin[] = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
    bool proven = false;
    char sfinal[64];
    CHECK(pgfe_scram_final(&st, (const uint8_t *)fin, sizeof fin - 1, v.stored, v.server, &proven, sfinal, &e) == 0 && proven);
    CHECK(!strcmp(sfinal, "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="));
    /* a wrong proof (one character): parsed, not proven */
    char bad[sizeof fin];
    memcpy(bad, fin, sizeof fin);
    bad[sizeof fin - 3] = bad[sizeof fin - 3] == 'Q' ? 'A' : 'Q';
    imdb_err e2 = {0};
    int rc = pgfe_scram_final(&st, (const uint8_t *)bad, sizeof fin - 1, v.stored, v.server, &proven, sfinal, &e2);
    CHECK(rc != 0 || !proven); /* a changed last character may break the canonical encoding: refused either way */
    /* the gs2 header's every refusal; the nonce's; trailing attributes */
    static const char *const refused[][2] = {{"SCRAM-SHA-256", "p=tls-server-end-point,,n=,r=x"}, {"SCRAM-SHA-256", "n,a=x,n=,r=x"},
                                             {"SCRAM-SHA-1", "n,,n=,r=abc"}, {"SCRAM-SHA-256", "n,,n=user,r=abc,m=xy"},
                                             {"SCRAM-SHA-256", "n,,r=abc"}, {"SCRAM-SHA-256", "n,,n=user,r="}};
    for (size_t i = 0; i < sizeof refused / sizeof *refused; i++) {
        imdb_err er = {0};
        uint8_t m[256];
        size_t mn = sasl_init(m, refused[i][0], refused[i][1]);
        CHECK(pgfe_scram_first(&st, m, mn, salt, 16, 4096, NULL, &er) != 0);
    }
}

/* N2a slice 3b: SCRAM-SHA-256-PLUS (tls-server-end-point) at the codec: the exchange's proof and the server's signature
 * computed by OpenSSL (PBKDF2, HMAC, SHA-256) as the oracle over c= the gs2 header and the endpoint; PostgreSQL 14's
 * refusals and codes (raw/rawtls-pg.out, rawtls-pg2.out), each binding refusal marked bindref; every byte of the final
 * message flipped never proven */
static void b64o(const uint8_t *in, size_t n, char *out) { EVP_EncodeBlock((unsigned char *)out, in, (int)n); }

static void t_pgfe_scram_plus(void)
{
    imdb_err e = {0};
    imdb_scram v;
    uint8_t salt[16] = {9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2, 3, 4, 5, 6}, ep[32];
    for (int i = 0; i < 32; i++) ep[i] = (uint8_t)(i * 7 + 3);
    CHECK(imdb_scram_make("pencil", 6, 4096, salt, 16, &v, &e) == 0);
    static const char gs2[] = "p=tls-server-end-point,,", bare[] = "n=,r=clientnonce123";
    char cf[128];
    snprintf(cf, sizeof cf, "%s%s", gs2, bare);
    uint8_t first[256];
    size_t fn = sasl_init(first, "SCRAM-SHA-256-PLUS", cf);
    pgfe_scram st;
    CHECK(pgfe_scram_first(&st, first, fn, salt, 16, 4096, ep, &e) == 0 && st.plus && st.glen == 24 && !memcmp(st.cbind, ep, 32));
    /* the oracle: c=base64(gs2 || ep), the AuthMessage, the proof and the server's signature */
    uint8_t cin[56], sp[32], ck[32], sk[32], stored[32], cs[32], ss[32], proof[32];
    memcpy(cin, gs2, 24), memcpy(cin + 24, ep, 32);
    char c64[80], p64[48], s64[48], without[256], am[1024], fin[512];
    b64o(cin, sizeof cin, c64);
    snprintf(without, sizeof without, "c=%s,r=%s", c64, st.nonce);
    snprintf(am, sizeof am, "%s,%s,%s", bare, st.first, without);
    PKCS5_PBKDF2_HMAC("pencil", 6, salt, 16, 4096, EVP_sha256(), 32, sp);
    unsigned int ml;
    HMAC(EVP_sha256(), sp, 32, (const unsigned char *)"Client Key", 10, ck, &ml);
    HMAC(EVP_sha256(), sp, 32, (const unsigned char *)"Server Key", 10, sk, &ml);
    SHA256(ck, 32, stored);
    CHECK(!memcmp(stored, v.stored, 32) && !memcmp(sk, v.server, 32)); /* (the verifier the engine made, OpenSSL's) */
    HMAC(EVP_sha256(), stored, 32, (const unsigned char *)am, strlen(am), cs, &ml);
    HMAC(EVP_sha256(), sk, 32, (const unsigned char *)am, strlen(am), ss, &ml);
    for (int i = 0; i < 32; i++) proof[i] = ck[i] ^ cs[i];
    b64o(proof, 32, p64), b64o(ss, 32, s64);
    snprintf(fin, sizeof fin, "%s,p=%s", without, p64);
    bool proven = false;
    char sfinal[64], want[64];
    snprintf(want, sizeof want, "v=%s", s64);
    pgfe_scram keep = st;
    CHECK(pgfe_scram_final(&st, (const uint8_t *)fin, strlen(fin), v.stored, v.server, &proven, sfinal, &e) == 0 && proven &&
          !strcmp(sfinal, want));
    /* every byte of the final flipped: never proven */
    size_t fl = strlen(fin);
    int never = 1;
    for (size_t i = 0; i < fl; i++) {
        char b[512];
        memcpy(b, fin, fl);
        b[i] ^= 0x01;
        pgfe_scram s2 = keep;
        imdb_err e2 = {0};
        bool p2 = false;
        if (pgfe_scram_final(&s2, (const uint8_t *)b, fl, v.stored, v.server, &p2, sfinal, &e2) == 0 && p2) never = 0;
    }
    CHECK(never);
    /* the final's binding: c= of other bytes, any length, PLUS's 28000 "check failed" (bindref); plain's 08P01 */
    static const char *const cvals[] = {"cD10bHMtc2VydmVyLWVuZC1wb2ludCws", "biws", "eSws"};
    for (size_t i = 0; i < sizeof cvals / sizeof *cvals; i++) {
        char b[512];
        snprintf(b, sizeof b, "c=%s,r=%s,p=%s", cvals[i], keep.nonce, p64);
        pgfe_scram s2 = keep;
        imdb_err e2 = {0};
        bool p2 = true;
        CHECK(pgfe_scram_final(&s2, (const uint8_t *)b, strlen(b), v.stored, v.server, &p2, sfinal, &e2) != 0 && !p2 &&
              !strcmp(s2.code, "28000") && s2.bindref && !strcmp(e2.msg, "SCRAM channel binding check failed"));
    }
    /* the first message's verdicts with PLUS offered (ep) and not (NULL) */
    static const struct { const char *mech, *msg; bool offered; const char *code, *words; bool bindref; } no[] = {
        {"SCRAM-SHA-256", "y,,n=,r=abc", true, "28000", "SCRAM channel binding negotiation error", true},
        {"SCRAM-SHA-256-PLUS", "p=tls-unique,,n=,r=abc", true, "08P01", "unsupported SCRAM channel-binding type \"tls-unique\"", false},
        {"SCRAM-SHA-256-PLUS", "n,,n=,r=abc", true, "08P01", "malformed SCRAM message", false},
        {"SCRAM-SHA-256", "p=tls-server-end-point,,n=,r=abc", true, "08P01", "malformed SCRAM message", false},
        {"SCRAM-SHA-256-PLUS", "p=tls-server-end-point,,n=,r=abc", false, "08P01", "client selected an invalid SASL authentication mechanism", false},
    };
    for (size_t i = 0; i < sizeof no / sizeof *no; i++) {
        uint8_t m[256];
        size_t mn = sasl_init(m, no[i].mech, no[i].msg);
        pgfe_scram s2;
        imdb_err e2 = {0};
        CHECK(pgfe_scram_first(&s2, m, mn, salt, 16, 4096, no[i].offered ? ep : NULL, &e2) != 0 && !strcmp(s2.code, no[i].code) &&
              !strcmp(e2.msg, no[i].words) && s2.bindref == no[i].bindref);
    }
    /* y,, with no PLUS offered (a socket, a certificate that cannot bind): taken, its c= "eSws" */
    uint8_t m[256];
    size_t mn = sasl_init(m, "SCRAM-SHA-256", "y,,n=,r=abc");
    CHECK(pgfe_scram_first(&st, m, mn, salt, 16, 4096, NULL, &e) == 0 && !st.plus && st.glen == 3);
    /* n,, sent, y,,'s c= at the final: 08P01 "unexpected SCRAM channel-binding attribute" (no binding refused) */
    mn = sasl_init(m, "SCRAM-SHA-256", "n,,n=,r=abc");
    CHECK(pgfe_scram_first(&st, m, mn, salt, 16, 4096, ep, &e) == 0);
    char b[256];
    snprintf(b, sizeof b, "c=eSws,r=%s,p=%s", st.nonce, p64);
    imdb_err e3 = {0};
    CHECK(pgfe_scram_final(&st, (const uint8_t *)b, strlen(b), v.stored, v.server, &proven, sfinal, &e3) != 0 && !st.bindref &&
          !strcmp(st.code, "08P01") && !strcmp(e3.msg, "unexpected SCRAM channel-binding attribute in client-final-message"));
}

/* both streams: a v3 Q and X in pieces of every size become one QUERY frame (its statements the splitter's) and a
 * TERMINATE; IMDBWIR1 replies in pieces of every size become the v3 messages, the same bytes whatever the cut */
static size_t v3_msg(uint8_t *p, char type, const void *body, uint32_t n)
{
    p[0] = (uint8_t)type;
    uint32_t len = n + 4;
    p[1] = (uint8_t)(len >> 24), p[2] = (uint8_t)(len >> 16), p[3] = (uint8_t)(len >> 8), p[4] = (uint8_t)len;
    memcpy(p + 5, body, n);
    return 5 + n;
}

static void t_pgfe_streams(void)
{
    static const char q[] = "SELECT 1; SELECT 'a;b' AS c -- x;\n; INSERT INTO t VALUES (1)";
    uint8_t in[256];
    size_t n = v3_msg(in, 'Q', q, sizeof q);
    n += v3_msg(in + n, 'X', "", 0);
    for (size_t piece = 1; piece <= n; piece++) {
        pgfe *f = pgfe_new(7, 9, "alice", "t", false);
        CHECK(f != NULL);
        if (!f) return;
        uint8_t got[4096];
        size_t gl = 0;
        for (size_t at = 0; at < n; at += piece) {
            size_t k = piece < n - at ? piece : n - at;
            while (k && !pgfe_in_room(f) && pgfe_in_pending(f)) gl += pgfe_in_take(f, got + gl, sizeof got - gl);
            pgfe_in_feed(f, in + at, k);
        }
        while (pgfe_in_pending(f)) gl += pgfe_in_take(f, got + gl, sizeof got - gl);
        CHECK(pgfe_in_closed(f) && !pgfe_failed(f));
        /* the IMDBWIR1 frames: a QUERY of three statements (the splitter keeps a ; inside a literal and in a comment), a TERMINATE */
        size_t at = 0;
        int frames = 0;
        while (at + IMDBW_HEAD <= gl) {
            uint32_t len;
            uint8_t type;
            imdb_err e = {0};
            CHECK(imdbw_head_get(got + at, false, &len, &type, &e) == 0);
            imdbw_msg m;
            memset(&m, 0, sizeof m);
            CHECK(imdbw_msg_get(type, got + at + IMDBW_HEAD, len - 1, NULL, &m, &e) == 0);
            if (frames == 0) CHECK(type == IMDBW_QUERY && m.ntexts == 3 && m.texts[1].len == 26); /* the -- x; a comment */
            if (frames == 1) CHECK(type == IMDBW_TERMINATE);
            imdbw_msg_free(&m);
            at += IMDBW_HEAD + len - 1;
            frames++;
        }
        CHECK(frames == 2 && at == gl);
        pgfe_free(f);
    }
    /* outbound: SESSION, COLUMNS, ROWS, DONE, READY; then ERROR, READY */
    imdbw_buf w;
    imdbw_buf_init(&w);
    imdbw_msg ses = {.type = IMDBW_SESSION, .sid = 7};
    imdbw_msg_put(&w, &ses, NULL);
    imdbw_col cols[2];
    memset(cols, 0, sizeof cols);
    snprintf(cols[0].name, sizeof cols[0].name, "id"), cols[0].type = IMDBW_T_INT64;
    snprintf(cols[1].name, sizeof cols[1].name, "s"), cols[1].type = IMDBW_T_TEXT;
    imdbw_msg cm = {.type = IMDBW_COLUMNS, .cols = cols, .ncols = 2};
    imdbw_msg_put(&w, &cm, NULL);
    imdbw_rows rw;
    imdbw_rows_begin(&rw, &w, &cm);
    imdbw_value a = {.type = IMDBW_T_INT64, .i = 5}, s = {.type = IMDBW_T_TEXT, .s = (const uint8_t *)"x", .len = 1};
    imdbw_value nl = {.type = IMDBW_T_TEXT, .null = true};
    imdbw_rows_value(&rw, &a), imdbw_rows_value(&rw, &s), imdbw_rows_value(&rw, &a), imdbw_rows_value(&rw, &nl);
    imdbw_rows_end(&rw);
    imdbw_msg dn = {.type = IMDBW_DONE, .status = {(const uint8_t *)"SELECT 2", 8}, .count = 2};
    imdbw_msg_put(&w, &dn, NULL);
    imdbw_msg rd = {.type = IMDBW_READY, .state = IMDBW_IN_TXN};
    imdbw_msg_put(&w, &rd, NULL);
    imdbw_text et = {(const uint8_t *)"no table zz", 11};
    imdbw_msg er = {.type = IMDBW_ERROR, .code = (uint32_t)-IMDB_ERR_NOTFOUND, .texts = &et, .ntexts = 1};
    imdbw_sqlstate(er.code, 0, er.sqlstate); /* L2 */
    imdbw_msg_put(&w, &er, NULL);
    imdbw_msg_put(&w, &rd, NULL);
    CHECK(!w.err);
    imdbw_buf want;
    imdbw_buf_init(&want);
    for (size_t piece = 1; piece <= w.len; piece++) {
        pgfe *f = pgfe_new(7, 9, "alice", "t", false);
        if (!f) break;
        imdbw_buf out;
        imdbw_buf_init(&out);
        size_t at = 0;
        while (at < w.len) {
            size_t k = piece < w.len - at ? piece : w.len - at;
            at += pgfe_out_feed(f, w.p + at, k);
            size_t on;
            const uint8_t *op = pgfe_out_peek(f, &on);
            imdbw_put(&out, op, on);
            pgfe_out_drop(f, on);
        }
        CHECK(!pgfe_failed(f) && !pgfe_out_pending(f));
        if (piece == 1) {
            imdbw_put(&want, out.p, out.len);
        } else if (out.len != want.len || memcmp(out.p, want.p, out.len)) {
            test_fail(__FILE__, __LINE__, "the v3 bytes depend on how the frames were cut");
            piece = w.len;
        }
        imdbw_buf_free(&out);
        pgfe_free(f);
    }
    /* the v3 messages, in order: 13 S (PostgreSQL 14's set), K, Z I, T, D, D, C "SELECT 2", Z T, E (C 42704), Z T */
    static const char order[] = "SSSSSSSSSSSSSKZTDDCZEZ";
    size_t at = 0, k = 0;
    bool fine = true;
    while (at + 5 <= want.len && k < sizeof order - 1) {
        uint32_t len = (uint32_t)want.p[at + 1] << 24 | (uint32_t)want.p[at + 2] << 16 | (uint32_t)want.p[at + 3] << 8 | want.p[at + 4];
        fine = fine && want.p[at] == (uint8_t)order[k];
        if (want.p[at] == 'C') fine = fine && len == 13 && !memcmp(want.p + at + 5, "SELECT 2", 9);
        if (want.p[at] == 'D' && k == 17) fine = fine && len == 4 + 2 + 4 + 1 + 4; /* 5, then NULL as -1 */
        if (want.p[at] == 'E') fine = fine && memmem(want.p + at, len + 1, "C42704", 7) != NULL;
        if (want.p[at] == 'Z') fine = fine && want.p[at + 5] == (k == 14 ? 'I' : 'T');
        at += 1 + len, k++;
    }
    CHECK(fine && k == sizeof order - 1 && at == want.len);
    imdbw_buf_free(&want);
    imdbw_buf_free(&w);
}


/* PGCOPY: copy-in's messages. v3 bytes fed in pieces of piece bytes (pull's turn between: its frames taken whenever the
 * room is none), the IMDBWIR1 frames made: the COPY_DATA bytes joined in data (each frame's bytes at most dmax), the other
 * frames' types in kinds (D for a run of COPY_DATA, E COPY_DONE, F COPY_FAIL with its text in why, X TERMINATE, ? any
 * other); false when a frame failed to decode (never: every frame pgfe makes is the codec's) */
typedef struct cin_out {
    imdbw_buf data;
    char kinds[64];
    char why[IMDBW_MESSAGE_MAX + 1];
    uint32_t dmax;
    bool closed, failed;
    imdbw_buf out; /* the v3 bytes pgfe wrote back (a FATAL) */
} cin_out;

static bool cin_run(const uint8_t *in, size_t n, size_t piece, cin_out *o)
{
    memset(o, 0, sizeof *o);
    imdbw_buf_init(&o->data);
    imdbw_buf_init(&o->out);
    pgfe *f = pgfe_new(7, 9, "alice", "t", false);
    if (!f) return false;
    imdbw_buf got;
    imdbw_buf_init(&got);
    uint8_t tmp[65536];
    for (size_t at = 0; at < n; at += piece) {
        size_t k = piece < n - at ? piece : n - at;
        while (k && !pgfe_in_room(f) && pgfe_in_pending(f)) {
            size_t t = pgfe_in_take(f, tmp, sizeof tmp);
            imdbw_put(&got, tmp, t);
        }
        if (!pgfe_in_room(f)) break; /* closed, failed */
        /* the room bounds a read: a piece past it fed in parts */
        for (size_t d = 0; d < k;) {
            size_t r = pgfe_in_room(f);
            while (!r && pgfe_in_pending(f)) {
                size_t t = pgfe_in_take(f, tmp, sizeof tmp);
                imdbw_put(&got, tmp, t);
                r = pgfe_in_room(f);
            }
            if (!r) break;
            size_t e = k - d < r ? k - d : r;
            pgfe_in_feed(f, in + at + d, e);
            d += e;
        }
    }
    while (pgfe_in_pending(f)) {
        size_t t = pgfe_in_take(f, tmp, sizeof tmp);
        imdbw_put(&got, tmp, t);
    }
    o->closed = pgfe_in_closed(f), o->failed = pgfe_failed(f);
    size_t on;
    const uint8_t *op = pgfe_out_peek(f, &on);
    imdbw_put(&o->out, op, on);
    pgfe_free(f);
    bool ok = !got.err;
    size_t at = 0, nk = 0;
    while (ok && at + IMDBW_HEAD <= got.len) {
        uint32_t len;
        uint8_t type;
        imdb_err e = {0};
        imdbw_msg m;
        memset(&m, 0, sizeof m);
        if (got.p[at + 4] >= PGI_PARSE && got.p[at + 4] <= PGI_LAST) { /* the extended protocol's own, its body whole */
            len = (uint32_t)got.p[at] | (uint32_t)got.p[at + 1] << 8 | (uint32_t)got.p[at + 2] << 16 | (uint32_t)got.p[at + 3] << 24;
            if (len < 1 || at + IMDBW_HEAD + len - 1 > got.len) {
                ok = false;
                break;
            }
            if (nk + 1 < sizeof o->kinds) o->kinds[nk++] = '?';
            at += IMDBW_HEAD + len - 1;
            continue;
        }
        if (imdbw_head_get(got.p + at, false, &len, &type, &e) || at + IMDBW_HEAD + len - 1 > got.len ||
            imdbw_msg_get(type, got.p + at + IMDBW_HEAD, len - 1, NULL, &m, &e)) {
            ok = false;
            break;
        }
        char k = type == IMDBW_COPY_DATA ? 'D' : type == IMDBW_COPY_DONE ? 'E' : type == IMDBW_COPY_FAIL ? 'F' : type == IMDBW_TERMINATE ? 'X' : '?';
        if (type == IMDBW_COPY_DATA) {
            imdbw_put(&o->data, m.data, m.dlen);
            if (m.dlen > o->dmax) o->dmax = m.dlen;
        }
        if (type == IMDBW_COPY_FAIL && m.ntexts) snprintf(o->why, sizeof o->why, "%.*s", (int)m.texts[0].len, (const char *)m.texts[0].p);
        if ((k != 'D' || !nk || o->kinds[nk - 1] != 'D') && nk + 1 < sizeof o->kinds) o->kinds[nk++] = k;
        imdbw_msg_free(&m);
        at += IMDBW_HEAD + len - 1;
    }
    ok = ok && at == got.len;
    imdbw_buf_free(&got);
    return ok;
}

static void cin_free(cin_out *o)
{
    imdbw_buf_free(&o->data);
    imdbw_buf_free(&o->out);
}

/* an ErrorResponse among v3 bytes: its severity and SQLSTATE */
static bool v3_err(const imdbw_buf *b, const char *sev, const char *code)
{
    char s[32], c[16];
    snprintf(s, sizeof s, "S%s", sev), snprintf(c, sizeof c, "C%s", code);
    return b->len > 5 && b->p[0] == 'E' && memmem(b->p, b->len, s, strlen(s) + 1) && memmem(b->p, b->len, c, strlen(c) + 1);
}

static void t_pgfe_copy(void)
{
    /* the stream: CopyData cutting a row, an empty one, one of 40,000 bytes (past a read's room), CopyDone, CopyFail with a
     * reason past ASCII, Terminate; the COPY_DATA bytes the CopyData bodies joined, in every cut */
    uint8_t *big = malloc(40000), *in = malloc(41000);
    CHECK(big && in);
    if (!big || !in) {
        free(big), free(in);
        return;
    }
    for (int i = 0; i < 40000; i++) big[i] = (uint8_t)("0123456789,\n"[i % 12]);
    size_t n = v3_msg(in, 'd', "1,one\n2,tw", 10);
    n += v3_msg(in + n, 'd', "", 0);
    n += v3_msg(in + n, 'd', big, 40000);
    n += v3_msg(in + n, 'c', "", 0);
    static const char why[] = "the client gave up \xc3\xa9";
    n += v3_msg(in + n, 'f', why, sizeof why);
    n += v3_msg(in + n, 'X', "", 0);
    static const size_t pieces[] = {1, 2, 3, 4, 5, 6, 7, 9, 13, 64, 4095, 4096, 16383, 16384, 16385, 40000, 1u << 20};
    for (size_t pi = 0; pi < sizeof pieces / sizeof *pieces; pi++) {
        cin_out o;
        bool ok = cin_run(in, n, pieces[pi], &o);
        CHECK(ok && o.closed && !o.failed && !o.out.len);
        CHECK(!strcmp(o.kinds, "DEFX"));
        CHECK(o.data.len == 40010 && !memcmp(o.data.p, "1,one\n2,tw", 10) && !memcmp(o.data.p + 10, big, 40000));
        CHECK(!strcmp(o.why, why));
        CHECK(o.dmax <= 16384); /* never a CopyData held whole: each piece a read's room at most */
        cin_free(&o);
    }
    /* every cut of a small stream (each byte a feed of its own up to the whole): the same frames */
    {
        uint8_t sm[128];
        size_t sn = v3_msg(sm, 'd', "a,b\n", 4);
        sn += v3_msg(sm + sn, 'H', "", 0);
        sn += v3_msg(sm + sn, 'S', "", 0);
        sn += v3_msg(sm + sn, 'd', "c,d\n", 4);
        sn += v3_msg(sm + sn, 'c', "", 0);
        for (size_t piece = 1; piece <= sn; piece++) {
            cin_out o;
            CHECK(cin_run(sm, sn, piece, &o) && !o.closed && !o.failed);
            CHECK(!strcmp(o.kinds, "D??DE")); /* Flush and Sync the extended protocol's frames: the server ignores them in a COPY */
            CHECK(o.data.len == 8 && !memcmp(o.data.p, "a,b\nc,d\n", 8));
            cin_free(&o);
        }
    }
    /* the refusals: each a FATAL and the stream's end, nothing after it made */
    {
        struct {
            char type;
            const char *body;
            uint32_t len;
            const char *code;
        } bad[] = {
            {'c', "xy", 2, "08P01"},          /* CopyDone with a body (PostgreSQL ignores it: the codec's strictness) */
            {'f', "no nul", 6, "08P01"},      /* CopyFail's text not NUL-terminated */
            {'f', "a\0b", 4, "08P01"},        /* a NUL inside it */
            {'f', "", 0, "08P01"},            /* none at all */
            {'f', "\xff\xfe", 3, "22021"},    /* not UTF-8 */
        };
        for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
            uint8_t b[64];
            size_t bn = v3_msg(b, bad[i].type, bad[i].body, bad[i].len);
            bn += v3_msg(b + bn, 'd', "late", 4); /* never framed: the stream ended */
            cin_out o;
            CHECK(cin_run(b, bn, bn, &o) && o.closed && !o.failed);
            CHECK(!strcmp(o.kinds, "X") && !o.data.len && v3_err(&o.out, "FATAL", bad[i].code));
            cin_free(&o);
        }
        /* a CopyData's length past PostgreSQL's limit: refused at its header; at the limit: taken, its body awaited (a header
         * alone allocates nothing in proportion) */
        uint8_t h[10] = {'d'};
        uint32_t len = PGFE_COPY_DATA_MAX + 5;
        h[1] = (uint8_t)(len >> 24), h[2] = (uint8_t)(len >> 16), h[3] = (uint8_t)(len >> 8), h[4] = (uint8_t)len;
        cin_out o;
        CHECK(cin_run(h, 5, 5, &o) && o.closed && v3_err(&o.out, "FATAL", "08P01"));
        cin_free(&o);
        len = PGFE_COPY_DATA_MAX + 4;
        h[1] = (uint8_t)(len >> 24), h[2] = (uint8_t)(len >> 16), h[3] = (uint8_t)(len >> 8), h[4] = (uint8_t)len;
        memcpy(h + 5, "12345", 5);
        CHECK(cin_run(h, 10, 10, &o) && !o.closed && !o.failed && !strcmp(o.kinds, "D") && o.data.len == 5);
        cin_free(&o);
        /* a CopyFail's reason past IMDBW_MESSAGE_MAX: cut at a character */
        uint8_t *lf = malloc(2 * IMDBW_MESSAGE_MAX + 16);
        if (lf) {
            char *r = malloc(IMDBW_MESSAGE_MAX + 8);
            if (r) {
                memset(r, 'a', IMDBW_MESSAGE_MAX - 1);
                memcpy(r + IMDBW_MESSAGE_MAX - 1, "\xc3\xa9\xc3\xa9", 5); /* the é straddles the bound */
                size_t ln = v3_msg(lf, 'f', r, IMDBW_MESSAGE_MAX + 4);
                CHECK(cin_run(lf, ln, ln, &o) && !o.closed && !strcmp(o.kinds, "F") && strlen(o.why) == IMDBW_MESSAGE_MAX - 1);
                cin_free(&o);
                free(r);
            }
            free(lf);
        }
    }
    /* every byte of the small stream flipped three ways: whatever is taken is well-formed frames, nothing fails */
    {
        uint8_t sm[128], fl[128];
        size_t sn = v3_msg(sm, 'd', "a,b\n", 4);
        sn += v3_msg(sm + sn, 'd', "", 0);
        sn += v3_msg(sm + sn, 'c', "", 0);
        sn += v3_msg(sm + sn, 'f', "why", 4);
        static const uint8_t x[] = {0x01, 0x80, 0xff};
        for (size_t i = 0; i < sn; i++)
            for (size_t j = 0; j < sizeof x; j++) {
                memcpy(fl, sm, sn);
                fl[i] ^= x[j];
                for (size_t piece = 1; piece <= sn; piece += sn - 1) {
                    cin_out o;
                    CHECK(cin_run(fl, sn, piece, &o) && !o.failed);
                    cin_free(&o);
                }
            }
    }
    /* outbound: COPY_IN a CopyInResponse (text, no columns listed: COPY_IN carries none), in every cut */
    {
        imdbw_buf w;
        imdbw_buf_init(&w);
        imdbw_msg ci = {.type = IMDBW_COPY_IN};
        imdbw_msg_put(&w, &ci, NULL);
        imdbw_msg rd = {.type = IMDBW_READY, .state = IMDBW_IDLE};
        imdbw_msg dn = {.type = IMDBW_DONE, .status = {(const uint8_t *)"COPY 3", 6}, .count = 3};
        imdbw_msg_put(&w, &dn, NULL);
        imdbw_msg_put(&w, &rd, NULL);
        static const uint8_t want[] = {'G', 0, 0, 0, 7, 0, 0, 0, 'C', 0, 0, 0, 11, 'C', 'O', 'P', 'Y', ' ', '3', 0, 'Z', 0, 0, 0, 5, 'I'};
        for (size_t piece = 1; piece <= w.len; piece++) {
            pgfe *f = pgfe_new(7, 9, "alice", "t", false);
            if (!f) break;
            imdbw_buf out;
            imdbw_buf_init(&out);
            for (size_t at = 0; at < w.len;) {
                at += pgfe_out_feed(f, w.p + at, piece < w.len - at ? piece : w.len - at);
                size_t on;
                const uint8_t *op = pgfe_out_peek(f, &on);
                imdbw_put(&out, op, on);
                pgfe_out_drop(f, on);
            }
            CHECK(!pgfe_failed(f) && out.len == sizeof want && !memcmp(out.p, want, sizeof want));
            imdbw_buf_free(&out);
            pgfe_free(f);
        }
        imdbw_buf_free(&w);
    }
    /* integ I2: PGO_COPY's count in the next CopyInResponse (two columns, each format 0), used once: the COPY_IN after the
     * DONE lists none again; a PGO_COPY of another length, or past a row's columns, fails the translation */
    {
        imdbw_buf w;
        imdbw_buf_init(&w);
        static const uint8_t two[2] = {0, 2};
        pgfe_put_frame(&w, PGO_COPY, two, 2);
        imdbw_msg ci = {.type = IMDBW_COPY_IN};
        imdbw_msg dn = {.type = IMDBW_DONE, .status = {(const uint8_t *)"COPY 3", 6}, .count = 3};
        imdbw_msg_put(&w, &ci, NULL);
        imdbw_msg_put(&w, &dn, NULL);
        imdbw_msg_put(&w, &ci, NULL);
        static const uint8_t want[] = {'G', 0, 0, 0, 11, 0, 0, 2, 0, 0, 0, 0, 'C', 0, 0, 0, 11, 'C', 'O', 'P', 'Y', ' ', '3', 0,
                                       'G', 0, 0, 0, 7, 0, 0, 0};
        for (size_t piece = 1; piece <= w.len; piece++) {
            pgfe *f = pgfe_new(7, 9, "alice", "t", false);
            if (!f) break;
            imdbw_buf out;
            imdbw_buf_init(&out);
            for (size_t at = 0; at < w.len;) {
                at += pgfe_out_feed(f, w.p + at, piece < w.len - at ? piece : w.len - at);
                size_t on;
                const uint8_t *op = pgfe_out_peek(f, &on);
                imdbw_put(&out, op, on);
                pgfe_out_drop(f, on);
            }
            CHECK(!pgfe_failed(f) && out.len == sizeof want && !memcmp(out.p, want, sizeof want));
            imdbw_buf_free(&out);
            pgfe_free(f);
        }
        imdbw_buf_free(&w);
        static const uint8_t bad3[3] = {0, 2, 0}, past[2] = {0xff, 0xff};
        const uint8_t *bads[2] = {bad3, past};
        const uint32_t badn[2] = {3, 2};
        for (int k = 0; k < 2; k++) {
            imdbw_buf_init(&w);
            pgfe_put_frame(&w, PGO_COPY, bads[k], badn[k]);
            pgfe *f = pgfe_new(7, 9, "alice", "t", false);
            if (!f) break;
            size_t took = pgfe_out_feed(f, w.p, w.len);
            CHECK(took <= w.len && pgfe_failed(f));
            pgfe_free(f);
            imdbw_buf_free(&w);
        }
    }
    free(big), free(in);
}

/* slice 2b: the binary forms. PostgreSQL 14's own send bytes (pgx/pqbin's reference run: numeric_send, timestamp_send,
 * date_send, time_send, interval_send, float8send, int2/4/8send, uuid_send, bytea and text) decoded to their values, and
 * those values encoded back to the same bytes; every DECIMAL edge round-tripped; every refusal by its rule */
static uint32_t unhex(const char *h, uint8_t *o)
{
    uint32_t n = 0;
    for (; h[0] && h[1]; h += 2) {
        unsigned v;
        sscanf(h, "%2x", &v);
        o[n++] = (uint8_t)v;
    }
    return n;
}

/* decoded as oid, then encoded back by a column of wire type wt (precision prec): the same bytes */
static void bin_back(uint32_t oid, const char *hex, uint8_t wt, uint16_t prec, imdb_value *got, int line)
{
    uint8_t in[64];
    uint32_t n = unhex(hex, in);
    imdb_err e = {0};
    char m[300];
    if (pgfe_bin_param(oid, in, n, got, &e)) {
        snprintf(m, sizeof m, "line %d: OID %u %s refused: %s", line, oid, hex, e.msg);
        test_fail(__FILE__, line, m);
        return;
    }
    imdbw_value w;
    memset(&w, 0, sizeof w);
    w.type = wt;
    switch (got->type) {
    case IMDB_T_DECIMAL: w.d = imdb_dec_value(got), w.scale = got->scale; break;
    case IMDB_T_DATE: w.day = (int32_t)got->i; break;
    case IMDB_T_INTERVAL: w.i = got->i, w.day = got->iv.day, w.mon = got->iv.mon; break;
    case IMDB_T_UUID: case IMDB_T_BYTEA: case IMDB_T_TEXT: w.s = got->s, w.len = got->len; break;
    case IMDB_T_FLOAT64: { /* the double's bits (the engine holds its key) */
        uint64_t u;
        u = (uint64_t)in[0] << 56 | (uint64_t)in[1] << 48 | (uint64_t)in[2] << 40 | (uint64_t)in[3] << 32 | (uint64_t)in[4] << 24 |
            (uint64_t)in[5] << 16 | (uint64_t)in[6] << 8 | in[7];
        w.f = u;
        break;
    }
    default: w.i = got->i; break;
    }
    imdbw_col col;
    memset(&col, 0, sizeof col);
    col.type = wt, col.precision = prec;
    imdbw_buf b;
    imdbw_buf_init(&b);
    pgfe_bin(&w, &col, &b);
    if (b.err || b.len != n || memcmp(b.p, in, n)) {
        snprintf(m, sizeof m, "line %d: OID %u %s encoded back as %u bytes otherwise", line, oid, hex, (unsigned)b.len);
        test_fail(__FILE__, line, m);
    }
    imdbw_buf_free(&b);
}
#define BACK(oid, hex, wt, prec, v) bin_back((oid), (hex), (wt), (prec), &(v), __LINE__)

static void bin_refused(uint32_t oid, const char *hex, int want, int line)
{
    uint8_t in[96];
    uint32_t n = unhex(hex, in);
    imdb_value v;
    imdb_err e = {0};
    int rc = pgfe_bin_param(oid, in, n, &v, &e);
    if (rc != want) {
        char m[200];
        snprintf(m, sizeof m, "line %d: OID %u %s gave %d, want %d", line, oid, hex, rc, want);
        test_fail(__FILE__, line, m);
    }
}
#define REFUSED(oid, hex) bin_refused((oid), (hex), IMDB_ERR_INVALID, __LINE__)

/* s88 (J): a TIMESTAMPTZ's text at an offset (PostgreSQL's EncodeTimezone), and PGO_TZ's strictness: each ROWS frame with
 * TIMESTAMPTZ values takes a PGO_TZ just before it, one offset a non-NULL value, all of them; anything else fails the
 * connection (the engine thread's bug, never a client's) */
static void tz_frame(imdbw_buf *w, uint32_t n, const int32_t *off)
{
    uint8_t body[4 + 4 * 8];
    body[0] = (uint8_t)n, body[1] = (uint8_t)(n >> 8), body[2] = (uint8_t)(n >> 16), body[3] = (uint8_t)(n >> 24);
    for (uint32_t i = 0; i < n && i < 8; i++)
        for (int k = 0; k < 4; k++) body[4 + 4 * i + (uint32_t)k] = (uint8_t)((uint32_t)off[i] >> (8 * k));
    pgfe_put_frame(w, PGO_TZ, body, 4u + 4u * (n < 8 ? n : 8));
}

/* the v3 bytes a stream of reply frames makes, and whether pgfe failed on it */
static bool tz_run(const imdbw_buf *w, imdbw_buf *out, size_t piece)
{
    pgfe *f = pgfe_new(7, 9, "alice", "t", false);
    if (!f) return false;
    size_t at = 0;
    for (int guard = 0; at < w->len && guard < 100000 && !pgfe_failed(f); guard++) {
        at += pgfe_out_feed(f, w->p + at, piece < w->len - at ? piece : w->len - at);
        size_t on;
        const uint8_t *op = pgfe_out_peek(f, &on);
        imdbw_put(out, op, on);
        pgfe_out_drop(f, on);
    }
    bool failed = pgfe_failed(f);
    pgfe_free(f);
    return !failed;
}

static void t_pgfe_tz(void)
{
    imdbw_value z = {.type = IMDBW_T_TIMESTAMPTZ, .i = 1772953199500000LL}; /* 2026-03-08 06:59:59.5 UTC (Unix microseconds) */
    static const struct { int32_t off; const char *want; } tx[] = {
        {0, "2026-03-08 06:59:59.5+00"}, {-18000, "2026-03-08 01:59:59.5-05"}, {19800, "2026-03-08 12:29:59.5+05:30"},
        {-17762, "2026-03-08 02:03:57.5-04:56:02"}, {21208, "2026-03-08 12:53:27.5+05:53:28"}, {-12600, "2026-03-08 03:29:59.5-03:30"},
        {93599, "2026-03-09 08:59:58.5+25:59:59"}, {-89999, "2026-03-07 06:00:00.5-24:59:59"}, {60, "2026-03-08 07:00:59.5+00:01"},
        {1, "2026-03-08 07:00:00.5+00:00:01"}};
    for (size_t i = 0; i < sizeof tx / sizeof *tx; i++) {
        imdbw_buf b;
        imdbw_buf_init(&b);
        pgfe_text_at(&z, tx[i].off, &b);
        bool ok = !b.err && b.len == strlen(tx[i].want) && !memcmp(b.p, tx[i].want, b.len);
        if (!ok) fprintf(stderr, "    offset %d: %.*s, want %s\n", tx[i].off, (int)b.len, (const char *)b.p, tx[i].want);
        CHECK(ok);
        imdbw_buf_free(&b);
    }
    imdbw_value ts = {.type = IMDBW_T_TIMESTAMP, .i = 1772953199500000LL};
    imdbw_buf b;
    imdbw_buf_init(&b);
    pgfe_text_at(&ts, -18000, &b); /* a TIMESTAMP has no zone: its offset unread */
    CHECK(b.len == 21 && !memcmp(b.p, "2026-03-08 06:59:59.5", 21));
    imdbw_buf_free(&b);
    /* the range's ends (the 11:14 review's 2): 0001-01-01 UTC west of UTC is 1 BC, 9999-12-31's last instant east of it
     * year 10000 (PostgreSQL's text, raw/tzone2.sh's) */
    static const struct { int64_t us; int32_t off; const char *want; } ends[] = {
        {-62135596800000000LL, -17762, "0001-12-31 19:03:58-04:56:02 BC"}, {-62135596800000000LL, 0, "0001-01-01 00:00:00+00"},
        {-62135596800000000LL, 21208, "0001-01-01 05:53:28+05:53:28"}, {253402300799999999LL, 32400, "10000-01-01 08:59:59.999999+09"},
        {253402300799999999LL, -18000, "9999-12-31 18:59:59.999999-05"}};
    for (size_t i = 0; i < sizeof ends / sizeof *ends; i++) {
        imdbw_value ev = {.type = IMDBW_T_TIMESTAMPTZ, .i = ends[i].us};
        imdbw_buf_init(&b);
        pgfe_text_at(&ev, ends[i].off, &b);
        bool ok = !b.err && b.len == strlen(ends[i].want) && !memcmp(b.p, ends[i].want, b.len);
        if (!ok) fprintf(stderr, "    end %zu: %.*s, want %s\n", i, (int)b.len, (const char *)b.p, ends[i].want);
        CHECK(ok);
        imdbw_buf_free(&b);
    }
    /* the frames: COLUMNS (id, z), then cases of PGO_TZ and ROWS */
    imdbw_col cols[2];
    memset(cols, 0, sizeof cols);
    snprintf(cols[0].name, sizeof cols[0].name, "id"), cols[0].type = IMDBW_T_INT64;
    snprintf(cols[1].name, sizeof cols[1].name, "z"), cols[1].type = IMDBW_T_TIMESTAMPTZ;
    imdbw_msg cm = {.type = IMDBW_COLUMNS, .cols = cols, .ncols = 2};
    imdbw_value id = {.type = IMDBW_T_INT64, .i = 1}, nz = {.type = IMDBW_T_TIMESTAMPTZ, .null = true};
    imdbw_msg dn = {.type = IMDBW_DONE, .status = {(const uint8_t *)"SELECT 2", 8}, .count = 2};
    static const int32_t o2[2] = {-18000, 19800}, o3[3] = {-18000, 19800, 0}, bad[1] = {93600}, badn[1] = {-90000};
    /* case k: what precedes and follows the ROWS of (1, z) (1, z) [and (1, NULL)] */
    enum { OK2, OK_NULLS, NONE, SHORT, LONG, AT_DONE, TWICE, PAST, PASTN, LEN };
    for (int k = OK2; k <= LEN; k++) {
        imdbw_buf w;
        imdbw_buf_init(&w);
        imdbw_msg ses = {.type = IMDBW_SESSION, .sid = 7};
        imdbw_msg_put(&w, &ses, NULL);
        imdbw_msg_put(&w, &cm, NULL);
        if (k == OK2 || k == TWICE) tz_frame(&w, 2, o2);
        if (k == TWICE) tz_frame(&w, 2, o2);
        if (k == OK_NULLS) tz_frame(&w, 0, NULL);
        if (k == SHORT) tz_frame(&w, 1, o2);
        if (k == LONG || k == AT_DONE) tz_frame(&w, k == LONG ? 3 : 2, k == LONG ? o3 : o2);
        if (k == PAST) tz_frame(&w, 1, bad);
        if (k == PASTN) tz_frame(&w, 1, badn);
        if (k == LEN) { /* a count its body does not hold */
            static const uint8_t lb[6] = {2, 0, 0, 0, 1, 2};
            pgfe_put_frame(&w, PGO_TZ, lb, sizeof lb);
        }
        if (k != AT_DONE) {
            imdbw_rows rw;
            imdbw_rows_begin(&rw, &w, &cm);
            if (k == OK_NULLS) {
                imdbw_rows_value(&rw, &id), imdbw_rows_value(&rw, &nz);
            } else if (k == PAST || k == PASTN) {
                imdbw_rows_value(&rw, &id), imdbw_rows_value(&rw, &z);
            } else {
                imdbw_rows_value(&rw, &id), imdbw_rows_value(&rw, &z), imdbw_rows_value(&rw, &id), imdbw_rows_value(&rw, &z);
                if (k == OK2) imdbw_rows_value(&rw, &id), imdbw_rows_value(&rw, &nz);
            }
            imdbw_rows_end(&rw);
        }
        imdbw_msg_put(&w, &dn, NULL);
        CHECK(!w.err);
        imdbw_buf out;
        imdbw_buf_init(&out);
        bool ok = tz_run(&w, &out, w.len);
        bool want = k == OK2 || k == OK_NULLS;
        if (ok != want) fprintf(stderr, "    case %d: %s\n", k, ok ? "taken" : "failed");
        CHECK(ok == want);
        if (k == OK2) { /* the two values at their offsets, the NULL none */
            static const char a[] = "2026-03-08 01:59:59.5-05", c[] = "2026-03-08 12:29:59.5+05:30";
            bool fa = false, fc = false;
            for (size_t i = 0; i + sizeof c - 1 <= out.len; i++) {
                fa |= i + sizeof a - 1 <= out.len && !memcmp(out.p + i, a, sizeof a - 1);
                fc |= !memcmp(out.p + i, c, sizeof c - 1);
            }
            CHECK(fa && fc);
        }
        if (k == OK2) { /* the same v3 bytes at every cut of the stream */
            for (size_t piece = 1; piece < w.len; piece++) {
                imdbw_buf o2b;
                imdbw_buf_init(&o2b);
                bool ok2 = tz_run(&w, &o2b, piece);
                if (!ok2 || o2b.len != out.len || memcmp(o2b.p, out.p, out.len)) {
                    fprintf(stderr, "    cut %zu: %s, %zu bytes of %zu\n", piece, ok2 ? "taken" : "failed", o2b.len, out.len);
                    CHECK(false);
                    imdbw_buf_free(&o2b);
                    break;
                }
                imdbw_buf_free(&o2b);
            }
        }
        imdbw_buf_free(&out);
        imdbw_buf_free(&w);
    }
}

/* L2 (s90): an ERROR's own SQLSTATE (IMDBWIR1's, imdbw_sqlstate) is the v3 ErrorResponse's, at every cut of the stream; an
 * aborted block's refusal 25P02 whatever it carries; the one table: every condition and code five of 0-9 and A-Z, a
 * condition over its code, an unknown code XX000 */
static void t_pgfe_sqlstate(void)
{
    imdbw_text tx = {(const uint8_t *)"duplicate key", 13};
    for (int k = 0; k < 3; k++) {
        imdbw_buf w;
        imdbw_buf_init(&w);
        imdbw_msg ses = {.type = IMDBW_SESSION, .sid = 7};
        imdbw_msg_put(&w, &ses, NULL);
        if (k == 2) { /* an aborted block: READY E first */
            imdbw_msg rd = {.type = IMDBW_READY, .state = IMDBW_DOOMED};
            imdbw_msg_put(&w, &rd, NULL);
        }
        imdbw_msg er = {.type = IMDBW_ERROR, .code = (uint32_t)-(k == 2 ? IMDB_ERR_STATE : IMDB_ERR_CONSTRAINT), .texts = &tx, .ntexts = 1};
        imdbw_sqlstate(er.code, k == 0 ? IMDB_COND_UNIQUE_VIOLATION : 0, er.sqlstate);
        imdbw_msg_put(&w, &er, NULL);
        CHECK(!w.err);
        imdbw_buf out;
        imdbw_buf_init(&out);
        CHECK(tz_run(&w, &out, w.len));
        const char *want = k == 0 ? "23505" : k == 1 ? "23000" : "25P02";
        int found = 0;
        for (size_t i = 0; i + 6 <= out.len; i++) found += out.p[i] == 'C' && !memcmp(out.p + i + 1, want, 5);
        if (found != 1) fprintf(stderr, "    case %d: %s %d times\n", k, want, found);
        CHECK(found == 1);
        for (size_t piece = 1; k == 0 && piece < w.len; piece++) {
            imdbw_buf o2;
            imdbw_buf_init(&o2);
            CHECK(tz_run(&w, &o2, piece) && o2.len == out.len && !memcmp(o2.p, out.p, out.len));
            imdbw_buf_free(&o2);
        }
        imdbw_buf_free(&out);
        imdbw_buf_free(&w);
    }
    uint8_t s[5], s0[5];
    for (int c = 1; c <= IMDB_COND_LAST; c++) {
        imdbw_sqlstate((uint32_t)-IMDB_ERR_INVALID, (uint8_t)c, s);
        imdbw_sqlstate((uint32_t)-IMDB_ERR_INVALID, 0, s0);
        CHECK(imdbw_sqlstate_ok(s) && memcmp(s, s0, 5)); /* a condition over its code */
    }
    for (int code = 1; code <= 17; code++) {
        imdbw_sqlstate((uint32_t)code, 0, s);
        CHECK(imdbw_sqlstate_ok(s));
    }
    imdbw_sqlstate(0x10000u, 0, s);
    CHECK(!memcmp(s, "XX000", 5));
    imdbw_sqlstate((uint32_t)-IMDB_ERR_CONSTRAINT, IMDB_COND_LAST + 1, s); /* past the table: the code's */
    CHECK(!memcmp(s, "23000", 5));
    static const uint8_t bad[][5] = {{'2', '3', '5', '0', 'a'}, {'2', '3', '5', '0', 0}, {'2', '3', ' ', '0', '5'}, {'-', '3', '5', '0', '5'}};
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) CHECK(!imdbw_sqlstate_ok(bad[i]));
}


static void t_pgfe_binary(void)
{
    imdb_value v;
    /* PostgreSQL 14's bytes (pgx/pgb.out), each its value */
    BACK(1700, "000800064000000a04d2162e23340d801ed204d2162e2328", IMDBW_T_DECIMAL, 38, v);
    __int128 big = (__int128)1234567890123456789LL * 10000000000000000000ULL + 123456789000000000LL;
    CHECK(v.type == IMDB_T_DECIMAL && v.scale == 10 && imdb_dec_value(&v) == -big); /* -1234567890123456789012345678.9000000000 */
    BACK(1700, "0001ffff000000021388", IMDBW_T_DECIMAL, 10, v);
    CHECK(v.scale == 2 && imdb_dec_value(&v) == 50); /* 0.50 */
    BACK(1700, "0002000040000002000101f4", IMDBW_T_DECIMAL, 10, v);
    CHECK(v.scale == 2 && imdb_dec_value(&v) == -105); /* -1.05 */
    BACK(1700, "000000000000000a", IMDBW_T_DECIMAL, 38, v);
    CHECK(v.scale == 10 && imdb_dec_value(&v) == 0);
    BACK(1114, "fffca2fec4c82000", IMDBW_T_TIMESTAMP, 0, v);
    CHECK(v.type == IMDB_T_TIMESTAMP && v.i == 0); /* 1970-01-01 */
    BACK(1184, "0002e790e1a08c40", IMDBW_T_TIMESTAMPTZ, 0, v);
    CHECK(v.type == IMDB_T_TIMESTAMPTZ && v.i == 817559400123456LL + 946684800000000LL);
    BACK(1082, "fff4dbf9", IMDBW_T_DATE, 0, v);
    CHECK(v.type == IMDB_T_DATE && v.i == IMDB_DATE_MIN);
    BACK(1082, "002c95d3", IMDBW_T_DATE, 0, v);
    CHECK(v.i == IMDB_DATE_MAX);
    BACK(1083, "000000141dd75fff", IMDBW_T_TIME, 0, v);
    CHECK(v.type == IMDB_T_TIME && v.i == IMDB_TIME_MAX);
    BACK(1186, "ffffffff2217873ffffffffb0000000e", IMDBW_T_INTERVAL, 0, v);
    CHECK(v.type == IMDB_T_INTERVAL && v.i == -3723000001LL && v.iv.day == -5 && v.iv.mon == 14);
    BACK(701, "81b01297d23ab683", IMDBW_T_FLOAT64, 0, v);
    CHECK(v.type == IMDB_T_FLOAT64 && v.i == imdb_f64_key(-1.5e-300));
    BACK(701, "3fb999999999999a", IMDBW_T_FLOAT64, 0, v);
    CHECK(v.i == imdb_f64_key(0.1));
    BACK(21, "8000", IMDBW_T_INT64, 16, v);
    CHECK(v.type == IMDB_T_INT64 && v.i == -32768);
    BACK(23, "7fffffff", IMDBW_T_INT64, 32, v);
    CHECK(v.i == 2147483647);
    BACK(20, "8000000000000000", IMDBW_T_INT64, 0, v);
    CHECK(v.i == INT64_MIN);
    BACK(16, "01", IMDBW_T_BOOL, 0, v);
    CHECK(v.type == IMDB_T_BOOL && v.i == 1);
    BACK(2950, "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf", IMDBW_T_UUID, 0, v);
    CHECK(v.type == IMDB_T_UUID && v.len == 16 && v.s[0] == 0xa0 && v.s[15] == 0xaf);
    BACK(17, "0001ff", IMDBW_T_BYTEA, 0, v);
    CHECK(v.type == IMDB_T_BYTEA && v.len == 3 && !v.s[0] && v.s[2] == 0xff);
    BACK(25, "68c3a96c6c6f", IMDBW_T_TEXT, 0, v);
    CHECK(v.type == IMDB_T_TEXT && v.len == 6);
    /* float4 widened exactly */
    uint8_t f4[4] = {0x3f, 0xc0, 0, 0}; /* 1.5f */
    imdb_err e = {0};
    CHECK(pgfe_bin_param(700, f4, 4, &v, &e) == 0 && v.type == IMDB_T_FLOAT64 && v.i == imdb_f64_key(1.5));
    /* every DECIMAL edge: encoded, then decoded, the same value and scale */
    const __int128 p38 = imdb_pow10_128(38);
    static const struct {
        int sign, scale;
        int pow; /* the magnitude 10^pow - 1 (pow 0: the value 1 below) */
    } dk[] = {{1, 0, 38}, {-1, 0, 38}, {1, 38, 38}, {-1, 38, 38}, {1, 38, 0}, {1, 4, 9}, {-1, 3, 37}, {1, 1, 0}, {-1, 2, 0},
              {1, 19, 19}, {1, 18, 18}, {-1, 17, 21}};
    for (size_t i = 0; i < sizeof dk / sizeof *dk; i++) {
        __int128 x = dk[i].pow ? imdb_pow10_128(dk[i].pow) - 1 : 1;
        x *= dk[i].sign;
        CHECK(x < p38 && x > -p38);
        imdbw_value w;
        memset(&w, 0, sizeof w);
        w.type = IMDBW_T_DECIMAL, w.d = x, w.scale = (uint8_t)dk[i].scale;
        imdbw_col col;
        memset(&col, 0, sizeof col);
        col.type = IMDBW_T_DECIMAL, col.precision = 38, col.scale = (uint8_t)dk[i].scale;
        imdbw_buf b;
        imdbw_buf_init(&b);
        pgfe_bin(&w, &col, &b);
        imdb_err e2 = {0};
        CHECK(!b.err && pgfe_bin_param(1700, b.p, (uint32_t)b.len, &v, &e2) == 0 && v.scale == dk[i].scale && imdb_dec_value(&v) == x);
        imdbw_buf_free(&b);
    }
    /* refusals */
    REFUSED(1700, "0000000000c0000000");   /* (a byte too many) */
    REFUSED(1700, "00000000c0000000");     /* NaN */
    REFUSED(1700, "00000000d0000000");     /* +Infinity */
    REFUSED(1700, "00000000f0000000");     /* -Infinity */
    REFUSED(1700, "0000000012340000");     /* a sign of none of these */
    REFUSED(1700, "0000000000000027");     /* dscale 39 */
    REFUSED(1700, "0001000000000000" "2710"); /* a digit of 10000 */
    REFUSED(1700, "0002000000000000" "00011388"); /* 1.5 at dscale 0: a digit its scale hides */
    REFUSED(1700, "0001000a000000000001"); /* weight 10: 10^40, past 38 digits */
    REFUSED(1700, "000100");               /* a short header */
    REFUSED(1700, "00020000000000000001"); /* two digits declared, one given */
    REFUSED(20, "00000000000000");         /* int8 of 7 bytes */
    REFUSED(21, "000000");
    REFUSED(16, "02");                     /* bool: 0 or 1 alone */
    REFUSED(701, "7ff8000000000000");      /* NaN */
    REFUSED(701, "7ff0000000000000");      /* +Infinity */
    REFUSED(700, "7f800000");              /* float4 +Infinity */
    REFUSED(1114, "7fffffffffffffff");     /* timestamp infinity */
    REFUSED(1184, "8000000000000000");     /* -infinity */
    REFUSED(1082, "7fffffff");             /* date infinity */
    REFUSED(2950, "a0a1a2a3a4a5a6a7a8a9aaabacadae"); /* 15 bytes */
    REFUSED(25, "6100");                   /* a NUL */
    REFUSED(25, "ff");                     /* not UTF-8 */
    bin_refused(114, "7b7d", IMDB_ERR_UNSUPPORTED, __LINE__); /* json: no binary form here */
    /* a frame's extreme values encode without an overflow (fuzz_pgfe's finding: UBSan traps the unfixed subtraction) */
    {
        imdbw_value xv;
        memset(&xv, 0, sizeof xv);
        imdbw_col xc;
        memset(&xc, 0, sizeof xc);
        imdbw_buf xb;
        imdbw_buf_init(&xb);
        xv.type = xc.type = IMDBW_T_DATE, xv.day = INT32_MIN;
        pgfe_bin(&xv, &xc, &xb);
        uint32_t want = (uint32_t)((int64_t)INT32_MIN - 10957);
        CHECK(!xb.err && xb.len == 4 && (uint32_t)xb.p[0] << 24 == (want & 0xff000000u));
        xb.len = 0;
        xv.type = xc.type = IMDBW_T_TIMESTAMP, xv.i = INT64_MIN;
        pgfe_bin(&xv, &xc, &xb);
        CHECK(!xb.err && xb.len == 8);
        imdbw_buf_free(&xb);
    }
}
/* s100 (4): one OID table: a parameter's OID (ParameterDescription's) is the engine's imdb_pg_type_oid for every engine type
 * and INT64 width, as pg_type and pg_attribute show them, but the front end's two named exceptions, an ENUM and no type
 * (text, 25); each read back by pgfe_oid_type as its type and width (a numeric's scale its use's) */
static void t_pgfe_param_oids(void)
{
    int bad = 0;
    for (unsigned t = 0; t <= IMDB_T_LAST + 1u; t++) /* format 2: CHAR (14) a type, 15 the unknown one */
        for (unsigned w = 0; w < 3; w++) {
            uint8_t width = w == 0 ? 0 : w == 1 ? 16 : 32;
            if (t != IMDB_T_INT64 && width) continue;
            uint32_t got = pgfe_param_oid((uint8_t)t, width);
            imdb_column c;
            memset(&c, 0, sizeof c);
            c.type = (uint8_t)t;
            if (t == IMDB_T_INT64) c.precision = width;
            uint32_t eng = t ? imdb_pg_type_oid(&c) : 0;
            if (!t || t == IMDB_T_ENUM || !eng) {
                if (got != 25) bad++, fprintf(stderr, "    type %u: %u, want text (25)\n", t, got);
                continue;
            }
            if (got != eng) bad++, fprintf(stderr, "    type %u width %u: front end %u, engine %u\n", t, width, got, eng);
            uint8_t bt, bw;
            pgfe_oid_type(got, &bt, &bw);
            if (t != IMDB_T_DECIMAL && (bt != (t == IMDB_T_CHAR ? IMDB_T_TEXT : t) || bw != (t == IMDB_T_CHAR ? 1 : width))) /* format 2: a bpchar bound as
                                                                                                                  * text, a VARCHAR's mark */
                bad++, fprintf(stderr, "    OID %u read back as type %u width %u\n", got, bt, bw);
        }
    CHECK(bad == 0);
    CHECK(pgfe_param_oid(IMDB_T_INT64, 32) == 23 && pgfe_param_oid(IMDB_T_TEXT, 0) == 25 && pgfe_param_oid(IMDB_T_DECIMAL, 0) == 1700);
}

/* s101 (D40 #22): RowDescription's table OID and attribute number from a describe's origins; without them 0, as before */
static void t_pgfe_rowdesc_orig(void)
{
    imdbw_col cols[2];
    memset(cols, 0, sizeof cols);
    snprintf(cols[0].name, sizeof cols[0].name, "id"), cols[0].type = IMDBW_T_INT64;
    snprintf(cols[1].name, sizeof cols[1].name, "s"), cols[1].type = IMDBW_T_TEXT;
    imdbw_msg cm = {.type = IMDBW_COLUMNS, .cols = cols, .ncols = 2};
    const uint32_t rel[] = {16384, 0};
    const uint16_t att[] = {3, 0};
    for (int with = 0; with < 2; with++) {
        imdbw_buf b;
        imdbw_buf_init(&b);
        if (with) pgfe_put_rowdesc_orig(&b, &cm, 0, NULL, rel, att);
        else pgfe_put_rowdesc_fmt(&b, &cm, 0, NULL);
        CHECK(!b.err && b.len > 7 && b.p[0] == 'T');
        /* 'T', u32 length, u16 count; each field: its name and a NUL, u32 table OID, u16 attribute number, u32 type OID, i16
         * size, i32 typmod, u16 format */
        size_t at = 7;
        for (int i = 0; i < 2 && !b.err; i++) {
            while (at < b.len && b.p[at]) at++;
            at++;
            CHECK(at + 18 <= b.len);
            if (at + 18 > b.len) break;
            uint32_t to = (uint32_t)b.p[at] << 24 | (uint32_t)b.p[at + 1] << 16 | (uint32_t)b.p[at + 2] << 8 | b.p[at + 3];
            uint16_t an = (uint16_t)(b.p[at + 4] << 8 | b.p[at + 5]);
            CHECK(to == (with ? rel[i] : 0) && an == (with ? att[i] : 0));
            at += 18;
        }
        imdbw_buf_free(&b);
    }
}

const test_case pgfe_tests[] = {
    {"pgfe_text", t_pgfe_text},
    {"pgfe_oids_tags", t_pgfe_oids_tags},
    {"pgfe_startup", t_pgfe_startup},
    {"pgfe_scram", t_pgfe_scram}, {"pgfe_scram_plus", t_pgfe_scram_plus},
    {"pgfe_streams", t_pgfe_streams},
    {"pgfe_copy", t_pgfe_copy}, /* PGCOPY */
    {"pgfe_binary", t_pgfe_binary},
    {"pgfe_tz", t_pgfe_tz},
    {"pgfe_sqlstate", t_pgfe_sqlstate},
    {"pgfe_param_oids", t_pgfe_param_oids}, /* s100 */
    {"pgfe_rowdesc_orig", t_pgfe_rowdesc_orig}, /* s101 */
};
const size_t pgfe_ntests = sizeof pgfe_tests / sizeof *pgfe_tests;
