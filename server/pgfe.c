/* N2a slice 1: PostgreSQL's protocol 3.0 (pgfe.h). Every integer big-endian (v3's network order: IMDBWIR1's are little),
 * every length checked against its bound before anything is sized, every text UTF-8 by the engine's rule. */
#include "pgfe.h"

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/codec.h"
#include "../src/scram.h"
#include "../src/sha256.h"
#include "../src/sql.h"

/* ---- v3's integers and messages ---- */
static void p8(imdbw_buf *b, uint8_t v) { imdbw_put(b, &v, 1); }
static void p16(imdbw_buf *b, uint16_t v)
{
    uint8_t x[2] = {(uint8_t)(v >> 8), (uint8_t)v};
    imdbw_put(b, x, 2);
}
static void p32(imdbw_buf *b, uint32_t v)
{
    uint8_t x[4] = {(uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v};
    imdbw_put(b, x, 4);
}
static void pstr(imdbw_buf *b, const char *s) { imdbw_put(b, s, strlen(s) + 1); }
static uint32_t g32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
/* a message's type and a length word, patched by msg_end (the length counts itself, never the type) */
static size_t msg_begin(imdbw_buf *b, char type)
{
    p8(b, (uint8_t)type);
    size_t at = b->len;
    p32(b, 0);
    return at;
}
static void msg_end(imdbw_buf *b, size_t at)
{
    if (b->err || at + 4 > b->len) return;
    uint32_t n = (uint32_t)(b->len - at);
    b->p[at] = (uint8_t)(n >> 24), b->p[at + 1] = (uint8_t)(n >> 16), b->p[at + 2] = (uint8_t)(n >> 8), b->p[at + 3] = (uint8_t)n;
}

/* ---- base64 (RFC 4648, padded: SCRAM's), strict: one encoding a value, the unused bits zero ---- */
static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static size_t b64_put(const uint8_t *p, size_t n, char *out)
{
    size_t o = 0;
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)p[i] << 16 | (i + 1 < n ? (uint32_t)p[i + 1] << 8 : 0) | (i + 2 < n ? p[i + 2] : 0);
        out[o++] = B64[v >> 18 & 63];
        out[o++] = B64[v >> 12 & 63];
        out[o++] = i + 1 < n ? B64[v >> 6 & 63] : '=';
        out[o++] = i + 2 < n ? B64[v & 63] : '=';
    }
    out[o] = 0;
    return o;
}
static int b64_val(char c)
{
    const char *p = c ? strchr(B64, c) : NULL;
    return p ? (int)(p - B64) : -1;
}
/* -1 when not canonical base64 or longer than cap */
static long b64_get(const char *s, size_t n, uint8_t *out, size_t cap)
{
    if (n % 4) return -1;
    size_t o = 0;
    for (size_t i = 0; i < n; i += 4) {
        bool last = i + 4 == n;
        int a = b64_val(s[i]), b = b64_val(s[i + 1]);
        int c = s[i + 2] == '=' && last ? -2 : b64_val(s[i + 2]);
        int d = s[i + 3] == '=' && last ? -2 : b64_val(s[i + 3]);
        if (a < 0 || b < 0 || c == -1 || d == -1 || (c == -2 && d != -2)) return -1;
        uint32_t v = (uint32_t)a << 18 | (uint32_t)b << 12 | (uint32_t)(c < 0 ? 0 : c) << 6 | (uint32_t)(d < 0 ? 0 : d);
        if (c == -2 && (v & 0xffff)) return -1; /* the unused bits zero: one encoding */
        if (c >= 0 && d == -2 && (v & 0xff)) return -1;
        size_t k = c == -2 ? 1 : d == -2 ? 2 : 3;
        if (o + k > cap) return -1;
        out[o++] = (uint8_t)(v >> 16);
        if (k > 1) out[o++] = (uint8_t)(v >> 8);
        if (k > 2) out[o++] = (uint8_t)v;
    }
    return (long)o;
}

/* ---- the startup ---- */
static bool field_ok(const uint8_t *s, size_t n) { return imdb_utf8_valid(s, n, NULL); }

/* slice 3b: a setting's bounds (a name 1 to 63 bytes, a value under PGFE_SET_VALUE) */
static int set_ok(size_t kn, size_t vn, imdb_err *e)
{
    if (!kn || kn > 63) return imdb_fail(e, IMDB_ERR_INVALID, "a startup parameter's name of 1 to 63 bytes");
    if (vn >= PGFE_SET_VALUE) return imdb_fail(e, IMDB_ERR_INVALID, "a startup parameter's value over %u bytes", PGFE_SET_VALUE - 1);
    return IMDB_OK;
}

static bool c_space(uint8_t b) /* the C locale's isspace, PostgreSQL's pg_split_opts' */
{
    return b == ' ' || (b >= '\t' && b <= '\r');
}

static void set_swap(pgfe_startup *st, uint8_t a, uint8_t b)
{
    char n[64], v[PGFE_SET_VALUE];
    uint16_t l = st->setvl[a];
    memcpy(n, st->setn[a], sizeof n), memcpy(v, st->setv[a], sizeof v);
    memcpy(st->setn[a], st->setn[b], sizeof n), memcpy(st->setv[a], st->setv[b], sizeof v), st->setvl[a] = st->setvl[b];
    memcpy(st->setn[b], n, sizeof n), memcpy(st->setv[b], v, sizeof v), st->setvl[b] = l;
}

static void set_reverse(pgfe_startup *st, uint8_t lo, uint8_t hi) /* [lo, hi) */
{
    while (lo + 1 < hi) set_swap(st, lo++, --hi);
}

/* slice 3b: the startup's options as PostgreSQL 14 reads them (pg_split_opts, then process_postgres_switches for -c
 * alone): words split at white space, a backslash taking the next byte as it is; each word -c (its NAME=VALUE the next
 * word), -cNAME=VALUE or --NAME=VALUE, a dash in NAME an underscore (ParseLongOption); any other switch refused. Their
 * settings go before the startup's pairs, as PostgreSQL applies the options first (a pair of the same name wins), a later
 * one of a name replacing an earlier */
static int opts_put(pgfe_startup *st, const uint8_t *v, size_t vn, imdb_err *e)
{
    uint8_t npair = st->nset;
    bool want = false;
    size_t i = 0;
    for (;;) {
        while (i < vn && c_space(v[i])) i++;
        if (i >= vn) break;
        uint8_t wd[64 + PGFE_SET_VALUE + 2];
        size_t wl = 0;
        while (i < vn && !c_space(v[i])) {
            if (v[i] == '\\' && i + 1 < vn) i++;
            if (wl >= sizeof wd) return imdb_fail(e, IMDB_ERR_INVALID, "a word of the startup's options over %zu bytes", sizeof wd);
            wd[wl++] = v[i++];
        }
        const uint8_t *pr = wd;
        size_t pl = wl;
        if (want) {
            want = false;
        } else if (wl == 2 && wd[0] == '-' && wd[1] == 'c') {
            want = true;
            continue;
        } else if (wl > 2 && wd[0] == '-' && (wd[1] == 'c' || wd[1] == '-')) {
            pr = wd + 2, pl = wl - 2;
        } else {
            return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "the startup's options: -c NAME=VALUE and --NAME=VALUE alone");
        }
        const uint8_t *eq = memchr(pr, '=', pl);
        if (!eq) return imdb_fail(e, IMDB_ERR_INVALID, "the startup's options: -c NAME=VALUE, its value missing");
        size_t kn = (size_t)(eq - pr), vl = pl - kn - 1;
        int rc = set_ok(kn, vl, e);
        if (rc) return rc;
        char name[64];
        for (size_t k = 0; k < kn; k++) name[k] = pr[k] == '-' ? '_' : (char)pr[k];
        name[kn] = 0;
        int at = -1;
        for (uint8_t j = npair; j < st->nset && at < 0; j++)
            if (!strcasecmp(st->setn[j], name)) at = j;
        if (at < 0) {
            if (st->nset >= PGFE_STARTUP_SETS) return imdb_fail(e, IMDB_ERR_LIMIT, "more than %u startup parameters", PGFE_STARTUP_SETS);
            at = st->nset++;
            memcpy(st->setn[at], name, kn + 1);
        }
        memcpy(st->setv[at], eq + 1, vl), st->setv[at][vl] = 0, st->setvl[at] = (uint16_t)vl;
    }
    if (want) return imdb_fail(e, IMDB_ERR_INVALID, "the startup's options: -c without its NAME=VALUE");
    set_reverse(st, 0, npair), set_reverse(st, npair, st->nset), set_reverse(st, 0, st->nset);
    return IMDB_OK;
}

int pgfe_startup_get(const uint8_t *p, uint32_t len, pgfe_startup *st, imdb_err *e)
{
    memset(st, 0, sizeof *st);
    if (len < 4 || len > PGFE_STARTUP_MAX - 4) return imdb_fail(e, IMDB_ERR_INVALID, "a startup packet of %u bytes", len + 4);
    st->code = g32(p);
    if (st->code == PGFE_SSL_REQUEST || st->code == PGFE_GSSENC_REQUEST)
        return len == 4 ? IMDB_OK : imdb_fail(e, IMDB_ERR_INVALID, "a request with trailing bytes");
    if (st->code == PGFE_CANCEL_REQUEST) {
        if (len != 12) return imdb_fail(e, IMDB_ERR_INVALID, "a CancelRequest of %u bytes", len + 4);
        st->cancel_pid = g32(p + 4), st->cancel_key = g32(p + 8);
        return IMDB_OK;
    }
    if (st->code != PGFE_PROTO_30)
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "protocol %u.%u: this server speaks 3.0", st->code >> 16, st->code & 0xffff);
    size_t i = 4;
    bool seen_user = false, seen_db = false, seen_enc = false, seen_opt = false;
    const uint8_t *opt = NULL;
    size_t optn = 0;
    st->nset = 0;
    for (;;) {
        if (i >= len) return imdb_fail(e, IMDB_ERR_INVALID, "a startup packet's parameters not ended by a NUL");
        if (!p[i]) {
            if (i + 1 != len) return imdb_fail(e, IMDB_ERR_INVALID, "bytes past a startup packet's end");
            break;
        }
        const uint8_t *k = p + i, *kz = memchr(k, 0, len - i);
        if (!kz) return imdb_fail(e, IMDB_ERR_INVALID, "a startup parameter's name not ended");
        const uint8_t *v = kz + 1;
        if (v >= p + len) return imdb_fail(e, IMDB_ERR_INVALID, "a startup parameter without a value");
        const uint8_t *vz = memchr(v, 0, (size_t)(p + len - v));
        if (!vz) return imdb_fail(e, IMDB_ERR_INVALID, "a startup parameter's value not ended");
        size_t kn = (size_t)(kz - k), vn = (size_t)(vz - v);
        if (!field_ok(k, kn) || !field_ok(v, vn)) return imdb_fail(e, IMDB_ERR_INVALID, "a startup parameter not UTF-8");
#define IS(name) (kn == sizeof name - 1 && !memcmp(k, name, kn))
        if (IS("user")) {
            if (seen_user || !vn || vn >= sizeof st->user) return imdb_fail(e, IMDB_ERR_INVALID, "the startup's user: once, 1 to 63 bytes");
            memcpy(st->user, v, vn), seen_user = true;
        } else if (IS("database")) {
            if (seen_db || vn >= sizeof st->database) return imdb_fail(e, IMDB_ERR_INVALID, "the startup's database: once, at most 63 bytes");
            memcpy(st->database, v, vn), seen_db = true;
        } else if (kn == 15 && !strncasecmp((const char *)k, "client_encoding", 15)) { /* a setting's name: any case */
            char c[16]; /* PostgreSQL's clean rule: its letters and digits alone, any case (asyncpg sends 'utf-8') */
            size_t cn = 0;
            for (size_t j = 0; j < vn && cn < sizeof c - 1; j++)
                if ((v[j] >= 'a' && v[j] <= 'z') || (v[j] >= 'A' && v[j] <= 'Z') || (v[j] >= '0' && v[j] <= '9'))
                    c[cn++] = (char)(v[j] | 0x20);
            c[cn] = 0;
            if (seen_enc || strcmp(c, "utf8")) return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "client_encoding: UTF8 alone");
            seen_enc = true;
        } else if (IS("options")) { /* slice 3b: its -c settings (opts_put, after the pairs) */
            if (seen_opt) return imdb_fail(e, IMDB_ERR_INVALID, "the startup's options twice");
            opt = v, optn = vn, seen_opt = true;
        } else if (IS("replication")) {
            return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "the startup parameter replication: not taken");
        } else if (kn >= 5 && !memcmp(k, "_pq_.", 5)) {
            return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "a protocol extension (_pq_.): not taken");
        } else { /* slice 3b: a setting (TimeZone, DateStyle, application_name, ...): framed here, decided by the engine */
            int rs = set_ok(kn, vn, e);
            if (rs) return rs;
            if (st->nset >= PGFE_STARTUP_SETS) return imdb_fail(e, IMDB_ERR_LIMIT, "more than %u startup parameters", PGFE_STARTUP_SETS);
            for (uint8_t j = 0; j < st->nset; j++)
                if (strlen(st->setn[j]) == kn && !strncasecmp(st->setn[j], (const char *)k, kn))
                    return imdb_fail(e, IMDB_ERR_INVALID, "a startup parameter named twice");
            memcpy(st->setn[st->nset], k, kn), st->setn[st->nset][kn] = 0;
            memcpy(st->setv[st->nset], v, vn), st->setv[st->nset][vn] = 0;
            st->setvl[st->nset++] = (uint16_t)vn;
        }
#undef IS
        i = (size_t)(vz - p) + 1;
    }
    if (!seen_user) return imdb_fail(e, IMDB_ERR_INVALID, "the startup names no user");
    if (seen_opt) {
        int ro = opts_put(st, opt, optn, e);
        if (ro) return ro;
    }
    if (!imdbw_user_ok(st->user, strlen(st->user))) return imdb_fail(e, IMDB_ERR_INVALID, "the startup's user is no role name");
    return IMDB_OK;
}

/* ---- SCRAM-SHA-256 over SASL ---- */
static bool printable_nonce(const char *s, size_t n)
{
    if (!n || n > PGFE_NONCE_MAX) return false;
    for (size_t i = 0; i < n; i++)
        if (s[i] < 0x21 || s[i] > 0x7e || s[i] == ',') return false;
    return true;
}

int pgfe_scram_first(pgfe_scram *st, const uint8_t *body, size_t len, const uint8_t *salt, size_t saltlen, uint32_t iter,
                     const uint8_t *endpoint, imdb_err *e)
{
    memset(st, 0, sizeof *st);
    memcpy(st->code, "08P01", 6);
    static const char mech[] = "SCRAM-SHA-256", plus[] = "SCRAM-SHA-256-PLUS", ep[] = "p=tls-server-end-point,,";
    size_t ml = 0;
    if (len >= sizeof plus && !memcmp(body, plus, sizeof plus) && endpoint) ml = sizeof plus, st->plus = true;
    else if (len >= sizeof mech && !memcmp(body, mech, sizeof mech)) ml = sizeof mech; /* its NUL included */
    else return imdb_fail(e, IMDB_ERR_AUTH, "client selected an invalid SASL authentication mechanism");
    if (len < ml + 4) return imdb_fail(e, IMDB_ERR_AUTH, "malformed SCRAM message");
    uint32_t n = g32(body + ml);
    if (n > PGFE_SASL_MAX || ml + 4 + (size_t)n != len) return imdb_fail(e, IMDB_ERR_AUTH, "malformed SCRAM message");
    const char *m = (const char *)body + ml + 4;
    if (memchr(m, 0, n)) return imdb_fail(e, IMDB_ERR_AUTH, "malformed SCRAM message");
    /* gs2-header (no authzid): PLUS's p=tls-server-end-point alone; SCRAM-SHA-256's n,, or y,, (y,, a downgrade while PLUS
     * is offered); PostgreSQL 14's verdicts and codes */
    size_t gl = 0;
    if (st->plus) {
        if (n >= 2 && m[0] == 'p' && m[1] == '=') {
            if (n < sizeof ep - 1 || memcmp(m, ep, sizeof ep - 1)) {
                const char *cm = memchr(m, ',', n);
                size_t tl = cm ? (size_t)(cm - m) - 2 : n - 2; /* the type's name, as PostgreSQL names it (32 bytes at most) */
                return imdb_fail(e, IMDB_ERR_AUTH, "unsupported SCRAM channel-binding type \"%.*s\"", (int)(tl > 32 ? 32 : tl), m + 2);
            }
            gl = sizeof ep - 1;
            memcpy(st->cbind, endpoint, 32);
        } else {
            return imdb_fail(e, IMDB_ERR_AUTH, "malformed SCRAM message"); /* PLUS selected without its binding data */
        }
    } else if (n >= 3 && (m[0] == 'n' || m[0] == 'y') && m[1] == ',' && m[2] == ',') {
        if (m[0] == 'y' && endpoint) {
            memcpy(st->code, "28000", 6), st->bindref = true;
            return imdb_fail(e, IMDB_ERR_AUTH, "SCRAM channel binding negotiation error");
        }
        gl = 3;
    } else {
        return imdb_fail(e, IMDB_ERR_AUTH, "malformed SCRAM message"); /* p= under SCRAM-SHA-256, an authzid, anything else */
    }
    memcpy(st->gs2, m, gl), st->glen = gl;
    const char *bare = m + gl;
    size_t bn = n - gl;
    /* n=saslname,r=nonce: nothing after (an extension refused: PostgreSQL refuses m=) */
    if (bn < 2 || memcmp(bare, "n=", 2)) return imdb_fail(e, IMDB_ERR_AUTH, "a SCRAM first message without n=");
    const char *c = memchr(bare, ',', bn);
    if (!c || (size_t)(c - bare) + 3 > bn || memcmp(c + 1, "r=", 2)) return imdb_fail(e, IMDB_ERR_AUTH, "a SCRAM first message without r=");
    const char *cn = c + 3;
    size_t cnn = (size_t)(bare + bn - cn);
    if (!printable_nonce(cn, cnn)) return imdb_fail(e, IMDB_ERR_AUTH, "a SCRAM nonce");
    memcpy(st->bare, bare, bn), st->blen = bn;
    uint8_t rnd[18];
    char sn[25];
    if (imdb_random(rnd, sizeof rnd, e)) return e->code;
    b64_put(rnd, sizeof rnd, sn);
    imdb_wipe(rnd, sizeof rnd);
    snprintf(st->nonce, sizeof st->nonce, "%.*s%s", (int)cnn, cn, sn);
    char sb[4 * ((IMDB_SCRAM_SALT_MAX + 2) / 3) + 1];
    if (saltlen > IMDB_SCRAM_SALT_MAX) return imdb_fail(e, IMDB_ERR_AUTH, "a salt past %u bytes", (unsigned)IMDB_SCRAM_SALT_MAX);
    b64_put(salt, saltlen, sb);
    int k = snprintf(st->first, sizeof st->first, "r=%s,s=%s,i=%u", st->nonce, sb, iter);
    if (k < 0 || (size_t)k >= sizeof st->first) return imdb_fail(e, IMDB_ERR_AUTH, "a SCRAM first message too long");
    st->flen = (size_t)k;
    return IMDB_OK;
}

int pgfe_scram_final(pgfe_scram *st, const uint8_t *body, size_t len, const uint8_t stored[32], const uint8_t server_key[32],
                     bool *proven, char sfinal[64], imdb_err *e)
{
    *proven = false;
    sfinal[0] = 0;
    if (len > PGFE_SASL_MAX || memchr(body, 0, len)) return imdb_fail(e, IMDB_ERR_AUTH, "a SASL response's length");
    const char *m = (const char *)body;
    /* c=base64(gs2 header || PLUS's endpoint hash),r=nonce,p=base64(proof): exactly these, in this order; a c= of the
     * right form but other bytes the binding's check failing (28000), anything else malformed (08P01): PostgreSQL 14's */
    uint8_t cin[sizeof st->gs2 + 32];
    size_t cil = st->glen;
    memcpy(cin, st->gs2, st->glen);
    if (st->plus) memcpy(cin + cil, st->cbind, 32), cil += 32;
    char cb[4 * ((sizeof cin + 2) / 3) + 1];
    b64_put(cin, cil, cb); /* "biws" or "eSws" for n,, and y,, */
    size_t cbn = strlen(cb), nn = strlen(st->nonce);
    size_t head = 2 + cbn + 3 + nn; /* c=...,r=... (the AuthMessage's without-proof part) */
    memcpy(st->code, "08P01", 6);
    if (len < 2 || memcmp(m, "c=", 2)) return imdb_fail(e, IMDB_ERR_AUTH, "malformed SCRAM message");
    const char *cend = memchr(m, ',', len);
    if (cend && ((size_t)(cend - m) - 2 != cbn || memcmp(m + 2, cb, cbn))) { /* c= of other bytes, any length: PostgreSQL 14's two
                                                                         * verdicts (raw/rawtls-pg2.out) */
        if (!st->plus) return imdb_fail(e, IMDB_ERR_AUTH, "unexpected SCRAM channel-binding attribute in client-final-message");
        memcpy(st->code, "28000", 6), st->bindref = true;
        return imdb_fail(e, IMDB_ERR_AUTH, "SCRAM channel binding check failed");
    }
    if (len < head + 3 + 44 || memcmp(m + 2, cb, cbn) || memcmp(m + 2 + cbn, ",r=", 3) ||
        memcmp(m + 5 + cbn, st->nonce, nn) || memcmp(m + head, ",p=", 3) || len != head + 3 + 44)
        return imdb_fail(e, IMDB_ERR_AUTH, "malformed SCRAM message");
    uint8_t proof[32], sig[32], key[32], h[32];
    if (b64_get(m + head + 3, 44, proof, sizeof proof) != 32) return imdb_fail(e, IMDB_ERR_AUTH, "a SCRAM proof's encoding");
    imdb_hmac mac;
    imdb_hmac_init(&mac, stored, 32);
    imdb_hmac_update(&mac, st->bare, st->blen);
    imdb_hmac_update(&mac, ",", 1);
    imdb_hmac_update(&mac, st->first, st->flen);
    imdb_hmac_update(&mac, ",", 1);
    imdb_hmac_update(&mac, m, head);
    imdb_hmac_final(&mac, sig);
    for (int i = 0; i < 32; i++) key[i] = proof[i] ^ sig[i];
    imdb_sha256(key, sizeof key, h);
    *proven = imdb_ct_eq(h, stored, 32);
    imdb_hmac_init(&mac, server_key, 32);
    imdb_hmac_update(&mac, st->bare, st->blen);
    imdb_hmac_update(&mac, ",", 1);
    imdb_hmac_update(&mac, st->first, st->flen);
    imdb_hmac_update(&mac, ",", 1);
    imdb_hmac_update(&mac, m, head);
    imdb_hmac_final(&mac, sig);
    memcpy(sfinal, "v=", 2);
    b64_put(sig, sizeof sig, sfinal + 2);
    imdb_wipe(proof, sizeof proof), imdb_wipe(sig, sizeof sig), imdb_wipe(key, sizeof key), imdb_wipe(h, sizeof h);
    imdb_wipe(&mac, sizeof mac);
    return IMDB_OK;
}

void pgfe_put_auth(imdbw_buf *b, uint32_t code, const void *data, size_t n)
{
    size_t at = msg_begin(b, 'R');
    p32(b, code);
    if (n) imdbw_put(b, data, n);
    msg_end(b, at);
}

static void put_fields(imdbw_buf *b, char type, const char *sev, const char *sqlstate, const char *msg)
{
    size_t at = msg_begin(b, type);
    p8(b, 'S'), pstr(b, sev);
    p8(b, 'V'), pstr(b, sev);
    p8(b, 'C'), pstr(b, sqlstate);
    p8(b, 'M'), pstr(b, msg);
    p8(b, 0);
    msg_end(b, at);
}

void pgfe_put_error(imdbw_buf *b, bool fatal, const char *sqlstate, const char *msg)
{
    put_fields(b, 'E', fatal ? "FATAL" : "ERROR", sqlstate, msg);
}

void pgfe_put_notice(imdbw_buf *b, bool warning, const char *msg, const char *detail)
{
    const char *sev = warning ? "WARNING" : "NOTICE";
    size_t at = msg_begin(b, 'N');
    p8(b, 'S'), pstr(b, sev);
    p8(b, 'V'), pstr(b, sev);
    p8(b, 'C'), pstr(b, warning ? "01000" : "00000");
    p8(b, 'M'), pstr(b, msg);
    if (detail && *detail) p8(b, 'D'), pstr(b, detail);
    p8(b, 0);
    msg_end(b, at);
}

/* the appendix of pg-frontend-plan.md: a code's class (a sub-code where PostgreSQL splits one is a later step: the
 * engine's own, never its words) */

/* ---- text output (PostgreSQL 14's) ---- */
static void put_fmt(imdbw_buf *b, const char *s) { imdbw_put(b, s, strlen(s)); }
static void put_i128(imdbw_buf *b, __int128 v, uint8_t scale)
{
    char d[48];
    int n = 0;
    bool neg = v < 0;
    unsigned __int128 u = neg ? (unsigned __int128)(-(v + 1)) + 1 : (unsigned __int128)v;
    do d[n++] = (char)('0' + (int)(u % 10)), u /= 10;
    while (u);
    while (n <= scale) d[n++] = '0'; /* a leading zero before the point */
    if (neg) imdbw_put(b, "-", 1);
    for (int i = n - 1; i >= 0; i--) {
        imdbw_put(b, &d[i], 1);
        if (i == scale && scale) imdbw_put(b, ".", 1);
    }
}
/* seconds and microseconds: SS and a fraction, its trailing zeros dropped (AppendSeconds, fillzeros) */
static void put_secs(imdbw_buf *b, int64_t sec, int64_t us)
{
    char s[24];
    snprintf(s, sizeof s, "%02lld", (long long)sec);
    put_fmt(b, s);
    if (us) {
        char f[8];
        snprintf(f, sizeof f, "%06lld", (long long)us);
        int n = 6;
        while (n > 0 && f[n - 1] == '0') n--;
        imdbw_put(b, ".", 1);
        imdbw_put(b, f, (size_t)n);
    }
}
/* a day count since 1970-01-01 as its civil date (Hinnant's days_from_civil inverted: the proleptic Gregorian calendar, as
 * PostgreSQL's) */
static void civil(int64_t z, int *y, int *m, int *d)
{
    z += 719468;
    int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    int64_t doe = z - era * 146097;
    int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    int64_t mp = (5 * doy + 2) / 153;
    *d = (int)(doy - (153 * mp + 2) / 5 + 1);
    *m = (int)(mp < 10 ? mp + 3 : mp - 9);
    *y = (int)(yoe + era * 400 + (*m <= 2));
}
/* a date, and whether it is BC: year 0 and before (astronomical) PostgreSQL writes as 1 - y with " BC" after the value
 * (s88: a TIMESTAMPTZ's wall clock reaches year 0 under a zone west of UTC; a DATE's range never does) */
static bool put_date(imdbw_buf *b, int64_t days)
{
    int y, m, d;
    civil(days, &y, &m, &d);
    bool bc = y <= 0;
    char s[48];
    snprintf(s, sizeof s, "%04d-%02d-%02d", bc ? 1 - y : y, m, d);
    put_fmt(b, s);
    return bc;
}
static int64_t fdiv(int64_t a, int64_t b) { return a / b - (a % b != 0 && (a < 0) != (b < 0)); }
static void put_ts(imdbw_buf *b, int64_t us, bool tz, int32_t off)
{
    if (tz) us += (int64_t)off * 1000000; /* the wall clock in the session's zone (a TIMESTAMPTZ's range far inside int64) */
    int64_t days = fdiv(us, 86400000000LL), rem = us - days * 86400000000LL;
    bool bc = put_date(b, days);
    char s[48];
    snprintf(s, sizeof s, " %02lld:%02lld:", (long long)(rem / 3600000000LL), (long long)(rem / 60000000LL % 60));
    put_fmt(b, s);
    put_secs(b, rem / 1000000 % 60, rem % 1000000);
    if (tz) { /* PostgreSQL's EncodeTimezone: the hours, then minutes when either rest is not 0, then seconds when not 0 */
        uint32_t a = off < 0 ? (uint32_t)0 - (uint32_t)off : (uint32_t)off;
        snprintf(s, sizeof s, "%c%02u", off < 0 ? '-' : '+', a / 3600);
        put_fmt(b, s);
        if (a % 3600) {
            snprintf(s, sizeof s, ":%02u", a / 60 % 60);
            put_fmt(b, s);
            if (a % 60) snprintf(s, sizeof s, ":%02u", a % 60), put_fmt(b, s);
        }
    }
    if (bc) put_fmt(b, " BC");
}
/* FLOAT64: the shortest digits that read back (PostgreSQL 12's float8out, extra_float_digits 1), positional when the
 * exponent is -4 to 14, else d.ddde+XX */
static void put_f64(imdbw_buf *b, uint64_t bits)
{
    double v;
    memcpy(&v, &bits, sizeof v);
    char t[40];
    int p;
    for (p = 1; p <= 17; p++) {
        snprintf(t, sizeof t, "%.*e", p - 1, v);
        double back;
        if (sscanf(t, "%lf", &back) == 1 && back == v) break;
    }
    /* t: [-]d[.ddd]e[+-]XX */
    char *ep = strchr(t, 'e');
    int ex = ep ? atoi(ep + 1) : 0;
    char dig[24];
    int nd = 0;
    for (const char *q = t; q < ep; q++)
        if (*q >= '0' && *q <= '9') dig[nd++] = *q;
    bool neg = t[0] == '-';
    if (neg) imdbw_put(b, "-", 1);
    if (ex < -4 || ex >= 15) {
        imdbw_put(b, dig, 1);
        if (nd > 1) imdbw_put(b, ".", 1), imdbw_put(b, dig + 1, (size_t)nd - 1);
        char x[8];
        snprintf(x, sizeof x, "e%c%02d", ex < 0 ? '-' : '+', ex < 0 ? -ex : ex);
        put_fmt(b, x);
    } else if (ex < 0) {
        imdbw_put(b, "0.", 2);
        for (int i = 0; i < -ex - 1; i++) imdbw_put(b, "0", 1);
        imdbw_put(b, dig, (size_t)nd);
    } else {
        for (int i = 0; i <= ex; i++) imdbw_put(b, i < nd ? &dig[i] : "0", 1);
        if (nd > ex + 1) imdbw_put(b, ".", 1), imdbw_put(b, dig + ex + 1, (size_t)(nd - ex - 1));
    }
}
/* INTERVAL in the postgres IntervalStyle (EncodeInterval: a field's + after a negative one, the time part's sign) */
static void iv_part(imdbw_buf *b, int64_t v, const char *unit, bool *zero, bool *before)
{
    if (!v) return;
    char s[48];
    snprintf(s, sizeof s, "%s%s%lld %s%s", *zero ? "" : " ", *before && v > 0 ? "+" : "", (long long)v, unit, v != 1 ? "s" : "");
    put_fmt(b, s);
    *before = v < 0;
    *zero = false;
}
static void put_iv(imdbw_buf *b, int32_t mon, int32_t day, int64_t us)
{
    bool zero = true, before = false;
    iv_part(b, mon / 12, "year", &zero, &before);
    iv_part(b, mon % 12, "mon", &zero, &before);
    iv_part(b, day, "day", &zero, &before);
    int64_t h = us / 3600000000LL, mi = us / 60000000LL % 60, se = us / 1000000 % 60, f = us % 1000000;
    if (zero || h || mi || se || f) {
        bool minus = h < 0 || mi < 0 || se < 0 || f < 0;
        char s[48];
        snprintf(s, sizeof s, "%s%s%02lld:%02lld:", zero ? "" : " ", minus ? "-" : before ? "+" : "", (long long)(h < 0 ? -h : h),
                 (long long)(mi < 0 ? -mi : mi));
        put_fmt(b, s);
        put_secs(b, se < 0 ? -se : se, f < 0 ? -f : f);
    }
}

void pgfe_text(const imdbw_value *v, imdbw_buf *b) { pgfe_text_at(v, 0, b); }

void pgfe_text_at(const imdbw_value *v, int32_t tz_off, imdbw_buf *b)
{
    char s[64];
    switch (v->type) {
    case IMDBW_T_INT64: snprintf(s, sizeof s, "%lld", (long long)v->i), put_fmt(b, s); break;
    case IMDBW_T_FLOAT64: put_f64(b, v->f); break;
    case IMDBW_T_BOOL: put_fmt(b, v->i ? "t" : "f"); break;
    case IMDBW_T_TEXT: case IMDBW_T_ENUM: imdbw_put(b, v->s, v->len); break;
    case IMDBW_T_DECIMAL: put_i128(b, v->d, v->scale); break;
    case IMDBW_T_TIMESTAMP: put_ts(b, v->i, false, 0); break;
    case IMDBW_T_TIMESTAMPTZ: put_ts(b, v->i, true, tz_off); break;
    case IMDBW_T_DATE:
        if (put_date(b, v->day)) put_fmt(b, " BC");
        break;
    case IMDBW_T_TIME: {
        snprintf(s, sizeof s, "%02lld:%02lld:", (long long)(v->i / 3600000000LL), (long long)(v->i / 60000000LL % 60));
        put_fmt(b, s);
        put_secs(b, v->i / 1000000 % 60, v->i % 1000000);
        break;
    }
    case IMDBW_T_UUID:
        for (int i = 0; i < 16; i++) {
            snprintf(s, sizeof s, "%s%02x", i == 4 || i == 6 || i == 8 || i == 10 ? "-" : "", v->s[i]);
            put_fmt(b, s);
        }
        break;
    case IMDBW_T_BYTEA:
        put_fmt(b, "\\x");
        for (uint32_t i = 0; i < v->len; i++) snprintf(s, sizeof s, "%02x", v->s[i]), put_fmt(b, s);
        break;
    case IMDBW_T_INTERVAL: put_iv(b, v->mon, v->day, v->i); break;
    default: break;
    }
}

uint32_t pgfe_oid(const imdbw_col *c, int16_t *size, int32_t *typmod)
{
    *typmod = -1;
    switch (c->type) {
    case IMDBW_T_INT64:
        *size = c->precision == 16 ? 2 : c->precision == 32 ? 4 : 8;
        return c->precision == 16 ? 21 : c->precision == 32 ? 23 : 20;
    case IMDBW_T_FLOAT64: *size = 8; return 701;
    case IMDBW_T_BOOL: *size = 1; return 16;
    case IMDBW_T_TEXT:
        *size = -1;
        if (c->precision) { /* VARCHAR(n): its length (COLUMNS' precision) */
            *typmod = (int32_t)c->precision + 4;
            return 1043;
        }
        return 25;
    case IMDBW_T_DECIMAL:
        *size = -1;
        if (c->precision) *typmod = (int32_t)(((uint32_t)c->precision << 16) | c->scale) + 4;
        return 1700;
    case IMDBW_T_TIMESTAMP: *size = 8; return 1114;
    case IMDBW_T_TIMESTAMPTZ: *size = 8; return 1184;
    case IMDBW_T_DATE: *size = 4; return 1082;
    case IMDBW_T_TIME: *size = 8; return 1083;
    case IMDBW_T_UUID: *size = 16; return 2950;
    case IMDBW_T_BYTEA: *size = -1; return 17;
    case IMDBW_T_INTERVAL: *size = 16; return 1186;
    default: *size = -1; return 25; /* an ENUM (its label: slice 1), a column of no known type (SHOW's): text */
    }
}

void pgfe_tag(const char *verb, uint64_t count, char *out, size_t cap)
{
    if (!strcmp(verb, "INSERT")) snprintf(out, cap, "INSERT 0 %llu", (unsigned long long)count);
    else if (!strcmp(verb, "SELECT") || !strcmp(verb, "UPDATE") || !strcmp(verb, "DELETE") || !strcmp(verb, "COPY"))
        snprintf(out, cap, "%s %llu", verb, (unsigned long long)count);
    else snprintf(out, cap, "%s", verb);
}

/* ---- a connection's streams ---- */
struct pgfe {
    uint32_t pid, key;
    char user[IMDBW_USER], app[64];
    /* inbound: v3 bytes read, a message at a time; the IMDBWIR1 frames made of them, served from win_at */
    uint8_t *vin;
    size_t vin_len, vin_cap;
    imdbw_buf win;
    size_t win_at;
    bool in_closed;
    uint32_t dleft; /* PGCOPY: a CopyData's bytes still to come, each piece a COPY_DATA frame as it arrives (never held whole) */
    /* outbound: an IMDBWIR1 frame arriving (head, then body), the last COLUMNS, the v3 bytes made, sent from vout_at */
    uint8_t head[IMDBW_HEAD];
    uint32_t hgot, blen, bgot;
    uint8_t type;
    uint8_t *body;
    imdbw_msg cols;
    uint8_t *cbody;
    bool has_cols, copy_out, failed, super, skip_t;
    bool cin_seen; /* PGCOPY: a COPY_IN since the last DONE or ERROR (a COPY FROM's: its DONE no COPY TO's) */
    uint16_t ccols; /* integ I2: PGO_COPY's count, for the next G or H (0 when none came: none listed), to its DONE or ERROR */
    uint16_t nrf;                   /* slice 2b: the next rows' result formats (PGO_FMT), to their DONE */
    uint8_t rfmt[IMDBW_VALUES_MAX];
    int32_t *tzo;                   /* s88 (J): a PGO_TZ's offsets, pending (tz_pending) for the next ROWS frame */
    uint32_t ntz, tz_at;
    bool tz_pending;
    char state; /* the last ReadyForQuery's: I, T or E */
    imdbw_buf vout;
    size_t vout_at;
};

pgfe *pgfe_new(uint32_t pid, uint32_t key, const char *user, const char *application_name, bool super)
{
    pgfe *f = imdbw_alloc(1, sizeof *f);
    if (!f) return NULL;
    f->pid = pid, f->key = key, f->super = super, f->state = 'I';
    snprintf(f->user, sizeof f->user, "%s", user);
    snprintf(f->app, sizeof f->app, "%s", application_name ? application_name : "");
    imdbw_buf_init(&f->win);
    imdbw_buf_init(&f->vout);
    return f;
}

void pgfe_free(pgfe *f)
{
    if (!f) return;
    imdbw_free(f->vin);
    imdbw_buf_free(&f->win);
    imdbw_buf_free(&f->vout);
    imdbw_free(f->body);
    if (f->has_cols) imdbw_msg_free(&f->cols);
    imdbw_free(f->cbody);
    imdbw_free(f->tzo);
    imdbw_free(f);
}

/* the inbound stream ends: the error out to the client first (FATAL: PostgreSQL closes after one), nothing more read */
static void in_fail(pgfe *f, const char *sqlstate, const char *msg)
{
    if (f->in_closed) return;
    pgfe_put_error(&f->vout, true, sqlstate, msg);
    f->in_closed = true;
    imdbw_msg t = {.type = IMDBW_TERMINATE}; /* the session ends behind what runs, as a client's Terminate */
    imdbw_msg_put(&f->win, &t, NULL);
}

typedef struct split_acc {
    imdbw_text *t;
    uint32_t n;
    bool over;
} split_acc;
static int split_cb(void *arg, const char *s, size_t n)
{
    split_acc *a = arg;
    if (a->n >= IMDBW_BATCH_MAX || n > IMDBW_SQL_MAX) {
        a->over = true;
        return IMDB_ERR_LIMIT;
    }
    a->t[a->n++] = (imdbw_text){(const uint8_t *)s, (uint32_t)n};
    return IMDB_OK;
}

/* N2a slice 2: an extended message whole, as a request of the connection's own */
static void in_internal(pgfe *f, uint8_t type, const uint8_t *body, uint32_t n)
{
    pgfe_put_frame(&f->win, type, body, n);
    if (f->win.err) f->failed = true;
}

/* a Q: its statements (imagedb's splitter: the rules its parser takes) as one QUERY, none of them with values */
static void in_query(pgfe *f, const uint8_t *body, uint32_t n)
{
    if (!n || body[n - 1] || memchr(body, 0, n - 1)) return in_fail(f, "08P01", "a Query message's text not one NUL-terminated string");
    if (!imdb_utf8_valid(body, n - 1, NULL)) return in_fail(f, "22021", "a query's text is not UTF-8");
    split_acc a = {imdbw_alloc(IMDBW_BATCH_MAX, sizeof *a.t), 0, false};
    imdbw_span *sp = imdbw_alloc(IMDBW_BATCH_MAX, sizeof *sp);
    if (!a.t || !sp) {
        imdbw_free(a.t), imdbw_free(sp);
        f->failed = true;
        return;
    }
    imdb_err e = {0};
    int rc = imdb_split_statements((const char *)body, n - 1, split_cb, &a, &e);
    if (!rc && !a.n) a.t[a.n++] = (imdbw_text){(const uint8_t *)";", 1}; /* an empty query (a QUERY statement is 1 byte at least): the engine's empty statement, an EmptyQueryResponse */
    if (rc) { /* the splitter refused it (a literal not ended, more statements than a batch): the text whole as one statement,
              * so the engine's parser answers it, its ERROR and READY in order behind what runs */
        a.n = 1;
        a.t[0] = (imdbw_text){body, n - 1};
        rc = IMDB_OK;
    }
    {
        for (uint32_t i = 0; i < a.n; i++) sp[i] = (imdbw_span){(const uint8_t *)"", 0, 0};
        imdbw_msg q = {.type = IMDBW_QUERY, .texts = a.t, .ntexts = a.n, .params = sp};
        imdbw_msg_put(&f->win, &q, NULL);
    }
    imdbw_free(a.t), imdbw_free(sp);
    if (f->win.err) f->failed = true;
}

/* PGCOPY: a piece of a CopyData's body, a COPY_DATA frame of its own (the frame's bytes the piece's) */
static void in_copy_data(pgfe *f, const uint8_t *p, uint32_t n)
{
    imdbw_msg d = {.type = IMDBW_COPY_DATA, .data = p, .dlen = n};
    imdbw_msg_put(&f->win, &d, NULL);
    if (f->win.err) f->failed = true;
}

/* PGCOPY: CopyFail: one NUL-terminated string, UTF-8 (the client's reason, PostgreSQL's words around it: the server's), a
 * COPY_FAIL of at most IMDBW_MESSAGE_MAX bytes of it, cut at a character */
static void in_copy_fail(pgfe *f, const uint8_t *body, uint32_t n)
{
    if (!n || body[n - 1] || memchr(body, 0, n - 1)) return in_fail(f, "08P01", "a CopyFail message's text not one NUL-terminated string");
    if (!imdb_utf8_valid(body, n - 1, NULL)) return in_fail(f, "22021", "a CopyFail message's text is not UTF-8");
    imdbw_text t = {body, (uint32_t)imdbw_utf8_fit(body, n - 1, IMDBW_MESSAGE_MAX)};
    imdbw_msg m = {.type = IMDBW_COPY_FAIL, .texts = &t, .ntexts = 1};
    imdbw_msg_put(&f->win, &m, NULL);
    if (f->win.err) f->failed = true;
}

size_t pgfe_in_room(const pgfe *f)
{
    if (f->in_closed || f->failed) return 0;
    /* a message's head and body at most: read no further ahead than one message past what pull has taken */
    return f->win.len - f->win_at > 0 ? 0 : 16384;
}

void pgfe_in_feed(pgfe *f, const uint8_t *p, size_t n)
{
    if (f->in_closed || f->failed || !n) return;
    if (f->vin_len + n > f->vin_cap) {
        size_t cap = f->vin_cap ? f->vin_cap : 4096;
        while (cap < f->vin_len + n) cap *= 2;
        if (cap > PGFE_MSG_MAX + 5 + 16384) cap = PGFE_MSG_MAX + 5 + 16384;
        if (cap < f->vin_len + n) return in_fail(f, "08P01", "a message past its bound");
        uint8_t *q = imdbw_alloc(cap, 1);
        if (!q) {
            f->failed = true;
            return;
        }
        if (f->vin_len) memcpy(q, f->vin, f->vin_len);
        imdbw_free(f->vin);
        f->vin = q, f->vin_cap = cap;
    }
    memcpy(f->vin + f->vin_len, p, n);
    f->vin_len += n;
    size_t at = 0;
    for (;;) {
        if (f->in_closed || f->failed) break;
        if (f->dleft) { /* PGCOPY: a CopyData's body, streamed: what has come, a COPY_DATA frame (the server's spool or its
                         * refusal decides; outside a COPY it is dropped, PostgreSQL's rule) */
            size_t k = f->vin_len - at < f->dleft ? f->vin_len - at : f->dleft;
            if (!k) break;
            in_copy_data(f, f->vin + at, (uint32_t)k);
            at += k, f->dleft -= (uint32_t)k;
            continue;
        }
        if (f->vin_len - at < 5) break;
        uint8_t type = f->vin[at];
        uint32_t len = g32(f->vin + at + 1);
        uint32_t max = type == 'Q' || type == 'P' || type == 'B' ? PGFE_MSG_MAX : type == 'd' ? PGFE_COPY_DATA_MAX : PGFE_SMALL_MAX;
        if (len < 4 || len - 4 > max) {
            in_fail(f, "08P01", "a message's length past its bound");
            break;
        }
        if (type == 'd') { /* PGCOPY: its body taken as it arrives, so none of it waits whole in memory */
            at += 5;
            f->dleft = len - 4;
            continue;
        }
        if (f->vin_len - at < 1 + (size_t)len) break; /* the rest still arriving */
        const uint8_t *body = f->vin + at + 5;
        uint32_t bn = len - 4;
        at += 1 + (size_t)len;
        switch (type) {
        case 'Q': in_query(f, body, bn); break;
        case 'P': in_internal(f, PGI_PARSE, body, bn); break; /* N2a slice 2: the extended query protocol */
        case 'B': in_internal(f, PGI_BIND, body, bn); break;
        case 'D': in_internal(f, PGI_DESCRIBE, body, bn); break;
        case 'E': in_internal(f, PGI_EXECUTE, body, bn); break;
        case 'S': in_internal(f, PGI_SYNC, body, bn); break;
        case 'C': in_internal(f, PGI_CLOSE, body, bn); break;
        case 'H': in_internal(f, PGI_FLUSH, body, bn); break;
        case 'c': /* PGCOPY: CopyDone, of no body */
            if (bn) {
                in_fail(f, "08P01", "a CopyDone with a body");
            } else {
                imdbw_msg d = {.type = IMDBW_COPY_DONE};
                imdbw_msg_put(&f->win, &d, NULL);
                if (f->win.err) f->failed = true;
            }
            break;
        case 'f': in_copy_fail(f, body, bn); break; /* PGCOPY */
        case 'X':
            if (bn) {
                in_fail(f, "08P01", "a Terminate with a body");
            } else {
                imdbw_msg t = {.type = IMDBW_TERMINATE};
                imdbw_msg_put(&f->win, &t, NULL);
                f->in_closed = true;
            }
            break;
        default:
            in_fail(f, "0A000", type == 'F' ? "the function call protocol: not taken" : "a message this server does not take");
            break;
        }
    }
    if (at) {
        memmove(f->vin, f->vin + at, f->vin_len - at);
        f->vin_len -= at;
    }
}

size_t pgfe_in_take(pgfe *f, uint8_t *p, size_t n)
{
    size_t k = f->win.len - f->win_at;
    if (k > n) k = n;
    if (!k) return 0; /* (no buffer yet) */
    memcpy(p, f->win.p + f->win_at, k);
    f->win_at += k;
    if (f->win_at == f->win.len) imdbw_buf_reset(&f->win), f->win_at = 0;
    return k;
}

bool pgfe_in_pending(const pgfe *f) { return f->win.len > f->win_at; }
bool pgfe_in_closed(const pgfe *f) { return f->in_closed; }
bool pgfe_failed(const pgfe *f) { return f->failed || f->vout.err || f->win.err; }

void pgfe_put_param(imdbw_buf *b, const char *name, const char *value)
{
    size_t at = msg_begin(b, 'S');
    pstr(b, name), pstr(b, value);
    msg_end(b, at);
}

/* the session's start: what PostgreSQL's server reports after AuthenticationOk, its cancel key, its readiness */
static void out_session(pgfe *f)
{
    imdbw_buf *b = &f->vout;
    pgfe_put_param(b, "application_name", f->app);
    pgfe_put_param(b, "client_encoding", "UTF8");
    pgfe_put_param(b, "DateStyle", "ISO, MDY");
    pgfe_put_param(b, "default_transaction_read_only", "off"); /* (PostgreSQL 14's set: a primary, never read-only by default) */
    pgfe_put_param(b, "in_hot_standby", "off");
    pgfe_put_param(b, "integer_datetimes", "on");
    pgfe_put_param(b, "IntervalStyle", "postgres");
    pgfe_put_param(b, "is_superuser", f->super ? "on" : "off");
    pgfe_put_param(b, "server_encoding", "UTF8");
    pgfe_put_param(b, "server_version", "14.0 (imagedb)");
    pgfe_put_param(b, "session_authorization", f->user);
    pgfe_put_param(b, "standard_conforming_strings", "on");
    pgfe_put_param(b, "TimeZone", "UTC");
    size_t at = msg_begin(b, 'K');
    p32(b, f->pid), p32(b, f->key);
    msg_end(b, at);
    at = msg_begin(b, 'Z');
    p8(b, 'I');
    msg_end(b, at);
}

/* integ I2: a CopyInResponse's or CopyOutResponse's body after its type byte (PostgreSQL 14's, PGCOPY.md (a), (h)): the
 * overall format 0 (text: CSV is textual too), its column count (PGO_COPY's: 0 when none came, as a COPY (query) TO's), and a
 * format code 0 for each column */
static void copy_resp_body(imdbw_buf *b, const pgfe *f)
{
    p8(b, 0), p16(b, f->ccols);
    for (uint16_t i = 0; i < f->ccols; i++) p16(b, 0);
}

static void out_rows(pgfe *f, const imdbw_msg *m)
{
    imdbw_buf *b = &f->vout;
    imdb_rd rd;
    imdbw_span_begin(&m->vals, &rd);
    for (uint32_t r = 0; r < m->nsets; r++) {
        size_t at = msg_begin(b, 'D');
        p16(b, f->cols.ncols);
        for (uint16_t c = 0; c < f->cols.ncols; c++) {
            imdbw_value v;
            if (!imdbw_span_next(&rd, &v)) {
                f->failed = true;
                return;
            }
            if (v.null) {
                p32(b, 0xffffffffu);
                continue;
            }
            int32_t off = 0;
            if (v.type == IMDBW_T_TIMESTAMPTZ) { /* s88 (J): its offset the PGO_TZ before this frame's, in order */
                if (!f->tz_pending || f->tz_at >= f->ntz) {
                    f->failed = true;
                    return;
                }
                off = f->tzo[f->tz_at++];
            }
            size_t vl = b->len;
            p32(b, 0);
            if (f->nrf == 1 ? f->rfmt[0] : c < f->nrf && f->rfmt[c]) pgfe_bin(&v, &f->cols.cols[c], b); /* slice 2b */
            else pgfe_text_at(&v, off, b);
            if (!b->err) {
                uint32_t n = (uint32_t)(b->len - vl - 4);
                b->p[vl] = (uint8_t)(n >> 24), b->p[vl + 1] = (uint8_t)(n >> 16), b->p[vl + 2] = (uint8_t)(n >> 8), b->p[vl + 3] = (uint8_t)n;
            }
        }
        msg_end(b, at);
    }
    if (f->tz_pending && f->tz_at != f->ntz) { /* (an offset no value took: the engine thread's bug) */
        f->failed = true;
        return;
    }
    f->tz_pending = false;
}

static void out_frame(pgfe *f)
{
    if (f->tz_pending && f->type != IMDBW_ROWS) { /* s88 (J): a PGO_TZ is its ROWS frame's alone, right after it */
        f->failed = true;
        return;
    }
    if (f->type == PGO_TZ) { /* s88 (J): u32 n, then n i32 offsets, little-endian, each a zone's */
        uint32_t n = f->blen >= 4 ? (uint32_t)f->body[0] | (uint32_t)f->body[1] << 8 | (uint32_t)f->body[2] << 16 | (uint32_t)f->body[3] << 24 : 0;
        if (f->blen < 4 || n > (f->blen - 4) / 4 || f->blen != 4u + 4u * n) {
            f->failed = true;
            return;
        }
        int32_t *o = imdbw_alloc(n ? n : 1, sizeof *o);
        if (!o) {
            f->failed = true;
            return;
        }
        for (uint32_t i = 0; i < n; i++) {
            const uint8_t *q = f->body + 4 + 4 * i;
            int32_t v = (int32_t)((uint32_t)q[0] | (uint32_t)q[1] << 8 | (uint32_t)q[2] << 16 | (uint32_t)q[3] << 24);
            if (v < -89999 || v > 93599) {
                imdbw_free(o);
                f->failed = true;
                return;
            }
            o[i] = v;
        }
        imdbw_free(f->tzo);
        f->tzo = o, f->ntz = n, f->tz_at = 0, f->tz_pending = true;
        return;
    }
    if (f->type == PGO_RAW) {
 /* N2a slice 2: v3 bytes the engine thread made, whole (checked: a stream ends at a message's end) */
        for (uint32_t at = 0; at < f->blen;) {
            uint32_t len = f->blen - at >= 5 ? g32(f->body + at + 1) : 0;
            if (len < 4 || len > f->blen - at - 1) {
                f->failed = true;
                return;
            }
            at += 1 + len;
        }
        imdbw_put(&f->vout, f->body, f->blen);
        return;
    }
    if (f->type == PGO_NOT) {
        f->skip_t = true;
        return;
    }
    if (f->type == PGO_COPY) { /* integ I2: u16 n, the next G's or H's columns (each text, format 0), bounded as a row's */
        if (f->blen != 2 || (uint16_t)(f->body[0] << 8 | f->body[1]) > IMDB_MAX_COLS) {
            f->failed = true;
            return;
        }
        f->ccols = (uint16_t)(f->body[0] << 8 | f->body[1]);
        return;
    }
    if (f->type == PGO_FMT) { /* slice 2b: u16 n, then n codes of 0 or 1 */
        uint16_t n = f->blen >= 2 ? (uint16_t)(f->body[0] << 8 | f->body[1]) : 0;
        if (f->blen < 2 || n > IMDBW_VALUES_MAX || f->blen != 2u + n) {
            f->failed = true;
            return;
        }
        for (uint16_t i = 0; i < n; i++)
            if (f->body[2 + i] > 1) {
                f->failed = true;
                return;
            }
        f->nrf = n;
        memcpy(f->rfmt, f->body + 2, n);
        return;
    }
    imdbw_msg m;
    memset(&m, 0, sizeof m);
    imdb_err e = {0};
    if (imdbw_msg_get(f->type, f->body, f->blen, f->has_cols ? &f->cols : NULL, &m, &e)) {
        f->failed = true;
        return;
    }
    imdbw_buf *b = &f->vout;
    bool keep = false;
    switch (f->type) {
    case IMDBW_SESSION: out_session(f); break;
    case IMDBW_COLUMNS:
        if (f->has_cols) imdbw_msg_free(&f->cols);
        imdbw_free(f->cbody);
        f->cols = m, f->cbody = f->body, f->has_cols = true, f->body = NULL;
        keep = true;
        if (!f->skip_t) pgfe_put_rowdesc(b, &f->cols); /* an Execute's rows carry none (its portal's Describe did) */
        f->skip_t = false;
        break;
    case IMDBW_ROWS: out_rows(f, &m); break;
    case IMDBW_DONE: {
        f->skip_t = false; /* (an Execute of no rows) */
        f->nrf = 0;
        if (!f->copy_out && !f->cin_seen && m.status.len >= 5 && !memcmp(m.status.p, "COPY ", 5)) {
            /* PGCOPY: a COPY TO of no bytes (no COPY_OUT came): its CopyOutResponse and CopyDone all the same (PostgreSQL's);
             * a COPY FROM's DONE follows its COPY_IN */
            size_t at = msg_begin(b, 'H');
            copy_resp_body(b, f); /* integ I2: its columns (PGO_COPY) */
            msg_end(b, at);
            f->copy_out = true;
        }
        f->cin_seen = false, f->ccols = 0; /* integ I2: the count used, by now */
        if (f->copy_out) { /* COPY TO's end */
            size_t at = msg_begin(b, 'c');
            msg_end(b, at);
            f->copy_out = false;
        }
        if (!m.status.len) {
            size_t at = msg_begin(b, 'I');
            msg_end(b, at);
        } else {
            size_t at = msg_begin(b, 'C');
            imdbw_put(b, m.status.p, m.status.len), p8(b, 0);
            msg_end(b, at);
        }
        break;
    }
    case IMDBW_ERROR: case IMDBW_WARNING: {
        char msg[IMDBW_MESSAGE_MAX + 1];
        if (f->type == IMDBW_ERROR) f->skip_t = false, f->nrf = 0, f->cin_seen = false, f->ccols = 0; /* (an Execute whose result failed
                                                                                          * before its rows; PGCOPY: a COPY) */
        uint32_t n = m.ntexts ? m.texts[0].len : 0;
        if (n > IMDBW_MESSAGE_MAX) n = IMDBW_MESSAGE_MAX;
        if (n) memcpy(msg, m.texts[0].p, n);
        msg[n] = 0;
        if (f->type == IMDBW_ERROR) {
            if (f->copy_out) f->copy_out = false;
            /* in an aborted block (its last ReadyForQuery E) every statement but the one that ends it is refused: 25P02 */
            /* an aborted block's refusal (STATE in state E) PostgreSQL's 25P02; a doomed one's conflict its 40001 (a retry) */
            int ec = m.code <= 0xffffu ? -(int)m.code : 0; /* (the wire's code a u32: one past the engine's an unknown one, XX000) */
            bool ab = f->state == 'E' && ec == IMDB_ERR_STATE;
            char ss[6]; /* L2 (s90): ERROR's own SQLSTATE, as IMDBWIR1 carries it (imdbw_sqlstate: the condition's, else the code's) */
            memcpy(ss, m.sqlstate, 5);
            ss[5] = 0;
            pgfe_put_error(b, false, ab ? "25P02" : ss, msg);
        } else {
            put_fields(b, 'N', "WARNING", "01000", msg);
        }
        break;
    }
    case IMDBW_READY: {
        size_t at = msg_begin(b, 'Z');
        p8(b, m.state == IMDBW_IN_TXN ? 'T' : m.state == IMDBW_DOOMED ? 'E' : 'I');
        f->state = m.state == IMDBW_IN_TXN ? 'T' : m.state == IMDBW_DOOMED ? 'E' : 'I';
        msg_end(b, at);
        break;
    }
    case IMDBW_COPY_OUT: {
        if (!f->copy_out) { /* text format, the statement's columns unknown here: none listed */
            size_t at = msg_begin(b, 'H');
            copy_resp_body(b, f); /* integ I2: its columns (PGO_COPY) */
            msg_end(b, at);
            f->copy_out = true;
        }
        size_t at = msg_begin(b, 'd');
        imdbw_put(b, m.data, m.dlen);
        msg_end(b, at);
        break;
    }
    case IMDBW_COPY_IN: { /* PGCOPY: COPY FROM STDIN's CopyInResponse: text format (CSV is textual: PostgreSQL's 0 too), its
                           * columns unknown here (COPY_IN carries none): none listed, as CopyOutResponse's */
        f->cin_seen = true;
        size_t at = msg_begin(b, 'G');
        copy_resp_body(b, f); /* integ I2: its columns (PGO_COPY) */
        msg_end(b, at);
        break;
    }
    default: break; /* PONG, SESSIONS_LIST, KILL_DONE: answers to frames a v3 client never makes */
    }
    if (!keep) imdbw_msg_free(&m);
}

size_t pgfe_out_feed(pgfe *f, const uint8_t *p, size_t n)
{
    size_t took = 0;
    while (took < n && !f->failed && f->vout.len - f->vout_at < PGFE_OUT_CAP) {
        if (f->hgot < IMDBW_HEAD) {
            size_t k = IMDBW_HEAD - f->hgot;
            if (k > n - took) k = n - took;
            memcpy(f->head + f->hgot, p + took, k);
            f->hgot += (uint32_t)k, took += k;
            if (f->hgot < IMDBW_HEAD) break;
            uint32_t len = (uint32_t)f->head[0] | (uint32_t)f->head[1] << 8 | (uint32_t)f->head[2] << 16 | (uint32_t)f->head[3] << 24;
            imdb_err e = {0};
            if (f->head[4] == PGO_RAW || f->head[4] == PGO_NOT || f->head[4] == PGO_FMT || f->head[4] == PGO_TZ ||
                f->head[4] == PGO_COPY) { /* N2a slice 2: the engine thread's own (never a socket's); integ I2: PGO_COPY */
                if (len < 1 || len > IMDBW_FRAME_MAX) {
                    f->failed = true;
                    break;
                }
                f->type = f->head[4];
            } else if (imdbw_head_get(f->head, true, &len, &f->type, &e)) {
                f->failed = true;
                break;
            }
            f->blen = len - 1, f->bgot = 0;
            f->body = imdbw_alloc(f->blen ? f->blen : 1, 1);
            if (!f->body) {
                f->failed = true;
                break;
            }
        }
        size_t k = f->blen - f->bgot;
        if (k > n - took) k = n - took;
        memcpy(f->body + f->bgot, p + took, k);
        f->bgot += (uint32_t)k, took += k;
        if (f->bgot < f->blen) break;
        out_frame(f);
        imdbw_free(f->body);
        f->body = NULL;
        f->hgot = 0;
    }
    return took;
}

const uint8_t *pgfe_out_peek(const pgfe *f, size_t *n)
{
    *n = f->vout.len - f->vout_at;
    return f->vout.p ? f->vout.p + f->vout_at : (const uint8_t *)""; /* nothing ever written: no buffer */
}

void pgfe_out_drop(pgfe *f, size_t n)
{
    f->vout_at += n;
    if (f->vout_at >= f->vout.len) imdbw_buf_reset(&f->vout), f->vout_at = 0;
}

bool pgfe_out_pending(const pgfe *f) { return f->vout.len > f->vout_at; }

void pgfe_refuse(pgfe *f, const char *msg)
{
    pgfe_put_error(&f->vout, true, "53300", msg);
    f->in_closed = true;
}

/* ---- N2a slice 2 ---- */
void pgfe_put_frame(imdbw_buf *b, uint8_t type, const void *body, size_t n)
{
    imdbw_put_u32(b, (uint32_t)n + 1); /* IMDBWIR1's head: the length of its type and body, little-endian */
    imdbw_put_u8(b, type);
    if (n) imdbw_put(b, body, n);
}

void pgfe_put_msg(imdbw_buf *b, char type, const void *body, size_t n)
{
    size_t at = msg_begin(b, type);
    if (n) imdbw_put(b, body, n);
    msg_end(b, at);
}

void pgfe_put_rowdesc(imdbw_buf *b, const imdbw_msg *cols)
{
    size_t at = msg_begin(b, 'T');
    p16(b, cols->ncols);
    for (uint16_t i = 0; i < cols->ncols; i++) {
        const imdbw_col *c = &cols->cols[i];
        int16_t size;
        int32_t typmod;
        uint32_t oid = pgfe_oid(c, &size, &typmod);
        pstr(b, c->name);
        p32(b, 0), p16(b, 0), p32(b, oid), p16(b, (uint16_t)size), p32(b, (uint32_t)typmod), p16(b, 0);
    }
    msg_end(b, at);
}

/* s100 (4): a parameter's OID by the engine's one table, imdb_pg_type_oid (the OIDs pg_type and pg_attribute show), its
 * width an INT64's (16, 32, or 0); the front end's two differences kept here, explicit: an ENUM goes to a client as text
 * (25: its labels are sent and bound as text, slice 1), where the catalog names the type's own OID, and an undecided type
 * (0), or one the table has no OID for, is text, as the client binds it */
uint32_t pgfe_param_oid(uint8_t type, uint8_t width)
{
    if (!type || type == IMDB_T_ENUM) return 25;
    imdb_column c;
    memset(&c, 0, sizeof c);
    c.type = type;
    if (type == IMDB_T_INT64) c.precision = width;
    uint32_t oid = imdb_pg_type_oid(&c);
    return oid ? oid : 25;
}

void pgfe_oid_type(uint32_t oid, uint8_t *type, uint8_t *width)
{
    *width = 0;
    switch (oid) {
    case 20: *type = IMDB_T_INT64; break;
    case 21: *type = IMDB_T_INT64, *width = 16; break;
    case 23: *type = IMDB_T_INT64, *width = 32; break;
    case 25: *type = IMDB_T_TEXT; break;
    case 1042: case 1043: *type = IMDB_T_TEXT, *width = 1; break; /* format 2: a declared bpchar or varchar bound as its text, a VARCHAR's
                                                                * mark (beside a CHAR a CHAR: PostgreSQL's p(varchar)) */
    case 700: case 701: *type = IMDB_T_FLOAT64; break;
    case 16: *type = IMDB_T_BOOL; break;
    case 1114: *type = IMDB_T_TIMESTAMP; break;
    case 1184: *type = IMDB_T_TIMESTAMPTZ; break;
    case 1082: *type = IMDB_T_DATE; break;
    case 1083: *type = IMDB_T_TIME; break;
    case 2950: *type = IMDB_T_UUID; break;
    case 17: *type = IMDB_T_BYTEA; break;
    case 1186: *type = IMDB_T_INTERVAL; break;
    case 22: case 1005: *type = IMDB_T_I2ARRAY; break; /* D42 #6: int2vector, int2[]: the declaration refused by name (no parameter takes one) */
    default: *type = 0; break; /* 0, numeric (its use's scale), unknown, another: its uses decide */
    }
}

/* ---- slice 2's decoders, through imdb_rd ---- */
static uint16_t rd_be16(imdb_rd *r)
{
    const uint8_t *q = imdb_rd_bytes(r, 2);
    return q ? (uint16_t)(q[0] << 8 | q[1]) : 0;
}
static uint32_t rd_be32(imdb_rd *r)
{
    const uint8_t *q = imdb_rd_bytes(r, 4);
    return q ? g32(q) : 0;
}
/* a NUL-terminated name: UTF-8, at most 63 bytes */
static bool rd_name(imdb_rd *r, char out[64])
{
    const uint8_t *s = r->err ? NULL : r->p + r->off;
    const uint8_t *z = s ? memchr(s, 0, imdb_rd_left(r)) : NULL;
    size_t l = z ? (size_t)(z - s) : 0;
    if (!z || l > 63 || !imdb_utf8_valid(s, l, NULL)) {
        r->err = true;
        return false;
    }
    memcpy(out, s, l);
    out[l] = 0;
    imdb_rd_bytes(r, l + 1);
    return true;
}

int pgfe_parse_get(const uint8_t *b, uint32_t n, pgfe_parse *out, imdb_err *e)
{
    imdb_rd r;
    imdb_rd_init(&r, b, n);
    memset(out, 0, offsetof(pgfe_parse, oids));
    if (!rd_name(&r, out->name)) return imdb_fail(e, IMDB_ERR_INVALID, "a Parse's statement name (UTF-8, at most 63 bytes)");
    const uint8_t *q = r.p + r.off, *z = memchr(q, 0, imdb_rd_left(&r));
    if (!z || !imdb_utf8_valid(q, (size_t)(z - q), NULL)) return imdb_fail(e, IMDB_ERR_INVALID, "a Parse's query (UTF-8, ended by a NUL)");
    out->query = (const char *)q, out->qlen = (uint32_t)(z - q);
    imdb_rd_bytes(&r, out->qlen + 1u);
    uint16_t nt = rd_be16(&r);
    if (r.err || nt > IMDB_MAX_PARAMS) return imdb_fail(e, IMDB_ERR_INVALID, "a Parse's count of types");
    for (uint16_t i = 0; i < nt; i++) out->oids[i] = rd_be32(&r);
    out->ntypes = nt;
    if (r.err || imdb_rd_left(&r)) return imdb_fail(e, IMDB_ERR_INVALID, "a Parse message's fields");
    return IMDB_OK;
}

int pgfe_bind_get(const uint8_t *b, uint32_t n, pgfe_bind *out, imdb_err *e)
{
    imdb_rd r;
    imdb_rd_init(&r, b, n);
    memset(out, 0, offsetof(pgfe_bind, len));
    if (!rd_name(&r, out->portal) || !rd_name(&r, out->stmt)) return imdb_fail(e, IMDB_ERR_INVALID, "a Bind's names (UTF-8, at most 63 bytes)");
    uint16_t nf = rd_be16(&r);
    if (r.err || nf > IMDB_MAX_PARAMS) return imdb_fail(e, IMDB_ERR_INVALID, "a Bind's formats");
    for (uint16_t i = 0; i < nf; i++) {
        uint16_t f = rd_be16(&r);
        if (f > 1) return imdb_fail(e, IMDB_ERR_INVALID, "a Bind's format %u", f);
        out->binary_param |= f == 1;
        out->pfmt[i] = (uint8_t)f;
    }
    uint16_t nv = rd_be16(&r);
    if (r.err || nv > IMDB_MAX_PARAMS || (nf > 1 && nf != nv)) return imdb_fail(e, IMDB_ERR_INVALID, "a Bind's values");
    if (nf == 1) memset(out->pfmt, out->pfmt[0], nv); /* one format: every value's (none: text, zeroed) */
    for (uint16_t i = 0; i < nv; i++) {
        uint32_t l = rd_be32(&r);
        if (l == 0xffffffffu) {
            out->len[i] = -1, out->val[i] = NULL;
            continue;
        }
        const uint8_t *v = l <= imdb_rd_left(&r) ? imdb_rd_bytes(&r, l) : NULL;
        if (!v) return imdb_fail(e, IMDB_ERR_INVALID, "a Bind's value %u", i + 1u);
        out->len[i] = (int32_t)l, out->val[i] = v;
    }
    out->nv = nv;
    uint16_t nr = rd_be16(&r);
    if (r.err || nr > IMDBW_VALUES_MAX) return imdb_fail(e, IMDB_ERR_INVALID, "a Bind's result formats");
    for (uint16_t i = 0; i < nr; i++) {
        uint16_t f = rd_be16(&r);
        if (f > 1) return imdb_fail(e, IMDB_ERR_INVALID, "a Bind's result format %u", f);
        out->binary_result |= f == 1;
        out->rfmt[i] = (uint8_t)f;
    }
    out->nrf = nr;
    if (r.err || imdb_rd_left(&r)) return imdb_fail(e, IMDB_ERR_INVALID, "a Bind message's fields");
    return IMDB_OK;
}

int pgfe_target_get(const uint8_t *b, uint32_t n, char *kind, char name[64], imdb_err *e)
{
    imdb_rd r;
    imdb_rd_init(&r, b, n);
    *kind = (char)imdb_rd_u8(&r);
    if (r.err || (*kind != 'S' && *kind != 'P') || !rd_name(&r, name) || imdb_rd_left(&r))
        return imdb_fail(e, IMDB_ERR_INVALID, "a Describe's or Close's fields");
    return IMDB_OK;
}

int pgfe_execute_get(const uint8_t *b, uint32_t n, char portal[64], int32_t *maxrows, imdb_err *e)
{
    imdb_rd r;
    imdb_rd_init(&r, b, n);
    bool ok = rd_name(&r, portal);
    *maxrows = (int32_t)rd_be32(&r);
    if (!ok || r.err || imdb_rd_left(&r)) return imdb_fail(e, IMDB_ERR_INVALID, "an Execute's fields");
    return IMDB_OK;
}

/* ==== N2a slice 2b: binary formats (PostgreSQL's send and receive forms) ==== */

/* ---- slice 2b: a Bind's binary value (format 1) by its parameter's OID, PostgreSQL's send formats ----
 * Each OID's length exact (int2 2, int4 4, int8 8, float4 4, float8 8, bool 1 of 0 or 1, date 4, time 8, timestamp(tz)
 * 8, interval 16, uuid 16; text, varchar, unknown and bytea any length): a value of the OID's own engine type, its bytes
 * pointing into b (the caller's copy); the engine's bind then takes it as an API parameter of that type (an INT64 into
 * a SMALLINT within its range, a DECIMAL into a column's scale only with no digit lost). PostgreSQL's epochs (2000-01-01)
 * moved to 1970's; its infinities, a NaN and a numeric's digits its dscale hides are refused (PostgreSQL truncates hidden
 * digits: imagedb never drops one silently). 0 or -1 with e (22P03 the caller's SQLSTATE) */
#define PG_EPOCH_US 946684800000000LL /* 2000-01-01 00:00:00 UTC, microseconds from 1970 */
#define PG_EPOCH_DAYS 10957
static int64_t be_i64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = v << 8 | p[i];
    return (int64_t)v;
}
static int32_t be_i32(const uint8_t *p) { return (int32_t)g32(p); }

/* PostgreSQL's numeric send form: u16 ndigits, i16 weight, u16 sign, u16 dscale, ndigits u16 base-10000 digits */
static int bin_numeric(const uint8_t *b, uint32_t n, imdb_value *v, imdb_err *e)
{
    if (n < 8) return imdb_fail(e, IMDB_ERR_INVALID, "a binary numeric's header");
    uint16_t nd = (uint16_t)(b[0] << 8 | b[1]), sign = (uint16_t)(b[4] << 8 | b[5]), ds = (uint16_t)(b[6] << 8 | b[7]);
    int16_t weight = (int16_t)(uint16_t)(b[2] << 8 | b[3]);
    if (n != 8u + 2u * nd) return imdb_fail(e, IMDB_ERR_INVALID, "a binary numeric's length for its %u digits", nd);
    if (sign != 0x0000 && sign != 0x4000)
        return imdb_fail(e, IMDB_ERR_INVALID, sign == 0xC000 ? "a numeric NaN (imagedb's DECIMAL has none)"
                                              : sign == 0xD000 || sign == 0xF000 ? "a numeric infinity (imagedb's DECIMAL has none)"
                                                                                 : "a binary numeric's sign");
    if (ds > IMDB_DEC_MAX_DIGITS) return imdb_fail(e, IMDB_ERR_INVALID, "a numeric of more than %u places", IMDB_DEC_MAX_DIGITS);
    const __int128 lim = imdb_pow10_128(IMDB_DEC_MAX_DIGITS);
    __int128 x = 0;
    for (uint16_t i = 0; i < nd; i++) {
        uint16_t d = (uint16_t)(b[8 + 2 * i] << 8 | b[9 + 2 * i]);
        if (d > 9999) return imdb_fail(e, IMDB_ERR_INVALID, "a binary numeric's digit past 9999");
        if (!d) continue;
        int k = 4 * ((int)weight - (int)i) + (int)ds; /* the power of ten this digit scales by in the scaled value */
        if (k < 0) { /* past the dscale: only zeros may sit there */
            if (k <= -4 || d % (uint16_t)imdb_pow10_128(-k))
                return imdb_fail(e, IMDB_ERR_INVALID, "a binary numeric's digits past its scale (dscale %u)", ds);
            d = (uint16_t)(d / (uint16_t)imdb_pow10_128(-k));
            k = 0;
        }
        if (k > IMDB_DEC_MAX_DIGITS - 1) return imdb_fail(e, IMDB_ERR_INVALID, "a numeric past %u digits", IMDB_DEC_MAX_DIGITS);
        __int128 p = imdb_pow10_128(k);
        if (p > (lim - 1) / d) /* d * p would reach 10^38 (or past __int128): bounded before the multiplication */
            return imdb_fail(e, IMDB_ERR_INVALID, "a numeric past %u digits", IMDB_DEC_MAX_DIGITS);
        __int128 add = (__int128)d * p;
        if (x > lim - 1 - add) return imdb_fail(e, IMDB_ERR_INVALID, "a numeric past %u digits", IMDB_DEC_MAX_DIGITS);
        x += add;
    }
    if (sign == 0x4000) x = -x;
    v->type = IMDB_T_DECIMAL;
    v->scale = (uint8_t)ds;
    imdb_dec_set(v, x, x > INT64_MAX || x < INT64_MIN);
    return IMDB_OK;
}

uint32_t pgfe_bin_len(uint32_t oid)
{
    return oid == 21 ? 2 : oid == 23 || oid == 700 || oid == 1082 ? 4 : oid == 20 || oid == 701 || oid == 1083 || oid == 1114 ||
                                                                       oid == 1184 ? 8
           : oid == 16 ? 1 : oid == 1186 || oid == 2950 ? 16 : 0;
}

int pgfe_bin_param(uint32_t oid, const uint8_t *b, uint32_t n, imdb_value *v, imdb_err *e)
{
    memset(v, 0, sizeof *v);
    uint32_t want = pgfe_bin_len(oid);
    if (want && n != want) return imdb_fail(e, IMDB_ERR_INVALID, "a binary value of %u bytes for type OID %u (%u expected)", n, oid, want);
    switch (oid) {
    case 21: v->type = IMDB_T_INT64, v->i = (int16_t)(uint16_t)(b[0] << 8 | b[1]); return IMDB_OK;
    case 23: v->type = IMDB_T_INT64, v->i = be_i32(b); return IMDB_OK;
    case 20: v->type = IMDB_T_INT64, v->i = be_i64(b); return IMDB_OK;
    case 16:
        if (b[0] > 1) return imdb_fail(e, IMDB_ERR_INVALID, "a binary bool of byte %u (0 or 1)", b[0]);
        v->type = IMDB_T_BOOL, v->i = b[0];
        return IMDB_OK;
    case 700: case 701: {
        double d;
        if (oid == 700) {
            uint32_t u = g32(b);
            float f;
            memcpy(&f, &u, 4);
            d = f; /* exact */
        } else {
            uint64_t u = (uint64_t)be_i64(b);
            memcpy(&d, &u, 8);
        }
        if (!__builtin_isfinite(d)) return imdb_fail(e, IMDB_ERR_INVALID, "a float that is not finite (imagedb's FLOAT64 is)");
        v->type = IMDB_T_FLOAT64, v->i = imdb_f64_key(d);
        return IMDB_OK;
    }
    case 1700: return bin_numeric(b, n, v, e);
    case 1114: case 1184: {
        int64_t us = be_i64(b), t;
        if (us == INT64_MAX || us == INT64_MIN) return imdb_fail(e, IMDB_ERR_INVALID, "a timestamp infinity (imagedb's have none)");
        if (__builtin_add_overflow(us, PG_EPOCH_US, &t)) return imdb_fail(e, IMDB_ERR_INVALID, "a timestamp out of range");
        v->type = oid == 1114 ? IMDB_T_TIMESTAMP : IMDB_T_TIMESTAMPTZ, v->i = t;
        return IMDB_OK;
    }
    case 1082: {
        int32_t d = be_i32(b);
        if (d == INT32_MAX || d == INT32_MIN) return imdb_fail(e, IMDB_ERR_INVALID, "a date infinity (imagedb's have none)");
        v->type = IMDB_T_DATE, v->i = (int64_t)d + PG_EPOCH_DAYS;
        return IMDB_OK;
    }
    case 1083: v->type = IMDB_T_TIME, v->i = be_i64(b); return IMDB_OK;
    case 1186: v->type = IMDB_T_INTERVAL, imdb_iv_set(v, be_i32(b + 12), be_i32(b + 8), be_i64(b)); return IMDB_OK;
    case 2950: v->type = IMDB_T_UUID, v->s = b, v->len = 16; return IMDB_OK;
    case 17: v->type = IMDB_T_BYTEA, v->s = b, v->len = n; return IMDB_OK;
    case 25: case 1043: case 0: /* text, varchar, unknown: the UTF-8 bytes */
        if (memchr(b, 0, n) || !imdb_utf8_valid(b, n, NULL)) return imdb_fail(e, IMDB_ERR_INVALID, "a binary text that is not UTF-8 without NUL");
        v->type = IMDB_T_TEXT, v->s = b, v->len = n;
        return IMDB_OK;
    case 22: case 1005: /* D42 #6: by name */
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "a binary value of a catalog array (int2vector, smallint[]: OID %u): no parameter takes one", oid);
    default: return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "a binary value of type OID %u", oid);
    }
}

/* ---- slice 2b: a DataRow's binary value (format 1), PostgreSQL's send formats by the column's OID (pgfe_oid) ---- */
static void p64(imdbw_buf *b, uint64_t v)
{
    uint8_t t[8];
    for (int i = 0; i < 8; i++) t[i] = (uint8_t)(v >> (56 - 8 * i));
    imdbw_put(b, t, 8);
}

/* numeric_send's form of d / 10^scale: base-10000 groups aligned at the point, leading and trailing zero groups
 * dropped (PostgreSQL's canonical form), weight the first group's power, dscale the scale; made from the decimal digits
 * (never a multiplication past __int128) */
static void bin_numeric_out(imdbw_buf *b, __int128 d, uint8_t scale)
{
    unsigned __int128 u = d < 0 ? (unsigned __int128)0 - (unsigned __int128)d : (unsigned __int128)d;
    char dig[48];
    int nd = 0;
    do dig[nd++] = (char)('0' + (int)(u % 10)), u /= 10;
    while (u);
    while (nd < scale + 1) dig[nd++] = '0'; /* dig[] least significant first: at least one integer digit */
    int ni = nd - scale;                     /* integer digits */
    int ig = (ni + 3) / 4, fg = (scale + 3) / 4;
    uint16_t g[24];
    int ng = 0;
    for (int k = ig - 1; k >= -fg; k--) { /* group k holds the digits of 10^(4k) .. 10^(4k+3) */
        int v = 0;
        for (int j = 3; j >= 0; j--) {
            int pos = 4 * k + j + scale; /* the digit's index in dig[] (the scaled integer's power) */
            v = v * 10 + (pos >= 0 && pos < nd ? dig[pos] - '0' : 0);
        }
        g[ng++] = (uint16_t)v;
    }
    int first = 0, weight = ig - 1;
    while (first < ng && !g[first]) first++, weight--;
    int last = ng;
    while (last > first && !g[last - 1]) last--;
    int n = last - first;
    if (!n) weight = 0;
    p16(b, (uint16_t)n);
    p16(b, (uint16_t)(int16_t)weight);
    p16(b, n && d < 0 ? 0x4000 : 0);
    p16(b, scale);
    for (int i = first; i < last; i++) p16(b, g[i]);
}

void pgfe_bin(const imdbw_value *v, const imdbw_col *c, imdbw_buf *b)
{
    switch (v->type) {
    case IMDBW_T_INT64:
        if (c->precision == 16) p16(b, (uint16_t)(int16_t)v->i);
        else if (c->precision == 32) p32(b, (uint32_t)(int32_t)v->i);
        else p64(b, (uint64_t)v->i);
        break;
    case IMDBW_T_FLOAT64: p64(b, v->f); break;
    case IMDBW_T_BOOL: p8(b, v->i ? 1 : 0); break;
    case IMDBW_T_TEXT: case IMDBW_T_ENUM: case IMDBW_T_BYTEA: imdbw_put(b, v->s, v->len); break;
    case IMDBW_T_UUID: imdbw_put(b, v->s, 16); break;
    case IMDBW_T_DECIMAL: bin_numeric_out(b, v->d, v->scale); break;
    case IMDBW_T_TIMESTAMP: case IMDBW_T_TIMESTAMPTZ: p64(b, (uint64_t)v->i - (uint64_t)PG_EPOCH_US); break; /* (unsigned: no overflow at any int64) */
    case IMDBW_T_DATE: p32(b, (uint32_t)((int64_t)v->day - PG_EPOCH_DAYS)); break; /* (in 64 bits: any int32 a frame holds) */
    case IMDBW_T_TIME: p64(b, (uint64_t)v->i); break;
    case IMDBW_T_INTERVAL: p64(b, (uint64_t)v->i), p32(b, (uint32_t)v->day), p32(b, (uint32_t)v->mon); break;
    default: b->err = true; break;
    }
}

/* s101 (D40 #22): RowDescription with each column's origin, its table OID and attribute number (the engine's imdb_result
 * corel and catt, a describe's: pg_attribute's numbers, pgjdbc's isNullable reads them), 0 where rel is NULL or a column
 * has none */
void pgfe_put_rowdesc_orig(imdbw_buf *b, const imdbw_msg *cols, uint16_t n, const uint8_t *codes, const uint32_t *rel,
                           const uint16_t *att)
{
    size_t at = msg_begin(b, 'T');
    p16(b, cols->ncols);
    for (uint16_t i = 0; i < cols->ncols; i++) {
        const imdbw_col *c = &cols->cols[i];
        int16_t size;
        int32_t typmod;
        uint32_t oid = pgfe_oid(c, &size, &typmod);
        pstr(b, c->name);
        p32(b, rel ? rel[i] : 0), p16(b, rel && att ? att[i] : 0), p32(b, oid), p16(b, (uint16_t)size), p32(b, (uint32_t)typmod);
        p16(b, n == 0 ? 0 : n == 1 ? codes[0] : i < n ? codes[i] : 0);
    }
    msg_end(b, at);
}

void pgfe_put_rowdesc_fmt(imdbw_buf *b, const imdbw_msg *cols, uint16_t n, const uint8_t *codes)
{
    pgfe_put_rowdesc_orig(b, cols, n, codes, NULL, NULL);
}
