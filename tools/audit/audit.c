/*
 * imagedb-audit: independent verifier and reader for imagedb data directories.
 *
 * Written from the format descriptions (design.md, src/log.h, src/lake.h) and
 * sharing no code with the engine: it has its own decoders, its own SHA-256,
 * SHA-512, CRC32C and Ed25519 verification (acrypto.c), and it trusts only the
 * writer public key pinned in META.
 *
 *   imagedb-audit verify <dir>
 *       hash chain, every Ed25519 signature, row commitments, the state digest
 *       of every commit, erasure authorisation and completeness, unique indexes
 *       (every commit whose log still holds the rows, and every manifest's live
 *       rows), then the published lake (manifest, segments, deletion vectors)
 *       against the log. Memory: the payload of every live row, kept for the
 *       unique indexes (a CREATE UNIQUE INDEX may come at any commit), so about
 *       the live data's size; history costs a small record per version. On
 *       bench/mem_split's database (700,500 versions, 150,500 live) the peak RSS
 *       is 162.6 MB, against 136.6 MB before the payloads were kept: about 170
 *       bytes per live row.
 *   imagedb-audit count <dir> <table> [col=value]... [--as-of N | --lake]
 *       COUNT(*) and SUM of the INT64/DECIMAL/FLOAT64 value columns at the latest durable commit (or N),
 *       from files only: the lake snapshot plus the authenticated log tail after it (--lake: the
 *       snapshot alone)
 *   imagedb-audit digest <dir> <table> [col=value]... [--as-of N | --lake]
 *       LtHash digest of the matching rows, at the same read point
 *   imagedb-audit identity <dir> [--as-of N | --lake]
 *       db id, commit, head, state digest and view token (the engine's SHOW IDENTITY)
 *
 * Exit status: 0 verified, 1 verification failure, 2 usage.
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "acrypto.h"
#include "afsum.h"
#include "abind.h"
#include "apq.h"
#include "aice.h"

#define LOG_VERSION 3 /* the commit header's first byte (design.md §3; the format design's slice 1: 2 refused by name) */
#define LIVE ((uint64_t)INT64_MAX)
#define MAX_COLS 64
#define MAX_KEY_COLS 8 /* PRIMARY KEY (a, b, ...): its columns (F4) */
#define MAX_TEXT 65535u
#define MAX_ROW (1u << 20)
#define MAX_FRAME (1u << 30)
#define MAX_OBJECT (1ull << 34)
#define LANES 1024
#define RETAIN_MIN_US 1000000ull                      /* SET_RETENTION (16): a second ... */
#define RETAIN_MAX_US (36525ull * 24 * 3600 * 1000000) /* ... to a century, or all ones (FOREVER) */

enum { T_INT64 = 1, T_DECIMAL = 2, T_TEXT = 3, T_BOOL = 4, T_TIMESTAMP = 5, T_FLOAT64 = 6, T_TIMESTAMPTZ = 7, T_DATE = 8, T_TIME = 9,
       T_UUID = 10, T_BYTEA = 11, T_INTERVAL = 12, T_ENUM = 13, T_CHAR = 14 }; /* F3d: UUID 16 bytes, BYTEA any bytes: byte strings as TEXT is
                                                       * (bytes_t); F3f: INTERVAL, months, days, microseconds (16 bytes);
                                                       * F3g: ENUM, a label's ordinal (4 bytes), its type's id the column's */
#define UUID_LEN 16
static bool bytes_t(uint8_t t) { return t == T_TEXT || t == T_UUID || t == T_BYTEA || t == T_CHAR; } /* format 2: CHAR(n), padded */
#define T_LAST T_CHAR /* format 2, slice 5: CHAR(n), n in the column's two length bytes, a value padded to n characters; P2: TIMESTAMPTZ an instant (UTC microseconds), its zone only how a session shows it; F3b: DATE (days since
                      * 1970-01-01, 0001-01-01 to 9999-12-31) and TIME (microseconds since midnight, below a day) */
#define MAX_ENUMS 4096u      /* F3g: ENUM types, dropped ones counted (ids 1 to it) */
#define MAX_ENUM_LABELS 1024u /* a type's labels */
#define MAX_ENUM_LABEL 63u    /* a label's bytes */
#define DATE_MIN (-719162LL)
#define DATE_MAX 2932896LL
#define TIME_MAX 86399999999LL
enum { F_PK = 1, F_SUBJECT = 2, F_NULLABLE = 4 };
#define TS_MIN (-62135596800000000LL)
#define TS_MAX (253402300799999999LL)

/* ---- failure ---------------------------------------------------------------- */

static char g_err[600];
static char g_note[200]; /* printed with an answer: how it was reached, when that needs saying */
static bool g_vanished;  /* a lake object went while it was read: a newer publication's GC */

__attribute__((format(printf, 1, 2))) static int fail(const char *fmt, ...)
{
    if (g_err[0]) return -1; /* keep the first reason */
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_err, sizeof g_err, fmt, ap);
    va_end(ap);
    return -1;
}

static void *xcalloc(size_t n, size_t sz)
{
    if (sz && n > SIZE_MAX / sz) {
        fputs("imagedb-audit: allocation too large\n", stderr);
        exit(1);
    }
    void *p = calloc(n ? n : 1, sz ? sz : 1);
    if (!p) {
        fputs("imagedb-audit: out of memory\n", stderr);
        exit(1);
    }
    return p;
}

static void *xrealloc(void *p, size_t n, size_t sz)
{
    if (sz && n > SIZE_MAX / sz) {
        fputs("imagedb-audit: allocation too large\n", stderr);
        exit(1);
    }
    size_t bytes = n * sz;
    void *q = realloc(p, bytes ? bytes : 1);
    if (!q) {
        fputs("imagedb-audit: out of memory\n", stderr);
        exit(1);
    }
    return q;
}

static void hex(const uint8_t *p, size_t n, char *out)
{
    static const char d[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = d[p[i] >> 4];
        out[2 * i + 1] = d[p[i] & 15];
    }
    out[2 * n] = 0;
}

static bool unhex(const char *s, size_t len, uint8_t *out, size_t n)
{
    if (len != 2 * n) return false;
    for (size_t i = 0; i < 2 * n; i++) {
        char c = s[i];
        int v = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
        if (v < 0) return false;
        if (i & 1) out[i / 2] |= (uint8_t)v;
        else out[i / 2] = (uint8_t)(v << 4);
    }
    return true;
}

static bool all_zero(const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (p[i]) return false;
    return true;
}

static uint32_t le32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint64_t le64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = v << 8 | p[i];
    return v;
}
static void put32(uint8_t *p, uint32_t v)
{
    for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i));
}
static void put64(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}

/* ---- files: regular files only, never through a symlink (CVE-2026-6475) ---- */

static int read_file(int dirfd, const char *name, uint8_t **out, size_t *len, uint64_t max)
{
    *out = NULL;
    *len = 0;
    int fd = openat(dirfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ELOOP) return fail("refusing to follow a symbolic link: %s", name);
        return fail("cannot open %s: %s", name, strerror(errno));
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return fail("%s is not a regular file", name);
    }
    if ((uint64_t)st.st_size > max) {
        close(fd);
        return fail("%s is too large", name);
    }
    size_t n = (size_t)st.st_size, got = 0;
    uint8_t *b = xcalloc(n + 1, 1);
    while (got < n) {
        ssize_t r = read(fd, b + got, n - got);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        got += (size_t)r;
    }
    close(fd);
    if (got != n) {
        free(b);
        return fail("%s: short read", name);
    }
    *out = b;
    *len = n;
    return 0;
}

/* ---- bounded reader --------------------------------------------------------------- */

typedef struct rd {
    const uint8_t *p;
    size_t n, o;
    bool bad;
} rd;

static const uint8_t *rd_bytes(rd *r, size_t k)
{
    if (r->bad || k > r->n - r->o) {
        r->bad = true;
        return NULL;
    }
    const uint8_t *q = r->p + r->o;
    r->o += k;
    return q;
}
static uint8_t rd_u8(rd *r)
{
    const uint8_t *q = rd_bytes(r, 1);
    return q ? q[0] : 0;
}
static uint16_t rd_u16(rd *r)
{
    const uint8_t *q = rd_bytes(r, 2);
    return q ? (uint16_t)(q[0] | q[1] << 8) : 0;
}
static uint32_t rd_u32(rd *r)
{
    const uint8_t *q = rd_bytes(r, 4);
    return q ? le32(q) : 0;
}
static uint64_t rd_u64(rd *r)
{
    const uint8_t *q = rd_bytes(r, 8);
    return q ? le64(q) : 0;
}
static size_t rd_left(const rd *r) { return r->n - r->o; }

/* ---- text ---------------------------------------------------------------------------- */

/* Strict UTF-8 (Unicode Table 3-7), NUL rejected. */
static bool utf8_ok(const uint8_t *s, size_t n)
{
    size_t i = 0;
    while (i < n) {
        uint8_t c = s[i];
        if (c == 0) return false;
        if (c < 0x80) {
            i++;
            continue;
        }
        size_t need;
        uint8_t lo = 0x80, hi = 0xBF;
        if (c >= 0xC2 && c <= 0xDF) need = 1;
        else if (c == 0xE0) need = 2, lo = 0xA0;
        else if ((c >= 0xE1 && c <= 0xEC) || c == 0xEE || c == 0xEF) need = 2;
        else if (c == 0xED) need = 2, hi = 0x9F;
        else if (c == 0xF0) need = 3, lo = 0x90;
        else if (c >= 0xF1 && c <= 0xF3) need = 3;
        else if (c == 0xF4) need = 3, hi = 0x8F;
        else return false;
        if (n - i - 1 < need) return false;
        if (s[i + 1] < lo || s[i + 1] > hi) return false;
        for (size_t k = 2; k <= need; k++)
            if ((s[i + k] & 0xC0) != 0x80) return false;
        i += need + 1;
    }
    return true;
}

static bool ident_ok(const uint8_t *s, size_t n)
{
    if (n < 1 || n > 63) return false;
    for (size_t i = 0; i < n; i++) {
        uint8_t c = s[i];
        bool alpha = (c >= 'a' && c <= 'z') || c == '_';
        if (!(alpha || (i && c >= '0' && c <= '9'))) return false; /* folded: no uppercase */
    }
    return true;
}

/* ---- P2 S7: views (design.md §5, Views) ----------------------------------------------------------- */

#define MAX_TABLES 1024u
#define MAX_VIEWS 1024u
#define MAX_SEQUENCES 4096u /* F2a-2: per database, dropped ones counted (limits.h) */
#define MAX_CHECKS 32u      /* F2b-1: a table's live CHECKs (limits.h) */
#define MAX_CHECK_TEXT 8192u /* F2b-1: one CHECK's text, and a table's live ones' together */
#define MAX_VIEW_TEXT 65536u
#define MAX_VIEW_DEPS 256u

/* a view's definition, read by this auditor's own rules (op 20; a manifest's live view): u32 id, u8 name length and
 * the name, u16 columns each a name, a type and a scale (a DECIMAL's, to 38 (F3e); else 0), u16 dependencies each a
 * kind (1 a table, 2 an earlier view) and a u32 id, strictly increasing, u32 text length and the text, strict UTF-8.
 * The identity token and the manifest's copy are checked by its bytes' SHA-256: the same encoding in both places */
typedef struct aviewdef {
    uint32_t id;
    char name[64];
    uint16_t ndeps;
    uint8_t *dep_kind;
    uint32_t *dep_id;
    uint8_t hash[32];
    uint16_t ncols;              /* P2 S7b: the logged columns (the binder's catalog, and what its text must yield) */
    ab_col cols[MAX_COLS];
    char *text;                  /* the query's text, NUL ended (it holds no NUL) */
    uint32_t text_len;
} aviewdef;

static void aviewdef_free(aviewdef *d)
{
    if (!d) return;
    free(d->dep_kind);
    free(d->dep_id);
    free(d->text);
    free(d);
}

static aviewdef *decode_viewdef(rd *r)
{
    size_t at = r->o;
    aviewdef *d = xcalloc(1, sizeof *d);
    char cn[MAX_COLS][64];
    d->id = rd_u32(r);
    uint8_t nl = rd_u8(r);
    const uint8_t *nm = rd_bytes(r, nl);
    if (r->bad || !ident_ok(nm, nl) || d->id >= MAX_VIEWS) goto bad;
    memcpy(d->name, nm, nl);
    uint16_t nc = rd_u16(r);
    if (r->bad || nc < 1 || nc > MAX_COLS) goto bad;
    d->ncols = nc;
    for (uint16_t i = 0; i < nc; i++) {
        uint8_t cl = rd_u8(r);
        const uint8_t *c = rd_bytes(r, cl);
        uint8_t type = rd_u8(r), scale = 0;
        uint16_t eid = 0;
        if (type == T_ENUM || type == T_CHAR) eid = rd_u16(r); /* F3g: its type's id where another type logs its scale; format 2: a CHAR's n */
        else scale = rd_u8(r);
        if (r->bad || !ident_ok(c, cl) || type < T_INT64 || type > T_LAST || /* format 2: a CHAR in a format-2 container alone */
            (type == T_DECIMAL ? scale > 38 : scale != 0) || /* F3e */
            (type == T_ENUM && (eid < 1 || eid > MAX_ENUMS))) /* F3g */
            goto bad;
        memcpy(cn[i], c, cl);
        memcpy(d->cols[i].name, c, cl); /* P2 S7b */
        d->cols[i].type = type;
        d->cols[i].scale = scale;
        d->cols[i].eid = eid; /* F3g */
        cn[i][cl] = 0;
        for (uint16_t j = 0; j < i; j++)
            if (!strcmp(cn[j], cn[i])) goto bad;
    }
    d->ndeps = rd_u16(r);
    if (r->bad || d->ndeps > MAX_VIEW_DEPS || d->ndeps > rd_left(r) / 5) goto bad;
    d->dep_kind = xcalloc(d->ndeps ? d->ndeps : 1, 1);
    d->dep_id = xcalloc(d->ndeps ? d->ndeps : 1, sizeof *d->dep_id);
    for (uint16_t k = 0; k < d->ndeps; k++) {
        d->dep_kind[k] = rd_u8(r);
        d->dep_id[k] = rd_u32(r);
        bool ok = d->dep_kind[k] == 1 ? d->dep_id[k] < MAX_TABLES : d->dep_kind[k] == 2 ? d->dep_id[k] < d->id
                                                                 : d->dep_kind[k] == 3 && d->dep_id[k] >= 1 && d->dep_id[k] <= MAX_ENUMS; /* F3g */
        if (r->bad || !ok) goto bad;
        if (k && (d->dep_kind[k - 1] > d->dep_kind[k] ||
                  (d->dep_kind[k - 1] == d->dep_kind[k] && d->dep_id[k - 1] >= d->dep_id[k])))
            goto bad;
    }
    uint32_t tl = rd_u32(r);
    const uint8_t *tx = !r->bad && tl && tl <= MAX_VIEW_TEXT ? rd_bytes(r, tl) : NULL;
    if (r->bad || !tx || !utf8_ok(tx, tl)) goto bad;
    d->text = xcalloc((size_t)tl + 1, 1); /* P2 S7b: for the binder */
    memcpy(d->text, tx, tl);
    d->text_len = tl;
    a_sha256(r->p + at, r->o - at, d->hash);
    return d;
bad:
    aviewdef_free(d);
    return NULL;
}

/* ---- schemas and rows ------------------------------------------------------------- */

typedef struct col {
    char name[64];
    uint8_t type, prec, scale, flags;
    uint16_t vlen; /* F3c: a TEXT's VARCHAR length (the schema's precision and scale bytes), 0 unbounded */
    uint16_t eid;  /* F3g: an ENUM's type id (the schema's precision and scale bytes), 0 for every other type */
} col;

typedef struct schema {
    uint32_t id;
    char name[64];
    int ncols, npk, subject;
    uint16_t key[MAX_KEY_COLS]; /* the key's columns, in key order (F4) */
    col c[MAX_COLS];
    uint8_t *raw; /* canonical encoding as it appeared in the log */
    size_t rawlen;
} schema;

/* F3e: 10^n for n to 38 as an int128, multiplied out (the auditor's own; no table shared with the engine) */
static __int128 pow10w(int n)
{
    __int128 v = 1;
    for (int i = 0; i < n; i++) v *= 10;
    return v;
}

/* F3a: an INT64 column's width (16 SMALLINT, 32 INTEGER, 0 INT64), each spelled one way, and whether a value fits it */
static bool int_width_ok(uint8_t w) { return w == 0 || w == 16 || w == 32; }
static bool int_fits(uint8_t w, int64_t v)
{
    return w == 16 ? v >= -32768 && v <= 32767 : w == 32 ? v >= -2147483648ll && v <= 2147483647ll : true;
}
static int decode_schema(rd *r, schema *s, int format) /* format 2 (a log version 4 commit, a manifest 22): a key of 0 columns */
{
    size_t start = r->o;
    memset(s, 0, sizeof *s);
    s->id = rd_u32(r);
    uint8_t nl = rd_u8(r);
    const uint8_t *nm = rd_bytes(r, nl);
    if (!nm || !ident_ok(nm, nl)) return fail("schema: bad table name");
    memcpy(s->name, nm, nl);
    s->ncols = rd_u16(r);
    if (s->ncols < 1 || s->ncols > MAX_COLS) return fail("schema: bad column count");
    s->subject = -1;
    int nflag = 0;
    for (int i = 0; i < s->ncols; i++) {
        col *c = &s->c[i];
        uint8_t cl = rd_u8(r);
        const uint8_t *cn = rd_bytes(r, cl);
        if (!cn || !ident_ok(cn, cl) || cn[0] == '_') return fail("schema: bad column name");
        memcpy(c->name, cn, cl);
        for (int j = 0; j < i; j++)
            if (strcmp(s->c[j].name, c->name) == 0) return fail("schema: duplicate column");
        c->type = rd_u8(r);
        c->prec = rd_u8(r);
        c->scale = rd_u8(r);
        c->flags = rd_u8(r);
        if (c->type == T_TEXT || c->type == T_CHAR) { /* F3c: the two bytes a VARCHAR's length (format 2: a CHAR's n) */
            c->vlen = (uint16_t)(c->prec | c->scale << 8);
            c->prec = c->scale = 0;
        }
        if (c->type == T_ENUM) { /* F3g: the two bytes its type's id */
            c->eid = (uint16_t)(c->prec | c->scale << 8);
            c->prec = c->scale = 0;
            if (c->eid < 1 || c->eid > MAX_ENUMS) return fail("schema: an ENUM column of no type id");
        }
        if (r->bad) return fail("schema: truncated");
        if (c->type == T_CHAR && (format < 2 || c->vlen < 1)) /* format 2, slice 5: a format-2 container's, n at least 1 */
            return fail("schema: a CHAR(n) column outside format 2, or of no length");
        if (c->type < T_INT64 || c->type > T_LAST || (c->flags & ~(F_PK | F_SUBJECT | F_NULLABLE)) ||
            ((c->flags & F_NULLABLE) && (c->flags & (F_PK | F_SUBJECT))))
            return fail("schema: bad column type or flags");
        if (c->type == T_DECIMAL ? (c->prec < 1 || c->prec > 38 || c->scale > c->prec) /* F3e: to 38 digits */
                                 : c->type == T_INT64 ? !int_width_ok(c->prec) || c->scale : (c->prec || c->scale))
            return fail("schema: bad precision/scale");
        if (c->flags & F_PK) { /* F4: a key column of any type held exactly: not FLOAT64 */
            if (c->type == T_FLOAT64 || c->type == T_INTERVAL) return fail("schema: bad PRIMARY KEY"); /* F3f: not yet (D26) */
            nflag++;
        }
        if (c->flags & F_SUBJECT) {
            if (s->subject >= 0 || (c->type != T_INT64 && c->type != T_TEXT)) return fail("schema: bad SUBJECT");
            s->subject = i;
        }
    }
    if (!nflag && format < 2) return fail("schema: no PRIMARY KEY");
    s->npk = rd_u8(r); /* the key list, in key order: the flagged columns, each once (F4: up to MAX_KEY_COLS) */
    if (r->bad) return fail("schema: truncated");
    if (s->npk < (format < 2 ? 1 : 0) || s->npk > (int)MAX_KEY_COLS) return fail("schema: the key list is not its PRIMARY KEY columns");
    for (int k = 0; k < s->npk; k++) {
        s->key[k] = rd_u16(r);
        if (r->bad) return fail("schema: truncated");
        bool twice = false;
        for (int j = 0; j < k; j++) twice |= s->key[j] == s->key[k];
        if (s->key[k] >= s->ncols || !(s->c[s->key[k]].flags & F_PK) || twice)
            return fail("schema: the key list is not its PRIMARY KEY columns");
    }
    if (s->npk != nflag) return fail("schema: the key list is not its PRIMARY KEY columns");
    s->rawlen = r->o - start;
    s->raw = xcalloc(s->rawlen, 1);
    memcpy(s->raw, r->p + start, s->rawlen);
    return 0;
}

typedef struct val {
    int64_t i;
    const uint8_t *s;
    uint32_t len;
    bool null;
    bool wide;   /* F3e: a DECIMAL of a column past 18 digits: its value is hi:i (dval) */
    int64_t hi;  /* its high 64 bits; 0 for every other value */
    int32_t mon, day; /* F3f: an INTERVAL's months and days (i its microseconds); 0 for every other value */
} val;

/* F3e: a column's DECIMAL form is its precision's (past 18 wide: 16 bytes in a row, i then hi), never a value's */
static bool dwide(const col *c) { return c->type == T_DECIMAL && c->prec > 18; }
/* F3f: a value of 16 bytes in a row and a 16-byte cell in a segment: a wide DECIMAL, an INTERVAL */
static bool fix16(const col *c) { return dwide(c) || c->type == T_INTERVAL; }
/* F3g: a value's bytes in a row and a DEFAULT, one rule (the hand-kept ternaries became this): 0 for a TEXT or a BYTEA,
 * a u32 length and its bytes */
static uint32_t fixed_width(const col *c)
{
    if (c->type == T_TEXT || c->type == T_BYTEA || c->type == T_CHAR) return 0; /* format 2: a CHAR as a TEXT */
    if (c->type == T_UUID || fix16(c)) return 16;
    if (c->type == T_BOOL) return 1;
    if (c->type == T_ENUM) return 4; /* F3g: its ordinal, u32 */
    return 8;
}
static __int128 dval(const val *v)
{
    return v->wide ? (__int128)(((unsigned __int128)(uint64_t)v->hi << 64) | (uint64_t)v->i) : (__int128)v->i;
}
static void dset(val *v, __int128 x, bool wide)
{
    v->wide = wide;
    v->i = (int64_t)(uint64_t)(unsigned __int128)x;
    v->hi = wide ? (int64_t)(uint64_t)((unsigned __int128)x >> 64) : 0;
}

/* A FLOAT64 is stored as an int64 key: a non-negative double's bits as they are, a
 * negative one's with its 63 low bits flipped. Only finite doubles, and +0.0 alone for zero. */
static bool float_key_ok(int64_t key)
{
    uint64_t bits = key < 0 ? (uint64_t)key ^ 0x7fffffffffffffffull : (uint64_t)key;
    if (bits == 0x8000000000000000ull) return false;
    return (bits & 0x7ff0000000000000ull) != 0x7ff0000000000000ull;
}

static double float_value(int64_t key)
{
    uint64_t bits = key < 0 ? (uint64_t)key ^ 0x7fffffffffffffffull : (uint64_t)key;
    double d;
    memcpy(&d, &bits, 8);
    return d;
}

static int count_nullable(const schema *s)
{
    int k = 0;
    for (int i = 0; i < s->ncols; i++) k += (s->c[i].flags & F_NULLABLE) != 0;
    return k;
}


static int check_value(const col *c, const val *v)
{
    if (c->type == T_INT64 && !int_fits(c->prec, v->i)) return fail("value out of its integer's range in column %s", c->name);
    if (c->type == T_DECIMAL && (v->wide != dwide(c) || (!v->wide && v->hi))) /* F3e */
        return fail("a DECIMAL of another width than its column's in column %s", c->name);
    if (c->type == T_DECIMAL && (dval(v) > pow10w(c->prec) - 1 || dval(v) < -(pow10w(c->prec) - 1)))
        return fail("value out of DECIMAL range in column %s", c->name);
    if ((c->type == T_TIMESTAMP || c->type == T_TIMESTAMPTZ) && (v->i < TS_MIN || v->i > TS_MAX))
        return fail("TIMESTAMP out of range in column %s", c->name);
    if (c->type == T_DATE && (v->i < DATE_MIN || v->i > DATE_MAX)) return fail("DATE out of range in column %s", c->name); /* F3b */
    if (c->type == T_TIME && (v->i < 0 || v->i > TIME_MAX)) return fail("TIME out of range in column %s", c->name);
    if (c->type == T_BOOL && v->i != 0 && v->i != 1) return fail("bad BOOL in column %s", c->name);
    if (c->type == T_FLOAT64 && !float_key_ok(v->i)) return fail("not a finite FLOAT64 in column %s", c->name);
    if ((c->type == T_TEXT || c->type == T_CHAR) && (v->len > MAX_TEXT || (v->len && !utf8_ok(v->s, v->len)))) /* format 2: a CHAR's too */
        return fail("invalid TEXT in column %s", c->name);
    if (c->type == T_UUID && (v->len != UUID_LEN || !v->s)) return fail("a UUID not of 16 bytes in column %s", c->name); /* F3d */
    if (c->type == T_BYTEA && v->len > MAX_TEXT) return fail("BYTEA too long in column %s", c->name);
    if (c->type == T_INTERVAL && v->wide) return fail("not an INTERVAL value in column %s", c->name); /* F3f: every triple */
    if (c->type != T_INTERVAL && (v->mon || v->day)) return fail("a value with an INTERVAL's fields in column %s", c->name);
    if (c->type == T_CHAR) { /* format 2: padded to exactly n characters, the one encoding */
        uint32_t k = 0;
        for (uint32_t i = 0; i < v->len; i++) k += (v->s[i] & 0xC0) != 0x80;
        if (k != c->vlen) return fail("a value not padded to CHAR(%u)'s characters in column %s", c->vlen, c->name);
    }
    if (c->type == T_TEXT && c->vlen) { /* F3c: VARCHAR(n) counts characters */
        uint32_t k = 0;
        for (uint32_t i = 0; i < v->len; i++) k += (v->s[i] & 0xC0) != 0x80;
        if (k > c->vlen) return fail("a value longer than VARCHAR(%u) in column %s", c->vlen, c->name);
    }
    return 0;
}

static int decode_row(const schema *s, const uint8_t *row, size_t n, val *out)
{
    rd r = {row, n, 0, false};
    int nn = count_nullable(s);
    const uint8_t *bm = rd_bytes(&r, (size_t)(nn + 7) / 8);
    if (r.bad) return fail("row: truncated null bitmap");
    if (nn % 8 && bm[nn / 8] >> (nn % 8)) return fail("row: null bitmap padding is not zero");
    for (int i = 0, k = 0; i < s->ncols; i++) {
        val *v = &out[i];
        memset(v, 0, sizeof *v);
        if (s->c[i].flags & F_NULLABLE) {
            v->null = bm[k / 8] >> (k % 8) & 1;
            k++;
            if (v->null) continue;
        }
        uint8_t t = s->c[i].type;
        if (t == T_TEXT || t == T_BYTEA || t == T_CHAR) { /* format 2: a CHAR as a TEXT */
            v->len = rd_u32(&r);
            if (v->len > MAX_TEXT) return fail("row: TEXT or BYTEA too long");
            v->s = rd_bytes(&r, v->len);
        } else if (t == T_UUID) { /* F3d: 16 bytes, no length */
            v->s = rd_bytes(&r, UUID_LEN);
            v->len = v->s ? UUID_LEN : 0;
        } else if (t == T_BOOL) {
            v->i = rd_u8(&r);
        } else if (t == T_ENUM) { /* F3g: its ordinal (the type's labels are the model's check) */
            v->i = rd_u32(&r);
        } else if (t == T_INTERVAL) { /* F3f: months, days, microseconds */
            v->mon = (int32_t)rd_u32(&r);
            v->day = (int32_t)rd_u32(&r);
            v->i = (int64_t)rd_u64(&r);
        } else if (dwide(&s->c[i])) { /* F3e: 16 bytes, i then hi */
            v->wide = true;
            v->i = (int64_t)rd_u64(&r);
            v->hi = (int64_t)rd_u64(&r);
        } else {
            v->i = (int64_t)rd_u64(&r);
        }
        if (r.bad) return fail("row: truncated");
        if (check_value(&s->c[i], v)) return -1;
    }
    if (rd_left(&r)) return fail("row: trailing bytes");
    return 0;
}

/* Canonical row bytes from column values (inverse of decode_row). */
static size_t encode_row(const schema *s, const val *v, uint8_t **buf, size_t *cap)
{
    int nn = count_nullable(s);
    size_t need = (size_t)(nn + 7) / 8;
    for (int i = 0; i < s->ncols; i++)
        if (!v[i].null) need += fixed_width(&s->c[i]) ? fixed_width(&s->c[i]) : 4 + v[i].len; /* F3g: one rule */
    if (need > *cap) {
        *buf = xrealloc(*buf, need, 1);
        *cap = need;
    }
    uint8_t *p = *buf;
    memset(p, 0, (size_t)(nn + 7) / 8);
    for (int i = 0, k = 0; i < s->ncols; i++) {
        if (!(s->c[i].flags & F_NULLABLE)) continue;
        if (v[i].null) p[k / 8] |= (uint8_t)(1u << (k % 8));
        k++;
    }
    p += (nn + 7) / 8;
    for (int i = 0; i < s->ncols; i++) {
        if (v[i].null) continue;
        if (s->c[i].type == T_TEXT || s->c[i].type == T_BYTEA || s->c[i].type == T_CHAR) { /* format 2 */
            put32(p, v[i].len);
            if (v[i].len) memcpy(p + 4, v[i].s, v[i].len);
            p += 4 + v[i].len;
        } else if (s->c[i].type == T_UUID) {
            memcpy(p, v[i].s, UUID_LEN);
            p += UUID_LEN;
        } else if (s->c[i].type == T_BOOL) {
            *p++ = (uint8_t)v[i].i;
        } else if (s->c[i].type == T_ENUM) { /* F3g */
            put32(p, (uint32_t)v[i].i);
            p += 4;
        } else if (s->c[i].type == T_INTERVAL) { /* F3f */
            put32(p, (uint32_t)v[i].mon);
            put32(p + 4, (uint32_t)v[i].day);
            put64(p + 8, (uint64_t)v[i].i);
            p += 16;
        } else if (dwide(&s->c[i])) { /* F3e: the 128 bits, i then hi, whatever form v came in */
            unsigned __int128 x = (unsigned __int128)dval(&v[i]);
            put64(p, (uint64_t)x);
            put64(p + 8, (uint64_t)(x >> 64));
            p += 16;
        } else {
            put64(p, (uint64_t)v[i].i);
            p += 8;
        }
    }
    return need;
}

static void row_commit(uint32_t table, const uint8_t salt[16], const uint8_t *row, size_t n, uint8_t out[32])
{
    uint8_t h[32];
    memcpy(h, "IMDBROW1", 8);
    put32(h + 8, table);
    a_sha256_ctx c;
    a_sha256_init(&c);
    a_sha256_update(&c, h, 12);
    a_sha256_update(&c, salt, 16);
    put32(h, (uint32_t)n);
    a_sha256_update(&c, h, 4);
    a_sha256_update(&c, row, n);
    a_sha256_final(&c, out);
}

/* ---- LtHash ---------------------------------------------------------------------- */

typedef struct lt {
    uint16_t v[LANES];
} lt;

static void lt_add(uint8_t alg, lt *a, const uint8_t commit[32])
{
    uint16_t e[LANES];
    a_lthash_element(alg, commit, e);
    for (int i = 0; i < LANES; i++) a->v[i] = (uint16_t)(a->v[i] + e[i]);
}
static void lt_sub(uint8_t alg, lt *a, const uint8_t commit[32])
{
    uint16_t e[LANES];
    a_lthash_element(alg, commit, e);
    for (int i = 0; i < LANES; i++) a->v[i] = (uint16_t)(a->v[i] - e[i]);
}
static void lt_sum(lt *a, const lt *b)
{
    for (int i = 0; i < LANES; i++) a->v[i] = (uint16_t)(a->v[i] + b->v[i]);
}
static void lt_bytes(const lt *a, uint8_t out[2 * LANES])
{
    for (int i = 0; i < LANES; i++) {
        out[2 * i] = (uint8_t)a->v[i];
        out[2 * i + 1] = (uint8_t)(a->v[i] >> 8);
    }
}
/* the state's digest by the database's algorithm (format 1: 2 alone): the root
 * SHA256("IMDBLTR2" || leaf_0 .. leaf_7) of leaf_i = SHA256("IMDBLTL2" || u32 i LE || lane bytes
 * 256 i .. 256 i + 255), each through a_sha256, which pads */
static void lt_digest(uint8_t alg, const lt *a, uint8_t out[32])
{
    if (alg != 2) abort(); /* META's reader refuses any other */
    uint8_t lanes[2 * LANES], leaf[8 + 4 + 256], root[8 + 8 * 32];
    lt_bytes(a, lanes);
    memcpy(root, "IMDBLTR2", 8);
    for (uint32_t i = 0; i < 8; i++) {
        memcpy(leaf, "IMDBLTL2", 8);
        put32(leaf + 8, i);
        memcpy(leaf + 12, lanes + 256 * i, 256);
        a_sha256(leaf, sizeof leaf, root + 8 + 32 * i);
    }
    a_sha256(root, sizeof root, out);
}

/* ---- META ----------------------------------------------------------------------------- */

/* META v5 (the only one read; earlier formats are refused): db id, role, the writer key of epoch 0,
 * the root key that may certify a promotion when the database has one, the digest algorithm. */
typedef struct meta {
    uint8_t db_id[16], writer[32], root[32];
    bool replica, has_root;
    uint8_t alg; /* every commit's header names it */
    uint8_t format; /* format 2: 1 META 5, 2 META 6 */
} meta;

/* Format 1's rule for a later version (docs/format-1.md), the auditor's own: a structure naming a version past format
 * 1's is refused by name, never as damage. later_magic: b begins with magic's stem and as many digits, a greater
 * number. later_text: the version after prefix, ended by a newline, when greater than cur; 0 otherwise. */
static bool later_magic(const uint8_t *b, size_t n, const char *magic)
{
    size_t m = strlen(magic), s = m;
    while (s && magic[s - 1] >= '0' && magic[s - 1] <= '9') s--;
    if (s == m || n < m || memcmp(b, magic, s) != 0) return false;
    for (size_t i = s; i < m; i++) /* as many digits, compared as a number: the first that differs decides */
        if (b[i] < '0' || b[i] > '9') return false;
    return memcmp(b + s, magic + s, m - s) > 0;
}

static unsigned long later_text(const uint8_t *b, size_t n, const char *prefix, unsigned long cur)
{
    size_t p = strlen(prefix), i = p;
    if (n <= p || memcmp(b, prefix, p) != 0 || b[p] == '0') return 0;
    unsigned long v = 0;
    while (i < n && i - p < 9 && b[i] >= '0' && b[i] <= '9') v = v * 10 + (unsigned long)(b[i++] - '0');
    return i > p && i < n && b[i] == '\n' && v > cur ? v : 0;
}

static int read_meta(int dirfd, meta *m)
{
    uint8_t *b;
    size_t n;
    if (read_file(dirfd, "META", &b, &n, 4096)) return -1;
    static const char a5[] = "imagedb-meta 5\ndb_id ", a6[] = "imagedb-meta 6\ndb_id ";
    const char *s = (const char *)b;
    size_t off = sizeof a5 - 1;
    int rc = 0;
    memset(m, 0, sizeof *m);
    bool v6 = n >= off && memcmp(s, a6, off) == 0; /* format 2 (docs/format-2-step.md): META 6 */
    m->format = v6 ? 2 : 1;
    unsigned long later = later_text(b, n, "imagedb-meta ", 6);
    if (later) {
        rc = fail("META: imagedb-meta %lu, made by a later imagedb, which format 2 (META 5 and 6) does not read", later);
    } else if (n < off + 33 || (memcmp(s, a5, off) != 0 && !v6) || !unhex(s + off, 32, m->db_id, 16) || s[off + 32] != '\n') {
        rc = fail("META malformed (expected imagedb-meta 5)");
    } else {
        off += 33;
        if (n - off >= 13 && memcmp(s + off, "role primary\n", 13) == 0) m->replica = false;
        else if (n - off >= 13 && memcmp(s + off, "role replica\n", 13) == 0) m->replica = true;
        else rc = fail("META: malformed role");
        off += 13;
        if (!rc && (n - off < 7 + 64 + 1 || memcmp(s + off, "writer ", 7) != 0 || !unhex(s + off + 7, 64, m->writer, 32) ||
                    s[off + 71] != '\n'))
            rc = fail("META: malformed writer key");
        off += 72;
        bool root = !rc && n - off >= 5 && memcmp(s + off, "root ", 5) == 0;
        if (!rc && root && (n - off < 5 + 64 + 1 || memcmp(s + off, "root ", 5) != 0 || !unhex(s + off + 5, 64, m->root, 32) ||
                            s[off + 69] != '\n'))
            rc = fail("META: malformed root key");
        if (!rc && root) off += 70;
        m->has_root = root;
        if (!rc) {
            if (n - off == 9 && memcmp(s + off, "digest 1\n", 9) == 0)
                rc = fail("META: digest algorithm 1: made by an imagedb before format 1 (2026-11-15), which keeps digest_alg 2 alone");
            else if (n - off != 9 || memcmp(s + off, "digest 2\n", 9) != 0)
                rc = fail("META: malformed digest algorithm (2)");
            else m->alg = (uint8_t)(s[off + 7] - '0'), off += 9;
        }
        if (!rc && off != n) rc = fail("META: trailing bytes");
    }
    free(b);
    return rc;
}

/* The writer keys: epoch 0 from META, each WRITER_KEY commit adds the next (decode_body moves it
 * once the commit passed every check). ek[i], efirst[i], eprom[i]: epoch i's key, the first commit
 * it signs, whether a promotion made it. */
typedef struct keys {
    uint32_t epoch;
    uint8_t cur[32];
    uint8_t (*ek)[32];
    uint64_t *efirst;
    bool *eprom;
    uint32_t nek;
} keys;

static void keys_init(keys *k, const meta *m)
{
    memset(k, 0, sizeof *k);
    memcpy(k->cur, m->writer, 32);
    k->ek = xcalloc(1, sizeof *k->ek);
    k->efirst = xcalloc(1, sizeof *k->efirst);
    k->eprom = xcalloc(1, sizeof *k->eprom);
    memcpy(k->ek[0], m->writer, 32);
    k->efirst[0] = 1;
    k->nek = 1;
}

static void keys_free(keys *k)
{
    free(k->ek);
    free(k->efirst);
    free(k->eprom);
    memset(k, 0, sizeof *k);
}

static void keys_push(keys *k, const uint8_t pk[32], uint64_t first, bool promote)
{
    k->ek = xrealloc(k->ek, k->nek + 1, sizeof *k->ek);
    k->efirst = xrealloc(k->efirst, k->nek + 1, sizeof *k->efirst);
    k->eprom = xrealloc(k->eprom, k->nek + 1, sizeof *k->eprom);
    memcpy(k->ek[k->nek], pk, 32);
    k->efirst[k->nek] = first;
    k->eprom[k->nek] = promote;
    k->nek++;
    k->epoch++;
    memcpy(k->cur, pk, 32);
}

/* the epoch whose key signed commit seq */
static uint32_t keys_epoch_at(const keys *k, uint64_t seq)
{
    uint32_t i = k->nek;
    while (i > 1 && k->efirst[i - 1] > seq) i--;
    return i - 1;
}

/* ---- commit log ---------------------------------------------------------------------- */

typedef struct erase_ent {
    uint32_t table;
    uint64_t vid;
    uint8_t commit[32];
} erase_ent;

typedef struct arer { /* L stage 2: op 12's third list, an ERASE ROLE's entry: a role's name or verifier by its commit */
    uint32_t role;
    uint64_t seq;
    uint8_t what; /* 1 name, 2 verifier */
    uint8_t commit[32];
} arer;

/* an index definition (CREATE INDEX): its name, flags (1: unique) and columns in key order */
#define MAX_INDEXES 16
#define MAX_INDEX_COLS 4
struct ukmap;
typedef struct aidx {
    char name[64];
    uint8_t flags, ncols;
    uint16_t cols[MAX_KEY_COLS]; /* an index's up to MAX_INDEX_COLS (aidx_ok), the primary key's up to MAX_KEY_COLS (F4) */
    struct ukmap *uk; /* unique, in the log's model: the live rows' keys (else NULL) */
} aidx;

/* an index definition by its own rules: known flags, 1..MAX_INDEX_COLS distinct columns, each
 * below ncols (ncols 0: the table is not known yet) */
static bool aidx_ok(const aidx *x, int ncols, int format) /* format 2: UNIQUE with the CONSTRAINT mark (3) too */
{
    if (!(x->flags == 0 || x->flags == 1 || (format >= 2 && x->flags == 3)) || !x->ncols || x->ncols > MAX_INDEX_COLS) return false;
    for (int i = 0; i < x->ncols; i++) {
        if (ncols && x->cols[i] >= ncols) return false;
        for (int j = 0; j < i; j++)
            if (x->cols[i] == x->cols[j]) return false;
    }
    return true;
}

/* F3e: no index on a DECIMAL past 18 digits (the engine's imdb_index_def_ok: deferred.md D25) */
static bool aidx_no_wide(const aidx *x, const schema *s)
{
    for (int i = 0; i < x->ncols && i < MAX_INDEX_COLS; i++)
        if (x->cols[i] < s->ncols && fix16(&s->c[x->cols[i]])) return false; /* F3f: nor on an INTERVAL (D26) */
    return true;
}

static bool aidx_same(const aidx *a, const aidx *b)
{
    return strcmp(a->name, b->name) == 0 && a->flags == b->flags && a->ncols == b->ncols &&
           memcmp(a->cols, b->cols, a->ncols * sizeof *a->cols) == 0;
}

/* F2a-2: a sequence: its definition (op 24's, a manifest's) and its state (last, called, base), its life and owner */
typedef struct aseq {
    uint32_t id;
    char name[64];
    uint8_t width;
    int64_t inc, min, max, start;
    int64_t last, base;
    bool called;
    uint64_t created_at, dropped_at;
    uint32_t owner; /* UINT32_MAX: none */
    uint16_t owner_pos;
} aseq;


/* F3g: an ENUM type (op 30's definition, a manifest's): its labels as they grew, each with the commit that made it (a
 * manifest's after the definition; the model's from each op), its life. The auditor's own: no code shared with src/ */
typedef struct aenum {
    uint32_t id;
    char name[64];
    uint16_t n, cap;
    uint32_t *off; /* cap + 1: label k is text[off[k], off[k + 1]) */
    uint8_t *text;
    uint64_t *at;  /* cap: the commit that made label k */
    uint64_t created_at, dropped_at;
} aenum;

static void aenum_free(aenum *e)
{
    free(e->off);
    free(e->text);
    free(e->at);
    memset(e, 0, sizeof *e);
}

static int aenum_find(const aenum *e, const uint8_t *lab, uint32_t len)
{
    for (uint16_t k = 0; k < e->n; k++)
        if (e->off[k + 1] - e->off[k] == len && (!len || memcmp(e->text + e->off[k], lab, len) == 0)) return k;
    return -1;
}

static bool label_ok(const uint8_t *lab, uint32_t len) { return len <= MAX_ENUM_LABEL && (!len || utf8_ok(lab, len)); }

/* append a label made at commit at (each once; at most MAX_ENUM_LABELS) */
static int aenum_add(aenum *e, const uint8_t *lab, uint32_t len, uint64_t at, const char *what)
{
    if (!label_ok(lab, len) || aenum_find(e, lab, len) >= 0 || e->n >= MAX_ENUM_LABELS)
        return fail("%s: an ENUM label not 0 to %u bytes of UTF-8, a label the type holds, or past %u labels", what,
                    MAX_ENUM_LABEL, MAX_ENUM_LABELS);
    if (e->n == e->cap) {
        uint16_t nc = e->cap ? (uint16_t)(e->cap * 2 > MAX_ENUM_LABELS ? MAX_ENUM_LABELS : e->cap * 2) : 8;
        e->off = xrealloc(e->off, (size_t)nc + 1, sizeof *e->off);
        e->at = xrealloc(e->at, nc, sizeof *e->at);
        e->text = xrealloc(e->text, (size_t)nc * MAX_ENUM_LABEL + 1, 1);
        if (!e->cap) e->off[0] = 0;
        e->cap = nc;
    }
    if (len) memcpy(e->text + e->off[e->n], lab, len);
    e->off[e->n + 1] = e->off[e->n] + len;
    e->at[e->n] = at;
    e->n++;
    return 0;
}

static void aenum_copy(aenum *dst, const aenum *src)
{
    *dst = *src;
    dst->off = xcalloc((size_t)src->cap + 1, sizeof *dst->off);
    dst->at = xcalloc(src->cap ? src->cap : 1, sizeof *dst->at);
    dst->text = xcalloc((size_t)src->cap * MAX_ENUM_LABEL + 1, 1);
    if (src->cap) {
        memcpy(dst->off, src->off, ((size_t)src->n + 1) * sizeof *dst->off);
        memcpy(dst->at, src->at, src->n * sizeof *dst->at);
        memcpy(dst->text, src->text, src->off[src->n]);
    }
}

static bool aenum_same(const aenum *a, const aenum *b)
{
    if (a->id != b->id || strcmp(a->name, b->name) || a->n != b->n || a->created_at != b->created_at ||
        a->dropped_at != b->dropped_at)
        return false;
    for (uint16_t k = 0; k < a->n; k++)
        if (a->at[k] != b->at[k] || a->off[k + 1] - a->off[k] != b->off[k + 1] - b->off[k] ||
            memcmp(a->text + a->off[k], b->text + b->off[k], a->off[k + 1] - a->off[k]))
            return false;
    return true;
}

/* a built-in type's name, which no ENUM type takes (a column's type name is never ambiguous) */
static bool builtin_type(const char *n)
{
    static const char *const B[] = {"int64", "bigint", "int8", "integer", "int", "int4", "smallint", "int2", "text", "varchar",
                                    "character", "bool", "boolean", "timestamp", "timestamptz", "date", "time", "uuid",
                                    "bytea", "interval", "decimal", "numeric", "float64", "float8", "float", "double", "real",
                                    "float4", "serial", "bigserial", "smallserial"}; /* a column's SERIAL words too */
    for (size_t i = 0; i < sizeof B / sizeof *B; i++)
        if (!strcmp(n, B[i])) return true;
    return false;
}

/* op 30's definition (a manifest's too): u32 id (1 to MAX_ENUMS), u8 length and the name (not a built-in type's), u16 n
 * (to MAX_ENUM_LABELS), n labels (u8 length to MAX_ENUM_LABEL, strict UTF-8 without NUL, each once); its labels' commits
 * 0 until the caller sets them */
static int decode_enumdef(rd *r, aenum *e, const char *what)
{
    memset(e, 0, sizeof *e);
    e->id = rd_u32(r);
    uint8_t nl = rd_u8(r);
    const uint8_t *nm = rd_bytes(r, nl);
    if (r->bad || !nm || !ident_ok(nm, nl) || !e->id || e->id > MAX_ENUMS) return fail("%s: bad ENUM type", what);
    memcpy(e->name, nm, nl);
    if (builtin_type(e->name)) return fail("%s: an ENUM type of a built-in type's name", what);
    uint16_t n = rd_u16(r);
    if (r->bad || n > MAX_ENUM_LABELS) return fail("%s: bad ENUM type", what);
    for (uint16_t k = 0; k < n; k++) {
        uint8_t ln = rd_u8(r);
        const uint8_t *lb = rd_bytes(r, ln);
        if (r->bad) return fail("%s: truncated ENUM type", what);
        if (aenum_add(e, lb, ln, 0, what)) return -1;
    }
    return 0;
}

/* F2a: one of a CREATE's DEFAULTs (op 23, a manifest's version 1): its column, kind (1 a value, 2-5 a clock) and value */
typedef struct acdef {
    uint16_t col;
    uint8_t kind;
    const uint8_t *def; /* kind 1: the row encoding of one NOT NULL value of its column */
    uint32_t def_len;
    uint32_t seq; /* F2a-2: kinds 6-8 (IDENTITY ALWAYS, BY DEFAULT, nextval): the sequence */
} acdef;

/* F2b-1: a CHECK constraint: its name and its text as written (op 28's list, ALTER kind 11's one, a manifest's
 * version 1), the text its own allocation */
/* F2b-2: a FOREIGN KEY (docs/fk-design.md; log.h's imdb_fk by its own decoder): its name, its columns by position, the
 * parent table's id and its key positions in key order, ON DELETE (0 NO ACTION .. 4 SET DEFAULT), ON UPDATE (0, 1) */
#define MAX_FKS 16u
typedef struct afk {
    char name[64];
    uint8_t ncols, on_delete, on_update;
    uint16_t cols[8], pcols[8];
    uint32_t parent;
} afk;

typedef struct achk {
    char name[64];
    uint32_t len;
    char *text;
} achk;

/* ---- L: roles and grants, their records (docs/roles-design.md §10: this auditor's own code) ----------------------- */

#define MAX_ROLES 16384u           /* roles held: live, and dropped ones whose entries are not all erased */
#define MAX_ROLE_HISTORY 256u      /* a role's earlier entries */
#define MAX_GRANTS 1048576u        /* live privilege and membership records */
#define MAX_GRANT_RECORDS 65536u   /* one GRANT's or REVOKE's */
#define VERIFIER_MAX 133u          /* u32 iterations, u8 salt length, a salt of 64, two keys of 32 */

typedef struct agr { /* a GRANT's or REVOKE's record, or a manifest's grant: the reserved fields read 0 at the decode */
    uint8_t kind, okind;
    uint32_t a, b, privs;
} agr;

typedef struct arop { /* ops 33 to 37 */
    uint32_t rid, fields, attrs;
    uint8_t ncommit[32], vcommit[32];
    bool vhas;               /* field 4 with a verifier */
    bool npresent, vpresent; /* the payload's entries present, not redacted */
    const uint8_t *nsalt, *nb, *vsalt, *vb;
    uint32_t nlen, vlen;
    agr *g;                  /* 36 and 37 */
    uint32_t ng;
} arop;

typedef struct aentry { /* a role's name or verifier: the commit that set it, its commitment, its bytes unless erased */
    uint64_t at;
    uint8_t commit[32];
    bool present;
    bool erased;  /* L: erased (an ERASE named it, or a redacted copy holds it pending one); present: its bytes known */
    bool pending; /* L stage 2: its op's entry redacted, the ERASE naming it not yet read (erased too) */
    uint8_t salt[16];
    uint32_t len;
    uint8_t b[VERIFIER_MAX];
} aentry;

typedef struct ahist { /* an earlier entry: its commit, what, its commitment */
    uint64_t at;
    uint8_t what;
    bool pending; /* L stage 2: as an aentry's */
    uint8_t commit[32];
} ahist;

typedef struct apriv {
    uint8_t okind;
    uint32_t oid, privs;
} apriv;

typedef struct arole {
    uint32_t id;
    uint64_t created, dropped;
    uint32_t attrs;
    aentry name, ver;
    bool has_ver;
    ahist *h; /* by (at, what) */
    uint32_t nh;
    apriv *p; /* by (okind, oid) */
    uint32_t np;
    uint32_t *g; /* the roles it is a member of, ascending */
    uint32_t ng;
} arole;

typedef struct aroles {
    arole *r; /* by id */
    uint32_t n, cap, last, ngrants;
    uint64_t npending; /* L stage 2: entries whose op's payload is redacted, pending their ERASE */
} aroles;

typedef struct abuf { /* the encoder's bytes: a manifest's sections 5 and 6 as this auditor makes them */
    uint8_t *p;
    size_t n, cap;
} abuf;

static void ab_put(abuf *b, const void *d, size_t k)
{
    if (b->n + k > b->cap) {
        b->cap = (b->n + k) * 2 + 64;
        b->p = xrealloc(b->p, b->cap, 1);
    }
    if (k) memcpy(b->p + b->n, d, k);
    b->n += k;
}
static void ab_u8(abuf *b, uint8_t v) { ab_put(b, &v, 1); }
static void ab_u16(abuf *b, uint16_t v)
{
    uint8_t t[2] = {(uint8_t)v, (uint8_t)(v >> 8)};
    ab_put(b, t, 2);
}
static void ab_u32(abuf *b, uint32_t v)
{
    uint8_t t[4];
    put32(t, v);
    ab_put(b, t, 4);
}
static void ab_u64(abuf *b, uint64_t v)
{
    uint8_t t[8];
    put64(t, v);
    ab_put(b, t, 8);
}

/* the records' order: (kind, a, object kind (0 for a membership), b) */
static int agr_cmp(const agr *x, const agr *y)
{
    if (x->kind != y->kind) return x->kind < y->kind ? -1 : 1;
    if (x->a != y->a) return x->a < y->a ? -1 : 1;
    if (x->okind != y->okind) return x->okind < y->okind ? -1 : 1;
    if (x->b != y->b) return x->b < y->b ? -1 : 1;
    return 0;
}

/* a record from its bytes, by its own rules (24 bytes a privilege's, 17 a membership's) */
static bool agr_read(rd *r, agr *g)
{
    memset(g, 0, sizeof *g);
    g->kind = rd_u8(r);
    g->a = rd_u32(r);
    uint32_t gopt = 0, grantor;
    uint16_t ncols = 0;
    if (g->kind == 1) {
        g->okind = rd_u8(r);
        g->b = rd_u32(r);
        g->privs = rd_u32(r);
        gopt = rd_u32(r);
        ncols = rd_u16(r);
    } else {
        g->b = rd_u32(r);
        g->privs = rd_u32(r); /* a membership's options */
    }
    grantor = rd_u32(r);
    if (r->bad || !g->a || gopt || ncols || grantor) return false;
    if (g->kind == 1)
        return (g->okind == 1 || g->okind == 2) && g->privs && !(g->privs & ~15u) && (g->okind != 2 || g->privs == 1);
    return g->kind == 2 && g->b && g->b != g->a && !g->privs;
}

static void agr_write(abuf *b, const agr *g)
{
    ab_u8(b, g->kind);
    ab_u32(b, g->a);
    if (g->kind == 1) {
        ab_u8(b, g->okind);
        ab_u32(b, g->b);
        ab_u32(b, g->privs);
        ab_u32(b, 0);
        ab_u16(b, 0);
    } else {
        ab_u32(b, g->b);
        ab_u32(b, 0);
    }
    ab_u32(b, 0);
}

/* SHA-256("IMDBROL1" | u32 role | u8 what | salt16 | u32 len | bytes) */
static void role_commit(uint32_t role, uint8_t what, const uint8_t salt[16], const uint8_t *b, uint32_t n, uint8_t out[32])
{
    uint8_t h[13], l[4];
    memcpy(h, "IMDBROL1", 8);
    put32(h + 8, role);
    h[12] = what;
    put32(l, n);
    a_sha256_ctx c;
    a_sha256_init(&c);
    a_sha256_update(&c, h, sizeof h);
    a_sha256_update(&c, salt, 16);
    a_sha256_update(&c, l, 4);
    if (n) a_sha256_update(&c, b, n);
    a_sha256_final(&c, out);
}

static bool rname_ok(const uint8_t *s, size_t n)
{
    if (!ident_ok(s, n)) return false;
    char t[64];
    memcpy(t, s, n);
    t[n] = 0;
    return strcmp(t, "public") && strcmp(t, "none") && strcmp(t, "current_user") && strcmp(t, "session_user") &&
           strcmp(t, "current_role") && strncmp(t, "pg_", 3);
}

static bool verifier_ok(const uint8_t *b, size_t n)
{
    if (n < 5) return false;
    uint32_t it = le32(b);
    uint8_t sl = b[4];
    return it >= 1000 && it <= 1000000 && sl >= 8 && sl <= 64 && n == 5u + sl + 64u;
}

static void grants_end(aroles *R, uint8_t okind, uint32_t oid); /* a DROP TABLE's or DROP VIEW's (below) */

typedef struct op {
    uint8_t code;
    uint32_t table;
    uint64_t vid, new_vid, purge_before;
    uint64_t retention; /* SET_RETENTION (16): microseconds, or all ones for FOREVER */
    const uint8_t *commit, *new_commit, *manifest;
    schema *sch;
    erase_ent *erase;
    uint32_t n_erase;
    arer *rer; /* L stage 2: its role entries, by (role, seq, what) */
    uint32_t n_rer;
    uint32_t epoch; /* WRITER_KEY: the next epoch, its key, 1 rotation or 2 promotion */
    const uint8_t *new_pk;
    uint8_t how;
    aidx ix; /* CREATE_INDEX (14): the definition; DROP_INDEX (15): its name only */
    char iname[64];
    aviewdef *vd; /* CREATE_VIEW (20, P2 S7): the definition; DROP_VIEW (21): view */
    uint32_t view;
    /* ALTER_TABLE (22, F1): akind; ADD: acol and its DEFAULT (has_def, def the row encoding of one value); RENAME
     * COLUMN: apos; RENAME COLUMN and TABLE: aname */
    uint8_t akind;
    uint8_t akn;       /* format 2: ADD PRIMARY KEY (15): its columns' positions in key order, its name in aname */
    uint16_t akp[8];
    col acol;
    bool has_def;
    const uint8_t *def;
    uint32_t def_len;
    uint16_t apos;
    char aname[64];
    uint8_t aclock; /* F2a: ALTER kind 10's clock kind, or an ADD's (its DEFAULT byte 2) */
    acdef *cd;      /* F2a: COLUMN_DEFAULTS (23): its CREATE's DEFAULTs */
    uint16_t ncd;
    aseq *sd;       /* F2a-2: CREATE_SEQUENCE (24): its definition; 25-27 seq, sval, scalled */
    struct achk *ck; /* F2b-1: TABLE_CHECKS (28): its list; ALTER kind 11: its one (kind 12: aname) */
    uint16_t nck;
    afk *fk; /* F2b-2: TABLE_FKS (29): its list; ALTER kind 13: its one (kind 14: aname) */
    uint16_t nfk;
    uint32_t seqid;
    int64_t sval;
    uint8_t scalled;
    struct aenum *ed;     /* F3g: CREATE_ENUM (30): its definition; DROP_ENUM (31), ENUM_ADD (32): eid, and 32's label */
    uint32_t eid;
    const uint8_t *lab;
    uint8_t lablen;
    arop *ro;           /* L: ops 33 to 37 */
    /* payload */
    bool redacted;
    const uint8_t *salt, *row;
    uint32_t row_len;
} op;

typedef struct commit {
    uint64_t seq, time;
    const uint8_t *prev, *digest;
    uint8_t hash[32];
    op *ops;
    uint32_t nops;
    uint32_t epoch; /* whose key signed it */
    uint8_t lver;   /* format 2: its log version, 3 or 4 (from the FORMAT_STEP on) */
} commit;

static void commit_free(commit *c)
{
    for (uint32_t i = 0; i < c->nops; i++) {
        if (c->ops[i].sch) free(c->ops[i].sch->raw);
        free(c->ops[i].sch);
        free(c->ops[i].erase);
        free(c->ops[i].rer); /* L stage 2 */
        aviewdef_free(c->ops[i].vd);
        free(c->ops[i].cd);
        free(c->ops[i].sd); /* F2a-2 */
        for (uint16_t k = 0; c->ops[i].ck && k < c->ops[i].nck; k++) free(c->ops[i].ck[k].text); /* F2b-1 */
        free(c->ops[i].ck);
        free(c->ops[i].fk); /* F2b-2 */
        if (c->ops[i].ed) aenum_free(c->ops[i].ed); /* F3g */
        free(c->ops[i].ed);
        if (c->ops[i].ro) free(c->ops[i].ro->g); /* L */
        free(c->ops[i].ro);
    }
    free(c->ops);
    memset(c, 0, sizeof *c);
}

/* A body: kind 2, or kind 3 (a promotion: after the descriptor, u32 epoch | new key | the root's
 * signature over "IMDBPRO1" || db id || epoch || seq || prev || new key). The signature is checked
 * under k's current key, a promotion's under the key its root certificate names; a WRITER_KEY
 * commit moves k once everything else passed. */
/* F1: op 22's body after its table: u8 kind, then ADD's column (u8 length, name, type, precision, scale, flags) and
 * DEFAULT (u8 0, or 1 and the value as a one-column NOT NULL row, which decode_row checks), RENAME COLUMN's u16
 * position and new name, RENAME TO's new name. A commit's (what: "header") and a manifest's history ("manifest"). */
/* F2a: a clock kind and the column types it writes: 2 CURRENT_TIMESTAMP (a TIMESTAMPTZ, or a TIMESTAMP's wall clock), 3
 * LOCALTIMESTAMP, 4 CURRENT_DATE, 5 LOCALTIME */
static bool defk_fits(uint8_t k, uint8_t ty)
{
    if (k == 9) return ty != T_FLOAT64; /* F2c: a generated column's expression: no FLOAT64 (a double's rounding) */
    if (k >= 6 && k <= 8) return ty == T_INT64; /* F2a-2: a sequence's values */
    if (k == 10) return ty == T_UUID; /* F3d: gen_random_uuid(), drawn at each write (the row holds it) */
    return k == 2 ? ty == T_TIMESTAMPTZ || ty == T_TIMESTAMP : k == 3 ? ty == T_TIMESTAMP : k == 4 ? ty == T_DATE : k == 5 && ty == T_TIME;
}

/* the row encoding of one NOT NULL value of column ac (a one-column row, which decode_row checks) */
static int one_value(rd *hr, const col *ac, const uint8_t **def, uint32_t *len, const char *what)
{
    size_t at = hr->o;
    uint32_t dl = fixed_width(ac) ? fixed_width(ac) : 4 + rd_u32(hr); /* F3g: one rule */
    hr->o = at;
    *def = rd_bytes(hr, dl);
    *len = dl;
    schema one;
    memset(&one, 0, sizeof one);
    one.ncols = 1;
    one.c[0] = *ac;
    one.c[0].flags = 0;
    val dv;
    if (!*def || decode_row(&one, *def, dl, &dv)) return fail("%s: bad DEFAULT", what);
    return 0;
}

/* F2a: a CREATE's DEFAULTs (op 23's body after its table; a manifest's version 1, none_ok): u16 n, each a u16 column
 * (strictly increasing, the schema's), a kind, and kind 1's value of its column; a clock kind its column's type suits */
/* F2a-2: a sequence's definition (op 24, a manifest): u32 id, u8 length and the name, u8 width (16, 32, 0), i64
 * increment (not 0), min < max within the width, start between them */
static int decode_seqdef(rd *r, aseq *d, const char *what)
{
    memset(d, 0, sizeof *d);
    d->id = rd_u32(r);
    uint8_t nl = rd_u8(r);
    const uint8_t *nm = rd_bytes(r, nl);
    if (!r->bad && (!nm || !ident_ok(nm, nl))) return fail("%s: bad sequence name", what);
    if (nm) memcpy(d->name, nm, nl);
    d->width = rd_u8(r);
    d->inc = (int64_t)rd_u64(r);
    d->min = (int64_t)rd_u64(r);
    d->max = (int64_t)rd_u64(r);
    d->start = (int64_t)rd_u64(r);
    int64_t lo = d->width == 16 ? INT16_MIN : d->width == 32 ? INT32_MIN : INT64_MIN;
    int64_t hi = d->width == 16 ? INT16_MAX : d->width == 32 ? INT32_MAX : INT64_MAX;
    if (!r->bad && (d->id >= MAX_SEQUENCES || (d->width && d->width != 16 && d->width != 32) || !d->inc || d->min < lo ||
                    d->min >= d->max || d->max > hi || d->start < d->min || d->start > d->max))
        return fail("%s: bad sequence definition", what);
    d->last = d->base = d->start;
    d->owner = UINT32_MAX;
    return 0;
}

/* F2a-2 (log.h): DROP_SEQUENCE (25) alone; SEQ_ADVANCEs (26) last, by sequence, one each; SEQ_SETs (27) only beside
 * SEQ_SETs and SEQ_ADVANCEs, before them, by sequence, one each */
static bool seq_placed(const op *ops, uint32_t n)
{
    uint32_t first_adv = n, nset = 0, nother = 0;
    for (uint32_t i = 0; i < n; i++) {
        uint8_t c = ops[i].code;
        if (c == 25 && n != 1) return false;
        if (c == 26) {
            if (first_adv == n) first_adv = i;
            else if (ops[i - 1].seqid >= ops[i].seqid) return false;
            continue;
        }
        if (first_adv != n) return false;
        if (c == 27) {
            if (i && ops[i - 1].code == 27 && ops[i - 1].seqid >= ops[i].seqid) return false;
            nset++;
        } else {
            nother++;
        }
    }
    return !nset || !nother;
}

static int coldefs_body(rd *hr, const schema *s, bool none_ok, acdef **out, uint16_t *n, const char *what)
{
    *out = NULL;
    *n = rd_u16(hr);
    if (hr->bad) return 0;
    if ((!*n && !none_ok) || *n > s->ncols) return fail("%s: a bad count of column DEFAULTs", what);
    if (!*n) return 0;
    acdef *d = xcalloc(*n, sizeof *d);
    *out = d;
    uint32_t gbytes = 0; /* F2c */
    for (uint16_t k = 0; k < *n; k++) {
        d[k].col = rd_u16(hr);
        d[k].kind = rd_u8(hr);
        if (hr->bad) return 0;
        if (d[k].col >= s->ncols || (k && d[k].col <= d[k - 1].col) || d[k].kind < 1 || d[k].kind > 10 ||
            ((d[k].kind == 6 || d[k].kind == 7) && (s->c[d[k].col].flags & F_NULLABLE))) /* F2a-2: an IDENTITY NOT NULL */
            return fail("%s: a bad column DEFAULT", what);
        if (d[k].kind == 1 ? one_value(hr, &s->c[d[k].col], &d[k].def, &d[k].def_len, what) != 0
                           : !defk_fits(d[k].kind, s->c[d[k].col].type))
            return d[k].kind == 1 ? -1 : fail("%s: a clock DEFAULT its column's type does not take", what);
        if (d[k].kind == 9) { /* F2c: a generated column's expression: no key or SUBJECT, its text one a CHECK's could be,
                               * the texts MAX_CHECK_TEXT bytes together at most */
            uint32_t tl = rd_u32(hr);
            if (!hr->bad && (!tl || tl > MAX_CHECK_TEXT - gbytes || (s->c[d[k].col].flags & (F_PK | F_SUBJECT))))
                return fail("%s: a bad generated column", what);
            d[k].def = rd_bytes(hr, tl);
            d[k].def_len = tl;
            if (!hr->bad && (!d[k].def || !utf8_ok(d[k].def, tl) || memchr(d[k].def, 0, tl)))
                return fail("%s: a generated column's text is not UTF-8 without NUL", what);
            gbytes += tl;
            continue;
        }
        if (d[k].kind >= 6 && d[k].kind <= 8) { /* F2a-2: its sequence (F3d: kind 10 has none) */
            d[k].seq = rd_u32(hr);
            if (!hr->bad && d[k].seq >= MAX_SEQUENCES) return fail("%s: a column DEFAULT's sequence out of range", what);
        }
    }
    return 0;
}

/* F2b-1: one CHECK: u8 name length, the name (an identifier), u32 text length and the text (1 to MAX_CHECK_TEXT bytes
 * of UTF-8 without NUL) */
static int check_one(rd *hr, achk *c, const char *what)
{
    uint8_t nl = rd_u8(hr);
    const uint8_t *nm = rd_bytes(hr, nl);
    if (!hr->bad && (!nm || !ident_ok(nm, nl))) return fail("%s: bad CHECK name", what);
    if (nm) memcpy(c->name, nm, nl);
    c->len = rd_u32(hr);
    if (hr->bad) return 0;
    if (!c->len || c->len > MAX_CHECK_TEXT) return fail("%s: a CHECK's text of %u bytes", what, c->len);
    const uint8_t *tx = rd_bytes(hr, c->len);
    if (!tx) return 0;
    if (!utf8_ok(tx, c->len) || memchr(tx, 0, c->len)) return fail("%s: a CHECK's text is not UTF-8 without NUL", what);
    c->text = xcalloc(c->len + 1, 1);
    memcpy(c->text, tx, c->len);
    return 0;
}

/* F2b-1: op 28's list (a manifest's version 1: none_ok): u16 n (1 to MAX_CHECKS), each a CHECK, by name strictly
 * increasing, the texts MAX_CHECK_TEXT bytes together at most */
static int checks_body(rd *hr, bool none_ok, achk **out, uint16_t *n, const char *what)
{
    *out = NULL;
    *n = rd_u16(hr);
    if (hr->bad) return 0;
    if ((!*n && !none_ok) || *n > MAX_CHECKS) return fail("%s: a bad count of CHECKs", what);
    if (!*n) return 0;
    achk *c = xcalloc(*n, sizeof *c);
    *out = c;
    uint32_t total = 0;
    for (uint16_t k = 0; k < *n; k++) {
        if (check_one(hr, &c[k], what)) return -1;
        if (hr->bad) return 0;
        if (k && strcmp(c[k - 1].name, c[k].name) >= 0) return fail("%s: CHECKs not by name, each once", what);
        total += c[k].len;
    }
    if (total > MAX_CHECK_TEXT) return fail("%s: CHECK texts of more than %u bytes together", what, MAX_CHECK_TEXT);
    return 0;
}


/* F2b-2: one FOREIGN KEY: u8 name length, the name, u8 ncols (1 to 8), each u16 position (each once), u32 parent, each u16
 * parent position (each once), u8 ON DELETE (0 to 4), u8 ON UPDATE (0 or 1); positions below MAX_COLS (their meaning
 * apply_op's) */
static int fk_one(rd *hr, afk *f, const char *what)
{
    memset(f, 0, sizeof *f);
    uint8_t nl = rd_u8(hr);
    const uint8_t *nm = rd_bytes(hr, nl);
    if (!hr->bad && (!nm || !ident_ok(nm, nl))) return fail("%s: a bad FOREIGN KEY name", what);
    if (nm) memcpy(f->name, nm, nl);
    f->ncols = rd_u8(hr);
    if (!hr->bad && (!f->ncols || f->ncols > 8)) return fail("%s: a bad FOREIGN KEY", what);
    if (hr->bad) return 0;
    for (uint8_t i = 0; i < f->ncols; i++) f->cols[i] = rd_u16(hr);
    f->parent = rd_u32(hr);
    for (uint8_t i = 0; i < f->ncols; i++) f->pcols[i] = rd_u16(hr);
    f->on_delete = rd_u8(hr);
    f->on_update = rd_u8(hr);
    if (hr->bad) return 0;
    bool ok = f->on_delete <= 4 && f->on_update <= 1;
    for (uint8_t i = 0; ok && i < f->ncols; i++) {
        ok = f->cols[i] < MAX_COLS && f->pcols[i] < MAX_COLS;
        for (uint8_t j = 0; ok && j < i; j++) ok = f->cols[j] != f->cols[i] && f->pcols[j] != f->pcols[i];
    }
    return ok ? 0 : fail("%s: a bad FOREIGN KEY", what);
}

/* F2b-2: a list (op 29, a manifest's version 1): u16 n (1 to MAX_FKS; none_ok: 0 too), each one by name strictly
 * increasing */
static int fks_body(rd *hr, bool none_ok, afk **out, uint16_t *n, const char *what)
{
    *out = NULL;
    *n = rd_u16(hr);
    if (hr->bad) return 0;
    if ((!*n && !none_ok) || *n > MAX_FKS) return fail("%s: a bad count of FOREIGN KEYs", what);
    if (!*n) return 0;
    afk *f = xcalloc(*n, sizeof *f);
    *out = f;
    for (uint16_t k = 0; k < *n; k++) {
        if (fk_one(hr, &f[k], what)) return -1;
        if (hr->bad) return 0;
        if (k && strcmp(f[k - 1].name, f[k].name) >= 0) return fail("%s: FOREIGN KEYs not by name, each once", what);
    }
    return 0;
}
static int alter_body(rd *hr, op *o, int format, const char *what) /* format 2: kinds 15 and 16 */
{
    o->akind = rd_u8(hr);
    if (!hr->bad && (o->akind < 1 || o->akind > (format >= 2 ? 16 : 14))) return fail("%s: ALTER TABLE of an unknown kind", what);
    if (!hr->bad && o->akind == 15) { /* format 2: ADD PRIMARY KEY: n positions, distinct, and a name */
        o->akn = rd_u8(hr);
        if (!hr->bad && (!o->akn || o->akn > 8)) return fail("%s: a PRIMARY KEY of %u columns", what, o->akn);
        for (uint8_t i = 0; i < o->akn && !hr->bad; i++) {
            o->akp[i] = rd_u16(hr);
            for (uint8_t j = 0; j < i; j++)
                if (o->akp[j] == o->akp[i]) return fail("%s: a PRIMARY KEY naming a column twice", what);
        }
        uint8_t nl = rd_u8(hr);
        const uint8_t *nm = rd_bytes(hr, nl);
        if (!hr->bad && (!nm || !ident_ok(nm, nl))) return fail("%s: a bad PRIMARY KEY name", what);
        if (nm) memcpy(o->aname, nm, nl);
        return 0;
    }
    if (!hr->bad && o->akind == 16) return 0; /* format 2: DROP PRIMARY KEY: no body */
    if (!hr->bad && o->akind == 13) { /* F2b-2: ADD FK: one FOREIGN KEY */
        o->fk = xcalloc(1, sizeof *o->fk);
        o->nfk = 1;
        return fk_one(hr, o->fk, what);
    }
    if (!hr->bad && o->akind == 11) { /* F2b-1: ADD CHECK: a CHECK (checks_body's rules, one) */
        o->ck = xcalloc(1, sizeof *o->ck);
        o->nck = 1;
        return check_one(hr, o->ck, what);
    }
    if (!hr->bad && (o->akind == 12 || o->akind == 14)) { /* F2b-1: DROP CHECK; F2b-2: DROP FK: its name */
        uint8_t nl = rd_u8(hr);
        const uint8_t *nm = rd_bytes(hr, nl);
        if (!hr->bad && (!nm || !ident_ok(nm, nl))) return fail("%s: bad CHECK name", what);
        if (nm) memcpy(o->aname, nm, nl);
        return 0;
    }
    if (!hr->bad && o->akind == 1) {
        uint8_t cl = rd_u8(hr);
        const uint8_t *cn = rd_bytes(hr, cl);
        if (!cn || !ident_ok(cn, cl) || cn[0] == '_') return fail("%s: bad added column's name", what);
        memcpy(o->acol.name, cn, cl);
        o->acol.type = rd_u8(hr);
        o->acol.prec = rd_u8(hr);
        o->acol.scale = rd_u8(hr);
        o->acol.flags = rd_u8(hr);
        if (o->acol.type == T_TEXT || o->acol.type == T_CHAR) { /* F3c: as the schema's encoding (format 2: a CHAR's n) */
            o->acol.vlen = (uint16_t)(o->acol.prec | o->acol.scale << 8);
            o->acol.prec = o->acol.scale = 0;
        }
        if (o->acol.type == T_ENUM) { /* F3g: the two bytes its type's id, as the schema's encoding */
            o->acol.eid = (uint16_t)(o->acol.prec | o->acol.scale << 8);
            o->acol.prec = o->acol.scale = 0;
        }
        const col *ac = &o->acol;
        if (!hr->bad && (ac->type < T_INT64 || ac->type > T_LAST || (ac->flags & ~F_NULLABLE) ||
                         (ac->type == T_DECIMAL ? (ac->prec < 1 || ac->prec > 38 || ac->scale > ac->prec) /* F3e */
                          : ac->type == T_INT64  ? !int_width_ok(ac->prec) || ac->scale
                                                : (ac->prec || ac->scale)) ||
                         (ac->type == T_ENUM && (ac->eid < 1 || ac->eid > MAX_ENUMS)) || /* F3g */
                         (ac->type == T_CHAR && (format < 2 || ac->vlen < 1)))) /* format 2: a CHAR in a version-4 commit */
            return fail("%s: bad added column", what);
        uint8_t has = rd_u8(hr);
        if (!hr->bad && has > 2) return fail("%s: bad DEFAULT", what);
        if (has == 2) { /* F2a: a clock kind for the writes after it; the value, the clock's at the ALTER, for the rows before */
            o->aclock = rd_u8(hr);
            if (!hr->bad && (o->aclock > 5 || !defk_fits(o->aclock, ac->type)))
                return fail("%s: a clock DEFAULT its column's type does not take", what);
        }
        o->has_def = has;
        if (has) { /* the row encoding of one value: a one-column NOT NULL row, which decode_row checks */
            size_t at = hr->o;
            uint32_t dl = fixed_width(ac) ? fixed_width(ac) : 4 + rd_u32(hr); /* F3g: one rule */
            hr->o = at;
            o->def = rd_bytes(hr, dl);
            o->def_len = dl;
            schema one;
            memset(&one, 0, sizeof one);
            one.ncols = 1;
            one.c[0] = *ac;
            one.c[0].flags = 0;
            val dv;
            if (!o->def || decode_row(&one, o->def, dl, &dv)) return fail("%s: bad DEFAULT", what);
        }
        if (!hr->bad && !(ac->flags & F_NULLABLE) && !has)
            return fail("%s: a NOT NULL column added without a DEFAULT", what);
        return 0;
    }
    if (o->akind != 3) o->apos = rd_u16(hr); /* F1 stage 4: every kind but RENAME TO names a position */
    if (o->akind == 10) { /* F2a: SET DEFAULT of a clock: its kind (alter_next checks the column's type) */
        o->aclock = rd_u8(hr);
        if (!hr->bad && (o->aclock < 2 || (o->aclock > 5 && o->aclock != 10))) return fail("%s: bad clock DEFAULT", what); /* F3d: 10 */
        return 0;
    }
    if (o->akind == 7 || o->akind == 9) { /* SET DEFAULT, SET TYPE: a column's type alone, then SET DEFAULT's value */
        memset(&o->acol, 0, sizeof o->acol);
        o->acol.type = rd_u8(hr);
        o->acol.prec = rd_u8(hr);
        o->acol.scale = rd_u8(hr);
        if (o->acol.type == T_TEXT || o->acol.type == T_CHAR) { /* F3c: as the schema's encoding (format 2: a CHAR's n) */
            o->acol.vlen = (uint16_t)(o->acol.prec | o->acol.scale << 8);
            o->acol.prec = o->acol.scale = 0;
        }
        if (o->acol.type == T_ENUM) { /* F3g: the two bytes its type's id, as the schema's encoding */
            o->acol.eid = (uint16_t)(o->acol.prec | o->acol.scale << 8);
            o->acol.prec = o->acol.scale = 0;
        }
        const col *ac = &o->acol;
        if (!hr->bad && (ac->type < T_INT64 || ac->type > T_LAST ||
                         (ac->type == T_DECIMAL ? (ac->prec < 1 || ac->prec > 38 || ac->scale > ac->prec) /* F3e */
                          : ac->type == T_INT64  ? !int_width_ok(ac->prec) || ac->scale
                                                : (ac->prec || ac->scale)) ||
                         (ac->type == T_ENUM && (ac->eid < 1 || ac->eid > MAX_ENUMS)) || /* F3g */
                         (ac->type == T_CHAR && (format < 2 || ac->vlen < 1)))) /* format 2: a CHAR in a version-4 commit */
            return fail("%s: bad column type", what);
        if (!hr->bad && o->akind == 9 && ac->type == T_ENUM) return fail("%s: SET TYPE to an ENUM", what); /* F3g: not this slice */
        if (!hr->bad && o->akind == 9 && ac->type == T_CHAR) return fail("%s: SET TYPE to a CHAR", what); /* format 2: not this slice */
        if (o->akind == 9 || hr->bad) return 0;
        o->has_def = true; /* never NULL: no marker, the row encoding of one NOT NULL value */
        size_t at = hr->o;
        uint32_t dl = fixed_width(ac) ? fixed_width(ac) : 4 + rd_u32(hr); /* F3g: one rule */
        hr->o = at;
        o->def = rd_bytes(hr, dl);
        o->def_len = dl;
        schema one;
        memset(&one, 0, sizeof one);
        one.ncols = 1;
        one.c[0] = *ac;
        val dv;
        if (!o->def || decode_row(&one, o->def, dl, &dv)) return fail("%s: bad DEFAULT", what);
        return 0;
    }
    if (o->akind != 2 && o->akind != 3) return 0;
    uint8_t nl = rd_u8(hr);
    const uint8_t *nm = rd_bytes(hr, nl);
    if (!hr->bad && (!nm || !ident_ok(nm, nl))) return fail("%s: bad new name", what);
    if (nm) memcpy(o->aname, nm, nl);
    return 0;
}

static int decode_body(const uint8_t *b, size_t n, const meta *m, keys *ks, commit *c)
{
    memset(c, 0, sizeof *c);
    rd r = {b, n, 0, false};
    uint8_t bkind = rd_u8(&r);
    if (bkind != 2 && bkind != 3) return fail("frame: unknown body kind");
    uint32_t hlen = rd_u32(&r);
    uint64_t dseq = rd_u64(&r);
    const uint8_t *dhash = rd_bytes(&r, 32), *sig = rd_bytes(&r, 64), *ext = bkind == 3 ? rd_bytes(&r, 100) : NULL;
    const uint8_t *h = rd_bytes(&r, hlen);
    uint32_t plen = rd_u32(&r);
    const uint8_t *p = rd_bytes(&r, plen);
    if (r.bad || rd_left(&r)) return fail("frame: malformed body");
    uint8_t tagged[8];
    memcpy(tagged, "IMDBCHN2", 8);
    a_sha256_ctx hc;
    a_sha256_init(&hc);
    a_sha256_update(&hc, tagged, 8);
    a_sha256_update(&hc, h, hlen);
    a_sha256_final(&hc, c->hash);
    if (memcmp(c->hash, dhash, 32) != 0) return fail("frame: header does not match its descriptor hash");
    const uint8_t *signer = ks->cur;
    c->epoch = ks->epoch;
    if (ext) { /* the root certifies the next epoch's key on top of exactly this history */
        if (hlen < 86) return fail("frame: short header"); /* prev is at 18..49 */
        uint8_t pm[100];
        memcpy(pm, "IMDBPRO1", 8);
        memcpy(pm + 8, m->db_id, 16);
        memcpy(pm + 24, ext, 4);
        put64(pm + 28, dseq);
        memcpy(pm + 36, h + 18, 32); /* the header's prev (version, alg, seq, time before it) */
        memcpy(pm + 68, ext + 4, 32);
        if (!m->has_root || !a_ed25519_verify(m->root, pm, sizeof pm, ext + 36))
            return fail("commit %llu: a promotion without this database's root certificate", (unsigned long long)dseq);
        signer = ext + 4;
        c->epoch = ks->epoch + 1;
    }
    uint8_t msg[52];
    memcpy(msg, "IMDBSIG2", 8);
    put64(msg + 8, dseq);
    put32(msg + 16, hlen);
    memcpy(msg + 20, c->hash, 32);
    if (!a_ed25519_verify(signer, msg, sizeof msg, sig))
        return fail("commit %llu: signature invalid (not signed by the writer key of epoch %u)", (unsigned long long)dseq,
                    c->epoch);

    rd hr = {h, hlen, 0, false};
    uint8_t hver = rd_u8(&hr), halg = rd_u8(&hr);
    if (hver == 2) return fail("header: log version 2, from before the format design's version 3 (2026-11-07): not read");
    if (hver > LOG_VERSION + 1) /* after the signature: a later imagedb's commit, by name (format 2: 3 and 4) */
        return fail("header: log version %u, written by a later imagedb, which format 2 (log versions 3 and 4) does not read",
                    hver);
    if (hver != LOG_VERSION && hver != LOG_VERSION + 1) return fail("header: unsupported version");
    c->lver = hver;
    if (halg != m->alg) /* never mixed in one log: every digest is computed by META's algorithm */
        return fail("commit %llu: digest algorithm %u, but this database's is %u", (unsigned long long)dseq, halg, m->alg);
    c->seq = rd_u64(&hr);
    c->time = rd_u64(&hr);
    c->prev = rd_bytes(&hr, 32);
    uint32_t nops = rd_u32(&hr);
    if (hr.bad || c->seq != dseq) return fail("header: truncated or descriptor seq mismatch");
    if (nops > (1u << 20) || nops > rd_left(&hr) / 13) return fail("header: op count out of range"); /* 13: op 16 */
    c->ops = xcalloc(nops, sizeof *c->ops);
    c->nops = nops;
    for (uint32_t i = 0; i < nops; i++) {
        op *o = &c->ops[i];
        o->code = rd_u8(&hr);
        switch (o->code) {
        case 1:
            o->table = rd_u32(&hr);
            o->sch = xcalloc(1, sizeof *o->sch);
            if (decode_schema(&hr, o->sch, c->lver == LOG_VERSION + 1 ? 2 : 1)) return -1;
            if (o->sch->id != o->table) return fail("header: schema id mismatch");
            break;
        case 2:
        case 3:
            o->table = rd_u32(&hr);
            o->vid = rd_u64(&hr);
            o->commit = rd_bytes(&hr, 32);
            break;
        case 4:
            o->table = rd_u32(&hr);
            o->vid = rd_u64(&hr);
            o->commit = rd_bytes(&hr, 32);
            o->new_vid = rd_u64(&hr);
            o->new_commit = rd_bytes(&hr, 32);
            break;
        case 10:
            o->manifest = rd_bytes(&hr, 32);
            break;
        case 11:
            o->table = rd_u32(&hr);
            o->purge_before = rd_u64(&hr);
            o->manifest = rd_bytes(&hr, 32);
            break;
        case 12: {
            uint32_t k = rd_u32(&hr);
            if (hr.bad || k > (1u << 24) || k > rd_left(&hr) / 44) return fail("ERASE: bad count"); /* L stage 2: 0 with roles */
            o->erase = xcalloc(k ? k : 1, sizeof *o->erase);
            o->n_erase = k;
            for (uint32_t j = 0; j < k; j++) {
                o->erase[j].table = rd_u32(&hr);
                o->erase[j].vid = rd_u64(&hr);
                const uint8_t *cm = rd_bytes(&hr, 32);
                if (cm) memcpy(o->erase[j].commit, cm, 32);
                if (j && (o->erase[j - 1].table > o->erase[j].table ||
                          (o->erase[j - 1].table == o->erase[j].table && o->erase[j - 1].vid >= o->erase[j].vid)))
                    return fail("ERASE: entries not strictly sorted");
            }
            uint32_t m2 = rd_u32(&hr);
            if (hr.bad || m2 > 65536u * 4u || m2 > rd_left(&hr) / 68) return fail("ERASE: bad rewrite count");
            const uint8_t *prevrw = NULL;
            for (uint32_t j = 0; j < m2; j++) {
                const uint8_t *rw = rd_bytes(&hr, 68);
                if (rw && prevrw && (le32(prevrw) > le32(rw) || (le32(prevrw) == le32(rw) && memcmp(prevrw + 4, rw + 4, 32) >= 0)))
                    return fail("ERASE: rewrites not strictly sorted");
                prevrw = rw;
            }
            uint32_t q = rd_u32(&hr); /* L stage 2: the role entries */
            if (hr.bad || q > 16384u * 258u || q > rd_left(&hr) / 45 || (!k && (!q || m2)) || (k && q))
                return fail("ERASE: no version and no role entry, both (no writer signs one), or a bad role entry count");
            o->rer = xcalloc(q ? q : 1, sizeof *o->rer);
            o->n_rer = q;
            for (uint32_t j = 0; j < q; j++) {
                arer *x = &o->rer[j];
                x->role = rd_u32(&hr);
                x->seq = rd_u64(&hr);
                x->what = rd_u8(&hr);
                const uint8_t *cm = rd_bytes(&hr, 32);
                if (cm) memcpy(x->commit, cm, 32);
                const arer *pv = j ? &o->rer[j - 1] : NULL;
                if (hr.bad || !x->role || !x->seq || x->seq >= c->seq || (x->what != 1 && x->what != 2) ||
                    (pv && (pv->role > x->role || (pv->role == x->role && (pv->seq > x->seq || (pv->seq == x->seq && pv->what >= x->what))))))
                    return fail("ERASE: role entries out of range or not strictly sorted");
            }
            o->manifest = rd_bytes(&hr, 32);
            break;
        }
        case 14:
        case 15: {
            o->table = rd_u32(&hr);
            if (o->code == 14) {
                o->ix.flags = rd_u8(&hr);
                o->ix.ncols = rd_u8(&hr);
                for (int k = 0; k < o->ix.ncols && k < MAX_INDEX_COLS; k++) o->ix.cols[k] = rd_u16(&hr);
                if (!hr.bad && !aidx_ok(&o->ix, 0, c->lver == LOG_VERSION + 1 ? 2 : 1)) return fail("header: bad index definition");
            }
            uint8_t nl = rd_u8(&hr);
            const uint8_t *nm = rd_bytes(&hr, nl);
            if (!hr.bad && !ident_ok(nm, nl)) return fail("header: bad index name");
            if (nm) memcpy(o->iname, nm, nl);
            if (!hr.bad && nops != 1) return fail("header: an index op must be the only op");
            break;
        }
        case 13:
            o->epoch = rd_u32(&hr);
            o->new_pk = rd_bytes(&hr, 32);
            o->how = rd_u8(&hr);
            if (!hr.bad && (nops != 1 || o->epoch == 0 || (o->how != 1 && o->how != 2)))
                return fail("header: WRITER_KEY must be the only op, with epoch >= 1 and how 1 or 2");
            break;
        case 16:
            o->table = rd_u32(&hr);
            o->retention = rd_u64(&hr);
            if (!hr.bad && o->retention != UINT64_MAX && (o->retention < RETAIN_MIN_US || o->retention > RETAIN_MAX_US))
                return fail("header: retention out of range");
            break;
        case 17:
            o->table = rd_u32(&hr);
            o->purge_before = rd_u64(&hr);
            if (!hr.bad && (o->purge_before == 0 || o->purge_before >= c->seq))
                return fail("header: EXPIRE's horizon is not in the past");
            break;
        case 20: /* CREATE_VIEW (P2 S7): alone */
            o->vd = decode_viewdef(&hr);
            if (!o->vd) return fail("header: bad view definition");
            for (uint16_t q = 0; c->lver != LOG_VERSION + 1 && q < o->vd->ncols; q++) /* format 2: a CHAR column's container */
                if (o->vd->cols[q].type == T_CHAR) return fail("header: a view's CHAR column outside format 2");
            if (nops != 1) return fail("header: a view op must be the only op");
            break;
        case 21: /* DROP_VIEW: u32 view, alone */
            o->view = rd_u32(&hr);
            if (!hr.bad && (nops != 1 || o->view >= MAX_VIEWS)) return fail("header: a view op must be the only op, in range");
            break;
        case 33: /* CREATE_ROLE (L): alone, its body (docs/roles-design.md §10) */
        case 34: { /* ALTER_ROLE: the same body */
            arop *x = o->ro = xcalloc(1, sizeof *o->ro);
            x->rid = rd_u32(&hr);
            x->fields = rd_u32(&hr);
            if (x->fields & 1) x->attrs = rd_u32(&hr);
            if (x->fields & 2) {
                const uint8_t *q = rd_bytes(&hr, 32);
                if (q) memcpy(x->ncommit, q, 32);
            }
            if (x->fields & 4) {
                uint8_t has = rd_u8(&hr);
                if (has > 1) return fail("header: a role op's verifier field is bad");
                x->vhas = has;
                const uint8_t *q = has ? rd_bytes(&hr, 32) : NULL;
                if (q) memcpy(x->vcommit, q, 32);
            }
            if (!hr.bad && (nops != 1 || !x->rid || x->rid == UINT32_MAX || !x->fields || (x->fields & ~7u) ||
                            ((x->fields & 1) && (x->attrs & ~3u)) ||
                            (o->code == 33 && ((x->fields & 3) != 3 || ((x->fields & 4) && !x->vhas)))))
                return fail("header: a role op must be the only op, its fields its own");
            break;
        }
        case 35: { /* DROP_ROLE: u32 role, alone */
            arop *x = o->ro = xcalloc(1, sizeof *o->ro);
            x->rid = rd_u32(&hr);
            if (!hr.bad && (nops != 1 || !x->rid || x->rid == UINT32_MAX)) return fail("header: DROP ROLE must be the only op, in range");
            break;
        }
        case 36: /* GRANT, REVOKE: u32 n, the records, strictly increasing; alone */
        case 37: {
            arop *x = o->ro = xcalloc(1, sizeof *o->ro);
            uint32_t ngr = rd_u32(&hr);
            if (hr.bad) break;
            if (nops != 1 || !ngr || ngr > MAX_GRANT_RECORDS || ngr > rd_left(&hr) / 17)
                return fail("header: a GRANT or REVOKE must be the only op, of 1 to %u records", MAX_GRANT_RECORDS);
            x->g = xcalloc(ngr, sizeof *x->g);
            x->ng = ngr;
            for (uint32_t k = 0; k < ngr; k++)
                if (!agr_read(&hr, &x->g[k]) || (k && agr_cmp(&x->g[k - 1], &x->g[k]) >= 0))
                    return fail("header: a GRANT's or REVOKE's record out of its rules or order");
            break;
        }
        case 30: /* CREATE_ENUM (F3g): alone, its definition */
            o->ed = xcalloc(1, sizeof *o->ed);
            if (decode_enumdef(&hr, o->ed, "header")) return -1;
            if (nops != 1) return fail("header: an ENUM op must be the only op");
            break;
        case 31: /* DROP_ENUM: u32 type; ENUM_ADD: and u8 length and the label; each alone */
        case 32:
            o->eid = rd_u32(&hr);
            if (o->code == 32) {
                o->lablen = rd_u8(&hr);
                o->lab = rd_bytes(&hr, o->lablen);
                if (!hr.bad && !label_ok(o->lab, o->lablen)) return fail("header: a bad ENUM label");
            }
            if (!hr.bad && (nops != 1 || !o->eid || o->eid > MAX_ENUMS)) return fail("header: an ENUM op must be the only op, its type in range");
            break;
        case 24: /* CREATE_SEQUENCE (F2a-2): its definition */
            o->sd = xcalloc(1, sizeof *o->sd);
            if (decode_seqdef(&hr, o->sd, "header")) return -1;
            o->seqid = o->sd->id;
            break;
        case 25: /* DROP_SEQUENCE: u32 sequence; SEQ_ADVANCE: and i64 mark; SEQ_SET: and i64 value, u8 called */
        case 26:
        case 27:
            o->seqid = rd_u32(&hr);
            if (o->code != 25) o->sval = (int64_t)rd_u64(&hr);
            if (o->code == 27) o->scalled = rd_u8(&hr);
            if (!hr.bad && (o->seqid >= MAX_SEQUENCES || o->scalled > 1)) return fail("header: a sequence op out of range");
            break;
        case 23: /* COLUMN_DEFAULTS (F2a): u32 table, right after its CREATE_TABLE and SET_RETENTION, its defaults */
            o->table = rd_u32(&hr);
            if (!hr.bad && (i < 2 || c->ops[i - 2].code != 1 || c->ops[i - 2].table != o->table || c->ops[i - 1].code != 16))
                return fail("header: COLUMN_DEFAULTS not right after its table's CREATE_TABLE");
            if (!hr.bad && coldefs_body(&hr, c->ops[i - 2].sch, false, &o->cd, &o->ncd, "header")) return -1;
            break;
        case 28: { /* TABLE_CHECKS (F2b-1): u32 table, right after its CREATE_TABLE, SET_RETENTION and any COLUMN_DEFAULTS */
            o->table = rd_u32(&hr);
            uint32_t at = i >= 1 && c->ops[i - 1].code == 23 ? i - 1 : i;
            if (!hr.bad && (at < 2 || c->ops[at - 2].code != 1 || c->ops[at - 2].table != o->table || c->ops[at - 1].code != 16 ||
                            (at != i && c->ops[i - 1].table != o->table)))
                return fail("header: TABLE_CHECKS not right after its table's CREATE_TABLE");
            if (!hr.bad && checks_body(&hr, false, &o->ck, &o->nck, "header")) return -1;
            break;
        }
        case 40: { /* format 2: TABLE_KEY_NAME, u32 table | u8 length | the name: last after its CREATE_TABLE's ops, a version-4 commit's */
            o->table = rd_u32(&hr);
            uint32_t at = i;
            if (at >= 1 && c->ops[at - 1].code == 29 && c->ops[at - 1].table == o->table) at--;
            if (at >= 1 && c->ops[at - 1].code == 28 && c->ops[at - 1].table == o->table) at--;
            if (at >= 1 && c->ops[at - 1].code == 23 && c->ops[at - 1].table == o->table) at--;
            if (!hr.bad && (at < 2 || c->ops[at - 2].code != 1 || c->ops[at - 2].table != o->table || c->ops[at - 1].code != 16 ||
                            c->lver != LOG_VERSION + 1))
                return fail("header: TABLE_KEY_NAME not last after its table's CREATE_TABLE, in a version-4 commit");
            uint8_t nl = rd_u8(&hr);
            const uint8_t *nm = rd_bytes(&hr, nl);
            if (!hr.bad && (!nm || !ident_ok(nm, nl))) return fail("header: a bad PRIMARY KEY name");
            if (nm) memcpy(o->aname, nm, nl);
            break;
        }
        case 29: { /* TABLE_FKS (F2b-2): u32 table, right after its CREATE_TABLE, SET_RETENTION and any COLUMN_DEFAULTS and TABLE_CHECKS */
            o->table = rd_u32(&hr);
            uint32_t at = i;
            if (at >= 1 && c->ops[at - 1].code == 28 && c->ops[at - 1].table == o->table) at--;
            if (at >= 1 && c->ops[at - 1].code == 23 && c->ops[at - 1].table == o->table) at--;
            if (!hr.bad && (at < 2 || c->ops[at - 2].code != 1 || c->ops[at - 2].table != o->table || c->ops[at - 1].code != 16))
                return fail("header: TABLE_FKS not right after its table's CREATE_TABLE");
            if (!hr.bad && fks_body(&hr, false, &o->fk, &o->nfk, "header")) return -1;
            break;
        }
        case 22: /* ALTER_TABLE (F1): u32 table, its body (alter_body), alone */
            o->table = rd_u32(&hr);
            if (!hr.bad && nops != 1) return fail("header: ALTER TABLE must be the only op");
            if (alter_body(&hr, o, c->lver == LOG_VERSION + 1 ? 2 : 1, "header")) return -1;
            break;
        case 19: /* DROP_TABLE (1f): u32 table */
            o->table = rd_u32(&hr);
            break;
        case 18:
            o->purge_before = rd_u64(&hr);
            o->manifest = rd_bytes(&hr, 32);
            if (!hr.bad && (nops != 1 || o->purge_before == 0 || c->seq < 2 || o->purge_before > c->seq - 2))
                return fail("header: RETIRE must be the only op, the commit after its boundary before it");
            break;
        case 39: /* format 2 (docs/format-2-step.md): FORMAT_STEP, u32 the format reached, 2 alone; alone in its commit */
            o->purge_before = rd_u32(&hr);
            if (!hr.bad && (nops != 1 || o->purge_before != 2 || c->lver != LOG_VERSION + 1)) return fail("header: a FORMAT_STEP stands alone, to format 2, in a log version 4 commit");
            break;
        default:
            if (o->code > 40 || o->code == 38) /* format 2's ops are 1 to 37, 39 and 40: past them (and 38, reserved) a later imagedb's */
                return fail("header: op %u, written by a later imagedb, which format 2 (ops 1 to 37, 39 and 40) does not read",
                            o->code);
            return fail("header: unknown op %u", o->code);
        }
        if (hr.bad) return fail("header: truncated op");
    }
    if (!seq_placed(c->ops, nops)) return fail("header: sequence ops out of their place"); /* F2a-2 */
    /* a DROP_TABLE (19) is its commit's last op, after at most its own table's SET_RETENTION (16) */
    for (uint32_t i = 0; i < nops; i++)
        if (c->ops[i].code == 19 &&
            (i + 1 != nops || i > 1 || (i == 1 && (c->ops[0].code != 16 || c->ops[0].table != c->ops[i].table))))
            return fail("header: DROP_TABLE must stand alone, after at most its table's retention");
    /* every CREATE_TABLE (1) is followed at once by its table's SET_RETENTION (16) */
    for (uint32_t i = 0; i < nops; i++)
        if (c->ops[i].code == 1 && (i + 1 == nops || c->ops[i + 1].code != 16 || c->ops[i + 1].table != c->ops[i].table))
            return fail("header: CREATE_TABLE without its SET_RETENTION");
    /* f2keys (Q2): a keyed CREATE_TABLE of a version-4 commit is followed, last after its group (16, then any 23, 28, 29 of its
     * table), by its TABLE_KEY_NAME (40), its default name too: one encoding */
    for (uint32_t i = 0; i < nops; i++) {
        if (c->ops[i].code != 1 || c->lver != LOG_VERSION + 1 || !c->ops[i].sch || !c->ops[i].sch->npk) continue;
        uint32_t j = i + 2;
        while (j < nops && c->ops[j].table == c->ops[i].table && (c->ops[j].code == 23 || c->ops[j].code == 28 || c->ops[j].code == 29)) j++;
        if (j >= nops || c->ops[j].code != 40 || c->ops[j].table != c->ops[i].table)
            return fail("header: a keyed CREATE_TABLE in a version-4 commit without its TABLE_KEY_NAME");
    }
    /* a commit with an EXPIRE (17) holds only EXPIREs, one a table at most, by table */
    for (uint32_t i = 0; i < nops; i++)
        if ((c->ops[i].code == 17) != (c->ops[0].code == 17) ||
            (c->ops[i].code == 17 && i && c->ops[i - 1].table >= c->ops[i].table))
            return fail("header: EXPIREs must stand alone, one a table, by table");
    c->digest = rd_bytes(&hr, 32);
    if (hr.bad || rd_left(&hr)) return fail("header: truncated or trailing bytes");
    const op *w = nops == 1 && c->ops[0].code == 13 ? &c->ops[0] : NULL;
    if ((w && w->how == 2) != (ext != NULL))
        return fail("commit %llu: a promotion must come in a body of kind 3, and only a promotion", (unsigned long long)dseq);
    if (ext && (le32(ext) != w->epoch || memcmp(ext + 4, w->new_pk, 32) != 0))
        return fail("commit %llu: the promotion's certificate names another key", (unsigned long long)dseq);
    if (w && w->epoch != ks->epoch + 1)
        return fail("commit %llu: WRITER_KEY names epoch %u after epoch %u", (unsigned long long)dseq, w->epoch, ks->epoch);

    rd pr = {p, plen, 0, false};
    for (uint32_t i = 0; i < nops; i++) {
        op *o = &c->ops[i];
        if (o->code == 33 || o->code == 34) { /* L: the name's entry, then the verifier's, each its commitment's */
            arop *x = o->ro;
            for (int wh = 1; wh <= 2; wh++) {
                if (wh == 1 ? !(x->fields & 2) : !((x->fields & 4) && x->vhas)) continue;
                uint8_t kind = rd_u8(&pr);
                if (pr.bad || kind > 1) return fail("payload: a role's entry is bad");
                bool *pres = wh == 1 ? &x->npresent : &x->vpresent;
                *pres = kind == 0;
                if (!*pres) continue;
                const uint8_t *s = rd_bytes(&pr, 16);
                uint32_t elen = rd_u32(&pr);
                if (pr.bad || elen > (wh == 1 ? 63u : VERIFIER_MAX)) return fail("payload: a role's entry is bad");
                const uint8_t *eb = rd_bytes(&pr, elen);
                if (pr.bad) return fail("payload: truncated");
                uint8_t eh[32];
                role_commit(x->rid, (uint8_t)wh, s, eb, elen, eh);
                if (memcmp(eh, wh == 1 ? x->ncommit : x->vcommit, 32))
                    return fail("payload: a role's %s is not its commitment's", wh == 1 ? "name" : "verifier");
                if (wh == 1 ? !rname_ok(eb, elen) : !verifier_ok(eb, elen)) return fail("payload: a role's %s is malformed", wh == 1 ? "name" : "verifier");
                if (wh == 1) x->nsalt = s, x->nb = eb, x->nlen = elen;
                else x->vsalt = s, x->vb = eb, x->vlen = elen;
            }
            continue;
        }
        if (o->code != 2 && o->code != 4) continue;
        uint8_t kind = rd_u8(&pr);
        if (pr.bad || kind > 1) return fail("payload: bad entry");
        o->redacted = kind == 1;
        if (o->redacted) continue;
        o->salt = rd_bytes(&pr, 16);
        o->row_len = rd_u32(&pr);
        if (o->row_len > MAX_ROW) return fail("payload: row too long");
        o->row = rd_bytes(&pr, o->row_len);
        if (pr.bad) return fail("payload: truncated");
    }
    if (rd_left(&pr)) return fail("payload: trailing bytes");
    if (w) keys_push(ks, w->new_pk, w->how == 1 ? c->seq + 1 : c->seq, w->how == 2); /* the next commits verify under it */
    return 0;
}

/* ---- commitment-level state rebuilt from the log alone ------------------------------- */

typedef struct ver {
    uint8_t commit[32];
    uint64_t begin, end;
    bool payload;   /* the log still holds this version's row */
    bool redacted;  /* the log holds a redaction marker instead */
    bool stub;      /* named by an ERASE */
    bool has_subj;  /* the SUBJECT value from the payload (to check tombstones) */
    int64_t subj_i;
    uint8_t *subj_s;
    uint32_t subj_len;
    uint8_t *row; /* a live version's payload, kept for the unique indexes (freed when it ends) */
    uint32_t row_len;
    bool held;    /* a version this model holds (av) */
    bool seen;    /* the lake check met its row */
} ver;

typedef struct table {
    schema s;
    ver **vc;            /* versions in chunks of 2^16 (chunk 0 grows from 64): one only where a vid held lands */
    uint32_t nchunk;
    uint64_t cap0, n, live; /* chunk 0's room, the vids handed out, the live rows */
    uint64_t live_nokey;  /* F2b-2: live versions without a row (a payload an ERASE redacted, read before that ERASE): a
                           * child's parent key missing then is not refuted (its key is unknown) */
    uint64_t floor_n, n_at_lake; /* the vids at the log floor (FLOOR), and at the lake snapshot commit */
    uint32_t nvers_at_lake; /* F1: its schema versions at the lake snapshot commit */
    lt d, d_at_lake;     /* digest now, and at the lake snapshot commit */
    uint64_t horizon, horizon_at_lake; /* AS OF below it refused (COMPACT's PURGE BEFORE, EXPIRE): now, at the lake */
    uint64_t purged_at_lake;           /* COMPACT's alone: versions ended at or before it are tombstones */
    uint64_t retention, retention_at_lake; /* SET_RETENTION (16): now, and at the lake snapshot commit */
    uint64_t created_at, dropped_at, dropped_at_lake; /* CREATE (1) and DROP_TABLE (19, 0: live): now; the drop at the lake */
    aidx idx[MAX_INDEXES], idx_at_lake[MAX_INDEXES]; /* sorted by name, now and at the lake snapshot */
    char kname0[64];     /* format 2: version 1's key name (op 40); "" the default */
    aidx pkx;            /* F4: the primary key as a unique map over the live rows' keys (never in the manifest's list) */
    uint32_t nidx, nidx_at_lake;
    struct aver *vers;   /* F1: its schema versions by since, nvers of them (the last's schema is s) */
    uint32_t nvers;
    val missing[MAX_COLS]; /* F1: by position: what a row of an older version reads for a column added after it */
    uint8_t *missing_text[MAX_COLS];
    bool has_wdef[MAX_COLS]; /* F1 stage 4: by position: whether the column has a write default (DROP DEFAULT's rule) */
    uint8_t ckind[MAX_COLS];   /* F2a: by position: its CREATE's DEFAULT's kind (op 23: 1 a value, 2-5 a clock), or 0 */
    uint8_t *cdef[MAX_COLS];   /* kind 1's value (its row encoding, the table's own) */
    uint32_t cdef_len[MAX_COLS];
    uint8_t wkind[MAX_COLS];   /* F2a-2: by position: a write default of a sequence (6-8), and which (DROP SEQUENCE's rule) */
    uint32_t wseqid[MAX_COLS];
    uint32_t cseq[MAX_COLS];   /* F2a-2: the CREATE's DEFAULT's sequence (kinds 6-8) */
    achk *ck0;                 /* F2b-1: version 1's CHECKs (op 28, a manifest's), by name */
    uint16_t nck0, nlck;
    achk lck[MAX_CHECKS];      /* the live ones by name: each text version 1's or an ADD CHECK version's (not owned) */
    struct ab_check *cc[MAX_CHECKS]; /* the live ones bound against the schema now (NULL: not yet, or since an ALTER) */
    struct ab_check *gc[MAX_COLS]; /* F2c: by column of the schema now: a generated one's expression bound (NULL: not yet,
                                      or since an ALTER); its text is cdef[its position], ckind 9 */
    afk *fk0;                  /* F2b-2: version 1's FOREIGN KEYs (op 29, a manifest's), by name */
    uint16_t nfk0, nlfk;
    afk lfk[MAX_FKS];          /* the live ones by name: version 1's and each ADD FK version's, less the dropped */
    struct ukmap *fkc[MAX_FKS]; /* by live FK: the live rows' keys, each slot's vid a count (NULL: stale, made again) */
} table;

typedef struct aver { /* F1: rows begun at or after since are encoded under s (its raw bytes its own) */
    uint64_t since;
    schema s;
    uint16_t pos[MAX_COLS]; /* F1 stage 4: s's column c is at position pos[c], the column's identity for its life */
    int at[MAX_COLS];       /* position p is s's column at[p], or -1 (not live at this version) */
    int npos;               /* the positions used up to it (an ADD takes position npos) */
    uint8_t akind;          /* the ALTER that made it (0: the CREATE), the position it named, a SET DEFAULT's value
                               (its row encoding, the version's own) */
    uint16_t apos;
    uint8_t *def;
    uint32_t def_len;
    uint8_t aclock;         /* F2a: kind 10's clock kind, or an ADD's (its write default a clock), else 0 */
    char cname[64];         /* F2b-1: ADD and DROP CHECK's name, ADD CHECK's text (the version's own) */
    afk afk;                /* F2b-2: ADD FK's definition (DROP FK's name in cname) */
    char *ctext;
    uint32_t clen;
    uint8_t hash[32];       /* SHA-256("IMDBSVR1", raw, each column's position as a u16): a segment names it */
} aver;

#define VCHUNK_BITS 16
#define VCHUNK ((uint64_t)1 << VCHUNK_BITS)

/* version vid as the model holds it, NULL if it holds none there */
static ver *av(const table *t, uint64_t vid)
{
    uint64_t k = vid >> VCHUNK_BITS;
    if (vid >= t->n || k >= t->nchunk || !t->vc[k] || (!k && vid >= t->cap0)) return NULL;
    ver *v = &t->vc[k][vid & (VCHUNK - 1)];
    return v->held ? v : NULL;
}

/* the entry for vid, zeroed and held, its chunk allocated; the count moves past it */
static ver *av_need(table *t, uint64_t vid)
{
    uint64_t k = vid >> VCHUNK_BITS;
    if (k >= t->nchunk) {
        uint64_t nc = t->nchunk ? (uint64_t)t->nchunk * 2 : 4;
        if (nc <= k) nc = k + 1;
        t->vc = xrealloc(t->vc, nc, sizeof *t->vc);
        memset(t->vc + t->nchunk, 0, (nc - t->nchunk) * sizeof *t->vc);
        t->nchunk = (uint32_t)nc;
    }
    if (!k && vid >= t->cap0) {
        uint64_t to = t->cap0 ? t->cap0 : 64;
        while (to <= vid) to *= 2;
        if (to > VCHUNK) to = VCHUNK;
        t->vc[0] = xrealloc(t->vc[0], to, sizeof **t->vc);
        memset(t->vc[0] + t->cap0, 0, (to - t->cap0) * sizeof **t->vc);
        t->cap0 = to;
    } else if (k && !t->vc[k]) {
        t->vc[k] = xcalloc(VCHUNK, sizeof **t->vc);
    }
    ver *v = &t->vc[k][vid & (VCHUNK - 1)];
    memset(v, 0, sizeof *v);
    v->end = LIVE;
    v->held = true;
    if (vid >= t->n) t->n = vid + 1;
    return v;
}

/* the next vid at or after vid that a chunk of the model covers */
static uint64_t av_skip(const table *t, uint64_t vid)
{
    while (vid < t->n && ((vid >> VCHUNK_BITS) >= t->nchunk || !t->vc[vid >> VCHUNK_BITS])) vid = (vid | (VCHUNK - 1)) + 1;
    return vid;
}

/* P2 S7: a view the log made: its name, commits and definition's hash, the dependencies its drop rules read */
typedef struct aview {
    char name[64];
    uint64_t created_at, dropped_at, dropped_at_lake; /* the drop: now, and at the lake snapshot's commit */
    uint8_t hash[32];
    uint16_t ndeps;
    uint8_t *dep_kind;
    uint32_t *dep_id;
    uint16_t ncols; /* P2 S7b: its logged columns, what a view reading it reads */
    ab_col *cols;
    char *text;     /* F1: a live one's query text, NUL ended: an ADD COLUMN's rule reads it */
    uint32_t text_len;
} aview;

typedef struct state {
    meta m;
    table *t;
    uint32_t nt;
    struct fkev *fkev;       /* F2b-2: this commit's child versions written and parent keys ended */
    uint32_t nfkev, capfkev;
    const struct op *fk_erase_op; /* F2b-2: this commit's ERASE: the deletes it names end no parent key (erasure runs no action) */
    lt glob;
    uint64_t seq, payload_rows, sigs, last_erase;
    uint8_t head[32];
    uint64_t lake_seq;       /* from LAKE_HEAD, 0 if none */
    uint8_t lake_manifest[32];
    bool lake_recorded;      /* the commit at lake_seq records lake_manifest */
    uint8_t lake_digest[32]; /* recorded state digest at lake_seq */
    uint8_t lake_prev[32];
    uint8_t last_manifest[32];     /* the manifest recorded by the latest publishing commit so far */
    uint8_t lake_prev_manifest[32]; /* what the snapshot's prev_manifest must be */
    uint64_t lake_prev_time;  /* F5c: the time of the commit before the lake's (its tables' changed_us where they changed) */
    bool lake_prev_time_known; /* that commit read (or FLOOR's) */
    bool dur_present, dur_synced, dur_strict; /* DURABLE: the writer's durable watermark */
    keys K;                  /* the writer keys so far */
    int anc_n;               /* --anchor: its intact records (checked once the log's keys are known) */
    uint8_t anc_rec[2][144];
    bool anc_seen[2];        /* replay met the commit a record names: its hash and the epoch that signed it */
    uint8_t anc_hash_at[2][32];
    uint32_t anc_epoch_at[2];
    uint64_t dur_seq;
    uint8_t dur_head[32];
    uint8_t (*pin)[32];      /* the generations pins/ names (a reader holds or held each), sorted */
    uint64_t *pin_at;        /* the commit that published each, 0 if none */
    size_t npin, cappin;
    uint64_t *start_seq, *start_time; /* each log segment's first commit and its time: what an EXPIRE may name */
    size_t nstart, capstart;
    uint64_t time;           /* the commit being applied */
    uint64_t erase_below_floor; /* ERASE entries naming versions the floor's RETIRE dropped (counted, not checked) */
    uint64_t floor, floor_time; /* FLOOR's F (the log begins at F + 1; 0: at the genesis) and its commit's time */
    uint64_t *pub_seq;       /* every publish of the retained log, and its manifest: the keepers objects/ may keep */
    uint8_t (*pub_hash)[32];
    size_t npub, cappub;
    uint64_t boundary, boundary_at_lake; /* RETIRE (18): versions ended at or before it are gone; now, at the lake */
    uint8_t format_at_lake; /* format 2: the log's format at the lake's commit (its manifest 21 or 22) */
    aview *v;                /* P2 S7: the views the log made, by id; nv_at_lake of them at the lake snapshot */
    uint32_t nv, nv_at_lake;
    aseq *sq;                /* F2a-2: the sequences the log made, by id; sq_lake their states at the lake snapshot */
    uint32_t nsq, capsq;
    aseq *sq_lake;
    uint32_t nsq_lake;
    struct aenum *en;        /* F3g: the ENUM types the log made, by id (en[id - 1]); en_lake at the lake snapshot */
    uint32_t nen, capen;
    struct aenum *en_lake;
    uint32_t nen_lake;
    aroles ro;               /* L: the roles and grants the log made; s5_lake and s6_lake their manifest sections at the
                              * lake snapshot, as this auditor encodes them */
    uint8_t *s5_lake, *s6_lake, *o_lake; /* o_lake: the roles object then, as this auditor makes it */
    size_t n5_lake, n6_lake, no_lake;
    char note[200];
    uint8_t format; /* format 2: the format the log has reached (0 or 1 until a FORMAT_STEP) */
} state;

static int cmp32(const void *a, const void *b) { return memcmp(a, b, 32); }

/* pins/ (the engine's lake.h): the generations readers pin, each a 64-hex-digit name + .pin; their
 * files count as kept if the log published them at or after its last ERASE (check_objects). */
static int load_pins(int dirfd, state *S)
{
    int pfd = openat(dirfd, "pins", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (pfd < 0) return errno == ENOENT ? 0 : fail("pins/: %s", errno == ELOOP ? "refusing to follow a symbolic link" : strerror(errno));
    DIR *d = fdopendir(pfd);
    if (!d) {
        close(pfd);
        return fail("pins/: cannot list the directory");
    }
    int rc = 0;
    struct dirent *de;
    while (!rc && (de = readdir(d))) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        uint8_t h[32];
        if (strlen(de->d_name) != 68 || strcmp(de->d_name + 64, ".pin") != 0 || !unhex(de->d_name, 64, h, 32)) {
            rc = fail("unexpected file in pins/: %s", de->d_name);
            break;
        }
        if (S->npin == 4096) {
            rc = fail("pins/: more than 4096 pins");
            break;
        }
        if (S->npin == S->cappin) { /* grown as pins/ is read: proportional to it */
            S->cappin = S->cappin ? 2 * S->cappin : 8;
            S->pin = xrealloc(S->pin, S->cappin, sizeof *S->pin);
            S->pin_at = xrealloc(S->pin_at, S->cappin, sizeof *S->pin_at);
        }
        S->pin_at[S->npin] = 0;
        memcpy(S->pin[S->npin++], h, 32);
    }
    closedir(d);
    if (!rc && S->npin) qsort(S->pin, S->npin, sizeof *S->pin, cmp32);
    return rc;
}

/* ---- unique indexes: the live rows' keys, per index (the auditor's own map) --------------------
 * Keys hash by SHA-256 (a hostile log cannot flood the probes), open addressing, deletion by
 * backward shift. A key is each column in 8 bytes, a TEXT as a u32 length and its bytes; a NULL
 * in any column exempts the row. */
typedef struct ukslot {
    uint8_t *k;
    size_t n;
    uint64_t h; /* 0: empty */
    uint64_t vid;
} ukslot;

typedef struct ukmap {
    ukslot *s;
    size_t cap, count;
} ukmap;

static uint64_t uk_hash(const uint8_t *k, size_t n)
{
    uint8_t d[32];
    a_sha256(k, n, d);
    return le64(d) | 1;
}

static ukslot *uk_find(const ukmap *m, const uint8_t *k, size_t n, uint64_t h)
{
    if (!m->cap) return NULL;
    for (size_t i = h & (m->cap - 1); m->s[i].h; i = (i + 1) & (m->cap - 1))
        if (m->s[i].h == h && m->s[i].n == n && (!n || memcmp(m->s[i].k, k, n) == 0)) return &m->s[i];
    return NULL;
}

/* takes k over */
static void uk_put(ukmap *m, uint8_t *k, size_t n, uint64_t h, uint64_t vid)
{
    if ((m->count + 1) * 4 > m->cap * 3) {
        size_t nc = m->cap ? 2 * m->cap : 64;
        ukslot *ns = xcalloc(nc, sizeof *ns);
        for (size_t i = 0; i < m->cap; i++)
            if (m->s[i].h) {
                size_t j = m->s[i].h & (nc - 1);
                while (ns[j].h) j = (j + 1) & (nc - 1);
                ns[j] = m->s[i];
            }
        free(m->s);
        m->s = ns;
        m->cap = nc;
    }
    size_t j = h & (m->cap - 1);
    while (m->s[j].h) j = (j + 1) & (m->cap - 1);
    m->s[j] = (ukslot){k, n, h, vid};
    m->count++;
}

static void uk_del(ukmap *m, ukslot *s)
{
    size_t mask = m->cap - 1, i = (size_t)(s - m->s);
    free(s->k);
    memset(s, 0, sizeof *s);
    m->count--;
    for (size_t j = (i + 1) & mask; m->s[j].h; j = (j + 1) & mask) {
        size_t home = m->s[j].h & mask;
        bool between = i <= j ? (i < home && home <= j) : (i < home || home <= j);
        if (between) continue;
        m->s[i] = m->s[j];
        memset(&m->s[j], 0, sizeof m->s[j]);
        i = j;
    }
}

static void uk_free(ukmap *m)
{
    for (size_t i = 0; m && i < m->cap; i++) free(m->s[i].k);
    if (m) free(m->s);
    free(m);
}

/* a decoded row's key in index x, false when a column is NULL */
static bool uk_key(const schema *s, const val *vals, const aidx *x, uint8_t **out, size_t *len)
{
    uint8_t *b = NULL;
    size_t n = 0;
    for (int c = 0; c < x->ncols; c++) {
        const val *v = &vals[x->cols[c]];
        if (v->null) {
            free(b);
            return false;
        }
        bool text = bytes_t(s->c[x->cols[c]].type); /* F3d: a UUID's and a BYTEA's bytes as TEXT's */
        bool dec = s->c[x->cols[c]].type == T_DECIMAL; /* F3e: every DECIMAL by its 128 bits, either form */
        size_t add = text ? 4 + (size_t)v->len : dec ? 16 : 8;
        b = xrealloc(b, n + add, 1);
        unsigned __int128 w = text ? v->len : dec ? (unsigned __int128)dval(v) : (unsigned __int128)(uint64_t)v->i;
        for (int k = 0; k < (text ? 4 : dec ? 16 : 8); k++) b[n + k] = (uint8_t)(w >> (8 * k));
        if (text && v->len) memcpy(b + n + 4, v->s, v->len);
        n += add;
    }
    *out = b;
    *len = n;
    return true;
}

/* F4: a table's primary key as a unique index over its key columns, its map from the live rows */
static aidx pk_index(const schema *s)
{
    aidx x;
    memset(&x, 0, sizeof x);
    snprintf(x.name, sizeof x.name, "%s", "the primary key");
    x.flags = 1;
    x.ncols = (uint8_t)s->npk;
    for (int k = 0; k < s->npk; k++) x.cols[k] = s->key[k];
    x.uk = s->npk ? xcalloc(1, sizeof *x.uk) : NULL; /* format 2: a keyless table has no key, so no map */
    return x;
}

/* version vid's row into unique index x: a live row holding its key already is a violation */
static int uk_add(const table *t, aidx *x, const val *vals, uint64_t vid, uint64_t seq)
{
    uint8_t *k;
    size_t n;
    if (!x->uk || !uk_key(&t->s, vals, x, &k, &n)) return 0; /* format 2: a keyless table's key, none */
    uint64_t h = uk_hash(k, n);
    if (uk_find(x->uk, k, n, h)) {
        free(k);
        if (x == &t->pkx) return fail("commit %llu: two live rows of table %s share its primary key", (unsigned long long)seq, t->s.name);
        return fail("commit %llu: two live rows of table %s share a key of unique index %s", (unsigned long long)seq,
                    t->s.name, x->name);
    }
    uk_put(x->uk, k, n, h, vid);
    return 0;
}


/* ---- F1: schema versions (design.md §5, Schema versions; the auditor's own) ------------------------------------- */

/* a schema's encoding by the format (u32 id | u8 length, name | u16 ncols | each column's u8 length, name, type,
 * precision, scale, flags | u8 npk | npk u16 columns), written here rather than taken from the log once an ALTER made
 * the schema: a segment names its version by this encoding's SHA-256 */
static void schema_reencode(schema *s)
{
    size_t n = 4 + 1 + strlen(s->name) + 2 + 1 + 2u * (size_t)s->npk;
    for (int c = 0; c < s->ncols; c++) n += 1 + strlen(s->c[c].name) + 4;
    uint8_t *b = xcalloc(n, 1);
    size_t o = 0;
    put32(b, s->id);
    o = 4;
    size_t nl = strlen(s->name);
    b[o++] = (uint8_t)nl;
    memcpy(b + o, s->name, nl);
    o += nl;
    b[o++] = (uint8_t)s->ncols;
    b[o++] = (uint8_t)(s->ncols >> 8);
    for (int c = 0; c < s->ncols; c++) {
        size_t cl = strlen(s->c[c].name);
        b[o++] = (uint8_t)cl;
        memcpy(b + o, s->c[c].name, cl);
        o += cl;
        b[o++] = s->c[c].type;
        b[o++] = (s->c[c].type == T_TEXT || s->c[c].type == T_CHAR) ? (uint8_t)(s->c[c].vlen & 0xff) /* F3c: as the engine writes it; F3g: an ENUM's id */
                 : s->c[c].type == T_ENUM ? (uint8_t)(s->c[c].eid & 0xff) : s->c[c].prec;
        b[o++] = (s->c[c].type == T_TEXT || s->c[c].type == T_CHAR) ? (uint8_t)(s->c[c].vlen >> 8) : s->c[c].type == T_ENUM ? (uint8_t)(s->c[c].eid >> 8) : s->c[c].scale;
        b[o++] = s->c[c].flags;
    }
    b[o++] = (uint8_t)s->npk;
    for (int k = 0; k < s->npk; k++) {
        b[o++] = (uint8_t)s->key[k];
        b[o++] = (uint8_t)(s->key[k] >> 8);
    }
    s->raw = b;
    s->rawlen = o;
}

/* the version rows begun at commit at are encoded under */
static const aver *aver_at(const table *t, uint64_t at)
{
    uint32_t lo = 0, hi = t->nvers;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (t->vers[mid].since <= at) lo = mid + 1;
        else hi = mid;
    }
    return lo ? &t->vers[lo - 1] : &t->vers[0];
}

/* F1 stage 4: a version's identity, by design.md §5 (Schema versions): SHA-256 over "IMDBSVR1", its schema's
 * encoding and each column's position as a u16, so a segment's header names one layout (a DROP COLUMN then an ADD of
 * the same column would give the old encoding alone at another position) */
static void aver_hash(aver *v)
{
    size_t n = 8 + v->s.rawlen + 2u * (size_t)v->s.ncols;
    uint8_t *b = xcalloc(n, 1);
    memcpy(b, "IMDBSVR1", 8);
    memcpy(b + 8, v->s.raw, v->s.rawlen);
    for (int c = 0; c < v->s.ncols; c++) {
        b[8 + v->s.rawlen + 2u * (size_t)c] = (uint8_t)v->pos[c];
        b[9 + v->s.rawlen + 2u * (size_t)c] = (uint8_t)(v->pos[c] >> 8);
    }
    a_sha256(b, n, v->hash);
    free(b);
}

/* version 1 of a table, its schema s (raw: the caller's own copy): each column at its own position */
static void aver_first(aver *v, const schema *s)
{
    memset(v, 0, sizeof *v);
    v->s = *s;
    for (int p = 0; p < MAX_COLS; p++) v->at[p] = -1;
    for (int c = 0; c < s->ncols; c++) v->pos[c] = (uint16_t)c, v->at[c] = c;
    v->npos = s->ncols;
    aver_hash(v);
}

/* a held row's values under the current version: decoded by its own, each column by position, one added after it
 * reading the value its ADD gave (or NULL); a column dropped since is not the current version's */
static int decode_held(const table *t, const ver *v, val *vals)
{
    const aver *cv = &t->vers[t->nvers - 1], *rv = t->nvers > 1 ? aver_at(t, v->begin) : NULL;
    if (!rv || rv == cv) return decode_row(&t->s, v->row, v->row_len, vals);
    val own[MAX_COLS];
    if (decode_row(&rv->s, v->row, v->row_len, own)) return -1;
    for (int c = 0; c < cv->s.ncols; c++) {
        int k = rv->at[cv->pos[c]];
        vals[c] = k >= 0 ? own[k] : t->missing[cv->pos[c]];
    }
    return 0;
}

/* the version an ALTER makes from cur, by the rules a schema and its positions decide (a position live, room for a
 * column, a name not taken, a key or SUBJECT column never dropped nor made NULL, a DEFAULT of the column's type, a
 * widening), and with has_wdef the history's (DROP DEFAULT drops one); the log's apply adds the catalog's (views,
 * indexes, the live rows) before it, and a manifest's history is this alone, ending at the manifest's schema */
static int alter_next(const aver *cur, const op *o, aver *nv, uint64_t seq, const bool *has_wdef)
{
    *nv = *cur;
    nv->s.raw = NULL;
    nv->def = NULL;
    nv->def_len = 0;
    nv->ctext = NULL; /* F2b-1: the ALTER's own */
    nv->clen = 0;
    nv->cname[0] = 0;
    memset(&nv->afk, 0, sizeof nv->afk); /* F2b-2: likewise */
    nv->akind = o->akind;
    nv->apos = o->akind == 1 ? (uint16_t)cur->npos : o->apos;
    nv->aclock = o->akind == 1 || o->akind == 10 ? o->aclock : 0; /* F2a */
    schema *ns = &nv->s;
    const schema *cs = &cur->s;
    unsigned long long sq = (unsigned long long)seq;
    int c = -1;
    if (o->akind != 1 && o->akind != 3 && o->akind != 11 && o->akind != 12 && o->akind != 13 && o->akind != 14 && o->akind != 15 &&
        o->akind != 16) { /* F2b-1, F2b-2: a constraint names no position */
        if (o->apos >= cur->npos || cur->at[o->apos] < 0) return fail("commit %llu: ALTER TABLE of no column", sq);
        c = cur->at[o->apos];
    }
    col *cc = c >= 0 ? &ns->c[c] : NULL;
    if (o->akind == 1 || o->akind == 2) {
        const char *nm = o->akind == 1 ? o->acol.name : o->aname;
        if (o->akind == 1 && cur->npos >= MAX_COLS) return fail("commit %llu: past %u column positions", sq, MAX_COLS);
        for (int k = 0; k < cs->ncols; k++)
            if (!strcmp(cs->c[k].name, nm)) return fail("commit %llu: a column name table %s has", sq, cs->name);
    }
    switch (o->akind) {
    case 1:
        ns->c[ns->ncols] = o->acol;
        nv->pos[ns->ncols] = (uint16_t)cur->npos;
        nv->at[cur->npos] = ns->ncols;
        ns->ncols++;
        nv->npos++;
        break;
    case 2:
        memset(cc->name, 0, sizeof cc->name);
        memcpy(cc->name, o->aname, strlen(o->aname));
        break;
    case 3:
        memset(ns->name, 0, sizeof ns->name);
        memcpy(ns->name, o->aname, strlen(o->aname));
        break;
    case 4: /* DROP COLUMN: the columns after it close up, each keeping its position */
        if (cc->flags & (F_PK | F_SUBJECT)) return fail("commit %llu: DROP COLUMN of a key or SUBJECT column", sq);
        for (int k = c; k + 1 < ns->ncols; k++) {
            ns->c[k] = ns->c[k + 1];
            nv->pos[k] = nv->pos[k + 1];
            nv->at[nv->pos[k]] = k;
        }
        ns->ncols--;
        memset(&ns->c[ns->ncols], 0, sizeof ns->c[0]);
        nv->pos[ns->ncols] = 0;
        nv->at[o->apos] = -1;
        for (int k = 0; k < ns->npk; k++)
            if (ns->key[k] > c) ns->key[k]--;
        if (ns->subject > c) ns->subject--;
        break;
    case 5: /* SET NOT NULL */
    case 6: /* DROP NOT NULL */
        if ((cc->flags & (F_PK | F_SUBJECT)) || (o->akind == 5) != ((cc->flags & F_NULLABLE) != 0))
            return fail("commit %llu: a NULL rule a column of table %s cannot take", sq, cs->name);
        cc->flags = (uint8_t)(o->akind == 5 ? cc->flags & ~F_NULLABLE : cc->flags | F_NULLABLE);
        break;
    case 7: /* SET DEFAULT: of the column's type (alter_body decoded its value as one) */
        if (o->acol.type != cc->type || o->acol.prec != cc->prec || o->acol.scale != cc->scale || o->acol.vlen != cc->vlen || /* F3c */
            o->acol.eid != cc->eid) /* F3g */
            return fail("commit %llu: SET DEFAULT of another type than its column's", sq);
        nv->def = xcalloc(o->def_len ? o->def_len : 1, 1);
        memcpy(nv->def, o->def, o->def_len);
        nv->def_len = o->def_len;
        break;
    case 11: /* F2b-1: ADD CHECK: catalog state (its rules apply_op's, on the table's live CHECKs and rows) */
        snprintf(nv->cname, sizeof nv->cname, "%s", o->ck->name);
        nv->ctext = xcalloc(o->ck->len + 1, 1);
        memcpy(nv->ctext, o->ck->text, o->ck->len);
        nv->clen = o->ck->len;
        break;
    case 12: /* F2b-1: DROP CHECK */
        snprintf(nv->cname, sizeof nv->cname, "%s", o->aname);
        break;
    case 13: /* F2b-2: ADD FK: catalog state (its rules apply_op's, on the catalog and the rows) */
        nv->afk = *o->fk;
        break;
    case 15: /* format 2: ADD PRIMARY KEY: a keyless table's, its columns NOT NULL in the version (the rows' rules apply_op's) */
        if (cs->npk) return fail("commit %llu: ADD PRIMARY KEY of table %s, which has one", sq, cs->name);
        for (uint8_t k = 0; k < o->akn; k++) {
            if (o->akp[k] >= cur->npos || cur->at[o->akp[k]] < 0) return fail("commit %llu: ADD PRIMARY KEY of a column not live", sq);
            int kc = cur->at[o->akp[k]];
            if (cs->c[kc].type == T_FLOAT64 || cs->c[kc].type == T_INTERVAL) return fail("commit %llu: a PRIMARY KEY of a %s column", sq, cs->c[kc].type == T_FLOAT64 ? "FLOAT64" : "INTERVAL");
            ns->c[kc].flags = (uint8_t)((ns->c[kc].flags | F_PK) & ~F_NULLABLE);
            ns->key[k] = (uint16_t)kc;
        }
        ns->npk = o->akn;
        snprintf(nv->cname, sizeof nv->cname, "%s", o->aname);
        break;
    case 16: /* format 2: DROP PRIMARY KEY: keyless after, its columns NOT NULL still */
        if (!cs->npk) return fail("commit %llu: DROP PRIMARY KEY of table %s, which has none", sq, cs->name);
        for (int k = 0; k < ns->npk; k++) ns->c[ns->key[k]].flags &= (uint8_t)~F_PK;
        memset(ns->key, 0, sizeof ns->key);
        ns->npk = 0;
        break;
    case 14: /* F2b-2: DROP FK */
        snprintf(nv->cname, sizeof nv->cname, "%s", o->aname);
        break;
    case 10: /* F2a: SET DEFAULT of a clock its column's type takes */
        if (!defk_fits(o->aclock, cc->type)) return fail("commit %llu: a clock DEFAULT its column's type does not take", sq);
        break;
    case 8: /* DROP DEFAULT */
        if (has_wdef && !has_wdef[o->apos]) return fail("commit %llu: DROP DEFAULT of a column without one", sq);
        break;
    case 9: { /* SET TYPE, a widening: a wider DECIMAL of its scale, a wider integer (F3a), every stored value valid */
        unsigned rf = cc->prec == 16 ? 1 : cc->prec == 32 ? 2 : 3, rt = o->acol.prec == 16 ? 1 : o->acol.prec == 32 ? 2 : 3;
        bool wide = cc->type == T_TEXT && o->acol.type == T_TEXT ? cc->vlen && (!o->acol.vlen || o->acol.vlen > cc->vlen) /* F3c */
                    : cc->type == T_INT64 && o->acol.type == T_INT64 ? rt > rf
                    : cc->type == T_DECIMAL && o->acol.type == T_DECIMAL && o->acol.scale == cc->scale &&
                          o->acol.prec > cc->prec && o->acol.prec <= 38 && (o->acol.prec > 18) == (cc->prec > 18); /* F3e: within one form */
        if (!wide) return fail("commit %llu: SET TYPE that is not a widening", sq);
        cc->prec = o->acol.prec;
        cc->vlen = o->acol.vlen;
        break;
    }
    default:
        return fail("commit %llu: ALTER TABLE of an unknown kind", sq);
    }
    schema_reencode(ns);
    aver_hash(nv);
    return 0;
}

/* the column state an ALTER leaves (missing and has_wdef by position): an ADD's missing value, its DEFAULT (the
 * write default too), a SET or DROP DEFAULT's write default */
static int alter_state(const op *o, int npos_before, val *missing, uint8_t **missing_text, bool *has_wdef);

/* what the rows of older versions read for an ADD's column: its DEFAULT (its row bytes copied into *text), or NULL */
static int alter_missing(const op *o, val *m, uint8_t **text)
{
    memset(m, 0, sizeof *m);
    m->null = !o->has_def;
    if (!o->has_def) return 0;
    schema one;
    memset(&one, 0, sizeof one);
    one.ncols = 1;
    one.c[0] = o->acol;
    one.c[0].flags = 0;
    free(*text);
    *text = xcalloc(o->def_len, 1);
    memcpy(*text, o->def, o->def_len);
    return decode_row(&one, *text, o->def_len, m) ? -1 : 0;
}

static int alter_state(const op *o, int npos_before, val *missing, uint8_t **missing_text, bool *has_wdef)
{
    if (o->akind == 1) {
        has_wdef[npos_before] = o->has_def;
        return alter_missing(o, &missing[npos_before], &missing_text[npos_before]);
    }
    if (o->akind == 7 || o->akind == 10) has_wdef[o->apos] = true; /* F2a: a clock too */
    if (o->akind == 8) has_wdef[o->apos] = false;
    return 0;
}

/* two values the same in every bit a decoder distinguishes, as a column of type ty */
static bool val_same(const val *a, const val *b, uint8_t ty)
{
    if (a->null || b->null) return a->null == b->null;
    if (bytes_t(ty)) return a->len == b->len && (!a->len || memcmp(a->s, b->s, a->len) == 0);
    return a->i == b->i && a->hi == b->hi && a->wide == b->wide; /* F3e: a wide DECIMAL's halves and form */
}

/* version vid ends: its key leaves the unique indexes */
static void fkc_row(table *t, const val *vals, int delta);
static void uk_end(table *t, uint64_t vid)
{
    ver *v = av(t, vid);
    if (!v || !v->row) return;
    val vals[MAX_COLS];
    if (!decode_held(t, v, vals)) {
        fkc_row(t, vals, -1); /* F2b-2: its FK keys uncounted */
        for (uint32_t x = 0; x <= t->nidx; x++) { /* the unique indexes, then (x == nidx) the primary key */
            uint8_t *k;
            size_t n;
            aidx *ix = x < t->nidx ? &t->idx[x] : &t->pkx;
            if (!ix->uk || !uk_key(&t->s, vals, ix, &k, &n)) continue;
            ukslot *sl = uk_find(ix->uk, k, n, uk_hash(k, n));
            if (sl && sl->vid == vid) uk_del(ix->uk, sl);
            free(k);
        }
    }
    free(v->row);
    v->row = NULL;
}

/* P2 S7: a live table or view holds the name */
static bool name_live(const state *S, const char *name)
{
    for (uint32_t i = 0; i < S->nt; i++)
        if (!S->t[i].dropped_at && strcmp(S->t[i].s.name, name) == 0) return true;
    for (uint32_t i = 0; i < S->nv; i++)
        if (!S->v[i].dropped_at && strcmp(S->v[i].name, name) == 0) return true;
    for (uint32_t i = 0; i < S->nsq; i++) /* F2a-2: one name space */
        if (!S->sq[i].dropped_at && strcmp(S->sq[i].name, name) == 0) return true;
    for (uint32_t i = 0; i < S->nen; i++) /* F3g: and the types' */
        if (!S->en[i].dropped_at && strcmp(S->en[i].name, name) == 0) return true;
    return false;
}

static bool enum_live(const state *S, uint32_t id) { return id >= 1 && id <= S->nen && !S->en[id - 1].dropped_at; }

/* P2 S7: a live view names the table (kind 1) or view (kind 2) */
static const aview *view_naming(const state *S, uint8_t kind, uint32_t id)
{
    for (uint32_t i = 0; i < S->nv; i++)
        for (uint16_t k = 0; !S->v[i].dropped_at && k < S->v[i].ndeps; k++)
            if (S->v[i].dep_kind[k] == kind && S->v[i].dep_id[k] == id) return &S->v[i];
    return NULL;
}

/* F1: *named the first live view reading table (directly or through views) whose text holds name as an identifier
 * (abind.c's ab_names: a name its text never holds cannot bind, and views refuse *), NULL when none; -1 when a view's
 * text does not lex */
static int view_holding(const state *S, uint32_t tid, const char *name, const aview **named, uint64_t seq)
{
    *named = NULL;
    bool *rdv = xcalloc(S->nv ? S->nv : 1, sizeof *rdv);
    for (bool more = true; more;) {
        more = false;
        for (uint32_t i = 0; i < S->nv; i++)
            for (uint16_t k = 0; !rdv[i] && !S->v[i].dropped_at && k < S->v[i].ndeps; k++)
                if ((S->v[i].dep_kind[k] == 1 && S->v[i].dep_id[k] == tid) ||
                    (S->v[i].dep_kind[k] == 2 && S->v[i].dep_id[k] < S->nv && rdv[S->v[i].dep_id[k]]))
                    rdv[i] = more = true;
    }
    char berr[160];
    int rc = 0;
    for (uint32_t i = 0; i < S->nv && !*named && !rc; i++) {
        if (!rdv[i] || !S->v[i].text) continue;
        int h = ab_names(S->v[i].text, S->v[i].text_len, name, berr, sizeof berr);
        if (h < 0) rc = fail("commit %llu: view %s's text does not lex (%s)", (unsigned long long)seq, S->v[i].name, berr);
        else if (h) *named = &S->v[i];
    }
    free(rdv);
    return rc;
}

/* P2 S7: the next view of the model (op 20, or F's manifest past a cut: dropped then a tombstone, d NULL) */
static void view_push(state *S, const char *name, uint64_t created, uint64_t dropped, const aviewdef *d)
{
    S->v = xrealloc(S->v, S->nv + 1, sizeof *S->v);
    aview *w = &S->v[S->nv++];
    memset(w, 0, sizeof *w);
    snprintf(w->name, sizeof w->name, "%s", name);
    w->created_at = created;
    w->dropped_at = w->dropped_at_lake = dropped;
    if (!d) return;
    memcpy(w->hash, d->hash, 32);
    w->ndeps = d->ndeps;
    w->dep_kind = xcalloc(d->ndeps ? d->ndeps : 1, 1);
    w->dep_id = xcalloc(d->ndeps ? d->ndeps : 1, sizeof *w->dep_id);
    memcpy(w->dep_kind, d->dep_kind, d->ndeps);
    memcpy(w->dep_id, d->dep_id, d->ndeps * sizeof *w->dep_id);
    w->ncols = d->ncols; /* P2 S7b */
    w->cols = xcalloc(d->ncols, sizeof *w->cols);
    memcpy(w->cols, d->cols, d->ncols * sizeof *w->cols);
    w->text = xcalloc(d->text_len + 1u, 1);
    memcpy(w->text, d->text, d->text_len);
    w->text_len = d->text_len;
}

/* P2 S7b: the catalog as the model holds it now (the commit being applied's, or F's past a cut), for the binder: a live
 * table's columns, or a live view's logged ones */
typedef struct catx {
    const state *S;
    ab_col cols[MAX_COLS];
} catx;

static bool cat_lookup(void *arg, const char *name, ab_rel *out)
{
    catx *c = arg;
    const state *S = c->S;
    for (uint32_t i = 0; i < S->nt; i++) {
        const schema *s = &S->t[i].s;
        if (S->t[i].dropped_at || strcmp(s->name, name) != 0) continue;
        for (int k = 0; k < s->ncols && k < MAX_COLS; k++) {
            snprintf(c->cols[k].name, sizeof c->cols[k].name, "%s", s->c[k].name);
            c->cols[k].type = s->c[k].type;
            c->cols[k].scale = s->c[k].type == T_DECIMAL ? s->c[k].scale : 0;
            c->cols[k].eid = s->c[k].type == T_CHAR ? s->c[k].vlen : s->c[k].eid; /* F3g; format 2: a CHAR's n */
        }
        *out = (ab_rel){1, i, (uint16_t)s->ncols, c->cols};
        return true;
    }
    for (uint32_t i = 0; i < S->nv; i++) {
        const aview *v = &S->v[i];
        if (v->dropped_at || strcmp(v->name, name) != 0) continue;
        *out = (ab_rel){2, i, v->ncols, v->cols};
        return true;
    }
    for (uint32_t i = 0; i < S->nen; i++) /* F3g: a live ENUM type, what a CAST names */
        if (!S->en[i].dropped_at && strcmp(S->en[i].name, name) == 0) {
            *out = (ab_rel){3, S->en[i].id, 0, NULL};
            return true;
        }
    return false;
}

/* P2 S7b: a view's text, bound by the auditor's own binder (abind.c) against the catalog then, yields the columns'
 * types and the dependencies its definition logs (the names are not in the text: a column list renames them) */
static int view_bind_check(const state *S, const aviewdef *d, const char *where)
{
    static const char *const TN[] = {"?", "INT64", "DECIMAL", "TEXT", "BOOL", "TIMESTAMP", "FLOAT64"};
    catx *c = xcalloc(1, sizeof *c);
    ab_result *r = xcalloc(1, sizeof *r);
    char why[256];
    c->S = S;
    int rc = 0;
    if (ab_bind(d->text, d->text_len, cat_lookup, c, r, why, sizeof why))
        rc = fail("%s: view %s: its text does not bind as a view's query against the catalog then: %s", where, d->name, why);
    else if (r->ncols != d->ncols)
        rc = fail("%s: view %s: its text yields %u columns, the log says %u", where, d->name, r->ncols, d->ncols);
    for (uint16_t k = 0; !rc && k < d->ncols; k++)
        if (r->cols[k].type != d->cols[k].type || r->cols[k].scale != d->cols[k].scale || r->cols[k].eid != d->cols[k].eid) /* F3g */
            rc = fail("%s: view %s: its column %u (%s) is %s, scale %u, by its text and %s, scale %u, in the log", where,
                      d->name, k + 1u, d->cols[k].name, TN[r->cols[k].type <= 6 ? r->cols[k].type : 0], r->cols[k].scale,
                      TN[d->cols[k].type <= 6 ? d->cols[k].type : 0], d->cols[k].scale);
    if (!rc && r->ndeps != d->ndeps)
        rc = fail("%s: view %s: its text names %u tables and views, the log says %u", where, d->name, r->ndeps, d->ndeps);
    for (uint16_t k = 0; !rc && k < d->ndeps; k++)
        if (r->dep_kind[k] != d->dep_kind[k] || r->dep_id[k] != d->dep_id[k])
            rc = fail("%s: view %s: its dependency %u is %s %u by its text and %s %u in the log", where, d->name, k + 1u,
                      r->dep_kind[k] == 1 ? "table" : r->dep_kind[k] == 2 ? "view" : "type", r->dep_id[k],
                      d->dep_kind[k] == 1 ? "table" : d->dep_kind[k] == 2 ? "view" : "type",
                      d->dep_id[k]);
    free(c);
    free(r);
    return rc;
}

static int apply_view_op(state *S, const op *o, uint64_t seq)
{
    if (o->code == 21) { /* DROP_VIEW: live, and no live view names it */
        if (o->view >= S->nv || S->v[o->view].dropped_at)
            return fail("commit %llu: DROP of view %u, unknown or dropped already", (unsigned long long)seq, o->view);
        const aview *n = view_naming(S, 2, o->view);
        if (n) return fail("commit %llu: DROP of view %s, which view %s names", (unsigned long long)seq, S->v[o->view].name, n->name);
        S->v[o->view].dropped_at = seq;
        grants_end(&S->ro, 2, o->view); /* L: its grants end with it */
        return 0;
    }
    const aviewdef *d = o->vd; /* CREATE_VIEW: the next id, a free name, every dependency live */
    if (d->id != S->nv) return fail("commit %llu: view id out of sequence", (unsigned long long)seq);
    if (name_live(S, d->name)) return fail("commit %llu: view %s takes a live table's or view's name", (unsigned long long)seq, d->name);
    for (uint16_t k = 0; k < d->ndeps; k++) {
        bool live = d->dep_kind[k] == 1 ? d->dep_id[k] < S->nt && !S->t[d->dep_id[k]].dropped_at
                        : d->dep_kind[k] == 3 ? enum_live(S, d->dep_id[k]) /* F3g */
                                        : d->dep_id[k] < S->nv && !S->v[d->dep_id[k]].dropped_at;
        if (!live) return fail("commit %llu: view %s names a table or view that is not live", (unsigned long long)seq, d->name);
    }
    char where[48]; /* P2 S7b: its text yields what it logs, against the catalog at its commit (this one: alone in it) */
    snprintf(where, sizeof where, "commit %llu", (unsigned long long)seq);
    if (view_bind_check(S, d, where)) return -1;
    view_push(S, d->name, seq, 0, d);
    return 0;
}

/* F3g: ops 30-32 by the rules design.md §5 states (its own code): CREATE in id order with a free name; DROP of a live
 * type no table ever created holds a column of in any schema version, and no live view names; ADD VALUE of a live type,
 * a label it lacks, appended */

static int apply_enum_op(state *S, const op *o, uint64_t seq)
{
    unsigned long long sq = (unsigned long long)seq;
    if (o->code == 30) {
        if (o->ed->id != S->nen + 1 || name_live(S, o->ed->name))
            return fail("commit %llu: CREATE TYPE out of sequence or of a name taken", sq);
        if (S->nen == S->capen) {
            S->capen = S->capen ? S->capen * 2 : 8;
            S->en = xrealloc(S->en, S->capen, sizeof *S->en);
        }
        aenum *e = &S->en[S->nen++];
        aenum_copy(e, o->ed);
        for (uint16_t k = 0; k < e->n; k++) e->at[k] = seq;
        e->created_at = seq;
        return 0;
    }
    if (!enum_live(S, o->eid)) return fail("commit %llu: an ENUM op of no live type", sq);
    aenum *e = &S->en[o->eid - 1];
    if (o->code == 31) {
        for (uint32_t i = 0; i < S->nt; i++) {
            const table *t = &S->t[i];
            for (int c = 0; c < t->s.ncols; c++)
                if (t->s.c[c].type == T_ENUM && t->s.c[c].eid == o->eid)
                    return fail("commit %llu: DROP TYPE %s, a column of table %s's", sq, e->name, t->s.name);
            for (uint32_t v = 0; v < t->nvers; v++)
                for (int c = 0; c < t->vers[v].s.ncols; c++)
                    if (t->vers[v].s.c[c].type == T_ENUM && t->vers[v].s.c[c].eid == o->eid)
                        return fail("commit %llu: DROP TYPE %s, a column of table %s's history", sq, e->name, t->s.name);
        }
        const aview *v = view_naming(S, 3, o->eid);
        if (v) return fail("commit %llu: DROP TYPE %s, which view %s names", sq, e->name, v->name);
        e->dropped_at = seq;
        return 0;
    }
    char what[48];
    snprintf(what, sizeof what, "commit %llu: ADD VALUE", sq);
    return aenum_add(e, o->lab, o->lablen, seq, what);
}

/* ---- L: roles and grants, the model and the rules (docs/roles-design.md §10) ------------------------------------- */

static arole *arole_at(aroles *R, uint32_t id)
{
    uint32_t lo = 0, hi = R->n;
    while (lo < hi) {
        uint32_t m = lo + (hi - lo) / 2;
        if (R->r[m].id < id) lo = m + 1;
        else hi = m;
    }
    return lo < R->n && R->r[lo].id == id ? &R->r[lo] : NULL;
}

static arole *arole_live(aroles *R, uint32_t id)
{
    arole *x = arole_at(R, id);
    return x && !x->dropped ? x : NULL;
}

static bool arole_named(const aroles *R, const uint8_t *b, uint32_t n)
{
    for (uint32_t i = 0; i < R->n; i++)
        if (!R->r[i].dropped && R->r[i].name.present && R->r[i].name.len == n && !memcmp(R->r[i].name.b, b, n)) return true;
    return false;
}

static void aentry_set(aentry *e, uint64_t at, const uint8_t cm[32], const uint8_t *salt, const uint8_t *b, uint32_t n)
{
    memset(e, 0, sizeof *e);
    e->at = at;
    memcpy(e->commit, cm, 32);
    e->present = true;
    memcpy(e->salt, salt, 16);
    e->len = n;
    memcpy(e->b, b, n);
}

/* L stage 2: a redacted entry: erased, its bytes unknown, pending the ERASE that names it */
static void aentry_pend(aroles *R, aentry *e, uint64_t at, const uint8_t cm[32])
{
    memset(e, 0, sizeof *e);
    e->at = at;
    memcpy(e->commit, cm, 32);
    e->erased = e->pending = true;
    R->npending++;
}

/* an entry superseded: into the earlier ones by (commit, what) */
static void ahist_ins(arole *x, const aentry *e, uint8_t what)
{
    uint32_t i = x->nh;
    while (i && (x->h[i - 1].at > e->at || (x->h[i - 1].at == e->at && x->h[i - 1].what > what))) i--;
    x->h = xrealloc(x->h, (size_t)x->nh + 1, sizeof *x->h);
    memmove(&x->h[i + 1], &x->h[i], (size_t)(x->nh - i) * sizeof *x->h);
    x->h[i].at = e->at;
    x->h[i].what = what;
    memcpy(x->h[i].commit, e->commit, 32);
    x->h[i].pending = e->pending;
    x->nh++;
}

static uint32_t apriv_at(const arole *x, uint8_t okind, uint32_t oid)
{
    uint32_t lo = 0, hi = x->np;
    while (lo < hi) {
        uint32_t m = lo + (hi - lo) / 2;
        if (x->p[m].okind < okind || (x->p[m].okind == okind && x->p[m].oid < oid)) lo = m + 1;
        else hi = m;
    }
    return lo;
}

static uint32_t privs_of(const arole *x, uint8_t okind, uint32_t oid)
{
    uint32_t i = apriv_at(x, okind, oid);
    return i < x->np && x->p[i].okind == okind && x->p[i].oid == oid ? x->p[i].privs : 0;
}

static uint32_t agroup_at(const arole *x, uint32_t g)
{
    uint32_t lo = 0, hi = x->ng;
    while (lo < hi) {
        uint32_t m = lo + (hi - lo) / 2;
        if (x->g[m] < g) lo = m + 1;
        else hi = m;
    }
    return lo;
}

static bool member_of(const arole *x, uint32_t g)
{
    uint32_t i = agroup_at(x, g);
    return i < x->ng && x->g[i] == g;
}

static void priv_change(aroles *R, arole *x, uint8_t okind, uint32_t oid, uint32_t bits, bool revoke)
{
    uint32_t i = apriv_at(x, okind, oid);
    bool has = i < x->np && x->p[i].okind == okind && x->p[i].oid == oid;
    if (has) {
        x->p[i].privs = revoke ? x->p[i].privs & ~bits : x->p[i].privs | bits;
        if (!x->p[i].privs) {
            memmove(&x->p[i], &x->p[i + 1], (size_t)(x->np - i - 1) * sizeof *x->p);
            x->np--;
            R->ngrants--;
        }
    } else if (!revoke) {
        x->p = xrealloc(x->p, (size_t)x->np + 1, sizeof *x->p);
        memmove(&x->p[i + 1], &x->p[i], (size_t)(x->np - i) * sizeof *x->p);
        x->p[i] = (apriv){.okind = okind, .oid = oid, .privs = bits};
        x->np++;
        R->ngrants++;
    }
}

static void group_change(aroles *R, arole *x, uint32_t g, bool revoke)
{
    uint32_t i = agroup_at(x, g);
    bool has = i < x->ng && x->g[i] == g;
    if (revoke && has) {
        memmove(&x->g[i], &x->g[i + 1], (size_t)(x->ng - i - 1) * sizeof *x->g);
        x->ng--;
        R->ngrants--;
    } else if (!revoke && !has) {
        x->g = xrealloc(x->g, (size_t)x->ng + 1, sizeof *x->g);
        memmove(&x->g[i + 1], &x->g[i], (size_t)(x->ng - i) * sizeof *x->g);
        x->g[i] = g;
        x->ng++;
        R->ngrants++;
    }
}

/* from reaches to through the memberships held and the op's records rec[0, k) */
static bool reaches(aroles *R, const agr *rec, uint32_t k, uint32_t from, uint32_t to)
{
    uint8_t *seen = xcalloc(R->n ? R->n : 1, 1);
    uint32_t *st = xcalloc((size_t)R->n + 1, sizeof *st), top = 0;
    bool hit = false;
    arole *f = arole_at(R, from);
    if (f) {
        seen[f - R->r] = 1;
        st[top++] = (uint32_t)(f - R->r);
    }
    while (top && !hit) {
        const arole *x = &R->r[st[--top]];
        if (x->id == to) {
            hit = true;
            break;
        }
        for (uint32_t j = 0; j < x->ng + k; j++) {
            uint32_t gid;
            if (j < x->ng) gid = x->g[j];
            else if (rec[j - x->ng].kind == 2 && rec[j - x->ng].a == x->id) gid = rec[j - x->ng].b;
            else continue;
            arole *y = arole_at(R, gid);
            if (y && !seen[y - R->r]) {
                seen[y - R->r] = 1;
                st[top++] = (uint32_t)(y - R->r);
            }
        }
    }
    free(seen);
    free(st);
    return hit;
}

static bool object_live(const state *S, uint8_t okind, uint32_t oid)
{
    if (okind == 1) return oid < S->nt && !S->t[oid].dropped_at;
    return okind == 2 && oid < S->nv && !S->v[oid].dropped_at;
}

/* ops 33 to 37, each alone in its commit */
static int apply_role_op(state *S, const op *o, uint64_t seq)
{
    aroles *R = &S->ro;
    const arop *x = o->ro;
    unsigned long long sq = (unsigned long long)seq;
    if (o->code == 33 || o->code == 34) {
        /* L stage 2: a redacted entry pending its ERASE (an unknown name: no uniqueness to check) */
        arole *r = NULL;
        if (o->code == 33) {
            if (x->rid != R->last + 1) return fail("commit %llu: CREATE ROLE out of sequence", sq);
            if (R->n >= MAX_ROLES) return fail("commit %llu: CREATE ROLE past %u roles held", sq, MAX_ROLES);
        } else {
            if (!(r = arole_live(R, x->rid))) return fail("commit %llu: ALTER ROLE of a role that is not live", sq);
            if (((x->fields & 1) && x->attrs == r->attrs) || ((x->fields & 4) && !x->vhas && !r->has_ver))
                return fail("commit %llu: ALTER ROLE of a field that changes nothing", sq);
            if (r->nh + ((x->fields & 2) ? 1u : 0u) + ((x->fields & 4) && r->has_ver ? 1u : 0u) > MAX_ROLE_HISTORY)
                return fail("commit %llu: ALTER ROLE past %u earlier entries", sq, MAX_ROLE_HISTORY);
        }
        if ((x->fields & 2) && x->npresent && arole_named(R, x->nb, x->nlen))
            return fail("commit %llu: role %u takes a live role's name", sq, x->rid);
        if (o->code == 33) {
            if (R->n == R->cap) {
                R->cap = R->cap ? R->cap * 2 : 8;
                R->r = xrealloc(R->r, R->cap, sizeof *R->r);
            }
            arole *n = &R->r[R->n++];
            memset(n, 0, sizeof *n);
            n->id = x->rid;
            n->created = seq;
            n->attrs = x->attrs;
            if (x->npresent) aentry_set(&n->name, seq, x->ncommit, x->nsalt, x->nb, x->nlen);
            else aentry_pend(R, &n->name, seq, x->ncommit);
            if (x->fields & 4) {
                if (x->vpresent) aentry_set(&n->ver, seq, x->vcommit, x->vsalt, x->vb, x->vlen);
                else aentry_pend(R, &n->ver, seq, x->vcommit);
                n->has_ver = true;
            }
            R->last = x->rid;
            return 0;
        }
        if (x->fields & 1) r->attrs = x->attrs;
        if (x->fields & 2) {
            ahist_ins(r, &r->name, 1);
            if (x->npresent) aentry_set(&r->name, seq, x->ncommit, x->nsalt, x->nb, x->nlen);
            else aentry_pend(R, &r->name, seq, x->ncommit);
        }
        if (x->fields & 4) {
            if (r->has_ver) ahist_ins(r, &r->ver, 2);
            memset(&r->ver, 0, sizeof r->ver);
            r->has_ver = x->vhas;
            if (x->vhas && x->vpresent) aentry_set(&r->ver, seq, x->vcommit, x->vsalt, x->vb, x->vlen);
            else if (x->vhas) aentry_pend(R, &r->ver, seq, x->vcommit);
        }
        return 0;
    }
    if (o->code == 35) {
        arole *r = arole_live(R, x->rid);
        if (!r) return fail("commit %llu: DROP ROLE of a role that is not live", sq);
        if (r->np || r->ng) return fail("commit %llu: DROP ROLE of a role holding a privilege or a membership", sq);
        for (uint32_t i = 0; i < R->n; i++)
            if (member_of(&R->r[i], r->id)) return fail("commit %llu: DROP ROLE of a role with a member", sq);
        r->dropped = seq;
        return 0;
    }
    bool revoke = o->code == 37;
    uint32_t newrecs = 0;
    for (uint32_t k = 0; k < x->ng; k++) {
        const agr *g = &x->g[k];
        arole *ra = arole_live(R, g->a);
        if (!ra) return fail("commit %llu: a %s names a role that is not live", sq, revoke ? "REVOKE" : "GRANT");
        if (g->kind == 1) {
            if (!object_live(S, g->okind, g->b)) return fail("commit %llu: a %s names a table or view that is not live", sq, revoke ? "REVOKE" : "GRANT");
            uint32_t held = privs_of(ra, g->okind, g->b);
            if (revoke ? (g->privs & ~held) != 0 : (g->privs & held) != 0)
                return fail("commit %llu: a %s record's privileges are not exactly those it changes", sq, revoke ? "REVOKE" : "GRANT");
            newrecs += !revoke && !held;
        } else {
            if (!arole_live(R, g->b)) return fail("commit %llu: a %s names a role that is not live", sq, revoke ? "REVOKE" : "GRANT");
            if (member_of(ra, g->b) != revoke) return fail("commit %llu: a %s record's membership is not what it changes", sq, revoke ? "REVOKE" : "GRANT");
            if (!revoke && reaches(R, x->g, k, g->b, g->a)) return fail("commit %llu: a GRANT's membership closes a cycle", sq);
            newrecs += !revoke;
        }
    }
    if (!revoke && R->ngrants + newrecs > MAX_GRANTS) return fail("commit %llu: a GRANT past %u records", sq, MAX_GRANTS);
    for (uint32_t k = 0; k < x->ng; k++) {
        const agr *g = &x->g[k];
        arole *ra = arole_at(R, g->a);
        if (g->kind == 1) priv_change(R, ra, g->okind, g->b, g->privs, revoke);
        else group_change(R, ra, g->b, revoke);
    }
    return 0;
}

/* ---- L stage 2: ERASE ROLE's entries (docs/roles-design.md §11), by this auditor's own model ------------------------- */

static aentry *acur_find(arole *r, uint64_t at, uint8_t what) /* the current entry an op set at commit at */
{
    aentry *e = what == 1 ? &r->name : r->has_ver ? &r->ver : NULL;
    return e && e->at == at ? e : NULL;
}

static uint32_t ahist_find(const arole *r, uint64_t at, uint8_t what) /* an earlier entry's place, or nh */
{
    for (uint32_t k = 0; k < r->nh; k++)
        if (r->h[k].at == at && r->h[k].what == what) return k;
    return r->nh;
}

/* a role no longer held: dropped, its current entries erased (none pending), no earlier one */
static bool arole_gone(const arole *r)
{
    return r->dropped && r->name.erased && !r->name.pending && (!r->has_ver || (r->ver.erased && !r->ver.pending)) && !r->nh;
}

/* op 12's role entries: each an entry its role keeps, by its commitment; a current one a dropped role's, erased already
 * only as a pending one (a redacted copy's); one this model holds with its bytes past the floor is still in the log:
 * erasure incomplete. Then each erased (an earlier one leaves the list) and a role holding nothing more removed */
/* what an ERASE ROLE of r names: a live role's earlier entries, a dropped role's every one held (a pending one too) */
static uint32_t aerasable(const arole *r)
{
    if (!r->dropped) return r->nh;
    return r->nh + !(r->name.erased && !r->name.pending) + (r->has_ver && !(r->ver.erased && !r->ver.pending));
}

static int apply_role_erase(state *S, const op *o, uint64_t seq)
{
    aroles *R = &S->ro;
    unsigned long long sq = (unsigned long long)seq;
    uint32_t run = 0; /* entries of the role so far in its run */
    for (uint32_t k = 0; k < o->n_rer; k++) {
        const arer *x = &o->rer[k];
        arole *r = arole_at(R, x->role);
        run = k && o->rer[k - 1].role == x->role ? run + 1 : 1; /* a role's entries all at once, never a part */
        aentry *cur = r ? acur_find(r, x->seq, x->what) : NULL;
        uint32_t h = r && !cur ? ahist_find(r, x->seq, x->what) : 0;
        const uint8_t *cm = cur ? cur->commit : r && h < r->nh ? r->h[h].commit : NULL;
        if (!cm) return fail("commit %llu: an ERASE names a role entry no role keeps", sq);
        if (memcmp(cm, x->commit, 32)) return fail("commit %llu: an ERASE's role entry with another commitment", sq);
        if (cur && !r->dropped) return fail("commit %llu: an ERASE of a live role's current name or verifier", sq);
        if (cur && cur->erased && !cur->pending) return fail("commit %llu: an ERASE of a role entry erased already", sq);
        if (r && (k + 1 == o->n_rer || o->rer[k + 1].role != x->role) && run != aerasable(r))
            return fail("commit %llu: an ERASE names part of role %u's entries", sq, x->role);
        bool pending = cur ? cur->pending : r->h[h].pending;
        if (!pending && x->seq > S->floor)
            return fail("erasure incomplete: an erased name or verifier of role %u (commit %llu) is still in the log", x->role,
                        (unsigned long long)x->seq);
    }
    for (uint32_t k = 0; k < o->n_rer; k++) {
        const arer *x = &o->rer[k];
        arole *r = arole_at(R, x->role);
        aentry *cur = acur_find(r, x->seq, x->what);
        if (cur) {
            if (cur->pending) R->npending--;
            uint64_t at = cur->at;
            uint8_t cm[32];
            memcpy(cm, cur->commit, 32);
            memset(cur, 0, sizeof *cur); /* its bytes and salt gone; its commit and commitment kept (section 5's kind 1) */
            cur->at = at;
            memcpy(cur->commit, cm, 32);
            cur->erased = true;
        } else {
            uint32_t h = ahist_find(r, x->seq, x->what);
            if (r->h[h].pending) R->npending--;
            memmove(&r->h[h], &r->h[h + 1], (size_t)(r->nh - h - 1) * sizeof *r->h);
            r->nh--;
        }
    }
    for (uint32_t k = 0; k < o->n_rer; k++) {
        if (k && o->rer[k].role == o->rer[k - 1].role) continue;
        arole *r = arole_at(R, o->rer[k].role);
        if (r && arole_gone(r)) {
            free(r->h);
            free(r->p);
            free(r->g);
            size_t i = (size_t)(r - R->r);
            memmove(&R->r[i], &R->r[i + 1], (R->n - i - 1) * sizeof *R->r);
            R->n--;
        }
    }
    return 0;
}

/* a DROP TABLE's or DROP VIEW's: every privilege record on it ends */
static void grants_end(aroles *R, uint8_t okind, uint32_t oid)
{
    for (uint32_t i = 0; i < R->n; i++) {
        arole *x = &R->r[i];
        if (privs_of(x, okind, oid)) priv_change(R, x, okind, oid, 15u, true);
    }
}

static void aroles_free(aroles *R)
{
    for (uint32_t i = 0; i < R->n; i++) {
        free(R->r[i].h);
        free(R->r[i].p);
        free(R->r[i].g);
    }
    free(R->r);
    memset(R, 0, sizeof *R);
}

static void aentry_write(abuf *b, const aentry *e)
{
    ab_u64(b, e->at);
    ab_put(b, e->commit, 32);
    ab_u8(b, e->erased ? 1 : 0);
}

/* the roles object of a model: "IMDBRLO1" | u32 n | each current entry not erased, by (role, what): u32 role | u8 what
 * | salt16 | u32 len | bytes; none (n 0): no object, a zero hash */
static void roles_obj(const aroles *R, abuf *o, uint8_t h[32])
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < R->n; i++) n += R->r[i].name.present + (R->r[i].has_ver && R->r[i].ver.present);
    memset(h, 0, 32);
    if (!n) return;
    ab_put(o, "IMDBRLO1", 8);
    ab_u32(o, n);
    for (uint32_t i = 0; i < R->n; i++)
        for (uint8_t w = 1; w <= 2; w++) {
            const aentry *e = w == 1 ? &R->r[i].name : R->r[i].has_ver ? &R->r[i].ver : NULL;
            if (!e || !e->present) continue;
            ab_u32(o, R->r[i].id);
            ab_u8(o, w);
            ab_put(o, e->salt, 16);
            ab_u32(o, e->len);
            ab_put(o, e->b, e->len);
        }
    a_sha256_ctx c;
    a_sha256_init(&c);
    a_sha256_update(&c, o->p, o->n);
    a_sha256_final(&c, h);
}

/* manifest 18's sections 5 and 6 of a model, as this auditor makes them, section 5 naming the roles object objhash */
static void roles_enc(const aroles *R, const uint8_t objhash[32], abuf *s5, abuf *s6)
{
    ab_put(s5, objhash, 32);
    ab_u32(s5, R->last);
    ab_u32(s5, R->n);
    uint32_t ng = 0;
    for (uint32_t i = 0; i < R->n; i++) {
        const arole *x = &R->r[i];
        ab_u32(s5, x->id);
        ab_u64(s5, x->created);
        ab_u64(s5, x->dropped);
        ab_u32(s5, x->attrs);
        aentry_write(s5, &x->name);
        ab_u8(s5, x->has_ver);
        if (x->has_ver) aentry_write(s5, &x->ver);
        ab_u32(s5, x->nh);
        for (uint32_t k = 0; k < x->nh; k++) {
            ab_u64(s5, x->h[k].at);
            ab_u8(s5, x->h[k].what);
            ab_put(s5, x->h[k].commit, 32);
        }
        ng += x->np + x->ng;
    }
    ab_u32(s6, ng);
    for (uint32_t i = 0; i < R->n; i++)
        for (uint32_t k = 0; k < R->r[i].np; k++)
            agr_write(s6, &(agr){.kind = 1, .okind = R->r[i].p[k].okind, .a = R->r[i].id, .b = R->r[i].p[k].oid, .privs = R->r[i].p[k].privs});
    for (uint32_t i = 0; i < R->n; i++)
        for (uint32_t k = 0; k < R->r[i].ng; k++) agr_write(s6, &(agr){.kind = 2, .a = R->r[i].id, .b = R->r[i].g[k]});
}

/* a roles object's entries into a model's current entries, each its commitment's and its shape; strict: every current
 * entry not erased filled, nothing else, a live name once among the live roles (lenient: a FLOOR seed from the current
 * lake's object, F's entries it still holds) */
static int roles_fill(aroles *R, const uint8_t *obj, size_t len, bool strict)
{
    if (obj) {
        rd r = {obj, len, 0, false};
        const uint8_t *mg = rd_bytes(&r, 8);
        uint32_t n = rd_u32(&r), prole = 0, pwhat = 0;
        if (r.bad || memcmp(mg, "IMDBRLO1", 8) || !n || n > rd_left(&r) / 25) return fail("a bad roles object");
        for (uint32_t k = 0; k < n; k++) {
            uint32_t id = rd_u32(&r);
            uint8_t w = rd_u8(&r);
            const uint8_t *salt = rd_bytes(&r, 16);
            uint32_t l = rd_u32(&r);
            if (r.bad || (w != 1 && w != 2) || (k && (id < prole || (id == prole && w <= pwhat))) || l > (w == 1 ? 63u : VERIFIER_MAX))
                return fail("a bad roles object");
            const uint8_t *b = rd_bytes(&r, l);
            if (!b) return fail("a bad roles object");
            prole = id, pwhat = w;
            arole *x = arole_at(R, id);
            aentry *e = !x ? NULL : w == 1 ? &x->name : x->has_ver ? &x->ver : NULL;
            uint8_t h[32];
            role_commit(id, w, salt, b, l, h);
            if (!e || e->erased || e->present || memcmp(h, e->commit, 32) || (w == 1 ? !rname_ok(b, l) : !verifier_ok(b, l))) {
                if (strict) return fail("the roles object holds an entry its manifest does not name, or not its commitment's");
                continue;
            }
            e->present = true;
            memcpy(e->salt, salt, 16);
            e->len = l;
            memcpy(e->b, b, l);
        }
        if (rd_left(&r)) return fail("a bad roles object");
    }
    for (uint32_t i = 0; strict && i < R->n; i++) {
        const arole *x = &R->r[i];
        if ((!x->name.erased && !x->name.present) || (x->has_ver && !x->ver.erased && !x->ver.present))
            return fail("the roles object lacks role %u's current entries", x->id);
        for (uint32_t k = 0; k < i && !x->dropped && x->name.present; k++)
            if (!R->r[k].dropped && R->r[k].name.present && R->r[k].name.len == x->name.len &&
                !memcmp(R->r[k].name.b, x->name.b, x->name.len))
                return fail("two live roles of one name");
    }
    return 0;
}


/* F3g: a row's ENUM values, each a label of its column's type at this commit (labels only grow) */
static int enum_row(const state *S, const schema *s, const val *vals, uint64_t seq)
{
    for (int c = 0; c < s->ncols; c++)
        if (s->c[c].type == T_ENUM && !vals[c].null &&
            (!enum_live(S, s->c[c].eid) || vals[c].i < 0 || vals[c].i >= S->en[s->c[c].eid - 1].n))
            return fail("commit %llu: column %s holds no label of its ENUM type", (unsigned long long)seq, s->c[c].name);
    return 0;
}

static int enum_cols_live(const state *S, const schema *s, uint64_t seq)
{
    for (int c = 0; c < s->ncols; c++)
        if (s->c[c].type == T_ENUM && !enum_live(S, s->c[c].eid))
            return fail("commit %llu: column %s of an ENUM type that is not live", (unsigned long long)seq, s->c[c].name);
    return 0;
}

/* F2a-2: the sequences a table (pos UINT16_MAX: every column) or one of its columns owns die with it */
static void seq_drop_owned(state *S, uint32_t tab, uint16_t pos, uint64_t seq)
{
    for (uint32_t i = 0; i < S->nsq; i++)
        if (!S->sq[i].dropped_at && S->sq[i].owner == tab && (pos == UINT16_MAX || S->sq[i].owner_pos == pos))
            S->sq[i].dropped_at = seq;
}

/* F2a-2: ops 24-27 by the rules design.md §5 states (its own code): CREATE in id order with a free name; DROP of a
 * sequence no column takes values from; a mark within the bounds, never back from the last in the increment's
 * direction, a whole number of increments from the last setval (or the start); a setval within the bounds */
static int apply_seq_op(state *S, const op *o, uint64_t seq)
{
    unsigned long long sq = (unsigned long long)seq;
    if (o->code == 24) {
        if (o->sd->id != S->nsq || name_live(S, o->sd->name))
            return fail("commit %llu: CREATE SEQUENCE out of sequence or of a name taken", sq);
        if (S->nsq == S->capsq) {
            S->capsq = S->capsq ? S->capsq * 2 : 8;
            S->sq = xrealloc(S->sq, S->capsq, sizeof *S->sq);
        }
        S->sq[S->nsq] = *o->sd;
        S->sq[S->nsq].created_at = seq;
        S->nsq++;
        return 0;
    }
    aseq *q = o->seqid < S->nsq ? &S->sq[o->seqid] : NULL;
    if (!q || q->dropped_at) return fail("commit %llu: a sequence op of no live sequence", sq);
    if (o->code == 25) {
        if (q->owner != UINT32_MAX) return fail("commit %llu: DROP SEQUENCE of a column's IDENTITY", sq);
        for (uint32_t i = 0; i < S->nt; i++)
            for (int p = 0; !S->t[i].dropped_at && p < MAX_COLS; p++)
                if (S->t[i].wkind[p] >= 6 && S->t[i].wseqid[p] == q->id)
                    return fail("commit %llu: DROP SEQUENCE of a sequence column %s takes values from", sq,
                                S->t[i].s.name);
        q->dropped_at = seq;
        return 0;
    }
    if (o->code == 26) {
        __int128 d = (__int128)o->sval - q->base;
        if (o->sval < q->min || o->sval > q->max || (q->inc > 0 ? o->sval < q->last : o->sval > q->last) || d % q->inc)
            return fail("commit %llu: sequence %s's mark goes back, past its bounds or off its increment", sq, q->name);
        q->last = o->sval;
        q->called = true;
        return 0;
    }
    if (o->sval < q->min || o->sval > q->max) return fail("commit %llu: setval past sequence %s's bounds", sq, q->name);
    q->last = q->base = o->sval;
    q->called = o->scalled;
    return 0;
}

/* ---- F2b-1: CHECK constraints: version 1's and the ALTERs', the live ones by name, each bound against the table's
 * schema (abind.c's strict typer) when a row first needs it after the table changed, evaluated by abind.c ---- */

static void ck_cols(const schema *s, ab_col *out)
{
    for (int c = 0; c < s->ncols; c++) {
        memset(&out[c], 0, sizeof out[c]);
        snprintf(out[c].name, sizeof out[c].name, "%s", s->c[c].name);
        out[c].type = s->c[c].type;
        out[c].scale = s->c[c].type == T_DECIMAL ? s->c[c].scale : 0;
    }
}

static int ck_bind_text(const schema *s, const char *text, uint32_t len, struct ab_check **out, uint64_t seq, const char *name)
{
    ab_col cols[MAX_COLS];
    char err[256];
    ck_cols(s, cols);
    if (ab_check_bind(text, len, cols, (uint16_t)s->ncols, out, err, sizeof err))
        return fail("commit %llu: CHECK %s of table %s does not bind: %s", (unsigned long long)seq, name, s->name, err);
    return 0;
}

static void ck_unbind(table *t)
{
    for (uint16_t i = 0; i < MAX_CHECKS; i++) {
        ab_check_free(t->cc[i]);
        t->cc[i] = NULL;
    }
}

static int live_find(const table *t, const char *name)
{
    for (uint16_t i = 0; i < t->nlck; i++)
        if (!strcmp(t->lck[i].name, name)) return i;
    return -1;
}

static void live_add(table *t, const char *name, char *text, uint32_t len)
{
    uint16_t at = 0;
    while (at < t->nlck && strcmp(t->lck[at].name, name) < 0) at++;
    memmove(&t->lck[at + 1], &t->lck[at], (t->nlck - at) * sizeof *t->lck);
    memset(&t->lck[at], 0, sizeof t->lck[at]);
    snprintf(t->lck[at].name, sizeof t->lck[at].name, "%s", name);
    t->lck[at].text = text;
    t->lck[at].len = len;
    t->nlck++;
}

static void live_rebuild(table *t)
{
    ck_unbind(t);
    t->nlck = 0;
    for (uint16_t i = 0; i < t->nck0; i++) live_add(t, t->ck0[i].name, t->ck0[i].text, t->ck0[i].len);
    for (uint32_t k = 1; k < t->nvers; k++) {
        const aver *v = &t->vers[k];
        int at = v->akind == 12 ? live_find(t, v->cname) : -1;
        if (v->akind == 11 && t->nlck < MAX_CHECKS) live_add(t, v->cname, v->ctext, v->clen);
        if (at >= 0) {
            memmove(&t->lck[at], &t->lck[at + 1], (t->nlck - (uint16_t)at - 1) * sizeof *t->lck);
            t->nlck--;
        }
    }
}

/* a row (vals: t's current schema) against t's live CHECKs by name: FALSE or a failed evaluation refuses it */
static int ck_row(table *t, const val *vals, uint64_t seq)
{
    if (!t->nlck) return 0;
    ab_val av[MAX_COLS];
    for (int c = 0; c < t->s.ncols; c++) av[c] = (ab_val){.i = vals[c].i, .s = vals[c].s, .len = vals[c].len, .null = vals[c].null, .wide = vals[c].wide, .hi = vals[c].hi};
    for (uint16_t i = 0; i < t->nlck; i++) {
        if (!t->cc[i] && ck_bind_text(&t->s, t->lck[i].text, t->lck[i].len, &t->cc[i], seq, t->lck[i].name)) return -1;
        char err[256];
        int v = ab_check_eval(t->cc[i], av, err, sizeof err);
        if (v < 0) return fail("commit %llu: a row of table %s: CHECK %s fails: %s", (unsigned long long)seq, t->s.name, t->lck[i].name, err);
        if (!v) return fail("commit %llu: a row of table %s violates CHECK %s", (unsigned long long)seq, t->s.name, t->lck[i].name);
    }
    return 0;
}


/* ---- F2c: generated columns (design.md §5, Generated columns): each a CREATE's (op 23 kind 9: its text in cdef at its
 * position), bound by abind.c's own binder against the table's schema now, its value on every row a commit writes
 * computed by abind.c's own evaluator, assigned to its column by INSERT's rules and held to the row's ---- */

static uint64_t gen_mask(const table *t) /* the schema now's generated columns */
{
    uint64_t m = 0;
    if (!t->nvers) return 0;
    const aver *cur = &t->vers[t->nvers - 1];
    for (int c = 0; c < t->s.ncols && c < 64; c++)
        if (t->ckind[cur->pos[c]] == 9) m |= 1ull << c;
    return m;
}

static void gen_unbind(table *t)
{
    for (int c = 0; c < MAX_COLS; c++) {
        ab_check_free(t->gc[c]);
        t->gc[c] = NULL;
    }
}

static int gen_bind(table *t, int c, uint64_t gm, uint64_t seq)
{
    if (t->gc[c]) return 0;
    const aver *cur = &t->vers[t->nvers - 1];
    ab_col cols[MAX_COLS];
    char err[256];
    ck_cols(&t->s, cols);
    uint16_t p = cur->pos[c];
    if (ab_gen_bind((const char *)t->cdef[p], t->cdef_len[p], cols, (uint16_t)t->s.ncols, (uint16_t)c, gm, &t->gc[c], err, sizeof err))
        return fail("commit %llu: generated column %s of table %s does not bind: %s", (unsigned long long)seq, t->s.c[c].name,
                    t->s.name, err);
    return 0;
}

static int gen_bind_all(table *t, uint64_t seq)
{
    uint64_t gm = gen_mask(t);
    for (int c = 0; c < t->s.ncols; c++)
        if ((gm >> c & 1) && gen_bind(t, c, gm, seq)) return -1;
    return 0;
}

/* a row (vals: t's schema now) holding in each generated column the value its expression gives */
static int gen_row(table *t, const val *vals, uint64_t seq)
{
    uint64_t gm = gen_mask(t);
    if (!gm) return 0;
    ab_val av[MAX_COLS];
    for (int c = 0; c < t->s.ncols; c++) av[c] = (ab_val){.i = vals[c].i, .s = vals[c].s, .len = vals[c].len, .null = vals[c].null, .wide = vals[c].wide, .hi = vals[c].hi};
    for (int c = 0; c < t->s.ncols; c++) {
        if (!(gm >> c & 1)) continue;
        if (gen_bind(t, c, gm, seq)) return -1;
        const col *cc = &t->s.c[c];
        ab_gcol g = {.type = cc->type, .prec = cc->prec, .scale = cc->scale, .vlen = cc->type == T_TEXT ? cc->vlen : 0,
                     .nullable = (cc->flags & F_NULLABLE) != 0};
        ab_val out;
        uint8_t *tb = NULL;
        char err[256];
        int r = ab_gen_eval(t->gc[c], av, &g, &out, &tb, err, sizeof err);
        if (r < 0)
            return fail("commit %llu: a row of table %s: generated column %s %s: %s", (unsigned long long)seq, t->s.name, cc->name,
                        r == -1 ? "fails to evaluate" : "takes no value its expression gives", err);
        bool same = out.null == vals[c].null &&
                    (out.null || (cc->type == T_TEXT ? out.len == vals[c].len && (!out.len || !memcmp(out.s, vals[c].s, out.len))
                                                     : out.i == vals[c].i && out.hi == vals[c].hi && out.wide == vals[c].wide)); /* F3e */
        free(tb);
        if (!same)
            return fail("commit %llu: a row of table %s holds another value in generated column %s than its expression gives",
                        (unsigned long long)seq, t->s.name, cc->name);
    }
    return 0;
}

/* RESTRICT: the first live generated column but column self whose text names ident, or NULL (-1: a text that does not
 * lex) */
static int gen_naming(const table *t, const char *ident, int self, const char **which)
{
    *which = NULL;
    uint64_t gm = gen_mask(t);
    const aver *cur = &t->vers[t->nvers - 1];
    for (int c = 0; c < t->s.ncols && !*which; c++) {
        if (!(gm >> c & 1) || c == self) continue;
        char err[128];
        int has = ab_names((const char *)t->cdef[cur->pos[c]], t->cdef_len[cur->pos[c]], ident, err, sizeof err);
        if (has < 0) return -1;
        if (has) *which = t->s.c[c].name;
    }
    return 0;
}

/* ---- F2b-2: FOREIGN KEYs (docs/fk-design.md sections 2 and 5), the auditor's own: each table's live FKs by name, a
 * count of its live rows by each FK's key, and referential integrity at each commit's end by the versions it wrote and
 * ended (the actions cannot be told from a user's own writes: integrity is what is checked) ---- */

typedef struct fkev {
    uint32_t table;
    bool parent;        /* a parent key ended (k, n), else a child version written */
    uint64_t vid, old;  /* the child version written; the one it replaced (UINT64_MAX: an insert) */
    uint8_t *k[MAX_FKS]; /* the parent's key; or the replaced version's key by each live FK (NULL: a NULL in it) */
    size_t n[MAX_FKS];
} fkev;

static int lfk_find(const table *t, const char *name)
{
    for (uint16_t i = 0; i < t->nlfk; i++)
        if (!strcmp(t->lfk[i].name, name)) return i;
    return -1;
}

static void fkc_free(table *t)
{
    for (uint16_t i = 0; i < MAX_FKS; i++) {
        uk_free(t->fkc[i]);
        t->fkc[i] = NULL;
    }
}

static void lfk_rebuild(table *t)
{
    fkc_free(t);
    t->nlfk = 0;
    afk all[MAX_FKS * 2];
    uint16_t n = 0;
    for (uint16_t i = 0; i < t->nfk0 && n < MAX_FKS; i++) all[n++] = t->fk0[i];
    for (uint32_t k = 1; k < t->nvers; k++) {
        const aver *v = &t->vers[k];
        if (v->akind == 13 && n < MAX_FKS) all[n++] = v->afk;
        if (v->akind == 14)
            for (uint16_t i = 0; i < n; i++)
                if (!strcmp(all[i].name, v->cname)) {
                    memmove(&all[i], &all[i + 1], (size_t)(n - i - 1) * sizeof *all);
                    n--;
                    break;
                }
    }
    for (uint16_t i = 0; i < n; i++) { /* by name */
        uint16_t at = 0;
        while (at < t->nlfk && strcmp(t->lfk[at].name, all[i].name) < 0) at++;
        memmove(&t->lfk[at + 1], &t->lfk[at], (size_t)(t->nlfk - at) * sizeof *t->lfk);
        t->lfk[at] = all[i];
        t->nlfk++;
    }
}

/* a row's key in FK f, encoded as uk_key encodes the parent's primary key (its columns in key order): false for a
 * NULL in it (MATCH SIMPLE: not checked) */
static bool afk_key(const table *t, const afk *f, const val *vals, uint8_t **out, size_t *len)
{
    const aver *cur = &t->vers[t->nvers - 1];
    aidx x;
    memset(&x, 0, sizeof x);
    x.ncols = f->ncols;
    for (uint8_t i = 0; i < f->ncols; i++) {
        int c = f->cols[i] < cur->npos ? cur->at[f->cols[i]] : -1;
        if (c < 0) return false;
        x.cols[i] = (uint16_t)c;
    }
    return uk_key(&t->s, vals, &x, out, len);
}

static void fkc_row(table *t, const val *vals, int delta)
{
    for (uint16_t i = 0; i < t->nlfk; i++) {
        if (!t->fkc[i]) continue; /* stale: made again at its next use */
        uint8_t *k;
        size_t n;
        if (!afk_key(t, &t->lfk[i], vals, &k, &n)) continue;
        uint64_t h = uk_hash(k, n);
        ukslot *sl = uk_find(t->fkc[i], k, n, h);
        if (delta > 0) {
            if (sl) {
                sl->vid++;
                free(k);
            } else {
                uk_put(t->fkc[i], k, n, h, 1);
            }
        } else {
            if (sl && --sl->vid == 0) uk_del(t->fkc[i], sl);
            free(k);
        }
    }
}

/* table t's counts, made again from its live rows where stale */
static int fkc_ready(table *t)
{
    for (uint16_t i = 0; i < t->nlfk; i++) {
        if (t->fkc[i]) continue;
        t->fkc[i] = xcalloc(1, sizeof *t->fkc[i]);
        for (uint64_t vid = av_skip(t, 0); vid < t->n; vid = av_skip(t, vid + 1)) {
            ver *v = av(t, vid);
            if (!v || v->end != LIVE || !v->row) continue; /* an erased row blocks nothing */
            val vals[MAX_COLS];
            if (decode_held(t, v, vals)) return fail("a live row of table %s does not decode", t->s.name);
            uint8_t *k;
            size_t n;
            if (!afk_key(t, &t->lfk[i], vals, &k, &n)) continue;
            uint64_t h = uk_hash(k, n);
            ukslot *sl = uk_find(t->fkc[i], k, n, h);
            if (sl) {
                sl->vid++;
                free(k);
            } else {
                uk_put(t->fkc[i], k, n, h, 1);
            }
        }
    }
    return 0;
}

static bool afk_parent_live(const state *S, const afk *f, const uint8_t *k, size_t n)
{
    if (f->parent >= S->nt || S->t[f->parent].dropped_at || !S->t[f->parent].pkx.uk) return false;
    /* or not refuted: a live row of the parent's whose key is unknown (erased by a later ERASE) may hold it */
    return uk_find(S->t[f->parent].pkx.uk, k, n, uk_hash(k, n)) != NULL || S->t[f->parent].live_nokey;
}

/* the catalog's rules of FK f of table t (its version now), the parent live (or t itself), its key in its order, the
 * types and a DECIMAL's scale, SET NULL on a nullable column */
static int afk_def(const state *S, const table *t, uint32_t tid, const afk *f, uint64_t seq)
{
    unsigned long long sq = (unsigned long long)seq;
    const table *p = f->parent == tid ? t : f->parent < S->nt ? &S->t[f->parent] : NULL;
    if (!p || p->dropped_at) return fail("commit %llu: foreign key %s references no live table", sq, f->name);
    const aver *cc = &t->vers[t->nvers - 1], *pc = &p->vers[p->nvers - 1];
    if (p->s.npk != f->ncols) return fail("commit %llu: foreign key %s of %u columns, its parent's key of %d", sq, f->name, f->ncols, p->s.npk);
    for (uint8_t i = 0; i < f->ncols; i++) {
        int c = f->cols[i] < cc->npos ? cc->at[f->cols[i]] : -1;
        int pk = p->s.key[i];
        if (c < 0) return fail("commit %llu: foreign key %s names a column table %s does not have", sq, f->name, t->s.name);
        if (f->pcols[i] != pc->pos[pk]) return fail("commit %llu: foreign key %s references another than its parent's key", sq, f->name);
        const col *a = &t->s.c[c], *b = &p->s.c[pk];
        if (a->type != b->type || (a->type == T_DECIMAL && a->scale != b->scale) || (a->type == T_ENUM && a->eid != b->eid)) /* F3g */
            return fail("commit %llu: foreign key %s: column %s of another type than the key column it references", sq, f->name, a->name);
        if (a->type == T_CHAR) /* format 2, slice 5: the engine's rule (fk_char_refused) */
            return fail("commit %llu: foreign key %s: column %s is a CHAR(n): not taken yet", sq, f->name, a->name);
        if (dwide(a) != dwide(b)) /* F3e: DECIMALs of one form (the engine's rule: deferred.md D25) */
            return fail("commit %llu: foreign key %s: column %s a DECIMAL of another form than the key column it references", sq,
                        f->name, a->name);
        if (f->on_delete == 3 && !(a->flags & F_NULLABLE))
            return fail("commit %llu: foreign key %s: ON DELETE SET NULL of a NOT NULL column", sq, f->name);
    }
    return 0;
}

/* every live row of t referencing a live parent key of f (an ADD FOREIGN KEY) */
static int afk_rows(const state *S, table *t, const afk *f, uint64_t seq)
{
    for (uint64_t vid = av_skip(t, 0); vid < t->n; vid = av_skip(t, vid + 1)) {
        ver *v = av(t, vid);
        if (!v || v->end != LIVE || !v->row) continue;
        val vals[MAX_COLS];
        if (decode_held(t, v, vals)) return fail("commit %llu: a live row of table %s does not decode", (unsigned long long)seq, t->s.name);
        uint8_t *k;
        size_t n;
        if (!afk_key(t, f, vals, &k, &n)) continue;
        bool ok = afk_parent_live(S, f, k, n);
        free(k);
        if (!ok)
            return fail("commit %llu: ADD FOREIGN KEY %s of table %s, which a live row violates", (unsigned long long)seq, f->name,
                        t->s.name);
    }
    return 0;
}

static bool afk_referenced(const state *S, uint32_t pid)
{
    for (uint32_t ci = 0; ci < S->nt; ci++)
        for (uint16_t i = 0; ci != pid && !S->t[ci].dropped_at && i < S->t[ci].nlfk; i++)
            if (S->t[ci].lfk[i].parent == pid) return true;
    return false;
}

/* a live FK of any live table, this one's own included (a tree), references table pid: its ended keys are watched */
static bool afk_watched(const state *S, uint32_t pid)
{
    for (uint32_t ci = 0; ci < S->nt; ci++)
        for (uint16_t i = 0; !S->t[ci].dropped_at && i < S->t[ci].nlfk; i++)
            if (S->t[ci].lfk[i].parent == pid) return true;
    return false;
}

static fkev *fkev_push(state *S)
{
    if (S->nfkev == S->capfkev) {
        S->capfkev = S->capfkev ? 2 * S->capfkev : 16;
        S->fkev = xrealloc(S->fkev, S->capfkev, sizeof *S->fkev);
    }
    fkev *v = &S->fkev[S->nfkev++];
    memset(v, 0, sizeof *v);
    return v;
}

static void fkev_clear(state *S)
{
    for (uint32_t i = 0; i < S->nfkev; i++)
        for (uint16_t k = 0; k < MAX_FKS; k++) free(S->fkev[i].k[k]);
    S->nfkev = 0;
    S->fk_erase_op = NULL;
}

/* before version vid of t ends (its row still held): a parent key ended; an op 4's old side's keys for its new one */
static void fkev_end(state *S, table *t, uint32_t tid, uint64_t vid, bool update, uint64_t new_vid)
{
    ver *v = av(t, vid);
    if (!v || !v->row) return;
    val vals[MAX_COLS];
    if (decode_held(t, v, vals)) return;
    if (afk_watched(S, tid)) {
        fkev *e = fkev_push(S);
        e->table = tid;
        e->parent = true;
        e->vid = vid; /* an ERASE naming it excuses it */
        uk_key(&t->s, vals, &t->pkx, &e->k[0], &e->n[0]);
    }
    if (update && t->nlfk) {
        fkev *e = fkev_push(S);
        e->table = tid;
        e->vid = new_vid;
        e->old = vid;
        for (uint16_t i = 0; i < t->nlfk; i++) afk_key(t, &t->lfk[i], vals, &e->k[i], &e->n[i]);
    }
}

static void fkev_insert(state *S, table *t, uint32_t tid, uint64_t vid)
{
    if (!t->nlfk) return;
    fkev *e = fkev_push(S);
    e->table = tid;
    e->vid = vid;
    e->old = UINT64_MAX;
}

/* the ERASE op's entries (strictly sorted by table, then version: the decoder's rule) name this version: its own delete */
static bool erase_named(const struct op *er, uint32_t tid, uint64_t vid)
{
    if (!er) return false;
    uint32_t lo = 0, hi = er->n_erase;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        const erase_ent *x = &er->erase[mid];
        if (x->table < tid || (x->table == tid && x->vid < vid)) lo = mid + 1;
        else hi = mid;
    }
    return lo < er->n_erase && er->erase[lo].table == tid && er->erase[lo].vid == vid;
}

/* at the commit's end: every child version written and live, new or with another key than the version before the
 * commit, has a live parent; every parent key ended with none of its versions live has no live child */
static int fk_commit_check(state *S, uint64_t seq)
{
    unsigned long long sq = (unsigned long long)seq;
    int rc = 0;
    for (uint32_t i = 0; i < S->nfkev && !rc; i++) {
        const fkev *e = &S->fkev[i];
        table *t = &S->t[e->table];
        if (e->parent) {
            if (erase_named(S->fk_erase_op, e->table, e->vid) || !e->k[0] || (t->pkx.uk && uk_find(t->pkx.uk, e->k[0], e->n[0], uk_hash(e->k[0], e->n[0])))) continue;
            for (uint32_t ci = 0; ci < S->nt && !rc; ci++) {
                table *c = &S->t[ci];
                if (c->dropped_at) continue;
                if ((rc = fkc_ready(c))) break;
                for (uint16_t q = 0; q < c->nlfk && !rc; q++) {
                    ukslot *sl = c->lfk[q].parent == e->table ? uk_find(c->fkc[q], e->k[0], e->n[0], uk_hash(e->k[0], e->n[0])) : NULL;
                    if (sl && sl->vid)
                        rc = fail("commit %llu: a key of table %s ended while a live row of table %s references it by foreign "
                                  "key %s", sq, t->s.name, c->s.name, c->lfk[q].name);
                }
            }
            continue;
        }
        ver *v = av(t, e->vid);
        if (!v || v->end != LIVE || !v->row) continue; /* ended again in the commit, or erased */
        const fkev *a = e; /* back through the commit's own versions to the one before it */
        for (bool moved = true; moved && a->old != UINT64_MAX;) {
            moved = false;
            for (uint32_t j = 0; j < S->nfkev; j++)
                if (!S->fkev[j].parent && S->fkev[j].table == e->table && S->fkev[j].vid == a->old) {
                    a = &S->fkev[j];
                    moved = true;
                    break;
                }
        }
        val vals[MAX_COLS];
        if (decode_held(t, v, vals)) return fail("commit %llu: a row of table %s does not decode", sq, t->s.name);
        for (uint16_t q = 0; q < t->nlfk && !rc; q++) {
            uint8_t *k;
            size_t n;
            if (!afk_key(t, &t->lfk[q], vals, &k, &n)) continue;
            bool same = a->old != UINT64_MAX && a->k[q] && a->n[q] == n && !memcmp(a->k[q], k, n);
            if (!same && !afk_parent_live(S, &t->lfk[q], k, n))
                rc = fail("commit %llu: a row of table %s violates foreign key %s: its parent key is not live", sq, t->s.name,
                          t->lfk[q].name);
            free(k);
        }
    }
    fkev_clear(S);
    return rc;
}
static achk *checks_dup(const achk *c, uint16_t n)
{
    achk *d = xcalloc(n ? n : 1, sizeof *d);
    for (uint16_t i = 0; i < n; i++) {
        d[i] = c[i];
        d[i].text = xcalloc(c[i].len + 1, 1);
        memcpy(d[i].text, c[i].text, c[i].len);
    }
    return d;
}

static void checks_free(achk *c, uint16_t n)
{
    for (uint16_t i = 0; c && i < n; i++) free(c[i].text);
    free(c);
}

static int apply_op(state *S, const op *o, uint64_t seq)
{
    if (o->code == 13) return 0; /* WRITER_KEY: keys, not data (decode_body follows it) */
    if (o->code == 39) { /* format 2 (docs/format-2-step.md): FORMAT_STEP, once in a log, from format 1 */
        if (S->format >= o->purge_before)
            return fail("commit %llu: a FORMAT_STEP to format %llu, the log at format %u already", (unsigned long long)seq,
                        (unsigned long long)o->purge_before, S->format ? S->format : 1u);
        S->format = (uint8_t)o->purge_before;
        return 0;
    }
    if (o->code == 20 || o->code == 21) return apply_view_op(S, o, seq); /* P2 S7 */
    if (o->code >= 30 && o->code <= 32) return apply_enum_op(S, o, seq); /* F3g */
    if (o->code >= 33 && o->code <= 37) return apply_role_op(S, o, seq); /* L */
    if (o->code == 1) {
        if (o->table != S->nt) return fail("commit %llu: table id out of sequence", (unsigned long long)seq);
        if (enum_cols_live(S, o->sch, seq)) return -1; /* F3g: each ENUM column a live type's */
        S->t = xrealloc(S->t, S->nt + 1, sizeof *S->t);
        memset(&S->t[S->nt], 0, sizeof S->t[S->nt]);
        S->t[S->nt].s = *o->sch;
        S->t[S->nt].created_at = seq;
        S->t[S->nt].pkx = pk_index(o->sch);
        S->t[S->nt].s.raw = xcalloc(o->sch->rawlen, 1);
        memcpy(S->t[S->nt].s.raw, o->sch->raw, o->sch->rawlen);
        S->t[S->nt].vers = xcalloc(4, sizeof(aver)); /* F1: version 1, the CREATE's */
        S->t[S->nt].nvers = 1;
        schema s1 = *o->sch; /* the version's own raw bytes */
        s1.raw = xcalloc(o->sch->rawlen, 1);
        memcpy(s1.raw, o->sch->raw, o->sch->rawlen);
        aver_first(&S->t[S->nt].vers[0], &s1);
        for (uint32_t i = 0; i < S->nt; i++)
            if (!S->t[i].dropped_at && strcmp(S->t[i].s.name, o->sch->name) == 0)
                return fail("commit %llu: duplicate table", (unsigned long long)seq);
        for (uint32_t i = 0; i < S->nv; i++) /* P2 S7: one name space for the live tables and views */
            if (!S->v[i].dropped_at && strcmp(S->v[i].name, o->sch->name) == 0)
                return fail("commit %llu: table %s takes a live view's name", (unsigned long long)seq, o->sch->name);
        for (uint32_t i = 0; i < S->nsq; i++) /* F2a-2: and the sequences' */
            if (!S->sq[i].dropped_at && strcmp(S->sq[i].name, o->sch->name) == 0)
                return fail("commit %llu: table %s takes a live sequence's name", (unsigned long long)seq, o->sch->name);
        S->nt++;
        return 0;
    }
    if (o->code >= 24 && o->code <= 27) return apply_seq_op(S, o, seq); /* F2a-2 */
    if (o->code == 23) { /* COLUMN_DEFAULTS (F2a): its CREATE's, in its commit (the header's rule); each a write default */
        if (o->table >= S->nt || S->t[o->table].created_at != seq)
            return fail("commit %llu: COLUMN_DEFAULTS of a table not created there", (unsigned long long)seq);
        table *t = &S->t[o->table];
        for (uint16_t k = 0; k < o->ncd; k++) {
            const acdef *d = &o->cd[k];
            if (d->kind == 1 && t->s.c[d->col].type == T_ENUM && /* F3g: a constant of an ENUM column a label of its type then */
                (!enum_live(S, t->s.c[d->col].eid) || le32(d->def) >= S->en[t->s.c[d->col].eid - 1].n))
                return fail("commit %llu: a DEFAULT of column %s is no label of its ENUM type", (unsigned long long)seq, t->s.c[d->col].name);
            t->ckind[d->col] = d->kind;
            if (d->kind == 1 || d->kind == 9) { /* F2c: a generated column's text, the table's own likewise */
                t->cdef[d->col] = xcalloc(d->def_len ? d->def_len : 1, 1);
                memcpy(t->cdef[d->col], d->def, d->def_len);
                t->cdef_len[d->col] = d->def_len;
            }
            t->has_wdef[d->col] = d->kind != 9; /* F2c: a generated column has no DEFAULT */
            if (d->kind >= 6 && d->kind <= 8) { /* F2a-2: a sequence's: an IDENTITY's made in this commit, unowned, becomes the column's */
                aseq *q = d->seq < S->nsq ? &S->sq[d->seq] : NULL;
                bool ident = d->kind != 8;
                if (!q || q->dropped_at || (ident && (q->created_at != seq || q->owner != UINT32_MAX)))
                    return fail("commit %llu: a column DEFAULT of a sequence that is not %s", (unsigned long long)seq,
                                ident ? "made with its table" : "live");
                if (ident) {
                    q->owner = o->table;
                    q->owner_pos = d->col;
                }
                t->wkind[d->col] = d->kind;
                t->wseqid[d->col] = d->seq;
                t->cseq[d->col] = d->seq;
            }
        }
        if (gen_bind_all(t, seq)) return -1; /* F2c: each generated column's text binds against the CREATE's schema */
        return 0;
    }
    if (o->code == 28) { /* TABLE_CHECKS (F2b-1): its CREATE's, in its commit (the header's rule); each binds against its schema */
        if (o->table >= S->nt || S->t[o->table].created_at != seq)
            return fail("commit %llu: TABLE_CHECKS of a table not created there", (unsigned long long)seq);
        table *t = &S->t[o->table];
        for (uint16_t k = 0; k < o->nck; k++) {
            struct ab_check *c = NULL;
            if (ck_bind_text(&t->s, o->ck[k].text, o->ck[k].len, &c, seq, o->ck[k].name)) return -1;
            ab_check_free(c);
        }
        checks_free(t->ck0, t->nck0);
        t->ck0 = checks_dup(o->ck, o->nck);
        t->nck0 = o->nck;
        live_rebuild(t);
        return 0;
    }
    if (o->code == 40) { /* format 2: TABLE_KEY_NAME, version 1's key named, its default too (f2keys Q2: every keyed CREATE of a
                          * version-4 commit names it, the header's rule) */
        if (o->table >= S->nt || S->t[o->table].created_at != seq)
            return fail("commit %llu: TABLE_KEY_NAME of a table not created there", (unsigned long long)seq);
        table *t = &S->t[o->table];
        if (!t->s.npk || t->kname0[0])
            return fail("commit %llu: TABLE_KEY_NAME of table %s: keyless, or twice", (unsigned long long)seq, t->s.name);
        snprintf(t->kname0, sizeof t->kname0, "%s", o->aname);
        return 0;
    }
    if (o->code == 29) { /* TABLE_FKS (F2b-2): its CREATE's, in its commit (the header's rule); each by the catalog's rules */
        if (o->table >= S->nt || S->t[o->table].created_at != seq)
            return fail("commit %llu: TABLE_FKS of a table not created there", (unsigned long long)seq);
        table *t = &S->t[o->table];
        for (uint16_t k = 0; k < o->nfk; k++) {
            if (afk_def(S, t, o->table, &o->fk[k], seq)) return -1;
            if (live_find(t, o->fk[k].name) >= 0)
                return fail("commit %llu: a FOREIGN KEY named as a CHECK of table %s", (unsigned long long)seq, t->s.name);
        }
        free(t->fk0);
        t->fk0 = xcalloc(o->nfk, sizeof *t->fk0);
        memcpy(t->fk0, o->fk, (size_t)o->nfk * sizeof *t->fk0);
        t->nfk0 = o->nfk;
        lfk_rebuild(t);
        return 0;
    }
    if (o->code == 22) { /* ALTER_TABLE (F1): live; its kind's rules on the current version; the next version */
        if (o->table >= S->nt) return fail("commit %llu: ALTER TABLE of an unknown table", (unsigned long long)seq);
        table *t = &S->t[o->table];
        if (t->dropped_at) return fail("commit %llu: ALTER TABLE of table %s, dropped", (unsigned long long)seq, t->s.name);
        if (t->nvers >= 256) return fail("commit %llu: table %s past 256 schema versions", (unsigned long long)seq, t->s.name);
        const aver *cur = &t->vers[t->nvers - 1];
        aver nv;
        if (o->akind == 1 && o->acol.type == T_ENUM && !enum_live(S, o->acol.eid)) /* F3g: an ADD names a live type */
            return fail("commit %llu: ADD COLUMN %s of an ENUM type that is not live", (unsigned long long)seq, o->acol.name);
        if (o->akind == 1 && o->acol.type == T_ENUM && o->has_def && le32(o->def) >= S->en[o->acol.eid - 1].n) /* F3g */
            return fail("commit %llu: ADD COLUMN %s with a DEFAULT that is no label of its ENUM type", (unsigned long long)seq, o->acol.name);
        if (o->akind == 7 && o->acol.type == T_ENUM && (!enum_live(S, o->acol.eid) || le32(o->def) >= S->en[o->acol.eid - 1].n))
            return fail("commit %llu: SET DEFAULT that is no label of its ENUM type", (unsigned long long)seq);
        if (alter_next(cur, o, &nv, seq, t->has_wdef)) return -1;
        int cc = o->akind == 1 || o->akind == 3 ? -1 : cur->at[o->apos]; /* the column it names (live: alter_next) */
        int rc = 0;
        if ((o->akind == 7 || o->akind == 8 || o->akind == 10) && t->ckind[o->apos] == 9) /* F2c: no DEFAULT */
            rc = fail("commit %llu: a DEFAULT of generated column %s of table %s", (unsigned long long)seq, t->s.c[cc].name, t->s.name);
        if (!rc && (o->akind == 2 || o->akind == 4)) { /* F2c: a generated column's text holds its column's name: RESTRICT */
            const char *gn = NULL;
            if (gen_naming(t, t->s.c[cc].name, cc, &gn)) rc = fail("commit %llu: a generated column's text does not lex", (unsigned long long)seq);
            else if (gn)
                rc = fail("commit %llu: a rename or drop of column %s of table %s, which generated column %s names",
                          (unsigned long long)seq, t->s.c[cc].name, t->s.name, gn);
        }
        if (o->akind == 1 || o->akind == 4) { /* a live view reading the table that holds the name: an ADD's column could
                                                 capture its reference, a DROP's leave it unbound */
            const char *nm = o->akind == 1 ? o->acol.name : t->s.c[cc].name;
            const aview *named = NULL;
            rc = view_holding(S, o->table, nm, &named, seq);
            if (!rc && named)
                rc = fail("commit %llu: %s COLUMN %s of table %s, which view %s reads and names", (unsigned long long)seq,
                          o->akind == 1 ? "ADD" : "DROP", nm, t->s.name, named->name);
        }
        for (uint32_t k = 0; !rc && o->akind == 4 && k < t->nidx; k++) /* F1 stage 4: no index names a dropped column */
            for (int j = 0; !rc && j < t->idx[k].ncols; j++)
                if (t->idx[k].cols[j] == cc)
                    rc = fail("commit %llu: DROP COLUMN of a column index %s names", (unsigned long long)seq, t->idx[k].name);
        if (!rc && (o->akind == 2 || o->akind == 4)) { /* F2b-1: a CHECK holds its column's name as written: RESTRICT */
            for (uint16_t q = 0; !rc && q < t->nlck; q++) {
                char err[128];
                int has = ab_names(t->lck[q].text, t->lck[q].len, t->s.c[cc].name, err, sizeof err);
                if (has)
                    rc = fail("commit %llu: a rename or drop of column %s of table %s, which CHECK %s names", (unsigned long long)seq,
                              t->s.c[cc].name, t->s.name, t->lck[q].name);
            }
        }
        if (!rc && o->akind == 11) { /* F2b-1: ADD CHECK: a free name, within the limits, binding, every live row passing */
            uint32_t bytes = 0;
            for (uint16_t q = 0; q < t->nlck; q++) bytes += t->lck[q].len;
            struct ab_check *ac = NULL;
            if (live_find(t, o->ck->name) >= 0) rc = fail("commit %llu: ADD CHECK of a name table %s has", (unsigned long long)seq, t->s.name);
            else if (t->nlck >= MAX_CHECKS || o->ck->len > MAX_CHECK_TEXT - bytes)
                rc = fail("commit %llu: ADD CHECK past table %s's limits", (unsigned long long)seq, t->s.name);
            else rc = ck_bind_text(&t->s, o->ck->text, o->ck->len, &ac, seq, o->ck->name);
            for (uint64_t vid = av_skip(t, 0); !rc && vid < t->n; vid = av_skip(t, vid + 1)) {
                ver *v = av(t, vid);
                if (!v || v->end != LIVE || !v->row) continue; /* an erased row's payload is gone */
                val vals[MAX_COLS];
                ab_val abv[MAX_COLS];
                char err[256];
                if (decode_held(t, v, vals)) {
                    rc = fail("commit %llu: a live row of table %s does not decode", (unsigned long long)seq, t->s.name);
                    break;
                }
                for (int q = 0; q < t->s.ncols; q++)
                    abv[q] = (ab_val){.i = vals[q].i, .s = vals[q].s, .len = vals[q].len, .null = vals[q].null, .wide = vals[q].wide, .hi = vals[q].hi};
                int hv = ab_check_eval(ac, abv, err, sizeof err);
                if (hv <= 0)
                    rc = fail("commit %llu: ADD CHECK %s of table %s, which a live row %s", (unsigned long long)seq, o->ck->name,
                              t->s.name, hv < 0 ? "fails to evaluate" : "violates");
            }
            ab_check_free(ac);
        }
        if (!rc && o->akind == 12 && live_find(t, o->aname) < 0)
            rc = fail("commit %llu: DROP CHECK %s, which table %s does not have", (unsigned long long)seq, o->aname, t->s.name);
        if (!rc && o->akind == 13) { /* F2b-2: ADD FK: a free name, within the limit, the catalog's rules, every live row */
            if (live_find(t, o->fk->name) >= 0 || lfk_find(t, o->fk->name) >= 0)
                rc = fail("commit %llu: ADD FOREIGN KEY of a name table %s has", (unsigned long long)seq, t->s.name);
            else if (t->nlfk >= MAX_FKS)
                rc = fail("commit %llu: ADD FOREIGN KEY past table %s's limit", (unsigned long long)seq, t->s.name);
            else if (!(rc = afk_def(S, t, o->table, o->fk, seq)))
                rc = afk_rows(S, t, o->fk, seq);
        }
        if (!rc && o->akind == 14 && lfk_find(t, o->aname) < 0)
            rc = fail("commit %llu: DROP FOREIGN KEY %s, which table %s does not have", (unsigned long long)seq, o->aname, t->s.name);
        for (uint16_t q = 0; !rc && o->akind == 4 && q < t->nlfk; q++) /* F2b-2: DROP COLUMN of an FK's column: RESTRICT */
            for (uint8_t c = 0; c < t->lfk[q].ncols; c++)
                if (t->lfk[q].cols[c] == o->apos) {
                    rc = fail("commit %llu: DROP COLUMN of a column foreign key %s names", (unsigned long long)seq, t->lfk[q].name);
                    break;
                }
        if (!rc && o->akind == 11 && lfk_find(t, o->ck->name) >= 0) /* one name space */
            rc = fail("commit %llu: ADD CHECK of a name a FOREIGN KEY of table %s has", (unsigned long long)seq, t->s.name);
        if (!rc && (o->akind == 2 || o->akind == 3)) {
            if (view_naming(S, 1, o->table)) /* a rename: RESTRICT, as DROP is */
                rc = fail("commit %llu: a rename of table %s, which a live view names", (unsigned long long)seq, t->s.name);
            else if (o->akind == 3 && name_live(S, o->aname))
                rc = fail("commit %llu: RENAME TO a live name", (unsigned long long)seq);
        }
        /* F1 stage 4: SET NOT NULL, every live row reading a value there as the table reads it now (one older than the
         * column's ADD reads its missing value) */
        for (uint64_t vid = av_skip(t, 0); !rc && o->akind == 5 && vid < t->n; vid = av_skip(t, vid + 1)) {
            ver *v = av(t, vid);
            if (!v || v->end != LIVE || !v->row) continue;
            val vals[MAX_COLS];
            if (decode_held(t, v, vals)) rc = fail("commit %llu: a live row of table %s does not decode", (unsigned long long)seq, t->s.name);
            else if (vals[cc].null)
                rc = fail("commit %llu: SET NOT NULL of column %s of table %s, which a live row holds NULL", (unsigned long long)seq,
                          t->s.c[cc].name, t->s.name);
        }
        /* format 2: ADD PRIMARY KEY, every live row's key present and unique (a map of the new key over the live rows, which
         * becomes the table's at the install); DROP PRIMARY KEY, no live FOREIGN KEY referencing the table (PostgreSQL's 2BP01) */
        aidx npkx;
        memset(&npkx, 0, sizeof npkx);
        bool new_pkx = !rc && (o->akind == 15 || o->akind == 16);
        if (new_pkx) npkx = pk_index(&nv.s);
        for (uint64_t vid = av_skip(t, 0); !rc && o->akind == 15 && vid < t->n; vid = av_skip(t, vid + 1)) {
            ver *v = av(t, vid);
            if (!v || v->end != LIVE || !v->row) continue;
            val vals[MAX_COLS];
            if (decode_held(t, v, vals)) {
                rc = fail("commit %llu: a live row of table %s does not decode", (unsigned long long)seq, t->s.name);
                break;
            }
            for (int k = 0; !rc && k < nv.s.npk; k++)
                if (vals[nv.s.key[k]].null)
                    rc = fail("commit %llu: ADD PRIMARY KEY of table %s, a live row NULL in its key", (unsigned long long)seq, t->s.name);
            if (!rc && uk_add(t, &npkx, vals, vid, seq)) rc = -1; /* two live rows of one key */
        }
        if (!rc && o->akind == 16 && afk_referenced(S, o->table))
            rc = fail("commit %llu: DROP PRIMARY KEY of table %s, which a live FOREIGN KEY references", (unsigned long long)seq, t->s.name);
        if (rc && npkx.uk) uk_free(npkx.uk);
        if (!rc) rc = alter_state(o, cur->npos, t->missing, t->missing_text, t->has_wdef);
        if (!rc && (o->akind == 4 || o->akind == 7 || o->akind == 8 || o->akind == 10)) t->wkind[o->apos] = 0; /* F2a-2 */
        if (!rc && o->akind == 4) seq_drop_owned(S, o->table, o->apos, seq); /* an IDENTITY's sequence with its column */
        if (rc) {
            free(nv.s.raw);
            free(nv.def);
            free(nv.ctext); /* F2b-1 */
            return rc;
        }
        for (uint32_t k = 0; k <= t->nidx; k++) { /* the indexes and the primary key, carried by position (F1 stage 4) */
            aidx *x = k < t->nidx ? &t->idx[k] : &t->pkx;
            for (int j = 0; j < x->ncols; j++) x->cols[j] = (uint16_t)nv.at[cur->pos[x->cols[j]]];
        }
        if (new_pkx) { /* format 2: the key the ADD made (its map over the live rows) or the DROP's none */
            if (t->pkx.uk) uk_free(t->pkx.uk);
            t->pkx = npkx;
        }
        t->vers = xrealloc(t->vers, t->nvers + 1, sizeof *t->vers);
        nv.since = seq;
        t->vers[t->nvers] = nv;
        t->nvers++;
        free(t->s.raw);
        t->s = nv.s;
        t->s.raw = xcalloc(nv.s.rawlen, 1);
        memcpy(t->s.raw, nv.s.raw, nv.s.rawlen);
        live_rebuild(t); /* F2b-1: the live CHECKs, each bound again against the new schema when a row needs it */
        gen_unbind(t); /* F2c: likewise the generated columns */
        lfk_rebuild(t); /* F2b-2: the live FOREIGN KEYs (the counts made again at their next use) */
        return 0;
    }
    if (o->code == 19) { /* DROP_TABLE: live, not kept FOREVER (its op 16 first); every live version ends, one by one */
        if (o->table >= S->nt) return fail("commit %llu: DROP of an unknown table", (unsigned long long)seq);
        table *t = &S->t[o->table];
        if (t->dropped_at || t->retention == UINT64_MAX)
            return fail("commit %llu: DROP of table %s, dropped already or kept FOREVER", (unsigned long long)seq, t->s.name);
        const aview *n = view_naming(S, 1, o->table); /* P2 S7: RESTRICT */
        if (n) return fail("commit %llu: DROP of table %s, which view %s names", (unsigned long long)seq, t->s.name, n->name);
        if (afk_referenced(S, o->table)) /* F2b-2: RESTRICT */
            return fail("commit %llu: DROP of table %s, which a live foreign key references", (unsigned long long)seq, t->s.name);
        for (uint64_t vid = av_skip(t, 0); vid < t->n; vid = av_skip(t, vid + 1)) {
            ver *v = av(t, vid);
            if (!v || v->end != LIVE) continue;
            v->end = seq;
            uk_end(t, vid);
            lt_sub(S->m.alg, &t->d, v->commit);
            lt_sub(S->m.alg, &S->glob, v->commit);
            t->live--;
        }
        if (t->live) return fail("commit %llu: DROP of table %s leaves live rows", (unsigned long long)seq, t->s.name);
        t->dropped_at = seq;
        t->live_nokey = 0;
        seq_drop_owned(S, o->table, UINT16_MAX, seq); /* F2a-2: its IDENTITYs' sequences */
        grants_end(&S->ro, 1, o->table); /* L: its grants end with it */
        return 0;
    }
    if ((o->code == 2 || o->code == 3 || o->code == 4 || o->code == 11 || o->code == 14 || o->code == 15 || o->code == 16) &&
        o->table < S->nt && S->t[o->table].dropped_at)
        return fail("commit %llu: op %u on table %s, dropped at commit %llu", (unsigned long long)seq, o->code,
                    S->t[o->table].s.name, (unsigned long long)S->t[o->table].dropped_at);
    if (o->code == 16) {
        if (o->table >= S->nt) return fail("commit %llu: SET_RETENTION of an unknown table", (unsigned long long)seq);
        S->t[o->table].retention = o->retention;
        return 0;
    }
    if (o->code == 14 || o->code == 15) {
        if (o->table >= S->nt) return fail("commit %llu: an index op on an unknown table", (unsigned long long)seq);
        table *t = &S->t[o->table];
        uint32_t p = 0;
        if (o->code == 15) {
            while (p < t->nidx && strcmp(t->idx[p].name, o->iname) != 0) p++;
            if (p == t->nidx) return fail("commit %llu: DROP INDEX of an index the table lacks", (unsigned long long)seq);
            uk_free(t->idx[p].uk);
            memmove(&t->idx[p], &t->idx[p + 1], (t->nidx - p - 1) * sizeof *t->idx);
            memset(&t->idx[--t->nidx], 0, sizeof *t->idx);
            return 0;
        }
        for (uint32_t i = 0; i < S->nt; i++)
            for (uint32_t j = 0; !S->t[i].dropped_at && j < S->t[i].nidx; j++) /* a dropped table's names are free */
                if (strcmp(S->t[i].idx[j].name, o->iname) == 0)
                    return fail("commit %llu: CREATE INDEX with a name in use", (unsigned long long)seq);
        if (!aidx_ok(&o->ix, t->s.ncols, S->format >= 2 ? 2 : 1) || !aidx_no_wide(&o->ix, &t->s) || t->nidx >= MAX_INDEXES)
            return fail("commit %llu: CREATE INDEX on a column the table lacks or a DECIMAL past 18 digits, or past the limit",
                        (unsigned long long)seq);
        while (p < t->nidx && strcmp(t->idx[p].name, o->iname) < 0) p++;
        memmove(&t->idx[p + 1], &t->idx[p], (t->nidx - p) * sizeof *t->idx);
        t->idx[p] = o->ix;
        memcpy(t->idx[p].name, o->iname, sizeof t->idx[p].name);
        t->idx[p].uk = NULL;
        t->nidx++;
        if (!(o->ix.flags & 1)) return 0;
        t->idx[p].uk = xcalloc(1, sizeof *t->idx[p].uk); /* from the rows live now */
        for (uint64_t vid = av_skip(t, 0); vid < t->n; vid = av_skip(t, vid + 1)) {
            const ver *v = av(t, vid);
            val vals[MAX_COLS];
            if (!v || v->end != LIVE || !v->row) continue;
            if (decode_held(t, v, vals)) return -1;
            if (uk_add(t, &t->idx[p], vals, vid, seq)) return -1;
        }
        return 0;
    }
    if (o->code == 18) { /* past the last, ending a segment before this commit, below every table's horizon */
        size_t lo = 0, hi = S->nstart;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (S->start_seq[mid] < o->purge_before + 1) lo = mid + 1;
            else hi = mid;
        }
        if (o->purge_before <= S->boundary || lo == S->nstart || S->start_seq[lo] != o->purge_before + 1)
            return fail("commit %llu: RETIRE's boundary is not past the last, or ends no log segment", (unsigned long long)seq);
        for (uint32_t i = 0; i < S->nt; i++)
            if (o->purge_before >= S->t[i].horizon)
                return fail("commit %llu: RETIRE's boundary is not below table %s's horizon", (unsigned long long)seq,
                            S->t[i].s.name);
        S->boundary = o->purge_before;
        return 0;
    }
    if (o->code == 10) return 0;
    if (o->code == 11) {
        if (o->table >= S->nt) return fail("commit %llu: COMPACT of unknown table", (unsigned long long)seq);
        table *t = &S->t[o->table];
        if (o->purge_before && o->purge_before < t->horizon)
            return fail("commit %llu: PURGE BEFORE moves the horizon back", (unsigned long long)seq);
        if (o->purge_before >= seq) return fail("commit %llu: PURGE BEFORE is not in the past", (unsigned long long)seq);
        if (o->purge_before) t->horizon = o->purge_before;
        return 0;
    }
    if (o->code == 17) { /* the retention honoured: a segment start at least the table's retention older */
        if (o->table >= S->nt) return fail("commit %llu: EXPIRE of an unknown table", (unsigned long long)seq);
        table *t = &S->t[o->table];
        size_t lo = 0, hi = S->nstart;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (S->start_seq[mid] < o->purge_before) lo = mid + 1;
            else hi = mid;
        }
        if (t->retention == UINT64_MAX) return fail("commit %llu: EXPIRE of a table kept FOREVER", (unsigned long long)seq);
        if (o->purge_before <= t->horizon) return fail("commit %llu: EXPIRE does not move the horizon", (unsigned long long)seq);
        if (lo == S->nstart || S->start_seq[lo] != o->purge_before)
            return fail("commit %llu: EXPIRE names a commit that begins no log segment", (unsigned long long)seq);
        if (S->start_time[lo] > S->time || S->time - S->start_time[lo] < t->retention)
            return fail("commit %llu: EXPIRE of history younger than the table's retention", (unsigned long long)seq);
        t->horizon = o->purge_before;
        return 0;
    }
    if (o->code == 12) {
        for (uint32_t k = 0; k < o->n_erase; k++) {
            const erase_ent *en = &o->erase[k];
            if (en->table >= S->nt || en->vid >= S->t[en->table].n)
                return fail("commit %llu: ERASE names an unknown version", (unsigned long long)seq);
            ver *v = av(&S->t[en->table], en->vid);
            if (!v && en->vid < S->t[en->table].floor_n) { /* ended below the floor (FLOOR): dropped there, unknowable */
                S->erase_below_floor++;
                continue;
            }
            if (!v) return fail("commit %llu: ERASE names an unknown version", (unsigned long long)seq);
            if (memcmp(v->commit, en->commit, 32) != 0 || v->end == LIVE)
                return fail("commit %llu: invalid ERASE entry", (unsigned long long)seq);
            if (v->payload)
                return fail("erasure incomplete: the payload of erased version %llu of table %s is still in the log",
                            (unsigned long long)en->vid, S->t[en->table].s.name);
            v->stub = true;
        }
        if (o->n_rer && apply_role_erase(S, o, seq)) return -1; /* L stage 2: its role entries */
        S->last_erase = seq;
        for (uint32_t ti = 0; ti < S->nt; ti++) fkc_free(&S->t[ti]); /* F2b-2: an erased row blocks nothing: counted again */
        S->fk_erase_op = o;
        return 0;
    }
    if (o->table >= S->nt) return fail("commit %llu: unknown table %u", (unsigned long long)seq, o->table);
    table *t = &S->t[o->table];
    if (o->code == 3 || o->code == 4) {
        ver *dv = av(t, o->vid);
        if (!dv || dv->end != LIVE || memcmp(dv->commit, o->commit, 32) != 0)
            return fail("commit %llu: delete precondition fails", (unsigned long long)seq);
        if (!dv->row && t->live_nokey) t->live_nokey--;
        dv->end = seq;
        fkev_end(S, t, o->table, o->vid, o->code == 4, o->new_vid); /* F2b-2: its keys before its row goes */
        uk_end(t, o->vid);
        t->live--;
        lt_sub(S->m.alg, &t->d, o->commit);
        lt_sub(S->m.alg, &S->glob, o->commit);
    }
    if (o->code == 2 || o->code == 4) {
        uint64_t vid = o->code == 2 ? o->vid : o->new_vid;
        const uint8_t *cm = o->code == 2 ? o->commit : o->new_commit;
        if (vid != t->n) return fail("commit %llu: version id out of sequence", (unsigned long long)seq);
        val vals[MAX_COLS];
        if (!o->redacted) {
            uint8_t chk[32];
            row_commit(o->table, o->salt, o->row, o->row_len, chk);
            if (memcmp(chk, cm, 32) != 0) return fail("commit %llu: payload does not match its commitment", (unsigned long long)seq);
            if (decode_row(&t->s, o->row, o->row_len, vals)) return -1;
            if (enum_row(S, &t->s, vals, seq)) return -1; /* F3g: each ENUM value a label then */
            if (gen_row(t, vals, seq)) return -1; /* F2c: its generated columns, as the writer computed them */
            if (ck_row(t, vals, seq)) return -1; /* F2b-1: its table's CHECKs, as the writer evaluated them */
            S->payload_rows++;
        }
        ver *v = av_need(t, t->n); /* zeroed, live, held */
        memcpy(v->commit, cm, 32);
        v->begin = seq;
        v->end = LIVE;
        v->payload = !o->redacted;
        v->redacted = o->redacted;
        if (o->redacted) t->live_nokey++;
        if (!o->redacted) { /* the unique indexes, then the row kept while it is live */
            for (uint32_t x = 0; x < t->nidx; x++)
                if (t->idx[x].uk && uk_add(t, &t->idx[x], vals, vid, seq)) return -1;
            if (uk_add(t, &t->pkx, vals, vid, seq)) return -1; /* F4: the primary key's */
            fkc_row(t, vals, +1); /* F2b-2: its FK keys counted */
            if (o->code == 2) fkev_insert(S, t, o->table, vid); /* an op 4's new side: fkev_end's event, with the old keys */
            v->row = xcalloc(o->row_len, 1);
            memcpy(v->row, o->row, o->row_len);
            v->row_len = o->row_len;
        }
        if (!o->redacted && t->s.subject >= 0) {
            const val *sv = &vals[t->s.subject];
            v->has_subj = true;
            v->subj_i = sv->i;
            v->subj_len = sv->len;
            if (sv->len) {
                v->subj_s = xcalloc(sv->len, 1);
                memcpy(v->subj_s, sv->s, sv->len);
            }
        }
        t->live++;
        lt_add(S->m.alg, &t->d, cm);
        lt_add(S->m.alg, &S->glob, cm);
    }
    return 0;
}

/* ---- tagged log segments, read by design.md §3 ("Tagged, preallocated segments") -------- */

/* format 1 (the user's decision of 2026-11-15) has tagged segments alone: one not tagged is the last segment's zeros
 * (a new segment whose header never landed: no frame), else the untagged format of before the tagged log, refused
 * by name, else damage */
static int untagged_seg(const uint8_t *b, size_t n, bool last, const char *name)
{
    if (later_magic(b, n, "ILT1"))
        return fail("log segment %s: a tagged segment of a later format (%.4s), written by a later imagedb, which "
                    "format 1 (ILT1) does not read", name, (const char *)b);
    if (n >= 4 && le32(b) == 0x32474C49u) /* an untagged segment begins with its first frame */
        return fail("log segment %s: an untagged segment, written by an imagedb before the tagged log (2026-10-27), "
                    "which format 1 does not read", name);
    if (last && all_zero(b, n)) return 0;
    return fail("log corrupt: segment %s: neither tagged nor the last segment's zeros", name);
}

enum { TS_SEC = 512, TS_PAY = 504 };
#define TS_TOP (1ull << 63)
enum { TAIL_END = 0, TAIL_TORN = 1, TAIL_DAMAGED = 2 };

static bool tagged_seg(const uint8_t *b, size_t n) { return n >= 4 && memcmp(b, "ILT1", 4) == 0; }

typedef struct tsread {
    const uint8_t *b;
    uint64_t nsec;
    uint64_t sec; /* the sector being read */
    size_t at;    /* payload bytes of it used up (TS_PAY: all) */
    uint64_t g;   /* its group's tag */
} tsread;

static bool ts_zero(const tsread *r, uint64_t s) { return s < r->nsec && all_zero(r->b + s * TS_SEC, TS_SEC); }
static uint64_t ts_tag(const tsread *r, uint64_t s) { return le64(r->b + s * TS_SEC); }

/* n payload bytes of group r->g to dst: 0, or TAIL_TORN (a zero sector or the end of the file on
 * the way), or -1 (a sector there carries another tag). */
static int ts_take(tsread *r, uint8_t *dst, size_t n)
{
    for (; n;) {
        if (r->at == TS_PAY) {
            if (r->sec + 1 >= r->nsec || ts_zero(r, r->sec + 1)) return TAIL_TORN;
            if (ts_tag(r, r->sec + 1) != r->g) return -1;
            r->sec++;
            r->at = 0;
        }
        size_t k = TS_PAY - r->at < n ? TS_PAY - r->at : n;
        memcpy(dst, r->b + r->sec * TS_SEC + 8 + r->at, k);
        r->at += k;
        dst += k;
        n -= k;
    }
    return 0;
}

/* After a torn group t: every later sector zero, or t's own (tag t, landed out of order). A later
 * group would mean t had been flushed, so t is damage, not a tear. */
static int ts_rest(const tsread *r, uint64_t from, uint64_t t, const char *name)
{
    for (uint64_t s = from; s < r->nsec; s++)
        if (!ts_zero(r, s) && ts_tag(r, s) != t)
            return fail("log corrupt: in segment %s a write follows a torn one, which was therefore flushed", name);
    return TAIL_TORN;
}

/* A tagged segment's frames, back to back, into *out (*len bytes): the form the frame rules then
 * read. The verdict for what follows them: TAIL_END, TAIL_TORN, TAIL_DAMAGED, or -1 (fail called). */
static int untag(const uint8_t *b, size_t n, uint64_t first, const char *name, uint8_t **out, size_t *len)
{
    *out = NULL;
    *len = 0;
    if (n < TS_SEC || n % TS_SEC) return fail("log corrupt: segment %s: a tagged segment's size is not a multiple of 512", name);
    if (le32(b + 4) > 1 && a_crc32c(b, 16) == le32(b + 16)) /* its header whole, at a later version */
        return fail("log segment %s: tagged segment version %u, written by a later imagedb, which format 1 (version 1) "
                    "does not read", name, le32(b + 4));
    if (le32(b + 4) != 1 || le64(b + 8) != first || a_crc32c(b, 16) != le32(b + 16) || !all_zero(b + 20, TS_SEC - 20))
        return fail("log corrupt: segment %s: a malformed tagged header", name);
    uint8_t *o = xcalloc(n, 1);
    size_t w = 0;
    tsread r = {.b = b, .nsec = n / TS_SEC};
    uint64_t want = first, ended = 0; /* ended: the tag of the group that ended last */
    int v = TAIL_END;
    bool done = false;
    for (uint64_t s = 1; !done;) {
        /* between groups, at sector s: the first non-zero sector from here decides */
        uint64_t nz = s;
        while (nz < r.nsec && ts_zero(&r, nz)) nz++;
        if (nz == r.nsec) break; /* only the fill: the end */
        uint64_t t = ts_tag(&r, nz);
        if (nz == s && want < TS_TOP && t == (want | TS_TOP)) {
            r.sec = s;
            r.at = 0;
            r.g = want;
        } else {
            done = true;
            if (ended && t == ended) v = ts_rest(&r, nz + 1, ended, name); /* a later part of it landed, an earlier not */
            else if (nz > s && t == want) v = ts_rest(&r, nz + 1, want, name); /* its first sector never landed */
            else
                v = fail("log corrupt: segment %s: sector %llu carries a tag no write there could have", name,
                         (unsigned long long)nz);
            break;
        }
        while (!done) { /* group r.g, frame by frame */
            uint8_t h[16];
            int k = ts_take(&r, h, 16);
            uint32_t blen = k ? 0 : le32(h + 4);
            if (!k && (le32(h) != 0x32474C49u || a_crc32c(h, 12) != le32(h + 12) || blen > MAX_FRAME)) k = -1;
            if (!k && blen > n) k = TAIL_TORN; /* longer than the file: it cannot be all there */
            if (!k) {
                memcpy(o + w, h, 16);
                k = ts_take(&r, o + w + 16, blen);
            }
            if (k) {
                done = true;
                v = k == TAIL_TORN ? ts_rest(&r, r.sec + 1, r.g, name)
                                   : fail("log corrupt: segment %s: a malformed frame or a foreign sector after commit %llu",
                                          name, (unsigned long long)(want - 1));
                break;
            }
            if (a_crc32c(o + w + 16, blen) != le32(h + 8)) { /* every sector of it there */
                bool zeros = r.at == TS_PAY || all_zero(b + r.sec * TS_SEC + 8 + r.at, TS_PAY - r.at);
                for (uint64_t z = r.sec + 1; zeros && z < r.nsec; z++) zeros = ts_zero(&r, z);
                done = true;
                v = zeros ? TAIL_DAMAGED : fail("log corrupt: checksum mismatch in segment %s, data after it", name);
                break;
            }
            if (blen < 109 || le64(o + w + 16 + 5) != want) {
                done = true;
                v = fail("log corrupt: segment %s: the frame after commit %llu is not the next commit", name,
                         (unsigned long long)(want - 1));
                break;
            }
            w += 16 + blen;
            want++;
            /* the group goes on after it, or ended: only zeros to the end of its sector, or, at a sector's
             * end, no sector of the group next */
            if (r.at < TS_PAY && !all_zero(b + r.sec * TS_SEC + 8 + r.at, TS_PAY - r.at)) continue;
            if (r.at == TS_PAY && r.sec + 1 < r.nsec && !ts_zero(&r, r.sec + 1) && ts_tag(&r, r.sec + 1) == r.g) continue;
            ended = r.g;
            s = r.sec + 1;
            break;
        }
    }
    if (v < 0) {
        free(o);
        return -1;
    }
    *out = o;
    *len = w;
    return v;
}

static int cmp_seg(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

/* log/: every entry must be "<20 digits>.ilg", a regular file (no symlinks). */
static int list_segments(int dirfd, int *logfd, uint64_t **out, size_t *n)
{
    *out = NULL;
    *n = 0;
    *logfd = openat(dirfd, "log", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (*logfd < 0) return fail("log/: %s", errno == ELOOP ? "refusing to follow a symbolic link" : strerror(errno));
    int dfd = dup(*logfd);
    DIR *d = dfd >= 0 ? fdopendir(dfd) : NULL;
    if (!d) {
        if (dfd >= 0) close(dfd);
        return fail("log/: cannot list the directory");
    }
    size_t cap = 0;
    uint64_t *v = NULL;
    struct dirent *de;
    int rc = 0;
    for (;;) {
        errno = 0;
        if (!(de = readdir(d))) {
            if (errno) rc = fail("log/: cannot list the directory: %s", strerror(errno));
            break;
        }
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        const char *nm = de->d_name;
        uint64_t first = 0;
        /* a redaction rewrite's temporary <segment>.ilg.tmp: the segment stays authoritative until
         * the rename, and a writable engine open removes a leftover one */
        bool tmp = strlen(nm) == 28 && strcmp(nm + 24, ".tmp") == 0;
        bool ok = (strlen(nm) == 24 || tmp) && strncmp(nm + 20, ".ilg", 4) == 0;
        for (int i = 0; ok && i < 20; i++) {
            ok = nm[i] >= '0' && nm[i] <= '9' && first <= (UINT64_MAX - 9) / 10;
            first = first * 10 + (uint64_t)(nm[i] - '0');
        }
        struct stat st;
        if (tmp && ok && first != 0) {
            struct stat bs;
            char base[25];
            memcpy(base, nm, 24);
            base[24] = '\0';
            if (fstatat(*logfd, nm, &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(st.st_mode) ||
                fstatat(*logfd, base, &bs, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(bs.st_mode))
                rc = fail("log/: redaction temporary %s has no regular segment or is not regular", nm);
            if (rc) break;
            continue;
        }
        if (!ok || first == 0) rc = fail("unexpected file in log/: %s", nm);
        else if (fstatat(*logfd, nm, &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(st.st_mode))
            rc = fail("refusing to follow a symbolic link or special file in log/: %s", nm);
        if (rc) break;
        if (*n == cap) {
            cap = cap ? cap * 2 : 16;
            v = xrealloc(v, cap, sizeof *v);
        }
        v[(*n)++] = first;
    }
    closedir(d);
    if (rc) {
        free(v);
        return rc;
    }
    if (*n) qsort(v, *n, sizeof *v, cmp_seg);
    *out = v;
    return 0;
}

static bool publishes(const commit *c)
{
    for (uint32_t i = 0; i < c->nops; i++)
        if (c->ops[i].code == 10 || c->ops[i].code == 11 || c->ops[i].code == 12 || c->ops[i].code == 18) return true;
    return false;
}

/* The log is the concatenation of its segments. Layout rules: a segment
 * starts with the commit its name gives; a commit that publishes a manifest
 * is the last of its segment and every segment but the last ends with one;
 * only the last segment may be empty or end in a torn frame. */
/* DURABLE: "IMDBDUR1", u64 seq, the hash of commit seq, u32 flags (1: synced; 3: synced and strict,
 * fsynced before the commits it names were acknowledged), u32 0,
 * CRC32C of the first 56 bytes. The writer rewrites it in place, so a read that
 * fails the check is tried again before it counts as damage. */
static int load_durable(int dirfd, state *S)
{
    if (faccessat(dirfd, "DURABLE", F_OK, AT_SYMLINK_NOFOLLOW) != 0) return 0;
    for (int attempt = 0;; attempt++) {
        uint8_t *b;
        size_t n;
        if (read_file(dirfd, "DURABLE", &b, &n, 64)) return -1;
        uint32_t fl = n == 60 ? le32(b + 48) : 0;
        if (later_magic(b, n, "IMDBDUR1")) {
            int r = fail("DURABLE: %.8s, written by a later imagedb, which format 1 does not read", (const char *)b);
            free(b);
            return r;
        }
        bool ok = n == 60 && memcmp(b, "IMDBDUR1", 8) == 0 && a_crc32c(b, 56) == le32(b + 56) &&
                  (fl == 0 || fl == 1 || fl == 3) && le32(b + 52) == 0;
        if (ok) {
            S->dur_present = true;
            S->dur_seq = le64(b + 8);
            memcpy(S->dur_head, b + 16, 32);
            S->dur_synced = (fl & 1u) != 0;
            S->dur_strict = fl == 3;
        }
        free(b);
        if (ok || n == 0) return 0; /* empty: created by a writer that crashed before writing it */
        if (attempt == 4) return fail("DURABLE: malformed");
        struct timespec ts = {0, 1000 * 1000};
        nanosleep(&ts, NULL);
    }
}

static int replay(state *S, int dirfd, uint64_t *commits)
{
    uint8_t gen[32]; /* the genesis: the head before commit 1, and what DURABLE at commit 0 must name */
    {
        uint8_t g[24];
        memcpy(g, "IMDBGEN1", 8);
        memcpy(g + 8, S->m.db_id, 16);
        a_sha256(g, sizeof g, gen);
    }
    if (!S->floor) memcpy(S->head, gen, 32); /* past a cut the head is the floor's (floor_seed) */
    if (load_durable(dirfd, S)) return -1;
    if (S->dur_present && S->dur_seq == 0 && memcmp(S->dur_head, gen, 32) != 0)
        return fail("DURABLE names commit 0 with another hash: it belongs to another database");
    int logfd;
    uint64_t *segs;
    size_t nsegs;
    if (list_segments(dirfd, &logfd, &segs, &nsegs)) {
        if (logfd >= 0) close(logfd);
        return -1;
    }
    uint64_t last_time = S->floor_time;
    int rc = 0;
    for (size_t si = 0; !rc && si < nsegs; si++) {
        if (si + 1 < nsegs && segs[si + 1] - 1 <= S->floor) continue; /* below the floor, not yet cut */
        bool lastseg = si + 1 == nsegs, ended = false;
        char name[32];
        snprintf(name, sizeof name, "%020llu.ilg", (unsigned long long)segs[si]);
        uint8_t *log;
        size_t n, off = 0, frames = 0;
        if ((rc = read_file(logfd, name, &log, &n, MAX_OBJECT))) break;
        int tail = TAIL_END; /* a tagged segment: its frames, and the verdict for what follows them */
        if (tagged_seg(log, n)) {
            uint8_t *fr;
            size_t fl;
            tail = untag(log, n, segs[si], name, &fr, &fl);
            free(log);
            if (tail < 0) {
                rc = -1;
                break;
            }
            log = fr;
            n = fl;
        } else if ((rc = untagged_seg(log, n, lastseg, name))) { /* format 1: the last segment's zeros alone */
            free(log);
            break;
        }
        bool tail_left = tail != TAIL_END;
        while (!rc && (off < n || tail_left)) {
            size_t left = n - off;
            const uint8_t *f = log + off;
            bool torn = false, damaged = false;
            if (off >= n) { /* past a tagged segment's frames */
                torn = tail == TAIL_TORN;
                damaged = tail == TAIL_DAMAGED;
                tail_left = false;
            } else if (left < 16 || le32(f) != 0x32474C49u || a_crc32c(f, 12) != le32(f + 12)) {
                if (left >= 16 && !all_zero(f, left)) rc = fail("log corrupt: bad frame header in segment %s", name);
                else torn = true;
            } else if (le32(f + 4) > MAX_FRAME) {
                rc = fail("log corrupt: frame too large in segment %s", name);
            } else if (le32(f + 4) > left - 16) {
                torn = true;
            } else if (a_crc32c(f + 16, le32(f + 4)) != le32(f + 8)) {
                /* a complete frame at the very end: an append that never finished, or damage */
                if (all_zero(f + 16 + le32(f + 4), left - 16 - le32(f + 4))) damaged = true;
                else rc = fail("log corrupt: checksum mismatch in segment %s", name);
            }
            if (torn || damaged) {
                if (!lastseg) rc = fail("log corrupt: torn frame inside segment %s, which is not the last", name);
                else if (S->dur_present && S->dur_synced && S->dur_seq > S->seq)
                    rc = fail("log damaged: commit %llu was acknowledged as durable, but segment %s ends with a damaged or "
                              "incomplete frame after commit %llu", (unsigned long long)S->dur_seq, name, (unsigned long long)S->seq);
                else if (damaged && !(S->dur_present && S->dur_strict))
                    /* only a watermark fsynced before each acknowledgement (--durable-ack) shows that a
                     * complete frame past it never was one; any other may lag the log after a crash */
                    rc = fail("log damaged: the final frame of segment %s fails its checksum, and %s cannot show it was "
                              "never acknowledged (imagedb recover inspects it)", name,
                              S->dur_present ? "the DURABLE watermark (not strict)" : "no DURABLE watermark");
                else
                    snprintf(S->note, sizeof S->note, "torn tail in %s after commit %llu (the engine truncates it at the next "
                             "open)", name, (unsigned long long)S->seq);
                break;
            }
            if (rc) break;
            uint32_t blen = le32(f + 4);
            if (ended) {
                rc = fail("segment %s continues past a commit that publishes a manifest", name);
                break;
            }
            commit c;
            if ((rc = decode_body(f + 16, blen, &S->m, &S->K, &c))) {
                commit_free(&c);
                break;
            }
            S->sigs++;
            if (frames == 0 && c.seq != segs[si]) rc = fail("segment %s begins with commit %llu", name, (unsigned long long)c.seq);
            else if (c.seq != S->seq + 1) rc = fail("commit %llu out of sequence", (unsigned long long)c.seq);
            else if (memcmp(c.prev, S->head, 32) != 0) rc = fail("hash chain broken at commit %llu", (unsigned long long)c.seq);
            else if (c.time <= last_time) rc = fail("commit %llu: time not increasing", (unsigned long long)c.seq);
            if (!rc && frames == 0) { /* a segment's first commit: an EXPIRE may name it */
                if (S->nstart == S->capstart) {
                    S->capstart = S->capstart ? 2 * S->capstart : 64;
                    S->start_seq = xrealloc(S->start_seq, S->capstart, sizeof *S->start_seq);
                    S->start_time = xrealloc(S->start_time, S->capstart, sizeof *S->start_time);
                }
                S->start_seq[S->nstart] = c.seq;
                S->start_time[S->nstart++] = c.time;
            }
            S->time = c.time;
            /* format 2: the log versions monotone (the engine's rule): no 3 after the step, no 4 before it (past a cut S->format is F's manifest's) */
            if (!rc && c.lver != LOG_VERSION + 1 && S->format >= 2)
                rc = fail("commit %llu: log version %u after the FORMAT_STEP", (unsigned long long)c.seq, (unsigned)c.lver);
            if (!rc && c.lver == LOG_VERSION + 1 && S->format < 2 && !(c.nops == 1 && c.ops[0].code == 39))
                rc = fail("commit %llu: log version 4 before the FORMAT_STEP", (unsigned long long)c.seq);
            for (uint32_t i = 0; !rc && i < c.nops; i++) rc = apply_op(S, &c.ops[i], c.seq);
            if (!rc) rc = fk_commit_check(S, c.seq); /* F2b-2: referential integrity at the commit's end */
            else fkev_clear(S);
            uint8_t d[32];
            lt_digest(S->m.alg, &S->glob, d);
            if (!rc && memcmp(d, c.digest, 32) != 0)
                rc = fail("commit %llu: recorded state digest does not match the log", (unsigned long long)c.seq);
            if (!rc && c.seq == S->lake_seq) {
                /* GC keeps the generation this manifest replaced, none after an ERASE */
                bool erase = false;
                for (uint32_t i = 0; i < c.nops; i++) erase |= c.ops[i].code == 12;
                if (erase) memset(S->lake_prev_manifest, 0, 32);
                else memcpy(S->lake_prev_manifest, S->last_manifest, 32);
                for (uint32_t ti = 0; ti < S->nt; ti++) {
                    S->t[ti].d_at_lake = S->t[ti].d;
                    memcpy(S->t[ti].idx_at_lake, S->t[ti].idx, sizeof S->t[ti].idx);
                    S->t[ti].nidx_at_lake = S->t[ti].nidx;
                    S->t[ti].retention_at_lake = S->t[ti].retention;
                    S->t[ti].dropped_at_lake = S->t[ti].dropped_at;
                    S->t[ti].n_at_lake = S->t[ti].n;
                    S->t[ti].nvers_at_lake = S->t[ti].nvers;
                }
                S->boundary_at_lake = S->boundary;
                S->format_at_lake = S->format >= 2 ? 2 : 1;
                S->nv_at_lake = S->nv; /* P2 S7 */
                for (uint32_t k = 0; k < S->nen_lake; k++) aenum_free(&S->en_lake[k]); /* F3g: the types then */
                free(S->en_lake);
                S->en_lake = S->nen ? xcalloc(S->nen, sizeof *S->en_lake) : NULL;
                for (uint32_t k = 0; k < S->nen; k++) aenum_copy(&S->en_lake[k], &S->en[k]);
                S->nen_lake = S->nen;
                free(S->s5_lake); /* L: the roles and grants then, as the manifest's sections must be */
                free(S->s6_lake);
                free(S->o_lake);
                abuf e5 = {0}, e6 = {0}, eo = {0};
                uint8_t oh[32];
                roles_obj(&S->ro, &eo, oh);
                roles_enc(&S->ro, oh, &e5, &e6);
                S->s5_lake = e5.p, S->n5_lake = e5.n, S->s6_lake = e6.p, S->n6_lake = e6.n, S->o_lake = eo.p, S->no_lake = eo.n;
                free(S->sq_lake); /* F2a-2: the sequences' states at the lake snapshot */
                S->sq_lake = S->nsq ? xcalloc(S->nsq, sizeof *S->sq_lake) : NULL;
                if (S->nsq) memcpy(S->sq_lake, S->sq, S->nsq * sizeof *S->sq_lake);
                S->nsq_lake = S->nsq;
                for (uint32_t vi = 0; vi < S->nv; vi++) S->v[vi].dropped_at_lake = S->v[vi].dropped_at;
                memcpy(S->lake_digest, c.digest, 32);
                memcpy(S->lake_prev, c.prev, 32);
                for (uint32_t i = 0; i < c.nops; i++)
                    if (c.ops[i].manifest && memcmp(c.ops[i].manifest, S->lake_manifest, 32) == 0) S->lake_recorded = true;
                S->lake_prev_time = last_time; /* F5c: the commit before the lake's (FLOOR's when it is the first read) */
                S->lake_prev_time_known = true;
            }
            for (uint32_t i = 0; !rc && i < c.nops; i++) { /* history horizon as of the lake snapshot */
                const op *o = &c.ops[i];
                if ((o->code != 11 && o->code != 17) || c.seq > S->lake_seq) continue;
                table *t = &S->t[o->table]; /* apply_op checked it */
                if (o->purge_before > t->horizon_at_lake) t->horizon_at_lake = o->purge_before;
                if (o->code == 11 && o->purge_before > t->purged_at_lake) t->purged_at_lake = o->purge_before; /* EXPIRE purges nothing */
            }
            if (!rc) {
                if (S->dur_present && c.seq == S->dur_seq && memcmp(c.hash, S->dur_head, 32) != 0)
                    rc = fail("DURABLE names commit %llu with another hash: it belongs to a different history",
                              (unsigned long long)c.seq);
                for (int a = 0; a < S->anc_n; a++) /* what the anchor's records are checked against, after replay */
                    if (c.seq == le64(S->anc_rec[a] + 24)) {
                        S->anc_seen[a] = true;
                        memcpy(S->anc_hash_at[a], c.hash, 32);
                        S->anc_epoch_at[a] = c.epoch;
                    }
                memcpy(S->head, c.hash, 32);
                last_time = c.time;
                S->seq = c.seq;
                ended = publishes(&c);
                if (ended) { /* its manifest may stay as a keeper past the boundary (the objects check) */
                    for (uint32_t i = 0; i < c.nops; i++)
                        if (c.ops[i].manifest) {
                            if (S->npub == S->cappub) {
                                S->cappub = S->cappub ? 2 * S->cappub : 64;
                                S->pub_seq = xrealloc(S->pub_seq, S->cappub, sizeof *S->pub_seq);
                                S->pub_hash = xrealloc(S->pub_hash, S->cappub, sizeof *S->pub_hash);
                            }
                            S->pub_seq[S->npub] = c.seq;
                            memcpy(S->pub_hash[S->npub++], c.ops[i].manifest, 32);
                        }
                }
                for (uint32_t i = 0; i < c.nops; i++)
                    if (c.ops[i].manifest) {
                        memcpy(S->last_manifest, c.ops[i].manifest, 32);
                        uint8_t (*p)[32] = S->npin ? bsearch(c.ops[i].manifest, S->pin, S->npin, 32, cmp32) : NULL;
                        if (p) S->pin_at[p - S->pin] = c.seq;
                    }
            }
            commit_free(&c);
            off += 16 + (size_t)blen;
            frames++;
        }
        free(log);
        if (!rc && !lastseg && (frames == 0 || !ended))
            rc = fail("segment %s %s", name, frames ? "ends without a commit that publishes a manifest" : "is empty but not the last");
        if (!rc && lastseg && frames == 0 && segs[si] != S->seq + 1)
            rc = fail("empty last segment %s does not follow commit %llu", name, (unsigned long long)S->seq);
    }
    free(segs);
    close(logfd);
    if (rc) return rc;
    if (S->dur_present && S->dur_synced && S->dur_seq > S->seq)
        return fail("log damaged: commit %llu was acknowledged as durable, but the log ends at commit %llu",
                    (unsigned long long)S->dur_seq, (unsigned long long)S->seq);
    if (S->dur_present && !S->dur_synced && S->dur_seq > S->seq) {
        size_t used = strlen(S->note);
        snprintf(S->note + used, sizeof S->note - used, "%scommits %llu..%llu were written under --nosync and are not in "
                 "the log", used ? "; " : "", (unsigned long long)(S->seq + 1), (unsigned long long)S->dur_seq);
    }
    for (uint32_t ti = 0; ti < S->nt; ti++)
        for (uint64_t vid = av_skip(&S->t[ti], 0); vid < S->t[ti].n; vid = av_skip(&S->t[ti], vid + 1)) {
            const ver *v = av(&S->t[ti], vid);
            if (v && v->redacted && !v->stub)
                return fail("version %llu of table %s: redacted payload not authorised by any ERASE",
                            (unsigned long long)vid, S->t[ti].s.name);
        }
    if (S->ro.npending) /* L stage 2: a role's redacted name or verifier too */
        return fail("%llu redacted names or verifiers of roles not authorised by any ERASE", (unsigned long long)S->ro.npending);
    *commits = S->seq;
    return 0;
}

/* ---- lake objects ---------------------------------------------------------------------- */

enum { S_VID = 1, S_BEGIN = 2, S_FLAGS = 3, S_SALT = 4, S_COMMIT = 5, S_I64 = 16, S_U8 = 17, S_TOFF = 18, S_TDATA = 19,
       S_VALID = 20, S_ZONE = 32 };
#define MAX_SECTIONS (5 + 3 * MAX_COLS + 1)

typedef struct segrow {
    uint64_t vid, begin, end;
    bool stub, purged; /* flags 1 and 2: erased; purged to a tombstone */
    uint8_t flags;
    const uint8_t *salt, *commit;
} segrow;

typedef struct seg {
    uint8_t *bytes;
    size_t len;
    uint32_t n;
    segrow *row;
    const uint8_t *colp[MAX_COLS];   /* I64 / U8 / TEXT_OFF section */
    const uint8_t *tdata[MAX_COLS];  /* TEXT_DATA section */
    const uint8_t *valid[MAX_COLS];  /* VALID section of a NULLABLE column, else NULL */
    bool cst[MAX_COLS];              /* F1: a column of the table's schema the segment lacks: every row reads cstv */
    val cstv[MAX_COLS];
    const uint8_t *ocolp[MAX_COLS], *otdata[MAX_COLS], *ovalid[MAX_COLS]; /* F1 stage 4: its own columns, under
                                                                             its version gk (a dropped one's too) */
    uint32_t gk;
    const struct aver *gv; /* that version, in the history it was parsed against (the walked manifest's) */
    apq_file *pq;            /* F5: the file as apq.c decoded it (the system columns and each column's values) */
    uint8_t *own[2 * MAX_COLS + 4]; /* F5: the layout's arrays made from it (widened, keyed, offsets, cells) */
    int nown;
} seg;

static void seg_free(seg *g)
{
    free(g->bytes);
    for (int k = 0; k < g->nown; k++) free(g->own[k]);
    if (g->pq) apq_free(g->pq);
    free(g->pq);
    free(g->row);
    memset(g, 0, sizeof *g);
}

static bool is_int(uint8_t t)
{
    return t == T_INT64 || t == T_DECIMAL || t == T_TIMESTAMP || t == T_FLOAT64 || t == T_TIMESTAMPTZ || t == T_DATE || t == T_TIME ||
           t == T_ENUM; /* F3g: its ordinal, in the int64 path */
}

/* F3e: a column's segment layout by the column, not its type alone: a wide DECIMAL as a UUID is held, offsets and
 * data, each cell 16 bytes (i then hi) or none, with no zone map */
static bool seg_int(const col *c) { return is_int(c->type) && !dwide(c); }
static bool seg_text(const col *c) { return bytes_t(c->type) || fix16(c); } /* F3e, F3f: 16-byte cells */

/* a wide DECIMAL's cell (a z - a of 16) or nothing stored (0): its value and its stored length */
static void dcell(const uint8_t *p, uint32_t len, val *v)
{
    v->len = len; /* what is stored, for the checks that nothing is under a clear VALID bit or an erased row */
    dset(v, len == 16 ? (__int128)(((unsigned __int128)le64(p + 8) << 64) | le64(p)) : 0, true);
}

/* F3f: an INTERVAL's cell (a z - a of 16: months, days, microseconds, little-endian) or nothing stored (0) */
static void icell(const uint8_t *p, uint32_t len, val *v)
{
    v->len = len; /* what is stored, as dcell's */
    if (len != 16) return;
    v->mon = (int32_t)le32(p);
    v->day = (int32_t)le32(p + 4);
    v->i = (int64_t)le64(p + 8);
}

static bool has_value(const seg *g, int c, uint32_t i)
{
    if (g->cst[c]) return !g->cstv[c].null;
    return !g->valid[c] || (g->valid[c][i / 8] >> (i % 8) & 1);
}

/* Whatever is stored for row i of column c, read without its VALID bit. */
static void seg_raw(const schema *s, const seg *g, uint32_t i, int c, val *v)
{
    memset(v, 0, sizeof *v);
    if (g->cst[c]) { /* F1: its missing value (zeros under a NULL, as stored) */
        if (!g->cstv[c].null) *v = g->cstv[c];
        return;
    }
    uint8_t t = s->c[c].type;
    if (seg_int(&s->c[c])) v->i = (int64_t)le64(g->colp[c] + 8u * i);
    else if (t == T_BOOL) v->i = g->colp[c][i];
    else if (t == T_INTERVAL) { /* F3f */
        uint32_t a = le32(g->colp[c] + 4u * i), z = le32(g->colp[c] + 4u * (i + 1));
        icell(g->tdata[c] + a, z - a, v);
    } else if (dwide(&s->c[c])) { /* F3e */
        uint32_t a = le32(g->colp[c] + 4u * i), z = le32(g->colp[c] + 4u * (i + 1));
        dcell(g->tdata[c] + a, z - a, v);
    } else {
        uint32_t a = le32(g->colp[c] + 4u * i), z = le32(g->colp[c] + 4u * (i + 1));
        v->s = g->tdata[c] + a;
        v->len = z - a;
    }
}

static void seg_value(const schema *s, const seg *g, uint32_t i, int c, val *v)
{
    seg_raw(s, g, i, c, v);
    if (!has_value(g, c, i)) { /* parse_segment has checked that nothing is stored under it */
        memset(v, 0, sizeof *v);
        v->null = true;
    }
}

/* F1 stage 4: column c of row i as the segment holds it under its own version gv (a column dropped since too) */
static void seg_own_value(const struct aver *gv, const seg *g, uint32_t i, int c, val *v)
{
    memset(v, 0, sizeof *v);
    if (g->ovalid[c] && !(g->ovalid[c][i / 8] >> (i % 8) & 1)) {
        v->null = true;
        return;
    }
    uint8_t t = gv->s.c[c].type;
    if (seg_int(&gv->s.c[c])) v->i = (int64_t)le64(g->ocolp[c] + 8u * i);
    else if (t == T_BOOL) v->i = g->ocolp[c][i];
    else if (t == T_INTERVAL) { /* F3f */
        uint32_t a = le32(g->ocolp[c] + 4u * i), z = le32(g->ocolp[c] + 4u * (i + 1));
        icell(g->otdata[c] + a, z - a, v);
    } else if (dwide(&gv->s.c[c])) { /* F3e */
        uint32_t a = le32(g->ocolp[c] + 4u * i), z = le32(g->ocolp[c] + 4u * (i + 1));
        dcell(g->otdata[c] + a, z - a, v);
    } else {
        uint32_t a = le32(g->ocolp[c] + 4u * i), z = le32(g->ocolp[c] + 4u * (i + 1));
        v->s = g->otdata[c] + a;
        v->len = z - a;
    }
}

/* row i's values under its own version rv, by position from the segment's own columns (parse_segment refused a row
 * of a position its segment does not hold) */
static void seg_own_row(const struct aver *gv, const seg *g, uint32_t i, const struct aver *rv, val *out)
{
    for (int k = 0; k < rv->s.ncols; k++) {
        int c = gv->at[rv->pos[k]];
        if (c >= 0) seg_own_value(gv, g, i, c, &out[k]);
        else memset(&out[k], 0, sizeof out[k]);
    }
}

/* A live row's key in a unique index: each column in 8 bytes, a TEXT as a u32 length and its bytes;
 * false when a column is NULL (the row is exempt, as in SQL). */
typedef struct ukey {
    uint8_t *b;
    size_t n;
} ukey;

static bool ukey_of(const schema *s, const seg *g, uint32_t i, const aidx *x, ukey *out)
{
    uint8_t *b = NULL;
    size_t n = 0;
    for (int c = 0; c < x->ncols; c++) {
        int cn = x->cols[c];
        if (!has_value(g, cn, i)) {
            free(b);
            return false;
        }
        val v;
        seg_value(s, g, i, cn, &v);
        bool text = bytes_t(s->c[cn].type);
        bool dec = s->c[cn].type == T_DECIMAL; /* F3e: uk_key's encoding, every DECIMAL by its 128 bits */
        size_t add = text ? 4 + (size_t)v.len : dec ? 16 : 8;
        b = xrealloc(b, n + add, 1);
        unsigned __int128 w = text ? v.len : dec ? (unsigned __int128)dval(&v) : (unsigned __int128)(uint64_t)v.i;
        for (int k = 0; k < (text ? 4 : dec ? 16 : 8); k++) b[n + k] = (uint8_t)(w >> (8 * k));
        if (text && v.len) memcpy(b + n + 4, v.s, v.len);
        n += add;
    }
    out->b = b;
    out->n = n;
    return true;
}

static int cmp_ukey(const void *a, const void *b)
{
    const ukey *x = a, *y = b;
    if (x->n != y->n) return x->n < y->n ? -1 : 1;
    return x->n ? memcmp(x->b, y->b, x->n) : 0;
}

/* F5b: a wide DECIMAL's FIXED width by Iceberg's rule, "the minimum number of bytes that can store P": the least b with
 * 10^P <= 2^(8b - 1), by its own arithmetic (no table copied from src/) */
static int32_t dec_bytes_a(int prec)
{
    unsigned __int128 p10 = 1;
    for (int i = 0; i < prec; i++) p10 *= 10u; /* 10^38 < 2^127 */
    for (int32_t b = 1; b <= 16; b++)
        if (p10 <= (unsigned __int128)1 << (8 * b - 1)) return b;
    return 0;
}

/* F5: a segment is imagedb's Parquet subset (src/lake.h): the system columns, then its schema version's columns by
 * position, each a type's shape (the auditor's own mapping, from the format, not src/'s). F5b: imdb$vid and imdb$begin
 * under Iceberg v3's row-lineage field ids (_row_id, _last_updated_sequence_number); a DECIMAL by Iceberg's mapping */
static void seg_shapes_a(const struct aver *v, apq_shape *sh)
{
    static const char *const sys[5] = {"imdb$vid", "imdb$begin", "imdb$flags", "imdb$salt", "imdb$commit"};
    static const int32_t sid[5] = {2147483540, 2147483539, 2147483002, 2147483003, 2147483004};
    memset(sh, 0, sizeof *sh * (5u + (unsigned)v->s.ncols));
    for (int k = 0; k < 5; k++) {
        sh[k].name = sys[k];
        sh[k].id = sid[k];
        sh[k].phys = k < 2 ? APQ_INT64 : k == 2 ? APQ_INT32 : APQ_FIXED;
        sh[k].tlen = k == 3 ? 16 : k == 4 ? 32 : 0;
    }
    for (int c = 0; c < v->s.ncols; c++) {
        const col *cc = &v->s.c[c];
        apq_shape *p = &sh[5 + c];
        p->name = cc->name;
        p->id = (int32_t)v->pos[c] + 1;
        p->opt = (cc->flags & F_NULLABLE) != 0;
        p->stats = !seg_text(cc);
        switch (cc->type) {
        case T_INT64:
            p->logical = APQ_L_INT;
            p->bits = cc->prec == 16 || cc->prec == 32 ? cc->prec : 64;
            p->phys = p->bits == 64 ? APQ_INT64 : APQ_INT32;
            break;
        case T_DECIMAL:
            p->logical = APQ_L_DECIMAL;
            p->scale = cc->scale;
            p->prec = cc->prec;
            p->phys = dwide(cc) ? APQ_FIXED : cc->prec <= 9 ? APQ_INT32 : APQ_INT64; /* F5b: Iceberg's int32 to 9 digits */
            p->tlen = dwide(cc) ? dec_bytes_a(cc->prec) : 0;
            break;
        case T_TEXT:
        case T_CHAR: p->phys = APQ_BYTES, p->logical = APQ_L_STRING; break; /* format 2: a STRING of the padded value */
        case T_BYTEA: p->phys = APQ_BYTES; break;
        case T_BOOL: p->phys = APQ_BOOLEAN; break;
        case T_TIMESTAMP:
        case T_TIMESTAMPTZ: p->phys = APQ_INT64, p->logical = APQ_L_TIMESTAMP, p->utc = cc->type == T_TIMESTAMPTZ; break;
        case T_DATE: p->phys = APQ_INT32, p->logical = APQ_L_DATE; break;
        case T_TIME: p->phys = APQ_INT64, p->logical = APQ_L_TIME; break;
        case T_UUID: p->phys = APQ_FIXED, p->tlen = 16, p->logical = APQ_L_UUID; break;
        case T_FLOAT64: p->phys = APQ_DOUBLE; break;
        case T_INTERVAL: p->phys = APQ_FIXED, p->tlen = 16; break;
        default: p->phys = APQ_INT64; break; /* T_ENUM: its ordinal */
        }
    }
}

static uint8_t *seg_own(seg *g, size_t n)
{
    uint8_t *p = xcalloc(n ? n : 1, 1);
    g->own[g->nown++] = p;
    return p;
}

/* Strict, canonical parse under the schema version that built the segment (its footer names it by its version hash,
 * among vers, a table's nvers versions; F5: read by apq.c, the file written again the same); every non-stub row's
 * commitment is recomputed under its own version (by its begin), each column by position; then laid out for cur, the
 * version its caller reads with: a column cur has and the segment lacks reads its missing value (F1), and one the
 * segment holds and cur lacks (dropped since) stays in the own columns, for a row's own encoding (F1 stage 4) */
static int parse_segment(const struct aver *vers, uint32_t nvers, const val *missing, const struct aver *cur, uint8_t *b,
                         size_t len, seg *g)
{
    memset(g, 0, sizeof *g);
    if (len >= 8 && memcmp(b, "IMDBSEG1", 8) == 0)
        return fail("segment: the format before Parquet (IMDBSEG1, before F5) is not read");
    const char *why = "no schema version in its footer";
    uint32_t sl = 0;
    const uint8_t *sx = apq_peek(b, len, "imagedb.schema", &sl, &why);
    if (!sx) return fail("segment: %s", why);
    uint32_t gk = nvers;
    for (uint32_t k = nvers; k-- > 0;) { /* the last first: most segments are the current version's */
        char hx[65];
        hex(vers[k].hash, 32, hx);
        if (sl == 64 && memcmp(hx, sx, 64) == 0) {
            gk = k;
            break;
        }
    }
    if (gk == nvers) return fail("segment: schema hash mismatch");
    const schema *s = &vers[gk].s;
    uint32_t nc = 5u + (uint32_t)s->ncols;
    apq_shape sh[APQ_MAX_COLS];
    seg_shapes_a(&vers[gk], sh);
    g->pq = xcalloc(1, sizeof *g->pq);
    if (apq_read(b, len, sh, nc, g->pq, &why)) {
        free(g->pq);
        g->pq = NULL;
        return fail("segment: %s", why);
    }
    /* its pairs after imagedb.chunks: exactly the format, the INTERVAL columns' field ids (when any), the version's
     * hash, the table */
    char ivl[MAX_COLS * 6 + 1] = "", hx[65], tid[12];
    size_t at = 0;
    for (int c = 0; c < s->ncols; c++)
        if (s->c[c].type == T_INTERVAL)
            at += (size_t)snprintf(ivl + at, sizeof ivl - at, "%s%u", at ? "," : "", (unsigned)vers[gk].pos[c] + 1u);
    hex(vers[gk].hash, 32, hx);
    snprintf(tid, sizeof tid, "%u", (unsigned)s->id);
    const char *wk[4] = {"imagedb.format", "imagedb.interval", "imagedb.schema", "imagedb.table"}, *wv[4] = {"2", ivl, hx, tid};
    uint32_t want = 0;
    bool same = true;
    if (g->pq->nkv > 1 && g->pq->klen[1] == 14 && !memcmp(g->pq->key[1], "imagedb.format", 14) && g->pq->vlen[1] == 1 &&
        g->pq->val[1][0] == '1') { /* F5b: F5a's format, refused by name */
        apq_free(g->pq);
        free(g->pq);
        g->pq = NULL;
        return fail("segment: format 1 (F5a's, before F5b's names, field ids and DECIMAL widths), which this auditor does not read");
    }
    for (int k = 0; k < 4; k++) {
        if (k == 1 && !at) continue;
        want++;
        if (want >= g->pq->nkv) {
            same = false;
            break;
        }
        same &= g->pq->klen[want] == strlen(wk[k]) && !memcmp(g->pq->key[want], wk[k], strlen(wk[k])) &&
                g->pq->vlen[want] == strlen(wv[k]) && !memcmp(g->pq->val[want], wv[k], strlen(wv[k]));
    }
    if (!same || g->pq->nkv != want + 1) {
        apq_free(g->pq);
        free(g->pq);
        g->pq = NULL;
        return fail("segment: its footer's pairs are not its schema version's and table's");
    }
    uint64_t n64 = g->pq->nrows;
    if (n64 > (1u << 22)) {
        apq_free(g->pq);
        free(g->pq);
        g->pq = NULL;
        return fail("segment: too many rows");
    }
    uint32_t n = (uint32_t)n64;
    g->bytes = b;
    g->len = len;
    g->n = n;
    g->row = xcalloc(n, sizeof *g->row);
    int rc = 0;
    const apq_col *pc = g->pq->col;
    for (uint32_t i = 0; i < n && !rc; i++) {
        segrow *r = &g->row[i];
        r->vid = le64(pc[0].fixed + 8u * i);
        r->begin = le64(pc[1].fixed + 8u * i);
        uint32_t fl = le32(pc[2].fixed + 4u * i);
        r->salt = pc[3].fixed + 16u * i;
        r->commit = pc[4].fixed + 32u * i;
        r->end = LIVE;
        if (fl > 3 || (i && r->vid <= g->row[i - 1].vid) || r->begin == 0 || r->begin >= LIVE)
            rc = fail("segment: bad system columns");
        r->flags = (uint8_t)fl;
        r->stub = (fl & 1) != 0;
        r->purged = (fl & 2) != 0;
        if (!rc && fl && !all_zero(r->salt, 16)) rc = fail("segment: erased or purged row keeps a salt");
    }
    /* each column in the layout the checks below read: 8 bytes a row for the integers (an INTEGER, a SMALLINT, a DATE
     * widened; a FLOAT64 its key), a byte a row for a BOOL, u32 offsets and bytes for a byte string and a 16-byte cell
     * (a wide DECIMAL's big-endian bytes as i then hi), a NULLABLE column's validity bits */
    for (int c = 0; c < s->ncols && !rc; c++) {
        const col *cc = &s->c[c];
        const apq_col *q = &pc[5 + c];
        const apq_shape *p = &sh[5 + c];
        if (cc->flags & F_NULLABLE) g->valid[c] = q->pres;
        if (seg_int(cc)) {
            if (p->phys == APQ_INT64) {
                g->colp[c] = q->fixed;
                continue;
            }
            uint8_t *w = seg_own(g, 8u * (size_t)n);
            for (uint32_t i = 0; i < n; i++) {
                uint64_t x;
                if (p->phys == APQ_INT32) {
                    x = (uint64_t)(int64_t)(int32_t)le32(q->fixed + 4u * i);
                } else { /* a FLOAT64: a non-negative double's bits, a negative one's with the 63 low bits flipped */
                    x = le64(q->fixed + 8u * i);
                    if ((int64_t)x < 0) x ^= 0x7fffffffffffffffull;
                }
                for (int k = 0; k < 8; k++) w[8u * i + (unsigned)k] = (uint8_t)(x >> (8 * k));
            }
            g->colp[c] = w;
        } else if (cc->type == T_BOOL) {
            g->colp[c] = q->fixed;
        } else if (p->phys == APQ_BYTES) {
            uint8_t *o = seg_own(g, 4u * ((size_t)n + 1));
            for (uint32_t i = 0; i <= n; i++)
                for (int k = 0; k < 4; k++) o[4u * i + (unsigned)k] = (uint8_t)(q->off[i] >> (8 * k));
            g->colp[c] = o;
            g->tdata[c] = q->data;
        } else { /* a 16-byte cell: a kept value's, none for a row that keeps none (whose placeholder is zeros); F5b: a
                  * wide DECIMAL's file value its tlen bytes, sign-extended to the cell */
            uint8_t *o = seg_own(g, 4u * ((size_t)n + 1)), *d = seg_own(g, 16u * (size_t)n);
            uint32_t z = 0, tl = (uint32_t)p->tlen;
            for (uint32_t i = 0; i < n && !rc; i++) {
                for (int k = 0; k < 4; k++) o[4u * i + (unsigned)k] = (uint8_t)(z >> (8 * k));
                uint8_t fl = g->row[i].flags;
                bool here = !(cc->flags & F_NULLABLE) || (q->pres[i / 8] >> (i % 8) & 1);
                const uint8_t *x = q->fixed + (size_t)tl * i;
                if (!here || (fl && !(fl == 2 && c == s->subject))) {
                    if (!all_zero(x, tl)) rc = fail("segment: erased or purged row keeps data");
                    continue;
                }
                if (dwide(cc)) {
                    uint8_t sgn = (x[0] & 0x80) ? 0xff : 0;
                    for (uint32_t k = 0; k < 16; k++) d[z + k] = k < tl ? x[tl - 1 - k] : sgn;
                } else {
                    memcpy(d + z, x, 16);
                }
                z += 16;
            }
            for (int k = 0; k < 4; k++) o[4u * n + (unsigned)k] = (uint8_t)(z >> (8 * k));
            g->colp[c] = o;
            g->tdata[c] = d;
        }
    }
    uint8_t *rowbuf = NULL;
    size_t rowcap = 0;
    for (uint32_t i = 0; i < n && !rc; i++) {
        val v[MAX_COLS];
        for (int c = 0; c < s->ncols; c++) seg_value(s, g, i, c, &v[c]);
        uint8_t fl = g->row[i].flags;
        for (int c = 0; c < s->ncols && !rc; c++) { /* a NULL is zero data under a clear VALID bit */
            val raw;
            seg_raw(s, g, i, c, &raw);
            if (!has_value(g, c, i) && (raw.i || raw.len)) rc = fail("segment: data under a clear VALID bit");
            if (fl && g->valid[c] && has_value(g, c, i)) rc = fail("segment: erased or purged row has a VALID bit");
        }
        if (fl) {
            /* a tombstone (2) keeps the SUBJECT value; anything else stays zero */
            for (int c = 0; c < s->ncols && !rc; c++) {
                if (fl == 2 && c == s->subject) rc = check_value(&s->c[c], &v[c]);
                else if (v[c].i || v[c].len) rc = fail("segment: erased or purged row keeps data");
            }
            continue;
        }
        for (int c = 0; c < s->ncols && !rc; c++)
            if (fix16(&s->c[c]) && !g->cst[c] && !v[c].null && v[c].len != 16) /* F3e, F3f: a stored value is its 16 bytes, never none */
                rc = fail("segment: a 16-byte value of no bytes in column %s", s->c[c].name);
            else if (!v[c].null) rc = check_value(&s->c[c], &v[c]);
        if (rc) break;
        /* F1: a row of an older version holds, at each column its version lacks, exactly its missing value (no
         * commitment covers it, a reader reads it); none is of a later version than its segment (built before) */
        uint32_t lo = 0, hi = nvers;
        while (lo < hi) {
            uint32_t mid = lo + (hi - lo) / 2;
            if (vers[mid].since <= g->row[i].begin) lo = mid + 1;
            else hi = mid;
        }
        uint32_t rk = lo ? lo - 1 : 0;
        if (rk > gk) {
            rc = fail("segment: row %u is of a later schema version than its segment", i);
            break;
        }
        const struct aver *rv = &vers[rk], *gv = &vers[gk];
        val own[MAX_COLS]; /* the row's values under its own version: every position it has, its segment's has */
        for (int c = 0; c < rv->s.ncols && !rc; c++) {
            int j = gv->at[rv->pos[c]];
            if (j < 0) rc = fail("segment: row %u has a column its segment does not hold", i);
            else own[c] = v[j];
        }
        /* at each position the segment's version has and the row's lacks (added since the row), its missing value */
        for (int c = 0; c < s->ncols && !rc; c++)
            if (rv->at[gv->pos[c]] < 0 && !val_same(&v[c], &missing[gv->pos[c]], s->c[c].type))
                rc = fail("segment: row %u holds another value than its missing one in column %s", i, s->c[c].name);
        if (rc) break;
        size_t rl = encode_row(&rv->s, own, &rowbuf, &rowcap);
        uint8_t cm[32];
        row_commit(s->id, g->row[i].salt, rowbuf, rl, cm);
        if (memcmp(cm, g->row[i].commit, 32) != 0) rc = fail("segment: row %u does not match its commitment", i);
    }
    free(rowbuf);
    if (!rc) { /* F1: laid out for cur by position (the own columns kept: a row's own encoding reads them) */
        memcpy(g->ocolp, g->colp, sizeof g->colp);
        memcpy(g->otdata, g->tdata, sizeof g->tdata);
        memcpy(g->ovalid, g->valid, sizeof g->valid);
        memset(g->colp, 0, sizeof g->colp);
        memset(g->tdata, 0, sizeof g->tdata);
        memset(g->valid, 0, sizeof g->valid);
        g->gk = gk;
        g->gv = &vers[gk];
        for (int c = 0; c < cur->s.ncols; c++) {
            int j = vers[gk].at[cur->pos[c]];
            if (j >= 0) {
                g->colp[c] = g->ocolp[j];
                g->tdata[c] = g->otdata[j];
                g->valid[c] = g->ovalid[j];
                continue;
            }
            g->cst[c] = true;
            g->cstv[c] = missing[cur->pos[c]];
        }
    }
    if (rc) {
        free(g->row);
        g->row = NULL;
        g->bytes = NULL; /* the caller's on a refusal */
        for (int k = 0; k < g->nown; k++) free(g->own[k]);
        g->nown = 0;
        apq_free(g->pq);
        free(g->pq);
        g->pq = NULL;
    }
    return rc;
}

static int parse_dv(const uint8_t *b, size_t len, const uint8_t seg_hash[32], seg *g, uint64_t snap)
{
    rd r = {b, len, 0, false};
    const uint8_t *mg = rd_bytes(&r, 8), *sh = rd_bytes(&r, 32);
    uint32_t cnt = rd_u32(&r), pad = rd_u32(&r);
    if (!mg || memcmp(mg, "IMDBDV01", 8) != 0 || !sh || memcmp(sh, seg_hash, 32) != 0)
        return fail("dv: bad header or names another segment");
    if (r.bad || pad || cnt == 0 || cnt > g->n || cnt > rd_left(&r) / 16) return fail("dv: bad count");
    int64_t last = -1;
    for (uint32_t i = 0; i < cnt; i++) {
        uint32_t row = rd_u32(&r), p2 = rd_u32(&r);
        uint64_t end = rd_u64(&r);
        if (r.bad || p2 || row >= g->n || (int64_t)row <= last || end == 0 || end >= LIVE) return fail("dv: bad entry");
        if (end > snap) return fail("dv: records a delete after the snapshot");
        g->row[row].end = end;
        last = row;
    }
    if (rd_left(&r)) return fail("dv: trailing bytes");
    return 0;
}

typedef struct mtable {
    schema s;
    uint64_t horizon, live, versions;
    uint8_t lthash[2048];
    uint8_t (*seg)[32], (*dv)[32];
    uint32_t *nrows, nseg;
    aidx idx[MAX_INDEXES];
    uint32_t nidx;
    uint64_t retention; /* SET_RETENTION's microseconds, or all ones */
    uint64_t created_at, dropped_at; /* version 5: the commits that created and dropped it (0: live) */
    uint32_t nvers;      /* F1: its schema versions, from the manifest's history (version 1 alone: s) */
    uint64_t changed, changed_us; /* F5c (manifest 21): the publication that last changed what the layer reads, its time */
    uint8_t lkey[32];             /* F5c: the SHA-256 of those spans (parse_manifest), what the next manifest is compared by */
    struct aver *vers;
    val missing[MAX_COLS]; /* by position: what a row of an older version reads for a column added after it */
    uint8_t *missing_text[MAX_COLS];
    bool has_wdef[MAX_COLS]; /* F1 stage 4: by position: a write default (DROP DEFAULT's rule) */
    uint8_t ckind[MAX_COLS];   /* F2a: by position: version 1's DEFAULTs (the CREATE's), as the table's */
    uint8_t *cdef[MAX_COLS];
    uint32_t cdef_len[MAX_COLS];
    uint8_t wkind[MAX_COLS];   /* F2a-2: by position: a write default of a sequence (6-8), and which (DROP SEQUENCE's rule) */
    uint32_t wseqid[MAX_COLS];
    uint32_t cseq[MAX_COLS];   /* F2a-2: the CREATE's DEFAULT's sequence (kinds 6-8) */
    achk *ck0;                 /* F2b-1 (manifest 11): version 1's CHECKs */
    uint16_t nck0;
    afk *fk0;                  /* F2b-2 (manifest 13): version 1's FOREIGN KEYs */
    uint16_t nfk0;
    char kname0[64];           /* format 2 (manifest 22): version 1's key name (op 40); "" the default */
} mtable;

typedef struct mview { /* P2 S7: a manifest's view: a live one's definition, a dropped one's tombstone (def NULL) */
    char name[64];
    uint64_t created_at, dropped_at;
    aviewdef *def;
} mview;

typedef struct manifest {
    uint8_t format; /* format 2: 1 (manifest 21) or 2 (22) */
    uint8_t db_id[16], prev[32], state[32], hash[32], prev_manifest[32];
    uint64_t seq;
    uint64_t boundary; /* version 4: the commit at or below which the log is retired (0: none) */
    mtable *t;
    uint32_t nt;
    mview *v; /* version 6 (P2 S7): every view, by id */
    uint32_t nv;
    aseq *sq; /* version 10 (F2a-2): every sequence, by id, its state at the snapshot */
    uint32_t nsq;
    struct aenum *en; /* version 17 (F3g): every ENUM type, by id (en[id - 1]), its labels' commits */
    uint32_t nen;
    aroles ro; /* version 18 (L): the roles held and their grants; s5 and s6 the sections' bytes (copied) */
    uint8_t rhash[32]; /* section 5's roles object (zero: none) */
    uint8_t *s5, *s6;
    size_t n5, n6;
} manifest;

static void manifest_free(manifest *m)
{
    for (uint32_t i = 0; i < m->nt; i++) {
        free(m->t[i].s.raw);
        free(m->t[i].seg);
        free(m->t[i].dv);
        free(m->t[i].nrows);
        for (uint32_t k = 0; k < m->t[i].nvers; k++) free(m->t[i].vers[k].ctext); /* F2b-1 */
        checks_free(m->t[i].ck0, m->t[i].nck0);
        free(m->t[i].fk0); /* F2b-2 */
        for (uint32_t k = 0; k < m->t[i].nvers; k++) free(m->t[i].vers[k].s.raw), free(m->t[i].vers[k].def); /* F1 */
        free(m->t[i].vers);
        for (int k = 0; k < MAX_COLS; k++) free(m->t[i].missing_text[k]);
        for (int k = 0; k < MAX_COLS; k++) free(m->t[i].cdef[k]); /* F2a */
    }
    free(m->t);
    for (uint32_t i = 0; i < m->nv; i++) aviewdef_free(m->v[i].def); /* P2 S7 */
    free(m->v);
    free(m->sq); /* F2a-2 */
    for (uint32_t i = 0; i < m->nen; i++) aenum_free(&m->en[i]); /* F3g */
    free(m->en);
    aroles_free(&m->ro); /* L */
    free(m->s5);
    free(m->s6);
    memset(m, 0, sizeof *m);
}

static int obj_read(int ofd, const uint8_t h[32], const char *ext, uint8_t **out, size_t *len)
{
    char name[80];
    hex(h, 32, name);
    strcat(name, ext);
    if (faccessat(ofd, name, F_OK, AT_SYMLINK_NOFOLLOW) != 0 && errno == ENOENT) {
        g_vanished = true;
        return fail("lake object %s is gone (removed by a newer publication's GC?)", name);
    }
    if (read_file(ofd, name, out, len, MAX_OBJECT)) return -1;
    uint8_t got[32];
    if (!strcmp(ext, ".seg")) {
        /* F5b: a segment is named by its tail, the footer, its length and PAR1 (the footer's length bounded first, 1
         * MiB at most); apq_read then writes the whole file again from what it decodes, so every other byte, each
         * chunk's SHA-256 in imagedb.chunks among them, is the writer's */
        uint32_t ml = *len >= 12 ? le32(*out + *len - 8) : 0;
        if (*len < 12 || memcmp(*out + *len - 4, "PAR1", 4) || ml > *len - 12 || ml > (1u << 20)) {
            free(*out);
            *out = NULL;
            return fail("segment %s: no tail of the subset's frame", name);
        }
        a_sha256(*out + *len - 8 - ml, (size_t)ml + 8, got);
    } else {
        a_sha256(*out, *len, got);
    }
    if (memcmp(got, h, 32) != 0) {
        free(*out);
        *out = NULL;
        return fail("object %s does not hash to its name", name);
    }
    return 0;
}

static bool obj_name_ok(const char *n)
{
    size_t l = strlen(n);
    if (l < 67 || l > 68) return false;
    for (int i = 0; i < 64; i++)
        if (!((n[i] >= '0' && n[i] <= '9') || (n[i] >= 'a' && n[i] <= 'f'))) return false;
    return strcmp(n + 64, ".seg") == 0 || strcmp(n + 64, ".dv") == 0 || strcmp(n + 64, ".man") == 0 || strcmp(n + 64, ".rol") == 0;
}

/* LAKE_HEAD, then the manifest it names. */
static int load_head(int dirfd, uint64_t *seq, uint8_t mh[32], bool *present)
{
    *present = false;
    if (faccessat(dirfd, "LAKE_HEAD", F_OK, AT_SYMLINK_NOFOLLOW) != 0) return 0;
    uint8_t *b;
    size_t n;
    if (read_file(dirfd, "LAKE_HEAD", &b, &n, 256)) return -1;
    static const char a[] = "imagedb-lake 1\nseq ";
    const char *s = (const char *)b;
    size_t i = sizeof a - 1;
    uint64_t v = 0;
    int rc = 0;
    unsigned long later = later_text(b, n, "imagedb-lake ", 1);
    if (later) rc = fail("LAKE_HEAD: imagedb-lake %lu, written by a later imagedb, which format 1 does not read", later);
    else if (n < i || memcmp(s, a, i) != 0) rc = fail("LAKE_HEAD malformed");
    size_t d0 = i;
    while (!rc && i < n && s[i] >= '0' && s[i] <= '9' && i - d0 < 19) v = v * 10 + (uint64_t)(s[i++] - '0');
    if (!rc && (i == d0 || (s[d0] == '0' && i - d0 > 1) || n - i != 1 + 9 + 64 + 1 || memcmp(s + i, "\nmanifest ", 10) != 0 ||
                !unhex(s + i + 10, 64, mh, 32) || s[n - 1] != '\n'))
        rc = fail("LAKE_HEAD malformed");
    free(b);
    if (!rc) {
        *seq = v;
        *present = true;
    }
    return rc;
}

static int cmp_str(const void *a, const void *b) { return strcmp(*(const char *const *)a, *(const char *const *)b); }

/* manifest 7's section frame (the format design, section 8): u32 kind | u64 length; *end where its bytes end */
static int man_section(rd *r, uint32_t kind, size_t *end)
{
    uint32_t k = rd_u32(r);
    uint64_t n = rd_u64(r);
    if (r->bad || k != kind || n > rd_left(r)) return -1;
    *end = r->o + (size_t)n;
    return 0;
}

/* ---- L: manifest 18's sections 5 and 6, strictly (docs/roles-design.md §10) --------------------------------------- */

static bool aentry_read(rd *r, const arole *x, uint64_t mseq, aentry *e)
{
    memset(e, 0, sizeof *e);
    e->at = rd_u64(r);
    const uint8_t *cm = rd_bytes(r, 32);
    uint8_t kind = rd_u8(r);
    if (r->bad || kind > 1 || e->at < x->created || e->at > mseq || (x->dropped && e->at >= x->dropped)) return false;
    memcpy(e->commit, cm, 32);
    e->erased = kind == 1; /* a dropped role's, or a redacted copy's pending its ERASE; else its bytes in the roles object */
    return true;
}

static int parse_roles5(rd *r, size_t end, uint64_t mseq, aroles *R, uint8_t rhash[32])
{
    memset(R, 0, sizeof *R);
    const uint8_t *rh = rd_bytes(r, 32);
    if (rh) memcpy(rhash, rh, 32);
    R->last = rd_u32(r);
    uint32_t n = rd_u32(r);
    if (r->bad || R->last == UINT32_MAX || n > MAX_ROLES || n > R->last || n > rd_left(r) / 70)
        return fail("manifest: a bad roles section");
    R->r = n ? xcalloc(n, sizeof *R->r) : NULL;
    R->cap = n;
    for (uint32_t i = 0; i < n; i++) {
        arole *x = &R->r[R->n++];
        x->id = rd_u32(r);
        x->created = rd_u64(r);
        x->dropped = rd_u64(r);
        x->attrs = rd_u32(r);
        if (r->bad || !x->id || x->id > R->last || (i && x->id <= R->r[i - 1].id) || !x->created || x->created > mseq ||
            (x->dropped && (x->dropped <= x->created || x->dropped > mseq)) || (x->attrs & ~3u) ||
            !aentry_read(r, x, mseq, &x->name))
            return fail("manifest: role %u is bad", i + 1);
        uint8_t hv = rd_u8(r);
        if (r->bad || hv > 1 || (hv && !aentry_read(r, x, mseq, &x->ver))) return fail("manifest: role %u's verifier is bad", i + 1);
        x->has_ver = hv;
        uint32_t nh = rd_u32(r);
        if (r->bad || nh > MAX_ROLE_HISTORY || nh > rd_left(r) / 41) return fail("manifest: role %u's earlier entries are bad", i + 1);
        x->h = nh ? xcalloc(nh, sizeof *x->h) : NULL;
        for (uint32_t k = 0; k < nh; k++) {
            ahist *h = &x->h[x->nh++];
            h->at = rd_u64(r);
            h->what = rd_u8(r);
            const uint8_t *cm = rd_bytes(r, 32);
            if (r->bad) return fail("manifest: a bad roles section");
            memcpy(h->commit, cm, 32);
            if ((h->what != 1 && h->what != 2) || h->at < x->created ||
                (k && (h->at < x->h[k - 1].at || (h->at == x->h[k - 1].at && h->what <= x->h[k - 1].what))) ||
                (h->what == 1 ? h->at >= x->name.at : x->has_ver ? h->at >= x->ver.at : h->at > mseq))
                return fail("manifest: role %u's earlier entries are out of order", i + 1);
        }
        if (arole_gone(x)) return fail("manifest: role %u holds nothing, and is listed", i + 1); /* L stage 2: one encoding */
    }
    if (r->bad || r->o != end) return fail("manifest: the roles section's length is not its bytes");
    return 0;
}

/* no role reaches itself by its memberships: one walk, each role once a start */
static bool roles_acyclic(aroles *R)
{
    uint32_t m = R->n ? R->n : 1;
    uint8_t *color = xcalloc(m, 1); /* 0 unseen, 1 on the path, 2 done */
    uint32_t *st = xcalloc(m, sizeof *st), *nx = xcalloc(m, sizeof *nx);
    bool ok = true;
    for (uint32_t s = 0; ok && s < R->n; s++) {
        if (color[s]) continue;
        uint32_t top = 0;
        st[top++] = s;
        nx[s] = 0;
        color[s] = 1;
        while (top && ok) {
            uint32_t xi = st[top - 1];
            const arole *x = &R->r[xi];
            if (nx[xi] == x->ng) {
                color[xi] = 2;
                top--;
                continue;
            }
            arole *y = arole_at(R, x->g[nx[xi]++]);
            if (!y) continue;
            uint32_t yi = (uint32_t)(y - R->r);
            if (color[yi] == 1) ok = false;
            else if (!color[yi]) {
                color[yi] = 1;
                nx[yi] = 0;
                st[top++] = yi;
            }
        }
    }
    free(color);
    free(st);
    free(nx);
    return ok;
}

static int parse_grants6(rd *r, size_t end, const manifest *m, aroles *R)
{
    uint32_t n = rd_u32(r);
    if (r->bad || n > MAX_GRANTS || n > rd_left(r) / 17) return fail("manifest: a bad grants section");
    agr prev;
    memset(&prev, 0, sizeof prev);
    for (uint32_t k = 0; k < n; k++) {
        agr g;
        if (!agr_read(r, &g) || (k && agr_cmp(&prev, &g) >= 0)) return fail("manifest: a grant out of its rules or order");
        prev = g;
        arole *ra = arole_live(R, g.a);
        bool live = g.kind == 1 ? (g.okind == 1 ? g.b < m->nt && !m->t[g.b].dropped_at : g.b < m->nv && !m->v[g.b].dropped_at)
                                : arole_live(R, g.b) != NULL;
        if (!ra || !live) return fail("manifest: a grant names a role, table or view that is not live");
        if (g.kind == 1) priv_change(R, ra, g.okind, g.b, g.privs, false);
        else group_change(R, ra, g.b, false);
    }
    if (r->bad || r->o != end) return fail("manifest: the grants section's length is not its bytes");
    if (!roles_acyclic(R)) return fail("manifest: a membership cycle");
    return 0;
}

static int parse_manifest(const uint8_t *b, size_t len, manifest *m)
{
    memset(m, 0, sizeof *m);
    rd r = {b, len, 0, false};
    const uint8_t *mg = rd_bytes(&r, 8);
    uint32_t mver = mg && memcmp(mg, "IMDBMAN1", 8) == 0 ? rd_u32(&r) : 0;
    if (mg && later_magic(mg, 8, "IMDBMAN1"))
        return fail("manifest: %.8s, written by a later imagedb, which format 1 does not read", (const char *)mg);
    if (mver > 22) return fail("manifest version %u: written by a later imagedb, which format 2 (manifests 21 and 22) does not read", mver);
    if (mver == 20) return fail("manifest version 20: written before each table's last change was recorded (manifest 21, F5c), which this auditor does not read");
    if (mver == 19) return fail("manifest version 19: written before segments named by their tail (manifest 20, F5b), which this auditor does not read");
    if (mver == 18) return fail("manifest version 18: written before Parquet segments (manifest 19, F5), which this auditor does not read");
    if (mver == 17) return fail("manifest version 17: written before roles (manifest 18), which this auditor does not read");
    if (mver != 21 && mver != 22) return fail("manifest: bad header (versions 21 and 22 only: each table's last change, F5c; format 2)");
    m->format = mver == 22 ? 2 : 1;
    uint32_t nsec = rd_u32(&r); /* every section, in order: 1 tables, 2 views, 3 sequences (F2a-2), 4 ENUM types (F3g), 5 roles
                                 * and 6 grants (L), 7-11 reserved and empty */
    const uint8_t *id = rd_bytes(&r, 16);
    m->seq = rd_u64(&r);
    const uint8_t *prev = rd_bytes(&r, 32), *st = rd_bytes(&r, 32), *pm = rd_bytes(&r, 32);
    m->boundary = rd_u64(&r);
    if (!r.bad && m->boundary >= m->seq) return fail("manifest: boundary not below its commit");
    size_t send = 0;
    if (r.bad || nsec != 11 || man_section(&r, 1, &send)) return fail("manifest: bad sections");
    uint32_t nt = rd_u32(&r);
    if (r.bad || nt > 1024 || nt > rd_left(&r) / 64) return fail("manifest: bad table count");
    memcpy(m->db_id, id, 16);
    memcpy(m->prev, prev, 32);
    memcpy(m->state, st, 32);
    memcpy(m->prev_manifest, pm, 32);
    m->t = xcalloc(nt, sizeof *m->t);
    m->nt = nt;
    for (uint32_t i = 0; i < nt; i++) {
        mtable *t = &m->t[i];
        size_t sp[5][2]; /* F5c: what the layer reads, as the entry encodes it: the schema, the vid count, the segments, the
                          * drop, the history (its own spans; the engine's lkey_of) */
        sp[0][0] = r.o;
        uint32_t sl = rd_u32(&r);
        const uint8_t *sb = rd_bytes(&r, sl);
        if (!sb) return fail("manifest: truncated");
        sp[0][1] = r.o;
        rd sr = {sb, sl, 0, false};
        if (decode_schema(&sr, &t->s, m->format) || rd_left(&sr) || t->s.id != i) return fail("manifest: bad schema");
        t->horizon = rd_u64(&r);
        t->live = rd_u64(&r);
        sp[1][0] = r.o;
        t->versions = rd_u64(&r);
        sp[1][1] = r.o;
        const uint8_t *lh = rd_bytes(&r, 2048);
        sp[2][0] = r.o;
        t->nseg = rd_u32(&r);
        if (r.bad || t->nseg > 65536 || t->nseg > rd_left(&r) / 68 || t->live > t->versions) return fail("manifest: malformed");
        memcpy(t->lthash, lh, 2048);
        t->seg = xcalloc(t->nseg, 32);
        t->dv = xcalloc(t->nseg, 32);
        t->nrows = xcalloc(t->nseg, sizeof *t->nrows);
        for (uint32_t k = 0; k < t->nseg; k++) {
            const uint8_t *sg = rd_bytes(&r, 32), *dv = rd_bytes(&r, 32);
            t->nrows[k] = rd_u32(&r);
            if (r.bad) return fail("manifest: truncated");
            memcpy(t->seg[k], sg, 32);
            memcpy(t->dv[k], dv, 32);
        }
        sp[2][1] = r.o;
        /* indexes, sorted by name; their names unique across tables (checked below) */
        t->nidx = rd_u32(&r);
        if (r.bad || t->nidx > MAX_INDEXES) return fail("manifest: bad index count");
        for (uint32_t k = 0; k < t->nidx; k++) {
            uint8_t nl = rd_u8(&r);
            const uint8_t *nm = rd_bytes(&r, nl);
            t->idx[k].flags = rd_u8(&r);
            t->idx[k].ncols = rd_u8(&r);
            for (int c = 0; c < t->idx[k].ncols && c < MAX_INDEX_COLS; c++) t->idx[k].cols[c] = rd_u16(&r);
            if (r.bad || !ident_ok(nm, nl) || !aidx_ok(&t->idx[k], t->s.ncols, m->format) || !aidx_no_wide(&t->idx[k], &t->s))
                return fail("manifest: bad index");
            memcpy(t->idx[k].name, nm, nl);
            if (k && strcmp(t->idx[k - 1].name, t->idx[k].name) >= 0) return fail("manifest: indexes not sorted");
        }
        t->retention = rd_u64(&r);
        if (r.bad || (t->retention != UINT64_MAX && (t->retention < RETAIN_MIN_US || t->retention > RETAIN_MAX_US)))
            return fail("manifest: bad retention");
        t->created_at = rd_u64(&r);
        sp[3][0] = r.o;
        t->dropped_at = rd_u64(&r);
        sp[3][1] = r.o;
        if (r.bad || !t->created_at || t->created_at > m->seq ||
            (t->dropped_at && (t->dropped_at <= t->created_at || t->dropped_at > m->seq || t->live)))
            return fail("manifest: bad creation or drop commits");
        /* F1: its schema history: version 1's schema, then each ALTER at its commit, by alter_next alone (the catalog's
         * rules are the log's), after the CREATE, at or before the snapshot, before a drop, ending at its schema */
        sp[4][0] = r.o;
        uint32_t na = rd_u32(&r);
        if (r.bad || na >= 256) return fail("manifest: bad schema history");
        t->vers = xcalloc(na + 1, sizeof *t->vers);
        t->nvers = 1;
        if (na) {
            uint32_t l0 = rd_u32(&r);
            const uint8_t *b0 = rd_bytes(&r, l0);
            if (!b0) return fail("manifest: truncated");
            rd r0 = {b0, l0, 0, false};
            schema s1;
            memset(&s1, 0, sizeof s1);
            if (decode_schema(&r0, &s1, m->format) || rd_left(&r0) || s1.id != i) {
                free(s1.raw);
                return fail("manifest: bad schema history (version 1)");
            }
            aver_first(&t->vers[0], &s1);
        } else {
            schema s1 = t->s;
            s1.raw = xcalloc(t->s.rawlen, 1);
            memcpy(s1.raw, t->s.raw, t->s.rawlen);
            aver_first(&t->vers[0], &s1);
        }
        for (int c = 0; c < t->vers[0].s.ncols; c++) t->missing[c].null = true;
        { /* F2a (manifest 9): version 1's DEFAULTs, the CREATE's, before the ALTERs */
            acdef *cd = NULL;
            uint16_t ncd = 0;
            int crc = coldefs_body(&r, &t->vers[0].s, true, &cd, &ncd, "manifest");
            for (uint16_t k = 0; !crc && !r.bad && k < ncd; k++) {
                t->ckind[cd[k].col] = cd[k].kind;
                t->cseq[cd[k].col] = cd[k].seq; /* F2a-2 */
                if (cd[k].kind >= 6 && cd[k].kind <= 8) {
                    t->wkind[cd[k].col] = cd[k].kind;
                    t->wseqid[cd[k].col] = cd[k].seq;
                }
                t->has_wdef[cd[k].col] = cd[k].kind != 9; /* F2c: a generated column has no DEFAULT */
                if (cd[k].kind != 1 && cd[k].kind != 9) continue; /* F2c: its text kept as kind 1's value is */
                t->cdef[cd[k].col] = xcalloc(cd[k].def_len ? cd[k].def_len : 1, 1);
                memcpy(t->cdef[cd[k].col], cd[k].def, cd[k].def_len);
                t->cdef_len[cd[k].col] = cd[k].def_len;
            }
            free(cd);
            if (crc) return -1;
            if (r.bad) return fail("manifest: truncated");
        }
        if (checks_body(&r, true, &t->ck0, &t->nck0, "manifest")) return -1; /* F2b-1 (manifest 11): version 1's CHECKs */
        if (fks_body(&r, true, &t->fk0, &t->nfk0, "manifest")) return -1; /* F2b-2 (manifest 13): version 1's FOREIGN KEYs */
        if (r.bad) return fail("manifest: truncated");
        uint64_t last = t->created_at;
        for (uint32_t k = 0; k < na; k++) {
            uint64_t at = rd_u64(&r);
            op o;
            memset(&o, 0, sizeof o);
            if (r.bad || alter_body(&r, &o, m->format, "manifest")) return r.bad ? fail("manifest: truncated") : -1;
            if (r.bad || at <= last || at > m->seq || (t->dropped_at && at >= t->dropped_at))
                return fail("manifest: an ALTER of table %u out of order", i);
            aver nv;
            if (alter_next(&t->vers[t->nvers - 1], &o, &nv, at, t->has_wdef)) return -1;
            if (o.akind == 4 || o.akind == 7 || o.akind == 8 || o.akind == 10) t->wkind[o.apos] = 0; /* F2a-2 */
            if (alter_state(&o, t->vers[t->nvers - 1].npos, t->missing, t->missing_text, t->has_wdef)) {
                free(nv.s.raw);
                free(nv.def);
                free(nv.ctext);
                checks_free(o.ck, o.nck);
                free(o.fk); /* F2b-2: an ADD FOREIGN KEY's, the version holds its own copy */
                return -1;
            }
            nv.since = at;
            t->vers[t->nvers++] = nv;
            last = at;
            checks_free(o.ck, o.nck); /* F2b-1: an ADD CHECK's, the version holds its own copy */
            free(o.fk); /* F2b-2: an ADD FOREIGN KEY's too */
        }
        sp[4][1] = r.o;
        a_sha256_ctx kc;
        a_sha256_init(&kc);
        for (int k = 0; k < 5; k++) a_sha256_update(&kc, r.p + sp[k][0], sp[k][1] - sp[k][0]);
        a_sha256_final(&kc, t->lkey);
        if (m->format >= 2) { /* format 2: version 1's key name, after the ALTERs, outside the spans (0: the default) */
            uint8_t kn = rd_u8(&r);
            if (r.bad || kn > 63) return fail("manifest: table %s's key name", t->s.name);
            if (kn) { /* op 40's: a name, never the default */
                const uint8_t *nb = rd_bytes(&r, kn);
                if (r.bad || !nb || !ident_ok(nb, kn)) return fail("manifest: table %s's key name", t->s.name);
                memcpy(t->kname0, nb, kn);
                t->kname0[kn] = 0;
            }
        }
        t->changed = rd_u64(&r); /* F5c: at or after its last ALTER and its drop, at or before the snapshot */
        t->changed_us = rd_u64(&r);
        if (r.bad || t->changed < last || t->changed > m->seq || (t->dropped_at && t->changed < t->dropped_at))
            return fail("manifest: table %s's last change is not after its history and at or before its commit", t->s.name);
        const schema *ls = &t->vers[t->nvers - 1].s;
        if (ls->rawlen != t->s.rawlen || memcmp(ls->raw, t->s.raw, t->s.rawlen) != 0)
            return fail("manifest: the schema history of table %s does not end at its schema", t->s.name);
    }
    if (r.bad || r.o != send || man_section(&r, 2, &send)) return fail("manifest: bad tables section");
    uint32_t nv = rd_u32(&r); /* P2 S7: every view by id, a live one's definition after it */
    if (r.bad || nv > MAX_VIEWS || nv > rd_left(&r) / 22) return fail("manifest: bad view count");
    m->v = xcalloc(nv ? nv : 1, sizeof *m->v);
    m->nv = nv;
    for (uint32_t i = 0; i < nv; i++) {
        mview *v = &m->v[i];
        uint32_t vid = rd_u32(&r);
        uint8_t nl = rd_u8(&r);
        const uint8_t *nm = rd_bytes(&r, nl);
        v->created_at = rd_u64(&r);
        v->dropped_at = rd_u64(&r);
        if (r.bad || vid != i || !ident_ok(nm, nl) || !v->created_at || v->created_at > m->seq ||
            (v->dropped_at && (v->dropped_at <= v->created_at || v->dropped_at > m->seq)))
            return fail("manifest: bad view");
        memcpy(v->name, nm, nl);
        if (v->dropped_at) continue;
        if (!(v->def = decode_viewdef(&r)) || v->def->id != i || strcmp(v->def->name, v->name) != 0)
            return fail("manifest: bad view definition");
        for (uint16_t q = 0; m->format < 2 && q < v->def->ncols; q++) /* format 2: a CHAR column in a manifest 22 alone */
            if (v->def->cols[q].type == T_CHAR) return fail("manifest: a view's CHAR column outside format 2");
        for (uint16_t k = 0; k < v->def->ndeps; k++) { /* what a live view names is live */
            uint32_t di = v->def->dep_id[k];
            if (v->def->dep_kind[k] == 3) continue; /* F3g: checked after the types' section */
            if (v->def->dep_kind[k] == 1 ? di >= nt || m->t[di].dropped_at : m->v[di].dropped_at)
                return fail("manifest: a live view names a table or view that is not live");
        }
    }
    if (r.bad || r.o != send) return fail("manifest: bad views section");
    if (man_section(&r, 3, &send)) return fail("manifest: the sequences section missing or out of order"); /* F2a-2 */
    uint32_t nsq = rd_u32(&r);
    if (r.bad || nsq > MAX_SEQUENCES || nsq > rd_left(&r) / 70) return fail("manifest: bad sequence count");
    m->sq = xcalloc(nsq ? nsq : 1, sizeof *m->sq);
    m->nsq = nsq;
    for (uint32_t i = 0; i < nsq; i++) {
        aseq *q = &m->sq[i];
        if (decode_seqdef(&r, q, "manifest")) return -1;
        q->last = (int64_t)rd_u64(&r);
        uint8_t called = rd_u8(&r);
        q->base = (int64_t)rd_u64(&r);
        q->created_at = rd_u64(&r);
        q->dropped_at = rd_u64(&r);
        q->owner = rd_u32(&r);
        q->owner_pos = rd_u16(&r);
        q->called = called == 1;
        __int128 d = (__int128)q->last - q->base;
        if (r.bad || q->id != i || called > 1 || q->last < q->min || q->last > q->max || q->base < q->min ||
            q->base > q->max || (called && d % q->inc) || (!called && q->last != q->base) || !q->created_at ||
            q->created_at > m->seq || (q->dropped_at && (q->dropped_at <= q->created_at || q->dropped_at > m->seq)) ||
            (q->owner == UINT32_MAX ? q->owner_pos != 0 : q->owner >= nt))
            return fail("manifest: bad sequence %u", i);
    }
    if (r.bad || r.o != send) return fail("manifest: bad sequences section");
    if (man_section(&r, 4, &send)) return fail("manifest: the ENUM types section missing or out of order"); /* F3g */
    uint32_t nen = rd_u32(&r);
    if (r.bad || nen > MAX_ENUMS || nen > rd_left(&r) / 24) return fail("manifest: bad ENUM type count");
    m->en = xcalloc(nen ? nen : 1, sizeof *m->en);
    for (uint32_t i = 0; i < nen; i++) {
        aenum *e = &m->en[i];
        if (decode_enumdef(&r, e, "manifest")) return -1;
        m->nen = i + 1;
        e->created_at = rd_u64(&r);
        e->dropped_at = rd_u64(&r);
        for (uint16_t k = 0; k < e->n; k++) e->at[k] = rd_u64(&r);
        bool ok = !r.bad && e->id == i + 1 && e->created_at && e->created_at <= m->seq &&
                  (!e->dropped_at || (e->dropped_at > e->created_at && e->dropped_at <= m->seq));
        for (uint16_t k = 0; ok && k < e->n; k++) /* the CREATE's labels at its commit, then one an ADD, each later */
            ok = e->at[k] >= e->created_at && e->at[k] <= m->seq && (!e->dropped_at || e->at[k] < e->dropped_at) &&
                 (e->at[k] == e->created_at ? !k || e->at[k - 1] == e->created_at : !k || e->at[k] > e->at[k - 1]);
        if (!ok) return fail("manifest: bad ENUM type %u", i + 1);
    }
    if (r.bad || r.o != send) return fail("manifest: bad ENUM types section");
    for (uint32_t i = 0; i < nt; i++) { /* F3g: each ENUM DEFAULT of a history a label at its version's commit */
        const mtable *mt = &m->t[i];
        uint32_t hv = mt->nvers ? mt->nvers : 1;
        for (uint32_t v = 0; v < hv; v++) {
            const schema *vs = mt->nvers ? &mt->vers[v].s : &mt->s;
            uint64_t since = mt->nvers && v ? mt->vers[v].since : mt->created_at; /* version 1 at its CREATE */
            uint8_t ak = mt->nvers ? mt->vers[v].akind : 0;
            uint16_t ap = mt->nvers ? mt->vers[v].apos : 0;
            for (int c = 0; c < vs->ncols; c++) {
                if (vs->c[c].type != T_ENUM) continue;
                uint16_t p = mt->nvers ? mt->vers[v].pos[c] : (uint16_t)c;
                int64_t ord = v == 0 && mt->ckind[p] == 1 && mt->cdef[p]   ? (int64_t)le32(mt->cdef[p])
                              : ak == 1 && ap == p && !mt->missing[p].null ? mt->missing[p].i
                              : ak == 7 && ap == p && mt->vers[v].def      ? (int64_t)le32(mt->vers[v].def)
                                                                           : -1;
                uint32_t eid = vs->c[c].eid, n = 0;
                for (uint16_t k = 0; eid >= 1 && eid <= m->nen && k < m->en[eid - 1].n; k++) n += m->en[eid - 1].at[k] <= since;
                if (ord >= (int64_t)n) return fail("manifest: a DEFAULT of table %s's column %s is no label of its ENUM type", mt->s.name, vs->c[c].name);
            }
        }
    }
    for (uint32_t i = 0; i < nv; i++) /* F3g: what a live view names is live: its types too */
        for (uint16_t k = 0; !m->v[i].dropped_at && m->v[i].def && k < m->v[i].def->ndeps; k++)
            if (m->v[i].def->dep_kind[k] == 3 && (m->v[i].def->dep_id[k] > nen || m->en[m->v[i].def->dep_id[k] - 1].dropped_at))
                return fail("manifest: a live view names an ENUM type that is not live");
    if (man_section(&r, 5, &send)) return fail("manifest: section 5 missing or out of order"); /* L: the roles */
    size_t s5o = r.o;
    if (parse_roles5(&r, send, m->seq, &m->ro, m->rhash)) return -1;
    m->n5 = send - s5o;
    m->s5 = xcalloc(m->n5, 1);
    memcpy(m->s5, b + s5o, m->n5);
    if (man_section(&r, 6, &send)) return fail("manifest: section 6 missing or out of order"); /* L: the grants */
    size_t s6o = r.o;
    if (parse_grants6(&r, send, m, &m->ro)) return -1;
    m->n6 = send - s6o;
    m->s6 = xcalloc(m->n6, 1);
    memcpy(m->s6, b + s6o, m->n6);
    abuf e5 = {0}, e6 = {0}; /* one encoding: the bytes are what this auditor makes of what they hold */
    roles_enc(&m->ro, m->rhash, &e5, &e6);
    bool canon = e5.n == m->n5 && !memcmp(e5.p, m->s5, e5.n) && e6.n == m->n6 && !memcmp(e6.p, m->s6, e6.n);
    free(e5.p);
    free(e6.p);
    if (!canon) return fail("manifest: the roles or grants sections are not in their one encoding");
    for (uint32_t k = 7; k <= 11; k++) { /* reserved until their slices: present, in order, empty */
        if (man_section(&r, k, &send)) return fail("manifest: section %u missing or out of order", k);
        size_t sl = send - r.o; /* a u32 count of 0; any other count a later format's, whatever its length */
        if (sl >= 4 && rd_u32(&r) != 0) return fail("manifest: section %u not empty (a later format's)", k);
        if (sl != 4) return fail("manifest: section %u's length is not its bytes", k);
    }
    size_t nlive = 0; /* the live tables' and views' names: one each */
    for (uint32_t i = 0; i < nt; i++) nlive += !m->t[i].dropped_at;
    for (uint32_t i = 0; i < nv; i++) nlive += !m->v[i].dropped_at;
    for (uint32_t i = 0; i < m->nen; i++) nlive += !m->en[i].dropped_at; /* F3g: one name space with the types */
    if (nlive) {
        const char **ln = xcalloc(nlive, sizeof *ln);
        size_t k = 0;
        for (uint32_t i = 0; i < nt; i++)
            if (!m->t[i].dropped_at) ln[k++] = m->t[i].s.name;
        for (uint32_t i = 0; i < nv; i++)
            if (!m->v[i].dropped_at) ln[k++] = m->v[i].name;
        for (uint32_t i = 0; i < m->nen; i++)
            if (!m->en[i].dropped_at) ln[k++] = m->en[i].name;
        qsort(ln, nlive, sizeof *ln, cmp_str);
        bool dup = false;
        for (size_t i = 1; i < nlive; i++) dup |= strcmp(ln[i - 1], ln[i]) == 0;
        free(ln);
        if (dup) return fail("manifest: two live tables or views of one name");
    }
    if (rd_left(&r)) return fail("manifest: trailing bytes");
    size_t total = 0; /* index names unique across tables */
    for (uint32_t i = 0; i < nt; i++) total += m->t[i].dropped_at ? 0 : m->t[i].nidx; /* a dropped table's names are free */
    if (total) {
        const char **nm = xcalloc(total, sizeof *nm);
        size_t k = 0;
        for (uint32_t i = 0; i < nt; i++)
            for (uint32_t j = 0; !m->t[i].dropped_at && j < m->t[i].nidx; j++) nm[k++] = m->t[i].idx[j].name;
        qsort(nm, total, sizeof *nm, cmp_str);
        bool dup = false;
        for (size_t i = 1; i < total && !dup; i++) dup = strcmp(nm[i - 1], nm[i]) == 0;
        free(nm);
        if (dup) return fail("manifest: an index name used twice");
    }
    return 0;
}

static bool manifest_refs(const manifest *m, const uint8_t h[32])
{
    if (memcmp(h, m->hash, 32) == 0) return true;
    if (!all_zero(m->rhash, 32) && memcmp(h, m->rhash, 32) == 0) return true; /* L: its roles object */
    for (uint32_t ti = 0; ti < m->nt; ti++)
        for (uint32_t k = 0; k < m->t[ti].nseg; k++)
            if (memcmp(h, m->t[ti].seg[k], 32) == 0 || (!all_zero(m->t[ti].dv[k], 32) && memcmp(h, m->t[ti].dv[k], 32) == 0))
                return true;
    return false;
}

/* objects/ holds exactly the published generation and the one it retains
 * (prev_manifest). Anything else is an interrupted publish or, after an
 * ERASE, older segments that still hold the erased rows. */
static int check_objects(int dirfd, const manifest *m, const state *S)
{
    int ofd = openat(dirfd, "objects", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (ofd < 0) return fail("objects/: cannot open");
    manifest pm;
    memset(&pm, 0, sizeof pm);
    bool retained = !all_zero(m->prev_manifest, 32);
    int rc = 0;
    if (retained) {
        char name[80];
        hex(m->prev_manifest, 32, name);
        strcat(name, ".man");
        uint8_t *pb = NULL;
        size_t pl;
        if (faccessat(ofd, name, F_OK, AT_SYMLINK_NOFOLLOW) != 0)
            rc = fail("the retained generation %s named by the manifest is missing from objects/", name);
        else if (obj_read(ofd, m->prev_manifest, ".man", &pb, &pl) || parse_manifest(pb, pl, &pm))
            rc = -1;
        else
            memcpy(pm.hash, m->prev_manifest, 32);
        free(pb);
    }
    /* a generation a reader pins (a pin file in pins/, held or stale): its files are kept, if this
     * log published it at or after its last ERASE; never one from before, nor one it never published */
    manifest *pg = rc || !S->npin ? NULL : xcalloc(S->npin, sizeof *pg);
    bool *pk = pg ? xcalloc(S->npin, sizeof *pk) : NULL;
    for (size_t i = 0; pg && !rc && i < S->npin; i++) {
        if (!S->pin_at[i] || S->pin_at[i] < S->last_erase) continue;
        char name[80];
        hex(S->pin[i], 32, name);
        strcat(name, ".man");
        if (faccessat(ofd, name, F_OK, AT_SYMLINK_NOFOLLOW) != 0) continue; /* gone: nothing kept */
        uint8_t *qb = NULL;
        size_t ql;
        if (obj_read(ofd, S->pin[i], ".man", &qb, &ql) || parse_manifest(qb, ql, &pg[i])) rc = -1;
        else {
            memcpy(pg[i].hash, S->pin[i], 32);
            pk[i] = true;
        }
        free(qb);
    }
    int dfd = rc ? -1 : dup(ofd);
    DIR *d = dfd >= 0 ? fdopendir(dfd) : NULL;
    if (!rc && !d) {
        if (dfd >= 0) close(dfd);
        rc = fail("objects/: cannot list the directory");
    }
    struct dirent *de;
    while (d && !rc && (de = readdir(d))) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        uint8_t h[32];
        bool pinned = false;
        if (!unhex(de->d_name, 64, h, 32)) {
            rc = fail("unexpected file in objects/: %s", de->d_name);
            break;
        }
        for (size_t i = 0; pk && !pinned && i < S->npin; i++) pinned = pk[i] && manifest_refs(&pg[i], h);
        /* a keeper: a manifest a retained publish past the boundary names, kept for a later FLOOR (lake.c) */
        for (size_t i = 0; !pinned && strcmp(de->d_name + 64, ".man") == 0 && i < S->npub; i++)
            pinned = S->pub_seq[i] > S->boundary && memcmp(S->pub_hash[i], h, 32) == 0;
        if (!manifest_refs(m, h) && !(retained && manifest_refs(&pm, h)) && !pinned)
            rc = fail("objects/ holds %s, which neither the manifest nor its retained generation references (nor a "
                      "pinned one)", de->d_name);
    }
    if (d) closedir(d);
    for (size_t i = 0; pk && i < S->npin; i++)
        if (pk[i]) manifest_free(&pg[i]);
    free(pg);
    free(pk);
    manifest_free(&pm);
    close(ofd);
    return rc;
}

/* Per-row callback while walking the lake; returns nonzero to fail. */
/* No LAKE_HEAD: no lake is published, so objects/ must be empty (anything there is from a
 * publication that never completed, or from commits a crash took from the log). */
static int check_no_objects(int dirfd)
{
    int ofd = openat(dirfd, "objects", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (ofd < 0) return errno == ENOENT ? 0 : fail("objects/: cannot open");
    DIR *d = fdopendir(ofd);
    if (!d) {
        close(ofd);
        return fail("objects/: cannot list the directory");
    }
    int rc = 0;
    struct dirent *de;
    while (!rc && (de = readdir(d)))
        if (strcmp(de->d_name, ".") != 0 && strcmp(de->d_name, "..") != 0)
            rc = fail("objects/ holds %s, but no LAKE_HEAD publishes a lake", de->d_name);
    closedir(d);
    return rc;
}

typedef int (*row_fn)(void *ctx, uint32_t table, const schema *s, const seg *g, uint32_t i);

/* Walks every segment of the published snapshot with full structural and
 * commitment checks and re-derives each table digest from the rows. */
/* A reader's pin on a lake generation (the engine's lake.h): flock(LOCK_SH) on pins/<hash>.pin while
 * its files are read, so the writer's GC keeps them. -1: none (no pins/, not ours to write); the read
 * is then unpinned, and a file that goes sends the command back to LAKE_HEAD. */
static int pin_take(int dirfd, const uint8_t h[32])
{
    int pfd = openat(dirfd, "pins", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (pfd < 0) return -1;
    char name[80];
    hex(h, 32, name);
    strcat(name, ".pin");
    int f = -1;
    for (int attempt = 0; attempt < 3 && f < 0; attempt++) {
        int g = openat(pfd, name, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (g < 0) break;
        /* GC unlinks a stale pin while it holds it exclusively: a lock on that file pins nothing */
        struct stat a, b;
        if (flock(g, LOCK_SH) == 0 && fstat(g, &a) == 0 && fstatat(pfd, name, &b, AT_SYMLINK_NOFOLLOW) == 0 &&
            a.st_ino == b.st_ino && a.st_dev == b.st_dev)
            f = g;
        else
            close(g);
    }
    close(pfd);
    return f;
}

static int walk_lake_pinned(int dirfd, uint8_t alg, const uint8_t mh[32], uint64_t seq, manifest *m, row_fn fn, void *ctx,
                            uint64_t *rows_checked);

static int walk_lake(int dirfd, uint8_t alg, manifest *m, row_fn fn, void *ctx, uint64_t *rows_checked)
{
    uint64_t seq;
    uint8_t mh[32];
    bool present;
    if (load_head(dirfd, &seq, mh, &present)) return -1;
    if (!present) return fail("no LAKE_HEAD: nothing has been checkpointed");
    int pin = pin_take(dirfd, mh);
    int rc = walk_lake_pinned(dirfd, alg, mh, seq, m, fn, ctx, rows_checked);
    if (pin >= 0) close(pin);
    return rc;
}

static int walk_lake_pinned(int dirfd, uint8_t alg, const uint8_t mh[32], uint64_t seq, manifest *m, row_fn fn, void *ctx,
                            uint64_t *rows_checked)
{
    int ofd = openat(dirfd, "objects", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (ofd < 0) return fail("objects/: %s", errno == ELOOP ? "refusing to follow a symbolic link" : strerror(errno));
    int rc = 0;
    int dfd = dup(ofd);
    DIR *d = dfd >= 0 ? fdopendir(dfd) : NULL;
    if (!d) {
        if (dfd >= 0) close(dfd);
        rc = fail("objects/: cannot list the directory");
    }
    struct dirent *de;
    while (d && !rc && (de = readdir(d))) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        struct stat st;
        if (!obj_name_ok(de->d_name)) rc = fail("unexpected file in objects/: %s", de->d_name);
        else if (fstatat(ofd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(st.st_mode))
            rc = fail("refusing to follow a symbolic link or special file in objects/: %s", de->d_name);
    }
    if (d) closedir(d);
    uint8_t *mb = NULL;
    size_t ml = 0;
    if (!rc) rc = obj_read(ofd, mh, ".man", &mb, &ml);
    if (!rc) rc = parse_manifest(mb, ml, m);
    if (!rc) memcpy(m->hash, mh, 32);
    if (!rc && m->seq != seq) rc = fail("manifest seq differs from LAKE_HEAD");
    lt total;
    memset(&total, 0, sizeof total);
    for (uint32_t ti = 0; !rc && ti < m->nt; ti++) {
        mtable *t = &m->t[ti];
        lt dg;
        memset(&dg, 0, sizeof dg);
        uint64_t live = 0;
        ukey *uk[MAX_INDEXES + 1] = {0}; /* the live rows' keys of each unique index, then (F4) of the primary key */
        size_t nuk[MAX_INDEXES + 1] = {0}, capuk[MAX_INDEXES + 1] = {0};
        aidx pkx; /* the primary key as a unique index over its columns */
        memset(&pkx, 0, sizeof pkx);
        pkx.flags = 1;
        pkx.ncols = (uint8_t)t->s.npk;
        for (int k = 0; k < t->s.npk; k++) pkx.cols[k] = t->s.key[k];
        for (uint32_t k = 0; !rc && k < t->nseg; k++) {
            uint8_t *sb;
            size_t sl;
            if ((rc = obj_read(ofd, t->seg[k], ".seg", &sb, &sl))) break;
            seg g;
            if ((rc = parse_segment(t->vers, t->nvers, t->missing, &t->vers[t->nvers - 1], sb, sl, &g))) {
                free(sb);
                break;
            }
            if (g.n != t->nrows[k]) rc = fail("segment row count differs from the manifest");
            if (!rc && !all_zero(t->dv[k], 32)) {
                uint8_t *dvb;
                size_t dl;
                if (!(rc = obj_read(ofd, t->dv[k], ".dv", &dvb, &dl))) {
                    rc = parse_dv(dvb, dl, t->seg[k], &g, m->seq);
                    free(dvb);
                }
            }
            for (uint32_t i = 0; !rc && i < g.n; i++) {
                const segrow *r = &g.row[i];
                if (r->begin <= m->seq && m->seq < r->end) {
                    lt_add(alg, &dg, r->commit);
                    live++;
                    for (uint32_t x = 0; x <= t->nidx; x++) {
                        ukey key;
                        const aidx *ix = x < t->nidx ? &t->idx[x] : &pkx;
                        if (!(ix->flags & 1) || !ix->ncols || !ukey_of(&t->s, &g, i, ix, &key)) continue; /* format 2: none for no key */
                        if (nuk[x] == capuk[x]) {
                            capuk[x] = capuk[x] ? 2 * capuk[x] : 64;
                            uk[x] = xrealloc(uk[x], capuk[x], sizeof *uk[x]);
                        }
                        uk[x][nuk[x]++] = key;
                    }
                }
                if (fn) rc = fn(ctx, ti, &t->s, &g, i);
            }
            if (rows_checked) *rows_checked += g.n;
            seg_free(&g);
        }
        for (uint32_t x = 0; x <= t->nidx; x++) { /* each unique key held by one live row at most, the primary key's too */
            if (nuk[x]) qsort(uk[x], nuk[x], sizeof *uk[x], cmp_ukey);
            for (size_t j = 1; !rc && j < nuk[x]; j++)
                if (cmp_ukey(&uk[x][j - 1], &uk[x][j]) == 0)
                    rc = x < t->nidx ? fail("lake: two live rows of table %s share a key of unique index %s", t->s.name, t->idx[x].name)
                                     : fail("lake: two live rows of table %s share its primary key", t->s.name);
            for (size_t j = 0; j < nuk[x]; j++) free(uk[x][j].b);
            free(uk[x]);
        }
        uint8_t mine[2048];
        lt_bytes(&dg, mine);
        if (!rc && (memcmp(mine, t->lthash, 2048) != 0 || live != t->live))
            rc = fail("table %s: digest recomputed from lake files differs from the manifest", t->s.name);
        lt_sum(&total, &dg);
    }
    uint8_t sd[32];
    lt_digest(alg, &total, sd);
    if (!rc && memcmp(sd, m->state, 32) != 0) rc = fail("lake: tables do not sum to the manifest digest");
    free(mb);
    close(ofd);
    return rc;
}

/* ---- verify ------------------------------------------------------------------------------- */

typedef struct vctx {
    state *S;
    manifest *m;
} vctx;

static int verify_row(void *ctx, uint32_t ti, const schema *s, const seg *g, uint32_t i)
{
    vctx *x = ctx;
    const segrow *r = &g->row[i];
    table *t = &x->S->t[ti];
    if (r->vid >= t->n) return fail("lake: segment holds an unknown version of table %s", t->s.name);
    ver *v = av(t, r->vid);
    if (!v) return fail("lake: a segment of table %s holds a version the log never made", t->s.name);
    uint64_t end = v->end <= x->m->seq ? v->end : LIVE;
    if (end != LIVE && end <= x->S->boundary_at_lake)
        return fail("lake: a segment of table %s holds a version its boundary retired", t->s.name);
    bool purged = t->purged_at_lake && v->end <= t->purged_at_lake;
    if (memcmp(v->commit, r->commit, 32) != 0 || v->begin != r->begin || end != r->end || v->stub != r->stub ||
        purged != r->purged)
        return fail("lake: a segment row of table %s disagrees with the log", t->s.name);
    if (r->flags == 2 && s->subject >= 0 && v->has_subj) { /* the tombstone names the payload's subject */
        val tv;
        seg_value(s, g, i, s->subject, &tv);
        bool same = s->c[s->subject].type == T_TEXT
                        ? tv.len == v->subj_len && (!tv.len || memcmp(tv.s, v->subj_s, tv.len) == 0)
                        : tv.i == v->subj_i;
        if (!same) return fail("lake: a tombstone of table %s names another subject than its row in the log", t->s.name);
    }
    if (v->seen) return fail("lake: version in two segments");
    v->seen = true;
    return 0;
}

/* --anchor FILE: the writer's external anchor. Two records, at offsets 0 and 512, each "IMDBANC1" |
 * db id | the descriptor of the commit it names (u64 seq, u32 header length, hash, signature) | u32
 * epoch | u32 0 | CRC32C of the 140 bytes (a torn rewrite damages only one). Read here; each is
 * authenticated after replay, by the signature it carries under the key of the epoch it names
 * (commit 0: the genesis hash), and the newest counts. */
static int load_anchor(const char *path, state *S)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return fail("anchor %s: %s", path, strerror(errno));
    uint8_t b[512 + 144 + 1];
    ssize_t n = pread(fd, b, sizeof b, 0);
    close(fd);
    if (n != 512 + 144) return fail("anchor %s: wrong length (%zd bytes)", path, n); /* created whole, rewritten in place */
    for (size_t off = 0; off < 512 + 144; off += 512) {
        const uint8_t *r = b + off;
        if (memcmp(r, "IMDBANC1", 8) != 0 || a_crc32c(r, 140) != le32(r + 140) || le32(r + 136) != 0) continue; /* torn */
        if (memcmp(r + 8, S->m.db_id, 16) != 0) return fail("anchor %s belongs to another database", path);
        memcpy(S->anc_rec[S->anc_n++], r, 144);
    }
    if (!S->anc_n) return fail("anchor %s: damaged (no intact record)", path);
    return 0;
}

/* After replay, with every writer key the log holds: the anchor's newest authentic record must be
 * a commit of this history (or one a promotion abandoned); one this directory is behind is refused. */
static int anchor_final(state *S, const char *path)
{
    int best = -1;
    bool ahead = false;
    for (int a = 0; a < S->anc_n; a++) {
        const uint8_t *r = S->anc_rec[a];
        uint64_t seq = le64(r + 24);
        uint32_t ep = le32(r + 132);
        bool known = ep < S->K.nek;
        if (known && seq == 0) {
            uint8_t g[24], h[32];
            memcpy(g, "IMDBGEN1", 8);
            memcpy(g + 8, S->m.db_id, 16);
            a_sha256(g, sizeof g, h);
            if (memcmp(h, r + 36, 32) != 0) return fail("anchor %s: commit 0 with another hash", path);
        } else if (known) {
            uint8_t msg[52];
            memcpy(msg, "IMDBSIG2", 8);
            put64(msg + 8, seq);
            put32(msg + 16, le32(r + 32));
            memcpy(msg + 20, r + 36, 32);
            if (!a_ed25519_verify(S->K.ek[ep], msg, sizeof msg, r + 68))
                return fail("anchor %s is not signed by this database's writer (epoch %u)", path, ep);
        }
        const uint8_t *bb = best >= 0 ? S->anc_rec[best] : NULL;
        if (!bb || ep > le32(bb + 132) || (ep == le32(bb + 132) && seq > le64(bb + 24))) {
            best = a;
            ahead = !known;
        }
    }
    const uint8_t *r = S->anc_rec[best];
    uint64_t seq = le64(r + 24);
    uint32_t ep = le32(r + 132);
    if (ahead)
        return fail("the anchor names commit %llu of writer epoch %u, but this directory is at epoch %u: a newer writer "
                    "holds it", (unsigned long long)seq, ep, S->K.epoch);
    uint32_t at = keys_epoch_at(&S->K, seq);
    if (ep < at && S->K.eprom[ep + 1] && seq >= S->K.efirst[ep + 1]) {
        snprintf(S->note, sizeof S->note, "the anchor names commit %llu of writer epoch %u, which the promotion to epoch %u "
                 "abandoned", (unsigned long long)seq, ep, ep + 1);
        return 0;
    }
    if (seq > S->seq)
        return fail("the log ends at commit %llu, but the anchor names commit %llu: an older copy, or lost commits",
                    (unsigned long long)S->seq, (unsigned long long)seq);
    if (seq && (!S->anc_seen[best] || S->anc_epoch_at[best] != ep || memcmp(S->anc_hash_at[best], r + 36, 32) != 0))
        return fail("the anchor names commit %llu with another hash: a different history", (unsigned long long)seq);
    return 0;
}

/* ---- FLOOR (stage 3a (c2)): a copy whose log was cut below commit F ---------------------------- */

static int head_manifest(int dirfd, const uint8_t mh[32], manifest *m);
static int writers_entry(const meta *m, keys *k, rd *r, uint32_t i, uint64_t *lastp, uint64_t S, const char *what);

typedef struct flr {
    bool present;
    uint64_t seq, time;
    uint8_t hash[32], digest[32], prev[32], man_hash[32];
    manifest m; /* F's: the tables at the floor */
} flr;

/* the record, every part from META's keys: the key changes up to F in order, then F's header and signature (its
 * descriptor rebuilt as a body without payload: a publish carries no row), then F's manifest against the hash F's
 * publish op names; the segment starts it carries become the state's */
static int floor_load(int dirfd, state *S, flr *f)
{
    memset(f, 0, sizeof *f);
    int fd = openat(dirfd, "FLOOR", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0 && errno == ENOENT) return 0;
    if (fd >= 0) close(fd);
    uint8_t *b;
    size_t n;
    if (read_file(dirfd, "FLOOR", &b, &n, MAX_OBJECT)) return -1;
    int rc = 0;
    if (later_magic(b, n, "IMDBFLR1"))
        rc = fail("FLOOR: %.8s, written by a later imagedb, which format 1 does not read", (const char *)b);
    else if (n < 64 || a_crc32c(b, n - 4) != le32(b + n - 4) || memcmp(b, "IMDBFLR1", 8) != 0 || memcmp(b + 8, S->m.db_id, 16) != 0)
        rc = fail("FLOOR: damaged or another database's");
    rd r = {b, n - 4, 24, false};
    uint64_t F = rc ? 0 : rd_u64(&r);
    uint32_t hlen = rd_u32(&r);
    const uint8_t *h = rd_bytes(&r, hlen), *sig = rd_bytes(&r, 64);
    uint32_t cnt = rd_u32(&r);
    if (!rc && (r.bad || !F || hlen < 86 || cnt >= 4096u)) rc = fail("FLOOR: malformed");
    uint64_t last = 0;
    for (uint32_t i = 0; !rc && i < cnt; i++) {
        int er = writers_entry(&S->m, &S->K, &r, i, &last, UINT64_MAX, "FLOOR");
        rc = er == 1 ? fail("FLOOR: malformed") : er;
    }
    if (!rc && last > F) rc = fail("FLOOR: a key change past the floor");
    uint32_t ns = rc ? 0 : rd_u32(&r);
    if (!rc && (r.bad || ns > rd_left(&r) / 16)) rc = fail("FLOOR: malformed segment starts");
    for (uint32_t i = 0; !rc && i < ns; i++) {
        uint64_t s = rd_u64(&r), t = rd_u64(&r);
        if (!s || s > F || !t || (S->nstart && (s <= S->start_seq[S->nstart - 1] || t <= S->start_time[S->nstart - 1]))) {
            rc = fail("FLOOR: its segment starts are not ascending below the floor");
            break;
        }
        if (S->nstart == S->capstart) {
            S->capstart = S->capstart ? 2 * S->capstart : 64;
            S->start_seq = xrealloc(S->start_seq, S->capstart, sizeof *S->start_seq);
            S->start_time = xrealloc(S->start_time, S->capstart, sizeof *S->start_time);
        }
        S->start_seq[S->nstart] = s;
        S->start_time[S->nstart++] = t;
    }
    uint64_t ml = rc ? 0 : rd_u64(&r);
    const uint8_t *man = rc ? NULL : rd_bytes(&r, ml);
    if (!rc && (r.bad || rd_left(&r))) rc = fail("FLOOR: malformed manifest");
    if (!rc) { /* commit F: the body its frame had, less the payload */
        size_t bl = 1 + 4 + 8 + 32 + 64 + hlen + 4;
        uint8_t *body = xcalloc(bl, 1), tagged[8];
        body[0] = 2;
        put32(body + 1, hlen);
        put64(body + 5, F);
        memcpy(tagged, "IMDBCHN2", 8);
        a_sha256_ctx hc;
        a_sha256_init(&hc);
        a_sha256_update(&hc, tagged, 8);
        a_sha256_update(&hc, h, hlen);
        a_sha256_final(&hc, body + 13);
        memcpy(body + 45, sig, 64);
        memcpy(body + 109, h, hlen);
        commit c;
        memset(&c, 0, sizeof c);
        rc = decode_body(body, bl, &S->m, &S->K, &c); /* the hash, then the signature under the key at F; c points into
                                                       * body until commit_free, so body goes after it */
        const uint8_t *mh = NULL;
        for (uint32_t i = 0; !rc && i < c.nops && !mh; i++)
            if (c.ops[i].code == 10 || c.ops[i].code == 11 || c.ops[i].code == 12 || c.ops[i].code == 18) mh = c.ops[i].manifest;
        uint8_t got[32];
        if (!rc) a_sha256(man, ml, got);
        if (!rc && (c.seq != F || !mh)) rc = fail("FLOOR: its header is not commit %llu's, or publishes no manifest", (unsigned long long)F);
        else if (!rc && memcmp(got, mh, 32) != 0) rc = fail("FLOOR: the manifest is not the one commit %llu published", (unsigned long long)F);
        if (!rc && !(rc = parse_manifest(man, ml, &f->m))) {
            f->present = true;
            f->seq = F;
            f->time = c.time;
            memcpy(f->hash, c.hash, 32);
            memcpy(f->digest, c.digest, 32);
            memcpy(f->prev, c.prev, 32);
            memcpy(f->man_hash, got, 32);
        }
        if (c.ops) commit_free(&c);
        free(body);
    }
    free(b);
    return rc;
}

typedef struct seedctx {
    state *S;
    uint64_t F;
    uint8_t *buf;
    size_t cap;
} seedctx;

/* a lake row begun at or before the floor: a version live there, with its row (re-encoded: the segment check matched
 * it to its commitment), its unique keys and its subject */
static int seed_row(void *ctx, uint32_t ti, const schema *s, const seg *g, uint32_t i)
{
    seedctx *x = ctx;
    const segrow *r = &g->row[i];
    if (r->begin > x->F) return 0;
    state *S = x->S;
    if (ti >= S->nt) return fail("lake: a table made past the floor holds a row begun before it");
    table *t = &S->t[ti];
    if (r->vid >= t->floor_n || av(t, r->vid))
        return fail("lake: version %llu of table %s is not one the floor had", (unsigned long long)r->vid, t->s.name);
    ver *v = av_need(t, r->vid);
    memcpy(v->commit, r->commit, 32);
    v->begin = r->begin;
    v->stub = r->stub;
    v->end = r->end <= x->F ? r->end : LIVE; /* a seed's floor is its snapshot: history ended by it stays history */
    if (r->purged && v->end != LIVE && v->end > t->purged_at_lake) /* every version ended before a purge is purged: */
        t->purged_at_lake = v->end;                                   /* the highest such end divides them */
    if (r->flags != 1) { /* a row or a tombstone: the subject (and a row's payload) */
        val vals[MAX_COLS];
        for (int c = 0; c < s->ncols; c++) seg_value(s, g, i, c, &vals[c]);
        if (!r->flags && v->end == LIVE) {
            /* F1: under the row's own version, from the segment's own columns by position (a column dropped since
             * is still in the row's bytes and its commitment) */
            const aver *rv = t->nvers > 1 ? aver_at(t, r->begin) : &t->vers[0];
            val own[MAX_COLS];
            seg_own_row(g->gv, g, i, rv, own); /* the walked manifest's version: F's history may end before it */
            size_t rl = encode_row(&rv->s, own, &x->buf, &x->cap);
            v->row = xcalloc(rl ? rl : 1, 1);
            memcpy(v->row, x->buf, rl);
            v->row_len = (uint32_t)rl;
            for (uint32_t k = 0; k < t->nidx; k++)
                if (t->idx[k].uk && uk_add(t, &t->idx[k], vals, r->vid, x->F)) return -1;
            if (uk_add(t, &t->pkx, vals, r->vid, x->F)) return -1;
        }
        if (s->subject >= 0) {
            const val *sv = &vals[s->subject];
            v->has_subj = true;
            v->subj_i = sv->i;
            v->subj_len = sv->len;
            if (sv->len) {
                v->subj_s = xcalloc(sv->len, 1);
                memcpy(v->subj_s, sv->s, sv->len);
            }
        }
    }
    if (v->end != LIVE) return 0; /* not in the digest at F */
    if (!v->row) t->live_nokey++; /* F2b-2: an erased row live at F, its key unknown */
    lt_add(S->m.alg, &t->d, v->commit);
    lt_add(S->m.alg, &S->glob, v->commit);
    t->live++;
    return 0;
}

/* the state at the floor: the tables from F's manifest, the versions from the current lake's rows begun by F (each
 * table's LtHash and live count F's manifest's, their sum F's signed digest); then the replay continues from F */
static int floor_seed(int dirfd, state *S, flr *f)
{
    S->format = f->m.format; /* format 2: F's manifest says the format the log reached at F */
    S->t = xcalloc(f->m.nt ? f->m.nt : 1, sizeof *S->t);
    S->nt = f->m.nt;
    for (uint32_t i = 0; i < f->m.nt; i++) {
        table *t = &S->t[i];
        const mtable *mt = &f->m.t[i];
        t->s = mt->s;
        t->s.raw = xcalloc(mt->s.rawlen ? mt->s.rawlen : 1, 1);
        memcpy(t->s.raw, mt->s.raw, mt->s.rawlen);
        t->n = t->floor_n = mt->versions;
        t->horizon = mt->horizon;
        t->horizon_at_lake = mt->horizon;
        t->retention = mt->retention;
        snprintf(t->kname0, sizeof t->kname0, "%s", mt->kname0); /* format 2: version 1's key name, F's */
        t->created_at = mt->created_at;
        t->dropped_at = t->dropped_at_lake = mt->dropped_at;
        memcpy(t->idx, mt->idx, sizeof t->idx);
        t->nidx = mt->nidx;
        for (uint32_t k = 0; k < t->nidx; k++) t->idx[k].uk = (t->idx[k].flags & 1) ? xcalloc(1, sizeof *t->idx[k].uk) : NULL;
        t->pkx = pk_index(&t->s);
        t->nvers = mt->nvers; /* F1: F's schema history: its versions and what older rows read for added columns */
        t->vers = xcalloc(mt->nvers ? mt->nvers : 1, sizeof *t->vers);
        for (uint32_t k = 0; k < mt->nvers; k++) {
            t->vers[k] = mt->vers[k];
            t->vers[k].s.raw = xcalloc(mt->vers[k].s.rawlen ? mt->vers[k].s.rawlen : 1, 1);
            memcpy(t->vers[k].s.raw, mt->vers[k].s.raw, mt->vers[k].s.rawlen);
            if (mt->vers[k].def) { /* F1 stage 4: a SET DEFAULT's value, the version's own */
                t->vers[k].def = xcalloc(mt->vers[k].def_len ? mt->vers[k].def_len : 1, 1);
                memcpy(t->vers[k].def, mt->vers[k].def, mt->vers[k].def_len);
            }
            if (mt->vers[k].ctext) { /* F2b-1: an ADD CHECK's text, the version's own */
                t->vers[k].ctext = xcalloc(mt->vers[k].clen + 1, 1);
                memcpy(t->vers[k].ctext, mt->vers[k].ctext, mt->vers[k].clen);
            }
        }
        for (int c = 0; c < MAX_COLS; c++) {
            t->missing[c] = mt->missing[c];
            t->has_wdef[c] = mt->has_wdef[c];
            t->ckind[c] = mt->ckind[c]; /* F2a: F's CREATE DEFAULTs */
            t->cseq[c] = mt->cseq[c]; /* F2a-2 */
            t->wkind[c] = mt->wkind[c];
            t->wseqid[c] = mt->wseqid[c];
            t->cdef_len[c] = mt->cdef_len[c];
            if (mt->cdef[c]) {
                t->cdef[c] = xcalloc(mt->cdef_len[c] ? mt->cdef_len[c] : 1, 1);
                memcpy(t->cdef[c], mt->cdef[c], mt->cdef_len[c]);
            }
            if (!mt->missing_text[c] || !mt->missing[c].s) continue; /* a TEXT one points into its bytes; others are i */
            size_t tl = (size_t)(mt->missing[c].s - mt->missing_text[c]) + mt->missing[c].len;
            t->missing_text[c] = xcalloc(tl ? tl : 1, 1);
            memcpy(t->missing_text[c], mt->missing_text[c], tl);
            t->missing[c].s = t->missing_text[c] + (mt->missing[c].s - mt->missing_text[c]);
        }
        t->ck0 = mt->nck0 ? checks_dup(mt->ck0, mt->nck0) : NULL; /* F2b-1: F's CHECKs, version 1's and the live ones */
        t->nck0 = mt->nck0;
        live_rebuild(t);
        t->fk0 = mt->nfk0 ? xcalloc(mt->nfk0, sizeof *t->fk0) : NULL; /* F2b-2: F's FOREIGN KEYs */
        if (mt->nfk0) memcpy(t->fk0, mt->fk0, (size_t)mt->nfk0 * sizeof *t->fk0);
        t->nfk0 = mt->nfk0;
        lfk_rebuild(t);
    }
    if (f->m.nen) { /* F3g: F's ENUM types (before its views, whose CASTs name them), at F */
        S->en = xcalloc(f->m.nen, sizeof *S->en);
        S->en_lake = xcalloc(f->m.nen, sizeof *S->en_lake); /* the lake's snapshot may be F itself */
        for (uint32_t i = 0; i < f->m.nen; i++) aenum_copy(&S->en[i], &f->m.en[i]), aenum_copy(&S->en_lake[i], &f->m.en[i]);
        S->nen = S->capen = S->nen_lake = f->m.nen;
    }
    S->ro = f->m.ro; /* L: F's roles and grants, at F (the lake's snapshot may be F itself) */
    memset(&f->m.ro, 0, sizeof f->m.ro);
    S->n5_lake = f->m.n5, S->n6_lake = f->m.n6;
    S->s5_lake = xcalloc(f->m.n5, 1);
    S->s6_lake = xcalloc(f->m.n6, 1);
    memcpy(S->s5_lake, f->m.s5, f->m.n5);
    memcpy(S->s6_lake, f->m.s6, f->m.n6);
    for (uint32_t i = 0; i < f->m.nv; i++) /* P2 S7: F's views, a live one's definition the replay's rules read */
        view_push(S, f->m.v[i].name, f->m.v[i].created_at, f->m.v[i].dropped_at, f->m.v[i].def);
    /* P2 S7b: each live one's text against F's catalog, as at its own commit (what it names is live and unchanged since:
     * RESTRICT); N slice 2a: F's catalog is later than these views' commits, so format 1's 64-column join rule (a view's own
     * commit's) is not asked here: an older binary's ADD COLUMN may have taken a join past it */
    ab_set_join_width_rule(false);
    for (uint32_t i = 0; i < f->m.nv; i++)
        if (f->m.v[i].def && view_bind_check(S, f->m.v[i].def, "the floor's manifest")) {
            ab_set_join_width_rule(true);
            return -1;
        }
    ab_set_join_width_rule(true);
    if (f->m.nsq) { /* F2a-2: F's sequences, their states at F */
        S->sq = xcalloc(f->m.nsq, sizeof *S->sq);
        memcpy(S->sq, f->m.sq, f->m.nsq * sizeof *S->sq);
        S->nsq = S->capsq = f->m.nsq;
        S->sq_lake = xcalloc(f->m.nsq, sizeof *S->sq_lake); /* the lake's snapshot may be F itself */
        memcpy(S->sq_lake, f->m.sq, f->m.nsq * sizeof *S->sq_lake);
        S->nsq_lake = f->m.nsq;
    }
    S->nv_at_lake = S->nv;
    S->boundary = f->m.boundary;
    manifest m;
    memset(&m, 0, sizeof m);
    seedctx x = {S, f->seq, NULL, 0};
    uint64_t rows = 0;
    int rc = walk_lake(dirfd, S->m.alg, &m, seed_row, &x, &rows); /* LAKE_HEAD's manifest: the walk parses it into m */
    free(x.buf);
    if (!rc && !all_zero(m.rhash, 32)) { /* L: F's names and verifiers the current lake's roles object still holds */
        int rofd = openat(dirfd, "objects", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        uint8_t *rb = NULL;
        size_t rl = 0;
        rc = rofd < 0 ? fail("objects/: cannot open") : obj_read(rofd, m.rhash, ".rol", &rb, &rl) ? -1 : roles_fill(&S->ro, rb, rl, false);
        free(rb);
        if (rofd >= 0) close(rofd);
    }
    if (!rc && S->lake_seq == f->seq) { /* the lake is F's: its roles object as the model's */
        abuf eo = {0};
        uint8_t oh[32];
        roles_obj(&S->ro, &eo, oh);
        S->o_lake = eo.p, S->no_lake = eo.n;
    }
    manifest_free(&m);
    for (uint32_t i = 0; !rc && i < S->nt; i++) {
        uint8_t got[2048];
        lt_bytes(&S->t[i].d, got);
        if (memcmp(got, f->m.t[i].lthash, 2048) != 0 || S->t[i].live != f->m.t[i].live)
            rc = fail("lake: the rows of table %s at the floor (commit %llu) are not the floor's", S->t[i].s.name,
                      (unsigned long long)f->seq);
    }
    uint8_t d[32];
    lt_digest(S->m.alg, &S->glob, d);
    if (!rc && memcmp(d, f->digest, 32) != 0)
        rc = fail("the state at the floor (commit %llu) is not the one its commit signed", (unsigned long long)f->seq);
    if (!rc) {
        S->seq = f->seq;
        S->floor = f->seq;
        S->floor_time = f->time;
        memcpy(S->last_manifest, f->man_hash, 32); /* the floor published it: the last publish so far */
        if (S->lake_seq == f->seq) { /* a seeded copy: its lake is the floor's, never reached in the replay */
            memcpy(S->lake_prev_manifest, f->m.prev_manifest, 32);
            for (uint32_t ti = 0; ti < S->nt; ti++) {
                S->t[ti].d_at_lake = S->t[ti].d;
                memcpy(S->t[ti].idx_at_lake, S->t[ti].idx, sizeof S->t[ti].idx);
                S->t[ti].nidx_at_lake = S->t[ti].nidx;
                S->t[ti].retention_at_lake = S->t[ti].retention;
                S->t[ti].dropped_at_lake = S->t[ti].dropped_at;
                S->t[ti].n_at_lake = S->t[ti].n;
                S->t[ti].nvers_at_lake = S->t[ti].nvers;
            }
            S->format_at_lake = S->format >= 2 ? 2 : 1;
            S->boundary_at_lake = S->boundary;
            memcpy(S->lake_digest, f->digest, 32);
            memcpy(S->lake_prev, f->prev, 32);
            S->lake_recorded = memcmp(S->lake_manifest, f->man_hash, 32) == 0;
        }
        memcpy(S->head, f->hash, 32);
    }
    return rc;
}

/* F1: a manifest's schema history is the log's at the lake snapshot commit: as many versions, each at its commit, of
 * the same schema bytes and positions (its hash), made by the same ALTER (a SET DEFAULT's value too: no hash covers
 * it), and every position they added reading the same missing value */
static bool same_history(const mtable *mt, const table *t)
{
    if (!t->nvers_at_lake || mt->nvers != t->nvers_at_lake || t->nvers < t->nvers_at_lake) return false;
    for (uint32_t k = 0; k < mt->nvers; k++) {
        const aver *a = &mt->vers[k], *b = &t->vers[k];
        if (a->since != b->since || a->s.rawlen != b->s.rawlen || memcmp(a->s.raw, b->s.raw, a->s.rawlen) != 0 ||
            memcmp(a->hash, b->hash, 32) != 0 || a->akind != b->akind || a->apos != b->apos || a->def_len != b->def_len ||
            a->aclock != b->aclock || /* F2a */
            (a->def_len && memcmp(a->def, b->def, a->def_len) != 0) ||
            strcmp(a->cname, b->cname) || a->clen != b->clen || (a->clen && memcmp(a->ctext, b->ctext, a->clen)) || /* F2b-1 */
            memcmp(&a->afk, &b->afk, sizeof a->afk)) /* F2b-2 */
            return false;
    }
    if (mt->nfk0 != t->nfk0 || (mt->nfk0 && memcmp(mt->fk0, t->fk0, (size_t)mt->nfk0 * sizeof *mt->fk0))) return false; /* F2b-2 */
    if (mt->nck0 != t->nck0) return false; /* F2b-1: version 1's CHECKs, which no version holds */
    for (uint16_t q = 0; q < mt->nck0; q++)
        if (strcmp(mt->ck0[q].name, t->ck0[q].name) || mt->ck0[q].len != t->ck0[q].len ||
            memcmp(mt->ck0[q].text, t->ck0[q].text, mt->ck0[q].len))
            return false;
    for (int p = 0; p < mt->vers[0].npos; p++) /* F2a: the CREATE's DEFAULTs, which no version's hash covers */
        if (mt->ckind[p] != t->ckind[p] || mt->cdef_len[p] != t->cdef_len[p] || mt->cseq[p] != t->cseq[p] || /* F2a-2 */
            (mt->cdef_len[p] && memcmp(mt->cdef[p], t->cdef[p], mt->cdef_len[p]) != 0))
            return false;
    for (int p = mt->vers[0].npos; p < mt->vers[mt->nvers - 1].npos; p++) { /* each added position, by its ADD's type */
        uint8_t ty = 0;
        for (uint32_t k = 0; k < mt->nvers && !ty; k++)
            if (mt->vers[k].at[p] >= 0) ty = mt->vers[k].s.c[mt->vers[k].at[p]].type;
        if (!val_same(&mt->missing[p], &t->missing[p], ty)) return false;
    }
    return true;
}


/* F5c (manifest 21): each table's last change by the one-step rule against the generation the head retains: a table
 * whose entry differs from that generation's in what the layer reads (lkey), a table new since, and every table where
 * none is retained (an ERASE's head, the first) changed at the head's commit, at the time of the commit before it (where
 * this log holds that commit); the others carry the retained generation's commit and time */
static int check_changed(int dirfd, const manifest *m, const state *S)
{
    manifest pm;
    memset(&pm, 0, sizeof pm);
    bool have = false;
    int rc = 0;
    if (!all_zero(m->prev_manifest, 32)) {
        int ofd = openat(dirfd, "objects", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        uint8_t *pb = NULL;
        size_t pl = 0;
        if (ofd < 0) rc = fail("objects/: cannot open");
        else if (obj_read(ofd, m->prev_manifest, ".man", &pb, &pl) || parse_manifest(pb, pl, &pm)) rc = -1;
        else have = true;
        free(pb);
        if (ofd >= 0) close(ofd);
    }
    for (uint32_t i = 0; !rc && i < m->nt; i++) {
        const mtable *t = &m->t[i];
        bool carried = have && i < pm.nt && !memcmp(pm.t[i].lkey, t->lkey, 32);
        uint64_t want = carried ? pm.t[i].changed : m->seq;
        if (t->changed != want)
            rc = fail("table %s: the manifest says its layer last changed at commit %llu, the lake gives %llu", t->s.name,
                      (unsigned long long)t->changed, (unsigned long long)want);
        else if (carried ? t->changed_us != pm.t[i].changed_us : S->lake_prev_time_known && t->changed_us != S->lake_prev_time)
            rc = fail("table %s: the manifest gives its last change another time than the log's", t->s.name);
    }
    if (have) manifest_free(&pm);
    return rc;
}

/* ---- F5c: the Iceberg layer, read by the auditor's own readers (aice.c) ---------------------------------------- */

typedef struct icheck {
    uint32_t tables, snaps, files, vectors;
} icheck;

/* the files a table's metadata names: its directory holds exactly these */
typedef struct inames {
    char (*n)[128];
    uint32_t nn, cap;
} inames;

static void in_add(inames *x, const char *path)
{
    const char *b = strrchr(path, '/');
    b = b ? b + 1 : path;
    for (uint32_t k = 0; k < x->nn; k++)
        if (!strcmp(x->n[k], b)) return;
    if (x->nn == x->cap) {
        x->cap = x->cap ? x->cap * 2 : 32;
        x->n = xrealloc(x->n, x->cap, sizeof *x->n);
    }
    snprintf(x->n[x->nn++], sizeof x->n[0], "%s", b);
}

/* the rows of a segment not visible at S by the auditor's own model: flagged (a stub, purged), or ended at or before S
 * (the generation's deletion vector): ascending, malloc'd; and its last vid (its rows' vids ascend) */
static int dead_at(int ofd, const mtable *t, uint32_t k, uint64_t S, uint64_t **pos, size_t *n, uint64_t *maxvid)
{
    *pos = NULL;
    *n = 0;
    uint8_t *sb;
    size_t sl;
    if (obj_read(ofd, t->seg[k], ".seg", &sb, &sl)) return -1;
    seg g;
    if (parse_segment(t->vers, t->nvers, t->missing, &t->vers[t->nvers - 1], sb, sl, &g)) {
        free(sb);
        return -1;
    }
    int rc = 0;
    if (!all_zero(t->dv[k], 32)) {
        uint8_t *dvb;
        size_t dl;
        if (!(rc = obj_read(ofd, t->dv[k], ".dv", &dvb, &dl))) {
            rc = parse_dv(dvb, dl, t->seg[k], &g, S);
            free(dvb);
        }
    }
    uint64_t *p = xcalloc(g.n ? g.n : 1, sizeof *p);
    size_t c = 0;
    for (uint32_t i = 0; !rc && i < g.n; i++)
        if (g.row[i].flags || g.row[i].end <= S) p[c++] = i;
    if (maxvid) *maxvid = g.n ? g.row[g.n - 1].vid : 0;
    seg_free(&g);
    if (rc) {
        free(p);
        return -1;
    }
    *pos = p;
    *n = c;
    return 0;
}

/* a snapshot's dead rows by segment, each parsed once (dead_at) */
typedef struct dcache {
    uint64_t **pos;
    size_t *n;
    uint64_t *maxvid;
    bool *have;
    uint32_t nseg;
} dcache;

static int dead_get(int ofd, const mtable *t, uint32_t k, uint64_t S, dcache *dc, const uint64_t **pos, size_t *n,
                    uint64_t *maxvid)
{
    if (!dc->have[k]) {
        if (dead_at(ofd, t, k, S, &dc->pos[k], &dc->n[k], &dc->maxvid[k])) return -1;
        dc->have[k] = true;
    }
    *pos = dc->pos[k];
    *n = dc->n[k];
    if (maxvid) *maxvid = dc->maxvid[k];
    return 0;
}

static void dcache_free(dcache *dc)
{
    for (uint32_t k = 0; k < dc->nseg; k++) free(dc->pos[k]);
    free(dc->pos);
    free(dc->n);
    free(dc->maxvid);
    free(dc->have);
}

/* a file the layer names by its absolute path: a file of this table's metadata directory, read */
static uint8_t *ice_read(int mfd, const char *mloc, const char *path, size_t *len, inames *nm)
{
    size_t ml = strlen(mloc);
    if (strncmp(path, mloc, ml) || path[ml] != '/' || strchr(path + ml + 1, '/') || strlen(path + ml + 1) >= 128) {
        fail("iceberg: %s is not a file of its table's metadata directory", path);
        return NULL;
    }
    in_add(nm, path);
    uint8_t *b = NULL;
    if (read_file(mfd, path + ml + 1, &b, len, 1ull << 30)) return NULL;
    return b;
}

static bool ice_path(const uint8_t *p, size_t l, char *out, size_t cap)
{
    if (!p || l >= cap) return false;
    memcpy(out, p, l);
    out[l] = 0;
    return strlen(out) == l;
}

/* one snapshot of table t labelled S, read at its generation's commit at (its entry t; the head's older or NULL): its manifest list,
 * its data manifest (each of the generation's segments in order, ADDED or EXISTING as the older holds it, its rows, an
 * EXISTING one's sequence numbers and first row the older's) and its vectors (each exactly the rows its data file holds
 * that are not visible at S); its first-row-id above every vid its files hold. ofr: the older's files' first rows (out,
 * for the head's EXISTING ones); *rows: the rows its data files hold */
static int ice_snap(int ofd, int mfd, const char *loc, const char *mloc, const mtable *t, const mtable *older, uint64_t S,
                    uint64_t S0, uint64_t at, const char *list, uint64_t first_row, uint64_t *ofr, const uint64_t *ofr_old,
                    uint64_t *rows, inames *nm, icheck *ic)
{
    dcache dc = {xcalloc(t->nseg ? t->nseg : 1, sizeof(uint64_t *)), xcalloc(t->nseg ? t->nseg : 1, sizeof(size_t)),
                 xcalloc(t->nseg ? t->nseg : 1, sizeof(uint64_t)), xcalloc(t->nseg ? t->nseg : 1, 1), t->nseg};
    size_t ll;
    uint8_t *lb = ice_read(mfd, mloc, list, &ll, nm);
    if (!lb) {
        dcache_free(&dc); /* a list that cannot be read: nothing kept (the flip test's leak reports) */
        return -1;
    }
    aocf lo;
    const char *why;
    int rc = aocf_read(lb, ll, &lo, &why) ? fail("iceberg: %s: %s", list, why) : 0;
    char want[4500];
    if (older) snprintf(want, sizeof want, "%s/snap-%llu-%llu.avro", mloc, (unsigned long long)S, (unsigned long long)S0);
    else snprintf(want, sizeof want, "%s/snap-%llu.avro", mloc, (unsigned long long)S); /* F5c 9.1: names carry the labels */
    if (!rc && strcmp(list, want)) rc = fail("iceberg: table %s: snapshot %llu's manifest list is not its own", t->s.name, (unsigned long long)S);
    arr r = {lo.records, lo.rlen, 0, false};
    uint32_t ndata = 0, ndel = 0;
    uint64_t maxvid = 0;
    bool anyvid = false;
    *rows = 0;
    for (uint64_t q = 0; !rc && q < lo.nrec; q++) { /* each manifest the list names, a manifest_file record */
        size_t pl;
        const uint8_t *pp = ar_bytes(&r, &pl);
        int64_t mlen = ar_long(&r), spec = ar_long(&r), content = ar_long(&r), seq = ar_long(&r), minseq = ar_long(&r),
                added_sid = ar_long(&r), nadd = ar_long(&r), nexist = ar_long(&r), ndelf = ar_long(&r), radd = ar_long(&r),
                rexist = ar_long(&r), rdel = ar_long(&r), lfrid = -1;
        if (ar_long(&r)) lfrid = ar_long(&r); /* first_row_id */
        char mp[4400];
        if (r.bad || !ice_path(pp, pl, mp, sizeof mp)) {
            rc = fail("iceberg: %s: a manifest list record that does not read", list);
            break;
        }
        if (spec || seq != (int64_t)S || added_sid != (int64_t)S || (content != 0 && content != 1) || (content == 0 ? ndata++ : ndel++)) {
            rc = fail("iceberg: %s: its manifests are not one data manifest and at most one of vectors at the snapshot", list);
            break;
        }
        size_t mn;
        uint8_t *mb = ice_read(mfd, mloc, mp, &mn, nm);
        if (!mb) {
            rc = -1;
            break;
        }
        aocf mo;
        if (aocf_read(mb, mn, &mo, &why)) rc = fail("iceberg: %s: %s", mp, why);
        if (!rc && (uint64_t)mlen != mn) rc = fail("iceberg: %s: its manifest_length is not its size", list);
        arr er = {mo.records, mo.rlen, 0, false};
        uint32_t covered = 0, cadd = 0, cexist = 0;
        uint64_t crows_add = 0, crows_exist = 0, crows_del = 0, next_frid = first_row;
        uint8_t *seen = content == 1 ? xcalloc(t->nseg ? t->nseg : 1, 1) : NULL;
        for (uint64_t x = 0; !rc && x < mo.nrec; x++) { /* each entry, a manifest_entry record */
            int64_t status = ar_long(&er);
            int64_t sid = -1, dseq = -1, fseq = -1, frid = -1, off = -1, clen = -1;
            if (ar_long(&er)) sid = ar_long(&er);
            if (ar_long(&er)) dseq = ar_long(&er);
            if (ar_long(&er)) fseq = ar_long(&er);
            int64_t fcontent = ar_long(&er);
            size_t fl, ffl, rl = 0;
            const uint8_t *fp = ar_bytes(&er, &fl), *ff = ar_bytes(&er, &ffl), *rp = NULL;
            int64_t count = ar_long(&er), size = ar_long(&er);
            if (ar_long(&er)) frid = ar_long(&er);
            if (ar_long(&er)) rp = ar_bytes(&er, &rl);
            if (ar_long(&er)) off = ar_long(&er);
            if (ar_long(&er)) clen = ar_long(&er);
            if (er.bad || !fp || !ff || fcontent != content || count < 0 || size < 0) {
                rc = fail("iceberg: %s: an entry that does not read", mp);
                break;
            }
            if (content == 0) { /* a data file: the generation's segment k, in order */
                char sp[4400], hx[65];
                uint32_t k = (uint32_t)x;
                if (k >= t->nseg) {
                    rc = fail("iceberg: %s: more data files than the generation's segments", mp);
                    break;
                }
                hex(t->seg[k], 32, hx);
                snprintf(sp, sizeof sp, "%s/objects/%s.seg", loc, hx);
                int64_t ok_frid = -1; /* an EXISTING one's: the older snapshot's for it */
                for (uint32_t o2 = 0; older && o2 < older->nseg && ok_frid < 0; o2++)
                    if (!memcmp(older->seg[o2], t->seg[k], 32)) ok_frid = (int64_t)ofr_old[o2];
                bool existing = ok_frid >= 0;
                struct stat st;
                char sn[80];
                snprintf(sn, sizeof sn, "%s.seg", hx);
                if (fl != strlen(sp) || memcmp(fp, sp, fl) || ffl != 7 || memcmp(ff, "PARQUET", 7) || (uint64_t)count != t->nrows[k] ||
                    fstatat(ofd, sn, &st, AT_SYMLINK_NOFOLLOW) != 0 || (uint64_t)size != (uint64_t)st.st_size || rp || off >= 0 ||
                    clen >= 0)
                    rc = fail("iceberg: %s: data file %u is not the generation's segment, its rows or its size", mp, k);
                else if (status != (existing ? 0 : 1))
                    rc = fail("iceberg: table %s: snapshot %llu: data file %u is not %s as the older snapshot %s", t->s.name,
                              (unsigned long long)S, k, existing ? "EXISTING" : "ADDED", existing ? "holds it" : "lacks it");
                else if (existing ? sid != (int64_t)S0 || dseq != (int64_t)S0 || fseq != (int64_t)S0 || frid != ok_frid
                                  : sid >= 0 || dseq >= 0 || fseq >= 0 || frid >= 0)
                    rc = fail("iceberg: table %s: snapshot %llu: data file %u's sequence numbers or first row are not %s", t->s.name,
                              (unsigned long long)S, k, existing ? "the older snapshot's" : "inherited");
                if (rc) break;
                ofr[k] = existing ? (uint64_t)ok_frid : next_frid; /* its first row, ADDED ones' by the order inherited */
                if (!existing) next_frid += t->nrows[k];
                existing ? (cexist++, crows_exist += (uint64_t)count) : (cadd++, crows_add += (uint64_t)count);
                *rows += (uint64_t)count;
                covered++;
                ic->files++;
            } else { /* a deletion vector: the rows of its data file not visible at S */
                uint32_t k = t->nseg;
                for (uint32_t q2 = 0; rp && q2 < t->nseg && k == t->nseg; q2++) {
                    char sp[4400], hx[65];
                    hex(t->seg[q2], 32, hx);
                    snprintf(sp, sizeof sp, "%s/objects/%s.seg", loc, hx);
                    if (rl == strlen(sp) && !memcmp(rp, sp, rl)) k = q2;
                }
                char pp2[4400];
                if (k == t->nseg || seen[k]++ || ffl != 6 || memcmp(ff, "PUFFIN", 6) || status != 1 || sid >= 0 || dseq >= 0 ||
                    fseq >= 0 || frid >= 0 || !ice_path(fp, fl, pp2, sizeof pp2)) {
                    rc = fail("iceberg: %s: a vector of no data file, a second one, or not an ADDED Puffin blob", mp);
                    break;
                }
                size_t pn;
                uint8_t *pb = ice_read(mfd, mloc, pp2, &pn, nm);
                aj foot;
                uint64_t *got = NULL;
                const uint64_t *wantc = NULL;
                size_t gn = 0, wn = 0;
                if (!pb) rc = -1;
                else if ((uint64_t)size != pn) rc = fail("iceberg: %s: its file_size_in_bytes is not its size", mp);
                else if (apuf_read(pb, pn, &foot, &why)) rc = fail("iceberg: %s: %s", pp2, why);
                else {
                    const aj *bl = aj_get(&foot, "blobs");
                    const aj *b0 = bl && bl->kind == AJ_ARR && bl->n == 1 ? &bl->v[0] : NULL;
                    const aj *bo = aj_get(b0, "offset"), *bn = aj_get(b0, "length"), *bt = aj_get(b0, "type");
                    const aj *bp = aj_get(b0, "properties"), *bref = aj_get(bp, "referenced-data-file"), *bcard = aj_get(bp, "cardinality");
                    char cardw[24];
                    snprintf(cardw, sizeof cardw, "%lld", (long long)count);
                    if (!bo || !bn || !bt || bo->kind != AJ_INT || bn->kind != AJ_INT || bt->kind != AJ_STR ||
                        strcmp(bt->s, "deletion-vector-v1") || bo->i != off || bn->i != clen || off < 4 || clen < 12 || pn < 4 ||
                        (uint64_t)off > pn - 4 || (uint64_t)clen > pn - 4 - (uint64_t)off || !bref || bref->kind != AJ_STR ||
                        strlen(bref->s) != rl || memcmp(bref->s, rp, rl) || !bcard || bcard->kind != AJ_STR || strcmp(bcard->s, cardw))
                        rc = fail("iceberg: %s: its blob is not the entry's", pp2);
                    else if (adv_read(pb + off, (size_t)clen, &got, &gn, &why))
                        rc = fail("iceberg: %s: %s", pp2, why);
                    else if (dead_get(ofd, t, k, at, &dc, &wantc, &wn, NULL))
                        rc = -1;
                    else if (gn != wn || (gn && memcmp(got, wantc, gn * sizeof *got)) || (uint64_t)count != gn)
                        rc = fail("iceberg: table %s: snapshot %llu's vector of segment %u is not the rows it holds that are "
                                  "not visible at the snapshot", t->s.name, (unsigned long long)S, k);
                    aj_free(&foot);
                }
                free(got);
                free(pb);
                cadd++;
                crows_del += (uint64_t)count;
                ic->vectors++;
            }
        }
        if (!rc && content == 0 && covered != t->nseg) rc = fail("iceberg: %s: not every segment of the generation", mp);
        if (!rc && content == 0 &&
            (nadd != cadd || nexist != cexist || ndelf || radd != (int64_t)crows_add || rexist != (int64_t)crows_exist || rdel ||
             minseq != (cexist ? (int64_t)S0 : (int64_t)S) || lfrid != (int64_t)first_row))
            rc = fail("iceberg: %s: its data manifest's counts, sequence numbers or first row are not its entries'", list);
        if (!rc && content == 1 &&
            (nadd != cadd || nexist || ndelf || radd != (int64_t)crows_del || rexist || rdel || minseq != (int64_t)S || lfrid >= 0))
            rc = fail("iceberg: %s: its delete manifest's counts or sequence numbers are not its entries'", list);
        for (uint32_t k = 0; !rc && content == 1 && k < t->nseg; k++) { /* a segment with rows not visible and no vector */
            const uint64_t *wantc = NULL;
            size_t wn = 0;
            if (!seen[k] && !(rc = dead_get(ofd, t, k, at, &dc, &wantc, &wn, NULL)) && wn)
                rc = fail("iceberg: table %s: snapshot %llu: segment %u holds rows not visible and no vector", t->s.name,
                          (unsigned long long)S, k);
        }
        free(seen);
        free(mb);
    }
    for (uint32_t k = 0; !rc && k < t->nseg; k++) { /* its vids below its first row; no vector manifest: none dead */
        const uint64_t *wantc = NULL;
        uint64_t mv = 0;
        size_t wn = 0;
        if (!(rc = dead_get(ofd, t, k, at, &dc, &wantc, &wn, &mv))) {
            if (t->nrows[k] && (!anyvid || mv > maxvid)) maxvid = mv, anyvid = true;
            if (!ndel && wn)
                rc = fail("iceberg: table %s: snapshot %llu: rows not visible and no vectors", t->s.name, (unsigned long long)S);
        }
    }
    if (!rc && anyvid && maxvid >= first_row)
        rc = fail("iceberg: table %s: snapshot %llu's first-row-id is not above every vid its files hold", t->s.name,
                  (unsigned long long)S);
    if (!rc && ndata != 1) rc = fail("iceberg: %s: no data manifest", list);
    dcache_free(&dc);
    free(lb);
    ic->snaps++;
    return rc;
}

/* a column's Iceberg type (the auditor's own map: imagedb's types to Iceberg's), or NULL: left out (ENUM, INTERVAL) */
static const char *ice_type_a(const col *c, char *buf, size_t cap)
{
    switch (c->type) {
    case T_INT64: return c->prec == 16 || c->prec == 32 ? "int" : "long";
    case T_DECIMAL: snprintf(buf, cap, "decimal(%u,%u)", (unsigned)c->prec, (unsigned)c->scale); return buf;
    case T_TEXT:
    case T_CHAR: return "string"; /* format 2: a CHAR the padded string */
    case T_BYTEA: return "binary";
    case T_BOOL: return "boolean";
    case T_FLOAT64: return "double";
    case T_DATE: return "date";
    case T_TIME: return "time";
    case T_TIMESTAMP: return "timestamp";
    case T_TIMESTAMPTZ: return "timestamptz";
    case T_UUID: return "uuid";
    default: return NULL;
    }
}

/* days since 1970-01-01 as a civil date (the auditor's own: H. Hinnant's algorithm) */
static void a_civil(int64_t z, int64_t *y, unsigned *m, unsigned *d)
{
    z += 719468;
    int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    unsigned doe = (unsigned)(z - era * 146097);
    unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100), mp = (5 * doy + 2) / 153;
    *d = doy - (153 * mp + 2) / 5 + 1;
    *m = mp < 10 ? mp + 3 : mp - 9;
    *y = (int64_t)yoe + era * 400 + (*m <= 2);
}

/* a string-typed initial-default's text by Iceberg's single-value serialization (spec Appendix D), the auditor's own:
 * a DECIMAL's digits to its scale, a DATE yyyy-mm-dd, a TIME hh:mm:ss.ffffff, a TIMESTAMP both with a T between, a
 * TIMESTAMPTZ then +00:00, a UUID's 8-4-4-4-12 lower-case hex, a BYTEA's lower-case hex (Appendix D's example) */
static bool ice_default_ok(const col *c, const val *v, const char *got)
{
    char b[4200];
    size_t n = 0;
    int64_t days = 0, tod = 0;
    switch (c->type) {
    case T_DECIMAL: {
        uint64_t a = v->i < 0 ? (uint64_t)0 - (uint64_t)v->i : (uint64_t)v->i;
        char dg[32];
        int nd = snprintf(dg, sizeof dg, "%llu", (unsigned long long)a);
        if (v->i < 0) b[n++] = '-';
        if (nd <= c->scale) { /* 0.00ddd */
            b[n++] = '0';
            b[n++] = '.';
            for (int k = nd; k < c->scale; k++) b[n++] = '0';
            memcpy(b + n, dg, (size_t)nd), n += (size_t)nd;
        } else {
            memcpy(b + n, dg, (size_t)(nd - c->scale)), n += (size_t)(nd - c->scale);
            if (c->scale) b[n++] = '.', memcpy(b + n, dg + nd - c->scale, c->scale), n += c->scale;
        }
        b[n] = 0;
        return !strcmp(b, got);
    }
    case T_UUID:
        if (v->len != 16) return false;
        for (int k = 0; k < 16; k++) {
            if (k == 4 || k == 6 || k == 8 || k == 10) b[n++] = '-';
            n += (size_t)snprintf(b + n, 3, "%02x", v->s[k]);
        }
        b[n] = 0;
        return !strcmp(b, got);
    case T_BYTEA:
        if (v->len > 2000) return strlen(got) == 2 * (size_t)v->len; /* long: its length alone */
        for (uint32_t k = 0; k < v->len; k++) n += (size_t)snprintf(b + n, 3, "%02x", v->s[k]);
        b[n] = 0;
        return !strcmp(b, got);
    case T_DATE: days = v->i; break;
    case T_TIME: tod = v->i; break;
    case T_TIMESTAMP:
    case T_TIMESTAMPTZ:
        days = v->i / 86400000000ll, tod = v->i % 86400000000ll;
        if (tod < 0) tod += 86400000000ll, days--;
        break;
    default: return false;
    }
    if (c->type != T_TIME) {
        int64_t y;
        unsigned m, d;
        a_civil(days, &y, &m, &d);
        n += (size_t)snprintf(b + n, 32, "%04lld-%02u-%02u", (long long)y, m, d);
        if (c->type != T_DATE) b[n++] = 'T';
    }
    if (c->type != T_DATE)
        n += (size_t)snprintf(b + n, 32, "%02lld:%02lld:%02lld.%06lld", (long long)(tod / 3600000000ll), (long long)(tod / 60000000ll % 60),
                              (long long)(tod / 1000000 % 60), (long long)(tod % 1000000));
    if (c->type == T_TIMESTAMPTZ) n += (size_t)snprintf(b + n, 8, "+00:00");
    b[n] = 0;
    return !strcmp(b, got);
}

/* the table's schema versions 0..cur as Iceberg schemas: each field by position + 1, its name, its type, required when
 * NOT NULL at its version and every version before (an optional field never required again), an ALTER's added column's
 * missing value its initial-default (its kind; an integer's, a boolean's and a string's exactly) */
static int ice_schemas(const mtable *t, const aj *sc, uint32_t cur)
{
    if (!sc || sc->kind != AJ_ARR || sc->n != (size_t)cur + 1) return fail("iceberg: table %s: its schemas are not versions 0 to %u", t->s.name, cur);
    for (uint32_t vi = 0; vi <= cur; vi++) {
        const aj *s = &sc->v[vi], *f = aj_get(s, "fields"), *sid = aj_get(s, "schema-id");
        if (!sid || sid->kind != AJ_INT || sid->i != (int64_t)vi || !f || f->kind != AJ_ARR)
            return fail("iceberg: table %s: schema %u is not its version", t->s.name, vi);
        const struct aver *v = &t->vers[vi];
        size_t fi = 0;
        for (int c = 0; c < v->s.ncols; c++) {
            char tb[40];
            const char *ty = ice_type_a(&v->s.c[c], tb, sizeof tb);
            if (!ty) continue;
            int p = v->pos[c];
            bool req = !(v->s.c[c].flags & F_NULLABLE);
            for (uint32_t vj = 0; req && vj < vi; vj++)
                if (p < t->vers[vj].npos && t->vers[vj].at[p] >= 0 && (t->vers[vj].s.c[t->vers[vj].at[p]].flags & F_NULLABLE)) req = false;
            const aj *fo = fi < f->n ? &f->v[fi] : NULL, *fid = aj_get(fo, "id"), *fn = aj_get(fo, "name"), *fr = aj_get(fo, "required"),
                     *ft = aj_get(fo, "type"), *fd = aj_get(fo, "initial-default");
            if (!fid || fid->kind != AJ_INT || fid->i != (int64_t)p + 1 || !fn || fn->kind != AJ_STR || strcmp(fn->s, v->s.c[c].name))
                return fail("iceberg: table %s: schema %u's fields are not its version's columns", t->s.name, vi);
            if (!ft || ft->kind != AJ_STR || strcmp(ft->s, ty))
                return fail("iceberg: table %s: schema %u: field %s is not of its column's type", t->s.name, vi, v->s.c[c].name);
            if (!fr || fr->kind != AJ_BOOL || fr->i != (int64_t)req)
                return fail("iceberg: table %s: schema %u: field %s's required is not its column's", t->s.name, vi, v->s.c[c].name);
            bool added = p >= t->vers[0].npos, has = added && !t->missing[p].null;
            const val *mv = &t->missing[p];
            if (!has != !fd)
                return fail("iceberg: table %s: schema %u: field %s's initial-default %s", t->s.name, vi, v->s.c[c].name,
                            has ? "is missing" : "is not an added column's");
            if (has) {
                int ty2 = v->s.c[c].type;
                bool ok = ty2 == T_INT64   ? fd->kind == AJ_INT && fd->i == mv->i
                          : ty2 == T_BOOL  ? fd->kind == AJ_BOOL && fd->i == (mv->i != 0)
                          : ty2 == T_TEXT || ty2 == T_CHAR ? fd->kind == AJ_STR && strlen(fd->s) == mv->len && !memcmp(fd->s, mv->s, mv->len) /* format 2 */
                          : ty2 == T_FLOAT64 ? fd->kind == AJ_NUM
                          : ty2 == T_DECIMAL && mv->wide ? fd->kind == AJ_STR /* past 18 digits: its kind alone */
                                             : fd->kind == AJ_STR && ice_default_ok(&v->s.c[c], mv, fd->s);
                if (!ok) return fail("iceberg: table %s: schema %u: field %s's initial-default is not its missing value", t->s.name, vi, v->s.c[c].name);
            }
            fi++;
        }
        if (fi != f->n) return fail("iceberg: table %s: schema %u holds more fields than its version", t->s.name, vi);
    }
    return 0;
}

static uint32_t ver_at_a(const mtable *t, uint64_t S);

/* ---- F5c step C: each file of a table's layer made again by the auditor's own writers (nothing shared with the
 * engine's iceberg.c and icecodec.c: the layer's form written out from f5c-design.md 8 and 9.1 and Iceberg's spec) and
 * compared with the file byte for byte, so every byte is checked, not only what the checks above model ---- */

typedef struct ibf {
    uint8_t *p;
    size_t n, cap;
} ibf;

static void ib_put(ibf *b, const void *p, size_t n)
{
    if (b->n + n > b->cap) {
        size_t c = b->cap ? b->cap : 256;
        while (c < b->n + n) c *= 2;
        b->p = xrealloc(b->p, c, 1);
        b->cap = c;
    }
    if (n) memcpy(b->p + b->n, p, n);
    b->n += n;
}
static void ib_u8(ibf *b, uint8_t v) { ib_put(b, &v, 1); }
static void ib_str(ibf *b, const char *s) { ib_put(b, s, strlen(s)); }
static void ib_le32(ibf *b, uint32_t v)
{
    uint8_t t[4] = {(uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24)};
    ib_put(b, t, 4);
}
static void ib_le64(ibf *b, uint64_t v)
{
    ib_le32(b, (uint32_t)v);
    ib_le32(b, (uint32_t)(v >> 32));
}
static void ib_le16(ibf *b, uint16_t v)
{
    uint8_t t[2] = {(uint8_t)v, (uint8_t)(v >> 8)};
    ib_put(b, t, 2);
}
static void ib_be32(ibf *b, uint32_t v)
{
    uint8_t t[4] = {(uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v};
    ib_put(b, t, 4);
}
static void ib_u64d(ibf *b, uint64_t v)
{
    char t[24];
    snprintf(t, sizeof t, "%llu", (unsigned long long)v);
    ib_str(b, t);
}
static void ib_i64d(ibf *b, int64_t v)
{
    char t[24];
    snprintf(t, sizeof t, "%lld", (long long)v);
    ib_str(b, t);
}

/* JSON as the layer writes it: no space, a comma between members, a string's quote and backslash escaped, every other
 * byte below 0x20 as \u00xx in lower case, the rest as it is */
typedef struct jw {
    ibf *b;
    int depth;
    bool more[24];
    bool key;
} jw;
static void jw_sep(jw *w)
{
    if (w->key) {
        w->key = false;
        return;
    }
    if (w->depth && w->more[w->depth]) ib_u8(w->b, ',');
    if (w->depth) w->more[w->depth] = true;
}
static void jw_open(jw *w, char c)
{
    jw_sep(w);
    ib_u8(w->b, (uint8_t)c);
    if (w->depth + 1 < 24) w->depth++;
    w->more[w->depth] = false;
}
static void jw_close(jw *w, char c)
{
    ib_u8(w->b, (uint8_t)c);
    if (w->depth) w->depth--;
}
static void jw_q(ibf *b, const uint8_t *s, size_t n)
{
    static const char hx[] = "0123456789abcdef";
    ib_u8(b, '"');
    for (size_t i = 0; i < n; i++) {
        if (s[i] == '"' || s[i] == '\\') {
            ib_u8(b, '\\');
            ib_u8(b, s[i]);
        } else if (s[i] < 0x20) {
            uint8_t u[6] = {'\\', 'u', '0', '0', (uint8_t)hx[s[i] >> 4], (uint8_t)hx[s[i] & 15]};
            ib_put(b, u, 6);
        } else {
            ib_u8(b, s[i]);
        }
    }
    ib_u8(b, '"');
}
static void jw_key(jw *w, const char *k)
{
    jw_sep(w);
    jw_q(w->b, (const uint8_t *)k, strlen(k));
    ib_u8(w->b, ':');
    w->key = true;
}
static void jw_str(jw *w, const uint8_t *s, size_t n)
{
    jw_sep(w);
    jw_q(w->b, s, n);
}
static void jw_cstr(jw *w, const char *s) { jw_str(w, (const uint8_t *)s, strlen(s)); }
static void jw_i64(jw *w, int64_t v)
{
    jw_sep(w);
    ib_i64d(w->b, v);
}
static void jw_raw(jw *w, const char *s)
{
    jw_sep(w);
    ib_str(w->b, s);
}

/* Avro: a long's zigzag varint; bytes and strings by their length; an object container file of one block, codec null,
 * its metadata map avro.schema, avro.codec, then the pairs */
static void av_long(ibf *b, int64_t v)
{
    uint64_t z = ((uint64_t)v << 1) ^ (uint64_t)(v >> 63);
    while (z >= 0x80) {
        ib_u8(b, (uint8_t)(z | 0x80));
        z >>= 7;
    }
    ib_u8(b, (uint8_t)z);
}
static void av_str(ibf *b, const char *s)
{
    av_long(b, (int64_t)strlen(s));
    ib_str(b, s);
}
static void av_file(ibf *out, const char *sch, const char *const *pairs, uint32_t npairs, const uint8_t sync[16], uint64_t nrec,
                    const ibf *rec)
{
    ib_put(out, "Obj\x01", 4);
    av_long(out, (int64_t)npairs + 2);
    av_str(out, "avro.schema");
    av_str(out, sch);
    av_str(out, "avro.codec");
    av_str(out, "null");
    for (uint32_t k = 0; k < npairs; k++) {
        av_str(out, pairs[2 * k]);
        av_str(out, pairs[2 * k + 1]);
    }
    av_long(out, 0);
    ib_put(out, sync, 16);
    av_long(out, (int64_t)nrec);
    av_long(out, (int64_t)rec->n);
    ib_put(out, rec->p, rec->n);
    ib_put(out, sync, 16);
}

/* Iceberg v3's manifest entry and manifest file schemas as the layer writes them (format constants, the auditor's copy) */
static const char aEntrySchema[] =
    "{\"type\":\"record\",\"name\":\"manifest_entry\",\"fields\":["
    "{\"name\":\"status\",\"type\":\"int\",\"field-id\":0},"
    "{\"name\":\"snapshot_id\",\"type\":[\"null\",\"long\"],\"default\":null,\"field-id\":1},"
    "{\"name\":\"sequence_number\",\"type\":[\"null\",\"long\"],\"default\":null,\"field-id\":3},"
    "{\"name\":\"file_sequence_number\",\"type\":[\"null\",\"long\"],\"default\":null,\"field-id\":4},"
    "{\"name\":\"data_file\",\"type\":{\"type\":\"record\",\"name\":\"r2\",\"fields\":["
    "{\"name\":\"content\",\"type\":\"int\",\"field-id\":134},"
    "{\"name\":\"file_path\",\"type\":\"string\",\"field-id\":100},"
    "{\"name\":\"file_format\",\"type\":\"string\",\"field-id\":101},"
    "{\"name\":\"partition\",\"type\":{\"type\":\"record\",\"name\":\"r102\",\"fields\":[]},\"field-id\":102},"
    "{\"name\":\"record_count\",\"type\":\"long\",\"field-id\":103},"
    "{\"name\":\"file_size_in_bytes\",\"type\":\"long\",\"field-id\":104},"
    "{\"name\":\"first_row_id\",\"type\":[\"null\",\"long\"],\"default\":null,\"field-id\":142},"
    "{\"name\":\"referenced_data_file\",\"type\":[\"null\",\"string\"],\"default\":null,\"field-id\":143},"
    "{\"name\":\"content_offset\",\"type\":[\"null\",\"long\"],\"default\":null,\"field-id\":144},"
    "{\"name\":\"content_size_in_bytes\",\"type\":[\"null\",\"long\"],\"default\":null,\"field-id\":145}"
    "]},\"field-id\":2}]}";
static const char aListSchema[] =
    "{\"type\":\"record\",\"name\":\"manifest_file\",\"fields\":["
    "{\"name\":\"manifest_path\",\"type\":\"string\",\"field-id\":500},"
    "{\"name\":\"manifest_length\",\"type\":\"long\",\"field-id\":501},"
    "{\"name\":\"partition_spec_id\",\"type\":\"int\",\"field-id\":502},"
    "{\"name\":\"content\",\"type\":\"int\",\"field-id\":517},"
    "{\"name\":\"sequence_number\",\"type\":\"long\",\"field-id\":515},"
    "{\"name\":\"min_sequence_number\",\"type\":\"long\",\"field-id\":516},"
    "{\"name\":\"added_snapshot_id\",\"type\":\"long\",\"field-id\":503},"
    "{\"name\":\"added_files_count\",\"type\":\"int\",\"field-id\":504},"
    "{\"name\":\"existing_files_count\",\"type\":\"int\",\"field-id\":505},"
    "{\"name\":\"deleted_files_count\",\"type\":\"int\",\"field-id\":506},"
    "{\"name\":\"added_rows_count\",\"type\":\"long\",\"field-id\":512},"
    "{\"name\":\"existing_rows_count\",\"type\":\"long\",\"field-id\":513},"
    "{\"name\":\"deleted_rows_count\",\"type\":\"long\",\"field-id\":514},"
    "{\"name\":\"first_row_id\",\"type\":[\"null\",\"long\"],\"default\":null,\"field-id\":520}"
    "]}";

/* a 64-bit roaring bitmap of ascending positions, portable format, no run containers (cookie 12346): a 32-bit bitmap
 * per high half, each container an array to 4,096 values, else a bitset */
static void ar_roaring(ibf *b, const uint64_t *pos, size_t n)
{
    uint64_t nk = 0;
    for (size_t i = 0; i < n; i++) nk += !i || (pos[i] >> 32) != (pos[i - 1] >> 32);
    ib_le64(b, nk);
    for (size_t i = 0; i < n;) {
        size_t k = i;
        while (k < n && (pos[k] >> 32) == (pos[i] >> 32)) k++;
        ib_le32(b, (uint32_t)(pos[i] >> 32));
        size_t nc = 0;
        for (size_t q = i; q < k; q++) nc += q == i || ((uint32_t)pos[q] >> 16) != ((uint32_t)pos[q - 1] >> 16);
        ib_le32(b, 12346);
        ib_le32(b, (uint32_t)nc);
        for (size_t q = i; q < k;) { /* each container's key and its cardinality less one */
            size_t r = q;
            while (r < k && ((uint32_t)pos[r] >> 16) == ((uint32_t)pos[q] >> 16)) r++;
            ib_le16(b, (uint16_t)((uint32_t)pos[q] >> 16));
            ib_le16(b, (uint16_t)(r - q - 1));
            q = r;
        }
        uint32_t off = 8 + 8 * (uint32_t)nc;
        for (size_t q = i; q < k;) {
            size_t r = q;
            while (r < k && ((uint32_t)pos[r] >> 16) == ((uint32_t)pos[q] >> 16)) r++;
            ib_le32(b, off);
            off += r - q <= 4096 ? 2 * (uint32_t)(r - q) : 8192;
            q = r;
        }
        for (size_t q = i; q < k;) {
            size_t r = q;
            while (r < k && ((uint32_t)pos[r] >> 16) == ((uint32_t)pos[q] >> 16)) r++;
            if (r - q <= 4096) {
                for (size_t s = q; s < r; s++) ib_le16(b, (uint16_t)pos[s]);
            } else {
                uint8_t bits[8192];
                memset(bits, 0, sizeof bits);
                for (size_t s = q; s < r; s++) bits[((uint32_t)pos[s] & 0xffff) >> 3] |= (uint8_t)(1u << (pos[s] & 7));
                ib_put(b, bits, sizeof bits);
            }
            q = r;
        }
        i = k;
    }
}

/* a table's layer, the auditor's own: each file's name and bytes */
typedef struct ifiles {
    char (*name)[96];
    ibf *body;
    uint32_t n, cap;
} ifiles;
static ibf *if_add(ifiles *x, const char *name)
{
    for (uint32_t k = 0; k < x->n; k++)
        if (!strcmp(x->name[k], name)) {
            x->body[k].n = 0;
            return &x->body[k];
        }
    if (x->n == x->cap) {
        x->cap = x->cap ? 2 * x->cap : 16;
        x->name = xrealloc(x->name, x->cap, sizeof *x->name);
        x->body = xrealloc(x->body, x->cap, sizeof *x->body);
    }
    snprintf(x->name[x->n], sizeof x->name[0], "%s", name);
    memset(&x->body[x->n], 0, sizeof x->body[0]);
    return &x->body[x->n++];
}
static void if_free(ifiles *x)
{
    for (uint32_t k = 0; k < x->n; k++) free(x->body[k].p);
    free(x->name);
    free(x->body);
}

static void sync_a(uint32_t tid, uint64_t S, uint64_t P, const char *kind, uint8_t out[16])
{
    a_sha256_ctx c;
    uint8_t b[20], h[32];
    a_sha256_init(&c);
    a_sha256_update(&c, "imagedb.iceberg.sync", 20);
    for (int k = 0; k < 4; k++) b[k] = (uint8_t)(tid >> (8 * k));
    for (int k = 0; k < 8; k++) b[4 + k] = (uint8_t)(S >> (8 * k)), b[12 + k] = (uint8_t)(P >> (8 * k));
    a_sha256_update(&c, b, sizeof b);
    a_sha256_update(&c, kind, strlen(kind));
    a_sha256_final(&c, h);
    memcpy(out, h, 16);
}

/* a 128-bit integer's digits to its scale (a DECIMAL's text: a leading zero below one) */
static void dec_text(__int128 v, int scale, char *out, size_t cap)
{
    char dg[48];
    int nd = 0;
    unsigned __int128 a = v < 0 ? (unsigned __int128)0 - (unsigned __int128)v : (unsigned __int128)v;
    do {
        dg[nd++] = (char)('0' + (int)(a % 10));
        a /= 10;
    } while (a);
    size_t n = 0;
    if (v < 0) out[n++] = '-';
    if (nd <= scale) {
        out[n++] = '0';
        out[n++] = '.';
        for (int k = nd; k < scale; k++) out[n++] = '0';
        for (int k = nd - 1; k >= 0; k--) out[n++] = dg[k];
    } else {
        for (int k = nd - 1; k >= scale; k--) out[n++] = dg[k];
        if (scale) {
            out[n++] = '.';
            for (int k = scale - 1; k >= 0; k--) out[n++] = dg[k];
        }
    }
    out[n < cap ? n : cap - 1] = 0;
}

/* an initial-default in Iceberg's single-value JSON (Appendix D), the auditor's own text of each type */
static void jw_value(jw *w, const col *c, const val *v)
{
    char b[4200];
    switch (c->type) {
    case T_INT64: jw_i64(w, v->i); return;
    case T_BOOL: jw_raw(w, v->i ? "true" : "false"); return;
    case T_TEXT:
    case T_CHAR: jw_str(w, v->s, v->len); return; /* format 2 */
    case T_FLOAT64: { /* the shortest of 15, 16 and 17 digits that reads back, a fraction or an exponent always */
        double d = float_value(v->i);
        for (int prec = 15; prec <= 17; prec++) {
            snprintf(b, sizeof b, "%.*g", prec, d);
            if (prec == 17 || strtod(b, NULL) == d) break;
        }
        if (!strchr(b, '.') && !strchr(b, 'e') && !strchr(b, 'E')) strcat(b, ".0");
        jw_raw(w, b);
        return;
    }
    case T_DECIMAL: dec_text(v->wide ? (__int128)(((unsigned __int128)(uint64_t)v->hi << 64) | (uint64_t)v->i) : (__int128)v->i, c->scale, b, sizeof b); break;
    case T_UUID: {
        size_t n = 0;
        for (int k = 0; k < 16 && v->len == 16; k++) {
            if (k == 4 || k == 6 || k == 8 || k == 10) b[n++] = '-';
            n += (size_t)snprintf(b + n, 3, "%02x", v->s[k]);
        }
        b[n] = 0;
        break;
    }
    case T_BYTEA: {
        size_t n = 0;
        for (uint32_t k = 0; k < v->len && n + 3 < sizeof b; k++) n += (size_t)snprintf(b + n, 3, "%02x", v->s[k]);
        b[n] = 0;
        break;
    }
    default: { /* DATE, TIME, TIMESTAMP, TIMESTAMPTZ */
        int64_t days = 0, tod = 0;
        if (c->type == T_DATE) days = v->i;
        else if (c->type == T_TIME) tod = v->i;
        else {
            days = v->i / 86400000000ll, tod = v->i % 86400000000ll;
            if (tod < 0) tod += 86400000000ll, days--;
        }
        size_t n = 0;
        if (c->type != T_TIME) {
            int64_t y;
            unsigned mo, d;
            a_civil(days, &y, &mo, &d);
            n += (size_t)snprintf(b + n, 32, "%04lld-%02u-%02u", (long long)y, mo, d);
            if (c->type != T_DATE) b[n++] = 'T';
        }
        if (c->type != T_DATE)
            n += (size_t)snprintf(b + n, 40, "%02lld:%02lld:%02lld.%06lld", (long long)(tod / 3600000000ll),
                                  (long long)(tod / 60000000ll % 60), (long long)(tod / 1000000 % 60), (long long)(tod % 1000000));
        if (c->type == T_TIMESTAMPTZ) n += (size_t)snprintf(b + n, 8, "+00:00");
        b[n] = 0;
        break;
    }
    }
    jw_cstr(w, b);
}

/* schema version vi of table t (its manifest's history) as the layer's schema object */
static void jw_schema(jw *w, const mtable *t, uint32_t vi)
{
    const struct aver *v = &t->vers[vi];
    jw_open(w, '{');
    jw_key(w, "type");
    jw_cstr(w, "struct");
    jw_key(w, "schema-id");
    jw_i64(w, vi);
    jw_key(w, "fields");
    jw_open(w, '[');
    for (int c = 0; c < v->s.ncols; c++) {
        char tb[40];
        const char *ty = ice_type_a(&v->s.c[c], tb, sizeof tb);
        if (!ty) continue;
        int p = v->pos[c];
        bool req = !(v->s.c[c].flags & F_NULLABLE);
        for (uint32_t vj = 0; req && vj < vi; vj++)
            if (p < t->vers[vj].npos && t->vers[vj].at[p] >= 0 && (t->vers[vj].s.c[t->vers[vj].at[p]].flags & F_NULLABLE)) req = false;
        jw_open(w, '{');
        jw_key(w, "id");
        jw_i64(w, p + 1);
        jw_key(w, "name");
        jw_cstr(w, v->s.c[c].name);
        jw_key(w, "required");
        jw_raw(w, req ? "true" : "false");
        jw_key(w, "type");
        jw_cstr(w, ty);
        if (p >= t->vers[0].npos && !t->missing[p].null) {
            jw_key(w, "initial-default");
            jw_value(w, &v->s.c[c], &t->missing[p]);
        }
        jw_close(w, '}');
    }
    jw_close(w, ']');
    jw_close(w, '}');
}

/* one snapshot as the layer writes it: its Puffin files, manifests and list into fs; *frow and *rows its first row and
 * its files' rows; ofr: each file's first row (in: the older's, for an EXISTING one's search; out: this one's) */
typedef struct asnap {
    const mtable *t; /* its generation's entry */
    uint64_t S, at;  /* its label and its read point */
    int64_t ms;
    uint32_t ver;
    uint64_t first_row, added_rows, existing_rows, *frow_of; /* frow_of: each of its files' first row */
} asnap;
static int regen_snap(int ofd, const char *loc, const char *mloc, const mtable *head_t, asnap *sn, const asnap *older,
                      ifiles *fs)
{
    const mtable *t = sn->t;
    ibf data = {0}, dels = {0};
    uint32_t nadded = 0, nexist = 0, ndel = 0;
    uint64_t delrows = 0, next = sn->first_row;
    sn->frow_of = xcalloc(t->nseg ? t->nseg : 1, sizeof *sn->frow_of);
    dcache dc = {xcalloc(t->nseg ? t->nseg : 1, sizeof(uint64_t *)), xcalloc(t->nseg ? t->nseg : 1, sizeof(size_t)),
                 xcalloc(t->nseg ? t->nseg : 1, sizeof(uint64_t)), xcalloc(t->nseg ? t->nseg : 1, 1), t->nseg};
    int rc = 0;
    for (uint32_t k = 0; !rc && k < t->nseg; k++) {
        char hx[65], path[4400], sn2[80];
        hex(t->seg[k], 32, hx);
        snprintf(path, sizeof path, "%s/objects/%s.seg", loc, hx);
        snprintf(sn2, sizeof sn2, "%s.seg", hx);
        struct stat st;
        if (fstatat(ofd, sn2, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            rc = fail("iceberg: objects/%s: %s", sn2, strerror(errno));
            break;
        }
        int64_t ofrid = -1; /* EXISTING: the older's file of this segment, its first row */
        for (uint32_t q = 0; older && q < older->t->nseg && ofrid < 0; q++)
            if (!memcmp(older->t->seg[q], t->seg[k], 32)) ofrid = (int64_t)older->frow_of[q];
        bool existing = ofrid >= 0;
        sn->frow_of[k] = existing ? (uint64_t)ofrid : next;
        if (existing) nexist++, sn->existing_rows += t->nrows[k];
        else next += t->nrows[k], nadded++, sn->added_rows += t->nrows[k];
        av_long(&data, existing ? 0 : 1); /* status */
        for (int q = 0; q < 3; q++) { /* snapshot_id, sequence_number, file_sequence_number: the older's where EXISTING */
            av_long(&data, existing);
            if (existing) av_long(&data, (int64_t)older->S);
        }
        av_long(&data, 0);
        av_str(&data, path);
        av_str(&data, "PARQUET");
        av_long(&data, t->nrows[k]);
        av_long(&data, (int64_t)st.st_size);
        av_long(&data, existing);
        if (existing) av_long(&data, ofrid);
        av_long(&data, 0), av_long(&data, 0), av_long(&data, 0);
        const uint64_t *pos;
        size_t np = 0;
        if ((rc = dead_get(ofd, t, k, sn->at, &dc, &pos, &np, NULL))) break;
        if (!np) continue;
        ibf blob = {0}, rb = {0}, foot = {0}, puf = {0};
        static const uint8_t magic[4] = {0xd1, 0xd3, 0x39, 0x64};
        ib_put(&rb, magic, 4);
        ar_roaring(&rb, pos, np);
        ib_be32(&blob, (uint32_t)rb.n);
        ib_put(&blob, rb.p, rb.n);
        ib_be32(&blob, aice_crc32(rb.p, rb.n));
        jw w = {&foot, 0, {0}, false};
        char card[24];
        snprintf(card, sizeof card, "%zu", np);
        jw_open(&w, '{');
        jw_key(&w, "blobs");
        jw_open(&w, '[');
        jw_open(&w, '{');
        jw_key(&w, "type");
        jw_cstr(&w, "deletion-vector-v1");
        jw_key(&w, "fields");
        jw_open(&w, '[');
        jw_i64(&w, 2147483645);
        jw_close(&w, ']');
        jw_key(&w, "snapshot-id");
        jw_i64(&w, -1);
        jw_key(&w, "sequence-number");
        jw_i64(&w, -1);
        jw_key(&w, "offset");
        jw_i64(&w, 4);
        jw_key(&w, "length");
        jw_i64(&w, (int64_t)blob.n);
        jw_key(&w, "properties");
        jw_open(&w, '{');
        jw_key(&w, "referenced-data-file");
        jw_cstr(&w, path);
        jw_key(&w, "cardinality");
        jw_cstr(&w, card);
        jw_close(&w, '}');
        jw_close(&w, '}');
        jw_close(&w, ']');
        jw_key(&w, "properties");
        jw_open(&w, '{');
        jw_key(&w, "created-by");
        jw_cstr(&w, "imagedb");
        jw_close(&w, '}');
        jw_close(&w, '}');
        ib_str(&puf, "PFA1");
        ib_put(&puf, blob.p, blob.n);
        ib_str(&puf, "PFA1");
        ib_put(&puf, foot.p, foot.n);
        ib_le32(&puf, (uint32_t)foot.n);
        ib_le32(&puf, 0);
        ib_str(&puf, "PFA1");
        a_sha256_ctx pc; /* its name: the SHA-256 of its segment's and its deletion vector's names */
        uint8_t ph[32];
        char px[65], pname[96], ppath[4600];
        a_sha256_init(&pc);
        a_sha256_update(&pc, t->seg[k], 32);
        a_sha256_update(&pc, t->dv[k], 32);
        a_sha256_final(&pc, ph);
        hex(ph, 32, px);
        snprintf(pname, sizeof pname, "dv-%s.puffin", px);
        ibf *pb = if_add(fs, pname);
        ib_put(pb, puf.p, puf.n);
        snprintf(ppath, sizeof ppath, "%s/%s", mloc, pname);
        av_long(&dels, 1); /* ADDED, its numbers inherited */
        av_long(&dels, 0), av_long(&dels, 0), av_long(&dels, 0);
        av_long(&dels, 1);
        av_str(&dels, ppath);
        av_str(&dels, "PUFFIN");
        av_long(&dels, (int64_t)np);
        av_long(&dels, (int64_t)puf.n);
        av_long(&dels, 0);
        av_long(&dels, 1), av_str(&dels, path);
        av_long(&dels, 1), av_long(&dels, 4);
        av_long(&dels, 1), av_long(&dels, (int64_t)blob.n);
        ndel++, delrows += np;
        free(blob.p), free(rb.p), free(foot.p), free(puf.p);
    }
    dcache_free(&dc);
    uint64_t p = older ? older->S : 0;
    char mdata[96], mdel[96], lname[96], sid[16], seqs[24], frs[24], par[24], path[4600];
    if (older) snprintf(mdata, sizeof mdata, "m-%llu-%llu-data.avro", (unsigned long long)sn->S, (unsigned long long)p);
    else snprintf(mdata, sizeof mdata, "m-%llu-data.avro", (unsigned long long)sn->S);
    snprintf(mdel, sizeof mdel, "m-%llu-dv.avro", (unsigned long long)sn->S);
    if (older) snprintf(lname, sizeof lname, "snap-%llu-%llu.avro", (unsigned long long)sn->S, (unsigned long long)p);
    else snprintf(lname, sizeof lname, "snap-%llu.avro", (unsigned long long)sn->S);
    snprintf(sid, sizeof sid, "%u", (unsigned)sn->ver);
    snprintf(seqs, sizeof seqs, "%llu", (unsigned long long)sn->S);
    snprintf(frs, sizeof frs, "%llu", (unsigned long long)sn->first_row);
    snprintf(par, sizeof par, "%llu", (unsigned long long)p);
    ibf scj = {0};
    jw sw = {&scj, 0, {0}, false};
    jw_schema(&sw, head_t, sn->ver);
    ib_u8(&scj, 0);
    uint64_t mdlen = 0, mvlen = 0;
    if (!rc) {
        const char *md[] = {"schema", (const char *)scj.p, "schema-id", sid, "partition-spec", "[]", "partition-spec-id", "0",
                            "format-version", "3", "content", "data"};
        uint8_t sy[16];
        sync_a(head_t->s.id, sn->S, p, "data", sy);
        ibf *fb = if_add(fs, mdata);
        av_file(fb, aEntrySchema, md, 6, sy, t->nseg, &data);
        mdlen = fb->n;
        if (ndel) {
            md[11] = "deletes";
            sync_a(head_t->s.id, sn->S, 0, "deletes", sy);
            fb = if_add(fs, mdel);
            av_file(fb, aEntrySchema, md, 6, sy, ndel, &dels);
            mvlen = fb->n;
        }
        ibf r = {0};
        snprintf(path, sizeof path, "%s/%s", mloc, mdata);
        av_str(&r, path);
        av_long(&r, (int64_t)mdlen), av_long(&r, 0), av_long(&r, 0), av_long(&r, (int64_t)sn->S);
        av_long(&r, (int64_t)(nexist && older ? older->S : sn->S)), av_long(&r, (int64_t)sn->S);
        av_long(&r, nadded), av_long(&r, nexist), av_long(&r, 0);
        av_long(&r, (int64_t)sn->added_rows), av_long(&r, (int64_t)sn->existing_rows), av_long(&r, 0);
        av_long(&r, 1), av_long(&r, (int64_t)sn->first_row);
        if (ndel) {
            snprintf(path, sizeof path, "%s/%s", mloc, mdel);
            av_str(&r, path);
            av_long(&r, (int64_t)mvlen), av_long(&r, 0), av_long(&r, 1), av_long(&r, (int64_t)sn->S);
            av_long(&r, (int64_t)sn->S), av_long(&r, (int64_t)sn->S);
            av_long(&r, ndel), av_long(&r, 0), av_long(&r, 0);
            av_long(&r, (int64_t)delrows), av_long(&r, 0), av_long(&r, 0);
            av_long(&r, 0);
        }
        const char *lm[10];
        uint32_t nl = 0;
        lm[2 * nl] = "snapshot-id", lm[2 * nl++ + 1] = seqs;
        if (older) lm[2 * nl] = "parent-snapshot-id", lm[2 * nl++ + 1] = par;
        lm[2 * nl] = "sequence-number", lm[2 * nl++ + 1] = seqs;
        lm[2 * nl] = "first-row-id", lm[2 * nl++ + 1] = frs;
        lm[2 * nl] = "format-version", lm[2 * nl++ + 1] = "3";
        sync_a(head_t->s.id, sn->S, p, "list", sy);
        av_file(if_add(fs, lname), aListSchema, lm, nl, sy, ndel ? 2 : 1, &r);
        free(r.p);
    }
    free(scj.p);
    free(data.p);
    free(dels.p);
    return rc;
}

/* table t's layer made again (its state as check_iceberg found it: older the generation pm's entry or NULL) and compared
 * with metadata/ file by file, the directory holding exactly those */
static int regen_table(int ofd, int mfd, const char *loc, const char *mloc, const uint8_t db_id[16], const mtable *t,
                       uint64_t H, const mtable *older, uint64_t P)
{
    ifiles fs = {0};
    asnap sn[2];
    memset(sn, 0, sizeof sn);
    uint32_t ns = 0;
    int rc = 0;
    if (older) sn[ns++] = (asnap){older, older->changed, P, (int64_t)(older->changed_us / 1000), ver_at_a(t, P), older->versions, 0, 0, NULL};
    sn[ns++] = (asnap){t, t->changed, H, (int64_t)(t->changed_us / 1000), ver_at_a(t, H), t->versions, 0, 0, NULL};
    for (uint32_t k = 0; !rc && k < ns; k++) {
        if (k) { /* a head with an older: above every vid and past the older's rows */
            uint64_t past = sn[0].first_row + sn[0].added_rows + sn[0].existing_rows;
            if (past > sn[k].first_row) sn[k].first_row = past;
        }
        rc = regen_snap(ofd, loc, mloc, t, &sn[k], k ? &sn[0] : NULL, &fs);
    }
    const asnap *hd = &sn[ns - 1];
    uint64_t K = 2 * hd->S + (ns == 1);
    if (!rc) { /* the table metadata, then its version hint */
        a_sha256_ctx c;
        uint8_t u[32], tb[4];
        a_sha256_init(&c);
        a_sha256_update(&c, "imagedb.iceberg.table", 21);
        a_sha256_update(&c, db_id, 16);
        for (int k = 0; k < 4; k++) tb[k] = (uint8_t)(t->s.id >> (8 * k));
        a_sha256_update(&c, tb, 4);
        a_sha256_final(&c, u);
        u[6] = (uint8_t)((u[6] & 0x0f) | 0x80);
        u[8] = (uint8_t)((u[8] & 0x3f) | 0x80);
        char uuid[40], tl[4400], nm[96];
        snprintf(uuid, sizeof uuid, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x", u[0], u[1], u[2], u[3],
                 u[4], u[5], u[6], u[7], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
        snprintf(tl, sizeof tl, "%s/iceberg/%u", loc, (unsigned)t->s.id);
        int64_t lastcol = 0;
        for (uint32_t vi = 0; vi <= hd->ver; vi++)
            for (int k = 0; k < t->vers[vi].s.ncols; k++)
                if ((int64_t)t->vers[vi].pos[k] + 1 > lastcol) lastcol = (int64_t)t->vers[vi].pos[k] + 1;
        snprintf(nm, sizeof nm, "v%llu.metadata.json", (unsigned long long)K);
        ibf *mb = if_add(&fs, nm);
        jw w = {mb, 0, {0}, false};
        jw_open(&w, '{');
        jw_key(&w, "format-version");
        jw_i64(&w, 3);
        jw_key(&w, "table-uuid");
        jw_cstr(&w, uuid);
        jw_key(&w, "location");
        jw_cstr(&w, tl);
        jw_key(&w, "last-sequence-number");
        jw_i64(&w, (int64_t)hd->S);
        jw_key(&w, "last-updated-ms");
        jw_i64(&w, hd->ms);
        jw_key(&w, "last-column-id");
        jw_i64(&w, lastcol);
        jw_key(&w, "current-schema-id");
        jw_i64(&w, hd->ver);
        jw_key(&w, "schemas");
        jw_open(&w, '[');
        for (uint32_t vi = 0; vi <= hd->ver; vi++) jw_schema(&w, t, vi);
        jw_close(&w, ']');
        jw_key(&w, "default-spec-id");
        jw_i64(&w, 0);
        jw_key(&w, "partition-specs");
        jw_raw(&w, "[{\"spec-id\":0,\"fields\":[]}]");
        jw_key(&w, "last-partition-id");
        jw_i64(&w, 999);
        jw_key(&w, "default-sort-order-id");
        jw_i64(&w, 0);
        jw_key(&w, "sort-orders");
        jw_raw(&w, "[{\"order-id\":0,\"fields\":[]}]");
        jw_key(&w, "properties");
        jw_open(&w, '{');
        jw_key(&w, "imagedb.table");
        jw_cstr(&w, t->s.name);
        jw_close(&w, '}');
        jw_key(&w, "current-snapshot-id");
        jw_i64(&w, (int64_t)hd->S);
        jw_key(&w, "refs");
        jw_open(&w, '{');
        jw_key(&w, "main");
        jw_open(&w, '{');
        jw_key(&w, "snapshot-id");
        jw_i64(&w, (int64_t)hd->S);
        jw_key(&w, "type");
        jw_cstr(&w, "branch");
        jw_close(&w, '}');
        jw_close(&w, '}');
        jw_key(&w, "snapshots");
        jw_open(&w, '[');
        for (uint32_t k = 0; k < ns; k++) {
            char lp[4600];
            if (k) snprintf(lp, sizeof lp, "%s/snap-%llu-%llu.avro", mloc, (unsigned long long)sn[k].S, (unsigned long long)sn[0].S);
            else snprintf(lp, sizeof lp, "%s/snap-%llu.avro", mloc, (unsigned long long)sn[k].S);
            jw_open(&w, '{');
            jw_key(&w, "snapshot-id");
            jw_i64(&w, (int64_t)sn[k].S);
            if (k) {
                jw_key(&w, "parent-snapshot-id");
                jw_i64(&w, (int64_t)sn[k - 1].S);
            }
            jw_key(&w, "sequence-number");
            jw_i64(&w, (int64_t)sn[k].S);
            jw_key(&w, "timestamp-ms");
            jw_i64(&w, sn[k].ms);
            jw_key(&w, "manifest-list");
            jw_cstr(&w, lp);
            jw_key(&w, "summary");
            jw_open(&w, '{');
            jw_key(&w, "operation");
            jw_cstr(&w, k ? "overwrite" : "append");
            jw_close(&w, '}');
            jw_key(&w, "schema-id");
            jw_i64(&w, sn[k].ver);
            jw_key(&w, "first-row-id");
            jw_i64(&w, (int64_t)sn[k].first_row);
            jw_key(&w, "added-rows");
            jw_i64(&w, (int64_t)sn[k].added_rows);
            jw_close(&w, '}');
        }
        jw_close(&w, ']');
        jw_key(&w, "snapshot-log");
        jw_open(&w, '[');
        for (uint32_t k = 0; k < ns; k++) {
            jw_open(&w, '{');
            jw_key(&w, "timestamp-ms");
            jw_i64(&w, sn[k].ms);
            jw_key(&w, "snapshot-id");
            jw_i64(&w, (int64_t)sn[k].S);
            jw_close(&w, '}');
        }
        jw_close(&w, ']');
        jw_key(&w, "metadata-log");
        jw_open(&w, '[');
        jw_close(&w, ']');
        jw_key(&w, "next-row-id");
        jw_i64(&w, (int64_t)(hd->first_row + hd->added_rows + hd->existing_rows));
        jw_close(&w, '}');
        ibf *hb = if_add(&fs, "version-hint.text");
        ib_u64d(hb, K);
    }
    for (uint32_t k = 0; !rc && k < fs.n; k++) { /* each file, byte for byte */
        uint8_t *fb = NULL;
        size_t fl = 0;
        if (read_file(mfd, fs.name[k], &fb, &fl, 1ull << 30)) rc = -1;
        else if (fl != fs.body[k].n || memcmp(fb, fs.body[k].p, fl))
            rc = fail("iceberg: table %s: metadata/%s is not the file the lake gives (made again by the auditor's own writers)",
                      t->s.name, fs.name[k]);
        free(fb);
    }
    DIR *d = rc ? NULL : fdopendir(dup(mfd)); /* and nothing else */
    for (struct dirent *de; d && !rc && (de = readdir(d));) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        bool named = false;
        for (uint32_t k = 0; k < fs.n && !named; k++) named = !strcmp(fs.name[k], de->d_name);
        if (!named) rc = fail("iceberg: table %s: metadata/%s is no file of its layer", t->s.name, de->d_name);
    }
    if (d) closedir(d);
    for (uint32_t k = 0; k < ns; k++) free(sn[k].frow_of);
    if_free(&fs);
    return rc;
}

/* the older generation's objects of table entry t, each on disk (a seed brings the head generation's alone) */
static bool older_on_disk(int ofd, const mtable *t)
{
    for (uint32_t k = 0; k < t->nseg; k++) {
        char hx[65], nm[80];
        struct stat st;
        hex(t->seg[k], 32, hx);
        snprintf(nm, sizeof nm, "%s.seg", hx);
        if (fstatat(ofd, nm, &st, AT_SYMLINK_NOFOLLOW) != 0) return false;
        if (all_zero(t->dv[k], 32)) continue;
        hex(t->dv[k], 32, hx);
        snprintf(nm, sizeof nm, "%s.dv", hx);
        if (fstatat(ofd, nm, &st, AT_SYMLINK_NOFOLLOW) != 0) return false;
    }
    return true;
}

static uint32_t ver_at_a(const mtable *t, uint64_t S)
{
    uint32_t v = 0;
    for (uint32_t k = 0; k < t->nvers; k++)
        if (t->vers[k].since <= S) v = k;
    return v;
}

/* F5c: the Iceberg layer, when its sidecar names this lake's head and this directory's location: no table's layer where
 * the head gives none; each live table's metadata at the head, its schemas, and its snapshots: the head's generation and,
 * where this copy can give it (its commit above the boundary and past the log's floor, its objects on disk), the one
 * the head retains; each checked by ice_snap against the auditor's own parse of the lake; its directory exactly the
 * files they name. A layer absent, or of another head or location, is reported, not checked */
static int check_iceberg(int dirfd, const char *dir, const manifest *m, const state *S)
{
    int icefd = openat(dirfd, "iceberg", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (icefd < 0) return 0;
    char loc[4096];
    if (!realpath(dir, loc)) {
        close(icefd);
        return fail("iceberg: cannot resolve %s", dir);
    }
    uint8_t *sb = NULL;
    size_t sl = 0;
    char want[4300];
    char mhx[65]; /* the head by its commit and LAKE_HEAD's manifest hash: another history's head at the same commit is stale */
    hex(S->lake_manifest, 32, mhx);
    int wl = snprintf(want, sizeof want, "imagedb-iceberg 2\nhead %llu %s\nlocation %s\n", (unsigned long long)m->seq, mhx, loc);
    if (read_file(icefd, "LAYER", &sb, &sl, 8192) || wl < 0 || (size_t)wl != sl || memcmp(sb, want, sl)) {
        printf("iceberg: a layer of another head or location (stale): not checked\n");
        free(sb);
        close(icefd);
        return 0;
    }
    free(sb);
    int ofd = openat(dirfd, "objects", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    manifest pm;
    memset(&pm, 0, sizeof pm);
    bool havepm = false;
    int rc = ofd < 0 ? fail("objects/: cannot open") : 0;
    if (!rc && !all_zero(m->prev_manifest, 32)) {
        uint8_t *pb = NULL;
        size_t pl;
        if (obj_read(ofd, m->prev_manifest, ".man", &pb, &pl) || parse_manifest(pb, pl, &pm)) rc = -1;
        else havepm = true;
        free(pb);
    }
    bool pm_ok = havepm && pm.seq > S->boundary_at_lake; /* the engine's rule (f5c-design 9.1): its time travels in its manifest */
    DIR *dd = rc ? NULL : fdopendir(dup(icefd)); /* no table's layer where the head gives none */
    for (struct dirent *de; dd && !rc && (de = readdir(dd));) {
        char *end = NULL;
        unsigned long id = strtoul(de->d_name, &end, 10);
        if (de->d_name[0] < '0' || de->d_name[0] > '9' || !end || *end) continue;
        bool live = false;
        for (uint32_t q = 0; q < m->nt && !live; q++) live = m->t[q].s.id == id && !m->t[q].dropped_at && m->t[q].nseg;
        if (!live) rc = fail("iceberg: table %lu's layer stands where the head gives none", id);
    }
    if (dd) closedir(dd);
    icheck ic = {0};
    for (uint32_t ti = 0; !rc && ti < m->nt; ti++) {
        const mtable *t = &m->t[ti];
        if (t->dropped_at || !t->nseg) continue;
        const mtable *older = NULL;
        for (uint32_t q = 0; pm_ok && q < pm.nt && !older; q++) /* a table changed at the head: its last change in pm lower */
            if (pm.t[q].s.id == t->s.id && !pm.t[q].dropped_at && pm.t[q].nseg && pm.t[q].changed < t->changed &&
                pm.seq >= t->horizon) /* never below the table's horizon at the head: no AS OF answers there */
                older = &pm.t[q];
        if (older && !older_on_disk(ofd, older)) older = NULL;
        char tdir[64], mloc[4400], name[96];
        snprintf(tdir, sizeof tdir, "%u/metadata", (unsigned)t->s.id);
        snprintf(mloc, sizeof mloc, "%s/iceberg/%s", loc, tdir);
        int mfd = openat(icefd, tdir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (mfd < 0) {
            rc = fail("iceberg: table %s has no layer", t->s.name);
            break;
        }
        inames nm = {0};
        uint8_t *hb = NULL, *jb = NULL;
        size_t hl = 0, jl = 0;
        uint64_t K = 2 * t->changed + (older ? 0 : 1); /* its metadata's number, as the engine's (f5c-design 9.1) */
        snprintf(name, sizeof name, "%llu", (unsigned long long)K);
        in_add(&nm, "version-hint.text");
        if (read_file(mfd, "version-hint.text", &hb, &hl, 64) || hl != strlen(name) || memcmp(hb, name, hl))
            rc = fail("iceberg: table %s: its version hint is not its state's", t->s.name);
        snprintf(name, sizeof name, "v%llu.metadata.json", (unsigned long long)K);
        in_add(&nm, name);
        aj md;
        memset(&md, 0, sizeof md);
        const char *why;
        if (!rc && read_file(mfd, name, &jb, &jl, 1u << 26)) rc = -1;
        if (!rc && aj_parse((const char *)jb, jl, &md, &why)) rc = fail("iceberg: table %s: %s", t->s.name, why);
        uint32_t hver = ver_at_a(t, m->seq);
        if (!rc) {
            const aj *fv = aj_get(&md, "format-version"), *cs = aj_get(&md, "current-snapshot-id"), *lc = aj_get(&md, "location");
            const aj *sn = aj_get(&md, "snapshots"), *lsn = aj_get(&md, "last-sequence-number"), *csi = aj_get(&md, "current-schema-id");
            const aj *nri = aj_get(&md, "next-row-id"), *refs = aj_get(&md, "refs"), *mref = aj_get(refs, "main"),
                     *mrs = aj_get(mref, "snapshot-id"), *pr = aj_get(&md, "properties"), *ptn = aj_get(pr, "imagedb.table");
            char tl[4400];
            snprintf(tl, sizeof tl, "%s/iceberg/%u", loc, (unsigned)t->s.id);
            uint32_t want_n = older ? 2 : 1;
            if (!fv || fv->kind != AJ_INT || fv->i != 3 || !cs || cs->kind != AJ_INT || cs->i != (int64_t)t->changed || !lc ||
                lc->kind != AJ_STR || strcmp(lc->s, tl) || !sn || sn->kind != AJ_ARR || sn->n != want_n || !lsn ||
                lsn->kind != AJ_INT || lsn->i != (int64_t)t->changed || !csi || csi->kind != AJ_INT || csi->i != (int64_t)hver ||
                !mrs || mrs->kind != AJ_INT || mrs->i != (int64_t)t->changed || !ptn || ptn->kind != AJ_STR || strcmp(ptn->s, t->s.name) ||
                !nri || nri->kind != AJ_INT)
                rc = fail("iceberg: table %s: its metadata is not format 3 at the head with its snapshots (%u)", t->s.name, want_n);
            if (!rc) rc = ice_schemas(t, aj_get(&md, "schemas"), hver);
            uint64_t *ofr_old = xcalloc(older ? older->nseg : 1, sizeof *ofr_old), *ofr = xcalloc(t->nseg, sizeof *ofr);
            int64_t prev_ms = INT64_MIN, frow = 0, rows = 0;
            for (size_t k = 0; !rc && k < sn->n; k++) {
                bool is_head = k + 1 == sn->n;
                const mtable *gt = is_head ? t : older;
                uint64_t Sk = gt->changed, at = is_head ? m->seq : pm.seq, rk = 0; /* its label, its read point */
                int64_t frw = k ? (frow + rows > (int64_t)t->versions ? frow + rows : (int64_t)t->versions) : (int64_t)gt->versions;
                const aj *so = &sn->v[k], *id = aj_get(so, "snapshot-id"), *sq = aj_get(so, "sequence-number"),
                         *ls = aj_get(so, "manifest-list"), *ts = aj_get(so, "timestamp-ms"), *fr = aj_get(so, "first-row-id"),
                         *par = aj_get(so, "parent-snapshot-id"), *ssid = aj_get(so, "schema-id");
                if (!id || id->kind != AJ_INT || id->i != (int64_t)Sk || !sq || sq->kind != AJ_INT || sq->i != (int64_t)Sk || !ls ||
                    ls->kind != AJ_STR || !ts || ts->kind != AJ_INT || ts->i != (int64_t)(gt->changed_us / 1000) || ts->i < prev_ms ||
                    !fr || fr->kind != AJ_INT ||
                    (k ? !par || par->kind != AJ_INT || par->i != (int64_t)older->changed : par != NULL) || !ssid || ssid->kind != AJ_INT ||
                    ssid->i != (int64_t)ver_at_a(t, at) || fr->i != frw) {
                    rc = fail("iceberg: table %s: snapshot %zu is not the generation's", t->s.name, k);
                    break;
                }
                prev_ms = ts->i;
                rc = ice_snap(ofd, mfd, loc, mloc, gt, is_head ? older : NULL, Sk, older ? older->changed : 0, at, ls->s, (uint64_t)fr->i,
                              is_head ? ofr : ofr_old, ofr_old, &rk, &nm, &ic);
                frow = fr->i;
                rows = (int64_t)rk;
            }
            if (!rc && nri->i != frow + rows) rc = fail("iceberg: table %s: its next-row-id is not past its snapshots' rows", t->s.name);
            free(ofr_old);
            free(ofr);
        }
        if (!rc) rc = regen_table(ofd, mfd, loc, mloc, m->db_id, t, m->seq, older, older ? pm.seq : 0); /* step C: every byte */
        DIR *md2 = rc ? NULL : fdopendir(dup(mfd)); /* its directory: exactly the files the metadata names */
        for (struct dirent *de; md2 && !rc && (de = readdir(md2));) {
            if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
            bool named = false;
            for (uint32_t k = 0; k < nm.nn && !named; k++) named = !strcmp(nm.n[k], de->d_name);
            if (!named) rc = fail("iceberg: table %s: metadata/%s is no file of its layer", t->s.name, de->d_name);
        }
        if (md2) closedir(md2);
        free(nm.n);
        aj_free(&md);
        free(hb);
        free(jb);
        close(mfd);
        ic.tables++;
    }
    if (!rc) printf("iceberg ok: %u tables, %u snapshots, %u data files, %u vectors against the lake's rows\n", ic.tables, ic.snaps,
                    ic.files, ic.vectors);
    if (havepm) manifest_free(&pm);
    if (ofd >= 0) close(ofd);
    close(icefd);
    return rc;
}

static int cmd_verify(const char *dir, const char *anchor)
{
    int dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dirfd < 0) return fail("cannot open %s: %s", dir, strerror(errno));
    state S;
    memset(&S, 0, sizeof S);
    int rc = read_meta(dirfd, &S.m);
    if (!rc) keys_init(&S.K, &S.m);
    if (!rc && anchor) rc = load_anchor(anchor, &S);
    bool lake = false;
    if (!rc) rc = load_head(dirfd, &S.lake_seq, S.lake_manifest, &lake);
    uint64_t commits = 0;
    if (!rc) rc = load_pins(dirfd, &S);
    flr fl; /* a copy whose log was cut: its state at the floor first (FLOOR, stage 3a) */
    memset(&fl, 0, sizeof fl);
    if (!rc) rc = floor_load(dirfd, &S, &fl);
    if (!rc && fl.present)
        rc = lake ? floor_seed(dirfd, &S, &fl)
                  : fail("FLOOR without a lake snapshot: the log below commit %llu is retired", (unsigned long long)fl.seq + 1);
    if (!rc) rc = replay(&S, dirfd, &commits);
    if (!rc && S.m.format >= 2 && S.format < 2) /* format 2: META 6 with nothing past format 1 in the log or the floor */
        rc = fail("META says format 2, but the log has not reached it (no FORMAT_STEP, no manifest 22 at the floor)");
    if (!rc && S.anc_n) rc = anchor_final(&S, anchor);
    if (!rc) {
        char dh[65];
        uint8_t d[32];
        lt_digest(S.m.alg, &S.glob, d);
        hex(d, 32, dh);
        if (S.floor)
            printf("log floor: commit %llu (FLOOR), the state there seeded from the lake and checked against its signed "
                   "digest; %llu ERASE entries below it counted\n", (unsigned long long)S.floor,
                   (unsigned long long)S.erase_below_floor);
        printf("log ok: %llu commits, chain + %llu Ed25519 signatures, %llu payloads re-hashed, digest %s\n",
               (unsigned long long)commits, (unsigned long long)S.sigs, (unsigned long long)S.payload_rows, dh);
        for (uint32_t i = 0; i < S.nt; i++) {
            uint64_t stubs = 0;
            for (uint64_t k = av_skip(&S.t[i], 0); k < S.t[i].n; k = av_skip(&S.t[i], k + 1))
                if (av(&S.t[i], k)) stubs += av(&S.t[i], k)->stub;
            printf("  table %-12s %llu versions, %llu live, %llu erased\n", S.t[i].s.name, (unsigned long long)S.t[i].n,
                   (unsigned long long)S.t[i].live, (unsigned long long)stubs);
        }
    }
    if (!rc && lake && (S.lake_seq < 1 || S.lake_seq > S.seq)) /* before its files: they may hold rows the log lost */
        rc = fail("lake snapshot (commit %llu) is not in the log, which ends at commit %llu", (unsigned long long)S.lake_seq,
                  (unsigned long long)S.seq);
    if (!rc && !lake) rc = check_no_objects(dirfd);
    if (!rc && lake) {
        manifest m;
        memset(&m, 0, sizeof m);
        vctx x = {&S, &m};
        uint64_t rows = 0;
        /* the files first (structure, names, hashes), then their binding to the log */
        rc = walk_lake(dirfd, S.m.alg, &m, verify_row, &x, &rows);
        if (rc) {
        } else if (S.lake_seq < 1 || S.lake_seq > S.seq) {
            rc = fail("lake snapshot (commit %llu) is not in the log", (unsigned long long)S.lake_seq);
        } else if (!S.lake_recorded) {
            rc = fail("no commit records the manifest named by LAKE_HEAD");
        } else if (S.last_erase > S.lake_seq) {
            rc = fail("lake snapshot predates the ERASE at commit %llu (erasure not yet applied to the lake)",
                      (unsigned long long)S.last_erase);
        }
        if (!rc && (memcmp(m.db_id, S.m.db_id, 16) != 0)) rc = fail("lake belongs to another database");
        if (!rc && (memcmp(m.state, S.lake_digest, 32) != 0 || memcmp(m.prev, S.lake_prev, 32) != 0))
            rc = fail("lake digest differs from the log digest at commit %llu", (unsigned long long)m.seq);
        if (!rc && memcmp(m.prev_manifest, S.lake_prev_manifest, 32) != 0)
            rc = fail("manifest names the wrong retained generation (prev_manifest)");
        if (!rc && m.boundary != S.boundary_at_lake)
            rc = fail("manifest's retirement boundary differs from the log's at its commit");
        if (!rc && m.format != S.format_at_lake) /* format 2: a manifest 22 from the step on, 21 before it */
            rc = fail("manifest %u where the log is at format %u at its commit", m.format >= 2 ? 22u : 21u, (unsigned)S.format_at_lake);
        if (!rc) rc = check_objects(dirfd, &m, &S);
        if (!rc) rc = check_changed(dirfd, &m, &S); /* F5c (manifest 21) */
        if (!rc && m.nt > S.nt) rc = fail("manifest names tables the log does not have");
        if (!rc && m.nen != S.nen_lake) rc = fail("the manifest's ENUM types differ from the log's at its commit"); /* F3g */
        for (uint32_t ei = 0; !rc && ei < m.nen; ei++)
            if (!aenum_same(&m.en[ei], &S.en_lake[ei]))
                rc = fail("ENUM type %s in the manifest differs from the log's at its commit", S.en_lake[ei].name);
        if (!rc && (m.n5 != S.n5_lake || memcmp(m.s5, S.s5_lake, m.n5) || m.n6 != S.n6_lake || memcmp(m.s6, S.s6_lake, m.n6)))
            rc = fail("the manifest's roles or grants differ from the log's at its commit"); /* L */
        if (!rc) { /* L: its roles object, the model's at the commit as this auditor makes it */
            int rofd = openat(dirfd, "objects", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            uint8_t *rb = NULL;
            size_t rl = 0;
            if (rofd < 0) rc = fail("objects/: cannot open");
            else if (!all_zero(m.rhash, 32) && obj_read(rofd, m.rhash, ".rol", &rb, &rl)) rc = -1;
            else if (rl != S.no_lake || (rl && memcmp(rb, S.o_lake, rl)))
                rc = fail("the manifest's roles object differs from the log's at its commit");
            free(rb);
            if (rofd >= 0) close(rofd);
        }
        if (!rc && m.nsq != S.nsq_lake) rc = fail("the manifest's sequences differ from the log's at its commit"); /* F2a-2 */
        for (uint32_t qi = 0; !rc && qi < m.nsq; qi++) {
            const aseq *qa = &m.sq[qi], *qb = &S.sq_lake[qi];
            if (qa->id != qb->id || strcmp(qa->name, qb->name) || qa->width != qb->width || qa->inc != qb->inc || qa->min != qb->min ||
                qa->max != qb->max || qa->start != qb->start || qa->last != qb->last || qa->called != qb->called ||
                qa->base != qb->base || qa->created_at != qb->created_at || qa->dropped_at != qb->dropped_at ||
                qa->owner != qb->owner || (qa->owner != UINT32_MAX && qa->owner_pos != qb->owner_pos))
                rc = fail("sequence %s: the manifest's state differs from the log's at its commit", qb->name);
        }
        if (!rc && m.nv != S.nv_at_lake) rc = fail("the manifest's views differ from the log's at its commit"); /* P2 S7 */
        for (uint32_t vi = 0; !rc && vi < m.nv; vi++) {
            const mview *mv = &m.v[vi];
            const aview *w = &S.v[vi];
            if (strcmp(mv->name, w->name) != 0 || mv->created_at != w->created_at || mv->dropped_at != w->dropped_at_lake)
                rc = fail("view %s: the manifest's name or commits differ from the log's", w->name);
            else if (!mv->dropped_at && memcmp(mv->def->hash, w->hash, 32) != 0)
                rc = fail("view %s: the manifest's definition differs from the log's", w->name);
        }
        for (uint32_t ti = 0; !rc && ti < m.nt; ti++) {
            table *t = &S.t[ti];
            mtable *mt = &m.t[ti];
            uint8_t at[2048];
            lt_bytes(&t->d_at_lake, at);
            uint64_t versions = 0;
            versions = t->n_at_lake; /* the vids handed out by the snapshot's commit */
            const schema *ls = t->nvers_at_lake ? &t->vers[t->nvers_at_lake - 1].s : &t->s; /* F1: at the lake */
            if (mt->s.rawlen != ls->rawlen || memcmp(mt->s.raw, ls->raw, ls->rawlen) != 0)
                rc = fail("manifest schema of %s differs from the log", t->s.name);
            else if (!same_history(mt, t))
                rc = fail("table %s: the manifest's schema history differs from the log's", t->s.name);
            else if (memcmp(at, mt->lthash, 2048) != 0)
                rc = fail("table %s: manifest digest differs from the log at commit %llu", t->s.name, (unsigned long long)m.seq);
            else if (mt->versions != versions || mt->horizon != t->horizon_at_lake)
                rc = fail("table %s: manifest version count or history horizon differs from the log", t->s.name);
            else if (mt->created_at != t->created_at || mt->dropped_at != t->dropped_at_lake)
                rc = fail("table %s: the manifest's creation or drop commit differs from the log's", t->s.name);
            else if (mt->retention != t->retention_at_lake)
                rc = fail("table %s: the manifest's retention differs from the log's", t->s.name);
            else if (strcmp(mt->kname0, t->kname0)) /* format 2: version 1's key name (op 40), which no hash covers */
                rc = fail("table %s: the manifest's key name differs from the log's", t->s.name);
            else if (mt->nidx != t->nidx_at_lake)
                rc = fail("table %s: the manifest's indexes differ from the log's", t->s.name);
            for (uint32_t k = 0; !rc && k < mt->nidx; k++)
                if (!aidx_same(&mt->idx[k], &t->idx_at_lake[k]))
                    rc = fail("table %s: the manifest's indexes differ from the log's", t->s.name);
            for (uint64_t vid = av_skip(t, 0); !rc && vid < versions; vid = av_skip(t, vid + 1)) {
                const ver *v = av(t, vid); /* one the model holds: below the floor nothing is required */
                if (v && !v->seen && !(v->end <= S.boundary_at_lake))
                    rc = fail("table %s: version %llu is missing from the lake (purged versions keep a tombstone)", t->s.name,
                              (unsigned long long)vid);
            }
        }
        if (!rc)
            printf("lake ok: snapshot at commit %llu, %u tables, %llu rows re-derived from segment files\n",
                   (unsigned long long)m.seq, m.nt, (unsigned long long)rows);
        if (!rc) rc = check_iceberg(dirfd, dir, &m, &S); /* F5c */
        manifest_free(&m);
    }
    if (!rc && S.note[0]) printf("note: %s\n", S.note);
    manifest_free(&fl.m);
    free(S.pub_seq);
    free(S.pub_hash);
    for (uint32_t i = 0; i < S.nt; i++) {
        for (uint32_t c = 0; c < S.t[i].nchunk; c++) {
            uint64_t cn = !S.t[i].vc[c] ? 0 : c ? VCHUNK : S.t[i].cap0;
            for (uint64_t k = 0; k < cn; k++) free(S.t[i].vc[c][k].subj_s), free(S.t[i].vc[c][k].row);
            free(S.t[i].vc[c]);
        }
        for (uint32_t k = 0; k < S.t[i].nidx; k++) uk_free(S.t[i].idx[k].uk);
        uk_free(S.t[i].pkx.uk);
        free(S.t[i].vc);
        for (uint32_t k = 0; k < S.t[i].nvers; k++) free(S.t[i].vers[k].ctext); /* F2b-1 */
        checks_free(S.t[i].ck0, S.t[i].nck0);
        ck_unbind(&S.t[i]);
        gen_unbind(&S.t[i]); /* F2c */
        free(S.t[i].fk0); /* F2b-2: version 1's FOREIGN KEYs and the child keys' counts */
        fkc_free(&S.t[i]);
        for (uint32_t k = 0; k < S.t[i].nvers; k++) free(S.t[i].vers[k].s.raw), free(S.t[i].vers[k].def); /* F1: its versions' bytes */
        free(S.t[i].vers);
        for (int k = 0; k < MAX_COLS; k++) free(S.t[i].missing_text[k]);
        for (int k = 0; k < MAX_COLS; k++) free(S.t[i].cdef[k]); /* F2a */
        free(S.t[i].s.raw);
    }
    fkev_clear(&S); /* F2b-2: a commit's events, kept when it failed */
    free(S.fkev);
    keys_free(&S.K);
    free(S.t);
    free(S.sq); /* F2a-2 */
    for (uint32_t k = 0; k < S.nen; k++) aenum_free(&S.en[k]); /* F3g */
    free(S.en);
    for (uint32_t k = 0; k < S.nen_lake; k++) aenum_free(&S.en_lake[k]);
    free(S.en_lake);
    aroles_free(&S.ro); /* L */
    free(S.s5_lake);
    free(S.s6_lake);
    free(S.o_lake);
    free(S.sq_lake);
    for (uint32_t i = 0; i < S.nv; i++) /* P2 S7, S7b, F1 */
        free(S.v[i].dep_kind), free(S.v[i].dep_id), free(S.v[i].cols), free(S.v[i].text);
    free(S.v);
    free(S.pin);
    free(S.start_seq);
    free(S.start_time);
    free(S.pin_at);
    close(dirfd);
    return rc;
}

/* ---- count / digest from lake files only ------------------------------------------------- */

/* ---- answering past the lake snapshot: the log tail --------------------------------------
 *
 * The lake snapshot at commit S plus the log's tail S+1..N, from files only and
 * authenticated: commit S is signed and records the manifest LAKE_HEAD names, whose
 * table digests sum to S's recorded digest (walk_lake checks them against the rows);
 * every tail commit is signed, links to the one before, has every payload match its
 * commitment, and has its recorded state digest equal to the snapshot's digests plus
 * the tail's changes. Commits after N are read too, for their ERASEs: erased rows
 * disappear from every snapshot, as in the engine. */

typedef struct tver {
    uint64_t begin, end;
    uint8_t commit[32];
    bool stub, redacted;
    val v[MAX_COLS];
} tver;

typedef struct lend { /* a snapshot version the tail ended or erased */
    uint64_t vid, end;
    uint8_t commit[32]; /* the commitment the ending op names (checked against the lake row) */
    bool ended, stub;
} lend;

typedef struct ttab {
    const schema *s;
    schema own; /* a table the tail created */
    uint64_t lake_n, horizon, live;
    uint64_t created_at, dropped_at; /* CREATE (1) and DROP_TABLE (19, 0: live): a name resolves by them at N */
    lend *le;
    size_t nle, cle;
    tver *v;
    uint64_t n, cap;
    lt d;
} ttab;

typedef struct tview { /* P2 S7: a view at the identity's commit: the manifest's, then the tail's ops 20 and 21 */
    char name[64];
    uint64_t created_at, dropped_at;
    uint8_t hash[32];
} tview;

typedef struct ttail {
    uint64_t S, N, end; /* end: the last commit in the log */
    ttab *t;
    uint32_t nt;
    lt glob;
    uint8_t head[32]; /* the hash of commit N */
    uint8_t **bufs;   /* the segments read: tail values point into them */
    uint8_t alg;      /* META's digest algorithm */
    size_t nbufs;
    tview *v; /* P2 S7 */
    uint32_t nv;
} ttail;

static void lt_from(lt *a, const uint8_t b[2 * LANES])
{
    for (int i = 0; i < LANES; i++) a->v[i] = (uint16_t)(b[2 * i] | b[2 * i + 1] << 8);
}

static lend *lend_get(ttab *t, uint64_t vid)
{
    for (size_t i = 0; i < t->nle; i++)
        if (t->le[i].vid == vid) return &t->le[i];
    if (t->nle == t->cle) {
        t->cle = t->cle ? 2 * t->cle : 16;
        t->le = xrealloc(t->le, t->cle, sizeof *t->le);
    }
    lend *e = &t->le[t->nle++];
    memset(e, 0, sizeof *e);
    e->vid = vid;
    e->end = LIVE;
    return e;
}

static const lend *lend_find(const ttab *t, uint64_t vid)
{
    for (size_t i = 0; i < t->nle; i++)
        if (t->le[i].vid == vid) return &t->le[i];
    return NULL;
}

static void tail_free(ttail *T)
{
    for (uint32_t i = 0; i < T->nt; i++) {
        free(T->t[i].le);
        free(T->t[i].v);
        free(T->t[i].own.raw);
    }
    free(T->t);
    for (size_t i = 0; i < T->nbufs; i++) free(T->bufs[i]);
    free(T->bufs);
    free(T->v); /* P2 S7 */
    memset(T, 0, sizeof *T);
}

/* one op of a tail commit; apply = false past N: only ERASE entries count */
static int tail_op(ttail *T, const op *o, uint64_t seq, bool apply)
{
    if (o->code == 20 || o->code == 21) { /* P2 S7: views hold no row; the identity names them (the main pass checked 
                                          * their rules) */
        if (!apply) return 0;
        if (o->code == 21) {
            if (o->view < T->nv) T->v[o->view].dropped_at = seq;
            return 0;
        }
        T->v = xrealloc(T->v, T->nv + 1, sizeof *T->v);
        tview *w = &T->v[T->nv++];
        memset(w, 0, sizeof *w);
        snprintf(w->name, sizeof w->name, "%s", o->vd->name);
        w->created_at = seq;
        memcpy(w->hash, o->vd->hash, 32);
        return 0;
    }
    if (o->code == 12) {
        for (uint32_t k = 0; k < o->n_erase; k++) {
            const erase_ent *en = &o->erase[k];
            if (en->table >= T->nt) return fail("commit %llu: ERASE names an unknown table", (unsigned long long)seq);
            ttab *t = &T->t[en->table];
            if (en->vid < t->lake_n) {
                lend *e = lend_get(t, en->vid);
                if (e->ended && memcmp(e->commit, en->commit, 32) != 0)
                    return fail("commit %llu: ERASE names another commitment", (unsigned long long)seq);
                memcpy(e->commit, en->commit, 32);
                e->stub = true;
            } else if (en->vid - t->lake_n < t->n && memcmp(t->v[en->vid - t->lake_n].commit, en->commit, 32) == 0) {
                t->v[en->vid - t->lake_n].stub = true;
            } else if (apply || en->vid - t->lake_n < t->n) {
                return fail("commit %llu: invalid ERASE entry", (unsigned long long)seq);
            } /* past N: a version created after N, never visible at N */
        }
        return 0;
    }
    if (!apply) return 0;
    if (o->code == 1) {
        if (o->table != T->nt) return fail("commit %llu: table id out of sequence", (unsigned long long)seq);
        T->t = xrealloc(T->t, T->nt + 1, sizeof *T->t);
        ttab *t = &T->t[T->nt++];
        memset(t, 0, sizeof *t);
        t->own = *o->sch;
        t->own.raw = xcalloc(o->sch->rawlen, 1);
        memcpy(t->own.raw, o->sch->raw, o->sch->rawlen);
        t->s = &t->own;
        t->created_at = seq;
        for (uint32_t i = 0; i + 1 < T->nt; i++) T->t[i].s = T->t[i].own.raw ? &T->t[i].own : T->t[i].s;
        return 0;
    }
    if (o->code == 10 || o->code == 18) return 0; /* RETIRE drops only what no horizon answers */
    if (o->table >= T->nt) return fail("commit %llu: unknown table %u", (unsigned long long)seq, o->table);
    ttab *t = &T->t[o->table];
    if (o->code == 11) {
        if (o->purge_before > t->horizon) t->horizon = o->purge_before;
        return 0;
    }
    if (o->code == 17) { /* the horizon alone (the main pass checked its rule) */
        if (o->purge_before > t->horizon) t->horizon = o->purge_before;
        return 0;
    }
    if (o->code == 19) { /* DROP_TABLE: what it held leaves the state (the main pass re-derives it row by row); a
                          * query at or past the drop no longer resolves the name to it */
        for (uint64_t k = 0; k < t->n; k++)
            if (t->v[k].end == LIVE) t->v[k].end = seq;
        for (int i = 0; i < LANES; i++) T->glob.v[i] = (uint16_t)(T->glob.v[i] - t->d.v[i]);
        memset(&t->d, 0, sizeof t->d);
        t->live = 0;
        t->dropped_at = seq;
        return 0;
    }
    if (o->code == 3 || o->code == 4) {
        if (o->vid < t->lake_n) {
            lend *e = lend_get(t, o->vid);
            if (e->ended) return fail("commit %llu: delete precondition fails", (unsigned long long)seq);
            e->ended = true;
            e->end = seq;
            memcpy(e->commit, o->commit, 32);
        } else {
            uint64_t k = o->vid - t->lake_n;
            if (k >= t->n || t->v[k].end != LIVE || memcmp(t->v[k].commit, o->commit, 32) != 0)
                return fail("commit %llu: delete precondition fails", (unsigned long long)seq);
            t->v[k].end = seq;
        }
        t->live--;
        lt_sub(T->alg, &t->d, o->commit);
        lt_sub(T->alg, &T->glob, o->commit);
    }
    if (o->code == 2 || o->code == 4) {
        uint64_t vid = o->code == 2 ? o->vid : o->new_vid;
        const uint8_t *cm = o->code == 2 ? o->commit : o->new_commit;
        if (vid != t->lake_n + t->n) return fail("commit %llu: version id out of sequence", (unsigned long long)seq);
        if (t->n == t->cap) {
            t->cap = t->cap ? 2 * t->cap : 64;
            t->v = xrealloc(t->v, t->cap, sizeof *t->v);
        }
        tver *v = &t->v[t->n++];
        memset(v, 0, sizeof *v);
        memcpy(v->commit, cm, 32);
        v->begin = seq;
        v->end = LIVE;
        v->redacted = o->redacted;
        if (!o->redacted) {
            uint8_t chk[32];
            row_commit(o->table, o->salt, o->row, o->row_len, chk);
            if (memcmp(chk, cm, 32) != 0) return fail("commit %llu: payload does not match its commitment", (unsigned long long)seq);
            if (decode_row(t->s, o->row, o->row_len, v->v)) return -1;
        }
        t->live++;
        lt_add(T->alg, &t->d, cm);
        lt_add(T->alg, &T->glob, cm);
    }
    return 0;
}

/* the frames of a segment, in order: offsets and lengths; *torn when it ends in an
 * unfinished or damaged frame (the engine truncates that at its next writable open) */
static int seg_frames(const uint8_t *log, size_t n, const char *name, size_t **off, size_t *nf, bool *torn)
{
    size_t o = 0, cap = 0;
    *off = NULL;
    *nf = 0;
    *torn = false;
    while (o < n) {
        size_t left = n - o;
        const uint8_t *f = log + o;
        if (left < 16 || le32(f) != 0x32474C49u || a_crc32c(f, 12) != le32(f + 12)) {
            if (left >= 16 && !all_zero(f, left)) return fail("log corrupt: bad frame header in segment %s", name);
            *torn = true; /* a short or zero-filled end */
            return 0;
        }
        uint32_t blen = le32(f + 4);
        if (blen > MAX_FRAME) return fail("log corrupt: frame too large in segment %s", name);
        if (blen > left - 16) {
            *torn = true;
            return 0;
        }
        if (a_crc32c(f + 16, blen) != le32(f + 8)) {
            if (!all_zero(f + 16 + blen, left - 16 - blen)) return fail("log corrupt: checksum mismatch in segment %s", name);
            *torn = true; /* a complete final frame that fails its checksum: the end of what can be read */
            return 0;
        }
        if (*nf == cap) {
            cap = cap ? 2 * cap : 64;
            *off = xrealloc(*off, cap, sizeof **off);
        }
        (*off)[(*nf)++] = o;
        o += 16 + blen;
    }
    return 0;
}

/* WRITERS (the engine's writer.h): every WRITER_KEY commit's header, signature and root signature,
 * so the keys up to a lake snapshot are known without the log before it. Each entry is proven
 * here from META's keys alone: the header hashes to what its signature covers, holds only
 * WRITER_KEY of the next epoch, and verifies under the key before it (a rotation) or under the
 * root key and its own (a promotion). Absent: the keys stay at epoch 0 (and a snapshot under a
 * later epoch then fails its signature check). Entries past the snapshot are left to the tail. */
/* One WRITERS entry (the format both WRITERS and FLOOR use), checked as the engine checks it, from META's keys
 * and the ones before it: the header is a WRITER_KEY commit's, the epoch the next, the signature (or the root's
 * certificate) valid; its key pushed. 1: an entry at or past stop (the tail holds it), left unread. */
static int writers_entry(const meta *m, keys *k, rd *r, uint32_t i, uint64_t *lastp, uint64_t S, const char *what)
{
    int rc = 0;
    uint64_t last = *lastp;
    do {
        uint64_t seq = rd_u64(r);
        uint8_t promote = rd_u8(r);
        uint32_t hlen = rd_u32(r);
        const uint8_t *h = rd_bytes(r, hlen), *sig = rd_bytes(r, 64), *rs = promote ? rd_bytes(r, 64) : NULL;
        /* header: version 3 | alg (META's) | seq | time | prev | n_ops 1 | 13 | epoch | key | how | digest */
        if (r->bad || promote > 1 || seq <= last || hlen != 86 + 38 || h[0] != LOG_VERSION || h[1] != m->alg || le64(h + 2) != seq ||
            le32(h + 50) != 1 || h[54] != 13 || (h[91] != 1 && h[91] != 2) || (h[91] == 2) != (promote == 1)) {
            rc = fail("%s: entry %u is not a WRITER_KEY commit", what, i + 1);
            break;
        }
        if (seq >= S) return 1; /* the tail holds this one and those after it: it stays unread */
        uint32_t ep = le32(h + 55);
        const uint8_t *pk = h + 59;
        if (ep != k->epoch + 1) {
            rc = fail("%s: entry %u names epoch %u after %u", what, i + 1, ep, k->epoch);
            break;
        }
        uint8_t hash[32], msg[52], tagged[8];
        memcpy(tagged, "IMDBCHN2", 8);
        a_sha256_ctx hc;
        a_sha256_init(&hc);
        a_sha256_update(&hc, tagged, 8);
        a_sha256_update(&hc, h, hlen);
        a_sha256_final(&hc, hash);
        memcpy(msg, "IMDBSIG2", 8);
        put64(msg + 8, seq);
        put32(msg + 16, hlen);
        memcpy(msg + 20, hash, 32);
        const uint8_t *signer = k->cur;
        if (promote) {
            uint8_t pm[100];
            memcpy(pm, "IMDBPRO1", 8);
            memcpy(pm + 8, m->db_id, 16);
            put32(pm + 24, ep);
            put64(pm + 28, seq);
            memcpy(pm + 36, h + 18, 32);
            memcpy(pm + 68, pk, 32);
            if (!m->has_root || !a_ed25519_verify(m->root, pm, sizeof pm, rs)) {
                rc = fail("%s: entry %u: a promotion without this database's root certificate", what, i + 1);
                break;
            }
            signer = pk;
        }
        if (!a_ed25519_verify(signer, msg, sizeof msg, sig)) {
            rc = fail("%s: entry %u (commit %llu) is not signed by the keys before it", what, i + 1, (unsigned long long)seq);
            break;
        }
        keys_push(k, pk, promote ? seq : seq + 1, promote);
        last = seq;
    } while (0);
    *lastp = last;
    return rc;
}

static int load_writers(int dirfd, const meta *m, uint64_t S, keys *k)
{
    uint8_t *b;
    size_t n;
    int fd = openat(dirfd, "WRITERS", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0 && errno == ENOENT) return 0;
    if (fd >= 0) close(fd);
    if (read_file(dirfd, "WRITERS", &b, &n, 4096u * 4096u)) return -1;
    int rc = 0;
    if (later_magic(b, n, "IMDBWRS1"))
        rc = fail("WRITERS: %.8s, written by a later imagedb, which format 1 does not read", (const char *)b);
    else if (n < 32 || a_crc32c(b, n - 4) != le32(b + n - 4) || memcmp(b, "IMDBWRS1", 8) != 0 || memcmp(b + 8, m->db_id, 16) != 0)
        rc = fail("WRITERS: damaged or another database's");
    rd r = {b, n - 4, 28, false};
    uint32_t cnt = rc ? 0 : le32(b + 24);
    uint64_t last = 0;
    for (uint32_t i = 0; !rc && i < cnt; i++) {
        int er = writers_entry(m, k, &r, i, &last, S, "WRITERS");
        if (er == 1) break;
        rc = er;
    }
    free(b);
    return rc;
}

/* Loads the tail of the log after the snapshot m (at m->seq, LAKE_HEAD's manifest mh) up to
  * commit N (N >= m->seq), or fails naming why commit N cannot be answered from these files. */
static int tail_load(int dirfd, const meta *mt, const manifest *m, const uint8_t mh[32], uint64_t N, ttail *T)
{
    memset(T, 0, sizeof *T);
    T->alg = mt->alg;
    T->S = m->seq;
    T->N = N;
    T->nt = m->nt;
    T->t = xcalloc(m->nt ? m->nt : 1, sizeof *T->t);
    for (uint32_t i = 0; i < m->nt; i++) {
        ttab *t = &T->t[i];
        t->s = &m->t[i].s;
        t->lake_n = m->t[i].versions;
        t->horizon = m->t[i].horizon;
        t->live = m->t[i].live;
        t->created_at = m->t[i].created_at;
        t->dropped_at = m->t[i].dropped_at;
        lt_from(&t->d, m->t[i].lthash);
        lt_sum(&T->glob, &t->d);
    }
    T->v = xcalloc(m->nv ? m->nv : 1, sizeof *T->v); /* P2 S7 */
    T->nv = m->nv;
    for (uint32_t i = 0; i < m->nv; i++) {
        memcpy(T->v[i].name, m->v[i].name, sizeof T->v[i].name);
        T->v[i].created_at = m->v[i].created_at;
        T->v[i].dropped_at = m->v[i].dropped_at;
        if (m->v[i].def) memcpy(T->v[i].hash, m->v[i].def->hash, 32);
    }
    int logfd;
    uint64_t *segs;
    size_t nsegs;
    if (list_segments(dirfd, &logfd, &segs, &nsegs)) {
        if (logfd >= 0) close(logfd);
        return -1;
    }
    keys K; /* up to the snapshot from WRITERS, then from the tail */
    keys_init(&K, mt);
    int rc = load_writers(dirfd, mt, T->S, &K);
    size_t si = 0;
    while (si + 1 < nsegs && segs[si + 1] <= T->S) si++;
    uint64_t seq = T->S;
    uint8_t run[32]; /* the chain: the hash of the last commit read */
    bool have_s = T->S == 0; /* no snapshot: the log from its first commit */
    if (have_s) {
        uint8_t g[24];
        memcpy(g, "IMDBGEN1", 8);
        memcpy(g + 8, mt->db_id, 16);
        a_sha256(g, sizeof g, run);
        memcpy(T->head, run, 32); /* commit 0 */
    } else if (nsegs == 0 || segs[si] > T->S) {
        rc = fail("no log segment holds the snapshot commit %llu", (unsigned long long)T->S);
    }
    for (; !rc && si < nsegs; si++) {
        char name[32];
        snprintf(name, sizeof name, "%020llu.ilg", (unsigned long long)segs[si]);
        uint8_t *log;
        size_t n;
        if ((rc = read_file(logfd, name, &log, &n, MAX_OBJECT))) break;
        int tail = TAIL_END;
        if (tagged_seg(log, n)) { /* its frames, and the verdict for what follows them */
            uint8_t *fr;
            size_t fl;
            tail = untag(log, n, segs[si], name, &fr, &fl);
            free(log);
            if (tail < 0) {
                rc = -1;
                break;
            }
            log = fr;
            n = fl;
        } else if ((rc = untagged_seg(log, n, si + 1 == nsegs, name))) { /* as in the replay */
            free(log);
            break;
        }
        T->bufs = xrealloc(T->bufs, T->nbufs + 1, sizeof *T->bufs);
        T->bufs[T->nbufs++] = log;
        size_t *off, nf;
        bool torn;
        if ((rc = seg_frames(log, n, name, &off, &nf, &torn))) break;
        torn = torn || tail != TAIL_END;
        if (torn && si + 1 < nsegs) rc = fail("log corrupt: torn frame inside segment %s, which is not the last", name);
        /* the snapshot commit is the last frame of its segment: only that one is decoded there */
        size_t first = have_s ? 0 : (nf ? nf - 1 : 0);
        for (size_t k = first; !rc && k < nf; k++) {
            const uint8_t *f = log + off[k];
            commit c;
            if ((rc = decode_body(f + 16, le32(f + 4), mt, &K, &c))) {
                commit_free(&c);
                break;
            }
            if (!have_s) {
                bool recorded = false;
                for (uint32_t i = 0; i < c.nops; i++) recorded |= c.ops[i].manifest && memcmp(c.ops[i].manifest, mh, 32) == 0;
                uint8_t d[32];
                lt_digest(T->alg, &T->glob, d);
                if (c.seq != T->S) rc = fail("the snapshot commit %llu does not end its log segment", (unsigned long long)T->S);
                else if (!recorded) rc = fail("commit %llu does not record the manifest LAKE_HEAD names", (unsigned long long)T->S);
                else if (memcmp(d, c.digest, 32) != 0 || memcmp(d, m->state, 32) != 0)
                    rc = fail("the snapshot's digest differs from commit %llu's", (unsigned long long)T->S);
                memcpy(run, c.hash, 32);
                if (N == T->S) memcpy(T->head, c.hash, 32);
                have_s = true;
            } else {
                if (c.seq != seq + 1) rc = fail("commit %llu out of sequence", (unsigned long long)c.seq);
                else if (memcmp(c.prev, run, 32) != 0) rc = fail("hash chain broken at commit %llu", (unsigned long long)c.seq);
                bool apply = c.seq <= N; /* past N only the ERASEs count */
                for (uint32_t i = 0; !rc && i < c.nops; i++) rc = tail_op(T, &c.ops[i], c.seq, apply);
                uint8_t d[32];
                lt_digest(T->alg, &T->glob, d);
                if (!rc && apply && memcmp(d, c.digest, 32) != 0)
                    rc = fail("commit %llu: recorded state digest does not match the snapshot plus the tail",
                              (unsigned long long)c.seq);
                seq = c.seq;
                memcpy(run, c.hash, 32);
                if (seq == N) memcpy(T->head, c.hash, 32);
            }
            commit_free(&c);
        }
        free(off);
    }
    if (!rc && seq < N)
        rc = fail("commit %llu is not in the log, which ends at commit %llu", (unsigned long long)N, (unsigned long long)seq);
    for (uint32_t i = 0; !rc && i < T->nt; i++)
        for (uint64_t k = 0; k < T->t[i].n; k++)
            if (T->t[i].v[k].redacted && !T->t[i].v[k].stub && T->t[i].v[k].begin <= N)
                rc = fail("table %s: a redacted payload that no ERASE in the log authorises", T->t[i].s->name);
    keys_free(&K);
    T->end = seq;
    free(segs);
    close(logfd);
    return rc;
}

typedef struct filt {
    int col;
    val v;
    uint8_t *own;
} filt;

typedef struct qctx {
    const char *table;
    int ti;
    filt f[MAX_COLS];
    int nf;
    char **fargs;
    int nfargs;
    uint64_t snap, count;
    __int128 sum[MAX_COLS];
    int64_t swrap[MAX_COLS]; /* F3e: the times sum[c] wrapped (a wide DECIMAL's), as the engine's exact SUM counts them */
    uint64_t nsum[MAX_COLS]; /* non-null values summed: none means the SUM is NULL */
    afsum fs[MAX_COLS];      /* FLOAT64 columns: exact, by afsum.c */
    uint8_t alg;             /* META's digest algorithm */
    lt dg;
    bool parsed;
    ttail *tail; /* the log tail past the snapshot, when the read point is past it */
} qctx;

static int parse_filter(const schema *s, const char *arg, filt *f)
{
    const char *eq = strchr(arg, '=');
    if (!eq) return fail("filter must be col=value: %s", arg);
    size_t cl = (size_t)(eq - arg);
    f->col = -1;
    for (int c = 0; c < s->ncols; c++)
        if (strlen(s->c[c].name) == cl && memcmp(s->c[c].name, arg, cl) == 0) f->col = c;
    if (f->col < 0) return fail("no column %.*s", (int)cl, arg);
    const char *v = eq + 1;
    const col *c = &s->c[f->col];
    memset(&f->v, 0, sizeof f->v);
    if (c->type == T_TEXT) {
        f->v.len = (uint32_t)strlen(v);
        f->v.s = (const uint8_t *)v;
        return 0;
    }
    if (c->type == T_BOOL) {
        bool t = strcmp(v, "true") == 0 || strcmp(v, "1") == 0;
        if (!t && strcmp(v, "false") != 0 && strcmp(v, "0") != 0) return fail("filter %s: true or false", arg);
        f->v.i = t;
        return 0;
    }
    /* stored as an order-preserving key, not as the digits: an integer here would match the wrong rows */
    if (c->type == T_FLOAT64) return fail("filters on FLOAT64 column %s are not supported", c->name);
    if (c->type == T_INTERVAL) return fail("filters on INTERVAL column %s are not supported", c->name); /* F3f: three fields */
    if (c->type == T_ENUM) return fail("filters on ENUM column %s are not supported", c->name); /* F3g: a label, not a number */
    bool neg = *v == '-';
    if (*v == '-' || *v == '+') v++;
    __int128 acc = 0;
    int frac = -1;
    for (; *v; v++) {
        if (*v == '.' && frac < 0 && c->type == T_DECIMAL) {
            frac = 0;
            continue;
        }
        if (*v < '0' || *v > '9') return fail("bad number in filter %s", arg);
        if (frac >= 0 && ++frac > c->scale) return fail("too many fractional digits in filter %s", arg);
        /* F3e: checked before it grows, so acc * 10 + d stays within the bound (10^38 for a wide column, under 2^127):
         * a 39-digit value would overflow an int128 before a check after it (found 2026-11-11: count=0, not refused) */
        __int128 lim = dwide(c) ? pow10w(38) : ((__int128)1 << 64);
        if (acc > (lim - (*v - '0')) / 10) return fail("number out of range in filter %s", arg);
        acc = acc * 10 + (*v - '0');
    }
    int scale = c->type == T_DECIMAL ? c->scale : 0;
    for (int k = frac < 0 ? 0 : frac; k < scale; k++) {
        if (dwide(c) && acc >= pow10w(37)) return fail("number out of range in filter %s", arg); /* F3e: no overflow */
        acc *= 10;
    }
    if (dwide(c)) { /* F3e: a wide column's value, its form */
        if (acc >= pow10w(c->prec)) return fail("number out of range in filter %s", arg);
        dset(&f->v, neg ? -acc : acc, true);
        return 0;
    }
    /* within int64, the sign the text's: a value from 2^63 up was taken and wrapped (2^63 matched INT64_MIN's rows, 2^64
     * zero's), older than F3e, found with its filter probe 2026-11-11 */
    if (neg ? acc > ((__int128)1 << 63) : acc > INT64_MAX) return fail("number out of range in filter %s", arg);
    f->v.i = (int64_t)(neg ? -acc : acc);
    return 0;
}


/* the engine's rule (imdb_format_float64): the fewest of 15, 16 or 17 significant digits that read
 * back as the same double; past the finite range, the engine refuses the SUM and this says so */
static void print_sum_f64(const afsum *s)
{
    double d;
    int rc = afsum_result(s, &d);
    if (rc) {
        fputs(rc == 1 ? "out-of-range" : "error", stdout);
        return;
    }
    char b[40];
    for (int prec = 15; prec <= 17; prec++) {
        snprintf(b, sizeof b, "%.*g", prec, d);
        if (prec == 17 || strtod(b, NULL) == d) break;
    }
    fputs(b, stdout);
}

static void print_i128(__int128 v, int scale)
{
    char tmp[64];
    int n = 0;
    bool neg = v < 0;
    unsigned __int128 a = neg ? (unsigned __int128)0 - (unsigned __int128)v : (unsigned __int128)v;
    do {
        tmp[n++] = (char)('0' + (int)(a % 10));
        a /= 10;
    } while (a || n <= scale);
    if (neg) putchar('-');
    for (int i = n - 1; i >= 0; i--) {
        putchar(tmp[i]);
        if (i == scale && scale > 0) putchar('.');
    }
}

/* A commit number: decimal digits only, no sign, no overflow ("abc" is not 0). */
static bool parse_seq(const char *s, uint64_t *out)
{
    uint64_t v = 0;
    if (!*s) return false;
    for (; *s; s++) {
        if (*s < '0' || *s > '9' || v > (UINT64_MAX - (uint64_t)(*s - '0')) / 10) return false;
        v = v * 10 + (uint64_t)(*s - '0');
    }
    *out = v;
    return true;
}

/* one row that is visible at the read point: filters, then the count, sums and digest */
static void q_take(qctx *q, const schema *s, const val *vals, const uint8_t cm[32])
{
    for (int k = 0; k < q->nf; k++) {
        const val *v = &vals[q->f[k].col], *w = &q->f[k].v;
        if (v->null) return;
        if (bytes_t(s->c[q->f[k].col].type) ? (v->len != w->len || (v->len && memcmp(v->s, w->s, v->len) != 0))
            : s->c[q->f[k].col].type == T_DECIMAL ? dval(v) != dval(w) /* F3e */
                                                 : v->i != w->i)
            return;
    }
    q->count++;
    for (int c = 0; c < s->ncols; c++)
        if ((s->c[c].type == T_INT64 || s->c[c].type == T_DECIMAL) && !(s->c[c].flags & (F_PK | F_SUBJECT)) && !vals[c].null) {
            __int128 x = s->c[c].type == T_DECIMAL ? dval(&vals[c]) : (__int128)vals[c].i, r; /* F3e: wraps counted */
            if (__builtin_add_overflow(q->sum[c], x, &r)) q->swrap[c] += x < 0 ? -1 : 1;
            q->sum[c] = r;
            q->nsum[c]++;
        }
        else if (s->c[c].type == T_FLOAT64 && !(s->c[c].flags & (F_PK | F_SUBJECT)) && !vals[c].null) {
            afsum_add(&q->fs[c], float_value(vals[c].i));
            q->nsum[c]++;
        }
    lt_add(q->alg, &q->dg, cm);
}

static int query_row(void *ctx, uint32_t ti, const schema *s, const seg *g, uint32_t i)
{
    qctx *q = ctx;
    if ((int)ti != q->ti) return 0;
    const segrow *r = &g->row[i];
    uint64_t end = r->end;
    bool stub = r->stub;
    if (q->tail) { /* what the log tail did to this snapshot version */
        const lend *e = lend_find(&q->tail->t[ti], r->vid);
        if (e) {
            if (memcmp(e->commit, r->commit, 32) != 0 || (e->ended && r->end != LIVE))
                return fail("table %s: the log tail ends or erases version %llu, which the lake holds otherwise", s->name,
                            (unsigned long long)r->vid);
            if (e->ended) end = e->end;
            stub = stub || e->stub;
        }
    }
    if (stub || r->purged || !(r->begin <= q->snap && q->snap < end)) return 0;
    val vals[MAX_COLS];
    for (int c = 0; c < s->ncols; c++) seg_value(s, g, i, c, &vals[c]);
    q_take(q, s, vals, r->commit);
    return 0;
}

/* the manifest LAKE_HEAD names (walk_lake reads and checks it again with the segments) */
static int head_manifest(int dirfd, const uint8_t mh[32], manifest *m)
{
    int ofd = openat(dirfd, "objects", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (ofd < 0) return fail("objects/: %s", strerror(errno));
    uint8_t *mb = NULL;
    size_t ml = 0;
    int rc = obj_read(ofd, mh, ".man", &mb, &ml);
    if (!rc) rc = parse_manifest(mb, ml, m);
    free(mb);
    close(ofd);
    return rc;
}

static int cmd_query(bool digest, const char *dir, int argc, char **argv)
{
    qctx q;
    memset(&q, 0, sizeof q);
    q.ti = -1;
    q.fargs = xcalloc((size_t)argc, sizeof *q.fargs);
    bool has_asof = false, lake_only = false;
    uint64_t asof = 0;
    int rc = 0;
    for (int i = 0; i < argc && !rc; i++) {
        if (strcmp(argv[i], "--as-of") == 0 && i + 1 < argc) {
            has_asof = true;
            if (!parse_seq(argv[++i], &asof)) rc = fail("--as-of takes a commit number");
        } else if (strcmp(argv[i], "--lake") == 0) {
            lake_only = true;
        } else if (!q.table) {
            q.table = argv[i];
        } else {
            q.fargs[q.nfargs++] = argv[i];
        }
    }
    if (!rc && !q.table) rc = fail("need a table name");
    if (!rc && has_asof && lake_only) rc = fail("--as-of and --lake exclude each other");
    int dirfd = rc ? -1 : open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (!rc && dirfd < 0) rc = fail("cannot open %s: %s", dir, strerror(errno));
    meta mt;
    state ds; /* for DURABLE only */
    memset(&ds, 0, sizeof ds);
    uint64_t S = 0;
    uint8_t mh[32] = {0};
    bool present = false;
    if (!rc) rc = read_meta(dirfd, &mt);
    q.alg = mt.alg;
    if (!rc) rc = load_head(dirfd, &S, mh, &present);
    if (!rc) rc = load_durable(dirfd, &ds);
    if (!rc && lake_only && !present) rc = fail("no LAKE_HEAD: nothing has been checkpointed");
    /* the read point: as asked, the lake snapshot, or the latest commit DURABLE names */
    uint64_t N = has_asof ? asof : lake_only ? S : ds.dur_present && ds.dur_seq > S ? ds.dur_seq : S;
    if (!rc && !has_asof && !lake_only && !ds.dur_present && present)
        snprintf(g_note, sizeof g_note, "no DURABLE watermark: answered at the lake snapshot");
    if (!rc && ds.dur_present && N > ds.dur_seq && N > S)
        rc = fail("commit %llu is past the durable watermark (commit %llu)", (unsigned long long)N, (unsigned long long)ds.dur_seq);
    q.snap = N;
    manifest m;
    memset(&m, 0, sizeof m);
    ttail T;
    memset(&T, 0, sizeof T);
    if (!rc && present) rc = head_manifest(dirfd, mh, &m);
    if (!rc && N > S) {
        rc = tail_load(dirfd, &mt, &m, mh, N, &T);
        q.tail = &T;
    }
    uint32_t nt = q.tail ? T.nt : m.nt;
    const schema *qs = NULL;
    uint64_t horizon = 0;
    for (uint32_t i = 0; !rc && i < nt; i++) {
        const schema *s = q.tail ? T.t[i].s : &m.t[i].s;
        uint64_t ca = q.tail ? T.t[i].created_at : m.t[i].created_at, da = q.tail ? T.t[i].dropped_at : m.t[i].dropped_at;
        if (strcmp(s->name, q.table) == 0 && ca <= N && (!da || N < da)) { /* the table of that name at N (1f) */
            q.ti = (int)i;
            qs = s;
            horizon = q.tail ? T.t[i].horizon : m.t[i].horizon;
        }
    }
    if (!rc && !qs) rc = fail("no table %s at commit %llu", q.table, (unsigned long long)N);
    if (!rc && N < horizon) rc = fail("history before commit %llu was purged", (unsigned long long)horizon);
    for (int k = 0; k < q.nfargs && !rc; k++) rc = parse_filter(qs, q.fargs[k], &q.f[q.nf++]);
    manifest m2;
    memset(&m2, 0, sizeof m2);
    if (!rc && present && q.ti < (int)m.nt) rc = walk_lake(dirfd, mt.alg, &m2, query_row, &q, NULL);
    if (!rc && q.tail)
        for (uint64_t k = 0; k < T.t[q.ti].n; k++) {
            const tver *v = &T.t[q.ti].v[k];
            if (!v->stub && !v->redacted && v->begin <= N && N < v->end) q_take(&q, qs, v->v, v->commit);
        }
    char how[120];
    if (q.tail && present)
        snprintf(how, sizeof how, "lake snapshot at commit %llu + log tail %llu..%llu", (unsigned long long)S,
                 (unsigned long long)S + 1, (unsigned long long)N);
    else if (q.tail)
        snprintf(how, sizeof how, "the log, no lake snapshot yet");
    else
        snprintf(how, sizeof how, "lake snapshot");
    if (!rc && !digest) {
        printf("count=%llu", (unsigned long long)q.count);
        for (int c = 0; c < qs->ncols; c++)
            if ((qs->c[c].type == T_INT64 || qs->c[c].type == T_DECIMAL) && !(qs->c[c].flags & (F_PK | F_SUBJECT))) {
                printf(" sum(%s)=", qs->c[c].name);
                if (q.nsum[c] && (q.swrap[c] || q.sum[c] >= pow10w(38) || q.sum[c] <= -pow10w(38)))
                    fputs("out-of-range", stdout); /* F3e: past 38 digits, which the engine's SUM refuses */
                else if (q.nsum[c]) print_i128(q.sum[c], qs->c[c].type == T_DECIMAL ? qs->c[c].scale : 0);
                else fputs("null", stdout);
            }
            else if (qs->c[c].type == T_FLOAT64 && !(qs->c[c].flags & (F_PK | F_SUBJECT))) {
                printf(" sum(%s)=", qs->c[c].name);
                if (q.nsum[c]) print_sum_f64(&q.fs[c]);
                else fputs("null", stdout);
            }
        printf(" (commit %llu: %s, from files only)\n", (unsigned long long)N, how);
    } else if (!rc) {
        uint8_t d[32];
        char dh[65];
        lt_digest(mt.alg, &q.dg, d);
        hex(d, 32, dh);
        printf("rows=%llu digest=%s (commit %llu: %s)\n", (unsigned long long)q.count, dh, (unsigned long long)N, how);
    }
    if (!rc && g_note[0]) printf("note: %s\n", g_note);
    manifest_free(&m);
    manifest_free(&m2);
    tail_free(&T);
    free(q.fargs);
    if (dirfd >= 0) close(dirfd);
    return rc;
}

/* imagedb-audit identity: the database, commit, head, state digest and view token at a read
 * point, from files only; the engine's SHOW IDENTITY must print the same token. */
static int cmd_identity(const char *dir, int argc, char **argv)
{
    bool has_at = false, lake_only = false;
    uint64_t at = 0;
    int rc = 0;
    for (int i = 0; i < argc && !rc; i++) {
        if (strcmp(argv[i], "--as-of") == 0 && i + 1 < argc) {
            has_at = true;
            if (!parse_seq(argv[++i], &at)) rc = fail("--as-of takes a commit number");
        } else if (strcmp(argv[i], "--lake") == 0) {
            lake_only = true;
        } else {
            rc = fail("unknown argument %s", argv[i]);
        }
    }
    int dirfd = rc ? -1 : open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (!rc && dirfd < 0) rc = fail("cannot open %s: %s", dir, strerror(errno));
    meta mt;
    state ds;
    memset(&ds, 0, sizeof ds);
    uint64_t S = 0;
    uint8_t mh[32] = {0};
    bool present = false;
    if (!rc) rc = read_meta(dirfd, &mt);
    if (!rc) rc = load_head(dirfd, &S, mh, &present);
    if (!rc) rc = load_durable(dirfd, &ds);
    if (!rc && lake_only && !present) rc = fail("no LAKE_HEAD: nothing has been checkpointed");
    uint64_t N = has_at ? at : lake_only ? S : ds.dur_present && ds.dur_seq > S ? ds.dur_seq : S;
    if (!rc && N < S) rc = fail("the identity is computed at or after the lake snapshot (commit %llu)", (unsigned long long)S);
    if (!rc && ds.dur_present && N > ds.dur_seq && N > S)
        rc = fail("commit %llu is past the durable watermark (commit %llu)", (unsigned long long)N, (unsigned long long)ds.dur_seq);
    manifest m, m2;
    memset(&m, 0, sizeof m);
    memset(&m2, 0, sizeof m2);
    ttail T;
    memset(&T, 0, sizeof T);
    if (!rc && present) rc = head_manifest(dirfd, mh, &m);
    if (!rc && present) rc = walk_lake(dirfd, mt.alg, &m2, NULL, NULL, NULL); /* the lanes against the rows */
    if (!rc) rc = tail_load(dirfd, &mt, &m, mh, N, &T);
    if (!rc) {
        a_sha256_ctx c;
        uint8_t b[16], tok[32], d[32];
        a_sha256_init(&c);
        a_sha256_update(&c, (const uint8_t *)"IMDBVIEW3", 9); /* 2: each table's creation and drop commits; 3: views */
        a_sha256_update(&c, mt.db_id, 16);
        put64(b, N);
        a_sha256_update(&c, b, 8);
        a_sha256_update(&c, T.head, 32);
        put32(b, T.nt);
        a_sha256_update(&c, b, 4);
        for (uint32_t i = 0; i < T.nt; i++) {
            const ttab *t = &T.t[i];
            uint8_t lanes[2 * LANES];
            put32(b, i);
            put32(b + 4, (uint32_t)t->s->rawlen);
            a_sha256_update(&c, b, 8);
            a_sha256_update(&c, t->s->raw, t->s->rawlen);
            put64(b, t->horizon);
            put64(b + 8, t->live);
            a_sha256_update(&c, b, 16);
            put64(b, t->created_at);
            put64(b + 8, t->dropped_at);
            a_sha256_update(&c, b, 16);
            lt_bytes(&t->d, lanes);
            a_sha256_update(&c, lanes, sizeof lanes);
        }
        put32(b, T.nv); /* P2 S7: each view by id: its name and commits, a live one's definition's SHA-256 */
        a_sha256_update(&c, b, 4);
        for (uint32_t i = 0; i < T.nv; i++) {
            const tview *w = &T.v[i];
            uint32_t nl = (uint32_t)strlen(w->name);
            put32(b, i);
            put32(b + 4, nl);
            a_sha256_update(&c, b, 8);
            a_sha256_update(&c, (const uint8_t *)w->name, nl);
            put64(b, w->created_at);
            put64(b + 8, w->dropped_at);
            a_sha256_update(&c, b, 16);
            if (!w->dropped_at) a_sha256_update(&c, w->hash, 32);
        }
        a_sha256_final(&c, tok);
        lt_digest(mt.alg, &T.glob, d);
        char hid[33], hh[65], hd[65], ht[65];
        hex(mt.db_id, 16, hid);
        hex(T.head, 32, hh);
        hex(d, 32, hd);
        hex(tok, 32, ht);
        printf("db %s commit %llu head %s digest %s view_token %s (from files only)\n", hid, (unsigned long long)N, hh, hd,
               ht);
    }
    manifest_free(&m);
    manifest_free(&m2);
    tail_free(&T);
    if (dirfd >= 0) close(dirfd);
    return rc;
}

/* frames DIR: per log segment, its name, its frames' bytes and their SHA-256, in either format. Two
 * copies of a log agree here when they hold the same frames, whatever sectors each wrote them to
 * (design.md §1: a replica's log files follow its own syncs). */
static int cmd_frames(const char *dir)
{
    int dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0) return fail("cannot open %s", dir);
    int logfd;
    uint64_t *segs;
    size_t nsegs;
    int rc = list_segments(dirfd, &logfd, &segs, &nsegs);
    for (size_t si = 0; !rc && si < nsegs; si++) {
        char name[32];
        snprintf(name, sizeof name, "%020llu.ilg", (unsigned long long)segs[si]);
        uint8_t *log;
        size_t n;
        if ((rc = read_file(logfd, name, &log, &n, MAX_OBJECT))) break;
        if (tagged_seg(log, n)) {
            uint8_t *fr;
            size_t fl;
            int tail = untag(log, n, segs[si], name, &fr, &fl);
            free(log);
            if (tail < 0) {
                rc = -1;
                break;
            }
            log = fr;
            n = fl;
        }
        uint8_t h[32];
        a_sha256(log, n, h);
        printf("%s %zu ", name, n);
        for (int i = 0; i < 32; i++) printf("%02x", h[i]);
        printf("\n");
        free(log);
    }
    free(segs);
    if (logfd >= 0) close(logfd);
    close(dirfd);
    return rc;
}

/* ---- the format's canonical vectors -------------------------------------------------------------------------- */

/* `imagedb-audit vectors`: the vectors tests/unit/t_vectors.c publishes, derived here by the auditor's own code from
 * the same fixed inputs, the commit header encoded by hand from design.md §3 (the engine's encoder is not used), so
 * the unit test compares two derivations that share no code */
static void pvec(const char *name, const uint8_t *b, size_t n)
{
    printf("%s ", name);
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
    printf("\n");
}

static int cmd_vectors(void)
{
    uint8_t c[3][32], d[32];
    for (int i = 0; i < 3; i++) {
        char s[32];
        int n = snprintf(s, sizeof s, "imagedb vector %d", i + 1);
        a_sha256(s, (size_t)n, c[i]);
    }
    for (uint8_t alg = 2; alg <= 2; alg++) { /* format 1's one algorithm */
        char nm[48];
        lt el, acc;
        uint8_t lanes[2 * LANES];
        memset(&el, 0, sizeof el);
        memset(&acc, 0, sizeof acc);
        lt_add(alg, &el, c[0]);
        lt_bytes(&el, lanes);
        a_sha256(lanes, sizeof lanes, d);
        snprintf(nm, sizeof nm, "alg%u.element.c1", alg);
        pvec(nm, d, 32);
        lt_digest(alg, &acc, d);
        snprintf(nm, sizeof nm, "alg%u.digest.empty", alg);
        pvec(nm, d, 32);
        lt_add(alg, &acc, c[0]);
        lt_digest(alg, &acc, d);
        snprintf(nm, sizeof nm, "alg%u.digest.c1", alg);
        pvec(nm, d, 32);
        lt_add(alg, &acc, c[1]);
        lt_add(alg, &acc, c[2]);
        lt_digest(alg, &acc, d);
        snprintf(nm, sizeof nm, "alg%u.digest.c1c2c3", alg);
        pvec(nm, d, 32);
        lt_sub(alg, &acc, c[1]);
        lt_digest(alg, &acc, d);
        snprintf(nm, sizeof nm, "alg%u.digest.c1c3", alg);
        pvec(nm, d, 32);
    }
    uint8_t salt[16], g[24], gen[32];
    for (int i = 0; i < 16; i++) salt[i] = (uint8_t)i;
    row_commit(7, salt, (const uint8_t *)"imagedb", 7, d);
    pvec("row", d, 32);
    memcpy(g, "IMDBGEN1", 8);
    for (int i = 0; i < 16; i++) g[8 + i] = (uint8_t)(0x10 + i);
    a_sha256(g, sizeof g, gen);
    pvec("genesis", gen, 32);
    /* the header: u8 version 3 | u8 digest algorithm 2 | u64 seq 5 | u64 time | prev[32] | u32 nops 1 |
     * op 16: u8 16, u32 table 0, u64 retention | the digest of {c_1} by algorithm 2 (99 bytes) */
    uint8_t h[99], tag_h[8 + 99], hash[32], msg[52];
    lt one;
    memset(&one, 0, sizeof one);
    lt_add(2, &one, c[0]);
    h[0] = LOG_VERSION;
    h[1] = 2;
    put64(h + 2, 5);
    put64(h + 10, 1700000000000000ull);
    memcpy(h + 18, gen, 32);
    put32(h + 50, 1);
    h[54] = 16;
    put32(h + 55, 0);
    put64(h + 59, 86400000000ull);
    lt_digest(2, &one, h + 67);
    memcpy(tag_h, "IMDBCHN2", 8);
    memcpy(tag_h + 8, h, sizeof h);
    a_sha256(tag_h, sizeof tag_h, hash);
    pvec("commit", hash, 32);
    memcpy(msg, "IMDBSIG2", 8);
    put64(msg + 8, 5);
    put32(msg + 16, (uint32_t)sizeof h);
    memcpy(msg + 20, hash, 32);
    pvec("sigmsg", msg, sizeof msg);
    return fflush(stdout) == 0 ? 0 : fail("vectors: stdout");
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "vectors") == 0) return cmd_vectors() ? 1 : 0;
    if (argc < 3 || (strcmp(argv[1], "verify") != 0 && strcmp(argv[1], "count") != 0 && strcmp(argv[1], "digest") != 0 &&
                      strcmp(argv[1], "identity") != 0 && strcmp(argv[1], "frames") != 0)) {
        fputs("usage: imagedb-audit verify   <dir> [--anchor FILE]\n"
              "       imagedb-audit count    <dir> <table> [col=value]... [--as-of N | --lake]\n"
              "       imagedb-audit digest   <dir> <table> [col=value]... [--as-of N | --lake]\n"
              "       imagedb-audit identity <dir> [--as-of N | --lake]\n"
              "       imagedb-audit frames   <dir>   (each log segment's frames: their bytes and SHA-256)\n"
              "       imagedb-audit vectors          (the format's canonical vectors, by the auditor's own code)\n"
              "  (count, digest and identity answer at the latest durable commit unless told otherwise)\n",
              stderr);
        return 2;
    }
    int rc;
    if (strcmp(argv[1], "frames") == 0)
        rc = argc == 3 ? cmd_frames(argv[2]) : fail("frames takes a directory");
    else if (strcmp(argv[1], "verify") == 0)
        rc = argc == 3                                                ? cmd_verify(argv[2], NULL)
             : argc == 5 && strcmp(argv[3], "--anchor") == 0 ? cmd_verify(argv[2], argv[4])
                                                              : fail("verify takes a directory and an optional --anchor FILE");
    else
        for (int attempt = 1;; attempt++) {
            g_vanished = false;
            rc = strcmp(argv[1], "identity") == 0 ? cmd_identity(argv[2], argc - 3, argv + 3)
                                                    : cmd_query(strcmp(argv[1], "digest") == 0, argv[2], argc - 3, argv + 3);
            /* the generation it read went (GC, after newer publications): the current one, from the start */
            if (!rc || !g_vanished || attempt == 3) break;
            g_err[0] = g_note[0] = 0;
        }
    if (rc) {
        fprintf(stderr, "imagedb-audit: FAILED: %s\n", g_err[0] ? g_err : "verification failed");
        return 1;
    }
    return 0;
}
