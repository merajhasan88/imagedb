#include "log.h"

#include <stdlib.h>

#include "cpu.h"
#include "scram.h"
#include "sha256.h"

static const uint8_t kChainTag[8] = {'I', 'M', 'D', 'B', 'C', 'H', 'N', '2'};
static const uint8_t kSigTag[8] = {'I', 'M', 'D', 'B', 'S', 'I', 'G', '2'};
static const uint8_t kGenesisTag[8] = {'I', 'M', 'D', 'B', 'G', 'E', 'N', '1'};

/* op 14's definition by its own rules: known flags, 1..IMDB_MAX_INDEX_COLS distinct columns (that
 * each column exists is the table's to say, at replay) */

/* F1: a column's type as op 22 logs it (an ADD's column, SET DEFAULT's and SET TYPE's): a known tag, a DECIMAL's
 * precision 1 to 18 and a scale within it, no precision or scale for another type */
bool imdb_defk_fits(uint8_t kind, uint8_t type) /* F2a: a clock kind and the types it writes */
{
    switch (kind) {
    case IMDB_DEFK_CURRENT_TIMESTAMP: return type == IMDB_T_TIMESTAMPTZ || type == IMDB_T_TIMESTAMP;
    case IMDB_DEFK_LOCALTIMESTAMP: return type == IMDB_T_TIMESTAMP;
    case IMDB_DEFK_CURRENT_DATE: return type == IMDB_T_DATE;
    case IMDB_DEFK_LOCALTIME: return type == IMDB_T_TIME;
    case IMDB_DEFK_IDENTITY_ALWAYS: /* F2a-2: a sequence's values: an integer column's */
    case IMDB_DEFK_IDENTITY:
    case IMDB_DEFK_NEXTVAL: return type == IMDB_T_INT64;
    case IMDB_DEFK_GENERATED: return type != IMDB_T_FLOAT64; /* F2c: a double's rounding is no verifier's to recompute */
    case IMDB_DEFK_RANDOM_UUID: return type == IMDB_T_UUID; /* F3d */
    default: return false;
    }
}

static bool alter_type_ok(const imdb_column *c)
{
    if (c->type < IMDB_T_INT64 || c->type > IMDB_T_LAST) return false;
    if (c->type == IMDB_T_ENUM) return c->eid >= 1 && c->eid <= IMDB_MAX_ENUMS && !c->precision && !c->scale; /* F3g */
    if (c->eid) return false;
    if (c->type == IMDB_T_DECIMAL) return c->precision >= 1 && c->precision <= IMDB_DEC_MAX_DIGITS && c->scale <= c->precision; /* F3e */
    if (c->type == IMDB_T_INT64) return imdb_int_width_ok(c->precision) && !c->scale; /* F3a: SMALLINT, INTEGER, INT64 */
    if (c->type == IMDB_T_CHAR) return c->vlen >= 1 && !c->precision && !c->scale; /* format 2: its n (the container's format: imdb_alter_get) */
    return !c->precision && !c->scale;
}

/* F1: an added column as op 22 logs it, and its DEFAULT in the row encoding of one value */
static bool alter_col_ok(const imdb_column *c)
{
    size_t nl = strnlen(c->name, sizeof c->name);
    if (!imdb_ident_valid(c->name, nl) || c->name[0] == '_') return false;
    for (size_t i = 0; i < nl; i++)
        if (c->name[i] >= 'A' && c->name[i] <= 'Z') return false;
    return !(c->flags & ~IMDB_COL_NULLABLE) && alter_type_ok(c);
}

/* F1 stage 4: SET DEFAULT's and SET TYPE's column, a type alone: no name, no flags */
static bool alter_bare_ok(const imdb_column *c)
{
    return !c->name[0] && !c->flags && alter_type_ok(c);
}

/* a value of column c, not NULL, in the row encoding */
static void put_value(imdb_buf *b, const imdb_column *c, const imdb_value *v)
{
    if (c->type == IMDB_T_TEXT || c->type == IMDB_T_BYTEA || c->type == IMDB_T_CHAR) { /* format 2: a CHAR's padded bytes */
        imdb_buf_put_u32(b, v->len);
        imdb_buf_put(b, v->s, v->len);
    } else if (c->type == IMDB_T_UUID) { /* F3d: the row codec's 16 bytes */
        imdb_buf_put(b, v->s, IMDB_UUID_LEN);
    } else if (c->type == IMDB_T_INTERVAL) { /* F3f: the row codec's 16 bytes: months, days, microseconds */
        imdb_buf_put_u32(b, (uint32_t)v->iv.mon);
        imdb_buf_put_u32(b, (uint32_t)v->iv.day);
        imdb_buf_put_u64(b, (uint64_t)v->i);
    } else if (c->type == IMDB_T_DECIMAL && imdb_dec_wide(c->precision)) { /* F3e: the row codec's 16 bytes, i then hi */
        imdb_buf_put_u64(b, (uint64_t)v->i);
        imdb_buf_put_u64(b, (uint64_t)v->hi);
    } else if (c->type == IMDB_T_ENUM) { /* F3g: its ordinal, u32 (imdb_fixed_width) */
        imdb_buf_put_u32(b, (uint32_t)v->i);
    } else if (c->type == IMDB_T_BOOL) {
        imdb_buf_put_u8(b, (uint8_t)v->i);
    } else {
        imdb_buf_put_u64(b, (uint64_t)v->i);
    }
}

/* F2a: a CREATE's defaults against its schema: each a NOT NULL value of its column, or a clock kind its type suits (the
 * encoder's, the decoder's and the engine's one rule) */
bool imdb_coldefs_ok(const imdb_schema *s, const imdb_coldef *defs, uint16_t ndefs)
{
    if (!s || !ndefs || ndefs > s->ncols) return false;
    uint32_t gtext = 0; /* F2c: the generated columns' texts together */
    for (uint16_t k = 0; k < ndefs; k++) {
        const imdb_coldef *d = &defs[k];
        imdb_err e2 = {0};
        if (d->col >= s->ncols || (k && d->col <= defs[k - 1].col)) return false;
        bool ident = d->kind == IMDB_DEFK_IDENTITY_ALWAYS || d->kind == IMDB_DEFK_IDENTITY;
        if ((ident && (s->cols[d->col].flags & IMDB_COL_NULLABLE)) || /* F2a-2: an IDENTITY is NOT NULL */
            (d->kind >= IMDB_DEFK_IDENTITY_ALWAYS && d->kind <= IMDB_DEFK_NEXTVAL && d->seq >= IMDB_MAX_SEQUENCES))
            return false;
        if (d->kind == IMDB_DEFK_GENERATED && /* F2c: no key or SUBJECT; its text one a CHECK's could be */
            ((s->cols[d->col].flags & (IMDB_COL_PK | IMDB_COL_SUBJECT)) || d->seq || !d->text ||
             !imdb_check_text_ok(d->text, d->tlen) || d->tlen > IMDB_MAX_CHECK_TEXT - gtext))
            return false;
        if (d->kind == IMDB_DEFK_GENERATED) gtext += d->tlen;
        if (d->kind == IMDB_DEFK_VALUE ? d->v.null || imdb_value_check(&s->cols[d->col], &d->v, &e2)
                                       : !imdb_defk_fits(d->kind, s->cols[d->col].type))
            return false;
    }
    return true;
}

void imdb_coldefs_put(imdb_buf *b, const imdb_schema *s, const imdb_coldef *defs, uint16_t n)
{
    imdb_buf_put_u16(b, n);
    for (uint16_t k = 0; k < n; k++) {
        imdb_buf_put_u16(b, defs[k].col);
        imdb_buf_put_u8(b, defs[k].kind);
        if (defs[k].kind == IMDB_DEFK_VALUE) put_value(b, &s->cols[defs[k].col], &defs[k].v);
        if (defs[k].kind >= IMDB_DEFK_IDENTITY_ALWAYS && defs[k].kind <= IMDB_DEFK_NEXTVAL) imdb_buf_put_u32(b, defs[k].seq); /* F2a-2 */
        if (defs[k].kind == IMDB_DEFK_GENERATED) { /* F2c: its expression's text */
            imdb_buf_put_u32(b, defs[k].tlen);
            imdb_buf_put(b, defs[k].text, defs[k].tlen);
        }
    }
}

static void put_default(imdb_buf *b, const imdb_column *c, const imdb_value *v)
{
    if (v->null) {
        imdb_buf_put_u8(b, 0);
        return;
    }
    imdb_buf_put_u8(b, 1);
    put_value(b, c, v);
}

static int get_value(imdb_rd *r, const imdb_column *c, imdb_value *v, const char *what, imdb_err *e)
{
    memset(v, 0, sizeof *v);
    v->type = c->type;
    v->scale = c->scale;
    if (c->type == IMDB_T_TEXT || c->type == IMDB_T_BYTEA || c->type == IMDB_T_CHAR) { /* format 2: a CHAR's padded bytes */
        v->len = imdb_rd_u32(r);
        if (r->err || v->len > IMDB_MAX_TEXT) return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: bad DEFAULT", what);
        v->s = imdb_rd_bytes(r, v->len);
    } else if (c->type == IMDB_T_UUID) {
        v->s = imdb_rd_bytes(r, IMDB_UUID_LEN);
        v->len = v->s ? IMDB_UUID_LEN : 0;
    } else if (c->type == IMDB_T_INTERVAL) { /* F3f */
        v->iv.mon = (int32_t)imdb_rd_u32(r);
        v->iv.day = (int32_t)imdb_rd_u32(r);
        v->i = (int64_t)imdb_rd_u64(r);
    } else if (c->type == IMDB_T_DECIMAL && imdb_dec_wide(c->precision)) { /* F3e */
        v->wide = true;
        v->i = (int64_t)imdb_rd_u64(r);
        v->hi = (int64_t)imdb_rd_u64(r);
    } else if (c->type == IMDB_T_ENUM) { /* F3g */
        v->i = imdb_rd_u32(r);
        v->eid = c->eid;
    } else if (c->type == IMDB_T_BOOL) {
        v->i = imdb_rd_u8(r);
    } else {
        v->i = (int64_t)imdb_rd_u64(r);
    }
    imdb_err e2 = {0};
    if (r->err || imdb_value_check(c, v, &e2)) return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: bad DEFAULT", what);
    return IMDB_OK;
}

/* an ADD's DEFAULT: u8 0 none, 1 a value, F2a: 2 a clock kind (its column's type suits it) and the value the clock gave
 * at the ALTER (what the rows before it read) */
static int get_default(imdb_rd *r, const imdb_column *c, imdb_value *v, uint8_t *clock, const char *what, imdb_err *e)
{
    memset(v, 0, sizeof *v);
    v->type = c->type;
    v->scale = c->scale;
    uint8_t has = imdb_rd_u8(r);
    if (r->err || has > 2) return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: bad DEFAULT", what);
    if (!has) {
        v->null = true;
        return IMDB_OK;
    }
    if (has == 2) {
        *clock = imdb_rd_u8(r);
        if (!r->err && (*clock == IMDB_DEFK_RANDOM_UUID || !imdb_defk_fits(*clock, c->type))) /* F3d: never an ADD's */
            return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: bad clock default", what);
    }
    return get_value(r, c, v, what, e);
}

int imdb_coldefs_get(imdb_rd *r, const imdb_schema *s, bool none_ok, imdb_coldef **out, uint16_t *n, const char *what,
                     imdb_err *e)
{
    *out = NULL;
    *n = imdb_rd_u16(r);
    if (r->err) return IMDB_OK; /* the caller's truncation */
    if ((!*n && !none_ok) || *n > s->ncols) return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: a bad column default", what);
    if (!*n) return IMDB_OK;
    imdb_coldef *d = imdb_alloc_array(*n, sizeof *d, e);
    if (!d) return e->code;
    *out = d; /* the caller's to free, whatever follows */
    for (uint16_t k = 0; k < *n; k++) {
        d[k].col = imdb_rd_u16(r);
        d[k].kind = imdb_rd_u8(r);
        if (r->err) return IMDB_OK;
        if (d[k].col >= s->ncols || (k && d[k].col <= d[k - 1].col) || d[k].kind < IMDB_DEFK_VALUE || d[k].kind > IMDB_DEFK_LAST)
            return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: a bad column default", what);
        if (d[k].kind == IMDB_DEFK_VALUE && get_value(r, &s->cols[d[k].col], &d[k].v, what, e)) return e->code;
        if (d[k].kind >= IMDB_DEFK_IDENTITY_ALWAYS && d[k].kind <= IMDB_DEFK_NEXTVAL) d[k].seq = imdb_rd_u32(r); /* F2a-2 */
        if (d[k].kind == IMDB_DEFK_GENERATED) { /* F2c: its text in r's bytes, its length bounded before it is read */
            d[k].tlen = imdb_rd_u32(r);
            if (!r->err && (!d[k].tlen || d[k].tlen > IMDB_MAX_CHECK_TEXT))
                return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: a generated column's text of %u bytes", what, d[k].tlen);
            d[k].text = (const char *)imdb_rd_bytes(r, d[k].tlen);
        }
        if (r->err) return IMDB_OK;
    }
    if (!imdb_coldefs_ok(s, d, *n)) return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: a bad column default", what);
    return IMDB_OK;
}

/* ---- F2b-1: CHECK constraints (log.h) ---------------------------------------------------------------------------- */

bool imdb_check_text_ok(const char *s, uint32_t len)
{
    size_t bad;
    if (!len || len > IMDB_MAX_CHECK_TEXT || !imdb_utf8_valid((const uint8_t *)s, len, &bad)) return false;
    return memchr(s, 0, len) == NULL;
}

bool imdb_checks_ok(const imdb_check *c, uint16_t n)
{
    uint32_t total = 0;
    if (n > IMDB_MAX_CHECKS) return false;
    for (uint16_t k = 0; k < n; k++) {
        size_t nl = strnlen(c[k].name, IMDB_MAX_IDENT + 1);
        if (!nl || nl > IMDB_MAX_IDENT || !imdb_ident_valid(c[k].name, nl) || !c[k].text ||
            !imdb_check_text_ok(c[k].text, c[k].len) || (k && strcmp(c[k - 1].name, c[k].name) >= 0))
            return false;
        total += c[k].len; /* each at most IMDB_MAX_CHECK_TEXT: no overflow in 32 of them */
    }
    return total <= IMDB_MAX_CHECK_TEXT;
}

void imdb_checks_put(imdb_buf *b, const imdb_check *c, uint16_t n)
{
    if (!imdb_checks_ok(c, n)) {
        b->err = IMDB_ERR_INVALID;
        return;
    }
    imdb_buf_put_u16(b, n);
    for (uint16_t k = 0; k < n; k++) {
        size_t nl = strlen(c[k].name);
        imdb_buf_put_u8(b, (uint8_t)nl);
        imdb_buf_put(b, c[k].name, nl);
        imdb_buf_put_u32(b, c[k].len);
        imdb_buf_put(b, c[k].text, c[k].len);
    }
}

int imdb_checks_get(imdb_rd *r, bool none_ok, imdb_check **out, uint16_t *n, const char *what, imdb_err *e)
{
    *out = NULL;
    *n = imdb_rd_u16(r);
    if (r->err) return IMDB_OK; /* the caller's truncation */
    if ((!*n && !none_ok) || *n > IMDB_MAX_CHECKS) return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: a bad CHECK list", what);
    if (!*n) return IMDB_OK;
    /* the texts are bounded together before any is copied: the block is the array and IMDB_MAX_CHECK_TEXT + n bytes */
    imdb_check *c = imdb_alloc((size_t)*n * sizeof *c + IMDB_MAX_CHECK_TEXT + *n, e);
    if (!c) return e->code;
    *out = c;
    char *tp = (char *)(c + *n);
    uint32_t total = 0;
    for (uint16_t k = 0; k < *n; k++) {
        imdb_err e2 = {0};
        if (imdb_rd_ident(r, c[k].name, &e2)) return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: a bad CHECK name", what);
        c[k].len = imdb_rd_u32(r);
        if (r->err) return IMDB_OK;
        if (!c[k].len || c[k].len > IMDB_MAX_CHECK_TEXT - total)
            return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: CHECK texts past %u bytes", what, IMDB_MAX_CHECK_TEXT);
        const uint8_t *s = imdb_rd_bytes(r, c[k].len);
        if (!s) return IMDB_OK;
        memcpy(tp, s, c[k].len);
        tp[c[k].len] = 0;
        c[k].text = tp;
        tp += c[k].len + 1;
        total += c[k].len;
    }
    if (!imdb_checks_ok(c, *n)) return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: a bad CHECK list", what);
    return IMDB_OK;
}


/* ---- F2b-2: FOREIGN KEYs (log.h; docs/fk-design.md) -------------------------------------------------------------- */

static bool fk_one_ok(const imdb_fk *f)
{
    size_t nl = strnlen(f->name, IMDB_MAX_IDENT + 1);
    if (!nl || nl > IMDB_MAX_IDENT || !imdb_ident_valid(f->name, nl) || !f->ncols || f->ncols > IMDB_MAX_KEY_COLS ||
        f->on_delete > IMDB_FK_SET_DEFAULT || f->on_update > IMDB_FK_RESTRICT)
        return false;
    for (uint8_t i = 0; i < f->ncols; i++) {
        if (f->cols[i] >= IMDB_MAX_COLS || f->pcols[i] >= IMDB_MAX_COLS) return false;
        for (uint8_t j = 0; j < i; j++)
            if (f->cols[j] == f->cols[i] || f->pcols[j] == f->pcols[i]) return false; /* each column once */
    }
    return true;
}

bool imdb_fks_ok(const imdb_fk *f, uint16_t n)
{
    if (n > IMDB_MAX_FKS) return false;
    for (uint16_t k = 0; k < n; k++)
        if (!fk_one_ok(&f[k]) || (k && strcmp(f[k - 1].name, f[k].name) >= 0)) return false;
    return true;
}

static void fk_put_one(imdb_buf *b, const imdb_fk *f)
{
    size_t nl = strlen(f->name);
    imdb_buf_put_u8(b, (uint8_t)nl);
    imdb_buf_put(b, f->name, nl);
    imdb_buf_put_u8(b, f->ncols);
    for (uint8_t i = 0; i < f->ncols; i++) imdb_buf_put_u16(b, f->cols[i]);
    imdb_buf_put_u32(b, f->parent);
    for (uint8_t i = 0; i < f->ncols; i++) imdb_buf_put_u16(b, f->pcols[i]);
    imdb_buf_put_u8(b, f->on_delete);
    imdb_buf_put_u8(b, f->on_update);
}

void imdb_fks_put(imdb_buf *b, const imdb_fk *f, uint16_t n)
{
    if (!imdb_fks_ok(f, n)) {
        b->err = IMDB_ERR_INVALID;
        return;
    }
    imdb_buf_put_u16(b, n);
    for (uint16_t k = 0; k < n; k++) fk_put_one(b, &f[k]);
}

/* one FK's body into *f; the caller checks it (fk_one_ok) once r holds no error */
static int fk_get_one(imdb_rd *r, imdb_fk *f, const char *what, imdb_err *e)
{
    memset(f, 0, sizeof *f);
    imdb_err e2 = {0};
    if (imdb_rd_ident(r, f->name, &e2)) return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: a bad FOREIGN KEY name", what);
    f->ncols = imdb_rd_u8(r);
    if (r->err) return IMDB_OK;
    if (!f->ncols || f->ncols > IMDB_MAX_KEY_COLS) return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: a bad FOREIGN KEY", what);
    for (uint8_t i = 0; i < f->ncols; i++) f->cols[i] = imdb_rd_u16(r);
    f->parent = imdb_rd_u32(r);
    for (uint8_t i = 0; i < f->ncols; i++) f->pcols[i] = imdb_rd_u16(r);
    f->on_delete = imdb_rd_u8(r);
    f->on_update = imdb_rd_u8(r);
    if (!r->err && !fk_one_ok(f)) return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: a bad FOREIGN KEY", what);
    return IMDB_OK;
}

int imdb_fks_get(imdb_rd *r, bool none_ok, imdb_fk **out, uint16_t *n, const char *what, imdb_err *e)
{
    *out = NULL;
    *n = imdb_rd_u16(r);
    if (r->err) return IMDB_OK; /* the caller's truncation */
    if ((!*n && !none_ok) || *n > IMDB_MAX_FKS) return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: a bad FOREIGN KEY list", what);
    if (!*n) return IMDB_OK;
    imdb_fk *f = imdb_alloc_array(*n, sizeof *f, e);
    if (!f) return e->code;
    *out = f;
    for (uint16_t k = 0; k < *n; k++) {
        if (fk_get_one(r, &f[k], what, e)) return e->code;
        if (r->err) return IMDB_OK;
    }
    if (!imdb_fks_ok(f, *n)) return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: a bad FOREIGN KEY list", what);
    return IMDB_OK;
}
int imdb_alter_put(imdb_buf *b, const imdb_op *o)
{
    if (o->akind == IMDB_ALTER_ADD_PRIMARY_KEY) { /* format 2: its columns by position, in key order, distinct; its name */
        size_t nl = o->aname ? strnlen(o->aname, IMDB_MAX_IDENT + 1) : 0;
        bool ok = o->akn >= 1 && o->akn <= IMDB_MAX_KEY_COLS && nl && nl <= IMDB_MAX_IDENT && imdb_ident_valid(o->aname, nl);
        for (uint8_t i = 0; ok && i < o->akn; i++)
            for (uint8_t j = 0; j < i; j++) ok &= o->akp[i] != o->akp[j];
        if (!ok) {
            b->err = IMDB_ERR_INVALID;
            return IMDB_ERR_INVALID;
        }
        imdb_buf_put_u8(b, o->akind);
        imdb_buf_put_u8(b, o->akn);
        for (uint8_t i = 0; i < o->akn; i++) imdb_buf_put_u16(b, o->akp[i]);
        imdb_buf_put_u8(b, (uint8_t)nl);
        imdb_buf_put(b, o->aname, nl);
        return IMDB_OK;
    }
    if (o->akind == IMDB_ALTER_DROP_PRIMARY_KEY) { /* format 2: no body */
        imdb_buf_put_u8(b, o->akind);
        return IMDB_OK;
    }
    if (o->akind == IMDB_ALTER_ADD_FK) { /* F2b-2: one FOREIGN KEY, valid */
        if (o->nfk != 1 || !o->fk || !imdb_fks_ok(o->fk, 1)) {
            b->err = IMDB_ERR_INVALID;
            return IMDB_ERR_INVALID;
        }
        imdb_buf_put_u8(b, o->akind);
        fk_put_one(b, o->fk);
        return IMDB_OK;
    }
    if (o->akind == IMDB_ALTER_ADD_CHECK) { /* F2b-1: one check, valid */
        if (o->nchk != 1 || !o->chk || !imdb_checks_ok(o->chk, 1)) {
            b->err = IMDB_ERR_INVALID;
            return IMDB_ERR_INVALID;
        }
        imdb_buf_put_u8(b, o->akind);
        size_t nl = strlen(o->chk[0].name);
        imdb_buf_put_u8(b, (uint8_t)nl);
        imdb_buf_put(b, o->chk[0].name, nl);
        imdb_buf_put_u32(b, o->chk[0].len);
        imdb_buf_put(b, o->chk[0].text, o->chk[0].len);
        return IMDB_OK;
    }
    if (o->akind == IMDB_ALTER_DROP_CHECK || o->akind == IMDB_ALTER_DROP_FK) { /* F2b-1, F2b-2: its name */
        size_t nl = o->aname ? strnlen(o->aname, IMDB_MAX_IDENT + 1) : 0;
        if (!nl || nl > IMDB_MAX_IDENT || !imdb_ident_valid(o->aname, nl)) {
            b->err = IMDB_ERR_INVALID;
            return IMDB_ERR_INVALID;
        }
        imdb_buf_put_u8(b, o->akind);
        imdb_buf_put_u8(b, (uint8_t)nl);
        imdb_buf_put(b, o->aname, nl);
        return IMDB_OK;
    }
    size_t nl = o->aname ? strnlen(o->aname, IMDB_MAX_IDENT + 1) : 0;
    bool named = o->akind == IMDB_ALTER_RENAME_COLUMN || o->akind == IMDB_ALTER_RENAME_TABLE;
    imdb_err e2 = {0};
    if ((named && (!nl || nl > IMDB_MAX_IDENT || !imdb_ident_valid(o->aname, nl))) ||
        (o->akind == IMDB_ALTER_ADD_COLUMN &&
         (!alter_col_ok(&o->acol) || (!(o->acol.flags & IMDB_COL_NULLABLE) && o->adef.null) ||
          (!o->adef.null && imdb_value_check(&o->acol, &o->adef, &e2)) ||
          (o->aclock && (o->aclock == IMDB_DEFK_RANDOM_UUID || !imdb_defk_fits(o->aclock, o->acol.type) || o->adef.null)))) || /* F2a; F3d */
        (o->akind == IMDB_ALTER_SET_DEFAULT &&
         (!alter_bare_ok(&o->acol) || o->adef.null || imdb_value_check(&o->acol, &o->adef, &e2))) ||
        (o->akind == IMDB_ALTER_SET_TYPE && (!alter_bare_ok(&o->acol) || o->acol.type == IMDB_T_ENUM || o->acol.type == IMDB_T_CHAR)) || /* F3g: not to an ENUM; format 2: nor a CHAR */
        (o->akind == IMDB_ALTER_SET_DEFAULT_CLOCK && (o->aclock <= IMDB_DEFK_VALUE || (o->aclock > IMDB_DEFK_CLOCK_LAST && o->aclock != IMDB_DEFK_RANDOM_UUID))) ||
        (o->akind < IMDB_ALTER_ADD_COLUMN || o->akind > IMDB_ALTER_LAST)) {
        b->err = IMDB_ERR_INVALID;
        return IMDB_ERR_INVALID;
    }
    imdb_buf_put_u8(b, o->akind);
    switch (o->akind) {
    case IMDB_ALTER_ADD_COLUMN: {
        size_t cl = strlen(o->acol.name);
        imdb_buf_put_u8(b, (uint8_t)cl);
        imdb_buf_put(b, o->acol.name, cl);
        imdb_buf_put_u8(b, o->acol.type);
        imdb_buf_put_u8(b, (o->acol.type == IMDB_T_TEXT || o->acol.type == IMDB_T_CHAR) ? (uint8_t)(o->acol.vlen & 0xff) /* F3c; F3g: an ENUM's id, as the schema's */
                           : o->acol.type == IMDB_T_ENUM ? (uint8_t)(o->acol.eid & 0xff) : o->acol.precision);
        imdb_buf_put_u8(b, (o->acol.type == IMDB_T_TEXT || o->acol.type == IMDB_T_CHAR) ? (uint8_t)(o->acol.vlen >> 8)
                           : o->acol.type == IMDB_T_ENUM ? (uint8_t)(o->acol.eid >> 8) : o->acol.scale);
        imdb_buf_put_u8(b, o->acol.flags);
        if (o->aclock) { /* F2a: the clock's value at the ALTER, which the rows before it read, and the kind writes use */
            imdb_buf_put_u8(b, 2);
            imdb_buf_put_u8(b, o->aclock);
            put_value(b, &o->acol, &o->adef);
        } else {
            put_default(b, &o->acol, &o->adef);
        }
        return IMDB_OK;
    }
    case IMDB_ALTER_RENAME_TABLE:
        break;
    case IMDB_ALTER_SET_DEFAULT_CLOCK: /* F2a: the position and the clock kind */
        imdb_buf_put_u16(b, o->apos);
        imdb_buf_put_u8(b, o->aclock);
        return IMDB_OK;
    case IMDB_ALTER_SET_DEFAULT:
    case IMDB_ALTER_SET_TYPE:
        imdb_buf_put_u16(b, o->apos);
        imdb_buf_put_u8(b, o->acol.type);
        imdb_buf_put_u8(b, (o->acol.type == IMDB_T_TEXT || o->acol.type == IMDB_T_CHAR) ? (uint8_t)(o->acol.vlen & 0xff) /* F3c; F3g: an ENUM's id, as the schema's */
                           : o->acol.type == IMDB_T_ENUM ? (uint8_t)(o->acol.eid & 0xff) : o->acol.precision);
        imdb_buf_put_u8(b, (o->acol.type == IMDB_T_TEXT || o->acol.type == IMDB_T_CHAR) ? (uint8_t)(o->acol.vlen >> 8)
                           : o->acol.type == IMDB_T_ENUM ? (uint8_t)(o->acol.eid >> 8) : o->acol.scale);
        if (o->akind == IMDB_ALTER_SET_DEFAULT) put_value(b, &o->acol, &o->adef);
        return IMDB_OK;
    default:
        imdb_buf_put_u16(b, o->apos);
        if (o->akind != IMDB_ALTER_RENAME_COLUMN) return IMDB_OK;
    }
    imdb_buf_put_u8(b, (uint8_t)nl);
    imdb_buf_put(b, o->aname, nl);
    return IMDB_OK;
}

int imdb_alter_get(imdb_rd *r, imdb_op *o, int format, const char *what, imdb_err *e)
{
    o->akind = imdb_rd_u8(r);
    if (r->err) return IMDB_OK;
    if (o->akind < IMDB_ALTER_ADD_COLUMN || o->akind > (format >= 2 ? IMDB_ALTER_LAST_F2 : IMDB_ALTER_LAST))
        return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: unknown ALTER TABLE kind %u", what, o->akind);
    if (o->akind == IMDB_ALTER_ADD_PRIMARY_KEY) { /* format 2: n positions, distinct, and a name */
        o->akn = imdb_rd_u8(r);
        if (r->err) return IMDB_OK;
        if (!o->akn || o->akn > IMDB_MAX_KEY_COLS) return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: a PRIMARY KEY of %u columns", what, o->akn);
        for (uint8_t i = 0; i < o->akn && !r->err; i++) {
            o->akp[i] = imdb_rd_u16(r);
            for (uint8_t j = 0; j < i; j++)
                if (o->akp[j] == o->akp[i]) return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: a PRIMARY KEY naming a column twice", what);
        }
        if (!(o->aname = imdb_alloc(IMDB_MAX_IDENT + 1, e))) return e->code;
        imdb_err e2 = {0};
        if (!r->err && imdb_rd_ident(r, o->aname, &e2)) return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: a bad PRIMARY KEY name", what);
        return IMDB_OK;
    }
    if (o->akind == IMDB_ALTER_DROP_PRIMARY_KEY) return IMDB_OK; /* format 2: no body */
    if (o->akind == IMDB_ALTER_ADD_CHECK) { /* F2b-1: one check (a list of one's rules), one allocation */
        imdb_check *c = imdb_alloc(sizeof *c + IMDB_MAX_CHECK_TEXT + 1, e);
        if (!c) return e->code;
        o->chk = c;
        o->nchk = 1;
        imdb_err e2 = {0};
        if (imdb_rd_ident(r, c->name, &e2)) return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: a bad CHECK name", what);
        c->len = imdb_rd_u32(r);
        if (r->err) return IMDB_OK;
        if (!c->len || c->len > IMDB_MAX_CHECK_TEXT) return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: a bad CHECK text", what);
        const uint8_t *s = imdb_rd_bytes(r, c->len);
        if (!s) return IMDB_OK;
        char *tp = (char *)(c + 1);
        memcpy(tp, s, c->len);
        tp[c->len] = 0;
        c->text = tp;
        if (!imdb_checks_ok(c, 1)) return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: a bad CHECK text", what);
        return IMDB_OK;
    }
    if (o->akind == IMDB_ALTER_ADD_FK) { /* F2b-2: one FOREIGN KEY */
        if (!(o->fk = imdb_alloc(sizeof *o->fk, e))) return e->code;
        o->nfk = 1;
        return fk_get_one(r, o->fk, what, e);
    }
    if (o->akind == IMDB_ALTER_DROP_CHECK || o->akind == IMDB_ALTER_DROP_FK) { /* F2b-1, F2b-2: a name */
        if (!(o->aname = imdb_alloc(IMDB_MAX_IDENT + 1, e))) return e->code;
        imdb_err e2 = {0};
        if (imdb_rd_ident(r, o->aname, &e2)) return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: a bad constraint name", what);
        return IMDB_OK;
    }
    if (o->akind == IMDB_ALTER_ADD_COLUMN) {
        imdb_err e2 = {0};
        if (imdb_rd_ident(r, o->acol.name, &e2)) return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: bad column name", what);
        o->acol.type = imdb_rd_u8(r);
        o->acol.precision = imdb_rd_u8(r);
        o->acol.scale = imdb_rd_u8(r);
        if (o->acol.type == IMDB_T_TEXT || o->acol.type == IMDB_T_CHAR) { /* F3c: the two bytes a VARCHAR's length (format 2: a CHAR's n), as the schema's encoding writes it */
            o->acol.vlen = (uint16_t)(o->acol.precision | o->acol.scale << 8);
            o->acol.precision = o->acol.scale = 0;
        }
        if (o->acol.type == IMDB_T_ENUM) { /* F3g: the two bytes its type's id, as the schema's encoding writes it */
            o->acol.eid = (uint16_t)(o->acol.precision | o->acol.scale << 8);
            o->acol.precision = o->acol.scale = 0;
        }
        o->acol.flags = imdb_rd_u8(r);
        if (!r->err && (!alter_col_ok(&o->acol) || (format < 2 && o->acol.type == IMDB_T_CHAR))) /* format 2: a CHAR's container */
            return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: bad added column", what);
        if (!r->err && get_default(r, &o->acol, &o->adef, &o->aclock, what, e)) return e->code;
        if (!r->err && !(o->acol.flags & IMDB_COL_NULLABLE) && o->adef.null)
            return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: a NOT NULL column added without a DEFAULT", what);
        return IMDB_OK;
    }
    if (o->akind != IMDB_ALTER_RENAME_TABLE) o->apos = imdb_rd_u16(r);
    if (o->akind == IMDB_ALTER_SET_DEFAULT_CLOCK) { /* F2a: a clock kind; the type it suits is the history's check */
        o->aclock = imdb_rd_u8(r);
        if (!r->err && (o->aclock <= IMDB_DEFK_VALUE || (o->aclock > IMDB_DEFK_CLOCK_LAST && o->aclock != IMDB_DEFK_RANDOM_UUID)))
            return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: bad clock default", what); /* F3d: gen_random_uuid() too */
        return IMDB_OK;
    }
    if (o->akind == IMDB_ALTER_SET_DEFAULT || o->akind == IMDB_ALTER_SET_TYPE) {
        memset(&o->acol, 0, sizeof o->acol);
        o->acol.type = imdb_rd_u8(r);
        o->acol.precision = imdb_rd_u8(r);
        o->acol.scale = imdb_rd_u8(r);
        if (o->acol.type == IMDB_T_TEXT || o->acol.type == IMDB_T_CHAR) { /* F3c: the two bytes a VARCHAR's length (format 2: a CHAR's n), as the schema's encoding writes it */
            o->acol.vlen = (uint16_t)(o->acol.precision | o->acol.scale << 8);
            o->acol.precision = o->acol.scale = 0;
        }
        if (o->acol.type == IMDB_T_ENUM) { /* F3g: the two bytes its type's id, as the schema's encoding writes it */
            o->acol.eid = (uint16_t)(o->acol.precision | o->acol.scale << 8);
            o->acol.precision = o->acol.scale = 0;
        }
        if (!r->err && o->akind == IMDB_ALTER_SET_TYPE && o->acol.type == IMDB_T_CHAR) /* format 2, slice 5: the rule in its words */
            return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: SET TYPE to a CHAR(n): not in imagedb yet", what);
        if (!r->err && (!alter_bare_ok(&o->acol) || (o->akind == IMDB_ALTER_SET_TYPE && o->acol.type == IMDB_T_ENUM) || /* F3g */
                          (o->acol.type == IMDB_T_CHAR && (format < 2 || o->akind == IMDB_ALTER_SET_TYPE)))) /* format 2: no SET TYPE to a CHAR */
            return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: bad column type", what);
        if (!r->err && o->akind == IMDB_ALTER_SET_DEFAULT) return get_value(r, &o->acol, &o->adef, what, e);
        return IMDB_OK;
    }
    if (o->akind != IMDB_ALTER_RENAME_COLUMN && o->akind != IMDB_ALTER_RENAME_TABLE) return IMDB_OK;
    o->aname = imdb_alloc(IMDB_MAX_IDENT + 1, e);
    if (!o->aname) return e->code;
    imdb_err e3 = {0};
    if (!r->err && imdb_rd_ident(r, o->aname, &e3)) return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: bad new name", what);
    return IMDB_OK;
}

static bool index_cols_ok(uint8_t flags, int format, uint8_t ncols, const uint16_t *cols)
{
    if (!imdb_index_flags_ok(flags, format) || !ncols || ncols > IMDB_MAX_INDEX_COLS) return false;
    for (uint8_t i = 0; i < ncols; i++)
        for (uint8_t j = 0; j < i; j++)
            if (cols[i] == cols[j]) return false;
    return true;
}

void imdb_genesis_hash(const uint8_t db_id[16], uint8_t out[32])
{
    imdb_sha256_ctx c;
    imdb_sha256_init(&c);
    imdb_sha256_update(&c, kGenesisTag, 8);
    imdb_sha256_update(&c, db_id, 16);
    imdb_sha256_final(&c, out);
}

void imdb_commit_free(imdb_commit_rec *c)
{
    if (c->ops) {
        for (uint32_t i = 0; i < c->nops; i++) {
            imdb_free(c->ops[i].schema);
            imdb_free(c->ops[i].erase);
            imdb_free(c->ops[i].rewrites);
            imdb_free(c->ops[i].rerase); /* L stage 2 */
            imdb_free(c->ops[i].iname);
            imdb_free(c->ops[i].aname);
            imdb_free(c->ops[i].defs); /* F2a */
            imdb_free(c->ops[i].chk); /* F2b-1 */
            imdb_free(c->ops[i].fk); /* F2b-2 */
            imdb_free(c->ops[i].sdef); /* F2a-2 */
            if (c->ops[i].ro) { /* L: a decoded op holds no carrier (the apply's install takes it) */
                imdb_free(c->ops[i].ro->grants);
                imdb_free(c->ops[i].ro);
            }
            imdb_enumdef_free(c->ops[i].edef); /* F3g */
            imdb_viewdef_free(c->ops[i].vdef);
        }
        imdb_free(c->ops);
    }
    memset(c, 0, sizeof *c);
}

/* ---- L: roles and grants (docs/roles-design.md) -------------------------------------------------------------------- */

void imdb_role_commit(uint32_t role, uint8_t what, const uint8_t salt[16], const uint8_t *bytes, uint32_t len,
                      uint8_t out[32])
{
    static const uint8_t tag[8] = {'I', 'M', 'D', 'B', 'R', 'O', 'L', '1'};
    uint8_t hdr[8 + 4 + 1 + 16 + 4];
    memcpy(hdr, tag, 8);
    imdb_le32(hdr + 8, role);
    hdr[12] = what;
    memcpy(hdr + 13, salt, 16);
    imdb_le32(hdr + 29, len);
    imdb_sha256_ctx c;
    imdb_sha256_init(&c);
    imdb_sha256_update(&c, hdr, sizeof hdr);
    if (len) imdb_sha256_update(&c, bytes, len);
    imdb_sha256_final(&c, out);
}

bool imdb_role_name_reserved(const char *n)
{
    return !strcmp(n, "public") || !strcmp(n, "none") || !strcmp(n, "current_user") || !strcmp(n, "session_user") ||
           !strcmp(n, "current_role") || !strncmp(n, "pg_", 3);
}

bool imdb_role_name_ok(const uint8_t *p, size_t len)
{
    char n[IMDB_MAX_IDENT + 1];
    if (!imdb_ident_valid((const char *)p, len)) return false;
    for (size_t i = 0; i < len; i++)
        if (p[i] >= 'A' && p[i] <= 'Z') return false; /* as the parser folds it: one spelling */
    memcpy(n, p, len);
    n[len] = '\0';
    return !imdb_role_name_reserved(n);
}

/* ops 33 and 34's body by its own rules: a role id, known fields and attributes; CREATE has its attributes and name,
 * and a verifier field only with a verifier (CREATE without a password has no field: one encoding) */
static bool role_body_ok(const imdb_op *o)
{
    if (!o->ro->rid || o->ro->rid == UINT32_MAX || !o->ro->rfields || (o->ro->rfields & ~(uint32_t)IMDB_RF_KNOWN)) return false;
    if ((o->ro->rfields & IMDB_RF_ATTRS) && (o->ro->rattrs & ~(uint32_t)IMDB_RA_KNOWN)) return false;
    if (o->code == IMDB_OP_CREATE_ROLE &&
        ((o->ro->rfields & (IMDB_RF_ATTRS | IMDB_RF_NAME)) != (IMDB_RF_ATTRS | IMDB_RF_NAME) ||
         ((o->ro->rfields & IMDB_RF_VERIFIER) && o->ro->rvnone)))
        return false;
    return true;
}

static void role_body_put(imdb_buf *b, const imdb_op *o)
{
    imdb_buf_put_u32(b, o->ro->rid);
    imdb_buf_put_u32(b, o->ro->rfields);
    if (o->ro->rfields & IMDB_RF_ATTRS) imdb_buf_put_u32(b, o->ro->rattrs);
    if (o->ro->rfields & IMDB_RF_NAME) imdb_buf_put(b, o->ro->rname.commit, 32);
    if (o->ro->rfields & IMDB_RF_VERIFIER) {
        imdb_buf_put_u8(b, o->ro->rvnone ? 0 : 1);
        if (!o->ro->rvnone) imdb_buf_put(b, o->ro->rver.commit, 32);
    }
}

static void role_body_get(imdb_rd *r, imdb_op *o)
{
    o->ro->rid = imdb_rd_u32(r);
    o->ro->rfields = imdb_rd_u32(r);
    if (o->ro->rfields & IMDB_RF_ATTRS) o->ro->rattrs = imdb_rd_u32(r);
    if (o->ro->rfields & IMDB_RF_NAME) imdb_rd_copy(r, o->ro->rname.commit, 32);
    if (o->ro->rfields & IMDB_RF_VERIFIER) {
        uint8_t has = imdb_rd_u8(r);
        if (has > 1) r->err = IMDB_ERR_CORRUPT;
        o->ro->rvnone = has == 0;
        if (has == 1) imdb_rd_copy(r, o->ro->rver.commit, 32);
    }
}

int imdb_grant_cmp(const imdb_grant_rec *x, const imdb_grant_rec *y)
{
    if (x->kind != y->kind) return x->kind < y->kind ? -1 : 1;
    if (x->a != y->a) return x->a < y->a ? -1 : 1;
    if (x->okind != y->okind) return x->okind < y->okind ? -1 : 1;
    if (x->b != y->b) return x->b < y->b ? -1 : 1;
    return 0;
}

/* a record by its own rules: a privilege's grantee (0, PUBLIC, reserved), a table or a view (a view SELECT alone),
 * known bits; a membership of two roles; the reserved fields 0 */
static bool grant_rec_ok(const imdb_grant_rec *g)
{
    if (g->gopt || g->ncols || g->grantor || !g->a) return false;
    if (g->kind == IMDB_GRANT_PRIV)
        return (g->okind == IMDB_OBJ_TABLE || g->okind == IMDB_OBJ_VIEW) && g->privs && !(g->privs & ~(uint32_t)IMDB_PRIV_ALL) &&
               (g->okind != IMDB_OBJ_VIEW || g->privs == IMDB_PRIV_SELECT);
    if (g->kind == IMDB_GRANT_MEMBER) return !g->okind && !g->privs && g->b && g->a != g->b;
    return false;
}

bool imdb_grants_ok(const imdb_grant_rec *g, uint32_t n)
{
    if (!n || n > IMDB_MAX_GRANT_RECORDS) return false;
    for (uint32_t k = 0; k < n; k++)
        if (!grant_rec_ok(&g[k]) || (k && imdb_grant_cmp(&g[k - 1], &g[k]) >= 0)) return false;
    return true;
}

void imdb_grant_put(imdb_buf *b, const imdb_grant_rec *g)
{
    imdb_buf_put_u8(b, g->kind);
    imdb_buf_put_u32(b, g->a);
    if (g->kind == IMDB_GRANT_PRIV) {
        imdb_buf_put_u8(b, g->okind);
        imdb_buf_put_u32(b, g->b);
        imdb_buf_put_u32(b, g->privs);
        imdb_buf_put_u32(b, g->gopt);
        imdb_buf_put_u16(b, g->ncols);
    } else {
        imdb_buf_put_u32(b, g->b);
        imdb_buf_put_u32(b, g->privs); /* a membership's options */
    }
    imdb_buf_put_u32(b, g->grantor);
}

void imdb_grant_get(imdb_rd *r, imdb_grant_rec *g)
{
    memset(g, 0, sizeof *g);
    g->kind = imdb_rd_u8(r);
    g->a = imdb_rd_u32(r);
    if (g->kind == IMDB_GRANT_PRIV) {
        g->okind = imdb_rd_u8(r);
        g->b = imdb_rd_u32(r);
        g->privs = imdb_rd_u32(r);
        g->gopt = imdb_rd_u32(r);
        g->ncols = imdb_rd_u16(r);
    } else {
        g->b = imdb_rd_u32(r);
        g->privs = imdb_rd_u32(r);
    }
    g->grantor = imdb_rd_u32(r);
}

static void rpay_put(imdb_buf *b, const imdb_rpay *p)
{
    imdb_buf_put_u8(b, p->pkind);
    if (p->pkind != IMDB_PAYLOAD_ROW) return;
    imdb_buf_put(b, p->salt, 16);
    imdb_buf_put_u32(b, p->len);
    imdb_buf_put(b, p->bytes, p->len);
}

/* an entry, its bytes pointing into the record: present, its commitment and its shape checked here, for every
 * reader of a frame (a redacted one is checked by the ERASE that names it) */
static int rpay_get(imdb_rd *r, uint32_t role, uint8_t what, imdb_rpay *p, imdb_err *e)
{
    const char *w = what == IMDB_RPAY_NAME ? "name" : "verifier";
    p->pkind = imdb_rd_u8(r);
    if (r->err) return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: payload truncated");
    if (p->pkind == IMDB_PAYLOAD_REDACTED) return IMDB_OK;
    if (p->pkind != IMDB_PAYLOAD_ROW) return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: bad payload kind");
    imdb_rd_copy(r, p->salt, 16);
    p->len = imdb_rd_u32(r);
    if (r->err || p->len > (what == IMDB_RPAY_NAME ? IMDB_MAX_IDENT : IMDB_SCRAM_BYTES_MAX))
        return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: a role's %s: bad length", w);
    if (!(p->bytes = imdb_rd_bytes(r, p->len))) return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: a role's %s truncated", w);
    uint8_t cm[32];
    imdb_role_commit(role, what, p->salt, p->bytes, p->len, cm);
    if (memcmp(cm, p->commit, 32)) return imdb_fail(e, IMDB_ERR_VERIFY, "commit: a role's %s does not match its commitment", w);
    imdb_scram v;
    imdb_err e2 = {0};
    if (what == IMDB_RPAY_NAME ? !imdb_role_name_ok(p->bytes, p->len) : imdb_scram_decode(p->bytes, p->len, &v, &e2) != 0)
        return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: a role's %s is malformed", w);
    return IMDB_OK;
}

/* ---- encoding ------------------------------------------------------------ */

bool imdb_seqdef_ok(const imdb_seqdef *d)
{
    int64_t lo = d->width == 16 ? INT16_MIN : d->width == 32 ? INT32_MIN : INT64_MIN;
    int64_t hi = d->width == 16 ? INT16_MAX : d->width == 32 ? INT32_MAX : INT64_MAX;
    size_t nl = strnlen(d->name, IMDB_MAX_IDENT + 1);
    return d->id < IMDB_MAX_SEQUENCES && nl && nl <= IMDB_MAX_IDENT && imdb_ident_valid(d->name, nl) &&
           (d->width == 0 || d->width == 16 || d->width == 32) && d->inc != 0 && lo <= d->min && d->min < d->max &&
           d->max <= hi && d->min <= d->start && d->start <= d->max;
}

void imdb_seqdef_encode(const imdb_seqdef *d, imdb_buf *b)
{
    size_t nl = strnlen(d->name, IMDB_MAX_IDENT);
    imdb_buf_put_u32(b, d->id);
    imdb_buf_put_u8(b, (uint8_t)nl);
    imdb_buf_put(b, d->name, nl);
    imdb_buf_put_u8(b, d->width);
    imdb_buf_put_u64(b, (uint64_t)d->inc);
    imdb_buf_put_u64(b, (uint64_t)d->min);
    imdb_buf_put_u64(b, (uint64_t)d->max);
    imdb_buf_put_u64(b, (uint64_t)d->start);
}

int imdb_seqdef_decode(imdb_rd *r, imdb_seqdef *d, const char *what, imdb_err *e)
{
    memset(d, 0, sizeof *d);
    d->id = imdb_rd_u32(r);
    imdb_err e2 = {0};
    if (!r->err && imdb_rd_ident(r, d->name, &e2)) return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: bad sequence name", what);
    d->width = imdb_rd_u8(r);
    d->inc = (int64_t)imdb_rd_u64(r);
    d->min = (int64_t)imdb_rd_u64(r);
    d->max = (int64_t)imdb_rd_u64(r);
    d->start = (int64_t)imdb_rd_u64(r);
    if (!r->err && !imdb_seqdef_ok(d)) return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: bad sequence definition", what);
    return IMDB_OK;
}


/* ---- F3g: an ENUM type's definition (log.h imdb_enumdef) ---- */

bool imdb_enum_label_ok(const char *s, size_t n)
{
    size_t at = 0;
    return n <= IMDB_MAX_ENUM_LABEL && (!n || imdb_utf8_valid((const uint8_t *)s, n, &at));
}

int imdb_enumdef_find(const imdb_enumdef *d, const char *lab, size_t len)
{
    for (uint16_t k = 0; k < d->n; k++)
        if (d->off[k + 1] - d->off[k] == len && (!len || memcmp(d->text + d->off[k], lab, len) == 0)) return k;
    return -1;
}

/* the one checked builder: id, name, n labels within bounds, each a label and once */
int imdb_enumdef_make(uint32_t id, const char *name, const char *const *lab, const size_t *len, uint16_t n,
                      imdb_enumdef **out, imdb_err *e)
{
    *out = NULL;
    size_t nl = strnlen(name, IMDB_MAX_IDENT + 1), bytes = 0;
    if (!id || id > IMDB_MAX_ENUMS || !imdb_ident_valid(name, nl) || n > IMDB_MAX_ENUM_LABELS)
        return imdb_fail(e, IMDB_ERR_INVALID, "an ENUM type of 0 to %u labels, its name an identifier", IMDB_MAX_ENUM_LABELS);
    for (uint16_t k = 0; k < n; k++) {
        if (!imdb_enum_label_ok(lab[k], len[k]))
            return imdb_fail(e, IMDB_ERR_INVALID, "an ENUM label is 0 to %u bytes of UTF-8 without NUL", IMDB_MAX_ENUM_LABEL);
        bytes += len[k];
    }
    size_t sz = sizeof(imdb_enumdef) + (size_t)n * sizeof(uint64_t) + ((size_t)n + 1) * sizeof(uint32_t) + bytes + 1;
    imdb_enumdef *d = imdb_alloc(sz, e);
    if (!d) return e->code;
    d->id = id;
    memcpy(d->name, name, nl);
    d->at = (uint64_t *)(void *)(d + 1); /* zeroed: the install stamps each label's commit */
    d->off = (uint32_t *)(void *)(d->at + n);
    d->text = (char *)(d->off + n + 1);
    uint32_t at = 0;
    for (uint16_t k = 0; k < n; k++) {
        d->n = k; /* the labels so far: a duplicate of one of them is refused */
        if (imdb_enumdef_find(d, lab[k], len[k]) >= 0) {
            imdb_free(d);
            return imdb_fail(e, IMDB_ERR_INVALID, "an ENUM label given twice");
        }
        d->off[k] = at;
        if (len[k]) memcpy(d->text + at, lab[k], len[k]);
        at += (uint32_t)len[k];
        d->off[k + 1] = at;
    }
    d->off[n] = at;
    d->n = n;
    *out = d;
    return IMDB_OK;
}

int imdb_enumdef_append(const imdb_enumdef *d, const char *lab, size_t len, imdb_enumdef **out, imdb_err *e)
{
    *out = NULL;
    if (d->n >= IMDB_MAX_ENUM_LABELS) return imdb_fail(e, IMDB_ERR_LIMIT, "an ENUM type holds at most %u labels", IMDB_MAX_ENUM_LABELS);
    const char *l[IMDB_MAX_ENUM_LABELS];
    size_t n[IMDB_MAX_ENUM_LABELS];
    for (uint16_t k = 0; k < d->n; k++) l[k] = d->text + d->off[k], n[k] = d->off[k + 1] - d->off[k];
    l[d->n] = lab;
    n[d->n] = len;
    if (imdb_enumdef_make(d->id, d->name, l, n, (uint16_t)(d->n + 1), out, e)) return e->code;
    if (d->n) memcpy((*out)->at, d->at, d->n * sizeof *d->at); /* the new label's commit stamped by its install */
    return IMDB_OK;
}

void imdb_enumdef_encode(const imdb_enumdef *d, imdb_buf *b)
{
    size_t nl = strlen(d->name);
    imdb_buf_put_u32(b, d->id);
    imdb_buf_put_u8(b, (uint8_t)nl);
    imdb_buf_put(b, d->name, nl);
    imdb_buf_put_u16(b, d->n);
    for (uint16_t k = 0; k < d->n; k++) {
        imdb_buf_put_u8(b, (uint8_t)(d->off[k + 1] - d->off[k]));
        imdb_buf_put(b, d->text + d->off[k], d->off[k + 1] - d->off[k]);
    }
}

int imdb_enumdef_decode(imdb_rd *r, imdb_enumdef **out, const char *what, imdb_err *e)
{
    *out = NULL;
    uint32_t id = imdb_rd_u32(r);
    char name[IMDB_MAX_IDENT + 1];
    imdb_err e2 = {0};
    if (!r->err && imdb_rd_ident(r, name, &e2)) return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: bad ENUM type name", what);
    uint16_t n = imdb_rd_u16(r);
    if (r->err || n > IMDB_MAX_ENUM_LABELS) return imdb_fail(e, IMDB_ERR_CORRUPT, "%s: bad ENUM type", what);
    const char **lab = imdb_alloc_array(n ? n : 1, sizeof *lab, e);
    size_t *len = imdb_alloc_array(n ? n : 1, sizeof *len, e);
    int rc = !lab || !len ? e->code : IMDB_OK;
    for (uint16_t k = 0; !rc && k < n; k++) {
        len[k] = imdb_rd_u8(r);
        lab[k] = (const char *)imdb_rd_bytes(r, len[k]);
        if (r->err) rc = imdb_fail(e, IMDB_ERR_CORRUPT, "%s: truncated ENUM type", what);
    }
    if (!rc && imdb_enumdef_make(id, name, lab, len, n, out, &e2)) rc = imdb_fail(e, IMDB_ERR_CORRUPT, "%s: %s", what, e2.msg);
    imdb_free(lab);
    imdb_free(len);
    return rc;
}

int imdb_enumdef_copy(const imdb_enumdef *d, imdb_enumdef **out, imdb_err *e)
{
    size_t sz = sizeof(imdb_enumdef) + (size_t)d->n * sizeof(uint64_t) + ((size_t)d->n + 1) * sizeof(uint32_t) + d->off[d->n] + 1;
    imdb_enumdef *c = imdb_alloc(sz, e);
    *out = c;
    if (!c) return e->code;
    *c = *d;
    c->at = (uint64_t *)(void *)(c + 1);
    if (d->n) memcpy(c->at, d->at, d->n * sizeof *d->at);
    c->off = (uint32_t *)(void *)(c->at + d->n);
    c->text = (char *)(c->off + d->n + 1);
    memcpy(c->off, d->off, ((size_t)d->n + 1) * sizeof(uint32_t));
    if (d->off[d->n]) memcpy(c->text, d->text, d->off[d->n]);
    return IMDB_OK;
}

void imdb_enumdef_stamp(imdb_enumdef *d, uint16_t from, uint64_t seq)
{
    for (uint16_t k = from; k < d->n; k++) d->at[k] = seq;
}

uint16_t imdb_enumdef_count_at(const imdb_enumdef *d, uint64_t snap)
{
    uint16_t k = d->n;
    while (k && d->at[k - 1] > snap) k--; /* the commits never go down: the labels at snap are a prefix */
    return k;
}

bool imdb_enumdef_at_ok(const imdb_enumdef *d, uint64_t created_at)
{
    for (uint16_t k = 0; k < d->n; k++) /* the CREATE's labels at its commit, then one an ADD, each later than the last */
        if (d->at[k] < created_at || (d->at[k] == created_at ? k && d->at[k - 1] != created_at : k && d->at[k] <= d->at[k - 1]))
            return false;
    return true;
}

bool imdb_enumdef_same(const imdb_enumdef *a, const imdb_enumdef *b)
{
    return a->id == b->id && !strcmp(a->name, b->name) && a->n == b->n && !memcmp(a->at, b->at, a->n * sizeof *a->at) &&
           !memcmp(a->off, b->off, ((size_t)a->n + 1) * sizeof(uint32_t)) && !memcmp(a->text, b->text, a->off[a->n]);
}

void imdb_enumdef_free(imdb_enumdef *d) { imdb_free(d); }

/* F2a-2 (log.h): DROP_SEQUENCE alone; the SEQ_ADVANCEs last, by sequence, one each; SEQ_SETs only beside SEQ_SETs
 * and SEQ_ADVANCEs, before them, by sequence, one each */
static bool seq_ops_placed(const imdb_op *ops, uint32_t n)
{
    uint32_t first_adv = n, nset = 0, nother = 0;
    for (uint32_t i = 0; i < n; i++) {
        uint8_t c = ops[i].code;
        if (c == IMDB_OP_DROP_SEQUENCE && n != 1) return false;
        if (c == IMDB_OP_SEQ_ADVANCE) {
            if (first_adv == n) first_adv = i;
            else if (ops[i - 1].seq >= ops[i].seq) return false;
            continue;
        }
        if (first_adv != n) return false; /* nothing after the first SEQ_ADVANCE but SEQ_ADVANCEs */
        if (c == IMDB_OP_SEQ_SET) {
            if (i && ops[i - 1].code == IMDB_OP_SEQ_SET && ops[i - 1].seq >= ops[i].seq) return false;
            nset++;
        } else {
            nother++;
        }
    }
    return !nset || !nother;
}

/* f2keys, the coordinator's Q2 decision (2026-11-30 15:5x): a keyed CREATE_TABLE in a version-4 commit is followed by its
 * TABLE_KEY_NAME (op 40) last after its group (SET_RETENTION, then any COLUMN_DEFAULTS, TABLE_CHECKS, TABLE_FKS), its
 * default name too: one encoding, so a manifest 22's key-name byte, non-zero, tells a table created after the FORMAT_STEP
 * (its key's name fixed, PostgreSQL's) from one created before it (zero: format 1's rule). Any other CREATE_TABLE: true */
bool imdb_create_key_named(const imdb_commit_rec *c, uint32_t i)
{
    const imdb_op *o = &c->ops[i];
    if (c->lver != IMDB_LOG_VERSION_F2 || !o->schema || !o->schema->npk) return true;
    uint32_t j = i + 1;
    if (j < c->nops && c->ops[j].code == IMDB_OP_SET_RETENTION && c->ops[j].table == o->table) j++;
    while (j < c->nops && c->ops[j].table == o->table &&
           (c->ops[j].code == IMDB_OP_COLUMN_DEFAULTS || c->ops[j].code == IMDB_OP_TABLE_CHECKS || c->ops[j].code == IMDB_OP_TABLE_FKS))
        j++;
    return j < c->nops && c->ops[j].code == IMDB_OP_TABLE_KEY_NAME && c->ops[j].table == o->table;
}

void imdb_commit_encode_header(const imdb_commit_rec *c, imdb_buf *b)
{
    imdb_buf_put_u8(b, c->lver == IMDB_LOG_VERSION_F2 ? IMDB_LOG_VERSION_F2 : IMDB_LOG_VERSION); /* format 2: 4 from its step */
    imdb_buf_put_u8(b, c->alg); /* the database's (META); 0, never decodable, if a caller forgot it */
    imdb_buf_put_u64(b, c->seq);
    imdb_buf_put_u64(b, c->time_us);
    imdb_buf_put(b, c->prev, 32);
    imdb_buf_put_u32(b, c->nops);
    for (uint32_t i = 0; i < c->nops; i++) {
        const imdb_op *o = &c->ops[i];
        imdb_buf_put_u8(b, o->code);
        switch (o->code) {
        case IMDB_OP_CREATE_TABLE:
            if (i + 1 == c->nops || c->ops[i + 1].code != IMDB_OP_SET_RETENTION || c->ops[i + 1].table != o->table ||
                !imdb_create_key_named(c, i)) { /* f2keys (Q2) */
                b->err = IMDB_ERR_INVALID; /* the decoder refuses it (log.h): never signed */
                break;
            }
            imdb_buf_put_u32(b, o->table);
            imdb_schema_encode(o->schema, b);
            break;
        case IMDB_OP_INSERT:
        case IMDB_OP_DELETE:
            imdb_buf_put_u32(b, o->table);
            imdb_buf_put_u64(b, o->vid);
            imdb_buf_put(b, o->commit, 32);
            break;
        case IMDB_OP_UPDATE:
            imdb_buf_put_u32(b, o->table);
            imdb_buf_put_u64(b, o->vid);
            imdb_buf_put(b, o->commit, 32);
            imdb_buf_put_u64(b, o->new_vid);
            imdb_buf_put(b, o->new_commit, 32);
            break;
        case IMDB_OP_CHECKPOINT:
            imdb_buf_put(b, o->manifest, 32);
            break;
        case IMDB_OP_COMPACT:
            imdb_buf_put_u32(b, o->table);
            imdb_buf_put_u64(b, o->purge_before);
            imdb_buf_put(b, o->manifest, 32);
            break;
        case IMDB_OP_RETIRE: /* alone; the commit after the boundary comes before it (log.h) */
            if (c->nops != 1 || !o->purge_before || c->seq < 2 || o->purge_before > c->seq - 2) {
                b->err = IMDB_ERR_INVALID;
                break;
            }
            imdb_buf_put_u64(b, o->purge_before);
            imdb_buf_put(b, o->manifest, 32);
            break;
        case IMDB_OP_ERASE:
            if (o->n_erase ? o->n_rerase != 0 : !o->n_rerase || o->n_rewrites) { /* L stage 2: rows, or role entries alone */
                b->err = IMDB_ERR_INVALID;
                break;
            }
            imdb_buf_put_u32(b, o->n_erase);
            for (uint32_t k = 0; k < o->n_erase; k++) {
                imdb_buf_put_u32(b, o->erase[k].table);
                imdb_buf_put_u64(b, o->erase[k].vid);
                imdb_buf_put(b, o->erase[k].commit, 32);
            }
            imdb_buf_put_u32(b, o->n_rewrites);
            for (uint32_t k = 0; k < o->n_rewrites; k++) {
                imdb_buf_put_u32(b, o->rewrites[k].table);
                imdb_buf_put(b, o->rewrites[k].old_hash, 32);
                imdb_buf_put(b, o->rewrites[k].new_hash, 32);
            }
            imdb_buf_put_u32(b, o->n_rerase); /* L stage 2: the role entries, before the manifest */
            for (uint32_t k = 0; k < o->n_rerase; k++) {
                imdb_buf_put_u32(b, o->rerase[k].role);
                imdb_buf_put_u64(b, o->rerase[k].seq);
                imdb_buf_put_u8(b, o->rerase[k].what);
                imdb_buf_put(b, o->rerase[k].commit, 32);
            }
            imdb_buf_put(b, o->manifest, 32);
            break;
        case IMDB_OP_CREATE_INDEX:
        case IMDB_OP_DROP_INDEX: {
            size_t nl = o->iname ? strlen(o->iname) : 0;
            if (c->nops != 1 || !nl || nl > IMDB_MAX_IDENT) {
                b->err = IMDB_ERR_INVALID;
                break;
            }
            imdb_buf_put_u32(b, o->table);
            if (o->code == IMDB_OP_CREATE_INDEX) {
                if (!index_cols_ok(o->iflags, c->lver == IMDB_LOG_VERSION_F2 ? 2 : 1, o->incols, o->icols)) {
                    b->err = IMDB_ERR_INVALID;
                    break;
                }
                imdb_buf_put_u8(b, o->iflags);
                imdb_buf_put_u8(b, o->incols);
                for (uint8_t k = 0; k < o->incols; k++) imdb_buf_put_u16(b, o->icols[k]);
            }
            imdb_buf_put_u8(b, (uint8_t)nl);
            imdb_buf_put(b, o->iname, nl);
            break;
        }
        case IMDB_OP_WRITER_KEY:
            imdb_buf_put_u32(b, o->epoch);
            imdb_buf_put(b, o->new_pk, IMDB_PUBKEY_LEN);
            imdb_buf_put_u8(b, o->how);
            break;
        case IMDB_OP_COLUMN_DEFAULTS: /* F2a: right after its CREATE_TABLE and SET_RETENTION, each a valid default */
            if (i < 2 || c->ops[i - 2].code != IMDB_OP_CREATE_TABLE || c->ops[i - 2].table != o->table ||
                c->ops[i - 1].code != IMDB_OP_SET_RETENTION || !imdb_coldefs_ok(c->ops[i - 2].schema, o->defs, o->ndefs)) {
                b->err = IMDB_ERR_INVALID;
                break;
            }
            imdb_buf_put_u32(b, o->table);
            imdb_coldefs_put(b, c->ops[i - 2].schema, o->defs, o->ndefs);
            break;
        case IMDB_OP_TABLE_CHECKS: { /* F2b-1: right after its CREATE_TABLE, SET_RETENTION and any COLUMN_DEFAULTS */
            uint32_t at = i >= 1 && c->ops[i - 1].code == IMDB_OP_COLUMN_DEFAULTS ? i - 1 : i;
            if (at < 2 || c->ops[at - 2].code != IMDB_OP_CREATE_TABLE || c->ops[at - 2].table != o->table ||
                c->ops[at - 1].code != IMDB_OP_SET_RETENTION || (at != i && c->ops[i - 1].table != o->table) || !o->nchk) {
                b->err = IMDB_ERR_INVALID;
                break;
            }
            imdb_buf_put_u32(b, o->table);
            imdb_checks_put(b, o->chk, o->nchk);
            break;
        }
        case IMDB_OP_TABLE_KEY_NAME: { /* format 2: last after its CREATE_TABLE's ops, a version-4 commit's, a name */
            uint32_t at = i;
            if (at >= 1 && c->ops[at - 1].code == IMDB_OP_TABLE_FKS && c->ops[at - 1].table == o->table) at--;
            if (at >= 1 && c->ops[at - 1].code == IMDB_OP_TABLE_CHECKS && c->ops[at - 1].table == o->table) at--;
            if (at >= 1 && c->ops[at - 1].code == IMDB_OP_COLUMN_DEFAULTS && c->ops[at - 1].table == o->table) at--;
            size_t nl = o->aname ? strnlen(o->aname, IMDB_MAX_IDENT + 1) : 0;
            if (at < 2 || c->ops[at - 2].code != IMDB_OP_CREATE_TABLE || c->ops[at - 2].table != o->table ||
                c->ops[at - 1].code != IMDB_OP_SET_RETENTION || c->lver != IMDB_LOG_VERSION_F2 || !nl || nl > IMDB_MAX_IDENT ||
                !imdb_ident_valid(o->aname, nl)) {
                b->err = IMDB_ERR_INVALID;
                break;
            }
            imdb_buf_put_u32(b, o->table);
            imdb_buf_put_u8(b, (uint8_t)nl);
            imdb_buf_put(b, o->aname, nl);
            break;
        }
        case IMDB_OP_TABLE_FKS: { /* F2b-2: right after its CREATE_TABLE, SET_RETENTION and any COLUMN_DEFAULTS and TABLE_CHECKS */
            uint32_t at = i;
            if (at >= 1 && c->ops[at - 1].code == IMDB_OP_TABLE_CHECKS && c->ops[at - 1].table == o->table) at--;
            if (at >= 1 && c->ops[at - 1].code == IMDB_OP_COLUMN_DEFAULTS && c->ops[at - 1].table == o->table) at--;
            if (at < 2 || c->ops[at - 2].code != IMDB_OP_CREATE_TABLE || c->ops[at - 2].table != o->table ||
                c->ops[at - 1].code != IMDB_OP_SET_RETENTION || !o->nfk) {
                b->err = IMDB_ERR_INVALID;
                break;
            }
            imdb_buf_put_u32(b, o->table);
            imdb_fks_put(b, o->fk, o->nfk);
            break;
        }
        case IMDB_OP_SET_RETENTION:
            if (!imdb_retention_ok(o->retention_us)) {
                b->err = IMDB_ERR_INVALID;
                break;
            }
            imdb_buf_put_u32(b, o->table);
            imdb_buf_put_u64(b, o->retention_us);
            break;
        case IMDB_OP_FORMAT_STEP: /* format 2: alone, to format 2 alone (docs/format-2-step.md) */
            if (c->nops != 1 || o->format != 2) {
                b->err = IMDB_ERR_INVALID;
                break;
            }
            imdb_buf_put_u32(b, o->format);
            break;
        case IMDB_OP_DROP_TABLE: /* the commit's last op, after at most its table's SET_RETENTION (log.h) */
            if (i + 1 != c->nops || i > 1 ||
                (i == 1 && (c->ops[0].code != IMDB_OP_SET_RETENTION || c->ops[0].table != o->table))) {
                b->err = IMDB_ERR_INVALID;
                break;
            }
            imdb_buf_put_u32(b, o->table);
            break;
        case IMDB_OP_CREATE_VIEW: { /* alone (log.h), its definition valid: never signed otherwise */
            imdb_err e2 = {0};
            if (c->nops != 1 || !o->vdef || imdb_viewdef_check(o->vdef, &e2)) {
                b->err = IMDB_ERR_INVALID;
                break;
            }
            imdb_viewdef_encode(o->vdef, b);
            break;
        }
        case IMDB_OP_CREATE_ROLE: /* L: alone, its body by its rules (the engine made it) */
        case IMDB_OP_ALTER_ROLE:
            if (c->nops != 1 || !o->ro || !role_body_ok(o)) {
                b->err = IMDB_ERR_INVALID;
                break;
            }
            role_body_put(b, o);
            break;
        case IMDB_OP_DROP_ROLE:
            if (c->nops != 1 || !o->ro || !o->ro->rid || o->ro->rid == UINT32_MAX) {
                b->err = IMDB_ERR_INVALID;
                break;
            }
            imdb_buf_put_u32(b, o->ro->rid);
            break;
        case IMDB_OP_GRANT: /* L: alone, its records canonical (imdb_grants_ok) */
        case IMDB_OP_REVOKE:
            if (c->nops != 1 || !o->ro || !imdb_grants_ok(o->ro->grants, o->ro->ngrants)) {
                b->err = IMDB_ERR_INVALID;
                break;
            }
            imdb_buf_put_u32(b, o->ro->ngrants);
            for (uint32_t k = 0; k < o->ro->ngrants; k++) imdb_grant_put(b, &o->ro->grants[k]);
            break;
        case IMDB_OP_CREATE_ENUM: /* F3g: alone, its definition checked (imdb_enumdef_make made it) */
            if (c->nops != 1 || !o->edef) {
                b->err = IMDB_ERR_INVALID;
                break;
            }
            imdb_enumdef_encode(o->edef, b);
            break;
        case IMDB_OP_DROP_ENUM:
        case IMDB_OP_ENUM_ADD:
            if (c->nops != 1 || !o->eid || o->eid > IMDB_MAX_ENUMS ||
                (o->code == IMDB_OP_ENUM_ADD && (!o->aname || !imdb_enum_label_ok(o->aname, strlen(o->aname))))) {
                b->err = IMDB_ERR_INVALID;
                break;
            }
            imdb_buf_put_u32(b, o->eid);
            if (o->code == IMDB_OP_ENUM_ADD) {
                size_t ln = strlen(o->aname);
                imdb_buf_put_u8(b, (uint8_t)ln);
                imdb_buf_put(b, o->aname, ln);
            }
            break;
        case IMDB_OP_CREATE_SEQUENCE: /* F2a-2 */
            if (!o->sdef || !imdb_seqdef_ok(o->sdef)) {
                b->err = IMDB_ERR_INVALID;
                break;
            }
            imdb_seqdef_encode(o->sdef, b);
            break;
        case IMDB_OP_DROP_SEQUENCE:
        case IMDB_OP_SEQ_ADVANCE:
        case IMDB_OP_SEQ_SET:
            if (o->seq >= IMDB_MAX_SEQUENCES || o->scalled > 1) {
                b->err = IMDB_ERR_INVALID;
                break;
            }
            imdb_buf_put_u32(b, o->seq);
            if (o->code != IMDB_OP_DROP_SEQUENCE) imdb_buf_put_u64(b, (uint64_t)o->sval);
            if (o->code == IMDB_OP_SEQ_SET) imdb_buf_put_u8(b, o->scalled);
            break;
        case IMDB_OP_DROP_VIEW:
            if (c->nops != 1 || o->view >= IMDB_MAX_VIEWS) {
                b->err = IMDB_ERR_INVALID;
                break;
            }
            imdb_buf_put_u32(b, o->view);
            break;
        case IMDB_OP_ALTER_TABLE: /* alone (log.h), its payload valid: never signed otherwise */
            if (c->nops != 1) {
                b->err = IMDB_ERR_INVALID;
                break;
            }
            imdb_buf_put_u32(b, o->table);
            (void)imdb_alter_put(b, o); /* the buffer's error when the op is not valid */
            break;
        case IMDB_OP_EXPIRE: /* only EXPIREs in its commit, by table, each before its commit (log.h) */
            if (!o->purge_before || o->purge_before >= c->seq ||
                (i && (c->ops[i - 1].code != IMDB_OP_EXPIRE || c->ops[i - 1].table >= o->table)) ||
                (i + 1 < c->nops && c->ops[i + 1].code != IMDB_OP_EXPIRE)) {
                b->err = IMDB_ERR_INVALID;
                break;
            }
            imdb_buf_put_u32(b, o->table);
            imdb_buf_put_u64(b, o->purge_before);
            break;
        default:
            b->err = IMDB_ERR_INVALID;
            break;
        }
    }
    if (!seq_ops_placed(c->ops, c->nops)) b->err = IMDB_ERR_INVALID; /* F2a-2: the decoder refuses it (log.h) */
    imdb_buf_put(b, c->digest, 32);
}

void imdb_commit_hash(const uint8_t *header, size_t len, uint8_t out[32])
{
    imdb_sha256_ctx c;
    imdb_sha256_init(&c);
    imdb_sha256_update(&c, kChainTag, 8);
    imdb_sha256_update(&c, header, len);
    imdb_sha256_final(&c, out);
}

void imdb_commit_sigmsg(uint64_t seq, uint32_t hlen, const uint8_t hash[32], uint8_t out[IMDB_SIGMSG_LEN])
{
    memcpy(out, kSigTag, 8);
    imdb_le64(out + 8, seq);
    imdb_le32(out + 16, hlen);
    memcpy(out + 20, hash, 32);
}

bool imdb_frame_authentic(const uint8_t *frame, size_t len, const uint8_t pk[IMDB_PUBKEY_LEN], uint64_t *seq)
{
    *seq = 0;
    if (len < IMDB_FRAME_HDR + IMDB_BODY_DESC) return false;
    const uint8_t *d = frame + IMDB_FRAME_HDR; /* kind | u32 header_len | u64 seq | commit_hash | sig */
    size_t blen = len - IMDB_FRAME_HDR;
    uint32_t hlen = imdb_get_le32(d + 1);
    *seq = imdb_get_le64(d + 5);
    if (d[0] != IMDB_BODY_KIND || hlen < IMDB_HEADER_MIN || hlen > IMDB_MAX_HEADER || hlen > blen - IMDB_BODY_DESC)
        return false;
    uint8_t h[32];
    imdb_commit_hash(d + IMDB_BODY_DESC, hlen, h);
    return memcmp(h, d + 13, 32) == 0 && imdb_commit_sig_valid(pk, *seq, hlen, h, d + 45);
}

bool imdb_commit_sig_valid(const uint8_t writer_pk[IMDB_PUBKEY_LEN], uint64_t seq, uint32_t hlen,
                           const uint8_t hash[32], const uint8_t sig[IMDB_SIG_LEN])
{
    uint8_t m[IMDB_SIGMSG_LEN];
    imdb_commit_sigmsg(seq, hlen, hash, m);
    return imdb_sig_verify(writer_pk, m, sizeof m, sig);
}

void imdb_promote_msg(const uint8_t db_id[16], uint32_t epoch, uint64_t seq, const uint8_t prev[32],
                      const uint8_t new_pk[IMDB_PUBKEY_LEN], uint8_t out[IMDB_PROMOTE_MSG_LEN])
{
    memcpy(out, "IMDBPRO1", 8);
    memcpy(out + 8, db_id, 16);
    imdb_le32(out + 24, epoch);
    imdb_le64(out + 28, seq);
    memcpy(out + 36, prev, 32);
    memcpy(out + 68, new_pk, IMDB_PUBKEY_LEN);
}

const imdb_op *imdb_commit_writer_op(const imdb_commit_rec *c)
{
    return c->nops == 1 && c->ops[0].code == IMDB_OP_WRITER_KEY ? &c->ops[0] : NULL;
}

const uint8_t *imdb_commit_signer(const imdb_commit_rec *c, const uint8_t current[IMDB_PUBKEY_LEN])
{
    return c->promote ? c->ops[0].new_pk : current;
}

static bool root_cert_valid(const imdb_commit_rec *c, const uint8_t db_id[16], const uint8_t *root)
{
    if (!root) return false;
    uint8_t m[IMDB_PROMOTE_MSG_LEN];
    imdb_promote_msg(db_id, c->ops[0].epoch, c->seq, c->prev, c->ops[0].new_pk, m);
    return imdb_sig_verify(root, m, sizeof m, c->root_sig);
}

bool imdb_commit_authentic(const imdb_commit_rec *c, const uint8_t current[IMDB_PUBKEY_LEN], const uint8_t db_id[16],
                           const uint8_t *root)
{
    if (c->promote && !root_cert_valid(c, db_id, root)) return false;
    return imdb_commit_sig_valid(imdb_commit_signer(c, current), c->seq, c->hlen, c->hash, c->sig);
}

void imdb_commit_sigs_check(uint8_t current[IMDB_PUBKEY_LEN], const uint8_t db_id[16], const uint8_t *root,
                            imdb_commit_rec *const recs[], size_t n)
{
    enum { G = 64 };
    uint8_t msg[G][IMDB_SIGMSG_LEN];
    const uint8_t *mp[G], *sp[G];
    size_t lens[G];
    bool ok[G];
    for (size_t at = 0; at < n;) {
        /* a run of commits under one key: up to a WRITER_KEY commit (which itself is signed by the
         * key before it, a promotion excepted: that one is checked alone, with its certificate) */
        if (recs[at]->promote) {
            imdb_commit_rec *c = recs[at++];
            c->sig_ok = imdb_commit_authentic(c, current, db_id, root);
            memcpy(current, c->ops[0].new_pk, IMDB_PUBKEY_LEN);
            continue;
        }
        size_t k = 0;
        while (k < G && at + k < n && !recs[at + k]->promote) {
            const imdb_commit_rec *c = recs[at + k];
            imdb_commit_sigmsg(c->seq, c->hlen, c->hash, msg[k]);
            mp[k] = msg[k];
            sp[k] = c->sig;
            lens[k] = IMDB_SIGMSG_LEN;
            k++;
            if (imdb_commit_writer_op(c)) break; /* the next commit is signed by its new key */
        }
        imdb_sig_verify_batch(current, k, mp, lens, sp, ok);
        for (size_t i = 0; i < k; i++) recs[at + i]->sig_ok = ok[i];
        const imdb_op *w = imdb_commit_writer_op(recs[at + k - 1]);
        if (w) memcpy(current, w->new_pk, IMDB_PUBKEY_LEN);
        at += k;
    }
}

void imdb_commit_encode_payload(const imdb_commit_rec *c, imdb_buf *b)
{
    for (uint32_t i = 0; i < c->nops; i++) {
        const imdb_op *o = &c->ops[i];
        if (o->code == IMDB_OP_CREATE_ROLE || o->code == IMDB_OP_ALTER_ROLE) { /* L: its name, then its verifier */
            if (o->ro->rfields & IMDB_RF_NAME) rpay_put(b, &o->ro->rname);
            if ((o->ro->rfields & IMDB_RF_VERIFIER) && !o->ro->rvnone) rpay_put(b, &o->ro->rver);
            continue;
        }
        if (!imdb_op_is_row(o->code)) continue;
        imdb_buf_put_u8(b, o->pkind);
        if (o->pkind == IMDB_PAYLOAD_ROW) {
            imdb_buf_put(b, o->salt, 16);
            imdb_buf_put_u32(b, o->row_len);
            imdb_buf_put(b, o->row, o->row_len);
        }
    }
}

void imdb_frame_build(const uint8_t *header, size_t hlen, uint64_t seq, const uint8_t hash[32],
                      const uint8_t sig[IMDB_SIG_LEN], const uint8_t *payload, size_t plen, imdb_buf *out)
{
    imdb_frame_build_ext(header, hlen, seq, hash, sig, NULL, payload, plen, out);
}

void imdb_frame_build_ext(const uint8_t *header, size_t hlen, uint64_t seq, const uint8_t hash[32],
                          const uint8_t sig[IMDB_SIG_LEN], const uint8_t ext[IMDB_BODY_EXT], const uint8_t *payload,
                          size_t plen, imdb_buf *out)
{
    size_t desc = IMDB_BODY_DESC + (ext ? IMDB_BODY_EXT : 0);
    if (hlen > IMDB_MAX_HEADER || plen > IMDB_MAX_FRAME || desc + hlen + 4 + plen > IMDB_MAX_FRAME) {
        out->err = IMDB_ERR_LIMIT;
        return;
    }
    size_t body = desc + hlen + 4 + plen;
    size_t start = out->len;
    imdb_buf_put_zeros(out, IMDB_FRAME_HDR);
    imdb_buf_put_u8(out, ext ? IMDB_BODY_KIND_PROMOTE : IMDB_BODY_KIND);
    imdb_buf_put_u32(out, (uint32_t)hlen);
    imdb_buf_put_u64(out, seq);
    imdb_buf_put(out, hash, 32);
    imdb_buf_put(out, sig, IMDB_SIG_LEN);
    if (ext) imdb_buf_put(out, ext, IMDB_BODY_EXT);
    imdb_buf_put(out, header, hlen);
    imdb_buf_put_u32(out, (uint32_t)plen);
    imdb_buf_put(out, payload, plen);
    if (out->err) return;
    uint8_t *f = out->p + start;
    const imdb_kernels *k = imdb_kern();
    imdb_le32(f, IMDB_FRAME_MAGIC);
    imdb_le32(f + 4, (uint32_t)body);
    imdb_le32(f + 8, k->crc32c(0, f + IMDB_FRAME_HDR, body));
    imdb_le32(f + 12, k->crc32c(0, f, 12));
}

/* ---- decoding ------------------------------------------------------------ */

#define OP_MIN_BYTES 13u /* smallest encoded op among many (SET_RETENTION; a DROP_INDEX's 7 and a DROP_VIEW's 5 come
                          * alone); bounds n_ops by input size */

static int cmp_erase(const imdb_erase_ent *a, const imdb_erase_ent *b)
{
    if (a->table != b->table) return a->table < b->table ? -1 : 1;
    if (a->vid != b->vid) return a->vid < b->vid ? -1 : 1;
    return 0;
}

int imdb_rerase_cmp(const imdb_rerase *a, const imdb_rerase *b)
{
    if (a->role != b->role) return a->role < b->role ? -1 : 1;
    if (a->seq != b->seq) return a->seq < b->seq ? -1 : 1;
    return a->what < b->what ? -1 : a->what > b->what;
}

static int cmp_rewrite(const imdb_rewrite *a, const imdb_rewrite *b)
{
    if (a->table != b->table) return a->table < b->table ? -1 : 1;
    return memcmp(a->old_hash, b->old_hash, 32);
}

int imdb_commit_decode_header(const uint8_t *h, size_t hlen, imdb_commit_rec *c, imdb_err *e)
{
    memset(c, 0, sizeof *c);
    imdb_rd r;
    imdb_rd_init(&r, h, hlen);
    uint8_t ver = imdb_rd_u8(&r), alg = imdb_rd_u8(&r);
    if (ver == 2)
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "commit: log version 2, from before the format design's version 3 "
                         "(2026-11-07), which this version does not read");
    if (ver > IMDB_LOG_VERSION_F2) /* a later imagedb's, by name (the replay first asks the frame's signature) */
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "commit: log version %u, written by a later imagedb, which format 2 "
                         "(log versions 3 and 4) does not read", ver);
    if (ver != IMDB_LOG_VERSION && ver != IMDB_LOG_VERSION_F2) return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: unsupported log version %u", ver);
    c->lver = ver; /* format 2: 4 from the step on (replay, VERIFY and the auditor hold it monotone) */
    /* digest_alg 2 alone (format 1); which one a database's commits must name is its META's, which the
     * engine (imdb_apply_commit, VERIFY, the snapshot open) and the auditor compare */
    if (alg == 1)
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "commit: digest algorithm 1: written by an imagedb before format 1 "
                         "(2026-11-15), which keeps digest_alg 2 alone; this version does not read it");
    if (alg != IMDB_DIGEST_ALG_LTHASH16_TREE)
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "commit: digest algorithm %u is not one this version knows", alg);
    c->alg = alg;
    c->seq = imdb_rd_u64(&r);
    c->time_us = imdb_rd_u64(&r);
    imdb_rd_copy(&r, c->prev, 32);
    uint32_t nops = imdb_rd_u32(&r);
    if (r.err) return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: truncated header");
    if (nops > IMDB_MAX_OPS_PER_COMMIT || nops > imdb_rd_left(&r) / OP_MIN_BYTES)
        return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: op count %u out of range", nops);
    c->ops = imdb_alloc_array(nops ? nops : 1, sizeof *c->ops, e);
    if (!c->ops) return e->code;
    c->nops = nops;
    for (uint32_t i = 0; i < nops; i++) {
        imdb_op *o = &c->ops[i];
        o->code = imdb_rd_u8(&r);
        switch (o->code) {
        case IMDB_OP_CREATE_TABLE:
            o->table = imdb_rd_u32(&r);
            o->schema = imdb_alloc(sizeof *o->schema, e);
            if (!o->schema) return e->code;
            if (imdb_schema_decode(&r, o->schema, c->lver == IMDB_LOG_VERSION_F2 ? 2 : 1, e)) return e->code; /* format 2: by its commit */
            if (o->schema->id != o->table) return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: schema id mismatch");
            break;
        case IMDB_OP_INSERT:
        case IMDB_OP_DELETE:
            o->table = imdb_rd_u32(&r);
            o->vid = imdb_rd_u64(&r);
            imdb_rd_copy(&r, o->commit, 32);
            break;
        case IMDB_OP_UPDATE:
            o->table = imdb_rd_u32(&r);
            o->vid = imdb_rd_u64(&r);
            imdb_rd_copy(&r, o->commit, 32);
            o->new_vid = imdb_rd_u64(&r);
            imdb_rd_copy(&r, o->new_commit, 32);
            break;
        case IMDB_OP_CHECKPOINT:
            imdb_rd_copy(&r, o->manifest, 32);
            break;
        case IMDB_OP_COMPACT:
            o->table = imdb_rd_u32(&r);
            o->purge_before = imdb_rd_u64(&r);
            imdb_rd_copy(&r, o->manifest, 32);
            break;
        case IMDB_OP_RETIRE:
            o->purge_before = imdb_rd_u64(&r);
            imdb_rd_copy(&r, o->manifest, 32);
            if (!r.err && (nops != 1 || !o->purge_before || c->seq < 2 || o->purge_before > c->seq - 2))
                return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: RETIRE must be the only op, the commit after its boundary before it");
            break;
        case IMDB_OP_ERASE: {
            uint32_t n = imdb_rd_u32(&r);
            if (r.err || n > IMDB_MAX_ERASE_ENTRIES || n > imdb_rd_left(&r) / 44) /* L stage 2: none with role entries */
                return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: erase count out of range");
            o->erase = imdb_alloc_array(n ? n : 1, sizeof *o->erase, e);
            if (!o->erase) return e->code;
            o->n_erase = n;
            for (uint32_t k = 0; k < n; k++) {
                o->erase[k].table = imdb_rd_u32(&r);
                o->erase[k].vid = imdb_rd_u64(&r);
                imdb_rd_copy(&r, o->erase[k].commit, 32);
                if (k && cmp_erase(&o->erase[k - 1], &o->erase[k]) >= 0)
                    return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: erase entries not strictly sorted");
            }
            uint32_t m = imdb_rd_u32(&r);
            if (r.err || m > IMDB_MAX_SEGMENTS * 4u || m > imdb_rd_left(&r) / 68)
                return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: rewrite count out of range");
            o->rewrites = imdb_alloc_array(m ? m : 1, sizeof *o->rewrites, e);
            if (!o->rewrites) return e->code;
            o->n_rewrites = m;
            for (uint32_t k = 0; k < m; k++) {
                o->rewrites[k].table = imdb_rd_u32(&r);
                imdb_rd_copy(&r, o->rewrites[k].old_hash, 32);
                imdb_rd_copy(&r, o->rewrites[k].new_hash, 32);
                if (k && cmp_rewrite(&o->rewrites[k - 1], &o->rewrites[k]) >= 0)
                    return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: rewrites not strictly sorted");
            }
            uint32_t k = imdb_rd_u32(&r); /* L stage 2: the role entries */
            if (r.err || k > IMDB_MAX_ROLE_ERASE || k > imdb_rd_left(&r) / IMDB_RERASE_BYTES || (!n && (!k || m)) || (n && k))
                return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: an ERASE names no version and no role entry, both (no writer "
                                 "signs one), or its counts are out of range");
            o->rerase = imdb_alloc_array(k ? k : 1, sizeof *o->rerase, e);
            if (!o->rerase) return e->code;
            o->n_rerase = k;
            for (uint32_t q = 0; q < k; q++) {
                imdb_rerase *x = &o->rerase[q];
                x->role = imdb_rd_u32(&r);
                x->seq = imdb_rd_u64(&r);
                x->what = imdb_rd_u8(&r);
                imdb_rd_copy(&r, x->commit, 32);
                if (r.err || !x->role || !x->seq || x->seq >= c->seq ||
                    (x->what != IMDB_RPAY_NAME && x->what != IMDB_RPAY_VERIFIER) ||
                    (q && imdb_rerase_cmp(&o->rerase[q - 1], x) >= 0))
                    return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: an ERASE's role entries out of range or not strictly sorted");
            }
            imdb_rd_copy(&r, o->manifest, 32);
            break;
        }
        case IMDB_OP_CREATE_INDEX:
        case IMDB_OP_DROP_INDEX: {
            o->table = imdb_rd_u32(&r);
            if (o->code == IMDB_OP_CREATE_INDEX) {
                o->iflags = imdb_rd_u8(&r);
                o->incols = imdb_rd_u8(&r);
                for (uint8_t k = 0; k < o->incols && k < IMDB_MAX_INDEX_COLS; k++) o->icols[k] = imdb_rd_u16(&r);
                if (!r.err && !index_cols_ok(o->iflags, c->lver == IMDB_LOG_VERSION_F2 ? 2 : 1, o->incols, o->icols))
                    return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: bad index definition");
            }
            o->iname = imdb_alloc(IMDB_MAX_IDENT + 1, e);
            if (!o->iname) return e->code;
            imdb_err e2 = {0};
            if (!r.err && imdb_rd_ident(&r, o->iname, &e2)) return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: bad index name");
            if (!r.err && nops != 1) return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: an index op must be the only op");
            break;
        }
        case IMDB_OP_WRITER_KEY:
            o->epoch = imdb_rd_u32(&r);
            imdb_rd_copy(&r, o->new_pk, IMDB_PUBKEY_LEN);
            o->how = imdb_rd_u8(&r);
            if (!r.err && (nops != 1 || o->epoch == 0 || (o->how != IMDB_WRITER_ROTATE && o->how != IMDB_WRITER_PROMOTE)))
                return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: WRITER_KEY must be the only op, with epoch >= 1 and how 1 or 2");
            break;
        case IMDB_OP_COLUMN_DEFAULTS: { /* F2a: its CREATE's schema the op two before; each default checked against it */
            o->table = imdb_rd_u32(&r);
            if (r.err) break;
            if (i < 2 || c->ops[i - 2].code != IMDB_OP_CREATE_TABLE || c->ops[i - 2].table != o->table ||
                c->ops[i - 1].code != IMDB_OP_SET_RETENTION)
                return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: COLUMN_DEFAULTS not right after its table's CREATE_TABLE");
            if (imdb_coldefs_get(&r, c->ops[i - 2].schema, false, &o->defs, &o->ndefs, "commit", e)) return e->code;
            break;
        }
        case IMDB_OP_TABLE_CHECKS: { /* F2b-1: right after its CREATE_TABLE, SET_RETENTION and any COLUMN_DEFAULTS */
            o->table = imdb_rd_u32(&r);
            if (r.err) break;
            uint32_t at = i >= 1 && c->ops[i - 1].code == IMDB_OP_COLUMN_DEFAULTS ? i - 1 : i;
            if (at < 2 || c->ops[at - 2].code != IMDB_OP_CREATE_TABLE || c->ops[at - 2].table != o->table ||
                c->ops[at - 1].code != IMDB_OP_SET_RETENTION || (at != i && c->ops[i - 1].table != o->table))
                return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: TABLE_CHECKS not right after its table's CREATE_TABLE");
            if (imdb_checks_get(&r, false, &o->chk, &o->nchk, "commit", e)) return e->code;
            break;
        }
        case IMDB_OP_TABLE_KEY_NAME: { /* format 2: last after its CREATE_TABLE's ops, a version-4 commit's alone */
            o->table = imdb_rd_u32(&r);
            if (r.err) break;
            uint32_t at = i;
            if (at >= 1 && c->ops[at - 1].code == IMDB_OP_TABLE_FKS && c->ops[at - 1].table == o->table) at--;
            if (at >= 1 && c->ops[at - 1].code == IMDB_OP_TABLE_CHECKS && c->ops[at - 1].table == o->table) at--;
            if (at >= 1 && c->ops[at - 1].code == IMDB_OP_COLUMN_DEFAULTS && c->ops[at - 1].table == o->table) at--;
            if (at < 2 || c->ops[at - 2].code != IMDB_OP_CREATE_TABLE || c->ops[at - 2].table != o->table ||
                c->ops[at - 1].code != IMDB_OP_SET_RETENTION || c->lver != IMDB_LOG_VERSION_F2)
                return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: TABLE_KEY_NAME not last after its table's CREATE_TABLE, in a version-4 "
                                 "commit");
            if (!(o->aname = imdb_alloc(IMDB_MAX_IDENT + 1, e))) return e->code;
            imdb_err e2 = {0};
            if (imdb_rd_ident(&r, o->aname, &e2)) return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: a bad PRIMARY KEY name");
            break;
        }
        case IMDB_OP_TABLE_FKS: { /* F2b-2: right after its CREATE_TABLE, SET_RETENTION and any COLUMN_DEFAULTS and TABLE_CHECKS */
            o->table = imdb_rd_u32(&r);
            if (r.err) break;
            uint32_t at = i;
            if (at >= 1 && c->ops[at - 1].code == IMDB_OP_TABLE_CHECKS && c->ops[at - 1].table == o->table) at--;
            if (at >= 1 && c->ops[at - 1].code == IMDB_OP_COLUMN_DEFAULTS && c->ops[at - 1].table == o->table) at--;
            if (at < 2 || c->ops[at - 2].code != IMDB_OP_CREATE_TABLE || c->ops[at - 2].table != o->table ||
                c->ops[at - 1].code != IMDB_OP_SET_RETENTION)
                return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: TABLE_FKS not right after its table's CREATE_TABLE");
            if (imdb_fks_get(&r, false, &o->fk, &o->nfk, "commit", e)) return e->code;
            break;
        }
        case IMDB_OP_SET_RETENTION:
            o->table = imdb_rd_u32(&r);
            o->retention_us = imdb_rd_u64(&r);
            if (!r.err && !imdb_retention_ok(o->retention_us))
                return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: retention out of range");
            break;
        case IMDB_OP_EXPIRE:
            o->table = imdb_rd_u32(&r);
            o->purge_before = imdb_rd_u64(&r);
            if (!r.err && (!o->purge_before || o->purge_before >= c->seq))
                return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: EXPIRE's horizon is not in the past");
            break;
        case IMDB_OP_CREATE_VIEW: /* P2 S7: alone */
            if (imdb_viewdef_decode(&r, &o->vdef, e)) return e->code;
            for (uint16_t q = 0; c->lver != IMDB_LOG_VERSION_F2 && q < o->vdef->ncols; q++) /* format 2: a CHAR column's container */
                if (o->vdef->cols[q].type == IMDB_T_CHAR) return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: a view's CHAR column outside format 2");
            if (nops != 1) return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: a view op must be the only op");
            break;
        case IMDB_OP_CREATE_ROLE: /* L: alone */
        case IMDB_OP_ALTER_ROLE:
            if (!(o->ro = imdb_alloc(sizeof *o->ro, e))) return e->code;
            role_body_get(&r, o);
            if (!r.err && (nops != 1 || !role_body_ok(o)))
                return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: a role op must be the only op, its fields known");
            break;
        case IMDB_OP_DROP_ROLE:
            if (!(o->ro = imdb_alloc(sizeof *o->ro, e))) return e->code;
            o->ro->rid = imdb_rd_u32(&r);
            if (!r.err && (nops != 1 || !o->ro->rid || o->ro->rid == UINT32_MAX))
                return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: DROP ROLE must be the only op, its role in range");
            break;
        case IMDB_OP_GRANT: /* L: alone */
        case IMDB_OP_REVOKE: {
            if (!(o->ro = imdb_alloc(sizeof *o->ro, e))) return e->code;
            uint32_t n = imdb_rd_u32(&r);
            if (r.err) break;
            if (nops != 1 || !n || n > IMDB_MAX_GRANT_RECORDS || n > imdb_rd_left(&r) / IMDB_GRANT_REC_MEMBER)
                return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: a GRANT or REVOKE must be the only op, of 1 to %u records",
                                 IMDB_MAX_GRANT_RECORDS);
            if (!(o->ro->grants = imdb_alloc_array(n, sizeof *o->ro->grants, e))) return e->code;
            o->ro->ngrants = n;
            for (uint32_t k = 0; k < n && !r.err; k++) imdb_grant_get(&r, &o->ro->grants[k]);
            if (!r.err && !imdb_grants_ok(o->ro->grants, n))
                return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: a GRANT's or REVOKE's records out of their rules or order");
            break;
        }
        case IMDB_OP_CREATE_ENUM: /* F3g: alone */
            if (imdb_enumdef_decode(&r, &o->edef, "commit", e)) return e->code;
            if (nops != 1) return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: an ENUM op must be the only op");
            break;
        case IMDB_OP_DROP_ENUM:
        case IMDB_OP_ENUM_ADD:
            o->eid = imdb_rd_u32(&r);
            if (o->code == IMDB_OP_ENUM_ADD) {
                uint8_t ln = imdb_rd_u8(&r);
                const uint8_t *lp = imdb_rd_bytes(&r, ln);
                if (!r.err) {
                    if (!imdb_enum_label_ok((const char *)lp, ln)) return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: a bad ENUM label");
                    if (!(o->aname = imdb_alloc((size_t)ln + 1, e))) return e->code;
                    if (ln) memcpy(o->aname, lp, ln);
                }
            }
            if (!r.err && (nops != 1 || !o->eid || o->eid > IMDB_MAX_ENUMS))
                return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: an ENUM op must be the only op, its type in range");
            break;
        case IMDB_OP_CREATE_SEQUENCE: /* F2a-2 */
            if (!(o->sdef = imdb_alloc(sizeof *o->sdef, e))) return e->code;
            if (imdb_seqdef_decode(&r, o->sdef, "commit", e)) return e->code;
            break;
        case IMDB_OP_DROP_SEQUENCE:
        case IMDB_OP_SEQ_ADVANCE:
        case IMDB_OP_SEQ_SET:
            o->seq = imdb_rd_u32(&r);
            if (o->code != IMDB_OP_DROP_SEQUENCE) o->sval = (int64_t)imdb_rd_u64(&r);
            if (o->code == IMDB_OP_SEQ_SET) o->scalled = imdb_rd_u8(&r);
            if (!r.err && (o->seq >= IMDB_MAX_SEQUENCES || o->scalled > 1))
                return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: a sequence op out of range");
            break;
        case IMDB_OP_DROP_VIEW:
            o->view = imdb_rd_u32(&r);
            if (!r.err && (nops != 1 || o->view >= IMDB_MAX_VIEWS))
                return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: a view op must be the only op, its view in range");
            break;
        case IMDB_OP_ALTER_TABLE:
            o->table = imdb_rd_u32(&r);
            if (!r.err && nops != 1) return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: ALTER TABLE must be the only op");
            if (!r.err && imdb_alter_get(&r, o, c->lver == IMDB_LOG_VERSION_F2 ? 2 : 1, "commit", e)) return e->code;
            break;
        case IMDB_OP_FORMAT_STEP: /* format 2 (docs/format-2-step.md): the format reached, 2 alone; alone in its commit */
            o->format = imdb_rd_u32(&r);
            if (!r.err && (nops != 1 || o->format != 2 || c->lver != IMDB_LOG_VERSION_F2))
                return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: a FORMAT_STEP stands alone, to format 2, in a commit of log version 4");
            break;
        case IMDB_OP_DROP_TABLE:
            o->table = imdb_rd_u32(&r);
            break;
        default:
            if (o->code > IMDB_OP_FORMAT2_LAST || o->code == 38) /* a later imagedb's op (or R1.1's reserved 38), by name */
                return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "commit: op %u, written by a later imagedb, which format 2 "
                                 "(ops 1 to 37, 39 and 40) does not read", o->code);
            return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: unknown op code %u", o->code);
        }
        if (r.err) return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: truncated op");
    }
    if (!seq_ops_placed(c->ops, nops)) /* F2a-2 */
        return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: sequence ops out of their place (log.h)");
    /* a commit with an EXPIRE holds only EXPIREs, one a table at most, by table (log.h) */
    for (uint32_t i = 0; i < nops; i++) {
        bool ex = c->ops[i].code == IMDB_OP_EXPIRE, ex0 = c->ops[0].code == IMDB_OP_EXPIRE;
        if (ex != ex0 || (ex && i && c->ops[i - 1].table >= c->ops[i].table))
            return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: EXPIREs must stand alone, one a table, by table");
    }
    /* a DROP_TABLE stands alone, after at most its own table's SET_RETENTION (log.h) */
    for (uint32_t i = 0; i < nops; i++)
        if (c->ops[i].code == IMDB_OP_DROP_TABLE &&
            (i + 1 != nops || i > 1 ||
             (i == 1 && (c->ops[0].code != IMDB_OP_SET_RETENTION || c->ops[0].table != c->ops[i].table))))
            return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: DROP_TABLE must stand alone, after at most its table's retention");
    /* a table's retention is always logged: its CREATE_TABLE is followed at once by its SET_RETENTION (log.h) */
    for (uint32_t i = 0; i < nops; i++)
        if (c->ops[i].code == IMDB_OP_CREATE_TABLE &&
            (i + 1 == nops || c->ops[i + 1].code != IMDB_OP_SET_RETENTION || c->ops[i + 1].table != c->ops[i].table))
            return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: CREATE_TABLE without its SET_RETENTION");
    for (uint32_t i = 0; i < nops; i++) /* f2keys (Q2): a version-4 keyed CREATE_TABLE names its key, op 40 */
        if (c->ops[i].code == IMDB_OP_CREATE_TABLE && !imdb_create_key_named(c, i))
            return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: a keyed CREATE_TABLE in a version-4 commit without its TABLE_KEY_NAME");
    imdb_rd_copy(&r, c->digest, 32);
    if (r.err) return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: truncated digest");
    if (imdb_rd_left(&r)) return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: trailing header bytes");
    imdb_commit_hash(h, hlen, c->hash);
    return IMDB_OK;
}

static int decode_payload(const uint8_t *p, size_t plen, imdb_commit_rec *c, imdb_err *e)
{
    imdb_rd r;
    imdb_rd_init(&r, p, plen);
    for (uint32_t i = 0; i < c->nops; i++) {
        imdb_op *o = &c->ops[i];
        if (o->code == IMDB_OP_CREATE_ROLE || o->code == IMDB_OP_ALTER_ROLE) { /* L: its name, then its verifier */
            if ((o->ro->rfields & IMDB_RF_NAME) && rpay_get(&r, o->ro->rid, IMDB_RPAY_NAME, &o->ro->rname, e)) return e->code;
            if ((o->ro->rfields & IMDB_RF_VERIFIER) && !o->ro->rvnone && rpay_get(&r, o->ro->rid, IMDB_RPAY_VERIFIER, &o->ro->rver, e))
                return e->code;
            continue;
        }
        if (!imdb_op_is_row(o->code)) continue;
        o->pkind = imdb_rd_u8(&r);
        if (r.err) return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: payload truncated");
        if (o->pkind == IMDB_PAYLOAD_REDACTED) continue;
        if (o->pkind != IMDB_PAYLOAD_ROW) return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: bad payload kind");
        imdb_rd_copy(&r, o->salt, 16);
        o->row_len = imdb_rd_u32(&r);
        if (r.err || o->row_len > IMDB_MAX_ROW) return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: bad row length");
        o->row = imdb_rd_bytes(&r, o->row_len);
        if (!o->row) return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: row truncated");
    }
    if (imdb_rd_left(&r)) return imdb_fail(e, IMDB_ERR_CORRUPT, "commit: trailing payload bytes");
    return IMDB_OK;
}

int imdb_frame_decode_body(const uint8_t *body, size_t len, imdb_commit_rec *c, imdb_err *e)
{
    memset(c, 0, sizeof *c);
    imdb_rd r;
    imdb_rd_init(&r, body, len);
    uint8_t kind = imdb_rd_u8(&r);
    if (kind != IMDB_BODY_KIND && kind != IMDB_BODY_KIND_PROMOTE)
        return imdb_fail(e, IMDB_ERR_CORRUPT, "frame: unknown body kind");
    uint32_t hlen = imdb_rd_u32(&r);
    uint64_t seq = imdb_rd_u64(&r);
    uint8_t hash[32], sig[IMDB_SIG_LEN], ext_pk[IMDB_PUBKEY_LEN], root_sig[IMDB_SIG_LEN];
    imdb_rd_copy(&r, hash, 32);
    imdb_rd_copy(&r, sig, IMDB_SIG_LEN);
    uint32_t ext_epoch = 0;
    if (kind == IMDB_BODY_KIND_PROMOTE) {
        ext_epoch = imdb_rd_u32(&r);
        imdb_rd_copy(&r, ext_pk, IMDB_PUBKEY_LEN);
        imdb_rd_copy(&r, root_sig, IMDB_SIG_LEN);
    }
    if (r.err || hlen < IMDB_HEADER_MIN || hlen > IMDB_MAX_HEADER)
        return imdb_fail(e, IMDB_ERR_CORRUPT, "frame: bad descriptor");
    const uint8_t *h = imdb_rd_bytes(&r, hlen);
    if (!h) return imdb_fail(e, IMDB_ERR_CORRUPT, "frame: header truncated");
    uint32_t plen = imdb_rd_u32(&r);
    const uint8_t *p = imdb_rd_bytes(&r, plen);
    if (!p) return imdb_fail(e, IMDB_ERR_CORRUPT, "frame: payload truncated");
    if (imdb_rd_left(&r)) return imdb_fail(e, IMDB_ERR_CORRUPT, "frame: trailing body bytes");
    int rc = imdb_commit_decode_header(h, hlen, c, e);
    if (!rc && (c->seq != seq || memcmp(c->hash, hash, 32) != 0))
        rc = imdb_fail(e, IMDB_ERR_CORRUPT, "frame: descriptor does not match its header");
    if (!rc) { /* a promotion, and only a promotion, comes in a kind-3 body, which repeats its op */
        const imdb_op *w = imdb_commit_writer_op(c);
        bool promotes = w && w->how == IMDB_WRITER_PROMOTE;
        if (promotes != (kind == IMDB_BODY_KIND_PROMOTE) ||
            (promotes && (w->epoch != ext_epoch || memcmp(w->new_pk, ext_pk, IMDB_PUBKEY_LEN) != 0)))
            rc = imdb_fail(e, IMDB_ERR_CORRUPT, "frame: a promotion must come in a body of kind 3 that repeats its op");
        c->promote = promotes;
        if (promotes) memcpy(c->root_sig, root_sig, IMDB_SIG_LEN);
    }
    if (!rc) {
        c->hlen = hlen;
        memcpy(c->sig, sig, IMDB_SIG_LEN);
        rc = decode_payload(p, plen, c, e);
    }
    if (rc) imdb_commit_free(c);
    return rc;
}

static bool all_zero(const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (p[i]) return false;
    return true;
}

imdb_scan_status imdb_frame_scan(const uint8_t *buf, size_t len, size_t off, size_t *frame_len, imdb_err *e)
{
    if (off >= len) return IMDB_SCAN_END;
    size_t left = len - off;
    const uint8_t *f = buf + off;
    if (left < IMDB_FRAME_HDR) {
        imdb_fail(e, IMDB_ERR_CORRUPT, "torn tail: %zu-byte partial frame header at offset %zu", left, off);
        return IMDB_SCAN_TORN;
    }
    const imdb_kernels *k = imdb_kern();
    uint32_t magic = imdb_get_le32(f), blen = imdb_get_le32(f + 4);
    uint32_t bcrc = imdb_get_le32(f + 8), hcrc = imdb_get_le32(f + 12);
    if (magic != IMDB_FRAME_MAGIC || k->crc32c(0, f, 12) != hcrc) {
        if (all_zero(f, left)) {
            imdb_fail(e, IMDB_ERR_CORRUPT, "torn tail: zero-filled region at offset %zu", off);
            return IMDB_SCAN_TORN;
        }
        imdb_fail(e, IMDB_ERR_CORRUPT, "log corrupt: bad frame header at offset %zu followed by data", off);
        return IMDB_SCAN_CORRUPT;
    }
    if (blen > IMDB_MAX_FRAME) {
        imdb_fail(e, IMDB_ERR_CORRUPT, "log corrupt: frame length %u exceeds limit at offset %zu", blen, off);
        return IMDB_SCAN_CORRUPT;
    }
    if (blen > left - IMDB_FRAME_HDR) {
        imdb_fail(e, IMDB_ERR_CORRUPT, "torn tail: frame at offset %zu extends past end of log", off);
        return IMDB_SCAN_TORN;
    }
    if (k->crc32c(0, f + IMDB_FRAME_HDR, blen) != bcrc) {
        size_t after = IMDB_FRAME_HDR + (size_t)blen;
        if (all_zero(f + after, left - after)) {
            /* At the end it may be an append that never finished, or damage to an
             * acknowledged commit; only the durable watermark can tell them apart */
            imdb_fail(e, IMDB_ERR_CORRUPT, "complete final frame at offset %zu fails its checksum", off);
            return IMDB_SCAN_DAMAGED;
        }
        imdb_fail(e, IMDB_ERR_CORRUPT, "log corrupt: frame at offset %zu fails its checksum and data follows", off);
        return IMDB_SCAN_CORRUPT;
    }
    *frame_len = IMDB_FRAME_HDR + (size_t)blen;
    return IMDB_SCAN_FRAME;
}

/* ---- tagged segments (design.md §3, "Tagged, preallocated segments") ----------------- */

void imdb_tseg_header(uint64_t first, uint8_t out[IMDB_TSEG_SECTOR])
{
    memset(out, 0, IMDB_TSEG_SECTOR);
    memcpy(out, "ILT1", 4);
    imdb_le32(out + 4, IMDB_TSEG_VERSION);
    imdb_le64(out + 8, first);
    imdb_le32(out + 16, imdb_kern()->crc32c(0, out, 16));
}

bool imdb_tseg_is_tagged(const uint8_t *b, size_t n) { return n >= 4 && memcmp(b, "ILT1", 4) == 0; }

int imdb_tseg_later(const uint8_t *b, size_t n, uint64_t first, imdb_err *e)
{
    if (imdb_later_magic(b, n, "ILT1"))
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "log segment %llu: a tagged segment of a later format (%.4s), written "
                         "by a later imagedb, which format 1 (ILT1) does not read", (unsigned long long)first, (const char *)b);
    if (n >= 20 && memcmp(b, "ILT1", 4) == 0 && imdb_get_le32(b + 4) > IMDB_TSEG_VERSION &&
        imdb_kern()->crc32c(0, b, 16) == imdb_get_le32(b + 16)) /* its own header, whole: a later layout, not damage */
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "log segment %llu: tagged segment version %u, written by a later "
                         "imagedb, which format 1 (version %u) does not read", (unsigned long long)first,
                         imdb_get_le32(b + 4), IMDB_TSEG_VERSION);
    return IMDB_OK;
}

void imdb_tgroup_begin(imdb_tgroup *g, uint64_t tag, uint64_t sector)
{
    memset(g, 0, sizeof *g);
    g->tag = tag;
    g->sector = sector;
}

uint64_t imdb_tgroup_at(const imdb_tgroup *g) { return g->sector + g->len / IMDB_TSEG_PAYLOAD; }

size_t imdb_tgroup_sectors(const imdb_tgroup *g, size_t n)
{
    size_t pre = (size_t)(g->len % IMDB_TSEG_PAYLOAD);
    return (pre + n + IMDB_TSEG_PAYLOAD - 1) / IMDB_TSEG_PAYLOAD;
}

void imdb_tgroup_fill(const imdb_tgroup *g, const uint8_t *frame, size_t n, size_t from, size_t count, uint8_t *dst)
{
    uint64_t s0 = imdb_tgroup_at(g);
    size_t pre = (size_t)(g->len % IMDB_TSEG_PAYLOAD);
    for (size_t i = from; i < from + count; i++, dst += IMDB_TSEG_SECTOR) {
        memset(dst, 0, IMDB_TSEG_SECTOR);
        imdb_le64(dst, s0 + i == g->sector ? g->tag | IMDB_TSEG_TOP : g->tag);
        /* the frame's bytes in this sector: [a, b) of the frame, at payload offset off */
        size_t off = i == 0 ? pre : 0, a = i == 0 ? 0 : i * IMDB_TSEG_PAYLOAD - pre;
        if (i == 0 && pre) memcpy(dst + 8, g->last + 8, pre);
        size_t k = n - a < IMDB_TSEG_PAYLOAD - off ? n - a : IMDB_TSEG_PAYLOAD - off;
        memcpy(dst + 8 + off, frame + a, k);
    }
}

void imdb_tgroup_advance(imdb_tgroup *g, const uint8_t *frame, size_t n)
{
    size_t ns = imdb_tgroup_sectors(g, n);
    if (ns && (g->len + n) % IMDB_TSEG_PAYLOAD) {
        uint8_t last[IMDB_TSEG_SECTOR];
        imdb_tgroup_fill(g, frame, n, ns - 1, 1, last);
        memcpy(g->last, last, sizeof last);
    }
    g->len += n;
}

void imdb_tgroup_put(imdb_tgroup *g, const uint8_t *frame, size_t n, imdb_buf *out)
{
    size_t ns = imdb_tgroup_sectors(g, n);
    out->len = 0;
    if (!imdb_buf_reserve(out, ns * IMDB_TSEG_SECTOR)) return;
    imdb_tgroup_fill(g, frame, n, 0, ns, out->p);
    out->len = ns * IMDB_TSEG_SECTOR;
    imdb_tgroup_advance(g, frame, n);
}

uint64_t imdb_tgroup_end(const imdb_tgroup *g) { return g->sector + (g->len + IMDB_TSEG_PAYLOAD - 1) / IMDB_TSEG_PAYLOAD; }

void imdb_tseg_build(uint64_t first, const uint8_t *frames, size_t len, imdb_buf *out)
{
    uint8_t h[IMDB_TSEG_SECTOR];
    imdb_tseg_header(first, h);
    imdb_tgroup g;
    imdb_tgroup_begin(&g, first, 1);
    size_t ns = imdb_tgroup_sectors(&g, len);
    out->len = 0;
    if (!imdb_buf_reserve(out, IMDB_TSEG_SECTOR + ns * IMDB_TSEG_SECTOR)) return;
    memcpy(out->p, h, sizeof h);
    imdb_tgroup_fill(&g, frames, len, 0, ns, out->p + IMDB_TSEG_SECTOR);
    out->len = IMDB_TSEG_SECTOR + ns * IMDB_TSEG_SECTOR;
}

/* The scan's reader: payload bytes of group tag from (sec, byte) on, copied (memmove: the copy lies
 * before what is read) to b + w. */
typedef struct tseg_rd {
    uint8_t *b;
    uint64_t nsec;
    uint64_t sec;
    size_t byte; /* 0..504; 504: the sector's payload is used up */
    uint64_t tag;
} tseg_rd;

enum { RD_OK, RD_TORN, RD_CORRUPT };

static const uint8_t *tsec(const tseg_rd *r, uint64_t s) { return r->b + s * IMDB_TSEG_SECTOR; }
static bool tsec_zero(const tseg_rd *r, uint64_t s) { return all_zero(tsec(r, s), IMDB_TSEG_SECTOR); }

/* n payload bytes to dst, crossing into the group's next sectors: RD_TORN on an all-zero sector or the
 * end of the file, RD_CORRUPT on a sector that carries another tag. */
static int rd_take(tseg_rd *r, uint8_t *dst, size_t n)
{
    while (n) {
        if (r->byte == IMDB_TSEG_PAYLOAD) {
            if (r->sec + 1 >= r->nsec || tsec_zero(r, r->sec + 1)) return RD_TORN;
            if (imdb_get_le64(tsec(r, r->sec + 1)) != r->tag) return RD_CORRUPT;
            r->sec++;
            r->byte = 0;
        }
        size_t k = n < IMDB_TSEG_PAYLOAD - r->byte ? n : IMDB_TSEG_PAYLOAD - r->byte;
        memmove(dst, tsec(r, r->sec) + 8 + r->byte, k);
        dst += k;
        r->byte += k;
        n -= k;
    }
    return RD_OK;
}

/* From sector s to the end: only zero sectors and sectors tagged t (without the top bit: the torn
 * group's own, landed out of order). *dirty: one past the last non-zero one. */
static bool after_torn(const tseg_rd *r, uint64_t s, uint64_t t, uint64_t *dirty)
{
    for (; s < r->nsec; s++) {
        if (tsec_zero(r, s)) continue;
        if (imdb_get_le64(tsec(r, s)) != t) return false;
        *dirty = s + 1;
    }
    return true;
}

/* The end's verdict once the kept frames are known: where the next group begins (past E). */
static imdb_scan_status tseg_stop(imdb_tseg_end *end, size_t w, size_t *len, imdb_scan_status st)
{
    end->next = end->keep_bytes ? end->keep_sector + 1 : end->keep_sector;
    *len = w;
    return st;
}

imdb_scan_status imdb_tseg_scan(uint8_t *b, size_t n, uint64_t first, size_t *len, imdb_tseg_end *end, imdb_err *e)
{
    memset(end, 0, sizeof *end);
    *len = 0;
    end->last = first - 1;
    end->keep_sector = end->next = end->dirty = 1;
    uint8_t h[IMDB_TSEG_SECTOR];
    imdb_tseg_header(first, h);
    if (n < IMDB_TSEG_SECTOR || n % IMDB_TSEG_SECTOR || memcmp(b, h, sizeof h) != 0) {
        imdb_fail(e, IMDB_ERR_CORRUPT, "log corrupt: tagged segment %llu: %s", (unsigned long long)first,
                  n % IMDB_TSEG_SECTOR ? "its size is not a multiple of 512" : "a malformed header");
        return IMDB_SCAN_CORRUPT;
    }
    const imdb_kernels *k = imdb_kern();
    tseg_rd r = {.b = b, .nsec = n / IMDB_TSEG_SECTOR};
    uint64_t next = first, prev = 0, s = 1; /* prev: the tag of the group that ended, 0 before any */
    size_t w = 0;                            /* where the next kept frame goes */
    for (;;) {
        /* between groups, at sector s */
        uint64_t t = s;
        while (t < r.nsec && tsec_zero(&r, t)) t++;
        if (t == r.nsec) { /* only the fill after the last group */
            end->dirty = s;
            return tseg_stop(end, w, len, IMDB_SCAN_END);
        }
        uint64_t tag = imdb_get_le64(tsec(&r, t)), torn = 0;
        if (t == s && next < IMDB_TSEG_TOP && tag == (next | IMDB_TSEG_TOP)) {
            r.sec = s;
            r.byte = 0;
            r.tag = next;
        } else if (prev && tag == prev) { /* a later part of the group that ended landed, an earlier did not */
            torn = prev;
        } else if (t > s && tag == next) { /* the next group's first sector never landed, a later one did */
            torn = next;
        } else {
            imdb_fail(e, IMDB_ERR_CORRUPT, "log corrupt: tagged segment %llu: sector %llu carries a tag no write "
                      "there could have", (unsigned long long)first, (unsigned long long)t);
            return tseg_stop(end, w, len, IMDB_SCAN_CORRUPT);
        }
        if (torn) {
            end->dirty = t + 1;
            if (!after_torn(&r, t + 1, torn, &end->dirty)) {
                imdb_fail(e, IMDB_ERR_CORRUPT, "log corrupt: tagged segment %llu: another write follows a torn one, "
                          "which was therefore flushed", (unsigned long long)first);
                return tseg_stop(end, w, len, IMDB_SCAN_CORRUPT);
            }
            imdb_fail(e, IMDB_ERR_CORRUPT, "torn tail: tagged segment %llu, after commit %llu", (unsigned long long)first,
                      (unsigned long long)(next - 1));
            return tseg_stop(end, w, len, IMDB_SCAN_TORN);
        }
        /* inside group r.tag: its frames, one after another */
        for (;;) {
            uint8_t pre[IMDB_FRAME_HDR];
            uint32_t blen = 0;
            int rd = rd_take(&r, pre, sizeof pre);
            if (rd == RD_OK) {
                blen = imdb_get_le32(pre + 4);
                if (imdb_get_le32(pre) != IMDB_FRAME_MAGIC || k->crc32c(0, pre, 12) != imdb_get_le32(pre + 12) ||
                    blen > IMDB_MAX_FRAME)
                    rd = RD_CORRUPT;
            }
            if (rd == RD_OK) {
                memcpy(b + w, pre, sizeof pre); /* b + w lies before what was just read */
                rd = rd_take(&r, b + w + sizeof pre, blen);
            }
            imdb_scan_status st = rd == RD_TORN ? IMDB_SCAN_TORN : rd == RD_CORRUPT ? IMDB_SCAN_CORRUPT : IMDB_SCAN_FRAME;
            if (st == IMDB_SCAN_FRAME && k->crc32c(0, b + w + sizeof pre, blen) != imdb_get_le32(pre + 8))
                st = IMDB_SCAN_DAMAGED;
            else if (st == IMDB_SCAN_FRAME && (blen < IMDB_BODY_DESC || imdb_frame_seq(b + w) != next))
                st = IMDB_SCAN_CORRUPT;
            if (st == IMDB_SCAN_FRAME) {
                w += sizeof pre + blen;
                end->frames++;
                end->last = next++;
                end->keep_sector = r.byte == IMDB_TSEG_PAYLOAD ? r.sec + 1 : r.sec;
                end->keep_bytes = r.byte == IMDB_TSEG_PAYLOAD ? 0 : (uint32_t)r.byte;
                /* what follows the frame: the group's next one, or its end */
                if (r.byte < IMDB_TSEG_PAYLOAD) {
                    if (!all_zero(tsec(&r, r.sec) + 8 + r.byte, IMDB_TSEG_PAYLOAD - r.byte)) continue;
                } else if (r.sec + 1 < r.nsec && !tsec_zero(&r, r.sec + 1) && imdb_get_le64(tsec(&r, r.sec + 1)) == r.tag) {
                    continue;
                }
                prev = r.tag;
                s = r.sec + 1;
                break;
            }
            if (st == IMDB_SCAN_DAMAGED) { /* every sector of it there: only zeros may follow */
                bool zeros = r.byte == IMDB_TSEG_PAYLOAD || all_zero(tsec(&r, r.sec) + 8 + r.byte, IMDB_TSEG_PAYLOAD - r.byte);
                for (uint64_t z = r.sec + 1; zeros && z < r.nsec; z++) zeros = tsec_zero(&r, z);
                if (zeros) {
                    end->dirty = r.sec + 1;
                    imdb_fail(e, IMDB_ERR_CORRUPT, "complete final frame in tagged segment %llu, commit %llu, fails its "
                              "checksum", (unsigned long long)first, (unsigned long long)next);
                    return tseg_stop(end, w, len, IMDB_SCAN_DAMAGED);
                }
                imdb_fail(e, IMDB_ERR_CORRUPT, "log corrupt: tagged segment %llu: the frame after commit %llu fails its "
                          "checksum and data follows", (unsigned long long)first, (unsigned long long)(next - 1));
                return tseg_stop(end, w, len, IMDB_SCAN_CORRUPT);
            }
            if (st == IMDB_SCAN_TORN) { /* it ran into a zero sector or the end: only the group's own may follow */
                end->dirty = r.sec + 1;
                if (!after_torn(&r, r.sec + 1, r.tag, &end->dirty)) {
                    imdb_fail(e, IMDB_ERR_CORRUPT, "log corrupt: tagged segment %llu: another write follows a torn one, "
                              "which was therefore flushed", (unsigned long long)first);
                    return tseg_stop(end, w, len, IMDB_SCAN_CORRUPT);
                }
                imdb_fail(e, IMDB_ERR_CORRUPT, "torn tail: tagged segment %llu, commit %llu incomplete",
                          (unsigned long long)first, (unsigned long long)next);
                return tseg_stop(end, w, len, IMDB_SCAN_TORN);
            }
            imdb_fail(e, IMDB_ERR_CORRUPT, "log corrupt: tagged segment %llu: a malformed frame or sector after commit %llu",
                      (unsigned long long)first, (unsigned long long)(next - 1));
            return tseg_stop(end, w, len, IMDB_SCAN_CORRUPT);
        }
    }
}

/* The live reader's sectors: b holds them from base on. */
typedef struct tseg_live {
    const uint8_t *b;
    uint64_t base, nsec;
} tseg_live;

static const uint8_t *live_sec(const tseg_live *l, uint64_t s)
{
    return s >= l->base && s - l->base < l->nsec ? l->b + (s - l->base) * IMDB_TSEG_SECTOR : NULL;
}

/* n payload bytes of group p->tag from p on, to dst: RD_OK, or RD_TORN when not there whole (*more:
 * past the sectors held). */
static int live_take(const tseg_live *l, imdb_tseg_pos *p, uint8_t *dst, size_t n, bool *more)
{
    while (n) {
        if (p->byte == IMDB_TSEG_PAYLOAD) {
            const uint8_t *q = live_sec(l, p->sector + 1);
            if (!q) {
                *more = true;
                return RD_TORN;
            }
            if (all_zero(q, IMDB_TSEG_SECTOR) || imdb_get_le64(q) != p->tag) return RD_TORN;
            p->sector++;
            p->byte = 0;
        }
        const uint8_t *q = live_sec(l, p->sector);
        if (!q) {
            *more = true;
            return RD_TORN;
        }
        size_t k = n < IMDB_TSEG_PAYLOAD - p->byte ? n : IMDB_TSEG_PAYLOAD - p->byte;
        memcpy(dst, q + 8 + p->byte, k);
        dst += k;
        p->byte += (uint32_t)k;
        n -= k;
    }
    return RD_OK;
}

imdb_scan_status imdb_tseg_next(const uint8_t *b, size_t n, uint64_t base, imdb_tseg_pos *pos, imdb_buf *out, bool *more)
{
    *more = false;
    tseg_live l = {.b = b, .base = base, .nsec = n / IMDB_TSEG_SECTOR};
    imdb_tseg_pos p = *pos;
    /* at a sector boundary (between groups, a frame that ended a sector, or only zeros after one):
     * the group goes on into the next sector, or the next group begins there, or nothing yet */
    for (int step = 0; step < 2; step++) {
        const uint8_t *cur = p.tag ? live_sec(&l, p.sector) : NULL;
        bool boundary = !p.tag || p.byte == IMDB_TSEG_PAYLOAD ||
                        (cur && all_zero(cur + 8 + p.byte, IMDB_TSEG_PAYLOAD - p.byte));
        if (p.tag && !cur) {
            *more = true;
            return IMDB_SCAN_END;
        }
        if (!boundary) break;
        uint64_t s = p.tag ? p.sector + 1 : p.sector;
        const uint8_t *q = live_sec(&l, s);
        if (!q) {
            *more = true;
            return IMDB_SCAN_END;
        }
        if (all_zero(q, IMDB_TSEG_SECTOR)) return IMDB_SCAN_END;
        uint64_t t = imdb_get_le64(q);
        if (p.tag && p.byte == IMDB_TSEG_PAYLOAD && t == p.tag) {
            p.sector = s;
            p.byte = 0;
        } else if (p.next < IMDB_TSEG_TOP && t == (p.next | IMDB_TSEG_TOP)) {
            p.sector = s;
            p.byte = 0;
            p.tag = p.next;
        } else {
            return IMDB_SCAN_END; /* not consistent yet (a write in progress), or damage: the watermark judges */
        }
    }
    uint8_t pre[IMDB_FRAME_HDR];
    if (live_take(&l, &p, pre, sizeof pre, more) != RD_OK) return IMDB_SCAN_END;
    const imdb_kernels *k = imdb_kern();
    uint32_t blen = imdb_get_le32(pre + 4);
    if (imdb_get_le32(pre) != IMDB_FRAME_MAGIC || k->crc32c(0, pre, 12) != imdb_get_le32(pre + 12) || blen > IMDB_MAX_FRAME ||
        blen < IMDB_BODY_DESC)
        return IMDB_SCAN_END;
    /* the frame's bytes must be in b before anything is allocated for them */
    uint64_t room = (l.base + l.nsec - p.sector - 1) * IMDB_TSEG_PAYLOAD + (IMDB_TSEG_PAYLOAD - p.byte);
    if (blen > room) {
        *more = true;
        return IMDB_SCAN_END;
    }
    out->len = 0;
    if (!imdb_buf_reserve(out, sizeof pre + blen)) return IMDB_SCAN_END;
    memcpy(out->p, pre, sizeof pre);
    if (live_take(&l, &p, out->p + sizeof pre, blen, more) != RD_OK) return IMDB_SCAN_END;
    if (k->crc32c(0, out->p + sizeof pre, blen) != imdb_get_le32(pre + 8) || imdb_frame_seq(out->p) != p.next)
        return IMDB_SCAN_END;
    out->len = sizeof pre + blen;
    p.next++;
    *pos = p;
    return IMDB_SCAN_FRAME;
}

void imdb_durable_encode(const imdb_durable *w, uint8_t out[IMDB_DURABLE_LEN])
{
    memset(out, 0, IMDB_DURABLE_LEN);
    memcpy(out, "IMDBDUR1", 8);
    imdb_le64(out + 8, w->seq);
    memcpy(out + 16, w->head, 32);
    imdb_le32(out + 48, (w->synced ? 1u : 0u) | (w->synced && w->strict ? 2u : 0u));
    imdb_le32(out + 56, imdb_kern()->crc32c(0, out, 56));
}

int imdb_durable_decode(const uint8_t *b, size_t n, imdb_durable *w, imdb_err *e)
{
    memset(w, 0, sizeof *w);
    if (imdb_later_magic(b, n, "IMDBDUR1")) /* format 1: a later imagedb's, by name: never read as torn, never rewritten */
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "DURABLE: %.8s, written by a later imagedb, which format 1 does not "
                         "read", (const char *)b);
    if (n != IMDB_DURABLE_LEN || memcmp(b, "IMDBDUR1", 8) != 0 || imdb_kern()->crc32c(0, b, 56) != imdb_get_le32(b + 56))
        return imdb_fail(e, IMDB_ERR_CORRUPT, "DURABLE: malformed");
    uint32_t flags = imdb_get_le32(b + 48), zero = imdb_get_le32(b + 52);
    if ((flags != 0 && flags != 1 && flags != 3) || zero) return imdb_fail(e, IMDB_ERR_CORRUPT, "DURABLE: malformed");
    w->seq = imdb_get_le64(b + 8);
    memcpy(w->head, b + 16, 32);
    w->synced = flags & 1u;
    w->strict = flags == 3;
    return IMDB_OK;
}

int imdb_tail_check(const imdb_durable *w, bool have_w, uint64_t last, imdb_scan_status st, const char *what,
                    imdb_err *e)
{
    if (have_w && w->synced && w->seq > last)
        return imdb_fail(e, IMDB_ERR_CORRUPT,
                         "log damaged: commit %llu was acknowledged as durable, but the log ends with a damaged or "
                         "incomplete frame after commit %llu (%s); restore the segment from a replica, or discard the "
                         "acknowledged commits with imagedb recover",
                         (unsigned long long)w->seq, (unsigned long long)last, what);
    /* A complete frame failing its checksum is a torn append or later damage to it. Only a strict
     * watermark (synced before each commit returned) proves it was never acknowledged; any other may
     * lag after an OS crash, so nothing is dropped on its word (the user's contract, 2026-10-22). */
    if (st == IMDB_SCAN_DAMAGED && !have_w)
        return imdb_fail(e, IMDB_ERR_CORRUPT,
                         "log damaged: %s, and no DURABLE watermark says whether commit %llu was ever acknowledged; "
                         "imagedb recover can discard it, or restore the segment from a replica",
                         what, (unsigned long long)(last + 1));
    if (st == IMDB_SCAN_DAMAGED && !w->strict)
        return imdb_fail(e, IMDB_ERR_CORRUPT,
                         "log damaged: %s, and the watermark cannot show that commit %llu was never acknowledged (it "
                         "may lag: see --durable-ack); imagedb recover can discard it, or restore the segment from a "
                         "replica", what, (unsigned long long)(last + 1));
    return IMDB_OK;
}

void imdb_anchor_encode(const imdb_anchor *a, uint8_t out[IMDB_ANCHOR_LEN])
{
    memset(out, 0, IMDB_ANCHOR_LEN);
    memcpy(out, "IMDBANC1", 8);
    memcpy(out + 8, a->db_id, 16);
    imdb_le64(out + 24, a->seq);
    imdb_le32(out + 32, a->hlen);
    memcpy(out + 36, a->hash, 32);
    memcpy(out + 68, a->sig, IMDB_SIG_LEN);
    imdb_le32(out + 132, a->epoch);
    imdb_le32(out + 140, imdb_kern()->crc32c(0, out, 140));
}

int imdb_anchor_decode(const uint8_t *b, size_t n, imdb_anchor *a, imdb_err *e)
{
    memset(a, 0, sizeof *a);
    if (imdb_later_magic(b, n, "IMDBANC1")) /* format 1: a later imagedb's, by name */
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "anchor: %.8s, written by a later imagedb, which format 1 does not "
                         "read", (const char *)b);
    if (n != IMDB_ANCHOR_LEN || memcmp(b, "IMDBANC1", 8) != 0 || imdb_kern()->crc32c(0, b, 140) != imdb_get_le32(b + 140) ||
        imdb_get_le32(b + 136) != 0)
        return imdb_fail(e, IMDB_ERR_CORRUPT, "anchor: malformed");
    memcpy(a->db_id, b + 8, 16);
    a->seq = imdb_get_le64(b + 24);
    a->hlen = imdb_get_le32(b + 32);
    memcpy(a->hash, b + 36, 32);
    memcpy(a->sig, b + 68, IMDB_SIG_LEN);
    a->epoch = imdb_get_le32(b + 132);
    return IMDB_OK;
}

bool imdb_anchor_authentic(const imdb_anchor *a, const uint8_t writer_pk[IMDB_PUBKEY_LEN])
{
    if (a->seq == 0) {
        uint8_t g[32];
        imdb_genesis_hash(a->db_id, g);
        return memcmp(g, a->hash, 32) == 0;
    }
    return imdb_commit_sig_valid(writer_pk, a->seq, a->hlen, a->hash, a->sig);
}

bool imdb_anchor_pick(const uint8_t *b, size_t n, imdb_anchor_key_fn key_of, void *ctx, imdb_anchor *a, int *slot,
                      bool *bad, bool *ahead)
{
    bool found = false;
    *bad = *ahead = false;
    for (int k = 0; k < 2; k++) {
        size_t off = (size_t)k * IMDB_ANCHOR_SLOT;
        imdb_anchor r;
        imdb_err e = {0};
        if (n < off + IMDB_ANCHOR_LEN || imdb_anchor_decode(b + off, IMDB_ANCHOR_LEN, &r, &e)) continue; /* torn or absent */
        const uint8_t *pk = key_of(ctx, r.epoch);
        if (pk && !imdb_anchor_authentic(&r, pk)) {
            *bad = true; /* decodes but was not signed: tampering, not a torn write */
            continue;
        }
        /* Promotion can abandon a longer old-epoch tail. Authority advances
         * by epoch first; comparing sequence first could hide that promotion. */
        if (!found || r.epoch > a->epoch || (r.epoch == a->epoch && r.seq > a->seq)) {
            *a = r;
            *slot = k;
            *ahead = !pk; /* an epoch this history has not reached: a newer writer signed it */
            found = true;
        }
    }
    if (!found) *bad = true;
    return found && !*bad;
}

/* ---- P2 S7: a view's definition (log.h) ----------------------------------- */

void imdb_viewdef_free(imdb_viewdef *d)
{
    if (!d) return;
    imdb_free(d->cols);
    imdb_free(d->deps);
    imdb_free(d->text);
    imdb_free(d);
}

bool imdb_viewdep_less(const imdb_viewdep *a, const imdb_viewdep *b)
{
    return a->kind != b->kind ? a->kind < b->kind : a->id < b->id;
}

static bool lower_ident(const char *s)
{
    size_t n = strnlen(s, IMDB_MAX_IDENT + 1);
    if (!imdb_ident_valid(s, n)) return false;
    for (size_t i = 0; i < n; i++)
        if (s[i] >= 'A' && s[i] <= 'Z') return false;
    return true;
}

int imdb_viewdef_check(const imdb_viewdef *d, imdb_err *e)
{
    if (d->id >= IMDB_MAX_VIEWS || !lower_ident(d->name)) return imdb_fail(e, IMDB_ERR_CORRUPT, "view: bad id or name");
    if (!d->ncols || d->ncols > IMDB_MAX_COLS || !d->cols) return imdb_fail(e, IMDB_ERR_CORRUPT, "view: bad column count");
    for (uint16_t i = 0; i < d->ncols; i++) {
        const imdb_viewcol *c = &d->cols[i];
        if (!lower_ident(c->name)) return imdb_fail(e, IMDB_ERR_CORRUPT, "view: bad column name");
        for (uint16_t j = 0; j < i; j++)
            if (!strcmp(d->cols[j].name, c->name)) return imdb_fail(e, IMDB_ERR_CORRUPT, "view: two columns of one name");
        if (c->type < IMDB_T_INT64 || c->type > IMDB_T_LAST || /* format 2: a CHAR in a format-2 container alone (its decoders) */
            (c->type == IMDB_T_DECIMAL ? c->scale > IMDB_DEC_MAX_DIGITS : c->scale) || /* F3e: 38 */
            (c->type == IMDB_T_ENUM ? c->eid < 1 || c->eid > IMDB_MAX_ENUMS : c->type != IMDB_T_CHAR && c->eid != 0)) /* F3g: an ENUM's id alone; format 2: a CHAR's n */
            return imdb_fail(e, IMDB_ERR_CORRUPT, "view: bad column type");
    }
    if (d->ndeps > IMDB_MAX_VIEW_DEPS || (d->ndeps && !d->deps))
        return imdb_fail(e, IMDB_ERR_CORRUPT, "view: bad dependency count");
    for (uint16_t i = 0; i < d->ndeps; i++) {
        const imdb_viewdep *p = &d->deps[i];
        bool ok = p->kind == IMDB_VIEWDEP_TABLE ? p->id < IMDB_MAX_TABLES
                  : p->kind == IMDB_VIEWDEP_VIEW ? p->id < d->id /* an earlier view */
                                                 : p->kind == IMDB_VIEWDEP_TYPE && p->id >= 1 && p->id <= IMDB_MAX_ENUMS; /* F3g */
        if (!ok || (i && !imdb_viewdep_less(&d->deps[i - 1], p)))
            return imdb_fail(e, IMDB_ERR_CORRUPT, "view: a bad dependency, or not strictly sorted");
    }
    if (!d->text || !d->text_len || d->text_len > IMDB_MAX_VIEW_TEXT ||
        !imdb_utf8_valid((const uint8_t *)d->text, d->text_len, NULL) || memchr(d->text, 0, d->text_len))
        return imdb_fail(e, IMDB_ERR_CORRUPT, "view: bad text");
    return IMDB_OK;
}

void imdb_viewdef_encode(const imdb_viewdef *d, imdb_buf *b)
{
    size_t nl = strnlen(d->name, IMDB_MAX_IDENT + 1);
    imdb_buf_put_u32(b, d->id);
    imdb_buf_put_u8(b, (uint8_t)nl);
    imdb_buf_put(b, d->name, nl);
    imdb_buf_put_u16(b, d->ncols);
    for (uint16_t i = 0; i < d->ncols; i++) {
        size_t cl = strnlen(d->cols[i].name, IMDB_MAX_IDENT + 1);
        imdb_buf_put_u8(b, (uint8_t)cl);
        imdb_buf_put(b, d->cols[i].name, cl);
        imdb_buf_put_u8(b, d->cols[i].type);
        if (d->cols[i].type == IMDB_T_ENUM || d->cols[i].type == IMDB_T_CHAR) imdb_buf_put_u16(b, d->cols[i].eid); /* F3g: its type's id in the scale's place; format 2: a CHAR's n (0: none) */
        else imdb_buf_put_u8(b, d->cols[i].scale);
    }
    imdb_buf_put_u16(b, d->ndeps);
    for (uint16_t i = 0; i < d->ndeps; i++) {
        imdb_buf_put_u8(b, d->deps[i].kind);
        imdb_buf_put_u32(b, d->deps[i].id);
    }
    imdb_buf_put_u32(b, d->text_len);
    imdb_buf_put(b, d->text, d->text_len);
}

int imdb_viewdef_decode(imdb_rd *r, imdb_viewdef **out, imdb_err *e)
{
    *out = NULL;
    imdb_viewdef *d = imdb_alloc(sizeof *d, e);
    if (!d) return e->code;
    imdb_err e2 = {0};
    d->id = imdb_rd_u32(r);
    if (imdb_rd_ident(r, d->name, &e2)) goto bad;
    d->ncols = imdb_rd_u16(r);
    if (r->err || !d->ncols || d->ncols > IMDB_MAX_COLS) goto bad;
    if (!(d->cols = imdb_alloc_array(d->ncols, sizeof *d->cols, e))) goto nomem;
    for (uint16_t i = 0; i < d->ncols; i++) {
        if (imdb_rd_ident(r, d->cols[i].name, &e2)) goto bad;
        d->cols[i].type = imdb_rd_u8(r);
        if (d->cols[i].type == IMDB_T_ENUM || d->cols[i].type == IMDB_T_CHAR) d->cols[i].eid = imdb_rd_u16(r); /* F3g; format 2: a CHAR's n */
        else d->cols[i].scale = imdb_rd_u8(r);
    }
    d->ndeps = imdb_rd_u16(r);
    if (r->err || d->ndeps > IMDB_MAX_VIEW_DEPS || d->ndeps > imdb_rd_left(r) / 5) goto bad;
    if (d->ndeps && !(d->deps = imdb_alloc_array(d->ndeps, sizeof *d->deps, e))) goto nomem;
    for (uint16_t i = 0; i < d->ndeps; i++) {
        d->deps[i].kind = imdb_rd_u8(r);
        d->deps[i].id = imdb_rd_u32(r);
    }
    d->text_len = imdb_rd_u32(r);
    if (r->err || !d->text_len || d->text_len > IMDB_MAX_VIEW_TEXT) goto bad;
    const uint8_t *tp = imdb_rd_bytes(r, d->text_len);
    if (!tp) goto bad;
    if (!(d->text = imdb_alloc((size_t)d->text_len + 1, e))) goto nomem;
    memcpy(d->text, tp, d->text_len);
    if (r->err || imdb_viewdef_check(d, &e2)) goto bad;
    *out = d;
    return IMDB_OK;
bad:
    imdb_viewdef_free(d);
    return imdb_fail(e, IMDB_ERR_CORRUPT, "view definition: malformed");
nomem:
    imdb_viewdef_free(d);
    return e->code;
}
