/* N1b: the engine's results and parameters to and from IMDBWIR1 (conv.h; docs/n1-design.md §4). */
#include "conv.h"

#include <stdio.h>
#include <string.h>

#include "../src/codec.h"
#include "../src/log.h"

/* the two tag spaces, side by side: the wire's numbering is its own contract, the engine's its codec's */
static const struct {
    uint8_t engine, wire;
} kTypes[] = {
    {IMDB_T_INT64, IMDBW_T_INT64},       {IMDB_T_DECIMAL, IMDBW_T_DECIMAL},         {IMDB_T_TEXT, IMDBW_T_TEXT},
    {IMDB_T_BOOL, IMDBW_T_BOOL},         {IMDB_T_TIMESTAMP, IMDBW_T_TIMESTAMP},     {IMDB_T_FLOAT64, IMDBW_T_FLOAT64},
    {IMDB_T_TIMESTAMPTZ, IMDBW_T_TIMESTAMPTZ}, {IMDB_T_DATE, IMDBW_T_DATE},         {IMDB_T_TIME, IMDBW_T_TIME},
    {IMDB_T_UUID, IMDBW_T_UUID},         {IMDB_T_BYTEA, IMDBW_T_BYTEA},             {IMDB_T_INTERVAL, IMDBW_T_INTERVAL},
    {IMDB_T_ENUM, IMDBW_T_ENUM},
    {IMDB_T_CHAR, IMDBW_T_TEXT}, /* format 2, slice 5: a CHAR(n) goes as a TEXT of VARCHAR length n, its padded value (no
                                  * wire type of its own yet: imdbw_engine_type_of finds TEXT's row first) */
};
_Static_assert(sizeof kTypes / sizeof *kTypes == (int)IMDB_T_LAST && (int)IMDBW_T_LAST + 1 == (int)IMDB_T_LAST,
               "every type, both ways (format 2: CHAR the engine's alone)");

uint8_t imdbw_type_of_engine(uint8_t t)
{
    for (size_t i = 0; i < sizeof kTypes / sizeof *kTypes; i++)
        if (kTypes[i].engine == t) return kTypes[i].wire;
    return IMDBW_T_NONE;
}

uint8_t imdbw_engine_type_of(uint8_t t)
{
    for (size_t i = 0; i < sizeof kTypes / sizeof *kTypes; i++)
        if (kTypes[i].wire == t) return kTypes[i].engine;
    return 0;
}

int imdbw_columns_of(const imdb_result *r, imdbw_msg *cols, imdb_err *e)
{
    memset(cols, 0, sizeof *cols);
    cols->type = IMDBW_COLUMNS;
    if (r->ncols < 1 || r->ncols > IMDBW_VALUES_MAX)
        return imdb_fail(e, IMDB_ERR_LIMIT, "a result of %u columns: 1 to %u go on the wire", r->ncols, IMDBW_VALUES_MAX);
    if (!(cols->cols = imdbw_alloc(r->ncols, sizeof *cols->cols))) return imdb_fail(e, IMDB_ERR_NOMEM, "wire: out of memory");
    cols->ncols = r->ncols;
    for (uint16_t i = 0; i < r->ncols; i++) {
        imdbw_col *c = &cols->cols[i];
        size_t nl = imdbw_utf8_fit((const uint8_t *)r->names[i], strnlen(r->names[i], sizeof r->names[i]), IMDBW_COLNAME_MAX);
        if (!nl) snprintf(c->name, sizeof c->name, "?column?"); /* PostgreSQL's name for a column with none */
        else memcpy(c->name, r->names[i], nl);
        c->type = imdbw_type_of_engine(r->ctype[i]);
        if (r->ctype[i] == IMDB_T_I2ARRAY) /* D42 #6: never sent (the engine's res_arrays keeps one out of a result) */
            return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "result column %u is a catalog array (int2vector, smallint[]): never sent", i + 1u);
        if (r->ctype[i] && !c->type) return imdb_fail(e, IMDB_ERR_STATE, "a result column of engine type %u", r->ctype[i]);
        if (r->cwide[i] && (c->type == IMDBW_T_INT64 || c->type == IMDBW_T_DECIMAL)) c->type = IMDBW_T_DECIMAL;
        if (c->type == IMDBW_T_DECIMAL) c->scale = r->cscale[i]; /* precision 0: not known (38 digits) */
        /* s101 (D40 #4): a base table's plain column's declared width, VARCHAR length or precision (the engine's cprec, set
         * alike by a describe and a run), each within what n1-design section 4 takes: PostgreSQL's int2, int4, varchar(n) and numeric(p,s) */
        uint16_t pc = r->cwide[i] ? 0 : r->cprec[i];
        if (pc && c->type == IMDBW_T_INT64 && (pc == 16 || pc == 32)) c->precision = pc;
        else if (pc && c->type == IMDBW_T_TEXT) c->precision = pc;
        else if (pc && c->type == IMDBW_T_DECIMAL && pc <= 38 && pc >= c->scale) c->precision = pc;
        if (c->type == IMDBW_T_ENUM) {
            const imdb_enumdef *d = r->clab[i];
            if (!d) return imdb_fail(e, IMDB_ERR_STATE, "a result's ENUM column %u without its labels", i + 1u);
            /* the labels the result's read point sees (an AS OF below an ADD VALUE: a prefix), not the type's today */
            uint16_t nlab = r->has_snap ? imdb_enumdef_count_at(d, r->snap) : d->n;
            if (!(c->labels = imdbw_alloc(nlab, sizeof *c->labels))) return imdb_fail(e, IMDB_ERR_NOMEM, "wire: out of memory");
            c->nlabels = nlab;
            for (uint16_t k = 0; k < nlab; k++)
                c->labels[k] = (imdbw_text){(const uint8_t *)d->text + d->off[k], d->off[k + 1] - d->off[k]};
        }
    }
    int ix = imdbw_cols_index(cols);
    if (ix) return ix == -2 ? imdb_fail(e, IMDB_ERR_NOMEM, "wire: out of memory")
                            : imdb_fail(e, IMDB_ERR_STATE, "a result's ENUM labels not as the wire takes them");
    return IMDB_OK;
}

int imdbw_value_of(const imdb_result *r, uint64_t row, uint16_t col, const imdbw_col *c, imdbw_value *v, imdb_err *e)
{
    const imdb_cell *cl = &r->cells[row * r->ncols + col];
    memset(v, 0, sizeof *v);
    uint8_t et = cl->v.type, wt = imdbw_type_of_engine(et);
    if (cl->null || cl->v.null) { /* a NULL of its column's type (or its own, under a column of none) */
        v->null = true;
        v->type = c->type ? c->type : wt;
        return IMDB_OK;
    }
    /* a DECIMAL: under its column, a SUM's INT64 column, or a column of no known type (SHOW HISTORY's rows: each value its
     * own type; a wide column's value or a SUM's a wide cell, an INT64 one past INT64 sent as a DECIMAL) */
    bool as_dec = (c->type == IMDBW_T_DECIMAL && (et == IMDB_T_INT64 || et == IMDB_T_DECIMAL)) ||
                  (c->type == IMDBW_T_NONE && (et == IMDB_T_DECIMAL || (et == IMDB_T_INT64 && cl->wide)));
    if (as_dec) {
        v->type = IMDBW_T_DECIMAL; /* a DECIMAL, or a top-level SUM's INT64 column (wide or not, one arm's 1) */
        v->scale = et == IMDB_T_DECIMAL ? cl->v.scale : 0;
        v->d = cl->wide ? cl->i128 : et == IMDB_T_DECIMAL ? imdb_dec_value(&cl->v) : (__int128)cl->v.i;
    } else {
        if (cl->wide) return imdb_fail(e, IMDB_ERR_STATE, "result column %u: a value past its type's range", col + 1u);
        v->type = wt;
        switch (et) {
        case IMDB_T_INT64:
        case IMDB_T_BOOL:
        case IMDB_T_TIMESTAMP:
        case IMDB_T_TIMESTAMPTZ:
        case IMDB_T_TIME: v->i = cl->v.i; break;
        case IMDB_T_DATE:
            if (cl->v.i < INT32_MIN || cl->v.i > INT32_MAX) return imdb_fail(e, IMDB_ERR_STATE, "a DATE past its range");
            v->day = (int32_t)cl->v.i;
            break;
        case IMDB_T_FLOAT64: {
            double d = imdb_f64_value(cl->v.i);
            memcpy(&v->f, &d, 8);
            break;
        }
        case IMDB_T_TEXT:
        case IMDB_T_CHAR: /* format 2: its padded bytes */
        case IMDB_T_BYTEA:
        case IMDB_T_UUID:
            v->s = cl->v.s;
            v->len = cl->v.len;
            break;
        case IMDB_T_INTERVAL:
            v->mon = cl->v.iv.mon;
            v->day = cl->v.iv.day;
            v->i = cl->v.i;
            break;
        case IMDB_T_ENUM: {
            const imdb_enumdef *d = r->clab[col];
            if (!d || cl->v.i < 0 || cl->v.i >= d->n)
                return imdb_fail(e, IMDB_ERR_STATE, "result column %u: an ENUM ordinal its labels lack", col + 1u);
            v->s = (const uint8_t *)d->text + d->off[cl->v.i];
            v->len = d->off[cl->v.i + 1] - d->off[cl->v.i];
            break;
        }
        case IMDB_T_I2ARRAY: /* D42 #6: by name (never in a result: res_arrays) */
            return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "result column %u: a catalog array (int2vector, smallint[]) is never sent", col + 1u);
        default: return imdb_fail(e, IMDB_ERR_STATE, "result column %u: a value of engine type %u", col + 1u, et);
        }
    }
    if (!imdbw_value_fits(c, v)) /* a cell its column does not take: the server's bug, never sent */
        return imdb_fail(e, IMDB_ERR_STATE, "result column %u: a value its column's type does not take", col + 1u);
    return IMDB_OK;
}

/* s88 (J): a result whose values may be TIMESTAMPTZs: a column of that type, or of no known type (res_zone's rule) */
static bool res_has_tz(const imdb_result *r)
{
    for (uint16_t c = 0; c < r->ncols; c++)
        if (r->ctype[c] == IMDB_T_TIMESTAMPTZ || !r->ctype[c]) return true;
    return false;
}

static void le32(uint8_t *q, uint32_t v) { q[0] = (uint8_t)v, q[1] = (uint8_t)(v >> 8), q[2] = (uint8_t)(v >> 16), q[3] = (uint8_t)(v >> 24); }

/* s88 (J): the offsets frame of rows r0 to r1 put before their ROWS frame, which begins at b's at0 and runs to its end:
 * b grown by the frame's length, the rows moved up, the frame written in their place (no block of its own) */
static int tz_frame_put(const imdb_result *r, uint64_t r0, uint64_t r1, uint8_t type, size_t at0, imdbw_buf *b, imdb_err *e)
{
    uint32_t n = 0;
    for (uint64_t i = r0 * r->ncols; i < r1 * r->ncols; i++) {
        const imdb_cell *cl = &r->cells[i];
        n += !cl->null && !cl->v.null && cl->v.type == IMDB_T_TIMESTAMPTZ;
    }
    size_t rl = b->len - at0, l = IMDBW_HEAD + 4u + 4u * (size_t)n;
    imdbw_put_u8(b, 0); /* l bytes: one, then 2 + n words */
    for (uint32_t i = 0; i < n + 2u; i++) imdbw_put_u32(b, 0);
    if (b->err)
        return b->nomem ? imdb_fail(e, IMDB_ERR_NOMEM, "wire: out of memory")
                        : imdb_fail(e, IMDB_ERR_LIMIT, "wire: a frame of offsets past what a reply holds");
    memmove(b->p + at0 + l, b->p + at0, rl);
    uint8_t *q = b->p + at0;
    le32(q, (uint32_t)(l - 4u)), q[4] = type, le32(q + 5, n), q += 9; /* IMDBWIR1's head (its type's and body's length) */
    for (uint64_t i = r0 * r->ncols; i < r1 * r->ncols; i++) {
        const imdb_cell *cl = &r->cells[i];
        if (!cl->null && !cl->v.null && cl->v.type == IMDB_T_TIMESTAMPTZ) le32(q, (uint32_t)cl->tz_off), q += 4;
    }
    return IMDB_OK;
}

/* a failure's buffer back to its frame's start, its error cleared and the frame's rows unsent (put_msg's rule: the ERROR
 * the caller writes next follows whole frames alone; before s88 a failed value left a ROWS frame part way) */
static int rows_cut(imdbw_buf *b, size_t at0, uint64_t *next, uint64_t r0, int rc)
{
    b->len = at0, b->err = b->nomem = false, *next = r0;
    return rc;
}

int imdbw_rows_of(const imdb_result *r, const imdbw_msg *cols, uint64_t *next, size_t target, uint8_t tz_frame, imdbw_buf *b,
                  imdb_err *e)
{
    if (b->err) /* an earlier frame in b torn (its allocation failed): nothing more, and nothing cleared (rows_cut) */
        return b->nomem ? imdb_fail(e, IMDB_ERR_NOMEM, "wire: out of memory") : imdb_fail(e, IMDB_ERR_STATE, "wire: a reply not written");
    bool tz = tz_frame && res_has_tz(r);
    while (*next < r->nrows && b->len < target) {
        size_t at0 = b->len;
        uint64_t r0 = *next;
        imdbw_rows w;
        imdbw_rows_begin(&w, b, cols);
        while (*next < r->nrows) {
            for (uint16_t c = 0; c < r->ncols; c++) {
                imdbw_value v;
                int rc = imdbw_value_of(r, *next, c, &cols->cols[c], &v, e);
                if (rc) return rows_cut(b, at0, next, r0, rc);
                imdbw_rows_value(&w, &v);
            }
            if (b->err) /* the buffer says which: memory, or a row past what a frame holds (each value fit its column) */
                return rows_cut(b, at0, next, r0, b->nomem ? imdb_fail(e, IMDB_ERR_NOMEM, "wire: out of memory")
                                : imdb_fail(e, IMDB_ERR_LIMIT, "row %llu: more than a frame holds", (unsigned long long)*next + 1));
            ++*next;
            if (imdbw_rows_len(&w) >= target) break;
        }
        imdbw_rows_end(&w);
        if (b->err)
            return rows_cut(b, at0, next, r0, b->nomem ? imdb_fail(e, IMDB_ERR_NOMEM, "wire: out of memory")
                                                       : imdb_fail(e, IMDB_ERR_STATE, "wire: a ROWS frame not written"));
        if (tz && tz_frame_put(r, r0, *next, tz_frame, at0, b, e)) return rows_cut(b, at0, next, r0, e->code);
    }
    return IMDB_OK;
}

void imdbw_done_of(const imdb_result *r, imdbw_msg *d)
{
    memset(d, 0, sizeof *d);
    d->type = IMDBW_DONE;
    size_t n = imdbw_utf8_fit((const uint8_t *)r->status, strnlen(r->status, sizeof r->status), IMDBW_STATUS_MAX);
    d->status = (imdbw_text){(const uint8_t *)r->status, (uint32_t)n};
    d->count = r->has_count ? r->count : r->nrows;
    if ((d->has_read = r->has_snap)) {
        d->read_commit = r->snap;
        memcpy(d->read_hash, r->head, 32);
        memcpy(d->digest, r->digest, 32);
        d->lake_commit = r->lake_seq;
        memcpy(d->lake_manifest, r->lake_manifest, 32);
        memcpy(d->db_id, r->db_id, 16);
        d->own = r->snap_own;
    }
    if ((d->has_write = r->has_commit)) { /* the statement's own commit (imdb_result.commit: never a maintenance one) */
        d->write_commit = r->commit;
        memcpy(d->write_hash, r->commit_hash, 32);
    }
}

int imdbw_param_of(const imdbw_value *w, imdb_value *out, imdb_err *e)
{
    memset(out, 0, sizeof *out);
    if (!imdbw_value_ok(w)) return imdb_fail(e, IMDB_ERR_INVALID, "a parameter outside its type's rules");
    out->type = imdbw_engine_type_of(w->type);
    if (w->null) {
        out->null = true; /* its type kept (0: none, which the engine refuses where a type is wanted) */
        return IMDB_OK;
    }
    switch (w->type) {
    case IMDBW_T_INT64:
    case IMDBW_T_BOOL:
    case IMDBW_T_TIMESTAMP:
    case IMDBW_T_TIMESTAMPTZ:
    case IMDBW_T_TIME: out->i = w->i; break;
    case IMDBW_T_DATE: out->i = w->day; break;
    case IMDBW_T_FLOAT64: {
        double d;
        memcpy(&d, &w->f, 8);
        out->i = imdb_f64_key(d);
        break;
    }
    case IMDBW_T_DECIMAL:
        out->scale = w->scale;
        imdb_dec_set(out, w->d, w->d < INT64_MIN || w->d > INT64_MAX); /* the narrow form when it fits, as xval_param */
        break;
    case IMDBW_T_TEXT:
    case IMDBW_T_BYTEA:
    case IMDBW_T_UUID:
        out->s = w->s;
        out->len = w->len;
        break;
    case IMDBW_T_INTERVAL: imdb_iv_set(out, w->mon, w->day, w->i); break;
    default: /* ENUM: a label, which the engine binds only once N1b's rule is in */
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "an ENUM parameter by its label: not yet (send NULL, or the statement's text)");
    }
    return IMDB_OK;
}
