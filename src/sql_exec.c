/* SQL executor: binding, the three read paths, cross-checking, DML, admin. */
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <strings.h>
#include <time.h>

#include "cpu.h"
#include "csv.h"
#include "db_internal.h"
#include "fsio.h"
#include "fsum.h"
#include "lake.h"
#include "oidx.h"
#include "repl.h"
#include "sha256.h"
#include "sql_internal.h"
#include "tz.h"

/* ---- results ---------------------------------------------------------------- */

void imdb_session_init(imdb_session *s, imdb_db *db)
{
    memset(s, 0, sizeof *s);
    s->db = db;
    atomic_init(&s->cancel, false);
    atomic_init(&s->cancel_hold, false);
}

_Static_assert(ATOMIC_BOOL_LOCK_FREE == 2, "the cancel flag is set from a signal handler: it must be lock-free");

void imdb_session_cancel(imdb_session *s) { atomic_store_explicit(&s->cancel, true, memory_order_relaxed); }

void imdb_session_cancel_held(imdb_session *s, bool on)
{
    atomic_store(&s->cancel_hold, on); /* (seq_cst: the statement's start clears cancel, then reads this) */
    if (on) atomic_store(&s->cancel, true);
}

static void prep_all_free(imdb_session *ss); /* P2 S9 */
static void guc_end(imdb_session *s, bool commit); /* s102 */
static void gset_take(const imdb_session *s, imdb_settings *g); /* s107 */
static int pas_find(const char *name); /* s109 */
static void seq_reserve_end(imdb_db *db); /* s117 part B: below, beside imdb_execute */

void imdb_session_close(imdb_session *s)
{
    if (s->txn.open) {
        imdb_txn_rollback(s->db, &s->txn);
        if (s->db->seq_past) { /* s117 part B: its block (a client gone) drew past a reserve: a commit of the marks alone */
            imdb_op_enter(s->db);
            seq_reserve_end(s->db);
            imdb_op_leave(s->db);
        }
    }
    guc_end(s, false); /* s102: its block's settings levels, and the offset zones only they held */
    struct imdb_tz *cur_own = s->zone_own, *start_own = s->start.zone_own; /* s107: the start's may be another */
    s->start.zone_own = NULL;
    if (start_own && start_own != cur_own) {
        imdb_tz_free(start_own);
        imdb_free(start_own);
    }
    prep_all_free(s); /* P2 S9 */
    imdb_free(s->seqcur); /* F2a-2 */
    s->seqcur = NULL;
    s->nseqcur = s->capseqcur = 0;
    if (s->zone_own) { /* s97 (D40 #20) */
        if (s->zone == s->zone_own) s->zone = NULL, s->zone_name[0] = 0;
        imdb_tz_free(s->zone_own);
        imdb_free(s->zone_own);
        s->zone_own = NULL;
    }
}

void imdb_result_init(imdb_result *r)
{
    memset(r, 0, sizeof *r);
    imdb_buf_init(&r->text);
    imdb_buf_init(&r->notes); /* s97 */
}

void imdb_result_free(imdb_result *r)
{
    if (r->cells) imdb_wipe(r->cells, (size_t)(r->caprows * r->ncols) * sizeof *r->cells); /* result values */
    imdb_free(r->cells);
    for (uint16_t c = 0; c < IMDB_MAX_COLS + 4; c++) imdb_enumdef_free(r->clab[c]); /* F3g */
    imdb_buf_wipe_free(&r->text);
    imdb_buf_free(&r->notes); /* s97: a name of the catalog's alone, no value */
    r->nnotes = 0;
    memset(r, 0, sizeof *r);
}

/* s97 (D40 #27): a notice PostgreSQL sends with this statement (a DROP ... IF EXISTS of nothing, CASCADE's dependents, a
 * VACUUM's skip), its detail (NULL: none): kept in the result for the v3 front end (srv.c put_result), at most
 * IMDB_MAX_NOTICES (past them dropped: a statement's own names bound them), a message cut at 255 bytes and a detail at
 * 1023, on a character; a failed append leaves the result without it (a notice is advice: the statement's answer stands).
 * Catalog names alone, never a row's value (the error messages' rule) */
static void res_notice(imdb_result *r, bool warning, const char *detail, const char *fmt, ...) __attribute__((format(printf, 4, 5)));
static void res_notice(imdb_result *r, bool warning, const char *detail, const char *fmt, ...)
{
    if (r->nnotes >= IMDB_MAX_NOTICES || r->notes.err) return;
    char m[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(m, sizeof m, fmt, ap);
    va_end(ap);
    size_t n = strlen(m), d = detail ? strlen(detail) : 0, bad;
    if (d > 1023) d = 1023;
    while (n && !imdb_utf8_valid((const uint8_t *)m, n, &bad)) n--;
    while (d && !imdb_utf8_valid((const uint8_t *)detail, d, &bad)) d--;
    imdb_buf_put_u8(&r->notes, warning ? 1 : 0);
    imdb_buf_put(&r->notes, m, n);
    imdb_buf_put_u8(&r->notes, 0);
    if (d) imdb_buf_put(&r->notes, detail, d);
    imdb_buf_put_u8(&r->notes, 0);
    if (!r->notes.err) r->nnotes++;
}

static int res_cols(imdb_result *r, uint16_t n)
{
    r->ncols = n;
    r->has_rows = true;
    return IMDB_OK;
}

static imdb_cell *res_row(imdb_result *r, imdb_err *e)
{
    /* the result's own cap (limits.h): a statement never takes the process's memory with it */
    uint64_t cap = r->byte_cap ? r->byte_cap : IMDB_MAX_RESULT_BYTES;
    uint64_t rows = r->nrows == r->caprows ? (r->caprows ? 2 * r->caprows : 64) : r->caprows; /* as allocated */
    if (r->text.err == IMDB_ERR_LIMIT || rows * r->ncols * sizeof(imdb_cell) + r->text.cap > cap) {
        imdb_fail(e, IMDB_ERR_LIMIT, "result over its cap of %llu bytes after %llu rows: narrow it, or add LIMIT",
                  (unsigned long long)cap, (unsigned long long)r->nrows);
        return NULL;
    }
    if (r->nrows == r->caprows) {
        uint64_t nc = r->caprows ? r->caprows * 2 : 64;
        imdb_cell *c = imdb_realloc_array(r->cells, r->caprows * r->ncols, nc * r->ncols, sizeof *c, e);
        if (!c) return NULL;
        r->cells = c;
        r->caprows = nc;
    }
    imdb_cell *row = &r->cells[r->nrows * r->ncols];
    memset(row, 0, sizeof *row * r->ncols);
    r->nrows++;
    return row;
}

/* TEXT is copied into the result; the pointer is fixed up by res_finish. */
static void res_put(imdb_result *r, imdb_cell *c, const imdb_value *v)
{
    if (v->null) {
        c->null = true;
        c->v.type = v->type;
        c->v.scale = v->scale;
        return;
    }
    c->v = *v;
    if (v->type == IMDB_T_DECIMAL && v->wide) { /* F3e: a wide column's value read as a SUM's is: the cell's i128 */
        c->wide = true;
        c->i128 = imdb_dec_value(v);
        return;
    }
    if (imdb_type_bytes(v->type)) {
        c->v.i = (int64_t)r->text.len;
        c->v.s = NULL;
        uint64_t cap = r->byte_cap ? r->byte_cap : IMDB_MAX_RESULT_BYTES;
        uint64_t cells = r->caprows * r->ncols * sizeof *r->cells;
        if (cells > cap) r->text.err = IMDB_ERR_LIMIT;
        else if (imdb_buf_reserve_limit(&r->text, v->len, (size_t)(cap - cells)))
            imdb_buf_put(&r->text, v->s, v->len);
    }
}

static void res_put_int(imdb_result *r, imdb_cell *c, int64_t x)
{
    imdb_value v = {.type = IMDB_T_INT64, .i = x};
    res_put(r, c, &v);
}

static void res_put_str(imdb_result *r, imdb_cell *c, const char *s)
{
    imdb_value v = {.type = IMDB_T_TEXT, .s = (const uint8_t *)s, .len = (uint32_t)strlen(s)};
    res_put(r, c, &v);
}

static int res_finish(imdb_result *r, imdb_err *e)
{
    if (r->text.err == IMDB_ERR_LIMIT)
        return imdb_fail(e, IMDB_ERR_LIMIT, "result over its cap of %llu bytes after %llu rows: narrow it, or add LIMIT",
                         (unsigned long long)(r->byte_cap ? r->byte_cap : IMDB_MAX_RESULT_BYTES),
                         (unsigned long long)r->nrows);
    if (imdb_buf_check(&r->text, e)) return e->code;
    for (uint64_t i = 0; i < r->nrows * r->ncols; i++)
        if (imdb_type_bytes(r->cells[i].v.type) && !r->cells[i].null)
            r->cells[i].v.s = r->text.p ? r->text.p + r->cells[i].v.i : (const uint8_t *)"";
    return IMDB_OK;
}

/* P2: each TIMESTAMPTZ cell's offset in the session's zone, once a result (the renderer may run after the statement, and
 * holds no zone), through the statement's span cache: cells in time order read the transitions once a span */
static void res_zone(imdb_result *r, imdb_xenv *env)
{
    bool any = false;
    for (uint16_t c = 0; c < r->ncols && !any; c++) any = r->ctype[c] == IMDB_T_TIMESTAMPTZ || !r->ctype[c];
    if (!any || !r->cells) return;
    for (uint64_t i = 0; i < r->nrows * r->ncols; i++) {
        imdb_cell *cl = &r->cells[i];
        if (cl->v.type == IMDB_T_TIMESTAMPTZ && !cl->null && !cl->v.null) cl->tz_off = imdb_x_tz_off(env, env->zone, cl->v.i);
    }
}

/* F3g: the labels of each ENUM column of the result a statement hands out, copied once (its cells keep ordinals): a
 * column's type id is its binding's (ceid), else its cells' (a result no binding typed: RETURNING's), one id a column */
static int res_labels(imdb_result *r, const imdb_db *db, imdb_err *e)
{
    for (uint16_t c = 0; c < r->ncols && c < IMDB_MAX_COLS + 4; c++) {
        if (r->ctype[c] && r->ctype[c] != IMDB_T_ENUM) continue; /* typed by its binding, another type: no cell to read */
        uint32_t id = r->ctype[c] == IMDB_T_ENUM ? r->ceid[c] : 0;
        for (uint64_t i = 0; i < r->nrows; i++) {
            const imdb_cell *cl = &r->cells[i * r->ncols + c];
            if (cl->null || cl->v.null || cl->v.type != IMDB_T_ENUM) continue;
            if (id && cl->v.eid != id) return imdb_fail(e, IMDB_ERR_STATE, "a result column of two ENUM types");
            id = cl->v.eid;
        }
        const imdb_enumdef *d = id ? imdb_enum_def(db, id) : NULL;
        if (id && !d) return imdb_fail(e, IMDB_ERR_STATE, "a result's ENUM column of no type");
        if (d && !r->clab[c] && imdb_enumdef_copy(d, &r->clab[c], e)) return e->code;
    }
    return IMDB_OK;
}

/* D42 #6 (catalog arrays, stage 1; the coordinator's 17:3x (a), (b)): a result a statement hands out (a run's, a describe's,
 * COPY's query's) holds no catalog array (int2vector, smallint[]), so none reaches the C API's result, the CLI, the wire
 * (conv.c), the PostgreSQL front end or a driver: under SELECT * each is left out (PostgreSQL's * shows them; P3's
 * SELECT * FROM pg_index and pg_constraint answer as before), a column naming or computing one is refused by name.
 * Inside a statement they flow (a derived table's, a CTE's rows). A star with nothing but arrays is the refusal too
 * (no result of no column) */
static int res_arrays(const sql_stmt *st, imdb_result *r, imdb_err *e)
{
    uint16_t nc = r->ncols, kt = 0;
    bool keep[IMDB_MAX_COLS + 4];
    if (nc > IMDB_MAX_COLS + 4) return IMDB_OK; /* (never: a result's columns fit its arrays) */
    for (uint16_t c = 0; c < nc; c++) kt += (keep[c] = r->ctype[c] != IMDB_T_I2ARRAY);
    if (kt == nc) return IMDB_OK;
    for (uint16_t c = 0; c < nc; c++)
        if (!keep[c] && (!st || !st->star || !kt))
            return imdb_fail_c(e, IMDB_ERR_UNSUPPORTED, IMDB_COND_DATATYPE_MISMATCH, "result column %s is a %s: its text is a "
                               "later step (read its elements: a[i])", r->names[c], imdb_type_name(r->ctype[c]));
    for (uint64_t i = 0; i < r->nrows; i++) { /* each row's kept cells moved down (a destination never past its source) */
        uint16_t o = 0;
        for (uint16_t c = 0; c < nc; c++)
            if (keep[c]) r->cells[i * kt + o++] = r->cells[i * nc + c];
    }
    uint16_t o = 0;
    for (uint16_t c = 0; c < nc; c++) {
        if (!keep[c]) continue;
        if (o != c) {
            memcpy(r->names[o], r->names[c], sizeof r->names[o]);
            r->ctype[o] = r->ctype[c], r->cscale[o] = r->cscale[c], r->ceid[o] = r->ceid[c], r->corel[o] = r->corel[c];
            r->catt[o] = r->catt[c], r->cprec[o] = r->cprec[c], r->cwide[o] = r->cwide[c], r->clab[o] = r->clab[c];
            r->clab[c] = NULL; /* (an array's is none: moved, never twice owned) */
        }
        o++;
    }
    r->ncols = kt;
    return IMDB_OK;
}

static void res_name(imdb_result *r, uint16_t i, const char *n) { snprintf(r->names[i], sizeof r->names[i], "%s", n); }

/* E4: the builders above, for sql_info.c's catalog views */
imdb_cell *imdb_sres_row(imdb_result *r, imdb_err *e) { return res_row(r, e); }
void imdb_sres_put(imdb_result *r, imdb_cell *c, const imdb_value *v) { res_put(r, c, v); }
int imdb_sres_finish(imdb_result *r, imdb_err *e) { return res_finish(r, e); }

/* ---- execution context -------------------------------------------------------- */

typedef struct xrset { /* P2 S4: a nested SELECT's rows, read as a table by its name (rset_prepare) */
    char name[IMDB_MAX_IDENT + 1];
    imdb_table *t; /* its pseudo table: a schema alone */
    imdb_result r;
    bool deferred; /* P2 S4b: an expression's, which read a column of its enclosing statement before that one had
                    * bound: decided at the bind (bind_corr), then computed per row; P2 S11: every expression's in a
                    * SELECT, unrun until a row needs it */
    bool with;     /* P2 S11: a WITH's (or WITH RECURSIVE's working rows): visible by its name to nested SELECTs */
} xrset;

/* N (s91): the row set of a chain's steps so far (IMPL.md): its pseudo table first, then each column's origin, the
 * relation it came from and its name there. Its schema's name begins with \x01 and its columns are named \x1f<n>: no
 * identifier spells either, so a lookup by schema name fails loudly; join_col resolves (qualifier, name) through the
 * origins (chain_of) */
typedef struct chain_table {
    imdb_table t;
    char rel[IMDB_MAX_COLS][IMDB_MAX_IDENT + 1];
    char col[IMDB_MAX_COLS][IMDB_MAX_IDENT + 1];
} chain_table;

static const chain_table *chain_of(const imdb_table *t)
{
    return t && t->s.name[0] == '\x01' ? (const chain_table *)(const void *)t : NULL;
}

/* f2keys K4: UPDATE ... FROM's and DELETE ... USING's keyless target t, its versions the source join's pairs read, one a row
 * of the join's result in its order (join_materialize fills it; exec_join_write writes each by it) */
typedef struct vid0hold {
    const imdb_table *t;
    uint64_t *v;
    uint64_t n, cap;
} vid0hold;

typedef struct xctx {
    vid0hold *vid0; /* f2keys K4: set by exec_join_write for a keyless target, passed to its source's run alone (run_nested) */
    imdb_session *ss;
    imdb_db *db;
    const char *sql;
    const imdb_value *params;
    uint32_t nparams;
    void **allocs;
    uint32_t nallocs, capallocs;
    imdb_buf row_text; /* reusable copies of one UPDATE/upsert row's TEXT, stable through its write */
    imdb_salts salts; /* the statement's (db.h): wiped by xfree, the one exit */
    bool autocommit;  /* P2 S10: the statement runs in its own transaction (COPY ... BATCH commits as it goes) */
    imdb_xnode *xn;   /* the statement's trees bound (xbind), parallel to st->ex; NULL until one is */
    const sql_stmt *st;
    const sql_stmt *chain_st; /* N (s91): a FROM of three or more relations while its steps run (x->st a step's copy) */
    const bool *jkeep[2];     /* N slice 2a: a chain step's sides' kept columns (exec_chain's rule; NULL: every one), read and */
    bool jkeep_set;           /* cleared by exec_join first (one keep computation, never a second walk) */
    bool fb[IMDB_MAX_PREDICATES]; /* WHERE's plain conjuncts that fell back to residuals (falls_back) */
    uint64_t ticks, next_check;   /* rows passed, and the count at the next check (R1: xcheck) */
    uint64_t tested, row_limit;   /* rows tested and SET statement_row_limit (D8 #4: xtested) */
    uint64_t deadline_ns;         /* CLOCK_MONOTONIC: the statement's timeout; 0: none */
    uint64_t deadline_ms;         /* N1e stage two: that timeout's milliseconds, and whether a role's cap set it (the message) */
    bool deadline_cap, row_cap;   /* (row_cap: the row limit a role's cap) */
    bool checks;                  /* false for what runs to its end: COMMIT and the physical statements */
    imdb_xenv env;                /* P2 S1: the evaluator's view of the statement (xenv_check) */
    imdb_xarena arena;            /* P2 S1: computed TEXT, freed by xfree (the one exit) */
    char vpath[80];               /* select_vids' path: an UPDATE's or DELETE's result's (P1 Q1) */
    xrset *own;                   /* P2 S4: the row sets this statement made (xfree frees their results) */
    uint8_t nown;
    const xrset *vis[IMDB_MAX_SUBQUERIES * IMDB_MAX_SUBQUERY_DEPTH + IMDB_MAX_VIEW_REFS]; /* the row sets it reads by
                                                                     * name: its own, an outer statement's, its views' */
    uint8_t nvis;
    /* P2 S4b: correlated subqueries. A nested SELECT of an expression runs with up, the statement directly around it;
     * upscope, the scope that statement bound the expression in (NULL during its rset_prepare, which runs this one
     * first: a name not found then defers it); upv, the row of it this run computes for (NULL in the bind-only
     * pass: its columns are typed NULLs). A derived table or a CTE has no up (LATERAL is a later step). */
    const struct xctx *up;
    imdb_param_desc *dpar; /* N2a: a describe's parameters (NULL: a run's): each $n's type, set by its first deciding use */
    uint16_t ndpar;
    const struct sql_ptype *pdecl; /* format 2: a run's prepared statement's declared types (npdecl), a TEXT $n a TEXT beside a
                                    * CHAR (PostgreSQL's p(text)); NULL: none */
    uint16_t npdecl;
    const imdb_value *ddecl; /* N2a: a describe's declared $n (PREPARE p (types), imdb_prepare_ex): a value of its declared
                              * type (type 0: none declared), bound as a run's value of that type would be, for the run's verdict */
    struct xctx *root; /* E4: the statement's outermost context (NULL in that one): where its catalog views are built, once
                        * a statement at a read point, whatever nested runs read them */
    const struct xscope *upscope;
    const imdb_value *upv;
    bool deferred;                /* a name was not found while upscope was NULL */
    bool probe;                   /* the bind-only pass: binds, types the result, runs nothing */
    bool presence;                /* P2 S11: EXISTS' run: whether a row qualifies (presence_ok), no item computed */
    bool noxc;                    /* F2a-2: it calls nextval or setval: one plan runs (a second would hand out values again) */
    bool own_limit;               /* P2 S11: this plan hit a limit on its own work (xc_own): its join's build over the cap
                                   * (join_charge), the row limit (xtested; the memo spares a second plan the runs the
                                   * first made); a nested run's carried out (run_nested) */
    uint64_t ceil0;               /* P2 S11: the memory ceiling's refusals when this plan began (xc_begin): one since is the
                                   * plan's own (its memory: a hash join's build side, another plan's the other side) */
    bool asp[IMDB_MAX_PREDICATES]; /* WHERE's conjuncts made plain predicates from a value around it (corr_pred) */
    bool corr_rowonly;            /* a correlated subquery stands outside an aggregate in the SELECT list or ORDER
                                   * BY: it needs each row, so the statement must return plain rows */
    uint16_t noref;               /* the enclosing row's columns this run read, in order of first use */
    uint16_t oref[2 * IMDB_MAX_COLS];
    struct xcorr *corr;           /* this statement's correlated subqueries, one per nested SELECT (NULL: none) */
    imdb_result *probe_r;         /* the bind-only pass's result: its columns typed, no row (probe_types) */
    const sql_stmt *ivban_st;     /* F3f: a window statement's copy (exec_window): its first ivban_ndist items its
                                   * DISTINCT's, the items ivban_win marks its windows' keys; iv_items_ok refuses
                                   * an INTERVAL among them at the copy's binding */
    uint16_t ivban_ndist;
    uint64_t ivban_win;           /* a bit an item (IMDB_MAX_COLS: 64) */
    bool wceil;                   /* P2 S8: a write set the memory ceiling for its reading (wceil_set) */
    bool nested;                  /* P2 S15: a nested SELECT's run (run_nested): never a releasing one, and while one runs
                                   * the statement around it holds row pointers into its own segments */
    bool release;                 /* P2 S15 (O3's first step): this run's path lets each image go as it leaves the
                                   * segment while the cache is over its budget (exec_select's allow-list) */
    uint8_t vdepth;               /* P2 S7: the views expanded around this run (expand_view: IMDB_MAX_VIEW_DEPTH) */
    struct xdeps *deps;           /* P2 S7: CREATE VIEW's probe and replay's re-bind: the tables and views read */
    const imdb_table *grow_t;     /* an ADD COLUMN's check (alter_add_views): t counted one column wider by every join */
    uint64_t vat;                 /* N slice 2a: VERIFY's re-bind: the view's commit, where format 1's 64-column join rule is
                                   * measured (its base tables' columns then); 0: the catalog as it stands (CREATE, replay) */
    bool vbind;                   /* N slice 2a: inside a view's probe or re-bind (CREATE VIEW, replay, VERIFY), the views it reads
                                   * too (expand_view clears deps, never this): its joins within format 1's 64 columns */
    xrset *vown[IMDB_MAX_VIEW_REFS]; /* P2 S7: the views this run expanded, each a row set read by its name, */
    struct sql_stmt *vst[IMDB_MAX_VIEW_REFS]; /* its statement parsed from its text (xfree frees both) */
    uint8_t nvown, nvst;
} xctx;

enum { TICK_ROWS = 4096 }; /* rows between two looks at the clock and the cancel flag: tens of microseconds of work */

static uint64_t mono_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

/* R1: the session cancelled the statement, or its deadline passed. A timeout depends on time, so on the machine and on
 * where versions live; nothing derived depends on it: a cancelled statement fails like any failed one, and leaves
 * nothing behind (its savepoint undoes its writes) */
static int xcheck(xctx *x, imdb_err *e)
{
    x->next_check = x->ticks + TICK_ROWS;
    imdb_stats_tick(x->db, false); /* P1 M1: a long statement still reports (at most once a second) */
    /* group commit: a pending group older than its bound made durable mid-statement (the statement's own reads are
     * at their snapshot: the sync changes no state); its failure stops the handle and this statement */
    if (x->db->group_last && imdb_group_tick(x->db, imdb_group_age_us(), e)) return e->code;
    if (!x->checks) return IMDB_OK;
    if (atomic_load_explicit(&x->ss->cancel, memory_order_relaxed))
        return imdb_fail(e, IMDB_ERR_CANCELLED, "statement cancelled");
    if (x->deadline_ns && mono_ns() >= x->deadline_ns)
        return imdb_fail(e, IMDB_ERR_CANCELLED, "statement timeout: it ran past %llu ms (%s)", (unsigned long long)x->deadline_ms,
                         x->deadline_cap ? "the server's cap for a role, --role-statement-timeout" : "SET statement_timeout");
    return IMDB_OK;
}

/* P2 S1: xcheck for the evaluator (imdb_xenv), which knows no xctx */
/* P2: a zone by name for the evaluator: the handle's table (loaded once, outside the statement's ceiling) */
static int xenv_zone(void *ctx, const uint8_t *name, uint32_t len, const struct imdb_tz **out, imdb_err *e)
{
    const xctx *x = ctx;
    return imdb_db_zone(x->db, (const char *)name, len, out, e);
}

static int xenv_check(void *ctx, imdb_err *e)
{
    return xcheck((xctx *)ctx, e);
}

/* F2a-2: a sequence's definition from its options as written, PostgreSQL's defaults where none is given: INCREMENT 1,
 * MINVALUE 1 (descending: the type's least), MAXVALUE the type's greatest (descending: -1), START the end it begins at */
/* F2a-2: column c a GENERATED ALWAYS identity */
static bool col_always(const imdb_table *t, uint16_t c)
{
    if (!t->hist.nvers) return false;
    return t->hist.tcol[t->hist.vers[t->hist.nvers - 1].pos[c]].cclock == IMDB_DEFK_IDENTITY_ALWAYS;
}

static int seqdef_from(const sql_seqopt *o, const char *name, uint8_t width, imdb_seqdef *d, imdb_err *e)
{
    memset(d, 0, sizeof *d);
    snprintf(d->name, sizeof d->name, "%s", name);
    d->width = width;
    int64_t lo = width == 16 ? INT16_MIN : width == 32 ? INT32_MIN : INT64_MIN;
    int64_t hi = width == 16 ? INT16_MAX : width == 32 ? INT32_MAX : INT64_MAX;
    d->inc = o->has_inc ? o->inc : 1;
    if (!d->inc) return imdb_fail(e, IMDB_ERR_INVALID, "sequence %s: INCREMENT must not be zero", name);
    d->min = o->has_min ? o->min : d->inc > 0 ? 1 : lo;
    d->max = o->has_max ? o->max : d->inc > 0 ? hi : -1;
    d->start = o->has_start ? o->start : d->inc > 0 ? d->min : d->max;
    return IMDB_OK;
}

/* ---- F2a-2: sequences: nextval through the engine, the session's currval and lastval (design.md §5, Sequences) ---- */
struct imdb_seqcur {
    uint32_t id;
    int64_t v;
};

static int seqcur_set(imdb_session *ss, uint32_t id, int64_t v, imdb_err *e)
{
    uint32_t lo = 0, hi = ss->nseqcur;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (ss->seqcur[mid].id < id) lo = mid + 1;
        else hi = mid;
    }
    if (lo == ss->nseqcur || ss->seqcur[lo].id != id) {
        if (ss->nseqcur == ss->capseqcur) {
            uint32_t nc = ss->capseqcur ? ss->capseqcur * 2 : 4;
            struct imdb_seqcur *n = imdb_realloc_array(ss->seqcur, ss->capseqcur, nc, sizeof *n, e);
            if (!n) return e->code;
            ss->seqcur = n;
            ss->capseqcur = nc;
        }
        memmove(&ss->seqcur[lo + 1], &ss->seqcur[lo], (ss->nseqcur - lo) * sizeof *ss->seqcur);
        ss->seqcur[lo].id = id;
        ss->nseqcur++;
    }
    ss->seqcur[lo].v = v;
    ss->has_lastval = true;
    ss->lastval = v;
    return IMDB_OK;
}

static int x_nextval(xctx *x, imdb_sequence *s, int64_t *v, imdb_err *e)
{
    if (imdb_seq_next(x->db, s, v, e)) return e->code;
    return seqcur_set(x->ss, s->d.id, *v, e);
}

/* a sequence by the name a string gives (folded as an identifier is) */
static int seq_named(xctx *x, const uint8_t *s, uint32_t len, imdb_sequence **out, imdb_err *e)
{
    char nm[IMDB_MAX_IDENT + 1];
    if (!len || len > IMDB_MAX_IDENT) return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_TABLE, "no sequence of that name");
    for (uint32_t i = 0; i < len; i++) nm[i] = (char)(s[i] >= 'A' && s[i] <= 'Z' ? s[i] + 32 : s[i]);
    nm[len] = 0;
    *out = imdb_seq_by_name(x->db, nm);
    if (!*out) return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_TABLE, "no sequence %s", nm);
    return IMDB_OK;
}

/* N2a slice 3a: the access mode this session's statement runs under: its block's, or an autocommit statement's the
 * session's default (default_transaction_read_only) */
static bool ro_now(const imdb_session *ss) { return ss->txn.open ? ss->txn.ro : ss->default_ro; }

static int xenv_seqfn(void *ctx, uint8_t fn, const imdb_xval *a, uint8_t nargs, imdb_xval *out, imdb_err *e)
{
    xctx *x = ctx;
    memset(out, 0, sizeof *out);
    out->type = IMDB_T_INT64;
    /* N1e: no sequence privileges yet: an enforced session's explicit nextval, currval, setval and lastval are a
     * superuser's (an IDENTITY's or a SERIAL's value in an INSERT is the engine's: seq_fill, never this) */
    if (x->ss->enforce && !imdb_role_superuser(&x->db->rc, x->ss->role))
        return imdb_fail(e, IMDB_ERR_PRIVILEGE, "permission denied for sequence functions: a superuser's");
    if (fn == FN_LASTVAL) {
        if (!x->ss->has_lastval) return imdb_fail(e, IMDB_ERR_STATE, "lastval: no nextval in this session yet");
        out->i = x->ss->lastval;
        return IMDB_OK;
    }
    imdb_sequence *s;
    if (seq_named(x, a[0].s, a[0].len, &s, e)) return e->code;
    if (fn == FN_CURRVAL) {
        for (uint32_t k = 0; k < x->ss->nseqcur; k++)
            if (x->ss->seqcur[k].id == s->d.id) {
                out->i = x->ss->seqcur[k].v;
                return IMDB_OK;
            }
        return imdb_fail(e, IMDB_ERR_STATE, "currval of sequence %s: no nextval of it in this session yet", s->d.name);
    }
    if (ro_now(x->ss)) /* N2a slice 3a: after the sequence's name (PostgreSQL's order: 42P01, then 25006) */
        return imdb_fail(e, IMDB_ERR_READ_ONLY, "cannot execute %s() in a read-only transaction",
                         fn == FN_NEXTVAL ? "nextval" : "setval");
    if (fn == FN_NEXTVAL) {
        int64_t v;
        if (x_nextval(x, s, &v, e)) return e->code;
        out->i = v;
        return IMDB_OK;
    }
    if (!x->autocommit) /* SETVAL: a commit of setvals (log.h), never inside a transaction */
        return imdb_fail(e, IMDB_ERR_STATE, "setval commits on its own: run it outside a transaction");
    if (imdb_seq_set(x->db, s, (int64_t)a[1].i, nargs < 3 || a[2].i != 0, e)) return e->code;
    out->i = a[1].i;
    return IMDB_OK;
}

static int xenv_subq(void *ctx, uint16_t k, const imdb_value *row, imdb_xval *out, const imdb_xset **set, imdb_err *e);

/* D8 #4, the work limit: n more rows tested, each a row reaching a table's sink (visible, past every bound predicate,
 * before WHERE's trees), a pair a join forms (both sides past their predicates, or a LEFT row without a match), or a
 * match the fast aggregate sums without a sink. Every path and every placement of the versions tests the same rows
 * (eviction is invisible: so is this limit), and each plan counts from zero (cross_check's second too). Unlike the
 * deadline it depends on nothing but the statement and the data, so it trips at the same row on every copy. */
static int xtested(xctx *x, uint64_t n, imdb_err *e)
{
    x->tested += n;
    if (!x->row_limit || x->tested <= x->row_limit || !x->checks) return IMDB_OK;
    x->own_limit = true; /* P2 S11: a second plan, the memo's runs spared, may stop short of it (xc_own) */
    return imdb_fail(e, IMDB_ERR_LIMIT, "statement row limit: it tested more than %llu rows (%s); narrow it",
                     (unsigned long long)x->row_limit,
                     x->row_cap ? "the server's cap for a role, --role-row-limit" : "SET statement_row_limit");
}

/* n more rows passed (examined, tested, joined or written): an error once the statement must stop */
static inline int xtick(xctx *x, uint64_t n, imdb_err *e)
{
    x->ticks += n;
    return x->ticks < x->next_check ? IMDB_OK : xcheck(x, e);
}

/* ---- 2b-2b: the executor's one sort (docs/n1-design.md §8e: the sort's deadline) ---- */
/* Every sort of a statement's rows, keys, groups or vids goes through xsort, so the statement's deadline and cancel are
 * looked at as it goes (a million rows sorted in about two seconds had run past both). Runs are sorted in place by the
 * C library (XS_RUN elements: the check cadence of every other path, whatever a comparison costs), a
 * check after each; longer arrays are then merged in glibc's top-down order (each run at once into the run before it of
 * its length), a check every TICK_ROWS moves, the temporary the statement's (imdb_alloc_array: charged to its memory
 * ceiling). An array of one run allocates nothing of ours. Elements of eight bytes (order arrays, vids) are sorted as
 * they are, larger ones through pointers to them, then put in their places by following each cycle. Every comparator
 * given it is total (ties broken by the default order, or keys that are unique: .work/scratch/sortdl/REPORT.md), so its
 * order is the one any correct sort gives, the C library's whole (the tests' reference). A sort that stops leaves its
 * array a permutation of what it was given (no caller reads it after the error) */
typedef struct xsortc {
    int (*cr)(const void *, const void *, void *); /* a qsort_r comparator and its argument, or */
    int (*c)(const void *, const void *);          /* a qsort one */
    void *arg;
    int site; /* tests: its call site (1-15), passed to the hook */
} xsortc;

_Static_assert(sizeof(uintptr_t) <= sizeof(uint64_t), "a pointer is held in a word");
/* the runs sorted in place before the merges: XS_RUN elements, about 4,600 comparisons, the cadence of the merges' own
 * checks (every TICK_ROWS moves) and of every other path's (rows), whatever a comparison costs. (A run of 16,384 had
 * gone 34 ms unchecked over keys sharing a 4,000-byte prefix; one timed from its first elements could be steered by
 * putting cheap keys first. In the merges' top-down order, 512 costs about 1.5% more than 16,384 over a million rows) */
enum { XS_RUN = 512 };

static bool g_sort_reference;          /* tests: the C library's qsort whole (the old sort), no checks */
static bool g_sort_nopre;              /* tests (sortpg): no in-order pass in xsort (its cost measured) */
void imdb_sql_set_sort_nopre(bool on) { g_sort_nopre = on; }
/* tests: called at each of a sort's checks, before it (its phase: 0 a run, 1 a merge, 2 the permutation; its site) */
static void (*g_sort_hook)(void *arg, int phase, int site);
static void *g_sort_hook_arg;
static _Atomic uint64_t g_sorts_stopped; /* tests: sorts a check stopped */
static size_t g_sort_run;              /* tests: the runs' length (0: XS_RUN), so a few thousand rows reach the merges */
void imdb_sql_set_sort_reference(bool on) { g_sort_reference = on; }
void imdb_sql_set_sort_hook(void (*fn)(void *arg, int phase, int site), void *arg) { g_sort_hook = fn, g_sort_hook_arg = arg; }
uint64_t imdb_sql_sorts_stopped(void) { return atomic_load_explicit(&g_sorts_stopped, memory_order_relaxed); }
void imdb_sql_set_sort_run(size_t n) { g_sort_run = n; }

static inline int xs_cmp(const xsortc *k, const void *a, const void *b) { return k->cr ? k->cr(a, b, k->arg) : k->c(a, b); }
static int xs_ref(const void *a, const void *b, void *arg) { return xs_cmp(arg, a, b); }
static int xs_ref_ind(const void *a, const void *b, void *arg)
{
    return xs_cmp(arg, (const void *)(uintptr_t)*(const uint64_t *)a, (const void *)(uintptr_t)*(const uint64_t *)b);
}

/* a sort's check: the tests' hook, then the statement's (a stop counted) */
static int xs_check(xctx *x, int phase, int site, imdb_err *e)
{
    if (g_sort_hook) g_sort_hook(g_sort_hook_arg, phase, site);
    int rc = xcheck(x, e);
    if (rc) atomic_fetch_add_explicit(&g_sorts_stopped, 1, memory_order_relaxed);
    return rc;
}

/* m elements at base sorted in place by the C library (the comparator called directly where it can be; ind: words
 * holding pointers to the elements compared), then a check once about TICK_ROWS moves have passed */
static int xs_run(xctx *x, void *base, size_t m, size_t size, bool ind, const xsortc *k, imdb_err *e)
{
    if (ind) qsort_r(base, m, size, xs_ref_ind, (void *)(uintptr_t)k); /* (its argument read only) */
    else if (k->cr) qsort_r(base, m, size, k->cr, k->arg);
    else qsort(base, m, size, k->c);
    x->ticks += m * (64 - (uint64_t)__builtin_clzll(m | 1)); /* (about its moves: m log2 m) */
    return x->ticks >= x->next_check ? xs_check(x, 0, k->site, e) : IMDB_OK;
}

/* w[lo, mid) and w[mid, hi) merged in place: the left run copied to tmp, then merged back from the left (the left first
 * among equals: stable), the comparator in registers and the moves counted locally to the next check. Stopped, the left
 * run's rest is copied into the gap its merge left, so w stays a permutation */
static int xs_merge2(xctx *x, uint64_t *w, uint64_t *tmp, size_t lo, size_t mid, size_t hi, bool ind, const xsortc *k,
                     imdb_err *e)
{
    size_t nl = mid - lo, i = 0, j = mid, o = lo;
    memcpy(tmp, w + lo, nl * sizeof *tmp);
    int (*cr)(const void *, const void *, void *) = k->cr;
    int (*cq)(const void *, const void *) = k->c;
    void *arg = k->arg;
    uint64_t left = x->next_check > x->ticks ? x->next_check - x->ticks : 1;
    int rc = IMDB_OK;
    if (!ind && cr) { /* the hot case (an order array's indices, a qsort_r comparator): its own loop, no branch a step */
        while (i < nl && j < hi) {
            w[o++] = cr(&tmp[i], &w[j], arg) <= 0 ? tmp[i++] : w[j++];
            if (!--left) {
                x->ticks = x->next_check;
                if ((rc = xs_check(x, 1, k->site, e))) break;
                left = x->next_check - x->ticks;
            }
        }
    } else {
        while (i < nl && j < hi) {
            const void *a = ind ? (const void *)(uintptr_t)tmp[i] : (const void *)&tmp[i];
            const void *b = ind ? (const void *)(uintptr_t)w[j] : (const void *)&w[j];
            int c = cr ? cr(a, b, arg) : cq(a, b);
            w[o++] = c <= 0 ? tmp[i++] : w[j++];
            if (!--left) {
                x->ticks = x->next_check;
                if ((rc = xs_check(x, 1, k->site, e))) break;
                left = x->next_check - x->ticks;
            }
        }
    }
    x->ticks = x->next_check - left;
    memcpy(w + o, tmp + i, (nl - i) * sizeof *w); /* (the left run's rest: its place, o + (nl - i) == j; stopped too) */
    x->ticks += nl - i;
    return rc;
}

/* n words (ind: each a pointer to the element compared): runs sorted in place, each merged at once with the run before
 * it while the two are equal in length (a binary counter: glibc's top-down order, so a merge reads keys its runs just
 * left in the cache; merging pass by pass over the whole array had cost the comparator's misses, 7%), the rest merged
 * last from the right; the temporary holds a left run at a time. pre: the elements at the start already in order (the
 * in-order pass's), taken as the first run when they make one */
static int xs_merge(xctx *x, uint64_t *w, size_t n, bool ind, size_t run, size_t pre, const xsortc *k, imdb_err *e)
{
    if (n <= run) return xs_run(x, w, n, sizeof *w, ind, k, e);
    uint64_t *tmp = imdb_alloc_array(n, sizeof *tmp, e);
    if (!tmp) return e->code;
    size_t st[64], ns = 0; /* the sorted runs' starts, left to right (each run's length st[i+1] - st[i]; the last's n) */
    int rc = IMDB_OK;
    if (pre < run) pre = 0;
    else st[ns++] = 0;
    for (size_t lo = pre; lo < n && !rc; lo += run) {
        size_t m = n - lo < run ? n - lo : run;
        if ((rc = xs_run(x, w + lo, m, sizeof *w, ind, k, e))) break;
        st[ns++] = lo;
        /* the newest run merged into the one before it while that one is no longer than it */
        while (!rc && ns >= 2) {
            size_t a = st[ns - 2], b = st[ns - 1], end = lo + m;
            if (b - a > end - b) break;
            rc = xs_merge2(x, w, tmp, a, b, end, ind, k, e);
            ns--;
        }
    }
    while (!rc && ns >= 2) { /* the rest, from the right */
        rc = xs_merge2(x, w, tmp, st[ns - 2], st[ns - 1], n, ind, k, e);
        ns--;
    }
    imdb_free(tmp);
    return rc;
}

static int xsort_body(xctx *x, void *base, size_t n, size_t size, const xsortc *k, imdb_err *e);
static _Atomic uint64_t g_sort_ns; /* tests (sortpg): the time sorts took, while counted */
static _Atomic uint64_t g_sort_ns_site[16]; /* (by site) */
static _Atomic uint64_t g_sort_inorder[16], g_sort_n[16]; /* (by site: the elements in order at the start, of n) */
void imdb_sql_sort_inorder(int site, uint64_t *inorder, uint64_t *n)
{
    *inorder = site > 0 && site < 16 ? atomic_load_explicit(&g_sort_inorder[site], memory_order_relaxed) : 0;
    *n = site > 0 && site < 16 ? atomic_load_explicit(&g_sort_n[site], memory_order_relaxed) : 0;
}
uint64_t imdb_sql_sort_ns(void) { return atomic_load_explicit(&g_sort_ns, memory_order_relaxed); }
uint64_t imdb_sql_sort_ns_site(int site) { return site > 0 && site < 16 ? atomic_load_explicit(&g_sort_ns_site[site], memory_order_relaxed) : 0; }
static bool g_sort_timed;
void imdb_sql_sort_time(bool on) { g_sort_timed = on; }

static int xsort(xctx *x, void *base, size_t n, size_t size, const xsortc *k, imdb_err *e)
{
    if (!g_sort_timed) return xsort_body(x, base, n, size, k, e);
    if (k->site > 0 && k->site < 16 && n > 1) { /* (tests: how far its input is in order already, looked at untimed) */
        size_t i = 1;
        while (i < n && xs_cmp(k, (const uint8_t *)base + (i - 1) * size, (const uint8_t *)base + i * size) <= 0) i++;
        atomic_fetch_add_explicit(&g_sort_inorder[k->site], i, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_sort_n[k->site], n, memory_order_relaxed);
    }
    uint64_t t0 = imdb_mono_ns();
    int rc = xsort_body(x, base, n, size, k, e);
    uint64_t dt = imdb_mono_ns() - t0;
    atomic_fetch_add_explicit(&g_sort_ns, dt, memory_order_relaxed);
    if (k->site > 0 && k->site < 16) atomic_fetch_add_explicit(&g_sort_ns_site[k->site], dt, memory_order_relaxed);
    return rc;
}

static int xsort_impl(xctx *x, void *base, size_t n, size_t size, const xsortc *k, imdb_err *e);

/* the sort, and in the checked builds its result walked once: in order by its comparator, or a stop (a vid list
 * mis-sorted would leave a table's state alike, but it is the log's op order) */
static int xsort_body(xctx *x, void *base, size_t n, size_t size, const xsortc *k, imdb_err *e)
{
    int rc = xsort_impl(x, base, n, size, k, e);
#ifdef IMDB_STORE_CHECKS
    for (size_t i = 1; !rc && i < n; i++)
        if (xs_cmp(k, (const uint8_t *)base + (i - 1) * size, (const uint8_t *)base + i * size) > 0) {
            fprintf(stderr, "xsort: site %d left element %zu of %zu out of order\n", k->site, i, n);
            abort();
        }
#endif
    return rc;
}

static int xsort_impl(xctx *x, void *base, size_t n, size_t size, const xsortc *k, imdb_err *e)
{
    if (n < 2) return IMDB_OK;
    if (g_sort_reference) {
        qsort_r(base, n, size, xs_ref, (void *)(uintptr_t)k); /* (its argument read only, by xs_ref) */
        return IMDB_OK;
    }
    /* sortpg: an array already in order found in one pass (PostgreSQL's presorted check: a scan in key order, a table
     * inserted in key order, hands the walk's keys over in order), a check every TICK_ROWS comparisons */
    size_t pre = 0; /* the elements at the start in order: the first run when they make one */
    if (!g_sort_nopre) {
        const uint8_t *b = base;
        size_t i = 1;
        uint64_t left = x->next_check > x->ticks ? x->next_check - x->ticks : 1;
        int rc = IMDB_OK;
        while (i < n && xs_cmp(k, b + (i - 1) * size, b + i * size) <= 0) {
            i++;
            if (!--left) {
                x->ticks = x->next_check;
                if ((rc = xs_check(x, 5, k->site, e))) return rc;
                left = x->next_check - x->ticks;
            }
        }
        x->ticks = x->next_check - left;
        if (i == n) return IMDB_OK;
        pre = i;
    }
    size_t run = g_sort_run ? g_sort_run : XS_RUN;
    if (n <= run) return xs_run(x, base, n, size, false, k, e); /* nothing of ours allocated */
    if (size == sizeof(uint64_t)) return xs_merge(x, base, n, false, run, pre, k, e);
    /* larger elements sorted through pointers to them (as glibc's qsort does), then put in their places by following
     * each cycle of the permutation; stopped inside a cycle, the element it carries fills the hole: a permutation */
    uint8_t one[256], *b = base;
    if (size > sizeof one) return imdb_fail(e, IMDB_ERR_STATE, "a sort's element of %zu bytes", size);
    uint64_t *p = imdb_alloc_array(n, sizeof *p, e);
    if (!p) return e->code;
    for (size_t i = 0; i < n; i++) p[i] = (uintptr_t)(b + i * size);
    int rc = xs_merge(x, p, n, true, run, pre, k, e); /* (p in the elements' order: their in-order start its) */
    for (size_t i = 0; i < n && !rc; i++) {
        if (p[i] == (uintptr_t)(b + i * size)) continue;
        memcpy(one, b + i * size, size);
        for (size_t j = i;;) {
            size_t from = (size_t)((uint8_t *)(uintptr_t)p[j] - b) / size;
            p[j] = (uintptr_t)(b + j * size);
            if (from == i) {
                memcpy(b + j * size, one, size);
                break;
            }
            memcpy(b + j * size, b + from * size, size);
            j = from;
            if (++x->ticks >= x->next_check && (rc = xs_check(x, 2, k->site, e))) {
                memcpy(b + j * size, one, size); /* the hole is at j now */
                break;
            }
        }
    }
    imdb_free(p);
    return rc;
}

static void *xalloc(xctx *x, size_t n, imdb_err *e)
{
    if (x->nallocs == x->capallocs) {
        uint32_t nc = x->capallocs ? x->capallocs * 2 : 32;
        void **na = imdb_realloc_array(x->allocs, x->capallocs, nc, sizeof *na, e);
        if (!na) return NULL;
        x->allocs = na;
        x->capallocs = nc;
    }
    void *p = imdb_alloc(n ? n : 1, e);
    if (p) x->allocs[x->nallocs++] = p;
    return p;
}

static void corr_free(xctx *x);

static void xfree(xctx *x)
{
    corr_free(x); /* P2 S4b: the memos, before the block they sit in */
    for (uint8_t i = 0; i < x->nown; i++) imdb_result_free(&x->own[i].r); /* P2 S4: before the allocations they sit in */
    for (uint8_t i = 0; i < x->nvown; i++) imdb_result_free(&x->vown[i]->r); /* P2 S7: likewise */
    for (uint8_t i = 0; i < x->nvst; i++) imdb_sql_stmt_free(x->vst[i]);
    for (uint32_t i = 0; i < x->nallocs; i++) imdb_free(x->allocs[i]);
    imdb_free(x->allocs);
    imdb_buf_wipe_free(&x->row_text);
    imdb_salts_wipe(&x->salts);
    imdb_xarena_free(&x->arena); /* P2 S1 */
}

/* Copies a TEXT value into context-owned memory (stable across writes). */
static int xpin(xctx *x, imdb_value *v, imdb_err *e)
{
    if (!imdb_type_bytes(v->type) || v->null) return IMDB_OK;
    if (!v->len) { /* P2 S15: an empty value points nowhere it came from (a releasing statement lets its image go) */
        v->s = (const uint8_t *)"";
        return IMDB_OK;
    }
    uint8_t *p = xalloc(x, v->len, e);
    if (!p) return e->code;
    memcpy(p, v->s, v->len);
    v->s = p;
    return IMDB_OK;
}

/* ---- binding literals ----------------------------------------------------------- */

/* A write encodes its row before the next one. Keep just that row's TEXT copies,
 * rather than retaining every old TEXT in x->allocs until the statement ends.
 * Reserve once before assigning pointers: growth must not invalidate an earlier column. */
static int xpin_row(xctx *x, imdb_value *v, uint16_t n, imdb_err *e)
{
    imdb_buf *b = &x->row_text;
    size_t total = 0;
    for (uint16_t c = 0; c < n; c++)
        if (imdb_type_bytes(v[c].type) && !v[c].null && imdb_add_ovf(total, v[c].len, &total))
            return imdb_fail(e, IMDB_ERR_LIMIT, "row TEXT size overflow");
    b->len = 0;
    if (!imdb_buf_reserve(b, total)) return imdb_buf_check(b, e);
    for (uint16_t c = 0; c < n; c++) {
        if (!imdb_type_bytes(v[c].type) || v[c].null || !v[c].len) continue;
        memcpy(b->p + b->len, v[c].s, v[c].len);
        v[c].s = b->p + b->len;
        b->len += v[c].len;
    }
    return IMDB_OK;
}

static int bind_const_tree(xctx *x, const sql_stmt *st, uint16_t k, const imdb_column *c, bool row, imdb_value *out, imdb_err *e);

/* F3f: what groups or matches values by equality refuses an INTERVAL this slice: SQL's equality is its span, and
 * '1 mon' and '30 days' are two values of one span, so a group's or a match's value would be whichever came first
 * (deferred.md D26) */
static int iv_unsupported(imdb_err *e, const char *what)
{
    return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "%s over an INTERVAL is not in imagedb yet", what);
}

/* D42 #6 (catalog arrays, stage 1): what no catalog array (int2vector, smallint[]) takes, by name: it is read by a
 * subscript (a[i]) and IS NULL alone */
static int arr_unsupported(imdb_err *e, const char *what)
{
    return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "%s over a catalog array (int2vector, smallint[]) is not in imagedb: read its "
                                              "elements (a[i])", what);
}

/* F3e: a DECIMAL value in column c's form (codec.h imdb_dec_wide): a value past 18 digits never cut into a narrow
 * column's form, refused there (an API parameter, a row set's cell); a write's precision is imdb_value_check's */
static int dec_form(const imdb_column *c, imdb_value *v, imdb_err *e)
{
    __int128 x = imdb_dec_value(v);
    bool wide = imdb_dec_wide(c->precision);
    if (!wide && (x >= imdb_pow10_128(IMDB_DEC_NARROW_DIGITS) || x <= -imdb_pow10_128(IMDB_DEC_NARROW_DIGITS)))
        return imdb_fail(e, IMDB_ERR_LIMIT, "column %s: value exceeds DECIMAL(%u,%u)", c->name, c->precision, c->scale);
    imdb_dec_set(v, x, wide);
    return IMDB_OK;
}

static int enum_label(xctx *x, const sql_stmt *st, uint32_t eid, const char *txt, size_t tl, int32_t *k, imdb_err *e);
static int enum_label_bytes(xctx *x, const sql_stmt *st, uint32_t eid, const char *lab, size_t n, int32_t *k, imdb_err *e);
static int enum_named(xctx *x, const sql_stmt *st, const char *name, uint16_t *eid, imdb_err *e);
static int enum_ord(xctx *x, const sql_stmt *st, uint32_t eid, int64_t ord, imdb_err *e);

/* an API parameter's own value within its type's rules, asked wherever a parameter binds before anything reads it as its
 * type: a caller's bytes (the wire's decoder checks the same; an embedded caller is not held to it otherwise, and a
 * parameter in a tree reached no column check): a type the engine has (a NULL may have none), a DECIMAL within 38
 * digits and places in its own form (a narrow one's high half 0: imdb_value_check's tripwire), the rest by the codec's
 * own check against a column of the parameter's type (a TEXT strict UTF-8 without NUL, a UUID 16 bytes, a FLOAT64
 * finite, each range); an ENUM's ordinal is its caller's (enum_ord, at the statement's read point) */
static bool param_value_ok(const imdb_value *pv)
{
    if (pv->null) return pv->type <= IMDB_T_LAST;
    if (pv->type < IMDB_T_INT64 || pv->type > IMDB_T_LAST) return false;
    if (pv->type == IMDB_T_DECIMAL) {
        __int128 lim = imdb_pow10_128(IMDB_DEC_MAX_DIGITS), v;
        if (pv->scale > IMDB_DEC_MAX_DIGITS || (!pv->wide && pv->hi)) return false;
        v = imdb_dec_value(pv);
        return v < lim && v > -lim;
    }
    if (pv->type == IMDB_T_ENUM) return true;
    imdb_column c;
    memset(&c, 0, sizeof c);
    c.type = pv->type == IMDB_T_CHAR ? IMDB_T_TEXT : pv->type; /* format 2: a CHAR parameter by TEXT's rules (any length) */
    c.flags = IMDB_COL_NULLABLE;
    imdb_err ignored = {0};
    imdb_value pt = *pv;
    pt.type = c.type;
    return imdb_value_check(&c, &pt, &ignored) == IMDB_OK;
}

/* N1b: a number's text as its literal would spell it (an INT64's digits, a DECIMAL's with its point), for the FLOAT64
 * literal's own parse: so a parameter's nearest double is the literal's */
static size_t num_text(const imdb_value *v, char out[IMDB_MAX_NUMERIC + 4])
{
    __int128 x = v->type == IMDB_T_INT64 ? (__int128)v->i : imdb_dec_value(v);
    int s = v->type == IMDB_T_DECIMAL ? v->scale : 0;
    char dig[48];
    unsigned __int128 m = x < 0 ? -(unsigned __int128)x : (unsigned __int128)x;
    int n = 0;
    do dig[n++] = (char)('0' + (int)(m % 10)), m /= 10;
    while (m || n <= s);
    size_t o = 0;
    if (x < 0) out[o++] = '-';
    for (int i = n - 1; i >= 0; i--) {
        out[o++] = dig[i];
        if (i == s && s) out[o++] = '.';
    }
    return o;
}

/* N1b (docs/n1-design.md §4, N1b's rule): an API parameter of another type than its column's, bound as the literal of its
 * value would be: a NULL of any type as a literal NULL (NOT NULL, and a predicate, still refuse it); a number into a
 * numeric column by its value when no digit is lost: an INT64 or a DECIMAL into a DECIMAL (rescaled exactly; its digits
 * within the literal's bound, the column's precision, or a comparison's 18 or 38), an INT64 or a DECIMAL into a FLOAT64
 * (through the literal's own parse of its text: the same nearest double); otherwise refused as the literal is, and a
 * predicate's falls_back then makes it the tree's residual, compared exactly. Nothing else converts: a TEXT is not a
 * string literal (values are tagged), a FLOAT64 never goes into an INT64 or a DECIMAL, a DECIMAL into an INT64 only at
 * scale 0 (its literal an integer's: 7 goes in, 7.00 does not).
 * out: memset by bind_lit, its type and scale the column's; bind_lit's tail checks it as a literal's value */
static int param_as_literal(const imdb_value *pv, unsigned n, const imdb_column *c, bool compare, imdb_value *out,
                            imdb_err *e)
{
    if (pv->type == IMDB_T_I2ARRAY) /* D42 #6: by name (a catalog array is no parameter's type) */
        return imdb_fail_c(e, IMDB_ERR_UNSUPPORTED, IMDB_COND_DATATYPE_MISMATCH, "parameter $%u: a %s is no parameter's type", n,
                           imdb_type_name(pv->type));
    if (!param_value_ok(pv)) /* a caller's bytes: checked before anything here reads them (a scale indexes a table) */
        return imdb_fail(e, IMDB_ERR_INVALID, "parameter $%u: not a value of a column type", n);
    if (pv->null) {
        out->null = true;
        return IMDB_OK;
    }
    bool from_num = pv->type == IMDB_T_INT64 || pv->type == IMDB_T_DECIMAL;
    if (c->type == IMDB_T_FLOAT64 && from_num) {
        char txt[IMDB_MAX_NUMERIC + 4];
        size_t tl = num_text(pv, txt);
        return imdb_parse_float64(txt, tl, &out->i, e);
    }
    if (c->type == IMDB_T_INT64 && pv->type == IMDB_T_DECIMAL && !pv->scale) { /* its literal an integer's: 7, not 7.00 */
        __int128 v = imdb_dec_value(pv);
        if (v < INT64_MIN || v > INT64_MAX) /* as an integer literal past INT64 (a DECIMAL of scale 0) into an INT64 column */
            return imdb_fail(e, IMDB_ERR_LIMIT, "column %s: a value past INT64's range", c->name);
        out->i = (int64_t)v;
        return IMDB_OK;
    }
    if (c->type == IMDB_T_DECIMAL && from_num) {
        __int128 v = pv->type == IMDB_T_INT64 ? (__int128)pv->i : imdb_dec_value(pv);
        int ps = pv->type == IMDB_T_DECIMAL ? pv->scale : 0;
        if (ps > c->scale) {
            __int128 d = imdb_pow10_128(ps - c->scale);
            if (v % d)
                return imdb_fail(e, IMDB_ERR_INVALID, "parameter $%u has more than %u fractional digits for column %s (no silent "
                                                      "rounding)", n, (unsigned)c->scale, c->name);
            v /= d;
        }
        int lim = compare ? (imdb_dec_wide(c->precision) ? IMDB_DEC_MAX_DIGITS : IMDB_DEC_NARROW_DIGITS) : c->precision;
        __int128 cap = imdb_pow10_128(lim);
        for (int k = ps; k < c->scale; k++) {
            if (v >= cap / 10 || v <= -(cap / 10)) /* times 10 would reach the bound (and, near 10^38, pass an i128) */
                return imdb_fail(e, IMDB_ERR_LIMIT, "column %s: value exceeds DECIMAL(%u,%u)", c->name, c->precision, c->scale);
            v *= 10;
        }
        if (v >= cap || v <= -cap)
            return imdb_fail(e, IMDB_ERR_LIMIT, "column %s: value exceeds DECIMAL(%u,%u)", c->name, c->precision, c->scale);
        imdb_dec_set(out, v, imdb_dec_wide(c->precision));
        return IMDB_OK;
    }
    return imdb_fail(e, IMDB_ERR_INVALID, "parameter $%u does not have the type of column %s (give it that type; an "
                                          "EXECUTE's: PREPARE name (type, ...) declares it)", n, c->name);
}
/* N2a: a describe's $n with no value (imdb_describe: the run's binder, never a second typer); its type the first use that
 * decides one sets (a column it meets, an operand beside it), never refused by a later one: a run takes an INT64 value
 * into a DECIMAL column, so no describe refuses what some run accepts */
static bool dparam_of(const xctx *x, const sql_lit *l)
{
    return x->dpar && l->kind == LIT_PARAM && l->param > x->nparams && l->param <= x->ndpar &&
           !(x->ddecl && x->ddecl[l->param - 1].type);
}

/* a $n's value: a run's, or (N2a) a describe's placeholder of its declared type; NULL: none (not supplied, or a describe's
 * undeclared one: dparam_of) */
static const imdb_value *param_at(const xctx *x, const sql_lit *l)
{
    if (l->kind != LIT_PARAM || !l->param) return NULL;
    if (l->param <= x->nparams) return &x->params[l->param - 1];
    if (x->dpar && x->ddecl && l->param <= x->ndpar && x->ddecl[l->param - 1].type) return &x->ddecl[l->param - 1];
    return NULL;
}

static void dparam_note(xctx *x, uint16_t p, uint8_t type, uint8_t scale, uint8_t width, uint16_t eid)
{
    imdb_param_desc *d = &x->dpar[p - 1];
    if (d->type || !type) return;
    d->type = type;
    d->scale = type == IMDB_T_DECIMAL ? scale : 0;
    d->width = type == IMDB_T_INT64 ? width : 0;
    d->eid = type == IMDB_T_ENUM ? eid : 0;
}

/* N2a: a describe's placeholder of column c's type: its zero, never NULL (a NULL is a value the binder judges: "a comparison
 * with NULL is never true", a NOT NULL column refused), in the column's own form; the pass reads no row it could meet */
static void dparam_zero(const imdb_column *c, imdb_value *out)
{
    static const uint8_t zeros[16];
    memset(out, 0, sizeof *out);
    out->type = c->type;
    out->scale = c->scale;
    out->eid = c->type == IMDB_T_ENUM ? c->eid : 0;
    if (imdb_type_bytes(c->type)) out->s = zeros, out->len = c->type == IMDB_T_UUID ? 16 : 0;
    if (c->type == IMDB_T_DECIMAL) out->wide = imdb_dec_wide(c->precision); /* F3e */
}

/* format 2, slice 5: a string (a literal's bytes, or a TEXT parameter's: the wire's one string type) as a CHAR column's
 * value: padded to n characters into the statement's memory (excess blanks cut, else 22001), or, compared, as it is (any
 * length: a comparison strips both sides, and a longer one is simply unequal) */
static int char_lit(xctx *x, const imdb_column *c, const uint8_t *s, uint32_t len, bool compare, imdb_value *out, imdb_err *e)
{
    size_t bad;
    if (len > IMDB_MAX_TEXT) return imdb_fail(e, IMDB_ERR_LIMIT, "column %s: CHAR longer than %u bytes", c->name, IMDB_MAX_TEXT);
    if (len && !imdb_utf8_valid(s, len, &bad)) return imdb_fail(e, IMDB_ERR_INVALID, "column %s: invalid UTF-8 at byte %zu", c->name, bad);
    uint32_t keep = len, pad = 0;
    if (!compare && imdb_char_fit(c->vlen, s, len, false, &keep, &pad, e)) return e->code;
    if ((uint64_t)keep + pad > IMDB_MAX_TEXT)
        return imdb_fail(e, IMDB_ERR_LIMIT, "column %s: a CHAR(%u) value longer than %u bytes once padded", c->name, c->vlen, IMDB_MAX_TEXT);
    uint8_t *buf = xalloc(x, (size_t)keep + pad, e);
    if (!buf) return e->code;
    if (keep) memcpy(buf, s, keep);
    memset(buf + keep, ' ', pad);
    out->type = IMDB_T_CHAR;
    out->s = buf;
    out->len = keep + pad;
    return IMDB_OK;
}

static int oid_digits(const char *s, size_t n, int64_t *v, imdb_err *e); /* psql4 */

static int bind_lit(xctx *x, const sql_lit *l, const imdb_column *c, bool compare, imdb_value *out, imdb_err *e)
{
    memset(out, 0, sizeof *out);
    out->type = c->type;
    out->scale = c->scale;
    if (l->kind == LIT_EXPR) return bind_const_tree(x, x->st, l->ex, c, false, out, e); /* VALUES (1 + 2): computed, assigned */
    if (l->kind == LIT_PARAM) {
        if (dparam_of(x, l)) { /* N2a: the column's type, and a placeholder of it (dparam_zero) */
            dparam_note(x, l->param, c->type, c->scale, c->type == IMDB_T_INT64 ? c->precision : 0, c->eid);
            dparam_zero(c, out);
            return IMDB_OK;
        }
        const imdb_value *pv = param_at(x, l);
        if (!pv) return imdb_fail(e, IMDB_ERR_INVALID, "parameter $%u was not supplied", (unsigned)l->param);
        if (c->type == IMDB_T_CHAR && !pv->null && (pv->type == IMDB_T_TEXT || pv->type == IMDB_T_CHAR)) { /* format 2: as its literal */
            if (char_lit(x, c, pv->s, pv->len, compare, out, e)) return e->code;
            return compare ? IMDB_OK : imdb_value_check(c, out, e);
        }
        if (pv->type != c->type || (c->type == IMDB_T_DECIMAL && pv->scale != c->scale) ||
            (c->type == IMDB_T_ENUM && !pv->null && pv->eid != c->eid)) { /* F3g: an ENUM of the column's type */
            if (c->type == IMDB_T_ENUM && pv->type == IMDB_T_TEXT && !pv->null) {
                if (!param_value_ok(pv))
                    return imdb_fail(e, IMDB_ERR_INVALID, "parameter $%u: not a value of a column type", (unsigned)l->param);
                /* N1b: a label as TEXT, as its string literal: the wire's one non-NULL ENUM parameter (a driver knows
                 * the label, never the ordinal or the type's id); an unknown label refused as the literal's */
                int32_t k = 0; /* N2a: a describe's declared TEXT: a label's place (which label is a run's value to name) */
                if (l->param <= x->nparams && enum_label_bytes(x, x->st, c->eid, pv->len ? (const char *)pv->s : "", pv->len, &k, e))
                    return e->code;
                out->i = k;
                out->eid = c->eid;
            } else if (c->type == IMDB_T_TEXT && pv->type == IMDB_T_CHAR && !pv->null) { /* format 2: a CHAR (the C API's) as
                                                                                    * its string: bpchar to text drops the padding */
                if (!param_value_ok(pv))
                    return imdb_fail(e, IMDB_ERR_INVALID, "parameter $%u: not a value of a column type", (unsigned)l->param);
                out->s = pv->s;
                out->len = imdb_char_strip(pv->s, pv->len);
            } else if (param_as_literal(pv, (unsigned)l->param, c, compare, out, e)) {
                return e->code; /* N1b: as its literal */
            }
        } else {
            *out = *pv;
            if (c->type == IMDB_T_DECIMAL && !out->null && dec_form(c, out, e)) return e->code; /* F3e: the column's form */
            if (c->type == IMDB_T_ENUM && !out->null && enum_ord(x, x->st, c->eid, out->i, e)) return e->code; /* F3g: a label */
        }
    } else {
        char num[IMDB_MAX_NUMERIC + 2];
        const char *txt = x->sql + l->off;
        size_t tl = l->len;
        if (l->kind == LIT_NULL) {
            out->null = true;
            return imdb_value_check(c, out, e);
        }
        if (l->kind == LIT_INT || l->kind == LIT_DEC || l->kind == LIT_FLOAT) {
            if (tl + 2 > sizeof num) return imdb_fail(e, IMDB_ERR_LIMIT, "numeric literal too long");
            num[0] = '-';
            memcpy(num + 1, txt, tl);
            txt = l->neg ? num : num + 1;
            tl += l->neg;
        }
        switch (c->type) {
        case IMDB_T_INT64:
            if (l->kind == LIT_STR && compare && (c->flags & IMDB_COL_PGOID)) { /* psql4: c.oid = '16394' (oid_lit's rule) */
                if (oid_digits(txt, tl, &out->i, e)) return e->code;
                break;
            }
            if (l->kind != LIT_INT) return imdb_fail_c(e, IMDB_ERR_INVALID, l->kind == LIT_STR ? IMDB_COND_INVALID_TEXT : IMDB_COND_DATATYPE_MISMATCH, "column %s expects an integer", c->name);
            if (imdb_parse_int64(txt, tl, &out->i, e)) return e->code;
            break;
        case IMDB_T_DECIMAL: { /* F3e: a compared literal to its form's digits (18, or 38 for a wide column) */
            if (l->kind != LIT_INT && l->kind != LIT_DEC) return imdb_fail_c(e, IMDB_ERR_INVALID, l->kind == LIT_STR ? IMDB_COND_INVALID_TEXT : IMDB_COND_DATATYPE_MISMATCH, "column %s expects a number", c->name);
            bool wide = imdb_dec_wide(c->precision);
            __int128 dx;
            if (imdb_parse_decimal128(txt, tl, compare ? (wide ? IMDB_DEC_MAX_DIGITS : IMDB_DEC_NARROW_DIGITS) : c->precision,
                                      c->scale, &dx, e))
                return e->code;
            imdb_dec_set(out, dx, wide);
            break;
        }
        case IMDB_T_BOOL:
            if (l->kind != LIT_BOOL) return imdb_fail(e, IMDB_ERR_INVALID, "column %s expects TRUE or FALSE", c->name);
            out->i = l->bval;
            break;
        case IMDB_T_TIMESTAMP:
            if (l->kind != LIT_TS && l->kind != LIT_STR)
                return imdb_fail(e, IMDB_ERR_INVALID, "column %s expects TIMESTAMP '...'", c->name);
            if (imdb_parse_timestamp(txt, tl, &out->i, e)) return e->code;
            break;
        case IMDB_T_DATE: /* F3b */
            if (l->kind != LIT_DATE && l->kind != LIT_STR)
                return imdb_fail(e, IMDB_ERR_INVALID, "column %s expects DATE '...'", c->name);
            if (imdb_parse_date(txt, tl, &out->i, e)) return e->code;
            break;
        case IMDB_T_TIME:
            if (l->kind != LIT_TIME && l->kind != LIT_STR)
                return imdb_fail(e, IMDB_ERR_INVALID, "column %s expects TIME '...'", c->name);
            if (imdb_parse_time(txt, tl, &out->i, e)) return e->code;
            break;
        case IMDB_T_TIMESTAMPTZ: /* P2: its offset, its zone, or the session's zone */
            if (l->kind != LIT_TSTZ && l->kind != LIT_STR)
                return imdb_fail(e, IMDB_ERR_INVALID, "column %s expects TIMESTAMPTZ '...'", c->name);
            if (imdb_x_tstz_text(txt, tl, &x->env, &out->i, e)) return e->code;
            break;
        case IMDB_T_FLOAT64:
            if (l->kind != LIT_INT && l->kind != LIT_DEC && l->kind != LIT_FLOAT)
                return imdb_fail_c(e, IMDB_ERR_INVALID, l->kind == LIT_STR ? IMDB_COND_INVALID_TEXT : IMDB_COND_DATATYPE_MISMATCH, "column %s expects a number", c->name);
            if (imdb_parse_float64(txt, tl, &out->i, e)) return e->code;
            break;
        case IMDB_T_UUID: { /* F3d: a string read by the type's text form, or UUID '...' */
            if (l->kind != LIT_UUID && l->kind != LIT_STR)
                return imdb_fail(e, IMDB_ERR_INVALID, "column %s expects UUID '...'", c->name);
            uint8_t *buf = xalloc(x, IMDB_UUID_LEN, e);
            if (!buf) return e->code;
            if (imdb_parse_uuid(txt, tl, buf, e)) return e->code;
            out->s = buf;
            out->len = IMDB_UUID_LEN;
            break;
        }
        case IMDB_T_BYTEA: { /* F3d: \x and hex digits */
            if (l->kind != LIT_BYTEA && l->kind != LIT_STR)
                return imdb_fail(e, IMDB_ERR_INVALID, "column %s expects BYTEA '\\x...'", c->name);
            size_t m = tl >= 2 ? (tl - 2) / 2 : 0, got = 0;
            uint8_t *buf = xalloc(x, m ? m : 1, e);
            if (!buf) return e->code;
            if (imdb_parse_bytea(txt, tl, buf, m, &got, e)) return e->code;
            out->s = buf;
            out->len = (uint32_t)got;
            break;
        }
        case IMDB_T_TEXT: {
            if (l->kind != LIT_STR) return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DATATYPE_MISMATCH, "column %s expects a string", c->name);
            uint8_t *buf = xalloc(x, tl, e);
            if (!buf) return e->code;
            size_t k = 0;
            for (size_t i = 0; i < tl; i++) {
                buf[k++] = (uint8_t)txt[i];
                if (txt[i] == '\'') i++; /* '' -> ' */
            }
            out->s = buf;
            out->len = (uint32_t)k;
            break;
        }
        case IMDB_T_CHAR: { /* format 2: a string, PostgreSQL's bpchar input (char_lit) */
            if (l->kind != LIT_STR) return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DATATYPE_MISMATCH, "column %s expects a string", c->name);
            uint8_t *buf = xalloc(x, tl, e);
            if (!buf) return e->code;
            size_t k = 0;
            for (size_t i = 0; i < tl; i++) {
                buf[k++] = (uint8_t)txt[i];
                if (txt[i] == '\'') i++; /* '' -> ' */
            }
            if (char_lit(x, c, buf, (uint32_t)k, compare, out, e)) return e->code;
            if (compare) return IMDB_OK; /* compared stripped, any length (its UTF-8 checked) */
            break;
        }
        case IMDB_T_ENUM: { /* F3g: a string, a label of the column's type at the statement's read point */
            if (l->kind != LIT_STR) return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DATATYPE_MISMATCH, "column %s expects a label of its ENUM type", c->name);
            int32_t k;
            if (enum_label(x, x->st, c->eid, txt, tl, &k, e)) return e->code;
            out->i = k;
            out->eid = c->eid;
            break;
        }
        case IMDB_T_INTERVAL: { /* F3f: a string read by PostgreSQL's verbose form, or INTERVAL '...' */
            if (l->kind != LIT_INTERVAL && l->kind != LIT_STR)
                return imdb_fail(e, IMDB_ERR_INVALID, "column %s expects INTERVAL '...'", c->name);
            int32_t mon, day;
            if (imdb_parse_interval(txt, tl, &mon, &day, &out->i, e)) return e->code;
            out->iv.mon = mon;
            out->iv.day = day;
            break;
        }
        }
    }
    if (compare && (c->type == IMDB_T_DECIMAL || (c->type == IMDB_T_INT64 && c->precision)))
        return IMDB_OK; /* ranges may exceed the column precision (F3a: a SMALLINT compared with 100000 is false, never an error) */
    if (compare && c->type == IMDB_T_TEXT && c->vlen) { /* F3c: a longer string compares (false), its UTF-8 still checked */
        imdb_column any = *c;
        any.vlen = 0;
        return imdb_value_check(&any, out, e);
    }
    return imdb_value_check(c, out, e);
}

/* a row write's value (INSERT's VALUES, UPDATE's and ON CONFLICT's SET, UPDATE ... FROM's): bind_lit's, but a value of
 * the other of TIMESTAMP and TIMESTAMPTZ (a typed literal, a parameter, a tree of constants) taken by PostgreSQL's
 * assignment cast in the writing session's zone (imdb_x_assign_env), so a parameter answers as its literal (N1b). A
 * predicate's, a DEFAULT's (fixed at its CREATE, where PostgreSQL converts at each insert) and an EXECUTE's arguments
 * keep bind_lit's refusal. A describe converts as the run does (N2a: its verdict the run's; integ: a typed literal and a
 * $n declared of the other type, its placeholder, converted alike; an undeclared $n typed by the column, dparam_of) */
static int bind_row_lit(xctx *x, const sql_lit *l, const imdb_column *c, imdb_value *out, imdb_err *e)
{
    uint8_t other = c->type == IMDB_T_TIMESTAMP ? IMDB_T_TIMESTAMPTZ : c->type == IMDB_T_TIMESTAMPTZ ? IMDB_T_TIMESTAMP : 0;
    if (!other) return bind_lit(x, l, c, false, out, e);
    if (l->kind == LIT_EXPR) return bind_const_tree(x, x->st, l->ex, c, true, out, e);
    imdb_xval v;
    memset(&v, 0, sizeof v);
    v.type = other;
    if (l->kind == (other == IMDB_T_TIMESTAMPTZ ? LIT_TSTZ : LIT_TS)) { /* TIMESTAMPTZ '...' or TIMESTAMP '...': read as written */
        imdb_column oc = *c;
        oc.type = other;
        imdb_value lv;
        if (bind_lit(x, l, &oc, false, &lv, e)) return e->code;
        v.i = lv.i;
        return imdb_x_assign_env(c, &v, &x->env, out, e);
    }
    if (l->kind == LIT_PARAM && !dparam_of(x, l)) {
        const imdb_value *pv = param_at(x, l);
        if (pv && pv->type == other && !pv->null && param_value_ok(pv)) {
            v.i = pv->i;
            return imdb_x_assign_env(c, &v, &x->env, out, e);
        }
    }
    return bind_lit(x, l, c, false, out, e);
}

/* ---- expressions: binding (docs/plan-p0.md 1b; sql_expr.c computes) ------------------------------------------
 * Each tree is bound once per statement: its columns resolved, its constants converted, every node's type fixed by
 * the rules in sql_expr.c, so no row decides a type. Where a tree stands decides what it may read: VALUES takes
 * constants, SET and WHERE a row's columns, a SELECT list aggregates too (and, grouped, a column outside one only
 * if it is the GROUP BY column). */

typedef struct xscope {
    const sql_stmt *st;
    const imdb_schema *s;    /* the row's columns: one table's, or a join's combined */
    imdb_table *t;           /* one table's statement (one_col) */
    imdb_table *const *jt;   /* a join's two (join_col), else NULL */
    uint16_t nc0;            /* a join: side 0's columns, before side 1's */
    const int16_t (*jmap)[IMDB_MAX_COLS]; /* N slice 2a: a projected join's side column -> its combined position (-1: not
                                          * carried); NULL: every column, side 1's at nc0 + c */
    bool cols, aggs;         /* columns may be read; aggregates may stand */
    int group_col;           /* grouped: the only column outside an aggregate, else -1 */
    bool in_agg;
    uint16_t nslot;          /* aggregates bound so far: each one's accumulator */
    uint16_t *agg_nodes;     /* a SELECT list's: slot -> its EX_AGG node (IMDB_MAX_COLS of them) */
    uint8_t ngk;             /* P2 S2, grouped by trees: the GROUP BY keys (gk), each subtree equal to one read over a
                              * group from its slot (IMDB_X_GSLOT0 + j) */
    const uint16_t *gk;
    uint8_t in_key;          /* inside such a subtree: its columns stand */
    bool no_corr;            /* P2 S4b: a correlated subquery is refused here (UPDATE's SET: computed among the writes) */
} xscope;
static int oid_bind(xctx *x, xscope *sc, uint16_t k, imdb_err *e); /* s100 (1): ::regclass and ::regtype (beside enum_named) */

/* N slice 2a: a join side's column at its place in the combined row: side 1's at nc0 + c, or a projected join's where the
 * keep rule carried it; -1: not carried (each binder fails hard: never "not found", which would let the name fall through
 * to a statement around of the same name) */
static int jpos(const xscope *sc, int side, int c)
{
    return sc->jmap ? sc->jmap[side][c] : side ? sc->nc0 + c : c;
}

/* P2 S4b: a correlated subquery of a statement: what its bind-only pass found (the enclosing row's columns it reads,
 * its result's one column), the scope it was bound in (the row's layout when it is computed), and its memo: one answer
 * per distinct tuple of those columns' values, for the statement's run */
typedef struct xcorr {
    bool bound;                   /* its bind-only pass ran (cross_check's second plan binds again: reused) */
    uint8_t ctype, cscale;        /* a value's or IN's column */
    uint16_t ceid;                /* F3g: its ENUM type's id */
    uint16_t ncols;               /* its result's columns (one, but for EXISTS) */
    uint16_t noref;
    uint16_t oref[2 * IMDB_MAX_COLS]; /* the enclosing row's columns it reads: the memo's key */
    xscope scope;
    imdb_hmap memo;               /* the encoded tuple -> EXISTS' 0 or 1, or a pointer to the statement's copy of a
                                   * value (imdb_xval) or of IN's set (imdb_xset) */
    imdb_buf kenc;
} xcorr;

/* P2 S4b: run_nested's runs; P2 S8: INSERT's query; P2 S11: NEST_TPROBE, a derived table's or a CTE's bind-only pass (a
 * bind-only pass runs nothing at any depth: its derived tables are typed, not run), and NEST_PRES, a flag on NEST_FIRST
 * or NEST_ROW: EXISTS' run, by presence */
enum { NEST_TABLE, NEST_FIRST, NEST_PROBE, NEST_ROW, NEST_SOURCE, NEST_TPROBE, NEST_PRES = 0x80 };

static void corr_free(xctx *x)
{
    for (uint8_t i = 0; x->corr && x->st && i < x->st->nsub; i++)
        if (x->corr[i].bound) {
            imdb_hmap_free(&x->corr[i].memo);
            imdb_buf_free(&x->corr[i].kenc);
        }
}

static int one_col(const sql_stmt *st, const imdb_table *t, const char *qual, const char *name, imdb_err *e);
static int join_col(const sql_stmt *st, imdb_table *const t[2], const char *qual, const char *name, int *side, int *col,
                    imdb_err *e);

static int xnodes(xctx *x, const sql_stmt *st, imdb_err *e)
{
    if (!x->xn && !(x->xn = xalloc(x, ((size_t)st->nex + 1) * sizeof *x->xn, e))) return e->code;
    return IMDB_OK;
}

/* a literal in a tree: typed by what it is written as (an integer INT64, a point DECIMAL at its scale, an exponent
 * FLOAT64), not by a column; $n by the value supplied */
static int bind_xlit(xctx *x, const sql_lit *l, imdb_xval *v, imdb_err *e)
{
    memset(v, 0, sizeof *v);
    if (l->kind == LIT_PARAM) {
        if (dparam_of(x, l)) { /* N2a: an untyped NULL until its use types it (x_type_null) */
            v->null = true;
            return IMDB_OK;
        }
        const imdb_value *pv = param_at(x, l);
        if (!pv) return imdb_fail(e, IMDB_ERR_INVALID, "parameter $%u was not supplied", (unsigned)l->param);
        if (pv->type < IMDB_T_INT64 || !param_value_ok(pv) || /* a NULL of no type has none here; the value its type's */
            (pv->type == IMDB_T_ENUM && !pv->null && (!x->db || enum_ord(x, x->st, pv->eid, pv->i, e)))) /* F3g: a label of a type */
            return imdb_fail(e, IMDB_ERR_INVALID, "parameter $%u: not a value of a column type", (unsigned)l->param);
        imdb_x_from_value(pv, v); /* a NULL keeps its type: NULL + 1 is NULL */
        return IMDB_OK;
    }
    char num[IMDB_MAX_NUMERIC + 2];
    const char *txt = x->sql + l->off;
    size_t tl = l->len;
    if (l->kind == LIT_INT || l->kind == LIT_DEC || l->kind == LIT_FLOAT) {
        if (tl + 2 > sizeof num) return imdb_fail(e, IMDB_ERR_LIMIT, "numeric literal too long");
        num[0] = '-';
        memcpy(num + 1, txt, tl);
        txt = l->neg ? num : num + 1;
        tl += l->neg;
    }
    int64_t i;
    switch (l->kind) {
    case LIT_INT:
        if (imdb_parse_int64(txt, tl, &i, e)) { /* F3e: past INT64, a DECIMAL of scale 0 to 38 digits (PostgreSQL's numeric) */
            imdb_err e2 = {0};
            if (e->code != IMDB_ERR_LIMIT || imdb_x_parse_decimal(txt, tl, v, &e2)) return e->code;
            imdb_err_clear(e);
            return IMDB_OK;
        }
        v->type = IMDB_T_INT64;
        v->i = i;
        return IMDB_OK;
    case LIT_DEC: return imdb_x_parse_decimal(txt, tl, v, e);
    case LIT_FLOAT:
        if (imdb_parse_float64(txt, tl, &i, e)) return e->code;
        v->type = IMDB_T_FLOAT64;
        v->f = imdb_f64_value(i);
        return IMDB_OK;
    case LIT_BOOL:
        v->type = IMDB_T_BOOL;
        v->i = l->bval;
        return IMDB_OK;
    case LIT_TS:
        if (imdb_parse_timestamp(txt, tl, &i, e)) return e->code;
        v->type = IMDB_T_TIMESTAMP;
        v->i = i;
        return IMDB_OK;
    case LIT_DATE: /* F3b */
        if (imdb_parse_date(txt, tl, &i, e)) return e->code;
        v->type = IMDB_T_DATE;
        v->i = i;
        return IMDB_OK;
    case LIT_TIME:
        if (imdb_parse_time(txt, tl, &i, e)) return e->code;
        v->type = IMDB_T_TIME;
        v->i = i;
        return IMDB_OK;
    case LIT_TSTZ: /* P2 */
        if (imdb_x_tstz_text(txt, tl, &x->env, &i, e)) return e->code;
        v->type = IMDB_T_TIMESTAMPTZ;
        v->i = i;
        return IMDB_OK;
    case LIT_UUID: { /* F3d */
        uint8_t *buf = xalloc(x, IMDB_UUID_LEN, e);
        if (!buf || imdb_parse_uuid(txt, tl, buf, e)) return e->code;
        v->type = IMDB_T_UUID;
        v->s = buf;
        v->len = IMDB_UUID_LEN;
        return IMDB_OK;
    }
    case LIT_BYTEA: {
        size_t m = tl >= 2 ? (tl - 2) / 2 : 0, got = 0;
        uint8_t *buf = xalloc(x, m ? m : 1, e);
        if (!buf || imdb_parse_bytea(txt, tl, buf, m, &got, e)) return e->code;
        v->type = IMDB_T_BYTEA;
        v->s = buf;
        v->len = (uint32_t)got;
        return IMDB_OK;
    }
    case LIT_INTERVAL: { /* F3f */
        int64_t us;
        if (imdb_parse_interval(txt, tl, &v->mon, &v->day, &us, e)) return e->code;
        v->type = IMDB_T_INTERVAL;
        v->i = us;
        return IMDB_OK;
    }
    case LIT_STR: {
        uint8_t *buf = xalloc(x, tl, e);
        if (!buf) return e->code;
        size_t k = 0;
        for (size_t j = 0; j < tl; j++) {
            buf[k++] = (uint8_t)txt[j];
            if (txt[j] == '\'') j++; /* '' -> ' */
        }
        v->type = IMDB_T_TEXT;
        v->s = buf;
        v->len = (uint32_t)k;
        return IMDB_OK;
    }
    default: /* LIT_NULL: as a comparison with NULL is refused */
        return imdb_fail(e, IMDB_ERR_INVALID, "NULL cannot be an operand: the result would always be unknown (use IS NULL)");
    }
}

/* node k, if a string literal, read again as a timestamp of type t: a TIMESTAMP, or (P2) a TIMESTAMPTZ by its literal's
 * rules, its offset, its zone or the session's (a malformed one is the parse's error) */
/* format 2: $n declared TEXT by its PREPARE (or imdb_prepare_ex): beside a CHAR a TEXT, a text comparison as PostgreSQL's p(text);
 * an undeclared one a CHAR (its untyped $n resolved to bpchar) */
static bool param_text_declared(const xctx *x, const sql_lit *l)
{
    return l->kind == LIT_PARAM && l->param && l->param <= x->npdecl && x->pdecl[l->param - 1].type == IMDB_T_TEXT &&
           strcmp(x->pdecl[l->param - 1].tname, "varchar") != 0; /* a VARCHAR $n a CHAR beside one (PostgreSQL's p(varchar)) */
}

static int ts_lit(xctx *x, const sql_stmt *st, uint16_t k, uint8_t t, uint16_t eid, imdb_err *e)
{
    const sql_expr *n = &st->ex[k];
    if (t == IMDB_T_CHAR) { /* format 2: a string literal or a $n's TEXT beside a CHAR is a CHAR (PostgreSQL's unknown
                            * resolved to bpchar), so it too is compared stripped: x = 'ab  ' finds 'ab'; 'ab  '::text is a
                            * TEXT (a CAST, not a literal): a text comparison */
        imdb_xnode *bn = &x->xn[k];
        if (n->op == EX_LIT && (n->lit.kind == LIT_STR || (n->lit.kind == LIT_PARAM && !param_text_declared(x, &n->lit))) &&
            bn->k.type == IMDB_T_TEXT &&
            bn->type == IMDB_T_TEXT)
            bn->k.type = bn->type = IMDB_T_CHAR;
        else if ((n->op == EX_COL || n->op == EX_CAST) && bn->type == IMDB_T_TEXT && bn->width == 1) /* a VARCHAR column (an outer one too)
                                                                                    * or cast (pg/c2j.out): PostgreSQL
                                                                                    * converts it to bpchar (CHARP.md) */
            bn->type = IMDB_T_CHAR; /* its value made a CHAR at the read (imdb_x_eval's EX_COL), so both sides strip */
        return IMDB_OK;
    }
    if (n->op != EX_LIT || n->lit.kind != LIT_STR) return IMDB_OK;
    int64_t us;
    const char *s = x->sql + n->lit.off; /* F3b: a DATE's and a TIME's by their own literal rules */
    if (t == IMDB_T_ENUM) { /* F3g: a label of eid's type at the statement's read point (an unknown one an error) */
        int32_t ord;
        if (enum_label(x, st, eid, s, n->lit.len, &ord, e)) return e->code;
        imdb_xnode *bn = &x->xn[k];
        memset(&bn->k, 0, sizeof bn->k);
        bn->k.type = bn->type = t;
        bn->k.eid = bn->eid = eid;
        bn->k.i = ord;
        return IMDB_OK;
    }
    if (t == IMDB_T_UUID || t == IMDB_T_BYTEA) { /* F3d: a UUID's and a BYTEA's text forms, the bytes the statement's */
        size_t m = t == IMDB_T_UUID ? IMDB_UUID_LEN : n->lit.len >= 2 ? (n->lit.len - 2) / 2 : 0, got = IMDB_UUID_LEN;
        uint8_t *buf = xalloc(x, m ? m : 1, e);
        if (!buf) return e->code;
        if (t == IMDB_T_UUID ? imdb_parse_uuid(s, n->lit.len, buf, e) : imdb_parse_bytea(s, n->lit.len, buf, m, &got, e))
            return e->code;
        imdb_xnode *bn = &x->xn[k];
        memset(&bn->k, 0, sizeof bn->k);
        bn->k.type = bn->type = t;
        bn->k.s = buf;
        bn->k.len = (uint32_t)got;
        return IMDB_OK;
    }
    if (t == IMDB_T_INTERVAL) { /* F3f: PostgreSQL's verbose form */
        imdb_xnode *bn = &x->xn[k];
        memset(&bn->k, 0, sizeof bn->k);
        if (imdb_parse_interval(s, n->lit.len, &bn->k.mon, &bn->k.day, &us, e)) return e->code;
        bn->k.type = bn->type = t;
        bn->k.i = us;
        return IMDB_OK;
    }
    if (t == IMDB_T_TIMESTAMPTZ ? imdb_x_tstz_text(s, n->lit.len, &x->env, &us, e)
        : t == IMDB_T_DATE      ? imdb_parse_date(s, n->lit.len, &us, e)
        : t == IMDB_T_TIME      ? imdb_parse_time(s, n->lit.len, &us, e)
                                : imdb_parse_timestamp(s, n->lit.len, &us, e))
        return e->code;
    imdb_xnode *b = &x->xn[k];
    memset(&b->k, 0, sizeof b->k);
    b->k.type = b->type = t;
    b->k.i = us;
    return IMDB_OK;
}

/* psql4: an OID's text as PostgreSQL's oidin reads the clients' (psql's c.oid = '16394'): canonical digits alone, 1 to 10,
 * no sign, blank or leading zero, at most 4294967295; anything else refused (22P02's words, never the text: a row value's
 * rule holds for literals' errors too) */
static int oid_digits(const char *s, size_t n, int64_t *v, imdb_err *e)
{
    bool ok = n >= 1 && n <= 10 && !(n > 1 && s[0] == '0');
    uint64_t r = 0;
    for (size_t i = 0; ok && i < n; i++) {
        ok = s[i] >= '0' && s[i] <= '9';
        r = r * 10 + (uint64_t)(s[i] - '0');
    }
    if (!ok || r > UINT32_MAX)
        return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_INVALID_TEXT, "invalid input syntax for type oid: imagedb reads an "
                           "OID's digits alone (0 to 4294967295)");
    *v = (int64_t)r;
    return IMDB_OK;
}

/* psql4: string literal k's node made the OID its digits give, an INT64 constant */
static int oid_lit_k(xctx *x, const sql_stmt *st, uint16_t k, imdb_err *e)
{
    const sql_expr *n = &st->ex[k];
    int64_t v;
    if (oid_digits(x->sql + n->lit.off, n->lit.len, &v, e)) return e->code;
    imdb_xnode *b = &x->xn[k];
    memset(&b->k, 0, sizeof b->k);
    b->k.type = b->type = IMDB_T_INT64;
    b->k.i = v;
    b->scale = 0;
    b->eid = 0;
    return IMDB_OK;
}

/* psql4: a string literal k beside a catalog view's oid column col (xn pgoid: IMDB_COL_PGOID) is that OID, as PostgreSQL
 * reads an unknown-typed literal beside an oid; no stored text meets it (a catalog view is read by no view, CHECK or
 * generated column), so format 1's binders never do */
static int oid_lit(xctx *x, const sql_stmt *st, uint16_t col, uint16_t k, imdb_err *e)
{
    const sql_expr *n = &st->ex[k];
    if (!x->xn[col].pgoid || n->op != EX_LIT || n->lit.kind != LIT_STR) return IMDB_OK;
    return oid_lit_k(x, st, k, e);
}

/* a type a string literal beside it takes (F3b: DATE and TIME too); a value of one compares only with its own type */
static bool is_ts(uint8_t t)
{
    return t == IMDB_T_TIMESTAMP || t == IMDB_T_TIMESTAMPTZ || t == IMDB_T_DATE || t == IMDB_T_TIME || t == IMDB_T_UUID ||
           t == IMDB_T_BYTEA || t == IMDB_T_INTERVAL || /* F3d: a UUID's and a BYTEA's text forms too; F3f: an INTERVAL's */
           t == IMDB_T_ENUM ||                        /* F3g: an ENUM's label */
           t == IMDB_T_CHAR;                         /* format 2: a CHAR's string (its own, compared stripped) */
}

/* CAST between the temporal types: TIMESTAMP and TIMESTAMPTZ each way (the session's zone), and (F3b) a TIMESTAMP's or
 * a TIMESTAMPTZ's date and time of day, a DATE's midnight as either; never a TIME to a date or a DATE to a time */
static bool dt_cast_ok(uint8_t from, uint8_t to)
{
    bool fts = from == IMDB_T_TIMESTAMP || from == IMDB_T_TIMESTAMPTZ, tts = to == IMDB_T_TIMESTAMP || to == IMDB_T_TIMESTAMPTZ;
    return (fts && (tts || to == IMDB_T_DATE || to == IMDB_T_TIME)) || (from == IMDB_T_DATE && tts);
}

static int xbind(xctx *x, xscope *sc, uint16_t k, imdb_err *e);
static int xbind_node(xctx *x, xscope *sc, uint16_t k, imdb_err *e);

/* P2 S1: a value where a NULL literal may stand (CASE's results, COALESCE's and NULLIF's second argument, an IN
 * list's values, CAST's operand): untyped (0) until its siblings type it; anywhere else a NULL operand stays refused */
static int xbind_v(xctx *x, xscope *sc, uint16_t k, imdb_err *e)
{
    const sql_expr *n = &sc->st->ex[k];
    if (n->op == EX_LIT && n->lit.kind == LIT_NULL) {
        imdb_xnode *b = &x->xn[k];
        memset(&b->k, 0, sizeof b->k);
        b->k.null = true;
        b->type = b->scale = 0;
        b->eid = 0;
        return IMDB_OK;
    }
    return xbind(x, sc, k, e);
}

/* P2 S1: an untyped NULL at k takes the type its siblings unified to */
static void x_type_null(xctx *x, uint16_t k, imdb_xty t)
{
    imdb_xnode *b = &x->xn[k];
    if (b->type) return;
    if (b->dparam) dparam_note(x, b->dparam, t.type, t.scale, 0, t.eid); /* N2a: a describe's $n: its type from its use */
    b->type = b->k.type = t.type;
    b->scale = b->k.scale = t.scale;
    b->eid = b->k.eid = t.eid; /* F3g */
}

/* N2a: a describe's $n where a run takes its value as an integer constant that sets no type (NTILE's count, LAG's and LEAD's
 * offset): typed INT64 and taken, whatever value a run sends; a declared one of another type refused as a run's is */
static bool dparam_int(xctx *x, const sql_stmt *st, uint16_t k)
{
    const sql_expr *a = &st->ex[k];
    if (!x->dpar || a->op != EX_LIT || a->lit.kind != LIT_PARAM || a->lit.param <= x->nparams) return false;
    if (!x->xn[k].type) x_type_null(x, k, imdb_xty_of(IMDB_T_INT64, 0, 0));
    return x->xn[k].type == IMDB_T_INT64;
}

/* N2a: x_type_null with an INT64 column's width beside (the first deciding use records it) */
static void x_type_null_w(xctx *x, uint16_t k, imdb_xty t, uint8_t w)
{
    const imdb_xnode *b = &x->xn[k];
    if (!b->type && b->dparam && x->dpar) dparam_note(x, b->dparam, t.type, t.scale, w, t.eid);
    x_type_null(x, k, t);
}

/* N2a: of two operands, a describe's valueless $n (an untyped NULL) takes the other's type when that one has one */
static void dparam_pair(xctx *x, uint16_t a, uint16_t b)
{
    if (!x->dpar) return;
    const imdb_xnode *na = &x->xn[a], *nb = &x->xn[b];
    if (!na->type && na->dparam && nb->type) x_type_null_w(x, a, imdb_xty_of(nb->type, nb->scale, nb->eid), nb->width);
    else if (!nb->type && nb->dparam && na->type) x_type_null_w(x, b, imdb_xty_of(na->type, na->scale, na->eid), na->width);
}

/* N2a: an untyped NULL item's type by default (SELECT NULL: TEXT, as PostgreSQL types an unknown one), which is no use of a
 * describe's $n: one standing alone stays undetermined (PostgreSQL's "could not determine data type") */
static void x_type_default(xctx *x, uint16_t k, imdb_xty t)
{
    uint16_t p = x->xn[k].dparam;
    x->xn[k].dparam = 0;
    x_type_null(x, k, t);
    x->xn[k].dparam = p;
}

/* P2 S1: values that must share one type (CASE's results, COALESCE's arguments): a string literal beside a TIMESTAMP is
 * a timestamp (as in a comparison), then each unified; the untyped NULLs take the result */
static int x_unify_all(xctx *x, const sql_stmt *st, const uint16_t *v, unsigned n, const char *what, imdb_xty *rt,
                       imdb_err *e)
{
    uint8_t ts = 0; /* a TIMESTAMP or (P2) a TIMESTAMPTZ among them: its string literals are of its type (F3g: an ENUM's labels) */
    uint16_t tse = 0;
    for (unsigned i = 0; i < n; i++)
        if (is_ts(x->xn[v[i]].type)) ts = x->xn[v[i]].type, tse = x->xn[v[i]].eid;
    for (unsigned i = 0; ts && i < n; i++)
        if ((ts != IMDB_T_CHAR || st->ex[v[i]].op == EX_LIT) && ts_lit(x, st, v[i], ts, tse, e)) /* format 2: a CHAR's literal alone */
            return e->code;
    *rt = imdb_xty_of(0, 0, 0);
    for (unsigned i = 0; i < n; i++)
        if (imdb_x_unify(rt, imdb_xty_of(x->xn[v[i]].type, x->xn[v[i]].scale, x->xn[v[i]].eid), what, e)) return e->code;
    for (unsigned i = 0; rt->type == IMDB_T_CHAR && i < n; i++) /* format 2: a NULL among CHARs: no n (PostgreSQL's typmod -1) */
        if (!x->xn[v[i]].type) rt->eid = 0;
    if (!rt->type) { /* N2a: a describe's undecided $n alone, TEXT (its unknown, as PostgreSQL resolves one: the describe answers
                     * for an unknown $n bound as TEXT, the front end's rule where nothing decides) */
        bool und = false;
        for (unsigned i = 0; x->dpar && i < n; i++) und |= x->xn[v[i]].dparam != 0;
        if (!und) return imdb_fail(e, IMDB_ERR_INVALID, "%s NULL alone has no type", what);
        *rt = imdb_xty_of(IMDB_T_TEXT, 0, 0);
    }
    for (unsigned i = 0; i < n; i++) x_type_null(x, v[i], *rt);
    return IMDB_OK;
}

/* P2 S1: a function call, CASE or CAST bound: its arguments, then its result's type */
static int xbind_s1(xctx *x, xscope *sc, uint16_t k, imdb_err *e)
{
    const sql_stmt *st = sc->st;
    const sql_expr *n = &st->ex[k];
    imdb_xnode *b = &x->xn[k];
    imdb_xlist it;
    if (n->op == EX_CAST) {
        if (n->oidk) return oid_bind(x, sc, k, e); /* s100 (1): ::regclass, ::regtype */
        if (xbind_v(x, sc, n->l, e)) return e->code;
        const imdb_xnode *a = &x->xn[n->l];
        bool num = a->type == IMDB_T_INT64 || a->type == IMDB_T_DECIMAL || a->type == IMDB_T_FLOAT64;
        bool to_num = n->ctype == IMDB_T_INT64 || n->ctype == IMDB_T_DECIMAL || n->ctype == IMDB_T_FLOAT64;
        if (a->type == IMDB_T_I2ARRAY) /* D42 #6: PostgreSQL's '1 2'::text a later step: its elements are read (a[i]) */
            return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "CAST of a %s to %s: a later step (read its elements: a[i])",
                             imdb_type_name(a->type), imdb_type_name(n->ctype));
        uint16_t teid = 0;
        if (n->ctype == IMDB_T_ENUM) { /* F3g: the type a name says at the read point; from a TEXT (its label), itself, NULL */
            if (enum_named(x, st, n->col, &teid, e)) return e->code;
            if (a->type && a->type != IMDB_T_TEXT && (a->type != IMDB_T_ENUM || a->eid != teid))
                return imdb_fail(e, IMDB_ERR_INVALID, "CAST to ENUM type %s takes a TEXT or that type", n->col);
        } else if (a->type == IMDB_T_ENUM && n->ctype != IMDB_T_TEXT) {
            return imdb_fail(e, IMDB_ERR_INVALID, "CAST of an ENUM to %s is not defined (to TEXT: its label)", imdb_type_name(n->ctype));
        }
        if (n->ctype == IMDB_T_CHAR && x->db && x->db->log_format < 2) /* format 2, slice 5: a type of format 2's */
            return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "CAST to CHAR(n): CHAR(n) is a type of format 2");
        bool str = a->type == IMDB_T_TEXT || a->type == IMDB_T_CHAR || n->ctype == IMDB_T_TEXT || n->ctype == IMDB_T_CHAR; /* format 2 */
        if (a->type && !str && a->type != n->ctype && !(num && to_num) &&
            !dt_cast_ok(a->type, n->ctype)) /* P2: TIMESTAMP and TIMESTAMPTZ each way, by the session's zone; F3b: DATE, TIME */
            return imdb_fail(e, IMDB_ERR_INVALID, "CAST of %s to %s is not defined", imdb_type_name(a->type),
                             imdb_type_name(n->ctype));
        x_type_null(x, n->l, imdb_xty_of(n->ctype, n->cscale, teid));
        b->type = n->ctype;
        b->scale = n->ctype == IMDB_T_DECIMAL ? n->cscale : 0;
        b->eid = n->ctype == IMDB_T_CHAR ? n->cvlen : teid; /* format 2: CAST to CHAR(n): its n */
        if (n->ctype == IMDB_T_TEXT && (n->cvlen || n->cvarchar) && x->db && x->db->log_format >= 2)
            b->width = 1; /* format 2: a VARCHAR's (beside a CHAR a CHAR); a format-1 copy binds as before */
        return IMDB_OK;
    }
    uint16_t v[256];
    unsigned nv = 0;
    if (n->op == EX_CASE) {
        if (n->l && xbind(x, sc, n->l, e)) return e->code;
        imdb_xlist_start(&it, st, n->r);
        for (uint16_t w = imdb_xlist_next(&it); w; w = imdb_xlist_next(&it)) {
            const sql_expr *wx = &st->ex[w];
            if (xbind(x, sc, wx->l, e)) return e->code;
            if (!n->l && x->xn[wx->l].type != IMDB_T_BOOL)
                return imdb_fail(e, IMDB_ERR_INVALID, "CASE WHEN takes a condition");
            if (n->l) { /* a simple CASE compares its operand with each WHEN, as = does */
                dparam_pair(x, n->l, wx->l); /* N2a: a describe's $n, the operand or a WHEN, the other's type */
                if (is_ts(x->xn[n->l].type) && ts_lit(x, st, wx->l, x->xn[n->l].type, x->xn[n->l].eid, e)) return e->code;
                if (!imdb_x_comparable(imdb_xty_of(x->xn[n->l].type, 0, x->xn[n->l].eid), imdb_xty_of(x->xn[wx->l].type, 0, x->xn[wx->l].eid)))
                    return imdb_fail(e, IMDB_ERR_INVALID, "a CASE of %s compared with %s: values are not converted",
                                     imdb_type_name(x->xn[n->l].type), imdb_type_name(x->xn[wx->l].type));
            }
            if (xbind_v(x, sc, wx->r, e)) return e->code;
            if (nv >= sizeof v / sizeof *v) return imdb_fail(e, IMDB_ERR_LIMIT, "a CASE of more than %zu results", sizeof v / sizeof *v);
            v[nv++] = wx->r;
        }
        if (n->x3) {
            if (xbind_v(x, sc, n->x3, e)) return e->code;
            if (nv >= sizeof v / sizeof *v) return imdb_fail(e, IMDB_ERR_LIMIT, "a CASE of more than %zu results", sizeof v / sizeof *v);
            v[nv++] = n->x3;
        }
        imdb_xty u;
        if (x_unify_all(x, st, v, nv, "a CASE of", &u, e)) return e->code;
        b->type = u.type, b->scale = u.scale, b->eid = u.eid;
        return IMDB_OK;
    }
    /* EX_FN */
    uint8_t ta[256], sa[256];
    uint16_t ea[256]; /* F3g */
    const imdb_xval *kv[256];
    imdb_xlist_start(&it, st, n->l);
    for (uint16_t a = imdb_xlist_next(&it); a; a = imdb_xlist_next(&it)) {
        bool nul = n->fn == FN_COALESCE || (n->fn == FN_NULLIF && nv == 1);
        if (nv >= 255) return imdb_fail(e, IMDB_ERR_LIMIT, "a function call of more than 255 arguments");
        if (nul ? xbind_v(x, sc, a, e) : xbind(x, sc, a, e)) return e->code;
        v[nv++] = a;
    }
    if (n->fn == FN_COALESCE) {
        imdb_xty u;
        if (x_unify_all(x, st, v, nv, "COALESCE of", &u, e)) return e->code;
        b->type = u.type, b->scale = u.scale, b->eid = u.eid;
        return IMDB_OK;
    }
    if (n->fn == FN_NULLIF && nv == 2 && is_ts(x->xn[v[0]].type) && ts_lit(x, st, v[1], x->xn[v[0]].type, x->xn[v[0]].eid, e))
        return e->code;
    if (n->fn == FN_CONCAT && nv == 2) /* F3d: a string literal beside a BYTEA is one (PostgreSQL's unknown literal) */
        for (unsigned i = 0; i < 2; i++)
            if (x->xn[v[1 - i]].type == IMDB_T_BYTEA && ts_lit(x, st, v[i], IMDB_T_BYTEA, 0, e)) return e->code;
    if (nv >= 1 && n->fn >= FN_PG_TABLE_IS_VISIBLE && n->fn <= FN_PG_GET_CONSTRAINTDEF && /* psql4: an OID's argument */
        st->ex[v[0]].op == EX_LIT && st->ex[v[0]].lit.kind == LIT_STR && oid_lit_k(x, st, v[0], e))
        return e->code; /* (pg_relation_is_publishable('16394'): PostgreSQL's regclass of its digits) */
    for (unsigned i = 0; i < nv; i++) {
        ta[i] = x->xn[v[i]].type;
        sa[i] = x->xn[v[i]].scale;
        ea[i] = x->xn[v[i]].eid;
        kv[i] = st->ex[v[i]].op == EX_LIT ? &x->xn[v[i]].k : NULL;
    }
    if (x->dpar) { /* N2a: a describe's $n (declared or not) where the function reads a constant at bind */
        static const imdb_xval day = {.type = IMDB_T_TEXT, .s = (const uint8_t *)"day", .len = 3};
        for (unsigned i = 0; i < nv; i++) {
            const sql_expr *a = &st->ex[v[i]];
            if (a->op != EX_LIT || a->lit.kind != LIT_PARAM || a->lit.param <= x->nparams) continue;
            if (n->fn == FN_ROUND && i == 1) /* its value fixes the result's scale at each run: no one answer */
                return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "ROUND's places as a parameter ($%u) fix the result's scale at each run: "
                                 "a describe has no one answer (write them as a constant)", (unsigned)a->lit.param);
            if (n->fn == FN_DATE_TRUNC && i == 0) { /* any unit types it alike: the result is x's type */
                if (!ta[0]) x_type_null(x, v[0], imdb_xty_of(IMDB_T_TEXT, 0, 0)), ta[0] = IMDB_T_TEXT;
                if (ta[0] == IMDB_T_TEXT) kv[0] = &day;
            }
        }
    }
    if (x->dpar) { /* N2a: a describe's undecided $n as an argument: the first type the function takes there, TEXT failing all */
        static const uint8_t cand[] = {IMDB_T_TEXT, IMDB_T_INT64, IMDB_T_FLOAT64, IMDB_T_DECIMAL, IMDB_T_BOOL,
                                       IMDB_T_TIMESTAMPTZ, IMDB_T_TIMESTAMP, IMDB_T_DATE, IMDB_T_INTERVAL, IMDB_T_TIME,
                                       IMDB_T_UUID, IMDB_T_BYTEA};
        bool und[256] = {false};
        for (unsigned i = 0; i < nv; i++)
            if (!ta[i] && x->xn[v[i]].dparam) und[i] = true, ta[i] = IMDB_T_TEXT, kv[i] = NULL;
        for (unsigned i = 0; i < nv; i++) {
            if (!und[i]) continue;
            uint8_t pick = IMDB_T_TEXT;
            uint8_t psc = 0;
            uint16_t pe = 0;
            bool got = false;
            for (unsigned j = 0; j < nv && !got; j++) { /* first the other arguments' types (NULLIF(t, $1), bb || $1) */
                uint8_t bt, bs;
                uint16_t be;
                imdb_err te = {0};
                if (und[j] || !ta[j]) continue;
                ta[i] = ta[j], sa[i] = sa[j], ea[i] = ea[j];
                if (!imdb_x_fn_type(n->fn, (uint8_t)nv, ta, sa, ea, kv, &bt, &bs, &be, &te)) pick = ta[j], psc = sa[j], pe = ea[j], got = true;
            }
            for (size_t c = 0; c < sizeof cand / sizeof *cand && !got; c++) {
                uint8_t bt, bs;
                uint16_t be;
                imdb_err te = {0};
                ta[i] = cand[c], sa[i] = 0, ea[i] = 0;
                if (!imdb_x_fn_type(n->fn, (uint8_t)nv, ta, sa, ea, kv, &bt, &bs, &be, &te)) pick = cand[c], got = true;
            }
            ta[i] = pick;
            sa[i] = psc, ea[i] = pe;
            x_type_null(x, v[i], imdb_xty_of(pick, psc, pe));
        }
    }
    if (imdb_x_fn_type(n->fn, (uint8_t)nv, ta, sa, ea, kv, &b->type, &b->scale, &b->eid, e)) return e->code;
    if (n->fn == FN_DATE_TRUNC && imdb_x_trunc_unit(kv[0]->s, kv[0]->len, &b->unit, e)) return e->code; /* P2 */
    b->tz = NULL;
    if (n->fn == FN_DATE_TRUNC || n->fn == FN_TIMEZONE) { /* P2: a constant zone looked up once, in a run alone */
        unsigned zi = n->fn == FN_TIMEZONE ? 0 : 2;
        if (zi < nv && kv[zi] && !kv[zi]->null && !x->probe && !x->dpar && /* N2a: a describe loads no zone either */
            imdb_db_zone(x->db, (const char *)kv[zi]->s, kv[zi]->len, &b->tz, e))
            return e->code;
    }
    if (n->fn == FN_NULLIF) x_type_null(x, v[1], imdb_xty_of(b->type, b->scale, b->eid));
    return IMDB_OK;
}

/* ---- P2 S4: subqueries in expressions, uncorrelated: each computed once, before its statement binds (rset_prepare),
 * read here as a constant (a value, EXISTS) or a sorted set (IN) ------------------------------------------------- */

/* a result cell as a value of the column's bound type (a wide SUM or DECIMAL whole: values hold 38 digits) */
static void cell_xval(const imdb_cell *c, uint8_t type, uint8_t scale, uint16_t eid, imdb_xval *out)
{
    if (c->null || c->v.null) {
        *out = (imdb_xval){.type = type, .scale = scale, .eid = eid, .null = true};
        return;
    }
    imdb_x_from_value(&c->v, out);
    if (c->wide) out->i = c->i128;
    out->type = type;
    out->scale = scale;
    out->eid = eid; /* F3g */
}

/* the result of the statement's nested SELECT k, which rset_prepare made */
static const imdb_result *sub_result(const xctx *x, uint8_t k, imdb_err *e)
{
    if (!x->own || k >= x->nown) {
        imdb_fail(e, IMDB_ERR_STATE, "a subquery this statement has not run");
        return NULL;
    }
    return &x->own[k].r;
}

/* the IN set's order (bind_inset, corr_answer): imdb_x_cmp's, then (2b-2b) an INTERVAL's triple, so equal spans of other
 * fields ('1 mon', '30 days') are ordered too. The set is only searched (any equal element answers), but every sort's
 * comparator is total (xsort) */
static int cmp_xval(const void *a, const void *b)
{
    int c = imdb_x_cmp(a, b);
    const imdb_xval *p = a, *q = b;
    if (c || p->type != IMDB_T_INTERVAL || q->type != IMDB_T_INTERVAL) return c;
    if (p->mon != q->mon) return p->mon < q->mon ? -1 : 1;
    if (p->day != q->day) return p->day < q->day ? -1 : 1;
    return (p->i > q->i) - (p->i < q->i);
}

static struct xplain *xp_scratch(imdb_err *e); /* P2 S4b: the bind-only pass's collector, its rows discarded */
static int run_nested(xctx *x, const sql_stmt *in, imdb_result *r, uint8_t mode, const xscope *sc, const imdb_value *upv,
                      xcorr *cr, bool *deferred, imdb_err *e);

/* P2 S4b: a deferred subquery (rset_prepare: it read a column of this statement before this statement had bound), now
 * that the scope it stands in is known: its bind-only pass resolves every name or fails as it always would (no data
 * decides), types its result and records the columns of this statement's row it reads; from then on it is computed
 * per row (xenv_subq). Where no row is there to compute it on it is refused: UPDATE's SET (computed among the writes,
 * it would read the statement's own); outside an aggregate in a SELECT list, ORDER BY or HAVING the statement must
 * return plain rows (corr_rowonly, checked where the sink's mode is known). P2 S11: a SELECT's every expression SELECT
 * comes here unrun; one that reads no column around it (noref 0) has one answer, computed once, for any row or none:
 * not refused there */
static int bind_corr(xctx *x, const xscope *sc, uint8_t sub, xcorr **out, imdb_err *e)
{
    if (sc->no_corr)
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED,
                         "a correlated subquery in UPDATE's SET: a later step (computed among the writes, it would read them)");
    if (!x->corr && !(x->corr = xalloc(x, (size_t)sc->st->nsub * sizeof *x->corr, e))) return e->code;
    xcorr *c = &x->corr[sub];
    if (!c->bound) {
        imdb_result r;
        imdb_result_init(&r);
        int rc = run_nested(x, sc->st->sub[sub], &r, NEST_PROBE, sc, NULL, c, NULL, e);
        c->ncols = r.ncols;
        c->ctype = r.ctype[0];
        c->cscale = r.cscale[0];
        c->ceid = r.ceid[0]; /* F3g */
        imdb_result_free(&r);
        if (rc) return rc;
        c->scope = *sc;
        if (imdb_hmap_init(&c->memo, IMDB_T_TEXT, e)) return e->code;
        imdb_buf_init(&c->kenc);
        c->bound = true;
    }
    if (c->noref && sc->aggs && !sc->in_agg) x->corr_rowonly = true;
    *out = c;
    return IMDB_OK;
}

/* x [NOT] IN (SELECT ...): one column, comparable with x; its values sorted (TEXT pointing into the result, which
 * lives as long as the statement) */
static int bind_inset(xctx *x, const xscope *sc, uint16_t k, imdb_err *e)
{
    const sql_stmt *st = sc->st;
    const sql_expr *n = &st->ex[k], *q = &st->ex[n->r];
    if (q->sub < x->nown && x->own[q->sub].deferred) { /* P2 S4b: correlated: its set on each row (xenv_subq) */
        xcorr *c;
        if (bind_corr(x, sc, q->sub, &c, e)) return e->code;
        if (c->ncols != 1) return imdb_fail(e, IMDB_ERR_INVALID, "IN (SELECT ...) takes one column");
        uint8_t ta = x->xn[n->l].type;
        if (!ta) return imdb_fail(e, IMDB_ERR_INVALID, "NULL cannot be an operand: the result would always be unknown (use IS NULL)");
        if (!imdb_x_comparable(imdb_xty_of(ta, 0, x->xn[n->l].eid), imdb_xty_of(c->ctype, 0, c->ceid)))
            return imdb_fail(e, IMDB_ERR_INVALID, "IN compares %s with %s: values are not converted", imdb_type_name(ta),
                             imdb_type_name(c->ctype));
        x->xn[n->r].corr = 1;
        x->xn[n->r].type = c->ctype;
        x->xn[n->r].scale = c->cscale;
        x->xn[n->r].eid = c->ceid;
        return IMDB_OK;
    }
    const imdb_result *r = sub_result(x, q->sub, e);
    if (!r) return e->code;
    if (r->ncols != 1) return imdb_fail(e, IMDB_ERR_INVALID, "IN (SELECT ...) takes one column");
    uint8_t ta = x->xn[n->l].type, tb = r->ctype[0];
    if (!ta) return imdb_fail(e, IMDB_ERR_INVALID, "NULL cannot be an operand: the result would always be unknown (use IS NULL)");
    if (!imdb_x_comparable(imdb_xty_of(ta, 0, x->xn[n->l].eid), imdb_xty_of(tb, 0, r->ceid[0])))
        return imdb_fail(e, IMDB_ERR_INVALID, "IN compares %s with %s: values are not converted", imdb_type_name(ta),
                         imdb_type_name(tb));
    imdb_xset *s = xalloc(x, sizeof *s, e);
    if (!s || !(s->v = xalloc(x, (r->nrows ? r->nrows : 1) * sizeof *s->v, e))) return e->code;
    for (uint64_t i = 0; i < r->nrows; i++) {
        imdb_xval v;
        cell_xval(&r->cells[i], tb, r->cscale[0], r->ceid[0], &v);
        if (v.null) s->has_null = true;
        else s->v[s->n++] = v;
    }
    xsortc kc = {.site = 1, .c = cmp_xval};
    if (xsort(x, s->v, s->n, sizeof *s->v, &kc, e)) return e->code;
    x->xn[n->r].set = s;
    x->xn[n->r].type = tb;
    x->xn[n->r].scale = r->cscale[0];
    x->xn[n->r].eid = r->ceid[0];
    return IMDB_OK;
}

/* a subquery as a value (one column, at most one row: none is NULL) or EXISTS (a BOOL), a constant */
static int bind_subq(xctx *x, const xscope *sc, uint16_t k, imdb_err *e)
{
    const sql_stmt *st = sc->st;
    const sql_expr *n = &st->ex[k];
    imdb_xnode *b = &x->xn[k];
    if (n->sub < x->nown && x->own[n->sub].deferred) { /* P2 S4b: correlated: computed on each row (xenv_subq) */
        xcorr *c;
        if (bind_corr(x, sc, n->sub, &c, e)) return e->code;
        b->corr = 1;
        if (n->subk == 1) {
            b->type = IMDB_T_BOOL;
            return IMDB_OK;
        }
        if (n->subk != 0) return imdb_fail(e, IMDB_ERR_STATE, "IN's subquery read outside IN");
        if (c->ncols != 1) return imdb_fail(e, IMDB_ERR_INVALID, "a subquery as a value returns one column");
        b->type = c->ctype;
        b->scale = c->cscale;
        b->eid = c->ceid;
        return IMDB_OK;
    }
    const imdb_result *r = sub_result(x, n->sub, e);
    if (!r) return e->code;
    if (n->subk == 1) {
        b->type = IMDB_T_BOOL;
        b->k = (imdb_xval){.type = IMDB_T_BOOL, .i = r->nrows > 0};
        return IMDB_OK;
    }
    if (n->subk != 0) return imdb_fail(e, IMDB_ERR_STATE, "IN's subquery read outside IN");
    if (r->ncols != 1) return imdb_fail(e, IMDB_ERR_INVALID, "a subquery as a value returns one column");
    if (r->nrows > 1) return imdb_fail(e, IMDB_ERR_INVALID, "a subquery as a value returned more than one row");
    b->type = r->ctype[0];
    b->scale = r->cscale[0];
    b->eid = r->ceid[0];
    if (r->nrows) cell_xval(&r->cells[0], b->type, b->scale, b->eid, &b->k);
    else b->k = (imdb_xval){.type = b->type, .scale = b->scale, .eid = b->eid, .null = true};
    return IMDB_OK;
}

/* P2 S4b: a column the statement's own tables do not have, looked up in the statement directly around it (a
 * correlated subquery's outer reference): found, it is a constant for this run, the enclosing row's value (a typed
 * NULL in the bind-only pass), and its column joins the run's oref, the memo's key. Before the enclosing statement
 * has bound (its rset_prepare runs this one first) the run is deferred, the error standing until bind_corr decides
 * it; a name that scope does not have either keeps the statement's own error (a table two levels out is a later
 * step: nested_unresolved says so). Binding is the same on every run, so what it decides never depends on data. */
static int bind_outer(xctx *x, const xscope *sc, uint16_t k, imdb_err *e)
{
    int rc = e->code;
    if (rc != IMDB_ERR_NOTFOUND || !x->up) return rc;
    const sql_expr *n = &sc->st->ex[k];
    /* A qualified local name hides the outer range variable as a whole. A missing
     * column of that local table is an error, not permission to search outside. */
    if (n->qual[0]) {
        const sql_stmt *st = sc->st;
        if (sc->jt && (!strcmp(n->qual, st->alias[0] ? st->alias : st->table) ||
                       !strcmp(n->qual, st->alias2[0] ? st->alias2 : st->table2))) return rc;
        if (!sc->jt && sc->t && !strcmp(n->qual, st->alias[0] ? st->alias : sc->t->s.name)) return rc;
    }
    if (!x->upscope) {
        x->deferred = true;
        return rc;
    }
    const xscope *os = x->upscope;
    imdb_err e2 = {0};
    int c = -1, side = 0;
    if (os->jt) {
        if (join_col(os->st, os->jt, n->qual, n->col, &side, &c, &e2)) c = -1;
        else if ((c = jpos(os, side, c)) < 0) /* N slice 2a */
            return imdb_fail(e, IMDB_ERR_STATE, "a join's column %s is not carried through it (its keep rule)", n->col);
    } else if (os->t && os->cols) {
        c = one_col(os->st, os->t, n->qual, n->col, &e2);
    }
    if (c < 0) {
        /* the qualifier names a table there: its error (no such column) is the one to give */
        const sql_stmt *o = os->st;
        bool named = n->qual[0] && (os->jt ? !strcmp(n->qual, o->alias[0] ? o->alias : o->table) ||
                                                 !strcmp(n->qual, o->alias2[0] ? o->alias2 : o->table2)
                                           : !strcmp(n->qual, o->alias[0] ? o->alias : os->t->s.name));
        if (!e2.code || (e2.code == IMDB_ERR_NOTFOUND && !named)) return rc;
        imdb_err_clear(e); /* there, but ambiguous there: that scope's own error */
        return imdb_fail_from(e, &e2, "%s", e2.msg);
    }
    imdb_err_clear(e);
    imdb_xnode *b = &x->xn[k];
    b->outer = 1;
    b->col = -1;
    b->type = os->s->cols[c].type;
    b->scale = os->s->cols[c].scale;
    b->eid = os->s->cols[c].type == IMDB_T_CHAR ? os->s->cols[c].vlen : os->s->cols[c].eid; /* F3g; format 2: a CHAR's n */
    if (os->s->cols[c].type == IMDB_T_TEXT) /* format 2: a VARCHAR's width 1 (ts_lit: beside a CHAR a CHAR, as its own column is); a TEXT's alone */
        b->width = os->s->cols[c].vlen && x->db && x->db->log_format >= 2 ? 1 : 0;
    b->pgoid = os->s->cols[c].type == IMDB_T_INT64 && (os->s->cols[c].flags & IMDB_COL_PGOID); /* psql4 */
    if (x->upv) imdb_x_from_value(&x->upv[c], &b->k);
    else if (!x->probe) /* P2 S11: a run for no row is an uncorrelated one's, whose bind-only pass read nothing around */
        return imdb_fail(e, IMDB_ERR_STATE, "a nested SELECT read a column around it in a run for no row");
    else b->k = (imdb_xval){.type = b->type, .scale = b->scale, .eid = b->eid, .null = true};
    uint16_t i = 0;
    while (i < x->noref && x->oref[i] != c) i++;
    if (i == x->noref) {
        if (x->noref >= sizeof x->oref / sizeof *x->oref)
            return imdb_fail(e, IMDB_ERR_LIMIT, "a nested SELECT reads more than %u columns around it", 2 * IMDB_MAX_COLS);
        x->oref[x->noref++] = (uint16_t)c;
    }
    return IMDB_OK;
}

/* P2 S6: a window function, bound as a SELECT item's whole expression (sql_parse.c refuses one elsewhere): its type, its
 * arguments'. ROW_NUMBER, RANK, DENSE_RANK and NTILE INT64; LAG, LEAD, FIRST_VALUE and LAST_VALUE their value's (LAG's
 * and LEAD's default unified with it); an aggregate by the aggregate's rules. NTILE's buckets and LAG's offset are
 * integer literals; an aggregate inside one's arguments is a later step (it would need the group's slots twice). The
 * function itself is computed after the rows are (exec_window): in that run it is a typed NULL. */
static int bind_win(xctx *x, xscope *sc, uint16_t k, imdb_err *e)
{
    const sql_stmt *st = sc->st;
    const sql_expr *n = &st->ex[k];
    imdb_xnode *b = &x->xn[k];
    if (st->no_from) return imdb_fail(e, IMDB_ERR_INVALID, "a window function needs FROM");
    if (!sc->aggs || sc->in_agg) return imdb_fail(e, IMDB_ERR_INVALID, "a window function stands only as a SELECT item");
    if (imdb_sql_has_agg(st, n->l) || imdb_sql_has_agg(st, n->r) || imdb_sql_has_agg(st, n->x3))
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "an aggregate inside a window function's arguments: a later step");
    b->type = IMDB_T_INT64;
    b->scale = 0;
    b->eid = 0;
    switch (n->fn) {
    case WF_ROW_NUMBER:
    case WF_RANK:
    case WF_DENSE_RANK: return IMDB_OK;
    case WF_NTILE: {
        if (xbind(x, sc, n->l, e)) return e->code;
        if (dparam_int(x, st, n->l)) return IMDB_OK; /* N2a */
        const imdb_xval *c = &x->xn[n->l].k;
        if (st->ex[n->l].op != EX_LIT || c->type != IMDB_T_INT64 || c->null || c->i < 1 || c->i > INT64_MAX)
            return imdb_fail(e, IMDB_ERR_INVALID, "NTILE takes a positive integer");
        return IMDB_OK;
    }
    case WF_LAG:
    case WF_LEAD:
        if (n->r) {
            if (xbind(x, sc, n->r, e)) return e->code;
            const imdb_xval *c = &x->xn[n->r].k;
            if (!dparam_int(x, st, n->r) && (st->ex[n->r].op != EX_LIT || c->type != IMDB_T_INT64 || c->null || c->i < 0 || c->i > INT64_MAX))
                return imdb_fail(e, IMDB_ERR_INVALID, "LAG's and LEAD's offset is an integer, 0 or more");
        }
        __attribute__((fallthrough)); /* then the value, as FIRST_VALUE's */
    case WF_FIRST:
    case WF_LAST:
        if (xbind_v(x, sc, n->l, e)) return e->code;
        b->type = x->xn[n->l].type;
        b->scale = x->xn[n->l].scale;
        b->eid = b->type == IMDB_T_CHAR ? 0 : x->xn[n->l].eid; /* format 2: a window's CHAR no n (PostgreSQL's) */
        if (n->x3) { /* the default: one type with the value (an untyped NULL takes the value's) */
            if (xbind_v(x, sc, n->x3, e)) return e->code;
            imdb_xty u = imdb_xty_of(b->type, b->scale, b->eid);
            if (imdb_x_unify(&u, imdb_xty_of(x->xn[n->x3].type, x->xn[n->x3].scale, x->xn[n->x3].eid), "LAG's and LEAD's value and default are", e))
                return e->code;
            b->type = u.type, b->scale = u.scale, b->eid = u.type == IMDB_T_CHAR ? 0 : u.eid; /* format 2 */
            x_type_null(x, n->x3, u);
        }
        if (!b->type) b->type = IMDB_T_TEXT; /* LAG(NULL): a TEXT NULL, as SELECT NULL is */
        return IMDB_OK;
    case WF_AGG: {
        if (n->agg == AGG_COUNT_STAR) return IMDB_OK;
        if (xbind(x, sc, n->l, e)) return e->code;
        const imdb_xnode *a = &x->xn[n->l];
        bool num = a->type == IMDB_T_INT64 || a->type == IMDB_T_DECIMAL || a->type == IMDB_T_FLOAT64;
        if ((n->agg == AGG_SUM || n->agg == AGG_AVG) && !num && !(n->agg == AGG_SUM && a->type == IMDB_T_INTERVAL)) /* F3f */
            return imdb_fail(e, IMDB_ERR_INVALID, n->agg == AGG_SUM ? "SUM needs an INT64, DECIMAL, FLOAT64 or INTERVAL value"
                                                                  : "AVG needs an INT64, DECIMAL or FLOAT64 value");
        if (n->agg == AGG_COUNT) return IMDB_OK;
        b->type = a->type;
        b->scale = a->scale;
        b->eid = a->type == IMDB_T_CHAR ? 0 : a->eid; /* F3g: MIN's and MAX's; format 2: a CHAR's n none */
        if (n->agg == AGG_AVG && a->type != IMDB_T_FLOAT64) { /* SUM / COUNT by the division rule, as AVG is (1e) */
            unsigned s = (a->type == IMDB_T_DECIMAL ? a->scale : 0u) + 6u;
            if (s > IMDB_X_MAX_SCALE) return imdb_fail(e, IMDB_ERR_LIMIT, "AVG of a DECIMAL past %u decimal places", IMDB_X_MAX_SCALE - 6);
            b->type = IMDB_T_DECIMAL;
            b->scale = (uint8_t)s;
        }
        return IMDB_OK;
    }
    }
    return imdb_fail(e, IMDB_ERR_STATE, "an unknown window function");
}

static int xbind_node(xctx *x, xscope *sc, uint16_t k, imdb_err *e)
{
    const sql_expr *n = &sc->st->ex[k];
    imdb_xnode *b = &x->xn[k];
    switch (n->op) {
    case EX_LIT:
        if (bind_xlit(x, &n->lit, &b->k, e)) return e->code;
        b->dparam = dparam_of(x, &n->lit) ? n->lit.param : 0; /* N2a */
        b->type = b->k.type;
        b->scale = b->k.scale;
        b->eid = b->k.eid; /* F3g: a parameter's */
        return IMDB_OK;
    case EX_COL: {
        if (!sc->cols) return imdb_fail(e, IMDB_ERR_INVALID, "column %s cannot be read here: VALUES takes constants", n->col);
        int c, side = 0;
        const imdb_column *cd; /* its type: a join's side's own (P2 S8: an upsert's two sides share one schema, with no
                                * combined copy) */
        if (sc->jt) {
            if (join_col(sc->st, sc->jt, n->qual, n->col, &side, &c, e)) return bind_outer(x, sc, k, e); /* P2 S4b */
            cd = &sc->jt[side]->s.cols[c];
            if ((c = jpos(sc, side, c)) < 0) /* N slice 2a */
                return imdb_fail(e, IMDB_ERR_STATE, "a join's column %s is not carried through it (its keep rule)", n->col);
        } else if ((c = one_col(sc->st, sc->t, n->qual, n->col, e)) < 0) {
            return bind_outer(x, sc, k, e); /* P2 S4b: a column of the statement around this one, or the error */
        } else {
            cd = &sc->s->cols[c];
        }
        if (sc->group_col >= 0 && !sc->in_agg && c != sc->group_col)
            return imdb_fail(e, IMDB_ERR_INVALID, "column %s must be the GROUP BY column or inside an aggregate", n->col);
        if (sc->ngk && !sc->in_agg && !sc->in_key) /* P2 S2: grouped by trees, a column stands in a key or an aggregate */
            return imdb_fail(e, IMDB_ERR_INVALID, "column %s must be a GROUP BY key, or inside one or an aggregate", n->col);
        b->col = (int16_t)c;
        b->type = cd->type;
        b->scale = cd->scale;
        b->eid = cd->type == IMDB_T_CHAR ? cd->vlen : cd->eid; /* F3g; format 2: a CHAR column's n (a view column's, op 20) */
        b->width = cd->type == IMDB_T_INT64 ? cd->precision
                   : cd->type == IMDB_T_TEXT && cd->vlen && x->db && x->db->log_format >= 2 ? 1 : 0; /* N2a; format 2 (a format-2 copy's alone): 1 a VARCHAR
                                                                                             * column's (ts_lit: beside a CHAR, one) */
        b->pgoid = cd->type == IMDB_T_INT64 && (cd->flags & IMDB_COL_PGOID); /* psql4 */
        return IMDB_OK;
    }
    case EX_AGG: {
        if (!sc->aggs || sc->in_agg)
            return imdb_fail(e, IMDB_ERR_INVALID, sc->in_agg ? "an aggregate inside an aggregate"
                                                            : "an aggregate stands only in a SELECT list");
        b->type = IMDB_T_INT64; /* COUNT */
        if (n->l) {
            sc->in_agg = true;
            int rc = xbind(x, sc, n->l, e);
            sc->in_agg = false;
            if (rc) return rc;
            const imdb_xnode *a = &x->xn[n->l];
            bool num = a->type == IMDB_T_INT64 || a->type == IMDB_T_DECIMAL || a->type == IMDB_T_FLOAT64;
            if (n->dist && a->type == IMDB_T_INTERVAL) return iv_unsupported(e, "an aggregate's DISTINCT"); /* F3f */
            if (a->type == IMDB_T_I2ARRAY && n->agg != AGG_COUNT) /* D42 #6: COUNT counts one; MIN and MAX would compare */
                return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "%s of a %s: an aggregate reads its elements (a[i])", n->agg == AGG_MIN ? "MIN" : n->agg == AGG_MAX ? "MAX" : n->agg == AGG_SUM ? "SUM" : "AVG", imdb_type_name(a->type));
            if ((n->agg == AGG_SUM || n->agg == AGG_AVG) && !num && !(n->agg == AGG_SUM && a->type == IMDB_T_INTERVAL)) /* F3f */
                return imdb_fail(e, IMDB_ERR_INVALID, n->agg == AGG_SUM ? "SUM needs an INT64, DECIMAL, FLOAT64 or INTERVAL value"
                                                                      : "AVG needs an INT64, DECIMAL or FLOAT64 value");
            if (n->agg != AGG_COUNT) b->type = a->type, b->scale = a->scale, b->eid = a->type == IMDB_T_CHAR ? 0 : a->eid; /* F3g: MIN's and MAX's; format 2: a CHAR's n none (PostgreSQL's typmod -1) */
            if (n->agg == AGG_AVG && a->type != IMDB_T_FLOAT64) { /* 1e: SUM / COUNT by the division rule: six more places */
                unsigned s = (a->type == IMDB_T_DECIMAL ? a->scale : 0u) + 6u;
                if (s > IMDB_X_MAX_SCALE)
                    return imdb_fail(e, IMDB_ERR_LIMIT, "AVG of a DECIMAL past %u decimal places", IMDB_X_MAX_SCALE - 6);
                b->type = IMDB_T_DECIMAL;
                b->scale = (uint8_t)s;
            }
        }
        if (n->x3) { /* P2 S2: FILTER (WHERE c), a condition over the row, as the argument is */
            sc->in_agg = true;
            int rc = xbind(x, sc, n->x3, e);
            sc->in_agg = false;
            if (rc) return rc;
            if (x->xn[n->x3].type != IMDB_T_BOOL)
                return imdb_fail(e, IMDB_ERR_INVALID, "FILTER takes a condition: a comparison, IS NULL, AND, OR, NOT or a BOOL");
        }
        if (sc->nslot >= IMDB_MAX_COLS)
            return imdb_fail(e, IMDB_ERR_LIMIT, "more than %u aggregates in expressions of one SELECT list", IMDB_MAX_COLS);
        if (sc->agg_nodes) sc->agg_nodes[sc->nslot] = k;
        b->slot = sc->nslot++;
        return IMDB_OK;
    }
    case EX_NEG:
        if (xbind(x, sc, n->l, e)) return e->code;
        if (x->dpar && !x->xn[n->l].type && x->xn[n->l].dparam) { /* N2a: undecided still: the use around it decides */
            b->type = 0;
            b->dparam = x->xn[n->l].dparam;
            return IMDB_OK;
        }
        b->type = x->xn[n->l].type;
        b->scale = x->xn[n->l].scale;
        if (b->type != IMDB_T_INT64 && b->type != IMDB_T_DECIMAL && b->type != IMDB_T_FLOAT64 && b->type != IMDB_T_INTERVAL)
            return imdb_fail(e, IMDB_ERR_INVALID, "arithmetic takes INT64, DECIMAL and FLOAT64 values (and - an INTERVAL)");
        return IMDB_OK;
    case EX_SUBQ: return bind_subq(x, sc, k, e); /* P2 S4 */
    case EX_WIN: return bind_win(x, sc, k, e); /* P2 S6 */
    case EX_FN: /* P2 S1 */
    case EX_CASE:
    case EX_CAST: return xbind_s1(x, sc, k, e);
    case EX_CMP: { /* a BOOL (1c): the operands comparable (two numbers, or one type), never converted */
        b->type = IMDB_T_BOOL;
        if (xbind(x, sc, n->l, e)) return e->code;
        if (n->cmp == CMP_ISNULL || n->cmp == CMP_NOTNULL) return IMDB_OK;
        if ((n->cmp == CMP_IN || n->cmp == CMP_NOTIN) && sc->st->ex[n->r].op == EX_SUBQ) return bind_inset(x, sc, k, e);
        if (n->cmp == CMP_IN || n->cmp == CMP_NOTIN) { /* P2 S1: each value comparable with the operand */
            imdb_xlist it;
            imdb_xlist_start(&it, sc->st, n->r);
            for (uint16_t a = imdb_xlist_next(&it); a; a = imdb_xlist_next(&it)) {
                if (xbind_v(x, sc, a, e)) return e->code;
                uint16_t nd = x->npdecl;
                x->npdecl = 0; /* format 2: beside a CHAR, IN's $n a CHAR whatever its PREPARE declares (PostgreSQL 14's) */
                if (oid_lit(x, sc->st, n->l, a, e)) return e->code; /* psql4: IN ('16394', ...) beside an oid column */
                int rl = is_ts(x->xn[n->l].type) && ts_lit(x, sc->st, a, x->xn[n->l].type, x->xn[n->l].eid, e);
                x->npdecl = nd;
                if (rl) return e->code;
                uint8_t ta = x->xn[n->l].type, tb = x->xn[a].type;
                if (tb && !imdb_x_comparable(imdb_xty_of(ta, 0, x->xn[n->l].eid), imdb_xty_of(tb, 0, x->xn[a].eid)))
                    return imdb_fail(e, IMDB_ERR_INVALID, "IN compares %s with %s: values are not converted",
                                     imdb_type_name(ta), imdb_type_name(tb));
                x_type_null_w(x, a, imdb_xty_of(ta, x->xn[n->l].scale, x->xn[n->l].eid), x->xn[n->l].width); /* N2a */
            }
            return IMDB_OK;
        }
        if (n->cmp == CMP_LIKE || n->cmp == CMP_NOTLIKE) { /* P2 S1 */
            if (xbind(x, sc, n->r, e) || (n->x3 && xbind(x, sc, n->x3, e))) return e->code;
            for (int q = 0; q < 3; q++) { /* N2a: a describe's $n in a LIKE is TEXT */
                uint16_t o = q == 0 ? n->l : q == 1 ? n->r : n->x3;
                if (o && x->xn[o].dparam && !x->xn[o].type) x_type_null(x, o, imdb_xty_of(IMDB_T_TEXT, 0, 0));
            }
            if ((x->xn[n->l].type != IMDB_T_TEXT && x->xn[n->l].type != IMDB_T_CHAR) || /* format 2: a CHAR matched padded */
                x->xn[n->r].type != IMDB_T_TEXT ||
                (n->x3 && x->xn[n->x3].type != IMDB_T_TEXT))
                return imdb_fail(e, IMDB_ERR_INVALID, "LIKE takes TEXT values");
            return IMDB_OK;
        }
        if (n->cmp >= CMP_RX && n->cmp <= CMP_NRXI) { /* s100 (2): TEXT ~ TEXT; a NULL or a describe's $n typed TEXT */
            if (xbind(x, sc, n->r, e)) return e->code;
            x_type_null(x, n->l, imdb_xty_of(IMDB_T_TEXT, 0, 0));
            x_type_null(x, n->r, imdb_xty_of(IMDB_T_TEXT, 0, 0));
            if (x->xn[n->l].type != IMDB_T_TEXT || x->xn[n->r].type != IMDB_T_TEXT)
                return imdb_fail(e, IMDB_ERR_INVALID, "a regular expression operator (~, ~*, !~, !~*) takes TEXT values");
            const imdb_xnode *pn = &x->xn[n->r]; /* a literal pattern checked here: its refusal never waits for a row */
            if (sc->st->ex[n->r].op == EX_LIT && !pn->k.null && pn->k.type == IMDB_T_TEXT)
                return imdb_x_regex(NULL, 0, pn->k.s, pn->k.len, n->cmp == CMP_RXI || n->cmp == CMP_NRXI, NULL, NULL, e);
            return IMDB_OK;
        }
        uint16_t ops[2] = {n->r, n->x3};
        for (int i = 0; i < (n->cmp == CMP_BETWEEN ? 2 : 1); i++) {
            if (xbind(x, sc, ops[i], e)) return e->code;
            /* a string literal against a TIMESTAMP is a timestamp, as against a TIMESTAMP column in today's form
             * (ts >= '2026-01-01' OR k): read as one, never compared as text */
            if (oid_lit(x, sc->st, n->l, ops[i], e) || oid_lit(x, sc->st, ops[i], n->l, e)) return e->code; /* psql4 */
            if (is_ts(x->xn[n->l].type) && ts_lit(x, sc->st, ops[i], x->xn[n->l].type, x->xn[n->l].eid, e)) return e->code;
            if (is_ts(x->xn[ops[i]].type) && ts_lit(x, sc->st, n->l, x->xn[ops[i]].type, x->xn[ops[i]].eid, e)) return e->code;
            dparam_pair(x, n->l, ops[i]); /* N2a: a describe's $n takes the other operand's type */
            uint8_t ta = x->xn[n->l].type, tb = x->xn[ops[i]].type;
            if (!imdb_x_comparable(imdb_xty_of(ta, 0, x->xn[n->l].eid), imdb_xty_of(tb, 0, x->xn[ops[i]].eid)))
                return imdb_fail(e, IMDB_ERR_INVALID, "a comparison of %s with %s: values are not converted",
                                 imdb_type_name(ta), imdb_type_name(tb));
            if (ta == IMDB_T_BOOL && n->cmp != CMP_EQ && n->cmp != CMP_NE) /* as a BOOL column's own predicates */
                return imdb_fail(e, IMDB_ERR_INVALID, "BOOL values support only = and !=");
        }
        return IMDB_OK;
    }
    case EX_AND:
    case EX_OR:
    case EX_NOT:
        b->type = IMDB_T_BOOL;
        for (int i = 0; i < (n->op == EX_NOT ? 1 : 2); i++) {
            uint16_t o = i ? n->r : n->l;
            if (xbind(x, sc, o, e)) return e->code;
            if (x->dpar && !x->xn[o].type && x->xn[o].dparam) x_type_null(x, o, imdb_xty_of(IMDB_T_BOOL, 0, 0)); /* N2a */
            if (x->xn[o].type != IMDB_T_BOOL)
                return imdb_fail(e, IMDB_ERR_INVALID, "AND, OR and NOT take conditions: comparisons, IS NULL or BOOL values");
        }
        return IMDB_OK;
    default:
        if (xbind(x, sc, n->l, e) || xbind(x, sc, n->r, e)) return e->code;
        dparam_pair(x, n->l, n->r); /* N2a */
        return imdb_x_type(n->op, x->xn[n->l].type, x->xn[n->l].scale, x->xn[n->r].type, x->xn[n->r].scale, &b->type,
                           &b->scale, e);
    }
}

/* a column's index in the scope's row, or -1 (never an error: x_same asks whether two names are one column) */
static int col_quiet(const xscope *sc, const sql_expr *n)
{
    imdb_err se = {0};
    int c, side;
    if (sc->jt) return join_col(sc->st, sc->jt, n->qual, n->col, &side, &c, &se) ? -1 : jpos(sc, side, c);
    return (c = one_col(sc->st, sc->t, n->qual, n->col, &se)) < 0 ? -1 : c;
}

/* P2 S2: two trees one expression (an item's subtree and a GROUP BY key): each node's kind and constants alike, a
 * literal by its kind and text, a column by the column it names (t.g is g); 1 + a is not a + 1 (PostgreSQL's rule) */
static bool x_same(const xctx *x, const xscope *sc, uint16_t a, uint16_t b)
{
    if (a == b) return true;
    if (!a || !b) return false;
    const sql_expr *p = &sc->st->ex[a], *q = &sc->st->ex[b];
    if (p->op != q->op || p->agg != q->agg || p->cmp != q->cmp || p->fn != q->fn || p->nargs != q->nargs || p->sub != q->sub ||
        p->ctype != q->ctype || p->cscale != q->cscale || p->cprec != q->cprec || p->cvlen != q->cvlen || p->dist != q->dist ||
        p->oidk != q->oidk) /* s100: 'x'::regclass is not 'x'::regtype */
        return false;
    if (p->op == EX_LIT)
        return p->lit.kind == q->lit.kind && p->lit.neg == q->lit.neg && p->lit.bval == q->lit.bval &&
               p->lit.param == q->lit.param && p->lit.len == q->lit.len && p->lit.kind != LIT_EXPR &&
               (!p->lit.len || !memcmp(x->sql + p->lit.off, x->sql + q->lit.off, p->lit.len));
    if (p->op == EX_CAST && p->ctype == IMDB_T_ENUM && strcmp(p->col, q->col)) return false; /* F3g: its type's name */
    if (p->op == EX_COL) {
        int ca = col_quiet(sc, p);
        return ca >= 0 && ca == col_quiet(sc, q);
    }
    return x_same(x, sc, p->l, q->l) && x_same(x, sc, p->r, q->r) && x_same(x, sc, p->x3, q->x3);
}

/* grouped by trees (P2 S2), a subtree outside an aggregate equal to a key is bound as itself (its columns stand: they
 * are the key's) and read over a group from the key's slot; any other column there is refused (xbind_node) */
static int xbind(xctx *x, xscope *sc, uint16_t k, imdb_err *e)
{
    if (sc->ngk && !sc->in_agg && !sc->in_key)
        for (uint8_t j = 0; j < sc->ngk; j++) {
            if (!x_same(x, sc, k, sc->gk[j])) continue;
            sc->in_key++;
            int rc = xbind_node(x, sc, k, e);
            sc->in_key--;
            if (rc) return rc;
            x->xn[k].gslot = (uint16_t)(IMDB_X_GSLOT0 + j + 1);
            return IMDB_OK;
        }
    return xbind_node(x, sc, k, e);
}

/* a tree of constants (VALUES) bound, computed and stored by assignment into column c (row: a row write's, through
 * imdb_x_assign_env) */
static int bind_const_tree(xctx *x, const sql_stmt *st, uint16_t k, const imdb_column *c, bool row, imdb_value *out, imdb_err *e)
{
    xscope sc = {.st = st, .group_col = -1};
    imdb_xval v;
    if (x->dpar) { /* N2a: a describe types the tree (its $n by their uses, an undecided root by the column) and computes nothing */
        if (xnodes(x, st, e) || xbind(x, &sc, k, e)) return e->code;
        if (!x->xn[k].type && x->xn[k].dparam) x_type_null(x, k, imdb_xty_of(c->type, c->scale, c->eid));
        dparam_zero(c, out);
        return IMDB_OK;
    }
    if (xnodes(x, st, e) || xbind(x, &sc, k, e) || imdb_x_eval(st, x->xn, k, NULL, NULL, &x->env, &v, e)) return e->code;
    return row ? imdb_x_assign_env(c, &v, &x->env, out, e) : imdb_x_assign(c, &v, out, e);
}

/* ---- predicates ------------------------------------------------------------------ */

typedef struct bpred {
    uint16_t col;
    uint8_t type;
    uint8_t op;
    bool neg;
    bool byval;              /* compared by value (a, b: imdb_value_cmp): TEXT, UUID, BYTEA, a wide DECIMAL (F3e), an INTERVAL (F3f) */
    int64_t lo, hi;          /* else int-like: inclusive range */
    imdb_value a, b;         /* TEXT */
} bpred;

/* F3e: a DECIMAL past 18 digits: its segment column is 16-byte cells, no i64 array (lake.c seg_bytes), so no fast path,
 * no zone map and no int64 range: its predicates compare by value, exactly, as a byte string's do */
static bool dec_wide_col(const imdb_column *c) { return c->type == IMDB_T_DECIMAL && imdb_dec_wide(c->precision); }
static bool pred_byval(const imdb_column *c) { return imdb_type_bytes(c->type) || imdb_col_fixed16(c); } /* F3f: INTERVAL by its span */

typedef struct qspec {
    imdb_table *t;
    uint64_t snap;
    uint64_t pend;           /* the reader's pending marker (seq + 1 in its transaction), 0 for none */
    bpred p[IMDB_MAX_PREDICATES];
    uint16_t np;
    bool never;              /* an empty range: nothing can match */
    int pk_pred, subj_pred;  /* PK: an equality on every key column (key_pred[0]); SUBJECT: one on it; -1 */
    int key_pred[IMDB_MAX_KEY_COLS]; /* F4: each key column's first equality predicate, -1 */
    int ord_pred;            /* a predicate an ordered index serves (choose_ordered), -1 */
    const imdb_index *ord_idx;
    uint8_t ord_neq;         /* its first ord_neq columns are equalities (predicates ord_eq), */
    int16_t ord_eq[IMDB_MAX_INDEX_COLS], ord_rng; /* then a range on the next (ord_rng), or -1 */
    bool all_versions;       /* ERASE: match every non-stub version regardless of snapshot */
    bool ord_only;           /* the ordered index alone answers (ordered_only) */
    const imdb_result *rset; /* P2 S4: the rows of a nested SELECT when the table is one (path_rset reads them), else NULL */
} qspec;

/* F4: an equality on column col (predicate i) counts toward the key path; once every key column has one, pk_pred is
 * key_pred[0]. A row set's pseudo table has no key (npk 0) and so no key path */
static void note_key_eq(const imdb_schema *s, qspec *q, int col, int i)
{
    if (!s->npk) return;
    for (int k = 0; k < s->npk; k++)
        if ((int)s->key[k] == col) {
            if (q->key_pred[k] < 0) q->key_pred[k] = i;
            break;
        }
    if (q->pk_pred >= 0) return;
    for (int k = 0; k < s->npk; k++)
        if (q->key_pred[k] < 0) return;
    q->pk_pred = q->key_pred[0];
}

static void key_pred_reset(qspec *q)
{
    for (int k = 0; k < (int)IMDB_MAX_KEY_COLS; k++) q->key_pred[k] = -1;
}

static bool is_key_col(const imdb_schema *s, int c)
{
    for (int k = 0; k < s->npk; k++)
        if ((int)s->key[k] == c) return true;
    return false;
}

/* F4: ON CONFLICT's target names exactly the key's columns, in any order (PostgreSQL's inference) */
static bool names_key(const imdb_schema *s, const char (*names)[IMDB_MAX_IDENT + 1], uint8_t n)
{
    if (n != s->npk) return false;
    for (uint8_t i = 0; i < n; i++) {
        if (!is_key_col(s, imdb_schema_col(s, names[i]))) return false;
        for (uint8_t j = 0; j < i; j++)
            if (strcmp(names[j], names[i]) == 0) return false;
    }
    return true;
}

/* An ordered index for the bound predicates: equalities on its first columns, then perhaps a
 * range (not a negation) on the next. The one with the most equalities wins, then one with the
 * range, then the first by name (a table keeps its indexes sorted). lead >= 0: only an index whose
 * first column is lead (plan C's probe of a join key), else any. */
static void choose_ordered(qspec *q, int lead)
{
    const imdb_table *t = q->t;
    q->ord_pred = q->ord_rng = -1;
    q->ord_idx = NULL;
    q->ord_neq = 0;
    for (uint32_t k = 0; k < t->nidx; k++) {
        const imdb_index *ix = &t->idx[k];
        if (!ix->ox || (lead >= 0 && ix->d.cols[0] != lead)) continue;
        int16_t eq[IMDB_MAX_INDEX_COLS] = {0}, rng = -1;
        uint8_t neq = 0;
        for (uint8_t c = 0; c < ix->d.ncols; c++) {
            int16_t pe = -1, pr = -1;
            for (uint16_t i = 0; i < q->np; i++) {
                const bpred *b = &q->p[i];
                if (b->col != ix->d.cols[c] || b->neg) continue;
                if (b->op == CMP_EQ && pe < 0) pe = (int16_t)i;
                else if ((b->op == CMP_LT || b->op == CMP_LE || b->op == CMP_GT || b->op == CMP_GE || b->op == CMP_BETWEEN) &&
                         pr < 0)
                    pr = (int16_t)i;
            }
            if (pe >= 0) {
                eq[neq++] = pe;
                continue;
            }
            rng = pr;
            break;
        }
        if (!neq && rng < 0) continue;
        if (q->ord_idx && (neq < q->ord_neq || (neq == q->ord_neq && (rng < 0 || q->ord_rng >= 0)))) continue;
        q->ord_idx = ix;
        q->ord_neq = neq;
        memcpy(q->ord_eq, eq, sizeof eq);
        q->ord_rng = rng;
        q->ord_pred = neq ? eq[0] : rng;
    }
}

/* a column of a one-table statement: a qualifier must name the table, or its alias */
static int one_col(const sql_stmt *st, const imdb_table *t, const char *qual, const char *name, imdb_err *e)
{
    if (qual[0] && strcmp(qual, st->alias[0] ? st->alias : t->s.name) != 0)
        return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_TABLE, "no table %s in this statement", qual);
    int col = imdb_schema_col(&t->s, name);
    if (col < 0) return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_COLUMN, "no column %s in table %s", name, t->s.name);
    return col;
}

/* a NULL to compare with: the literal NULL, or (N1b) a parameter holding one: refused before it binds, so a NOT NULL column's
 * check never answers for it (the same refusal, either way) */
static bool lit_null(const xctx *x, const sql_lit *l)
{
    const imdb_value *pv = param_at(x, l); /* N2a: a describe's declared placeholder never NULL */
    return l->kind == LIT_NULL || (pv && pv->null);
}

/* One predicate on column col of q's table. post: evaluated on a row a LEFT join may have
 * NULL-extended, so IS NULL is a real test even on a NOT NULL column. */
static bool char_text_param(const xctx *x, const sql_cmp *c, const imdb_column *cd); /* format 2 (below) */

static int bind_pred(xctx *x, const sql_cmp *c, int col, bool post, qspec *q, imdb_err *e)
{
    imdb_table *t = q->t;
    const imdb_column *cd = &t->s.cols[col];
    bpred *b = &q->p[q->np++];
    memset(b, 0, sizeof *b);
    b->col = (uint16_t)col;
    b->type = cd->type;
    b->byval = pred_byval(cd); /* F3e */
    b->op = c->op;
    if (c->op == CMP_ISNULL || c->op == CMP_NOTNULL) {
        if (!post && !(cd->flags & IMDB_COL_NULLABLE)) { /* never NULL: IS NULL matches nothing, IS NOT NULL everything */
            if (c->op == CMP_ISNULL) q->never = true;
            q->np--;
        }
        return IMDB_OK;
    }
    if (cd->type == IMDB_T_I2ARRAY) /* D42 #6: a catalog array compares with nothing (IS NULL above alone) */
        return arr_unsupported(e, "a comparison");
    if (lit_null(x, &c->a) || (c->op == CMP_BETWEEN && lit_null(x, &c->b))) /* N1b: a NULL parameter as a literal NULL */
        return imdb_fail(e, IMDB_ERR_INVALID, "a comparison with NULL is never true; use IS NULL or IS NOT NULL");
    if (char_text_param(x, c, cd))
        return imdb_fail(e, IMDB_ERR_INVALID, "a CHAR compared with a parameter declared TEXT"); /* format 2: falls_back's residual */
    if (bind_lit(x, &c->a, cd, true, &b->a, e)) return e->code;
    if (c->op == CMP_BETWEEN && bind_lit(x, &c->b, cd, true, &b->b, e)) return e->code;
    /* Parameters obey the same rule as literal NULL. Never interpret a
     * NULL's unused value bytes as a numeric bound or a TEXT key. */
    if (b->a.null || (c->op == CMP_BETWEEN && b->b.null))
        return imdb_fail(e, IMDB_ERR_INVALID, "a comparison with NULL is never true; use IS NULL or IS NOT NULL");
    if (cd->type == IMDB_T_BOOL && c->op != CMP_EQ && c->op != CMP_NE)
        return imdb_fail(e, IMDB_ERR_INVALID, "BOOL column %s supports only = and !=", cd->name);
    if (!b->byval) {
        int64_t v = b->a.i;
        b->lo = INT64_MIN;
        b->hi = INT64_MAX;
        switch (c->op) {
        case CMP_EQ: b->lo = b->hi = v; break;
        case CMP_NE: b->lo = b->hi = v; b->neg = true; break;
        case CMP_LT: if (v == INT64_MIN) q->never = true; else b->hi = v - 1; break;
        case CMP_LE: b->hi = v; break;
        case CMP_GT: if (v == INT64_MAX) q->never = true; else b->lo = v + 1; break;
        case CMP_GE: b->lo = v; break;
        case CMP_BETWEEN: b->lo = v; b->hi = b->b.i; if (b->lo > b->hi) q->never = true; break;
        }
    } else if (c->op == CMP_BETWEEN && imdb_value_cmp(&b->a, &b->b) > 0) {
        q->never = true;
    }
    if (c->op == CMP_EQ) note_key_eq(&t->s, q, col, q->np - 1);
    if (c->op == CMP_EQ && col == t->s.subject && q->subj_pred < 0) q->subj_pred = q->np - 1;
    return IMDB_OK;
}

/* format 2: a flat comparison of a CHAR column with a $n its PREPARE declared TEXT: compared as text (PostgreSQL's p(text)),
 * so never through the key, an index or a zone: bind_pred refuses it and falls_back makes it the tree's residual, by this
 * one condition (every flat conjunct has its comparison node, nl: sql_parse.c conjunct) */
static bool char_text_param(const xctx *x, const sql_cmp *c, const imdb_column *cd)
{
    return cd->type == IMDB_T_CHAR && !c->lx && c->nl && c->op != CMP_ISNULL && c->op != CMP_NOTNULL &&
           (param_text_declared(x, &c->a) || (c->op == CMP_BETWEEN && param_text_declared(x, &c->b)));
}

static bool falls_back(const xctx *x, const sql_cmp *c, const imdb_column *cd);

/* P2 S4b: a WHERE conjunct `inner op outer` (two columns: one of this statement's table, one of the statement around
 * it) on a run for a row, whose value is then known: a plain predicate, so the run takes the primary key, the subject
 * or an index as it would for a literal (each run of a correlated subquery a lookup, not a scan). Only where the two
 * types are one (a DECIMAL at one scale) and the comparison is plain; anything else stays a residual, as the
 * bind-only pass leaves every one (its binding records the outer column, the memo's key, and decides every error). */
static bool corr_pred(xctx *x, const sql_stmt *st, uint16_t i, qspec *q)
{
    static const uint8_t FLIP[] = {0, CMP_EQ, CMP_NE, CMP_GT, CMP_GE, CMP_LT, CMP_LE}; /* a op b is b FLIP[op] a */
    const sql_expr *n = &st->ex[st->where[i].lx];
    if (n->op != EX_CMP || n->cmp < CMP_EQ || n->cmp > CMP_GE || !n->l || !n->r) return false;
    const sql_expr *in = &st->ex[n->l], *out = &st->ex[n->r];
    if (in->op != EX_COL || out->op != EX_COL) return false;
    uint8_t op = n->cmp;
    imdb_err e2 = {0};
    int ci = one_col(st, q->t, in->qual, in->col, &e2), co = one_col(st, q->t, out->qual, out->col, &e2);
    if (ci >= 0 && co >= 0) return false; /* both this table's */
    if (ci < 0) {                         /* the column of this table on the right */
        const sql_expr *s = in;
        in = out;
        out = s;
        ci = co;
        op = FLIP[op];
        if (ci < 0) return false;
    }
    if (out->qual[0] && !strcmp(out->qual, st->alias[0] ? st->alias : q->t->s.name)) return false;
    const xscope *os = x->upscope;
    int c = -1, side = 0;
    if (os->jt) {
        if (join_col(os->st, os->jt, out->qual, out->col, &side, &c, &e2)) return false;
        if ((c = jpos(os, side, c)) < 0) return false; /* N slice 2a: not carried: the binder's hard error decides */
    } else if (!os->t || !os->cols || (c = one_col(os->st, os->t, out->qual, out->col, &e2)) < 0) {
        return false;
    }
    const imdb_column *cd = &q->t->s.cols[ci], *od = &os->s->cols[c];
    if (od->type != cd->type || (cd->type == IMDB_T_DECIMAL && (od->scale != cd->scale || dec_wide_col(od) != dec_wide_col(cd))) ||
        (cd->type == IMDB_T_ENUM && od->eid != cd->eid)) /* F3g */
        return false; /* F3e: a DECIMAL of the same form too (a wide outer value is no int64 bound): else a residual */
    if (cd->type == IMDB_T_BOOL && op != CMP_EQ && op != CMP_NE) return false;
    if (q->np >= IMDB_MAX_PREDICATES) return false;
    x->asp[i] = true;
    const imdb_value *v = &x->upv[c];
    if (v->null) { /* a comparison with NULL: UNKNOWN on every row */
        q->never = true;
        return true;
    }
    bpred *b = &q->p[q->np++];
    memset(b, 0, sizeof *b);
    b->col = (uint16_t)ci;
    b->type = cd->type;
    b->byval = pred_byval(cd); /* F3e */
    b->op = op;
    b->a = *v;
    if (!b->byval) {
        b->lo = INT64_MIN;
        b->hi = INT64_MAX;
        switch (op) {
        case CMP_EQ: b->lo = b->hi = v->i; break;
        case CMP_NE: b->lo = b->hi = v->i; b->neg = true; break;
        case CMP_LT: if (v->i == INT64_MIN) q->never = true; else b->hi = v->i - 1; break;
        case CMP_LE: b->hi = v->i; break;
        case CMP_GT: if (v->i == INT64_MAX) q->never = true; else b->lo = v->i + 1; break;
        case CMP_GE: b->lo = v->i; break;
        }
    }
    if (op == CMP_EQ) note_key_eq(&q->t->s, q, ci, q->np - 1);
    if (op == CMP_EQ && ci == q->t->s.subject && q->subj_pred < 0) q->subj_pred = q->np - 1;
    return true;
}

static int bind_preds(xctx *x, const sql_stmt *st, qspec *q, imdb_err *e)
{
    q->pk_pred = q->subj_pred = q->ord_pred = -1;
    key_pred_reset(q);
    for (uint16_t i = 0; i < st->nwhere; i++) {
        if (st->where[i].lx && x->upv && corr_pred(x, st, i, q)) continue; /* P2 S4b: inner op outer, on a run for a row */
        if (st->where[i].lx) continue; /* a tree's: the sink's (bind_resid) */
        int col = one_col(st, q->t, st->where[i].qual, st->where[i].col, e);
        if (col == IMDB_ERR_NOTFOUND && x->up && st->where[i].nl) { /* P2 S4b: perhaps a column around it: a residual
                                                                    * through its comparison node (bind_outer decides) */
            x->fb[i] = true;
            imdb_err_clear(e);
            continue;
        }
        if (col < 0) return col;
        uint16_t np = q->np;
        if (bind_pred(x, &st->where[i], col, false, q, e)) {
            if (!falls_back(x, &st->where[i], &q->t->s.cols[col])) return e->code;
            q->np = np; /* the literal is another numeric kind: a residual (bind_resid) */
            x->fb[i] = true;
            imdb_err_clear(e);
        }
    }
    choose_ordered(q, -1);
    return IMDB_OK;
}

static bool pred_ok(const bpred *b, const imdb_value *v)
{
    if (b->op == CMP_ISNULL) return v->null;
    if (b->op == CMP_NOTNULL) return !v->null;
    if (v->null) return false; /* a comparison with NULL is not true (WHERE is a conjunction) */
    if (!b->byval) {
        bool in = v->i >= b->lo && v->i <= b->hi;
        return b->neg ? !in : in;
    }
    int c = imdb_value_cmp(v, &b->a);
    switch (b->op) {
    case CMP_EQ: return c == 0;
    case CMP_NE: return c != 0;
    case CMP_LT: return c < 0;
    case CMP_LE: return c <= 0;
    case CMP_GT: return c > 0;
    case CMP_GE: return c >= 0;
    case CMP_BETWEEN: return c >= 0 && imdb_value_cmp(v, &b->b) <= 0;
    }
    return false;
}

static bool preds_ok(const qspec *q, const imdb_value *vals)
{
    for (uint16_t i = 0; i < q->np; i++)
        if (!pred_ok(&q->p[i], &vals[q->p[i].col])) return false;
    return true;
}

/* ---- sinks: what a read path feeds matching rows into ----------------------------- */

/* F3f: MIN and MAX order INTERVALs by their span, and of equal spans keep the least triple (months, days, then
 * microseconds), MAX too: one answer whatever the rows' order (PostgreSQL keeps the last it scans) */
static int iv_triple(int32_t m1, int32_t d1, int64_t u1, int32_t m2, int32_t d2, int64_t u2)
{
    if (m1 != m2) return m1 < m2 ? -1 : 1;
    if (d1 != d2) return d1 < d2 ? -1 : 1;
    return u1 < u2 ? -1 : u1 > u2;
}

static int ext_cmp(uint8_t agg, const imdb_value *a, const imdb_value *b)
{
    int c = imdb_value_cmp(a, b);
    if (c || a->type != IMDB_T_INTERVAL) return c;
    c = iv_triple(a->iv.mon, a->iv.day, a->i, b->iv.mon, b->iv.day, b->i);
    return agg == AGG_MAX ? -c : c;
}

/* F3f: an INTERVAL SUM's total, each field's sum exact in any order and only the total held to its field's range (no
 * order of the rows decides whether it fails; PostgreSQL's interval_pl fails at a partial sum past a field) */
static int iv_total(__int128 smon, __int128 sday, __int128 sum, int64_t wrap, imdb_xval *out, imdb_err *e)
{
    if (wrap || smon < INT32_MIN || smon > INT32_MAX || sday < INT32_MIN || sday > INT32_MAX || sum < INT64_MIN || sum > INT64_MAX)
        return imdb_fail_c(e, IMDB_ERR_LIMIT, IMDB_COND_DATETIME_RANGE, "an INTERVAL SUM out of range");
    out->mon = (int32_t)smon;
    out->day = (int32_t)sday;
    out->i = sum;
    return IMDB_OK;
}

static int x_ext_cmp(uint8_t agg, const imdb_xval *a, const imdb_xval *b)
{
    int c = imdb_x_cmp(a, b);
    if (c || a->type != IMDB_T_INTERVAL) return c;
    c = iv_triple(a->mon, a->day, (int64_t)a->i, b->mon, b->day, (int64_t)b->i);
    return agg == AGG_MAX ? -c : c;
}

typedef struct agg_acc {
    uint64_t count;          /* COUNT(*): rows; otherwise non-null values */
    __int128 sum;            /* wrapping, as xacc's (F3e: a wide DECIMAL's values pass 2^127 in two rows): sum + wrap * 2^128 */
    __int128 smon, sday;     /* F3f: an INTERVAL SUM's months and days (its microseconds in sum, wrap): the total checked */
    int64_t wrap;
    imdb_fsum fsum;          /* SUM of a FLOAT64 column, exact */
    bool has;
    imdb_value mn, mx;       /* P2 S15: a TEXT extreme points into mnb / mxb, the accumulator's own copy, never into a
                              * segment image (the 2026-11-05 review's O3: a statement may let an image go before its
                              * result is built); MIN keeps mn alone, MAX mx alone */
    uint8_t *mnb, *mxb;
    uint32_t mncap, mxcap;
} agg_acc;

/* an aggregate inside a tree item (an EX_AGG node's slot): its argument is a tree, its values expression values */
typedef struct xacc {
    uint64_t count;
    __int128 sum;            /* INT64, DECIMAL at the argument's scale, wrapping: the exact sum is sum + wrap * 2^128 */
    __int128 smon, sday;     /* F3f: an INTERVAL SUM's months and days (its microseconds in sum, wrap): the total checked */
    int64_t wrap;            /* P2 S12: the times sum wrapped (up 1, down -1); only the total is checked under 10^38,
                              * when it is read (xacc_total), so no order of the rows decides whether a SUM fails */
    imdb_fsum fsum;          /* FLOAT64, exact */
    bool has;
    imdb_xval mn, mx;        /* a TEXT extreme points into mnb / mxb, the accumulator's own copy: the row's value, or the
                              * arena's computed one (P2 S1), may be gone at the next row */
    uint8_t *mnb, *mxb;
    uint32_t mncap, mxcap;
} xacc;

/* P2 S1: a TEXT extreme copied into its own buffer (grown, never shrunk), so no row or arena outlives it */
static int xacc_own(imdb_xval *x, uint8_t **buf, uint32_t *cap, imdb_err *e)
{
    if (!imdb_type_bytes(x->type) || x->null) return IMDB_OK;
    if (!*buf || x->len > *cap) { /* an empty extreme too: its pointer is never NULL (memcmp, memcpy) */
        uint32_t nc = x->len > 2 * *cap ? x->len : 2 * *cap;
        uint8_t *nb = imdb_alloc(nc ? nc : 1, e);
        if (!nb) return e->code;
        imdb_free(*buf);
        *buf = nb;
        *cap = nc;
    }
    if (x->len) memcpy(*buf, x->s, x->len);
    x->s = *buf;
    return IMDB_OK;
}

static void xacc_free(xacc *a)
{
    imdb_fsum_free(&a->fsum);
    imdb_free(a->mnb);
    imdb_free(a->mxb);
    a->mnb = a->mxb = NULL;
    a->mncap = a->mxcap = 0;
}

static int xacc_add(xacc *a, uint8_t agg, const imdb_xval *v, imdb_err *e)
{
    if (agg == AGG_COUNT_STAR) {
        a->count++;
        return IMDB_OK;
    }
    if (v->null) return IMDB_OK;
    a->count++;
    bool sum = agg == AGG_SUM || agg == AGG_AVG; /* AVG: the same sum, divided at the end (1e) */
    if (sum && v->type == IMDB_T_FLOAT64) {
        if (imdb_fsum_add(&a->fsum, imdb_f64_key(v->f), e)) return e->code;
    } else if (sum) { /* exact in any order (the wrap counted); 38 digits are the total's rule (xacc_total) */
        if (__builtin_add_overflow(a->sum, v->i, &a->sum)) a->wrap += v->i < 0 ? -1 : 1;
        if (v->type == IMDB_T_INTERVAL) a->smon += v->mon, a->sday += v->day; /* F3f: field by field */
    } else if (agg == AGG_MIN || agg == AGG_MAX) {
        if (!a->has || x_ext_cmp(AGG_MIN, v, &a->mn) < 0) {
            a->mn = *v;
            if (xacc_own(&a->mn, &a->mnb, &a->mncap, e)) return e->code;
        }
        if (!a->has || x_ext_cmp(AGG_MAX, v, &a->mx) > 0) {
            a->mx = *v;
            if (xacc_own(&a->mx, &a->mxb, &a->mxcap, e)) return e->code;
        }
    }
    a->has = true;
    return IMDB_OK;
}

/* P2 S12: v leaves a sliding window frame (slide_to): xacc_add's inverse for COUNT, SUM and AVG, exact (an integer
 * sum with its wrap counted, a FLOAT64's in the superaccumulator, the negation added: never -0.0, which is no value),
 * so a frame's total, and whether it passes 38 digits, are the frame's own, as when it is summed afresh */
static int xacc_sub(xacc *a, uint8_t agg, const imdb_xval *v, imdb_err *e)
{
    if (agg == AGG_COUNT_STAR) {
        a->count--;
        return IMDB_OK;
    }
    if (v->null) return IMDB_OK;
    a->count--;
    bool sum = agg == AGG_SUM || agg == AGG_AVG;
    if (sum && v->type == IMDB_T_FLOAT64) {
        if (v->f != 0 && imdb_fsum_add(&a->fsum, imdb_f64_key(-v->f), e)) return e->code;
    } else if (sum) {
        if (__builtin_sub_overflow(a->sum, v->i, &a->sum)) a->wrap += v->i < 0 ? 1 : -1;
        if (v->type == IMDB_T_INTERVAL) a->smon -= v->mon, a->sday -= v->day; /* F3f */
    }
    a->has = a->count > 0;
    return IMDB_OK;
}

/* P2 S12: an integer SUM's (or AVG's) exact total, refused past 38 digits only here. Every partial sum was checked
 * before, so the rows' order, which is the plan's, decided whether a statement failed: an ordered index answered
 * where the scan of the same rows failed, and cross_check reported the engine at odds with itself. A wrap means
 * past 2^127 (> 10^38) */
static int xacc_total(const xacc *a, uint8_t agg, __int128 *out, imdb_err *e)
{
    const __int128 lim = (__int128)10000000000000000000ull * 10000000000000000000ull; /* 10^38 */
    if (a->wrap || a->sum >= lim || a->sum <= -lim)
        return imdb_fail(e, IMDB_ERR_LIMIT, agg == AGG_AVG ? "an AVG's sum of more than 38 digits" : "a SUM of more than 38 digits");
    *out = a->sum;
    return IMDB_OK;
}

/* an accumulator's final value, typed as the node was bound (an AVG's sum by its argument's type, ta and sa) */
static int xacc_value(xacc *a, uint8_t agg, const imdb_xnode *b, uint8_t ta, uint8_t sa, imdb_xval *out, imdb_err *e)
{
    memset(out, 0, sizeof *out);
    out->type = b->type;
    out->scale = b->scale;
    out->eid = b->eid; /* F3g */
    if (agg == AGG_COUNT_STAR || agg == AGG_COUNT) {
        out->i = (__int128)a->count;
        return IMDB_OK;
    }
    if (!a->has) {
        out->null = true;
        return IMDB_OK;
    }
    if (agg == AGG_AVG) { /* SUM / COUNT once, by the division rule (sql_expr.c): DECIMAL six places past, or FLOAT64 */
        imdb_xval s = {.type = ta, .scale = sa}, n = {.type = IMDB_T_INT64, .i = (__int128)a->count};
        if (ta == IMDB_T_FLOAT64) {
            int64_t key;
            if (imdb_fsum_result(&a->fsum, &key, e)) return e->code;
            s.f = imdb_f64_value(key);
        } else if (xacc_total(a, agg, &s.i, e)) {
            return e->code;
        }
        return imdb_x_arith(EX_DIV, &s, &n, b->type, b->scale, out, e);
    }
    if (agg != AGG_SUM) {
        *out = agg == AGG_MIN ? a->mn : a->mx;
        return IMDB_OK;
    }
    if (b->type == IMDB_T_INTERVAL) return iv_total(a->smon, a->sday, a->sum, a->wrap, out, e); /* F3f */
    if (b->type != IMDB_T_FLOAT64) return xacc_total(a, agg, &out->i, e);
    int64_t key;
    if (imdb_fsum_result(&a->fsum, &key, e)) return e->code;
    out->f = imdb_f64_value(key);
    return IMDB_OK;
}

typedef struct group {
    imdb_value key;
} group;

enum { SINK_VIDS = 1, SINK_AGG, SINK_GROUP, SINK_DIGEST, SINK_COPY, SINK_JBUILD, SINK_JPROBE, SINK_JOUTER, SINK_JINNER };
enum { SINK_FOUND = 1 }; /* P2 S11: k->err when a first row stopped the path (k->first): positive, never an IMDB_ERR_* */

typedef struct sink {
    int mode;
    xctx *x;
    const sql_stmt *st;
    imdb_table *t;
    int item_col[IMDB_MAX_COLS];
    uint64_t *vids;
    uint64_t nvids, capvids;
    agg_acc acc[IMDB_MAX_COLS];
    imdb_hmap gmap;
    bool has_null_group;     /* GROUP BY: the NULL key's group, kept outside gmap */
    uint64_t null_group;
    group *groups;
    agg_acc *gacc;           /* ngroups x nitems, flat */
    uint64_t ngroups, capgroups;
    int gcol;
    imdb_lthash digest;
    uint64_t digest_rows;
    int err;
    imdb_err *e;
    struct jctx *j;          /* SINK_JBUILD, SINK_JPROBE, SINK_JOUTER, SINK_JINNER: the join they feed */
    bool joined;             /* a join's output: its rows are pairs, tested where the join forms them (xtested) */
    uint16_t resid[IMDB_MAX_PREDICATES]; /* WHERE's tree conjuncts (st->where), tested on every row fed: the one door */
    uint16_t nresid;
    bool trees;              /* a SELECT item is a tree: no path that answers without the rows (fast_aggregate,
                              * ordered_only) */
    uint16_t nxa;            /* the trees' aggregates: slot s is node xa_node[s], its accumulator xa[s] (grouped: */
    uint16_t xa_node[IMDB_MAX_COLS]; /* gxa[g * nxa + s]) */
    xacc *xa;                /* allocated only when a tree holds one (xalloc): a sink lives on the caller's stack */
    xacc *gxa;
    bool gen;                /* P2 S2: grouped by trees or several keys (group_gen), else by the one column gcol */
    uint8_t ngk;
    int16_t gk_col[IMDB_MAX_GROUP_KEYS]; /* key j: a bare column's index, else -1 and its tree gk_ex[j] */
    uint16_t gk_ex[IMDB_MAX_GROUP_KEYS];
    int8_t item_key[IMDB_MAX_COLS];      /* a plain column item's key */
    imdb_xval *gkeys;        /* ngroups x ngk, a TEXT's bytes the statement's (xalloc) */
    imdb_buf kenc, denc;     /* a row's keys, a DISTINCT value: their bytes */
    /* the last group a row went to (an index: the arrays grow) and, grouped by trees or several keys, its keys' bytes
     * (lgk, kenc's other buffer: swapped, never copied): a row whose keys are those takes it without a hash or a probe
     * (rows that come grouped, a time bucket over rows in time order, nearly never hash) */
    bool lg_ok;
    uint64_t lg;
    imdb_buf lgk;
    /* the scan's grouped fast path (fast_group_ok): its key's kind and column, a divisor's constant, the key cache */
    uint8_t fg_kind;
    int16_t fg_col;
    int64_t fg_c;
    uint8_t fg_unit, fg_type;  /* P2: FG_TRUNC's unit and its key's type (TIMESTAMP or TIMESTAMPTZ) */
    bool fg_tz, fg_local;      /* the column a TIMESTAMPTZ truncated in fg_zone; or its wall clock in fg_zone (AT TIME ZONE) */
    const struct imdb_tz *fg_zone;
    int64_t fg_lo, fg_hi, fg_r; /* the last span of values, [fg_lo, fg_hi), whose key is fg_r (empty: lo > hi) */
    struct fg_cache_ent *fg_cache;
    bool fg_nocache;         /* its allocation failed once: the map alone for the rest of the statement */
    imdb_hmap dmap;          /* DISTINCT's set (dist_seen) */
    bool first;              /* P2 S11: EXISTS with no WHERE tree: the first row it takes stops the path (SINK_FOUND) */
    struct copy_out *co;     /* P2 S17: SINK_COPY, a table's COPY TO: each row written as the path gives it (copy_row) */
    const int *cmap;         /* its columns, in COPY's order */
    uint16_t cwidth;
    char cdelim;
    bool ctext;              /* f2next task 6: FORMAT text: cnull[0..cnulllen) a NULL's field */
    const char *cnull;
    uint8_t cnulllen;
    imdb_buf *ctmp;          /* one value's text */
    uint64_t crows;
    /* P2 S18 (the 2026-11-05 review's O3, materialize's step): a row statement's sort keys taken in its walk, as the
     * path gives each matching row (walk_keys), so materialize reads again only the rows it outputs; kwalk on every sink
     * that will materialize (exec_select: never under EXISTS by presence) */
    bool kwalk;
    struct keyed *wkv;       /* each matching row's primary key (a row set's: its vid), nvids of them, the walk's order */
    imdb_xval *wok;          /* ORDER BY's keys, nvids x norder, the walk's order */
    uint64_t capw;           /* their room, in rows */
    uint64_t kcap;           /* the result's cap, which the sort's keys are held under (order_keys_alloc's rule) */
    imdb_buf kbuf;           /* every TEXT key's bytes, grown with them: a key holds its offset in i until key_resolve (the buffer
                              * moves as it grows), since the row's image may go behind the walk, an arena's with the row */
} sink;

/* xtick for a sink's loop: its error set, so the path stops there (every path loop tests k->err) */
static inline bool ktick(sink *k, uint64_t n)
{
    int rc = xtick(k->x, n, k->e);
    if (rc) k->err = rc;
    return rc != 0;
}

/* a GROUP BY key's bytes in the groups' map (P2 S2): one string per value, equal values alike (one NULL, -0.0 as 0.0),
 * a TEXT's length first so a tuple's parts never run together */
static void key_enc(imdb_buf *b, const imdb_xval *v)
{
    imdb_buf_put_u8(b, v->null ? 0 : 1);
    if (v->null) return;
    if (imdb_type_bytes(v->type)) {
        uint32_t l = v->type == IMDB_T_CHAR ? imdb_char_strip(v->s, v->len) : v->len; /* format 2: a CHAR's key stripped */
        imdb_buf_put_u32(b, l);
        if (l) imdb_buf_put(b, v->s, l);
    } else if (v->type == IMDB_T_INTERVAL) { /* F3f: the triple, its identity (a correlated subquery's memo) */
        imdb_buf_put_u32(b, (uint32_t)v->mon);
        imdb_buf_put_u32(b, (uint32_t)v->day);
        imdb_buf_put(b, &v->i, sizeof v->i);
    } else if (v->type == IMDB_T_FLOAT64) {
        imdb_buf_put_u64(b, (uint64_t)imdb_f64_key(v->f));
    } else { /* INT64, DECIMAL at its key's bound scale, BOOL, TIMESTAMP: the value itself */
        imdb_buf_put(b, &v->i, sizeof v->i);
    }
}

/* P2 S2: DISTINCT's set, one per sink: (slot, group, value) seen before? (a new one is put) */
static int dist_seen(sink *k, uint16_t s, uint64_t g, const imdb_xval *v, bool *seen)
{
    if (!k->dmap.slots && imdb_hmap_init(&k->dmap, IMDB_T_TEXT, k->e)) return k->e->code;
    k->denc.len = 0;
    imdb_buf_put_u16(&k->denc, s);
    imdb_buf_put_u64(&k->denc, g);
    key_enc(&k->denc, v);
    if (imdb_buf_check(&k->denc, k->e)) return k->e->code;
    imdb_value ek = {.type = IMDB_T_TEXT, .s = k->denc.p, .len = (uint32_t)k->denc.len};
    *seen = imdb_hmap_get(&k->dmap, &ek) != NULL;
    return *seen ? IMDB_OK : imdb_hmap_put(&k->dmap, &ek, 1, k->e);
}

/* every tree aggregate of a row: its FILTER tested, its argument computed (DISTINCT: a value's first row alone, per
 * group g), then accumulated */
static int xa_row(sink *k, xacc *acc, uint64_t g, const imdb_value *vals)
{
    const sql_stmt *st = k->st;
    imdb_xmark m = imdb_xarena_mark(&k->x->arena); /* P2 S1: an accumulator keeps no computed TEXT (xacc_own) */
    for (uint16_t s = 0; s < k->nxa; s++) {
        const sql_expr *n = &st->ex[k->xa_node[s]];
        imdb_xval v = {.null = false};
        if (n->x3) { /* P2 S2: FILTER (WHERE c): the rows where c is TRUE */
            imdb_xval f;
            if (imdb_x_eval(st, k->x->xn, n->x3, vals, NULL, &k->x->env, &f, k->e)) return k->e->code;
            if (!imdb_x_true(&f)) continue;
        }
        if (n->agg != AGG_COUNT_STAR && imdb_x_eval(st, k->x->xn, n->l, vals, NULL, &k->x->env, &v, k->e)) return k->e->code;
        if (n->dist) { /* P2 S2 */
            bool seen;
            if (v.null) continue;
            if (dist_seen(k, s, g, &v, &seen)) return k->e->code;
            if (seen) continue;
        }
        if (xacc_add(&acc[s], n->agg, &v, k->e)) return k->e->code;
    }
    imdb_xarena_reset(&k->x->arena, m);
    return IMDB_OK;
}

/* a residual's boolean tree: a tree conjunct's own, or today's form's comparison node when it fell back */
static uint16_t cmp_root(const sql_cmp *c) { return c->lx ? c->lx : c->nl; }

/* col op literal whose literal is a number of another kind than its numeric column's (1.25 for an INT64, 1.005 for a
 * DECIMAL of scale 2, 2.5e0 for either): compared exactly as a tree, as col + 0 op 1.25 is (a residual: no index
 * serves it), where binding the literal to the column's type would refuse it. Nothing is converted. N1b: a parameter
 * holding a number (never a NULL: a comparison with NULL is refused, as a literal NULL's is) is such a literal too */
static bool num_lit(const xctx *x, const sql_lit *l)
{
    if (l->kind == LIT_INT || l->kind == LIT_DEC || l->kind == LIT_FLOAT) return true;
    const imdb_value *pv = param_at(x, l); /* N2a: a describe's declared one as a run's value of its type */
    if (!pv) return false;
    return !pv->null && (pv->type == IMDB_T_INT64 || pv->type == IMDB_T_DECIMAL || pv->type == IMDB_T_FLOAT64) &&
           param_value_ok(pv); /* a value outside its rules is refused where it binds, never sent to the tree */
}

static bool falls_back(const xctx *x, const sql_cmp *c, const imdb_column *cd)
{
    bool num_a = num_lit(x, &c->a);
    bool num_b = c->op != CMP_BETWEEN || num_lit(x, &c->b);
    if (char_text_param(x, c, cd))
        return true; /* format 2: a $n declared TEXT beside a CHAR: compared as text, by the tree (PostgreSQL's p(text)) */
    return !c->lx && c->nl && c->op != CMP_ISNULL && c->op != CMP_NOTNULL && num_a && num_b &&
           (cd->type == IMDB_T_INT64 || cd->type == IMDB_T_DECIMAL || cd->type == IMDB_T_FLOAT64);
}

/* WHERE's residual conjuncts ri[0..n) on a row: *ok when every one is TRUE (FALSE and UNKNOWN are not), in WHERE's
 * order, each tree three-valued and left to right (sql_expr.c). A row reaches them only past every bound predicate,
 * on any path, and the tree fixes what is computed, so whether an operation fails (a zero divisor) never depends on
 * the plan. */
static int resid_ok(xctx *x, const sql_stmt *st, const uint16_t *ri, uint16_t n, const imdb_value *row, bool *ok,
                    imdb_err *e)
{
    *ok = false;
    imdb_xmark m = imdb_xarena_mark(&x->arena); /* P2 S1: a condition keeps no computed TEXT */
    for (uint16_t i = 0; i < n; i++) {
        imdb_xval v;
        int rc = imdb_x_eval(st, x->xn, cmp_root(&st->where[ri[i]]), row, NULL, &x->env, &v, e);
        bool t = !rc && imdb_x_true(&v);
        imdb_xarena_reset(&x->arena, m);
        if (rc) return rc;
        if (!t) return IMDB_OK;
    }
    *ok = true;
    return IMDB_OK;
}

/* WHERE's residual conjuncts bound to the row a scope reads (each a condition), their indexes into out */
static int bind_resid(xctx *x, xscope *sc, uint16_t *out, uint16_t *n, imdb_err *e)
{
    const sql_stmt *st = sc->st;
    *n = 0;
    for (uint16_t i = 0; i < st->nwhere; i++) {
        const sql_cmp *c = &st->where[i];
        if (!c->lx && !x->fb[i]) continue;
        if (x->asp[i]) continue; /* P2 S4b: made a plain predicate (corr_pred) */
        uint16_t k = cmp_root(c);
        if (xnodes(x, st, e) || xbind(x, sc, k, e)) return e->code;
        if (x->dpar && !x->xn[k].type && x->xn[k].dparam) x_type_null(x, k, imdb_xty_of(IMDB_T_BOOL, 0, 0)); /* N2a */
        if (x->xn[k].type != IMDB_T_BOOL)
            return imdb_fail(e, IMDB_ERR_INVALID, "WHERE takes a condition: a comparison, IS NULL, AND, OR, NOT or a BOOL");
        out[(*n)++] = i;
    }
    return IMDB_OK;
}

/* the columns a tree reads, marked in use[c - off] for c in [off, off + n) */
static void x_cols(const sql_stmt *st, const xctx *xc, uint16_t k, bool *use, int off, int n)
{
    if (!k) return;
    const sql_expr *x = &st->ex[k];
    if (x->op == EX_COL && xc->xn[k].col >= off && xc->xn[k].col < off + n) use[xc->xn[k].col - off] = true;
    if (x->op == EX_SUBQ && xc->xn[k].corr && xc->corr) { /* P2 S4b: the columns of this row it reads */
        const xcorr *c = &xc->corr[x->sub];
        for (uint16_t i = 0; i < c->noref; i++)
            if (c->oref[i] >= off && c->oref[i] < off + n) use[c->oref[i] - off] = true;
    }
    x_cols(st, xc, x->l, use, off, n); /* height-bounded */
    x_cols(st, xc, x->r, use, off, n);
    x_cols(st, xc, x->x3, use, off, n);
}

static void join_build_row(sink *k, uint64_t vid, const imdb_value *vals);
static void join_probe_row(sink *k, uint64_t vid, const imdb_value *vals);
static void join_outer_row(sink *k, uint64_t vid, const imdb_value *vals);
static void join_inner_row(sink *k, uint64_t vid, const imdb_value *vals);

/* P2 S15: a bare column's TEXT extreme copied into the accumulator's own buffer (grown, never shrunk), as xacc_own does
 * for a tree's: the row it came from may sit in an image the statement lets go (O3) */
static int acc_own(imdb_value *v, uint8_t **buf, uint32_t *cap, imdb_err *e)
{
    if (!imdb_type_bytes(v->type) || v->null) return IMDB_OK;
    if (!*buf || v->len > *cap) { /* an empty extreme too: its pointer is never NULL (memcmp) */
        uint32_t nc = v->len > 2 * *cap ? v->len : 2 * *cap;
        uint8_t *nb = imdb_alloc(nc ? nc : 1, e);
        if (!nb) return e->code;
        imdb_free(*buf);
        *buf = nb;
        *cap = nc;
    }
    if (v->len) memcpy(*buf, v->s, v->len);
    v->s = *buf;
    return IMDB_OK;
}

static void acc_free(agg_acc *a)
{
    imdb_fsum_free(&a->fsum);
    imdb_free(a->mnb);
    imdb_free(a->mxb);
    a->mnb = a->mxb = NULL;
    a->mncap = a->mxcap = 0;
}

static int acc_add(agg_acc *a, uint8_t agg, const imdb_value *v, imdb_err *e)
{
    if (agg == AGG_COUNT_STAR) {
        a->count++;
        return IMDB_OK;
    }
    if (v->null) return IMDB_OK; /* aggregates ignore NULLs */
    a->count++;
    if (agg == AGG_SUM && v->type == IMDB_T_FLOAT64 && imdb_fsum_add(&a->fsum, v->i, e)) return e->code;
    if (agg == AGG_SUM && v->type != IMDB_T_FLOAT64) { /* F3e: either DECIMAL form; the wraps counted, as xacc_add's */
        __int128 x = v->type == IMDB_T_DECIMAL ? imdb_dec_value(v) : (__int128)v->i, r;
        if (v->type == IMDB_T_INTERVAL) a->smon += v->iv.mon, a->sday += v->iv.day; /* F3f: field by field */
        if (__builtin_add_overflow(a->sum, x, &r)) a->wrap += x < 0 ? -1 : 1;
        a->sum = r;
    }
    if (agg == AGG_MIN && (!a->has || ext_cmp(agg, v, &a->mn) < 0)) {
        a->mn = *v;
        if (acc_own(&a->mn, &a->mnb, &a->mncap, e)) return e->code;
    }
    if (agg == AGG_MAX && (!a->has || ext_cmp(agg, v, &a->mx) > 0)) {
        a->mx = *v;
        if (acc_own(&a->mx, &a->mxb, &a->mxcap, e)) return e->code;
    }
    a->has = true;
    return IMDB_OK;
}

/* a new group's place in the sink's arrays (grown by doubling), its accumulators zeroed */
static int group_add(sink *k, uint64_t *out)
{
    if (k->ngroups >= IMDB_MAX_GROUPS) return imdb_fail(k->e, IMDB_ERR_LIMIT, "GROUP BY produced more than %u groups", IMDB_MAX_GROUPS);
    uint16_t ni = k->st->nitems;
    if (k->ngroups == k->capgroups) {
        uint64_t nc = k->capgroups ? k->capgroups * 2 : 64;
        group *ng = imdb_realloc_array(k->groups, k->capgroups, nc, sizeof *ng, k->e);
        if (!ng) return k->e->code;
        k->groups = ng;
        agg_acc *na = imdb_realloc_array(k->gacc, k->capgroups * ni, nc * ni, sizeof *na, k->e);
        if (!na) return k->e->code;
        k->gacc = na;
        if (k->nxa) {
            xacc *nx = imdb_realloc_array(k->gxa, k->capgroups * k->nxa, nc * k->nxa, sizeof *nx, k->e);
            if (!nx) return k->e->code;
            k->gxa = nx;
        }
        if (k->gen) { /* P2 S2: each group's keys */
            imdb_xval *nk = imdb_realloc_array(k->gkeys, k->capgroups * k->ngk, nc * k->ngk, sizeof *nk, k->e);
            if (!nk) return k->e->code;
            k->gkeys = nk;
        }
        k->capgroups = nc;
    }
    uint64_t g = k->ngroups++;
    memset(&k->groups[g], 0, sizeof k->groups[g]);
    memset(&k->gacc[g * ni], 0, sizeof *k->gacc * ni);
    if (k->nxa) memset(&k->gxa[g * k->nxa], 0, sizeof *k->gxa * k->nxa);
    *out = g;
    return IMDB_OK;
}

/* a row into group g's accumulators */
static void group_acc(sink *k, uint64_t g, const imdb_value *vals)
{
    for (uint16_t i = 0; i < k->st->nitems; i++) {
        if (k->st->items[i].agg == AGG_NONE) continue;
        int c = k->item_col[i];
        if (acc_add(&k->gacc[g * k->st->nitems + i], k->st->items[i].agg, c >= 0 ? &vals[c] : NULL, k->e)) {
            k->err = k->e->code;
            return;
        }
    }
    if (k->nxa && xa_row(k, &k->gxa[g * k->nxa], g, vals)) k->err = k->e->code;
}

/* P2 S2, grouped by trees or several keys: the row's keys (a bare column's value, or a tree's, computed as a residual
 * is: a failure fails the statement), its group found by their bytes; a new group copies a computed TEXT key, which
 * otherwise leaves with the row (the arena released here: one row's, never the table's) */
static void group_gen(sink *k, const imdb_value *vals)
{
    xctx *x = k->x;
    imdb_xmark m = imdb_xarena_mark(&x->arena);
    imdb_xval kv[IMDB_MAX_GROUP_KEYS];
    uint64_t *gi, g;
    k->kenc.len = 0;
    for (uint8_t j = 0; j < k->ngk; j++) {
        if (k->gk_col[j] >= 0) imdb_x_from_value(&vals[k->gk_col[j]], &kv[j]);
        else if (imdb_x_eval(k->st, x->xn, k->gk_ex[j], vals, NULL, &x->env, &kv[j], k->e)) goto fail;
        key_enc(&k->kenc, &kv[j]);
    }
    if (imdb_buf_check(&k->kenc, k->e)) goto fail;
    if (k->lg_ok && k->lgk.len == k->kenc.len && !memcmp(k->lgk.p, k->kenc.p, k->kenc.len)) { /* the map's equality: the bytes */
        group_acc(k, k->lg, vals);
        imdb_xarena_reset(&x->arena, m);
        return;
    }
    imdb_value ek = {.type = IMDB_T_TEXT, .s = k->kenc.p, .len = (uint32_t)k->kenc.len};
    if ((gi = imdb_hmap_get(&k->gmap, &ek))) {
        g = *gi;
    } else {
        if (group_add(k, &g)) goto fail;
        for (uint8_t j = 0; j < k->ngk; j++) {
            imdb_xval *d = &k->gkeys[g * k->ngk + j];
            *d = kv[j];
            if (imdb_type_bytes(d->type) && !d->null && !d->len) d->s = (const uint8_t *)""; /* never NULL (memcpy) */
            if (imdb_type_bytes(d->type) && !d->null && d->len) { /* past the row: the statement's own copy */
                uint8_t *p = xalloc(x, d->len, k->e);
                if (!p) goto fail;
                memcpy(p, d->s, d->len);
                d->s = p;
            }
        }
        if (imdb_hmap_put(&k->gmap, &ek, g, k->e)) goto fail;
    }
    imdb_buf sw = k->lgk; /* this row's keys the last: the buffers swap (kenc is cleared at the next row) */
    k->lgk = k->kenc;
    k->kenc = sw;
    k->lg = g;
    k->lg_ok = true;
    group_acc(k, g, vals);
    imdb_xarena_reset(&x->arena, m);
    return;
fail:
    k->err = k->e->code;
    imdb_xarena_reset(&x->arena, m);
}

static void copy_row(sink *k, const imdb_value *vals); /* P2 S17 */
static int walk_keys(sink *k, uint64_t vid, const imdb_value *vals); /* P2 S18 */

static void sink_row(sink *k, uint64_t vid, const imdb_value *vals)
{
    if (k->err) return;
    if (k->mode < SINK_JBUILD && !k->joined && k->x && xtested(k->x, 1, k->e)) { /* a join side's rows are not: its pairs are */
        k->err = k->e->code;
        return;
    }
    if (k->nresid) {
        bool ok;
        if (resid_ok(k->x, k->st, k->resid, k->nresid, vals, &ok, k->e)) {
            k->err = k->e->code;
            return;
        }
        if (!ok) return;
    }
    switch (k->mode) {
    case SINK_VIDS:
        if (k->nvids == k->capvids) {
            uint64_t nc = k->capvids ? k->capvids * 2 : 256;
            uint64_t *nv = imdb_realloc_array(k->vids, k->capvids, nc, sizeof *nv, k->e);
            if (!nv) {
                k->err = k->e->code;
                return;
            }
            k->vids = nv;
            k->capvids = nc;
        }
        if (k->kwalk && walk_keys(k, vid, vals)) { /* P2 S18: its keys before the row's image or arena can go */
            k->err = k->e->code;
            return;
        }
        k->vids[k->nvids++] = vid;
        if (k->first) k->err = SINK_FOUND; /* P2 S11: every path loop stops on k->err */
        return;
    case SINK_AGG:
        for (uint16_t i = 0; i < k->st->nitems; i++) {
            if (k->st->items[i].expr) continue; /* a tree: its aggregates are slots (xa_row) */
            int c = k->item_col[i];
            if (acc_add(&k->acc[i], k->st->items[i].agg, c >= 0 ? &vals[c] : NULL, k->e)) {
                k->err = k->e->code;
                return;
            }
        }
        if (k->nxa && xa_row(k, k->xa, 0, vals)) k->err = k->e->code;
        return;
    case SINK_COPY: copy_row(k, vals); return;
    case SINK_JBUILD: join_build_row(k, vid, vals); return;
    case SINK_JPROBE: join_probe_row(k, vid, vals); return;
    case SINK_JOUTER: join_outer_row(k, vid, vals); return;
    case SINK_JINNER: join_inner_row(k, vid, vals); return;
    case SINK_DIGEST: {
        const uint8_t *cm;
        if (imdb_v_commit(k->t, vid, &cm, k->e)) {
            k->err = k->e->code;
            return;
        }
        imdb_lthash_add_commit(k->x->db->meta.digest_alg, &k->digest, cm);
        k->digest_rows++;
        return;
    }
    case SINK_GROUP: {
        if (k->gen) { /* P2 S2 */
            group_gen(k, vals);
            return;
        }
        const imdb_value *key = &vals[k->gcol];
        if (k->lg_ok) { /* the last row's group when this key is its key, by the map's equality (bytes, or the value) */
            const imdb_value *lk = &k->groups[k->lg].key;
            bool same = key->null || lk->null ? key->null == lk->null
                        : k->gmap.ktype != IMDB_T_INT64 ? lk->len == key->len && (!key->len || !memcmp(lk->s, key->s, key->len))
                                                         : lk->type == IMDB_T_DECIMAL ? imdb_dec_value(lk) == imdb_dec_value(key) /* F3e */
                                                                                      : lk->i == key->i;
            if (same) {
                group_acc(k, k->lg, vals);
                return;
            }
        }
        uint64_t *gi = key->null ? (k->has_null_group ? &k->null_group : NULL) : imdb_hmap_get(&k->gmap, key);
        uint64_t g;
        if (gi) {
            g = *gi;
        } else {
            int rc = group_add(k, &g);
            if (rc) {
                k->err = rc;
                return;
            }
            k->groups[g].key = *key;
            if (key->null) {
                k->has_null_group = true;
                k->null_group = g;
            } else if (xpin(k->x, &k->groups[g].key, k->e) || imdb_hmap_put(&k->gmap, key, g, k->e)) {
                k->err = k->e->code;
                return;
            }
        }
        k->lg = g;
        k->lg_ok = true;
        group_acc(k, g, vals);
        return;
    }
    }
}

/* MIN/MAX TEXT values must outlive the rows they came from. */
static int sink_pin(sink *k)
{
    for (uint16_t i = 0; i < IMDB_MAX_COLS; i++) {
        if (xpin(k->x, &k->acc[i].mn, k->e) || xpin(k->x, &k->acc[i].mx, k->e)) return k->e->code;
    }
    return IMDB_OK;
}

static void sink_free(sink *k)
{
    for (uint16_t i = 0; i < IMDB_MAX_COLS; i++) acc_free(&k->acc[i]);
    for (uint64_t i = 0; k->gacc && k->st && i < k->ngroups * k->st->nitems; i++) acc_free(&k->gacc[i]); /* P2 S15 */
    for (uint16_t s = 0; k->xa && s < k->nxa; s++) xacc_free(&k->xa[s]); /* xa itself: the statement's */
    for (uint64_t i = 0; k->gxa && i < k->ngroups * k->nxa; i++) xacc_free(&k->gxa[i]);
    imdb_free(k->vids);
    imdb_free(k->groups);
    imdb_free(k->gacc);
    imdb_free(k->gxa);
    if (k->gmap.slots) imdb_hmap_free(&k->gmap);
    imdb_free(k->gkeys); /* P2 S2 */
    imdb_buf_free(&k->kenc);
    imdb_buf_free(&k->lgk);
    imdb_free(k->fg_cache);
    imdb_buf_free(&k->denc);
    if (k->dmap.slots) imdb_hmap_free(&k->dmap);
    imdb_free(k->wkv); /* P2 S18 */
    imdb_free(k->wok);
    imdb_buf_free(&k->kbuf);
}

/* ---- the three read paths --------------------------------------------------------- */

/* ---- P2 S4: row sets -------------------------------------------------------------------------------------------- *
 * A nested SELECT (FROM (SELECT ...) AS x, a join's, WITH x AS (SELECT ...)) runs inside its statement: the same view
 * (read_view: one snapshot and pending set; AS OF is refused with one), cancellation, deadline, work limit and memory
 * ceiling, with its own bound trees and arena, into a result; that result, a row set, is read as a table of its name:
 * a pseudo table (a schema alone: the result's names and bound types, every column nullable, no key, no index) that
 * run_path reads by path_rset, fetch_row and row_key by row number. Nothing writes it. */

static const xrset *rset_of(const xctx *x, const imdb_table *t)
{
    for (uint8_t i = 0; i < x->nvis; i++)
        if (x->vis[i]->t == t) return x->vis[i];
    return NULL;
}

/* the rows a table of x's statement holds when it is a nested SELECT's, else NULL (a qspec's rset) */
static const imdb_result *rset_res(const xctx *x, const imdb_table *t)
{
    const xrset *rs = x->nvis ? rset_of(x, t) : NULL;
    return rs ? &rs->r : NULL;
}

/* row i of a row set as a table row: its cells' values (a computed DECIMAL or a SUM wider than int64 refused: a table
 * row holds 18 digits) */
static int rset_row(const xrset *rs, uint64_t i, imdb_value *vals, imdb_err *e)
{
    const imdb_result *r = &rs->r;
    const imdb_schema *s = &rs->t->s;
    if (i >= r->nrows) return imdb_fail(e, IMDB_ERR_STATE, "a row set's row past its end");
    for (uint16_t c = 0; c < s->ncols; c++) {
        const imdb_cell *cl = &r->cells[i * r->ncols + c];
        imdb_value *v = &vals[c];
        if (cl->null || cl->v.null) {
            *v = (imdb_value){.type = s->cols[c].type, .scale = s->cols[c].scale, .null = true};
            continue;
        }
        *v = cl->v;
        v->type = s->cols[c].type;
        if (v->type == IMDB_T_ENUM) v->eid = s->cols[c].eid; /* F3g */
        if (v->type == IMDB_T_DECIMAL) { /* F3e: a row set's DECIMAL column is wide (rset_table): every value in that form */
            __int128 x = cl->wide ? cl->i128 : imdb_dec_value(&cl->v);
            if (x >= imdb_pow10_128(IMDB_DEC_MAX_DIGITS) || x <= -imdb_pow10_128(IMDB_DEC_MAX_DIGITS))
                return imdb_fail(e, IMDB_ERR_LIMIT, "a nested SELECT's %s past 38 digits", s->cols[c].name);
            imdb_dec_set(v, x, imdb_dec_wide(s->cols[c].precision));
        } else if (cl->wide) {
            if (cl->i128 < INT64_MIN || cl->i128 > INT64_MAX)
                return imdb_fail(e, IMDB_ERR_LIMIT, "a nested SELECT's %s past 18 digits: CAST it, or keep it in the outer SELECT",
                                 s->cols[c].name);
            v->i = (int64_t)cl->i128;
        }
        if (v->type == IMDB_T_DECIMAL && v->scale != s->cols[c].scale)
            return imdb_fail(e, IMDB_ERR_STATE, "a row set's DECIMAL at another scale than its column's");
    }
    return IMDB_OK;
}

/* the row set's rows, past the bound predicates, into the sink (row number for vid) */
static int path_rset(xctx *x, const qspec *q, sink *k, imdb_err *e)
{
    const xrset *rs = rset_of(x, q->t);
    imdb_value vals[IMDB_MAX_COLS];
    for (uint64_t i = 0; rs && i < rs->r.nrows && !k->err; i++) {
        if (ktick(k, 1)) break;
        if (rset_row(rs, i, vals, e)) return e->code;
        if (q->np && !preds_ok(q, vals)) continue;
        sink_row(k, i, vals);
    }
    return k->err;
}

/* a pseudo table from the result: its names (distinct, an identifier's length) and types */
static int rset_table(xctx *x, xrset *rs, imdb_err *e)
{
    const imdb_result *r = &rs->r;
    imdb_table *t = xalloc(x, sizeof *t, e);
    if (!t) return e->code;
    imdb_schema *s = &t->s;
    snprintf(s->name, sizeof s->name, "%s", rs->name);
    s->ncols = r->ncols;
    s->npk = 0; /* no key: no key path (note_key_eq); its default order is its row numbers */
    s->subject = -1;
    for (uint16_t c = 0; c < r->ncols; c++) {
        imdb_column *col = &s->cols[c];
        size_t nl = strlen(r->names[c]);
        if (nl > IMDB_MAX_IDENT)
            return imdb_fail(e, IMDB_ERR_INVALID, "a nested SELECT's column name of more than %u bytes: name it (AS)", IMDB_MAX_IDENT);
        memcpy(col->name, r->names[c], nl + 1);
        for (uint16_t d = 0; d < c; d++)
            if (!strcmp(s->cols[d].name, col->name))
                return imdb_fail(e, IMDB_ERR_INVALID, "a nested SELECT names two columns %s: name one (AS)", col->name);
        if (!r->ctype[c]) return imdb_fail(e, IMDB_ERR_STATE, "a nested SELECT's column %s has no type", col->name);
        col->type = r->ctype[c];
        col->scale = r->cscale[c];
        col->eid = r->ctype[c] == IMDB_T_ENUM ? r->ceid[c] : 0; /* F3g */
        if (col->type == IMDB_T_CHAR) col->vlen = r->ceid[c]; /* format 2: its n where known (its values n characters each) */
        if (col->type == IMDB_T_ENUM && !col->eid) return imdb_fail(e, IMDB_ERR_STATE, "a nested SELECT's ENUM column %s has no type", col->name);
        if (col->type == IMDB_T_DECIMAL && col->scale > IMDB_DEC_MAX_DIGITS)
            return imdb_fail(e, IMDB_ERR_LIMIT, "a nested SELECT's DECIMAL %s has more than 38 places: CAST it", col->name);
        /* F3e: 38 digits, whatever its values hold: a type decided before any row (a bind-only pass has none) */
        col->precision = col->type == IMDB_T_DECIMAL ? IMDB_DEC_MAX_DIGITS : 0;
        col->flags = IMDB_COL_NULLABLE;
    }
    rs->t = t;
    return IMDB_OK;
}

struct xplain;
static int exec_select(xctx *x, const sql_stmt *st, imdb_result *r, struct xplain *xp, imdb_err *e);
static uint64_t workspace_of(const imdb_session *ss);

/* P2 S4: "no table NAME in this statement" from a nested SELECT, NAME a table of x's statement (the one around it),
 * told apart here, the one place every nested run returns through (a deeper one's at each level out; its own
 * statement's words taken apart: one format). A derived table or a CTE reads only its own tables (LATERAL is a later
 * step); an expression's nested SELECT reads the statement directly around it from its conditions and expressions
 * (P2 S4b), so a name still not found is a bare item's or an aggregate's column, or a statement's further out */
static int nested_unresolved(const xctx *x, int rc, uint8_t mode, imdb_err *e)
{
    static const char pre[] = "no table ", post[] = " in this statement";
    size_t n = strlen(e->msg), lp = sizeof pre - 1, lq = sizeof post - 1;
    if (e->code != IMDB_ERR_NOTFOUND || n <= lp + lq || n - lp - lq > IMDB_MAX_IDENT || strncmp(e->msg, pre, lp) != 0 ||
        strcmp(e->msg + n - lq, post) != 0)
        return rc;
    char name[IMDB_MAX_IDENT + 1];
    memcpy(name, e->msg + lp, n - lp - lq);
    name[n - lp - lq] = 0;
    const sql_stmt *o = x->st;
    const char *const nm[4] = {o->table, o->alias, o->table2, o->alias2};
    for (int i = 0; i < 4; i++)
        if (nm[i][0] && !strcmp(nm[i], name)) {
            imdb_err_clear(e); /* imdb_fail keeps a first error: this one replaces it */
            if (mode == NEST_TABLE || mode == NEST_TPROBE)
                return imdb_fail(e, IMDB_ERR_UNSUPPORTED,
                                 "%s is a table of the statement around this derived table or WITH, which reads only its "
                                 "own: LATERAL is a later step",
                                 name);
            return imdb_fail(e, IMDB_ERR_UNSUPPORTED,
                             "%s is a table of a statement around this nested SELECT: its conditions and expressions read "
                             "the one directly around it; a bare item's or an aggregate's column, or a statement further "
                             "out, is a later step",
                             name);
        }
    return rc;
}

/* one nested SELECT inside x's statement: its own trees, arena and allocations; the outer's row sets visible (P2 S4).
 * P2 S4b: NEST_TABLE (a derived table's or a CTE's) sees no statement around it; the others are an expression's, which
 * may read the columns of x's statement: NEST_FIRST from rset_prepare, before x has bound (a name not found there
 * defers it: *deferred), NEST_PROBE the bind-only pass in x's scope sc (every name resolved or refused, the result
 * typed, the columns around it it reads into cr; it runs only its own nested SELECTs that read nothing around them),
 * NEST_ROW a run for x's row upv. P2 S11: a bind-only pass runs nothing at any depth (NEST_TPROBE types its derived
 * tables and CTEs, rset_prepare defers its expressions' SELECTs); NEST_PRES, EXISTS', computes no item where none can
 * change whether a row qualifies (presence_ok) */
static int run_nested(xctx *x, const sql_stmt *in, imdb_result *r, uint8_t mode, const xscope *sc, const imdb_value *upv,
                      xcorr *cr, bool *deferred, imdb_err *e)
{
    bool pres = mode & NEST_PRES; /* P2 S11 */
    mode = (uint8_t)(mode & ~NEST_PRES);
    xctx s = {.ss = x->ss, .db = x->db, .sql = x->sql, .params = x->params, .nparams = x->nparams, .st = in,
              .row_limit = x->row_limit, .deadline_ns = x->deadline_ns, .deadline_ms = x->deadline_ms,
              .deadline_cap = x->deadline_cap, .row_cap = x->row_cap, .checks = x->checks, .ticks = x->ticks,
              .next_check = x->next_check, .tested = x->tested, .nested = true, .vdepth = x->vdepth, .deps = x->deps, .grow_t = x->grow_t, .vbind = x->vbind,
              .vat = x->vat,
              .root = x->root ? x->root : x, .dpar = x->dpar, .ndpar = x->ndpar, .ddecl = x->ddecl,
              .vid0 = mode == NEST_SOURCE ? x->vid0 : NULL, /* f2keys K4: a write's source alone */
              .pdecl = x->pdecl, .npdecl = x->npdecl}; /* format 2: the declared types (a TEXT $n beside a CHAR) */
    s.env.check = xenv_check;
    s.env.subq = xenv_subq;
    s.env.ctx = &s;
    s.env.arena = &s.arena;
    for (uint8_t i = 0; i < x->nvis; i++) /* P2 S11: WITH's row sets alone; a derived table's name is its statement's */
        if (x->vis[i]->with) s.vis[s.nvis++] = x->vis[i];
    if (mode != NEST_TABLE && mode != NEST_SOURCE && mode != NEST_TPROBE) { /* P2 S8: INSERT's query reads only its own */
        s.up = x;
        s.upscope = sc;
        s.upv = upv;
        s.probe = mode == NEST_PROBE;
        if (s.probe) s.probe_r = r;
        s.presence = pres;
    }
    if (mode == NEST_TPROBE) { /* P2 S11: typed as its run would type it, nothing read */
        s.probe = true;
        s.probe_r = r;
    }
    s.env.zone = x->ss ? x->ss->zone : NULL; /* P2: the session's; a bind-only pass reads no zone file */
    s.env.now_us = x->env.now_us; /* F2a: the statement around it's clock value; a probe reads none */
    s.env.has_now = x->env.has_now && !s.probe;
    s.env.seqfn = s.probe ? NULL : x->env.seqfn; /* F2a-2: a bind-only pass calls no sequence */
    s.env.catfn = s.probe ? NULL : x->env.catfn; /* D42 #6 (arrays A5): a bind-only pass reads no catalog this way */
    s.noxc = x->noxc;
    s.env.zone_get = s.probe ? NULL : xenv_zone;
    s.env.edb = x->env.edb; /* F3g */
    s.env.enum_snap = x->env.enum_snap;
    struct xplain *xp = NULL;
    if (s.probe && !(xp = xp_scratch(e))) return e->code;
    r->byte_cap = workspace_of(x->ss);
    int rc = exec_select(&s, in, r, xp, e);
    imdb_free(xp);
    if (!rc && cr) {
        cr->noref = s.noref;
        memcpy(cr->oref, s.oref, s.noref * sizeof *s.oref);
    }
    bool def = rc && s.deferred;
    if (deferred) *deferred = def;
    if (s.own_limit) x->own_limit = true; /* P2 S11: a nested run's limit is its statement's plan's own */
    x->ticks = s.ticks;
    x->next_check = s.next_check;
    x->tested = s.tested;
    xfree(&s);
    if (rc && !def && mode != NEST_SOURCE) rc = nested_unresolved(x, rc, mode, e); /* INSERT's target: not around it */
    return rc;
}

/* a statement's nested SELECTs, in order (a later one may read an earlier one, as WITH says). P2 S4b: an expression's
 * that reads a column of this statement is deferred; bind_corr decides it once this statement has bound the
 * expression, and it is computed per row. P2 S11: lazy (a SELECT's, at any depth), an expression's is not run here:
 * bind_corr's bind-only pass types it when its expression binds, and it runs the first time a row needs it, once
 * when it reads no column around it (the memo's empty tuple), so whether a statement fails never depends on a branch
 * it does not take; a write's run here, before its first write (they read the statement's snapshot, never its own
 * writes). A derived table's or a CTE's runs here (its rows are what the statement reads), but inside a bind-only pass,
 * which runs nothing: typed by its own (NEST_TPROBE) */
/* P2 S11: nested SELECT i is EXISTS' (the kind of its one EX_SUBQ node): run by presence (NEST_PRES) */
static bool sub_exists(const sql_stmt *st, uint8_t i)
{
    for (uint16_t k = 1; k <= st->nex; k++)
        if (st->ex[k].op == EX_SUBQ && st->ex[k].sub == i) return st->ex[k].subk == 1;
    return false;
}

static bool cte_self(const sql_stmt *c, const char *name); /* P2 S5 */
static int cte_rename(const sql_stmt *c, const char *name, imdb_result *r, imdb_err *e);
static int rset_recursive(xctx *x, const sql_stmt *c, const char *name, xrset *rs, imdb_err *e);

/* D42 #6: generate_series(start, stop [, step]) in FROM, in's arguments (the parser's: SELECT of them alone, no column),
 * as a row set's rows: the arguments' one row computed by run_nested as a derived table's (the statement's snapshot,
 * parameters, limits), typed by its bind-only pass where nothing runs (a describe, a bind-only pass: no row made). An
 * untyped NULL argument takes the others' type; a NULL argument makes no row (PostgreSQL's strict function). The rows
 * are counted from the arguments in unsigned 64-bit arithmetic, held to IMDB_MAX_SERIES_ROWS and the statement's
 * workspace before anything is allocated, then made one by one, each counted by the row limit and the cancel's cadence;
 * the value after the last is never computed, so nothing wraps at INT64's ends (PostgreSQL stops there). The result is
 * held whole (streaming the series is a later piece) */
_Static_assert(IMDB_MAX_SERIES_ROWS * sizeof(imdb_cell) <= IMDB_MAX_STATEMENT_MEMORY, "a series' cells within a statement's most");
static int srf_rows(xctx *x, const sql_stmt *in, const char *name, imdb_result *out, imdb_err *e)
{
    bool probe = x->probe || x->dpar;
    imdb_result a;
    imdb_result_init(&a);
    int rc = run_nested(x, in, &a, probe ? NEST_TPROBE : NEST_TABLE, NULL, NULL, NULL, NULL, e);
    uint8_t n = (uint8_t)in->nitems;
    int64_t v[3] = {0, 0, 1};
    bool isnull = false, known = false;
    for (uint8_t j = 0; !rc && j < n; j++) {
        const sql_expr *ex = &in->ex[in->items[j].expr];
        bool nlit = ex->op == EX_LIT && ex->lit.kind == LIT_NULL, untyped = nlit; /* NULL as written: the others' type */
        uint16_t pn = ex->op == EX_LIT && ex->lit.kind == LIT_PARAM ? ex->lit.param : 0;
        if (pn && x->dpar && pn <= x->ndpar && !x->dpar[pn - 1].type && !(x->ddecl && x->ddecl[pn - 1].type))
            untyped = true; /* a describe's undeclared $n: typed below by the others */
        if (!untyped && a.ctype[j] != IMDB_T_INT64)
            rc = imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_FUNCTION, "generate_series's argument %u is %s: imagedb's "
                             "takes integers (SMALLINT, INTEGER and BIGINT, as BIGINT)", j + 1u,
                             a.ctype[j] ? imdb_type_name(a.ctype[j]) : "of no known type");
        known |= !untyped;
        if (rc || probe || !a.nrows) continue;
        const imdb_cell *cl = &a.cells[j];
        if (nlit || cl->null || cl->v.null) {
            isnull = true;
            continue;
        }
        if (cl->wide && (cl->i128 < INT64_MIN || cl->i128 > INT64_MAX))
            rc = imdb_fail_c(e, IMDB_ERR_LIMIT, IMDB_COND_NUMERIC_RANGE, "generate_series's argument %u is past BIGINT", j + 1u);
        else v[j] = cl->wide ? (int64_t)cl->i128 : cl->v.i;
    }
    if (!rc && !known)
        rc = imdb_fail(e, IMDB_ERR_INVALID, "function generate_series(unknown, unknown) is not unique: declare its parameters' "
                                            "types (PREPARE p (bigint, bigint) AS ...) or CAST one");
    for (uint8_t j = 0; !rc && x->dpar && j < n; j++) { /* a describe: an undeclared $n is a BIGINT, as the others */
        const sql_expr *ex = &in->ex[in->items[j].expr];
        if (ex->op == EX_LIT && ex->lit.kind == LIT_PARAM && ex->lit.param <= x->ndpar) dparam_note(x, ex->lit.param, IMDB_T_INT64, 0, 0, 0);
    }
    if (!rc && !probe && a.nrows != 1) rc = imdb_fail(e, IMDB_ERR_STATE, "generate_series's arguments made no row");
    imdb_result_free(&a);
    if (rc) return rc;
    res_cols(out, 1);
    res_name(out, 0, in->cte_ncols ? in->cte_col[0] : name);
    out->ctype[0] = IMDB_T_INT64;
    out->byte_cap = workspace_of(x->ss);
    if (probe || isnull) return IMDB_OK; /* typed, no row */
    if (!v[2]) return imdb_fail(e, IMDB_ERR_INVALID, "step size cannot equal zero"); /* PostgreSQL's 22023 */
    uint64_t rows = 0;
    if (v[2] > 0 ? v[0] <= v[1] : v[0] >= v[1]) {
        uint64_t span = v[2] > 0 ? (uint64_t)v[1] - (uint64_t)v[0] : (uint64_t)v[0] - (uint64_t)v[1]; /* exact: 0 .. 2^64 - 1 */
        uint64_t mag = v[2] > 0 ? (uint64_t)v[2] : 0 - (uint64_t)v[2];                             /* |step|, INT64_MIN's too */
        if (imdb_add_ovf(span / mag, (uint64_t)1, &rows)) rows = UINT64_MAX; /* 2^64 rows: past the bound */
    }
    uint64_t bytes;
    if (rows > IMDB_MAX_SERIES_ROWS)
        return imdb_fail(e, IMDB_ERR_LIMIT, "generate_series of %llu rows: past %llu, the most one makes (its rows are held "
                         "whole)", (unsigned long long)rows, (unsigned long long)IMDB_MAX_SERIES_ROWS);
    if (imdb_mul_ovf(rows, (uint64_t)sizeof(imdb_cell), &bytes) || bytes > out->byte_cap)
        return imdb_fail(e, IMDB_ERR_LIMIT, "generate_series of %llu rows: past the statement's workspace of %llu bytes (narrow it, "
                         "or SET statement_memory)", (unsigned long long)rows, (unsigned long long)out->byte_cap);
    if (rows) { /* the cells at once (no growth past them): the memory ceiling refuses them whole, before any row */
        if (!(out->cells = imdb_alloc_array(rows, sizeof *out->cells, e))) return e->code;
        out->caprows = rows;
    }
    for (uint64_t i = 0; i < rows; i++) { /* start + i * step, mod 2^64: exact, each within the range; none past the last */
        if (xtick(x, 1, e) || xtested(x, 1, e)) return e->code;
        imdb_cell *c = res_row(out, e);
        if (!c) return e->code;
        res_put_int(out, c, (int64_t)((uint64_t)v[0] + i * (uint64_t)v[2]));
    }
    return res_finish(out, e);
}

static int rset_prepare(xctx *x, const sql_stmt *st, bool lazy, imdb_err *e)
{
    if (x->dpar) lazy = true; /* N2a: a describe runs no nested SELECT: an expression's typed when it binds, never needed */
    if (st->has_asof) return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "AS OF with a nested SELECT: a later step");
    if (!(x->own = xalloc(x, st->nsub * sizeof *x->own, e))) return e->code;
    for (uint8_t i = 0; i < st->nsub; i++) {
        if (st->sub[i]->has_asof) return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "AS OF in a nested SELECT: a later step");
        xrset *rs = &x->own[i];
        imdb_result_init(&rs->r);
        x->nown = (uint8_t)(i + 1); /* xfree frees its result, whatever happens next */
        snprintf(rs->name, sizeof rs->name, "%s", st->sub_name[i]);
        rs->with = st->sub[i]->with_cte; /* P2 S11 */
        if (lazy && !st->sub_name[i][0]) { /* P2 S11: an expression's in a SELECT: typed when it binds, run when needed */
            rs->deferred = true;
            continue;
        }
        bool def = false;
        int rc = st->sub_name[i][0] && cte_self(st->sub[i], st->sub_name[i]) /* P2 S5 */
                     ? rset_recursive(x, st->sub[i], st->sub_name[i], rs, e)
                 : st->sub[i]->srf ? srf_rows(x, st->sub[i], st->sub_name[i], &rs->r, e) /* D42 #6 */
                     : run_nested(x, st->sub[i], &rs->r,
                                  !st->sub_name[i][0] ? (uint8_t)(NEST_FIRST | (sub_exists(st, i) ? NEST_PRES : 0)) /* P2 S11 */
                                  : x->probe || x->dpar ? NEST_TPROBE /* N2a: a describe's derived table typed, not run */
                                                      : NEST_TABLE,
                                  NULL, NULL, NULL, &def, e);
        if (rc) {
            if (!def) {
                char self[IMDB_MAX_IDENT + 16]; /* P2 S5: a WITH reading itself, not RECURSIVE: told how */
                snprintf(self, sizeof self, "no table %s", st->sub_name[i]);
                if (st->sub_name[i][0] && e->code == IMDB_ERR_NOTFOUND && !strcmp(e->msg, self)) {
                    imdb_err_clear(e);
                    return imdb_fail(e, IMDB_ERR_INVALID, "WITH %s reads itself: write WITH RECURSIVE", st->sub_name[i]);
                }
                return e->code;
            }
            imdb_err_clear(e); /* P2 S4b: correlated, it seems: bind_corr decides */
            imdb_result_free(&rs->r);
            imdb_result_init(&rs->r);
            rs->deferred = true;
            continue;
        }
        if (st->sub_name[i][0] && cte_rename(st->sub[i], st->sub_name[i], &rs->r, e)) return e->code; /* P2 S5 */
        if (rset_table(x, rs, e)) return e->code;
        if (x->nvis >= sizeof x->vis / sizeof *x->vis) return imdb_fail(e, IMDB_ERR_LIMIT, "too many row sets in one statement");
        x->vis[x->nvis++] = rs;
    }
    return IMDB_OK;
}


/* P2 S4b: one run's answer, kept for the statement (its TEXT copied into one block): EXISTS 0 or 1; a value (no row:
 * NULL; two refused, as the uncorrelated one is); IN's values sorted, a NULL noted */
static int corr_answer(xctx *x, const sql_expr *n, const xcorr *c, const imdb_result *r, uint64_t *a, imdb_err *e)
{
    if (n->subk == 1) {
        *a = r->nrows > 0;
        return IMDB_OK;
    }
    if (r->ncols != 1) return imdb_fail(e, IMDB_ERR_STATE, "a correlated subquery's columns differ between its runs");
    if (n->subk == 0 && r->nrows > 1) return imdb_fail(e, IMDB_ERR_INVALID, "a subquery as a value returned more than one row");
    size_t tb = 0;
    for (uint64_t i = 0; i < r->nrows; i++)
        if (imdb_type_bytes(c->ctype) && !r->cells[i].null && !r->cells[i].v.null) tb += r->cells[i].v.len;
    uint8_t *tp = tb ? xalloc(x, tb, e) : NULL;
    if (tb && !tp) return e->code;
    imdb_xset *s = xalloc(x, sizeof *s, e);
    if (!s || !(s->v = xalloc(x, (r->nrows ? r->nrows : 1) * sizeof *s->v, e))) return e->code;
    for (uint64_t i = 0; i < r->nrows; i++) {
        imdb_xval v;
        cell_xval(&r->cells[i], c->ctype, c->cscale, c->ceid, &v);
        if (v.null) {
            s->has_null = true;
            continue;
        }
        if (imdb_type_bytes(v.type) && v.len) { /* past the result: the statement's own copy */
            memcpy(tp, v.s, v.len);
            v.s = tp;
            tp += v.len;
        }
        s->v[s->n++] = v;
    }
    if (n->subk == 0) { /* a value: the set's one element, or NULL */
        if (!s->n) s->v[0] = (imdb_xval){.type = c->ctype, .scale = c->cscale, .eid = c->ceid, .null = true};
        *a = (uint64_t)(uintptr_t)&s->v[0];
        return IMDB_OK;
    }
    xsortc kc = {.site = 2, .c = cmp_xval};
    if (xsort(x, s->v, s->n, sizeof *s->v, &kc, e)) return e->code;
    *a = (uint64_t)(uintptr_t)s;
    return IMDB_OK;
}

/* P2 S4b: the evaluator's env->subq: a correlated subquery on a row, its answer for the tuple of the row's values it
 * reads, from the memo or by one run for that tuple (its rows tested, cancel and timeout the statement's). The values
 * of levels further out are fixed for this statement's run, so the tuple is this row's alone. */
static int xenv_subq(void *ctx, uint16_t k, const imdb_value *row, imdb_xval *out, const imdb_xset **set, imdb_err *e)
{
    xctx *x = ctx;
    const sql_expr *n = &x->st->ex[k];
    xcorr *c = x->corr && n->sub < x->st->nsub ? &x->corr[n->sub] : NULL;
    if (!c || !c->bound || (!row && c->noref)) /* P2 S11: one that reads no column around it needs no row */
        return imdb_fail(e, IMDB_ERR_STATE, "a correlated subquery computed without its row");
    c->kenc.len = 0;
    imdb_buf_put_u8(&c->kenc, 1); /* never empty: a subquery reading no column of this row has one answer */
    for (uint16_t i = 0; i < c->noref; i++) {
        imdb_xval v;
        imdb_x_from_value(&row[c->oref[i]], &v);
        key_enc(&c->kenc, &v);
    }
    if (imdb_buf_check(&c->kenc, e)) return e->code;
    imdb_value ek = {.type = IMDB_T_TEXT, .s = c->kenc.p, .len = (uint32_t)c->kenc.len};
    uint64_t a = 0, *hit = imdb_hmap_get(&c->memo, &ek);
    if (hit) {
        x->ss->corr_hits++;
        a = *hit;
    } else {
        x->ss->corr_runs++;
        imdb_result r;
        imdb_result_init(&r);
        int rc = run_nested(x, x->st->sub[n->sub], &r, n->subk == 1 ? NEST_ROW | NEST_PRES : NEST_ROW, &c->scope, row, NULL, NULL, e);
        if (!rc) rc = corr_answer(x, n, c, &r, &a, e);
        imdb_result_free(&r);
        if (rc) return rc;
        if (imdb_hmap_put(&c->memo, &ek, a, e)) return e->code;
    }
    if (n->subk == 1) *out = (imdb_xval){.type = IMDB_T_BOOL, .i = (int64_t)a};
    else if (n->subk == 0) *out = *(const imdb_xval *)(uintptr_t)a;
    else if (set) *set = (const imdb_xset *)(uintptr_t)a;
    else return imdb_fail(e, IMDB_ERR_STATE, "IN's correlated set read as a value");
    return IMDB_OK;
}

/* the default order's key of a row: its primary key's value, a row set's row number (P2 S4), or (F4) several columns'
 * encoding (codec.h imdb_key_write) as TEXT bytes in the statement's arena: its bytewise order is the key's */
static int row_key(xctx *x, imdb_table *t, uint64_t vid, imdb_value *key, imdb_err *e)
{
    if (!t->s.npk || (x->nvis && rset_of(x, t))) { /* a row set's, and (format 2) a keyless table's: the vid, insertion order */
        *key = (imdb_value){.type = IMDB_T_INT64, .i = (int64_t)vid};
        return IMDB_OK;
    }
    if (t->s.npk == 1) {
        *key = (imdb_value){0};
        imdb_version_key(t, vid, t->s.key[0], key);
        return IMDB_OK;
    }
    imdb_value kv[IMDB_MAX_KEY_COLS] = {{0}};
    for (int c = 0; c < t->s.npk; c++) imdb_version_key(t, vid, t->s.key[c], &kv[c]);
    size_t n = imdb_key_len(&t->s, kv);
    uint8_t *p = xalloc(x, n, e);
    if (!p) return e->code;
    imdb_key_write(&t->s, kv, p);
    *key = (imdb_value){.type = IMDB_T_TEXT, .s = p, .len = (uint32_t)n};
    return IMDB_OK;
}

static int fetch_row(xctx *x, imdb_table *t, uint64_t vid, imdb_value *vals, imdb_err *e)
{
    const xrset *rs = x->nvis ? rset_of(x, t) : NULL; /* P2 S4 */
    if (rs) return rset_row(rs, vid, vals, e);
    return imdb_version_values(x->db, t, vid, vals, e);
}

/* A walk's pinned segment (stage 3c-1): the held versions of a segment come together in vid order, so a walk pins
 * each segment once and reads its rows from the image directly, not through a pin a row. Good for the walk only
 * (nothing drops an image, and no publish replaces the segments, inside an operation). */
typedef struct walk_pin {
    uint32_t seg; /* t->seg index of gi (UINT32_MAX: none yet) */
    const imdb_segimg *gi;
    bool release; /* P2 S15: a releasing run's walk lets the segment it leaves go (imdb_seg_done) */
} walk_pin;

static int walk_values(imdb_table *t, const imdb_version *v, walk_pin *wp, imdb_value *vals, imdb_err *e)
{
    if ((v->flags & (IMDB_V_SEG | IMDB_V_STUB | IMDB_V_PURGED)) != IMDB_V_SEG) return imdb_version_values_v(t, v, vals, e);
    if (v->seg != wp->seg) {
        if (v->seg >= t->nseg) return imdb_fail(e, IMDB_ERR_STATE, "version maps to a missing segment");
        if (wp->release && wp->seg < t->nseg) imdb_seg_done(t, t->seg[wp->seg]); /* vid order: it does not come back */
        if (!(wp->gi = imdb_seg_pin(t, t->seg[v->seg], e))) return e->code;
        wp->seg = v->seg;
    }
    imdb_seg_row_values(&t->s, wp->gi, v->seg_row, vals);
    return IMDB_OK;
}

static bool visible_q(const qspec *q, const imdb_version *v)
{
    if (q->all_versions) return !(v->flags & (IMDB_V_STUB | IMDB_V_PURGED));
    return imdb_visible_at(v, q->snap, q->pend);
}

static int path_store(xctx *x, const qspec *q, sink *k, imdb_err *e)
{
    imdb_table *t = q->t;
    imdb_value vals[IMDB_MAX_COLS];
    walk_pin wp = {UINT32_MAX, NULL, x->release}; /* P2 S15 */
    for (uint64_t vid = imdb_v_next(t, 0); vid < t->nver && !k->err; vid = imdb_v_next(t, vid + 1)) {
        if (ktick(k, 1)) break;
        const imdb_version *v = imdb_vh(t, vid); /* held: the walk has its entry */
        if (!visible_q(q, v)) continue;
        if (walk_values(t, v, &wp, vals, e)) return e->code;
        if (preds_ok(q, vals)) sink_row(k, vid, vals);
    }
    return k->err;
}

static int path_index(xctx *x, const qspec *q, sink *k, imdb_err *e)
{
    imdb_table *t = q->t;
    imdb_value vals[IMDB_MAX_COLS];
    if (q->pk_pred >= 0 && !q->all_versions && q->snap >= imdb_key_since(t)) { /* format 2: below the key's ADD, no key there */
        uint64_t vid;
        imdb_value kv[IMDB_MAX_KEY_COLS];
        for (int c = 0; c < t->s.npk; c++) kv[c] = q->p[q->key_pred[c]].a;
        if (imdb_lookup_pk_at(x->db, t, kv, q->snap, q->pend, &vid, e)) return e->code;
        if (vid == IMDB_NONE) return IMDB_OK;
        if (fetch_row(x, t, vid, vals, e)) return e->code;
        if (preds_ok(q, vals)) sink_row(k, vid, vals);
        return k->err;
    }
    if (q->subj_pred >= 0) {
        walk_pin wp = {UINT32_MAX, NULL, false}; /* an index path reads by key: no release (P2 S15) */
        const imdb_vlist *l = imdb_subject_versions(t, &q->p[q->subj_pred].a);
        for (uint32_t i = 0; l && i < l->n && !k->err; i++) {
            if (ktick(k, 1)) break;
            uint64_t vid = l->v[i];
            const imdb_version *v = imdb_vh(t, vid); /* held: the walk has its entry */
            if (!visible_q(q, v)) continue;
            if (walk_values(t, v, &wp, vals, e)) return e->code;
            if (preds_ok(q, vals)) sink_row(k, vid, vals);
        }
        return k->err;
    }
    return path_store(x, q, k, e);
}

/* ---- the ordered path (CREATE INDEX): candidates from the index, checked like any row --------- */

/* one predicate as one key word's range (db.h imdb_index_key_of); a TEXT word is the 8-byte
 * prefix, so the range is a superset and every predicate is checked again on each row */
static void word_bounds(const bpred *b, uint64_t *lo, uint64_t *hi)
{
    if (!b->byval) {
        *lo = (uint64_t)b->lo ^ (1ull << 63);
        *hi = (uint64_t)b->hi ^ (1ull << 63);
        return;
    }
    uint64_t ka = 0, kb = UINT64_MAX;
    imdb_index_key_of(&b->a, &ka);
    *lo = 0;
    *hi = UINT64_MAX;
    if (b->op == CMP_EQ || b->op == CMP_GT || b->op == CMP_GE || b->op == CMP_BETWEEN) *lo = ka;
    if (b->op == CMP_EQ || b->op == CMP_LT || b->op == CMP_LE) *hi = ka;
    if (b->op == CMP_BETWEEN && imdb_index_key_of(&b->b, &kb)) *hi = kb;
}

/* the chosen index's key range: its equalities, then the range, then any value of the rest */
static void ord_bounds(const qspec *q, uint64_t *lo, uint64_t *hi)
{
    uint8_t nk = q->ord_idx->d.ncols, c = 0;
    for (; c < q->ord_neq; c++) word_bounds(&q->p[q->ord_eq[c]], &lo[c], &hi[c]);
    if (q->ord_rng >= 0 && c < nk) word_bounds(&q->p[q->ord_rng], &lo[c], &hi[c]), c++;
    for (; c < nk; c++) lo[c] = 0, hi[c] = UINT64_MAX;
}

typedef struct octx {
    xctx *x;
    const qspec *q;
    sink *k;
    imdb_value *vals;
    imdb_err *e;
} octx;

static int ord_fetch(octx *o, uint64_t vid)
{
    imdb_table *t = o->q->t;
    if (ktick(o->k, 1)) return o->k->err;
    if (vid >= t->nver || !visible_q(o->q, imdb_vh(t, vid))) return IMDB_OK;
    if (fetch_row(o->x, t, vid, o->vals, o->e)) return o->e->code;
    if (preds_ok(o->q, o->vals)) sink_row(o->k, vid, o->vals);
    return o->k->err;
}

static int ord_visit(void *ctx, const uint64_t *key, uint64_t vid)
{
    (void)key;
    return ord_fetch(ctx, vid);
}

/* index-only: the row is never read; its value is the key's (db.c imdb_index_key_of: every type
 * but TEXT is an order-preserving int64, and the key is that int64 with the sign bit flipped) */
static int ord_only_visit(void *ctx, const uint64_t *key, uint64_t vid)
{
    octx *o = ctx;
    imdb_table *t = o->q->t;
    if (ktick(o->k, 1)) return o->k->err;
    if (vid >= t->nver || !visible_q(o->q, imdb_vh(t, vid))) return IMDB_OK;
    const imdb_index *ix = o->q->ord_idx;
    for (uint8_t c = 0; c < ix->d.ncols; c++)
        if (!imdb_type_bytes(t->s.cols[ix->d.cols[c]].type)) o->vals[ix->d.cols[c]].i = (int64_t)(key[c] ^ (1ull << 63));
    if (preds_ok(o->q, o->vals)) sink_row(o->k, vid, o->vals);
    return o->k->err;
}

static int path_ordered(xctx *x, const qspec *q, sink *k, imdb_err *e)
{
    if (q->ord_pred < 0 || q->all_versions) return path_store(x, q, k, e); /* nothing it can serve */
    imdb_table *t = q->t;
    uint64_t lo[IMDB_MAX_INDEX_COLS], hi[IMDB_MAX_INDEX_COLS];
    ord_bounds(q, lo, hi);
    imdb_value vals[IMDB_MAX_COLS];
    octx o = {x, q, k, vals, e};
    for (uint8_t c = 0; q->ord_only && c < q->ord_idx->d.ncols; c++) { /* the columns the predicates and items read */
        const imdb_column *cd = &t->s.cols[q->ord_idx->d.cols[c]];
        memset(&vals[q->ord_idx->d.cols[c]], 0, sizeof vals[0]);
        vals[q->ord_idx->d.cols[c]].type = cd->type;
        vals[q->ord_idx->d.cols[c]].scale = cd->scale;
        if (cd->type == IMDB_T_ENUM) vals[q->ord_idx->d.cols[c]].eid = cd->eid; /* F3g */
    }
    int rc = imdb_oidx_range(q->ord_idx->ox, lo, hi, q->ord_only ? ord_only_visit : ord_visit, &o);
    /* the reader's own pending versions are not in the structure yet (db.h idx_upto) */
    for (uint64_t vid = t->idx_upto; vid < t->nver && !rc; vid++) rc = ord_fetch(&o, vid);
    return rc ? rc : k->err;
}

static void mask_tail(uint64_t *bits, uint32_t n)
{
    if (n & 63) bits[n >> 6] &= (1ull << (n & 63)) - 1;
}

static bool s_is_f64(const imdb_table *t, int col) { return t->s.cols[col].type == IMDB_T_FLOAT64; }

static bool fast_aggregate(const sink *k, const imdb_table *t)
{
    if (k->mode != SINK_AGG || k->nresid || k->trees) return false;
    for (uint16_t i = 0; i < k->st->nitems; i++) {
        uint8_t a = k->st->items[i].agg;
        if (a == AGG_SUM && k->item_col[i] >= 0 && imdb_col_fixed16(&t->s.cols[k->item_col[i]])) return false; /* F3e, F3f */
        if (a == AGG_SUM || a == AGG_COUNT || a == AGG_COUNT_STAR) continue;
        return false;
    }
    return true;
}

/* ---- a grouped aggregate over a segment's columns (the zone slice's speed step, 2026-11-07) ---------------------------
 * One key, a bare column of an integer-like type (INT64, DECIMAL, TIMESTAMP, BOOL, FLOAT64's key) or P2 S2's one tree
 * col / c or col % c over an INT64 column (c an INT64 constant, neither 0 nor -1: no row can fail it, and an int64
 * division is the evaluator's __int128 one); every item that key, a tree over it, COUNT(*), or COUNT / SUM of a
 * column; no residual, no aggregate inside a tree. Rows that come grouped (a time bucket over rows in time order) are
 * accumulated a run at a time in locals and given to their group once per run, the rolling-window idea of the user's
 * GPU work (gpuoptimizations 97350b5: a register window kept across adjacent outputs); a run's group is found through
 * a small direct-mapped cache of keys before the SipHash map. Groups are made in the order their rows come, as
 * sink_row makes them, and each group's accumulators take exactly acc_add's changes, so the answer is the generic
 * path's (cross_check compares the two). */
enum { FG_COL = 1, FG_DIV, FG_MOD, FG_TRUNC }; /* FG_TRUNC: P2, date_trunc of a column, its span cached */
#define FG_CACHE 4096u

typedef struct fg_cache_ent {
    int64_t key;
    uint64_t g1; /* the group + 1; 0: none */
} fg_cache_ent;

static bool fg_int_type(uint8_t ty)
{
    return ty == IMDB_T_INT64 || ty == IMDB_T_DECIMAL || ty == IMDB_T_TIMESTAMP || ty == IMDB_T_BOOL || ty == IMDB_T_FLOAT64 ||
           ty == IMDB_T_TIMESTAMPTZ || ty == IMDB_T_DATE || ty == IMDB_T_TIME; /* F3b: each a value in i */
}

static bool fast_group_ok(sink *k, const imdb_table *t)
{
    if (k->mode != SINK_GROUP || k->nresid || k->nxa) return false;
    if (!k->gen) {
        if (k->gcol < 0 || !fg_int_type(t->s.cols[k->gcol].type) || dec_wide_col(&t->s.cols[k->gcol])) return false;
        k->fg_kind = FG_COL;
        k->fg_col = k->gcol;
    } else {
        if (k->ngk != 1) return false;
        if (k->gk_col[0] >= 0) {
            if (!fg_int_type(t->s.cols[k->gk_col[0]].type) || dec_wide_col(&t->s.cols[k->gk_col[0]])) return false;
            k->fg_kind = FG_COL;
            k->fg_col = k->gk_col[0];
        } else if (k->st->ex[k->gk_ex[0]].op == EX_FN && k->st->ex[k->gk_ex[0]].fn == FN_DATE_TRUNC) {
            /* P2: date_trunc(unit, col [, zone]) or date_trunc(unit, col AT TIME ZONE zone): constants alone beside
             * the column, each zone already looked up (a run's bind), the column a timestamp of this table */
            const sql_stmt *st = k->st;
            const imdb_xnode *xn = &k->x->xn[k->gk_ex[0]];
            imdb_xlist it;
            uint16_t a[3];
            unsigned na = 0;
            imdb_xlist_start(&it, st, st->ex[k->gk_ex[0]].l);
            for (uint16_t q = imdb_xlist_next(&it); q; q = imdb_xlist_next(&it)) {
                if (na == 3) return false;
                a[na++] = q;
            }
            if (na < 2 || st->ex[a[0]].op != EX_LIT) return false;
            uint16_t c = a[1];
            const struct imdb_tz *az = NULL;
            bool local = false;
            if (st->ex[c].op == EX_FN && st->ex[c].fn == FN_TIMEZONE) { /* (col AT TIME ZONE z): its zone a constant */
                const imdb_xnode *xz = &k->x->xn[c];
                imdb_xlist it2;
                uint16_t b2[2];
                unsigned nb = 0;
                imdb_xlist_start(&it2, st, st->ex[c].l);
                for (uint16_t q = imdb_xlist_next(&it2); q; q = imdb_xlist_next(&it2)) {
                    if (nb == 2) return false;
                    b2[nb++] = q;
                }
                if (nb != 2 || !xz->tz || st->ex[b2[1]].op != EX_COL) return false;
                az = xz->tz;
                local = true;
                c = b2[1];
            }
            const imdb_xnode *xc = &k->x->xn[c];
            if (st->ex[c].op != EX_COL || xc->outer || xc->col < 0) return false;
            uint8_t ct = t->s.cols[xc->col].type;
            if (local ? ct != IMDB_T_TIMESTAMPTZ : ct != IMDB_T_TIMESTAMP && ct != IMDB_T_TIMESTAMPTZ) return false;
            if (na == 3 && (!xn->tz || st->ex[a[2]].op != EX_LIT)) return false;
            k->fg_kind = FG_TRUNC;
            k->fg_col = xc->col;
            k->fg_unit = xn->unit;
            k->fg_type = xn->type;
            k->fg_local = local;
            k->fg_tz = !local && ct == IMDB_T_TIMESTAMPTZ;
            k->fg_zone = local ? az : na == 3 ? xn->tz : k->x->env.zone; /* the session's zone (NULL: UTC) */
            k->fg_lo = 1, k->fg_hi = 0;
        } else {
            const sql_stmt *st = k->st;
            const sql_expr *n = &st->ex[k->gk_ex[0]];
            if (n->op != EX_DIV && n->op != EX_MOD) return false;
            const sql_expr *l = &st->ex[n->l], *r = &st->ex[n->r];
            const imdb_xnode *xl = &k->x->xn[n->l], *xr = &k->x->xn[n->r], *xn = &k->x->xn[k->gk_ex[0]];
            if (l->op != EX_COL || r->op != EX_LIT || xl->outer || xl->col < 0 || xl->type != IMDB_T_INT64 ||
                xr->k.type != IMDB_T_INT64 || xr->k.null || xr->k.i == 0 || xr->k.i == -1 || xr->k.i < INT64_MIN ||
                xr->k.i > INT64_MAX || xn->type != IMDB_T_INT64)
                return false;
            k->fg_kind = n->op == EX_DIV ? FG_DIV : FG_MOD;
            k->fg_col = xl->col;
            k->fg_c = (int64_t)xr->k.i;
        }
    }
    for (uint16_t i = 0; i < k->st->nitems; i++) {
        const sql_item *it = &k->st->items[i];
        if (it->expr || it->agg == AGG_NONE || it->agg == AGG_COUNT_STAR) continue; /* a key, or over the keys alone */
        if (it->agg != AGG_COUNT && it->agg != AGG_SUM) return false;
        if (k->item_col[i] < 0) return false;
        if (it->agg == AGG_SUM && imdb_col_fixed16(&t->s.cols[k->item_col[i]])) return false; /* F3e, F3f: no i64 array to sum */
    }
    return true;
}

/* the group of a key: the cache, then the map (sink_row's and group_gen's own steps: one map, so the memtable's rows,
 * which take those, find the same groups) */
static int fg_group(sink *k, const imdb_table *t, bool isnull, int64_t key, uint64_t *out, imdb_err *e)
{
    uint32_t h = (uint32_t)(((uint64_t)key * 0x9E3779B97F4A7C15ull) >> 52) & (FG_CACHE - 1);
    if (!isnull && k->fg_cache && k->fg_cache[h].g1 && k->fg_cache[h].key == key) {
        *out = k->fg_cache[h].g1 - 1;
        return IMDB_OK;
    }
    const imdb_column *col = &t->s.cols[k->fg_col];
    uint64_t g, *gi;
    if (!k->gen) {
        imdb_value kv = {.type = col->type, .scale = col->scale, .null = isnull, .i = isnull ? 0 : key};
        if (col->type == IMDB_T_ENUM && !isnull) kv.eid = col->eid; /* F3g */
        gi = isnull ? (k->has_null_group ? &k->null_group : NULL) : imdb_hmap_get(&k->gmap, &kv);
        if (gi) {
            g = *gi;
        } else {
            if (group_add(k, &g)) return e->code;
            k->groups[g].key = kv;
            if (isnull) {
                k->has_null_group = true;
                k->null_group = g;
            } else if (imdb_hmap_put(&k->gmap, &kv, g, e)) {
                return e->code;
            }
        }
    } else {
        imdb_xval xv;
        memset(&xv, 0, sizeof xv);
        xv.type = k->fg_kind == FG_COL ? col->type : k->fg_kind == FG_TRUNC ? k->fg_type : IMDB_T_INT64;
        xv.scale = k->fg_kind == FG_COL ? col->scale : 0;
        if (k->fg_kind == FG_COL && col->type == IMDB_T_ENUM) xv.eid = col->eid; /* F3g */
        xv.null = isnull;
        if (!isnull && xv.type == IMDB_T_FLOAT64) xv.f = imdb_f64_value(key); /* as imdb_x_from_value holds one */
        else if (!isnull) xv.i = key;
        k->kenc.len = 0;
        key_enc(&k->kenc, &xv);
        if (imdb_buf_check(&k->kenc, e)) return e->code;
        imdb_value ek = {.type = IMDB_T_TEXT, .s = k->kenc.p, .len = (uint32_t)k->kenc.len};
        if ((gi = imdb_hmap_get(&k->gmap, &ek))) {
            g = *gi;
        } else {
            if (group_add(k, &g)) return e->code;
            k->gkeys[g * k->ngk] = xv;
            if (imdb_hmap_put(&k->gmap, &ek, g, e)) return e->code;
        }
    }
    if (!isnull && k->fg_cache) k->fg_cache[h] = (fg_cache_ent){key, g + 1};
    *out = g;
    return IMDB_OK;
}

/* a run's rows, given to group g as acc_add would have: COUNT(*) a count, COUNT and SUM the run's non-NULL values */
static void fg_flush(sink *k, uint64_t g, uint64_t rows, const uint64_t *cnt, const __int128 *sum)
{
    uint16_t ni = k->st->nitems;
    for (uint16_t i = 0; i < ni; i++) {
        const sql_item *it = &k->st->items[i];
        if (it->expr || it->agg == AGG_NONE) continue;
        agg_acc *a = &k->gacc[g * ni + i];
        if (it->agg == AGG_COUNT_STAR) {
            a->count += rows;
            continue;
        }
        a->count += cnt[i];
        if (cnt[i]) a->has = true;
        a->sum += sum[i];
    }
}

/* row r of column c has a value (any type: a TEXT one too, whose bytes are never read here) */
static inline bool fg_has(const imdb_segcol *c, uint32_t r)
{
    if (c->is_cst) return !c->cst.null;
    return !c->valid || (c->valid[r >> 3] >> (r & 7) & 1);
}

/* row r's value of an integer-like column (the stored key of a FLOAT64), false when NULL */
static inline bool fg_val(const imdb_segcol *c, uint32_t r, int64_t *v)
{
    if (c->is_cst) {
        *v = c->cst.i;
        return !c->cst.null;
    }
    if (c->valid && !(c->valid[r >> 3] >> (r & 7) & 1)) return false;
    *v = c->i64 ? c->i64[r] : c->u8[r];
    return true;
}

static uint64_t g_fg_segments; /* tests: imdb_sql_fast_group_segments */
uint64_t imdb_sql_fast_group_segments(void) { return __atomic_load_n(&g_fg_segments, __ATOMIC_RELAXED); }

static int fast_group_seg(sink *k, const imdb_table *t, const imdb_segimg *gi, const uint64_t *bits, size_t words,
                          imdb_err *e)
{
    uint16_t ni = k->st->nitems;
    uint64_t cnt[IMDB_MAX_COLS];
    __int128 sum[IMDB_MAX_COLS];
    memset(cnt, 0, sizeof cnt);
    memset(sum, 0, sizeof sum);
    const imdb_segcol *kc = &gi->col[k->fg_col];
    if (!k->fg_cache && !k->fg_nocache) { /* once a statement: a cache that cannot be had leaves the map alone */
        imdb_err ce = {0};
        if (!(k->fg_cache = imdb_alloc_array(FG_CACHE, sizeof *k->fg_cache, &ce))) k->fg_nocache = true;
    }
    bool f64[IMDB_MAX_COLS];
    for (uint16_t i = 0; i < ni; i++) f64[i] = k->item_col[i] >= 0 && t->s.cols[k->item_col[i]].type == IMDB_T_FLOAT64;
    bool open = false, cur_null = false;
    int64_t cur = 0;
    uint64_t g = 0, rows = 0;
    for (size_t w = 0; w < words; w++)
        for (uint64_t m = bits[w]; m; m &= m - 1) {
            uint32_t r = (uint32_t)(w * 64 + (uint64_t)__builtin_ctzll(m));
            int64_t raw = 0;
            bool isnull = !fg_val(kc, r, &raw);
            int64_t key = isnull ? 0 : k->fg_kind == FG_DIV ? raw / k->fg_c : k->fg_kind == FG_MOD ? raw % k->fg_c : raw;
            if (!isnull && k->fg_kind == FG_TRUNC) { /* P2: the last span's key, else the value's own and its span */
                if (raw < k->fg_lo || raw >= k->fg_hi) {
                    int rc = k->fg_local ? imdb_x_trunc_local(k->fg_unit, k->fg_zone, &k->x->env, raw, &k->fg_r, &k->fg_lo,
                                                              &k->fg_hi, e)
                                         : imdb_x_trunc(k->fg_unit, k->fg_tz, k->fg_zone, &k->x->env, raw, &k->fg_r,
                                                        &k->fg_lo, &k->fg_hi, e);
                    if (rc) return rc;
                }
                key = k->fg_r;
            }
            if (!open || isnull != cur_null || (!isnull && key != cur)) {
                if (open) {
                    fg_flush(k, g, rows, cnt, sum);
                    rows = 0;
                    memset(cnt, 0, sizeof *cnt * ni);
                    memset(sum, 0, sizeof *sum * ni);
                }
                if (fg_group(k, t, isnull, key, &g, e)) return e->code;
                open = true;
                cur_null = isnull;
                cur = key;
            }
            rows++;
            for (uint16_t i = 0; i < ni; i++) {
                const sql_item *it = &k->st->items[i];
                if (it->expr || it->agg == AGG_NONE || it->agg == AGG_COUNT_STAR) continue;
                const imdb_segcol *ic = &gi->col[k->item_col[i]];
                if (!fg_has(ic, r)) continue; /* aggregates ignore NULLs */
                cnt[i]++;
                if (it->agg != AGG_SUM) continue; /* COUNT: its presence alone (a TEXT column's too) */
                int64_t v = 0;
                (void)fg_val(ic, r, &v); /* SUM's columns are INT64, DECIMAL or FLOAT64 (bind's rule) */
                if (f64[i]) {
                    agg_acc *a = &k->gacc[g * ni + i]; /* exact: each value, as acc_add adds it */
                    if (imdb_fsum_add(&a->fsum, v, e)) return e->code;
                } else {
                    sum[i] += v;
                }
            }
        }
    if (open) fg_flush(k, g, rows, cnt, sum);
    __atomic_fetch_add(&g_fg_segments, 1, __ATOMIC_RELAXED);
    k->lg_ok = false; /* the generic path's last group is its own to find again */
    return IMDB_OK;
}

/* column col is one of the index's and not TEXT: its value is in the key (a TEXT word is an
 * 8-byte prefix, not the value). A nullable column after the first is not: its NULL is the word
 * 0, which is also the type's lowest value (db.c imdb_index_version_key). */
static bool in_key(const imdb_table *t, const imdb_index *ix, int col)
{
    for (uint8_t c = 0; c < ix->d.ncols; c++)
        if (ix->d.cols[c] == col)
            return !imdb_type_bytes(t->s.cols[col].type) && (c == 0 || !(t->s.cols[col].flags & IMDB_COL_NULLABLE));
    return false;
}

/* The ordered index alone answers when every predicate and every item reads a column whose value
 * its key holds (or is COUNT(*)): plain aggregates, or GROUP BY such a column. Not with IS NULL
 * (NULLs are not indexed). No row is read: visibility comes from the version array, the values
 * from the key. */
static bool ordered_only(const qspec *q, const sink *k)
{
    if (q->ord_pred < 0 || q->all_versions || k->nresid || k->trees) return false; /* a tree reads the row */
    const imdb_table *t = q->t;
    const imdb_index *ix = q->ord_idx;
    if (k->mode != SINK_AGG && !(k->mode == SINK_GROUP && in_key(t, ix, k->gcol))) return false;
    for (uint16_t i = 0; i < q->np; i++)
        if (!in_key(t, ix, q->p[i].col) || q->p[i].op == CMP_ISNULL) return false;
    for (uint16_t i = 0; i < k->st->nitems; i++)
        if (k->item_col[i] >= 0 && !in_key(t, ix, k->item_col[i])) return false;
    return true;
}

/* the zone maps prove no row of g can match (the scan skips it, and the planner counts it out) */
static bool seg_skipped(const qspec *q, const imdb_segment *g)
{
    bool skip = false;
    for (uint16_t i = 0; i < q->np && !skip; i++) {
        const bpred *b = &q->p[i];
        imdb_segzone zt;
        const imdb_segzone *zc = imdb_seg_zone(q->t, g, b->col, &zt); /* the descriptor's: no image */
        if (b->op == CMP_ISNULL) skip = !zc->has_null;
        else if (b->byval) continue; /* TEXT has no min/max; nor (F3e) a wide DECIMAL */
        else if (b->op == CMP_NOTNULL || b->neg) skip = !zc->has;
        else skip = !zc->has || b->hi < zc->min || b->lo > zc->max;
    }
    return skip;
}

/* Vectorised: SIMD range filters over whole columns produce selection
 * bitmaps; visibility is itself two range filters over begin/end. */
static int path_scan(xctx *x, const qspec *q, sink *k, imdb_err *e)
{
    imdb_table *t = q->t;
    const imdb_kernels *K = imdb_kern();
    imdb_value vals[IMDB_MAX_COLS];
    uint64_t *bits = NULL, *tmp = NULL;
    size_t capw = 0;
    bool fast = fast_aggregate(k, t);
    bool fgrp = !fast && fast_group_ok(k, t); /* the grouped one: a segment's rows a run at a time */
    int rc = IMDB_OK;
    for (uint32_t s = 0; s < t->nseg && !rc && !k->err; s++) {
        imdb_segment *g = t->seg[s];
        uint32_t n = g->nrows;
        if (!n) continue;
        if (!q->all_versions && seg_skipped(q, g)) continue;
        if (ktick(k, n)) break; /* the kernels filter the whole segment */
        const imdb_segimg *gi = imdb_seg_pin(t, g, e); /* only a segment the zone maps did not skip */
        if (!gi) {
            rc = e->code;
            break;
        }
        size_t words = (n + 63) / 64;
        if (words > capw) {
            imdb_free(bits);
            imdb_free(tmp);
            bits = imdb_alloc_array(words, sizeof *bits, e);
            tmp = imdb_alloc_array(words, sizeof *tmp, e);
            if (!bits || !tmp) {
                rc = e->code;
                break;
            }
            capw = words;
        }
        if (q->all_versions) {
            for (size_t w = 0; w < words; w++) bits[w] = ~0ull;
            mask_tail(bits, n);
        } else {
            K->filter_range_i64((const int64_t *)gi->begin, n, 1, (int64_t)q->snap, bits);
            K->filter_range_i64((const int64_t *)gi->end, n, (int64_t)q->snap + 1, INT64_MAX, tmp);
            for (size_t w = 0; w < words; w++) bits[w] &= tmp[w];
            if (q->pend) { /* rows the reader itself has ended (segments hold no pending inserts) */
                K->filter_range_i64((const int64_t *)gi->end, n, (int64_t)q->pend, (int64_t)q->pend, tmp);
                for (size_t w = 0; w < words; w++) bits[w] &= ~tmp[w];
            }
        }
        for (size_t w = 0; w < words; w++) bits[w] &= ~gi->stubmask[w];
        for (uint16_t i = 0; i < q->np; i++) {
            const bpred *b = &q->p[i];
            const imdb_segcol *c = &gi->col[b->col];
            if (c->is_cst) { /* F1: a column this segment lacks, one value in every row left (all data): all pass or none */
                if (!pred_ok(b, &c->cst)) memset(bits, 0, words * sizeof *bits);
                continue;
            }
            /* VALID is whole 64-bit words: the section is 8-byte aligned and its padding is zero */
            const uint64_t *vw = (const uint64_t *)(const void *)c->valid;
            if (b->op == CMP_ISNULL || b->op == CMP_NOTNULL) {
                for (size_t w = 0; w < words; w++) bits[w] &= b->op == CMP_NOTNULL ? vw[w] : ~vw[w];
            } else if (c->i64) {
                K->filter_range_i64(c->i64, n, b->lo, b->hi, tmp);
                if (b->neg) {
                    for (size_t w = 0; w < words; w++) tmp[w] = ~tmp[w];
                    mask_tail(tmp, n);
                }
                for (size_t w = 0; w < words; w++) bits[w] &= vw ? tmp[w] & vw[w] : tmp[w]; /* stored zeros never match */
            } else {
                for (size_t w = 0; w < words; w++) {
                    uint64_t m = bits[w];
                    while (m) {
                        uint32_t r = (uint32_t)(w * 64 + (uint64_t)__builtin_ctzll(m));
                        m &= m - 1;
                        imdb_value v;
                        imdb_seg_get(&t->s, gi, r, b->col, &v);
                        if (!pred_ok(b, &v)) bits[w] &= ~(1ull << (r & 63));
                    }
                }
            }
        }
        if (fgrp) {
            uint64_t matched = 0; /* what the sink would have been given, as the ungrouped path counts it */
            for (size_t w = 0; w < words; w++) matched += (uint64_t)__builtin_popcountll(bits[w]);
            if ((rc = xtested(x, matched, e)) || (rc = fast_group_seg(k, t, gi, bits, words, e))) break;
            if (x->release) imdb_seg_done(t, g); /* P2 S15: grouped whole; nothing points into it */
            continue;
        }
        if (fast) {
            uint64_t matched = 0; /* what the sink would have been given: the rows past visibility and the predicates */
            for (size_t w = 0; w < words; w++) matched += (uint64_t)__builtin_popcountll(bits[w]);
            if ((rc = xtested(x, matched, e))) break;
            for (uint16_t i = 0; i < k->st->nitems && !rc; i++) {
                agg_acc *a = &k->acc[i];
                uint8_t ag = k->st->items[i].agg;
                const imdb_segcol *sc = ag == AGG_COUNT_STAR ? NULL : &gi->col[k->item_col[i]];
                if (sc && sc->is_cst) { /* F1: its missing value in every row matched: counted, and summed, as many times */
                    uint64_t cc = 0;
                    for (size_t w = 0; w < words && !sc->cst.null; w++) cc += (uint64_t)__builtin_popcountll(bits[w]);
                    a->count += cc;
                    if (cc) a->has = true;
                    if (ag == AGG_SUM && s_is_f64(t, k->item_col[i]))
                        for (uint64_t j = 0; j < cc && !rc; j++) rc = imdb_fsum_add(&a->fsum, sc->cst.i, e); /* exact: each */
                    else if (ag == AGG_SUM) a->sum += (__int128)sc->cst.i * (__int128)cc;
                    continue;
                }
                const uint64_t *m = bits, *vw = sc ? (const uint64_t *)(const void *)sc->valid : NULL;
                if (vw) { /* NULLs are neither counted nor summed */
                    for (size_t w = 0; w < words; w++) tmp[w] = bits[w] & vw[w];
                    m = tmp;
                }
                uint64_t cnt = 0;
                for (size_t w = 0; w < words; w++) cnt += (uint64_t)__builtin_popcountll(m[w]);
                a->count += cnt;
                if (cnt) a->has = true;
                if (ag == AGG_SUM && sc->i64 && s_is_f64(t, k->item_col[i])) {
                    for (size_t w = 0; w < words && !rc; w++)
                        for (uint64_t mw = m[w]; mw && !rc; mw &= mw - 1)
                            rc = imdb_fsum_add(&a->fsum, sc->i64[w * 64 + (uint64_t)__builtin_ctzll(mw)], e);
                } else if (ag == AGG_SUM) {
                    int64_t r2[2];
                    K->sum_masked_i64(sc->i64, m, n, r2);
                    a->sum += (__int128)(((unsigned __int128)(uint64_t)r2[1] << 64) | (uint64_t)r2[0]);
                }
            }
            if (x->release && !rc) imdb_seg_done(t, g); /* P2 S15: counted and summed whole; nothing points into it */
            continue;
        }
        for (size_t w = 0; w < words && !k->err; w++) {
            uint64_t m = bits[w];
            while (m) {
                if (ktick(k, 1)) break;
                uint32_t r = (uint32_t)(w * 64 + (uint64_t)__builtin_ctzll(m));
                m &= m - 1;
                uint64_t vid = gi->vid[r];
                for (uint32_t c = 0; c < t->s.ncols; c++) imdb_seg_get(&t->s, gi, r, c, &vals[c]); /* the row itself */
                sink_row(k, vid, vals);
            }
        }
        if (x->release) imdb_seg_done(t, g); /* P2 S15: its rows passed; nothing kept points into it */
    }
    imdb_free(bits);
    imdb_free(tmp);
    if (rc || k->err) return rc ? rc : k->err;
    /* memtable rows (not yet in a segment) */
    for (uint64_t vid = t->mem_first; vid < t->nver && !k->err; vid++) {
        if (ktick(k, 1)) break;
        const imdb_version *v = imdb_vh(t, vid); /* held: the walk has its entry */
        if (!visible_q(q, v)) continue;
        if (imdb_version_values_v(t, v, vals, e)) return e->code;
        if (preds_ok(q, vals)) sink_row(k, vid, vals);
    }
    return k->err;
}

/* The lake read row by row (stage 3b): each segment's rows decoded and checked like any row, then the memtable.
 * Below the memory floor it is the scan's cross-check: the scan reads the same rows through range filters over
 * whole columns and zone maps, this one value by value. */
static int path_rows(xctx *x, const qspec *q, sink *k, imdb_err *e)
{
    imdb_table *t = q->t;
    imdb_value vals[IMDB_MAX_COLS];
    for (uint32_t s = 0; s < t->nseg && !k->err; s++) {
        imdb_segment *g = t->seg[s];
        const imdb_segimg *gi = imdb_seg_pin(t, g, e);
        if (!gi) return e->code;
        for (uint32_t r = 0; r < g->nrows && !k->err; r++) {
            if (ktick(k, 1)) break;
            if (gi->flags[r]) continue; /* a stub or a tombstone: no values (visible_q's rule) */
            if (!q->all_versions && (gi->begin[r] > q->snap || gi->end[r] <= q->snap || (q->pend && gi->end[r] == q->pend)))
                continue;
            for (uint32_t c = 0; c < t->s.ncols; c++) imdb_seg_get(&t->s, gi, r, c, &vals[c]);
            if (preds_ok(q, vals)) sink_row(k, gi->vid[r], vals);
        }
        if (x->release) imdb_seg_done(t, g); /* P2 S15 */
    }
    for (uint64_t vid = t->mem_first; vid < t->nver && !k->err; vid++) { /* the memtable: always held */
        if (ktick(k, 1)) break;
        const imdb_version *v = imdb_vh(t, vid); /* held: the walk has its entry */
        if (!visible_q(q, v)) continue;
        if (imdb_version_values_v(t, v, vals, e)) return e->code;
        if (preds_ok(q, vals)) sink_row(k, vid, vals);
    }
    return k->err;
}

/* A read the memory window does not answer (stage 3b): a snapshot below the floor, where versions ended before it may
 * be the lake's alone, or every version there is (ERASE's selection). Only the lake's paths serve it. */
static bool below_floor(const imdb_db *db, const qspec *q)
{
    return q->all_versions || q->snap < db->mem_floor;
}

static int run_path(xctx *x, int path, const qspec *q, sink *k, imdb_err *e)
{
    if (q->never) return IMDB_OK;
    if (q->rset) return path_rset(x, q, k, e); /* P2 S4: a row set's own path */
    if (below_floor(x->db, q) && path != IMDB_PATH_SCAN && path != IMDB_PATH_ROWS) {
#ifdef IMDB_STORE_CHECKS /* the one choke point: every planner chose the lake for it, so a miss is a bug */
        imdb_v_misuse(q->t, q->snap, "a read below the memory floor was planned through memory");
#endif
        path = IMDB_PATH_SCAN; /* never a wrong answer for a missed plan */
    }
    switch (path) {
    case IMDB_PATH_INDEX: return path_index(x, q, k, e);
    case IMDB_PATH_SCAN: return path_scan(x, q, k, e);
    case IMDB_PATH_ORDERED: return path_ordered(x, q, k, e);
    case IMDB_PATH_ROWS: return path_rows(x, q, k, e);
    default: return path_store(x, q, k, e);
    }
}

static const char *path_name(int p, const qspec *q)
{
    if (p == IMDB_PATH_NESTED) return "nested"; /* P2 S4 */
    if (p == IMDB_PATH_INDEX) return q->pk_pred >= 0 ? "index(primary key)" : q->subj_pred >= 0 ? "index(subject)" : "store";
    if (p == IMDB_PATH_SCAN) return "scan";
    if (p == IMDB_PATH_ROWS) return "rows";
    if (p == IMDB_PATH_ORDERED && q->ord_pred >= 0 && !q->all_versions)
        return q->ord_only ? "index(ordered, only)" : "index(ordered)";
    return "store";
}

/* ---- EXPLAIN (P1 Q1) ----------------------------------------------------------------------------------------------
 * The plan of a SELECT, UPDATE or DELETE as the planner makes it, stopped before any path runs: the same steps (the
 * table, the snapshot, the predicates bound, the sink planned, the path or the join's plan chosen), then rows of
 * (item, detail). Nothing is read but what the planner reads (index range counts, zone maps, the store's counts): no
 * row is tested. The plan is this copy's: its memory floor and store are its own, never logged, so two copies may
 * explain one statement differently and answer it identically (a result's path may differ the same way). */
enum { XP_ROWS = 20, XP_ITEM = 16, XP_DETAIL = 768 };
typedef struct xplain {
    uint16_t n;
    char item[XP_ROWS][XP_ITEM];
    char detail[XP_ROWS][XP_DETAIL];
} xplain;

static struct xplain *xp_scratch(imdb_err *e) { return imdb_alloc(sizeof(xplain), e); }

static void xp_add(xplain *xp, const char *item, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static void xp_add(xplain *xp, const char *item, const char *fmt, ...)
{
    if (xp->n >= XP_ROWS) return;
    snprintf(xp->item[xp->n], XP_ITEM, "%s", item);
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(xp->detail[xp->n], XP_DETAIL, fmt, ap);
    va_end(ap);
    xp->n++;
}

/* appends to a detail being built (cut at its end) */
static void xcat(char *o, size_t cap, size_t *n, const char *fmt, ...) __attribute__((format(printf, 4, 5)));
static void xcat(char *o, size_t cap, size_t *n, const char *fmt, ...)
{
    if (*n + 1 >= cap) return;
    va_list ap;
    va_start(ap, fmt);
    int k = vsnprintf(o + *n, cap - *n, fmt, ap);
    va_end(ap);
    if (k > 0) *n = *n + (size_t)k < cap ? *n + (size_t)k : cap - 1;
}

static unsigned long long price_u64(unsigned __int128 v) /* a price as printed (the planner's fit 64 bits) */
{
    return v > UINT64_MAX ? (unsigned long long)UINT64_MAX : (unsigned long long)v;
}

static const char *access_word(int p) /* SET access_path's value */
{
    return p == IMDB_PATH_INDEX ? "index" : p == IMDB_PATH_SCAN ? "scan" : p == IMDB_PATH_STORE ? "store"
         : p == IMDB_PATH_ORDERED ? "ordered" : "auto";
}

/* Relative costs per row, from bench/index_sum.c (2026-10-24, i7-8550U; only the ratios are
 * used): the vectorised scan filters and sums a segment row in about 2 ns, the ordered path
 * reads a candidate from its segment in about 33 ns (imdb_seg_values), and either path decodes a
 * memtable row in about 110 ns (imdb_row_decode). An index-only candidate costs 16-20 ns (the
 * version's visibility and the aggregate, through the range callback; 42 ns for a SUM over
 * versions spread across the version array): ten scanned rows. Below COST_FLOOR, a few
 * microseconds, either path is fast and the index is kept, so the plans of small tables do not
 * flip. */
enum { COST_VEC = 1, COST_ONLY = 10, COST_SEG_FETCH = 16, COST_MEM_ROW = 55, COST_FLOOR = 4096 };

/* A plain SUM or COUNT (fast_aggregate) is the one case where the scan can beat a matching
 * index: it sums segment rows without reading them one by one, while the index reads every
 * candidate. Every other sink reads each match on the scan path too, so the index is kept there.
 * The candidates are every indexed version in the key range, dead ones too: under churn without
 * purges the estimate overstates the index and leaves it early, for a scan whose cost is the
 * table's size. */
/* the two prices scan_cheaper compares (EXPLAIN prints them); false where none applies (not a plain aggregate) */
static bool scan_price(const qspec *q, const sink *k, unsigned __int128 *ordp, unsigned __int128 *scanp)
{
    if (!fast_aggregate(k, q->t)) return false;
    const imdb_table *t = q->t;
    uint64_t lo[IMDB_MAX_INDEX_COLS], hi[IMDB_MAX_INDEX_COLS];
    ord_bounds(q, lo, hi);
    uint64_t c = imdb_oidx_count(q->ord_idx->ox, lo, hi), mem = t->nver - t->mem_first, segrows = 0;
    for (uint32_t s = 0; s < t->nseg; s++)
        if (!seg_skipped(q, t->seg[s])) segrows += t->seg[s]->nrows;
    /* the candidates split like the versions: those below mem_first are read from segments (an
     * index-only candidate is not read at all); the reader's own pending versions (past idx_upto)
     * are visited one by one */
    unsigned __int128 cmem = t->nver ? (unsigned __int128)c * mem / t->nver : 0;
    unsigned __int128 ord = q->ord_only ? (unsigned __int128)c * COST_ONLY
                                        : (c - cmem) * COST_SEG_FETCH + cmem * COST_MEM_ROW;
    ord += (unsigned __int128)(t->nver - t->idx_upto) * COST_MEM_ROW;
    unsigned __int128 scan = (unsigned __int128)segrows * COST_VEC + (unsigned __int128)mem * COST_MEM_ROW;
    *ordp = ord;
    *scanp = scan;
    return true;
}

static bool scan_cheaper(const qspec *q, const sink *k)
{
    unsigned __int128 ord, scan;
    return scan_price(q, k, &ord, &scan) && ord >= COST_FLOOR && scan < ord;
}

static int choose_path(const imdb_session *ss, const qspec *q, const sink *k)
{
    if (below_floor(ss->db, q)) return IMDB_PATH_SCAN; /* before SET access_path: memory cannot answer it */
    if (ss->access_path != IMDB_PATH_AUTO) return ss->access_path;
    if ((q->pk_pred >= 0 && q->snap >= imdb_key_since(q->t)) || q->subj_pred >= 0) return IMDB_PATH_INDEX; /* format 2: the key at
                                                                                                    * the read point */
    if (q->ord_pred >= 0 && !q->all_versions) return scan_cheaper(q, k) ? IMDB_PATH_SCAN : IMDB_PATH_ORDERED;
    return IMDB_PATH_SCAN;
}

/* ---- SELECT ----------------------------------------------------------------------- */

typedef struct keyed {
    imdb_value key;
    uint64_t vid;
    uint64_t at; /* P2 S18: its row's place in the walk, where walk_keys put its ORDER BY keys */
} keyed;

static int cmp_keyed(const void *a, const void *b)
{
    const keyed *x = a, *y = b;
    int c = imdb_value_cmp(&x->key, &y->key);
    if (c) return c;
    return x->vid < y->vid ? -1 : x->vid > y->vid;
}

static int cmp_group_idx(const void *a, const void *b, void *arg)
{
    const group *g = arg;
    return imdb_value_cmp(&g[*(const uint64_t *)a].key, &g[*(const uint64_t *)b].key);
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

/* ---- ORDER BY, OFFSET, DISTINCT (P0 1d) --------------------------------------------------------------------------
 * Rows are first in the default order (the primary key's; groups by their key; a join's pairs by both keys), then
 * sorted by ORDER BY's keys, the default order breaking every tie, so any order is total and no plan changes it. */

typedef struct ordctx {
    const sql_stmt *st;
    const imdb_xval *keys;   /* rows x st->norder, row i's in the default order's place i */
    const keyed *kv;         /* P2 S18: or, given, row i's at kv[i].at (the walk's place: walk_keys) */
} ordctx;

/* rows a and b by ORDER BY's keys from key o0 on (the keys before it known equal), the default order breaking the tie */
static inline int cmp_order_at(const ordctx *c, uint64_t a, uint64_t b, uint8_t o0)
{
    uint64_t nk = c->st->norder;
    if (o0 < nk) {
        uint64_t ka = c->kv ? c->kv[a].at : a, kb = c->kv ? c->kv[b].at : b; /* the tie stays a < b: the default order's */
        for (uint8_t o = o0; o < nk; o++) {
            const imdb_xval *x = &c->keys[ka * nk + o], *y = &c->keys[kb * nk + o];
            if (x->null || y->null) {
                if (x->null == y->null) continue;
                int r = x->null ? 1 : -1; /* NULLs last, or first: whatever the direction */
                return c->st->ord_nulls_first[o] ? -r : r;
            }
            int r = imdb_x_cmp(x, y); /* one type per key (bound), or two numbers */
            if (r) return c->st->ord_desc[o] ? -r : r;
        }
    }
    return a < b ? -1 : a > b;
}

static int cmp_order(const void *pa, const void *pb, void *arg)
{
    return cmp_order_at(arg, *(const uint64_t *)pa, *(const uint64_t *)pb, 0);
}

/* ---- ORDER BY's sort (sortpg: PostgreSQL's abbreviated keys): the order arrays of sites 3, 5 and 8 (cmp_order) ----
 * Each element carries ab, a monotone image of its row's first key (a before b by that key gives ab(a) <= ab(b)): two
 * elements whose images differ are ordered by them alone, two whose images are equal by the whole comparison (from the
 * second key on when the image is one to one over the values held). A byte string's image is its eight bytes past the
 * prefix every value shares; an image that orders almost nothing (ab_weak) is not taken: xsort's merge of words, the
 * comparison whole. The array is then merge sorted (an in-order start the first run, runs of XAB_RUN by binary
 * insertion, glibc's top-down merges through half the array in ord's own space), the comparison inlined, the deadline
 * looked at every TICK_ROWS comparisons in each loop (phases: 0 a run, 1 and 4 a merge from the left and from the right,
 * 3 the images, 5 the in-order pass, 6 the shared prefix's pass) */
typedef struct xabk {
    uint64_t ab, idx;
} xabk;

static bool g_sort_noab; /* tests: no image (every key compared whole: the cost of a key with none) */
void imdb_sql_set_sort_noab(bool on) { g_sort_noab = on; }
enum { AB_NONE, AB_INT, AB_BYTES, AB_F64, AB_IV };
enum { XAB_RUN = 32 };    /* the runs sorted by binary insertion before the merges: about five comparisons an element */
enum { XAB_STACK = 128 }; /* an array this short sorted on the stack: nothing allocated (2 KiB) */

static inline const imdb_xval *ord_key0(const ordctx *c, uint64_t i)
{
    return &c->keys[(c->kv ? c->kv[i].at : i) * c->st->norder];
}

/* an integer's image: the value, saturated at int64's ends (monotone; one to one only while nothing saturates) */
static inline uint64_t ab_i128(__int128 v, bool *sat)
{
    int64_t w;
    if (v > INT64_MAX) w = INT64_MAX, *sat = true;
    else if (v < INT64_MIN) w = INT64_MIN, *sat = true;
    else w = (int64_t)v;
    return (uint64_t)w ^ (UINT64_C(1) << 63);
}

/* a byte string's first eight bytes, zeros past its end, big-endian: memcmp's order, the shorter first among equal
 * prefixes (a prefix's image never exceeds its extension's) */
static inline uint64_t ab_bytes(const uint8_t *s, uint32_t len)
{
    uint8_t b[8] = {0};
    if (len) memcpy(b, s, len < 8 ? len : 8);
    uint64_t r;
    memcpy(&r, b, 8);
    return __builtin_bswap64(r);
}

/* a finite double's order as an unsigned word (-0 as 0: they compare equal) */
static inline uint64_t ab_f64(double f)
{
    if (f == 0) f = 0;
    uint64_t u;
    memcpy(&u, &f, sizeof u);
    return u >> 63 ? ~u : u | UINT64_C(1) << 63;
}

/* a first key's class: its type's (imdb_x_cmp's rules), or none */
static int ab_class_of(uint8_t t)
{
    switch (t) {
    case IMDB_T_INT64: case IMDB_T_DECIMAL: case IMDB_T_BOOL: case IMDB_T_TIMESTAMP: case IMDB_T_TIMESTAMPTZ:
    case IMDB_T_DATE: case IMDB_T_TIME: case IMDB_T_ENUM: return AB_INT;
    case IMDB_T_TEXT: case IMDB_T_UUID: case IMDB_T_BYTEA: return AB_BYTES;
    case IMDB_T_FLOAT64: return AB_F64;
    case IMDB_T_INTERVAL: return AB_IV;
    default: return AB_NONE;
    }
}

typedef struct xabs {
    xctx *x;
    const ordctx *c;
    imdb_err *e;
    int64_t left; /* comparisons to the next check */
    int site, rc;
    uint8_t o0; /* the key the full comparison starts at: 1 when the images are one to one */
} xabs;

static inline int xab_c(xabs *s, const xabk *a, const xabk *b)
{
    s->left--;
    if (a->ab != b->ab) return a->ab < b->ab ? -1 : 1;
    return cmp_order_at(s->c, a->idx, b->idx, s->o0);
}

static int xab_tick(xabs *s, int phase)
{
    s->x->ticks = s->x->next_check;
    s->rc = xs_check(s->x, phase, s->site, s->e);
    s->left = (int64_t)(s->x->next_check - s->x->ticks);
    return s->rc;
}

#define XAB_CHECK(s, ph)                                                                                              \
    do {                                                                                                              \
        if ((s)->left <= 0 && xab_tick((s), (ph))) return (s)->rc;                                                    \
    } while (0)

/* m elements sorted by binary insertion (about log2 m comparisons an element, glibc's count), a check after them */
static int xab_binsert(xabs *s, xabk *a, size_t m)
{
    for (size_t k = 1; k < m; k++) {
        xabk t = a[k];
        size_t lo = 0, hi = k;
        while (lo < hi) {
            size_t mid = (lo + hi) / 2;
            if (xab_c(s, &t, &a[mid]) < 0) hi = mid;
            else lo = mid + 1;
        }
        if (lo < k) {
            memmove(a + lo + 1, a + lo, (k - lo) * sizeof *a);
            a[lo] = t;
        }
    }
    XAB_CHECK(s, 0);
    return IMDB_OK;
}

/* w[lo, mid) and w[mid, hi) merged in place through tmp, which holds the shorter of the two (at most half the array):
 * the left copied and merged from the left, or the right copied and merged from the right; two runs already in order
 * cost one comparison. Stopped, the copied run's rest fills the gap its merge left, so w stays a permutation */
static int xab_merge2(xabs *s, xabk *w, xabk *tmp, size_t lo, size_t mid, size_t hi)
{
    size_t nl = mid - lo, nr = hi - mid;
    if (xab_c(s, &w[mid - 1], &w[mid]) < 0) return IMDB_OK;
    int rc = IMDB_OK;
    if (nl <= nr) {
        size_t i = 0, j = mid, o = lo;
        memcpy(tmp, w + lo, nl * sizeof *tmp);
        while (i < nl && j < hi) {
            w[o++] = xab_c(s, &tmp[i], &w[j]) <= 0 ? tmp[i++] : w[j++];
            if (s->left <= 0 && (rc = xab_tick(s, 1))) break;
        }
        memcpy(w + o, tmp + i, (nl - i) * sizeof *w); /* (o + (nl - i) == j) */
    } else {
        size_t i = mid, j = nr, o = hi; /* w[lo, i) and tmp[0, j) unmerged, w[o, hi) merged: o - i == j */
        memcpy(tmp, w + mid, nr * sizeof *tmp);
        while (i > lo && j > 0) {
            if (xab_c(s, &w[i - 1], &tmp[j - 1]) > 0) w[o - 1] = w[i - 1], i--;
            else w[o - 1] = tmp[j - 1], j--;
            o--;
            if (s->left <= 0 && (rc = xab_tick(s, 4))) break;
        }
        memcpy(w + i, tmp, j * sizeof *w);
    }
    return rc;
}

/* a merge sort: the elements in order at the start (pre: found before the images were made) the first run when they
 * make one, the rest in runs by binary insertion, each merged at once into the run before it while that one is no
 * longer (glibc's top-down order: a merge reads what its runs just left in the cache); tmp holds half the array */
static int xab_msort(xabs *s, xabk *a, size_t n, xabk *tmp, size_t pre)
{
    size_t i = pre, run = g_sort_run ? g_sort_run : XAB_RUN, st[64], ns = 0; /* (the tests' run length, xsort's too) */
    if (i < run) i = 0; /* (the in-order start the first run when it makes one: the rest sorted, then one merge) */
    else st[ns++] = 0;
    for (size_t lo = i; lo < n; lo += run) {
        size_t m = n - lo < run ? n - lo : run;
        if (xab_binsert(s, a + lo, m)) return s->rc;
        st[ns++] = lo;
        while (ns >= 2 && st[ns - 1] - st[ns - 2] <= lo + m - st[ns - 1]) {
            if (xab_merge2(s, a, tmp, st[ns - 2], st[ns - 1], lo + m)) return s->rc;
            ns--;
        }
    }
    for (; ns >= 2; ns--)
        if (xab_merge2(s, a, tmp, st[ns - 2], st[ns - 1], n)) return s->rc;
    return IMDB_OK;
}

/* the bytes every non-NULL first key begins with: their order is their rests' (each looked at once, checks between);
 * a value of another type than the first (two numbers: never a byte string) leaves the key unabbreviated */
static int ab_common(xabs *s, const ordctx *c, const uint64_t *ord, uint64_t n, uint8_t t, size_t *out, int *cls)
{
    const imdb_xval *v0 = NULL;
    size_t L = 0;
    for (uint64_t i = 0; i < n; i++) {
        const imdb_xval *v = ord_key0(c, ord[i]);
        if (v->null) continue;
        if (v->type != t) {
            *cls = AB_NONE;
            break;
        }
        s->left -= 1 + (int64_t)(L / 256);
        if (!v0) v0 = v, L = v->len;
        else {
            size_t m = v->len < L ? v->len : L; /* (a shorter value: the prefix its length at most) */
            if (m && memcmp(v0->s, v->s, m)) {
                size_t k = 0;
                while (v0->s[k] == v->s[k]) k++;
                L = k;
            } else L = m;
        }
        if (!L) break; /* (the fill checks every type again) */
        XAB_CHECK(s, 6);
    }
    *out = L;
    return IMDB_OK;
}

/* an order array (ord: row indices) sorted by ORDER BY's keys through abbreviated elements (on the stack when short,
 * else the merges' half array in ord's own space); stopped, ord is a permutation of what it was */
static int xsort_ord_body(xctx *x, uint64_t *ord, uint64_t n, const ordctx *c, int site, imdb_err *e);
static int xsort_ord(xctx *x, uint64_t *ord, uint64_t n, const ordctx *c, int site, imdb_err *e)
{
    if (!g_sort_timed) return xsort_ord_body(x, ord, n, c, site, e);
    uint64_t t0 = imdb_mono_ns();
    int rc = xsort_ord_body(x, ord, n, c, site, e);
    uint64_t dt = imdb_mono_ns() - t0;
    atomic_fetch_add_explicit(&g_sort_ns, dt, memory_order_relaxed);
    if (site > 0 && site < 16) atomic_fetch_add_explicit(&g_sort_ns_site[site], dt, memory_order_relaxed);
    return rc;
}

/* a first key's image (NULL's its place's; past a shared prefix of L bytes for a byte string) */
static inline uint64_t ab_of(int cls, const imdb_xval *v, size_t L, bool desc, uint64_t nullab, bool *sat)
{
    if (v->null) return nullab;
    uint64_t ab;
    switch (cls) {
    case AB_INT: ab = ab_i128(v->i, sat); break;
    case AB_IV: ab = ab_i128(imdb_iv_span(v->mon, v->day, (int64_t)v->i), sat); break;
    case AB_F64:
#ifdef IMDB_STORE_CHECKS
        if (!isfinite(v->f)) abort(); /* a FLOAT64 is finite (checked at every ingress and result) */
#endif
        ab = ab_f64(v->f);
        break;
    default: ab = ab_bytes(v->s + L, v->len - (uint32_t)L); break;
    }
    return desc ? ~ab : ab;
}

/* an image that orders almost nothing: 32 rows spread over the array, the images of fewer than half of them distinct,
 * where equal images mean nothing (byte strings, or integers past int64's ends); then every comparison would be the
 * whole one and the images only cost (a sort of one outlier and many rows sharing a prefix: 14% slower measured). A
 * value of another type (two numbers) too: no image */
enum { XAB_MANY = 1 << 17 }; /* rows past which ab_few looks (the tests' run length makes it 1,024) */

static int cmp_word(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

/* fewer than half of 1,024 images spread over the array distinct */
static bool ab_few(const xabk *a, uint64_t n)
{
    uint64_t smp[1024];
    for (size_t k = 0; k < 1024; k++) smp[k] = a[(uint64_t)k * n / 1024].ab;
    qsort(smp, 1024, sizeof *smp, cmp_word);
    size_t d = 1;
    for (size_t k = 1; k < 1024; k++) d += smp[k] != smp[k - 1];
    return 2 * d < 1024;
}

/* the bytes m rows spread over the array (their non-NULL values) all begin with (ab_weak's 32, ab_few_bytes' 1,024) */
static int ab_sample_prefix(xabs *s, const ordctx *c, const uint64_t *ord, uint64_t n, size_t m, size_t *out)
{
    size_t L = 0;
    if (n < m) m = (size_t)n;
    const imdb_xval *v0 = NULL;
    for (size_t k = 0; k < m; k++) {
        const imdb_xval *v = ord_key0(c, ord[(uint64_t)k * n / m]);
        if (v->null) continue;
        s->left -= 1 + (int64_t)(L / 256); /* (by the bytes compared: a prefix of 32,000 bytes is checked as it goes) */
        if (!v0) v0 = v, L = v->len;
        else {
            size_t j = 0, lim = v->len < L ? v->len : L;
            if (lim && !memcmp(v0->s, v->s, lim)) j = lim;
            else
                while (j < lim && v0->s[j] == v->s[j]) j++;
            L = j;
        }
        XAB_CHECK(s, 6);
    }
    *out = L;
    return IMDB_OK;
}

/* ab_few's rule for byte strings before the images are made: 1,024 rows spread over the array, their images past the
 * prefix they share (past the prefix every row shares, which is no longer, they would be no more distinct), not one to
 * one (one of them runs past eight bytes after it or holds a zero there, but in a UUID), fewer than half distinct; a value
 * of another type: no image */
static int ab_few_bytes(xabs *s, const ordctx *c, const uint64_t *ord, uint64_t n, uint8_t t, bool desc, uint64_t nullab,
                        bool *few)
{
    uint64_t smp[1024];
    size_t m = n < 1024 ? (size_t)n : 1024, Ls = 0, d = 1;
    bool inexact = false, sat = false;
    *few = false;
    int rc = ab_sample_prefix(s, c, ord, n, m, &Ls);
    if (rc) return rc;
    for (size_t k = 0; k < m; k++) {
        const imdb_xval *v = ord_key0(c, ord[(uint64_t)k * n / m]);
        if (!v->null && v->type != t) {
            *few = true;
            return IMDB_OK;
        }
        if (!v->null) {
            uint32_t r = v->len - (uint32_t)Ls;
            if (r > 8 || (t != IMDB_T_UUID && r && memchr(v->s + Ls, 0, r))) inexact = true;
        }
        smp[k] = ab_of(AB_BYTES, v, Ls, desc, nullab, &sat);
    }
    if (!inexact || m < 2) return IMDB_OK;
    qsort(smp, m, sizeof *smp, cmp_word);
    for (size_t k = 1; k < m; k++) d += smp[k] != smp[k - 1];
    *few = 2 * d < m;
    return IMDB_OK;
}

static bool ab_weak(const ordctx *c, const uint64_t *ord, uint64_t n, int cls, uint8_t t, uint8_t sc, size_t L,
                    bool desc, uint64_t nullab)
{
    uint64_t smp[32];
    size_t m = n < 32 ? (size_t)n : 32, d = 0;
    bool sat = false;
    for (size_t k = 0; k < m; k++) {
        const imdb_xval *v = ord_key0(c, ord[(uint64_t)k * n / m]);
        if (!v->null && (v->type != t || (t == IMDB_T_DECIMAL && v->scale != sc))) return true;
        uint64_t ab = ab_of(cls, v, L, desc, nullab, &sat);
        size_t j = k;
        while (j > 0 && smp[j - 1] > ab) smp[j] = smp[j - 1], j--;
        smp[j] = ab;
    }
    if (cls != AB_BYTES && !sat) return false; /* one to one: an equal image skips the first key's comparison */
    for (size_t k = 0; k < m; k++) d += !k || smp[k] != smp[k - 1];
    return 2 * d < m;
}

/* (never inlined: its stack buffers, 3 KiB, stay out of the frames of the statements around it, which nest with their
 * subqueries) */
__attribute__((noinline)) static int xsort_ord_body(xctx *x, uint64_t *ord, uint64_t n, const ordctx *c, int site,
                                                   imdb_err *e)
{
    if (n < 2) return IMDB_OK;
    int64_t left = (int64_t)(x->next_check > x->ticks ? x->next_check - x->ticks : 1);
    xabs s = {x, c, e, left, site, IMDB_OK, 0};
    xabk stk[XAB_STACK], tstk[XAB_STACK / 2], *a = NULL, *tmp = tstk;
    if (g_sort_reference) goto whole; /* (the tests' reference: the C library's qsort whole, by xsort) */
    bool sorted = false, sat = false, any_null = false, at_null = false, past8 = false, zero = false;
    bool desc = c->st->ord_desc[0];
    uint64_t nullab = c->st->ord_nulls_first[0] ? 0 : UINT64_MAX, i0 = 0, pre = 1;
    uint8_t t = 0, sc = 0;
    int cls = AB_NONE, rc = IMDB_OK;
    size_t L = 0, Ls = 0;
    bool few = false;
    /* already in order (the default order often is): one pass by the comparison whole, before anything is made */
    while (pre < n && cmp_order_at(c, ord[pre - 1], ord[pre], 0) < 0) {
        pre++;
        if (--s.left <= 0 && (rc = xab_tick(&s, 5))) goto out;
    }
    if (pre == n) goto out; /* (ord as given) */
    while (i0 < n && ord_key0(c, ord[i0])->null) { /* the first key's type: its first value's (NULLs passed, checked) */
        i0++;
        if (--s.left <= 0 && (rc = xab_tick(&s, 3))) goto out;
    }
    if (i0 < n) {
        t = ord_key0(c, ord[i0])->type, sc = ord_key0(c, ord[i0])->scale;
        if (!g_sort_noab) cls = ab_class_of(t);
    }
    if (cls == AB_BYTES) {
        /* the sampled rows' shared prefix first: weak past it, weak past every row's (a shorter one leaves the samples'
         * images fewer distinct), so a weak key never pays the pass over every row */
        if ((rc = ab_sample_prefix(&s, c, ord, n, 32, &Ls))) goto out;
        if (ab_weak(c, ord, n, cls, t, sc, Ls, desc, nullab)) goto whole;
        if (c->st->norder >= 2 && n >= (g_sort_run ? 1024u : XAB_MANY)) {
            if ((rc = ab_few_bytes(&s, c, ord, n, t, desc, nullab, &few))) goto out;
            if (few) goto whole; /* (before anything is made: ab_few's rule, decided from 1,024 rows) */
        }
        if ((rc = ab_common(&s, c, ord, n, t, &L, &cls))) goto out;
    }
    if (cls != AB_NONE && ab_weak(c, ord, n, cls, t, sc, L, desc, nullab)) cls = AB_NONE;
    if (cls == AB_NONE) goto whole;
    a = stk;
    if (n > XAB_STACK) {
        /* 16 bytes a row beside the order array: where the statement's memory ceiling has no room for them, the old merge,
         * 8 bytes a row (its temporary), so no statement the old sort answered is refused for this one's. The room is
         * looked at before asking, by the reservation's own sum: a refused request would be counted (cross_check's
         * xc_own reads the count) and is never asked; a request's own failure is the statement's error */
        uint64_t cap = imdb_heap_ceiling(), need;
        if (cap && (imdb_mul_ovf(n, (uint64_t)sizeof *a, &need) || need > cap || imdb_heap_bytes() > cap - need)) goto whole;
        if (!(a = imdb_alloc_array(n, sizeof *a, e))) {
            rc = e->code;
            goto out;
        }
        tmp = (xabk *)(void *)ord; /* (n words: n / 2 elements, the most a merge copies) */
    }
    for (uint64_t i = 0; i < n; i++) {
        const imdb_xval *v = ord_key0(c, ord[i]);
        if (!v->null && (v->type != t || (t == IMDB_T_DECIMAL && v->scale != sc))) {
            cls = AB_NONE; /* two numbers (INT64 and DECIMAL, or two scales): no image */
            break;
        }
#ifdef IMDB_STORE_CHECKS
        if (cls == AB_BYTES && !v->null && v->len < L) abort(); /* the shared prefix is every value's */
#endif
        uint64_t ab = ab_of(cls, v, L, desc, nullab, &sat);
        if (v->null) any_null = true;
        else if (ab == nullab) at_null = true;
        if (cls == AB_BYTES && !v->null) { /* (a rest past eight bytes, or holding a zero: its image is not it alone) */
            uint32_t r = v->len - (uint32_t)L;
            if (r > 8) past8 = true;
            else if (r && memchr(v->s + L, 0, r)) zero = true;
        }
        a[i] = (xabk){ab, ord[i]};
        if (--s.left <= 0 && (rc = xab_tick(&s, 3))) goto out;
    }
    if (cls == AB_NONE) goto whole;
    /* one to one: equal images are equal first keys (integers and spans none saturated, doubles; byte strings none of
     * whose values runs past eight bytes after the shared prefix and, but for a UUID's one length, none holding a zero
     * there: the zeros past a value's end are then no byte of it, whatever the type promises; a NULL's image shared by
     * no value) */
    s.o0 = (((cls == AB_INT || cls == AB_IV) && !sat) || cls == AB_F64 ||
            (cls == AB_BYTES && !past8 && (t == IMDB_T_UUID || !zero))) &&
           !(any_null && at_null);
    /* images that are not one to one, before a second key, over many rows: when their values are few, most of a sort's
     * comparisons meet equal first keys (late, their keys far apart in memory), the images settle none of those and
     * only cost (measured: 200 values over 1,000,000 rows, +8%; 2,000, +1%; 20,000, 19% faster): 1,024 rows spread
     * over the array, fewer than half their images distinct, the old merge (32 rows cannot tell 200 values from a
     * million) */
    if (!s.o0 && c->st->norder >= 2 && n >= (g_sort_run ? 1024u : XAB_MANY) && ab_few(a, n)) goto whole;
    sorted = true;
    rc = xab_msort(&s, a, n, tmp, (size_t)pre);
out:
    x->ticks = s.left > 0 ? x->next_check - (uint64_t)s.left : x->next_check;
    if (sorted)
        for (uint64_t i = 0; i < n; i++) ord[i] = a[i].idx;
    if (a && a != stk) imdb_free(a);
#ifdef IMDB_STORE_CHECKS
    for (uint64_t i = 1; sorted && !rc && i < n; i++) /* (in order by the comparison whole, or a stop) */
        if (cmp_order_at(c, ord[i - 1], ord[i], 0) > 0) {
            fprintf(stderr, "xsort_ord: site %d left element %llu of %llu out of order\n", site, (unsigned long long)i,
                    (unsigned long long)n);
            abort();
        }
#endif
    return rc;
whole: /* no image worth its cost: xsort's merge of the words, the comparison whole (ord as given) */
    x->ticks = s.left > 0 ? x->next_check - (uint64_t)s.left : x->next_check;
    if (a && a != stk) imdb_free(a);
    xsortc kc = {.site = site, .cr = cmp_order, .arg = (void *)(uintptr_t)c};
    return xsort_body(x, ord, n, sizeof *ord, &kc, e);
}

/* ---- ORDER BY ... LIMIT as a bounded top-k (topk, 2026-11-22; deferred.md D35) ------------------------------------
 * Where the window after a sort of sites 3, 5 and 8 reads only the order array's first K = OFFSET + LIMIT elements (no
 * DISTINCT, whose window passes over the rows it drops: its count is not bounded by them), only those K are found and
 * sorted. The comparison is total (cmp_order_at: the default order breaking every tie, so no two elements compare
 * equal), so the K least are one set whatever finds them, and sorted they are the full sort's first K, byte for byte.
 * Found in place in ord (nothing allocated: a permutation always, so a stop leaves one): the first B = K + max(K, 64)
 * elements selected (ord[K - 1] the K-th least, those before it less, those after it greater), ord[K - 1] then the
 * threshold each later element is compared with once; one less is swapped in after the K, and when B are held they are
 * selected again (a buffer, ClickHouse's and DuckDB's way: an element in descending arrival costs a few comparisons, where
 * a heap of K would sift each one through log2 K levels). The selection is quickselect with medians of three, a heap's
 * selection past 2 log2 B rounds (so no input costs more than B log2 K). The K are then sorted by xsort_ord_body (its
 * images, its checks, its memory rule: its requests are no larger than the full sort's at the same heap, and an array
 * already in order is found by the full sort's own in-order pass first, so a request the full sort never makes is never
 * made). Phases at the hook: 7 the threshold's pass, 8 the selections. Past n / TOPK_FRAC the full sort is taken
 * (measured: topk's REPORT) */
static int g_sort_topk; /* tests: 0 the top-k where taken; 1 never (the full sort); 2 whenever K < n; 3 as 2, the
                         * selections by heaps alone */
static _Atomic uint64_t g_sorts_topk; /* tests: the top-k's runs */
void imdb_sql_set_sort_topk(int mode) { g_sort_topk = mode; }
uint64_t imdb_sql_sorts_topk(void) { return atomic_load_explicit(&g_sorts_topk, memory_order_relaxed); }
enum { TOPK_FRAC = 4, TOPK_BUF = 64 };

static inline int tk_c(xabs *s, uint64_t a, uint64_t b)
{
    s->left--;
    return cmp_order_at(s->c, a, b, 0);
}

static inline void tk_swap(uint64_t *w, size_t i, size_t j)
{
    uint64_t t = w[i];
    w[i] = w[j];
    w[j] = t;
}

/* h[0, m) a heap with its greatest first: h[i] sifted down */
static int tk_sift(xabs *s, uint64_t *h, size_t m, size_t i)
{
    for (;;) {
        size_t l = 2 * i + 1, big = i;
        if (l >= m) break;
        if (tk_c(s, h[l], h[big]) > 0) big = l;
        if (l + 1 < m && tk_c(s, h[l + 1], h[big]) > 0) big = l + 1;
        if (big == i) break;
        tk_swap(h, i, big);
        i = big;
    }
    XAB_CHECK(s, 8);
    return IMDB_OK;
}

/* w[lo, hi) arranged so that w[k] is the element a sort would put there, those before it less and those after it greater,
 * by a heap of w[lo, k]: each later element less than its greatest swapped in for it */
static int tk_heapsel(xabs *s, uint64_t *w, size_t lo, size_t hi, size_t k)
{
    uint64_t *h = w + lo;
    size_t m = k - lo + 1;
    for (size_t i = m / 2; i-- > 0;)
        if (tk_sift(s, h, m, i)) return s->rc;
    for (size_t j = k + 1; j < hi; j++) {
        if (tk_c(s, w[j], h[0]) < 0) {
            tk_swap(w, lo, j); /* (the greatest out: greater than every element the heap keeps from now on) */
            if (tk_sift(s, h, m, 0)) return s->rc;
        } else {
            XAB_CHECK(s, 8);
        }
    }
    tk_swap(w, lo, k);
    return IMDB_OK;
}

/* the same by quickselect: a median of three the pivot, w[lo, hi) partitioned about it, the side holding k kept; the
 * heap's selection past 2 log2 (hi - lo) rounds */
static int tk_select(xabs *s, uint64_t *w, size_t lo, size_t hi, size_t k)
{
    unsigned rounds = 0, lim = g_sort_topk == 3 ? 0 : 2u * (unsigned)(64 - __builtin_clzll((uint64_t)(hi - lo) | 1));
    while (hi - lo > 1) {
        if (rounds++ >= lim) return tk_heapsel(s, w, lo, hi, k);
        size_t mid = lo + (hi - lo) / 2, p;
        uint64_t a = w[lo], b = w[mid], cc = w[hi - 1];
        if (tk_c(s, a, b) < 0) p = tk_c(s, b, cc) < 0 ? mid : tk_c(s, a, cc) < 0 ? hi - 1 : lo;
        else p = tk_c(s, a, cc) < 0 ? lo : tk_c(s, b, cc) < 0 ? hi - 1 : mid;
        tk_swap(w, p, hi - 1);
        uint64_t pv = w[hi - 1];
        size_t st = lo;
        for (size_t i = lo; i < hi - 1; i++) {
            if (tk_c(s, w[i], pv) < 0) tk_swap(w, i, st++);
            XAB_CHECK(s, 8);
        }
        tk_swap(w, st, hi - 1);
        if (k == st) return IMDB_OK;
        if (k < st) hi = st;
        else lo = st + 1;
    }
    return IMDB_OK;
}

/* ord's K least elements (1 <= K < n) found and sorted into ord[0, K) (the rest after them, in no order) */
static int xtopk_ord(xctx *x, uint64_t *ord, uint64_t n, uint64_t K, const ordctx *c, int site, imdb_err *e)
{
    atomic_fetch_add_explicit(&g_sorts_topk, 1, memory_order_relaxed);
    if (!K) return IMDB_OK; /* LIMIT 0: the window reads none */
    int64_t left = (int64_t)(x->next_check > x->ticks ? x->next_check - x->ticks : 1);
    xabs s = {x, c, e, left, site, IMDB_OK, 0};
    int rc = IMDB_OK;
    uint64_t pre = 1;
    /* already in order: the full sort's own pass (its first K the answer, nothing made or asked) */
    while (pre < n && cmp_order_at(c, ord[pre - 1], ord[pre], 0) < 0) {
        pre++;
        if (--s.left <= 0 && (rc = xab_tick(&s, 5))) goto out;
    }
    if (pre == n) goto out;
    size_t B = (size_t)K + (K > TOPK_BUF ? (size_t)K : TOPK_BUF), b = (size_t)K;
    if (B > n) B = (size_t)n;
    if ((rc = tk_select(&s, ord, 0, B, (size_t)K - 1))) goto out;
    for (size_t j = B; j < n; j++) {
        if (tk_c(&s, ord[j], ord[K - 1]) < 0) { /* (ord[K - 1]: the K-th least of those held since the last selection) */
            tk_swap(ord, b++, j);
            if (b == B) {
                if ((rc = tk_select(&s, ord, 0, b, (size_t)K - 1))) goto out;
                b = (size_t)K;
            }
        }
        if (s.left <= 0 && (rc = xab_tick(&s, 7))) goto out;
    }
    if (b > K) rc = tk_select(&s, ord, 0, b, (size_t)K - 1);
out:
    x->ticks = s.left > 0 ? x->next_check - (uint64_t)s.left : x->next_check;
    if (rc || pre == n) return rc;
    rc = xsort_ord_body(x, ord, K, c, site, e);
#ifdef IMDB_STORE_CHECKS
    for (uint64_t i = K; !rc && i < n; i++) /* (every element past the K after the K-th) */
        if (cmp_order_at(c, ord[K - 1], ord[i], 0) >= 0) {
            fprintf(stderr, "xtopk_ord: site %d left element %llu of %llu before the %llu kept\n", site,
                    (unsigned long long)i, (unsigned long long)n, (unsigned long long)K);
            abort();
        }
#endif
    return rc;
}

/* ORDER BY's sort where the window then reads ord: the top-k when it reads only OFFSET + LIMIT of n elements, a small
 * part of them, else the full sort */
static int xsort_ord_cut(xctx *x, uint64_t *ord, uint64_t n, const ordctx *c, int site, imdb_err *e)
{
    const sql_stmt *st = c->st;
    uint64_t K = 0;
    bool topk = g_sort_topk != 1 && !g_sort_reference && st->has_limit && !st->distinct &&
                !__builtin_add_overflow(st->limit, st->has_offset ? st->offset : 0, &K) &&
                (!st->limit || (K < n && (g_sort_topk >= 2 || K <= n / TOPK_FRAC)));
    if (!topk) return xsort_ord(x, ord, n, c, site, e);
    if (!st->limit) K = 0; /* (LIMIT 0: no row read, OFFSET's none passed) */
    if (!g_sort_timed) return xtopk_ord(x, ord, n, K, c, site, e);
    uint64_t t0 = imdb_mono_ns();
    int rc = xtopk_ord(x, ord, n, K, c, site, e);
    uint64_t dt = imdb_mono_ns() - t0;
    atomic_fetch_add_explicit(&g_sort_ns, dt, memory_order_relaxed);
    if (site > 0 && site < 16) atomic_fetch_add_explicit(&g_sort_ns_site[site], dt, memory_order_relaxed);
    return rc;
}

/* a built cell as a value (TEXT points into r's text: read only once every row is built) */
static void cell_x(const imdb_result *r, const imdb_cell *c, imdb_xval *v)
{
    memset(v, 0, sizeof *v);
    v->type = c->v.type;
    v->scale = c->v.scale;
    v->null = c->null;
    if (c->null) return;
    if (c->wide) v->i = c->i128;
    else if (c->v.type == IMDB_T_FLOAT64) v->f = imdb_f64_value(c->v.i);
    else if (imdb_type_bytes(c->v.type)) v->s = r->text.p + c->v.i, v->len = c->v.len;
    else if (c->v.type == IMDB_T_INTERVAL) v->i = c->v.i, v->mon = c->v.iv.mon, v->day = c->v.iv.day; /* F3f */
    else if (c->v.type == IMDB_T_ENUM) v->i = c->v.i, v->eid = (uint16_t)c->v.eid; /* F3g */
    else v->i = c->v.i;
}

/* a built row's identity for DISTINCT: SHA-256 of its cells (NULL, type, scale, the value as __int128 or its bytes) */
static void row_digest(const imdb_result *r, const imdb_cell *row, uint8_t out[IMDB_HASH_LEN])
{
    imdb_sha256_ctx h;
    imdb_sha256_init(&h);
    for (uint16_t i = 0; i < r->ncols; i++) {
        const imdb_cell *c = &row[i];
        uint8_t tag[3] = {c->null, c->v.type, c->v.scale};
        imdb_sha256_update(&h, tag, sizeof tag);
        if (c->null) continue;
        if (imdb_type_bytes(c->v.type)) {
            uint32_t n = c->v.len;
            imdb_sha256_update(&h, &n, sizeof n);
            imdb_sha256_update(&h, r->text.p + c->v.i, n);
        } else {
            __int128 v = c->wide ? c->i128 : (__int128)c->v.i; /* a FLOAT64's key: one per value (-0.0 is 0.0) */
            if (c->v.type == IMDB_T_INTERVAL) { /* F3f: the triple */
                int32_t md[2] = {c->v.iv.mon, c->v.iv.day};
                imdb_sha256_update(&h, md, sizeof md);
            }
            imdb_sha256_update(&h, &v, sizeof v);
        }
    }
    imdb_sha256_final(&h, out);
}

/* the rows a result keeps once ordered: OFFSET's skipped, DISTINCT's repeats taken back, LIMIT's end */
typedef struct window {
    uint64_t skip, left;     /* OFFSET still to skip; LIMIT still to keep (UINT64_MAX: none) */
    bool distinct;
    imdb_hmap seen;          /* DISTINCT: the kept rows' digests */
} window;

static int window_init(window *w, const sql_stmt *st, const imdb_result *r, imdb_err *e)
{
    memset(w, 0, sizeof *w);
    w->skip = st->has_offset ? st->offset : 0;
    w->left = st->has_limit ? st->limit : UINT64_MAX;
    w->distinct = st->distinct;
    return w->distinct ? imdb_hmap_init(&w->seen, IMDB_T_TEXT, e) : IMDB_OK;
}

static void window_free(window *w)
{
    if (w->seen.slots) imdb_hmap_free(&w->seen);
}

/* the row just put at r's end, whose text began at tl: kept, or taken back with its text */
static int window_take(window *w, imdb_result *r, size_t tl, imdb_err *e)
{
    if (w->distinct) {
        uint8_t d[IMDB_HASH_LEN];
        row_digest(r, &r->cells[(r->nrows - 1) * r->ncols], d);
        imdb_value key = {.type = IMDB_T_TEXT, .s = d, .len = sizeof d};
        if (imdb_hmap_get(&w->seen, &key)) goto back;
        if (imdb_hmap_put(&w->seen, &key, 0, e)) return e->code;
    }
    if (w->skip) {
        w->skip--;
        goto back;
    }
    w->left--;
    return IMDB_OK;
back:
    r->nrows--;
    r->text.len = tl;
    return IMDB_OK;
}

/* a row statement's ORDER BY key o on a row (a table's, or a join's combined): its tree, or the item at its position */
static int order_key(xctx *x, const sql_stmt *st, const sink *k, uint8_t o, const imdb_value *vals, imdb_xval *out,
                     imdb_err *e)
{
    if (!st->ord_pos[o]) return imdb_x_eval(st, x->xn, st->ord_ex[o], vals, NULL, &x->env, out, e);
    uint16_t p = (uint16_t)(st->ord_pos[o] - 1);
    if (st->star) imdb_x_from_value(&vals[p], out);
    else if (st->items[p].expr) return imdb_x_eval(st, x->xn, st->items[p].expr, vals, NULL, &x->env, out, e);
    else imdb_x_from_value(&vals[k->item_col[p]], out);
    return IMDB_OK;
}

/* the sort's keys, n rows x nk keys, under the result's cap as a join's working set is (join_charge) */
static imdb_xval *order_keys_alloc(const imdb_result *r, const sql_stmt *st, uint64_t n, imdb_err *e)
{
    uint64_t cap = r->byte_cap ? r->byte_cap : IMDB_MAX_RESULT_BYTES;
    if (n && (uint64_t)st->norder * sizeof(imdb_xval) > cap / n) {
        imdb_fail(e, IMDB_ERR_LIMIT, "ORDER BY over %llu rows: the sort's keys pass the result's cap of %llu bytes; narrow it",
                  (unsigned long long)n, (unsigned long long)cap);
        return NULL;
    }
    return imdb_alloc_array(n ? n * st->norder : 1, sizeof(imdb_xval), e);
}

/* P2 S18: a key's TEXT appended to the sink's own buffer, past the row, its offset returned for the key's i (the buffer
 * moves as it grows: key_resolve points the keys into it once the walk ends); an empty one points at a static string at
 * once, so no key is a NULL pointer and none points into an image. The buffer grows with the keys' bytes, from nothing,
 * so a small statement under a small ceiling costs what it did */
static uint64_t key_text(sink *k, const uint8_t **s, uint32_t len)
{
    uint64_t off = k->kbuf.len;
    if (!len) {
        *s = (const uint8_t *)"";
        return 0;
    }
    imdb_buf_put(&k->kbuf, *s, len);
    *s = NULL;
    return off;
}

/* P2 S18: the walk's TEXT keys pointed into the buffer, now that it no longer moves (materialize, before the sort) */
static int key_resolve(sink *k, imdb_err *e)
{
    if (imdb_buf_check(&k->kbuf, e)) return e->code;
    uint64_t nk = k->st->norder;
    for (uint64_t j = 0; j < k->nvids; j++) {
        imdb_value *v = &k->wkv[j].key;
        if (imdb_type_bytes(v->type) && !v->null && v->len) v->s = k->kbuf.p + v->i, v->i = 0;
        for (uint64_t o = 0; o < nk; o++) {
            imdb_xval *d = &k->wok[j * nk + o];
            if (imdb_type_bytes(d->type) && !d->null && d->len) d->s = k->kbuf.p + (uint64_t)d->i, d->i = 0;
        }
    }
    return IMDB_OK;
}

/* P2 S18 (the 2026-11-05 review's O3, materialize's step): a matching row's sort keys, taken as the path gives the row
 * (sink_row, SINK_VIDS under kwalk): its primary key (row_key's rule: a row set's is its vid) and ORDER BY's (order_key's),
 * every TEXT copied, since a releasing walk lets the row's image go behind it and a computed key goes with the row's
 * arena. materialize sorts these and reads again only the rows it outputs, so no segment is pinned for a key. They are
 * held under the result's cap as they grow (order_keys_alloc's rule, counting the rows so far): the same refusal, as
 * soon as it is due */
static int walk_keys(sink *k, uint64_t vid, const imdb_value *vals)
{
    xctx *x = k->x;
    const sql_stmt *st = k->st;
    imdb_err *e = k->e;
    uint64_t nk = st->norder;
    if (nk && k->nvids + 1 > k->kcap / (nk * sizeof(imdb_xval)))
        return imdb_fail(e, IMDB_ERR_LIMIT, "ORDER BY over %llu rows: the sort's keys pass the result's cap of %llu bytes; narrow it",
                         (unsigned long long)(k->nvids + 1), (unsigned long long)k->kcap);
    if (k->nvids == k->capw) {
        uint64_t nc = k->capw ? k->capw * 2 : 16; /* from 16 rows: a small statement under a small ceiling as before */
        keyed *nkv = imdb_realloc_array(k->wkv, k->capw, nc, sizeof *nkv, e);
        if (!nkv) return e->code;
        k->wkv = nkv;
        if (nk) {
            imdb_xval *nok = imdb_realloc_array(k->wok, k->capw * nk, nc * nk, sizeof *nok, e);
            if (!nok) return e->code;
            k->wok = nok;
        }
        k->capw = nc;
    }
    keyed *kv = &k->wkv[k->nvids];
    kv->vid = vid;
    kv->at = k->nvids;
    if (!k->t->s.npk || (x->nvis && rset_of(x, k->t))) { /* format 2: a keyless table's too */
        kv->key = (imdb_value){.type = IMDB_T_INT64, .i = (int64_t)vid};
    } else {
        kv->key = vals[k->t->s.key[0]];
        if (k->t->s.npk > 1) { /* F4: the key's encoding, held as TEXT bytes as a TEXT key is: its bytewise order is the key's */
            imdb_value kc[IMDB_MAX_KEY_COLS];
            for (int c = 0; c < k->t->s.npk; c++) kc[c] = vals[k->t->s.key[c]];
            size_t n = imdb_key_len(&k->t->s, kc);
            uint64_t off = k->kbuf.len;
            if (imdb_buf_reserve(&k->kbuf, n)) { /* else its sticky error, which key_resolve reports */
                imdb_key_write(&k->t->s, kc, k->kbuf.p + off);
                k->kbuf.len += n;
            }
            kv->key = (imdb_value){.type = IMDB_T_TEXT, .len = (uint32_t)n, .i = (int64_t)off}; /* key_resolve points it */
        } else if (imdb_type_bytes(kv->key.type) && !kv->key.null) {
            kv->key.i = (int64_t)key_text(k, &kv->key.s, kv->key.len);
        }
    }
    if (nk) {
        imdb_xmark m = imdb_xarena_mark(&x->arena);
        int rc = IMDB_OK;
        for (uint8_t o = 0; !rc && o < nk; o++) {
            imdb_xval *d = &k->wok[k->nvids * nk + o];
            if (!(rc = order_key(x, st, k, o, vals, d, e)) && imdb_type_bytes(d->type) && !d->null) d->i = key_text(k, &d->s, d->len);
        }
        imdb_xarena_reset(&x->arena, m);
        if (rc) return rc;
    }
    return imdb_buf_check(&k->kbuf, e); /* an append that failed fails the statement here, not at the sort */
}

static int put_agg(imdb_result *r, imdb_cell *c, agg_acc *a, uint8_t agg, const imdb_column *col, imdb_err *e)
{
    switch (agg) {
    case AGG_COUNT_STAR:
    case AGG_COUNT: res_put_int(r, c, (int64_t)a->count); break;
    case AGG_SUM:
        if (!a->has) {
            c->null = true;
            c->v.type = col->type;
            break;
        }
        if (col->type == IMDB_T_FLOAT64) {
            c->v.type = IMDB_T_FLOAT64;
            if (imdb_fsum_result(&a->fsum, &c->v.i, e)) return e->code;
            break;
        }
        if (col->type == IMDB_T_INTERVAL) { /* F3f: field by field, the total held to each field's range */
            imdb_xval t = {.type = IMDB_T_INTERVAL};
            if (iv_total(a->smon, a->sday, a->sum, a->wrap, &t, e)) return e->code;
            imdb_value iv = {.type = IMDB_T_INTERVAL};
            imdb_x_to_iv(&t, &iv);
            res_put(r, c, &iv);
            break;
        }
        if (a->wrap || a->sum >= imdb_pow10_128(IMDB_DEC_MAX_DIGITS) || a->sum <= -imdb_pow10_128(IMDB_DEC_MAX_DIGITS))
            return imdb_fail(e, IMDB_ERR_LIMIT, "a SUM of more than 38 digits"); /* F3e: the total's rule, xacc_total's */
        c->wide = true;
        c->i128 = a->sum;
        c->v.type = col->type;
        c->v.scale = col->scale;
        break;
    case AGG_MIN:
    case AGG_MAX:
        if (!a->has) {
            c->null = true;
            c->v.type = col->type;
            break;
        }
        res_put(r, c, agg == AGG_MIN ? &a->mn : &a->mx);
        break;
    }
    return IMDB_OK;
}

/* the tree reads a column outside any aggregate */
static bool ex_reads(const sql_stmt *st, uint16_t k)
{
    if (!k) return false;
    const sql_expr *x = &st->ex[k];
    if (x->op == EX_COL) return true;
    if (x->op == EX_AGG) return false;
    return ex_reads(st, x->l) || ex_reads(st, x->r) || ex_reads(st, x->x3); /* height-bounded */
}

/* a tree item bound into the statement's sink: its aggregates become slots (xa_row); an aggregate item when it
 * holds one, a plain one when it reads a column outside one (grouped: the GROUP BY column alone, xbind's rule); a
 * tree of constants is neither and stands beside either */
static int bind_item(xctx *x, sink *k, xscope *si, uint16_t root, bool item, bool *any_agg, bool *any_plain, imdb_err *e)
{
    k->trees = true;
    if (xnodes(x, si->st, e) || (item ? xbind_v(x, si, root, e) : xbind(x, si, root, e))) return e->code;
    if (item) x_type_default(x, root, imdb_xty_of(IMDB_T_TEXT, 0, 0)); /* P2 S8: SELECT NULL with FROM: a TEXT NULL, as without it */
    if (imdb_sql_has_agg(si->st, root)) *any_agg = true;
    else if (ex_reads(si->st, root)) *any_plain = true;
    return IMDB_OK;
}

/* under DISTINCT, an ORDER BY tree must be a select item: a bare column the list names (or any, under SELECT *) */
static bool distinct_key(const sql_stmt *st, uint16_t k)
{
    const sql_expr *n = &st->ex[k];
    if (n->op != EX_COL) return false;
    if (st->star) return true;
    for (uint16_t i = 0; i < st->nitems; i++) {
        const sql_item *it = &st->items[i];
        if (!it->expr && it->agg == AGG_NONE && !strcmp(it->col, n->col) &&
            (!it->qual[0] || !n->qual[0] || !strcmp(it->qual, n->qual)))
            return true;
    }
    return false;
}

/* ORDER BY's keys bound with the SELECT list's scope (a key may hold aggregates where an item may, and its columns
 * count as an item's do); a position within the list (nout items, or the columns under SELECT *) */
/* F3f: SELECT DISTINCT's items, and a window statement's (its copy's, marked by exec_window: its DISTINCT's items and
 * its windows' keys), refuse an INTERVAL at their binding, so the bind-only pass (a view's probe, the replay's
 * re-bind) and EXPLAIN refuse it as the run does: equality there is the span, and a group's triple would be whichever
 * came first (deferred.md D26). Each item's type as col_types reads it */
static int iv_items_ok(const xctx *x, const sql_stmt *st, const sink *k, const imdb_schema *s, imdb_err *e)
{
    bool ban = x->ivban_st == st;
    if (!st->distinct && !ban) return IMDB_OK;
    uint16_t n = st->star ? s->ncols : st->nitems;
    for (uint16_t i = 0; i < n && i < IMDB_MAX_COLS; i++) {
        bool win = ban && (x->ivban_win >> i & 1), dist = st->distinct || (ban && i < x->ivban_ndist);
        if (!win && !dist) continue;
        uint8_t ty = 0;
        if (st->star) ty = s->cols[i].type;
        else if (st->items[i].expr) ty = x->xn[st->items[i].expr].type;
        else if (st->items[i].agg != AGG_COUNT_STAR && st->items[i].agg != AGG_COUNT && k && k->item_col[i] >= 0)
            ty = s->cols[k->item_col[i]].type;
        if (ty == IMDB_T_INTERVAL) return iv_unsupported(e, win ? "a window's PARTITION BY or ORDER BY" : "SELECT DISTINCT");
        if (ty == IMDB_T_I2ARRAY && win) return arr_unsupported(e, "a window's PARTITION BY or ORDER BY"); /* D42 #6 (DISTINCT
                                                                    * takes one: equal arrays are equal bytes, one encoding) */
    }
    return IMDB_OK;
}

/* D42 #6 (catalog arrays, stage 1): ORDER BY's keys naming an item by its place (or alias: the parser's place): that item's
 * type as iv_items_ok reads it; a catalog array's refused by name (a key the order would compare). A tree key's own type
 * is bind_order's */
static int arr_order_ok(const xctx *x, const sql_stmt *st, const sink *k, const imdb_schema *s, imdb_err *e)
{
    for (uint8_t o = 0; o < st->norder; o++) {
        if (!st->ord_pos[o]) continue;
        uint16_t i = (uint16_t)(st->ord_pos[o] - 1);
        uint8_t ty = 0;
        if (st->star) ty = i < s->ncols ? s->cols[i].type : 0;
        else if (i < st->nitems && st->items[i].expr) ty = x->xn[st->items[i].expr].type;
        else if (i < st->nitems && st->items[i].agg == AGG_NONE && k && k->item_col[i] >= 0) ty = s->cols[k->item_col[i]].type;
        if (ty == IMDB_T_I2ARRAY) return arr_unsupported(e, "ORDER BY");
    }
    return IMDB_OK;
}

static int bind_order(xctx *x, const sql_stmt *st, sink *k, xscope *si, uint16_t nout, bool *any_agg, bool *any_plain,
                      imdb_err *e);

static int alloc_xa(xctx *x, sink *k, const xscope *si, imdb_err *e)
{
    k->nxa = si->nslot;
    if (k->nxa && !(k->xa = xalloc(x, k->nxa * sizeof *k->xa, e))) return e->code;
    return IMDB_OK;
}

static int bind_order(xctx *x, const sql_stmt *st, sink *k, xscope *si, uint16_t nout, bool *any_agg, bool *any_plain,
                      imdb_err *e)
{
    for (uint8_t o = 0; o < st->norder; o++) {
        if (st->ord_pos[o]) {
            if (st->ord_pos[o] > nout)
                return imdb_fail(e, IMDB_ERR_INVALID, "ORDER BY %u: the SELECT list has %u items", (unsigned)st->ord_pos[o],
                                 (unsigned)nout);
            continue;
        }
        if (st->distinct && !distinct_key(st, st->ord_ex[o]))
            return imdb_fail(e, IMDB_ERR_INVALID, "with DISTINCT, ORDER BY names select items: a position, or a column the list names");
        if (bind_item(x, k, si, st->ord_ex[o], false, any_agg, any_plain, e)) return e->code;
        if (x->xn[st->ord_ex[o]].type == IMDB_T_I2ARRAY) return arr_unsupported(e, "ORDER BY"); /* D42 #6 */
    }
    return IMDB_OK;
}

/* HAVING (1e): a condition with the SELECT list's scope (aggregates, and the GROUP BY column outside them), applied to
 * each group, or to the one aggregate row, before DISTINCT, ORDER BY and the window (materialize) */
static int bind_having(xctx *x, const sql_stmt *st, sink *k, xscope *si, bool *any_agg, bool *any_plain, imdb_err *e)
{
    if (!st->having) return IMDB_OK;
    if (bind_item(x, k, si, st->having, false, any_agg, any_plain, e)) return e->code;
    if (x->xn[st->having].type != IMDB_T_BOOL)
        return imdb_fail(e, IMDB_ERR_INVALID, "HAVING takes a condition: a comparison, IS NULL, AND, OR, NOT or a BOOL");
    return IMDB_OK;
}

/* P2 S2: grouped by trees or several keys (the general grouping): each key bound over the row (columns, no aggregate)
 * and reading a column; the SELECT list's scope (si) then reads each subtree equal to a key from its slot (xbind) */
static int bind_keys(xctx *x, const sql_stmt *st, sink *k, const xscope *sc, xscope *si, imdb_err *e)
{
    xscope sk = *sc;
    sk.aggs = false;
    sk.group_col = -1;
    sk.ngk = 0;
    if (xnodes(x, st, e)) return e->code;
    for (uint8_t j = 0; j < st->ngroup; j++) {
        uint16_t g = st->group_ex[j];
        if (xbind(x, &sk, g, e)) return e->code;
        if (x->xn[g].type == IMDB_T_INTERVAL) return iv_unsupported(e, "GROUP BY"); /* F3f */
        if (x->xn[g].type == IMDB_T_I2ARRAY) return arr_unsupported(e, "GROUP BY"); /* D42 #6 */
        if (!ex_reads(st, g))
            return imdb_fail(e, IMDB_ERR_INVALID,
                             "GROUP BY key %u reads no column (a constant makes one group; a number names no item here)", j + 1u);
        k->gk_ex[j] = g;
        k->gk_col[j] = (int16_t)(st->ex[g].op == EX_COL ? x->xn[g].col : -1);
    }
    k->gen = true;
    k->ngk = st->ngroup;
    k->gcol = -1;
    k->trees = true; /* every row is read: no path answers these groups without them */
    si->ngk = st->ngroup;
    si->gk = st->group_ex;
    return IMDB_OK;
}

/* a plain column item of the general grouping: the bare key it is (item_key), else refused */
static int item_key_of(sink *k, uint16_t i, int c, const char *name, imdb_err *e)
{
    for (uint8_t j = 0; j < k->ngk; j++)
        if (k->gk_col[j] == c) {
            k->item_key[i] = (int8_t)j;
            return IMDB_OK;
        }
    return imdb_fail(e, IMDB_ERR_INVALID, "column %s must be a GROUP BY key, or inside one or an aggregate", name);
}

static int plan_select(xctx *x, const sql_stmt *st, imdb_table *t, sink *k, imdb_err *e)
{
    memset(k, 0, sizeof *k);
    k->x = x;
    k->st = st;
    k->t = t;
    k->e = e;
    if (st->has_group) {
        k->gcol = -1;
        if (st->group_col[0] && (k->gcol = one_col(st, t, st->group_qual, st->group_col, e)) < 0) return k->gcol;
        if (k->gcol >= 0 && t->s.cols[k->gcol].type == IMDB_T_INTERVAL) return iv_unsupported(e, "GROUP BY"); /* F3f */
        if (k->gcol >= 0 && t->s.cols[k->gcol].type == IMDB_T_I2ARRAY) return arr_unsupported(e, "GROUP BY"); /* D42 #6 */
        if (st->star) return imdb_fail(e, IMDB_ERR_INVALID, "SELECT * cannot be grouped");
    }
    xscope sc = {.st = st, .s = &t->s, .t = t, .cols = true, .group_col = -1};
    if (bind_resid(x, &sc, k->resid, &k->nresid, e)) return e->code;
    xscope si = {.st = st, .s = &t->s, .t = t, .cols = true, .aggs = true, .group_col = st->has_group ? k->gcol : -1,
                 .agg_nodes = k->xa_node};
    if (st->has_group && !st->group_col[0] && bind_keys(x, st, k, &sc, &si, e)) return e->code; /* P2 S2 */
    bool any_agg = false, any_plain = st->star; /* every column of *, plain: an aggregate in HAVING or ORDER BY is mixing */
    for (uint16_t i = 0; i < st->nitems; i++) {
        const sql_item *it = &st->items[i];
        k->item_col[i] = -1;
        if (it->expr) { /* a tree: per row (materialize), or over its aggregates' slots */
            if (bind_item(x, k, &si, it->expr, true, &any_agg, &any_plain, e)) return e->code;
            continue;
        }
        if (it->agg == AGG_COUNT_STAR) {
            any_agg = true;
            continue;
        }
        int c = one_col(st, t, it->qual, it->col, e);
        if (c < 0) return c;
        k->item_col[i] = c;
        if (it->agg == AGG_NONE) {
            any_plain = true;
            if (k->gen) {
                if (item_key_of(k, i, c, it->col, e)) return e->code;
            } else if (st->has_group && strcmp(it->col, st->group_col) != 0) {
                    return imdb_fail(e, IMDB_ERR_INVALID, "column %s must be the GROUP BY column or inside an aggregate", it->col);
            }
        } else {
            any_agg = true;
            uint8_t ct = t->s.cols[c].type;
            if (ct == IMDB_T_I2ARRAY && it->agg != AGG_COUNT) /* D42 #6: MIN, MAX, SUM, AVG of a catalog array: none */
                return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "an aggregate of a %s: it reads its elements (a[i])", imdb_type_name(ct));
            if (it->agg == AGG_SUM && ct != IMDB_T_INT64 && ct != IMDB_T_DECIMAL && ct != IMDB_T_FLOAT64 && ct != IMDB_T_INTERVAL)
                return imdb_fail(e, IMDB_ERR_INVALID, "SUM needs an INT64, DECIMAL, FLOAT64 or INTERVAL column");
        }
    }
    if (bind_having(x, st, k, &si, &any_agg, &any_plain, e) ||
        bind_order(x, st, k, &si, st->star ? t->s.ncols : st->nitems, &any_agg, &any_plain, e) ||
        iv_items_ok(x, st, k, &t->s, e) || arr_order_ok(x, st, k, &t->s, e)) /* F3f; D42 #6 */
        return e->code;
    if (alloc_xa(x, k, &si, e)) return e->code;
    if (st->has_group) {
        k->mode = SINK_GROUP;
        uint8_t kt = k->gen || imdb_type_bytes(t->s.cols[k->gcol].type) ? IMDB_T_TEXT : IMDB_T_INT64;
        if (imdb_hmap_init(&k->gmap, kt, e)) return e->code;
    } else if (any_agg) {
        if (any_plain) return imdb_fail(e, IMDB_ERR_INVALID, "mixing aggregates and columns needs GROUP BY");
        k->mode = SINK_AGG;
    } else {
        k->mode = SINK_VIDS;
        if (st->having) return imdb_fail(e, IMDB_ERR_INVALID, "HAVING needs GROUP BY or an aggregate");
    }
    if (x->corr_rowonly && k->mode != SINK_VIDS) /* P2 S4b: computed on each row: over a group there is none */
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "a correlated subquery with GROUP BY or an aggregate stands in WHERE or "
                                                  "in an aggregate's argument: elsewhere, a later step");
    return IMDB_OK;
}

/* Turns a sink into a result set (sorted, deterministic). */
/* a computed value into a cell: a DECIMAL always wide (its scale may pass 18), FLOAT64 as its key */
static void res_put_x(imdb_result *r, imdb_cell *c, const imdb_xval *v)
{
    imdb_value iv = {.type = v->type, .scale = v->scale, .null = v->null};
    if (!v->null && (v->type == IMDB_T_DECIMAL || (v->type == IMDB_T_INT64 && (v->i < INT64_MIN || v->i > INT64_MAX)))) {
        c->wide = true;
        c->i128 = v->i;
        c->v.type = v->type;
        c->v.scale = v->scale;
        return;
    }
    if (v->type == IMDB_T_FLOAT64) iv.i = imdb_f64_key(v->f);
    else if (imdb_type_bytes(v->type)) iv.s = v->s, iv.len = v->len;
    else if (v->type == IMDB_T_INTERVAL) imdb_x_to_iv(v, &iv); /* F3f */
    else if (v->type == IMDB_T_ENUM) iv.i = (int64_t)v->i, iv.eid = v->eid; /* F3g */
    else iv.i = (int64_t)v->i;
    res_put(r, c, &iv);
}

/* s97 (D40 #20): an item written x::type is named as PostgreSQL's FigureColname names a TypeCast, so a client reads it by
 * the name PostgreSQL gives it (SELECT id::TEXT: id): through its casts to the column, the function or aggregate (its name
 * as written, the text's first word) or CASE it applies to, else the outermost cast's type by PostgreSQL's name (1::INT:
 * int4). A CAST(x AS type) item keeps its text's name (a view's logged column names are its items', and its re-bind
 * compares them), and so does every tree a :: is not the root of; col_name's alone (a RETURNING item keeps its text's) */
static bool dcast_name(const xctx *x, const sql_stmt *st, const sql_item *it, char *out, size_t n)
{
    const sql_expr *top = &st->ex[it->expr], *b = top;
    if (top->op != EX_CAST || !top->dcolon) return false;
    if (top->oidk) { /* s100 (1): PostgreSQL names 'pg_class'::regclass by its type (its operand is a literal) */
        snprintf(out, n, "%s", top->oidk == 1 ? "regclass" : "regtype");
        return true;
    }
    while (b->op == EX_CAST && b->l) b = &st->ex[b->l]; /* (the height bounds the walk) */
    if (b->op == EX_COL) {
        snprintf(out, n, "%s", b->col);
        return true;
    }
    if (b->op == EX_CASE) {
        snprintf(out, n, "case");
        return true;
    }
    if (b->op == EX_FN || b->op == EX_AGG || b->op == EX_WIN) { /* its name: the item text's first word past CAST's own (the
                                                                * casts' argument is the leftmost subtree: CAST(lower(s)
                                                                * AS TEXT)::INT64 is lower) */
        size_t i = 0, k = 0;
        for (;;) {
            k = 0;
            while (i < it->len && !((x->sql[it->off + i] >= 'a' && x->sql[it->off + i] <= 'z') ||
                                    (x->sql[it->off + i] >= 'A' && x->sql[it->off + i] <= 'Z') || x->sql[it->off + i] == '_'))
                i++;
            for (; i < it->len && k + 1 < n; i++) {
                char c = x->sql[it->off + i];
                if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_')) break;
                out[k++] = c >= 'A' && c <= 'Z' ? (char)(c + 32) : c;
            }
            out[k] = 0;
            if (!k || (strcmp(out, "cast") && strcmp(out, "pg_catalog"))) break; /* (each pass reads one word: the item's text
                                                                                * bounds the loop); s100: pg_catalog.f is f */
        }
        if (k) return true;
    }
    const char *tn = top->ctype == IMDB_T_INT64 ? (top->cprec == 16 ? "int2" : top->cprec == 32 ? "int4" : "int8")
                     : top->ctype == IMDB_T_TEXT ? (top->cvlen ? "varchar" : "text")
                     : top->ctype == IMDB_T_BOOL ? "bool"
                     : top->ctype == IMDB_T_DECIMAL ? "numeric"
                     : top->ctype == IMDB_T_FLOAT64 ? "float8"
                     : top->ctype == IMDB_T_TIMESTAMP ? "timestamp"
                     : top->ctype == IMDB_T_TIMESTAMPTZ ? "timestamptz"
                     : top->ctype == IMDB_T_DATE ? "date"
                     : top->ctype == IMDB_T_TIME ? "time"
                     : top->ctype == IMDB_T_UUID ? "uuid"
                     : top->ctype == IMDB_T_BYTEA ? "bytea"
                     : top->ctype == IMDB_T_INTERVAL ? "interval"
                     : top->ctype == IMDB_T_CHAR ? "bpchar" /* format 2 */
                     : top->ctype == IMDB_T_ENUM ? top->col
                                                 : NULL;
    if (!tn) return false;
    snprintf(out, n, "%s", tn);
    return true;
}

/* a result column's name: a column's, or a tree item's text (whitespace folded, cut at a character's end) */
static void item_name(const xctx *x, const sql_item *it, char *out, size_t n)
{
    if (it->alias[0]) { /* P2 S1 */
        snprintf(out, n, "%s", it->alias);
        return;
    }
    if (!it->expr) {
        snprintf(out, n, "%s", it->col);
        return;
    }
    size_t k = 0, bad;
    for (uint32_t i = 0; i < it->len && k + 1 < n; i++) {
        char c = x->sql[it->off + i];
        if ((unsigned char)c < 0x20) c = ' ';
        if (c != ' ' || (k && out[k - 1] != ' ')) out[k++] = c;
    }
    while (k && out[k - 1] == ' ') k--;
    while (k && !imdb_utf8_valid((const uint8_t *)out, k, &bad)) k--; /* a character the cut split */
    out[k] = 0;
}

/* the trees' aggregates' final values (acc: the statement's, or one group's) */
static int xa_values(sink *k, xacc *acc, imdb_xval *sv, imdb_err *e)
{
    for (uint16_t s = 0; s < k->nxa; s++) {
        uint16_t node = k->xa_node[s];
        uint16_t l = k->st->ex[node].l; /* the argument (none for COUNT(*)) */
        uint8_t ta = l ? k->x->xn[l].type : 0, sa = l ? k->x->xn[l].scale : 0;
        if (xacc_value(&acc[s], k->st->ex[node].agg, &k->x->xn[node], ta, sa, &sv[s], e)) return e->code;
    }
    return IMDB_OK;
}

/* a row statement's output row from a row's values (a table's, or a join's combined): only the rows the result keeps
 * are computed, so past LIMIT no item fails */
static int put_row(xctx *x, const sql_stmt *st, const sink *k, const imdb_value *vals, uint16_t nc, imdb_result *r,
                   imdb_err *e)
{
    imdb_xmark m = imdb_xarena_mark(&x->arena); /* P2 S1: each value is copied into the result */
    imdb_cell *row = res_row(r, e);
    if (!row) return e->code;
    for (uint16_t c = 0; c < nc; c++) {
        if (st->star || !st->items[c].expr) {
            res_put(r, &row[c], &vals[st->star ? c : k->item_col[c]]);
            continue;
        }
        imdb_xval v;
        if (imdb_x_eval(st, x->xn, st->items[c].expr, vals, NULL, &x->env, &v, e)) return e->code;
        res_put_x(r, &row[c], &v);
    }
    imdb_xarena_reset(&x->arena, m);
    return IMDB_OK;
}

static bool plain_order(const sql_stmt *st) { return !st->norder && !st->distinct && !st->has_offset && !st->having; }

/* rows built in the default order (rows[0..n)), now ordered, deduplicated and cut to OFFSET and LIMIT: the cells
 * rebuilt in that order (grouped statements, whose rows are few: IMDB_MAX_GROUPS) */
static int reorder_rows(xctx *x, const sql_stmt *st, imdb_xval *keys, imdb_result *r, imdb_err *e)
{
    uint64_t n = r->nrows, *ord = imdb_alloc_array(n ? n : 1, sizeof *ord, e), *keep = NULL;
    if (!ord) return e->code;
    for (uint64_t i = 0; i < n; i++) ord[i] = i;
    for (uint64_t i = 0; i < n && keys; i++) /* positional keys: the built cells, the text whole now */
        for (uint8_t o = 0; o < st->norder; o++)
            if (st->ord_pos[o]) cell_x(r, &r->cells[i * r->ncols + st->ord_pos[o] - 1], &keys[i * st->norder + o]);
    if (st->norder) {
        ordctx c = {st, keys, NULL};
        if (xsort_ord_cut(x, ord, n, &c, 3, e)) { /* topk: OFFSET + LIMIT of them read: the top-k, else the full sort */
            imdb_free(ord);
            return e->code;
        }
    }
    window w;
    int rc = window_init(&w, st, r, e);
    imdb_cell *cells = NULL;
    uint64_t nk = 0;
    if (!rc && !(keep = imdb_alloc_array(n ? n : 1, sizeof *keep, e))) rc = e->code;
    for (uint64_t j = 0; !rc && j < n && w.left; j++) {
        if (w.distinct) {
            uint8_t d[IMDB_HASH_LEN];
            row_digest(r, &r->cells[ord[j] * r->ncols], d);
            imdb_value key = {.type = IMDB_T_TEXT, .s = d, .len = sizeof d};
            if (imdb_hmap_get(&w.seen, &key)) continue;
            if ((rc = imdb_hmap_put(&w.seen, &key, 0, e))) break;
        }
        if (w.skip) {
            w.skip--;
            continue;
        }
        keep[nk++] = ord[j];
        w.left--;
    }
    if (!rc && !(cells = imdb_alloc_array(nk ? nk * r->ncols : 1, sizeof *cells, e))) rc = e->code;
    for (uint64_t j = 0; !rc && j < nk; j++) memcpy(&cells[j * r->ncols], &r->cells[keep[j] * r->ncols], r->ncols * sizeof *cells);
    if (!rc) {
        imdb_free(r->cells);
        r->cells = cells;
        r->nrows = r->caprows = nk;
    }
    window_free(&w);
    imdb_free(keep);
    imdb_free(ord);
    return rc;
}

/* P2 S2: groups by their keys in order, each ascending and NULL last (one key's order as the column path's) */
static int cmp_gkeys(const void *a, const void *b, void *arg)
{
    const sink *k = arg;
    const imdb_xval *p = &k->gkeys[*(const uint64_t *)a * k->ngk], *q = &k->gkeys[*(const uint64_t *)b * k->ngk];
    for (uint8_t j = 0; j < k->ngk; j++) {
        if (p[j].null || q[j].null) {
            if (p[j].null != q[j].null) return p[j].null ? 1 : -1;
            continue;
        }
        int c = imdb_x_cmp(&p[j], &q[j]);
        if (c) return c;
    }
    return 0;
}

/* s101 (D40 #4): a base table's column's declared facet (imdb_result cprec): s a row set's, a join's or none 0. Safe on the
 * wire: SET TYPE only widens (alter_widens), so every value a column holds, at any read point, is within its last facet */
static uint16_t col_facet(const xctx *x, const imdb_schema *s, int c)
{
    if (!s || c < 0 || c >= s->ncols || s->id >= x->db->nt || !x->db->t[s->id] || &x->db->t[s->id]->s != s) return 0;
    const imdb_column *k = &s->cols[c];
    return k->type == IMDB_T_INT64 || k->type == IMDB_T_DECIMAL ? k->precision
           : k->type == IMDB_T_TEXT || k->type == IMDB_T_CHAR ? k->vlen : 0; /* format 2: a CHAR's n */
}

/* P2 S4: a SELECT result's column types as the statement bound them, which a nested SELECT's pseudo table takes as its
 * schema (an empty result has no cells to say them): a column's own, a tree's bound type (an untyped NULL's TEXT, as
 * its cell is), COUNT's INT64, a SUM, MIN or MAX of a column its column's */
static void col_types(const xctx *x, const sql_stmt *st, const sink *k, const imdb_schema *s, imdb_result *r)
{
    uint16_t n = st->star ? s->ncols : st->nitems;
    for (uint16_t i = 0; i < n && i < IMDB_MAX_COLS; i++) {
        uint8_t ty = 0, sc = 0;
        uint16_t ei = 0; /* F3g */
        uint16_t pc = 0; /* s101 */
        if (st->star) {
            ty = s->cols[i].type;
            sc = s->cols[i].scale;
            ei = s->cols[i].type == IMDB_T_CHAR ? s->cols[i].vlen : s->cols[i].eid; /* format 2: a CHAR's n */
            pc = col_facet(x, s, i); /* s101 */
        } else if (st->items[i].expr) {
            ty = x->xn[st->items[i].expr].type ? x->xn[st->items[i].expr].type : IMDB_T_TEXT;
            sc = x->xn[st->items[i].expr].scale;
            ei = x->xn[st->items[i].expr].eid;
        } else if (st->items[i].agg == AGG_COUNT_STAR || st->items[i].agg == AGG_COUNT) {
            ty = IMDB_T_INT64;
        } else if (k && k->item_col[i] >= 0) {
            ty = s->cols[k->item_col[i]].type;
            sc = s->cols[k->item_col[i]].scale;
            ei = s->cols[k->item_col[i]].type != IMDB_T_CHAR ? s->cols[k->item_col[i]].eid
                 : st->items[i].agg == AGG_NONE ? s->cols[k->item_col[i]].vlen : 0; /* format 2: a CHAR's n, an aggregate's none */
            if (st->items[i].agg == AGG_NONE || ((st->items[i].agg == AGG_MIN || st->items[i].agg == AGG_MAX) && ty == IMDB_T_INT64))
                pc = col_facet(x, s, k->item_col[i]); /* s101: PostgreSQL's max(int2) an int2; its max(varchar) a text */
        }
        r->ctype[i] = ty;
        r->cscale[i] = sc;
        r->ceid[i] = ty == IMDB_T_ENUM || ty == IMDB_T_CHAR ? ei : 0; /* format 2: a CHAR's n where its sources agree, else 0 */
        r->cprec[i] = pc;
        /* N1b: a SUM, plain or a tree whose root is one (DISTINCT, FILTER), holds 38 digits in an i128; a tree over a SUM
         * is held to its type (an overflow is an error), a window's SUM is exec_window's */
        r->cwide[i] = !st->star && (st->items[i].expr ? st->ex[st->items[i].expr].op == EX_AGG && st->ex[st->items[i].expr].agg == AGG_SUM
                                                     : st->items[i].agg == AGG_SUM);
    }
}

/* s104 (pgjdbc's getColumns): an item that calls a function no stored text holds (format 1's binders know none: current_schema,
 * current_database, version, pg_get_expr, current_schemas) is named by its function, as PostgreSQL's FigureColname names a
 * FuncCall (an element of current_schemas by its function too: an indirection's argument), so a client finds it by
 * PostgreSQL's name (rs.getBytes("current_database") through a derived table's *). A call a view may hold keeps its text's
 * name: a view's logged column names are its items', and its re-bind compares them */
static bool pgonly_name(const sql_stmt *st, const sql_item *it, char *out, size_t n)
{
    const sql_expr *f = &st->ex[it->expr];
    if (f->op != EX_FN) return false;
    if (f->fn == FN_SUBSCRIPT) { /* D42 #6: a[i] named by its column, PostgreSQL's (FigureColname of an indirection) */
        const sql_expr *l = f->l ? &st->ex[f->l] : NULL, *a = l && l->op == EX_LIST && l->l ? &st->ex[l->l] : NULL;
        if (!a || a->op != EX_COL) return false;
        snprintf(out, n, "%s", a->col);
        return true;
    }
    const char *nm = f->fn == FN_CURRENT_SCHEMA     ? "current_schema"
                     : f->fn == FN_CURRENT_DATABASE ? "current_database"
                     : f->fn == FN_VERSION          ? "version"
                     : f->fn == FN_PG_GET_EXPR      ? "pg_get_expr"
                     : f->fn == FN_CURRENT_SCHEMAS  ? "current_schemas"
                     : f->fn == FN_PG_GET_INDEXDEF  ? "pg_get_indexdef" /* D42 #6 (arrays A5) */
                     : f->fn == FN_PG_TABLE_IS_VISIBLE ? "pg_table_is_visible" /* psql4 */
                     : f->fn == FN_PG_RELATION_IS_PUBLISHABLE ? "pg_relation_is_publishable"
                     : f->fn == FN_FORMAT_TYPE      ? "format_type"
                     : f->fn == FN_PG_GET_CONSTRAINTDEF ? "pg_get_constraintdef"
                                                    : NULL;
    if (f->fn == FN_REGCLASS_TEXT || f->fn == FN_REGTYPE_TEXT || f->fn == FN_COLLATE) {
        /* psql4: PostgreSQL's FigureColname through a cast or a COLLATE: its operand's column name, else the cast's type
         * (text) or none (?column?) */
        imdb_xlist il;
        imdb_xlist_start(&il, st, f->l);
        uint16_t a = imdb_xlist_next(&il);
        if (a && st->ex[a].op == EX_CAST && st->ex[a].oidk) a = st->ex[a].l; /* 'c1'::regclass's literal */
        nm = a && st->ex[a].op == EX_COL ? st->ex[a].col : f->fn == FN_COLLATE ? "?column?" : "text";
    }
    if (!nm) return false;
    snprintf(out, n, "%s", nm);
    return true;
}

/* the name of a result's column i: a star's the schema's; an item's alias, else its text (item_name); an aggregate item
 * that is no tree its function's and column's (COUNT(*) count, SUM(a) sum_a), AVG of a column avg_a. One function for
 * a run's result and for the bind-only pass's (P2 S11): a derived table's columns in that pass are the ones its run makes */
static void col_name(const xctx *x, const sql_stmt *st, const imdb_schema *s, uint16_t i, char *nm, size_t n)
{
    static const char *const an[] = {"", "count", "count", "sum", "min", "max", "avg"};
    if (st->star) {
        snprintf(nm, n, "%s", s->cols[i].name);
        return;
    }
    const sql_item *it = &st->items[i];
    const sql_expr *ax = it->expr ? &st->ex[it->expr] : NULL; /* AVG(a): avg_a, as SUM(a) is sum_a */
    if (it->alias[0]) snprintf(nm, n, "%s", it->alias); /* P2 S1 */
    else if (ax && ax->op == EX_AGG && ax->agg == AGG_AVG && !ax->dist && !ax->x3 && ax->l && st->ex[ax->l].op == EX_COL)
        snprintf(nm, n, "avg_%s", st->ex[ax->l].col);
    else if (it->expr && dcast_name(x, st, it, nm, n)) return; /* s97: a :: item, PostgreSQL's name */
    else if (it->expr && pgonly_name(st, it, nm, n)) return; /* s104: a call no stored text holds, PostgreSQL's name */
    else if (it->expr || it->agg == AGG_NONE) item_name(x, it, nm, n);
    else if (it->agg == AGG_COUNT_STAR) snprintf(nm, n, "count");
    else snprintf(nm, n, "%s_%s", an[it->agg], it->col);
}

/* s106: column c of t's origin, PostgreSQL's RowDescription table OID and attribute number: a base table's own (imdb_pg_oid, the
 * position + 1: pg_attribute's numbers), a row set's its result's (a derived table's and a WITH's carried from the statement
 * inside, as PostgreSQL's targetlist origins recurse into a subquery; a view's the view's own, expand_view's stamp); else 0 */
static void origin_of(const xctx *x, const imdb_table *t, int c, uint32_t *rel, uint16_t *att)
{
    *rel = 0, *att = 0;
    const imdb_result *rr = rset_res(x, t);
    if (rr) {
        if (c >= 0 && c < rr->ncols && c < (int)IMDB_MAX_COLS) *rel = rr->corel[c], *att = rr->catt[c];
        return;
    }
    if (c < 0 || c >= t->s.ncols || t->s.id >= x->db->nt || x->db->t[t->s.id] != t || !t->hist.nvers) return;
    *rel = imdb_pg_oid(IMDB_PGOID_TABLE, t->s.id, 0);
    *att = (uint16_t)(t->hist.vers[t->hist.nvers - 1].pos[c] + 1);
}

/* s101 (D40 #22): each output column's origin when it is one of t's columns as it stands (a star's, a plain item's): t's own or, s106,
 * a row set's carried (origin_of); an expression or an aggregate 0, as PostgreSQL's */
static void col_origins(const xctx *x, const sql_stmt *st, const sink *k, const imdb_table *t, imdb_result *r)
{
    uint16_t n = st->star ? t->s.ncols : st->nitems;
    for (uint16_t i = 0; i < n && i < IMDB_MAX_COLS; i++) {
        int c = st->star ? (int)i : !st->items[i].expr && st->items[i].agg == AGG_NONE && k ? k->item_col[i] : -1;
        origin_of(x, t, c, &r->corel[i], &r->catt[i]);
    }
}

/* P2 S4b: the bind-only pass's result: its columns' count, names (P2 S11: a derived table's schema in the pass) and
 * types, no row */
static void probe_types(const xctx *x, const sql_stmt *st, const sink *k, const imdb_schema *s, imdb_result *r)
{
    col_types(x, st, k, s, r);
    r->ncols = st->star ? s->ncols : st->nitems;
    for (uint16_t i = 0; i < r->ncols; i++) col_name(x, st, s, i, r->names[i], sizeof r->names[i]);
}

static int materialize(xctx *x, const sql_stmt *st, imdb_table *t, sink *k, imdb_result *r, imdb_err *e)
{
    if (k->mode == SINK_VIDS) {
        uint16_t nc = st->star ? t->s.ncols : st->nitems;
        res_cols(r, nc);
        for (uint16_t i = 0; i < nc; i++) col_name(x, st, &t->s, i, r->names[i], sizeof r->names[i]);
        col_types(x, st, k, &t->s, r); /* P2 S4 */
        /* P2 S18: the keys the walk took (walk_keys), sorted by the primary key: no row is read again for a key, so a
         * segment is pinned here only for a row the result takes */
        if (!k->kwalk) return imdb_fail(e, IMDB_ERR_STATE, "a row statement materialized without its walk's keys");
        if (key_resolve(k, e)) return e->code;
        keyed *kv = k->wkv;
        xsortc kk = {.site = 4, .c = cmp_keyed};
        if (xsort(x, kv, k->nvids, sizeof *kv, &kk, e)) return e->code;
        imdb_value vals[IMDB_MAX_COLS];
        int rc = IMDB_OK;
        if (plain_order(st)) { /* the primary key's order, the first LIMIT rows */
            uint64_t lim = st->has_limit && st->limit < k->nvids ? st->limit : k->nvids;
            for (uint64_t i = 0; i < lim && !rc; i++)
                if (!(rc = xtick(x, 1, e)) && !(rc = fetch_row(x, t, kv[i].vid, vals, e))) rc = put_row(x, st, k, vals, nc, r, e);
            return rc ? rc : res_finish(r, e);
        }
        /* ORDER BY's keys for every matching row, taken in the walk (a key that fails failed the statement there: the
         * matching set is every plan's), sorted with the primary key's order breaking ties; then OFFSET, DISTINCT and
         * LIMIT */
        uint64_t n = k->nvids, *ord = imdb_alloc_array(n ? n : 1, sizeof *ord, e);
        window w;
        memset(&w, 0, sizeof w);
        if (!ord) rc = e->code;
        for (uint64_t i = 0; !rc && i < n; i++) ord[i] = i;
        if (!rc && st->norder) {
            ordctx c = {st, k->wok, kv};
            rc = xsort_ord_cut(x, ord, n, &c, 5, e); /* 2b-2b: its own checks; topk: the top-k where it reads few */
        }
        if (!rc) rc = window_init(&w, st, r, e);
        for (uint64_t j = 0; !rc && j < n && w.left; j++) {
            if (!w.distinct && w.skip) { /* OFFSET without DISTINCT: skipped unread */
                w.skip--;
                continue;
            }
            size_t tl = r->text.len;
            if (!(rc = xtick(x, 1, e)) && !(rc = fetch_row(x, t, kv[ord[j]].vid, vals, e)) && !(rc = put_row(x, st, k, vals, nc, r, e)))
                rc = window_take(&w, r, tl, e);
        }
        window_free(&w);
        imdb_free(ord);
        return rc ? rc : res_finish(r, e);
    }
    res_cols(r, st->nitems);
    for (uint16_t i = 0; i < st->nitems; i++) col_name(x, st, &t->s, i, r->names[i], sizeof r->names[i]);
    col_types(x, st, k, &t->s, r); /* P2 S4 */
    imdb_xval sv[IMDB_MAX_COLS + IMDB_MAX_GROUP_KEYS], v; /* the aggregates' slots, then the keys' (P2 S2) */
    if (k->mode == SINK_AGG) {
        if (xa_values(k, k->xa, sv, e)) return e->code;
        if (st->having) { /* 1e: the one row, kept when its condition is TRUE */
            if (imdb_x_eval(st, x->xn, st->having, NULL, sv, &x->env, &v, e)) return e->code;
            if (!imdb_x_true(&v)) return res_finish(r, e);
        }
        imdb_cell *row = res_row(r, e);
        if (!row) return e->code;
        for (uint16_t i = 0; i < st->nitems; i++) {
            if (st->items[i].expr) { /* over the slots: no column outside an aggregate (plan_select) */
                if (imdb_x_eval(st, x->xn, st->items[i].expr, NULL, sv, &x->env, &v, e)) return e->code;
                res_put_x(r, &row[i], &v);
                continue;
            }
            int c = k->item_col[i];
            if (put_agg(r, &row[i], &k->acc[i], st->items[i].agg, c >= 0 ? &t->s.cols[c] : &t->s.cols[0], e)) return e->code;
        }
        if ((st->has_limit && st->limit == 0) || (st->has_offset && st->offset > 0)) { /* the one row, cut (1d) */
            r->nrows = 0;
            r->text.len = 0;
        }
        return res_finish(r, e);
    }
    uint64_t *order = imdb_alloc_array(k->ngroups ? k->ngroups : 1, sizeof *order, e);
    if (!order) return e->code;
    for (uint64_t g = 0; g < k->ngroups; g++) order[g] = g;
    xsortc kg = k->gen ? (xsortc){.site = 6, .cr = cmp_gkeys, .arg = k} : (xsortc){.site = 6, .cr = cmp_group_idx, .arg = k->groups};
    if (xsort(x, order, k->ngroups, sizeof *order, &kg, e)) {
        imdb_free(order);
        return e->code;
    }
    bool plain = plain_order(st); /* else every group's row is built, then ordered and cut (reorder_rows) */
    uint64_t lim = plain && st->has_limit && st->limit < k->ngroups ? st->limit : k->ngroups;
    imdb_xval *keys = NULL;
    if (st->norder && !(keys = order_keys_alloc(r, st, lim, e))) {
        imdb_free(order);
        return e->code;
    }
    imdb_value grow[IMDB_MAX_COLS]; /* a group's row: its key; a tree reads no other column outside an aggregate */
    memset(grow, 0, sizeof grow);
    int xrc = IMDB_OK;
    uint64_t nr = 0; /* the rows built: a group HAVING drops has none, so a key's index is its row's */
    for (uint64_t gi = 0; gi < lim && !xrc; gi++) {
        uint64_t g = order[gi];
        if ((xrc = xa_values(k, k->nxa ? &k->gxa[g * k->nxa] : NULL, sv, e))) break;
        if (k->gen) /* P2 S2: the keys in their slots */
            for (uint8_t j = 0; j < k->ngk; j++) sv[IMDB_X_GSLOT0 + j] = k->gkeys[g * k->ngk + j];
        else
            grow[k->gcol] = k->groups[g].key;
        if (st->having) { /* 1e: before the row, so an item's error on a dropped group is never raised */
            if ((xrc = imdb_x_eval(st, x->xn, st->having, grow, sv, &x->env, &v, e))) break;
            if (!imdb_x_true(&v)) continue;
        }
        imdb_cell *row = res_row(r, e);
        if (!row) {
            xrc = e->code;
            break;
        }
        uint64_t ri = nr++;
        for (uint16_t i = 0; i < st->nitems && !xrc; i++) {
            if (!st->items[i].expr) continue;
            if (!(xrc = imdb_x_eval(st, x->xn, st->items[i].expr, grow, sv, &x->env, &v, e))) res_put_x(r, &row[i], &v);
        }
        for (uint8_t o = 0; o < st->norder && !xrc; o++) /* a key's tree over the group (positional keys: the cells) */
            if (!st->ord_pos[o]) xrc = imdb_x_eval(st, x->xn, st->ord_ex[o], grow, sv, &x->env, &keys[ri * st->norder + o], e);
        for (uint16_t i = 0; i < st->nitems && !xrc; i++) {
            if (st->items[i].expr) continue;
            int c = k->item_col[i];
            if (st->items[i].agg == AGG_NONE && k->gen) res_put_x(r, &row[i], &k->gkeys[g * k->ngk + k->item_key[i]]);
            else if (st->items[i].agg == AGG_NONE) res_put(r, &row[i], &k->groups[g].key);
            else xrc = put_agg(r, &row[i], &k->gacc[g * st->nitems + i], st->items[i].agg, c >= 0 ? &t->s.cols[c] : &t->s.cols[0], e);
        }
    }
    if (!xrc && !plain) xrc = reorder_rows(x, st, keys, r, e);
    imdb_free(keys);
    imdb_free(order);
    return xrc ? xrc : res_finish(r, e);
}

static bool cells_equal(const imdb_cell *a, const imdb_cell *b)
{
    if (a->null != b->null || a->wide != b->wide) return false;
    if (a->null) return true;
    if (a->wide) return a->i128 == b->i128;
    if (a->v.type != b->v.type) return false;
    if (a->v.type == IMDB_T_INTERVAL) /* F3f: one value is one triple: two plans' answers alike, not merely equal */
        return a->v.null == b->v.null && (a->v.null || (a->v.i == b->v.i && a->v.iv.mon == b->v.iv.mon && a->v.iv.day == b->v.iv.day));
    return imdb_value_cmp(&a->v, &b->v) == 0;
}

static bool results_equal(const imdb_result *a, const imdb_result *b)
{
    if (a->ncols != b->ncols || a->nrows != b->nrows) return false;
    for (uint64_t i = 0; i < a->nrows * a->ncols; i++)
        if (!cells_equal(&a->cells[i], &b->cells[i])) return false;
    return true;
}

/* E3: a refusal that dooms the session's transaction; N2a: a describe's is the same refusal, the transaction unchanged
 * (PostgreSQL's Describe aborts no transaction it does not run in: the EXECUTE that runs it meets the refusal and dooms) */
static void x_doom(const xctx *x, imdb_txn *tx, const char *why)
{
    if (!x->dpar) imdb_txn_doom(tx, why);
}

/* N2a: the snapshot a SERIALIZABLE transaction's catalog rules hold a read to: its own, or for a describe before the
 * transaction's first statement (no snapshot yet: snap 0) the one that statement's run would take, the newest commit
 * (imdb_txn_enter's), so a Parse right after BEGIN is not refused for every table that exists (found 11-25 by pqser) */
static uint64_t ser_snap(const xctx *x, const imdb_txn *tx) { return x->dpar && !tx->started ? x->db->seq : tx->snap; }

/* The session's snapshot and its own pending versions (db.h, session
 * transactions); AS OF asks for a committed state, so it sees no pending ones. */
static void read_view(const xctx *x, uint64_t *snap, uint64_t *pend)
{
    imdb_txn_view(x->db, x->ss->txn.open ? &x->ss->txn : NULL, snap, pend);
    const imdb_txn *tx = &x->ss->txn; /* N2a: a describe's in READ COMMITTED is its EXECUTE's, the newest commit (imdb_txn_enter's
                                       * rule for a statement), the transaction unwritten */
    if (x->dpar && tx->open && tx->started && tx->iso == IMDB_ISO_READ_COMMITTED) *snap = x->db->seq;
}

/* imdb_check_history for a statement's view. A transaction's own snapshot below the table's horizon
 * means the transaction has outlived the history that table keeps (its retention: db.c's expiry):
 * the transaction is doomed, and a retry with a fresh snapshot succeeds. AS OF asks for that history
 * itself: HISTORY. */
static int check_view(xctx *x, const imdb_table *t, uint64_t snap, bool asof, imdb_err *e)
{
    if (x->probe && !x->dpar) return IMDB_OK; /* P2 S7: a bind-only pass reads no row: the history and readiness rules are
                                   * its run's (a replica's apply re-binds a view while it waits for an ERASE record); N2a: a
                                   * describe's are a run's, its verdict the run's and the transaction left as it was */
    imdb_txn *tx = &x->ss->txn;
    /* E3 (docs/e3-design.md): every read of a table passes here, the fast paths, joins, nested SELECTs and the reads
     * a write makes too; a SERIALIZABLE transaction notes the table (never shrunk; an AS OF read changes nothing).
     * E3b: a catalog table alone, the one db->t holds at its id: a row set's pseudo table (a derived table, a WITH, a
     * view's expansion: rset_table, its id 0) is none, and noting it marked table 0 as read, refusing a writer whenever
     * the first table was written; the tables its rows came from were noted as they were read */
    if (!asof && tx->open && tx->iso == IMDB_ISO_SERIALIZABLE && t->s.id < x->db->nt && x->db->t[t->s.id] == t) {
        if (!x->dpar) { /* N2a: a describe reads nothing */
            tx->rd[t->s.id / 32] |= 1u << (t->s.id % 32);
            tx->rd_any = true;
        }
        if (t->hist.nvers > 1 && t->hist.vers[t->hist.nvers - 1].since > ser_snap(x, tx)) {
            /* altered after its snapshot: a read takes the table's last shape (an ADD's value in older rows, a rename, a
             * column gone), never one its snapshot held */
            x_doom(x, tx, "a table this SERIALIZABLE transaction reads was altered after its snapshot");
            return imdb_fail(e, IMDB_ERR_CONFLICT, "table %s was altered after this SERIALIZABLE transaction's snapshot; "
                             "retry the transaction", t->s.name);
        }
        if (t->created_at > ser_snap(x, tx)) { /* made after its snapshot (read_table's live one): its catalog has no such table */
            x_doom(x, tx, "a table this SERIALIZABLE transaction reads was created after its snapshot");
            return imdb_fail(e, IMDB_ERR_CONFLICT, "table %s was created after this SERIALIZABLE transaction's snapshot; "
                             "retry the transaction", t->s.name);
        }
        if (t->last_erase > ser_snap(x, tx)) { /* erased from after its snapshot: what it would read never was a state */
            x_doom(x, tx, "a table this SERIALIZABLE transaction reads was erased from after its snapshot");
            return imdb_fail(e, IMDB_ERR_CONFLICT, "table %s was erased from after this SERIALIZABLE transaction's "
                             "snapshot; retry the transaction", t->s.name);
        }
    }
    int rc = imdb_check_history(x->db, t, snap, e);
    if (rc != IMDB_ERR_HISTORY || asof || !tx->open) return rc;
    imdb_err_clear(e); /* the first error wins: this one replaces it */
    imdb_fail(e, IMDB_ERR_CONFLICT,
              "the history of %s that this transaction's snapshot (commit %llu) reads is no longer kept (expired by "
              "its retention, or purged); roll back and retry the transaction",
              t->s.name, (unsigned long long)snap);
    x_doom(x, tx, e->msg);
    return IMDB_ERR_CONFLICT;
}

/* a statement's read point: the session's view, or AS OF's commit or time (no table checked yet) */
static int snapshot_of(xctx *x, const sql_stmt *st, uint64_t *snap, uint64_t *pend, imdb_err *e)
{
    imdb_db *db = x->db;
    read_view(x, snap, pend);
    if (st->has_asof) {
        *pend = 0;
        if (st->asof.kind == LIT_INT) {
            int64_t v;
            if (imdb_parse_int64(x->sql + st->asof.off, st->asof.len, &v, e)) return e->code;
            *snap = (uint64_t)v;
        } else {
            int64_t ts;
            if (imdb_parse_timestamp(x->sql + st->asof.off, st->asof.len, &ts, e)) return e->code;
            if (imdb_seq_at_time(db, (uint64_t)ts, snap, e)) return e->code;
        }
    }
    x->env.enum_snap = *snap; /* F3g: the labels a CAST from TEXT reads */
    return IMDB_OK;
}

static int resolve_snapshot(xctx *x, const sql_stmt *st, imdb_table *t, uint64_t *snap, uint64_t *pend, imdb_err *e)
{
    if (snapshot_of(x, st, snap, pend, e)) return e->code;
    return check_view(x, t, *snap, st->has_asof, e);
}

/* P2 S7: CREATE VIEW's probe and replay's re-bind note each table and view a statement resolves, once (deps_note):
 * a view's dependencies, what its query names directly (a view it expands notes its own in its own run: none here) */
typedef struct xdeps {
    imdb_viewdep d[IMDB_MAX_VIEW_DEPS];
    uint16_t n;
    bool over;
} xdeps;

/* F3g: a DDL statement's ENUM type, live now, by its name (a CREATE TABLE's or an ADD COLUMN's column) */
static int enum_live(imdb_db *db, const char *name, uint16_t *eid, imdb_err *e)
{
    imdb_enum *t = imdb_enum_by_name(db, name);
    if (!t) return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_OBJECT, "no type %s", name);
    *eid = (uint16_t)t->def->id;
    return IMDB_OK;
}

/* F3g: a string literal's bytes as written, '' its quote, into the statement's memory (*n of them) */
static int lit_text(xctx *x, const sql_lit *l, char **out, size_t *n, imdb_err *e)
{
    const char *t = x->sql + l->off;
    char *b = xalloc(x, l->len ? l->len : 1, e);
    if (!b) return e->code;
    size_t k = 0;
    for (size_t i = 0; i < l->len; i++) {
        b[k++] = t[i];
        if (t[i] == '\'') i++;
    }
    *out = b;
    *n = k;
    return IMDB_OK;
}

static void deps_note(xctx *x, uint8_t kind, uint32_t id)
{
    xdeps *p = x->deps;
    if (!p) return;
    for (uint16_t i = 0; i < p->n; i++)
        if (p->d[i].kind == kind && p->d[i].id == id) return;
    if (p->n >= IMDB_MAX_VIEW_DEPS) {
        p->over = true;
        return;
    }
    p->d[p->n].kind = kind;
    p->d[p->n].id = id;
    p->n++;
}

/* F3g: the ENUM type a statement names (a CAST's target, a declared parameter's), at its read point (a dropped one's tombstone
 * below its drop, as a view's; else the live one: a type made since, whose labels at the read point are none), noted
 * as a view's dependency: a view's TYPE dependencies are its CASTs' targets alone (a label literal and an ENUM column
 * take a type from a column, which its table's dependency keeps, or from a CAST; docs/f3g-design.md section 4) */
static int enum_named(xctx *x, const sql_stmt *st, const char *name, uint16_t *eid, imdb_err *e)
{
    if (!x->db) /* a CHECK's or a generated column's subset (chk_compile): no catalog, and no ENUM there (deferred.md D27) */
        return imdb_fail(e, IMDB_ERR_INVALID, "a CHECK or a generated column reads no ENUM value yet: a later step (deferred.md D27)");
    uint64_t snap, pend;
    if (snapshot_of(x, st, &snap, &pend, e)) return e->code;
    imdb_enum *t = imdb_enum_at(x->db, name, snap);
    if (!t) t = imdb_enum_by_name(x->db, name);
    if (!t) return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_OBJECT, "no type %s", name);
    deps_note(x, IMDB_VIEWDEP_TYPE, t->def->id);
    *eid = (uint16_t)t->def->id;
    return IMDB_OK;
}

/* s100 (1): PostgreSQL's blanks around a name (scanner_isspace) */
static bool oid_blank(char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f'; }

/* s100 (1): a ::regclass text as PostgreSQL's stringToQualifiedNameList reads it: names split at dots, each "quoted" (its
 * bytes as written, "" a quote) or plain (ASCII folded to lower case, ending at a blank, a dot or a quote), blanks around
 * each skipped; one or two names of 1 to 63 bytes (PostgreSQL cuts a longer one: imagedb refuses it, as a long
 * identifier); a text of digits alone, PostgreSQL's OID input, refused by name */
static int oid_name_parts(const char *s, size_t n, char part[2][IMDB_MAX_IDENT + 1], int *np, imdb_err *e)
{
    bool digits = n > 0;
    for (size_t j = 0; j < n; j++) digits &= s[j] >= '0' && s[j] <= '9';
    if (digits) return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "::regclass of a number: imagedb takes a relation's name");
    if (memchr(s, 0, n)) return imdb_fail(e, IMDB_ERR_INVALID, "invalid name syntax");
    size_t i = 0;
    int k = 0;
    for (;;) {
        while (i < n && oid_blank(s[i])) i++;
        if (k == 2) return imdb_fail(e, IMDB_ERR_SYNTAX, "improper relation name (too many dotted names)");
        size_t m = 0;
        if (i < n && s[i] == '"') {
            for (i++;; i++) {
                if (i >= n) return imdb_fail(e, IMDB_ERR_INVALID, "invalid name syntax");
                if (s[i] == '"' && !(i + 1 < n && s[i + 1] == '"')) break;
                if (m >= IMDB_MAX_IDENT) return imdb_fail(e, IMDB_ERR_LIMIT, "a relation's name of more than %u bytes", IMDB_MAX_IDENT);
                part[k][m++] = s[i];
                if (s[i] == '"') i++; /* "" */
            }
            i++;
        } else {
            for (; i < n && s[i] != '.' && s[i] != '"' && !oid_blank(s[i]); i++) {
                if (m >= IMDB_MAX_IDENT) return imdb_fail(e, IMDB_ERR_LIMIT, "a relation's name of more than %u bytes", IMDB_MAX_IDENT);
                part[k][m++] = s[i] >= 'A' && s[i] <= 'Z' ? (char)(s[i] + 32) : s[i];
            }
        }
        if (!m) return imdb_fail(e, IMDB_ERR_INVALID, "invalid name syntax");
        part[k++][m] = 0;
        while (i < n && oid_blank(s[i])) i++;
        if (i == n) break;
        if (s[i] != '.') return imdb_fail(e, IMDB_ERR_INVALID, "invalid name syntax");
        i++;
    }
    *np = k;
    return IMDB_OK;
}

/* s100 (1): a relation's OID by its name: unqualified, pg_catalog's first (PostgreSQL's search path puts it first, so a
 * table of public named pg_class is public.pg_class alone), then public's; pg_catalog's by PostgreSQL 14's bootstrap
 * OIDs; public's by pg_class's own rows at the read point. A catalog view imagedb builds outside that list (pg_indexes,
 * information_schema's) is refused by name: PostgreSQL's OIDs for them are initdb's, not fixed, and imagedb's pg_class
 * lists no catalog relation, so an invented one would match nothing a client reads back */
static int regclass_of(xctx *x, const char *s, size_t n, uint64_t snap, uint32_t *oid, imdb_err *e)
{
    char part[2][IMDB_MAX_IDENT + 1], qn[2 * IMDB_MAX_IDENT + 2], cv[2 * IMDB_MAX_IDENT + 20];
    int np = 0;
    if (oid_name_parts(s, n, part, &np, e)) return e->code;
    const char *sch = np == 2 ? part[0] : NULL, *rel = part[np - 1];
    snprintf(qn, sizeof qn, "%s%s%s", sch ? sch : "", sch ? "." : "", rel);
    if (sch && strcmp(sch, "pg_catalog") && strcmp(sch, "public") && strcmp(sch, "information_schema"))
        return imdb_fail(e, IMDB_ERR_NOTFOUND, "schema \"%s\" does not exist", sch);
    if (!sch || !strcmp(sch, "pg_catalog")) {
        if ((*oid = imdb_pg_catalog_rel(rel))) return IMDB_OK;
        snprintf(cv, sizeof cv, "pg_catalog.%s", rel);
        if (imdb_info_find(cv))
            return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "::regclass of the catalog view %s: imagedb gives PostgreSQL's fixed OIDs "
                             "alone (pg_class, pg_type, pg_attribute, ...)", cv);
        if (sch) return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_TABLE, "relation \"%s\" does not exist", qn);
    }
    if (sch && !strcmp(sch, "information_schema")) {
        if (imdb_info_find(qn))
            return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "::regclass of the catalog view %s: imagedb gives PostgreSQL's fixed OIDs "
                             "alone (pg_class, pg_type, pg_attribute, ...)", qn);
        return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_TABLE, "relation \"%s\" does not exist", qn);
    }
    if (imdb_pg_relation_oid(x->db, snap, rel, oid, e)) return e->code;
    if (*oid) return IMDB_OK;
    return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_TABLE, "relation \"%s\" does not exist", qn);
}

/* s100 (1): a type's OID by its name as PostgreSQL's parseTypeString reads the forms clients send: quoted, pg_type's
 * typname exactly; plain, folded to lower case, blanks one, a typmod's (n[, m]) dropped (PostgreSQL ignores it there),
 * pg_catalog. before a built-in name, public. before an ENUM's; each built-in name through imdb_pg_type_named and
 * imdb_pg_type_oid (the one table), an ENUM by its name at the read point; an array refused by name (none in imagedb) */
static int regtype_of(xctx *x, const char *s, size_t n, uint64_t snap, uint32_t *oid, imdb_err *e)
{
    char nm[2 * IMDB_MAX_IDENT + 2];
    size_t m = 0, i = 0, end = n;
    while (i < end && oid_blank(s[i])) i++;
    while (end > i && oid_blank(s[end - 1])) end--;
    bool quoted = end - i >= 2 && s[i] == '"' && s[end - 1] == '"';
    if (memchr(s, 0, n)) return imdb_fail(e, IMDB_ERR_INVALID, "invalid type name");
    if (memchr(s + i, '[', end - i)) return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "::regtype of an array type: imagedb has no arrays");
    if (quoted) {
        for (size_t j = i + 1; j + 1 < end; j++) {
            if (m >= IMDB_MAX_IDENT) return imdb_fail(e, IMDB_ERR_LIMIT, "a type's name of more than %u bytes", IMDB_MAX_IDENT);
            nm[m++] = s[j];
            if (s[j] == '"') {
                if (j + 2 >= end || s[j + 1] != '"') return imdb_fail(e, IMDB_ERR_INVALID, "invalid type name");
                j++;
            }
        }
    } else {
        for (size_t j = i; j < end; j++) {
            char c = s[j];
            if (oid_blank(c)) {
                if (m && nm[m - 1] == ' ') continue;
                c = ' ';
            }
            if (m + 1 >= sizeof nm) return imdb_fail(e, IMDB_ERR_LIMIT, "a type's name of more than %u bytes", IMDB_MAX_IDENT);
            nm[m++] = c >= 'A' && c <= 'Z' ? (char)(c + 32) : c;
        }
        if (m && nm[m - 1] == ')') { /* a typmod: (n) or (n, m), digits, commas and blanks */
            size_t o = m - 1;
            while (o > 0 && ((nm[o - 1] >= '0' && nm[o - 1] <= '9') || nm[o - 1] == ',' || nm[o - 1] == ' ')) o--;
            if (o > 0 && nm[o - 1] == '(') {
                m = o - 1;
                while (m && nm[m - 1] == ' ') m--;
            }
        }
    }
    nm[m] = 0;
    if (!m) return imdb_fail(e, IMDB_ERR_INVALID, "invalid type name");
    const char *name = nm;
    bool cat = !quoted && !strncmp(nm, "pg_catalog.", 11), pub = !quoted && !strncmp(nm, "public.", 7);
    if (cat) name += 11;
    if (pub) name += 7;
    imdb_column c;
    if (!pub && imdb_pg_type_named(name, !quoted, &c)) {
        *oid = imdb_pg_type_oid(&c);
        return IMDB_OK;
    }
    imdb_enum *t = cat ? NULL : imdb_enum_at(x->db, name, snap);
    if (t) {
        memset(&c, 0, sizeof c);
        c.type = IMDB_T_ENUM;
        c.eid = (uint16_t)t->def->id;
        *oid = imdb_pg_type_oid(&c);
        return IMDB_OK;
    }
    return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_OBJECT, "type \"%s\" does not exist", nm);
}

/* s100 (1): 'name'::regclass and 'name'::regtype: the name's OID, an INT64 constant of the bind (the node's k, which the
 * evaluator returns as a literal's), resolved at the statement's read point, the one its catalog views are built at, so
 * a statement reading pg_class and casting to regclass agrees with itself, in a transaction too (PostgreSQL's input
 * function reads the newest catalog; imagedb's catalog rule is the read point, SERIALIZABLE's past DDL refused as
 * read_catalog refuses it). The operand a string literal or NULL (a typed NULL): PostgreSQL takes any text, but a name per
 * row is a lookup per row, and the clients write literals. A bind-only pass (a describe) types it and resolves nothing,
 * its constant a typed NULL that no run reads */
static int oid_bind(xctx *x, xscope *sc, uint16_t k, imdb_err *e)
{
    const sql_stmt *st = sc->st;
    const sql_expr *n = &st->ex[k];
    imdb_xnode *b = &x->xn[k];
    const char *what = n->oidk == 1 ? "regclass" : "regtype";
    b->type = IMDB_T_INT64;
    b->scale = 0;
    b->eid = 0;
    b->k = (imdb_xval){.type = IMDB_T_INT64, .null = true};
    if (xbind_v(x, sc, n->l, e)) return e->code;
    const sql_expr *a = &st->ex[n->l];
    if (a->op == EX_LIT && a->lit.kind == LIT_NULL) return IMDB_OK;
    if (a->op != EX_LIT || a->lit.kind != LIT_STR)
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "::%s takes a string literal, a name as written (not a column, an "
                         "expression or a parameter)", what);
    if (x->probe || !x->db) return IMDB_OK;
    char *txt;
    size_t tl;
    uint64_t snap, pend;
    if (lit_text(x, &a->lit, &txt, &tl, e) || snapshot_of(x, st, &snap, &pend, e)) return e->code;
    imdb_txn *tx = x->ss ? &x->ss->txn : NULL;
    if (tx && !st->has_asof && tx->open && tx->iso == IMDB_ISO_SERIALIZABLE && x->db->last_ddl > ser_snap(x, tx)) {
        x_doom(x, tx, "the catalog changed after this SERIALIZABLE transaction's snapshot");
        return imdb_fail(e, IMDB_ERR_CONFLICT, "the catalog changed after this SERIALIZABLE transaction's snapshot (::%s); "
                         "retry the transaction", what);
    }
    uint32_t oid = 0;
    if (n->oidk == 1 ? regclass_of(x, txt, tl, snap, &oid, e) : regtype_of(x, txt, tl, snap, &oid, e)) return e->code;
    b->k.null = false;
    b->k.i = oid;
    return IMDB_OK;
}

/* F3g: an ordinal a parameter holds (the API's, an EXECUTE's) a label of type eid at the statement's read point */
static int enum_ord(xctx *x, const sql_stmt *st, uint32_t eid, int64_t ord, imdb_err *e)
{
    const imdb_enumdef *d = x->db ? imdb_enum_def(x->db, eid) : NULL;
    if (!d) return imdb_fail(e, IMDB_ERR_INVALID, "an ENUM parameter of no type");
    uint64_t snap, pend;
    if (snapshot_of(x, st, &snap, &pend, e)) return e->code;
    if (ord < 0 || ord >= imdb_enumdef_count_at(d, snap)) return imdb_fail(e, IMDB_ERR_INVALID, "a parameter that is no label of type %s", d->name);
    return IMDB_OK;
}

/* F3g: a string literal's text (as written: '' its quote) as a label of type eid at the statement's read point: its
 * ordinal, or an error naming the type, never the text (a row's value, design.md §5) */
static int enum_label(xctx *x, const sql_stmt *st, uint32_t eid, const char *txt, size_t tl, int32_t *k, imdb_err *e)
{
    char lab[2 * IMDB_MAX_ENUM_LABEL + 2];
    size_t n = 0;
    for (size_t i = 0; i < tl; i++) { /* '' -> ': a label is at most 63 bytes, so a longer text is no label */
        if (n > IMDB_MAX_ENUM_LABEL) break;
        lab[n++] = txt[i];
        if (txt[i] == '\'') i++;
    }
    return enum_label_bytes(x, st, eid, lab, n, k, e);
}

/* F3g, N1b: a label's bytes (a string literal's once its quotes are read, or a TEXT parameter's as given) as a label of
 * type eid at the statement's read point, as enum_label */
static int enum_label_bytes(xctx *x, const sql_stmt *st, uint32_t eid, const char *lab, size_t n, int32_t *k, imdb_err *e)
{
    if (!x->db)
        return imdb_fail(e, IMDB_ERR_INVALID, "a CHECK or a generated column reads no ENUM value yet: a later step (deferred.md D27)");
    const imdb_enumdef *d = imdb_enum_def(x->db, eid);
    if (!d) return imdb_fail(e, IMDB_ERR_STATE, "an ENUM value of no type");
    uint64_t snap, pend;
    if (snapshot_of(x, st, &snap, &pend, e)) return e->code;
    int ord = n <= IMDB_MAX_ENUM_LABEL ? imdb_enumdef_find(d, lab, n) : -1;
    if (ord < 0 || ord >= imdb_enumdef_count_at(d, snap))
        return imdb_fail(e, IMDB_ERR_INVALID, "not a label of type %s", d->name);
    *k = ord;
    return IMDB_OK;
}

/* P2 S7: a view a read names, run as `(its query) AS name` would be: its text parsed again (each statement that names
 * it: DDL between two runs of a prepared statement re-resolves), run inside the statement's view, limits and ceiling
 * (a bind-only pass types it, running nothing), its rows a row set read under the view's name. The columns it yields
 * must still be the logged ones, named as logged. */
static int expand_view(xctx *x, const sql_stmt *st, imdb_view *v, imdb_table **out, imdb_err *e)
{
    if (st->has_asof) return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "AS OF with a view: a later step");
    if (!v->def) return imdb_fail(e, IMDB_ERR_STATE, "view %s: its definition went with its drop", v->name);
    if (x->vdepth >= IMDB_MAX_VIEW_DEPTH)
        return imdb_fail(e, IMDB_ERR_LIMIT, "views inside views deeper than %u", IMDB_MAX_VIEW_DEPTH);
    if (x->nvown >= IMDB_MAX_VIEW_REFS || x->nvis >= sizeof x->vis / sizeof *x->vis)
        return imdb_fail(e, IMDB_ERR_LIMIT, "more than %u views in one statement", IMDB_MAX_VIEW_REFS);
    deps_note(x, IMDB_VIEWDEP_VIEW, v->id);
    const imdb_viewdef *d = v->def;
    xrset *rs = xalloc(x, sizeof *rs, e);
    sql_stmt *vs = rs ? xalloc(x, sizeof *vs, e) : NULL;
    if (!vs) return e->code;
    imdb_result_init(&rs->r);
    x->vown[x->nvown++] = rs; /* xfree frees its result from here on */
    snprintf(rs->name, sizeof rs->name, "%s", v->name);
    imdb_err pe = {0};
    if (imdb_sql_parse(d->text, d->text_len, vs, &pe)) /* the parse frees what it made */
        return pe.code == IMDB_ERR_NOMEM || pe.code == IMDB_ERR_LIMIT
                   ? imdb_fail_from(e, &pe, "view %s: %s", v->name, pe.msg)
                   : imdb_fail(e, IMDB_ERR_CORRUPT, "view %s: its text no longer parses", v->name);
    x->vst[x->nvst++] = vs;
    if (vs->kind != ST_SELECT) return imdb_fail(e, IMDB_ERR_CORRUPT, "view %s: its text is not a query", v->name);
    const char *sql0 = x->sql; /* the view's own spans: its items' names, its errors' places */
    xdeps *deps0 = x->deps;    /* what the view reads is its own dependencies', noted at its creation */
    x->sql = d->text;
    x->deps = NULL;
    x->vdepth++;
    int rc = run_nested(x, vs, &rs->r, x->probe ? NEST_TPROBE : NEST_TABLE, NULL, NULL, NULL, NULL, e);
    x->vdepth--;
    x->deps = deps0;
    x->sql = sql0;
    if (rc) return rc;
    bool same = rs->r.ncols == d->ncols;
    for (uint16_t c = 0; same && c < d->ncols; c++)
        same = rs->r.ctype[c] == d->cols[c].type && (d->cols[c].type != IMDB_T_DECIMAL || rs->r.cscale[c] == d->cols[c].scale) &&
               ((d->cols[c].type != IMDB_T_ENUM && d->cols[c].type != IMDB_T_CHAR) || rs->r.ceid[c] == d->cols[c].eid); /* F3g; format 2: n */
    if (!same) return imdb_fail(e, IMDB_ERR_STATE, "view %s no longer matches its definition", v->name);
    for (uint16_t c = 0; c < d->ncols; c++) { /* s106: a view's column's origin the view's own (PostgreSQL's: its OID, the column's number) */
        res_name(&rs->r, c, d->cols[c].name);
        rs->r.corel[c] = imdb_pg_oid(IMDB_PGOID_VIEW, v->id, 0), rs->r.catt[c] = (uint16_t)(c + 1);
    }
    if (rset_table(x, rs, e)) return e->code;
    x->vis[x->nvis++] = rs;
    *out = rs->t;
    return IMDB_OK;
}

/* The table a read names, at its read point (1f): the one it saw then, live or dropped since (AS OF before the drop, a
 * transaction older than it); else the live one, which answers with no row, as it always did. P2 S7: a view likewise, by
 * the same rule (a name is a table's or a view's at any one commit), expanded as a derived table (expand_view) */

/* ---- N1e: privileges (docs/n1-design.md §8e) -------------------------------------------------------------------- */

/* the session's role when it is enforced, NULL when not (a superuser's rights: the embedded API, the CLI, a re-bind, the
 * dump); an enforced session's role 0 or a dropped role is refused by the statement's Gate A before any gate here runs */
static const imdb_role *gate_role(const imdb_session *ss)
{
    static const imdb_role nobody; /* id 0: no role holds it, so it holds nothing (fail closed) */
    if (!ss->enforce) return NULL;
    const imdb_role *r = imdb_rcat_by_id(&ss->db->rc, ss->role);
    if (!r || r->dropped_at) return &nobody; /* (Gate A refuses such a session first: this is the second lock) */
    return r->attrs & IMDB_RA_SUPERUSER ? NULL : r;
}

/* Gate B: a table or view read by name (read_table, the bind-only pass too: an untaken branch's table checked as
 * PostgreSQL's executor start checks every relation); SELECT ... FOR UPDATE needs UPDATE too. A view's body then reads
 * through read_table again: the invoker's rights (PostgreSQL 15's security_invoker; §8e names the deviation) */
static int gate_read(xctx *x, const sql_stmt *st, uint8_t okind, uint32_t oid, const char *name, imdb_err *e)
{
    /* N2a slice 3a: FOR UPDATE in a read-only transaction, after the name (PostgreSQL's order: 42P01, 25006, 42501); a
     * bind-only pass and a describe run nothing (PostgreSQL's Parse and Describe take it, its Execute refuses) */
    if (st->for_update && st->kind != ST_EXPLAIN && okind == IMDB_OBJ_TABLE && ro_now(x->ss) && !x->probe && !x->dpar)
        return imdb_fail(e, IMDB_ERR_READ_ONLY, "cannot execute SELECT FOR UPDATE in a read-only transaction");
    const imdb_role *r = gate_role(x->ss);
    if (!r) return IMDB_OK;
    uint32_t need = IMDB_PRIV_SELECT | (st->for_update && okind == IMDB_OBJ_TABLE ? IMDB_PRIV_UPDATE : 0);
    if ((imdb_role_effective(&x->db->rc, r->id, okind, oid) & need) == need) return IMDB_OK;
    x->ss->priv_gate = 1, x->ss->priv_rel = oid; /* N1e stage two: priv_note's */
    return imdb_fail(e, IMDB_ERR_PRIVILEGE, "permission denied for %s %s", okind == IMDB_OBJ_VIEW ? "view" : "table", name);
}

/* Gate C: a write's target, before the statement reads or writes anything (its subqueries included). SELECT too unless
 * no column of the target can be read: fail closed, so a WHERE, RETURNING, a FROM or USING, an expression in SET (even
 * one naming no column) or any ON CONFLICT asks for it (UPDATE t SET a = 0 WHERE secret = 1 would tell secret by its
 * count). A name no table holds passes: the statement's own refusal follows (no table, or a view's). s94: table the target's
 * name (a TRUNCATE's each of its list; every other kind's st->table) */
static int gate_write_rel(xctx *x, const sql_stmt *st, const char *table, imdb_err *e)
{
    /* N2a slice 3a: a row write in a read-only transaction, whoever runs it, once a table holds the name (PostgreSQL's
     * order: 42P01, 25006, 42501): every row of it refused, none written or not (a zero-row UPDATE too); EXPLAIN and a
     * describe write nothing (PostgreSQL's EXPLAIN INSERT runs) */
    if (st->kind != ST_EXPLAIN && !x->dpar && !x->probe && ro_now(x->ss) && imdb_table_by_name(x->db, table))
        return imdb_fail(e, IMDB_ERR_READ_ONLY, "cannot execute %s in a read-only transaction",
                         st->kind == ST_COPY_FROM ? "COPY FROM" : imdb_stmt_verb(st->kind));
    const imdb_role *r = gate_role(x->ss);
    if (!r) return IMDB_OK;
    /* 2b-3: the disk headroom, before the privileges (a role's every row write is refused alike, whatever it holds: the
     * statement kinds a role may run that write the log are these four, imdb_priv_kind_need's NEED_OBJECTS writes; every
     * other a superuser's). EXPLAIN writes nothing: it runs. Not a privilege refusal (no priv_note: a LIMIT) */
    if (x->ss->disk_low && st->kind != ST_EXPLAIN && !x->dpar) { /* N2a: a describe writes nothing either */
        x->ss->disk_refused = true;
        return imdb_fail(e, IMDB_ERR_LIMIT, "the server's disk is below its headroom (--disk-headroom): a role's writes are "
                                            "refused until space is freed (reads run; a superuser's statements run)");
    }
    imdb_table *t = imdb_table_by_name(x->db, table);
    if (!t) return IMDB_OK;
    bool reads = st->nwhere || st->returning || st->src;
    uint32_t need = 0;
    switch (st->kind == ST_EXPLAIN ? st->explained : st->kind) { /* EXPLAIN: the explained statement's needs */
    case ST_INSERT:
        need = IMDB_PRIV_INSERT | (st->upsert == SQL_UPSERT_UPDATE ? IMDB_PRIV_UPDATE : 0);
        reads = st->returning || st->upsert; /* (src: INSERT ... SELECT's query reads through read_table) */
        break;
    case ST_COPY_FROM: need = IMDB_PRIV_INSERT, reads = false; break;
    case ST_UPDATE:
        need = IMDB_PRIV_UPDATE;
        for (uint16_t i = 0; i < st->nset; i++) reads |= st->set_vals[i].kind == LIT_EXPR;
        break;
    case ST_DELETE: need = IMDB_PRIV_DELETE; break;
    /* (s94: TRUNCATE is a superuser's at Gate A, format 1's privileges holding no TRUNCATE bit: a role that reached here
     * would be refused by the default, closed) */
    default: return imdb_fail(e, IMDB_ERR_PRIVILEGE, "permission denied for table %s", table); /* (never: fail closed) */
    }
    if (reads) need |= IMDB_PRIV_SELECT;
    if ((imdb_role_effective(&x->db->rc, r->id, IMDB_OBJ_TABLE, t->s.id) & need) == need) return IMDB_OK;
    x->ss->priv_gate = 2, x->ss->priv_rel = t->s.id; /* N1e stage two: priv_note's */
    return imdb_fail(e, IMDB_ERR_PRIVILEGE, "permission denied for table %s", table);
}

static int gate_write(xctx *x, const sql_stmt *st, imdb_err *e) { return gate_write_rel(x, st, st->table, e); }

/* Gate A's classes: anyone's (the session's own or names alone), the objects' (Gates B and C decide, or its own rule),
 * a superuser's. An allow-list: -1 for a kind it does not name, refused for an enforced session, so
 * a statement kind added later is denied until it is classified here (t_priv walks every kind) */
enum { NEED_ANY = 0, NEED_OBJECTS, NEED_SUPER };
int imdb_priv_kind_need(int kind)
{
    switch (kind) {
    case ST_EMPTY: case ST_BEGIN: case ST_COMMIT: case ST_ROLLBACK: case ST_SAVEPOINT: case ST_ROLLBACK_TO:
    case ST_RELEASE: case ST_SET_TXN: case ST_SET: case ST_PREPARE: case ST_DEALLOCATE: case ST_EXECUTE:
    case ST_SHOW_PREPARED: case ST_SHOW_TIMEZONE: case ST_SHOW_TABLES: case ST_SHOW_VIEWS: case ST_SHOW_INDEXES:
    case ST_SHOW_RETENTION: case ST_SHOW_IDENTITY: /* (a read point: every DONE carries the same) */
    case ST_SHOW_REPLICATION: /* (this session's last commit's replication: ss->last_repl) */
    case ST_SHOW_VAR: case ST_SET_SESSCHAR: /* N2a slice 3a: the session's own (SHOW is_superuser its role's) */
    case ST_VACUUM: case ST_ANALYZE: /* s97: of no effect, names alone (as SHOW TABLES gives them: PostgreSQL's skips a non-owner's with a WARNING) */
    case ST_DISCARD: /* s107: the session's own (its settings, prepared statements, sequences' currval) */
        return NEED_ANY;
    case ST_SELECT: case ST_INSERT: case ST_UPDATE: case ST_DELETE: case ST_COPY_FROM: case ST_COPY_TO:
    case ST_SHOW_HISTORY: case ST_SHOW_GRANTS: case ST_EXPLAIN: /* (EXPLAIN: Gate A asks for the explained kind) */
        return NEED_OBJECTS;
    case ST_CREATE: case ST_CREATE_INDEX: case ST_DROP_INDEX: case ST_DROP_TABLE: case ST_ALTER_RETENTION:
    case ST_ALTER_TABLE: case ST_CREATE_VIEW: case ST_DROP_VIEW: case ST_CREATE_SEQUENCE: case ST_DROP_SEQUENCE:
    case ST_CREATE_TYPE: case ST_ALTER_TYPE: case ST_DROP_TYPE: case ST_CREATE_ROLE: case ST_ALTER_ROLE:
    case ST_DROP_ROLE: case ST_GRANT: case ST_REVOKE: case ST_CHECKPOINT: case ST_COMPACT: case ST_ERASE_SUBJECT:
    case ST_ERASE_WHERE: case ST_ERASE_ROLE: case ST_VERIFY: case ST_SHOW_DIGEST: case ST_SHOW_LOG: case ST_SHOW_LAKE:
    case ST_SHOW_REPLICAS: case ST_SHOW_ERASURE: case ST_SHOW_MEMORY: case ST_SHOW_STATS:
    case ST_SHOW_TRANSACTIONS: case ST_SHOW_ROLES:
    case ST_TRUNCATE: /* s94: PostgreSQL's TRUNCATE privilege is a bit of its own, which format 1's grants lack (DELETE is
                       * not it: a TRUNCATE runs no ON DELETE action); the first format step's */
        return NEED_SUPER;
    }
    return -1;
}

/* N2a slice 3a: a statement kind in a read-only transaction (PostgreSQL 14's answers, .work/scratch/fe/pgro): taken
 * (transaction control, SET, PREPARE, DEALLOCATE, EXECUTE (its prepared statement classified at its run), CHECKPOINT and
 * COMPACT (no answer changes), VERIFY); run with its writes refused where they are decided (IMDB_RO_GATED: a row
 * write at gate_write once a table holds the name, FOR UPDATE at gate_read, nextval and setval at their call; db->ro_stmt
 * the backstop); refused at its start, whatever it would touch (DDL, roles and grants, ERASE, COMPACT ... PURGE BEFORE:
 * each changes what a read or AS OF answers). An allow-list: -1 for a kind it does not name, refused, so a kind added
 * later is refused until classified here (t_ro walks every kind) */
int imdb_ro_kind_need(int kind)
{
    switch (kind) {
    case ST_EMPTY: case ST_BEGIN: case ST_COMMIT: case ST_ROLLBACK: case ST_SAVEPOINT: case ST_ROLLBACK_TO:
    case ST_RELEASE: case ST_SET_TXN: case ST_SET_SESSCHAR: case ST_SET: case ST_PREPARE: case ST_DEALLOCATE:
    case ST_EXECUTE: case ST_CHECKPOINT: case ST_COMPACT:
    case ST_VACUUM: case ST_ANALYZE: /* s97: PostgreSQL 14's COMMAND_OK_IN_READ_ONLY_TXN (unverified live) */
    case ST_DISCARD: /* s107: writes nothing (PostgreSQL's ALL refused in a block, before this) */
        return IMDB_RO_TAKEN;
    case ST_SELECT: case ST_INSERT: case ST_UPDATE: case ST_DELETE: case ST_COPY_FROM: case ST_COPY_TO: case ST_EXPLAIN:
    case ST_VERIFY: case ST_SHOW_TABLES: case ST_SHOW_DIGEST: case ST_SHOW_HISTORY: case ST_SHOW_LOG: case ST_SHOW_LAKE:
    case ST_SHOW_IDENTITY: case ST_SHOW_REPLICAS: case ST_SHOW_REPLICATION: case ST_SHOW_ERASURE: case ST_SHOW_MEMORY:
    case ST_SHOW_INDEXES: case ST_SHOW_RETENTION: case ST_SHOW_STATS: case ST_SHOW_TRANSACTIONS: case ST_SHOW_PREPARED:
    case ST_SHOW_TIMEZONE: case ST_SHOW_VIEWS: case ST_SHOW_ROLES: case ST_SHOW_GRANTS: case ST_SHOW_VAR:
        return IMDB_RO_GATED;
    case ST_CREATE: case ST_CREATE_INDEX: case ST_DROP_INDEX: case ST_DROP_TABLE: case ST_ALTER_RETENTION:
    case ST_ALTER_TABLE: case ST_CREATE_VIEW: case ST_DROP_VIEW: case ST_CREATE_SEQUENCE: case ST_DROP_SEQUENCE:
    case ST_CREATE_TYPE: case ST_ALTER_TYPE: case ST_DROP_TYPE: case ST_CREATE_ROLE: case ST_ALTER_ROLE:
    case ST_DROP_ROLE: case ST_GRANT: case ST_REVOKE: case ST_ERASE_SUBJECT: case ST_ERASE_WHERE: case ST_ERASE_ROLE:
    case ST_TRUNCATE: /* s94: PostgreSQL's PreventCommandIfReadOnly, before any name ("cannot execute TRUNCATE TABLE in a
                       * read-only transaction") */
        return IMDB_RO_REFUSED;
    }
    return -1;
}

/* SET's names open to every role: each changes this session alone (statement_memory only up to the default: its
 * handler). A superuser's: slow_statement_ms (it writes the event log every session shares; PostgreSQL's
 * log_min_duration_statement is a superuser's too), cross_check (every statement run twice), sync_replicas and
 * sync_timeout_ms (the engine thread waits after each commit, up to an hour: repl.c). A name not listed is refused, so
 * a later one is denied until classified */
static bool set_open(const char *name)
{
    static const char *const open[] = {"timezone", "access_path", "join_plan", "identity",
                                       "statement_memory", "statement_row_limit", "transaction_timeout",
                                       "idle_in_transaction_timeout", "statement_timeout", "default_transaction_isolation",
                                       "min_commit", "default_transaction_read_only", /* slice 3a */
                                       "application_name", "extra_float_digits", "datestyle", "client_encoding", /* 3b */
                                       "standard_conforming_strings", "intervalstyle"}; /* s109: and pas_def's, below */
    for (size_t i = 0; i < sizeof open / sizeof open[0]; i++)
        if (!strcmp(name, open[i])) return true;
    return pas_find(name) >= 0; /* s109: the passive settings, anyone's */
}

/* N1e stage two: SET of a setting the server caps for a role: a role under its cap may lower it, never set it to 0 (none)
 * or past the cap (a superuser's, an embedded caller's and the CLI's unbounded); the effective value is read where it is
 * checked (imdb_cap_eff), so a later promotion or demotion applies at once */
static int set_within_cap(const imdb_session *ss, const char *name, uint64_t v, uint64_t cap, imdb_err *e)
{
    if (!cap || !gate_role(ss) || (v && v <= cap)) return IMDB_OK;
    return imdb_fail(e, IMDB_ERR_PRIVILEGE, "permission denied: %s of 0 (none) or past the server's cap for a role (%llu) "
                                            "needs a superuser",
                     name, (unsigned long long)cap);
}

/* Gate A, at a statement's start (exec_stmt_body, before its transaction's entry): the session's role read from the
 * catalog now, so a change another session committed applies at this statement; none, or a dropped one, refused (a
 * dropped role's open transaction may still roll back) */
/* N1e stage two: what only a superuser may SET is held to the role a session acts as now. A session whose role is not a
 * superuser (demoted since it SET them) runs with cross_check off, no slow-statement events, no replica wait, and its
 * statement_memory within its role's share; reset at each statement's Gate A, so SHOW and every use agree, as the caps
 * are read where they are checked (an embedded caller's and the CLI's sessions are not enforced: untouched) */
/* N1e stage two: a statement a gate refused, counted by gate (SHOW STATS privilege.refused.*) and an event "privilege":
 * the role's id (never its name: names leave the event log by imdb_sql_shape's rule, which ERASE ROLE cannot follow),
 * the gate, the relation's id and the statement's shape cut at 256 bytes (the shape keeps the identifiers the role typed,
 * never a value); at most 4 a second a role (priv_ev: the least recent of 64 entries replaced), the rest counted dropped,
 * so an operator sees a role probing without the log filling from it */
static void priv_note(imdb_session *ss, const char *sql, size_t len)
{
    imdb_db *db = ss->db;
    uint8_t g = ss->priv_gate < 3 ? ss->priv_gate : 0;
    db->stats.priv_refused[g]++;
    if (db->events_fd < 0) return;
    uint64_t sec = mono_ns() / 1000000000u;
    int at = -1, old = 0;
    for (int i = 0; i < 64; i++) {
        if (db->priv_ev[i].role == ss->role && db->priv_ev[i].n) at = i;
        if (db->priv_ev[i].sec < db->priv_ev[old].sec) old = i;
    }
    if (at < 0) at = old, db->priv_ev[at].role = ss->role, db->priv_ev[at].sec = sec, db->priv_ev[at].n = 0;
    if (db->priv_ev[at].sec != sec) db->priv_ev[at].sec = sec, db->priv_ev[at].n = 0;
    if (db->priv_ev[at].n >= 4) {
        db->stats.priv_events_dropped++;
        return;
    }
    db->priv_ev[at].n++;
    char shape[257];
    imdb_sql_shape(sql, len, shape, sizeof shape);
    static const char gates[3][2] = {"A", "B", "C"};
    imdb_event_begin(db, "privilege");
    imdb_event_int(db, "role", ss->role);
    imdb_event_str(db, "gate", gates[g], 1);
    imdb_event_int(db, "relation", ss->priv_rel);
    imdb_event_str(db, "shape", shape, strlen(shape));
    imdb_event_end(db);
}

enum { SU_CROSS = 1, SU_SLOW = 2, SU_SYNC = 4, SU_MEMORY = 8 };

/* a SET this enforced session made of what only a superuser may set (Gate A let it through: it was one then), noted so
 * demoted_reset takes back exactly these: a field a harness set on the session directly (the oracle's --privs battery
 * runs its role's session cross-checked) is not the session's SET and stays */
static void su_note(imdb_session *ss, const char *name)
{
    if (!strcmp(name, "cross_check")) ss->su_set |= SU_CROSS;
    else if (!strcmp(name, "slow_statement_ms")) ss->su_set |= SU_SLOW;
    else if (!strcmp(name, "sync_replicas") || !strcmp(name, "sync_timeout_ms")) ss->su_set |= SU_SYNC;
    else if (!strcmp(name, "statement_memory") && ss->stmt_memory > imdb_query_share(ss->db->mem_limit))
        ss->su_set |= SU_MEMORY;
}

static void demoted_reset(imdb_session *ss)
{
    if (!ss->su_set || !gate_role(ss)) return; /* nothing noted, or a superuser now */
    if (ss->su_set & SU_CROSS) ss->cross_check = false;
    if (ss->su_set & SU_SLOW) ss->slow_ms = ss->caps.slow_ms; /* 2b-2b: its role's default, the server's option (0: none) */
    if (ss->su_set & SU_SYNC) ss->sync_replicas = 0, ss->sync_wait_ms = 0;
    if ((ss->su_set & SU_MEMORY) && ss->stmt_memory > imdb_query_share(ss->db->mem_limit))
        ss->stmt_memory = 0; /* the default: the share */
    ss->su_set = 0;
}

/* ---- s102 (D40 #15): transactional SET and SET LOCAL, PostgreSQL's GUC stack (guc.c push_old_value, AtEOXact_GUC) ----
 * The session's settings in groups (a group: the fields one SET name sets together). Outside a block a SET applies at once;
 * inside one each group's first change at a nest level keeps its prior there (level 0 the block, level j once j savepoints
 * are held: txn.nsps), and its state: SET, LOCAL, or SET_LOCAL (a SET LOCAL over a SET at that level, masked holding the
 * SET's value). COMMIT merges every level down (a subtransaction's commit, PostgreSQL's rules), then at level 0 a SET's value
 * stays, a LOCAL's prior comes back and a SET_LOCAL's masked; ROLLBACK puts every prior back, top level first; ROLLBACK TO
 * undoes the levels at and past the savepoint's; RELEASE merges them into the savepoint's own. Session state alone: nothing
 * logged, nothing a replica or VERIFY reads. Levels are sparse (one only where a SET happened), so a transaction's
 * savepoints cost nothing here until a SET */
typedef imdb_settings gset; /* s107: sql.h's, the session's start values one */
enum { G_ZONE, G_CROSS, G_PATH, G_JOIN, G_IDENT, G_SYNCR, G_SYNCW, G_MEM, G_SLOW, G_ROWLIM, G_TXNTO, G_IDLETO, G_STMTTO, G_MINC,
       G_ISO, G_RO, G_APP, G_EFD, G_DS, G_PAS0, G__N = G_PAS0 + IMDB_NPASSIVE }; /* s109: each passive setting its own group */

/* s109: the settings PostgreSQL's clients send that change nothing here (pg_dump's preamble, Rails', migration tools'): taken at
 * the values PostgreSQL has that mean what imagedb does, SHOW giving them back (PostgreSQL's default while unset); kind: 1
 * client_min_messages' levels (NOTICEs are sent whatever it says), 2 search_path's list (the parser's canonical form), 3 a
 * timeout's milliseconds (no effect: imagedb waits for no lock, and its own idle timeout is idle_in_transaction_timeout), 4
 * synchronous_commit (no effect: a commit is as durable as the database's options make it, never less), 5 a boolean, 6
 * xmloption, 7 a tablespace ('' or pg_default), 8 an access method (heap) */
enum { PAS_CMM, PAS_PATH, PAS_LOCK_TO, PAS_IDLE_TO, PAS_SYNC, PAS_ROWSEC, PAS_CFB, PAS_XML, PAS_TS, PAS_TAM, PAS__N };
_Static_assert(PAS__N == IMDB_NPASSIVE, "the session's passive settings");
static const struct {
    const char *name, *dflt;
    uint8_t kind;
} pas_def[PAS__N] = {{"client_min_messages", "notice", 1},  {"search_path", "\"$user\", public", 2},
                     {"lock_timeout", "0", 3},             {"idle_in_transaction_session_timeout", "0", 3},
                     {"synchronous_commit", "on", 4},      {"row_security", "on", 5},
                     {"check_function_bodies", "on", 5},   {"xmloption", "content", 6},
                     {"default_tablespace", "", 7},        {"default_table_access_method", "heap", 8}};

static int pas_find(const char *name)
{
    for (int q = 0; q < PAS__N; q++)
        if (!strcasecmp(name, pas_def[q].name)) return q;
    return -1;
}

static bool pas_bool(const char *v, bool *on)
{
    if (!strcmp(v, "on") || !strcmp(v, "true") || !strcmp(v, "yes") || !strcmp(v, "1")) return *on = true;
    if (!strcmp(v, "off") || !strcmp(v, "false") || !strcmp(v, "no") || !strcmp(v, "0")) return !(*on = false);
    return false;
}

/* s109 (the 22:4x review): a search_path's text, the parser's canonical list or a startup setting's raw one (pgjdbc's
 * currentSchema, options=-c search_path=...), held to imagedb's one schema: elements split at commas, spaces trimmed, a pair
 * of double quotes taken off; "$user", public and pg_catalog alone; '', an empty text or "" the empty list; out the
 * canonical text (PostgreSQL's SHOW) */
static bool path_canon(const char *v, char *out, size_t cap)
{
    size_t k = 0, n = strlen(v);
    out[0] = 0;
    if (!n || !strcmp(v, "\"\"") || !strcmp(v, "''")) return snprintf(out, cap, "\"\"") > 0;
    for (size_t i = 0; i <= n;) {
        size_t j = i;
        while (j < n && v[j] != ',') j++;
        size_t a = i, b = j;
        while (a < b && v[a] == ' ') a++;
        while (b > a && v[b - 1] == ' ') b--;
        if (b - a >= 2 && v[a] == '"' && v[b - 1] == '"') a++, b--;
        const char *c = b - a == 5 && !memcmp(v + a, "$user", 5)        ? "\"$user\""
                        : b - a == 6 && !memcmp(v + a, "public", 6)     ? "public"
                        : b - a == 10 && !memcmp(v + a, "pg_catalog", 10) ? "pg_catalog"
                                                                            : NULL;
        if (!c) return false;
        size_t cl = strlen(c);
        if (k + (k ? 2 : 0) + cl + 1 > cap) return false;
        if (k) out[k++] = ',', out[k++] = ' ';
        memcpy(out + k, c, cl + 1);
        k += cl;
        i = j + 1;
    }
    return true;
}

/* SET of passive setting q to v (the parser's text: an identifier lowercased, search_path's list canonical) */
static int pas_set(imdb_session *ss, int q, const char *v, imdb_err *e)
{
    static const char *const cmm[] = {"debug5", "debug4", "debug3", "debug2", "debug1", "log", "notice", "warning", "error"};
    static const char *const syn[] = {"local", "remote_write", "remote_apply"};
    char out[IMDB_MAX_IDENT + 1] = ""; /* (a SET value's own bound) */
    bool on = false, ok = false;
    switch (pas_def[q].kind) {
    case 1:
        for (size_t i = 0; i < sizeof cmm / sizeof *cmm && !ok; i++) ok = !strcmp(v, cmm[i]);
        if (ok) snprintf(out, sizeof out, "%s", v);
        break;
    case 2: ok = path_canon(v, out, sizeof out); break; /* (the 22:4x review: a startup's value is checked here too) */
    case 3: {
        int64_t ms;
        imdb_err ep = {0};
        ok = !imdb_parse_int64(v, strlen(v), &ms, &ep) && ms >= 0 && ms <= IMDB_MAX_STATEMENT_TIMEOUT_MS;
        if (ok) snprintf(out, sizeof out, "%lld", (long long)ms);
        break;
    }
    case 4:
        for (size_t i = 0; i < sizeof syn / sizeof *syn && !ok; i++) ok = !strcmp(v, syn[i]);
        if (ok) snprintf(out, sizeof out, "%s", v);
        else if ((ok = pas_bool(v, &on))) snprintf(out, sizeof out, "%s", on ? "on" : "off");
        break;
    case 5:
        if ((ok = pas_bool(v, &on))) snprintf(out, sizeof out, "%s", on ? "on" : "off");
        break;
    case 6: ok = !strcmp(v, "content") || !strcmp(v, "document"), snprintf(out, sizeof out, "%s", v); break;
    case 7: ok = !v[0] || !strcmp(v, "pg_default"), snprintf(out, sizeof out, "%s", v); break;
    case 8: ok = !strcmp(v, "heap"), snprintf(out, sizeof out, "%s", v); break;
    default: break;
    }
    if (!ok && pas_def[q].kind == 2)
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "search_path names \"$user\", public and pg_catalog alone (imagedb has one schema, "
                                                  "public)");
    if (!ok)
        return imdb_fail(e, pas_def[q].kind && pas_def[q].kind < 7 ? IMDB_ERR_INVALID : IMDB_ERR_UNSUPPORTED,
                         "invalid value for parameter \"%s\" (imagedb takes PostgreSQL's values that change nothing here)",
                         pas_def[q].name);
    memcpy(ss->pas[q], out, sizeof ss->pas[q]);
    return IMDB_OK;
}
_Static_assert(G__N <= 32, "a group a bit of a uint32_t");
typedef struct glevel {
    uint32_t at;        /* its nest level: the savepoints held when its SETs ran */
    uint32_t set, local; /* per group: neither untouched; set alone SET; local alone LOCAL; both SET_LOCAL */
    gset prior, masked;
} glevel;
struct imdb_gucs {
    glevel *lv; /* ascending by at */
    uint32_t n, cap;
    bool committed; /* its block's COMMIT succeeded: the wrapper ends the levels by the commit rule after the statement (its
                     * replica wait reads a SET LOCAL sync_replicas: PostgreSQL's SET LOCAL synchronous_commit) */
};

static void gset_take(const imdb_session *s, gset *g)
{
    memset(g, 0, sizeof *g);
    g->cross_check = s->cross_check, g->show_identity = s->show_identity;
    g->default_iso_unc = s->default_iso_unc, g->default_ro = s->default_ro;
    g->access_path = s->access_path, g->join_plan = s->join_plan;
    g->min_commit = s->min_commit, g->row_limit = s->row_limit, g->stmt_memory = s->stmt_memory;
    g->sync_replicas = s->sync_replicas, g->sync_wait_ms = s->sync_wait_ms, g->slow_ms = s->slow_ms;
    g->stmt_timeout_ms = s->stmt_timeout_ms, g->txn_timeout_ms = s->txn_timeout_ms, g->idle_timeout_ms = s->idle_timeout_ms;
    g->default_iso = s->default_iso, g->efd = s->efd, g->dsorder = s->dsorder;
    g->zone = s->zone, g->zone_own = s->zone_own;
    memcpy(g->zone_name, s->zone_name, sizeof g->zone_name);
    memcpy(g->app_name, s->app_name, sizeof g->app_name);
    memcpy(g->pas, s->pas, sizeof g->pas); /* s109 */
}

/* group k's fields from src into dst (a gset or the session through gset_put) */
static void gset_copy(gset *d, const gset *s, int k)
{
    switch (k) {
    case G_ZONE: d->zone = s->zone, d->zone_own = s->zone_own, memcpy(d->zone_name, s->zone_name, sizeof d->zone_name); break;
    case G_CROSS: d->cross_check = s->cross_check; break;
    case G_PATH: d->access_path = s->access_path; break;
    case G_JOIN: d->join_plan = s->join_plan; break;
    case G_IDENT: d->show_identity = s->show_identity; break;
    case G_SYNCR: d->sync_replicas = s->sync_replicas; break;
    case G_SYNCW: d->sync_wait_ms = s->sync_wait_ms; break;
    case G_MEM: d->stmt_memory = s->stmt_memory; break;
    case G_SLOW: d->slow_ms = s->slow_ms; break;
    case G_ROWLIM: d->row_limit = s->row_limit; break;
    case G_TXNTO: d->txn_timeout_ms = s->txn_timeout_ms; break;
    case G_IDLETO: d->idle_timeout_ms = s->idle_timeout_ms; break;
    case G_STMTTO: d->stmt_timeout_ms = s->stmt_timeout_ms; break;
    case G_MINC: d->min_commit = s->min_commit; break;
    case G_ISO: d->default_iso = s->default_iso, d->default_iso_unc = s->default_iso_unc; break;
    case G_RO: d->default_ro = s->default_ro; break;
    case G_APP: memcpy(d->app_name, s->app_name, sizeof d->app_name); break;
    case G_EFD: d->efd = s->efd; break;
    case G_DS: d->dsorder = s->dsorder; break;
    default: /* s109: a passive setting's own */
        if (k >= G_PAS0 && k < G__N) memcpy(d->pas[k - G_PAS0], s->pas[k - G_PAS0], sizeof d->pas[0]);
        break;
    }
}

/* the groups whose fields differ (a SET name the table below does not hold: never left out) */
static uint32_t gset_differ(const gset *a, const gset *b)
{
    uint32_t m = 0;
    for (int k = 0; k < G__N; k++) {
        gset x = *a;
        gset_copy(&x, b, k);
        if (memcmp(&x, a, sizeof x)) m |= 1u << k;
    }
    return m;
}

static uint32_t gset_groups(const char *name)
{
    static const struct { const char *n; int k; } t[] = {
        {"timezone", G_ZONE}, {"cross_check", G_CROSS}, {"access_path", G_PATH}, {"join_plan", G_JOIN}, {"identity", G_IDENT},
        {"sync_replicas", G_SYNCR}, {"sync_timeout_ms", G_SYNCW}, {"statement_memory", G_MEM}, {"slow_statement_ms", G_SLOW},
        {"statement_row_limit", G_ROWLIM}, {"transaction_timeout", G_TXNTO}, {"idle_in_transaction_timeout", G_IDLETO},
        {"statement_timeout", G_STMTTO}, {"min_commit", G_MINC}, {"default_transaction_isolation", G_ISO},
        {"default_transaction_read_only", G_RO}, {"application_name", G_APP}, {"extra_float_digits", G_EFD},
        {"datestyle", G_DS}};
    for (size_t i = 0; i < sizeof t / sizeof *t; i++)
        if (!strcmp(name, t[i].n)) return 1u << t[i].k;
    int q = pas_find(name); /* s109 */
    if (q >= 0) return 1u << (G_PAS0 + q);
    return 0;
}

/* the session's group k from g; a superuser-only group put back is noted again (su_set), so a demoted session's next
 * statement takes back a superuser's value a ROLLBACK restored (demoted_reset at Gate A) */
static void gset_put(imdb_session *s, const gset *g, int k)
{
    gset cur;
    gset_take(s, &cur);
    gset_copy(&cur, g, k);
    s->cross_check = cur.cross_check, s->show_identity = cur.show_identity;
    s->default_iso_unc = cur.default_iso_unc, s->default_ro = cur.default_ro;
    s->access_path = cur.access_path, s->join_plan = cur.join_plan;
    s->min_commit = cur.min_commit, s->row_limit = cur.row_limit, s->stmt_memory = cur.stmt_memory;
    s->sync_replicas = cur.sync_replicas, s->sync_wait_ms = cur.sync_wait_ms, s->slow_ms = cur.slow_ms;
    s->stmt_timeout_ms = cur.stmt_timeout_ms, s->txn_timeout_ms = cur.txn_timeout_ms, s->idle_timeout_ms = cur.idle_timeout_ms;
    s->default_iso = cur.default_iso, s->efd = cur.efd, s->dsorder = cur.dsorder;
    s->zone = cur.zone, s->zone_own = cur.zone_own;
    memcpy(s->zone_name, cur.zone_name, sizeof s->zone_name);
    memcpy(s->app_name, cur.app_name, sizeof s->app_name);
    memcpy(s->pas, cur.pas, sizeof s->pas); /* s109 */
    if (s->enforce)
        s->su_set |= k == G_CROSS ? SU_CROSS : k == G_SLOW ? SU_SLOW : k == G_SYNCR || k == G_SYNCW ? SU_SYNC : k == G_MEM ? SU_MEMORY : 0;
}

/* a POSIX offset's zone (the session's own, s97) freed once nothing holds it: the session, a level's prior where it
 * touched the zone, a level's masked where its state is SET_LOCAL */
static void zone_release(imdb_session *s, struct imdb_tz *z)
{
    if (!z || z == s->zone_own || z == s->start.zone_own) return; /* s107: the start's too */
    for (uint32_t i = 0; s->gs && i < s->gs->n; i++) {
        const glevel *l = &s->gs->lv[i];
        uint32_t b = 1u << G_ZONE;
        if (((l->set | l->local) & b) && l->prior.zone_own == z) return;
        if ((l->set & l->local & b) && l->masked.zone_own == z) return;
    }
    imdb_tz_free(z);
    imdb_free(z);
}

/* the level at nest level at, the top one (appended: every level held is at or below the current nest level) */
static glevel *guc_level(imdb_session *s, uint32_t at, imdb_err *e)
{
    if (!s->gs) {
        if (!(s->gs = imdb_alloc_array(1, sizeof *s->gs, e))) return NULL;
    }
    struct imdb_gucs *g = s->gs;
    if (g->n && g->lv[g->n - 1].at == at) return &g->lv[g->n - 1];
    if (g->n == g->cap) {
        uint32_t nc = g->cap ? g->cap * 2 : 4;
        glevel *nl = imdb_alloc_array(nc, sizeof *nl, e);
        if (!nl) return NULL;
        if (g->n) memcpy(nl, g->lv, (size_t)g->n * sizeof *nl);
        imdb_free(g->lv);
        g->lv = nl, g->cap = nc;
    }
    glevel *l = &g->lv[g->n++];
    memset(l, 0, sizeof *l);
    l->at = at;
    return l;
}

/* a SET (or SET LOCAL) of groups m inside a block, g0 the settings before it: PostgreSQL's push_old_value */
static int guc_note(imdb_session *s, uint32_t m, bool local, const gset *g0, imdb_err *e)
{
    if (!m) return IMDB_OK;
    glevel *l = guc_level(s, s->txn.nsps, e);
    if (!l) return e->code;
    struct imdb_tz *drop = NULL; /* a SET over a SET_LOCAL discards its masked value */
    for (int k = 0; k < G__N; k++) {
        uint32_t b = 1u << k;
        if (!(m & b)) continue;
        if (!((l->set | l->local) & b)) { /* its first change at this level */
            gset_copy(&l->prior, g0, k);
            if (local) l->local |= b;
            else l->set |= b;
        } else if (!local) { /* SET overrides any prior action at the same level */
            if ((l->set & l->local & b) && k == G_ZONE) drop = l->masked.zone_own;
            l->set |= b, l->local &= ~b;
        } else if ((l->set & b) && !(l->local & b)) { /* SET then SET LOCAL: the SET's value kept as masked */
            gset_copy(&l->masked, g0, k);
            l->local |= b;
        }
    }
    zone_release(s, drop);
    return IMDB_OK;
}

/* level c merged into the level below it, p (at below c's), or relabelled to at when there is none: PostgreSQL's
 * subtransaction commit. Discarded values are only a zone's to free (zone_release, by the caller after the stack settles) */
static void guc_merge(glevel *p, const glevel *c, struct imdb_tz **drop, int *nd)
{
    for (int k = 0; k < G__N; k++) {
        uint32_t b = 1u << k;
        if (!((c->set | c->local) & b)) continue;
        bool cs = (c->set & b) && !(c->local & b), cl = !(c->set & b) && (c->local & b), csl = (c->set & c->local & b) != 0;
        bool pt = ((p->set | p->local) & b) != 0, ps = pt && (p->set & b) && !(p->local & b), psl = (p->set & p->local & b) != 0;
        if (!pt) { /* no entry at the outer level: this one relabelled there */
            gset_copy(&p->prior, &c->prior, k);
            if (csl) gset_copy(&p->masked, &c->masked, k);
            p->set |= c->set & b, p->local |= c->local & b;
            continue;
        }
        if (k == G_ZONE) drop[(*nd)++] = c->prior.zone_own; /* the child's prior is no longer wanted (but LOCAL over SET's) */
        if (cs) {
            if (psl && k == G_ZONE) drop[(*nd)++] = p->masked.zone_own;
            p->set |= b, p->local &= ~b;
        } else if (cl) {
            if (ps) { /* LOCAL migrates down: the outer SET's value, the child's prior, masked */
                if (k == G_ZONE) (*nd)--; /* (kept: it is the masked value now) */
                gset_copy(&p->masked, &c->prior, k);
                p->local |= b;
            }
        } else if (csl) {
            if (psl && k == G_ZONE) drop[(*nd)++] = p->masked.zone_own;
            gset_copy(&p->masked, &c->masked, k);
            p->set |= b, p->local |= b;
        }
    }
}

/* the levels above nest level k merged down into level k (RELEASE of savepoint k, k the savepoints left; COMMIT: k 0) */
static void guc_release_to(imdb_session *s, uint32_t k)
{
    struct imdb_gucs *g = s->gs;
    while (g && g->n && g->lv[g->n - 1].at > k) {
        glevel *c = &g->lv[g->n - 1];
        struct imdb_tz *drop[2 * G__N + 2];
        int nd = 0;
        if (g->n >= 2 && g->lv[g->n - 2].at >= k) { /* the level below it: merged into, in order */
            guc_merge(&g->lv[g->n - 2], c, drop, &nd);
            g->n--;
        } else {
            c->at = k; /* none between: relabelled (its state unchanged) */
        }
        for (int i = 0; i < nd; i++) zone_release(s, drop[i]);
    }
}

/* the levels at and above nest level k undone, top first: each group they touched its prior (ROLLBACK TO: k the savepoints
 * held after it, the savepoint's own level undone and left empty; ROLLBACK: k 0) */
static void guc_undo_from(imdb_session *s, uint32_t k)
{
    struct imdb_gucs *g = s->gs;
    while (g && g->n && g->lv[g->n - 1].at >= k) {
        glevel l = g->lv[g->n - 1];
        g->n--;
        gset cur;
        gset_take(s, &cur);
        for (int b = 0; b < G__N; b++)
            if ((l.set | l.local) & (1u << b)) gset_put(s, &l.prior, b);
        zone_release(s, cur.zone_own);
        if ((l.set & l.local) & (1u << G_ZONE)) zone_release(s, l.masked.zone_own);
    }
}

/* the block's end: committed (every level merged down, then level 0: SET kept, LOCAL its prior, SET_LOCAL its masked) or
 * not (every prior back); the levels' memory freed */
static void guc_end(imdb_session *s, bool commit)
{
    struct imdb_gucs *g = s->gs;
    if (!g) return;
    if (!commit) {
        guc_undo_from(s, 0);
    } else {
        guc_release_to(s, 0);
        if (g->n) {
            glevel l = g->lv[0];
            g->n = 0;
            gset cur;
            gset_take(s, &cur);
            for (int b = 0; b < G__N; b++) {
                uint32_t m = 1u << b;
                if ((l.local & m) && !(l.set & m)) gset_put(s, &l.prior, b);
                else if (l.set & l.local & m) gset_put(s, &l.masked, b);
            }
            zone_release(s, cur.zone_own);
            if ((l.set | l.local) & (1u << G_ZONE)) zone_release(s, l.prior.zone_own);
            if ((l.set & l.local) & (1u << G_ZONE)) zone_release(s, l.masked.zone_own);
        }
    }
    imdb_free(g->lv);
    imdb_free(g);
    s->gs = NULL;
}

/* groups m put back to g0 (a SET undone: its new offset zone freed) */
static void gset_undo(imdb_session *s, const gset *g0, uint32_t m)
{
    for (int k = 0; k < G__N; k++)
        if (m & (1u << k)) {
            struct imdb_tz *was = s->zone_own;
            gset_put(s, g0, k);
            zone_release(s, was);
        }
}

/* after a SET of groups m succeeded (g0 the settings before it): inside a block noted (a failed note undoes the SET: it
 * fails whole, never a change a ROLLBACK could not undo); outside one a SET stays and a SET LOCAL is undone with
 * PostgreSQL 14's WARNING (its value checked all the same, as there) */
static int guc_after_set(imdb_session *s, uint32_t m, bool local, bool txn, const gset *g0, imdb_result *r, imdb_err *e)
{
    int rc = IMDB_OK;
    if (txn) {
        if ((rc = guc_note(s, m, local, g0, e))) gset_undo(s, g0, m);
    } else if (local) {
        gset_undo(s, g0, m);
        res_notice(r, true, NULL, "SET LOCAL can only be used in transaction blocks");
    }
    zone_release(s, g0->zone_own); /* a SET TIME ZONE's last offset, held by nothing now */
    return rc;
}

/* s107 (PostgreSQL's RESET and SET ... TO DEFAULT): the groups the name names (all: every one) put back to the session's start
 * values (imdb_session.start), then noted as a SET is (a block's ROLLBACK undoes it); client_encoding's none (UTF8 alone);
 * a read-only name and an unknown one refused as SET refuses them */
static int guc_reset(imdb_session *s, const sql_stmt *st, bool txn, const gset *g0, imdb_result *r, imdb_err *e)
{
    static const char *const ro[] = {"server_version", "server_version_num", "server_encoding", "integer_datetimes",
                                     "in_hot_standby", "max_identifier_length", "is_superuser",
                                     "max_index_keys"}; /* D42 #6 (arrays A1) */
    uint32_t m = st->set_reset == 3 ? (1u << G__N) - 1 : gset_groups(st->set_name); /* 3: RESET ALL */
    if (!m && strcmp(st->set_name, "client_encoding")) {
        for (size_t i = 0; i < sizeof ro / sizeof *ro; i++)
            if (!strcmp(st->set_name, ro[i])) return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "parameter \"%s\" cannot be changed", ro[i]);
        return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_OBJECT, "unrecognized configuration parameter \"%s\"",
                           st->set_name);
    }
    for (int k = 0; k < G__N; k++)
        if (m & (1u << k)) gset_put(s, &s->start, k);
    int rc = guc_after_set(s, m, st->set_local, txn, g0, r, e);
    if (!rc) {
        snprintf(r->status, sizeof r->status, st->set_reset != 2 ? "RESET %s" : "SET %s = DEFAULT", st->set_name);
        if (st->set_reset != 2) snprintf(r->verb, sizeof r->verb, "RESET"); /* PostgreSQL's tag */
    }
    return rc;
}

static int gate_kind(const imdb_session *ss, const sql_stmt *st, imdb_err *e)
{
    if (!ss->role) return imdb_fail(e, IMDB_ERR_PRIVILEGE, "permission denied: this session acts as no role");
    const imdb_role *r = imdb_rcat_by_id(&ss->db->rc, ss->role);
    if (!r || r->dropped_at) /* dropped, or erased since (ERASE ROLE takes a dropped role holding nothing out) */
        return st->kind == ST_ROLLBACK ? IMDB_OK
                                       : imdb_fail(e, IMDB_ERR_PRIVILEGE, "permission denied: this session's role was dropped");
    if (r->attrs & IMDB_RA_SUPERUSER) return IMDB_OK;
    int need = imdb_priv_kind_need(st->kind == ST_EXPLAIN ? st->explained : st->kind);
    if (need == NEED_SUPER || need < 0)
        return imdb_fail(e, IMDB_ERR_PRIVILEGE, "permission denied: this statement needs a superuser");
    if (st->kind == ST_SET && !set_open(st->set_name) && st->set_reset != 3) /* s107: RESET ALL
                                                                                                    * anyone's: its start values */
        return imdb_fail(e, IMDB_ERR_PRIVILEGE, "permission denied: SET %s needs a superuser", st->set_name);
    return IMDB_OK;
}

/* N1e's review: SHOW TABLES and SHOW RETENTION are anyone's (names and columns, as PostgreSQL's catalogs), but a table's
 * live rows, versions, segments and history only where the role may SELECT it (its exact count, polled, would say what
 * each commit wrote): NULL otherwise */
static bool shows_counts(xctx *x, const imdb_table *t)
{
    const imdb_role *r = gate_role(x->ss);
    return !r || (imdb_role_effective(&x->db->rc, r->id, IMDB_OBJ_TABLE, t->s.id) & IMDB_PRIV_SELECT);
}

static void res_put_int_or_null(xctx *x, const imdb_table *t, imdb_result *r, imdb_cell *c, int64_t v)
{
    imdb_value nv = {.type = IMDB_T_INT64, .i = v, .null = !shows_counts(x, t)};
    res_put(r, c, &nv);
}

/* E4: a catalog view (information_schema.V, pg_catalog.pg_indexes; a qualified name, the parser's: no table holds a
 * '.'): its rows built at the statement's read point from the catalog (sql_info.c), read as a row set; once a statement
 * at each read point (on x->vis as NAME@SNAP). Anyone's (PostgreSQL grants information_schema to PUBLIC: no Gate B), its rows
 * what the session's role may see. Never in a view's text, created, expanded or re-bound by replay and VERIFY (vdepth:
 * the auditor's binder knows no catalog view, and a view's rows would follow DDL no dependency notes); never FOR UPDATE;
 * under SERIALIZABLE (not AS OF) refused, the transaction doomed, once DDL committed after the snapshot (the rows are
 * the catalog's shapes now: E3's rule for a table altered since) */
/* E4: a catalog view's row set, held by the statement's outermost context, seen by the context reading it too (its scan
 * finds its rows by its table: rset_of) */
static int catalog_seen(xctx *x, const xrset *rs, imdb_err *e)
{
    if (rset_of(x, rs->t)) return IMDB_OK;
    if (x->nvis >= sizeof x->vis / sizeof *x->vis)
        return imdb_fail(e, IMDB_ERR_LIMIT, "more than %u views in one statement", IMDB_MAX_VIEW_REFS);
    x->vis[x->nvis++] = rs;
    return IMDB_OK;
}

static int read_catalog(xctx *x, const sql_stmt *st, const char *name, imdb_table **out, imdb_err *e)
{
    if (x->vdepth) return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "a view cannot read the catalog view %s", name);
    if (st->for_update) return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "FOR UPDATE of the catalog view %s", name);
    int which = imdb_info_find(name);
    if (!which) return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_TABLE, "no catalog view %s", name);
    uint64_t snap, pend;
    if (snapshot_of(x, st, &snap, &pend, e)) return e->code;
    imdb_txn *tx = &x->ss->txn;
    bool shapes = which != IMDB_INFO_PG_AM && which != IMDB_INFO_PG_SETTINGS && which < IMDB_INFO_PG_COLLATION;
    /* D42 #6 (arrays A1, A2): neither reads the catalog's shapes (constants, the session's); psql4: its views neither
     * (constants: pg_collation's rows, the others none) */
    if (shapes && (!x->probe || x->dpar) && !st->has_asof && tx->open && tx->iso == IMDB_ISO_SERIALIZABLE &&
        x->db->last_ddl > ser_snap(x, tx)) {
        x_doom(x, tx, "the catalog changed after this SERIALIZABLE transaction's snapshot");
        return imdb_fail(e, IMDB_ERR_CONFLICT, "the catalog changed after this SERIALIZABLE transaction's snapshot (%s); "
                         "retry the transaction", name);
    }
    /* once a statement at a read point, whatever nested runs read it (a correlated subquery runs once an outer row: one
     * build, not one a run): built and kept by the statement's outermost context (o), its row set named NAME@SNAP (no
     * plain name matches it, so read_table's lookup by name never finds it; an AS OF a row set of its own). A bind-only
     * pass builds its columns alone where it runs (no row set without rows ever stands in the statement's) */
    xctx *o = x->probe ? x : x->root ? x->root : x;
    char key[sizeof ((xrset *)0)->name];
    if (snprintf(key, sizeof key, "%s@%llu", name, (unsigned long long)snap) >= (int)sizeof key)
        return imdb_fail(e, IMDB_ERR_STATE, "a catalog view's row set name past its room");
    for (int i = (int)o->nvis - 1; i >= 0; i--)
        if (!strcmp(o->vis[i]->name, key)) {
            *out = o->vis[i]->t;
            return catalog_seen(x, o->vis[i], e);
        }
    if (o->nvown >= IMDB_MAX_VIEW_REFS || o->nvis >= sizeof o->vis / sizeof *o->vis)
        return imdb_fail(e, IMDB_ERR_LIMIT, "more than %u views in one statement", IMDB_MAX_VIEW_REFS);
    xrset *rs = xalloc(o, sizeof *rs, e);
    if (!rs) return e->code;
    imdb_result_init(&rs->r);
    o->vown[o->nvown++] = rs; /* o's xfree frees its result from here on */
    memcpy(rs->name, key, sizeof key);
    if (imdb_info_build(x->db, which, snap, gate_role(x->ss), x->ss, !x->probe, &rs->r, e) || rset_table(o, rs, e)) return e->code;
    for (uint16_t c = 0; c < rs->t->s.ncols; c++) /* psql4: its oid columns (oid_lit: c.oid = '16394') */
        if (imdb_info_oid_col(which, c)) rs->t->s.cols[c].flags |= IMDB_COL_PGOID;
    snprintf(rs->t->s.name, sizeof rs->t->s.name, "%s", name); /* its messages' name (the key's the row set's) */
    o->vis[o->nvis++] = rs;
    *out = rs->t;
    return catalog_seen(x, rs, e);
}

/* psql4: the session's search_path holds public (path_canon's list: "$user", public and pg_catalog alone, so its text holds
 * the word public only as that element), where every relation of imagedb's lives: PostgreSQL's visibility of a relation
 * by name, which pg_table_is_visible answers and a pretty definition's (pg_get_indexdef's, pg_get_constraintdef's) relation
 * names follow (generate_relation_name: qualified when the path does not find it) */
static bool path_public(const xctx *x)
{
    const char *path = x->ss->pas[PAS_PATH][0] ? x->ss->pas[PAS_PATH] : pas_def[PAS_PATH].dflt;
    return strstr(path, "public") != NULL;
}

/* psql4: an OID relation name's visibility (pg_table_is_visible): public on the path, and not hidden by a pg_catalog
 * relation of its name (PostgreSQL searches pg_catalog first unless the path names it after public: a table called pg_class
 * is public.pg_class alone; imagedb's catalog views and PostgreSQL's bootstrap relations it knows are the ones that hide) */
static bool rel_visible(const xctx *x, const char *name)
{
    if (!path_public(x)) return false;
    char cv[IMDB_MAX_IDENT + 48];
    snprintf(cv, sizeof cv, "pg_catalog.%s", name);
    if (!imdb_pg_catalog_rel(name) && !imdb_info_find(cv)) return true;
    const char *path = x->ss->pas[PAS_PATH][0] ? x->ss->pas[PAS_PATH] : pas_def[PAS_PATH].dflt;
    const char *pc = strstr(path, "pg_catalog"), *pu = strstr(path, "public");
    return pc && pu && pu < pc; /* pg_catalog named after public: public's first */
}

/* D42 #6 (arrays A5): the evaluator's catalog function (imdb_xenv.catfn): pg_get_indexdef(oid [, column, pretty]) at the
 * read point the statement's catalog views take (snapshot_of: AS OF too), under their SERIALIZABLE rule (the indexes are
 * the table's last shape's, as pg_index's); the table written public.t unless pretty and the session's search_path holds
 * public (PostgreSQL's generate_relation_name: pretty qualifies a relation its path does not find). Its text into the
 * statement's arena; NULL where the OID names no index there (PostgreSQL's). psql4: and pg_table_is_visible,
 * pg_relation_is_publishable, pg_get_constraintdef, format_type, x::regclass::text and x::regtype::text, each so */
static int xenv_catfn(void *ctx, uint8_t fn, const imdb_xval *a, uint8_t nargs, imdb_xval *out, imdb_err *e)
{
    xctx *x = ctx;
    if ((fn != FN_PG_GET_INDEXDEF && (fn < FN_PG_TABLE_IS_VISIBLE || fn > FN_REGTYPE_TEXT)) || !x->st)
        return imdb_fail(e, IMDB_ERR_STATE, "an unknown catalog function");
    if (a[0].i < INT64_MIN || a[0].i > INT64_MAX) { /* (a SUM's wide INT64): no OID */
        out->null = true;
        return IMDB_OK;
    }
    uint64_t snap, pend;
    if (snapshot_of(x, x->st, &snap, &pend, e)) return e->code;
    imdb_txn *tx = &x->ss->txn;
    if (!x->st->has_asof && tx->open && tx->iso == IMDB_ISO_SERIALIZABLE && x->db->last_ddl > ser_snap(x, tx)) {
        x_doom(x, tx, "the catalog changed after this SERIALIZABLE transaction's snapshot");
        return imdb_fail(e, IMDB_ERR_CONFLICT, "the catalog changed after this SERIALIZABLE transaction's snapshot "
                                               "(%s); retry the transaction", fn == FN_PG_GET_INDEXDEF ? "pg_get_indexdef"
                                               : fn == FN_REGCLASS_TEXT ? "::regclass" : fn == FN_REGTYPE_TEXT ? "::regtype"
                                               : "a catalog function");
    }
    if (fn == FN_PG_TABLE_IS_VISIBLE || fn == FN_PG_RELATION_IS_PUBLISHABLE) { /* psql4: NULL for no relation (PostgreSQL's) */
        char kind = 0, name[IMDB_MAX_IDENT + 32];
        if (imdb_pg_rel_of(x->db, snap, (int64_t)a[0].i, &kind, name, e)) return e->code;
        if (!kind) out->null = true;
        /* PostgreSQL's is_publishable_class: a permanent table of a user's (every table of imagedb's), no other relation */
        else out->i = fn == FN_PG_TABLE_IS_VISIBLE ? rel_visible(x, name) : kind == 'r';
        return IMDB_OK;
    }
    bool pretty = fn == FN_PG_GET_INDEXDEF ? nargs == 3 && a[2].i : nargs == 2 && a[1].i;
    bool qualify = !pretty || !path_public(x);
    imdb_buf b;
    imdb_buf_init(&b);
    bool found = false;
    int rc = IMDB_OK;
    if (fn == FN_PG_GET_INDEXDEF) {
        int64_t col = 0;
        if (nargs == 3) col = a[1].i < INT64_MIN ? INT64_MIN : a[1].i > INT64_MAX ? INT64_MAX : (int64_t)a[1].i;
        rc = imdb_pg_indexdef(x->db, snap, (int64_t)a[0].i, col, qualify, &b, &found, e);
    } else if (fn == FN_PG_GET_CONSTRAINTDEF) { /* psql4: an FK's parent qualified as generate_relation_name does: when the
                                                 * path does not find it, pretty or not (PostgreSQL's FK text) */
        rc = imdb_pg_constraintdef(x->db, snap, (int64_t)a[0].i, !path_public(x), &b, &found, e);
    } else if (fn == FN_FORMAT_TYPE) { /* psql4: "???" for an OID of no type (PostgreSQL's) */
        int64_t tm = a[1].i < INT32_MIN ? INT32_MIN : a[1].i > INT32_MAX ? INT32_MAX : (int64_t)a[1].i;
        rc = imdb_pg_format_type(x->db, snap, (int64_t)a[0].i, tm, !path_public(x), &b, &found, e);
        if (!rc && !found) {
            imdb_buf_put(&b, "???", 3);
            found = true;
            rc = imdb_buf_check(&b, e);
        }
    } else if (fn == FN_REGCLASS_TEXT) { /* psql4: regclassout: the name (quoted as quote_identifier does; public. when the
                                          * path does not find it), the OID's digits for no relation (PostgreSQL's) */
        char kind = 0, name[IMDB_MAX_IDENT + 32];
        rc = imdb_pg_rel_of(x->db, snap, (int64_t)a[0].i, &kind, name, e);
        const char *cat = !rc && !kind ? imdb_pg_catalog_rel_name((int64_t)a[0].i) : NULL;
        if (!rc && kind) {
            if (!rel_visible(x, name)) imdb_buf_put(&b, "public.", 7);
            imdb_pg_quote_ident(&b, name);
        } else if (cat) { /* a bootstrap relation's ('pg_class'::regclass::text: pg_class; pg_catalog is on every path) */
            imdb_buf_put_str(&b, cat);
        } else if (!rc) {
            char d[24];
            int dl = a[0].i ? snprintf(d, sizeof d, "%lld", (long long)a[0].i) : snprintf(d, sizeof d, "-"); /* OID 0: - */
            imdb_buf_put(&b, d, (size_t)dl);
        }
        found = true;
        if (!rc) rc = imdb_buf_check(&b, e);
    } else { /* FN_REGTYPE_TEXT, psql4: regtypeout: format_type's spelling without a typmod; the digits for no type */
        rc = imdb_pg_format_type(x->db, snap, (int64_t)a[0].i, INT64_MIN, !path_public(x), &b, &found, e); /* (no typmod given) */
        if (!rc && !found) {
            char d[24];
            int dl = a[0].i ? snprintf(d, sizeof d, "%lld", (long long)a[0].i) : snprintf(d, sizeof d, "-"); /* OID 0: - */
            imdb_buf_put(&b, d, (size_t)dl);
            found = true;
            rc = imdb_buf_check(&b, e);
        }
    }
    if (!rc && !found) out->null = true;
    if (!rc && found) {
        uint8_t *p = imdb_xarena_alloc(x->env.arena, b.len, e); /* (a definition: well under IMDB_MAX_TEXT) */
        if (!p) rc = e->code;
        else {
            if (b.len) memcpy(p, b.p, b.len);
            out->s = p;
            out->len = (uint32_t)b.len;
        }
    }
    imdb_buf_free(&b);
    return rc;
}

static int read_table(xctx *x, const sql_stmt *st, const char *name, imdb_table **out, imdb_err *e)
{
    for (int i = (int)x->nvis - 1; i >= 0; i--) /* P2 S4: a row set by its name first, the latest made (WITH shadows) */
        if (!strcmp(x->vis[i]->name, name)) {
            *out = x->vis[i]->t;
            return IMDB_OK;
        }
    if (strchr(name, '.')) return read_catalog(x, st, name, out, e); /* E4 */
    uint64_t snap, pend;
    if (snapshot_of(x, st, &snap, &pend, e)) return e->code;
    imdb_table *t = imdb_table_at(x->db, name, snap);
    imdb_view *v = t ? NULL : imdb_view_at(x->db, name, snap);
    if (!t && !v && !(t = imdb_table_by_name(x->db, name))) v = imdb_view_by_name(x->db, name);
    imdb_txn *tx = &x->ss->txn;
    if (v && (!x->probe || x->dpar) && !st->has_asof && tx->open && tx->iso == IMDB_ISO_SERIALIZABLE && v->created_at > ser_snap(x, tx)) {
        /* E3: a SERIALIZABLE transaction reads its snapshot's catalog: a view made after it (the live one) is not there */
        x_doom(x, tx, "a view this SERIALIZABLE transaction reads was created after its snapshot");
        return imdb_fail(e, IMDB_ERR_CONFLICT, "view %s was created after this SERIALIZABLE transaction's snapshot; retry "
                         "the transaction", v->name);
    }
    if (v && gate_read(x, st, IMDB_OBJ_VIEW, v->id, name, e)) return e->code; /* N1e: Gate B */
    if (v) return expand_view(x, st, v, out, e);
    if (!t) return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_TABLE, "no table %s", name);
    if (gate_read(x, st, IMDB_OBJ_TABLE, t->s.id, name, e)) return e->code; /* N1e: Gate B (the object at the snapshot) */
    deps_note(x, IMDB_VIEWDEP_TABLE, t->s.id);
    *out = t;
    return IMDB_OK;
}

/* P2 S7: a write's target not a table: a view says so (a view is read only: its rows are its query's) */
static int no_table(xctx *x, const char *name, imdb_err *e)
{
    if (imdb_view_by_name(x->db, name))
        return imdb_fail(e, IMDB_ERR_INVALID, "%s is a view: it is read only (write the tables it reads)", name);
    return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_TABLE, "no table %s", name);
}

/* ---- P2 S7: CREATE VIEW, DROP VIEW, SHOW VIEWS; replay's re-bind (design.md §5, Views) --------------------------- */

/* a view's query: `*` nowhere but in an EXISTS's own list (a view's columns, and every row set it reads, stay what its
 * creation saw, as PostgreSQL's expansion at creation keeps them), no FOR UPDATE, no AS OF (a view reads at its
 * reader's snapshot) */
static int view_shape(const sql_stmt *s, bool exists, imdb_err *e)
{
    if (s->star && !exists)
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "a view's query names its columns (an EXISTS's aside): write them "
                                                  "instead of *");
    if (s->for_update) return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "FOR UPDATE in a view's query");
    if (s->has_asof)
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "AS OF in a view's query: a view reads at its reader's snapshot");
    for (uint8_t i = 0; i < s->nsub; i++)
        if (view_shape(s->sub[i], !s->sub_name[i][0] && sub_exists(s, i), e)) return e->code;
    for (uint8_t i = 0; i < s->narm; i++)
        if (view_shape(s->arm[i], false, e)) return e->code;
    return IMDB_OK;
}

static int cmp_viewdep(const void *a, const void *b)
{
    const imdb_viewdep *x = a, *y = b;
    return imdb_viewdep_less(x, y) ? -1 : imdb_viewdep_less(y, x) ? 1 : 0;
}

/* s100: the first front-end form a statement took (st->pgx), named as its refusal names it; NULL for none */
static const char *pgx_form(uint16_t pgx)
{
    return pgx & PGX_OPERATOR ? "OPERATOR(...) operator" /* psql4: before ~'s own, which it holds */
         : pgx & PGX_QUOTED ? "quoted identifier (\"x\")"
         : pgx & PGX_QCALL  ? "pg_catalog.f(...) call"
         : pgx & PGX_REGEX  ? "regular expression operator (~, ~*, !~, !~*)"
         : pgx & PGX_SCHEMAS ? "current_schemas(...) (= ANY or a subscript)"
         : pgx & PGX_SERIES ? "generate_series(...) in FROM" /* D42 #6 */
         : pgx & PGX_BITAND ? "& operator" /* D42 #6 (arrays A4) */
         : pgx & PGX_INDEXDEF ? "pg_get_indexdef(...) call" /* (arrays A5) */
         : pgx & PGX_TRIM ? "TRIM(... FROM ...) or two-argument trim, ltrim or rtrim" /* (pgjdbc's getIndexInfo) */
         : pgx & PGX_ARRAY ? "array subscript (a[i])" /* D42 #6 (catalog arrays, stage 1) */
         : pgx & PGX_COLLATE ? "COLLATE"
         : pgx & PGX_CATFN ? "pg_table_is_visible, pg_relation_is_publishable, format_type or pg_get_constraintdef "
                             "call or x::regclass::text"
                            : NULL;
}

/* E4: a view's text in format 1's grammar alone: no FROM item written schema.name or aliased without AS (the auditor's
 * binder and a format-1 binary re-bind every logged view text; neither reads them: README, Catalog views). CREATE
 * VIEW's probe and the re-bind of replay and VERIFY both pass here, so neither path takes a text the other refuses */
static int view_text_plain(const sql_stmt *s, imdb_err *e)
{
    if (s->njstep) /* N (s91): the CREATE's and the re-bind's */
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "a view's query joins two relations at most (format 1's binders read two)");
    if (s->bcomment) /* s89 (M5): its text read whole at the re-bind (the CREATE refuses one inside its body first) */
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "a view's query holds no /* */ comment (format 1's binders read none)");
    if (s->s89_call) /* s89 (C): the re-bind's, as the CREATE's */
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "a view's query calls no current_schema, current_database or version, nor pg_get_expr (format 1's binders know none)");
    if (s->dcast) /* s97 (D40 #20): the re-bind's, as the CREATE's */
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "a view's query holds no :: cast (format 1's binders read none: CAST(x AS type))");
    if (s->pgx) /* s100: the re-bind's, as the CREATE's */
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "a view's query holds no %s (format 1's binders read none)", pgx_form(s->pgx));
    if (s->from_ext)
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "a view's query names its tables unqualified (t, not public.t) and its "
                                                  "aliases with AS (FROM t AS x)");
    for (uint8_t i = 0; i < s->nsub; i++)
        if (view_text_plain(s->sub[i], e)) return e->code;
    for (uint8_t i = 0; i < s->narm; i++)
        if (view_text_plain(s->arm[i], e)) return e->code;
    return IMDB_OK;
}

/* the bind-only pass over a view's query q (x->sql its text): its result typed, nothing read, the tables and views it
 * names noted in *deps, sorted */
static bool g_view_unchecked; /* tests: a CREATE VIEW past the 64-column join rule taken (a forged log's view) */

static int view_probe(xctx *x, const sql_stmt *q, imdb_result *pr, xdeps *deps, imdb_err *e)
{
    if (view_text_plain(q, e)) return e->code;
    memset(deps, 0, sizeof *deps);
    xdeps *deps0 = x->deps;
    uint8_t vd0 = x->vdepth;
    bool vb0 = x->vbind;
    x->vbind = !g_view_unchecked; /* N slice 2a (the tests' knob: a view past the rule, as a forged log holds one) */
    x->deps = deps;
    x->vdepth = 1; /* the view itself is a level: a statement reading it expands one deeper than its creation does */
    int rc = run_nested(x, q, pr, NEST_TPROBE, NULL, NULL, NULL, NULL, e);
    x->vbind = vb0;
    x->vdepth = vd0;
    x->deps = deps0;
    if (rc) return rc;
    if (deps->over)
        return imdb_fail(e, IMDB_ERR_LIMIT, "a view's query names more than %u tables and views", IMDB_MAX_VIEW_DEPS);
    qsort(deps->d, deps->n, sizeof *deps->d, cmp_viewdep);
    return IMDB_OK;
}

static int exec_create_view(xctx *x, const sql_stmt *st, imdb_result *r, imdb_err *e)
{
    const sql_stmt *q = st->src;
    if (!q || view_shape(q, false, e)) return q ? e->code : imdb_fail(e, IMDB_ERR_STATE, "CREATE VIEW without its query");
    if (st->body_len > IMDB_MAX_VIEW_TEXT)
        return imdb_fail(e, IMDB_ERR_LIMIT, "a view's query of more than %u bytes", IMDB_MAX_VIEW_TEXT);
    const sql_stmt *core = q;
    while (core->narm) core = core->arm[0]; /* a set operation's first arm names its columns */
    for (uint16_t i = 0; !st->nset && i < core->nitems; i++) {
        const sql_item *it = &core->items[i];
        if (!it->alias[0] && (it->expr || it->agg || !it->col[0])) /* the engines name an expression differently */
            return imdb_fail(e, IMDB_ERR_INVALID, "view %s: its column %u is an expression: name it (AS name) or give "
                             "the view a column list", st->table, i + 1);
    }
    imdb_result pr;
    imdb_result_init(&pr);
    xdeps *deps = xalloc(x, sizeof *deps, e);
    int rc = deps ? view_probe(x, q, &pr, deps, e) : e->code;
    if (!rc && st->nset && st->nset != pr.ncols)
        rc = imdb_fail(e, IMDB_ERR_INVALID, "view %s names %u columns, its query yields %u", st->table, st->nset, pr.ncols);
    for (uint16_t c = 0; !rc && c < pr.ncols; c++) {
        const char *nm = st->nset ? st->set_cols[c] : pr.names[c];
        if (!imdb_ident_valid(nm, strlen(nm)))
            rc = imdb_fail(e, IMDB_ERR_INVALID, "view %s: its column %u needs a name (AS name)", st->table, c + 1);
        else if (!pr.ctype[c])
            rc = imdb_fail(e, IMDB_ERR_INVALID, "view %s: its column %s has no type: CAST it", st->table, nm);
        else if (pr.ctype[c] == IMDB_T_DECIMAL && pr.cscale[c] > IMDB_DEC_MAX_DIGITS) /* F3e: a row set's 38 */
            rc = imdb_fail(e, IMDB_ERR_LIMIT, "view %s: its DECIMAL %s has more than 38 places: CAST it", st->table, nm);
        for (uint16_t d = 0; !rc && d < c; d++)
            if (!strcmp(nm, st->nset ? st->set_cols[d] : pr.names[d]))
                rc = imdb_fail(e, IMDB_ERR_INVALID, "view %s names two columns %s", st->table, nm);
    }
    imdb_viewdef *def = rc ? NULL : imdb_alloc(sizeof *def, e);
    if (!rc && !def) rc = e->code;
    if (!rc) {
        def->ncols = pr.ncols;
        def->ndeps = deps->n;
        def->text_len = st->body_len;
        snprintf(def->name, sizeof def->name, "%s", st->table);
        if (!(def->cols = imdb_alloc_array(pr.ncols ? pr.ncols : 1, sizeof *def->cols, e)) ||
            (deps->n && !(def->deps = imdb_alloc_array(deps->n, sizeof *def->deps, e))) ||
            !(def->text = imdb_alloc((size_t)st->body_len + 1, e)))
            rc = e->code;
    }
    if (!rc) {
        for (uint16_t c = 0; c < pr.ncols; c++) {
            snprintf(def->cols[c].name, sizeof def->cols[c].name, "%s", st->nset ? st->set_cols[c] : pr.names[c]);
            def->cols[c].type = pr.ctype[c];
            def->cols[c].scale = pr.ctype[c] == IMDB_T_DECIMAL ? pr.cscale[c] : 0;
            def->cols[c].eid = pr.ctype[c] == IMDB_T_ENUM || pr.ctype[c] == IMDB_T_CHAR ? pr.ceid[c] : 0; /* F3g; format 2: a CHAR's n */
        }
        if (deps->n) memcpy(def->deps, deps->d, deps->n * sizeof *def->deps);
        memcpy(def->text, x->sql + st->body_off, st->body_len);
    }
    imdb_result_free(&pr);
    if (rc) {
        imdb_viewdef_free(def);
        return rc;
    }
    if ((rc = imdb_create_view(x->db, def, e))) return rc; /* it takes def, a failure's too */
    snprintf(r->status, sizeof r->status, "CREATE VIEW %s", st->table);
    return IMDB_OK;
}

/* s89 (M4): the other relation a name holds, PostgreSQL's one name space of tables, views, sequences and indexes (imagedb's
 * indexes have their own, asked too: s89/pgdrop2.out), NULL for none; want the DROP's own kind's word */
static const char *other_rel(imdb_db *db, const char *nm, const char *want)
{
    if (strcmp(want, "table") && imdb_table_by_name(db, nm)) return "TABLE";
    if (strcmp(want, "view") && imdb_view_by_name(db, nm)) return "VIEW";
    if (strcmp(want, "sequence") && imdb_seq_by_name(db, nm)) return "SEQUENCE";
    if (strcmp(want, "index") && imdb_index_find(db, nm, NULL)) return "INDEX";
    return NULL;
}

/* s89 (M4): a DROP's name another kind holds: PostgreSQL's refusal even under IF EXISTS ("ix" is not a table) */
static int not_a(imdb_db *db, const char *nm, const char *want, imdb_err *e)
{
    const char *o = other_rel(db, nm, want);
    return o ? imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_WRONG_OBJECT_TYPE, "\"%s\" is not %s %s: DROP %s drops it", nm, want[0] == 'i' ? "an" : "a", want, o) : IMDB_OK;
}

/* s89 (M4): does table c reference table pid
 by a FOREIGN KEY (a self-reference goes with its table) */
static bool fk_refs(const imdb_table *c, uint32_t pid)
{
    if (c->s.id == pid) return false;
    for (uint16_t i = 0; i < c->hist.nfk; i++)
        if (c->hist.fk[i].parent == pid) return true;
    return false;
}

/* s89 (M4): the names a DROP TABLE or VIEW names, a list's or st->table alone */
static const char *drop_name(const sql_stmt *st, uint8_t i) { return st->dnames ? st->dnames[i] : st->table; }

/* between two drops of one statement (op 19 and op 21 each alone in its commit): the first's commit, maintenance as after
 * a statement, the next's transaction (COPY ... BATCH's way) */
static int drop_next(xctx *x, imdb_err *e)
{
    if (imdb_commit(x->db, e)) return e->code;
    imdb_err em = {0};
    if (!x->db->in_txn && !x->db->active) imdb_maintain(x->db, &em);
    return imdb_begin(x->db, e);
}

/* s89 (M4, P1): a statement that commits as it goes (a DROP list, CASCADE's dependents, CREATE TABLE's UNIQUEs): what it
 * made, in order, and how much of that is committed. A drop or index pends until the next commit (dnext), so a failed
 * commit never lists the one it was committing; a failure says only what committed before it (COPY ... BATCH's way) */
typedef struct {
    char s[200];   /* "view pv2, foreign key ch_pid_fkey, table a" */
    size_t n, ncom; /* the bytes written, and the committed prefix's */
    uint16_t k;    /* the entries made (pending or committed) */
    bool cut, ccut; /* a name past the room ("...") in all, in the committed prefix */
} dlog;

static void dlog_add(dlog *d, const char *kind, const char *name)
{
    d->k++;
    if (d->cut) return;
    int w = snprintf(d->s + d->n, sizeof d->s - d->n, "%s%s %s", d->n ? ", " : "", kind, name);
    if (w < 0 || (size_t)w >= sizeof d->s - d->n) {
        d->s[d->n] = 0; /* the entry left out whole */
        d->cut = true;
        return;
    }
    d->n += (size_t)w;
}

/* the commit before the next drop: everything made so far is then committed */
static int dnext(xctx *x, dlog *d, imdb_err *e)
{
    if (drop_next(x, e)) return e->code;
    d->ncom = d->n;
    d->ccut = d->cut;
    return IMDB_OK;
}

/* a failure part way: its message, then what committed before it (nothing: the bare error) */
static int dlog_fail(imdb_err *e, const dlog *d)
{
    if (!d->ncom && !d->ccut) return e->code;
    return imdb_err_rewrite(e, "%s; committed before it: %.*s%s", e->msg, (int)d->ncom, d->s, d->ccut ? ", ..." : ""); /* (L1: its condition kept) */
}

/* s89 (M4): the status line, "DROP TABLE a, b" of the names dropped ("DROP TABLE" alone when IF EXISTS skipped each) */
static void drop_status(imdb_result *r, const char *verb, const char *const *names, uint8_t n)
{
    size_t at = (size_t)snprintf(r->status, sizeof r->status, "%s", verb);
    for (uint8_t i = 0; i < n && at < sizeof r->status; i++)
        at += (size_t)snprintf(r->status + at, sizeof r->status - at, "%s%s", i ? ", " : " ", names[i]);
}

/* s89 (P1): a CREATE TABLE's UNIQUE constraints as index definitions over st->schema, each checked by imdb_index_check (the
 * one function CREATE INDEX asks) before the table commits: its name the CONSTRAINT's or PostgreSQL's t_a_b_key (1, 2, ...
 * after it while an index, or an earlier one of this statement, holds the name); two of one name refused */
static int uniq_defs(xctx *x, const sql_stmt *st, imdb_index_def *d, const char *kname, imdb_err *e)
{
    for (uint8_t u = 0; u < st->nuniq; u++) {
        /* f2keys K1 (format 2): the CREATE's key is named first (PostgreSQL's): a UNIQUE given its name, or the table's, a
         * relation's (42P07); one to choose passes it and every relation (KEYSP.md k1o) */
        const char *given = st->uniq[u].name;
        if (given[0] && x->db->log_format >= 2 && (!strcmp(given, kname) || !strcmp(given, st->schema.name)))
            return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DUPLICATE_TABLE, "relation \"%s\" already exists", given);
        for (uint8_t i = 0; given[0] && x->db->log_format >= 2 && i < st->nchecks + st->nfks; i++) /* f2keys K2: one name space */
            if (!strcmp(given, i < st->nchecks ? st->checks[i].name : st->fks[i - st->nchecks].name))
                return imdb_fail_c(e, IMDB_ERR_CONSTRAINT, IMDB_COND_DUPLICATE_OBJECT, "constraint \"%s\" for relation \"%s\" already exists",
                                   given, st->schema.name);
        const sql_uniq *q = &st->uniq[u];
        memset(&d[u], 0, sizeof d[u]);
        d[u].flags = IMDB_INDEX_UNIQUE | (x->db->log_format >= 2 ? IMDB_INDEX_CONSTRAINT : 0u); /* f2keys K2: format 2's mark */
        d[u].ncols = q->ncols;
        for (uint8_t c = 0; c < q->ncols; c++) d[u].cols[c] = (uint16_t)imdb_schema_col(&st->schema, q->cols[c]);
        if (q->name[0]) {
            snprintf(d[u].name, sizeof d[u].name, "%s", q->name);
        } else {
            char nm[(IMDB_MAX_INDEX_COLS + 1) * (IMDB_MAX_IDENT + 1) + 16]; /* room for any; the parse bound its length */
            size_t at = (size_t)snprintf(nm, sizeof nm, "%s", st->schema.name);
            for (uint8_t c = 0; c < q->ncols; c++) at += (size_t)snprintf(nm + at, sizeof nm - at, "_%s", q->cols[c]);
            for (unsigned k = 0;; k++) {
                if (k) snprintf(nm + at, sizeof nm - at, "_key%u", k);
                else snprintf(nm + at, sizeof nm - at, "_key");
                if (strlen(nm) > IMDB_MAX_IDENT || k > 99)
                    return imdb_fail(e, IMDB_ERR_LIMIT, "a UNIQUE constraint's own name past %u bytes: name it (CONSTRAINT name UNIQUE)", IMDB_MAX_IDENT);
                bool held = imdb_index_find(x->db, nm, NULL) != NULL;
                if (x->db->log_format >= 2) held = held || !strcmp(nm, kname) || imdb_relation_named(x->db, nm); /* f2keys K1 */
                for (uint8_t v = 0; v < u && !held; v++) held = !strcmp(d[v].name, nm);
                if (!held) break;
            }
            memcpy(d[u].name, nm, strlen(nm) + 1);
        }
        for (uint8_t v = 0; v < u; v++)
            if (!strcmp(d[v].name, d[u].name)) return imdb_fail(e, IMDB_ERR_INVALID, "two UNIQUE constraints named %s", d[u].name);
        if (imdb_index_check(x->db, &st->schema, &d[u], e)) return e->code;
    }
    return IMDB_OK;
}

/* f2keys K1 (format 2, at the statement's entry): a CREATE's key named as PostgreSQL 14 names it (KEYSP.md): a given name a
 * relation holds, the table's own among them, 42P07, one of the statement's CHECKs or FOREIGN KEYs holds 42710; else its
 * choice past every relation, every table's CHECK and FOREIGN KEY and the statement's own CHECKs (PostgreSQL makes them
 * before the key's index, its FOREIGN KEYs after: one of those named as the choice 42710). The name goes to op 40 unless it
 * is the default (imdb_create_table_key_name) */
static int create_key_name(xctx *x, const sql_stmt *st, char out[IMDB_MAX_IDENT + 1], imdb_err *e)
{
    const char *tn = st->schema.name;
    char ck[IMDB_MAX_CHECKS][IMDB_MAX_IDENT + 1];
    uint16_t nck = 0;
    for (uint8_t i = 0; i < st->nchecks; i++)
        if (st->checks[i].name[0]) snprintf(ck[nck++], sizeof ck[0], "%s", st->checks[i].name);
    if (st->pk_cname[0]) {
        if (!strcmp(st->pk_cname, tn) || imdb_relation_named(x->db, st->pk_cname))
            return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DUPLICATE_TABLE, "relation \"%s\" already exists", st->pk_cname);
        for (uint16_t i = 0; i < nck; i++)
            if (!strcmp(ck[i], st->pk_cname))
                return imdb_fail_c(e, IMDB_ERR_CONSTRAINT, IMDB_COND_DUPLICATE_OBJECT, "constraint \"%s\" for relation \"%s\" already exists",
                                   st->pk_cname, tn);
        snprintf(out, IMDB_MAX_IDENT + 1, "%s", st->pk_cname);
    } else {
        imdb_key_choose_name(x->db, tn, (const char(*)[IMDB_MAX_IDENT + 1])ck, nck, out);
    }
    for (uint8_t i = 0; i < st->nfks; i++)
        if (st->fks[i].name[0] && !strcmp(st->fks[i].name, out))
            return imdb_fail_c(e, IMDB_ERR_CONSTRAINT, IMDB_COND_DUPLICATE_OBJECT, "constraint \"%s\" for relation \"%s\" already exists", out, tn);
    return IMDB_OK;
}

/* s89 (P1): the indexes uniq_defs made, each after the commit before it (op 14 alone in its commit: format 1; PostgreSQL's in
 * the CREATE's transaction); one failing says what committed before it (dlog) */
static int create_uniques(xctx *x, const sql_stmt *st, const imdb_index_def *d, imdb_err *e)
{
    imdb_table *t = imdb_table_by_name(x->db, st->schema.name);
    if (!t) return imdb_fail(e, IMDB_ERR_STATE, "table %s not found after its CREATE", st->schema.name);
    dlog dl = {0};
    dlog_add(&dl, "table", t->s.name); /* the CREATE's own, pending */
    for (uint8_t u = 0; u < st->nuniq; u++) {
        if (dnext(x, &dl, e) || imdb_create_index(x->db, t, &d[u], e)) return dlog_fail(e, &dl);
        dlog_add(&dl, "index", d[u].name);
    }
    return dl.ncom && dnext(x, &dl, e) ? dlog_fail(e, &dl) : IMDB_OK; /* the last index's commit here (exec_drop_tables') */
}

/* s89 (M4): a live view naming view id, apart from those this statement dropped already (gone, by index into db->views): a
 * drop is pending until the next commit installs it, so the view still looks live to imdb_view_dependent */
static const imdb_view *view_named_by(const imdb_db *db, uint32_t id, const uint8_t *gone)
{
    for (uint32_t i = 0; i < db->nviews; i++) {
        const imdb_view *w = &db->views[i];
        if (w->dropped_at || !w->def || (gone && gone[i])) continue;
        for (uint16_t d = 0; d < w->def->ndeps; d++)
            if (w->def->deps[d].kind == IMDB_VIEWDEP_VIEW && w->def->deps[d].id == id) return w;
    }
    return NULL;
}

/* s97 (D40 #27): a cascade's objects for PostgreSQL's NOTICE (reportDependentObjects): one is named in the message ("drop
 * cascades to view v"), several counted there and listed in its DETAIL, a line each ("drop cascades to constraint c_fkey on
 * table c"), in the order dropped */
typedef struct cnote {
    const char *verb; /* "drop", "truncate" */
    char first[2 * IMDB_MAX_IDENT + 40];
    imdb_buf det;     /* the DETAIL's lines (past 1 KiB not grown: res_notice cuts there) */
    uint32_t n;
} cnote;

static void cnote_add(cnote *cn, const char *kind, const char *name, const char *table)
{
    char one[sizeof cn->first];
    if (table) snprintf(one, sizeof one, "%s %s on table %s", kind, name, table);
    else snprintf(one, sizeof one, "%s %s", kind, name);
    if (!cn->n++) memcpy(cn->first, one, sizeof one);
    if (cn->det.len < 1024) imdb_buf_printf(&cn->det, "%s%s cascades to %s", cn->det.len ? "\n" : "", cn->verb, one);
}

static void cnote_send(cnote *cn, imdb_result *r)
{
    if (!cn->n) return;
    if (cn->n == 1) {
        res_notice(r, false, NULL, "%s cascades to %s", cn->verb, cn->first);
        return;
    }
    imdb_buf_put_u8(&cn->det, 0);
    if (!cn->det.err) res_notice(r, false, (const char *)cn->det.p, "%s cascades to %u other objects", cn->verb, cn->n);
}

/* s89 (M4): CASCADE's dependents, PostgreSQL's
 (s89/pgdrop.out: a referencing FOREIGN KEY and a view go, the child table
 * stays): every live view naming a listed table or view (tables[] and views[]), closed over the views naming those, dropped
 * dependents first (op 21 each); then every FOREIGN KEY of a table outside tables[] that references one in it (op 22's DROP
 * CONSTRAINT each); each its own commit (dl: this statement's drops and commits). PostgreSQL's NOTICE not sent */
static int drop_dependents(xctx *x, imdb_table *const *tables, uint8_t nt, imdb_view *const *views, uint8_t nv, dlog *dl, imdb_result *r,
                           imdb_err *e)
{
    imdb_db *db = x->db;
    uint8_t *mark = db->nviews ? imdb_alloc_array(db->nviews, 1, e) : NULL; /* 1: in the cascade (2: listed itself; 3: gone) */
    if (db->nviews && !mark) return e->code;
    uint8_t *gone = db->nviews ? imdb_alloc_array(db->nviews, 1, e) : NULL;
    if (db->nviews && !gone) {
        imdb_free(mark);
        return e->code;
    }
    for (uint8_t j = 0; j < nv; j++) mark[views[j] - db->views] = 2;
    for (bool grew = true; grew;) { /* the closure: a live view naming a listed table, or a view already in it */
        grew = false;
        for (uint32_t i = 0; i < db->nviews; i++) {
            const imdb_view *w = &db->views[i];
            if (mark[i] || w->dropped_at || !w->def) continue;
            for (uint16_t d = 0; d < w->def->ndeps && !mark[i]; d++) {
                const imdb_viewdep *p = &w->def->deps[d];
                for (uint8_t j = 0; p->kind == IMDB_VIEWDEP_TABLE && j < nt; j++)
                    if (p->id == tables[j]->s.id) mark[i] = 1;
                for (uint32_t v = 0; p->kind == IMDB_VIEWDEP_VIEW && v < db->nviews; v++)
                    if (mark[v] && db->views[v].id == p->id) mark[i] = 1;
            }
            grew |= mark[i] != 0;
        }
    }
    int rc = IMDB_OK;
    cnote cn; /* s97 (D40 #27): PostgreSQL's NOTICE of what the cascade drops (the dependents alone, never a listed one) */
    memset(&cn, 0, sizeof cn);
    cn.verb = "drop";
    imdb_buf_init(&cn.det);
    for (bool moved = true; !rc && moved;) { /* the cascade's views and the listed ones, one set: each once no live view names it */
        moved = false;
        for (uint32_t i = 0; !rc && i < db->nviews; i++) {
            imdb_view *w = &db->views[i];
            if ((mark[i] != 1 && mark[i] != 2) || w->dropped_at || view_named_by(db, w->id, gone)) continue;
            bool dep = mark[i] == 1;
            if (dl->k && dnext(x, dl, e)) rc = e->code;
            else if (imdb_drop_view(db, w, e)) rc = e->code;
            else {
                moved = true, gone[i] = 1, mark[i] = 3, dlog_add(dl, "view", w->name);
                if (dep) cnote_add(&cn, "view", w->name, NULL);
            }
        }
    }
    for (uint32_t i = 0; !rc && i < db->nviews; i++) /* every one gone, or the rounds stopped short */
        if ((mark[i] == 1 || mark[i] == 2) && !db->views[i].dropped_at && !gone[i])
            rc = imdb_fail(e, IMDB_ERR_STATE, "view %s: the views dropped depend on each other", db->views[i].name);
    imdb_free(mark);
    imdb_free(gone);
    for (uint32_t ci = 0; !rc && ci < db->nt; ci++) { /* the FOREIGN KEYs of the tables outside the list */
        imdb_table *c = db->t[ci];
        if (!c || c->dropped_at) continue;
        bool listed = false;
        for (uint8_t j = 0; j < nt; j++) listed |= tables[j] == c;
        char fkn[IMDB_MAX_FKS][IMDB_MAX_IDENT + 1]; /* its referencing ones named first: a drop pends until the next commit */
        uint16_t nf = 0;
        for (uint16_t f = 0; !listed && f < c->hist.nfk && nf < IMDB_MAX_FKS; f++)
            for (uint8_t j = 0; j < nt; j++)
                if (c->hist.fk[f].parent == tables[j]->s.id && c->s.id != tables[j]->s.id) {
                    snprintf(fkn[nf++], sizeof fkn[0], "%s", c->hist.fk[f].name);
                    break;
                }
        for (uint16_t f = 0; !rc && f < nf; f++) {
            imdb_op o;
            memset(&o, 0, sizeof o);
            o.akind = IMDB_ALTER_DROP_FK;
            o.aname = fkn[f];
            if (dl->k && dnext(x, dl, e)) rc = e->code;
            else if (imdb_alter_table(db, c, &o, e)) rc = e->code;
            else dlog_add(dl, "foreign key", fkn[f]), cnote_add(&cn, "constraint", fkn[f], c->s.name);
        }
    }
    if (!rc) cnote_send(&cn, r);
    imdb_buf_free(&cn.det);
    return rc;
}

/* f2keys K5: ALTER TABLE t DROP CONSTRAINT <its key> CASCADE (format 2; KEYSP.md k5a, k5e): every live FOREIGN KEY referencing
 * t, a self-reference too, dropped first, each its own commit (op 22's kind 14 on its table: replay refuses the key's drop while
 * one references it), then the key (kind 16); PostgreSQL's NOTICE of what went (cnote). It commits as it goes when a FOREIGN KEY
 * goes: outside an explicit transaction alone, a failure part way saying what committed (dlog) */
static int drop_key_cascade(xctx *x, imdb_table *t, imdb_op *ko, imdb_result *r, imdb_err *e)
{
    imdb_db *db = x->db;
    bool any = false;
    for (uint32_t ci = 0; ci < db->nt && !any; ci++)
        for (uint16_t f = 0; db->t[ci] && !db->t[ci]->dropped_at && f < db->t[ci]->hist.nfk; f++) any |= db->t[ci]->hist.fk[f].parent == t->s.id;
    if (any && !x->autocommit)
        return imdb_fail(e, IMDB_ERR_STATE, "ALTER TABLE ... DROP CONSTRAINT ... CASCADE commits as it goes: run it outside an explicit "
                                            "transaction");
    dlog dl = {0};
    cnote cn;
    memset(&cn, 0, sizeof cn);
    cn.verb = "drop";
    imdb_buf_init(&cn.det);
    int rc = IMDB_OK;
    for (uint32_t ci = 0; !rc && ci < db->nt; ci++) {
        imdb_table *c = db->t[ci];
        if (!c || c->dropped_at) continue;
        char fkn[IMDB_MAX_FKS][IMDB_MAX_IDENT + 1]; /* named first: a drop pends until the next commit */
        uint16_t nf = 0;
        for (uint16_t f = 0; f < c->hist.nfk && nf < IMDB_MAX_FKS; f++)
            if (c->hist.fk[f].parent == t->s.id) snprintf(fkn[nf++], sizeof fkn[0], "%s", c->hist.fk[f].name);
        for (uint16_t f = 0; !rc && f < nf; f++) {
            imdb_op o;
            memset(&o, 0, sizeof o);
            o.akind = IMDB_ALTER_DROP_FK;
            o.aname = fkn[f];
            if (dl.k && dnext(x, &dl, e)) rc = e->code;
            else if (imdb_alter_table(db, c, &o, e)) rc = e->code;
            else dlog_add(&dl, "foreign key", fkn[f]), cnote_add(&cn, "constraint", fkn[f], c->s.name);
        }
    }
    if (!rc && dl.k && dnext(x, &dl, e)) rc = e->code;
    if (!rc && imdb_alter_table(db, t, ko, e)) rc = e->code; /* the key: committed by the statement */
    if (!rc) cnote_send(&cn, r);
    imdb_buf_free(&cn.det);
    return rc ? dlog_fail(e, &dl) : IMDB_OK;
}

/* s89 (M4): DROP TABLE [IF EXISTS] a, b


, ... [CASCADE | RESTRICT] [RETENTION]: every name resolved and every RESTRICT
 * checked before the first drop, as PostgreSQL 14 answers (s89/pgdrop.out): a name twice taken once; a view's or a
 * sequence's name not a table even under IF EXISTS; a missing one skipped under IF EXISTS (PostgreSQL's NOTICE not sent);
 * a dependent itself in the list ignored, the list dropped in an order that works (a table another listed one references
 * after it; a cycle refused by name). Each its own commit (op 19 alone in its commit: format 1), so a list commits as it
 * goes, outside an explicit transaction alone (COPY ... BATCH's rule), a failure part way saying what committed (dlog).
 * CASCADE drops the dependents first (drop_dependents) */
static int exec_drop_tables(xctx *x, const sql_stmt *st, imdb_result *r, imdb_err *e)
{
    imdb_db *db = x->db;
    uint8_t n = st->dnames ? st->ndrop : 1, k = 0;
    if (n > 1 && !x->autocommit)
        return imdb_fail(e, IMDB_ERR_STATE, "DROP TABLE of several tables commits as it goes: run it outside an explicit transaction");
    imdb_table *t[IMDB_MAX_DROP_NAMES];
    for (uint8_t i = 0; i < n; i++) {
        const char *nm = drop_name(st, i);
        imdb_table *ti = imdb_table_by_name(db, nm);
        if (!ti) {
            if (not_a(db, nm, "table", e)) return e->code;
            if (!st->if_exists) return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_TABLE, "no table %s", nm);
            res_notice(r, false, NULL, "table \"%s\" does not exist, skipping", nm); /* s97 (D40 #27): PostgreSQL's NOTICE */
            continue;
        }
        bool dup = false;
        for (uint8_t j = 0; j < k; j++) dup |= t[j] == ti;
        if (!dup) t[k++] = ti;
    }
    imdb_table *ord[IMDB_MAX_DROP_NAMES];
    bool done[IMDB_MAX_DROP_NAMES] = {false};
    for (uint8_t no = 0; no < k;) { /* a table no undropped listed one references, each round */
        bool moved = false;
        for (uint8_t i = 0; i < k; i++) {
            if (done[i]) continue;
            bool held = false;
            for (uint8_t j = 0; j < k && !held; j++) held = j != i && !done[j] && fk_refs(t[j], t[i]->s.id);
            if (!held) ord[no++] = t[i], done[i] = true, moved = true;
        }
        if (!moved)
            return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "the tables dropped reference each other in a cycle of FOREIGN KEYs: drop one of those constraints first");
    }
    uint32_t ids[IMDB_MAX_DROP_NAMES];
    for (uint8_t i = 0; i < k; i++) ids[i] = t[i]->s.id;
    for (uint8_t i = 0; i < k; i++) /* every rule, a listed dependent apart: imdb_drop_table's own function */
        if (imdb_drop_table_check(db, ord[i], st->has_retention ? st->retention_us : 0, ids, k, !st->drop_cascade, e)) return e->code;
    const char *names[IMDB_MAX_DROP_NAMES] = {0}; /* the status in the written order, made before the drops */
    for (uint8_t i = 0; i < k; i++) names[i] = t[i]->s.name;
    drop_status(r, "DROP TABLE", names, k);
    dlog dl = {0}; /* s89 (M4): CASCADE's dependents first, each its own commit; the last committed before the tables */
    if (st->drop_cascade && drop_dependents(x, t, k, NULL, 0, &dl, r, e)) return dlog_fail(e, &dl);
    for (uint8_t i = 0; i < k; i++) {
        if (dl.k && dnext(x, &dl, e)) return dlog_fail(e, &dl);
        if (imdb_drop_table(db, ord[i], st->has_retention ? st->retention_us : 0, e)) return dlog_fail(e, &dl);
        dlog_add(&dl, "table", ord[i]->s.name);
    }
    /* the last one committed here too when another committed before it, so a failure of its commit says so (the
     * statement's own commit then finds nothing: it writes nothing, stmt_seq naming the last) */
    return dl.ncom && dnext(x, &dl, e) ? dlog_fail(e, &dl) : IMDB_OK;
}
/* s89 (M4): a live view naming view id, outside the views listed (k of them in v, none dropped yet): RESTRICT's question,
 * asked of every dependent before the first drop */
static const imdb_view *view_dep_outside(const imdb_db *db, uint32_t id, imdb_view *const *v, uint8_t k)
{
    for (uint32_t i = 0; i < db->nviews; i++) {
        const imdb_view *w = &db->views[i];
        if (w->dropped_at || !w->def) continue;
        bool names = false, listed = false;
        for (uint16_t d = 0; d < w->def->ndeps && !names; d++) names = w->def->deps[d].kind == IMDB_VIEWDEP_VIEW && w->def->deps[d].id == id;
        for (uint8_t j = 0; names && j < k; j++) listed |= v[j] == w;
        if (names && !listed) return w;
    }
    return NULL;
}

/* s89 (M4): DROP VIEW [IF EXISTS] a, b, ... [CASCADE | RESTRICT]: as DROP TABLE's (a table's name not a view even under
 * IF EXISTS); every dependent outside the list refusing before the first drop; a view a listed one names dropped after it
 * (each round: those no live view names any more) */
static int exec_drop_views(xctx *x, const sql_stmt *st, imdb_result *r, imdb_err *e)
{
    imdb_db *db = x->db;
    uint8_t n = st->dnames ? st->ndrop : 1, k = 0;
    if (n > 1 && !x->autocommit)
        return imdb_fail(e, IMDB_ERR_STATE, "DROP VIEW of several views commits as it goes: run it outside an explicit transaction");
    imdb_view *v[IMDB_MAX_DROP_NAMES];
    for (uint8_t i = 0; i < n; i++) {
        const char *nm = drop_name(st, i);
        imdb_view *vi = imdb_view_by_name(db, nm);
        if (!vi) {
            if (not_a(db, nm, "view", e)) return e->code;
            if (!st->if_exists) return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_TABLE, "no view %s", nm);
            res_notice(r, false, NULL, "view \"%s\" does not exist, skipping", nm); /* s97 (D40 #27) */
            continue;
        }
        bool dup = false;
        for (uint8_t j = 0; j < k; j++) dup |= v[j] == vi;
        if (!dup) v[k++] = vi;
    }
    for (uint8_t i = 0; !st->drop_cascade && i < k; i++) {
        const imdb_view *dv = view_dep_outside(db, v[i]->id, v, k);
        if (dv) return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DEPENDENT_OBJECTS, "view %s names view %s: drop it first", dv->name, v[i]->name);
    }
    const char *names[IMDB_MAX_DROP_NAMES] = {0}; /* the status in the written order, made before the drops */
    for (uint8_t i = 0; i < k; i++) names[i] = v[i]->name;
    drop_status(r, "DROP VIEW", names, k);
    dlog dl = {0};
    if (st->drop_cascade) /* s89 (M4): the list and its dependents one set, ordered once (drop_dependents) */
        return drop_dependents(x, NULL, 0, v, k, &dl, r, e) || (dl.ncom && dnext(x, &dl, e)) ? dlog_fail(e, &dl) : IMDB_OK;
    /* this statement's pending drops: a list's alone (one view drops once: no marks, the fault tables' counts as before) */
    uint8_t *gone = k > 1 && db->nviews ? imdb_alloc_array(db->nviews, 1, e) : NULL;
    if (k > 1 && db->nviews && !gone) return e->code;
    bool done[IMDB_MAX_DROP_NAMES] = {false};
    for (uint8_t no = 0; no < k;) {
        bool moved = false;
        for (uint8_t i = 0; i < k; i++) {
            if (done[i] || view_named_by(db, v[i]->id, gone)) continue; /* a listed dependent first */
            no++;
            if ((dl.k && dnext(x, &dl, e)) || imdb_drop_view(db, v[i], e)) {
                imdb_free(gone);
                return dlog_fail(e, &dl);
            }
            done[i] = moved = true;
            if (gone) gone[v[i] - db->views] = 1;
            dlog_add(&dl, "view", v[i]->name);
        }
        if (!moved) {
            imdb_free(gone);
            return imdb_fail(e, IMDB_ERR_STATE, "the views dropped depend on each other");
        }
    }
    imdb_free(gone);
    return dl.ncom && dnext(x, &dl, e) ? dlog_fail(e, &dl) : IMDB_OK;
}


static int exec_show_views(xctx *x, imdb_result *r, imdb_err *e)
{
    imdb_db *db = x->db;
    res_cols(r, 4);
    const char *nm[] = {"view", "columns", "created_at", "query"};
    for (int i = 0; i < 4; i++) res_name(r, (uint16_t)i, nm[i]);
    char cols[IMDB_MAX_COLS * (IMDB_MAX_IDENT + 24)];
    for (uint32_t i = 0; i < db->nviews; i++) {
        const imdb_view *v = &db->views[i];
        if (v->dropped_at || !v->def) continue; /* a dropped view's name is free */
        size_t at = 0;
        for (uint16_t c = 0; c < v->def->ncols; c++) {
            const imdb_viewcol *vc = &v->def->cols[c];
            if (vc->type == IMDB_T_DECIMAL)
                at += (size_t)snprintf(cols + at, sizeof cols - at, "%s%s DECIMAL(38,%u)", c ? ", " : "", vc->name, vc->scale); /* F3e: a row set's */
            else if (vc->type == IMDB_T_ENUM && imdb_enum_def(db, vc->eid)) /* F3g: its type's name */
                at += (size_t)snprintf(cols + at, sizeof cols - at, "%s%s %s", c ? ", " : "", vc->name, imdb_enum_def(db, vc->eid)->name);
            else at += (size_t)snprintf(cols + at, sizeof cols - at, "%s%s %s", c ? ", " : "", vc->name, imdb_type_name(vc->type));
        }
        imdb_cell *row = res_row(r, e);
        if (!row) return e->code;
        res_put_str(r, &row[0], v->name);
        res_put_str(r, &row[1], cols);
        res_put_int(r, &row[2], (int64_t)v->created_at);
        res_put_str(r, &row[3], v->def->text);
    }
    snprintf(r->status, sizeof r->status, "%llu views", (unsigned long long)r->nrows);
    return res_finish(r, e);
}


/* ---- L: roles and grants ----------------------------------------------------------------------------------------- */

static void res_put_bool(imdb_result *r, imdb_cell *c, bool b)
{
    imdb_value v = {.type = IMDB_T_BOOL, .i = b};
    res_put(r, c, &v);
}

/* SHOW ROLES: each live role, whether it has a verifier (never the verifier) */
static int exec_show_roles(xctx *x, imdb_result *r, imdb_err *e)
{
    imdb_db *db = x->db;
    res_cols(r, 5);
    const char *nm[] = {"role", "login", "superuser", "password", "created_at"};
    for (int i = 0; i < 5; i++) res_name(r, (uint16_t)i, nm[i]);
    for (uint32_t i = 0; i < db->rc.n; i++) {
        const imdb_role *ro = db->rc.roles[i];
        if (ro->dropped_at) continue;
        imdb_cell *row = res_row(r, e);
        if (!row) return e->code;
        res_put_str(r, &row[0], ro->name);
        res_put_bool(r, &row[1], (ro->attrs & IMDB_RA_LOGIN) != 0);
        res_put_bool(r, &row[2], (ro->attrs & IMDB_RA_SUPERUSER) != 0);
        res_put_bool(r, &row[3], ro->has_ver);
        res_put_int(r, &row[4], (int64_t)ro->created_at);
    }
    snprintf(r->status, sizeof r->status, "%llu roles", (unsigned long long)r->nrows);
    return res_finish(r, e);
}

/* SHOW GRANTS [FOR role]: each privilege (role, privilege, its object's kind and name) and each membership (role,
 * MEMBER OF, ROLE, the group), by role id, then as the records are kept */
static int exec_show_grants(xctx *x, const sql_stmt *st, imdb_result *r, imdb_err *e)
{
    imdb_db *db = x->db;
    const imdb_role *only = NULL;
    /* N1e: an enforced non-superuser sees its own grants alone (role names are personal data here: a deviation from
     * PostgreSQL, whose catalogs any role reads) */
    const imdb_role *me = gate_role(x->ss);
    if (me && st->table[0] && strcmp(st->table, me->name))
        return imdb_fail(e, IMDB_ERR_PRIVILEGE, "permission denied: SHOW GRANTS FOR another role needs a superuser");
    if (me) only = me;
    else if (st->table[0] && !(only = imdb_role_by_name(db, st->table))) return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_OBJECT, "no role %s", st->table);
    res_cols(r, 4);
    const char *nm[] = {"role", "privilege", "kind", "object"};
    for (int i = 0; i < 4; i++) res_name(r, (uint16_t)i, nm[i]);
    static const char *const pname[] = {"SELECT", "INSERT", "UPDATE", "DELETE"};
    for (uint32_t i = 0; i < db->rc.n; i++) {
        const imdb_role *ro = db->rc.roles[i];
        if (ro->dropped_at || (only && ro != only)) continue;
        for (uint32_t k = 0; k < ro->nprivs; k++) {
            const imdb_rpriv *pv = &ro->privs[k];
            const char *obj = pv->okind == IMDB_OBJ_TABLE ? (imdb_table_by_id(db, pv->oid) ? imdb_table_by_id(db, pv->oid)->s.name : "?")
                                                           : pv->oid < db->nviews ? db->views[pv->oid].name : "?";
            for (int b = 0; b < 4; b++) {
                if (!(pv->privs & (1u << b))) continue;
                imdb_cell *row = res_row(r, e);
                if (!row) return e->code;
                res_put_str(r, &row[0], ro->name);
                res_put_str(r, &row[1], pname[b]);
                res_put_str(r, &row[2], pv->okind == IMDB_OBJ_TABLE ? "TABLE" : "VIEW");
                res_put_str(r, &row[3], obj);
            }
        }
        for (uint32_t k = 0; k < ro->ngroups; k++) {
            const imdb_role *g = imdb_role_by_id(db, ro->groups[k]);
            imdb_cell *row = res_row(r, e);
            if (!row) return e->code;
            res_put_str(r, &row[0], ro->name);
            res_put_str(r, &row[1], "MEMBER OF");
            res_put_str(r, &row[2], "ROLE");
            res_put_str(r, &row[3], g ? g->name : "?");
        }
    }
    snprintf(r->status, sizeof r->status, "%llu grants", (unsigned long long)r->nrows);
    return res_finish(r, e);
}

/* PASSWORD's text as a verifier: PostgreSQL's SCRAM text taken as given, any other text a password hashed at once;
 * the engine's copy of the text wiped (the statement's own text is its caller's) */
static int password_verifier(xctx *x, const sql_stmt *st, imdb_scram *v, imdb_err *e)
{
    char *b = NULL;
    size_t n = 0;
    int rc = lit_text(x, &st->rpw_lit, &b, &n, e);
    if (rc) return rc;
    rc = imdb_scram_looks_text(b, n) ? imdb_scram_parse(b, n, v, e)
                                     : imdb_scram_make(b, n, IMDB_SCRAM_ITER_NEW, NULL, IMDB_SCRAM_SALT_NEW, v, e);
    imdb_wipe(b, st->rpw_lit.len ? st->rpw_lit.len : 1);
    return rc;
}

/* GRANT and REVOKE: the statement's records, every object (or role granted) by every grantee (or member), named live;
 * ALL on a view is SELECT, any other privilege on one refused by name (a view is read-only) */
static int exec_grant(xctx *x, const sql_stmt *st, imdb_result *r, imdb_err *e)
{
    imdb_db *db = x->db;
    bool revoke = st->kind == ST_REVOKE;
    uint64_t n = (uint64_t)st->ngobj * st->ngto;
    if (n > IMDB_MAX_GRANT_RECORDS)
        return imdb_fail(e, IMDB_ERR_LIMIT, "a %s makes at most %u records (objects times roles)", revoke ? "REVOKE" : "GRANT",
                         IMDB_MAX_GRANT_RECORDS);
    imdb_grant_rec *recs = xalloc(x, (size_t)(n ? n : 1) * sizeof *recs, e);
    uint32_t *to = recs ? xalloc(x, (st->ngto ? st->ngto : 1) * sizeof *to, e) : NULL;
    if (!to) return e->code;
    memset(recs, 0, (size_t)(n ? n : 1) * sizeof *recs);
    for (uint16_t j = 0; j < st->ngto; j++) {
        const imdb_role *ro = imdb_role_by_name(db, st->gto[j]);
        if (!ro) return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_OBJECT, "no role %s", st->gto[j]);
        to[j] = ro->id;
    }
    uint32_t k = 0;
    for (uint16_t i = 0; i < st->ngobj; i++) {
        uint8_t okind = 0;
        uint32_t oid = 0, privs = st->gprivs;
        if (st->gprivs) {
            const imdb_table *t = imdb_table_by_name(db, st->gobj[i]);
            const imdb_view *v = t ? NULL : imdb_view_by_name(db, st->gobj[i]);
            if (!t && !v) return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_TABLE, "no table or view %s", st->gobj[i]);
            okind = t ? IMDB_OBJ_TABLE : IMDB_OBJ_VIEW;
            oid = t ? t->s.id : v->id;
            if (v && st->gall) privs = IMDB_PRIV_SELECT;
            else if (v && privs != IMDB_PRIV_SELECT)
                return imdb_fail(e, IMDB_ERR_INVALID, "view %s takes SELECT alone: a view is read-only", st->gobj[i]);
        } else {
            const imdb_role *g = imdb_role_by_name(db, st->gobj[i]);
            if (!g) return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_OBJECT, "no role %s", st->gobj[i]);
            oid = g->id;
        }
        for (uint16_t j = 0; j < st->ngto; j++, k++)
            recs[k] = (imdb_grant_rec){.kind = st->gprivs ? IMDB_GRANT_PRIV : IMDB_GRANT_MEMBER, .okind = okind, .a = to[j],
                                       .b = oid, .privs = st->gprivs ? privs : 0};
    }
    uint32_t logged = 0;
    int rc = imdb_grant_revoke(db, revoke, recs, k, &logged, e);
    if (!rc) snprintf(r->status, sizeof r->status, "%s", revoke ? "REVOKE" : "GRANT");
    return rc;
}

int imdb_sql_names_ident(const char *text, size_t len, const char *ident, bool *out, imdb_err *e)
{
    *out = false;
    sql_tok *tk = NULL;
    uint32_t nt = 0;
    int rc = imdb_sql_lex(text, len, &tk, &nt, e);
    if (rc) return rc;
    size_t il = strlen(ident);
    for (uint32_t k = 0; k < nt && !*out; k++)
        *out = tk[k].kind == TK_IDENT && tk[k].len == il && strncasecmp(text + tk[k].off, ident, il) == 0;
    imdb_free(tk);
    return IMDB_OK;
}

/* ---- F2b-1: CHECK constraints (design.md §5, CHECK constraints) ---------------------------------------------------
 * A CHECK's text, as written, is bound on its own against its table's columns by the same binder a statement's trees
 * take, within a subset every verifier recomputes exactly: the row's columns, literals, arithmetic, comparisons, IN,
 * BETWEEN, IS NULL, LIKE, AND, OR, NOT, CASE, COALESCE, NULLIF, LENGTH, ABS, LOWER, UPPER and ||; no clock, sequence or
 * zone (a value of its moment), no FLOAT64 value (binary64 arithmetic and the exact cross-kind comparison would have
 * to be reproduced bit for bit by the auditor: deferred.md D19), no TIMESTAMPTZ literal (read in a session's zone), no
 * subquery, aggregate, window, CAST or parameter. A table's live CHECKs are compiled together, by name, into one
 * statement "SELECT (\n t1 \n) AND TRUE, ..." (the AND keeps a bare column a tree; its left operand is the text's
 * tree, which is evaluated), when a write first needs them after its history changed. */

struct imdb_chkc {
    uint32_t ver; /* the history length it was compiled at */
    uint16_t n;
    uint16_t col[IMDB_MAX_COLS]; /* F2c: a generated set's: item i computes column col[i] of the schema */
    char *sql;
    sql_stmt st;
    imdb_xnode *xn;
    uint8_t *lits; /* its string literals' bytes (the binder's are the statement's, freed with it) */
};

void imdb_check_free(struct imdb_chkc *c)
{
    if (!c) return;
    imdb_free(c->lits);
    imdb_sql_stmt_free(&c->st);
    imdb_free(c->xn);
    imdb_free(c->sql);
    imdb_free(c);
}

/* the text alone lexes, its parentheses balance (never below its start) and it holds no ';', parameter or ',' outside
 * them: so in the wrapper it is one operand, its own tree */
static int chk_lex(const char *text, uint32_t len, const char *w, imdb_err *e)
{
    sql_tok *tk = NULL;
    uint32_t nt = 0;
    if (imdb_sql_lex(text, len, &tk, &nt, e)) return e->code;
    int depth = 0, rc = IMDB_OK;
    for (uint32_t i = 0; i < nt && !rc; i++) {
        uint8_t k = tk[i].kind;
        if (k == TK_LP) depth++;
        else if (k == TK_RP && --depth < 0) rc = imdb_fail(e, IMDB_ERR_INVALID, "%s: its parentheses do not balance", w);
        else if (k == TK_SEMI || k == TK_PARAM || (k == TK_COMMA && !depth))
            rc = imdb_fail(e, IMDB_ERR_INVALID, "%s: no ';', ',' or parameter outside its parentheses", w);
    }
    if (!rc && depth) rc = imdb_fail(e, IMDB_ERR_INVALID, "%s: its parentheses do not balance", w);
    if (!rc && !nt) rc = imdb_fail(e, IMDB_ERR_INVALID, "%s is empty", w);
    imdb_free(tk);
    return rc;
}

/* the subset's shapes, before binding */
static int chk_shape(const sql_stmt *st, uint16_t k, const char *w, imdb_err *e)
{
    if (!k) return IMDB_OK;
    const sql_expr *x = &st->ex[k];
    switch (x->op) {
    case EX_LIT:
        if (x->lit.kind == LIT_INT || x->lit.kind == LIT_DEC || x->lit.kind == LIT_STR || x->lit.kind == LIT_BOOL ||
            x->lit.kind == LIT_NULL || x->lit.kind == LIT_TS || x->lit.kind == LIT_DATE || x->lit.kind == LIT_TIME)
            return IMDB_OK;
        return imdb_fail(e, IMDB_ERR_INVALID, "%s: its literals are integers, DECIMALs, strings, TRUE, FALSE, NULL, DATEs, "
                                              "TIMEs and TIMESTAMPs (FLOAT64 and TIMESTAMPTZ values are a later step)", w);
    case EX_COL:
        if (x->qual[0]) return imdb_fail(e, IMDB_ERR_INVALID, "%s names its table's columns bare (%s, not %s.%s)", w, x->col, x->qual, x->col);
        return IMDB_OK;
    case EX_FN:
        if (x->fn != FN_ABS && x->fn != FN_LENGTH && x->fn != FN_COALESCE && x->fn != FN_NULLIF && x->fn != FN_LOWER &&
            x->fn != FN_UPPER && x->fn != FN_CONCAT)
            return imdb_fail(e, IMDB_ERR_INVALID, "%s calls ABS, LENGTH, LOWER, UPPER, COALESCE, NULLIF and || alone (a "
                                                  "clock, a sequence or a zone would make it a value of its moment)", w);
        break;
    case EX_NEG: case EX_ADD: case EX_SUB: case EX_MUL: case EX_DIV: case EX_MOD:
    case EX_CMP: case EX_AND: case EX_OR: case EX_NOT: case EX_LIST: case EX_CASE: case EX_WHEN:
        break;
    default:
        return imdb_fail(e, IMDB_ERR_INVALID, "%s reads its row alone: no subquery, aggregate, window function or CAST", w);
    }
    if (chk_shape(st, x->l, w, e) || chk_shape(st, x->r, w, e) || chk_shape(st, x->x3, w, e)) return e->code; /* height-bounded */
    return IMDB_OK;
}

/* the subset's types, once bound; the columns it reads into *cols */
static int chk_types(const sql_stmt *st, const imdb_xnode *xn, uint16_t k, uint64_t *cols, const char *w, imdb_err *e)
{
    if (!k) return IMDB_OK;
    const sql_expr *x = &st->ex[k];
    if (x->op != EX_LIST && x->op != EX_WHEN) {
        if (xn[k].type == IMDB_T_FLOAT64)
            return imdb_fail(e, IMDB_ERR_INVALID, "%s computes no FLOAT64 value: a later step (deferred.md D19)", w);
        if (xn[k].type == IMDB_T_UUID || xn[k].type == IMDB_T_BYTEA) /* F3d: the verifiers' evaluators lack them: a second pass */
            return imdb_fail(e, IMDB_ERR_INVALID, "%s reads no UUID or BYTEA value yet: a later step (f3d-design.md section 7)", w);
        if (xn[k].type == IMDB_T_ENUM) /* F3g: the verifiers' evaluators lack the labels (deferred.md D27) */
            return imdb_fail(e, IMDB_ERR_INVALID, "%s reads no ENUM value yet: a later step (deferred.md D27)", w);
        if (xn[k].type == IMDB_T_INTERVAL) /* F3f: the verifiers' evaluators lack it (deferred.md D26) */
            return imdb_fail(e, IMDB_ERR_INVALID, "%s reads no INTERVAL value yet: a later step (deferred.md D26)", w);
        if (xn[k].type == IMDB_T_CHAR) /* format 2, slice 5: the auditor's evaluator has no CHAR yet */
            return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "%s reads no CHAR(n) value yet: a later piece of format 2", w);
        if (x->op == EX_LIT && x->lit.kind != LIT_NULL && xn[k].type == IMDB_T_TIMESTAMPTZ) /* a NULL is no instant */
            return imdb_fail(e, IMDB_ERR_INVALID, "%s reads no TIMESTAMPTZ literal: it would be read in a session's zone", w);
    }
    if (x->op == EX_COL && xn[k].col >= 0 && xn[k].col < 64) *cols |= 1ull << xn[k].col;
    if (chk_types(st, xn, x->l, cols, w, e) || chk_types(st, xn, x->r, cols, w, e) || chk_types(st, xn, x->x3, cols, w, e))
        return e->code;
    return IMDB_OK;
}

/* texts (n of them) against schema s: one statement, each item's left operand bound as a CHECK; cols[i] its columns */
/* F2c: a generated column's value may be of a type the assignment takes into its column */
static bool gen_assignable(uint8_t ty, const imdb_column *c)
{
    if (c->type == IMDB_T_INT64) return ty == IMDB_T_INT64;
    if (c->type == IMDB_T_DECIMAL) return ty == IMDB_T_INT64 || ty == IMDB_T_DECIMAL;
    return ty == c->type && c->type != IMDB_T_FLOAT64 && c->type != IMDB_T_CHAR; /* format 2: no generated CHAR yet */
}

/* target NULL: CHECKs, each root a BOOL; else F2c's generated columns, root i's value assignable to column target[i]
 * and naming no column of genmask */
static int chk_compile_ex(const imdb_schema *s, const char *const *text, const uint32_t *len, uint16_t n, const uint16_t *target,
                          uint64_t genmask, struct imdb_chkc **out, uint64_t *cols, imdb_err *e)
{
    *out = NULL;
    const char *w = target ? "a generation expression" : "a CHECK", *noun = target ? "expression" : "condition";
    size_t total = 8;
    for (uint16_t i = 0; i < n; i++) {
        if (!imdb_check_text_ok(text[i], len[i])) return imdb_fail(e, IMDB_ERR_INVALID, "%s: its text is 1 to %u bytes of UTF-8", w, IMDB_MAX_CHECK_TEXT);
        if (chk_lex(text[i], len[i], w, e)) return e->code;
        total += (size_t)len[i] + 16;
    }
    struct imdb_chkc *c = imdb_alloc(sizeof *c, e);
    if (!c) return e->code;
    imdb_table *pt = NULL;
    int rc = IMDB_OK;
    if (!(c->sql = imdb_alloc(total, e))) rc = e->code;
    size_t o = 0;
    if (!rc) {
        memcpy(c->sql, "SELECT ", 7);
        o = 7;
        for (uint16_t i = 0; i < n; i++) {
            if (i) c->sql[o++] = ',';
            memcpy(c->sql + o, "(\n", 2);
            o += 2;
            memcpy(c->sql + o, text[i], len[i]);
            o += len[i];
            memcpy(c->sql + o, "\n) AND TRUE", 11);
            o += 11;
        }
        c->sql[o] = 0;
        rc = imdb_sql_parse(c->sql, o, &c->st, e);
        if (!rc && c->st.bcomment) /* s89 (M5): a stored CHECK or generated text holds none (one text's could close in the next) */
            rc = imdb_fail(e, IMDB_ERR_UNSUPPORTED, "a CHECK's or a generated column's text holds no /* */ comment");
        if (!rc && c->st.dcast) /* s97 (D40 #20): nor a :: cast (format 1's binders read none), before the subset's own CAST rule */
            rc = imdb_fail(e, IMDB_ERR_UNSUPPORTED, "a CHECK's or a generated column's text holds no :: cast (format 1's binders read none)");
        if (!rc && c->st.pgx) /* s100: nor any front-end form (format 1's binders read none) */
            rc = imdb_fail(e, IMDB_ERR_UNSUPPORTED, "a CHECK's or a generated column's text holds no %s (format 1's binders read none)",
                           pgx_form(c->st.pgx));
    }
    const sql_stmt *st = &c->st;
    if (!rc && st->nsub)
        rc = imdb_fail(e, IMDB_ERR_INVALID, "%s reads its row alone: no subquery, aggregate, window function or CAST", w);
    if (!rc && (st->kind != ST_SELECT || st->nitems != n || !st->no_from || st->nsub || st->narm || st->star || st->distinct ||
                st->has_group || st->norder || st->has_limit || st->has_offset))
        rc = imdb_fail(e, IMDB_ERR_INVALID, "%s is one %s", w, noun);
    for (uint16_t i = 0; !rc && i < n; i++) {
        uint16_t a = st->items[i].expr;
        if (!a || st->ex[a].op != EX_AND || st->ex[st->ex[a].r].op != EX_LIT || st->ex[st->ex[a].r].lit.kind != LIT_BOOL)
            rc = imdb_fail(e, IMDB_ERR_INVALID, "%s is one %s", w, noun);
        else
            rc = chk_shape(st, st->ex[a].l, w, e);
    }
    if (!rc && !(c->xn = imdb_alloc_array((size_t)st->nex + 1, sizeof *c->xn, e))) rc = e->code;
    if (!rc && !(pt = imdb_alloc(sizeof *pt, e))) rc = e->code;
    if (!rc) {
        pt->s = *s;
        xctx x;
        memset(&x, 0, sizeof x);
        x.sql = c->sql; /* no db: the subset reads nothing of one (no zone, sequence or subquery) */
        x.st = st;
        x.xn = c->xn;
        x.probe = true; /* binds alone: no zone loaded, nothing run */
        xscope sc = {.st = st, .s = &pt->s, .t = pt, .cols = true, .group_col = -1, .no_corr = true};
        for (uint16_t i = 0; !rc && i < n; i++) {
            uint16_t k = st->ex[st->items[i].expr].l;
            uint64_t cm = 0;
            if (xbind(&x, &sc, k, e)) rc = e->code;
            else if (!target && c->xn[k].type != IMDB_T_BOOL)
                rc = imdb_fail(e, IMDB_ERR_INVALID, "a CHECK is a condition: its value a BOOL, not %s", imdb_type_name(c->xn[k].type));
            else if (target && !gen_assignable(c->xn[k].type, &s->cols[target[i]]))
                rc = imdb_fail(e, IMDB_ERR_INVALID, "it computes %s, which column %s (%s) does not take", imdb_type_name(c->xn[k].type),
                               s->cols[target[i]].name, imdb_type_name(s->cols[target[i]].type));
            else if (!(rc = chk_types(st, c->xn, k, &cm, w, e)) && target && (cm & genmask))
                rc = imdb_fail(e, IMDB_ERR_INVALID, "it names a generated column (%s), which it may not",
                               s->cols[__builtin_ctzll(cm & genmask)].name);
            else if (!rc && cols)
                cols[i] = cm;
            if (!rc && target) c->col[i] = target[i];
        }
        size_t lt = 0; /* the string literals' bytes, the compiled checks' own: the binder's go with xfree */
        for (uint16_t k = 1; !rc && k <= st->nex; k++)
            if (st->ex[k].op == EX_LIT && imdb_type_bytes(c->xn[k].k.type) && !c->xn[k].k.null) lt += c->xn[k].k.len;
        if (!rc && !(c->lits = imdb_alloc(lt ? lt : 1, e))) rc = e->code;
        for (uint16_t k = 1, o2 = 0; !rc && k <= st->nex; k++)
            if (st->ex[k].op == EX_LIT && imdb_type_bytes(c->xn[k].k.type) && !c->xn[k].k.null) {
                if (c->xn[k].k.len) memcpy(c->lits + o2, c->xn[k].k.s, c->xn[k].k.len);
                c->xn[k].k.s = c->lits + o2;
                o2 = (uint16_t)(o2 + c->xn[k].k.len);
            }
        xfree(&x);
    }
    imdb_free(pt);
    if (rc) {
        imdb_check_free(c);
        return rc;
    }
    c->n = n;
    *out = c;
    return IMDB_OK;
}

static int chk_compile(const imdb_schema *s, const char *const *text, const uint32_t *len, uint16_t n,
                       struct imdb_chkc **out, uint64_t *cols, imdb_err *e)
{
    return chk_compile_ex(s, text, len, n, NULL, 0, out, cols, e);
}

int imdb_check_bind(const imdb_schema *s, const char *text, uint32_t len, uint64_t *cols, imdb_err *e)
{
    struct imdb_chkc *c;
    uint64_t cm[1] = {0};
    imdb_heap_exempt_begin(); /* the catalog's, never a statement's memory */
    int rc = chk_compile(s, &text, &len, 1, &c, cm, e);
    imdb_heap_exempt_end();
    if (!rc && cols) *cols = cm[0];
    imdb_check_free(c);
    return rc;
}

/* ---- F2c: generated columns (design.md §5, Generated columns): each expression in CHECK's subset, bound alone against
 * the table's columns (no generated one named), its value assigned to its column by INSERT's rules; a table's
 * compiled together as its CHECKs are, computed by the SQL layer once the row is otherwise whole and verified by the
 * engine at every write and by replay ---- */

bool imdb_col_generated(const imdb_table *t, uint16_t c)
{
    if (!t->hist.ngen || !t->hist.nvers || c >= t->s.ncols) return false;
    return t->hist.tcol[t->hist.vers[t->hist.nvers - 1].pos[c]].gtext != NULL;
}

int imdb_gen_bind(const imdb_schema *s, uint16_t c, uint64_t genmask, const char *text, uint32_t len, imdb_err *e)
{
    struct imdb_chkc *cc;
    imdb_err e2 = {0};
    imdb_heap_exempt_begin();
    int rc = chk_compile_ex(s, &text, &len, 1, &c, genmask, &cc, NULL, &e2);
    imdb_heap_exempt_end();
    imdb_check_free(cc);
    if (rc) return imdb_fail(e, rc, "generated column %s: %s", s->cols[c].name, e2.msg);
    return IMDB_OK;
}

/* t's live generated columns compiled for its history as it is (the first write after it changed compiles them) */
static int gen_ready(imdb_table *t, imdb_err *e)
{
    const imdb_schema_hist *h = &t->hist;
    if (t->genc && t->genc->ver == h->nvers) return IMDB_OK;
    imdb_check_free(t->genc);
    t->genc = NULL;
    const char *tx[IMDB_MAX_COLS];
    uint32_t tl[IMDB_MAX_COLS];
    uint16_t tg[IMDB_MAX_COLS], n = 0;
    uint64_t gm = 0;
    const imdb_sver *v = &h->vers[h->nvers - 1];
    for (uint16_t c = 0; c < t->s.ncols; c++) {
        const imdb_tcol *tc = &h->tcol[v->pos[c]];
        if (!tc->gtext) continue;
        tx[n] = tc->gtext, tl[n] = tc->glen, tg[n++] = c;
        gm |= 1ull << c;
    }
    struct imdb_chkc *c;
    imdb_heap_exempt_begin(); /* the table's, kept past the statement */
    int rc = IMDB_OK;
    if (n) rc = chk_compile_ex(&t->s, tx, tl, n, tg, gm, &c, NULL, e);
    else if (!(c = imdb_alloc(sizeof *c, e))) rc = e->code; /* every generated column dropped: none to compute */
    imdb_heap_exempt_end();
    if (rc) return rc;
    c->ver = h->nvers;
    t->genc = c;
    return IMDB_OK;
}

/* item i of a generated set on a row, assigned to its column: *out the column's value (a TEXT in ar) */
static int gen_eval(const imdb_table *t, const struct imdb_chkc *c, uint16_t i, const imdb_value *vals, imdb_xarena *ar,
                    imdb_value *out, imdb_err *e)
{
    imdb_xenv env;
    memset(&env, 0, sizeof env);
    env.arena = ar;
    imdb_xval v;
    imdb_err e2 = {0};
    if (imdb_x_eval(&c->st, c->xn, c->st.ex[c->st.items[i].expr].l, vals, NULL, &env, &v, &e2) ||
        imdb_x_assign(&t->s.cols[c->col[i]], &v, out, &e2))
        return imdb_fail_from(e, &e2, "generated column %s: %s", t->s.cols[c->col[i]].name, e2.msg);
    return IMDB_OK;
}

/* format 2, slice 5: each CHAR column's value of a row about to be written made exactly n characters (excess blanks cut,
 * else 22001; blanks added in the statement's arena), whatever made it (an assignment, a literal, COPY's field, a
 * DEFAULT, a parameter), before its generated columns, its CHECKs and RETURNING, each of which may read the padding
 * (LIKE, OCTET_LENGTH); the row codec takes n characters alone, so a path that missed this is refused by name there */
static int char_pad_row(xctx *x, const imdb_table *t, imdb_value *vals, imdb_err *e)
{
    for (uint16_t c = 0; c < t->s.ncols; c++) {
        const imdb_column *col = &t->s.cols[c];
        imdb_value *v = &vals[c];
        size_t bad;
        if (col->type != IMDB_T_CHAR || v->null || v->type != IMDB_T_CHAR || v->len > IMDB_MAX_TEXT ||
            (v->len && !imdb_utf8_valid(v->s, v->len, &bad)))
            continue; /* not a CHAR's string: the value check refuses it */
        const uint8_t *s;
        uint32_t l;
        if (imdb_char_make(col->vlen, v->s, v->len, false, &x->arena, &s, &l, e)) return e->code;
        v->s = s;
        v->len = l;
    }
    return IMDB_OK;
}

int imdb_gen_compute(imdb_db *db, imdb_table *t, imdb_value *vals, struct imdb_xarena *ar, imdb_err *e)
{
    (void)db;
    if (!t->hist.ngen) return IMDB_OK;
    if (gen_ready(t, e)) return e->code;
    for (uint16_t i = 0; i < t->genc->n; i++) /* no expression reads a generated column: any order is the one */
        if (gen_eval(t, t->genc, i, vals, ar, &vals[t->genc->col[i]], e)) return e->code;
    return IMDB_OK;
}

static bool gen_same(const imdb_value *a, const imdb_value *b)
{
    if (a->null || b->null) return a->null == b->null;
    if (imdb_type_bytes(a->type)) return a->len == b->len && (!a->len || !memcmp(a->s, b->s, a->len));
    if (a->type == IMDB_T_DECIMAL) return imdb_dec_value(a) == imdb_dec_value(b); /* F3e: either form */
    return a->i == b->i;
}

int imdb_gen_verify(imdb_db *db, imdb_table *t, const imdb_value *vals, imdb_err *e)
{
    (void)db;
    if (!t->hist.ngen) return IMDB_OK;
    if (gen_ready(t, e)) return e->code;
    imdb_xarena ar = {0};
    int rc = IMDB_OK;
    for (uint16_t i = 0; i < t->genc->n && !rc; i++) {
        imdb_value g;
        if (!(rc = gen_eval(t, t->genc, i, vals, &ar, &g, e)) && !gen_same(&g, &vals[t->genc->col[i]]))
            rc = imdb_fail(e, IMDB_ERR_CONSTRAINT, "generated column %s holds another value than its expression gives",
                           t->s.cols[t->genc->col[i]].name);
    }
    imdb_xarena_free(&ar);
    return rc;
}


/* ---- F2b-2: FOREIGN KEYs (docs/fk-design.md) ---------------------------------------------------------------------- */

/* PostgreSQL's name for an FK it names (ChooseConstraintName): table_col1_col2_fkey, makeObjectName's shortening (the
 * longer part first) to 63 bytes, a number past a name taken */
static void fk_name(const char *t, const char *cols, unsigned pass, char out[IMDB_MAX_IDENT + 1])
{
    char label[16];
    snprintf(label, sizeof label, pass ? "fkey%u" : "fkey", pass);
    size_t l1 = strlen(t), l2 = strlen(cols), over = strlen(label) + 2, avail = IMDB_MAX_IDENT - over;
    while (l1 + l2 > avail) {
        if (l1 > l2) l1--;
        else l2--;
    }
    snprintf(out, IMDB_MAX_IDENT + 1, "%.*s_%.*s_%s", (int)l1, t, (int)l2, cols, label);
}

/* parsed FK k of st resolved against its child (ccur: the child's schema now, by position; child_id its table id) and
 * the catalog: the child's columns by position, the parent by id (the child itself for a self-reference, self its
 * version 1 then), the parent's key in its order (named parent columns: the whole key in any order, the child's
 * columns taken in the key's order then), named (given: free; else PostgreSQL's), the catalog's rules checked */
static int fk_resolve(xctx *x, const sql_stmt *st, int k, const imdb_sver *ccur, uint32_t child_id,
                      char taken[][IMDB_MAX_IDENT + 1], uint16_t ntaken, imdb_fk *out, imdb_err *e)
{
    const sql_fkdef *pf = &st->fks[k];
    memset(out, 0, sizeof *out);
    const char *child = ccur->s.name;
    bool self = !strcmp(pf->parent, child);
    imdb_table *p = self ? NULL : imdb_table_by_name(x->db, pf->parent);
    if (!self && !p) return no_table(x, pf->parent, e);
    const imdb_sver *pcur = self ? ccur : &p->hist.vers[p->hist.nvers - 1];
    const imdb_schema *ps = &pcur->s;
    out->parent = self ? child_id : p->s.id;
    out->ncols = pf->ncols;
    out->on_delete = pf->on_delete;
    out->on_update = pf->on_update;
    if (!ps->npk) { /* format 2, slice 2: a keyless parent (keyless-design 9), PostgreSQL 14's refusals: no columns named, 42704;
                     * columns no UNIQUE index holds, 42830. Columns a UNIQUE index holds exactly PostgreSQL takes: a later step */
        if (!pf->npcols)
            return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_UNDEFINED_OBJECT, "there is no primary key for referenced table \"%s\"",
                               ps->name);
        const imdb_table *ip = p ? p : imdb_table_by_name(x->db, pf->parent); /* (a CREATE's own table: none yet) */
        for (uint32_t i = 0; ip && i < ip->nidx; i++) {
            const imdb_index_def *d = &ip->idx[i].d;
            bool same = (d->flags & IMDB_INDEX_UNIQUE) && d->ncols == pf->npcols;
            for (uint8_t a = 0; same && a < pf->npcols; a++) {
                bool in = false;
                for (uint8_t j = 0; j < d->ncols; j++) in |= imdb_schema_col(&ip->s, pf->pcols[a]) == (int)d->cols[j];
                same = in;
            }
            if (same)
                return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "a FOREIGN KEY to unique index %s of table %s, which has no PRIMARY KEY: "
                                 "a later step (a FOREIGN KEY references a PRIMARY KEY today)", d->name, ps->name);
        }
        return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_INVALID_FOREIGN_KEY, "there is no unique constraint matching given keys "
                           "for referenced table \"%s\"", ps->name);
    }
    if (pf->npcols && pf->npcols != ps->npk)
        return imdb_fail(e, IMDB_ERR_INVALID, "a FOREIGN KEY references the whole primary key of table %s (%u columns)", ps->name,
                         ps->npk);
    if (pf->ncols != ps->npk)
        return imdb_fail(e, IMDB_ERR_INVALID, "a FOREIGN KEY of %u columns references table %s, whose primary key has %u",
                         pf->ncols, ps->name, ps->npk);
    uint16_t order[IMDB_MAX_KEY_COLS]; /* key column i is the child's column named at order[i] */
    for (uint8_t i = 0; i < pf->ncols; i++) order[i] = i;
    if (pf->npcols) {
        for (uint8_t j = 0; j < pf->npcols; j++) {
            int pc = imdb_schema_col(ps, pf->pcols[j]);
            int at = -1;
            for (int i = 0; pc >= 0 && i < ps->npk; i++)
                if (ps->key[i] == pc) at = i;
            if (at < 0)
                return imdb_fail(e, IMDB_ERR_INVALID, "a FOREIGN KEY references table %s's primary key: %s is not in it", ps->name,
                                 pf->pcols[j]);
            for (uint8_t i = 0; i < j; i++)
                if (!strcmp(pf->pcols[i], pf->pcols[j])) return imdb_fail(e, IMDB_ERR_INVALID, "a FOREIGN KEY names %s twice", pf->pcols[j]);
            order[at] = j;
        }
    }
    char joined[IMDB_MAX_IDENT * IMDB_MAX_KEY_COLS + IMDB_MAX_KEY_COLS];
    size_t jl = 0;
    for (uint8_t i = 0; i < pf->ncols; i++) {
        int c = imdb_schema_col(&ccur->s, pf->cols[order[i]]);
        if (c < 0) return imdb_fail(e, IMDB_ERR_INVALID, "a FOREIGN KEY names column %s, which table %s lacks", pf->cols[order[i]], child);
        out->cols[i] = ccur->pos[c];
        out->pcols[i] = pcur->pos[ps->key[i]];
    }
    for (uint8_t i = 0; i < pf->ncols; i++) /* the name: the columns as written */
        jl += (size_t)snprintf(joined + jl, sizeof joined - jl, "%s%s", i ? "_" : "", pf->cols[i]);
    if (pf->name[0]) {
        for (uint16_t t2 = 0; t2 < ntaken; t2++)
            if (!strcmp(taken[t2], pf->name))
                return imdb_fail_c(e, IMDB_ERR_CONSTRAINT, IMDB_COND_DUPLICATE_OBJECT, "constraint %s for table %s already exists", pf->name, child);
        snprintf(out->name, sizeof out->name, "%s", pf->name);
    } else {
        for (unsigned pass = 0;; pass++) {
            fk_name(child, joined, pass, out->name);
            bool used = false;
            for (uint16_t t2 = 0; t2 < ntaken && !used; t2++) used = !strcmp(taken[t2], out->name);
            if (!used) break;
        }
    }
    return imdb_fk_def_check(ccur, pcur, true, out, e);
}

static int fk_cmp_name(const void *a, const void *b) { return strcmp(((const imdb_fk *)a)->name, ((const imdb_fk *)b)->name); }

/* a CREATE's FKs resolved (its schema version 1, its id the next), named past its CHECKs' names: op 29's list, by name */
static int create_fks(xctx *x, const sql_stmt *st, const imdb_check *ck, imdb_fk *out, imdb_err *e)
{
    imdb_sver *v1 = imdb_alloc(sizeof *v1, e);
    if (!v1) return e->code;
    v1->s = st->schema;
    v1->npos = st->schema.ncols;
    for (uint16_t i = 0; i < IMDB_MAX_COLS; i++) v1->at[i] = (int8_t)(i < st->schema.ncols ? i : -1);
    for (uint16_t i = 0; i < st->schema.ncols; i++) v1->pos[i] = i;
    char taken[IMDB_MAX_CHECKS + IMDB_MAX_FKS][IMDB_MAX_IDENT + 1];
    uint16_t nt = 0;
    for (uint16_t i = 0; i < st->nchecks; i++) snprintf(taken[nt++], sizeof taken[0], "%.*s", (int)IMDB_MAX_IDENT, ck[i].name);
    int rc = IMDB_OK;
    for (uint8_t k = 0; k < st->nfks && !rc; k++)
        if (!(rc = fk_resolve(x, st, k, v1, x->db->nt, taken, nt, &out[k], e))) snprintf(taken[nt++], sizeof taken[0], "%.*s", (int)IMDB_MAX_IDENT, out[k].name);
    imdb_free(v1);
    if (!rc) qsort(out, st->nfks, sizeof *out, fk_cmp_name);
    return rc;
}

/* ALTER TABLE t ADD FOREIGN KEY: resolved against t now, named past its live constraints' names */
static int alter_fk_op(xctx *x, const sql_stmt *st, imdb_table *t, imdb_fk *fk, imdb_op *o, imdb_err *e)
{
    char taken[IMDB_MAX_CHECKS + IMDB_MAX_FKS][IMDB_MAX_IDENT + 1];
    uint16_t nt = 0;
    for (uint16_t i = 0; i < t->hist.nchk; i++) snprintf(taken[nt++], sizeof taken[0], "%.*s", (int)IMDB_MAX_IDENT, t->hist.chk[i].name);
    for (uint16_t i = 0; i < t->hist.nfk; i++) snprintf(taken[nt++], sizeof taken[0], "%.*s", (int)IMDB_MAX_IDENT, t->hist.fk[i].name);
    if (fk_resolve(x, st, 0, &t->hist.vers[t->hist.nvers - 1], t->s.id, taken, nt, fk, e)) return e->code;
    o->fk = fk;
    o->nfk = 1;
    return IMDB_OK;
}
/* t's live CHECKs compiled for its history as it is (a write's: the first after the history changed compiles them) */
static int chk_ready(imdb_db *db, imdb_table *t, imdb_err *e)
{
    const imdb_schema_hist *h = &t->hist;
    if (t->chkc && t->chkc->ver == h->nvers) return IMDB_OK;
    imdb_check_free(t->chkc);
    t->chkc = NULL;
    const char *tx[IMDB_MAX_CHECKS];
    uint32_t tl[IMDB_MAX_CHECKS];
    for (uint16_t i = 0; i < h->nchk; i++) tx[i] = h->chk[i].text, tl[i] = h->chk[i].len;
    struct imdb_chkc *c;
    imdb_heap_exempt_begin(); /* the table's, kept past the statement */
    int rc = chk_compile(&t->s, tx, tl, h->nchk, &c, NULL, e);
    imdb_heap_exempt_end();
    if (rc) return rc;
    c->ver = h->nvers;
    t->chkc = c;
    return IMDB_OK;
}

/* item i of c on a row: 1 TRUE or NULL (it holds), 0 FALSE, or an evaluation's error */
static int chk_eval(const struct imdb_chkc *c, uint16_t i, const imdb_value *vals, imdb_xarena *ar, int *holds, imdb_err *e)
{
    imdb_xenv env;
    memset(&env, 0, sizeof env);
    env.arena = ar;
    imdb_xval v;
    if (imdb_x_eval(&c->st, c->xn, c->st.ex[c->st.items[i].expr].l, vals, NULL, &env, &v, e)) return e->code;
    *holds = v.null || v.i != 0;
    return IMDB_OK;
}

int imdb_check_row(imdb_db *db, imdb_table *t, const imdb_value *vals, imdb_err *e)
{
    if (!t->hist.nchk) return IMDB_OK;
    if (chk_ready(db, t, e)) return e->code;
    imdb_xarena ar = {0};
    int rc = IMDB_OK;
    for (uint16_t i = 0; i < t->chkc->n && !rc; i++) { /* by name, PostgreSQL's order: the first that fails is named */
        int holds = 1;
        if (!(rc = chk_eval(t->chkc, i, vals, &ar, &holds, e)) && !holds)
            rc = imdb_fail_c(e, IMDB_ERR_CONSTRAINT, IMDB_COND_CHECK_VIOLATION, "new row for table %s violates check constraint %s", t->s.name,
                           t->hist.chk[i].name);
    }
    imdb_xarena_free(&ar);
    return rc;
}

/* the tests' one CHECK on one row (db.h): the engine's verdict, against the auditor's */
int imdb_check_eval_text(const imdb_schema *s, const char *text, uint32_t len, const imdb_value *rows, uint32_t nrows,
                         int *out, imdb_err *e)
{
    struct imdb_chkc *c;
    int rc = chk_compile(s, &text, &len, 1, &c, NULL, e);
    if (rc) return rc;
    imdb_xarena ar = {0};
    for (uint32_t r = 0; r < nrows; r++) {
        int holds = 0;
        imdb_err e2 = {0};
        int er = chk_eval(c, 0, rows + (size_t)r * s->ncols, &ar, &holds, &e2);
        out[r] = er ? er : holds;
        imdb_xarena_free(&ar);
    }
    imdb_check_free(c);
    return IMDB_OK;
}

/* F2c, the tests': text bound as column c's generation expression of s (genmask: s's generated columns), then on each of
 * nrows rows: out[r] 0 and vals[r] the value assigned (a TEXT in ar), 1 its evaluation failed, 2 its assignment */
int imdb_gen_eval_text(const imdb_schema *s, uint16_t c, uint64_t genmask, const char *text, uint32_t len, const imdb_value *rows,
                       uint32_t nrows, int *out, imdb_value *vals, struct imdb_xarena *ar, imdb_err *e)
{
    struct imdb_chkc *cc;
    int rc = chk_compile_ex(s, &text, &len, 1, &c, genmask, &cc, NULL, e);
    if (rc) return rc;
    imdb_xenv env;
    memset(&env, 0, sizeof env);
    env.arena = ar;
    for (uint32_t r = 0; r < nrows; r++) {
        imdb_xval v;
        imdb_err e2 = {0};
        memset(&vals[r], 0, sizeof vals[r]);
        if (imdb_x_eval(&cc->st, cc->xn, cc->st.ex[cc->st.items[0].expr].l, rows + (size_t)r * s->ncols, NULL, &env, &v, &e2)) out[r] = 1;
        else out[r] = imdb_x_assign(&s->cols[c], &v, &vals[r], &e2) ? 2 : 0;
        if (!out[r] && imdb_type_bytes(vals[r].type) && !vals[r].null && vals[r].len) { /* a literal's bytes are the compiled set's */
            uint8_t *p = imdb_xarena_alloc(ar, vals[r].len, e);
            if (!p) {
                imdb_check_free(cc);
                return e->code;
            }
            memcpy(p, vals[r].s, vals[r].len);
            vals[r].s = p;
        }
    }
    imdb_check_free(cc);
    return IMDB_OK;
}

int imdb_check_rows(imdb_db *db, imdb_table *t, const char *name, const char *text, uint32_t len, imdb_err *e)
{
    struct imdb_chkc *c;
    imdb_heap_exempt_begin();
    int rc = chk_compile(&t->s, &text, &len, 1, &c, NULL, e);
    imdb_heap_exempt_end();
    if (rc) return rc;
    imdb_xarena ar = {0};
    imdb_value vals[IMDB_MAX_COLS];
    for (uint64_t vid = imdb_v_next(t, 0); vid < t->nver && !rc; vid = imdb_v_next(t, vid + 1)) {
        const imdb_version *v = imdb_vh(t, vid);
        if (v->end != IMDB_LIVE || (v->flags & (IMDB_V_STUB | IMDB_V_PURGED))) continue; /* an erased row's payload is gone */
        int holds = 1;
        imdb_xmark m = imdb_xarena_mark(&ar);
        if ((rc = imdb_version_values_v(t, v, vals, e)) || (rc = chk_eval(c, 0, vals, &ar, &holds, e))) break;
        imdb_xarena_reset(&ar, m);
        if (!holds) rc = imdb_fail_c(e, IMDB_ERR_CONSTRAINT, IMDB_COND_CHECK_VIOLATION, "check constraint %s of table %s is violated by some row", name, t->s.name);
    }
    imdb_xarena_free(&ar);
    imdb_check_free(c);
    return rc;
}

/* PostgreSQL's name for a CHECK it names (ChooseConstraintName): table_column_check for one that reads one column,
 * table_check otherwise, check1, check2 ... past a name taken, the table's and column's names shortened (the longer
 * first) so it fits IMDB_MAX_IDENT */
static void chk_name(const char *t, const char *c, unsigned pass, char out[IMDB_MAX_IDENT + 1])
{
    char label[16];
    snprintf(label, sizeof label, pass ? "check%u" : "check", pass);
    size_t l1 = strlen(t), l2 = c ? strlen(c) : 0, over = strlen(label) + 1 + (c ? 1 : 0), avail = IMDB_MAX_IDENT - over;
    while (l1 + l2 > avail) {
        if (l1 > l2) l1--;
        else l2--;
    }
    snprintf(out, IMDB_MAX_IDENT + 1, "%.*s%s%.*s_%s", (int)l1, t, c ? "_" : "", (int)l2, c ? c : "", label);
}

/* name i of n names chosen or given: given ones must be free, chosen ones avoid every name taken so far (taken[]) */
static int chk_take(const char *table, const imdb_schema *s, const char *given, uint64_t cols, char taken[][IMDB_MAX_IDENT + 1],
                    uint16_t ntaken, char out[IMDB_MAX_IDENT + 1], imdb_err *e)
{
    if (given[0]) {
        for (uint16_t k = 0; k < ntaken; k++)
            if (!strcmp(taken[k], given)) return imdb_fail_c(e, IMDB_ERR_CONSTRAINT, IMDB_COND_DUPLICATE_OBJECT, "constraint %s for table %s already exists", given, table);
        snprintf(out, IMDB_MAX_IDENT + 1, "%s", given);
        return IMDB_OK;
    }
    const char *col = NULL;
    if (cols && !(cols & (cols - 1))) col = s->cols[__builtin_ctzll(cols)].name;
    for (unsigned pass = 0;; pass++) {
        chk_name(table, col, pass, out);
        bool used = false;
        for (uint16_t k = 0; k < ntaken && !used; k++) used = !strcmp(taken[k], out);
        if (!used) return IMDB_OK;
    }
}

static int chk_cmp_name(const void *a, const void *b) { return strcmp(((const imdb_check *)a)->name, ((const imdb_check *)b)->name); }

/* F2b-1: a CREATE's CHECKs, each bound against its schema and named: op 28's list, by name, its texts in x's text */
static int create_checks(xctx *x, const sql_stmt *st, imdb_check *out, imdb_err *e)
{
    char taken[IMDB_MAX_CHECKS][IMDB_MAX_IDENT + 1];
    uint32_t total = 0;
    for (uint16_t i = 0; i < st->nchecks; i++) {
        const char *tx = x->sql + st->checks[i].off;
        uint32_t tl = st->checks[i].len;
        uint64_t cols = 0;
        if (imdb_check_bind(&st->schema, tx, tl, &cols, e)) return e->code;
        if (chk_take(st->schema.name, &st->schema, st->checks[i].name, cols, taken, i, taken[i], e)) return e->code;
        total += tl;
        out[i] = (imdb_check){.len = tl, .text = tx};
        snprintf(out[i].name, sizeof out[i].name, "%s", taken[i]);
    }
    if (total > IMDB_MAX_CHECK_TEXT)
        return imdb_fail(e, IMDB_ERR_LIMIT, "a table's CHECKs of more than %u bytes together", IMDB_MAX_CHECK_TEXT);
    qsort(out, st->nchecks, sizeof *out, chk_cmp_name);
    return IMDB_OK;
}

/* F2b-1: ALTER TABLE ... ADD CHECK's one, bound against the table and named among its live ones */
static int alter_check_op(xctx *x, const sql_stmt *st, imdb_table *t, imdb_op *o, imdb_err *e)
{
    char taken[IMDB_MAX_CHECKS + 1][IMDB_MAX_IDENT + 1];
    const imdb_schema_hist *h = &t->hist;
    const char *tx = x->sql + st->checks[0].off;
    uint32_t tl = st->checks[0].len;
    uint64_t cols = 0;
    for (uint16_t k = 0; k < h->nchk; k++) snprintf(taken[k], sizeof taken[k], "%s", h->chk[k].name);
    if (imdb_check_bind(&t->s, tx, tl, &cols, e)) return e->code;
    imdb_check *c = imdb_alloc(sizeof *c + tl + 1, e);
    if (!c) return e->code;
    o->chk = c;
    o->nchk = 1;
    char *tp = (char *)(c + 1);
    memcpy(tp, tx, tl);
    tp[tl] = 0;
    c->text = tp;
    c->len = tl;
    return chk_take(t->s.name, &t->s, st->checks[0].name, cols, taken, h->nchk, c->name, e);
}

/* f2keys K2: ALTER TABLE t ADD [CONSTRAINT name] UNIQUE (c, ...), format 2's UNIQUE constraint: a UNIQUE index marked as one
 * (IMDB_INDEX_CONSTRAINT: table_constraints' and key_column_usage's rows, DROP CONSTRAINT's, DROP INDEX refused), op 14 alone
 * in its commit as CREATE INDEX's. Its name the given one (a relation's 42P07; a CHECK's, a FOREIGN KEY's or the key's of the
 * table 42710, PostgreSQL 14's words) or PostgreSQL's t_a_b_key, then _key1, ... past every relation (uniq_defs' rule). A
 * format-1 copy has no such mark: refused by name there (CREATE UNIQUE INDEX is format 1's) */
static int alter_unique(xctx *x, const sql_stmt *st, imdb_table *t, imdb_err *e)
{
    if (x->db->log_format < 2)
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "ALTER TABLE ... ADD UNIQUE needs format 2 (imagedb upgrade DIR --format 2); "
                                                  "CREATE UNIQUE INDEX is format 1's");
    const sql_uniq *q = &st->uniq[0];
    imdb_index_def d;
    memset(&d, 0, sizeof d);
    d.flags = IMDB_INDEX_UNIQUE | IMDB_INDEX_CONSTRAINT;
    d.ncols = q->ncols;
    for (uint8_t c = 0; c < q->ncols; c++) {
        int col = imdb_schema_col(&t->s, q->cols[c]);
        if (col < 0) return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_UNDEFINED_COLUMN, "column \"%s\" named in key does not exist", q->cols[c]);
        d.cols[c] = (uint16_t)col;
    }
    char kn[IMDB_MAX_IDENT + 1];
    if (q->name[0]) {
        if (imdb_relation_named(x->db, q->name))
            return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DUPLICATE_TABLE, "relation \"%s\" already exists", q->name);
        if (imdb_hist_check(&t->hist, q->name) >= 0 || imdb_hist_fk(&t->hist, q->name) >= 0 || (imdb_key_name(x->db, t, kn) && !strcmp(kn, q->name)))
            return imdb_fail_c(e, IMDB_ERR_CONSTRAINT, IMDB_COND_DUPLICATE_OBJECT, "constraint \"%s\" for relation \"%s\" already exists",
                               q->name, t->s.name);
        snprintf(d.name, sizeof d.name, "%s", q->name);
    } else {
        char nm[(IMDB_MAX_INDEX_COLS + 1) * (IMDB_MAX_IDENT + 1) + 16];
        size_t at = (size_t)snprintf(nm, sizeof nm, "%s", t->s.name);
        for (uint8_t c = 0; c < q->ncols; c++) at += (size_t)snprintf(nm + at, sizeof nm - at, "_%s", q->cols[c]);
        for (unsigned k = 0;; k++) {
            if (k) snprintf(nm + at, sizeof nm - at, "_key%u", k);
            else snprintf(nm + at, sizeof nm - at, "_key");
            if (strlen(nm) > IMDB_MAX_IDENT || k > 99)
                return imdb_fail(e, IMDB_ERR_LIMIT, "a UNIQUE constraint's own name past %u bytes: name it (CONSTRAINT name UNIQUE)", IMDB_MAX_IDENT);
            if (!imdb_relation_named(x->db, nm) && imdb_hist_check(&t->hist, nm) < 0 && imdb_hist_fk(&t->hist, nm) < 0) break;
        }
        memcpy(d.name, nm, strlen(nm) + 1);
    }
    return imdb_create_index(x->db, t, &d, e);
}

int imdb_view_names_col(const imdb_db *db, uint32_t table, const char *col, const char **name, imdb_err *e)
{
    *name = NULL;
    if (!db->nviews) return IMDB_OK;
    bool *rd = imdb_alloc_array(db->nviews, sizeof *rd, e);
    if (!rd) return e->code;
    for (bool more = true; more;) { /* the live views reading the table, through other views too: to a fixed point */
        more = false;
        for (uint32_t i = 0; i < db->nviews; i++) {
            const imdb_view *v = &db->views[i];
            for (uint16_t k = 0; !rd[i] && !v->dropped_at && v->def && k < v->def->ndeps; k++) {
                const imdb_viewdep *d = &v->def->deps[k];
                if ((d->kind == IMDB_VIEWDEP_TABLE && d->id == table) ||
                    (d->kind == IMDB_VIEWDEP_VIEW && d->id < db->nviews && rd[d->id]))
                    rd[i] = more = true;
            }
        }
    }
    int rc = IMDB_OK;
    for (uint32_t i = 0; i < db->nviews && !rc && !*name; i++) {
        bool has = false;
        if (rd[i] && !(rc = imdb_sql_names_ident(db->views[i].def->text, db->views[i].def->text_len, col, &has, e)) && has)
            *name = db->views[i].name;
    }
    imdb_free(rd);
    return rc;
}

/* a logged view's text bound against the catalog as it stands (grow: a table counted one column wider, an ADD COLUMN's
 * check) */
static int view_rebind(imdb_db *db, const imdb_viewdef *def, const imdb_table *grow, uint64_t at, imdb_err *e)
{
    imdb_session ss;
    imdb_session_init(&ss, db);
    sql_stmt *vs = imdb_alloc(sizeof *vs, e);
    if (!vs) return e->code;
    imdb_err pe = {0};
    int rc = imdb_sql_parse(def->text, def->text_len, vs, &pe);
    if (rc) {
        imdb_free(vs);
        return rc == IMDB_ERR_NOMEM || rc == IMDB_ERR_LIMIT ? imdb_fail(e, rc, "view %u: %s", def->id, pe.msg)
                                                            : imdb_fail(e, IMDB_ERR_CORRUPT, "view %u: its text does not parse",
                                                                        def->id);
    }
    xctx x = {.ss = &ss, .db = db, .sql = def->text, .st = vs, .grow_t = grow, .vat = at};
    imdb_result pr;
    imdb_result_init(&pr);
    xdeps *deps = xalloc(&x, sizeof *deps, e);
    if (!deps) rc = e->code;
    else if (vs->kind != ST_SELECT || view_shape(vs, false, &pe))
        rc = imdb_fail(e, IMDB_ERR_CORRUPT, "view %u: its text is not a query a view may hold", def->id);
    else if ((rc = view_probe(&x, vs, &pr, deps, &pe)))
        rc = rc == IMDB_ERR_NOMEM || rc == IMDB_ERR_LIMIT ? imdb_fail(e, rc, "view %u: %s", def->id, pe.msg)
                                                          : imdb_fail(e, IMDB_ERR_CORRUPT, "view %u: its text does not bind "
                                                                      "against the catalog at its commit (%s)", def->id, pe.msg);
    bool same = !rc && pr.ncols == def->ncols && deps->n == def->ndeps;
    for (uint16_t c = 0; same && c < def->ncols; c++)
        same = pr.ctype[c] == def->cols[c].type && (def->cols[c].type != IMDB_T_DECIMAL || pr.cscale[c] == def->cols[c].scale) &&
               ((def->cols[c].type != IMDB_T_ENUM && def->cols[c].type != IMDB_T_CHAR) || pr.ceid[c] == def->cols[c].eid); /* F3g; format 2: n */
    for (uint16_t k = 0; same && k < def->ndeps; k++)
        same = deps->d[k].kind == def->deps[k].kind && deps->d[k].id == def->deps[k].id;
    if (!rc && !same)
        rc = imdb_fail(e, IMDB_ERR_CORRUPT, "view %u: its text yields other columns or dependencies than it logged", def->id);
    imdb_result_free(&pr);
    xfree(&x);
    imdb_sql_stmt_free(vs);
    imdb_free(vs);
    imdb_session_close(&ss);
    return rc;
}

int imdb_view_rebind(imdb_db *db, const imdb_viewdef *def, imdb_err *e) { return view_rebind(db, def, NULL, 0, e); }
int imdb_view_rebind_at(imdb_db *db, const imdb_viewdef *def, uint64_t at, imdb_err *e) { return view_rebind(db, def, NULL, at, e); }

static bool g_add_unchecked; /* tests: an ADD COLUMN past a view's 64-column join taken (an older binary's history) */
void imdb_sql_set_view_unchecked(bool on) { g_view_unchecked = on; }
void imdb_sql_set_add_unchecked(bool on) { g_add_unchecked = on; }

/* the width rule's refusal in a probe's words (the 64-column join: a two-table join's limit, a view's rule) */
static bool width_refused(const imdb_err *pe)
{
    return strstr(pe->msg, "a join reads at most") || strstr(pe->msg, "joins tables of more than");
}

/* the 14:2x finding: ALTER TABLE t ADD COLUMN refused where a live view joins t and the join would hold more than 64
 * columns (a view's join holds 64 at most, format 1's binders: VERIFY re-binds each live view against the catalog as it
 * stands, a dump's restore creates it again). Each live view probed with t one column wider; refused when that probe meets
 * the width rule and the view as the catalog stands does not (a view already past it, an older binary's ADD, blocks no
 * other ADD); a probe's allocation failure fails the ADD (closed); any other refusal is not this rule's */
int imdb_view_add_check(imdb_db *db, const imdb_table *t, imdb_err *e)
{
    if (g_add_unchecked) return IMDB_OK; /* tests: an older binary's ADD */
    for (uint32_t i = 0; i < db->nviews; i++) {
        const imdb_view *v = &db->views[i];
        if (v->dropped_at || !v->def) continue;
        imdb_err pg = {0}, pp = {0};
        int rg = view_rebind(db, v->def, t, 0, &pg);
        if (rg == IMDB_ERR_NOMEM) return imdb_fail(e, IMDB_ERR_NOMEM, "ALTER TABLE %s ADD COLUMN: view %s: %s", t->s.name, v->name, pg.msg);
        if (!rg || !width_refused(&pg)) continue;
        int rp = view_rebind(db, v->def, NULL, 0, &pp);
        if (rp == IMDB_ERR_NOMEM) return imdb_fail(e, IMDB_ERR_NOMEM, "ALTER TABLE %s ADD COLUMN: view %s: %s", t->s.name, v->name, pp.msg);
        if (rp && width_refused(&pp)) continue; /* past it already: not this ADD's */
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "ALTER TABLE %s ADD COLUMN: view %s would join tables of more than %u "
                         "columns together (a view's join holds %u at most: format 1's binders read %u)", t->s.name, v->name,
                         IMDB_MAX_COLS, IMDB_MAX_COLS, IMDB_MAX_COLS);
    }
    return IMDB_OK;
}

/* SELECT ... FOR UPDATE: every selected committed row must still be live when the
 * transaction commits (optimistic: a concurrent writer wins, this commit then
 * conflicts). The transaction's own pending rows need no lock. */
static int lock_rows(xctx *x, imdb_table *t, const sink *k, imdb_err *e)
{
    int rc = imdb_txn_lock_rows(x->db, &x->ss->txn, t, k->vids, k->nvids, e);
    if (rc == IMDB_ERR_CONFLICT) imdb_txn_doom(&x->ss->txn, e->msg);
    return rc;
}

/* The rest of a result's read point (snap is set): db id, commit snap's hash and recorded digest
 * (the commit index, loaded on demand below the snapshot it opened from), the lake then. */
static int read_point(xctx *x, imdb_result *r, imdb_err *e)
{
    imdb_db *db = x->db;
    memcpy(r->db_id, db->db_id, 16);
    if (r->snap == 0) {
        imdb_genesis_hash(db->db_id, r->head);
        imdb_lthash z;
        imdb_lthash_zero(&z);
        imdb_lthash_digest(x->db->meta.digest_alg, &z, r->digest);
    } else {
        const imdb_commit_info *ci = imdb_ci_at(db, r->snap, e);
        if (!ci) return e->code;
        memcpy(r->head, ci->hash, 32);
        memcpy(r->digest, ci->digest, 32);
    }
    r->lake_seq = db->lake_seq;
    memcpy(r->lake_manifest, db->lake_manifest, 32);
    r->show_identity = x->ss->show_identity;
    return IMDB_OK;
}

/* ---- joins: two tables, one equality (design.md §5, "Joins") ------------------------------------
 * Each side runs its own read path (index, ordered, scan) with its own predicates. The hash join
 * puts one side's rows into a hash of the join key (the build side) and the other's probe it. The
 * index nested-loop join (plan C) runs, for each row of one side, the other side's own read path
 * with ON's equality as one more predicate, served by that side's primary key, its subject or an
 * index whose first column is the key: the probe is an existing read path, every candidate checked
 * like any row. A joined row is side 0's columns, then side 1's. LEFT keeps every side-0 row,
 * NULL-extended where nothing matched. The cross-check runs the hash join building side 0 with
 * each side read by scan (by store where the first plan read it by scan), so it shares no read
 * path and no lookup with the first plan; emit, the post-join filter, the order and the projection
 * are common to every plan and are checked by the tests' nested-loop oracle instead (t_join.c).
 * Every read path feeds its sink on the statement's thread (the executor has no parallel loop), so
 * the sinks below write the join's state without locks. */

typedef struct jctx {
    xctx *x;
    imdb_table *t[2];
    imdb_table *ct;              /* the combined columns, for the statement's sink and its result */
    int key[2];                  /* the ON column of each side */
    bool keep[2];                /* P2 S3: the sides whose every row is kept, NULL-extended where nothing matched:
                                  * LEFT side 0, RIGHT side 1, FULL both (left: keep[0]) */
    uint8_t nkey;                /* P2 S3: key pairs, keys[s][i] (key[s] is keys[s][0]); 0 (CROSS): one key, every pair */
    int16_t keys[2][IMDB_MAX_JOIN_KEYS];
    imdb_buf kbuf;               /* a row's key pairs encoded (nkey > 1) */
    uint16_t onc[IMDB_MAX_PREDICATES]; /* P2 S3: ON's conditions besides its key pairs, on each candidate pair */
    uint16_t nonc;
    imdb_value nulls0[IMDB_MAX_COLS]; /* P2 S3: side 0 NULL-extended (RIGHT, FULL) */
    qspec post0;                 /* P2 S3: WHERE on side 0 when side 1 is kept, applied to joined rows */
    uint16_t nc[2];
    bool proj;                        /* N slice 2a: the combined row carries the kept columns alone (past 64 together) */
    uint16_t m[2];                    /* each side's columns in the combined row (nc[] unless proj) */
    uint16_t kc[2][IMDB_MAX_COLS];    /* each side's carried columns in column order (identity unless proj) */
    int16_t jmap[2][IMDB_MAX_COLS];   /* a side's column at its combined position, -1 not carried */
    bool left;
    qspec post;                  /* LEFT: WHERE on side 1, applied to joined rows (np 0: none) */
    int build;                   /* the side hashed; the other probes it */
    imdb_hmap map;               /* join key -> list */
    imdb_vlist *lists;           /* per key: build entries */
    uint32_t nlists, caplists;
    uint64_t *ent;               /* build entry -> its vid */
    uint8_t *matched;            /* LEFT with side 0 built: entries ON matched */
    uint64_t nent, capent;
    uint16_t need[IMDB_MAX_COLS]; /* the build side's columns read after the build (join_need) */
    uint16_t nneed;
    imdb_value *kept;            /* build entry o's need columns, at kept[o * nneed] */
    uint64_t capkept;            /* the entries kept has room for */
    uint8_t **chunks;            /* their TEXT bytes, in chunks of JOIN_CHUNK that never move */
    uint32_t nchunks, capchunks, chunk_used;
    imdb_value brow[IMDB_MAX_COLS]; /* a build row as the probe reads it: its need columns */
    imdb_value nulls[IMDB_MAX_COLS]; /* side 1 NULL-extended */
    int outer;                   /* plan C: the side whose rows probe the other */
    qspec probe;                 /* plan C: the other side's predicates and ON's equality, at p[kp] */
    uint16_t kp;
    int probe_path;              /* IMDB_PATH_INDEX or IMDB_PATH_ORDERED (join_probe_setup), never another */
    sink *inner;                 /* the probe's sink, one for every outer row */
    uint64_t ovid;               /* the outer row a probe is for, and its values */
    const imdb_value *ovals;
    bool omatched;               /* the probe found a row ON matches (LEFT: else NULL-extended) */
    int ran[2];                  /* each side's read path in the last plan (the cross-check's rule) */
    sink *out;                   /* aggregates and groups take joined rows; rows are kept as pairs */
    bool rows;
    uint64_t (*pairs)[2];
    uint64_t npairs, cappairs;
    uint64_t budget, used;       /* the build side and the pairs count against the result's cap */
    uint16_t resid[IMDB_MAX_PREDICATES]; /* WHERE's tree conjuncts, on the joined row (join_emit), any plan's */
    uint16_t nresid;
} jctx;

/* s106: a join's output columns' origins: each plain item's or star's column back to its side and that side's column (m[], kc[]:
 * the identity unless the join is projected), then that side's origin (a base table's, a row set's carried) */
static void join_origins(const xctx *x, const sql_stmt *st, const sink *k, const jctx *j, imdb_result *r)
{
    uint16_t n = st->star ? (uint16_t)(j->m[0] + j->m[1]) : st->nitems;
    for (uint16_t i = 0; i < n && i < IMDB_MAX_COLS; i++) {
        int c = st->star ? (int)i : !st->items[i].expr && st->items[i].agg == AGG_NONE && k ? k->item_col[i] : -1;
        if (c < 0 || c >= j->m[0] + j->m[1]) continue;
        int s = c < j->m[0] ? 0 : 1;
        origin_of(x, j->t[s], s ? j->kc[1][c - j->m[0]] : j->kc[0][c], &r->corel[i], &r->catt[i]);
    }
}

enum { JOIN_CHUNK = 1u << 16 }; /* more than IMDB_MAX_TEXT: a chunk holds any value whole */

/* a join key as the map takes it: TEXT (and F3e a DECIMAL) itself, every other type its int64; false: NULL */
static bool join_key(const imdb_value *v, imdb_value *k)
{
    if (v->null) return false;
    /* F3e: a DECIMAL keeps its type: the map hashes and compares its 128 bits (either form), never its low 64 alone */
    *k = imdb_type_bytes(v->type) || v->type == IMDB_T_DECIMAL ? *v : (imdb_value){.type = IMDB_T_INT64, .i = v->i};
    return true;
}

/* P2 S3: a row's join key: one pair's column as join_key reads it; several pairs encoded together (key_enc; a NULL in
 * any: no key, as NULL = x is unknown); none (CROSS): one key for every row. 1 a key, 0 none, or an error */
static int join_rowkey(jctx *j, int side, const imdb_value *vals, imdb_value *k, imdb_err *e)
{
    if (j->nkey == 1) return join_key(&vals[j->key[side]], k);
    if (!j->nkey) {
        *k = (imdb_value){.type = IMDB_T_INT64};
        return 1;
    }
    j->kbuf.len = 0;
    for (uint8_t i = 0; i < j->nkey; i++) {
        const imdb_value *v = &vals[j->keys[side][i]];
        if (v->null) return 0;
        imdb_xval xv;
        imdb_x_from_value(v, &xv);
        key_enc(&j->kbuf, &xv);
    }
    if (imdb_buf_check(&j->kbuf, e)) return e->code;
    *k = (imdb_value){.type = IMDB_T_TEXT, .s = j->kbuf.p, .len = (uint32_t)j->kbuf.len};
    return 1;
}

/* N slice 2a: the joined row from its two sides' rows (each in its own columns): side 0's carried columns, then side 1's */
static void join_cv(const jctx *j, imdb_value *cv, const imdb_value *a, const imdb_value *b)
{
    if (!j->proj) {
        memcpy(cv, a, j->nc[0] * sizeof *cv);
        memcpy(cv + j->nc[0], b, j->nc[1] * sizeof *cv);
        return;
    }
    for (uint16_t i = 0; i < j->m[0]; i++) cv[i] = a[j->kc[0][i]];
    for (uint16_t i = 0; i < j->m[1]; i++) cv[j->m[0] + i] = b[j->kc[1][i]];
}

/* a side's column at its combined position (jpos's, for jctx's users), -1 not carried */
static int jposj(const jctx *j, int side, int c)
{
    return j->proj ? j->jmap[side][c] : side ? j->nc[0] + c : c;
}

/* P2 S3: ON's other conditions on a candidate pair (side 0's row a, side 1's b): its key pairs past the first (plan C
 * probes by that one alone; equal and not NULL), then its other conditions, each TRUE (UNKNOWN fails, as in WHERE) */
static int join_on(jctx *j, const imdb_value *a, const imdb_value *b, bool *ok, imdb_err *e)
{
    *ok = true;
    for (uint8_t i = 1; i < j->nkey; i++) {
        const imdb_value *va = &a[j->keys[0][i]], *vb = &b[j->keys[1][i]];
        if (va->null || vb->null || imdb_value_cmp(va, vb) != 0) {
            *ok = false;
            return IMDB_OK;
        }
    }
    if (!j->nonc) return IMDB_OK;
    imdb_value cv[IMDB_MAX_COLS];
    join_cv(j, cv, a, b);
    xctx *x = j->x;
    imdb_xmark m = imdb_xarena_mark(&x->arena);
    for (uint16_t i = 0; i < j->nonc && *ok; i++) {
        imdb_xval v;
        if (imdb_x_eval(x->st, x->xn, j->onc[i], cv, NULL, &x->env, &v, e)) return e->code;
        *ok = imdb_x_true(&v);
    }
    imdb_xarena_reset(&x->arena, m);
    return IMDB_OK;
}

/* The working set's charges count what it uses, not what its arrays have allocated: doubling
 * leaves up to as much again uncounted (imdb_mem and res_row count capacities) */
static int join_charge(jctx *j, uint64_t bytes, imdb_err *e)
{
    j->used += bytes;
    if (j->used > j->budget) {
        j->x->own_limit = true; /* P2 S11: another plan may build the other side (xc_own) */
        return imdb_fail(e, IMDB_ERR_LIMIT, "a join over its cap of %llu bytes: narrow it with WHERE",
                         (unsigned long long)j->budget);
    }
    return IMDB_OK;
}

static void join_free(jctx *j)
{
    if (j->map.slots) imdb_hmap_free(&j->map);
    for (uint32_t i = 0; i < j->nlists; i++) imdb_free(j->lists[i].v);
    imdb_free(j->lists);
    imdb_free(j->ent);
    imdb_free(j->matched);
    imdb_free(j->pairs);
    if (j->kept) imdb_wipe(j->kept, (size_t)(j->capkept * j->nneed) * sizeof *j->kept); /* row values */
    imdb_free(j->kept);
    for (uint32_t i = 0; i < j->nchunks; i++) {
        imdb_wipe(j->chunks[i], JOIN_CHUNK);
        imdb_free(j->chunks[i]);
    }
    imdb_free(j->chunks);
    imdb_wipe(j->brow, sizeof j->brow);
    if (j->kbuf.p) imdb_wipe(j->kbuf.p, j->kbuf.cap); /* row values */
    imdb_buf_free(&j->kbuf);
    j->lists = NULL;
    j->ent = NULL;
    j->matched = NULL;
    j->pairs = NULL;
    j->kept = NULL;
    j->chunks = NULL;
    j->nlists = j->caplists = 0;
    j->nent = j->capent = j->npairs = j->cappairs = j->capkept = 0;
    j->nchunks = j->capchunks = j->chunk_used = 0;
    j->used = 0;
}

/* The build side's columns read after the build: the statement's sink's (aggregates, groups) and,
 * with side 1 built, the post-join filter's. Kept pairs read none: the result fetches its rows. */
static void join_need(jctx *j)
{
    bool use[IMDB_MAX_COLS] = {false}; /* the build side's columns */
    bool usep[IMDB_MAX_COLS] = {false}; /* N slice 2a: its combined positions (off + q), each carried column's */
    int off = j->build ? j->m[0] : 0, n = j->m[j->build];
    const sql_stmt *st = j->x->st;
    if (!j->rows) {
        const sink *k = j->out;
        for (uint16_t i = 0; i < k->st->nitems; i++) {
            if (k->item_col[i] >= off && k->item_col[i] < off + n) usep[k->item_col[i] - off] = true;
            x_cols(st, j->x, st->items[i].expr, usep, off, n);
        }
        if (k->mode == SINK_GROUP && k->gcol >= off && k->gcol < off + n) usep[k->gcol - off] = true;
        for (uint8_t g = 0; g < k->ngk; g++) x_cols(st, j->x, k->gk_ex[g], usep, off, n); /* P2 S2: every key's columns */
        x_cols(st, j->x, st->having, usep, off, n); /* HAVING's aggregates (1e) and ORDER BY's (1d) read it too */
        for (uint8_t o = 0; o < st->norder; o++)
            if (!st->ord_pos[o]) x_cols(st, j->x, st->ord_ex[o], usep, off, n);
    }
    for (uint16_t i = 0; i < j->nresid; i++) { /* the trees in WHERE read the joined row, kept pairs' too */
        x_cols(st, j->x, cmp_root(&st->where[j->resid[i]]), usep, off, n);
    }
    for (uint16_t i = 0; i < j->nonc; i++) x_cols(st, j->x, j->onc[i], usep, off, n); /* ON's other conditions */
    for (int q = 0; q < n; q++) /* N slice 2a: identity unless the join is projected */
        if (usep[q]) use[j->kc[j->build][q]] = true;
    for (uint16_t i = 0; j->build == 1 && i < j->post.np; i++) use[j->post.p[i].col] = true;
    for (uint16_t i = 0; j->build == 0 && i < j->post0.np; i++) use[j->post0.p[i].col] = true; /* P2 S3 */
    for (uint8_t i = 1; i < j->nkey; i++) use[j->keys[j->build][i]] = true; /* its pairs past the first (join_on) */
    j->nneed = 0;
    for (int c = 0; c < j->nc[j->build]; c++)
        if (use[c]) j->need[j->nneed++] = (uint16_t)c;
}

/* a kept TEXT value's bytes, copied: what a read path hands a sink need not outlive the row */
static int join_keep_text(jctx *j, imdb_value *v, imdb_err *e)
{
    if (!imdb_type_bytes(v->type) || v->null || !v->len) return IMDB_OK;
    if (!j->nchunks || v->len > JOIN_CHUNK - j->chunk_used) {
        /* charged whole: under a result cap below 64 KiB (a memory budget below 256 KiB), a join
         * that keeps any TEXT is refused */
        if (join_charge(j, JOIN_CHUNK, e)) return e->code;
        if (j->nchunks == j->capchunks) {
            uint32_t nc = j->capchunks ? 2 * j->capchunks : 16;
            uint8_t **np = imdb_realloc_array(j->chunks, j->capchunks, nc, sizeof *np, e);
            if (!np) return e->code;
            j->chunks = np;
            j->capchunks = nc;
        }
        if (!(j->chunks[j->nchunks] = imdb_alloc(JOIN_CHUNK, e))) return e->code;
        j->nchunks++;
        j->chunk_used = 0;
    }
    uint8_t *p = j->chunks[j->nchunks - 1] + j->chunk_used;
    memcpy(p, v->s, v->len);
    j->chunk_used += v->len;
    v->s = p;
    return IMDB_OK;
}

/* build entry o as the probe reads it */
static const imdb_value *join_kept(jctx *j, uint64_t o)
{
    if (!j->nneed) return j->brow; /* nothing of it is read */
    const imdb_value *kv = &j->kept[o * j->nneed];
    for (uint16_t i = 0; i < j->nneed; i++) j->brow[j->need[i]] = kv[i];
    return j->brow;
}

/* a joined row: past the post-join predicates, into the statement's sink or the pairs */
static void join_emit(sink *k, uint64_t va, uint64_t vb, const imdb_value *a, const imdb_value *b)
{
    jctx *j = k->j;
    if (xtested(j->x, 1, k->e)) { /* every pair formed: the same pairs under every plan */
        k->err = k->e->code;
        return;
    }
    if (j->post.never || (j->post.np && !preds_ok(&j->post, b))) return;
    if (j->post0.never || (j->post0.np && !preds_ok(&j->post0, a))) return; /* P2 S3: side 0's under RIGHT, FULL */
    imdb_value cv[IMDB_MAX_COLS];
    if (!j->rows || j->nresid) join_cv(j, cv, a, b);
    if (j->nresid) { /* WHERE's trees, after the join as SQL says, for kept pairs as for aggregates */
        bool ok;
        if (resid_ok(j->x, j->x->st, j->resid, j->nresid, cv, &ok, k->e)) { /* a side's sink has no st */
            k->err = k->e->code;
            return;
        }
        if (!ok) return;
    }
    if (!j->rows) {
        sink_row(j->out, 0, cv);
        if (j->out->err) k->err = j->out->err;
        return;
    }
    if (j->npairs >= IMDB_MAX_JOIN_ROWS) {
        k->err = imdb_fail(k->e, IMDB_ERR_LIMIT, "a join of more than %u rows: narrow it with WHERE", IMDB_MAX_JOIN_ROWS);
        return;
    }
    if (join_charge(j, sizeof *j->pairs, k->e)) {
        k->err = k->e->code;
        return;
    }
    if (j->npairs == j->cappairs) {
        uint64_t nc = j->cappairs ? 2 * j->cappairs : 256;
        uint64_t (*np)[2] = imdb_realloc_array(j->pairs, j->cappairs, nc, sizeof *np, k->e);
        if (!np) {
            k->err = k->e->code;
            return;
        }
        j->pairs = np;
        j->cappairs = nc;
    }
    j->pairs[j->npairs][0] = va;
    j->pairs[j->npairs][1] = vb;
    j->npairs++;
}

/* the build side's rows: kept by join key (a NULL key matches nothing, but LEFT keeps side 0's) */
static void join_build_row(sink *k, uint64_t vid, const imdb_value *vals)
{
    jctx *j = k->j;
    imdb_value key;
    int hk = j->nkey == 1 ? join_key(&vals[j->key[j->build]], &key) : join_rowkey(j, j->build, vals, &key, k->e);
    if (hk < 0) {
        k->err = hk;
        return;
    }
    bool has_key = hk > 0;
    if (!has_key && !j->keep[j->build]) return; /* a kept side's row is kept whatever its key */
    if (j->nent >= IMDB_MAX_JOIN_ROWS) {
        k->err = imdb_fail(k->e, IMDB_ERR_LIMIT, "a join side of more than %u rows: narrow it with WHERE", IMDB_MAX_JOIN_ROWS);
        return;
    }
    if (join_charge(j, 2 * sizeof(uint64_t) + 1 + (uint64_t)j->nneed * sizeof(imdb_value), k->e)) {
        k->err = k->e->code;
        return;
    }
    if (j->nent == j->capent) {
        uint64_t nc = j->capent ? 2 * j->capent : 256;
        uint64_t *ne = imdb_realloc_array(j->ent, j->capent, nc, sizeof *ne, k->e);
        if (!ne) {
            k->err = k->e->code;
            return;
        }
        j->ent = ne;
        j->capent = nc;
    }
    uint64_t o = j->nent++;
    j->ent[o] = vid;
    if (j->nneed) {
        if (o == j->capkept) {
            uint64_t nc = j->capkept ? 2 * j->capkept : 256;
            imdb_value *nk = imdb_realloc_array(j->kept, j->capkept * j->nneed, nc * j->nneed, sizeof *nk, k->e);
            if (!nk) {
                k->err = k->e->code;
                return;
            }
            j->kept = nk;
            j->capkept = nc;
        }
        imdb_value *kv = &j->kept[o * j->nneed];
        for (uint16_t i = 0; i < j->nneed; i++) {
            kv[i] = vals[j->need[i]];
            if (join_keep_text(j, &kv[i], k->e)) {
                k->err = k->e->code;
                return;
            }
        }
    }
    if (!has_key) return; /* only for LEFT's NULL-extended rows */
    uint64_t *li = imdb_hmap_get(&j->map, &key);
    uint32_t l;
    if (li) {
        l = (uint32_t)*li;
    } else {
        if (join_charge(j, sizeof(imdb_hslot) + sizeof(imdb_vlist) + (imdb_type_bytes(key.type) ? key.len : 0), k->e)) {
            k->err = k->e->code;
            return;
        }
        if (j->nlists == j->caplists) {
            uint32_t nc = j->caplists ? 2 * j->caplists : 64;
            imdb_vlist *nl = imdb_realloc_array(j->lists, j->caplists, nc, sizeof *nl, k->e);
            if (!nl) {
                k->err = k->e->code;
                return;
            }
            j->lists = nl;
            j->caplists = nc;
        }
        l = j->nlists++;
        memset(&j->lists[l], 0, sizeof j->lists[l]);
        if (imdb_hmap_put(&j->map, &key, l, k->e)) {
            k->err = k->e->code;
            return;
        }
    }
    imdb_vlist *v = &j->lists[l];
    if (v->n == v->cap) {
        uint32_t nc = v->cap ? 2 * v->cap : 4;
        uint64_t *nv = imdb_realloc_array(v->v, v->cap, nc, sizeof *nv, k->e);
        if (!nv) {
            k->err = k->e->code;
            return;
        }
        v->v = nv;
        v->cap = nc;
    }
    v->v[v->n++] = o;
}

/* the probe side's rows: each joined with the build rows of its key, whose read columns were kept
 * when they were built (join_need): no build row is fetched again */
static void join_probe_row(sink *k, uint64_t vid, const imdb_value *vals)
{
    jctx *j = k->j;
    int p = 1 - j->build;
    imdb_value key;
    const imdb_vlist *l = NULL;
    int hk = j->nkey == 1 ? join_key(&vals[j->key[p]], &key) : join_rowkey(j, p, vals, &key, k->e);
    if (hk < 0) {
        k->err = hk;
        return;
    }
    if (hk) {
        uint64_t *li = imdb_hmap_get(&j->map, &key);
        if (li) l = &j->lists[*li];
    }
    bool any = false;
    for (uint32_t i = 0; l && i < l->n && !k->err; i++) {
        if (ktick(k, 1)) break; /* a key of many matches: each pair */
        uint64_t o = l->v[i], bvid = j->ent[o];
        const imdb_value *other = join_kept(j, o);
        if (j->nonc) { /* P2 S3: ON's other conditions (the hash key holds every pair) */
            bool ok;
            if (join_on(j, p == 0 ? vals : other, p == 0 ? other : vals, &ok, k->e)) {
                k->err = k->e->code;
                break;
            }
            if (!ok) continue;
        }
        any = true;
        if (j->matched) j->matched[o] = 1;
        if (p == 0) join_emit(k, vid, bvid, vals, other);
        else join_emit(k, bvid, vid, other, vals);
    }
    if (!any && !k->err && j->keep[p]) { /* a kept side's row that nothing matched: NULL-extended */
        if (p == 0) join_emit(k, vid, IMDB_NONE, vals, j->nulls);
        else join_emit(k, IMDB_NONE, vid, j->nulls0, vals);
    }
}

/* Plan C's probe of side `in`: its own predicates, then ON's equality on its key column, whose value
 * each outer row sets (join_outer_row). Only the primary key, the subject or an index whose first
 * column is the key may serve it, so the path is fixed here and never choose_path's (SET
 * access_path = scan would make every probe a scan), nor path_ordered without an index (it falls
 * back to the version store: every probe a walk of the whole table, right answers in quadratic
 * time that no test's answer shows). false: no such probe, and plan C is not used. */
static bool join_probe_setup(jctx *j, const qspec q[2], int in)
{
    qspec *p = &j->probe;
    *p = q[in];
    if (p->np >= IMDB_MAX_PREDICATES) return false; /* no room for the key's */
    const imdb_table *t = p->t;
    int col = j->key[in];
    bpred *b = &p->p[p->np];
    memset(b, 0, sizeof *b);
    b->col = (uint16_t)col;
    b->type = t->s.cols[col].type;
    b->byval = pred_byval(&t->s.cols[col]); /* F3e */
    b->op = CMP_EQ;
    j->kp = p->np++;
    p->ord_only = false;
    note_key_eq(&t->s, p, col, j->kp);
    if (col == t->s.subject && p->subj_pred < 0) p->subj_pred = j->kp;
    if (p->pk_pred >= 0 || p->subj_pred >= 0) {
        j->probe_path = IMDB_PATH_INDEX;
        return true;
    }
    choose_ordered(p, col);
    j->probe_path = IMDB_PATH_ORDERED;
    return p->ord_pred >= 0;
}

/* plan C: an outer row looks up the rows ON matches on the other side; a NULL key matches nothing
 * and never becomes a bound (bind_pred's rule: a NULL's value bytes are not a key) */
static void join_outer_row(sink *k, uint64_t vid, const imdb_value *vals)
{
    jctx *j = k->j;
    const imdb_value *v = &vals[j->key[j->outer]];
    j->omatched = false;
    /* F3e: a DECIMAL key of the other form (a wide outer value against a narrow inner column) is an int64 bound only
     * when it fits one; past it no inner value can equal it, so nothing is probed */
    __int128 dk = !v->null && v->type == IMDB_T_DECIMAL ? imdb_dec_value(v) : 0;
    bool fits = dk >= INT64_MIN && dk <= INT64_MAX;
    if (!v->null && (j->probe.p[j->kp].byval || fits)) {
        bpred *b = &j->probe.p[j->kp];
        b->a = *v; /* the outer row's own bytes: read only while it is the row being probed for */
        if (!b->byval) b->lo = b->hi = v->type == IMDB_T_DECIMAL ? (int64_t)dk : v->i;
        j->ovid = vid;
        j->ovals = vals;
        j->inner->err = 0;
        int rc = run_path(k->x, j->probe_path, &j->probe, j->inner, k->e);
        if (rc || j->inner->err) {
            k->err = rc ? rc : j->inner->err;
            return;
        }
    }
    if (!j->omatched && j->keep[j->outer]) { /* the kept side is the outer one (join_choose) */
        if (j->outer == 0) join_emit(k, vid, IMDB_NONE, vals, j->nulls);
        else join_emit(k, IMDB_NONE, vid, j->nulls0, vals);
    }
}

/* plan C: a row the probe found; its read path checked it against the side's predicates and ON */
static void join_inner_row(sink *k, uint64_t vid, const imdb_value *vals)
{
    jctx *j = k->j;
    if (j->nonc || j->nkey > 1) { /* P2 S3: ON's other pairs and conditions (the probe used its first pair) */
        bool ok;
        if (join_on(j, j->outer == 0 ? j->ovals : vals, j->outer == 0 ? vals : j->ovals, &ok, k->e)) {
            k->err = k->e->code;
            return;
        }
        if (!ok) return;
    }
    j->omatched = true;
    if (j->outer == 0) join_emit(k, j->ovid, vid, j->ovals, vals);
    else join_emit(k, vid, j->ovid, vals, j->ovals);
}

/* each side's read path in a plan (the runners' j->ran, and EXPLAIN's): the hash join's built side (side) and its
 * probing side, or plan C's outer side (side) and the probed one (join_probe_setup's probe_path, set before); path[s] >= 0
 * forces side s's (the cross-check's), else choose_path's with the sink kind the plan gives that side, the one thing it
 * reads of a sink (a join's side is never a plain aggregate: no price is compared) */
static void join_side_paths(const xctx *x, const jctx *j, const qspec q[2], bool index, int side, const int path[2],
                            int out[2])
{
    sink k;
    memset(&k, 0, sizeof k);
    k.mode = index ? SINK_JOUTER : SINK_JBUILD;
    out[side] = path[side] >= 0 ? path[side] : choose_path(x->ss, &q[side], &k);
    if (q[side].rset) out[side] = IMDB_PATH_NESTED; /* P2 S4: a row set has the one */
    if (index) {
        out[1 - side] = j->probe_path;
        return;
    }
    k.mode = SINK_JPROBE;
    out[1 - side] = path[1 - side] >= 0 ? path[1 - side] : choose_path(x->ss, &q[1 - side], &k);
    if (q[1 - side].rset) out[1 - side] = IMDB_PATH_NESTED;
}

/* plan C: side `outer` read by path (-1: choose_path's), each of its rows probing the other side */
static int join_index_plan(jctx *j, qspec q[2], int outer, int path, imdb_err *e)
{
    xctx *x = j->x;
    join_free(j);
    j->outer = outer;
    if (!join_probe_setup(j, q, 1 - outer)) /* join_choose checked it: a planning error */
        return imdb_fail(e, IMDB_ERR_STATE, "a join planned on an index the other table does not have");
    sink ko, ki;
    memset(&ko, 0, sizeof ko);
    ko.mode = SINK_JOUTER;
    ko.x = x;
    ko.t = j->t[outer];
    ko.e = e;
    ko.j = j;
    memset(&ki, 0, sizeof ki);
    ki.mode = SINK_JINNER;
    ki.x = x;
    ki.t = j->t[1 - outer];
    ki.e = e;
    ki.j = j;
    j->inner = &ki;
    int forced[2] = {path, path};
    join_side_paths(x, j, q, true, outer, forced, j->ran);
    int rc = run_path(x, j->ran[outer], &q[outer], &ko, e);
    j->inner = NULL;
    return rc ? rc : ko.err;
}

/* the hash join: side `build` hashed, the other probing, each side read by path[s] (-1:
 * choose_path's); LEFT with side 0 built emits its unmatched rows after the probe */
static int join_hash_plan(jctx *j, qspec q[2], int build, const int path[2], imdb_err *e)
{
    xctx *x = j->x;
    join_free(j);
    j->build = build;
    join_need(j);
    uint8_t kt = j->nkey != 1 ? (j->nkey ? IMDB_T_TEXT : IMDB_T_INT64) /* P2 S3: encoded pairs; CROSS's one key */
                              : imdb_type_bytes(j->t[build]->s.cols[j->key[build]].type) ? IMDB_T_TEXT : IMDB_T_INT64;
    if (imdb_hmap_init(&j->map, kt, e)) return e->code;
    sink kb, kp;
    memset(&kb, 0, sizeof kb);
    kb.mode = SINK_JBUILD;
    kb.x = x;
    kb.t = j->t[build];
    kb.e = e;
    kb.j = j;
    memset(&kp, 0, sizeof kp);
    kp.mode = SINK_JPROBE;
    kp.x = x;
    kp.t = j->t[1 - build];
    kp.e = e;
    kp.j = j;
    join_side_paths(x, j, q, false, build, path, j->ran);
    int rc = run_path(x, j->ran[build], &q[build], &kb, e);
    if (!rc) rc = kb.err;
    if (!rc && j->keep[build] && !(j->matched = imdb_alloc_array(j->nent ? j->nent : 1, 1, e))) rc = e->code;
    if (!rc) rc = run_path(x, j->ran[1 - build], &q[1 - build], &kp, e);
    if (!rc) rc = kp.err;
    if (!rc && j->keep[build]) { /* the kept build side's rows nothing matched */
        for (uint64_t o = 0; o < j->nent && !rc; o++) {
            if (j->matched[o]) continue;
            if (build == 0) join_emit(&kp, j->ent[o], IMDB_NONE, join_kept(j, o), j->nulls);
            else join_emit(&kp, IMDB_NONE, j->ent[o], j->nulls0, join_kept(j, o));
            rc = kp.err;
        }
    }
    return rc;
}

enum { JP_HASH = 1, JP_INDEX };

/* a join's plan: the hash join building side `side`, or plan C with `side` the outer one; path[s]:
 * side s's read path, -1 for choose_path's (the cross-check reads each side by scan or store) */
typedef struct jplan {
    int kind, side;
    int path[2];
} jplan;

/* Relative costs in COST_VEC's units, from bench/join_cost.c (2026-10-26, i7-8550U at about 3.8 GHz:
 * the performance profile and governor; 100,000 rows a side in segments; the medians of three runs'
 * ratios, one IMDB_THREADS=1 run within 1.1x of them): a scanned row 1.7 ns; a build row of the hash
 * join 218 ns (its read, its key and kept columns, the hash's insert), a probe row of it 49 ns (its
 * read and the hash's lookup); plan C's outer row with its lookup through a primary key 183 ns and
 * through an index 405 ns (the range's search, the first candidate read), and each further
 * candidate 40 ns (its visibility, its values, its predicates). */
enum { COST_JBUILD = 127, COST_JHPROBE = 29, COST_JPK = 107, COST_JORD = 237, COST_JCAND = 23 };

/* an upper bound of the rows q's read path returns, from the structures (there are no statistics):
 * a primary-key equality one, a subject its versions, an index its range's entries and the
 * reader's own versions past idx_upto, a scan the table's versions */
static uint64_t join_est_rows(const qspec *q)
{
    imdb_table *t = q->t;
    if (q->never) return 0;
    if (q->rset) return q->rset->nrows; /* P2 S4: it ran: its rows, counted */
    if (q->pk_pred >= 0) return 1;
    if (q->subj_pred >= 0) {
        const imdb_vlist *l = imdb_subject_versions(t, &q->p[q->subj_pred].a);
        return l ? l->n : 0;
    }
    if (q->ord_pred >= 0) {
        uint64_t lo[IMDB_MAX_INDEX_COLS], hi[IMDB_MAX_INDEX_COLS];
        ord_bounds(q, lo, hi);
        return imdb_oidx_count(q->ord_idx->ox, lo, hi) + (t->nver - t->idx_upto);
    }
    return t->nver;
}

/* one probe of plan C (join_probe_setup ran), its first candidate included (as measured): a primary
 * key's chain gives its newest visible version first; an index's range holds every version of
 * the key, so a candidate per version of a live row (the table's versions per live row, rounded
 * up), and the reader's own versions past idx_upto, visited on every probe; a subject's list holds
 * all its versions, the table's per subject on average */
static uint64_t join_probe_cost(const jctx *j)
{
    const qspec *p = &j->probe;
    const imdb_table *t = p->t;
    if (p->pk_pred >= 0) return COST_JPK;
    if (p->subj_pred >= 0) return COST_JPK + t->nver / (t->nsubj ? t->nsubj : 1) * COST_JCAND;
    uint64_t amp = t->live ? (t->nver + t->live - 1) / t->live : t->nver;
    return COST_JORD + (amp > 1 ? amp - 1 : 0) * COST_JCAND + (t->nver - t->idx_upto) * COST_MEM_ROW;
}

/* the prices the planner compares, kept for EXPLAIN (join_choose fills them) */
typedef struct jprice {
    bool priced;                  /* join_choose ran */
    uint64_t est[2];              /* each side's rows, at most */
    unsigned __int128 hash, c[2]; /* the hash join (side 2 built); plan C with side s outer, where has[s] */
    bool has[2];
} jprice;

/* The plan (design.md §5, Joins): the hash join building side 1, or plan C where it costs less. The
 * hash join reads the build side whole after its own predicates; plan C costs a probe per outer
 * row instead. Every count is an upper bound, so plan C is chosen only when a bound on its probes
 * is small; below COST_FLOOR either plan is fast and the hash join stays, so small tables keep
 * their plans. force (SET join_plan = index): plan C wherever a probe exists, in the cheaper
 * orientation; where none does, the hash join, and the path name says so. LEFT: side 0 is the
 * outer side (its unmatched rows are NULL-extended as they are read). */
static jplan join_choose(jctx *j, const qspec q[2], bool force, jprice *pr)
{
    jplan p = {JP_HASH, 1, {-1, -1}};
    uint64_t n[2] = {join_est_rows(&q[0]), join_est_rows(&q[1])};
    unsigned __int128 hash = (unsigned __int128)n[1] * COST_JBUILD + (unsigned __int128)n[0] * COST_JHPROBE, best = 0;
    if (pr) { /* EXPLAIN's (P1 Q1) */
        memset(pr, 0, sizeof *pr);
        pr->priced = true;
        pr->est[0] = n[0];
        pr->est[1] = n[1];
        pr->hash = hash;
    }
    int side = -1;
    for (int outer = 0; outer < 2; outer++) {
        if (!j->nkey || j->keep[1 - outer]) continue; /* P2 S3: a kept side is the outer one; CROSS and FULL: hash */
        if (!join_probe_setup(j, q, 1 - outer)) continue;
        unsigned __int128 c = (unsigned __int128)n[outer] * join_probe_cost(j);
        if (pr) {
            pr->c[outer] = c;
            pr->has[outer] = true;
        }
        if (side >= 0 && c >= best) continue;
        best = c;
        side = outer;
    }
    if (side >= 0 && (force || (hash >= COST_FLOOR && best < hash))) {
        p.kind = JP_INDEX;
        p.side = side;
    }
    return p;
}

/* the plan as the result names it: join(build 2), join(index 2) (side 2 probed for each side-1
 * row), and the cross-check's join(build 1; scan, scan) */
static const char *join_path_word(int path)
{
    if (path == IMDB_PATH_NESTED) return "nested"; /* P2 S4 */
    return path == IMDB_PATH_SCAN ? "scan" : path == IMDB_PATH_ROWS ? "rows" : "store";
}

static void join_plan_name(const jplan *p, char *out, size_t n)
{
    if (p->kind == JP_INDEX) snprintf(out, n, "join(index %c)", p->side ? '1' : '2');
    else if (p->path[0] < 0) snprintf(out, n, "join(build %c)", p->side ? '2' : '1');
    else
        snprintf(out, n, "join(build %c; %s, %s)", p->side ? '2' : '1', join_path_word(p->path[0]), join_path_word(p->path[1]));
}

/* a column reference of a join: its side and column; an unqualified name must be in one table */
static int join_col(const sql_stmt *st, imdb_table *const t[2], const char *qual, const char *name, int *side, int *col,
                    imdb_err *e)
{
    const char *nm[2] = {st->alias[0] ? st->alias : st->table, st->alias2[0] ? st->alias2 : st->table2};
    const chain_table *ch[2] = {chain_of(t[0]), chain_of(t[1])}; /* N (s91): a chain's side answers by its origins */
    bool qual_found = !qual[0];
    for (int s = 0; s < 2 && !qual_found; s++) {
        if (!ch[s]) qual_found = !strcmp(qual, nm[s]);
        for (uint16_t c = 0; ch[s] && c < t[s]->s.ncols && !qual_found; c++) qual_found = !strcmp(qual, ch[s]->rel[c]);
    }
    if (!qual_found) return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_TABLE, "no table %s in this statement", qual);
    int found = 0;
    for (int s = 0; s < 2; s++) {
        if (ch[s]) { /* every origin matching (qualifier, name): one, or the name is ambiguous */
            for (uint16_t c = 0; c < t[s]->s.ncols; c++) {
                if (strcmp(name, ch[s]->col[c]) || (qual[0] && strcmp(qual, ch[s]->rel[c]))) continue;
                if (found++)
                    return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_AMBIGUOUS_COLUMN, "column %s is in two of the joined relations: qualify it", name);
                *side = s;
                *col = c;
            }
            continue;
        }
        if (qual[0] && strcmp(qual, nm[s]) != 0) continue;
        int c = imdb_schema_col(&t[s]->s, name);
        if (c < 0) continue;
        if (found++) { /* P2 S3: a USING column unqualified is the kept side's (INNER, LEFT: side 0's; RIGHT: side 1's) */
            bool used = false;
            for (uint8_t u = 0; u < st->nusing; u++) used |= !strcmp(st->using_col[u], name);
            if (!used || st->join_kind == SQL_JOIN_FULL)
                return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_AMBIGUOUS_COLUMN, "column %s is in both tables: qualify it", name);
            if (st->join_kind != SQL_JOIN_RIGHT) return IMDB_OK; /* side 0's, found first */
        }
        *side = s;
        *col = c;
    }
    if (!found) return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_COLUMN, "no column %s in the joined tables", name);
    return IMDB_OK;
}

/* the statement's sink over joined rows (plan_select's rules, on combined column numbers) */
static int plan_join_sink(xctx *x, const sql_stmt *st, jctx *j, sink *k, imdb_err *e)
{
    memset(k, 0, sizeof *k);
    k->x = x;
    k->st = st;
    k->t = j->ct;
    k->e = e;
    int side, c, gcol = -1;
    if (st->has_group && st->group_col[0]) {
        if (join_col(st, j->t, st->group_qual, st->group_col, &side, &c, e)) return e->code;
        if ((gcol = jposj(j, side, c)) < 0) /* N slice 2a */
            return imdb_fail(e, IMDB_ERR_STATE, "a join's column %s is not carried through it (its keep rule)", st->group_col);
    }
    bool any_agg = false, any_plain = st->star; /* every column of *, plain: an aggregate in HAVING or ORDER BY is mixing */
    xscope si = {.st = st, .s = &j->ct->s, .jt = j->t, .nc0 = j->nc[0], .jmap = j->proj ? j->jmap : NULL, .cols = true, .aggs = true, .group_col = gcol,
                 .agg_nodes = k->xa_node};
    if (st->has_group && !st->group_col[0]) { /* P2 S2 */
        xscope sj = {.st = st, .s = &j->ct->s, .jt = j->t, .nc0 = j->nc[0], .jmap = j->proj ? j->jmap : NULL, .cols = true, .group_col = -1};
        if (bind_keys(x, st, k, &sj, &si, e)) return e->code;
    }
    for (uint16_t i = 0; i < st->nitems; i++) {
        const sql_item *it = &st->items[i];
        k->item_col[i] = -1;
        if (it->expr) { /* a tree: per row (materialize), or over its aggregates' slots */
            if (bind_item(x, k, &si, it->expr, true, &any_agg, &any_plain, e)) return e->code;
            continue;
        }
        if (it->agg == AGG_COUNT_STAR) {
            any_agg = true;
            continue;
        }
        if (join_col(st, j->t, it->qual, it->col, &side, &c, e)) return e->code;
        int cc = jposj(j, side, c);
        if (cc < 0) /* N slice 2a */
            return imdb_fail(e, IMDB_ERR_STATE, "a join's column %s is not carried through it (its keep rule)", it->col);
        k->item_col[i] = cc;
        if (it->agg == AGG_NONE) {
            any_plain = true;
            if (k->gen) {
                if (item_key_of(k, i, cc, it->col, e)) return e->code;
            } else if (st->has_group && cc != gcol) {
                    return imdb_fail(e, IMDB_ERR_INVALID, "column %s must be the GROUP BY column or inside an aggregate", it->col);
            }
        } else {
            any_agg = true;
            uint8_t ct = j->ct->s.cols[cc].type;
            if (ct == IMDB_T_I2ARRAY && it->agg != AGG_COUNT) /* D42 #6: MIN, MAX, SUM, AVG of a catalog array: none */
                return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "an aggregate of a %s: it reads its elements (a[i])", imdb_type_name(ct));
            if (it->agg == AGG_SUM && ct != IMDB_T_INT64 && ct != IMDB_T_DECIMAL && ct != IMDB_T_FLOAT64 && ct != IMDB_T_INTERVAL)
                return imdb_fail(e, IMDB_ERR_INVALID, "SUM needs an INT64, DECIMAL, FLOAT64 or INTERVAL column");
        }
    }
    if (bind_having(x, st, k, &si, &any_agg, &any_plain, e) ||
        bind_order(x, st, k, &si, st->star ? (uint16_t)(j->m[0] + j->m[1]) : st->nitems, &any_agg, &any_plain, e) ||
        iv_items_ok(x, st, k, &j->ct->s, e) || arr_order_ok(x, st, k, &j->ct->s, e)) /* F3f; D42 #6 */
        return e->code;
    if (alloc_xa(x, k, &si, e)) return e->code;
    if (st->has_group) {
        if (st->star) return imdb_fail(e, IMDB_ERR_INVALID, "SELECT * cannot be grouped");
        k->mode = SINK_GROUP;
        k->gcol = gcol;
        if (gcol >= 0 && j->ct->s.cols[gcol].type == IMDB_T_INTERVAL) /* F3f (general keys: bind_keys refused one) */
            return iv_unsupported(e, "GROUP BY");
        if (gcol >= 0 && j->ct->s.cols[gcol].type == IMDB_T_I2ARRAY) return arr_unsupported(e, "GROUP BY"); /* D42 #6 */
        uint8_t kt = k->gen || imdb_type_bytes(j->ct->s.cols[gcol].type) ? IMDB_T_TEXT : IMDB_T_INT64;
        if (imdb_hmap_init(&k->gmap, kt, e)) return e->code;
    } else if (any_agg) {
        if (any_plain) return imdb_fail(e, IMDB_ERR_INVALID, "mixing aggregates and columns needs GROUP BY");
        k->mode = SINK_AGG;
    } else {
        k->mode = SINK_VIDS;
        if (st->having) return imdb_fail(e, IMDB_ERR_INVALID, "HAVING needs GROUP BY or an aggregate");
    }
    if (x->corr_rowonly && k->mode != SINK_VIDS) /* P2 S4b: computed on each row: over a group there is none */
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "a correlated subquery with GROUP BY or an aggregate stands in WHERE or "
                                                  "in an aggregate's argument: elsewhere, a later step");
    return IMDB_OK;
}

typedef struct jkeyed {
    imdb_value ka, kb;
    uint64_t va, vb;
} jkeyed;

/* side 0's primary key, then side 1's, a NULL-extended row after: one order whatever the plan */
static int cmp_jkeyed(const void *a, const void *b)
{
    const jkeyed *x = a, *y = b;
    int c = imdb_value_cmp(&x->ka, &y->ka);
    if (c) return c;
    if ((x->vb == IMDB_NONE) != (y->vb == IMDB_NONE)) return x->vb == IMDB_NONE ? 1 : -1;
    return x->vb == IMDB_NONE ? 0 : imdb_value_cmp(&x->kb, &y->kb);
}

/* pair i's joined row into cv: side 0's columns, then side 1's (NULL-extended where nothing matched) */
static int join_pair(xctx *x, jctx *j, const jkeyed *p, imdb_value *cv, imdb_err *e)
{
    if (j->proj) { /* N slice 2a: each side's row whole, then its carried columns */
        imdb_value ra[IMDB_MAX_COLS], rb[IMDB_MAX_COLS];
        const imdb_value *a = j->nulls0, *b = j->nulls;
        if (p->va != IMDB_NONE && fetch_row(x, j->t[0], p->va, ra, e)) return e->code;
        if (p->va != IMDB_NONE) a = ra;
        if (p->vb != IMDB_NONE && fetch_row(x, j->t[1], p->vb, rb, e)) return e->code;
        if (p->vb != IMDB_NONE) b = rb;
        join_cv(j, cv, a, b);
        return IMDB_OK;
    }
    if (p->va == IMDB_NONE) memcpy(cv, j->nulls0, j->nc[0] * sizeof *cv); /* P2 S3: RIGHT, FULL */
    else if (fetch_row(x, j->t[0], p->va, cv, e)) return e->code;
    if (p->vb == IMDB_NONE) memcpy(cv + j->nc[0], j->nulls, j->nc[1] * sizeof *cv);
    else if (fetch_row(x, j->t[1], p->vb, cv + j->nc[0], e)) return e->code;
    return IMDB_OK;
}

/* f2keys K4: one more of the target's versions, a row of the source's result */
static int vid0_add(vid0hold *h, uint64_t vid, imdb_err *e)
{
    if (h->n == h->cap) {
        uint64_t nc = h->cap ? h->cap * 2 : 64;
        uint64_t *p = imdb_realloc_array(h->v, h->cap, nc, sizeof *p, e);
        if (!p) return e->code;
        h->v = p;
        h->cap = nc;
    }
    h->v[h->n++] = vid;
    return IMDB_OK;
}

static int join_materialize(xctx *x, const sql_stmt *st, jctx *j, sink *k, imdb_result *r, imdb_err *e)
{
    if (!j->rows) return materialize(x, st, j->ct, k, r, e);
    uint16_t nc = st->star ? (uint16_t)(j->m[0] + j->m[1]) : st->nitems;
    res_cols(r, nc);
    for (uint16_t i = 0; i < nc; i++) col_name(x, st, &j->ct->s, i, r->names[i], sizeof r->names[i]);
    col_types(x, st, k, &j->ct->s, r); /* P2 S4 */
    if (join_charge(j, (j->npairs ? j->npairs : 1) * sizeof(jkeyed), e)) return e->code; /* the sort's keys too */
    jkeyed *kv = imdb_alloc_array(j->npairs ? j->npairs : 1, sizeof *kv, e);
    if (!kv) return e->code;
    for (uint64_t i = 0; i < j->npairs; i++) {
        kv[i].va = j->pairs[i][0];
        kv[i].vb = j->pairs[i][1];
        if (kv[i].va != IMDB_NONE) {
            if (row_key(x, j->t[0], kv[i].va, &kv[i].ka, e)) {
                imdb_free(kv);
                return e->code;
            }
        } else {
            kv[i].ka = (imdb_value){.null = true}; /* P2 S3: after every row of side 0 (NULLS LAST) */
        }
        if (kv[i].vb != IMDB_NONE && row_key(x, j->t[1], kv[i].vb, &kv[i].kb, e)) {
            imdb_free(kv);
            return e->code;
        }
    }
    xsortc kj = {.site = 7, .c = cmp_jkeyed};
    int rc = xsort(x, kv, j->npairs, sizeof *kv, &kj, e);
    if (rc) {
        imdb_free(kv);
        return rc;
    }
    imdb_value cv[IMDB_MAX_COLS];
    vid0hold *vh = x->vid0 && j->t[0] == x->vid0->t ? x->vid0 : NULL; /* f2keys K4: the target's version of each row */
    if (vh) vh->n = 0; /* (a cross_check's second plan: the same pairs, in the same order) */
    if (plain_order(st)) { /* side 0's key, then side 1's: the first LIMIT pairs */
        uint64_t lim = st->has_limit && st->limit < j->npairs ? st->limit : j->npairs;
        for (uint64_t i = 0; i < lim && !rc; i++)
            if (!(rc = xtick(x, 1, e)) && !(rc = join_pair(x, j, &kv[i], cv, e)) && !(rc = put_row(x, st, k, cv, nc, r, e)) && vh)
                rc = vid0_add(vh, kv[i].va, e);
        imdb_free(kv);
        return rc ? rc : res_finish(r, e);
    }
    /* ORDER BY's keys for every joined row, the pairs' order breaking ties; then OFFSET, DISTINCT and LIMIT */
    uint64_t n = j->npairs, *ord = imdb_alloc_array(n ? n : 1, sizeof *ord, e);
    imdb_xval *keys = NULL;
    window w;
    memset(&w, 0, sizeof w);
    if (!ord) rc = e->code;
    for (uint64_t i = 0; !rc && i < n; i++) ord[i] = i;
    if (!rc && st->norder &&
        (join_charge(j, (n ? n : 1) * st->norder * sizeof(imdb_xval), e) || !(keys = order_keys_alloc(r, st, n, e))))
        rc = e->code;
    for (uint64_t i = 0; !rc && keys && i < n; i++) {
        if ((rc = xtick(x, 1, e)) || (rc = join_pair(x, j, &kv[i], cv, e))) break;
        for (uint8_t o = 0; !rc && o < st->norder; o++) rc = order_key(x, st, k, o, cv, &keys[i * st->norder + o], e);
    }
    if (!rc && keys) {
        ordctx c = {st, keys, NULL};
        rc = xsort_ord_cut(x, ord, n, &c, 8, e); /* 2b-2b: its own checks; topk: the top-k where it reads few */
    }
    if (!rc) rc = window_init(&w, st, r, e);
    for (uint64_t jx = 0; !rc && jx < n && w.left; jx++) {
        if (!w.distinct && w.skip) {
            w.skip--;
            continue;
        }
        size_t tl = r->text.len;
        if (!(rc = xtick(x, 1, e)) && !(rc = join_pair(x, j, &kv[ord[jx]], cv, e)) && !(rc = put_row(x, st, k, cv, nc, r, e)))
            rc = window_take(&w, r, tl, e);
    }
    window_free(&w);
    imdb_free(keys);
    imdb_free(ord);
    imdb_free(kv);
    return rc ? rc : res_finish(r, e);
}

/* ---- EXPLAIN's rows (P1 Q1) ---------------------------------------------------------------------------------------- */

static void xp_snapshot(const xctx *x, const sql_stmt *st, uint64_t snap, uint64_t pend, xplain *xp)
{
    xp_add(xp, "snapshot", "commit %llu%s%s", (unsigned long long)snap,
           st->has_asof ? " (AS OF)" : x->ss->txn.open ? " (the transaction's)" : " (the latest)",
           pend ? ", and this transaction's own writes" : "");
}

/* what the statement makes of the rows read: the sink's kind, then ORDER BY, DISTINCT, OFFSET, LIMIT, FOR UPDATE */
static void xp_output(xplain *xp, const char *sql, const sql_stmt *st, const sink *k, const imdb_schema *s)
{
    char o[XP_DETAIL];
    size_t n = 0;
    o[0] = 0;
    if (st->explained != ST_SELECT)
        xcat(o, sizeof o, &n, "%s", st->explained == ST_UPDATE ? "each row matched gets a new version (UPDATE)"
                                                                : "each row matched is ended (DELETE)");
    else if (k->mode == SINK_GROUP && k->gen) /* P2 S2: the keys as written */
        for (uint8_t g = 0; g < st->ngroup; g++)
            xcat(o, sizeof o, &n, "%s%.*s", g ? ", " : "a row for each group of ", (int)st->group_len[g], sql + st->group_off[g]);
    else if (k->mode == SINK_GROUP) xcat(o, sizeof o, &n, "a row for each group of %s", s->cols[k->gcol].name);
    else if (k->mode == SINK_AGG) xcat(o, sizeof o, &n, "one row of aggregates");
    else if (st->star) xcat(o, sizeof o, &n, "the rows, every column");
    else xcat(o, sizeof o, &n, "the rows, %u item%s", st->nitems, st->nitems == 1 ? "" : "s");
    if (st->having) xcat(o, sizeof o, &n, "; HAVING on each group");
    if (st->distinct) xcat(o, sizeof o, &n, "; DISTINCT");
    if (st->norder) xcat(o, sizeof o, &n, "; ordered by %u key%s", st->norder, st->norder == 1 ? "" : "s");
    if (st->has_offset) xcat(o, sizeof o, &n, "; OFFSET %llu", (unsigned long long)st->offset);
    if (st->has_limit) xcat(o, sizeof o, &n, "; LIMIT %llu", (unsigned long long)st->limit);
    if (st->for_update) xcat(o, sizeof o, &n, "; FOR UPDATE (locks taken when it runs, none by EXPLAIN)");
    xp_add(xp, "output", "%s", o);
}

/* one table's read: the path choose_path chose (path) and from what, in choose_path's order */
static void xp_single(const xctx *x, const sql_stmt *st, const qspec *q, const sink *k, int path, xplain *xp)
{
    const imdb_table *t = q->t;
    const imdb_schema *s = &t->s;
    xp_add(xp, "table", "%s", s->name);
    xp_snapshot(x, st, q->snap, q->pend, xp);
    xp_add(xp, "path", "%s", path_name(path, q));
    unsigned __int128 po = 0, ps = 0;
    bool ordered = q->ord_pred >= 0 && !q->all_versions;
    const xrset *rs = x->nvis ? rset_of(x, t) : NULL; /* P2 S4 */
    if (rs) xp_add(xp, "why", "a nested SELECT's rows: no index; read in their order");
    else if (q->never) xp_add(xp, "why", "an empty range: no row can match, none is read");
    else if (below_floor(x->db, q))
        xp_add(xp, "why", "below this copy's memory floor (commit %llu): the lake answers, by its scan",
               (unsigned long long)x->db->mem_floor);
    else if (x->ss->access_path != IMDB_PATH_AUTO) xp_add(xp, "why", "SET access_path = %s", access_word(x->ss->access_path));
    else if (q->pk_pred >= 0) xp_add(xp, "why", "an equality on the primary key");
    else if (q->subj_pred >= 0) xp_add(xp, "why", "an equality on the subject");
    else if (ordered && !scan_price(q, k, &po, &ps))
        xp_add(xp, "why", "an ordered index serves the conditions (prices are compared only for a plain COUNT or SUM, "
                          "whose scan sums segment rows without reading each)");
    else if (ordered && po < COST_FLOOR)
        xp_add(xp, "why", "the price: ordered %llu, scan %llu; under %u the index is kept", price_u64(po), price_u64(ps),
               (unsigned)COST_FLOOR);
    else if (ordered && ps < po) xp_add(xp, "why", "the price: scan %llu, below ordered %llu", price_u64(ps), price_u64(po));
    else if (ordered) xp_add(xp, "why", "the price: ordered %llu, at most scan %llu", price_u64(po), price_u64(ps));
    else xp_add(xp, "why", "no index serves the conditions");
    unsigned by = 0;
    if (path == IMDB_PATH_INDEX && q->pk_pred >= 0) {
        char kn[IMDB_MAX_KEY_COLS * (IMDB_MAX_IDENT + 2) + 1];
        xp_add(xp, "index", "the primary key (%s)", imdb_key_names(s, kn, sizeof kn));
        by = 1;
    } else if (path == IMDB_PATH_INDEX && q->subj_pred >= 0) {
        xp_add(xp, "index", "the subject's (%s)", s->cols[s->subject].name);
        by = 1;
    } else if (path == IMDB_PATH_ORDERED && ordered) {
        const imdb_index *ix = q->ord_idx;
        char d[XP_DETAIL];
        size_t n = 0;
        d[0] = 0;
        xcat(d, sizeof d, &n, "%s (", ix->d.name);
        for (uint8_t c = 0; c < ix->d.ncols; c++) xcat(d, sizeof d, &n, "%s%s", c ? ", " : "", s->cols[ix->d.cols[c]].name);
        xcat(d, sizeof d, &n, "):");
        for (uint8_t c = 0; c < q->ord_neq; c++)
            xcat(d, sizeof d, &n, "%s%s", c ? ", " : " equality on ", s->cols[ix->d.cols[c]].name);
        if (q->ord_rng >= 0) xcat(d, sizeof d, &n, "%sa range on %s", q->ord_neq ? ", then " : " ", s->cols[ix->d.cols[q->ord_neq]].name);
        if (q->ord_only) xcat(d, sizeof d, &n, "; the index alone answers: no row is read");
        xp_add(xp, "index", "%s", d);
        by = q->ord_neq + (q->ord_rng >= 0);
    }
    unsigned all = q->np + k->nresid;
    if (all) xp_add(xp, "conditions", "%u: %u by the index, %u tested on each row read", all, by, all - by);
    else xp_add(xp, "conditions", "none: every visible row");
    uint64_t est = join_est_rows(q);
    if (rs) /* P2 S4: its rows, counted: it ran */
        xp_add(xp, "estimate", "%llu row%s, the nested SELECT's (it ran first)", (unsigned long long)rs->r.nrows,
               rs->r.nrows == 1 ? "" : "s");
    else
        xp_add(xp, "estimate", "at most %llu version%s read (an upper bound from the indexes and the store: no statistics)",
               (unsigned long long)est, est == 1 ? "" : "s");
    if ((path == IMDB_PATH_SCAN || path == IMDB_PATH_ROWS) && !q->never) {
        uint32_t rd = 0;
        for (uint32_t i = 0; i < t->nseg; i++) rd += !seg_skipped(q, t->seg[i]);
        xp_add(xp, "segments", "%u of %u read (%u skipped by their zone maps); %llu versions in memory", rd, t->nseg,
               t->nseg - rd, (unsigned long long)(t->nver - t->mem_first));
    }
    xp_output(xp, x->sql, st, k, s);
}

/* a join's plan (exec_join's choice, p, named pname) and why; the prices join_choose compared; each side's path */
/* N (s96): a join side as EXPLAIN names it: a table's name, or a chain's row set as its relations in order, "(a, b)" */
static void xp_side_name(const imdb_table *t, char *out, size_t cap)
{
    const chain_table *ch = chain_of(t);
    if (!ch) {
        snprintf(out, cap, "%s", t->s.name);
        return;
    }
    size_t n = 0;
    out[0] = 0;
    xcat(out, cap, &n, "(");
    for (uint16_t c = 0; c < t->s.ncols; c++) {
        bool seen = false;
        for (uint16_t d = 0; d < c && !seen; d++) seen = !strcmp(ch->rel[d], ch->rel[c]);
        if (!seen) xcat(out, cap, &n, "%s%s", n > 1 ? ", " : "", ch->rel[c]);
    }
    xcat(out, cap, &n, ")");
}

/* N (s96): a join side's column as EXPLAIN names it: table.column, or a chain row set's column by its origin */
static void xp_col_name(const imdb_table *t, uint16_t c, char *out, size_t cap)
{
    const chain_table *ch = chain_of(t);
    if (ch) snprintf(out, cap, "%s.%s", ch->rel[c], ch->col[c]);
    else snprintf(out, cap, "%s.%s", t->s.name, t->s.cols[c].name);
}

static int xp_join(xctx *x, const sql_stmt *st, jctx *j, qspec q[2], const jplan *p, const jprice *pr, const char *pname,
                   xplain *xp, imdb_err *e)
{
    sink k;
    int rc = plan_join_sink(x, st, j, &k, e); /* the select list bound as the run binds it: it fails the same way */
    if (rc) {
        sink_free(&k);
        return rc;
    }
    if (x->probe_r) { /* P2 S4b: the bind-only pass; s106: its columns' origins */
        probe_types(x, st, &k, &j->ct->s, x->probe_r);
        join_origins(x, st, &k, j, x->probe_r);
    }
    static const char *const KIND[] = {"JOIN", "JOIN", "LEFT JOIN", "RIGHT JOIN", "FULL JOIN", "CROSS JOIN"};
    char jd[XP_DETAIL]; /* P2 S3: every kind, its key pairs, its other conditions */
    size_t jn = 0;
    jd[0] = 0;
    char sn[2][XP_DETAIL / 4], kc[2][2 * (IMDB_MAX_IDENT + 1)]; /* N (s96): a chain's side by its relations, its keys by origin */
    xp_side_name(j->t[0], sn[0], sizeof sn[0]);
    xp_side_name(j->t[1], sn[1], sizeof sn[1]);
    xcat(jd, sizeof jd, &jn, "%s %s %s", sn[0], KIND[st->join_kind <= SQL_JOIN_CROSS ? st->join_kind : 0], sn[1]);
    for (uint8_t i = 0; i < j->nkey; i++) {
        xp_col_name(j->t[0], (uint16_t)j->keys[0][i], kc[0], sizeof kc[0]);
        xp_col_name(j->t[1], (uint16_t)j->keys[1][i], kc[1], sizeof kc[1]);
        xcat(jd, sizeof jd, &jn, "%s %s = %s", i ? " and" : ", on", kc[0], kc[1]);
    }
    if (!j->nkey) xcat(jd, sizeof jd, &jn, ", every pair");
    if (j->nonc) xcat(jd, sizeof jd, &jn, "; %u other condition%s on each pair", j->nonc, j->nonc == 1 ? "" : "s");
    xp_add(xp, "join", "%s", jd);
    xp_snapshot(x, st, q[0].snap, q[0].pend, xp);
    xp_add(xp, "plan", "%s", pname);
    int jp = x->ss->join_plan;
    char side = p->side ? '2' : '1';
    if (below_floor(x->db, &q[0]))
        xp_add(xp, "why", "below this copy's memory floor (commit %llu): the hash join, each side read from the lake",
               (unsigned long long)x->db->mem_floor);
    else if (jp == IMDB_JOIN_HASH) xp_add(xp, "why", "SET join_plan = hash");
    else if (jp == IMDB_JOIN_AUTO && x->ss->access_path != IMDB_PATH_AUTO)
        xp_add(xp, "why", "SET access_path = %s is every table's read: the hash join", access_word(x->ss->access_path));
    else if (jp == IMDB_JOIN_INDEX)
        xp_add(xp, "why", "%s", p->kind == JP_INDEX ? "SET join_plan = index, in the cheaper orientation"
                                                     : "SET join_plan = index, but no index serves a side's key: the hash join");
    else if (p->kind == JP_INDEX) xp_add(xp, "why", "the price: plan C with side %c outer, below the hash join's", side);
    else if (!j->nkey) xp_add(xp, "why", "a join with no key pair (CROSS): the hash join of every pair"); /* P2 S3 */
    else if (j->keep[0] && j->keep[1]) xp_add(xp, "why", "FULL keeps both sides' rows: the hash join");
    else if (!pr->has[0] && !pr->has[1]) xp_add(xp, "why", "no index serves a side's key: the hash join");
    else if (pr->hash < COST_FLOOR) xp_add(xp, "why", "the hash join's price is under %u: it is kept", (unsigned)COST_FLOOR);
    else xp_add(xp, "why", "the price: the hash join is the cheapest");
    if (pr->priced) {
        char d[XP_DETAIL];
        size_t n = 0;
        d[0] = 0;
        xcat(d, sizeof d, &n, "hash join %llu (side 2 built: at most %llu rows; side 1 probing: at most %llu)",
             price_u64(pr->hash), (unsigned long long)pr->est[1], (unsigned long long)pr->est[0]);
        for (int o = 0; o < 2; o++) {
            if (pr->has[o]) xcat(d, sizeof d, &n, "; plan C, side %d outer: %llu", o + 1, price_u64(pr->c[o]));
            else if (!j->nkey) xcat(d, sizeof d, &n, "; plan C, side %d outer: none (no key to probe by)", o + 1);
            else if (j->keep[0] && j->keep[1]) xcat(d, sizeof d, &n, "; plan C, side %d outer: none (FULL keeps both sides)", o + 1);
            else if (o && j->left) xcat(d, sizeof d, &n, "; plan C, side 2 outer: none (LEFT keeps side 1 outer)");
            else if (!o && j->keep[1]) xcat(d, sizeof d, &n, "; plan C, side 1 outer: none (RIGHT keeps side 2 outer)");
            else xcat(d, sizeof d, &n, "; plan C, side %d outer: none (no index on side %d's key)", o + 1, 2 - o);
        }
        xp_add(xp, "price", "%s", d);
    }
    if (p->kind == JP_INDEX && !join_probe_setup(j, q, 1 - p->side)) { /* join_choose found it: as join_index_plan */
        sink_free(&k);
        return imdb_fail(e, IMDB_ERR_STATE, "a join planned on an index the other table does not have");
    }
    int ran[2];
    join_side_paths(x, j, q, p->kind == JP_INDEX, p->side, p->path, ran);
    for (int sd = 0; sd < 2; sd++) {
        bool probed = p->kind == JP_INDEX && sd != p->side;
        char nm[XP_DETAIL / 4]; /* N (s96): a chain's row set by its relations */
        xp_side_name(j->t[sd], nm, sizeof nm);
        const char *role = p->kind == JP_INDEX ? (probed ? "probed by its key for each outer row" : "outer: each row probes")
                                               : (sd == p->side ? "built into the hash" : "probing the hash");
        if (probed)
            xp_add(xp, sd ? "side 2" : "side 1", "%s: %s, %s", nm, path_name(ran[sd], &j->probe), role);
        else if (q[sd].rset && chain_of(j->t[sd])) /* N (s96): a chain's steps before ran: their rows */
            xp_add(xp, sd ? "side 2" : "side 1", "%s: the steps before, %s, %llu row%s (they ran first)", nm, role,
                   (unsigned long long)q[sd].rset->nrows, q[sd].rset->nrows == 1 ? "" : "s");
        else if (q[sd].rset) /* P2 S4: it ran: its rows, counted */
            xp_add(xp, sd ? "side 2" : "side 1", "%s: nested, %s, %llu row%s (the nested SELECT ran first)", nm, role,
                   (unsigned long long)q[sd].rset->nrows, q[sd].rset->nrows == 1 ? "" : "s");
        else
            xp_add(xp, sd ? "side 2" : "side 1", "%s: %s, %s, at most %llu versions", nm,
                   path_name(ran[sd], &q[sd]), role, (unsigned long long)join_est_rows(&q[sd]));
    }
    xp_output(xp, x->sql, st, &k, &j->ct->s);
    sink_free(&k);
    return IMDB_OK;
}

/* one plan into r: the statement's sink, the plan, its result */
/* P2 S11: EXISTS answered by whether a row qualifies, its items, DISTINCT, ORDER BY and GROUP BY's keys never computed,
 * where none of them can change that: PostgreSQL's simplify_EXISTS_query's rule (not with a set operation, an
 * aggregate, a window function, HAVING or OFFSET; GROUP BY without them groups nothing whose presence differs; LIMIT
 * n > 0 changes nothing, LIMIT 0 is no row) */
static bool presence_ok(const sql_stmt *st)
{
    if (st->narm || st->nwin || st->having || st->has_offset || st->for_update) return false;
    for (uint16_t i = 0; i < st->nitems; i++)
        if (st->items[i].agg != AGG_NONE || imdb_sql_has_agg(st, st->items[i].expr)) return false;
    for (uint8_t o = 0; o < st->norder; o++)
        if (!st->ord_pos[o] && imdb_sql_has_agg(st, st->ord_ex[o])) return false;
    return true;
}

/* P2 S11: EXISTS' answer as a result: one row (of no column) when a row qualified, none else (corr_answer reads nrows
 * alone) */
static void pres_result(imdb_result *r, bool found)
{
    r->ncols = 0;
    r->has_rows = true;
    r->nrows = found ? 1 : 0;
}

/* P2 S11: a failure that is not the rows' and stops the check: the cancel or the deadline, memory, the disk (a segment
 * one plan reads and the other does not), its join's build over the cap (another plan builds the other side), and the
 * transaction's (a conflict that dooms it, its history gone). The rest (a value's error: a division by zero, an
 * overflow, a subquery's second row) the rows decide, and every plan reaches the same rows' trees (whatever the path,
 * a WHERE tree sees only the rows past every plain predicate) */
static bool xc_own(const xctx *x, int rc)
{
    if (x->noxc) return true; /* F2a-2 */
    switch (rc) {
    case IMDB_ERR_CANCELLED:
    case IMDB_ERR_NOMEM:
    case IMDB_ERR_IO:
    case IMDB_ERR_CORRUPT:
    case IMDB_ERR_AUTH:
    case IMDB_ERR_CONFLICT:
    case IMDB_ERR_HISTORY: return true;
    case IMDB_ERR_LIMIT: return x->own_limit || imdb_heap_ceiling_refusals() != x->ceil0;
    default: return false;
    }
}

/* P2 S11: a plan begins: no limit of its own hit yet (xc_own) */
static void xc_begin(xctx *x)
{
    x->own_limit = false;
    x->ceil0 = imdb_heap_ceiling_refusals();
}

/* P2 S11: cross_check's verdict on two plans' outcomes, rc1 (its error in e) and rc2 (in e2, own2 its kind): each plan
 * runs whatever the other did, and one answering where the other fails is what the check is for (before, a first plan
 * that failed ran no second). Both failing is the first plan's error: which error comes first may differ with the rows'
 * order, whether it fails may not. 0: both answered, for the caller to compare */
static int xc_verdict(int rc1, int rc2, bool own2, const imdb_err *e2, const char *n1, const char *n2, imdb_err *e)
{
    if (!rc2) {
        if (!rc1) return IMDB_OK;
        char m[sizeof e->msg];
        snprintf(m, sizeof m, "%s", e->msg);
        imdb_err_clear(e); /* imdb_fail keeps a first error: this one replaces it */
        return imdb_fail(e, IMDB_ERR_VERIFY, "cross-check FAILED: %s failed (%.200s) where %s answered", n1, m, n2);
    }
    if (rc1) return rc1;
    if (own2) { /* the second plan's own: the statement's failure, as before */
        *e = *e2;
        return rc2;
    }
    return imdb_fail(e, IMDB_ERR_VERIFY, "cross-check FAILED: %s answered where %s failed (%.200s)", n1, n2, e2->msg);
}

static int join_run(xctx *x, const sql_stmt *st, jctx *j, qspec q[2], const jplan *p, imdb_result *r, imdb_err *e)
{
    sink k;
    int rc = plan_join_sink(x, st, j, &k, e);
    j->out = &k;
    k.joined = true;
    j->rows = k.mode == SINK_VIDS;
    j->budget = r->byte_cap ? r->byte_cap : IMDB_MAX_RESULT_BYTES;
    if (!rc)
        rc = p->kind == JP_INDEX ? join_index_plan(j, q, p->side, p->path[p->side], e) : join_hash_plan(j, q, p->side, p->path, e);
    if (!rc) rc = sink_pin(&k);
    if (!rc && x->presence && j->rows) pres_result(r, j->npairs > 0); /* P2 S11: EXISTS: no item computed */
    else if (!rc) rc = join_materialize(x, st, j, &k, r, e);
    sink_free(&k);
    join_free(j);
    j->out = NULL;
    return rc;
}

/* P2 S3: a key pair (side 0's column c0, side 1's c1): one type, as a key's values are never converted */
static int join_pair_add(jctx *j, int c0, int c1, imdb_err *e)
{
    const imdb_column *k0 = &j->t[0]->s.cols[c0], *k1 = &j->t[1]->s.cols[c1];
    if (k0->type == IMDB_T_INTERVAL) return iv_unsupported(e, "USING"); /* F3f */
    if (k0->type == IMDB_T_I2ARRAY || k1->type == IMDB_T_I2ARRAY) return arr_unsupported(e, "USING"); /* D42 #6 */
    if (k0->type != k1->type || (k0->type == IMDB_T_DECIMAL && k0->scale != k1->scale) ||
        (k0->type == IMDB_T_ENUM && k0->eid != k1->eid)) /* F3g: one ENUM type */
        return imdb_fail(e, IMDB_ERR_INVALID, "a join's key compares %s with %s: values are not converted",
                         imdb_type_name(k0->type), imdb_type_name(k1->type));
    if (j->nkey >= IMDB_MAX_JOIN_KEYS)
        return imdb_fail(e, IMDB_ERR_LIMIT, "a join of more than %u key pairs", IMDB_MAX_JOIN_KEYS);
    j->keys[0][j->nkey] = (int16_t)c0;
    j->keys[1][j->nkey] = (int16_t)c1;
    j->nkey++;
    return IMDB_OK;
}

/* P2 S3: c = d with a column of each side, of one type: a key pair (1), else 0 (an error: negative) */
static int join_eq_pair(jctx *j, const sql_stmt *st, uint16_t k, imdb_err *e)
{
    const sql_expr *n = &st->ex[k];
    if (n->op != EX_CMP || n->cmp != CMP_EQ || st->ex[n->l].op != EX_COL || st->ex[n->r].op != EX_COL) return 0;
    const sql_expr *a = &st->ex[n->l], *b = &st->ex[n->r];
    int sa, ca, sb, cb;
    if (join_col(st, j->t, a->qual, a->col, &sa, &ca, e) || join_col(st, j->t, b->qual, b->col, &sb, &cb, e)) return e->code;
    if (sa == sb) return 0;
    const imdb_column *x = &j->t[sa]->s.cols[ca], *y = &j->t[sb]->s.cols[cb];
    if (x->type != y->type || (x->type == IMDB_T_DECIMAL && x->scale != y->scale) || (x->type == IMDB_T_ENUM && x->eid != y->eid))
        return 0; /* compared as a condition (F3g: two ENUM types, refused there) */
    if (x->type == IMDB_T_INTERVAL) return 0; /* F3f: compared as a condition, by its span (a key map compares the triple) */
    if (x->type == IMDB_T_I2ARRAY) return 0; /* D42 #6: never a key: the condition's binding refuses it by name */
    int rc = sa == 0 ? join_pair_add(j, ca, cb, e) : join_pair_add(j, cb, ca, e);
    return rc ? rc : 1;
}

/* F3f: ON a = b over an INTERVAL: a condition on each candidate pair (join_on_split), never the key path */
static bool on_interval(const sql_stmt *st, imdb_table *const t[2])
{
    int s0, c0, s1, c1;
    imdb_err e2 = {0};
    if (join_col(st, t, st->on_qual[0], st->on_col[0], &s0, &c0, &e2) || join_col(st, t, st->on_qual[1], st->on_col[1], &s1, &c1, &e2))
        return false; /* the key path reports it */
    uint8_t ta = t[s0]->s.cols[c0].type, tb = t[s1]->s.cols[c1].type; /* format 2: a CHAR against a TEXT too (a text comparison, the
                                                                      * CHAR stripped: imdb_x_cmp; a key map would strip both) */
    return ta == IMDB_T_INTERVAL || tb == IMDB_T_INTERVAL || (ta != tb && (ta == IMDB_T_CHAR || tb == IMDB_T_CHAR));
}

/* P2 S3: ON's conjuncts (its top-level ANDs): each equality of a column of each side a key pair, the rest conditions
 * on each candidate pair (j->onc, bound later) */
static int join_on_split(jctx *j, const sql_stmt *st, uint16_t k, imdb_err *e)
{
    const sql_expr *n = &st->ex[k];
    if (n->op == EX_AND) return join_on_split(j, st, n->l, e) || join_on_split(j, st, n->r, e) ? e->code : IMDB_OK;
    int rc = join_eq_pair(j, st, k, e);
    if (rc < 0) return rc;
    if (rc) return IMDB_OK;
    if (j->nonc >= IMDB_MAX_PREDICATES)
        return imdb_fail(e, IMDB_ERR_LIMIT, "ON has more than %u conditions", IMDB_MAX_PREDICATES);
    j->onc[j->nonc++] = k;
    return IMDB_OK;
}

static bool g_join_project;       /* N slice 2a, tests: every join projected (its keep rule run on joins within 64 too) */
static uint64_t g_joins_projected; /* joins run projected (a bind-only pass and a describe too) */
void imdb_sql_set_join_project(bool on) { g_join_project = on; }
uint64_t imdb_sql_joins_projected(void) { return __atomic_load_n(&g_joins_projected, __ATOMIC_RELAXED); }

/* ---- N (s91): the keep rule: the columns a statement reads of each relation of its FROM (a chain's steps; N slice 2a: a
 * join past 64 columns together) ------------------------------------------------------------------------------------- */

typedef struct chain_rel {
    const char *name;      /* its range name: the alias, else the table's (a derived SELECT's its name) */
    const char *table, *alias;
    imdb_table *t;
    uint8_t kind;          /* its join to the relations before it (relation 0: none) */
    uint16_t on_ex;
    uint8_t item0;         /* its comma item's first relation */
    bool keep[IMDB_MAX_COLS]; /* its columns the statement reads */
} chain_rel;

/* the relations a column reference may name: its qualifier's, or each one holding the name; none: every relation (the
 * final bind's error is the one to give, never a step's) */
static uint64_t chain_col_mask(const chain_rel *rel, uint8_t n, const char *qual, const char *col)
{
    uint64_t m = 0;
    for (uint8_t i = 0; i < n; i++)
        if (qual[0] ? !strcmp(qual, rel[i].name) : imdb_schema_col(&rel[i].t->s, col) >= 0) m |= 1ull << i;
    return m ? m : ~0ull;
}

/* the relations a tree reads; a nested SELECT or a window anywhere in it: every relation (never pushed) */
static void chain_refs(const sql_stmt *st, uint16_t k, const chain_rel *rel, uint8_t n, uint64_t *m)
{
    if (!k) return;
    const sql_expr *x = &st->ex[k];
    if (x->op == EX_COL) {
        *m |= chain_col_mask(rel, n, x->qual, x->col);
        return;
    }
    if (x->op == EX_SUBQ || x->op == EX_WIN) {
        *m = ~0ull;
        return;
    }
    chain_refs(st, x->l, rel, n, m); /* height-bounded */
    chain_refs(st, x->r, rel, n, m);
    chain_refs(st, x->x3, rel, n, m);
}

/* a column reference kept: its qualifier's relation's column, or every relation's of that name */
static void chain_keep(chain_rel *rel, uint8_t n, const char *qual, const char *col)
{
    if (!col[0]) return;
    for (uint8_t i = 0; i < n; i++) {
        if (qual[0] && strcmp(qual, rel[i].name)) continue;
        int c = imdb_schema_col(&rel[i].t->s, col);
        if (c >= 0) rel[i].keep[c] = true;
    }
}

/* every column reference of a statement and its nested SELECTs (correlated ones read it), conservatively: every node */
static void chain_keep_stmt(const sql_stmt *s, chain_rel *rel, uint8_t n)
{
    for (uint16_t k = 1; k <= s->nex; k++) /* (nodes 1 to nex: ex_new's ++nex) */
        if (s->ex[k].op == EX_COL) chain_keep(rel, n, s->ex[k].qual, s->ex[k].col);
    for (uint16_t i = 0; i < s->nitems; i++) chain_keep(rel, n, s->items[i].qual, s->items[i].col);
    for (uint16_t i = 0; i < s->nwhere; i++) chain_keep(rel, n, s->where[i].qual, s->where[i].col);
    chain_keep(rel, n, s->group_qual, s->group_col);
    for (uint8_t u = 0; u < s->nusing; u++) chain_keep(rel, n, "", s->using_col[u]);
    /* (N, s93: a chain step's USING is ON's tree in the nodes above, its operands qualified by chain_using) */
    for (uint8_t i = 0; i < s->nsub; i++)
        if (s->sub[i]) chain_keep_stmt(s->sub[i], rel, n);
}

/* N (s96): SELECT * of a USING join, PostgreSQL's columns: each merged column once, the value of the relation whose value
 * it is (INNER and LEFT: the left's, equal to the right's where they matched; RIGHT: the right's), then each relation's
 * other columns in its order; built as plain items on a copy of the statement. A FULL JOIN's merged column is COALESCE's
 * (a later step), and a view's text is format 1's, whose binders refuse it at the CREATE (vbind: no stored text may come
 * to hold one): both refused in the words before */
static int star_refuse(const xctx *x, uint8_t kind, imdb_err *e)
{
    if (x->vbind)
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "SELECT * with USING in a view: name the columns (format 1's binders read "
                                                  "a view's text: they refuse it)");
    if (kind == SQL_JOIN_FULL)
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "SELECT * with USING of a FULL JOIN: name the columns (its merged column is "
                                                  "COALESCE's: a later step)");
    return IMDB_OK;
}

static int star_item(sql_stmt *c, const char *qual, const char *col, imdb_err *e)
{
    if (c->nitems >= IMDB_MAX_COLS)
        return imdb_fail(e, IMDB_ERR_LIMIT, "SELECT * of a USING join lists at most %u columns: name the columns", IMDB_MAX_COLS);
    sql_item *it = &c->items[c->nitems++];
    memset(it, 0, sizeof *it);
    snprintf(it->qual, sizeof it->qual, "%s", qual);
    snprintf(it->col, sizeof it->col, "%s", col);
    return IMDB_OK;
}

static bool using_named(const char (*uc)[IMDB_MAX_IDENT + 1], uint8_t nu, const char *col)
{
    for (uint8_t u = 0; u < nu; u++)
        if (!strcmp(uc[u], col)) return true;
    return false;
}

/* the two-table path's: t JOIN u USING (c, ...) */
static int star_using2(xctx *x, const sql_stmt *st, imdb_table *const t[2], sql_stmt **out, imdb_err *e)
{
    if (star_refuse(x, st->join_kind, e)) return e->code;
    sql_stmt *c = xalloc(x, sizeof *c, e);
    if (!c) return e->code;
    memcpy(c, st, sizeof *c);
    c->star = false;
    c->nitems = 0;
    const char *nm[2] = {st->alias[0] ? st->alias : st->table, st->alias2[0] ? st->alias2 : st->table2};
    int rc = IMDB_OK;
    for (uint8_t u = 0; !rc && u < st->nusing; u++)
        rc = star_item(c, nm[st->join_kind == SQL_JOIN_RIGHT], st->using_col[u], e);
    for (int s = 0; s < 2; s++)
        for (uint16_t k = 0; !rc && k < t[s]->s.ncols; k++)
            if (!using_named(st->using_col, st->nusing, t[s]->s.cols[k].name)) rc = star_item(c, nm[s], t[s]->s.cols[k].name, e);
    if (rc) return rc;
    *out = c;
    return IMDB_OK;
}

static int exec_join(xctx *x, const sql_stmt *st, imdb_result *r, xplain *xp, imdb_err *e)
{
    /* N slice 2a: a chain step's sides' kept columns (exec_chain's rule), taken first and cleared (a nested statement runs
     * in its own context; one keep computation) */
    const bool *ck[2] = {x->jkeep[0], x->jkeep[1]};
    bool chained = x->jkeep_set;
    x->jkeep[0] = x->jkeep[1] = NULL;
    x->jkeep_set = false;
    imdb_table *t[2]; /* each at the read point (1f: a table dropped since, for AS OF before the drop) */
    if (read_table(x, st, st->table, &t[0], e) || read_table(x, st, st->table2, &t[1], e)) return e->code;
    if (st->nusing && st->star) { /* P2 S3; N (s96): PostgreSQL's columns at INNER, LEFT and RIGHT (star_using) */
        sql_stmt *c = NULL;
        if (star_using2(x, st, t, &c, e)) return e->code;
        st = c;
    }
    if (strcmp(st->alias[0] ? st->alias : st->table, st->alias2[0] ? st->alias2 : st->table2) == 0)
        return imdb_fail(e, IMDB_ERR_INVALID, "the two sides of a join need two names: give one an alias (AS)");
    /* N slice 2a: past 64 columns together (or the tests' knob), the combined row carries the columns the statement reads
     * (the keep rule: a chain step's from exec_chain, else chain_keep_stmt over this statement; a side none of whose columns
     * is read keeps its first), side 0's then side 1's in column order; within 64 every column, side 1's at nc[0] + c. A
     * view's probe and re-bind refuse it by name: format 1's binders read 64 (a view of such a join is a format step) */
    bool wide = (unsigned)t[0]->s.ncols + t[1]->s.ncols + (x->grow_t && t[0] == x->grow_t) + (x->grow_t && t[1] == x->grow_t) >
                IMDB_MAX_COLS; /* (an ADD COLUMN's check counts its table one wider: alter_add_views) */
    if (x->vbind && (wide || x->vat)) { /* (a view inside it too: expand_view clears deps, never vbind) */
        /* VERIFY's re-bind measures it at the view's commit whatever the catalog holds now: replay's rule (a view past it then
         * refused though DROP COLUMNs since brought it within 64; a join an older binary's ADD grew since reads projected) */
        unsigned then = IMDB_MAX_COLS + 1u;
        if (x->vat) {
            const imdb_sver *v0 = imdb_sver_at(t[0], x->vat), *v1 = imdb_sver_at(t[1], x->vat);
            then = (unsigned)(v0 ? v0->s.ncols : t[0]->s.ncols) + (v1 ? v1->s.ncols : t[1]->s.ncols);
        }
        if (then > IMDB_MAX_COLS)
            return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "a view's query joins tables of more than %u columns together (format 1's "
                             "binders read %u)", IMDB_MAX_COLS, IMDB_MAX_COLS);
    }
    bool proj = wide || g_join_project;
    chain_rel *jr = NULL;
    if (proj && !chained) {
        if (!(jr = xalloc(x, 2 * sizeof *jr, e))) return e->code;
        memset(jr, 0, 2 * sizeof *jr);
        jr[0].name = st->alias[0] ? st->alias : st->table, jr[0].t = t[0];
        jr[1].name = st->alias2[0] ? st->alias2 : st->table2, jr[1].t = t[1];
        if (st->star)
            for (int s = 0; s < 2; s++)
                for (uint16_t c = 0; c < t[s]->s.ncols; c++) jr[s].keep[c] = true;
        else
            chain_keep_stmt(st, jr, 2);
        for (int s = 0; s < 2; s++) {
            bool any = false;
            for (uint16_t c = 0; c < t[s]->s.ncols; c++) any |= jr[s].keep[c];
            if (!any && t[s]->s.ncols) jr[s].keep[0] = true;
        }
        ck[0] = jr[0].keep, ck[1] = jr[1].keep;
    }
    uint16_t m0 = 0, m1 = 0;
    for (uint16_t c = 0; c < t[0]->s.ncols; c++) m0 += !proj || !ck[0] || ck[0][c];
    for (uint16_t c = 0; c < t[1]->s.ncols; c++) m1 += !proj || !ck[1] || ck[1][c];
    if ((unsigned)m0 + m1 > IMDB_MAX_COLS)
        return imdb_fail(e, IMDB_ERR_LIMIT, "a join reads at most %u of its two tables\x27 columns: this one reads %u (name the "
                         "columns it reads, not *)", IMDB_MAX_COLS, (unsigned)m0 + m1);
    jctx *j = imdb_alloc(sizeof *j, e);
    if (!j) return e->code;
    int rc = IMDB_OK;
    j->x = x;
    j->t[0] = t[0];
    j->t[1] = t[1];
    j->nc[0] = t[0]->s.ncols;
    j->nc[1] = t[1]->s.ncols;
    j->proj = proj;
    for (int s = 0; s < 2; s++) { /* the map (identity unless projected) */
        j->m[s] = 0;
        for (uint16_t c = 0; c < j->nc[s]; c++) {
            j->jmap[s][c] = -1;
            if (!proj || !ck[s] || ck[s][c]) j->kc[s][j->m[s]++] = c;
        }
        for (uint16_t i = 0; i < j->m[s]; i++) j->jmap[s][j->kc[s][i]] = (int16_t)((s ? j->m[0] : 0) + i);
    }
    if (proj) __atomic_add_fetch(&g_joins_projected, 1, __ATOMIC_RELAXED);
    j->left = st->join_left;
    j->keep[0] = st->join_kind == SQL_JOIN_LEFT || st->join_kind == SQL_JOIN_FULL; /* P2 S3 */
    j->keep[1] = st->join_kind == SQL_JOIN_RIGHT || st->join_kind == SQL_JOIN_FULL;
    if (!(j->ct = imdb_alloc(sizeof *j->ct, e))) {
        imdb_free(j);
        return e->code;
    }
    j->ct->s.ncols = (uint16_t)(j->m[0] + j->m[1]); /* N slice 2a: the carried columns (every one unless projected) */
    for (int s = 0; s < 2; s++)
        for (uint16_t i = 0; i < j->m[s]; i++) {
            imdb_column *cd = &j->ct->s.cols[(s ? j->m[0] : 0) + i];
            *cd = t[s]->s.cols[j->kc[s][i]];
            if (j->keep[1 - s]) cd->flags |= IMDB_COL_NULLABLE; /* NULL where the other side is kept and nothing matched */
        }
    snprintf(j->ct->s.name, sizeof j->ct->s.name, "%s", t[0]->s.name);
    const chain_table *chs = chain_of(t[0]); /* N (s91): a chain's side: its columns' own names */
    for (uint16_t i = 0; chs && i < j->m[0]; i++)
        snprintf(j->ct->s.cols[i].name, sizeof j->ct->s.cols[i].name, "%s", chs->col[j->kc[0][i]]);
    for (uint16_t c = 0; c < j->nc[1]; c++)
        j->nulls[c] = (imdb_value){.type = t[1]->s.cols[c].type, .scale = t[1]->s.cols[c].scale, .null = true};
    for (uint16_t c = 0; c < j->nc[0]; c++) /* P2 S3 */
        j->nulls0[c] = (imdb_value){.type = t[0]->s.cols[c].type, .scale = t[0]->s.cols[c].scale, .null = true};
    /* ON: one equality of a column of each side, of one type (values are tagged: never converted), the path it always
     * had; P2 S3: else its conjuncts (key pairs and conditions), USING's columns, or none (CROSS) */
    if (st->on_col[0][0] && !on_interval(st, t)) {
        int s0 = 0, c0 = 0, s1 = 0, c1 = 0;
        if (join_col(st, t, st->on_qual[0], st->on_col[0], &s0, &c0, e) || join_col(st, t, st->on_qual[1], st->on_col[1], &s1, &c1, e))
            rc = e->code;
        else if (s0 == s1)
            rc = imdb_fail(e, IMDB_ERR_INVALID, "a join's ON compares a column of each table");
        if (!rc) {
            j->key[s0] = c0;
            j->key[s1] = c1;
            const imdb_column *k0 = &t[0]->s.cols[j->key[0]], *k1 = &t[1]->s.cols[j->key[1]];
            if (k0->type == IMDB_T_I2ARRAY || k1->type == IMDB_T_I2ARRAY) rc = arr_unsupported(e, "a join's ON"); /* D42 #6 */
            else if (k0->type != k1->type || (k0->type == IMDB_T_DECIMAL && k0->scale != k1->scale) ||
                (k0->type == IMDB_T_ENUM && k0->eid != k1->eid)) /* F3g: one ENUM type */
                rc = imdb_fail(e, IMDB_ERR_INVALID, "a join's ON compares %s with %s: values are not converted",
                               imdb_type_name(k0->type), imdb_type_name(k1->type));
        }
        j->nkey = 1;
        j->keys[0][0] = (int16_t)j->key[0];
        j->keys[1][0] = (int16_t)j->key[1];
    } else if (st->nusing) {
        for (uint8_t u = 0; !rc && u < st->nusing; u++) {
            int c0 = imdb_schema_col(&t[0]->s, st->using_col[u]), c1 = imdb_schema_col(&t[1]->s, st->using_col[u]);
            if (c0 < 0 || c1 < 0) rc = imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_COLUMN, "USING (%s): not a column of both tables", st->using_col[u]);
            else rc = join_pair_add(j, c0, c1, e);
        }
    } else if (st->on_ex) {
        rc = join_on_split(j, st, st->on_ex, e);
    }
    for (uint16_t i = 0; !rc && !j->nkey && st->join_kind == SQL_JOIN_CROSS && i < st->nwhere; i++) /* FROM a, b WHERE
        * a.x = b.y: its equalities of the two sides are the keys (each stays WHERE's, true of every pair) */
        if (st->where[i].lx && (rc = join_eq_pair(j, st, st->where[i].lx, e)) > 0) rc = IMDB_OK;
    if (!rc && j->nkey) {
        j->key[0] = j->keys[0][0];
        j->key[1] = j->keys[1][0];
    }
    /* one snapshot for both sides, below neither table's purge horizon */
    uint64_t snap = 0, pend = 0;
    if (!rc && (resolve_snapshot(x, st, t[0], &snap, &pend, e) || check_view(x, t[1], snap, st->has_asof, e))) rc = e->code;
    qspec q[2];
    memset(q, 0, sizeof q);
    for (int s = 0; s < 2; s++) {
        q[s].t = t[s];
        q[s].snap = snap;
        q[s].pend = pend;
        q[s].pk_pred = q[s].subj_pred = q[s].ord_pred = -1;
        key_pred_reset(&q[s]);
        q[s].rset = rset_res(x, t[s]); /* P2 S4 */
    }
    j->post.t = t[1];
    j->post.snap = snap;
    j->post.pend = pend;
    j->post0.t = t[0]; /* P2 S3 */
    j->post0.snap = snap;
    j->post0.pend = pend;
    /* WHERE: each predicate to its side; LEFT keeps side 1's for after the join, as SQL says */
    for (uint16_t i = 0; !rc && i < st->nwhere; i++) {
        int side = 0, col = 0;
        if (st->where[i].lx) continue; /* a tree's: on the joined row (join_emit) */
        if (join_col(st, t, st->where[i].qual, st->where[i].col, &side, &col, e)) {
            rc = e->code;
            if (rc == IMDB_ERR_NOTFOUND && x->up && st->where[i].nl) { /* P2 S4b: as bind_preds: bind_outer decides */
                x->fb[i] = true;
                imdb_err_clear(e);
                rc = IMDB_OK;
            }
        }
        else {
            bool late = (side == 1 && j->keep[0]) || (side == 0 && j->keep[1]); /* a NULL-extended side's: after the join */
            qspec *bq = late ? (side ? &j->post : &j->post0) : &q[side];
            uint16_t np = bq->np;
            rc = bind_pred(x, &st->where[i], col, late, bq, e);
            if (rc && falls_back(x, &st->where[i], &t[side]->s.cols[col])) { /* a residual on the joined row */
                bq->np = np;
                x->fb[i] = true;
                imdb_err_clear(e);
                rc = IMDB_OK;
            }
        }
    }
    xscope sc = {.st = st, .s = &j->ct->s, .jt = t, .nc0 = j->nc[0], .jmap = j->proj ? j->jmap : NULL, .cols = true, .group_col = -1};
    if (!rc && bind_resid(x, &sc, j->resid, &j->nresid, e)) rc = e->code;
    for (uint16_t i = 0; !rc && i < j->nonc; i++) { /* P2 S3: ON's conditions on the joined row */
        if (xnodes(x, st, e) || xbind(x, &sc, j->onc[i], e)) rc = e->code;
        else if (x->xn[j->onc[i]].type != IMDB_T_BOOL)
            rc = imdb_fail(e, IMDB_ERR_INVALID, "ON takes a condition: a comparison, IS NULL, AND, OR, NOT or a BOOL");
    }
    if (!rc) {
        choose_ordered(&q[0], -1);
        choose_ordered(&q[1], -1);
    }
    /* the hash join building side 1, or plan C (join_choose; only under access_path auto: a forced
     * path is every table read's) */
    jplan p = {JP_HASH, 1, {-1, -1}};
    jprice jpr;
    memset(&jpr, 0, sizeof jpr);
    int jp = x->ss->join_plan;
    if (!rc && !below_floor(x->db, &q[0]) && /* below the memory floor: the hash join over the lake (stage 3b) */
        (jp == IMDB_JOIN_INDEX || (jp == IMDB_JOIN_AUTO && x->ss->access_path == IMDB_PATH_AUTO)))
        p = join_choose(j, q, jp == IMDB_JOIN_INDEX, &jpr);
    char n1[40]; /* the longest name: join(build 1; nested, nested) (P2 S4) */
    join_plan_name(&p, n1, sizeof n1);
    if (xp) { /* P1 Q1: the plan, not run */
        if (!rc) rc = xp_join(x, st, j, q, &p, &jpr, n1, xp, e);
        join_free(j);
        imdb_free(j->ct);
        imdb_free(j);
        return rc;
    }
    bool ran = !rc; /* P2 S11: what fails from here is a plan's run, for cross_check to weigh */
    xc_begin(x);
    if (!rc) rc = join_run(x, st, j, q, &p, r, e);
    if (!rc) {
        snprintf(r->path, sizeof r->path, "%s", n1);
        r->snap = snap;
        r->has_snap = true;
        r->snap_own = pend != 0;
        ran = !(rc = read_point(x, r, e));
    }
    if (ran && x->ss->cross_check && !xc_own(x, rc)) {
        /* the hash join building side 0, each side read by scan, or by store where the first plan
         * read it by scan: no read path or lookup in common with the first plan */
        jplan m = {JP_HASH, 0, {0, 0}};
        for (int s = 0; s < 2; s++) /* below the memory floor the scan's twin is the lake row by row (stage 3b) */
            m.path[s] = q[s].rset                  ? IMDB_PATH_NESTED /* P2 S4: a row set has the one */
                        : below_floor(x->db, &q[s]) ? IMDB_PATH_ROWS
                        : j->ran[s] == IMDB_PATH_SCAN ? IMDB_PATH_STORE
                                                     : IMDB_PATH_SCAN;
        char n2[40];
        join_plan_name(&m, n2, sizeof n2);
        imdb_result r2;
        imdb_result_init(&r2);
        r2.byte_cap = r->byte_cap;
        uint64_t first = x->tested; /* the second plan counts from zero (xtested) */
        x->tested = 0;
        xc_begin(x);
        imdb_err e2 = {0};
        int rc2 = join_run(x, st, j, q, &m, &r2, &e2);
        x->tested = first;
        rc = xc_verdict(rc, rc2, xc_own(x, rc2), &e2, n1, n2, e);
        if (!rc && !results_equal(r, &r2))
            rc = imdb_fail(e, IMDB_ERR_VERIFY, "cross-check FAILED: %s returned %llu rows, %s returned %llu rows (or values differ)",
                           n1, (unsigned long long)r->nrows, n2, (unsigned long long)r2.nrows);
        imdb_result_free(&r2);
        if (!rc) {
            x->ss->cross_checks_run++;
            snprintf(r->path, sizeof r->path, "%s = %s (cross-checked)", n1, n2);
        }
    }
    join_free(j);
    imdb_free(j->ct);
    imdb_free(j);
    return rc;
}

/* P2 S1: SELECT of expressions alone (no FROM): one row of constants, nothing read */
static int exec_select_const(xctx *x, const sql_stmt *st, imdb_result *r, xplain *xp, imdb_err *e)
{
    xscope sc = {.st = st, .group_col = -1}; /* .cols false: no column can be read */
    if (xnodes(x, st, e)) return e->code;
    for (uint16_t i = 0; i < st->nitems; i++) {
        const sql_item *it = &st->items[i];
        if (!it->expr || imdb_sql_has_agg(st, it->expr))
            return imdb_fail(e, IMDB_ERR_INVALID, "an aggregate or a column needs FROM");
        if (ex_reads(st, it->expr)) return imdb_fail(e, IMDB_ERR_INVALID, "a column needs FROM");
        if (xbind_v(x, &sc, it->expr, e)) return e->code;
        x_type_default(x, it->expr, imdb_xty_of(IMDB_T_TEXT, 0, 0)); /* SELECT NULL: a TEXT NULL, as PostgreSQL types an unknown one */
    }
    if (xp) {
        if (x->probe_r) probe_types(x, st, NULL, NULL, x->probe_r); /* P2 S4b: the bind-only pass */
        xp_add(xp, "path", "constant");
        xp_add(xp, "why", "no FROM: the expressions alone, computed once");
        xp_add(xp, "estimate", "no row read");
        xp_add(xp, "output", "one row");
        return IMDB_OK;
    }
    if (res_cols(r, st->nitems)) return imdb_fail(e, IMDB_ERR_NOMEM, "a result's columns");
    imdb_cell *row = NULL;
    for (uint16_t i = 0; i < st->nitems; i++) col_name(x, st, NULL, i, r->names[i], sizeof r->names[i]);
    col_types(x, st, NULL, NULL, r); /* P2 S4: trees alone (a NULL item TEXT) */
    if (!(row = res_row(r, e))) return e->code;
    for (uint16_t i = 0; i < st->nitems; i++) {
        imdb_xval v;
        if (imdb_x_eval(st, x->xn, st->items[i].expr, NULL, NULL, &x->env, &v, e)) return e->code;
        res_put_x(r, &row[i], &v);
    }
    snprintf(r->path, sizeof r->path, "constant");
    return res_finish(r, e);
}

/* P2 S4: EXPLAIN's row for a statement's nested SELECTs: a derived table's or a CTE's ran before the rest was planned
 * (its rows are what the rest reads), as a write's did (before its first write); P2 S11: a SELECT's expression's runs
 * when a row first needs it (lazy), never by EXPLAIN */
static void xp_nested(const xctx *x, const sql_stmt *st, bool lazy, xplain *xp)
{
    char d[XP_DETAIL];
    size_t n = 0;
    d[0] = 0;
    uint8_t later = 0;
    for (uint8_t i = 0; i < x->nown; i++) later = (uint8_t)(later + x->own[i].deferred);
    if (lazy && later)
        xcat(d, sizeof d, &n, "%u nested SELECT%s:", st->nsub, st->nsub == 1 ? "" : "s");
    else
        xcat(d, sizeof d, &n, "%u nested SELECT%s, run first (its rows are what the rest is planned over; EXPLAIN reads them):",
             st->nsub, st->nsub == 1 ? "" : "s");
    for (uint8_t i = 0; i < x->nown; i++) {
        const char *sep = i ? ";" : "";
        if (x->own[i].deferred && !lazy) { /* P2 S4b: a write's, correlated */
            xcat(d, sizeof d, &n, "%s (a correlated one) run per distinct value of the row's columns it reads, not by EXPLAIN", sep);
            continue;
        }
        if (x->own[i].deferred) { /* P2 S11 */
            xcat(d, sizeof d, &n, "%s (an expression's) run when a row first needs it, once or once per distinct value of the "
                                  "columns around it it reads, not by EXPLAIN", sep);
            continue;
        }
        if (!x->own[i].name[0] && sub_exists(st, i)) { /* P2 S11: run by presence, its rows not counted */
            xcat(d, sizeof d, &n, "%s (EXISTS) %s", sep, x->own[i].r.nrows ? "a row" : "no row");
            continue;
        }
        xcat(d, sizeof d, &n, "%s %s%s %llu row%s%s", sep, x->own[i].name[0] ? x->own[i].name : "(a value)",
             i < st->nsub && st->sub[i]->srf ? " (generate_series)" : "", /* D42 #6: EXPLAIN names it */
             (unsigned long long)x->own[i].r.nrows, x->own[i].r.nrows == 1 ? "" : "s", lazy && later ? ", run first" : "");
    }
    xp_add(xp, "nested", "%s", d);
}

/* ---- P2 S5: set operations ---------------------------------------------------------------------------------------- */

/* "no table NAME in this statement", NAME a table of st's (the statement around), else false */
static bool names_table_of(const imdb_err *e, const sql_stmt *st)
{
    static const char pre[] = "no table ", post[] = " in this statement";
    size_t n = strlen(e->msg), lp = sizeof pre - 1, lq = sizeof post - 1;
    if (e->code != IMDB_ERR_NOTFOUND || n <= lp + lq || n - lp - lq > IMDB_MAX_IDENT || strncmp(e->msg, pre, lp) != 0 ||
        strcmp(e->msg + n - lq, post) != 0)
        return false;
    char name[IMDB_MAX_IDENT + 1];
    memcpy(name, e->msg + lp, n - lp - lq);
    name[n - lp - lq] = 0;
    const char *const nm[4] = {st->table, st->alias, st->table2, st->alias2};
    for (int i = 0; i < 4; i++)
        if (nm[i][0] && !strcmp(nm[i], name)) return true;
    for (uint8_t i = 0; st->jstep && i < st->njstep; i++) /* N (s91): a chain's relations past the second */
        if (!strcmp(st->jstep[i].alias[0] ? st->jstep[i].alias : st->jstep[i].table, name) || !strcmp(st->jstep[i].table, name))
            return true;
    return false;
}

/* one arm's rows: its own tables (and the statement's WITH) alone; one that names a table of the statement around the
 * set operation is told so (correlated set operations are a later step) */
static int arm_run(xctx *x, const sql_stmt *a, imdb_result *r, imdb_err *e)
{
    imdb_result_init(r);
    int rc = run_nested(x, a, r, x->probe ? NEST_TPROBE : NEST_TABLE, NULL, NULL, NULL, NULL, e); /* P2 S11: typed alone */
    if (rc && x->up && (names_table_of(e, x->up->st) || (x->up->chain_st && names_table_of(e, x->up->chain_st)))) {
        imdb_err_clear(e);
        rc = imdb_fail(e, IMDB_ERR_UNSUPPORTED,
                       "a set operation's SELECTs read only their own tables: correlated set operations are a later step");
    }
    return rc;
}

/* a row of r as values of the unified types ut, us (exact: imdb_x_widen), and their encoding: two rows are one where
 * their encodings are (NULLs equal, as a set operation takes them) */
static int setop_row(const imdb_result *r, uint64_t i, const imdb_xty *u, imdb_xval *v, imdb_buf *b, imdb_err *e)
{
    b->len = 0;
    for (uint16_t c = 0; c < r->ncols; c++) {
        cell_xval(&r->cells[i * r->ncols + c], r->ctype[c], r->cscale[c], r->ceid[c], &v[c]);
        if (imdb_x_widen(&v[c], u[c].type, u[c].scale, e)) return e->code;
        key_enc(b, &v[c]);
    }
    imdb_buf_put_u8(b, 0); /* never empty */
    return imdb_buf_check(b, e);
}

static int setop_emit(imdb_result *out, const imdb_xval *v, imdb_err *e)
{
    imdb_cell *row = res_row(out, e);
    if (!row) return e->code;
    for (uint16_t c = 0; c < out->ncols; c++) res_put_x(out, &row[c], &v[c]);
    return IMDB_OK;
}

/* acc op b into out: the columns' types unified (one type, or INT64 and DECIMAL as a DECIMAL at the larger scale);
 * UNION's rows acc's then b's, the first of each alike alone; INTERSECT's and EXCEPT's acc's rows in its order, kept
 * where b has (or has not) one alike, once (ALL: as many times as acc has, less (or more) b's count) */
static int setop_fold(xctx *x, uint8_t op, const imdb_result *acc, const imdb_result *b, imdb_result *out, imdb_err *e)
{
    if (acc->ncols != b->ncols)
        return imdb_fail(e, IMDB_ERR_INVALID, "a set operation's SELECTs return %u and %u columns: one count", acc->ncols,
                         b->ncols);
    uint16_t n = acc->ncols;
    imdb_xty u[IMDB_MAX_COLS + 4];
    for (uint16_t c = 0; c < n; c++) {
        char what[64];
        snprintf(what, sizeof what, "a set operation's column %u is", c + 1u);
        u[c] = imdb_xty_of(acc->ctype[c], acc->cscale[c], acc->ceid[c]);
        if (imdb_x_unify(&u[c], imdb_xty_of(b->ctype[c], b->cscale[c], b->ceid[c]), what, e)) return e->code;
        if (u[c].type == IMDB_T_INTERVAL && op != (SQL_SET_UNION | SQL_SET_ALL)) /* F3f: the rest match rows by equality */
            return iv_unsupported(e, "a set operation other than UNION ALL");
    }
    res_cols(out, n);
    out->byte_cap = workspace_of(x->ss);
    for (uint16_t c = 0; c < n; c++) {
        res_name(out, c, acc->names[c]);
        out->ctype[c] = u[c].type;
        out->cscale[c] = u[c].scale;
        out->ceid[c] = u[c].eid;
        out->cwide[c] = acc->cwide[c] || b->cwide[c]; /* N1b: one arm's SUM makes the column's */
    }
    bool all = op & SQL_SET_ALL;
    uint8_t o = op & (uint8_t)~SQL_SET_ALL;
    imdb_hmap seen, cnt;
    memset(&seen, 0, sizeof seen);
    memset(&cnt, 0, sizeof cnt);
    imdb_buf kb;
    imdb_buf_init(&kb);
    imdb_xval v[IMDB_MAX_COLS + 4];
    int rc = imdb_hmap_init(&seen, IMDB_T_TEXT, e);
    if (!rc && o != SQL_SET_UNION) rc = imdb_hmap_init(&cnt, IMDB_T_TEXT, e);
    for (uint64_t i = 0; !rc && o != SQL_SET_UNION && i < b->nrows; i++) { /* b's rows counted */
        if (++x->ticks >= x->next_check && (rc = xcheck(x, e))) break;
        if ((rc = setop_row(b, i, u, v, &kb, e))) break;
        imdb_value k = {.type = IMDB_T_TEXT, .s = kb.p, .len = (uint32_t)kb.len};
        uint64_t *h = imdb_hmap_get(&cnt, &k);
        if (h) (*h)++;
        else rc = imdb_hmap_put(&cnt, &k, 1, e);
    }
    for (int side = 0; !rc && side < (o == SQL_SET_UNION ? 2 : 1); side++) {
        const imdb_result *r = side ? b : acc;
        for (uint64_t i = 0; !rc && i < r->nrows; i++) {
            if (++x->ticks >= x->next_check && (rc = xcheck(x, e))) break;
            if ((rc = setop_row(r, i, u, v, &kb, e))) break;
            imdb_value k = {.type = IMDB_T_TEXT, .s = kb.p, .len = (uint32_t)kb.len};
            bool keep = true;
            if (o != SQL_SET_UNION) {
                uint64_t *h = imdb_hmap_get(&cnt, &k);
                bool in = h && *h;
                if (all && in) (*h)--;
                keep = o == SQL_SET_INTERSECT ? in : !in;
            }
            if (keep && !all) { /* once: the first alike */
                if (imdb_hmap_get(&seen, &k)) keep = false;
                else rc = imdb_hmap_put(&seen, &k, 1, e);
            }
            if (!rc && keep) rc = setop_emit(out, v, e);
        }
    }
    imdb_hmap_free(&seen);
    if (o != SQL_SET_UNION) imdb_hmap_free(&cnt);
    imdb_buf_free(&kb);
    return rc ? rc : res_finish(out, e);
}

typedef struct setcmp {
    const imdb_result *r;
    const sql_stmt *st;
    const uint16_t *key;
} setcmp;

/* ORDER BY over a set operation's rows: each key's column, NULLs where the key puts them; ties in the rows' order */
static int cmp_setrow(const void *pa, const void *pb, void *ctx)
{
    const setcmp *c = ctx;
    uint64_t i = *(const uint64_t *)pa, j = *(const uint64_t *)pb;
    for (uint8_t o = 0; o < c->st->norder; o++) {
        uint16_t k = c->key[o];
        imdb_xval u, w;
        cell_xval(&c->r->cells[i * c->r->ncols + k], c->r->ctype[k], c->r->cscale[k], c->r->ceid[k], &u);
        cell_xval(&c->r->cells[j * c->r->ncols + k], c->r->ctype[k], c->r->cscale[k], c->r->ceid[k], &w);
        int d = 0;
        if (u.null || w.null) d = u.null == w.null ? 0 : (u.null == c->st->ord_nulls_first[o]) ? -1 : 1;
        else d = c->st->ord_desc[o] ? -imdb_x_cmp(&u, &w) : imdb_x_cmp(&u, &w);
        if (d) return d;
    }
    return i < j ? -1 : i > j;
}

/* a set operation's tail over its rows: ORDER BY output columns (by position, or by name: one column so named), then
 * OFFSET and LIMIT */
static int setop_tail(xctx *x, const sql_stmt *st, imdb_result *r, imdb_err *e)
{
    if (!st->norder && !st->has_limit && !st->has_offset) return IMDB_OK;
    uint16_t key[IMDB_MAX_ORDER];
    for (uint8_t o = 0; o < st->norder; o++) {
        if (st->ord_pos[o]) {
            if (st->ord_pos[o] > r->ncols)
                return imdb_fail(e, IMDB_ERR_INVALID, "ORDER BY %u: the set operation returns %u column%s", st->ord_pos[o], r->ncols,
                                 r->ncols == 1 ? "" : "s");
            key[o] = (uint16_t)(st->ord_pos[o] - 1);
            continue;
        }
        const char *name = st->ex[st->ord_ex[o]].col;
        int found = -1;
        for (uint16_t c = 0; c < r->ncols; c++)
            if (!strcmp(r->names[c], name)) {
                if (found >= 0) return imdb_fail(e, IMDB_ERR_INVALID, "ORDER BY %s: two output columns are named so", name);
                found = c;
            }
        if (found < 0) return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_COLUMN, "ORDER BY %s: no output column of the set operation is named so", name);
        key[o] = (uint16_t)found;
    }
    uint64_t n = r->nrows, from = st->has_offset ? (st->offset < n ? st->offset : n) : 0;
    uint64_t cnt = n - from;
    if (st->has_limit && st->limit < cnt) cnt = st->limit;
    uint64_t *ord = xalloc(x, (n ? n : 1) * sizeof *ord, e);
    if (!ord) return e->code;
    for (uint64_t i = 0; i < n; i++) ord[i] = i;
    setcmp c = {r, st, key};
    xsortc kc = {.site = 9, .cr = cmp_setrow, .arg = &c};
    if (st->norder && xsort(x, ord, n, sizeof *ord, &kc, e)) return e->code;
    imdb_cell *nc = cnt ? imdb_alloc_array(cnt * r->ncols, sizeof *nc, e) : NULL;
    if (cnt && !nc) return e->code;
    for (uint64_t i = 0; i < cnt; i++) memcpy(&nc[i * r->ncols], &r->cells[ord[from + i] * r->ncols], r->ncols * sizeof *nc);
    imdb_wipe(r->cells, (size_t)(r->caprows * r->ncols) * sizeof *r->cells);
    imdb_free(r->cells);
    r->cells = nc;
    r->nrows = r->caprows = cnt;
    return IMDB_OK;
}

static const char *setop_word(uint8_t op)
{
    static const char *const W[] = {"", "union", "intersect", "except"};
    uint8_t o = op & (uint8_t)~SQL_SET_ALL;
    return o <= SQL_SET_EXCEPT ? W[o] : "";
}

/* a set operation: its arms run in order, each into a row set of its own, folded left; then its tail. EXPLAIN runs the
 * arms (their rows are what the rest is planned over, as a nested SELECT's) and says how they combine */
/* EXPLAIN's rows for a set operation: its arms ran (their row counts), how they combine, the tail */
static void xp_setop(const sql_stmt *st, const uint64_t *rows, uint64_t n, const char *path, xplain *xp)
{
    char d[XP_DETAIL];
    size_t k = 0;
    d[0] = 0;
    xcat(d, sizeof d, &k, "%u SELECT%s, each run first (EXPLAIN reads them):", st->narm, st->narm == 1 ? "" : "s");
    for (uint8_t i = 0; i < st->narm; i++)
        xcat(d, sizeof d, &k, "%s %llu row%s", i ? ";" : "", (unsigned long long)rows[i], rows[i] == 1 ? "" : "s");
    xp_add(xp, "set", "%s", d);
    xp_add(xp, "path", "%s", path);
    xp_add(xp, "output", "%llu row%s%s%s%s", (unsigned long long)n, n == 1 ? "" : "s",
           st->norder ? ", ORDER BY its output columns" : "", st->has_offset ? ", OFFSET" : "", st->has_limit ? ", LIMIT" : "");
}

static int exec_setop(xctx *x, const sql_stmt *st, imdb_result *r, struct xplain *xp, imdb_err *e)
{
    imdb_result acc, b, out;
    uint64_t rows[IMDB_MAX_SETOP_ARMS];
    int rc = arm_run(x, st->arm[0], &acc, e);
    rows[0] = acc.nrows;
    for (uint8_t i = 1; !rc && i < st->narm; i++) {
        if ((rc = arm_run(x, st->arm[i], &b, e))) {
            imdb_result_free(&b);
            break;
        }
        rows[i] = b.nrows;
        imdb_result_init(&out);
        rc = setop_fold(x, st->armop[i], &acc, &b, &out, e);
        imdb_result_free(&b);
        imdb_result_free(&acc);
        acc = out;
    }
    if (!rc) rc = setop_tail(x, st, &acc, e);
    if (rc) {
        imdb_result_free(&acc);
        return rc;
    }
    bool one = true; /* every operator alike: its name is the path */
    for (uint8_t i = 2; i < st->narm; i++) one = one && st->armop[i] == st->armop[1];
    char path[32];
    snprintf(path, sizeof path, "%s%s", st->narm < 2 ? "ordered" : one ? setop_word(st->armop[1]) : "set operation",
             st->narm >= 2 && one && (st->armop[1] & SQL_SET_ALL) ? " all" : "");
    if (xp) {
        /* EXPLAIN: the arms ran whole. P2 S11: a bind-only pass typed them alone (arm_run), none run: its result is the
         * columns the run makes (correlated set operations, arms reading the statement around, are a later step) */
        xp_setop(st, rows, acc.nrows, path, xp);
        if (x->probe_r) {
            x->probe_r->ncols = acc.ncols;
            memcpy(x->probe_r->names, acc.names, sizeof acc.names);
            memcpy(x->probe_r->ctype, acc.ctype, sizeof acc.ctype);
            memcpy(x->probe_r->cscale, acc.cscale, sizeof acc.cscale);
            memcpy(x->probe_r->ceid, acc.ceid, sizeof acc.ceid); /* F3g */
            memcpy(x->probe_r->cwide, acc.cwide, sizeof acc.cwide); /* N1b */
            memset(x->probe_r->corel, 0, sizeof x->probe_r->corel); /* s101: a set operation's columns have no one origin */
            memset(x->probe_r->catt, 0, sizeof x->probe_r->catt);
            memset(x->probe_r->cprec, 0, sizeof x->probe_r->cprec); /* s101: the run's acc has none */
        }
        imdb_result_free(&acc);
        return IMDB_OK;
    }
    imdb_result_free(r);
    *r = acc;
    snprintf(r->path, sizeof r->path, "%s", path);
    uint64_t snap, pend;
    read_view(x, &snap, &pend);
    r->snap = snap;
    r->has_snap = true;
    r->snap_own = pend != 0;
    return read_point(x, r, e);
}

/* ---- P2 S5: WITH's column lists and WITH RECURSIVE ----------------------------------------------------------------- */

/* st's FROM tables named name (*own), and its nested SELECTs' and arms' (*deep) */
static void names_count(const sql_stmt *st, const char *name, int *own, int *deep)
{
    if (!strcmp(st->table, name)) (*own)++;
    if (st->table2[0] && !strcmp(st->table2, name)) (*own)++;
    for (uint8_t i = 0; i < st->nsub; i++) {
        int o = 0, d = 0;
        names_count(st->sub[i], name, &o, &d);
        *deep += o + d;
    }
    for (uint8_t i = 0; i < st->narm; i++) {
        int o = 0, d = 0;
        names_count(st->arm[i], name, &o, &d);
        *deep += o + d;
    }
}

/* a WITH RECURSIVE's nested SELECT that reads its own name (one that does not is an ordinary WITH's) */
static bool cte_self(const sql_stmt *c, const char *name)
{
    int o = 0, d = 0;
    if (c->recursive) names_count(c, name, &o, &d);
    return o + d > 0;
}

/* a WITH's column list names its rows' columns, one for each */
static int cte_rename(const sql_stmt *c, const char *name, imdb_result *r, imdb_err *e)
{
    if (!c->cte_ncols) return IMDB_OK;
    if (c->cte_ncols != r->ncols)
        return imdb_fail(e, IMDB_ERR_INVALID, "WITH %s names %u columns: its SELECT returns %u", name, c->cte_ncols, r->ncols);
    for (uint16_t i = 0; i < r->ncols; i++) res_name(r, i, c->cte_col[i]);
    return IMDB_OK;
}

/* a result of rows typed as `like`'s columns (names, types), none yet */
static void rec_open(imdb_result *r, const imdb_result *like, uint64_t cap)
{
    imdb_result_init(r);
    res_cols(r, like->ncols);
    r->byte_cap = cap;
    for (uint16_t c = 0; c < like->ncols; c++) {
        res_name(r, c, like->names[c]);
        r->ctype[c] = like->ctype[c];
        r->cscale[c] = like->cscale[c];
        r->ceid[c] = like->ceid[c];
        r->cwide[c] = like->cwide[c]; /* N1b */
    }
}

/* the rows of n (the base's or a round's) that are new: each converted to the base's types (one of another type the
 * WITH refused before), UNION's first alike alone across every round (seen), UNION ALL's all; each into all and into
 * the next round's working rows */
static int rec_take(xctx *x, const imdb_result *n, imdb_result *all, imdb_result *next, bool keep_all, imdb_hmap *seen,
                    imdb_buf *kb, imdb_err *e)
{
    imdb_xval v[IMDB_MAX_COLS + 4];
    imdb_xty u[IMDB_MAX_COLS + 4]; /* the base's types (F3g: an ENUM's id too) */
    for (uint16_t c = 0; c < all->ncols; c++) u[c] = imdb_xty_of(all->ctype[c], all->cscale[c], all->ceid[c]);
    for (uint16_t c = 0; !keep_all && c < all->ncols; c++) /* F3f: UNION matches rows by equality (UNION ALL keeps them) */
        if (all->ctype[c] == IMDB_T_INTERVAL) return iv_unsupported(e, "WITH RECURSIVE's UNION");
    for (uint64_t i = 0; i < n->nrows; i++) {
        if (++x->ticks >= x->next_check && xcheck(x, e)) return e->code;
        if (setop_row(n, i, u, v, kb, e)) return e->code;
        if (!keep_all) {
            imdb_value k = {.type = IMDB_T_TEXT, .s = kb->p, .len = (uint32_t)kb->len};
            if (imdb_hmap_get(seen, &k)) continue;
            if (imdb_hmap_put(seen, &k, 1, e)) return e->code;
        }
        if (setop_emit(all, v, e) || setop_emit(next, v, e)) return e->code;
    }
    return IMDB_OK;
}

/* P2 S11: a round's columns against the first SELECT's, which fixed their count and types: each must fit them */
static int rec_fits(const char *name, const imdb_result *all, const imdb_result *n, imdb_err *e)
{
    if (n->ncols != all->ncols)
        return imdb_fail(e, IMDB_ERR_INVALID, "WITH RECURSIVE %s: its SELECTs return %u and %u columns", name, all->ncols, n->ncols);
    for (uint16_t k = 0; k < n->ncols; k++) {
        imdb_xty t = imdb_xty_of(all->ctype[k], all->cscale[k], all->ceid[k]);
        char what[96];
        snprintf(what, sizeof what, "WITH RECURSIVE %s's column %u is", name, k + 1u);
        int rc = imdb_x_unify(&t, imdb_xty_of(n->ctype[k], n->cscale[k], n->ceid[k]), what, e);
        if (rc) return rc;
        if (t.type != all->ctype[k] || t.scale != all->cscale[k])
            return imdb_fail(e, IMDB_ERR_INVALID, "WITH RECURSIVE %s: its second SELECT's column %u is wider than its first's: "
                                                  "CAST it", name, k + 1u);
    }
    return IMDB_OK;
}

/* WITH RECURSIVE name AS (base UNION [ALL] step): the base's rows, then rounds of the step, which reads name as the
 * last round's new rows (the working table: one pseudo table, its rows swapped each round), until a round adds none
 * (UNION drops a row alike to any before, so a cycle ends; UNION ALL's does not), past IMDB_MAX_RECURSION rounds, or
 * at the statement's limits (rows tested, memory, time). PostgreSQL's rules: one base and one step; the step reads name
 * once, in its own FROM, and has no aggregate, GROUP BY, DISTINCT, ORDER BY, LIMIT or OFFSET; the base never reads it */
static int rset_recursive(xctx *x, const sql_stmt *c, const char *name, xrset *rs, imdb_err *e)
{
    if (c->narm != 2 || (c->armop[1] & (uint8_t)~SQL_SET_ALL) != SQL_SET_UNION || c->norder || c->has_limit || c->has_offset)
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "WITH RECURSIVE %s is SELECT ... UNION [ALL] SELECT ..., the second reading %s "
                                                  "(more SELECTs, or a tail: a later step)", name, name);
    const sql_stmt *base = c->arm[0], *step = c->arm[1];
    int o = 0, d = 0;
    names_count(base, name, &o, &d);
    if (o + d) return imdb_fail(e, IMDB_ERR_INVALID, "WITH RECURSIVE %s: its first SELECT cannot read %s", name, name);
    names_count(step, name, &o, &d);
    if (d || o != 1 || step->narm)
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "WITH RECURSIVE %s: its second SELECT reads %s once, in its own FROM", name, name);
    bool agg = step->has_group || step->having;
    for (uint16_t i = 0; i < step->nitems; i++) agg = agg || step->items[i].agg != AGG_NONE || imdb_sql_has_agg(step, step->items[i].expr);
    if (agg || step->distinct || step->norder || step->has_limit || step->has_offset)
        return imdb_fail(e, IMDB_ERR_INVALID, "WITH RECURSIVE %s: its second SELECT takes no aggregate, GROUP BY, DISTINCT, ORDER "
                                              "BY, LIMIT or OFFSET", name);
    bool keep_all = c->armop[1] & SQL_SET_ALL;
    uint64_t cap = workspace_of(x->ss);
    imdb_result b, all, wk, n;
    imdb_result_init(&all);
    imdb_result_init(&wk);
    imdb_result_init(&n);
    imdb_hmap seen;
    memset(&seen, 0, sizeof seen);
    imdb_buf kb;
    imdb_buf_init(&kb);
    xrset w = {.r = {0}, .with = true};
    snprintf(w.name, sizeof w.name, "%s", name);
    imdb_result_init(&b);
    int rc = run_nested(x, base, &b, x->probe ? NEST_TPROBE : NEST_TABLE, NULL, NULL, NULL, NULL, e); /* P2 S11 */
    if (!rc) rc = cte_rename(c, name, &b, e);
    if (!rc) {
        rec_open(&all, &b, cap);
        rec_open(&wk, &b, cap);
        rc = imdb_hmap_init(&seen, IMDB_T_TEXT, e);
    }
    if (!rc) rc = rec_take(x, &b, &all, &wk, keep_all, &seen, &kb, e);
    imdb_result_free(&b);
    if (!rc) rc = res_finish(&wk, e);
    if (!rc) { /* the working table: one pseudo table, from the base's columns */
        w.r = wk;
        rc = rset_table(x, &w, e);
        wk = w.r;
    }
    if (!rc && x->nvis >= sizeof x->vis / sizeof *x->vis) rc = imdb_fail(e, IMDB_ERR_LIMIT, "too many row sets in one statement");
    if (!rc) { /* P2 S11: the second SELECT bound and typed once, whatever the first returned (before, a first SELECT
                * of no row left it unbound: a name it does not have answered no row) */
        w.r = wk;
        x->vis[x->nvis++] = &w;
        imdb_result_init(&n);
        rc = run_nested(x, step, &n, NEST_TPROBE, NULL, NULL, NULL, NULL, e);
        x->nvis--;
        wk = w.r;
        if (!rc) rc = rec_fits(name, &all, &n, e);
        imdb_result_free(&n);
    }
    for (uint64_t round = 0; !rc && !x->probe && wk.nrows; round++) { /* a bind-only pass: no round */
        if (round >= IMDB_MAX_RECURSION) {
            rc = imdb_fail(e, IMDB_ERR_LIMIT, "WITH RECURSIVE %s ran %u rounds and was still adding rows: a cycle under UNION ALL? "
                                              "(UNION drops rows alike)", name, IMDB_MAX_RECURSION);
            break;
        }
        if ((rc = xcheck(x, e))) break;
        if (x->nvis >= sizeof x->vis / sizeof *x->vis) {
            rc = imdb_fail(e, IMDB_ERR_LIMIT, "too many row sets in one statement");
            break;
        }
        w.r = wk;
        x->vis[x->nvis++] = &w; /* the step reads name: this round's working rows */
        imdb_result_init(&n);
        rc = run_nested(x, step, &n, NEST_TABLE, NULL, NULL, NULL, NULL, e);
        x->nvis--;
        wk = w.r;
        if (rc || (rc = rec_fits(name, &all, &n, e))) break;
        imdb_result next;
        rec_open(&next, &all, cap);
        if (!rc) rc = rec_take(x, &n, &all, &next, keep_all, &seen, &kb, e);
        imdb_result_free(&n);
        if (!rc) rc = res_finish(&next, e);
        imdb_result_free(&wk);
        wk = next;
    }
    imdb_result_free(&wk);
    imdb_result_free(&n);
    imdb_hmap_free(&seen);
    imdb_buf_free(&kb);
    if (!rc) rc = res_finish(&all, e);
    if (rc) {
        imdb_result_free(&all);
        return rc;
    }
    imdb_result_free(&rs->r);
    rs->r = all;
    snprintf(rs->r.path, sizeof rs->r.path, "recursive");
    return IMDB_OK;
}

/* ---- P2 S6: window functions -------------------------------------------------------------------------------------- */

/* two parse trees alike, so one hidden column serves every window naming it: ops, names, literals by their text */
static bool ex_alike(const xctx *x, const sql_stmt *st, uint16_t a, uint16_t b)
{
    if (a == b) return true;
    if (!a || !b) return false;
    const sql_expr *p = &st->ex[a], *q = &st->ex[b];
    if (p->op != q->op || p->agg != q->agg || p->cmp != q->cmp || p->fn != q->fn || p->nargs != q->nargs || p->sub != q->sub ||
        p->subk != q->subk || p->ctype != q->ctype || p->cscale != q->cscale || p->cprec != q->cprec || p->cvlen != q->cvlen ||
        p->dist != q->dist || p->oidk != q->oidk || /* s100 */
        p->op == EX_WIN)
        return false;
    if (p->op == EX_LIT)
        return p->lit.kind == q->lit.kind && p->lit.neg == q->lit.neg && p->lit.bval == q->lit.bval &&
               p->lit.param == q->lit.param && p->lit.len == q->lit.len && p->lit.kind != LIT_EXPR &&
               (!p->lit.len || !memcmp(x->sql + p->lit.off, x->sql + q->lit.off, p->lit.len));
    if (p->op == EX_CAST && p->ctype == IMDB_T_ENUM && strcmp(p->col, q->col)) return false; /* F3g: its type's name */
    if (p->op == EX_COL) return !strcmp(p->qual, q->qual) && !strcmp(p->col, q->col);
    return ex_alike(x, st, p->l, q->l) && ex_alike(x, st, p->r, q->r) && ex_alike(x, st, p->x3, q->x3);
}

/* the column of the rows' run that holds tree k's value: a hidden item of the copy w, one for each alike tree; the
 * items and the hidden ones share IMDB_MAX_COLS (the sinks are sized by it) */
static int wcol(xctx *x, const sql_stmt *st, sql_stmt *w, uint16_t k, uint16_t *col, imdb_err *e)
{
    for (uint16_t i = st->nitems; i < w->nitems; i++)
        if (ex_alike(x, st, w->items[i].expr, k)) {
            *col = i;
            return IMDB_OK;
        }
    if (w->nitems >= IMDB_MAX_COLS)
        return imdb_fail(e, IMDB_ERR_LIMIT, "a SELECT's items and its windows' keys and arguments make more than %u columns",
                         IMDB_MAX_COLS);
    sql_item *it = &w->items[w->nitems];
    memset(it, 0, sizeof *it);
    it->expr = k;
    *col = w->nitems++;
    return IMDB_OK;
}

typedef struct witem { /* a window function of the SELECT list */
    uint16_t item, node;   /* its item, its EX_WIN node */
    uint16_t vcol, dcol;   /* the columns of its value and of LAG's / LEAD's default (UINT16_MAX: none) */
} witem;

static void rval(const imdb_result *R, uint64_t row, uint16_t col, imdb_xval *v)
{
    cell_xval(&R->cells[row * R->ncols + col], R->ctype[col], R->cscale[col], R->ceid[col], v);
}

/* two rows alike in columns c[0..n) (NULLs alike: one partition, one peer group) */
static bool rows_alike(const imdb_result *R, uint64_t a, uint64_t b, const uint16_t *c, uint8_t n)
{
    for (uint8_t i = 0; i < n; i++) {
        imdb_xval u, v;
        rval(R, a, c[i], &u);
        rval(R, b, c[i], &v);
        if (u.null != v.null || (!u.null && imdb_x_cmp(&u, &v) != 0)) return false;
    }
    return true;
}

typedef struct wsortc {
    const imdb_result *R;
    const sql_win *s;
    const uint16_t *pc, *oc;
} wsortc;

/* a window's order: its partition (NULLs first, any one order keeps a partition together), then its ORDER BY, then
 * the rows' own order (the default order: ties are broken as the statement orders its rows) */
static int cmp_wrow(const void *pa, const void *pb, void *ctx)
{
    const wsortc *c = ctx;
    uint64_t i = *(const uint64_t *)pa, j = *(const uint64_t *)pb;
    for (uint8_t k = 0; k < c->s->npart + c->s->nord; k++) {
        bool part = k < c->s->npart;
        uint16_t col = part ? c->pc[k] : c->oc[k - c->s->npart];
        imdb_xval u, w;
        rval(c->R, i, col, &u);
        rval(c->R, j, col, &w);
        int d;
        bool nfirst = part || c->s->nfirst[k - c->s->npart];
        if (u.null || w.null) d = u.null == w.null ? 0 : (u.null == nfirst) ? -1 : 1;
        else d = !part && c->s->desc[k - c->s->npart] ? -imdb_x_cmp(&u, &w) : imdb_x_cmp(&u, &w);
        if (d) return d;
    }
    return i < j ? -1 : i > j;
}

/* row p's frame [*fs, *fe] (positions in the sorted rows): ps..pe its partition, gs..ge its peer group. The default:
 * the whole partition, or under ORDER BY to the current row's last peer (RANGE UNBOUNDED PRECEDING AND CURRENT ROW,
 * peers included); RANGE's bounds UNBOUNDED or CURRENT ROW (its first or last peer); ROWS's counted rows, clipped */
static void win_frame(const sql_win *s, int64_t ps, int64_t pe, int64_t gs, int64_t ge, int64_t p, int64_t *fs, int64_t *fe)
{
    if (s->frame == WFR_DEFAULT) {
        *fs = ps;
        *fe = s->nord ? ge - 1 : pe - 1;
        return;
    }
    if (s->frame == WFR_RANGE) {
        *fs = s->lo == WB_CURRENT ? gs : ps;
        *fe = s->hi == WB_UNB_FOLL ? pe - 1 : ge - 1;
        return;
    }
    *fs = s->lo == WB_UNB_PREC ? ps : s->lo == WB_PREC ? p - s->lo_n : s->lo == WB_CURRENT ? p : p + s->lo_n;
    *fe = s->hi == WB_UNB_FOLL ? pe - 1 : s->hi == WB_FOLL ? p + s->hi_n : s->hi == WB_CURRENT ? p : p - s->hi_n;
    if (*fs < ps) *fs = ps;
    if (*fe > pe - 1) *fe = pe - 1;
}

/* P2 S12: a frame that moves (its start not the partition's): each row's frame starts and ends no earlier than the
 * frame of the row before it in the partition (win_frame: ps, gs, p - n, p, p + n; pe - 1, ge - 1, p + n, p, p - n,
 * clipped), so one window slides over the partition: COUNT, SUM and AVG add the rows that come in and take out those
 * that leave (xacc_sub, exact); MIN and MAX keep a deque of positions whose values never fall (MIN) or rise (MAX),
 * a row coming in dropping those behind it it beats, so the first is the frame's extreme, the earliest of equal values
 * as a frame summed afresh keeps the first it meets. Each row comes in and leaves once: linear in the partition, where
 * summing each frame afresh cost its size for every row (C3's remainder of the 2026-11-05 review, deferred.md D9) */
typedef struct wslide {
    int64_t lo, hi; /* the window: positions [lo, hi) of the sorted rows */
    xacc acc;       /* COUNT, SUM, AVG */
    int64_t *dq;    /* MIN, MAX: the deque, dq[dh .. dt) */
    int64_t dh, dt;
} wslide;

static bool g_win_reference; /* P2 S12, tests: every moving frame summed afresh, as before (the reference) */
void imdb_sql_set_window_reference(bool on) { g_win_reference = on; }

static void slide_reset(wslide *w, int64_t at)
{
    xacc_free(&w->acc);
    memset(&w->acc, 0, sizeof w->acc);
    w->lo = w->hi = at;
    w->dh = w->dt = 0;
}

/* the window moved to [fs, fe + 1) (fe < fs: no row), then its value into out */
static int slide_to(xctx *x, wslide *w, const imdb_result *R, const uint64_t *srt, uint16_t vcol, uint8_t agg,
                    const imdb_xnode *b, uint8_t ta, uint8_t sa, int64_t fs, int64_t fe, imdb_xval *out, imdb_err *e)
{
    bool ext = agg == AGG_MIN || agg == AGG_MAX;
    int rc = IMDB_OK;
    if (fs < w->lo || (fs < w->hi && fe < w->hi - 1)) /* a frame kind moving back needs the frames summed afresh */
        return imdb_fail(e, IMDB_ERR_STATE, "a window frame moved back");
    if (fs >= w->hi) slide_reset(w, fs); /* nothing in the window stays */
    if (ext) { /* the positions that left drop off the deque's front */
        w->lo = fs;
        while (w->dh < w->dt && w->dq[w->dh] < fs) w->dh++;
    }
    for (; w->lo < fs; w->lo++) { /* the rows that leave */
        imdb_xval a = {.null = true};
        if (vcol != UINT16_MAX) rval(R, srt[w->lo], vcol, &a);
        if ((rc = xacc_sub(&w->acc, agg, &a, e))) return rc;
    }
    for (; w->hi <= fe; w->hi++) { /* the rows that come in */
        if ((rc = xtick(x, 1, e))) return rc;
        imdb_xval a = {.null = true};
        if (vcol != UINT16_MAX) rval(R, srt[w->hi], vcol, &a);
        if (!ext) {
            if ((rc = xacc_add(&w->acc, agg, &a, e))) return rc;
            continue;
        }
        if (a.null) continue;
        while (w->dt > w->dh) {
            imdb_xval t;
            rval(R, srt[w->dq[w->dt - 1]], vcol, &t);
            int d = x_ext_cmp(agg, &t, &a); /* F3f: an INTERVAL's equal spans by the least triple */
            if (agg == AGG_MIN ? d <= 0 : d >= 0) break; /* it stays: no greater (MIN), no less (MAX), or earlier */
            w->dt--;
        }
        w->dq[w->dt++] = w->hi;
    }
    if (!ext) return xacc_value(&w->acc, agg, b, ta, sa, out, e);
    if (w->dh == w->dt) *out = (imdb_xval){.type = b->type, .scale = b->scale, .eid = b->eid, .null = true};
    else rval(R, srt[w->dq[w->dh]], vcol, out);
    return IMDB_OK;
}

/* one window function over the rows R, in its window's order srt, into W's column j (W's row r for R's row r) */
static int win_compute(xctx *x, const sql_stmt *st, const witem *v, const imdb_result *R, const uint64_t *srt,
                       const uint16_t *pc, const uint16_t *oc, imdb_result *W, uint16_t j, imdb_err *e)
{
    const sql_expr *n = &st->ex[v->node];
    const imdb_xnode *b = &x->xn[v->node];
    const sql_win *s = &st->win[n->sub];
    int64_t N = (int64_t)R->nrows, off = 1;
    if (n->fn == WF_NTILE) off = (int64_t)x->xn[n->l].k.i;
    else if ((n->fn == WF_LAG || n->fn == WF_LEAD) && n->r) off = (int64_t)x->xn[n->r].k.i;
    uint8_t ta = v->vcol != UINT16_MAX ? R->ctype[v->vcol] : 0, sa = v->vcol != UINT16_MAX ? R->cscale[v->vcol] : 0;
    bool running = n->fn == WF_AGG && (s->frame == WFR_DEFAULT || s->lo == WB_UNB_PREC); /* its frame starts at ps */
    bool slide = n->fn == WF_AGG && !running && !g_win_reference; /* P2 S12 */
    wslide sw;
    memset(&sw, 0, sizeof sw);
    if (slide && (n->agg == AGG_MIN || n->agg == AGG_MAX) && N && !(sw.dq = xalloc(x, (size_t)N * sizeof *sw.dq, e)))
        return e->code;
    int rc = IMDB_OK;
    for (int64_t ps = 0; ps < N && !rc;) {
        int64_t pe = ps + 1;
        while (pe < N && rows_alike(R, srt[ps], srt[pe], pc, s->npart)) pe++;
        slide_reset(&sw, ps);
        xacc acc;
        memset(&acc, 0, sizeof acc);
        int64_t added = ps, dense = 0;
        for (int64_t gs = ps; gs < pe && !rc;) {
            int64_t ge = gs + 1;
            while (ge < pe && rows_alike(R, srt[gs], srt[ge], oc, s->nord)) ge++;
            dense++;
            for (int64_t p = gs; p < ge && !rc; p++) {
                if (++x->ticks >= x->next_check && (rc = xcheck(x, e))) break;
                imdb_xval out = {.type = b->type, .scale = b->scale, .eid = b->eid};
                switch (n->fn) {
                case WF_ROW_NUMBER: out.i = p - ps + 1; break;
                case WF_RANK: out.i = gs - ps + 1; break;
                case WF_DENSE_RANK: out.i = dense; break;
                case WF_NTILE: { /* the first m % n buckets one row larger */
                    int64_t m = pe - ps, q = m / off, rem = m % off, i = p - ps;
                    out.i = i < rem * (q + 1) ? i / (q + 1) + 1 : rem + (i - rem * (q + 1)) / q + 1;
                    break;
                }
                case WF_LAG:
                case WF_LEAD: {
                    int64_t t = n->fn == WF_LAG ? p - off : p + off;
                    if (t >= ps && t < pe) rval(R, srt[t], v->vcol, &out);
                    else if (v->dcol != UINT16_MAX) rval(R, srt[p], v->dcol, &out);
                    else out.null = true;
                    rc = imdb_x_widen(&out, b->type, b->scale, e);
                    break;
                }
                default: { /* FIRST_VALUE, LAST_VALUE, an aggregate: over the row's frame */
                    int64_t fs, fe;
                    win_frame(s, ps, pe, gs, ge, p, &fs, &fe);
                    if (n->fn == WF_FIRST || n->fn == WF_LAST) {
                        if (fs > fe) out.null = true;
                        else rval(R, srt[n->fn == WF_FIRST ? fs : fe], v->vcol, &out);
                        break;
                    }
                    if (slide) { /* P2 S12: a frame that moves, the window slid to it */
                        rc = slide_to(x, &sw, R, srt, v->vcol, n->agg, b, ta, sa, fs, fe, &out, e);
                        break;
                    }
                    imdb_xval a = {.null = true};
                    if (!running) { /* a frame that moves: summed afresh (the reference: imdb_sql_set_window_reference) */
                        xacc_free(&acc);
                        memset(&acc, 0, sizeof acc);
                        added = fs;
                    }
                    for (; !rc && added <= fe; added++) {
                        /* A moving frame can visit millions of values between two
                         * output rows. Charge this work to cancellation too; the
                         * plan-independent rows_tested contract stays unchanged. */
                        if ((rc = xtick(x, 1, e))) break;
                        if (v->vcol != UINT16_MAX) rval(R, srt[added], v->vcol, &a);
                        rc = xacc_add(&acc, n->agg, &a, e);
                    }
                    if (!rc) rc = xacc_value(&acc, n->agg, b, ta, sa, &out, e);
                }
                }
                if (!rc) res_put_x(W, &W->cells[srt[p] * W->ncols + j], &out);
            }
            gs = ge;
        }
        xacc_free(&acc);
        ps = pe;
    }
    xacc_free(&sw.acc); /* P2 S12 (sw.dq is the statement's: xalloc) */
    return rc;
}

typedef struct wtailc {
    const sql_stmt *st;
    const imdb_result *R, *W;
    const uint16_t *kcol;   /* each ORDER BY key's column: R's, or W's (wfrom: a window item) */
    const bool *wfrom;
} wtailc;

static void tail_val(const wtailc *c, uint64_t row, uint8_t o, imdb_xval *v)
{
    if (c->wfrom[o]) rval(c->W, row, c->kcol[o], v);
    else rval(c->R, row, c->kcol[o], v);
}

static int cmp_wtail(const void *pa, const void *pb, void *ctx)
{
    const wtailc *c = ctx;
    uint64_t i = *(const uint64_t *)pa, j = *(const uint64_t *)pb;
    for (uint8_t o = 0; o < c->st->norder; o++) {
        imdb_xval u, w;
        tail_val(c, i, o, &u);
        tail_val(c, j, o, &w);
        int d;
        if (u.null || w.null) d = u.null == w.null ? 0 : (u.null == c->st->ord_nulls_first[o]) ? -1 : 1;
        else d = c->st->ord_desc[o] ? -imdb_x_cmp(&u, &w) : imdb_x_cmp(&u, &w);
        if (d) return d;
    }
    return i < j ? -1 : i > j;
}

/* A SELECT with window functions: the statement run as a copy without its tail and with hidden items (each window's
 * keys and arguments, ORDER BY's trees), its window functions typed NULLs; then each window's rows sorted (partition,
 * ORDER BY, then their own order: ties as the statement orders its rows) and each function computed; then the tail
 * (ORDER BY, DISTINCT, OFFSET, LIMIT) over the rows with their windows, the hidden columns dropped. EXPLAIN: the
 * copy's plan and a window row (nothing computed) */
static int exec_window(xctx *x, const sql_stmt *st, imdb_result *r, struct xplain *xp, imdb_err *e)
{
    if (st->for_update) return imdb_fail(e, IMDB_ERR_INVALID, "FOR UPDATE with window functions");
    for (uint8_t o = 0; st->distinct && o < st->norder; o++)
        if (!st->ord_pos[o] && !distinct_key(st, st->ord_ex[o])) /* a bare column the list names, as without windows */
            return imdb_fail(e, IMDB_ERR_INVALID, "with DISTINCT and window functions, ORDER BY names an item");
    sql_stmt *w = xalloc(x, sizeof *w, e);
    if (!w) return e->code;
    memcpy(w, st, sizeof *w);
    w->nwin = 0;
    w->norder = 0;
    w->has_limit = w->has_offset = w->distinct = false;
    witem wi[IMDB_MAX_WINDOWS];
    uint8_t nwi = 0;
    uint16_t pcol[IMDB_MAX_WINDOWS][IMDB_MAX_WIN_KEYS], ocol[IMDB_MAX_WINDOWS][IMDB_MAX_WIN_KEYS], kcol[IMDB_MAX_ORDER];
    bool wfrom[IMDB_MAX_ORDER];
    int rc = IMDB_OK;
    for (uint16_t i = 0; !rc && i < st->nitems; i++) {
        uint16_t k = st->items[i].expr;
        if (!k || st->ex[k].op != EX_WIN) continue;
        if (nwi >= IMDB_MAX_WINDOWS) /* the parser's bound too: one window each */
            return imdb_fail(e, IMDB_ERR_LIMIT, "more than %u window functions in one SELECT", IMDB_MAX_WINDOWS);
        const sql_expr *n = &st->ex[k];
        witem *v = &wi[nwi++];
        *v = (witem){.item = i, .node = k, .vcol = UINT16_MAX, .dcol = UINT16_MAX};
        if (n->fn == WF_LAG || n->fn == WF_LEAD || n->fn == WF_FIRST || n->fn == WF_LAST || (n->fn == WF_AGG && n->agg != AGG_COUNT_STAR))
            rc = wcol(x, st, w, n->l, &v->vcol, e);
        if (!rc && n->x3) rc = wcol(x, st, w, n->x3, &v->dcol, e);
        const sql_win *s = &st->win[n->sub];
        for (uint8_t q = 0; !rc && q < s->npart; q++) rc = wcol(x, st, w, s->part[q], &pcol[n->sub][q], e);
        for (uint8_t q = 0; !rc && q < s->nord; q++) rc = wcol(x, st, w, s->ord[q], &ocol[n->sub][q], e);
    }
    for (uint8_t o = 0; !rc && o < st->norder; o++) {
        wfrom[o] = false;
        if (!st->ord_pos[o]) {
            rc = wcol(x, st, w, st->ord_ex[o], &kcol[o], e);
            continue;
        }
        kcol[o] = (uint16_t)(st->ord_pos[o] - 1);
        if (kcol[o] >= st->nitems) rc = imdb_fail(e, IMDB_ERR_INVALID, "ORDER BY %u: no such item", st->ord_pos[o]);
        for (uint8_t q = 0; !rc && q < nwi; q++)
            if (wi[q].item == kcol[o]) { /* a window item's value: W's column */
                wfrom[o] = true;
                kcol[o] = q;
                break;
            }
    }
    if (rc) return rc;
    const sql_stmt *iv_st0 = x->ivban_st; /* F3f: the marks restored after, not cleared (a statement around this one) */
    uint16_t iv_nd0 = x->ivban_ndist;
    uint64_t iv_w0 = x->ivban_win;
    x->ivban_st = w; /* F3f: its DISTINCT's items and its windows' keys, refused as INTERVALs at the copy's binding */
    x->ivban_ndist = st->distinct ? st->nitems : 0;
    x->ivban_win = 0;
    for (uint8_t q = 0; q < nwi; q++) {
        const sql_win *s = &st->win[st->ex[wi[q].node].sub];
        for (uint8_t kq = 0; kq < s->npart + s->nord; kq++) {
            uint16_t c = kq < s->npart ? pcol[st->ex[wi[q].node].sub][kq] : ocol[st->ex[wi[q].node].sub][kq - s->npart];
            if (c < 64) x->ivban_win |= 1ull << c;
        }
    }
    if (xp) {
        xp_add(xp, "window", "%u window function%s: computed over the rows below, in each window's order (its partition, its "
                             "ORDER BY, ties in the rows' order), then ORDER BY, DISTINCT, OFFSET and LIMIT",
               nwi, nwi == 1 ? "" : "s");
        int wrc = exec_select(x, w, r, xp, e);
        x->ivban_st = iv_st0, x->ivban_ndist = iv_nd0, x->ivban_win = iv_w0;
        if (!wrc && x->probe_r) {
            x->probe_r->ncols = st->nitems; /* P2 S11: the copy's hidden items are no columns */
            for (uint8_t q = 0; q < nwi; q++) /* s101: a window function's column has no origin (the copy's item may have had one) */
                x->probe_r->corel[wi[q].item] = 0, x->probe_r->catt[wi[q].item] = 0;
            for (uint8_t q = 0; q < nwi; q++) x->probe_r->cprec[wi[q].item] = 0; /* s101: the run's rule, below */
            for (uint8_t q = 0; q < nwi; q++) /* N1b, N2a: a window's SUM as a run marks it (below): a describe's COLUMNS the run's */
                if (st->ex[wi[q].node].fn == WF_AGG && st->ex[wi[q].node].agg == AGG_SUM) x->probe_r->cwide[wi[q].item] = true;
        }
        return wrc;
    }
    imdb_result R, W;
    imdb_result_init(&R);
    imdb_result_init(&W);
    rc = exec_select(x, w, &R, NULL, e);
    x->ivban_st = iv_st0, x->ivban_ndist = iv_nd0, x->ivban_win = iv_w0;
    uint64_t N = R.nrows;
    if (!rc) {
        res_cols(&W, nwi);
        W.byte_cap = workspace_of(x->ss);
        for (uint8_t q = 0; q < nwi; q++) {
            W.ctype[q] = R.ctype[wi[q].item];
            W.cscale[q] = R.cscale[wi[q].item];
            W.ceid[q] = R.ceid[wi[q].item];
        }
        for (uint64_t i = 0; !rc && i < N; i++)
            if (!res_row(&W, e)) rc = e->code;
    }
    uint64_t *srt[IMDB_MAX_WINDOWS] = {0};
    for (uint8_t q = 0; !rc && q < nwi; q++) {
        uint8_t sw = st->ex[wi[q].node].sub;
        if (!srt[sw]) {
            if (!(srt[sw] = xalloc(x, (N ? N : 1) * sizeof *srt[sw], e))) {
                rc = e->code;
                break;
            }
            for (uint64_t i = 0; i < N; i++) srt[sw][i] = i;
            wsortc c = {&R, &st->win[sw], pcol[sw], ocol[sw]};
            xsortc kc = {.site = 10, .cr = cmp_wrow, .arg = &c};
            if ((rc = xsort(x, srt[sw], N, sizeof *srt[sw], &kc, e))) break; /* 2b-2b: its own checks */
        }
        rc = win_compute(x, st, &wi[q], &R, srt[sw], pcol[sw], ocol[sw], &W, q, e);
    }
    if (!rc) rc = res_finish(&W, e);
    uint64_t *ord = NULL;
    if (!rc && !(ord = xalloc(x, (N ? N : 1) * sizeof *ord, e))) rc = e->code;
    if (!rc) {
        for (uint64_t i = 0; i < N; i++) ord[i] = i;
        wtailc c = {st, &R, &W, kcol, wfrom};
        xsortc kc = {.site = 11, .cr = cmp_wtail, .arg = &c};
        if (st->norder) rc = xsort(x, ord, N, sizeof *ord, &kc, e);
    }
    if (!rc) {
        res_cols(r, st->nitems);
        r->byte_cap = workspace_of(x->ss);
        for (uint16_t i = 0; i < st->nitems; i++) {
            res_name(r, i, R.names[i]);
            r->ctype[i] = R.ctype[i];
            r->cscale[i] = R.cscale[i];
            r->ceid[i] = R.ceid[i];
            r->cwide[i] = R.cwide[i];
        }
        for (uint16_t i = 0; i < st->nitems; i++) r->cprec[i] = R.cprec[i]; /* s101 */
        for (uint8_t q = 0; q < nwi; q++) r->cprec[wi[q].item] = 0;
        for (uint8_t q = 0; q < nwi; q++) /* N1b: a window's SUM holds its total in an i128, as an aggregate's */
            if (st->ex[wi[q].node].fn == WF_AGG && st->ex[wi[q].node].agg == AGG_SUM) r->cwide[wi[q].item] = true;
    }
    imdb_hmap seen;
    memset(&seen, 0, sizeof seen);
    imdb_buf kb;
    imdb_buf_init(&kb);
    if (!rc && st->distinct) rc = imdb_hmap_init(&seen, IMDB_T_TEXT, e);
    uint64_t skipped = 0, emitted = 0;
    imdb_xval v[IMDB_MAX_COLS + 4];
    for (uint64_t i = 0; !rc && i < N; i++) {
        if (st->has_limit && emitted >= st->limit) break;
        uint64_t row = ord[i];
        uint8_t q = 0;
        for (uint16_t c = 0; c < st->nitems; c++) {
            if (q < nwi && wi[q].item == c) rval(&W, row, q++, &v[c]);
            else rval(&R, row, c, &v[c]);
        }
        if (st->distinct) {
            kb.len = 0;
            for (uint16_t c = 0; c < st->nitems; c++) key_enc(&kb, &v[c]);
            imdb_buf_put_u8(&kb, 0);
            if ((rc = imdb_buf_check(&kb, e))) break;
            imdb_value k = {.type = IMDB_T_TEXT, .s = kb.p, .len = (uint32_t)kb.len};
            if (imdb_hmap_get(&seen, &k)) continue;
            if ((rc = imdb_hmap_put(&seen, &k, 1, e))) break;
        }
        if (st->has_offset && skipped < st->offset) {
            skipped++;
            continue;
        }
        imdb_cell *cells = res_row(r, e);
        if (!cells) {
            rc = e->code;
            break;
        }
        for (uint16_t c = 0; c < st->nitems; c++) res_put_x(r, &cells[c], &v[c]);
        emitted++;
    }
    if (st->distinct) imdb_hmap_free(&seen);
    imdb_buf_free(&kb);
    if (!rc) rc = res_finish(r, e);
    if (!rc) {
        snprintf(r->path, sizeof r->path, "%s", R.path);
        r->snap = R.snap;
        r->has_snap = R.has_snap;
        r->snap_own = R.snap_own;
        rc = read_point(x, r, e);
    }
    imdb_result_free(&W);
    imdb_result_free(&R);
    return rc;
}

/* ---- N (s91): a FROM of three or more relations (IMPL.md, NWAY.md 17-18) ---------------------------------------------- */

/* N (s93): USING in a join of three or more relations (sql_jstep): each step's ON tree is the parser's, left.c = right.c;
 * which relation of the left holds c is PostgreSQL's rule over the catalog at the read point: the one column an earlier
 * USING of its comma item merged, or the one relation of the item having c (none: 42703; two: 42702). A merged column's
 * value is one relation's (INNER and LEFT: the left's, equal to the right's where they matched; RIGHT: the right's), so a
 * bare reference to it is that relation's column; a FULL JOIN's is COALESCE's of both, which the chain does not carry: a
 * later step (refused by name). A bare name an output column's alias names otherwise (y AS c, SUM(c) AS c: ORDER BY c is
 * the item) is left as it is: the bind's ambiguity refusal, never another column's value */
typedef struct chain_merge {
    const char *name;
    uint64_t set;  /* the relations whose c it merges */
    uint8_t rep;   /* the relation whose c is its value */
    uint8_t item0; /* its comma item */
    bool full;     /* merged by a FULL JOIN's USING */
} chain_merge;

static int chain_bare(const sql_stmt *st0, const chain_rel *rel, uint8_t n, const chain_merge *mg, unsigned nm, char *qual,
                      const char *col, imdb_err *e)
{
    if (qual[0] || !col[0]) return IMDB_OK;
    for (uint16_t i = 0; i < st0->nitems; i++) { /* (the parsed items: never ones this pass qualified) */
        const sql_item *it = &st0->items[i];
        if (it->alias[0] && !strcmp(it->alias, col) && (it->expr || it->agg || it->qual[0] || strcmp(it->col, col)))
            return IMDB_OK;
    }
    const chain_merge *hit = NULL;
    unsigned cand = 0;
    for (unsigned j = 0; j < nm; j++)
        if (!strcmp(mg[j].name, col)) hit = &mg[j], cand++;
    if (!hit) return IMDB_OK;
    for (uint8_t i = 0; i < n; i++) { /* a relation having c outside every merge of c: another candidate */
        if (imdb_schema_col(&rel[i].t->s, col) < 0) continue;
        bool in = false;
        for (unsigned j = 0; j < nm && !in; j++) in = !strcmp(mg[j].name, col) && (mg[j].set >> i & 1u);
        cand += !in;
    }
    if (cand != 1) return IMDB_OK; /* ambiguous: the bind's refusal, its words */
    if (hit->full)
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "USING (%s) of a FULL JOIN in a join of three or more relations: its merged "
                         "column is COALESCE's (a later step): qualify %s or write COALESCE", col, col);
    snprintf(qual, IMDB_MAX_IDENT + 1, "%s", rel[hit->rep].name);
    return IMDB_OK;
}

/* N (s96): SELECT * of a chain with USING, PostgreSQL's columns (star_using2's rule at each step, each comma item its own list):
 * at a USING step its merged columns first (srep: the relation whose value each is, after that step), then the item's
 * columns so far but those names, then the step's relation's but those names; at any other step the relation's columns
 * appended; built as plain items (c's star cleared) */
static int chain_star(xctx *x, const sql_stmt *st, sql_stmt *c, const chain_rel *rel, uint8_t n,
                      const uint8_t srep[IMDB_MAX_JOIN_RELS][IMDB_MAX_JOIN_KEYS], imdb_err *e)
{
    size_t cap = 1;
    for (uint8_t i = 0; i < n; i++) {
        uint8_t nu = i == 0 ? 0 : i == 1 ? st->nusing : st->jstep[i - 2].nusing;
        if (nu && star_refuse(x, rel[i].kind, e)) return e->code;
        cap += rel[i].t->s.ncols;
    }
    uint8_t *er = xalloc(x, 2 * cap, e), *tr = er ? er + cap : NULL;
    const char **ec = er ? xalloc(x, 2 * cap * sizeof *ec, e) : NULL, **tc = ec ? ec + cap : NULL;
    if (!ec) return e->code;
    size_t ne = 0, s0 = 0;
    for (uint8_t k = 0; k < n; k++) {
        uint8_t nu = k == 0 ? 0 : k == 1 ? st->nusing : st->jstep[k - 2].nusing;
        const char *uc[IMDB_MAX_JOIN_KEYS];
        for (uint8_t u = 0; u < nu; u++) uc[u] = k == 1 ? st->using_col[u] : c->ex[st->jstep[k - 2].using_l[u]].col;
        const imdb_schema *s = &rel[k].t->s;
        if (k && rel[k].item0 == k) s0 = ne; /* a comma: a new item's list */
        if (!nu) {
            for (uint16_t j = 0; j < s->ncols; j++) er[ne] = k, ec[ne++] = s->cols[j].name;
            continue;
        }
        size_t tn = 0;
        for (uint8_t u = 0; u < nu; u++) tr[tn] = srep[k][u], tc[tn++] = uc[u];
        for (size_t i = s0; i < ne; i++) {
            bool named = false;
            for (uint8_t u = 0; u < nu && !named; u++) named = !strcmp(uc[u], ec[i]);
            if (!named) tr[tn] = er[i], tc[tn++] = ec[i];
        }
        for (uint16_t j = 0; j < s->ncols; j++) {
            bool named = false;
            for (uint8_t u = 0; u < nu && !named; u++) named = !strcmp(uc[u], s->cols[j].name);
            if (!named) tr[tn] = k, tc[tn++] = s->cols[j].name;
        }
        memcpy(er + s0, tr, tn);
        memcpy(ec + s0, tc, tn * sizeof *ec);
        ne = s0 + tn;
    }
    c->star = false;
    c->nitems = 0;
    for (size_t i = 0; i < ne; i++)
        if (star_item(c, rel[er[i]].name, ec[i], e)) return e->code;
    return IMDB_OK;
}

/* N (s93): the chain's statement with its USINGs resolved: a copy of it and its nodes (the catalog decides, at each run;
 * the parsed statement is a prepared one's too), each step's left operands qualified, each bare reference to a merged
 * column qualified by its relation; NULL with e set on a refusal */
static const sql_stmt *chain_using(xctx *x, const sql_stmt *st, const chain_rel *rel, uint8_t n, imdb_err *e)
{
    uint8_t srep[IMDB_MAX_JOIN_RELS][IMDB_MAX_JOIN_KEYS]; /* N (s96): each step's merged column's relation, for * */
    memset(srep, 0, sizeof srep);
    sql_stmt *c = xalloc(x, sizeof *c, e);
    sql_expr *ex = c ? xalloc(x, ((size_t)st->nex + 1) * sizeof *ex, e) : NULL;
    chain_merge *mg = ex ? xalloc(x, (size_t)(n - 1) * IMDB_MAX_JOIN_KEYS * sizeof *mg, e) : NULL;
    if (!mg) return NULL;
    memcpy(c, st, sizeof *c);
    memcpy(ex, st->ex, ((size_t)st->nex + 1) * sizeof *ex);
    c->ex = ex;
    c->capex = (uint16_t)(st->nex + 1u);
    unsigned nm = 0;
    for (uint8_t k = 1; k < n; k++) {
        uint8_t nu = k == 1 ? st->nusing : st->jstep[k - 2].nusing;
        for (uint8_t u = 0; u < nu; u++) {
            uint16_t ln = k == 1 ? 0 : st->jstep[k - 2].using_l[u];
            const char *col = k == 1 ? st->using_col[u] : ex[ln].col;
            chain_merge *m = NULL;
            for (unsigned j = 0; j < nm && !m; j++)
                if (mg[j].item0 == rel[k].item0 && !strcmp(mg[j].name, col)) m = &mg[j];
            unsigned cand = m ? 1u : 0u;
            uint8_t lone = 0;
            for (uint8_t i = rel[k].item0; i < k; i++)
                if (imdb_schema_col(&rel[i].t->s, col) >= 0 && !(m && (m->set >> i & 1u))) cand++, lone = i;
            int bad = IMDB_OK;
            if (!cand)
                bad = imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_COLUMN, "column %s specified in USING clause "
                                  "does not exist in left table", col);
            else if (cand > 1)
                bad = imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_AMBIGUOUS_COLUMN, "common column name %s appears more "
                                  "than once in left table", col);
            else if (imdb_schema_col(&rel[k].t->s, col) < 0)
                bad = imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_COLUMN, "column %s specified in USING clause "
                                  "does not exist in right table", col);
            else if (m && m->full)
                bad = imdb_fail(e, IMDB_ERR_UNSUPPORTED, "USING (%s) after a FULL JOIN's USING of it: the merged column is "
                                "COALESCE's (a later step): write ON", col);
            if (bad) return NULL;
            if (!m) {
                m = &mg[nm++];
                m->name = col, m->set = 1ull << lone, m->rep = lone, m->item0 = rel[k].item0, m->full = false;
            }
            if (k > 1) snprintf(ex[ln].qual, sizeof ex[ln].qual, "%s", rel[m->rep].name); /* (step 1's: relation 0, the parser's) */
            m->set |= 1ull << k;
            if (rel[k].kind == SQL_JOIN_RIGHT) m->rep = k;
            else if (rel[k].kind == SQL_JOIN_FULL) m->full = true;
            srep[k][u] = m->rep;
        }
    }
    if (c->star && chain_star(x, st, c, rel, n, srep, e)) return NULL; /* N (s96) */
    int rc = IMDB_OK; /* every bare reference: the trees' nodes, the items, the simple predicates, GROUP BY's column */
    for (uint16_t k = 1; !rc && k <= c->nex; k++)
        if (ex[k].op == EX_COL) rc = chain_bare(st, rel, n, mg, nm, ex[k].qual, ex[k].col, e);
    for (uint16_t i = 0; !rc && i < c->nitems; i++)
        if (!c->items[i].expr) rc = chain_bare(st, rel, n, mg, nm, c->items[i].qual, c->items[i].col, e);
    for (uint16_t i = 0; !rc && i < c->nwhere; i++) rc = chain_bare(st, rel, n, mg, nm, c->where[i].qual, c->where[i].col, e);
    if (!rc) rc = chain_bare(st, rel, n, mg, nm, c->group_qual, c->group_col, e);
    return rc ? NULL : c;
}

static uint64_t g_chain_steps_run;
 /* the tests' count of steps run with rows (a bind-only pass runs none) */
uint64_t imdb_sql_chain_steps_run(void) { return __atomic_load_n(&g_chain_steps_run, __ATOMIC_RELAXED); }

/* N (s91): a chain's row set out of x->vis by identity (a step may have pushed another meanwhile: a view's, a catalog's) */
static void chain_unvis(xctx *x, xrset *rs)
{
    for (uint8_t i = 0; i < x->nvis; i++)
        if (x->vis[i] == rs) {
            memmove(&x->vis[i], &x->vis[i + 1], (size_t)(x->nvis - i - 1) * sizeof *x->vis);
            x->nvis--;
            break;
        }
    imdb_result_free(&rs->r);
}

/* N (s96): an earlier step's plan as one row of EXPLAIN's (its collector's join, plan and why), the room the last step's own rows
 * need kept (XP_ROWS stays: every bind-only pass allocates a collector); past it the steps share one "steps" row */
enum { XP_LAST_ROWS = 12 }; /* (a join's own: join, snapshot, plan, why, price, two sides, output, and a margin) */
static void xp_step(xplain *xp, uint8_t k, const chain_rel *rel, const xplain *sx)
{
    const char *jn = "", *pl = "", *why = "";
    for (uint16_t i = 0; i < sx->n; i++) {
        if (!strcmp(sx->item[i], "join")) jn = sx->detail[i];
        else if (!strcmp(sx->item[i], "plan")) pl = sx->detail[i];
        else if (!strcmp(sx->item[i], "why")) why = sx->detail[i];
    }
    if (xp->n + XP_LAST_ROWS < XP_ROWS) {
        char it[XP_ITEM];
        snprintf(it, sizeof it, "step %u", (unsigned)k);
        xp_add(xp, it, "%s: %s; plan %s (%s)", rel[k].name, jn, pl, why);
        return;
    }
    if (!xp->n || strcmp(xp->item[xp->n - 1], "steps")) {
        xp_add(xp, "steps", "step %u (%s): plan %s", (unsigned)k, rel[k].name, pl);
        return;
    }
    size_t len = strlen(xp->detail[xp->n - 1]);
    xcat(xp->detail[xp->n - 1], XP_DETAIL, &len, "; step %u (%s): plan %s", (unsigned)k, rel[k].name, pl);
}

/* N (s96): the rows a step made, onto its row (or the shared one) */
static void xp_step_rows(xplain *xp, uint64_t nrows)
{
    if (!xp->n) return;
    size_t len = strlen(xp->detail[xp->n - 1]);
    xcat(xp->detail[xp->n - 1], XP_DETAIL, &len, ", %llu row%s", (unsigned long long)nrows, nrows == 1 ? "" : "s");
}

/* a FROM of n relations as a loop of the binary join, left-deep: step k joins the row set of steps 1..k-1 (relation 0 for
 * k = 1) with relation k, each step a copy of the statement (exec_window's way) run by exec_join, its own planner's; the
 * steps before the last materialized, carrying the columns the statement reads, each WHERE conjunct at the first step
 * holding its relations unless a RIGHT or FULL step follows; the last step the statement's own items and tail */
static int exec_chain(xctx *x, const sql_stmt *st, imdb_result *r, struct xplain *xp, imdb_err *e)
{
    uint8_t n = (uint8_t)(2u + st->njstep);
    const imdb_table *v0t = x->vid0 ? x->vid0->t : NULL; /* f2keys K4: a write's keyless target (exec_join_write) */
    if (st->for_update) return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "FOR UPDATE with a join of three or more relations");
    /* N (s96): EXPLAIN runs the steps before the last, as the run does (their rows are what each later step is planned
     * over: P2 S4's precedent, a nested SELECT's), each planned first as the run plans it (exec_join with a collector: the
     * plan, its rows written, nothing run), so every plan it names is the run's own and the last step's is the path the
     * statement reports; a bind-only pass (x->probe) types the steps as before */
    bool xpl = xp && !x->probe && !x->dpar; /* (a describe runs no step) */
    bool usng = st->nusing != 0; /* N (s93): a USING at any step */
    for (uint8_t i = 0; !usng && i < st->njstep; i++) usng = st->jstep[i].nusing != 0;
    chain_rel *rel = xalloc(x, (size_t)n * sizeof *rel, e);
    if (!rel) return e->code;
    for (uint8_t i = 0; i < n; i++) {
        chain_rel *c = &rel[i];
        if (i == 0) c->table = st->table, c->alias = st->alias;
        else if (i == 1) c->table = st->table2, c->alias = st->alias2, c->kind = st->join_kind,
                         c->on_ex = st->nusing ? st->using_on : st->on_ex, c->item0 = st->join_comma ? 1 : 0;
        else {
            const sql_jstep *js = &st->jstep[i - 2];
            c->table = js->table, c->alias = js->alias, c->kind = js->kind, c->on_ex = js->on_ex, c->item0 = js->item0;
        }
        c->name = c->alias[0] ? c->alias : c->table;
        for (uint8_t d = 0; d < i; d++)
            if (!strcmp(rel[d].name, c->name))
                return imdb_fail(e, IMDB_ERR_INVALID, "two relations of the FROM are named %s: give one an alias (AS)", c->name);
        if (read_table(x, st, c->table, &c->t, e)) return e->code;
    }
    /* N (s93): its USINGs resolved over the relations as read (chain_using): the statement from here is that copy */
    if (usng && !(st = chain_using(x, st, rel, n, e))) return e->code;
    /* the fold rule (decision 7, NWAY.md 18): a JOIN after a comma reads its comma item's relations alone (PostgreSQL's) */
    for (uint8_t i = 2; i < n; i++) {
        uint64_t m = 0;
        chain_refs(st, rel[i].on_ex, rel, (uint8_t)(i + 1), &m);
        for (uint8_t d = 0; m != ~0ull && d < rel[i].item0; d++)
            if (m & (1ull << d))
                return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_UNDEFINED_TABLE, "invalid reference to FROM-clause entry for "
                                   "table %s (a JOIN after a comma reads its own comma item's relations: there is an entry "
                                   "for it, but it cannot be referenced from this part of the query)", rel[d].name);
    }
    /* the columns the statement reads (every one under SELECT *) */
    if (st->star) {
        for (uint8_t i = 0; i < n; i++)
            for (uint16_t c = 0; c < rel[i].t->s.ncols; c++) rel[i].keep[c] = true;
    } else {
        chain_keep_stmt(st, rel, n);
    }
    for (uint8_t i = 0; i < n; i++) { /* a relation none of whose columns is read keeps its first (a row is its rows) */
        bool any = false;
        for (uint16_t c = 0; c < rel[i].t->s.ncols; c++) any |= rel[i].keep[c];
        if (!any && rel[i].t->s.ncols) rel[i].keep[0] = true;
    }
    /* WHERE's conjuncts: each at the first step holding its relations, none before the last RIGHT or FULL step */
    uint8_t lastrf = 0;
    for (uint8_t i = 1; i < n; i++)
        if (rel[i].kind == SQL_JOIN_RIGHT || rel[i].kind == SQL_JOIN_FULL) lastrf = i;
    uint8_t *at = xalloc(x, st->nwhere ? st->nwhere : 1, e);
    if (!at) return e->code;
    for (uint16_t w = 0; w < st->nwhere; w++) {
        const sql_cmp *p = &st->where[w];
        uint64_t m = 0;
        if (p->lx) chain_refs(st, p->lx, rel, n, &m);
        else m = chain_col_mask(rel, n, p->qual, p->col);
        if (p->nl) chain_refs(st, p->nl, rel, n, &m);
        uint8_t k = (uint8_t)(n - 1);
        if (m != ~0ull)
            for (uint8_t s = 1; s < n; s++)
                if (s + 1 >= 64 || !(m >> (s + 1))) {
                    k = s;
                    break;
                }
        at[w] = k < lastrf ? lastrf : k;
    }
    sql_stmt *w = xalloc(x, sizeof *w, e); /* each step's copy, made again at each step */
    chain_table *prev = NULL;
    xrset *prs = NULL;
    if (!w) return e->code;
    int rc = IMDB_OK;
    if (xpl)
        xp_add(xp, "chain", "%u relations, left-deep, each step a join of the two below: the steps before the last run first "
               "(their rows are what each later step is planned over; EXPLAIN reads them), each planned as the run plans it; "
               "the last planned, not run", (unsigned)n);
    const sql_stmt *cs0 = x->chain_st; /* a nested statement's arm names the chain's relations, not the step's (arm_run) */
    x->chain_st = st;
    bool pres0 = x->presence;
    for (uint8_t k = 1; !rc && k < n; k++) {
        bool last = k == n - 1;
        memcpy(w, st, sizeof *w);
        w->njstep = 0;
        w->jstep = NULL;
        if (k > 1) { /* the row set so far, joined with relation k */
            snprintf(w->table, sizeof w->table, "%s", prev->t.s.name);
            w->alias[0] = 0;
            snprintf(w->table2, sizeof w->table2, "%s", rel[k].table);
            snprintf(w->alias2, sizeof w->alias2, "%s", rel[k].alias);
            w->join_kind = rel[k].kind;
            w->join_left = rel[k].kind == SQL_JOIN_LEFT;
            w->on_ex = rel[k].on_ex;
            w->on_qual[0][0] = w->on_qual[1][0] = w->on_col[0][0] = w->on_col[1][0] = 0;
            w->nusing = 0;
        } else if (st->nusing) { /* N (s93): the first step's USING as its ON tree (the parser's), as every later step's */
            w->on_ex = st->using_on;
            w->on_qual[0][0] = w->on_qual[1][0] = w->on_col[0][0] = w->on_col[1][0] = 0;
            w->nusing = 0;
        }
        w->nwhere = 0;
        for (uint16_t i = 0; i < st->nwhere; i++)
            if (at[i] == k) w->where[w->nwhere++] = st->where[i];
        chain_table *ct = NULL;
        if (!last && w->kind == ST_EXPLAIN) w->kind = w->explained; /* N (s96): an earlier step under EXPLAIN runs as its kind */
        if (!last) { /* the columns kept of relations 0..k, its items, the tail none */
            w->star = false, w->distinct = false, w->has_group = false, w->ngroup = 0, w->having = 0, w->nwin = 0;
            w->norder = 0, w->has_limit = false, w->has_offset = false, w->group_qual[0] = w->group_col[0] = 0;
            w->nitems = 0;
            if (!(ct = xalloc(x, sizeof *ct, e))) {
                rc = e->code;
                break;
            }
            imdb_schema *s = &ct->t.s;
            snprintf(s->name, sizeof s->name, "\x01" "chain%u", (unsigned)k);
            s->npk = 0;
            s->subject = -1;
            for (uint8_t i = 0; !rc && i <= k; i++)
                for (uint16_t c = 0; !rc && c < rel[i].t->s.ncols; c++) {
                    if (!rel[i].keep[c]) continue;
                    if (s->ncols >= IMDB_MAX_COLS) {
                        rc = imdb_fail(e, IMDB_ERR_LIMIT, "a join of three or more relations reads at most %u of their columns "
                                       "through its first %u (name the columns it reads, not *)", IMDB_MAX_COLS, (unsigned)k + 1);
                        break;
                    }
                    uint16_t o = s->ncols++;
                    s->cols[o] = rel[i].t->s.cols[c];
                    s->cols[o].flags = IMDB_COL_NULLABLE; /* (a row set's: an outer step null-extends its side) */
                    snprintf(s->cols[o].name, sizeof s->cols[o].name, "\x1f%u", (unsigned)o);
                    snprintf(ct->rel[o], sizeof ct->rel[o], "%s", rel[i].name);
                    snprintf(ct->col[o], sizeof ct->col[o], "%s", rel[i].t->s.cols[c].name);
                    sql_item *it = &w->items[w->nitems++];
                    memset(it, 0, sizeof *it);
                    snprintf(it->qual, sizeof it->qual, "%s", rel[i].name);
                    snprintf(it->col, sizeof it->col, "%s", rel[i].t->s.cols[c].name);
                    snprintf(it->alias, sizeof it->alias, "\x1f%u", (unsigned)o);
                }
            if (rc) break;
        }
        { /* a binary join's two sides hold at most IMDB_MAX_COLS columns together (exec_join's rule), said by its step */
            unsigned lw = 0, rw = 0; /* N slice 2a: the columns each side carries (a step past 64 together is projected) */
            for (uint16_t c = 0; c < rel[k].t->s.ncols; c++) rw += rel[k].keep[c];
            if (k > 1) lw = prev->t.s.ncols;
            for (uint16_t c = 0; k == 1 && c < rel[0].t->s.ncols; c++) lw += rel[0].keep[c];
            if ((unsigned)rel[k].t->s.ncols + (k == 1 ? rel[0].t->s.ncols : lw) <= IMDB_MAX_COLS) lw = rw = 0; /* not projected */
            if (lw + rw > IMDB_MAX_COLS) {
                rc = imdb_fail(e, IMDB_ERR_LIMIT, "a join of three or more relations: its step %u (%s) reads %u columns of its two "
                               "sides, a join at most %u", (unsigned)k, rel[k].name, lw + rw, IMDB_MAX_COLS);
                break;
            }
        }
        /* f2keys K4: a keyless target's versions ride the chain: step 1 records the target's (relation 0's) version of each row
         * (join_materialize), a later step its side 0's, the row set before's row (its index), composed back after the step */
        uint64_t *v0p = NULL, v0n = 0;
        if (x->vid0 && k > 1) {
            v0p = x->vid0->v, v0n = x->vid0->n;
            x->vid0->v = NULL, x->vid0->n = x->vid0->cap = 0;
            x->vid0->t = &prev->t;
        }
        imdb_result R;
        imdb_result_init(&R);
        R.byte_cap = workspace_of(x->ss);
        const sql_stmt *xst0 = x->st; /* the step's own statement: its WHERE's residuals read by index (join_emit's resid_ok) */
        x->jkeep[0] = k == 1 ? rel[0].keep : NULL; /* N slice 2a: its sides' kept columns, exec_join's (a row set: all) */
        x->jkeep[1] = rel[k].keep;
        x->jkeep_set = true;
        x->st = w;
        if (last) {
            x->presence = pres0;
            rc = exec_join(x, w, r, xp, e);
        } else {
            imdb_result *pr0 = x->probe_r;
            if (x->probe) x->probe_r = &R; /* a bind-only pass types this step's row set, not the statement's result */
            x->presence = false;
            if (xpl) { /* N (s96): the step's plan first, into one row of EXPLAIN's, then its run */
                xplain *sx = xp_scratch(e);
                imdb_result D;
                imdb_result_init(&D);
                rc = sx ? exec_join(x, w, &D, sx, e) : e->code;
                imdb_result_free(&D);
                if (!rc) xp_step(xp, k, rel, sx);
                imdb_free(sx);
                x->jkeep[0] = k == 1 ? rel[0].keep : NULL; /* (the plan consumed them: the run's own again) */
                x->jkeep[1] = rel[k].keep;
                x->jkeep_set = true;
            }
            if (!rc) rc = exec_join(x, w, &R, NULL, e);
            if (!rc && xpl) xp_step_rows(xp, R.nrows);
            x->probe_r = pr0;
            if (!rc && !x->probe) __atomic_add_fetch(&g_chain_steps_run, 1, __ATOMIC_RELAXED);
            if (!rc && !x->probe && R.ncols != ct->t.s.ncols)
                rc = imdb_fail(e, IMDB_ERR_STATE, "a join step's rows hold %u columns, its row set %u", (unsigned)R.ncols,
                               (unsigned)ct->t.s.ncols);
        }
        x->st = xst0;
        if (x->vid0 && k > 1) { /* f2keys K4: the row set's rows composed back to the target's versions */
            for (uint64_t i = 0; !rc && i < x->vid0->n; i++)
                if (x->vid0->v[i] >= v0n) rc = imdb_fail(e, IMDB_ERR_STATE, "a join step's row set lost the target's versions");
                else x->vid0->v[i] = v0p[x->vid0->v[i]];
            imdb_free(v0p);
            x->vid0->t = v0t;
        }
        if (prs) { /* the row set before: read by this step, done with */
            chain_unvis(x, prs);
            prs = NULL;
        }
        if (rc) {
            imdb_result_free(&R);
            break;
        }
        if (!last) {
            if (x->nvis >= sizeof x->vis / sizeof *x->vis) {
                imdb_result_free(&R);
                rc = imdb_fail(e, IMDB_ERR_LIMIT, "too many row sets in one statement");
                break;
            }
            xrset *rs = xalloc(x, sizeof *rs, e);
            if (!rs) {
                imdb_result_free(&R);
                rc = e->code;
                break;
            }
            snprintf(rs->name, sizeof rs->name, "%s", ct->t.s.name);
            rs->t = &ct->t;
            rs->r = R;
            x->vis[x->nvis++] = rs;
            prs = rs;
            prev = ct;
        }
    }
    if (prs) chain_unvis(x, prs);
    x->presence = pres0;
    x->chain_st = cs0;
    return rc;
}

static int exec_select(xctx *x, const sql_stmt *st, imdb_result *r, xplain *xp, imdb_err *e)
{
    if (x->presence && (xp || !presence_ok(st))) x->presence = false; /* P2 S11: computed as it stands */
    if (x->presence && st->has_limit && !st->limit) { /* LIMIT 0: no row, none read */
        pres_result(r, false);
        return IMDB_OK;
    }
    if (x->presence && st->has_group) { /* no aggregate, no HAVING: its groups are there exactly when its rows are */
        sql_stmt *w = xalloc(x, sizeof *w, e);
        if (!w) return e->code;
        memcpy(w, st, sizeof *w);
        w->has_group = false;
        w->ngroup = 0;
        w->group_qual[0] = w->group_col[0] = 0;
        return exec_select(x, w, r, xp, e);
    }
    if (st->narm) { /* P2 S5: a set operation, its WITH's row sets first */
        if (st->nsub && !x->own) {
            if (rset_prepare(x, st, true, e)) return e->code;
            if (xp) xp_nested(x, st, true, xp); /* EXPLAIN: the WITH ran */
        }
        return exec_setop(x, st, r, xp, e);
    }
    if (st->nwin) return exec_window(x, st, r, xp, e); /* P2 S6 */
    if (st->nsub && !x->own) { /* P2 S4: its nested SELECTs first, each a row set */
        if (rset_prepare(x, st, true, e)) return e->code;
        if (xp) xp_nested(x, st, true, xp); /* EXPLAIN: what ran, and what waits for a row (P2 S11) */
    }
    if (st->no_from && x->presence) { /* P2 S11: one row, its items not computed */
        pres_result(r, true);
        return IMDB_OK;
    }
    if (st->no_from) return exec_select_const(x, st, r, xp, e); /* P2 S1 */
    if (st->has_join) return st->njstep ? exec_chain(x, st, r, xp, e) : exec_join(x, st, r, xp, e); /* N (s91) */
    imdb_table *t;
    if (read_table(x, st, st->table, &t, e)) return e->code;
    if (st->for_update && x->nvis && rset_of(x, t))
        return imdb_fail(e, IMDB_ERR_INVALID, "FOR UPDATE locks a table's rows: a nested SELECT's have none");
    qspec q;
    memset(&q, 0, sizeof q);
    q.t = t;
    q.rset = rset_res(x, t); /* P2 S4 */
    if (resolve_snapshot(x, st, t, &q.snap, &q.pend, e) || bind_preds(x, st, &q, e)) return e->code;
    sink k;
    int rc = plan_select(x, st, t, &k, e);
    if (!rc) q.ord_only = ordered_only(&q, &k);
    int p1 = rc ? IMDB_PATH_SCAN : choose_path(x->ss, &q, &k); /* the sink's kind is part of the cost */
    bool nested = q.rset != NULL; /* P2 S4: a row set's one path; nothing to cross-check it against */
    if (nested) p1 = IMDB_PATH_NESTED;
    if (xp) { /* P1 Q1: the plan, not run */
        if (!rc) xp_single(x, st, &q, &k, p1, xp);
        if (!rc && x->probe_r) probe_types(x, st, &k, &t->s, x->probe_r); /* P2 S4b: the bind-only pass */
        if (!rc && x->probe_r) col_origins(x, st, &k, t, x->probe_r); /* s101: a base table's columns' origins; s106 a row set's */
        sink_free(&k);
        return rc;
    }
    /* P2 S11: EXISTS: whether a row qualifies, no item computed; it stops at its first row where no WHERE tree is left
     * to test on a later one (one that could fail there: which rows come first is the path's) */
    bool pres = !rc && x->presence && k.mode == SINK_VIDS, found = false;
    if (pres) k.first = !k.nresid;
    /* P2 S18: a row statement's keys taken in its walk (walk_keys), under the result's cap; EXISTS needs none */
    k.kwalk = !rc && k.mode == SINK_VIDS && !pres;
    k.kcap = r->byte_cap ? r->byte_cap : IMDB_MAX_RESULT_BYTES;
    bool ran = !rc; /* what fails from here is a plan's run, for cross_check to weigh */
    xc_begin(x);
    /* P2 S15 (the 2026-11-05 review's O3, its first step): an aggregate over one table with nothing nested, grouped or
     * not, lets each image go as its path leaves the segment while the cache is over its budget (imdb_seg_done), so its
     * images follow the budget, not the table's size: nothing it keeps points into an image (its accumulators own their
     * TEXT, acc_own and xacc_own; a group's keys are copied as the group is made, xpin and group_gen, and the hash map
     * owns its own; DISTINCT's sets own their keys; the result is built from these alone). P2 S16: a plain row SELECT
     * too: its walk keeps vids alone, and materialize reads the matching rows again by vid after it (its keys, ORDER BY's
     * and the primary key's, and its rows with today's lifetime: it lets nothing go), so a segment the walk let go and
     * that holds a matching row is read again, only while the cache is over its budget. A nested run, a run of EXISTS
     * and cross_check (two plans, the second would read again what the first let go) keep every image to the operation's
     * end, as before */
    x->release = !rc && !nested && !x->nested && !x->presence && !x->ss->cross_check &&
                 (k.mode == SINK_AGG || k.mode == SINK_GROUP || k.mode == SINK_VIDS) && !st->nsub && !st->for_update;
    if (!rc && (rc = run_path(x, p1, &q, &k, e)) == SINK_FOUND) rc = IMDB_OK;
    x->release = false;
    if (pres) found = k.nvids > 0;
    else {
        if (!rc && st->for_update && x->ss->txn.open && (rc = lock_rows(x, t, &k, e))) ran = false; /* the transaction's */
        if (!rc) rc = sink_pin(&k);
        if (!rc) rc = materialize(x, st, t, &k, r, e);
    }
    sink_free(&k);
    if (!rc) {
        if (pres) pres_result(r, found);
        snprintf(r->path, sizeof r->path, "%s", path_name(p1, &q));
        r->snap = q.snap;
        r->has_snap = true;
        r->snap_own = q.pend != 0;
        ran = !(rc = read_point(x, r, e));
    }
    if (!ran || !x->ss->cross_check || nested || xc_own(x, rc)) return rc;
    /* the same query along a different path must give the identical result; a scan the cost rule
     * chose over an index is checked against that index */
    int p2 = below_floor(x->db, &q)              ? IMDB_PATH_ROWS /* the lake alone answers it (stage 3b) */
             : p1 != IMDB_PATH_SCAN               ? IMDB_PATH_SCAN
             : q.pk_pred >= 0 || q.subj_pred >= 0 ? IMDB_PATH_INDEX
             : q.ord_pred >= 0                    ? IMDB_PATH_ORDERED
                                                  : IMDB_PATH_STORE;
    imdb_result r2;
    imdb_result_init(&r2);
    r2.byte_cap = r->byte_cap; /* P2 S11: the first plan's cap, as a join's second plan has (the same rows: alike) */
    uint64_t first = x->tested; /* the second plan counts from zero (xtested) */
    x->tested = 0;
    xc_begin(x);
    imdb_err e2 = {0}; /* P2 S11: the second plan runs whatever the first did (xc_verdict) */
    int rc2 = plan_select(x, st, t, &k, &e2);
    if (!rc2 && pres) k.first = !k.nresid;
    k.kwalk = !rc2 && k.mode == SINK_VIDS && !pres; /* P2 S18: as the first plan's */
    k.kcap = r2.byte_cap ? r2.byte_cap : IMDB_MAX_RESULT_BYTES;
    if (!rc2 && (rc2 = run_path(x, p2, &q, &k, &e2)) == SINK_FOUND) rc2 = IMDB_OK;
    bool found2 = pres && k.nvids > 0;
    if (!rc2 && !pres) rc2 = sink_pin(&k);
    if (!rc2 && !pres) rc2 = materialize(x, st, t, &k, &r2, &e2);
    sink_free(&k);
    x->tested = first;
    rc = xc_verdict(rc, rc2, xc_own(x, rc2), &e2, path_name(p1, &q), path_name(p2, &q), e);
    if (!rc && (pres ? found != found2 : !results_equal(r, &r2)))
        rc = imdb_fail(e, IMDB_ERR_VERIFY, "cross-check FAILED: %s returned %llu rows, %s returned %llu rows (or values differ)",
                       path_name(p1, &q), (unsigned long long)r->nrows, path_name(p2, &q),
                       (unsigned long long)(pres ? found2 : r2.nrows));
    imdb_result_free(&r2);
    if (rc) return rc;
    x->ss->cross_checks_run++;
    snprintf(r->path, sizeof r->path, "%s = %s (cross-checked)", path_name(p1, &q), path_name(p2, &q));
    return IMDB_OK;
}

/* Matching versions for DML/ERASE, sorted by vid, cross-checked when enabled. */
static int select_vids(xctx *x, const sql_stmt *st, imdb_table *t, bool all_versions, uint64_t **out, uint64_t *n,
                       xplain *xp, imdb_err *e)
{
    qspec q;
    memset(&q, 0, sizeof q);
    q.t = t;
    read_view(x, &q.snap, &q.pend);
    q.all_versions = all_versions;
    /* a transaction's snapshot may be old: below the purge horizon the rows to change are unknown */
    if (!all_versions && check_view(x, t, q.snap, false, e)) return e->code;
    if (bind_preds(x, st, &q, e)) return e->code;
    sink k;
    memset(&k, 0, sizeof k);
    k.mode = SINK_VIDS;
    k.x = x;
    k.st = st;
    k.t = t;
    k.e = e;
    xscope sc = {.st = st, .s = &t->s, .t = t, .cols = true, .group_col = -1};
    if (bind_resid(x, &sc, k.resid, &k.nresid, e)) return e->code;
    int p1 = choose_path(x->ss, &q, &k);
    if (xp) { /* P1 Q1: the plan, not run */
        xp_single(x, st, &q, &k, p1, xp);
        sink_free(&k);
        *out = NULL;
        *n = 0;
        return IMDB_OK;
    }
    xc_begin(x);
    int rc = run_path(x, p1, &q, &k, e);
    if (rc && (!x->ss->cross_check || xc_own(x, rc))) { /* P2 S11: else the second plan runs too (xc_verdict) */
        sink_free(&k);
        return rc;
    }
    xsortc ku = {.site = 12, .c = cmp_u64};
    if (!rc && xsort(x, k.vids, k.nvids, sizeof *k.vids, &ku, e)) {
        sink_free(&k);
        return e->code;
    }
    if (x->ss->cross_check) {
        sink k2;
        memset(&k2, 0, sizeof k2);
        k2.mode = SINK_VIDS;
        k2.x = x;
        k2.st = st;
        k2.t = t;
        k2.e = e;
        memcpy(k2.resid, k.resid, sizeof k.resid);
        k2.nresid = k.nresid;
        int p2 = below_floor(x->db, &q) ? IMDB_PATH_ROWS : p1 == IMDB_PATH_SCAN ? IMDB_PATH_STORE : IMDB_PATH_SCAN;
        uint64_t first = x->tested; /* the second plan counts from zero (xtested) */
        x->tested = 0;
        xc_begin(x);
        imdb_err e2 = {0};
        k2.e = &e2;
        int rc2 = run_path(x, p2, &q, &k2, &e2);
        x->tested = first;
        rc = xc_verdict(rc, rc2, xc_own(x, rc2), &e2, path_name(p1, &q), path_name(p2, &q), e);
        xsortc ku2 = {.site = 13, .c = cmp_u64};
        if (!rc) rc = xsort(x, k2.vids, k2.nvids, sizeof *k2.vids, &ku2, e);
        if (!rc && (k.nvids != k2.nvids || (k.nvids && memcmp(k.vids, k2.vids, k.nvids * sizeof *k.vids) != 0)))
            rc = imdb_fail(e, IMDB_ERR_VERIFY, "cross-check FAILED selecting rows to change: %s and %s disagree",
                           path_name(p1, &q), path_name(p2, &q));
        sink_free(&k2);
        if (rc) {
            sink_free(&k);
            return rc;
        }
        x->ss->cross_checks_run++;
        snprintf(x->vpath, sizeof x->vpath, "%s = %s (cross-checked)", path_name(p1, &q), path_name(p2, &q));
    }
    if (!x->ss->cross_check) snprintf(x->vpath, sizeof x->vpath, "%s", path_name(p1, &q)); /* P1 Q1: the result's */
    *out = k.vids;
    *n = k.nvids;
    return IMDB_OK;
}

/* ---- DML ---------------------------------------------------------------------------- */

/* P2 S8: a write's reading (its nested SELECTs, INSERT's query, the rows UPDATE and DELETE select) is under the
 * statement's memory ceiling, as a read statement is (R2); set here unless one is (an outer one's base never moves),
 * lifted before the first write: what a write writes is its transaction's, bounded by the transaction's limits. The
 * session lifts it too, after the statement, whichever way it left */
static void wceil_set(xctx *x)
{
    if (imdb_heap_ceiling()) return;
    imdb_heap_ceiling_set(imdb_heap_bytes() + workspace_of(x->ss), workspace_of(x->ss));
    x->wceil = true;
}

static void wceil_lift(xctx *x)
{
    if (!x->wceil) return;
    imdb_heap_ceiling_set(0, 0);
    x->wceil = false;
}

/* P2 S8: RETURNING's items over table t's row, bound once (a NULL item a TEXT NULL, as a SELECT's), and the result's
 * columns named and typed */
/* u: UPDATE ... FROM's or DELETE ... USING's other table (else NULL), whose row beside t's the items read too, as
 * PostgreSQL's RETURNING does: a name in both is ambiguous, * is both rows */
static int ret_prepare(xctx *x, const sql_stmt *st, imdb_table *t, imdb_table *u, imdb_result *r, imdb_err *e)
{
    imdb_table *const jt[2] = {t, u ? u : t};
    xscope sc = {.st = st, .s = &t->s, .t = t, .cols = true, .group_col = -1, .no_corr = true};
    if (u) sc.jt = jt, sc.nc0 = t->s.ncols;
    for (uint16_t i = 0; !st->star && i < st->nitems; i++) {
        if (xnodes(x, st, e) || xbind_v(x, &sc, st->items[i].expr, e)) return e->code;
        x_type_default(x, st->items[i].expr, imdb_xty_of(IMDB_T_TEXT, 0, 0));
    }
    uint16_t nt = t->s.ncols, n = st->star ? (uint16_t)(nt + (u ? u->s.ncols : 0)) : st->nitems;
    if (res_cols(r, n)) return imdb_fail(e, IMDB_ERR_NOMEM, "a result's columns");
    for (uint16_t i = 0; i < n; i++) {
        char nm[sizeof r->names[0]];
        if (st->star) /* N (s93): several FROM tables: each column by its origin's name */
            snprintf(nm, sizeof nm, "%s", i < nt ? t->s.cols[i].name : chain_of(u) ? chain_of(u)->col[i - nt] : u->s.cols[i - nt].name);
        else item_name(x, &st->items[i], nm, sizeof nm);
        res_name(r, i, nm);
    }
    if (!st->star) {
        col_types(x, st, NULL, &t->s, r);
        return IMDB_OK;
    }
    for (uint16_t i = 0; i < n; i++) {
        const imdb_column *c = i < nt ? &t->s.cols[i] : &u->s.cols[i - nt];
        r->ctype[i] = c->type;
        r->cscale[i] = c->scale;
        r->ceid[i] = c->eid; /* F3g */
    }
    return IMDB_OK;
}

/* P2 S8: RETURNING's row for the row about to be written (vals, by column: INSERT's and UPDATE's new values, DELETE's
 * old ones), computed before the write: a TEXT of vals may point into an image or the arena, and the result copies
 * its own. What it computes goes from the arena with the row */
static int ret_row(xctx *x, const sql_stmt *st, const imdb_table *t, const imdb_table *u, const imdb_value *vals, imdb_result *r,
                   imdb_err *e)
{
    imdb_cell *row = res_row(r, e);
    if (!row) return e->code;
    imdb_xmark m = imdb_xarena_mark(&x->arena);
    int rc = IMDB_OK;
    uint16_t n = st->star ? (uint16_t)(t->s.ncols + (u ? u->s.ncols : 0)) : st->nitems; /* u: vals holds its row too */
    for (uint16_t i = 0; i < n && !rc; i++) {
        imdb_xval v;
        if (st->star) res_put(r, &row[i], &vals[i]);
        else if (!(rc = imdb_x_eval(st, x->xn, st->items[i].expr, vals, NULL, &x->env, &v, e))) res_put_x(r, &row[i], &v);
    }
    imdb_xarena_reset(&x->arena, m);
    return rc;
}

/* P2 S8: an INSERT's writing: the statement's view (ON CONFLICT reads it), the table's version count when the statement
 * began (a vid at or past it is a version this statement made: vids only grow), DO UPDATE's SET columns and literal
 * values (a tree's computed per row), and the rows inserted or updated */
typedef struct ups {
    uint64_t first, snap, pend, written;
    bool plain; /* format 2: DO NOTHING with no target on a keyless table holding no UNIQUE index: no arbiter, an INSERT (PostgreSQL's) */
    uint8_t narb, arb[IMDB_MAX_INDEXES]; /* f2keys K3: a keyless table's arbiters, unique indexes by position (PostgreSQL's inference) */
    int cols[IMDB_MAX_COLS];
    imdb_value lit[IMDB_MAX_COLS];
} ups;

/* P2 S8: ON CONFLICT's target checked (the primary key; a unique index's columns are a later step) and DO UPDATE's
 * values and condition bound over the existing row (side 0, the table's name) beside the proposal (side 1, EXCLUDED) */
static int ups_prepare(xctx *x, const sql_stmt *st, imdb_table *t, ups *u, imdb_err *e)
{
    memset(u, 0, sizeof *u);
    u->first = t->nver;
    if (!st->upsert) return IMDB_OK;
    if (!t->s.npk) { /* format 2, slice 2: a keyless table (keyless-design 7). f2keys K3: its arbiters PostgreSQL's inference
                      * (KEYSP.md k3): each UNIQUE index whose columns are the target's (any order), or every one with no target
                      * (DO NOTHING alone: DO UPDATE names its target, the parser's); a target none holds: PostgreSQL's 42P10 */
        for (uint32_t k = 0; k < t->nidx; k++) {
            const imdb_index_def *d = &t->idx[k].d;
            bool same = (d->flags & IMDB_INDEX_UNIQUE) && (!st->nconf || d->ncols == st->nconf);
            for (uint8_t i = 0; same && i < st->nconf; i++) {
                bool in = false;
                for (uint8_t j = 0; j < d->ncols; j++) in |= imdb_schema_col(&t->s, st->conf_cols[i]) == (int)d->cols[j];
                same = in;
            }
            for (uint8_t i = 0; same && i < st->nconf; i++) /* each index column named: a column named twice covers fewer */
                for (uint8_t j = 0; same && j < i; j++) same = strcmp(st->conf_cols[i], st->conf_cols[j]) != 0;
            if (same) u->arb[u->narb++] = (uint8_t)k;
        }
        if (st->nconf && !u->narb)
            return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_INVALID_COLUMN_REFERENCE, "there is no unique or exclusion constraint "
                               "matching the ON CONFLICT specification (table %s has no PRIMARY KEY)", t->s.name);
        if (!u->narb) {
            u->plain = true; /* DO NOTHING with no target and nothing to arbitrate by: PostgreSQL inserts every row */
            return IMDB_OK;
        }
    } else if (st->nconf && !names_key(&t->s, st->conf_cols, st->nconf)) {
        for (uint32_t k = 0; k < t->nidx; k++) {
            const imdb_index_def *d = &t->idx[k].d;
            bool same = (d->flags & IMDB_INDEX_UNIQUE) && d->ncols == st->nconf;
            for (uint8_t i = 0; same && i < st->nconf; i++) {
                bool in = false;
                for (uint8_t j = 0; j < d->ncols; j++) in |= imdb_schema_col(&t->s, st->conf_cols[i]) == (int)d->cols[j];
                same = in;
            }
            if (same)
                return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "ON CONFLICT on unique index %s: a later step (the primary key is a "
                                                          "target today)", d->name);
        }
        return imdb_fail(e, IMDB_ERR_INVALID, "ON CONFLICT's columns are no key of table %s: name its primary key",
                         t->s.name);
    }
    read_view(x, &u->snap, &u->pend);
    if (check_view(x, t, u->snap, false, e)) return e->code;
    if (st->upsert != SQL_UPSERT_UPDATE) return IMDB_OK;
    imdb_table *const jt[2] = {t, t};
    xscope sc = {.st = st, .s = &t->s, .jt = jt, .nc0 = t->s.ncols, .cols = true, .group_col = -1, .no_corr = true};
    for (uint16_t k = 0; k < st->nset; k++) {
        int c = u->cols[k] = imdb_schema_col(&t->s, st->set_cols[k]);
        if (c < 0) return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_COLUMN, "no column %s in table %s", st->set_cols[k], t->s.name);
        if (is_key_col(&t->s, c)) return imdb_fail(e, IMDB_ERR_INVALID, "ON CONFLICT DO UPDATE cannot change the primary key");
        if (col_always(t, (uint16_t)c)) /* F2a-2: PostgreSQL's: an ALWAYS identity is not updated */
            return imdb_fail(e, IMDB_ERR_INVALID, "column %s is GENERATED ALWAYS AS IDENTITY: it is not updated", t->s.cols[c].name);
        if (imdb_col_generated(t, (uint16_t)c)) /* F2c: computed, never set */
            return imdb_fail(e, IMDB_ERR_INVALID, "column %s is generated: it is computed, never set", t->s.cols[c].name);
        for (uint16_t j = 0; j < k; j++)
            if (u->cols[j] == c) return imdb_fail(e, IMDB_ERR_INVALID, "column %s is set twice", st->set_cols[k]);
        if (st->set_vals[k].kind == LIT_EXPR) {
            if (xnodes(x, st, e) || xbind(x, &sc, st->set_vals[k].ex, e)) return e->code;
        } else if (bind_row_lit(x, &st->set_vals[k], &t->s.cols[c], &u->lit[k], e)) {
            return e->code;
        }
    }
    if (st->upsert_where) {
        if (xnodes(x, st, e) || xbind(x, &sc, st->upsert_where, e)) return e->code;
        if (x->xn[st->upsert_where].type != IMDB_T_BOOL)
            return imdb_fail(e, IMDB_ERR_INVALID, "ON CONFLICT DO UPDATE ... WHERE takes a condition");
    }
    return IMDB_OK;
}

/* P2 S8: one proposed row (vals, by column) inserted; under ON CONFLICT, a row its key names in the statement's view
 * resolves it: DO NOTHING keeps that row, DO UPDATE writes it with SET's values unless WHERE says no. A row this
 * statement wrote is never written twice: DO NOTHING keeps it, DO UPDATE refuses (PostgreSQL's rule). RETURNING's row
 * is the row written. A key only another session's later commit holds is not in the view: the insert meets it */
static int write_row(xctx *x, const sql_stmt *st, imdb_table *t, imdb_value *vals, ups *u, imdb_result *r, imdb_err *e)
{
    uint64_t vid = IMDB_NONE;
    imdb_value kv[IMDB_MAX_KEY_COLS];
    for (int c = 0; c < t->s.npk; c++) kv[c] = vals[t->s.key[c]];
    /* F2c: the generated columns, the row otherwise whole, before its CHECKs and RETURNING (PostgreSQL's order); a
     * computed TEXT lives in the statement's arena until the row is written */
    imdb_xmark gm = imdb_xarena_mark(&x->arena);
    if (char_pad_row(x, t, vals, e)) return e->code; /* format 2: CHAR values padded first (the CHECKs read them) */
    if (t->hist.ngen && imdb_gen_compute(x->db, t, vals, &x->arena, e)) return e->code;
    /* F2b-1: the proposed row passes the table's CHECKs before its conflict is looked for, whichever way it resolves
     * (PostgreSQL's ExecConstraints before the speculative insertion; SQLite's alike) */
    if (st->upsert && !u->plain && imdb_check_row(x->db, t, vals, e)) return e->code;
    if (st->upsert && !u->plain && t->s.npk && imdb_lookup_pk_at(x->db, t, kv, u->snap, u->pend, &vid, e)) return e->code;
    if (t->s.npk && vid != IMDB_NONE && imdb_pk_freed_check(x->db, t, kv, vid, u->pend, e)) return e->code; /* D42 9b */
    for (uint8_t a = 0; st->upsert && !t->s.npk && vid == IMDB_NONE && a < u->narb; a++) /* f2keys K3: the first arbiter met */
        if (imdb_unique_lookup(x->db, t, u->arb[a], vals, u->snap, u->pend, &vid, e)) return e->code;
    uint8_t salt[16];
    int rc;
    if (vid == IMDB_NONE) {
        if (st->returning && ret_row(x, st, t, NULL, vals, r, e)) return e->code;
        rc = imdb_salt_next(&x->salts, salt, e) || imdb_insert_salt(x->db, t, vals, salt, e) ? e->code : IMDB_OK;
        imdb_wipe(salt, sizeof salt);
        if (rc == IMDB_ERR_CONSTRAINT && e->cond == IMDB_COND_UNIQUE_VIOLATION) /* E3: the key met, a read no op keeps */
            imdb_txn_ser_note(&x->ss->txn, t->s.id);
        u->written += !rc;
        imdb_xarena_reset(&x->arena, gm);
        return rc;
    }
    if (st->upsert == SQL_UPSERT_NOTHING) return IMDB_OK;
    if (vid >= u->first)
        return imdb_fail(e, IMDB_ERR_INVALID, "ON CONFLICT DO UPDATE would change a row twice: two proposed rows share a key");
    uint16_t nc = t->s.ncols;
    imdb_value both[2 * IMDB_MAX_COLS], set[IMDB_MAX_COLS];
    imdb_xmark m = imdb_xarena_mark(&x->arena);
    rc = fetch_row(x, t, vid, both, e);
    if (!rc) rc = xpin_row(x, both, nc, e);
    memcpy(both + nc, vals, nc * sizeof *vals);
    bool go = !rc;
    if (go && st->upsert_where) {
        imdb_xval w;
        if ((rc = imdb_x_eval(st, x->xn, st->upsert_where, both, NULL, &x->env, &w, e))) go = false;
        else go = !w.null && w.i; /* not TRUE: the existing row stays */
    }
    for (uint16_t k = 0; go && k < st->nset; k++) { /* every value before any column changes */
        imdb_xval v;
        if (st->set_vals[k].kind != LIT_EXPR) set[k] = u->lit[k];
        else if ((rc = imdb_x_eval(st, x->xn, st->set_vals[k].ex, both, NULL, &x->env, &v, e)) ||
                 (rc = imdb_x_assign_env(&t->s.cols[u->cols[k]], &v, &x->env, &set[k], e)))
            go = false;
    }
    if (go) {
        for (uint16_t k = 0; k < st->nset; k++) both[u->cols[k]] = set[k];
        rc = char_pad_row(x, t, both, e); /* format 2 */
        if (!rc && t->hist.ngen) rc = imdb_gen_compute(x->db, t, both, &x->arena, e); /* F2c: the row as updated */
        if (!rc && !(st->returning && (rc = ret_row(x, st, t, NULL, both, r, e)))) {
            rc = imdb_salt_next(&x->salts, salt, e) || imdb_update_salt(x->db, t, vid, both, salt, e) ? e->code : IMDB_OK;
            imdb_wipe(salt, sizeof salt);
            u->written += !rc;
        }
    }
    imdb_xarena_reset(&x->arena, m);
    imdb_xarena_reset(&x->arena, gm);
    return rc;
}

/* F2a-2: the columns of a write left to a sequence (IDENTITY, SERIAL, nextval), each given its next value a row
 * (seq_fill, right before the row's write) */
typedef struct seqfill {
    uint16_t n;
    uint16_t col[IMDB_MAX_COLS];
    uint32_t seq[IMDB_MAX_COLS];                /* a sequence's id, or SEQFILL_UUID (F3d: a UUID drawn) */
    uint8_t uuid[IMDB_MAX_COLS][IMDB_UUID_LEN]; /* F3d: by column, a drawn UUID's bytes, alive until its row is written */
} seqfill;
#define SEQFILL_UUID UINT32_MAX

/* column c's write default a sequence's (its id in *seq); *always: a GENERATED ALWAYS identity */
static bool col_seq(const imdb_table *t, uint16_t c, uint32_t *seq, bool *always)
{
    *always = false;
    if (!t->hist.nvers) return false;
    const imdb_tcol *tc = &t->hist.tcol[t->hist.vers[t->hist.nvers - 1].pos[c]];
    *always = tc->cclock == IMDB_DEFK_IDENTITY_ALWAYS;
    if (tc->wclock < IMDB_DEFK_IDENTITY_ALWAYS || tc->wclock > IMDB_DEFK_NEXTVAL) return false; /* F3d: kind 10 is no sequence */
    *seq = tc->wseq;
    return true;
}

/* F3d: column c's write default gen_random_uuid() */
static bool col_uuid(const imdb_table *t, uint16_t c)
{
    return t->hist.nvers && t->hist.tcol[t->hist.vers[t->hist.nvers - 1].pos[c]].wclock == IMDB_DEFK_RANDOM_UUID;
}

static void seqfill_add(seqfill *f, const imdb_table *t, uint16_t c)
{
    uint32_t s;
    bool al;
    if (col_seq(t, c, &s, &al)) {
        f->col[f->n] = c;
        f->seq[f->n++] = s;
    } else if (col_uuid(t, c)) {
        f->col[f->n] = c;
        f->seq[f->n++] = SEQFILL_UUID;
    }
}

static int x_nextval(xctx *x, imdb_sequence *s, int64_t *v, imdb_err *e);

static int seq_fill(xctx *x, seqfill *f, imdb_value *vals, imdb_err *e)
{
    for (uint16_t k = 0; f && k < f->n; k++) {
        if (f->seq[k] == SEQFILL_UUID) { /* F3d: a UUID drawn for this row, in the filler's own bytes */
            uint8_t *u = f->uuid[f->col[k]];
            if (imdb_uuid_v4(u, e)) return e->code;
            vals[f->col[k]] = (imdb_value){.type = IMDB_T_UUID, .s = u, .len = IMDB_UUID_LEN};
            continue;
        }
        int64_t v;
        if (f->seq[k] >= x->db->nseqs) return imdb_fail(e, IMDB_ERR_STATE, "a column's sequence is gone");
        if (x_nextval(x, &x->db->seqs[f->seq[k]], &v, e)) return e->code;
        vals[f->col[k]] = (imdb_value){.type = IMDB_T_INT64, .i = v};
    }
    return IMDB_OK;
}

/* P2 S8: INSERT ... query: the query's rows, made whole at the statement's snapshot before the first is written (an
 * INSERT reading its own table never reads its own rows), each assigned to its column by position as UPDATE's SET
 * assigns (exact, or refused) */
static int insert_query(xctx *x, const sql_stmt *st, imdb_table *t, const int *map, uint16_t width, imdb_value *vals,
                        seqfill *f, ups *u, imdb_result *r, imdb_err *e)
{
    imdb_result q;
    imdb_result_init(&q);
    int rc = run_nested(x, st->src, &q, NEST_SOURCE, NULL, NULL, NULL, NULL, e);
    wceil_lift(x); /* the rows are made: what follows writes */
    if (!rc && q.ncols != width)
        rc = imdb_fail(e, IMDB_ERR_INVALID, "INSERT's query returns %u column%s, table %s needs %u", q.ncols, q.ncols == 1 ? "" : "s",
                       t->s.name, width);
    for (uint16_t i = 0; !rc && i < width; i++)
        if (!q.ctype[i]) rc = imdb_fail(e, IMDB_ERR_STATE, "INSERT's query's column %u has no type", i + 1);
    uint64_t room = x->db->ntx < x->db->lim_txn_ops ? x->db->lim_txn_ops - x->db->ntx : 0; /* refused before any write,
                                                                                             * not undone at the limit */
    if (!rc && q.nrows > room)
        rc = imdb_fail(e, IMDB_ERR_LIMIT, "transaction exceeds %u operations: INSERT's query returns %llu rows",
                       x->db->lim_txn_ops, (unsigned long long)q.nrows);
    for (uint64_t row = 0; !rc && row < q.nrows; row++) {
        if ((rc = xtick(x, 64, e))) break; /* a write weighs more than a read */
        for (uint16_t i = 0; i < width && !rc; i++) {
            imdb_xval v;
            cell_xval(&q.cells[row * q.ncols + i], q.ctype[i], q.cscale[i], q.ceid[i], &v);
            imdb_err e2 = {0};
            if (imdb_x_assign_env(&t->s.cols[map[i]], &v, &x->env, &vals[map[i]], &e2))
                rc = imdb_fail_from(e, &e2, "row %llu: %s", (unsigned long long)(row + 1), e2.msg);
        }
        if (rc) break;
        imdb_err e2 = {0};
        if (seq_fill(x, f, vals, e)) { /* F2a-2: a sequence's value a row */
            rc = e->code;
            break;
        }
        if (write_row(x, st, t, vals, u, r, &e2)) rc = imdb_fail_from(e, &e2, "row %llu: %s", (unsigned long long)(row + 1), e2.msg);
    }
    if (!rc) {
        snprintf(r->status, sizeof r->status, "INSERT %llu", (unsigned long long)u->written);
        r->count = u->written, r->has_count = true; /* N1b: DONE's count */
    }
    if (!rc && st->returning) rc = res_finish(r, e);
    imdb_result_free(&q);
    return rc;
}

/* F1: what an INSERT (or a COPY) gives a column it leaves out: its write default (F1 stage 4: an ADD COLUMN's DEFAULT
 * until a SET or DROP DEFAULT parts it from the value the rows before the ADD read; F2a: a CREATE TABLE's, or a clock
 * read at the write: the statement's clock, the transaction's start, so one value for every row of the statement),
 * else NULL */
static int col_default(imdb_xenv *env, const imdb_table *t, uint16_t c, imdb_value *v, imdb_err *e)
{
    const imdb_column *col = &t->s.cols[c];
    *v = (imdb_value){.type = col->type, .scale = col->scale, .null = true};
    if (!t->hist.nvers) return IMDB_OK;
    const imdb_tcol *tc = &t->hist.tcol[t->hist.vers[t->hist.nvers - 1].pos[c]];
    if (tc->wclock >= IMDB_DEFK_IDENTITY_ALWAYS) { /* F2a-2: the row's sequence value, given by seq_fill (F3d: or a drawn UUID) */
        v->null = false;
        v->i = 0;
        return IMDB_OK;
    }
    if (!tc->wclock) {
        *v = tc->wdef;
        return IMDB_OK;
    }
    v->null = false;
    return imdb_x_clock(env, tc->wclock, col->type, &v->i, e);
}

/* F2c: every row of an INSERT ... VALUES gives column i DEFAULT */
static bool gen_defaults(const sql_stmt *st, uint16_t width, uint16_t i)
{
    for (uint32_t row = 0; row < st->nrows; row++)
        if (st->vals[(size_t)row * width + i].kind != LIT_DEFAULT) return false;
    return true;
}

static int exec_insert(xctx *x, const sql_stmt *st, imdb_result *r, imdb_err *e)
{
    if (gate_write(x, st, e)) return e->code; /* N1e: Gate C, before anything the statement runs */
    if ((st->nsub || st->src) && !x->own) wceil_set(x); /* P2 S8: what it reads */
    if (st->nsub && !x->own && rset_prepare(x, st, false, e)) return e->code; /* P2 S4: its subqueries, before any write */
    imdb_table *t = imdb_table_by_name(x->db, st->table);
    if (!t) return no_table(x, st->table, e); /* P2 S7: a view says so */
    int map[IMDB_MAX_COLS];
    uint16_t width = st->default_values ? 0 : st->ncols ? st->ncols : t->s.ncols; /* F2a-2: DEFAULT VALUES, none given */
    if (!st->src && st->rowlen != width)
        return imdb_fail(e, IMDB_ERR_INVALID, "INSERT supplies %u values per row, table %s needs %u", st->rowlen,
                         t->s.name, width);
    imdb_value vals[IMDB_MAX_COLS];
    seqfill f = {0}; /* F2a-2 */
    if (st->ncols || st->default_values) {
        bool seen[IMDB_MAX_COLS] = {false};
        for (uint16_t i = 0; i < st->ncols; i++) {
            int c = imdb_schema_col(&t->s, st->cols[i]);
            if (c < 0) return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_COLUMN, "no column %s in table %s", st->cols[i], t->s.name);
            if (seen[c]) return imdb_fail(e, IMDB_ERR_INVALID, "column %s listed twice", st->cols[i]);
            seen[c] = true;
            map[i] = c;
        }
        for (uint16_t c = 0; c < t->s.ncols; c++) { /* a column left out is its DEFAULT (F1: an ADD's), else NULL */
            if (seen[c]) continue;
            if (col_default(&x->env, t, c, &vals[c], e)) return e->code;
            seqfill_add(&f, t, c); /* F2a-2: an IDENTITY's or a nextval's, a value each row */
            if (vals[c].null && !(t->s.cols[c].flags & IMDB_COL_NULLABLE) && !imdb_col_generated(t, c)) /* F2c: computed at the write */
                return imdb_fail_c(e, IMDB_ERR_CONSTRAINT, IMDB_COND_NOT_NULL_VIOLATION, "column %s needs a value: it is NOT NULL", t->s.cols[c].name);
        }
    } else {
        for (uint16_t i = 0; i < width; i++) map[i] = i;
    }
    for (uint16_t i = 0; i < width; i++) /* F2c: a generated column given a value: refused (VALUES' DEFAULT alone is taken) */
        if (imdb_col_generated(t, (uint16_t)map[i]) && (st->src || !gen_defaults(st, width, i)))
            return imdb_fail(e, IMDB_ERR_INVALID, "column %s is generated: it takes no value (leave it out, or write DEFAULT)",
                             t->s.cols[map[i]].name);
    for (uint16_t i = 0; i < width; i++) { /* F2a-2: a value given an IDENTITY */
        uint32_t sq;
        bool always;
        if (!col_seq(t, (uint16_t)map[i], &sq, &always) || !(always || st->overriding == 2) || st->overriding == 1) continue;
        if (st->overriding == 2) { /* OVERRIDING USER VALUE: the value given goes, the sequence's comes */
            const imdb_tcol *tc = &t->hist.tcol[t->hist.vers[t->hist.nvers - 1].pos[map[i]]];
            if (tc->cclock == IMDB_DEFK_IDENTITY_ALWAYS || tc->cclock == IMDB_DEFK_IDENTITY) seqfill_add(&f, t, (uint16_t)map[i]);
            continue;
        }
        return imdb_fail(e, IMDB_ERR_INVALID, "column %s is GENERATED ALWAYS AS IDENTITY: leave it out, or write "
                         "OVERRIDING SYSTEM VALUE", t->s.cols[map[i]].name);
    }
    if (st->returning && ret_prepare(x, st, t, NULL, r, e)) return e->code; /* P2 S8 */
    ups u; /* P2 S8 */
    if (ups_prepare(x, st, t, &u, e)) return e->code;
    if (st->src && x->dpar) { /* N2a: a describe types the source by the probe, never runs it (its $n by their uses there) */
        imdb_result pr;
        imdb_result_init(&pr);
        int rc = run_nested(x, st->src, &pr, NEST_TPROBE, NULL, NULL, NULL, NULL, e);
        imdb_result_free(&pr);
        return rc;
    }
    if (st->src) return insert_query(x, st, t, map, width, vals, &f, &u, r, e); /* P2 S8 */
    wceil_lift(x); /* P2 S8: its subqueries ran; what follows writes */
    for (uint32_t row = 0; row < st->nrows; row++) {
        if (st->upsert && xtick(x, 64, e)) return e->code; /* P2 S8: a lookup, a read and a write a row: cancellable */
        for (uint16_t i = 0; i < width; i++) {
            const imdb_column *c = &t->s.cols[map[i]];
            imdb_err e2 = {0};
            const sql_lit *lv = &st->vals[(size_t)row * width + i];
            if (lv->kind == LIT_DEFAULT && x->dpar) continue; /* N2a: a describe computes no DEFAULT (nextval writes) */
            if (lv->kind == LIT_DEFAULT) { /* F2a-2: VALUES (DEFAULT): the column's, a sequence's next value too */
                uint32_t sq;
                bool always;
                if (col_default(&x->env, t, (uint16_t)map[i], &vals[map[i]], &e2)) return imdb_fail_from(e, &e2, "row %u: %s", row + 1, e2.msg);
                if (col_seq(t, (uint16_t)map[i], &sq, &always)) {
                    int64_t sv;
                    if (x_nextval(x, &x->db->seqs[sq], &sv, e)) return e->code;
                    vals[map[i]] = (imdb_value){.type = IMDB_T_INT64, .i = sv};
                } else if (col_uuid(t, (uint16_t)map[i])) { /* F3d: drawn for this row */
                    if (imdb_uuid_v4(f.uuid[map[i]], e)) return e->code;
                    vals[map[i]] = (imdb_value){.type = IMDB_T_UUID, .s = f.uuid[map[i]], .len = IMDB_UUID_LEN};
                }
                if (vals[map[i]].null && !(c->flags & IMDB_COL_NULLABLE) && !imdb_col_generated(t, (uint16_t)map[i]))
                    return imdb_fail_c(e, IMDB_ERR_CONSTRAINT, IMDB_COND_NOT_NULL_VIOLATION, "row %u: column %s needs a value: it is NOT NULL", row + 1, c->name);
                continue;
            }
            if (bind_row_lit(x, lv, c, &vals[map[i]], &e2))
                return imdb_fail_from(e, &e2, "row %u: %s", row + 1, e2.msg);
        }
        if (x->dpar) continue; /* N2a: a describe binds every row's values (their $n typed) and writes none */
        imdb_err e2 = {0};
        if (seq_fill(x, &f, vals, e)) return e->code; /* F2a-2 */
        if (write_row(x, st, t, vals, &u, r, &e2)) return imdb_fail_from(e, &e2, "row %u: %s", row + 1, e2.msg); /* P2 S8 */
    }
    snprintf(r->status, sizeof r->status, "INSERT %llu", (unsigned long long)u.written);
    r->count = u.written, r->has_count = true; /* N1b: DONE's count */
    return st->returning ? res_finish(r, e) : IMDB_OK;
}


/* ---- P2 S10: COPY (design.md §5, Import and export) -------------------------------------------------------------- */
static void cell_text(const imdb_cell *c, const imdb_enumdef *lab, imdb_buf *out, bool safe);

/* COPY's columns: a list as INSERT's (FROM: a column left out is its DEFAULT, F1: an ADD's, else NULL, refused when NOT
 * NULL; TO, vals NULL: any of them, P2 S17: S10 refused a TO that left out a NOT NULL column), else every column in
 * order; F2c: but the generated ones, both ways (PostgreSQL's: the dump's COPY TO and its restore's COPY FROM agree, the
 * restore computing them), and a FROM's list naming one refused */
static int copy_columns(imdb_table *t, const sql_stmt *st, int *map, uint16_t *width, imdb_value *vals, imdb_xenv *env,
                        seqfill *f, imdb_err *e)
{
    bool seen[IMDB_MAX_COLS] = {false};
    if (!st->ncols) {
        uint16_t w = 0;
        for (uint16_t c = 0; c < t->s.ncols; c++)
            if (!imdb_col_generated(t, c)) {
                map[w++] = c;
                seen[c] = true;
            }
        *width = w;
    } else {
        *width = st->ncols;
        for (uint16_t i = 0; i < st->ncols; i++) {
            int c = imdb_schema_col(&t->s, st->cols[i]);
            if (c < 0) return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_COLUMN, "no column %s in table %s", st->cols[i], t->s.name);
            if (seen[c]) return imdb_fail(e, IMDB_ERR_INVALID, "column %s listed twice", st->cols[i]);
            if (vals && imdb_col_generated(t, (uint16_t)c))
                return imdb_fail(e, IMDB_ERR_INVALID, "column %s is generated: COPY FROM takes no value for it", st->cols[i]);
            seen[c] = true;
            map[i] = c;
        }
    }
    for (uint16_t c = 0; c < t->s.ncols; c++) {
        if (seen[c]) continue;
        if (!vals) continue;
        if (col_default(env, t, c, &vals[c], e)) return e->code; /* F1: its DEFAULT, as INSERT's */
        if (f) seqfill_add(f, t, c); /* F2a-2: a sequence's value a record */
        if (vals[c].null && !(t->s.cols[c].flags & IMDB_COL_NULLABLE) && !imdb_col_generated(t, c)) /* F2c: computed */
            return imdb_fail_c(e, IMDB_ERR_CONSTRAINT, IMDB_COND_NOT_NULL_VIOLATION, "column %s needs a value: it is NOT NULL", t->s.cols[c].name);
    }
    return IMDB_OK;
}

/* a CSV field as a column's value: an unquoted empty field is NULL, every other one read by the column's literal rules
 * (exact or refused, never rounded); TEXT points into the reader's record. The messages name no value */
/* L1: a field's or a parameter's text that is no value of its column's type, PostgreSQL's class where the parser gave
 * none: a date's or time's text 22007, any other 22P02 (COPY's rows and a Bind's values, s90/errors3-pg.out) */
static int copy_value_body(const imdb_column *col, const char *s, uint32_t n, bool quoted, imdb_xenv *env, imdb_value *v,
                           imdb_err *e);
static int copy_value(const imdb_column *col, const char *s, uint32_t n, bool quoted, imdb_xenv *env, imdb_value *v,
                      imdb_err *e)
{
    int rc = copy_value_body(col, s, n, quoted, env, v, e);
    if (rc == IMDB_ERR_INVALID && !e->cond) {
        bool dt = col->type == IMDB_T_DATE || col->type == IMDB_T_TIME || col->type == IMDB_T_TIMESTAMP ||
                  col->type == IMDB_T_TIMESTAMPTZ || col->type == IMDB_T_INTERVAL;
        e->cond = dt ? IMDB_COND_DATETIME_FORMAT : IMDB_COND_INVALID_TEXT;
    }
    return rc;
}

static int copy_value_body(const imdb_column *col, const char *s, uint32_t n, bool quoted, imdb_xenv *env, imdb_value *v,
                      imdb_err *e)
{
    memset(v, 0, sizeof *v);
    v->type = col->type;
    v->scale = col->scale;
    if (!n && !quoted) {
        if (!(col->flags & IMDB_COL_NULLABLE)) return imdb_fail_c(e, IMDB_ERR_CONSTRAINT, IMDB_COND_NOT_NULL_VIOLATION, "NULL (an empty field) in a NOT NULL column");
        v->null = true;
        return IMDB_OK;
    }
    int64_t x = 0;
    switch (col->type) {
    case IMDB_T_INT64:
        if (imdb_parse_int64(s, n, &x, e)) return e->code;
        break;
    case IMDB_T_DECIMAL: /* F3e: to the column's precision, in its form (a wide one's 128 bits) */
        return imdb_parse_decimal_col(s, n, col, v, e);
    case IMDB_T_FLOAT64:
        if (imdb_parse_float64(s, n, &x, e)) return e->code;
        break;
    case IMDB_T_TIMESTAMP:
        if (imdb_parse_timestamp(s, n, &x, e)) return e->code;
        break;
    case IMDB_T_TIMESTAMPTZ: /* P2: an offset, a zone, or the session's zone, as a literal's */
        if (imdb_x_tstz_text(s, n, env, &x, e)) return e->code;
        break;
    case IMDB_T_DATE: /* F3b */
        if (imdb_parse_date(s, n, &x, e)) return e->code;
        break;
    case IMDB_T_TIME:
        if (imdb_parse_time(s, n, &x, e)) return e->code;
        break;
    case IMDB_T_BOOL: /* what COPY TO writes, and nothing else */
        if (n == 4 && memcmp(s, "true", 4) == 0) x = 1;
        else if (!(n == 5 && memcmp(s, "false", 5) == 0)) return imdb_fail(e, IMDB_ERR_INVALID, "a BOOL is true or false");
        break;
    case IMDB_T_TEXT:
    case IMDB_T_CHAR: { /* format 2: its bytes; the row's pad step fits them to n (char_pad_row) */
        size_t at = 0;
        if (!imdb_utf8_valid((const uint8_t *)s, n, &at))
            return imdb_fail(e, IMDB_ERR_INVALID, "TEXT that is not UTF-8, or holds a NUL, at byte %zu", at + 1);
        v->s = (const uint8_t *)s;
        v->len = n;
        return IMDB_OK;
    }
    case IMDB_T_UUID: /* F3d: the text forms; the bytes in the statement's arena until the record is written */
    case IMDB_T_BYTEA: {
        size_t m = col->type == IMDB_T_UUID ? IMDB_UUID_LEN : n >= 2 ? (n - 2) / 2 : 0, got = IMDB_UUID_LEN;
        uint8_t *p = env && env->arena ? imdb_xarena_alloc(env->arena, m ? m : 1, e) : NULL;
        if (!p) return env && env->arena ? e->code : imdb_fail(e, IMDB_ERR_STATE, "COPY: no statement memory");
        if (col->type == IMDB_T_UUID ? imdb_parse_uuid(s, n, p, e) : imdb_parse_bytea(s, n, p, m, &got, e)) return e->code;
        v->s = p;
        v->len = (uint32_t)got;
        return IMDB_OK;
    }
    case IMDB_T_ENUM: { /* F3g: a label of its type at the statement's read point (a quoted empty field the empty label) */
        const imdb_enumdef *d = env && env->edb ? imdb_enum_def(env->edb, col->eid) : NULL;
        if (!d) return imdb_fail(e, IMDB_ERR_STATE, "COPY: an ENUM column of no type");
        int k = imdb_enumdef_find(d, s, n);
        if (k < 0 || k >= imdb_enumdef_count_at(d, env->enum_snap)) return imdb_fail(e, IMDB_ERR_INVALID, "not a label of type %s", d->name);
        v->i = k;
        v->eid = col->eid;
        return IMDB_OK;
    }
    case IMDB_T_INTERVAL: { /* F3f: PostgreSQL's verbose form, which COPY TO writes */
        int32_t mon, day;
        if (imdb_parse_interval(s, n, &mon, &day, &x, e)) return e->code;
        imdb_iv_set(v, mon, day, x);
        return IMDB_OK;
    }
    default:
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "COPY of a column of this type");
    }
    v->i = x;
    return IMDB_OK;
}

/* N2a slice 2: PostgreSQL's boolin forms (t, true, y, yes, on, 1 and their opposites, any case, a prefix of true, false,
 * yes, no, at least two letters of on and off; surrounding blanks taken off) */
static int pg_bool(const char *s, uint32_t n, int64_t *x)
{
    while (n && (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r')) s++, n--;
    while (n && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\n' || s[n - 1] == '\r')) n--;
    if (!n || n > 5) return -1;
    char l[6];
    for (uint32_t i = 0; i < n; i++) l[i] = (char)(s[i] >= 'A' && s[i] <= 'Z' ? s[i] + 32 : s[i]);
    if (!strncmp(l, "true", n) || !strncmp(l, "yes", n) || (n >= 2 && !strncmp(l, "on", n)) || (n == 1 && l[0] == '1')) *x = 1;
    else if (!strncmp(l, "false", n) || !strncmp(l, "no", n) || (n >= 2 && !strncmp(l, "off", n)) || (n == 1 && l[0] == '0')) *x = 0;
    else return -1;
    return 0;
}

int imdb_param_from_text(imdb_session *s, const imdb_param_desc *d, const char *txt, uint32_t n, uint8_t *buf, imdb_value *v,
                         imdb_err *e)
{
    imdb_column c;
    memset(&c, 0, sizeof c);
    c.type = d->type && d->type != IMDB_T_CHAR ? d->type : IMDB_T_TEXT; /* an undecided $n: TEXT (the describe answered for it so;
                                                                         * format 2: a CHAR one's text a TEXT, as the wire's) */
    c.scale = c.type == IMDB_T_DECIMAL ? d->scale : 0;
    c.precision = c.type == IMDB_T_DECIMAL ? IMDB_DEC_MAX_DIGITS : c.type == IMDB_T_INT64 ? d->width : 0;
    c.eid = c.type == IMDB_T_ENUM ? d->eid : 0;
    c.flags = IMDB_COL_NULLABLE;
    memset(v, 0, sizeof *v);
    v->type = c.type;
    v->scale = c.scale;
    if (c.type == IMDB_T_BOOL) {
        int64_t x;
        if (pg_bool(txt, n, &x)) return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_INVALID_TEXT, "a BOOL parameter's text is not one of PostgreSQL's forms");
        v->i = x;
        return IMDB_OK;
    }
    if (c.type == IMDB_T_UUID || c.type == IMDB_T_BYTEA) { /* into the caller's buf (n bytes at least) */
        size_t got = IMDB_UUID_LEN;
        if (c.type == IMDB_T_UUID ? imdb_parse_uuid(txt, n, buf, e) : imdb_parse_bytea(txt, n, buf, n, &got, e)) return e->code;
        v->s = buf;
        v->len = (uint32_t)got;
        return IMDB_OK;
    }
    /* N2a slice 3b: PostgreSQL's input for a TIMESTAMP, a TIME and a DATE (each without time zone) ignores a zone written after
     * the value; pgjdbc's setTimestamp, setTime and setDate send the JVM's offset as text (TimestampUtils.toString:
     * "2026-11-11 12:34:56.789+05", "12:34:56+05:30", "2026-11-11 -03:30:15"): a numeric offset taken off (a space before a
     * DATE's too; a zone's name refused); a TIMESTAMPTZ applies its own */
    size_t vmin = c.type == IMDB_T_TIMESTAMP ? 19 : c.type == IMDB_T_TIME ? 8 : c.type == IMDB_T_DATE ? 10 : 0;
    if (vmin && n > vmin) {
        size_t p = n;
        while (p > vmin && txt[p - 1] != '+' && txt[p - 1] != '-') p--;
        if (p > vmin) {
            size_t k = p, groups = 0; /* +HH, +HH:MM, +HH:MM:SS: two digits a group, a colon between */
            bool shape = true;
            while (shape && k < n && groups < 3) {
                shape = k + 2 <= n && txt[k] >= '0' && txt[k] <= '9' && txt[k + 1] >= '0' && txt[k + 1] <= '9';
                k += 2, groups++;
                if (shape && k < n) shape = txt[k] == ':', k++;
            }
            if (shape && k == n && groups >= 1 && txt[n - 1] != ':') {
                n = (uint32_t)(p - 1);
                if (c.type == IMDB_T_DATE && n > vmin && txt[n - 1] == ' ') n--;
            }
        }
    }
    if (!n && c.type != IMDB_T_TEXT && c.type != IMDB_T_CHAR && c.type != IMDB_T_ENUM) /* format 2: a CHAR too; copy_value's empty field is NULL: a text "" is no number */
        return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_INVALID_TEXT, "an empty text for a %s parameter", imdb_type_name(c.type));
    imdb_xenv env;
    memset(&env, 0, sizeof env);
    env.zone = s->zone;
    env.edb = s->db;
    env.enum_snap = s->txn.open && s->txn.started ? s->txn.stmt_snap : s->db->seq; /* the read point its run binds at */
    return copy_value(&c, txt, n, true, &env, v, e);
}

/* HEADER: the first record names the columns, in order (never used to reorder them) */
static int copy_header(imdb_table *t, const imdb_csv *c, const int *map, uint16_t width, imdb_err *e)
{
    if (c->nf != width)
        return imdb_fail(e, IMDB_ERR_INVALID, "COPY line %llu: the header has %u fields, the columns are %u",
                         (unsigned long long)c->rec_line, c->nf, width);
    for (uint16_t i = 0; i < width; i++) {
        const char *name = t->s.cols[map[i]].name;
        if (c->flen[i] != strlen(name) || strncasecmp(imdb_csv_field(c, i), name, c->flen[i]) != 0)
            return imdb_fail(e, IMDB_ERR_INVALID, "COPY line %llu: the header's field %u is not column %s",
                             (unsigned long long)c->rec_line, i + 1, name);
    }
    return IMDB_OK;
}

/* COPY t [(cols)] FROM STDIN: each record a row, inserted as INSERT inserts one (the statement's salts, the table's
 * keys); BATCH n commits every n rows (autocommit only), and a failure then says what earlier batches committed and
 * the SKIP that resumes after them */
/* integ I2 (the coordinator's 16:5x decision): a COPY's format as it runs. Its own options, or, for a bare COPY (no FORMAT
 * written) in a session whose default is text (the PostgreSQL front end's: copy_text_default), FORMAT text's defaults over
 * what it wrote, held to text's rules. The parser has already held a bare COPY to CSV's rules, so such a session's bare COPY
 * names a NULL string or a quote delimiter only with FORMAT text written (a difference from PostgreSQL, narrow) */
typedef struct copyfmt {
    bool text, header;
    char delim;
    uint8_t nlen;
    char null[IMDB_COPY_NULL_MAX];
} copyfmt;

static int copy_fmt(const imdb_session *ss, const sql_stmt *st, copyfmt *f, imdb_err *e)
{
    memset(f, 0, sizeof *f);
    f->text = st->copy_text, f->header = st->copy_header, f->delim = st->copy_delim, f->nlen = st->copy_null_len;
    memcpy(f->null, st->copy_null, sizeof f->null);
    if (st->copy_text || st->copy_fmt_given || !ss->copy_text_default) return IMDB_OK;
    f->text = true;
    return imdb_copy_text_opts(f->header, &f->delim, st->copy_delim_given, f->null, &f->nlen, st->copy_null_given, e);
}

static int exec_copy_from(xctx *x, const sql_stmt *st, imdb_result *r, imdb_err *e)
{
    if (gate_write(x, st, e)) return e->code; /* N1e: Gate C, before anything the statement runs */
    copyfmt cf; /* integ I2 */
    if (copy_fmt(x->ss, st, &cf, e)) return e->code;
    imdb_session *ss = x->ss;
    if (!ss->copy_rd)
        return imdb_fail(e, IMDB_ERR_STATE, "COPY ... FROM STDIN reads the client's stream, and this session has none "
                                            "(the CLI's -c or a script, imdb_session_copy_io)");
    imdb_table *t = imdb_table_by_name(x->db, st->table);
    if (!t) return no_table(x, st->table, e); /* P2 S7: a view says so */
    if (st->copy_batch && !x->autocommit)
        return imdb_fail(e, IMDB_ERR_STATE, "COPY ... BATCH commits as it goes: run it outside an explicit transaction");
    int map[IMDB_MAX_COLS];
    uint16_t width;
    imdb_value vals[IMDB_MAX_COLS];
    seqfill f = {0}; /* F2a-2 */
    uint64_t rsnap, rpend; /* F3g: the read point whose labels an ENUM field takes */
    if (snapshot_of(x, st, &rsnap, &rpend, e)) return e->code;
    if (copy_columns(t, st, map, &width, vals, &x->env, &f, e)) return e->code;
    imdb_csv c; /* f2next task 6: PostgreSQL's text format, or CSV */
    if (cf.text ? imdb_csv_init_text(&c, ss->copy_rd, ss->copy_arg, cf.delim, cf.null, cf.nlen, e)
                : imdb_csv_init(&c, ss->copy_rd, ss->copy_arg, cf.delim, e))
        return e->code;
    uint64_t done = 0, committed = 0, skipped = 0;
    uint32_t inbatch = 0;
    int rc = IMDB_OK;
    if (cf.header) {
        rc = imdb_csv_next(&c, e);
        if (rc == 0) rc = imdb_fail(e, IMDB_ERR_INVALID, "COPY ... HEADER: the data is empty, with no header line");
        else if (rc > 0) rc = copy_header(t, &c, map, width, e);
    }
    while (!rc && (rc = imdb_csv_next(&c, e)) == 1) {
        rc = IMDB_OK;
        unsigned long long line = (unsigned long long)c.rec_line;
        if ((rc = xtick(x, 64, e))) break; /* a write weighs more than a read */
        if (c.nf != width) {
            rc = imdb_fail(e, IMDB_ERR_INVALID, "COPY line %llu: %u fields, the columns are %u", line, c.nf, width);
            break;
        }
        if (skipped < st->copy_skip) {
            skipped++;
            continue;
        }
        imdb_xmark fm = imdb_xarena_mark(&x->arena); /* F3d: a UUID's or BYTEA's bytes live until the record is written */
        for (uint16_t i = 0; i < width && !rc; i++) {
            const imdb_column *col = &t->s.cols[map[i]];
            imdb_err e2 = {0};
            if (c.text && !c.fquoted[i] && !(col->flags & IMDB_COL_NULLABLE)) /* f2next task 6: the NULL string's words */
                rc = imdb_fail_c(e, IMDB_ERR_CONSTRAINT, IMDB_COND_NOT_NULL_VIOLATION, "COPY line %llu, column %s: NULL (the NULL "
                                 "string) in a NOT NULL column", line, col->name);
            else if (copy_value(col, imdb_csv_field(&c, i), c.flen[i], c.fquoted[i], &x->env, &vals[map[i]], &e2))
                rc = imdb_fail_from(e, &e2, "COPY line %llu, column %s: %s", line, col->name, e2.msg);
        }
        if (rc) break;
        uint8_t salt[16];
        imdb_err e2 = {0};
        imdb_xmark gm = fm; /* F2c: a computed TEXT lives until the record is written (F3d: the fields' bytes too) */
        rc = seq_fill(x, &f, vals, &e2) || char_pad_row(x, t, vals, &e2) || /* format 2: CHAR values padded */
             (t->hist.ngen && imdb_gen_compute(x->db, t, vals, &x->arena, &e2)) ||
                     imdb_salt_next(&x->salts, salt, &e2) || imdb_insert_salt(x->db, t, vals, salt, &e2)
                 ? e2.code
                 : IMDB_OK; /* F2a-2: a sequence's value a record (COPY writes an ALWAYS identity's given value, PostgreSQL's);
                             * F2c: then the generated columns */
        imdb_xarena_reset(&x->arena, gm);
        imdb_wipe(salt, sizeof salt);
        if (rc == IMDB_ERR_CONSTRAINT && e2.cond == IMDB_COND_UNIQUE_VIOLATION) /* E3: as write_row's */
            imdb_txn_ser_note(&x->ss->txn, t->s.id);
        if (rc) {
            rc = imdb_fail_from(e, &e2, "COPY line %llu: %s", line, e2.msg);
            break;
        }
        done++;
        if (st->copy_batch && ++inbatch == st->copy_batch) { /* this batch's commit, then the next one's transaction */
            if ((rc = imdb_commit(x->db, e))) break;
            committed = done;
            inbatch = 0;
            imdb_err em = {0};
            if (!x->db->in_txn && !x->db->active) imdb_maintain(x->db, &em); /* between transactions, as after a statement */
            if ((rc = imdb_begin(x->db, e))) break;
        }
    }
    if (rc > 0) rc = IMDB_OK; /* the loop's last read: a record */
    if (rc && committed) {
        rc = imdb_err_rewrite(e, "%s; earlier batches committed %llu rows: SKIP %llu resumes after them", e->msg, /* (L1: its condition kept) */
                              (unsigned long long)committed, (unsigned long long)(st->copy_skip + committed));
    }
    imdb_csv_free(&c);
    if (!rc) {
        snprintf(r->status, sizeof r->status, "COPY %llu", (unsigned long long)done);
        r->count = done, r->has_count = true; /* N1b: DONE's count */
    }
    return rc;
}

/* COPY TO's output: a fixed buffer handed to the session's writer as it fills */
typedef struct copy_out {
    imdb_session *ss;
    char *b;
    size_t n;
} copy_out;

static int out_flush(copy_out *o, imdb_err *e)
{
    if (o->n && o->ss->copy_wr(o->ss->copy_arg, o->b, o->n) < 0)
        return imdb_fail(e, IMDB_ERR_IO, "COPY ... TO STDOUT: writing the data failed");
    o->n = 0;
    return IMDB_OK;
}

static int out_put(copy_out *o, const char *s, size_t n, imdb_err *e)
{
    while (n) {
        if (o->n == IMDB_COPY_BUF && out_flush(o, e)) return e->code;
        size_t k = IMDB_COPY_BUF - o->n < n ? IMDB_COPY_BUF - o->n : n;
        memcpy(o->b + o->n, s, k);
        o->n += k;
        s += k;
        n -= k;
    }
    return IMDB_OK;
}

/* a field, quoted when it holds the delimiter, a quote, CR or LF, is empty (NULL is the empty unquoted field) or is
 * \. (psql's end of data) */
static int out_field(copy_out *o, const char *s, size_t n, char delim, imdb_err *e)
{
    bool q = !n || (n == 2 && s[0] == '\\' && s[1] == '.');
    for (size_t k = 0; k < n && !q; k++) q = s[k] == delim || s[k] == '"' || s[k] == '\r' || s[k] == '\n';
    if (!q) return out_put(o, s, n, e);
    if (out_put(o, "\"", 1, e)) return e->code;
    for (size_t k = 0; k < n; k++)
        if ((s[k] == '"' && out_put(o, "\"", 1, e)) || out_put(o, s + k, 1, e)) return e->code;
    return out_put(o, "\"", 1, e);
}

/* f2next task 6: a byte's escape in PostgreSQL's text format (CopyAttributeOutText's): a backslash, the six control bytes
 * it names and the delimiter; NULL for a byte written as it is */
static const char *text_escape_of(unsigned char ch, char delim, char two[3])
{
    switch (ch) {
    case '\\': return "\\\\";
    case '\b': return "\\b";
    case '\f': return "\\f";
    case '\n': return "\\n";
    case '\r': return "\\r";
    case '\t': return "\\t";
    case '\v': return "\\v";
    default: break;
    }
    if (ch != (unsigned char)delim) return NULL;
    two[0] = '\\', two[1] = delim, two[2] = 0;
    return two;
}

/* f2next task 6: a field in the text format. A value whose written form is the NULL string (a NULL '' or NULL 'x' an
 * empty or an x matches; \N never can, a backslash being written \\) would read back as NULL: refused, never lost */
static int out_field_text(copy_out *o, const char *s, size_t n, char delim, const char *null, size_t nulllen, imdb_err *e)
{
    char two[3];
    if (n <= nulllen) { /* each byte is written as one byte or two: only so short a value can be the NULL string */
        size_t m = 0;
        bool same = true;
        for (size_t k = 0; k < n && same; k++) {
            const char *x = text_escape_of((unsigned char)s[k], delim, two);
            size_t xl = x ? strlen(x) : 1;
            same = m + xl <= nulllen && !memcmp(null + m, x ? x : s + k, xl);
            m += xl;
        }
        if (same && m == nulllen)
            return imdb_fail(e, IMDB_ERR_INVALID, "COPY ... TO STDOUT: a value is written as the NULL string, which reads back as "
                                                  "NULL: give COPY another NULL");
    }
    size_t run = 0; /* bytes written as they are, put in one call */
    for (size_t k = 0; k < n; k++) {
        const char *x = text_escape_of((unsigned char)s[k], delim, two);
        if (!x) {
            run++;
            continue;
        }
        if ((run && out_put(o, s + k - run, run, e)) || out_put(o, x, strlen(x), e)) return e->code;
        run = 0;
    }
    return run && out_put(o, s + n - run, run, e) ? e->code : IMDB_OK;
}

/* P2 S17: SINK_COPY's row, its columns in COPY's order as CSV into the output, which goes to the client every 64 KiB:
 * nothing is kept but the output's buffer, so a table's COPY holds no row. A value is written as a result's cell is
 * (cell_text on the value's own cell), so the two forms write it alike */
static void copy_row(sink *k, const imdb_value *vals)
{
    copy_out *o = k->co;
    for (uint16_t c = 0; c < k->cwidth; c++) {
        const imdb_value *v = &vals[k->cmap[c]];
        if (c && out_put(o, &k->cdelim, 1, k->e)) goto fail;
        if (v->null) { /* NULL: CSV's empty unquoted field, text's NULL string (f2next task 6) */
            if (k->ctext && out_put(o, k->cnull, k->cnulllen, k->e)) goto fail;
            continue;
        }
        imdb_cell cl = {.v = *v};
        if (v->type == IMDB_T_TIMESTAMPTZ) cl.tz_off = imdb_x_tz_off(&k->x->env, k->x->env.zone, v->i); /* P2: as SELECT shows it */
        k->ctmp->len = 0;
        cell_text(&cl, v->type == IMDB_T_ENUM ? imdb_enum_def(k->x->db, v->eid) : NULL, k->ctmp, false); /* F3g */
        if (imdb_buf_check(k->ctmp, k->e) ||
            (k->ctext ? out_field_text(o, (const char *)k->ctmp->p, k->ctmp->len, k->cdelim, k->cnull, k->cnulllen, k->e)
                      : out_field(o, (const char *)k->ctmp->p, k->ctmp->len, k->cdelim, k->e)))
            goto fail;
    }
    if (out_put(o, "\n", 1, k->e)) goto fail;
    k->crows++;
    return;
fail:
    k->err = k->e->code;
}

/* COPY's header under HEADER: the columns' names */
static int out_header(copy_out *o, const copyfmt *cf, char names[][IMDB_MAX_IDENT + 8], uint16_t n, imdb_err *e)
{
    char d = cf->delim; /* integ I2: the format as it runs (text never has a HEADER: imdb_copy_text_opts) */
    for (uint16_t c = 0; cf->header && c < n; c++)
        if ((c && out_put(o, &d, 1, e)) || out_field(o, names[c], strlen(names[c]), d, e)) return e->code;
    return cf->header && out_put(o, "\n", 1, e) ? e->code : IMDB_OK;
}

/* COPY t [(cols)] TO STDOUT (P2 S17, deferred.md D10): the table's rows walked at the statement's snapshot and written
 * as the path gives them, never held, so a table larger than statement_memory is exported whole. The path is the
 * scan, whatever the planner or SET access_path would choose, so every copy writes the same bytes at one commit: the
 * lake's order, the table's segments in their order and then the rows not yet in one (a CHECKPOINT or COMPACT may
 * change it; PostgreSQL's COPY writes its heap's order too). The images go behind the walk as a releasing statement's
 * (nothing kept points into one). A failure part way (a cancel, a segment's load, the client's writer) leaves what was
 * written: the statement fails, and what the client holds is not the table */
static int copy_to_table(xctx *x, const sql_stmt *st, imdb_result *r, imdb_err *e)
{
    imdb_table *t;
    if (read_table(x, st, st->table, &t, e)) return e->code; /* the table at the read point, a dropped one an old
                                                              * transaction still sees included */
    if (x->nvown && x->vown[x->nvown - 1]->t == t) /* P2 S7: as PostgreSQL has it */
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "COPY of view %s: write COPY (SELECT ... FROM %s) TO STDOUT", st->table,
                         st->table);
    int map[IMDB_MAX_COLS];
    uint16_t width;
    if (copy_columns(t, st, map, &width, NULL, NULL, NULL, e)) return e->code;
    copyfmt cf; /* integ I2 */
    if (copy_fmt(x->ss, st, &cf, e)) return e->code;
    qspec q;
    memset(&q, 0, sizeof q);
    q.t = t;
    if (resolve_snapshot(x, st, t, &q.snap, &q.pend, e) || bind_preds(x, st, &q, e)) return e->code; /* no WHERE */
    copy_out o = {.ss = x->ss};
    imdb_buf tmp;
    imdb_buf_init(&tmp);
    int rc = IMDB_OK;
    char names[IMDB_MAX_COLS][IMDB_MAX_IDENT + 8];
    for (uint16_t c = 0; c < width; c++) snprintf(names[c], sizeof names[c], "%s", t->s.cols[map[c]].name);
    if (!(o.b = imdb_alloc(IMDB_COPY_BUF, e)) || out_header(&o, &cf, names, width, e)) {
        rc = e->code;
        goto done;
    }
    sink k;
    memset(&k, 0, sizeof k); /* SINK_COPY allocates nothing: no sink_free */
    k.mode = SINK_COPY;
    k.x = x;
    k.st = st;
    k.t = t;
    k.e = e;
    k.co = &o;
    k.cmap = map;
    k.cwidth = width;
    k.cdelim = cf.delim; /* integ I2: the format as it runs */
    k.ctext = cf.text; /* f2next task 6 */
    k.cnull = cf.null;
    k.cnulllen = cf.nlen;
    k.ctmp = &tmp;
    x->release = !x->nested; /* never nested (COPY is a statement of its own): the guard states the rule */
    rc = run_path(x, IMDB_PATH_SCAN, &q, &k, e);
    x->release = false;
    if (!rc) rc = out_flush(&o, e);
    if (!rc) {
        snprintf(r->status, sizeof r->status, "COPY %llu", (unsigned long long)k.crows);
        r->count = k.crows, r->has_count = true; /* N1b: DONE's count */
        r->copy_out = true;
    }
done:
    if (o.b) imdb_wipe(o.b, IMDB_COPY_BUF), imdb_free(o.b);
    if (tmp.p) imdb_wipe(tmp.p, tmp.cap);
    imdb_buf_free(&tmp);
    return rc;
}

/* COPY (query) TO STDOUT: the query's result, its header first under HEADER, written in pieces as CSV; the rows are the
 * result's, under the statement's memory. A table's COPY is walked (copy_to_table) */
static int exec_copy_to(xctx *x, const sql_stmt *st, imdb_result *r, imdb_err *e)
{
    imdb_session *ss = x->ss;
    if (!ss->copy_wr)
        return imdb_fail(e, IMDB_ERR_STATE, "COPY ... TO STDOUT writes the client's stream, and this session has none "
                                            "(the CLI's -c or a script, imdb_session_copy_io)");
    if (!st->src) return copy_to_table(x, st, r, e);
    copyfmt cf; /* integ I2 */
    if (copy_fmt(x->ss, st, &cf, e)) return e->code;
    imdb_result res;
    imdb_result_init(&res);
    copy_out o = {.ss = ss};
    imdb_buf tmp;
    imdb_buf_init(&tmp);
    int rc;
    if ((rc = run_nested(x, st->src, &res, NEST_SOURCE, NULL, NULL, NULL, NULL, e))) goto done;
    if ((rc = res_arrays(st->src, &res, e))) goto done; /* D42 #6: a query's result's rule (no catalog array written) */
    res_zone(&res, &x->env); /* P2: its TIMESTAMPTZ cells in the session's zone, as SELECT's */
    if (!(o.b = imdb_alloc(IMDB_COPY_BUF, e)) || out_header(&o, &cf, res.names, res.ncols, e)) {
        rc = e->code;
        goto done;
    }
    char d = cf.delim;
    for (uint64_t i = 0; i < res.nrows && !rc; i++) {
        if ((rc = xtick(x, 1, e))) break;
        for (uint16_t c = 0; c < res.ncols && !rc; c++) {
            const imdb_cell *cl = &res.cells[i * res.ncols + c];
            if (c && out_put(&o, &d, 1, e)) rc = e->code;
            else if (cl->null) { /* f2next task 6: text's NULL string (CSV's NULL the empty field) */
                if (cf.text && out_put(&o, cf.null, cf.nlen, e)) rc = e->code;
            } else {
                tmp.len = 0;
                cell_text(cl, cl->v.type == IMDB_T_ENUM ? imdb_enum_def(x->db, cl->v.eid) : NULL, &tmp, false); /* F3g */
                if (imdb_buf_check(&tmp, e) ||
                    (cf.text ? out_field_text(&o, (const char *)tmp.p, tmp.len, d, cf.null, cf.nlen, e)
                             : out_field(&o, (const char *)tmp.p, tmp.len, d, e)))
                    rc = e->code;
            }
        }
        if (!rc && out_put(&o, "\n", 1, e)) rc = e->code;
    }
    if (!rc) rc = out_flush(&o, e);
    if (!rc) {
        snprintf(r->status, sizeof r->status, "COPY %llu", (unsigned long long)res.nrows);
        r->count = res.nrows, r->has_count = true; /* N1b: DONE's count */
        r->copy_out = true;
    }
done:
    if (o.b) imdb_wipe(o.b, IMDB_COPY_BUF), imdb_free(o.b);
    if (tmp.p) imdb_wipe(tmp.p, tmp.cap);
    imdb_buf_free(&tmp);
    imdb_result_free(&res);
    return rc;
}

void imdb_session_copy_io(imdb_session *s, imdb_copy_read_fn rd, imdb_copy_write_fn wr, void *arg)
{
    s->copy_rd = rd;
    s->copy_wr = wr;
    s->copy_arg = arg;
}

bool imdb_copy_in_stmt(const char *sql, size_t len)
{
    imdb_err e = {0};
    sql_stmt *st = imdb_alloc(sizeof *st, &e);
    if (!st) return false;
    memset(st, 0, sizeof *st);
    bool in = !imdb_sql_parse(sql, len, st, &e) && st->kind == ST_COPY_FROM;
    imdb_sql_stmt_free(st);
    imdb_free(st);
    return in;
}

/* N1e: whether this session may run that COPY ... FROM STDIN: Gate A's and Gate C's verdicts before its data is asked
 * for, so a role without INSERT on the target never spools a byte (the server sends no COPY_IN: the statement then runs
 * and is refused at once, as it would be from its spool). Any session: a COPY FROM into a table that exists */
bool imdb_copy_in_open(imdb_session *ss, const char *sql, size_t len)
{
    imdb_err e = {0};
    sql_stmt *st = imdb_alloc(sizeof *st, &e);
    if (!st) return false;
    memset(st, 0, sizeof *st);
    bool in = !imdb_sql_parse(sql, len, st, &e) && st->kind == ST_COPY_FROM;
    if (in && !imdb_table_by_name(ss->db, st->table)) in = false; /* no table (or a view): refused unrun, no data asked */
    if (in && ro_now(ss)) in = false; /* N2a slice 3a: a read-only transaction's (its run refuses it, 25006): no data asked */
    copyfmt cf; /* integ I2 (the 19:5x review): the session's format and its rules before any data is asked, as the run will */
    if (in && copy_fmt(ss, st, &cf, &e)) in = false;
    if (in && ss->enforce) {
        xctx x = {.ss = ss, .db = ss->db, .sql = sql, .st = st};
        in = !gate_kind(ss, st, &e) && !gate_write(&x, st, &e);
    }
    imdb_sql_stmt_free(st);
    imdb_free(st);
    return in;
}

/* integ I2 (pgcopy's copycols, PGCOPY.md (a), (h)): a COPY statement's direction (1 FROM STDIN, 2 TO STDOUT; 0 not a COPY) and
 * the columns it reads or writes as this session's catalog stands: its column list, else its table's columns but the
 * generated ones (copy_columns' rule). A COPY (query) TO's count needs its query bound: 0 here (the front end then lists
 * none). For the PostgreSQL front end's CopyInResponse and CopyOutResponse alone: what it reports never decides a run */
int imdb_copy_shape(imdb_session *ss, const char *sql, size_t len, int *dir, uint16_t *ncols)
{
    imdb_err e = {0};
    *dir = 0, *ncols = 0;
    sql_stmt *st = imdb_alloc(sizeof *st, &e);
    if (!st) return e.code;
    memset(st, 0, sizeof *st);
    if (!imdb_sql_parse(sql, len, st, &e) && (st->kind == ST_COPY_FROM || st->kind == ST_COPY_TO)) {
        *dir = st->kind == ST_COPY_FROM ? 1 : 2;
        const imdb_table *t = !st->src && st->table[0] ? imdb_table_by_name(ss->db, st->table) : NULL;
        if (t && st->ncols) {
            *ncols = st->ncols;
        } else if (t) {
            uint16_t w = 0;
            for (uint16_t c = 0; c < t->s.ncols; c++) w += !imdb_col_generated(t, c);
            *ncols = w;
        }
    }
    imdb_sql_stmt_free(st);
    imdb_free(st);
    return IMDB_OK;
}
/* P2 S8: a pair's place in t's key order (UPDATE ... FROM, DELETE ... USING) */
typedef struct pkrow {
    imdb_xval k;
    uint64_t i;
} pkrow;

typedef struct pkctx {
    const imdb_result *q;
    const imdb_schema *s;
} pkctx;

/* two pairs' t rows by t's key: the first key column's value in k, the others (F4) from the join's cells */
static int pkrow_keys(const pkrow *a, const pkrow *b, const pkctx *c)
{
    int r = imdb_x_cmp(&a->k, &b->k);
    for (int k = 1; !r && k < c->s->npk; k++) {
        uint16_t col = c->s->key[k];
        imdb_xval u, v;
        cell_xval(&c->q->cells[a->i * c->q->ncols + col], c->q->ctype[col], c->q->cscale[col], c->q->ceid[col], &u);
        cell_xval(&c->q->cells[b->i * c->q->ncols + col], c->q->ctype[col], c->q->cscale[col], c->q->ceid[col], &v);
        r = imdb_x_cmp(&u, &v);
    }
    return r;
}

static int cmp_pkrow(const void *a, const void *b, void *arg)
{
    const pkrow *p = a, *q = b;
    int c = pkrow_keys(p, q, arg);
    return c ? c : (p->i > q->i) - (p->i < q->i);
}

/* P2 S8: UPDATE t SET ... FROM u WHERE c and DELETE FROM t USING u WHERE c: the inner join of t and u (st->src) run
 * whole at the statement's snapshot, its reading under the ceiling, then its pairs in t's key order. Each t row a pair
 * names is found again by its key in the statement's view; UPDATE writes it once with SET's values computed from the
 * pair (t's row beside u's, a join's scope: an unqualified column of both is ambiguous), and refuses a t row two pairs
 * name (PostgreSQL takes one of them, which one unspecified); DELETE removes it once. The writes, RETURNING's rows
 * with them, go in t's key order whichever plan the join took */
static int fk_delete(xctx *x, imdb_table *t, uint64_t vid, imdb_err *e); /* F2b-2 */

/* N (s93): UPDATE t ... FROM u, v, ... and DELETE FROM t USING u, v, ...: the source a FROM of three or more relations
 * (join_source: t, u, v after commas, the WHERE the chain's conjuncts), its rows t's columns then u's, v's, ...; the write's
 * scope t beside one row set of the FROM's tables (a chain_table: their columns in order, each named by its origin, so
 * join_col resolves u.c and a bare c as a chain step's side does: a name two relations hold is ambiguous) */
static imdb_table *write_from(xctx *x, const sql_stmt *st, const char *what, imdb_err *e)
{
    const sql_stmt *src = st->src;
    chain_table *ct = xalloc(x, sizeof *ct, e);
    if (!ct) return NULL;
    imdb_schema *s = &ct->t.s;
    snprintf(s->name, sizeof s->name, "\x01" "from");
    s->npk = 0;
    s->subject = -1;
    for (uint8_t j = 0; j <= src->njstep; j++) {
        const char *tn = j ? src->jstep[j - 1].table : st->table2, *al = j ? src->jstep[j - 1].alias : st->alias2;
        const imdb_table *ut = imdb_table_by_name(x->db, tn); /* (the caller found each) */
        for (uint16_t c = 0; ut && c < ut->s.ncols; c++) {
            if (s->ncols >= IMDB_MAX_COLS) {
                imdb_fail(e, IMDB_ERR_LIMIT, "%s reads at most %u columns of its tables", what, IMDB_MAX_COLS);
                return NULL;
            }
            uint16_t o = s->ncols++;
            s->cols[o] = ut->s.cols[c];
            s->cols[o].flags = IMDB_COL_NULLABLE;
            snprintf(s->cols[o].name, sizeof s->cols[o].name, "\x1f%u", (unsigned)o);
            snprintf(ct->rel[o], sizeof ct->rel[o], "%s", al[0] ? al : tn);
            snprintf(ct->col[o], sizeof ct->col[o], "%s", ut->s.cols[c].name);
        }
    }
    return &ct->t;
}

static int exec_join_write(xctx *x, const sql_stmt *st, bool upd, imdb_result *r, xplain *xp, imdb_err *e)
{
    /* upd: an UPDATE's (st->kind is EXPLAIN's under EXPLAIN) */
    const char *what = upd ? "UPDATE ... FROM" : "DELETE ... USING";
    if (xp && !x->dpar) return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "EXPLAIN of %s: a later step", what);
    imdb_table *t = imdb_table_by_name(x->db, st->table), *u = NULL;
    if (!t) return no_table(x, st->table, e); /* P2 S7: a view says so */
    /* format 2, slice 2: a keyless target's pairs go by its versions (keyless-design 6; f2keys K4): the source's join carries
     * each pair's t version (vid0hold), the pairs in vid order, a row each pair names written once; an UPDATE's row two pairs
     * name refused as the keyed path refuses it (one verdict). A source of three or more relations: the versions ride the chain's steps (exec_chain) */
    vid0hold vh = {.t = t};
    const sql_stmt *src = st->src;
    for (uint8_t j = 0; j <= src->njstep; j++) { /* N (s93): FROM u, v, ...: each a table */
        const char *tn = j ? src->jstep[j - 1].table : st->table2;
        imdb_table *ut = imdb_table_by_name(x->db, tn);
        const imdb_view *v = ut ? NULL : imdb_view_by_name(x->db, tn);
        if (!ut && !v) return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_TABLE, "no table %s", tn);
        /* N (s93): Gate B before SET and RETURNING bind over its columns, as read_table gates every read before its columns
         * bind (imagedb's order: a privilege before a column's name; the names themselves are public in pg_catalog, s96);
         * the source's read_table gates it again. A missing name first: 42P01, then 42501 */
        if (gate_read(x, st, ut ? IMDB_OBJ_TABLE : IMDB_OBJ_VIEW, ut ? ut->s.id : v->id, tn, e)) return e->code;
        if (!ut) /* P2 S7: its rows bound as a table's here */
            return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "%s a view: a later step (name a table)", what);
        if (!j) u = ut;
    }
    if (src->njstep && !(u = write_from(x, st, what, e))) return e->code;
    uint16_t nt = t->s.ncols, nu = u->s.ncols;
    if ((unsigned)nt + nu > IMDB_MAX_COLS && src->njstep)
        return imdb_fail(e, IMDB_ERR_LIMIT, "a join reads at most %u columns of its tables", IMDB_MAX_COLS);
    if ((unsigned)nt + nu > IMDB_MAX_COLS)
        return imdb_fail(e, IMDB_ERR_LIMIT, "a join reads at most %u columns of its two tables", IMDB_MAX_COLS);
    int cols[IMDB_MAX_COLS];
    imdb_value lit[IMDB_MAX_COLS];
    imdb_table *const jt[2] = {t, u};
    xscope sc = {.st = st, .s = &t->s, .jt = jt, .nc0 = nt, .cols = true, .group_col = -1, .no_corr = true};
    for (uint16_t k = 0; k < st->nset; k++) {
        cols[k] = imdb_schema_col(&t->s, st->set_cols[k]);
        if (cols[k] < 0) return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_COLUMN, "no column %s in table %s", st->set_cols[k], t->s.name);
        if (is_key_col(&t->s, cols[k])) return imdb_fail(e, IMDB_ERR_INVALID, "UPDATE cannot change the primary key (use DELETE + INSERT)");
        if (col_always(t, (uint16_t)cols[k])) /* F2a-2: PostgreSQL's: an ALWAYS identity is not updated */
            return imdb_fail(e, IMDB_ERR_INVALID, "column %s is GENERATED ALWAYS AS IDENTITY: it is not updated", t->s.cols[cols[k]].name);
        if (imdb_col_generated(t, (uint16_t)cols[k])) /* F2c: computed, never set */
            return imdb_fail(e, IMDB_ERR_INVALID, "column %s is generated: it is computed, never set", t->s.cols[cols[k]].name);
        for (uint16_t j = 0; j < k; j++)
            if (cols[j] == cols[k]) return imdb_fail(e, IMDB_ERR_INVALID, "column %s is set twice", st->set_cols[k]);
        if (st->set_vals[k].kind == LIT_EXPR) {
            if (xnodes(x, st, e) || xbind(x, &sc, st->set_vals[k].ex, e)) return e->code;
        } else if (bind_row_lit(x, &st->set_vals[k], &t->s.cols[cols[k]], &lit[k], e)) {
            return e->code;
        }
    }
    if (st->returning && ret_prepare(x, st, t, u, r, e)) return e->code;
    if (xp) { /* N2a: a describe: SET's values and RETURNING bound above, the join typed by the probe (its WHERE's $n by their
               * uses there), never run: no pair made, no row read */
        imdb_result pq;
        imdb_result_init(&pq);
        int rc = run_nested(x, st->src, &pq, NEST_TPROBE, NULL, NULL, NULL, NULL, e);
        imdb_result_free(&pq);
        return rc;
    }
    imdb_result q;
    imdb_result_init(&q);
    pkrow *pr = NULL;
    uint64_t n = 0;
    if (!t->s.npk) x->vid0 = &vh; /* f2keys K4 */
    int rc = run_nested(x, st->src, &q, NEST_SOURCE, NULL, NULL, NULL, NULL, e);
    x->vid0 = NULL;
    if (!rc && q.ncols != nt + nu) rc = imdb_fail(e, IMDB_ERR_STATE, "%s's join returned %u columns", what, q.ncols);
    if (!rc && !t->s.npk && vh.n != q.nrows) /* f2keys K4: a version a row */
        rc = imdb_fail(e, IMDB_ERR_STATE, "%s: its join's rows and table %s's versions disagree", what, t->s.name);
    if (!rc && q.nrows && !(pr = imdb_alloc_array(q.nrows, sizeof *pr, e))) rc = e->code;
    for (uint64_t i = 0; !rc && i < q.nrows; i++) {
        if (!t->s.npk) /* f2keys K4: the pair's t version */
            pr[i].k = (imdb_xval){.type = IMDB_T_INT64, .i = (__int128)vh.v[i]};
        else
            cell_xval(&q.cells[i * q.ncols + t->s.key[0]], q.ctype[t->s.key[0]], q.cscale[t->s.key[0]], q.ceid[t->s.key[0]], &pr[i].k);
        pr[i].i = i;
    }
    pkctx pc = {&q, &t->s};
    xsortc kp = {.site = 14, .cr = cmp_pkrow, .arg = &pc};
    if (!rc) rc = xsort(x, pr, q.nrows, sizeof *pr, &kp, e);
    for (uint64_t i = 0; !rc && i < q.nrows; i++) { /* each t row once */
        if (n && !pkrow_keys(&pr[n - 1], &pr[i], &pc)) {
            if (upd) /* f2keys K4 (the coordinator's 16:2x): a keyless target's row as a keyed one's, refused: the twin's verdict */
                rc = imdb_fail(e, IMDB_ERR_INVALID, "UPDATE ... FROM matched a row of %s with two rows of %s: it changes "
                                                    "each row once (narrow the WHERE)", t->s.name,
                               chain_of(u) ? "its FROM's tables" : u->s.name); /* N (s93): several */
            continue;
        }
        pr[n++] = pr[i];
    }
    wceil_lift(x); /* the pairs are made: what follows writes */
    uint64_t room = x->db->ntx < x->db->lim_txn_ops ? x->db->lim_txn_ops - x->db->ntx : 0, snap, pend;
    if (!rc && n > room)
        rc = imdb_fail(e, IMDB_ERR_LIMIT, "transaction exceeds %u operations: %s changes %llu rows", x->db->lim_txn_ops, what,
                       (unsigned long long)n);
    read_view(x, &snap, &pend);
    imdb_value both[2 * IMDB_MAX_COLS], set[IMDB_MAX_COLS];
    for (uint64_t i = 0; !rc && i < n; i++) {
        if ((rc = xtick(x, 64, e))) break; /* a write weighs more than a read */
        uint64_t row = pr[i].i, vid = IMDB_NONE;
        imdb_xmark m = imdb_xarena_mark(&x->arena);
        for (uint16_t c = 0; c < nt + nu && !rc; c++) { /* the pair as the join read it: t's row, then u's */
            imdb_xval v;
            cell_xval(&q.cells[row * q.ncols + c], q.ctype[c], q.cscale[c], q.ceid[c], &v);
            rc = imdb_x_assign(c < nt ? &t->s.cols[c] : &u->s.cols[c - nt], &v, &both[c], e);
        }
        imdb_value kv[IMDB_MAX_KEY_COLS];
        for (int c = 0; c < t->s.npk; c++) kv[c] = both[t->s.key[c]];
        if (!rc && !t->s.npk) vid = vh.v[row]; /* f2keys K4: the version its join read, in the statement's view */
        else if (!rc && !(rc = imdb_lookup_pk_at(x->db, t, kv, snap, pend, &vid, e)) && vid == IMDB_NONE)
            rc = imdb_fail(e, IMDB_ERR_STATE, "%s: a row its join read is not in the statement's view", what);
        for (uint16_t k = 0; upd && !rc && k < st->nset; k++) { /* every value before any column changes */
            imdb_xval v;
            if (st->set_vals[k].kind != LIT_EXPR) set[k] = lit[k];
            else if (!(rc = imdb_x_eval(st, x->xn, st->set_vals[k].ex, both, NULL, &x->env, &v, e)))
                rc = imdb_x_assign_env(&t->s.cols[cols[k]], &v, &x->env, &set[k], e);
        }
        for (uint16_t k = 0; upd && !rc && k < st->nset; k++) both[cols[k]] = set[k];
        if (upd && !rc) rc = char_pad_row(x, t, both, e); /* format 2 */
        if (upd && !rc && t->hist.ngen) rc = imdb_gen_compute(x->db, t, both, &x->arena, e); /* F2c: the row as updated */
        if (!rc && st->returning) rc = ret_row(x, st, t, u, both, r, e);
        if (!rc && upd) {
            uint8_t salt[16];
            rc = imdb_salt_next(&x->salts, salt, e) || imdb_update_salt(x->db, t, vid, both, salt, e) ? e->code : IMDB_OK;
            imdb_wipe(salt, sizeof salt);
        } else if (!rc) {
            rc = fk_delete(x, t, vid, e); /* F2b-2 */
        }
        imdb_xarena_reset(&x->arena, m);
    }
    imdb_free(pr);
    imdb_free(vh.v); /* f2keys K4 */
    if (!rc) {
        snprintf(r->status, sizeof r->status, "%s %llu", upd ? "UPDATE" : "DELETE", (unsigned long long)n);
        r->count = n, r->has_count = true; /* N1b: DONE's count */
        snprintf(r->path, sizeof r->path, "%s", q.path); /* how the pairs were found */
    }
    if (!rc && st->returning) rc = res_finish(r, e);
    imdb_result_free(&q);
    return rc;
}

static int exec_update(xctx *x, const sql_stmt *st, imdb_result *r, xplain *xp, imdb_err *e)
{
    if (gate_write(x, st, e)) return e->code; /* N1e: Gate C, before anything the statement runs */
    wceil_set(x); /* P2 S8: what it reads */
    if (st->nsub && !x->own) { /* P2 S4: its subqueries, at its snapshot, before any write */
        if (rset_prepare(x, st, false, e)) return e->code;
        if (xp) xp_nested(x, st, false, xp); /* EXPLAIN: they ran (their rows are what the rest is planned over) */
    }
    if (st->src) return exec_join_write(x, st, true, r, xp, e); /* P2 S8: UPDATE ... FROM */
    imdb_table *t = imdb_table_by_name(x->db, st->table);
    if (!t) return no_table(x, st->table, e); /* P2 S7: a view says so */
    int cols[IMDB_MAX_COLS];
    imdb_value newv[IMDB_MAX_COLS];
    bool trees = false;
    xscope sc = {.st = st, .s = &t->s, .t = t, .cols = true, .group_col = -1, .no_corr = true}; /* P2 S4b */
    for (uint16_t i = 0; i < st->nset; i++) {
        cols[i] = imdb_schema_col(&t->s, st->set_cols[i]);
        if (cols[i] < 0) return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_COLUMN, "no column %s in table %s", st->set_cols[i], t->s.name);
        if (is_key_col(&t->s, cols[i])) return imdb_fail(e, IMDB_ERR_INVALID, "UPDATE cannot change the primary key (use DELETE + INSERT)");
        if (col_always(t, (uint16_t)cols[i])) /* F2a-2: PostgreSQL's: an ALWAYS identity is not updated */
            return imdb_fail(e, IMDB_ERR_INVALID, "column %s is GENERATED ALWAYS AS IDENTITY: it is not updated", t->s.cols[cols[i]].name);
        if (imdb_col_generated(t, (uint16_t)cols[i])) /* F2c: computed, never set */
            return imdb_fail(e, IMDB_ERR_INVALID, "column %s is generated: it is computed, never set", t->s.cols[cols[i]].name);
        for (uint16_t j = 0; j < i; j++)
            if (cols[j] == cols[i]) return imdb_fail(e, IMDB_ERR_INVALID, "column %s is set twice", st->set_cols[i]);
        if (st->set_vals[i].kind == LIT_EXPR) { /* computed per row, from the row's old values */
            if (xnodes(x, st, e) || xbind(x, &sc, st->set_vals[i].ex, e)) return e->code;
            trees = true;
        } else if (bind_row_lit(x, &st->set_vals[i], &t->s.cols[cols[i]], &newv[i], e)) {
            return e->code;
        }
    }
    uint64_t *vids, n;
    if (st->returning && (!xp || x->dpar) && ret_prepare(x, st, t, NULL, r, e)) return e->code; /* P2 S8; N2a: a describe's */
    if (select_vids(x, st, t, false, &vids, &n, xp, e)) return e->code;
    wceil_lift(x); /* P2 S8: what follows writes */
    if (xp) return IMDB_OK; /* P1 Q1: the plan, not run */
    int rc = IMDB_OK;
    imdb_value vals[IMDB_MAX_COLS];
    for (uint64_t i = 0; i < n && !rc; i++) {
        imdb_xmark m = imdb_xarena_mark(&x->arena); /* P2 S1: the row is encoded before the next one */
        if ((rc = xtick(x, 64, e)) || (rc = fetch_row(x, t, vids[i], vals, e))) break; /* a write weighs more than a read */
        rc = xpin_row(x, vals, t->s.ncols, e);
        for (uint16_t k = 0; k < st->nset && trees && !rc; k++) { /* every tree before any column changes: SET a = b,
                                                                    * b = a swaps them */
            imdb_xval v;
            if (st->set_vals[k].kind != LIT_EXPR) continue;
            if ((rc = imdb_x_eval(st, x->xn, st->set_vals[k].ex, vals, NULL, &x->env, &v, e))) break;
            rc = imdb_x_assign_env(&t->s.cols[cols[k]], &v, &x->env, &newv[k], e);
        }
        if (rc) break;
        for (uint16_t k = 0; k < st->nset; k++) vals[cols[k]] = newv[k];
        if ((rc = char_pad_row(x, t, vals, e))) break; /* format 2 */
        if (t->hist.ngen && (rc = imdb_gen_compute(x->db, t, vals, &x->arena, e))) break; /* F2c: the row as updated */
        if (st->returning && (rc = ret_row(x, st, t, NULL, vals, r, e))) break; /* P2 S8: the row as written */
        uint8_t salt[16];
        if (!rc && !(rc = imdb_salt_next(&x->salts, salt, e))) rc = imdb_update_salt(x->db, t, vids[i], vals, salt, e);
        imdb_wipe(salt, sizeof salt);
        imdb_xarena_reset(&x->arena, m);
    }
    imdb_free(vids);
    if (!rc) {
        snprintf(r->status, sizeof r->status, "UPDATE %llu", (unsigned long long)n);
        r->count = n, r->has_count = true; /* N1b: DONE's count */
    }
    if (!rc) snprintf(r->path, sizeof r->path, "%s", x->vpath); /* P1 Q1: how the rows were found */
    if (!rc && st->returning) rc = res_finish(r, e); /* P2 S8 */
    return rc;
}


/* ---- F2b-2: ON DELETE's actions (docs/fk-design.md section 3): a parent row's DELETE, then each FK referencing its
 * table with CASCADE, SET NULL or SET DEFAULT applied to the live children of its key, a CASCADE's rows in turn (a work
 * list: a tree's depth never deepens the C stack; a row ended already is passed: a cycle ends). NO ACTION and RESTRICT
 * are the statement's end's check. A child the transaction cannot see (committed after its snapshot) is CONFLICT ---- */

typedef struct fkwork {
    uint32_t table;
    uint64_t vid;
} fkwork;

static int fk_set_child(xctx *x, imdb_table *c, uint64_t vid, const imdb_fk *f, bool to_default, imdb_err *e)
{
    imdb_value vals[IMDB_MAX_COLS];
    uint8_t ub[IMDB_MAX_KEY_COLS][IMDB_UUID_LEN]; /* F3d: a drawn DEFAULT's bytes, until the row is written */
    imdb_xmark m = imdb_xarena_mark(&x->arena);
    int rc = fetch_row(x, c, vid, vals, e);
    const imdb_sver *cur = &c->hist.vers[c->hist.nvers - 1];
    for (uint8_t i = 0; !rc && i < f->ncols; i++) {
        int col = cur->at[f->cols[i]];
        if (!to_default) {
            vals[col] = (imdb_value){.type = c->s.cols[col].type, .scale = c->s.cols[col].scale, .null = true};
            continue;
        }
        uint32_t sq;
        bool always;
        if (col_seq(c, (uint16_t)col, &sq, &always))
            rc = imdb_fail(e, IMDB_ERR_UNSUPPORTED, "foreign key %s: ON DELETE SET DEFAULT of column %s, whose default is a "
                           "sequence's: a later step", f->name, c->s.cols[col].name);
        else if (col_uuid(c, (uint16_t)col)) { /* F3d: drawn, as an INSERT's */
            if (!(rc = imdb_uuid_v4(ub[i], e))) vals[col] = (imdb_value){.type = IMDB_T_UUID, .s = ub[i], .len = IMDB_UUID_LEN};
        }
        else
            rc = col_default(&x->env, c, (uint16_t)col, &vals[col], e);
    }
    if (!rc) rc = char_pad_row(x, c, vals, e); /* format 2 */
    if (!rc && c->hist.ngen) rc = imdb_gen_compute(x->db, c, vals, &x->arena, e); /* F2c: a generated column reading it */
    uint8_t salt[16];
    if (!rc && !(rc = imdb_salt_next(&x->salts, salt, e))) rc = imdb_update_salt(x->db, c, vid, vals, salt, e);
    imdb_wipe(salt, sizeof salt);
    imdb_xarena_reset(&x->arena, m);
    return rc;
}

static int fk_delete(xctx *x, imdb_table *t, uint64_t vid, imdb_err *e)
{
    imdb_db *db = x->db;
    bool any = false; /* an action anywhere on t: else a plain DELETE */
    for (uint32_t ci = 0; ci < db->nt && !any; ci++)
        for (uint16_t i = 0; db->t[ci] && !db->t[ci]->dropped_at && i < db->t[ci]->hist.nfk && !any; i++)
            any = db->t[ci]->hist.fk[i].parent == t->s.id && db->t[ci]->hist.fk[i].on_delete >= IMDB_FK_CASCADE;
    if (!any) return imdb_delete(db, t, vid, e);
    uint64_t snap = 0, pend = 0;
    imdb_txn_write_view(db, &snap, &pend);
    fkwork *w = imdb_alloc_array(16, sizeof *w, e);
    if (!w) return e->code;
    uint64_t nw = 0, cap = 16, at = 0;
    w[nw++] = (fkwork){t->s.id, vid};
    int rc = IMDB_OK;
    while (at < nw && !rc) {
        fkwork cur = w[at++];
        imdb_table *p = db->t[cur.table];
        if (!imdb_v_held(p, cur.vid) || imdb_vh(p, cur.vid)->end != IMDB_LIVE) continue; /* ended already: a cycle */
        if ((rc = xtick(x, 64, e))) break;
        imdb_pkey k;
        if ((rc = imdb_version_pkey(p, cur.vid, &k))) {
            rc = imdb_fail(e, rc, "a row of table %s could not be read for its foreign keys", p->s.name);
            break;
        }
        if ((rc = imdb_delete(db, p, cur.vid, e))) {
            imdb_pkey_done(&k);
            break;
        }
        for (uint32_t ci = 0; ci < db->nt && !rc; ci++) {
            imdb_table *c = db->t[ci];
            if (!c || c->dropped_at) continue;
            for (uint16_t i = 0; i < c->hist.nfk && !rc; i++) {
                const imdb_fk *f = &c->hist.fk[i];
                if (f->parent != p->s.id || f->on_delete < IMDB_FK_CASCADE) continue;
                uint64_t *kids = NULL;
                uint32_t nk = 0;
                if ((rc = imdb_fk_children(db, c, i, &k.v, &kids, &nk, e))) break;
                for (uint32_t j = 0; j < nk && !rc; j++) {
                    const imdb_version *cv = imdb_vh(c, kids[j]);
                    if (!(cv->begin > db->seq || cv->begin <= snap)) {
                        rc = imdb_fail(e, IMDB_ERR_CONFLICT, "could not serialize access: a row referencing table %s by foreign key "
                                       "%s was inserted by a commit after this transaction's snapshot; retry the transaction",
                                       p->s.name, f->name);
                    } else if (f->on_delete == IMDB_FK_CASCADE) {
                        if (nw == cap) {
                            fkwork *nwk = imdb_realloc_array(w, cap, cap * 2, sizeof *w, e);
                            if (!nwk) {
                                rc = e->code;
                                break;
                            }
                            w = nwk;
                            cap *= 2;
                        }
                        w[nw++] = (fkwork){c->s.id, kids[j]};
                    } else {
                        rc = fk_set_child(x, c, kids[j], f, f->on_delete == IMDB_FK_SET_DEFAULT, e);
                    }
                }
                imdb_free(kids);
            }
        }
        imdb_pkey_done(&k);
    }
    imdb_free(w);
    return rc;
}
static int exec_delete(xctx *x, const sql_stmt *st, imdb_result *r, xplain *xp, imdb_err *e)
{
    if (gate_write(x, st, e)) return e->code; /* N1e: Gate C, before anything the statement runs */
    wceil_set(x); /* P2 S8: what it reads */
    if (st->nsub && !x->own) { /* P2 S4 */
        if (rset_prepare(x, st, false, e)) return e->code;
        if (xp) xp_nested(x, st, false, xp); /* EXPLAIN: they ran (their rows are what the rest is planned over) */
    }
    if (st->src) return exec_join_write(x, st, false, r, xp, e); /* P2 S8: DELETE ... USING */
    imdb_table *t = imdb_table_by_name(x->db, st->table);
    if (!t) return no_table(x, st->table, e); /* P2 S7: a view says so */
    uint64_t *vids, n;
    if (st->returning && (!xp || x->dpar) && ret_prepare(x, st, t, NULL, r, e)) return e->code; /* P2 S8; N2a: a describe's */
    if (select_vids(x, st, t, false, &vids, &n, xp, e)) return e->code;
    wceil_lift(x); /* P2 S8: what follows writes */
    if (xp) return IMDB_OK; /* P1 Q1: the plan, not run */
    int rc = IMDB_OK;
    imdb_value vals[IMDB_MAX_COLS];
    for (uint64_t i = 0; i < n && !rc; i++) {
        if ((rc = xtick(x, 64, e))) break;
        if (st->returning) { /* P2 S8: the row as it was */
            imdb_xmark m = imdb_xarena_mark(&x->arena);
            if (!(rc = fetch_row(x, t, vids[i], vals, e))) rc = ret_row(x, st, t, NULL, vals, r, e);
            imdb_xarena_reset(&x->arena, m);
            if (rc) break;
        }
        rc = fk_delete(x, t, vids[i], e); /* F2b-2: its FOREIGN KEYs' actions too */
    }
    imdb_free(vids);
    if (!rc) {
        snprintf(r->status, sizeof r->status, "DELETE %llu", (unsigned long long)n);
        r->count = n, r->has_count = true; /* N1b: DONE's count */
    }
    if (!rc) snprintf(r->path, sizeof r->path, "%s", x->vpath); /* P1 Q1: how the rows were found */
    if (!rc && st->returning) rc = res_finish(r, e); /* P2 S8 */
    return rc;
}

/* s94: TRUNCATE [TABLE] a, b, ... (design.md §5, TRUNCATE; parse_truncate): every row of each listed table that the
 * statement's view sees deleted by the engine's row delete (op 3 each, format 1's: an older binary, a replica, VERIFY and
 * the auditor take it as DELETEs), in the statement's transaction (one commit outside a block; rolled back with one), so it
 * costs a delete a row where PostgreSQL's swaps the files. Every name is resolved, and the FOREIGN KEY rule asked, before
 * the first row goes, in PostgreSQL 14's order: a name no table holds 42P01, another relation's 42809 ("v" is not a table),
 * then the target's gate (a role's write is a superuser's at Gate A already: gate_write_rel's default closed behind it);
 * a name twice truncated once. A table a FOREIGN KEY of an unlisted live table references is refused (0A000, PostgreSQL's
 * words, by the constraint, rows or none); tables of the list referencing each other, and a self-reference, are taken. No
 * ON DELETE action runs (imdb_delete, never fk_delete: PostgreSQL's TRUNCATE fires no ON DELETE trigger, its FOREIGN KEYs'
 * actions among them), and the statement's end's FK
 * check (imdb_fk_check) holds: every table referencing a listed one is listed, so a row it still sees referencing a deleted
 * key is gone too, and a child committed after its snapshot is CONFLICT there. The rows come as a DELETE's (select_vids:
 * the view's rows, SERIALIZABLE's read noted, the work limit, cross_check), each table's within the transaction's room or
 * refused before its first delete (the limit's own, said for a TRUNCATE). s97: CASCADE first closes the set over every
 * table referencing it (its loop, below: no list's 64, a NOTICE a table) */
static int exec_truncate(xctx *x, const sql_stmt *st, imdb_result *r, imdb_err *e)
{
    imdb_db *db = x->db;
    uint8_t n = st->dnames ? st->ndrop : 1;
    uint32_t k = 0, cap = db->nt ? db->nt : 1; /* s97: every table once at most, the listed and CASCADE's (past 64 too) */
    imdb_table **t = imdb_alloc_array(cap, sizeof *t, e);
    if (!t) return e->code;
    int rc = IMDB_OK;
    for (uint8_t i = 0; i < n && !rc; i++) {
        const char *nm = drop_name(st, i);
        imdb_table *ti = imdb_table_by_name(db, nm);
        if (!ti) {
            const char *dot = strchr(nm, '.'); /* information_schema.v or pg_catalog.v (trunc_name): a catalog view's, or none */
            const char *o = dot ? NULL : other_rel(db, nm, "table");
            if (dot && imdb_info_find(nm))
                rc = imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_WRONG_OBJECT_TYPE, "\"%s\" is not a table (%s is a catalog "
                                 "view: read only)", dot + 1, nm);
            else if (o)
                rc = imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_WRONG_OBJECT_TYPE, "\"%s\" is not a table (it is %s %s: "
                                 "TRUNCATE empties tables)", nm, o[0] == 'I' ? "an" : "a",
                                 o[0] == 'V' ? "view" : o[0] == 'S' ? "sequence" : "index");
            else
                rc = imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_TABLE, "no table %s", nm);
            break;
        }
        if ((rc = gate_write_rel(x, st, nm, e))) break; /* N1e: Gate C, each target (CLAUDE.md's rule) */
        bool dup = false;
        for (uint32_t j = 0; j < k; j++) dup |= t[j] == ti;
        if (!dup && k < cap) t[k++] = ti;
    }
    uint32_t nl = k; /* the listed tables: the status's */
    /* s97: CASCADE, PostgreSQL's closure (ExecuteTruncate's rounds of heap_truncate_find_FKs): each round the live tables
     * outside the set that reference one the set held at the round's start, by id (PostgreSQL's by OID, its creation
     * order), each through the same gate and a NOTICE ("truncate cascades to table \"c\""), until a round adds none */
    for (bool grew = st->drop_cascade; grew && !rc;) {
        grew = false;
        uint32_t k0 = k;
        for (uint32_t ci = 0; ci < db->nt && !rc && k < cap; ci++) {
            imdb_table *c = db->t[ci];
            if (!c || c->dropped_at) continue;
            bool in = false, refs = false;
            for (uint32_t j = 0; j < k && !in; j++) in = t[j] == c;
            for (uint16_t f = 0; !in && !refs && f < c->hist.nfk; f++)
                for (uint32_t j = 0; j < k0 && !refs; j++) refs = c->hist.fk[f].parent == t[j]->s.id;
            if (in || !refs) continue;
            if ((rc = gate_write_rel(x, st, c->s.name, e))) break;
            t[k++] = c;
            res_notice(r, false, NULL, "truncate cascades to table \"%s\"", c->s.name);
            grew = true;
        }
    }
    /* PostgreSQL's heap_truncate_check_FKs: a table of the set referenced by an unlisted live table's FOREIGN KEY, whatever
     * its rows (the constraint decides, as PostgreSQL's does); DETAIL and HINT in the one message (imagedb's errors carry
     * one). Under CASCADE the closure leaves none */
    for (uint32_t ci = 0; ci < db->nt && !rc; ci++) {
        const imdb_table *c = db->t[ci];
        if (!c || c->dropped_at) continue;
        bool listed = false;
        for (uint32_t j = 0; j < k && !listed; j++) listed = t[j] == c;
        for (uint16_t f = 0; !listed && !rc && f < c->hist.nfk; f++)
            for (uint32_t j = 0; j < k && !rc; j++)
                if (c->hist.fk[f].parent == t[j]->s.id)
                    rc = imdb_fail(e, IMDB_ERR_UNSUPPORTED, "cannot truncate a table referenced in a foreign key constraint: "
                                   "Table \"%s\" references \"%s\". Truncate table \"%s\" at the same time, or use TRUNCATE ... "
                                   "CASCADE.", c->s.name, t[j]->s.name, c->s.name);
    }
    const char *names[IMDB_MAX_DROP_NAMES]; /* the status in the written order, a name twice once (the listed alone) */
    for (uint32_t i = 0; i < nl && i < IMDB_MAX_DROP_NAMES; i++) names[i] = t[i]->s.name;
    for (uint32_t i = 0; i < k && !rc; i++) {
        uint64_t *vids = NULL, nv = 0;
        wceil_set(x); /* P2 S8: the rows it selects, under the statement's ceiling as a DELETE's */
        rc = select_vids(x, st, t[i], false, &vids, &nv, NULL, e); /* (nwhere 0: every row the view sees) */
        wceil_lift(x);
        if (rc) break;
        if ((uint64_t)db->ntx + nv > db->lim_txn_ops) { /* the transaction's own limit, met before its first delete */
            imdb_free(vids);
            rc = imdb_fail(e, IMDB_ERR_LIMIT, "TRUNCATE %s: its %llu rows pass the transaction's room (%u operations, %u "
                           "used): a TRUNCATE deletes and logs each row, in one commit; delete them in parts (DELETE ... "
                           "WHERE)", t[i]->s.name, (unsigned long long)nv, db->lim_txn_ops, db->ntx);
            break;
        }
        for (uint64_t v = 0; v < nv && !rc; v++)
            if (!(rc = xtick(x, 64, e))) rc = imdb_delete(db, t[i], vids[v], e); /* no action: fk_delete's never */
        imdb_free(vids);
        if (rc == IMDB_ERR_LIMIT) /* the memory budget, or another bound the delete met: said for a TRUNCATE (L1: kept) */
            imdb_err_rewrite(e, "TRUNCATE %s: %s (a TRUNCATE deletes and logs each row, in one commit)", t[i]->s.name, e->msg);
    }
    if (!rc) drop_status(r, "TRUNCATE TABLE", names, (uint8_t)nl); /* (no count: PostgreSQL's tag has none) */
    imdb_free(t);
    return rc;
}

/* s97: VACUUM and ANALYZE (parse_vacuum), PostgreSQL's maintenance, taken so that its clients' setups run (pgbench -i
 * vacuums its tables) and of no effect: nothing is read, written, logged or synced. imagedb reclaims and gathers by its
 * own policy (eviction, expiry, RETIRE, COMPACT and CHECKPOINT for the lake) and its planner prices by the counts it keeps,
 * so there is nothing to vacuum and no statistic to gather. PostgreSQL's rules where they show: VACUUM refused inside a
 * transaction block ("VACUUM cannot run inside a transaction block"; ANALYZE taken there), every name a relation (no
 * table 42P01), one not a table skipped as PostgreSQL skips it (its WARNING a notice: res_notice), a name twice once */
static int exec_vacuum(xctx *x, const sql_stmt *st, bool txn, imdb_result *r, imdb_err *e)
{
    bool vac = st->kind == ST_VACUUM;
    if (vac && txn) return imdb_fail(e, IMDB_ERR_STATE, "VACUUM cannot run inside a transaction block");
    for (uint8_t i = 0; i < st->ndrop; i++) {
        const char *nm = drop_name(st, i);
        if (imdb_table_by_name(x->db, nm)) continue;
        const char *dot = strchr(nm, '.');
        if (other_rel(x->db, nm, "table") || (dot && imdb_info_find(nm))) { /* D40 #27: PostgreSQL's WARNING, then on */
            res_notice(r, true, NULL, "skipping \"%s\" --- cannot %s non-tables or special system tables", dot ? dot + 1 : nm,
                       vac ? "vacuum" : "analyze");
            continue;
        }
        return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_TABLE, "no table %s", nm);
    }
    snprintf(r->status, sizeof r->status, "%s", vac ? "VACUUM" : "ANALYZE");
    return IMDB_OK;
}

/* EXPLAIN (P1 Q1): the explained statement's own executor, stopped at its plan (xp), then the plan's rows */
static int exec_explain(xctx *x, const sql_stmt *st, imdb_result *r, imdb_err *e)
{
    xplain *xp = imdb_alloc(sizeof *xp, e);
    if (!xp) return e->code;
    int rc = st->explained == ST_SELECT   ? exec_select(x, st, r, xp, e)
             : st->explained == ST_UPDATE ? exec_update(x, st, r, xp, e)
                                          : exec_delete(x, st, r, xp, e);
    if (!rc) {
        res_cols(r, 2);
        res_name(r, 0, "item");
        res_name(r, 1, "detail");
        for (uint16_t i = 0; i < xp->n && !rc; i++) {
            imdb_cell *row = res_row(r, e);
            if (!row) {
                rc = e->code;
                break;
            }
            res_put_str(r, &row[0], xp->item[i]);
            res_put_str(r, &row[1], xp->detail[i]);
        }
        if (!rc) rc = res_finish(r, e);
    }
    imdb_free(xp);
    return rc;
}


static void erase_status(imdb_result *r, const imdb_erase_report *er, const imdb_db *db)
{
    snprintf(r->status, sizeof r->status,
             "ERASE %llu versions (%llu were live) in %u tables at commit %llu; %u lake segments rewritten; %s",
             (unsigned long long)er->versions, (unsigned long long)er->live_deleted, er->tables,
             (unsigned long long)db->seq, er->segments_rewritten,
             er->redaction_pending ? "committed; physical cleanup pending, see warning"
                                   : "payloads removed from log, lake and memory here (SHOW ERASURE: elsewhere)");
}

static void erase_role_status(imdb_result *r, const imdb_erase_report *er, const imdb_db *db)
{
    if (!er->role_entries) {
        snprintf(r->status, sizeof r->status, "ERASE ROLE: nothing left to erase (no commit)");
        return;
    }
    snprintf(r->status, sizeof r->status,
             "ERASE ROLE %u names and verifiers (%u dropped roles erased whole) at commit %llu; %s", er->role_entries,
             er->roles_removed, (unsigned long long)db->seq,
             er->redaction_pending ? "committed; physical cleanup pending, see warning"
                                   : "removed from log, lake and memory here (SHOW ERASURE: elsewhere)");
}

/* ---- admin ------------------------------------------------------------------------- */

/* a retention as SQL writes it: its largest whole unit, or FOREVER */
static void retention_text(uint64_t us, char *out, size_t n)
{
    static const struct {
        uint64_t us;
        const char *one, *many;
    } u[] = {{86400ull * 1000000, "DAY", "DAYS"}, {3600ull * 1000000, "HOUR", "HOURS"},
             {60ull * 1000000, "MINUTE", "MINUTES"}, {1000000ull, "SECOND", "SECONDS"}};
    if (us == IMDB_RETAIN_FOREVER) {
        snprintf(out, n, "FOREVER");
        return;
    }
    for (size_t i = 0; i < sizeof u / sizeof *u; i++)
        if (us % u[i].us == 0) {
            snprintf(out, n, "%llu %s", (unsigned long long)(us / u[i].us), us / u[i].us == 1 ? u[i].one : u[i].many);
            return;
        }
    snprintf(out, n, "%llu MICROSECONDS", (unsigned long long)us); /* the C API takes any count above a second */
}

typedef struct stat_rows {
    imdb_result *r;
    imdb_err *e;
} stat_rows;

static int stat_row(void *ctx, const char *name, int64_t v) /* SHOW STATS: a row of imdb_stats_each's */
{
    stat_rows *s = ctx;
    imdb_cell *row = res_row(s->r, s->e);
    if (!row) return s->e->code;
    res_put_str(s->r, &row[0], name);
    res_put_int(s->r, &row[1], v);
    return 0;
}

static int exec_show(xctx *x, const sql_stmt *st, imdb_result *r, imdb_err *e)
{
    imdb_db *db = x->db;
    char hex[65];
    if (st->kind == ST_SHOW_RETENTION) {
        res_cols(r, 3);
        const char *nm[] = {"table", "retention", "history_from"};
        for (int i = 0; i < 3; i++) res_name(r, (uint16_t)i, nm[i]);
        for (uint32_t i = 0; i < db->nt; i++) {
            const imdb_table *t = db->t[i];
            char ret[48];
            retention_text(t->retention_us, ret, sizeof ret);
            imdb_cell *row = res_row(r, e);
            if (!row) return e->code;
            res_put_str(r, &row[0], t->s.name);
            res_put_str(r, &row[1], ret);
            res_put_int_or_null(x, t, r, &row[2], (int64_t)t->horizon); /* N1e */
        }
        return res_finish(r, e);
    }
    if (st->kind == ST_SHOW_INDEXES) {
        res_cols(r, 4);
        const char *nm[] = {"index", "table", "columns", "unique"};
        for (int i = 0; i < 4; i++) res_name(r, (uint16_t)i, nm[i]);
        for (uint32_t i = 0; i < db->nt; i++) /* a dropped table's indexes are gone with its name (1f) */
            for (uint32_t k = 0; !db->t[i]->dropped_at && k < db->t[i]->nidx; k++) {
                const imdb_table *t = db->t[i];
                const imdb_index_def *d = &t->idx[k].d;
                char cols[IMDB_MAX_INDEX_COLS * (IMDB_MAX_IDENT + 2)];
                size_t at = 0;
                for (uint8_t c = 0; c < d->ncols; c++)
                    at += (size_t)snprintf(cols + at, sizeof cols - at, "%s%s", c ? ", " : "", t->s.cols[d->cols[c]].name);
                imdb_cell *row = res_row(r, e);
                if (!row) return e->code;
                res_put_str(r, &row[0], d->name);
                res_put_str(r, &row[1], t->s.name);
                res_put_str(r, &row[2], cols);
                res_put_str(r, &row[3], d->flags & IMDB_INDEX_UNIQUE ? "yes" : "no");
            }
        snprintf(r->status, sizeof r->status, "%llu indexes", (unsigned long long)r->nrows);
        return res_finish(r, e); /* TEXT cells hold offsets until then */
    }
    if (st->kind == ST_SHOW_TABLES) {
        res_cols(r, 7); /* dropped_at (1f): the commit that dropped it, NULL while it lives; AS OF before it still reads it */
        const char *nm[] = {"table", "columns", "live_rows", "versions", "segments", "history_from", "dropped_at"};
        for (int i = 0; i < 7; i++) res_name(r, (uint16_t)i, nm[i]);
        for (uint32_t i = 0; i < db->nt; i++) {
            imdb_table *t = db->t[i];
            imdb_cell *row = res_row(r, e);
            if (!row) return e->code;
            imdb_buf cols;
            imdb_buf_init(&cols);
            for (int c = 0; c < t->s.ncols; c++) {
                const imdb_column *cd = &t->s.cols[c];
                imdb_buf_printf(&cols, "%s%s %s", c ? ", " : "", cd->name,
                                cd->type == IMDB_T_INT64                 ? imdb_int_name(cd->precision)
                                : cd->type == IMDB_T_TEXT && cd->vlen ? "VARCHAR" /* F3c */
                                : cd->type == IMDB_T_ENUM && imdb_enum_def(db, cd->eid) ? imdb_enum_def(db, cd->eid)->name /* F3g */
                                                                        : imdb_type_name(cd->type)); /* F3a */
                if (cd->type == IMDB_T_DECIMAL) imdb_buf_printf(&cols, "(%u,%u)", cd->precision, cd->scale);
                if ((cd->type == IMDB_T_TEXT && cd->vlen) || cd->type == IMDB_T_CHAR) imdb_buf_printf(&cols, "(%u)", cd->vlen); /* F3c: VARCHAR(n) */
                if ((cd->flags & IMDB_COL_PK) && t->s.npk == 1) imdb_buf_put_str(&cols, " PK");
                for (int k = 0; t->s.npk > 1 && k < t->s.npk; k++) /* F4: its place in the key */
                    if (t->s.key[k] == c) imdb_buf_printf(&cols, " PK(%d)", k + 1);
                if (cd->flags & IMDB_COL_SUBJECT) imdb_buf_put_str(&cols, " SUBJECT");
            }
            imdb_buf_put_u8(&cols, 0);
            if (imdb_buf_check(&cols, e)) {
                imdb_buf_free(&cols);
                return e->code;
            }
            res_put_str(r, &row[0], t->s.name);
            res_put_str(r, &row[1], cols.p ? (const char *)cols.p : "");
            imdb_buf_free(&cols);
            res_put_int_or_null(x, t, r, &row[2], (int64_t)t->live); /* N1e: a role's readable tables alone */
            res_put_int_or_null(x, t, r, &row[3], (int64_t)t->nver);
            res_put_int_or_null(x, t, r, &row[4], (int64_t)t->nseg);
            res_put_int_or_null(x, t, r, &row[5], (int64_t)t->horizon);
            imdb_value dv = {.type = IMDB_T_INT64, .i = (int64_t)t->dropped_at, .null = !t->dropped_at};
            res_put(r, &row[6], &dv);
        }
        return res_finish(r, e);
    }
    if (st->kind == ST_SHOW_IDENTITY) { /* the database's latest state, with the view token */
        static const char *const nm[] = {"db_id", "commit", "head", "digest", "lake_commit", "lake_manifest", "view_token"};
        res_cols(r, 7);
        for (int i = 0; i < 7; i++) res_name(r, (uint16_t)i, nm[i]);
        imdb_cell *row = res_row(r, e);
        if (!row) return e->code;
        uint8_t d[32], tok[32];
        char h[65];
        if (imdb_view_token(db, tok, e)) return e->code;
        imdb_hex(db->db_id, 16, h);
        res_put_str(r, &row[0], h);
        res_put_int(r, &row[1], (int64_t)db->seq);
        imdb_hex(db->head, 32, h);
        res_put_str(r, &row[2], h);
        imdb_state_digest(db, NULL, d);
        imdb_hex(d, 32, h);
        res_put_str(r, &row[3], h);
        res_put_int(r, &row[4], (int64_t)db->lake_seq);
        imdb_hex(db->lake_manifest, 32, h);
        res_put_str(r, &row[5], db->lake_seq ? h : "");
        imdb_hex(tok, 32, h);
        res_put_str(r, &row[6], h);
        return res_finish(r, e);
    }
    if (st->kind == ST_SHOW_STATS) { /* P1 M1: what this copy has done since its open: imdb_stats_each's rows (db.c) */
        res_cols(r, 2);
        res_name(r, 0, "name");
        res_name(r, 1, "value");
        stat_rows sr = {r, e};
        int rc = imdb_stats_each(db, stat_row, &sr, true);
        if (rc) return rc;
        snprintf(r->status, sizeof r->status, "since the open; process.* counts every database this process opened");
        return res_finish(r, e);
    }
    if (st->kind == ST_SHOW_TRANSACTIONS) { /* P1 M1: this copy's open transactions, every session's (db->txns) */
        uint64_t now = mono_ns();
        uint32_t n = 0;
        static const char *const names[7] = {"state", "isolation", "age_ms", "idle_ms", "writes", "locks", "mine"};
        res_cols(r, 7);
        for (int i = 0; i < 7; i++) res_name(r, i, names[i]);
        for (const imdb_txn *t = db->txns; t; t = t->next) {
            if (!t->open) continue;
            imdb_cell *row = res_row(r, e);
            if (!row) return e->code;
            n++;
            res_put_str(r, &row[0], t->doomed ? "doomed" : db->active == t ? "active" : t->started ? "parked" : "begun");
            res_put_str(r, &row[1], t->iso == IMDB_ISO_READ_COMMITTED ? "read committed"
                                    : t->iso == IMDB_ISO_SERIALIZABLE ? "serializable" : "snapshot"); /* E3 */
            res_put_int(r, &row[2], (int64_t)((now - t->begin_ns) / 1000000u));
            res_put_int(r, &row[3], (int64_t)((now - t->last_ns) / 1000000u));
            res_put_int(r, &row[4], (int64_t)(db->active == t ? db->ntx : t->nops));
            res_put_int(r, &row[5], (int64_t)t->nlocks);
            res_put_int(r, &row[6], t == &x->ss->txn ? 1 : 0);
        }
        snprintf(r->status, sizeof r->status, "%u open", n);
        return res_finish(r, e);
    }
    if (st->kind == ST_SHOW_MEMORY) { /* what the database holds, by kind, against its budget (db.h) */
        imdb_mem_report m;
        imdb_mem(db, &m);
        const char *kinds[] = {"versions", "rows", "indexes", "segments", "commits", "transactions", "prepared", "total"};
        const uint64_t v[] = {m.versions, m.rows, m.indexes, m.segments, m.commits, m.txns, m.prepared, m.total};
        res_cols(r, 2);
        res_name(r, 0, "kind");
        res_name(r, 1, "bytes");
        for (int i = 0; i < 8; i++) {
            imdb_cell *row = res_row(r, e);
            if (!row) return e->code;
            res_put_str(r, &row[0], kinds[i]);
            res_put_int(r, &row[1], (int64_t)v[i]);
        }
        if (m.limit && m.reserve) /* D8 #2: writes leave a query's share of the budget free */
            snprintf(r->status, sizeof r->status, "%llu bytes held, budget %llu, %llu of it kept for queries%s",
                     (unsigned long long)m.total, (unsigned long long)m.limit, (unsigned long long)m.reserve,
                     m.total + m.reserve > m.limit ? ": writes that grow are refused" : "");
        else if (m.limit)
            snprintf(r->status, sizeof r->status, "%llu bytes held, budget %llu%s", (unsigned long long)m.total,
                     (unsigned long long)m.limit, m.total > m.limit ? ": over it, writes that grow are refused" : "");
        else snprintf(r->status, sizeof r->status, "%llu bytes held, no budget", (unsigned long long)m.total);
        uint64_t held = 0, kept = 0; /* stage 3b: the versions in memory, and those every table keeps (the lake's too) */
        for (uint32_t i = 0; i < db->nt; i++) {
            const imdb_table *t = db->t[i];
            held += t->nheld;
            kept += t->nver - t->mem_first;
            for (uint32_t k = 0; k < t->nseg; k++) kept += t->seg[k]->nrows;
        }
        size_t at = strlen(r->status);
        if (db->mem_window_us == UINT64_MAX)
            snprintf(r->status + at, sizeof r->status - at, "; no memory window: %llu versions held",
                     (unsigned long long)held);
        else
            snprintf(r->status + at, sizeof r->status - at, "; memory window %llu s, floor commit %llu: %llu versions held of %llu",
                     (unsigned long long)(db->mem_window_us / 1000000), (unsigned long long)db->mem_floor,
                     (unsigned long long)held, (unsigned long long)kept);
        at = strlen(r->status); /* stage 3c-1: the lake's images in memory, and those read again since the open */
        if (m.seg_budget == UINT64_MAX)
            snprintf(r->status + at, sizeof r->status - at, "; segment images %llu bytes, every one kept",
                     (unsigned long long)m.seg_images);
        else
            snprintf(r->status + at, sizeof r->status - at, "; segment images %llu bytes, budget %llu",
                     (unsigned long long)m.seg_images, (unsigned long long)m.seg_budget);
        at = strlen(r->status);
        snprintf(r->status + at, sizeof r->status - at, "; %llu loaded since the open (%llu bytes read)",
                 (unsigned long long)m.seg_loads, (unsigned long long)m.seg_load_bytes);
        return res_finish(r, e);
    }
    if (st->kind == ST_SHOW_REPLICATION) { /* the session's last commit: what is known beyond this database */
        static const char *const kn[] = {"local only", "confirmed", "unknown", "not checked"};
        const imdb_repl_outcome *o = &x->ss->last_repl;
        res_cols(r, 5);
        res_name(r, 0, "commit");
        res_name(r, 1, "sync_replicas");
        res_name(r, 2, "confirmed");
        res_name(r, 3, "waited_ms");
        res_name(r, 4, "outcome");
        if (o->seq) {
            imdb_cell *row = res_row(r, e);
            if (!row) return e->code;
            res_put_int(r, &row[0], (int64_t)o->seq);
            res_put_int(r, &row[1], o->wanted);
            res_put_int(r, &row[2], o->confirmed);
            res_put_int(r, &row[3], o->waited_ms);
            res_put_str(r, &row[4], kn[o->kind]);
        }
        snprintf(r->status, sizeof r->status, "%s", o->seq ? "durable here in every case; outcome: what the replicas "
                                                             "acknowledged" : "no commit in this session yet");
        return res_finish(r, e);
    }
    if (st->kind == ST_SHOW_ERASURE) { /* the review's completion states, kept apart (repl.h: what each claim is) */
        uint64_t at = st->n ? st->n : db->seq;
        if (at > db->seq)
            return imdb_fail(e, IMDB_ERR_INVALID, "commit %llu is past this database's last (%llu)", (unsigned long long)at,
                             (unsigned long long)db->seq);
        imdb_replica_status *v = NULL;
        size_t n = 0;
        if (!db->replica && imdb_replicas_status(db, &v, &n, e)) return e->code;
        res_cols(r, 4);
        res_name(r, 0, "scope");
        res_name(r, 1, "state");
        res_name(r, 2, "through_commit");
        res_name(r, 3, "detail");
        imdb_cell *row = res_row(r, e);
        if (!row) {
            imdb_free(v);
            return e->code;
        }
        char d[256];
        uint64_t mine = imdb_cleanup_seq(db);
        snprintf(d, sizeof d, "%s%s%s%s%s", mine >= at ? "no file of this directory holds what an ERASE removed" : "pending:",
                 mine < at && db->needs_redaction ? " the log's redaction" : "",
                 mine < at && (db->lake_pending || db->lake_unverified) ? " the lake's rewrite" : "",
                 mine < at && db->gc_pending ? " removing old lake objects" : "",
                 mine < at && db->failed ? " (the handle failed: reopen)" : "");
        res_put_str(r, &row[0], "this database");
        res_put_str(r, &row[1], mine >= at ? "complete" : "pending");
        res_put_int(r, &row[2], (int64_t)mine);
        res_put_str(r, &row[3], d);
        uint32_t done = 0;
        for (size_t i = 0; i < n; i++) {
            const imdb_replica_status *s = &v[i];
            if (!(row = res_row(r, e))) {
                imdb_free(v);
                return e->code;
            }
            char sc[64], sess[17];
            snprintf(sc, sizeof sc, "replica %s", s->who.name);
            imdb_hex(s->ack.nonce, 8, sess);
            const char *state = "unknown";
            bool usable = s->acked && !s->incident && s->state == IMDB_REPL_SAME_HISTORY;
            if (!usable)
                snprintf(d, sizeof d, "%s", s->incident ? "refused: see SHOW REPLICAS"
                                            : s->state == IMDB_REPL_RETIRED ? "behind the retired log: seed it again"
                                            : s->acked ? "its acknowledgement is not of this history"
                                                       : "no acknowledgement received");
            else {
                state = s->ack.cleanup >= at ? "reported complete" : s->ack.seq >= at ? "reported pending" : "not reached";
                snprintf(d, sizeof d, "as it reported %lld ms ago (session %s), at commit %llu; not its state now", (long long)s->age_ms,
                         sess, (unsigned long long)s->ack.seq);
                done += s->ack.cleanup >= at;
            }
            res_put_str(r, &row[0], sc);
            res_put_str(r, &row[1], state);
            res_put_int(r, &row[2], usable ? (int64_t)s->ack.cleanup : -1);
            res_put_str(r, &row[3], d);
        }
        imdb_free(v);
        static const char *const out[][3] = {
            {"backups and copies", "not tracked", "copies made outside imagedb (backups, file system snapshots, a replica "
                                                  "restored from one) may hold the bytes"},
            {"freed disk blocks", "not guaranteed", "the file system and the device may keep freed blocks until they are "
                                                    "overwritten (crypto-shredding: deferred.md R6)"}};
        for (int i = 0; i < 2; i++) {
            if (!(row = res_row(r, e))) return e->code;
            res_put_str(r, &row[0], out[i][0]);
            res_put_str(r, &row[1], out[i][1]);
            res_put_int(r, &row[2], -1);
            res_put_str(r, &row[3], out[i][2]);
        }
        snprintf(r->status, sizeof r->status, "erasure through commit %llu: %s here; %u of %zu replicas report it complete; "
                 "backups and freed blocks are not covered", (unsigned long long)at, mine >= at ? "complete" : "pending",
                 done, n);
        return res_finish(r, e);
    }
    if (st->kind == ST_SHOW_REPLICAS) { /* each allowlisted replica's latest acknowledgement, against this history */
        /* received_utc and age_ms say when: an acknowledgement is what the replica held then (repl.h) */
        static const char *const nm[] = {"replica", "key",          "commit", "epoch",   "lag",
                                         "cleanup_commit", "received_utc", "age_ms", "session", "state"};
        static const char *const sn[] = {"no acknowledgement", "same history", "diverged", "ahead of this log",
                                         "behind the retired log: seed it again"};
        enum { NCOL = sizeof nm / sizeof *nm };
        imdb_replica_status *v;
        size_t n;
        if (imdb_replicas_status(db, &v, &n, e)) return e->code;
        res_cols(r, NCOL);
        for (int i = 0; i < NCOL; i++) res_name(r, (uint16_t)i, nm[i]);
        for (size_t i = 0; i < n; i++) {
            imdb_cell *row = res_row(r, e);
            if (!row) {
                imdb_free(v);
                return e->code;
            }
            imdb_replica_status *s = &v[i];
            char k[17], sess[17], state[128];
            imdb_hex(s->who.pub, 8, k);
            imdb_hex(s->ack.nonce, 8, sess);
            if (s->incident && s->why == IMDB_REFUSED_BACK)
                snprintf(state, sizeof state, "refused: went back to commit %llu after %llu (restored? re-enrol it with a "
                         "new key)", (unsigned long long)s->refused.seq, (unsigned long long)s->earlier);
            else if (s->incident && s->why != IMDB_REFUSED_UNKNOWN)
                snprintf(state, sizeof state, s->why == IMDB_REFUSED_AHEAD ? "refused: ahead of this log at commit %llu"
                                                                           : "refused: another history at commit %llu",
                         (unsigned long long)s->refused.seq);
            else if (s->incident) snprintf(state, sizeof state, "refused (its incident record cannot be read)");
            else snprintf(state, sizeof state, "%s", sn[s->state]);
            res_put_str(r, &row[0], s->who.name);
            res_put_str(r, &row[1], k);
            res_put_int(r, &row[2], s->acked ? (int64_t)s->ack.seq : -1);
            res_put_int(r, &row[3], s->acked ? (int64_t)s->ack.epoch : -1);
            res_put_int(r, &row[4], s->acked && s->ack.seq <= db->seq ? (int64_t)(db->seq - s->ack.seq) : -1);
            res_put_int(r, &row[5], s->acked ? (int64_t)s->ack.cleanup : -1);
            imdb_value tv = {.type = IMDB_T_TIMESTAMP, .i = s->received_ms * 1000};
            if (s->acked) res_put(r, &row[6], &tv);
            else {
                row[6].v.type = IMDB_T_TIMESTAMP;
                row[6].null = true;
            }
            res_put_int(r, &row[7], s->age_ms);
            res_put_str(r, &row[8], s->acked ? sess : "");
            res_put_str(r, &row[9], state);
        }
        imdb_free(v);
        snprintf(r->status, sizeof r->status, "%zu replicas allowlisted; this primary at commit %llu", n,
                 (unsigned long long)db->seq);
        return res_finish(r, e);
    }
    if (st->kind == ST_SHOW_LOG) {
        res_cols(r, 3);
        res_name(r, 0, "commit");
        res_name(r, 1, "time_utc");
        res_name(r, 2, "hash");
        uint64_t from = db->seq > st->n ? db->seq - st->n + 1 : 1;
        for (uint64_t s = from; s <= db->seq; s++) {
            const imdb_commit_info *ci = imdb_ci_at(db, s, e);
            if (!ci) return e->code;
            imdb_cell *row = res_row(r, e);
            if (!row) return e->code;
            res_put_int(r, &row[0], (int64_t)s);
            imdb_value tv = {.type = IMDB_T_TIMESTAMP, .i = (int64_t)ci->time_us};
            res_put(r, &row[1], &tv);
            imdb_hex(ci->hash, 32, hex);
            res_put_str(r, &row[2], hex);
        }
        return res_finish(r, e);
    }
    if (st->kind == ST_SHOW_LAKE) {
        res_cols(r, 5);
        const char *nm[] = {"table", "segments", "rows_in_segments", "memtable_rows", "manifest"};
        for (int i = 0; i < 5; i++) res_name(r, (uint16_t)i, nm[i]);
        imdb_hex(db->lake_manifest, 32, hex);
        for (uint32_t i = 0; i < db->nt; i++) {
            imdb_table *t = db->t[i];
            uint64_t rows = 0;
            for (uint32_t k = 0; k < t->nseg; k++) rows += t->seg[k]->nrows;
            imdb_cell *row = res_row(r, e);
            if (!row) return e->code;
            res_put_str(r, &row[0], t->s.name);
            res_put_int(r, &row[1], (int64_t)t->nseg);
            res_put_int(r, &row[2], (int64_t)rows);
            res_put_int(r, &row[3], (int64_t)(t->nver - t->mem_first));
            res_put_str(r, &row[4], db->lake_seq ? hex : "(none)");
        }
        snprintf(r->status, sizeof r->status, "lake snapshot at commit %llu", (unsigned long long)db->lake_seq);
        return res_finish(r, e);
    }
    if (st->kind == ST_SHOW_HISTORY) {
        imdb_table *t;
        if (read_table(x, st, st->table, &t, e)) return e->code;
        if (!t->s.npk) /* format 2, slice 2: a keyless row has no key to name it by (keyless-design 8) */
            return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "SHOW HISTORY: table %s has no PRIMARY KEY to name a row by", t->s.name);
        if (st->nkeys != t->s.npk)
            return imdb_fail(e, IMDB_ERR_INVALID, "SHOW HISTORY: table %s's PRIMARY KEY has %u columns, %u values given",
                             t->s.name, t->s.npk, st->nkeys);
        imdb_pkey key;
        for (int c = 0; c < t->s.npk; c++)
            if (bind_lit(x, &st->keys[c], &t->s.cols[t->s.key[c]], true, &key.kv[c], e)) return e->code;
        if (imdb_pkey_make(&t->s, &key, e)) return e->code;
        res_cols(r, (uint16_t)(3 + t->s.ncols));
        res_name(r, 0, "_version");
        res_name(r, 1, "_from_commit");
        res_name(r, 2, "_until_commit");
        for (int c = 0; c < t->s.ncols; c++) res_name(r, (uint16_t)(3 + c), t->s.cols[c].name);
        /* the key's chain (the versions held), and its rows only the lake holds (stage 3b: past the memory window) */
        uint64_t *head = imdb_hmap_get(&t->pk, &key.v);
        imdb_pkey_done(&key); /* the map's key: its values, key.kv, stay */
        uint64_t nch = 0;
        for (int pass = 0; pass < 2; pass++) {
            uint64_t *chain = pass ? xalloc(x, nch * sizeof *chain, e) : NULL, n = 0;
            if (pass && !chain) return e->code;
            for (uint64_t vid = head ? *head : IMDB_NONE; vid != IMDB_NONE; vid = imdb_vh(t, vid)->pk_prev, n++)
                if (pass) chain[n] = vid;
            for (uint32_t s = 0; s < t->nseg; s++) {
                imdb_segment *g = t->seg[s];
                const imdb_segimg *gi = imdb_seg_pin(t, g, e);
                if (!gi) return e->code;
                for (uint32_t i = 0; i < g->nrows; i++) {
                    if (gi->flags[i] || imdb_v_held(t, gi->vid[i])) continue;
                    bool same = true;
                    for (int c = 0; c < t->s.npk && same; c++) {
                        imdb_value v;
                        imdb_seg_get(&t->s, gi, i, t->s.key[c], &v);
                        same = imdb_value_cmp(&v, &key.kv[c]) == 0;
                    }
                    if (same && pass) chain[n] = gi->vid[i];
                    n += same;
                }
            }
            if (!pass) {
                nch = n;
                continue;
            }
            xsortc ku = {.site = 15, .c = cmp_u64};
            if (xsort(x, chain, nch, sizeof *chain, &ku, e)) return e->code; /* oldest first: vids are handed out in order */
            imdb_value vals[IMDB_MAX_COLS];
            for (uint64_t i = 0; i < nch; i++) {
                imdb_vloc at;
                int where = imdb_v_find(t, chain[i], &at, e);
                if (where < 0) return where;
                const imdb_segimg *gi = where == IMDB_VAT_LAKE ? imdb_seg_pin(t, at.g, e) : NULL;
                if (where == IMDB_VAT_LAKE && !gi) return e->code;
                if (where == IMDB_VAT_HELD && (at.v->flags & IMDB_V_PURGED)) continue;
                uint64_t begin = where == IMDB_VAT_HELD ? at.v->begin : gi->begin[at.row];
                uint64_t end = where == IMDB_VAT_HELD ? at.v->end : gi->end[at.row];
                if (fetch_row(x, t, chain[i], vals, e)) return e->code;
                imdb_cell *row = res_row(r, e);
                if (!row) return e->code;
                res_put_int(r, &row[0], (int64_t)chain[i]);
                res_put_int(r, &row[1], (int64_t)begin);
                if (end == IMDB_LIVE) res_put_str(r, &row[2], "live");
                else res_put_int(r, &row[2], (int64_t)end);
                for (int c = 0; c < t->s.ncols; c++) res_put(r, &row[3 + c], &vals[c]);
            }
        }
        return res_finish(r, e);
    }
    /* SHOW DIGEST */
    if (!st->table[0]) {
        res_cols(r, 4);
        res_name(r, 0, "scope");
        res_name(r, 1, "live_rows");
        res_name(r, 2, "at_commit");
        res_name(r, 3, "lthash_digest");
        uint64_t total = 0;
        for (uint32_t i = 0; i < db->nt; i++) {
            imdb_cell *row = res_row(r, e);
            if (!row) return e->code;
            uint8_t d[32];
            imdb_state_digest(db, db->t[i], d);
            imdb_hex(d, 32, hex);
            res_put_str(r, &row[0], db->t[i]->s.name);
            res_put_int(r, &row[1], (int64_t)db->t[i]->live);
            res_put_int(r, &row[2], (int64_t)db->seq);
            res_put_str(r, &row[3], hex);
            total += db->t[i]->live;
        }
        imdb_cell *row = res_row(r, e);
        if (!row) return e->code;
        uint8_t d[32];
        imdb_state_digest(db, NULL, d);
        imdb_hex(d, 32, hex);
        res_put_str(r, &row[0], "(database)");
        res_put_int(r, &row[1], (int64_t)total);
        res_put_int(r, &row[2], (int64_t)db->seq);
        res_put_str(r, &row[3], hex);
        return res_finish(r, e);
    }
    imdb_table *t;
    if (read_table(x, st, st->table, &t, e)) return e->code;
    qspec q;
    memset(&q, 0, sizeof q);
    q.t = t;
    if (resolve_snapshot(x, st, t, &q.snap, &q.pend, e)) return e->code;
    q.pk_pred = q.subj_pred = -1;
    key_pred_reset(&q);
    if (st->has_subject) {
        if (t->s.subject < 0) return imdb_fail(e, IMDB_ERR_INVALID, "table %s has no SUBJECT column", t->s.name);
        bpred *b = &q.p[q.np++];
        memset(b, 0, sizeof *b);
        b->col = (uint16_t)t->s.subject;
        b->type = t->s.cols[t->s.subject].type;
        b->byval = pred_byval(&t->s.cols[t->s.subject]); /* a TEXT subject: by value (F3e: byval replaced the type test) */
        b->op = CMP_EQ;
        if (bind_lit(x, &st->subject, &t->s.cols[t->s.subject], true, &b->a, e)) return e->code;
        b->lo = b->hi = b->a.i;
        q.subj_pred = 0;
    }
    /* the digest of the same rows along two independent paths */
    sink k1, k2;
    memset(&k1, 0, sizeof k1);
    memset(&k2, 0, sizeof k2);
    k1.mode = k2.mode = SINK_DIGEST;
    k1.t = k2.t = t;
    k1.e = k2.e = e;
    k1.x = k2.x = x;
    imdb_lthash_zero(&k1.digest);
    imdb_lthash_zero(&k2.digest);
    int pa = below_floor(x->db, &q) ? IMDB_PATH_ROWS : st->has_subject ? IMDB_PATH_INDEX : IMDB_PATH_STORE;
    if (run_path(x, pa, &q, &k1, e) || run_path(x, IMDB_PATH_SCAN, &q, &k2, e)) return e->code;
    res_cols(r, 5);
    res_name(r, 0, "path");
    res_name(r, 1, "rows");
    res_name(r, 2, "at_commit");
    res_name(r, 3, "lthash_digest");
    res_name(r, 4, "equal");
    bool eq = memcmp(&k1.digest, &k2.digest, sizeof k1.digest) == 0 && k1.digest_rows == k2.digest_rows;
    for (int i = 0; i < 2; i++) {
        sink *k = i ? &k2 : &k1;
        imdb_cell *row = res_row(r, e);
        if (!row) return e->code;
        uint8_t d[32];
        imdb_lthash_digest(x->db->meta.digest_alg, &k->digest, d);
        imdb_hex(d, 32, hex);
        res_put_str(r, &row[0], i ? "scan (lake segments)" : pa == IMDB_PATH_ROWS ? "rows (lake segments)" : st->has_subject ? "index (subject)" : "store");
        res_put_int(r, &row[1], (int64_t)k->digest_rows);
        res_put_int(r, &row[2], (int64_t)q.snap);
        res_put_str(r, &row[3], hex);
        res_put_str(r, &row[4], eq ? "yes" : "NO");
    }
    if (!eq) return imdb_fail(e, IMDB_ERR_VERIFY, "digest cross-check FAILED: index and scan paths disagree");
    return res_finish(r, e);
}

static int exec_verify(xctx *x, imdb_result *r, imdb_err *e)
{
    imdb_verify_report vr;
    if (imdb_verify(x->db, &vr, e)) return e->code;
    char hex[65];
    imdb_hex(vr.digest, 32, hex);
    snprintf(r->status, sizeof r->status,
             "VERIFY ok: %llu commits (chain + %llu signatures), %llu payloads re-hashed, %llu versions (%llu live, %llu erased), "
             "%llu lake segments / %llu rows re-derived from files; digest %.16s%s%s",
             (unsigned long long)vr.commits, (unsigned long long)vr.sigs_checked, (unsigned long long)vr.payload_rows_checked,
             (unsigned long long)vr.versions, (unsigned long long)vr.live, (unsigned long long)vr.stubs,
             (unsigned long long)vr.segments_checked, (unsigned long long)vr.lake_rows_checked, hex,
             vr.note[0] ? "; " : "", vr.note);
    return IMDB_OK;
}

/* ---- statement dispatch --------------------------------------------------------------- */

/* a level as written to the engine's (E3: SERIALIZABLE by docs/e3-design.md); none written: the session's default */
static uint8_t iso_of(const imdb_session *ss, int sql_iso)
{
    return sql_iso == SQL_ISO_READ_COMMITTED ? IMDB_ISO_READ_COMMITTED
           : sql_iso == SQL_ISO_SERIALIZABLE ? IMDB_ISO_SERIALIZABLE
           : sql_iso == SQL_ISO_SNAPSHOT     ? IMDB_ISO_SNAPSHOT
                                             : ss->default_iso;
}

static bool is_write(uint8_t k)
{
    return k == ST_CREATE || k == ST_INSERT || k == ST_UPDATE || k == ST_DELETE || k == ST_CREATE_INDEX ||
           k == ST_DROP_INDEX || k == ST_ALTER_RETENTION || k == ST_ALTER_TABLE || k == ST_DROP_TABLE || k == ST_COPY_FROM || /* P2 S10 */
           k == ST_CREATE_VIEW || k == ST_DROP_VIEW || /* P2 S7 */
           k == ST_CREATE_SEQUENCE || k == ST_DROP_SEQUENCE || /* F2a-2 */
           k == ST_CREATE_TYPE || k == ST_ALTER_TYPE || k == ST_DROP_TYPE || /* F3g */
           k == ST_CREATE_ROLE || k == ST_ALTER_ROLE || k == ST_DROP_ROLE || k == ST_GRANT || k == ST_REVOKE || /* L */
           k == ST_TRUNCATE; /* s94: its deletes the statement's transaction's, as a DELETE's (a replica's and a read-only
                              * open's refusal: imdb_begin's, imdb_txn_enter's) */
}

/* A read statement's workspace (P0 R2): what SET statement_memory says, else a quarter of the memory budget, at most
 * IMDB_MAX_RESULT_BYTES (the result cap before R2, which this replaces: the result is part of the workspace) */
/* P1 M1: a statement's class in SHOW STATS */
static const char *const stmt_class_name[IMDB_SC_N] = {"read", "write", "transaction", "ddl", "physical", "show", "other"};

static int stmt_class(int kind)
{
    switch (kind) {
    case ST_SELECT: return IMDB_SC_READ;
    case ST_INSERT: case ST_UPDATE: case ST_DELETE: case ST_COPY_FROM: return IMDB_SC_WRITE;
    case ST_TRUNCATE: return IMDB_SC_WRITE; /* s94: row deletes (PostgreSQL counts it DDL; here it changes no catalog) */
    case ST_VACUUM: case ST_ANALYZE: return IMDB_SC_PHYSICAL; /* s97: maintenance, as CHECKPOINT's (none here) */
    case ST_COPY_TO: return IMDB_SC_READ; /* P2 S10 */
    case ST_BEGIN: case ST_COMMIT: case ST_ROLLBACK: case ST_SAVEPOINT: case ST_ROLLBACK_TO: case ST_RELEASE:
    case ST_SET_TXN: return IMDB_SC_TXN;
    case ST_CREATE: case ST_CREATE_INDEX: case ST_DROP_INDEX: case ST_DROP_TABLE: case ST_ALTER_RETENTION: case ST_ALTER_TABLE:
    case ST_CREATE_VIEW: case ST_DROP_VIEW: /* P2 S7 */
    case ST_CREATE_ROLE: case ST_ALTER_ROLE: case ST_DROP_ROLE: case ST_GRANT: case ST_REVOKE: /* L */
        return IMDB_SC_DDL;
    case ST_CHECKPOINT: case ST_COMPACT: case ST_ERASE_SUBJECT: case ST_ERASE_WHERE: case ST_ERASE_ROLE: case ST_VERIFY:
        return IMDB_SC_PHYSICAL;
    case ST_SHOW_TABLES: case ST_SHOW_DIGEST: case ST_SHOW_HISTORY: case ST_SHOW_LOG: case ST_SHOW_LAKE:
    case ST_SHOW_IDENTITY: case ST_SHOW_REPLICAS: case ST_SHOW_REPLICATION: case ST_SHOW_ERASURE: case ST_SHOW_MEMORY:
    case ST_SHOW_INDEXES: case ST_SHOW_RETENTION: case ST_SHOW_STATS: case ST_SHOW_TRANSACTIONS: case ST_EXPLAIN:
    case ST_SHOW_PREPARED: /* P2 S9 */
    case ST_SHOW_TIMEZONE: /* P2 */
    case ST_SHOW_VAR: /* N2a slice 3a */
    case ST_SHOW_VIEWS: /* P2 S7 */
    case ST_SHOW_ROLES: case ST_SHOW_GRANTS: /* L */
        return IMDB_SC_SHOW;
    default: return IMDB_SC_OTHER;
    }
}

static uint64_t workspace_of(const imdb_session *ss)
{
    if (ss->stmt_memory) return ss->stmt_memory;
    return imdb_query_share(ss->db->mem_limit); /* D8 #2: the share the budget keeps from writes (db.h) */
}

/* ---- P2 S9: prepared statements ---------------------------------------------------------------------------- */

/* a session's prepared statement: its name, its text (x->sql points into it when it runs), its parse, made once (no
 * run writes into a sql_stmt), the types its PREPARE declared, its runs, and what it holds (the heap counter's growth
 * while it was made) */
typedef struct prep_entry {
    char name[IMDB_MAX_IDENT + 1];
    char *sql;
    size_t len;
    sql_stmt *st;
    sql_ptype *ptypes;
    uint16_t nptype;
    uint64_t uses, bytes;
} prep_entry;

struct imdb_prep_set {
    prep_entry e[IMDB_MAX_PREPARED];
    uint16_t n;
    uint64_t bytes;
};

static prep_entry *prep_find(const imdb_session *ss, const char *name)
{
    for (uint16_t i = 0; ss->prep && i < ss->prep->n; i++)
        if (!strcmp(ss->prep->e[i].name, name)) return &ss->prep->e[i];
    return NULL;
}

static void prep_free(prep_entry *p)
{
    if (p->st) {
        imdb_sql_stmt_free(p->st);
        imdb_free(p->st);
    }
    imdb_free(p->sql);
    imdb_free(p->ptypes);
    memset(p, 0, sizeof *p);
}

/* entry i gone, the last in its place (SHOW PREPARED sorts by name) */
static void prep_drop(imdb_session *ss, uint16_t i)
{
    struct imdb_prep_set *s = ss->prep;
    s->bytes -= s->e[i].bytes;
    ss->db->prep_bytes -= s->e[i].bytes;
    prep_free(&s->e[i]);
    if (i + 1 < s->n) {
        s->e[i] = s->e[s->n - 1];
        memset(&s->e[s->n - 1], 0, sizeof s->e[0]);
    }
    s->n--;
}

static void prep_all_free(imdb_session *ss)
{
    if (!ss->prep) return;
    while (ss->prep->n) prep_drop(ss, (uint16_t)(ss->prep->n - 1));
    ss->db->prep_bytes -= sizeof *ss->prep; /* the set itself (N2a: ~60 KiB at 512; SHOW MEMORY's prepared, the budget) */
    imdb_free(ss->prep);
    ss->prep = NULL;
}

/* name's statement made: its text copied and parsed once; its kind one a run may take (a query, INSERT, UPDATE or
 * DELETE: PREPARE, EXECUTE, DEALLOCATE, a transaction's control and what commits on its own are not); what it holds
 * counted against the session's bound and the memory budget (the database's own memory, which a session's is not) */
static int prep_add(imdb_session *ss, const char *name, const char *sql, size_t len, const sql_ptype *ptypes,
                    uint16_t nptype, imdb_err *e)
{
    if (prep_find(ss, name))
        return imdb_fail(e, IMDB_ERR_INVALID, "a statement named %s is prepared already: DEALLOCATE it first", name);
    if (!ss->prep) { /* the set: in the database's prepared total (SHOW MEMORY, the budget), never in a role's cap (a cap as low
                     * as 64 KiB would hold almost nothing beside it) */
        if (!(ss->prep = imdb_alloc(sizeof *ss->prep, e))) return e->code;
        ss->db->prep_bytes += sizeof *ss->prep;
    }
    if (ss->prep->n >= IMDB_MAX_PREPARED)
        return imdb_fail(e, IMDB_ERR_LIMIT, "a session prepares at most %u statements: DEALLOCATE one", IMDB_MAX_PREPARED);
    /* N1e stage two: a role's session holds at most its cap (the server's --role-prepared-bytes: a role's share) */
    uint64_t pmax = imdb_cap_eff(ss->db, ss->enforce ? &ss->caps : NULL, ss->role, IMDB_MAX_PREPARED_BYTES, ss->caps.prep_bytes);
    if (len > pmax) return imdb_fail(e, IMDB_ERR_LIMIT, "a statement of more than %llu bytes to prepare", (unsigned long long)pmax);
    uint64_t heap0 = imdb_heap_bytes();
    prep_entry *p = &ss->prep->e[ss->prep->n];
    memset(p, 0, sizeof *p);
    int rc = IMDB_OK;
    if (!(p->sql = imdb_alloc(len + 1, e)) || !(p->st = imdb_alloc(sizeof *p->st, e))) rc = e->code;
    if (!rc) {
        memcpy(p->sql, sql, len);
        p->len = len;
        if ((rc = imdb_sql_parse(p->sql, p->len, p->st, e))) {
            imdb_free(p->st);
            p->st = NULL;
        }
    }
    if (!rc && p->st->kind != ST_SELECT && p->st->kind != ST_INSERT && p->st->kind != ST_UPDATE && p->st->kind != ST_DELETE)
        rc = imdb_fail(e, IMDB_ERR_INVALID, "PREPARE takes a query, INSERT, UPDATE or DELETE");
    if (!rc && nptype) {
        if (!(p->ptypes = imdb_alloc_array(nptype, sizeof *p->ptypes, e))) rc = e->code;
        else memcpy(p->ptypes, ptypes, nptype * sizeof *ptypes), p->nptype = nptype;
    }
    uint64_t bytes = imdb_heap_bytes() - heap0;
    if (!rc && ss->prep->bytes + bytes > pmax)
        rc = imdb_fail(e, IMDB_ERR_LIMIT, "a session's prepared statements hold at most %llu bytes: DEALLOCATE one",
                       (unsigned long long)pmax);
    if (!rc && ss->db->mem_limit) { /* every session's prepared statements are in the total: imdb_mem's prepared */
        imdb_mem_report mr;
        imdb_mem(ss->db, &mr);
        if (mr.total + bytes > ss->db->mem_limit)
            rc = imdb_fail(e, IMDB_ERR_LIMIT, "memory budget: PREPARE %s would hold %llu bytes more (%llu held, budget %llu)",
                           name, (unsigned long long)bytes, (unsigned long long)mr.total, (unsigned long long)ss->db->mem_limit);
    }
    if (rc) {
        prep_free(p);
        return rc;
    }
    snprintf(p->name, sizeof p->name, "%s", name);
    p->bytes = bytes;
    ss->prep->bytes += bytes;
    ss->db->prep_bytes += bytes;
    ss->prep->n++;
    return IMDB_OK;
}

static int exec_prepare(imdb_session *ss, const sql_stmt *st, const char *sql, imdb_result *r, imdb_err *e)
{
    if (prep_add(ss, st->prep_name, sql + st->body_off, st->body_len, st->ptypes, st->nptype, e)) return e->code;
    snprintf(r->status, sizeof r->status, "PREPARE");
    return IMDB_OK;
}

static int exec_deallocate(imdb_session *ss, const sql_stmt *st, imdb_result *r, imdb_err *e)
{
    if (st->prep_all) {
        while (ss->prep && ss->prep->n) prep_drop(ss, (uint16_t)(ss->prep->n - 1));
    } else {
        prep_entry *p = prep_find(ss, st->prep_name);
        if (!p) return imdb_fail(e, IMDB_ERR_NOTFOUND, "no prepared statement %s", st->prep_name);
        prep_drop(ss, (uint16_t)(p - ss->prep->e));
    }
    snprintf(r->status, sizeof r->status, "DEALLOCATE%s", st->prep_all ? " ALL" : "");
    if (st->prep_all) snprintf(r->verb, sizeof r->verb, "DEALLOCATE ALL"); /* N2a: PostgreSQL's tag */
    return IMDB_OK;
}

/* s107 (PostgreSQL's DISCARD): ALL outside a block alone (PostgreSQL's 25001): every setting its start value, every prepared
 * statement deallocated (the v3 front end's too: a portal of one is refused 26000 after, as DEALLOCATE ALL's), the sequences'
 * currval and lastval forgotten; SEQUENCES the last alone; PLANS and TEMP nothing (imagedb keeps no plan and has no temporary
 * table) */
static int exec_discard(imdb_session *ss, const sql_stmt *st, bool txn, imdb_result *r, imdb_err *e)
{
    static const char *const what[] = {"ALL", "PLANS", "SEQUENCES", "TEMP"};
    if (st->discard > 3) return imdb_fail(e, IMDB_ERR_STATE, "a DISCARD of no kind");
    if (st->discard == 0 && txn) return imdb_fail(e, IMDB_ERR_STATE, "DISCARD ALL cannot run inside a transaction block");
    if (st->discard == 0) {
        gset g0;
        gset_take(ss, &g0);
        for (int k = 0; k < G__N; k++) gset_put(ss, &ss->start, k);
        zone_release(ss, g0.zone_own);
        while (ss->prep && ss->prep->n) prep_drop(ss, (uint16_t)(ss->prep->n - 1));
    }
    if (st->discard == 0 || st->discard == 2) ss->nseqcur = 0, ss->has_lastval = false;
    snprintf(r->status, sizeof r->status, "DISCARD %s", what[st->discard]);
    snprintf(r->verb, sizeof r->verb, "DISCARD %s", what[st->discard]);
    return IMDB_OK;
}

/* SHOW PREPARED: the session's, by name: its declared types, its text (as written, if it is UTF-8), its runs */
/* P2: SHOW TIME ZONE: the session's zone as SET */
static int exec_show_timezone(const imdb_session *ss, imdb_result *r, imdb_err *e)
{
    res_cols(r, 1);
    res_name(r, 0, "TimeZone");
    imdb_cell *row = res_row(r, e);
    if (!row) return e->code;
    res_put_str(r, &row[0], ss->zone_name[0] ? ss->zone_name : "UTC");
    return res_finish(r, e);
}

/* N2a slice 3a: a time setting in PostgreSQL's text, the largest unit holding it whole (SHOW statement_timeout: 0, 1500ms,
 * 30s, 90s, 1min; PostgreSQL 14's answers, pgro-pg.out) */
static void ms_text(char *o, size_t n, uint64_t ms)
{
    static const struct { uint64_t u; const char *s; } un[] = {{86400000u, "d"}, {3600000u, "h"}, {60000u, "min"},
                                                               {1000u, "s"}, {1u, "ms"}};
    if (!ms) {
        snprintf(o, n, "0");
        return;
    }
    for (size_t i = 0; i < sizeof un / sizeof un[0]; i++)
        if (ms % un[i].u == 0) {
            snprintf(o, n, "%llu%s", (unsigned long long)(ms / un[i].u), un[i].s);
            return;
        }
}

/* slice 3a: a level by PostgreSQL's four names, each true of imagedb's behaviour (SNAPSHOT is PostgreSQL's REPEATABLE READ:
 * snapshot isolation; READ UNCOMMITTED as PostgreSQL's, READ COMMITTED's behaviour under its own name) */
static const char *iso_name(uint8_t iso, bool unc)
{
    return iso == IMDB_ISO_SERIALIZABLE ? "serializable"
           : iso == IMDB_ISO_SNAPSHOT   ? "repeatable read"
           : unc                        ? "read uncommitted"
                                        : "read committed";
}

/* N2a slice 3a: SHOW name, PostgreSQL's (one row, one TEXT column named by the setting's own spelling): the names SET takes
 * (the session's values; a time in PostgreSQL's units), the block's modes, and the fixed ones a PostgreSQL client reads,
 * as the front end's ParameterStatus states them (t_server ties the two); a name imagedb has not: 42704 */
static const char *show_var(const imdb_session *ss, const char *n, const char **colp, char *buf, size_t bufn)
{
    const char *col = NULL, *v = NULL;
    bool ro = ro_now(ss);
    uint8_t iso = ss->txn.open ? ss->txn.iso : ss->default_iso;
    bool unc = ss->txn.open ? ss->txn.iso_unc : ss->default_iso_unc;
    /* a role's statement runs held to the server's caps (imdb_cap_eff, read at each statement): SHOW says what it runs
     * under, never a session's 0 its cap replaces (the advisor's 19:4x) */
    const imdb_caps *cp = ss->enforce ? &ss->caps : NULL;
#define SV(name, val) else if (!strcasecmp(n, name)) col = name, v = (val)
#define SN(name, fmt, x) else if (!strcasecmp(n, name)) col = name, snprintf(buf, bufn, fmt, x), v = buf
#define ST(name, ms) else if (!strcasecmp(n, name)) col = name, ms_text(buf, bufn, ms), v = buf
    if (0) {}
    SV("transaction_isolation", iso_name(iso, unc));
    SV("transaction_read_only", ro || ss->db->replica || ss->db->read_only ? "on" : "off"); /* a copy that cannot write too */
    SV("default_transaction_isolation", iso_name(ss->default_iso, ss->default_iso_unc));
    SV("default_transaction_read_only", ss->default_ro ? "on" : "off");
    ST("statement_timeout", imdb_cap_eff(ss->db, cp, ss->role, ss->stmt_timeout_ms, ss->caps.stmt_ms));
    ST("transaction_timeout", ss->txn_timeout_ms);
    ST("idle_in_transaction_timeout", ss->idle_timeout_ms);
    SN("statement_memory", "%llu", (unsigned long long)ss->stmt_memory);
    SN("statement_row_limit", "%llu", (unsigned long long)imdb_cap_eff(ss->db, cp, ss->role, ss->row_limit, ss->caps.row_limit));
    SN("slow_statement_ms", "%u", ss->slow_ms);
    SN("sync_replicas", "%u", ss->sync_replicas);
    SN("sync_timeout_ms", "%u", ss->sync_wait_ms);
    SN("min_commit", "%llu", (unsigned long long)ss->min_commit);
    SV("cross_check", ss->cross_check ? "on" : "off");
    SV("identity", ss->show_identity ? "on" : "off");
    SV("access_path", ss->access_path == IMDB_PATH_INDEX     ? "index"
                      : ss->access_path == IMDB_PATH_SCAN    ? "scan"
                      : ss->access_path == IMDB_PATH_STORE   ? "store"
                      : ss->access_path == IMDB_PATH_ORDERED ? "ordered"
                                                             : "auto");
    SV("join_plan", ss->join_plan == IMDB_JOIN_HASH ? "hash" : ss->join_plan == IMDB_JOIN_INDEX ? "index" : "auto");
    SV("server_version", "14.0 (imagedb)");
    SV("server_version_num", "140000");
    SV("server_encoding", "UTF8");
    SV("client_encoding", "UTF8");
    SV("DateStyle", ss->dsorder == 1 ? "ISO, DMY" : ss->dsorder == 2 ? "ISO, YMD" : "ISO, MDY"); /* slice 3b: SET's */
    SV("IntervalStyle", "postgres");
    SV("application_name", ss->app_name); /* slice 3b */
    SN("extra_float_digits", "%u", (unsigned)(ss->efd ? ss->efd : 1));
    SV("integer_datetimes", "on");
    SV("standard_conforming_strings", "on");
    SN("max_identifier_length", "%u", (unsigned)IMDB_MAX_IDENT);
    SN("max_index_keys", "%u", (unsigned)IMDB_PG_MAX_INDEX_KEYS); /* D42 #6 (arrays A1): pg_settings' row too */
    SV("is_superuser", !ss->enforce || imdb_role_superuser(&ss->db->rc, ss->role) ? "on" : "off");
    SV("in_hot_standby", ss->db->replica ? "on" : "off"); /* a replica's handle (the server refuses one: its startup's off) */
    else { /* s109: a passive setting: its value, PostgreSQL's default while unset */
        int q = pas_find(n);
        if (q >= 0) {
            const char *pv = ss->pas[q][0] ? ss->pas[q] : pas_def[q].dflt;
            col = pas_def[q].name;
            if (pas_def[q].kind == 3) ms_text(buf, bufn, strtoull(pv, NULL, 10)), v = buf;
            else v = pv;
        }
    }
#undef SV
#undef SN
#undef ST
    *colp = col;
    return v;
}

static int exec_show_var(const imdb_session *ss, const sql_stmt *st, imdb_result *r, imdb_err *e)
{
    const char *col = NULL;
    char buf[64];
    const char *v = show_var(ss, st->set_name, &col, buf, sizeof buf);
    if (!v) return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_OBJECT, "unrecognized configuration parameter \"%s\"", st->set_name);
    res_cols(r, 1);
    res_name(r, 0, col);
    imdb_cell *row = res_row(r, e);
    if (!row) return e->code;
    res_put_str(r, &row[0], v);
    return res_finish(r, e);
}

/* D42 #6 (arrays A1): pg_settings' rows (imdb_info_build's columns, c_pgsettings: PostgreSQL 14's but enumvals), the
 * settings pgjdbc's texts read (getImportedKeys' max_index_keys, getDefaultTransactionIsolation's
 * default_transaction_isolation), by name. Each setting is SHOW's (show_var: one function, so the two never disagree), its
 * reset_val the session's start value (RESET's); every other column PostgreSQL 14.24's for that row (recorded,
 * .work/scratch/arrays/pg14.out) but boot_val, imagedb's built-in value (snapshot isolation's "repeatable read" where
 * PostgreSQL's is "read committed"); source "default" while the value is the boot value, else "session" (imagedb keeps no
 * value's source: PostgreSQL says "client" for a startup packet's). PostgreSQL's other settings are not rows here: SHOW
 * answers imagedb's (a later step lists them, with PostgreSQL's descriptions) */
int imdb_pg_settings_rows(const imdb_session *ss, imdb_result *r, imdb_err *e)
{
    static const struct {
        const char *name, *category, *desc, *context, *vartype;
        bool fixed; /* max_index_keys: its value its bounds, boot and reset (an internal setting) */
    } k[] = {{"default_transaction_isolation", "Client Connection Defaults / Statement Behavior",
              "Sets the transaction isolation level of each new transaction.", "user", "enum", false},
             {"max_index_keys", "Preset Options", "Shows the maximum number of index keys.", "internal", "integer", true}};
    char num[16];
    snprintf(num, sizeof num, "%u", (unsigned)IMDB_PG_MAX_INDEX_KEYS);
    for (size_t i = 0; i < sizeof k / sizeof *k; i++) {
        const char *col = NULL;
        char buf[64];
        const char *v = show_var(ss, k[i].name, &col, buf, sizeof buf);
        if (!v) return imdb_fail(e, IMDB_ERR_STATE, "pg_settings: SHOW knows no %s", k[i].name);
        bool fixed = k[i].fixed;
        const char *boot = fixed ? num : iso_name(IMDB_ISO_SNAPSHOT, false);
        const char *reset = fixed ? num
                            : iso_name(ss->start_taken ? ss->start.default_iso : ss->default_iso,
                                       ss->start_taken ? ss->start.default_iso_unc : ss->default_iso_unc);
        imdb_cell *row = res_row(r, e);
        if (!row) return e->code;
        imdb_value nul = {.type = IMDB_T_TEXT, .null = true};
        res_put_str(r, &row[0], k[i].name);
        res_put_str(r, &row[1], v);
        res_put(r, &row[2], &nul); /* unit: neither has one */
        res_put_str(r, &row[3], k[i].category);
        res_put_str(r, &row[4], k[i].desc);
        res_put(r, &row[5], &nul); /* extra_desc */
        res_put_str(r, &row[6], k[i].context);
        res_put_str(r, &row[7], k[i].vartype);
        res_put_str(r, &row[8], strcmp(v, boot) ? "session" : "default");
        if (fixed) res_put_str(r, &row[9], num), res_put_str(r, &row[10], num); /* min_val, max_val: an integer's alone */
        else res_put(r, &row[9], &nul), res_put(r, &row[10], &nul);
        res_put_str(r, &row[11], boot);
        res_put_str(r, &row[12], reset);
        res_put(r, &row[13], &nul); /* sourcefile */
        imdb_value nl = {.type = IMDB_T_INT64, .null = true}, f = {.type = IMDB_T_BOOL};
        res_put(r, &row[14], &nl); /* sourceline */
        res_put(r, &row[15], &f); /* pending_restart */
    }
    return IMDB_OK;
}

static int exec_show_prepared(const imdb_session *ss, imdb_result *r, imdb_err *e)
{
    res_cols(r, 4);
    res_name(r, 0, "name");
    res_name(r, 1, "parameters");
    res_name(r, 2, "statement");
    res_name(r, 3, "uses");
    uint16_t n = ss->prep ? ss->prep->n : 0, ord[IMDB_MAX_PREPARED];
    for (uint16_t i = 0; i < n; i++) {
        uint16_t j = i;
        for (; j && strcmp(ss->prep->e[ord[j - 1]].name, ss->prep->e[i].name) > 0; j--) ord[j] = ord[j - 1];
        ord[j] = i;
    }
    for (uint16_t i = 0; i < n; i++) {
        const prep_entry *p = &ss->prep->e[ord[i]];
        imdb_cell *row = res_row(r, e);
        if (!row) return e->code;
        char ty[IMDB_MAX_PARAMS * 16];
        size_t k = 0;
        ty[0] = 0;
        for (uint16_t a = 0; a < p->nptype && k + 24 < sizeof ty; a++) {
            const sql_ptype *pt = &p->ptypes[a];
            k += (size_t)(pt->type == IMDB_T_DECIMAL
                              ? snprintf(ty + k, sizeof ty - k, "%sDECIMAL(%u,%u)", a ? ", " : "", pt->precision, pt->scale)
                              : snprintf(ty + k, sizeof ty - k, "%s%s", a ? ", " : "",
                                         !pt->type ? "unknown" /* N2a: imdb_prepare_ex's type 0 */
                                         : pt->type == IMDB_T_INT64 ? imdb_int_name(pt->precision)
                                         : pt->type == IMDB_T_ENUM ? pt->tname : imdb_type_name(pt->type)));
        }
        size_t bad;
        res_put_str(r, &row[0], p->name);
        res_put_str(r, &row[1], ty);
        res_put_str(r, &row[2], imdb_utf8_valid((const uint8_t *)p->sql, p->len, &bad) && !memchr(p->sql, 0, p->len)
                                    ? p->sql : "(its text is not UTF-8)");
        res_put(r, &row[3], &(imdb_value){.type = IMDB_T_INT64, .i = (int64_t)p->uses});
    }
    return res_finish(r, e);
}

/* P2 S9: a statement parsed once: freed here when owned (one written out), never when it is a prepared one (the
 * session's, which no run writes into) */
static void stmt_drop(sql_stmt *st, bool owned)
{
    if (!owned) return;
    imdb_sql_stmt_free(st);
    imdb_free(st);
}

/* one statement, parsed, run: sql its text (x->sql and its literals point into it); pname its prepared name (P2 S9) */
/* group commit: the kinds that may run with a group pending without syncing it first (reads and row writes, whose
 * checks tick the age bound; transaction control; SET, PREPARE, DEALLOCATE, EXPLAIN; the cheap SHOWs); every other
 * kind syncs it at its start */
static bool group_neutral(int kind)
{
    switch (kind) {
    case ST_INSERT: case ST_UPDATE: case ST_DELETE: case ST_SELECT: case ST_COPY_FROM: case ST_COPY_TO:
    case ST_BEGIN: case ST_COMMIT: case ST_ROLLBACK: case ST_SAVEPOINT: case ST_ROLLBACK_TO: case ST_RELEASE:
    case ST_SET: case ST_SET_TXN: case ST_EMPTY: case ST_PREPARE: case ST_EXECUTE: case ST_DEALLOCATE: case ST_EXPLAIN:
    case ST_SHOW_STATS: case ST_SHOW_TRANSACTIONS: case ST_SHOW_PREPARED: case ST_SHOW_TIMEZONE: case ST_SHOW_VAR:
    case ST_SET_SESSCHAR: /* N2a slice 3a */
    case ST_VACUUM: case ST_ANALYZE: /* s97: nothing logged, nothing synced */
    case ST_DISCARD: /* s107 */
        return true;
    default:
        return false;
    }
}

/* N2a: a statement kind's command tag, as SQL (and PostgreSQL's CommandComplete) names it: every kind below ST__END one
 * (t_pgfe walks them) */
const char *imdb_stmt_verb(int kind)
{
    switch (kind) {
    case ST_CREATE: return "CREATE TABLE";
    case ST_INSERT: return "INSERT";
    case ST_UPDATE: return "UPDATE";
    case ST_DELETE: return "DELETE";
    case ST_SELECT: return "SELECT";
    case ST_BEGIN: return "BEGIN";
    case ST_COMMIT: return "COMMIT";
    case ST_ROLLBACK: case ST_ROLLBACK_TO: return "ROLLBACK";
    case ST_CHECKPOINT: return "CHECKPOINT";
    case ST_COMPACT: return "COMPACT";
    case ST_ERASE_SUBJECT: case ST_ERASE_WHERE: case ST_ERASE_ROLE: return "ERASE";
    case ST_VERIFY: return "VERIFY";
    case ST_SHOW_TABLES: case ST_SHOW_DIGEST: case ST_SHOW_HISTORY: case ST_SHOW_LOG: case ST_SHOW_LAKE: case ST_SHOW_IDENTITY:
    case ST_SHOW_REPLICAS: case ST_SHOW_REPLICATION: case ST_SHOW_ERASURE: case ST_SHOW_MEMORY: case ST_SHOW_INDEXES:
    case ST_SHOW_RETENTION: case ST_SHOW_STATS: case ST_SHOW_TRANSACTIONS: case ST_SHOW_PREPARED: case ST_SHOW_VIEWS:
    case ST_SHOW_TIMEZONE: case ST_SHOW_ROLES: case ST_SHOW_GRANTS: case ST_SHOW_VAR: return "SHOW";
    case ST_SET: case ST_SET_TXN: case ST_SET_SESSCHAR: return "SET";
    case ST_EMPTY: return "";
    case ST_SAVEPOINT: return "SAVEPOINT";
    case ST_RELEASE: return "RELEASE";
    case ST_CREATE_INDEX: return "CREATE INDEX";
    case ST_DROP_INDEX: return "DROP INDEX";
    case ST_DROP_TABLE: return "DROP TABLE";
    case ST_ALTER_RETENTION: case ST_ALTER_TABLE: return "ALTER TABLE";
    case ST_EXPLAIN: return "EXPLAIN";
    case ST_PREPARE: return "PREPARE";
    case ST_EXECUTE: return "EXECUTE"; /* a run reports its prepared statement's own */
    case ST_DEALLOCATE: return "DEALLOCATE";
    case ST_COPY_FROM: case ST_COPY_TO: return "COPY";
    case ST_CREATE_VIEW: return "CREATE VIEW";
    case ST_DROP_VIEW: return "DROP VIEW";
    case ST_CREATE_SEQUENCE: return "CREATE SEQUENCE";
    case ST_DROP_SEQUENCE: return "DROP SEQUENCE";
    case ST_CREATE_TYPE: return "CREATE TYPE";
    case ST_ALTER_TYPE: return "ALTER TYPE";
    case ST_DROP_TYPE: return "DROP TYPE";
    case ST_CREATE_ROLE: return "CREATE ROLE";
    case ST_ALTER_ROLE: return "ALTER ROLE";
    case ST_DROP_ROLE: return "DROP ROLE";
    case ST_GRANT: return "GRANT";
    case ST_REVOKE: return "REVOKE";
    case ST_TRUNCATE: return "TRUNCATE TABLE"; /* s94: PostgreSQL's tag (no count: pgfe_tag prints the verb alone) */
    case ST_VACUUM: return "VACUUM"; /* s97: PostgreSQL's tags */
    case ST_DISCARD: return "DISCARD"; /* s107: its run sets the whole tag (DISCARD ALL) */
    case ST_ANALYZE: return "ANALYZE";
    default: return NULL;
    }
}

static int exec_stmt_core(imdb_session *ss, sql_stmt *st, bool owned, const char *sql, size_t len, const imdb_value *params,
                          uint32_t nparams, const char *pname, imdb_result *r, imdb_err *e);

/* s102 (D40 #15): a statement, and its block's settings after it: a block that ended any way but its own COMMIT (a ROLLBACK,
 * an aborted block's COMMIT, a failed or expired one) undone, PostgreSQL's abort, and one its COMMIT ended by the commit rule; before it, one an embedded caller ended
 * through the engine's API */
static int exec_stmt_body(imdb_session *ss, sql_stmt *st, bool owned, const char *sql, size_t len, const imdb_value *params,
                          uint32_t nparams, const char *pname, imdb_result *r, imdb_err *e)
{
    if (!ss->start_taken) gset_take(ss, &ss->start), ss->start_taken = true; /* s107: its reset values */
    if (ss->gs && !ss->txn.open) guc_end(ss, ss->gs->committed);
    int rc = exec_stmt_core(ss, st, owned, sql, len, params, nparams, pname, r, e);
    if (ss->gs && !ss->txn.open) guc_end(ss, ss->gs->committed); /* after its COMMIT's replica wait, which a SET LOCAL may set */
    return rc;
}

static int exec_stmt_core(imdb_session *ss, sql_stmt *st, bool owned, const char *sql, size_t len, const imdb_value *params,
                          uint32_t nparams, const char *pname, imdb_result *r, imdb_err *e)
{
    int rc = IMDB_OK;
    { /* N2a: its command tag */
        const char *v = imdb_stmt_verb(st->kind);
        snprintf(r->verb, sizeof r->verb, "%s", v ? v : "");
    }
    if (nparams > IMDB_MAX_PARAMS) {
        stmt_drop(st, owned);
        return imdb_fail(e, IMDB_ERR_LIMIT, "too many parameters");
    }
    /* group commit: a group older than its bound made durable before this statement runs, so no commit's answer waits
     * for another session's statement (the advisor's 12:46 review; xcheck does the same every TICK_ROWS rows); before
     * a kind that works long before any row or synced append (DDL, an index's build, CHECKPOINT, COMPACT, ERASE,
     * VERIFY, the heavier SHOWs) whatever its age (the advisor's 14:18 review) */
    if (ss->db->group_last && (rc = group_neutral(st->kind) ? imdb_group_tick(ss->db, imdb_group_age_us(), e)
                                                            : imdb_group_sync(ss->db, e))) {
        stmt_drop(st, owned);
        return rc;
    }
    xctx x = {.ss = ss, .db = ss->db, .sql = sql, .params = params, .nparams = nparams, .st = st, .row_limit = ss->row_limit};
    if (pname) { /* format 2: its declared types (a TEXT $n beside a CHAR compares as text) */
        const prep_entry *pp = prep_find(ss, pname);
        if (pp) x.pdecl = pp->ptypes, x.npdecl = pp->nptype;
    }
    ss->corr_runs = ss->corr_hits = 0; /* P2 S4b */
    x.env.check = xenv_check; /* P2 S1 */
    x.env.subq = xenv_subq; /* P2 S4b */
    x.env.ctx = &x;
    x.env.arena = &x.arena;
    x.env.zone = ss->zone; /* P2 */
    x.env.now_us = ss->txn.open ? ss->txn.begin_us : imdb_now_us(); /* F2a: the transaction's start, or this statement's */
    x.env.has_now = true;
    x.env.seqfn = xenv_seqfn; /* F2a-2 */
    x.env.catfn = xenv_catfn; /* D42 #6 (arrays A5): pg_get_indexdef */
    x.noxc = st->seq_write || st->rand_call; /* F3d: gen_random_uuid draws at each call: one plan */
    x.env.zone_get = xenv_zone;
    x.env.edb = ss->db; /* F3g */
    imdb_db *db = ss->db;
    uint64_t seq_before = db->seq;
    bool ro_prev = db->ro_stmt; /* N2a slice 3a: the backstop's, put back at the switch's end and at done */
    if (db->failed) {
        /* in-memory state may be half-installed: no answers until reopen + replay */
        stmt_drop(st, owned);
        imdb_stats_tick(db, !db->stats_said_failed); /* P1 M1: a monitor learns the handle failed */
        imdb_event_failed(db, db->warning); /* P1 M2: the failure's event, if no statement logged it */
        return imdb_fail(e, IMDB_ERR_STATE, "database is in a failed state; reopen it to recover");
    }
    if ((db->pending_auth || db->lake_unverified) && st->kind != ST_VERIFY) {
        stmt_drop(st, owned);
        return imdb_fail(e, IMDB_ERR_STATE,
                         "replica has unauthorised redactions or an unverified lake; resume apply before querying");
    }
    /* N2a slice 3a: a kind a read-only transaction refuses (imdb_ro_kind_need), before Gate A (PostgreSQL's order: 25006,
     * then 42501) and before a DDL's "commits on its own"; an aborted block's own refusal (25P02) first */
    if (ro_now(ss) && !(ss->txn.open && ss->txn.err_abort)) {
        int k = imdb_ro_kind_need(st->kind);
        if (k == IMDB_RO_TAKEN && st->kind == ST_COMPACT && st->has_purge) k = IMDB_RO_REFUSED; /* AS OF's answers change */
        if (k < 0 || k == IMDB_RO_REFUSED) {
            const char *v = st->kind == ST_COMPACT ? "COMPACT ... PURGE BEFORE" : imdb_stmt_verb(st->kind);
            rc = imdb_fail(e, IMDB_ERR_READ_ONLY, "cannot execute %s in a read-only transaction", v && *v ? v : "it");
            stmt_drop(st, owned);
            return rc;
        }
    }
    ss->priv_gate = 0, ss->priv_rel = 0; /* N1e stage two: a refusal's gate and relation (priv_note) */
    if (ss->enforce && (rc = gate_kind(ss, st, e))) { /* N1e: Gate A, before anything of the statement runs */
        if (rc == IMDB_ERR_PRIVILEGE) priv_note(ss, sql, len);
        stmt_drop(st, owned);
        return rc;
    }
    if (ss->enforce) demoted_reset(ss);
    /* read-your-writes across copies: a session that needs commit N refuses one not there yet */
    bool reads = st->kind == ST_SELECT || st->kind == ST_COPY_TO || st->kind == ST_SHOW_DIGEST || st->kind == ST_SHOW_HISTORY || st->kind == ST_SHOW_IDENTITY ||
                 (st->kind == ST_EXPLAIN && st->explained == ST_SELECT); /* a plan of what that read would see */
    if (reads && ss->min_commit > db->seq) {
        rc = imdb_fail(e, IMDB_ERR_STATE, "this database is at commit %llu; the session requires commit %llu (SET min_commit)",
                       (unsigned long long)db->seq, (unsigned long long)ss->min_commit);
        stmt_drop(st, owned);
        return rc;
    }
    bool autocommit = false, txn = ss->txn.open, ceiling = false; /* ceiling: R2's, below */
    bool wr = is_write(st->kind) || st->seq_write; /* F2a-2: a statement calling nextval or setval writes (its marks) */
    /* R4: a transaction past its SET transaction_timeout, or idle past its SET idle_in_transaction_timeout, can only
     * roll back: this statement fails (cancelled) unless it is the ROLLBACK, and what the transaction holds goes now;
     * every other session's transaction past its limits, active or parked, goes the same way, whether or not its session
     * ever comes back (imdb_txn_expire) */
    uint64_t now_ns = mono_ns();
    if (txn && st->kind != ST_ROLLBACK && !ss->txn.doomed) {
        char why[200];
        if (imdb_txn_expired(db, &ss->txn, now_ns, why, sizeof why)) {
            imdb_txn_expire(db, &ss->txn, why);
            bool ends = st->kind == ST_COMMIT; /* a COMMIT ends it either way, as a doomed COMMIT does */
            if (ends) imdb_txn_rollback(db, &ss->txn);
            stmt_drop(st, owned);
            if (ends) return imdb_fail(e, IMDB_ERR_CANCELLED, "%s; the transaction rolled back", why);
            return imdb_fail(e, IMDB_ERR_CANCELLED, "%s; roll back", why);
        }
    }
    /* N2a slice 1: a PostgreSQL-protocol block aborted by an error (err_abort, apart from doomed): every statement but the ones
     * that end or recover it refused, in PostgreSQL's words */
    if (txn && ss->txn.err_abort && st->kind != ST_ROLLBACK && st->kind != ST_ROLLBACK_TO && st->kind != ST_COMMIT) {
        stmt_drop(st, owned);
        return imdb_fail(e, IMDB_ERR_STATE, "current transaction is aborted, commands ignored until end of transaction block");
    }
    imdb_txn_timeouts(db, now_ns, &ss->txn);
    db->stmt_start_ns = now_ns; /* P1 M1: long-running work, as the export shows it */
    imdb_stats_tick(db, false);
    imdb_savepoint sp = {0, 0};
    bool physical = st->kind == ST_CHECKPOINT || st->kind == ST_COMPACT || st->kind == ST_ERASE_SUBJECT ||
                    st->kind == ST_ERASE_WHERE || st->kind == ST_ERASE_ROLE || st->kind == ST_VERIFY;
    bool control = st->kind == ST_BEGIN || st->kind == ST_COMMIT || st->kind == ST_ROLLBACK || st->kind == ST_SET ||
                   st->kind == ST_EMPTY || st->kind == ST_SAVEPOINT || st->kind == ST_ROLLBACK_TO ||
                   st->kind == ST_RELEASE || st->kind == ST_SET_TXN || st->kind == ST_PREPARE || st->kind == ST_DEALLOCATE ||
                   st->kind == ST_SHOW_PREPARED || st->kind == ST_SHOW_TIMEZONE || /* P2 S9, P2: the session's, no transaction's */
                   st->kind == ST_SHOW_VAR || st->kind == ST_SET_SESSCHAR || /* N2a slice 3a: the session's and its block's modes alone */
                   st->kind == ST_DISCARD || /* s107: the session's own */
                   st->kind == ST_VACUUM || st->kind == ST_ANALYZE; /* s97: no transaction's: nothing read or written (a block's VACUUM refused at its run) */
    /* R1: a cancel asked for before this statement is dropped; what runs to its end (COMMIT, the statements that commit
     * on their own, the physical ones) is never checked, so neither a cancel nor the deadline cuts a logged op part
     * way */
    atomic_store(&ss->cancel, false);
    if (atomic_load(&ss->cancel_hold)) atomic_store(&ss->cancel, true); /* N1e stage two: a KILL's, held for its request */
    x.checks = !physical && st->kind != ST_COMMIT && st->kind != ST_CREATE && st->kind != ST_CREATE_INDEX &&
               st->kind != ST_DROP_INDEX && st->kind != ST_ALTER_RETENTION && st->kind != ST_ALTER_TABLE && st->kind != ST_DROP_TABLE &&
               st->kind != ST_CREATE_VIEW && st->kind != ST_DROP_VIEW && st->kind != ST_CREATE_SEQUENCE &&
               st->kind != ST_DROP_SEQUENCE && st->kind != ST_CREATE_TYPE && st->kind != ST_ALTER_TYPE &&
               st->kind != ST_DROP_TYPE && st->kind != ST_CREATE_ROLE && st->kind != ST_ALTER_ROLE &&
               st->kind != ST_DROP_ROLE && st->kind != ST_GRANT &&
               st->kind != ST_REVOKE; /* each commits on its own (F2a-2: the sequence statements too; F3g: the types'; L: the roles') */
    x.next_check = TICK_ROWS;
    /* N1e stage two: the timeout and the row limit held to a role's caps, by its attributes now (imdb_cap_eff) */
    const imdb_caps *cp = ss->enforce ? &ss->caps : NULL;
    x.deadline_ms = imdb_cap_eff(db, cp, ss->role, ss->stmt_timeout_ms, ss->caps.stmt_ms);
    x.deadline_cap = x.deadline_ms != ss->stmt_timeout_ms;
    x.row_limit = imdb_cap_eff(db, cp, ss->role, ss->row_limit, ss->caps.row_limit);
    x.row_cap = x.row_limit != ss->row_limit;
    if (x.checks && x.deadline_ms) x.deadline_ns = mono_ns() + x.deadline_ms * 1000000u;
    if (txn && (st->kind == ST_CREATE || st->kind == ST_CREATE_INDEX || st->kind == ST_DROP_INDEX ||
                st->kind == ST_ALTER_RETENTION || st->kind == ST_ALTER_TABLE || st->kind == ST_DROP_TABLE || st->kind == ST_CREATE_VIEW ||
                st->kind == ST_DROP_VIEW || st->kind == ST_CREATE_SEQUENCE || st->kind == ST_DROP_SEQUENCE ||
                st->kind == ST_CREATE_TYPE || st->kind == ST_ALTER_TYPE || st->kind == ST_DROP_TYPE ||
                st->kind == ST_CREATE_ROLE || st->kind == ST_ALTER_ROLE || st->kind == ST_DROP_ROLE || st->kind == ST_GRANT ||
                st->kind == ST_REVOKE)) {
        rc = imdb_fail(e, IMDB_ERR_STATE, "%s commits on its own: run it outside the transaction",
                       st->kind == ST_CREATE         ? "CREATE TABLE"
                       : st->kind == ST_CREATE_INDEX ? "CREATE INDEX"
                       : st->kind == ST_DROP_INDEX   ? "DROP INDEX"
                       : st->kind == ST_DROP_TABLE   ? "DROP TABLE"
                       : st->kind == ST_CREATE_VIEW  ? "CREATE VIEW" /* P2 S7 */
                       : st->kind == ST_DROP_VIEW    ? "DROP VIEW"
                       : st->kind == ST_CREATE_SEQUENCE ? "CREATE SEQUENCE" /* F2a-2: DDL, as CREATE TABLE is */
                       : st->kind == ST_DROP_SEQUENCE ? "DROP SEQUENCE"
                       : st->kind == ST_CREATE_TYPE ? "CREATE TYPE" /* F3g */
                       : st->kind == ST_ALTER_TYPE ? "ALTER TYPE"
                       : st->kind == ST_DROP_TYPE ? "DROP TYPE"
                       : st->kind == ST_CREATE_ROLE ? "CREATE ROLE" /* L */
                       : st->kind == ST_ALTER_ROLE ? "ALTER ROLE"
                       : st->kind == ST_DROP_ROLE ? "DROP ROLE"
                       : st->kind == ST_GRANT ? "GRANT"
                       : st->kind == ST_REVOKE ? "REVOKE"
                                                     : "ALTER TABLE");
        goto done;
    }
    if (txn && physical) {
        rc = imdb_fail(e, IMDB_ERR_STATE, st->kind == ST_ERASE_SUBJECT || st->kind == ST_ERASE_WHERE || st->kind == ST_ERASE_ROLE
                                              ? "ERASE runs outside explicit transactions"
                                              : "CHECKPOINT, COMPACT and VERIFY run outside explicit transactions");
        goto done;
    }
    if (physical) { /* its own transaction, with nobody's pending writes in the store */
        if ((rc = imdb_txn_park(db, e))) goto done;
    } else if (txn && !control) {
        if ((rc = imdb_txn_enter(db, &ss->txn, wr ? IMDB_TXN_WRITE : IMDB_TXN_READ, e))) goto done;
    } else if (!txn && wr) {
        if ((rc = imdb_txn_park(db, e)) || (rc = imdb_begin(db, e))) goto done;
        autocommit = x.autocommit = true;
    }
    if (wr) sp = imdb_savepoint_take(db); /* after the swap-in: it indexes this op list */
    /* R2: a read statement's memory has a hard ceiling (util.h): set after the swap-in above (a parked transaction's
     * writes replayed are the store's, not this statement's), cleared at the switch's end and at done, before the
     * policies between transactions (expiry's commit, eviction's rebuild). Set once: an inner statement never moves
     * an outer one's base. */
    ceiling = !imdb_heap_ceiling() && (st->kind == ST_SELECT || st->kind == ST_SHOW_TABLES ||
                                           st->kind == ST_SHOW_DIGEST || st->kind == ST_SHOW_HISTORY ||
                                           st->kind == ST_SHOW_LOG || st->kind == ST_SHOW_LAKE ||
                                           st->kind == ST_SHOW_IDENTITY || st->kind == ST_SHOW_REPLICAS ||
                                           st->kind == ST_SHOW_REPLICATION || st->kind == ST_SHOW_ERASURE ||
                                           st->kind == ST_SHOW_MEMORY || st->kind == ST_SHOW_INDEXES ||
                                           st->kind == ST_SHOW_RETENTION || st->kind == ST_SHOW_STATS ||
                                           st->kind == ST_SHOW_TRANSACTIONS || st->kind == ST_EXPLAIN ||
                                           st->kind == ST_COPY_TO || /* P2 S10: its rows are a query's result */
                                           st->kind == ST_SHOW_VIEWS || /* P2 S7 */
                                           st->kind == ST_SHOW_ROLES || st->kind == ST_SHOW_GRANTS); /* L */
    if (ceiling) imdb_heap_ceiling_set(imdb_heap_bytes() + workspace_of(ss), workspace_of(ss));
    /* N2a slice 3a: the backstop behind the gates, set after the swap-in (a parked transaction's writes replayed are
     * the store's) as the ceiling is, put back before the policies between transactions (expiry's commit) */
    if (ro_now(ss) && imdb_ro_kind_need(st->kind) == IMDB_RO_GATED) db->ro_stmt = true;
    switch (st->kind) {
    case ST_EMPTY: break;
    case ST_CREATE: { /* F2a: its columns' DEFAULTs (op 23): each a value of its column, or a clock its type suits */
        imdb_index_def udef[IMDB_MAX_INDEXES]; /* s89 (P1): its UNIQUEs, checked before the table commits */
        char ckey[IMDB_MAX_IDENT + 1] = ""; /* f2keys K1: format 2's key name, given or chosen, before the UNIQUEs' */
        if (st->nuniq && !x.autocommit)
            rc = imdb_fail(e, IMDB_ERR_STATE, "CREATE TABLE ... UNIQUE commits as it goes: run it outside an explicit transaction");
        if (!rc && db->log_format >= 2 && st->schema.npk) rc = create_key_name(&x, st, ckey, e);
        if (!rc && st->nuniq) rc = uniq_defs(&x, st, udef, ckey, e);
        for (uint16_t c = 0; !rc && c < st->schema.ncols; c++) /* F3g: an ENUM column's type, live, by its name */
            if (st->schema.cols[c].type == IMDB_T_ENUM) rc = enum_live(db, st->ctname ? st->ctname[c] : "", &st->schema.cols[c].eid, e);
        imdb_coldef cd[IMDB_MAX_COLS];
        uint16_t ncd = 0;
        uint64_t genmask = 0; /* F2c: the generated columns, which no generated column's expression names */
        for (uint16_t c = 0; c < st->schema.ncols; c++)
            if (st->cdef_kind[c] == IMDB_DEFK_GENERATED) genmask |= 1ull << c;
        for (uint16_t c = 0; !rc && c < st->schema.ncols; c++) {
            const imdb_column *col = &st->schema.cols[c];
            uint8_t k = st->cdef_kind[c];
            imdb_value v;
            imdb_err e2 = {0};
            if (!k) continue;
            if (k == IMDB_DEFK_GENERATED) { /* F2c: its expression bound against the CREATE's columns, its text as written */
                if (col->flags & (IMDB_COL_PK | IMDB_COL_SUBJECT))
                    rc = imdb_fail(e, IMDB_ERR_INVALID, "column %s: a key or SUBJECT column is not generated", col->name);
                else if (col->type == IMDB_T_FLOAT64)
                    rc = imdb_fail(e, IMDB_ERR_INVALID, "column %s: a FLOAT64 column is not generated (a later step: deferred.md D20)",
                                   col->name);
                else if (!(rc = imdb_gen_bind(&st->schema, c, genmask, x.sql + st->cdef[c].off, st->cdef[c].len, e)))
                    cd[ncd++] = (imdb_coldef){.col = c, .kind = k, .text = x.sql + st->cdef[c].off, .tlen = st->cdef[c].len};
                continue;
            }
            if (k >= IMDB_DEFK_IDENTITY_ALWAYS && k <= IMDB_DEFK_NEXTVAL) { /* F2a-2: an IDENTITY's own sequence (made first: op 24 before the CREATE), or
                                                     * nextval of a named one */
                uint32_t sid = 0;
                if (col->type != IMDB_T_INT64) {
                    rc = imdb_fail(e, IMDB_ERR_INVALID, "column %s: a sequence's values are SMALLINT, INTEGER or BIGINT", col->name);
                } else if (k == IMDB_DEFK_NEXTVAL) {
                    imdb_sequence *s = NULL;
                    if (!(rc = seq_named(&x, (const uint8_t *)x.sql + st->cdef[c].off, st->cdef[c].len, &s, e))) sid = s->d.id;
                } else {
                    imdb_seqdef d;
                    char nm[3 * IMDB_MAX_IDENT];
                    snprintf(nm, sizeof nm, "%s_%s_seq", st->schema.name, col->name);
                    if (strlen(nm) > IMDB_MAX_IDENT)
                        rc = imdb_fail(e, IMDB_ERR_LIMIT, "column %s: its sequence's name %s_%s_seq is past %u characters",
                                       col->name, st->schema.name, col->name, IMDB_MAX_IDENT);
                    else if (!(rc = seqdef_from(&st->idopt[c], nm, col->precision, &d, e)) &&
                             !(rc = imdb_create_sequence(db, &d, e)))
                        sid = d.id;
                }
                if (!rc) cd[ncd++] = (imdb_coldef){.col = c, .kind = k, .seq = sid};
                continue;
            }
            if (k != IMDB_DEFK_VALUE) {
                if (!imdb_defk_fits(k, col->type))
                    rc = imdb_fail(e, IMDB_ERR_INVALID, "column %s: its DEFAULT's clock value is not of its type", col->name);
                else
                    cd[ncd++] = (imdb_coldef){.col = c, .kind = k};
            } else if (bind_lit(&x, &st->cdef[c], col, false, &v, e)) {
                rc = e->code;
            } else if (!v.null && imdb_value_check(col, &v, &e2)) {
                rc = imdb_fail(e, IMDB_ERR_INVALID, "column %s: its DEFAULT: %s", col->name, e2.msg);
            } else if (!v.null) { /* DEFAULT NULL is none */
                cd[ncd++] = (imdb_coldef){.col = c, .kind = IMDB_DEFK_VALUE, .v = v};
            }
        }
        imdb_check ck[IMDB_MAX_CHECKS]; /* F2b-1: each bound against the schema and named before anything is pushed */
        if (!rc && st->nchecks) rc = create_checks(&x, st, ck, e);
        imdb_fk fk[IMDB_MAX_FKS]; /* F2b-2: each resolved against the catalog and named before anything is pushed */
        if (!rc && st->nfks) rc = create_fks(&x, st, ck, fk, e);
        if (!rc)
            rc = imdb_create_table_defs(db, &st->schema, st->has_retention ? st->retention_us : IMDB_RETAIN_DEFAULT_US, cd,
                                        ncd, e);
        if (!rc && st->nchecks) rc = imdb_create_table_checks(db, st->schema.id, ck, st->nchecks, e);
        if (!rc && st->nfks) rc = imdb_create_table_fks(db, st->schema.id, fk, st->nfks, e);
        if (!rc && (ckey[0] || st->pk_cname[0])) /* format 2: op 40 (f2keys K1: a chosen name too, never the default) */
            rc = imdb_create_table_key_name(db, st->schema.id, ckey[0] ? ckey : st->pk_cname, e);
        if (!rc) snprintf(r->status, sizeof r->status, "CREATE TABLE %s", st->schema.name);
        if (!rc && st->nuniq) rc = create_uniques(&x, st, udef, e); /* s89 (P1): after the table's commit */
        break;
    }
    case ST_CREATE_TYPE: { /* F3g: op 30, alone: the labels as written, each read ('' its quote) and checked by the builder */
        const char **lab = xalloc(&x, (st->rowlen ? st->rowlen : 1) * sizeof *lab, e);
        size_t *lln = lab ? xalloc(&x, (st->rowlen ? st->rowlen : 1) * sizeof *lln, e) : NULL;
        if (!lln) {
            rc = e->code;
            break;
        }
        for (uint16_t i = 0; !rc && i < st->rowlen; i++) {
            char *b = NULL;
            if ((rc = lit_text(&x, &st->vals[i], &b, &lln[i], e))) break;
            lab[i] = b;
        }
        if (!rc) rc = imdb_create_enum(db, st->table, lab, lln, st->rowlen, e);
        if (!rc) snprintf(r->status, sizeof r->status, "CREATE TYPE %s", st->table);
        break;
    }
    case ST_ALTER_TYPE: { /* F3g: ADD VALUE, op 32 alone (IF NOT EXISTS: none for a label it holds) */
        imdb_enum *t = imdb_enum_by_name(db, st->table);
        char *b = NULL;
        size_t n = 0;
        if (!t) rc = imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_OBJECT, "no type %s", st->table);
        else if (!(rc = lit_text(&x, &st->alter_def, &b, &n, e))) rc = imdb_enum_add_value(db, t, b, n, st->if_not_exists, e);
        if (!rc) snprintf(r->status, sizeof r->status, "ALTER TYPE %s", st->table);
        break;
    }
    case ST_DROP_TYPE: { /* F3g: RESTRICT (op 31, alone); IF EXISTS: none for a name no live type holds */
        imdb_enum *t = imdb_enum_by_name(db, st->table);
        if (t) rc = imdb_drop_enum(db, t, e);
        else if (!st->if_exists) rc = imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_OBJECT, "no type %s", st->table);
        else res_notice(r, false, NULL, "type \"%s\" does not exist, skipping", st->table); /* s97 (D40 #27) */
        if (!rc) snprintf(r->status, sizeof r->status, "DROP TYPE %s", st->table);
        break;
    }
    case ST_CREATE_SEQUENCE: { /* F2a-2: its definition from the options, PostgreSQL's defaults (op 24) */
        imdb_seqdef d;
        if (!(rc = seqdef_from(&st->seqopt, st->table, st->seqopt.width, &d, e)))
            rc = imdb_create_sequence(db, &d, e);
        if (!rc) snprintf(r->status, sizeof r->status, "CREATE SEQUENCE %s", st->table);
        break;
    }
    case ST_DROP_SEQUENCE: { /* F2a-2: RESTRICT (op 25, alone) */
        imdb_sequence *s = imdb_seq_by_name(db, st->table);
        if (!s && (rc = not_a(db, st->table, "sequence", e))) break; /* s89 (M4) */
        rc = s ? imdb_drop_sequence(db, s, e) : st->if_exists ? IMDB_OK /* s89 (M4) */ : imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_TABLE, "no sequence %s", st->table);
        if (!rc && !s) res_notice(r, false, NULL, "sequence \"%s\" does not exist, skipping", st->table); /* s97 (D40 #27) */
        if (!rc && s) snprintf(r->status, sizeof r->status, "DROP SEQUENCE %s", st->table);
        else if (!rc) snprintf(r->status, sizeof r->status, "DROP SEQUENCE");
        break;
    }
    case ST_ALTER_TABLE: { /* F1: op 22 */
        imdb_fk afk; /* F2b-2: an ADD FOREIGN KEY's */
        imdb_table *t = imdb_table_by_name(db, st->table);
        if (!t) {
            rc = imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_UNDEFINED_TABLE, "no table %s", st->table);
            break;
        }
        if (st->nuniq) { /* f2keys K2: ADD [CONSTRAINT name] UNIQUE (...): an index op, no op 22 */
            if (!(rc = alter_unique(&x, st, t, e))) snprintf(r->status, sizeof r->status, "ALTER TABLE %s", st->table);
            break;
        }
        bool uniq_drop = false; /* f2keys K2: DROP CONSTRAINT of a UNIQUE constraint: its index's op 15 */
        bool skip = false; /* f2keys K5: DROP CONSTRAINT IF EXISTS of no constraint of that name */
        imdb_op o;
        char kname[IMDB_MAX_IDENT + 1] = ""; /* format 2: ADD PRIMARY KEY's name, o.aname until imdb_alter_table copies it */
        memset(&o, 0, sizeof o);
        o.akind = st->alter_kind;
        if (o.akind == IMDB_ALTER_ADD_COLUMN) {
            o.acol = st->schema.cols[0];
            if (o.acol.type == IMDB_T_ENUM) rc = enum_live(db, st->ctname ? st->ctname[0] : "", &o.acol.eid, e); /* F3g */
            o.adef = (imdb_value){.type = o.acol.type, .scale = o.acol.scale, .null = true};
            imdb_err e2 = {0};
            if (rc) {
            } else if (o.acol.type == IMDB_T_DECIMAL &&
                (o.acol.precision < 1 || o.acol.precision > IMDB_DEC_MAX_DIGITS || o.acol.scale > o.acol.precision)) /* F3e */
                rc = imdb_fail(e, IMDB_ERR_INVALID, "column %s: DECIMAL(p,s) needs 1<=p<=38, 0<=s<=p", o.acol.name);
            else if (st->has_alter_def && st->alter_clock == IMDB_DEFK_RANDOM_UUID) /* F3d: PostgreSQL draws one a row there */
                rc = imdb_fail(e, IMDB_ERR_UNSUPPORTED, "ADD COLUMN %s ... DEFAULT gen_random_uuid() would give every row there one "
                               "value: ADD the column, then UPDATE it, then SET DEFAULT gen_random_uuid()", o.acol.name);
            else if (st->has_alter_def && st->alter_clock && !imdb_defk_fits(st->alter_clock, o.acol.type))
                rc = imdb_fail(e, IMDB_ERR_INVALID, "column %s: its DEFAULT's clock value is not of its type", o.acol.name);
            else if (st->has_alter_def && st->alter_clock) { /* F2a: the rows before it read the clock's value now */
                o.aclock = st->alter_clock;
                o.adef.null = false;
                if (imdb_x_clock(&x.env, o.aclock, o.acol.type, &o.adef.i, e)) rc = e->code;
            } else if (st->has_alter_def && bind_lit(&x, &st->alter_def, &o.acol, false, &o.adef, e))
                rc = e->code;
            else if (!o.adef.null && imdb_value_check(&o.acol, &o.adef, &e2))
                rc = imdb_fail(e, IMDB_ERR_INVALID, "column %s: its DEFAULT: %s", o.acol.name, e2.msg);
            else if (!(o.acol.flags & IMDB_COL_NULLABLE) && o.adef.null)
                rc = imdb_fail(e, IMDB_ERR_INVALID, "column %s is NOT NULL: give it a DEFAULT, which the rows there read",
                               o.acol.name);
        } else if (o.akind == IMDB_ALTER_ADD_FK) { /* F2b-2: resolved against the catalog, named among its constraints */
            rc = alter_fk_op(&x, st, t, &afk, &o, e);
        } else if (o.akind == IMDB_ALTER_ADD_CHECK) { /* F2b-1: bound against the table, named among its live CHECKs */
            rc = alter_check_op(&x, st, t, &o, e);
        } else if (o.akind == IMDB_ALTER_ADD_PRIMARY_KEY) { /* format 2: its columns by position, its name or PostgreSQL's */
            if (st->alter_old[0]) snprintf(kname, sizeof kname, "%s", st->alter_old);
            else imdb_key_choose_name(x.db, t->s.name, NULL, 0, kname); /* f2keys K1: PostgreSQL's choice, t_pkey1 past a name held */
            o.aname = kname;
            o.akn = st->nconf;
            for (uint8_t k = 0; !rc && k < st->nconf; k++) {
                int c = imdb_schema_col(&t->s, st->conf_cols[k]);
                if (c < 0) rc = imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_UNDEFINED_COLUMN, "column \"%s\" of relation \"%s\" does not exist", st->conf_cols[k], t->s.name);
                else o.akp[k] = t->hist.vers[t->hist.nvers - 1].pos[c];
                for (uint8_t j = 0; !rc && j < k; j++) /* PostgreSQL's 42701 (its words) */
                    if (o.akp[j] == o.akp[k])
                        rc = imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DUPLICATE_COLUMN, "column \"%s\" appears twice in primary key "
                                         "constraint", st->conf_cols[k]);
            }
            /* the name: an index's is a relation's (PostgreSQL's 42P07), a CHECK's or a FOREIGN KEY's of the table a
             * constraint's (42710), each in PostgreSQL 14's words */
            if (!rc && (imdb_index_find(x.db, kname, NULL) || (x.db->log_format >= 2 && imdb_relation_named(x.db, kname)))) /* f2keys K1 */
                rc = imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DUPLICATE_TABLE, "relation \"%s\" already exists", kname);
            else if (!rc && (imdb_hist_check(&t->hist, kname) >= 0 || imdb_hist_fk(&t->hist, kname) >= 0))
                rc = imdb_fail_c(e, IMDB_ERR_CONSTRAINT, IMDB_COND_DUPLICATE_OBJECT, "constraint \"%s\" for relation \"%s\" already exists",
                                 kname, t->s.name);
        } else if (o.akind == IMDB_ALTER_DROP_CHECK) {
            o.aname = st->alter_old;
            char kn[IMDB_MAX_IDENT + 1];
            if (imdb_hist_fk(&t->hist, st->alter_old) >= 0) o.akind = IMDB_ALTER_DROP_FK; /* F2b-2: one name space */
            else if (t->s.npk && imdb_key_name(db, t, kn) && !strcmp(kn, st->alter_old)) o.akind = IMDB_ALTER_DROP_PRIMARY_KEY; /* format 2 */
            uint32_t ux = 0;
            if (o.akind == IMDB_ALTER_DROP_CHECK && imdb_hist_check(&t->hist, st->alter_old) < 0 && imdb_index_find(db, st->alter_old, &ux) == t &&
                (t->idx[ux].d.flags & IMDB_INDEX_CONSTRAINT))
                uniq_drop = true; /* f2keys K2 */
            skip = st->if_exists && o.akind == IMDB_ALTER_DROP_CHECK && !uniq_drop && imdb_hist_check(&t->hist, st->alter_old) < 0; /* K5 */
        } else if (o.akind == IMDB_ALTER_RENAME_TABLE) {
            o.aname = st->alter_new;
        } else { /* a column by name, logged by its position (F1 stage 4: a position names a column for its life) */
            int c = imdb_schema_col(&t->s, st->alter_old);
            const imdb_column *col = c >= 0 ? &t->s.cols[c] : NULL;
            imdb_err e2 = {0};
            if (!col) rc = imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_UNDEFINED_COLUMN, "table %s has no column %s", st->table, st->alter_old);
            else o.apos = t->hist.vers[t->hist.nvers - 1].pos[c];
            if (!rc && o.akind == IMDB_ALTER_RENAME_COLUMN) o.aname = st->alter_new;
            if (!rc && o.akind == IMDB_ALTER_SET_DEFAULT && st->alter_clock) { /* F2a: a clock its type suits */
                o.akind = IMDB_ALTER_SET_DEFAULT_CLOCK;
                o.aclock = st->alter_clock;
                if (!imdb_defk_fits(o.aclock, col->type))
                    rc = imdb_fail(e, IMDB_ERR_INVALID, "column %s: its DEFAULT's clock value is not of its type", col->name);
            }
            if (!rc && o.akind == IMDB_ALTER_SET_DEFAULT) { /* a value of the column's type, never NULL (the parser's) */
                o.acol.type = col->type;
                o.acol.precision = col->precision;
                o.acol.scale = col->scale;
                o.acol.vlen = col->vlen; /* F3c: a VARCHAR's length (its DEFAULT within it) */
                o.acol.eid = col->eid; /* F3g: an ENUM's type */
                if (bind_lit(&x, &st->alter_def, col, false, &o.adef, e)) rc = e->code;
                else if (o.adef.null || imdb_value_check(col, &o.adef, &e2))
                    rc = imdb_fail(e, IMDB_ERR_INVALID, "column %s: its DEFAULT: %s", col->name,
                                   o.adef.null ? "NULL (write DROP DEFAULT)" : e2.msg);
            }
            if (!rc && o.akind == IMDB_ALTER_SET_TYPE) { /* the new type alone: its name and NULL rule stay the column's */
                const imdb_column *nt = &st->schema.cols[0];
                o.acol.type = nt->type;
                o.acol.precision = nt->precision;
                o.acol.scale = nt->scale;
                o.acol.vlen = nt->vlen; /* F3c: SET TYPE VARCHAR(m) */
                if (nt->type == IMDB_T_DECIMAL && (nt->precision < 1 || nt->precision > IMDB_DEC_MAX_DIGITS || nt->scale > nt->precision))
                    rc = imdb_fail(e, IMDB_ERR_INVALID, "column %s: DECIMAL(p,s) needs 1<=p<=38, 0<=s<=p", col->name);
            }
        }
        if (!rc && skip) /* f2keys K5: PostgreSQL's NOTICE, nothing done */
            res_notice(r, false, NULL, "constraint \"%s\" of relation \"%s\" does not exist, skipping", st->alter_old, t->s.name);
        else if (!rc && o.akind == IMDB_ALTER_DROP_PRIMARY_KEY && st->drop_cascade && db->log_format >= 2) /* f2keys K5 */
            rc = drop_key_cascade(&x, t, &o, r, e);
        else if (!rc) rc = uniq_drop ? imdb_drop_index(db, st->alter_old, e) : imdb_alter_table(db, t, &o, e); /* f2keys K2 */
        imdb_free(o.chk); /* F2b-1: ADD CHECK's (the transaction's op holds its own copy) */
        if (!rc) snprintf(r->status, sizeof r->status, "ALTER TABLE %s", st->table);
        break;
    }
    case ST_ALTER_RETENTION: {
        imdb_table *t = imdb_table_by_name(db, st->table);
        rc = t ? imdb_set_retention(db, t, st->retention_us, e) : imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_UNDEFINED_TABLE, "no table %s", st->table);
        if (!rc) snprintf(r->status, sizeof r->status, "ALTER TABLE %s", st->table);
        break;
    }
    case ST_CREATE_INDEX: {
        imdb_table *t = imdb_table_by_name(db, st->table);
        imdb_index_def d;
        memset(&d, 0, sizeof d);
        snprintf(d.name, sizeof d.name, "%s", st->index_name);
        d.flags = st->index_unique ? IMDB_INDEX_UNIQUE : 0;
        d.ncols = st->index_ncols;
        if (!t) rc = imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_UNDEFINED_TABLE, "no table %s", st->table);
        for (uint8_t c = 0; !rc && c < d.ncols; c++) {
            int col = imdb_schema_col(&t->s, st->index_cols[c]);
            if (col < 0) rc = imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_UNDEFINED_COLUMN, "table %s has no column %s", st->table, st->index_cols[c]);
            else d.cols[c] = (uint16_t)col;
        }
        if (!rc) rc = imdb_create_index(db, t, &d, e);
        if (!rc) snprintf(r->status, sizeof r->status, "CREATE %sINDEX %s", st->index_unique ? "UNIQUE " : "", st->index_name);
        break;
    }
    case ST_DROP_TABLE: rc = exec_drop_tables(&x, st, r, e); break; /* 1f: its history kept for its retention; s89 (M4): a list */
    case ST_CREATE_VIEW: /* P2 S7; F2a-2: a view's text calls no nextval or setval (a read of it would write); F3d: nor
                         * gen_random_uuid (a statement reading the view could not know to run one plan) */
        rc = st->seq_write ? imdb_fail(e, IMDB_ERR_UNSUPPORTED, "a view's query calls no nextval or setval")
           : st->rand_call ? imdb_fail(e, IMDB_ERR_UNSUPPORTED, "a view's query calls no gen_random_uuid")
           : st->s89_call ? imdb_fail(e, IMDB_ERR_UNSUPPORTED, "a view's query calls no current_schema, current_database or version, nor pg_get_expr (format 1's binders know none)")
           : st->dcast ? imdb_fail(e, IMDB_ERR_UNSUPPORTED, "a view's query holds no :: cast (format 1's binders read none: CAST(x AS type))") /* s97 */
           : st->pgx ? imdb_fail(e, IMDB_ERR_UNSUPPORTED, "a view's query holds no %s (format 1's binders read none)", pgx_form(st->pgx)) /* s100 */
                           : exec_create_view(&x, st, r, e);
        break;
    case ST_DROP_VIEW: rc = exec_drop_views(&x, st, r, e); break; /* s89 (M4): a list */
    case ST_SHOW_VIEWS: rc = exec_show_views(&x, r, e); break;
    case ST_SHOW_ROLES: rc = exec_show_roles(&x, r, e); break; /* L */
    case ST_SHOW_GRANTS: rc = exec_show_grants(&x, st, r, e); break;
    case ST_GRANT:
    case ST_REVOKE: rc = exec_grant(&x, st, r, e); break;
    case ST_CREATE_ROLE: { /* L: op 33, alone; CREATE USER's LOGIN unless NOLOGIN */
        uint32_t attrs = st->rattr_val | (st->ruser && !(st->rattr_set & IMDB_RA_LOGIN) ? (uint32_t)IMDB_RA_LOGIN : 0u);
        imdb_scram v;
        memset(&v, 0, sizeof v);
        if (st->rpw == 2) rc = password_verifier(&x, st, &v, e);
        if (!rc) rc = imdb_create_role(db, st->table, attrs, st->rpw == 2 ? &v : NULL, e);
        imdb_wipe(&v, sizeof v);
        if (!rc) snprintf(r->status, sizeof r->status, "CREATE ROLE %s", st->table);
        break;
    }
    case ST_ALTER_ROLE: { /* L: op 34, alone: the attributes named over the role's, RENAME TO, PASSWORD (NULL: none) */
        imdb_role *ro = imdb_role_by_name(db, st->table);
        imdb_scram v;
        memset(&v, 0, sizeof v);
        uint32_t fields = (st->rrename ? (uint32_t)IMDB_RF_NAME : 0u) | (st->rattr_set ? (uint32_t)IMDB_RF_ATTRS : 0u) |
                          (st->rpw ? (uint32_t)IMDB_RF_VERIFIER : 0u);
        if (!ro) rc = imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_OBJECT, "no role %s", st->table);
        else if (st->rpw == 2) rc = password_verifier(&x, st, &v, e);
        if (!rc) rc = imdb_alter_role(db, ro, fields, (ro->attrs & ~st->rattr_set) | st->rattr_val, st->rnew,
                                      st->rpw == 2 ? &v : NULL, e);
        imdb_wipe(&v, sizeof v);
        if (!rc) snprintf(r->status, sizeof r->status, "ALTER ROLE %s", st->table);
        break;
    }
    case ST_DROP_ROLE: { /* L: op 35, alone (RESTRICT); IF EXISTS: none for a name no live role holds */
        imdb_role *ro = imdb_role_by_name(db, st->table);
        if (ro) rc = imdb_drop_role(db, ro, e);
        else if (!st->if_exists) rc = imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_OBJECT, "no role %s", st->table);
        else res_notice(r, false, NULL, "role \"%s\" does not exist, skipping", st->table); /* s97 (D40 #27) */
        if (!rc) snprintf(r->status, sizeof r->status, "DROP ROLE %s", st->table);
        break;
    }
    case ST_DROP_INDEX: {
        uint32_t ipos;
        bool have = imdb_index_find(db, st->index_name, &ipos) != NULL; /* s89 (M4): IF EXISTS skips a missing one */
        /* f2keys K2, K5 (format 2): a UNIQUE constraint's index, or a key's, is its constraint's: PostgreSQL's 2BP01 */
        imdb_table *ct = have ? imdb_index_find(db, st->index_name, &ipos) : db->log_format >= 2 ? imdb_key_named(db, st->index_name) : NULL;
        if (ct && (!have || (ct->idx[ipos].d.flags & IMDB_INDEX_CONSTRAINT))) {
            rc = imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DEPENDENT_OBJECTS, "cannot drop index %s because constraint %s on table %s "
                             "requires it", st->index_name, st->index_name, ct->s.name);
            break;
        }
        if (!have && (rc = not_a(db, st->index_name, "index", e))) break;
        rc = have || !st->if_exists ? imdb_drop_index(db, st->index_name, e) : IMDB_OK;
        if (!rc && !have) res_notice(r, false, NULL, "index \"%s\" does not exist, skipping", st->index_name); /* s97 (D40 #27) */
        if (!rc && have) snprintf(r->status, sizeof r->status, "DROP INDEX %s", st->index_name);
        else if (!rc) snprintf(r->status, sizeof r->status, "DROP INDEX");
        break;
    }
    case ST_INSERT: rc = exec_insert(&x, st, r, e); break;
    case ST_COPY_FROM: rc = exec_copy_from(&x, st, r, e); break; /* P2 S10 */
    case ST_COPY_TO: rc = exec_copy_to(&x, st, r, e); break;
    case ST_UPDATE: rc = exec_update(&x, st, r, NULL, e); break;
    case ST_DELETE: rc = exec_delete(&x, st, r, NULL, e); break;
    case ST_TRUNCATE: rc = exec_truncate(&x, st, r, e); break; /* s94 */
    case ST_VACUUM: case ST_ANALYZE: rc = exec_vacuum(&x, st, txn, r, e); break; /* s97 */
    case ST_DISCARD: rc = exec_discard(ss, st, txn, r, e); break; /* s107 */
    case ST_SELECT: rc = exec_select(&x, st, r, NULL, e); break;
    case ST_EXPLAIN: rc = exec_explain(&x, st, r, e); break;
    case ST_PREPARE: rc = exec_prepare(ss, st, sql, r, e); break; /* P2 S9 */
    case ST_DEALLOCATE: rc = exec_deallocate(ss, st, r, e); break;
    case ST_SHOW_PREPARED: rc = exec_show_prepared(ss, r, e); break;
    case ST_SHOW_TIMEZONE: rc = exec_show_timezone(ss, r, e); break; /* P2 */
    case ST_EXECUTE: rc = imdb_fail(e, IMDB_ERR_STATE, "EXECUTE runs in the place of its statement"); break; /* exec_one_body */
    case ST_BEGIN:
        if (txn) {
            rc = imdb_fail(e, IMDB_ERR_STATE, "transaction already open");
            break;
        }
        if (st->txdef == 1 && iso_of(ss, st->iso) == IMDB_ISO_SERIALIZABLE && (st->txro ? st->txro == 1 : ss->default_ro)) {
            rc = imdb_fail(e, IMDB_ERR_UNSUPPORTED, "DEFERRABLE in a SERIALIZABLE READ ONLY transaction (a wait for a safe "
                                                    "snapshot): not in imagedb"); /* slice 3a: the one place it binds */
            break;
        }
        imdb_txn_begin(db, &ss->txn, iso_of(ss, st->iso));
        ss->txn.begin_ns = ss->txn.last_ns = now_ns; /* R4 */
        ss->txn.begin_us = imdb_now_us(); /* F2a: the transaction's now() */
        ss->txn.timeout_ms = ss->txn_timeout_ms;
        ss->txn.idle_ms = ss->idle_timeout_ms;
        ss->txn.caps = ss->enforce ? &ss->caps : NULL; /* N1e stage two: held to them at each check, by the role then */
        ss->txn.role = ss->role;
        ss->txn.ro = st->txro ? st->txro == 1 : ss->default_ro; /* N2a slice 3a: its modes, else the session's defaults */
        ss->txn.iso_unc = st->iso ? st->iso_unc : ss->default_iso_unc;
        ss->txn.deferrable = st->txdef == 1;
        snprintf(r->status, sizeof r->status, "%s", st->start_txn ? "START TRANSACTION" : "BEGIN");
        if (st->start_txn) snprintf(r->verb, sizeof r->verb, "START TRANSACTION"); /* PostgreSQL's tag */
        break;
    case ST_SET_TXN: { /* N2a slice 3a: PostgreSQL 14's rules (pgro2-pg.out): READ ONLY at any point of the block; READ WRITE
                        * once it has run a statement only if it is READ WRITE already; a level once it has run one only if it
                        * is that level; what it does not name kept */
        if (!txn) {
            rc = imdb_fail(e, IMDB_ERR_STATE, "SET TRANSACTION goes inside a transaction (BEGIN)");
            break;
        }
        uint8_t iso = st->iso ? iso_of(ss, st->iso) : ss->txn.iso;
        bool unc = st->iso ? st->iso_unc : ss->txn.iso_unc;
        if (ss->txn.started && st->iso && (iso != ss->txn.iso || unc != ss->txn.iso_unc)) {
            rc = imdb_fail(e, IMDB_ERR_STATE, "SET TRANSACTION ISOLATION LEVEL must be called before any query");
            break;
        }
        if (ss->txn.started && st->txro == 2 && ss->txn.ro) {
            rc = imdb_fail(e, IMDB_ERR_STATE, "transaction read-write mode must be set before any query");
            break;
        }
        bool ro = st->txro ? st->txro == 1 : ss->txn.ro, dfr = st->txdef ? st->txdef == 1 : ss->txn.deferrable;
        if (dfr && iso == IMDB_ISO_SERIALIZABLE && ro) {
            rc = imdb_fail(e, IMDB_ERR_UNSUPPORTED, "DEFERRABLE in a SERIALIZABLE READ ONLY transaction (a wait for a safe "
                                                    "snapshot): not in imagedb");
            break;
        }
        ss->txn.iso = iso, ss->txn.iso_unc = unc, ss->txn.ro = ro, ss->txn.deferrable = dfr;
        snprintf(r->status, sizeof r->status, "SET TRANSACTION");
        break;
    }
    case ST_SET_SESSCHAR: /* N2a slice 3a: the session's defaults, a later block's and every autocommit statement's */
        if (st->txdef == 1) { /* default_transaction_deferrable: a default that would bind a later block (not kept) */
            rc = imdb_fail(e, IMDB_ERR_UNSUPPORTED, "DEFERRABLE as a session's default: not in imagedb (NOT DEFERRABLE is "
                                                    "taken)");
            break;
        }
        {
            gset g0; /* s102: PostgreSQL's default_transaction_isolation and _read_only, transactional as a SET */
            gset_take(ss, &g0);
            if (st->iso) ss->default_iso = iso_of(ss, st->iso), ss->default_iso_unc = st->iso_unc;
            if (st->txro) ss->default_ro = st->txro == 1;
            rc = guc_after_set(ss, (st->iso ? 1u << G_ISO : 0) | (st->txro ? 1u << G_RO : 0), st->set_local, txn, &g0, r, e);
        }
        if (!rc) snprintf(r->status, sizeof r->status, "SET");
        break;
    case ST_SHOW_VAR: rc = exec_show_var(ss, st, r, e); break; /* N2a slice 3a */
    case ST_SAVEPOINT:
    case ST_ROLLBACK_TO:
    case ST_RELEASE:
        if (!txn) {
            rc = imdb_fail(e, IMDB_ERR_STATE, "savepoints need a transaction (BEGIN)");
            break;
        }
        rc = st->kind == ST_SAVEPOINT     ? imdb_txn_savepoint(db, &ss->txn, st->savepoint, e)
             : st->kind == ST_ROLLBACK_TO ? imdb_txn_rollback_to(db, &ss->txn, st->savepoint, e)
                                          : imdb_txn_release(db, &ss->txn, st->savepoint, e);
        if (!rc && st->kind == ST_ROLLBACK_TO) guc_undo_from(ss, ss->txn.nsps); /* s102: the savepoint's level and past */
        if (!rc && st->kind == ST_RELEASE) guc_release_to(ss, ss->txn.nsps);  /* merged into the level it was made at */
        if (!rc)
            snprintf(r->status, sizeof r->status, "%s",
                     st->kind == ST_SAVEPOINT ? "SAVEPOINT" : st->kind == ST_ROLLBACK_TO ? "ROLLBACK" : "RELEASE");
        break;
    case ST_COMMIT:
        if (!txn) {
            rc = imdb_fail(e, IMDB_ERR_STATE, "no transaction is open");
            break;
        }
        if (ss->txn.err_abort) { /* N2a slice 1: an aborted block's COMMIT is its ROLLBACK (its client saw its error), as PostgreSQL's */
            imdb_txn_rollback(db, &ss->txn);
            snprintf(r->status, sizeof r->status, "ROLLBACK");
            snprintf(r->verb, sizeof r->verb, "ROLLBACK");
            break;
        }
        rc = imdb_txn_commit(db, &ss->txn, e);
        if (!rc) snprintf(r->status, sizeof r->status, "COMMIT (commit %llu)", (unsigned long long)db->seq);
        if (!rc && ss->gs) ss->gs->committed = true; /* s102: the wrapper ends its levels by the commit rule, after this statement */
        break;
    case ST_ROLLBACK:
        if (!txn) {
            rc = imdb_fail(e, IMDB_ERR_STATE, "no transaction is open");
            break;
        }
        imdb_txn_rollback(db, &ss->txn);
        snprintf(r->status, sizeof r->status, "ROLLBACK");
        break;
    case ST_CHECKPOINT: {
        uint64_t before = db->seq;
        rc = imdb_checkpoint(db, e);
        if (!rc) {
            char hex[65];
            imdb_hex(db->lake_manifest, 32, hex);
            if (db->seq == before)
                snprintf(r->status, sizeof r->status, "CHECKPOINT: lake already current (commit %llu)",
                         (unsigned long long)db->lake_seq);
            else if (db->failed || db->lake_pending)
                snprintf(r->status, sizeof r->status,
                         "CHECKPOINT: lake snapshot at commit %llu committed; publication pending, see warning",
                         (unsigned long long)db->lake_seq);
            else
                snprintf(r->status, sizeof r->status, "CHECKPOINT: lake snapshot at commit %llu, manifest %.16s%s",
                         (unsigned long long)db->lake_seq, hex,
                         db->gc_pending ? "; old objects not yet removed, see warning" : "");
        }
        break;
    }
    case ST_COMPACT: {
        imdb_table *t = imdb_table_by_name(db, st->table);
        if (!t) {
            rc = imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_TABLE, "no table %s", st->table);
            break;
        }
        rc = imdb_compact(db, t, st->has_purge ? st->purge_before : 0, e);
        if (!rc && db->failed)
            snprintf(r->status, sizeof r->status, "COMPACT %s committed at %llu; publication pending, reopen to recover",
                     t->s.name, (unsigned long long)db->seq);
        else if (!rc)
            snprintf(r->status, sizeof r->status, "COMPACT %s: %u segment(s); history available from commit %llu",
                     t->s.name, t->nseg, (unsigned long long)t->horizon);
        break;
    }
    case ST_ERASE_SUBJECT: {
        imdb_value v;
        memset(&v, 0, sizeof v);
        if (st->subject.kind == LIT_INT) {
            imdb_column c = {.type = IMDB_T_INT64};
            strcpy(c.name, "subject");
            rc = bind_lit(&x, &st->subject, &c, true, &v, e);
        } else if (st->subject.kind == LIT_PARAM && params && st->subject.param <= nparams &&
                   ((params[st->subject.param - 1].type != IMDB_T_INT64 && params[st->subject.param - 1].type != IMDB_T_TEXT) ||
                    params[st->subject.param - 1].null)) {
            /* an erasure's subject is an integer or a string, as its literal must be: a parameter of another type (a
             * DECIMAL 7, a BOOL) or a NULL refused before anything binds, never an erasure of nothing reported done */
            rc = imdb_fail(e, IMDB_ERR_INVALID, "ERASE SUBJECT takes an integer or a string");
        } else if (st->subject.kind == LIT_STR || st->subject.kind == LIT_PARAM) {
            imdb_column c = {.type = st->subject.kind == LIT_STR ? IMDB_T_TEXT : (uint8_t)(params && st->subject.param <= nparams ? params[st->subject.param - 1].type : IMDB_T_TEXT)};
            strcpy(c.name, "subject");
            rc = bind_lit(&x, &st->subject, &c, true, &v, e);
        } else {
            rc = imdb_fail(e, IMDB_ERR_INVALID, "ERASE SUBJECT takes an integer or a string");
        }
        imdb_erase_report er;
        if (!rc) rc = imdb_erase_subject(db, &v, &er, e);
        if (!rc) erase_status(r, &er, db);
        break;
    }
    case ST_ERASE_WHERE: {
        imdb_table *t = imdb_table_by_name(db, st->table);
        if (!t) {
            rc = imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_TABLE, "no table %s", st->table);
            break;
        }
        uint64_t *vids, n;
        if ((rc = select_vids(&x, st, t, true, &vids, &n, NULL, e))) break;
        imdb_erase_ent *ents = n ? imdb_alloc_array(n, sizeof *ents, e) : NULL;
        if (n && !ents) {
            imdb_free(vids);
            rc = e->code;
            break;
        }
        for (uint64_t i = 0; i < n; i++) {
            ents[i].table = t->s.id;
            ents[i].vid = vids[i];
        }
        imdb_free(vids);
        imdb_erase_report er;
        rc = imdb_erase_versions(db, ents, (uint32_t)n, &er, e);
        if (!rc) erase_status(r, &er, db);
        break;
    }
    case ST_ERASE_ROLE: { /* L stage 2: op 12's role entries alone (docs/roles-design.md §11) */
        imdb_erase_report er;
        if (!(rc = imdb_erase_role(db, st->table, &er, e))) erase_role_status(r, &er, db);
        break;
    }
    case ST_VERIFY: rc = exec_verify(&x, r, e); break;
    case ST_SHOW_TABLES:
    case ST_SHOW_INDEXES:
    case ST_SHOW_RETENTION:
    case ST_SHOW_DIGEST:
    case ST_SHOW_HISTORY:
    case ST_SHOW_LOG:
    case ST_SHOW_LAKE:
    case ST_SHOW_IDENTITY:
    case ST_SHOW_REPLICAS:
    case ST_SHOW_REPLICATION:
    case ST_SHOW_ERASURE:
    case ST_SHOW_MEMORY:
    case ST_SHOW_STATS:
    case ST_SHOW_TRANSACTIONS: rc = exec_show(&x, st, r, e); break;
    case ST_SET: {
        gset g0; /* s102 (D40 #15): the settings before this SET (its prior, or a SET LOCAL's masked value) */
        gset_take(ss, &g0);
        if (st->set_reset) { /* s107: RESET, SET ... TO DEFAULT, SET TIME ZONE DEFAULT and LOCAL: the session's start value */
            rc = guc_reset(ss, st, txn, &g0, r, e);
            break;
        }
        if (strcmp(st->set_name, "timezone") == 0) { /* P2: SET TIME ZONE 'name' (or timezone = 'name'), DEFAULT, LOCAL */
            const struct imdb_tz *z = NULL;
            if (!st->set_zone) {
                rc = imdb_fail(e, IMDB_ERR_INVALID, "timezone takes a zone's name as a string ('Europe/London'), DEFAULT or LOCAL");
            } else if (!st->set_value[0]) {
                ss->zone = NULL;
                ss->zone_name[0] = 0;
                ss->zone_own = NULL; /* s97; s102: the last offset's freed once nothing holds it (guc_after_set) */
            } else {
                imdb_tz *own = NULL; /* s97 (D40 #20): a POSIX offset, PostgreSQL's last try, once tzdata names none */
                rc = imdb_db_zone(db, st->set_value, strlen(st->set_value), &z, e);
                if (rc == IMDB_ERR_INVALID) {
                    imdb_err e2 = {0};
                    int prc = imdb_tz_posix_fixed(st->set_value, strlen(st->set_value), &own, &e2);
                    if (!prc) imdb_err_clear(e), rc = IMDB_OK, z = own;
                    else if (prc != IMDB_ERR_INVALID) { /* refused by name; s112: the lookup's error cleared first (imdb_fail_from
                                                         * records nothing over one: the code was the rule's, the words the lookup's) */
                        imdb_err_clear(e);
                        rc = imdb_fail_from(e, &e2, "%s", e2.msg);
                    }
                }
                if (!rc) { /* the last offset's freed once nothing holds it (guc_after_set: a level's prior may) */
                    ss->zone_own = own;
                    ss->zone = z;
                    memcpy(ss->zone_name, st->set_value, strlen(st->set_value) + 1);
                }
            }
        } else if (strcmp(st->set_name, "cross_check") == 0) {
            if (strcmp(st->set_value, "on") == 0 || strcmp(st->set_value, "1") == 0 || strcmp(st->set_value, "true") == 0) ss->cross_check = true;
            else if (strcmp(st->set_value, "off") == 0 || strcmp(st->set_value, "0") == 0 || strcmp(st->set_value, "false") == 0) ss->cross_check = false;
            else rc = imdb_fail(e, IMDB_ERR_INVALID, "cross_check is on or off");
        } else if (strcmp(st->set_name, "access_path") == 0) {
            if (strcmp(st->set_value, "auto") == 0) ss->access_path = IMDB_PATH_AUTO;
            else if (strcmp(st->set_value, "index") == 0) ss->access_path = IMDB_PATH_INDEX;
            else if (strcmp(st->set_value, "scan") == 0) ss->access_path = IMDB_PATH_SCAN;
            else if (strcmp(st->set_value, "store") == 0) ss->access_path = IMDB_PATH_STORE;
            else if (strcmp(st->set_value, "ordered") == 0) ss->access_path = IMDB_PATH_ORDERED;
            else rc = imdb_fail(e, IMDB_ERR_INVALID, "access_path is auto, index, scan, store or ordered");
        } else if (strcmp(st->set_name, "join_plan") == 0) {
            if (strcmp(st->set_value, "auto") == 0) ss->join_plan = IMDB_JOIN_AUTO;
            else if (strcmp(st->set_value, "hash") == 0) ss->join_plan = IMDB_JOIN_HASH;
            else if (strcmp(st->set_value, "index") == 0) ss->join_plan = IMDB_JOIN_INDEX;
            else rc = imdb_fail(e, IMDB_ERR_INVALID, "join_plan is auto, hash or index");
        } else if (strcmp(st->set_name, "identity") == 0) {
            if (strcmp(st->set_value, "on") == 0 || strcmp(st->set_value, "1") == 0 || strcmp(st->set_value, "true") == 0) ss->show_identity = true;
            else if (strcmp(st->set_value, "off") == 0 || strcmp(st->set_value, "0") == 0 || strcmp(st->set_value, "false") == 0) ss->show_identity = false;
            else rc = imdb_fail(e, IMDB_ERR_INVALID, "identity is on or off");
        } else if (strcmp(st->set_name, "sync_replicas") == 0 || strcmp(st->set_name, "sync_timeout_ms") == 0) {
            bool k = strcmp(st->set_name, "sync_replicas") == 0;
            int64_t v;
            imdb_err ep = {0}; /* the range is the message, whatever the literal was */
            if (db->replica) rc = imdb_fail(e, IMDB_ERR_STATE, "%s is a primary's setting", st->set_name);
            else if (imdb_parse_int64(st->set_value, strlen(st->set_value), &v, &ep) || v < (k ? 0 : 1) ||
                     v > (k ? IMDB_MAX_SYNC_REPLICAS : IMDB_MAX_SYNC_TIMEOUT_MS))
                rc = imdb_fail(e, IMDB_ERR_INVALID, k ? "sync_replicas is 0 to %u" : "sync_timeout_ms is 1 to %u",
                               k ? IMDB_MAX_SYNC_REPLICAS : IMDB_MAX_SYNC_TIMEOUT_MS);
            else if (k) ss->sync_replicas = (uint32_t)v;
            else ss->sync_wait_ms = (uint32_t)v;
        } else if (strcmp(st->set_name, "statement_memory") == 0) { /* R2: bytes; 0: the default */
            int64_t v;
            imdb_err ep = {0}; /* the range is the message, whatever the literal was */
            if (imdb_parse_int64(st->set_value, strlen(st->set_value), &v, &ep) || v < 0 ||
                (v && ((uint64_t)v < IMDB_MIN_STATEMENT_MEMORY || (uint64_t)v > IMDB_MAX_STATEMENT_MEMORY)))
                rc = imdb_fail(e, IMDB_ERR_INVALID, "statement_memory is 0 (the default) or %llu to %llu bytes",
                               (unsigned long long)IMDB_MIN_STATEMENT_MEMORY, (unsigned long long)IMDB_MAX_STATEMENT_MEMORY);
            else if (gate_role(ss) && (uint64_t)v > imdb_query_share(db->mem_limit)) /* N1e: a role's share, no more */
                rc = imdb_fail(e, IMDB_ERR_PRIVILEGE, "permission denied: statement_memory past the default (%llu bytes) "
                                                      "needs a superuser",
                               (unsigned long long)imdb_query_share(db->mem_limit));
            else ss->stmt_memory = (uint64_t)v;
        } else if (strcmp(st->set_name, "slow_statement_ms") == 0) { /* P1 M2: the event log's slow statements */
            int64_t v;
            imdb_err ep = {0};
            if (imdb_parse_int64(st->set_value, strlen(st->set_value), &v, &ep) || v < 0 || v > IMDB_MAX_STATEMENT_TIMEOUT_MS)
                rc = imdb_fail(e, IMDB_ERR_INVALID, "slow_statement_ms is 0 (none) to %u milliseconds", IMDB_MAX_STATEMENT_TIMEOUT_MS);
            else ss->slow_ms = (uint32_t)v;
        } else if (strcmp(st->set_name, "statement_row_limit") == 0) { /* D8 #4: rows tested; 0: none */
            int64_t v;
            imdb_err ep = {0};
            if (imdb_parse_int64(st->set_value, strlen(st->set_value), &v, &ep) || v < 0 || (uint64_t)v > IMDB_MAX_STATEMENT_ROW_LIMIT)
                rc = imdb_fail(e, IMDB_ERR_INVALID, "statement_row_limit is 0 (none) to %llu rows", (unsigned long long)IMDB_MAX_STATEMENT_ROW_LIMIT);
            else if (!(rc = set_within_cap(ss, "statement_row_limit", (uint64_t)v, ss->caps.row_limit, e))) ss->row_limit = (uint64_t)v;
        } else if (strcmp(st->set_name, "transaction_timeout") == 0 || strcmp(st->set_name, "idle_in_transaction_timeout") == 0) {
            bool idle = st->set_name[0] == 'i'; /* R4: milliseconds; 0: none; at the next BEGIN */
            int64_t v;
            imdb_err ep = {0}; /* the range is the message, whatever the literal was */
            if (imdb_parse_int64(st->set_value, strlen(st->set_value), &v, &ep) || v < 0 || v > IMDB_MAX_STATEMENT_TIMEOUT_MS)
                rc = imdb_fail(e, IMDB_ERR_INVALID, "%s is 0 (none) to %u milliseconds", st->set_name, IMDB_MAX_STATEMENT_TIMEOUT_MS);
            else if (!(rc = set_within_cap(ss, st->set_name, (uint64_t)v, idle ? ss->caps.idle_ms : ss->caps.txn_ms, e))) {
                if (idle) ss->idle_timeout_ms = (uint32_t)v;
                else ss->txn_timeout_ms = (uint32_t)v;
            }
        } else if (strcmp(st->set_name, "statement_timeout") == 0) { /* R1: milliseconds; 0: none */
            int64_t v;
            imdb_err ep = {0}; /* the range is the message, whatever the literal was */
            if (imdb_parse_int64(st->set_value, strlen(st->set_value), &v, &ep) || v < 0 || v > IMDB_MAX_STATEMENT_TIMEOUT_MS)
                rc = imdb_fail(e, IMDB_ERR_INVALID, "statement_timeout is 0 (none) to %u milliseconds",
                               IMDB_MAX_STATEMENT_TIMEOUT_MS);
            else if (!(rc = set_within_cap(ss, "statement_timeout", (uint64_t)v, ss->caps.stmt_ms, e))) ss->stmt_timeout_ms = (uint32_t)v;
        } else if (strcmp(st->set_name, "default_transaction_isolation") == 0) { /* E3: a BEGIN's level naming none */
            const char *v = st->set_value;
            if (!strcmp(v, "serializable")) ss->default_iso = IMDB_ISO_SERIALIZABLE;
            else if (!strcmp(v, "snapshot") || !strcmp(v, "repeatable read")) ss->default_iso = IMDB_ISO_SNAPSHOT;
            else if (!strcmp(v, "read committed") || !strcmp(v, "read uncommitted")) ss->default_iso = IMDB_ISO_READ_COMMITTED;
            else rc = imdb_fail(e, IMDB_ERR_INVALID, "default_transaction_isolation is serializable, snapshot (repeatable read) or "
                                "read committed (read uncommitted)");
            if (!rc) ss->default_iso_unc = !strcmp(v, "read uncommitted"); /* slice 3a: the name SHOW gives back */
        } else if (strcmp(st->set_name, "default_transaction_read_only") == 0) { /* N2a slice 3a: PostgreSQL's boolean spellings */
            const char *v = st->set_value;
            if (!strcmp(v, "on") || !strcmp(v, "true") || !strcmp(v, "1") || !strcmp(v, "yes")) ss->default_ro = true;
            else if (!strcmp(v, "off") || !strcmp(v, "false") || !strcmp(v, "0") || !strcmp(v, "no")) ss->default_ro = false;
            else rc = imdb_fail(e, IMDB_ERR_INVALID, "default_transaction_read_only is on or off");
        } else if (strcmp(st->set_name, "application_name") == 0) { /* N2a slice 3b: the parser applied imdb_app_name */
            memcpy(ss->app_name, st->set_value, sizeof ss->app_name);
            ss->app_name[sizeof ss->app_name - 1] = 0;
        } else if (strcmp(st->set_name, "extra_float_digits") == 0) { /* slice 3b: PostgreSQL 14's text at 1, 2 and 3 */
            int64_t v;
            if (imdb_parse_int64(st->set_value, strlen(st->set_value), &v, e)) rc = e->code;
            else if (v < -15 || v > 3)
                rc = imdb_fail(e, IMDB_ERR_INVALID, "%lld is outside the valid range for parameter \"extra_float_digits\" (-15 .. 3)",
                               (long long)v);
            else if (v < 1)
                rc = imdb_fail(e, IMDB_ERR_UNSUPPORTED, "extra_float_digits below 1 (PostgreSQL rounds a float's text there): "
                                                        "imagedb's float text always reads back, as PostgreSQL's at 1 to 3");
            else ss->efd = (uint8_t)v;
        } else if (strcmp(st->set_name, "datestyle") == 0) { /* slice 3b: ISO and an order (imagedb writes ISO alone) */
            int ord = -1;
            bool bad = false;
            const char *v = st->set_value;
            while (*v && !bad) {
                while (*v == ' ' || *v == ',') v++;
                size_t n = strcspn(v, " ,");
                if (!n) break;
#define DSW(w) (n == sizeof w - 1 && !memcmp(v, w, n))
                if (DSW("iso")) {
                } else if (DSW("mdy") || DSW("us") || DSW("noneuro") || DSW("noneuropean")) ord = 0;
                else if (DSW("dmy") || DSW("euro") || DSW("european")) ord = 1;
                else if (DSW("ymd")) ord = 2;
                else bad = true;
#undef DSW
                v += n;
            }
            if (bad)
                rc = imdb_fail(e, IMDB_ERR_INVALID, "invalid value for parameter \"DateStyle\": ISO and an order alone (MDY, DMY, "
                                                    "YMD): imagedb writes dates as ISO");
            else if (ord >= 0) ss->dsorder = (uint8_t)ord;
        } else if (strcmp(st->set_name, "client_encoding") == 0) { /* slice 3b: UTF8 alone, by PostgreSQL's clean rule */
            char c[16];
            size_t k = 0;
            for (const char *v = st->set_value; *v && k < sizeof c - 1; v++)
                if ((*v >= 'a' && *v <= 'z') || (*v >= '0' && *v <= '9')) c[k++] = *v;
            c[k] = 0;
            if (strcmp(c, "utf8")) rc = imdb_fail(e, IMDB_ERR_UNSUPPORTED, "client_encoding: UTF8 alone");
        } else if (!strcmp(st->set_name, "is_superuser") || !strcmp(st->set_name, "server_version") ||
                   !strcmp(st->set_name, "server_version_num") || !strcmp(st->set_name, "server_encoding") ||
                   !strcmp(st->set_name, "integer_datetimes") || !strcmp(st->set_name, "in_hot_standby") ||
                   !strcmp(st->set_name, "max_identifier_length") ||
                   !strcmp(st->set_name, "max_index_keys")) { /* slice 3b: PostgreSQL's read-only ones (its 55P02; 0A000 here);
                                                               * D42 #6 (arrays A1): max_index_keys */
            rc = imdb_fail(e, IMDB_ERR_UNSUPPORTED, "parameter \"%s\" cannot be changed", st->set_name);
        } else if (strcmp(st->set_name, "min_commit") == 0) {
            int64_t v;
            if (imdb_parse_int64(st->set_value, strlen(st->set_value), &v, e) || v < 0)
                rc = imdb_fail(e, IMDB_ERR_INVALID, "min_commit is a commit number (0: no requirement)");
            else ss->min_commit = (uint64_t)v;
        } else if (pas_find(st->set_name) >= 0) { /* s109: a passive setting, PostgreSQL's values that change nothing here */
            rc = pas_set(ss, pas_find(st->set_name), st->set_value, e);
        } else if (strcmp(st->set_name, "standard_conforming_strings") == 0 || strcmp(st->set_name, "intervalstyle") == 0) {
            bool scs = st->set_name[0] == 's', on = false; /* s109: SHOW's one value each, taken as SET */
            if (scs ? !pas_bool(st->set_value, &on) || !on : strcmp(st->set_value, "postgres") != 0)
                rc = imdb_fail(e, IMDB_ERR_UNSUPPORTED, scs ? "standard_conforming_strings is on in imagedb (a backslash in a string is a "
                                                               "character)"
                                                             : "IntervalStyle is postgres in imagedb (its INTERVAL text)");
        } else {
            rc = imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_OBJECT, "unknown setting %s (cross_check, access_path, join_plan, identity, min_commit, idle_in_transaction_timeout, statement_memory, statement_row_limit, statement_timeout, slow_statement_ms, sync_replicas, transaction_timeout, sync_timeout_ms, default_transaction_isolation, default_transaction_read_only, application_name, extra_float_digits, DateStyle, client_encoding)",
                           st->set_name);
        }
        if (!rc && ss->enforce) su_note(ss, st->set_name); /* N1e stage two: what demoted_reset may take back */
        if (!rc) { /* s102: a block's SET noted, a SET LOCAL outside one undone; a name the table lacks by what changed */
            gset g1;
            gset_take(ss, &g1);
            uint32_t gm = gset_groups(st->set_name) | gset_differ(&g0, &g1);
            rc = guc_after_set(ss, gm, st->set_local, txn, &g0, r, e);
        }
        if (!rc) snprintf(r->status, sizeof r->status, "SET %s = %s", st->set_name, st->set_value);
        break;
    }
    }
    if (ceiling) imdb_heap_ceiling_set(0, 0);
    db->ro_stmt = ro_prev; /* N2a slice 3a: before the commit, the FOREIGN KEYs' check and the policies */
    wceil_lift(&x); /* P2 S8: a write that left before lifting its own (an error), before its savepoint is restored */
    if (!rc) rc = res_arrays(st, r, e); /* D42 #6: no catalog array leaves in a result (SELECT * leaves them out) */
    if (!rc) rc = res_labels(r, db, e); /* F3g: its ENUM columns' labels, before any commit: a failure rolls a write back */
    if (wr) {
        bool fkran = !rc && db->in_txn; /* E3: the check below reads its rows' FOREIGN KEYs' other sides */
        if (!rc && db->in_txn) rc = imdb_fk_check(db, sp.ntx, e); /* F2b-2: its writes' FOREIGN KEYs, at the statement's end */
        if (rc) {
            if (db->active == &ss->txn) imdb_txn_ser_dropped(db, &ss->txn, sp.ntx, fkran); /* E3: what its rows read, checked no more */
            imdb_savepoint_restore(db, sp);
            if (autocommit) imdb_rollback(db);
            else if (rc == IMDB_ERR_CONFLICT) imdb_txn_doom(&ss->txn, e->msg); /* first committer won */
        } else if (autocommit) {
            rc = imdb_commit(db, e);
        }
    }
    if (ss->txn.open && ss->txn.doomed) imdb_txn_discard(db, &ss->txn); /* it can only roll back now */
    if (!db->in_txn && !db->active) imdb_maintain(db, e); /* between transactions only */
    /* group commit: a commit that waits for its replicas is made durable first (ship sends only what DURABLE names: a
     * deferred commit's acknowledgement could not come before its group's sync) */
    if (!rc && ss->sync_replicas && db->group_last) rc = imdb_group_sync(db, e);
    if (!rc && db->seq > seq_before && !db->failed) {
        /* the commit is durable here whatever the replicas say: they change only what the caller is told */
        imdb_repl_outcome *o = &ss->last_repl;
        memset(o, 0, sizeof *o);
        o->seq = db->seq;
        o->wanted = ss->sync_replicas;
        if (ss->sync_replicas) {
            uint32_t got = 0, wait = ss->sync_wait_ms ? ss->sync_wait_ms : 10000;
            struct timespec t0, t1;
            clock_gettime(CLOCK_MONOTONIC, &t0);
            imdb_err ew = {0};
            int wrc = imdb_replicas_wait(db, db->seq, ss->sync_replicas, wait, &got, &ew);
            clock_gettime(CLOCK_MONOTONIC, &t1);
            o->confirmed = got;
            o->waited_ms = (uint32_t)((t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000);
            o->kind = wrc ? IMDB_REPL_UNCHECKED : got < ss->sync_replicas ? IMDB_REPL_UNKNOWN : IMDB_REPL_CONFIRMED;
            if (wrc)
                imdb_warn(db, "commit %llu is durable here, but its replicas could not be checked: %s",
                          (unsigned long long)db->seq, ew.msg);
            else if (got < ss->sync_replicas)
                imdb_warn(db, "commit %llu is durable here, but only %u of %u replicas acknowledged it within %u ms",
                          (unsigned long long)db->seq, got, ss->sync_replicas, wait);
            size_t used = strlen(r->status);
            snprintf(r->status + used, sizeof r->status - used, "%scommit %llu %s %u of %u replicas", used ? "; " : "",
                     (unsigned long long)db->seq,
                     o->kind == IMDB_REPL_CONFIRMED ? "replicated: confirmed by"
                     : o->kind == IMDB_REPL_UNKNOWN ? "durable here; replication unknown: acknowledged by"
                                                    : "durable here; replication not checked:",
                     got, ss->sync_replicas);
        }
    }
done:
    { /* P1 M1: the statement's class, time and outcome (from the point it starts to run) */
        int k = stmt_class(st->kind);
        db->stats.stmts[k]++;
        imdb_hist_add(&db->stats.stmt_lat[k], (mono_ns() - now_ns) / 1000u);
        if (rc)
            db->stats.fails[rc == IMDB_ERR_CONFLICT ? IMDB_SF_CONFLICT : rc == IMDB_ERR_LIMIT ? IMDB_SF_LIMIT
                            : rc == IMDB_ERR_CANCELLED ? IMDB_SF_CANCELLED : IMDB_SF_OTHER]++;
        if (rc == IMDB_ERR_PRIVILEGE && ss->enforce) priv_note(ss, sql, len); /* N1e stage two: Gates B and C, a SET's cap */
    }
    ss->rows_tested = x.tested; /* D8 #4: the first plan's count, for the caller and the tests */
    if (ss->txn.open) ss->txn.last_ns = mono_ns(); /* R4: idle from here */
    if (ceiling) imdb_heap_ceiling_set(0, 0);
    db->ro_stmt = ro_prev; /* N2a slice 3a */
    wceil_lift(&x); /* P2 S8: a write that left before lifting its own */
    { /* P1 M2: a slow statement (its shape: no row value) and the handle's failure, once, in the event log */
        uint64_t us = (mono_ns() - now_ns) / 1000u;
        if (ss->slow_ms && us >= (uint64_t)ss->slow_ms * 1000u && db->events_fd >= 0) {
            char shape[1024];
            imdb_sql_shape(sql, len, shape, sizeof shape);
            const char *cn = stmt_class_name[stmt_class(st->kind)];
            imdb_event_begin(db, "slow");
            imdb_event_str(db, "class", cn, strlen(cn));
            if (pname) imdb_event_str(db, "prepared", pname, strlen(pname)); /* P2 S9: its shape is the prepared text's */
            imdb_event_int(db, "ms", (int64_t)(us / 1000u));
            imdb_event_str(db, "path", r->path, strlen(r->path));
            imdb_event_int(db, "rows_tested", (int64_t)x.tested);
            imdb_event_int(db, "rc", rc);
            imdb_event_int(db, "cross_check", ss->cross_check ? 1 : 0); /* both plans' time when 1 */
            imdb_event_str(db, "shape", shape, strlen(shape));
            imdb_event_end(db);
        }
        if (db->failed) imdb_event_failed(db, rc ? e->msg : db->warning);
    }
    /* P1 M1: the end is exported at once when an export during the statement said it runs (else an idle copy would
     * show it running until its next statement), or when the handle failed and no export has said so yet */
    bool said_running = db->stmt_start_ns && db->stats_last_ns >= db->stmt_start_ns;
    db->stmt_start_ns = 0;
    imdb_stats_tick(db, said_running || (db->failed && !db->stats_said_failed));
    if (!rc) res_zone(r, &x.env); /* P2 */
    if (rc) { /* N2a slice 1: its verb kept (the statement's, run or not: a COMMIT of an aborted block is answered ROLLBACK) */
        char vb[sizeof r->verb];
        memcpy(vb, r->verb, sizeof vb);
        imdb_result_free(r);
        memcpy(r->verb, vb, sizeof vb);
    }
    xfree(&x);
    stmt_drop(st, owned);
    return rc;
}

/* P2 S9: a literal's value as a parameter of its own type (EXECUTE's undeclared values) */
static int xval_param(const imdb_xval *v, imdb_value *out, imdb_err *e)
{
    memset(out, 0, sizeof *out);
    out->type = v->type;
    out->scale = v->scale;
    out->null = v->null;
    if (v->null) return IMDB_OK; /* NULL has no payload to convert. */
    if (imdb_type_bytes(v->type)) out->s = v->s, out->len = v->len;
    else if (v->type == IMDB_T_FLOAT64) out->i = imdb_f64_key(v->f);
    else if (v->type == IMDB_T_INTERVAL) imdb_x_to_iv(v, out); /* F3f */
    else if (v->type == IMDB_T_DECIMAL) { /* F3e: to 38 digits, the wide form once past an int64 (a column takes its own) */
        if (v->i >= imdb_pow10_128(IMDB_DEC_MAX_DIGITS) || v->i <= -imdb_pow10_128(IMDB_DEC_MAX_DIGITS))
            return imdb_fail(e, IMDB_ERR_LIMIT, "a value past 38 digits");
        imdb_dec_set(out, v->i, v->i < INT64_MIN || v->i > INT64_MAX);
    } else if (v->i < INT64_MIN || v->i > INT64_MAX) return imdb_fail(e, IMDB_ERR_LIMIT, "a value past 18 digits");
    else out->i = (int64_t)v->i;
    return IMDB_OK;
}

/* P2 S9: EXECUTE: its values bound as the prepared statement's $1..$n (a declared type: the value converted to it
 * exactly, as into a column of that type, or refused; undeclared: the literal's own type, and a NULL or an expression,
 * which has none, refused), then that statement run in the EXECUTE's place: one pass through its own transaction,
 * ceiling, statistics and event paths, as its own kind. Its names and types bind now, as written out they would */
static int exec_execute(imdb_session *ss, const sql_stmt *st, const char *sql, const imdb_value *params, uint32_t nparams,
                        imdb_result *r, imdb_err *e)
{
    prep_entry *p = prep_find(ss, st->prep_name);
    if (!p) return imdb_fail(e, IMDB_ERR_NOTFOUND, "no prepared statement %s", st->prep_name);
    if (p->nptype && st->rowlen > p->nptype)
        return imdb_fail(e, IMDB_ERR_INVALID, "EXECUTE %s passes %u values: its PREPARE declares %u", p->name, st->rowlen,
                         p->nptype);
    xctx px = {.ss = ss, .db = ss->db, .sql = sql, .params = params, .nparams = nparams, .st = st};
    px.env.check = xenv_check;
    px.env.subq = xenv_subq;
    px.env.ctx = &px;
    px.env.arena = &px.arena;
    px.env.zone = ss->zone; /* P2 */
    px.env.now_us = ss->txn.open ? ss->txn.begin_us : imdb_now_us(); /* F2a */
    px.env.has_now = true;
    px.env.zone_get = xenv_zone;
    px.env.edb = ss->db; /* F3g */
    imdb_value vals[IMDB_MAX_PARAMS];
    int rc = IMDB_OK;
    for (uint16_t i = 0; !rc && i < st->rowlen; i++) {
        const sql_lit *l = &st->vals[i];
        imdb_err e2 = {0};
        if (i < p->nptype && p->ptypes[i].type) { /* N2a: a hole (imdb_prepare_ex's type 0) as undeclared */
            imdb_column c;
            memset(&c, 0, sizeof c);
            c.type = p->ptypes[i].type;
            c.scale = p->ptypes[i].scale;
            c.precision = p->ptypes[i].precision;
            if (c.type == IMDB_T_ENUM && enum_named(&px, st, p->ptypes[i].tname, &c.eid, &e2)) { /* F3g: by its name, now */
                rc = imdb_fail_from(e, &e2, "EXECUTE %s, value %u: %s", p->name, i + 1u, e2.msg);
                break;
            }
            c.flags = IMDB_COL_NULLABLE;
            snprintf(c.name, sizeof c.name, "$%u", i + 1u);
            if (bind_lit(&px, l, &c, false, &vals[i], &e2))
                rc = imdb_fail_from(e, &e2, "EXECUTE %s, value %u: %s", p->name, i + 1u, e2.msg);
        } else if (l->kind == LIT_NULL || l->kind == LIT_EXPR) {
            rc = imdb_fail(e, IMDB_ERR_INVALID, "EXECUTE %s, value %u: %s has no type of its own: declare it (PREPARE %s (type, ...))",
                           p->name, i + 1u, l->kind == LIT_NULL ? "NULL" : "an expression", p->name);
        } else {
            imdb_xval v;
            if (bind_xlit(&px, l, &v, &e2) || xval_param(&v, &vals[i], &e2))
                rc = imdb_fail_from(e, &e2, "EXECUTE %s, value %u: %s", p->name, i + 1u, e2.msg);
        }
    }
    const imdb_value *pv = vals;
    uint32_t pn = st->rowlen;
    if (!st->rowlen && nparams) pv = params, pn = nparams; /* EXECUTE name with no values: the API's, as given */
    if (!rc) {
        rc = exec_stmt_body(ss, p->st, false, p->sql, p->len, pv, pn, p->name, r, e);
        if (!rc) p->uses++; /* runs that ran to their end */
    }
    xfree(&px);
    return rc;
}

static int exec_one_body(imdb_session *ss, const char *sql, size_t len, const imdb_value *params, uint32_t nparams,
                         imdb_result *r, imdb_err *e)
{
    imdb_result_init(r);
    r->byte_cap = workspace_of(ss);
    sql_stmt *st = imdb_alloc(sizeof *st, e);
    if (!st) return e->code;
    int rc = imdb_sql_parse(sql, len, st, e);
    if (rc) {
        imdb_free(st);
        return rc;
    }
    if (st->kind == ST_EXECUTE) { /* P2 S9: the prepared statement in its place */
        rc = exec_execute(ss, st, sql, params, nparams, r, e);
        stmt_drop(st, true);
        return rc;
    }
    return exec_stmt_body(ss, st, true, sql, len, params, nparams, NULL, r, e);
}

/* P2 S9: the API's (sql.h); a name as SQL would fold it: an identifier, lowercase */
static int prep_name_ok(const char *name, imdb_err *e)
{
    size_t n = strlen(name);
    if (!imdb_ident_valid(name, n)) return imdb_fail(e, IMDB_ERR_INVALID, "invalid prepared statement name");
    for (size_t i = 0; i < n; i++)
        if (name[i] >= 'A' && name[i] <= 'Z') return imdb_fail(e, IMDB_ERR_INVALID, "prepared statement name not folded to lowercase");
    return IMDB_OK;
}

int imdb_prepare(imdb_session *s, const char *name, const char *sql, size_t len, imdb_err *e)
{
    if (prep_name_ok(name, e)) return e->code;
    return prep_add(s, name, sql, len, NULL, 0, e);
}

/* N2a: PREPARE's declared types from the API (the extended protocol's Parse): the same registry and rules, a type 0 a
 * parameter left to its uses; strict, one form a type: a field another type's refused */

int imdb_stmt_probe(const char *sql, size_t len, int *klass, uint16_t *nparam, bool *txexit, imdb_err *e)
{
    sql_stmt *st = imdb_alloc(sizeof *st, e);
    if (!st) return e->code;
    int rc = imdb_sql_parse(sql, len, st, e);
    if (!rc) {
        int k = st->kind;
        *nparam = st->nparam;
        *txexit = k == ST_COMMIT || k == ST_ROLLBACK || k == ST_ROLLBACK_TO;
        *klass = k == ST_SELECT || k == ST_INSERT || k == ST_UPDATE || k == ST_DELETE ? IMDB_STMT_PREPARABLE
                 : k == ST_SHOW_VAR || k == ST_SHOW_TIMEZONE ? IMDB_STMT_SHOW /* N2a slice 3a: described unrun */
                 : k == ST_EXPLAIN ? IMDB_STMT_EXPLAIN /* s104 (D40 #7): described unrun, its plan made at the Execute */
                 : k == ST_VERIFY || k == ST_COPY_TO || k == ST_COPY_FROM || k == ST_EXECUTE ||
                         (imdb_stmt_verb(k) && !strcmp(imdb_stmt_verb(k), "SHOW"))
                     ? IMDB_STMT_ROWS
                     : IMDB_STMT_PLAIN;
        imdb_sql_stmt_free(st);
    }
    imdb_free(st);
    return rc;
}

bool imdb_prepared_has(const imdb_session *s, const char *name) { return prep_find(s, name) != NULL; }

/* N2a slice 3a: an IMDB_STMT_SHOW's columns as its run gives them, no row (the extended protocol's Describe): SHOW name's one
 * TEXT column by the setting's spelling, SHOW TIME ZONE's; a name imagedb has not refused as its run refuses it (42704) */
/* s104 (D40 #7): EXPLAIN through the extended protocol: the columns its run gives (exec_explain's item and detail), whatever it
 * explains, no row; its rows, the plan, made at the Execute by its text run as written (PostgreSQL's QUERY PLAN is one column,
 * imagedb's two: the simple protocol's difference already) */
int imdb_explain_describe(imdb_result *r, imdb_err *e)
{
    res_cols(r, 2);
    res_name(r, 0, "item");
    res_name(r, 1, "detail");
    return res_finish(r, e);
}

int imdb_show_describe(const imdb_session *ss, const char *sql, size_t len, imdb_result *r, imdb_err *e)
{
    sql_stmt *st = imdb_alloc(sizeof *st, e);
    if (!st) return e->code;
    int rc = imdb_sql_parse(sql, len, st, e);
    if (!rc) {
        const char *col = NULL;
        char buf[64];
        if (st->kind == ST_SHOW_TIMEZONE) col = "TimeZone";
        else if (st->kind != ST_SHOW_VAR) rc = imdb_fail(e, IMDB_ERR_INVALID, "not a SHOW of a setting");
        else if (!show_var(ss, st->set_name, &col, buf, sizeof buf))
            rc = imdb_fail(e, IMDB_ERR_NOTFOUND, "unrecognized configuration parameter \"%s\"", st->set_name);
        if (!rc) {
            res_cols(r, 1);
            res_name(r, 0, col);
            rc = res_finish(r, e);
        }
        imdb_sql_stmt_free(st);
    }
    imdb_free(st);
    return rc;
}
int imdb_prepare_ex(imdb_session *s, const char *name, const char *sql, size_t len, const imdb_param_desc *types,
                    uint16_t ntypes, imdb_err *e)
{
    /* a name SQL cannot spell ($ then an identifier): the front end's own, never a PREPARE's or EXECUTE's */
    if (name[0] == '$' ? !imdb_ident_valid(name + 1, strlen(name + 1)) && imdb_fail(e, IMDB_ERR_INVALID, "invalid prepared statement name") : prep_name_ok(name, e))
        return e->code;
    if (ntypes > IMDB_MAX_PARAMS) return imdb_fail(e, IMDB_ERR_LIMIT, "more than %u declared parameter types", IMDB_MAX_PARAMS);
    if (ntypes && !types) return imdb_fail(e, IMDB_ERR_INVALID, "declared parameter types: none given");
    sql_ptype pt[IMDB_MAX_PARAMS];
    memset(pt, 0, (size_t)ntypes * sizeof *pt);
    for (uint16_t i = 0; i < ntypes; i++) {
        const imdb_param_desc *d = &types[i];
        unsigned k = i + 1u;
        if (!d->type) { /* undeclared: its uses decide */
            if (d->scale || d->width || d->eid) return imdb_fail(e, IMDB_ERR_INVALID, "parameter $%u: no type, yet a type's field", k);
            continue;
        }
        if (d->type == IMDB_T_I2ARRAY) /* D42 #6: by name */
            return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "parameter $%u: a %s is no parameter's type", k, imdb_type_name(d->type));
        if (d->type < IMDB_T_INT64 || d->type > IMDB_T_LAST) return imdb_fail(e, IMDB_ERR_INVALID, "parameter $%u: not a column type", k);
        if (d->scale && d->type != IMDB_T_DECIMAL) return imdb_fail(e, IMDB_ERR_INVALID, "parameter $%u: a scale on a %s", k, imdb_type_name(d->type));
        if (d->scale > IMDB_DEC_MAX_DIGITS) return imdb_fail(e, IMDB_ERR_INVALID, "parameter $%u: a scale past %u", k, IMDB_DEC_MAX_DIGITS);
        if (d->width && d->type != IMDB_T_INT64 && !(d->type == IMDB_T_TEXT && d->width == 1)) /* format 2: a TEXT's 1 a VARCHAR's */
            return imdb_fail(e, IMDB_ERR_INVALID, "parameter $%u: a width on a %s", k, imdb_type_name(d->type));
        if (d->type == IMDB_T_INT64 && !imdb_int_width_ok(d->width)) return imdb_fail(e, IMDB_ERR_INVALID, "parameter $%u: an INT64's width is 16, 32 or 0", k);
        if (d->eid && d->type != IMDB_T_ENUM) return imdb_fail(e, IMDB_ERR_INVALID, "parameter $%u: an ENUM's id on a %s", k, imdb_type_name(d->type));
        pt[i].type = d->type;
        if (d->type == IMDB_T_TEXT && d->width == 1) snprintf(pt[i].tname, sizeof pt[i].tname, "varchar"); /* parse_prepare's mark */
        pt[i].scale = d->scale;
        pt[i].precision = d->type == IMDB_T_INT64 ? d->width : d->type == IMDB_T_DECIMAL ? IMDB_DEC_MAX_DIGITS : 0; /* a Parse has no typmod */
        if (d->type == IMDB_T_ENUM) { /* F3g: a live type now, kept by its name (resolved again at each run) */
            const imdb_enumdef *ed = d->eid ? imdb_enum_def(s->db, d->eid) : NULL;
            const imdb_enum *live = ed ? imdb_enum_by_name(s->db, ed->name) : NULL;
            if (!live || live->dropped_at || live->def->id != d->eid) return imdb_fail(e, IMDB_ERR_NOTFOUND, "parameter $%u: no ENUM type of id %u", k, (unsigned)d->eid);
            snprintf(pt[i].tname, sizeof pt[i].tname, "%s", ed->name);
        }
    }
    return prep_add(s, name, sql, len, pt, ntypes, e);
}

static void cwide_check(const imdb_result *r); /* N1b: below, beside imdb_exec_one */
static void stmt_commit(const imdb_db *db, uint64_t before, imdb_result *r); /* N1b: below, beside imdb_exec_one */

/* s117 part B: at a statement's end (its own commit, if it made one, reported first: stmt_commit), once no engine
 * transaction is open, a value drawn past its sequence's logged reserve gets a new one by a commit of marks alone (db.c
 * imdb_seq_log_reserve), so no copy, a restart's or a promoted replica's, hands it out again: after a refused
 * autocommit statement (its engine transaction rolled back), a block's ROLLBACK, a COMMIT whose block wrote nothing, a
 * doomed or expired block's end. A block's own draws are never logged inside it (no park: a park costs the block's ops,
 * quadratic in a long block, the cost step's record): its COMMIT carries them, as does any commit of another session
 * meanwhile (commit_body); a block still open when the process dies, with no commit after its draw, is the window
 * (db.h, imdb_sequence). A failure is a warning, never the statement's */
static void seq_reserve_end(imdb_db *db)
{
    if (db->in_txn || db->failed || !imdb_seq_any_past(db)) return;
    imdb_err e2 = {0};
    if (imdb_seq_log_reserve(db, &e2))
        imdb_warn(db, "a sequence's new reserve could not be logged (%s): the next commit, a later statement's end or the "
                      "close logs it", e2.msg);
}

int imdb_execute(imdb_session *s, const char *name, const imdb_value *params, uint32_t nparams, imdb_result *res, imdb_err *e)
{
    prep_entry *p = prep_find(s, name);
    if (!p) {
        imdb_result_init(res);
        return imdb_fail(e, IMDB_ERR_NOTFOUND, "no prepared statement %s", name);
    }
    imdb_op_enter(s->db);
    imdb_result_init(res);
    res->byte_cap = workspace_of(s);
    uint64_t before = s->db->stmt_seq;
    int rc = exec_stmt_body(s, p->st, false, p->sql, p->len, params, nparams, p->name, res, e);
    if (!rc) stmt_commit(s->db, before, res);
    if (!rc) p->uses++, cwide_check(res); /* runs that ran to their end */
    seq_reserve_end(s->db); /* s117 part B */
    imdb_op_leave(s->db);
    return rc;
}

/* N2a: a prepared SELECT's columns by the bind-only pass (NEST_TPROBE, CREATE VIEW's: typed as its run types it, nested
 * SELECTs typed and not run, no row read), at the session's read point; a statement of another kind describes no column
 * yet (its RETURNING, and parameters: the slice's next steps) */
int imdb_describe(imdb_session *s, const char *name, imdb_result *res, imdb_param_desc params[IMDB_MAX_PARAMS],
                  uint16_t *nparams, imdb_err *e)
{
    imdb_result_init(res);
    prep_entry *p = prep_find(s, name);
    if (!p) return imdb_fail(e, IMDB_ERR_NOTFOUND, "no prepared statement %s", name);
    /* exec_stmt_body's prelude, each decided for a describe: a failed handle and Gate A (the prepared kind) refuse as for
     * any statement; a doomed transaction takes only ROLLBACK (PostgreSQL refuses Parse and Describe in an aborted one);
     * an expired one is refused, not expired here (its next statement expires it); the group tick, the cancel, the deadline
     * and the row caps have nothing to bound (no row is read) */
    if (s->db->failed) return imdb_fail(e, IMDB_ERR_STATE, "database is in a failed state; reopen it to recover");
    if (s->enforce && gate_kind(s, p->st, e)) return e->code;
    if (s->txn.open && s->txn.doomed) return imdb_fail(e, IMDB_ERR_CONFLICT, "%s", s->txn.doom);
    char why[200];
    if (s->txn.open && imdb_txn_expired(s->db, &s->txn, mono_ns(), why, sizeof why))
        return imdb_fail(e, IMDB_ERR_CANCELLED, "%s; roll back", why);
    imdb_param_desc own[IMDB_MAX_PARAMS];
    imdb_param_desc *pd = params ? params : own;
    uint16_t np = p->st->nparam;
    if (p->nptype > np) np = p->nptype; /* declared past the greatest $n: each listed (PostgreSQL's ParameterDescription) */
    memset(pd, 0, (size_t)np * sizeof *pd);
    for (uint16_t i = 0; i < p->nptype && i < np; i++) { /* declared (PREPARE p (types)): as given, a run converts to them */
        pd[i].type = p->ptypes[i].type;
        pd[i].scale = pd[i].type == IMDB_T_DECIMAL ? p->ptypes[i].scale : 0;
        pd[i].width = pd[i].type == IMDB_T_INT64 ? p->ptypes[i].precision : 0;
    }
    if (nparams) *nparams = np;
    uint8_t kind = p->st->kind;
    if (kind != ST_SELECT && kind != ST_INSERT && kind != ST_UPDATE && kind != ST_DELETE) return IMDB_OK;
    /* the session's read point, as its EXECUTE now would read (read_view: a READ COMMITTED transaction's the newest commit), a
     * begun transaction not started; no swap: a describe sees no pending version, its own or another's, and reads no row */
    imdb_op_enter(s->db);
    xctx px = {.ss = s, .db = s->db, .sql = p->sql, .st = p->st, .dpar = pd, .ndpar = np, .pdecl = p->ptypes, .npdecl = p->nptype};
    px.env.check = xenv_check;
    px.env.subq = xenv_subq;
    px.env.ctx = &px;
    px.env.arena = &px.arena;
    px.env.zone = s->zone;
    px.env.edb = s->db;
    res->byte_cap = workspace_of(s);
    wceil_set(&px); /* R2: its memory a statement's, a SELECT's as EXPLAIN's (a write's own wceil_set keeps it); lifted below */
    int rc = IMDB_OK;
    for (uint16_t i = 0; !rc && i < p->nptype && i < np; i++) /* F3g: a declared ENUM's type by its name, now (EXECUTE's rule) */
        if (pd[i].type == IMDB_T_ENUM) rc = enum_named(&px, p->st, p->ptypes[i].tname, &pd[i].eid, e);
    /* each declared $n a value of its declared type (its zero; an ENUM its first label), bound at each use as a run's value
     * of that type would be: the describe refuses a declaration every run refuses at its use (TEXT for an INT64 column),
     * and takes what a run takes (an INT64 into a DECIMAL; a FLOAT64 beside an INT64 column, compared exactly) */
    imdb_value dv[IMDB_MAX_PARAMS];
    static const uint8_t zeros[16];
    memset(dv, 0, (size_t)np * sizeof *dv);
    for (uint16_t i = 0; !rc && i < p->nptype && i < np; i++) {
        imdb_value *v = &dv[i];
        v->type = pd[i].type;
        v->eid = pd[i].eid;
        if (imdb_type_bytes(v->type)) v->s = zeros, v->len = v->type == IMDB_T_UUID ? 16 : 0;
        if (v->type == IMDB_T_FLOAT64) v->i = imdb_f64_key(0.0);
        if (v->type == IMDB_T_DECIMAL) v->scale = p->ptypes[i].scale, imdb_dec_set(v, 0, imdb_dec_wide(p->ptypes[i].precision));
    }
    px.ddecl = dv;
    if (rc) {
        /* the declared ENUM named no type now: refused, as its EXECUTE would be */
    } else if (kind == ST_SELECT) {
        rc = run_nested(&px, p->st, res, NEST_TPROBE, NULL, NULL, NULL, NULL, e);
        if (!rc) res->has_rows = true; /* a result of rows, none of them (the probe marks none) */
    } else if (kind == ST_INSERT) { /* its rows' values bound (their $n typed), RETURNING typed, nothing written */
        rc = exec_insert(&px, p->st, res, e);
    } else { /* the SET values and WHERE bound, planned as EXPLAIN plans (no row found), RETURNING typed */
        xplain *xp = xp_scratch(e);
        rc = !xp ? e->code : kind == ST_UPDATE ? exec_update(&px, p->st, res, xp, e) : exec_delete(&px, p->st, res, xp, e);
        imdb_free(xp);
    }
    if (!rc && kind != ST_SELECT) { /* a write's result is RETURNING's columns alone */
        res->status[0] = 0;
        res->count = 0, res->has_count = false;
    }
    wceil_lift(&px); /* a write's ceiling (wceil_set), lifted whichever way the pass left, as exec_stmt_body lifts it */
    s->rows_tested = px.tested; /* none: the tests hold it to 0 */
    if (!rc) rc = res_arrays(p->st, res, e); /* D42 #6: the run's rule (res_arrays): a describe's columns are the run's */
    if (!rc) rc = res_labels(res, s->db, e); /* F3g: an ENUM column's labels at the read point, as a statement's finish */
    if (rc) imdb_result_free(res), imdb_result_init(res); /* a refusal hands out no part of a result */
    xfree(&px);
    imdb_op_leave(s->db);
    return rc;
}

int imdb_deallocate(imdb_session *s, const char *name, imdb_err *e)
{
    prep_entry *p = prep_find(s, name);
    if (!p) return imdb_fail(e, IMDB_ERR_NOTFOUND, "no prepared statement %s", name);
    prep_drop(s, (uint16_t)(p - s->prep->e));
    return IMDB_OK;
}

/* One operation (stage 3c-1): the segment cache trims when the outermost ends, so a statement's result holds no
 * pointer into a segment's image (res_put copies TEXT). */
/* N1b: a wide INT64 cell (a SUM's total in an i128) only in a column marked cwide: the server types a column from the
 * mark, never from its cells, so a wide cell outside one could not be sent; the checked builds stop at every statement
 * the suite, the fuzz harnesses and the oracle run */
static void cwide_check(const imdb_result *r)
{
#ifdef IMDB_STORE_CHECKS
    for (uint16_t c = 0; c < r->ncols && c < IMDB_MAX_COLS + 4; c++)
        for (uint64_t i = 0; i < r->nrows; i++) {
            const imdb_cell *cl = &r->cells[i * r->ncols + c];
            if (cl->wide && cl->v.type == IMDB_T_INT64 && !r->cwide[c]) abort();
        }
#else
    (void)r;
#endif
}

/* N1b: the statement's own commit, when it made one (an autocommit write, COMMIT, DDL; COPY's BATCH: its last), for the
 * server's DONE: db->stmt_seq moves at every commit but imdb_maintain's, so a CHECKPOINT the size triggered after the
 * statement is never taken for its commit */
static void stmt_commit(const imdb_db *db, uint64_t before, imdb_result *r)
{
    r->has_commit = db->stmt_seq != before;
    if (!r->has_commit) return;
    r->commit = db->stmt_seq;
    memcpy(r->commit_hash, db->stmt_head, 32);
}

int imdb_exec_one(imdb_session *ss, const char *sql, size_t len, const imdb_value *params, uint32_t nparams,
                  imdb_result *r, imdb_err *e)
{
    imdb_db *db = ss->db;
    imdb_op_enter(db);
    uint64_t before = db->stmt_seq;
    int rc = exec_one_body(ss, sql, len, params, nparams, r, e);
    if (!rc) stmt_commit(db, before, r);
    if (!rc) cwide_check(r);
    seq_reserve_end(db); /* s117 part B */
    imdb_op_leave(db);
    return rc;
}

/* N2a slice 3b: application_name by PostgreSQL 14's rule (pgro4, raw/raw-pg.out): each byte outside printable ASCII a ?,
 * then 63 bytes; the one rule SET's parser and the startup's entry apply */
void imdb_app_name(const uint8_t *in, size_t n, char out[IMDB_MAX_IDENT + 1])
{
    size_t k = 0;
    for (; k < n && k < IMDB_MAX_IDENT; k++) out[k] = in[k] >= 0x20 && in[k] <= 0x7e ? (char)in[k] : '?';
    out[k] = 0;
}

/* slice 3b: one setting of a PostgreSQL client's StartupMessage, name and value as they came, run as the SET statement it
 * is (exec_stmt_body: Gate A's set_open, a role's caps, the failed handle, su_note): never formatted into SQL. A name in
 * any case (PostgreSQL's); a value lowercased as SET's parser does but a zone's and application_name's; over 63 bytes
 * refused (a cut zone is another zone) but application_name's, cut by its rule */
int imdb_session_startup_set(imdb_session *ss, const char *name, size_t nl, const char *val, size_t vl, imdb_err *e)
{
    if (!nl || nl > IMDB_MAX_IDENT) return imdb_fail(e, IMDB_ERR_INVALID, "a startup parameter's name of 1 to %u bytes", IMDB_MAX_IDENT);
    for (size_t k = 0; k < nl; k++) { /* an identifier's characters, as SET's parser gives every handler (a dotted name,
                                        * PostgreSQL's placeholder, unknown here: 42704) */
        char ch = name[k];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_' || (k && ch >= '0' && ch <= '9')))
            return imdb_fail(e, IMDB_ERR_NOTFOUND, "unknown setting (a startup parameter's name: letters, digits and underscores)");
    }
    sql_stmt *st = imdb_alloc(sizeof *st, e);
    if (!st) return e->code;
    memset(st, 0, sizeof *st);
    st->kind = ST_SET;
    for (size_t k = 0; k < nl; k++) st->set_name[k] = name[k] >= 'A' && name[k] <= 'Z' ? (char)(name[k] + 32) : name[k];
    bool app = !strcmp(st->set_name, "application_name"), zone = !strcmp(st->set_name, "timezone");
    int rc = IMDB_OK;
    if (app) {
        imdb_app_name((const uint8_t *)val, vl, st->set_value);
    } else if (vl > IMDB_MAX_IDENT) {
        rc = imdb_fail(e, IMDB_ERR_INVALID, "invalid value for parameter \"%s\": over %u bytes", st->set_name, IMDB_MAX_IDENT);
    } else {
        for (size_t k = 0; k < vl; k++) st->set_value[k] = !zone && val[k] >= 'A' && val[k] <= 'Z' ? (char)(val[k] + 32) : val[k];
        st->set_zone = zone;
        if (zone && !vl) rc = imdb_fail(e, IMDB_ERR_INVALID, "invalid value for parameter \"TimeZone\": \"\"");
    }
    if (rc) {
        imdb_free(st);
        return rc;
    }
    imdb_result r;
    imdb_result_init(&r);
    imdb_op_enter(ss->db);
    rc = exec_stmt_body(ss, st, true, "SET", 3, NULL, 0, NULL, &r, e);
    imdb_op_leave(ss->db);
    if (!rc) { /* s107: a startup setting is the session's reset value (PostgreSQL's); the start's old offset zone let go */
        struct imdb_tz *was = ss->start.zone_own;
        gset_take(ss, &ss->start);
        zone_release(ss, was);
    }
    imdb_result_free(&r);
    return rc;
}

/* slice 3b: a reported setting's value as the session holds it (a v3 session's ParameterStatus): TimeZone, DateStyle,
 * application_name, default_transaction_read_only; NULL for another name */
const char *imdb_session_param(const imdb_session *ss, const char *name)
{
    if (!strcmp(name, "TimeZone")) return ss->zone_name[0] ? ss->zone_name : "UTC";
    if (!strcmp(name, "DateStyle")) return ss->dsorder == 1 ? "ISO, DMY" : ss->dsorder == 2 ? "ISO, YMD" : "ISO, MDY";
    if (!strcmp(name, "application_name")) return ss->app_name;
    if (!strcmp(name, "default_transaction_read_only")) return ss->default_ro ? "on" : "off";
    return NULL;
}

int imdb_split_statements(const char *s, size_t n, imdb_stmt_cb cb, void *arg, imdb_err *e)
{
    size_t start = 0, i = 0;
    while (i < n) {
        char c = s[i];
        if (c == '\'') {
            i++;
            while (i < n) {
                if (s[i] == '\'') {
                    if (i + 1 < n && s[i + 1] == '\'') {
                        i += 2;
                        continue;
                    }
                    break;
                }
                i++;
            }
            if (i >= n) return imdb_fail(e, IMDB_ERR_SYNTAX, "unterminated string literal");
            i++;
            continue;
        }
        if (c == '"') { /* s100: a quoted identifier, "" its quote: a semicolon, a comment opener or a quote inside it is its own */
            i++;
            while (i < n && !(s[i] == '"' && !(i + 1 < n && s[i + 1] == '"'))) i += s[i] == '"' ? 2 : 1;
            if (i >= n) return imdb_fail(e, IMDB_ERR_SYNTAX, "unterminated quoted identifier");
            i++;
            continue;
        }
        if (c == '-' && i + 1 < n && s[i + 1] == '-') {
            while (i < n && s[i] != '\n') i++;
            continue;
        }
        if (c == '/' && i + 1 < n && s[i + 1] == '*') { /* s89 (M5): a block comment, nested (the lexer's rule) */
            uint32_t depth = 0;
            while (i + 1 < n) {
                if (s[i] == '/' && s[i + 1] == '*') depth++, i += 2;
                else if (s[i] == '*' && s[i + 1] == '/') {
                    i += 2;
                    if (!--depth) break;
                } else i++;
            }
            if (depth) return imdb_fail(e, IMDB_ERR_SYNTAX, "unterminated /* comment");
            continue;
        }
        if (c == ';') {
            int rc = cb(arg, s + start, i + 1 - start);
            if (rc) return rc;
            start = i + 1;
        }
        i++;
    }
    bool blank = true;
    for (size_t k = start; k < n; k++)
        if (s[k] != ' ' && s[k] != '\n' && s[k] != '\t' && s[k] != '\r') blank = false;
    if (!blank) return cb(arg, s + start, n - start);
    return IMDB_OK;
}


/* The stream's form (the CLI's -f and piped input, read in chunks): the complete statements at the front of s, each
 * ending in a ';' outside a string literal and a comment, through cb; *used: the bytes they took, the rest being a
 * statement still arriving. A quote or a '-' at the very end stops it too: the next byte decides whether it is '' (a
 * quote inside the literal) or -- (a comment). At the end of the stream the rest goes to imdb_split_statements. */
int imdb_split_complete(const char *s, size_t n, imdb_stmt_cb cb, void *arg, size_t *used, imdb_err *e)
{
    size_t start = 0, i = 0;
    *used = 0;
    while (i < n) {
        char c = s[i];
        if (c == '\'') {
            i++;
            while (i < n) {
                if (s[i] == '\'') {
                    if (i + 1 == n) return IMDB_OK; /* '' or the end of the literal: the next chunk says */
                    if (s[i + 1] == '\'') {
                        i += 2;
                        continue;
                    }
                    break;
                }
                i++;
            }
            if (i >= n) return IMDB_OK; /* the literal goes on in the next chunk */
            i++;
            continue;
        }
        if (c == '"') { /* s100: a quoted identifier, as a literal: a quote at the very end waits for the next byte */
            i++;
            while (i < n) {
                if (s[i] == '"') {
                    if (i + 1 == n) return IMDB_OK;
                    if (s[i + 1] == '"') {
                        i += 2;
                        continue;
                    }
                    break;
                }
                i++;
            }
            if (i >= n) return IMDB_OK;
            i++;
            continue;
        }
        if (c == '-') {
            if (i + 1 == n) return IMDB_OK;
            if (s[i + 1] == '-') {
                while (i < n && s[i] != '\n') i++;
                if (i >= n) return IMDB_OK; /* the comment goes on in the next chunk */
                continue;
            }
        }
        if (c == '/') { /* s89 (M5): a block comment, nested: its end may be in the next chunk */
            if (i + 1 == n) return IMDB_OK;
            if (s[i + 1] == '*') {
                uint32_t depth = 0;
                while (i + 1 < n) {
                    if (s[i] == '/' && s[i + 1] == '*') depth++, i += 2;
                    else if (s[i] == '*' && s[i + 1] == '/') {
                        i += 2;
                        if (!--depth) break;
                    } else i++;
                }
                if (depth) return IMDB_OK; /* the comment goes on in the next chunk */
                continue;
            }
        }
        if (c == ';') {
            int rc = cb(arg, s + start, i + 1 - start);
            if (rc) return rc;
            start = i + 1;
            *used = start;
        }
        i++;
    }
    (void)e;
    return IMDB_OK;
}

/* ---- rendering ---------------------------------------------------------------------- */

static void cell_text(const imdb_cell *c, const imdb_enumdef *lab, imdb_buf *out, bool safe)
{
    if (c->null) {
        imdb_buf_put_str(out, "null");
        return;
    }
    if (c->v.type == IMDB_T_ENUM && !c->v.null) { /* F3g: its label (lab: the result's table, or the catalog's) */
        if (!lab || c->v.i < 0 || c->v.i >= lab->n) {
#ifdef IMDB_STORE_CHECKS
            abort(); /* a caller without the labels is a bug */
#endif
            if (!out->err) out->err = IMDB_ERR_STATE; /* the render fails, never a wrong text */
            return;
        }
        imdb_value tv = {.type = IMDB_T_TEXT, .s = (const uint8_t *)lab->text + lab->off[c->v.i],
                         .len = lab->off[c->v.i + 1] - lab->off[c->v.i]};
        if (safe) imdb_format_value_safe(&tv, out);
        else imdb_format_value(&tv, out);
        return;
    }
    if (c->wide) {
        imdb_format_i128(c->i128, c->v.type == IMDB_T_DECIMAL ? c->v.scale : 0, out);
        return;
    }
    if (c->v.type == IMDB_T_I2ARRAY) { /* D42 #6: never in a result (res_arrays) nor written by COPY: the render fails by its
                                        * mark (UNSUPPORTED), never a text of its bytes */
        if (!out->err) out->err = IMDB_ERR_UNSUPPORTED;
        return;
    }
    if (c->v.type == IMDB_T_TIMESTAMPTZ) { /* P2: its wall clock in the session's zone, the offset after (ASCII alone) */
        imdb_format_timestamptz(c->v.i, c->tz_off, out);
        return;
    }
    if (safe) imdb_format_value_safe(&c->v, out);
    else imdb_format_value(&c->v, out);
}

/* Display width in code points (approximate for East Asian wide characters). */
static size_t disp_width(const uint8_t *p, size_t n)
{
    size_t w = 0;
    for (size_t i = 0; i < n; i++)
        if ((p[i] & 0xC0) != 0x80) w++;
    return w;
}


/* a cell's display width without making its text where the text's length is the value's arithmetic (the speed step:
 * the table's width pass made every cell's text, then its output pass made it again): a TIMESTAMP in range 19, 26 with
 * microseconds; an INT64 or DECIMAL its digits, sign and point; a BOOL and a NULL their words. TEXT (its escapes),
 * FLOAT64 (the shortest text that reads back) and a wide sum are made and measured as before. */
static size_t cell_width_fast(const imdb_cell *c, const imdb_enumdef *lab, imdb_buf *tmp)
{
    if (c->null || c->v.null) return 4; /* "null" */
    if (!c->wide) {
        const imdb_value *v = &c->v;
        if (v->type == IMDB_T_BOOL) return v->i ? 4 : 5;
        if (v->type == IMDB_T_TIMESTAMP && v->i >= -62135596800000000LL && v->i <= 253402300799999999LL)
            return v->i % 1000000 ? 26 : 19; /* years 0001-9999: codec.c's TS_MIN, TS_MAX */
        if (v->type == IMDB_T_DATE) return 10; /* F3b: 'YYYY-MM-DD' (in range: imdb_value_check's) */
        if (v->type == IMDB_T_TIME) return v->i % 1000000 ? 15 : 8;
        if (v->type == IMDB_T_TIMESTAMPTZ) { /* P2: the wall clock's width (in range), then +HH, +HH:MM or +HH:MM:SS */
            int64_t l = v->i + (int64_t)c->tz_off * 1000000;
            uint32_t a = c->tz_off < 0 ? (uint32_t)0 - (uint32_t)c->tz_off : (uint32_t)c->tz_off;
            if (l >= -62135596800000000LL && l <= 253402300799999999LL)
                return (size_t)(l % 1000000 ? 26 : 19) + (a % 60 ? 9 : a % 3600 ? 6 : 3);
        }
        if (v->type == IMDB_T_INT64 || v->type == IMDB_T_DECIMAL) {
            uint64_t u = v->i < 0 ? (uint64_t)0 - (uint64_t)v->i : (uint64_t)v->i;
            size_t nd = 1;
            while (u >= 10) {
                u /= 10;
                nd++;
            }
            size_t sc = v->type == IMDB_T_DECIMAL ? v->scale : 0;
            if (sc && nd <= sc) nd = sc + 1; /* a leading 0 before the point */
            return nd + (sc ? 1 : 0) + (v->i < 0);
        }
    }
    tmp->len = 0;
    cell_text(c, lab, tmp, true);
    return disp_width(tmp->p, tmp->len);
}

static size_t cell_width(const imdb_cell *c, const imdb_enumdef *lab, imdb_buf *tmp)
{
    size_t w = cell_width_fast(c, lab, tmp);
#ifdef IMDB_STORE_CHECKS /* the SAN and fuzz builds: every width the arithmetic gives is the text's */
    tmp->len = 0;
    cell_text(c, lab, tmp, true);
    if (!tmp->err && w != disp_width(tmp->p, tmp->len)) abort();
#endif
    return w;
}

void imdb_result_render(const imdb_result *r, bool csv, imdb_buf *out)
{
    if (!r->has_rows) {
        if (r->status[0]) /* a write's path: how its rows were found (P1 Q1) */
            imdb_buf_printf(out, "%s%s%s%s\n", r->status, r->path[0] ? "  [" : "", r->path, r->path[0] ? "]" : "");
        return;
    }
    uint16_t nc = r->ncols;
    imdb_buf tmp;
    imdb_buf_init(&tmp);
    if (csv) {
        for (uint16_t c = 0; c < nc; c++) imdb_buf_printf(out, "%s%s", c ? "," : "", r->names[c]);
        imdb_buf_put_u8(out, '\n');
        for (uint64_t i = 0; i < r->nrows; i++) {
            for (uint16_t c = 0; c < nc; c++) {
                if (c) imdb_buf_put_u8(out, ',');
                if (r->cells[i * nc + c].null) continue; /* NULL: an empty field (TEXT is always quoted) */
                tmp.len = 0;
                cell_text(&r->cells[i * nc + c], r->clab[c], &tmp, false);
                bool quote = r->cells[i * nc + c].v.type == IMDB_T_TEXT || r->cells[i * nc + c].v.type == IMDB_T_ENUM ||
                             r->cells[i * nc + c].v.type == IMDB_T_CHAR; /* format 2 */ /* F3g: '' not NULL */
                if (quote) imdb_buf_put_u8(out, '"');
                for (size_t k = 0; k < tmp.len; k++) {
                    if (tmp.p[k] == '"') imdb_buf_put_u8(out, '"');
                    imdb_buf_put_u8(out, tmp.p[k]);
                }
                if (quote) imdb_buf_put_u8(out, '"');
            }
            imdb_buf_put_u8(out, '\n');
        }
        if (tmp.err && !out->err) out->err = tmp.err; /* a cell's text that could not be made: the render failed, never a wrong text */
        imdb_buf_free(&tmp);
        return;
    }
    size_t w[IMDB_MAX_COLS + 4];
    for (uint16_t c = 0; c < nc; c++) w[c] = strlen(r->names[c]);
    for (uint64_t i = 0; i < r->nrows; i++)
        for (uint16_t c = 0; c < nc; c++) {
            size_t dw = cell_width(&r->cells[i * nc + c], r->clab[c], &tmp);
            if (dw > w[c]) w[c] = dw > 60 ? 60 : dw;
        }
    for (uint16_t c = 0; c < nc; c++) imdb_buf_printf(out, "%s %-*s", c ? " |" : "", (int)w[c], r->names[c]);
    imdb_buf_put_u8(out, '\n');
    for (uint16_t c = 0; c < nc; c++) {
        imdb_buf_put_str(out, c ? "-+-" : "-");
        for (size_t k = 0; k < w[c]; k++) imdb_buf_put_u8(out, '-');
    }
    imdb_buf_put_str(out, "-\n");
    for (uint64_t i = 0; i < r->nrows; i++) {
        for (uint16_t c = 0; c < nc; c++) {
            tmp.len = 0;
            const imdb_cell *cell = &r->cells[i * nc + c];
            cell_text(cell, r->clab[c], &tmp, true);
            size_t dw = disp_width(tmp.p, tmp.len);
            bool right = !cell->null && !imdb_type_bytes(cell->v.type) && cell->v.type != IMDB_T_TIMESTAMP &&
                         cell->v.type != IMDB_T_TIMESTAMPTZ && cell->v.type != IMDB_T_DATE && cell->v.type != IMDB_T_TIME &&
                         cell->v.type != IMDB_T_INTERVAL && cell->v.type != IMDB_T_ENUM; /* F3f, F3g: left, as psql sets them */
            imdb_buf_put_str(out, c ? " | " : " ");
            if (right)
                for (size_t k = dw; k < w[c]; k++) imdb_buf_put_u8(out, ' ');
            if (dw > 60) {
                imdb_buf_put(out, tmp.p, tmp.len); /* long values are printed in full, unpadded */
            } else {
                imdb_buf_put(out, tmp.p, tmp.len);
                if (!right)
                    for (size_t k = dw; k < w[c]; k++) imdb_buf_put_u8(out, ' ');
            }
        }
        imdb_buf_put_u8(out, '\n');
    }
    imdb_buf_printf(out, "(%llu row%s)", (unsigned long long)r->nrows, r->nrows == 1 ? "" : "s");
    if (r->path[0]) imdb_buf_printf(out, "  [%s]", r->path);
    if (r->has_snap)
        imdb_buf_printf(out, "  at commit %llu%s", (unsigned long long)r->snap,
                        r->snap_own ? " + this transaction's writes" : "");
    imdb_buf_put_u8(out, '\n');
    if (r->has_snap && r->show_identity) { /* SET identity = on */
        char id[33], hd[65], dg[65], mf[65];
        imdb_hex(r->db_id, 16, id);
        imdb_hex(r->head, 32, hd);
        imdb_hex(r->digest, 32, dg);
        imdb_hex(r->lake_manifest, 32, mf);
        imdb_buf_printf(out, "read point: db %s commit %llu head %s digest %s lake %llu %s\n", id,
                        (unsigned long long)r->snap, hd, dg, (unsigned long long)r->lake_seq, r->lake_seq ? mf : "-");
    }
    if (r->status[0]) imdb_buf_printf(out, "%s\n", r->status);
    if (tmp.err && !out->err) out->err = tmp.err;
    imdb_buf_free(&tmp);
}
