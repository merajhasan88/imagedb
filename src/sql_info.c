/* E4: the catalog views, information_schema's and pg_catalog.pg_indexes (design.md §5, Catalog views), built at a read
 * point from the catalog: nothing stored, logged or replicated. Each view's columns are PostgreSQL 14's (names, meaning:
 * the subset tools read), its rows in the catalog's order (tables then views by id, a table's columns by place, its
 * constraints the key, its CHECKs, its FOREIGN KEYs, its NOT NULLs), so no result depends on a map's iteration. A table
 * is read in its last shape, AS OF too, as every read of it is.
 *
 * What a role sees (an enforced session that is no superuser), PostgreSQL 14.24's rules for a role that owns nothing,
 * probed live (.work/scratch/e4/PLAN.md): tables and views by any privilege; columns and key_column_usage by SELECT,
 * INSERT or UPDATE; table_constraints and referential_constraints by INSERT, UPDATE or DELETE; check_constraints, the
 * sequences and a view's definition by none (an owner's, and a superuser owns every object here); pg_indexes everyone's,
 * as SHOW INDEXES. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "db_internal.h"
#include "role.h"
#include "sql_internal.h"
#include "util.h"

typedef struct icol {
    const char *name;
    uint8_t type;
} icol;

#define T IMDB_T_TEXT
#define I IMDB_T_INT64
static const icol c_tables[] = {{"table_catalog", T}, {"table_schema", T}, {"table_name", T}, {"table_type", T},
                                {"is_insertable_into", T}};
static const icol c_columns[] = {
    {"table_catalog", T},      {"table_schema", T},  {"table_name", T},       {"column_name", T},
    {"ordinal_position", I},   {"column_default", T}, {"is_nullable", T},     {"data_type", T},
    {"character_maximum_length", I}, {"numeric_precision", I}, {"numeric_precision_radix", I}, {"numeric_scale", I},
    {"udt_name", T},           {"is_identity", T},   {"identity_generation", T}, {"is_generated", T},
    {"generation_expression", T}};
static const icol c_views[] = {{"table_catalog", T}, {"table_schema", T}, {"table_name", T}, {"view_definition", T},
                               {"check_option", T},  {"is_updatable", T}, {"is_insertable_into", T}};
static const icol c_tcons[] = {{"constraint_catalog", T}, {"constraint_schema", T}, {"constraint_name", T},
                               {"table_catalog", T},      {"table_schema", T},      {"table_name", T},
                               {"constraint_type", T},    {"is_deferrable", T},     {"initially_deferred", T}};
static const icol c_kcu[] = {{"constraint_catalog", T}, {"constraint_schema", T}, {"constraint_name", T},
                             {"table_catalog", T},      {"table_schema", T},      {"table_name", T},
                             {"column_name", T},        {"ordinal_position", I},  {"position_in_unique_constraint", I}};
static const icol c_checks[] = {{"constraint_catalog", T}, {"constraint_schema", T}, {"constraint_name", T},
                                {"check_clause", T}};
static const icol c_refs[] = {{"constraint_catalog", T},        {"constraint_schema", T},
                              {"constraint_name", T},           {"unique_constraint_catalog", T},
                              {"unique_constraint_schema", T},  {"unique_constraint_name", T},
                              {"match_option", T},              {"update_rule", T},
                              {"delete_rule", T}};
static const icol c_seqs[] = {{"sequence_catalog", T},  {"sequence_schema", T}, {"sequence_name", T},
                              {"data_type", T},         {"numeric_precision", I}, {"numeric_precision_radix", I},
                              {"numeric_scale", I},     {"start_value", T},     {"minimum_value", T},
                              {"maximum_value", T},     {"increment", T},       {"cycle_option", T}};
static const icol c_pgidx[] = {{"schemaname", T}, {"tablename", T}, {"indexname", T}, {"tablespace", T}, {"indexdef", T}};
#undef T
#undef I

static const struct {
    const char *name;
    const icol *cols;
    uint16_t ncols;
} views[] = {
    [IMDB_INFO_TABLES] = {"information_schema.tables", c_tables, sizeof c_tables / sizeof *c_tables},
    [IMDB_INFO_COLUMNS] = {"information_schema.columns", c_columns, sizeof c_columns / sizeof *c_columns},
    [IMDB_INFO_VIEWS] = {"information_schema.views", c_views, sizeof c_views / sizeof *c_views},
    [IMDB_INFO_TABLE_CONSTRAINTS] = {"information_schema.table_constraints", c_tcons, sizeof c_tcons / sizeof *c_tcons},
    [IMDB_INFO_KEY_COLUMN_USAGE] = {"information_schema.key_column_usage", c_kcu, sizeof c_kcu / sizeof *c_kcu},
    [IMDB_INFO_CHECK_CONSTRAINTS] = {"information_schema.check_constraints", c_checks, sizeof c_checks / sizeof *c_checks},
    [IMDB_INFO_REFERENTIAL_CONSTRAINTS] = {"information_schema.referential_constraints", c_refs,
                                           sizeof c_refs / sizeof *c_refs},
    [IMDB_INFO_SEQUENCES] = {"information_schema.sequences", c_seqs, sizeof c_seqs / sizeof *c_seqs},
    [IMDB_INFO_PG_INDEXES] = {"pg_catalog.pg_indexes", c_pgidx, sizeof c_pgidx / sizeof *c_pgidx},
};

/* the tests': catalog views built with their rows (a statement builds each once at a read point: t_e4) */
static _Atomic unsigned long g_builds;
unsigned long imdb_test_info_builds(void) { return g_builds; }

int imdb_info_find(const char *qualified)
{
    for (int v = 1; v < (int)(sizeof views / sizeof *views); v++)
        if (!strcmp(views[v].name, qualified)) return v;
    return 0;
}

/* ---- a row's cells, in its columns' order ---- */

typedef struct ib {
    imdb_result *r;
    imdb_cell *row;
    uint16_t c;
    imdb_err *e;
    const char **names; /* the relations' names at the read point, sorted (key_name's: NULL where none is asked) */
    uint32_t nnames;
} ib;

static int ib_row(ib *b)
{
    b->row = imdb_sres_row(b->r, b->e);
    b->c = 0;
    return b->row ? IMDB_OK : b->e->code;
}

static void ib_text(ib *b, const char *s, size_t n)
{
    imdb_value v;
    memset(&v, 0, sizeof v);
    v.type = IMDB_T_TEXT;
    v.s = (const uint8_t *)s;
    v.len = (uint32_t)n;
    imdb_sres_put(b->r, &b->row[b->c++], &v);
}

static void ib_str(ib *b, const char *s) { ib_text(b, s, strlen(s)); }

static void ib_int(ib *b, int64_t i)
{
    imdb_value v;
    memset(&v, 0, sizeof v);
    v.type = IMDB_T_INT64;
    v.i = i;
    imdb_sres_put(b->r, &b->row[b->c++], &v);
}

static void ib_null(ib *b)
{
    imdb_value v;
    memset(&v, 0, sizeof v);
    v.type = b->r->ctype[b->c];
    v.null = true;
    imdb_sres_put(b->r, &b->row[b->c++], &v);
}

static void ib_int_or_null(ib *b, bool has, int64_t i)
{
    if (has) ib_int(b, i);
    else ib_null(b);
}

/* ---- what is there at the read point, and what the role sees of it ---- */

static bool table_at(const imdb_table *t, uint64_t snap)
{
    return t->created_at <= snap && (!t->dropped_at || snap < t->dropped_at);
}

static bool view_at(const imdb_view *v, uint64_t snap)
{
    return v->created_at <= snap && (!v->dropped_at || snap < v->dropped_at);
}

/* the privileges role holds on an object (every one for NULL: a superuser's or the API's) */
static uint32_t privs(imdb_db *db, const imdb_role *role, uint8_t okind, uint32_t oid)
{
    return role ? imdb_role_effective(&db->rc, role->id, okind, oid) : IMDB_PRIV_ALL;
}

enum {
    SEE_ANY = IMDB_PRIV_ALL,                                         /* tables, views */
    SEE_COLS = IMDB_PRIV_SELECT | IMDB_PRIV_INSERT | IMDB_PRIV_UPDATE, /* columns, key_column_usage */
    SEE_CONS = IMDB_PRIV_INSERT | IMDB_PRIV_UPDATE | IMDB_PRIV_DELETE, /* table_constraints, referential_constraints */
};

/* column c's place in the table's positions (its identity: stable across ALTERs, as PostgreSQL's attnum), and its
 * position's facts (the write default, a generation, an IDENTITY) */
static const imdb_tcol *tcol_of(const imdb_table *t, uint16_t c, uint16_t *pos)
{
    if (!t->hist.nvers) return NULL;
    *pos = t->hist.vers[t->hist.nvers - 1].pos[c];
    return &t->hist.tcol[*pos];
}

/* the live column at position pos, or -1 */
static int col_at_pos(const imdb_table *t, uint16_t pos)
{
    if (!t->hist.nvers) return -1;
    const imdb_sver *v = &t->hist.vers[t->hist.nvers - 1];
    for (uint16_t c = 0; c < t->s.ncols; c++)
        if (v->pos[c] == pos) return c;
    return -1;
}

static int name_cmp(const void *a, const void *b) { return strcmp(*(const char *const *)a, *(const char *const *)b); }

/* the relations' names at the read point (tables, views, sequences, indexes: PostgreSQL's one name space of relations),
 * sorted, for key_name */
static int names_make(imdb_db *db, uint64_t snap, ib *b)
{
    uint64_t n = 0;
    for (uint32_t i = 0; i < db->nt; i++)
        if (table_at(db->t[i], snap)) n += 1 + db->t[i]->nidx;
    n += db->nviews + db->nseqs;
    b->names = n ? imdb_alloc_array(n, sizeof *b->names, b->e) : NULL;
    if (n && !b->names) return b->e->code;
    uint32_t k = 0;
    for (uint32_t i = 0; i < db->nt; i++) {
        const imdb_table *t = db->t[i];
        if (!table_at(t, snap)) continue;
        b->names[k++] = t->s.name;
        for (uint32_t x = 0; x < t->nidx; x++) b->names[k++] = t->idx[x].d.name;
    }
    for (uint32_t i = 0; i < db->nviews; i++)
        if (view_at(&db->views[i], snap)) b->names[k++] = db->views[i].name;
    for (uint32_t i = 0; i < db->nseqs; i++) {
        const imdb_sequence *s = &db->seqs[i];
        if (s->created_at <= snap && (!s->dropped_at || snap < s->dropped_at)) b->names[k++] = s->d.name;
    }
    b->nnames = k;
    if (k > 1) qsort(b->names, k, sizeof *b->names, name_cmp);
    return IMDB_OK;
}

/* the key's name: PostgreSQL's choice, t_pkey, else t_pkey1, t_pkey2, ... where a relation of the read point or a CHECK
 * or FOREIGN KEY of the table holds it (probed: PostgreSQL 14 names a key so beside a CHECK, an index or a table of that
 * name). PostgreSQL fixes the name when the key is made and refuses a later index or constraint of it; imagedb stores no
 * name for a key and takes those, so it is chosen at each read (it may change when such an object comes or goes), and
 * no two rows of a view name one constraint or index alike */
static void key_name(const ib *b, const imdb_table *t, char *out, size_t n)
{
    for (unsigned k = 0;; k++) {
        if (k) snprintf(out, n, "%s_pkey%u", t->s.name, k);
        else snprintf(out, n, "%s_pkey", t->s.name);
        const char *key = out;
        bool taken = b->nnames && bsearch(&key, b->names, b->nnames, sizeof *b->names, name_cmp);
        for (uint16_t c = 0; !taken && c < t->hist.nchk; c++) taken = !strcmp(t->hist.chk[c].name, out);
        for (uint16_t f = 0; !taken && f < t->hist.nfk; f++) taken = !strcmp(t->hist.fk[f].name, out);
        if (!taken) return;
    }
}

static void notnull_name(const imdb_table *t, uint16_t pos, char *out, size_t n)
{
    snprintf(out, n, "2200_%u_%u_not_null", (unsigned)t->s.id, (unsigned)pos + 1);
}

/* PostgreSQL's names of a column's type: data_type, udt_name */
static void type_names(imdb_db *db, const imdb_column *c, const char **dt, const char **udt)
{
    switch (c->type) {
    case IMDB_T_INT64:
        *dt = c->precision == 16 ? "smallint" : c->precision == 32 ? "integer" : "bigint";
        *udt = c->precision == 16 ? "int2" : c->precision == 32 ? "int4" : "int8";
        return;
    case IMDB_T_DECIMAL: *dt = "numeric", *udt = "numeric"; return;
    case IMDB_T_TEXT:
        *dt = c->vlen ? "character varying" : "text", *udt = c->vlen ? "varchar" : "text";
        return;
    case IMDB_T_BOOL: *dt = "boolean", *udt = "bool"; return;
    case IMDB_T_FLOAT64: *dt = "double precision", *udt = "float8"; return;
    case IMDB_T_TIMESTAMP: *dt = "timestamp without time zone", *udt = "timestamp"; return;
    case IMDB_T_TIMESTAMPTZ: *dt = "timestamp with time zone", *udt = "timestamptz"; return;
    case IMDB_T_DATE: *dt = "date", *udt = "date"; return;
    case IMDB_T_TIME: *dt = "time without time zone", *udt = "time"; return;
    case IMDB_T_UUID: *dt = "uuid", *udt = "uuid"; return;
    case IMDB_T_BYTEA: *dt = "bytea", *udt = "bytea"; return;
    case IMDB_T_INTERVAL: *dt = "interval", *udt = "interval"; return;
    case IMDB_T_ENUM: {
        const imdb_enumdef *d = imdb_enum_def(db, c->eid);
        *dt = "USER-DEFINED", *udt = d ? d->name : "";
        return;
    }
    default: *dt = *udt = ""; return;
    }
}

/* ---- the views ---- */

static int v_tables(imdb_db *db, uint64_t snap, const imdb_role *role, ib *b)
{
    for (uint32_t i = 0; i < db->nt; i++) {
        const imdb_table *t = db->t[i];
        if (!table_at(t, snap) || !(privs(db, role, IMDB_OBJ_TABLE, t->s.id) & SEE_ANY)) continue;
        if (ib_row(b)) return b->e->code;
        ib_str(b, "imagedb"), ib_str(b, "public"), ib_str(b, t->s.name), ib_str(b, "BASE TABLE"), ib_str(b, "YES");
    }
    for (uint32_t i = 0; i < db->nviews; i++) {
        const imdb_view *v = &db->views[i];
        if (!view_at(v, snap) || !(privs(db, role, IMDB_OBJ_VIEW, v->id) & SEE_ANY)) continue;
        if (ib_row(b)) return b->e->code;
        ib_str(b, "imagedb"), ib_str(b, "public"), ib_str(b, v->name), ib_str(b, "VIEW"), ib_str(b, "NO");
    }
    return IMDB_OK;
}

/* a column's numbers: character_maximum_length, numeric_precision, numeric_precision_radix, numeric_scale */
static void col_numbers(ib *b, const imdb_column *c, bool known)
{
    ib_int_or_null(b, c->type == IMDB_T_TEXT && c->vlen, c->vlen);
    bool num = c->type == IMDB_T_INT64 || c->type == IMDB_T_DECIMAL || c->type == IMDB_T_FLOAT64;
    int64_t prec = c->type == IMDB_T_INT64 ? (c->precision ? c->precision : 64) : c->type == IMDB_T_FLOAT64 ? 53 : c->precision;
    ib_int_or_null(b, num && (known || c->type != IMDB_T_DECIMAL), prec);
    ib_int_or_null(b, num, c->type == IMDB_T_DECIMAL ? 10 : 2);
    ib_int_or_null(b, c->type == IMDB_T_INT64 || c->type == IMDB_T_DECIMAL, c->type == IMDB_T_DECIMAL ? c->scale : 0);
}

static int v_columns(imdb_db *db, uint64_t snap, const imdb_role *role, ib *b)
{
    imdb_buf d;
    imdb_buf_init(&d);
    int rc = IMDB_OK;
    for (uint32_t i = 0; !rc && i < db->nt; i++) {
        const imdb_table *t = db->t[i];
        if (!table_at(t, snap) || !(privs(db, role, IMDB_OBJ_TABLE, t->s.id) & SEE_COLS)) continue;
        for (uint16_t c = 0; !rc && c < t->s.ncols; c++) {
            const imdb_column *col = &t->s.cols[c];
            uint16_t pos = 0;
            const imdb_tcol *tc = tcol_of(t, c, &pos);
            bool gen = tc && tc->gtext;
            bool ident = tc && !gen && (tc->wclock == IMDB_DEFK_IDENTITY_ALWAYS || tc->wclock == IMDB_DEFK_IDENTITY);
            if ((rc = ib_row(b))) break;
            /* ordinal_position: the column's position + 1, PostgreSQL's attnum (a dropped column's place a gap, an added one's
             * the next): stable across ALTERs, as the NOT NULLs' names */
            ib_str(b, "imagedb"), ib_str(b, "public"), ib_str(b, t->s.name), ib_str(b, col->name), ib_int(b, tc ? (int64_t)pos + 1 : c + 1);
            /* column_default: what an INSERT leaving the column out writes, as imagedb spells it (PostgreSQL's is its
             * deparse: a known difference); none for a generated column or an IDENTITY, as PostgreSQL's */
            d.len = 0;
            bool has = false;
            if (tc && !gen && !ident) {
                if (tc->wclock == IMDB_DEFK_RANDOM_UUID) imdb_buf_put_str(&d, "gen_random_uuid()"), has = true;
                else if (tc->wclock == IMDB_DEFK_NEXTVAL && tc->wseq < db->nseqs)
                    imdb_buf_printf(&d, "nextval('%s')", db->seqs[tc->wseq].d.name), has = true;
                else if (tc->wclock == IMDB_DEFK_CURRENT_TIMESTAMP) imdb_buf_put_str(&d, "CURRENT_TIMESTAMP"), has = true;
                else if (tc->wclock == IMDB_DEFK_LOCALTIMESTAMP) imdb_buf_put_str(&d, "LOCALTIMESTAMP"), has = true;
                else if (tc->wclock == IMDB_DEFK_CURRENT_DATE) imdb_buf_put_str(&d, "CURRENT_DATE"), has = true;
                else if (tc->wclock == IMDB_DEFK_LOCALTIME) imdb_buf_put_str(&d, "LOCALTIME"), has = true;
                else if (!tc->wdef.null && tc->wdef.type) {
                    if ((rc = imdb_literal_text(db, &tc->wdef, &d, b->e))) break;
                    has = true;
                }
            }
            if ((rc = imdb_buf_check(&d, b->e))) break;
            if (has) ib_text(b, (const char *)d.p, d.len);
            else ib_null(b);
            ib_str(b, col->flags & IMDB_COL_NULLABLE ? "YES" : "NO");
            const char *dt, *udt;
            type_names(db, col, &dt, &udt);
            ib_str(b, dt);
            col_numbers(b, col, true);
            ib_str(b, udt);
            ib_str(b, ident ? "YES" : "NO");
            if (ident) ib_str(b, tc->wclock == IMDB_DEFK_IDENTITY_ALWAYS ? "ALWAYS" : "BY DEFAULT");
            else ib_null(b);
            ib_str(b, gen ? "ALWAYS" : "NEVER");
            if (gen) ib_text(b, tc->gtext, tc->glen);
            else ib_null(b);
        }
    }
    for (uint32_t i = 0; !rc && i < db->nviews; i++) { /* a view's columns: its logged types (no precision, length or
                                                        * width: a view keeps none), nullable, as PostgreSQL lists them;
                                                        * a dropped one's none, AS OF before its drop too: its text left
                                                        * with it from every manifest, so no path holds them */
        const imdb_view *v = &db->views[i];
        if (!view_at(v, snap) || !v->def || v->dropped_at || !(privs(db, role, IMDB_OBJ_VIEW, v->id) & SEE_COLS)) continue;
        for (uint16_t c = 0; !rc && c < v->def->ncols; c++) {
            imdb_column col;
            memset(&col, 0, sizeof col);
            col.type = v->def->cols[c].type;
            col.scale = v->def->cols[c].scale;
            col.eid = col.type == IMDB_T_ENUM ? v->def->cols[c].eid : 0;
            if ((rc = ib_row(b))) break;
            ib_str(b, "imagedb"), ib_str(b, "public"), ib_str(b, v->name), ib_str(b, v->def->cols[c].name), ib_int(b, c + 1);
            ib_null(b);
            ib_str(b, "YES");
            const char *dt, *udt;
            type_names(db, &col, &dt, &udt);
            ib_str(b, dt);
            col_numbers(b, &col, false);
            ib_str(b, udt);
            ib_str(b, "NO"), ib_null(b), ib_str(b, "NEVER"), ib_null(b);
        }
    }
    imdb_buf_free(&d);
    return rc;
}

static int v_views(imdb_db *db, uint64_t snap, const imdb_role *role, ib *b)
{
    for (uint32_t i = 0; i < db->nviews; i++) {
        const imdb_view *v = &db->views[i];
        if (!view_at(v, snap) || !(privs(db, role, IMDB_OBJ_VIEW, v->id) & SEE_ANY)) continue;
        if (ib_row(b)) return b->e->code;
        ib_str(b, "imagedb"), ib_str(b, "public"), ib_str(b, v->name);
        if (!role && v->def && !v->dropped_at) ib_text(b, v->def->text, v->def->text_len); /* as written (PostgreSQL's: deparsed) */
        else ib_null(b);                                                  /* an owner's alone: a role sees none */
        ib_str(b, "NONE"), ib_str(b, "NO"), ib_str(b, "NO");
    }
    return IMDB_OK;
}

/* a constraint row's first six: catalog, schema, name, then the table's catalog, schema, name */
static void con_head(ib *b, const char *name, const imdb_table *t)
{
    ib_str(b, "imagedb"), ib_str(b, "public"), ib_str(b, name);
    ib_str(b, "imagedb"), ib_str(b, "public"), ib_str(b, t->s.name);
}

static int v_table_constraints(imdb_db *db, uint64_t snap, const imdb_role *role, ib *b)
{
    char name[IMDB_MAX_IDENT + 32];
    for (uint32_t i = 0; i < db->nt; i++) {
        const imdb_table *t = db->t[i];
        if (!table_at(t, snap) || !(privs(db, role, IMDB_OBJ_TABLE, t->s.id) & SEE_CONS)) continue;
        if (t->s.npk) {
            key_name(b, t, name, sizeof name);
            if (ib_row(b)) return b->e->code;
            con_head(b, name, t), ib_str(b, "PRIMARY KEY"), ib_str(b, "NO"), ib_str(b, "NO");
        }
        for (uint16_t k = 0; k < t->hist.nchk; k++) {
            if (ib_row(b)) return b->e->code;
            con_head(b, t->hist.chk[k].name, t), ib_str(b, "CHECK"), ib_str(b, "NO"), ib_str(b, "NO");
        }
        for (uint16_t k = 0; k < t->hist.nfk; k++) {
            if (ib_row(b)) return b->e->code;
            con_head(b, t->hist.fk[k].name, t), ib_str(b, "FOREIGN KEY"), ib_str(b, "NO"), ib_str(b, "NO");
        }
        for (uint16_t c = 0; c < t->s.ncols; c++) { /* PostgreSQL 14 lists each NOT NULL as a CHECK */
            uint16_t pos = 0;
            if ((t->s.cols[c].flags & IMDB_COL_NULLABLE) || !tcol_of(t, c, &pos)) continue;
            notnull_name(t, pos, name, sizeof name);
            if (ib_row(b)) return b->e->code;
            con_head(b, name, t), ib_str(b, "CHECK"), ib_str(b, "NO"), ib_str(b, "NO");
        }
    }
    return IMDB_OK;
}

/* the referenced columns' places in the parent's key (1 on), or 0 for a column that is not one of its key's */
static int key_place(const imdb_table *p, int col)
{
    for (int k = 0; k < p->s.npk; k++)
        if (p->s.key[k] == col) return k + 1;
    return 0;
}

static int v_key_column_usage(imdb_db *db, uint64_t snap, const imdb_role *role, ib *b)
{
    char name[IMDB_MAX_IDENT + 32];
    for (uint32_t i = 0; i < db->nt; i++) {
        const imdb_table *t = db->t[i];
        if (!table_at(t, snap) || !(privs(db, role, IMDB_OBJ_TABLE, t->s.id) & SEE_COLS)) continue;
        key_name(b, t, name, sizeof name);
        for (int k = 0; k < t->s.npk; k++) {
            if (ib_row(b)) return b->e->code;
            con_head(b, name, t), ib_str(b, t->s.cols[t->s.key[k]].name), ib_int(b, k + 1), ib_null(b);
        }
        for (uint16_t f = 0; f < t->hist.nfk; f++) {
            const imdb_fk *fk = &t->hist.fk[f];
            const imdb_table *p = fk->parent < db->nt ? db->t[fk->parent] : NULL;
            for (uint8_t k = 0; k < fk->ncols; k++) {
                int c = col_at_pos(t, fk->cols[k]), pc = p ? col_at_pos(p, fk->pcols[k]) : -1;
                if (c < 0) continue;
                if (ib_row(b)) return b->e->code;
                con_head(b, fk->name, t), ib_str(b, t->s.cols[c].name), ib_int(b, k + 1);
                int place = p && pc >= 0 ? key_place(p, pc) : 0;
                ib_int_or_null(b, place > 0, place);
            }
        }
    }
    return IMDB_OK;
}

static int v_check_constraints(imdb_db *db, uint64_t snap, const imdb_role *role, ib *b)
{
    if (role) return IMDB_OK; /* an owner's alone (PostgreSQL 14): a superuser owns every table here */
    char name[IMDB_MAX_IDENT + 32], clause[IMDB_MAX_IDENT + 16];
    for (uint32_t i = 0; i < db->nt; i++) {
        const imdb_table *t = db->t[i];
        if (!table_at(t, snap)) continue;
        for (uint16_t k = 0; k < t->hist.nchk; k++) {
            if (ib_row(b)) return b->e->code;
            ib_str(b, "imagedb"), ib_str(b, "public"), ib_str(b, t->hist.chk[k].name);
            ib_text(b, t->hist.chk[k].text, t->hist.chk[k].len); /* as written (PostgreSQL's: its deparse) */
        }
        for (uint16_t c = 0; c < t->s.ncols; c++) {
            uint16_t pos = 0;
            if ((t->s.cols[c].flags & IMDB_COL_NULLABLE) || !tcol_of(t, c, &pos)) continue;
            notnull_name(t, pos, name, sizeof name);
            snprintf(clause, sizeof clause, "%s IS NOT NULL", t->s.cols[c].name);
            if (ib_row(b)) return b->e->code;
            ib_str(b, "imagedb"), ib_str(b, "public"), ib_str(b, name), ib_str(b, clause);
        }
    }
    return IMDB_OK;
}

static const char *fk_rule(uint8_t a)
{
    switch (a) {
    case IMDB_FK_RESTRICT: return "RESTRICT";
    case IMDB_FK_CASCADE: return "CASCADE";
    case IMDB_FK_SET_NULL: return "SET NULL";
    case IMDB_FK_SET_DEFAULT: return "SET DEFAULT";
    default: return "NO ACTION";
    }
}

static int v_referential_constraints(imdb_db *db, uint64_t snap, const imdb_role *role, ib *b)
{
    char pkey[IMDB_MAX_IDENT + 32];
    for (uint32_t i = 0; i < db->nt; i++) {
        const imdb_table *t = db->t[i];
        if (!table_at(t, snap) || !(privs(db, role, IMDB_OBJ_TABLE, t->s.id) & SEE_CONS)) continue;
        for (uint16_t f = 0; f < t->hist.nfk; f++) {
            const imdb_fk *fk = &t->hist.fk[f];
            const imdb_table *p = fk->parent < db->nt ? db->t[fk->parent] : NULL;
            bool key = p && fk->ncols == p->s.npk; /* the parent's whole key, in any order: its key constraint */
            for (uint8_t k = 0; key && k < fk->ncols; k++) {
                int pc = col_at_pos(p, fk->pcols[k]);
                key = pc >= 0 && key_place(p, pc) > 0;
            }
            if (ib_row(b)) return b->e->code;
            ib_str(b, "imagedb"), ib_str(b, "public"), ib_str(b, fk->name), ib_str(b, "imagedb"), ib_str(b, "public");
            if (key) key_name(b, p, pkey, sizeof pkey), ib_str(b, pkey);
            else ib_null(b);
            ib_str(b, "NONE"), ib_str(b, fk_rule(fk->on_update)), ib_str(b, fk_rule(fk->on_delete));
        }
    }
    return IMDB_OK;
}

/* an IDENTITY's sequence (not listed, as PostgreSQL's): its owner's column at owner_pos an IDENTITY of it */
static bool identity_seq(imdb_db *db, const imdb_sequence *s, uint32_t id)
{
    if (s->owner == UINT32_MAX || s->owner >= db->nt) return false;
    const imdb_table *t = db->t[s->owner];
    if (!t->hist.nvers || s->owner_pos >= t->hist.ntcol) return false;
    const imdb_tcol *tc = &t->hist.tcol[s->owner_pos];
    return tc->wseq == id && (tc->wclock == IMDB_DEFK_IDENTITY_ALWAYS || tc->wclock == IMDB_DEFK_IDENTITY);
}

static int v_sequences(imdb_db *db, uint64_t snap, const imdb_role *role, ib *b)
{
    if (role) return IMDB_OK; /* a sequence carries no grant here (its functions are a superuser's) */
    char n[24];
    for (uint32_t i = 0; i < db->nseqs; i++) {
        const imdb_sequence *s = &db->seqs[i];
        if (s->created_at > snap || (s->dropped_at && snap >= s->dropped_at) || identity_seq(db, s, i)) continue;
        if (ib_row(b)) return b->e->code;
        ib_str(b, "imagedb"), ib_str(b, "public"), ib_str(b, s->d.name);
        ib_str(b, s->d.width == 16 ? "smallint" : s->d.width == 32 ? "integer" : "bigint");
        ib_int(b, s->d.width == 16 ? 16 : s->d.width == 32 ? 32 : 64), ib_int(b, 2), ib_int(b, 0);
        snprintf(n, sizeof n, "%lld", (long long)s->d.start), ib_str(b, n);
        snprintf(n, sizeof n, "%lld", (long long)s->d.min), ib_str(b, n);
        snprintf(n, sizeof n, "%lld", (long long)s->d.max), ib_str(b, n);
        snprintf(n, sizeof n, "%lld", (long long)s->d.inc), ib_str(b, n);
        ib_str(b, "NO");
    }
    return IMDB_OK;
}

/* PostgreSQL's spelling of an index (what tools parse): CREATE [UNIQUE] INDEX name ON public.t USING btree (a, b);
 * imagedb's ordered index is no btree, its spelling PostgreSQL's (README) */
static int v_pg_indexes(imdb_db *db, uint64_t snap, ib *b)
{
    imdb_buf d;
    imdb_buf_init(&d);
    char name[IMDB_MAX_IDENT + 32];
    int rc = IMDB_OK;
    for (uint32_t i = 0; !rc && i < db->nt; i++) {
        const imdb_table *t = db->t[i];
        if (!table_at(t, snap)) continue;
        for (int32_t k = t->s.npk ? -1 : 0; !rc && k < (int32_t)t->nidx; k++) { /* -1: the key's */
            const imdb_index_def *x = k >= 0 ? &t->idx[k].d : NULL;
            if (x) snprintf(name, sizeof name, "%s", x->name);
            else key_name(b, t, name, sizeof name);
            d.len = 0;
            imdb_buf_printf(&d, "CREATE %sINDEX %s ON public.%s USING btree (", !x || (x->flags & IMDB_INDEX_UNIQUE) ? "UNIQUE " : "",
                            name, t->s.name);
            uint8_t n = x ? x->ncols : (uint8_t)t->s.npk;
            for (uint8_t c = 0; c < n; c++)
                imdb_buf_printf(&d, "%s%s", c ? ", " : "", t->s.cols[x ? x->cols[c] : t->s.key[c]].name);
            imdb_buf_put_str(&d, ")");
            if ((rc = imdb_buf_check(&d, b->e)) || (rc = ib_row(b))) break;
            ib_str(b, "public"), ib_str(b, t->s.name), ib_str(b, name), ib_null(b), ib_text(b, (const char *)d.p, d.len);
        }
    }
    imdb_buf_free(&d);
    return rc;
}

int imdb_info_build(imdb_db *db, int which, uint64_t snap, const struct imdb_role *role, bool rows, imdb_result *r,
                    imdb_err *e)
{
    if (which <= 0 || which >= (int)(sizeof views / sizeof *views) || !views[which].name)
        return imdb_fail(e, IMDB_ERR_STATE, "no such catalog view");
    r->ncols = views[which].ncols;
    r->has_rows = true;
    for (uint16_t c = 0; c < views[which].ncols; c++) {
        snprintf(r->names[c], sizeof r->names[c], "%s", views[which].cols[c].name);
        r->ctype[c] = views[which].cols[c].type;
    }
    if (!rows) return IMDB_OK;
    g_builds++;
    ib b = {.r = r, .e = e};
    int rc;
    if ((which == IMDB_INFO_TABLE_CONSTRAINTS || which == IMDB_INFO_KEY_COLUMN_USAGE || which == IMDB_INFO_REFERENTIAL_CONSTRAINTS ||
         which == IMDB_INFO_PG_INDEXES) &&
        names_make(db, snap, &b))
        return e->code;
    switch (which) {
    case IMDB_INFO_TABLES: rc = v_tables(db, snap, role, &b); break;
    case IMDB_INFO_COLUMNS: rc = v_columns(db, snap, role, &b); break;
    case IMDB_INFO_VIEWS: rc = v_views(db, snap, role, &b); break;
    case IMDB_INFO_TABLE_CONSTRAINTS: rc = v_table_constraints(db, snap, role, &b); break;
    case IMDB_INFO_KEY_COLUMN_USAGE: rc = v_key_column_usage(db, snap, role, &b); break;
    case IMDB_INFO_CHECK_CONSTRAINTS: rc = v_check_constraints(db, snap, role, &b); break;
    case IMDB_INFO_REFERENTIAL_CONSTRAINTS: rc = v_referential_constraints(db, snap, role, &b); break;
    case IMDB_INFO_SEQUENCES: rc = v_sequences(db, snap, role, &b); break;
    default: rc = v_pg_indexes(db, snap, &b); break;
    }
    imdb_free(b.names);
    return rc ? rc : imdb_sres_finish(r, e);
}
