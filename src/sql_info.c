/* E4: the catalog views, information_schema's and pg_catalog.pg_indexes (design.md §5, Catalog views), built at a read
 * point from the catalog: nothing stored, logged or replicated. Each view's columns are PostgreSQL 14's (names, meaning:
 * the subset tools read), its rows in the catalog's order (tables then views by id, a table's columns by place, its
 * constraints the key, its CHECKs, its FOREIGN KEYs, its NOT NULLs), so no result depends on a map's iteration. A table
 * is read in its last shape, AS OF too, as every read of it is, but its key: format 2's ADD or DROP PRIMARY KEY makes the key
 * the read point's (f2keys K5: key_s; keyless below an ADD, as the engine's own reads take it).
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

/* D42 #6 (catalog arrays): an IMDB_T_I2ARRAY column's lower bound, PostgreSQL's: smallint[] (pg_constraint's conkey,
 * confkey) from 1, int2vector (pg_index's indkey, indoption) from 0; 0 for every other column (not a field of icol, whose
 * ~200 two-member initializers -Wmissing-field-initializers would refuse) */
static uint8_t icol_lb(const icol *c)
{
    return c->type == IMDB_T_I2ARRAY && (!strcmp(c->name, "conkey") || !strcmp(c->name, "confkey"));
}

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
/* N (s96): pg_catalog's core, PostgreSQL 14's columns that introspection reads first (oid columns INT64: int8 on the wire; a
 * "char" TEXT; enumsortorder an INT64 ordinal, PostgreSQL's real) */
#define B IMDB_T_BOOL
/* psql4: PostgreSQL's oid, an INT64 here (imdb_info_build); its row set's column IMDB_COL_PGOID (read_catalog), where a
 * string literal of an OID's digits compares as that OID (no type of imagedb's: the tag no column's) */
#define ICOL_OID 0xF0
#define O ICOL_OID
static const icol c_pgns[] = {{"oid", O}, {"nspname", T}, {"nspowner", O}};
/* D42 #6 (arrays A2, A3: pgjdbc's getIndexInfo joins pg_am by relam and reads an index's reltuples and relpages): appended,
 * the first three's places kept (imdb_pg_relation_oid reads them by place); reltuples PostgreSQL's real, a FLOAT64 here */
static const icol c_pgclass[] = {{"oid", O},         {"relname", T},     {"relnamespace", O},   {"relkind", T},
                                 {"relowner", O},    {"relnatts", I},    {"relhasindex", B},    {"relpersistence", T},
                                 {"relispartition", B}, {"relam", O},    {"relpages", I},       {"reltuples", IMDB_T_FLOAT64},
                                 /* psql4 (psql 14's \d): appended, every earlier place kept */
                                 {"relchecks", I}, {"relhasrules", B}, {"relhastriggers", B}, {"relrowsecurity", B},
                                 {"relforcerowsecurity", B}, {"reltablespace", O}, {"reloftype", O}, {"relreplident", T},
                                 {"reltoastrelid", O}, {"relpartbound", T}};
/* D42 #6 (arrays A2): pg_am, PostgreSQL 14's columns (amhandler a regproc: its name as TEXT; amtype a "char") */
static const icol c_pgam[] = {{"oid", O}, {"amname", T}, {"amhandler", T}, {"amtype", T}};
/* D42 #6 (arrays A1): pg_settings, PostgreSQL 14's columns but enumvals (a text[]: catalog arrays are QUESTIONS.md's B);
 * sourceline an integer, pending_restart a boolean */
static const icol c_pgsettings[] = {{"name", T},       {"setting", T},  {"unit", T},       {"category", T},
                                    {"short_desc", T}, {"extra_desc", T}, {"context", T},   {"vartype", T},
                                    {"source", T},     {"min_val", T},  {"max_val", T},    {"boot_val", T},
                                    {"reset_val", T},  {"sourcefile", T}, {"sourceline", I}, {"pending_restart", B}};
static const icol c_pgattr[] = {{"attrelid", O},   {"attname", T},    {"atttypid", O},   {"attlen", I},
                                {"attnum", I},     {"atttypmod", I},  {"attnotnull", B}, {"atthasdef", B},
                                {"attidentity", T}, {"attgenerated", T}, {"attisdropped", B},
                                {"attcollation", O}}; /* psql4: appended */
static const icol c_pgtype[] = {{"oid", O},          {"typname", T},    {"typnamespace", O}, {"typlen", I},
                                {"typtype", T},      {"typcategory", T}, {"typbasetype", O}, {"typtypmod", I},
                                {"typnotnull", B},   {"typelem", O},     {"typarray", O},
                                {"typcollation", O}}; /* psql4: appended */
static const icol c_pgenum[] = {{"oid", O}, {"enumtypid", O}, {"enumsortorder", I}, {"enumlabel", T}};
static const icol c_pgattrdef[] = {{"oid", O}, {"adrelid", O}, {"adnum", I}, {"adbin", T}}; /* adbin the text (pg_get_expr) */
static const icol c_pgdesc[] = {{"objoid", O}, {"classoid", O}, {"objsubid", I}, {"description", T}};
/* s100: the one database (pgjdbc's getCatalogs reads datname WHERE datallowconn) */
static const icol c_pgdb[] = {{"oid", O},          {"datname", T},       {"datdba", O},       {"encoding", I},
                              {"datcollate", T},   {"datctype", T},      {"datistemplate", B}, {"datallowconn", B},
                              {"datconnlimit", I}, {"dattablespace", O}};
/* P3 (D42 #6): pg_constraint and pg_index, PostgreSQL 14's columns that need no array (conkey, confkey, the operator
 * arrays and conbin; indkey, indcollation, indclass and indoption: QUESTIONS.md Q2); "char" columns TEXT, smallint INT64 */
static const icol c_pgcon[] = {{"oid", O},           {"conname", T},       {"connamespace", O}, {"contype", T},
                               {"condeferrable", B}, {"condeferred", B},   {"convalidated", B}, {"conrelid", O},
                               {"contypid", O},      {"conindid", O},      {"conparentid", O},  {"confrelid", O},
                               {"confupdtype", T},   {"confdeltype", T},   {"confmatchtype", T}, {"conislocal", B},
                               {"coninhcount", I},   {"connoinherit", B},
                               /* D42 #6 (catalog arrays, stage 1): appended (P3's places kept; SELECT * leaves them out:
                                * res_arrays), smallint[] (lower bound 1) of pg_attribute's attnums */
                               {"conkey", IMDB_T_I2ARRAY}, {"confkey", IMDB_T_I2ARRAY}};
static const icol c_pgindex[] = {{"indexrelid", O},   {"indrelid", O},      {"indnatts", I},       {"indnkeyatts", I},
                                 {"indisunique", B},  {"indisprimary", B},  {"indisexclusion", B}, {"indimmediate", B},
                                 {"indisclustered", B}, {"indisvalid", B},  {"indcheckxmin", B},   {"indisready", B},
                                 {"indislive", B},    {"indisreplident", B}, {"indexprs", T},      {"indpred", T},
                                 /* D42 #6 (catalog arrays, stage 1): int2vector (lower bound 0), appended alike */
                                 {"indkey", IMDB_T_I2ARRAY}, {"indoption", IMDB_T_I2ARRAY}};
/* psql4 (psql 14's \d): pg_collation, PostgreSQL 14's columns; pg_publication, pg_publication_rel, pg_trigger and
 * pg_inherits built empty with PostgreSQL 14's columns (imagedb has no publication, trigger or inheritance; pg_trigger's
 * tgattr, an int2vector, not built: QUESTIONS.md C2), so a query over them answers as PostgreSQL's for a database
 * without any: no row */
static const icol c_pgcoll[] = {{"oid", O},          {"collname", T},     {"collnamespace", O}, {"collowner", O},
                                {"collprovider", T}, {"collisdeterministic", B}, {"collencoding", I}, {"collcollate", T},
                                {"collctype", T},    {"collversion", T}};
static const icol c_pgpub[] = {{"oid", O},       {"pubname", T},   {"pubowner", O},    {"puballtables", B}, {"pubinsert", B},
                               {"pubupdate", B}, {"pubdelete", B}, {"pubtruncate", B}, {"pubviaroot", B}};
static const icol c_pgpubrel[] = {{"oid", O}, {"prpubid", O}, {"prrelid", O}};
static const icol c_pgtrig[] = {{"oid", O},         {"tgrelid", O},        {"tgparentid", O},     {"tgname", T},
                                {"tgfoid", O},      {"tgtype", I},         {"tgenabled", T},      {"tgisinternal", B},
                                {"tgconstrrelid", O}, {"tgconstrindid", O}, {"tgconstraint", O},  {"tgdeferrable", B},
                                {"tginitdeferred", B}, {"tgnargs", I},     {"tgargs", IMDB_T_BYTEA}, {"tgqual", T},
                                {"tgoldtable", T},  {"tgnewtable", T}};
static const icol c_pginh[] = {{"inhrelid", O}, {"inhparent", O}, {"inhseqno", I}, {"inhdetachpending", B}};
#undef B
#undef T
#undef I
#undef O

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
    [IMDB_INFO_PG_NAMESPACE] = {"pg_catalog.pg_namespace", c_pgns, sizeof c_pgns / sizeof *c_pgns},
    [IMDB_INFO_PG_CLASS] = {"pg_catalog.pg_class", c_pgclass, sizeof c_pgclass / sizeof *c_pgclass},
    [IMDB_INFO_PG_ATTRIBUTE] = {"pg_catalog.pg_attribute", c_pgattr, sizeof c_pgattr / sizeof *c_pgattr},
    [IMDB_INFO_PG_TYPE] = {"pg_catalog.pg_type", c_pgtype, sizeof c_pgtype / sizeof *c_pgtype},
    [IMDB_INFO_PG_ENUM] = {"pg_catalog.pg_enum", c_pgenum, sizeof c_pgenum / sizeof *c_pgenum},
    [IMDB_INFO_PG_ATTRDEF] = {"pg_catalog.pg_attrdef", c_pgattrdef, sizeof c_pgattrdef / sizeof *c_pgattrdef},
    [IMDB_INFO_PG_DESCRIPTION] = {"pg_catalog.pg_description", c_pgdesc, sizeof c_pgdesc / sizeof *c_pgdesc},
    [IMDB_INFO_PG_DATABASE] = {"pg_catalog.pg_database", c_pgdb, sizeof c_pgdb / sizeof *c_pgdb}, /* s100 */
    [IMDB_INFO_PG_CONSTRAINT] = {"pg_catalog.pg_constraint", c_pgcon, sizeof c_pgcon / sizeof *c_pgcon}, /* P3 */
    [IMDB_INFO_PG_INDEX] = {"pg_catalog.pg_index", c_pgindex, sizeof c_pgindex / sizeof *c_pgindex},
    [IMDB_INFO_PG_AM] = {"pg_catalog.pg_am", c_pgam, sizeof c_pgam / sizeof *c_pgam}, /* D42 #6 (arrays A2) */
    [IMDB_INFO_PG_SETTINGS] = {"pg_catalog.pg_settings", c_pgsettings, sizeof c_pgsettings / sizeof *c_pgsettings}, /* (A1) */
    [IMDB_INFO_PG_COLLATION] = {"pg_catalog.pg_collation", c_pgcoll, sizeof c_pgcoll / sizeof *c_pgcoll}, /* psql4 */
    [IMDB_INFO_PG_PUBLICATION] = {"pg_catalog.pg_publication", c_pgpub, sizeof c_pgpub / sizeof *c_pgpub},
    [IMDB_INFO_PG_PUBLICATION_REL] = {"pg_catalog.pg_publication_rel", c_pgpubrel, sizeof c_pgpubrel / sizeof *c_pgpubrel},
    [IMDB_INFO_PG_TRIGGER] = {"pg_catalog.pg_trigger", c_pgtrig, sizeof c_pgtrig / sizeof *c_pgtrig},
    [IMDB_INFO_PG_INHERITS] = {"pg_catalog.pg_inherits", c_pginh, sizeof c_pginh / sizeof *c_pginh},
};

/* the tests': catalog views built with their rows (a statement builds each once at a read point: t_e4) */
static _Atomic unsigned long g_builds;
unsigned long imdb_test_info_builds(void) { return g_builds; }

/* psql4: column c of view which is one of PostgreSQL's oid columns (its tag O) */
bool imdb_info_oid_col(int which, uint16_t c)
{
    return which > 0 && which < (int)(sizeof views / sizeof *views) && views[which].name && c < views[which].ncols &&
           views[which].cols[c].type == ICOL_OID;
}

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
    uint64_t snap; /* f2keys K5: the read point (a key's name and columns there: key_s, imdb_key_stored) */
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

static void ib_f64(ib *b, double f) /* D42 #6 (arrays A3): a FLOAT64, held as its key */
{
    imdb_value v;
    memset(&v, 0, sizeof v);
    v.type = IMDB_T_FLOAT64;
    v.i = imdb_f64_key(f);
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
        if (table_at(db->t[i], snap)) n += 2 + db->t[i]->nidx; /* f2keys K1: and its key's stored name */
    n += db->nviews + db->nseqs;
    b->names = n ? imdb_alloc_array(n, sizeof *b->names, b->e) : NULL;
    if (n && !b->names) return b->e->code;
    uint32_t k = 0;
    for (uint32_t i = 0; i < db->nt; i++) {
        const imdb_table *t = db->t[i];
        if (!table_at(t, snap)) continue;
        b->names[k++] = t->s.name;
        for (uint32_t x = 0; x < t->nidx; x++) b->names[k++] = t->idx[x].d.name;
        const char *sk = imdb_key_stored(t, snap); /* f2keys K1: a stored key's name (a RENAME onto its default numbered) */
        if (sk) b->names[k++] = sk;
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
    const char *sk = imdb_key_stored(t, b->snap); /* format 2: an ADD PRIMARY KEY's name, a CREATE's named one (op 40), or
                                               * f2keys K1's choice past a name held: PostgreSQL's fixed one, as the read
                                               * point had it (f2keys K5); an unnamed CREATE's, the rule below */
    if (sk) {
        snprintf(out, n, "%s", sk);
        return;
    }
    /* the table's name cut so that the whole holds in 63 bytes, PostgreSQL's ChooseRelationName (makeObjectName): t_pkey,
     * then t_pkey1, ... each cut for its own label (f2probe's TASK1 b3: a 63-byte name's had shown 68 bytes) */
    size_t tn = strlen(t->s.name);
    for (unsigned k = 0;; k++) {
        char label[16];
        if (k) snprintf(label, sizeof label, "pkey%u", k);
        else snprintf(label, sizeof label, "pkey");
        size_t room = IMDB_MAX_IDENT - 1 - strlen(label);
        snprintf(out, n, "%.*s_%s", (int)(tn < room ? tn : room), t->s.name, label);
        const char *key = out;
        bool taken = b->nnames && bsearch(&key, b->names, b->nnames, sizeof *b->names, name_cmp);
        for (uint16_t c = 0; !taken && c < t->hist.nchk; c++) taken = !strcmp(t->hist.chk[c].name, out);
        for (uint16_t f = 0; !taken && f < t->hist.nfk; f++) taken = !strcmp(t->hist.fk[f].name, out);
        if (!taken) return;
    }
}

/* f2keys K5: the key as the read point held it: a table whose history holds an ADD or a DROP PRIMARY KEY (format 2's) by its
 * version there, keyless below an ADD as the engine's own reads take it (imdb_key_since); every other table's key its CREATE's at
 * every read point (format 1's answers unchanged). Its columns' names those of that version; the columns themselves stay in
 * their last shape */
static const imdb_schema *key_s(const ib *b, const imdb_table *t)
{
    for (uint32_t k = 0; k < t->hist.nvers; k++)
        if (t->hist.vers[k].akind == IMDB_ALTER_ADD_PRIMARY_KEY || t->hist.vers[k].akind == IMDB_ALTER_DROP_PRIMARY_KEY) {
            const imdb_sver *v = imdb_sver_at(t, b->snap);
            return v ? &v->s : &t->s;
        }
    return &t->s;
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
    case IMDB_T_CHAR: *dt = "character", *udt = "bpchar"; return; /* format 2 */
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
    ib_int_or_null(b, (c->type == IMDB_T_TEXT || c->type == IMDB_T_CHAR) && c->vlen, c->vlen); /* format 2: a CHAR's n (a view's: none) */
    bool num = c->type == IMDB_T_INT64 || c->type == IMDB_T_DECIMAL || c->type == IMDB_T_FLOAT64;
    int64_t prec = c->type == IMDB_T_INT64 ? (c->precision ? c->precision : 64) : c->type == IMDB_T_FLOAT64 ? 53 : c->precision;
    ib_int_or_null(b, num && (known || c->type != IMDB_T_DECIMAL), prec);
    ib_int_or_null(b, num, c->type == IMDB_T_DECIMAL ? 10 : 2);
    ib_int_or_null(b, c->type == IMDB_T_INT64 || c->type == IMDB_T_DECIMAL, c->type == IMDB_T_DECIMAL ? c->scale : 0);
}

/* a column's write default as imagedb spells it (information_schema.columns' column_default, pg_attrdef's adbin): none
 * (has false) for a generated column or an IDENTITY, as PostgreSQL's column_default */
static int default_text(imdb_db *db, const imdb_tcol *tc, bool gen, bool ident, imdb_buf *d, bool *has, imdb_err *e)
{
    *has = false;
    d->len = 0;
    if (!tc || gen || ident) return IMDB_OK;
    if (tc->wclock == IMDB_DEFK_RANDOM_UUID) imdb_buf_put_str(d, "gen_random_uuid()"), *has = true;
    else if (tc->wclock == IMDB_DEFK_NEXTVAL && tc->wseq < db->nseqs)
        imdb_buf_printf(d, "nextval('%s')", db->seqs[tc->wseq].d.name), *has = true;
    else if (tc->wclock == IMDB_DEFK_CURRENT_TIMESTAMP) imdb_buf_put_str(d, "CURRENT_TIMESTAMP"), *has = true;
    else if (tc->wclock == IMDB_DEFK_LOCALTIMESTAMP) imdb_buf_put_str(d, "LOCALTIMESTAMP"), *has = true;
    else if (tc->wclock == IMDB_DEFK_CURRENT_DATE) imdb_buf_put_str(d, "CURRENT_DATE"), *has = true;
    else if (tc->wclock == IMDB_DEFK_LOCALTIME) imdb_buf_put_str(d, "LOCALTIME"), *has = true;
    else if (!tc->wdef.null && tc->wdef.type) {
        if (imdb_literal_text(db, &tc->wdef, d, e)) return e->code;
        *has = true;
    }
    return imdb_buf_check(d, e);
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
            bool has = false;
            if ((rc = default_text(db, tc, gen, ident, &d, &has, b->e))) break;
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
            col.vlen = col.type == IMDB_T_CHAR ? v->def->cols[c].eid : 0; /* format 2: a view's CHAR column's n (0: none) */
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
        if (key_s(b, t)->npk) { /* f2keys K5: the read point's */
            key_name(b, t, name, sizeof name);
            if (ib_row(b)) return b->e->code;
            con_head(b, name, t), ib_str(b, "PRIMARY KEY"), ib_str(b, "NO"), ib_str(b, "NO");
        }
        for (uint32_t k = 0; k < t->nidx; k++) /* f2keys K2: format 2's UNIQUE constraints (a CREATE UNIQUE INDEX's is none) */
            if (t->idx[k].d.flags & IMDB_INDEX_CONSTRAINT) {
                if (ib_row(b)) return b->e->code;
                con_head(b, t->idx[k].d.name, t), ib_str(b, "UNIQUE"), ib_str(b, "NO"), ib_str(b, "NO");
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
        const imdb_schema *ks = key_s(b, t); /* f2keys K5 */
        for (int k = 0; k < ks->npk; k++) {
            if (ib_row(b)) return b->e->code;
            con_head(b, name, t), ib_str(b, ks->cols[ks->key[k]].name), ib_int(b, k + 1), ib_null(b);
        }
        for (uint32_t x = 0; x < t->nidx; x++) { /* f2keys K2: a UNIQUE constraint's columns, in its order */
            const imdb_index_def *d = &t->idx[x].d;
            for (uint8_t k = 0; (d->flags & IMDB_INDEX_CONSTRAINT) && k < d->ncols; k++) {
                if (ib_row(b)) return b->e->code;
                con_head(b, d->name, t), ib_str(b, t->s.cols[d->cols[k]].name), ib_int(b, k + 1), ib_null(b);
            }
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

/* D42 #6 (arrays A5): PostgreSQL 14's quote_identifier: a name stays bare when it is lower-case letters, digits and _ (not
 * a digit first) and no keyword PostgreSQL reserves in any category (pg_get_keywords()'s catcode R, C or T: its 14.24's
 * list, recorded, .work/scratch/arrays/pg14-keywords.out), else it is quoted, a " doubled. imagedb's names are such plain
 * ones (a quoted name names an output column alone), so only a keyword is quoted (a column named position or user) */
static int kw_cmp(const void *a, const void *b) { return strcmp(*(const char *const *)a, *(const char *const *)b); }

void imdb_pg_quote_ident(imdb_buf *b, const char *name)
{
    static const char *const kw[] = { /* strcmp's order (bsearch) */
        "all", "analyse", "analyze", "and", "any", "array", "as", "asc", "asymmetric",
        "authorization", "between", "bigint", "binary", "bit", "boolean", "both", "case", "cast",
        "char", "character", "check", "coalesce", "collate", "collation", "column", "concurrently", "constraint",
        "create", "cross", "current_catalog", "current_date", "current_role", "current_schema", "current_time", "current_timestamp", "current_user",
        "dec", "decimal", "default", "deferrable", "desc", "distinct", "do", "else", "end",
        "except", "exists", "extract", "false", "fetch", "float", "for", "foreign", "freeze",
        "from", "full", "grant", "greatest", "group", "grouping", "having", "ilike", "in",
        "initially", "inner", "inout", "int", "integer", "intersect", "interval", "into", "is",
        "isnull", "join", "lateral", "leading", "least", "left", "like", "limit", "localtime",
        "localtimestamp", "national", "natural", "nchar", "none", "normalize", "not", "notnull", "null",
        "nullif", "numeric", "offset", "on", "only", "or", "order", "out", "outer",
        "overlaps", "overlay", "placing", "position", "precision", "primary", "real", "references", "returning",
        "right", "row", "select", "session_user", "setof", "similar", "smallint", "some", "substring",
        "symmetric", "table", "tablesample", "then", "time", "timestamp", "to", "trailing", "treat",
        "trim", "true", "union", "unique", "user", "using", "values", "varchar", "variadic",
        "verbose", "when", "where", "window", "with", "xmlattributes", "xmlconcat", "xmlelement", "xmlexists",
        "xmlforest", "xmlnamespaces", "xmlparse", "xmlpi", "xmlroot", "xmlserialize", "xmltable"};
    bool plain = name[0] && !(name[0] >= '0' && name[0] <= '9');
    for (const char *c = name; plain && *c; c++) plain = (*c >= 'a' && *c <= 'z') || (*c >= '0' && *c <= '9') || *c == '_';
    if (plain && !bsearch(&name, kw, sizeof kw / sizeof *kw, sizeof *kw, kw_cmp)) {
        imdb_buf_put_str(b, name);
        return;
    }
    imdb_buf_put_str(b, "\"");
    for (const char *c = name; *c; c++) {
        imdb_buf_put(b, c, 1);
        if (*c == '"') imdb_buf_put(b, c, 1); /* "" */
    }
    imdb_buf_put_str(b, "\"");
}

/* PostgreSQL's spelling of an index (what tools parse): CREATE [UNIQUE] INDEX name ON public.t USING btree (a, b);
 * imagedb's ordered index is no btree, its spelling PostgreSQL's (README). D42 #6 (arrays A5): one speller for pg_indexes'
 * indexdef and pg_get_indexdef (PostgreSQL's pg_indexes is pg_get_indexdef's text): index k of t (-1 the key's) at b's read
 * point; column 0 the definition (qualify: ON public.t, else ON t), column c its c-th column's name, past its columns or
 * below 1 nothing; every name as quote_identifier writes it */
static void index_text(const ib *b, const imdb_table *t, int32_t k, int64_t column, bool qualify, imdb_buf *d)
{
    const imdb_index_def *x = k >= 0 ? &t->idx[k].d : NULL;
    const imdb_schema *ks = key_s(b, t); /* f2keys K5: the read point's key */
    uint8_t n = x ? x->ncols : (uint8_t)ks->npk;
    if (column) {
        if (column > 0 && column <= n)
            imdb_pg_quote_ident(d, x ? t->s.cols[x->cols[column - 1]].name : ks->cols[ks->key[column - 1]].name);
        return;
    }
    char name[IMDB_MAX_IDENT + 32];
    if (x) snprintf(name, sizeof name, "%s", x->name);
    else key_name(b, t, name, sizeof name);
    imdb_buf_put_str(d, !x || (x->flags & IMDB_INDEX_UNIQUE) ? "CREATE UNIQUE INDEX " : "CREATE INDEX ");
    imdb_pg_quote_ident(d, name);
    imdb_buf_put_str(d, qualify ? " ON public." : " ON ");
    imdb_pg_quote_ident(d, t->s.name);
    imdb_buf_put_str(d, " USING btree (");
    for (uint8_t c = 0; c < n; c++) {
        if (c) imdb_buf_put_str(d, ", ");
        imdb_pg_quote_ident(d, x ? t->s.cols[x->cols[c]].name : ks->cols[ks->key[c]].name);
    }
    imdb_buf_put_str(d, ")");
}

static int v_pg_indexes(imdb_db *db, uint64_t snap, ib *b)
{
    imdb_buf d;
    imdb_buf_init(&d);
    char name[IMDB_MAX_IDENT + 32];
    int rc = IMDB_OK;
    for (uint32_t i = 0; !rc && i < db->nt; i++) {
        const imdb_table *t = db->t[i];
        if (!table_at(t, snap)) continue;
        const imdb_schema *ks = key_s(b, t); /* f2keys K5: the read point's key */
        for (int32_t k = ks->npk ? -1 : 0; !rc && k < (int32_t)t->nidx; k++) { /* -1: the key's */
            const imdb_index_def *x = k >= 0 ? &t->idx[k].d : NULL;
            if (x) snprintf(name, sizeof name, "%s", x->name);
            else key_name(b, t, name, sizeof name);
            d.len = 0;
            index_text(b, t, k, 0, true, &d);
            if ((rc = imdb_buf_check(&d, b->e)) || (rc = ib_row(b))) break;
            ib_str(b, "public"), ib_str(b, t->s.name), ib_str(b, name), ib_null(b), ib_text(b, (const char *)d.p, d.len);
        }
    }
    imdb_buf_free(&d);
    return rc;
}

/* ---- N (s96): pg_catalog's core (pg_namespace, pg_class, pg_attribute, pg_type, pg_enum), what drivers' and ORMs'
 * introspection reads first: every object at the read point, everyone's (PostgreSQL's catalog is public to every role,
 * pg_indexes' rule here), in the catalog's order; the OIDs imdb_pg_oid's ---- */

enum { PGOID_TABLE0 = 16384, PGOID_VIEW0 = 65536, PGOID_SEQ0 = 69632, PGOID_ENUM0 = 77824, PGOID_LABEL0 = 131072,
       PGOID_ATTRDEF0 = 0x500000 };
enum { PG_NS_CATALOG = 11, PG_NS_PUBLIC = 2200, PG_NS_INFO = 13000, PG_SUPERUSER = 10, PGOID_TABLE_BLOCK = 32 };
_Static_assert(2 + IMDB_MAX_INDEXES <= PGOID_TABLE_BLOCK, "a table's block holds it, its key and its indexes");
_Static_assert(PGOID_TABLE0 + IMDB_MAX_TABLES * PGOID_TABLE_BLOCK <= PGOID_VIEW0, "tables' OIDs below views'");
_Static_assert(PGOID_VIEW0 + IMDB_MAX_VIEWS <= PGOID_SEQ0, "views' OIDs below sequences'");
_Static_assert(PGOID_SEQ0 + IMDB_MAX_SEQUENCES <= PGOID_ENUM0, "sequences' OIDs below ENUM types'");
_Static_assert(PGOID_ENUM0 + IMDB_MAX_ENUMS + 1 <= PGOID_LABEL0 && IMDB_MAX_ENUM_LABELS <= 1024, "ENUM types' below labels'");
_Static_assert(PGOID_LABEL0 + (IMDB_MAX_ENUMS + 1u) * 1024u <= PGOID_ATTRDEF0, "labels' OIDs below the defaults'");
_Static_assert(PGOID_ATTRDEF0 + IMDB_MAX_TABLES * 65536ull <= 0x7FFFFFFFull, "a default's OID an int4's");
/* P3: a table's constraints a block of 128: the key, its CHECKs, its FOREIGN KEYs, its UNIQUE constraints (by index) */
enum { PGOID_CON0 = PGOID_ATTRDEF0 + IMDB_MAX_TABLES * 65536, PGOID_CON_BLOCK = 128 };
_Static_assert(1 + IMDB_MAX_CHECKS + IMDB_MAX_FKS + IMDB_MAX_INDEXES <= PGOID_CON_BLOCK, "a table's constraints in its block");
_Static_assert(PGOID_CON0 + IMDB_MAX_TABLES * (uint64_t)PGOID_CON_BLOCK <= 0x7FFFFFFFull, "a constraint's OID an int4's");

uint32_t imdb_pg_oid(int kind, uint32_t id, uint32_t sub)
{
    switch (kind) {
    case IMDB_PGOID_TABLE: return PGOID_TABLE0 + id * PGOID_TABLE_BLOCK + sub;
    case IMDB_PGOID_VIEW: return PGOID_VIEW0 + id;
    case IMDB_PGOID_SEQUENCE: return PGOID_SEQ0 + id;
    case IMDB_PGOID_ENUM: return PGOID_ENUM0 + id;
    case IMDB_PGOID_ENUM_LABEL: return PGOID_LABEL0 + id * 1024u + sub;
    case IMDB_PGOID_ATTRDEF: return PGOID_ATTRDEF0 + id * 65536u + sub; /* (sub a position: u16) */
    case IMDB_PGOID_CONSTRAINT: return PGOID_CON0 + id * PGOID_CON_BLOCK + sub; /* P3 */
    default: return 0;
    }
}

uint32_t imdb_pg_type_oid(const imdb_column *c)
{
    switch (c->type) {
    case IMDB_T_INT64: return c->precision == 16 ? 21u : c->precision == 32 ? 23u : 20u;
    case IMDB_T_DECIMAL: return 1700;
    case IMDB_T_TEXT: return c->vlen ? 1043u : 25u;
    case IMDB_T_CHAR: return 1042u; /* format 2: bpchar */
    case IMDB_T_BOOL: return 16;
    case IMDB_T_FLOAT64: return 701;
    case IMDB_T_TIMESTAMP: return 1114;
    case IMDB_T_TIMESTAMPTZ: return 1184;
    case IMDB_T_DATE: return 1082;
    case IMDB_T_TIME: return 1083;
    case IMDB_T_UUID: return 2950;
    case IMDB_T_BYTEA: return 17;
    case IMDB_T_INTERVAL: return 1186;
    case IMDB_T_ENUM: return imdb_pg_oid(IMDB_PGOID_ENUM, c->eid, 0);
    default: return 0;
    }
}

/* s100 (1): a type's name as PostgreSQL spells it ('int4'::regtype; with sql_names its aliases and SQL spellings too,
 * already lower case with one blank between words; without, pg_type's typname alone: a quoted name's rule) as the column
 * whose OID imdb_pg_type_oid gives, so the two cannot disagree; false for a name of no type imagedb has */
bool imdb_pg_type_named(const char *name, bool sql_names, imdb_column *c)
{
    static const struct {
        const char *name;
        uint8_t type, precision;
        uint16_t vlen;
        bool alias; /* an SQL spelling or an alias, not pg_type's typname */
    } k[] = {{"bool", IMDB_T_BOOL, 0, 0, false},           {"boolean", IMDB_T_BOOL, 0, 0, true},
             {"bytea", IMDB_T_BYTEA, 0, 0, false},         {"int8", IMDB_T_INT64, 0, 0, false},
             {"bigint", IMDB_T_INT64, 0, 0, true},         {"int2", IMDB_T_INT64, 16, 0, false},
             {"smallint", IMDB_T_INT64, 16, 0, true},      {"int4", IMDB_T_INT64, 32, 0, false},
             {"int", IMDB_T_INT64, 32, 0, true},           {"integer", IMDB_T_INT64, 32, 0, true},
             {"text", IMDB_T_TEXT, 0, 0, false},           {"float8", IMDB_T_FLOAT64, 0, 0, false},
             {"double precision", IMDB_T_FLOAT64, 0, 0, true}, {"varchar", IMDB_T_TEXT, 0, 1, false},
             {"character varying", IMDB_T_TEXT, 0, 1, true}, {"date", IMDB_T_DATE, 0, 0, false},
             {"time", IMDB_T_TIME, 0, 0, false},           {"time without time zone", IMDB_T_TIME, 0, 0, true},
             {"timestamp", IMDB_T_TIMESTAMP, 0, 0, false}, {"timestamp without time zone", IMDB_T_TIMESTAMP, 0, 0, true},
             {"timestamptz", IMDB_T_TIMESTAMPTZ, 0, 0, false}, {"timestamp with time zone", IMDB_T_TIMESTAMPTZ, 0, 0, true},
             {"interval", IMDB_T_INTERVAL, 0, 0, false},   {"numeric", IMDB_T_DECIMAL, 0, 0, false},
             {"decimal", IMDB_T_DECIMAL, 0, 0, true},      {"uuid", IMDB_T_UUID, 0, 0, false},
             {"bpchar", IMDB_T_CHAR, 0, 1, false},         {"character", IMDB_T_CHAR, 0, 1, true}}; /* format 2 */
    for (size_t i = 0; i < sizeof k / sizeof *k; i++)
        if (!strcmp(name, k[i].name) && (sql_names || !k[i].alias)) {
            memset(c, 0, sizeof *c);
            c->type = k[i].type;
            c->precision = k[i].precision;
            c->vlen = k[i].vlen;
            return true;
        }
    return false;
}

/* s100 (1): PostgreSQL 14's bootstrap OIDs of the catalog relations a client compares against ('pg_class'::regclass:
 * pgjdbc's getTables), each its own whether or not imagedb builds that relation (pg_index: not yet); 0 for any other */
static const struct {
    const char *name;
    uint32_t oid;
} pg_cat_rel[] = {{"pg_type", 1247},        {"pg_attribute", 1249}, {"pg_class", 1259}, {"pg_database", 1262},
                  {"pg_attrdef", 2604},     {"pg_description", 2609}, {"pg_index", 2610}, {"pg_namespace", 2615},
                  {"pg_constraint", 2606}, /* P3: PostgreSQL 14's, its search path's pg_catalog first, as pg_index's */
                  {"pg_enum", 3501},
                  {"pg_am", 2601}, {"pg_depend", 2608}}; /* D42 #6 (arrays): PostgreSQL 14's (pg14c.out) */

uint32_t imdb_pg_catalog_rel(const char *name)
{
    for (size_t i = 0; i < sizeof pg_cat_rel / sizeof *pg_cat_rel; i++)
        if (!strcmp(name, pg_cat_rel[i].name)) return pg_cat_rel[i].oid;
    return 0;
}

/* psql4: the other way: the bootstrap relation an OID names (its name), NULL for none (x::regclass::text of 1259: pg_class) */
const char *imdb_pg_catalog_rel_name(int64_t oid)
{
    for (size_t i = 0; i < sizeof pg_cat_rel / sizeof *pg_cat_rel; i++)
        if (pg_cat_rel[i].oid == oid) return pg_cat_rel[i].name;
    return NULL;
}

/* s100 (1): a relation of schema public by its name, its OID as pg_class's own rows at snap give it (built here as a read
 * of pg_class builds them: nothing derives an OID a second way); *oid 0 when there is none */
int imdb_pg_relation_oid(imdb_db *db, uint64_t snap, const char *name, uint32_t *oid, imdb_err *e)
{
    imdb_result r;
    imdb_result_init(&r);
    *oid = 0;
    size_t nl = strlen(name);
    int rc = imdb_info_build(db, IMDB_INFO_PG_CLASS, snap, NULL, NULL, true, &r, e);
    for (uint64_t i = 0; !rc && i < r.nrows; i++) { /* oid, relname, relnamespace: c_pgclass's first three */
        const imdb_cell *c = &r.cells[i * r.ncols];
        if (c[2].v.i == PG_NS_PUBLIC && c[1].v.len == nl && !memcmp(c[1].v.s, name, nl)) {
            *oid = (uint32_t)c[0].v.i;
            break;
        }
    }
    imdb_result_free(&r);
    return rc;
}

/* PostgreSQL's attlen (a fixed width, -1 a varlena) and atttypmod (VARCHAR(n): n + 4; NUMERIC(p, s): (p << 16 | s) + 4) */
static int64_t pg_len(const imdb_column *c)
{
    switch (c->type) {
    case IMDB_T_INT64: return c->precision == 16 ? 2 : c->precision == 32 ? 4 : 8;
    case IMDB_T_BOOL: return 1;
    case IMDB_T_DATE: case IMDB_T_ENUM: return 4;
    case IMDB_T_FLOAT64: case IMDB_T_TIMESTAMP: case IMDB_T_TIMESTAMPTZ: case IMDB_T_TIME: return 8;
    case IMDB_T_UUID: case IMDB_T_INTERVAL: return 16;
    default: return -1;
    }
}

static int64_t pg_typmod(const imdb_column *c)
{
    if ((c->type == IMDB_T_TEXT || c->type == IMDB_T_CHAR) && c->vlen) return (int64_t)c->vlen + 4; /* format 2: bpchar's n + 4 */
    if (c->type == IMDB_T_DECIMAL && c->precision) return (((int64_t)c->precision << 16) | c->scale) + 4;
    return -1;
}

static void ib_bool(ib *b, bool t)
{
    imdb_value v;
    memset(&v, 0, sizeof v);
    v.type = IMDB_T_BOOL;
    v.i = t;
    imdb_sres_put(b->r, &b->row[b->c++], &v);
}

/* s100: pg_database, the one database: its OID one initdb would give PostgreSQL 14's postgres (below 16384, the user
 * objects' start; information_schema's namespace beside it), owned by the bootstrap superuser, encoding 6 (UTF8),
 * collation C (imagedb orders TEXT by its bytes, as C does), no connection limit (-1), pg_default's tablespace (1663);
 * no template databases (no CREATE DATABASE to copy from) */
enum { PG_DB_OID = 13001, PG_ENC_UTF8 = 6, PG_TS_DEFAULT = 1663 };

static int v_pg_database(ib *b)
{
    if (ib_row(b)) return b->e->code;
    ib_int(b, PG_DB_OID), ib_str(b, "imagedb"), ib_int(b, PG_SUPERUSER), ib_int(b, PG_ENC_UTF8), ib_str(b, "C"),
        ib_str(b, "C"), ib_bool(b, false), ib_bool(b, true), ib_int(b, -1), ib_int(b, PG_TS_DEFAULT);
    return IMDB_OK;
}

static int v_pg_namespace(ib *b)
{
    static const struct {
        int64_t oid;
        const char *name;
    } ns[] = {{PG_NS_CATALOG, "pg_catalog"}, {PG_NS_PUBLIC, "public"}, {PG_NS_INFO, "information_schema"}};
    for (size_t i = 0; i < sizeof ns / sizeof *ns; i++) {
        if (ib_row(b)) return b->e->code;
        ib_int(b, ns[i].oid), ib_str(b, ns[i].name), ib_int(b, PG_SUPERUSER);
    }
    return IMDB_OK;
}

/* D42 #6 (arrays A2, A3): relam, relpages and reltuples as PostgreSQL 14 shows a relation just made and never vacuumed or
 * analyzed (recorded, .work/scratch/arrays/pg14.out): a table heap's (2), no pages, its tuples unknown (-1); an index btree's
 * (403), built empty (one page, its metapage; no tuples); a view no access method, no pages, -1; a sequence one page and one
 * tuple. imagedb keeps no planner statistics and has no pages, so these are constants: PostgreSQL's after a load or an
 * ANALYZE count what it holds (a difference, README) */
enum { PG_AM_HEAP = 2, PG_AM_BTREE = 403 };
/* psql4: PostgreSQL 14's bootstrap collations (pg_collation.dat: default, C, POSIX; on checkd.sh's list to record) */
enum { PG_COLL_DEFAULT = 100, PG_COLL_C = 950, PG_COLL_POSIX = 951 };

/* psql4 (psql 14's \d reads them, the values PostgreSQL 14 gave P3's tables, pgref-p3.out): relchecks a table's CHECKs;
 * relhastriggers true for a table on either side of a FOREIGN KEY (PostgreSQL's referential integrity triggers: psql
 * lists FOREIGN KEYs and "Referenced by" only then); no rule, row security, tablespace of its own, row type or TOAST
 * table (imagedb keeps none: PostgreSQL's 0 for a table without one), replica identity d (default) for a table, n for
 * the rest (PostgreSQL's RelationBuildLocalRelation), no partition bound */
static int pg_class_row(ib *b, uint32_t oid, const char *name, const char *kind, int64_t natts, bool hasindex, int64_t checks,
                        bool triggers)
{
    if (ib_row(b)) return b->e->code;
    ib_int(b, oid), ib_str(b, name), ib_int(b, PG_NS_PUBLIC), ib_str(b, kind), ib_int(b, PG_SUPERUSER), ib_int(b, natts);
    ib_bool(b, hasindex), ib_str(b, "p"), ib_bool(b, false);
    bool tab = kind[0] == 'r', idx = kind[0] == 'i', seq = kind[0] == 'S';
    ib_int(b, tab ? PG_AM_HEAP : idx ? PG_AM_BTREE : 0), ib_int(b, idx || seq ? 1 : 0), ib_f64(b, idx ? 0.0 : seq ? 1.0 : -1.0);
    ib_int(b, checks), ib_bool(b, false), ib_bool(b, triggers), ib_bool(b, false), ib_bool(b, false), ib_int(b, 0), ib_int(b, 0);
    ib_str(b, tab ? "d" : "n"), ib_int(b, 0), ib_null(b);
    return IMDB_OK;
}

/* D42 #6 (arrays A2): the access methods imagedb's relations name in relam, PostgreSQL 14's rows for them: heap (a table's)
 * and btree (an index's, imagedb's ordered index spelled PostgreSQL's, as pg_indexes spells it); PostgreSQL's hash, gist,
 * gin, spgist and brin are not listed: no relation of imagedb's is one, and CREATE INDEX takes no USING */
static int v_pg_am(ib *b)
{
    static const struct {
        int64_t oid;
        const char *name, *handler, *type;
    } am[] = {{PG_AM_HEAP, "heap", "heap_tableam_handler", "t"}, {PG_AM_BTREE, "btree", "bthandler", "i"}};
    for (size_t i = 0; i < sizeof am / sizeof *am; i++) {
        if (ib_row(b)) return b->e->code;
        ib_int(b, am[i].oid), ib_str(b, am[i].name), ib_str(b, am[i].handler), ib_str(b, am[i].type);
    }
    return IMDB_OK;
}

/* psql4: t has a FOREIGN KEY, or a table at snap has one naming t its parent (its relhastriggers) */
static bool fk_either(const imdb_db *db, uint64_t snap, const imdb_table *t)
{
    if (t->hist.nfk) return true;
    for (uint32_t i = 0; i < db->nt; i++) {
        const imdb_table *u = db->t[i];
        if (!u || !table_at(u, snap)) continue;
        for (uint16_t f = 0; f < u->hist.nfk; f++)
            if (u->hist.fk[f].parent < db->nt && db->t[u->hist.fk[f].parent] == t) return true;
    }
    return false;
}

/* tables (each followed by its key's index, as pg_indexes names it, and its indexes), views, sequences (an IDENTITY's
 * too: PostgreSQL's pg_class lists them, information_schema.sequences does not) */
static int v_pg_class(imdb_db *db, uint64_t snap, ib *b)
{
    char name[IMDB_MAX_IDENT + 32];
    int rc = IMDB_OK;
    for (uint32_t i = 0; !rc && i < db->nt; i++) {
        const imdb_table *t = db->t[i];
        if (!table_at(t, snap)) continue;
        /* relnatts: PostgreSQL's counts a dropped column's entry too (attnum's greatest): the positions' count */
        rc = pg_class_row(b, imdb_pg_oid(IMDB_PGOID_TABLE, t->s.id, 0), t->s.name, "r", t->hist.nvers ? t->hist.ntcol : t->s.ncols,
                          key_s(b, t)->npk || t->nidx, /* f2keys K5: the read point's key */
                          t->hist.nchk, fk_either(db, snap, t)); /* psql4 */
        if (!rc && key_s(b, t)->npk) {
            key_name(b, t, name, sizeof name);
            rc = pg_class_row(b, imdb_pg_oid(IMDB_PGOID_TABLE, t->s.id, 1), name, "i", key_s(b, t)->npk, false, 0, false);
        }
        for (uint32_t k = 0; !rc && k < t->nidx; k++)
            rc = pg_class_row(b, imdb_pg_oid(IMDB_PGOID_TABLE, t->s.id, 2 + k), t->idx[k].d.name, "i", t->idx[k].d.ncols, false, 0,
                              false);
    }
    for (uint32_t i = 0; !rc && i < db->nviews; i++) {
        const imdb_view *v = &db->views[i];
        if (view_at(v, snap)) rc = pg_class_row(b, imdb_pg_oid(IMDB_PGOID_VIEW, v->id, 0), v->name, "v", v->def ? v->def->ncols : 0, false,
                                         0, false);
    }
    for (uint32_t i = 0; !rc && i < db->nseqs; i++) {
        const imdb_sequence *s = &db->seqs[i];
        if (s->created_at > snap || (s->dropped_at && snap >= s->dropped_at)) continue;
        rc = pg_class_row(b, imdb_pg_oid(IMDB_PGOID_SEQUENCE, i, 0), s->d.name, "S", 3, false, 0, false); /* (last_value, log_cnt, is_called) */
    }
    return rc;
}

static int pg_attr_row(ib *b, uint32_t rel, const char *name, const imdb_column *c, int64_t num, bool notnull, bool hasdef,
                       const char *ident, const char *gen)
{
    if (ib_row(b)) return b->e->code;
    ib_int(b, rel), ib_str(b, name), ib_int(b, imdb_pg_type_oid(c)), ib_int(b, pg_len(c)), ib_int(b, num), ib_int(b, pg_typmod(c));
    ib_bool(b, notnull), ib_bool(b, hasdef), ib_str(b, ident), ib_str(b, gen), ib_bool(b, false);
    ib_int(b, c->type == IMDB_T_TEXT || c->type == IMDB_T_CHAR ? PG_COLL_DEFAULT : 0); /* psql4: attcollation, its type's */
    return IMDB_OK;
}

/* each table's live columns (attnum the position + 1: stable across ALTERs, a dropped column a gap, as information_schema's
 * ordinal_position; PostgreSQL also lists dropped and system columns, which tools filter), then each view's */
static int v_pg_attribute(imdb_db *db, uint64_t snap, ib *b)
{
    int rc = IMDB_OK;
    for (uint32_t i = 0; !rc && i < db->nt; i++) {
        const imdb_table *t = db->t[i];
        if (!table_at(t, snap)) continue;
        uint32_t rel = imdb_pg_oid(IMDB_PGOID_TABLE, t->s.id, 0);
        for (uint16_t c = 0; !rc && c < t->s.ncols; c++) {
            const imdb_column *col = &t->s.cols[c];
            uint16_t pos = 0;
            const imdb_tcol *tc = tcol_of(t, c, &pos);
            bool gen = tc && tc->gtext;
            bool ident = tc && !gen && (tc->wclock == IMDB_DEFK_IDENTITY_ALWAYS || tc->wclock == IMDB_DEFK_IDENTITY);
            bool def = tc && !ident &&
                       (gen || tc->wclock == IMDB_DEFK_RANDOM_UUID || tc->wclock == IMDB_DEFK_NEXTVAL ||
                        tc->wclock == IMDB_DEFK_CURRENT_TIMESTAMP || tc->wclock == IMDB_DEFK_LOCALTIMESTAMP ||
                        tc->wclock == IMDB_DEFK_CURRENT_DATE || tc->wclock == IMDB_DEFK_LOCALTIME ||
                        (!tc->wdef.null && tc->wdef.type));
            const char *id = !ident ? "" : tc->wclock == IMDB_DEFK_IDENTITY_ALWAYS ? "a" : "d";
            rc = pg_attr_row(b, rel, col->name, col, tc ? (int64_t)pos + 1 : c + 1, !(col->flags & IMDB_COL_NULLABLE), def, id,
                             gen ? "s" : "");
        }
    }
    for (uint32_t i = 0; !rc && i < db->nviews; i++) {
        const imdb_view *v = &db->views[i];
        if (!view_at(v, snap) || !v->def || v->dropped_at) continue;
        for (uint16_t c = 0; !rc && c < v->def->ncols; c++) {
            imdb_column col;
            memset(&col, 0, sizeof col);
            col.type = v->def->cols[c].type;
            col.scale = v->def->cols[c].scale;
            col.eid = col.type == IMDB_T_ENUM ? v->def->cols[c].eid : 0;
            col.vlen = col.type == IMDB_T_CHAR ? v->def->cols[c].eid : 0; /* format 2: a view's CHAR column's n (0: none) */
            rc = pg_attr_row(b, imdb_pg_oid(IMDB_PGOID_VIEW, v->id, 0), v->def->cols[c].name, &col, c + 1, false, false, "", "");
        }
    }
    return rc;
}

static bool enum_at(const imdb_enum *t, uint64_t snap)
{
    return t->def && t->created_at <= snap && (!t->dropped_at || snap < t->dropped_at);
}

/* the built-in types imagedb's columns take (PostgreSQL's OIDs, names, widths and categories), then each ENUM type */
static int v_pg_type(imdb_db *db, uint64_t snap, ib *b)
{
    static const struct {
        int64_t oid;
        const char *name;
        int64_t len;
        const char *cat;
    } bt[] = {{16, "bool", 1, "B"},         {17, "bytea", -1, "U"},      {20, "int8", 8, "N"},     {21, "int2", 2, "N"},
              {23, "int4", 4, "N"},         {25, "text", -1, "S"},       {701, "float8", 8, "N"},  {1042, "bpchar", -1, "S"}, /* format 2 */
              {1043, "varchar", -1, "S"},
              {1082, "date", 4, "D"},       {1083, "time", 8, "D"},      {1114, "timestamp", 8, "D"},
              {1184, "timestamptz", 8, "D"}, {1186, "interval", 16, "T"}, {1700, "numeric", -1, "N"}, {2950, "uuid", 16, "U"}};
    for (size_t i = 0; i < sizeof bt / sizeof *bt; i++) {
        if (ib_row(b)) return b->e->code;
        ib_int(b, bt[i].oid), ib_str(b, bt[i].name), ib_int(b, PG_NS_CATALOG), ib_int(b, bt[i].len), ib_str(b, "b");
        ib_str(b, bt[i].cat), ib_int(b, 0), ib_int(b, -1), ib_bool(b, false), ib_int(b, 0), ib_int(b, 0);
        ib_int(b, !strcmp(bt[i].cat, "S") ? PG_COLL_DEFAULT : 0); /* psql4: typcollation (text, varchar, bpchar: default) */
    }
    for (uint32_t i = 0; i < db->nenums; i++) {
        const imdb_enum *t = &db->enums[i];
        if (!enum_at(t, snap)) continue;
        if (ib_row(b)) return b->e->code;
        ib_int(b, imdb_pg_oid(IMDB_PGOID_ENUM, i + 1, 0)), ib_str(b, t->def->name), ib_int(b, PG_NS_PUBLIC), ib_int(b, 4);
        ib_str(b, "e"), ib_str(b, "E"), ib_int(b, 0), ib_int(b, -1), ib_bool(b, false), ib_int(b, 0), ib_int(b, 0);
        ib_int(b, 0); /* psql4: typcollation (an ENUM none) */
    }
    return IMDB_OK;
}

/* each ENUM type's labels at the read point (an ADD VALUE after it not yet), in their order */
static int v_pg_enum(imdb_db *db, uint64_t snap, ib *b)
{
    for (uint32_t i = 0; i < db->nenums; i++) {
        const imdb_enum *t = &db->enums[i];
        if (!enum_at(t, snap)) continue;
        uint16_t n = imdb_enumdef_count_at(t->def, snap);
        for (uint16_t k = 0; k < n; k++) {
            if (ib_row(b)) return b->e->code;
            ib_int(b, imdb_pg_oid(IMDB_PGOID_ENUM_LABEL, i + 1, k)), ib_int(b, imdb_pg_oid(IMDB_PGOID_ENUM, i + 1, 0));
            ib_int(b, (int64_t)k + 1);
            ib_text(b, t->def->text + t->def->off[k], t->def->off[k + 1] - t->def->off[k]);
        }
    }
    return IMDB_OK;
}

/* ---- P3 (D42 #6): pg_constraint and pg_index, everyone's (pg_indexes' rule), in the catalog's order and table_constraints':
 * each table's key (the read point's: key_s), its format-2 UNIQUE constraints (IMDB_INDEX_CONSTRAINT; a CREATE UNIQUE INDEX
 * is none, PostgreSQL's), its CHECKs, its FOREIGN KEYs (pg_constraint; table_constraints' NOT NULL rows are none, PostgreSQL
 * 14's); its key's index then its indexes (pg_index: pg_indexes' set). PostgreSQL 14's values for what imagedb has:
 * nothing deferrable, every constraint validated, local and not inherited, no exclusion, no expression or partial index.
 * The columns that need an array are not built (QUESTIONS.md Q2) ---- */

/* an FK's action as pg_constraint's confupdtype and confdeltype spell it */
static const char *pg_fk_action(uint8_t a)
{
    switch (a) {
    case IMDB_FK_RESTRICT: return "r";
    case IMDB_FK_CASCADE: return "c";
    case IMDB_FK_SET_NULL: return "n";
    case IMDB_FK_SET_DEFAULT: return "d";
    default: return "a";
    }
}

/* ---- D42 #6 (catalog arrays, stage 1): the arrays' cells and the attnums they hold ---- */

/* a catalog array's cell: n int16s, little-endian, at lower bound lb (0 int2vector, 1 smallint[]); n < 0 its NULL */
static void ib_i2arr(ib *b, const int16_t *v, int n, uint8_t lb)
{
    uint8_t by[2 * IMDB_MAX_COLS];
    imdb_value x;
    memset(&x, 0, sizeof x);
    x.type = IMDB_T_I2ARRAY;
    x.scale = lb;
    if (n < 0) {
        x.null = true;
    } else {
        if (n > (int)IMDB_MAX_COLS) n = (int)IMDB_MAX_COLS; /* (never: a key, an index, a CHECK reads at most 64 columns) */
        for (int i = 0; i < n; i++) by[2 * i] = (uint8_t)((uint16_t)v[i] & 0xFFu), by[2 * i + 1] = (uint8_t)((uint16_t)v[i] >> 8);
        x.s = by;
        x.len = (uint32_t)(2 * n);
    }
    imdb_sres_put(b->r, &b->row[b->c++], &x);
}

/* column c of t's live schema as pg_attribute numbers it: its position + 1 (tcol_of's), the column's index + 1 without a
 * history (pg_attribute's rule, v_pg_attribute) */
static int16_t attnum_of(const imdb_table *t, uint16_t c)
{
    uint16_t pos = 0;
    return (int16_t)(tcol_of(t, c, &pos) ? pos + 1 : c + 1);
}

/* the key's k-th column at b's read point: key_s's schema, an older version's own positions where a format-2 ADD or DROP
 * PRIMARY KEY moved the key (imdb_sver_at: key_s's version) */
static int16_t key_attnum(const ib *b, const imdb_table *t, const imdb_schema *ks, uint8_t k)
{
    uint16_t c = ks->key[k];
    if (!t->hist.nvers) return (int16_t)(c + 1);
    if (ks == &t->s) return attnum_of(t, c);
    const imdb_sver *v = imdb_sver_at(t, b->snap);
    return (int16_t)(v ? v->pos[c] + 1 : c + 1);
}

/* a CHECK's columns, PostgreSQL's conkey order (pull_varattnos: ascending), as its compiled form binds them against the
 * table's live schema (imdb_check_bind); -1 (NULL) where it reads none or no longer compiles (never a catalog's error) */
static int check_attnums(const imdb_table *t, const imdb_chkref *ck, int16_t out[IMDB_MAX_COLS])
{
    uint64_t m = 0;
    imdb_err ce = {0};
    if (imdb_check_bind(&t->s, ck->text, ck->len, &m, &ce) || !m) return -1;
    int n = 0;
    for (uint16_t c = 0; c < t->s.ncols && c < 64; c++)
        if (m >> c & 1u) {
            int16_t a = attnum_of(t, c);
            int j = n++;
            for (; j > 0 && out[j - 1] > a; j--) out[j] = out[j - 1]; /* (insertion: positions follow column order anyway) */
            out[j] = a;
        }
    return n ? n : -1;
}

static int pg_con_row(ib *b, uint32_t oid, const char *name, const char *type, uint32_t rel, uint32_t index, uint32_t frel,
                      const char *upd, const char *del, bool noinherit, const int16_t *key, int nkey, const int16_t *fkey,
                      int nfkey)
{
    if (ib_row(b)) return b->e->code;
    ib_int(b, oid), ib_str(b, name), ib_int(b, PG_NS_PUBLIC), ib_str(b, type), ib_bool(b, false), ib_bool(b, false);
    ib_bool(b, true), ib_int(b, rel), ib_int(b, 0), ib_int(b, index), ib_int(b, 0), ib_int(b, frel);
    ib_str(b, upd), ib_str(b, del), ib_str(b, frel ? "s" : " "), ib_bool(b, true), ib_int(b, 0), ib_bool(b, noinherit);
    ib_i2arr(b, key, nkey, 1), ib_i2arr(b, fkey, nfkey, 1); /* D42 #6: conkey, confkey (smallint[]) */
    return IMDB_OK;
}

static int v_pg_constraint(imdb_db *db, uint64_t snap, ib *b)
{
    char name[IMDB_MAX_IDENT + 32];
    int rc = IMDB_OK;
    for (uint32_t i = 0; !rc && i < db->nt; i++) {
        const imdb_table *t = db->t[i];
        if (!table_at(t, snap)) continue;
        uint32_t rel = imdb_pg_oid(IMDB_PGOID_TABLE, t->s.id, 0);
        int16_t ak[IMDB_MAX_COLS], af[IMDB_MAX_COLS]; /* D42 #6: conkey's and confkey's attnums */
        const imdb_schema *ks = key_s(b, t);
        if (ks->npk) { /* the read point's key (f2keys K5), table_constraints' */
            key_name(b, t, name, sizeof name);
            for (uint8_t k = 0; k < ks->npk; k++) ak[k] = key_attnum(b, t, ks, k);
            rc = pg_con_row(b, imdb_pg_oid(IMDB_PGOID_CONSTRAINT, t->s.id, 0), name, "p", rel,
                            imdb_pg_oid(IMDB_PGOID_TABLE, t->s.id, 1), 0, " ", " ", true, ak, ks->npk, NULL, -1);
        }
        for (uint32_t k = 0; !rc && k < t->nidx; k++) { /* format 2's UNIQUE constraints (table_constraints' order) */
            const imdb_index_def *x = &t->idx[k].d;
            if (!(x->flags & IMDB_INDEX_CONSTRAINT)) continue; /* a CREATE UNIQUE INDEX: no constraint (PostgreSQL's) */
            for (uint8_t c = 0; c < x->ncols; c++) ak[c] = attnum_of(t, x->cols[c]);
            rc = pg_con_row(b, imdb_pg_oid(IMDB_PGOID_CONSTRAINT, t->s.id, 1u + IMDB_MAX_CHECKS + IMDB_MAX_FKS + k), x->name, "u",
                            rel, imdb_pg_oid(IMDB_PGOID_TABLE, t->s.id, 2 + k), 0, " ", " ", true, ak, x->ncols, NULL, -1);
        }
        for (uint16_t k = 0; !rc && k < t->hist.nchk; k++)
            rc = pg_con_row(b, imdb_pg_oid(IMDB_PGOID_CONSTRAINT, t->s.id, 1u + k), t->hist.chk[k].name, "c", rel, 0, 0, " ",
                            " ", false, ak, check_attnums(t, &t->hist.chk[k], ak), NULL, -1);
        for (uint16_t f = 0; !rc && f < t->hist.nfk; f++) {
            const imdb_fk *fk = &t->hist.fk[f];
            const imdb_table *p = fk->parent < db->nt ? db->t[fk->parent] : NULL;
            /* the parent's whole key, as the read point has it (key_s: below a format-2 ADD PRIMARY KEY none, so no index there,
             * pg_index's answer too): its key's index; imagedb's FOREIGN KEY targets a PRIMARY KEY alone (a UNIQUE index's
             * refused), so no other index is ever one's conindid */
            bool key = p && key_s(b, p)->npk && fk->ncols == p->s.npk;
            for (uint8_t k = 0; key && k < fk->ncols; k++) {
                int pc = col_at_pos(p, fk->pcols[k]);
                key = pc >= 0 && key_place(p, pc) > 0;
            }
            for (uint8_t k = 0; k < fk->ncols && k < IMDB_MAX_KEY_COLS; k++) /* D42 #6: positions, pg_attribute's attnum - 1 */
                ak[k] = (int16_t)(fk->cols[k] + 1), af[k] = (int16_t)(fk->pcols[k] + 1);
            rc = pg_con_row(b, imdb_pg_oid(IMDB_PGOID_CONSTRAINT, t->s.id, 1u + IMDB_MAX_CHECKS + f), fk->name, "f", rel,
                            key ? imdb_pg_oid(IMDB_PGOID_TABLE, p->s.id, 1) : 0, p ? imdb_pg_oid(IMDB_PGOID_TABLE, p->s.id, 0) : 0,
                            pg_fk_action(fk->on_update), pg_fk_action(fk->on_delete), true, ak, fk->ncols, af, fk->ncols);
        }
    }
    return rc;
}

/* D42 #6 (catalog arrays, stage 1): indkey the index's columns' attnums in its order, indoption as many zeros (an index of
 * imagedb's ascends, NULLs last: PostgreSQL's 0 for each) */
static int pg_index_row(ib *b, uint32_t oid, uint32_t rel, int64_t natts, bool unique, bool primary, const int16_t *key)
{
    static const int16_t zero[IMDB_MAX_COLS];
    if (ib_row(b)) return b->e->code;
    ib_int(b, oid), ib_int(b, rel), ib_int(b, natts), ib_int(b, natts), ib_bool(b, unique), ib_bool(b, primary);
    ib_bool(b, false), ib_bool(b, true), ib_bool(b, false), ib_bool(b, true), ib_bool(b, false), ib_bool(b, true);
    ib_bool(b, true), ib_bool(b, false), ib_null(b), ib_null(b);
    ib_i2arr(b, key, (int)natts, 0), ib_i2arr(b, zero, (int)natts, 0); /* indkey, indoption (int2vector) */
    return IMDB_OK;
}

static int v_pg_index(imdb_db *db, uint64_t snap, ib *b)
{
    int rc = IMDB_OK;
    int16_t ak[IMDB_MAX_COLS];
    for (uint32_t i = 0; !rc && i < db->nt; i++) {
        const imdb_table *t = db->t[i];
        if (!table_at(t, snap)) continue;
        uint32_t rel = imdb_pg_oid(IMDB_PGOID_TABLE, t->s.id, 0);
        const imdb_schema *ks = key_s(b, t); /* the read point's key (f2keys K5), pg_indexes' */
        for (uint8_t k = 0; k < ks->npk; k++) ak[k] = key_attnum(b, t, ks, k);
        if (ks->npk) rc = pg_index_row(b, imdb_pg_oid(IMDB_PGOID_TABLE, t->s.id, 1), rel, ks->npk, true, true, ak);
        for (uint32_t k = 0; !rc && k < t->nidx; k++) {
            for (uint8_t c = 0; c < t->idx[k].d.ncols; c++) ak[c] = attnum_of(t, t->idx[k].d.cols[c]);
            rc = pg_index_row(b, imdb_pg_oid(IMDB_PGOID_TABLE, t->s.id, 2 + k), rel, t->idx[k].d.ncols,
                              (t->idx[k].d.flags & IMDB_INDEX_UNIQUE) != 0, false, ak);
        }
    }
    return rc;
}

/* each table column's default (default_text's, information_schema's column_default) or its generation expression, as PostgreSQL
 * keeps both in pg_attrdef (an IDENTITY none); adbin its text, which pg_get_expr returns as is */
static int v_pg_attrdef(imdb_db *db, uint64_t snap, ib *b)
{
    imdb_buf d;
    imdb_buf_init(&d);
    int rc = IMDB_OK;
    for (uint32_t i = 0; !rc && i < db->nt; i++) {
        const imdb_table *t = db->t[i];
        if (!table_at(t, snap)) continue;
        for (uint16_t c = 0; !rc && c < t->s.ncols; c++) {
            uint16_t pos = 0;
            const imdb_tcol *tc = tcol_of(t, c, &pos);
            if (!tc) continue;
            bool gen = tc->gtext != NULL;
            bool ident = !gen && (tc->wclock == IMDB_DEFK_IDENTITY_ALWAYS || tc->wclock == IMDB_DEFK_IDENTITY);
            bool has = false;
            if ((rc = default_text(db, tc, gen, ident, &d, &has, b->e))) break;
            if (!gen && !has) continue;
            if ((rc = ib_row(b))) break;
            ib_int(b, imdb_pg_oid(IMDB_PGOID_ATTRDEF, t->s.id, pos)), ib_int(b, imdb_pg_oid(IMDB_PGOID_TABLE, t->s.id, 0));
            ib_int(b, (int64_t)pos + 1);
            if (gen) ib_text(b, tc->gtext, tc->glen);
            else ib_text(b, (const char *)d.p, d.len);
        }
    }
    imdb_buf_free(&d);
    return rc;
}

/* D42 #6 (arrays A5): pg_get_indexdef's catalog half (sql_internal.h): the OID read as imdb_pg_oid makes an index's (a
 * table's block: 1 its key's, 2 + k its index k's), the index pg_index lists at snap (its table there, its key the read
 * point's: key_s), spelled by index_text */
int imdb_pg_indexdef(imdb_db *db, uint64_t snap, int64_t oid, int64_t column, bool qualify, imdb_buf *out, bool *found,
                     imdb_err *e)
{
    *found = false;
    if (oid < PGOID_TABLE0 || oid >= PGOID_VIEW0) return IMDB_OK;
    uint64_t rel = (uint64_t)(oid - PGOID_TABLE0) / PGOID_TABLE_BLOCK, sub = (uint64_t)(oid - PGOID_TABLE0) % PGOID_TABLE_BLOCK;
    const imdb_table *t = NULL;
    for (uint32_t i = 0; !t && i < db->nt; i++) /* (by id, as pg_class makes its OIDs) */
        if (db->t[i] && db->t[i]->s.id == rel && table_at(db->t[i], snap)) t = db->t[i];
    if (!t || sub == 0) return IMDB_OK;
    ib b = {.e = e, .snap = snap};
    if (sub == 1 && !key_s(&b, t)->npk) return IMDB_OK; /* keyless at the read point: no key's index there */
    if (sub >= 2 && sub - 2 >= t->nidx) return IMDB_OK;
    if (names_make(db, snap, &b)) return e->code;
    index_text(&b, t, sub == 1 ? -1 : (int32_t)(sub - 2), column, qualify, out);
    imdb_free(b.names);
    *found = true;
    return imdb_buf_check(out, e);
}

/* ---- psql4 (psql 14's \d): pg_collation's rows, and the catalog halves of pg_table_is_visible, pg_relation_is_publishable,
 * x::regclass::text, format_type and pg_get_constraintdef, each reading the OIDs imdb_pg_oid makes as pg_class and
 * pg_constraint list them at the read point ---- */

/* PostgreSQL 14's three bootstrap collations (its initdb adds the locales' too: imagedb orders TEXT by its bytes alone, C's
 * order, which all three name here: pg_database's datcollate C) */
static int v_pg_collation(ib *b)
{
    static const struct {
        int64_t oid;
        const char *name, *prov, *coll;
    } k[] = {{PG_COLL_DEFAULT, "default", "d", ""}, {PG_COLL_C, "C", "c", "C"}, {PG_COLL_POSIX, "POSIX", "c", "POSIX"}};
    for (size_t i = 0; i < sizeof k / sizeof *k; i++) {
        if (ib_row(b)) return b->e->code;
        ib_int(b, k[i].oid), ib_str(b, k[i].name), ib_int(b, PG_NS_CATALOG), ib_int(b, PG_SUPERUSER), ib_str(b, k[i].prov);
        ib_bool(b, true), ib_int(b, -1), ib_str(b, k[i].coll), ib_str(b, k[i].coll), ib_null(b);
    }
    return IMDB_OK;
}

/* the live table at snap whose id is id (pg_class's OIDs are made by id) */
static const imdb_table *table_of_id(const imdb_db *db, uint64_t id, uint64_t snap)
{
    for (uint32_t i = 0; i < db->nt; i++)
        if (db->t[i] && db->t[i]->s.id == id && table_at(db->t[i], snap)) return db->t[i];
    return NULL;
}

int imdb_pg_rel_of(imdb_db *db, uint64_t snap, int64_t oid, char *kind, char name[IMDB_MAX_IDENT + 32], imdb_err *e)
{
    *kind = 0;
    name[0] = 0;
    if (oid >= PGOID_TABLE0 && oid < PGOID_VIEW0) {
        uint64_t rel = (uint64_t)(oid - PGOID_TABLE0) / PGOID_TABLE_BLOCK, sub = (uint64_t)(oid - PGOID_TABLE0) % PGOID_TABLE_BLOCK;
        const imdb_table *t = table_of_id(db, rel, snap);
        if (!t) return IMDB_OK;
        if (sub == 0) {
            snprintf(name, IMDB_MAX_IDENT + 32, "%s", t->s.name);
            *kind = 'r';
            return IMDB_OK;
        }
        ib b = {.e = e, .snap = snap};
        if (sub == 1) { /* the read point's key's index (pg_class's row), none below a format-2 ADD PRIMARY KEY */
            if (!key_s(&b, t)->npk) return IMDB_OK;
            if (names_make(db, snap, &b)) return e->code;
            key_name(&b, t, name, IMDB_MAX_IDENT + 32);
            imdb_free(b.names);
            *kind = 'i';
            return IMDB_OK;
        }
        if (sub - 2 >= t->nidx) return IMDB_OK;
        snprintf(name, IMDB_MAX_IDENT + 32, "%s", t->idx[sub - 2].d.name);
        *kind = 'i';
        return IMDB_OK;
    }
    if (oid >= PGOID_VIEW0 && oid < PGOID_SEQ0) {
        for (uint32_t i = 0; i < db->nviews; i++) {
            const imdb_view *v = &db->views[i];
            if (v->id == (uint64_t)(oid - PGOID_VIEW0) && view_at(v, snap)) {
                snprintf(name, IMDB_MAX_IDENT + 32, "%s", v->name);
                *kind = 'v';
                return IMDB_OK;
            }
        }
        return IMDB_OK;
    }
    if (oid >= PGOID_SEQ0 && oid < PGOID_ENUM0 && (uint64_t)(oid - PGOID_SEQ0) < db->nseqs) { /* by place, as v_pg_class */
        const imdb_sequence *s = &db->seqs[oid - PGOID_SEQ0];
        if (s->created_at > snap || (s->dropped_at && snap >= s->dropped_at)) return IMDB_OK;
        snprintf(name, IMDB_MAX_IDENT + 32, "%s", s->d.name);
        *kind = 'S';
    }
    return IMDB_OK;
}

/* PostgreSQL 14's format_type_extended for the types pg_type lists here: the SQL spelling, a typmod's (n), (p,s) where one
 * is given (>= 0); bpchar with -1 given its own name (PostgreSQL's: CHARACTER alone means CHARACTER(1)) */
int imdb_pg_format_type(imdb_db *db, uint64_t snap, int64_t typid, int64_t typmod, bool qualify, imdb_buf *out, bool *found,
                        imdb_err *e)
{
    static const struct {
        int64_t oid;
        const char *name;
    } k[] = {{16, "boolean"},  {17, "bytea"},  {20, "bigint"}, {21, "smallint"}, {23, "integer"}, {25, "text"},
             {701, "double precision"}, {1082, "date"}, {1083, "time without time zone"},
             {1114, "timestamp without time zone"}, {1184, "timestamp with time zone"}, {1186, "interval"}, {2950, "uuid"}};
    char m[48];
    bool given = typmod != INT64_MIN, mod = given && typmod >= 4;
    *found = true;
    for (size_t i = 0; i < sizeof k / sizeof *k; i++)
        if (k[i].oid == typid) {
            imdb_buf_put_str(out, k[i].name);
            return imdb_buf_check(out, e);
        }
    switch (typid) {
    case 1043: /* varchar */
        imdb_buf_put_str(out, "character varying");
        if (mod) snprintf(m, sizeof m, "(%lld)", (long long)(typmod - 4)), imdb_buf_put_str(out, m);
        return imdb_buf_check(out, e);
    case 1042: /* bpchar */
        imdb_buf_put_str(out, mod ? "character" : given ? "bpchar" : "character");
        if (mod) snprintf(m, sizeof m, "(%lld)", (long long)(typmod - 4)), imdb_buf_put_str(out, m);
        return imdb_buf_check(out, e);
    case 1700: /* numeric */
        imdb_buf_put_str(out, "numeric");
        if (mod)
            snprintf(m, sizeof m, "(%lld,%lld)", (long long)(((typmod - 4) >> 16) & 0xFFFF), (long long)((typmod - 4) & 0xFFFF)),
                imdb_buf_put_str(out, m);
        return imdb_buf_check(out, e);
    default: break;
    }
    for (uint32_t i = 0; i < db->nenums; i++) { /* an ENUM's name (v_pg_type's OIDs), quoted as quote_identifier does */
        const imdb_enum *t = &db->enums[i];
        if (!enum_at(t, snap) || (int64_t)imdb_pg_oid(IMDB_PGOID_ENUM, i + 1, 0) != typid) continue;
        if (qualify) imdb_buf_put_str(out, "public.");
        imdb_pg_quote_ident(out, t->def->name);
        return imdb_buf_check(out, e);
    }
    *found = false;
    return IMDB_OK;
}

/* the columns at positions pos[0..n) of t, by name as quote_identifier writes them, comma-separated */
static void pos_list(const imdb_table *t, const uint16_t *pos, uint8_t n, imdb_buf *d)
{
    for (uint8_t k = 0; k < n; k++) {
        int c = col_at_pos(t, pos[k]);
        if (k) imdb_buf_put_str(d, ", ");
        imdb_pg_quote_ident(d, c >= 0 ? t->s.cols[c].name : "?"); /* (a live constraint names live columns) */
    }
}

int imdb_pg_constraintdef(imdb_db *db, uint64_t snap, int64_t oid, bool qualify, imdb_buf *out, bool *found, imdb_err *e)
{
    *found = false;
    if (oid < PGOID_CON0 || oid >= PGOID_CON0 + (int64_t)IMDB_MAX_TABLES * PGOID_CON_BLOCK) return IMDB_OK;
    uint64_t id = (uint64_t)(oid - PGOID_CON0) / PGOID_CON_BLOCK, sub = (uint64_t)(oid - PGOID_CON0) % PGOID_CON_BLOCK;
    const imdb_table *t = table_of_id(db, id, snap);
    if (!t) return IMDB_OK;
    ib b = {.e = e, .snap = snap};
    const imdb_schema *ks = key_s(&b, t); /* the read point's key (f2keys K5), pg_constraint's */
    if (sub == 0) {
        if (!ks->npk) return IMDB_OK;
        imdb_buf_put_str(out, "PRIMARY KEY (");
        for (uint16_t c = 0; c < ks->npk; c++) {
            if (c) imdb_buf_put_str(out, ", ");
            imdb_pg_quote_ident(out, ks->cols[ks->key[c]].name);
        }
    } else if (sub <= IMDB_MAX_CHECKS) { /* its text as imagedb keeps it (PostgreSQL's deparse differs: README) */
        if (sub - 1 >= t->hist.nchk) return IMDB_OK;
        imdb_buf_put_str(out, "CHECK (");
        imdb_buf_put(out, t->hist.chk[sub - 1].text, t->hist.chk[sub - 1].len);
    } else if (sub <= IMDB_MAX_CHECKS + IMDB_MAX_FKS) {
        uint64_t f = sub - 1 - IMDB_MAX_CHECKS;
        if (f >= t->hist.nfk) return IMDB_OK;
        const imdb_fk *fk = &t->hist.fk[f];
        const imdb_table *p = fk->parent < db->nt ? db->t[fk->parent] : NULL;
        if (!p) return IMDB_OK;
        imdb_buf_put_str(out, "FOREIGN KEY (");
        pos_list(t, fk->cols, fk->ncols, out);
        imdb_buf_put_str(out, qualify ? ") REFERENCES public." : ") REFERENCES ");
        imdb_pg_quote_ident(out, p->s.name);
        imdb_buf_put_str(out, "(");
        pos_list(p, fk->pcols, fk->ncols, out);
        imdb_buf_put_str(out, ")");
        static const char *const act[] = {"", "RESTRICT", "CASCADE", "SET NULL", "SET DEFAULT"}; /* IMDB_FK_*'s order */
        if (fk->on_update && fk->on_update < 5) imdb_buf_put_str(out, " ON UPDATE "), imdb_buf_put_str(out, act[fk->on_update]);
        if (fk->on_delete && fk->on_delete < 5) imdb_buf_put_str(out, " ON DELETE "), imdb_buf_put_str(out, act[fk->on_delete]);
        *found = true;
        return imdb_buf_check(out, e);
    } else { /* format 2's UNIQUE constraint, by its index */
        uint64_t k = sub - 1 - IMDB_MAX_CHECKS - IMDB_MAX_FKS;
        if (k >= t->nidx || !(t->idx[k].d.flags & IMDB_INDEX_CONSTRAINT)) return IMDB_OK;
        const imdb_index_def *x = &t->idx[k].d;
        imdb_buf_put_str(out, "UNIQUE (");
        for (uint8_t c = 0; c < x->ncols; c++) {
            if (c) imdb_buf_put_str(out, ", ");
            imdb_pg_quote_ident(out, t->s.cols[x->cols[c]].name);
        }
    }
    imdb_buf_put_str(out, ")");
    *found = true;
    return imdb_buf_check(out, e);
}

int imdb_info_build(imdb_db *db, int which, uint64_t snap, const struct imdb_role *role, const imdb_session *ss, bool rows,
                    imdb_result *r, imdb_err *e)
{
    if (which <= 0 || which >= (int)(sizeof views / sizeof *views) || !views[which].name)
        return imdb_fail(e, IMDB_ERR_STATE, "no such catalog view");
    r->ncols = views[which].ncols;
    r->has_rows = true;
    for (uint16_t c = 0; c < views[which].ncols; c++) {
        snprintf(r->names[c], sizeof r->names[c], "%s", views[which].cols[c].name);
        r->ctype[c] = views[which].cols[c].type == ICOL_OID ? IMDB_T_INT64 : views[which].cols[c].type; /* psql4: an oid (O) */
        r->cscale[c] = icol_lb(&views[which].cols[c]); /* D42 #6: a catalog array's lower bound */
    }
    if (!rows) return IMDB_OK;
    g_builds++;
    ib b = {.r = r, .e = e, .snap = snap};
    int rc;
    if ((which == IMDB_INFO_TABLE_CONSTRAINTS || which == IMDB_INFO_KEY_COLUMN_USAGE || which == IMDB_INFO_REFERENTIAL_CONSTRAINTS ||
         which == IMDB_INFO_PG_INDEXES || which == IMDB_INFO_PG_CLASS || which == IMDB_INFO_PG_CONSTRAINT) &&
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
    case IMDB_INFO_PG_NAMESPACE: rc = v_pg_namespace(&b); break; /* N (s96) */
    case IMDB_INFO_PG_CLASS: rc = v_pg_class(db, snap, &b); break;
    case IMDB_INFO_PG_ATTRIBUTE: rc = v_pg_attribute(db, snap, &b); break;
    case IMDB_INFO_PG_TYPE: rc = v_pg_type(db, snap, &b); break;
    case IMDB_INFO_PG_ENUM: rc = v_pg_enum(db, snap, &b); break;
    case IMDB_INFO_PG_ATTRDEF: rc = v_pg_attrdef(db, snap, &b); break;
    case IMDB_INFO_PG_DESCRIPTION: rc = IMDB_OK; break; /* imagedb keeps no COMMENT ON: no row */
    case IMDB_INFO_PG_DATABASE: rc = v_pg_database(&b); break; /* s100 */
    case IMDB_INFO_PG_CONSTRAINT: rc = v_pg_constraint(db, snap, &b); break; /* P3 */
    case IMDB_INFO_PG_INDEX: rc = v_pg_index(db, snap, &b); break;
    case IMDB_INFO_PG_AM: rc = v_pg_am(&b); break; /* D42 #6 (arrays A2) */
    case IMDB_INFO_PG_COLLATION: rc = v_pg_collation(&b); break; /* psql4 */
    case IMDB_INFO_PG_PUBLICATION: /* psql4: none of these in imagedb: no row (PostgreSQL's for a database without any) */
    case IMDB_INFO_PG_PUBLICATION_REL:
    case IMDB_INFO_PG_TRIGGER:
    case IMDB_INFO_PG_INHERITS: rc = IMDB_OK; break;
    case IMDB_INFO_PG_SETTINGS: /* (A1): the session's settings (sql_exec.c, beside SHOW), at no read point: PostgreSQL's
                                 * pg_settings is the session's now, AS OF too */
        rc = ss ? imdb_pg_settings_rows(ss, r, e) : imdb_fail(e, IMDB_ERR_STATE, "pg_settings read with no session");
        break;
    default: rc = v_pg_indexes(db, snap, &b); break;
    }
    imdb_free(b.names);
    return rc ? rc : imdb_sres_finish(r, e);
}
