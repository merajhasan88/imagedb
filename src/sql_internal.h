/* SQL internals shared by the parser and the executor. */
#ifndef IMDB_SQL_INTERNAL_H
#define IMDB_SQL_INTERNAL_H

#include "sql.h"

enum {
    TK_EOF = 0, TK_IDENT, TK_INT, TK_DEC, TK_STR, TK_PARAM, TK_FLOAT,
    TK_LP, TK_RP, TK_COMMA, TK_SEMI, TK_STAR, TK_EQ, TK_NE, TK_LT, TK_LE, TK_GT, TK_GE, TK_MINUS, TK_PLUS, TK_DOT,
    TK_SLASH, TK_PERCENT, TK_CONCAT, /* || (P2 S1) */
    TK_DCOLON, /* :: (s97, D40 #20: PostgreSQL's postfix cast; never in a stored text) */
    TK_QIDENT, /* "name" (s100: PostgreSQL's quoted identifier, an output column's alias alone; off and len span its quotes) */
    TK_RX, TK_RXI, TK_NRX, TK_NRXI, /* s100 (2): ~, ~*, !~, !~* (never in a stored text) */
    TK_LB, TK_RB, /* s100 (3): [ and ], current_schemas' subscript alone (any other refused by name) */
    TK_AMP, /* D42 #6 (arrays slice A4): &, PostgreSQL's bitwise AND of integers (never in a stored text) */
};

/* s100: the front ends' forms a statement takes (st->pgx), none in a stored text: format 1's binders, the frozen
 * binary's and the auditor's, read none, so s97's doors refuse each by name (CREATE VIEW, the view re-bind, every CHECK
 * and generated text). Set by the parser where each is taken, never by a token scan. (D42 #6: 16 bits, every one a
 * form's; the parser's, sql_stmt's and pgx_form's alike) */
enum { PGX_QUOTED = 1, /* "name": an output column's alias, an ORDER BY key naming one */
       PGX_QCALL = 2,  /* pg_catalog.f(...) */
       PGX_REGEX = 4,  /* ~, ~*, !~, !~* */
       PGX_SCHEMAS = 8,   /* = ANY (current_schemas(b)), (current_schemas(b))[k] */
       PGX_SERIES = 16,   /* D42 #6: generate_series(...) in FROM (a set-returning function: no binder of format 1 has one) */
       PGX_BITAND = 32,   /* D42 #6 (arrays A4): a & b */
       PGX_INDEXDEF = 64, /* D42 #6 (arrays A5): pg_get_indexdef(...) (it reads the catalog at the read point) */
       PGX_TRIM = 128,    /* D42 #6: TRIM([LEADING | TRAILING | BOTH] [chars] FROM x) and trim, ltrim, rtrim of two
                           * arguments (format 1's TRIM takes one, spaces alone) */
       PGX_ARRAY = 256,  /* D42 #6 (catalog arrays, stage 1): x[i], a catalog array's element */
       /* psql 14's \d from 512 (psql4) */
       PGX_OPERATOR = 512, /* a OPERATOR(pg_catalog.~) b: the qualified operator form (the regular expression operators) */
       PGX_COLLATE = 1024, /* x COLLATE pg_catalog.default, "default", "C", "POSIX": imagedb's one collation, C's */
       PGX_CATFN = 2048 }; /* psql 14's catalog functions: pg_table_is_visible, pg_relation_is_publishable, format_type,
                            * pg_get_constraintdef (each reads the catalog at the read point) */

typedef struct sql_tok {
    uint8_t kind;
    uint8_t bc;              /* s89 (M5): a block comment between the token before it and this one */
    uint32_t off, len;       /* span in the statement text */
} sql_tok;

/* LIT_EXPR: not a literal but an expression's tree (ex), where a value may be one: an UPDATE's SET, an INSERT's
 * VALUES (a WHERE condition that is not today's col op literal is a tree too: sql_cmp lx) */
enum { LIT_INT = 1, LIT_DEC, LIT_STR, LIT_BOOL, LIT_TS, LIT_PARAM, LIT_FLOAT, LIT_NULL, LIT_EXPR, LIT_TSTZ, LIT_DATE, LIT_TIME,
       LIT_DEFAULT, LIT_UUID, LIT_BYTEA, LIT_INTERVAL }; /* LIT_TSTZ: P2; LIT_DATE, LIT_TIME: F3b; LIT_DEFAULT: F2a-2, INSERT ... VALUES
                                         * (DEFAULT); LIT_UUID, LIT_BYTEA: F3d, UUID '...' and BYTEA '...'; LIT_INTERVAL: F3f */

typedef struct sql_lit {
    uint8_t kind;
    bool neg;                /* leading '-' on a number */
    bool bval;
    uint32_t off, len;       /* digits, or string contents (quotes excluded, '' not yet unescaped) */
    uint16_t param;          /* 1-based */
    uint16_t ex;             /* LIT_EXPR: the tree's root */
} sql_lit;

/* Arithmetic expressions (docs/plan-p0.md 1b): trees in a statement's node pool, st->ex[1..nex] (0: none). A shape
 * today's statements had (a column, an aggregate of a column, col op literal, a literal value) keeps today's
 * structures, so the planner and the read paths see what they saw; only the rest carries a tree. */
/* EX_CMP: l cmp r (BETWEEN: l BETWEEN r AND x3; IS [NOT] NULL: l alone), a BOOL, NULL when unknown; EX_AND, EX_OR,
 * EX_NOT: three-valued, left to right, AND stopping at FALSE and OR at TRUE (1c) */
/* P2 S1: EX_FN a function of its arguments (l: a list, nargs of them); EX_CASE (l: the operand of a simple CASE, else
 * 0; r: a list of EX_WHEN, each l WHEN and r THEN; x3: ELSE, else 0); EX_CAST (l to ctype, cscale). A list is a
 * balanced tree of EX_LIST nodes (l, r) over its elements, in order, so its depth grows as log2 of its length and every
 * walker that follows l, r and x3 reaches each element within the height bound; a list of one is its element alone. */
enum { EX_LIT = 1, EX_COL, EX_NEG, EX_ADD, EX_SUB, EX_MUL, EX_DIV, EX_MOD, EX_AGG, EX_CMP, EX_AND, EX_OR, EX_NOT,
       EX_FN, EX_LIST, EX_CASE, EX_WHEN, EX_CAST, EX_SUBQ, EX_WIN };

typedef struct sql_expr {
    uint8_t op;
    uint8_t agg;             /* EX_AGG: AGG_COUNT_STAR (no operand), AGG_COUNT, AGG_SUM, AGG_MIN, AGG_MAX, AGG_AVG */
    uint8_t h;               /* height: at most IMDB_MAX_EXPR_DEPTH */
    uint16_t l, r;           /* operands (EX_NEG, EX_NOT, EX_AGG: l only) */
    uint8_t cmp;             /* EX_CMP: CMP_EQ .. CMP_NRXI (s100) */
    uint16_t x3;             /* EX_CMP BETWEEN: its upper bound; LIKE: its ESCAPE, else 0; EX_CASE: its ELSE */
    uint8_t fn, nargs;       /* EX_FN (P2 S1): FN_*, and its arguments' count */
    uint8_t ctype, cscale, cprec; /* EX_CAST (P2 S1): the target type, scale and precision (a DECIMAL's) */
    uint16_t cvlen;          /* EX_CAST to VARCHAR(n) (F3c): n, else 0 */
    bool cvarchar;           /* format 2: EX_CAST to VARCHAR, with or without n (beside a CHAR a CHAR: PostgreSQL's varchar);
                              * read in a format-2 copy alone, never by the trees' equality */
    bool dcolon;             /* EX_CAST (s97): written x::type, PostgreSQL's (its item named by PostgreSQL's rule) */
    uint8_t oidk;            /* EX_CAST (s100): x::regclass 1, x::regtype 2: a name's OID, an INT64 constant of its bind */
    bool dist;               /* EX_AGG (P2 S2): agg(DISTINCT x); its FILTER (WHERE c) is x3 */
    uint8_t sub, subk;       /* EX_SUBQ (P2 S4): the statement's sub[sub]; subk 0 a value, 1 EXISTS, 2 IN's values */
                             /* EX_WIN (P2 S6): fn a WF_*, agg its aggregate (WF_AGG), l r x3 its arguments, sub its
                              * window (the statement's win[sub]) */
    sql_lit lit;             /* EX_LIT */
    char qual[IMDB_MAX_IDENT + 1]; /* EX_COL: a.col's a, or "" */
    char col[IMDB_MAX_IDENT + 1];
} sql_expr;

/* CMP_IN, CMP_NOTIN: l [NOT] IN (r: a list), three-valued; CMP_LIKE, CMP_NOTLIKE (P2 S1) */
enum { CMP_EQ = 1, CMP_NE, CMP_LT, CMP_LE, CMP_GT, CMP_GE, CMP_BETWEEN, CMP_ISNULL, CMP_NOTNULL, CMP_IN, CMP_NOTIN,
       CMP_LIKE, CMP_NOTLIKE, CMP_RX, CMP_RXI, CMP_NRX, CMP_NRXI }; /* s100 (2): ~, ~*, !~, !~* (residuals, as LIKE) */

/* P2 S1: the functions, each with one definition (design.md §5, Functions) */
enum { FN_ABS = 1, FN_SIGN, FN_ROUND, FN_CEIL, FN_FLOOR, FN_MOD, FN_LENGTH, FN_SUBSTR, FN_TRIM, FN_LTRIM, FN_RTRIM,
       FN_POSITION, FN_COALESCE, FN_NULLIF, FN_LOWER, FN_UPPER, FN_REPLACE, FN_CONCAT,
       FN_DATE_TRUNC, FN_TIMEZONE, /* P2: date_trunc(unit, x [, zone]); x AT TIME ZONE z as timezone(z, x) */
       FN_NOW, FN_LOCALTIMESTAMP, FN_CURRENT_DATE, FN_LOCALTIME, /* F2a: the clock (the transaction's start) */
       FN_NEXTVAL, FN_CURRVAL, FN_SETVAL, FN_LASTVAL, /* F2a-2: sequences (a statement calling nextval or setval writes) */
       FN_GEN_RANDOM_UUID, /* F3d: a version-4 UUID drawn at each call (a statement calling it runs one plan) */
       FN_OCTET_LENGTH, /* F3d: a TEXT's or a BYTEA's bytes */
       FN_CURRENT_SCHEMA, FN_CURRENT_DATABASE, FN_VERSION, /* s89 (C): PostgreSQL's, a constant each (never in stored text) */
       FN_PG_GET_EXPR, /* N (s96): pg_get_expr(adbin, adrelid [, pretty]): pg_attrdef's text as is (never in stored text) */
       FN_CURRENT_SCHEMAS, /* s100 (3): (current_schemas(b))[k], element k of PostgreSQL's list (sub: k, 0x80 for TRUE): the parser's */
       FN_BITAND,          /* D42 #6 (arrays A4): a & b, the parser's (no name calls it): two INT64s (never in stored text) */
       FN_PG_GET_INDEXDEF, /* D42 #6 (arrays A5): pg_get_indexdef(oid [, column, pretty]) at the read point (never in stored text) */
       FN_SUBSCRIPT,       /* D42 #6 (catalog arrays, stage 1): a[i], the parser's (no name calls it): a catalog array's
                            * element (PostgreSQL's int2), NULL outside its bounds (never in stored text) */
       /* psql4 (psql 14's \d; PGX_CATFN, never in stored text): each reads the catalog at the read point (imdb_xenv.catfn) */
       FN_PG_TABLE_IS_VISIBLE, FN_PG_RELATION_IS_PUBLISHABLE, FN_FORMAT_TYPE, FN_PG_GET_CONSTRAINTDEF,
       FN_REGCLASS_TEXT, FN_REGTYPE_TEXT, /* x::regclass::text, x::regtype::text of an OID x: its name's text (the parser's) */
       FN_COLLATE };        /* x COLLATE "default" (PGX_COLLATE; the parser's): x itself, a TEXT (a CHAR's its text) */

/* col op a (BETWEEN: a AND b), today's form, whose literals bind to the column (an index may serve it); or with lx a
 * residual: a boolean tree (1c), tested on every row that passed the bound conjuncts, kept when TRUE */
typedef struct sql_cmp {
    char qual[IMDB_MAX_IDENT + 1]; /* a.col: the table name or alias, or "" */
    char col[IMDB_MAX_IDENT + 1];
    uint8_t op;
    sql_lit a, b;
    uint16_t lx;             /* a residual's boolean tree, else 0 */
    uint16_t nl;             /* today's form's own comparison node: a literal of another numeric kind than the
                              * column's (1.25 for an INT64) makes it a residual through it (sql_exec.c falls_back) */
} sql_cmp;

enum { AGG_NONE = 0, AGG_COUNT_STAR, AGG_COUNT, AGG_SUM, AGG_MIN, AGG_MAX, AGG_AVG }; /* AVG (1e): always a tree's slot */

typedef struct sql_item {
    uint8_t agg;
    char qual[IMDB_MAX_IDENT + 1];
    char col[IMDB_MAX_IDENT + 1];
    uint16_t expr;           /* a tree (agg, qual and col unused), else 0 */
    char alias[IMDB_MAX_IDENT + 1]; /* P2 S1: expr AS name, the result column's name; "" for none */
    uint32_t off, len;       /* the item's text: a tree's result column is named by it */
} sql_item;

enum {
    ST_CREATE = 1, ST_INSERT, ST_UPDATE, ST_DELETE, ST_SELECT, ST_BEGIN, ST_COMMIT, ST_ROLLBACK,
    ST_CHECKPOINT, ST_COMPACT, ST_ERASE_SUBJECT, ST_ERASE_WHERE, ST_ERASE_ROLE, ST_VERIFY,
    ST_SHOW_TABLES, ST_SHOW_DIGEST, ST_SHOW_HISTORY, ST_SHOW_LOG, ST_SHOW_LAKE, ST_SHOW_IDENTITY, ST_SHOW_REPLICAS, ST_SHOW_REPLICATION, ST_SHOW_ERASURE, ST_SHOW_MEMORY, ST_SET, ST_EMPTY,
    ST_SAVEPOINT, ST_ROLLBACK_TO, ST_RELEASE, ST_SET_TXN,
    ST_CREATE_INDEX, ST_DROP_INDEX, ST_SHOW_INDEXES, ST_DROP_TABLE,
    ST_ALTER_RETENTION, ST_SHOW_RETENTION, ST_ALTER_TABLE, /* F1: ALTER TABLE t ADD COLUMN, RENAME COLUMN, RENAME TO */
    ST_SHOW_STATS, ST_SHOW_TRANSACTIONS, /* P1 M1 */
    ST_EXPLAIN, /* P1 Q1: the plan of the statement in explained (SELECT, UPDATE or DELETE), which is not run */
    ST_PREPARE, ST_EXECUTE, ST_DEALLOCATE, ST_SHOW_PREPARED, /* P2 S9 */
    ST_COPY_FROM, ST_COPY_TO, /* P2 S10 */
    ST_CREATE_VIEW, ST_DROP_VIEW, ST_SHOW_VIEWS, /* P2 S7 */
    ST_SHOW_TIMEZONE, /* P2: SHOW TIME ZONE, SHOW timezone */
    ST_CREATE_SEQUENCE, ST_DROP_SEQUENCE, /* F2a-2 */
    ST_CREATE_TYPE, ST_ALTER_TYPE, ST_DROP_TYPE, /* F3g: ENUM types */
    ST_CREATE_ROLE, ST_ALTER_ROLE, ST_DROP_ROLE, ST_GRANT, ST_REVOKE, ST_SHOW_ROLES, ST_SHOW_GRANTS, /* L: roles and grants */
    ST_SHOW_VAR, ST_SET_SESSCHAR, /* N2a slice 3a: SHOW name (SHOW TRANSACTION ISOLATION LEVEL), SET SESSION CHARACTERISTICS AS TRANSACTION */
    ST_TRUNCATE, /* s94: TRUNCATE [TABLE] a, b, ...: a DELETE of every row its view sees, op 3 a row (format 1's ops alone) */
    ST_VACUUM, ST_ANALYZE, /* s97: PostgreSQL's VACUUM and ANALYZE: names checked, nothing done or logged (imagedb's upkeep is its own) */
    ST_DISCARD, /* s107: DISCARD ALL, PLANS, SEQUENCES, TEMP (PostgreSQL's; what pgbouncer sends at a release) */
    ST__END, /* N1e: past the last kind (t_priv walks every kind below it: each classified by imdb_priv_kind_need) */
};

/* N1e: a statement kind's need for an enforced session (0 anyone's, 1 the objects' gates, 2 a superuser's; -1 not
 * classified: refused) */
int imdb_priv_kind_need(int kind);
enum { IMDB_RO_TAKEN = 0, IMDB_RO_GATED, IMDB_RO_REFUSED }; /* N2a slice 3a: imdb_ro_kind_need's classes */
int imdb_ro_kind_need(int kind);
void imdb_app_name(const uint8_t *in, size_t n, char out[IMDB_MAX_IDENT + 1]); /* N2a slice 3b: PostgreSQL's rule */
/* P2 S3: a join's kind as written (RIGHT keeps side 1's rows, FULL both sides'; CROSS and FROM a, b have no ON) */
enum { SQL_JOIN_INNER = 1, SQL_JOIN_LEFT, SQL_JOIN_RIGHT, SQL_JOIN_FULL, SQL_JOIN_CROSS };
enum { SQL_SET_UNION = 1, SQL_SET_INTERSECT, SQL_SET_EXCEPT, SQL_SET_ALL = 0x80 }; /* P2 S5: an arm's operator, | ALL */
/* P2 S6: window functions (EX_WIN.fn), a frame's kind and its bounds */
enum { WF_ROW_NUMBER = 1, WF_RANK, WF_DENSE_RANK, WF_NTILE, WF_LAG, WF_LEAD, WF_FIRST, WF_LAST, WF_AGG };
enum { WFR_DEFAULT = 0, WFR_ROWS, WFR_RANGE };
enum { WB_UNB_PREC = 1, WB_PREC, WB_CURRENT, WB_FOLL, WB_UNB_FOLL };
typedef struct sql_win { /* OVER ( [PARTITION BY part ...] [ORDER BY ord ...] [ROWS | RANGE lo .. hi] ) */
    uint8_t npart, nord;
    uint16_t part[IMDB_MAX_WIN_KEYS], ord[IMDB_MAX_WIN_KEYS]; /* expression roots */
    bool desc[IMDB_MAX_WIN_KEYS], nfirst[IMDB_MAX_WIN_KEYS];
    uint8_t frame, lo, hi;   /* WFR_*, WB_* (WFR_DEFAULT: the whole partition, or to the current row's last peer under
                              * ORDER BY) */
    int64_t lo_n, hi_n;      /* n PRECEDING / n FOLLOWING */
} sql_win;

/* isolation levels as written (the executor maps them; SERIALIZABLE is refused for now) */
enum { SQL_ISO_SNAPSHOT = 1, SQL_ISO_READ_COMMITTED, SQL_ISO_SERIALIZABLE };
enum { SQL_UPSERT_NOTHING = 1, SQL_UPSERT_UPDATE }; /* P2 S8: ON CONFLICT DO NOTHING | DO UPDATE */
typedef struct sql_ptype { /* P2 S9: a parameter PREPARE declares: a column's type */
    uint8_t type, scale, precision;
    char tname[IMDB_MAX_IDENT + 1]; /* F3g: an ENUM type's name, resolved at each EXECUTE (DDL between runs) */
} sql_ptype;

/* F2a-2: a sequence's options as written (CREATE SEQUENCE, an IDENTITY's), each with its own given flag */
typedef struct sql_seqopt {
    uint8_t width;                 /* AS SMALLINT (16), INTEGER (32), BIGINT (0); an IDENTITY's its column's */
    bool has_inc, has_min, has_max, has_start;
    int64_t inc, min, max, start;
} sql_seqopt;

/* F2b-2: a parsed FOREIGN KEY */
typedef struct sql_fkdef {
    char name[IMDB_MAX_IDENT + 1], parent[IMDB_MAX_IDENT + 1];
    uint8_t ncols, npcols, on_delete, on_update;
    char cols[IMDB_MAX_KEY_COLS][IMDB_MAX_IDENT + 1], pcols[IMDB_MAX_KEY_COLS][IMDB_MAX_IDENT + 1];
} sql_fkdef;

/* s89 (P1): a CREATE TABLE's UNIQUE constraint (a column's, or a table's UNIQUE (a, b, ...)): a UNIQUE index made after the
 * table's commit, named by its CONSTRAINT or PostgreSQL's t_a_b_key */
typedef struct sql_uniq {
    char name[IMDB_MAX_IDENT + 1];
    uint8_t ncols;
    char cols[IMDB_MAX_INDEX_COLS][IMDB_MAX_IDENT + 1];
} sql_uniq;

/* N (s91): a FROM's relation past the first two (table and table2), joined to every one before it, left-deep: the first
 * two are the binary join's own fields, so a statement of two relations is today's */
typedef struct sql_jstep {
    char table[IMDB_MAX_IDENT + 1], alias[IMDB_MAX_IDENT + 1]; /* a derived SELECT's name as from_item gives it */
    uint8_t kind;   /* SQL_JOIN_* */
    bool comma;     /* it came after a comma: a new comma item, CROSS with everything before */
    uint8_t item0;  /* the first relation of its comma item (0-based over the FROM's relations): its ON names those alone */
    uint16_t on_ex; /* ON's tree (0: CROSS or a comma); USING's, the parser's (below) */
    /* N (s93): USING (columns) past the second relation: the parser writes it as ON's tree, left.c = right.c AND ...,
     * its right operands qualified by this relation's name and its left operands bare: which relation of the left holds c
     * is the catalog's (PostgreSQL's rule: the one merged column of an earlier USING, or the one relation having it),
     * decided by exec_chain on its copy of the nodes at each run; using_l names each left operand's node (its col the name) */
    uint8_t nusing;
    uint16_t using_l[IMDB_MAX_JOIN_KEYS];
} sql_jstep;

typedef struct sql_stmt {
    uint8_t kind;
    char table[IMDB_MAX_IDENT + 1];
    char alias[IMDB_MAX_IDENT + 1];             /* FROM table AS alias, or "" */
    uint16_t nparam; /* N2a: the greatest $n its text names (0: none): imdb_describe's count */
    bool from_ext; /* E4: a FROM item written schema.name or aliased without AS (never in a view's text: the auditor's and
                    * an older binary's binders read format 1's grammar) */
    /* SELECT ... FROM table [AS alias] [INNER | LEFT [OUTER]] JOIN table2 [AS alias2] ON x = y */
    bool has_join, join_left;                   /* join_left: join_kind is SQL_JOIN_LEFT */
    uint8_t join_kind;                          /* P2 S3: SQL_JOIN_INNER .. SQL_JOIN_CROSS */
    uint16_t on_ex;                             /* P2 S3: ON's condition, a tree; on_qual and on_col name its two
                                                 * columns when it is one equality of columns (that path unchanged) */
    uint8_t nusing;                             /* P2 S3: USING (columns): each a key pair by its name */
    char using_col[IMDB_MAX_JOIN_KEYS][IMDB_MAX_IDENT + 1];
    uint16_t using_on;                          /* N (s93): in a FROM of three or more relations, the USING above as ON's
                                                 * tree (relation 0's c = relation 1's c AND ...), the chain's first step's */
    /* P2 S4: nested SELECTs, each run first into a row set the statement reads as a table by its name: FROM (SELECT ...)
     * AS name, a join's (SELECT ...) AS name, WITH name AS (SELECT ...) */
    struct sql_stmt *sub[IMDB_MAX_SUBQUERIES];
    char sub_name[IMDB_MAX_SUBQUERIES][IMDB_MAX_IDENT + 1];
    uint8_t nsub;
    /* P2 S5: a set operation: arm[0] armop[1] arm[1] ..., folded left (an INTERSECT chain inside a UNION or EXCEPT
     * one is an arm of its own, as a parenthesized query is). The arms are this statement's alone, not sub[]'s: no
     * nesting level, never a row set. Its tail applies to the combined rows: ORDER BY an output column, LIMIT, OFFSET */
    struct sql_stmt *arm[IMDB_MAX_SETOP_ARMS];
    uint8_t armop[IMDB_MAX_SETOP_ARMS];
    uint8_t narm;
    /* P2 S5: a WITH's nested SELECT: its column list, WITH name (c1, ...) AS (...) (NULL: its own names), and
     * RECURSIVE: base UNION [ALL] step, the step reading the name (rset_recursive) */
    char (*cte_col)[IMDB_MAX_IDENT + 1];
    uint8_t cte_ncols;
    bool recursive;
    bool with_cte; /* P2 S11: a WITH's: the one kind of row set a nested SELECT reads by its name (a derived table's name is
                    * a range variable of its own statement alone, as SQL has it) */
    sql_win win[IMDB_MAX_WINDOWS]; /* P2 S6: its window functions' windows, EX_WIN.sub */
    uint8_t nwin;
    char table2[IMDB_MAX_IDENT + 1], alias2[IMDB_MAX_IDENT + 1];
    sql_jstep *jstep; /* N (s91): the relations past table2 (njstep of them: the FROM's third on), NULL for two or fewer */
    uint8_t njstep;
    bool join_comma;  /* N (s91): table2 came after a comma (relation 1 begins a comma item) */
    char on_qual[2][IMDB_MAX_IDENT + 1], on_col[2][IMDB_MAX_IDENT + 1];
    imdb_schema schema;                         /* CREATE */
    bool has_retention;                         /* CREATE TABLE ... RETENTION, ALTER TABLE ... SET RETENTION */
    uint64_t retention_us;
    char index_name[IMDB_MAX_IDENT + 1];        /* CREATE INDEX, DROP INDEX */
    char index_cols[IMDB_MAX_INDEX_COLS][IMDB_MAX_IDENT + 1]; /* CREATE [UNIQUE] INDEX: the key's columns */
    uint8_t index_ncols;
    bool index_unique;
    char cols[IMDB_MAX_COLS][IMDB_MAX_IDENT + 1]; /* INSERT column list */
    uint16_t ncols;
    sql_lit *vals;                              /* INSERT: nrows x rowlen */
    uint32_t nrows;
    uint16_t rowlen;
    struct sql_stmt *src;                       /* P2 S8: INSERT ... query: the query whose rows it inserts (its own
                                                 * statement, not a row set of this one: nothing reads it by name) */
    uint8_t upsert;                             /* P2 S8: INSERT ... ON CONFLICT: SQL_UPSERT_NOTHING or SQL_UPSERT_UPDATE
                                                 * (0: none); DO UPDATE's SET in set_cols / set_vals, EXCLUDED as
                                                 * table2 (join_col's side 1) */
    uint8_t nconf;                              /* its target's columns (0: the primary key) */
    char conf_cols[IMDB_MAX_KEY_COLS][IMDB_MAX_IDENT + 1]; /* a key's columns or a unique index's (F4: the larger, 8) */
    uint16_t upsert_where;                      /* DO UPDATE ... WHERE: a condition's tree, else 0 */
    /* P2 S9: PREPARE name [(type, ...)] AS body: the body's text in the statement's (body_off, body_len), the declared
     * types; EXECUTE name [(value, ...)]: the values in vals, rowlen of them; DEALLOCATE name | ALL (prep_all) */
    char prep_name[IMDB_MAX_IDENT + 1];
    uint32_t body_off, body_len;
    sql_ptype *ptypes;
    uint16_t nptype;
    bool prep_all;
    /* P2 S10: COPY t [(cols)] FROM STDIN, COPY t [(cols)] | (query) TO STDOUT: the table and columns as INSERT's (a
     * query's statement in src), and the options: HEADER, DELIMITER (one byte), BATCH n rows a commit (FROM, outside a
     * transaction), SKIP n records (FROM: a BATCH's resume) */
    bool copy_header;
    char copy_delim;
    uint32_t copy_batch;
    uint64_t copy_skip;
    bool copy_text;                       /* f2next task 6: FORMAT text, PostgreSQL's (csv.h imdb_csv_init_text) */
    uint8_t copy_null_len;                /* its NULL string (\N by default) */
    char copy_null[IMDB_COPY_NULL_MAX];
    bool copy_fmt_given, copy_delim_given, copy_null_given; /* integ I2: FORMAT, DELIMITER and NULL written: a session's
                                                             * default format (copy_text_default) applies to a bare COPY alone */
    char set_cols[IMDB_MAX_COLS][IMDB_MAX_IDENT + 1]; /* UPDATE; P2 S7: CREATE VIEW's column list (nset of them), its
                                                 * query in src, the query's text in body_off, body_len */
    sql_lit set_vals[IMDB_MAX_COLS];
    uint16_t nset;
    sql_cmp where[IMDB_MAX_PREDICATES];
    uint16_t nwhere;
    bool star;                                  /* SELECT; P2 S8: RETURNING * */
    bool returning;                             /* P2 S8: INSERT, UPDATE, DELETE ... RETURNING: items[] over the row */
    bool no_from;                               /* P2 S1: SELECT of expressions alone: one row, no table */
    sql_item items[IMDB_MAX_COLS];
    uint16_t nitems;
    bool has_group;
    uint16_t having;                            /* HAVING: a condition over the groups (1e), else 0 */
    uint8_t ngroup;                             /* P2 S2: GROUP BY's keys, each a tree (group_ex); group_qual and
                                                 * group_col name the one key that is a bare column (the path of one
                                                 * column, unchanged), else group_col is "" */
    uint16_t group_ex[IMDB_MAX_GROUP_KEYS];
    uint32_t group_off[IMDB_MAX_GROUP_KEYS], group_len[IMDB_MAX_GROUP_KEYS]; /* each key's text (EXPLAIN) */
    char group_qual[IMDB_MAX_IDENT + 1], group_col[IMDB_MAX_IDENT + 1];
    bool has_asof;
    sql_lit asof;                               /* INT = commit seq, TS/STR = time */
    bool has_limit;
    uint64_t limit;
    bool has_purge;                             /* COMPACT */
    uint64_t purge_before;
    sql_lit subject;                            /* ERASE SUBJECT, SHOW DIGEST ... SUBJECT */
    bool has_subject;
    sql_lit keys[IMDB_MAX_KEY_COLS];            /* SHOW HISTORY: the key, a value a key column (F4: (v1, v2, ...)) */
    uint8_t nkeys;
    uint8_t alter_kind;                         /* ST_ALTER_TABLE (F1): IMDB_ALTER_*; ADD: schema.cols[0] the column (SET TYPE:
                                                   its new type); the other kinds but RENAME TO: alter_old the column */
    char alter_old[IMDB_MAX_IDENT + 1], alter_new[IMDB_MAX_IDENT + 1]; /* RENAME COLUMN old TO new; RENAME TO new */
    char pk_cname[IMDB_MAX_IDENT + 1];          /* format 2: CREATE TABLE's CONSTRAINT name PRIMARY KEY (...) (op 40); "" none */
    sql_lit alter_def;                          /* ADD and SET DEFAULT: the DEFAULT, when has_alter_def (a literal) */
    uint8_t alter_clock;                        /* F2a: ADD's or SET DEFAULT's clock kind (IMDB_DEFK_*) instead, or 0 */
    sql_lit cdef[IMDB_MAX_COLS];                /* F2a: CREATE TABLE: column c's DEFAULT, a literal when cdef_kind[c] is VALUE */
    uint8_t cdef_kind[IMDB_MAX_COLS];           /* F2a: 0 none, IMDB_DEFK_VALUE a literal, else a clock kind; F2a-2: an
                                                   IDENTITY's (idopt its options) or NEXTVAL's (cdef the name) */
    sql_seqopt idopt[IMDB_MAX_COLS];            /* F2a-2: an IDENTITY column's sequence options */
    sql_seqopt seqopt;                          /* F2a-2: CREATE SEQUENCE's (its name in table) */
    bool seq_write;                             /* F2a-2: it calls nextval or setval: a write, its commit the marks */
    bool rand_call;                             /* F3d: it calls gen_random_uuid: one plan runs (two would draw twice) */
    bool s89_call;                              /* s89 (C): it calls current_schema, current_database or version: never in a view */
    bool bcomment;                              /* s89 (M5): a block comment anywhere in its text (a stored text holds none) */
    bool dcast;                                 /* s97 (D40 #20): a :: cast anywhere in its text (a stored text holds none) */
    uint16_t pgx;                               /* s100: the front ends' forms it takes (PGX_*: a stored text holds none) */
    uint8_t srf;                                /* D42 #6: a FROM's generate_series(start, stop [, step]): this nested
                                                 * statement is SELECT of its arguments alone (no FROM, no column), whose
                                                 * one row rset_prepare makes the series of (srf_rows); 0 for any other */
    uint8_t overriding;                         /* F2a-2: INSERT ... OVERRIDING SYSTEM VALUE (1), USER VALUE (2) */
    bool default_values;                        /* F2a-2: INSERT ... DEFAULT VALUES */
    uint8_t nchecks;                            /* F2b-1: CREATE TABLE's CHECKs in order (ALTER TABLE ... ADD CHECK: one): each its
                                                   name ("" for one to choose) and its text's span as written */
    struct {
        char name[IMDB_MAX_IDENT + 1];
        uint32_t off, len;
    } checks[IMDB_MAX_CHECKS];
    uint8_t nfks;                               /* F2b-2: CREATE TABLE's FOREIGN KEYs in order (ALTER TABLE ... ADD FOREIGN KEY: one):
                                                   each its name ("" for one to choose), its columns, the parent and its
                                                   columns (none named: its primary key), the actions (IMDB_FK_*); fks
                                                   allocated (IMDB_MAX_FKS) at the first one parsed, so a statement without
                                                   one (every nested SELECT) carries a pointer, not 19 KB */
    struct sql_fkdef *fks;
    bool has_alter_def;
    char (*ctname)[IMDB_MAX_IDENT + 1];         /* F3g: CREATE TABLE's (and ADD COLUMN's, at 0) ENUM columns' type names by
                                                   position, allocated (IMDB_MAX_COLS) at the first one; NULL: none */
    bool if_exists, if_not_exists;              /* F3g: DROP TYPE IF EXISTS; ALTER TYPE ... ADD VALUE IF NOT EXISTS */
    char (*dnames)[IMDB_MAX_IDENT + 1];         /* s89 (M4): DROP TABLE or VIEW's names, a list's (NULL: st->table alone);
                                                   s94: TRUNCATE's too (a catalog view's qualified, its run's refusal) */
    uint8_t ndrop;                              /* their count */
    bool drop_cascade;                          /* CASCADE: taken where nothing outside the list depends; s97: TRUNCATE's closure */
    sql_uniq *uniq;                             /* s89 (P1): CREATE TABLE's UNIQUE constraints (allocated) */
    uint8_t nuniq;
    /* L: a role statement's attributes named (rattr_set) and their values, its options counted, PASSWORD (rpw 0 none,
     * 1 NULL, 2 rpw_lit), CREATE USER (ruser), RENAME TO (rrename, rnew); GRANT and REVOKE: the privileges (gprivs, 0:
     * a membership; gall: ALL), the objects or the roles granted (gobj) and the grantees or members (gto), each list
     * allocated (IMDB_MAX_GRANT_NAMES) */
    uint32_t rattr_set, rattr_val, gprivs;
    uint16_t ropts, ngobj, ngto;
    uint8_t rpw;
    bool ruser, rrename, gall;
    sql_lit rpw_lit;
    char rnew[IMDB_MAX_IDENT + 1];
    char (*gobj)[IMDB_MAX_IDENT + 1];
    char (*gto)[IMDB_MAX_IDENT + 1];
    char set_name[IMDB_MAX_IDENT + 1];          /* SET */
    char set_value[IMDB_MAX_IDENT + 1];
    bool set_zone;                              /* P2: SET TIME ZONE / timezone: set_value the zone's name as written, "" for
                                                 * DEFAULT or LOCAL (UTC) */
    bool set_local;                             /* s102: SET LOCAL (a block's end takes it back) */
    uint8_t set_reset;                          /* s107: 1 RESET name, 2 SET name TO DEFAULT, 3 RESET ALL: the session's
                                                 * start value (imdb_session.start) */
    uint8_t discard;                            /* s107: DISCARD ALL 0, PLANS 1, SEQUENCES 2, TEMP 3 */
    uint64_t n;                                 /* SHOW LOG n */
    uint8_t iso;                                /* BEGIN / SET TRANSACTION ... ISOLATION LEVEL */
    uint8_t txro;                               /* slice 3a: READ ONLY 1, READ WRITE 2, none 0 (BEGIN, START TRANSACTION, SET TRANSACTION, SET SESSION CHARACTERISTICS) */
    bool iso_unc;                               /* slice 3a: READ UNCOMMITTED named (READ COMMITTED's behaviour, its name kept for SHOW: PostgreSQL's) */
    bool start_txn;                             /* slice 3a: START TRANSACTION (its tag), not BEGIN */
    uint8_t txdef;                              /* slice 3a: DEFERRABLE 1, NOT DEFERRABLE 2, none 0 */
    char savepoint[IMDB_MAX_IDENT + 1];         /* SAVEPOINT, ROLLBACK TO, RELEASE */
    bool for_update;                            /* SELECT ... FOR UPDATE */
    uint8_t explained;                          /* ST_EXPLAIN (P1 Q1): the explained statement's kind */
    bool nolock;                                /* SELECT ... FROM t WITH (NOLOCK): accepted, changes nothing */
    bool distinct;                              /* SELECT DISTINCT (1d) */
    uint8_t norder;                             /* ORDER BY: keys, each a tree (ord_ex) or an item's position (ord_pos) */
    uint16_t ord_ex[IMDB_MAX_ORDER], ord_pos[IMDB_MAX_ORDER];
    bool ord_desc[IMDB_MAX_ORDER], ord_nulls_first[IMDB_MAX_ORDER]; /* NULLS: LAST for ASC, FIRST for DESC by default */
    bool has_offset;                            /* OFFSET n: skipped after the order, before LIMIT */
    uint64_t offset;
    sql_expr *ex;                               /* expression nodes, 1-based (ex[0] unused) */
    uint16_t nex, capex;
} sql_stmt;

int imdb_sql_lex(const char *s, size_t n, sql_tok **toks, uint32_t *ntok, imdb_err *e);
/* P1 M2: the shape of statement s for the event log (literals as ?, comments dropped, cut to cap on a token) */
size_t imdb_sql_shape(const char *s, size_t n, char *out, size_t cap);
int imdb_sql_parse(const char *s, size_t n, sql_stmt *st, imdb_err *e);
/* integ I2: FORMAT text's defaults (a tab, \N) for what was not written, and its rules (sql_parse.c's copy_opts_check and the
 * executor's session default alike) */
int imdb_copy_text_opts(bool header, char *delim, bool delim_given, char *null, uint8_t *null_len, bool null_given, imdb_err *e);
void imdb_sql_stmt_free(sql_stmt *st);
bool imdb_sql_has_agg(const sql_stmt *st, uint16_t k); /* the tree at k holds an aggregate */

/* ---- evaluation (sql_expr.c) ---------------------------------------------------------------------------------
 * A value a tree computes: INT64 and DECIMAL (scaled; at most 38 digits) in i, an INT64 past int64 only as a SUM's
 * result; FLOAT64 as a double in f (a column holds its key: converted at the leaf); BOOL and TIMESTAMP in i; TEXT in
 * s/len. Types are the columns' (IMDB_T_*); each node's is fixed when the statement is bound, so a row's value never
 * decides a type, only whether an operation fails (an overflow, a zero divisor). */
typedef struct imdb_xval {
    uint8_t type;
    uint8_t scale;           /* DECIMAL */
    bool null;
    uint16_t eid;            /* F3g: an ENUM's type id (its ordinal in i), beside the type: a tripwire, the node's own the rule */
    __int128 i;
    double f;
    const uint8_t *s;
    uint32_t len;
    int32_t mon, day;        /* F3f: an INTERVAL's months and days (its microseconds in i), in the tail padding */
} imdb_xval;
_Static_assert(sizeof(imdb_xval) == 64, "F3f: an INTERVAL's fields in imdb_xval's tail padding (64 bytes kept)");

/* st->ex[k] bound: its result's type, its column or constant (an array parallel to st->ex) */
/* P2 S4: IN (SELECT ...)'s values: the non-NULL ones sorted by imdb_x_cmp (exact across numeric kinds), a NULL seen */
typedef struct imdb_xset {
    imdb_xval *v;
    uint64_t n;
    bool has_null;
} imdb_xset;

typedef struct imdb_xnode {
    uint8_t type, scale;
    uint16_t eid;            /* F3g: an ENUM's type id beside its type (0 for every other type): every rule that passes
                              * a type passes it, so two ENUMs meet only within one type */
    uint8_t outer;           /* P2 S4b: an EX_COL naming a column of a statement around this one: k, a constant for
                              * the run (col -1) */
    uint8_t corr;            /* P2 S4b: an EX_SUBQ that is correlated: computed on each row by env->subq */
    int16_t col;             /* EX_COL: the column in the row the evaluator is given */
    uint16_t slot;           /* EX_AGG: the aggregate's accumulator */
    uint16_t gslot;          /* P2 S2: a GROUP BY key's subtree read over a group: slots[gslot - 1], else 0 */
    const imdb_xset *set;    /* P2 S4: an EX_SUBQ of IN's values: the set */
    imdb_xval k;             /* EX_LIT: the constant */
    uint8_t unit;            /* P2: date_trunc's unit (IMDB_TRUNC_*), from its constant at bind (a probe's too: it is lexical) */
    const struct imdb_tz *tz; /* P2: AT TIME ZONE's or date_trunc's zone when a constant names it, looked up once a run (never
                              * in a probe: a view's re-bind never reads the host's zones); NULL: the value's, per row */
    uint16_t dparam;         /* N2a: EX_LIT, a describe's $n with no value (an untyped NULL here): the type its use gives it
                              * (x_type_null) is the parameter's, recorded */
    uint8_t width;           /* N2a: EX_COL, an INT64 column's width (16, 32; 0 a BIGINT's): a $n compared with it described so */
    uint8_t pgoid;           /* psql4: EX_COL, a catalog view's oid column (IMDB_COL_PGOID): a string literal of an OID's
                              * digits beside it is that OID (oid_lit) */
} imdb_xnode;

#define IMDB_X_MAX_SCALE 38
#define IMDB_X_GSLOT0 IMDB_MAX_COLS /* P2 S2: GROUP BY key j's slot is IMDB_X_GSLOT0 + j, past every aggregate's */
/* the result type of a op b (EX_ADD .. EX_MOD), or an error: the bind-time half of every rule */
int imdb_x_type(uint8_t op, uint8_t ta, uint8_t sa, uint8_t tb, uint8_t sb, uint8_t *rt, uint8_t *rs, imdb_err *e);
/* a column's value as an expression value (a FLOAT64 key becomes its double) */
void imdb_x_from_value(const imdb_value *v, imdb_xval *out);
void imdb_x_to_iv(const imdb_xval *v, imdb_value *out); /* F3f: an INTERVAL's fields into v (type set by the caller) */
/* a op b at the bound result type: checked; a NULL operand gives NULL */
int imdb_x_arith(uint8_t op, const imdb_xval *a, const imdb_xval *b, uint8_t rt, uint8_t rs, imdb_xval *out,
                 imdb_err *e);
int imdb_x_neg(const imdb_xval *a, imdb_xval *out, imdb_err *e);
/* two non-NULL values of comparable types (both numbers, or one type): -1, 0, 1, exactly; never an error */
/* F3g: a SQL type as the rules pass it: an ENUM's id beside type and scale (0 for every other type), so a site that
 * compares, unifies or joins two types takes the ids too (the compiler lists each) */
typedef struct imdb_xty {
    uint8_t type, scale;
    uint16_t eid;
} imdb_xty;
static inline imdb_xty imdb_xty_of(uint8_t type, uint8_t scale, uint16_t eid)
{
    imdb_xty t = {type, scale, eid};
    return t;
}
bool imdb_x_comparable(imdb_xty a, imdb_xty b); /* both numbers, or one type (an ENUM: one id) */
int imdb_x_cmp(const imdb_xval *a, const imdb_xval *b);
/* a value stored into a column: the assignment's conversions, then imdb_value_check (TEXT points into v) */
int imdb_x_assign(const imdb_column *c, const imdb_xval *v, imdb_value *out, imdb_err *e);
/* a row write's assignment (INSERT's values and query, UPDATE's and ON CONFLICT's SET): imdb_x_assign, after PostgreSQL's
 * assignment cast between TIMESTAMP and TIMESTAMPTZ in the writing session's zone (env's: imdb_x_cast's rule). Never a
 * CHECK's, a generated column's, a predicate's or a DEFAULT's: nothing a replica recomputes is converted by a zone */
struct imdb_xenv;
int imdb_x_assign_env(const imdb_column *c, const imdb_xval *v, struct imdb_xenv *env, imdb_value *out, imdb_err *e);
/* format 2, slice 5: a string into CHAR(n)'s form (sql_expr.c): imdb_char_fit cuts excess blanks or refuses 22001 (a cast
 * cuts silently); imdb_char_make pads too, into ar when anything is added */
struct imdb_xarena;
int imdb_char_fit(uint32_t n, const uint8_t *s, uint32_t len, bool cast, uint32_t *keep, uint32_t *pad, imdb_err *e);
int imdb_char_make(uint32_t n, const uint8_t *s, uint32_t len, bool cast, struct imdb_xarena *ar, const uint8_t **os,
                   uint32_t *ol, imdb_err *e);
/* a DECIMAL literal's digits ([-]d+.d*) as an exact value at its written scale */
int imdb_x_parse_decimal(const char *s, size_t n, imdb_xval *out, imdb_err *e);
/* a value that is a BOOL and TRUE: what WHERE keeps (FALSE and UNKNOWN, a NULL, are not) */
bool imdb_x_true(const imdb_xval *v);
/* P2 S1: the statement's memory for computed TEXT (LOWER, ||, CAST to TEXT ...): chunks charged to the heap's counter (a
 * read statement's ceiling sees them), freed when the statement ends, so a computed value lives as long as a row's TEXT
 * does; the executor resets it to a mark where no value outlives its row (a WHERE residual, an output row copied,
 * an UPDATE's row encoded) */
typedef struct imdb_xchunk {
    struct imdb_xchunk *next;
    size_t used, cap;
    uint8_t data[];
} imdb_xchunk;
typedef struct imdb_xarena {
    imdb_xchunk *head;
} imdb_xarena;
typedef struct imdb_xmark {
    imdb_xchunk *head;
    size_t used;
} imdb_xmark;
uint8_t *imdb_xarena_alloc(imdb_xarena *a, size_t n, imdb_err *e);
imdb_xmark imdb_xarena_mark(const imdb_xarena *a);
void imdb_xarena_reset(imdb_xarena *a, imdb_xmark m);
void imdb_xarena_free(imdb_xarena *a);

/* P2 S1: what an evaluation may need of its statement: the statement's cancel and deadline (xcheck), asked every
 * 2^16 steps of a function whose work grows with its operands (LIKE), so no single value outlasts a timeout */
/* P2: a zone's offset where it last held (imdb_tz_offset_span): rows in time order read the transitions once a span */
struct imdb_tz;
typedef struct imdb_xtzc {
    const struct imdb_tz *z;
    int64_t lo, hi; /* [lo, hi) microseconds, UTC */
    int32_t off;
} imdb_xtzc;

typedef struct imdb_xenv {
    int (*check)(void *ctx, imdb_err *e);
    void *ctx;
    uint32_t steps;
    imdb_xarena *arena;      /* computed TEXT (NULL: none can be computed: an internal error if needed) */
    /* P2 S4b: a correlated subquery's value (out), or IN's set (set), on this row: the statement's executor runs it
     * with the row's values (memoized); NULL where none can be (an internal error if needed) */
    int (*subq)(void *ctx, uint16_t k, const imdb_value *row, imdb_xval *out, const imdb_xset **set, imdb_err *e);
    /* P2's zones: the session's (NULL: UTC), a zone by its name (the handle's table, imdb_db_zone; NULL where none can be
     * named: an internal error if needed), the offsets last read */
    const struct imdb_tz *zone;
    int (*zone_get)(void *ctx, const uint8_t *name, uint32_t len, const struct imdb_tz **out, imdb_err *e);
    imdb_xtzc tzc[4];
    /* F2a: the statement's clock value (now(), CURRENT_TIMESTAMP, LOCALTIMESTAMP, CURRENT_DATE, LOCALTIME): its transaction's
     * start, or an autocommit statement's; has_now false in a bind-only pass (no clock is read there) */
    uint64_t now_us;
    bool has_now;
    /* F2a-2: nextval, currval, setval, lastval (fn) on their arguments: the executor's (the session and the db); NULL in
     * a bind-only pass and wherever no sequence can be called (an internal error if needed) */
    int (*seqfn)(void *ctx, uint8_t fn, const imdb_xval *a, uint8_t nargs, imdb_xval *out, imdb_err *e);
    uint8_t tzc_next;
    /* F3g: the catalog whose ENUM types a value is read by (imdb_enum_def: tombstones too) and the read point whose labels
     * a CAST from TEXT takes (imdb_enumdef_count_at: snapshot_of sets it); NULL where no type can be read (an internal
     * error if needed) */
    const imdb_db *edb;
    uint64_t enum_snap;
    /* D42 #6 (arrays A5): a function that reads the catalog at the statement's read point (pg_get_indexdef) on its arguments:
     * the executor's; NULL in a bind-only pass and wherever no catalog can be read (an internal error if needed) */
    int (*catfn)(void *ctx, uint8_t fn, const imdb_xval *a, uint8_t nargs, imdb_xval *out, imdb_err *e);
} imdb_xenv;
/* the tree at k on a row (columns by the bound col) and the aggregates' final values (slots); env may be NULL (no
 * cancellation: constants) */
int imdb_x_eval(const sql_stmt *st, const imdb_xnode *xn, uint16_t k, const imdb_value *row, const imdb_xval *slots,
                imdb_xenv *env, imdb_xval *out, imdb_err *e);
/* P2 S1: a function's result type from its arguments' (fn: FN_*), or the error a wrong call is */
int imdb_x_fn_type(uint8_t fn, uint8_t nargs, const uint8_t *ta, const uint8_t *sa, const uint16_t *ea, const imdb_xval *const *kv,
                   uint8_t *rt, uint8_t *rs, uint16_t *re, imdb_err *e); /* kv[i]: argument i's constant, or NULL; ea, *re: ENUM ids (F3g) */
/* P2 S1: the type CASE's results and COALESCE's arguments share (t, s), widened by one more (t2, s2): one type, or
 * INT64 and DECIMAL as a DECIMAL at the larger scale (exact); 0, an untyped NULL, takes the others'; what names the form */
int imdb_x_unify(imdb_xty *t, imdb_xty t2, const char *what, imdb_err *e);
/* P2 S1: v (of a type CASE or COALESCE unified) as their type rt at scale rs: exact */
int imdb_x_widen(imdb_xval *v, uint8_t rt, uint8_t rs, imdb_err *e);

/* P2 S1: an in-order walk of a list (the parser's balanced EX_LIST tree): its next element, 0 at its end; the stack
 * holds a list's depth (log2 of IMDB_MAX_EXPR_NODES at most, 14) */
typedef struct imdb_xlist {
    const sql_stmt *st;
    uint16_t stack[32];
    int n;
} imdb_xlist;
static inline void imdb_xlist_start(imdb_xlist *it, const sql_stmt *st, uint16_t k)
{
    it->st = st;
    it->n = 0;
    if (k) it->stack[it->n++] = k;
}
static inline uint16_t imdb_xlist_next(imdb_xlist *it)
{
    while (it->n > 0) {
        uint16_t k = it->stack[--it->n];
        const sql_expr *x = &it->st->ex[k];
        if (x->op != EX_LIST) return k;
        if (it->n > 29) return 0; /* deeper than a balanced list of IMDB_MAX_EXPR_NODES: never built */
        it->stack[it->n++] = x->r;
        it->stack[it->n++] = x->l;
    }
    return 0;
}
/* P2 S1: the function on its arguments' values (COALESCE and NULLIF are the evaluator's: they evaluate lazily) */
int imdb_x_fn(uint8_t fn, const imdb_xval *a, uint8_t nargs, uint8_t rt, uint8_t rs, imdb_xenv *env, imdb_xval *out,
              imdb_err *e);
/* P2 S1: v converted to column c's type by CAST's rule (design.md §5, CAST): exact or refused, never rounded */
int imdb_x_cast(const imdb_xval *v, const imdb_column *c, imdb_xenv *env, imdb_xval *out, imdb_err *e);
/* P2 S1: s LIKE p with the escape character esc (0: none): -1 when p ends in an unfinished escape */
/* P2: date_trunc's units, finest first: an hour or shorter keeps an instant's own offset, a day or longer is truncated
 * in the zone's wall-clock time and that time's instant found by the zone's rule (PostgreSQL's timestamptz_trunc) */
enum { IMDB_TRUNC_US = 1, IMDB_TRUNC_MS, IMDB_TRUNC_SECOND, IMDB_TRUNC_MINUTE, IMDB_TRUNC_HOUR, IMDB_TRUNC_DAY,
       IMDB_TRUNC_WEEK, IMDB_TRUNC_MONTH, IMDB_TRUNC_QUARTER, IMDB_TRUNC_YEAR, IMDB_TRUNC_DECADE, IMDB_TRUNC_CENTURY,
       IMDB_TRUNC_MILLENNIUM };
/* P2: a unit by its name (PostgreSQL's names, any case, the plural too) */
int imdb_x_trunc_unit(const uint8_t *s, uint32_t n, uint8_t *unit, imdb_err *e);
/* P2: zone z's offset at t (microseconds, UTC) through env's span cache (env NULL: none); z NULL: UTC */
int32_t imdb_x_tz_off(imdb_xenv *env, const struct imdb_tz *z, int64_t t_us);
/* F2a: a clock kind's value (IMDB_DEFK_*) as a column type it suits (imdb_defk_fits): the statement's clock, the
 * transaction's start (env->now_us), the wall-clock kinds in the session's zone; an error outside a run (a probe) */
int imdb_x_clock(imdb_xenv *env, uint8_t kind, uint8_t type, int64_t *out, imdb_err *e);
/* P2: date_trunc of v: a TIMESTAMP's (z NULL: its wall-clock time) or a TIMESTAMPTZ's in zone z; *lo and *hi, when not
 * NULL, the span of v's whose result is the same (a caller's cache: the GROUP BY key's); a result before 0001-01-01 or
 * past 9999 an error */
int imdb_x_trunc(uint8_t unit, bool tz, const struct imdb_tz *z, imdb_xenv *env, int64_t v, int64_t *out, int64_t *lo,
                 int64_t *hi, imdb_err *e);
/* P2: date_trunc(unit, v AT TIME ZONE z): the wall clock of instant v in z truncated (a TIMESTAMP), and the span of v's
 * whose result is the same (the GROUP BY key's cache) */
int imdb_x_trunc_local(uint8_t unit, const struct imdb_tz *z, imdb_xenv *env, int64_t v, int64_t *out, int64_t *lo,
                       int64_t *hi, imdb_err *e);
/* P2: a TIMESTAMPTZ literal's instant (imdb_parse_timestamptz): its offset, its zone named (env->zone_get), or the
 * session's zone (env->zone); where env->zone_get is NULL (a bind-only pass) a named zone is not read and the value is
 * 0: only its type is asked for */
int imdb_x_tstz_text(const char *s, size_t n, imdb_xenv *env, int64_t *out, imdb_err *e);
int imdb_x_like(const uint8_t *s, uint32_t n, const uint8_t *p, uint32_t m, uint32_t esc, imdb_xenv *env, bool *match,
                imdb_err *e);
/* s100 (2): does pattern p (PostgreSQL's ARE and POSIX ERE's shared subset; icase ~*'s ASCII folding) match anywhere in s;
 * match NULL: p checked alone (the binder's, for a literal pattern) */
int imdb_x_regex(const uint8_t *s, uint32_t n, const uint8_t *p, uint32_t m, bool icase, imdb_xenv *env, bool *match,
                 imdb_err *e);


/* E4 (sql_info.c): the catalog views, information_schema's and pg_catalog.pg_indexes (design.md §5, Catalog views).
 * imdb_info_find: a qualified name's view (IMDB_INFO_*), 0 for none. imdb_info_build: its columns into r, and with
 * rows its rows at read point snap, as role sees them (NULL: everything, a superuser's or the embedded API's); r's
 * TEXT finished (imdb_sres_finish) */
enum {
    IMDB_INFO_TABLES = 1, IMDB_INFO_COLUMNS, IMDB_INFO_VIEWS, IMDB_INFO_TABLE_CONSTRAINTS, IMDB_INFO_KEY_COLUMN_USAGE,
    IMDB_INFO_CHECK_CONSTRAINTS, IMDB_INFO_REFERENTIAL_CONSTRAINTS, IMDB_INFO_SEQUENCES, IMDB_INFO_PG_INDEXES,
    IMDB_INFO_PG_NAMESPACE, IMDB_INFO_PG_CLASS, IMDB_INFO_PG_ATTRIBUTE, IMDB_INFO_PG_TYPE, IMDB_INFO_PG_ENUM, /* N (s96) */
    IMDB_INFO_PG_ATTRDEF, IMDB_INFO_PG_DESCRIPTION,
    IMDB_INFO_PG_DATABASE, /* s100: pgjdbc's getCatalogs */
    IMDB_INFO_PG_CONSTRAINT, IMDB_INFO_PG_INDEX, /* P3 (D42 #6) */
    IMDB_INFO_PG_AM, IMDB_INFO_PG_SETTINGS, /* D42 #6, arrays slice A2 and A1 (pgjdbc's getIndexInfo, getImportedKeys) */
    /* psql4 (psql 14's \d): pg_collation's rows; the rest built empty with PostgreSQL 14's columns (imagedb has no
     * publication, trigger or inheritance; pg_trigger's array and node-tree columns not built: QUESTIONS.md C2) */
    IMDB_INFO_PG_COLLATION, IMDB_INFO_PG_PUBLICATION, IMDB_INFO_PG_PUBLICATION_REL, IMDB_INFO_PG_TRIGGER,
    IMDB_INFO_PG_INHERITS,
};
/* psql4: a catalog view's column of PostgreSQL's type oid (an INT64 here) marks its row set's column so (in memory alone: a
 * catalog view's row set is built for a statement, never a stored schema), where a string literal of an OID's digits
 * compares as that OID (PostgreSQL's unknown-typed literal read as an oid: psql's c.oid = '16394') */
#define IMDB_COL_PGOID 0x80
bool imdb_info_oid_col(int which, uint16_t c);
/* psql4: the relation an OID names at snap (pg_class's: a table, its key's index, an index, a view, a sequence): *kind its
 * relkind ('r', 'i', 'v', 'S'), 0 for none there; name its name */
int imdb_pg_rel_of(imdb_db *db, uint64_t snap, int64_t oid, char *kind, char name[IMDB_MAX_IDENT + 32], imdb_err *e);
/* psql4: pg_get_constraintdef(oid [, pretty]) at snap, PostgreSQL 14's text for imagedb's constraints (PRIMARY KEY (..),
 * UNIQUE (..), CHECK (its text as imagedb keeps it), FOREIGN KEY (..) REFERENCES t(..) [ON UPDATE ..] [ON DELETE ..]);
 * *found false (NULL) for an OID pg_constraint lists as none there; qualify: a FOREIGN KEY's parent written public.t */
int imdb_pg_constraintdef(imdb_db *db, uint64_t snap, int64_t oid, bool qualify, imdb_buf *out, bool *found, imdb_err *e);
/* psql4: format_type(type, typmod) at snap, PostgreSQL 14's SQL spelling of a type pg_type lists (an ENUM's its name,
 * quoted as quote_identifier would); *found false for an OID of no type there ("???", PostgreSQL's); typmod INT64_MIN: none
 * given (regtypeout's, format_type(t, NULL)) */
int imdb_pg_format_type(imdb_db *db, uint64_t snap, int64_t typid, int64_t typmod, bool qualify, imdb_buf *out, bool *found,
                        imdb_err *e); /* qualify: an ENUM written public.name (a search_path without public) */
struct imdb_role;
int imdb_info_find(const char *qualified);
/* ss: the session reading it (pg_settings' rows are its settings; NULL where no session reads, which pg_settings refuses) */
int imdb_info_build(imdb_db *db, int which, uint64_t snap, const struct imdb_role *role, const imdb_session *ss, bool rows,
                    imdb_result *r, imdb_err *e);
unsigned long imdb_test_info_builds(void); /* the tests': builds with rows so far */
/* D42 #6 (arrays A1): pg_settings' rows (sql_exec.c, beside SHOW: one function gives both their values) into r, whose
 * columns imdb_info_build set: the settings pgjdbc reads, each as ss's SHOW gives it */
int imdb_pg_settings_rows(const imdb_session *ss, imdb_result *r, imdb_err *e);/* D42 #6 (arrays A1): PostgreSQL's max_index_keys as imagedb's: the most columns an index of its holds (a key's, a CREATE
 * INDEX's), what pgjdbc's getImportedKeys bounds a FOREIGN KEY's positions by (PostgreSQL's 32 is its build's INDEX_MAX_KEYS) */
#define IMDB_PG_MAX_INDEX_KEYS (IMDB_MAX_KEY_COLS > IMDB_MAX_INDEX_COLS ? IMDB_MAX_KEY_COLS : IMDB_MAX_INDEX_COLS)
/* D42 #6 (arrays A5): pg_get_indexdef(oid [, column, pretty]) at read point snap: *found false (the answer NULL) for an OID
 * pg_class lists as no index there; else out PostgreSQL 14's text: column 0 the whole definition (pg_indexes' indexdef: one
 * speller), column k the k-th key column's name, past the columns or below 0 the empty text; qualify: the table's name
 * written public.t (pretty false, or a search_path without public) */
int imdb_pg_indexdef(imdb_db *db, uint64_t snap, int64_t oid, int64_t column, bool qualify, imdb_buf *out, bool *found,
                     imdb_err *e);
/* D42 #6 (arrays A5): name as PostgreSQL 14's quote_identifier writes it (quoted, a " doubled, where it is no plain lower-case
 * name or is a keyword PostgreSQL reserves in any category) */
void imdb_pg_quote_ident(imdb_buf *b, const char *name);
/* s100 (1): ::regclass and ::regtype's catalog (sql_info.c): a PostgreSQL type name's column (imdb_pg_type_oid gives its
 * OID), a pg_catalog relation's bootstrap OID (0: none), a public relation's OID from pg_class's rows at snap (0: none) */
bool imdb_pg_type_named(const char *name, bool sql_names, struct imdb_column *c);
uint32_t imdb_pg_catalog_rel(const char *name);
const char *imdb_pg_catalog_rel_name(int64_t oid); /* psql4: the other way, NULL for none */
int imdb_pg_relation_oid(imdb_db *db, uint64_t snap, const char *name, uint32_t *oid, imdb_err *e);
/* sql_exec.c's result builders, for sql_info.c: a row (zeroed), a value into its cell (TEXT copied into the result),
 * the TEXT pointers made at the end */
imdb_cell *imdb_sres_row(imdb_result *r, imdb_err *e);
void imdb_sres_put(imdb_result *r, imdb_cell *c, const imdb_value *v);
int imdb_sres_finish(imdb_result *r, imdb_err *e);
/* dump.c: a value as a literal its column's type reads back (a DEFAULT's spelling) */
int imdb_literal_text(const imdb_db *db, const imdb_value *v, imdb_buf *b, imdb_err *e);

#endif
