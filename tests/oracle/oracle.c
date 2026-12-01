/* The SQL oracle (P0, docs/plan-p0.md 1a): the same statements on imagedb and on reference engines (SQLite in this
 * process; PostgreSQL, MySQL, MariaDB and SQL Server in private docker containers started by tests/oracle/run.sh),
 * every answer compared after normalisation. A seeded generator draws schemas' rows and statements from the SQL imagedb
 * supports, each printed in every engine's dialect; results compare as multisets unless an order is promised
 * (imagedb's key order under LIMIT, which the others are given as ORDER BY), and after every change the tables'
 * whole states are compared. Test-only: it links SQLite, libpq, libmysqlclient and unixODBC (the user's yes,
 * 2026-11-01); the engine links none of them. Nothing any engine answers is kept beyond this run's own output (SQL
 * Server's licence).
 *   oracle [--engines imagedb,sqlite,pg,mysql,mariadb,mssql] [--seeds A-B] [--steps N] [--dir DIR] [--keep-going]
 *          [--no-expr] [--no-fns] [--ping] [-v]   (--no-expr: 1a's generator, without arithmetic expressions, draw for draw;
 *          --no-fns: the generator before P2 S1's functions, CASE, CAST, IN, LIKE and ||, draw for draw; --no-views: before P2 S7's
 *          views, draw for draw; --ckey, --alter and --tz: u's key two columns, t made by ALTERs, t.ts an instant in a zone a
 *          seed: each the generator draw for draw)
 * The servers, from the environment: ORACLE_PG (a libpq conninfo), ORACLE_MYSQL and ORACLE_MARIADB ("socket user
 * password database"), ORACLE_ODBC (an ODBC connection string, out of ps). */
#include <errno.h>
#include <ftw.h>
#include <inttypes.h>
#include <libpq-fe.h>
#include <locale.h>
#include <mysql.h>
#include <sql.h> /* unixODBC's (an angle include: the engine's own sql.h is reached by its path) */
#include <sqlext.h>
#include <sqlite3.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../../src/codec.h"
#include "../../src/db.h"
#include "../../src/role.h"  /* L: --scram reads a role's verifier from the catalog */
#include "../../src/scram.h"
#include "../../src/sql.h"

/* ---- a growable string ------------------------------------------------------------------------------------- */

typedef struct sb {
    char *p;
    size_t n, cap;
} sb;

static void sb_put(sb *b, const char *s, size_t n)
{
    if (b->n + n + 1 > b->cap) {
        size_t c = b->cap ? b->cap * 2 : 256;
        while (c < b->n + n + 1) c *= 2;
        char *q = realloc(b->p, c);
        if (!q) {
            perror("oracle: realloc");
            exit(3);
        }
        b->p = q;
        b->cap = c;
    }
    memcpy(b->p + b->n, s, n);
    b->n += n;
    b->p[b->n] = 0;
}

static void sb_str(sb *b, const char *s) { sb_put(b, s, strlen(s)); }

__attribute__((format(printf, 2, 3))) static void sb_printf(sb *b, const char *fmt, ...)
{
    char tmp[512];
    va_list ap;
    va_start(ap, fmt);
    int k = vsnprintf(tmp, sizeof tmp, fmt, ap);
    va_end(ap);
    if (k < 0 || k >= (int)sizeof tmp) {
        fprintf(stderr, "oracle: a printed piece too long\n");
        exit(3);
    }
    sb_put(b, tmp, (size_t)k);
}

static void sb_reset(sb *b)
{
    b->n = 0;
    if (b->p) b->p[0] = 0;
}

/* ---- the schema, values, the generator ---------------------------------------------------------------------- */

/* P2, --tz: t.ts a TIMESTAMPTZ (PostgreSQL timestamptz, MySQL and MariaDB TIMESTAMP in a +00:00 session, SQL Server
 * DATETIMEOFFSET; SQLite's integers as ever), its values within MySQL's TIMESTAMP range, its literals written with
 * +00:00 (MariaDB's without), imagedb's and PostgreSQL's sessions in the seed's zone (g_tzname), every answer an instant */
static bool g_tz;
/* F3b, --date and --time: t.ts a DATE (whole days) or a TIME (a day's microseconds) in every dialect, by the same draws
 * (a day's or a time of day's part of the TIMESTAMP's draw); SQLite's integers (microseconds), as ever */
static int g_dt; /* 1 --date, 2 --time */
#define DAY_US 86400000000LL
static const char *g_tzname = "UTC";
enum { CT_INT, CT_DEC, CT_FLT, CT_TXT, CT_BOOL, CT_TS, CT_IV }; /* CT_IV: F3f, an INTERVAL's text as written */
enum { D_IMDB, D_SQLITE, D_PG, D_MY, D_MA, D_MS, ND };
static const char *const DNAME[ND] = {"imagedb", "sqlite", "pg", "mysql", "mariadb", "mssql"};

typedef struct colspec {
    const char *name;
    int t;
} colspec;

/* t: id, a group key, an integer, one of the INT64 extremes, DECIMAL(12,2), FLOAT64, TEXT, BOOL, TIMESTAMP; u: a
 * child of t by tid. Every column but id is nullable. */
static const colspec TC[] = {{"id", CT_INT}, {"g", CT_INT}, {"a", CT_INT}, {"x", CT_INT}, {"d", CT_DEC},
                             {"f", CT_FLT},  {"s", CT_TXT}, {"k", CT_BOOL}, {"ts", CT_TS}};
static const colspec UC[] = {{"id", CT_INT}, {"tid", CT_INT}, {"v", CT_INT}, {"s", CT_TXT}};
#define NT 9
#define NU 4
#define MAXC 9
static const colspec *cols(int tab) { return tab ? UC : TC; }
static int ncols(int tab) { return tab ? NU : NT; }
static const char *tname(int tab) { return tab ? "u" : "t"; }
/* P2 S7: a SELECT that reads the views vt and vu in t's and u's places (stmt.vfrom): each view is all of its table's
 * columns through a predicate drawn per seed (make_views), named by the table's own name as an alias, so the rest of
 * the statement is unchanged. src: a FROM item standing for the table; srcn: one an alias of its own follows */
static bool g_view;
static const char *src(int tab) { return g_view ? (tab ? "vu AS u" : "vt AS t") : tname(tab); }
static const char *srcn(int tab) { return g_view ? (tab ? "vu" : "vt") : tname(tab); }

typedef struct val {
    bool null;
    int64_t i; /* INT, DEC (scaled by 100), BOOL, TS (microseconds since 1970) */
    double f;
    char s[64];
} val;

static uint64_t g_rng;
static uint64_t rnd(void)
{
    g_rng ^= g_rng >> 12;
    g_rng ^= g_rng << 25;
    g_rng ^= g_rng >> 27;
    return g_rng * 0x2545F4914F6CDD1Dull;
}
static int64_t rr(int64_t lo, int64_t hi) { return lo + (int64_t)(rnd() % (uint64_t)(hi - lo + 1)); }
static bool chance(int pct) { return (int)(rnd() % 100) < pct; }

/* text: ASCII, Latin-1 letters, CJK, a 4-byte emoji, '-', '_' and an inner space; never a trailing space (SQL
 * Server's comparison pads one away), never a control byte */
static const char *const PIECES[] = {"a",  "b",  "z",          "A",          "Z",            "0",
                                     "9",  "\xc3\xa9", "\xc3\xbc", "\xc3\x9f", "\xe6\x97\xa5", "\xe2\x82\xac",
                                     "\xf0\x9f\x98\x80", "-", "_", "a b"};
#define NPIECES (sizeof PIECES / sizeof PIECES[0])

static void gen_text(char *out, size_t cap)
{
    size_t n = 0;
    int k = (int)rr(0, 5);
    out[0] = 0;
    for (int i = 0; i < k; i++) {
        const char *p = PIECES[rnd() % NPIECES];
        size_t l = strlen(p);
        if (n + l + 1 > cap) break;
        memcpy(out + n, p, l);
        n += l;
        out[n] = 0;
    }
}

static const int64_t EXTREMES[] = {INT64_MIN, INT64_MIN + 1, -1, 0, 1, INT64_MAX - 1, INT64_MAX};

/* a value for column c of table tab (not the key); null_pct of them NULL */
static void gen_val(int tab, int c, val *v, int null_pct)
{
    memset(v, 0, sizeof *v);
    if (c > 0 && chance(null_pct)) {
        v->null = true;
        return;
    }
    int t = cols(tab)[c].t;
    const char *n = cols(tab)[c].name;
    switch (t) {
    case CT_INT:
        if (!strcmp(n, "g")) v->i = rr(0, 4);
        else if (!strcmp(n, "x")) v->i = chance(60) ? EXTREMES[rnd() % 7] : rr(-1000, 1000);
        else if (!strcmp(n, "v")) v->i = rr(-1000, 1000);
        else v->i = rr(-1000000, 1000000);
        break;
    case CT_DEC: v->i = rr(-1000000000, 1000000000); break; /* |d| < 10^7: DECIMAL(12,2), sums stay exact */
    case CT_FLT: v->f = (double)rr(-40000, 40000) / 4.0; break; /* dyadic: every summation order exact */
    case CT_TXT: gen_text(v->s, sizeof v->s); break;
    case CT_BOOL: v->i = rr(0, 1); break;
    case CT_TS: /* 1970 to 2099, in microseconds; --tz: within MySQL's TIMESTAMP (from 1970-01-01 00:00:01 to 2037), by the same draw */
        v->i = g_tz ? 1000000 + rr(0, 4102444799999999ll) % 2145916800000000ll : rr(0, 4102444799999999ll);
        if (g_dt == 1) v->i -= v->i % DAY_US; /* F3b: the draw's day (a draw is never negative) */
        if (g_dt == 2) v->i %= DAY_US;        /* its time of day */
        break;
    }
}

/* ---- statements ------------------------------------------------------------------------------------------------ */

enum { Q_SELECT, Q_INSERT, Q_UPDATE, Q_DELETE, Q_BEGIN, Q_COMMIT, Q_ROLLBACK };
enum { F_COL, F_COUNT_STAR, F_COUNT, F_SUM, F_MIN, F_MAX, F_AVG }; /* F_AVG: a tree's node only (1e) */
enum { OP_EQ, OP_NE, OP_LT, OP_LE, OP_GT, OP_GE, OP_BETWEEN, OP_ISNULL, OP_NOTNULL };
static const char *const OPS[] = {"=", "!=", "<", "<=", ">", ">="};

typedef struct item {
    int fn, tab, col;
    int ex; /* a tree (index + 1 into the statement's xe): fn, tab and col unused */
} item;

typedef struct pred {
    int tab, col, op;
    val a, b;
    int lx, ax, bx; /* a tree comparison: lx op ax (BETWEEN ax AND bx; IS NULL lx alone), else 0 */
    int bt;         /* a condition tree (1c: AND, OR, NOT over comparisons), else 0 */
} pred;

/* an expression's node (1b): imagedb's result type and scale kept with it, which every engine's answer is read as */
/* 1c: X_CMP, X_AND, X_OR, X_NOT conditions; X_PRED a plain predicate under one (the statement's xp[col]) */
/* P2 S1: X_FN a function (fn: XF_*, its arguments l, r, x3; a1, a2 its constants), X_CASE (WHEN l THEN r ELSE x3),
 * X_IN (l IN the X_LIST chain r: each its element l, the next r; fn 1: NOT IN), X_LIKE (l LIKE s ESCAPE '!'; fn 1:
 * NOT LIKE), X_CAST (l as ty, sc), X_TXT (the text s), X_NULL, X_VAL (a column's value: i, f, s by ty) */
enum { X_COL, X_INT, X_DEC, X_NEG, X_ADD, X_SUB, X_MUL, X_DIV, X_MOD, X_AGG, X_CMP, X_AND, X_OR, X_NOT, X_PRED,
       X_FN, X_CASE, X_IN, X_LIST, X_LIKE, X_CAST, X_TXT, X_NULL, X_VAL, X_SUBQ }; /* X_SUBQ (P2 S4): fn 0 IN's, 1 EXISTS, 2 a
                                                                          * value (agg i); tab, col; WHERE x3 */
typedef struct xnode {
    int op;
    int tab, col; /* X_COL */
    int64_t i;    /* X_INT; X_DEC scaled by 10^lscale */
    int lscale;
    int fn;       /* X_AGG: F_COUNT_STAR .. F_AVG, its operand l */
    int ty, sc;   /* the result's type and DECIMAL scale, by imagedb's rules (design.md, Expressions) */
    bool scaled;  /* X_DEC in a SET of d: SQLite's scaled integer (elsewhere a REAL: every literal there is dyadic) */
    int l, r;
    int x3;       /* X_CMP BETWEEN: the upper bound (fn: the comparison, OP_EQ .. OP_NOTNULL) */
    int64_t a1, a2; /* P2 S1: ROUND's places (-1: none), SUBSTR's start and length (-1: none) */
    int qual;     /* P2 S4b: an X_COL of a correlated subquery's table, by its alias ci (1), or of the statement
                   * around it, by its name (2); an X_SUBQ that is correlated (1: FROM its table AS ci) */
    double f;     /* X_VAL of a FLOAT64 */
    char s[136];  /* X_TXT, X_VAL of a TEXT, X_LIKE's pattern */
    bool dist;    /* P2 S2: X_AGG over its DISTINCT values (a FILTER (WHERE c): x3) */
} xnode;

typedef struct stmt {
    int kind, tab, join; /* join: 0 none, 1 INNER, 2 LEFT (t then u, on t.id = u.tid) */
    bool star;
    item it[8];
    int nit;
    pred pr[4];
    int npr;
    int gcol;  /* GROUP BY this column of t; -1: none */
    int limit; /* 0: none */
    val row[8][MAXC];
    int nrow;
    int scol[3];
    val sval[3];
    int nset;
    int sx[3];         /* a SET's tree (index + 1), else its value sval */
    xnode xe[512];     /* P2 S1: 512 (FNROOM keeps 120 free beyond every function form) */
    pred xp[8];        /* plain predicates under conditions (X_PRED): TEXT, TIMESTAMP, BOOL, DECIMAL against literals */
    int nxp;
    int nxe;
    unsigned skip;     /* engines this statement is not put to: a dialect computes it otherwise (a SELECT only) */
    bool ma_like;      /* MariaDB not put to it either: a column's LIKE its index range answers wrong (ma_like_ok) */
    int nord;          /* ORDER BY (1d): a key a column (col >= 0, of tab), a tree (ex) or an item's position (pos) */
    struct okey {
        int tab, col, ex, pos;
        bool desc, nf;
    } ord[3];
    bool distinct;
    int offset;        /* OFFSET n; 0: none (OFFSET 0 is never drawn) */
    int hv;            /* HAVING (1e): a condition's tree (index + 1), else 0 */
    bool fns;          /* P2 S1: it holds a function, CASE, CAST, IN, LIKE or || (counted when compared) */
    int gk[3], ngk;    /* P2 S2: GROUP BY these trees (gcol -1) */
    bool grp;          /* P2 S2's form (counted when compared) */
    int jx;            /* P2 S3: the join's other ON condition (a tree), else 0; join 3 RIGHT, 4 FULL, 5 CROSS */
    bool jkey2, jusing, jn3; /* ON's second key pair, t.s = u.s; USING (s) for ON; P2 S3's (counted when compared) */
    bool subq;         /* P2 S4: a subquery, a derived table or a CTE (counted when compared) */
    bool corr;         /* P2 S4b: a correlated subquery (counted when compared) */
    bool shadow;       /* P2 S19: a correlated subquery whose table takes the outer one's name (corr_add) */
    bool vfrom;        /* P2 S7: it reads the views vt and vu in t's and u's places (src) */
    bool lazy;         /* P2 S11: items over a SELECT that fails when it runs (counted when compared) */
    int narm, ncol;    /* P2 S5: a set operation's SELECTs (arm, armop[a] before arm a: 0 UNION, 1 UNION ALL, 2 INTERSECT,
                        * 3 EXCEPT) of ncol columns; its tail (stail: ORDER BY 1 [DESC] [LIMIT slim] [OFFSET soff]) */
    struct sarm {
        int tab, col[2];
        pred pr;
        bool has_pr;
    } arm[3];
    int armop[3];
    bool stail, sdesc;
    int slim, soff;
    int rec, rk;       /* P2 S5: WITH RECURSIVE: 1 a count to rk, 2 a walk from rstart along u; rall: UNION ALL */
    int64_t rstart;
    bool rall;
    bool win, wpart, wdesc, wdef, wtotal; /* P2 S6: a window statement (gen_wselect): its function wfn of column wcol,
                                        * NTILE's buckets or LAG's offset wk, its ROWS frame (wframe: wlo
                                        * PRECEDING, whi FOLLOWING; P2 S12: of the shape wkind, print_win) */
    int wfn, wcol, wk, wframe, wlo, whi, wkind;
    int dsel;          /* P2 S4: 1 FROM (SELECT dc FROM t [WHERE dpred]) AS x, 2 WITH x AS (...) SELECT ... FROM x */
    int dc[4], ndc;
    pred dpred;
    bool has_dpred;
    bool isel;         /* P2 S8: INSERT ... SELECT of tab's rows below 2^20 at keys + ikey; nic columns icol[] after id,
                        * else every column */
    long long ikey;
    int nic, icol[MAXC];
    int nret, ret[MAXC]; /* P2 S8: RETURNING these columns of tab (ret_ok: where the dialect has it) */
    int ups;           /* P2 S8: ON CONFLICT: 1 DO NOTHING, 2 (id) DO NOTHING, 3 (id) DO UPDATE SET usc[] = excluded's
                        * (or t's plus one where usinc), WHERE excluded.a > t.a where uswhere */
    int nus, usc[3];
    bool usinc[3], uswhere;
    bool ufrom;        /* P2 S8: UPDATE u SET ufc[] = t.uft[] FROM t WHERE t.id = u.tid [AND t.g = ufg], or DELETE FROM u
                        * USING t WHERE the same (SQLite: WHERE EXISTS): each u row one pair, t.id its parent's key */
    int nuf, ufc[2], uft[2], ufg;
    bool dupkey;       /* P2 S13: an INSERT whose rows hold a key that may exist, at any row */
    bool ufail;        /* P2 S13: UPDATE t SET g = ABS(x) % 5: refused by every engine where a row's x is INT64_MIN */
} stmt;

static int64_t g_next_id;          /* the next new key of t, of u */
static int64_t g_tids[4096];       /* keys of t inserted (some may be gone) */
static int g_ntids;
static int g_nisel; /* P2 S8: this seed's INSERT ... SELECTs: the n-th copies at keys + n << 20 */
static long g_ups_compared; /* P2 S8: ON CONFLICT's statements compared */
static long g_ufrom_compared; /* P2 S8: UPDATE ... FROM and DELETE ... USING compared */
static long g_prep_compared; /* P2 S9: SELECTs imagedb ran prepared, compared */
/* P2 S13: writes imagedb ran prepared, compared; of the prepared, those run with their values as API parameters and
 * those with a NULL among them; writes that may fail part way, compared and refused by both */
static long g_prepw_compared, g_prep_api, g_prep_null, g_prep_runs;
static long g_prep_retyped; /* N1b: API parameters passed as another type by their value (par_value) */
static bool g_retype;        /* N1b: this run's column-bound API parameters retyped (a quarter of the runs) */
static long g_dup_compared, g_dup_refused, g_ufail_compared, g_ufail_refused;
static bool g_prep_last_api, g_prep_last_null; /* the last prepared run's: API parameters, a NULL among its values */

/* values the tables hold (inserted or set, some since gone): a predicate drawn from them matches rows, where a random
 * one mostly matches none or all */
#define NSAMP 64
static val g_samp[2][MAXC][NSAMP];
static int g_nsamp[2][MAXC];

static void sample(int tab, int c, const val *v)
{
    if (v->null) return;
    int *n = &g_nsamp[tab][c];
    if (*n < NSAMP) g_samp[tab][c][(*n)++] = *v;
    else g_samp[tab][c][rnd() % NSAMP] = *v;
}

static void pred_val(int tab, int col, val *v)
{
    gen_val(tab, col, v, 0); /* a comparison with NULL is refused by imagedb: never generated */
    if (col == 0 && tab == 0 && g_ntids && chance(70)) v->i = g_tids[rnd() % (uint64_t)g_ntids];
    else if (g_nsamp[tab][col] && chance(50)) *v = g_samp[tab][col][rnd() % (uint64_t)g_nsamp[tab][col]];
}

/* a predicate on this column: IS [NOT] NULL, BETWEEN, or a comparison (BOOL: = and != only) */
static void gen_pred_on(int tab, int col, pred *p)
{
    memset(p, 0, sizeof *p);
    p->tab = tab;
    p->col = col;
    int t = cols(tab)[col].t;
    int r = (int)(rnd() % 100);
    if (r < 12) p->op = chance(50) ? OP_ISNULL : OP_NOTNULL;
    else if (r < 24 && t != CT_BOOL) p->op = OP_BETWEEN;
    else p->op = t == CT_BOOL ? (int)rr(OP_EQ, OP_NE) : (int)rr(OP_EQ, OP_GE);
    if (p->op == OP_ISNULL || p->op == OP_NOTNULL) return;
    pred_val(tab, col, &p->a);
    if (p->op == OP_BETWEEN) {
        pred_val(tab, col, &p->b);
        if (t == CT_FLT ? p->b.f < p->a.f : t == CT_TXT ? strcmp(p->b.s, p->a.s) < 0 : p->b.i < p->a.i) {
            val tmp = p->a;
            p->a = p->b;
            p->b = tmp;
        }
    }
}

/* half the time on a key or an indexed column (t: id, g, a, s, ts; u: id, tid), where imagedb's paths differ */
static void gen_pred(int tab, pred *p)
{
    static const int TIDX[] = {0, 1, 2, 6, 8};
    int col = chance(50) ? (tab ? (int)rr(0, 1) : TIDX[rnd() % 5]) : (int)(rnd() % (uint64_t)ncols(tab));
    gen_pred_on(tab, col, p);
}

static bool g_expr = true; /* --no-expr: 1a's generator, draw for draw */
static bool g_fns = true;  /* --no-fns: the generator before P2 S1, draw for draw */
static bool g_views = true; /* --no-views: the generator before P2 S7's views, draw for draw */
static unsigned long g_explain_chain; /* N (s91): EXPLAIN refused for a chain (slice 1): skipped, counted */
static bool g_ckey; /* P2 F4, --ckey: u's key is (tid, id), every dialect's; ids stay unique, tid never NULL or SET */
static bool g_alter; /* P2 F1, --alter: t's last five columns added after its first rows and zz dropped (alter_add) */
static bool g_defaults; /* F2a, --defaults: t's g, x and s with constant DEFAULTs in every dialect (ddl_defaults), which
                         * INSERT ... SELECT's column lists leaving them out write; the generator draw for draw */
static bool g_fk;    /* F2b-2, --fk: u.tid REFERENCES t (id) in every dialect, ON DELETE by seed (g_fk_act: NO ACTION, CASCADE,
                        * SET NULL where tid is nullable), a table constraint (MySQL ignores a column's REFERENCES); SQLite's
                        * PRAGMA foreign_keys = ON; u's tids from t's nine times in ten */
static int g_fk_act;
static bool g_fill; /* run_seed's first rows: under --fk every tid a live t id (a refused batch of 8 would thin u) */
static unsigned long g_fk_seeds[3];
static bool g_gen; /* F2c, --generated: u given w GENERATED ALWAYS AS (v + tid) STORED in every dialect (ddl_gen): every write to u
                     * names its columns, SELECT * of u lists them, and u's state compares w (check_gen) */
static bool g_checks; /* F2b-1, --checks: t with two CHECKs in every dialect (ddl_checks): writes some rows fail, refused whole by
                       * every engine, the states compared after each; the generator draw for draw */
/* A seed names the same statements only within one stage: each P2 stage (S1 to S4) adds forms to the default
 * generator's draws, so seed N's statements differ from the stage before's (a mismatch is reproduced on its own
 * build); --no-fns and --no-expr reproduce the generators before P2 S1 and before 1a. */
static bool g_in_txn;      /* generating a transaction's statements: no tree that may fail (PostgreSQL aborts the
                            * whole transaction at an error) */
static bool g_corr_ok;     /* P2 S4b: generating a SELECT's WHERE, where a subquery may be correlated */
#define TY(t, s) ((t) | ((s) << 8)) /* a column's type, a DECIMAL's scale with it */
#define TYT(ty) ((ty) & 0xff)
#define TYS(ty) ((ty) >> 8)
#define XN(q, k) (&(q)->xe[(k) - 1])
/* the reserves of the forms before P2 S1 are against 192 nodes, the array's size then, so --no-fns draws as before */
#define XROOM(q) ((q)->nxe + 24 <= 192) /* a tree comparison: at most ~18 */
#define XCOND_ROOM(q) ((q)->nxe + 60 <= 192)
#define FNROOM(q) ((q)->nxe + 120 <= (int)(sizeof (q)->xe / sizeof (q)->xe[0])) /* P2 S1: a form at most ~25 */
enum { XF_ABS = 1, XF_SIGN, XF_ROUND, XF_CEIL, XF_FLOOR, XF_MOD, XF_LENGTH, XF_SUBSTR, XF_TRIM, XF_LTRIM, XF_RTRIM,
       XF_POSITION, XF_COALESCE, XF_NULLIF, XF_LOWER, XF_UPPER, XF_REPLACE, XF_CONCAT };
static int gen_fint(stmt *q, int depth, bool fail);
static int gen_fdec(stmt *q, int depth, bool fail);
static int gen_fflt(stmt *q, int depth);
static int gen_fcmp(stmt *q);
static int gen_xtxt(stmt *q, int depth);
static int gen_ftagg(stmt *q);
static int gen_jcond(stmt *q);
static void fn_mark(stmt *q, int k);
static bool txt_computed(const stmt *q, int k);
static int gen_xcond(stmt *q, int depth, bool dml);
static void gen_xpred(stmt *q, pred *p, bool dml);
static void gen_order(stmt *q, bool window, bool distinct_ok);
static bool x_const(const stmt *q, int k);
static void xmark_pred(stmt *q, const pred *p);

static int gen_subq_cond(stmt *q); /* P2 S4 */
static void xmark(stmt *q, int k);

static void gen_preds(stmt *q, int max, bool two_tables)
{
    q->npr = (int)rr(0, max);
    for (int i = 0; i < q->npr; i++) {
        if (g_fns && q->kind == Q_SELECT && FNROOM(q) && chance(10)) { /* P2 S4, S4b: a subquery condition, maybe correlated */
            memset(&q->pr[i], 0, sizeof q->pr[i]);
            g_corr_ok = true;
            q->pr[i].bt = gen_subq_cond(q);
            g_corr_ok = false;
            xmark(q, q->pr[i].bt);
            continue;
        }
        if (g_expr && XROOM(q) && chance(15)) { /* a comparison of trees (DML: what SQLite computes alike) */
            gen_xpred(q, &q->pr[i], q->kind != Q_SELECT);
            if (q->kind == Q_SELECT) xmark_pred(q, &q->pr[i]);
        } else if (g_expr && XCOND_ROOM(q) && chance(14)) { /* 1c: AND, OR, NOT (DML: what SQLite computes alike) */
            memset(&q->pr[i], 0, sizeof q->pr[i]);
            g_corr_ok = q->kind == Q_SELECT; /* P2 S4b: WHERE */
            q->pr[i].bt = gen_xcond(q, 2, q->kind != Q_SELECT);
            g_corr_ok = false;
            if (q->kind == Q_SELECT) xmark(q, q->pr[i].bt);
        } else {
            gen_pred(two_tables && chance(40) ? 1 : q->tab, &q->pr[i]);
        }
    }
}

/* ---- expressions (1b): typed trees, imagedb's result type at every node ----------------------------------------- *
 * Where a row's value may make an operation fail (a zero divisor, an overflow), engines differ in when they evaluate:
 * PostgreSQL computes a SELECT list before it sorts for LIMIT, and any engine may test WHERE's conditions in another
 * order. So a tree that may fail stands only in a SELECT list without LIMIT and in an aggregate's argument (every
 * engine computes it on every row); WHERE's trees and SET's never fail (no INT64 extremes, divisors nonzero
 * literals, multipliers small). FLOAT64 trees stay dyadic (no division but by 2 or 4) so every engine prints them
 * exactly; SQLite computes DECIMAL as the scaled integer this oracle stores, so a SELECT with DECIMAL arithmetic is
 * not put to it, and a DECIMAL quotient is not put to SQL Server (its scale shrinks past 38 digits of precision). */



static int xnew(stmt *q, int op, int l, int r)
{
    if (q->nxe >= (int)(sizeof q->xe / sizeof q->xe[0])) { /* the callers' reserves keep it unreached: never silently */
        fprintf(stderr, "oracle: a statement's expression nodes ran out (a reserve too small)\n");
        exit(3);
    }
    xnode *n = &q->xe[q->nxe++];
    memset(n, 0, sizeof *n);
    n->op = op;
    n->l = l;
    n->r = r;
    if (op == X_NEG) {
        n->ty = XN(q, l)->ty;
        n->sc = XN(q, l)->sc;
    } else if (op >= X_ADD && op <= X_MOD) {
        const xnode *a = XN(q, l), *b = XN(q, r);
        int s1 = a->ty == CT_DEC ? a->sc : 0, s2 = b->ty == CT_DEC ? b->sc : 0, big = s1 > s2 ? s1 : s2;
        if (a->ty == CT_FLT || b->ty == CT_FLT) n->ty = CT_FLT;
        else if (a->ty == CT_INT && b->ty == CT_INT) n->ty = CT_INT;
        else {
            n->ty = CT_DEC;
            n->sc = op == X_MUL ? s1 + s2 : op == X_DIV ? big + 6 : big;
        }
    }
    return q->nxe;
}

static int xlit_int(stmt *q, int64_t v)
{
    int k = xnew(q, X_INT, 0, 0);
    XN(q, k)->i = v;
    XN(q, k)->ty = CT_INT;
    return k;
}

static int xlit_dec(stmt *q, int64_t v, int lscale)
{
    int k = xnew(q, X_DEC, 0, 0);
    XN(q, k)->i = v;
    XN(q, k)->lscale = lscale;
    XN(q, k)->ty = CT_DEC;
    XN(q, k)->sc = lscale;
    return k;
}

static int xcol(stmt *q, int tab, int col)
{
    int k = xnew(q, X_COL, 0, 0);
    xnode *n = XN(q, k);
    n->tab = tab;
    n->col = col;
    n->ty = cols(tab)[col].t;
    n->sc = n->ty == CT_DEC ? 2 : 0;
    return k;
}

/* the tree reads a column (else it is a constant, which an engine may compute before any row) */
static bool has_col(const stmt *q, int k)
{
    if (!k) return false;
    const xnode *n = XN(q, k);
    return n->op == X_COL || has_col(q, n->l) || has_col(q, n->r) || has_col(q, n->x3);
}

static int64_t nonzero(int64_t lo, int64_t hi)
{
    int64_t v = rr(lo, hi);
    return v ? v : 1;
}

/* an INT64 tree over the statement's tables (join: t's and u's): fail lets x (the INT64 extremes) in, any divisor */
static int gen_xint(stmt *q, int depth, bool fail)
{
    if (depth <= 0 || chance(35)) {
        if (chance(55)) {
            int tab = q->join ? (chance(40) ? 1 : 0) : q->tab;
            int col = tab ? (int)rr(0, 2) : fail && chance(30) ? 3 : (int)rr(0, 2); /* u: id, tid, v; t: id, g, a, x */
            return xcol(q, tab, col);
        }
        return xlit_int(q, chance(80) ? rr(-20, 20) : rr(-1000000, 1000000));
    }
    if (g_fns && q->kind == Q_SELECT && FNROOM(q) && chance(14)) return gen_fint(q, depth, fail); /* P2 S1 */
    int r = (int)rr(0, 99);
    if (r < 10) return xnew(q, X_NEG, gen_xint(q, depth - 1, fail), 0);
    int op = r < 40 ? X_ADD : r < 60 ? X_SUB : r < 80 ? X_MUL : r < 90 ? X_DIV : X_MOD;
    int l = gen_xint(q, depth - 1, fail), rt;
    if (op == X_MUL && !fail) rt = xlit_int(q, rr(-10, 10)); /* growth bounded */
    else if ((op == X_DIV || op == X_MOD) && !fail) rt = xlit_int(q, nonzero(-9, 9));
    else rt = gen_xint(q, depth - 1, fail);
    if ((op == X_DIV || op == X_MOD) && !has_col(q, rt)) /* a constant divisor: PostgreSQL folds it when planning, so a
                                                         * zero one fails there without a row; never zero then */
        rt = xlit_int(q, nonzero(-9, 9));
    return xnew(q, op, l, rt);
}

/* a DECIMAL tree: d, literals at scale 1 or 2, INT64 operands promoted; products' scales at most 6 */
static int gen_xdec(stmt *q, int depth, bool fail)
{
    if (depth <= 0 || chance(35)) {
        if ((q->tab == 0 || q->join) && chance(55)) return xcol(q, 0, 4);
        if (chance(20)) return gen_xint(q, 0, false);
        int s = (int)rr(1, 2);
        return xlit_dec(q, rr(-999, 999), s);
    }
    if (g_fns && q->kind == Q_SELECT && FNROOM(q) && chance(14)) return gen_fdec(q, depth, fail); /* P2 S1 */
    int r = (int)rr(0, 99);
    if (r < 8) return xnew(q, X_NEG, gen_xdec(q, depth - 1, fail), 0);
    int op = r < 38 ? X_ADD : r < 58 ? X_SUB : r < 80 ? X_MUL : r < 92 ? X_DIV : X_MOD;
    int l = gen_xdec(q, depth - 1, fail), rt;
    if ((op == X_DIV || op == X_MOD) && !fail) rt = chance(50) ? xlit_dec(q, nonzero(-999, 999), 2) : xlit_int(q, nonzero(-9, 9));
    else rt = gen_xdec(q, depth - 1, fail);
    if ((op == X_DIV || op == X_MOD) && !has_col(q, rt)) rt = xlit_dec(q, nonzero(-999, 999), 2);
    const xnode *a = XN(q, l), *b = XN(q, rt);
    if (op == X_MUL && (a->ty == CT_DEC ? a->sc : 0) + (b->ty == CT_DEC ? b->sc : 0) > 6) op = X_ADD;
    return xnew(q, op, l, rt);
}

/* a FLOAT64 tree that stays dyadic: f, a (exact in a double), small integers and quarters; / only by 2 or 4 */
static int gen_xflt(stmt *q, int depth)
{
    if (depth <= 0 || chance(30)) {
        int r = (int)rr(0, 99);
        if ((q->tab == 0 || q->join) && r < 55) return xcol(q, 0, 5);
        if ((q->tab == 0 || q->join) && r < 65) return xcol(q, 0, 2);
        if (r < 82) return xlit_int(q, rr(-8, 8));
        static const int64_t Q[] = {25, 50, 75, 125, 250, -25, -50, -75, -125, -250};
        return xlit_dec(q, Q[rnd() % 10], 2);
    }
    if (g_fns && q->kind == Q_SELECT && FNROOM(q) && chance(14)) return gen_fflt(q, depth); /* P2 S1 */
    int r = (int)rr(0, 99);
    if (r < 10) return xnew(q, X_NEG, gen_xflt(q, depth - 1), 0);
    if (r < 25) return xnew(q, X_DIV, gen_xflt(q, depth - 1), xlit_int(q, chance(50) ? 2 : 4));
    int op = r < 55 ? X_ADD : r < 80 ? X_SUB : X_MUL;
    return xnew(q, op, gen_xflt(q, depth - 1), gen_xflt(q, depth - 1));
}

/* a tree of one of the three types */
static int gen_xany(stmt *q, int depth, bool fail)
{
    int r = (int)rr(0, 99);
    return r < 45 ? gen_xint(q, depth, fail) : r < 75 ? gen_xdec(q, depth, fail) : gen_xflt(q, depth);
}

/* SQLite computes DECIMAL as its scaled integer, and DECIMAL in a FLOAT64 expression as REAL: a tree it computes as
 * imagedb does has no DECIMAL-typed node but a literal under a FLOAT64 one */
static bool lite_ok(const stmt *q, int k, bool under_flt)
{
    if (!k) return true;
    const xnode *n = XN(q, k);
    if (n->op == X_IN && XN(q, n->l)->op == X_COL && XN(q, n->l)->ty == CT_DEC) return true; /* P2 S1: d IN (values):
                                                                                           * its scaled integers */
    if (n->op == X_AGG && n->fn != F_AVG && n->l && XN(q, n->l)->op == X_COL) /* P2 S2: COUNT, SUM, MIN, MAX of a bare
                                                                              * column: d's its scaled integers */
        return lite_ok(q, n->x3, false);
    if (n->ty == CT_DEC && !(n->op == X_DEC && under_flt)) return false;
    return lite_ok(q, n->l, n->ty == CT_FLT) && lite_ok(q, n->r, n->ty == CT_FLT) && lite_ok(q, n->x3, n->ty == CT_FLT);
}

/* the tree holds a SUM of a DECIMAL */
static bool dec_sum(const stmt *q, int k)
{
    if (!k) return false;
    const xnode *n = XN(q, k);
    if (n->op == X_AGG && n->fn == F_SUM && n->ty == CT_DEC) return true;
    return dec_sum(q, n->l) || dec_sum(q, n->r) || dec_sum(q, n->x3);
}

/* SQL Server keeps a DECIMAL within 38 digits by shrinking its scale (rounding): no DECIMAL quotient or remainder (its
 * division's scale is max(6, s1 + p2 + 1), past 38 shrunk), and no DECIMAL arithmetic over a SUM (decimal(38, s)) */
static bool ms_ok(const stmt *q, int k)
{
    if (!k) return true;
    const xnode *n = XN(q, k);
    if (n->ty == CT_DEC && (n->op == X_DIV || n->op == X_MOD || (n->op == X_FN && n->fn == XF_MOD))) return false;
    if (n->op == X_AGG && n->fn == F_AVG && n->ty == CT_DEC) return false; /* its AVG: an INT64's an INT64, a
                                                                          * DECIMAL's at max(s, 6) places */
    if (n->ty == CT_DEC && n->op >= X_ADD && n->op <= X_MOD && (dec_sum(q, n->l) || dec_sum(q, n->r))) return false;
    return ms_ok(q, n->l) && ms_ok(q, n->r) && ms_ok(q, n->x3);
}

/* MariaDB 12.3.3: a LIKE whose pattern begins with literal characters and has a wildcard after them is answered, through
 * an index on its column, by a range that drops every value whose character after those literals is past U+FFFF: 'a😀',
 * 'a😀b' and 'a𐀀' for 'a%', 'ab😀c' for 'ab%', 'a😀' for 'a_', 'a%😀' for 'a!%%', 'ß😀' for 'ß%', '😀😀' for '😀%' ('a' then
 * U+FFFF kept; a leading wildcard, NOT LIKE and a pattern without one answered alike with the index and without it;
 * reproduced alone, 2026-11-07, from seed 90 of P2 S7's five-engine run, where
 * PostgreSQL, MySQL, SQL Server and SQLite answered as imagedb). A pattern's ! escapes its next character */
static bool ma_like_ok(const char *pat)
{
    if (pat[0] == '%' || pat[0] == '_') return true; /* no literal prefix: no range */
    for (const char *p = pat; *p; p++) {
        if (*p == '!') { /* the next character a literal */
            if (!*++p) break;
            continue;
        }
        if (*p == '%' || *p == '_') return false;
    }
    return true; /* no wildcard: an equality */
}

/* whether tree k holds a LIKE of a bare column ma_like_ok refuses: anywhere, WHERE's, an item's, a subquery's (x3) */
static bool ma_like_tree(const stmt *q, int k)
{
    if (!k) return false;
    const xnode *n = XN(q, k);
    if (n->op == X_LIKE && XN(q, n->l)->op == X_COL && !ma_like_ok(n->s)) return true;
    return ma_like_tree(q, n->l) || ma_like_tree(q, n->r) || ma_like_tree(q, n->x3); /* height-bounded */
}

/* F3a: an integer column's width in bits (t.g SMALLINT, u.v INTEGER, every other BIGINT) */
static int int_bits(int tab, int col) { return !tab && col == 1 ? 16 : tab && col == 2 ? 32 : 64; }

/* MariaDB 12.3.3: a DECIMAL remainder of a negative value is -0.00, which compares below 0 and unequal to it
 * (-5.37 % 0.01 < 0 is true; reproduced alone, 2026-11-04; its * 0 and negation give 0.00): no DECIMAL % for it.
 * And (D6, 2026-11-08) a column x [NOT] IN (SELECT y ...) whose value is past the range of y's narrower column ignores
 * a NULL among y's values: IN is false and NOT IN true where both are NULL (v = 100000 against a SMALLINT g holding a
 * NULL, with and without an index; a literal 100000 and an INT y are right; reproduced alone): no IN of a subquery
 * over a narrower column for it, unless x is a column at most that wide */
static bool ma_ok(const stmt *q, int k)
{
    if (!k) return true;
    const xnode *n = XN(q, k);
    if (n->ty == CT_DEC && (n->op == X_MOD || (n->op == X_FN && n->fn == XF_MOD))) return false;
    if (n->op == X_IN && n->r && XN(q, n->r)->op == X_SUBQ && XN(q, n->r)->ty == CT_INT) {
        const xnode *s = XN(q, n->r), *x = XN(q, n->l);
        int w = int_bits(s->tab, s->col);
        if (w < 64 && !(x->op == X_COL && x->ty == CT_INT && int_bits(x->tab, x->col) <= w)) return false;
    }
    return ma_ok(q, n->l) && ma_ok(q, n->r) && ma_ok(q, n->x3);
}

/* MySQL 8.4.13: a BIGINT column compared with a constant DECIMAL expression through its index matches the expression
 * rounded to an integer (tid = ((8.14) + (-6.45)) finds tid 2; with the index ignored, or the literal 1.69, nothing;
 * reproduced alone, 2026-11-04): no comparison of a bare INT64 column with a constant
 * tree that is not an INT64 or a plain literal for it, either way round */
static bool my_pair_ok(const stmt *q, int c, int o)
{
    if (!c || !o) return true;
    const xnode *x = XN(q, c), *y = XN(q, o);
    return !(x->op == X_COL && x->ty == CT_INT && x_const(q, o) && y->ty != CT_INT && y->op != X_DEC);
}

static bool my_ok(const stmt *q, int k)
{
    if (!k) return true;
    const xnode *n = XN(q, k);
    if (n->op == X_CMP && (!my_pair_ok(q, n->l, n->r) || !my_pair_ok(q, n->r, n->l) || !my_pair_ok(q, n->l, n->x3) ||
                           !my_pair_ok(q, n->x3, n->l)))
        return false;
    return my_ok(q, n->l) && my_ok(q, n->r) && my_ok(q, n->x3);
}

/* a tree put to engines: the SELECT's skip mask follows it */
static void xmark(stmt *q, int k)
{
    if (!lite_ok(q, k, false)) q->skip |= 1u << D_SQLITE;
    if (!ms_ok(q, k)) q->skip |= 1u << D_MS;
    if (!ma_ok(q, k)) q->skip |= 1u << D_MA;
    if (ma_like_tree(q, k)) q->ma_like = true; /* its own mask: counted where it alone keeps MariaDB out */
    if (!my_ok(q, k)) q->skip |= 1u << D_MY;
    fn_mark(q, k); /* P2 S1 */
}

/* a tree predicate put to engines: its trees, and its own comparison (MySQL's index defect, my_pair_ok) */
static void xmark_pred(stmt *q, const pred *p)
{
    xmark(q, p->lx);
    xmark(q, p->ax);
    xmark(q, p->bx);
    if (!my_pair_ok(q, p->lx, p->ax) || !my_pair_ok(q, p->ax, p->lx) || !my_pair_ok(q, p->lx, p->bx) ||
        !my_pair_ok(q, p->bx, p->lx))
        q->skip |= 1u << D_MY;
}

/* an aggregate of a tree: SUM's and AVG's of INT64, DECIMAL or FLOAT64; MIN, MAX, COUNT of any. AVG (1e) is SUM /
 * COUNT at six places past an INT64's or a DECIMAL's scale, a FLOAT64's a FLOAT64 */
static int gen_xagg(stmt *q, bool fail)
{
    int fn = (int)rr(F_COUNT_STAR, F_AVG);
    if (fn == F_COUNT_STAR) {
        int k = xnew(q, X_AGG, 0, 0);
        XN(q, k)->fn = fn;
        XN(q, k)->ty = CT_INT;
        return k;
    }
    int a = gen_xany(q, 1, fail && fn != F_SUM); /* a SUM of x would leave INT64 in SQL Server (bigint) */
    if (fn == F_SUM && XN(q, a)->ty == CT_INT && XN(q, a)->op == X_COL && XN(q, a)->col == 3 && XN(q, a)->tab == 0)
        a = xcol(q, 0, 2);
    int k = xnew(q, X_AGG, a, 0);
    xnode *n = XN(q, k);
    n->fn = fn;
    n->ty = fn == F_COUNT ? CT_INT : XN(q, a)->ty;
    n->sc = fn == F_COUNT ? 0 : XN(q, a)->sc;
    if (fn == F_AVG && n->ty != CT_FLT) {
        n->sc = (n->ty == CT_DEC ? n->sc : 0) + 6;
        n->ty = CT_DEC;
    }
    return k;
}

/* a tree of aggregates: one or two, combined with small literals (SUM(a) / COUNT(*), MAX(e) - MIN(e), SUM(d) * 2) */
static int gen_xaggtree(stmt *q, bool fail)
{
    int l = gen_xagg(q, fail);
    int r = (int)rr(0, 99);
    if (r < 30) return l;
    if (r < 55) {
        int b = gen_xagg(q, fail);
        const xnode *x = XN(q, l), *y = XN(q, b);
        bool num = (x->ty == CT_INT || x->ty == CT_DEC) && (y->ty == CT_INT || y->ty == CT_DEC);
        bool flt = x->ty == CT_FLT && (y->ty == CT_FLT || y->ty == CT_INT);
        if (!num && !flt) return l;
        /* a FLOAT64's / stays out (not dyadic); one by an aggregate only where a failure is welcome (COUNT(*) is 0
         * over no row) */
        int op = flt ? (chance(50) ? X_ADD : X_SUB) : (int)rr(X_ADD, fail ? X_DIV : X_MUL);
        return xnew(q, op, l, b);
    }
    const xnode *x = XN(q, l);
    if (x->ty != CT_INT && x->ty != CT_DEC && x->ty != CT_FLT) return l;
    int op = x->ty == CT_FLT ? (chance(50) ? X_ADD : X_MUL) : (int)rr(X_ADD, X_MOD);
    int lit = op == X_DIV || op == X_MOD ? xlit_int(q, nonzero(1, 9)) : xlit_int(q, rr(-5, 5));
    return xnew(q, op, l, lit);
}

/* a WHERE condition between trees that never fail: comparable types (two numbers) */
static void gen_xpred(stmt *q, pred *p, bool dml)
{
    memset(p, 0, sizeof *p);
    int t1 = dml ? (chance(60) ? CT_INT : CT_FLT) : (int)rr(0, 2); /* DML: what SQLite computes as the others do */
    p->lx = t1 == CT_INT ? gen_xint(q, 2, false) : t1 == CT_DEC ? gen_xdec(q, 2, false) : gen_xflt(q, 2);
    int r = (int)rr(0, 99);
    if (r < 10) {
        p->op = chance(50) ? OP_ISNULL : OP_NOTNULL;
        return;
    }
    int t2 = dml ? t1 : (int)rr(0, 2);
    p->op = r < 22 ? OP_BETWEEN : (int)rr(OP_EQ, OP_GE);
    p->ax = t2 == CT_INT ? gen_xint(q, 1, false) : t2 == CT_DEC ? gen_xdec(q, 1, false) : gen_xflt(q, 1);
    if (p->op == OP_BETWEEN) p->bx = t2 == CT_INT ? gen_xint(q, 1, false) : t2 == CT_DEC ? gen_xdec(q, 1, false) : gen_xflt(q, 1);
}

/* ---- conditions (1c): AND, OR, NOT over comparisons that never fail ----------------------------------------------- */

static int xbool(stmt *q, int op, int l, int r)
{
    int k = xnew(q, op, l, r);
    XN(q, k)->ty = CT_BOOL;
    return k;
}

/* ---- P2 S1: functions, CASE, CAST, IN, LIKE and || ----------------------------------------------------------------- *
 * Drawn in SELECTs only (a dialect that computes one otherwise is skipped there, where a DML statement is put to every
 * engine), never under --no-fns (the generator before them, draw for draw), each form only within FNROOM: its children
 * one level shallower, a CASE's condition a column's (gen_fcond), so a form holds at most ~25 nodes. Definitions pinned
 * to what the engines agree on (docs/plan-p2.md, S1): SUBSTR from 1; a needle and REPLACE's pattern never empty; LIKE
 * always with ESCAPE '!' and never '['; ROUND of a FLOAT64, LOWER and UPPER compared with SQLite alone (fn_mark: the
 * servers round a double's half to even, and map case past ASCII); a CAST to INT64 only of an integral value; no
 * FLOAT64 cast to TEXT (SQLite writes 3.0); a CASE's or COALESCE's FLOAT64 branches each a FLOAT64 (imagedb converts
 * no value). A computed TEXT is printed under the column's binary collation (put_x: a constant one would be ordered by
 * the server's default), and compared nowhere in SQL Server (its = pads a trailing space away). */

static int xfn(stmt *q, int fn, int l, int r, int ty, int sc)
{
    int k = xnew(q, X_FN, l, r);
    xnode *n = XN(q, k);
    n->fn = fn;
    n->ty = ty;
    n->sc = sc;
    n->a1 = n->a2 = -1;
    q->fns = true;
    return k;
}

static int xtxt(stmt *q, const char *s)
{
    int k = xnew(q, X_TXT, 0, 0);
    snprintf(XN(q, k)->s, sizeof XN(q, k)->s, "%s", s);
    XN(q, k)->ty = CT_TXT;
    return k;
}

static int xcast(stmt *q, int l, int ty, int sc)
{
    int k = xnew(q, X_CAST, l, 0);
    XN(q, k)->ty = ty;
    XN(q, k)->sc = sc;
    q->fns = true;
    return k;
}

/* a CASE's or COALESCE's branches unified as imagedb does (INT64 and DECIMAL: a DECIMAL at the larger scale) */
static void unify2(const xnode *a, const xnode *b, int *ty, int *sc)
{
    *ty = a->ty == b->ty ? a->ty : CT_DEC;
    *sc = (a->ty == CT_DEC ? a->sc : 0) > (b->ty == CT_DEC ? b->sc : 0) ? (a->ty == CT_DEC ? a->sc : 0)
                                                                         : (b->ty == CT_DEC ? b->sc : 0);
    if (*ty != CT_DEC) *sc = 0;
}

static int as_flt(stmt *q, int k) { return XN(q, k)->ty == CT_FLT ? k : xcast(q, k, CT_FLT, 0); }

/* a CASE's condition: a column's plain predicate, or an INT64 column or literal against a literal (no tree: FNROOM) */
static int gen_fcond(stmt *q)
{
    if (q->nxp < (int)(sizeof q->xp / sizeof q->xp[0]) && chance(50)) {
        gen_pred(q->join && chance(40) ? 1 : q->tab, &q->xp[q->nxp]);
        int k = xbool(q, X_PRED, 0, 0);
        XN(q, k)->col = q->nxp++;
        return k;
    }
    int c = gen_xint(q, 0, false);
    int k = xbool(q, X_CMP, c, xlit_int(q, rr(-20, 20)));
    XN(q, k)->fn = (int)rr(OP_EQ, OP_GE);
    return k;
}

static int xcase(stmt *q, int then, int els)
{
    int k = xnew(q, X_CASE, gen_fcond(q), then);
    xnode *n = XN(q, k);
    n->x3 = els;
    if (els) unify2(XN(q, then), XN(q, els), &n->ty, &n->sc);
    else n->ty = XN(q, then)->ty, n->sc = XN(q, then)->sc;
    q->fns = true;
    return k;
}

/* a TEXT tree: s (t's or u's), a literal or an INT64 cast; SUBSTR, TRIM, LTRIM, RTRIM, LOWER, UPPER, REPLACE, ||,
 * COALESCE, NULLIF and CASE over them */
static int gen_xtxt(stmt *q, int depth)
{
    if (depth <= 0 || chance(30)) {
        int r = (int)rr(0, 99);
        if (r < 60) {
            int tab = q->join ? (chance(40) ? 1 : 0) : q->tab;
            return xcol(q, tab, tab ? 3 : 6);
        }
        if (r < 85) {
            char s[64];
            gen_text(s, sizeof s);
            return xtxt(q, s);
        }
        return xcast(q, gen_xint(q, 0, false), CT_TXT, 0);
    }
    int r = (int)rr(0, 99), x = gen_xtxt(q, depth - 1), k;
    if (r < 18) {
        k = xfn(q, XF_SUBSTR, x, 0, CT_TXT, 0);
        XN(q, k)->a1 = rr(1, 4);
        XN(q, k)->a2 = chance(70) ? rr(0, 4) : -1;
        return k;
    }
    if (r < 30) return xfn(q, (int)rr(XF_TRIM, XF_RTRIM), x, 0, CT_TXT, 0);
    if (r < 40) return xfn(q, chance(50) ? XF_LOWER : XF_UPPER, x, 0, CT_TXT, 0);
    if (r < 52) {
        char to[64];
        gen_text(to, 16);
        k = xfn(q, XF_REPLACE, x, xtxt(q, PIECES[rnd() % NPIECES]), CT_TXT, 0);
        XN(q, k)->x3 = xtxt(q, to);
        return k;
    }
    if (r < 72) return xfn(q, XF_CONCAT, x, gen_xtxt(q, depth - 1), CT_TXT, 0);
    if (r < 80) {
        char s[64];
        gen_text(s, sizeof s);
        return xfn(q, XF_COALESCE, x, xtxt(q, s), CT_TXT, 0);
    }
    if (r < 86) return xfn(q, XF_NULLIF, x, xtxt(q, PIECES[rnd() % NPIECES]), CT_TXT, 0);
    return xcase(q, x, chance(70) ? gen_xtxt(q, depth - 1) : 0);
}

/* a needle: one or two pieces, never empty */
static int gen_needle(stmt *q)
{
    char s[32];
    snprintf(s, sizeof s, "%s%s", PIECES[rnd() % NPIECES], chance(30) ? PIECES[rnd() % NPIECES] : "");
    return xtxt(q, s);
}

/* an INT64 function form: ABS, SIGN, CEIL, FLOOR, ROUND, MOD, LENGTH, POSITION, CASE, COALESCE, NULLIF, CASTs */
static int gen_fint(stmt *q, int depth, bool fail)
{
    int r = (int)rr(0, 99), k;
    if (r < 10) return xfn(q, XF_ABS, gen_xint(q, depth - 1, fail), 0, CT_INT, 0);
    if (r < 18) return xfn(q, XF_SIGN, gen_xany(q, depth - 1, fail), 0, CT_INT, 0);
    if (r < 26) {
        int fn = chance(50) ? XF_CEIL : XF_FLOOR;
        return xfn(q, fn, gen_xint(q, depth - 1, fail), 0, CT_INT, 0);
    }
    if (r < 31) return xfn(q, XF_ROUND, gen_xint(q, depth - 1, fail), 0, CT_INT, 0);
    if (r < 38) { /* MOD: the remainder's rules (xnew's X_MOD), named as a function */
        int a = gen_xint(q, depth - 1, fail);
        k = xnew(q, X_MOD, a, xlit_int(q, nonzero(-9, 9)));
        XN(q, k)->op = X_FN;
        XN(q, k)->fn = XF_MOD;
        q->fns = true;
        return k;
    }
    if (r < 52) return xfn(q, XF_LENGTH, gen_xtxt(q, depth - 1), 0, CT_INT, 0);
    if (r < 60) {
        int nd = gen_needle(q);
        return xfn(q, XF_POSITION, nd, gen_xtxt(q, depth - 1), CT_INT, 0);
    }
    if (r < 74) {
        int t = gen_xint(q, depth - 1, fail);
        return xcase(q, t, chance(75) ? gen_xint(q, depth - 1, fail) : 0);
    }
    if (r < 82) {
        int a = gen_xint(q, depth - 1, fail);
        return xfn(q, XF_COALESCE, a, gen_xint(q, depth - 1, fail), CT_INT, 0);
    }
    if (r < 88) {
        int a = gen_xint(q, depth - 1, fail);
        return xfn(q, XF_NULLIF, a, gen_xint(q, 0, false), CT_INT, 0);
    }
    if (r < 94) return xcast(q, xcast(q, gen_xint(q, depth - 1, fail), CT_TXT, 0), CT_INT, 0); /* both ways, exact */
    /* an integral value of another kind: FLOOR or CEIL of a FLOAT64, ROUND or FLOOR of a DECIMAL */
    if (chance(50)) {
        int fn = chance(50) ? XF_FLOOR : XF_CEIL;
        return xcast(q, xfn(q, fn, as_flt(q, gen_xflt(q, depth - 1)), 0, CT_FLT, 0), CT_INT, 0);
    }
    int d = gen_xdec(q, depth - 1, false);
    k = xfn(q, chance(50) ? XF_ROUND : XF_FLOOR, d, 0, XN(q, d)->ty, 0);
    return xcast(q, k, CT_INT, 0);
}

/* a DECIMAL function form: ABS, ROUND (places), CEIL, FLOOR, MOD, CASE, COALESCE, NULLIF, CASTs to DECIMAL(18, s) */
static int gen_fdec(stmt *q, int depth, bool fail)
{
    int r = (int)rr(0, 99), x, k;
    if (r < 12) {
        x = gen_xdec(q, depth - 1, fail);
        return xfn(q, XF_ABS, x, 0, XN(q, x)->ty, XN(q, x)->sc);
    }
    if (r < 30) {
        x = gen_xdec(q, depth - 1, fail);
        const xnode *a = XN(q, x);
        if (a->ty != CT_DEC) return xfn(q, XF_ROUND, x, 0, a->ty, 0); /* an INT64's places would print .00 in PostgreSQL */
        int64_t pl = rr(0, 3);
        k = xfn(q, XF_ROUND, x, 0, CT_DEC, a->sc < pl ? a->sc : (int)pl);
        XN(q, k)->a1 = pl;
        return k;
    }
    if (r < 42) {
        x = gen_xdec(q, depth - 1, fail);
        return xfn(q, chance(50) ? XF_CEIL : XF_FLOOR, x, 0, XN(q, x)->ty, 0);
    }
    if (r < 50) {
        int a = gen_xdec(q, depth - 1, fail);
        k = xnew(q, X_MOD, a, xlit_dec(q, nonzero(-999, 999), 2));
        XN(q, k)->op = X_FN;
        XN(q, k)->fn = XF_MOD;
        q->fns = true;
        return k;
    }
    if (r < 64) {
        int t = gen_xdec(q, depth - 1, fail);
        return xcase(q, t, chance(75) ? gen_xdec(q, depth - 1, fail) : 0);
    }
    if (r < 74) {
        int a = gen_xdec(q, depth - 1, fail), b = gen_xdec(q, depth - 1, fail), ty, sc;
        unify2(XN(q, a), XN(q, b), &ty, &sc);
        return xfn(q, XF_COALESCE, a, b, ty, sc);
    }
    if (r < 80) {
        x = gen_xdec(q, depth - 1, fail);
        return xfn(q, XF_NULLIF, x, gen_xdec(q, 0, false), XN(q, x)->ty, XN(q, x)->sc);
    }
    if (r < 87) return xcast(q, gen_xint(q, depth - 1, false), CT_DEC, 2);  /* |x| < 10^9: DECIMAL(18,2) holds it */
    if (r < 94) return xcast(q, gen_xdec(q, depth - 1, false), CT_DEC, 1); /* fewer places: half away from zero */
    return xcast(q, as_flt(q, gen_xflt(q, depth > 1 ? 1 : 0)), CT_DEC, 4);   /* a dyadic value, exact at 4 places */
}

/* a FLOAT64 function form: ABS, CEIL, FLOOR, ROUND, a CAST of an INT64, CASE and COALESCE (FLOAT64 branches) */
static int gen_fflt(stmt *q, int depth)
{
    int r = (int)rr(0, 99);
    if (r < 15) return xfn(q, XF_ABS, as_flt(q, gen_xflt(q, depth - 1)), 0, CT_FLT, 0);
    if (r < 40) {
        int fn = chance(50) ? XF_CEIL : XF_FLOOR;
        return xfn(q, fn, as_flt(q, gen_xflt(q, depth - 1)), 0, CT_FLT, 0);
    }
    if (r < 55) return xfn(q, XF_ROUND, as_flt(q, gen_xflt(q, depth - 1)), 0, CT_FLT, 0);
    if (r < 70) return xcast(q, gen_xint(q, depth - 1, false), CT_FLT, 0);
    if (r < 88) {
        int t = as_flt(q, gen_xflt(q, depth - 1));
        return xcase(q, t, chance(75) ? as_flt(q, gen_xflt(q, depth - 1)) : 0);
    }
    int a = as_flt(q, gen_xflt(q, depth - 1));
    return xfn(q, XF_COALESCE, a, as_flt(q, gen_xflt(q, depth - 1)), CT_FLT, 0);
}

static int xval(stmt *q, int ty, const val *v)
{
    int k = xnew(q, X_VAL, 0, 0);
    xnode *n = XN(q, k);
    n->ty = ty;
    n->sc = ty == CT_DEC ? 2 : 0;
    n->i = v->i;
    n->f = v->f;
    snprintf(n->s, sizeof n->s, "%s", v->s);
    return k;
}

/* x IN (...) and NOT IN: a column of any type against its own values (a NULL among them sometimes), or an INT64 tree
 * against integers */
static int gen_in(stmt *q)
{
    int tab = q->join ? (chance(40) ? 1 : 0) : q->tab, col = -1, l;
    if (chance(70)) {
        col = (int)(rnd() % (uint64_t)ncols(tab));
        l = xcol(q, tab, col);
    } else {
        l = gen_xint(q, 1, false);
    }
    int k = xbool(q, X_IN, l, 0), prev = 0, n = (int)rr(1, 5);
    XN(q, k)->fn = chance(30);
    for (int i = 0; i < n; i++) {
        int e;
        if (chance(10)) {
            e = xnew(q, X_NULL, 0, 0);
            XN(q, e)->ty = XN(q, l)->ty;
        } else if (col >= 0) {
            val v;
            pred_val(tab, col, &v);
            e = xval(q, XN(q, l)->ty, &v);
        } else {
            e = xlit_int(q, rr(-20, 20));
        }
        int li = xnew(q, X_LIST, e, 0);
        if (prev) XN(q, prev)->r = li;
        else XN(q, k)->r = li;
        prev = li;
    }
    q->fns = true;
    return k;
}

/* s LIKE / NOT LIKE a pattern made from one of its values: characters kept, replaced by _, a run by %; its own %, _
 * and ! escaped by ! (always ESCAPE '!': PostgreSQL's default escape is a backslash, imagedb has none) */
static int gen_like(stmt *q)
{
    int tab = q->join ? (chance(40) ? 1 : 0) : q->tab, c = tab ? 3 : 6;
    int l = chance(80) ? xcol(q, tab, c) : gen_xtxt(q, 1);
    val v;
    pred_val(tab, c, &v);
    char pat[136];
    size_t n = 0;
    if (chance(30)) pat[n++] = '%';
    for (const unsigned char *p = (const unsigned char *)v.s; *p && n + 8 < sizeof pat;) {
        size_t cl = *p < 0x80 ? 1 : *p < 0xE0 ? 2 : *p < 0xF0 ? 3 : 4;
        int r = (int)rr(0, 99);
        if (r < 15) {
            pat[n++] = '_';
        } else if (r < 25) {
            if (!n || pat[n - 1] != '%') pat[n++] = '%';
        } else {
            if (*p == '%' || *p == '_' || *p == '!') pat[n++] = '!';
            memcpy(pat + n, p, cl);
            n += cl;
        }
        p += cl;
    }
    if (chance(30) && (!n || pat[n - 1] != '%')) pat[n++] = '%';
    pat[n] = 0;
    int k = xbool(q, X_LIKE, l, 0);
    snprintf(XN(q, k)->s, sizeof XN(q, k)->s, "%s", pat);
    XN(q, k)->fn = chance(25);
    q->fns = true;
    return k;
}

/* P2 S4: a condition on one INT64 column of the subquery's table (t: g, a; u: tid, v), never column `avoid`, against a
 * small literal */
static int gen_subq_where(stmt *q, int tab, int avoid)
{
    int c = (int)rr(1, 2);
    if (c == avoid) c = 3 - c;
    int lit = xlit_int(q, rr(-3, 6));
    int k = xbool(q, X_CMP, xcol(q, tab, c), lit);
    XN(q, k)->fn = (int)rr(OP_EQ, OP_GE);
    return k;
}

/* P2 S4: an uncorrelated subquery in a condition: x [NOT] IN (SELECT y FROM w [WHERE c]), EXISTS (SELECT 1 FROM w
 * WHERE c), or x op (SELECT MAX(y) | MIN(y) | COUNT(*) FROM w [WHERE c]); x a column of the outer table, y one of w of
 * x's type (INT64: t's id, g, a, u's id, tid, v; TEXT: their s). The values are random over wide ranges, so a set of
 * another column rarely holds x: half the INs read x's own column (every x found, a NULL in the set when the filter is
 * on another column), and half the EXISTS look for c = (SELECT MAX(c) ...), one row or a few (the mutants' finding:
 * EXISTS of exactly one row, NOT IN over a NULL and the set's search were each caught in 0 to 2 seeds of 30) */
/* P2 S4b: the columns of a correlated subquery's own table, by its alias (qual: 1 ci, 4 the outer table's name, P2 S19;
 * a nested subquery's are its own) */
static void corr_mark(stmt *q, int k, int qual)
{
    if (!k) return;
    xnode *n = XN(q, k);
    if (n->op == X_SUBQ) return;
    if (n->op == X_COL) n->qual = qual;
    corr_mark(q, n->l, qual); /* height-bounded */
    corr_mark(q, n->r, qual);
    corr_mark(q, n->x3, qual);
}

/* P2 S4b: subquery sq made correlated with the statement around it (WHERE only: g_corr_ok): its table aliased ci, a
 * comparison of one of its columns with one of the outer table's, by name (mostly ci.tid = t.id, which matches: u's tid
 * is often a t id), either side first, sometimes the outer one in a tree (the mutants: a comparison only ever written
 * inner first, and bare, left imagedb's flip and its constant outer values untested), ANDed to its WHERE */
/* P2 S19 (the 2026-11-05 review's alias shadowing): a quarter of a one-table statement's correlated subqueries over
 * the other table take the outer one's name, FROM u AS t inside FROM t: their columns t.c are the inner table's (the
 * nearest scope: id and s are both tables', tid and v u's alone), and the outer column is compared bare, one the inner
 * table lacks (t's g or a; u's tid or v), so every dialect finds it outward. SQLite skipped, as the review asked: its
 * fall-through to an outer relation of the name, for a qualified column the inner table lacks, is the one rule where
 * dialects part (never drawn: no answer to compare would be every dialect's) */
static void corr_add(stmt *q, int sq, int otab)
{
    int itab = XN(q, sq)->tab, ic, oc;
    bool shadow = !q->join && itab != otab && chance(25);
    if (shadow) ic = (int)rr(0, 2), oc = (int)rr(1, 2); /* the outer column: not id, both tables' */
    else if (itab == 1 && otab == 0 && chance(60)) ic = 1, oc = 0;
    else ic = (int)rr(0, 2), oc = (int)rr(0, 2);
    corr_mark(q, XN(q, sq)->x3, shadow ? 4 : 1);
    int a = xcol(q, itab, ic), o = xcol(q, otab, oc);
    XN(q, a)->qual = shadow ? 4 : 1;
    XN(q, o)->qual = shadow ? 5 : 2;
    if (chance(50)) o = xnew(q, X_ADD, o, xlit_int(q, rr(-2, 2))); /* in a tree: a residual on each run (imagedb takes a
                                                                    * bare outer column as a plain predicate) */
    int k = chance(50) ? xbool(q, X_CMP, a, o) : xbool(q, X_CMP, o, a); /* either side first */
    XN(q, k)->fn = chance(50) ? OP_EQ : (int)rr(OP_EQ, OP_GE);
    XN(q, sq)->x3 = XN(q, sq)->x3 ? xbool(q, X_AND, XN(q, sq)->x3, k) : k;
    XN(q, sq)->qual = shadow ? 3 : 1;
    if (shadow) q->skip |= 1u << D_SQLITE, q->shadow = true;
    q->corr = true;
}

static int gen_subq_cond(stmt *q)
{
    int otab = q->join ? (chance(40) ? 1 : 0) : q->tab, itab = chance(70) ? 1 : 0, r = (int)rr(0, 99);
    bool text = r < 50 && chance(25);
    int oc = text ? (otab ? 3 : 6) : (int)rr(0, 2), ic = text ? (itab ? 3 : 6) : (int)rr(0, 2);
    q->fns = q->subq = true;
    if (r < 50) { /* IN */
        if (chance(50)) itab = otab, ic = oc; /* its own column */
        int sq = xnew(q, X_SUBQ, 0, 0);
        XN(q, sq)->tab = itab;
        XN(q, sq)->col = ic;
        XN(q, sq)->fn = 0;
        XN(q, sq)->ty = text ? CT_TXT : CT_INT;
        if (chance(60)) XN(q, sq)->x3 = gen_subq_where(q, itab, ic);
        if (g_corr_ok && chance(70)) corr_add(q, sq, otab); /* P2 S4b */
        int k = xbool(q, X_IN, xcol(q, otab, oc), sq);
        XN(q, k)->fn = chance(45); /* NOT IN */
        return k;
    }
    int sq = xnew(q, X_SUBQ, 0, 0);
    XN(q, sq)->tab = itab;
    XN(q, sq)->col = ic;
    if (r < 70) { /* EXISTS, under NOT sometimes */
        XN(q, sq)->fn = 1;
        XN(q, sq)->ty = CT_BOOL;
        if (chance(50)) { /* c = | >= (SELECT MAX(c) ...), c = | <= (SELECT MIN(c) ...): a subquery in a subquery */
            int c = itab ? (int)rr(0, 2) : (chance(50) ? 0 : 2), in = xnew(q, X_SUBQ, 0, 0);
            XN(q, in)->tab = itab;
            XN(q, in)->col = c;
            XN(q, in)->fn = 2;
            XN(q, in)->i = chance(50) ? F_MAX : F_MIN;
            XN(q, in)->ty = CT_INT;
            int k = xbool(q, X_CMP, xcol(q, itab, c), in);
            XN(q, k)->fn = chance(50) ? OP_EQ : XN(q, in)->i == F_MAX ? OP_GE : OP_LE;
            XN(q, sq)->x3 = k;
        } else {
            XN(q, sq)->x3 = gen_subq_where(q, itab, -1);
        }
        if (g_corr_ok && chance(70)) corr_add(q, sq, otab); /* P2 S4b */
        return chance(30) ? xbool(q, X_NOT, sq, 0) : sq;
    }
    XN(q, sq)->fn = 2; /* a value: MAX, MIN, COUNT(*) */
    XN(q, sq)->i = (int[]){F_MAX, F_MIN, F_COUNT_STAR}[rnd() % 3];
    XN(q, sq)->ty = CT_INT;
    if (chance(60)) XN(q, sq)->x3 = gen_subq_where(q, itab, -1);
    if (g_corr_ok && chance(70)) corr_add(q, sq, otab); /* P2 S4b */
    int k = xbool(q, X_CMP, xcol(q, otab, oc), sq);
    XN(q, k)->fn = (int)rr(OP_EQ, OP_GE);
    return k;
}


/* P2 S11 (deferred.md D9, O1 and O2): a SELECT that fails when it runs, for a branch or an EXISTS: MAX(100 / (c - c))
 * over its table's rows (a zero divisor wherever c is not NULL; a column, so PostgreSQL never folds it while planning),
 * or a bare column as a value (two rows, maybe); for EXISTS, 100 / (c - c) as its SELECT list */
static int gen_lazyq(stmt *q, bool exists)
{
    int w = chance(55) ? 1 : 0, c = (int)rr(0, 2); /* t: id, g, a; u: id, tid, v */
    int sq = xnew(q, X_SUBQ, 0, 0);
    XN(q, sq)->tab = w;
    XN(q, sq)->col = c;
    XN(q, sq)->ty = exists ? CT_BOOL : CT_INT;
    if (exists || chance(60)) {
        int z = xnew(q, X_SUB, xcol(q, w, c), xcol(q, w, c));
        int dv = xnew(q, X_DIV, xlit_int(q, 100), z);
        XN(q, sq)->l = dv;
        XN(q, sq)->fn = exists ? 1 : 3;
    } else {
        XN(q, sq)->fn = 4;
    }
    if (chance(70)) XN(q, sq)->x3 = gen_subq_where(q, w, -1);
    return sq;
}

/* P2 S11: an item over such a SELECT: CASE WHEN c THEN x ELSE (SELECT ...) END (or the branches the other way),
 * COALESCE(a column that may be NULL, (SELECT ...)), CASE WHEN [NOT] EXISTS (SELECT 100 / (c - c) ...) THEN 1 ELSE 0 */
static int gen_lazy_item(stmt *q)
{
    int r = (int)rr(0, 99);
    if (r < 45) {
        int sq = gen_lazyq(q, false), x = gen_xint(q, 1, false);
        return chance(70) ? xcase(q, x, sq) : xcase(q, sq, x);
    }
    if (r < 75) {
        int sq = gen_lazyq(q, false);
        return xfn(q, XF_COALESCE, xcol(q, q->tab, (int)rr(1, 2)), sq, CT_INT, 0); /* t: g, a; u: tid, v */
    }
    int sq = gen_lazyq(q, true);
    if (chance(30)) sq = xbool(q, X_NOT, sq, 0);
    int k = xnew(q, X_CASE, sq, xlit_int(q, 1));
    XN(q, k)->x3 = xlit_int(q, 0);
    XN(q, k)->ty = CT_INT;
    XN(q, k)->sc = 0;
    q->fns = true;
    return k;
}

/* P2 S11: rows of t or u under plain predicates, the key and one or two such items. A subquery runs when a row first
 * needs it in PostgreSQL (the reference: an initplan) and in imagedb, so the statement fails exactly when a row takes
 * the branch; EXISTS computes no SELECT list in any engine. Items only: SQL leaves the order of WHERE's conjuncts open
 * (PostgreSQL's by cost, imagedb's left to right), and items are computed after the rows are chosen. No order:
 * compared as a multiset */
static void gen_lselect(stmt *q)
{
    q->tab = chance(70) ? 0 : 1;
    q->subq = q->lazy = q->fns = true;
    q->it[q->nit++] = (item){F_COL, q->tab, 0, 0};
    int n = (int)rr(1, 2);
    for (int i = 0; i < n && FNROOM(q); i++) q->it[q->nit++] = (item){F_COL, 0, 0, gen_lazy_item(q)};
    gen_preds(q, 2, false);
    for (int i = 0; i < q->nit; i++) xmark(q, q->it[i].ex);
}

/* P2 S4: aggregates over a derived table or a CTE of t (its columns g, a, d, s; a plain predicate inside), with a
 * plain predicate outside on one of them sometimes: one row, every engine */
static void gen_dselect(stmt *q)
{
    q->tab = 0;
    q->dsel = chance(50) ? 1 : 2;
    q->fns = q->subq = true;
    static const int DC[] = {1, 2, 4, 6};
    for (int i = 0; i < 4; i++)
        if (chance(60) || (i == 3 && !q->ndc)) q->dc[q->ndc++] = DC[i];
    if (chance(70)) { /* inside: any column of t */
        gen_pred(0, &q->dpred);
        q->has_dpred = true;
    }
    q->it[q->nit++] = (item){F_COUNT_STAR, 0, 0, 0};
    for (int i = 0; i < q->ndc && q->nit < 4; i++) {
        int c = q->dc[i], fn = cols(0)[c].t == CT_TXT ? (int)rr(F_MIN, F_MAX) : (int)rr(F_COUNT, F_MAX);
        q->it[q->nit++] = (item){fn, 0, c, 0};
    }
    if (chance(40)) gen_pred_on(0, q->dc[rnd() % (uint64_t)q->ndc], &q->pr[q->npr++]);
}

/* a condition of S1's: IN, LIKE, or a TEXT tree (never a bare literal) against a literal, or IS [NOT] NULL */
static int gen_fcmp(stmt *q)
{
    if (chance(g_corr_ok ? 40 : 25)) return gen_subq_cond(q); /* P2 S4; in a WHERE, P2 S4b's correlated forms too */
    int r = (int)rr(0, 99);
    if (r < 40) return gen_in(q);
    if (r < 75) return gen_like(q);
    int l = gen_xtxt(q, 1);
    if (XN(q, l)->op == X_TXT) l = xcol(q, q->join ? 0 : q->tab, q->join || !q->tab ? 6 : 3);
    int k = xbool(q, X_CMP, l, 0);
    if (chance(15)) {
        XN(q, k)->fn = chance(50) ? OP_ISNULL : OP_NOTNULL;
        return k;
    }
    val v;
    int tab = q->join ? 0 : q->tab;
    pred_val(tab, tab ? 3 : 6, &v);
    XN(q, k)->r = xtxt(q, v.s);
    XN(q, k)->fn = (int)rr(OP_EQ, OP_GE);
    q->fns = true;
    return k;
}

/* MIN, MAX or COUNT of a TEXT tree (an item of its own: never in HAVING's arithmetic) */
static int gen_ftagg(stmt *q)
{
    int x = gen_xtxt(q, 1);
    int k = xnew(q, X_AGG, x, 0);
    xnode *n = XN(q, k);
    n->fn = (int[]){F_COUNT, F_MIN, F_MAX}[rnd() % 3];
    n->ty = n->fn == F_COUNT ? CT_INT : CT_TXT;
    q->fns = true;
    return k;
}

/* a comparison of two numbers (DML: INT64 or FLOAT64, what SQLite computes alike), IS [NOT] NULL, or t's BOOL k */
static int gen_xcmp(stmt *q, bool dml)
{
    int r = (int)rr(0, 99);
    if (g_fns && !dml && q->kind == Q_SELECT && FNROOM(q) && chance(20)) return gen_fcmp(q); /* P2 S1 */
    if ((q->tab == 0 || q->join) && r < 10) return xcol(q, 0, 7); /* k as a condition (SQL Server: k = 1) */
    if (r >= 70 && q->nxp < (int)(sizeof q->xp / sizeof q->xp[0])) { /* a plain predicate: TEXT, TIMESTAMP, BOOL, DECIMAL
                                                                        * against literals of the column's type */
        gen_pred(q->join && chance(40) ? 1 : q->tab, &q->xp[q->nxp]);
        int k = xbool(q, X_PRED, 0, 0);
        XN(q, k)->col = q->nxp++;
        return k;
    }
    int t1 = dml ? (chance(60) ? CT_INT : CT_FLT) : (int)rr(0, 2);
    int l = t1 == CT_INT ? gen_xint(q, 1, false) : t1 == CT_DEC ? gen_xdec(q, 1, false) : gen_xflt(q, 1);
    int k = xbool(q, X_CMP, l, 0);
    if (r < 22) {
        XN(q, k)->fn = chance(50) ? OP_ISNULL : OP_NOTNULL;
        return k;
    }
    int t2 = dml ? t1 : (int)rr(0, 2);
    int rt = t2 == CT_INT ? gen_xint(q, 1, false) : t2 == CT_DEC ? gen_xdec(q, 1, false) : gen_xflt(q, 1);
    XN(q, k)->r = rt;
    XN(q, k)->fn = r < 34 ? OP_BETWEEN : (int)rr(OP_EQ, OP_GE);
    if (XN(q, k)->fn == OP_BETWEEN)
        XN(q, k)->x3 = t2 == CT_INT ? gen_xint(q, 1, false) : t2 == CT_DEC ? gen_xdec(q, 1, false) : gen_xflt(q, 1);
    return k;
}

/* a condition: comparisons under AND, OR and NOT, depth at most 2: at most four comparisons of 13 nodes each (three
 * operand trees of up to 4, a constant divisor replaced) and three joins, 55 nodes (its caller checks XCOND_ROOM) */
static int gen_xcond(stmt *q, int depth, bool dml)
{
    int r = (int)rr(0, 99);
    if (depth <= 0 || r < 35) return gen_xcmp(q, dml);
    if (r < 50) return xbool(q, X_NOT, gen_xcond(q, depth - 1, dml), 0);
    int l = gen_xcond(q, depth - 1, dml);
    return xbool(q, r < 75 ? X_AND : X_OR, l, gen_xcond(q, depth - 1, dml));
}

/* HAVING's comparison (1e): a tree of aggregates that never fails against literals, IS [NOT] NULL of one, or the group
 * column's own. A FLOAT64's average is no dyadic number: it meets INT64 literals and quarters only, which every engine
 * compares as imagedb does (a decimal like 0.1 would be rounded to a double first in PostgreSQL and MySQL) */
static int gen_hcmp(stmt *q)
{
    int r = (int)rr(0, 99);
    if (q->gcol >= 0 && r < 15) {
        int k = xbool(q, X_CMP, xcol(q, 0, q->gcol), xlit_int(q, rr(-2, 6)));
        XN(q, k)->fn = (int)rr(OP_EQ, OP_GE);
        return k;
    }
    int l = gen_xaggtree(q, false);
    int k = xbool(q, X_CMP, l, 0);
    if (r < 27) {
        XN(q, k)->fn = chance(50) ? OP_ISNULL : OP_NOTNULL;
        return k;
    }
    static const int64_t Q[] = {25, 50, 75, 125, 250, -25, -50, -75, -125, -250};
    bool flt = XN(q, l)->ty == CT_FLT;
    int n = r < 37 ? 2 : 1, lit[2];
    for (int i = 0; i < n; i++) {
        int64_t v = chance(70) ? rr(-30, 60) : rr(-3000, 3000);
        lit[i] = flt ? (chance(50) ? xlit_int(q, v) : xlit_dec(q, Q[rnd() % 10] + v * 100, 2))
                     : (chance(50) ? xlit_int(q, v) : xlit_dec(q, v * 10 + rr(-9, 9), 1));
    }
    XN(q, k)->r = lit[0];
    if (n == 2) {
        XN(q, k)->fn = OP_BETWEEN;
        XN(q, k)->x3 = lit[1];
    } else {
        XN(q, k)->fn = (int)rr(OP_EQ, OP_GE);
    }
    return k;
}

/* HAVING (1e): comparisons under AND, OR and NOT, depth at most 2 (four comparisons of at most 12 nodes, three joins:
 * its caller checks XCOND_ROOM) */
static int gen_hcond(stmt *q, int depth)
{
    int r = (int)rr(0, 99);
    if (depth <= 0 || r < 40) return gen_hcmp(q);
    if (r < 52) return xbool(q, X_NOT, gen_hcond(q, depth - 1), 0);
    int l = gen_hcond(q, depth - 1);
    return xbool(q, r < 76 ? X_AND : X_OR, l, gen_hcond(q, depth - 1));
}

/* a SELECT with expressions: rows (trees that may fail, no LIMIT), aggregates of trees, trees of aggregates, grouped by
 * g sometimes; with trees in WHERE too */
static void gen_xselect(stmt *q)
{
    q->tab = chance(85) ? 0 : 1;
    q->join = q->tab == 0 && chance(25) ? (int)rr(1, 2) : 0;
    int form = (int)rr(0, 99);
    if (form < 45) { /* rows */
        q->it[q->nit++] = (item){F_COL, q->tab, 0, 0};
        int n = (int)rr(1, 3);
        for (int i = 0; i < n; i++) {
            int k;
            if (g_fns && FNROOM(q) && chance(20)) { /* P2 S1: a TEXT tree */
                k = gen_xtxt(q, 2);
            } else if (XCOND_ROOM(q) && chance(20)) { /* a condition as an item: a BOOL (SQL Server has none: its BIT is no value of
                                                * a comparison) */
                k = gen_xcond(q, 1, false);
                q->skip |= 1u << D_MS;
            } else {
                k = gen_xany(q, 2, !g_in_txn);
            }
            q->it[q->nit++] = (item){F_COL, 0, 0, k};
        }
    } else {
        if (q->tab == 0 && chance(50)) {
            q->gcol = 1;
            q->it[q->nit++] = (item){F_COL, 0, 1, 0};
            if (chance(30)) q->it[q->nit++] = (item){F_COL, 0, 0, xnew(q, X_MUL, xcol(q, 0, 1), xlit_int(q, rr(2, 9)))};
        }
        int n = (int)rr(1, 3);
        for (int i = 0; i < n; i++) /* P2 S1: an aggregate of a TEXT tree sometimes (an item alone: never in arithmetic) */
            q->it[q->nit++] = (item){F_COL, 0, 0, g_fns && FNROOM(q) && chance(12) ? gen_ftagg(q) : gen_xaggtree(q, !g_in_txn)};
        if (XCOND_ROOM(q) && chance(q->gcol >= 0 ? 40 : 15)) q->hv = gen_hcond(q, chance(30) ? 2 : 1); /* 1e */
    }
    if (q->gcol >= 0) { /* grouped: every group's row is built before any cut (1d), so a window is safe here */
        gen_order(q, true, false);
        if (q->nord && chance(30)) q->limit = (int)rr(1, 4);
    } else if (form < 45) {
        gen_order(q, false, false); /* rows whose items may fail: ordered, never cut */
    }
    int np = (int)rr(0, 2);
    for (int i = 0; i < np && XROOM(q); i++) gen_xpred(q, &q->pr[q->npr++], false);
    for (int i = 0; i < q->nit; i++) xmark(q, q->it[i].ex);
    xmark(q, q->hv);
    if (q->hv && q->gcol < 0) q->skip |= 1u << D_SQLITE; /* SQLite before 3.39 (3.37.2 here) refuses HAVING without GROUP BY */
    for (int i = 0; i < q->nord; i++) /* P2 S1: SQL Server orders a computed TEXT with a trailing space padded away */
        if (q->ord[i].pos && q->it[q->ord[i].pos - 1].ex && txt_computed(q, q->it[q->ord[i].pos - 1].ex)) q->skip |= 1u << D_MS;
    for (int i = 0; i < q->npr; i++) xmark_pred(q, &q->pr[i]);
}

/* an UPDATE's SET by a tree of its own column alone (MySQL and MariaDB compute SET left to right, reading what an
 * earlier SET wrote): every engine, SQLite included, computes it alike, and it never fails */
static void gen_xset(stmt *q, int i)
{
    int r = (int)rr(0, 99);
    if (r < 45) { /* a: + - small, negation, / and % by a nonzero literal, * by -1 */
        q->scol[i] = 2;
        int c = xcol(q, 0, 2), k;
        int o = (int)rr(0, 5);
        if (o == 0) k = xnew(q, X_ADD, c, xlit_int(q, rr(-1000, 1000)));
        else if (o == 1) k = xnew(q, X_SUB, c, xlit_int(q, rr(-1000, 1000)));
        else if (o == 2) k = xnew(q, X_NEG, c, 0);
        else if (o == 3) k = xnew(q, X_DIV, c, xlit_int(q, nonzero(-9, 9)));
        else if (o == 4) k = xnew(q, X_MOD, c, xlit_int(q, nonzero(-9, 9)));
        else k = xnew(q, X_MUL, c, xlit_int(q, -1));
        q->sx[i] = k;
    } else if (r < 75) { /* d: + - a literal at its scale, or negated (SQLite: the scaled integer) */
        q->scol[i] = 4;
        int c = xcol(q, 0, 4);
        int o = (int)rr(0, 2);
        int lit = xlit_dec(q, rr(-99999, 99999), 2);
        XN(q, lit)->scaled = true;
        q->sx[i] = o == 2 ? xnew(q, X_NEG, c, 0) : xnew(q, o ? X_SUB : X_ADD, c, lit);
    } else { /* f: + - a quarter, negated, halved */
        q->scol[i] = 5;
        int c = xcol(q, 0, 5);
        int o = (int)rr(0, 3);
        static const int64_t QQ[] = {25, 50, 75, 125};
        q->sx[i] = o == 0   ? xnew(q, X_ADD, c, xlit_dec(q, QQ[rnd() % 4], 2))
                   : o == 1 ? xnew(q, X_SUB, c, xlit_dec(q, QQ[rnd() % 4], 2))
                   : o == 2 ? xnew(q, X_NEG, c, 0)
                            : xnew(q, X_DIV, c, xlit_int(q, 2));
    }
}

static void gen_row(int tab, val *row)
{
    for (int c = 0; c < ncols(tab); c++) gen_val(tab, c, &row[c], 15);
    row[0].null = false;
    if (tab == 1 && g_ckey) row[1].null = false; /* F4: tid a key column */
    row[0].i = g_next_id++;
    bool pick = g_ntids && tab == 1 && !row[1].null && (g_fk ? chance(90) : chance(70));
    if (g_fk && g_fill && tab == 1 && !row[1].null && g_ntids) pick = true; /* F2b-2: the first rows all valid, draw for draw */
    if (pick) row[1].i = g_tids[rnd() % (uint64_t)g_ntids];
    if (tab == 0 && g_ntids < (int)(sizeof g_tids / sizeof g_tids[0])) g_tids[g_ntids++] = row[0].i;
    for (int c = tab ? 0 : 1; c < ncols(tab); c++) sample(tab, c, &row[c]); /* t.id: g_tids */
}

/* a SELECT: whole rows, some columns, aggregates, grouped aggregates, or a two-table join */
/* ORDER BY (1d) and sometimes OFFSET (window: a LIMIT or OFFSET may cut it; a statement whose items may fail gets
 * none, PostgreSQL computing them before it sorts). Keys: a position, a column of the statement's tables, a tree
 * that never fails; grouped: a position, g, or an aggregate tree. Under DISTINCT with a window the keys are every
 * item by position, a total order over distinct rows, put only to PostgreSQL and SQLite (MySQL, MariaDB and SQL
 * Server have no NULLS FIRST/LAST, and under DISTINCT no key outside the select list) */
static void gen_order(stmt *q, bool window, bool distinct_ok)
{
    if (distinct_ok && q->nit && q->nit <= 3 && chance(15)) q->distinct = true;
    if (q->distinct) {
        if (!q->limit && !(window && chance(30))) return; /* DISTINCT alone: compared as a multiset, every engine */
        q->nord = q->nit;
        for (int i = 0; i < q->nord; i++) q->ord[i] = (struct okey){0, 0, 0, i + 1, chance(50), chance(50)};
        if (window && chance(40)) q->offset = (int)rr(1, 6);
        q->skip |= 1u << D_MY | 1u << D_MA | 1u << D_MS;
        return;
    }
    if (!chance(35)) return;
    q->nord = (int)rr(1, 2);
    for (int i = 0; i < q->nord; i++) {
        struct okey *k = &q->ord[i];
        memset(k, 0, sizeof *k);
        k->desc = chance(50);
        k->nf = chance(50);
        int r = (int)rr(0, 99), nout = q->star ? ncols(q->tab) : q->nit;
        if (q->gcol >= 0) {
            if (r < 45 && nout) k->pos = (int)rr(1, nout);
            else if (r < 75 || !XROOM(q)) k->col = q->gcol;
            else xmark(q, k->ex = gen_xaggtree(q, false));
            continue;
        }
        if (r < 30 && nout) k->pos = (int)rr(1, nout);
        else if (r < 70 || !XROOM(q)) {
            k->tab = q->join ? (int)rr(0, 1) : q->tab;
            k->col = (int)(rnd() % (uint64_t)ncols(k->tab));
        } else {
            k->ex = gen_xany(q, 1, false);
            if (!has_col(q, k->ex)) { /* a constant key orders nothing, and SQLite reads an integer one, (-6) too, as a
                                       * position: a column instead */
                k->ex = 0;
                k->tab = q->join ? (int)rr(0, 1) : q->tab;
                k->col = (int)(rnd() % (uint64_t)ncols(k->tab));
            } else {
                xmark(q, k->ex);
            }
        }
    }
    if (window && chance(30)) q->offset = (int)rr(1, 12);
}

/* P2 S1: a SELECT of its forms: rows of t, u or their join (TEXT trees, INT64, FLOAT64 and DECIMAL function forms) or
 * aggregates of them (grouped by g sometimes), under its conditions (IN, LIKE, TEXT comparisons), ordered sometimes;
 * rows whose items may fail are never cut (gen_xselect's rule) */
static void gen_fselect(stmt *q)
{
    q->tab = chance(75) ? 0 : 1;
    q->join = q->tab == 0 && chance(25) ? (int)rr(1, 2) : 0;
    bool agg = chance(35);
    if (agg && q->tab == 0 && chance(40)) {
        q->gcol = 1;
        q->it[q->nit++] = (item){F_COL, 0, 1, 0};
    } else if (!agg) {
        q->it[q->nit++] = (item){F_COL, q->tab, 0, 0};
    }
    int n = (int)rr(1, 3);
    for (int i = 0; i < n && FNROOM(q); i++) {
        int r = (int)rr(0, 99), k;
        if (agg && r < 40) {
            k = gen_ftagg(q);
        } else {
            bool fl = !agg && !g_in_txn; /* an aggregate's operand never fails: a SUM of x would pass INT64 (gen_xagg's rule) */
            k = r < 45 ? gen_xtxt(q, 2) : r < 75 ? gen_fint(q, 2, fl) : r < 88 ? gen_fflt(q, 2) : gen_fdec(q, 2, fl);
            if (agg) { /* COUNT, MIN, MAX of any; SUM of a number */
                const xnode *a = XN(q, k);
                int fn = a->ty == CT_TXT ? (int[]){F_COUNT, F_MIN, F_MAX}[rnd() % 3] : (int)rr(F_COUNT, F_MAX);
                int g = xnew(q, X_AGG, k, 0);
                XN(q, g)->fn = fn;
                XN(q, g)->ty = fn == F_COUNT ? CT_INT : XN(q, k)->ty;
                XN(q, g)->sc = fn == F_COUNT ? 0 : XN(q, k)->sc;
                k = g;
            }
        }
        q->it[q->nit++] = (item){F_COL, 0, 0, k};
    }
    int np = (int)rr(0, 2);
    for (int i = 0; i < np && FNROOM(q); i++) {
        memset(&q->pr[q->npr], 0, sizeof q->pr[0]);
        g_corr_ok = true; /* P2 S4b: WHERE */
        q->pr[q->npr++].bt = gen_fcmp(q);
        g_corr_ok = false;
    }
    if (agg && q->gcol < 0) {
        /* one row: no order */
    } else if (agg) {
        gen_order(q, true, false);
    } else {
        gen_order(q, false, false);
    }
    for (int i = 0; i < q->nit; i++) xmark(q, q->it[i].ex);
    for (int i = 0; i < q->npr; i++) xmark(q, q->pr[i].bt);
    for (int i = 0; i < q->nord; i++) /* SQL Server orders a computed TEXT with a trailing space padded away */
        if (q->ord[i].pos && q->it[q->ord[i].pos - 1].ex && txt_computed(q, q->it[q->ord[i].pos - 1].ex)) q->skip |= 1u << D_MS;
}

/* P2 S2: GROUP BY one to three keys (columns, LOWER(s), a % 3, CAST(g AS TEXT), a CASE), each repeated as an item, and
 * aggregates with DISTINCT and FILTER (WHERE c) over bare columns (a bare DECIMAL's SUM is SQLite's scaled integer:
 * lite_ok takes it); no order: compared as a multiset */
static void gen_gselect(stmt *q)
{
    q->tab = 0;
    q->join = chance(20) ? (int)rr(1, 2) : 0;
    q->grp = true;
    q->fns = true;
    int nk = (int)rr(1, 3);
    for (int i = 0; i < nk; i++) {
        int r = (int)rr(0, 99), k;
        if (r < 50) {
            int tab = q->join && chance(30) ? 1 : 0;
            int col = tab ? (int)rr(1, 3) : (int[]){1, 2, 4, 5, 6, 7, 8}[rnd() % 7];
            k = xcol(q, tab, col);
            q->it[q->nit++] = (item){F_COL, tab, col, 0};
        } else {
            if (r < 65) {
                k = xfn(q, XF_LOWER, xcol(q, 0, 6), 0, CT_TXT, 0);
            } else if (r < 80) {
                k = xnew(q, X_MOD, xcol(q, 0, 2), xlit_int(q, 3));
            } else if (r < 90) {
                k = xcast(q, xcol(q, 0, 1), CT_TXT, 0);
            } else {
                int col = (int[]){1, 2}[rnd() % 2]; /* g or a: a key reads a column (a constant one is refused) */
                int lit = xlit_int(q, rr(-3, 6));
                int c = xbool(q, X_CMP, xcol(q, 0, col), lit);
                XN(q, c)->fn = (int)rr(OP_EQ, OP_GE);
                k = xnew(q, X_CASE, c, xtxt(q, "hi"));
                XN(q, k)->x3 = xtxt(q, "lo");
                XN(q, k)->ty = CT_TXT;
            }
            q->it[q->nit++] = (item){F_COL, 0, 0, k};
        }
        q->gk[q->ngk++] = k;
    }
    int na = (int)rr(1, 3);
    for (int i = 0; i < na; i++) {
        int fn = (int)rr(F_COUNT_STAR, F_MAX), a = 0;
        if (fn != F_COUNT_STAR) {
            int tab = q->join && chance(30) ? 1 : 0, col;
            if (fn == F_SUM) col = tab ? 2 : (int[]){0, 1, 2, 4, 5}[rnd() % 5]; /* id, g, a, d, f; u's v */
            else col = tab ? (int)rr(1, 3) : (int[]){0, 1, 2, 4, 5, 6, 8}[rnd() % 7]; /* not BOOL (SQL Server's BIT) */
            a = xcol(q, tab, col);
        }
        int k = xnew(q, X_AGG, a, 0);
        xnode *n = XN(q, k);
        n->fn = fn;
        n->ty = fn == F_COUNT_STAR || fn == F_COUNT ? CT_INT : XN(q, a)->ty;
        n->sc = n->ty == CT_DEC ? XN(q, a)->sc : 0;
        n->dist = fn != F_COUNT_STAR && chance(40);
        if (chance(40)) XN(q, k)->x3 = gen_fcond(q); /* FILTER (WHERE c) */
        q->it[q->nit++] = (item){F_COL, 0, 0, k};
    }
    for (int i = 0; i < q->nit; i++) xmark(q, q->it[i].ex);
}

/* P2 S5: a set operation of two or three SELECTs of matching columns (one INT64, or INT64 and TEXT; under a tail one
 * id, never NULL, so ORDER BY its position is total everywhere), each over t or u with a predicate sometimes; INTERSECT
 * chains alone (SQLite gives every operator one precedence, left to right, and takes no parentheses: a chain mixing
 * INTERSECT with the others means another thing there), UNION, UNION ALL and EXCEPT mixed */
static void gen_sselect(stmt *q)
{
    q->narm = chance(70) ? 2 : 3;
    q->stail = chance(35);
    q->ncol = q->stail ? 1 : (int)rr(1, 2);
    int ty[2] = {q->stail || chance(80) ? CT_INT : CT_TXT, chance(50) ? CT_TXT : CT_INT};
    bool inter = chance(25);
    for (int a = 0; a < q->narm; a++) {
        struct sarm *m = &q->arm[a];
        m->tab = (int)rr(0, 1);
        for (int c = 0; c < q->ncol; c++)
            m->col[c] = q->stail ? 0 : ty[c] == CT_TXT ? (m->tab ? 3 : 6) : m->tab ? (int)rr(0, 2) : (int)rr(0, 3);
        if (chance(60)) {
            gen_pred(m->tab, &m->pr);
            m->has_pr = true;
        }
        if (a) q->armop[a] = inter ? 2 : (int[]){0, 1, 3}[rnd() % 3];
    }
    if (q->stail) {
        q->sdesc = chance(50);
        if (chance(60)) q->slim = (int)rr(1, 8);
        if (chance(40)) q->soff = (int)rr(1, 4);
    }
}

/* P2 S5: WITH RECURSIVE: a count to rk, or a walk from rstart along u (tid -> id) at most six steps deep; under UNION
 * or UNION ALL (T-SQL takes UNION ALL alone in a recursive WITH); or t's g values (alike rows), each counted up to 6:
 * UNION drops the base's repeats and the rounds' meetings, UNION ALL keeps them */
static void gen_rselect(stmt *q)
{
    q->rec = (int)rr(1, 3); /* 3: a base of many alike rows whose rounds meet (the mutant: UNION's drop untested) */
    q->rall = chance(50);
    if (q->rec == 1) q->rk = (int)rr(1, 60);
    else q->rstart = g_ntids ? g_tids[rnd() % (uint64_t)g_ntids] : rr(-5, 5);
    if (!q->rall) q->skip |= 1u << D_MS;
}

/* P2 S6: a window function over t: SELECT id, f(...) OVER ([PARTITION BY g] ORDER BY k [, id]) FROM t [WHERE p]. The
 * order keys are never NULL (no dialect's NULL placement matters): id % 3 (ties: RANK, DENSE_RANK and the default
 * frame's aggregates, which read every peer alike), then id where a function reads the order among peers (ROW_NUMBER,
 * NTILE, LAG, LEAD, FIRST_VALUE, LAST_VALUE, a ROWS frame: PostgreSQL and SQLite promise no order among ties, imagedb
 * breaks them by its own); the values g and a (INT64, sums far from overflow) or s */
enum { WO_ROW_NUMBER, WO_RANK, WO_DENSE_RANK, WO_NTILE, WO_LAG, WO_LEAD, WO_FIRST, WO_LAST, WO_SUM, WO_COUNT, WO_MIN, WO_MAX };
static void gen_wselect(stmt *q)
{
    q->win = true;
    q->wfn = (int)rr(WO_ROW_NUMBER, WO_MAX);
    q->wpart = chance(60);
    q->wdesc = chance(40);
    q->wcol = chance(70) ? (chance(50) ? 1 : 2) : 6; /* g, a, or s */
    if (q->wfn == WO_SUM) q->wcol = chance(50) ? 1 : 2;
    q->wk = q->wfn == WO_NTILE ? (int)rr(1, 5) : (int)rr(1, 3);
    q->wdef = (q->wfn == WO_LAG || q->wfn == WO_LEAD) && chance(70); /* a default: read at a partition's edges */
    if (q->wdef) q->skip |= 1u << D_MA; /* MariaDB's LAG and LEAD take no default */
    bool agg = q->wfn >= WO_SUM;
    q->wframe = agg && chance(75) ? 1 : 0; /* P2 S12: 75 (40 before), the same one draw; wkind below adds one */
    q->wlo = (int)rr(0, 3);
    q->whi = (int)rr(0, 2);
    q->wtotal = !(q->wfn == WO_RANK || q->wfn == WO_DENSE_RANK || (agg && !q->wframe)) || chance(30);
    /* P2 S12: a frame that slides (imagedb adds the rows coming in, takes out those leaving), of five shapes (print_win);
     * RANGE's reads every peer alike, so its order needs no tie-breaker */
    q->wkind = q->wframe ? (int)rr(0, 4) : 0;
    if (q->wkind == 4) q->wtotal = false;
    /* MySQL's MIN of a TEXT over an empty frame answers '' where the four others answer NULL (found 2026-11-06,
     * S12's oracle, seed 57: ROWS BETWEEN 2 FOLLOWING AND 2 FOLLOWING on a one-row partition): MySQL skipped there, for MAX
     * too by symmetry (not seen); shape 2
     * is the one whose frames can be empty. No draw: every other statement is the one it was */
    if (q->wkind == 2 && (q->wfn == WO_MIN || q->wfn == WO_MAX) && q->wcol == 6) q->skip |= 1u << D_MY;
    if (chance(50)) {
        gen_pred(0, &q->pr[0]);
        q->npr = 1;
    }
    q->tab = 0;
}

static void gen_select(stmt *q)
{
    memset(q, 0, sizeof *q);
    q->kind = Q_SELECT;
    q->gcol = -1;
    if (g_fns && !g_in_txn && chance(4)) { /* P2 S11: a subquery a row may never need (it may fail: never in a transaction,
                                             * which a failed statement aborts in PostgreSQL) */
        gen_lselect(q);
        return;
    }
    if (g_fns && chance(5)) { /* P2 S6: a window function */
        gen_wselect(q);
        return;
    }
    if (g_fns && chance(6)) { /* P2 S5: a set operation */
        gen_sselect(q);
        return;
    }
    if (g_fns && chance(3)) { /* P2 S5: WITH RECURSIVE */
        gen_rselect(q);
        return;
    }
    if (g_fns && chance(8)) { /* P2 S4: a derived table or a CTE */
        gen_dselect(q);
        return;
    }
    if (g_fns && chance(10)) { /* P2 S2 */
        gen_gselect(q);
        return;
    }
    if (g_fns && chance(12)) { /* P2 S1 */
        gen_fselect(q);
        return;
    }
    if (g_expr && chance(30)) {
        gen_xselect(q);
        return;
    }
    q->tab = chance(80) ? 0 : 1;
    int form = (int)(rnd() % 100);
    if (form < 25) { /* whole rows */
        q->star = true;
        gen_preds(q, 3, false);
        if (chance(25)) q->limit = (int)rr(1, 8);
        if (g_expr) gen_order(q, true, false); /* 1d */
    } else if (form < 40) { /* some columns */
        q->nit = (int)rr(1, 4);
        for (int i = 0; i < q->nit; i++) q->it[i] = (item){F_COL, q->tab, (int)(rnd() % (uint64_t)ncols(q->tab)), 0};
        gen_preds(q, 3, false);
        if (chance(25)) q->limit = (int)rr(1, 8);
        if (g_expr) gen_order(q, true, true);
    } else if (form < 50) { /* the (g, a) index's own shape: aggregates of g under a predicate on g, which imagedb
                             * answers from the index alone (index(ordered, only)); or of a, nullable after the first
                             * column, which the ordered path reads row by row */
        q->tab = 0;
        if (chance(50)) {
            q->gcol = 1;
            q->it[q->nit++] = (item){F_COL, 0, 1, 0};
        }
        q->it[q->nit++] = (item){F_COUNT_STAR, 0, 0, 0};
        int on = chance(60) ? 1 : 2;
        q->it[q->nit++] = (item){(int)rr(F_COUNT, F_MAX), 0, on, 0};
        gen_pred_on(0, 1, &q->pr[q->npr++]);
        if (on == 2 && chance(70)) gen_pred_on(0, 2, &q->pr[q->npr++]);
    } else if (form < 75) { /* aggregates, grouped by g sometimes (t only) */
        q->tab = 0;
        if (chance(50)) {
            q->gcol = 1;
            q->it[q->nit++] = (item){F_COL, 0, 1, 0};
        }
        int k = (int)rr(1, 4);
        for (int i = 0; i < k; i++) {
            int fn = (int)rr(F_COUNT_STAR, F_MAX), c;
            if (fn == F_SUM) c = (int[]){2, 4, 5}[rnd() % 3]; /* a, d, f: sums that every engine keeps exact */
            else if (fn == F_MIN || fn == F_MAX) c = (int[]){0, 1, 2, 3, 4, 5, 6, 8}[rnd() % 8]; /* not BOOL */
            else c = (int)(rnd() % NT);
            q->it[q->nit++] = (item){fn, 0, c, 0};
        }
        gen_preds(q, 3, false);
        if (g_expr && XCOND_ROOM(q) && chance(q->gcol >= 0 ? 35 : 10)) { /* 1e */
            q->hv = gen_hcond(q, 1);
            xmark(q, q->hv);
            if (q->gcol < 0) q->skip |= 1u << D_SQLITE; /* before 3.39 it refuses HAVING without GROUP BY */
        }
    } else { /* a join, rows or aggregates */
        q->tab = 0;
        q->join = chance(50) ? 1 : 2;
        if (g_fns && chance(45)) { /* P2 S3: RIGHT, FULL, CROSS; ON's other condition, a second key pair, USING */
            q->join = (int)rr(3, 5);
            q->jn3 = true;
        }
        if (g_fns && q->join != 5 && chance(30)) q->jx = gen_jcond(q), q->jn3 = true;
        if (g_fns && q->join != 5 && chance(20)) q->jkey2 = q->jn3 = true;
        if (g_fns && q->join != 5 && !q->jx && !q->jkey2 && chance(15)) q->jusing = q->jn3 = true;
        if (chance(70)) {
            q->nit = (int)rr(1, 4);
            q->it[0] = (item){F_COL, 0, 0, 0};
            for (int i = 1; i < q->nit; i++) {
                int tab = (int)rr(0, 1);
                q->it[i] = (item){F_COL, tab, (int)(rnd() % (uint64_t)ncols(tab)), 0};
            }
        } else {
            q->it[q->nit++] = (item){F_COUNT_STAR, 0, 0, 0};
            q->it[q->nit++] = (item){F_COUNT, 1, (int)rr(0, NU - 1), 0};
            q->it[q->nit++] = (item){F_SUM, 1, 2, 0};
        }
        gen_preds(q, 3, true);
        if (q->join == 4) /* P2 S3: FULL: no FULL JOIN in MySQL and MariaDB; SQLite's UNION ALL only for rows */
            q->skip |= 1u << D_MY | 1u << D_MA | (q->it[0].fn == F_COL ? 0u : 1u << D_SQLITE);
        if (q->jx) xmark(q, q->jx);
        if (g_expr && q->it[0].fn == F_COL && q->join <= 2) { /* a join's rows ordered, cut sometimes (1d); RIGHT, FULL and
                                                          * CROSS rows compared as a multiset (P2 S3) */
            gen_order(q, true, false);
            if (q->nord && chance(30)) q->limit = (int)rr(1, 8);
        }
    }
}

static void gen_dml(stmt *q, bool may_fail)
{
    memset(q, 0, sizeof *q);
    q->gcol = -1;
    q->tab = chance(75) ? 0 : 1;
    int r = (int)(rnd() % 100);
    if (r < 40) {
        q->kind = Q_INSERT;
        if (g_expr && chance(30) && g_nisel < 40) { /* P2 S8: INSERT ... SELECT, t's or u's own rows copied */
            q->isel = true;
            q->ikey = (long long)(++g_nisel) << 20;
            if (chance(50)) { /* a list of some columns, in an order of its own: the rest NULL */
                for (int c = 1; c < ncols(q->tab); c++) /* F4: u's tid, a key column, always named under --ckey */
                    if (chance(50) || (g_ckey && q->tab == 1 && c == 1)) q->icol[q->nic++] = c;
                for (int i = q->nic - 1; i > 0; i--) {
                    int j = (int)rr(0, i), c = q->icol[i];
                    q->icol[i] = q->icol[j];
                    q->icol[j] = c;
                }
            }
            gen_preds(q, 2, false);
            if (q->npr < 4) q->pr[q->npr++] = (pred){.tab = q->tab, .col = 0, .op = OP_LT, .a = {.i = 1 << 20}}; /* never a copy */
            else q->isel = false, q->kind = Q_DELETE; /* (no room for the bound: a DELETE of what the predicates pick) */
            goto returning;
        }
        q->nrow = (int)rr(1, 4);
        for (int i = 0; i < q->nrow; i++) gen_row(q->tab, q->row[i]);
        if (may_fail && q->tab == 0 && g_ntids > 1 && chance(15)) { /* a key that may exist: refused everywhere; P2
                                                                     * S13: at any row, so an engine writing them in
                                                                     * order has written the rows before it (the
                                                                     * tables' states after it: none of them kept) */
            int at = (int)rr(0, q->nrow - 1);
            q->row[at][0].i = g_tids[rnd() % (uint64_t)(g_ntids - 1)];
            q->dupkey = true;
        }
        /* P2 S8: an upsert, where every engine run spells it as imagedb does (MySQL, MariaDB and SQL Server do not) */
        if (g_expr && q->tab == 0 && g_ntids > 1 && chance(30)) {
            q->ups = (int)rr(1, 3);
            q->dupkey = false; /* P2 S13: DO NOTHING or DO UPDATE takes an existing key: nothing fails */
            for (int i = 0; i < q->nrow; i++)
                if (chance(50)) q->row[i][0].i = g_tids[rnd() % (uint64_t)g_ntids];
            for (int i = 0; i < q->nrow; i++) /* keys distinct: SQLite's DO UPDATE would meet its own row twice, MERGE
                                                * refuses that and inserts a repeated new key twice */
                for (int j = 0; j < i; j++)
                    if (q->row[j][0].i == q->row[i][0].i) q->row[i][0].i = g_next_id++;
            if (q->ups == 3) {
                for (int i = (int)rr(1, 2); i > 0; i--) {
                    int c = (int)rr(1, ncols(0) - 1);
                    bool dup = false;
                    for (int j = 0; j < q->nus; j++) dup |= q->usc[j] == c;
                    if (dup) continue;
                    q->usinc[q->nus] = (c == 1 || c == 2) && chance(30); /* g, a: small integers, t's plus one */
                    q->usc[q->nus++] = c;
                }
                q->uswhere = chance(30);
            }
            if (g_checks) q->ups = 0; /* F2b-1: PostgreSQL and SQLite check the proposed row before its conflict, MySQL's and
                                       * MariaDB's INSERT IGNORE skips a row a CHECK refuses and SQL Server's MERGE checks only
                                       * what it writes: an INSERT of the drawn rows instead (an existing key fails it alike) */
        }
    } else if (r < 75) {
        q->kind = Q_UPDATE;
        if (g_expr && q->tab == 1 && chance(35)) { /* P2 S8: u from its parent t, one pair a row */
            q->ufrom = true;
            q->nuf = chance(50) ? 1 : 2;
            q->ufc[0] = 2, q->uft[0] = chance(50) ? 1 : 2; /* v = t.g or t.a */
            q->ufc[1] = 3, q->uft[1] = 6;                   /* s = t.s */
            if (q->nuf == 1 && chance(50)) q->ufc[0] = 3, q->uft[0] = 6;
            q->ufg = chance(50) ? (int)rr(0, 4) : -1;
            goto returning;
        }
        q->nset = (int)rr(1, 2);
        for (int i = 0; i < q->nset; i++) {
            q->scol[i] = (int)rr(g_ckey && q->tab == 1 ? 2 : 1, ncols(q->tab) - 1); /* never a key column */
            for (int j = 0; j < i; j++)
                if (q->scol[j] == q->scol[i]) q->scol[i] = 0;
            if (!q->scol[i]) {
                q->nset = i;
                break;
            }
            gen_val(q->tab, q->scol[i], &q->sval[i], 15);
            sample(q->tab, q->scol[i], &q->sval[i]);
        }
        if (!q->nset) {
            q->scol[0] = g_ckey && q->tab == 1 ? 2 : 1;
            q->nset = 1;
            gen_val(q->tab, q->scol[0], &q->sval[0], 15);
        }
        if (g_expr && q->tab == 0 && chance(40)) { /* SETs by trees of their own columns: a, d, f */
            q->nset = (int)rr(1, 2);
            for (int i = 0; i < q->nset; i++) {
                gen_xset(q, i);
                if (i && q->scol[i] == q->scol[0]) q->nset = 1;
            }
        }
        if (g_expr && may_fail && q->tab == 0 && chance(12)) { /* P2 S13: a write failing part way: ABS(x) overflows
                                                                 * where x is INT64_MIN (in SQLite too: its abs()
                                                                 * raises), after the rows before it are written; g
                                                                 * stays 0 to 4. The tables' states after it show
                                                                 * whether any engine kept a row of it */
            q->nset = 1;
            q->scol[0] = 1;
            q->sx[0] = xnew(q, X_MOD, xfn(q, XF_ABS, xcol(q, 0, 3), 0, CT_INT, 0), xlit_int(q, 5));
            q->ufail = true;
        }
        gen_preds(q, 2, false);
    } else {
        q->kind = Q_DELETE;
        if (g_expr && q->tab == 1 && chance(35)) { /* P2 S8: DELETE FROM u USING t */
            q->ufrom = true;
            q->ufg = chance(70) ? (int)rr(0, 4) : -1;
            goto returning;
        }
        gen_preds(q, 2, false);
        if (!q->npr) q->npr = 1, gen_pred(q->tab, &q->pr[0]);
    }
returning:
    if (g_expr && chance(25)) { /* P2 S8: RETURNING some of tab's columns (ret_ok: the dialects with it) */
        for (int i = (int)rr(1, 3); i > 0; i--) {
            int c = (int)rr(0, ncols(q->tab) - 1);
            bool dup = false;
            for (int j = 0; j < q->nret; j++) dup |= q->ret[j] == c;
            if (!dup) q->ret[q->nret++] = c;
        }
    }
}

/* ---- printing, per dialect ------------------------------------------------------------------------------------ */

/* days since 1970-01-01 to a civil date (Howard Hinnant's) */
static void civil(int64_t z, int64_t *y, unsigned *m, unsigned *d)
{
    z += 719468;
    int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    unsigned doe = (unsigned)(z - era * 146097);
    unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t yy = (int64_t)yoe + era * 400;
    unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    unsigned mp = (5 * doy + 2) / 153;
    *d = doy - (153 * mp + 2) / 5 + 1;
    *m = mp < 10 ? mp + 3 : mp - 9;
    *y = yy + (*m <= 2);
}

static int64_t days_from_civil(int64_t y, unsigned m, unsigned d)
{
    y -= m <= 2;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (153 * (m > 2 ? m - 3 : m + 9) + 2) / 5 + d - 1;
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + (int64_t)doe - 719468;
}

static void put_ts(sb *b, int64_t us)
{
    int64_t days = us / 86400000000ll, rem = us % 86400000000ll, y;
    unsigned mo, d;
    civil(days, &y, &mo, &d);
    int64_t s = rem / 1000000, f = rem % 1000000;
    sb_printf(b, "%04" PRId64 "-%02u-%02u %02" PRId64 ":%02" PRId64 ":%02" PRId64 ".%06" PRId64, y, mo, d, s / 3600,
              s / 60 % 60, s % 60, f);
}

/* F3b: a DATE's literal (the day of the microseconds at its midnight) and a TIME's (a day's microseconds) */
static void put_day(sb *b, int64_t us)
{
    int64_t y;
    unsigned mo, d;
    civil(us / 86400000000ll, &y, &mo, &d);
    sb_printf(b, "%04" PRId64 "-%02u-%02u", y, mo, d);
}

static void put_tod(sb *b, int64_t us)
{
    int64_t s = us / 1000000, f = us % 1000000;
    sb_printf(b, "%02" PRId64 ":%02" PRId64 ":%02" PRId64 ".%06" PRId64, s / 3600, s / 60 % 60, s % 60, f);
}

static void put_dec(sb *b, __int128 x)
{
    bool neg = x < 0;
    unsigned __int128 a = neg ? -(unsigned __int128)x : (unsigned __int128)x;
    char dig[64];
    int n = 0;
    unsigned __int128 ip = a / 100;
    do {
        dig[n++] = (char)('0' + (int)(ip % 10));
        ip /= 10;
    } while (ip);
    if (neg) sb_str(b, "-");
    for (int i = n - 1; i >= 0; i--) sb_put(b, &dig[i], 1);
    sb_printf(b, ".%02u", (unsigned)(a % 100));
}

/* P2 S9: imagedb's SELECT run prepared: its literals printed as $n, each kept (its type, its text) for the EXECUTE */
static bool g_pmode, g_pfail;
static struct {
    int t;
    char s[100];
    val v; /* P2 S13: the value itself, for an EXECUTE through API parameters (a NULL typed by its column) */
    int col; /* N1b: printed where a column binds it, 1 its predicate or BETWEEN, 2 VALUES or SET: its parameter may be
              * retyped by value (a NULL in VALUES and SET alone) */
} g_par[48];
static int g_npar;
static int g_lit_col; /* N1b: put_lit is printing a value a column binds (col_lit sets it: 1 a predicate, 2 a write) */

static void put_lit(sb *b, int d, int t, const val *v)
{
    if (g_pmode && d == D_IMDB) { /* P2 S13: a NULL too, typed by its column (C1: EXECUTE keeps a typed NULL) */
        sb lit = {0};
        g_pmode = false;
        put_lit(&lit, d, t, v);
        g_pmode = true;
        if (g_npar >= 48 || !lit.p || lit.n >= sizeof g_par[0].s) {
            g_pfail = true; /* run written out instead */
        } else {
            memcpy(g_par[g_npar].s, lit.p, lit.n);
            g_par[g_npar].s[lit.n] = 0;
            g_par[g_npar].t = t;
            g_par[g_npar].v = *v;
            g_par[g_npar].col = g_lit_col;
            sb_printf(b, "$%d", ++g_npar);
        }
        free(lit.p);
        if (!g_pfail) return;
    }
    if (v->null) {
        sb_str(b, "NULL");
        return;
    }
    switch (t) {
    case CT_INT: sb_printf(b, "%" PRId64, v->i); break;
    case CT_DEC:
        if (d == D_SQLITE) sb_printf(b, "%" PRId64, v->i); /* SQLite keeps DECIMAL as its scaled integer here */
        else put_dec(b, v->i);
        break;
    case CT_FLT: sb_printf(b, "%.2f", v->f); break; /* a multiple of 1/4: exact in two decimals */
    case CT_TXT:
        sb_str(b, "'");
        for (const char *p = v->s; *p; p++) sb_put(b, *p == '\'' ? "''" : p, *p == '\'' ? 2 : 1);
        sb_str(b, "'");
        break;
    case CT_BOOL:
        if (d == D_IMDB || d == D_PG) sb_str(b, v->i ? "true" : "false");
        else if (d == D_MY || d == D_MA) sb_str(b, v->i ? "TRUE" : "FALSE");
        else sb_str(b, v->i ? "1" : "0");
        break;
    case CT_TS:
        if (d == D_SQLITE) sb_printf(b, "%" PRId64, v->i);
        else {
            /* F3b, --time: MySQL 8.4.13 answers a TIME column IN a list of strings that holds a NULL as NULL on every
             * row, the equal one too (ts IN ('13:14:41.210913', NULL); right with TIME '...'; reproduced alone,
             * .work/mysql-defects/probe-timein.sql; MySQL bugs 111409 and 117245): its TIME literals typed */
            if (g_dt == 2 && d == D_MY) sb_str(b, "TIME ");
            sb_str(b, "'");
            if (g_dt == 2) put_tod(b, v->i); /* F3b: 'HH:MM:SS.ffffff' */
            else if (g_dt == 1) put_day(b, v->i); /* 'YYYY-MM-DD' */
            else put_ts(b, v->i);
            if (g_tz && d != D_MA) sb_str(b, "+00:00"); /* --tz: an instant's literal (MariaDB's: its +00:00 session) */
            sb_str(b, "'");
        }
        break;
    }
}

/* N1b: a value printed where a column binds it (its predicate, BETWEEN's bounds, INSERT's VALUES, UPDATE's SET): its
 * parameter, retyped by value, must bind as its literal (docs/n1-design.md §4); a tree's value is never retyped (an INT64
 * there is integer arithmetic, a DECIMAL not) */
static void col_lit(sb *b, int d, int t, const val *v, int kind)
{
    g_lit_col = kind;
    put_lit(b, d, t, v);
    g_lit_col = 0;
}

static bool g_qual; /* SQL Server's ORDER BY: every column qualified (a bare name is the select list's first, and
                     * ambiguous when the list names it twice: SELECT d, d ... ORDER BY d) */
static void put_col(sb *b, const stmt *q, int tab, int col)
{
    if (q->join || g_qual) sb_printf(b, "%s.%s", tname(tab), cols(tab)[col].name);
    else sb_str(b, cols(tab)[col].name);
}

/* a scaled value's text at scale s */
static void put_scaled(sb *b, __int128 x, int s)
{
    bool neg = x < 0;
    unsigned __int128 a = neg ? -(unsigned __int128)x : (unsigned __int128)x;
    char dig[80];
    int n = 0;
    do {
        dig[n++] = (char)('0' + (int)(a % 10));
        a /= 10;
    } while (a || n <= s);
    if (neg) sb_str(b, "-");
    for (int i = n - 1; i >= 0; i--) {
        sb_put(b, &dig[i], 1);
        if (i == s && s > 0) sb_str(b, ".");
    }
}

/* ---- P2 S1's forms in each dialect ----------------------------------------------------------------------------------- */

static void put_x(sb *b, int d, const stmt *q, int k, int pty);

static void put_txt(sb *b, const char *s)
{
    sb_str(b, "'");
    for (const char *p = s; *p; p++) sb_put(b, *p == '\'' ? "''" : p, *p == '\'' ? 2 : 1);
    sb_str(b, "'");
}

/* name(x[, y[, z]]) */
static void put_call(sb *b, int d, const stmt *q, const char *name, int x, int y, int z)
{
    sb_printf(b, "%s(", name);
    put_x(b, d, q, x, -1);
    if (y) sb_str(b, ", "), put_x(b, d, q, y, -1);
    if (z) sb_str(b, ", "), put_x(b, d, q, z, -1);
    sb_str(b, ")");
}

/* x, cast to NUMERIC in PostgreSQL where it is an INT64 (its CEIL, FLOOR, ROUND and SIGN of a bigint are a double's) */
static void put_num_arg(sb *b, int d, const stmt *q, int x)
{
    if (d == D_PG && XN(q, x)->ty == CT_INT) {
        sb_str(b, "CAST(");
        put_x(b, d, q, x, -1);
        sb_str(b, " AS NUMERIC)");
        return;
    }
    put_x(b, d, q, x, -1);
}

static void put_fn(sb *b, int d, const stmt *q, const xnode *n)
{
    const xnode *a = n->l ? XN(q, n->l) : NULL;
    switch (n->fn) {
    case XF_ABS: put_call(b, d, q, "ABS", n->l, 0, 0); return;
    /* SIGN, CEIL, FLOOR and ROUND where imagedb's is an INT64: PostgreSQL's of the NUMERIC put_num_arg makes (or of a
     * double) is a NUMERIC (a double), cast back, so arithmetic over it is an INT64's (FLOOR(19) / 372 truncates to 0:
     * seed 69 of the 2026-11-05 five-engine run). SQL Server's SIGN of a DECIMAL is a DECIMAL (1.00): cast too */
    case XF_SIGN:
        sb_str(b, d == D_MS || d == D_PG ? "CAST(SIGN(" : "SIGN(");
        put_num_arg(b, d, q, n->l);
        sb_str(b, d == D_MS || d == D_PG ? ") AS BIGINT)" : ")");
        return;
    case XF_CEIL:
    case XF_FLOOR:
        if (d == D_PG && n->ty == CT_INT) sb_str(b, "CAST(");
        sb_str(b, n->fn == XF_FLOOR ? "FLOOR(" : d == D_MS ? "CEILING(" : "CEIL(");
        put_num_arg(b, d, q, n->l);
        sb_str(b, d == D_PG && n->ty == CT_INT ? ") AS BIGINT)" : ")");
        return;
    case XF_ROUND: /* SQL Server's needs its places */
        if (d == D_SQLITE && a->ty == CT_INT) { /* SQLite's round is a REAL, inexact past 2^53: an INT64's is itself */
            sb_str(b, "(");
            put_x(b, d, q, n->l, -1);
            sb_str(b, ")");
            return;
        }
        if (d == D_PG && n->ty == CT_INT) sb_str(b, "CAST(");
        sb_str(b, "ROUND(");
        if (d == D_MS && a->ty == CT_DEC) { /* its ROUND keeps the argument's precision, so ROUND(-99.7, 0), -100.0, is
                                             * past numeric(3,1): an overflow (seed 25 of the 2026-11-05 five-engine run).
                                             * A DECIMAL(1,0) zero added gives it one more integer digit, the most a
                                             * rounding adds */
            sb_str(b, "(");
            put_num_arg(b, d, q, n->l);
            sb_str(b, " + CAST(0 AS DECIMAL(1,0)))");
        } else {
            put_num_arg(b, d, q, n->l);
        }
        if (n->a1 >= 0 && d != D_SQLITE) sb_printf(b, ", %" PRId64, n->a1);
        else if (d == D_MS || (d == D_PG && a->ty == CT_DEC) || ((d == D_MY || d == D_MA) && a->ty == CT_DEC)) sb_str(b, ", 0");
        sb_str(b, d == D_PG && n->ty == CT_INT ? ") AS BIGINT)" : ")");
        return;
    case XF_MOD:
        if (d == D_SQLITE || d == D_MS) {
            sb_str(b, "(");
            put_x(b, d, q, n->l, n->ty);
            sb_str(b, " % ");
            put_x(b, d, q, n->r, n->ty);
            sb_str(b, ")");
            return;
        }
        put_call(b, d, q, "MOD", n->l, n->r, 0);
        return;
    case XF_LENGTH:
        if (d == D_MS) { /* LEN drops trailing spaces */
            sb_str(b, "(LEN(");
            put_x(b, d, q, n->l, -1);
            sb_str(b, " + 'x') - 1)");
            return;
        }
        put_call(b, d, q, d == D_IMDB || d == D_SQLITE ? "LENGTH" : "CHAR_LENGTH", n->l, 0, 0);
        return;
    case XF_SUBSTR:
        sb_str(b, d == D_MY || d == D_MA || d == D_MS ? "SUBSTRING(" : "SUBSTR(");
        put_x(b, d, q, n->l, -1);
        sb_printf(b, ", %" PRId64, n->a1);
        if (n->a2 >= 0) sb_printf(b, ", %" PRId64, n->a2);
        else if (d == D_MS) sb_str(b, ", 100000"); /* its SUBSTRING has no two-argument form */
        sb_str(b, ")");
        return;
    case XF_TRIM: put_call(b, d, q, "TRIM", n->l, 0, 0); return;
    case XF_LTRIM: put_call(b, d, q, "LTRIM", n->l, 0, 0); return;
    case XF_RTRIM: put_call(b, d, q, "RTRIM", n->l, 0, 0); return;
    case XF_POSITION: /* POSITION(needle IN text) */
        if (d == D_SQLITE) put_call(b, d, q, "instr", n->r, n->l, 0);
        else if (d == D_MY || d == D_MA) put_call(b, d, q, "LOCATE", n->l, n->r, 0);
        else if (d == D_MS) put_call(b, d, q, "CHARINDEX", n->l, n->r, 0);
        else {
            sb_str(b, "POSITION(");
            put_x(b, d, q, n->l, -1);
            sb_str(b, " IN ");
            put_x(b, d, q, n->r, -1);
            sb_str(b, ")");
        }
        return;
    case XF_COALESCE: put_call(b, d, q, "COALESCE", n->l, n->r, 0); return;
    case XF_NULLIF: put_call(b, d, q, "NULLIF", n->l, n->r, 0); return;
    case XF_LOWER: put_call(b, d, q, "LOWER", n->l, 0, 0); return;
    case XF_UPPER: put_call(b, d, q, "UPPER", n->l, 0, 0); return;
    case XF_REPLACE: put_call(b, d, q, "REPLACE", n->l, n->r, n->x3); return;
    case XF_CONCAT:
        if (d == D_MY || d == D_MA) { /* their || is OR */
            put_call(b, d, q, "CONCAT", n->l, n->r, 0);
            return;
        }
        sb_str(b, "(");
        put_x(b, d, q, n->l, -1);
        sb_str(b, d == D_MS ? " + " : " || ");
        put_x(b, d, q, n->r, -1);
        sb_str(b, ")");
        return;
    }
}

static void put_cast(sb *b, int d, const stmt *q, const xnode *n)
{
    sb_str(b, "CAST(");
    put_x(b, d, q, n->l, -1);
    switch (n->ty) {
    case CT_INT:
        sb_str(b, d == D_IMDB ? " AS INT64)" : d == D_SQLITE ? " AS INTEGER)" : d == D_MY || d == D_MA ? " AS SIGNED)" : " AS BIGINT)");
        return;
    case CT_FLT:
        sb_str(b, d == D_IMDB     ? " AS FLOAT64)"
                  : d == D_SQLITE ? " AS REAL)"
                  : d == D_PG     ? " AS DOUBLE PRECISION)"
                  : d == D_MS     ? " AS FLOAT(53))"
                                  : " AS DOUBLE)");
        return;
    case CT_DEC: sb_printf(b, " AS %s(18,%d))", d == D_PG ? "NUMERIC" : "DECIMAL", n->sc); return;
    default:
        sb_str(b, d == D_MY || d == D_MA ? " AS CHAR CHARACTER SET utf8mb4)" : d == D_MS ? " AS VARCHAR(40))" : " AS TEXT)");
        return;
    }
}

/* a computed TEXT under the columns' binary collation (a constant one would take the server's default) */
static const char *bin_coll(int d)
{
    return d == D_PG   ? " COLLATE \"C\""
           : d == D_MY ? " COLLATE utf8mb4_0900_bin"
           : d == D_MA ? " COLLATE utf8mb4_nopad_bin"
           : d == D_MS ? " COLLATE Latin1_General_100_BIN2_UTF8"
                       : NULL;
}

/* P2 S1: the engines a statement's forms are not put to: ROUND of a FLOAT64, LOWER and UPPER past SQLite (the
 * servers round half to even, map case past ASCII); a computed TEXT compared, NULLIF'd or ordered by MIN or MAX in SQL
 * Server (its comparison pads a trailing space away) */
static bool txt_computed(const stmt *q, int k)
{
    const xnode *n = XN(q, k);
    return n->ty == CT_TXT && n->op != X_COL && n->op != X_TXT && n->op != X_VAL;
}

static void fn_mark(stmt *q, int k)
{
    if (!k) return;
    const xnode *n = XN(q, k);
    const unsigned servers = 1u << D_PG | 1u << D_MY | 1u << D_MA | 1u << D_MS;
    if (n->op == X_FN && n->fn == XF_ROUND && XN(q, n->l)->ty == CT_FLT) q->skip |= servers;
    if (n->op == X_FN && (n->fn == XF_LOWER || n->fn == XF_UPPER)) q->skip |= servers;
    if ((n->op == X_CMP || n->op == X_LIKE || n->op == X_IN || (n->op == X_FN && n->fn == XF_NULLIF) ||
         (n->op == X_AGG && (n->fn == F_MIN || n->fn == F_MAX))) &&
        n->l && txt_computed(q, n->l))
        q->skip |= 1u << D_MS;
    fn_mark(q, n->l);
    fn_mark(q, n->r);
    fn_mark(q, n->x3);
}

/* a tree in dialect d, fully parenthesised (so "a - -5" never prints "--", a comment). Integer literals are BIGINT
 * in PostgreSQL and SQL Server (their bare literals are 32-bit); an INT64 / is DIV in MySQL and MariaDB, div() in
 * PostgreSQL where an operand is its numeric SUM; a DECIMAL quotient is rounded at imagedb's scale from one computed
 * far past it (PostgreSQL at 30 places, MySQL and MariaDB with div_precision_increment 30). SQLite (scaled) takes a
 * DECIMAL literal as its scaled integer in a DECIMAL tree, as a REAL in a FLOAT64 one. */
static void put_pred(sb *b, int d, const stmt *q, const pred *p);

static void put_x(sb *b, int d, const stmt *q, int k, int pty)
{
    const xnode *n = XN(q, k);
    if ((n->op == X_FN || n->op == X_CASE || n->op == X_CAST) && n->ty == CT_TXT && bin_coll(d)) { /* P2 S1 */
        sb_str(b, "(");
        if (n->op == X_FN) put_fn(b, d, q, n);
        else if (n->op == X_CAST) put_cast(b, d, q, n);
        else {
            sb_str(b, "CASE WHEN ");
            put_x(b, d, q, n->l, -1);
            sb_str(b, " THEN ");
            put_x(b, d, q, n->r, -1);
            if (n->x3) sb_str(b, " ELSE "), put_x(b, d, q, n->x3, -1);
            sb_str(b, " END");
        }
        sb_str(b, bin_coll(d));
        sb_str(b, ")");
        return;
    }
    switch (n->op) {
    case X_FN: put_fn(b, d, q, n); return;
    case X_CAST: put_cast(b, d, q, n); return;
    case X_CASE:
        sb_str(b, "(CASE WHEN ");
        put_x(b, d, q, n->l, -1);
        sb_str(b, " THEN ");
        put_x(b, d, q, n->r, n->ty);
        if (n->x3) sb_str(b, " ELSE "), put_x(b, d, q, n->x3, n->ty);
        sb_str(b, " END)");
        return;
    case X_TXT: put_txt(b, n->s); return;
    case X_NULL: sb_str(b, "NULL"); return;
    case X_VAL: {
        val v;
        memset(&v, 0, sizeof v);
        v.i = n->i;
        v.f = n->f;
        snprintf(v.s, sizeof v.s, "%s", n->s);
        put_lit(b, d, n->ty, &v);
        return;
    }
    case X_LIST: return; /* its elements: printed by their X_IN */
    case X_SUBQ: { /* P2 S4: (SELECT y FROM w [WHERE c]), EXISTS (SELECT 1 ...), (SELECT MAX(y) ...) */
        static const char *const AG[] = {"", "COUNT", "COUNT", "SUM", "MIN", "MAX", "AVG"};
        sb_str(b, n->fn == 1 ? "(EXISTS (SELECT " : "(SELECT ");
        if (n->fn == 1 && n->l) put_x(b, d, q, n->l, XN(q, n->l)->ty); /* P2 S11: a SELECT list that fails */
        else if (n->fn == 1) sb_str(b, "1");
        else if (n->fn == 3) sb_str(b, "MAX("), put_x(b, d, q, n->l, XN(q, n->l)->ty), sb_str(b, ")"); /* P2 S11 */
        else if ((n->fn == 0 || n->fn == 4) && n->qual) /* P2 S4b; S19: the alias the outer table's name */
            sb_printf(b, "%s.%s", n->qual == 3 ? tname(!n->tab) : "ci", cols(n->tab)[n->col].name);
        else if (n->fn == 0 || n->fn == 4) put_col(b, q, n->tab, n->col); /* P2 S11: 4, a value of a column */
        else if (n->fn == 2 && n->i == F_COUNT_STAR) sb_str(b, "COUNT(*)");
        else if (n->fn == 2 && n->qual)
            sb_printf(b, "%s(%s.%s)", AG[n->i], n->qual == 3 ? tname(!n->tab) : "ci", cols(n->tab)[n->col].name);
        else if (n->fn == 2) sb_printf(b, "%s(", AG[n->i]), put_col(b, q, n->tab, n->col), sb_str(b, ")");
        if (n->qual == 3) sb_printf(b, " FROM %s AS %s", srcn(n->tab), tname(!n->tab)); /* P2 S19 */
        else if (n->qual) sb_printf(b, " FROM %s AS ci", srcn(n->tab));
        else sb_printf(b, " FROM %s", src(n->tab));
        if (n->x3) sb_str(b, " WHERE "), put_x(b, d, q, n->x3, -1);
        sb_str(b, n->fn == 1 ? "))" : ")");
        return;
    }
    case X_IN: {
        const xnode *o = XN(q, n->l);
        if (XN(q, n->r)->op == X_SUBQ) { /* P2 S4 */
            sb_str(b, "(");
            if (o->op == X_COL) put_col(b, q, o->tab, o->col);
            else put_x(b, d, q, n->l, -1);
            sb_str(b, n->fn ? " NOT IN " : " IN ");
            put_x(b, d, q, n->r, -1);
            sb_str(b, ")");
            return;
        }
        sb_str(b, "(");
        if (o->op == X_COL) put_col(b, q, o->tab, o->col); /* SQL Server's BIT bare: k IN (1, 0) */
        else put_x(b, d, q, n->l, -1);
        sb_str(b, n->fn ? " NOT IN (" : " IN (");
        for (int li = n->r, first = 1; li; li = XN(q, li)->r, first = 0) {
            if (!first) sb_str(b, ", ");
            put_x(b, d, q, XN(q, li)->l, -1);
        }
        sb_str(b, "))");
        return;
    }
    case X_LIKE:
        sb_str(b, "(");
        put_x(b, d, q, n->l, -1);
        sb_str(b, n->fn ? " NOT LIKE " : " LIKE ");
        put_txt(b, n->s);
        sb_str(b, " ESCAPE '!')");
        return;
    case X_COL:
        if (n->qual) { /* P2 S4b: a correlated subquery's own column by its alias, or the outer table's by name */
            if (n->qual == 5) sb_str(b, cols(n->tab)[n->col].name); /* P2 S19: the outer one, bare */
            else sb_printf(b, "%s.%s", n->qual == 1 ? "ci" : n->qual == 4 ? tname(!n->tab) : tname(n->tab), cols(n->tab)[n->col].name);
            return;
        }
        if (d == D_MS && cols(n->tab)[n->col].t == CT_BOOL) { /* T-SQL has no bare boolean: its BIT, as a condition */
            sb_str(b, "(");
            put_col(b, q, n->tab, n->col);
            sb_str(b, " = 1)");
            return;
        }
        put_col(b, q, n->tab, n->col);
        return;
    case X_PRED: /* a plain predicate, printed as the top level prints one */
        sb_str(b, "(");
        put_pred(b, d, q, &q->xp[n->col]);
        sb_str(b, ")");
        return;
    case X_NOT:
        sb_str(b, "(NOT ");
        put_x(b, d, q, n->l, n->ty);
        sb_str(b, ")");
        return;
    case X_AND:
    case X_OR:
        sb_str(b, "(");
        put_x(b, d, q, n->l, n->ty);
        sb_str(b, n->op == X_AND ? " AND " : " OR ");
        put_x(b, d, q, n->r, n->ty);
        sb_str(b, ")");
        return;
    case X_CMP:
        sb_str(b, "(");
        put_x(b, d, q, n->l, -1);
        if (n->fn == OP_ISNULL || n->fn == OP_NOTNULL) {
            sb_str(b, n->fn == OP_ISNULL ? " IS NULL)" : " IS NOT NULL)");
            return;
        }
        if (n->fn == OP_BETWEEN) {
            sb_str(b, " BETWEEN ");
            put_x(b, d, q, n->r, -1);
            sb_str(b, " AND ");
            put_x(b, d, q, n->x3, -1);
        } else {
            sb_printf(b, " %s ", OPS[n->fn]);
            put_x(b, d, q, n->r, -1);
        }
        sb_str(b, ")");
        return;
    case X_INT:
        if (d == D_PG || d == D_MS) sb_printf(b, "CAST(%" PRId64 " AS BIGINT)", n->i);
        else if (n->i < 0) sb_printf(b, "(%" PRId64 ")", n->i);
        else sb_printf(b, "%" PRId64, n->i);
        return;
    case X_DEC:
        if (d == D_SQLITE && n->scaled) { /* a SET's d +- literal: the scaled integer */
            sb_printf(b, "(%" PRId64 ")", n->i);
            return;
        }
        sb_str(b, "(");
        put_scaled(b, n->i, n->lscale);
        sb_str(b, ")");
        return;
    case X_NEG:
        sb_str(b, "(-");
        put_x(b, d, q, n->l, n->ty);
        sb_str(b, ")");
        return;
    case X_AGG: {
        static const char *const FN[] = {"", "COUNT", "COUNT", "SUM", "MIN", "MAX", "AVG"};
        /* P2 S2: FILTER (WHERE c) native in imagedb, SQLite and PostgreSQL; the others' agg(CASE WHEN c THEN x END),
         * COUNT(*)'s COUNT(CASE WHEN c THEN 1 END) */
        bool native = d == D_IMDB || d == D_SQLITE || d == D_PG, rewrite = n->x3 && !native;
        if (n->fn == F_COUNT_STAR) {
            if (rewrite) {
                sb_str(b, "COUNT(CASE WHEN ");
                put_x(b, d, q, n->x3, -1);
                sb_str(b, " THEN 1 END)");
                return;
            }
            sb_str(b, "COUNT(*)");
            if (n->x3) sb_str(b, " FILTER (WHERE "), put_x(b, d, q, n->x3, -1), sb_str(b, ")");
            return;
        }
        if (n->dist || n->x3) {
            bool cast = n->fn == F_SUM && n->ty == CT_INT && (d == D_PG || d == D_MY || d == D_MA);
            if (cast) sb_str(b, "CAST(");
            sb_printf(b, "%s(%s", FN[n->fn], n->dist ? "DISTINCT " : "");
            if (rewrite) sb_str(b, "CASE WHEN "), put_x(b, d, q, n->x3, -1), sb_str(b, " THEN ");
            put_x(b, d, q, n->l, n->ty);
            sb_str(b, rewrite ? " END)" : ")");
            if (n->x3 && native) sb_str(b, " FILTER (WHERE "), put_x(b, d, q, n->x3, -1), sb_str(b, ")");
            if (cast) sb_str(b, d == D_PG ? " AS BIGINT)" : " AS SIGNED)");
            return;
        }
        /* an integer SUM is NUMERIC in PostgreSQL and DECIMAL in MySQL and MariaDB, which never overflow: cast to
         * imagedb's INT64, so arithmetic over it overflows where imagedb's does (its values stay far inside) */
        if (n->fn == F_AVG && n->ty == CT_DEC && (d == D_PG || d == D_MY || d == D_MA)) {
            /* imagedb's AVG of an INT64 or a DECIMAL: SUM / COUNT at its scale, rounded half away from zero; theirs
             * SUM / COUNT computed far past it, as a DECIMAL quotient is (PostgreSQL at 30 places, MySQL and MariaDB by
             * div_precision_increment 30), then rounded there. SQLite (a REAL) and SQL Server (an INT64's AVG an
             * INT64) are not asked (lite_ok, ms_ok) */
            sb_str(b, d == D_PG ? "ROUND(CAST(SUM(" : "ROUND(SUM(");
            put_x(b, d, q, n->l, -1);
            sb_str(b, d == D_PG ? ") AS NUMERIC(70,30)) / COUNT(" : ") / COUNT(");
            put_x(b, d, q, n->l, -1);
            sb_printf(b, "), %d)", n->sc);
            return;
        }
        bool cast = n->fn == F_SUM && n->ty == CT_INT && (d == D_PG || d == D_MY || d == D_MA);
        if (cast) sb_str(b, "CAST(");
        sb_printf(b, "%s(", FN[n->fn]);
        put_x(b, d, q, n->l, n->ty);
        sb_str(b, !cast ? ")" : d == D_PG ? ") AS BIGINT)" : ") AS SIGNED)");
        return;
    }
    default:
        break;
    }
    if (n->op == X_DIV && n->ty == CT_INT && (d == D_MY || d == D_MA)) { /* their / of integers is a DECIMAL */
        sb_str(b, "(");
        put_x(b, d, q, n->l, n->ty);
        sb_str(b, " DIV ");
        put_x(b, d, q, n->r, n->ty);
        sb_str(b, ")");
        return;
    }
    if (n->op == X_DIV && n->ty == CT_DEC && (d == D_PG || d == D_MY || d == D_MA)) {
        sb_str(b, d == D_PG ? "ROUND(CAST(" : "ROUND((");
        put_x(b, d, q, n->l, n->ty);
        sb_str(b, d == D_PG ? " AS NUMERIC(70,30)) / " : ") / ");
        put_x(b, d, q, n->r, n->ty);
        sb_printf(b, ", %d)", n->sc);
        return;
    }
    static const char *const OP[] = {"", "", "", "", " + ", " - ", " * ", " / ", " % "};
    sb_str(b, "(");
    put_x(b, d, q, n->l, n->ty);
    sb_str(b, OP[n->op]);
    put_x(b, d, q, n->r, n->ty);
    sb_str(b, ")");
}

static void put_pred(sb *b, int d, const stmt *q, const pred *p)
{
    if (p->bt) { /* a condition (1c) */
        put_x(b, d, q, p->bt, -1);
        return;
    }
    if (p->lx) { /* trees */
        put_x(b, d, q, p->lx, -1);
        if (p->op == OP_ISNULL || p->op == OP_NOTNULL) {
            sb_str(b, p->op == OP_ISNULL ? " IS NULL" : " IS NOT NULL");
            return;
        }
        if (p->op == OP_BETWEEN) {
            sb_str(b, " BETWEEN ");
            put_x(b, d, q, p->ax, -1);
            sb_str(b, " AND ");
            put_x(b, d, q, p->bx, -1);
            return;
        }
        sb_printf(b, " %s ", OPS[p->op]);
        put_x(b, d, q, p->ax, -1);
        return;
    }
    put_col(b, q, p->tab, p->col);
    int t = cols(p->tab)[p->col].t;
    switch (p->op) {
    case OP_ISNULL: sb_str(b, " IS NULL"); break;
    case OP_NOTNULL: sb_str(b, " IS NOT NULL"); break;
    case OP_BETWEEN:
        sb_str(b, " BETWEEN ");
        col_lit(b, d, t, &p->a, 1);
        sb_str(b, " AND ");
        col_lit(b, d, t, &p->b, 1);
        break;
    default:
#ifdef ORACLE_MUTATE /* the oracle's own check: imagedb is sent <= where the others get <, which it must catch */
        if (d == D_IMDB && p->op == OP_LT) {
            sb_str(b, " <= ");
            col_lit(b, d, t, &p->a, 1);
            break;
        }
#endif
        sb_printf(b, " %s ", OPS[p->op]);
        col_lit(b, d, t, &p->a, 1);
    }
}

static void put_where(sb *b, int d, const stmt *q)
{
    for (int i = 0; i < q->npr; i++) {
        sb_str(b, i ? " AND " : " WHERE ");
        put_pred(b, d, q, &q->pr[i]);
    }
}

/* SELECT item i */
static void put_item(sb *b, int d, const stmt *q, int i)
{
    static const char *const FN[] = {"", "COUNT", "COUNT", "SUM", "MIN", "MAX", "AVG"};
    const item *it = &q->it[i];
    if (it->ex) put_x(b, d, q, it->ex, -1);
    else if (it->fn == F_COL) put_col(b, q, it->tab, it->col);
    else if (it->fn == F_COUNT_STAR) sb_str(b, "COUNT(*)");
    else {
        sb_printf(b, "%s(", FN[it->fn]);
        put_col(b, q, it->tab, it->col);
        sb_str(b, ")");
    }
}

/* an ORDER BY key's expression; a position as written, but where it must be repeated (an IS NULL key) the item */
static void put_okey_expr(sb *b, int d, const stmt *q, const struct okey *k, bool spelled)
{
    if (k->pos && !spelled) sb_printf(b, "%d", k->pos);
    else if (k->pos && q->star) put_col(b, q, q->tab, k->pos - 1);
    else if (k->pos) put_item(b, d, q, k->pos - 1);
    else if (k->ex) put_x(b, d, q, k->ex, -1);
    else put_col(b, q, k->tab, k->col);
}

/* an ORDER BY key with its NULLs placed: PostgreSQL, SQLite and imagedb say NULLS FIRST/LAST; MySQL and MariaDB have
 * none (NULL is their least), so a key (k IS NULL) goes first; SQL Server, the same as CASE */
/* for SQL Server, which refuses a column named twice in ORDER BY (a position counts as its item's column): has the
 * column key k names (a position of a plain item, a bare column tree, a column key) been a key already? Marks it if
 * not. A repeated column orders nothing more, so dropping it keeps the order; a position of an item that is no column
 * repeats as that position; a tree key that is no column is taken as new */
static bool key_seen(const stmt *q, const struct okey *k, int seen[][2], int *nseen)
{
    int tab = -1, col = -1;
    const xnode *n = NULL;
    if (k->pos && q->star) {
        tab = q->tab;
        col = k->pos - 1;
    } else if (k->pos) {
        const item *it = &q->it[k->pos - 1];
        if (it->ex && XN(q, it->ex)->op == X_COL) n = XN(q, it->ex);
        else if (it->ex || it->fn != F_COL) tab = -2, col = k->pos; /* an item that is no column: its position */
        else tab = it->tab, col = it->col;
    } else if (k->ex) {
        n = XN(q, k->ex);
    } else {
        tab = k->tab;
        col = k->col;
    }
    if (n) {
        if (n->op != X_COL) return false;
        tab = n->tab;
        col = n->col;
    }
    for (int i = 0; i < *nseen; i++)
        if (seen[i][0] == tab && seen[i][1] == col) return true;
    if (*nseen < 8) {
        seen[*nseen][0] = tab;
        seen[*nseen][1] = col;
        (*nseen)++;
    }
    return false;
}

/* a constant: no column, aggregate or plain predicate in it (never NULL: no NULL literal is drawn) */
static bool x_const(const stmt *q, int k)
{
    if (!k) return true;
    const xnode *n = XN(q, k);
    if (n->op == X_COL || n->op == X_AGG || n->op == X_PRED) return false;
    return x_const(q, n->l) && x_const(q, n->r) && x_const(q, n->x3);
}

/* the key orders by a constant (a position of a constant item: SQL Server takes it, but refuses a CASE over it) */
static bool okey_const(const stmt *q, const struct okey *k)
{
    if (k->pos) return !q->star && q->it[k->pos - 1].ex && x_const(q, q->it[k->pos - 1].ex);
    return k->ex && x_const(q, k->ex);
}

static void put_okey(sb *b, int d, const stmt *q, const struct okey *k)
{
    if (d == D_MY || d == D_MA) {
        sb_str(b, "(");
        put_okey_expr(b, d, q, k, true);
        sb_str(b, ") IS NULL");
        sb_str(b, k->nf ? " DESC, " : ", ");
        put_okey_expr(b, d, q, k, false);
        if (k->desc) sb_str(b, " DESC");
        return;
    }
    put_okey_expr(b, d, q, k, false);
    sb_str(b, k->desc ? " DESC" : "");
    sb_str(b, k->nf ? " NULLS FIRST" : " NULLS LAST");
}

/* SQL Server refuses an ORDER BY item that its folding makes a constant: COALESCE(2.32, t.d), CASE WHEN 11 = -6 THEN
 * t.d END, the CASE WHEN k IS NULL over either, or that CASE over a position whose item folds (seeds 14, 25, 43, 49, 93
 * of the 2026-11-05 five-engine run). A constant orders nothing, so each item it names is left out and the statement
 * run again (ms_drop_constants): g_ms_drop holds them, numbered over the list as printed with none left out, and
 * g_ms_at maps a printed position back to that numbering. Only the statement's own ORDER BY comes here: a set
 * operation's and a window's are printed apart */
static unsigned long long g_ms_drop;
static int g_ms_item, g_ms_at[64], g_ms_nat;
static long g_ms_dropped;

/* the next ORDER BY item (SQL Server): false when it is one left out, else its comma */
static bool ms_item(sb *b, bool *first)
{
    int i = g_ms_item++;
    if (i < 64 && (g_ms_drop >> i & 1)) return false;
    if (!*first) sb_str(b, ", ");
    *first = false;
    if (g_ms_nat < 64) g_ms_at[g_ms_nat++] = i;
    return true;
}

/* a key in SQL Server's words: NULLs placed by a CASE before it (none over a constant: never NULL, and refused) */
static void put_okey_ms(sb *b, const stmt *q, const struct okey *k, bool *first)
{
    if (!okey_const(q, k) && ms_item(b, first)) {
        sb_str(b, "CASE WHEN ");
        put_okey_expr(b, D_MS, q, k, true);
        sb_str(b, " IS NULL THEN 1 ELSE 0 END");
        if (k->nf) sb_str(b, " DESC");
    }
    if (ms_item(b, first)) {
        put_okey_expr(b, D_MS, q, k, false);
        if (k->desc) sb_str(b, " DESC");
    }
}

/* the join's FROM: t JOIN | LEFT | RIGHT | FULL | CROSS JOIN u, ON t.id = u.tid [AND t.s = u.s] [AND cond] or USING (s)
 * (P2 S3; SQL Server has no USING: its ON). swap: u first (SQLite 3.37's RIGHT JOIN, written as the LEFT JOIN it is,
 * and the second half of its FULL JOIN) */
static void put_join(sb *b, int d, const stmt *q, int kind, bool swap)
{
    static const char *const KW[] = {"", " JOIN ", " LEFT JOIN ", " RIGHT JOIN ", " FULL JOIN ", " CROSS JOIN "};
    sb_printf(b, " FROM %s%s%s", src(swap), KW[kind], src(!swap));
    if (kind == 5) return;
    if (q->jusing && d != D_MS) {
        sb_str(b, " USING (s)");
        return;
    }
    sb_str(b, q->jusing ? " ON t.s = u.s" : " ON t.id = u.tid");
    if (q->jkey2) sb_str(b, " AND t.s = u.s");
    if (q->jx) sb_str(b, " AND "), put_x(b, d, q, q->jx, -1);
}

/* P2 S3: ON's other condition: a column of u against a literal, or a column of each side compared */
static int gen_jcond(stmt *q)
{
    int k;
    if (chance(50)) {
        int lit = xlit_int(q, rr(-400, 400));
        k = xbool(q, X_CMP, xcol(q, 1, 2), lit);
    } else {
        int c0 = xcol(q, 0, (int[]){1, 2}[rnd() % 2]);
        k = xbool(q, X_CMP, c0, xcol(q, 1, 2));
    }
    XN(q, k)->fn = (int)rr(OP_EQ, OP_GE);
    return k;
}

/* P2 S5: a set operation: its SELECTs, their operators, its tail (ORDER BY the one column's position) */
static void print_setop(sb *b, int d, const stmt *q)
{
    static const char *const OP[] = {"UNION", "UNION ALL", "INTERSECT", "EXCEPT"};
    for (int a = 0; a < q->narm; a++) {
        const struct sarm *m = &q->arm[a];
        if (a) sb_printf(b, " %s ", OP[q->armop[a]]);
        sb_str(b, "SELECT ");
        for (int c = 0; c < q->ncol; c++) sb_printf(b, "%s%s", c ? ", " : "", cols(m->tab)[m->col[c]].name);
        sb_printf(b, " FROM %s", src(m->tab));
        if (m->has_pr) {
            sb_str(b, " WHERE ");
            put_pred(b, d, q, &m->pr);
        }
    }
    if (!q->stail) return;
    sb_printf(b, " ORDER BY 1%s", q->sdesc ? " DESC" : "");
    if (d == D_MS) {
        sb_printf(b, " OFFSET %d ROWS", q->soff);
        if (q->slim) sb_printf(b, " FETCH NEXT %d ROWS ONLY", q->slim);
        return;
    }
    if (q->slim) sb_printf(b, " LIMIT %d", q->slim);
    else if (q->soff && d == D_SQLITE) sb_str(b, " LIMIT -1");
    else if (q->soff && (d == D_MY || d == D_MA)) sb_str(b, " LIMIT 18446744073709551615");
    if (q->soff) sb_printf(b, " OFFSET %d", q->soff);
}

/* P2 S5: WITH RECURSIVE, printed as each dialect writes it (T-SQL: no RECURSIVE) */
static void print_rec(sb *b, int d, const stmt *q)
{
    const char *rk = d == D_MS ? "WITH" : "WITH RECURSIVE", *op = q->rall ? "UNION ALL" : "UNION";
    if (q->rec == 3)
        sb_printf(b, "%s r(x) AS (SELECT %s FROM %s WHERE g IS NOT NULL %s SELECT x + 1 FROM r WHERE x < 6) SELECT "
                     "COUNT(*), SUM(x) FROM r", rk, d == D_PG || d == D_MS ? "CAST(g AS BIGINT)" : "g", src(0), op); /* F3a: g a
                     * SMALLINT, x + 1 an integer: PostgreSQL and SQL Server want the two parts' types alike */
    else if (q->rec == 1)
        sb_printf(b, "%s n(i) AS (SELECT 1 %s SELECT i + 1 FROM n WHERE i < %d) SELECT COUNT(*), SUM(i) FROM n", rk, op, q->rk);
    else
        sb_printf(b, "%s r(x, depth) AS (SELECT %s%" PRId64 "%s, 0 %s SELECT u.id, r.depth + 1 FROM r JOIN %s ON u.tid = r.x WHERE "
                     "r.depth < 6) SELECT COUNT(*), SUM(x) FROM r",
                  rk, d == D_PG || d == D_MS ? "CAST(" : "", q->rstart, d == D_PG || d == D_MS ? " AS BIGINT)" : "", op, src(1)); /* the start
                  * a BIGINT, as u.id is: PostgreSQL and SQL Server want the two parts' types alike (MySQL's CAST has no
                  * BIGINT) */
}

/* P2 S6: the window statement, each dialect alike (T-SQL writes the frame the same; its default is the same) */
static void print_win(sb *b, int d, const stmt *q)
{
    static const char *const F[] = {"ROW_NUMBER", "RANK", "DENSE_RANK", "NTILE", "LAG", "LEAD", "FIRST_VALUE", "LAST_VALUE",
                                    "SUM", "COUNT", "MIN", "MAX"};
    const char *col = cols(0)[q->wcol].name;
    sb_printf(b, "SELECT id, %s(", F[q->wfn]);
    if (q->wfn == WO_NTILE) sb_printf(b, "%d", q->wk);
    else if (q->wfn == WO_LAG || q->wfn == WO_LEAD) {
        sb_printf(b, "%s, %d", col, q->wk);
        if (q->wdef) sb_str(b, cols(0)[q->wcol].t == CT_TXT ? ", 'none'" : ", -1");
    } else if (q->wfn >= WO_FIRST) sb_str(b, col);
    sb_str(b, ") OVER (");
    if (q->wpart) sb_str(b, "PARTITION BY g ");
    sb_printf(b, "ORDER BY id %% 3%s", q->wdesc ? " DESC" : "");
    if (q->wtotal) sb_printf(b, ", id%s", q->wdesc ? " DESC" : "");
    if (q->wframe) switch (q->wkind) { /* P2 S12: the shapes a frame slides in; empty frames at a partition's end (2) */
        case 0: sb_printf(b, " ROWS BETWEEN %d PRECEDING AND %d FOLLOWING", q->wlo, q->whi); break;
        case 1: sb_str(b, " ROWS BETWEEN CURRENT ROW AND UNBOUNDED FOLLOWING"); break;
        case 2: sb_printf(b, " ROWS BETWEEN %d FOLLOWING AND %d FOLLOWING", q->whi, q->whi + q->wlo); break;
        case 3: sb_printf(b, " ROWS BETWEEN %d PRECEDING AND UNBOUNDED FOLLOWING", q->wlo); break;
        default: sb_str(b, " RANGE BETWEEN CURRENT ROW AND UNBOUNDED FOLLOWING"); break;
        }
    sb_printf(b, ") AS w FROM %s", src(0));
    if (q->npr) {
        sb_str(b, " WHERE ");
        put_pred(b, d, q, &q->pr[0]);
    }
}

/* P2 S8: RETURNING where the dialect has it (MySQL has none, SQL Server writes OUTPUT, MariaDB none on UPDATE): there
 * the rows are compared, elsewhere the count */
static bool ret_ok(int d, const stmt *q)
{
    return q->nret && (d == D_IMDB || d == D_SQLITE || d == D_PG ||
                       (d == D_MA && q->kind != Q_UPDATE && !q->ups && !q->ufrom)); /* MariaDB: not with an upsert or a
                                                                                * multi-table DELETE */
}

/* P2 S8: ON CONFLICT, spelled as imagedb, SQLite and PostgreSQL spell it (never drawn with the others on); t's columns
 * qualified (unqualified is ambiguous in imagedb and PostgreSQL, the existing row's in SQLite) */
static void put_ups(sb *b, const stmt *q)
{
    if (!q->ups) return;
    sb_str(b, q->ups == 1 ? " ON CONFLICT DO NOTHING" : q->ups == 2 ? " ON CONFLICT (id) DO NOTHING" : " ON CONFLICT (id) DO UPDATE SET ");
    for (int i = 0; q->ups == 3 && i < q->nus; i++) {
        const char *c = cols(0)[q->usc[i]].name;
        if (q->usinc[i]) sb_printf(b, "%s%s = t.%s + 1", i ? ", " : "", c, c);
        else sb_printf(b, "%s%s = excluded.%s", i ? ", " : "", c, c);
    }
    if (q->ups == 3 && q->uswhere) sb_str(b, " WHERE excluded.a > t.a");
}

static void put_ret(sb *b, int d, const stmt *q)
{
    for (int i = 0; ret_ok(d, q) && i < q->nret; i++) /* with FROM or USING qualified: a name in both is ambiguous */
        sb_printf(b, "%s%s%s%s", i ? ", " : " RETURNING ", q->ufrom ? tname(q->tab) : "", q->ufrom ? "." : "", cols(q->tab)[q->ret[i]].name);
}

/* P2 S8: DO UPDATE in MySQL's and MariaDB's words: ON DUPLICATE KEY UPDATE, the proposal MySQL's row alias new
 * (MariaDB: VALUES(c)); a WHERE as IF() on each assignment, its column a assigned last (an assignment sees the ones
 * before it); t's own value plus one the column's, bare. DO NOTHING is INSERT IGNORE (only key conflicts arise: the
 * generated rows are valid) */
static void put_ups_my(sb *b, int d, const stmt *q)
{
    if (d == D_MY) sb_str(b, " AS new");
    sb_str(b, " ON DUPLICATE KEY UPDATE ");
    int ord[3], n = 0;
    for (int i = 0; i < q->nus; i++)
        if (!(q->uswhere && q->usc[i] == 2)) ord[n++] = i;
    for (int i = 0; i < q->nus; i++)
        if (q->uswhere && q->usc[i] == 2) ord[n++] = i;
    for (int k = 0; k < n; k++) {
        const char *c = cols(0)[q->usc[ord[k]]].name;
        char nv[80], nval[200];
        if (d == D_MY) snprintf(nv, sizeof nv, "new.%s", c);
        else snprintf(nv, sizeof nv, "VALUES(%s)", c);
        const char *me = d == D_MY ? "t." : ""; /* MySQL: a bare column is ambiguous beside the row alias new, which has it */
        if (q->usinc[ord[k]]) snprintf(nval, sizeof nval, "%s%s + 1", me, c);
        else snprintf(nval, sizeof nval, "%s", nv);
        if (q->uswhere) sb_printf(b, "%s%s = IF(%s > %sa, %s, %s%s)", k ? ", " : "", c, d == D_MY ? "new.a" : "VALUES(a)", me, nval, me, c);
        else sb_printf(b, "%s%s = %s", k ? ", " : "", c, nval);
    }
}

/* P2 S8: an upsert in SQL Server's words: MERGE from the proposed rows, each value cast to its column's type (a VALUES
 * column NULL throughout would be an int, which DATETIME2 refuses), ON the key; DO NOTHING without WHEN MATCHED, DO
 * UPDATE's WHERE the match's AND. The keys within one statement are distinct (gen_dml): MERGE refuses a target row
 * matched twice and would insert a repeated new key twice */
static void print_merge(sb *b, const stmt *q)
{
    static const char *const MT[] = {"BIGINT", "DECIMAL(12,2)", "FLOAT(53)", "VARCHAR(255)", "BIT", "DATETIME2(6)"};
    static const char *const MD[] = {"BIGINT", "DECIMAL(12,2)", "FLOAT(53)", "VARCHAR(255)", "BIT", "DATE"};    /* F3b */
    static const char *const MTM[] = {"BIGINT", "DECIMAL(12,2)", "FLOAT(53)", "VARCHAR(255)", "BIT", "TIME(6)"};
    static const char *const MTZ[] = {"BIGINT", "DECIMAL(12,2)", "FLOAT(53)", "VARCHAR(255)", "BIT", "DATETIMEOFFSET(6)"};
    sb_str(b, "MERGE INTO t AS tgt USING (VALUES ");
    for (int r = 0; r < q->nrow; r++) {
        sb_str(b, r ? ", (" : "(");
        for (int c = 0; c < ncols(0); c++) {
            sb_str(b, c ? ", CAST(" : "CAST(");
            put_lit(b, D_MS, cols(0)[c].t, &q->row[r][c]);
            sb_printf(b, " AS %s)", (g_tz ? MTZ : g_dt == 1 ? MD : g_dt == 2 ? MTM : MT)[cols(0)[c].t]);
        }
        sb_str(b, ")");
    }
    sb_str(b, ") AS src (");
    for (int c = 0; c < ncols(0); c++) sb_printf(b, "%s%s", c ? ", " : "", cols(0)[c].name);
    sb_str(b, ") ON tgt.id = src.id");
    if (q->ups == 3) {
        sb_str(b, q->uswhere ? " WHEN MATCHED AND src.a > tgt.a THEN UPDATE SET " : " WHEN MATCHED THEN UPDATE SET ");
        for (int i = 0; i < q->nus; i++) {
            const char *c = cols(0)[q->usc[i]].name;
            if (q->usinc[i]) sb_printf(b, "%s%s = tgt.%s + 1", i ? ", " : "", c, c);
            else sb_printf(b, "%s%s = src.%s", i ? ", " : "", c, c);
        }
    }
    sb_str(b, " WHEN NOT MATCHED THEN INSERT (");
    for (int c = 0; c < ncols(0); c++) sb_printf(b, "%s%s", c ? ", " : "", cols(0)[c].name);
    sb_str(b, ") VALUES (");
    for (int c = 0; c < ncols(0); c++) sb_printf(b, "%ssrc.%s", c ? ", " : "", cols(0)[c].name);
    sb_str(b, ");");
}

static void print_stmt_body(sb *b, int d, const stmt *q);

static void print_stmt(sb *b, int d, const stmt *q) /* P2 S7: the views' flag around the body */
{
    g_view = q->vfrom;
    print_stmt_body(b, d, q);
    g_view = false;
}

static void print_stmt_body(sb *b, int d, const stmt *q)
{
    sb_reset(b);
    switch (q->kind) {
    case Q_BEGIN: sb_str(b, d == D_MY || d == D_MA ? "START TRANSACTION" : d == D_MS ? "BEGIN TRANSACTION" : "BEGIN"); return;
    case Q_COMMIT: sb_str(b, "COMMIT"); return;
    case Q_ROLLBACK: sb_str(b, "ROLLBACK"); return;
    case Q_INSERT:
        if (q->isel) { /* P2 S8: t's rows below 2^20 (never a copy) copied at keys of their own, the columns by a list */
            sb_printf(b, "INSERT INTO %s", tname(q->tab));
            bool all = !q->nic && g_gen && q->tab == 1; /* F2c: u's generated w takes no value: every other column named */
            for (int i = 0; q->nic && i <= q->nic; i++) sb_printf(b, "%s%s", i ? ", " : " (", i ? cols(q->tab)[q->icol[i - 1]].name : "id");
            for (int c = 0; all && c < ncols(q->tab); c++) sb_printf(b, "%s%s", c ? ", " : " (", cols(q->tab)[c].name);
            sb_printf(b, "%s SELECT id + %lld", q->nic || all ? ")" : "", (long long)q->ikey);
            for (int c = 1; c < (q->nic ? q->nic + 1 : ncols(q->tab)); c++)
                sb_printf(b, ", %s", cols(q->tab)[q->nic ? q->icol[c - 1] : c].name);
            sb_printf(b, " FROM %s", tname(q->tab));
            put_where(b, d, q);
            put_ret(b, d, q);
            return;
        }
        if (q->ups && d == D_MS) { /* P2 S8: SQL Server's upsert */
            print_merge(b, q);
            put_ret(b, d, q);
            return;
        }
        bool my = d == D_MY || d == D_MA;
        sb_printf(b, "INSERT %sINTO %s VALUES ", q->ups && q->ups < 3 && my ? "IGNORE " : "", tname(q->tab));
        if (g_gen && q->tab == 1) { /* F2c: u's columns named, its generated w left out */
            b->n -= 8, b->p[b->n] = 0;
            for (int c = 0; c < ncols(1); c++) sb_printf(b, "%s%s", c ? ", " : " (", cols(1)[c].name);
            sb_str(b, ") VALUES ");
        }
        for (int r = 0; r < q->nrow; r++) {
            sb_str(b, r ? ", (" : "(");
            for (int c = 0; c < ncols(q->tab); c++) {
                if (c) sb_str(b, ", ");
                col_lit(b, d, cols(q->tab)[c].t, &q->row[r][c], 2);
            }
            sb_str(b, ")");
        }
        if (q->ups == 3 && my) put_ups_my(b, d, q);
        else if (!my) put_ups(b, q);
        put_ret(b, d, q);
        return;
    case Q_UPDATE:
        if (q->ufrom) { /* P2 S8 */
            bool myj = d == D_MY || d == D_MA;
            sb_str(b, myj ? "UPDATE u JOIN t ON t.id = u.tid SET " : "UPDATE u SET ");
            for (int i = 0; i < q->nuf; i++)
                sb_printf(b, "%s%s%s = t.%s", i ? ", " : "", myj ? "u." : "", UC[q->ufc[i]].name, TC[q->uft[i]].name);
            if (d == D_MS) sb_str(b, " FROM u JOIN t ON t.id = u.tid");
            else if (!myj) sb_str(b, " FROM t WHERE t.id = u.tid");
            if (q->ufg >= 0) sb_printf(b, "%s t.g = %d", myj || d == D_MS ? " WHERE" : " AND", q->ufg);
            put_ret(b, d, q);
            return;
        }
        sb_printf(b, "UPDATE %s SET ", tname(q->tab));
        for (int i = 0; i < q->nset; i++) {
            if (i) sb_str(b, ", ");
            sb_printf(b, "%s = ", cols(q->tab)[q->scol[i]].name);
            if (q->sx[i]) put_x(b, d, q, q->sx[i], -1);
            else col_lit(b, d, cols(q->tab)[q->scol[i]].t, &q->sval[i], 2);
        }
        put_where(b, d, q);
        put_ret(b, d, q);
        return;
    case Q_DELETE:
        if (q->ufrom) { /* P2 S8: SQLite has no DELETE ... USING: the same rows by EXISTS */
            bool join = d == D_MY || d == D_MA || d == D_MS; /* their multi-table DELETE */
            sb_str(b, d == D_SQLITE ? "DELETE FROM u WHERE EXISTS (SELECT 1 FROM t WHERE t.id = u.tid"
                      : join      ? "DELETE u FROM u JOIN t ON t.id = u.tid"
                                  : "DELETE FROM u USING t WHERE t.id = u.tid");
            if (q->ufg >= 0) sb_printf(b, "%s t.g = %d", join ? " WHERE" : " AND", q->ufg);
            if (d == D_SQLITE) sb_str(b, ")");
            put_ret(b, d, q);
            return;
        }
        sb_printf(b, "DELETE FROM %s", tname(q->tab));
        put_where(b, d, q);
        put_ret(b, d, q);
        return;
    }
    if (q->win) { /* P2 S6 */
        print_win(b, d, q);
        return;
    }
    if (q->narm) { /* P2 S5 */
        print_setop(b, d, q);
        return;
    }
    if (q->rec) {
        print_rec(b, d, q);
        return;
    }
    if (q->dsel == 2) { /* P2 S4: the CTE first */
        sb_str(b, "WITH x AS (SELECT ");
        for (int i = 0; i < q->ndc; i++) sb_printf(b, "%s%s", i ? ", " : "", cols(0)[q->dc[i]].name);
        sb_printf(b, " FROM %s", src(0));
        if (q->has_dpred) sb_str(b, " WHERE "), put_pred(b, d, q, &q->dpred);
        sb_str(b, ") ");
    }
    sb_str(b, "SELECT ");
    if (q->distinct) sb_str(b, "DISTINCT ");
    if (q->star && g_gen && q->tab == 1) /* F2c: u's columns but its generated w, as the answer is typed */
        for (int c = 0; c < ncols(1); c++) sb_printf(b, "%s%s", c ? ", " : "", cols(1)[c].name);
    else if (q->star) sb_str(b, "*");
    for (int i = 0; i < q->nit; i++) {
        const item *it = &q->it[i];
        if (i) sb_str(b, ", ");
        static const char *const FN[] = {"", "COUNT", "COUNT", "SUM", "MIN", "MAX", "AVG"};
        if (it->ex) put_x(b, d, q, it->ex, -1);
        else if (it->fn == F_COL) put_col(b, q, it->tab, it->col);
        else if (it->fn == F_COUNT_STAR) sb_str(b, "COUNT(*)");
        else {
            sb_printf(b, "%s(", FN[it->fn]);
            put_col(b, q, it->tab, it->col);
            sb_str(b, ")");
        }
    }
    if (q->dsel == 1) { /* P2 S4: a derived table */
        sb_str(b, " FROM (SELECT ");
        for (int i = 0; i < q->ndc; i++) sb_printf(b, "%s%s", i ? ", " : "", cols(0)[q->dc[i]].name);
        sb_printf(b, " FROM %s", src(0));
        if (q->has_dpred) sb_str(b, " WHERE "), put_pred(b, d, q, &q->dpred);
        sb_str(b, ") AS x");
    } else if (q->dsel == 2) {
        sb_str(b, " FROM x");
    } else if (!q->join) {
        sb_printf(b, " FROM %s", src(q->tab)); /* a join's FROM: put_join (P2 S3) */
    }
    if (q->join == 4 && d == D_SQLITE) { /* P2 S3: FULL as LEFT JOIN UNION ALL the other side's rows nothing matched */
        size_t sel = b->n;
        char *head = malloc(sel + 1);
        if (!head) exit(3);
        memcpy(head, b->p, sel + 1);
        put_join(b, d, q, 2, false);
        put_where(b, d, q);
        sb_str(b, " UNION ALL ");
        sb_put(b, head, sel);
        free(head);
        put_join(b, d, q, 2, true);
        put_where(b, d, q);
        sb_str(b, q->npr ? " AND t.id IS NULL" : " WHERE t.id IS NULL");
    } else {
        if (q->join) put_join(b, d, q, q->join == 3 && d == D_SQLITE ? 2 : q->join, q->join == 3 && d == D_SQLITE);
            put_where(b, d, q);
    }
    if (q->gcol >= 0) {
        sb_str(b, " GROUP BY ");
        put_col(b, q, 0, q->gcol);
    }
    if (q->ngk) { /* P2 S2: each key as its item prints it (a bare column unqualified alike) */
        sb_str(b, " GROUP BY ");
        for (int g = 0; g < q->ngk; g++) {
            const xnode *n = XN(q, q->gk[g]);
            if (g) sb_str(b, ", ");
            if (d == D_MA) sb_printf(b, "%d", g + 1); /* MariaDB matches no item to a key with COLLATE: its position
                                                       * (gen_group: key g is item g) */
            else if (n->op == X_COL) put_col(b, q, n->tab, n->col);
            else put_x(b, d, q, q->gk[g], -1);
        }
    }
    if (q->hv) { /* 1e */
        sb_str(b, " HAVING ");
        put_x(b, d, q, q->hv, -1);
    }
    /* ORDER BY (1d), LIMIT, OFFSET. imagedb's order is total (its keys, then its default order: the primary key's, a
     * group's key, a join's keys with the NULL-extended row last); each reference is given that tie-break written out
     * (qualified: T-SQL reads a bare id as the select list's, ambiguous when it is named twice) and its own way with
     * NULLs. Under DISTINCT the keys are every item already (gen_order). */
    bool ordered = q->nord || q->limit || q->offset;
    if (ordered && (d != D_IMDB || q->nord)) {
        g_qual = d == D_MS || d == D_PG; /* PostgreSQL: a bare name is an output column's first, and it names
                                          * CAST(id AS TEXT) id too (seed 31 of the 2026-11-05 five-engine run) */
        sb_str(b, " ORDER BY ");
        int seen[8][2], nseen = 0; /* SQL Server refuses a column named twice: a repeated key orders nothing more */
        bool first = true;
        g_ms_item = g_ms_nat = 0;
        for (int i = 0; i < q->nord; i++) {
            if (d == D_MS) {
                if (!key_seen(q, &q->ord[i], seen, &nseen)) put_okey_ms(b, q, &q->ord[i], &first);
                continue;
            }
            if (!first) sb_str(b, ", ");
            first = false;
            put_okey(b, d, q, &q->ord[i]);
        }
        if (d != D_IMDB && !q->distinct) {
            /* imagedb's default order: a group's key; else the first table's key, then a join's second side's (P2 F4:
             * u's key is (tid, id) under --ckey), the first table's key columns bare (never NULL) */
            struct okey tb[4];
            bool bare[4];
            int ntb = 0;
            if (q->gcol >= 0) {
                tb[ntb] = (struct okey){0, q->gcol, 0, 0, false, false};
                bare[ntb++] = false;
            } else {
                int t0 = q->join ? 0 : q->tab;
                if (t0 == 1 && g_ckey) tb[ntb] = (struct okey){1, 1, 0, 0, false, false}, bare[ntb++] = true;
                tb[ntb] = (struct okey){t0, 0, 0, 0, false, false};
                bare[ntb++] = true;
                if (q->join) {
                    if (g_ckey) tb[ntb] = (struct okey){1, 1, 0, 0, false, false}, bare[ntb++] = false;
                    tb[ntb] = (struct okey){1, 0, 0, 0, false, false};
                    bare[ntb++] = false;
                }
            }
            for (int i = 0; i < ntb; i++) {
                if (d == D_MS && key_seen(q, &tb[i], seen, &nseen)) continue;
                if (bare[i]) {
                    if (d == D_MS && !ms_item(b, &first)) continue;
                    if (d != D_MS && !first) sb_str(b, ", ");
                    first = false;
                    sb_printf(b, "%s.%s", tname(tb[i].tab), cols(tb[i].tab)[tb[i].col].name);
                    continue;
                }
                if (d == D_MS) {
                    put_okey_ms(b, q, &tb[i], &first);
                    continue;
                }
                if (!first) sb_str(b, ", ");
                first = false;
                put_okey(b, d, q, &tb[i]);
            }
        }
        if (d == D_MS && first) sb_str(b, "(SELECT NULL)"); /* every item a constant SQL Server left out */
    }
    g_qual = false;
    if (d == D_MS) { /* its window needs ORDER BY, which every ordered statement has */
        if (ordered) sb_printf(b, " OFFSET %d ROWS", q->offset);
        if (q->limit) sb_printf(b, " FETCH NEXT %d ROWS ONLY", q->limit);
    } else {
        if (q->limit) sb_printf(b, " LIMIT %d", q->limit);
        else if (q->offset && d == D_SQLITE) sb_str(b, " LIMIT -1"); /* their OFFSET needs a LIMIT */
        else if (q->offset && (d == D_MY || d == D_MA)) sb_str(b, " LIMIT 18446744073709551615");
        if (q->offset) sb_printf(b, " OFFSET %d", q->offset);
    }
}

/* the result's column types, as the statement promises them */
static int out_types(const stmt *q, int *ty)
{
    if (q->narm) { /* P2 S5 */
        for (int c = 0; c < q->ncol; c++) ty[c] = TY(cols(q->arm[0].tab)[q->arm[0].col[c]].t, 0);
        return q->ncol;
    }
    if (q->win) { /* P2 S6: id, then the function's value (a count or a rank INT64, else its column's type) */
        ty[0] = TY(CT_INT, 0);
        bool isval = q->wfn == WO_LAG || q->wfn == WO_LEAD || q->wfn == WO_FIRST || q->wfn == WO_LAST || q->wfn == WO_MIN ||
                   q->wfn == WO_MAX || q->wfn == WO_SUM;
        ty[1] = TY(isval ? cols(0)[q->wcol].t : CT_INT, 0);
        return 2;
    }
    if (q->rec) { /* P2 S5: COUNT(*), SUM */
        ty[0] = ty[1] = TY(CT_INT, 0);
        return 2;
    }
    if (q->star) {
        for (int c = 0; c < ncols(q->tab); c++) ty[c] = TY(cols(q->tab)[c].t, cols(q->tab)[c].t == CT_DEC ? 2 : 0);
        return ncols(q->tab);
    }
    for (int i = 0; i < q->nit; i++) {
        const item *it = &q->it[i];
        if (it->ex) { /* imagedb's type for it, which every engine's answer is read as */
            const xnode *n = XN(q, it->ex);
            ty[i] = TY(n->ty, n->ty == CT_DEC ? n->sc : 0);
            continue;
        }
        int t = it->fn == F_COUNT_STAR || it->fn == F_COUNT ? CT_INT : cols(it->tab)[it->col].t;
        ty[i] = TY(t, t == CT_DEC ? 2 : 0);
    }
    return q->nit;
}


/* P2 F1, --alter: t made by ALTERs. Its first rows go in on (id, g, a, x) alone, imagedb checkpointing halfway (a
 * segment of the first version, and rows of it in memory), then d, f and s are added with a DEFAULT (what those rows
 * read: SQL Server's WITH VALUES, which it needs for a nullable column) and k and ts without one (NULL), each dialect's
 * type as its CREATE's; imagedb alone renames x and t away and back (versions, no name changed). Every statement
 * after that sees t whole. */
static const char *const ALT_TY[5][ND] = {
    {"DECIMAL(12,2)", "INTEGER", "NUMERIC(12,2)", "DECIMAL(12,2)", "DECIMAL(12,2)", "DECIMAL(12,2)"},
    {"FLOAT64", "REAL", "DOUBLE PRECISION", "DOUBLE", "DOUBLE", "FLOAT(53)"},
    {"TEXT", "TEXT", "TEXT COLLATE \"C\"", "VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin",
     "VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_nopad_bin", "VARCHAR(255) COLLATE Latin1_General_100_BIN2_UTF8"},
    {"BOOL", "INTEGER", "BOOLEAN", "BOOLEAN", "BOOLEAN", "BIT"},
    {"TIMESTAMP", "INTEGER", "TIMESTAMP(6)", "DATETIME(6)", "DATETIME(6)", "DATETIME2(6)"}};

/* --alter: t's first columns (id, g, a, x), after F1 stage 4's zz (an integer, before the key, so every column after it
 * moves when it is dropped: alter_add) */
static const char *ddl_alter(int d, const char *whole)
{
    static char b[ND][600];
    const char *cut = strstr(whole, ", d ");
    static const char *const ZZ[ND] = {"INT64", "INTEGER", "BIGINT", "BIGINT", "BIGINT", "BIGINT"};
    const char *open = strchr(whole, '(');
    if (!cut || !open || open > cut) exit(2);
    int n = snprintf(b[d], sizeof b[d], "%.*szz %s, %.*s)", (int)(open - whole + 1), whole, ZZ[d], (int)(cut - open - 1),
                     open + 1);
    if (n < 0 || (size_t)n >= sizeof b[d]) exit(2);
    return b[d];
}


/* --tz: ts's type in each dialect, an instant's (SQLite's integers as ever) */
static const char *const TZ_TY[ND] = {"TIMESTAMPTZ", "INTEGER", "TIMESTAMPTZ(6)", "TIMESTAMP(6) NULL", "TIMESTAMP(6) NULL",
                                      "DATETIMEOFFSET(6)"};

/* F3b: ts's type in each dialect under --date and --time (SQLite's integers as ever) */
static const char *const DT_DATE[ND] = {"DATE", "INTEGER", "DATE", "DATE", "DATE", "DATE"};
static const char *const DT_TIME[ND] = {"TIME", "INTEGER", "TIME(6)", "TIME(6)", "TIME(6)", "TIME(6)"};

/* --tz: a CREATE TABLE t with ts's type an instant's (the text up to ts kept; --alter's has no ts: ALTER adds it) */
static const char *tz_ddl(int d, const char *s)
{
    static char b[ND][800];
    const char *p = strstr(s, " ts ");
    if ((!g_tz && !g_dt) || !p) return s; /* F3b: --date and --time type it too */
    snprintf(b[d], sizeof b[d], "%.*s ts %s)", (int)(p - s), s, g_dt == 1 ? DT_DATE[d] : g_dt == 2 ? DT_TIME[d] : TZ_TY[d]);
    return b[d];
}

/* --defaults: col's definition in s given " DEFAULT v" before the comma that ends it */
static void put_default(char *s, size_t cap, const char *col, const char *v)
{
    char key[40];
    snprintf(key, sizeof key, ", %s ", col);
    char *p = strstr(s, key);
    char *c = p ? strchr(p + 2, ',') : NULL;
    size_t vl = strlen(v), n = strlen(s);
    if (!c || n + vl + 10 >= cap) return;
    memmove(c + 9 + vl, c, n - (size_t)(c - s) + 1);
    memcpy(c, " DEFAULT ", 9);
    memcpy(c + 9, v, vl);
}

static const char *ddl_defaults(int d, const char *s)
{
    static char b[ND][900];
    if (!g_defaults) return s;
    size_t n = strlen(s);
    if (n >= sizeof b[d]) return s;
    memcpy(b[d], s, n + 1);
    put_default(b[d], sizeof b[d], "g", "3");
    put_default(b[d], sizeof b[d], "x", "-4");
    put_default(b[d], sizeof b[d], "s", "'dv'");
    return b[d];
}

/* --checks (F2b-1): t's CREATE TABLE given two table CHECKs before its closing parenthesis, the same text in every dialect:
 * integers alone, so every engine computes them alike (a NULL passes, % C's remainder) */
static const char *ddl_checks(int d, const char *s)
{
    static char b[ND][1100];
    if (!g_checks) return s;
    size_t n = strlen(s);
    if (n + 80 >= sizeof b[d] || s[n - 1] != ')') return s;
    snprintf(b[d], sizeof b[d], "%.*s, CHECK (g <> 13), CHECK (a IS NULL OR a %% 7 <> 3))", (int)(n - 1), s);
    return b[d];
}

/* --generated (F2c): u's CREATE TABLE given its generated column before the closing parenthesis, in each dialect's words
 * (SQL Server's a computed column PERSISTED, its type v + tid's, BIGINT) */
static const char *ddl_gen(int d, const char *s)
{
    static char b[ND][800];
    static const char *const W[ND] = {", w INT64 GENERATED ALWAYS AS (v + tid) STORED", ", w INTEGER GENERATED ALWAYS AS (v + tid) STORED",
                                      ", w BIGINT GENERATED ALWAYS AS (v + tid) STORED", ", w BIGINT GENERATED ALWAYS AS (v + tid) STORED",
                                      ", w BIGINT GENERATED ALWAYS AS (v + tid) STORED", ", w AS (v + tid) PERSISTED"};
    if (!g_gen) return s;
    size_t n = strlen(s);
    const char *pk = strstr(s, ", PRIMARY KEY ("); /* --ckey's table constraint: SQLite takes the columns before it */
    size_t at = pk ? (size_t)(pk - s) : n - 1;
    if (n + strlen(W[d]) >= sizeof b[d] || s[n - 1] != ')') return s;
    snprintf(b[d], sizeof b[d], "%.*s%s%s", (int)at, s, W[d], s + at);
    return b[d];
}

/* --fk (F2b-2): u's FOREIGN KEY as a table constraint before its closing parenthesis, the seed's action */
static const char *ddl_fk(int d, const char *s)
{
    static char b[ND][900];
    static const char *const A[3] = {"NO ACTION", "CASCADE", "SET NULL"};
    if (!g_fk) return s;
    size_t n = strlen(s);
    if (n + 80 >= sizeof b[d] || s[n - 1] != ')') return s;
    snprintf(b[d], sizeof b[d], "%.*s, FOREIGN KEY (tid) REFERENCES t (id) ON DELETE %s)", (int)(n - 1), s, A[g_fk_act]);
    return b[d];
}

static const char *ddl(int d, int tab)
{
    static const char *const T[ND] = {
        "CREATE TABLE t (id INT64 PRIMARY KEY, g SMALLINT, a INT64, x INT64, d DECIMAL(12,2), f FLOAT64, s TEXT, k BOOL, "
        "ts TIMESTAMP)",
        "CREATE TABLE t (id INTEGER PRIMARY KEY, g INTEGER, a INTEGER, x INTEGER, d INTEGER, f REAL, s TEXT, "
        "k INTEGER, ts INTEGER)",
        "CREATE TABLE t (id BIGINT PRIMARY KEY, g SMALLINT, a BIGINT, x BIGINT, d NUMERIC(12,2), f DOUBLE PRECISION, "
        "s TEXT COLLATE \"C\", k BOOLEAN, ts TIMESTAMP(6))",
        "CREATE TABLE t (id BIGINT PRIMARY KEY, g SMALLINT, a BIGINT, x BIGINT, d DECIMAL(12,2), f DOUBLE, "
        "s VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin, k BOOLEAN, ts DATETIME(6))",
        "CREATE TABLE t (id BIGINT PRIMARY KEY, g SMALLINT, a BIGINT, x BIGINT, d DECIMAL(12,2), f DOUBLE, "
        "s VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_nopad_bin, k BOOLEAN, ts DATETIME(6))",
        "CREATE TABLE t (id BIGINT NOT NULL PRIMARY KEY, g SMALLINT, a BIGINT, x BIGINT, d DECIMAL(12,2), f FLOAT(53), "
        "s VARCHAR(255) COLLATE Latin1_General_100_BIN2_UTF8, k BIT, ts DATETIME2(6))"};
    static const char *const UCK[ND] = { /* --ckey (P2 F4) */
        "CREATE TABLE u (id INT64 NOT NULL, tid INT64 NOT NULL, v INTEGER, s VARCHAR(255), PRIMARY KEY (tid, id))", /* F3c: u.s a VARCHAR */
        "CREATE TABLE u (id INTEGER NOT NULL, tid INTEGER NOT NULL, v INTEGER, s TEXT, PRIMARY KEY (tid, id))",
        "CREATE TABLE u (id BIGINT NOT NULL, tid BIGINT NOT NULL, v INTEGER, s VARCHAR(255) COLLATE \"C\", PRIMARY KEY (tid, id))",
        "CREATE TABLE u (id BIGINT NOT NULL, tid BIGINT NOT NULL, v INT, s VARCHAR(255) CHARACTER SET utf8mb4 COLLATE "
        "utf8mb4_0900_bin, PRIMARY KEY (tid, id))",
        "CREATE TABLE u (id BIGINT NOT NULL, tid BIGINT NOT NULL, v INT, s VARCHAR(255) CHARACTER SET utf8mb4 COLLATE "
        "utf8mb4_nopad_bin, PRIMARY KEY (tid, id))",
        "CREATE TABLE u (id BIGINT NOT NULL, tid BIGINT NOT NULL, v INT, s VARCHAR(255) COLLATE "
        "Latin1_General_100_BIN2_UTF8, PRIMARY KEY (tid, id))"};
    static const char *const U[ND] = {
        "CREATE TABLE u (id INT64 PRIMARY KEY, tid INT64, v INTEGER, s VARCHAR(255))", /* F3c */
        "CREATE TABLE u (id INTEGER PRIMARY KEY, tid INTEGER, v INTEGER, s TEXT)",
        "CREATE TABLE u (id BIGINT PRIMARY KEY, tid BIGINT, v INTEGER, s VARCHAR(255) COLLATE \"C\")",
        "CREATE TABLE u (id BIGINT PRIMARY KEY, tid BIGINT, v INT, s VARCHAR(255) CHARACTER SET utf8mb4 COLLATE "
        "utf8mb4_0900_bin)",
        "CREATE TABLE u (id BIGINT PRIMARY KEY, tid BIGINT, v INT, s VARCHAR(255) CHARACTER SET utf8mb4 COLLATE "
        "utf8mb4_nopad_bin)",
        "CREATE TABLE u (id BIGINT NOT NULL PRIMARY KEY, tid BIGINT, v INT, s VARCHAR(255) COLLATE "
        "Latin1_General_100_BIN2_UTF8)"};
    return tab ? ddl_fk(d, ddl_gen(d, g_ckey ? UCK[d] : U[d])) : g_alter ? ddl_alter(d, T[d]) : ddl_checks(d, ddl_defaults(d, tz_ddl(d, T[d])));
}

/* ---- canonical cells: every engine's answer to one text per value ------------------------------------------------ */

#define NULLMARK "\\N"

static void canon_flt(sb *b, double f) { sb_printf(b, "%a", f == 0 ? 0.0 : f); }

/* an integer's text: optional sign, digits; leading zeros dropped, "-0" is "0" */
static int canon_int_text(sb *b, const char *s)
{
    bool neg = *s == '-';
    if (*s == '-' || *s == '+') s++;
    if (!*s) return -1;
    for (const char *p = s; *p; p++)
        if (*p < '0' || *p > '9') return -1;
    while (*s == '0' && s[1]) s++;
    if (neg && strcmp(s, "0")) sb_str(b, "-");
    sb_str(b, s);
    return 0;
}

/* a decimal's text ("-12.30", ".50", "-.5", "7", "1.5000") at scale sc: a digit past it that is not zero is refused */
static int canon_dec_text(sb *b, const char *s, int sc)
{
    bool neg = *s == '-';
    if (*s == '-' || *s == '+') s++;
    __int128 x = 0;
    int nd = 0, nf = 0;
    for (; *s >= '0' && *s <= '9'; s++, nd++) {
        if (x > ((__int128)1 << 123)) return -1; /* F3e: 38 digits read, never wrapped */
        x = x * 10 + (*s - '0');
    }
    if (*s == '.') {
        for (s++; *s >= '0' && *s <= '9'; s++, nf++) {
            if (nf < sc && x > ((__int128)1 << 123)) return -1;
            if (nf < sc) x = x * 10 + (*s - '0');
            else if (*s != '0') return -1;
        }
    }
    if (*s || (!nd && !nf)) return -1;
    for (int k = nf; k < sc; k++) {
        if (x > ((__int128)1 << 123)) return -1;
        x *= 10;
    }
    put_scaled(b, neg ? -x : x, sc);
    return 0;
}

static int canon_bool_text(sb *b, const char *s)
{
    if (!strcmp(s, "t") || !strcmp(s, "true") || !strcmp(s, "1")) sb_str(b, "1");
    else if (!strcmp(s, "f") || !strcmp(s, "false") || !strcmp(s, "0")) sb_str(b, "0");
    else return -1;
    return 0;
}

/* "YYYY-MM-DD[ HH:MM:SS[.f...]]" to microseconds; P2 (--tz): then an offset, Z, +HH, +HH:MM or +HH:MM:SS (SQL Server's
 * after a space), taken off, so every engine's text of one instant is one number */
/* F3b, --time: a TIME's text, 'HH:MM:SS' and a fraction of 1 to 6 digits, as the day's microseconds */
static int canon_tod_text(sb *b, const char *s)
{
    int64_t h = 0, mi = 0, se = 0, us = 0;
    int n = 0;
    if (sscanf(s, "%2" SCNd64 ":%2" SCNd64 ":%2" SCNd64 "%n", &h, &mi, &se, &n) != 3 || n != 8) return -1;
    s += n;
    if (*s == '.') {
        int k = 0;
        for (s++; *s >= '0' && *s <= '9'; s++, k++)
            if (k < 6) us = us * 10 + (*s - '0');
        for (; k < 6; k++) us *= 10;
    }
    if (*s) return -1;
    sb_printf(b, "%" PRId64, (h * 3600 + mi * 60 + se) * 1000000 + us);
    return 0;
}

static int canon_ts_text(sb *b, const char *s)
{
    int64_t y = 0, mo = 0, d = 0, h = 0, mi = 0, se = 0, us = 0, off = 0;
    int n = 0;
    if (sscanf(s, "%4" SCNd64 "-%2" SCNd64 "-%2" SCNd64 "%n", &y, &mo, &d, &n) != 3) return -1;
    s += n;
    if (*s == ' ' || *s == 'T') {
        if (sscanf(s + 1, "%2" SCNd64 ":%2" SCNd64 ":%2" SCNd64 "%n", &h, &mi, &se, &n) != 3) return -1;
        s += 1 + n;
        if (*s == '.') {
            int k = 0;
            for (s++; *s >= '0' && *s <= '9'; s++, k++)
                if (k < 6) us = us * 10 + (*s - '0');
            for (; k < 6; k++) us *= 10;
        }
    }
    if (*s == ' ' && (s[1] == '+' || s[1] == '-')) s++;
    if (*s == 'Z') s++;
    else if (*s == '+' || *s == '-') {
        int sign = *s == '-' ? -1 : 1;
        int64_t oh = 0, om = 0, os = 0;
        if (sscanf(s + 1, "%2" SCNd64 "%n", &oh, &n) != 1 || n != 2) return -1;
        s += 3;
        if (*s == ':') {
            if (sscanf(s + 1, "%2" SCNd64 "%n", &om, &n) != 1 || n != 2) return -1;
            s += 3;
            if (*s == ':') {
                if (sscanf(s + 1, "%2" SCNd64 "%n", &os, &n) != 1 || n != 2) return -1;
                s += 3;
            }
        }
        off = sign * (oh * 3600 + om * 60 + os);
    }
    if (*s) return -1;
    sb_printf(b, "%" PRId64,
              (days_from_civil(y, (unsigned)mo, (unsigned)d) * 86400 + h * 3600 + mi * 60 + se - off) * 1000000 + us);
    return 0;
}

/* a cell from an engine's text (NULL: the null marker) */
static int canon_text(sb *b, int ty, const char *s, size_t len)
{
    if (!s) {
        sb_str(b, NULLMARK);
        return 0;
    }
    switch (TYT(ty)) {
    case CT_INT: return canon_int_text(b, s);
    case CT_DEC: return canon_dec_text(b, s, TYS(ty));
    case CT_FLT: {
        char *end;
        double f = strtod(s, &end);
        if (*end) return -1;
        canon_flt(b, f);
        return 0;
    }
    case CT_TXT: sb_put(b, s, len); return 0;
    case CT_BOOL: return canon_bool_text(b, s);
    case CT_TS: return g_dt == 2 ? canon_tod_text(b, s) : canon_ts_text(b, s); /* F3b: a TIME's text alone */
    case CT_IV: sb_put(b, s, len); return 0; /* F3f: PostgreSQL's text, IntervalStyle postgres, as imagedb writes it */
    }
    return -1;
}

/* ---- a result -------------------------------------------------------------------------------------------------------- */

typedef struct res {
    bool err;
    char msg[256];
    long long affected; /* -1: not reported */
    char **rows;
    size_t n, cap;
} res;

static void res_clear(res *r)
{
    for (size_t i = 0; i < r->n; i++) free(r->rows[i]);
    free(r->rows);
    memset(r, 0, sizeof *r);
    r->affected = -1;
}

static void res_row(res *r, const sb *row)
{
    if (r->n == r->cap) {
        r->cap = r->cap ? r->cap * 2 : 16;
        r->rows = realloc(r->rows, r->cap * sizeof *r->rows);
        if (!r->rows) exit(3);
    }
    r->rows[r->n++] = strdup(row->p ? row->p : "");
}

__attribute__((format(printf, 2, 3))) static void res_fail(res *r, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(r->msg, sizeof r->msg, fmt, ap);
    va_end(ap);
    r->err = true;
}

/* ---- the engines -------------------------------------------------------------------------------------------------------- */

typedef struct eng {
    int d;
    bool on;
    sqlite3 *lite;
    PGconn *pg;
    MYSQL *my;
    SQLHENV env;
    SQLHDBC dbc;
    imdb_db *idb;
    imdb_session ses;
    bool ses_open;
    char dir[600];
    long long statements;
} eng;

static eng g_eng[ND];
static char g_root[512] = "build/tmp/oracle";
static bool g_verbose;

/* the access paths imagedb answered by (its result names them): what the agreement covers */
typedef struct ptally {
    char path[96];
    long n;
} ptally;
static ptally g_paths[64];
static int g_npaths;

static void tally_path(const char *p)
{
    for (int i = 0; i < g_npaths; i++)
        if (!strcmp(g_paths[i].path, p)) {
            g_paths[i].n++;
            return;
        }
    if (g_npaths < (int)(sizeof g_paths / sizeof g_paths[0])) {
        snprintf(g_paths[g_npaths].path, sizeof g_paths[0].path, "%s", p);
        g_paths[g_npaths++].n = 1;
    }
}

/* P1 Q1: EXPLAIN's path (a join's plan) for a SELECT about to run, into out; false when EXPLAIN refused it */
static long g_explained, g_explain_bad;
/* N2a: every prepared statement described before its EXECUTE (imdb_describe): its columns (names, types, scales, ENUM ids, a
 * top-level SUM's width) the run's, and never refused where the run is taken, but by its named rules (a join's write, ROUND's
 * places as a parameter); a describe taken where the run fails agrees (a row's or a value's error is the run's) */
static long g_described, g_describe_bad, g_describe_named, g_describe_unknown;
static struct {
    char msg[96];
    long n;
} g_desc_why[8]; /* the named refusals' messages (the first eight distinct, cut at 95 bytes) and their counts, read once */
static imdb_result g_desc;
static bool g_desc_on;
static void desc_check(const imdb_result *ir, const char *sql)
{
    if (!g_desc_on) return;
    g_desc_on = false;
    g_described++;
    bool same = g_desc.has_rows == ir->has_rows && (!ir->has_rows || g_desc.ncols == ir->ncols);
    for (uint16_t c = 0; same && ir->has_rows && c < ir->ncols; c++)
        same = !strcmp(g_desc.names[c], ir->names[c]) && g_desc.ctype[c] == ir->ctype[c] && g_desc.cscale[c] == ir->cscale[c] &&
               g_desc.ceid[c] == ir->ceid[c] && g_desc.cwide[c] == ir->cwide[c];
    if (!same) {
        g_describe_bad++;
        printf("DESCRIBE MISMATCH: %s\n  described %u columns, the run %u\n", sql, g_desc.ncols, ir->ncols);
    }
}
static bool explain_path(eng *e, const char *sql, char *out, size_t cap)
{
    size_t n = strlen(sql);
    char *q = malloc(n + 9);
    out[0] = 0;
    if (!q) return false;
    memcpy(q, "EXPLAIN ", 8);
    memcpy(q + 8, sql, n + 1);
    imdb_result xr;
    imdb_result_init(&xr);
    imdb_err xe = {0};
    int rc = imdb_exec_one(&e->ses, q, n + 8, NULL, 0, &xr, &xe);
    free(q);
    if (rc) {
        size_t ml = strlen(xe.msg) < cap - 1 ? strlen(xe.msg) : cap - 1; /* N (s91): the refusal's words (a chain's told apart) */
        memcpy(out, xe.msg, ml);
        out[ml] = 0;
        imdb_result_free(&xr);
        return false;
    }
    for (uint64_t i = 0; xr.ncols == 2 && i < xr.nrows; i++) {
        const imdb_value *it = &xr.cells[2 * i].v, *d = &xr.cells[2 * i + 1].v;
        if (it->len == 4 && (!memcmp(it->s, "path", 4) || !memcmp(it->s, "plan", 4))) {
            size_t k = d->len < cap - 1 ? d->len : cap - 1;
            memcpy(out, d->s, k);
            out[k] = 0;
        }
    }
    imdb_result_free(&xr);
    return true;
}

/* imagedb's statement, with API parameters p[0..np) for its $n (P2 S13: an EXECUTE's values) */
static void exec_imdb_p(eng *e, const char *sql, bool rows, const int *ty, int nty, res *r, const imdb_value *p,
                        uint32_t np)
{
    char xp[128];
    bool sel = rows && !strncasecmp(sql, "SELECT", 6), xok = sel && explain_path(e, sql, xp, sizeof xp);
    imdb_result ir;
    imdb_result_init(&ir);
    imdb_err er = {0};
    if (imdb_exec_one(&e->ses, sql, strlen(sql), p, np, &ir, &er)) {
        res_fail(r, "%s", er.msg);
        imdb_result_free(&ir);
        return;
    }
    desc_check(&ir, sql); /* N2a */
    if (!rows) {
        unsigned long long n = 0;
        if (sscanf(ir.status, "%*s %llu", &n) == 1) r->affected = (long long)n;
        imdb_result_free(&ir);
        return;
    }
    if (sel) { /* P1 Q1: what EXPLAIN said is what ran (the text before " = ": cross_check is on) */
        g_explained++;
        const char *eq = strstr(ir.path, " = ");
        size_t pn = eq ? (size_t)(eq - ir.path) : strlen(ir.path);
        if (!xok && strstr(xp, "EXPLAIN of a join of three or more relations")) { /* N (s91): slice 1 has none: counted (none since
                                                                                    * s96: EXPLAIN of a chain runs its steps) */
            g_explained--;
            g_explain_chain++;
        } else         if (!xok || strlen(xp) != pn || memcmp(xp, ir.path, pn) != 0) {
            g_explain_bad++;
            printf("EXPLAIN MISMATCH: %s\n  EXPLAIN %s '%s', the run '%s'\n", sql, xok ? "said" : "refused it:", xp, ir.path);
        }
    }
    tally_path(ir.path);
    if (ir.ncols != nty) res_fail(r, "imagedb answered %u columns, %d expected", ir.ncols, nty);
    sb row = {0};
    for (uint64_t i = 0; !r->err && i < ir.nrows; i++) {
        sb_reset(&row);
        for (int c = 0; c < nty; c++) {
            const imdb_cell *cl = &ir.cells[i * ir.ncols + (uint64_t)c];
            if (cl->null || cl->v.null) sb_str(&row, NULLMARK);
            else switch (TYT(ty[c])) {
                case CT_INT:
                    if (cl->wide) {
                        char dig[48];
                        int n = 0;
                        __int128 x = cl->i128;
                        bool neg = x < 0;
                        unsigned __int128 a = neg ? -(unsigned __int128)x : (unsigned __int128)x;
                        do {
                            dig[n++] = (char)('0' + (int)(a % 10));
                            a /= 10;
                        } while (a);
                        if (neg) sb_str(&row, "-");
                        while (n) sb_put(&row, &dig[--n], 1);
                    } else sb_printf(&row, "%" PRId64, cl->v.i);
                    break;
                case CT_DEC:
                    /* at the cell's own scale: another than the expected shows as another row */
                    put_scaled(&row, cl->wide ? cl->i128 : (__int128)cl->v.i, cl->v.scale);
                    break;
                case CT_FLT: canon_flt(&row, imdb_f64_value(cl->v.i)); break;
                case CT_TXT:
                    if (cl->v.type == IMDB_T_ENUM) { /* F3g: its label, the result's own */
                        const imdb_enumdef *ed = ir.clab[c];
                        if (!ed || cl->v.i < 0 || cl->v.i >= ed->n) res_fail(r, "imagedb answered an ENUM with no label");
                        else sb_put(&row, ed->text + ed->off[cl->v.i], ed->off[cl->v.i + 1] - ed->off[cl->v.i]);
                    } else sb_put(&row, (const char *)cl->v.s, cl->v.len);
                    break;
                case CT_IV: { /* F3f */
                    imdb_buf t;
                    imdb_buf_init(&t);
                    imdb_format_interval(cl->v.iv.mon, cl->v.iv.day, cl->v.i, &t);
                    sb_put(&row, (const char *)t.p, t.len);
                    imdb_buf_free(&t);
                    break;
                }
                case CT_BOOL:
                case CT_TS: /* F3b: a DATE's days as its midnight's microseconds, as the others' texts read */
                    sb_printf(&row, "%" PRId64, (int64_t)(cl->v.type == IMDB_T_DATE ? cl->v.i * DAY_US : cl->v.i));
                    break;
                }
            sb_str(&row, "\x1f");
        }
        res_row(r, &row);
    }
    free(row.p);
    imdb_result_free(&ir);
}

static void exec_imdb(eng *e, const char *sql, bool rows, const int *ty, int nty, res *r)
{
    exec_imdb_p(e, sql, rows, ty, nty, r, NULL, 0);
}

static void exec_lite(eng *e, const char *sql, bool rows, const int *ty, int nty, res *r)
{
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(e->lite, sql, -1, &st, NULL) != SQLITE_OK) {
        res_fail(r, "%s", sqlite3_errmsg(e->lite));
        return;
    }
    if (rows && sqlite3_column_count(st) != nty) res_fail(r, "sqlite answered %d columns", sqlite3_column_count(st));
    sb row = {0};
    int rc;
    while (!r->err && (rc = sqlite3_step(st)) == SQLITE_ROW) {
        sb_reset(&row);
        for (int c = 0; c < nty; c++) {
            if (sqlite3_column_type(st, c) == SQLITE_NULL) sb_str(&row, NULLMARK);
            else switch (TYT(ty[c])) {
                case CT_DEC: put_scaled(&row, sqlite3_column_int64(st, c), 2); break; /* d itself: DECIMAL trees skip SQLite */
                case CT_FLT: canon_flt(&row, sqlite3_column_double(st, c)); break;
                case CT_TXT: sb_put(&row, (const char *)sqlite3_column_text(st, c), (size_t)sqlite3_column_bytes(st, c)); break;
                default: sb_printf(&row, "%" PRId64, (int64_t)sqlite3_column_int64(st, c)); break;
                }
            sb_str(&row, "\x1f");
        }
        res_row(r, &row);
    }
    if (!r->err && rc != SQLITE_DONE) res_fail(r, "%s", sqlite3_errmsg(e->lite));
    if (!r->err && !rows) r->affected = sqlite3_changes(e->lite);
    free(row.p);
    sqlite3_finalize(st);
}

static void row_from_texts(res *r, sb *row, const int *ty, int nty, const char *const *v, const unsigned long *len)
{
    sb_reset(row);
    for (int c = 0; c < nty; c++) {
        if (canon_text(row, ty[c], v[c], v[c] ? len[c] : 0)) {
            res_fail(r, "an answer this oracle cannot read in column %d: \"%.40s\"", c + 1, v[c]);
            return;
        }
        sb_str(row, "\x1f");
    }
    res_row(r, row);
}

static void exec_pg(eng *e, const char *sql, bool rows, const int *ty, int nty, res *r)
{
    PGresult *pr = PQexec(e->pg, sql);
    ExecStatusType st = PQresultStatus(pr);
    if (st == PGRES_TUPLES_OK) {
        if (PQnfields(pr) != nty) res_fail(r, "pg answered %d columns", PQnfields(pr));
        sb row = {0};
        for (int i = 0; !r->err && i < PQntuples(pr); i++) {
            const char *v[MAXC + 8];
            unsigned long len[MAXC + 8];
            for (int c = 0; c < nty; c++) {
                v[c] = PQgetisnull(pr, i, c) ? NULL : PQgetvalue(pr, i, c);
                len[c] = (unsigned long)PQgetlength(pr, i, c);
            }
            row_from_texts(r, &row, ty, nty, v, len);
        }
        free(row.p);
    } else if (st == PGRES_COMMAND_OK) {
        const char *n = PQcmdTuples(pr);
        if (*n) r->affected = atoll(n);
    } else res_fail(r, "%s", PQresultErrorMessage(pr));
    PQclear(pr);
}

static void exec_my(eng *e, const char *sql, bool rows, const int *ty, int nty, res *r)
{
    if (mysql_real_query(e->my, sql, strlen(sql))) {
        res_fail(r, "%s", mysql_error(e->my));
        return;
    }
    MYSQL_RES *mr = mysql_store_result(e->my);
    if (!mr) {
        if (mysql_field_count(e->my)) res_fail(r, "%s", mysql_error(e->my));
        else if (!rows) r->affected = (long long)mysql_affected_rows(e->my);
        return;
    }
    if ((int)mysql_num_fields(mr) != nty) res_fail(r, "mysql answered %u columns", mysql_num_fields(mr));
    sb row = {0};
    MYSQL_ROW mrow;
    while (!r->err && (mrow = mysql_fetch_row(mr))) {
        unsigned long *len = mysql_fetch_lengths(mr);
        char *v[MAXC + 8];
        sb cells[MAXC + 8];
        memset(cells, 0, sizeof cells);
        for (int c = 0; c < nty; c++) { /* the text protocol's values are not terminated: copied, terminated */
            if (!mrow[c]) {
                v[c] = NULL;
                continue;
            }
            sb_put(&cells[c], mrow[c], len[c]);
            v[c] = cells[c].p;
        }
        row_from_texts(r, &row, ty, nty, (const char *const *)v, len);
        for (int c = 0; c < nty; c++) free(cells[c].p);
    }
    free(row.p);
    mysql_free_result(mr);
}

static void odbc_err(SQLSMALLINT kind, SQLHANDLE h, char *out, size_t cap)
{
    SQLCHAR state[8], msg[512];
    SQLINTEGER native;
    SQLSMALLINT len;
    out[0] = 0;
    if (SQL_SUCCEEDED(SQLGetDiagRec(kind, h, 1, state, &native, msg, sizeof msg, &len)))
        snprintf(out, cap, "%.5s %.200s", (char *)state, (char *)msg);
}

/* The statement as UTF-16 for SQLExecDirectW: unixODBC's narrow call converts its text as Latin-1, which stored each
 * byte of a multibyte character as a character of its own (found on its first run). The input is valid UTF-8. */
static SQLWCHAR *utf16(const char *s)
{
    size_t n = strlen(s), k = 0;
    SQLWCHAR *w = malloc((n + 1) * sizeof *w);
    if (!w) exit(3);
    for (const unsigned char *p = (const unsigned char *)s; *p;) {
        uint32_t c;
        int len = *p < 0x80 ? 1 : (*p & 0xE0) == 0xC0 ? 2 : (*p & 0xF0) == 0xE0 ? 3 : 4;
        c = len == 1 ? *p : len == 2 ? *p & 0x1Fu : len == 3 ? *p & 0x0Fu : *p & 0x07u;
        for (int i = 1; i < len; i++) c = c << 6 | (p[i] & 0x3Fu);
        p += len;
        if (c >= 0x10000) {
            c -= 0x10000;
            w[k++] = (SQLWCHAR)(0xD800 + (c >> 10));
            w[k++] = (SQLWCHAR)(0xDC00 + (c & 0x3FF));
        } else w[k++] = (SQLWCHAR)c;
    }
    w[k] = 0;
    return w;
}

static void exec_ms(eng *e, const char *sql, bool rows, const int *ty, int nty, res *r)
{
    SQLHSTMT h;
    if (!SQL_SUCCEEDED(SQLAllocHandle(SQL_HANDLE_STMT, e->dbc, &h))) {
        res_fail(r, "mssql: no statement handle");
        return;
    }
    SQLWCHAR *w = utf16(sql);
    SQLRETURN rc = SQLExecDirectW(h, w, SQL_NTS);
    free(w);
    if (!SQL_SUCCEEDED(rc) && rc != SQL_NO_DATA) {
        odbc_err(SQL_HANDLE_STMT, h, r->msg, sizeof r->msg);
        r->err = true;
        SQLFreeHandle(SQL_HANDLE_STMT, h);
        return;
    }
    SQLSMALLINT nc = 0;
    SQLNumResultCols(h, &nc);
    if (nc > 0) {
        if (nc != nty) res_fail(r, "mssql answered %d columns", nc);
        sb row = {0};
        while (!r->err && SQL_SUCCEEDED(rc = SQLFetch(h))) {
            sb_reset(&row);
            for (int c = 0; c < nty && !r->err; c++) {
                SQLLEN ind = 0;
                if (TYT(ty[c]) == CT_FLT) {
                    double dv = 0;
                    SQLGetData(h, (SQLUSMALLINT)(c + 1), SQL_C_DOUBLE, &dv, sizeof dv, &ind);
                    if (ind == SQL_NULL_DATA) sb_str(&row, NULLMARK);
                    else canon_flt(&row, dv);
                } else {
                    char buf[1024];
                    SQLGetData(h, (SQLUSMALLINT)(c + 1), SQL_C_CHAR, buf, sizeof buf, &ind);
                    if (ind != SQL_NULL_DATA && canon_text(&row, ty[c], buf, (size_t)ind))
                        res_fail(r, "an answer this oracle cannot read in column %d: \"%.40s\"", c + 1, buf);
                    if (ind == SQL_NULL_DATA) sb_str(&row, NULLMARK);
                }
                sb_str(&row, "\x1f");
            }
            if (!r->err) res_row(r, &row);
        }
        if (!r->err && rc != SQL_NO_DATA) { /* an error that came with a row (an overflow): the rows before it are not
                                                * the answer */
            odbc_err(SQL_HANDLE_STMT, h, r->msg, sizeof r->msg);
            r->err = true;
        }
        free(row.p);
    } else if (!rows) {
        SQLLEN n = -1;
        if (SQL_SUCCEEDED(SQLRowCount(h, &n)) && n >= 0) r->affected = n;
    }
    SQLFreeHandle(SQL_HANDLE_STMT, h);
}

static void exec_eng(eng *e, const char *sql, bool rows, const int *ty, int nty, res *r)
{
    res_clear(r);
    e->statements++;
    switch (e->d) {
    case D_IMDB: exec_imdb(e, sql, rows, ty, nty, r); break;
    case D_SQLITE: exec_lite(e, sql, rows, ty, nty, r); break;
    case D_PG: exec_pg(e, sql, rows, ty, nty, r); break;
    case D_MY:
    case D_MA: exec_my(e, sql, rows, ty, nty, r); break;
    case D_MS: exec_ms(e, sql, rows, ty, nty, r); break;
    }
}

/* setup statements whose failure stops the run */
static void must(eng *e, const char *sql)
{
    res r = {0};
    r.affected = -1;
    exec_eng(e, sql, false, NULL, 0, &r);
    if (r.err) {
        fprintf(stderr, "oracle: %s: %s: %s\n", DNAME[e->d], sql, r.msg);
        exit(2);
    }
    res_clear(&r);
}

static int rm_entry(const char *path, const struct stat *st, int flag, struct FTW *ftw)
{
    (void)st;
    (void)flag;
    (void)ftw;
    return remove(path);
}

static void quiet(void *arg, const char *msg)
{
    (void)arg;
    (void)msg;
}

/* N1e: the MySQL and MariaDB session's SETs (connect_all's, kept in step by hand), for the privileges battery's second
 * connection as its role; NULL past the last, "" for one this run skips */
static const char *my_set_sql(int d, int i)
{
    switch (i) {
    case 0: return d == D_MY ? "SET NAMES utf8mb4 COLLATE utf8mb4_0900_bin" : "SET NAMES utf8mb4 COLLATE utf8mb4_nopad_bin";
    case 1:
        return "SET SESSION sql_mode = 'STRICT_ALL_TABLES,NO_ZERO_DATE,NO_ZERO_IN_DATE,ERROR_FOR_DIVISION_BY_ZERO,"
               "ONLY_FULL_GROUP_BY,NO_ENGINE_SUBSTITUTION'";
    case 2: return "SET SESSION div_precision_increment = 30";
    case 3: return g_tz ? "SET time_zone = '+00:00'" : ""; /* "": none this run */
    default: return NULL;
    }
}

static void connect_all(void)
{
    for (int d = 0; d < ND; d++) {
        eng *e = &g_eng[d];
        if (!e->on) continue;
        e->d = d;
        if (d == D_PG) {
            const char *ci = getenv("ORACLE_PG");
            if (!ci || !(e->pg = PQconnectdb(ci)) || PQstatus(e->pg) != CONNECTION_OK) {
                fprintf(stderr, "oracle: pg: %s\n", ci ? PQerrorMessage(e->pg) : "ORACLE_PG is not set");
                exit(2);
            }
            PQsetNoticeProcessor(e->pg, quiet, NULL); /* "does not exist, skipping" and the like */
            must(e, "SET extra_float_digits = 3"); /* doubles in text, exact */
        } else if (d == D_MY || d == D_MA) {
            const char *ci = getenv(d == D_MY ? "ORACLE_MYSQL" : "ORACLE_MARIADB");
            char sock[400] = "", user[64] = "", pass[64] = "", db[64] = "";
            if (!ci || sscanf(ci, "%399s %63s %63s %63s", sock, user, pass, db) < 4) {
                fprintf(stderr, "oracle: %s: \"socket user password database\" not set\n", DNAME[d]);
                exit(2);
            }
            e->my = mysql_init(NULL);
            mysql_options(e->my, MYSQL_SET_CHARSET_NAME, "utf8mb4");
            if (!mysql_real_connect(e->my, NULL, user, strcmp(pass, "-") ? pass : "", db, 0, sock, CLIENT_FOUND_ROWS)) {
                fprintf(stderr, "oracle: %s: %s\n", DNAME[d], mysql_error(e->my));
                exit(2);
            }
            /* literals in the columns' binary collation: MariaDB 12.3.3 judges a BETWEEN's ends under the connection's
             * collation (uca1400_ai_ci by default), and over an index on s took BETWEEN 'Z' AND 'z' for = 'Z' (one row
             * of eight; found by this oracle, 2026-11-04, reproduced alone: wrong only through the index, 8 rows with
             * IGNORE INDEX or as >= AND <=) */
            must(e, d == D_MY ? "SET NAMES utf8mb4 COLLATE utf8mb4_0900_bin" : "SET NAMES utf8mb4 COLLATE utf8mb4_nopad_bin");
            must(e, "SET SESSION sql_mode = 'STRICT_ALL_TABLES,NO_ZERO_DATE,NO_ZERO_IN_DATE,ERROR_FOR_DIVISION_BY_ZERO,"
                    "ONLY_FULL_GROUP_BY,NO_ENGINE_SUBSTITUTION'");
            must(e, "SET SESSION div_precision_increment = 30"); /* a DECIMAL quotient far past imagedb's scale */
            if (g_tz) must(e, "SET time_zone = '+00:00'"); /* --tz: TIMESTAMP read and written in UTC */
        } else if (d == D_MS) {
            const char *ci = getenv("ORACLE_ODBC");
            SQLCHAR out[1024];
            SQLSMALLINT ol;
            if (!ci || !SQL_SUCCEEDED(SQLAllocHandle(SQL_HANDLE_ENV, SQL_NULL_HANDLE, &e->env)) ||
                !SQL_SUCCEEDED(SQLSetEnvAttr(e->env, SQL_ATTR_ODBC_VERSION, (void *)SQL_OV_ODBC3, 0)) ||
                !SQL_SUCCEEDED(SQLAllocHandle(SQL_HANDLE_DBC, e->env, &e->dbc)) ||
                !SQL_SUCCEEDED(SQLDriverConnect(e->dbc, NULL, (SQLCHAR *)(uintptr_t)ci, SQL_NTS, out, sizeof out, &ol,
                                                SQL_DRIVER_NOPROMPT))) {
                char m[256] = "ORACLE_ODBC is not set";
                if (ci && e->dbc) odbc_err(SQL_HANDLE_DBC, e->dbc, m, sizeof m);
                fprintf(stderr, "oracle: mssql: %s\n", m);
                exit(2);
            }
            must(e, "IF DB_ID('oracle') IS NULL CREATE DATABASE oracle COLLATE Latin1_General_100_BIN2_UTF8");
            must(e, "USE oracle");
            must(e, "SET ANSI_NULLS ON; SET ANSI_WARNINGS ON; SET ARITHABORT ON; SET XACT_ABORT OFF");
        }
    }
}

/* fresh tables in every engine for a seed: imagedb a new directory, SQLite a new in-memory database, the servers
 * their tables dropped and made again */
static void imdb_down(eng *e)
{
    if (e->ses_open) imdb_session_close(&e->ses), e->ses_open = false;
    if (e->idb && imdb_close(e->idb)) {
        fprintf(stderr, "oracle: imagedb: %s: the close failed\n", e->dir);
        exit(2);
    }
    e->idb = NULL;
}

static bool g_kl; /* format 2 (f2probe): --keyless (kl_battery): each fresh directory upgraded to format 2 */
static bool g_cn; /* format 2, slice 5: --charn (cn_battery): each fresh directory upgraded to format 2 too */

/* imagedb's directory opened (made first when fresh), its session up with cross_check on: every query answered by a
 * second plan too, a disagreement failing it */
static void imdb_up(eng *e, bool fresh)
{
    imdb_err er = {0};
    imdb_open_opts o;
    memset(&o, 0, sizeof o);
    o.sync = 0;
    if ((fresh && imdb_init(e->dir, false, NULL, &er)) || imdb_open(e->dir, &o, &e->idb, &er)) {
        fprintf(stderr, "oracle: imagedb: %s: %s\n", e->dir, er.msg);
        exit(2);
    }
    if (fresh && (g_kl || g_cn) && imdb_upgrade(e->idb, 2, &er)) { /* format 2 (f2probe): before anything is written to it */
        fprintf(stderr, "oracle: imagedb: %s: the upgrade to format 2: %s\n", e->dir, er.msg);
        exit(2);
    }
    imdb_session_init(&e->ses, e->idb);
    e->ses_open = true;
    must(e, "SET cross_check = on");
    if (g_tz) { /* --tz: the seed's zone (an instant shown with its offset there; the answers compared as instants) */
        char z[96];
        snprintf(z, sizeof z, "SET TIME ZONE '%s'", g_tzname);
        must(e, z);
    }
}

static void reset_all(unsigned seed)
{
    if (g_tz) { /* --tz: a zone a seed, each with transitions or odd offsets in the values' years (1970-2037) */
        static const char *const TZS[] = {"UTC", "Europe/London", "America/St_Johns", "Asia/Kathmandu", "Australia/Lord_Howe",
                                          "America/New_York", "Pacific/Chatham"};
        g_tzname = TZS[seed % (sizeof TZS / sizeof *TZS)];
    }
    for (int d = 0; d < ND; d++) {
        eng *e = &g_eng[d];
        if (!e->on) continue;
        if (d == D_IMDB) {
            imdb_down(e);
            if (e->dir[0]) nftw(e->dir, rm_entry, 16, FTW_DEPTH | FTW_PHYS);
            snprintf(e->dir, sizeof e->dir, "%s/imagedb-%u", g_root, seed);
            nftw(e->dir, rm_entry, 16, FTW_DEPTH | FTW_PHYS);
            imdb_up(e, true);
            must(e, "DROP VIEW IF EXISTS vu, vt"); /* s89 (M4): the others' setup, as lists (a new directory: each skipped) */
            must(e, "DROP TABLE IF EXISTS u, t");
        } else if (d == D_SQLITE) {
            if (e->lite) sqlite3_close(e->lite);
            if (sqlite3_open(":memory:", &e->lite) != SQLITE_OK) exit(2);
            must(e, "PRAGMA case_sensitive_like = ON"); /* P2 S1: LIKE as the others compare it (binary collations) */
            if (g_fk) must(e, "PRAGMA foreign_keys = ON"); /* F2b-2: SQLite enforces FOREIGN KEYs per connection */
        } else {
            /* a seed stopped by a mismatch (--keep-going) may have left a transaction open, or aborted (PostgreSQL) */
            res rb;
            memset(&rb, 0, sizeof rb);
            exec_eng(e, d == D_MS ? "IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION" : "ROLLBACK", false, NULL, 0, &rb);
            res_clear(&rb);
            if (g_tz && d == D_PG) { /* --tz: PostgreSQL's session in the seed's zone, as imagedb's */
                char z[96];
                snprintf(z, sizeof z, "SET TIME ZONE '%s'", g_tzname);
                must(e, z);
            }
            if (d == D_MS) {
                must(e, "DROP VIEW IF EXISTS vu; DROP VIEW IF EXISTS vt; DROP TABLE IF EXISTS u; DROP TABLE IF EXISTS t");
            } else {
                must(e, "DROP VIEW IF EXISTS vu"); /* P2 S7: a seed's views, before their tables */
                must(e, "DROP VIEW IF EXISTS vt");
                must(e, "DROP TABLE IF EXISTS u");
                must(e, "DROP TABLE IF EXISTS t");
            }
        }
        must(e, ddl(d, 0));
        must(e, ddl(d, 1));
        /* indexes: on imagedb the ordered paths and the index-only aggregates answer through them */
        static const char *const IDX[] = {"CREATE INDEX t_ga ON t (g, a)", "CREATE INDEX t_s ON t (s)",
                                          "CREATE INDEX t_ts ON t (ts)", "CREATE INDEX u_tid ON u (tid)"};
        for (size_t i = 0; i < sizeof IDX / sizeof IDX[0]; i++)
            if (!g_alter || (i != 1 && i != 2)) must(e, IDX[i]); /* --alter: t_s and t_ts once s and ts are added */
    }
}

/* ---- comparing --------------------------------------------------------------------------------------------------------- */

static int cmp_rows(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

static long g_mismatches, g_compared, g_checkpoints, g_reopens, g_drops;
static long g_fn_compared; /* P2 S1: comparisons of statements holding its forms */
static long g_grp_compared; /* P2 S2: comparisons of its grouped form */
static long g_jn_compared; /* P2 S3: comparisons of its join forms */
static long g_subq_compared; /* P2 S4: comparisons of statements with a subquery, a derived table or a CTE */
static long g_corr_compared; /* P2 S4b: comparisons of statements with a correlated subquery */
static long g_shadow_compared; /* P2 S19: of them, a subquery whose table takes the outer one's name */
static long g_view_compared;   /* P2 S7: of them, a SELECT over the views vt and vu */
static long g_ma_like;         /* SELECTs not put to MariaDB for ma_like_ok alone: put to it before (P2 S7's run) */
static long g_lazy_compared; /* P2 S11: comparisons of items over a SELECT that fails when it runs */
static long g_set_compared, g_rec_compared; /* P2 S5: comparisons of set operations, of WITH RECURSIVE */
static long g_win_compared; /* P2 S6: comparisons of window functions */
static long g_slide_compared[5]; /* P2 S12: of window functions over a frame that slides, by its shape (wkind) */
static long g_isel_compared, g_ret_compared; /* P2 S8: INSERT ... SELECT, RETURNING's rows */

static void show_rows(const res *r, size_t from)
{
    for (size_t i = from; i < r->n && i < from + 5; i++) {
        fprintf(stderr, "      ");
        for (const char *p = r->rows[i]; *p; p++) fputc(*p == '\x1f' ? '|' : *p, stderr);
        fputc('\n', stderr);
    }
    if (r->n > from + 5) fprintf(stderr, "      ... (%zu rows)\n", r->n);
}

/* one statement on every engine; 0 when every answer is imagedb's */
/* After a mismatch on a filtered SELECT: COUNT(*) under each predicate alone, then under all of them, on imagedb and
 * on the engine that disagreed: which condition the two read differently. */
static void diagnose(const stmt *q, int d)
{
    if (q->kind != Q_SELECT || !q->npr || (q->join == 4 && d == D_SQLITE) || q->dsel || q->win) return; /* FULL: two counts; a
                                                                                             * derived table: its own FROM */
    stmt c;
    sb text = {0};
    res a = {0}, b = {0};
    int ty[1] = {CT_INT};
    for (int i = 0; i <= q->npr; i++) {
        memset(&c, 0, sizeof c);
        c.kind = Q_SELECT;
        c.tab = q->tab;
        c.join = q->join;
        c.jx = q->jx;
        c.jkey2 = q->jkey2;
        c.jusing = q->jusing;
        memcpy(c.xe, q->xe, sizeof q->xe); /* the conditions' trees */
        c.nxe = q->nxe;
        memcpy(c.xp, q->xp, sizeof q->xp);
        c.nxp = q->nxp;
        c.skip = q->skip;
        c.ma_like = q->ma_like;
        c.gcol = -1;
        c.it[c.nit++] = (item){F_COUNT_STAR, 0, 0, 0};
        if (i < q->npr) c.pr[c.npr++] = q->pr[i];
        else {
            memcpy(c.pr, q->pr, sizeof q->pr);
            c.npr = q->npr;
        }
        print_stmt(&text, D_IMDB, &c);
        exec_eng(&g_eng[D_IMDB], text.p, true, ty, 1, &a);
        print_stmt(&text, d, &c);
        exec_eng(&g_eng[d], text.p, true, ty, 1, &b);
        fprintf(stderr, "  diagnosis: %s -> imagedb %s, %s %s\n", text.p, a.err ? a.msg : a.n ? a.rows[0] : "?",
                DNAME[d], b.err ? b.msg : b.n ? b.rows[0] : "?");
    }
    res_clear(&a);
    res_clear(&b);
    free(text.p);
}

/* imagedb refused what engine d answered, as d's dialect does (counted, not a mismatch): a zero divisor is NULL in
 * MySQL and MariaDB (a SELECT's; strict mode errs only in a write) and SQLite; SQLite turns an INT64 overflow
 * into a REAL */
static long g_excused;
static long g_class_diff; /* both refused, one for a zero divisor and one for an overflow */

/* an error's class: 1 a zero divisor, 2 an overflow, 3 a value's second row (P2 S11), 0 another (each engine's words) */
static int err_class(const char *msg)
{
    if (strstr(msg, "division by zero") || strstr(msg, "Divide by zero")) return 1;
    if (strstr(msg, "overflow") || strstr(msg, "out of range") || strstr(msg, "38 digits")) return 2;
    if (strstr(msg, "more than one row") || strstr(msg, "more than 1 row") || strstr(msg, "more than 1 value")) return 3;
    return 0;
}
static bool excused(int d, const char *msg, const char *text)
{
    if (strstr(msg, "division by zero")) return d == D_SQLITE || d == D_MY || d == D_MA;
    /* P2 S11: SQLite's value of a subquery is its first row, however many it returns */
    if (strstr(msg, "returned more than one row")) return d == D_SQLITE;
    /* MariaDB 12.3.3 wraps 0 - x for x = INT64_MIN to INT64_MIN, silently, whenever the left side is 0 when it runs (-x,
     * 1 - x, x - 1, -1 * x and x DIV -1 it refuses as overflows; reproduced alone, 2026-11-05, seed 6 of that day's
     * five-engine run: AVG((0 - x)); and 2026-11-07, from seed 52 of P2 S7's: (7 DIV x) - x, 7 DIV x
     * being 0). Excused for any subtraction: an INT64 overflow imagedb wrongly raised would still be caught, PostgreSQL
     * being put to every statement MariaDB is (it is left out only of ROUND of a FLOAT64, LOWER and UPPER, as every server
     * is) and excused for an overflow only where it raises one itself (excused_window) */
    if (strstr(msg, "INT64 overflow") && d == D_MA && strstr(text, " - ")) return true;
    if (strstr(msg, "INT64 overflow")) return d == D_SQLITE;
    /* imagedb never turns an INT64 past 2^53 into a FLOAT64 (design.md, Expressions); the others round it silently */
    if (strstr(msg, "beyond 2^53")) return true;
    return false;
}

/* SQL Server named an ORDER BY item a constant (its folding: g_ms_drop): left out, the statement printed and run again,
 * once for each it names. Its compile error leaves a transaction as it was (XACT_ABORT OFF) */
static void ms_drop_constants(const stmt *q, sb *t, bool rows, const int *ty, int nty, res *r)
{
    static const char K[] = "A constant expression was encountered in the ORDER BY list, position ";
    for (int tries = 0; tries < 16 && r->err; tries++) {
        const char *p = strstr(r->msg, K);
        int pos = p ? atoi(p + sizeof K - 1) : 0;
        if (pos < 1 || pos > g_ms_nat || g_ms_at[pos - 1] >= 64) break;
        g_ms_drop |= 1ull << g_ms_at[pos - 1];
        g_ms_dropped++;
        print_stmt(t, D_MS, q);
        exec_eng(&g_eng[D_MS], t->p, rows, ty, nty, r);
    }
    g_ms_drop = 0;
}

/* imagedb refused, under HAVING, LIMIT or OFFSET, what engine d answered: imagedb computes every group's aggregates
 * before HAVING and every group's and row's items before the window (design.md, Expressions: whether an operation fails
 * never depends on the plan), while a reference streaming sorted groups may stop at its LIMIT before the failing one
 * (PostgreSQL, seed 5 of the 2026-11-05 run: SUM(-d) / AVG(g * -11) over GROUP BY g with g = 0 past the window), and
 * PostgreSQL moves a HAVING condition on the keys alone into WHERE, so it never aggregates a group the condition drops
 * (seed 23 of S6's five-engine run, 2026-11-05: MAX(514005 / x) ... HAVING g > 6). Excused only when d, asked the same
 * statement without HAVING, LIMIT and OFFSET, refuses it for the same class of reason, so the claim is checked every
 * time; never inside a transaction, where a failed statement would abort PostgreSQL's */
static long g_excused_window;
static bool excused_window(int d, const stmt *q, const char *base_msg)
{
    if (!(q->limit || q->offset || q->hv) || g_in_txn || !err_class(base_msg)) return false;
    stmt q2 = *q;
    q2.limit = 0;
    q2.offset = 0;
    q2.hv = 0;
    static sb t2;
    static res o2;
    int ty[MAXC + 8];
    int nty = out_types(&q2, ty);
    print_stmt(&t2, d, &q2);
    exec_eng(&g_eng[d], t2.p, true, ty, nty, &o2);
    if (d == D_MS) ms_drop_constants(&q2, &t2, true, ty, nty, &o2);
    bool same = o2.err && err_class(o2.msg) == err_class(base_msg);
    res_clear(&o2);
    if (same) g_excused_window++;
    return same;
}

/* the reverse: engine d refused what imagedb answered, as d does wrongly. MySQL 8.4.13 refuses INT64_MIN DIV n though the
 * quotient is an INT64 ("BIGINT value is out of range"; MariaDB 12.3.3 answers it; reproduced alone, 2026-11-04);
 * an INT64_MIN DIV -1 that imagedb wrongly answered would still be caught: PostgreSQL is put to every statement MySQL is */
static bool excused_other(int d, const char *msg, const char *text)
{
    if (d == D_MY) return strstr(msg, "BIGINT value is out of range") && strstr(msg, " DIV ");
    /* SQL Server refuses INT64_MIN % -1 ("Arithmetic overflow"), which is 0 (PostgreSQL, MySQL, imagedb) */
    return d == D_MS && strstr(msg, "Arithmetic overflow error converting expression to data type bigint") &&
           strstr(text, "% CAST(-1 AS BIGINT)");
}

/* P2 S11: engine d refused, for a zero divisor or a value's second row, a SELECT whose subquery imagedb runs only where a
 * row needs it (q->lazy: in a branch no row takes, or with no row to need it). SQL Server, MySQL and MariaDB evaluate an
 * uncorrelated subquery before the rows (SQL Server's divide by zero over no row: the five-engine smoke of 2026-11-06, seed
 * 4 step 57 on S13's tree). PostgreSQL runs it on demand, as imagedb does, and is never excused here: a subquery imagedb
 * ran too late, or skipped where a row needed it, is still caught against it */
static long g_lazy_early;
static bool excused_lazy(int d, const stmt *q, const char *msg)
{
    int c = err_class(msg);
    if (!q->lazy || !(d == D_MY || d == D_MA || d == D_MS) || !(c == 1 || c == 3)) return false;
    g_lazy_early++;
    return true;
}

/* P2 S13: g_par[i]'s value as the API passes a parameter: typed as PREPARE declared it (DECIMAL(18,2): scale 2), a NULL
 * typed too; TEXT points into g_par, alive through the EXECUTE */
static imdb_value par_value(int i)
{
    static const uint8_t IT[] = {IMDB_T_INT64, IMDB_T_DECIMAL, IMDB_T_FLOAT64, IMDB_T_TEXT, IMDB_T_BOOL, IMDB_T_TIMESTAMP};
    const val *v = &g_par[i].v;
    int t = g_par[i].t;
    imdb_value x = {.type = t != CT_TS ? IT[t] : g_tz ? IMDB_T_TIMESTAMPTZ : g_dt == 1 ? IMDB_T_DATE : g_dt == 2 ? IMDB_T_TIME
                                                                   : IMDB_T_TIMESTAMP,
                    .scale = t == CT_DEC ? 2 : 0}; /* --tz: an instant; F3b: a DATE's days, a TIME's microseconds */
    /* N1b: a column-bound parameter of a retyped run passed as another type, its value kept exactly (docs/n1-design.md
     * §4): a DECIMAL as an INT64 when whole, at scale 1 when its cents end in 0, else at scale 3; an INT64 as a DECIMAL of scale 0; a FLOAT64 as an INT64
     * when whole, else a DECIMAL of two places (a multiple of 1/4); a NULL, in VALUES and SET alone, as another type's */
    bool re = g_retype && g_par[i].col && (!v->null || g_par[i].col == 2) && (t == CT_INT || t == CT_DEC || t == CT_FLT || v->null);
    if (v->null) {
        x.null = true;
        if (re) {
            x.type = x.type == IMDB_T_TEXT ? IMDB_T_INT64 : IMDB_T_TEXT;
            x.scale = 0;
            g_prep_retyped++;
        }
        return x;
    }
    if (re && t == CT_DEC) {
        /* whole: an INT64 (scaled up by 2); a tenth: a DECIMAL of scale 1 (scaled up by 1); else of scale 3 (down by 1) */
        __int128 d = !(v->i % 100) ? (__int128)(v->i / 100) : !(v->i % 10) ? (__int128)(v->i / 10) : (__int128)v->i * 10;
        if (!(v->i % 100)) x.type = IMDB_T_INT64, x.scale = 0;
        else x.scale = v->i % 10 ? 3 : 1;
        if (x.type == IMDB_T_INT64) x.i = (int64_t)d;
        else imdb_dec_set(&x, d, d < INT64_MIN || d > INT64_MAX);
        g_prep_retyped++;
        return x;
    }
    if (re && t == CT_INT) {
        x.type = IMDB_T_DECIMAL;
        x.scale = 0;
        imdb_dec_set(&x, v->i, false);
        g_prep_retyped++;
        return x;
    }
    if (re && t == CT_FLT && v->f < 9.0e15 && v->f > -9.0e15) { /* within an int64 at two places */
        bool small = v->f < 9007199254740992.0 && v->f > -9007199254740992.0; /* whole: an int64 round trip, no libm */
        if (small && (double)(int64_t)v->f == v->f) x.type = IMDB_T_INT64, x.i = (int64_t)v->f;
        else x.type = IMDB_T_DECIMAL, x.scale = 2, imdb_dec_set(&x, (__int128)(int64_t)(v->f * 100), false); /* quarters: exact */
        g_prep_retyped++;
        return x;
    }
    if (t == CT_FLT) x.i = imdb_f64_key(v->f);
    else if (t == CT_TXT) x.s = (const uint8_t *)v->s, x.len = (uint32_t)strlen(v->s);
    else x.i = t == CT_TS && g_dt == 1 ? v->i / DAY_US : v->i; /* INT64, DECIMAL scaled by 100, BOOL, TIMESTAMP's microseconds */
    return x;
}

/* P2 S9: imagedb's statement (text, its literals $1..$n in g_par) run as PREPARE with their types, EXECUTE with their
 * texts, DEALLOCATE; text then all of it, for a mismatch's report. P2 S13: every other one EXECUTEs with $1..$n, its
 * values passed as API parameters (imdb_exec_one's), and half of those PREPAREs declare no types, so each value is
 * taken with its own (xval_param): the path the review's C1 typed NULL took */
static void exec_prepared(eng *e, sb *text, bool rows, const int *ty, int nty, res *r)
{
    static const char *const TN[] = {"INT64", "DECIMAL(18,2)", "FLOAT64", "TEXT", "BOOL", "TIMESTAMP"};
    static const char *const TNZ[] = {"INT64", "DECIMAL(18,2)", "FLOAT64", "TEXT", "BOOL", "TIMESTAMPTZ"}; /* --tz */
    static const char *const TND[] = {"INT64", "DECIMAL(18,2)", "FLOAT64", "TEXT", "BOOL", "DATE"}; /* F3b */
    static const char *const TNT[] = {"INT64", "DECIMAL(18,2)", "FLOAT64", "TEXT", "BOOL", "TIME"};
    long k = g_prep_runs++;
    bool api = k % 2 == 1, decl = !(api && k % 4 == 3);
    g_retype = api && (k / 4) % 2 == 0; /* N1b: runs 1 and 3 of every 8, declared types and not */
    g_prep_last_api = api;
    g_prep_last_null = false;
    for (int i = 0; i < g_npar; i++) g_prep_last_null |= g_par[i].v.null;
    sb p = {0}, x = {0};
    sb_str(&p, "PREPARE oq");
    for (int i = 0; decl && i < g_npar; i++)
        sb_printf(&p, "%s%s", i ? ", " : " (", (g_tz ? TNZ : g_dt == 1 ? TND : g_dt == 2 ? TNT : TN)[g_par[i].t]);
    sb_str(&p, g_npar && decl ? ") AS " : " AS "); /* the statement whole: sb_printf takes pieces of 512 bytes (P2 S13: a
                                                    * write runs past) */
    sb_str(&p, text->p);
    sb_str(&x, "EXECUTE oq");
    for (int i = 0; i < g_npar; i++) {
        if (api) sb_printf(&x, "%s$%d", i ? ", " : " (", i + 1);
        else sb_printf(&x, "%s%s", i ? ", " : " (", g_par[i].s);
    }
    if (g_npar) sb_str(&x, ")");
    imdb_value pv[48];
    for (int i = 0; api && i < g_npar; i++) pv[i] = par_value(i);
    res tmp = {0};
    tmp.affected = -1;
    exec_eng(e, p.p, false, NULL, 0, &tmp);
    if (tmp.err) {
        res_clear(r);
        res_fail(r, "PREPARE: %s", tmp.msg);
    } else {
        imdb_err de = {0}; /* N2a: described first, at the read point its EXECUTE reads */
        imdb_result_free(&g_desc);
        imdb_param_desc dpd[IMDB_MAX_PARAMS];
        uint16_t dnp = 0;
        int drc = imdb_describe(&e->ses, "oq", &g_desc, dpd, &dnp, &de);
        bool unk = false; /* an undecided $n the describe answers as bound TEXT, a run here passing another type: not compared */
        for (int i = 0; api && i < g_npar && i < (int)dnp; i++) unk |= !dpd[i].type && pv[i].type != IMDB_T_TEXT;
        g_describe_unknown += unk;
        g_desc_on = !drc && !unk;
        if (!drc && g_desc.ncols && getenv("IMDB_ORACLE_DESCRIBE_LIE")) g_desc.cscale[0] ^= 1; /* its own check: every one caught */
        if (api) {
            res_clear(r);
            e->statements++;
            exec_imdb_p(e, x.p, rows, ty, nty, r, pv, (uint32_t)g_npar);
        } else {
            exec_eng(e, x.p, rows, ty, nty, r);
        }
        g_desc_on = false;
        if (drc && !unk && !r->err) { /* refused where the run was taken: a mismatch, but by its named rules */
            if (strstr(de.msg, "a describe of ") || strstr(de.msg, "ROUND's places as a parameter")) {
                g_describe_named++;
                for (int w = 0; w < 8; w++) {
                    if (!g_desc_why[w].n) { /* its first 95 bytes, cut on purpose */
                        size_t l = strnlen(de.msg, sizeof g_desc_why[w].msg - 1);
                        memcpy(g_desc_why[w].msg, de.msg, l);
                        g_desc_why[w].msg[l] = 0;
                    }
                    if (!strncmp(g_desc_why[w].msg, de.msg, sizeof g_desc_why[w].msg - 1)) {
                        g_desc_why[w].n++;
                        break;
                    }
                }
            } else {
                g_describe_bad++;
                printf("DESCRIBE MISMATCH: %s\n  refused (%s), the run taken\n", x.p, de.msg);
            }
        }
        exec_eng(e, "DEALLOCATE oq", false, NULL, 0, &tmp);
    }
    res_clear(&tmp);
    sb_reset(text);
    sb_str(text, p.p);
    sb_str(text, "; ");
    sb_str(text, x.p);
    if (api) { /* the report names the values the API passed */
        sb_str(text, g_retype ? " -- API, column-bound values retyped by value (N1b):" : " -- API:");
        for (int i = 0; i < g_npar; i++) sb_printf(text, " $%d = %s", i + 1, g_par[i].s);
    }
    free(p.p);
    free(x.p);
}

/* P2 S7b: the differential of the auditor's view binder (tools/audit/abind.c): a quarter of the SELECTs imagedb answered
 * (by seed and step: no draw) made a view in imagedb alone, a column list naming its columns (so no item needs a name),
 * and dropped at once; at each seed's end the auditor reads imagedb's directory, binding every view's text at its
 * commit against the columns and dependencies the engine logged. A refusal of the view form is counted by its class
 * (UNSUPPORTED, INVALID, LIMIT: a DECIMAL past 18 places most); any other failure is a mismatch. Nothing here reaches a
 * comparison or takes a draw: the counts the other runs gate on do not move */
static long g_avw_made, g_avw_ref[3], g_avw_audits, g_avw_unaudited;
static struct {
    char msg[sizeof ((imdb_err *)0)->msg];
    long n;
} g_avw_why[3][8]; /* each class's distinct messages (the first eight) and their counts: an INVALID one is read, not tallied */
static char g_audit_bin[512] = "build/imagedb-audit";
static bool g_view_audit = true;

static int view_audit_text(unsigned seed, int step, const char *text, int nty);

static int view_audit(unsigned seed, int step, const stmt *q, int nty)
{
    static sb t;
    eng *e = &g_eng[D_IMDB];
    if (nty < 1 || nty > 64 || !e->ses_open || e->ses.txn.open) return 0; /* CREATE VIEW commits alone: outside a transaction */
    print_stmt(&t, D_IMDB, q); /* written out: never the prepared form */
    return view_audit_text(seed, step, t.p, nty);
}

/* format 2, slice 5: the view of a SELECT's text (view_audit's, and --charn's battery's, each of its SELECTs imagedb answered) */
static int view_audit_text(unsigned seed, int step, const char *text, int nty)
{
    static sb v;
    eng *e = &g_eng[D_IMDB];
    if (nty < 1 || nty > 64 || !e->ses_open || e->ses.txn.open) return 0; /* CREATE VIEW commits alone: outside a transaction */
    sb_reset(&v);
    sb_str(&v, "CREATE VIEW oracle_av (");
    for (int c = 0; c < nty; c++) sb_printf(&v, "%sc%d", c ? ", " : "", c + 1);
    sb_str(&v, ") AS ");
    sb_str(&v, text);
    imdb_result r;
    imdb_err er = {0};
    if (!imdb_exec_one(&e->ses, v.p, v.n, NULL, 0, &r, &er)) {
        imdb_result_free(&r);
        g_avw_made++;
        if (!imdb_exec_one(&e->ses, "DROP VIEW oracle_av", 19, NULL, 0, &r, &er)) {
            imdb_result_free(&r);
            return 0;
        }
        g_mismatches++;
        fprintf(stderr, "MISMATCH seed %u step %d, imagedb's view: its DROP failed: %s\n  %s\n", seed, step, er.msg, v.p);
        return -1;
    }
    int cls = er.code == IMDB_ERR_UNSUPPORTED ? 0 : er.code == IMDB_ERR_INVALID ? 1 : er.code == IMDB_ERR_LIMIT ? 2 : -1;
    if (cls < 0) {
        g_mismatches++;
        fprintf(stderr, "MISMATCH seed %u step %d, imagedb refused a view of a SELECT it answered (%d): %s\n  %s\n", seed,
                step, er.code, er.msg, v.p);
        return -1;
    }
    g_avw_ref[cls]++;
    for (int i = 0; i < 8; i++) {
        if (!g_avw_why[cls][i].n) snprintf(g_avw_why[cls][i].msg, sizeof g_avw_why[cls][i].msg, "%s", er.msg);
        if (!strcmp(g_avw_why[cls][i].msg, er.msg)) {
            g_avw_why[cls][i].n++;
            break;
        }
    }
    return 0;
}

/* the auditor over imagedb's closed directory: 0, or its last lines in why */
static int audit_dir(const char *dir, char *why, size_t n)
{
    int p[2];
    why[0] = 0;
    if (pipe(p)) return snprintf(why, n, "pipe: %s", strerror(errno)), -1;
    pid_t pid = fork();
    if (pid < 0) return close(p[0]), close(p[1]), snprintf(why, n, "fork: %s", strerror(errno)), -1;
    if (!pid) {
        dup2(p[1], 1);
        dup2(p[1], 2);
        close(p[0]);
        close(p[1]);
        execl(g_audit_bin, "imagedb-audit", "verify", dir, (char *)NULL);
        _exit(127);
    }
    close(p[1]);
    char buf[4096];
    size_t k = 0;
    ssize_t got;
    while ((got = read(p[0], buf + k, sizeof buf - 1 - k)) > 0) {
        k += (size_t)got;
        if (k > sizeof buf - 512) memmove(buf, buf + k - 1024, 1024), k = 1024; /* the end is what says why */
    }
    buf[k] = 0;
    close(p[0]);
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {
    }
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0) return 0;
    snprintf(why, n, "%s", buf);
    return -1;
}

/* P2 S7b: at a seed's end, imagedb's directory closed and read by the auditor (every op 20 bound at its commit by its own
 * binder); a refusal is a mismatch, the directory kept beside (DIR-audit-failed: the next seed's reset removes DIR) */
static int seed_audit(unsigned seed)
{
    if (access(g_audit_bin, X_OK) != 0) {
        g_avw_unaudited++;
        return 0;
    }
    eng *e = &g_eng[D_IMDB];
    imdb_down(e);
    char why[4096];
    if (!audit_dir(e->dir, why, sizeof why)) {
        g_avw_audits++;
        return 0;
    }
    g_mismatches++;
    char kept[sizeof e->dir + 16];
    snprintf(kept, sizeof kept, "%s-audit-failed", e->dir);
    nftw(kept, rm_entry, 16, FTW_DEPTH | FTW_PHYS);
    fprintf(stderr, "MISMATCH seed %u, the auditor refused imagedb's directory (kept as %s):\n%s\n", seed,
            rename(e->dir, kept) ? e->dir : kept, why);
    return -1;
}

static int run_stmt(unsigned seed, int step, const stmt *q, bool state)
{
    static sb text[ND];
    static res out[ND];
    int ty[MAXC + 8], nty = 0;
    bool prepped = false; /* P2 S9: imagedb's ran prepared */
    bool rows = q->kind == Q_SELECT;
    if (rows) nty = out_types(q, ty);
    else if (q->nret) /* P2 S8: RETURNING's columns, typed as SELECT * types them */
        for (nty = 0; nty < q->nret; nty++) ty[nty] = TY(cols(q->tab)[q->ret[nty]].t, cols(q->tab)[q->ret[nty]].t == CT_DEC ? 2 : 0);
    bool ordered = rows && (q->limit || q->nord || q->offset); /* a total order (1d): compared row by row */
    unsigned skip = q->skip | (q->ma_like ? 1u << D_MA : 0u); /* P2 S7: MariaDB's LIKE range (ma_like_ok) too */
    if (q->ma_like && !(q->skip & 1u << D_MA) && g_eng[D_MA].on) g_ma_like++;
    for (int d = 0; d < ND; d++) {
        if (!g_eng[d].on || (skip & (1u << d))) continue; /* not put to it: its dialect computes it otherwise */
        bool rd = rows || ret_ok(d, q); /* P2 S8: RETURNING's rows, where the dialect has it */
        /* P2 S9: a quarter of imagedb's SELECTs (by seed and step: no draw taken) run prepared, its literals $n; P2 S13:
         * its writes too, a NULL a typed parameter */
        bool pm = d == D_IMDB && (q->kind == Q_SELECT ? !state : q->kind == Q_INSERT || q->kind == Q_UPDATE || q->kind == Q_DELETE) &&
                  (seed * 7u + (unsigned)step) % 4 == 0;
        g_pmode = pm, g_pfail = false, g_npar = 0;
        print_stmt(&text[d], d, q);
        g_pmode = false;
        if (pm && g_pfail) print_stmt(&text[d], d, q), pm = false; /* a literal too long: written out */
        if (d == D_IMDB) prepped = pm;
        if (pm) exec_prepared(&g_eng[d], &text[d], rd, ty, nty, &out[d]);
        else exec_eng(&g_eng[d], text[d].p, rd, ty, nty, &out[d]);
        if (d == D_MS) ms_drop_constants(q, &text[d], rd, ty, nty, &out[d]);
        if (rd && !ordered && !out[d].err) qsort(out[d].rows, out[d].n, sizeof *out[d].rows, cmp_rows);
        if (!rows && rd && !out[d].err) out[d].affected = (long long)out[d].n; /* its count: the rows it returned */
        if (q->ups == 3 && (d == D_MY || d == D_MA)) out[d].affected = -1; /* ON DUPLICATE KEY UPDATE counts an update twice */
    }
    if (g_verbose) fprintf(stderr, "  [%u.%d] %s\n", seed, step, text[D_IMDB].p);
    const res *base = &out[D_IMDB];
    for (int d = 1; d < ND; d++) {
        if (!g_eng[d].on || (skip & (1u << d))) continue;
        g_compared++;
        if (q->fns) g_fn_compared++;
        if (q->grp) g_grp_compared++;
        if (q->jn3) g_jn_compared++;
        if (q->subq) g_subq_compared++;
        if (q->corr) g_corr_compared++;
        if (q->shadow) g_shadow_compared++; /* P2 S19 */
        if (q->vfrom) g_view_compared++; /* P2 S7 */
        if (q->lazy) g_lazy_compared++; /* P2 S11 */
        if (q->narm) g_set_compared++;
        if (q->rec) g_rec_compared++;
        if (q->win) g_win_compared++;
        if (q->win && q->wframe) g_slide_compared[q->wkind]++; /* P2 S12 */
        if (q->isel) g_isel_compared++; /* P2 S8 */
        if (q->ups) g_ups_compared++;
        if (q->ufrom) g_ufrom_compared++;
        if (prepped) {
            if (rows) g_prep_compared++;
            else g_prepw_compared++; /* P2 S13 */
            g_prep_api += g_prep_last_api;
            g_prep_null += g_prep_last_null;
        }
        if (q->dupkey) g_dup_compared++, g_dup_refused += base->err && out[d].err; /* P2 S13 */
        if (q->ufail) g_ufail_compared++, g_ufail_refused += base->err && out[d].err;
        bool rows_d = rows || ret_ok(d, q);
        if (q->nret && rows_d) g_ret_compared++;
        const res *o = &out[d];
        const char *why = NULL;
        size_t at = 0;
        if ((base->err && !o->err && (excused(d, base->msg, text[d].p) || excused_window(d, q, base->msg))) ||
            (!base->err && o->err && (excused_other(d, o->msg, text[d].p) || excused_lazy(d, q, o->msg)))) {
            g_excused++;
            if (g_verbose) fprintf(stderr, "  excused (%s): %s\n    imagedb: %s\n    %s: %s\n", DNAME[d], text[d].p,
                                   base->err ? base->msg : "answered", DNAME[d], o->err ? o->msg : "answered");
            continue;
        }
        if (base->err && strstr(base->msg, "syntax error")) /* P2 S3: the generator's fault, never an agreement (two
                                                          * refusals of a broken statement hid every join once) */
            why = "imagedb refused it as a syntax error: the oracle wrote it wrong";
        else if (base->err && !strncmp(base->msg, "function ", 9) && strstr(base->msg, " does not exist")) /* s90 (L1): no
                                                          * longer a syntax error: the same fault */
            why = "imagedb refused an unknown function: the oracle wrote it wrong";
        if (base->err && o->err) { /* both refused: for one reason? Rows are computed in other orders, so a
                                  * statement with two ways to fail may meet another first: counted, not failed */
            int cb = err_class(base->msg), co = err_class(o->msg);
            if (cb && co && cb != co) {
                g_class_diff++;
                if (g_verbose) fprintf(stderr, "  both refused, for other reasons (%s): %s | %s\n", DNAME[d], base->msg, o->msg);
            }
        }
        if (why) { /* the syntax error above: reported as it is */
        } else if (base->err != o->err) {
            why = base->err ? "imagedb refused it, the other answered" : "imagedb answered, the other refused it";
        }
        else if (!base->err && !rows_d && base->affected >= 0 && o->affected >= 0 && base->affected != o->affected)
            why = "another count of rows changed";
        else if (!base->err && rows_d) {
            if (base->n != o->n) why = "another number of rows";
            for (at = 0; !why && at < base->n; at++)
                if (strcmp(base->rows[at], o->rows[at])) why = "another row";
            if (why && at) at--;
        }
        if (!why) continue;
        g_mismatches++;
        fprintf(stderr, "MISMATCH seed %u step %d%s, imagedb against %s: %s\n", seed, step, state ? " (a table's state)" : "",
                DNAME[d], why);
        fprintf(stderr, "  imagedb: %s\n", text[D_IMDB].p);
        fprintf(stderr, "  %s: %s\n", DNAME[d], text[d].p);
        fprintf(stderr, "  imagedb: %s (%zu rows, %lld changed)\n", base->err ? base->msg : "ok", base->n, base->affected);
        if (!base->err) show_rows(base, at);
        fprintf(stderr, "  %s: %s (%zu rows, %lld changed)\n", DNAME[d], o->err ? o->msg : "ok", o->n, o->affected);
        if (!o->err) show_rows(o, at);
        if (!state) diagnose(q, d);
        return -1;
    }
    if (rows && !state && !g_in_txn && g_view_audit && !out[D_IMDB].err && (seed * 13u + (unsigned)step) % 4u == 1u &&
        view_audit(seed, step, q, nty)) /* P2 S7b: after every comparison: none of their counts moves */
        return -1;
    return 0;
}

/* --generated (F2c): u's generated w, each engine's by its own expression, against imagedb's, row by row */
static unsigned long g_gen_compared;
static int check_gen(unsigned seed, int step)
{
    static res out[ND];
    int ty[2] = {TY(CT_INT, 0), TY(CT_INT, 0)};
    const char *sql = g_ckey ? "SELECT id, w FROM u ORDER BY tid, id" : "SELECT id, w FROM u ORDER BY id";
    for (int d = 0; d < ND; d++)
        if (g_eng[d].on) exec_eng(&g_eng[d], sql, true, ty, 2, &out[d]);
    const res *base = &out[D_IMDB];
    for (int d = 1; d < ND; d++) {
        if (!g_eng[d].on) continue;
        g_gen_compared++;
        const res *o = &out[d];
        const char *why = base->err != o->err ? "one refused it" : base->err ? NULL : base->n != o->n ? "another number of rows" : NULL;
        size_t at = 0;
        for (at = 0; !why && !base->err && at < base->n; at++)
            if (strcmp(base->rows[at], o->rows[at])) why = "another row";
        if (!why) continue;
        g_mismatches++;
        fprintf(stderr, "MISMATCH seed %u step %d (u's generated w), imagedb against %s: %s\n  %s\n", seed, step, DNAME[d], why, sql);
        fprintf(stderr, "  imagedb: %s (%zu rows)\n", base->err ? base->msg : "ok", base->n);
        if (!base->err) show_rows(base, at ? at - 1 : 0);
        fprintf(stderr, "  %s: %s (%zu rows)\n", DNAME[d], o->err ? o->msg : "ok", o->n);
        if (!o->err) show_rows(o, at ? at - 1 : 0);
        return -1;
    }
    return 0;
}


/* ---- F3d, --bytes: UUID and BYTEA against the others, a battery per seed (docs/f3d-design.md section 6) ---------------
 * Its own table x (id, u, b) in every dialect: imagedb UUID and BYTEA, PostgreSQL uuid and bytea, SQLite TEXT and BLOB,
 * MySQL and MariaDB CHAR(36) ascii_bin and VARBINARY(64), SQL Server CHAR(36) Latin1_General_BIN2 and VARBINARY(64) (no
 * native type where it orders otherwise: MariaDB's UUID by its time fields, SQL Server's UNIQUEIDENTIFIER by byte groups).
 * Values from pools drawn per seed: UUIDs as lowercase text (its order its bytes'), BYTEAs without a 0x00 byte (SQL
 * Server may pad the shorter VARBINARY with zeros when it compares: then it orders as byteacmp whatever it does). Every
 * answer is text each engine spells alike: a BYTEA as \x and lowercase hex, a UUID's canonical text; an ORDER BY over
 * values never NULL (the dialects order NULL differently), a grouped answer compared as a multiset. */
static bool g_bytes;
static unsigned long g_bytes_compared;

static const char *const BU[] = {"00000000-0000-0000-0000-000000000001", "0fffffff-ffff-ffff-ffff-ffffffffffff",
                                 "7fffffff-ffff-ffff-ffff-ffffffffffff", "80000000-0000-0000-0000-000000000000",
                                 "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11", "ffffffff-ffff-ffff-ffff-fffffffffffe"};
static const char *const BB[] = {"", "01", "0101", "010101", "0102", "02", "fe", "fe01", "ff", "6869", "686901"};

/* a BYTEA literal of hex digits h in dialect d */
static void bx_lit(sb *s, int d, const char *h)
{
    if (d == D_IMDB || d == D_PG) sb_printf(s, "'\\x%s'", h);
    else if (d == D_MS) sb_printf(s, "0x%s", h);
    else sb_printf(s, "X'%s'", h);
}

/* the dialect's text of BYTEA expression e: \x and lowercase hex, NULL a NULL */
static void bx_text(sb *s, int d, const char *e)
{
    if (d == D_IMDB) sb_printf(s, "CAST(%s AS TEXT)", e);
    else if (d == D_PG) sb_printf(s, "'\\x' || encode(%s, 'hex')", e);
    else if (d == D_SQLITE) sb_printf(s, "CASE WHEN %s IS NULL THEN NULL ELSE '\\x' || lower(hex(%s)) END", e, e);
    else if (d == D_MS) sb_printf(s, "'\\x' + LOWER(CONVERT(VARCHAR(MAX), %s, 2))", e);
    else sb_printf(s, "CONCAT('\\\\x', LOWER(HEX(%s)))", e);
}

/* a UUID expression's canonical text */
static void ux_text(sb *s, int d, const char *e)
{
    if (d == D_IMDB || d == D_PG) sb_printf(s, "CAST(%s AS TEXT)", e);
    else sb_printf(s, "%s", e);
}

static int rows_cmp(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

static int g_ms_pad = -1; /* design 8.3: SQL Server's 0x01 = 0x0100, recorded (1 it pads the shorter with zeros) */

/* the battery's own statements: a dialect refusing one is a mismatch to report, never the run's end (must exits) */
static int bx_exec(unsigned seed, int d, const char *sql)
{
    res r;
    memset(&r, 0, sizeof r);
    exec_eng(&g_eng[d], sql, false, NULL, 0, &r);
    int rc = r.err ? -1 : 0;
    if (rc) {
        g_mismatches++;
        fprintf(stderr, "MISMATCH seed %u (--bytes, the table x), %s refused: %s\n  %s\n", seed, DNAME[d], r.msg, sql);
    }
    res_clear(&r);
    return rc;
}

static int bytes_battery(unsigned seed)
{
    char hex[3][16];
    const char *bl[3];
    for (int i = 0; i < 3; i++) {
        snprintf(hex[i], sizeof hex[i], "%s", BB[rnd() % (sizeof BB / sizeof *BB)]);
        bl[i] = hex[i];
    }
    const char *ul[2] = {BU[rnd() % 6], BU[rnd() % 6]};
    int nrow = (int)rr(12, 30);
    int ru[32], rb[32];
    for (int i = 0; i < nrow; i++) {
        ru[i] = chance(12) ? -1 : (int)(rnd() % 6);
        rb[i] = chance(12) ? -1 : (int)(rnd() % (sizeof BB / sizeof *BB));
    }
    static const char *const DDL[ND] = {
        "CREATE TABLE x (id INT64 PRIMARY KEY, u UUID, b BYTEA)",
        "CREATE TABLE x (id INTEGER PRIMARY KEY, u TEXT, b BLOB)",
        "CREATE TABLE x (id BIGINT PRIMARY KEY, u uuid, b bytea)",
        "CREATE TABLE x (id BIGINT PRIMARY KEY, u CHAR(36) CHARACTER SET ascii COLLATE ascii_bin, b VARBINARY(64))",
        "CREATE TABLE x (id BIGINT PRIMARY KEY, u CHAR(36) CHARACTER SET ascii COLLATE ascii_bin, b VARBINARY(64))",
        "CREATE TABLE x (id BIGINT NOT NULL PRIMARY KEY, u CHAR(36) COLLATE Latin1_General_BIN2, b VARBINARY(64))"};
    for (int d = 0; d < ND; d++) {
        eng *e = &g_eng[d];
        if (!e->on) continue;
        if (bx_exec(seed, d, "DROP TABLE IF EXISTS x") || bx_exec(seed, d, DDL[d])) return -1;
        sb ins = {0};
        sb_str(&ins, "INSERT INTO x VALUES ");
        for (int i = 0; i < nrow; i++) {
            sb_printf(&ins, "%s(%d, ", i ? ", " : "", i + 1);
            if (ru[i] < 0) sb_str(&ins, "NULL");
            else sb_printf(&ins, "'%s'", BU[ru[i]]);
            sb_str(&ins, ", ");
            if (rb[i] < 0) sb_str(&ins, "NULL");
            else bx_lit(&ins, d, BB[rb[i]]);
            sb_str(&ins, ")");
        }
        int irc = bx_exec(seed, d, ins.p);
        free(ins.p);
        if (irc) return -1;
        (void)e;
    }
    enum { NQ = 9 };
    for (int qn = 0; qn < NQ; qn++) {
        static res out[ND];
        int ty[8];
        int nty = 0;
        bool multiset = false;
        char sql[ND][1600];
        for (int d = 0; d < ND; d++) {
            if (!g_eng[d].on) continue;
            sb s = {0};
            nty = 0;
            switch (qn) {
            case 0: /* every row, ordered by its non-NULL values */
                sb_str(&s, "SELECT id, ");
                ux_text(&s, d, "u");
                sb_str(&s, ", ");
                bx_text(&s, d, "b");
                sb_str(&s, " FROM x WHERE u IS NOT NULL AND b IS NOT NULL ORDER BY u, b, id");
                ty[0] = TY(CT_INT, 0), ty[1] = ty[2] = TY(CT_TXT, 0), nty = 3;
                break;
            case 1: /* BYTEA's order: descending */
                sb_str(&s, "SELECT id FROM x WHERE b IS NOT NULL ORDER BY b DESC, id");
                ty[0] = TY(CT_INT, 0), nty = 1;
                break;
            case 2: /* a range between two literals */
                sb_str(&s, "SELECT id FROM x WHERE b > ");
                bx_lit(&s, d, bl[0]);
                sb_str(&s, " AND b <= ");
                bx_lit(&s, d, bl[1]);
                sb_str(&s, " ORDER BY id");
                ty[0] = TY(CT_INT, 0), nty = 1;
                break;
            case 3: /* IN on each */
                sb_printf(&s, "SELECT id FROM x WHERE u IN ('%s', '%s') OR b IN (", ul[0], ul[1]);
                bx_lit(&s, d, bl[2]);
                sb_str(&s, ", ");
                bx_lit(&s, d, bl[0]);
                sb_str(&s, ") ORDER BY id");
                ty[0] = TY(CT_INT, 0), nty = 1;
                break;
            case 4: /* grouped by the BYTEA: a multiset */
                bx_text(&s, d, "b");
                sb_str(&s, ", COUNT(*), MIN(id) FROM x GROUP BY b");
                {
                    sb t = {0};
                    sb_str(&t, "SELECT ");
                    sb_put(&t, s.p, s.n);
                    free(s.p);
                    s = t;
                }
                ty[0] = TY(CT_TXT, 0), ty[1] = ty[2] = TY(CT_INT, 0), nty = 3;
                multiset = true;
                break;
            case 5: /* grouped by the UUID: a multiset */
                sb_str(&s, "SELECT ");
                ux_text(&s, d, "u");
                sb_str(&s, ", COUNT(*), MAX(id) FROM x GROUP BY u");
                ty[0] = TY(CT_TXT, 0), ty[1] = ty[2] = TY(CT_INT, 0), nty = 3;
                multiset = true;
                break;
            case 6: /* joins on each */
                sb_str(&s, "SELECT a.id, c.id FROM x AS a JOIN x AS c ON a.b = c.b AND a.id < c.id UNION ALL SELECT a.id, -c.id FROM x AS a "
                           "JOIN x AS c ON a.u = c.u AND a.id < c.id");
                ty[0] = ty[1] = TY(CT_INT, 0), nty = 2;
                multiset = true;
                break;
            case 7: { /* the extremes, the distinct counts, a BYTEA's length */
                sb_str(&s, "SELECT ");
                /* PostgreSQL 14: no min(bytea) or max(bytea) either; its ORDER BY is byteacmp, the order imagedb's are */
                bx_text(&s, d, d == D_PG ? "(SELECT b FROM x WHERE b IS NOT NULL ORDER BY b LIMIT 1)" : "MIN(b)");
                sb_str(&s, ", ");
                bx_text(&s, d, d == D_PG ? "(SELECT b FROM x WHERE b IS NOT NULL ORDER BY b DESC LIMIT 1)" : "MAX(b)");
                sb_str(&s, ", ");
                if (d == D_PG) sb_str(&s, "MIN(CAST(u AS TEXT)), MAX(CAST(u AS TEXT))"); /* PostgreSQL 14: no min(uuid) */
                else {
                    ux_text(&s, d, "MIN(u)");
                    sb_str(&s, ", ");
                    ux_text(&s, d, "MAX(u)");
                }
                sb_printf(&s, ", COUNT(DISTINCT b), COUNT(DISTINCT u), SUM(%s(b)) FROM x", d == D_MS ? "DATALENGTH" : "LENGTH");
                ty[0] = ty[1] = ty[2] = ty[3] = TY(CT_TXT, 0), ty[4] = ty[5] = ty[6] = TY(CT_INT, 0), nty = 7;
                break;
            }
            case 8: /* the UUID's order past a literal */
                sb_printf(&s, "SELECT id FROM x WHERE u > '%s' ORDER BY id", ul[0]);
                ty[0] = TY(CT_INT, 0), nty = 1;
                break;
            }
            snprintf(sql[d], sizeof sql[d], "%s", s.p ? s.p : "");
            free(s.p);
            exec_eng(&g_eng[d], sql[d], true, ty, nty, &out[d]);
            if (multiset && !out[d].err && out[d].n > 1) qsort(out[d].rows, out[d].n, sizeof *out[d].rows, rows_cmp);
        }
        const res *base = &out[D_IMDB];
        for (int d = 1; d < ND; d++) {
            if (!g_eng[d].on) continue;
            g_bytes_compared++;
            const res *o = &out[d];
            const char *why = base->err != o->err ? "one refused it" : base->err ? NULL : base->n != o->n ? "another number of rows" : NULL;
            size_t at = 0;
            for (at = 0; !why && !base->err && at < base->n; at++)
                if (strcmp(base->rows[at], o->rows[at])) why = "another row";
            if (!why) continue;
            g_mismatches++;
            fprintf(stderr, "MISMATCH seed %u (--bytes, query %d), imagedb against %s: %s\n  imagedb: %s\n  %s: %s\n", seed, qn,
                    DNAME[d], why, sql[D_IMDB], DNAME[d], sql[d]);
            fprintf(stderr, "  imagedb: %s (%zu rows)\n", base->err ? base->msg : "ok", base->n);
            if (!base->err) show_rows(base, at ? at - 1 : 0);
            fprintf(stderr, "  %s: %s (%zu rows)\n", DNAME[d], o->err ? o->msg : "ok", o->n);
            if (!o->err) show_rows(o, at ? at - 1 : 0);
            return -1;
        }
    }
    if (g_eng[D_MS].on && g_ms_pad < 0) { /* design 8.3: recorded, not compared */
        static res pr;
        int ty1 = TY(CT_INT, 0);
        exec_eng(&g_eng[D_MS], "SELECT CASE WHEN 0x01 = 0x0100 THEN 1 ELSE 0 END", true, &ty1, 1, &pr);
        g_ms_pad = !pr.err && pr.n == 1 ? atoi(pr.rows[0]) : 9;
    }
    return 0;
}

/* ---- F3e, --dec38: DECIMALs to 38 digits against PostgreSQL, MySQL, MariaDB and SQL Server, a battery per seed --------
 * Its own table y (id, d DECIMAL(38,10), e DECIMAL(30,0)) in each dialect (PostgreSQL numeric; MySQL's and MariaDB's
 * DECIMAL, to 65 digits; SQL Server's decimal, to 38); SQLite is not asked: its REAL holds 15 or 16 digits. d drawn to 26
 * integer digits and 10 places (a SUM of thirty stays inside 38), e from a pool of values sharing their low 64 bits
 * (2^64, 2^64 + 1, 3 * 2^64, their negatives, 0, 1, -1) and the 29-digit bound, so equality, grouping and joins must read
 * every bit. Every answer the canonical text of its scale (canon_dec_text), compared with imagedb's. */
static bool g_dec38;
static unsigned long g_dec38_compared;

static __int128 d38_pool(int k)
{
    const __int128 P64 = (__int128)1 << 64, B29 = (__int128)10000000000000000000ull * 10000000000ll - 1; /* 10^29 - 1 */
    switch (k % 10) {
    case 0: return 0;
    case 1: return 1;
    case 2: return -1;
    case 3: return P64;
    case 4: return P64 + 1;
    case 5: return -P64;
    case 6: return 3 * P64;
    case 7: return B29;
    case 8: return -B29;
    default: return (__int128)12345678901234567890ull * 1000 + 123;
    }
}

static int dec38_battery(unsigned seed)
{
    int nrow = (int)rr(12, 30);
    __int128 dv[32], ev[32];
    bool dn[32], en[32];
    for (int i = 0; i < nrow; i++) {
        __int128 ip = (__int128)rr(0, 99999999) * 1000000000000000000ll + rr(0, 999999999999999999ll); /* to 26 digits */
        dv[i] = ip * 10000000000ll + rr(0, 9999999999ll);
        if (chance(50)) dv[i] = -dv[i];
        if (chance(15) && i) dv[i] = dv[rnd() % (uint64_t)i]; /* a value again: DISTINCT and the order's ties */
        dn[i] = chance(10);
        ev[i] = d38_pool((int)(rnd() % 10));
        en[i] = chance(10);
    }
    __int128 lo = dv[rnd() % (uint64_t)nrow], hi = dv[rnd() % (uint64_t)nrow];
    if (lo > hi) {
        __int128 t = lo;
        lo = hi;
        hi = t;
    }
    __int128 e1 = d38_pool((int)(rnd() % 10)), e2 = d38_pool((int)(rnd() % 10));
    static const char *const DDL[ND] = {
        "CREATE TABLE y (id INT64 PRIMARY KEY, d DECIMAL(38,10), e DECIMAL(30,0))", "",
        "CREATE TABLE y (id BIGINT PRIMARY KEY, d NUMERIC(38,10), e NUMERIC(30,0))",
        "CREATE TABLE y (id BIGINT PRIMARY KEY, d DECIMAL(38,10), e DECIMAL(30,0))",
        "CREATE TABLE y (id BIGINT PRIMARY KEY, d DECIMAL(38,10), e DECIMAL(30,0))",
        "CREATE TABLE y (id BIGINT NOT NULL PRIMARY KEY, d DECIMAL(38,10), e DECIMAL(30,0))"};
    for (int d = 0; d < ND; d++) {
        if (!g_eng[d].on || d == D_SQLITE) continue;
        if (bx_exec(seed, d, "DROP TABLE IF EXISTS y") || bx_exec(seed, d, DDL[d])) return -1;
        sb ins = {0};
        sb_str(&ins, "INSERT INTO y VALUES ");
        for (int i = 0; i < nrow; i++) {
            sb_printf(&ins, "%s(%d, ", i ? ", " : "", i + 1);
            if (dn[i]) sb_str(&ins, "NULL");
            else put_scaled(&ins, dv[i], 10);
            sb_str(&ins, ", ");
            if (en[i]) sb_str(&ins, "NULL");
            else put_scaled(&ins, ev[i], 0);
            sb_str(&ins, ")");
        }
        int irc = bx_exec(seed, d, ins.p);
        free(ins.p);
        if (irc) return -1;
    }
    enum { NQ = 9 };
    for (int qn = 0; qn < NQ; qn++) {
        static res out[ND];
        int ty[8];
        int nty = 0;
        bool multiset = false;
        char sql[ND][1600];
        for (int d = 0; d < ND; d++) {
            if (!g_eng[d].on || d == D_SQLITE) continue;
            sb s = {0};
            switch (qn) {
            case 0: /* every value in order, ties by the key */
                sb_str(&s, "SELECT id, d FROM y WHERE d IS NOT NULL ORDER BY d, id");
                ty[0] = TY(CT_INT, 0), ty[1] = TY(CT_DEC, 10), nty = 2;
                break;
            case 1: /* past a literal */
                sb_str(&s, "SELECT id FROM y WHERE d > ");
                put_scaled(&s, lo, 10);
                sb_str(&s, " ORDER BY id");
                ty[0] = TY(CT_INT, 0), nty = 1;
                break;
            case 2: /* the extremes and the counts */
                sb_str(&s, "SELECT MIN(d), MAX(d), COUNT(d), COUNT(DISTINCT d), MIN(e), MAX(e) FROM y");
                ty[0] = ty[1] = TY(CT_DEC, 10), ty[2] = ty[3] = TY(CT_INT, 0), ty[4] = ty[5] = TY(CT_DEC, 0), nty = 6;
                break;
            case 3: /* the sums: thirty values to 26 digits, inside 38 */
                sb_str(&s, "SELECT SUM(d), SUM(e) FROM y");
                ty[0] = TY(CT_DEC, 10), ty[1] = TY(CT_DEC, 0), nty = 2;
                break;
            case 4: /* grouped by e: values sharing their low 64 bits are other groups */
                sb_str(&s, "SELECT e, COUNT(*), MIN(id) FROM y WHERE e IS NOT NULL GROUP BY e");
                ty[0] = TY(CT_DEC, 0), ty[1] = ty[2] = TY(CT_INT, 0), nty = 3;
                multiset = true;
                break;
            case 5: /* a join on e */
                sb_str(&s, "SELECT a.id, b.id FROM y AS a JOIN y AS b ON a.e = b.e AND a.id < b.id");
                ty[0] = ty[1] = TY(CT_INT, 0), nty = 2;
                multiset = true;
                break;
            case 6: /* IN */
                sb_str(&s, "SELECT id FROM y WHERE e IN (");
                put_scaled(&s, e1, 0);
                sb_str(&s, ", ");
                put_scaled(&s, e2, 0);
                sb_str(&s, ") ORDER BY id");
                ty[0] = TY(CT_INT, 0), nty = 1;
                break;
            case 7: /* BETWEEN two values */
                sb_str(&s, "SELECT id FROM y WHERE d BETWEEN ");
                put_scaled(&s, lo, 10);
                sb_str(&s, " AND ");
                put_scaled(&s, hi, 10);
                sb_str(&s, " ORDER BY id");
                ty[0] = TY(CT_INT, 0), nty = 1;
                break;
            case 8: /* the order of e, descending */
                sb_str(&s, "SELECT id, e FROM y WHERE e IS NOT NULL ORDER BY e DESC, id");
                ty[0] = TY(CT_INT, 0), ty[1] = TY(CT_DEC, 0), nty = 2;
                break;
            }
            snprintf(sql[d], sizeof sql[d], "%s", s.p ? s.p : "");
            free(s.p);
            exec_eng(&g_eng[d], sql[d], true, ty, nty, &out[d]);
            if (multiset && !out[d].err && out[d].n > 1) qsort(out[d].rows, out[d].n, sizeof *out[d].rows, rows_cmp);
        }
        const res *base = &out[D_IMDB];
        for (int d = 1; d < ND; d++) {
            if (!g_eng[d].on || d == D_SQLITE) continue;
            g_dec38_compared++;
            const res *o = &out[d];
            const char *why = base->err != o->err ? "one refused it" : base->err ? NULL : base->n != o->n ? "another number of rows" : NULL;
            size_t at = 0;
            for (at = 0; !why && !base->err && at < base->n; at++)
                if (strcmp(base->rows[at], o->rows[at])) why = "another row";
            if (!why) continue;
            g_mismatches++;
            fprintf(stderr, "MISMATCH seed %u (--dec38, query %d), imagedb against %s: %s\n  imagedb: %s\n  %s: %s\n", seed, qn,
                    DNAME[d], why, sql[D_IMDB], DNAME[d], sql[d]);
            fprintf(stderr, "  imagedb: %s (%zu rows)\n", base->err ? base->msg : "ok", base->n);
            if (!base->err) show_rows(base, at ? at - 1 : 0);
            fprintf(stderr, "  %s: %s (%zu rows)\n", DNAME[d], o->err ? o->msg : "ok", o->n);
            if (!o->err) show_rows(o, at ? at - 1 : 0);
            return -1;
        }
    }
    return 0;
}
/* ---- F3f, --interval: INTERVAL against PostgreSQL 14, a battery per seed ---------------------------------------------
 * PostgreSQL alone has the type (MySQL, MariaDB, SQL Server and SQLite have none), so the battery's table x2 (id, ts,
 * ts2, iv, jv) is PostgreSQL's and imagedb's: iv drawn from the equal-span trio ('1 mon', '30 days', '720:00:00'),
 * months and days with no microseconds, and mixed signs with fractions; jv with every span distinct (MIN and MAX of
 * equal spans differ by design: imagedb keeps the least triple, PostgreSQL the last it scans). Each answer's interval
 * text compared as written (both IntervalStyle postgres), timestamps as instants. Then drawn verbose texts parsed by
 * both, and a timestamp plus one unit (days to years, a month's end clamped) asked of MySQL's and MariaDB's DATE_ADD and
 * SQL Server's DATEADD as well (SQLite's date() does not clamp a month's end: not asked) */
static bool g_iv;
static unsigned long g_iv_compared, g_iv_unit_compared, g_iv_text_compared, g_iv_text_refused;
static bool g_en;                  /* F3g: --enum (en_battery) */
static int kl_battery(unsigned seed); /* format 2 (f2probe): --keyless */
static int cn_battery(unsigned seed); /* format 2, slice 5: --charn */
static bool g_cat;                 /* E4: --catalog (cat_battery) */
static bool g_scram;               /* L: --scram (scram_battery) */
static int scram_battery(unsigned seed);
static bool g_privs;               /* N1e: --privs (privs_battery) */
static int privs_battery(unsigned seed);
static int en_battery(unsigned seed);
static int cat_battery(unsigned seed); /* E4 */

typedef struct ivv {
    int32_t mon, day;
    int64_t us;
} ivv;

/* a timestamp literal, quoted (a day before 1970 too: the floor) */
static void put_ts_lit(sb *b, int64_t us)
{
    int64_t days = us / 86400000000LL - (us % 86400000000LL < 0), rem = us - days * 86400000000LL, y;
    unsigned mo, d;
    civil(days, &y, &mo, &d);
    int64_t s = rem / 1000000, f = rem % 1000000;
    sb_printf(b, "'%04" PRId64 "-%02u-%02u %02" PRId64 ":%02" PRId64 ":%02" PRId64 ".%06" PRId64 "'", y, mo, d, s / 3600, s / 60 % 60,
              s % 60, f);
}

static void put_iv(sb *b, ivv v)
{
    imdb_buf t;
    imdb_buf_init(&t);
    imdb_format_interval(v.mon, v.day, v.us, &t);
    sb_str(b, "INTERVAL '");
    sb_put(b, (const char *)t.p, t.len);
    sb_str(b, "'");
    imdb_buf_free(&t);
}

static ivv iv_draw(void)
{
    ivv v = {0, 0, 0};
    switch (rnd() % 8) {
    case 0: v.mon = 1; break;
    case 1: v.day = 30; break;
    case 2: v.us = 720LL * 3600000000LL; break;
    case 3:
    case 4: v.mon = (int32_t)rr(-30, 30), v.day = (int32_t)rr(-60, 60); break;
    default:
        v.mon = (int32_t)rr(-14, 14), v.day = (int32_t)rr(-40, 40);
        v.us = rr(-5 * 86400000000LL, 5 * 86400000000LL);
        if (chance(30)) v.us -= v.us % 1000000; /* whole seconds */
        break;
    }
    return v;
}

static __int128 iv_span(ivv v) { return ((__int128)v.mon * 30 + v.day) * 86400000000LL + v.us; }

/* a verbose text drawn from PostgreSQL's grammar: @, signed numbers (a fraction sometimes) with a unit each, a time, ago */
static void iv_text(sb *b)
{
    static const char *const U[] = {"year", "years", "y", "yr", "yrs", "mon", "mons", "month", "months", "week", "weeks",
                                    "w", "day", "days", "d", "hour", "hours", "h", "hr", "hrs", "minute", "minutes",
                                    "min", "mins", "m", "second", "seconds", "s", "sec", "secs", "millisecond", "ms",
                                    "msec", "msecs", "microsecond", "us", "usec", "usecs", "decade", "decades", "century",
                                    "millennium", "DAYS", "Mon", "HOURS"};
    if (chance(10)) sb_str(b, "@ ");
    int n = (int)rr(1, 4);
    for (int k = 0; k < n; k++) {
        if (k) sb_str(b, " ");
        if (chance(30)) sb_str(b, chance(50) ? "-" : "+");
        sb_printf(b, "%lld", (long long)rr(0, chance(20) ? 100000 : 40));
        if (chance(25)) sb_printf(b, ".%0*lld", (int)rr(1, 6), (long long)rr(0, 999999) % 1000000);
        sb_str(b, chance(15) ? "" : " ");
        sb_str(b, U[rnd() % (sizeof U / sizeof *U)]);
    }
    if (chance(35)) {
        sb_str(b, " ");
        if (chance(30)) sb_str(b, chance(50) ? "-" : "+");
        sb_printf(b, "%lld:%02lld", (long long)rr(0, 99), (long long)rr(0, 59));
        if (chance(70)) sb_printf(b, ":%02lld", (long long)rr(0, 59));
        if (chance(30)) sb_printf(b, ".%lld", (long long)rr(0, 999999));
    }
    if (chance(15)) sb_str(b, " ago");
}

static int iv_battery(unsigned seed)
{
    int nrow = (int)rr(10, 24);
    ivv iv[24], jv[24];
    bool ivn[24], jvn[24];
    int64_t ts[24], ts2[24];
    for (int i = 0; i < nrow; i++) {
        iv[i] = iv_draw();
        ivn[i] = chance(10);
        for (int tries = 0;; tries++) { /* jv: every span its own */
            jv[i] = iv_draw();
            bool dup = false;
            for (int k = 0; k < i && !dup; k++) dup = !jvn[k] && iv_span(jv[k]) == iv_span(jv[i]);
            if (!dup || tries > 50) break;
        }
        jvn[i] = chance(10);
        ts[i] = (rr(-25567, 47482) * 86400LL + rr(0, 86399)) * 1000000LL + (chance(30) ? rr(0, 999999) : 0); /* 1900-2100 */
        if (chance(25)) { /* a month's last days, so a month's step clamps */
            int64_t y = rr(1990, 2030);
            unsigned m = (unsigned)rr(1, 12), last = m == 2 ? (y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) ? 29u : 28u)
                                                             : m == 4 || m == 6 || m == 9 || m == 11 ? 30u : 31u;
            ts[i] = (days_from_civil(y, m, last - (unsigned)rr(0, 2)) * 86400LL + rr(0, 86399)) * 1000000LL;
        }
        ts2[i] = ts[i] + rr(-400 * 86400000000LL, 400 * 86400000000LL);
    }
    static const char *const DDL[ND] = {"CREATE TABLE x2 (id INT64 PRIMARY KEY, ts TIMESTAMP, ts2 TIMESTAMP, iv INTERVAL, jv INTERVAL)", "",
                                        "CREATE TABLE x2 (id BIGINT PRIMARY KEY, ts TIMESTAMP(6), ts2 TIMESTAMP(6), iv INTERVAL, jv INTERVAL)",
                                        "", "", ""};
    for (int d = 0; d < ND; d++) {
        if (!g_eng[d].on || (d != D_IMDB && d != D_PG)) continue;
        if (bx_exec(seed, d, "DROP TABLE IF EXISTS x2") || bx_exec(seed, d, DDL[d])) return -1;
        sb ins = {0};
        sb_str(&ins, "INSERT INTO x2 VALUES ");
        for (int i = 0; i < nrow; i++) {
            sb_printf(&ins, "%s(%d, ", i ? ", " : "", i + 1);
            put_ts_lit(&ins, ts[i]);
            sb_str(&ins, ", ");
            put_ts_lit(&ins, ts2[i]);
            sb_str(&ins, ", ");
            if (ivn[i]) sb_str(&ins, "NULL");
            else put_iv(&ins, iv[i]);
            sb_str(&ins, ", ");
            if (jvn[i]) sb_str(&ins, "NULL");
            else put_iv(&ins, jv[i]);
            sb_str(&ins, ")");
        }
        int irc = bx_exec(seed, d, ins.p);
        free(ins.p);
        if (irc) return -1;
    }
    ivv l1 = iv_draw(), l2 = iv_draw();
    enum { NQ = 14 };
    for (int qx = 0; qx < NQ + 6 + 9; qx++) { /* then nine more drawn texts (query 10 again) */
        int qn = qx < NQ + 6 ? qx : 10;
        static res out[ND];
        int ty[8];
        int nty = 0;
        bool multiset = false, unit = qn >= NQ; /* the last six: a timestamp plus one unit, on four engines */
        static const char *const UN[6][3] = {{"day", "DAY", "day"},       {"month", "MONTH", "month"}, {"year", "YEAR", "year"},
                                             {"hour", "HOUR", "hour"},    {"minute", "MINUTE", "minute"},
                                             {"second", "SECOND", "second"}};
        int un = unit ? qn - NQ : 0;
        long long amount = un == 2 ? rr(-3, 3) : un == 1 ? rr(-25, 25) : rr(-90, 90);
        char sql[ND][2400];
        sb tx = {0};
        if (qn == 10) iv_text(&tx);
        for (int d = 0; d < ND; d++) {
            if (!g_eng[d].on || d == D_SQLITE || (!unit && d != D_IMDB && d != D_PG)) continue;
            sb s = {0};
            switch (qn) {
            case 0: /* the stored values in the span's order, ties by the key */
                sb_str(&s, "SELECT id, iv FROM x2 ORDER BY iv, id");
                ty[0] = TY(CT_INT, 0), ty[1] = TY(CT_IV, 0), nty = 2;
                break;
            case 1: /* equal by the span */
                sb_str(&s, "SELECT id FROM x2 WHERE iv = ");
                put_iv(&s, l1);
                sb_str(&s, " ORDER BY id");
                ty[0] = TY(CT_INT, 0), nty = 1;
                break;
            case 2:
                sb_str(&s, "SELECT id FROM x2 WHERE iv > ");
                put_iv(&s, l2);
                sb_str(&s, " OR jv <= ");
                put_iv(&s, l1);
                sb_str(&s, " ORDER BY id");
                ty[0] = TY(CT_INT, 0), nty = 1;
                break;
            case 3: /* MIN and MAX of distinct spans, COUNT, SUM field by field */
                sb_str(&s, "SELECT MIN(jv), MAX(jv), COUNT(iv), SUM(iv), SUM(jv) FROM x2");
                ty[0] = ty[1] = TY(CT_IV, 0), ty[2] = TY(CT_INT, 0), ty[3] = ty[4] = TY(CT_IV, 0), nty = 5;
                break;
            case 4: /* a timestamp and an INTERVAL both ways (the months, the day clamped, the days, the time) */
                sb_str(&s, "SELECT id, ts + iv, ts - iv, iv + ts2 FROM x2 ORDER BY id");
                ty[0] = TY(CT_INT, 0), ty[1] = ty[2] = ty[3] = TY(CT_TS, 0), nty = 4;
                break;
            case 5: /* field by field, and the negation */
                sb_str(&s, "SELECT id, iv + jv, iv - jv, -iv FROM x2 ORDER BY id");
                ty[0] = TY(CT_INT, 0), ty[1] = ty[2] = ty[3] = TY(CT_IV, 0), nty = 4;
                break;
            case 6: /* a join by the span */
                sb_str(&s, "SELECT a.id, b.id FROM x2 AS a JOIN x2 AS b ON a.iv = b.iv AND a.id < b.id");
                ty[0] = ty[1] = TY(CT_INT, 0), nty = 2;
                multiset = true;
                break;
            case 7:
                sb_str(&s, "SELECT id FROM x2 WHERE iv IN (");
                put_iv(&s, l1);
                sb_str(&s, ", ");
                put_iv(&s, l2);
                sb_str(&s, ") ORDER BY id");
                ty[0] = TY(CT_INT, 0), nty = 1;
                break;
            case 8: /* TIMESTAMP - TIMESTAMP: the time, then its whole days */
                sb_str(&s, "SELECT id, ts - ts2, ts2 - ts FROM x2 ORDER BY id");
                ty[0] = TY(CT_INT, 0), ty[1] = ty[2] = TY(CT_IV, 0), nty = 3;
                break;
            case 9: /* the text forms both ways */
                sb_str(&s, "SELECT id, CAST(iv AS TEXT), CAST(CAST(jv AS TEXT) AS INTERVAL) FROM x2 ORDER BY id");
                ty[0] = TY(CT_INT, 0), ty[1] = TY(CT_TXT, 0), ty[2] = TY(CT_IV, 0), nty = 3;
                break;
            case 10: /* a drawn verbose text */
                sb_str(&s, "SELECT CAST('");
                sb_put(&s, tx.p, tx.n);
                sb_str(&s, "' AS INTERVAL)");
                ty[0] = TY(CT_IV, 0), nty = 1;
                break;
            case 11: /* descending: NULLs first, ties by the key */
                sb_str(&s, "SELECT id, jv FROM x2 ORDER BY jv DESC, id");
                ty[0] = TY(CT_INT, 0), ty[1] = TY(CT_IV, 0), nty = 2;
                break;
            case 12: /* a moving frame's sum */
                sb_str(&s, "SELECT id, SUM(iv) OVER (ORDER BY id ROWS BETWEEN 1 PRECEDING AND CURRENT ROW) FROM x2 ORDER BY id");
                ty[0] = TY(CT_INT, 0), ty[1] = TY(CT_IV, 0), nty = 2;
                break;
            case 13: /* a correlated subquery over the outer row's INTERVAL (the memo keys its triple) */
                sb_str(&s, "SELECT a.id, (SELECT COUNT(*) FROM x2 AS b WHERE b.ts < a.ts2 + a.iv) FROM x2 AS a ORDER BY a.id");
                ty[0] = ty[1] = TY(CT_INT, 0), nty = 2;
                break;
            default: /* a timestamp plus one unit: imagedb's and PostgreSQL's INTERVAL, the others' functions */
                if (d == D_IMDB || d == D_PG) sb_printf(&s, "SELECT id, ts + INTERVAL '%lld %s' FROM x2u ORDER BY id", amount, UN[un][0]);
                else if (d == D_MS) sb_printf(&s, "SELECT id, DATEADD(%s, %lld, ts) FROM x2u ORDER BY id", UN[un][2], amount);
                else sb_printf(&s, "SELECT id, DATE_ADD(ts, INTERVAL %lld %s) FROM x2u ORDER BY id", amount, UN[un][1]);
                ty[0] = TY(CT_INT, 0), ty[1] = TY(CT_TS, 0), nty = 2;
                break;
            }
            snprintf(sql[d], sizeof sql[d], "%s", s.p ? s.p : "");
            free(s.p);
            exec_eng(&g_eng[d], sql[d], true, ty, nty, &out[d]);
            if (multiset && !out[d].err && out[d].n > 1) qsort(out[d].rows, out[d].n, sizeof *out[d].rows, rows_cmp);
        }
        free(tx.p);
        const res *base = &out[D_IMDB];
        for (int d = 1; d < ND; d++) {
            if (!g_eng[d].on || d == D_SQLITE || (!unit && d != D_PG)) continue;
            if (unit) g_iv_unit_compared++;
            else if (qn == 10) {
                g_iv_text_compared++;
                g_iv_text_refused += base->err && out[d].err;
            } else g_iv_compared++;
            const res *o = &out[d];
            const char *why = base->err != o->err ? "one refused it" : base->err ? NULL : base->n != o->n ? "another number of rows" : NULL;
            size_t at = 0;
            for (at = 0; !why && !base->err && at < base->n; at++)
                if (strcmp(base->rows[at], o->rows[at])) why = "another row";
            if (!why) continue;
            g_mismatches++;
            fprintf(stderr, "MISMATCH seed %u (--interval, query %d), imagedb against %s: %s\n  imagedb: %s\n  %s: %s\n", seed, qn,
                    DNAME[d], why, sql[D_IMDB], DNAME[d], sql[d]);
            fprintf(stderr, "  imagedb: %s (%zu rows)\n", base->err ? base->msg : "ok", base->n);
            if (!base->err) show_rows(base, at ? at - 1 : 0);
            fprintf(stderr, "  %s: %s (%zu rows)\n", DNAME[d], o->err ? o->msg : "ok", o->n);
            if (!o->err) show_rows(o, at ? at - 1 : 0);
            return -1;
        }
        if (qx == NQ - 1) { /* the unit table: its timestamps in every engine but SQLite */
            static const char *const UDDL[ND] = {"CREATE TABLE x2u (id INT64 PRIMARY KEY, ts TIMESTAMP)", "",
                                                 "CREATE TABLE x2u (id BIGINT PRIMARY KEY, ts TIMESTAMP(6))",
                                                 "CREATE TABLE x2u (id BIGINT PRIMARY KEY, ts DATETIME(6))",
                                                 "CREATE TABLE x2u (id BIGINT PRIMARY KEY, ts DATETIME(6))",
                                                 "CREATE TABLE x2u (id BIGINT NOT NULL PRIMARY KEY, ts DATETIME2(6))"};
            for (int d = 0; d < ND; d++) {
                if (!g_eng[d].on || d == D_SQLITE) continue;
                if (bx_exec(seed, d, "DROP TABLE IF EXISTS x2u") || bx_exec(seed, d, UDDL[d])) return -1;
                sb ins = {0};
                sb_str(&ins, "INSERT INTO x2u VALUES ");
                for (int i = 0; i < nrow; i++) {
                    sb_printf(&ins, "%s(%d, ", i ? ", " : "", i + 1);
                    put_ts_lit(&ins, ts[i]);
                    sb_str(&ins, ")");
                }
                int irc = bx_exec(seed, d, ins.p);
                free(ins.p);
                if (irc) return -1;
            }
        }
    }
    return 0;
}

static int check_state(unsigned seed, int step)
{
    for (int tab = 0; tab < 2; tab++) {
        stmt q;
        memset(&q, 0, sizeof q);
        q.kind = Q_SELECT;
        q.tab = tab;
        q.star = true;
        q.gcol = -1;
        if (run_stmt(seed, step, &q, true)) return -1;
    }
    return g_gen ? check_gen(seed, step) : 0;
}

/* ---- the driver ---------------------------------------------------------------------------------------------------- */

/* P2 S7: the views vt and vu, all of t's and u's columns through a predicate drawn per seed (id % k <> r), made on every
 * engine after the first rows; a quarter of the SELECTs read them in t's and u's places (stmt.vfrom, src) */
static int g_vk[2], g_vr[2];

static void view_sql(char *out, size_t cap, int tab)
{
    size_t at = (size_t)snprintf(out, cap, "CREATE VIEW %s (", tab ? "vu" : "vt");
    for (int c = 0; c < ncols(tab); c++) at += (size_t)snprintf(out + at, cap - at, "%s%s", c ? ", " : "", cols(tab)[c].name);
    at += (size_t)snprintf(out + at, cap - at, ") AS SELECT ");
    for (int c = 0; c < ncols(tab); c++) at += (size_t)snprintf(out + at, cap - at, "%s%s", c ? ", " : "", cols(tab)[c].name);
    snprintf(out + at, cap - at, " FROM %s WHERE id %% %d <> %d", tname(tab), g_vk[tab], g_vr[tab]);
}

static void make_view(int tab)
{
    char q[512];
    view_sql(q, sizeof q, tab);
    for (int d = 0; d < ND; d++)
        if (g_eng[d].on) must(&g_eng[d], q);
}

/* DROP TABLE (P0 1f) against the references: between statements (no transaction open), u dropped on every engine,
 * made again by its dialect's DDL with its index, and refilled; what follows reads the new u (on imagedb the name
 * resolves to the table live at the read's snapshot, the dropped one kept as history), compared like any table */
static int drop_u_again(unsigned seed, int *step)
{
    for (int d = 0; d < ND; d++) {
        eng *e = &g_eng[d];
        if (!e->on) continue;
        if (g_views) must(e, "DROP VIEW vu"); /* P2 S7: a view names it (PostgreSQL's RESTRICT, imagedb's) */
        must(e, "DROP TABLE u");
        must(e, ddl(d, 1));
        must(e, "CREATE INDEX u_tid ON u (tid)");
    }
    if (g_views) make_view(1); /* vu again, over the new u */
    g_drops++;
    if (g_verbose) fprintf(stderr, "  [%u.%d] (DROP TABLE u on every engine, made again)\n", seed, *step);
    if (check_state(seed, *step)) return -1;
    stmt q;
    int n = (int)rr(5, 30);
    for (int i = 0; i < n; i += 8) {
        memset(&q, 0, sizeof q);
        q.kind = Q_INSERT;
        q.tab = 1;
        q.gcol = -1;
        q.nrow = n - i < 8 ? n - i : 8;
        for (int r = 0; r < q.nrow; r++) gen_row(1, q.row[r]);
        if (run_stmt(seed, (*step)++, &q, false)) return -1;
    }
    return check_state(seed, *step);
}

static void alter_first_rows(const stmt *q)
{
    for (int d = 0; d < ND; d++) {
        if (!g_eng[d].on) continue;
        sb b = {0};
        sb_str(&b, "INSERT INTO t (zz, id, g, a, x) VALUES "); /* F1 stage 4: zz from the id, no draw of its own */
        for (int r = 0; r < q->nrow; r++) {
            sb_str(&b, r ? ", (" : "(");
            sb_printf(&b, "%lld, ", (long long)(q->row[r][0].i * 7 + 3));
            for (int c = 0; c < 4; c++) {
                if (c) sb_str(&b, ", ");
                put_lit(&b, d, TC[c].t, &q->row[r][c]);
            }
            sb_str(&b, ")");
        }
        must(&g_eng[d], b.p);
        free(b.p);
    }
}

static void alter_add(void)
{
    val dv[5];
    memset(dv, 0, sizeof dv);
    dv[0].i = 125; /* d 1.25 (scaled by 100) */
    dv[1].f = 0.5;
    snprintf(dv[2].s, sizeof dv[2].s, "q");
    dv[3].null = dv[4].null = true;
    for (int d = 0; d < ND; d++) {
        if (!g_eng[d].on) continue;
        must(&g_eng[d], "ALTER TABLE t DROP COLUMN zz"); /* F1 stage 4: its values stay in imagedb's rows and segments */
        for (int k = 0; k < 5; k++) {
            sb b = {0};
            sb_printf(&b, "ALTER TABLE t ADD %s%s %s", d == D_MS ? "" : "COLUMN ", TC[4 + k].name,
                      k == 4 && g_tz ? TZ_TY[d] : k == 4 && g_dt ? (g_dt == 1 ? DT_DATE : DT_TIME)[d] : ALT_TY[k][d]); /* --tz,
                      * F3b: ts its mode's type */
            if (d == D_MS) sb_str(&b, " NULL");
            if (!dv[k].null) {
                sb_str(&b, " DEFAULT ");
                put_lit(&b, d, TC[4 + k].t, &dv[k]);
                if (d == D_MS) sb_str(&b, " WITH VALUES");
            }
            must(&g_eng[d], b.p);
            free(b.p);
        }
        must(&g_eng[d], "CREATE INDEX t_s ON t (s)");
        must(&g_eng[d], "CREATE INDEX t_ts ON t (ts)");
    }
    eng *e = &g_eng[D_IMDB];
    must(e, "ALTER TABLE t RENAME COLUMN x TO x_was");
    must(e, "ALTER TABLE t RENAME TO t_was");
    must(e, "ALTER TABLE t_was RENAME TO t");
    must(e, "ALTER TABLE t RENAME COLUMN x_was TO x");
    must(e, "ALTER TABLE t ALTER COLUMN s SET DEFAULT 'zz'"); /* F1 stage 4: three versions, the write default 'q' again */
    must(e, "ALTER TABLE t ALTER COLUMN s DROP DEFAULT");
    must(e, "ALTER TABLE t ALTER COLUMN s SET DEFAULT 'q'");
}

/* ---- N (s91): joins of three and four relations (NWAY.md 17-18) -------------------------------------------------------
 * After every other battery (so none of their draws moves): its own tables cx, cy, cz (and t and u as each seed left them), aliased, in the
 * shapes the surveyed clients send (INNER and LEFT chains, a comma list with WHERE's keys, a derived table as a
 * relation, aggregates and GROUP BY over a chain, four relations), each answer a multiset (the engines order NULLs
 * apart) of integers compared with imagedb's. On by default; --no-chain the generator before it. */
static bool g_chain = true;
#define NCHAINQ 18 /* the battery's queries a seed (N, s93: 14-17 its USING forms) */
static unsigned long g_chain_compared, g_chain_prepared, g_chain_rows[NCHAINQ], g_chain_empty[NCHAINQ];
static long g_chain_prep_k; /* the battery's prepared runs: exec_prepared's mode sequence, apart from g_prep_runs */
static bool g_chain_wide; /* N slice 2a: --chain-wide: cx, cy, cz padded to 33 columns */

/* a chain query's text (qn) in engine d's dialect, its literal given as text: the digits, or $1 for imagedb's prepared run.
 * 0-11 over the battery's own cx, cy, cz (keys 0-4, NULLs: every join meets in most seeds), 12-13 over t and u as the seed
 * left them; 14-17 (N, s93) USING at every step, PostgreSQL's merged column bare in SELECT, WHERE and GROUP BY: SQL Server
 * has no USING (its ON, the merged column's relation named: the left's at INNER and LEFT, the right's at RIGHT), SQLite 3.37
 * no RIGHT JOIN (its LEFT JOIN with the sides swapped, whose merged column is that same relation's) */
static void chain_sql(int qn, int d, const char *kx, const char *vx, char *sql, size_t n, int *nty)
{
    switch (qn) {
    case 0:
        snprintf(sql, n, "SELECT x.id, y.id, z.id FROM cx AS x JOIN cy AS y ON x.a = y.a JOIN cz AS z ON z.b = y.b");
        break;
    case 1:
        snprintf(sql, n, "SELECT x.id, y.id, z.id FROM cx AS x JOIN cy AS y ON x.a = y.a LEFT JOIN cz AS z ON z.a = x.b "
                         "AND z.b > y.b");
        break;
    case 2:
        snprintf(sql, n, "SELECT x.id, y.id, z.id FROM cx AS x, cy AS y, cz AS z WHERE x.a = y.b AND z.a = y.a");
        break;
    case 3:
        snprintf(sql, n, "SELECT x.id, y.id, z.id FROM cx AS x LEFT JOIN cy AS y ON y.a = x.a LEFT JOIN cz AS z ON z.id = y.b");
        break;
    case 4:
        snprintf(sql, n, "SELECT COUNT(*), MAX(z.b), MIN(y.id) FROM cx AS x JOIN cy AS y ON x.a = y.a JOIN cz AS z ON "
                         "z.a = y.b WHERE x.b < z.b");
        break;
    case 5:
        snprintf(sql, n, "SELECT x.id, y.id, z.id, w.id FROM cx AS x JOIN cy AS y ON x.a = y.a JOIN cz AS z ON z.b = y.b "
                         "JOIN cx AS w ON w.a = z.a WHERE x.b > %s", kx);
        *nty = 4;
        break;
    case 6:
        snprintf(sql, n, "SELECT x.id, COUNT(*) FROM cx AS x JOIN cy AS y ON x.a = y.a LEFT JOIN cz AS z ON z.a = x.b "
                         "GROUP BY x.id");
        *nty = 2;
        break;
    case 7:
        snprintf(sql, n, "SELECT d.id, y.id, z.id FROM (SELECT id, a FROM cx WHERE b > %s) AS d JOIN cy AS y ON y.a = d.a "
                         "JOIN cz AS z ON z.a = d.a AND z.id < y.id", kx);
        break;
    case 8:
        snprintf(sql, n, "SELECT x.id, y.id, z.id FROM cx AS x, cy AS y, cz AS z WHERE x.a = y.a AND z.b = y.b AND "
                         "z.id <> y.id AND x.b > %s", vx);
        break;
    case 9:
        snprintf(sql, n, "SELECT x.id, y.id, z.id FROM cx AS x LEFT JOIN cy AS y ON y.a = x.a AND y.b > %s JOIN cz AS z "
                         "ON z.a = x.b WHERE y.id IS NULL", vx);
        break;
    case 10: /* six relations: four row sets, each carrying what the later steps read */
        snprintf(sql, n, "SELECT x.id, z.id, w.id, q.id FROM cx AS x JOIN cy AS y ON x.a = y.a JOIN cz AS z ON z.b = y.b "
                         "JOIN cx AS w ON w.a = z.a LEFT JOIN cy AS v ON v.a = w.b AND v.b > y.b LEFT JOIN cz AS q ON "
                         "q.id = v.b");
        *nty = 4;
        break;
    case 11: /* a correlated subquery whose outer statement is the chain, reading its third relation */
        snprintf(sql, n, "SELECT x.id, z.id, (SELECT COUNT(*) FROM cy AS w WHERE w.a = z.a AND w.b < z.b) FROM cx AS x "
                         "JOIN cy AS y ON x.a = y.a JOIN cz AS z ON z.b = y.b");
        break;
    case 12: /* t and u as the seed left them (--ckey's u, --fk's, --alter's t) */
        snprintf(sql, n, "SELECT t.id, u.id, t2.id FROM t LEFT JOIN u ON u.tid = t.id LEFT JOIN t AS t2 ON t2.id = u.v");
        break;
    case 13:
        snprintf(sql, n, "SELECT t.id, u.id, u2.id FROM t JOIN u ON t.id = u.tid JOIN u AS u2 ON u2.tid = u.tid");
        break;
    case 14:
        if (d == D_MS)
            snprintf(sql, n, "SELECT x.id, y.id, z.id FROM cx AS x JOIN cy AS y ON x.a = y.a JOIN cz AS z ON x.a = z.a");
        else
            snprintf(sql, n, "SELECT x.id, y.id, z.id FROM cx AS x JOIN cy AS y USING (a) JOIN cz AS z USING (a)");
        break;
    case 15:
        if (d == D_MS)
            snprintf(sql, n, "SELECT x.a, x.id, z.id FROM cx AS x LEFT JOIN cy AS y ON x.a = y.a JOIN cz AS z ON x.a = z.a "
                             "WHERE x.a > %s", kx);
        else
            snprintf(sql, n, "SELECT a, x.id, z.id FROM cx AS x LEFT JOIN cy AS y USING (a) JOIN cz AS z USING (a) WHERE a > %s", kx);
        break;
    case 16:
        if (d == D_MS)
            snprintf(sql, n, "SELECT y.a, y.id, z.id FROM cx AS x RIGHT JOIN cy AS y ON x.a = y.a JOIN cz AS z ON y.a = z.a");
        else if (d == D_SQLITE)
            snprintf(sql, n, "SELECT a, y.id, z.id FROM cy AS y LEFT JOIN cx AS x USING (a) JOIN cz AS z USING (a)");
        else
            snprintf(sql, n, "SELECT a, y.id, z.id FROM cx AS x RIGHT JOIN cy AS y USING (a) JOIN cz AS z USING (a)");
        break;
    default:
        if (d == D_MS)
            snprintf(sql, n, "SELECT x.a, COUNT(*), MAX(z.id) FROM cx AS x JOIN cy AS y ON x.a = y.a AND x.b = y.b LEFT JOIN cz AS z "
                             "ON x.a = z.a GROUP BY x.a");
        else
            snprintf(sql, n, "SELECT a, COUNT(*), MAX(z.id) FROM cx AS x JOIN cy AS y USING (a, b) LEFT JOIN cz AS z USING (a) "
                             "GROUP BY a");
        break;
    }
}

static const char *const CXDDL[ND] = {"INT64 PRIMARY KEY, a INT64, b INT64", "INTEGER PRIMARY KEY, a INTEGER, b INTEGER",
                                      "BIGINT PRIMARY KEY, a BIGINT, b BIGINT", "BIGINT PRIMARY KEY, a BIGINT, b BIGINT",
                                      "BIGINT PRIMARY KEY, a BIGINT, b BIGINT", "BIGINT NOT NULL PRIMARY KEY, a BIGINT, b BIGINT"};

/* the battery's own statements (bx_exec's rule: a refusal a mismatch, never the run's end) */
static int cx_exec(unsigned seed, int d, const char *sql)
{
    res r;
    memset(&r, 0, sizeof r);
    exec_eng(&g_eng[d], sql, false, NULL, 0, &r);
    int rc = r.err ? -1 : 0;
    if (rc) {
        g_mismatches++;
        fprintf(stderr, "MISMATCH seed %u (the chain battery's tables), %s refused: %s\n  %s\n", seed, DNAME[d], r.msg, sql);
    }
    res_clear(&r);
    return rc;
}

/* cx, cy, cz in every engine: 6-14 rows each, ids 1..n, a and b from 0-4 or NULL (15%) */
static int cx_make(unsigned seed)
{
    static const char *const NM[3] = {"cx", "cy", "cz"};
    int nr[3], av[3][14], bv[3][14];
    for (int t = 0; t < 3; t++) {
        nr[t] = (int)rr(6, 14);
        for (int i = 0; i < nr[t]; i++) av[t][i] = chance(15) ? -1 : (int)rr(0, 4), bv[t][i] = chance(15) ? -1 : (int)rr(0, 4);
    }
    for (int d = 0; d < ND; d++) {
        if (!g_eng[d].on) continue;
        for (int t = 0; t < 3; t++) {
            char ddl[1024], drop[48];
            snprintf(drop, sizeof drop, "DROP TABLE IF EXISTS %s", NM[t]);
            static const char *const PAD[ND] = {"INT64", "INTEGER", "BIGINT", "BIGINT", "BIGINT", "BIGINT"};
            int dl = snprintf(ddl, sizeof ddl, "CREATE TABLE %s (id %s", NM[t], CXDDL[d]);
            for (int p = 1; g_chain_wide && p <= 30 && dl > 0 && (size_t)dl < sizeof ddl; p++)
                dl += snprintf(ddl + dl, sizeof ddl - (size_t)dl, ", p%d %s", p, PAD[d]);
            if (dl > 0 && (size_t)dl < sizeof ddl) snprintf(ddl + dl, sizeof ddl - (size_t)dl, ")");
            if (cx_exec(seed, d, drop) || cx_exec(seed, d, ddl)) return -1;
            sb ins = {0};
            sb_printf(&ins, "INSERT INTO %s (id, a, b) VALUES ", NM[t]);
            for (int i = 0; i < nr[t]; i++) {
                sb_printf(&ins, "%s(%d, ", i ? ", " : "", i + 1);
                if (av[t][i] < 0) sb_str(&ins, "NULL, ");
                else sb_printf(&ins, "%d, ", av[t][i]);
                if (bv[t][i] < 0) sb_str(&ins, "NULL)");
                else sb_printf(&ins, "%d)", bv[t][i]);
            }
            int irc = cx_exec(seed, d, ins.p);
            free(ins.p);
            if (irc) return -1;
        }
    }
    return 0;
}

static void cx_drop(unsigned seed)
{
    for (int d = 0; d < ND; d++)
        if (g_eng[d].on) (void)(cx_exec(seed, d, "DROP TABLE cx") || cx_exec(seed, d, "DROP TABLE cy") || cx_exec(seed, d, "DROP TABLE cz"));
}

static int chain_battery(unsigned seed)
{
    if (cx_make(seed)) return -1;
    int64_t k = rr(-1, 2), v = rr(-1, 2);
    for (int qn = 0; qn < NCHAINQ; qn++) {
        res out[ND];
        memset(out, 0, sizeof out);
        int ty[4] = {TY(CT_INT, 0), TY(CT_INT, 0), TY(CT_INT, 0), TY(CT_INT, 0)};
        int nty = 3;
        char sql[1024], sqlp[1024], ks[24], vs[24];
        snprintf(ks, sizeof ks, "%" PRId64, k);
        snprintf(vs, sizeof vs, "%" PRId64, v);
        chain_sql(qn, D_IMDB, ks, vs, sql, sizeof sql, &nty);
        /* a quarter run prepared in imagedb (by seed and query: no draw), its literal $1 (k in 5 and 7, v in 8 and 9) */
        bool pm = (seed * 7u + (unsigned)qn) % 4 == 0, has_lit = qn == 5 || qn == 7 || qn == 8 || qn == 9 || qn == 15;
        if (pm) chain_sql(qn, D_IMDB, "$1", "$1", sqlp, sizeof sqlp, &nty);
        for (int d = 0; d < ND; d++) {
            if (!g_eng[d].on) continue;
            if (d == D_IMDB && pm) {
                g_npar = 0;
                if (has_lit) {
                    int64_t lit = qn == 5 || qn == 7 || qn == 15 ? k : v;
                    memset(&g_par[0], 0, sizeof g_par[0]);
                    snprintf(g_par[0].s, sizeof g_par[0].s, "%" PRId64, lit);
                    g_par[0].t = CT_INT, g_par[0].col = 1, g_par[0].v.i = lit;
                    g_npar = 1;
                }
                sb ps = {0};
                sb_str(&ps, sqlp);
                long gen_runs = g_prep_runs; /* its own run modes: the generator's sequence untouched for later seeds */
                g_prep_runs = g_chain_prep_k;
                exec_prepared(&g_eng[d], &ps, true, ty, nty, &out[d]);
                g_chain_prep_k = g_prep_runs;
                g_prep_runs = gen_runs;
                free(ps.p);
                g_npar = 0;
                g_chain_prepared++;
            } else {
                char sqld[1024]; /* (N, s93: its dialect's text) */
                int nd = nty;
                chain_sql(qn, d, ks, vs, sqld, sizeof sqld, &nd);
                exec_eng(&g_eng[d], sqld, true, ty, nty, &out[d]);
            }
            if (!out[d].err && out[d].n > 1) qsort(out[d].rows, out[d].n, sizeof *out[d].rows, rows_cmp);
        }
        if (!out[D_IMDB].err) g_chain_rows[qn] += out[D_IMDB].n, g_chain_empty[qn] += !out[D_IMDB].n;
        const res *base = &out[D_IMDB];
        int rc = 0;
        for (int d = 1; d < ND && !rc; d++) {
            if (!g_eng[d].on) continue;
            g_chain_compared++;
            const res *o = &out[d];
            const char *why = base->err || o->err ? "a refusal" : base->n != o->n ? "another number of rows" : NULL;
            size_t at = 0;
            for (at = 0; !why && at < base->n; at++)
                if (strcmp(base->rows[at], o->rows[at])) why = "another row";
            if (!why) continue;
            g_mismatches++;
            fprintf(stderr, "MISMATCH seed %u (the chain battery, query %d), imagedb against %s: %s\n  %s\n", seed, qn, DNAME[d],
                    why, sql);
            if (pm) fprintf(stderr, "  imagedb ran it prepared: %s\n", sqlp);
            fprintf(stderr, "  imagedb: %s (%zu rows)\n", base->err ? base->msg : "ok", base->n);
            if (!base->err) show_rows(base, at ? at - 1 : 0);
            fprintf(stderr, "  %s: %s (%zu rows)\n", DNAME[d], o->err ? o->msg : "ok", o->n);
            if (!o->err) show_rows(o, at ? at - 1 : 0);
            rc = -1;
        }
        for (int d = 0; d < ND; d++) res_clear(&out[d]);
        if (rc) {
            cx_drop(seed);
            return rc;
        }
    }
    cx_drop(seed);
    return 0;
}

static int run_seed(unsigned seed, int steps)
{
    g_fk_act = (int)(seed % (g_ckey ? 2u : 3u)); /* F2b-2: the action by the seed, no draw taken (SET NULL needs a nullable tid) */
    if (g_fk) g_fk_seeds[g_fk_act]++;
    g_rng = 0x9E3779B97F4A7C15ull ^ ((uint64_t)seed * 0xBF58476D1CE4E5B9ull);
    if (!g_rng) g_rng = 1;
    g_next_id = 1;
    g_ntids = 0;
    g_nisel = 0; /* P2 S8 */
    g_prep_runs = 0; /* P2 S13: which prepared runs take API parameters is the seed's own (--seeds N alone repeats it) */
    memset(g_nsamp, 0, sizeof g_nsamp);
    reset_all(seed);
    stmt q;
    int step = 0;
    g_fill = true; /* F2b-2 */
    for (int tab = 0; tab < 2; tab++) { /* the first rows: t's, then u's children */
        int n = (int)rr(tab ? 10 : 20, tab ? 60 : 100);
        for (int i = 0; i < n; i += 8) {
            memset(&q, 0, sizeof q);
            q.kind = Q_INSERT;
            q.tab = tab;
            q.gcol = -1;
            q.nrow = n - i < 8 ? n - i : 8;
            for (int r = 0; r < q.nrow; r++) gen_row(tab, q.row[r]);
            if (g_alter && !tab) { /* P2 F1: on t's first four columns alone; imagedb's rows to a segment halfway */
                alter_first_rows(&q);
                if (i < n / 2 && i + 8 >= n / 2) must(&g_eng[D_IMDB], "CHECKPOINT"), g_checkpoints++;
                if (i + 8 >= n) alter_add();
                continue;
            }
            if (run_stmt(seed, step++, &q, false)) return -1;
        }
    }
    g_fill = false;
    if (check_state(seed, step)) return -1;
    if (g_views) { /* P2 S7 */
        for (int tab = 0; tab < 2; tab++) g_vk[tab] = (int)rr(2, 5), g_vr[tab] = (int)rr(0, g_vk[tab] - 1);
        make_view(0);
        make_view(1);
    }
    for (int s = 0; s < steps; s++, step++) {
        if (chance(5)) { /* imagedb alone, between statements: its rows to the lake, or its directory reopened; the
                          * answers after it come from segments and a replayed log, and must not change */
            eng *e = &g_eng[D_IMDB];
            bool cp = chance(50);
            if (cp) must(e, "CHECKPOINT"), g_checkpoints++;
            else imdb_down(e), imdb_up(e, false), g_reopens++;
            if (g_verbose) fprintf(stderr, "  [%u.%d] (imagedb alone: %s)\n", seed, step, cp ? "CHECKPOINT" : "a reopen");
            if (check_state(seed, step)) return -1;
        }
        if (chance(2) && drop_u_again(seed, &step)) return -1; /* about one step in fifty */
        int r = (int)(rnd() % 100);
        if (r < 70) {
            gen_select(&q);
            q.vfrom = g_views && chance(25); /* P2 S7 */
            if (run_stmt(seed, step, &q, false)) return -1;
        } else if (r < 90) { /* a statement on its own: it may fail (an existing key), alike everywhere */
            gen_dml(&q, true);
            if (run_stmt(seed, step, &q, false) || check_state(seed, step)) return -1;
        } else { /* a transaction: changes read back inside it, then committed or rolled back */
            memset(&q, 0, sizeof q);
            q.kind = Q_BEGIN;
            q.gcol = -1;
            /* --checks: its statements on their own (a CHECK may refuse any write, and PostgreSQL aborts a transaction at
             * its first error), the draws alike */
            if (!g_checks && !g_fk && run_stmt(seed, step, &q, false)) return -1; /* F2b-2: --fk alike (any write may meet a key) */
            int k = (int)rr(1, 3);
            for (int i = 0; i < k; i++) {
                gen_dml(&q, false); /* none that fails: PostgreSQL aborts a transaction at its first error */
                if (run_stmt(seed, step, &q, false)) return -1;
                g_in_txn = true; /* a SELECT here must not fail either */
                gen_select(&q);
                q.vfrom = g_views && chance(25);
                g_in_txn = false;
                if (run_stmt(seed, step, &q, false)) return -1;
            }
            memset(&q, 0, sizeof q);
            q.kind = chance(50) ? Q_COMMIT : Q_ROLLBACK;
            q.gcol = -1;
            if ((!g_checks && !g_fk && run_stmt(seed, step, &q, false)) || check_state(seed, step)) return -1;
        }
    }
    if (g_bytes && bytes_battery(seed)) return -1; /* F3d: after the steps: its draws change none of theirs */
    if (g_dec38 && dec38_battery(seed)) return -1; /* F3e: after it, likewise */
    if (g_iv && iv_battery(seed)) return -1;      /* F3f: likewise */
    if (g_en && en_battery(seed)) return -1;     /* F3g: likewise */
    if (g_kl && kl_battery(seed)) return -1;     /* format 2 (f2probe): likewise */
    if (g_cn && cn_battery(seed)) return -1;     /* format 2, slice 5: likewise */
    if (g_cat && cat_battery(seed)) return -1;   /* E4: likewise */
    if (g_scram && scram_battery(seed)) return -1; /* L: likewise (PostgreSQL alone) */
    if (g_privs && privs_battery(seed)) return -1; /* N1e: last but the chains, so every battery's draws before it are unchanged */
    return g_chain ? chain_battery(seed) : 0;       /* N (s91): after them all */
}


/* ---- F3g, --enum: ENUM types against every engine, a battery per seed ------------------------------------------------
 * A table x3 (id, m an ENUM, NULLs among it, n an ENUM NOT NULL) a seed, of 3 to 8 labels drawn per seed, lowercase
 * letters and digits (distinct beyond case: MySQL and MariaDB compare an ENUM with a string by its text, without case):
 * imagedb (a fresh directory a seed) and PostgreSQL a type om (CREATE TYPE; PostgreSQL's dropped and made again a seed),
 * MySQL and MariaDB an inline ENUM(...) column, SQL Server a VARCHAR in a binary collation, SQLite a TEXT.
 * Asked of all five: equality, IN, IS NULL, <>, two columns equal, COUNT, GROUP BY's keys and counts as a set. Of
 * PostgreSQL, MySQL and MariaDB (an ENUM's order its declaration's): ORDER BY with the NULLs left out (MySQL sorts them
 * first), GROUP BY in order. Of PostgreSQL alone (MySQL and MariaDB compare a range, take MIN and MAX by the text):
 * ranges, BETWEEN, MIN and MAX. Every answer its rows' text, a label as its text */
static unsigned long g_en_all, g_en_ord, g_en_pg;

static int en_battery(unsigned seed)
{
    char lab[8][8];
    int nl = (int)rr(3, 8);
    for (int i = 0; i < nl; i++) {
        for (;;) {
            int len = (int)rr(1, 6);
            for (int k = 0; k < len; k++) lab[i][k] = "abcdefghijklmnopqrstuvwxyz0123456789"[rr(0, 35)];
            lab[i][len] = 0;
            bool dup = false;
            for (int k = 0; k < i && !dup; k++) dup = !strcmp(lab[k], lab[i]);
            if (!dup) break;
        }
    }
    int nrow = (int)rr(10, 24), m[24], n[24]; /* m -1: NULL */
    for (int i = 0; i < nrow; i++) m[i] = chance(10) ? -1 : (int)rr(0, nl - 1), n[i] = (int)rr(0, nl - 1);
    sb lst = {0}; /* the labels, quoted, in declaration order */
    for (int i = 0; i < nl; i++) sb_printf(&lst, "%s'%s'", i ? ", " : "", lab[i]);
    for (int d = 0; d < ND; d++) {
        if (!g_eng[d].on) continue;
        sb ddl = {0};
        if (d == D_IMDB || d == D_PG) {
            if (d == D_PG && (bx_exec(seed, d, "DROP TABLE IF EXISTS x3") || bx_exec(seed, d, "DROP TYPE IF EXISTS om CASCADE"))) {
                free(lst.p);
                return -1;
            }
            sb ct = {0};
            sb_printf(&ct, "CREATE TYPE %s AS ENUM (%s)", "om", lst.p);
            int crc = bx_exec(seed, d, ct.p);
            free(ct.p);
            if (crc) {
                free(lst.p);
                return -1;
            }
            sb_printf(&ddl, "CREATE TABLE x3 (id %s PRIMARY KEY, m %s, n %s NOT NULL)", d == D_PG ? "BIGINT" : "INT64",
                      "om", "om");
        } else {
            if (bx_exec(seed, d, "DROP TABLE IF EXISTS x3")) {
                free(lst.p);
                return -1;
            }
            if (d == D_MY || d == D_MA) sb_printf(&ddl, "CREATE TABLE x3 (id BIGINT PRIMARY KEY, m ENUM(%s), n ENUM(%s) NOT NULL)", lst.p, lst.p);
            else if (d == D_MS)
                sb_str(&ddl, "CREATE TABLE x3 (id BIGINT NOT NULL PRIMARY KEY, m VARCHAR(16) COLLATE Latin1_General_BIN2, n VARCHAR(16) "
                             "COLLATE Latin1_General_BIN2 NOT NULL)");
            else sb_str(&ddl, "CREATE TABLE x3 (id INTEGER PRIMARY KEY, m TEXT, n TEXT NOT NULL)");
        }
        int drc = bx_exec(seed, d, ddl.p);
        free(ddl.p);
        if (drc) {
            free(lst.p);
            return -1;
        }
        sb ins = {0};
        sb_str(&ins, "INSERT INTO x3 VALUES ");
        for (int i = 0; i < nrow; i++) {
            sb_printf(&ins, "%s(%d, ", i ? ", " : "", i + 1);
            if (m[i] < 0) sb_str(&ins, "NULL");
            else sb_printf(&ins, "'%s'", lab[m[i]]);
            sb_printf(&ins, ", '%s')", lab[n[i]]);
        }
        int irc = bx_exec(seed, d, ins.p);
        free(ins.p);
        if (irc) {
            free(lst.p);
            return -1;
        }
    }
    free(lst.p);
    int a = (int)rr(0, nl - 1), b = (int)rr(0, nl - 1);
    if (a > b) {
        int t = a;
        a = b;
        b = t;
    }
    enum { NQ = 12 };
    for (int qn = 0; qn < NQ; qn++) {
        static res out[ND];
        int ty[4], nty = 0;
        bool multiset = false;
        int who = qn < 7 ? 0 : qn < 9 ? 1 : 2; /* 0 all five, 1 PostgreSQL, MySQL and MariaDB, 2 PostgreSQL alone */
        char sql[ND][600];
        for (int d = 0; d < ND; d++) {
            if (!g_eng[d].on || (who >= 1 && d != D_IMDB && d != D_PG && (who == 2 || (d != D_MY && d != D_MA)))) continue;
            sb s = {0};
            switch (qn) {
            case 0: sb_printf(&s, "SELECT id FROM x3 WHERE m = '%s' ORDER BY id", lab[a]); ty[0] = TY(CT_INT, 0), nty = 1; break;
            case 1:
                sb_printf(&s, "SELECT id FROM x3 WHERE m IN ('%s', '%s') ORDER BY id", lab[a], lab[b]);
                ty[0] = TY(CT_INT, 0), nty = 1;
                break;
            case 2: sb_str(&s, "SELECT id FROM x3 WHERE m IS NULL ORDER BY id"); ty[0] = TY(CT_INT, 0), nty = 1; break;
            case 3: sb_printf(&s, "SELECT id FROM x3 WHERE m <> '%s' ORDER BY id", lab[b]); ty[0] = TY(CT_INT, 0), nty = 1; break;
            case 4: sb_str(&s, "SELECT id FROM x3 WHERE m = n ORDER BY id"); ty[0] = TY(CT_INT, 0), nty = 1; break;
            case 5: sb_str(&s, "SELECT COUNT(m), COUNT(*) FROM x3"); ty[0] = TY(CT_INT, 0), ty[1] = TY(CT_INT, 0), nty = 2; break;
            case 6:
                sb_str(&s, "SELECT n, COUNT(*) FROM x3 GROUP BY n");
                ty[0] = TY(CT_TXT, 0), ty[1] = TY(CT_INT, 0), nty = 2, multiset = true;
                break;
            case 7:
                sb_str(&s, "SELECT id, m FROM x3 WHERE m IS NOT NULL ORDER BY m, id");
                ty[0] = TY(CT_INT, 0), ty[1] = TY(CT_TXT, 0), nty = 2;
                break;
            case 8:
                sb_str(&s, "SELECT n, COUNT(*) FROM x3 GROUP BY n ORDER BY n");
                ty[0] = TY(CT_TXT, 0), ty[1] = TY(CT_INT, 0), nty = 2;
                break;
            case 9: sb_printf(&s, "SELECT id FROM x3 WHERE m > '%s' ORDER BY id", lab[a]); ty[0] = TY(CT_INT, 0), nty = 1; break;
            case 10:
                sb_printf(&s, "SELECT id FROM x3 WHERE m BETWEEN '%s' AND '%s' ORDER BY id", lab[a], lab[b]);
                ty[0] = TY(CT_INT, 0), nty = 1;
                break;
            default:
                sb_str(&s, "SELECT MIN(m), MAX(m), MIN(n), MAX(n) FROM x3");
                for (int k = 0; k < 4; k++) ty[k] = TY(CT_TXT, 0);
                nty = 4;
                break;
            }
            snprintf(sql[d], sizeof sql[d], "%s", s.p ? s.p : "");
            free(s.p);
            exec_eng(&g_eng[d], sql[d], true, ty, nty, &out[d]);
            if (multiset && !out[d].err && out[d].n > 1) qsort(out[d].rows, out[d].n, sizeof *out[d].rows, rows_cmp);
        }
        const res *base = &out[D_IMDB];
        for (int d = 1; d < ND; d++) {
            if (!g_eng[d].on || (who >= 1 && d != D_PG && (who == 2 || (d != D_MY && d != D_MA)))) continue;
            if (who == 0) g_en_all++;
            else if (who == 1) g_en_ord++;
            else g_en_pg++;
            const res *o = &out[d];
            const char *why = base->err != o->err ? "one refused it" : base->err ? NULL : base->n != o->n ? "another number of rows" : NULL;
            size_t at = 0;
            for (at = 0; !why && !base->err && at < base->n; at++)
                if (strcmp(base->rows[at], o->rows[at])) why = "another row";
            if (!why) continue;
            g_mismatches++;
            fprintf(stderr, "MISMATCH seed %u (--enum, query %d), imagedb against %s: %s\n  imagedb: %s\n  %s: %s\n", seed, qn,
                    DNAME[d], why, sql[D_IMDB], DNAME[d], sql[d]);
            fprintf(stderr, "  imagedb: %s (%zu rows)\n", base->err ? base->msg : "ok", base->n);
            if (!base->err) show_rows(base, at ? at - 1 : 0);
            fprintf(stderr, "  %s: %s (%zu rows)\n", DNAME[d], o->err ? o->msg : "ok", o->n);
            if (!o->err) show_rows(o, at ? at - 1 : 0);
            return -1;
        }
    }
    return 0;
}




/* ---- format 2, slice 5, --charn: CHAR(n) against every engine, a battery per seed (f2char; CHARN.md) -------------------
 * A table x4 (id, c CHAR(5), v VARCHAR(5), a CHAR(3)) a seed in every engine (imagedb's directory format 2: imdb_upgrade on
 * each fresh one, as --keyless's), its strings drawn from 'a', 'b' and a blank, none ending in a blank (SQLite keeps what
 * it is given, MySQL and MariaDB strip on read: so each engine's stored value means one stripped string), NULLs among c.
 * Asked of all five (CHARN.md's agreements): equality and IN with a literal, c = v, c = a (two lengths), COUNT(DISTINCT
 * c), a prefix LIKE, the stripped length (CHAR_LENGTH; SQL Server LEN; SQLite length), the order of the stripped values
 * (ties by id). Of PostgreSQL, MariaDB and SQL Server (PAD SPACE: MySQL 8.4's NO PAD and SQLite's bytes answer otherwise):
 * equality with a literal holding trailing blanks. Of PostgreSQL and SQL Server (stored padded, read padded): the values as
 * returned and octet_length (DATALENGTH). Of PostgreSQL alone: || (its blanks dropped), MIN and MAX, LIKE of a pattern
 * holding the padding. Every answer its rows' text */
/* g_cn: declared beside g_kl (imdb_up reads it) */
static unsigned long g_cn_all, g_cn_pad, g_cn_padded, g_cn_pg;

static void cn_draw(char *s, int max)
{
    int len = (int)rr(0, max);
    for (int k = 0; k < len; k++) s[k] = "ab "[rr(0, 2)];
    while (len && s[len - 1] == ' ') len--; /* none ends in a blank (above) */
    s[len] = 0;
}

static int cn_battery(unsigned seed)
{
    enum { NR = 16 };
    char c[NR][6], v[NR][6], a[NR][4];
    bool cnull[NR];
    int nrow = (int)rr(8, NR);
    for (int i = 0; i < nrow; i++) {
        cn_draw(c[i], 5);
        cnull[i] = chance(10);
        if (chance(50)) memcpy(v[i], c[i], sizeof v[i]);
        else cn_draw(v[i], 5);
        cn_draw(a[i], 3);
    }
    for (int d = 0; d < ND; d++) {
        if (!g_eng[d].on) continue;
        if (bx_exec(seed, d, "DROP TABLE IF EXISTS x4")) return -1;
        const char *idt = d == D_IMDB ? "INT64" : d == D_SQLITE ? "INTEGER" : "BIGINT";
        sb ddl = {0};
        sb_printf(&ddl, "CREATE TABLE x4 (id %s%s PRIMARY KEY, c CHAR(5), v VARCHAR(5), a CHAR(3))", idt, d == D_MS ? " NOT NULL" : "");
        int drc = bx_exec(seed, d, ddl.p);
        free(ddl.p);
        if (drc) return -1;
        sb ins = {0};
        sb_str(&ins, "INSERT INTO x4 VALUES ");
        for (int i = 0; i < nrow; i++) {
            sb_printf(&ins, "%s(%d, ", i ? ", " : "", i + 1);
            if (cnull[i]) sb_str(&ins, "NULL");
            else sb_printf(&ins, "'%s'", c[i]);
            sb_printf(&ins, ", '%s', '%s')", v[i], a[i]);
        }
        int irc = bx_exec(seed, d, ins.p);
        free(ins.p);
        if (irc) return -1;
    }
    char lit[6], lit2[6];
    memcpy(lit, c[rr(0, nrow - 1)], sizeof lit);
    memcpy(lit2, v[rr(0, nrow - 1)], sizeof lit2);
    char pre = "ab"[rr(0, 1)];
    enum { NQ = 15 };
    for (int qn = 0; qn < NQ; qn++) {
        static res out[ND];
        int ty[4], nty = 0;
        /* who: 0 all five; 1 PostgreSQL, MariaDB, SQL Server; 2 PostgreSQL and SQL Server; 3 PostgreSQL alone */
        int who = qn < 9 ? 0 : qn < 10 ? 1 : qn < 12 ? 2 : 3;
        char sql[ND][400];
        for (int d = 0; d < ND; d++) {
            bool asked = g_eng[d].on && (d == D_IMDB || who == 0 || d == D_PG || (who == 1 && (d == D_MA || d == D_MS)) ||
                                        (who == 2 && d == D_MS));
            if (!asked) continue;
            sb s = {0};
            const char *clen = d == D_MS ? "LEN(c)" : d == D_SQLITE ? "length(c)" : "CHAR_LENGTH(c)";
            const char *olen = d == D_MS ? "DATALENGTH(c)" : "octet_length(c)";
            switch (qn) {
            case 0: sb_printf(&s, "SELECT id FROM x4 WHERE c = '%s' ORDER BY id", lit); ty[0] = TY(CT_INT, 0), nty = 1; break;
            case 1: sb_printf(&s, "SELECT id FROM x4 WHERE c IN ('%s', '%s') ORDER BY id", lit, lit2); ty[0] = TY(CT_INT, 0), nty = 1; break;
            case 2: sb_str(&s, "SELECT id FROM x4 WHERE c = v ORDER BY id"); ty[0] = TY(CT_INT, 0), nty = 1; break;
            case 3: sb_str(&s, "SELECT id FROM x4 WHERE c = a ORDER BY id"); ty[0] = TY(CT_INT, 0), nty = 1; break;
            case 4: sb_str(&s, "SELECT COUNT(DISTINCT c), COUNT(c), COUNT(*) FROM x4"); ty[0] = ty[1] = ty[2] = TY(CT_INT, 0), nty = 3; break;
            case 5: sb_printf(&s, "SELECT id FROM x4 WHERE c LIKE '%c%%' ORDER BY id", pre); ty[0] = TY(CT_INT, 0), nty = 1; break;
            case 6: sb_printf(&s, "SELECT id, %s FROM x4 WHERE c IS NOT NULL ORDER BY id", clen); ty[0] = ty[1] = TY(CT_INT, 0), nty = 2; break;
            case 7: sb_str(&s, "SELECT id FROM x4 WHERE c IS NOT NULL ORDER BY c, id"); ty[0] = TY(CT_INT, 0), nty = 1; break;
            case 8: sb_printf(&s, "SELECT id FROM x4 WHERE c <> '%s' ORDER BY id", lit); ty[0] = TY(CT_INT, 0), nty = 1; break;
            case 9: sb_printf(&s, "SELECT id FROM x4 WHERE c = '%s  ' ORDER BY id", lit); ty[0] = TY(CT_INT, 0), nty = 1; break;
            case 10: sb_str(&s, "SELECT id, c FROM x4 ORDER BY id"); ty[0] = TY(CT_INT, 0), ty[1] = TY(CT_TXT, 0), nty = 2; break;
            case 11: sb_printf(&s, "SELECT id, %s FROM x4 WHERE c IS NOT NULL ORDER BY id", olen); ty[0] = ty[1] = TY(CT_INT, 0), nty = 2; break;
            case 12: sb_str(&s, "SELECT id, c || '|' FROM x4 ORDER BY id"); ty[0] = TY(CT_INT, 0), ty[1] = TY(CT_TXT, 0), nty = 2; break;
            case 13: sb_str(&s, "SELECT MIN(c), MAX(c), MIN(a), MAX(a) FROM x4"); for (int k = 0; k < 4; k++) ty[k] = TY(CT_TXT, 0); nty = 4; break;
            default: sb_printf(&s, "SELECT id FROM x4 WHERE c LIKE '%s%%  ' ORDER BY id", lit); ty[0] = TY(CT_INT, 0), nty = 1; break;
            }
            snprintf(sql[d], sizeof sql[d], "%s", s.p ? s.p : "");
            free(s.p);
            exec_eng(&g_eng[d], sql[d], true, ty, nty, &out[d]);
        }
        const res *base = &out[D_IMDB];
        for (int d = 1; d < ND; d++) {
            bool asked = g_eng[d].on && (who == 0 || d == D_PG || (who == 1 && (d == D_MA || d == D_MS)) || (who == 2 && d == D_MS));
            if (!asked) continue;
            if (who == 0) g_cn_all++;
            else if (who == 1) g_cn_pad++;
            else if (who == 2) g_cn_padded++;
            else g_cn_pg++;
            const res *o = &out[d];
            const char *why = base->err != o->err ? "one refused it" : base->err ? NULL : base->n != o->n ? "another number of rows" : NULL;
            size_t at = 0;
            for (at = 0; !why && !base->err && at < base->n; at++)
                if (strcmp(base->rows[at], o->rows[at])) why = "another row";
            if (!why) continue;
            g_mismatches++;
            fprintf(stderr, "MISMATCH seed %u (--charn, query %d), imagedb against %s: %s\n  imagedb: %s\n  %s: %s\n", seed, qn,
                    DNAME[d], why, sql[D_IMDB], DNAME[d], sql[d]);
            fprintf(stderr, "  imagedb: %s (%zu rows)\n", base->err ? base->msg : "ok", base->n);
            if (!base->err) show_rows(base, at ? at - 1 : 0);
            fprintf(stderr, "  %s: %s (%zu rows)\n", DNAME[d], o->err ? o->msg : "ok", o->n);
            if (!o->err) show_rows(o, at ? at - 1 : 0);
            return -1;
        }
        if (g_view_audit && !out[D_IMDB].err && view_audit_text(seed, 1000 + qn, sql[D_IMDB], nty)) /* S7b: each answered one */
            return -1;
    }
    return 0;
}

/* ---- format 2, --keyless: tables without a PRIMARY KEY, then ALTER TABLE ADD PRIMARY KEY, against every engine --------
 * (f2probe, 2026-11-29) imagedb's directory is format 2 (--keyless: imdb_upgrade on each fresh directory, under
 * IMDB_FORMAT2_TESTS). A table kx (a, b, c) a seed, no key in any of the six engines, its rows from small domains so that
 * whole rows repeat (a NULL now and then in each column); drawn writes (INSERT of one to four rows, INSERT ... SELECT of
 * its own rows, UPDATE and DELETE by visible columns), the rows compared as a multiset after every change, imagedb alone
 * checkpointing or reopening now and then. Then ADD PRIMARY KEY (a) or (a, c) by the seed: asked first as the rows stand
 * (each engine's verdict compared, never its words: a duplicate or a NULL refuses it in all), the rows made unique by
 * key (each key's rows deleted and its least row by text put back, the oracle's choice from imagedb's answer, which is
 * every engine's; a NULL key's rows deleted), the ADD asked again (taken by all), then writes against the key: INSERTs
 * drawn to meet a key or carry a NULL in it (each verdict compared), UPDATE of the other columns, DELETE, a read by the
 * key, the rows after each. SQLite has no ADD PRIMARY KEY: its table is made again as its ALTER TABLE documents (a new
 * table with the key, the rows copied, the old dropped, the new renamed) in a transaction, rolled back when the copy is
 * refused. SQL Server makes the key's columns NOT NULL first (ALTER COLUMN), as it needs */
static unsigned long g_kl_compared, g_kl_verdicts, g_kl_refused_all, g_kl_add_tries, g_kl_add_refused, g_kl_rows_max, g_kl_upserts;

static const int g_kl_ty[3] = {TY(CT_INT, 0), TY(CT_TXT, 0), TY(CT_INT, 0)};

/* one statement in engine d: true when taken */
static bool kl_try(int d, const char *sql, char *why, size_t nwhy)
{
    res r;
    memset(&r, 0, sizeof r);
    exec_eng(&g_eng[d], sql, false, NULL, 0, &r);
    bool ok = !r.err;
    if (!ok && why) snprintf(why, nwhy, "%s", r.msg);
    res_clear(&r);
    return ok;
}

/* the battery's own setup: refused anywhere, a mismatch to report */
static int kl_must(unsigned seed, int d, const char *sql)
{
    char why[256];
    if (kl_try(d, sql, why, sizeof why)) return 0;
    g_mismatches++;
    fprintf(stderr, "MISMATCH seed %u (--keyless, the table kx), %s refused: %s\n  %s\n", seed, DNAME[d], why, sql);
    return -1;
}

/* a query's rows in every engine, each sorted (a multiset), against imagedb's */
static int kl_query(unsigned seed, int step, const char *what, const char *sql, res *base_out)
{
    static res out[ND];
    for (int d = 0; d < ND; d++) {
        if (!g_eng[d].on) continue;
        exec_eng(&g_eng[d], sql, true, g_kl_ty, 3, &out[d]);
        if (!out[d].err && out[d].n > 1) qsort(out[d].rows, out[d].n, sizeof *out[d].rows, rows_cmp);
    }
    const res *base = &out[D_IMDB];
    int rc = 0;
    if (base->err) {
        g_mismatches++;
        fprintf(stderr, "MISMATCH seed %u (--keyless, step %d, %s): imagedb refused: %s\n  %s\n", seed, step, what, base->msg, sql);
        rc = -1;
    }
    for (int d = 1; !rc && d < ND; d++) {
        if (!g_eng[d].on) continue;
        g_kl_compared++;
        const res *o = &out[d];
        const char *why = o->err ? "it refused" : base->n != o->n ? "another number of rows" : NULL;
        size_t at = 0;
        for (at = 0; !why && at < base->n; at++)
            if (strcmp(base->rows[at], o->rows[at])) why = "another row";
        if (!why) continue;
        g_mismatches++;
        fprintf(stderr, "MISMATCH seed %u (--keyless, step %d, %s), imagedb against %s: %s\n  %s\n", seed, step, what, DNAME[d], why,
                sql);
        fprintf(stderr, "  imagedb: %zu rows\n", base->n);
        show_rows(base, at ? at - 1 : 0);
        fprintf(stderr, "  %s: %s (%zu rows)\n", DNAME[d], o->err ? o->msg : "ok", o->n);
        if (!o->err) show_rows(o, at ? at - 1 : 0);
        rc = -1;
    }
    if (!rc && base->n > g_kl_rows_max) g_kl_rows_max = base->n;
    if (base_out) { /* the caller's copy of imagedb's rows */
        res_clear(base_out);
        for (size_t i = 0; i < base->n; i++) {
            sb row = {0};
            sb_str(&row, base->rows[i]);
            res_row(base_out, &row);
            free(row.p);
        }
    }
    return rc;
}

static int kl_rows(unsigned seed, int step, const char *what, res *keep)
{
    return kl_query(seed, step, what, "SELECT a, b, c FROM kx", keep);
}

/* one write in every engine: each verdict imagedb's (taken or refused, never the words), then the rows */
static int kl_write(unsigned seed, int step, const char *sql)
{
    bool ok[ND] = {0};
    char why[ND][256];
    memset(why, 0, sizeof why);
    for (int d = 0; d < ND; d++)
        if (g_eng[d].on) ok[d] = kl_try(d, sql, why[d], sizeof why[d]);
    bool all_refused = !ok[D_IMDB];
    for (int d = 1; d < ND; d++) {
        if (!g_eng[d].on) continue;
        g_kl_verdicts++;
        all_refused &= !ok[d];
        if (ok[d] == ok[D_IMDB]) continue;
        g_mismatches++;
        fprintf(stderr, "MISMATCH seed %u (--keyless, step %d), imagedb %s, %s %s:\n  %s\n  imagedb: %s\n  %s: %s\n", seed, step,
                ok[D_IMDB] ? "took it" : "refused it", DNAME[d], ok[d] ? "took it" : "refused it", sql,
                ok[D_IMDB] ? "ok" : why[D_IMDB], DNAME[d], ok[d] ? "ok" : why[d]);
        return -1;
    }
    if (all_refused) g_kl_refused_all++;
    if (g_verbose) fprintf(stderr, "  [%u.%d] --keyless %s: %s\n", seed, step, ok[D_IMDB] ? "taken" : "refused", sql);
    return kl_rows(seed, step, "the rows after a write", NULL);
}

/* ALTER TABLE kx ADD PRIMARY KEY in engine d, by its own means: true when taken */
static bool kl_add_pk(int d, int nk, char *why, size_t nwhy)
{
    const char *cols = nk == 1 ? "a" : "a, c";
    char q[400];
    if (d == D_SQLITE) {
        if (!kl_try(d, "BEGIN", why, nwhy)) return false;
        snprintf(q, sizeof q, "CREATE TABLE kx_n (a INT NOT NULL, b TEXT, c INT%s, PRIMARY KEY (%s))", nk == 2 ? " NOT NULL" : "", cols);
        bool ok = kl_try(d, q, why, nwhy) && kl_try(d, "INSERT INTO kx_n SELECT a, b, c FROM kx", why, nwhy) &&
                  kl_try(d, "DROP TABLE kx", why, nwhy) && kl_try(d, "ALTER TABLE kx_n RENAME TO kx", why, nwhy);
        if (ok) return kl_try(d, "COMMIT", why, nwhy);
        kl_try(d, "ROLLBACK", NULL, 0);
        return false;
    }
    if (d == D_MS) { /* its key's columns NOT NULL first */
        if (!kl_try(d, "ALTER TABLE kx ALTER COLUMN a INT NOT NULL", why, nwhy)) return false;
        if (nk == 2 && !kl_try(d, "ALTER TABLE kx ALTER COLUMN c INT NOT NULL", why, nwhy)) return false;
    }
    snprintf(q, sizeof q, "ALTER TABLE kx ADD PRIMARY KEY (%s)", cols);
    return kl_try(d, q, why, nwhy);
}

/* the ADD in every engine: its verdicts compared; *taken imagedb's */
static int kl_add(unsigned seed, int step, int nk, bool *taken)
{
    bool ok[ND] = {0};
    char why[ND][256];
    memset(why, 0, sizeof why);
    for (int d = 0; d < ND; d++)
        if (g_eng[d].on) ok[d] = kl_add_pk(d, nk, why[d], sizeof why[d]);
    g_kl_add_tries++;
    *taken = ok[D_IMDB];
    if (!ok[D_IMDB]) g_kl_add_refused++;
    for (int d = 1; d < ND; d++) {
        if (!g_eng[d].on) continue;
        g_kl_verdicts++;
        if (ok[d] == ok[D_IMDB]) continue;
        g_mismatches++;
        fprintf(stderr, "MISMATCH seed %u (--keyless, step %d), ADD PRIMARY KEY (%s): imagedb %s, %s %s\n  imagedb: %s\n  %s: %s\n",
                seed, step, nk == 1 ? "a" : "a, c", ok[D_IMDB] ? "took it" : "refused it", DNAME[d], ok[d] ? "took it" : "refused it",
                ok[D_IMDB] ? "ok" : why[D_IMDB], DNAME[d], ok[d] ? "ok" : why[d]);
        return -1;
    }
    if (g_verbose) fprintf(stderr, "  [%u.%d] --keyless ADD PRIMARY KEY (%s): %s\n", seed, step, nk == 1 ? "a" : "a, c",
                           ok[D_IMDB] ? "taken" : why[D_IMDB]);
    return kl_rows(seed, step, "the rows after ADD PRIMARY KEY", NULL);
}

static const char *const g_kl_b[] = {"'p'", "'q'", "'r'", "'s'"};

static void kl_value_row(sb *s, bool keyed, int nk)
{
    bool an = !keyed ? chance(6) : chance(4); /* keyed: a NULL in the key, refused by all */
    bool cn = !keyed || nk == 1 ? chance(6) : chance(3);
    if (an) sb_str(s, "(NULL, ");
    else sb_printf(s, "(%d, ", (int)rr(0, keyed ? 9 : 5));
    if (chance(20)) sb_str(s, "NULL, ");
    else sb_printf(s, "%s, ", g_kl_b[rr(0, 3)]);
    if (cn) sb_str(s, "NULL)");
    else sb_printf(s, "%d)", (int)rr(0, 3));
}

static void kl_pred(sb *s)
{
    switch (rr(0, 5)) {
    case 0: sb_printf(s, "a = %d", (int)rr(0, 5)); break;
    case 1: sb_printf(s, "b = %s", g_kl_b[rr(0, 3)]); break;
    case 2: sb_str(s, "b IS NULL"); break;
    case 3: sb_printf(s, "c = %d", (int)rr(0, 3)); break;
    case 4: sb_printf(s, "a = %d AND c = %d", (int)rr(0, 5), (int)rr(0, 3)); break;
    default: sb_printf(s, "a > %d AND b = %s", (int)rr(0, 5), g_kl_b[rr(0, 3)]); break;
    }
}

/* a drawn write: keyed (after the ADD) never sets a key column */
static void kl_gen(sb *s, bool keyed, int nk, size_t nrows)
{
    int r = (int)rr(0, 99);
    if (r < 35) {
        sb_str(s, "INSERT INTO kx (a, b, c) VALUES ");
        int n = (int)rr(1, 4);
        for (int i = 0; i < n; i++) {
            if (i) sb_str(s, ", ");
            kl_value_row(s, keyed, nk);
        }
    } else if (r < 47 && !keyed && nrows < 80) { /* its own rows again: whole duplicates */
        sb_printf(s, "INSERT INTO kx (a, b, c) SELECT a, b, c FROM kx WHERE a = %d", (int)rr(0, 5));
    } else if (r < 47) { /* keyed: a row whose key may be held */
        sb_str(s, "INSERT INTO kx (a, b, c) VALUES ");
        kl_value_row(s, true, nk);
    } else if (r < 75) {
        static const char *const sets_free[] = {"c = c + 1", "b = 'x'", "b = NULL", "c = 0", "b = 'p', c = 2"};
        static const char *const sets_key2[] = {"b = 'x'", "b = NULL", "b = 'q'"};
        sb_str(s, "UPDATE kx SET ");
        if (keyed && nk == 2) sb_str(s, sets_key2[rr(0, 2)]);
        else sb_str(s, sets_free[rr(0, 4)]);
        sb_str(s, " WHERE ");
        kl_pred(s);
    } else {
        sb_str(s, "DELETE FROM kx WHERE ");
        kl_pred(s);
    }
}

/* a write given per engine (ON CONFLICT DO NOTHING where the dialect has it, its equivalent elsewhere): each verdict
 * imagedb's, then the rows */
static int kl_write_each(unsigned seed, int step, char *const sql[ND])
{
    bool ok[ND] = {0};
    char why[ND][256];
    memset(why, 0, sizeof why);
    for (int d = 0; d < ND; d++)
        if (g_eng[d].on) ok[d] = kl_try(d, sql[d], why[d], sizeof why[d]);
    bool all_refused = !ok[D_IMDB];
    for (int d = 1; d < ND; d++) {
        if (!g_eng[d].on) continue;
        g_kl_verdicts++;
        all_refused &= !ok[d];
        if (ok[d] == ok[D_IMDB]) continue;
        g_mismatches++;
        fprintf(stderr, "MISMATCH seed %u (--keyless, step %d), imagedb %s, %s %s:\n  imagedb: %s\n    %s\n  %s: %s\n    %s\n", seed,
                step, ok[D_IMDB] ? "took it" : "refused it", DNAME[d], ok[d] ? "took it" : "refused it", sql[D_IMDB],
                ok[D_IMDB] ? "ok" : why[D_IMDB], DNAME[d], sql[d], ok[d] ? "ok" : why[d]);
        return -1;
    }
    if (all_refused) g_kl_refused_all++;
    if (g_verbose) fprintf(stderr, "  [%u.%d] --keyless %s: %s\n", seed, step, ok[D_IMDB] ? "taken" : "refused", sql[D_IMDB]);
    return kl_rows(seed, step, "the rows after an ON CONFLICT DO NOTHING", NULL);
}

/* ON CONFLICT DO NOTHING (imagedb, PostgreSQL and SQLite). Keyless: one to four rows, no target (nothing to arbitrate by:
 * every row inserted), the plain INSERT in MySQL, MariaDB and SQL Server. Keyed: one row whose key holds no NULL, with no
 * target or the key's columns as its target by a draw; elsewhere INSERT ... SELECT of the row WHERE NOT EXISTS a row of
 * its key (one proposed row: the same rule) */
static int kl_upsert(unsigned seed, int step, bool keyed, int nk)
{
    sb vals = {0};
    int a = (int)rr(0, keyed ? 9 : 5), c = (int)rr(0, 3);
    const char *b = chance(20) ? "NULL" : g_kl_b[rr(0, 3)];
    if (!keyed) {
        int n = (int)rr(1, 4);
        for (int i = 0; i < n; i++) {
            if (i) sb_str(&vals, ", ");
            kl_value_row(&vals, false, nk);
        }
    } else {
        sb_printf(&vals, "(%d, %s, %d)", a, b, c);
    }
    bool target = keyed && chance(50);
    char *sql[ND] = {0};
    for (int d = 0; d < ND; d++) {
        if (!g_eng[d].on) continue;
        sb s = {0};
        if (d == D_IMDB || d == D_PG || d == D_SQLITE) {
            sb_printf(&s, "INSERT INTO kx (a, b, c) VALUES %s ON CONFLICT %sDO NOTHING", vals.p,
                      !target ? "" : nk == 1 ? "(a) " : "(a, c) ");
        } else if (!keyed) {
            sb_printf(&s, "INSERT INTO kx (a, b, c) VALUES %s", vals.p);
        } else {
            sb_printf(&s, "INSERT INTO kx (a, b, c) SELECT %d, %s, %d FROM (SELECT 1 AS one) z WHERE NOT EXISTS (SELECT 1 FROM kx "
                          "WHERE a = %d", a, b, c, a);
            if (nk == 2) sb_printf(&s, " AND c = %d", c);
            sb_str(&s, ")");
        }
        sql[d] = s.p;
    }
    free(vals.p);
    g_kl_upserts++;
    int rc = kl_write_each(seed, step, sql);
    for (int d = 0; d < ND; d++) free(sql[d]);
    return rc;
}

/* imagedb alone, now and then: its rows to the lake, or its directory reopened (the answers must not change) */
static int kl_maybe_lake(unsigned seed, int step)
{
    if (!chance(12)) return 0;
    eng *e = &g_eng[D_IMDB];
    if (chance(50)) must(e, "CHECKPOINT"), g_checkpoints++;
    else imdb_down(e), imdb_up(e, false), g_reopens++;
    return kl_rows(seed, step, "the rows after imagedb's CHECKPOINT or reopen", NULL);
}

/* a row's three fields from its canonical text (a NULL as NULLMARK) */
static void kl_fields(const char *row, char f[3][32])
{
    const char *p = row;
    for (int k = 0; k < 3; k++) {
        const char *q = strchr(p, '\x1f');
        size_t n = q ? (size_t)(q - p) : strlen(p);
        snprintf(f[k], sizeof f[k], "%.*s", (int)n, p);
        p = q ? q + 1 : p + n;
    }
}

static void kl_lit(sb *s, const char *f, bool text)
{
    if (!strcmp(f, NULLMARK)) sb_str(s, "NULL");
    else if (text) sb_printf(s, "'%s'", f);
    else sb_str(s, f);
}

static int kl_battery(unsigned seed)
{
    int nk = seed % 2 ? 1 : 2;
    for (int d = 0; d < ND; d++) {
        if (!g_eng[d].on) continue;
        if (d != D_IMDB && d != D_SQLITE && kl_must(seed, d, "DROP TABLE IF EXISTS kx")) return -1;
        const char *ddl = d == D_IMDB || d == D_PG ? "CREATE TABLE kx (a INTEGER, b VARCHAR(8), c INTEGER)"
                          : d == D_MS          ? "CREATE TABLE kx (a INT, b VARCHAR(8) COLLATE Latin1_General_BIN2, c INT)"
                          : d == D_SQLITE      ? "CREATE TABLE kx (a INT, b TEXT, c INT)"
                                               : "CREATE TABLE kx (a INT, b VARCHAR(8), c INT)";
        if (kl_must(seed, d, ddl)) return -1;
    }
    int step = 0;
    res keep;
    memset(&keep, 0, sizeof keep);
    /* the first rows: every one twice or more now and then (whole duplicates) */
    for (int i = 0, n = (int)rr(3, 6); i < n; i++) {
        sb s = {0};
        sb_str(&s, "INSERT INTO kx (a, b, c) VALUES ");
        int m = (int)rr(1, 4);
        for (int j = 0; j < m; j++) {
            if (j) sb_str(&s, ", ");
            kl_value_row(&s, false, nk);
        }
        int rc = kl_write(seed, step++, s.p);
        free(s.p);
        if (rc) return -1;
    }
    for (int i = 0, n = (int)rr(12, 24); i < n; i++, step++) { /* keyless: the writes */
        if (kl_rows(seed, step, "the rows", &keep)) return -1;
        sb s = {0};
        int rc;
        if (chance(15)) rc = kl_upsert(seed, step, false, nk); /* ON CONFLICT DO NOTHING with nothing to arbitrate by */
        else kl_gen(&s, false, nk, keep.n), rc = kl_write(seed, step, s.p);
        free(s.p);
        if (rc || kl_maybe_lake(seed, step)) {
            res_clear(&keep);
            return -1;
        }
    }
    bool taken = false;
    if (kl_add(seed, step++, nk, &taken)) {
        res_clear(&keep);
        return -1;
    }
    if (!taken) { /* the rows made unique by key: each key's rows deleted, its least row by text put back */
        if (kl_rows(seed, step, "the rows before the rows are made unique", &keep)) return -1;
        for (size_t i = 0; i < keep.n;) {
            char f[3][32], g[3][32];
            kl_fields(keep.rows[i], f);
            size_t dup = 0;
            /* sorted by text, so a key's rows need not be adjacent (c sorts after b): the first row of each key held twice
             * or holding a NULL deletes the key's rows and puts itself back, the least of them by text */
            bool null = !strcmp(f[0], NULLMARK) || (nk == 2 && !strcmp(f[2], NULLMARK));
            bool first = true;
            for (size_t k = 0; k < i; k++) {
                kl_fields(keep.rows[k], g);
                if (!strcmp(g[0], f[0]) && (nk == 1 || !strcmp(g[2], f[2]))) first = false;
            }
            for (size_t k = i + 1; k < keep.n; k++) {
                kl_fields(keep.rows[k], g);
                if (!strcmp(g[0], f[0]) && (nk == 1 || !strcmp(g[2], f[2]))) dup++;
            }
            i++;
            if (!first || (!dup && !null)) continue; /* a later row of a key done, or a key held once */
            sb s = {0};
            sb_str(&s, "DELETE FROM kx WHERE ");
            if (null) {
                sb_str(&s, !strcmp(f[0], NULLMARK) ? "a IS NULL" : "c IS NULL");
            } else {
                sb_printf(&s, "a = %s", f[0]);
                if (nk == 2) sb_printf(&s, " AND c = %s", f[2]);
            }
            int rc = kl_write(seed, step++, s.p);
            free(s.p);
            if (rc) {
                res_clear(&keep);
                return -1;
            }
            if (null) continue; /* a NULL key's rows gone: none comes back */
            sb t = {0};
            sb_str(&t, "INSERT INTO kx (a, b, c) VALUES (");
            kl_lit(&t, f[0], false);
            sb_str(&t, ", ");
            kl_lit(&t, f[1], true);
            sb_str(&t, ", ");
            kl_lit(&t, f[2], false);
            sb_str(&t, ")");
            rc = kl_write(seed, step++, t.p);
            free(t.p);
            if (rc) {
                res_clear(&keep);
                return -1;
            }
        }
        if (kl_add(seed, step++, nk, &taken)) {
            res_clear(&keep);
            return -1;
        }
        if (!taken) {
            g_mismatches++;
            fprintf(stderr, "MISMATCH seed %u (--keyless, step %d): ADD PRIMARY KEY refused by every engine over rows made unique\n",
                    seed, step);
            res_clear(&keep);
            return -1;
        }
    }
    res_clear(&keep);
    for (int i = 0, n = (int)rr(10, 20); i < n; i++, step++) { /* keyed: the writes against the key */
        sb s = {0};
        int rc;
        if (chance(20)) rc = kl_upsert(seed, step, true, nk); /* ON CONFLICT DO NOTHING against the key the ADD made */
        else kl_gen(&s, true, nk, 0), rc = kl_write(seed, step, s.p);
        free(s.p);
        if (rc || kl_maybe_lake(seed, step)) return -1;
        char q[200];
        if (nk == 1) snprintf(q, sizeof q, "SELECT a, b, c FROM kx WHERE a = %d", (int)rr(0, 9));
        else snprintf(q, sizeof q, "SELECT a, b, c FROM kx WHERE a = %d AND c = %d", (int)rr(0, 9), (int)rr(0, 3));
        if (kl_query(seed, step, "a read by the key", q, NULL)) return -1;
    }
    return 0;
}

/* ---- E4, --catalog: the catalog views against every server engine, a battery per seed ---------------------------------
 * One to three tables cat_t0... a seed, of drawn columns (each type imagedb has a spelling of in every engine, NULL or
 * NOT NULL), a key of one or two keyable columns (cat_t0's its first, an INT64), now and then a named CHECK, an index, a
 * FOREIGN KEY to cat_t0 by a table constraint (MySQL ignores a column's) of a drawn action, and a view cat_v; made in
 * imagedb (a fresh directory a seed) and in PostgreSQL, MySQL, MariaDB and SQL Server (dropped and made again a seed;
 * SQLite has no information_schema: not asked). Asked of all four servers (their information_schema spells these alike):
 * the tables and their types, each table's columns by place and nullability. Of PostgreSQL alone (the others spell
 * types, constraints and indexes their own way): each column's data_type, length, precision, radix, scale, udt_name and
 * whether a DEFAULT; the constraints by name and type, the NOT NULLs' count, the key columns, the NOT NULLs' clauses, the
 * FOREIGN KEYs' rules, pg_indexes' indexdef, the view's check_option. Names and texts that differ by design (a NOT NULL's
 * numbers, a CHECK's text as written) are left out (README, Catalog views) */

static unsigned long g_cat_all, g_cat_pg;

typedef struct cat_ty {
    const char *imdb, *pg, *my, *ms; /* each engine's name (its length, or precision and scale, after it) */
    uint8_t args;                    /* 0, 1 (a length), 2 (precision and scale) */
    bool key, intish;                /* keyable in every engine; an integer (a CHECK's, a DEFAULT's) */
} cat_ty;

static const cat_ty cat_types[] = {
    {"INT64", "BIGINT", "BIGINT", "BIGINT", 0, true, true},
    {"INTEGER", "INTEGER", "INT", "INT", 0, true, true},
    {"SMALLINT", "SMALLINT", "SMALLINT", "SMALLINT", 0, true, true},
    {"DECIMAL", "NUMERIC", "DECIMAL", "DECIMAL", 2, false, false},
    {"VARCHAR", "VARCHAR", "VARCHAR", "VARCHAR", 1, true, false},
    {"TEXT", "TEXT", "TEXT", "VARCHAR(MAX)", 0, false, false},
    {"BOOL", "BOOLEAN", "BOOLEAN", "BIT", 0, false, false},
    {"DATE", "DATE", "DATE", "DATE", 0, false, false},
    {"TIMESTAMP", "TIMESTAMP", "DATETIME", "DATETIME2", 0, false, false},
    {"FLOAT64", "DOUBLE PRECISION", "DOUBLE", "FLOAT", 0, false, false},
};
enum { CAT_NT = sizeof cat_types / sizeof *cat_types };

static int cat_exec(unsigned seed, int d, const char *sql)
{
    res r;
    memset(&r, 0, sizeof r);
    exec_eng(&g_eng[d], sql, false, NULL, 0, &r);
    int rc = r.err ? -1 : 0;
    if (rc) {
        g_mismatches++;
        fprintf(stderr, "MISMATCH seed %u (--catalog, its tables), %s refused: %s\n  %s\n", seed, DNAME[d], r.msg, sql);
    }
    res_clear(&r);
    return rc;
}

static void cat_type(sb *b, int d, const cat_ty *t, int a1, int a2)
{
    const char *f = d == D_IMDB ? t->imdb : d == D_PG ? t->pg : d == D_MS ? t->ms : t->my;
    if (t->args == 2) sb_printf(b, "%s(%d,%d)", f, a1, a2);
    else if (t->args == 1) sb_printf(b, "%s(%d)", f, a1);
    else sb_str(b, f);
}

/* the engine's own filter of its schema: imagedb's every table is public; PostgreSQL's public, MySQL's and MariaDB's
 * the connection's database, SQL Server's dbo */
static const char *cat_schema(int d, const char *col)
{
    static char f[ND][96];
    if (d == D_IMDB) return "";
    snprintf(f[d], sizeof f[d], " AND %s = %s", col, d == D_PG ? "'public'" : d == D_MS ? "'dbo'" : "DATABASE()");
    return f[d];
}

/* SQL Server's database is case-sensitive: its INFORMATION_SCHEMA and column names in capitals (outside quotes) */
static void cat_upper(char *s)
{
    bool q = false;
    for (; *s; s++) {
        if (*s == '\'') q = !q;
        else if (!q && *s >= 'a' && *s <= 'z') *s = (char)(*s - 'a' + 'A');
    }
}

static int cat_battery(unsigned seed)
{
    int nt = (int)rr(1, 3);
    int ncol[3], ty[3][6], a1[3][6], a2[3][6], key[3][2], nkey[3], chk[3], idx[3], fk[3], fkact[3], def[3];
    bool nn[3][6];
    bool view = chance(50);
    static const char *const acts[] = {"NO ACTION", "CASCADE", "SET NULL"};
    for (int t = 0; t < nt; t++) {
        ncol[t] = (int)rr(1, 6);
        for (int c = 0; c < ncol[t]; c++) {
            ty[t][c] = t == 0 && c == 0 ? 0 : (int)rr(0, CAT_NT - 1);
            a1[t][c] = cat_types[ty[t][c]].args == 2 ? (int)rr(2, 18) : (int)rr(1, 64);
            a2[t][c] = cat_types[ty[t][c]].args == 2 ? (int)rr(0, a1[t][c]) : 0;
            nn[t][c] = chance(30);
        }
        nkey[t] = 0;
        if (t == 0) key[t][nkey[t]++] = 0;
        else
            for (int c = 0; c < ncol[t] && nkey[t] < 2; c++)
                if (cat_types[ty[t][c]].key && (nkey[t] == 0 || chance(40))) key[t][nkey[t]++] = c;
        if (!nkey[t]) ty[t][0] = 0, key[t][nkey[t]++] = 0; /* no keyable column drawn: the first an INT64 */
        chk[t] = idx[t] = def[t] = -1;
        for (int c = 0; c < ncol[t]; c++) {
            if (cat_types[ty[t][c]].intish && chk[t] < 0 && chance(40)) chk[t] = c;
            bool kc = false;
            for (int k = 0; k < nkey[t]; k++) kc |= key[t][k] == c;
            if (cat_types[ty[t][c]].key && !kc && idx[t] < 0 && chance(30)) idx[t] = c; /* (never the key's column) */
        }
        for (int c = 0; c < ncol[t]; c++) { /* a DEFAULT on a column outside the key */
            bool inkey = false;
            for (int k = 0; k < nkey[t]; k++) inkey |= key[t][k] == c;
            if (!inkey && cat_types[ty[t][c]].intish && def[t] < 0 && chance(40)) def[t] = c;
        }
        fk[t] = t > 0 && chance(60);
        fkact[t] = (int)rr(0, 2);
    }
    for (int d = 0; d < ND; d++) {
        if (!g_eng[d].on || d == D_SQLITE) continue;
        if (d != D_IMDB) {
            if (cat_exec(seed, d, "DROP VIEW IF EXISTS cat_v")) return -1;
            for (int t = 2; t >= 0; t--) {
                char q[64];
                snprintf(q, sizeof q, "DROP TABLE IF EXISTS cat_t%d", t);
                if (cat_exec(seed, d, q)) return -1;
            }
        }
        for (int t = 0; t < nt; t++) {
            sb s = {0};
            sb_printf(&s, "CREATE TABLE cat_t%d (", t);
            for (int c = 0; c < ncol[t]; c++) {
                sb_printf(&s, "%sc%d ", c ? ", " : "", c);
                cat_type(&s, d, &cat_types[ty[t][c]], a1[t][c], a2[t][c]);
                bool inkey = false;
                for (int k = 0; k < nkey[t]; k++) inkey |= key[t][k] == c;
                if (inkey && d == D_MS) sb_str(&s, " NOT NULL"); /* (SQL Server's key columns are NOT NULL: said) */
                else if (nn[t][c] && !inkey) sb_str(&s, " NOT NULL");
                if (c == def[t]) sb_str(&s, " DEFAULT 5");
            }
            if (fk[t]) sb_printf(&s, ", r0 %s", d == D_IMDB ? "INT64" : "BIGINT");
            sb_str(&s, ", PRIMARY KEY (");
            for (int k = 0; k < nkey[t]; k++) sb_printf(&s, "%sc%d", k ? ", " : "", key[t][k]);
            sb_str(&s, ")");
            if (chk[t] >= 0) sb_printf(&s, ", CONSTRAINT cat_t%d_chk CHECK (c%d > 0)", t, chk[t]);
            if (fk[t])
                sb_printf(&s, ", CONSTRAINT cat_t%d_r0_fkey FOREIGN KEY (r0) REFERENCES cat_t0 (c0) ON DELETE %s", t, acts[fkact[t]]);
            sb_str(&s, ")");
            int rc = cat_exec(seed, d, s.p);
            free(s.p);
            if (rc) return -1;
            if (idx[t] >= 0) {
                char q[96];
                snprintf(q, sizeof q, "CREATE INDEX cat_t%d_i ON cat_t%d (c%d)", t, t, idx[t]);
                if (cat_exec(seed, d, q)) return -1;
            }
        }
        if (view && cat_exec(seed, d, "CREATE VIEW cat_v AS SELECT c0 FROM cat_t0")) return -1;
    }
    enum { NQ = 13 }; /* (N, s96: 10-12 pg_catalog's core, against PostgreSQL by name: its OIDs are its own) */
    for (int qn = 0; qn < NQ; qn++) {
        static res out[ND];
        int tys[9], nty = 0;
        bool all = qn < 2; /* 0, 1: all four servers; the rest PostgreSQL alone */
        char sql[ND][900];
        for (int d = 0; d < ND; d++) {
            if (!g_eng[d].on || d == D_SQLITE || (!all && d != D_IMDB && d != D_PG)) continue;
            sb s = {0};
            switch (qn) {
            case 0:
                sb_printf(&s, "SELECT table_name, table_type FROM information_schema.tables WHERE table_name LIKE 'cat%%'%s "
                              "ORDER BY table_name", cat_schema(d, "table_schema"));
                tys[0] = tys[1] = TY(CT_TXT, 0), nty = 2;
                break;
            case 1:
                sb_printf(&s, "SELECT table_name, column_name, ordinal_position, is_nullable FROM information_schema.columns "
                              "WHERE table_name LIKE 'cat_t%%'%s ORDER BY table_name, ordinal_position",
                          cat_schema(d, "table_schema"));
                tys[0] = tys[1] = tys[3] = TY(CT_TXT, 0), tys[2] = TY(CT_INT, 0), nty = 4;
                break;
            case 2:
                sb_printf(&s, "SELECT table_name, column_name, data_type, character_maximum_length, numeric_precision, "
                              "numeric_precision_radix, numeric_scale, udt_name, CASE WHEN column_default IS NULL THEN 0 ELSE 1 "
                              "END FROM information_schema.columns WHERE table_name LIKE 'cat%%'%s ORDER BY table_name, "
                              "ordinal_position", cat_schema(d, "table_schema"));
                tys[0] = tys[1] = tys[2] = tys[7] = TY(CT_TXT, 0);
                tys[3] = tys[4] = tys[5] = tys[6] = tys[8] = TY(CT_INT, 0), nty = 9;
                break;
            case 3:
                sb_printf(&s, "SELECT table_name, constraint_name, constraint_type FROM information_schema.table_constraints "
                              "WHERE table_name LIKE 'cat%%' AND constraint_name NOT LIKE '%%not_null'%s ORDER BY table_name, "
                              "constraint_name", cat_schema(d, "table_schema"));
                tys[0] = tys[1] = tys[2] = TY(CT_TXT, 0), nty = 3;
                break;
            case 4:
                sb_printf(&s, "SELECT table_name, COUNT(*) FROM information_schema.table_constraints WHERE table_name LIKE 'cat%%' "
                              "AND constraint_name LIKE '%%not_null'%s GROUP BY table_name ORDER BY table_name",
                          cat_schema(d, "table_schema"));
                tys[0] = TY(CT_TXT, 0), tys[1] = TY(CT_INT, 0), nty = 2;
                break;
            case 5:
                sb_printf(&s, "SELECT table_name, constraint_name, column_name, ordinal_position, position_in_unique_constraint "
                              "FROM information_schema.key_column_usage WHERE table_name LIKE 'cat%%'%s ORDER BY 1, 2, 4",
                          cat_schema(d, "table_schema"));
                tys[0] = tys[1] = tys[2] = TY(CT_TXT, 0), tys[3] = tys[4] = TY(CT_INT, 0), nty = 5;
                break;
            case 6:
                sb_printf(&s, "SELECT tc.table_name, cc.check_clause FROM information_schema.check_constraints AS cc JOIN "
                              "information_schema.table_constraints AS tc ON tc.constraint_name = cc.constraint_name WHERE "
                              "tc.table_name LIKE 'cat%%' AND cc.constraint_name LIKE '%%not_null'%s ORDER BY 1, 2",
                          cat_schema(d, "tc.table_schema"));
                tys[0] = tys[1] = TY(CT_TXT, 0), nty = 2;
                break;
            case 7:
                sb_printf(&s, "SELECT constraint_name, unique_constraint_name, match_option, update_rule, delete_rule FROM "
                              "information_schema.referential_constraints WHERE constraint_name LIKE 'cat%%'%s ORDER BY 1",
                          cat_schema(d, "constraint_schema"));
                for (int k = 0; k < 5; k++) tys[k] = TY(CT_TXT, 0);
                nty = 5;
                break;
            case 8:
                sb_printf(&s, "SELECT tablename, indexname, indexdef FROM pg_catalog.pg_indexes WHERE tablename LIKE 'cat%%'%s "
                              "ORDER BY 1, 2", cat_schema(d, "schemaname"));
                tys[0] = tys[1] = tys[2] = TY(CT_TXT, 0), nty = 3;
                break;
            case 9:
                sb_printf(&s, "SELECT table_name, check_option FROM information_schema.views WHERE table_name LIKE 'cat%%'%s",
                          cat_schema(d, "table_schema"));
                tys[0] = tys[1] = TY(CT_TXT, 0), nty = 2;
                break;
            case 10: /* N (s96): the relations, in public (PostgreSQL's TOAST tables are pg_toast's) */
                sb_str(&s, "SELECT c.relname, c.relkind, c.relnatts FROM pg_catalog.pg_class AS c JOIN pg_catalog.pg_namespace AS n "
                           "ON n.oid = c.relnamespace WHERE c.relname LIKE 'cat%' AND n.nspname = 'public' ORDER BY 1");
                tys[0] = tys[1] = TY(CT_TXT, 0), tys[2] = TY(CT_INT, 0), nty = 3;
                break;
            case 11: /* the tables' columns (PostgreSQL lists an index's and the system columns too: filtered) */
                sb_str(&s, "SELECT c.relname, a.attname, a.attnum, a.attlen, a.atttypmod, CASE WHEN a.attnotnull THEN 1 ELSE 0 END "
                           "FROM pg_catalog.pg_attribute AS a JOIN pg_catalog.pg_class AS c ON c.oid = a.attrelid WHERE c.relname "
                           "LIKE 'cat_t%' AND c.relkind = 'r' AND a.attnum > 0 AND NOT a.attisdropped ORDER BY 1, 3");
                tys[0] = tys[1] = TY(CT_TXT, 0), tys[2] = tys[3] = tys[4] = tys[5] = TY(CT_INT, 0), nty = 6;
                break;
            default: /* each column's type by name, three catalogs joined by OID */
                sb_str(&s, "SELECT c.relname, a.attname, t.typname FROM pg_catalog.pg_attribute AS a JOIN pg_catalog.pg_type AS t "
                           "ON t.oid = a.atttypid JOIN pg_catalog.pg_class AS c ON c.oid = a.attrelid WHERE c.relname LIKE "
                           "'cat_t%' AND c.relkind = 'r' AND a.attnum > 0 AND NOT a.attisdropped ORDER BY 1, 2");
                tys[0] = tys[1] = tys[2] = TY(CT_TXT, 0), nty = 3;
                break;
            }
            snprintf(sql[d], sizeof sql[d], "%s", s.p ? s.p : "");
            free(s.p);
            if (d == D_MS) cat_upper(sql[d]);
            exec_eng(&g_eng[d], sql[d], true, tys, nty, &out[d]);
        }
        const res *base = &out[D_IMDB];
        for (int d = 1; d < ND; d++) {
            if (!g_eng[d].on || d == D_SQLITE || (!all && d != D_PG)) continue;
            if (all) g_cat_all++;
            else g_cat_pg++;
            const res *o = &out[d];
            const char *why = base->err != o->err ? "one refused it" : base->err ? "both refused it" : base->n != o->n ? "another number of rows" : NULL;
            size_t at = 0;
            for (at = 0; !why && at < base->n; at++)
                if (strcmp(base->rows[at], o->rows[at])) why = "another row";
            if (!why) continue;
            g_mismatches++;
            fprintf(stderr, "MISMATCH seed %u (--catalog, query %d), imagedb against %s: %s\n  imagedb: %s\n  %s: %s\n", seed, qn,
                    DNAME[d], why, sql[D_IMDB], DNAME[d], sql[d]);
            fprintf(stderr, "  imagedb: %s (%zu rows)\n", base->err ? base->msg : "ok", base->n);
            if (!base->err) show_rows(base, at ? at - 1 : 0);
            fprintf(stderr, "  %s: %s (%zu rows)\n", DNAME[d], o->err ? o->msg : "ok", o->n);
            if (!o->err) show_rows(o, at ? at - 1 : 0);
            return -1;
        }
    }
    return 0;
}
/* ---- L, --scram: SCRAM-SHA-256 verifiers against PostgreSQL's, a battery per seed ----------------------------------
 * Two passwords drawn per seed (printable ASCII, 1 to 40 characters). PostgreSQL makes a verifier of the first (CREATE ROLE
 * ora_scram ... PASSWORD, password_encryption scram-sha-256): imagedb parses its text (pg_authid.rolpassword), takes it
 * by CREATE ROLE ... PASSWORD (its catalog then holds those bytes, written back as the same text), and recomputes it from
 * the password with PostgreSQL's salt and iterations: the same StoredKey and ServerKey. imagedb makes a verifier of the
 * second (its own salt): PostgreSQL takes its text as it is, and a login as ora_scram on the socket (SCRAM there: run.sh
 * puts pg_hba's line first) with that password succeeds having used it (PQconnectionUsedPassword) and with a third
 * fails. The battery talks to PostgreSQL alone; the others have no SCRAM verifier to compare */
static unsigned long g_scram_checks, g_scram_logins;

static void draw_pw(char *out, int n)
{
    for (int i = 0; i < n; i++) out[i] = (char)rr(0x20, 0x7e);
    out[n] = 0;
}

static void sql_quote(sb *s, const char *v) /* a string literal, its quotes doubled */
{
    sb_str(s, "'");
    for (const char *p = v; *p; p++) {
        if (*p == '\'') sb_str(s, "''");
        else sb_printf(s, "%c", *p);
    }
    sb_str(s, "'");
}

static int scram_fail(unsigned seed, const char *what, const char *detail)
{
    g_mismatches++;
    fprintf(stderr, "MISMATCH seed %u (--scram): %s%s%s\n", seed, what, detail ? ": " : "", detail ? detail : "");
    return -1;
}

/* PostgreSQL's verifier of ora_scram, its text */
static int pg_verifier(unsigned seed, char *out, size_t cap)
{
    PGresult *r = PQexec(g_eng[D_PG].pg, "SELECT rolpassword FROM pg_authid WHERE rolname = 'ora_scram'");
    int rc = PQresultStatus(r) == PGRES_TUPLES_OK && PQntuples(r) == 1 && !PQgetisnull(r, 0, 0) ? 0 : -1;
    if (!rc) snprintf(out, cap, "%s", PQgetvalue(r, 0, 0));
    PQclear(r);
    return rc ? scram_fail(seed, "pg_authid holds no verifier of ora_scram", PQerrorMessage(g_eng[D_PG].pg)) : 0;
}

static int pg_run(unsigned seed, const char *sql)
{
    PGresult *r = PQexec(g_eng[D_PG].pg, sql);
    int ok = PQresultStatus(r) == PGRES_COMMAND_OK || PQresultStatus(r) == PGRES_TUPLES_OK;
    PQclear(r);
    return ok ? 0 : scram_fail(seed, "PostgreSQL refused a statement", PQerrorMessage(g_eng[D_PG].pg));
}

/* a login as ora_scram with pw on ORACLE_PG's socket: 1 connected having used the password, 0 refused, -1 otherwise */
static int pg_login(const char *pw)
{
    const char *ci = getenv("ORACLE_PG");
    char *err = NULL;
    PQconninfoOption *o = ci ? PQconninfoParse(ci, &err) : NULL;
    if (!o) {
        PQfreemem(err);
        return -1;
    }
    const char *kw[40], *vv[40];
    int n = 0;
    for (PQconninfoOption *x = o; x->keyword && n < 37; x++)
        if (x->val && strcmp(x->keyword, "user") && strcmp(x->keyword, "password")) kw[n] = x->keyword, vv[n++] = x->val;
    kw[n] = "user", vv[n++] = "ora_scram";
    kw[n] = "password", vv[n++] = pw;
    kw[n] = NULL, vv[n] = NULL;
    PGconn *c = PQconnectdbParams(kw, vv, 0);
    int rc = !c ? -1 : PQstatus(c) == CONNECTION_OK ? (PQconnectionUsedPassword(c) ? 1 : -1) : 0;
    PQfinish(c);
    PQconninfoFree(o);
    return rc;
}

/* imagedb's verifier of role name, from its catalog */
static int imdb_verifier(unsigned seed, const char *name, imdb_scram *v)
{
    imdb_role *r = imdb_role_by_name(g_eng[D_IMDB].idb, name);
    imdb_err e = {0};
    if (!r || !r->has_ver || !r->vent.bytes || imdb_scram_decode(r->vent.bytes, r->vent.len, v, &e))
        return scram_fail(seed, "imagedb's catalog holds no verifier of the role", name);
    return 0;
}

static int scram_battery(unsigned seed)
{
    if (!g_eng[D_PG].on || !g_eng[D_IMDB].on) return 0;
    char pw1[41], pw2[41], pw3[42], tpg[512], tim[IMDB_SCRAM_TEXT_MAX + 1], t2[IMDB_SCRAM_TEXT_MAX + 1];
    draw_pw(pw1, (int)rr(1, 40));
    draw_pw(pw2, (int)rr(1, 40));
    snprintf(pw3, sizeof pw3, "%s%c", pw2, (char)rr(0x21, 0x7e)); /* another password: pw2 and one more character */
    sb q = {0};
    sb_str(&q, "CREATE ROLE ora_scram LOGIN PASSWORD ");
    sql_quote(&q, pw1);
    int rc = pg_run(seed, "SET password_encryption = 'scram-sha-256'") || pg_run(seed, "DROP ROLE IF EXISTS ora_scram") ||
             pg_run(seed, q.p) || pg_verifier(seed, tpg, sizeof tpg) ? -1 : 0;
    free(q.p);
    if (rc) return -1;
    /* imagedb reads PostgreSQL's text, writes it back the same, and derives the same keys from the password */
    imdb_scram v, w, c;
    imdb_err e = {0};
    if (imdb_scram_parse(tpg, strlen(tpg), &v, &e)) return scram_fail(seed, "imagedb refuses PostgreSQL's verifier", e.msg);
    if (!imdb_scram_format(&v, t2, sizeof t2) || strcmp(t2, tpg)) return scram_fail(seed, "PostgreSQL's verifier written back another way", t2);
    if (imdb_scram_make(pw1, strlen(pw1), v.iter, v.salt, v.salt_len, &w, &e) || memcmp(w.stored, v.stored, 32) ||
        memcmp(w.server, v.server, 32))
        return scram_fail(seed, "imagedb derives other keys than PostgreSQL's from the same password, salt and iterations", e.msg);
    g_scram_checks += 3;
    res out;
    memset(&out, 0, sizeof out);
    sb q2 = {0};
    sb_printf(&q2, "CREATE ROLE sr PASSWORD '%s'", tpg); /* a verifier's text: base64, '$' and ':' alone */
    exec_eng(&g_eng[D_IMDB], q2.p, false, NULL, 0, &out);
    free(q2.p);
    bool bad = out.err;
    res_clear(&out);
    if (bad) return scram_fail(seed, "imagedb's CREATE ROLE refuses PostgreSQL's verifier", NULL);
    if (imdb_verifier(seed, "sr", &c)) return -1;
    if (memcmp(&c, &v, sizeof c)) return scram_fail(seed, "imagedb's catalog holds another verifier than PostgreSQL's text", tpg);
    /* imagedb makes one; PostgreSQL takes it as it is, and a SCRAM login with the password succeeds */
    sb q3 = {0};
    sb_str(&q3, "CREATE ROLE sm PASSWORD ");
    sql_quote(&q3, pw2);
    memset(&out, 0, sizeof out);
    exec_eng(&g_eng[D_IMDB], q3.p, false, NULL, 0, &out);
    free(q3.p);
    bad = out.err;
    res_clear(&out);
    if (bad) return scram_fail(seed, "imagedb refuses a printable ASCII password", NULL);
    if (imdb_verifier(seed, "sm", &c)) return -1;
    if (!imdb_scram_format(&c, tim, sizeof tim)) return scram_fail(seed, "imagedb's verifier has no text", NULL);
    sb q4 = {0};
    sb_printf(&q4, "ALTER ROLE ora_scram PASSWORD '%s'", tim);
    rc = pg_run(seed, q4.p) || pg_verifier(seed, tpg, sizeof tpg) ? -1 : 0;
    free(q4.p);
    if (rc) return -1;
    if (strcmp(tpg, tim)) return scram_fail(seed, "PostgreSQL holds imagedb's verifier another way", tpg);
    int l1 = pg_login(pw2), l2 = pg_login(pw3);
    if (l1 != 1)
        return scram_fail(seed, l1 == 0 ? "a SCRAM login with imagedb's verifier and its password is refused"
                                        : "the login did not use the password (no pg_hba line making ora_scram's SCRAM: run.sh's)", NULL);
    if (l2 != 0) return scram_fail(seed, "a login with another password is not refused", NULL);
    g_scram_checks += 3;
    g_scram_logins += 2;
    return 0;
}

/* N1e, --privs: table privileges against PostgreSQL, MySQL, MariaDB and SQL Server, a battery per seed (SQLite has no
 * privileges: not asked). Two tables pa (id, a) and pb (id, b), three rows each, drawn per seed; a role orapr1 (a
 * PostgreSQL role; a MySQL and MariaDB user 'orapr1'@'localhost'; a SQL Server login and its user in oracle; an imagedb
 * role); for each table a subset of {SELECT, INSERT, UPDATE, DELETE} granted to it, drawn. Ten statements, in an order
 * drawn, each run as orapr1 after both tables are put back to their rows (so no statement's answer depends on another's):
 * imagedb through a second session on the same handle, enforced, acting as orapr1 (the server's way: src/sql.h);
 * PostgreSQL under SET ROLE on its connection (the same verdicts as a login: pg14-live-checks); SQL Server under
 * EXECUTE AS USER on sa's; MySQL and MariaDB through a second connection as orapr1. Then the grants are drawn again,
 * changed by REVOKE and GRANT while every session stays open (a change applies at the next statement), and the ten run
 * again. Each verdict is answered or refused for a privilege (each engine's words); a refusal for any other reason is a
 * mismatch (the battery's statements never fail otherwise). Answers compared as rows or as counts changed, and after
 * every write, refused or not, both tables' rows read by the administrator. imagedb is also held to PostgreSQL 14's
 * rules over the drawn grants (the model: SELECT on every table read; a write's privilege on its target; SELECT on it
 * too once a WHERE reads it), so a run without a server still checks something. Only forms every engine spells alike
 * and where imagedb is no stricter than PostgreSQL by design: no CTE, CASE or COALESCE over a subquery, UPDATE ... FROM,
 * DELETE ... USING, ON CONFLICT, RETURNING, view or sequence (docs/n1-design.md §8e's deviations) */
static unsigned long g_pv_compared, g_pv_stmts, g_pv_all_refused, g_pv_all_answered, g_pv_model, g_pv_states;

enum { PV_S = 1, PV_I = 2, PV_U = 4, PV_D = 8 }; /* a privilege's bit; a table's grants a mask of them */
enum { PV_ANSWERED, PV_DENIED, PV_OTHER };     /* a verdict's class */
#define PV_PW_MY "orapr1-Pw-9x"                 /* orapr1's password in MySQL and MariaDB (the socket: any plugin's) */
#define PV_PW_MS "Orapr1-pw-9x!"                /* its login's in SQL Server (CHECK_POLICY = OFF: no rule asked) */
#define PV_NQ 10

static const struct {
    const char *sql; /* statement 4 is written by pv_phase with its drawn key (a literal format) */
    bool rows, write;
    int nty;
    uint8_t need[2]; /* PostgreSQL 14's needs on pa, on pb (pg14-live-checks cases 2-5; 1e for IN) */
} PVQ[PV_NQ] = {
    {"SELECT * FROM pa ORDER BY id", true, false, 2, {PV_S, 0}},
    {"SELECT COUNT(*) FROM pb", true, false, 1, {0, PV_S}},
    {"SELECT pa.id FROM pa JOIN pb ON pa.id = pb.id ORDER BY 1", true, false, 1, {PV_S, PV_S}},
    {"SELECT id FROM pa WHERE id IN (SELECT id FROM pb) ORDER BY 1", true, false, 1, {PV_S, PV_S}},
    {"INSERT INTO pa VALUES (%d, %d)", false, true, 0, {PV_I, 0}},
    {"UPDATE pa SET a = 0", false, true, 0, {PV_U, 0}},              /* no WHERE: UPDATE alone (case 2) */
    {"UPDATE pa SET a = 5 WHERE id = 1", false, true, 0, {PV_U | PV_S, 0}},
    {"DELETE FROM pb WHERE id = 2", false, true, 0, {0, PV_D | PV_S}},
    {"DELETE FROM pb", false, true, 0, {0, PV_D}},                   /* no WHERE: DELETE alone (case 3) */
    {"INSERT INTO pa SELECT id + 100, b FROM pb", false, true, 0, {PV_I, PV_S}},
};

static struct {
    eng ie;                /* imagedb's enforced session, acting as orapr1 */
    eng adm[ND];           /* MySQL's and MariaDB's user management: root (MySQL's: the oracle's own connection) */
    eng ue[ND];            /* MySQL's and MariaDB's connections as orapr1 */
    MYSQL *ma_root;        /* MariaDB's root connection, this battery's own (the oracle's user lacks GRANT OPTION) */
    char mydb[ND][64];     /* the database ORACLE_MYSQL and ORACLE_MARIADB name ("oracle") */
    int a[3], pbid[3], b[3];
    int ins;               /* the INSERT's key: 4-9, never a held one */
    uint32_t ie_rows_ok;   /* the role session's SELECTs imagedb answered this seed (the cross-check assert's ground) */
    char why[320];
} g_pv;

static bool pv_on(int d) { return g_eng[d].on && d != D_SQLITE; }

static int pv_fail(unsigned seed, const char *what, const char *detail)
{
    g_mismatches++;
    fprintf(stderr, "MISMATCH seed %u (--privs): %s%s%s\n", seed, what, detail ? ": " : "", detail ? detail : "");
    return -1;
}

/* the battery's own setup statement on engine e (an administrator's): a refusal is a mismatch, never the run's end */
static int pv_must(unsigned seed, eng *e, const char *sql)
{
    res r;
    memset(&r, 0, sizeof r);
    exec_eng(e, sql, false, NULL, 0, &r);
    int rc = 0;
    if (r.err) {
        g_mismatches++;
        fprintf(stderr, "MISMATCH seed %u (--privs), %s refused the battery's own statement: %s\n  %s\n", seed, DNAME[e->d],
                r.msg, sql);
        rc = -1;
    }
    res_clear(&r);
    return rc;
}

static void pv_quiet(eng *e, const char *sql) /* cleanup: a refusal ignored (the next seed's setup drops again) */
{
    res r;
    memset(&r, 0, sizeof r);
    exec_eng(e, sql, false, NULL, 0, &r);
    res_clear(&r);
}

/* ORACLE_MYSQL's or ORACLE_MARIADB's socket and database; a connection on it as user (pass "" for none), its database
 * the oracle's when with_db, CLIENT_FOUND_ROWS as the oracle's (an UPDATE's count its matched rows, as the others') */
static MYSQL *pv_my_connect(int d, const char *user, const char *pass, bool with_db, char *why, size_t n)
{
    const char *ci = getenv(d == D_MY ? "ORACLE_MYSQL" : "ORACLE_MARIADB");
    char sock[400] = "", u[64] = "", p[64] = "", db[64] = "";
    if (!ci || sscanf(ci, "%399s %63s %63s %63s", sock, u, p, db) < 4) {
        snprintf(why, n, "%s's connection string is not set", DNAME[d]);
        return NULL;
    }
    snprintf(g_pv.mydb[d], sizeof g_pv.mydb[d], "%s", db);
    MYSQL *m = mysql_init(NULL);
    if (!m) {
        snprintf(why, n, "mysql_init failed");
        return NULL;
    }
    mysql_options(m, MYSQL_SET_CHARSET_NAME, "utf8mb4");
    if (!mysql_real_connect(m, NULL, user, pass, with_db ? db : NULL, 0, sock, CLIENT_FOUND_ROWS)) {
        snprintf(why, n, "%s as %s: %s", DNAME[d], user, mysql_error(m));
        mysql_close(m);
        return NULL;
    }
    return m;
}

/* a mask's privileges as a list ("SELECT, UPDATE"); "" for none */
static void pv_list(char *out, size_t cap, int m)
{
    static const char *const P[4] = {"SELECT", "INSERT", "UPDATE", "DELETE"};
    size_t k = 0;
    out[0] = 0;
    for (int i = 0; i < 4; i++)
        if (m & (1 << i)) k += (size_t)snprintf(out + k, k < cap ? cap - k : 0, "%s%s", k ? ", " : "", P[i]);
}

/* GRANT (or REVOKE) mask on table tab to (from) orapr1, in engine d's spelling */
static int pv_grant(unsigned seed, int d, bool grant, int m, const char *tab)
{
    /* the battery's own check (IMDB_ORACLE_PRIVS_LIE=pg|mysql|mariadb|mssql|imagedb): that engine granted SELECT on pa
     * too, so where the draw withheld it every statement reading pa must be a mismatch against that engine */
    const char *lie = getenv("IMDB_ORACLE_PRIVS_LIE");
    if (grant && lie && !strcmp(lie, DNAME[d]) && !strcmp(tab, "pa")) m |= PV_S;
    if (!m) return 0;
    char pl[64], sql[256];
    pv_list(pl, sizeof pl, m);
    if (d == D_MY || d == D_MA)
        snprintf(sql, sizeof sql, "%s %s ON %s.%s %s 'orapr1'@'localhost'", grant ? "GRANT" : "REVOKE", pl, g_pv.mydb[d], tab,
                 grant ? "TO" : "FROM");
    else snprintf(sql, sizeof sql, "%s %s ON %s %s orapr1", grant ? "GRANT" : "REVOKE", pl, tab, grant ? "TO" : "FROM");
    return pv_must(seed, d == D_MY || d == D_MA ? &g_pv.adm[d] : &g_eng[d], sql);
}

/* every asked engine's tables, user or role, and its grants of {pa, pb}: g[2] */
static int pv_setup(unsigned seed, const int g[2])
{
    static const char *const CT[ND][2] = {
        {"CREATE TABLE pa (id INT64 PRIMARY KEY, a INT64)", "CREATE TABLE pb (id INT64 PRIMARY KEY, b INT64)"},
        {NULL, NULL},
        {"CREATE TABLE pa (id BIGINT PRIMARY KEY, a BIGINT)", "CREATE TABLE pb (id BIGINT PRIMARY KEY, b BIGINT)"},
        {"CREATE TABLE pa (id BIGINT PRIMARY KEY, a BIGINT)", "CREATE TABLE pb (id BIGINT PRIMARY KEY, b BIGINT)"},
        {"CREATE TABLE pa (id BIGINT PRIMARY KEY, a BIGINT)", "CREATE TABLE pb (id BIGINT PRIMARY KEY, b BIGINT)"},
        {"CREATE TABLE pa (id BIGINT NOT NULL PRIMARY KEY, a BIGINT)", "CREATE TABLE pb (id BIGINT NOT NULL PRIMARY KEY, b BIGINT)"}};
    for (int d = 0; d < ND; d++) {
        if (!pv_on(d)) continue;
        eng *e = &g_eng[d];
        int rc = 0;
        switch (d) {
        case D_IMDB: /* a fresh directory a seed (reset_all): nothing of a seed before it */
            rc = pv_must(seed, e, CT[d][0]) || pv_must(seed, e, CT[d][1]) || pv_must(seed, e, "CREATE ROLE orapr1");
            break;
        case D_PG: /* the tables first: a role holding a grant on one is not dropped */
            rc = pv_must(seed, e, "DROP TABLE IF EXISTS pa") || pv_must(seed, e, "DROP TABLE IF EXISTS pb") ||
                 pv_must(seed, e, "DROP ROLE IF EXISTS orapr1") || pv_must(seed, e, CT[d][0]) || pv_must(seed, e, CT[d][1]) ||
                 pv_must(seed, e, "CREATE ROLE orapr1");
            break;
        case D_MY:
        case D_MA: { /* the user first: MySQL keeps a table's grants after its DROP TABLE, DROP USER takes them all. pz: a
                      * table no statement reads, its SELECT granted so orapr1 may connect to the database whatever the
                      * draw (a user holding nothing in it is refused at the connect: 1044) */
            char cu[160], gz[200];
            snprintf(cu, sizeof cu, "CREATE USER 'orapr1'@'localhost' IDENTIFIED BY '%s'", PV_PW_MY);
            snprintf(gz, sizeof gz, "GRANT SELECT ON %s.pz TO 'orapr1'@'localhost'", g_pv.mydb[d]);
            eng *a = &g_pv.adm[d];
            rc = pv_must(seed, a, "DROP USER IF EXISTS 'orapr1'@'localhost'") || pv_must(seed, e, "DROP TABLE IF EXISTS pa") ||
                 pv_must(seed, e, "DROP TABLE IF EXISTS pb") || pv_must(seed, e, "DROP TABLE IF EXISTS pz") ||
                 pv_must(seed, e, CT[d][0]) || pv_must(seed, e, CT[d][1]) ||
                 pv_must(seed, e, "CREATE TABLE pz (id BIGINT PRIMARY KEY)") || pv_must(seed, a, cu) || pv_must(seed, a, gz);
            break;
        }
        case D_MS: { /* the tables take their permissions with them; then the user, then its login */
            char cl[200];
            snprintf(cl, sizeof cl, "CREATE LOGIN orapr1 WITH PASSWORD = '%s', CHECK_POLICY = OFF", PV_PW_MS);
            rc = pv_must(seed, e, "DROP TABLE IF EXISTS pa") || pv_must(seed, e, "DROP TABLE IF EXISTS pb") ||
                 pv_must(seed, e, "DROP USER IF EXISTS orapr1") ||
                 pv_must(seed, e, "IF SUSER_ID('orapr1') IS NOT NULL DROP LOGIN orapr1") || pv_must(seed, e, CT[d][0]) ||
                 pv_must(seed, e, CT[d][1]) || pv_must(seed, e, cl) || pv_must(seed, e, "CREATE USER orapr1 FOR LOGIN orapr1");
            break;
        }
        }
        if (rc || pv_grant(seed, d, true, g[0], "pa") || pv_grant(seed, d, true, g[1], "pb")) return -1;
    }
    return 0;
}

/* the grants moved from old[] to now[] on every engine: what is held and no longer drawn revoked (MySQL refuses a REVOKE
 * of a privilege not held: 1147), what is drawn and not held granted */
static int pv_regrant(unsigned seed, const int old[2], const int now[2])
{
    static const char *const T[2] = {"pa", "pb"};
    for (int d = 0; d < ND; d++) {
        if (!pv_on(d)) continue;
        for (int t = 0; t < 2; t++)
            if (pv_grant(seed, d, false, old[t] & ~now[t], T[t]) || pv_grant(seed, d, true, now[t] & ~old[t], T[t])) return -1;
    }
    return 0;
}

/* both tables put back to the seed's rows, by the administrator, on every asked engine */
static int pv_restore(unsigned seed)
{
    char ia[160], ib[160];
    snprintf(ia, sizeof ia, "INSERT INTO pa VALUES (1, %d), (2, %d), (3, %d)", g_pv.a[0], g_pv.a[1], g_pv.a[2]);
    snprintf(ib, sizeof ib, "INSERT INTO pb VALUES (%d, %d), (%d, %d), (%d, %d)", g_pv.pbid[0], g_pv.b[0], g_pv.pbid[1],
             g_pv.b[1], g_pv.pbid[2], g_pv.b[2]);
    for (int d = 0; d < ND; d++) {
        if (!pv_on(d)) continue;
        eng *e = &g_eng[d];
        if (pv_must(seed, e, "DELETE FROM pa") || pv_must(seed, e, "DELETE FROM pb") || pv_must(seed, e, ia) ||
            pv_must(seed, e, ib))
            return -1;
    }
    return 0;
}

/* orapr1's run of sql on engine d. PostgreSQL and SQL Server take the role on the administrator's connection and give it
 * back whatever the statement did: -1 when giving it back fails (every later statement would run as orapr1, the next
 * seed's reset_all's must() among them). A role not taken leaves r refused with words no class takes: a mismatch */
static int pv_as(int d, const char *sql, bool rows, const int *ty, int nty, res *r)
{
    if (d == D_IMDB) {
        exec_eng(&g_pv.ie, sql, rows, ty, nty, r);
        g_pv.ie_rows_ok += rows && !r->err; /* a SELECT answered: the cross-check had a statement to check */
        return 0;
    }
    if (d == D_MY || d == D_MA) {
        exec_eng(&g_pv.ue[d], sql, rows, ty, nty, r);
        return 0;
    }
    eng *e = &g_eng[d];
    res w;
    memset(&w, 0, sizeof w);
    exec_eng(e, d == D_PG ? "SET ROLE orapr1" : "EXECUTE AS USER = 'orapr1'", false, NULL, 0, &w);
    if (w.err) {
        res_clear(r);
        res_fail(r, "(the battery could not act as orapr1: %.200s)", w.msg);
        res_clear(&w);
        return 0;
    }
    exec_eng(e, sql, rows, ty, nty, r);
    exec_eng(e, d == D_PG ? "RESET ROLE" : "REVERT", false, NULL, 0, &w);
    int rc = w.err ? -1 : 0;
    if (rc) snprintf(g_pv.why, sizeof g_pv.why, "%s: %s", d == D_PG ? "RESET ROLE" : "REVERT", w.msg);
    res_clear(&w);
    return rc;
}

/* a verdict's class by each engine's words: a privilege's refusal (PostgreSQL 42501 "permission denied for table";
 * MySQL's and MariaDB's 1142 "... command denied to user ... for table" and 1143 "... for column"; SQL Server's 229 "The
 * ... permission was denied on the object"; imagedb's IMDB_ERR_PRIVILEGE of Gates B and C "permission denied for table":
 * its Gate A's "permission denied: ..." is another, a setup fault, never agreement) */
static int pv_class(int d, const res *r)
{
    if (!r->err) return PV_ANSWERED;
    const char *m = r->msg;
    switch (d) {
    case D_IMDB:
    case D_PG: return strstr(m, "permission denied for table ") ? PV_DENIED : PV_OTHER;
    case D_MY:
    case D_MA: return strstr(m, " command denied to user ") ? PV_DENIED : PV_OTHER;
    case D_MS: return strstr(m, " permission was denied on the object ") ? PV_DENIED : PV_OTHER;
    }
    return PV_OTHER;
}

static const char *const PV_CLASS[3] = {"answered", "refused for a privilege", "refused for another reason"};

static void pv_report(unsigned seed, int phase, int k, int d, const char *why, const char *sql, const int g[2], const res *base,
                      const res *o, size_t at)
{
    char ga[64], gb[64];
    pv_list(ga, sizeof ga, g[0]);
    pv_list(gb, sizeof gb, g[1]);
    g_mismatches++;
    fprintf(stderr, "MISMATCH seed %u (--privs, phase %d, statement %d), imagedb against %s: %s\n  %s\n  orapr1 holds pa {%s}, "
                    "pb {%s}\n", seed, phase, k, d < 0 ? "the model (PostgreSQL 14's rules)" : DNAME[d], why, sql, ga, gb);
    fprintf(stderr, "  imagedb: %s (%zu rows, %lld changed)\n", base->err ? base->msg : "ok", base->n, base->affected);
    if (!base->err) show_rows(base, at);
    if (!o) return;
    fprintf(stderr, "  %s: %s (%zu rows, %lld changed)\n", DNAME[d], o->err ? o->msg : "ok", o->n, o->affected);
    if (!o->err) show_rows(o, at);
}

/* both tables' rows read by the administrator on every asked engine, against imagedb's */
static int pv_states(unsigned seed, int phase, int k, const char *sql, const int g[2])
{
    static const char *const Q[2] = {"SELECT id, a FROM pa ORDER BY id", "SELECT id, b FROM pb ORDER BY id"};
    static res st[ND];
    const int ty[2] = {TY(CT_INT, 0), TY(CT_INT, 0)};
    for (int t = 0; t < 2; t++) {
        for (int d = 0; d < ND; d++)
            if (pv_on(d)) exec_eng(&g_eng[d], Q[t], true, ty, 2, &st[d]);
        const res *base = &st[D_IMDB];
        for (int d = 1; d < ND; d++) {
            if (!pv_on(d)) continue;
            g_pv_states++;
            const res *o = &st[d];
            const char *why = base->err || o->err ? "a table's state not read" : base->n != o->n ? "another number of rows in a table's state" : NULL;
            size_t at = 0;
            for (; !why && at < base->n; at++)
                if (strcmp(base->rows[at], o->rows[at])) why = "another row in a table's state";
            if (!why) continue;
            char w[160];
            snprintf(w, sizeof w, "%s (%s, after the statement)", why, Q[t]);
            pv_report(seed, phase, k, d, w, sql, g, base, o, at ? at - 1 : 0);
            return -1;
        }
    }
    return 0;
}

/* the ten statements, in an order drawn, as orapr1 holding g[]: each against the model and every asked engine */
static int pv_phase(unsigned seed, int phase, const int g[2])
{
    int ord[PV_NQ];
    for (int i = 0; i < PV_NQ; i++) ord[i] = i;
    for (int i = PV_NQ - 1; i > 0; i--) { /* Fisher-Yates over the seed's draws */
        int j = (int)rr(0, i), t = ord[i];
        ord[i] = ord[j], ord[j] = t;
    }
    static res out[ND];
    const int ty[2] = {TY(CT_INT, 0), TY(CT_INT, 0)};
    for (int i = 0; i < PV_NQ; i++) {
        int k = ord[i];
        char sql[160];
        if (k == 4) snprintf(sql, sizeof sql, "INSERT INTO pa VALUES (%d, %d)", g_pv.ins, g_pv.ins); /* (a literal format: -Wformat=2) */
        else snprintf(sql, sizeof sql, "%s", PVQ[k].sql);
        if (pv_restore(seed)) return -1;
        for (int d = 0; d < ND; d++) {
            if (!pv_on(d)) continue;
            if (pv_as(d, sql, PVQ[k].rows, ty, PVQ[k].nty, &out[d]))
                return pv_fail(seed, "giving orapr1's role back failed: the connection still acts as it", g_pv.why);
        }
        g_pv_stmts++;
        const res *base = &out[D_IMDB];
        int cb = pv_class(D_IMDB, base);
        bool want = (g[0] & PVQ[k].need[0]) == PVQ[k].need[0] && (g[1] & PVQ[k].need[1]) == PVQ[k].need[1];
        g_pv_model++;
        if (cb != (want ? PV_ANSWERED : PV_DENIED)) {
            char w[160];
            snprintf(w, sizeof w, "imagedb %s, the model %s", PV_CLASS[cb], PV_CLASS[want ? PV_ANSWERED : PV_DENIED]);
            pv_report(seed, phase, k, -1, w, sql, g, base, NULL, 0);
            return -1;
        }
        for (int d = 1; d < ND; d++) {
            if (!pv_on(d)) continue;
            g_pv_compared++;
            const res *o = &out[d];
            int co = pv_class(d, o);
            const char *why = NULL;
            char w[160];
            size_t at = 0;
            if (co != cb) {
                snprintf(w, sizeof w, "imagedb %s, %s %s", PV_CLASS[cb], DNAME[d], PV_CLASS[co]);
                why = w;
            } else if (cb == PV_ANSWERED && !PVQ[k].rows && base->affected >= 0 && o->affected >= 0 && base->affected != o->affected)
                why = "another count of rows changed";
            else if (cb == PV_ANSWERED && PVQ[k].rows) {
                if (base->n != o->n) why = "another number of rows";
                for (; !why && at < base->n; at++)
                    if (strcmp(base->rows[at], o->rows[at])) why = "another row";
            }
            if (!why) continue;
            pv_report(seed, phase, k, d, why, sql, g, base, o, at ? at - 1 : 0);
            return -1;
        }
        if (cb == PV_ANSWERED) g_pv_all_answered++;
        else g_pv_all_refused++;
        if (PVQ[k].write && pv_states(seed, phase, k, sql, g)) return -1;
    }
    return 0;
}

/* the battery's own objects dropped on the servers (imagedb's directory goes with the seed) */
static void pv_cleanup(void)
{
    for (int d = 0; d < ND; d++) {
        if (!pv_on(d) || d == D_IMDB) continue;
        eng *e = &g_eng[d];
        if (d == D_PG) {
            pv_quiet(e, "DROP TABLE IF EXISTS pa");
            pv_quiet(e, "DROP TABLE IF EXISTS pb");
            pv_quiet(e, "DROP ROLE IF EXISTS orapr1");
        } else if (d == D_MS) {
            pv_quiet(e, "DROP TABLE IF EXISTS pa");
            pv_quiet(e, "DROP TABLE IF EXISTS pb");
            pv_quiet(e, "DROP USER IF EXISTS orapr1");
            pv_quiet(e, "IF SUSER_ID('orapr1') IS NOT NULL DROP LOGIN orapr1");
        } else {
            if (g_pv.adm[d].my) pv_quiet(&g_pv.adm[d], "DROP USER IF EXISTS 'orapr1'@'localhost'");
            pv_quiet(e, "DROP TABLE IF EXISTS pa");
            pv_quiet(e, "DROP TABLE IF EXISTS pb");
            pv_quiet(e, "DROP TABLE IF EXISTS pz");
        }
    }
}

static int privs_battery(unsigned seed)
{
    memset(&g_pv, 0, sizeof g_pv);
    int g[2], g2[2]; /* each draw its own statement: an initializer list's order is unspecified (C11 6.7.9p23) */
    g[0] = (int)rr(0, 15);
    g[1] = (int)rr(0, 15);
    for (int i = 0; i < 3; i++) g_pv.a[i] = (int)rr(0, 99), g_pv.b[i] = (int)rr(0, 99);
    for (int i = 0, have = 0; i < 3; i++) { /* pb's keys: three of 1-5, ascending (some of pa's, maybe none) */
        int v;
        do v = (int)rr(1, 5);
        while (have & (1 << v));
        have |= 1 << v;
        g_pv.pbid[i] = v;
    }
    for (int i = 1; i < 3; i++)
        for (int j = i; j > 0 && g_pv.pbid[j - 1] > g_pv.pbid[j]; j--) {
            int t = g_pv.pbid[j];
            g_pv.pbid[j] = g_pv.pbid[j - 1], g_pv.pbid[j - 1] = t;
        }
    g_pv.ins = (int)rr(4, 9);
    g2[0] = (int)rr(0, 15), g2[1] = (int)rr(0, 15); /* drawn now: the draws the same whatever fails below */
    int rc = -1;
    /* MySQL's administrator is the oracle's connection (root); MariaDB's a root connection of its own */
    for (int d = D_MY; d <= D_MA; d++) {
        if (!pv_on(d)) continue;
        memset(&g_pv.adm[d], 0, sizeof g_pv.adm[d]);
        g_pv.adm[d].d = d, g_pv.adm[d].on = true;
        if (d == D_MY) { /* (connect_all checked ORACLE_MYSQL; its database's name read again for the GRANTs) */
            g_pv.adm[d].my = g_eng[d].my;
            const char *ci = getenv("ORACLE_MYSQL");
            char s[400], u[64], p[64];
            if (!ci || sscanf(ci, "%399s %63s %63s %63s", s, u, p, g_pv.mydb[d]) < 4) {
                pv_fail(seed, "ORACLE_MYSQL is not set", NULL);
                goto out;
            }
        } else {
            g_pv.ma_root = pv_my_connect(d, "root", "", false, g_pv.why, sizeof g_pv.why);
            if (!g_pv.ma_root) {
                pv_fail(seed, "MariaDB's root on the socket (run.sh: MARIADB_ALLOW_EMPTY_ROOT_PASSWORD)", g_pv.why);
                goto out;
            }
            g_pv.adm[d].my = g_pv.ma_root;
        }
    }
    if (pv_setup(seed, g)) goto out;
    /* imagedb: a second session on the oracle's handle, acting as orapr1, enforced (the server's way). cross_check before
     * enforce: SET cross_check is a superuser's (set_open), so the field is set as the admin session's SET sets it */
    {
        imdb_role *r = imdb_role_by_name(g_eng[D_IMDB].idb, "orapr1");
        if (!r) {
            pv_fail(seed, "imagedb's catalog holds no role orapr1 after its CREATE ROLE", NULL);
            goto out;
        }
        uint32_t rid = r->id; /* (the pointer is the catalog's: not kept past a statement) */
        eng *ie = &g_pv.ie;
        memset(ie, 0, sizeof *ie);
        g_pv.ie_rows_ok = 0;
        ie->d = D_IMDB, ie->on = true, ie->idb = g_eng[D_IMDB].idb;
        imdb_session_init(&ie->ses, ie->idb);
        ie->ses_open = true;
        ie->ses.cross_check = true;
        ie->ses.role = rid;
        ie->ses.enforce = true;
    }
    /* MySQL and MariaDB: a connection as orapr1, the oracle's session SETs on it */
    for (int d = D_MY; d <= D_MA; d++) {
        if (!pv_on(d)) continue;
        eng *ue = &g_pv.ue[d];
        memset(ue, 0, sizeof *ue);
        ue->d = d, ue->on = true;
        ue->my = pv_my_connect(d, "orapr1", PV_PW_MY, true, g_pv.why, sizeof g_pv.why);
        if (!ue->my) {
            pv_fail(seed, "orapr1's connection refused", g_pv.why);
            goto out;
        }
        for (int i = 0; my_set_sql(d, i); i++)
            if (*my_set_sql(d, i) && pv_must(seed, ue, my_set_sql(d, i))) goto out;
    }
    if (pv_phase(seed, 1, g) || pv_regrant(seed, g, g2) || pv_phase(seed, 2, g2)) goto out;
    /* the role's session ran cross-checked (its field set above, never its SET): a battery whose session lost the flag
     * would pass on one plan alone (N1e stage two's demoted_reset once cleared it; su_note keeps a harness's field) */
    if (g_pv.ie_rows_ok && !g_pv.ie.ses.cross_checks_run) { /* (a seed whose role was granted no SELECT: nothing to check) */
        pv_fail(seed, "imagedb's role session ran no cross-check: its statements were answered by one plan alone", NULL);
        goto out;
    }
    pv_cleanup();
    rc = 0;
out:
    if (g_pv.ie.ses_open) imdb_session_close(&g_pv.ie.ses), g_pv.ie.ses_open = false;
    for (int d = D_MY; d <= D_MA; d++)
        if (g_pv.ue[d].my) mysql_close(g_pv.ue[d].my), g_pv.ue[d].my = NULL;
    if (g_pv.ma_root) mysql_close(g_pv.ma_root), g_pv.ma_root = NULL;
    g_pv.adm[D_MY].my = g_pv.adm[D_MA].my = NULL; /* (MySQL's is the oracle's own: never closed here) */
    return rc;
}

int main(int argc, char **argv)
{
    setlocale(LC_ALL, "C.UTF-8"); /* the ODBC driver's client code page: UTF-8 */
    /* 2b-2b: every imagedb sort in runs of this many (the tables here stay under one run of 512), so the merges and the
     * permutation answer against the five engines too */
    if (getenv("IMDB_ORACLE_SORT_RUN")) imdb_sql_set_sort_run((size_t)atoi(getenv("IMDB_ORACLE_SORT_RUN")));
    /* topk: ORDER BY ... LIMIT through the selection (0 its rule, a quarter of the rows or fewer; 2 whenever a LIMIT cuts
     * the rows; 1 never), so the five engines check the rows it keeps: cross_check runs both plans through one sort */
    if (getenv("IMDB_ORACLE_TOPK")) imdb_sql_set_sort_topk(atoi(getenv("IMDB_ORACLE_TOPK")));
    if (getenv("IMDB_ORACLE_JOIN_PROJECT")) imdb_sql_set_join_project(true); /* N slice 2a */
    unsigned lo = 1, hi = 20;
    int steps = 80;
    bool keep_going = false, ping = false;
    const char *engines = "imagedb,sqlite";
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--engines") && i + 1 < argc) engines = argv[++i];
        else if (!strcmp(argv[i], "--seeds") && i + 1 < argc) {
            if (sscanf(argv[++i], "%u-%u", &lo, &hi) != 2) hi = lo = (unsigned)atoi(argv[i]);
        } else if (!strcmp(argv[i], "--steps") && i + 1 < argc) steps = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--dir") && i + 1 < argc) snprintf(g_root, sizeof g_root, "%s", argv[++i]);
        else if (!strcmp(argv[i], "--keep-going")) keep_going = true;
        else if (!strcmp(argv[i], "--no-expr")) g_expr = false;
        else if (!strcmp(argv[i], "--no-fns")) g_fns = false;
        else if (!strcmp(argv[i], "--no-views")) g_views = false; /* P2 S7 */
        else if (!strcmp(argv[i], "--no-chain")) g_chain = false; /* N (s91) */
        else if (!strcmp(argv[i], "--chain-wide")) g_chain_wide = true; /* N slice 2a */
        else if (!strcmp(argv[i], "--ckey")) g_ckey = true; /* P2 F4 */
        else if (!strcmp(argv[i], "--alter")) g_alter = true; /* P2 F1 */
        else if (!strcmp(argv[i], "--defaults")) g_defaults = true; /* F2a */
        else if (!strcmp(argv[i], "--checks")) g_checks = true; /* F2b-1 */
        else if (!strcmp(argv[i], "--generated")) g_gen = true; /* F2c */
        else if (!strcmp(argv[i], "--fk")) g_fk = true; /* F2b-2 */
        else if (!strcmp(argv[i], "--bytes")) g_bytes = true; /* F3d */
        else if (!strcmp(argv[i], "--dec38")) g_dec38 = true; /* F3e */
        else if (!strcmp(argv[i], "--interval")) g_iv = true; /* F3f */
        else if (!strcmp(argv[i], "--enum")) g_en = true; /* F3g */
        else if (!strcmp(argv[i], "--keyless")) g_kl = true; /* format 2 (f2probe) */
        else if (!strcmp(argv[i], "--charn")) g_cn = true; /* format 2, slice 5 */
        else if (!strcmp(argv[i], "--catalog")) g_cat = true; /* E4 */
        else if (!strcmp(argv[i], "--scram")) g_scram = true; /* L */
        else if (!strcmp(argv[i], "--privs")) g_privs = true; /* N1e */
        else if (!strcmp(argv[i], "--tz")) g_tz = true; /* P2: time zones */
        else if (!strcmp(argv[i], "--date")) g_dt = 1; /* F3b */
        else if (!strcmp(argv[i], "--time")) g_dt = 2;
        else if (!strcmp(argv[i], "--no-view-audit")) g_view_audit = false; /* P2 S7b */
        else if (!strcmp(argv[i], "--audit") && i + 1 < argc) snprintf(g_audit_bin, sizeof g_audit_bin, "%s", argv[++i]);
        else if (!strcmp(argv[i], "--ping")) ping = true; /* connect to every engine named, then stop (run.sh waits on it) */
        else if (!strcmp(argv[i], "-v")) g_verbose = true;
        else {
            fprintf(stderr, "usage: oracle [--engines LIST] [--seeds A-B] [--steps N] [--dir DIR] [--keep-going] [--no-expr] [--no-fns] [--no-views] [--ckey] [--alter] [--defaults] [--checks] [--keyless] [--ping] [-v]\n");
            return 2;
        }
    }
    if (g_kl || g_cn) setenv("IMDB_FORMAT2_TESTS", "1", 1); /* format 2 (f2probe): imdb_upgrade behind its tests' switch */
    if (g_defaults && g_alter) {
        fprintf(stderr, "oracle: --defaults gives t's CREATE TABLE DEFAULTs, --alter makes t by ALTERs: one of them\n");
        return 2;
    }
    if (g_tz && g_dt) {
        fprintf(stderr, "oracle: --tz and --date or --time each type t.ts: one of them\n");
        return 2;
    }
    char list[256];
    snprintf(list, sizeof list, "%s", engines);
    for (char *tok = strtok(list, ","); tok; tok = strtok(NULL, ",")) {
        int d = 0;
        while (d < ND && strcmp(DNAME[d], tok)) d++;
        if (d == ND) {
            fprintf(stderr, "oracle: no engine named %s\n", tok);
            return 2;
        }
        g_eng[d].on = true;
    }
    g_eng[D_IMDB].on = true; /* the engine under test */
    mkdir(g_root, 0755);
    connect_all();
    if (ping) return 0;
    unsigned failed = 0;
    for (unsigned s = lo; s <= hi; s++) {
        int rs = run_seed(s, steps);
        if (!rs && g_view_audit) rs = seed_audit(s); /* P2 S7b */
        if (rs) {
            failed++;
            if (!keep_going) break;
        } else if (g_verbose) fprintf(stderr, "seed %u: agreed\n", s);
    }
    for (int d = 0; d < ND; d++) { /* imagedb's directory of the last seed is kept when it failed */
        eng *e = &g_eng[d];
        if (!e->on) continue;
        if (e->ses_open) imdb_session_close(&e->ses);
        if (e->idb) imdb_close(e->idb);
        if (d == D_IMDB && !failed && e->dir[0]) nftw(e->dir, rm_entry, 16, FTW_DEPTH | FTW_PHYS);
        if (e->lite) sqlite3_close(e->lite);
        if (e->pg) PQfinish(e->pg);
        if (e->my) mysql_close(e->my);
        if (e->dbc) SQLDisconnect(e->dbc), SQLFreeHandle(SQL_HANDLE_DBC, e->dbc);
        if (e->env) SQLFreeHandle(SQL_HANDLE_ENV, e->env);
    }
    g_mismatches += g_explain_bad; /* P1 Q1: an EXPLAIN that disagrees with its run is a mismatch */
    g_mismatches += g_describe_bad; /* N2a: a describe that disagrees with its run */
    printf("oracle: seeds %u-%u, %ld comparisons, %ld mismatches (", lo, hi, g_compared, g_mismatches);
    for (int d = 1, first = 1; d < ND; d++)
        if (g_eng[d].on) printf("%s%s", first ? "" : ", ", DNAME[d]), first = 0;
    printf(")\n");
    printf("oracle: %ld refusals excused%s as the dialects compute them (a zero divisor: NULL in MySQL, MariaDB and "
           "SQLite; an INT64 overflow: REAL in SQLite; INT64 past 2^53 in FLOAT64: rounded by all; MySQL's INT64_MIN DIV n; SQL Server's INT64_MIN %% -1); %ld both refused "
           "for another reason\n", g_excused, g_eng[D_PG].on ? "" : " (UNGUARDED: PostgreSQL was not run)", g_class_diff);
    printf("oracle: DROP TABLE u made again %ld times on every engine\n", g_drops);
    printf("oracle: %llu joins ran projected (IMDB_ORACLE_JOIN_PROJECT: %s)\n", (unsigned long long)imdb_sql_joins_projected(),
           getenv("IMDB_ORACLE_JOIN_PROJECT") ? "on" : "off");
    printf("oracle: %llu ORDER BY sorts took the top-k (IMDB_ORACLE_TOPK: %s)\n", (unsigned long long)imdb_sql_sorts_topk(),
           getenv("IMDB_ORACLE_TOPK") ? getenv("IMDB_ORACLE_TOPK") : "unset, its rule");
    printf("oracle: %ld refusals of a subquery imagedb runs on demand excused (P2 S11: SQL Server, MySQL and MariaDB "
           "evaluate it before the rows; PostgreSQL never excused)\n", g_lazy_early);
    printf("oracle: %ld refusals under HAVING, LIMIT or OFFSET excused: the reference refused the same statement without them\n",
           g_excused_window);
    printf("oracle: %ld ORDER BY items SQL Server called constants, left out (a constant orders nothing)\n", g_ms_dropped);
    printf("oracle: imagedb alone: %ld CHECKPOINTs, %ld reopens; the paths it answered by:\n", g_checkpoints, g_reopens);
    for (int i = 0; i < g_npaths; i++) printf("  %7ld  %s\n", g_paths[i].n, g_paths[i].path);
    printf("oracle: EXPLAIN checked against the run on %ld SELECTs, %ld disagreements\n", g_explained, g_explain_bad);
    printf("oracle: %ld prepared statements described against their runs, %ld disagreements, %ld refused by a named rule, %ld "
           "not compared (an undecided $n, which a describe answers as TEXT, passed another type)\n",
           g_described, g_describe_bad, g_describe_named, g_describe_unknown);
    for (int w = 0; w < 8 && g_desc_why[w].n; w++) printf("oracle:   %ld refused by a named rule: %s\n", g_desc_why[w].n, g_desc_why[w].msg);
    bool servers = g_eng[D_PG].on || g_eng[D_MY].on || g_eng[D_MA].on || g_eng[D_MS].on;
    printf("oracle: %ld comparisons of P2 S2's grouped form (several keys and trees, DISTINCT, FILTER)\n", g_grp_compared);
    printf("oracle: %ld comparisons of P2 S6's window functions\n", g_win_compared);
    printf("oracle: %ld comparisons of P2 S12's sliding frames (ROWS n PRECEDING to m FOLLOWING %ld, CURRENT ROW to "
           "UNBOUNDED FOLLOWING %ld, n FOLLOWING to m FOLLOWING %ld, n PRECEDING to UNBOUNDED FOLLOWING %ld, RANGE CURRENT "
           "ROW to UNBOUNDED FOLLOWING %ld)\n",
           g_slide_compared[0] + g_slide_compared[1] + g_slide_compared[2] + g_slide_compared[3] + g_slide_compared[4],
           g_slide_compared[0], g_slide_compared[1], g_slide_compared[2], g_slide_compared[3], g_slide_compared[4]);
    printf("oracle: %ld comparisons of P2 S8's INSERT ... SELECT, %ld of RETURNING's rows, %ld of ON CONFLICT%s\n", g_isel_compared,
           g_ret_compared, g_ups_compared, "");
    printf("oracle: %ld comparisons of P2 S9's prepared SELECTs (imagedb's literals as $n: PREPARE, EXECUTE)\n", g_prep_compared);
    printf("oracle: %ld comparisons of P2 S13's prepared writes; of every prepared statement compared, %ld with its values as "
           "API parameters, %ld with a NULL among them (a typed parameter)\n", g_prepw_compared, g_prep_api, g_prep_null);
    printf("oracle: %ld API parameters passed as another type by their value, where a column binds them (N1b: as their "
           "literals)\n", g_prep_retyped);
    printf("oracle: %ld comparisons of P2 S13's writes drawn to fail part way, outside transactions: an INSERT with a key that "
           "may exist, at any row, %ld (%ld refused by both), UPDATE t SET g = ABS(x) %% 5 %ld (%ld refused by both); the "
           "tables' states after each\n",
           g_dup_compared + g_ufail_compared, g_dup_compared, g_dup_refused, g_ufail_compared, g_ufail_refused);
    printf("oracle: %ld comparisons of P2 S8's UPDATE ... FROM and DELETE ... USING%s\n", g_ufrom_compared,
           "");
    printf("oracle: %ld comparisons of P2 S5's set operations, %ld of its WITH RECURSIVE\n", g_set_compared, g_rec_compared);
    if (g_gen) printf("oracle: %lu comparisons of F2c's generated column u.w (each engine's by its own expression), after every change\n", g_gen_compared);
    if (g_fk) printf("oracle: F2b-2's u.tid REFERENCES t (id): seeds with ON DELETE NO ACTION %lu, CASCADE %lu, SET NULL %lu\n",
                     g_fk_seeds[0], g_fk_seeds[1], g_fk_seeds[2]);
    if (g_chain) printf("oracle: %lu comparisons of N's joins of three to six relations (%d a seed); EXPLAIN refused for %lu "
                        "(none since s96: EXPLAIN of a chain runs its steps)\n", g_chain_compared, NCHAINQ, g_explain_chain);
    if (g_chain) {
        printf("oracle: the chain battery: %lu of imagedb's run prepared; rows (empty answers) by query:", g_chain_prepared);
        for (int q = 0; q < NCHAINQ; q++) printf(" %d:%lu(%lu)", q, g_chain_rows[q], g_chain_empty[q]);
        printf("\n");
    }
    if (g_bytes) printf("oracle: %lu comparisons of F3d's UUID and BYTEA battery (a table x a seed, nine queries)\n", g_bytes_compared);
    if (g_dec38)
        printf("oracle: %lu comparisons of F3e's DECIMAL(38,10) and DECIMAL(30,0) battery (a table y a seed, nine queries; SQLite not "
               "asked)\n", g_dec38_compared);
    if (g_iv)
        printf("oracle: %lu comparisons of F3f's INTERVAL battery against PostgreSQL alone (the others have no INTERVAL; a table x2 "
               "a seed, fourteen queries), %lu of drawn verbose texts (%lu refused by both), %lu of a timestamp plus one unit "
               "against PostgreSQL, MySQL, MariaDB and SQL Server (SQLite not asked: its date() does not clamp a month's end)\n",
               g_iv_compared, g_iv_text_compared, g_iv_text_refused, g_iv_unit_compared);
    if (g_en)
        printf("oracle: %lu comparisons of F3g's ENUM battery against all five engines (a table x3 a seed, seven queries), %lu "
               "of its order against PostgreSQL, MySQL and MariaDB, %lu of its ranges, MIN and MAX against PostgreSQL alone\n",
               g_en_all, g_en_ord, g_en_pg);
    if (g_kl)
        printf("oracle: format 2 (--keyless): %lu comparisons of a keyless table kx's rows (a multiset) and of reads by its key "
               "after ADD PRIMARY KEY; %lu verdicts compared (taken or refused, never the words), %lu writes refused by every "
               "engine; ADD PRIMARY KEY asked %lu times, refused by all %lu (a duplicate or a NULL); at most %lu rows; %lu ON CONFLICT DO "
               "NOTHING (imagedb, PostgreSQL, SQLite; their equivalents in MySQL, MariaDB and SQL Server)\n",
               g_kl_compared, g_kl_verdicts, g_kl_refused_all, g_kl_add_tries, g_kl_add_refused, g_kl_rows_max, g_kl_upserts);
    if (g_cn)
        printf("oracle: format 2 (--charn): %lu comparisons of CHAR(n) against all five engines (a table x4 a seed), %lu "
               "against PostgreSQL, MariaDB and SQL Server (PAD SPACE), %lu against PostgreSQL and SQL Server (stored padded), "
               "%lu against PostgreSQL alone\n", g_cn_all, g_cn_pad, g_cn_padded, g_cn_pg);
    if (g_cat)
        printf("oracle: %lu comparisons of E4's catalog views against PostgreSQL, MySQL, MariaDB and SQL Server (one to three "
               "tables a seed: the tables, each column by place and nullability), %lu against PostgreSQL alone (types, lengths, "
               "precisions, constraints, key columns, NOT NULLs, FOREIGN KEY rules, indexes, the view)\n", g_cat_all, g_cat_pg);
    if (g_scram)
        printf("oracle: %lu checks of L's SCRAM-SHA-256 verifiers against PostgreSQL's (its text read, written back and its keys "
               "derived again by imagedb; imagedb's taken by PostgreSQL as it is), %lu SCRAM logins (one with the password, "
               "one with another refused)\n", g_scram_checks, g_scram_logins);
    if (g_privs)
        printf("oracle: N1e's privileges battery: %lu statements run as orapr1 (ten a phase, two phases a seed: its grants on "
               "pa and pb drawn, then drawn again and changed under open sessions), %lu checked against PostgreSQL 14's "
               "rules (the model), %lu comparisons against PostgreSQL, MySQL, MariaDB and SQL Server (SQLite not asked: no "
               "privileges); %lu refused by all for a privilege, %lu answered by all; %lu tables' states compared after "
               "writes\n", g_pv_stmts, g_pv_model, g_pv_compared, g_pv_all_refused, g_pv_all_answered, g_pv_states);
    if (g_bytes && g_ms_pad >= 0) printf("oracle: SQL Server's 0x01 = 0x0100 is %s (the battery's BYTEAs hold no 0x00 byte either way)\n",
                                     g_ms_pad == 1 ? "true: it pads the shorter VARBINARY with zeros" : g_ms_pad == 0 ? "false: no padding" : "unread");
    printf("oracle: %ld comparisons of P2 S4b's correlated subqueries\n", g_corr_compared);
    printf("oracle: %ld comparisons of P2 S7's SELECTs over the views vt and vu (t's and u's rows through a predicate)\n",
           g_view_compared);
    printf("oracle: P2 S7b: %ld SELECTs made views in imagedb alone (a column list; dropped at once), refused as views %ld "
           "UNSUPPORTED, %ld INVALID, %ld LIMIT; the auditor bound every view's text in %ld seeds' directories%s\n",
           g_avw_made, g_avw_ref[0], g_avw_ref[1], g_avw_ref[2], g_avw_audits,
           g_avw_unaudited ? " (NOT ALL: no auditor at --audit for some)" : g_view_audit ? "" : " (--no-view-audit)");
    for (int c = 0; c < 3; c++)
        for (int i = 0; i < 8 && g_avw_why[c][i].n; i++)
            printf("oracle:   %s, %ld: %s\n", c == 0 ? "UNSUPPORTED" : c == 1 ? "INVALID" : "LIMIT", g_avw_why[c][i].n,
                   g_avw_why[c][i].msg);
    printf("oracle: %ld SELECTs not put to MariaDB for a column's LIKE with literals before a wildcard alone (its index range "
           "drops a value whose next character is past U+FFFF: ma_like_ok)\n",
           g_ma_like);
    printf("oracle: %ld comparisons of P2 S19's subqueries whose table takes the outer one's name (SQLite skipped)\n",
           g_shadow_compared);
    printf("oracle: %ld comparisons of P2 S11's subqueries a row may never need\n", g_lazy_compared);
    printf("oracle: %ld comparisons of P2 S4's subqueries (IN, NOT IN, EXISTS, a value), derived tables and CTEs\n",
           g_subq_compared);
    printf("oracle: %ld comparisons of P2 S3's joins (RIGHT, FULL, CROSS, ON's conditions and key pairs, USING); SQLite's "
           "RIGHT JOIN is its LEFT JOIN, its FULL JOIN a LEFT JOIN UNION ALL the anti-join (rows only)%s\n", g_jn_compared,
           g_eng[D_PG].on || g_eng[D_MS].on ? "" : " (UNGUARDED: FULL JOIN's aggregates, no FULL-capable server run)");
    printf("oracle: %ld comparisons of statements with P2 S1's forms (functions, CASE, CAST, IN, LIKE, ||); ROUND of a "
           "FLOAT64, LOWER and UPPER compared with SQLite alone%s\n", g_fn_compared,
           servers ? "" : " (UNGUARDED: no server engine was run, so a CAST to DECIMAL, the DECIMAL functions and SQL "
                     "Server's, MySQL's and PostgreSQL's spellings were compared with nothing)");
    return g_mismatches ? 1 : 0;
}
