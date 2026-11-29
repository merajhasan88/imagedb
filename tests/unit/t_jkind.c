/* P2 S3 (docs/plan-p2.md): every join kind (INNER, LEFT, RIGHT, FULL, CROSS, FROM a, b) and ON's forms (key pairs,
 * other conditions on either side or across them, USING), against a model that tries every pair of two small tables
 * with NULL keys on both sides: each statement's rows, in the default order (side 1's key, the NULL-extended rows
 * last, then side 2's), under both join plans with cross_check on (the second plan builds the other side: FULL's two
 * orientations), in memory and in the lake; WHERE on a NULL-extended side (applied after the join: an anti-join);
 * aggregates over every kind. */
#include <stdlib.h>

#include "../../src/db.h"
#include "../../src/sql.h"
#include "thelp.h"

static imdb_session g_s;
static char g_out[1 << 20]; /* (N, s91: a chain's rows) */

static const char *csv(const char *sql)
{
    imdb_result r;
    imdb_err_clear(&g_e);
    if (imdb_exec_one(&g_s, sql, strlen(sql), NULL, 0, &r, &g_e)) {
        snprintf(g_out, sizeof g_out, "ERR %s", g_e.msg);
        return g_out;
    }
    imdb_buf b;
    imdb_buf_init(&b);
    if (r.has_rows) imdb_result_render(&r, true, &b);
    else imdb_buf_put_str(&b, r.status);
    if (imdb_buf_check(&b, &g_e)) snprintf(g_out, sizeof g_out, "ERR render");
    else snprintf(g_out, sizeof g_out, "%.*s", (int)b.len, (const char *)b.p);
    imdb_buf_free(&b);
    imdb_result_free(&r);
    return g_out;
}

static int run(const char *sql)
{
    imdb_result r;
    imdb_err_clear(&g_e);
    int rc = imdb_exec_one(&g_s, sql, strlen(sql), NULL, 0, &r, &g_e);
    if (!rc) imdb_result_free(&r);
    return rc;
}

static const char *body(const char *s)
{
    const char *n = strchr(s, '\n');
    return n ? n + 1 : s;
}

/* the model's rows: two tables of small domains, NULLs among the keys */
enum { NA = 24, NB = 21 };
typedef struct mrow {
    int id;
    int k1; /* -1: NULL */
    int k2; /* 0 'p', 1 'q', -1 NULL */
    int z;
} mrow;
static mrow g_a[NA], g_b[NB];

static uint64_t g_seed;
static int rnd(int n)
{
    g_seed ^= g_seed << 13;
    g_seed ^= g_seed >> 7;
    g_seed ^= g_seed << 17;
    return (int)(g_seed % (uint64_t)n);
}

static void fill(mrow *t, int n, int base)
{
    for (int i = 0; i < n; i++) {
        t[i].id = base + i;
        t[i].k1 = rnd(6) == 0 ? -1 : rnd(5);
        t[i].k2 = rnd(5) == 0 ? -1 : rnd(2);
        t[i].z = rnd(10);
    }
}

/* ON's forms, as the model tests a pair; each 1 (TRUE) or 0 (FALSE or UNKNOWN) */
enum { ON_K1, ON_K1K2, ON_K1_BZ, ON_K1_ZLT, ON_USING_K1, ON_CROSS, ON_COMMA_K1, NON };
static const char *const ON_SQL[NON] = {"ON a.k1 = b.k1", "ON a.k1 = b.k1 AND a.k2 = b.k2", "ON a.k1 = b.k1 AND b.z > 4",
                                        "ON a.k1 = b.k1 AND a.z < b.z", "USING (k1)", "", ""};
static bool on_ok(int on, const mrow *x, const mrow *y)
{
    bool k1 = x->k1 >= 0 && y->k1 >= 0 && x->k1 == y->k1;
    switch (on) {
    case ON_K1:
    case ON_USING_K1:
    case ON_COMMA_K1: return k1;
    case ON_K1K2: return k1 && x->k2 >= 0 && y->k2 >= 0 && x->k2 == y->k2;
    case ON_K1_BZ: return k1 && y->z > 4;
    case ON_K1_ZLT: return k1 && x->z < y->z;
    default: return true; /* CROSS */
    }
}

enum { K_INNER, K_LEFT, K_RIGHT, K_FULL };
static const char *const KIND_SQL[] = {"JOIN", "LEFT JOIN", "RIGHT JOIN", "FULL JOIN"};

/* WHERE after the join: none, a.z > 3 (drops NULL-extended a), a.id IS NULL (only b rows nothing matched) */
enum { W_NONE, W_AZ, W_ANULL, NW };
static const char *const WHERE_SQL[NW] = {"", " WHERE a.z > 3", " WHERE a.id IS NULL"};
static bool where_ok(int w, const mrow *x)
{
    if (w == W_AZ) return x && x->z > 3;
    if (w == W_ANULL) return !x;
    return true;
}

typedef struct pair {
    int a, b; /* -1: NULL-extended */
} pair;

static int cmp_pair(const void *p, const void *q)
{
    const pair *x = p, *y = q;
    if ((x->a < 0) != (y->a < 0)) return x->a < 0 ? 1 : -1; /* side 1's key, NULL last */
    if (x->a != y->a) return x->a < y->a ? -1 : 1;
    if ((x->b < 0) != (y->b < 0)) return x->b < 0 ? 1 : -1;
    return x->b < y->b ? -1 : x->b > y->b;
}

/* the model's answer to SELECT a.id, b.id FROM a <kind> b <on> <where>, rendered as the CLI renders it */
static void model(int kind, int on, int w, char *out, size_t cap)
{
    static pair pr[NA * NB + NA + NB];
    int n = 0;
    bool bm[NB] = {false};
    for (int i = 0; i < NA; i++) {
        bool am = false;
        for (int j = 0; j < NB; j++) {
            if (!on_ok(on, &g_a[i], &g_b[j])) continue;
            am = bm[j] = true;
            if (where_ok(w, &g_a[i])) pr[n++] = (pair){g_a[i].id, g_b[j].id};
        }
        if (!am && (kind == K_LEFT || kind == K_FULL) && where_ok(w, &g_a[i])) pr[n++] = (pair){g_a[i].id, -1};
    }
    for (int j = 0; j < NB; j++)
        if (!bm[j] && (kind == K_RIGHT || kind == K_FULL) && where_ok(w, NULL)) pr[n++] = (pair){-1, g_b[j].id};
    qsort(pr, (size_t)n, sizeof *pr, cmp_pair);
    size_t o = (size_t)snprintf(out, cap, "id,id\n");
    for (int i = 0; i < n && o < cap; i++) {
        char a[16] = "", b[16] = "";
        if (pr[i].a >= 0) snprintf(a, sizeof a, "%d", pr[i].a);
        if (pr[i].b >= 0) snprintf(b, sizeof b, "%d", pr[i].b);
        o += (size_t)snprintf(out + o, cap - o, "%s,%s\n", a, b);
    }
}

static void put_rows(const mrow *t, int n, const char *name)
{
    imdb_buf b;
    imdb_buf_init(&b);
    imdb_buf_printf(&b, "INSERT INTO %s VALUES ", name);
    for (int i = 0; i < n; i++) {
        char k1[16], k2[8];
        if (t[i].k1 < 0) snprintf(k1, sizeof k1, "NULL");
        else snprintf(k1, sizeof k1, "%d", t[i].k1);
        snprintf(k2, sizeof k2, "%s", t[i].k2 < 0 ? "NULL" : t[i].k2 ? "'q'" : "'p'");
        imdb_buf_printf(&b, "%s(%d, %s, %s, %d)", i ? ", " : "", t[i].id, k1, k2, t[i].z);
    }
    imdb_buf_put_u8(&b, 0);
    CHECK(!imdb_buf_check(&b, &g_e) && !run((const char *)b.p));
    imdb_buf_free(&b);
}

static void t_jkind_model(void)
{
    const char *dir = test_tmpdir();
    imdb_err e = {0};
    CHECK(imdb_init(dir, false, NULL, &e) == 0);
    imdb_open_opts op = {.sync = 0};
    imdb_db *db = NULL;
    CHECK(imdb_open(dir, &op, &db, &e) == 0);
    if (!db) return;
    imdb_session_init(&g_s, db);
    g_seed = 0x9E3779B97F4A7C15ull;
    fill(g_a, NA, 1);
    fill(g_b, NB, 101);
    CHECK(run("CREATE TABLE a (id INT64 PRIMARY KEY, k1 INT64, k2 TEXT, z INT64)") == 0);
    CHECK(run("CREATE TABLE b (id INT64 PRIMARY KEY, k1 INT64, k2 TEXT, z INT64)") == 0);
    put_rows(g_a, NA, "a");
    put_rows(g_b, NB, "b");
    CHECK(run("CREATE INDEX a_k1 ON a (k1)") == 0); /* plan C may probe either side */
    CHECK(run("CREATE INDEX b_k1 ON b (k1)") == 0);
    CHECK(run("SET cross_check = on") == 0);
    static char want[1 << 16], q[512];
    int checked = 0;
    for (int pass = 0; pass < 2; pass++) { /* in memory, then in the lake */
        for (int plan = 0; plan < 2; plan++) {
            CHECK(run(plan ? "SET join_plan = index" : "SET join_plan = hash") == 0);
            for (int kind = K_INNER; kind <= K_FULL; kind++)
                for (int on = 0; on <= ON_USING_K1; on++)
                    for (int w = 0; w < NW; w++) {
                        if (w == W_ANULL && kind != K_RIGHT && kind != K_FULL) continue;
                        snprintf(q, sizeof q, "SELECT a.id, b.id FROM a %s b %s%s", KIND_SQL[kind], ON_SQL[on], WHERE_SQL[w]);
                        model(kind, on, w, want, sizeof want);
                        const char *got = csv(q);
                        checked++;
                        if (strcmp(body(got), body(want))) {
                            char m[600];
                            snprintf(m, sizeof m, "%s (pass %d, plan %d)\n      want: %.200s\n      got:  %.200s", q, pass,
                                     plan, body(want), got);
                            test_fail(__FILE__, __LINE__, m);
                        }
                    }
            /* CROSS and FROM a, b */
            model(K_INNER, ON_CROSS, W_NONE, want, sizeof want);
            CHECK(!strcmp(body(csv("SELECT a.id, b.id FROM a CROSS JOIN b")), body(want)));
            model(K_INNER, ON_COMMA_K1, W_NONE, want, sizeof want);
            CHECK(!strcmp(body(csv("SELECT a.id, b.id FROM a, b WHERE a.k1 = b.k1")), body(want)));
            checked += 2;
        }
        if (!pass) CHECK(run("CHECKPOINT") == 0);
    }
    CHECK(checked == 2 * 2 * (4 * 5 * 2 + 2 * 5 * 1) + 2 * 2 * 2);
    imdb_session_close(&g_s);
    imdb_close(db);
}

/* aggregates over each kind (the joined rows fed to a sink, NULL-extended ones too), against the model's counts */
/* ---- N (s91): joins of three and four relations (NWAY.md 17-18, IMPL.md) ------------------------------------------- */

enum { NC = 18, ND = 15 };
static mrow g_c[NC], g_d[ND];

/* a tuple of the chain: each relation's row index, -1 NULL-extended */
typedef struct ctup {
    int r[4];
} ctup;

/* the second step's ON forms: naming b, a, a and b, a with a constant on c */
enum { O2_BC, O2_AC, O2_AB_C, O2_CZ_AC, NO2 };
static const char *const O2_SQL[NO2] = {"b.k1 = c.k1", "a.k1 = c.k1", "a.k2 = c.k2 AND b.z < c.z", "c.z > 4 AND a.k1 = c.k1"};
static const bool O2_NAMES_A[NO2] = {false, true, true, true};
/* the third step's: naming c, a, b */
enum { O3_CD, O3_AD, O3_BD, NO3 };
static const char *const O3_SQL[NO3] = {"c.k1 = d.k1", "a.k2 = d.k2", "b.z = d.z"};
/* WHERE, after every join: none, a.z > 3, b.id IS NULL, c.z > 2 */
enum { CW_NONE, CW_AZ, CW_BNULL, CW_CZ, NCW };
static const char *const CW_SQL[NCW] = {"", "a.z > 3", "b.id IS NULL", "c.z > 2"};
enum { CK_INNER, CK_LEFT, CK_RIGHT, CK_FULL, CK_COMMA, NCK };
static const char *const CK_SQL[NCK] = {"JOIN", "LEFT JOIN", "RIGHT JOIN", "FULL JOIN", ","};

static const mrow *crow(const ctup *t, int rel)
{
    const mrow *tab[4] = {g_a, g_b, g_c, g_d};
    return t->r[rel] < 0 ? NULL : &tab[rel][t->r[rel]];
}
static bool eqk(int x, int y) { return x >= 0 && y >= 0 && x == y; }
static bool on2_ok(int o, const ctup *t)
{
    const mrow *a = crow(t, 0), *b = crow(t, 1), *c = crow(t, 2);
    if (!c) return false;
    switch (o) {
    case O2_BC: return b && eqk(b->k1, c->k1);
    case O2_AC: return a && eqk(a->k1, c->k1);
    case O2_AB_C: return a && b && eqk(a->k2, c->k2) && b->z < c->z;
    default: return a && c->z > 4 && eqk(a->k1, c->k1);
    }
}
static bool on3_ok(int o, const ctup *t)
{
    const mrow *a = crow(t, 0), *b = crow(t, 1), *c = crow(t, 2), *d = crow(t, 3);
    if (!d) return false;
    if (o == O3_CD) return c && eqk(c->k1, d->k1);
    if (o == O3_AD) return a && eqk(a->k2, d->k2);
    return b && b->z == d->z;
}
static bool cw_ok(int w, const ctup *t)
{
    const mrow *a = crow(t, 0), *b = crow(t, 1), *c = crow(t, 2);
    if (w == CW_AZ) return a && a->z > 3;
    if (w == CW_BNULL) return !b;
    if (w == CW_CZ) return c && c->z > 2;
    return true;
}

/* one left-deep step of the model: in[] (n tuples over rels relations) joined with relation rel (its m rows) by kind */
static int cstep(const ctup *in, int n, int rel, int m, int kind, bool (*ok)(int, const ctup *), int o, ctup *out)
{
    int k = 0;
    static bool rm[64];
    memset(rm, 0, sizeof rm);
    for (int i = 0; i < n; i++) {
        bool any = false;
        for (int j = 0; j < m; j++) {
            ctup t = in[i];
            t.r[rel] = j;
            if (kind != CK_COMMA && !ok(o, &t)) continue;
            any = rm[j] = true;
            out[k++] = t;
        }
        if (!any && (kind == CK_LEFT || kind == CK_FULL)) {
            out[k] = in[i];
            out[k++].r[rel] = -1;
        }
    }
    for (int j = 0; j < m; j++)
        if (!rm[j] && (kind == CK_RIGHT || kind == CK_FULL)) {
            ctup t = {{-1, -1, -1, -1}};
            t.r[rel] = j;
            out[k++] = t;
        }
    return k;
}

static int nrels_g;
static int cmp_ctup(const void *p, const void *q)
{
    const ctup *x = p, *y = q;
    const mrow *tab[4] = {g_a, g_b, g_c, g_d};
    for (int i = 0; i < nrels_g; i++) {
        int a = x->r[i] < 0 ? -1 : tab[i][x->r[i]].id, b = y->r[i] < 0 ? -1 : tab[i][y->r[i]].id;
        if ((a < 0) != (b < 0)) return a < 0 ? 1 : -1; /* NULLS LAST */
        if (a != b) return a < b ? -1 : 1;
    }
    return 0;
}

/* the model's rows of SELECT a.id, b.id, c.id[, d.id] ... ORDER BY each id, as the CLI renders them */
static void cmodel(int k1, int k2, int o2, int k3, int o3, int w, int nrel, char *out, size_t cap)
{
    static ctup s1[NA * NB + NA + NB], s2[(NA * NB + NA + NB) * NC + 512], s3[1];
    (void)s3;
    ctup *base = malloc(sizeof *base * NA);
    int n0 = 0;
    for (int i = 0; i < NA; i++) base[n0++] = (ctup){{i, -1, -1, -1}};
    /* step 1: a k1 b ON a.k1 = b.k1 (a comma: CROSS, the ON a WHERE conjunct the model applies at the end) */
    int n1 = 0;
    for (int i = 0; i < NA; i++) {
        bool any = false;
        for (int j = 0; j < NB; j++) {
            bool on = eqk(g_a[i].k1, g_b[j].k1);
            if (k1 != CK_COMMA && !on) continue;
            any = true;
            s1[n1++] = (ctup){{i, j, -1, -1}};
        }
        if (!any && (k1 == CK_LEFT || k1 == CK_FULL)) s1[n1++] = (ctup){{i, -1, -1, -1}};
    }
    if (k1 == CK_RIGHT || k1 == CK_FULL)
        for (int j = 0; j < NB; j++) {
            bool any = false;
            for (int i = 0; i < NA; i++) any |= eqk(g_a[i].k1, g_b[j].k1);
            if (!any) s1[n1++] = (ctup){{-1, j, -1, -1}};
        }
    free(base);
    int n2 = cstep(s1, n1, 2, NC, k2, on2_ok, o2, s2);
    ctup *fin = s2;
    int nf = n2;
    ctup *s4 = NULL;
    if (nrel == 4) {
        s4 = malloc(sizeof *s4 * ((size_t)n2 * ND + 64));
        nf = cstep(s2, n2, 3, ND, k3, on3_ok, o3, s4);
        fin = s4;
    }
    int keep = 0;
    for (int i = 0; i < nf; i++) {
        bool ok = cw_ok(w, &fin[i]);
        if (k1 == CK_COMMA) ok = ok && crow(&fin[i], 0) && crow(&fin[i], 1) && eqk(crow(&fin[i], 0)->k1, crow(&fin[i], 1)->k1);
        if (k2 == CK_COMMA) ok = ok && on2_ok(o2, &fin[i]);
        if (ok) fin[keep++] = fin[i];
    }
    nrels_g = nrel;
    qsort(fin, (size_t)keep, sizeof *fin, cmp_ctup);
    const mrow *tab[4] = {g_a, g_b, g_c, g_d};
    size_t o = (size_t)snprintf(out, cap, nrel == 4 ? "id,id,id,id\n" : "id,id,id\n");
    for (int i = 0; i < keep && o < cap; i++)
        for (int r = 0; r < nrel && o < cap; r++) {
            if (fin[i].r[r] >= 0) o += (size_t)snprintf(out + o, cap - o, "%d", tab[r][fin[i].r[r]].id);
            o += (size_t)snprintf(out + o, cap - o, r + 1 < nrel ? "," : "\n");
        }
    free(s4);
}

/* the statement the model answers, or NULL where it is refused (want_err: its words) */
static const char *csql(int k1, int k2, int o2, int k3, int o3, int w, int nrel, char *q, size_t cap, const char **want_err)
{
    *want_err = NULL;
    char where[256] = "";
    size_t wo = 0;
    if (k1 == CK_COMMA) wo += (size_t)snprintf(where + wo, sizeof where - wo, "a.k1 = b.k1");
    if (k2 == CK_COMMA) wo += (size_t)snprintf(where + wo, sizeof where - wo, "%s%s", wo ? " AND " : "", O2_SQL[o2]);
    if (w) wo += (size_t)snprintf(where + wo, sizeof where - wo, "%s%s", wo ? " AND " : "", CW_SQL[w]);
    char from[512];
    int f = snprintf(from, sizeof from, "a %s b%s", CK_SQL[k1], k1 == CK_COMMA ? "" : " ON a.k1 = b.k1");
    f += snprintf(from + f, sizeof from - (size_t)f, " %s c", CK_SQL[k2]);
    if (k2 != CK_COMMA) f += snprintf(from + f, sizeof from - (size_t)f, " ON %s", O2_SQL[o2]);
    if (nrel == 4) snprintf(from + f, sizeof from - (size_t)f, " %s d ON %s", CK_SQL[k3], O3_SQL[o3]);
    if (k1 == CK_COMMA && (k2 == CK_RIGHT || k2 == CK_FULL)) *want_err = "inside a FROM's comma item";
    else if (k1 == CK_COMMA && k2 != CK_COMMA && O2_NAMES_A[o2]) *want_err = "invalid reference to FROM-clause entry for table a";
    snprintf(q, cap, "SELECT a.id, b.id, c.id%s FROM %s%s%s ORDER BY a.id, b.id, c.id%s", nrel == 4 ? ", d.id" : "", from,
             where[0] ? " WHERE " : "", where, nrel == 4 ? ", d.id" : "");
    return q;
}

static void t_jkind_chain(void)
{
    const char *dir = test_tmpdir();
    imdb_err e = {0};
    CHECK(imdb_init(dir, false, NULL, &e) == 0);
    imdb_open_opts op = {.sync = 0};
    imdb_db *db = NULL;
    CHECK(imdb_open(dir, &op, &db, &e) == 0);
    if (!db) return;
    imdb_session_init(&g_s, db);
    g_seed = 0xD1B54A32D192ED03ull;
    fill(g_a, NA, 1);
    fill(g_b, NB, 101);
    fill(g_c, NC, 201);
    fill(g_d, ND, 301);
    static const char *const tn[4] = {"a", "b", "c", "d"};
    const mrow *tr[4] = {g_a, g_b, g_c, g_d};
    const int tc[4] = {NA, NB, NC, ND};
    for (int i = 0; i < 4; i++) {
        char ddl[128];
        snprintf(ddl, sizeof ddl, "CREATE TABLE %s (id INT64 PRIMARY KEY, k1 INT64, k2 TEXT, z INT64)", tn[i]);
        CHECK(run(ddl) == 0);
        put_rows(tr[i], tc[i], tn[i]);
    }
    CHECK(run("CREATE INDEX c_k1 ON c (k1)") == 0); /* plan C may probe c and d by their keys */
    CHECK(run("CREATE INDEX d_k1 ON d (k1)") == 0);
    CHECK(run("SET cross_check = on") == 0);
    static char want[1 << 18], q[1024];
    int checked = 0, refused = 0;
    for (int pass = 0; pass < 2; pass++) { /* in memory, then in the lake */
        for (int plan = 0; plan < 2; plan++) {
            CHECK(run(plan ? "SET join_plan = index" : "SET join_plan = hash") == 0);
            for (int k1 = 0; k1 < NCK; k1++)
                for (int k2 = 0; k2 < NCK; k2++)
                    for (int o2 = 0; o2 < NO2; o2++)
                        for (int w = 0; w < NCW; w++) {
                            const char *werr;
                            csql(k1, k2, o2, 0, 0, w, 3, q, sizeof q, &werr);
                            const char *got = csv(q);
                            checked++;
                            if (werr) {
                                refused++;
                                if (strncmp(got, "ERR ", 4) || !strstr(got, werr)) {
                                    char m[1400];
                                    snprintf(m, sizeof m, "%s: want a refusal holding %s, got %.200s", q, werr, got);
                                    test_fail(__FILE__, __LINE__, m);
                                }
                                continue;
                            }
                            cmodel(k1, k2, o2, 0, 0, w, 3, want, sizeof want);
                            if (strcmp(body(got), body(want))) {
                                char m[1400];
                                snprintf(m, sizeof m, "%s (pass %d, plan %d)\n      want: %.300s\n      got:  %.300s", q, pass,
                                         plan, body(want), got);
                                test_fail(__FILE__, __LINE__, m);
                            }
                        }
            /* four relations: the first two steps INNER or LEFT, the third every kind, its ON naming c, a or b */
            for (int k1 = CK_INNER; k1 <= CK_LEFT; k1++)
                for (int k2 = CK_INNER; k2 <= CK_LEFT; k2++)
                    for (int k3 = CK_INNER; k3 <= CK_FULL; k3++)
                        for (int o3 = 0; o3 < NO3; o3++)
                            for (int w = 0; w <= CW_AZ; w++) {
                                const char *werr;
                                csql(k1, k2, O2_BC, k3, o3, w, 4, q, sizeof q, &werr);
                                cmodel(k1, k2, O2_BC, k3, o3, w, 4, want, sizeof want);
                                const char *got = csv(q);
                                checked++;
                                if (strcmp(body(got), body(want))) {
                                    char m[1400];
                                    snprintf(m, sizeof m, "%s (pass %d, plan %d)\n      want: %.300s\n      got:  %.300s", q,
                                             pass, plan, body(want), got);
                                    test_fail(__FILE__, __LINE__, m);
                                }
                            }
        }
        if (!pass) CHECK(run("CHECKPOINT") == 0);
    }
    CHECK(checked == 2 * 2 * (NCK * NCK * NO2 * NCW + 2 * 2 * 4 * NO3 * 2));
    CHECK(refused == 2 * 2 * NO2 * NCW * 2 + 2 * 2 * 3 * NCW * 2); /* RIGHT and FULL after a comma; INNER and LEFT naming a */
    imdb_session_close(&g_s);
    imdb_close(db);
}

/* N (s91): a chain's rules: every refusal by name; one column name shared by every relation at each clause (qualified its
 * own, unqualified ambiguous); SELECT *'s names; aggregates, GROUP BY and LIMIT over a chain against the model's counts; a
 * derived table as a relation against its WHERE twin; 64 relations taken, the 65th refused; a describe and a prepared
 * statement's bind-only pass run no step (the run counter), its EXECUTE runs n - 2; the pushdown under a 1 MiB ceiling */
static void t_jkind_chain_rules(void)
{
    const char *dir = test_tmpdir();
    imdb_err e = {0};
    CHECK(imdb_init(dir, false, NULL, &e) == 0);
    imdb_open_opts op = {.sync = 0};
    imdb_db *db = NULL;
    CHECK(imdb_open(dir, &op, &db, &e) == 0);
    if (!db) return;
    imdb_session_init(&g_s, db);
    g_seed = 0xA0761D6478BD642Full;
    fill(g_a, NA, 1);
    fill(g_b, NB, 101);
    fill(g_c, NC, 201);
    static const char *const tn[3] = {"a", "b", "c"};
    const mrow *tr[3] = {g_a, g_b, g_c};
    const int tc[3] = {NA, NB, NC};
    for (int i = 0; i < 3; i++) {
        char ddl[128];
        snprintf(ddl, sizeof ddl, "CREATE TABLE %s (id INT64 PRIMARY KEY, k1 INT64, k2 TEXT, z INT64)", tn[i]);
        CHECK(run(ddl) == 0);
        put_rows(tr[i], tc[i], tn[i]);
    }
    static const struct {
        const char *sql, *words;
    } no[] = {
        {"SELECT a.id FROM a JOIN b ON a.id = b.id JOIN c USING (k1)", "common column name k1 appears more than once in left table"},
        {"SELECT a.id FROM a JOIN b ON a.id = b.id CROSS JOIN LATERAL (SELECT 1) AS l", "LATERAL"},
        {"SELECT a.id FROM a JOIN b ON a.id = b.id JOIN a ON a.id = b.id", "two relations of the FROM are named a"},
        {"SELECT a.id FROM a, b RIGHT JOIN c ON b.k1 = c.k1", "RIGHT JOIN inside a FROM's comma item"},
        {"SELECT a.id FROM a, b FULL JOIN c ON b.k1 = c.k1", "FULL JOIN inside a FROM's comma item"},
        {"SELECT a.id FROM a, b JOIN c ON a.k1 = c.k1", "invalid reference to FROM-clause entry for table a"},
        {"SELECT a.id FROM a JOIN b ON a.id = b.id JOIN c ON c.id = a.id FOR UPDATE", "FOR UPDATE locks rows: not with"},
        {"CREATE VIEW v3 AS SELECT a.id FROM a JOIN b ON a.id = b.id JOIN c ON c.id = a.id", "joins two relations at most"},
        {"SELECT k1 FROM a JOIN b ON a.id = b.id JOIN c ON c.id = a.id", "column k1 is in two of the joined relations"},
        {"SELECT a.id FROM a JOIN b ON a.id = b.id JOIN c ON c.id = a.id WHERE k1 = 1", "column k1 is in two"},
        {"SELECT a.id FROM a JOIN b ON a.id = b.id JOIN c ON k2 = 'p'", "column k2 is in"},
        {"SELECT a.id FROM a JOIN b ON a.id = b.id JOIN c ON c.id = a.id ORDER BY z", "column z is in two"},
        {"SELECT COUNT(*) FROM a JOIN b ON a.id = b.id JOIN c ON c.id = a.id GROUP BY k2", "column k2 is in two"},
        {"SELECT a.id FROM a JOIN b ON a.id = b.id JOIN c ON c.id = q.id", "no table q in this statement"},
        {"SELECT a.nosuch FROM a JOIN b ON a.id = b.id JOIN c ON c.id = a.id", "no column nosuch"},
    };
    for (size_t i = 0; i < sizeof no / sizeof *no; i++) {
        const char *got = csv(no[i].sql);
        bool ok = !strncmp(got, "ERR ", 4) && strstr(got, no[i].words);
        if (!ok) fprintf(stderr, "    %s: %.200s\n", no[i].sql, got);
        SOFT(ok);
    }
    /* the shared names qualified: each relation's own */
    static char want[1 << 16];
    snprintf(want, sizeof want, "%s", csv("SELECT a.k1, b.k1, c.k1 FROM a JOIN b ON a.id + 100 = b.id JOIN c ON c.id = a.id + 200 "
                                          "ORDER BY a.id"));
    size_t o = (size_t)snprintf(g_out, 0, "%s", "");
    (void)o;
    {
        static char m[1 << 16];
        size_t mo = (size_t)snprintf(m, sizeof m, "k1,k1,k1\n");
        for (int i = 0; i < NA; i++) /* a.id + 100 = b.id: b's i-th; c's i-th (NB, NC rows: the first 18 of a) */
            if (i < NB && i < NC) {
                char x[3][16];
                const int v[3] = {g_a[i].k1, g_b[i].k1, g_c[i].k1};
                for (int r = 0; r < 3; r++) snprintf(x[r], sizeof x[r], v[r] < 0 ? "" : "%d", v[r]);
                mo += (size_t)snprintf(m + mo, sizeof m - mo, "%s,%s,%s\n", x[0], x[1], x[2]);
            }
        SOFT(!strcmp(want, m));
        if (strcmp(want, m)) fprintf(stderr, "    shared names: %.200s\n    want %.200s\n", want, m);
    }
    /* SELECT *: every column, named as written, relation by relation */
    const char *star = csv("SELECT * FROM a JOIN b ON a.id + 100 = b.id JOIN c ON c.id = a.id + 200 WHERE a.id = 1");
    SOFT(!strncmp(star, "id,k1,k2,z,id,k1,k2,z,id,k1,k2,z\n", 33));
    /* aggregates, GROUP BY and LIMIT over a chain, against the model's rows */
    static char mrows[1 << 18];
    cmodel(CK_INNER, CK_INNER, O2_BC, 0, 0, CW_NONE, 3, mrows, sizeof mrows);
    int nrows = -1;
    for (const char *p = mrows; *p; p++) nrows += *p == '\n';
    char cnt[64];
    snprintf(cnt, sizeof cnt, "count\n%d\n", nrows);
    SOFT(!strcmp(csv("SELECT COUNT(*) FROM a JOIN b ON a.k1 = b.k1 JOIN c ON b.k1 = c.k1"), cnt));
    SOFT(!strcmp(csv("SELECT COUNT(*) FROM a, b, c WHERE a.k1 = b.k1 AND b.k1 = c.k1"), cnt));
    const char *lim = csv("SELECT a.id, b.id, c.id FROM a JOIN b ON a.k1 = b.k1 JOIN c ON b.k1 = c.k1 ORDER BY a.id, b.id, c.id LIMIT 3");
    {
        char m3[256];
        size_t mo = 0;
        const char *p = mrows;
        for (int ln = 0; ln < 4 && *p; ln++) { /* the header and three rows */
            const char *nl = strchr(p, '\n');
            mo += (size_t)snprintf(m3 + mo, sizeof m3 - mo, "%.*s", (int)(nl - p + 1), p);
            p = nl + 1;
        }
        SOFT(!strcmp(lim, m3));
    }
    const char *grp = csv("SELECT c.k1, COUNT(*) FROM a JOIN b ON a.k1 = b.k1 JOIN c ON b.k1 = c.k1 GROUP BY c.k1 ORDER BY c.k1");
    SOFT(!strncmp(grp, "k1,count\n", 9));
    /* a derived table as a relation: the same rows as its WHERE twin */
    static char twin[1 << 17];
    snprintf(twin, sizeof twin, "%s", csv("SELECT a.id, b.id, c.id FROM a JOIN b ON a.k1 = b.k1 JOIN c ON c.k1 = b.k1 WHERE a.z > 2 "
                                          "ORDER BY a.id, b.id, c.id"));
    const char *der = csv("SELECT x.id, b.id, c.id FROM (SELECT id, k1 FROM a WHERE z > 2) AS x JOIN b ON x.k1 = b.k1 "
                          "JOIN c ON c.k1 = b.k1 ORDER BY x.id, b.id, c.id");
    SOFT(!strcmp(body(der), body(twin)) && strncmp(twin, "ERR", 3));
    /* a describe and a prepared statement's bind-only pass run no step; its EXECUTE runs n - 2 (one) */
    uint64_t r0 = imdb_sql_chain_steps_run();
    SOFT(run("PREPARE pc AS SELECT a.id, c.z FROM a JOIN b ON a.k1 = b.k1 JOIN c ON c.k1 = b.k1 WHERE a.id = $1") == 0);
    imdb_param_desc pd[IMDB_MAX_PARAMS];
    uint16_t npd = 0;
    imdb_result dr;
    imdb_err_clear(&g_e);
    SOFT(imdb_describe(&g_s, "pc", &dr, pd, &npd, &g_e) == 0);
    if (!g_e.code) {
        SOFT(dr.ncols == 2 && npd == 1);
        imdb_result_free(&dr);
    }
    SOFT(imdb_sql_chain_steps_run() == r0);
    SOFT(!strncmp(csv("EXECUTE pc (3)"), "id,z\n", 5));
    SOFT(imdb_sql_chain_steps_run() == r0 + 1);
    /* 64 relations taken, the 65th refused */
    imdb_buf q;
    imdb_buf_init(&q);
    for (int i = 0; i < 62; i++) {
        char ddl[96];
        snprintf(ddl, sizeof ddl, "CREATE TABLE r%d (id INT64 PRIMARY KEY)", i);
        SOFT(run(ddl) == 0);
        snprintf(ddl, sizeof ddl, "INSERT INTO r%d VALUES (%d)", i, i);
        SOFT(run(ddl) == 0);
    }
    imdb_buf_put_str(&q, "SELECT COUNT(*) FROM a, b");
    for (int i = 0; i < 62; i++) imdb_buf_printf(&q, ", r%d", i);
    imdb_buf_put_str(&q, " WHERE a.id = 1 AND b.id = 101");
    imdb_buf_put_u8(&q, 0);
    if (!imdb_buf_check(&q, &g_e)) SOFT(!strcmp(csv((const char *)q.p), "count\n1\n"));
    imdb_buf_free(&q); /* the 65th: one relation more before the WHERE */
    imdb_buf_init(&q);
    imdb_buf_put_str(&q, "SELECT COUNT(*) FROM a, b");
    for (int i = 0; i < 62; i++) imdb_buf_printf(&q, ", r%d", i);
    imdb_buf_put_str(&q, ", c WHERE a.id = 1");
    imdb_buf_put_u8(&q, 0);
    if (!imdb_buf_check(&q, &g_e)) {
        const char *got = csv((const char *)q.p);
        SOFT(!strncmp(got, "ERR ", 4) && strstr(got, "at most 64 relations"));
    }
    imdb_buf_free(&q);
    imdb_session_close(&g_s);
    imdb_close(db);
}

/* N (s91): WHERE's pushdown under a 1 MiB statement ceiling: a JOIN b JOIN c WHERE a.id = 5 over 30,000 rows a table
 * answers (the first step's rows one; without the pushdown its row set is 30,000 rows and the ceiling refuses it) */
static void t_jkind_chain_pushdown(void)
{
    const char *dir = test_tmpdir();
    imdb_err e = {0};
    CHECK(imdb_init(dir, false, NULL, &e) == 0);
    imdb_open_opts op = {.sync = 0};
    imdb_db *db = NULL;
    CHECK(imdb_open(dir, &op, &db, &e) == 0);
    if (!db) return;
    imdb_session_init(&g_s, db);
    static const char *const tn[3] = {"a", "b", "c"};
    for (int i = 0; i < 3; i++) {
        char sql[160];
        snprintf(sql, sizeof sql, "CREATE TABLE %s (id INT64 PRIMARY KEY, v INT64, w INT64)", tn[i]);
        SOFT(run(sql) == 0);
        for (int b0 = 0; b0 < 30000; b0 += 1000) {
            imdb_buf q;
            imdb_buf_init(&q);
            imdb_buf_printf(&q, "INSERT INTO %s VALUES ", tn[i]);
            for (int k = b0; k < b0 + 1000; k++) imdb_buf_printf(&q, "%s(%d, %d, %d)", k > b0 ? ", " : "", k, k * 7, k * 3);
            imdb_buf_put_u8(&q, 0);
            SOFT(!imdb_buf_check(&q, &g_e) && run((const char *)q.p) == 0);
            imdb_buf_free(&q);
        }
    }
    SOFT(run("SET statement_memory = 1048576") == 0);
    SOFT(!strcmp(csv("SELECT a.id, b.v, c.w FROM a JOIN b ON a.id = b.id JOIN c ON c.id = b.id WHERE a.id = 5"),
                 "id,v,w\n5,35,15\n"));
    SOFT(!strcmp(csv("SELECT a.id, c.w FROM a, b, c WHERE a.id = b.id AND c.id = b.id AND b.v = 70"), "id,w\n10,30\n"));
    imdb_session_close(&g_s);
    imdb_close(db);
}

/* N (s91), the 12:5x review: every type through a chain's row set, as an item (its values and NULLs exactly the table's)
 * and as a later step's key (the rows of the two-table join of the same key: x0's ids are x1's one to one); USING at the
 * first step (its rows the model's; SELECT * and a bare USING column refused by name); views and catalog views as
 * relations (a view as the third relation, one view twice, three information_schema views joined) */
static void t_jkind_chain_types(void)
{
    const char *dir = test_tmpdir();
    imdb_err e = {0};
    CHECK(imdb_init(dir, false, NULL, &e) == 0);
    imdb_open_opts op = {.sync = 0};
    imdb_db *db = NULL;
    CHECK(imdb_open(dir, &op, &db, &e) == 0);
    if (!db) return;
    imdb_session_init(&g_s, db);
    SOFT(run("CREATE TYPE mood AS ENUM ('sad', 'ok', 'happy')") == 0);
    static const char *const cols =
        "(id INT64 PRIMARY KEY, sm SMALLINT, it INTEGER, n INT64, d DECIMAL(10,2), w DECIMAL(38,6), f FLOAT64, b BOOL, "
        "s TEXT, v VARCHAR(5), ts TIMESTAMP, tz TIMESTAMPTZ, dt DATE, tm TIME, u UUID, bt BYTEA, iv INTERVAL, m mood)";
    static const char *const rows[] = {
        "(1, 32767, 2147483647, 7, 99999999.99, 99999999999999999999999999999999.999999, 1.5e0, TRUE, 'x', 'abcde', "
        "TIMESTAMP '2026-01-01 00:00:00', TIMESTAMPTZ '2026-03-08 06:30:00+00', DATE '2026-01-02', TIME '23:59:59.999999', "
        "UUID '00000000-0000-0000-0000-000000000001', '\\x00ff', INTERVAL '1 day', 'happy')",
        "(2, -32768, -2147483648, 7, -0.01, -1.000001, -2.5e300, FALSE, '', '', TIMESTAMP '0001-01-01 00:00:00', "
        "TIMESTAMPTZ '2026-03-08 07:30:00+00', DATE '0001-01-01', TIME '00:00:00', UUID 'ffffffff-ffff-ffff-ffff-ffffffffffff', "
        "'\\x', INTERVAL '-3 months', 'sad')",
        "(3, 5, 5, 8, 99999999.99, -1.000001, 1.5e0, TRUE, 'x', 'abcde', TIMESTAMP '2026-01-01 00:00:00', "
        "TIMESTAMPTZ '2026-03-08 06:30:00+00', DATE '2026-01-02', TIME '23:59:59.999999', "
        "UUID '00000000-0000-0000-0000-000000000001', '\\x00ff', INTERVAL '1 day', 'happy')",
        "(4, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL)"};
    for (int k = 0; k < 3; k++) {
        char sql[512];
        snprintf(sql, sizeof sql, "CREATE TABLE x%d %s", k, cols);
        SOFT(run(sql) == 0);
        for (size_t r = 0; r < sizeof rows / sizeof *rows; r++) {
            char ins[1024];
            snprintf(ins, sizeof ins, "INSERT INTO x%d VALUES %s", k, rows[r]);
            SOFT(run(ins) == 0);
        }
    }
    static const char *const all = "sm, it, n, d, w, f, b, s, v, ts, tz, dt, tm, u, bt, iv, m";
    static char want[1 << 16], q[1024];
    for (int pass = 0; pass < 3; pass++) { /* in memory, from the lake, from the lake under cross_check */
        /* as items: x0's columns through the first step's row set, every value and NULL its table's */
        snprintf(want, sizeof want, "%s", csv("SELECT id, sm, it, n, d, w, f, b, s, v, ts, tz, dt, tm, u, bt, iv, m FROM x0 ORDER BY id"));
        snprintf(q, sizeof q, "SELECT x0.id, x0.sm, x0.it, x0.n, x0.d, x0.w, x0.f, x0.b, x0.s, x0.v, x0.ts, x0.tz, x0.dt, x0.tm, "
                              "x0.u, x0.bt, x0.iv, x0.m FROM x0 JOIN x1 ON x0.id = x1.id JOIN x2 ON x2.id = x1.id ORDER BY x0.id");
        const char *got = csv(q);
        SOFT(!strncmp(want, "id,", 3) && !strcmp(body(got), body(want)));
        if (strcmp(body(got), body(want))) fprintf(stderr, "    items: %.300s\n    want: %.300s\n", got, want);
        /* a NULL of each type through the row set: x1 NULL-extended at the first step, read at the last */
        got = csv("SELECT x1.sm, x1.it, x1.n, x1.d, x1.w, x1.f, x1.b, x1.s, x1.v, x1.ts, x1.tz, x1.dt, x1.tm, x1.u, x1.bt, x1.iv, "
                  "x1.m FROM x0 LEFT JOIN x1 ON x1.id = x0.id + 1000 JOIN x2 ON x2.id = x0.id ORDER BY x0.id");
        SOFT(!strcmp(body(got), ",,,,,,,,,,,,,,,,\n,,,,,,,,,,,,,,,,\n,,,,,,,,,,,,,,,,\n,,,,,,,,,,,,,,,,\n"));
        /* as a later step's key: each column of x1 through the row set, against the two-table join of that key */
        static const char *const key[] = {"sm", "it", "n", "d", "w", "f", "b", "s", "v", "ts", "tz", "dt", "tm", "u", "bt", "iv", "m"};
        for (size_t c = 0; c < sizeof key / sizeof *key; c++) {
            char q2[512];
            snprintf(q2, sizeof q2, "SELECT x1.id, x2.id FROM x1 JOIN x2 ON x2.%s = x1.%s ORDER BY x1.id, x2.id", key[c], key[c]);
            snprintf(want, sizeof want, "%s", csv(q2));
            snprintf(q, sizeof q, "SELECT x1.id, x2.id FROM x0 JOIN x1 ON x0.id = x1.id JOIN x2 ON x2.%s = x1.%s ORDER BY x1.id, "
                                  "x2.id", key[c], key[c]);
            got = csv(q);
            bool ok = !strncmp(want, "id,id", 5) && !strcmp(body(got), body(want));
            if (!ok) fprintf(stderr, "    key %s: %.200s\n    want: %.200s\n", key[c], got, want);
            SOFT(ok);
        }
        if (!pass) SOFT(run("CHECKPOINT") == 0);
        if (pass == 1) SOFT(run("SET cross_check = on") == 0);
    }
    SOFT(run("SET cross_check = off") == 0);
    (void)all;
    /* USING at the first step: the rows of its ON twin; SELECT * and a bare USING column refused by name */
    SOFT(run("CREATE TABLE ua (id INT64 PRIMARY KEY, k INT64)") == 0 && run("CREATE TABLE ub (id INT64 PRIMARY KEY, k INT64)") == 0);
    SOFT(run("CREATE TABLE uc (id INT64 PRIMARY KEY, kk INT64)") == 0);
    SOFT(run("INSERT INTO ua VALUES (1, 1), (2, 2), (3, NULL)") == 0 && run("INSERT INTO ub VALUES (11, 1), (12, 1), (13, 3)") == 0);
    SOFT(run("INSERT INTO uc VALUES (21, 1), (22, 2)") == 0);
    snprintf(want, sizeof want, "%s", csv("SELECT ua.id, ub.id, uc.id FROM ua JOIN ub ON ua.k = ub.k JOIN uc ON uc.kk = ub.k "
                                          "ORDER BY 1, 2, 3"));
    const char *ug = csv("SELECT ua.id, ub.id, uc.id FROM ua JOIN ub USING (k) JOIN uc ON uc.kk = ub.k ORDER BY 1, 2, 3");
    SOFT(!strcmp(body(ug), body(want)) && !strncmp(want, "id,id,id\n", 9));
    /* N (s96): SELECT * with USING, PostgreSQL's columns: the merged k (ua's), ua's others, ub's others, then uc's */
    snprintf(want, sizeof want, "%s", csv("SELECT ua.k, ua.id, ub.id, uc.id, uc.kk FROM ua JOIN ub ON ua.k = ub.k JOIN uc ON "
                                          "uc.kk = ub.k ORDER BY 2, 3, 4"));
    const char *us = csv("SELECT * FROM ua JOIN ub USING (k) JOIN uc ON uc.kk = ub.k ORDER BY 2, 3, 4");
    SOFT(!strcmp(us, want) && !strncmp(want, "k,id,id,id,kk\n", 14));
    /* N (s93): a bare USING column is the merged one, ua's at an INNER step: each form against its twin naming ua.k */
    static const char *const bare[][2] = {
        {"SELECT k FROM ua JOIN ub USING (k) JOIN uc ON uc.kk = ub.k ORDER BY 1",
         "SELECT ua.k FROM ua JOIN ub ON ua.k = ub.k JOIN uc ON uc.kk = ub.k ORDER BY 1"},
        {"SELECT ua.id FROM ua JOIN ub USING (k) JOIN uc ON uc.kk = ub.k WHERE k = 1 ORDER BY 1",
         "SELECT ua.id FROM ua JOIN ub ON ua.k = ub.k JOIN uc ON uc.kk = ub.k WHERE ua.k = 1 ORDER BY 1"},
        {"SELECT k, COUNT(*) FROM ua JOIN ub USING (k) JOIN uc ON uc.kk = ub.k GROUP BY k ORDER BY 1",
         "SELECT ua.k, COUNT(*) FROM ua JOIN ub ON ua.k = ub.k JOIN uc ON uc.kk = ub.k GROUP BY ua.k ORDER BY 1"},
        {"SELECT ua.id, ub.id FROM ua JOIN ub USING (k) JOIN uc ON uc.kk = ub.k ORDER BY k, 1, 2",
         "SELECT ua.id, ub.id FROM ua JOIN ub ON ua.k = ub.k JOIN uc ON uc.kk = ub.k ORDER BY ua.k, 1, 2"},
        {"SELECT ua.id, ub.id FROM ua JOIN ub USING (k) JOIN uc ON uc.kk = k ORDER BY 1, 2",
         "SELECT ua.id, ub.id FROM ua JOIN ub ON ua.k = ub.k JOIN uc ON uc.kk = ua.k ORDER BY 1, 2"},
        {"SELECT ua.id, k + 1 FROM ua JOIN ub USING (k) JOIN uc ON uc.kk = ub.k ORDER BY 1, 2",
         "SELECT ua.id, ua.k + 1 FROM ua JOIN ub ON ua.k = ub.k JOIN uc ON uc.kk = ub.k ORDER BY 1, 2"},
    };
    for (size_t i = 0; i < sizeof bare / sizeof *bare; i++) {
        snprintf(want, sizeof want, "%s", csv(bare[i][1]));
        const char *g = csv(bare[i][0]);
        bool ok = strncmp(want, "ERR", 3) && strchr(body(want), '\n') && !strcmp(body(g), body(want));
        if (!ok) fprintf(stderr, "    bare %zu: %.200s\n    its twin: %.200s\n", i, g, want);
        SOFT(ok);
    }
    snprintf(want, sizeof want, "%s", csv("SELECT ua.k AS k, ua.id FROM ua JOIN ub ON ua.k = ub.k JOIN uc ON uc.kk = ub.k ORDER BY k"));
    SOFT(strncmp(want, "ERR", 3) && strchr(body(want), '\n') &&
         !strcmp(body(csv("SELECT ua.k AS k, ua.id FROM ua JOIN ub USING (k) JOIN uc ON uc.kk = ub.k ORDER BY k")), body(want)));
    /* views and catalog views as relations */
    SOFT(run("CREATE VIEW vb AS SELECT id, k FROM ub") == 0);
    snprintf(want, sizeof want, "%s", csv("SELECT ua.id, ub.id, uc.id FROM ua JOIN uc ON uc.kk = ua.k JOIN ub ON ub.k = ua.k ORDER BY 1, 2, 3"));
    SOFT(!strcmp(body(csv("SELECT ua.id, vb.id, uc.id FROM ua JOIN uc ON uc.kk = ua.k JOIN vb ON vb.k = ua.k ORDER BY 1, 2, 3")), body(want)) &&
         strncmp(want, "ERR", 3) && strchr(body(want), '\n'));
    snprintf(want, sizeof want, "%s", csv("SELECT v1.id, ua.id, v2.id FROM ub AS v1 JOIN ua ON ua.k = v1.k JOIN ub AS v2 ON v2.k = ua.k "
                                          "ORDER BY 1, 2, 3"));
    SOFT(!strcmp(body(csv("SELECT v1.id, ua.id, v2.id FROM vb AS v1 JOIN ua ON ua.k = v1.k JOIN vb AS v2 ON v2.k = ua.k "
                          "ORDER BY 1, 2, 3")), body(want)) && strncmp(want, "ERR", 3));
    const char *cat = csv("SELECT c.column_name, k.constraint_name FROM information_schema.tables AS t JOIN information_schema.columns "
                          "AS c ON c.table_name = t.table_name LEFT JOIN information_schema.key_column_usage AS k ON "
                          "k.table_name = c.table_name AND k.column_name = c.column_name WHERE t.table_name = 'ua' ORDER BY c.column_name");
    SOFT(!strcmp(cat, "column_name,constraint_name\n\"id\",\"ua_pkey\"\n\"k\",\n"));
    if (strcmp(cat, "column_name,constraint_name\n\"id\",\"ua_pkey\"\n\"k\",\n")) fprintf(stderr, "    catalog: %.300s\n", cat);
    {
        char ddl[1024];
        int dn = snprintf(ddl, sizeof ddl, "CREATE TABLE wc (id INT64 PRIMARY KEY");
        for (int i = 1; i < 60 && dn > 0 && (size_t)dn < sizeof ddl; i++) dn += snprintf(ddl + dn, sizeof ddl - (size_t)dn, ", c%d INT64", i);
        if (dn > 0 && (size_t)dn < sizeof ddl) snprintf(ddl + dn, sizeof ddl - (size_t)dn, ")");
        SOFT(run(ddl) == 0);
        SOFT(run("CREATE TABLE wa (id INT64 PRIMARY KEY, c1 INT64, c2 INT64, c3 INT64, c4 INT64, c5 INT64, c6 INT64, c7 INT64, "
                 "c8 INT64, c9 INT64)") == 0);
        SOFT(run("CREATE TABLE wb (id INT64 PRIMARY KEY, c1 INT64, c2 INT64, c3 INT64, c4 INT64, c5 INT64, c6 INT64, c7 INT64, "
                 "c8 INT64, c9 INT64)") == 0);
        SOFT(run("INSERT INTO wa (id, c1) VALUES (1, 5)") == 0 && run("INSERT INTO wb (id, c1) VALUES (1, 6)") == 0);
        SOFT(run("INSERT INTO wc (id, c1) VALUES (1, 7)") == 0);
        /* step 2 holds wa.c1, wb.c1, wa.id and wb.id kept and wc's 60: 64 */
        SOFT(!strcmp(csv("SELECT wa.c1, wb.c1, wc.c1 FROM wa JOIN wb ON wa.id = wb.id JOIN wc ON wc.id = wb.id"), "c1,c1,c1\n5,6,7\n"));
        /* step 2 holds 68 columns whole (wa and wb's 8 kept and wc's 60): N slice 2a projects it, wc carrying the two it reads */
        SOFT(!strcmp(csv("SELECT wa.c1, wa.c2, wa.c3, wa.c4, wa.c5, wb.c1, wc.c1 FROM wa JOIN wb ON wa.id = wb.id JOIN wc ON "
                         "wc.id = wb.id"), "c1,c2,c3,c4,c5,c1,c1\n5,,,,,6,7\n"));
        /* SELECT * reads every column: step 2 the row set's 20 and wc's 60, refused by its step; two tables' 70 likewise */
        const char *g = csv("SELECT * FROM wa JOIN wb ON wa.id = wb.id JOIN wc ON wc.id = wb.id");
        bool ok = !strncmp(g, "ERR ", 4) && strstr(g, "its step 2 (wc) reads 80 columns of its two sides, a join at most 64");
        const char *g2 = csv("SELECT * FROM wa JOIN wc ON wa.id = wc.id");
        ok = ok && !strncmp(g2, "ERR ", 4) && strstr(g2, "a join reads at most 64 of its two tables' columns: this one reads 70");
        if (!ok) fprintf(stderr, "    width2: %.200s\n", g2);
        SOFT(!strcmp(csv("SELECT COUNT(*), MAX(wc.c1) FROM wa JOIN wc ON wa.id = wc.id"), "count,max_c1\n1,7\n"));
        if (!ok) fprintf(stderr, "    width: %.200s\n", g);
        SOFT(ok);
    }
    imdb_session_close(&g_s);
    imdb_close(db);
}

/* N (s91), the 13:1x review: a chain prepared, described and executed through the API as a driver's Parse, Describe and
 * Bind do: the describe's columns (type, scale) the run's, its parameters' types each use's ($1 in WHERE pushed to step 1,
 * in a later step's ON, in the select list, a typed NULL), the rows the literal twin's */
static const char *render_res(imdb_result *r)
{
    imdb_buf b;
    imdb_buf_init(&b);
    if (r->has_rows) imdb_result_render(r, true, &b);
    else imdb_buf_put_str(&b, r->status);
    if (imdb_buf_check(&b, &g_e)) snprintf(g_out, sizeof g_out, "ERR render");
    else snprintf(g_out, sizeof g_out, "%.*s", (int)b.len, (const char *)b.p);
    imdb_buf_free(&b);
    return g_out;
}

static void t_jkind_chain_prepared(void)
{
    const char *dir = test_tmpdir();
    imdb_err e = {0};
    CHECK(imdb_init(dir, false, NULL, &e) == 0);
    imdb_open_opts op = {.sync = 0};
    imdb_db *db = NULL;
    CHECK(imdb_open(dir, &op, &db, &e) == 0);
    if (!db) return;
    imdb_session_init(&g_s, db);
    SOFT(run("CREATE TABLE pa (id INT64 PRIMARY KEY, x INT64, s TEXT)") == 0);
    SOFT(run("CREATE TABLE pb (id INT64 PRIMARY KEY, y INT64)") == 0);
    SOFT(run("CREATE TABLE pc (id INT64 PRIMARY KEY, z DECIMAL(10,2))") == 0);
    SOFT(run("INSERT INTO pa VALUES (1, 10, 'p'), (2, 20, 'q'), (3, NULL, NULL), (4, 30, 'p')") == 0);
    SOFT(run("INSERT INTO pb VALUES (1, 10), (2, 20), (3, 30), (4, 30)") == 0);
    SOFT(run("INSERT INTO pc VALUES (10, 1.50), (20, 2.25), (30, NULL)") == 0);
    static const struct {
        const char *q, *twin;
        uint8_t np, pty[2], psc[2];
        imdb_value pv[2];
    } c[] = {
        {"SELECT pa.id, pc.z, pa.s FROM pa JOIN pb ON pa.x = pb.y JOIN pc ON pc.id = pb.y WHERE pa.id = $1 ORDER BY 1",
         "SELECT pa.id, pc.z, pa.s FROM pa JOIN pb ON pa.x = pb.y JOIN pc ON pc.id = pb.y WHERE pa.id = 2 ORDER BY 1",
         1, {IMDB_T_INT64}, {0}, {{.type = IMDB_T_INT64, .i = 2}}},
        {"SELECT pa.id, pc.z FROM pa JOIN pb ON pa.id = pb.id LEFT JOIN pc ON pc.id = pb.y AND pc.z > $1 ORDER BY 1",
         "SELECT pa.id, pc.z FROM pa JOIN pb ON pa.id = pb.id LEFT JOIN pc ON pc.id = pb.y AND pc.z > 2.00 ORDER BY 1",
         1, {IMDB_T_DECIMAL}, {2}, {{.type = IMDB_T_DECIMAL, .scale = 2, .i = 200}}},
        {"SELECT pa.id, $1 + pc.z, pb.y FROM pa JOIN pb ON pa.id = pb.id JOIN pc ON pc.id = pb.y ORDER BY 1",
         "SELECT pa.id, 1.25 + pc.z, pb.y FROM pa JOIN pb ON pa.id = pb.id JOIN pc ON pc.id = pb.y ORDER BY 1",
         1, {IMDB_T_DECIMAL}, {2}, {{.type = IMDB_T_DECIMAL, .scale = 2, .i = 125}}},
        {"SELECT pa.id FROM pa JOIN pb ON pa.id = pb.id JOIN pc ON pc.id = pb.y WHERE pa.s = $1 OR $1 IS NULL ORDER BY 1",
         "SELECT pa.id FROM pa JOIN pb ON pa.id = pb.id JOIN pc ON pc.id = pb.y ORDER BY 1",
         1, {IMDB_T_TEXT}, {0}, {{.type = IMDB_T_TEXT, .null = true}}},
        {"SELECT pb.id, COUNT(*) FROM pa, pb, pc WHERE pa.x = pb.y AND pc.id = pb.y AND pa.s = $1 AND pb.id >= $2 GROUP BY pb.id "
         "ORDER BY 1",
         "SELECT pb.id, COUNT(*) FROM pa, pb, pc WHERE pa.x = pb.y AND pc.id = pb.y AND pa.s = 'p' AND pb.id >= 2 GROUP BY pb.id "
         "ORDER BY 1",
         2, {IMDB_T_TEXT, IMDB_T_INT64}, {0, 0}, {{.type = IMDB_T_TEXT, .s = (const uint8_t *)"p", .len = 1}, {.type = IMDB_T_INT64, .i = 2}}},
    };
    /* the 13:3x review: a nested statement's outer reference to the first relation, nothing else naming the column (pa.x):
     * the keep rule carries it through the step's row set (an item, WHERE EXISTS, two outer columns of two relations) */
    SOFT(run("CREATE TABLE pd (id INT64 PRIMARY KEY, k INT64)") == 0 && run("INSERT INTO pd VALUES (1, 10), (2, 10), (3, 30)") == 0);
    SOFT(!strcmp(body(csv("SELECT pa.id, (SELECT COUNT(*) FROM pd WHERE pd.k = pa.x) FROM pa JOIN pb ON pa.id = pb.id JOIN pc ON "
                          "pc.id = pb.y ORDER BY 1")), "1,2\n2,0\n3,0\n4,1\n"));
    SOFT(!strcmp(body(csv("SELECT pa.id FROM pa JOIN pb ON pa.id = pb.id JOIN pc ON pc.id = pb.y WHERE EXISTS (SELECT 1 FROM pd "
                          "WHERE pd.k = pa.x) ORDER BY 1")), "1\n4\n"));
    SOFT(!strcmp(body(csv("SELECT pb.id, (SELECT MAX(pd.id) FROM pd WHERE pd.k = pa.x AND pd.id <> pb.id) FROM pa JOIN pb ON "
                          "pa.id = pb.id JOIN pc ON pc.id = pb.y ORDER BY 1")), "1,2\n2,\n3,\n4,3\n"));
    const char *ca = csv("SELECT pa.id FROM pa JOIN pb ON pa.id = pb.id JOIN pc ON pc.id = pb.y WHERE pa.id IN (SELECT pd.id FROM "
                         "pd WHERE pd.k = pa.x UNION ALL SELECT 99)");
    SOFT(!strncmp(ca, "ERR ", 4) && strstr(ca, "correlated set operations are a later step"));
    if (strncmp(ca, "ERR ", 4) || !strstr(ca, "correlated set operations are a later step")) fprintf(stderr, "    arm: %.200s\n", ca);
    for (size_t i = 0; i < sizeof c / sizeof *c; i++) {
        char name[16];
        snprintf(name, sizeof name, "cp%zu", i);
        imdb_err_clear(&g_e);
        SOFT(imdb_prepare(&g_s, name, c[i].q, strlen(c[i].q), &g_e) == 0);
        imdb_param_desc pd[IMDB_MAX_PARAMS];
        uint16_t npd = 0;
        imdb_result dr, xr;
        imdb_err_clear(&g_e);
        int drc = imdb_describe(&g_s, name, &dr, pd, &npd, &g_e);
        SOFT(drc == 0 && npd == c[i].np);
        for (uint16_t k = 0; !drc && k < npd && k < 2; k++) {
            bool ok = pd[k].type == c[i].pty[k] && (pd[k].type != IMDB_T_DECIMAL || pd[k].scale == c[i].psc[k]);
            if (!ok) fprintf(stderr, "    case %zu $%u: type %u scale %u\n", i, k + 1u, pd[k].type, pd[k].scale);
            SOFT(ok);
        }
        imdb_err_clear(&g_e);
        int xrc = imdb_execute(&g_s, name, c[i].pv, c[i].np, &xr, &g_e);
        SOFT(xrc == 0);
        if (xrc) fprintf(stderr, "    case %zu: %s\n", i, g_e.msg);
        if (!drc && !xrc) { /* the describe's columns the run's */
            bool same = dr.ncols == xr.ncols;
            for (uint16_t k = 0; same && k < dr.ncols; k++)
                same = dr.ctype[k] == xr.ctype[k] && dr.cscale[k] == xr.cscale[k] && !strcmp(dr.names[k], xr.names[k]);
            if (!same) fprintf(stderr, "    case %zu: the describe's columns are not the run's\n", i);
            SOFT(same);
        }
        if (!drc) imdb_result_free(&dr);
        static char got[1 << 14];
        snprintf(got, sizeof got, "%s", xrc ? "ERR" : render_res(&xr));
        if (!xrc) imdb_result_free(&xr);
        const char *want = csv(c[i].twin);
        bool eq = strncmp(want, "ERR", 3) && !strcmp(body(got), body(want)) && strchr(body(want), '\n');
        if (!eq) fprintf(stderr, "    case %zu: %.200s\n    want: %.200s\n", i, got, want);
        SOFT(eq);
    }
    imdb_session_close(&g_s);
    imdb_close(db);
}

/* a query's template filled: each "%s" in turn by arg[0..2] (text, never a format) */
static void wide_sub(char *out, size_t n, const char *tpl, const char *const arg[3])
{
    size_t o = 0;
    int k = 0;
    for (const char *p = tpl; *p && o + 1 < n; p++) {
        if (p[0] == '%' && p[1] == 's' && k < 3) {
            for (const char *a = arg[k++]; *a && o + 1 < n; a++) out[o++] = *a;
            p++;
            continue;
        }
        out[o++] = *p;
    }
    out[o] = 0;
}

/* N slice 2a: a join of tables holding more than 64 columns together: wl and wr (40 columns each) against nl and nr, which
 * hold the columns the queries read with the same values. Each query, its tables substituted, answers its twin's rows, in
 * memory, from the lake and under cross_check (both plans: wr's k indexed, so the index join too), the wide ones projected
 * and the twins not; a chain of three wide relations, a derived table as a wide side, a correlated subquery reading wr's
 * columns, every join kind; prepared and described; SELECT * and 65 columns read refused by name; a view of one refused */
static void t_jkind_wide(void)
{
    const char *dir = test_tmpdir();
    imdb_err e = {0};
    CHECK(imdb_init(dir, false, NULL, &e) == 0);
    imdb_open_opts op = {.sync = 0};
    imdb_db *db = NULL;
    CHECK(imdb_open(dir, &op, &db, &e) == 0);
    if (!db) return;
    imdb_session_init(&g_s, db);
    char ddl[1024];
    int dn = snprintf(ddl, sizeof ddl, "CREATE TABLE wl (id INT64 PRIMARY KEY");
    for (int i = 1; i < 40 && dn > 0 && (size_t)dn < sizeof ddl; i++) dn += snprintf(ddl + dn, sizeof ddl - (size_t)dn, ", c%d INT64", i);
    if (dn > 0 && (size_t)dn < sizeof ddl) snprintf(ddl + dn, sizeof ddl - (size_t)dn, ")");
    SOFT(run(ddl) == 0);
    dn = snprintf(ddl, sizeof ddl, "CREATE TABLE wr (id INT64 PRIMARY KEY, k INT64");
    for (int i = 1; i < 39 && dn > 0 && (size_t)dn < sizeof ddl; i++) dn += snprintf(ddl + dn, sizeof ddl - (size_t)dn, ", c%d TEXT", i);
    if (dn > 0 && (size_t)dn < sizeof ddl) snprintf(ddl + dn, sizeof ddl - (size_t)dn, ")");
    SOFT(run(ddl) == 0);
    SOFT(run("CREATE TABLE nl (id INT64 PRIMARY KEY, c1 INT64, c35 INT64, c39 INT64)") == 0);
    SOFT(run("CREATE TABLE nr (id INT64 PRIMARY KEY, k INT64, c37 TEXT, c38 TEXT)") == 0);
    SOFT(run("CREATE INDEX wr_k ON wr (k)") == 0 && run("CREATE INDEX nr_k ON nr (k)") == 0);
    for (int i = 1; i <= 30; i++) {
        char v35[24], v38[24], q[256];
        if (i % 5) snprintf(v35, sizeof v35, "%d", (i * 3) % 11);
        else snprintf(v35, sizeof v35, "NULL");
        if (i % 6) snprintf(v38, sizeof v38, "'s%d'", (i * 5) % 13);
        else snprintf(v38, sizeof v38, "NULL");
        for (int w = 0; w < 2; w++) {
            snprintf(q, sizeof q, "INSERT INTO %s (id, c1, c35, c39) VALUES (%d, %d, %s, %d)", w ? "nl" : "wl", i, i % 7, v35, i % 4);
            SOFT(run(q) == 0);
            snprintf(q, sizeof q, "INSERT INTO %s (id, k, c37, c38) VALUES (%d, %d, 't%d', %s)", w ? "nr" : "wr", 100 + i, i % 9,
                     i % 3, v38);
            SOFT(run(q) == 0);
        }
    }
    /* each a template of %s in the order L, R, L (its relations' tables); the twin the same text over nl, nr */
    static const char *const qs[] = {
        "SELECT COUNT(*) FROM %s AS L JOIN %s AS R ON L.id = R.k",
        "SELECT L.id, R.id, R.c38, L.c35 FROM %s AS L JOIN %s AS R ON L.c1 = R.k WHERE R.c38 > 's3' ORDER BY 1, 2",
        "SELECT L.id, R.id FROM %s AS L LEFT JOIN %s AS R ON R.k = L.c35 ORDER BY 1, 2",
        "SELECT L.id, R.id FROM %s AS L RIGHT JOIN %s AS R ON R.k = L.c35 AND L.c39 > 1 ORDER BY 1, 2",
        "SELECT L.id, R.id FROM %s AS L FULL JOIN %s AS R ON R.k = L.c39 + 5 ORDER BY 1, 2",
        "SELECT R.c37, SUM(L.c35), COUNT(*) FROM %s AS L JOIN %s AS R ON L.c1 = R.k GROUP BY R.c37 ORDER BY 1",
        "SELECT DISTINCT L.c39, R.c37 FROM %s AS L JOIN %s AS R ON L.c1 = R.k ORDER BY 1, 2",
        "SELECT L.id, R.id, SUM(L.c35) OVER (ORDER BY L.id, R.id) FROM %s AS L JOIN %s AS R ON L.c1 = R.k AND L.c35 < 5 ORDER BY 1, 2",
        "SELECT L.id, (SELECT COUNT(*) FROM nr AS z WHERE z.c38 = R.c38) FROM %s AS L JOIN %s AS R ON L.c39 = R.k ORDER BY 1, 2",
        "SELECT d.id, R.id FROM (SELECT * FROM %s) AS d JOIN %s AS R ON R.k = d.c1 WHERE d.c39 = 2 ORDER BY 1, 2",
        "SELECT L.id, R.id, L2.id FROM %s AS L JOIN %s AS R ON L.c1 = R.k JOIN %s AS L2 ON L2.c39 = L.c39 AND L2.id < L.id "
        "WHERE R.c38 IS NOT NULL ORDER BY 1, 2, 3",
    };
    static char want[1 << 16], q[1024], qn[1024];
    for (int pass = 0; pass < 3; pass++) { /* in memory, from the lake, from the lake under cross_check */
        for (size_t i = 0; i < sizeof qs / sizeof *qs; i++) {
            static const char *const na[3] = {"nl", "nr", "nl"}, *const wa[3] = {"wl", "wr", "wl"};
            wide_sub(qn, sizeof qn, qs[i], na);
            wide_sub(q, sizeof q, qs[i], wa);
            uint64_t p0 = imdb_sql_joins_projected();
            bool kn = getenv("IMDB_JOIN_PROJECT") != NULL; /* the twin never projected (a wrong map would agree with itself) */
            imdb_sql_set_join_project(false);
            snprintf(want, sizeof want, "%s", csv(qn));
            imdb_sql_set_join_project(kn);
            uint64_t p1 = imdb_sql_joins_projected();
            const char *got = csv(q);
            uint64_t p2 = imdb_sql_joins_projected();
            bool ok = strncmp(want, "ERR", 3) && strchr(body(want), '\n') && !strcmp(body(got), body(want)) &&
                      p1 == p0 && p2 > p1;
            if (!ok) fprintf(stderr, "    pass %d query %zu: %.200s\n    want: %.200s\n", pass, i, got, want);
            SOFT(ok);
        }
        if (!pass) SOFT(run("CHECKPOINT") == 0);
        if (pass == 1) SOFT(run("SET cross_check = on") == 0);
    }
    SOFT(run("SET cross_check = off") == 0);
    /* EXPLAIN of a wide two-table join answers (its plan, each side's path), and a view of 40 columns as a wide side gives the
     * twin's rows, projected */
    {
        const char *xg = csv("EXPLAIN SELECT wl.c1, wr.c38 FROM wl JOIN wr ON wl.c1 = wr.k WHERE wl.c35 > 1");
        SOFT(strncmp(xg, "ERR", 3) && strstr(xg, "join") && strstr(xg, "wl JOIN wr"));
        if (!strncmp(xg, "ERR", 3)) fprintf(stderr, "    explain: %.200s\n", xg);
        char vd[1024];
        int vn = snprintf(vd, sizeof vd, "CREATE VIEW vwl AS SELECT id");
        for (int i = 1; i < 40 && vn > 0 && (size_t)vn < sizeof vd; i++) vn += snprintf(vd + vn, sizeof vd - (size_t)vn, ", c%d", i);
        if (vn > 0 && (size_t)vn < sizeof vd) snprintf(vd + vn, sizeof vd - (size_t)vn, " FROM wl");
        SOFT(run(vd) == 0);
        snprintf(want, sizeof want, "%s", csv("SELECT L.id, R.c38 FROM nl AS L JOIN nr AS R ON L.c1 = R.k ORDER BY 1, 2"));
        uint64_t p0 = imdb_sql_joins_projected();
        const char *vg = csv("SELECT v.id, R.c38 FROM vwl AS v JOIN wr AS R ON v.c1 = R.k ORDER BY 1, 2");
        SOFT(strncmp(want, "ERR", 3) && strchr(body(want), '\n') && !strcmp(body(vg), body(want)) && imdb_sql_joins_projected() > p0);
        if (strcmp(body(vg), body(want))) fprintf(stderr, "    view side: %.200s\n    want: %.200s\n", vg, want);
    }
    /* prepared and described: the describe's columns the run's, the rows the twin's */
    SOFT(run("PREPARE wp AS SELECT L.id, R.c38 FROM wl AS L JOIN wr AS R ON L.c1 = R.k WHERE L.c35 >= $1 ORDER BY 1, 2") == 0);
    imdb_param_desc pd[IMDB_MAX_PARAMS];
    uint16_t npd = 0;
    imdb_result dr;
    imdb_err_clear(&g_e);
    int drc = imdb_describe(&g_s, "wp", &dr, pd, &npd, &g_e);
    SOFT(drc == 0 && npd == 1 && pd[0].type == IMDB_T_INT64);
    if (!drc) {
        SOFT(dr.ncols == 2 && dr.ctype[0] == IMDB_T_INT64 && dr.ctype[1] == IMDB_T_TEXT);
        imdb_result_free(&dr);
    }
    snprintf(want, sizeof want, "%s", csv("SELECT L.id, R.c38 FROM nl AS L JOIN nr AS R ON L.c1 = R.k WHERE L.c35 >= 4 ORDER BY 1, 2"));
    SOFT(strncmp(want, "ERR", 3) && !strcmp(body(csv("EXECUTE wp (4)")), body(want)));
    /* refused by name: SELECT * of two (80), reading 65 columns; a view of such a join (format 1's binders read 64) */
    const char *g = csv("SELECT * FROM wl JOIN wr ON wl.id = wr.k");
    SOFT(!strncmp(g, "ERR ", 4) && strstr(g, "a join reads at most 64 of its two tables' columns: this one reads 80"));
    char many[4096]; /* 39 items (a SELECT holds 64), 26 more columns read in WHERE, the ON's two: 67 read */
    int mn = snprintf(many, sizeof many, "SELECT wl.c1");
    for (int i = 2; i < 40 && mn > 0 && (size_t)mn < sizeof many; i++) mn += snprintf(many + mn, sizeof many - (size_t)mn, ", wl.c%d", i);
    if (mn > 0 && (size_t)mn < sizeof many) mn += snprintf(many + mn, sizeof many - (size_t)mn, " FROM wl JOIN wr ON wl.id = wr.k WHERE wr.c1 IS NULL");
    for (int i = 2; i < 27 && mn > 0 && (size_t)mn < sizeof many; i++) mn += snprintf(many + mn, sizeof many - (size_t)mn, " OR wr.c%d IS NULL", i);
    g = csv(many);
    SOFT(!strncmp(g, "ERR ", 4) && strstr(g, "this one reads 67"));
    if (strncmp(g, "ERR ", 4) || !strstr(g, "this one reads 67")) fprintf(stderr, "    many: %.200s\n", g);
    g = csv("CREATE VIEW wv AS SELECT L.id FROM wl AS L JOIN wr AS R ON L.id = R.k");
    SOFT(!strncmp(g, "ERR ", 4) && strstr(g, "a view's query joins tables of more than 64 columns together"));
    /* the 13:5x review #1: a view over a view whose join grew past 64 columns after its CREATE (33 + 31, then an ADD): reading
     * the inner view answers (projected), a view over it is refused by name (expand_view clears deps, never vbind) */
    {
        char d1[1024], d2[1024];
        int n1 = snprintf(d1, sizeof d1, "CREATE TABLE va (id INT64 PRIMARY KEY");
        for (int i = 1; i < 33 && n1 > 0 && (size_t)n1 < sizeof d1; i++) n1 += snprintf(d1 + n1, sizeof d1 - (size_t)n1, ", a%d INT64", i);
        if (n1 > 0 && (size_t)n1 < sizeof d1) snprintf(d1 + n1, sizeof d1 - (size_t)n1, ")");
        int n2 = snprintf(d2, sizeof d2, "CREATE TABLE vb (id INT64 PRIMARY KEY");
        for (int i = 1; i < 31 && n2 > 0 && (size_t)n2 < sizeof d2; i++) n2 += snprintf(d2 + n2, sizeof d2 - (size_t)n2, ", b%d INT64", i);
        if (n2 > 0 && (size_t)n2 < sizeof d2) snprintf(d2 + n2, sizeof d2 - (size_t)n2, ")");
        SOFT(run(d1) == 0 && run(d2) == 0);
        SOFT(run("INSERT INTO va (id, a1) VALUES (1, 10), (2, 20)") == 0 && run("INSERT INTO vb (id, b1) VALUES (1, 5), (2, 6)") == 0);
        SOFT(run("CREATE VIEW vi AS SELECT va.id, va.a1, vb.b1 FROM va JOIN vb ON va.id = vb.id") == 0); /* 64: taken */
        /* 65: refused (the 14:2x finding: a view's join holds 64), taken under the knob as an older binary took it */
        const char *add = csv("ALTER TABLE vb ADD COLUMN bx INT64");
        SOFT(!strncmp(add, "ERR ", 4) && strstr(add, "view vi would join tables of more than 64 columns together"));
        imdb_sql_set_add_unchecked(true);
        SOFT(run("ALTER TABLE vb ADD COLUMN bx INT64") == 0);
        imdb_sql_set_add_unchecked(false);
        SOFT(!strcmp(body(csv("SELECT id, a1, b1 FROM vi ORDER BY id")), "1,10,5\n2,20,6\n"));
        const char *vo = csv("CREATE VIEW vo AS SELECT id FROM vi");
        SOFT(!strncmp(vo, "ERR ", 4) && strstr(vo, "a view's query joins tables of more than 64 columns together"));
        if (strncmp(vo, "ERR ", 4) || !strstr(vo, "joins tables of more than 64")) fprintf(stderr, "    view over a view: %.200s\n", vo);
        imdb_verify_report vr; /* VERIFY's re-bind against the catalog as it stands: vi read projected, not refused */
        memset(&vr, 0, sizeof vr);
        imdb_err_clear(&g_e);
        SOFT(imdb_verify(db, &vr, &g_e) == 0);
        if (g_e.code) fprintf(stderr, "    verify: %.200s\n", g_e.msg);
    }
    imdb_session_close(&g_s);
    imdb_close(db);
}

static int srun_s(imdb_session *s, const char *sql)
{
    imdb_result r;
    imdb_err_clear(&g_e);
    int rc = imdb_exec_one(s, sql, strlen(sql), NULL, 0, &r, &g_e);
    if (!rc) imdb_result_free(&r);
    return rc;
}

/* N (s91), the 15:44 review: a chain is a read form of its own, held to the rules of every read: a role lacking SELECT on
 * its third relation refused (the run and a describe), no step run; a SERIALIZABLE writer that read a table only as a
 * chain's third relation refused after a commit to it (and not after one to another table); AS OF answering the commit's
 * rows, and a history error below the third relation's horizon; FOR UPDATE refused before any step */
static void t_jkind_chain_reads(void)
{
    const char *dir = test_tmpdir();
    imdb_err e = {0};
    CHECK(imdb_init(dir, false, NULL, &e) == 0);
    imdb_open_opts op = {.sync = 0};
    imdb_db *db = NULL;
    CHECK(imdb_open(dir, &op, &db, &e) == 0);
    if (!db) return;
    imdb_session r, b;
    imdb_session_init(&g_s, db);
    imdb_session_init(&r, db);
    imdb_session_init(&b, db);
    SOFT(run("CREATE TABLE ca (id INT64 PRIMARY KEY, x INT64)") == 0 && run("CREATE TABLE cb (id INT64 PRIMARY KEY, y INT64)") == 0);
    SOFT(run("CREATE TABLE cc (id INT64 PRIMARY KEY, z INT64)") == 0 && run("CREATE TABLE cd (id INT64 PRIMARY KEY)") == 0);
    SOFT(run("INSERT INTO ca VALUES (1, 1), (2, 2)") == 0 && run("INSERT INTO cb VALUES (1, 1), (2, 2)") == 0);
    SOFT(run("INSERT INTO cc VALUES (1, 10), (2, 20)") == 0);
    static const char q3[] = "SELECT ca.id, cc.z FROM ca JOIN cb ON ca.id = cb.id JOIN cc ON cc.id = cb.y";
    /* privileges: SELECT on ca and cb alone */
    SOFT(run("CREATE ROLE rr") == 0 && run("GRANT SELECT ON ca TO rr") == 0 && run("GRANT SELECT ON cb TO rr") == 0);
    r.enforce = true;
    r.role = imdb_role_by_name(db, "rr")->id;
    uint64_t s0 = imdb_sql_chain_steps_run();
    SOFT(srun_s(&r, q3) == IMDB_ERR_PRIVILEGE && strstr(g_e.msg, "permission denied for table cc"));
    SOFT(imdb_sql_chain_steps_run() == s0);
    SOFT(srun_s(&r, "SELECT ca.id FROM ca JOIN cb ON ca.id = cb.id") == 0);
    imdb_err_clear(&g_e);
    int prc = imdb_prepare(&r, "pq", q3, strlen(q3), &g_e);
    if (!prc) {
        imdb_result dr;
        imdb_param_desc pd[IMDB_MAX_PARAMS];
        uint16_t npd = 0;
        imdb_err_clear(&g_e);
        int drc = imdb_describe(&r, "pq", &dr, pd, &npd, &g_e);
        if (!drc) imdb_result_free(&dr);
        SOFT(drc == IMDB_ERR_PRIVILEGE && strstr(g_e.msg, "permission denied for table cc"));
    } else {
        SOFT(prc == IMDB_ERR_PRIVILEGE && strstr(g_e.msg, "permission denied for table cc"));
    }
    SOFT(run("GRANT SELECT ON cc TO rr") == 0 && srun_s(&r, q3) == 0);
    /* SERIALIZABLE: cc read only as the third relation */
    SOFT(srun_s(&b, "BEGIN ISOLATION LEVEL SERIALIZABLE") == 0 && srun_s(&b, q3) == 0);
    SOFT(run("INSERT INTO cd VALUES (1)") == 0); /* a commit to a table it never read */
    SOFT(srun_s(&b, "UPDATE ca SET x = 5 WHERE id = 2") == 0 && srun_s(&b, "COMMIT") == 0);
    SOFT(srun_s(&b, "BEGIN ISOLATION LEVEL SERIALIZABLE") == 0 && srun_s(&b, q3) == 0);
    SOFT(run("UPDATE cc SET z = 11 WHERE id = 1") == 0); /* a commit to the chain's third relation */
    SOFT(srun_s(&b, "UPDATE ca SET x = 6 WHERE id = 2") == 0);
    SOFT(srun_s(&b, "COMMIT") == IMDB_ERR_CONFLICT);
    if (b.txn.open) srun_s(&b, "ROLLBACK");
    /* AS OF: the commit's rows; a history error below cc's horizon */
    uint64_t before = db->seq;
    static char want[1024], q[512];
    snprintf(want, sizeof want, "%s", csv("SELECT ca.id, cc.z FROM ca JOIN cb ON ca.id = cb.id JOIN cc ON cc.id = cb.y ORDER BY 1"));
    SOFT(run("UPDATE cb SET y = 1 WHERE id = 2") == 0 && run("UPDATE cc SET z = 99 WHERE id = 1") == 0);
    snprintf(q, sizeof q, "%s AS OF %llu ORDER BY 1", q3, (unsigned long long)before);
    SOFT(!strcmp(csv(q), want) && strncmp(want, "ERR", 3) && !strcmp(body(want), "1,11\n2,20\n"));
    SOFT(run("CHECKPOINT") == 0);
    char pq2[96];
    snprintf(pq2, sizeof pq2, "COMPACT cc PURGE BEFORE %llu", (unsigned long long)db->seq);
    SOFT(run(pq2) == 0);
    const char *g = csv(q);
    SOFT(!strncmp(g, "ERR ", 4) && strstr(g, "history of cc before commit"));
    if (strncmp(g, "ERR ", 4) || !strstr(g, "history of cc")) fprintf(stderr, "    as of: %.200s\n", g);
    /* FOR UPDATE: refused before any step */
    uint64_t s1 = imdb_sql_chain_steps_run();
    g = csv("SELECT ca.id FROM ca JOIN cb ON ca.id = cb.id JOIN cc ON cc.id = cb.y FOR UPDATE");
    SOFT(!strncmp(g, "ERR ", 4) && strstr(g, "FOR UPDATE") && imdb_sql_chain_steps_run() == s1);
    imdb_session_close(&b);
    imdb_session_close(&r);
    imdb_session_close(&g_s);
    imdb_close(db);
}

static void t_jkind_aggregates(void)
{
    const char *dir = test_tmpdir();
    imdb_err e = {0};
    CHECK(imdb_init(dir, false, NULL, &e) == 0);
    imdb_open_opts op = {.sync = 0};
    imdb_db *db = NULL;
    CHECK(imdb_open(dir, &op, &db, &e) == 0);
    if (!db) return;
    imdb_session_init(&g_s, db);
    g_seed = 0xD1B54A32D192ED03ull;
    fill(g_a, NA, 1);
    fill(g_b, NB, 101);
    CHECK(run("CREATE TABLE a (id INT64 PRIMARY KEY, k1 INT64, k2 TEXT, z INT64)") == 0);
    CHECK(run("CREATE TABLE b (id INT64 PRIMARY KEY, k1 INT64, k2 TEXT, z INT64)") == 0);
    put_rows(g_a, NA, "a");
    put_rows(g_b, NB, "b");
    CHECK(run("SET cross_check = on") == 0);
    static char q[512], want[256];
    for (int kind = K_INNER; kind <= K_FULL; kind++)
        for (int on = 0; on <= ON_K1_ZLT; on++) {
            long rows = 0, bids = 0, asum = 0;
            bool bm[NB] = {false};
            for (int i = 0; i < NA; i++) {
                bool am = false;
                for (int j = 0; j < NB; j++)
                    if (on_ok(on, &g_a[i], &g_b[j])) {
                        am = bm[j] = true;
                        rows++, bids++, asum += g_a[i].z;
                    }
                if (!am && (kind == K_LEFT || kind == K_FULL)) rows++, asum += g_a[i].z;
            }
            for (int j = 0; j < NB; j++)
                if (!bm[j] && (kind == K_RIGHT || kind == K_FULL)) rows++, bids++;
            snprintf(q, sizeof q, "SELECT COUNT(*), COUNT(b.id), SUM(a.z) FROM a %s b %s", KIND_SQL[kind], ON_SQL[on]);
            snprintf(want, sizeof want, "x\n%ld,%ld,%ld\n", rows, bids, asum);
            const char *got = csv(q);
            if (strcmp(body(got), body(want))) {
                char m[600];
                snprintf(m, sizeof m, "%s\n      want: %s      got:  %s", q, body(want), got);
                test_fail(__FILE__, __LINE__, m);
            }
        }
    CHECK(!strcmp(body(csv("SELECT COUNT(*) FROM a CROSS JOIN b")), "504\n"));
    imdb_session_close(&g_s);
    imdb_close(db);
}

/* N (s93): USING at every step of a chain, against its twin spelled with ON and the merged column's relation named
 * (PostgreSQL's merged column: the left's at INNER and LEFT, the right's at RIGHT; FULL's COALESCE refused by name), bare
 * references to it, a comma item's own left side, the refusals in PostgreSQL's words and SQLSTATEs, a prepared statement
 * resolving again after DDL, and the same answers from the lake */
static void t_jkind_chain_using(void)
{
    const char *dir = test_tmpdir();
    imdb_err e = {0};
    CHECK(imdb_init(dir, false, NULL, &e) == 0);
    imdb_open_opts op = {.sync = 0};
    imdb_db *db = NULL;
    CHECK(imdb_open(dir, &op, &db, &e) == 0);
    if (!db) return;
    imdb_session_init(&g_s, db);
    static char want[1 << 16];
    SOFT(run("CREATE TABLE ta (id INT64 PRIMARY KEY, k INT64, v TEXT)") == 0);
    SOFT(run("CREATE TABLE tb (id INT64 PRIMARY KEY, k INT64, w INT64)") == 0);
    SOFT(run("CREATE TABLE tc (id INT64 PRIMARY KEY, k INT64, u INT64)") == 0);
    SOFT(run("CREATE TABLE td (id INT64 PRIMARY KEY, kk INT64)") == 0);
    SOFT(run("INSERT INTO ta VALUES (1, 1, 'p'), (2, 2, 'q'), (3, NULL, 'r'), (4, 4, NULL), (5, 1, 's')") == 0);
    SOFT(run("INSERT INTO tb VALUES (1, 1, 10), (2, 1, 11), (3, 3, 12), (4, NULL, 13), (6, 4, 14)") == 0);
    SOFT(run("INSERT INTO tc VALUES (1, 1, 20), (3, 3, 21), (4, 4, 22), (5, NULL, 23), (7, 2, 24)") == 0);
    SOFT(run("INSERT INTO td VALUES (1, 1), (2, 4), (3, NULL)") == 0);
    static const char *const twin[][2] = {
        {"SELECT ta.id, tb.id, tc.id FROM ta JOIN tb USING (k) JOIN tc USING (k) ORDER BY 1, 2, 3",
         "SELECT ta.id, tb.id, tc.id FROM ta JOIN tb ON ta.k = tb.k JOIN tc ON ta.k = tc.k ORDER BY 1, 2, 3"},
        {"SELECT ta.id, tb.id, tc.id FROM ta LEFT JOIN tb USING (k) JOIN tc USING (k) ORDER BY 1, 2, 3",
         "SELECT ta.id, tb.id, tc.id FROM ta LEFT JOIN tb ON ta.k = tb.k JOIN tc ON ta.k = tc.k ORDER BY 1, 2, 3"},
        {"SELECT ta.id, tb.id, tc.id FROM ta JOIN tb USING (k) LEFT JOIN tc USING (k) ORDER BY 1, 2, 3",
         "SELECT ta.id, tb.id, tc.id FROM ta JOIN tb ON ta.k = tb.k LEFT JOIN tc ON ta.k = tc.k ORDER BY 1, 2, 3"},
        {"SELECT ta.id, tb.id, tc.id FROM ta RIGHT JOIN tb USING (k) JOIN tc USING (k) ORDER BY 1, 2, 3",
         "SELECT ta.id, tb.id, tc.id FROM ta RIGHT JOIN tb ON ta.k = tb.k JOIN tc ON tb.k = tc.k ORDER BY 1, 2, 3"},
        {"SELECT ta.id, tb.id, tc.id FROM ta JOIN tb USING (k) RIGHT JOIN tc USING (k) ORDER BY 1, 2, 3",
         "SELECT ta.id, tb.id, tc.id FROM ta JOIN tb ON ta.k = tb.k RIGHT JOIN tc ON ta.k = tc.k ORDER BY 1, 2, 3"},
        {"SELECT ta.id, tb.id, tc.id FROM ta JOIN tb USING (k, id) JOIN tc USING (id) ORDER BY 1, 2, 3",
         "SELECT ta.id, tb.id, tc.id FROM ta JOIN tb ON ta.k = tb.k AND ta.id = tb.id JOIN tc ON ta.id = tc.id ORDER BY 1, 2, 3"},
        /* the left a relation joined by ON that alone holds k */
        {"SELECT ta.id, td.id, tb.id FROM ta JOIN td ON td.kk = ta.k JOIN tb USING (k) ORDER BY 1, 2, 3",
         "SELECT ta.id, td.id, tb.id FROM ta JOIN td ON td.kk = ta.k JOIN tb ON ta.k = tb.k ORDER BY 1, 2, 3"},
        /* a comma item's JOIN: its left the item's own relations (tb), never ta */
        {"SELECT ta.id, tb.id, tc.id FROM ta, tb JOIN tc USING (k) ORDER BY 1, 2, 3",
         "SELECT ta.id, tb.id, tc.id FROM ta, tb JOIN tc ON tb.k = tc.k ORDER BY 1, 2, 3"},
        /* bare references: the merged column's relation */
        {"SELECT k, ta.id, tc.id FROM ta JOIN tb USING (k) JOIN tc USING (k) WHERE k > 1 ORDER BY k, 2, 3",
         "SELECT ta.k, ta.id, tc.id FROM ta JOIN tb ON ta.k = tb.k JOIN tc ON ta.k = tc.k WHERE ta.k > 1 ORDER BY ta.k, 2, 3"},
        {"SELECT k, ta.id FROM ta LEFT JOIN tb USING (k) LEFT JOIN tc USING (k) ORDER BY 2, 1",
         "SELECT ta.k, ta.id FROM ta LEFT JOIN tb ON ta.k = tb.k LEFT JOIN tc ON ta.k = tc.k ORDER BY 2, 1"},
        {"SELECT k, tb.id FROM ta RIGHT JOIN tb USING (k) JOIN td ON td.kk = tb.k ORDER BY 2, 1",
         "SELECT tb.k, tb.id FROM ta RIGHT JOIN tb ON ta.k = tb.k JOIN td ON td.kk = tb.k ORDER BY 2, 1"},
        {"SELECT k, COUNT(*), SUM(u) FROM ta JOIN tb USING (k) JOIN tc USING (k) GROUP BY k ORDER BY 1",
         "SELECT ta.k, COUNT(*), SUM(u) FROM ta JOIN tb ON ta.k = tb.k JOIN tc ON ta.k = tc.k GROUP BY ta.k ORDER BY 1"},
        {"SELECT ta.id, td.id FROM ta JOIN tb USING (k) JOIN td ON td.kk = k ORDER BY 1, 2",
         "SELECT ta.id, td.id FROM ta JOIN tb ON ta.k = tb.k JOIN td ON td.kk = ta.k ORDER BY 1, 2"},
        /* two relations: format 1's USING (k, k), its key pair twice, answers as USING (k) (a stored view may hold one) */
        {"SELECT ta.id, tb.id FROM ta JOIN tb USING (k, k) ORDER BY 1, 2", "SELECT ta.id, tb.id FROM ta JOIN tb USING (k) ORDER BY 1, 2"},
        /* an output alias of the merged name's: ORDER BY k is the item (tc.u), never the column */
        {"SELECT tc.u AS k, ta.id FROM ta JOIN tb USING (k) JOIN tc USING (k) ORDER BY k, 2",
         "SELECT tc.u AS k, ta.id FROM ta JOIN tb ON ta.k = tb.k JOIN tc ON ta.k = tc.k ORDER BY k, 2"},
    };
    /* the forms a bare merged name reaches beyond the plain ones (the 17:13 review): a window's keys, a correlated
     * subquery naming the outer merged column, DISTINCT, GROUP BY of two keys; a refusal here would be acceptable, an
     * answer other than the twin's is the bug */
    static const char *const twin2[][2] = {
        {"SELECT ta.id, ROW_NUMBER() OVER (PARTITION BY k ORDER BY tc.id) AS r FROM ta JOIN tb USING (k) JOIN tc USING (k) "
         "ORDER BY 1, 2",
         "SELECT ta.id, ROW_NUMBER() OVER (PARTITION BY ta.k ORDER BY tc.id) AS r FROM ta JOIN tb ON ta.k = tb.k JOIN tc ON "
         "ta.k = tc.k ORDER BY 1, 2"},
        {"SELECT ta.id, (SELECT COUNT(*) FROM td WHERE td.kk = k) FROM ta JOIN tb USING (k) JOIN tc USING (k) ORDER BY 1, 2",
         "SELECT ta.id, (SELECT COUNT(*) FROM td WHERE td.kk = ta.k) FROM ta JOIN tb ON ta.k = tb.k JOIN tc ON ta.k = tc.k "
         "ORDER BY 1, 2"},
        {"SELECT DISTINCT k FROM ta JOIN tb USING (k) JOIN tc USING (k) ORDER BY 1",
         "SELECT DISTINCT ta.k FROM ta JOIN tb ON ta.k = tb.k JOIN tc ON ta.k = tc.k ORDER BY 1"},
        {"SELECT k, v, COUNT(*) FROM ta JOIN tb USING (k) JOIN tc USING (k) GROUP BY k, v ORDER BY 1, 2",
         "SELECT ta.k, v, COUNT(*) FROM ta JOIN tb ON ta.k = tb.k JOIN tc ON ta.k = tc.k GROUP BY ta.k, v ORDER BY 1, 2"},
    };
    for (size_t i = 0; i < sizeof twin2 / sizeof *twin2; i++) {
        snprintf(want, sizeof want, "%s", csv(twin2[i][1]));
        const char *g = csv(twin2[i][0]);
        bool ok = strncmp(want, "ERR", 3) && strchr(body(want), '\n') && (!strncmp(g, "ERR ", 4) || !strcmp(body(g), body(want)));
        if (!ok) fprintf(stderr, "    twin2 %zu: %.300s\n    its twin: %.300s\n", i, g, want);
        if (!strncmp(g, "ERR ", 4)) fprintf(stderr, "    twin2 %zu refused (taken as acceptable): %.200s\n", i, g);
        SOFT(ok);
    }
    /* N (s96): SELECT * with USING, PostgreSQL's columns, the header compared too: each merged column first (the relation
     * whose value it is), then each relation's others; a comma item its own list */
    static const char *const star[][3] = {
        {"SELECT * FROM ta JOIN tb USING (k) ORDER BY 2, 4", "SELECT ta.k, ta.id, ta.v, tb.id, tb.w FROM ta JOIN tb ON ta.k = tb.k "
         "ORDER BY 2, 4", "k,id,v,id,w\n"},
        {"SELECT * FROM ta RIGHT JOIN tb USING (k) ORDER BY 4", "SELECT tb.k, ta.id, ta.v, tb.id, tb.w FROM ta RIGHT JOIN tb ON "
         "ta.k = tb.k ORDER BY 4", "k,id,v,id,w\n"},
        {"SELECT * FROM ta JOIN tb USING (k) JOIN tc USING (k) ORDER BY 2, 4, 6", "SELECT ta.k, ta.id, ta.v, tb.id, tb.w, tc.id, "
         "tc.u FROM ta JOIN tb ON ta.k = tb.k JOIN tc ON ta.k = tc.k ORDER BY 2, 4, 6", "k,id,v,id,w,id,u\n"},
        {"SELECT * FROM ta RIGHT JOIN tb USING (k) JOIN tc USING (k) ORDER BY 4, 6", "SELECT tb.k, ta.id, ta.v, tb.id, tb.w, "
         "tc.id, tc.u FROM ta RIGHT JOIN tb ON ta.k = tb.k JOIN tc ON tb.k = tc.k ORDER BY 4, 6", "k,id,v,id,w,id,u\n"},
        {"SELECT * FROM td, tb JOIN tc USING (k) ORDER BY 1, 4, 6", "SELECT td.id, td.kk, tb.k, tb.id, tb.w, tc.id, tc.u FROM "
         "td, tb JOIN tc ON tb.k = tc.k ORDER BY 1, 4, 6", "id,kk,k,id,w,id,u\n"},
    };
    for (size_t i = 0; i < sizeof star / sizeof *star; i++) {
        snprintf(want, sizeof want, "%s", csv(star[i][1]));
        const char *g = csv(star[i][0]);
        bool ok = !strncmp(want, star[i][2], strlen(star[i][2])) && strchr(body(want), '\n') && !strcmp(g, want);
        if (!ok) fprintf(stderr, "    star %zu: %.300s\n    its twin: %.300s\n", i, g, want);
        SOFT(ok);
    }
    const char *sv = csv("CREATE VIEW vs AS SELECT * FROM ta JOIN tb USING (k)"); /* a view's text: format 1's refusal kept */
    SOFT(!strncmp(sv, "ERR ", 4));
    for (int pass = 0; pass < 2; pass++) { /* in memory, then from the lake */
        if (pass) SOFT(run("CHECKPOINT") == 0);
        for (size_t i = 0; i < sizeof twin / sizeof *twin; i++) {
            snprintf(want, sizeof want, "%s", csv(twin[i][1]));
            const char *g = csv(twin[i][0]);
            bool ok = strncmp(want, "ERR", 3) && strchr(body(want), '\n') && !strcmp(body(g), body(want));
            if (!ok) fprintf(stderr, "    pass %d twin %zu: %.300s\n    its twin: %.300s\n", pass, i, g, want);
            SOFT(ok);
        }
    }
    static const struct {
        const char *sql, *words;
        uint8_t cond;
    } no[] = {
        {"SELECT ta.id FROM ta JOIN tb ON ta.id = tb.id JOIN tc USING (k)",
         "common column name k appears more than once in left table", IMDB_COND_AMBIGUOUS_COLUMN},
        {"SELECT ta.id FROM ta JOIN tb USING (k) JOIN td USING (k)",
         "column k specified in USING clause does not exist in right table", IMDB_COND_UNDEFINED_COLUMN},
        {"SELECT ta.id FROM ta JOIN tb USING (k) JOIN td USING (kk)",
         "column kk specified in USING clause does not exist in left table", IMDB_COND_UNDEFINED_COLUMN},
        {"SELECT td.id FROM td, tb JOIN tc USING (kk)", /* td holds kk, but outside the comma item: its left is tb alone */
         "column kk specified in USING clause does not exist in left table", IMDB_COND_UNDEFINED_COLUMN},
        {"SELECT ta.id FROM ta JOIN tb USING (k) JOIN tc USING (k, k)", "column k appears more than once in USING clause",
         IMDB_COND_DUPLICATE_COLUMN},
        {"SELECT ta.id FROM ta JOIN tb USING (k, k) JOIN tc ON tc.id = ta.id", "column k appears more than once in USING clause",
         IMDB_COND_DUPLICATE_COLUMN}, /* a chain's first step too */
        {"SELECT ta.id FROM ta FULL JOIN tb USING (k) JOIN tc USING (k)", "USING (k) after a FULL JOIN's USING of it", 0},
        {"SELECT k FROM ta FULL JOIN tb USING (k) JOIN td ON td.kk = ta.k", "USING (k) of a FULL JOIN", 0},
        {"SELECT * FROM ta JOIN tb ON ta.id = tb.id JOIN tc USING (id)", "common column name id appears more than once", /* s96 */
         IMDB_COND_AMBIGUOUS_COLUMN},
        {"SELECT * FROM ta FULL JOIN tb USING (k) JOIN tc ON tc.id = ta.id", "SELECT * with USING of a FULL JOIN", 0}, /* s96 */
        /* two merges of k (one a comma item's), or a merge and another relation's k: a bare k is ambiguous */
        {"SELECT k FROM ta JOIN tb USING (k), tc JOIN td ON td.kk = tc.k", "column k is in two", IMDB_COND_AMBIGUOUS_COLUMN},
        {"SELECT k FROM ta JOIN tb USING (k) JOIN tc ON tc.id = ta.id", "column k is in two", IMDB_COND_AMBIGUOUS_COLUMN},
    };
    for (size_t i = 0; i < sizeof no / sizeof *no; i++) {
        const char *got = csv(no[i].sql);
        bool ok = !strncmp(got, "ERR ", 4) && strstr(got, no[i].words) && (!no[i].cond || g_e.cond == no[i].cond);
        if (!ok) fprintf(stderr, "    refusal %zu: %.200s (cond %u)\n", i, got, (unsigned)g_e.cond);
        SOFT(ok);
    }
    /* a prepared chain resolves its USING at each run, over the catalog then: pb gaining q makes the left's q two */
    SOFT(run("CREATE TABLE pa (id INT64 PRIMARY KEY, q INT64)") == 0 && run("CREATE TABLE pb (id INT64 PRIMARY KEY)") == 0);
    SOFT(run("CREATE TABLE pc (id INT64 PRIMARY KEY, q INT64)") == 0);
    SOFT(run("INSERT INTO pa VALUES (1, 5), (2, 6)") == 0 && run("INSERT INTO pb VALUES (1), (2)") == 0);
    SOFT(run("INSERT INTO pc VALUES (10, 5), (11, 6), (12, 6)") == 0);
    SOFT(run("PREPARE pu AS SELECT pa.id, pc.id FROM pa JOIN pb ON pa.id = pb.id JOIN pc USING (q) ORDER BY 1, 2") == 0);
    snprintf(want, sizeof want, "%s", csv("EXECUTE pu"));
    SOFT(!strcmp(body(want), "1,10\n2,11\n2,12\n"));
    SOFT(run("ALTER TABLE pb ADD COLUMN q INT64") == 0);
    const char *amb = csv("EXECUTE pu");
    SOFT(!strncmp(amb, "ERR ", 4) && strstr(amb, "common column name q appears more than once in left table"));
    SOFT(run("ALTER TABLE pb DROP COLUMN q") == 0);
    SOFT(!strcmp(body(csv("EXECUTE pu")), body(want)));
    imdb_session_close(&g_s);
    imdb_close(db);
}

const test_case jkind_tests[] = {
    {"jkind_model", t_jkind_model},
    {"jkind_aggregates", t_jkind_aggregates},
    {"jkind_chain", t_jkind_chain},
    {"jkind_chain_rules", t_jkind_chain_rules},
    {"jkind_chain_pushdown", t_jkind_chain_pushdown},
    {"jkind_chain_types", t_jkind_chain_types},
    {"jkind_chain_reads", t_jkind_chain_reads},
    {"jkind_chain_prepared", t_jkind_chain_prepared},
    {"jkind_chain_using", t_jkind_chain_using},
    {"jkind_wide", t_jkind_wide},
};
const size_t jkind_ntests = sizeof jkind_tests / sizeof *jkind_tests;
