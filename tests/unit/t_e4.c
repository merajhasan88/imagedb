/* E4: the catalog views (design.md §5, Catalog views; .work/scratch/e4/PLAN.md): information_schema's and
 * pg_catalog.pg_indexes, built at the statement's read point. Every view's rows against the statements that made the
 * catalog (every type, each DEFAULT kind, an IDENTITY, a generated column, CHECKs, FOREIGN KEYs, NOT NULLs, a key of two
 * columns, indexes, a view, sequences, a dropped table and view absent and AS OF before their drop present); the names
 * (public.t, a qualifier by the last part, AS, a table named tables beside information_schema.tables, joins between the
 * views, every refusal); never in a view (created, expanded or re-bound) nor FOR UPDATE; SERIALIZABLE refused past DDL;
 * a role's rows by PostgreSQL 14's rules (probed live); a bind-only pass, EXPLAIN and PREPARE; the memory ceiling. */
#include <stdlib.h>

#include "../../src/db_internal.h"
#include "../../src/role.h"
#include "../../src/sql.h"
#include "../../src/sql_internal.h"
#include "thelp.h"

static imdb_session g_s;
static char g_out[1 << 20];

static const char *csv_in(imdb_session *s, const char *sql)
{
    imdb_result r;
    imdb_err_clear(&g_e);
    if (imdb_exec_one(s, sql, strlen(sql), NULL, 0, &r, &g_e)) {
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

static const char *csv(const char *sql) { return csv_in(&g_s, sql); }

static int run_in(imdb_session *s, const char *sql)
{
    imdb_result r;
    imdb_err_clear(&g_e);
    int rc = imdb_exec_one(s, sql, strlen(sql), NULL, 0, &r, &g_e);
    if (!rc) imdb_result_free(&r);
    return rc;
}

#define RUN(sql)                                                                                                       \
    do {                                                                                                               \
        if (run_in(&g_s, sql)) {                                                                                       \
            char m_[900];                                                                                              \
            snprintf(m_, sizeof m_, "%s -> %s", sql, g_e.msg);                                                         \
            test_fail(__FILE__, __LINE__, m_);                                                                         \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

#define EXPECT_IN(s, sql, want)                                                                                        \
    do {                                                                                                               \
        const char *got_ = csv_in(s, sql);                                                                             \
        if (strcmp(got_, want)) {                                                                                      \
            static char m_[1 << 16];                                                                                   \
            snprintf(m_, sizeof m_, "%s\n--- got ---\n%s\n--- want ---\n%s", sql, got_, want);                         \
            test_fail(__FILE__, __LINE__, m_);                                                                         \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)
#define EXPECT(sql, want) EXPECT_IN(&g_s, sql, want)

/* the answer is an error whose message holds part */
#define REFUSED_IN(s, sql, part)                                                                                       \
    do {                                                                                                               \
        const char *got_ = csv_in(s, sql);                                                                             \
        if (strncmp(got_, "ERR ", 4) || !strstr(got_, part)) {                                                         \
            char m_[1200];                                                                                             \
            snprintf(m_, sizeof m_, "%s: want an error naming '%s', got: %.600s", sql, part, got_);                    \
            test_fail(__FILE__, __LINE__, m_);                                                                         \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)
#define REFUSED(sql, part) REFUSED_IN(&g_s, sql, part)

/* the catalog every test reads: each type, each DEFAULT kind, an IDENTITY, a generated column, CHECKs, a FOREIGN KEY
 * of each action, NOT NULLs, a key of two columns out of their order, a UNIQUE index and an index, a view, a sequence;
 * a table and a view dropped (gone at the drop's commit, there AS OF before it: g_before) */
static uint64_t g_before, g_k;
static char g_dir[600]; /* e4_setup's directory */

static imdb_db *e4_setup(void)
{
    const char *dir = test_tmpdir();
    snprintf(g_dir, sizeof g_dir, "%s", dir);
    imdb_err e = {0};
    if (imdb_init(dir, false, NULL, &e)) return NULL;
    imdb_db *db = open_db(dir);
    if (!db) return NULL;
    imdb_session_init(&g_s, db);
    static const char *const ddl[] = {
        "CREATE TYPE mood AS ENUM ('a', 'b')",
        "CREATE TABLE p (id INT64 PRIMARY KEY, n VARCHAR(8), d DECIMAL(10,2) NOT NULL DEFAULT 1.5, "
        "CONSTRAINT d_pos CHECK (d > 0))",
        "CREATE UNIQUE INDEX p_n ON p (n)",
        "CREATE INDEX p_d ON p (d)",
        "CREATE TABLE c (id INTEGER PRIMARY KEY, pid INT64 REFERENCES p (id) ON DELETE CASCADE, "
        "q INT64 REFERENCES p (id) ON DELETE SET NULL, g INT64 GENERATED ALWAYS AS (id * 2) STORED, "
        "i INT64 GENERATED ALWAYS AS IDENTITY, m mood, ts TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP, "
        "u UUID DEFAULT gen_random_uuid(), s TEXT DEFAULT 'it''s', b BOOL, f FLOAT64, dt DATE, tm TIME, tsl TIMESTAMP, "
        "bb BYTEA, iv INTERVAL, sm SMALLINT DEFAULT 7)",
        "CREATE TABLE k (a SMALLINT, b TEXT, x INT64 NOT NULL, PRIMARY KEY (b, a))",
        "CREATE SEQUENCE sq",
        "CREATE TABLE n (id INT64 PRIMARY KEY, w INT64 DEFAULT nextval('sq'))",
        "CREATE VIEW v (id, n) AS SELECT id, n FROM p",
        "CREATE TABLE gone (id INT64 PRIMARY KEY, x INT64 NOT NULL, pid INT64 REFERENCES p (id), CONSTRAINT gone_chk CHECK (x > 0))",
        "CREATE INDEX gone_x ON gone (x)",
        "CREATE VIEW gv (id) AS SELECT id FROM gone",
    };
    for (size_t i = 0; i < sizeof ddl / sizeof *ddl; i++)
        if (run_in(&g_s, ddl[i])) {
            fprintf(stderr, "e4_setup: %s -> %s\n", ddl[i], g_e.msg);
            imdb_session_close(&g_s);
            imdb_close(db);
            return NULL;
        } else if (!strncmp(ddl[i], "CREATE TABLE k ", 15)) {
            g_k = db->seq;
        }
    g_before = db->seq;
    if (run_in(&g_s, "DROP VIEW gv") || run_in(&g_s, "DROP TABLE gone")) {
        fprintf(stderr, "e4_setup: drop -> %s\n", g_e.msg);
        imdb_session_close(&g_s);
        imdb_close(db);
        return NULL;
    }
    return db;
}

static void e4_close(imdb_db *db)
{
    imdb_session_close(&g_s);
    imdb_close(db);
}

#define SETUP()                                                                                                        \
    imdb_db *db = e4_setup();                                                                                          \
    CHECK(db);                                                                                                         \
    if (!db) return

/* every view's rows (the dropped table and view absent at the head): each reviewed against PostgreSQL 14's on the same
 * statements (.work/scratch/e4/PLAN.md: the spellings that differ, column_default's, a CHECK's and a view's text, the
 * NOT NULLs' numbers, are imagedb's own) */
static void t_e4_views(void)
{
    static const struct {
        const char *sql, *want;
    } cases[] = {
        {"SELECT * FROM information_schema.tables",
         "table_catalog,table_schema,table_name,table_type,is_insertable_into\n"
         "\"imagedb\",\"public\",\"p\",\"BASE TABLE\",\"YES\"\n"
         "\"imagedb\",\"public\",\"c\",\"BASE TABLE\",\"YES\"\n"
         "\"imagedb\",\"public\",\"k\",\"BASE TABLE\",\"YES\"\n"
         "\"imagedb\",\"public\",\"n\",\"BASE TABLE\",\"YES\"\n"
         "\"imagedb\",\"public\",\"v\",\"VIEW\",\"NO\"\n"},
        {"SELECT table_name, column_name, ordinal_position AS o, column_default AS def, is_nullable AS nul, data_type, character_maximum_length AS len, numeric_precision AS p, numeric_precision_radix AS r, numeric_scale AS s, udt_name, is_identity AS idy, identity_generation AS idg, is_generated AS gen, generation_expression AS gx FROM information_schema.columns",
         "table_name,column_name,o,def,nul,data_type,len,p,r,s,udt_name,idy,idg,gen,gx\n"
         "\"p\",\"id\",1,,\"NO\",\"bigint\",,64,2,0,\"int8\",\"NO\",,\"NEVER\",\n"
         "\"p\",\"n\",2,,\"YES\",\"character varying\",8,,,,\"varchar\",\"NO\",,\"NEVER\",\n"
         "\"p\",\"d\",3,\"1.50\",\"NO\",\"numeric\",,10,10,2,\"numeric\",\"NO\",,\"NEVER\",\n"
         "\"c\",\"id\",1,,\"NO\",\"integer\",,32,2,0,\"int4\",\"NO\",,\"NEVER\",\n"
         "\"c\",\"pid\",2,,\"YES\",\"bigint\",,64,2,0,\"int8\",\"NO\",,\"NEVER\",\n"
         "\"c\",\"q\",3,,\"YES\",\"bigint\",,64,2,0,\"int8\",\"NO\",,\"NEVER\",\n"
         "\"c\",\"g\",4,,\"YES\",\"bigint\",,64,2,0,\"int8\",\"NO\",,\"ALWAYS\",\"id * 2\"\n"
         "\"c\",\"i\",5,,\"NO\",\"bigint\",,64,2,0,\"int8\",\"YES\",\"ALWAYS\",\"NEVER\",\n"
         "\"c\",\"m\",6,,\"YES\",\"USER-DEFINED\",,,,,\"mood\",\"NO\",,\"NEVER\",\n"
         "\"c\",\"ts\",7,\"CURRENT_TIMESTAMP\",\"YES\",\"timestamp with time zone\",,,,,\"timestamptz\",\"NO\",,\"NEVER\",\n"
         "\"c\",\"u\",8,\"gen_random_uuid()\",\"YES\",\"uuid\",,,,,\"uuid\",\"NO\",,\"NEVER\",\n"
         "\"c\",\"s\",9,\"'it''s'\",\"YES\",\"text\",,,,,\"text\",\"NO\",,\"NEVER\",\n"
         "\"c\",\"b\",10,,\"YES\",\"boolean\",,,,,\"bool\",\"NO\",,\"NEVER\",\n"
         "\"c\",\"f\",11,,\"YES\",\"double precision\",,53,2,,\"float8\",\"NO\",,\"NEVER\",\n"
         "\"c\",\"dt\",12,,\"YES\",\"date\",,,,,\"date\",\"NO\",,\"NEVER\",\n"
         "\"c\",\"tm\",13,,\"YES\",\"time without time zone\",,,,,\"time\",\"NO\",,\"NEVER\",\n"
         "\"c\",\"tsl\",14,,\"YES\",\"timestamp without time zone\",,,,,\"timestamp\",\"NO\",,\"NEVER\",\n"
         "\"c\",\"bb\",15,,\"YES\",\"bytea\",,,,,\"bytea\",\"NO\",,\"NEVER\",\n"
         "\"c\",\"iv\",16,,\"YES\",\"interval\",,,,,\"interval\",\"NO\",,\"NEVER\",\n"
         "\"c\",\"sm\",17,\"7\",\"YES\",\"smallint\",,16,2,0,\"int2\",\"NO\",,\"NEVER\",\n"
         "\"k\",\"a\",1,,\"NO\",\"smallint\",,16,2,0,\"int2\",\"NO\",,\"NEVER\",\n"
         "\"k\",\"b\",2,,\"NO\",\"text\",,,,,\"text\",\"NO\",,\"NEVER\",\n"
         "\"k\",\"x\",3,,\"NO\",\"bigint\",,64,2,0,\"int8\",\"NO\",,\"NEVER\",\n"
         "\"n\",\"id\",1,,\"NO\",\"bigint\",,64,2,0,\"int8\",\"NO\",,\"NEVER\",\n"
         "\"n\",\"w\",2,\"nextval('sq')\",\"YES\",\"bigint\",,64,2,0,\"int8\",\"NO\",,\"NEVER\",\n"
         "\"v\",\"id\",1,,\"YES\",\"bigint\",,64,2,0,\"int8\",\"NO\",,\"NEVER\",\n"
         "\"v\",\"n\",2,,\"YES\",\"text\",,,,,\"text\",\"NO\",,\"NEVER\",\n"},
        {"SELECT * FROM information_schema.views",
         "table_catalog,table_schema,table_name,view_definition,check_option,is_updatable,is_insertable_into\n"
         "\"imagedb\",\"public\",\"v\",\"SELECT id, n FROM p\",\"NONE\",\"NO\",\"NO\"\n"},
        {"SELECT * FROM information_schema.table_constraints",
         "constraint_catalog,constraint_schema,constraint_name,table_catalog,table_schema,table_name,constraint_type,is_deferrable,initially_deferred\n"
         "\"imagedb\",\"public\",\"p_pkey\",\"imagedb\",\"public\",\"p\",\"PRIMARY KEY\",\"NO\",\"NO\"\n"
         "\"imagedb\",\"public\",\"d_pos\",\"imagedb\",\"public\",\"p\",\"CHECK\",\"NO\",\"NO\"\n"
         "\"imagedb\",\"public\",\"2200_0_1_not_null\",\"imagedb\",\"public\",\"p\",\"CHECK\",\"NO\",\"NO\"\n"
         "\"imagedb\",\"public\",\"2200_0_3_not_null\",\"imagedb\",\"public\",\"p\",\"CHECK\",\"NO\",\"NO\"\n"
         "\"imagedb\",\"public\",\"c_pkey\",\"imagedb\",\"public\",\"c\",\"PRIMARY KEY\",\"NO\",\"NO\"\n"
         "\"imagedb\",\"public\",\"c_pid_fkey\",\"imagedb\",\"public\",\"c\",\"FOREIGN KEY\",\"NO\",\"NO\"\n"
         "\"imagedb\",\"public\",\"c_q_fkey\",\"imagedb\",\"public\",\"c\",\"FOREIGN KEY\",\"NO\",\"NO\"\n"
         "\"imagedb\",\"public\",\"2200_1_1_not_null\",\"imagedb\",\"public\",\"c\",\"CHECK\",\"NO\",\"NO\"\n"
         "\"imagedb\",\"public\",\"2200_1_5_not_null\",\"imagedb\",\"public\",\"c\",\"CHECK\",\"NO\",\"NO\"\n"
         "\"imagedb\",\"public\",\"k_pkey\",\"imagedb\",\"public\",\"k\",\"PRIMARY KEY\",\"NO\",\"NO\"\n"
         "\"imagedb\",\"public\",\"2200_2_1_not_null\",\"imagedb\",\"public\",\"k\",\"CHECK\",\"NO\",\"NO\"\n"
         "\"imagedb\",\"public\",\"2200_2_2_not_null\",\"imagedb\",\"public\",\"k\",\"CHECK\",\"NO\",\"NO\"\n"
         "\"imagedb\",\"public\",\"2200_2_3_not_null\",\"imagedb\",\"public\",\"k\",\"CHECK\",\"NO\",\"NO\"\n"
         "\"imagedb\",\"public\",\"n_pkey\",\"imagedb\",\"public\",\"n\",\"PRIMARY KEY\",\"NO\",\"NO\"\n"
         "\"imagedb\",\"public\",\"2200_3_1_not_null\",\"imagedb\",\"public\",\"n\",\"CHECK\",\"NO\",\"NO\"\n"},
        {"SELECT * FROM information_schema.key_column_usage",
         "constraint_catalog,constraint_schema,constraint_name,table_catalog,table_schema,table_name,column_name,ordinal_position,position_in_unique_constraint\n"
         "\"imagedb\",\"public\",\"p_pkey\",\"imagedb\",\"public\",\"p\",\"id\",1,\n"
         "\"imagedb\",\"public\",\"c_pkey\",\"imagedb\",\"public\",\"c\",\"id\",1,\n"
         "\"imagedb\",\"public\",\"c_pid_fkey\",\"imagedb\",\"public\",\"c\",\"pid\",1,1\n"
         "\"imagedb\",\"public\",\"c_q_fkey\",\"imagedb\",\"public\",\"c\",\"q\",1,1\n"
         "\"imagedb\",\"public\",\"k_pkey\",\"imagedb\",\"public\",\"k\",\"b\",1,\n"
         "\"imagedb\",\"public\",\"k_pkey\",\"imagedb\",\"public\",\"k\",\"a\",2,\n"
         "\"imagedb\",\"public\",\"n_pkey\",\"imagedb\",\"public\",\"n\",\"id\",1,\n"},
        {"SELECT * FROM information_schema.check_constraints",
         "constraint_catalog,constraint_schema,constraint_name,check_clause\n"
         "\"imagedb\",\"public\",\"d_pos\",\"d > 0\"\n"
         "\"imagedb\",\"public\",\"2200_0_1_not_null\",\"id IS NOT NULL\"\n"
         "\"imagedb\",\"public\",\"2200_0_3_not_null\",\"d IS NOT NULL\"\n"
         "\"imagedb\",\"public\",\"2200_1_1_not_null\",\"id IS NOT NULL\"\n"
         "\"imagedb\",\"public\",\"2200_1_5_not_null\",\"i IS NOT NULL\"\n"
         "\"imagedb\",\"public\",\"2200_2_1_not_null\",\"a IS NOT NULL\"\n"
         "\"imagedb\",\"public\",\"2200_2_2_not_null\",\"b IS NOT NULL\"\n"
         "\"imagedb\",\"public\",\"2200_2_3_not_null\",\"x IS NOT NULL\"\n"
         "\"imagedb\",\"public\",\"2200_3_1_not_null\",\"id IS NOT NULL\"\n"},
        {"SELECT * FROM information_schema.referential_constraints",
         "constraint_catalog,constraint_schema,constraint_name,unique_constraint_catalog,unique_constraint_schema,unique_constraint_name,match_option,update_rule,delete_rule\n"
         "\"imagedb\",\"public\",\"c_pid_fkey\",\"imagedb\",\"public\",\"p_pkey\",\"NONE\",\"NO ACTION\",\"CASCADE\"\n"
         "\"imagedb\",\"public\",\"c_q_fkey\",\"imagedb\",\"public\",\"p_pkey\",\"NONE\",\"NO ACTION\",\"SET NULL\"\n"},
        {"SELECT * FROM information_schema.sequences",
         "sequence_catalog,sequence_schema,sequence_name,data_type,numeric_precision,numeric_precision_radix,numeric_scale,start_value,minimum_value,maximum_value,increment,cycle_option\n"
         "\"imagedb\",\"public\",\"sq\",\"bigint\",64,2,0,\"1\",\"1\",\"9223372036854775807\",\"1\",\"NO\"\n"},
        {"SELECT * FROM pg_catalog.pg_indexes",
         "schemaname,tablename,indexname,tablespace,indexdef\n"
         "\"public\",\"p\",\"p_pkey\",,\"CREATE UNIQUE INDEX p_pkey ON public.p USING btree (id)\"\n"
         "\"public\",\"p\",\"p_d\",,\"CREATE INDEX p_d ON public.p USING btree (d)\"\n"
         "\"public\",\"p\",\"p_n\",,\"CREATE UNIQUE INDEX p_n ON public.p USING btree (n)\"\n"
         "\"public\",\"c\",\"c_pkey\",,\"CREATE UNIQUE INDEX c_pkey ON public.c USING btree (id)\"\n"
         "\"public\",\"k\",\"k_pkey\",,\"CREATE UNIQUE INDEX k_pkey ON public.k USING btree (b, a)\"\n"
         "\"public\",\"n\",\"n_pkey\",,\"CREATE UNIQUE INDEX n_pkey ON public.n USING btree (id)\"\n"},
    };
    SETUP();
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) EXPECT(cases[i].sql, cases[i].want);
    /* ordinal_position PostgreSQL's attnum: a dropped column's place a gap, an added column the next (probed: PostgreSQL 14
     * answers a 1, c 3, d 4 for a, b, c less b plus d) */
    RUN("CREATE TABLE o (id INT64 PRIMARY KEY, a INT64, b INT64)");
    RUN("ALTER TABLE o DROP COLUMN a");
    RUN("ALTER TABLE o ADD COLUMN c INT64");
    EXPECT("SELECT column_name, ordinal_position FROM information_schema.columns WHERE table_name = 'o'",
           "column_name,ordinal_position\n\"id\",1\n\"b\",3\n\"c\",4\n");
    e4_close(db);
}

/* AS OF before the drops: the dropped table there (its columns and key), the dropped view a name alone (its text left
 * with its drop from every manifest: no columns, no definition, on any path); after, neither. The same answers on the
 * live handle, after a CHECKPOINT and a snapshot open, after a full replay (the lake gone) and on a replica */
static void t_e4_asof(void)
{
    SETUP();
    char q[256];
    for (int path = 0; path < 4; path++) {
        if (path == 3) { /* 3: a replica fed the primary's log from commit 1 */
            char rdir[700], f[760];
            snprintf(rdir, sizeof rdir, "%s-replica", g_dir);
            snprintf(f, sizeof f, "%s-stream", g_dir);
            imdb_identity id;
            uint64_t applied = 0;
            imdb_err re = {0};
            int rrc = imdb_identity_read(g_dir, &id, NULL, &re) || imdb_init_replica(rdir, &id, &re) || ship_to_file(g_dir, 0, f, &re);
            e4_close(db);
            db = rrc ? NULL : open_db(rdir);
            if (db && apply_file(db, f, &applied, &re)) imdb_close(db), db = NULL;
            if (!db) test_fail(__FILE__, __LINE__, re.msg);
            if (!db) return;
            imdb_session_init(&g_s, db);
        } else if (path) { /* 1: a CHECKPOINT, then a snapshot open; 2: the lake removed, a full replay */
            if (path == 1) RUN("CHECKPOINT");
            e4_close(db);
            if (path == 2) rm_lake(g_dir);
            db = open_db(g_dir);
            CHECK(db);
            if (!db) return;
            imdb_session_init(&g_s, db);
        }
        snprintf(q, sizeof q, "SELECT table_name, table_type FROM information_schema.tables AS OF %llu WHERE table_name LIKE 'g%%'",
                 (unsigned long long)g_before);
        EXPECT(q, "table_name,table_type\n\"gone\",\"BASE TABLE\"\n\"gv\",\"VIEW\"\n");
        snprintf(q, sizeof q, "SELECT table_name, column_name FROM information_schema.columns AS OF %llu WHERE table_name LIKE "
                 "'g%%'", (unsigned long long)g_before);
        EXPECT(q, "table_name,column_name\n\"gone\",\"id\"\n\"gone\",\"x\"\n\"gone\",\"pid\"\n");
        snprintf(q, sizeof q, "SELECT table_name, view_definition FROM information_schema.views AS OF %llu", (unsigned long long)g_before);
        EXPECT(q, "table_name,view_definition\n\"v\",\"SELECT id, n FROM p\"\n\"gv\",\n");
        snprintf(q, sizeof q, "SELECT indexname FROM pg_catalog.pg_indexes AS OF %llu WHERE tablename = 'gone'",
                 (unsigned long long)g_before);
        EXPECT(q, "indexname\n\"gone_pkey\"\n\"gone_x\"\n");
        /* the dropped table's constraints (its key, CHECK, FOREIGN KEY, NOT NULLs: each in its history, so every path holds
         * them): each path's answers the live handle's */
        static const char *const cons[] = {"table_constraints", "key_column_usage", "referential_constraints"};
        char got[4][2048];
        for (int k = 0; k < 3; k++) {
            snprintf(q, sizeof q, "SELECT * FROM information_schema.%s AS OF %llu WHERE constraint_name LIKE '%%gone%%' OR "
                     "constraint_name LIKE '2200_4_%%'", cons[k], (unsigned long long)g_before);
            snprintf(got[k], sizeof got[k], "%s", csv(q));
        }
        snprintf(q, sizeof q, "SELECT * FROM information_schema.check_constraints AS OF %llu WHERE constraint_name LIKE "
                 "'%%gone%%' OR constraint_name LIKE '2200_4_%%'", (unsigned long long)g_before);
        snprintf(got[3], sizeof got[3], "%s", csv(q));
        static char live[4][2048];
        for (int k = 0; k < 4; k++) {
            if (!path) snprintf(live[k], sizeof live[k], "%s", got[k]);
            else if (strcmp(got[k], live[k])) {
                char m[5000];
                snprintf(m, sizeof m, "path %d, query %d:\n%s\n--- the live handle's ---\n%s", path, k, got[k], live[k]);
                test_fail(__FILE__, __LINE__, m);
            }
        }
        if (!path)
            CHECK(strstr(live[0], "gone_pkey") && strstr(live[0], "gone_chk") && strstr(live[0], "gone_pid_fkey") &&
                  strstr(live[0], "2200_4_2_not_null") && strstr(live[1], "gone_pid_fkey") && strstr(live[2], "p_pkey") &&
                  strstr(live[3], "x > 0") && strstr(live[3], "x IS NOT NULL"));
        EXPECT("SELECT count(*) FROM information_schema.tables WHERE table_name LIKE 'g%'", "count\n0\n");
        snprintf(q, sizeof q, "SELECT table_name FROM information_schema.tables AS OF %llu", (unsigned long long)g_k);
        EXPECT(q, "table_name\n\"p\"\n\"c\"\n\"k\"\n"); /* at k's CREATE: n, v, gone and gv later */
        for (size_t i = 0; i < 2; i++) { /* the head's views alike on every path (the golden's two most derived) */
            static const char *const head[] = {"SELECT count(*) FROM information_schema.columns",
                                               "SELECT count(*) FROM information_schema.table_constraints"};
            static const char *const want[] = {"count\n27\n", "count\n15\n"};
            EXPECT(head[i], want[i]);
        }
    }
    e4_close(db);
}

/* the names: public.t is t (in a read and a write's target); a catalog view by its last part or AS; a table named
 * tables beside information_schema.tables, neither shadowing the other; joins, subqueries and aggregates over them */
static void t_e4_names(void)
{
    SETUP();
    RUN("INSERT INTO public.p VALUES (1, 'one', 2.5)");
    RUN("UPDATE public.p SET n = 'uno' WHERE id = 1");
    EXPECT("SELECT id, n FROM public.p", "id,n\n1,\"uno\"\n");
    RUN("DELETE FROM public.p WHERE id = 1");
    EXPECT("SELECT tables.table_name FROM information_schema.tables WHERE tables.table_type = 'VIEW'", "table_name\n\"v\"\n");
    EXPECT("SELECT x.table_name FROM information_schema.tables AS x WHERE x.table_name = 'k'", "table_name\n\"k\"\n");
    EXPECT("SELECT t.table_name, count(*) AS n FROM information_schema.tables AS t JOIN information_schema.columns AS c "
           "ON t.table_name = c.table_name GROUP BY t.table_name ORDER BY n DESC, t.table_name",
           "table_name,n\n\"c\",17\n\"k\",3\n\"p\",3\n\"n\",2\n\"v\",2\n");
    EXPECT("SELECT count(*) FROM information_schema.columns WHERE table_name IN "
           "(SELECT table_name FROM information_schema.tables WHERE table_type = 'VIEW')",
           "count\n2\n");
    EXPECT("SELECT k.constraint_name, k.column_name, r.delete_rule FROM information_schema.key_column_usage AS k JOIN "
           "information_schema.referential_constraints AS r ON k.constraint_name = r.constraint_name ORDER BY 1",
           "constraint_name,column_name,delete_rule\n\"c_pid_fkey\",\"pid\",\"CASCADE\"\n\"c_q_fkey\",\"q\",\"SET NULL\"\n");
    RUN("CREATE TABLE tables (id INT64 PRIMARY KEY)");
    RUN("INSERT INTO tables VALUES (42)");
    EXPECT("SELECT * FROM tables", "id\n42\n");
    EXPECT("SELECT count(*) FROM information_schema.tables WHERE table_name = 'tables'", "count\n1\n");
    EXPECT("SELECT t.id, i.table_type FROM tables AS t JOIN information_schema.tables AS i ON i.table_name = 'tables'",
           "id,table_type\n42,\"BASE TABLE\"\n");
    EXPECT("WITH tables AS (SELECT 7 AS id) SELECT count(*) FROM information_schema.tables", "count\n6\n");
    /* FROM's alias without AS (what drivers' catalog queries write); a join's and a clause's words never one */
    EXPECT("SELECT x.table_name FROM information_schema.tables x WHERE x.table_type = 'VIEW'", "table_name\n\"v\"\n");
    EXPECT("SELECT c.column_name FROM information_schema.columns c JOIN information_schema.tables t ON t.table_name = "
           "c.table_name WHERE t.table_type = 'VIEW' ORDER BY c.ordinal_position",
           "column_name\n\"id\"\n\"n\"\n");
    RUN("INSERT INTO p VALUES (7, 'seven', 1.25)");
    EXPECT("SELECT q.id, r.id FROM p q LEFT JOIN c r ON r.pid = q.id", "id,id\n7,\n");
    EXPECT("SELECT q.id FROM p q OFFSET 0", "id\n7\n");
    EXPECT("SELECT id FROM p OFFSET 1", "id\n");
    EXPECT("SELECT q.id FROM p q, k WHERE q.id = 7", "id\n");
    e4_close(db);
}

/* every refusal, by name; the session goes on */
static void t_e4_refusals(void)
{
    SETUP();
    REFUSED("SELECT * FROM foo.p", "no schema foo");
    REFUSED("SELECT * FROM information_schema.nope", "no catalog view information_schema.nope");
    REFUSED("SELECT * FROM pg_catalog.pg_proc", "no catalog view pg_catalog.pg_proc"); /* (s96 built pg_class) */
    REFUSED("SELECT * FROM information_schema.tables FOR UPDATE", "FOR UPDATE of the catalog view");
    REFUSED("CREATE VIEW cv (n) AS SELECT table_name FROM information_schema.tables", "a view cannot read the catalog view");
    REFUSED("CREATE VIEW cv (n) AS SELECT id FROM p WHERE EXISTS (SELECT 1 FROM information_schema.tables)",
            "a view cannot read the catalog view");
    REFUSED("INSERT INTO information_schema.tables VALUES (1)", "is a catalog view: it is read only");
    REFUSED("UPDATE information_schema.tables SET table_name = 'x'", "is a catalog view: it is read only");
    REFUSED("DELETE FROM pg_catalog.pg_indexes", "is a catalog view: it is read only");
    REFUSED("COPY information_schema.tables TO STDOUT", "is a catalog view: it is read only");
    REFUSED("UPDATE p SET n = 'x' FROM information_schema.tables AS t WHERE t.table_name = p.n", "is a catalog view");
    REFUSED("INSERT INTO foo.p VALUES (1)", "no schema foo");
    /* a view's text in format 1's grammar: unqualified names, aliases with AS (the auditor and a format-1 binary re-bind it) */
    REFUSED("CREATE VIEW pv AS SELECT id FROM public.p", "names its tables unqualified");
    REFUSED("CREATE VIEW pv AS SELECT x.id FROM p x", "its aliases with AS");
    REFUSED("CREATE VIEW pv AS SELECT id FROM p WHERE id IN (SELECT y.pid FROM c y)", "its aliases with AS");
    REFUSED("CREATE VIEW pv AS SELECT id FROM p UNION SELECT id FROM public.k", "names its tables unqualified");
    RUN("CREATE VIEW pv AS SELECT x.id FROM p AS x");
    RUN("DROP VIEW pv");
    EXPECT("SELECT count(*) FROM information_schema.views", "count\n1\n");
    e4_close(db);
}

/* SERIALIZABLE (E3): a catalog view after DDL committed past the snapshot is refused, the transaction doomed, a
 * read-only one too; before any DDL, read; AS OF never refused */
static void t_e4_serializable(void)
{
    SETUP();
    imdb_session b;
    imdb_session_init(&b, db);
    RUN("BEGIN ISOLATION LEVEL SERIALIZABLE");
    EXPECT("SELECT count(*) FROM information_schema.tables", "count\n5\n");
    if (run_in(&b, "CREATE TABLE late (id INT64 PRIMARY KEY)")) test_fail(__FILE__, __LINE__, g_e.msg);
    REFUSED("SELECT count(*) FROM information_schema.tables", "the catalog changed after this SERIALIZABLE");
    REFUSED("SELECT 1", "");
    RUN("ROLLBACK");
    char q[200];
    snprintf(q, sizeof q, "SELECT count(*) FROM information_schema.tables AS OF %llu", (unsigned long long)g_k);
    RUN("BEGIN ISOLATION LEVEL SERIALIZABLE");
    if (run_in(&b, "CREATE TABLE later (id INT64 PRIMARY KEY)")) test_fail(__FILE__, __LINE__, g_e.msg);
    EXPECT(q, "count\n3\n");
    RUN("ROLLBACK");
    EXPECT("SELECT count(*) FROM information_schema.tables WHERE table_name LIKE 'late%'", "count\n2\n");
    imdb_session_close(&b);
    e4_close(db);
}

/* a role's rows, PostgreSQL 14's rules (PLAN.md's table, probed live): one role per privilege on p and c (SELECT on v
 * where it takes one: a view takes SELECT alone), one with nothing, one holding SELECT through a group */
static void t_e4_privs(void)
{
    SETUP();
    /* N (s96): pg_catalog's rows are everyone's (PostgreSQL's catalog is public; provisional until probed live:
     * docs/tests-deferred.md): a role holding nothing reads every relation and column there */
    {
        RUN("CREATE ROLE r_cat");
        imdb_session r;
        imdb_session_init(&r, db);
        r.enforce = true;
        r.role = imdb_role_by_name(db, "r_cat")->id;
        EXPECT_IN(&r, "SELECT COUNT(*) FROM pg_catalog.pg_class", "count\n13\n");
        EXPECT_IN(&r, "SELECT a.attname FROM pg_catalog.pg_attribute AS a JOIN pg_catalog.pg_class AS c ON c.oid = a.attrelid "
                      "WHERE c.relname = 'p' ORDER BY a.attnum", "attname\n\"id\"\n\"n\"\n\"d\"\n");
        imdb_session_close(&r);
    }
    static const char *const grants[] = {
        "CREATE ROLE r_sel", "CREATE ROLE r_ins", "CREATE ROLE r_upd", "CREATE ROLE r_del", "CREATE ROLE r_none",
        "CREATE ROLE g_sel", "CREATE ROLE r_grp", "GRANT SELECT ON p, c, v TO r_sel", "GRANT INSERT ON p, c TO r_ins",
        "GRANT UPDATE ON p, c TO r_upd", "GRANT DELETE ON p, c TO r_del", "GRANT SELECT ON p, c, v TO g_sel",
        "GRANT g_sel TO r_grp",
    };
    for (size_t i = 0; i < sizeof grants / sizeof *grants; i++) RUN(grants[i]);
    static const struct {
        const char *role;
        const char *tables, *cols, *views, *tcons, *kcu, *refs;
    } want[] = {
        {"r_sel", "p c v", "v p c", "v:", "", "p c", ""},
        {"r_ins", "p c", "p c", "", "p c", "p c", "c_pid_fkey c_q_fkey"},
        {"r_upd", "p c", "p c", "", "p c", "p c", "c_pid_fkey c_q_fkey"},
        {"r_del", "p c", "", "", "p c", "", "c_pid_fkey c_q_fkey"},
        {"r_none", "", "", "", "", "", ""},
        {"r_grp", "p c v", "v p c", "v:", "", "p c", ""},
    };
    static const char *const q[] = {
        "SELECT table_name FROM information_schema.tables",
        "SELECT DISTINCT table_name FROM information_schema.columns ORDER BY table_name DESC",
        "SELECT table_name || ':' || COALESCE(view_definition, '') FROM information_schema.views",
        "SELECT DISTINCT table_name FROM information_schema.table_constraints ORDER BY table_name DESC",
        "SELECT DISTINCT table_name FROM information_schema.key_column_usage ORDER BY table_name DESC",
        "SELECT constraint_name FROM information_schema.referential_constraints",
    };
    for (size_t i = 0; i < sizeof want / sizeof *want; i++) {
        imdb_session r;
        imdb_session_init(&r, db);
        r.enforce = true;
        r.role = imdb_role_by_name(db, want[i].role)->id;
        const char *w[] = {want[i].tables, want[i].cols, want[i].views, want[i].tcons, want[i].kcu, want[i].refs};
        for (size_t k = 0; k < sizeof q / sizeof *q; k++) {
            const char *got = csv_in(&r, q[k]);
            char flat[512] = "";
            const char *nl = strchr(got, '\n'); /* past the header, each row's text joined by spaces */
            for (const char *s = nl ? nl + 1 : ""; *s; s++)
                if (*s != '"') snprintf(flat + strlen(flat), sizeof flat - strlen(flat), "%c", *s == '\n' ? ' ' : *s);
            size_t fl = strlen(flat);
            if (fl && flat[fl - 1] == ' ') flat[fl - 1] = 0;
            if (strcmp(flat, w[k])) {
                char m[1200];
                snprintf(m, sizeof m, "%s: %s gave '%s', want '%s' (%.300s)", want[i].role, q[k], flat, w[k], got);
                test_fail(__FILE__, __LINE__, m);
            }
        }
        EXPECT_IN(&r, "SELECT count(*) FROM information_schema.check_constraints", "count\n0\n");
        EXPECT_IN(&r, "SELECT count(*) FROM information_schema.sequences", "count\n0\n");
        /* pg_indexes says no more than SHOW does to anyone: SHOW TABLES each key's columns, SHOW INDEXES the rest */
        EXPECT_IN(&r, "SELECT count(*) FROM pg_catalog.pg_indexes", "count\n6\n");
        EXPECT_IN(&r, "SHOW INDEXES", "index,table,columns,unique\n\"p_d\",\"p\",\"d\",\"no\"\n\"p_n\",\"p\",\"n\",\"yes\"\n");
        CHECK(strstr(csv_in(&r, "SHOW TABLES"), "\"k\",\"a SMALLINT PK(2), b TEXT PK(1)") != NULL);
        imdb_session_close(&r);
    }
    e4_close(db);
}

/* a bind-only pass builds no rows (an untaken branch's catalog view, a view's probe refused first), EXPLAIN runs it,
 * PREPARE and EXECUTE read it at each run's read point */
static void t_e4_probe(void)
{
    SETUP();
    EXPECT("SELECT CASE WHEN 1 = 0 THEN (SELECT count(*) FROM information_schema.columns) ELSE -1 END AS x", "x\n-1\n");
    const char *ex = csv("EXPLAIN SELECT * FROM information_schema.tables");
    CHECK(strstr(ex, "\"path\",\"nested\"") != NULL);
    RUN("PREPARE q AS SELECT count(*) FROM information_schema.tables");
    EXPECT("EXECUTE q", "count\n5\n");
    RUN("CREATE TABLE more (id INT64 PRIMARY KEY)");
    EXPECT("EXECUTE q", "count\n6\n");
    e4_close(db);
}

/* the statement's memory ceiling holds a catalog view's rows: refused as any read, the session unchanged */
static void t_e4_ceiling(void)
{
    SETUP();
    char sql[4096];
    for (int t = 0; t < 40; t++) {
        int n = snprintf(sql, sizeof sql, "CREATE TABLE wide%d (id INT64 PRIMARY KEY", t);
        for (int c = 0; c < 60; c++) n += snprintf(sql + n, sizeof sql - (size_t)n, ", c%d_long_column_name_here VARCHAR(10)", c);
        snprintf(sql + n, sizeof sql - (size_t)n, ")");
        RUN(sql);
    }
    RUN("SET statement_memory = 1048576");
    REFUSED("SELECT count(*) FROM information_schema.columns", "would hold more than its 1048576 bytes");
    RUN("SET statement_memory = 268435456");
    EXPECT("SELECT count(*) FROM information_schema.columns WHERE table_name LIKE 'wide%'", "count\n2440\n");
    /* each catalog view built once a statement, whatever nested runs read it: a correlated subquery over 45 outer rows, an
     * EXISTS, a self-join (the bind-only passes build no rows) */
    unsigned long b0 = imdb_test_info_builds();
    EXPECT("SELECT count(*) FROM (SELECT t.table_name, (SELECT count(*) FROM information_schema.columns AS c WHERE c.table_name "
           "= t.table_name) AS n FROM information_schema.tables AS t) AS x WHERE x.n = 61", "count\n40\n");
    CHECK(imdb_test_info_builds() - b0 == 2);
    b0 = imdb_test_info_builds();
    EXPECT("SELECT count(*) FROM information_schema.columns AS c WHERE EXISTS (SELECT 1 FROM information_schema.tables AS t "
           "WHERE t.table_name = c.table_name AND t.table_type = 'BASE TABLE')", "count\n2465\n"); /* 40 x 61 + 3 + 17 + 3 + 2 */
    CHECK(imdb_test_info_builds() - b0 == 2);
    b0 = imdb_test_info_builds();
    EXPECT("SELECT count(*) FROM information_schema.tables AS a JOIN information_schema.tables AS b ON a.table_name = b.table_name",
           "count\n45\n");
    CHECK(imdb_test_info_builds() - b0 == 1);
    e4_close(db);
}


/* a catalog view in every context a row set reads in: a derived table, a WITH, a set operation's arm, a window
 * statement, EXISTS, and each again under cross_check; one read point a statement (AS OF beside a nested SELECT refused) */
static void t_e4_contexts(void)
{
    SETUP();
    char q[600];
    for (int xc = 0; xc < 2; xc++) {
        RUN(xc ? "SET cross_check = on" : "SET cross_check = off");
        /* one read point a statement: AS OF beside a nested SELECT refused, either way round (a later step) */
        snprintf(q, sizeof q, "SELECT count(*) AS t0, (SELECT count(*) FROM information_schema.tables) AS t1 FROM "
                 "information_schema.tables AS OF %llu", (unsigned long long)g_k);
        REFUSED(q, "AS OF with a nested SELECT");
        snprintf(q, sizeof q, "SELECT (SELECT count(*) FROM information_schema.tables AS OF %llu) AS t0 FROM information_schema.tables",
                 (unsigned long long)g_k);
        REFUSED(q, "AS OF in a nested SELECT");
        EXPECT("SELECT count(*) FROM (SELECT table_name FROM information_schema.tables) AS d", "count\n5\n");
        EXPECT("WITH w AS (SELECT table_name FROM information_schema.tables) SELECT count(*) FROM w", "count\n5\n");
        EXPECT("SELECT table_name FROM information_schema.tables WHERE table_type = 'VIEW' UNION ALL SELECT table_name FROM "
               "information_schema.views", "table_name\n\"v\"\n\"v\"\n");
        EXPECT("SELECT table_name, row_number() OVER (ORDER BY table_name) AS r FROM information_schema.tables ORDER BY r LIMIT 2",
               "table_name,r\n\"c\",1\n\"k\",2\n");
        EXPECT("SELECT count(*) FROM information_schema.columns AS c WHERE EXISTS (SELECT 1 FROM information_schema.tables AS t "
               "WHERE t.table_name = c.table_name AND t.table_type = 'VIEW')", "count\n2\n");
    }
    RUN("SET cross_check = off");
    e4_close(db);
}

/* writes that read a catalog view (its row set the statement's outermost context's: the write's subquery and its
 * RETURNING read it, no block outliving the statement): INSERT ... SELECT with RETURNING, UPDATE and DELETE by IN */
static void t_e4_writes(void)
{
    SETUP();
    RUN("CREATE TABLE lg (name TEXT PRIMARY KEY, kind TEXT)");
    EXPECT("INSERT INTO lg SELECT table_name, table_type FROM information_schema.tables RETURNING name",
           "name\n\"p\"\n\"c\"\n\"k\"\n\"n\"\n\"lg\"\n\"v\"\n");
    EXPECT("SELECT count(*) FROM lg", "count\n6\n");
    RUN("UPDATE lg SET kind = 'x' WHERE name IN (SELECT table_name FROM information_schema.views)");
    EXPECT("SELECT name FROM lg WHERE kind = 'x'", "name\n\"v\"\n");
    RUN("DELETE FROM lg WHERE name IN (SELECT table_name FROM information_schema.columns WHERE column_name = 'pid')");
    EXPECT("SELECT count(*) FROM lg WHERE name = 'c'", "count\n0\n");
    EXPECT("UPDATE lg SET kind = 'y' WHERE name IN (SELECT table_name FROM information_schema.tables WHERE table_type = 'VIEW') "
           "RETURNING name, kind", "name,kind\n\"v\",\"y\"\n");
    EXPECT("DELETE FROM lg WHERE name IN (SELECT table_name FROM information_schema.key_column_usage WHERE column_name = 'b') "
           "RETURNING name", "name\n\"k\"\n");
    e4_close(db);
}

/* past a RETIRE's cut: a replica seeded from FLOOR answers every catalog view at the head as the primary does (a dropped
 * table's constraints and index gone with it on both) */
static void t_e4_retire(void)
{
    const char *dir = test_tmpdir();
    imdb_err e = {0};
    CHECK(imdb_init(dir, false, NULL, &e) == 0);
    imdb_db *db = open_db(dir);
    CHECK(db);
    if (!db) return;
    imdb_session_init(&g_s, db);
    db->no_auto_retire = true;
    RUN("CREATE TABLE p (id INT64 PRIMARY KEY, n VARCHAR(8) NOT NULL, CONSTRAINT p_chk CHECK (id > 0)) RETENTION 10 SECONDS");
    RUN("CREATE TABLE c (id INT64 PRIMARY KEY, pid INT64 REFERENCES p (id) ON DELETE CASCADE) RETENTION 10 SECONDS");
    RUN("CREATE INDEX c_pid ON c (pid)");
    RUN("CREATE VIEW v AS SELECT id, n FROM p");
    RUN("CREATE TABLE gone (id INT64 PRIMARY KEY, x INT64 NOT NULL, CONSTRAINT gone_chk CHECK (x > 0)) RETENTION 10 SECONDS");
    RUN("CREATE INDEX gone_x ON gone (x)");
    uint64_t pre = db->seq; /* before the drop: below the cut */
    RUN("DROP TABLE gone RETENTION 10 SECONDS");
    RUN("INSERT INTO p VALUES (1, 'one')");
    RUN("CHECKPOINT");
    uint64_t first = db->seq + 1;
    RUN("INSERT INTO p VALUES (2, 'two')");
    RUN("CHECKPOINT");
    imdb_clock_offset(15 * 1000000ll);
    RUN("SELECT COUNT(*) FROM p");
    OK(imdb_retire(db, first - 1, &g_e));
    CHECK(db->nsegs && db->segs[0] >= first);
    char qa[3][200];
    snprintf(qa[0], sizeof qa[0], "SELECT table_name FROM information_schema.tables AS OF %llu", (unsigned long long)pre);
    snprintf(qa[1], sizeof qa[1], "SELECT table_name, column_name FROM information_schema.columns AS OF %llu", (unsigned long long)pre);
    snprintf(qa[2], sizeof qa[2], "SELECT constraint_name FROM information_schema.table_constraints AS OF %llu", (unsigned long long)pre);
    /* below the cut: refused alike on every handle (AS OF a retired commit), never an answer from what a copy kept; at
     * the first commit past it: the same rows on every handle */
    for (int k = 0; k < 3; k++) REFUSED(qa[k], "is retired");
    char qf[200], atfloor[1024];
    snprintf(qf, sizeof qf, "SELECT table_name, constraint_name FROM information_schema.table_constraints AS OF %llu",
             (unsigned long long)first);
    snprintf(atfloor, sizeof atfloor, "%s", csv(qf));
    CHECK(strstr(atfloor, "p_pkey") && !strstr(atfloor, "gone"));
    static const char *const views[] = {"tables", "columns", "views", "table_constraints", "key_column_usage",
                                        "check_constraints", "referential_constraints", "sequences"};
    static char want[9][4096];
    char q[200];
    for (int k = 0; k < 9; k++) {
        if (k < 8) snprintf(q, sizeof q, "SELECT * FROM information_schema.%s", views[k]);
        else snprintf(q, sizeof q, "SELECT * FROM pg_catalog.pg_indexes");
        snprintf(want[k], sizeof want[k], "%s", csv(q));
    }
    CHECK(strstr(want[8], "c_pid") && !strstr(want[8], "gone") && !strstr(want[3], "gone") && strstr(want[5], "p_chk"));
    e4_close(db);
    db = open_db(dir); /* the primary reopened: its snapshot past the cut */
    CHECK(db);
    if (!db) return;
    imdb_session_init(&g_s, db);
    for (int k = 0; k < 3; k++) REFUSED(qa[k], "is retired");
    EXPECT(qf, atfloor);
    e4_close(db);
    char rdir[700], f[760];
    snprintf(rdir, sizeof rdir, "%s-replica", dir);
    snprintf(f, sizeof f, "%s-stream", dir);
    imdb_identity id;
    OK(imdb_identity_read(dir, &id, NULL, &g_e));
    OK(imdb_init_replica(rdir, &id, &g_e));
    OK(ship_to_file(dir, 0, f, &g_e));
    imdb_db *rdb = open_db(rdir);
    CHECK(rdb);
    if (!rdb) return;
    uint64_t applied = 0;
    OK(apply_file(rdb, f, &applied, &g_e));
    CHECK(rdb->seeded); /* the seed taken: the handle stale, a reopen its snapshot at the floor */
    imdb_close(rdb);
    rdb = open_db(rdir);
    CHECK(rdb);
    if (!rdb) return;
    OK(ship_to_file(dir, rdb->seq, f, &g_e)); /* then the commits past it */
    OK(apply_file(rdb, f, &applied, &g_e));
    imdb_session_init(&g_s, rdb);
    for (int k = 0; k < 3; k++) REFUSED(qa[k], "is retired");
    /* the replica's own history begins at its seed, past the primary's floor: the first commit past the cut is in no
     * segment of its, refused for a catalog view as for a table read there, never answered from what it kept */
    REFUSED(qf, "is in no log segment");
    snprintf(q, sizeof q, "SELECT count(*) FROM p AS OF %llu", (unsigned long long)first);
    REFUSED(q, "is in no log segment");
    for (int k = 0; k < 9; k++) {
        if (k < 8) snprintf(q, sizeof q, "SELECT * FROM information_schema.%s", views[k]);
        else snprintf(q, sizeof q, "SELECT * FROM pg_catalog.pg_indexes");
        EXPECT(q, want[k]);
    }
    e4_close(rdb);
}

/* the key's name, chosen as PostgreSQL chooses one (t_pkey1, ...: probed, beside a CHECK, an index or a table of that
 * name), at each read here: imagedb takes what PostgreSQL refuses once the key is made (an index named t_pkey, or another
 * table's key's name), so no two rows of a view name one constraint or index alike, and a FOREIGN KEY's referenced key
 * follows */
static void t_e4_keynames(void)
{
    SETUP();
    RUN("CREATE INDEX p_pkey ON p (d)");      /* an index of p's key's name */
    RUN("CREATE INDEX c_pkey ON p (n)");      /* another table's key's name */
    RUN("ALTER TABLE n ADD CONSTRAINT n_pkey CHECK (id > 0)"); /* a CHECK of n's key's name */
    RUN("CREATE TABLE k_pkey (id INT64 PRIMARY KEY)"); /* a table of k's key's name */
    EXPECT("SELECT tablename, indexname FROM pg_catalog.pg_indexes WHERE indexname LIKE '%pkey%'",
           "tablename,indexname\n\"p\",\"p_pkey1\"\n\"p\",\"c_pkey\"\n\"p\",\"p_pkey\"\n\"c\",\"c_pkey1\"\n\"k\",\"k_pkey1\"\n"
           "\"n\",\"n_pkey1\"\n\"k_pkey\",\"k_pkey_pkey\"\n");
    EXPECT("SELECT table_name, constraint_name, constraint_type FROM information_schema.table_constraints WHERE constraint_name "
           "LIKE '%pkey%' ORDER BY 1, 2",
           "table_name,constraint_name,constraint_type\n\"c\",\"c_pkey1\",\"PRIMARY KEY\"\n\"k\",\"k_pkey1\",\"PRIMARY KEY\"\n"
           "\"k_pkey\",\"k_pkey_pkey\",\"PRIMARY KEY\"\n\"n\",\"n_pkey\",\"CHECK\"\n\"n\",\"n_pkey1\",\"PRIMARY KEY\"\n"
           "\"p\",\"p_pkey1\",\"PRIMARY KEY\"\n");
    EXPECT("SELECT DISTINCT constraint_name FROM information_schema.key_column_usage WHERE table_name = 'k'",
           "constraint_name\n\"k_pkey1\"\n");
    EXPECT("SELECT constraint_name, unique_constraint_name FROM information_schema.referential_constraints",
           "constraint_name,unique_constraint_name\n\"c_pid_fkey\",\"p_pkey1\"\n\"c_q_fkey\",\"p_pkey1\"\n");
    EXPECT("SELECT count(*) FROM (SELECT indexname FROM pg_catalog.pg_indexes GROUP BY indexname HAVING count(*) > 1) AS d",
           "count\n0\n");
    e4_close(db);
}
/* N (s96): pg_catalog's core over e4_setup's catalog, every value by hand from its DDL: the namespaces; pg_class's
 * relations in the catalog's order (each table, its key's index as pg_indexes names it, its indexes; the view; the
 * sequences, an IDENTITY's too), the dropped ones there AS OF before the drop; pg_attribute's numbers, type OIDs, widths
 * and typmods, joined by OID; pg_type's ENUM and the columns' types by a three-way join; pg_enum's labels in order; the
 * OIDs imdb_pg_oid's */
static void t_e4_pg_catalog(void)
{
    SETUP();
    EXPECT("SELECT oid, nspname FROM pg_catalog.pg_namespace",
           "oid,nspname\n11,\"pg_catalog\"\n2200,\"public\"\n13000,\"information_schema\"\n");
    EXPECT("SELECT relname, relkind, relnatts FROM pg_catalog.pg_class",
           "relname,relkind,relnatts\n"
           "\"p\",\"r\",3\n\"p_pkey\",\"i\",1\n\"p_d\",\"i\",1\n\"p_n\",\"i\",1\n"
           "\"c\",\"r\",17\n\"c_pkey\",\"i\",1\n\"k\",\"r\",3\n\"k_pkey\",\"i\",2\n\"n\",\"r\",2\n\"n_pkey\",\"i\",1\n"
           "\"v\",\"v\",2\n\"c_i_seq\",\"S\",3\n\"sq\",\"S\",3\n");
    char q[300], want[200];
    snprintf(q, sizeof q, "SELECT relname FROM pg_catalog.pg_class AS OF %llu WHERE relname LIKE 'g%%' ORDER BY relname",
             (unsigned long long)g_before);
    EXPECT(q, "relname\n\"gone\"\n\"gone_pkey\"\n\"gone_x\"\n\"gv\"\n");
    EXPECT("SELECT a.attname, a.attnum, a.atttypid, a.attlen, a.atttypmod, a.attnotnull, a.atthasdef FROM pg_catalog.pg_class "
           "AS c JOIN pg_catalog.pg_attribute AS a ON a.attrelid = c.oid WHERE c.relname = 'p' ORDER BY a.attnum",
           "attname,attnum,atttypid,attlen,atttypmod,attnotnull,atthasdef\n"
           "\"id\",1,20,8,-1,true,false\n\"n\",2,1043,-1,12,false,false\n\"d\",3,1700,-1,655366,true,true\n");
    EXPECT("SELECT a.attname, a.attnum, a.atttypid, a.attlen FROM pg_catalog.pg_class AS c JOIN pg_catalog.pg_attribute AS a "
           "ON a.attrelid = c.oid WHERE c.relname = 'k' ORDER BY a.attnum",
           "attname,attnum,atttypid,attlen\n\"a\",1,21,2\n\"b\",2,25,-1\n\"x\",3,20,8\n");
    EXPECT("SELECT a.attname, a.attidentity, a.attgenerated, a.atthasdef, a.attnotnull FROM pg_catalog.pg_class AS c JOIN "
           "pg_catalog.pg_attribute AS a ON a.attrelid = c.oid WHERE c.relname = 'c' AND a.attname IN ('g', 'i', 'ts', 's', "
           "'b', 'sm') ORDER BY a.attnum",
           "attname,attidentity,attgenerated,atthasdef,attnotnull\n"
           "\"g\",\"\",\"s\",true,false\n\"i\",\"a\",\"\",false,true\n\"ts\",\"\",\"\",true,false\n"
           "\"s\",\"\",\"\",true,false\n\"b\",\"\",\"\",false,false\n\"sm\",\"\",\"\",true,false\n");
    EXPECT("SELECT typname, typtype, typcategory, typlen FROM pg_catalog.pg_type WHERE typnamespace = 2200",
           "typname,typtype,typcategory,typlen\n\"mood\",\"e\",\"E\",4\n");
    EXPECT("SELECT a.attname, t.typname FROM pg_catalog.pg_attribute AS a JOIN pg_catalog.pg_type AS t ON t.oid = a.atttypid "
           "JOIN pg_catalog.pg_class AS c ON c.oid = a.attrelid WHERE c.relname = 'c' ORDER BY a.attnum",
           "attname,typname\n\"id\",\"int4\"\n\"pid\",\"int8\"\n\"q\",\"int8\"\n\"g\",\"int8\"\n\"i\",\"int8\"\n"
           "\"m\",\"mood\"\n\"ts\",\"timestamptz\"\n\"u\",\"uuid\"\n\"s\",\"text\"\n\"b\",\"bool\"\n\"f\",\"float8\"\n"
           "\"dt\",\"date\"\n\"tm\",\"time\"\n\"tsl\",\"timestamp\"\n\"bb\",\"bytea\"\n\"iv\",\"interval\"\n\"sm\",\"int2\"\n");
    EXPECT("SELECT e.enumlabel, e.enumsortorder FROM pg_catalog.pg_enum AS e JOIN pg_catalog.pg_type AS t ON t.oid = "
           "e.enumtypid WHERE t.typname = 'mood' ORDER BY e.enumsortorder",
           "enumlabel,enumsortorder\n\"a\",1\n\"b\",2\n");
    const imdb_table *p = imdb_table_by_name(db, "p");
    CHECK(p != NULL);
    if (p) {
        snprintf(want, sizeof want, "oid\n%u\n", imdb_pg_oid(IMDB_PGOID_TABLE, p->s.id, 0));
        EXPECT("SELECT oid FROM pg_catalog.pg_class WHERE relname = 'p'", want);
    }
    REFUSED("DELETE FROM pg_catalog.pg_class", "is a catalog view: it is read only");
    /* pg_attrdef (each DEFAULT and each generation expression, as column_default spells it; an IDENTITY none) through
     * pg_get_expr, pgjdbc's getColumns' shape; pg_description empty; pg_get_expr strict, and refused in a view's text */
    EXPECT("SELECT a.attname, pg_get_expr(d.adbin, d.adrelid) AS def FROM pg_catalog.pg_class AS c JOIN pg_catalog.pg_attribute AS a "
           "ON a.attrelid = c.oid LEFT JOIN pg_catalog.pg_attrdef AS d ON a.attrelid = d.adrelid AND a.attnum = d.adnum WHERE "
           "c.relname = 'c' AND a.attname IN ('g', 'i', 'ts', 'u', 's', 'sm', 'b') ORDER BY a.attnum",
           "attname,def\n\"g\",\"id * 2\"\n\"i\",\n\"ts\",\"CURRENT_TIMESTAMP\"\n"
           "\"u\",\"gen_random_uuid()\"\n\"s\",\"'it''s'\"\n\"b\",\n\"sm\",\"7\"\n");
    EXPECT("SELECT c.relname, d.adnum, d.adbin FROM pg_catalog.pg_attrdef AS d JOIN pg_catalog.pg_class AS c ON c.oid = "
           "d.adrelid WHERE c.relname IN ('p', 'n') ORDER BY 1",
           "relname,adnum,adbin\n\"n\",2,\"nextval('sq')\"\n\"p\",3,\"1.50\"\n"); /* (ORDER BY 1: n before p) */
    EXPECT("SELECT COUNT(*) FROM pg_catalog.pg_description", "count\n0\n");
    /* s100: pg_database, the one database (pgjdbc's getCatalogs) */
    EXPECT("SELECT oid, datname, datdba, encoding, datcollate, datctype, datistemplate, datallowconn, datconnlimit, "
           "dattablespace FROM pg_catalog.pg_database",
           "oid,datname,datdba,encoding,datcollate,datctype,datistemplate,datallowconn,datconnlimit,dattablespace\n"
           "13001,\"imagedb\",10,6,\"C\",\"C\",false,true,-1,1663\n");
    EXPECT("SELECT d.datname FROM pg_catalog.pg_database AS d WHERE d.datallowconn ORDER BY d.datname", "datname\n\"imagedb\"\n");
    REFUSED("INSERT INTO pg_catalog.pg_database (datname) VALUES ('x')", "is a catalog view: it is read only");
    EXPECT("SELECT pg_get_expr(CAST(NULL AS TEXT), 1) IS NULL AS n", "n\ntrue\n"); /* (an untyped NULL argument: imagedb's refusal) */
    REFUSED("CREATE VIEW vx AS SELECT pg_get_expr('a', 1) AS e", "nor pg_get_expr");
    e4_close(db);
}

/* P3 (D42 #6): pg_catalog.pg_constraint and pg_catalog.pg_index over e4_setup's catalog, held to PostgreSQL 14's rows for
 * the same shapes (.work/scratch/portals/PGREF.md, pgref-p3.out: c1, c2, c3, k1), OIDs aside: a key (one column and two), a
 * CHECK, FOREIGN KEYs of NO ACTION/CASCADE and NO ACTION/SET NULL (confupdtype, confdeltype, confmatchtype 's', conindid
 * the parent's key's index, confrelid the parent), the other kinds' "char"s a blank, connoinherit true but for a CHECK;
 * pg_index's key indexes (indisprimary), a UNIQUE index and an index, each joined to pg_class by OID; the dropped table's
 * there AS OF before its drop; everyone's (a role holding nothing); a view naming either refused (format 1: its binders
 * and the auditor's never meet them), a CHECK, a DEFAULT and a generated column too */
static void t_e4_pg_constraint(void)
{
    SETUP();
    EXPECT("SELECT conname, contype, condeferrable, condeferred, convalidated, contypid, conparentid, confupdtype, confdeltype, "
           "confmatchtype, conislocal, coninhcount, connoinherit, connamespace FROM pg_catalog.pg_constraint ORDER BY conname",
           "conname,contype,condeferrable,condeferred,convalidated,contypid,conparentid,confupdtype,confdeltype,confmatchtype,"
           "conislocal,coninhcount,connoinherit,connamespace\n"
           "\"c_pid_fkey\",\"f\",false,false,true,0,0,\"a\",\"c\",\"s\",true,0,true,2200\n"
           "\"c_pkey\",\"p\",false,false,true,0,0,\" \",\" \",\" \",true,0,true,2200\n"
           "\"c_q_fkey\",\"f\",false,false,true,0,0,\"a\",\"n\",\"s\",true,0,true,2200\n"
           "\"d_pos\",\"c\",false,false,true,0,0,\" \",\" \",\" \",true,0,false,2200\n"
           "\"k_pkey\",\"p\",false,false,true,0,0,\" \",\" \",\" \",true,0,true,2200\n"
           "\"n_pkey\",\"p\",false,false,true,0,0,\" \",\" \",\" \",true,0,true,2200\n"
           "\"p_pkey\",\"p\",false,false,true,0,0,\" \",\" \",\" \",true,0,true,2200\n");
    EXPECT("SELECT r.conname, c.relname AS rel, i.relname AS ind, f.relname AS frel FROM pg_catalog.pg_constraint AS r JOIN "
           "pg_catalog.pg_class AS c ON c.oid = r.conrelid LEFT JOIN pg_catalog.pg_class AS i ON i.oid = r.conindid LEFT JOIN "
           "pg_catalog.pg_class AS f ON f.oid = r.confrelid ORDER BY r.conname",
           "conname,rel,ind,frel\n\"c_pid_fkey\",\"c\",\"p_pkey\",\"p\"\n\"c_pkey\",\"c\",\"c_pkey\",\n"
           "\"c_q_fkey\",\"c\",\"p_pkey\",\"p\"\n\"d_pos\",\"p\",,\n\"k_pkey\",\"k\",\"k_pkey\",\n\"n_pkey\",\"n\",\"n_pkey\",\n"
           "\"p_pkey\",\"p\",\"p_pkey\",\n");
    EXPECT("SELECT COUNT(DISTINCT oid) AS n, MIN(oid) > 16384 AS user_range FROM pg_catalog.pg_constraint", "n,user_range\n7,true\n");
    EXPECT("SELECT i.relname AS idx, t.relname AS rel, x.indnatts, x.indnkeyatts, x.indisunique, x.indisprimary, x.indisexclusion, "
           "x.indimmediate, x.indisclustered, x.indisvalid, x.indcheckxmin, x.indisready, x.indislive, x.indisreplident, "
           "x.indexprs IS NULL AS no_exprs, x.indpred IS NULL AS no_pred FROM pg_catalog.pg_index AS x JOIN pg_catalog.pg_class "
           "AS i ON i.oid = x.indexrelid JOIN pg_catalog.pg_class AS t ON t.oid = x.indrelid ORDER BY i.relname",
           "idx,rel,indnatts,indnkeyatts,indisunique,indisprimary,indisexclusion,indimmediate,indisclustered,indisvalid,"
           "indcheckxmin,indisready,indislive,indisreplident,no_exprs,no_pred\n"
           "\"c_pkey\",\"c\",1,1,true,true,false,true,false,true,false,true,true,false,true,true\n"
           "\"k_pkey\",\"k\",2,2,true,true,false,true,false,true,false,true,true,false,true,true\n"
           "\"n_pkey\",\"n\",1,1,true,true,false,true,false,true,false,true,true,false,true,true\n"
           "\"p_d\",\"p\",1,1,false,false,false,true,false,true,false,true,true,false,true,true\n"
           "\"p_n\",\"p\",1,1,true,false,false,true,false,true,false,true,true,false,true,true\n"
           "\"p_pkey\",\"p\",1,1,true,true,false,true,false,true,false,true,true,false,true,true\n");
    /* psql's \d joins pg_index to pg_constraint by conindid for a key's or UNIQUE constraint's index */
    EXPECT("SELECT c2.relname, i.indisprimary, i.indisunique, con.contype FROM pg_catalog.pg_class AS c, pg_catalog.pg_class AS "
           "c2, pg_catalog.pg_index AS i LEFT JOIN pg_catalog.pg_constraint AS con ON (con.conrelid = i.indrelid AND con.conindid "
           "= i.indexrelid AND con.contype IN ('p', 'u', 'x')) WHERE c.relname = 'p' AND c.oid = i.indrelid AND i.indexrelid = "
           "c2.oid ORDER BY i.indisprimary DESC, c2.relname",
           "relname,indisprimary,indisunique,contype\n\"p_pkey\",true,true,\"p\"\n\"p_d\",false,false,\n\"p_n\",false,true,\n");
    char q[400];
    snprintf(q, sizeof q, "SELECT conname, contype FROM pg_catalog.pg_constraint AS OF %llu WHERE conname LIKE 'gone%%' ORDER BY 1",
             (unsigned long long)g_before);
    EXPECT(q, "conname,contype\n\"gone_chk\",\"c\"\n\"gone_pid_fkey\",\"f\"\n\"gone_pkey\",\"p\"\n");
    snprintf(q, sizeof q, "SELECT COUNT(*) FROM pg_catalog.pg_index AS OF %llu", (unsigned long long)g_before);
    EXPECT(q, "count\n8\n"); /* (gone_pkey and gone_x beside the six) */
    EXPECT("SELECT COUNT(*) FROM pg_catalog.pg_constraint WHERE conname LIKE 'gone%'", "count\n0\n");
    {
        RUN("CREATE ROLE r_pgc");
        imdb_session r;
        imdb_session_init(&r, db);
        r.enforce = true;
        r.role = imdb_role_by_name(db, "r_pgc")->id;
        EXPECT_IN(&r, "SELECT COUNT(*) FROM pg_catalog.pg_constraint", "count\n7\n");
        EXPECT_IN(&r, "SELECT COUNT(*) FROM pg_catalog.pg_index", "count\n6\n");
        imdb_session_close(&r);
    }
    REFUSED("CREATE VIEW vc AS SELECT conname FROM pg_catalog.pg_constraint", "a view cannot read the catalog view pg_catalog.pg_constraint");
    REFUSED("CREATE VIEW vi AS SELECT indexrelid FROM pg_catalog.pg_index", "a view cannot read the catalog view pg_catalog.pg_index");
    REFUSED("CREATE VIEW vj AS SELECT p.id FROM p WHERE p.id IN (SELECT indrelid FROM pg_catalog.pg_index)",
            "a view cannot read the catalog view pg_catalog.pg_index");
    REFUSED("DELETE FROM pg_catalog.pg_constraint", "is a catalog view: it is read only");
    REFUSED("UPDATE pg_catalog.pg_index SET indisvalid = false", "is a catalog view: it is read only");
    int bad = 0;
    bad += !run_in(&g_s, "ALTER TABLE p ADD CONSTRAINT p_cx CHECK (id > (SELECT COUNT(*) FROM pg_catalog.pg_constraint))");
    bad += !run_in(&g_s, "CREATE TABLE dz (id INT64 PRIMARY KEY, n INT64 DEFAULT (SELECT COUNT(*) FROM pg_catalog.pg_index))");
    bad += !run_in(&g_s, "CREATE TABLE gz (id INT64 PRIMARY KEY, g INT64 GENERATED ALWAYS AS ((SELECT COUNT(*) FROM "
                         "pg_catalog.pg_constraint)) STORED)");
    SOFT(bad == 0); /* each refused (no row set in a CHECK, a DEFAULT or a generated column) */
    EXPECT("SELECT COUNT(*) FROM pg_catalog.pg_class WHERE relname IN ('dz', 'gz')", "count\n0\n");
    e4_close(db);
}

/* P3 on a format-2 copy: a keyless table with a UNIQUE index (no constraint row, PostgreSQL's for a CREATE UNIQUE INDEX:
 * k1_x), its index in pg_index (indisprimary false); a key added later (ADD PRIMARY KEY) its 'p' row and index; a FOREIGN
 * KEY whose target is a UNIQUE index refused (imagedb's FOREIGN KEY references a PRIMARY KEY alone: a keyless parent's
 * unique index 0A000, a keyed parent's other columns refused), so no conindid names a unique index (PostgreSQL's would:
 * pgref-p3c.out, u1_x_key, k4_x); the coordinator's 03:2x: AS OF below the parent's ADD PRIMARY KEY, a FOREIGN KEY added
 * after it (shown, as every constraint, in the table's last shape) names no index (the parent's key is the read point's:
 * none there, pg_index without it), and its index at the head */
static void t_e4_pg_constraint_f2(void)
{
    const char *dir = test_tmpdir();
    imdb_err e = {0};
    CHECK(imdb_init(dir, false, NULL, &e) == 0);
    imdb_db *db = open_db(dir);
    CHECK(db);
    if (!db) return;
    setenv("IMDB_FORMAT2_TESTS", "1", 1);
    int rc = imdb_upgrade(db, 2, &e);
    unsetenv("IMDB_FORMAT2_TESTS");
    CHECK(rc == 0);
    imdb_session_init(&g_s, db);
    RUN("CREATE TABLE k1 (x INT64, y TEXT)");
    RUN("CREATE UNIQUE INDEX k1_x ON k1 (x)");
    RUN("CREATE TABLE k2 (a INT64 NOT NULL, b TEXT)");
    EXPECT("SELECT COUNT(*) FROM pg_catalog.pg_constraint", "count\n0\n");
    EXPECT("SELECT c.relname, x.indisunique, x.indisprimary, x.indnatts FROM pg_catalog.pg_index AS x JOIN pg_catalog.pg_class "
           "AS c ON c.oid = x.indexrelid ORDER BY 1", "relname,indisunique,indisprimary,indnatts\n\"k1_x\",true,false,1\n");
    REFUSED("CREATE TABLE k1c (y INT64 REFERENCES k1 (x))", "a FOREIGN KEY to unique index k1_x of table k1");
    uint64_t s0 = db->seq; /* below k2's key */
    RUN("CREATE TABLE c0 (id INT64 PRIMARY KEY, pa INT64)");
    RUN("ALTER TABLE k2 ADD PRIMARY KEY (a)");
    RUN("ALTER TABLE c0 ADD FOREIGN KEY (pa) REFERENCES k2 (a)");
    REFUSED("CREATE TABLE c1 (id INT64 PRIMARY KEY, pb TEXT REFERENCES k2 (b))", "primary key");
    EXPECT("SELECT r.conname, r.contype, i.relname AS ind FROM pg_catalog.pg_constraint AS r LEFT JOIN pg_catalog.pg_class AS i "
           "ON i.oid = r.conindid ORDER BY 1",
           "conname,contype,ind\n\"c0_pa_fkey\",\"f\",\"k2_pkey\"\n\"c0_pkey\",\"p\",\"c0_pkey\"\n\"k2_pkey\",\"p\",\"k2_pkey\"\n");
    EXPECT("SELECT c.relname, x.indisprimary FROM pg_catalog.pg_index AS x JOIN pg_catalog.pg_class AS c ON c.oid = x.indexrelid "
           "ORDER BY 1", "relname,indisprimary\n\"c0_pkey\",true\n\"k1_x\",false\n\"k2_pkey\",true\n");
    char q[300];
    snprintf(q, sizeof q, "SELECT conname, contype, conindid = 0 AS no_index FROM pg_catalog.pg_constraint AS OF %llu ORDER BY 1",
             (unsigned long long)(s0 + 1));
    EXPECT(q, "conname,contype,no_index\n\"c0_pa_fkey\",\"f\",true\n\"c0_pkey\",\"p\",false\n"); /* (s0 + 1: c0's CREATE) */
    snprintf(q, sizeof q, "SELECT COUNT(*) AS n FROM pg_catalog.pg_index AS OF %llu", (unsigned long long)(s0 + 1));
    EXPECT(q, "n\n2\n"); /* (k1_x and c0_pkey: no k2_pkey there) */
    e4_close(db);
}

/* chain13 (the 09:5x review: P3's FK actions 'r' and 'd' in no test): RESTRICT on delete and on update (ON UPDATE takes NO ACTION
 * or RESTRICT alone: t_fk), SET DEFAULT on delete, as
 * PostgreSQL 14 spells them in confdeltype and confupdtype (its catalog's documented letters: a no action, r restrict,
 * c cascade, n set null, d set default); PostgreSQL 14 on the same statements gives these rows (fe/v127/pg-fk-actions.out) */
static void t_e4_pg_fk_actions(void)
{
    SETUP();
    RUN("CREATE TABLE fa (id INT64 PRIMARY KEY, pid INT64 DEFAULT 1 REFERENCES p (id) ON DELETE RESTRICT ON UPDATE RESTRICT)");
    RUN("CREATE TABLE fb (id INT64 PRIMARY KEY, pid INT64 DEFAULT 1 REFERENCES p (id) ON DELETE SET DEFAULT)");
    EXPECT("SELECT conname, confupdtype, confdeltype FROM pg_catalog.pg_constraint WHERE contype = 'f' AND conname LIKE 'f%' "
           "ORDER BY conname",
           "conname,confupdtype,confdeltype\n\"fa_pid_fkey\",\"r\",\"r\"\n\"fb_pid_fkey\",\"a\",\"d\"\n");
    e4_close(db);
}

/* P3 (the coordinator's 00:5x): a bare pg_index or pg_constraint names the user's table where one exists (as main's bare
 * pg_indexes and pg_class do: FROM reads a catalog view by its qualified name alone), on a format-1 copy: tables of those
 * names made, a view over each, their answers on the live handle, after a CHECKPOINT and a snapshot open, and after a full
 * replay (the lake removed), each VERIFY taken; the auditor takes the copy; the catalogs by their qualified names beside
 * them, the two new tables' keys among their rows; ::regclass by PostgreSQL's search path (pg_catalog first: 2610, 2606) */
static int e4_audit(const char *dir)
{
    const char *bin = getenv("IMDB_AUDIT_BIN");
    if (!bin || !*bin) return 0; /* no auditor in this build */
    char cmd[1600];
    snprintf(cmd, sizeof cmd, "'%s' verify '%s' >/dev/null 2>&1", bin, dir);
    return system(cmd) == 0 ? 0 : 1;
}

static void t_e4_pg_names(void)
{
    SETUP();
    RUN("CREATE TABLE pg_index (a INT64 PRIMARY KEY, b TEXT)");
    RUN("CREATE TABLE pg_constraint (a INT64 PRIMARY KEY, b TEXT)");
    RUN("INSERT INTO pg_index VALUES (1, 'x')");
    RUN("INSERT INTO pg_constraint VALUES (2, 'y')");
    RUN("CREATE VIEW vpi AS SELECT a, b FROM pg_index");
    RUN("CREATE VIEW vpc AS SELECT a, b FROM pg_constraint");
    for (int path = 0; path < 3; path++) {
        if (path) { /* 1: a CHECKPOINT, then a snapshot open; 2: the lake removed, a full replay */
            if (path == 1) RUN("CHECKPOINT");
            e4_close(db);
            if (path == 2) rm_lake(g_dir);
            db = open_db(g_dir);
            CHECK(db);
            if (!db) return;
            imdb_session_init(&g_s, db);
        }
        EXPECT("SELECT * FROM pg_index", "a,b\n1,\"x\"\n");
        EXPECT("SELECT * FROM pg_constraint", "a,b\n2,\"y\"\n");
        EXPECT("SELECT * FROM vpi", "a,b\n1,\"x\"\n");
        EXPECT("SELECT * FROM vpc", "a,b\n2,\"y\"\n");
        EXPECT("SELECT COUNT(*) FROM pg_catalog.pg_index", "count\n8\n");      /* e4_setup's six and the two tables' keys */
        EXPECT("SELECT COUNT(*) FROM pg_catalog.pg_constraint", "count\n9\n"); /* its seven and the two keys */
        EXPECT("SELECT r.conname FROM pg_catalog.pg_constraint AS r JOIN pg_catalog.pg_class AS c ON c.oid = r.conrelid WHERE "
               "c.relname LIKE 'pg%' ORDER BY 1", "conname\n\"pg_constraint_pkey\"\n\"pg_index_pkey\"\n");
        EXPECT("SELECT 'pg_index'::regclass AS i, 'pg_constraint'::regclass AS c", "i,c\n2610,2606\n");
        imdb_verify_report vr;
        memset(&vr, 0, sizeof vr);
        imdb_err ve = {0};
        if (imdb_verify(db, &vr, &ve)) test_fail(__FILE__, __LINE__, ve.msg);
    }
    e4_close(db);
    SOFT(e4_audit(g_dir) == 0);
}

/* P3 (the coordinator's 02:5x): pg_constraint against information_schema.table_constraints, and pg_index against pg_indexes,
 * PostgreSQL 14's relation for the same tables (pgref-p3b.out): every pg_constraint row a table_constraints row of its name
 * and kind (p PRIMARY KEY, u UNIQUE, c CHECK, f FOREIGN KEY), table_constraints' NOT NULL CHECKs its only rows beside them; a
 * plain CREATE UNIQUE INDEX in neither; pg_index's indexes pg_indexes' exactly. A format-1 copy (a CREATE TABLE's UNIQUE is
 * a unique index there: in neither constraint catalog, in both index catalogs: the two consistent, PostgreSQL lists it as a
 * UNIQUE constraint in both) and a format-2 one (its UNIQUE constraint in both, as PostgreSQL's; a keyless table with a
 * UNIQUE index: no constraint, its index in both) */
static void e4_relation(int fmt)
{
    const char *dir = test_tmpdir();
    imdb_err e = {0};
    CHECK(imdb_init(dir, false, NULL, &e) == 0);
    imdb_db *db = open_db(dir);
    CHECK(db);
    if (!db) return;
    if (fmt == 2) {
        setenv("IMDB_FORMAT2_TESTS", "1", 1);
        int rc = imdb_upgrade(db, 2, &e);
        unsetenv("IMDB_FORMAT2_TESTS");
        CHECK(rc == 0);
    }
    imdb_session_init(&g_s, db);
    RUN("CREATE TABLE r1 (id INT64 PRIMARY KEY, u TEXT UNIQUE, w TEXT, n INT64 NOT NULL CHECK (n > 0))");
    RUN("CREATE UNIQUE INDEX r1_w ON r1 (w)");
    RUN("CREATE TABLE r2 (id INT64 PRIMARY KEY, pid INT64 REFERENCES r1 (id))");
    if (fmt == 2) {
        RUN("CREATE TABLE k3 (x INT64, y TEXT)");
        RUN("CREATE UNIQUE INDEX k3_x ON k3 (x)");
    }
    /* a FOREIGN KEY whose target is r1's UNIQUE column, not its key: refused (PostgreSQL takes it, conindid r1_u_key: pgref-p3c) */
    SOFT(run_in(&g_s, "CREATE TABLE r3 (id INT64 PRIMARY KEY, ru TEXT REFERENCES r1 (u))") != 0);
    const char *cons = fmt == 2 ? "conname,contype\n\"r1_n_check\",\"c\"\n\"r1_pkey\",\"p\"\n\"r1_u_key\",\"u\"\n\"r2_pid_fkey\",\"f\"\n"
                                  "\"r2_pkey\",\"p\"\n"
                                : "conname,contype\n\"r1_n_check\",\"c\"\n\"r1_pkey\",\"p\"\n\"r2_pid_fkey\",\"f\"\n\"r2_pkey\",\"p\"\n";
    EXPECT("SELECT conname, contype FROM pg_catalog.pg_constraint ORDER BY 1", cons);
    const char *tcs = fmt == 2 ? "constraint_name,constraint_type\n\"r1_n_check\",\"CHECK\"\n\"r1_pkey\",\"PRIMARY KEY\"\n"
                                 "\"r1_u_key\",\"UNIQUE\"\n\"r2_pid_fkey\",\"FOREIGN KEY\"\n\"r2_pkey\",\"PRIMARY KEY\"\n"
                               : "constraint_name,constraint_type\n\"r1_n_check\",\"CHECK\"\n\"r1_pkey\",\"PRIMARY KEY\"\n"
                                 "\"r2_pid_fkey\",\"FOREIGN KEY\"\n\"r2_pkey\",\"PRIMARY KEY\"\n";
    EXPECT("SELECT constraint_name, constraint_type FROM information_schema.table_constraints WHERE constraint_name NOT LIKE "
           "'%_not_null' ORDER BY 1", tcs);
    /* the relation as queries: no pg_constraint row without its table_constraints row of that name and kind, and no
     * table_constraints row but a NOT NULL without its pg_constraint row */
    EXPECT("SELECT COUNT(*) AS n FROM pg_catalog.pg_constraint AS c LEFT JOIN information_schema.table_constraints AS t ON "
           "t.constraint_name = c.conname AND t.constraint_type = CASE c.contype WHEN 'p' THEN 'PRIMARY KEY' WHEN 'u' THEN "
           "'UNIQUE' WHEN 'c' THEN 'CHECK' ELSE 'FOREIGN KEY' END WHERE t.constraint_name IS NULL", "n\n0\n");
    EXPECT("SELECT COUNT(*) AS n FROM information_schema.table_constraints AS t LEFT JOIN pg_catalog.pg_constraint AS c ON "
           "c.conname = t.constraint_name WHERE c.conname IS NULL AND t.constraint_name NOT LIKE '%_not_null'", "n\n0\n");
    EXPECT("SELECT COUNT(*) AS n FROM information_schema.table_constraints WHERE constraint_name LIKE '%_not_null'", "n\n3\n");
    const char *idx = fmt == 2 ? "relname\n\"k3_x\"\n\"r1_pkey\"\n\"r1_u_key\"\n\"r1_w\"\n\"r2_pkey\"\n"
                               : "relname\n\"r1_pkey\"\n\"r1_u_key\"\n\"r1_w\"\n\"r2_pkey\"\n";
    EXPECT("SELECT i.relname FROM pg_catalog.pg_index AS x JOIN pg_catalog.pg_class AS i ON i.oid = x.indexrelid ORDER BY 1", idx);
    const char *idx2 = fmt == 2 ? "indexname\n\"k3_x\"\n\"r1_pkey\"\n\"r1_u_key\"\n\"r1_w\"\n\"r2_pkey\"\n"
                                : "indexname\n\"r1_pkey\"\n\"r1_u_key\"\n\"r1_w\"\n\"r2_pkey\"\n";
    EXPECT("SELECT indexname FROM pg_catalog.pg_indexes ORDER BY 1", idx2);
    /* the plain unique index: unique in pg_index, no constraint row (PostgreSQL's r1_w, k3_x) */
    EXPECT("SELECT x.indisunique, x.indisprimary, (SELECT COUNT(*) FROM pg_catalog.pg_constraint AS c WHERE c.conindid = "
           "x.indexrelid) AS cons FROM pg_catalog.pg_index AS x JOIN pg_catalog.pg_class AS i ON i.oid = x.indexrelid WHERE "
           "i.relname = 'r1_w'", "indisunique,indisprimary,cons\ntrue,false,0\n");
    e4_close(db);
}
static void t_e4_pg_relation(void) { e4_relation(1); }
static void t_e4_pg_relation_f2(void) { e4_relation(2); }

/* D42 #6 (arrays slice A2, A3): pg_am's rows (heap and btree, PostgreSQL 14's OIDs, handlers and types) and pg_class's
 * relam, relpages and reltuples over e4_setup's catalog, as PostgreSQL 14.24 shows relations just made and never analyzed
 * (.work/scratch/arrays/pg14.out: a table heap's, 0 pages, -1 tuples; an index btree's, 1 page, 0 tuples; a view none, 0,
 * -1; a sequence none, 1, 1); pgjdbc's getIndexInfo join (pg_class to pg_am by relam); their bootstrap OIDs by ::regclass;
 * neither pg_am nor pg_settings dooms a SERIALIZABLE transaction past DDL (neither reads the catalog's shapes), pg_class
 * still does; never in a view */
static void t_e4_pg_am_class(void)
{
    SETUP();
    EXPECT("SELECT oid, amname, amhandler, amtype FROM pg_catalog.pg_am",
           "oid,amname,amhandler,amtype\n2,\"heap\",\"heap_tableam_handler\",\"t\"\n403,\"btree\",\"bthandler\",\"i\"\n");
    EXPECT("SELECT c.relname, c.relkind, c.relam, c.relpages, c.reltuples, a.amname FROM pg_catalog.pg_class AS c LEFT JOIN "
           "pg_catalog.pg_am AS a ON a.oid = c.relam ORDER BY c.relname",
           "relname,relkind,relam,relpages,reltuples,amname\n"
           "\"c\",\"r\",2,0,-1,\"heap\"\n\"c_i_seq\",\"S\",0,1,1,\n\"c_pkey\",\"i\",403,1,0,\"btree\"\n"
           "\"k\",\"r\",2,0,-1,\"heap\"\n\"k_pkey\",\"i\",403,1,0,\"btree\"\n\"n\",\"r\",2,0,-1,\"heap\"\n"
           "\"n_pkey\",\"i\",403,1,0,\"btree\"\n\"p\",\"r\",2,0,-1,\"heap\"\n\"p_d\",\"i\",403,1,0,\"btree\"\n"
           "\"p_n\",\"i\",403,1,0,\"btree\"\n\"p_pkey\",\"i\",403,1,0,\"btree\"\n\"sq\",\"S\",0,1,1,\n\"v\",\"v\",0,0,-1,\n");
    EXPECT("SELECT ci.relname, am.amname FROM pg_catalog.pg_class ci JOIN pg_catalog.pg_am am ON (ci.relam = am.oid) WHERE "
           "ci.relkind = 'i' AND ci.relname LIKE 'p%' ORDER BY 1",
           "relname,amname\n\"p_d\",\"btree\"\n\"p_n\",\"btree\"\n\"p_pkey\",\"btree\"\n");
    EXPECT("SELECT 'pg_am'::regclass AS a, 'pg_catalog.pg_depend'::regclass AS d", "a,d\n2601,2608\n");
    REFUSED("SELECT 'pg_catalog.pg_settings'::regclass", "::regclass of the catalog view pg_catalog.pg_settings");
    REFUSED("CREATE VIEW va AS SELECT amname FROM pg_catalog.pg_am", "a view cannot read the catalog view pg_catalog.pg_am");
    REFUSED("CREATE VIEW vs AS SELECT name FROM pg_catalog.pg_settings", "a view cannot read the catalog view pg_catalog.pg_settings");
    REFUSED("DELETE FROM pg_catalog.pg_am", "is a catalog view: it is read only");
    imdb_session b;
    imdb_session_init(&b, db);
    RUN("BEGIN ISOLATION LEVEL SERIALIZABLE");
    EXPECT("SELECT COUNT(*) FROM pg_catalog.pg_am", "count\n2\n");
    if (run_in(&b, "CREATE TABLE late (id INT64 PRIMARY KEY)")) test_fail(__FILE__, __LINE__, g_e.msg);
    EXPECT("SELECT COUNT(*) FROM pg_catalog.pg_am", "count\n2\n");
    EXPECT("SELECT setting FROM pg_catalog.pg_settings WHERE name = 'max_index_keys'", "setting\n\"8\"\n");
    REFUSED("SELECT COUNT(*) FROM pg_catalog.pg_class", "the catalog changed after this SERIALIZABLE");
    RUN("ROLLBACK");
    imdb_session_close(&b);
    e4_close(db);
}

/* D42 #6 (arrays slice A1): pg_settings, the rows pgjdbc reads (its getImportedKeys' max_index_keys, its
 * getDefaultTransactionIsolation's default_transaction_isolation), PostgreSQL 14's columns but enumvals, each value SHOW's
 * (max_index_keys imagedb's 8: the most columns an index of its holds, a key's; PostgreSQL's 32 its build's), the isolation
 * the session's (SET moves it and its source; RESET puts back its reset_val, the session's start; imagedb's built-in value
 * snapshot isolation's "repeatable read"); max_index_keys read only; everyone's; AS OF the session's now */
static void t_e4_pg_settings(void)
{
    SETUP();
    EXPECT("SELECT setting FROM pg_catalog.pg_settings WHERE name='max_index_keys'", "setting\n\"8\"\n"); /* pgjdbc's text */
    EXPECT("SHOW max_index_keys", "max_index_keys\n\"8\"\n");
    EXPECT("SELECT * FROM pg_catalog.pg_settings",
           "name,setting,unit,category,short_desc,extra_desc,context,vartype,source,min_val,max_val,boot_val,reset_val,"
           "sourcefile,sourceline,pending_restart\n"
           "\"default_transaction_isolation\",\"repeatable read\",,\"Client Connection Defaults / Statement Behavior\","
           "\"Sets the transaction isolation level of each new transaction.\",,\"user\",\"enum\",\"default\",,,"
           "\"repeatable read\",\"repeatable read\",,,false\n"
           "\"max_index_keys\",\"8\",,\"Preset Options\",\"Shows the maximum number of index keys.\",,\"internal\",\"integer\","
           "\"default\",\"8\",\"8\",\"8\",\"8\",,,false\n");
    RUN("SET default_transaction_isolation = 'serializable'");
    EXPECT("SELECT setting, source, reset_val FROM pg_catalog.pg_settings WHERE name='default_transaction_isolation'",
           "setting,source,reset_val\n\"serializable\",\"session\",\"repeatable read\"\n");
    EXPECT("SHOW default_transaction_isolation", "default_transaction_isolation\n\"serializable\"\n");
    RUN("RESET default_transaction_isolation");
    EXPECT("SELECT setting, source FROM pg_catalog.pg_settings WHERE name='default_transaction_isolation'",
           "setting,source\n\"repeatable read\",\"default\"\n");
    REFUSED("SET max_index_keys = 9", "parameter \"max_index_keys\" cannot be changed");
    REFUSED("RESET max_index_keys", "parameter \"max_index_keys\" cannot be changed");
    char q[300];
    snprintf(q, sizeof q, "SELECT COUNT(*) FROM pg_catalog.pg_settings AS OF %llu", (unsigned long long)g_before);
    EXPECT(q, "count\n2\n");
    EXPECT("SELECT COUNT(*) FROM pg_catalog.pg_settings WHERE name = 'statement_timeout'", "count\n0\n"); /* (a later step) */
    {
        RUN("CREATE ROLE r_set");
        imdb_session r;
        imdb_session_init(&r, db);
        r.enforce = true;
        r.role = imdb_role_by_name(db, "r_set")->id;
        EXPECT_IN(&r, "SELECT name FROM pg_catalog.pg_settings ORDER BY name",
                  "name\n\"default_transaction_isolation\"\n\"max_index_keys\"\n");
        imdb_session_close(&r);
    }
    e4_close(db);
}

/* D42 #6 (arrays slice A5): pg_get_indexdef(oid) and (oid, column, pretty), PostgreSQL 14.24's answers on the same shapes
 * (.work/scratch/arrays/pg14.out, pg14c.out, pg14d.out): column 0 the definition (pg_indexes' indexdef, row for row: one
 * speller), column k the k-th key column's name, past the columns or below 0 ''; pretty drops public. while the session's
 * search_path holds public; an OID of no index (a table's, a view's, none) NULL; a keyword's name quoted (quote_identifier),
 * in pg_indexes too; AS OF a dropped table's index; the 2-argument form 42883; never in a stored text; under SERIALIZABLE
 * the catalog views' rule */
static void t_e4_pg_indexdef(void)
{
    SETUP();
    EXPECT("SELECT c.relname, pg_get_indexdef(c.oid) AS d FROM pg_catalog.pg_class AS c WHERE c.relkind = 'i' ORDER BY 1",
           "relname,d\n"
           "\"c_pkey\",\"CREATE UNIQUE INDEX c_pkey ON public.c USING btree (id)\"\n"
           "\"k_pkey\",\"CREATE UNIQUE INDEX k_pkey ON public.k USING btree (b, a)\"\n"
           "\"n_pkey\",\"CREATE UNIQUE INDEX n_pkey ON public.n USING btree (id)\"\n"
           "\"p_d\",\"CREATE INDEX p_d ON public.p USING btree (d)\"\n"
           "\"p_n\",\"CREATE UNIQUE INDEX p_n ON public.p USING btree (n)\"\n"
           "\"p_pkey\",\"CREATE UNIQUE INDEX p_pkey ON public.p USING btree (id)\"\n");
    EXPECT("SELECT COUNT(*) AS n, COUNT(*) FILTER (WHERE pg_get_indexdef(c.oid) = x.indexdef) AS same FROM "
           "pg_catalog.pg_indexes AS x JOIN pg_catalog.pg_class AS c ON c.relname = x.indexname",
           "n,same\n6,6\n");
    EXPECT("SELECT g.n, pg_get_indexdef(c.oid, g.n, false) AS f, pg_get_indexdef(c.oid, g.n, true) AS t FROM "
           "pg_catalog.pg_class AS c, generate_series(-1, 3) AS g(n) WHERE c.relname = 'k_pkey' ORDER BY g.n",
           "n,f,t\n-1,\"\",\"\"\n"
           "0,\"CREATE UNIQUE INDEX k_pkey ON public.k USING btree (b, a)\",\"CREATE UNIQUE INDEX k_pkey ON k USING btree (b, a)\"\n"
           "1,\"b\",\"b\"\n2,\"a\",\"a\"\n3,\"\",\"\"\n");
    EXPECT("SELECT pg_get_indexdef(c.oid) IS NULL AS t, pg_get_indexdef(c.oid, 1, false) IS NULL AS t3 FROM pg_catalog.pg_class "
           "AS c WHERE c.relname IN ('p', 'v', 'sq') ORDER BY c.relname",
           "t,t3\ntrue,true\ntrue,true\ntrue,true\n");
    EXPECT("SELECT pg_get_indexdef(0) IS NULL AS a, pg_get_indexdef(999999) IS NULL AS b, pg_get_indexdef(-5) IS NULL AS c, "
           "pg_get_indexdef(CAST(NULL AS INT64)) IS NULL AS d, pg_get_indexdef(16384 + 31) IS NULL AS e",
           "a,b,c,d,e\ntrue,true,true,true,true\n");
    EXPECT("SELECT pg_get_indexdef('p_pkey'::regclass, 1, false) AS a, pg_catalog.pg_get_indexdef('k_pkey'::regclass, 2, true) AS b",
           "a,b\n\"id\",\"a\"\n");
    REFUSED("SELECT pg_get_indexdef('p_pkey'::regclass, 1, 'false')", "takes an INT64"); /* (PostgreSQL's unknown literal: a
                                                                                          * BOOL; imagedb converts no value) */
    EXPECT("SELECT pg_get_indexdef('p_n'::regclass, 1, false)", "pg_get_indexdef\n\"n\"\n"); /* PostgreSQL's column name */
    RUN("SET search_path = pg_catalog"); /* pretty qualifies a relation the path does not find (PostgreSQL's) */
    EXPECT("SELECT pg_get_indexdef('public.p_pkey'::regclass, 0, true) AS t", "t\n\"CREATE UNIQUE INDEX p_pkey ON public.p USING btree (id)\"\n");
    RUN("RESET search_path");
    EXPECT("SELECT pg_get_indexdef('p_pkey'::regclass, 0, true) AS t", "t\n\"CREATE UNIQUE INDEX p_pkey ON p USING btree (id)\"\n");
    char q[400];
    snprintf(q, sizeof q, "SELECT pg_get_indexdef(oid) AS d FROM pg_catalog.pg_class AS OF %llu WHERE relname = 'gone_x'",
             (unsigned long long)g_before);
    EXPECT(q, "d\n\"CREATE INDEX gone_x ON public.gone USING btree (x)\"\n");
    /* a keyword's name quoted as quote_identifier quotes it (pg14d.out: "time", "position", "user"; value is unreserved) */
    RUN("CREATE TABLE kw (id INT64 PRIMARY KEY, position INT64, user INT64, value INT64)");
    RUN("CREATE INDEX time ON kw (position, user, value)");
    EXPECT("SELECT indexdef FROM pg_catalog.pg_indexes WHERE tablename = 'kw' ORDER BY indexname",
           "indexdef\n\"CREATE UNIQUE INDEX kw_pkey ON public.kw USING btree (id)\"\n"
           "\"CREATE INDEX \"\"time\"\" ON public.kw USING btree (\"\"position\"\", \"\"user\"\", value)\"\n");
    EXPECT("SELECT pg_get_indexdef(c.oid) = x.indexdef AS same, trim(both '\"' from pg_get_indexdef(c.oid, 2, false)) AS c2 FROM "
           "pg_catalog.pg_class AS c JOIN pg_catalog.pg_indexes AS x ON x.indexname = c.relname WHERE c.relname = 'time'",
           "same,c2\ntrue,\"user\"\n");
    REFUSED("SELECT pg_get_indexdef(16385, 1)", "function pg_get_indexdef of 2 arguments does not exist");
    REFUSED("SELECT pg_get_indexdef('x')", "function pg_get_indexdef takes an INT64");
    REFUSED("SELECT pg_get_indexdef(16385, 1, 1)", "function pg_get_indexdef takes an INT64");
    REFUSED("SELECT pg_get_indexdef()", "PG_GET_INDEXDEF takes 1 to 3 arguments");
    REFUSED("CREATE VIEW vx AS SELECT pg_get_indexdef(1) AS d", "a view's query holds no pg_get_indexdef(...) call");
    REFUSED("ALTER TABLE p ADD CONSTRAINT p_cx CHECK (pg_get_indexdef(id) IS NULL)",
            "a CHECK's or a generated column's text holds no pg_get_indexdef(...) call");
    CHECK(!imdb_view_by_name(db, "vx"));
    {
        imdb_session b;
        imdb_session_init(&b, db);
        RUN("BEGIN ISOLATION LEVEL SERIALIZABLE");
        EXPECT("SELECT pg_get_indexdef('p_d'::regclass) AS d", "d\n\"CREATE INDEX p_d ON public.p USING btree (d)\"\n");
        if (run_in(&b, "CREATE TABLE late2 (id INT64 PRIMARY KEY)")) test_fail(__FILE__, __LINE__, g_e.msg);
        REFUSED("SELECT pg_get_indexdef(16385)", "the catalog changed after this SERIALIZABLE transaction's snapshot");
        RUN("ROLLBACK");
        imdb_session_close(&b);
    }
    e4_close(db);
}

/* D42 #6 (arrays): pgjdbc 42.7.5's four metadata texts as it sends them to a server of version 14 (its
 * PgDatabaseMetaData: getPrimaryKeys, getIndexInfo, getImportedKeys, getExportedKeys on Meta130's par and chi;
 * .work/scratch/arrays/pg14e.sql holds them and PostgreSQL 14's rows): every piece that needs no array answers (its
 * max_index_keys and isolation queries, getIndexInfo's columns but its two arrays), and each text now stops where an array
 * stands, by name (QUESTIONS.md B: _pg_expandarray, a subscript); when B lands these become PostgreSQL's rows */
static const char k_jdbc_pk[] =
    "SELECT        result.TABLE_CAT AS \"TABLE_CAT\",        result.TABLE_SCHEM AS \"TABLE_SCHEM\",        result.TABLE_NAME AS "
    "\"TABLE_NAME\",        result.COLUMN_NAME AS \"COLUMN_NAME\",        result.KEY_SEQ AS \"KEY_SEQ\",        result.PK_NAME AS "
    "\"PK_NAME\"FROM      (SELECT current_database() AS TABLE_CAT, n.nspname AS TABLE_SCHEM,   ct.relname AS TABLE_NAME, "
    "a.attname AS COLUMN_NAME,   (information_schema._pg_expandarray(i.indkey)).n AS KEY_SEQ, ci.relname AS PK_NAME,   "
    "information_schema._pg_expandarray(i.indkey) AS KEYS, a.attnum AS A_ATTNUM, i.indnkeyatts as KEY_COUNT FROM "
    "pg_catalog.pg_class ct   JOIN pg_catalog.pg_attribute a ON (ct.oid = a.attrelid)   JOIN pg_catalog.pg_namespace n ON "
    "(ct.relnamespace = n.oid)   JOIN pg_catalog.pg_index i ON ( a.attrelid = i.indrelid)   JOIN pg_catalog.pg_class ci ON "
    "(ci.oid = i.indexrelid) WHERE true  AND n.nspname = 'public' AND ct.relname = 'par' AND i.indisprimary  ) result where  "
    "result.A_ATTNUM = (result.KEYS).x  AND result.KEY_SEQ <= KEY_COUNT  ORDER BY result.table_name, result.pk_name, "
    "result.key_seq";
static const char k_jdbc_ii[] =
    "SELECT     tmp.TABLE_CAT AS \"TABLE_CAT\",     tmp.TABLE_SCHEM AS \"TABLE_SCHEM\",     tmp.TABLE_NAME AS \"TABLE_NAME\",     "
    "tmp.NON_UNIQUE AS \"NON_UNIQUE\",     tmp.INDEX_QUALIFIER AS \"INDEX_QUALIFIER\",     tmp.INDEX_NAME AS \"INDEX_NAME\",     "
    "tmp.TYPE AS \"TYPE\",     tmp.ORDINAL_POSITION AS \"ORDINAL_POSITION\",     trim(both '\"' from "
    "pg_catalog.pg_get_indexdef(tmp.CI_OID, tmp.ORDINAL_POSITION, false)) AS \"COLUMN_NAME\",   CASE tmp.AM_NAME     WHEN "
    "'btree' THEN CASE tmp.I_INDOPTION[tmp.ORDINAL_POSITION - 1] & 1::smallint       WHEN 1 THEN 'D'       ELSE 'A'     END     "
    "ELSE NULL   END AS \"ASC_OR_DESC\",     tmp.CARDINALITY AS \"CARDINALITY\",     tmp.PAGES AS \"PAGES\",     "
    "tmp.FILTER_CONDITION AS \"FILTER_CONDITION\"FROM (SELECT current_database() AS TABLE_CAT,  n.nspname AS TABLE_SCHEM,   "
    "ct.relname AS TABLE_NAME, NOT i.indisunique AS NON_UNIQUE,   NULL AS INDEX_QUALIFIER, ci.relname AS INDEX_NAME,   CASE "
    "i.indisclustered     WHEN true THEN 1    ELSE CASE am.amname       WHEN 'hash' THEN 2      ELSE 3    END   END AS TYPE,   "
    "(information_schema._pg_expandarray(i.indkey)).n AS ORDINAL_POSITION,   ci.reltuples AS CARDINALITY,   ci.relpages AS "
    "PAGES,   pg_catalog.pg_get_expr(i.indpred, i.indrelid) AS FILTER_CONDITION,   ci.oid AS CI_OID,   i.indoption AS "
    "I_INDOPTION,   am.amname AS AM_NAME FROM pg_catalog.pg_class ct   JOIN pg_catalog.pg_namespace n ON (ct.relnamespace = "
    "n.oid)   JOIN pg_catalog.pg_index i ON (ct.oid = i.indrelid)   JOIN pg_catalog.pg_class ci ON (ci.oid = i.indexrelid)   "
    "JOIN pg_catalog.pg_am am ON (ci.relam = am.oid) WHERE true  AND n.nspname = 'public' AND ct.relname = 'par') AS tmp ORDER "
    "BY \"NON_UNIQUE\", \"TYPE\", \"INDEX_NAME\", \"ORDINAL_POSITION\" ";
#define K_JDBC_FK_HEAD                                                                                                    \
    "SELECT current_database() AS \"PKTABLE_CAT\", pkn.nspname AS \"PKTABLE_SCHEM\", pkc.relname AS \"PKTABLE_NAME\", "        \
    "pka.attname AS \"PKCOLUMN_NAME\", current_database() AS \"FKTABLE_CAT\", fkn.nspname AS \"FKTABLE_SCHEM\", fkc.relname "   \
    "AS \"FKTABLE_NAME\", fka.attname AS \"FKCOLUMN_NAME\", pos.n AS \"KEY_SEQ\", CASE con.confupdtype  WHEN 'c' THEN 0 WHEN "    \
    "'n' THEN 2 WHEN 'd' THEN 4 WHEN 'r' THEN 1 WHEN 'p' THEN 1 WHEN 'a' THEN 3 ELSE NULL END AS \"UPDATE_RULE\", CASE "        \
    "con.confdeltype  WHEN 'c' THEN 0 WHEN 'n' THEN 2 WHEN 'd' THEN 4 WHEN 'r' THEN 1 WHEN 'p' THEN 1 WHEN 'a' THEN 3 ELSE NULL " \
    "END AS \"DELETE_RULE\", con.conname AS \"FK_NAME\", pkic.relname AS \"PK_NAME\", CASE  WHEN con.condeferrable AND "          \
    "con.condeferred THEN 5 WHEN con.condeferrable THEN 6 ELSE 7 END AS \"DEFERRABILITY\"  FROM  pg_catalog.pg_namespace pkn, "   \
    "pg_catalog.pg_class pkc, pg_catalog.pg_attribute pka,  pg_catalog.pg_namespace fkn, pg_catalog.pg_class fkc, "              \
    "pg_catalog.pg_attribute fka,  pg_catalog.pg_constraint con,  pg_catalog.generate_series(1, 8) pos(n),  pg_catalog.pg_class " \
    "pkic WHERE pkn.oid = pkc.relnamespace AND pkc.oid = pka.attrelid AND pka.attnum = con.confkey[pos.n] AND con.confrelid = "  \
    "pkc.oid  AND fkn.oid = fkc.relnamespace AND fkc.oid = fka.attrelid AND fka.attnum = con.conkey[pos.n] AND con.conrelid = "  \
    "fkc.oid  AND con.contype = 'f' AND (pkic.relkind = 'i' OR pkic.relkind = 'I') AND pkic.oid = con.conindid "
static const char k_jdbc_imp[] = K_JDBC_FK_HEAD " AND fkn.nspname = 'public' AND fkc.relname = 'chi' ORDER BY "
                                 "pkn.nspname,pkc.relname, con.conname,pos.n";
static const char k_jdbc_exp[] = K_JDBC_FK_HEAD " AND pkn.nspname = 'public' AND pkc.relname = 'par' ORDER BY "
                                 "fkn.nspname,fkc.relname,con.conname,pos.n";

static void t_e4_pgjdbc_meta(void)
{
    const char *dir = test_tmpdir();
    imdb_err e = {0};
    CHECK(imdb_init(dir, false, NULL, &e) == 0);
    imdb_db *db = open_db(dir);
    CHECK(db);
    if (!db) return;
    imdb_session_init(&g_s, db);
    RUN("CREATE TABLE par (id INT64 PRIMARY KEY, u TEXT NOT NULL)");
    RUN("CREATE UNIQUE INDEX par_u ON par (u)");
    RUN("CREATE TABLE chi (id INT64 PRIMARY KEY, p INT64 REFERENCES par (id))");
    RUN("CREATE INDEX chi_p ON chi (p)");
    EXPECT("SELECT setting FROM pg_catalog.pg_settings WHERE name='max_index_keys'", "setting\n\"8\"\n");
    EXPECT("SELECT setting FROM pg_catalog.pg_settings WHERE name='default_transaction_isolation'",
           "setting\n\"repeatable read\"\n");
    /* getIndexInfo's inner SELECT but its two arrays (ORDINAL_POSITION 1: each index here holds one column), with the outer
     * trim(both '"' from pg_get_indexdef(...)): PostgreSQL 14's rows for par (pg14e.out: par_pkey id, par_u u; type 3,
     * cardinality 0, pages 1, no filter) */
    EXPECT("SELECT ci.relname AS index_name, NOT i.indisunique AS non_unique, NULL AS index_qualifier, CASE i.indisclustered "
           "WHEN true THEN 1 ELSE CASE am.amname WHEN 'hash' THEN 2 ELSE 3 END END AS type, ci.reltuples AS cardinality, "
           "ci.relpages AS pages, pg_catalog.pg_get_expr(i.indpred, i.indrelid) AS filter_condition, trim(both '\"' from "
           "pg_catalog.pg_get_indexdef(ci.oid, 1, false)) AS column_name, am.amname AS am_name FROM pg_catalog.pg_class ct "
           "JOIN pg_catalog.pg_namespace n ON (ct.relnamespace = n.oid) JOIN pg_catalog.pg_index i ON (ct.oid = i.indrelid) "
           "JOIN pg_catalog.pg_class ci ON (ci.oid = i.indexrelid) JOIN pg_catalog.pg_am am ON (ci.relam = am.oid) WHERE true "
           "AND n.nspname = 'public' AND ct.relname = 'par' ORDER BY 2, 4, 1",
           "index_name,non_unique,index_qualifier,type,cardinality,pages,filter_condition,column_name,am_name\n"
           "\"par_pkey\",false,,3,0,1,,\"id\",\"btree\"\n\"par_u\",false,,3,0,1,,\"u\",\"btree\"\n");
    /* catalog arrays, stage 1: getImportedKeys and getExportedKeys answer, PostgreSQL 14's row (pg14e.out) but its
     * current_database() (imagedb's one database: imagedb); getPrimaryKeys and getIndexInfo stop at _pg_expandarray (stage
     * 2, waiting: design B (c)); a text's own message never copied (each is longer than REFUSED's buffer) */
    static const char fk_row[] =
        "PKTABLE_CAT,PKTABLE_SCHEM,PKTABLE_NAME,PKCOLUMN_NAME,FKTABLE_CAT,FKTABLE_SCHEM,FKTABLE_NAME,FKCOLUMN_NAME,KEY_SEQ,"
        "UPDATE_RULE,DELETE_RULE,FK_NAME,PK_NAME,DEFERRABILITY\n"
        "\"imagedb\",\"public\",\"par\",\"id\",\"imagedb\",\"public\",\"chi\",\"p\",1,3,3,\"chi_p_fkey\",\"par_pkey\",7\n";
    for (int k = 0; k < 2; k++) {
        const char *got = csv(k ? k_jdbc_exp : k_jdbc_imp);
        if (strcmp(got, fk_row)) {
            char m[1400];
            snprintf(m, sizeof m, "pgjdbc %s: want PostgreSQL's row, got: %.900s", k ? "getExportedKeys" : "getImportedKeys", got);
            test_fail(__FILE__, __LINE__, m);
        }
    }
    static const struct {
        const char *sql, *part;
    } stops[] = {{k_jdbc_pk, "function information_schema._pg_expandarray does not exist"},
                 {k_jdbc_ii, "function information_schema._pg_expandarray does not exist"}};
    for (size_t i = 0; i < sizeof stops / sizeof *stops; i++) {
        const char *got = csv(stops[i].sql);
        if (strncmp(got, "ERR ", 4) || !strstr(got, stops[i].part)) {
            char m[900];
            snprintf(m, sizeof m, "pgjdbc text %zu: want an error naming '%s', got: %.600s", i, stops[i].part, got);
            test_fail(__FILE__, __LINE__, m);
        }
    }
    e4_close(db);
}

/* D42 #6 (arrays slice A; the coordinator's 17:3x): an enforced role holding nothing (no grant, no superuser) reads
 * pg_settings, pg_am and SHOW max_index_keys, everyone's as PostgreSQL's catalog is (pg_constraint's rule, r_pgc), with
 * the answers a superuser's session gets */
static void t_e4_pg_role_a(void)
{
    SETUP();
    RUN("CREATE ROLE r_none");
    imdb_session r;
    imdb_session_init(&r, db);
    r.enforce = true;
    r.role = imdb_role_by_name(db, "r_none")->id;
    EXPECT_IN(&r, "SELECT name, setting, source FROM pg_catalog.pg_settings ORDER BY name",
              "name,setting,source\n\"default_transaction_isolation\",\"repeatable read\",\"default\"\n"
              "\"max_index_keys\",\"8\",\"default\"\n");
    EXPECT_IN(&r, "SELECT setting FROM pg_catalog.pg_settings WHERE name='max_index_keys'", "setting\n\"8\"\n");
    EXPECT_IN(&r, "SELECT oid, amname, amtype FROM pg_catalog.pg_am", "oid,amname,amtype\n2,\"heap\",\"t\"\n403,\"btree\",\"i\"\n");
    EXPECT_IN(&r, "SHOW max_index_keys", "max_index_keys\n\"8\"\n");
    REFUSED_IN(&r, "SET max_index_keys = 9", ""); /* (refused: a name no role may set, and read only) */
    imdb_session_close(&r);
    e4_close(db);
}

/* D42 #6 (catalog arrays, stage 1; BRIEF-ARRAYS-2): pg_index's indkey and indoption (int2vector, lower bound 0) and
 * pg_constraint's conkey and confkey (smallint[], lower bound 1) over e4_setup's catalog, read by subscripts, as PostgreSQL
 * 14.24 reads them (.work/scratch/arrays/pg14.out, pg14b.out: the same shapes' answers): pg_attribute's attnums in the
 * key's or index's order (k's key (b, a): 2 1), a CHECK's columns ascending, confkey a FOREIGN KEY's alone; NULL outside the
 * bounds, a NULL index NULL, past int4 22003, a TEXT or BOOL index 42804; IS NULL taken; pgjdbc's FOREIGN KEY join by
 * subscripts; SELECT * as P3's (the arrays left out), a named array in no result (refused by name, a derived table's
 * passing one through taken); every other use refused by name (a comparison, ORDER BY, GROUP BY, MIN, CAST, a join's ON,
 * an assignment, a subscript of no array, a second dimension, every stored text); the stored codecs refuse the tag; a
 * format-1 table whose columns are named array, indkey and conkey read and viewed as before */
static const char *first_line(const char *s, char *out, size_t n)
{
    size_t k = 0;
    while (s[k] && s[k] != '\n' && k + 1 < n) out[k] = s[k], k++;
    out[k] = 0;
    return out;
}

static void t_e4_pg_arrays(void)
{
    SETUP();
    EXPECT("SELECT i.relname, x.indkey[0] AS k0, x.indkey[1] AS k1, x.indkey[2] AS k2, x.indkey[-1] AS km, x.indoption[0] AS o0, "
           "x.indoption[1] AS o1 FROM pg_catalog.pg_index AS x JOIN pg_catalog.pg_class AS i ON i.oid = x.indexrelid ORDER BY 1",
           "relname,k0,k1,k2,km,o0,o1\n\"c_pkey\",1,,,,0,\n\"k_pkey\",2,1,,,0,0\n\"n_pkey\",1,,,,0,\n\"p_d\",3,,,,0,\n"
           "\"p_n\",2,,,,0,\n\"p_pkey\",1,,,,0,\n");
    EXPECT("SELECT conname, conkey[0] AS k0, conkey[1] AS k1, conkey[2] AS k2, conkey[3] AS k3, confkey[1] AS f1, confkey IS NULL "
           "AS fnull FROM pg_catalog.pg_constraint ORDER BY conname",
           "conname,k0,k1,k2,k3,f1,fnull\n\"c_pid_fkey\",,2,,,1,false\n\"c_pkey\",,1,,,,true\n\"c_q_fkey\",,3,,,1,false\n"
           "\"d_pos\",,3,,,,true\n\"k_pkey\",,2,1,,,true\n\"n_pkey\",,1,,,,true\n\"p_pkey\",,1,,,,true\n");
    EXPECT("SELECT (conkey)[1] AS p, conkey [ 2 ] AS s, conkey[CAST(NULL AS INT64)] IS NULL AS n, conkey[1 + 1] AS e FROM "
           "pg_catalog.pg_constraint WHERE conname = 'k_pkey'", "p,s,n,e\n2,1,true,1\n");
    EXPECT("SELECT COUNT(conkey) AS ck, COUNT(confkey) AS cf FROM pg_catalog.pg_constraint", "ck,cf\n7,2\n");
    EXPECT("SELECT conkey[1] FROM pg_catalog.pg_constraint WHERE conname = 'k_pkey'", "conkey\n2\n"); /* PostgreSQL's name */
    EXPECT("SELECT COUNT(*) FROM pg_catalog.pg_constraint WHERE confkey IS NULL", "count\n5\n");
    /* pgjdbc's getImportedKeys' join: each FOREIGN KEY column's pair by con.confkey[pos.n] and con.conkey[pos.n] */
    EXPECT("SELECT con.conname, pka.attname AS pcol, fka.attname AS fcol, pos.n FROM pg_catalog.pg_constraint con, "
           "generate_series(1, 8) pos(n), pg_catalog.pg_attribute pka, pg_catalog.pg_attribute fka WHERE con.contype = 'f' AND "
           "pka.attrelid = con.confrelid AND pka.attnum = con.confkey[pos.n] AND fka.attrelid = con.conrelid AND fka.attnum = "
           "con.conkey[pos.n] ORDER BY 1, 4",
           "conname,pcol,fcol,n\n\"c_pid_fkey\",\"id\",\"pid\",1\n\"c_q_fkey\",\"id\",\"q\",1\n");
    /* a derived table passes an array through; its element read outside */
    EXPECT("SELECT s.k[1] AS e1, s.k[2] AS e2 FROM (SELECT conkey AS k FROM pg_catalog.pg_constraint WHERE conname = 'k_pkey') "
           "AS s", "e1,e2\n2,1\n");
    /* SELECT * as P3's: the arrays left out (res_arrays), the rest in their places */
    char h[600];
    CHECK(!strcmp(first_line(csv("SELECT * FROM pg_catalog.pg_constraint"), h, sizeof h),
                  "oid,conname,connamespace,contype,condeferrable,condeferred,convalidated,conrelid,contypid,conindid,conparentid,"
                  "confrelid,confupdtype,confdeltype,confmatchtype,conislocal,coninhcount,connoinherit"));
    CHECK(!strcmp(first_line(csv("SELECT * FROM pg_catalog.pg_index"), h, sizeof h),
                  "indexrelid,indrelid,indnatts,indnkeyatts,indisunique,indisprimary,indisexclusion,indimmediate,indisclustered,"
                  "indisvalid,indcheckxmin,indisready,indislive,indisreplident,indexprs,indpred"));
    EXPECT("SELECT COUNT(*) FROM pg_catalog.pg_index", "count\n6\n");
    EXPECT("SELECT * FROM (SELECT conname, conkey FROM pg_catalog.pg_constraint WHERE conname = 'k_pkey') AS s",
           "conname\n\"k_pkey\"\n");
    /* never a result's column: refused by name, a run and a describe alike */
    REFUSED("SELECT indkey FROM pg_catalog.pg_index", "result column indkey is a catalog array (int2vector, smallint[])");
    REFUSED("SELECT conname, conkey AS k FROM pg_catalog.pg_constraint", "result column k is a catalog array");
    REFUSED("SELECT (SELECT conkey FROM pg_catalog.pg_constraint WHERE conname = 'k_pkey') AS s", "result column s is a catalog array");
    REFUSED("SELECT * FROM (SELECT conkey FROM pg_catalog.pg_constraint) AS s", "result column conkey is a catalog array");
    {
        imdb_err e = {0};
        imdb_result d;
        static const char qa[] = "SELECT indoption FROM pg_catalog.pg_index";
        int rc = imdb_prepare(&g_s, "qa", qa, strlen(qa), &e);
        CHECK(rc == 0);
        if (!rc) {
            rc = imdb_describe(&g_s, "qa", &d, NULL, NULL, &e);
            SOFT(rc == IMDB_ERR_UNSUPPORTED && strstr(e.msg, "result column indoption is a catalog array"));
            if (!rc) imdb_result_free(&d);
            imdb_err ed = {0};
            (void)imdb_deallocate(&g_s, "qa", &ed);
        }
    }
    /* every other use refused by name */
    REFUSED("SELECT conname FROM pg_catalog.pg_constraint WHERE conkey = conkey", "a comparison of catalog array");
    REFUSED("SELECT conname FROM pg_catalog.pg_constraint WHERE conkey = '1'", "a comparison over a catalog array");
    REFUSED("SELECT x.conname FROM (SELECT conname, conkey FROM pg_catalog.pg_constraint ORDER BY 2) AS x",
            "ORDER BY over a catalog array");
    REFUSED("SELECT conname FROM pg_catalog.pg_constraint ORDER BY conkey", "ORDER BY over a catalog array");
    REFUSED("SELECT COUNT(*) FROM pg_catalog.pg_constraint GROUP BY conkey", "GROUP BY over a catalog array");
    REFUSED("SELECT MIN(conkey) FROM pg_catalog.pg_constraint", "catalog array");
    REFUSED("SELECT MAX(conkey[1]) IS NULL AS m, MIN(confkey) IS NULL AS n FROM pg_catalog.pg_constraint", "MIN of a catalog array");
    REFUSED("SELECT CAST(conkey AS TEXT) FROM pg_catalog.pg_constraint", "CAST of a catalog array");
    REFUSED("SELECT conkey::TEXT FROM pg_catalog.pg_constraint", "CAST of a catalog array");
    REFUSED("SELECT a.conname FROM pg_catalog.pg_constraint AS a JOIN pg_catalog.pg_constraint AS b ON a.conkey = b.conkey",
            "a join's ON over a catalog array");
    REFUSED("SELECT conname FROM pg_catalog.pg_constraint WHERE conkey IN (conkey)", "catalog array");
    REFUSED("SELECT conkey['1'] IS NULL FROM pg_catalog.pg_constraint", "array subscript must have type integer");
    REFUSED("SELECT conkey[true] IS NULL FROM pg_catalog.pg_constraint", "array subscript must have type integer");
    REFUSED("SELECT conkey[1.5] IS NULL FROM pg_catalog.pg_constraint", "array subscript must have type integer");
    REFUSED("SELECT conkey[2147483648] IS NULL FROM pg_catalog.pg_constraint", "integer out of range");
    REFUSED("SELECT conkey[1][1] IS NULL FROM pg_catalog.pg_constraint", "a subscript of an element");
    REFUSED("SELECT conkey[NULL] IS NULL FROM pg_catalog.pg_constraint", "NULL cannot be an operand"); /* (PostgreSQL's NULL) */
    REFUSED("SELECT id[1] FROM p", "cannot subscript type INT64: imagedb has no arrays");
    REFUSED("SELECT ARRAY[1]", "imagedb has no arrays");
    RUN("CREATE TABLE ta (id INT64 PRIMARY KEY, v INT64)");
    REFUSED("INSERT INTO ta SELECT 1, conkey FROM pg_catalog.pg_constraint WHERE conname = 'k_pkey'", "catalog array");
    REFUSED("CREATE VIEW va AS SELECT id[1] AS x FROM p", "a view's query holds no array subscript");
    REFUSED("ALTER TABLE p ADD CHECK (id[1] > 0)", "a CHECK's or a generated column's text holds no array subscript");
    REFUSED("CREATE TABLE tg (id INT64 PRIMARY KEY, g INT64 GENERATED ALWAYS AS (id[1]) STORED)", "holds no array subscript");
    CHECK(!imdb_view_by_name(db, "va") && !imdb_table_by_name(db, "tg"));
    EXPECT("SELECT COUNT(*) FROM ta", "count\n0\n");
    /* the stored codecs refuse the tag, by construction (no column has it): imdb_value_check and the schema check */
    {
        imdb_column col;
        memset(&col, 0, sizeof col);
        snprintf(col.name, sizeof col.name, "a");
        col.flags = IMDB_COL_NULLABLE;
        uint8_t by[2] = {1, 0};
        imdb_value v;
        memset(&v, 0, sizeof v);
        v.type = IMDB_T_I2ARRAY;
        v.s = by;
        v.len = 2;
        static const uint8_t tys[] = {IMDB_T_INT64, IMDB_T_TEXT, IMDB_T_BYTEA, IMDB_T_BOOL};
        for (size_t i = 0; i < sizeof tys; i++) {
            imdb_err ce = {0};
            col.type = tys[i];
            SOFT(imdb_value_check(&col, &v, &ce) != 0 && strstr(ce.msg, "catalog array"));
        }
        imdb_schema s;
        memset(&s, 0, sizeof s);
        snprintf(s.name, sizeof s.name, "t");
        s.ncols = 1;
        s.npk = 1;
        s.subject = -1;
        snprintf(s.cols[0].name, sizeof s.cols[0].name, "a");
        s.cols[0].type = IMDB_T_I2ARRAY;
        s.cols[0].flags = IMDB_COL_PK;
        imdb_err se = {0};
        SOFT(imdb_schema_check(&s, 1, &se) != 0 && strstr(se.msg, "unknown type"));
    }
    /* format 1's names: a table's columns named array, indkey and conkey read, viewed and reopened as before */
    RUN("CREATE TABLE fa (id INT64 PRIMARY KEY, array INT64, indkey TEXT, conkey INT64)");
    RUN("INSERT INTO fa VALUES (1, 7, 'x', 9)");
    RUN("CREATE VIEW fv AS SELECT array, indkey, conkey FROM fa");
    EXPECT("SELECT array, indkey, conkey FROM fa", "array,indkey,conkey\n7,\"x\",9\n");
    EXPECT("SELECT array + 1 AS a, conkey FROM fv WHERE indkey = 'x'", "a,conkey\n8,9\n");
    e4_close(db);
    imdb_db *db2 = open_db(g_dir);
    CHECK(db2);
    if (!db2) return;
    imdb_session_init(&g_s, db2);
    EXPECT("SELECT array, indkey, conkey FROM fv", "array,indkey,conkey\n7,\"x\",9\n");
    e4_close(db2);
    CHECK(e4_audit(g_dir) == 0);
}

/* ---- psql4: psql 14's \d t, its texts as it sends them (pgref-p3.out: psql 14 -E against PostgreSQL 14.24, P3's tables
 * c1, c2, c3, k1), each with the OID quoted, as psql writes it. A format-2 copy (k1 keyless, c1's UNIQUE a constraint:
 * PostgreSQL's shapes). Each query's rows (the header aside: psql reads by place) against PostgreSQL's as psql shows them;
 * where imagedb still refuses one, the refusal's words (NEEDS.txt: C1 a column's ::regclass, C2 arrays, C3 a set-returning
 * function in a SELECT list and VALUES as an arm, pg_get_triggerdef) ---- */

#define EXPECT_ROWS(sql, want)                                                                                         \
    do {                                                                                                               \
        const char *got_ = csv(sql);                                                                                   \
        const char *nl_ = strncmp(got_, "ERR ", 4) ? strchr(got_, '\n') : NULL;                                        \
        if (!nl_ || strcmp(nl_ + 1, want)) {                                                                           \
            static char m_[1 << 16];                                                                                   \
            snprintf(m_, sizeof m_, "%s\n--- got ---\n%s\n--- want rows ---\n%s", sql, got_, want);                    \
            test_fail(__FILE__, __LINE__, m_);                                                                         \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

/* REFUSED for a text built in a 4 KiB buffer (psql's): its message's room past the text (no truncation to warn of) */
#define REFUSED_L(sql, part)                                                                                           \
    do {                                                                                                               \
        const char *got_ = csv(sql);                                                                                   \
        if (strncmp(got_, "ERR ", 4) || !strstr(got_, part)) {                                                         \
            static char m_[1 << 14];                                                                                   \
            snprintf(m_, sizeof m_, "%s: want an error naming '%s', got: %.600s", sql, part, got_);                    \
            test_fail(__FILE__, __LINE__, m_);                                                                         \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

/* a relation's OID by its name (pg_class's), 0 for none */
static unsigned rel_oid(const char *name)
{
    char q[200];
    snprintf(q, sizeof q, "SELECT oid FROM pg_catalog.pg_class WHERE relname = '%s'", name);
    const char *got = csv(q);
    unsigned v = 0;
    if (strncmp(got, "oid\n", 4) || sscanf(got + 4, "%u", &v) != 1) return 0;
    return v;
}

/* psql 14's texts (describe.c's, as pgref-p3.out records them sent): Q1 takes the name, the rest the OID */
#define K_PSQL_Q1 "SELECT c.oid,\n  n.nspname,\n  c.relname\nFROM pg_catalog.pg_class c\n     LEFT JOIN " \
                                "pg_catalog.pg_namespace n ON n.oid = c.relnamespace\nWHERE c.relname OPERATOR(pg_catalog.~) " \
                                "'^(%s)$' COLLATE pg_catalog.default\n  AND pg_catalog.pg_table_is_visible(c.oid)\nORDER BY 2, 3;"
#define K_PSQL_Q2 \
    "SELECT c.relchecks, c.relkind, c.relhasindex, c.relhasrules, c.relhastriggers, c.relrowsecurity, c.relforcerowsecurity, " \
    "false AS relhasoids, c.relispartition, '', c.reltablespace, CASE WHEN c.reloftype = 0 THEN '' ELSE " \
    "c.reloftype::pg_catalog.regtype::pg_catalog.text END, c.relpersistence, c.relreplident, am.amname\nFROM " \
    "pg_catalog.pg_class c\n LEFT JOIN pg_catalog.pg_class tc ON (c.reltoastrelid = tc.oid)\nLEFT JOIN pg_catalog.pg_am am ON " \
    "(c.relam = am.oid)\nWHERE c.oid = '%u';"
#define K_PSQL_Q3 \
    "SELECT a.attname,\n  pg_catalog.format_type(a.atttypid, a.atttypmod),\n  (SELECT pg_catalog.pg_get_expr(d.adbin, d.adrelid, " \
    "true)\n   FROM pg_catalog.pg_attrdef d\n   WHERE d.adrelid = a.attrelid AND d.adnum = a.attnum AND a.atthasdef),\n  " \
    "a.attnotnull,\n  (SELECT c.collname FROM pg_catalog.pg_collation c, pg_catalog.pg_type t\n   WHERE c.oid = a.attcollation " \
    "AND t.oid = a.atttypid AND a.attcollation <> t.typcollation) AS attcollation,\n  a.attidentity,\n  a.attgenerated\nFROM " \
    "pg_catalog.pg_attribute a\nWHERE a.attrelid = '%u' AND a.attnum > 0 AND NOT a.attisdropped\nORDER BY a.attnum;"
#define K_PSQL_Q4 \
    "SELECT c2.relname, i.indisprimary, i.indisunique, i.indisclustered, i.indisvalid, pg_catalog.pg_get_indexdef(i.indexrelid, " \
    "0, true),\n  pg_catalog.pg_get_constraintdef(con.oid, true), contype, condeferrable, condeferred, i.indisreplident, " \
    "c2.reltablespace\nFROM pg_catalog.pg_class c, pg_catalog.pg_class c2, pg_catalog.pg_index i\n  LEFT JOIN " \
    "pg_catalog.pg_constraint con ON (conrelid = i.indrelid AND conindid = i.indexrelid AND contype IN ('p','u','x'))\nWHERE " \
    "c.oid = '%u' AND c.oid = i.indrelid AND i.indexrelid = c2.oid\nORDER BY i.indisprimary DESC, c2.relname;"
#define K_PSQL_Q5 "SELECT r.conname, pg_catalog.pg_get_constraintdef(r.oid, true)\nFROM pg_catalog.pg_constraint " \
                                "r\nWHERE r.conrelid = '%u' AND r.contype = 'c'\nORDER BY 1;"
#define K_PSQL_Q6 "SELECT true as sametable, conname,\n  pg_catalog.pg_get_constraintdef(r.oid, true) as condef,\n  " \
                                "conrelid::pg_catalog.regclass AS ontable\nFROM pg_catalog.pg_constraint r\nWHERE r.conrelid = " \
                                "'%u' AND r.contype = 'f'\n     AND conparentid = 0\nORDER BY conname"
#define K_PSQL_Q7 "SELECT conname, conrelid::pg_catalog.regclass AS ontable,\n       " \
                                "pg_catalog.pg_get_constraintdef(oid, true) AS condef\n  FROM pg_catalog.pg_constraint c\n WHERE " \
                                "confrelid IN (SELECT pg_catalog.pg_partition_ancestors('%u')\n                     UNION ALL " \
                                "VALUES ('%u'::pg_catalog.regclass))\n       AND contype = 'f' AND conparentid = 0\nORDER BY " \
                                "conname;"
#define K_PSQL_Q8 \
    "SELECT pol.polname, pol.polpermissive,\n  CASE WHEN pol.polroles = '{0}' THEN NULL ELSE " \
    "pg_catalog.array_to_string(array(select rolname from pg_catalog.pg_roles where oid = any (pol.polroles) order by 1),',') " \
    "END,\n  pg_catalog.pg_get_expr(pol.polqual, pol.polrelid),\n  pg_catalog.pg_get_expr(pol.polwithcheck, pol.polrelid),\n  " \
    "CASE pol.polcmd\n    WHEN 'r' THEN 'SELECT'\n    WHEN 'a' THEN 'INSERT'\n    WHEN 'w' THEN 'UPDATE'\n    WHEN 'd' THEN " \
    "'DELETE'\n    END AS cmd\nFROM pg_catalog.pg_policy pol\nWHERE pol.polrelid = '%u' ORDER BY 1;"
#define K_PSQL_Q9 \
    "SELECT oid, stxrelid::pg_catalog.regclass, stxnamespace::pg_catalog.regnamespace::pg_catalog.text AS nsp, stxname,\n" \
    "pg_catalog.pg_get_statisticsobjdef_columns(oid) AS columns,\n  'd' = any(stxkind) AS ndist_enabled,\n  'f' = any(stxkind) AS " \
    "deps_enabled,\n  'm' = any(stxkind) AS mcv_enabled,\nstxstattarget\nFROM pg_catalog.pg_statistic_ext\nWHERE stxrelid = " \
    "'%u'\nORDER BY nsp, stxname;"
#define K_PSQL_Q10 "SELECT pubname\nFROM pg_catalog.pg_publication p\nJOIN pg_catalog.pg_publication_rel pr ON " \
                                 "p.oid = pr.prpubid\nWHERE pr.prrelid = '%u'\nUNION ALL\nSELECT pubname\nFROM " \
                                 "pg_catalog.pg_publication p\nWHERE p.puballtables AND " \
                                 "pg_catalog.pg_relation_is_publishable('%u')\nORDER BY 1;"
#define K_PSQL_Q11 \
    "SELECT t.tgname, pg_catalog.pg_get_triggerdef(t.oid, true), t.tgenabled, t.tgisinternal,\n  CASE WHEN t.tgparentid != 0 " \
    "THEN\n    (SELECT u.tgrelid::pg_catalog.regclass\n     FROM pg_catalog.pg_trigger AS u,\n          " \
    "pg_catalog.pg_partition_ancestors(t.tgrelid) WITH ORDINALITY AS a(relid, depth)\n     WHERE u.tgname = t.tgname AND " \
    "u.tgrelid = a.relid\n           AND u.tgparentid = 0\n     ORDER BY a.depth LIMIT 1)\n  END AS parent\nFROM " \
    "pg_catalog.pg_trigger t\nWHERE t.tgrelid = '%u' AND (NOT t.tgisinternal OR (t.tgisinternal AND t.tgenabled = 'D') \n    " \
    "OR EXISTS (SELECT 1 FROM pg_catalog.pg_depend WHERE objid = t.oid \n        AND refclassid = " \
    "'pg_catalog.pg_trigger'::pg_catalog.regclass))\nORDER BY 1;"
#define K_PSQL_Q12 "SELECT c.oid::pg_catalog.regclass\nFROM pg_catalog.pg_class c, pg_catalog.pg_inherits i\nWHERE " \
                                 "c.oid = i.inhparent AND i.inhrelid = '%u'\n  AND c.relkind != 'p' AND c.relkind != 'I'\nORDER BY " \
                                 "inhseqno;"

static void t_e4_psql_d(void)
{
    const char *dir = test_tmpdir();
    imdb_err e = {0};
    CHECK(imdb_init(dir, false, NULL, &e) == 0);
    imdb_db *db = open_db(dir);
    CHECK(db);
    if (!db) return;
    setenv("IMDB_FORMAT2_TESTS", "1", 1);
    int rc = imdb_upgrade(db, 2, &e);
    unsetenv("IMDB_FORMAT2_TESTS");
    CHECK(rc == 0);
    imdb_session_init(&g_s, db);
    /* P3's tables (portals/p3.sql), INT64 for BIGINT (one type: format_type's bigint) */
    RUN("CREATE TABLE c1 (id INT64 PRIMARY KEY, u TEXT UNIQUE, n INT64 CHECK (n > 0))");
    RUN("CREATE TABLE c2 (a INT64, b INT64, v TEXT, PRIMARY KEY (a, b), CONSTRAINT c2_v_chk CHECK (v <> ''))");
    uint64_t s0 = db->seq; /* before c3: nothing references c1 or c2 */
    RUN("CREATE TABLE c3 (id INT64 PRIMARY KEY, p INT64 REFERENCES c1 (id) ON DELETE CASCADE ON UPDATE RESTRICT, q INT64, "
        "ra INT64, rb INT64, CONSTRAINT c3_q_fk FOREIGN KEY (q) REFERENCES c1 (id) ON DELETE SET NULL, CONSTRAINT c3_r_fk "
        "FOREIGN KEY (ra, rb) REFERENCES c2 (a, b))");
    RUN("CREATE TABLE k1 (x INT64, y TEXT)");
    RUN("CREATE UNIQUE INDEX k1_x ON k1 (x)");
    RUN("CREATE INDEX c1_n ON c1 (n)");
    RUN("CREATE INDEX c2_vb ON c2 (v, b)");
    unsigned o1 = rel_oid("c1"), o2 = rel_oid("c2"), o3 = rel_oid("c3"), ok1 = rel_oid("k1");
    CHECK(o1 && o2 && o3 && ok1);
    if (!o1 || !o2 || !o3 || !ok1) {
        e4_close(db);
        return;
    }
    static char q[4096], w[1024];
    /* Q1: the lookup (OPERATOR(pg_catalog.~), COLLATE pg_catalog.default, pg_table_is_visible) */
    static const char *const names[] = {"c1", "c2", "c3", "k1"};
    const unsigned oids[] = {o1, o2, o3, ok1};
    for (int i = 0; i < 4; i++) {
        snprintf(q, sizeof q, K_PSQL_Q1, names[i]);
        snprintf(w, sizeof w, "%u,\"public\",\"%s\"\n", oids[i], names[i]);
        EXPECT_ROWS(q, w);
    }
    snprintf(q, sizeof q, K_PSQL_Q1, "c[123]"); /* (a pattern, as psql's \d c? sends '^(c.)$': c1_n and the rest kept out) */
    snprintf(w, sizeof w, "%u,\"public\",\"c1\"\n%u,\"public\",\"c2\"\n%u,\"public\",\"c3\"\n", o1, o2, o3);
    EXPECT_ROWS(q, w);
    /* Q2: the table's facts. PostgreSQL's, recovered from what psql sent next: c1 and c2 a CHECK each (Q5 sent), c1, c2, c3
     * relhastriggers (Q6, Q7, Q11 sent: each on a side of a FOREIGN KEY), k1 none; every one an index (Q4 sent); heap */
    static const char *const q2want[] = {
        "1,\"r\",true,false,true,false,false,false,false,\"\",0,\"\",\"p\",\"d\",\"heap\"\n",
        "1,\"r\",true,false,true,false,false,false,false,\"\",0,\"\",\"p\",\"d\",\"heap\"\n",
        "0,\"r\",true,false,true,false,false,false,false,\"\",0,\"\",\"p\",\"d\",\"heap\"\n",
        "0,\"r\",true,false,false,false,false,false,false,\"\",0,\"\",\"p\",\"d\",\"heap\"\n"};
    for (int i = 0; i < 4; i++) {
        snprintf(q, sizeof q, K_PSQL_Q2, oids[i]);
        EXPECT_ROWS(q, q2want[i]);
    }
    /* Q3: the columns (Column, Type, Default, Nullable, Collation: pgref-p3.out's four tables) */
    static const char *const q3want[] = {
        "\"id\",\"bigint\",,true,,\"\",\"\"\n\"u\",\"text\",,false,,\"\",\"\"\n\"n\",\"bigint\",,false,,\"\",\"\"\n",
        "\"a\",\"bigint\",,true,,\"\",\"\"\n\"b\",\"bigint\",,true,,\"\",\"\"\n\"v\",\"text\",,false,,\"\",\"\"\n",
        "\"id\",\"bigint\",,true,,\"\",\"\"\n\"p\",\"bigint\",,false,,\"\",\"\"\n\"q\",\"bigint\",,false,,\"\",\"\"\n"
        "\"ra\",\"bigint\",,false,,\"\",\"\"\n\"rb\",\"bigint\",,false,,\"\",\"\"\n",
        "\"x\",\"bigint\",,false,,\"\",\"\"\n\"y\",\"text\",,false,,\"\",\"\"\n"};
    for (int i = 0; i < 4; i++) {
        snprintf(q, sizeof q, K_PSQL_Q3, oids[i]);
        /* the coordinator, 12-02: imagedb refuses Q3: its second SELECT-list subquery is correlated on a AND joins two tables
         * in its own FROM (pg_collation c, pg_type t), a later step of the engine's (a one-table correlated subquery works,
         * measured on main), so \d stops here; q3want is PostgreSQL 14's answer, for when that step is built */
        REFUSED(q, "a bare item's or an aggregate's column, or a statement further out, is a later step");
    }
    (void)q3want;
    /* Q4: the indexes, psql's "Indexes:" lines (c1_pkey PRIMARY KEY, btree (id); c1_n btree (n); c1_u_key UNIQUE CONSTRAINT,
     * btree (u); c2_pkey PRIMARY KEY, btree (a, b); c2_vb btree (v, b); c3_pkey; k1_x UNIQUE, btree (x)) */
    static const char *const q4want[] = {
        "\"c1_pkey\",true,true,false,true,\"CREATE UNIQUE INDEX c1_pkey ON c1 USING btree (id)\",\"PRIMARY KEY (id)\",\"p\","
        "false,false,false,0\n\"c1_n\",false,false,false,true,\"CREATE INDEX c1_n ON c1 USING btree (n)\",,,,,false,0\n"
        "\"c1_u_key\",false,true,false,true,\"CREATE UNIQUE INDEX c1_u_key ON c1 USING btree (u)\",\"UNIQUE (u)\",\"u\",false,"
        "false,false,0\n",
        "\"c2_pkey\",true,true,false,true,\"CREATE UNIQUE INDEX c2_pkey ON c2 USING btree (a, b)\",\"PRIMARY KEY (a, b)\",\"p\","
        "false,false,false,0\n\"c2_vb\",false,false,false,true,\"CREATE INDEX c2_vb ON c2 USING btree (v, b)\",,,,,false,0\n",
        "\"c3_pkey\",true,true,false,true,\"CREATE UNIQUE INDEX c3_pkey ON c3 USING btree (id)\",\"PRIMARY KEY (id)\",\"p\","
        "false,false,false,0\n",
        "\"k1_x\",false,true,false,true,\"CREATE UNIQUE INDEX k1_x ON k1 USING btree (x)\",,,,,false,0\n"};
    for (int i = 0; i < 4; i++) {
        snprintf(q, sizeof q, K_PSQL_Q4, oids[i]);
        EXPECT_ROWS(q, q4want[i]);
    }
    /* Q5: the CHECKs (c1's PostgreSQL's text; c2's PostgreSQL deparses as CHECK (v <> ''::text): imagedb's kept text, a
     * difference) */
    snprintf(q, sizeof q, K_PSQL_Q5, o1);
    EXPECT_ROWS(q, "\"c1_n_check\",\"CHECK (n > 0)\"\n");
    snprintf(q, sizeof q, K_PSQL_Q5, o2);
    EXPECT_ROWS(q, "\"c2_v_chk\",\"CHECK (v <> '')\"\n");
    /* the FOREIGN KEYs' texts Q6 and Q7 print (psql's "Foreign-key constraints:" and "Referenced by:" lines: PostgreSQL's
     * exactly), read here without the ::regclass column those two queries need */
    snprintf(q, sizeof q, "SELECT conname, pg_catalog.pg_get_constraintdef(r.oid, true) FROM pg_catalog.pg_constraint r WHERE "
             "r.conrelid = '%u' AND r.contype = 'f' AND conparentid = 0 ORDER BY conname", o3);
    EXPECT_ROWS(q, "\"c3_p_fkey\",\"FOREIGN KEY (p) REFERENCES c1(id) ON UPDATE RESTRICT ON DELETE CASCADE\"\n"
                   "\"c3_q_fk\",\"FOREIGN KEY (q) REFERENCES c1(id) ON DELETE SET NULL\"\n"
                   "\"c3_r_fk\",\"FOREIGN KEY (ra, rb) REFERENCES c2(a, b)\"\n");
    snprintf(q, sizeof q, "SELECT conname, conrelid::pg_catalog.regclass::pg_catalog.text AS ontable, "
             "pg_catalog.pg_get_constraintdef(oid, true) AS condef FROM pg_catalog.pg_constraint c WHERE confrelid IN ('%u') AND "
             "contype = 'f' AND conparentid = 0 ORDER BY conname", o1);
    EXPECT_ROWS(q, "\"c3_p_fkey\",\"c3\",\"FOREIGN KEY (p) REFERENCES c1(id) ON UPDATE RESTRICT ON DELETE CASCADE\"\n"
                   "\"c3_q_fk\",\"c3\",\"FOREIGN KEY (q) REFERENCES c1(id) ON DELETE SET NULL\"\n");
    /* where psql stops today: c1, c2, c3 at Q6 (a column's ::regclass, C1); k1 (no CHECK, no FOREIGN KEY) at Q8 (arrays, C2) */
    snprintf(q, sizeof q, K_PSQL_Q6, o3);
    REFUSED_L(q, "::regclass takes a string literal");
    snprintf(q, sizeof q, K_PSQL_Q7, o1, o1);
    REFUSED_L(q, "function pg_partition_ancestors does not exist");
    snprintf(q, sizeof q, K_PSQL_Q8, ok1);
    REFUSED_L(q, "function array_to_string does not exist");
    snprintf(q, sizeof q, K_PSQL_Q9, ok1);
    REFUSED_L(q, "::regnamespace");
    /* Q10 needs no array: no publication (PostgreSQL's answer for a database without one) */
    snprintf(q, sizeof q, K_PSQL_Q10, o1, o1);
    EXPECT_ROWS(q, "");
    snprintf(q, sizeof q, K_PSQL_Q11, o1);
    REFUSED_L(q, "function pg_get_triggerdef does not exist");
    snprintf(q, sizeof q, K_PSQL_Q12, o1);
    REFUSED_L(q, "::regclass takes a string literal");
    /* the pieces on their own: pg_table_is_visible (NULL for no relation; false off the path; a table named as a pg_catalog
     * relation hidden by it unless the path puts public first), pg_relation_is_publishable (a table's alone) */
    snprintf(q, sizeof q, "SELECT pg_catalog.pg_table_is_visible(%u) AS v, pg_catalog.pg_table_is_visible(99) IS NULL AS n, "
             "pg_catalog.pg_relation_is_publishable('%u') AS t, pg_catalog.pg_relation_is_publishable(%u) AS i", o1, o1, o1 + 1);
    EXPECT(q, "v,n,t,i\ntrue,true,true,false\n");
    RUN("CREATE TABLE pg_index (a INT64 PRIMARY KEY)");
    unsigned opi = 0;
    {
        const char *got = csv("SELECT oid FROM pg_catalog.pg_class WHERE relname = 'pg_index'");
        if (!strncmp(got, "oid\n", 4)) opi = (unsigned)strtoul(got + 4, NULL, 10);
    }
    CHECK(opi != 0);
    snprintf(q, sizeof q, "SELECT pg_table_is_visible(%u) AS h, pg_table_is_visible(%u) AS v", opi, o1);
    EXPECT(q, "h,v\nfalse,true\n");
    RUN("SET search_path = public, pg_catalog");
    EXPECT(q, "h,v\ntrue,true\n");
    RUN("SET search_path = pg_catalog");
    EXPECT(q, "h,v\nfalse,false\n");
    /* off the path, a FOREIGN KEY's parent and ::regclass::text name public's relation qualified (PostgreSQL's) */
    snprintf(q, sizeof q, "SELECT pg_get_constraintdef(oid) AS d, conrelid::regclass::text AS r FROM pg_catalog.pg_constraint "
             "WHERE conname = 'c3_q_fk'");
    EXPECT(q, "d,r\n\"FOREIGN KEY (q) REFERENCES public.c1(id) ON DELETE SET NULL\",\"public.c3\"\n");
    RUN("RESET search_path");
    /* x::regclass::text and x::regtype::text (PostgreSQL's regclassout, regtypeout: the digits for no relation, - for 0) */
    EXPECT("SELECT 'c1'::regclass::text AS a, 0::regclass::text AS b, 99::pg_catalog.regclass::pg_catalog.text AS c, "
           "'k1_x'::regclass::text AS d, 'pg_class'::regclass::text AS e",
           "a,b,c,d,e\n\"c1\",\"-\",\"99\",\"k1_x\",\"pg_class\"\n");
    snprintf(q, sizeof q, "SELECT a.atttypid::pg_catalog.regtype::pg_catalog.text AS t FROM pg_catalog.pg_attribute a WHERE "
             "a.attrelid = '%u' ORDER BY a.attnum", o1);
    EXPECT(q, "t\n\"bigint\"\n\"text\"\n\"bigint\"\n");
    /* format_type: a typmod's form, bpchar given -1 its own name, ??? for no type, NULL for a NULL type */
    EXPECT("SELECT format_type(1043, 12) AS a, format_type(1700, 655366) AS b, format_type(1042, -1) AS c, format_type(1042, 9) "
           "AS d, format_type(99999, -1) AS e, format_type(CAST(NULL AS INT64), -1) IS NULL AS f",
           "a,b,c,d,e,f\n\"character varying(8)\",\"numeric(10,2)\",\"bpchar\",\"character(5)\",\"???\",true\n");
    /* pg_get_constraintdef of no constraint: NULL */
    EXPECT("SELECT pg_get_constraintdef(1) IS NULL AS n", "n\ntrue\n");
    /* the quoted OID's rule: canonical digits alone, beside an oid column alone */
    snprintf(q, sizeof q, "SELECT relname FROM pg_catalog.pg_class WHERE oid IN ('%u', '%u') ORDER BY 1", o1, o2);
    EXPECT(q, "relname\n\"c1\"\n\"c2\"\n");
    REFUSED("SELECT relname FROM pg_catalog.pg_class WHERE oid = '016384'", "invalid input syntax for type oid");
    REFUSED("SELECT relname FROM pg_catalog.pg_class WHERE oid = 'c1'", "invalid input syntax for type oid");
    REFUSED("SELECT relname FROM pg_catalog.pg_class WHERE oid = '4294967296'", "invalid input syntax for type oid");
    REFUSED("SELECT relname FROM pg_catalog.pg_class WHERE relnatts = '3'", "expects an integer"); /* (no oid column) */
    REFUSED("SELECT id FROM c1 WHERE id = '1'", "expects an integer");                         /* (a table's: unchanged) */
    /* pg_collation's three, and the new catalogs empty: no publication, trigger or inheritance */
    EXPECT("SELECT oid, collname, collprovider, collencoding, collcollate FROM pg_catalog.pg_collation ORDER BY oid",
           "oid,collname,collprovider,collencoding,collcollate\n100,\"default\",\"d\",-1,\"\"\n950,\"C\",\"c\",-1,\"C\"\n"
           "951,\"POSIX\",\"c\",-1,\"POSIX\"\n");
    EXPECT("SELECT (SELECT COUNT(*) FROM pg_catalog.pg_trigger) + (SELECT COUNT(*) FROM pg_catalog.pg_inherits) + (SELECT "
           "COUNT(*) FROM pg_catalog.pg_publication) + (SELECT COUNT(*) FROM pg_catalog.pg_publication_rel) AS n", "n\n0\n");
    REFUSED("CREATE VIEW vx AS SELECT collname FROM pg_catalog.pg_collation", "a view cannot read the catalog view pg_catalog.pg_collation");
    REFUSED("CREATE VIEW vy AS SELECT tgname FROM pg_catalog.pg_trigger", "a view cannot read the catalog view pg_catalog.pg_trigger");
    /* the read point's: before c3, nothing on either side of a FOREIGN KEY */
    snprintf(q, sizeof q, "SELECT relname, relhastriggers, relchecks FROM pg_catalog.pg_class AS OF %llu WHERE relkind = 'r' "
             "ORDER BY 1", (unsigned long long)s0);
    EXPECT(q, "relname,relhastriggers,relchecks\n\"c1\",false,1\n\"c2\",false,1\n");
    /* every relation's replica identity: d a table's, n the rest's (PostgreSQL's) */
    EXPECT("SELECT relkind, relreplident, COUNT(*) AS n FROM pg_catalog.pg_class GROUP BY relkind, relreplident ORDER BY 1",
           "relkind,relreplident,n\n\"i\",\"n\",8\n\"r\",\"d\",5\n");
    e4_close(db);
}

/* psql4 (the coordinator's 18:5x): the catalog views' columns a format-1 copy now shows, pinned whole: pg_class's ten
 * appended after section A's three (every earlier place kept: imdb_pg_relation_oid reads the first three by place),
 * pg_attribute's attcollation and pg_type's typcollation appended, and the new views' columns (PostgreSQL 14's, but
 * pg_trigger's tgattr: QUESTIONS.md C2); with e4_setup's p, its row's facts \d reads */
static void t_e4_psql_headers(void)
{
    SETUP();
    EXPECT("SELECT * FROM pg_catalog.pg_class WHERE relname = 'none_such'",
           "oid,relname,relnamespace,relkind,relowner,relnatts,relhasindex,relpersistence,relispartition,relam,relpages,"
           "reltuples,relchecks,relhasrules,relhastriggers,relrowsecurity,relforcerowsecurity,reltablespace,reloftype,"
           "relreplident,reltoastrelid,relpartbound\n");
    EXPECT("SELECT * FROM pg_catalog.pg_attribute WHERE attname = 'none_such'",
           "attrelid,attname,atttypid,attlen,attnum,atttypmod,attnotnull,atthasdef,attidentity,attgenerated,attisdropped,"
           "attcollation\n");
    EXPECT("SELECT * FROM pg_catalog.pg_type WHERE typname = 'none_such'",
           "oid,typname,typnamespace,typlen,typtype,typcategory,typbasetype,typtypmod,typnotnull,typelem,typarray,"
           "typcollation\n");
    EXPECT("SELECT * FROM pg_catalog.pg_collation WHERE collname = 'none_such'",
           "oid,collname,collnamespace,collowner,collprovider,collisdeterministic,collencoding,collcollate,collctype,"
           "collversion\n");
    EXPECT("SELECT * FROM pg_catalog.pg_publication", "oid,pubname,pubowner,puballtables,pubinsert,pubupdate,pubdelete,"
                                                      "pubtruncate,pubviaroot\n");
    EXPECT("SELECT * FROM pg_catalog.pg_publication_rel", "oid,prpubid,prrelid\n");
    EXPECT("SELECT * FROM pg_catalog.pg_trigger",
           "oid,tgrelid,tgparentid,tgname,tgfoid,tgtype,tgenabled,tgisinternal,tgconstrrelid,tgconstrindid,tgconstraint,"
           "tgdeferrable,tginitdeferred,tgnargs,tgargs,tgqual,tgoldtable,tgnewtable\n");
    EXPECT("SELECT * FROM pg_catalog.pg_inherits", "inhrelid,inhparent,inhseqno,inhdetachpending\n");
    /* p: a CHECK (d_pos), on a FOREIGN KEY's parent side (c's two), indexed; c: on the child side, no CHECK; k: neither */
    EXPECT("SELECT relname, relchecks, relhasrules, relhastriggers, relrowsecurity, relforcerowsecurity, reltablespace, "
           "reloftype, relreplident, reltoastrelid, relpartbound IS NULL AS nb FROM pg_catalog.pg_class WHERE relname IN ('p', "
           "'c', 'k', 'p_pkey', 'v', 'sq') ORDER BY relname",
           "relname,relchecks,relhasrules,relhastriggers,relrowsecurity,relforcerowsecurity,reltablespace,reloftype,"
           "relreplident,reltoastrelid,nb\n"
           "\"c\",0,false,true,false,false,0,0,\"d\",0,true\n\"k\",0,false,false,false,false,0,0,\"d\",0,true\n"
           "\"p\",1,false,true,false,false,0,0,\"d\",0,true\n\"p_pkey\",0,false,false,false,false,0,0,\"n\",0,true\n"
           "\"sq\",0,false,false,false,false,0,0,\"n\",0,true\n\"v\",0,false,false,false,false,0,0,\"n\",0,true\n");
    /* each new catalog view refused in a view (its query and a nested SELECT), and read by no CHECK, DEFAULT or generated
     * column (no row set there): nothing made (format 1's binders and the auditor's never meet them) */
    static const char *const nv[] = {"pg_collation", "pg_publication", "pg_publication_rel", "pg_trigger", "pg_inherits"};
    /* (12-02) a named column, not *: a view's SELECT * meets its own refusal first ("write them instead of *") */
    static const char *const nc[] = {"oid", "oid", "oid", "oid", "inhrelid"};
    int bad = 0;
    for (size_t i = 0; i < sizeof nv / sizeof *nv; i++) {
        char q[400], w[200];
        snprintf(w, sizeof w, "a view cannot read the catalog view pg_catalog.%s", nv[i]);
        snprintf(q, sizeof q, "CREATE VIEW vn%zu AS SELECT %s FROM pg_catalog.%s", i, nc[i], nv[i]);
        REFUSED(q, w);
        snprintf(q, sizeof q, "CREATE VIEW vm%zu AS SELECT p.id FROM p WHERE p.id IN (SELECT COUNT(*) FROM pg_catalog.%s)", i,
                 nv[i]);
        REFUSED(q, w);
        snprintf(q, sizeof q, "ALTER TABLE p ADD CONSTRAINT p_c%zu CHECK (id > (SELECT COUNT(*) FROM pg_catalog.%s))", i, nv[i]);
        bad += !run_in(&g_s, q);
        snprintf(q, sizeof q, "CREATE TABLE dz%zu (id INT64 PRIMARY KEY, n INT64 DEFAULT (SELECT COUNT(*) FROM pg_catalog.%s))",
                 i, nv[i]);
        bad += !run_in(&g_s, q);
        snprintf(q, sizeof q, "CREATE TABLE gz%zu (id INT64 PRIMARY KEY, g INT64 GENERATED ALWAYS AS ((SELECT COUNT(*) FROM "
                 "pg_catalog.%s)) STORED)", i, nv[i]);
        bad += !run_in(&g_s, q);
    }
    SOFT(bad == 0); /* each refused */
    EXPECT("SELECT COUNT(*) FROM pg_catalog.pg_class WHERE relname LIKE 'dz%' OR relname LIKE 'gz%' OR relname LIKE 'vn%' OR "
           "relname LIKE 'vm%'", "count\n0\n");
    EXPECT("SELECT relchecks FROM pg_catalog.pg_class WHERE relname = 'p'", "relchecks\n1\n"); /* (no CHECK added) */
    e4_close(db);
}

const test_case e4_tests[] = {
    {"e4_views", t_e4_views},       {"e4_asof", t_e4_asof},   {"e4_names", t_e4_names}, {"e4_refusals", t_e4_refusals},
    {"e4_serializable", t_e4_serializable}, {"e4_privs", t_e4_privs}, {"e4_probe", t_e4_probe},
    {"e4_ceiling", t_e4_ceiling}, {"e4_contexts", t_e4_contexts}, {"e4_writes", t_e4_writes}, {"e4_retire", t_e4_retire}, {"e4_keynames", t_e4_keynames},
    {"e4_pg_catalog", t_e4_pg_catalog},
    {"e4_pg_constraint", t_e4_pg_constraint}, {"e4_pg_constraint_f2", t_e4_pg_constraint_f2}, /* P3 (D42 #6) */
    {"e4_pg_fk_actions", t_e4_pg_fk_actions}, /* chain13: RESTRICT and SET DEFAULT */
    {"e4_pg_names", t_e4_pg_names}, {"e4_pg_relation", t_e4_pg_relation}, {"e4_pg_relation_f2", t_e4_pg_relation_f2},
    {"e4_pg_am_class", t_e4_pg_am_class}, {"e4_pg_settings", t_e4_pg_settings}, /* D42 #6, arrays slice A */
    {"e4_pg_indexdef", t_e4_pg_indexdef}, {"e4_pgjdbc_meta", t_e4_pgjdbc_meta},
    {"e4_pg_role_a", t_e4_pg_role_a}, /* (the coordinator's 17:3x) */
    {"e4_pg_arrays", t_e4_pg_arrays}, /* D42 #6: catalog arrays, stage 1 */
    {"e4_psql_d", t_e4_psql_d}, {"e4_psql_headers", t_e4_psql_headers}, /* psql4: psql 14's \d */
};
const size_t e4_ntests = sizeof e4_tests / sizeof *e4_tests;
