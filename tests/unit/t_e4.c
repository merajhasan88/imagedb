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

const test_case e4_tests[] = {
    {"e4_views", t_e4_views},       {"e4_asof", t_e4_asof},   {"e4_names", t_e4_names}, {"e4_refusals", t_e4_refusals},
    {"e4_serializable", t_e4_serializable}, {"e4_privs", t_e4_privs}, {"e4_probe", t_e4_probe},
    {"e4_ceiling", t_e4_ceiling}, {"e4_contexts", t_e4_contexts}, {"e4_writes", t_e4_writes}, {"e4_retire", t_e4_retire}, {"e4_keynames", t_e4_keynames},
    {"e4_pg_catalog", t_e4_pg_catalog},
    {"e4_pg_constraint", t_e4_pg_constraint}, {"e4_pg_constraint_f2", t_e4_pg_constraint_f2}, /* P3 (D42 #6) */
    {"e4_pg_fk_actions", t_e4_pg_fk_actions}, /* chain13: RESTRICT and SET DEFAULT */
    {"e4_pg_names", t_e4_pg_names}, {"e4_pg_relation", t_e4_pg_relation}, {"e4_pg_relation_f2", t_e4_pg_relation_f2},
};
const size_t e4_ntests = sizeof e4_tests / sizeof *e4_tests;
