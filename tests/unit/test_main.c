#include <errno.h>
#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../../src/backup.h"
#include "../../src/db.h"
#include "../../src/lake.h"
#include "../../src/sql.h"
#include "../../server/spool.h"
#include "../../server/srv.h"
#include "test.h"

int g_test_failed;
const char *g_test_current = ""; /* 2b-3: the running test's name (a slow wait names it) */
char g_errmsg[512];
static uint64_t g_rng;
static char g_tmp[512];
static char g_tmproot[400];
static int g_tmpcount;

void test_fail(const char *file, int line, const char *what)
{
    fprintf(stderr, "    FAIL %s:%d: %s\n", file, line, what);
    g_test_failed = 1;
}

void test_seed(uint64_t s) { g_rng = 0x9E3779B97F4A7C15ull ^ (s + 1) * 0xBF58476D1CE4E5B9ull; }

uint64_t test_rand(void)
{
    uint64_t x = g_rng;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    return g_rng = x;
}

void test_rand_bytes(void *p, size_t n)
{
    uint8_t *q = p;
    for (size_t i = 0; i < n; i++) q[i] = (uint8_t)(test_rand() >> 24);
}

static int rm_cb(const char *path, const struct stat *sb, int flag, struct FTW *ftw)
{
    (void)sb; (void)flag; (void)ftw;
    return remove(path);
}

const char *test_tmpdir(void)
{
    snprintf(g_tmp, sizeof g_tmp, "%s/t%04d", g_tmproot, g_tmpcount++);
    nftw(g_tmp, rm_cb, 16, FTW_DEPTH | FTW_PHYS);
    if (mkdir(g_tmp, 0700) != 0) {
        fprintf(stderr, "mkdir %s: %s\n", g_tmp, strerror(errno));
        exit(2);
    }
    return g_tmp;
}

struct group {
    const char *name;
    const test_case *t;
    const size_t *n;
};

int main(int argc, char **argv)
{
    const char *base = getenv("IMDB_TEST_TMP");
    snprintf(g_tmproot, sizeof g_tmproot, "%s/imdb-unit-%d", base ? base : "/tmp", (int)getpid());
    mkdir(g_tmproot, 0700);
    struct group groups[] = {
        {"crypto", crypto_tests, &crypto_ntests},
        {"kernels", kernels_tests, &kernels_ntests},
        {"codec", codec_tests, &codec_ntests},
        {"tseg", tseg_tests, &tseg_ntests},
        {"format1", format1_tests, &format1_ntests},
        {"engine", engine_tests, &engine_ntests},
        {"lake", lake_tests, &lake_ntests},
        {"sql", sql_tests, &sql_ntests},
        {"audit", audit_tests, &audit_ntests},
        {"pool", pool_tests, &pool_ntests},
        {"ed25519", ed25519_tests, &ed25519_ntests},
        {"txn", txn_tests, &txn_ntests},
        {"review", review_tests, &review_ntests},
        {"review26", review26_tests, &review26_ntests},
        {"reviewmem", reviewmem_tests, &reviewmem_ntests},
        {"review1105", review1105_tests, &review1105_ntests},
        {"fault", fault_tests, &fault_ntests},
        {"repl", repl_tests, &repl_ntests},
        {"writer", writer_tests, &writer_ntests},
        {"round3", round3_tests, &round3_ntests},
        {"mem", mem_tests, &mem_ntests},
        {"index", index_tests, &index_ntests},
        {"join", join_tests, &join_ntests},
        {"retain", retain_tests, &retain_ntests},
        {"evict", evict_tests, &evict_ntests},
        {"segcache", segcache_tests, &segcache_ntests},
        {"relay", relay_tests, &relay_ntests},
        {"rewind", rewind_tests, &rewind_ntests},
        {"conc", conc_tests, &conc_ntests},
        {"vectors", vectors_tests, &vectors_ntests},
        {"stats", stats_tests, &stats_ntests},
        {"events", events_tests, &events_ntests},
        {"explain", explain_tests, &explain_ntests},
        {"sqlfn", sqlfn_tests, &sqlfn_ntests},
        {"group", group_tests, &group_ntests},
        {"jkind", jkind_tests, &jkind_ntests},
        {"rset", rset_tests, &rset_ntests},
        {"setop", setop_tests, &setop_ntests},
        {"window", window_tests, &window_ntests},
        {"dml", dml_tests, &dml_ntests},
        {"prep", prep_tests, &prep_ntests},
        {"copy", copy_tests, &copy_ntests},
        {"lazy", lazy_tests, &lazy_ntests},
        {"backup", backup_tests, &backup_ntests},
        {"catalogue", catalogue_tests, &catalogue_ntests},
        {"expr", expr_tests, &expr_ntests},
        {"cancel", cancel_tests, &cancel_ntests},
        {"drop", drop_tests, &drop_ntests},
        {"view", view_tests, &view_ntests}, /* P2 S7 */
        {"abind", abind_tests, &abind_ntests}, /* P2 S7b */
        {"qmem", qmem_tests, &qmem_ntests},
        {"ckey", ckey_tests, &ckey_ntests}, /* P2 F4 */
        {"alter", alter_tests, &alter_ntests}, /* P2 F1 */
        {"intw", intw_tests, &intw_ntests}, /* F3a: SMALLINT and INTEGER */
        {"dt", dt_tests, &dt_ntests},       /* F3b: DATE and TIME */
        {"vc", vc_tests, &vc_ntests},       /* F3c: VARCHAR(n) */
        {"def", def_tests, &def_ntests},    /* F2a: clock values and column DEFAULTs */
        {"seq", seq_tests, &seq_ntests},    /* F2a-2: sequences, IDENTITY and SERIAL */
        {"check", check_tests, &check_ntests}, /* F2b-1: CHECK constraints */
        {"gen", gen_tests, &gen_ntests},       /* F2c: generated columns */
        {"fk", fk_tests, &fk_ntests},          /* F2b-2: FOREIGN KEYs */
        {"ub", ub_tests, &ub_ntests},          /* F3d: UUID and BYTEA */
        {"dec38", dec38_tests, &dec38_ntests}, /* F3e: NUMERIC to 38 digits */
        {"iv", iv_tests, &iv_ntests},          /* F3f: INTERVAL */
        {"enum", enum_tests, &enum_ntests},    /* F3g: ENUM types */
        {"role", role_tests, &role_ntests},    /* L: roles and grants */
        {"priv", priv_tests, &priv_ntests},    /* N1e: privileges enforced */
        {"ro", ro_tests, &ro_ntests},          /* N2a slice 3a: READ ONLY transactions */
        {"e3", e3_tests, &e3_ntests},          /* E3: SERIALIZABLE */
        {"e4", e4_tests, &e4_ntests},          /* E4: the catalog views */
        {"trunc", trunc_tests, &trunc_ntests}, /* s94: TRUNCATE */
        {"pgsyn", pgsyn_tests, &pgsyn_ntests}, /* s97: PostgreSQL's syntax its clients send */
        {"format2", format2_tests, &format2_ntests}, /* format 2: the step (docs/format-2-step.md) */
        {"keyless", keyless_tests, &keyless_ntests}, /* format 2, slice 2: keyless tables */
        {"charn", charn_tests, &charn_ntests}, /* format 2, slice 5: CHAR(n) */
        {"srf", srf_tests, &srf_ntests}, /* D42 #6: generate_series in FROM */
        {"describe", describe_tests, &describe_ntests}, /* N2a: imdb_describe */
        {"pgfe", pgfe_tests, &pgfe_ntests}, /* N2a slice 1: PostgreSQL's protocol 3.0 */
        {"pq", pq_tests, &pq_ntests},          /* F5: the canonical Parquet subset's codec */
        {"ice", ice_tests, &ice_ntests},       /* F5c: the Iceberg v3 layer per copy */
        {"tz", tz_tests, &tz_ntests}, /* P2: time zones */
        {"tzsql", tzsql_tests, &tzsql_ntests}, /* P2: time zones through the engine */
        {"wire", wire_tests, &wire_ntests},    /* N1a: IMDBWIR1's codec */
        {"conv", conv_tests, &conv_ntests},    /* N1b: results and parameters to and from the wire */
        {"pbind", pbind_tests, &pbind_ntests},  /* N1b: a parameter as the literal of its value */
        {"server", server_tests, &server_ntests}, /* N1b: the server on its socket, through the C client */
        {"tls", tls_tests, &tls_ntests},          /* N1c: TLS 1.3 on TCP */
    };
    int failed = 0, run = 0;
    const char *only = getenv("IMDB_TEST_GROUP"); /* s104: that group alone, by its exact name (a run a group a process) */
    for (size_t g = 0; g < sizeof groups / sizeof *groups; g++) {
        for (size_t i = 0; i < *groups[g].n; i++) {
            const test_case *tc = &groups[g].t[i];
            if (argc > 1 && !strstr(tc->name, argv[1]) && strcmp(argv[1], groups[g].name) != 0) continue;
            if (only && strcmp(only, groups[g].name) != 0) continue;
            g_rng = 0x9E3779B97F4A7C15ull ^ (uint64_t)(i + 1) * 0xBF58476D1CE4E5B9ull;
            g_test_failed = 0;
            g_test_current = tc->name;
            imdb_sql_set_window_reference(false); /* P2 S12: the sliding frames, but where a test asks for the reference */
            imdb_seg_load_hook(NULL, NULL);        /* P2 S14: no load held, but where a test holds them */
            imdb_clock_offset(0);      /* a test that moves the clock (expiry) moves it for itself only */
            imdb_clock_freeze(0);      /* and one that froze it */
            imdb_backup_test_between(NULL, NULL); /* a test that cuts between a backup's parts does it for itself only */
            imdb_sql_set_sort_hook(NULL, NULL);    /* 2b-2b: the sort's knobs and the server's, so a test that failed with */
            imdb_sql_set_sort_run(0);              /* one set leaves it set for no later test */
            imdb_sql_set_sort_reference(false);
            imdb_sql_set_sort_noab(false);         /* sortpg: no image (the old path), no in-order pass, the timers */
            imdb_sql_set_sort_topk(0);             /* topk: the top-k where taken */
            imdb_sql_set_sort_nopre(false);
            imdb_sql_set_add_unchecked(false);
            imdb_sql_set_view_unchecked(false);
            imdb_sql_set_join_project(getenv("IMDB_JOIN_PROJECT") != NULL); /* N slice 2a: projected where its tables pass
                                                   * 64 columns (IMDB_JOIN_PROJECT: every join, the suite on the map) */
            imdb_sql_sort_time(false);
            imdbs_test_reply_hold(0);
            imdbs_test_count_hold(0);
            imdbs_test_copy_hold(0);
            imdbs_test_wake_hold(0);
            imdbs_test_frame_hold(0);
            imdb_test_group_hold(0);
            imdb_test_group_delay(0);
            imdb_test_group_age(0);
            imdbs_test_no_idle_sync(false);
            imdbsp_no_release(false);
            imdbsp_no_tmpfile(false);
            imdbsp_fail_at(0);
            imdbsp_test_free(IMDBSP_FREE_DATA, -1);
            imdbsp_test_free(IMDBSP_FREE_SPOOL, -1);
            g_errmsg[0] = 0;
            printf("[%s] %s\n", groups[g].name, tc->name);
            fflush(stdout);
            uint64_t heap = imdb_heap_bytes();
            tc->fn();
            run++;
            /* every block the test's engine calls took is freed by its end (util.h): more left is a leak,
             * or a free that bypassed imdb_free; fewer, imdb_free given a block the helpers never charged */
            uint64_t left = imdb_heap_bytes();
            if (left != heap) {
                fprintf(stderr, "    FAIL heap drift: %+lld bytes held after the test\n", (long long)(left - heap));
                g_test_failed = 1;
            }
            if (g_test_failed) failed++;
        }
    }
    nftw(g_tmproot, rm_cb, 16, FTW_DEPTH | FTW_PHYS);
    printf("%d tests, %d failed\n", run, failed);
    return failed ? 1 : 0;
}
