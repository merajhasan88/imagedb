/* format 2, slice 1a (docs/format-2-step.md): the step and its gate. imdb_upgrade commits a FORMAT_STEP alone and synced,
 * then META 6; the copy reopens as format 2, its rows as they were, VERIFY and the auditor taking it; a full replay meets
 * the op once; a crash between the op and META (META put back to 5) is finished by the next writable open and left so by
 * a read-only one; the refusals (no tests' switch, another format, twice, inside a transaction, a replica). */
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>

#include "../../src/backup.h"
#include "../../src/rewind.h"
#include "../../src/db_internal.h"
#include "../../src/sql.h"
#include "thelp.h"

static imdb_session g_s;


static int f2_run(const char *sql)
{
    imdb_result r;
    imdb_err_clear(&g_e);
    int rc = imdb_exec_one(&g_s, sql, strlen(sql), NULL, 0, &r, &g_e);
    if (!rc) imdb_result_free(&r);
    return rc;
}

static int64_t f2_count(const char *sql)
{
    imdb_result r;
    imdb_err_clear(&g_e);
    if (imdb_exec_one(&g_s, sql, strlen(sql), NULL, 0, &r, &g_e)) return -1;
    int64_t v = r.nrows == 1 && r.ncols == 1 && !r.cells[0].null ? r.cells[0].v.i : -1;
    imdb_result_free(&r);
    return v;
}

static imdb_db *f2_open(const char *dir, bool ro)
{
    imdb_open_opts o = {.sync = 1, .read_only = ro};
    imdb_db *db = NULL;
    imdb_err e = {0};
    if (imdb_open(dir, &o, &db, &e)) {
        fprintf(stderr, "    open %s: %s\n", dir, e.msg);
        return NULL;
    }
    imdb_session_init(&g_s, db);
    return db;
}

static void f2_close(imdb_db *db)
{
    imdb_session_close(&g_s);
    imdb_close(db);
}

/* META's first line's version (5 or 6), or 0 */
static int meta_version(const char *dir)
{
    char p[1024], buf[32] = "";
    snprintf(p, sizeof p, "%s/META", dir);
    FILE *f = fopen(p, "r");
    if (!f) return 0;
    if (!fgets(buf, sizeof buf, f)) buf[0] = 0;
    fclose(f);
    return !strcmp(buf, "imagedb-meta 6\n") ? 6 : !strcmp(buf, "imagedb-meta 5\n") ? 5 : 0;
}

static int f2_audit(const char *dir) /* 1: no auditor in this build (IMDB_AUDIT_BIN) */
{
    const char *bin = getenv("IMDB_AUDIT_BIN");
    if (!bin || !*bin) return 1;
    char cmd[1600];
    snprintf(cmd, sizeof cmd, "'%s' verify '%s' >/dev/null 2>&1", bin, dir);
    return system(cmd) == 0;
}

static int f2_verify(imdb_db *db)
{
    imdb_verify_report vr;
    memset(&vr, 0, sizeof vr);
    imdb_err_clear(&g_e);
    int rc = imdb_verify(db, &vr, &g_e);
    if (rc) fprintf(stderr, "    verify: %s\n", g_e.msg);
    return rc;
}

static void t_format2_upgrade(void)
{
    const char *dir = test_tmpdir();
    imdb_err e = {0};
    CHECK(imdb_init(dir, false, NULL, &e) == 0);
    imdb_db *db = f2_open(dir, false);
    CHECK(db);
    if (!db) return;
    CHECK(f2_run("CREATE TABLE t (id INT64 PRIMARY KEY, v TEXT)") == 0);
    CHECK(f2_run("INSERT INTO t VALUES (1, 'a'), (2, 'b')") == 0);
    CHECK(db->format == 1 && meta_version(dir) == 5);
    unsetenv("IMDB_FORMAT2_TESTS");
    CHECK(imdb_upgrade(db, 2, &e) == IMDB_ERR_UNSUPPORTED); /* not reachable until the step is whole */
    setenv("IMDB_FORMAT2_TESTS", "1", 1);
    CHECK(imdb_upgrade(db, 3, &e) == IMDB_ERR_INVALID);
    uint64_t seq = db->seq;
    CHECK(imdb_upgrade(db, 2, &e) == 0);
    CHECK(db->format == 2 && db->seq == seq + 1 && meta_version(dir) == 6);
    CHECK(imdb_upgrade(db, 2, &e) == IMDB_ERR_STATE); /* once */
    CHECK(f2_run("INSERT INTO t VALUES (3, 'c')") == 0); /* format 2 writes as format 1 did (slice 1: nothing new taken) */
    CHECK(f2_verify(db) == 0);
    f2_close(db);
    CHECK(f2_audit(dir));
    db = f2_open(dir, false); /* reopened: format 2 by META */
    CHECK(db && db->format == 2 && f2_count("SELECT COUNT(*) FROM t") == 3);
    if (db) f2_close(db);
    rm_lake(dir); /* a full replay meets the FORMAT_STEP once, below META 6's format: no second step */
    db = f2_open(dir, false);
    CHECK(db && db->format == 2 && db->log_format == 2 && f2_count("SELECT COUNT(*) FROM t") == 3);
    if (db) {
        CHECK(f2_verify(db) == 0);
        f2_close(db);
    }
    unsetenv("IMDB_FORMAT2_TESTS");
}

/* a crash between the op's commit and META's rewrite: META put back to 5 by hand */
static void t_format2_finish(void)
{
    const char *dir = test_tmpdir();
    imdb_err e = {0};
    CHECK(imdb_init(dir, false, NULL, &e) == 0);
    imdb_db *db = f2_open(dir, false);
    CHECK(db);
    if (!db) return;
    CHECK(f2_run("CREATE TABLE t (id INT64 PRIMARY KEY)") == 0);
    setenv("IMDB_FORMAT2_TESTS", "1", 1);
    CHECK(imdb_upgrade(db, 2, &e) == 0);
    unsetenv("IMDB_FORMAT2_TESTS");
    imdb_identity id = db->meta;
    f2_close(db);
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    CHECK(dfd >= 0);
    id.format = 1;
    CHECK(dfd >= 0 && imdb_meta_write_at(dfd, &id, false, &e) == 0); /* META 5, the op in the log: a crash's state */
    if (dfd >= 0) close(dfd);
    CHECK(meta_version(dir) == 5);
    rm_lake(dir); /* (the open replays the op, which the published lake would not show it) */
    db = f2_open(dir, true); /* read-only: format 2 by the log, META left as it is */
    CHECK(db && db->format == 2);
    if (db) f2_close(db);
    CHECK(meta_version(dir) == 5);
    db = f2_open(dir, false); /* writable: the step finished */
    CHECK(db && db->format == 2);
    if (db) f2_close(db);
    CHECK(meta_version(dir) == 6);
    CHECK(f2_audit(dir));
}

/* a snapshot published past the step, META put back to 5 (a crash after the op, then a CHECKPOINT before META's rewrite):
 * the open replays no step, but the commit after the snapshot is of log version 4, which says format 2 */
static void t_format2_snapshot_past_step(void)
{
    const char *dir = test_tmpdir();
    imdb_err e = {0};
    CHECK(imdb_init(dir, false, NULL, &e) == 0);
    imdb_db *db = f2_open(dir, false);
    CHECK(db);
    if (!db) return;
    CHECK(f2_run("CREATE TABLE t (id INT64 PRIMARY KEY)") == 0);
    setenv("IMDB_FORMAT2_TESTS", "1", 1);
    CHECK(imdb_upgrade(db, 2, &e) == 0);
    unsetenv("IMDB_FORMAT2_TESTS");
    CHECK(f2_run("CHECKPOINT") == 0);
    CHECK(f2_run("INSERT INTO t VALUES (1)") == 0); /* a log version 4 commit past the snapshot */
    imdb_identity id = db->meta;
    f2_close(db);
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    id.format = 1;
    CHECK(dfd >= 0 && imdb_meta_write_at(dfd, &id, false, &e) == 0);
    if (dfd >= 0) close(dfd);
    db = f2_open(dir, false);
    CHECK(db && db->format == 2 && db->log_format == 2 && f2_count("SELECT COUNT(*) FROM t") == 1); /* by the manifest 22 */
    if (db) {
        CHECK(f2_verify(db) == 0);
        f2_close(db);
    }
    CHECK(meta_version(dir) == 6);
    CHECK(f2_audit(dir));
}

/* slice 1b: the manifest LAKE_HEAD names: its version (21 or 22), or 0 */
static uint32_t head_manifest_version(const char *dir)
{
    char p[900];
    snprintf(p, sizeof p, "%s/LAKE_HEAD", dir);
    size_t hn = 0;
    uint8_t *head = slurp(p, &hn);
    uint32_t v = 0;
    if (head && hn > 65 && head[hn - 1] == '\n') {
        char q[900];
        snprintf(q, sizeof q, "%s/objects/%.64s.man", dir, (const char *)head + hn - 65);
        size_t mn = 0;
        uint8_t *man = slurp(q, &mn);
        if (man && mn > 12 && memcmp(man, "IMDBMAN1", 8) == 0) v = imdb_get_le32(man + 8);
        free(man);
    }
    free(head);
    return v;
}

/* an open expected to fail: its code, the message in g_e */
static int f2_open_fails(const char *dir)
{
    imdb_open_opts o = {.sync = 1};
    imdb_db *db = NULL;
    imdb_err_clear(&g_e);
    int rc = imdb_open(dir, &o, &db, &g_e);
    if (!rc && db) imdb_close(db);
    return rc;
}

/* manifest 21 below the step, 22 past it; a snapshot open of 22 and a full replay re-deriving both publications */
static void t_format2_manifest(void)
{
    const char *dir = test_tmpdir();
    imdb_err e = {0};
    CHECK(imdb_init(dir, false, NULL, &e) == 0);
    imdb_db *db = f2_open(dir, false);
    CHECK(db);
    if (!db) return;
    CHECK(f2_run("CREATE TABLE t (id INT64 PRIMARY KEY, v TEXT)") == 0);
    CHECK(f2_run("INSERT INTO t VALUES (1, 'a'), (2, 'b')") == 0);
    CHECK(f2_run("CHECKPOINT") == 0);
    CHECK(head_manifest_version(dir) == 21);
    setenv("IMDB_FORMAT2_TESTS", "1", 1);
    CHECK(imdb_upgrade(db, 2, &e) == 0);
    unsetenv("IMDB_FORMAT2_TESTS");
    CHECK(f2_run("INSERT INTO t VALUES (3, 'c')") == 0);
    CHECK(f2_run("CREATE UNIQUE INDEX tv ON t (v)") == 0);
    CHECK(f2_run("CHECKPOINT") == 0);
    CHECK(head_manifest_version(dir) == 22);
    CHECK(f2_verify(db) == 0);
    f2_close(db);
    CHECK(f2_audit(dir));
    db = f2_open(dir, false); /* the snapshot open: manifest 22, the format by it */
    CHECK(db && db->format == 2 && db->log_format == 2 && f2_count("SELECT COUNT(*) FROM t") == 3);
    if (db) {
        CHECK(f2_run("INSERT INTO t VALUES (4, 'd')") == 0); /* a log version 4 commit past a snapshot of 22 */
        CHECK(f2_verify(db) == 0);
        f2_close(db);
    }
    rm_lake(dir); /* a full replay publishes the last again: 22, its logged hash */
    db = f2_open(dir, false);
    CHECK(db && db->format == 2 && f2_count("SELECT COUNT(*) FROM t") == 4 && head_manifest_version(dir) == 22);
    if (db) { /* (the retained generation went with the objects, format 1 alike: one more publication names it) */
        CHECK(f2_run("CHECKPOINT") == 0);
        CHECK(f2_verify(db) == 0);
        f2_close(db);
    }
    CHECK(head_manifest_version(dir) == 22);
    CHECK(f2_audit(dir));
}

/* META 6 over a copy whose log and lake never reached format 2: refused, by the engine and the auditor */
/* an idle table across the boundary (the 16:23 review): u untouched from the first CHECKPOINT on, the Iceberg layer on;
 * manifest 22's first publication leaves u's last change (lkey's spans hold no key name), VERIFY and the auditor take the layer */
static void t_format2_idle_iceberg(void)
{
    const char *dir = test_tmpdir();
    imdb_err e = {0};
    CHECK(imdb_init(dir, false, NULL, &e) == 0);
    imdb_open_opts o = {.sync = 1, .iceberg = true};
    imdb_db *db = NULL;
    CHECK(imdb_open(dir, &o, &db, &e) == 0);
    if (!db) return;
    imdb_session_init(&g_s, db);
    CHECK(f2_run("CREATE TABLE t (id INT64 PRIMARY KEY, v TEXT)") == 0);
    CHECK(f2_run("CREATE TABLE u (id INT64 PRIMARY KEY, w INT64)") == 0);
    CHECK(f2_run("INSERT INTO t VALUES (1, 'a')") == 0);
    CHECK(f2_run("INSERT INTO u VALUES (1, 10), (2, 20)") == 0);
    CHECK(f2_run("CHECKPOINT") == 0);
    uint64_t first = db->lake_seq;
    CHECK(head_manifest_version(dir) == 21);
    setenv("IMDB_FORMAT2_TESTS", "1", 1);
    CHECK(imdb_upgrade(db, 2, &e) == 0);
    unsetenv("IMDB_FORMAT2_TESTS");
    CHECK(f2_run("INSERT INTO t VALUES (2, 'b')") == 0);
    CHECK(f2_run("CHECKPOINT") == 0);
    CHECK(head_manifest_version(dir) == 22);
    imdb_manifest m;
    imdb_err em = {0};
    CHECK(imdb_manifest_parse(db->lake_mbytes, db->lake_mlen, &m, &em) == 0 && m.format == 2 && m.nt == 2);
    if (m.nt == 2) CHECK(m.t[1].changed == first && m.t[0].changed == db->lake_seq); /* u idle, t changed */
    imdb_manifest_free(&m);
    CHECK(f2_verify(db) == 0);
    f2_close(db);
    CHECK(f2_audit(dir));
}

static void t_format2_meta_lie(void)
{
    const char *dir = test_tmpdir();
    imdb_err e = {0};
    CHECK(imdb_init(dir, false, NULL, &e) == 0);
    imdb_db *db = f2_open(dir, false);
    CHECK(db);
    if (!db) return;
    CHECK(f2_run("CREATE TABLE t (id INT64 PRIMARY KEY)") == 0);
    imdb_identity id = db->meta;
    f2_close(db);
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    id.format = 2;
    CHECK(dfd >= 0 && imdb_meta_write_at(dfd, &id, false, &e) == 0);
    if (dfd >= 0) close(dfd);
    CHECK(meta_version(dir) == 6);
    char copy[900], why[400] = "";
    snprintf(copy, sizeof copy, "%s.copy", dir);
    CHECK(copy_tree(dir, copy) == 0);
    CHECK(f2_open_fails(dir) == IMDB_ERR_CORRUPT && strstr(g_e.msg, "META says format 2"));
    CHECK(dirs_identical(dir, copy, why, sizeof why)); /* refused before the open writes anything */
    if (why[0]) fprintf(stderr, "    %s\n", why);
    CHECK(!f2_audit(dir) || !getenv("IMDB_AUDIT_BIN"));
}

/* the log versions monotone: a 4 before the step, a 3 after it, each refused by the replay and the auditor */
static void t_format2_logver(void)
{
    const char *dir = test_tmpdir();
    imdb_err e = {0};
    char a[900], b[900];
    snprintf(a, sizeof a, "%s/four", dir);
    snprintf(b, sizeof b, "%s/three", dir);
    CHECK(imdb_init(a, false, NULL, &e) == 0);
    imdb_db *db = f2_open(a, false);
    CHECK(db);
    if (!db) return;
    CHECK(f2_run("CREATE TABLE t (id INT64 PRIMARY KEY)") == 0);
    CHECK(f2_run("INSERT INTO t VALUES (1)") == 0);
    f2_close(db);
    restamp_last(a, 0, IMDB_LOG_VERSION_F2, true); /* a format-1 copy's last commit stamped 4, signed */
    CHECK(f2_open_fails(a) == IMDB_ERR_CORRUPT && strstr(g_e.msg, "log version 4 before the FORMAT_STEP"));
    CHECK(!f2_audit(a) || !getenv("IMDB_AUDIT_BIN"));
    CHECK(imdb_init(b, false, NULL, &e) == 0);
    db = f2_open(b, false);
    CHECK(db);
    if (!db) return;
    CHECK(f2_run("CREATE TABLE t (id INT64 PRIMARY KEY)") == 0);
    setenv("IMDB_FORMAT2_TESTS", "1", 1);
    CHECK(imdb_upgrade(db, 2, &e) == 0);
    unsetenv("IMDB_FORMAT2_TESTS");
    CHECK(f2_run("INSERT INTO t VALUES (1)") == 0);
    f2_close(db);
    restamp_last(b, 0, IMDB_LOG_VERSION, true); /* past the step, stamped 3 */
    CHECK(f2_open_fails(b) == IMDB_ERR_CORRUPT && strstr(g_e.msg, "log version 3 after the FORMAT_STEP"));
    CHECK(!f2_audit(b) || !getenv("IMDB_AUDIT_BIN"));
}

/* a replica follows the step: the op applied, synced, its META 6; its log the primary's byte for byte; a commit after it */
static void t_format2_replica(void)
{
    const char *dir = test_tmpdir();
    imdb_err e = {0};
    char p[900], r[900], st[900], why[300] = "";
    snprintf(p, sizeof p, "%s/primary", dir);
    snprintf(r, sizeof r, "%s/replica", dir);
    snprintf(st, sizeof st, "%s/stream", dir);
    CHECK(imdb_init(p, false, NULL, &e) == 0);
    imdb_db *db = f2_open(p, false);
    CHECK(db);
    if (!db) return;
    CHECK(f2_run("CREATE TABLE t (id INT64 PRIMARY KEY)") == 0);
    CHECK(f2_run("INSERT INTO t VALUES (1)") == 0);
    setenv("IMDB_FORMAT2_TESTS", "1", 1);
    CHECK(imdb_upgrade(db, 2, &e) == 0);
    unsetenv("IMDB_FORMAT2_TESTS");
    CHECK(f2_run("INSERT INTO t VALUES (2)") == 0);
    CHECK(f2_run("CHECKPOINT") == 0);
    CHECK(f2_run("INSERT INTO t VALUES (3)") == 0);
    uint64_t seq = db->seq;
    f2_close(db);
    OK(imdb_init(r, true, p, E));
    CHECK(meta_version(r) == 5);
    OK(ship_to_file(p, 0, st, E));
    imdb_db *rd = NULL;
    imdb_open_opts o = {.sync = 1};
    OK(imdb_open(r, &o, &rd, E));
    if (rd) {
        uint64_t applied = 0;
        OK(apply_file(rd, st, &applied, E));
        CHECK(rd->seq == seq && rd->format == 2 && rd->log_format == 2);
        CHECK(meta_version(r) == 6); /* rewritten at the op, once it was durable */
        imdb_close(rd);
    }
    char lp[920], lr[920];
    snprintf(lp, sizeof lp, "%s/log", p);
    snprintf(lr, sizeof lr, "%s/log", r);
    CHECK(logs_identical(lp, lr, why, sizeof why));
    if (why[0]) fprintf(stderr, "    %s\n", why);
    rd = NULL;
    OK(imdb_open(r, &o, &rd, E)); /* reopened: META 6, the log past the step */
    CHECK(rd && rd->format == 2);
    if (rd) {
        imdb_verify_report vr;
        memset(&vr, 0, sizeof vr);
        CHECK(imdb_verify(rd, &vr, E) == 0);
        imdb_close(rd);
    }
    CHECK(f2_audit(r));
}

/* a full backup of a copy upgraded and checkpointed (its seed a manifest 22, version-4 commits after it), restored: the
 * copy format 2, META 6 at its writable open, VERIFY and the auditor taking it */
static void t_format2_backup(void)
{
    const char *dir = test_tmpdir();
    imdb_err e = {0};
    char p[900], r[900], out[900], kf[900];
    snprintf(p, sizeof p, "%s/primary", dir);
    snprintf(r, sizeof r, "%s/restored", dir);
    snprintf(out, sizeof out, "%s/full.bak", dir);
    snprintf(kf, sizeof kf, "%s/backup.key", dir);
    uint8_t key[IMDB_BACKUP_KEY_LEN], id[32];
    OK(imdb_backup_key_create(kf, id, E));
    OK(imdb_backup_key_load(kf, key, E));
    CHECK(imdb_init(p, false, NULL, &e) == 0);
    imdb_db *db = f2_open(p, false);
    CHECK(db);
    if (!db) return;
    CHECK(f2_run("CREATE TABLE t (id INT64 PRIMARY KEY, v TEXT)") == 0);
    CHECK(f2_run("INSERT INTO t VALUES (1, 'a')") == 0);
    setenv("IMDB_FORMAT2_TESTS", "1", 1);
    CHECK(imdb_upgrade(db, 2, &e) == 0);
    unsetenv("IMDB_FORMAT2_TESTS");
    CHECK(f2_run("INSERT INTO t VALUES (2, 'b')") == 0);
    CHECK(f2_run("CHECKPOINT") == 0);
    CHECK(f2_run("INSERT INTO t VALUES (3, 'c')") == 0);
    uint64_t seq = db->seq;
    f2_close(db);
    imdb_backup_info bi, ri;
    OK(imdb_backup_full(p, out, key, &bi, E));
    CHECK(bi.seed_seq && bi.last_seq == seq);
    const char *files[1] = {out};
    OK(imdb_restore(r, key, files, 1, &ri, E));
    CHECK(ri.last_seq == seq);
    db = f2_open(r, false);
    CHECK(db && db->format == 2 && db->log_format == 2 && f2_count("SELECT COUNT(*) FROM t") == 3);
    if (db) {
        CHECK(f2_verify(db) == 0);
        f2_close(db);
    }
    CHECK(meta_version(r) == 6);
    CHECK(f2_audit(r));
}

static imdb_db *f2_open_cut(const char *dir)
{
    imdb_open_opts o = {.sync = 0, .floor_stride = 1};
    imdb_db *db = NULL;
    imdb_err_clear(&g_e);
    if (imdb_open(dir, &o, &db, &g_e)) {
        fprintf(stderr, "    open %s: %s\n", dir, g_e.msg);
        return NULL;
    }
    imdb_session_init(&g_s, db);
    return db;
}

/* the step below a RETIRE's cut (the 16:23 review): FLOOR's manifest 22 the format past it; VERIFY from FLOOR, the
 * auditor's floor seed, a snapshot open of a log whose step is gone, a fresh replica seeded past the cut (META 5 at its
 * init, 6 once its open finds the seed's manifest 22), then following */
static void t_format2_cut(void)
{
    const char *dir = test_tmpdir();
    char p[900], r[900], sf[900];
    snprintf(p, sizeof p, "%s/p", dir);
    snprintf(r, sizeof r, "%s/r", dir);
    snprintf(sf, sizeof sf, "%s/stream", dir);
    imdb_err e = {0};
    CHECK(imdb_init(p, false, NULL, &e) == 0);
    imdb_db *db = f2_open_cut(p);
    CHECK(db);
    if (!db) return;
    db->no_auto_retire = true;
    CHECK(f2_run("CREATE TABLE a (id INT64 PRIMARY KEY, v INT64) RETENTION 10 SECONDS") == 0);
    CHECK(f2_run("INSERT INTO a VALUES (1, 0), (2, 0)") == 0);
    setenv("IMDB_FORMAT2_TESTS", "1", 1);
    CHECK(imdb_upgrade(db, 2, &e) == 0); /* in the first segment, which the cut removes */
    unsetenv("IMDB_FORMAT2_TESTS");
    for (int i = 1; i <= 3; i++) {
        char q[100];
        snprintf(q, sizeof q, "UPDATE a SET v = %d WHERE id = 1", i);
        CHECK(f2_run(q) == 0);
    }
    CHECK(f2_run("CHECKPOINT") == 0); /* the first segment ends */
    uint64_t first = db->seq + 1;
    CHECK(f2_run("UPDATE a SET v = 100 WHERE id = 1") == 0);
    CHECK(f2_run("CHECKPOINT") == 0);
    imdb_clock_offset(15 * 1000000LL);
    CHECK(f2_count("SELECT COUNT(*) FROM a") == 2); /* the policy: the horizon to the second segment's start */
    imdb_err_clear(&g_e);
    CHECK(imdb_retire(db, first - 1, &g_e) == 0);
    if (g_e.code) fprintf(stderr, "    retire: %s\n", g_e.msg);
    CHECK(f2_verify(db) == 0);
    uint64_t pseq = db->seq;
    f2_close(db);
    db = f2_open_cut(p); /* the snapshot open: the log begins past the step */
    CHECK(db && db->log_floor > 0 && db->format == 2 && db->log_format == 2);
    if (db) {
        CHECK(f2_run("INSERT INTO a VALUES (3, 3)") == 0); /* a 4 past the floor */
        CHECK(f2_verify(db) == 0);
        pseq = db->seq;
        f2_close(db);
    }
    CHECK(f2_audit(p));
    OK(imdb_init(r, true, p, E));
    CHECK(meta_version(r) == 5);
    OK(ship_to_file(p, 0, sf, E)); /* past the cut: a seed */
    imdb_db *rd = f2_open_cut(r);
    CHECK(rd);
    if (!rd) return;
    uint64_t applied = 0;
    OK(apply_file(rd, sf, &applied, E));
    uint64_t S = rd->seeded;
    imdb_session_close(&g_s);
    imdb_close(rd);
    CHECK(S > 0);
    rd = f2_open_cut(r); /* the seed's manifest 22: format 2, META rewritten */
    CHECK(rd && rd->format == 2 && rd->log_format == 2);
    if (rd) {
        imdb_session_close(&g_s);
        imdb_close(rd);
    }
    CHECK(meta_version(r) == 6);
    OK(ship_to_file(p, S, sf, E)); /* then following: version-4 commits past the seed */
    rd = f2_open_cut(r);
    CHECK(rd);
    if (!rd) return;
    OK(apply_file(rd, sf, &applied, E));
    CHECK(rd->seq == pseq && rd->format == 2);
    CHECK(f2_verify(rd) == 0);
    f2_close(rd);
    CHECK(f2_audit(r));
}

typedef struct f2buf {
    uint8_t *p;
    size_t len, cap, off;
} f2buf;

static int f2_write(void *ctx, const void *b, size_t n, imdb_err *e)
{
    f2buf *m = ctx;
    if (m->len + n > m->cap) {
        size_t c = (m->len + n) * 2;
        uint8_t *q = realloc(m->p, c);
        if (!q) return imdb_fail(e, IMDB_ERR_NOMEM, "test buffer");
        m->p = q;
        m->cap = c;
    }
    memcpy(m->p + m->len, b, n);
    m->len += n;
    return IMDB_OK;
}

static int f2_read(void *ctx, void *b, size_t n, size_t *got, imdb_err *e)
{
    (void)e;
    f2buf *m = ctx;
    size_t k = m->len - m->off < n ? m->len - m->off : n;
    memcpy(b, m->p + m->off, k);
    m->off += k;
    *got = k;
    return IMDB_OK;
}

/* rewind refuses a FORMAT_STEP past the fork (a copy never goes back a format), the copy untouched */
static void t_format2_rewind(void)
{
    const char *dir = test_tmpdir();
    char p[900], q[900], qc[900], why[400] = "";
    snprintf(p, sizeof p, "%s/p", dir);
    snprintf(q, sizeof q, "%s/q", dir);
    snprintf(qc, sizeof qc, "%s/q.copy", dir);
    imdb_err e = {0};
    CHECK(imdb_init(p, false, NULL, &e) == 0);
    imdb_db *db = f2_open(p, false);
    CHECK(db);
    if (!db) return;
    CHECK(f2_run("CREATE TABLE t (id INT64 PRIMARY KEY)") == 0);
    CHECK(f2_run("INSERT INTO t VALUES (1)") == 0);
    f2_close(db);
    CHECK(copy_tree(p, q) == 0); /* the same history to here: the fork */
    db = f2_open(p, false);
    CHECK(db);
    if (!db) return;
    CHECK(f2_run("INSERT INTO t VALUES (2)") == 0); /* the primary's own commit past the fork */
    f2_close(db);
    db = f2_open(q, false);
    CHECK(db);
    if (!db) return;
    setenv("IMDB_FORMAT2_TESTS", "1", 1);
    CHECK(imdb_upgrade(db, 2, &e) == 0); /* the copy's: the step past the fork */
    unsetenv("IMDB_FORMAT2_TESTS");
    CHECK(f2_run("INSERT INTO t VALUES (3)") == 0);
    f2_close(db);
    CHECK(copy_tree(q, qc) == 0);
    imdb_rewind *rw = NULL;
    imdb_rewind_report rep;
    memset(&rep, 0, sizeof rep);
    imdb_err_clear(&g_e);
    CHECK(imdb_rewind_begin(q, &rw, &rep, &g_e) == 0 && rw);
    if (rw) {
        f2buf m = {0};
        imdb_sink s = {f2_write, &m};
        imdb_err_clear(&g_e);
        CHECK(imdb_ship_hashes(p, 0, &s, &g_e) == 0);
        imdb_err_clear(&g_e);
        char save[920];
        snprintf(save, sizeof save, "%s/saved", dir);
        int rc = imdb_rewind_run(rw, 0, f2_read, &m, save, true, &rep, &g_e);
        if (rc != IMDB_ERR_STATE || !strstr(g_e.msg, "is the FORMAT_STEP to format 2")) fprintf(stderr, "    rewind: %d %s\n", rc, g_e.msg);
        imdb_rewind_end(rw);
        free(m.p);
        CHECK(rc == IMDB_ERR_STATE && strstr(g_e.msg, "is the FORMAT_STEP to format 2"));
    }
    CHECK(dirs_identical(q, qc, why, sizeof why)); /* refused before anything changed */
    if (why[0]) fprintf(stderr, "    %s\n", why);
}

/* the snapshot rule's refusal (the 16:54 review): a manifest 22 recorded by a commit re-signed as version 3; the snapshot
 * refused by its rule, then the whole log's replay refusing the 3 past the step, the snapshot's reason in its words */
static void t_format2_snapshot_lver(void)
{
    const char *dir = test_tmpdir();
    imdb_err e = {0};
    CHECK(imdb_init(dir, false, NULL, &e) == 0);
    imdb_db *db = f2_open(dir, false);
    CHECK(db);
    if (!db) return;
    CHECK(f2_run("CREATE TABLE t (id INT64 PRIMARY KEY)") == 0);
    setenv("IMDB_FORMAT2_TESTS", "1", 1);
    CHECK(imdb_upgrade(db, 2, &e) == 0);
    unsetenv("IMDB_FORMAT2_TESTS");
    CHECK(f2_run("INSERT INTO t VALUES (1)") == 0);
    CHECK(f2_run("CHECKPOINT") == 0); /* the last commit: its manifest 22 */
    f2_close(db);
    CHECK(head_manifest_version(dir) == 22);
    restamp_last(dir, 0, IMDB_LOG_VERSION, true);
    int rc = f2_open_fails(dir);
    if (rc != IMDB_ERR_CORRUPT || !strstr(g_e.msg, "manifest 22 recorded by a commit of log version 3"))
        fprintf(stderr, "    open: %d %s\n", rc, g_e.msg);
    CHECK(rc == IMDB_ERR_CORRUPT && strstr(g_e.msg, "manifest 22 recorded by a commit of log version 3") &&
          strstr(g_e.msg, "log version 3 after the FORMAT_STEP"));
    CHECK(!f2_audit(dir) || !getenv("IMDB_AUDIT_BIN"));
}

const test_case format2_tests[] = {
    {"format2_snapshot_lver", t_format2_snapshot_lver},
    {"format2_cut", t_format2_cut},
    {"format2_rewind", t_format2_rewind},
    {"format2_backup", t_format2_backup},
    {"format2_manifest", t_format2_manifest},
    {"format2_idle_iceberg", t_format2_idle_iceberg},
    {"format2_meta_lie", t_format2_meta_lie},
    {"format2_logver", t_format2_logver},
    {"format2_replica", t_format2_replica},
    {"format2_snapshot_past_step", t_format2_snapshot_past_step},
    {"format2_upgrade", t_format2_upgrade},
    {"format2_finish", t_format2_finish},
};
const size_t format2_ntests = sizeof format2_tests / sizeof *format2_tests;
