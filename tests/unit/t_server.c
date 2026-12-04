/* N1b: the server on its Unix-domain socket (server/srv.c) through the C client (client/client.c): authentication's
 * one path for every refusal and an unknown name's stable salt; a later version answered with the server's head;
 * statements, batches, parameters, PREPARE and EXECUTE, pipelined requests and their replies in order; a write's
 * commit in DONE, never a maintenance commit; transactions across sessions and READY's states; CANCEL; a client that
 * leaves mid-statement; roles changed through the server and seen at the next connection; protocol errors; the stop;
 * and many clients at once against a model. Every reply is read as a driver reads it: by the codec, strictly. */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../../client/imagedb_client.h"
#include "../../server/conv.h"
#include "../../server/spool.h"
#include "../../src/scram.h"
#include "../../src/sha256.h"
#include "../../server/srv.h"
#include "../../server/tls.h"
#include "../../src/db.h"
#include "../../src/fsio.h"
#include "../../src/sql.h"
#include "test.h"

static char g_sock[200];
static uint64_t g_ckpt; /* the next serve's size-triggered CHECKPOINT (0: the default) */
static int g_sync;      /* the next serve's sync (0: none) */
static bool g_nomem;    /* 2c: the next serve's database without a memory budget (superusers alone log in); else 2 GiB */
static bool g_f2;        /* format 2, slice 5: the next serve's database stepped to format 2 (IMDB_FORMAT2_TESTS for the step) */
static const char *g_events; /* 2b-2b: the next serve's event log (NULL: none) */
static const char *g_stats;  /* the counters' export: the next serve's --stats file (NULL: none) */
static int64_t g_blocks; /* the wire's live blocks before the server: the same after it and every client are gone */
static bool g_tcp;       /* N1c: the tests run again over TCP with TLS 1.3 (login by the pin) */
static bool g_pg_tls;    /* N2a slice 3b: the v3 tests again over TCP and TLS 1.3 (an SSLRequest, then the handshake) */
static bool g_pg_sha384;  /* slice 3b: the next serve's server.crt re-signed with SHA-384 by its CA (no tls-server-end-point) */
static uint16_t g_pg_port;
static char g_pg_ca[320];
static uint16_t g_port;
static uint8_t g_pin[32];
static bool g_nospool;    /* N1d: the next serve has no spool directory (COPY refused by name) */
static char g_spool[300]; /* N1d: the spool directory serve gives the server */
static char g_dbdir[256]; /* N1d: the database serve made (test_tmpdir names a new directory at each call) */
static uint8_t *g_out;    /* N1d: COPY_OUT's bytes gathered by read_reply when set (the test's own buffer) */
static size_t g_outlen, g_outcap;

static int sql_run(imdb_db *db, const char *sql)
{
    imdb_session s;
    imdb_session_init(&s, db);
    imdb_result r;
    imdb_err e = {0};
    int rc = imdb_exec_one(&s, sql, strlen(sql), NULL, 0, &r, &e);
    imdb_result_free(&r);
    imdb_session_close(&s);
    if (rc) fprintf(stderr, "    %s: %s\n", sql, e.msg);
    return rc;
}

/* a database with the roles the tests log in as, served on a socket in the test's directory */
static imdb_db *serve(imdbs **s, const imdbs_opts *extra)
{
    const char *dir = test_tmpdir();
    char dbdir[256];
    snprintf(dbdir, sizeof dbdir, "%s/db", dir);
    snprintf(g_dbdir, sizeof g_dbdir, "%s", dbdir);
    snprintf(g_sock, sizeof g_sock, "%s/s", dir);
    if (strlen(g_sock) >= sizeof(((struct sockaddr_un *)0)->sun_path)) return NULL; /* 107 bytes at most */
    imdb_err e = {0};
    if (imdb_init(dbdir, false, NULL, &e)) return NULL;
    bool group = getenv("IMDB_SRV_GROUP") != NULL; /* (group commit under every test: synchronous, deferred, held) */
    if (group) g_sync = 1;
    if (getenv("IMDB_SRV_GROUP_HOLD_US")) /* (every group's sync slower: held replies meet KILL, COPY, cancel, the stop) */
        imdb_test_group_delay((uint32_t)atoi(getenv("IMDB_SRV_GROUP_HOLD_US")));
    imdb_open_opts o = {.sync = g_sync, .checkpoint_bytes = g_ckpt, .events_path = g_events, .stats_path = g_stats,
                        .mem_limit = g_nomem ? 0 : (2ull << 30)}; /* 2c: a budget opens a role's logins */
    g_events = NULL;
    g_stats = NULL;
    g_sync = 0;
    g_ckpt = 0;
    g_nomem = false;
    imdb_db *db = NULL;
    if (imdb_open(dbdir, &o, &db, &e)) return NULL;
    if (g_f2) { /* format 2, slice 5 */
        g_f2 = false;
        setenv("IMDB_FORMAT2_TESTS", "1", 1);
        int up = imdb_upgrade(db, 2, &e);
        unsetenv("IMDB_FORMAT2_TESTS");
        if (up) return NULL;
    }
    static const char *const roles[] = {"CREATE ROLE admin LOGIN SUPERUSER PASSWORD 'pw-admin'",
                                        "CREATE ROLE nologin SUPERUSER PASSWORD 'pw'",
                                        "CREATE ROLE plain LOGIN PASSWORD 'pw'",
                                        "CREATE ROLE nopass LOGIN SUPERUSER"};
    for (size_t i = 0; i < sizeof roles / sizeof *roles; i++)
        if (sql_run(db, roles[i])) return NULL;
    imdbs_opts so;
    memset(&so, 0, sizeof so);
    if (extra) so = *extra;
    if (group) so.group_commit = true;
    g_blocks = imdbw_live_blocks();
    so.socket_path = g_sock;
    char sdir[300];
    bool pgt = g_pg_tls && so.pg_socket; /* N2a slice 3b: the v3 tests over TCP and TLS 1.3 */
    if (g_tcp || pgt || so.pg_tcp) { /* N1c: a certificate in the test's directory, TCP on an ephemeral port beside the socket */
        snprintf(sdir, sizeof sdir, "%s/sd", dir);
        if (mkdir(sdir, 0700) || imdbt_cert_make(sdir, NULL, 0, g_pin, &e)) return NULL;
        if (g_tcp) so.tcp = "127.0.0.1:0";
        if (pgt) so.pg_tcp = "127.0.0.1:0";
        so.server_dir = sdir;
        snprintf(g_pg_ca, sizeof g_pg_ca, "%s/tls/ca.crt", sdir);
    }
    if (g_pg_sha384) { /* slice 3b: a certificate tls-server-end-point does not reach (RFC 5929: SHA-256 alone here) */
        g_pg_sha384 = false;
        char kp[340], cp[340];
        snprintf(kp, sizeof kp, "%s/tls/ca.key", sdir), snprintf(cp, sizeof cp, "%s/tls/server.crt", sdir);
        FILE *f = fopen(kp, "r");
        EVP_PKEY *k = f ? PEM_read_PrivateKey(f, NULL, NULL, NULL) : NULL;
        if (f) fclose(f);
        f = fopen(cp, "r");
        X509 *x = f ? PEM_read_X509(f, NULL, NULL, NULL) : NULL;
        if (f) fclose(f);
        bool ok = k && x && X509_sign(x, k, EVP_sha384()) > 0 && (f = fopen(cp, "w")) && PEM_write_X509(f, x);
        if (f) fclose(f);
        X509_free(x), EVP_PKEY_free(k);
        if (!ok) return NULL;
    }
    if (!so.spool_dir && !g_nospool) { /* N1d: COPY's spool beside the database */
        snprintf(g_spool, sizeof g_spool, "%s/spool", dir);
        so.spool_dir = g_spool;
    }
    g_nospool = false;
    memset(so.secret, 0x42, sizeof so.secret);
    if (imdbs_start(db, &so, s, &e)) {
        fprintf(stderr, "    imdbs_start: %s\n", e.msg);
        imdb_close(db);
        return NULL;
    }
    g_port = imdbs_tcp_port(*s);
    g_pg_port = imdbs_pg_tcp_port(*s);
    if (getenv("IMDB_SRV_HOLD_US")) imdbs_test_reply_hold((uint32_t)atoi(getenv("IMDB_SRV_HOLD_US"))); /* (a group run under the hold) */
    if (getenv("IMDB_SRV_COUNT_HOLD_US")) imdbs_test_count_hold((uint32_t)atoi(getenv("IMDB_SRV_COUNT_HOLD_US")));
    return db;
}

static void unserve(imdb_db *db, imdbs *s)
{
    imdb_err e = {0};
    SOFT(imdbs_stop(s, &e) == 0);
    imdb_close(db);
    SOFT(imdbw_live_blocks() == g_blocks); /* every block the server and its clients took, freed */
}

static _Thread_local imdb_err g_login_err; /* the calling thread's last login's failure (server_clients logs in from 40) */

static imdbc *login(const char *user, const char *pw)
{
    imdbc *c = NULL;
    imdb_err e = {0};
    imdb_err_clear(&g_login_err);
    int rc;
    if (g_tcp) { /* N1c: TLS 1.3 on TCP, the server's key pinned */
        char port[8];
        snprintf(port, sizeof port, "%u", (unsigned)g_port);
        imdbc_tls t = {NULL, g_pin};
        rc = imdbc_connect_tcp("127.0.0.1", port, &t, user, pw, strlen(pw), &c, &e);
    } else {
        rc = imdbc_connect(g_sock, user, pw, strlen(pw), &c, &e);
    }
    if (rc) {
        g_login_err = e;
        return NULL;
    }
    imdbc_set_timeout(c, 20000); /* a server that stops answering fails the test, never hangs it */
    return c;
}

/* a login answered and then refused, held open as a raw client would hold it: connect returns at the verdict, the
 * refusal's ERROR left unread (imdbc_test_no_session, this thread's connects alone) */
static imdbc *held_login(const char *user, const char *pw)
{
    imdbc_test_no_session(true);
    imdbc *c = login(user, pw);
    imdbc_test_no_session(false);
    return c;
}

/* a reply read whole, to its READY: each statement's rows rendered as text, its DONE's fields, an ERROR's. Every one is
 * declared = {0}: a send that failed leaves it unread, and a reply as the stack held it once passed for an admission (D34) */
typedef struct reply {
    int rc;              /* the client's: IMDB_OK, or the connection's failure */
    uint32_t ndone, nerr, nrows, ncols_msgs;
    uint32_t err_code, err_index;
    char err[512];
    uint8_t state;
    uint64_t count;      /* the last DONE's */
    bool has_write, has_read;
    uint64_t write_commit, read_commit;
    uint8_t write_hash[32];
    char status[256];
    char text[8192];     /* rows as "v|v|v\n" */
    size_t tlen;
    bool pong;
    uint32_t nwarn;
    bool warn_before_done; /* a WARNING came before its statement's DONE */
    bool copy_in;          /* N1d: COPY_IN came (read_reply returns at it: the caller sends the data) */
    uint64_t nout;         /* COPY_OUT's bytes */
    char seq[256];         /* the replies' kinds in order: C COLUMNS, R ROWS, O COPY_OUT, D DONE, E ERROR, W WARNING */
    size_t nseq;
    char warn[512];
    bool kill_done;        /* N1e stage two: a KILL_DONE came (read_reply returns at it), its code and session */
    uint32_t kill_code;
    uint64_t kill_sid;
    bool sessions;         /* a SESSIONS_LIST came (read_reply returns at it): its first 16 entries, names copied */
    uint32_t nsess;
    imdbw_sess sess[16];
    char sname[16][64];
    char err_state[6];     /* L2: the last ERROR's SQLSTATE */
} reply;

static void render(const imdbw_value *v, char *o, size_t cap)
{
    if (v->null) {
        snprintf(o, cap, "NULL");
        return;
    }
    switch (v->type) {
    case IMDBW_T_INT64: snprintf(o, cap, "%lld", (long long)v->i); break;
    case IMDBW_T_BOOL: snprintf(o, cap, "%s", v->i ? "t" : "f"); break;
    case IMDBW_T_TEXT:
    case IMDBW_T_ENUM: snprintf(o, cap, "%.*s", (int)v->len, (const char *)v->s); break;
    case IMDBW_T_DECIMAL: {
        __int128 d = v->d;
        bool neg = d < 0;
        unsigned __int128 u = neg ? (unsigned __int128)-d : (unsigned __int128)d;
        char dig[48];
        int n = 0;
        do dig[n++] = (char)('0' + (int)(u % 10)), u /= 10;
        while (u || n <= v->scale);
        size_t k = 0;
        if (neg && k < cap) o[k++] = '-';
        for (int i = n - 1; i >= 0 && k + 2 < cap; i--) {
            o[k++] = dig[i];
            if (i == v->scale && v->scale) o[k++] = '.';
        }
        o[k] = 0;
        break;
    }
    default: snprintf(o, cap, "<%u>", v->type);
    }
}

static int read_reply(imdbc *c, reply *r)
{
    memset(r, 0, sizeof *r);
    imdb_err e = {0};
    for (;;) {
        imdbw_msg m;
        if ((r->rc = imdbc_next(c, &m, &e))) {
            if (!r->nerr) snprintf(r->err, sizeof r->err, "%s", e.msg); /* (an ERROR before the close keeps its text) */
            return r->rc;
        }
        if (r->nseq + 1 < sizeof r->seq) { /* N1d: the kinds in order (consecutive COPY_OUTs as one O) */
            char k = m.type == IMDBW_COLUMNS ? 'C' : m.type == IMDBW_ROWS ? 'R' : m.type == IMDBW_COPY_OUT ? 'O'
                   : m.type == IMDBW_DONE ? 'D' : m.type == IMDBW_ERROR ? 'E' : m.type == IMDBW_WARNING ? 'W' : 0;
            if (k && !(k == 'O' && r->nseq && r->seq[r->nseq - 1] == 'O')) r->seq[r->nseq++] = k;
        }
        switch (m.type) {
        case IMDBW_COLUMNS: r->ncols_msgs++; break;
        case IMDBW_ROWS: {
            const imdbw_msg *cols = imdbc_columns(c);
            imdb_rd rd;
            imdbw_span_begin(&m.vals, &rd);
            imdbw_value v;
            uint32_t k = 0;
            while (imdbw_span_next(&rd, &v)) {
                char one[96];
                render(&v, one, sizeof one);
                r->tlen += (size_t)snprintf(r->text + r->tlen, sizeof r->text - r->tlen, "%s%s", one,
                                            ++k % cols->ncols ? "|" : "\n");
                if (r->tlen >= sizeof r->text) r->tlen = sizeof r->text - 1;
            }
            r->nrows += m.nsets;
            break;
        }
        case IMDBW_DONE:
            r->ndone++;
            r->count = m.count;
            r->has_write = m.has_write, r->write_commit = m.write_commit;
            memcpy(r->write_hash, m.write_hash, 32);
            r->has_read = m.has_read, r->read_commit = m.read_commit;
            snprintf(r->status, sizeof r->status, "%.*s", (int)m.status.len, (const char *)m.status.p);
            break;
        case IMDBW_ERROR:
            r->nerr++;
            r->err_code = m.code, r->err_index = m.index;
            memcpy(r->err_state, m.sqlstate, 5); /* L2 */
            r->err_state[5] = 0;
            snprintf(r->err, sizeof r->err, "%.*s", (int)m.texts[0].len, (const char *)m.texts[0].p);
            break;
        case IMDBW_WARNING:
            r->nwarn++;
            r->warn_before_done = r->ndone == 0;
            snprintf(r->warn, sizeof r->warn, "%.*s", (int)m.texts[0].len, (const char *)m.texts[0].p);
            break;
        case IMDBW_COPY_IN: r->copy_in = true; return IMDB_OK; /* N1d: the caller sends the data */
        case IMDBW_COPY_OUT:
            r->nout += m.dlen;
            if (g_out && g_outlen + m.dlen <= g_outcap) memcpy(g_out + g_outlen, m.data, m.dlen);
            g_outlen += m.dlen; /* (past the buffer: counted, the comparison then fails) */
            break;
        case IMDBW_PONG: r->pong = true; return IMDB_OK;
        case IMDBW_KILL_DONE: /* N1e stage two */
            r->kill_done = true, r->kill_code = m.code, r->kill_sid = m.sid;
            return IMDB_OK;
        case IMDBW_SESSIONS_LIST:
            r->sessions = true, r->nsess = m.nsess;
            for (uint32_t i = 0; i < m.nsess && i < 16; i++) {
                r->sess[i] = m.sess[i];
                snprintf(r->sname[i], sizeof r->sname[i], "%.*s", (int)m.sess[i].name.len, (const char *)m.sess[i].name.p);
                r->sess[i].name = (imdbw_text){(const uint8_t *)r->sname[i], m.sess[i].name.len};
            }
            return IMDB_OK;
        case IMDBW_READY: r->state = m.state; return IMDB_OK;
        default: break;
        }
    }
}

static int q1(imdbc *c, const char *sql, reply *r)
{
    imdbc_stmt st = {sql, strlen(sql), NULL, 0};
    imdb_err e = {0};
    if (imdbc_query(c, &st, 1, &e)) { /* (D34: never a reply left as the stack held it) */
        memset(r, 0, sizeof *r);
        r->rc = e.code;
        snprintf(r->err, sizeof r->err, "%s", e.msg);
        return e.code;
    }
    return read_reply(c, r);
}

/* the challenge a hello for user draws (the raw exchange: a test reads what a stranger would see) */
static bool raw_challenge(const char *user, imdbw_challenge *ch)
{
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    memcpy(sa.sun_path, g_sock, strlen(g_sock) + 1);
    if (fd < 0 || connect(fd, (struct sockaddr *)&sa, sizeof sa)) {
        if (fd >= 0) close(fd);
        return false;
    }
    imdbw_hello h;
    memset(&h, 0, sizeof h);
    h.version = 1;
    memcpy(h.user, user, strlen(user));
    uint8_t hb[IMDBW_HELLO_LEN], cb[IMDBW_CHALLENGE_LEN];
    imdb_err e = {0};
    bool ok = !imdbw_hello_put(&h, hb) && write(fd, hb, sizeof hb) == (ssize_t)sizeof hb &&
              recv(fd, cb, sizeof cb, MSG_WAITALL) == (ssize_t)sizeof cb && !imdbw_challenge_get(cb, ch, &e);
    close(fd);
    return ok;
}

static void t_server_auth(void)
{
    imdbs *s;
    imdb_db *db = serve(&s, NULL);
    CHECK(db);
    imdbc *c = login("admin", "pw-admin");
    SOFT(c);
    imdbc_close(c);
    /* every refusal one path: a wrong password, an unknown name, a role without LOGIN, without a verifier (2c: a role
     * that is not a superuser logs in where the database has a memory budget: server_logins_budget) */
    static const char *const bad[][2] = {{"admin", "wrong"}, {"ghost", "pw"}, {"nologin", "pw"}, {"nopass", "x"}};
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        imdbc *x = NULL;
        imdb_err e = {0};
        int rc = imdbc_connect(g_sock, bad[i][0], bad[i][1], strlen(bad[i][1]), &x, &e);
        if (rc != IMDB_ERR_AUTH) fprintf(stderr, "    %s/%s: %d %s\n", bad[i][0], bad[i][1], rc, e.msg);
        SOFT(rc == IMDB_ERR_AUTH && !x);
        imdbc_close(x);
    }
    /* an unknown name's salt: the same at every attempt, another name's another, the default count; a known role's its
     * verifier's */
    imdbw_challenge a, b, g, k;
    SOFT(raw_challenge("ghost", &a) && raw_challenge("ghost", &b) && raw_challenge("ghost2", &g) && raw_challenge("admin", &k));
    SOFT(a.salt_len == 16 && !memcmp(a.salt, b.salt, 16) && memcmp(a.salt, g.salt, 16) && a.iter == 4096);
    SOFT(memcmp(a.nonce, b.nonce, sizeof a.nonce)); /* the server's nonce fresh each time */
    SOFT(k.salt_len == 16 && k.iter == 4096 && memcmp(k.salt, a.salt, 16));
    /* a later version: the server's own head, then the close */
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    memcpy(sa.sun_path, g_sock, strlen(g_sock) + 1);
    SOFT(fd >= 0 && !connect(fd, (struct sockaddr *)&sa, sizeof sa));
    uint8_t later[IMDBW_HELLO_LEN];
    memset(later, 0, sizeof later);
    memcpy(later, "IMDBWIR1", 8);
    later[8] = 2;
    uint8_t got[IMDBW_PREAUTH_HEAD + 1];
    SOFT(write(fd, later, sizeof later) == (ssize_t)sizeof later);
    ssize_t n = recv(fd, got, sizeof got, MSG_WAITALL);
    uint32_t v = 0;
    imdb_err e = {0};
    SOFT(n == IMDBW_PREAUTH_HEAD && !imdbw_preauth_head(got, &v, &e) && v == 1);
    close(fd);
    imdbs_counts cn;
    /* the counts as the connections' threads keep them: the last refusals are counted by threads that may still be
     * finishing when the client has moved on (a heavy load showed it), so waited for, never read at once */
    for (int w = 0; w < 1000; w++) {
        imdbs_counts_get(s, &cn);
        if (cn.logins == 1 && cn.refusals == 4 + 4) break;
        usleep(10000);
    }
    SOFT(cn.logins == 1 && cn.refusals == 4 + 4);
    unserve(db, s);
}

static void t_server_statements(void)
{
    imdbs *s;
    imdb_db *db = serve(&s, NULL);
    CHECK(db);
    imdbc *c = login("admin", "pw-admin");
    CHECK(c);
    reply r = {0};
    SOFT(q1(c, "CREATE TABLE t (id INT64 PRIMARY KEY, s TEXT, d DECIMAL(10,2))", &r) == 0 && r.ndone == 1 && !r.nerr &&
         r.has_write && r.state == IMDBW_IDLE);
    uint64_t created = r.write_commit;
    /* parameters: an INT64, a TEXT, a DECIMAL of another scale (N1b: as its literal) */
    imdbw_value p[3];
    memset(p, 0, sizeof p);
    p[0].type = IMDBW_T_INT64, p[0].i = 1;
    p[1].type = IMDBW_T_TEXT, p[1].s = (const uint8_t *)"héllo", p[1].len = 6;
    p[2].type = IMDBW_T_DECIMAL, p[2].scale = 1, p[2].d = 15;
    imdbc_stmt ins = {"INSERT INTO t VALUES ($1, $2, $3)", 33, p, 3};
    imdb_err e = {0};
    SOFT(imdbc_query(c, &ins, 1, &e) == 0 && read_reply(c, &r) == 0 && r.ndone == 1 && r.count == 1 && r.has_write &&
         r.write_commit == created + 1 && !r.nerr);
    SOFT(q1(c, "SELECT id, s, d FROM t", &r) == 0 && r.ncols_msgs == 1 && r.nrows == 1 && !strcmp(r.text, "1|héllo|1.50\n") &&
         r.has_read && r.read_commit == created + 1 && !r.has_write && r.count == 1);
    /* a batch stops at its first error: its index, the statement after it never run, READY idle (each committed alone) */
    imdbc_stmt b[3] = {{"INSERT INTO t VALUES (2, 'b', 2)", 32, NULL, 0},
                       {"INSERT INTO t VALUES (1, 'dup', 1)", 34, NULL, 0},
                       {"INSERT INTO t VALUES (3, 'c', 3)", 32, NULL, 0}};
    SOFT(imdbc_query(c, b, 3, &e) == 0 && read_reply(c, &r) == 0 && r.ndone == 1 && r.nerr == 1 && r.err_index == 1 &&
         r.err_code == (uint32_t)-IMDB_ERR_CONSTRAINT && r.state == IMDBW_IDLE);
    SOFT(q1(c, "SELECT id FROM t ORDER BY id", &r) == 0 && !strcmp(r.text, "1\n2\n"));
    /* a SUM past INT64 is a DECIMAL (§4) */
    SOFT(q1(c, "SELECT SUM(id) FROM t", &r) == 0 && !strcmp(r.text, "3\n"));
    /* an empty result still has its COLUMNS */
    SOFT(q1(c, "SELECT id FROM t WHERE id > 100", &r) == 0 && r.ncols_msgs == 1 && r.nrows == 0 && r.ndone == 1);
    /* a syntax error: its code, the session idle */
    SOFT(q1(c, "SELEC 1", &r) == 0 && r.nerr == 1 && r.err_code == (uint32_t)-IMDB_ERR_SYNTAX && r.state == IMDBW_IDLE);
    /* a statement's text ends at its length: an unterminated string followed in the frame by its 39 parameters' count,
     * whose first byte is a quote (39 = '\''), stays unterminated */
    imdbw_value p39[39];
    memset(p39, 0, sizeof p39);
    for (int k = 0; k < 39; k++) p39[k].type = IMDBW_T_INT64, p39[k].i = k;
    imdbc_stmt un = {"SELECT 'abc", 11, p39, 39};
    SOFT(imdbc_query(c, &un, 1, &e) == 0 && read_reply(c, &r) == 0 && r.nerr == 1 && !r.ndone);
    /* N1d: COPY through the server, both ways (its own tests: server_copy_*) */
    SOFT(q1(c, "COPY t FROM STDIN", &r) == 0 && r.copy_in && !r.nerr);
    SOFT(imdbc_copy_data(c, "7,\"seven\",7.5\n", 14, &e) == 0 && imdbc_copy_done(c, &e) == 0 && read_reply(c, &r) == 0 &&
         r.ndone == 1 && r.count == 1 && !r.nerr);
    SOFT(q1(c, "COPY (SELECT id, s FROM t WHERE id = 7) TO STDOUT", &r) == 0 && !r.nerr && r.nout == 8 && r.count == 1);
    SOFT(q1(c, "DELETE FROM t WHERE id = 7", &r) == 0 && r.count == 1);
    SOFT(q1(c, "SELECT 3", &r) == 0 && !r.nerr && !strcmp(r.text, "3\n"));
    /* PREPARE, EXECUTE of three sets, DEALLOCATE, an EXECUTE of none */
    SOFT(imdbc_prepare(c, "ins", "INSERT INTO t VALUES ($1, $2, $3)", 33, &e) == 0 && read_reply(c, &r) == 0 &&
         r.ndone == 1 && !strcmp(r.status, "PREPARE"));
    imdbw_value sets[9];
    memset(sets, 0, sizeof sets);
    for (int k = 0; k < 3; k++) {
        sets[3 * k].type = IMDBW_T_INT64, sets[3 * k].i = 10 + k;
        sets[3 * k + 1].type = IMDBW_T_TEXT, sets[3 * k + 1].s = (const uint8_t *)"x", sets[3 * k + 1].len = 1;
        sets[3 * k + 2].type = IMDBW_T_INT64, sets[3 * k + 2].i = k; /* an INT64 into a DECIMAL(10,2): as its literal */
    }
    SOFT(imdbc_execute(c, "ins", sets, 3, 3, &e) == 0 && read_reply(c, &r) == 0 && r.ndone == 3 && !r.nerr);
    SOFT(imdbc_deallocate(c, "ins", &e) == 0 && read_reply(c, &r) == 0 && r.ndone == 1);
    SOFT(imdbc_execute(c, "ins", sets, 1, 3, &e) == 0 && read_reply(c, &r) == 0 && r.nerr == 1 &&
         r.err_code == (uint32_t)-IMDB_ERR_NOTFOUND);
    SOFT(q1(c, "SELECT COUNT(*), SUM(d) FROM t", &r) == 0 && !strcmp(r.text, "5|6.50\n"));
    /* pipelined: three requests sent before any reply, answered in order; a PING among them */
    imdbc_stmt p1 = {"SELECT 1", 8, NULL, 0}, p2 = {"SELECT 2", 8, NULL, 0};
    SOFT(imdbc_query(c, &p1, 1, &e) == 0 && imdbc_ping(c, &e) == 0 && imdbc_query(c, &p2, 1, &e) == 0);
    /* the connection answers PING at once, so PONG may come before an earlier request's replies (§4: "between requests
     * or during one"); the two statements' replies come in their order */
    reply three[3] = {{0}};
    int pongs = 0, seen = 0;
    for (int k = 0; k < 3; k++) {
        SOFT(read_reply(c, &three[k]) == 0);
        if (three[k].pong) {
            pongs++;
            continue;
        }
        SOFT(!strcmp(three[k].text, seen ? "2\n" : "1\n"));
        seen++;
    }
    SOFT(pongs == 1 && seen == 2);
    imdbc_close(c);
    unserve(db, s);
}

/* transactions across two sessions: READY's states, the first committer winning, a doomed one taking only ROLLBACK */
static void t_server_txn(void)
{
    imdbs *s;
    imdb_db *db = serve(&s, NULL);
    CHECK(db);
    imdbc *a = login("admin", "pw-admin"), *b = login("admin", "pw-admin");
    CHECK(a && b);
    reply r = {0};
    SOFT(q1(a, "CREATE TABLE t (id INT64 PRIMARY KEY, v INT64)", &r) == 0);
    SOFT(q1(a, "INSERT INTO t VALUES (1, 0)", &r) == 0 && !r.nerr);
    SOFT(q1(a, "BEGIN", &r) == 0 && r.state == IMDBW_IN_TXN);
    SOFT(q1(b, "BEGIN", &r) == 0 && r.state == IMDBW_IN_TXN);
    SOFT(q1(a, "UPDATE t SET v = 1 WHERE id = 1", &r) == 0 && !r.nerr && r.state == IMDBW_IN_TXN && !r.has_write);
    reply rb = {0};
    SOFT(q1(b, "UPDATE t SET v = 2 WHERE id = 1", &rb) == 0);
    SOFT(q1(a, "COMMIT", &r) == 0 && !r.nerr && r.state == IMDBW_IDLE && r.has_write);
    reply rc2 = {0};
    SOFT(q1(b, "COMMIT", &rc2) == 0);
    /* b lost: refused at its UPDATE or at its COMMIT, by a conflict (14), its transaction ended or doomed */
    bool lost = (rb.nerr && rb.err_code == (uint32_t)-IMDB_ERR_CONFLICT) || (rc2.nerr && rc2.err_code == (uint32_t)-IMDB_ERR_CONFLICT);
    SOFT(lost);
    if (rc2.state != IMDBW_IDLE) SOFT(q1(b, "ROLLBACK", &r) == 0 && r.state == IMDBW_IDLE);
    SOFT(q1(b, "SELECT v FROM t", &r) == 0 && !strcmp(r.text, "1\n"));
    /* a statement's error inside a transaction undoes it alone: the transaction goes on (READY 1) */
    SOFT(q1(a, "BEGIN", &r) == 0 && q1(a, "INSERT INTO t VALUES (2, 2)", &r) == 0 && !r.nerr);
    SOFT(q1(a, "INSERT INTO t VALUES (2, 3)", &r) == 0 && r.nerr && r.state == IMDBW_IN_TXN);
    SOFT(q1(a, "COMMIT", &r) == 0 && !r.nerr && r.has_write);
    SOFT(q1(b, "SELECT id, v FROM t ORDER BY id", &r) == 0 && !strcmp(r.text, "1|1\n2|2\n"));
    /* a client that leaves inside a transaction: rolled back, its row's lock gone (another session's write to the row
     * then commits; with the session left open it would conflict) */
    SOFT(q1(b, "BEGIN", &r) == 0 && q1(b, "UPDATE t SET v = 9 WHERE id = 1", &r) == 0 && !r.nerr && r.state == IMDBW_IN_TXN);
    SOFT(q1(a, "SHOW TRANSACTIONS", &r) == 0 && r.nrows == 1); /* b's, open */
    imdbc_close(b);
    bool ended = false;
    for (int k = 0; k < 2000 && !ended; k++) { /* its session's end is a request the engine runs next */
        usleep(10000);
        SOFT(q1(a, "SHOW TRANSACTIONS", &r) == 0);
        ended = r.nrows == 0;
    }
    SOFT(ended);
    SOFT(q1(a, "UPDATE t SET v = 5 WHERE id = 1", &r) == 0 && !r.nerr && r.count == 1);
    SOFT(q1(a, "SELECT id, v FROM t ORDER BY id", &r) == 0 && !strcmp(r.text, "1|5\n2|2\n"));
    imdbc_close(a);
    unserve(db, s);
}

/* a write's commit in DONE is its own, never the CHECKPOINT the size triggered after it (imdb_maintain's) */
static void t_server_commit_stamp(void)
{
    imdbs *s;
    g_ckpt = 4096; /* a CHECKPOINT the size triggers every few INSERTs, imdb_maintain's, after the INSERT's commit */
    imdb_db *db = serve(&s, NULL);
    CHECK(db);
    imdbc *c = login("admin", "pw-admin");
    CHECK(c);
    reply r, h, l;
    SOFT(q1(c, "CREATE TABLE t (id INT64 PRIMARY KEY, v TEXT)", &r) == 0);
    int after = 0;
    for (int k = 0; k < 60; k++) {
        char sql[160];
        snprintf(sql, sizeof sql, "INSERT INTO t VALUES (%d, 'a value long enough that the log grows past its trigger soon')", k);
        SOFT(q1(c, sql, &r) == 0 && r.has_write && !r.nerr);
        /* the row's version began at DONE's commit; SHOW LOG's last commit past it when a CHECKPOINT followed */
        snprintf(sql, sizeof sql, "SHOW HISTORY t (%d)", k);
        char want[64];
        snprintf(want, sizeof want, "|%llu|", (unsigned long long)r.write_commit);
        SOFT(q1(c, sql, &h) == 0 && h.nrows == 1 && strstr(h.text, want) == strchr(h.text, '|'));
        /* SHOW LOG's last two commits: the INSERT's own (its hash DONE's) and, when a CHECKPOINT followed, that one */
        SOFT(q1(c, "SHOW LOG 2", &l) == 0 && l.nrows == 2);
        char hex[65];
        const char *line = l.text;
        for (int b = 0; b < 32; b++) snprintf(hex + 2 * b, 3, "%02x", r.write_hash[b]);
        bool found = false;
        unsigned long long last = 0;
        for (int row = 0; row < 2 && line && *line; row++) {
            unsigned long long n = strtoull(line, NULL, 10);
            const char *nl = strchr(line, '\n'), *bar = NULL;
            for (const char *p = line; nl && p < nl; p++) bar = *p == '|' ? p : bar; /* this line's last field: the hash */
            if (n == r.write_commit) found = bar && nl - bar - 1 == 64 && !memcmp(bar + 1, hex, 64);
            last = n;
            line = nl ? nl + 1 : NULL;
        }
        SOFT(found && last >= r.write_commit);
        after += last > r.write_commit;
    }
    SOFT(after > 0); /* the case the stamp exists for happened */
    SOFT(q1(c, "CHECKPOINT", &r) == 0 && r.has_write); /* a CHECKPOINT statement's commit is the statement's */
    SOFT(q1(c, "SELECT COUNT(*) FROM t", &r) == 0 && !r.has_write && !strcmp(r.text, "60\n"));
    imdbc_close(c);
    unserve(db, s);
}

/* the statements begun so far: read before a request is sent, then waited past (never a clock) */
static uint64_t started_now(imdbs *s)
{
    imdbs_counts cn;
    imdbs_counts_get(s, &cn);
    return cn.started;
}

/* until a statement past before has begun, 20 s at most */
static void wait_started(imdbs *s, uint64_t before)
{
    for (int k = 0; k < 2000 && started_now(s) <= before; k++) usleep(10000);
}

/* CANCEL again every 20 ms until told to stop: one that lands between statements, or just before the statement's start
 * clears it, is dropped (§4), so a client that wants a cancel repeats it until the reply comes */
typedef struct canceller {
    imdbc *c;
    atomic_bool stop;
} canceller;

/* D40 #37 (m58: t_server_cancel sat 23 minutes after its own failed writes): each imdbc_cancel wakes the reader's wait for
 * bytes (client.c's c_wait), which then waits its whole timeout again, so a canceller without end kept a reader whose
 * server never answered waiting without end. Bounded: 60 s of cancels (one that ends a statement does so in milliseconds),
 * after which the reader's own 20 s timeout fails the test and it goes on */
static void *cancel_later(void *arg)
{
    canceller *k = arg;
    uint64_t t0 = imdb_mono_ns();
    while (!atomic_load(&k->stop) && imdb_mono_ns() - t0 < 60ull * 1000000000ull) {
        imdbc_cancel(k->c);
        usleep(20000);
    }
    return NULL;
}

/* the deepest statements the engine takes (views four deep, SELECTs nested, an expression 61 high, 64 set-operation
 * arms, a recursion of 2,000 rounds): through the engine thread's own stack */
static bool deep_ok(imdbc *c)
{
    static const char *const setup[] = {"CREATE TABLE d (id INT64 PRIMARY KEY, v INT64)", "INSERT INTO d VALUES (1, 1), (2, 2)",
                                        "CREATE VIEW v1 AS SELECT id, v FROM d", "CREATE VIEW v2 AS SELECT id, v FROM v1",
                                        "CREATE VIEW v3 AS SELECT id, v FROM v2", "CREATE VIEW v4 AS SELECT id, v FROM v3"};
    reply r = {0};
    bool ok = true;
    for (size_t i = 0; i < sizeof setup / sizeof *setup; i++) ok = ok && q1(c, setup[i], &r) == 0 && !r.nerr;
    char par[256], uni[2048];
    size_t n = (size_t)snprintf(par, sizeof par, "SELECT ");
    for (int k = 0; k < 60; k++) par[n++] = '(';
    par[n++] = '1';
    for (int k = 0; k < 60; k++) par[n++] = ')';
    snprintf(par + n, sizeof par - n, " AS x");
    n = (size_t)snprintf(uni, sizeof uni, "SELECT COUNT(*) FROM (");
    for (int k = 1; k < 64; k++) n += (size_t)snprintf(uni + n, sizeof uni - n, "SELECT %d UNION ALL ", k);
    snprintf(uni + n, sizeof uni - n, "SELECT 64) AS u");
    const char *q[][2] = {{"SELECT COUNT(*) FROM v4", "2\n"},
                          {"SELECT (SELECT (SELECT (SELECT 1)))", "1\n"},
                          {par, "1\n"},
                          {uni, "64\n"},
                          {"WITH RECURSIVE r (n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 2000) SELECT COUNT(*) FROM r",
                           "2000\n"}};
    for (size_t i = 0; i < sizeof q / sizeof *q; i++) {
        bool one = q1(c, q[i][0], &r) == 0 && !r.nerr && !strcmp(r.text, q[i][1]);
        if (!one) fprintf(stderr, "    deep %zu: %u %s\n", i, r.err_code, r.err);
        ok = ok && one;
    }
    return ok;
}

static void t_server_deep(void)
{
    imdbs *s;
    imdb_db *db = serve(&s, NULL);
    CHECK(db);
    imdbc *c = login("admin", "pw-admin");
    SOFT(c && deep_ok(c));
    imdbc_close(c);
    unserve(db, s);
}


static void load_rows(imdbc *c, int n)
{
    reply r = {0};
    imdb_err e = {0};
    SOFT(q1(c, "CREATE TABLE big (id INT64 PRIMARY KEY, v INT64)", &r) == 0);
    SOFT(imdbc_prepare(c, "ins", "INSERT INTO big VALUES ($1, $2)", 31, &e) == 0 && read_reply(c, &r) == 0);
    imdbw_value v[2 * 400];
    memset(v, 0, sizeof v);
    for (int k = 0; k < n && k < 400; k++) {
        v[2 * k].type = v[2 * k + 1].type = IMDBW_T_INT64;
        v[2 * k].i = k, v[2 * k + 1].i = k % 7;
    }
    SOFT(imdbc_execute(c, "ins", v, (uint32_t)n, 2, &e) == 0 && read_reply(c, &r) == 0 && r.ndone == (uint32_t)n);
    SOFT(q1(c, "CREATE TABLE big2 (id INT64 PRIMARY KEY, v INT64)", &r) == 0 && !r.nerr);
    SOFT(q1(c, "INSERT INTO big2 SELECT a.id * 1000 + b.id, a.v FROM big AS a, big AS b", &r) == 0 && !r.nerr);
    if (r.nerr || r.rc) fprintf(stderr, "    big2: rc %d, code %u: %s\n", r.rc, r.err_code, r.err);
}

/* CANCEL from another thread: the running statement ends in ERROR 15, the session goes on; a client that leaves
 * mid-statement cancels it, so another client's request runs at once */
static void t_server_cancel(void)
{
    imdbs *s;
    imdb_db *db = serve(&s, NULL);
    CHECK(db);
    imdbc *c = login("admin", "pw-admin");
    CHECK(c);
    load_rows(c, 400);
    static const char slow[] = "SELECT COUNT(*) FROM big2 AS a, big2 AS b WHERE a.v + b.v = 99"; /* 2.56e10 pairs: minutes */
    reply r = {0};
    SOFT(q1(c, "SET statement_timeout = 30000", &r) == 0 && !r.nerr); /* a cancel that failed ends anyway, late */
    imdbc_stmt st = {slow, sizeof slow - 1, NULL, 0};
    imdb_err e = {0};
    /* a batch: SELECT 41's reply comes while the slow statement after it runs (its client had nothing to read: the
     * engine hands it over at once, not at 64 KiB or the batch's end), then CANCEL ends the slow one */
    imdbc_stmt two[2] = {{"SELECT 41", 9, NULL, 0}, {slow, sizeof slow - 1, NULL, 0}};
    uint64_t t0 = imdb_mono_ns();
    SOFT(imdbc_query(c, two, 2, &e) == 0);
    imdbw_msg m;
    bool first = false;
    while (!first && imdbc_next(c, &m, &e) == 0) first = m.type == IMDBW_DONE; /* 20 s at most: the read timeout */
    SOFT(first);
    canceller k = {.c = c};
    atomic_store(&k.stop, false);
    pthread_t th;
    SOFT(pthread_create(&th, NULL, cancel_later, &k) == 0);
    SOFT(read_reply(c, &r) == 0 && r.nerr == 1 && r.err_index == 1 && r.err_code == (uint32_t)-IMDB_ERR_CANCELLED &&
         r.state == IMDBW_IDLE);
    if (r.err_code != (uint32_t)-IMDB_ERR_CANCELLED) fprintf(stderr, "    the slow statement: %u %s, %u rows %s\n", r.err_code, r.err, r.nrows, r.text);
    atomic_store(&k.stop, true);
    pthread_join(th, NULL);
    SOFT(imdbc_ping(c, &e) == 0 && read_reply(c, &r) == 0 && r.pong); /* a cancel the canceller left pending, sent with nothing running: dropped */
    SOFT((imdb_mono_ns() - t0) / 1000000u < 20000); /* well under the 30 s timeout: the cancel ended it (the counter below) */
    SOFT(q1(c, "SELECT COUNT(*) FROM big", &r) == 0 && !strcmp(r.text, "400\n"));
    imdbs_counts cn;
    imdbs_counts_get(s, &cn);
    SOFT(cn.cancels >= 1);
    /* a client that leaves mid-statement: another's request answered in well under the statement's time */
    imdbc *d = login("admin", "pw-admin");
    SOFT(d && q1(d, "SET statement_timeout = 30000", &r) == 0);
    uint64_t before = started_now(s);
    SOFT(d && imdbc_query(d, &st, 1, &e) == 0);
    wait_started(s, before); /* its statement begun: the leave cancels it (again until it ends) */
    imdbc_close(d); /* gone: its statement cancelled */
    t0 = imdb_mono_ns();
    SOFT(q1(c, "SELECT 7", &r) == 0 && !strcmp(r.text, "7\n"));
    SOFT((imdb_mono_ns() - t0) / 1000000u < 20000); /* the gone client's statement cancelled (the counter below) */
    imdbs_counts_get(s, &cn);
    SOFT(cn.leave_cancels >= 1);
    imdbc_close(c);
    unserve(db, s);
}

/* roles changed through the server are seen at the very next connection: a password, NOLOGIN, a rename, DROP and
 * ERASE ROLE */
static void t_server_roles(void)
{
    imdbs *s;
    imdb_db *db = serve(&s, NULL);
    CHECK(db);
    imdbc *c = login("admin", "pw-admin");
    CHECK(c);
    reply r = {0};
    SOFT(q1(c, "CREATE ROLE bob LOGIN SUPERUSER PASSWORD 'b1'", &r) == 0 && !r.nerr);
    imdbc *x = login("bob", "b1");
    SOFT(x);
    imdbc_close(x);
    SOFT(q1(c, "ALTER ROLE bob PASSWORD 'b2'", &r) == 0 && !r.nerr);
    SOFT(!login("bob", "b1"));
    SOFT((x = login("bob", "b2")) != NULL);
    imdbc_close(x);
    SOFT(q1(c, "ALTER ROLE bob NOLOGIN", &r) == 0 && !r.nerr);
    SOFT(!login("bob", "b2"));
    SOFT(q1(c, "ALTER ROLE bob LOGIN", &r) == 0 && !r.nerr);
    SOFT((x = login("bob", "b2")) != NULL);
    imdbc_close(x);
    SOFT(q1(c, "ALTER ROLE bob RENAME TO rob", &r) == 0 && !r.nerr);
    SOFT(!login("bob", "b2"));
    SOFT((x = login("rob", "b2")) != NULL);
    imdbc_close(x);
    SOFT(q1(c, "DROP ROLE rob", &r) == 0 && !r.nerr);
    SOFT(!login("rob", "b2"));
    SOFT(q1(c, "ERASE ROLE rob", &r) == 0 && !r.nerr);
    SOFT(!login("rob", "b2"));
    imdbs_counts cn;
    imdbs_counts_get(s, &cn);
    SOFT(cn.logins_made >= 7);
    imdbc_close(c);
    unserve(db, s);
}

/* frames the protocol refuses: an ERROR, then the close; COPY data with no COPY running the same */
static void t_server_protocol(void)
{
    imdbs *s;
    imdb_db *db = serve(&s, NULL);
    CHECK(db);
    static const uint8_t frames[][6] = {
        {6, 0, 0, 0, 64, 0},   /* a server's type from the client */
        {1, 0, 0, 0, 5, 0},    /* COPY_DATA of no byte */
        {1, 0, 0, 0, 6, 0},    /* COPY_DONE with no COPY */
        {0, 0, 0, 0, 1, 0},    /* a length of 0 */
        {2, 0, 0, 0, 9, 7},    /* PING with a body */
        {1, 0, 0, 0, 40, 0},   /* N2a slice 2: a PostgreSQL connection's own Parse (a v3 body's frame) from an IMDBWIR1 client:
                                * two guards refuse it, pull's frame head and take_frame's, each alone (a mutant of
                                * either survives, of both fails here): the test holds the pair */
        {1, 0, 0, 0, 46, 0},   /* and its Flush */
    };
    static const size_t lens[] = {6, 5, 5, 5, 6, 5, 5};
    for (size_t i = 0; i < sizeof frames / sizeof *frames; i++) {
        imdbc *c = login("admin", "pw-admin");
        SOFT(c);
        if (!c) continue;
        SOFT(write(imdbc_fd(c), frames[i], lens[i]) == (ssize_t)lens[i]);
        imdbw_msg m;
        imdb_err e = {0};
        int rc = imdbc_next(c, &m, &e);
        SOFT(rc == 0 && m.type == IMDBW_ERROR);
        rc = imdbc_next(c, &m, &e); /* then the close */
        SOFT(rc == IMDB_ERR_IO);
        imdbc_close(c);
    }
    /* the server goes on */
    imdbc *c = login("admin", "pw-admin");
    reply r = {0};
    SOFT(c && q1(c, "SELECT 1", &r) == 0 && !strcmp(r.text, "1\n"));
    imdbc_close(c);
    unserve(db, s);
}

/* the stop: an open transaction rolled back, the database the caller's again */
static void t_server_stop(void)
{
    imdbs *s;
    imdb_db *db = serve(&s, NULL);
    CHECK(db);
    imdbc *c = login("admin", "pw-admin");
    CHECK(c);
    reply r = {0};
    SOFT(q1(c, "CREATE TABLE t (id INT64 PRIMARY KEY)", &r) == 0);
    SOFT(q1(c, "BEGIN", &r) == 0 && q1(c, "INSERT INTO t VALUES (1)", &r) == 0 && r.state == IMDBW_IN_TXN);
    imdb_err e = {0};
    SOFT(imdbs_stop(s, &e) == 0);
    imdbw_msg m;
    SOFT(imdbc_next(c, &m, &e) == IMDB_ERR_IO); /* closed */
    imdbc_close(c);
    imdb_session ss;
    imdb_session_init(&ss, db);
    imdb_result res;
    SOFT(imdb_exec_one(&ss, "SELECT COUNT(*) FROM t", 22, NULL, 0, &res, &e) == 0 && res.nrows == 1 && res.cells[0].v.i == 0);
    imdb_result_free(&res);
    /* no transaction left behind: the client's was rolled back with its session at the stop */
    SOFT(imdb_exec_one(&ss, "SHOW TRANSACTIONS", 17, NULL, 0, &res, &e) == 0 && res.nrows == 0);
    imdb_result_free(&res);
    imdb_session_close(&ss);
    SOFT(access(g_sock, F_OK) != 0); /* the socket removed */
    imdb_close(db);
}

/* many clients at once: each its own key range, inserting, updating and reading in transactions and alone; the table
 * the model's at the end, every reply as expected */
typedef struct worker {
    int id, ok;
} worker;

static void *work(void *arg)
{
    worker *w = arg;
    imdbc *c = login("admin", "pw-admin");
    if (!c) return NULL;
    reply r = {0};
    int ok = 0;
    for (int k = 0; k < 40; k++) {
        char sql[128];
        int key = w->id * 1000 + k;
        snprintf(sql, sizeof sql, "INSERT INTO t VALUES (%d, %d)", key, k);
        if (k % 4 == 0) {
            imdbc_stmt b[3] = {{"BEGIN", 5, NULL, 0}, {sql, strlen(sql), NULL, 0}, {"COMMIT", 6, NULL, 0}};
            imdb_err e = {0};
            if (imdbc_query(c, b, 3, &e) || read_reply(c, &r) || r.nerr || r.ndone != 3 || r.state != IMDBW_IDLE) continue;
        } else if (q1(c, sql, &r) || r.nerr || r.count != 1) {
            continue;
        }
        snprintf(sql, sizeof sql, "SELECT v FROM t WHERE id = %d", key);
        char want[32];
        snprintf(want, sizeof want, "%d\n", k);
        if (q1(c, sql, &r) || strcmp(r.text, want)) continue;
        ok++;
    }
    w->ok = ok;
    imdbc_close(c);
    return NULL;
}

static void t_server_clients(void)
{
    imdbs *s;
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.slice_ms = 1;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    imdbc *c = login("admin", "pw-admin");
    reply r = {0};
    SOFT(c && q1(c, "CREATE TABLE t (id INT64 PRIMARY KEY, v INT64)", &r) == 0 && !r.nerr);
    enum { NW = 40 }; /* past twice the per-address cap (16): over TCP a pool from one address waits, never refused */
    worker w[NW];
    pthread_t th[NW];
    for (int i = 0; i < NW; i++) {
        w[i] = (worker){i, 0};
        SOFT(pthread_create(&th[i], NULL, work, &w[i]) == 0);
    }
    int total = 0;
    for (int i = 0; i < NW; i++) {
        pthread_join(th[i], NULL);
        total += w[i].ok;
    }
    SOFT(total == NW * 40);
    char want[64];
    snprintf(want, sizeof want, "%d|%d\n", NW * 40, NW * (39 * 40 / 2)); /* each worker's v: 0 to 39 */
    SOFT(c && q1(c, "SELECT COUNT(*), SUM(v) FROM t", &r) == 0 && !strcmp(r.text, want));
    imdbc_close(c);
    imdbs_counts cn;
    imdbs_counts_get(s, &cn);
    SOFT(cn.logins == NW + 1);
    unserve(db, s);
}


/* a request pauses at a statement's boundary and resumes where it stopped: a slice of 1 ms, two connections, a large
 * EXECUTE (its values cursor) and a transaction of many statements (its batch) pipelined at once; every row as sent,
 * the transaction whole */
static void t_server_pause(void)
{
    imdbs *s;
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.slice_ms = 1;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    imdbc *a = login("admin", "pw-admin"), *b = login("admin", "pw-admin");
    CHECK(a && b);
    reply r = {0};
    imdb_err e = {0};
    SOFT(q1(a, "CREATE TABLE t (id INT64 PRIMARY KEY, v INT64)", &r) == 0 && !r.nerr);
    SOFT(imdbc_prepare(a, "ins", "INSERT INTO t VALUES ($1, $2)", 29, &e) == 0 && read_reply(a, &r) == 0 && !r.nerr);
    enum { NA = 2000, NB = 300 };
    static imdbw_value v[2 * NA];
    memset(v, 0, sizeof v);
    for (int k = 0; k < NA; k++) {
        v[2 * k].type = v[2 * k + 1].type = IMDBW_T_INT64;
        v[2 * k].i = k, v[2 * k + 1].i = 3 * k;
    }
    static imdbc_stmt bs[NB + 2];
    static char sql[NB][64];
    bs[0] = (imdbc_stmt){"BEGIN", 5, NULL, 0};
    for (int k = 0; k < NB; k++) {
        snprintf(sql[k], sizeof sql[k], "INSERT INTO t VALUES (%d, %d)", 100000 + k, k);
        bs[k + 1] = (imdbc_stmt){sql[k], strlen(sql[k]), NULL, 0};
    }
    bs[NB + 1] = (imdbc_stmt){"COMMIT", 6, NULL, 0};
    imdbs_counts before, after;
    imdbs_counts_get(s, &before);
    SOFT(imdbc_execute(a, "ins", v, NA, 2, &e) == 0 && imdbc_query(b, bs, NB + 2, &e) == 0);
    reply ra, rb;
    SOFT(read_reply(a, &ra) == 0 && ra.ndone == NA && !ra.nerr && ra.state == IMDBW_IDLE);
    SOFT(read_reply(b, &rb) == 0 && rb.ndone == NB + 2 && !rb.nerr && rb.state == IMDBW_IDLE);
    imdbs_counts_get(s, &after);
    SOFT(after.pauses > before.pauses); /* the case resuming exists for happened */
    SOFT(q1(a, "SELECT COUNT(*), SUM(v) FROM t WHERE id < 100000", &r) == 0 && !strcmp(r.text, "2000|5997000\n"));
    SOFT(q1(a, "SELECT COUNT(*), SUM(v) FROM t WHERE id >= 100000", &r) == 0 && !strcmp(r.text, "300|44850\n"));
    imdbc_close(a);
    imdbc_close(b);
    unserve(db, s);
}

/* a client that sends a statement with a large result and never reads: dropped once it takes no byte for the send
 * timeout, its replies freed; another client meanwhile answered */
static void t_server_slow_reader(void)
{
    imdbs *s;
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.conn_cap = 64u << 10;
    o.send_timeout_ms = 300;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    imdbc *c = login("admin", "pw-admin");
    CHECK(c);
    load_rows(c, 400);
    imdbc *slow = login("admin", "pw-admin");
    CHECK(slow);
    static const char all[] = "SELECT * FROM big2"; /* 160,000 rows: megabytes, never read */
    imdbc_stmt st = {all, sizeof all - 1, NULL, 0};
    imdb_err e = {0};
    SOFT(imdbc_query(slow, &st, 1, &e) == 0);
    reply r = {0};
    bool dropped = false;
    for (int k = 0; k < 2000 && !dropped; k++) {
        usleep(10000);
        imdbs_counts cn;
        imdbs_counts_get(s, &cn);
        dropped = cn.dropped >= 1;
    }
    SOFT(dropped);
    SOFT(q1(c, "SELECT COUNT(*) FROM big2", &r) == 0 && !strcmp(r.text, "160000\n"));
    imdbc_close(slow);
    imdbc_close(c);
    unserve(db, s);
}

/* a peer gone while the engine thread is busy with another's statement: its connection thread waits quietly (no spin
 * on the socket's hang-up) until its session's end runs */
static void t_server_quiet(void)
{
    imdbs *s;
    imdb_db *db = serve(&s, NULL);
    CHECK(db);
    imdbc *c = login("admin", "pw-admin");
    CHECK(c);
    load_rows(c, 400);
    reply r = {0};
    SOFT(q1(c, "SET statement_timeout = 30000", &r) == 0 && !r.nerr);
    static const char slow[] = "SELECT COUNT(*) FROM big2 AS a, big2 AS b WHERE a.v + b.v = 99";
    imdbc_stmt st = {slow, sizeof slow - 1, NULL, 0};
    imdb_err e = {0};
    uint64_t before = started_now(s);
    SOFT(imdbc_query(c, &st, 1, &e) == 0);
    wait_started(s, before); /* the slow statement holds the engine thread */
    imdbc *g = login("admin", "pw-admin");
    SOFT(g);
    imdbc_stmt one = {"SELECT 1", 8, NULL, 0};
    SOFT(g && imdbc_query(g, &one, 1, &e) == 0); /* queued behind the slow statement */
    usleep(50000);
    imdbc_close(g); /* gone, its request queued: its thread waits for its session's end */
    usleep(50000);
    imdbs_counts c0, c1;
    imdbs_counts_get(s, &c0);
    usleep(500000);
    imdbs_counts_get(s, &c1);
    SOFT(c1.wakeups - c0.wakeups < 100); /* a spin is millions in half a second */
    imdbc_cancel(c);
    SOFT(read_reply(c, &r) == 0 && r.nerr == 1 && r.err_code == (uint32_t)-IMDB_ERR_CANCELLED);
    imdbc_close(c);
    unserve(db, s);
}

/* a failed sync stops the handle (db->failed): the statement's ERROR, every later request's, imdbs_failed, and the
 * stop's error; the hooks installed before the server's threads start, a flag arming them */
static atomic_bool g_fail_sync;
static long fail_sync(imdb_io_call *c, void *ctx)
{
    (void)ctx;
    if ((c->op == IMDB_IO_FDATASYNC || c->op == IMDB_IO_FSYNC) && atomic_load(&g_fail_sync)) {
        errno = EIO;
        return -1;
    }
    return 0;
}

static void t_server_failed(void)
{
    static const imdb_io_hooks h = {fail_sync, NULL, NULL};
    atomic_store(&g_fail_sync, false);
    g_sync = 1;
    imdb_io_set_hooks(&h);
    imdbs *s;
    imdb_db *db = serve(&s, NULL);
    if (!db) imdb_io_set_hooks(NULL);
    CHECK(db);
    imdbc *c = login("admin", "pw-admin");
    reply r = {0};
    SOFT(c && q1(c, "CREATE TABLE t (id INT64 PRIMARY KEY)", &r) == 0 && !r.nerr);
    atomic_store(&g_fail_sync, true);
    /* (group commit, IMDB_SRV_GROUP: the INSERT's DONE and READY were held behind its group; the failed sync drops them
     * unsent and sends the ERROR, then the session ends: every later request's ERROR is a fresh session's) */
    bool group = getenv("IMDB_SRV_GROUP") != NULL;
    SOFT(c && (q1(c, "INSERT INTO t VALUES (1)", &r) == 0 || group) && r.nerr == 1);
    SOFT(!group || r.err_code == (uint32_t)-IMDB_ERR_IO);
    SOFT(imdbs_wait_failed(s, 5000));
    if (group) {
        imdbc_close(c);
        c = login("admin", "pw-admin");
    }
    int src = c ? q1(c, "SELECT 1", &r) : -1;
    SOFT(c && src == 0 && r.nerr == 1 && r.err_code == (uint32_t)-IMDB_ERR_IO);
    if (!c || src || r.nerr != 1 || r.err_code != (uint32_t)-IMDB_ERR_IO)
        fprintf(stderr, "    after the failure: login %s, rc %d, nerr %u, code %u: %s\n", c ? "ok" : "refused", src, r.nerr, r.err_code, r.err);
    imdbc_close(c);
    imdb_err e = {0};
    SOFT(imdbs_stop(s, &e) == IMDB_ERR_IO);
    imdb_io_set_hooks(NULL);
    atomic_store(&g_fail_sync, false);
    imdb_close(db); /* failed: the reopen decides */
}

/* an idle transaction past its limit expires without a statement of its session (the engine thread's tick, or another
 * session's statement): its lock gone, its session's next statement refused, READY doomed until its ROLLBACK */
static void t_server_idle_timeout(void)
{
    imdbs *s;
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.tick_ms = 20;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    imdbc *a = login("admin", "pw-admin"), *b = login("admin", "pw-admin");
    CHECK(a && b);
    reply r = {0};
    SOFT(q1(a, "CREATE TABLE t (id INT64 PRIMARY KEY, v INT64)", &r) == 0 && q1(a, "INSERT INTO t VALUES (1, 0)", &r) == 0);
    SOFT(q1(b, "SET idle_in_transaction_timeout = 100", &r) == 0 && !r.nerr);
    SOFT(q1(b, "BEGIN", &r) == 0 && q1(b, "UPDATE t SET v = 9 WHERE id = 1", &r) == 0 && !r.nerr);
    usleep(400000);
    SOFT(q1(b, "SELECT v FROM t", &r) == 0 && r.nerr == 1 && r.state == IMDBW_DOOMED);
    SOFT(q1(b, "ROLLBACK", &r) == 0 && !r.nerr && r.state == IMDBW_IDLE);
    SOFT(q1(a, "UPDATE t SET v = 5 WHERE id = 1", &r) == 0 && !r.nerr && r.count == 1);
    imdbc_close(a);
    imdbc_close(b);
    unserve(db, s);
}

/* the binary: imagedb-server beside the suite's own binary (its build's); its secret made once (32 bytes, 0600) and
 * kept across a restart (an unknown name's salt the same), SIGTERM's stop (exit 0), a kill in the middle of commits
 * (every acknowledged commit there at the reopen, VERIFY clean), a replica's directory refused (exit 1) */
static pid_t spawn(const char *bin, const char *dbdir, const char *sdir)
{
    pid_t pid = fork();
    if (pid == 0) {
        int nul = open("/dev/null", O_WRONLY | O_CLOEXEC);
        if (nul >= 0) dup2(nul, 1);
        prctl(PR_SET_PDEATHSIG, SIGKILL); /* a test that stops early leaves no server behind */
        struct rlimit rl = {RLIM_INFINITY, RLIM_INFINITY}; /* a supervisor's: the engine thread's stack its own */
        setrlimit(RLIMIT_STACK, &rl);
        execl(bin, bin, dbdir, "--socket", g_sock, "--server-dir", sdir, "--nosync", "--mem-limit", "768M", "--seg-cache", "96M",
              "--disk-headroom", "0", (char *)NULL); /* N1e stage two: the budget and the images reach the handle (SHOW MEMORY
                                                       * below); 2b-3: no headroom (the tests' file system may be near full) */
        _exit(127);
    }
    return pid;
}

static bool wait_ready(pid_t pid)
{
    for (int k = 0; k < 1000; k++) {
        imdbc *c = login("admin", "pw-admin");
        if (c) {
            imdbc_close(c);
            return true;
        }
        int st;
        if (waitpid(pid, &st, WNOHANG) == pid) return false;
        usleep(10000);
    }
    return false;
}

/* the child's exit within 20 s (a server that never ends killed then, and -1: a failure, never a hang) */
static int wait_exit(pid_t pid)
{
    int st = 0;
    for (int k = 0; k < 2000; k++) {
        pid_t w = waitpid(pid, &st, WNOHANG);
        if (w == pid) return WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
        if (w < 0) return -1;
        usleep(10000);
    }
    kill(pid, SIGKILL);
    waitpid(pid, &st, 0);
    return -1;
}

static int stop_with(pid_t pid, int sig)
{
    kill(pid, sig);
    return wait_exit(pid);
}

typedef struct inserter {
    _Atomic int64_t acked; /* the last id whose INSERT's DONE came back */
    _Atomic bool stop;
} inserter;

static void *insert_on(void *arg)
{
    inserter *in = arg;
    imdbc *c = login("admin", "pw-admin");
    if (!c) return NULL;
    for (int64_t id = 1; !atomic_load(&in->stop); id++) {
        char sql[96];
        reply r = {0};
        snprintf(sql, sizeof sql, "INSERT INTO k VALUES (%lld)", (long long)id);
        if (q1(c, sql, &r) || r.nerr || !r.has_write) break;
        atomic_store(&in->acked, id);
    }
    imdbc_close(c);
    return NULL;
}

static void t_server_binary(void)
{
    char exe[4096], bin[4200];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
    CHECK(n > 0);
    exe[n] = 0;
    char *slash = strrchr(exe, '/');
    CHECK(slash);
    *slash = 0;
    snprintf(bin, sizeof bin, "%s/imagedb-server", exe);
    CHECK(access(bin, X_OK) == 0); /* built with the suite ($(TBIN)'s order-only prerequisite) */
    const char *dir = test_tmpdir();
    char dbdir[300], sdir[300], rep[300], secret[320];
    snprintf(dbdir, sizeof dbdir, "%s/db", dir);
    snprintf(g_dbdir, sizeof g_dbdir, "%s", dbdir);
    snprintf(sdir, sizeof sdir, "%s/sd", dir);
    snprintf(rep, sizeof rep, "%s/rep", dir);
    snprintf(secret, sizeof secret, "%s/secret", sdir);
    snprintf(g_sock, sizeof g_sock, "%s/s", dir);
    CHECK(strlen(g_sock) < sizeof(((struct sockaddr_un *)0)->sun_path)); /* a socket's path: 107 bytes at most */
    CHECK(mkdir(sdir, 0700) == 0);
    imdb_err e = {0};
    CHECK_OK(imdb_init(dbdir, false, NULL, &e));
    imdb_open_opts o = {.sync = 0};
    imdb_db *db = NULL;
    CHECK_OK(imdb_open(dbdir, &o, &db, &e));
    CHECK(sql_run(db, "CREATE ROLE admin LOGIN SUPERUSER PASSWORD 'pw-admin'") == 0);
    CHECK(sql_run(db, "CREATE TABLE k (id INT64 PRIMARY KEY)") == 0);
    CHECK_OK(imdb_close(db));
    pid_t pid = spawn(bin, dbdir, sdir);
    CHECK(pid > 0 && wait_ready(pid));
    imdbw_challenge c1, c2;
    SOFT(raw_challenge("ghost", &c1));
    SOFT(stop_with(pid, SIGTERM) == 0);
    struct stat st;
    SOFT(stat(secret, &st) == 0 && st.st_size == 32 && (st.st_mode & 0777) == 0600);
    SOFT(access(g_sock, F_OK) != 0);
    pid = spawn(bin, dbdir, sdir);
    CHECK(pid > 0 && wait_ready(pid));
    SOFT(raw_challenge("ghost", &c2) && !memcmp(c1.salt, c2.salt, 16)); /* the secret kept: the same salt */
    imdbc *dc = login("admin", "pw-admin"); /* the deepest statements, the binary run with RLIMIT_STACK unlimited */
    SOFT(dc && deep_ok(dc));
    reply mr = {0};
    SOFT(dc && q1(dc, "SHOW MEMORY", &mr) == 0 && strstr(mr.status, "budget 805306368") && strstr(mr.status, "budget 100663296"));
    if (!strstr(mr.status, "budget 805306368")) fprintf(stderr, "    SHOW MEMORY: %d %s %s\n", mr.rc, mr.err, mr.status);
    imdbc_close(dc);
    /* killed in the middle of commits: every acknowledged one there */
    inserter in = {0};
    pthread_t th;
    SOFT(pthread_create(&th, NULL, insert_on, &in) == 0);
    for (int k = 0; k < 2000 && atomic_load(&in.acked) < 20; k++) usleep(10000); /* commits acknowledged, then the kill */
    int code = stop_with(pid, SIGKILL);
    atomic_store(&in.stop, true);
    pthread_join(th, NULL);
    SOFT(code == 128 + SIGKILL);
    int64_t acked = atomic_load(&in.acked);
    SOFT(acked > 0);
    unlink(g_sock); /* the killed server's socket: the next would take it, as no server answers on it */
    CHECK_OK(imdb_open(dbdir, &o, &db, &e));
    imdb_session ss;
    imdb_session_init(&ss, db);
    imdb_result r;
    char q[128];
    snprintf(q, sizeof q, "SELECT COUNT(*) FROM k WHERE id <= %lld", (long long)acked);
    SOFT(imdb_exec_one(&ss, q, strlen(q), NULL, 0, &r, &e) == 0 && r.nrows == 1 && r.cells[0].v.i == acked);
    imdb_result_free(&r);
    SOFT(imdb_exec_one(&ss, "VERIFY", 6, NULL, 0, &r, &e) == 0);
    imdb_result_free(&r);
    imdb_session_close(&ss);
    CHECK_OK(imdb_close(db));
    /* the stop's two signals: the first lets the running statement end at its own end (the server lives on), the second
     * cancels it (the server exits at once, 0) */
    pid = spawn(bin, dbdir, sdir);
    CHECK(pid > 0 && wait_ready(pid));
    imdbc *sl = login("admin", "pw-admin");
    SOFT(sl);
    if (sl) {
        reply rr = {0};
        load_rows(sl, 400);
        SOFT(q1(sl, "SET statement_timeout = 120000", &rr) == 0 && !rr.nerr);
        static const char slow[] = "SELECT COUNT(*) FROM big2 AS a, big2 AS b WHERE a.v + b.v = 99";
        imdbc_stmt sst = {slow, sizeof slow - 1, NULL, 0};
        SOFT(imdbc_query(sl, &sst, 1, &e) == 0);
        usleep(1000000); /* the engine is idle: its statement started (another process: no gauge to wait on) */
        kill(pid, SIGTERM);
        usleep(500000);
        int st0 = 0;
        SOFT(waitpid(pid, &st0, WNOHANG) == 0); /* alive: the statement runs on */
        uint64_t t0 = imdb_mono_ns();
        SOFT(stop_with(pid, SIGTERM) == 0);
        SOFT((imdb_mono_ns() - t0) / 1000000u < 20000); /* cancelled, not its 120 s */
        imdbc_close(sl);
    } else {
        stop_with(pid, SIGKILL);
    }
    /* a replica's directory: refused, exit 1 */
    CHECK_OK(imdb_init(rep, true, dbdir, &e));
    pid = fork();
    if (pid == 0) {
        int nul = open("/dev/null", O_WRONLY | O_CLOEXEC);
        if (nul >= 0) dup2(nul, 1), dup2(nul, 2);
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        execl(bin, bin, rep, "--socket", g_sock, "--server-dir", sdir, "--nosync", (char *)NULL);
        _exit(127);
    }
    SOFT(pid > 0 && wait_exit(pid) == 1);
}

/* a warning the engine raises during a statement reaches its client before the statement's DONE, as the CLI shows it:
 * the CHECKPOINT the size triggers after an INSERT fails (a segment's creation refused by the hooks, installed before
 * the server's threads start and armed by a flag), the INSERT itself committed */
static atomic_bool g_fail_seg;
static long fail_seg(imdb_io_call *c, void *ctx)
{
    (void)ctx;
    if (c->op == IMDB_IO_OPEN && (c->flags & O_CREAT) && c->name && strstr(c->name, ".seg") && atomic_load(&g_fail_seg)) {
        errno = EIO;
        return -1;
    }
    return 0;
}

static void t_server_warning(void)
{
    static const imdb_io_hooks h = {fail_seg, NULL, NULL};
    atomic_store(&g_fail_seg, false);
    imdb_io_set_hooks(&h);
    imdbs *s;
    g_ckpt = 4096;
    imdb_db *db = serve(&s, NULL);
    if (!db) imdb_io_set_hooks(NULL);
    CHECK(db);
    imdbc *c = login("admin", "pw-admin");
    reply r = {0};
    SOFT(c && q1(c, "CREATE TABLE t (id INT64 PRIMARY KEY, v TEXT)", &r) == 0 && !r.nerr);
    atomic_store(&g_fail_seg, true);
    int warned = 0;
    for (int k = 0; c && k < 60 && !warned; k++) {
        char sql[160];
        snprintf(sql, sizeof sql, "INSERT INTO t VALUES (%d, 'a value long enough that the log grows past its trigger soon')", k);
        SOFT(q1(c, sql, &r) == 0 && !r.nerr && r.ndone == 1);
        warned += r.nwarn > 0 && r.warn_before_done && strstr(r.warn, "CHECKPOINT") != NULL;
    }
    SOFT(warned == 1);
    atomic_store(&g_fail_seg, false);
    imdbc_close(c);
    unserve(db, s);
    imdb_io_set_hooks(NULL);
}

/* the stop in two steps (a signal's): begun, it waits for the running statement (not ready while it runs); a cancel of
 * every running statement (a second signal's, repeated: one landing before a statement's start is cleared by it) ends
 * it, its client given its ERROR and READY, then the stop is ready and returns at once */
static void t_server_stop_two(void)
{
    imdbs *s;
    imdb_db *db = serve(&s, NULL);
    CHECK(db);
    imdbc *c = login("admin", "pw-admin");
    CHECK(c);
    load_rows(c, 400);
    reply r = {0};
    SOFT(q1(c, "SET statement_timeout = 60000", &r) == 0 && !r.nerr);
    static const char slow[] = "SELECT COUNT(*) FROM big2 AS a, big2 AS b WHERE a.v + b.v = 99";
    imdbc_stmt st = {slow, sizeof slow - 1, NULL, 0};
    imdb_err e = {0};
    uint64_t before = started_now(s);
    SOFT(imdbc_query(c, &st, 1, &e) == 0);
    wait_started(s, before);
    imdbs_stop_begin(s);
    usleep(200000);
    SOFT(!imdbs_stop_ready(s)); /* the statement runs on: a stop never cuts one short by itself */
    for (int k = 0; k < 2000 && !imdbs_stop_ready(s); k++) {
        imdbs_cancel_all(s);
        usleep(10000);
    }
    SOFT(imdbs_stop_ready(s));
    SOFT(read_reply(c, &r) == 0 && r.nerr == 1 && r.err_code == (uint32_t)-IMDB_ERR_CANCELLED);
    SOFT(imdbs_stop(s, &e) == 0);
    imdbc_close(c);
    imdb_close(db);
    SOFT(imdbw_live_blocks() == g_blocks);
}

/* N1c: the same tests over TCP with TLS 1.3 (the pin's login), the answers the socket's; those that write raw frames or
 * read the socket's raw challenge (auth, protocol) stay on the socket, and t_tls holds TLS's own */
/* ---- N1d: COPY through the server (docs/n1-design.md §8d) ---- */

/* sql (a COPY ... FROM STDIN) sent and its COPY_IN read; then data sent in pieces of piece bytes (0: as one), its end,
 * and the statement's replies read to READY into r. Without a COPY_IN (an ERROR came instead), r holds that reply */
static int copy_in(imdbc *c, const char *sql, const void *data, size_t n, size_t piece, reply *r)
{
    imdb_err e = {0};
    imdbc_stmt st = {sql, strlen(sql), NULL, 0};
    if (imdbc_query(c, &st, 1, &e)) return e.code;
    if (read_reply(c, r)) return r->rc;
    if (!r->copy_in) return IMDB_OK;
    const uint8_t *p = data;
    if (!piece) piece = n ? n : 1;
    while (n) {
        size_t k = n < piece ? n : piece;
        if (imdbc_copy_data(c, p, k, &e)) return e.code;
        p += k, n -= k;
    }
    if (imdbc_copy_done(c, &e)) return e.code;
    return read_reply(c, r);
}

/* rows id, name, v for ids [from, to): CSV as COPY TO writes it (a field quoted only when it must be), so COPY TO's output
 * of them is these bytes */
static size_t make_rows(char *d, size_t cap, int from, int to)
{
    size_t n = 0;
    for (int i = from; i < to && n + 64 < cap; i++) n += (size_t)snprintf(d + n, cap - n, "%d,name %d,%d\n", i, i * 7, i % 97);
    return n;
}

/* the same with names ~200 bytes long: megabytes from few rows (a load under the sanitizers stays quick) */
static size_t make_wide_rows(char *d, size_t cap, int from, int to)
{
    static const char pad[] = "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrst"
                              "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrst";
    size_t n = 0;
    for (int i = from; i < to && n + 300 < cap; i++)
        n += (size_t)snprintf(d + n, cap - n, "%d,name %d %s,%d\n", i, i * 7, pad, i % 97);
    return n;
}

static uint64_t spool_held(imdbs *s)
{
    imdbs_counts cn;
    imdbs_counts_get(s, &cn);
    return cn.spool_held;
}

/* until the server's spools hold want bytes (10 s at most) */
static bool wait_held(imdbs *s, uint64_t want)
{
    for (int k = 0; k < 1000; k++) {
        if (spool_held(s) == want) return true;
        usleep(10000);
    }
    return false;
}

typedef struct capbuf {
    uint8_t *p;
    size_t n, cap;
} capbuf;

static int cap_wr(void *arg, const char *b, size_t n)
{
    capbuf *k = arg;
    if (k->n + n > k->cap) return -1;
    memcpy(k->p + k->n, b, n);
    k->n += n;
    return 0;
}

/* the embedded engine's COPY TO of sql on the database at dbdir (the server stopped): its bytes into k */
static bool embedded_copy_to(const char *sql, capbuf *k)
{
    const char *dbdir = g_dbdir;
    imdb_err e = {0};
    imdb_open_opts o = {.sync = 0};
    imdb_db *db = NULL;
    if (imdb_open(dbdir, &o, &db, &e)) {
        fprintf(stderr, "    reopen %s: %s\n", dbdir, e.msg);
        return false;
    }
    imdb_session ss;
    imdb_session_init(&ss, db);
    imdb_session_copy_io(&ss, NULL, cap_wr, k);
    imdb_result r;
    int rc = imdb_exec_one(&ss, sql, strlen(sql), NULL, 0, &r, &e);
    imdb_result_free(&r);
    imdb_session_close(&ss);
    imdb_close(db);
    if (rc) fprintf(stderr, "    %s: %s\n", sql, e.msg);
    return rc == 0;
}

/* COPY ... FROM STDIN through the server: no data, one byte a frame, pieces cutting rows, megabytes in 1 MiB frames;
 * COPY TO of the table and of a query, byte for byte the embedded engine's on the same database once the server stops */
static void t_server_copy_in(void)
{
    imdbs *s;
    imdb_db *db = serve(&s, NULL);
    CHECK(db);
    imdbc *c = login("admin", "pw-admin");
    CHECK(c);
    reply r = {0};
    SOFT(q1(c, "CREATE TABLE t (id INT64 PRIMARY KEY, name TEXT, v INT64)", &r) == 0 && !r.nerr);
    size_t cap = 8u << 20;
    char *d = malloc(cap);
    CHECK(d);
    SOFT(copy_in(c, "COPY t FROM STDIN", "", 0, 0, &r) == 0 && r.ndone == 1 && !r.nerr && r.count == 0);
    size_t n = make_rows(d, cap, 0, 100);
    SOFT(copy_in(c, "COPY t FROM STDIN", d, n, 1, &r) == 0 && r.ndone == 1 && !r.nerr && r.count == 100); /* a byte a frame */
    n = make_rows(d, cap, 100, 50100);
    SOFT(copy_in(c, "COPY t FROM STDIN", d, n, 4093, &r) == 0 && r.ndone == 1 && !r.nerr && r.count == 50000);
    n = make_rows(d, cap, 50100, 250100); /* ~5 MB: 1 MiB frames */
    SOFT(n > (4u << 20));
    SOFT(copy_in(c, "COPY t FROM STDIN", d, n, 0, &r) == 0 && r.ndone == 1 && !r.nerr && r.count == 200000);
    long long sum = 0;
    for (int i = 0; i < 250100; i++) sum += i % 97;
    char want[64];
    snprintf(want, sizeof want, "250100|%lld\n", sum);
    SOFT(q1(c, "SELECT COUNT(*), SUM(v) FROM t", &r) == 0 && !strcmp(r.text, want));
    SOFT(q1(c, "SELECT name FROM t WHERE id = 123456", &r) == 0 && !strcmp(r.text, "name 864192\n"));
    /* COPY TO through the server, then the same through the embedded engine */
    g_out = malloc(cap), g_outcap = cap, g_outlen = 0;
    CHECK(g_out);
    SOFT(q1(c, "COPY t TO STDOUT", &r) == 0 && r.ndone == 1 && !r.nerr && r.count == 250100 && r.nout == g_outlen);
    SOFT(!strcmp(r.seq, "OD"));
    size_t whole = g_outlen;
    uint8_t *got = g_out;
    g_out = malloc(1u << 20), g_outcap = 1u << 20, g_outlen = 0;
    CHECK(g_out);
    SOFT(q1(c, "COPY (SELECT id, v FROM t WHERE id < 1000 ORDER BY id DESC) TO STDOUT", &r) == 0 && r.count == 1000);
    size_t qlen = g_outlen;
    uint8_t *qgot = g_out;
    g_out = NULL;
    imdbs_counts cn;
    imdbs_counts_get(s, &cn);
    SOFT(cn.copy_in == 4 && cn.copy_out == 2 && cn.spool_held == 0);
    imdbc_close(c);
    unserve(db, s);
    SOFT(imdbsp_live() == 0);
    capbuf k = {malloc(cap), 0, cap};
    CHECK(k.p);
    SOFT(embedded_copy_to("COPY t TO STDOUT", &k) && k.n == whole && !memcmp(k.p, got, whole));
    k.n = 0;
    SOFT(embedded_copy_to("COPY (SELECT id, v FROM t WHERE id < 1000 ORDER BY id DESC) TO STDOUT", &k) && k.n == qlen &&
         !memcmp(k.p, qgot, qlen));
    free(k.p);
    free(got);
    free(qgot);
    free(d);
}

/* COPY TO past its ring (64 KiB): read at once, whole and in order within a batch; not read, its wait bound passed:
 * LIMIT after a prefix, the connection usable */
static void t_server_copy_out(void)
{
    imdbs_opts so;
    memset(&so, 0, sizeof so);
    so.copy_ring = 64u << 10, so.copy_wait_ms = 300;
    imdbs *s;
    imdb_db *db = serve(&s, &so);
    CHECK(db);
    imdbc *c = login("admin", "pw-admin");
    CHECK(c);
    reply r = {0};
    SOFT(q1(c, "CREATE TABLE t (id INT64 PRIMARY KEY, name TEXT, v INT64)", &r) == 0 && !r.nerr);
    size_t cap = 32u << 20; /* (TCP's loopback buffers hold megabytes: the output must pass them and the ring) */
    char *d = malloc(cap);
    CHECK(d);
    size_t n = make_wide_rows(d, cap, 0, 100000); /* ~23 MB */
    SOFT(copy_in(c, "COPY t FROM STDIN", d, n, 0, &r) == 0 && r.count == 100000);
    g_out = (uint8_t *)malloc(cap), g_outcap = cap, g_outlen = 0;
    CHECK(g_out);
    imdbc_stmt st[3] = {{"SELECT 1", 8, NULL, 0}, {"COPY t TO STDOUT", 16, NULL, 0}, {"SELECT 2", 8, NULL, 0}};
    imdb_err e = {0};
    SOFT(imdbc_query(c, st, 3, &e) == 0 && read_reply(c, &r) == 0);
    SOFT(!strcmp(r.seq, "CRDODCRD") && r.ndone == 3 && !r.nerr && g_outlen == n && !memcmp(g_out, d, n)); /* the order */
    /* not read: the engine fills the ring, waits 300 ms in all, then fails the statement */
    SOFT(imdbc_query(c, &st[1], 1, &e) == 0);
    usleep(1500000);
    g_outlen = 0;
    SOFT(read_reply(c, &r) == 0 && r.nerr == 1 && r.err_code == (uint32_t)-IMDB_ERR_LIMIT && strstr(r.err, "--copy-ring") &&
         g_outlen < n && !memcmp(g_out, d, g_outlen)); /* a prefix, then the ERROR */
    SOFT(q1(c, "SELECT COUNT(*) FROM t", &r) == 0 && !strcmp(r.text, "100000\n"));
    /* read slowly but always taking some, each gap (50 ms) under the bound and their sum past it: the bound is the
     * statement's, so LIMIT all the same (one per write would let it run on at the reader's pace) */
    SOFT(imdbc_query(c, &st[1], 1, &e) == 0);
    bool limit = false, done = false;
    for (int k = 0; k < 4000 && !limit && !done; k++) {
        imdbw_msg m;
        if (imdbc_next(c, &m, &e)) break;
        limit = m.type == IMDBW_ERROR && m.code == (uint32_t)-IMDB_ERR_LIMIT;
        done = m.type == IMDBW_DONE;
        usleep(50000);
    }
    SOFT(limit && !done && read_reply(c, &r) == 0 && !r.nerr); /* (its READY) */
    SOFT(q1(c, "SELECT COUNT(*) FROM t", &r) == 0 && !strcmp(r.text, "100000\n"));
    imdbs_counts cn;
    imdbs_counts_get(s, &cn);
    SOFT(cn.copy_limits == 2 && cn.copy_waits > 0 && cn.spool_held == 0);
    free(g_out);
    g_out = NULL;
    free(d);
    imdbc_close(c);
    unserve(db, s);
    SOFT(imdbsp_live() == 0);
}

/* the refusals: COPY_FAIL; bad data (after COPY_DONE); the spool's bound (at once); a failed spool write; CANCEL while
 * the data arrives; no spool directory; the O_TMPFILE path refused (the named file, unlinked at once): each answered,
 * the table unchanged, the connection usable, nothing held */
static void t_server_copy_refusals(void)
{
    imdbs_opts so;
    memset(&so, 0, sizeof so);
    so.copy_spool = 1u << 20;
    imdbs *s;
    imdb_db *db = serve(&s, &so);
    CHECK(db);
    imdbc *c = login("admin", "pw-admin");
    CHECK(c);
    reply r = {0};
    imdb_err e = {0};
    SOFT(q1(c, "CREATE TABLE t (id INT64 PRIMARY KEY, name TEXT, v INT64)", &r) == 0 && !r.nerr);
    size_t cap = 4u << 20;
    char *d = malloc(cap);
    CHECK(d);
    size_t n = make_rows(d, cap, 0, 1000);
    imdbc_stmt cp = {"COPY t FROM STDIN", 17, NULL, 0};
    /* COPY_FAIL */
    SOFT(imdbc_query(c, &cp, 1, &e) == 0 && read_reply(c, &r) == 0 && r.copy_in);
    SOFT(imdbc_copy_data(c, d, n, &e) == 0 && imdbc_copy_fail(c, "the operator stopped it", &e) == 0);
    SOFT(read_reply(c, &r) == 0 && r.nerr == 1 && r.err_code == (uint32_t)-IMDB_ERR_CANCELLED &&
         strstr(r.err, "failed by its client: the operator stopped it"));
    SOFT(q1(c, "SELECT COUNT(*) FROM t", &r) == 0 && !strcmp(r.text, "0\n"));
    /* bad data: the error after COPY_DONE, nothing written */
    const char *bad = "1,\"a\",1\n2,\"b\",x\n";
    SOFT(copy_in(c, "COPY t FROM STDIN", bad, strlen(bad), 0, &r) == 0 && r.nerr == 1 && strstr(r.err, "line 2"));
    SOFT(q1(c, "SELECT COUNT(*) FROM t", &r) == 0 && !strcmp(r.text, "0\n"));
    /* the bound (1 MiB): 3 MiB sent, refused at once (the ERROR may come while the client still sends) */
    n = make_rows(d, cap, 0, 150000);
    SOFT(n > (3u << 20) - 400000);
    SOFT(copy_in(c, "COPY t FROM STDIN", d, n, 65536, &r) == 0 && r.nerr == 1 && r.err_code == (uint32_t)-IMDB_ERR_LIMIT &&
         strstr(r.err, "--copy-spool"));
    SOFT(q1(c, "SELECT COUNT(*) FROM t", &r) == 0 && !strcmp(r.text, "0\n") && spool_held(s) == 0);
    /* a failed spool write (the hook: the open, then the first write) */
    n = make_rows(d, cap, 0, 100);
    imdbsp_fail_at(2);
    SOFT(copy_in(c, "COPY t FROM STDIN", d, n, 0, &r) == 0 && r.nerr == 1 && r.err_code == (uint32_t)-IMDB_ERR_IO);
    imdbsp_fail_at(0);
    SOFT(q1(c, "SELECT COUNT(*) FROM t", &r) == 0 && !strcmp(r.text, "0\n") && spool_held(s) == 0);
    /* CANCEL while the data arrives: answered at once; the client ends its COPY; the next request answered */
    SOFT(imdbc_query(c, &cp, 1, &e) == 0 && read_reply(c, &r) == 0 && r.copy_in);
    SOFT(imdbc_copy_data(c, d, n, &e) == 0);
    imdbc_cancel(c);
    SOFT(read_reply(c, &r) == 0 && r.nerr == 1 && r.err_code == (uint32_t)-IMDB_ERR_CANCELLED && strstr(r.err, "never ran"));
    SOFT(imdbc_copy_data(c, d, n, &e) == 0 && imdbc_copy_done(c, &e) == 0); /* the rest dropped, to its end */
    SOFT(q1(c, "SELECT COUNT(*) FROM t", &r) == 0 && !strcmp(r.text, "0\n") && spool_held(s) == 0);
    /* a spool read failed: COPY FROM's (the engine's read: the statement fails, nothing written) */
    imdbsp_fail_at(3); /* its open, its one write, then the read */
    SOFT(copy_in(c, "COPY t FROM STDIN", d, n, 0, &r) == 0 && r.nerr == 1 && r.err_code == (uint32_t)-IMDB_ERR_IO);
    imdbsp_fail_at(0);
    SOFT(q1(c, "SELECT COUNT(*) FROM t", &r) == 0 && !strcmp(r.text, "0\n") && spool_held(s) == 0);
    /* and COPY TO's (its connection's read of the ring: the connection ends, never a stream cut short and a DONE) */
    SOFT(q1(c, "CREATE TABLE t2 (id INT64 PRIMARY KEY)", &r) == 0 && q1(c, "INSERT INTO t2 VALUES (1), (2), (3)", &r) == 0);
    {
        imdbc *x = login("admin", "pw-admin");
        CHECK(x);
        imdbsp_fail_at(3); /* the engine's open and its one write, then the connection's read */
        uint64_t t0 = imdb_mono_ns();
        SOFT(q1(x, "COPY t2 TO STDOUT", &r) != 0 && r.ndone == 0);
        SOFT((imdb_mono_ns() - t0) / 1000000u < 5000); /* closed at once, never a hang to the client's timeout */
        imdbsp_fail_at(0);
        imdbc_close(x);
        SOFT(wait_held(s, 0));
    }
    /* a request, or TERMINATE, while the data is expected: a protocol error (§4), the connection closed, nothing held */
    for (int k = 0; k < 2; k++) {
        imdbc *x = login("admin", "pw-admin");
        CHECK(x);
        SOFT(imdbc_query(x, &cp, 1, &e) == 0 && read_reply(x, &r) == 0 && r.copy_in);
        SOFT(imdbc_copy_data(x, d, n, &e) == 0);
        imdbc_stmt one = {"SELECT 1", 8, NULL, 0};
        SOFT((k ? imdbc_terminate(x, &e) : imdbc_query(x, &one, 1, &e)) == 0);
        SOFT(read_reply(x, &r) != 0 && r.nerr == 1 && strstr(r.err, "COPY's data was expected"));
        imdbc_close(x);
        SOFT(wait_held(s, 0));
    }
    /* the named fallback: the file unlinked at once, the directory empty while it is held */
    imdbsp_no_tmpfile(true);
    SOFT(imdbc_query(c, &cp, 1, &e) == 0 && read_reply(c, &r) == 0 && r.copy_in);
    SOFT(imdbc_copy_data(c, d, n, &e) == 0 && wait_held(s, n));
    DIR *dp = opendir(g_spool);
    int names = 0;
    for (struct dirent *de; dp && (de = readdir(dp));) names += de->d_name[0] != '.';
    if (dp) closedir(dp);
    SOFT(dp && names == 0 && imdbsp_live() == 1);
    SOFT(imdbc_copy_done(c, &e) == 0 && read_reply(c, &r) == 0 && r.count == 100 && !r.nerr);
    imdbsp_no_tmpfile(false);
    imdbc_close(c);
    unserve(db, s);
    /* no spool directory: COPY refused by name both ways, before any COPY_IN (on the socket alone: over TCP the
     * certificate's server directory always gives one) */
    if (g_tcp) {
        free(d);
        return;
    }
    g_nospool = true;
    db = serve(&s, NULL);
    CHECK(db);
    c = login("admin", "pw-admin");
    CHECK(c);
    SOFT(q1(c, "CREATE TABLE t (id INT64 PRIMARY KEY)", &r) == 0 && !r.nerr);
    SOFT(copy_in(c, "COPY t FROM STDIN", "1\n", 2, 0, &r) == 0 && !r.copy_in && r.nerr == 1 && strstr(r.err, "spool directory"));
    SOFT(q1(c, "INSERT INTO t VALUES (1)", &r) == 0 && !r.nerr); /* (COPY TO refuses at its first bytes) */
    SOFT(q1(c, "COPY t TO STDOUT", &r) == 0 && r.nerr == 1 && strstr(r.err, "spool directory"));
    SOFT(q1(c, "SELECT COUNT(*) FROM t", &r) == 0 && !strcmp(r.text, "1\n"));
    imdbc_close(c);
    unserve(db, s);
    SOFT(imdbsp_live() == 0);
    free(d);
}

/* COPY in a transaction (rolled back, committed), BATCH; an upload longer than idle_in_transaction_timeout (the
 * transaction never idle) and than transaction_timeout (doomed: the COPY refused, only ROLLBACK ends it) */
static void t_server_copy_txn(void)
{
    imdbs *s;
    imdb_db *db = serve(&s, NULL);
    CHECK(db);
    imdbc *c = login("admin", "pw-admin");
    CHECK(c);
    reply r = {0};
    imdb_err e = {0};
    SOFT(q1(c, "CREATE TABLE t (id INT64 PRIMARY KEY, name TEXT, v INT64)", &r) == 0 && !r.nerr);
    char d[16384];
    size_t n = make_rows(d, sizeof d, 0, 200);
    SOFT(q1(c, "BEGIN", &r) == 0 && copy_in(c, "COPY t FROM STDIN", d, n, 0, &r) == 0 && r.count == 200);
    SOFT(q1(c, "ROLLBACK", &r) == 0 && q1(c, "SELECT COUNT(*) FROM t", &r) == 0 && !strcmp(r.text, "0\n"));
    SOFT(q1(c, "BEGIN", &r) == 0 && copy_in(c, "COPY t FROM STDIN", d, n, 0, &r) == 0 && r.count == 200);
    SOFT(q1(c, "COMMIT", &r) == 0 && q1(c, "SELECT COUNT(*) FROM t", &r) == 0 && !strcmp(r.text, "200\n"));
    n = make_rows(d, sizeof d, 200, 400);
    SOFT(copy_in(c, "COPY t FROM STDIN (BATCH 30)", d, n, 0, &r) == 0 && r.count == 200 && !r.nerr);
    SOFT(q1(c, "SELECT COUNT(*) FROM t", &r) == 0 && !strcmp(r.text, "400\n"));
    /* idle_in_transaction_timeout 300 ms, an upload of 1.2 s in pieces 100 ms apart: the transaction never idle */
    n = make_rows(d, sizeof d, 400, 412);
    imdbc_stmt cp = {"COPY t FROM STDIN", 17, NULL, 0};
    SOFT(q1(c, "SET idle_in_transaction_timeout = 300", &r) == 0 && !r.nerr && q1(c, "BEGIN", &r) == 0);
    SOFT(imdbc_query(c, &cp, 1, &e) == 0 && read_reply(c, &r) == 0 && r.copy_in);
    for (size_t k = 0; k < 12; k++) {
        SOFT(imdbc_copy_data(c, d + k * (n / 12), k == 11 ? n - 11 * (n / 12) : n / 12, &e) == 0);
        usleep(100000);
    }
    SOFT(imdbc_copy_done(c, &e) == 0 && read_reply(c, &r) == 0 && !r.nerr && r.count == 12);
    SOFT(q1(c, "COMMIT", &r) == 0 && !r.nerr && q1(c, "SELECT COUNT(*) FROM t", &r) == 0 && !strcmp(r.text, "412\n"));
    /* transaction_timeout 300 ms: its age still counts; doomed during the upload, the COPY refused, ROLLBACK ends it */
    n = make_rows(d, sizeof d, 412, 424);
    SOFT(q1(c, "SET idle_in_transaction_timeout = 0", &r) == 0 && q1(c, "SET transaction_timeout = 300", &r) == 0);
    SOFT(q1(c, "BEGIN", &r) == 0 && imdbc_query(c, &cp, 1, &e) == 0 && read_reply(c, &r) == 0 && r.copy_in);
    SOFT(imdbc_copy_data(c, d, n, &e) == 0);
    usleep(800000);
    SOFT(imdbc_copy_done(c, &e) == 0 && read_reply(c, &r) == 0 && r.nerr == 1 && strstr(r.err, "transaction timeout"));
    SOFT(q1(c, "ROLLBACK", &r) == 0 && !r.nerr && q1(c, "SELECT COUNT(*) FROM t", &r) == 0 && !strcmp(r.text, "412\n"));
    imdbc_close(c);
    unserve(db, s);
}

/* a client that leaves mid-upload (its spool freed at once), one that leaves its COPY TO unread, and the stop with a
 * COPY spooling: nothing held, nothing left open, the stop prompt */
static void t_server_copy_gone(void)
{
    imdbs_opts so;
    memset(&so, 0, sizeof so);
    so.copy_ring = 64u << 10;
    imdbs *s;
    imdb_db *db = serve(&s, &so);
    CHECK(db);
    imdbc *c = login("admin", "pw-admin");
    CHECK(c);
    reply r = {0};
    imdb_err e = {0};
    SOFT(q1(c, "CREATE TABLE t (id INT64 PRIMARY KEY, name TEXT, v INT64)", &r) == 0 && !r.nerr);
    size_t cap = 4u << 20;
    char *d = malloc(cap);
    CHECK(d);
    size_t n = make_rows(d, cap, 0, 100000);
    SOFT(copy_in(c, "COPY t FROM STDIN", d, n, 0, &r) == 0 && r.count == 100000);
    imdbc_stmt cp = {"COPY t FROM STDIN", 17, NULL, 0};
    imdbc *a = login("admin", "pw-admin");
    CHECK(a);
    SOFT(imdbc_query(a, &cp, 1, &e) == 0 && read_reply(a, &r) == 0 && r.copy_in);
    SOFT(imdbc_copy_data(a, d, n, &e) == 0 && wait_held(s, n));
    imdbc_close(a); /* gone mid-upload */
    SOFT(wait_held(s, 0) && imdbsp_live() == 0);
    imdbc *b = login("admin", "pw-admin");
    CHECK(b);
    imdbc_stmt to = {"COPY t TO STDOUT", 16, NULL, 0};
    SOFT(imdbc_query(b, &to, 1, &e) == 0);
    usleep(200000); /* its ring full, the engine waiting */
    imdbc_close(b);
    SOFT(wait_held(s, 0));
    SOFT(q1(c, "SELECT COUNT(*) FROM t", &r) == 0 && !strcmp(r.text, "100000\n")); /* the engine answers again */
    imdbc *k = login("admin", "pw-admin");
    CHECK(k);
    SOFT(imdbc_query(k, &cp, 1, &e) == 0 && read_reply(k, &r) == 0 && r.copy_in);
    SOFT(imdbc_copy_data(k, d, 1000, &e) == 0 && wait_held(s, 1000));
    uint64_t t0 = imdb_mono_ns();
    imdbc_close(c);
    SOFT(imdbs_stop(s, &e) == 0); /* a COPY spooling (k's, open past the stop): the stop never waits for it */
    SOFT((imdb_mono_ns() - t0) / 1000000u < 5000);
    SOFT(imdbsp_live() == 0);
    imdbc_close(k);
    imdb_close(db);
    SOFT(imdbw_live_blocks() == g_blocks);
    free(d);
}

/* a COPY whose data stops for copy_idle_ms (300) ends its connection, its ERROR first; nothing held */
static void t_server_copy_idle(void)
{
    imdbs_opts so;
    memset(&so, 0, sizeof so);
    so.copy_idle_ms = 300;
    imdbs *s;
    imdb_db *db = serve(&s, &so);
    CHECK(db);
    imdbc *c = login("admin", "pw-admin");
    CHECK(c);
    reply r = {0};
    imdb_err e = {0};
    SOFT(q1(c, "CREATE TABLE t (id INT64 PRIMARY KEY, name TEXT, v INT64)", &r) == 0 && !r.nerr);
    char d[4096];
    size_t n = make_rows(d, sizeof d, 0, 50);
    imdbc_stmt cp = {"COPY t FROM STDIN", 17, NULL, 0};
    SOFT(imdbc_query(c, &cp, 1, &e) == 0 && read_reply(c, &r) == 0 && r.copy_in);
    SOFT(imdbc_copy_data(c, d, n, &e) == 0);
    usleep(1200000);
    SOFT(read_reply(c, &r) != 0 && r.nerr == 1 && strstr(r.err, "stopped arriving")); /* its ERROR, then the close */
    imdbs_counts cn;
    imdbs_counts_get(s, &cn);
    SOFT(cn.copy_idle == 1 && wait_held(s, 0));
    imdbc_close(c);
    unserve(db, s);
    SOFT(imdbsp_live() == 0);
}

typedef struct trickler {
    imdbc *c;
    const char *d;
    size_t n;
    atomic_bool done;    /* its COPY_DONE sent */
    atomic_bool release; /* its last piece held until the test lets it go (never a clock) */
    int rc;
} trickler;

static void *trickle(void *arg)
{
    trickler *t = arg;
    imdb_err e = {0};
    for (size_t k = 0; k < 10 && !t->rc; k++) {
        size_t part = k == 9 ? t->n - 9 * (t->n / 10) : t->n / 10;
        while (k == 9 && !atomic_load(&t->release)) usleep(1000);
        t->rc = imdbc_copy_data(t->c, t->d + k * (t->n / 10), part, &e);
        usleep(100000);
    }
    atomic_store(&t->done, true);
    if (!t->rc) t->rc = imdbc_copy_done(t->c, &e);
    return NULL;
}

/* the engine never waits on a client's network: another client's statements answered while one trickles its COPY's
 * data, and while another leaves its COPY TO (held whole in its ring) unread */
static void t_server_copy_fair(void)
{
    imdbs_opts so;
    memset(&so, 0, sizeof so);
    so.copy_ring = 8u << 20;
    imdbs *s;
    imdb_db *db = serve(&s, &so);
    CHECK(db);
    imdbc *a = login("admin", "pw-admin"), *b = login("admin", "pw-admin");
    CHECK(a && b);
    reply r = {0};
    imdb_err e = {0};
    SOFT(q1(b, "CREATE TABLE t (id INT64 PRIMARY KEY, name TEXT, v INT64)", &r) == 0 && !r.nerr);
    size_t cap = 4u << 20;
    char *d = malloc(cap);
    CHECK(d);
    size_t n = make_rows(d, cap, 0, 50000);
    imdbc_stmt cp = {"COPY t FROM STDIN", 17, NULL, 0};
    SOFT(imdbc_query(a, &cp, 1, &e) == 0 && read_reply(a, &r) == 0 && r.copy_in);
    trickler t = {.c = a, .d = d, .n = n};
    pthread_t th;
    CHECK(pthread_create(&th, NULL, trickle, &t) == 0);
    int answered = 0;
    for (int i = 0; i < 20; i++) answered += q1(b, "SELECT COUNT(*) FROM t", &r) == 0 && !strcmp(r.text, "0\n");
    SOFT(answered == 20 && !atomic_load(&t.done)); /* all twenty while the upload went on (its last piece held) */
    atomic_store(&t.release, true);
    pthread_join(th, NULL);
    SOFT(t.rc == 0 && read_reply(a, &r) == 0 && r.count == 50000 && !r.nerr);
    /* a COPY TO left unread: its output (~1.2 MB) whole in its ring, the engine free for b */
    g_out = malloc(cap), g_outcap = cap, g_outlen = 0;
    CHECK(g_out);
    imdbc_stmt to = {"COPY t TO STDOUT", 16, NULL, 0};
    SOFT(imdbc_query(a, &to, 1, &e) == 0);
    usleep(300000);
    answered = 0;
    for (int i = 0; i < 20; i++) answered += q1(b, "SELECT COUNT(*) FROM t", &r) == 0 && !strcmp(r.text, "50000\n");
    imdbs_counts cn;
    imdbs_counts_get(s, &cn);
    SOFT(answered == 20 && cn.copy_waits == 0);
    SOFT(read_reply(a, &r) == 0 && !r.nerr && r.count == 50000 && g_outlen == n && !memcmp(g_out, d, n));
    free(g_out);
    g_out = NULL;
    free(d);
    imdbc_close(a);
    imdbc_close(b);
    unserve(db, s);
}

/* a COPY TO whose output comes slowly (the test's hold: 700 ms between its writes): its ring empty between writes is no
 * reply waiting, so a send_timeout of 300 ms never drops its client, which reads all of it */
static void t_server_copy_slow_output(void)
{
    imdbs_opts so;
    memset(&so, 0, sizeof so);
    so.send_timeout_ms = 300;
    imdbs *s;
    imdb_db *db = serve(&s, &so);
    CHECK(db);
    imdbc *c = login("admin", "pw-admin");
    CHECK(c);
    reply r = {0};
    SOFT(q1(c, "CREATE TABLE t (id INT64 PRIMARY KEY, name TEXT, v INT64)", &r) == 0 && !r.nerr);
    size_t cap = 1u << 20;
    char *d = malloc(cap);
    CHECK(d);
    size_t n = make_rows(d, cap, 0, 12000); /* ~240 KB: four writes of COPY's 64 KiB buffer */
    SOFT(n > 3 * 65536 && copy_in(c, "COPY t FROM STDIN", d, n, 0, &r) == 0 && r.count == 12000);
    g_out = malloc(cap), g_outcap = cap, g_outlen = 0;
    CHECK(g_out);
    imdbs_test_copy_hold(700);
    SOFT(q1(c, "COPY t TO STDOUT", &r) == 0 && !r.nerr && r.count == 12000 && g_outlen == n && !memcmp(g_out, d, n));
    imdbs_test_copy_hold(0);
    imdbs_counts cn;
    imdbs_counts_get(s, &cn);
    SOFT(cn.dropped == 0);
    free(g_out);
    g_out = NULL;
    free(d);
    imdbc_close(c);
    unserve(db, s);
}

/* the generated rows of the measurement: ids from next, in pieces of up to cap bytes */
typedef struct rowgen {
    int next, end;
    char *buf;
    size_t len, off;
} rowgen;

static long gen_read(void *arg, char *out, size_t cap)
{
    rowgen *g = arg;
    if (g->off == g->len) {
        if (g->next >= g->end) return 0;
        int to = g->next + 100000 < g->end ? g->next + 100000 : g->end;
        g->len = make_rows(g->buf, 4u << 20, g->next, to), g->off = 0;
        g->next = to;
    }
    size_t k = g->len - g->off < cap ? g->len - g->off : cap;
    memcpy(out, g->buf + g->off, k);
    g->off += k;
    return (long)k;
}

/* the cost of the spool (§8d, recorded): IMDB_SRV_COPY_MB megabytes of rows loaded by COPY through the socket (upload,
 * spool and load, serial) and by the embedded engine into a database of its own beside it; times printed, nothing
 * asserted but that both load every row. Skipped unless IMDB_SRV_COPY_MB is set */
static void t_server_copy_measure(void)
{
    const char *mb = getenv("IMDB_SRV_COPY_MB");
    if (!mb) return;
    int rows = (int)(atol(mb) * 1000000 / 21); /* ~21 bytes a row */
    imdbs *s;
    g_sync = 1;
    imdb_db *db = serve(&s, NULL);
    CHECK(db);
    imdbc *c = login("admin", "pw-admin");
    CHECK(c);
    imdbc_set_timeout(c, 0);
    reply r = {0};
    imdb_err e = {0};
    SOFT(q1(c, "CREATE TABLE t (id INT64 PRIMARY KEY, name TEXT, v INT64)", &r) == 0 && !r.nerr);
    rowgen g = {0, rows, malloc(4u << 20), 0, 0};
    char *piece = malloc(8u << 20);
    CHECK(g.buf && piece);
    imdbc_stmt cp = {"COPY t FROM STDIN (BATCH 100000)", 32, NULL, 0}; /* (a transaction holds 768 MiB at most) */
    uint64_t t0 = imdb_mono_ns();
    SOFT(imdbc_query(c, &cp, 1, &e) == 0 && read_reply(c, &r) == 0 && r.copy_in);
    uint64_t bytes = 0;
    for (long k; (k = gen_read(&g, piece, 8u << 20)) > 0; bytes += (uint64_t)k) SOFT(imdbc_copy_data(c, piece, (size_t)k, &e) == 0);
    uint64_t t1 = imdb_mono_ns();
    SOFT(imdbc_copy_done(c, &e) == 0 && read_reply(c, &r) == 0 && !r.nerr && r.count == (uint64_t)rows);
    uint64_t t2 = imdb_mono_ns();
    imdbc_close(c);
    unserve(db, s);
    char dir[300];
    snprintf(dir, sizeof dir, "%s/embedded", test_tmpdir());
    imdb_open_opts o = {.sync = 1};
    imdb_db *db2 = NULL;
    CHECK(imdb_init(dir, false, NULL, &e) == 0 && imdb_open(dir, &o, &db2, &e) == 0);
    SOFT(sql_run(db2, "CREATE TABLE t (id INT64 PRIMARY KEY, name TEXT, v INT64)") == 0);
    g.next = 0, g.len = g.off = 0;
    imdb_session ss;
    imdb_session_init(&ss, db2);
    imdb_session_copy_io(&ss, gen_read, NULL, &g);
    imdb_result res;
    uint64_t t3 = imdb_mono_ns();
    SOFT(imdb_exec_one(&ss, "COPY t FROM STDIN (BATCH 100000)", 32, NULL, 0, &res, &e) == 0 && res.count == (uint64_t)rows);
    uint64_t t4 = imdb_mono_ns();
    imdb_result_free(&res);
    imdb_session_close(&ss);
    imdb_close(db2);
    fprintf(stderr, "    COPY of %llu bytes (%d rows): through the socket %.2f s (the upload into the spool %.2f s, then the "
                    "load %.2f s); embedded %.2f s\n",
            (unsigned long long)bytes, rows, (double)(t2 - t0) / 1e9, (double)(t1 - t0) / 1e9, (double)(t2 - t1) / 1e9,
            (double)(t4 - t3) / 1e9);
    free(piece);
    free(g.buf);
}

/* the server's spools full (copy_spool exactly one held upload): a COPY TO refused at once, never waiting on another
 * client's upload; queue_max 1, so a COPY's frames are read past a full queue; a CANCEL ends a COPY TO's wait for room
 * at once (copy_wait the default 60 s) */
static void t_server_copy_full(void)
{
    size_t cap = 8u << 20;
    char *d = malloc(cap);
    CHECK(d);
    size_t n = make_wide_rows(d, cap, 0, 20000); /* ~4.6 MB: past the ring and the socket's buffers */
    imdbs_opts so;
    memset(&so, 0, sizeof so);
    so.copy_spool = n, so.queue_max = 1, so.copy_ring = 64u << 10;
    imdbs *s;
    imdb_db *db = serve(&s, &so);
    if (!db) free(d); /* (its buffer not leaked by the CHECK's return: m50's s1 on a full /dev/shm, 11-26) */
    CHECK(db);
    imdbc *a = login("admin", "pw-admin"), *b = login("admin", "pw-admin");
    CHECK(a && b);
    reply r = {0};
    imdb_err e = {0};
    SOFT(q1(a, "CREATE TABLE t (id INT64 PRIMARY KEY, name TEXT, v INT64)", &r) == 0 && !r.nerr);
    SOFT(copy_in(a, "COPY t FROM STDIN", d, n, 65536, &r) == 0 && r.count == 20000 && !r.nerr); /* past a queue of one */
    imdbc_stmt cp = {"COPY t2 FROM STDIN", 18, NULL, 0};
    SOFT(q1(a, "CREATE TABLE t2 (id INT64 PRIMARY KEY, name TEXT, v INT64)", &r) == 0 && !r.nerr);
    SOFT(imdbc_query(a, &cp, 1, &e) == 0 && read_reply(a, &r) == 0 && r.copy_in);
    SOFT(imdbc_copy_data(a, d, n, &e) == 0 && wait_held(s, n)); /* every byte of the bound held by a's upload */
    uint64_t t0 = imdb_mono_ns();
    SOFT(q1(b, "COPY t TO STDOUT", &r) == 0 && r.nerr == 1 && r.err_code == (uint32_t)-IMDB_ERR_LIMIT &&
         strstr(r.err, "spools are full"));
    SOFT((imdb_mono_ns() - t0) / 1000000u < 5000); /* at once: no wait on a's upload */
    SOFT(imdbc_copy_done(a, &e) == 0 && read_reply(a, &r) == 0 && r.count == 20000 && !r.nerr);
    SOFT(q1(b, "SELECT COUNT(*) FROM t2", &r) == 0 && !strcmp(r.text, "20000\n") && wait_held(s, 0));
    imdbc_close(a);
    imdbc_close(b);
    unserve(db, s);
    /* b's COPY TO, unread past its ring: the engine waits; a CANCEL ends the wait at once. On a server of the default
     * queue: CANCEL is read in band, so a queue of one, full with the COPY TO itself, reads it only once that ends (D32) */
    memset(&so, 0, sizeof so);
    so.copy_ring = 64u << 10;
    db = serve(&s, &so);
    CHECK(db);
    a = login("admin", "pw-admin"), b = login("admin", "pw-admin");
    CHECK(a && b);
    SOFT(q1(a, "CREATE TABLE t (id INT64 PRIMARY KEY, name TEXT, v INT64)", &r) == 0 && !r.nerr);
    SOFT(q1(a, "CREATE TABLE t2 (id INT64 PRIMARY KEY)", &r) == 0 && !r.nerr);
    SOFT(copy_in(a, "COPY t FROM STDIN", d, n, 0, &r) == 0 && r.count == 20000 && !r.nerr);
    SOFT(q1(a, "INSERT INTO t2 SELECT id FROM t", &r) == 0 && r.count == 20000);
    imdbc_stmt to = {"COPY t TO STDOUT", 16, NULL, 0};
    SOFT(imdbc_query(b, &to, 1, &e) == 0);
    usleep(300000);
    /* CANCEL sent as raw bytes, b reading nothing (its ring stays full: no row the engine's own check would reach): the
     * wait itself ends, so a's statement is answered at once */
    imdbw_buf cb;
    imdbw_buf_init(&cb);
    imdbw_msg cm = {.type = IMDBW_CANCEL};
    imdbw_msg_put(&cb, &cm, NULL);
    SOFT(!cb.err && imdbc_send_raw(b, cb.p, cb.len, &e) == 0);
    imdbw_buf_free(&cb);
    t0 = imdb_mono_ns();
    SOFT(q1(a, "SELECT COUNT(*) FROM t2", &r) == 0 && !strcmp(r.text, "20000\n"));
    SOFT((imdb_mono_ns() - t0) / 1000000u < 5000);
    SOFT(read_reply(b, &r) == 0 && r.nerr == 1 && r.err_code == (uint32_t)-IMDB_ERR_CANCELLED); /* a prefix, then it */
    SOFT(q1(b, "SELECT COUNT(*) FROM t2", &r) == 0 && !strcmp(r.text, "20000\n") && wait_held(s, 0));
    imdbc_close(a);
    imdbc_close(b);
    unserve(db, s);
    free(d);
}

/* the server-wide bound (3.5 MiB): three uploads of 1 MiB held at once, a fourth refused at once; the three then run */
static void t_server_copy_bound(void)
{
    imdbs_opts so;
    memset(&so, 0, sizeof so);
    so.copy_spool = (7u << 20) / 2;
    imdbs *s;
    imdb_db *db = serve(&s, &so);
    CHECK(db);
    imdbc *c[4];
    for (int i = 0; i < 4; i++) {
        c[i] = login("admin", "pw-admin");
        CHECK(c[i]);
    }
    reply r = {0};
    imdb_err e = {0};
    SOFT(q1(c[0], "CREATE TABLE t (id INT64 PRIMARY KEY, name TEXT, v INT64)", &r) == 0 && !r.nerr);
    size_t cap = 4u << 20;
    char *d = malloc(cap);
    CHECK(d);
    imdbc_stmt cp = {"COPY t FROM STDIN", 17, NULL, 0};
    size_t len[4];
    uint64_t held = 0;
    for (int i = 0; i < 4; i++) { /* each just under 1 MiB of whole rows: one frame */
        len[i] = make_rows(d + i * (1u << 20), 1u << 20, i * 100000, i * 100000 + 60000);
        SOFT(len[i] > (1u << 20) - 100);
        SOFT(imdbc_query(c[i], &cp, 1, &e) == 0 && read_reply(c[i], &r) == 0 && r.copy_in);
        SOFT(imdbc_copy_data(c[i], d + i * (1u << 20), len[i], &e) == 0);
        if (i < 3) SOFT(wait_held(s, held += len[i]));
    }
    SOFT(read_reply(c[3], &r) == 0 && r.nerr == 1 && r.err_code == (uint32_t)-IMDB_ERR_LIMIT); /* before its end */
    SOFT(imdbc_copy_done(c[3], &e) == 0 && spool_held(s) == held);
    for (int i = 0; i < 3; i++) SOFT(imdbc_copy_done(c[i], &e) == 0 && read_reply(c[i], &r) == 0 && !r.nerr);
    SOFT(q1(c[3], "SELECT COUNT(*) FROM t", &r) == 0 && !r.nerr && spool_held(s) == 0);
    for (int i = 0; i < 4; i++) imdbc_close(c[i]);
    free(d);
    unserve(db, s);
}


static imdbc *login_runs(const char *user, const char *pw); /* (below) */

/* until the server's connection is wholly closed (after its lingering close): on the socket, the client's POLLHUP; over
 * TCP, which gives a client no POLLHUP for its peer's close, the server's own count of that connection's end. 10 s at
 * most (a client's frames are readable at once, so the wait sleeps between its polls) */
static bool server_closed(imdbs *s, imdbc *c, uint64_t ends_before, int cause)
{
    for (int w = 0; c && w < 1000; w++) {
        if (g_tcp) {
            imdbs_counts n;
            imdbs_counts_get(s, &n);
            if (n.ends[cause] > ends_before) return true;
        } else {
            struct pollfd pf = {imdbc_fd(c), POLLIN, 0};
            if (poll(&pf, 1, 10) == 1 && (pf.revents & POLLHUP)) return true;
        }
        usleep(10000);
    }
    return false;
}

static uint64_t ends_of(imdbs *s, int cause)
{
    imdbs_counts n;
    imdbs_counts_get(s, &n);
    return n.ends[cause];
}


/* The C client's side of the SESSION frame (§4) against a server of the test's own (the codec's pieces: the hello, the
 * challenge, SCRAM over the AuthMessage, the verdict), whose first frame after its verdict is chosen: a SESSION is the
 * session's id (imdbc_session_id); an id of 0 and another frame first refuse the login (connect fails, a protocol
 * error); a second SESSION is refused at the next read; an ERROR first is a login refused, its words connect's error */
typedef struct fakesrv {
    int lfd;
    int mode; /* 0 SESSION 7; 1 an id of 0; 2 a PONG first; 3 two SESSIONs; 4 an ERROR first; 5 the verdict, then nothing (a
               * server older than SESSION); 6 the hello read, then nothing (a server stalled mid-login) */
} fakesrv;

static bool fk_read(int fd, uint8_t *p, size_t n)
{
    while (n) {
        ssize_t k = read(fd, p, n);
        if (k <= 0) return false;
        p += k, n -= (size_t)k;
    }
    return true;
}

static void fk_frame(int fd, const imdbw_msg *m)
{
    imdbw_buf b;
    imdbw_buf_init(&b);
    imdbw_msg_put(&b, m, NULL);
    if (!b.err && write(fd, b.p, b.len) != (ssize_t)b.len) abort();
    imdbw_buf_free(&b);
}

static void *fake_main(void *arg)
{
    fakesrv *f = arg;
    int fd = accept(f->lfd, NULL, NULL);
    if (fd < 0) return NULL;
    uint8_t hello[IMDBW_HELLO_LEN], chb[IMDBW_CHALLENGE_LEN], proof[IMDBW_KEY], sig[IMDBW_KEY], vb[IMDBW_VERDICT_LEN];
    uint8_t am[IMDBW_AUTHMSG_LEN], zero[IMDBW_KEY] = {0};
    if (f->mode == 6) { /* the hello read, then silence to the client's close */
        uint8_t x6;
        if (fk_read(fd, hello, sizeof hello))
            while (read(fd, &x6, 1) > 0) {
            }
        close(fd);
        return NULL;
    }
    imdbw_challenge ch;
    memset(&ch, 0, sizeof ch);
    ch.version = 1;
    ch.salt_len = 16;
    memset(ch.salt, 0x5a, 16);
    ch.iter = 1000;
    memset(ch.nonce, 0x33, sizeof ch.nonce);
    imdb_scram v;
    imdb_err e = {0};
    if (fk_read(fd, hello, sizeof hello) && !imdbw_challenge_put(&ch, chb) && write(fd, chb, sizeof chb) == (ssize_t)sizeof chb &&
        fk_read(fd, proof, sizeof proof) && !imdb_scram_make("pw-fake", 7, 1000, ch.salt, 16, &v, &e)) {
        imdbw_auth_message(IMDBW_EP_UNIX, hello, chb, zero, am);
        bool ok = imdbw_scram_server(v.stored, v.server, am, proof, sig);
        imdbw_verdict vd;
        memset(&vd, 0, sizeof vd);
        vd.code = ok ? IMDBW_VERDICT_OK : IMDBW_VERDICT_REFUSED;
        if (ok) memcpy(vd.sig, sig, IMDBW_KEY);
        if (!imdbw_verdict_put(&vd, vb) && write(fd, vb, sizeof vb) == (ssize_t)sizeof vb && ok) {
            imdbw_msg m = {.type = IMDBW_SESSION, .sid = 7};
            if (f->mode == 5) {
                /* nothing: an older server's login ends at its verdict */
            } else if (f->mode == 1) { /* an id of 0: written by hand (the encoder refuses it) */
                uint8_t raw[13] = {9, 0, 0, 0, IMDBW_SESSION};
                if (write(fd, raw, sizeof raw) != (ssize_t)sizeof raw) abort();
            } else if (f->mode == 2) {
                imdbw_msg p = {.type = IMDBW_PONG};
                fk_frame(fd, &p);
            } else if (f->mode == 4) {
                imdbw_text t = {(const uint8_t *)"too many connections for this role", 34};
                imdbw_msg er = {.type = IMDBW_ERROR, .code = (uint32_t)-IMDB_ERR_LIMIT, .texts = &t, .ntexts = 1};
                imdbw_sqlstate(er.code, 0, er.sqlstate); /* L2 */
                fk_frame(fd, &er);
            } else {
                fk_frame(fd, &m);
                if (f->mode == 3) {
                    m.sid = 8;
                    fk_frame(fd, &m);
                }
            }
        }
    }
    uint8_t x;
    while (read(fd, &x, 1) > 0) { /* to the client's close */
    }
    close(fd);
    return NULL;
}

static void t_client_session(void)
{
    char path[256];
    snprintf(path, sizeof path, "%s/fake.s", test_tmpdir());
    imdbc_test_login_ms(300); /* the 11-24 review: the login's bound, short here */
    for (int mode = 0; mode < 7; mode++) {
        unlink(path);
        int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        struct sockaddr_un sa;
        memset(&sa, 0, sizeof sa);
        sa.sun_family = AF_UNIX;
        snprintf(sa.sun_path, sizeof sa.sun_path, "%s", path);
        CHECK(lfd >= 0 && bind(lfd, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(lfd, 1) == 0);
        fakesrv f = {lfd, mode};
        pthread_t th;
        CHECK(pthread_create(&th, NULL, fake_main, &f) == 0);
        imdbc *c = NULL;
        imdb_err e = {0};
        uint64_t t0 = imdb_mono_ns();
        int rc = imdbc_connect(path, "alice", "pw-fake", 7, &c, &e);
        uint64_t took_ms = (imdb_mono_ns() - t0) / 1000000;
        if (mode == 5 || mode == 6) { /* bounded: an IMDB_ERR_IO within the bound (and well before a test's timeout) */
            CHECK(rc == IMDB_ERR_IO && !c && strstr(e.msg, "no reply within 300 ms") && took_ms >= 250 && took_ms < 10000);
        } else if (mode == 0 || mode == 3) {
            CHECK(rc == IMDB_OK && c && imdbc_session_id(c) == 7);
            if (mode == 3 && c) {
                imdbw_msg m;
                imdb_err e2 = {0};
                CHECK(imdbc_next(c, &m, &e2) == IMDB_ERR_CORRUPT && strstr(e2.msg, "a second SESSION"));
            }
        } else if (mode == 4) {
            CHECK(rc == IMDB_ERR_LIMIT && !c && strstr(e.msg, "the server refused the login: too many connections"));
        } else {
            CHECK(rc != IMDB_OK && !c);
            if (mode == 2) CHECK(strstr(e.msg, "not a SESSION") != NULL);
        }
        imdbc_close(c);
        pthread_join(th, NULL);
        close(lfd);
    }
    unlink(path);
    imdbc_test_login_ms(0);
}
static bool refused_after_login(const char *user, const char *pw, const char *want);
static bool list_of(imdbc *c, reply *r);
static int sess_at(const reply *r, uint64_t id);


/* the 11-24 review: a login held between its challenge and its proof (the raw exchange), so a role changes between the
 * snapshot its challenge came from and its admission */
typedef struct rawlog {
    int fd;
    uint8_t hb[IMDBW_HELLO_LEN], chb[IMDBW_CHALLENGE_LEN];
    imdbw_challenge ch;
} rawlog;

static bool rawlog_begin(rawlog *r, const char *user)
{
    memset(r, 0, sizeof *r);
    r->fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    memcpy(sa.sun_path, g_sock, strlen(g_sock) + 1);
    struct timeval tv = {10, 0};
    imdbw_hello h;
    memset(&h, 0, sizeof h);
    h.version = 1;
    memcpy(h.user, user, strlen(user));
    test_rand_bytes(h.nonce, sizeof h.nonce);
    imdb_err e = {0};
    return r->fd >= 0 && !connect(r->fd, (struct sockaddr *)&sa, sizeof sa) &&
           !setsockopt(r->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) && !imdbw_hello_put(&h, r->hb) &&
           write(r->fd, r->hb, sizeof r->hb) == (ssize_t)sizeof r->hb &&
           recv(r->fd, r->chb, sizeof r->chb, MSG_WAITALL) == (ssize_t)sizeof r->chb && !imdbw_challenge_get(r->chb, &r->ch, &e);
}

/* the proof for pw against the held challenge; the verdict's code (-1: the exchange failed, -2: an OK verdict whose
 * signature is not the server's) */
static int rawlog_finish(rawlog *r, const char *pw)
{
    uint8_t am[IMDBW_AUTHMSG_LEN], proof[IMDBW_PROOF_LEN], want[IMDBW_KEY], vb[IMDBW_VERDICT_LEN], zero[IMDBW_KEY] = {0};
    imdbw_verdict v;
    imdb_err e = {0};
    imdbw_auth_message(IMDBW_EP_UNIX, r->hb, r->chb, zero, am);
    if (imdbw_scram_client(pw, strlen(pw), &r->ch, am, proof, want) || write(r->fd, proof, sizeof proof) != (ssize_t)sizeof proof ||
        recv(r->fd, vb, sizeof vb, MSG_WAITALL) != (ssize_t)sizeof vb || imdbw_verdict_get(vb, &v, &e))
        return -1;
    return v.code == IMDBW_VERDICT_OK && memcmp(v.sig, want, IMDBW_KEY) ? -2 : (int)v.code;
}

/* a server's frame on the raw connection, decoded into m (its body in buf) */
static bool rawlog_frame(rawlog *r, imdbw_msg *m, uint8_t *buf, size_t cap)
{
    uint8_t h[IMDBW_HEAD];
    uint32_t len = 0;
    uint8_t type = 0;
    imdb_err e = {0};
    memset(m, 0, sizeof *m);
    return recv(r->fd, h, sizeof h, MSG_WAITALL) == (ssize_t)sizeof h && !imdbw_head_get(h, true, &len, &type, &e) && len &&
           len - 1 <= cap && (len == 1 || recv(r->fd, buf, len - 1, MSG_WAITALL) == (ssize_t)(len - 1)) &&
           !imdbw_msg_get(type, buf, len - 1, NULL, m, &e);
}

/* The 11-24 review's admission (srv.c admit_current): a login proven against the snapshot its challenge came from is
 * admitted only as the login catalog stands at its admission. Each case: a login held at its challenge, the role changed
 * through another session (its reply leaves after the logins are made again: logins_made moved), the old proof sent:
 * a new password, a rename, NOLOGIN and DROP each the wrong password's verdict, the login and the role's tally untouched
 * (logins unchanged, the refusal counted, a superuser's SESSIONS no session of the role); a superuser demoted meanwhile
 * admitted as it now stands (its SESSIONS its own role's alone). Before the fix each was admitted with the old snapshot */
static void t_server_login_current(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.role_conns = 1; /* a refused login that entered its role's tally would refuse the role's next login */
    imdbs *s = NULL;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    if (!db) return;
    imdbc *a = login("admin", "pw-admin");
    CHECK(a);
    reply r = {0};
    static const char *const make[] = {"CREATE ROLE k1 LOGIN PASSWORD 'pw-k1'", "CREATE ROLE k2 LOGIN PASSWORD 'pw-k2'",
                                       "CREATE ROLE k3 LOGIN PASSWORD 'pw-k3'", "CREATE ROLE k4 LOGIN PASSWORD 'pw-k4'",
                                       "CREATE ROLE boss LOGIN SUPERUSER PASSWORD 'pw-boss'"};
    for (size_t i = 0; i < sizeof make / sizeof *make; i++) SOFT(q1(a, make[i], &r) == 0 && !r.nerr);
    static const struct {
        const char *user, *pw, *change, *after_user, *after_pw; /* after: a login as the role now stands (NULL: none) */
    } k[] = {
        {"k1", "pw-k1", "ALTER ROLE k1 PASSWORD 'pw-k1b'", "k1", "pw-k1b"},
        {"k2", "pw-k2", "ALTER ROLE k2 RENAME TO k2b", "k2b", "pw-k2"}, /* the verifier kept: the name alone decides */
        {"k3", "pw-k3", "ALTER ROLE k3 NOLOGIN", NULL, NULL},
        {"k4", "pw-k4", "DROP ROLE k4", NULL, NULL},
    };
    for (size_t i = 0; i < sizeof k / sizeof *k; i++) {
        rawlog h;
        imdbs_counts c0, c1;
        SOFT(rawlog_begin(&h, k[i].user));
        imdbs_counts_get(s, &c0);
        SOFT(q1(a, k[i].change, &r) == 0 && !r.nerr);
        imdbs_counts_get(s, &c1);
        SOFT(c1.logins_made > c0.logins_made); /* the change published before its reply */
        int v = rawlog_finish(&h, k[i].pw);
        if (v != IMDBW_VERDICT_REFUSED) {
            char m[300];
            snprintf(m, sizeof m, "%s, %s between its challenge and its proof: verdict %d, want the refusal", k[i].user,
                     k[i].change, v);
            test_fail(__FILE__, __LINE__, m);
        }
        imdbs_counts_get(s, &c1);
        SOFT(c1.logins == c0.logins);
        /* a superuser's list while the refused connection is still open: admin's session alone (admitted, it would be listed) */
        SOFT(list_of(a, &r) && r.nsess == 1);
        if (k[i].after_user) { /* the role as it now stands logs in, the refused connection still open: it holds no place
                               * in the role's tally (role_conns 1) */
            imdbc *x = login(k[i].after_user, k[i].after_pw);
            SOFT(x);
            imdbc_close(x);
        }
        close(h.fd);
        if (k[i].after_user) {
            bool gone = false; /* its session ended before the next case lists */
            for (int w = 0; w < 500 && !gone; w++) {
                gone = list_of(a, &r) && r.nsess == 1;
                if (!gone) usleep(10000);
            }
            SOFT(gone);
        }
    }
    /* each comparison alone (the review's checks/admission.c through imdbs_test_admit): a role's keys from its own
     * challenge (its salt and count) and password, its id from a superuser's SESSIONS */
    imdbc *x = login("k1", "pw-k1b");
    SOFT(x && list_of(a, &r));
    uint32_t kid = 0, aid = 0;
    for (uint32_t i = 0; i < r.nsess && i < 16; i++) {
        if (!strcmp(r.sname[i], "k1")) kid = r.sess[i].role;
        if (!strcmp(r.sname[i], "admin")) aid = r.sess[i].role;
    }
    imdbc_close(x);
    SOFT(kid && aid && kid != aid);
    bool alone = false; /* k1's session ended: the hook's admissions meet no place taken */
    for (int w = 0; w < 500 && !alone; w++) {
        alone = list_of(a, &r) && r.nsess == 1;
        if (!alone) usleep(10000);
    }
    SOFT(alone);
    imdbw_challenge kc, ac;
    imdb_scram kv, av;
    imdb_err ke = {0};
    SOFT(raw_challenge("k1", &kc) && !imdb_scram_make("pw-k1b", 6, kc.iter, kc.salt, kc.salt_len, &kv, &ke));
    SOFT(raw_challenge("admin", &ac) && !imdb_scram_make("pw-admin", 8, ac.iter, ac.salt, ac.salt_len, &av, &ke));
    bool sup = true;
    SOFT(imdbs_test_admit(s, kid, "k1", kv.stored, kv.server, &sup) == 1 && !sup); /* as it stands: a role */
    SOFT(imdbs_test_admit(s, aid, "admin", av.stored, av.server, &sup) == 1 && sup); /* a superuser's flag the current one */
    uint8_t flip[IMDBW_KEY];
    memcpy(flip, kv.stored, sizeof flip), flip[7] ^= 1;
    SOFT(imdbs_test_admit(s, kid, "k1", flip, kv.server, NULL) == 0); /* StoredKey alone */
    memcpy(flip, kv.server, sizeof flip), flip[7] ^= 1;
    SOFT(imdbs_test_admit(s, kid, "k1", kv.stored, flip, NULL) == 0); /* ServerKey alone */
    SOFT(imdbs_test_admit(s, kid, "k1x", kv.stored, kv.server, NULL) == 0); /* the name alone */
    SOFT(imdbs_test_admit(s, aid, "k1", kv.stored, kv.server, NULL) == 0); /* another role's id */
    SOFT(imdbs_test_admit(s, 0xffffffu, "k1", kv.stored, kv.server, NULL) == 0); /* an id no login holds */
    x = login("k1", "pw-k1b"); /* the hook's admissions left no place taken (role_conns 1) */
    SOFT(x);
    imdbc_close(x);
    /* a superuser demoted between: admitted (its keys and name stand) as what it now is, not as its snapshot was */
    rawlog h;
    imdbs_counts c0, c1;
    SOFT(rawlog_begin(&h, "boss"));
    imdbs_counts_get(s, &c0);
    SOFT(q1(a, "ALTER ROLE boss NOSUPERUSER", &r) == 0 && !r.nerr);
    imdbs_counts_get(s, &c1);
    SOFT(c1.logins_made > c0.logins_made);
    SOFT(rawlog_finish(&h, "pw-boss") == IMDBW_VERDICT_OK);
    uint8_t buf[4096];
    imdbw_msg m;
    SOFT(rawlog_frame(&h, &m, buf, sizeof buf) && m.type == IMDBW_SESSION);
    imdbw_msg_free(&m);
    imdbw_buf b;
    imdbw_buf_init(&b);
    imdbw_msg ls = {.type = IMDBW_SESSIONS};
    imdbw_msg_put(&b, &ls, NULL);
    SOFT(!b.err && write(h.fd, b.p, b.len) == (ssize_t)b.len);
    imdbw_buf_free(&b);
    /* a role's list: its own role's sessions alone (this one), never admin's: a superuser's would hold both */
    SOFT(rawlog_frame(&h, &m, buf, sizeof buf) && m.type == IMDBW_SESSIONS_LIST && m.nsess == 1);
    imdbw_msg_free(&m);
    close(h.fd);
    imdbc_close(a);
    unserve(db, s);
}
/* The SESSION frame (§4): every login's first frame is the session's own id. Three logins: ids distinct and in their
 * order, each the id SESSIONS lists it by (a superuser's list all three, a role's its own role's alone); a login refused
 * after its verdict gets no SESSION, its ERROR first (connect reports it: refused_after_login); a login while a group
 * commit's sync is held gets its SESSION at once (it needs no engine turn, as the verdict does not) */
static void t_server_session_frame(void)
{
    for (int round = 0; round < 2; round++) { /* 1: group commit on, a group pending and its sync held */
        imdbs_opts o;
        memset(&o, 0, sizeof o);
        o.role_conns = 1;
        if (round) {
            o.group_commit = true;
            g_sync = 1;
        }
        imdbs *s = NULL;
        imdb_db *db = serve(&s, &o);
        CHECK(db);
        if (!db) return;
        imdbc *a = login("admin", "pw-admin"), *b = NULL, *p = NULL;
        CHECK(a);
        reply r = {0};
        imdbs_counts c0, c1;
        memset(&c0, 0, sizeof c0);
        memset(&c1, 0, sizeof c1);
        if (round && a) {
            SOFT(q1(a, "CREATE TABLE gs (id INT64 PRIMARY KEY)", &r) == 0 && !r.nerr);
            imdbs_counts_get(s, &c0);
            imdb_test_group_hold(3000); /* the next group's sync waits 3 s on the engine thread */
            imdb_err e = {0};
            imdbc_stmt ins = {"INSERT INTO gs VALUES (1)", 25, NULL, 0};
            SOFT(imdbc_query(a, &ins, 1, &e) == 0); /* its DONE held behind the group */
            for (int w = 0; w < 2000; w++) { /* the reply held: a group pending, its sync not yet made (a fact, not a sleep) */
                imdbs_counts_get(s, &c1);
                if (c1.group_held > c0.group_held) break;
                usleep(1000);
            }
            SOFT(c1.group_held > c0.group_held);
            c0 = c1;
        }
        uint64_t t0 = imdb_mono_ns();
        b = login("admin", "pw-admin");
        uint64_t in_ms = (imdb_mono_ns() - t0) / 1000000u;
        if (round) { /* the login's SESSION came with that group still not durable */
            imdbs_counts_get(s, &c1);
            SOFT(c1.group_syncs == c0.group_syncs);
        }
        p = login("plain", "pw");
        CHECK(b && p);
        SOFT(!round || in_ms < 1500); /* the SESSION came while the group's sync was still held */
        if (round) fprintf(stderr, "    a login while a group was held: %llu ms\n", (unsigned long long)in_ms);
        if (round && a) { /* the INSERT's reply, once its group is durable */
            memset(&r, 0, sizeof r);
            SOFT(read_reply(a, &r) == 0 && r.ndone == 1 && !r.nerr);
        }
        uint64_t ia = a ? imdbc_session_id(a) : 0, ib = b ? imdbc_session_id(b) : 0, ip = p ? imdbc_session_id(p) : 0;
        SOFT(ia >= 1 && ib > ia && ip > ib);
        reply la = {0}, lp = {0};
        if (b) SOFT(list_of(b, &la) && sess_at(&la, ia) >= 0 && sess_at(&la, ib) >= 0 && sess_at(&la, ip) >= 0);
        if (p) SOFT(list_of(p, &lp) && sess_at(&lp, ip) >= 0 && sess_at(&lp, ia) < 0 && lp.nsess == 1);
        SOFT(refused_after_login("plain", "pw", "too many connections for this role")); /* no SESSION: its ERROR first */
        imdbc_close(a);
        imdbc_close(b);
        imdbc_close(p);
        unserve(db, s);
    }
}

/* N1e stage two (the advisor's 02:21 and 14:01 reviews): what a client reports when the server closed the connection. A
 * login refused after its verdict: a statement sent at once reads the refusal as its reply; one sent after the server's
 * whole close (its lingering close ended) fails to send and reports the refusal as the reason (closed_reason: the
 * server's last frame an ERROR). A failing statement and a TERMINATE pipelined unread: the last frame before the close is
 * READY, so a later send's error is the plain one, never that statement's ERROR taken for the reason. On the socket the
 * failed send is asserted itself; over TCP a first write after the peer's close is taken by the kernel, so the client
 * meets the same words, or the plain error, on the read instead (the path is not forced there) */
static void t_server_closed_reason(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.role_conns = 1;
    imdbs *s = NULL;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    imdbc *p1 = login_runs("plain", "pw");
    CHECK(p1);
    imdb_err e = {0};
    imdbc_stmt one = {"SELECT 1", 8, NULL, 0};
    SOFT(refused_after_login("plain", "pw", "too many connections for this role")); /* at connect (SESSION, §4) */
    for (int order = 0; order < 2; order++) { /* 0: sent before the close is seen; 1: after it */
        uint64_t before = ends_of(s, IMDBS_END_REFUSED);
        imdbc *c = held_login("plain", "pw"); /* the frame left unread: what a raw client meets */
        SOFT(c != NULL);
        if (!c) continue;
        if (order) {
            SOFT(server_closed(s, c, before, IMDBS_END_REFUSED));
            if (!g_tcp) { /* the send itself fails, and its error is the refusal (closed_reason) */
                imdb_err_clear(&e);
                int rq = imdbc_query(c, &one, 1, &e);
                SOFT(rq == IMDB_ERR_LIMIT && strstr(e.msg, "the server closed the connection: too many connections for this role"));
                if (rq != IMDB_ERR_LIMIT) fprintf(stderr, "    a send after the close: %d %s\n", rq, e.msg);
                imdbc_close(c);
                continue;
            }
        }
        reply r = {0};
        int rc = q1(c, "SELECT 1", &r);
        bool words = strstr(r.err, "too many connections for this role") != NULL;
        SOFT(r.ndone == 0 && words && ((r.nerr == 1 && r.err_code == (uint32_t)-IMDB_ERR_LIMIT) || rc == IMDB_ERR_LIMIT));
        if (!words) fprintf(stderr, "    order %d: rc %d, %u errors, code %u: %s\n", order, rc, r.nerr, r.err_code, r.err);
        imdbc_close(c);
    }
    /* a failing statement and TERMINATE, unread: the server's last frame is READY */
    imdbc *a = login("admin", "pw-admin");
    SOFT(a != NULL);
    if (a) {
        imdbc_stmt bad = {"SELECT 1 / 0", 12, NULL, 0};
        uint64_t before = ends_of(s, IMDBS_END_TERMINATE);
        SOFT(imdbc_query(a, &bad, 1, &e) == 0 && imdbc_terminate(a, &e) == 0);
        SOFT(server_closed(s, a, before, IMDBS_END_TERMINATE));
        imdb_err_clear(&e);
        int rc = imdbc_query(a, &one, 1, &e);
        SOFT(g_tcp || rc != 0); /* the socket: the send itself fails, so closed_reason runs and finds READY last */
        if (rc == 0) { /* (TCP: a send into a closed peer may still be taken by the kernel: the read then fails) */
            imdbw_msg m;
            while ((rc = imdbc_next(a, &m, &e)) == 0) {
            }
        }
        SOFT(rc == IMDB_ERR_IO && !strstr(e.msg, "the server closed the connection"));
        if (rc != IMDB_ERR_IO || strstr(e.msg, "the server closed")) fprintf(stderr, "    after TERMINATE: %d %s\n", rc, e.msg);
        imdbc_close(a);
    }
    imdbc_close(p1);
    unserve(db, s);
}
#define OVER_TCP(name)                                                                                                 \
    static void name##_tcp(void)                                                                                       \
    {                                                                                                                  \
        g_tcp = true;                                                                                                  \
        name();                                                                                                        \
        g_tcp = false;                                                                                                 \
    }
OVER_TCP(t_server_statements)
OVER_TCP(t_server_txn)
OVER_TCP(t_server_commit_stamp)
OVER_TCP(t_server_cancel)
OVER_TCP(t_server_roles)
OVER_TCP(t_server_stop)
OVER_TCP(t_server_clients)
OVER_TCP(t_server_pause)
OVER_TCP(t_server_slow_reader)
OVER_TCP(t_server_quiet)
OVER_TCP(t_server_idle_timeout)
OVER_TCP(t_server_deep)
OVER_TCP(t_server_stop_two)
OVER_TCP(t_server_warning)
OVER_TCP(t_server_copy_in)
OVER_TCP(t_server_copy_out)
OVER_TCP(t_server_copy_refusals)
OVER_TCP(t_server_copy_fair)
OVER_TCP(t_server_closed_reason)
/* N1d's review: the engine thread's tick on its own clock. While a client drains a large COPY TO slowly, its every send
 * wakes the engine thread: the ticks (timeouts, maintenance) still run (once a wait that never timed out starved them),
 * and another session idle in its transaction past idle_in_transaction_timeout is doomed meanwhile */
static void t_server_tick_load(void)
{
    imdbs *s;
    imdb_db *db = serve(&s, NULL);
    CHECK(db);
    imdbc *a = login("admin", "pw-admin"), *b = login("admin", "pw-admin");
    CHECK(a && b);
    reply r = {0};
    imdb_err e = {0};
    SOFT(q1(a, "CREATE TABLE t (id INT64 PRIMARY KEY, name TEXT, v INT64)", &r) == 0 && !r.nerr);
    size_t cap = 24u << 20;
    char *d = malloc(cap);
    CHECK(d);
    size_t n = make_wide_rows(d, cap, 0, 60000); /* ~14 MB: fourteen COPY_OUT frames */
    SOFT(copy_in(a, "COPY t FROM STDIN", d, n, 0, &r) == 0 && r.count == 60000);
    SOFT(q1(b, "SET idle_in_transaction_timeout = 300", &r) == 0 && q1(b, "BEGIN", &r) == 0 && q1(b, "SELECT 1", &r) == 0);
    imdbs_counts c0, c1;
    imdbs_counts_get(s, &c0);
    uint64_t t0 = imdb_mono_ns();
    imdbc_stmt to = {"COPY t TO STDOUT", 16, NULL, 0};
    SOFT(imdbc_query(a, &to, 1, &e) == 0);
    for (int k = 0; k < 2000; k++) { /* a message, then 80 ms: the server's sends wake its engine thread all along */
        imdbw_msg m;
        if (imdbc_next(a, &m, &e) || m.type == IMDBW_READY) break;
        usleep(80000);
    }
    imdbs_counts_get(s, &c1);
    uint64_t ms = (imdb_mono_ns() - t0) / 1000000u;
    SOFT(ms >= 1000 && c1.ticks >= c0.ticks + ms / 400); /* one each 100 ms: a quarter of them at least, under any load */
    if (c1.ticks < c0.ticks + ms / 400)
        fprintf(stderr, "    %llu ticks in %llu ms\n", (unsigned long long)(c1.ticks - c0.ticks), (unsigned long long)ms);
    SOFT(q1(b, "SELECT 2", &r) == 0 && r.nerr == 1 && r.state == IMDBW_DOOMED);
    SOFT(q1(b, "ROLLBACK", &r) == 0 && !r.nerr && r.state == IMDBW_IDLE);
    free(d);
    imdbc_close(a);
    imdbc_close(b);
    unserve(db, s);
}

/* N1d's review: a cancel asked while no request runs is for none: the next statement runs whole (the client drops it;
 * once, the flag waited and cancelled whatever came next) */
static void t_server_cancel_idle(void)
{
    imdbs *s;
    imdb_db *db = serve(&s, NULL);
    CHECK(db);
    imdbc *c = login("admin", "pw-admin");
    CHECK(c);
    reply r = {0};
    imdb_err e = {0};
    SOFT(q1(c, "CREATE TABLE t (id INT64 PRIMARY KEY)", &r) == 0 && !r.nerr);
    SOFT(q1(c, "CREATE TABLE u (id INT64 PRIMARY KEY)", &r) == 0 && !r.nerr);
    size_t cap = 1u << 20;
    char *d = malloc(cap);
    CHECK(d);
    size_t n = 0;
    for (int i = 0; i < 20000; i++) n += (size_t)snprintf(d + n, cap - n, "%d\n", i);
    SOFT(copy_in(c, "COPY u FROM STDIN", d, n, 0, &r) == 0 && r.count == 20000);
    n = 0;
    for (int i = 0; i < 2000; i++) n += (size_t)snprintf(d + n, cap - n, "%d\n", i);
    SOFT(copy_in(c, "COPY t FROM STDIN", d, n, 0, &r) == 0 && r.count == 2000);
    /* a cancel with nothing outstanding, then a statement read only once it runs (the old flag went out at the first
     * read: into the running statement) */
    static const char mid[] = "SELECT COUNT(*) FROM t AS x, t AS y WHERE x.id + y.id >= 0";
    imdbc_stmt ms = {mid, sizeof mid - 1, NULL, 0};
    imdbc_cancel(c);
    uint64_t b0 = started_now(s);
    SOFT(imdbc_query(c, &ms, 1, &e) == 0);
    wait_started(s, b0);
    SOFT(read_reply(c, &r) == 0 && !r.nerr && !strcmp(r.text, "4000000\n"));
    /* and one asked while a statement runs still cancels it (400 million pairs) */
    static const char slow[] = "SELECT COUNT(*) FROM u AS x, u AS y WHERE x.id + y.id = -1";
    imdbc_stmt st = {slow, sizeof slow - 1, NULL, 0};
    uint64_t before = started_now(s);
    SOFT(imdbc_query(c, &st, 1, &e) == 0);
    wait_started(s, before);
    imdbc_cancel(c);
    SOFT(read_reply(c, &r) == 0 && r.nerr == 1 && r.err_code == (uint32_t)-IMDB_ERR_CANCELLED);
    SOFT(q1(c, "SELECT COUNT(*) FROM t", &r) == 0 && !r.nerr && !strcmp(r.text, "2000\n"));
    free(d);
    imdbc_close(c);
    unserve(db, s);
}

/* N1d's review: a cancel asked while a COPY's data is sent goes out before the next frame: the COPY refused unrun (once
 * it waited for the whole upload, when the COPY might not have begun and the CANCEL reached nothing) */
static void t_server_copy_cancel_upload(void)
{
    imdbs *s;
    imdb_db *db = serve(&s, NULL);
    CHECK(db);
    imdbc *c = login("admin", "pw-admin");
    CHECK(c);
    reply r = {0};
    imdb_err e = {0};
    SOFT(q1(c, "CREATE TABLE t (id INT64 PRIMARY KEY, name TEXT, v INT64)", &r) == 0 && !r.nerr);
    size_t cap = 4u << 20;
    char *d = malloc(cap);
    CHECK(d);
    size_t n = make_rows(d, cap, 0, 20000), h = n / 2;
    while (h < n && d[h - 1] != '\n') h++;
    imdbc_stmt cp = {"COPY t FROM STDIN", 17, NULL, 0};
    SOFT(imdbc_query(c, &cp, 1, &e) == 0 && read_reply(c, &r) == 0 && r.copy_in);
    SOFT(imdbc_copy_data(c, d, h, &e) == 0);
    imdbc_cancel(c);
    SOFT(imdbc_copy_data(c, d + h, n - h, &e) == 0 && imdbc_copy_done(c, &e) == 0);
    SOFT(read_reply(c, &r) == 0 && r.nerr == 1 && r.err_code == (uint32_t)-IMDB_ERR_CANCELLED && strstr(r.err, "never ran"));
    SOFT(q1(c, "SELECT COUNT(*) FROM t", &r) == 0 && !r.nerr && !strcmp(r.text, "0\n") && spool_held(s) == 0);
    free(d);
    imdbc_close(c);
    unserve(db, s);
}

/* N1d's review: --copy-idle counts from COPY_IN's delivery: a batch's COPY TO read slowly (its frames ahead of COPY_IN
 * for longer than --copy-idle, 1.5 s), then its COPY FROM's data, taken (once the connection was closed for idleness
 * while its client read at full speed) */
static void t_server_copy_idle_late(void)
{
    imdbs_opts so;
    memset(&so, 0, sizeof so);
    so.copy_idle_ms = 1500;
    imdbs *s;
    imdb_db *db = serve(&s, &so);
    CHECK(db);
    imdbc *c = login("admin", "pw-admin");
    CHECK(c);
    reply r = {0};
    imdb_err e = {0};
    SOFT(q1(c, "CREATE TABLE t (id INT64 PRIMARY KEY, name TEXT, v INT64)", &r) == 0 && !r.nerr);
    SOFT(q1(c, "CREATE TABLE t2 (id INT64 PRIMARY KEY, name TEXT, v INT64)", &r) == 0 && !r.nerr);
    size_t cap = 16u << 20;
    char *d = malloc(cap);
    CHECK(d);
    size_t n = make_wide_rows(d, cap, 0, 40000); /* ~9 MB: nine frames */
    SOFT(copy_in(c, "COPY t FROM STDIN", d, n, 0, &r) == 0 && r.count == 40000);
    imdbs_counts c0, c1;
    imdbs_counts_get(s, &c0);
    imdbc_stmt two[2] = {{"COPY t TO STDOUT", 16, NULL, 0}, {"COPY t2 FROM STDIN", 18, NULL, 0}};
    SOFT(imdbc_query(c, two, 2, &e) == 0);
    bool in = false;
    uint64_t t0 = imdb_mono_ns();
    for (int k = 0; k < 2000 && !in; k++) {
        imdbw_msg m;
        if (imdbc_next(c, &m, &e)) break;
        in = m.type == IMDBW_COPY_IN;
        if (m.type == IMDBW_COPY_OUT) usleep(250000); /* (its last bytes in the socket's buffer read at once) */
    }
    SOFT(in && (imdb_mono_ns() - t0) / 1000000u > 1500); /* COPY_IN came past --copy-idle */
    SOFT(imdbc_copy_data(c, d, n, &e) == 0 && imdbc_copy_done(c, &e) == 0);
    SOFT(read_reply(c, &r) == 0 && !r.nerr && r.count == 40000);
    imdbs_counts_get(s, &c1);
    SOFT(c1.copy_idle == c0.copy_idle);
    SOFT(q1(c, "SELECT COUNT(*) FROM t2", &r) == 0 && !r.nerr && !strcmp(r.text, "40000\n"));
    free(d);
    imdbc_close(c);
    unserve(db, s);
}

/* N1e: the server's sessions act as their login's role, enforced. Logins are still SUPERUSER ones (N1e's second stage
 * opens the rest), so two log in as superusers and lose it from a third connection: each one's next statement then
 * meets the gates over the wire (code 16): DDL, a table not granted, a table granted to the other alone (a wrong role
 * id would read it), COPY FROM without INSERT answered with its ERROR and no COPY_IN, a prepared statement's EXECUTE,
 * and a role dropped under its live session */
static void t_server_priv(void)
{
    imdbs *s;
    imdb_db *db = serve(&s, NULL);
    CHECK(db);
    imdbc *c = login("admin", "pw-admin");
    CHECK(c);
    reply r = {0};
    imdb_err e = {0};
    SOFT(q1(c, "CREATE TABLE t (id INT64 PRIMARY KEY, v INT64)", &r) == 0 && !r.nerr);
    SOFT(q1(c, "CREATE TABLE u (id INT64 PRIMARY KEY, v INT64)", &r) == 0 && !r.nerr);
    SOFT(q1(c, "INSERT INTO t VALUES (1, 1), (2, 2)", &r) == 0 && !r.nerr);
    SOFT(q1(c, "INSERT INTO u VALUES (1, 1)", &r) == 0 && !r.nerr);
    SOFT(q1(c, "CREATE ROLE a1 LOGIN SUPERUSER PASSWORD 'pw-a1'", &r) == 0 && !r.nerr);
    SOFT(q1(c, "CREATE ROLE a2 LOGIN SUPERUSER PASSWORD 'pw-a2'", &r) == 0 && !r.nerr);
    SOFT(q1(c, "GRANT SELECT ON t TO a1", &r) == 0 && !r.nerr);
    imdbc *a1 = login("a1", "pw-a1"), *a2 = login("a2", "pw-a2");
    CHECK(a1 && a2);
    SOFT(q1(a1, "CREATE TABLE z1 (id INT64 PRIMARY KEY)", &r) == 0 && !r.nerr); /* a superuser still */
    SOFT(q1(c, "ALTER ROLE a1 NOSUPERUSER", &r) == 0 && !r.nerr);
    SOFT(q1(c, "ALTER ROLE a2 NOSUPERUSER", &r) == 0 && !r.nerr);
    uint32_t priv = (uint32_t)-IMDB_ERR_PRIVILEGE;
    SOFT(q1(a1, "SELECT COUNT(*) FROM t", &r) == 0 && !r.nerr && !strcmp(r.text, "2\n"));
    SOFT(q1(a1, "SELECT COUNT(*) FROM u", &r) == 0 && r.nerr == 1 && r.err_code == priv && strstr(r.err, "table u"));
    SOFT(q1(a1, "CREATE TABLE z2 (id INT64 PRIMARY KEY)", &r) == 0 && r.nerr == 1 && r.err_code == priv);
    SOFT(q1(a2, "SELECT COUNT(*) FROM t", &r) == 0 && r.nerr == 1 && r.err_code == priv && strstr(r.err, "table t"));
    /* COPY FROM without INSERT: its ERROR at once, never a COPY_IN (nothing spooled) */
    SOFT(q1(a1, "COPY u FROM STDIN", &r) == 0 && !r.copy_in && r.nerr == 1 && r.err_code == priv);
    SOFT(spool_held(s) == 0);
    /* the protocol's EXECUTE (imdb_execute) checked at its run */
    SOFT(imdbc_prepare(a1, "p", "SELECT COUNT(*) FROM u", 22, &e) == 0 && read_reply(a1, &r) == 0 && !r.nerr);
    SOFT(imdbc_execute(a1, "p", NULL, 1, 0, &e) == 0 && read_reply(a1, &r) == 0 && r.nerr == 1 && r.err_code == priv);
    SOFT(q1(c, "GRANT SELECT ON u TO a1", &r) == 0 && !r.nerr);
    SOFT(imdbc_execute(a1, "p", NULL, 1, 0, &e) == 0 && read_reply(a1, &r) == 0 && !r.nerr && !strcmp(r.text, "1\n"));
    /* a role dropped under its live session: refused by name at its next statement */
    SOFT(q1(c, "DROP ROLE a2", &r) == 0 && !r.nerr);
    SOFT(q1(a2, "SELECT 1", &r) == 0 && r.nerr == 1 && r.err_code == priv && strstr(r.err, "dropped"));
    /* COPY into a name no table holds, or into a view: its ERROR and no COPY_IN, a superuser's session too (nothing
     * spooled for a statement that cannot run) */
    SOFT(q1(c, "CREATE VIEW vt (id) AS SELECT id FROM t", &r) == 0 && !r.nerr);
    SOFT(q1(c, "COPY nosuch FROM STDIN", &r) == 0 && !r.copy_in && r.nerr == 1 &&
         r.err_code == (uint32_t)-IMDB_ERR_NOTFOUND);
    SOFT(q1(c, "COPY vt FROM STDIN", &r) == 0 && !r.copy_in && r.nerr == 1 && r.err_code == (uint32_t)-IMDB_ERR_INVALID);
    SOFT(spool_held(s) == 0 && q1(c, "SELECT 1", &r) == 0 && !r.nerr);
    imdbc_close(a1);
    imdbc_close(a2);
    imdbc_close(c);
    unserve(db, s);
}


/* N1e stage two: turns go by role, then by connection. A third role's statement holds the engine thread (a cross join of
 * minutes, cut at 1.5 s by its statement_timeout) while role ra's six connections and rb's one each queue three requests,
 * a nextval each: the values are the order they ran in. By role, ra and rb alternate, so rb's third runs by the sixth or
 * seventh turn; by connection, rb would have one turn in seven, its third at the fifteenth at the soonest, whatever the
 * connections' order. No clock is asserted: the order alone */
static void t_server_turns(void)
{
    imdbs *s = NULL;
    imdb_db *db = serve(&s, NULL);
    CHECK(db);
    imdbc *adm = login("admin", "pw-admin");
    CHECK(adm);
    reply r = {0};
    load_rows(adm, 400);
    static const char *const setup[] = {"CREATE ROLE ra LOGIN SUPERUSER PASSWORD 'pw-a'",
                                        "CREATE ROLE rb LOGIN SUPERUSER PASSWORD 'pw-b'",
                                        "CREATE ROLE rc LOGIN SUPERUSER PASSWORD 'pw-c'", "CREATE SEQUENCE q"};
    for (size_t i = 0; i < sizeof setup / sizeof *setup; i++) SOFT(q1(adm, setup[i], &r) == 0 && !r.nerr);
    imdbc *a[6], *b = NULL, *hold = login("rc", "pw-c");
    for (int i = 0; i < 6; i++) a[i] = login("ra", "pw-a");
    b = login("rb", "pw-b");
    CHECK(hold && b);
    for (int i = 0; i < 6; i++) CHECK(a[i]);
    SOFT(q1(hold, "SET statement_timeout = 1500", &r) == 0 && !r.nerr);
    imdb_err e = {0};
    static const char slow[] = "SELECT COUNT(*) FROM big2 AS x, big2 AS y WHERE x.v + y.v = 99";
    imdbc_stmt hs = {slow, sizeof slow - 1, NULL, 0}, nv = {"SELECT nextval('q')", 19, NULL, 0};
    uint64_t before = started_now(s);
    SOFT(imdbc_query(hold, &hs, 1, &e) == 0);
    wait_started(s, before);
    for (int k = 0; k < 3; k++) {
        for (int i = 0; i < 6; i++) SOFT(imdbc_query(a[i], &nv, 1, &e) == 0);
        SOFT(imdbc_query(b, &nv, 1, &e) == 0);
    }
    SOFT(read_reply(hold, &r) == 0 && r.err_code == (uint32_t)-IMDB_ERR_CANCELLED);
    long vb[3] = {0, 0, 0};
    for (int k = 0; k < 3; k++) {
        SOFT(read_reply(b, &r) == 0 && !r.nerr);
        vb[k] = strtol(r.text, NULL, 10);
    }
    SOFT(vb[0] < vb[1] && vb[1] < vb[2] && vb[2] <= 7);
    if (vb[2] > 7) fprintf(stderr, "    rb's nextvals: %ld %ld %ld (by role: the third by 7)\n", vb[0], vb[1], vb[2]);
    for (int i = 0; i < 6; i++) {
        for (int k = 0; k < 3; k++) SOFT(read_reply(a[i], &r) == 0 && !r.nerr);
        imdbc_close(a[i]);
    }
    imdbc_close(b);
    imdbc_close(hold);
    imdbc_close(adm);
    unserve(db, s);
}

/* N1e stage two: the server sets a session's caps from its options (their defaults here: 60 s for a statement, 10 min for
 * a transaction, 60 s idle in one, 2 MiB of prepared statements). Logins are a superuser's until stage two's last slice,
 * so the role logs in a superuser and is demoted: its session is held from its next statement, and promoted again, freed */
static void t_server_role_caps(void)
{
    imdbs *s = NULL;
    imdb_db *db = serve(&s, NULL);
    CHECK(db);
    imdbc *adm = login("admin", "pw-admin");
    CHECK(adm);
    reply r = {0};
    SOFT(q1(adm, "CREATE ROLE dem LOGIN SUPERUSER PASSWORD 'pw-d'", &r) == 0 && !r.nerr);
    imdbc *d = login("dem", "pw-d");
    CHECK(d);
    SOFT(q1(d, "SET statement_timeout = 0", &r) == 0 && !r.nerr); /* a superuser's: none */
    SOFT(q1(adm, "ALTER ROLE dem NOSUPERUSER", &r) == 0 && !r.nerr);
    static const char *const held[][2] = {{"SET statement_timeout = 0", "(60000)"},
                                          {"SET statement_timeout = 60001", "(60000)"},
                                          {"SET transaction_timeout = 600001", "(600000)"},
                                          {"SET idle_in_transaction_timeout = 0", "(60000)"}};
    for (size_t i = 0; i < sizeof held / sizeof *held; i++) {
        SOFT(q1(d, held[i][0], &r) == 0 && r.err_code == (uint32_t)-IMDB_ERR_PRIVILEGE && strstr(r.err, held[i][1]));
        if (r.err_code != (uint32_t)-IMDB_ERR_PRIVILEGE) fprintf(stderr, "    %s: %u %s\n", held[i][0], r.err_code, r.err);
    }
    SOFT(q1(d, "SET statement_timeout = 59000", &r) == 0 && !r.nerr);
    SOFT(q1(adm, "ALTER ROLE dem SUPERUSER", &r) == 0 && !r.nerr);
    SOFT(q1(d, "SET statement_timeout = 0", &r) == 0 && !r.nerr);
    imdbc_close(d);
    imdbc_close(adm);
    unserve(db, s);
}

/* a login answered and then refused (a role's cap, the superusers' reserve): the server's ERROR, unasked, then the close.
 * A statement sent meets either: sent before the close, its reply is that ERROR; sent after it, the send fails and the
 * client reports the ERROR it then reads (closed_reason). D34 was this race read wrong: a failed send left q1's reply as
 * the stack held it (an earlier reply's "1 done"), taken for an admission */
static bool refused_after_login(const char *user, const char *pw, const char *want)
{
    /* the SESSION frame (§4): a login refused after its verdict gets the ERROR as its first frame, and connect reports it */
    imdbc *c = login(user, pw);
    if (c) {
        fprintf(stderr, "    %s's login was taken\n", user);
        imdbc_close(c);
        return false;
    }
    bool ok = g_login_err.code == IMDB_ERR_LIMIT && strstr(g_login_err.msg, "the server refused the login: ") &&
              strstr(g_login_err.msg, want);
    if (!ok) fprintf(stderr, "    %s's login: %d %s\n", user, g_login_err.code, g_login_err.msg);
    return ok;
}

/* a login of user that runs a statement, within 10 s (a closed connection's place is freed when its session ends) */
static imdbc *login_runs(const char *user, const char *pw)
{
    for (int k = 0; k < 200; k++) {
        imdbc *c = login(user, pw);
        reply r = {0};
        if (c && q1(c, "SELECT 1", &r) == 0 && !r.nerr) return c;
        imdbc_close(c);
        usleep(50000);
    }
    return NULL;
}

/* N1e stage two: one role's connections at most --role-conns; a superuser past it; a place freed by a close; the last
 * --superuser-reserve slots a superuser's alone (2c: a role logs in where the database has a memory budget, serve's 2 GiB) */
static void t_server_role_conns(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.role_conns = 2;
    o.max_conns = 6;
    o.su_reserve = 2;
    imdbs *s = NULL;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    imdbc *p1 = login_runs("plain", "pw"), *p2 = login_runs("plain", "pw");
    CHECK(p1 && p2);
    imdbs_counts c0, c1;
    imdbs_counts_get(s, &c0);
    SOFT(refused_after_login("plain", "pw", "--role-conns"));
    imdbc *a[3];
    for (int i = 0; i < 3; i++) SOFT((a[i] = login_runs("admin", "pw-admin")) != NULL); /* a superuser: no role cap */
    imdbc_close(a[2]);
    imdbc_close(p2);
    imdbc *p3 = login_runs("plain", "pw"); /* p2's place freed */
    SOFT(p3 != NULL);
    imdbc_close(a[1]);
    /* now 3 connections (p1, a[0], p3): the reserve is the last 2 of 6, so a fourth role connection would leave 2 */
    SOFT(q1(p1, "SELECT 1", &(reply){0}) == 0);
    imdbc_close(p3);
    SOFT(q1(a[0], "CREATE ROLE other LOGIN PASSWORD 'pw-o'", &(reply){0}) == 0);
    imdbc *o1 = login_runs("other", "pw-o"), *o2 = login_runs("other", "pw-o"); /* p1, a[0], o1, o2: 4 of 6 */
    SOFT(o1 && o2);
    /* the closed connections reaped first (10 s at most): the reserve counts what is in the server's list, and exactly
     * the four above must be, or the check below means nothing (once, under the gate's load, the fifth login was taken:
     * not reproduced since; this says which way the count was off if it comes back) */
    imdbs_counts lv;
    for (int w = 0; w < 1000; w++) {
        imdbs_counts_get(s, &lv);
        if (lv.live == 4) break;
        usleep(10000);
    }
    SOFT(lv.live == 4);
    if (lv.live != 4) fprintf(stderr, "    connections live before the reserve's check: %llu, not 4\n", (unsigned long long)lv.live);
    SOFT(refused_after_login("plain", "pw", "reserved for superusers"));
    /* the send after the server's close fails, and the error is the server's own refusal (closed_reason): the server
     * shut the connection (the client's socket hung up: after the lingering close's second, the client sending nothing),
     * then a statement is sent */
    imdbs_counts ce;
    for (int w = 0; w < 1000; w++) { /* the refusal before it ended first (its thread's end counted), so this one counts alone */
        imdbs_counts_get(s, &ce);
        if (ce.live == 4) break;
        usleep(10000);
    }
    imdbc *c6 = held_login("plain", "pw"); /* (connect would read the refusal itself: a raw client's view) */
    SOFT(c6 != NULL);
    bool hup = false;
    for (int w = 0; c6 && w < 1000 && !hup; w++) { /* (the refusal is readable at once: poll returns, so the wait sleeps) */
        struct pollfd pf = {imdbc_fd(c6), POLLIN, 0};
        hup = poll(&pf, 1, 10) == 1 && (pf.revents & POLLHUP);
        if (!hup) usleep(10000);
    }
    SOFT(hup);
    imdbc_stmt st6 = {"SELECT 1", 8, NULL, 0};
    imdb_err e6 = {0};
    int rc6 = c6 ? imdbc_query(c6, &st6, 1, &e6) : 0;
    SOFT(rc6 == IMDB_ERR_LIMIT && strstr(e6.msg, "the server closed the connection: ") && strstr(e6.msg, "reserved for superusers"));
    if (rc6 != IMDB_ERR_LIMIT) fprintf(stderr, "    a send after the refusal's close: %d %s\n", rc6, e6.msg);
    imdbc_close(c6);
    imdbs_counts cf;
    imdbs_counts_get(s, &cf);
    SOFT(cf.ends[IMDBS_END_REFUSED] == ce.ends[IMDBS_END_REFUSED] + 1); /* the server's own count of how it ended */
    /* D34: each held connection still answers (one that had left the server's list early would explain a fifth login
     * taken: the test held them unused until now) */
    imdbc *held[4] = {p1, a[0], o1, o2};
    for (int i = 0; i < 4; i++) {
        reply hr = {0};
        SOFT(held[i] && q1(held[i], "SELECT 3", &hr) == 0 && !hr.nerr);
        if (!held[i] || hr.rc || hr.nerr) fprintf(stderr, "    held connection %d: rc %d code %u %s\n", i, hr.rc, hr.err_code, hr.err);
    }
    imdbc *a5 = login_runs("admin", "pw-admin"); /* the reserve: a superuser takes it */
    SOFT(a5 != NULL);
    imdbs_counts_get(s, &c1);
    SOFT(c1.role_refused >= c0.role_refused + 2);
    imdbc_close(a5);
    imdbc_close(o1);
    imdbc_close(o2);
    imdbc_close(a[0]);
    imdbc_close(p1);
    unserve(db, s);
}

/* N1e stage two: a role's shares, one server per case (budget: every connection's unsent replies; share: one role's).
 * Role plain's first connection leaves 3 MB of replies unread: its second connection's statement waits (past the
 * server's budget with replies of its own, or past its role's share), while role other's runs (it has none unsent: a
 * role holding the server stops itself, never another) and a superuser's runs; read, plain's runs. A superuser past the
 * share runs until demoted, then waits (the refresh of the roles). Its queued requests past --role-queue-bytes: its
 * sockets are not read (role_queue_waits) */
static void shares_case(uint64_t budget, uint64_t share, bool queue, bool demote)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.reply_budget = budget; /* (2c: test_no_spill gone: a budget below one chunk, 64 KiB, which a connection holding none
                              * always takes into memory, so p1's first chunk passes it however the rest spools) */
    o.role_reply_bytes = share;
    o.role_queue_bytes = 1u << 20;
    imdbs *s = NULL;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    imdbc *adm = login("admin", "pw-admin");
    CHECK(adm);
    reply r = {0};
    load_rows(adm, 400);
    static const char *const setup[] = {"GRANT SELECT ON big2 TO plain", "CREATE ROLE other LOGIN PASSWORD 'pw-o'",
                                        "CREATE ROLE boss LOGIN SUPERUSER PASSWORD 'pw-b'"};
    for (size_t i = 0; i < sizeof setup / sizeof *setup; i++) SOFT(q1(adm, setup[i], &r) == 0 && !r.nerr);
    const char *who = demote ? "boss" : "plain", *pw = demote ? "pw-b" : "pw";
    imdbc *p1 = login(who, pw), *p2 = login(who, pw), *ot = login("other", "pw-o");
    CHECK(p1 && p2 && ot);
    imdb_err e = {0};
    imdbc_stmt all = {"SELECT * FROM big2", 18, NULL, 0}; /* 160,000 rows: about 3 MB of frames, past the socket's buffers */
    uint64_t before = started_now(s);
    SOFT(imdbc_query(p1, &all, 1, &e) == 0);
    wait_started(s, before);
    SOFT(q1(adm, "SELECT 1", &r) == 0 && !r.nerr); /* runs after p1's statement (one engine thread) */
    if (demote) { /* a superuser past the share: its statement runs; demoted, the next waits */
        SOFT(q1(p2, "SELECT 2", &r) == 0 && !r.nerr);
        SOFT(q1(adm, "ALTER ROLE boss NOSUPERUSER", &r) == 0 && !r.nerr);
    }
    before = started_now(s);
    imdbc_stmt two = {"SELECT 2", 8, NULL, 0};
    SOFT(imdbc_query(p2, &two, 1, &e) == 0);
    usleep(300000);
    SOFT(started_now(s) == before); /* p2's statement waits */
    if (started_now(s) != before) fprintf(stderr, "    budget %llu, share %llu: the held role's statement ran\n",
                                          (unsigned long long)budget, (unsigned long long)share);
    SOFT(q1(ot, "SELECT 3", &r) == 0 && !r.nerr); /* another role's runs */
    SOFT(q1(adm, "SELECT 4", &r) == 0 && !r.nerr); /* a superuser's runs */
    imdbs_counts c0, c1;
    imdbs_counts_get(s, &c0);
    if (queue) { /* three requests of 400 KB, each read while the role's queue was under its 1 MiB, the last past it */
        static char pad[400000];
        size_t n = (size_t)snprintf(pad, sizeof pad, "SELECT 5 -- ");
        memset(pad + n, 'x', sizeof pad - n - 1);
        pad[sizeof pad - 1] = 0;
        imdbc_stmt big = {pad, strlen(pad), NULL, 0};
        for (int k = 0; k < 3; k++) SOFT(imdbc_query(p2, &big, 1, &e) == 0);
        for (int w = 0; w < 500; w++) {
            imdbs_counts_get(s, &c1);
            if (c1.role_queue_waits > c0.role_queue_waits) break;
            usleep(10000);
        }
        SOFT(c1.role_queue_waits > c0.role_queue_waits);
    }
    /* p1's replies read: the role's statements run, its queue drains */
    SOFT(read_reply(p1, &r) == 0 && !r.nerr && r.nrows == 160000);
    SOFT(read_reply(p2, &r) == 0 && !r.nerr);
    for (int k = 0; queue && k < 3; k++) {
        SOFT(read_reply(p2, &r) == 0 && !r.nerr && strstr(r.text, "5"));
        if (r.nerr || r.rc) fprintf(stderr, "    the padded request: rc %d code %u %s\n", r.rc, r.err_code, r.err);
    }
    imdbc_close(p1);
    imdbc_close(p2);
    imdbc_close(ot);
    imdbc_close(adm);
    unserve(db, s);
}

static void t_server_role_shares(void)
{
    shares_case(32u << 10, IMDBS_NONE, false, false); /* the server's budget alone (below one chunk: see shares_case) */
    shares_case(0, 1u << 20, true, false);           /* the role's share alone, and its queue */
    shares_case(0, 1u << 20, false, true);           /* a superuser exempt, then demoted */
}

/* N1e stage two: a role's statement cut at the server's cap, through the server, and another session's statement queued
 * behind it runs once it ends: --role-statement-timeout 400 ms, a role demoted after its login (logins are a superuser's
 * until 2c) running a cross join of minutes; the superuser's SELECT waits for the one engine thread, then answers (a
 * cap that never cut would hold it for minutes, past the client's 20 s) */
static void t_server_role_cap_cancel(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.role_stmt_ms = 400;
    imdbs *s = NULL;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    imdbc *adm = login("admin", "pw-admin");
    CHECK(adm);
    reply r = {0};
    load_rows(adm, 400);
    SOFT(q1(adm, "CREATE ROLE dem LOGIN SUPERUSER PASSWORD 'pw-d'", &r) == 0 && !r.nerr);
    SOFT(q1(adm, "GRANT SELECT ON big2 TO dem", &r) == 0 && !r.nerr);
    imdbc *d = login("dem", "pw-d");
    CHECK(d);
    SOFT(q1(adm, "ALTER ROLE dem NOSUPERUSER", &r) == 0 && !r.nerr);
    imdb_err e = {0};
    static const char slow[] = "SELECT COUNT(*) FROM big2 AS x, big2 AS y WHERE x.v + y.v = 99";
    imdbc_stmt st = {slow, sizeof slow - 1, NULL, 0};
    uint64_t before = started_now(s);
    SOFT(imdbc_query(d, &st, 1, &e) == 0);
    wait_started(s, before);
    SOFT(q1(adm, "SELECT 7", &r) == 0 && !r.nerr && strstr(r.text, "7")); /* after the capped statement ends */
    SOFT(read_reply(d, &r) == 0 && r.err_code == (uint32_t)-IMDB_ERR_CANCELLED && strstr(r.err, "400 ms") &&
         strstr(r.err, "--role-statement-timeout"));
    if (r.err_code != (uint32_t)-IMDB_ERR_CANCELLED) fprintf(stderr, "    the capped statement: %u %s\n", r.err_code, r.err);
    imdbc_close(d);
    imdbc_close(adm);
    unserve(db, s);
}

/* D34 (2026-11-19): what server_role_conns met once under load, forced: four connections held (a role's, two of another
 * role's, a superuser's) while logins are refused for the role's cap and for the superusers' reserve and others open
 * and close around them, many times; then every held handle still answers and the server counts exactly them (a
 * descriptor closed twice, or a connection's end that took a neighbour with it, would show here) */
static void t_server_conns_churn(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.role_conns = 2;
    o.max_conns = 8;
    o.su_reserve = 2;
    imdbs *s = NULL;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    imdbc *a0 = login_runs("admin", "pw-admin");
    CHECK(a0);
    reply r = {0};
    SOFT(q1(a0, "CREATE ROLE other LOGIN PASSWORD 'pw-o'", &r) == 0 && !r.nerr);
    imdbc *p1 = login_runs("plain", "pw"), *p2 = login_runs("plain", "pw"), *o1 = login_runs("other", "pw-o");
    CHECK(p1 && p2 && o1);
    int churned = 0;
    for (int k = 0; k < 60; k++) {
        refused_after_login("plain", "pw", "--role-conns"); /* plain at its cap: answered, refused */
        imdbc *x = login("admin", "pw-admin");              /* a superuser's, opened and closed at once */
        imdbc_close(x);
        imdbc *y = login("other", "pw-o"); /* other's second: taken or refused for the reserve, by the count at that moment */
        if (y) {
            reply ry = {0};
            q1(y, "SELECT 1", &ry);
            imdbc_close(y);
        }
        churned++;
    }
    imdbc *held[4] = {a0, p1, p2, o1};
    for (int i = 0; i < 4; i++) {
        SOFT(q1(held[i], "SELECT 2", &r) == 0 && !r.nerr && strstr(r.text, "2"));
        if (r.rc || r.nerr) fprintf(stderr, "    held connection %d after %d rounds: rc %d code %u %s\n", i, churned, r.rc, r.err_code, r.err);
    }
    imdbs_counts lv;
    for (int w = 0; w < 1000; w++) {
        imdbs_counts_get(s, &lv);
        if (lv.live == 4) break;
        usleep(10000);
    }
    SOFT(lv.live == 4);
    if (lv.live != 4) fprintf(stderr, "    connections live after the churn: %llu, not 4\n", (unsigned long long)lv.live);
    for (int i = 0; i < 4; i++) imdbc_close(held[i]);
    unserve(db, s);
}

/* N1e stage two: a session in a SESSIONS_LIST by id (-1: absent) */
static int sess_at(const reply *r, uint64_t id)
{
    for (uint32_t i = 0; i < r->nsess && i < 16; i++)
        if (r->sess[i].id == id) return (int)i;
    return -1;
}

static bool list_of(imdbc *c, reply *r)
{
    imdb_err e = {0};
    return imdbc_sessions(c, &e) == 0 && read_reply(c, r) == 0 && r->sessions;
}

static bool kill_of(imdbc *c, uint8_t kind, uint64_t id, uint32_t want)
{
    imdb_err e = {0};
    reply r = {0};
    bool ok = imdbc_kill(c, kind, id, &e) == 0 && read_reply(c, &r) == 0 && r.kill_done && r.kill_code == want &&
              r.kill_sid == id;
    if (!ok) fprintf(stderr, "    KILL %u of %llu: done %d, code %u (wanted %u): %s\n", kind, (unsigned long long)id,
                     r.kill_done, r.kill_code, want, r.err);
    return ok;
}

/* N1e stage two: SESSIONS and KILL (docs/n1-design.md §8e): a superuser lists every session, a role its own role's;
 * a superuser who logs in while the engine runs a long statement cancels it (the login and the KILL need no engine turn),
 * a role cancels its own role's session and is refused another's; terminate ends an idle session and one in a transaction
 * (rolled back), each told why */
static void t_server_kill(void)
{
    imdbs *s;
    imdbs_opts so;
    memset(&so, 0, sizeof so);
    imdb_db *db = serve(&s, &so);
    CHECK(db);
    imdbc *a = login("admin", "pw-admin");
    CHECK(a);
    load_rows(a, 400);
    reply r = {0};
    static const char *const setup[] = {"GRANT SELECT ON big2 TO plain", "GRANT SELECT, INSERT ON big TO plain",
                                        "CREATE ROLE other LOGIN PASSWORD 'pw-o'"};
    for (size_t i = 0; i < sizeof setup / sizeof *setup; i++) SOFT(q1(a, setup[i], &r) == 0 && !r.nerr);
    imdbc *w = login("plain", "pw"), *w2 = login("plain", "pw"), *o = login("other", "pw-o");
    CHECK(w && w2 && o);
    /* the superuser's list: every session, ids increasing, each its role's name, the socket's, idle */
    SOFT(list_of(a, &r) && r.nsess == 4);
    uint64_t idw = 0, idw2 = 0, ido = 0, ida = 0;
    for (uint32_t i = 0; i < r.nsess && i < 16; i++) {
        SOFT(!i || r.sess[i].id > r.sess[i - 1].id);
        SOFT(r.sess[i].endpoint == 2 && r.sess[i].state == IMDBW_SS_IDLE);
        if (!strcmp(r.sname[i], "plain")) *(idw ? &idw2 : &idw) = r.sess[i].id; /* w logged in first: the smaller id */
        else if (!strcmp(r.sname[i], "other")) ido = r.sess[i].id;
        else if (!strcmp(r.sname[i], "admin")) ida = r.sess[i].id;
    }
    SOFT(idw && idw2 && ido && ida && idw < idw2);
    /* a role's: its own role's sessions alone */
    SOFT(list_of(w, &r) && r.nsess == 2 && sess_at(&r, idw) >= 0 && sess_at(&r, idw2) >= 0);
    SOFT(list_of(o, &r) && r.nsess == 1 && r.sess[0].id == ido);
    /* refused: another role's session (2, both kinds), no such session (1); the target untouched */
    SOFT(kill_of(o, IMDBW_KILL_CANCEL, idw, IMDBW_KILL_NONE)); /* (to a role: none, as its list shows none) */
    SOFT(kill_of(o, IMDBW_KILL_TERMINATE, idw, IMDBW_KILL_NONE)); /* (to a role: none, as its list shows none) */
    SOFT(kill_of(o, IMDBW_KILL_TERMINATE, ida, IMDBW_KILL_NONE)); /* (to a role: none, as its list shows none) */
    SOFT(kill_of(a, IMDBW_KILL_TERMINATE, 999999, IMDBW_KILL_NONE));
    SOFT(q1(w, "SELECT COUNT(*) FROM big", &r) == 0 && !strcmp(r.text, "400\n"));
    /* a superuser who logs in after the statement began cancels it, answered before the statement's own end */
    static const char slow[] = "SELECT COUNT(*) FROM big2 AS a, big2 AS b WHERE a.v + b.v = 99"; /* minutes */
    SOFT(q1(w, "SET statement_timeout = 30000", &r) == 0 && !r.nerr);
    imdbc_stmt st = {slow, sizeof slow - 1, NULL, 0};
    imdb_err e = {0};
    uint64_t before = started_now(s);
    SOFT(imdbc_query(w, &st, 1, &e) == 0);
    wait_started(s, before);
    uint64_t t0 = imdb_mono_ns();
    imdbc *k = login("admin", "pw-admin");
    SOFT(k != NULL);
    int at = -1;
    SOFT(k && list_of(k, &r) && r.nsess == 5 && (at = sess_at(&r, idw)) >= 0 && r.sess[at].state == IMDBW_SS_RUNNING);
    SOFT(k && kill_of(k, IMDBW_KILL_CANCEL, idw, IMDBW_KILLED));
    uint64_t kill_ms = (imdb_mono_ns() - t0) / 1000000u;
    SOFT(read_reply(w, &r) == 0 && r.nerr == 1 && r.err_code == (uint32_t)-IMDB_ERR_CANCELLED && r.state == IMDBW_IDLE);
    uint64_t end_ms = (imdb_mono_ns() - t0) / 1000000u;
    SOFT(kill_ms < 10000 && end_ms < 20000); /* well under the 30 s timeout: the KILL ended it */
    if (kill_ms >= 10000 || end_ms >= 20000) fprintf(stderr, "    KILL answered in %llu ms, the statement ended in %llu ms\n",
                                                     (unsigned long long)kill_ms, (unsigned long long)end_ms);
    /* its role's other session cancels it too */
    before = started_now(s);
    SOFT(imdbc_query(w, &st, 1, &e) == 0);
    wait_started(s, before);
    t0 = imdb_mono_ns();
    SOFT(kill_of(w2, IMDBW_KILL_CANCEL, idw, IMDBW_KILLED));
    SOFT(read_reply(w, &r) == 0 && r.nerr == 1 && r.err_code == (uint32_t)-IMDB_ERR_CANCELLED);
    SOFT((imdb_mono_ns() - t0) / 1000000u < 20000);
    /* a request queued behind another connection's statement, cancelled before it begins: it starts cancelled */
    SOFT(q1(a, "SET statement_timeout = 30000", &r) == 0 && !r.nerr);
    before = started_now(s);
    SOFT(imdbc_query(a, &st, 1, &e) == 0);
    wait_started(s, before);
    static const char scan[] = "SELECT COUNT(*) FROM big2 WHERE v + 1 > 0"; /* each row tested: checked every 4,096 */
    imdbc_stmt sc = {scan, sizeof scan - 1, NULL, 0};
    SOFT(imdbc_query(w, &sc, 1, &e) == 0);
    bool queued = false;
    for (int t = 0; t < 500 && !queued; t++) { /* its request at the server, behind a's statement */
        queued = list_of(k, &r) && (at = sess_at(&r, idw)) >= 0 && r.sess[at].state == IMDBW_SS_RUNNING;
        if (!queued) usleep(10000);
    }
    SOFT(queued);
    SOFT(kill_of(k, IMDBW_KILL_CANCEL, idw, IMDBW_KILLED));
    SOFT(kill_of(k, IMDBW_KILL_CANCEL, ida, IMDBW_KILLED)); /* then a's, so w's runs */
    SOFT(read_reply(a, &r) == 0 && r.nerr == 1 && r.err_code == (uint32_t)-IMDB_ERR_CANCELLED);
    SOFT(read_reply(w, &r) == 0 && r.nerr == 1 && r.err_code == (uint32_t)-IMDB_ERR_CANCELLED);
    if (r.nerr != 1) fprintf(stderr, "    the queued request: %u errors, %s\n", r.nerr, r.text);
    /* nothing running: a cancel taken (KILL_DONE 0), dropped, the session goes on */
    SOFT(kill_of(a, IMDBW_KILL_CANCEL, idw, IMDBW_KILLED));
    SOFT(q1(w, "SELECT 5", &r) == 0 && !strcmp(r.text, "5\n"));
    /* the hold ended with its request: a statement that reads rows runs (a hold left on would cancel it) */
    SOFT(q1(w, "SELECT COUNT(*) FROM big2 WHERE v + 1 > 0", &r) == 0 && !r.nerr && !strcmp(r.text, "160000\n"));
    if (r.nerr) fprintf(stderr, "    after the KILLs: %u %s\n", r.err_code, r.err);
    /* a role's name as the logins give it now: renamed, then NOLOGIN ("": no longer among them) */
    SOFT(q1(a, "CREATE ROLE ren LOGIN PASSWORD 'pw-r'", &r) == 0 && !r.nerr);
    imdbc *rl = login("ren", "pw-r");
    SOFT(rl != NULL);
    uint64_t idr = 0;
    SOFT(list_of(a, &r));
    for (uint32_t i = 0; i < r.nsess && i < 16; i++)
        if (!strcmp(r.sname[i], "ren")) idr = r.sess[i].id;
    SOFT(idr != 0);
    SOFT(q1(a, "ALTER ROLE ren RENAME TO ren2", &r) == 0 && !r.nerr);
    SOFT(list_of(a, &r) && (at = sess_at(&r, idr)) >= 0 && !strcmp(r.sname[at], "ren2"));
    SOFT(q1(a, "ALTER ROLE ren2 NOLOGIN", &r) == 0 && !r.nerr);
    SOFT(list_of(a, &r) && (at = sess_at(&r, idr)) >= 0 && r.sname[at][0] == 0 && r.sess[at].name.len == 0);
    imdbc_close(rl);
    /* a KILL while a COPY's data arrives: the COPY refused unrun by its own connection's thread, its data dropped */
    imdbc_stmt cp = {"COPY big FROM STDIN", 19, NULL, 0};
    SOFT(imdbc_query(w, &cp, 1, &e) == 0 && read_reply(w, &r) == 0 && r.copy_in);
    SOFT(imdbc_copy_data(w, "2000001,1\n", 10, &e) == 0);
    imdbs_counts c0, c1;
    imdbs_counts_get(s, &c0);
    SOFT(kill_of(k, IMDBW_KILL_CANCEL, idw, IMDBW_KILLED));
    for (int t = 0; t < 500; t++) {
        imdbs_counts_get(s, &c1);
        if (c1.cancels > c0.cancels) break; /* its thread refused it */
        usleep(10000);
    }
    SOFT(c1.cancels > c0.cancels);
    SOFT(imdbc_copy_data(w, "2000002,1\n", 10, &e) == 0); /* (read and dropped) */
    SOFT(imdbc_copy_done(w, &e) == 0 && read_reply(w, &r) == 0 && r.nerr == 1 && strstr(r.err, "by a KILL") &&
         strstr(r.err, "never ran"));
    if (!strstr(r.err, "by a KILL")) fprintf(stderr, "    the COPY: %u %s\n", r.err_code, r.err);
    SOFT(q1(a, "SELECT COUNT(*) FROM big WHERE id >= 2000001", &r) == 0 && !strcmp(r.text, "0\n"));
    /* terminate of a session in a transaction: listed as one, then ended, told why, its insert rolled back */
    SOFT(q1(w, "BEGIN", &r) == 0 && !r.nerr && q1(w, "INSERT INTO big VALUES (1000000, 1)", &r) == 0 && !r.nerr);
    SOFT(list_of(a, &r) && (at = sess_at(&r, idw)) >= 0 && r.sess[at].state == IMDBW_SS_IN_TXN);
    SOFT(kill_of(a, IMDBW_KILL_TERMINATE, idw, IMDBW_KILLED));
    SOFT(read_reply(w, &r) != 0 && r.nerr == 1 && r.err_code == (uint32_t)-IMDB_ERR_CANCELLED && strstr(r.err, "a KILL"));
    /* an idle session, by its own role's other session */
    SOFT(kill_of(w2, IMDBW_KILL_TERMINATE, idw2, IMDBW_KILLED)); /* (itself: as TERMINATE) */
    SOFT(read_reply(w2, &r) != 0 && r.nerr == 1 && strstr(r.err, "a KILL"));
    bool gone = false;
    for (int t = 0; t < 500 && !gone; t++) { /* their sessions' ends run on the engine thread */
        gone = list_of(a, &r) && sess_at(&r, idw) < 0 && sess_at(&r, idw2) < 0 && r.nsess == 3;
        if (!gone) usleep(10000);
    }
    SOFT(gone);
    SOFT(q1(a, "SELECT COUNT(*) FROM big", &r) == 0 && !strcmp(r.text, "400\n")); /* the insert rolled back */
    SOFT(kill_of(a, IMDBW_KILL_CANCEL, idw, IMDBW_KILL_NONE)); /* ended: no such session */
    imdbs_counts cn;
    imdbs_counts_get(s, &cn);
    SOFT(cn.kills == 8 && cn.kills_refused == 5); /* taken: two cancels running, one queued (and the one ahead of it),
                                                  * one idle, one of a COPY's upload, two terminates */
    if (cn.kills != 8 || cn.kills_refused != 5)
        fprintf(stderr, "    kills %llu, refused %llu\n", (unsigned long long)cn.kills, (unsigned long long)cn.kills_refused);
    imdbc_close(w);
    imdbc_close(w2);
    imdbc_close(o);
    imdbc_close(k);
    imdbc_close(a);
    unserve(db, s);
}

/* N1e stage two: out-of-turn answers bounded: a client that sends 20,000 SESSIONS frames at once and reads nothing holds
 * at most OOT_MAX of their answers unsent past the socket's buffer (its socket is not read past it: oot_waits), then gets
 * every one once it reads; 10,000 PINGs every PONG */
static void t_server_oot(void)
{
    imdbs *s;
    imdb_db *db = serve(&s, NULL);
    CHECK(db);
    imdbc *c = login("admin", "pw-admin");
    CHECK(c);
    for (int round = 0; round < 2; round++) {
        uint8_t type = round ? IMDBW_PING : IMDBW_SESSIONS;
        imdbw_buf b;
        imdbw_buf_init(&b);
        imdbw_msg m = {.type = type};
        int nf = round ? 10000 : 20000; /* SESSIONS: 100 KB sent (the socket holds them), about 750 KB of answers */
        for (int k = 0; k < nf; k++) imdbw_msg_put(&b, &m, NULL);
        imdb_err e = {0};
        imdbs_counts c0, c1;
        imdbs_counts_get(s, &c0);
        SOFT(!b.err && imdbc_send_raw(c, b.p, b.len, &e) == 0);
        imdbw_buf_free(&b);
        for (int t = 0; t < 1000; t++) {
            imdbs_counts_get(s, &c1);
            if (c1.oot_waits > c0.oot_waits) break;
            usleep(10000);
        }
        /* SESSIONS: its answers (about 370 KB) pass the socket's buffer and the bound: its reads paused. PINGs: their answers
         * (about 50 KB) fit the socket's buffer, no pause needed; every one answered all the same */
        SOFT(round || c1.oot_waits > c0.oot_waits);
        SOFT(c1.oot_peak <= (64u << 10) + 1024); /* the bound and one answer: never the 750 KB */
        if (c1.oot_peak > (64u << 10) + 1024) fprintf(stderr, "    out-of-turn bytes held: %llu\n", (unsigned long long)c1.oot_peak);
        if (!round && c1.oot_waits == c0.oot_waits) fprintf(stderr, "    SESSIONS: no pause\n");
        int got = 0;
        bool other = false;
        imdbw_msg a;
        while (got < nf && imdbc_next(c, &a, &e) == 0) {
            if (a.type == (round ? IMDBW_PONG : IMDBW_SESSIONS_LIST) && (round || (a.nsess == 1 && !a.sess[0].state)))
                got++;
            else
                other = true;
        }
        SOFT(got == nf && !other);
        if (got != nf || other) fprintf(stderr, "    round %d: %d answers, other %d: %s\n", round, got, other, e.msg);
    }
    reply r = {0};
    SOFT(q1(c, "SELECT 1", &r) == 0 && !strcmp(r.text, "1\n")); /* the session goes on */
    imdbc_close(c);
    unserve(db, s);
}

/* N1e stage two (the advisor's 14:01 review): a refused login holds its slot only through its own lingering close,
 * whatever the engine thread does. With a long statement running and refused logins filling every other slot, held open
 * by their clients, a superuser still logs in within seconds and KILLs the statement (before, each refused login waited
 * for the engine thread's turn to close, so the slots stayed full for the statement's whole run) */
static void t_server_refused_slots(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.role_conns = 1;
    o.max_conns = 6;
    o.su_reserve = 1;
    imdbs *s = NULL;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    imdbc *a = login_runs("admin", "pw-admin"), *p1 = login_runs("plain", "pw");
    CHECK(a && p1);
    load_rows(a, 400);
    reply r = {0};
    SOFT(q1(a, "SET statement_timeout = 30000", &r) == 0 && !r.nerr);
    static const char slow[] = "SELECT COUNT(*) FROM big2 AS a, big2 AS b WHERE a.v + b.v = 99"; /* minutes */
    imdbc_stmt st = {slow, sizeof slow - 1, NULL, 0};
    imdb_err e = {0};
    uint64_t before = started_now(s);
    SOFT(imdbc_query(a, &st, 1, &e) == 0);
    wait_started(s, before); /* the engine thread busy */
    imdbc *rf[4] = {0};
    for (int i = 0; i < 4; i++) SOFT((rf[i] = held_login("plain", "pw")) != NULL); /* answered, then refused: held open */
    uint64_t t0 = imdb_mono_ns();
    imdbc *k = NULL;
    for (int w = 0; w < 200 && !k; w++) /* every slot taken until a refused one's linger ends (no statement: the engine is busy) */
        if (!(k = login("admin", "pw-admin"))) usleep(50000);
    uint64_t in_ms = (imdb_mono_ns() - t0) / 1000000u;
    SOFT(k != NULL && in_ms < 10000);
    reply l = {0};
    int at = -1;
    uint64_t ida = 0;
    if (k && list_of(k, &l))
        for (uint32_t i = 0; i < l.nsess && i < 16; i++)
            if (!strcmp(l.sname[i], "admin") && l.sess[i].state == IMDBW_SS_RUNNING) at = (int)i, ida = l.sess[i].id;
    SOFT(at >= 0);
    SOFT(k && ida && kill_of(k, IMDBW_KILL_CANCEL, ida, IMDBW_KILLED));
    SOFT(read_reply(a, &r) == 0 && r.nerr == 1 && r.err_code == (uint32_t)-IMDB_ERR_CANCELLED);
    if (!k || in_ms >= 10000) fprintf(stderr, "    the superuser's login: %s after %llu ms\n", k ? "in" : "refused", (unsigned long long)in_ms);
    for (int i = 0; i < 4; i++) imdbc_close(rf[i]);
    imdbc_close(k);
    imdbc_close(p1);
    imdbc_close(a);
    unserve(db, s);
}

/* ---- 2b-2a: results past their connection's room spooled (docs/n1-design.md §4, §8e) ---- */

static imdbs_counts counts_of(imdbs *s)
{
    imdbs_counts n;
    imdbs_counts_get(s, &n);
    return n;
}

/* until the server ran one more request to its end than before (its replies all handed over: memory or spool), 20 s */
static bool requests_past(imdbs *s, uint64_t before)
{
    /* 60 s at most: a spilled result under TSan and a loaded machine took past 20, 11-21 (the cause not established). A
     * wait past 5 s is printed, with the server's counts at its start and end: counts that moved are a slow machine,
     * counts frozen for seconds a stall (2b-3: the matrix's runs give the data at no extra load) */
    imdbs_counts c0 = counts_of(s);
    uint64_t t0 = imdb_mono_ns();
    bool ok = false;
    for (int w = 0; w < 6000 && !ok; w++) {
        if (counts_of(s).requests > before) ok = true;
        else usleep(10000);
    }
    uint64_t ms = (imdb_mono_ns() - t0) / 1000000u;
    if (ms > 5000) {
        imdbs_counts c1 = counts_of(s);
        fprintf(stderr, "    requests_past in %s: %llu ms (%s); requests %llu -> %llu, wakeups %llu -> %llu, ticks %llu -> %llu, "
                        "res_spool_bytes %llu -> %llu\n", g_test_current, (unsigned long long)ms, ok ? "done" : "TIMED OUT",
                (unsigned long long)c0.requests, (unsigned long long)c1.requests, (unsigned long long)c0.wakeups,
                (unsigned long long)c1.wakeups, (unsigned long long)c0.ticks, (unsigned long long)c1.ticks,
                (unsigned long long)c0.res_spool_bytes, (unsigned long long)c1.res_spool_bytes);
    }
    return ok;
}

/* until the server's spools hold nothing and no spool file is open (every credit back), 10 s */
static bool spools_empty(imdbs *s)
{
    for (int w = 0; w < 1000; w++) {
        if (!counts_of(s).spool_held && !imdbsp_live()) return true;
        usleep(10000);
    }
    fprintf(stderr, "    spools: %llu bytes held, %d files\n", (unsigned long long)counts_of(s).spool_held, (int)imdbsp_live());
    return false;
}

static const imdbc_stmt k_all = {"SELECT * FROM big2", 18, NULL, 0}; /* 160,000 rows: about 3 MB of frames */

/* a result past its connection's room, its client reading only after the statement ended: the frames past the room
 * spooled, the replies in memory never past that room and a chunk, every row then delivered in order, and
 * every credit back once read */
static void t_server_res_spill(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.conn_cap = 1u << 20;
    o.reply_budget = 64u << 20; /* the connection's room alone binds (the server's budget counts spooled replies too) */
    imdbs *s = NULL;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    imdbc *a = login("admin", "pw-admin");
    CHECK(a);
    load_rows(a, 400);
    reply r = {0};
    /* over TCP the kernel's buffers hold a few megabytes: a result of 1,280,000 rows (about 25 MB) to spill there */
    const char *q = "SELECT * FROM big2";
    uint32_t want = 160000;
    if (g_tcp) {
        SOFT(q1(a, "CREATE TABLE m (id INT64 PRIMARY KEY, v INT64)", &r) == 0 && !r.nerr);
        for (int k = 0; k < 8; k++) {
            char ins[100];
            snprintf(ins, sizeof ins, "INSERT INTO m SELECT id + %d, v FROM big2", k * 1000000);
            int irc = q1(a, ins, &r);
            SOFT(irc == 0 && !r.nerr);
            if (irc || r.nerr) /* (11-22: failing in the group run, not alone: the cause printed) */
                fprintf(stderr, "    %s: rc %d, nerr %u, code %u: %s\n", ins, irc, (unsigned)r.nerr, r.err_code, r.err);
        }
        q = "SELECT * FROM m", want = 1280000;
    }
    imdbc_stmt big = {q, strlen(q), NULL, 0};
    imdbs_counts c0 = counts_of(s);
    imdb_err e = {0};
    SOFT(imdbc_query(a, &big, 1, &e) == 0);
    SOFT(requests_past(s, c0.requests));
    imdbs_counts c1 = counts_of(s);
    SOFT(c1.res_spilled == c0.res_spilled + 1 && c1.res_spool_bytes > (1u << 20));
    SOFT(c1.pend_peak <= (1u << 20) + (128u << 10)); /* its room and a chunk: never the 3 MB */
    if (c1.pend_peak > (1u << 20) + (128u << 10) || c1.res_spilled != c0.res_spilled + 1)
        fprintf(stderr, "    spilled %llu, %llu bytes, peak in memory %llu\n", (unsigned long long)(c1.res_spilled - c0.res_spilled),
                (unsigned long long)c1.res_spool_bytes, (unsigned long long)c1.pend_peak);
    /* its spooled replies count against its connection's room: a statement pipelined behind them waits for the drain */
    uint64_t st0 = started_now(s);
    imdbc_stmt two = {"SELECT 2", 8, NULL, 0};
    SOFT(imdbc_query(a, &two, 1, &e) == 0);
    usleep(300000);
    SOFT(started_now(s) == st0);
    SOFT(read_reply(a, &r) == 0 && r.nrows == want && r.ndone == 1 && !r.nerr && r.state == IMDBW_IDLE);
    SOFT(!strncmp(r.text, "0|0\n", 4)); /* the first rows first (big2 in key order: 0, 1, ...) */
    SOFT(read_reply(a, &r) == 0 && !strcmp(r.text, "2\n")); /* then it ran */
    SOFT(q1(a, "SELECT COUNT(*), SUM(v) FROM big2", &r) == 0 && !strcmp(r.text, "160000|478800\n")); /* the session goes on */
    SOFT(spools_empty(s));
    imdbc_close(a);
    unserve(db, s);
}

/* every credit of a spooled result back on every path: its client gone part way through it, its session ended by a
 * KILL with it unread, and the server's stop with one unread */
static void t_server_res_spill_paths(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.conn_cap = 512u << 10;
    imdbs *s = NULL;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    imdbc *a = login("admin", "pw-admin");
    CHECK(a);
    load_rows(a, 400);
    imdb_err e = {0};
    /* gone part way */
    imdbc *g = login("admin", "pw-admin");
    imdbs_counts c0 = counts_of(s);
    SOFT(g && imdbc_query(g, &k_all, 1, &e) == 0);
    SOFT(requests_past(s, c0.requests) && counts_of(s).spool_held > 0);
    imdbw_msg m;
    for (int k = 0; g && k < 3; k++) SOFT(imdbc_next(g, &m, &e) == 0); /* COLUMNS and two ROWS, then gone */
    imdbc_close(g);
    SOFT(spools_empty(s));
    /* a KILL's terminate with it unread */
    imdbc *t = login("admin", "pw-admin");
    c0 = counts_of(s);
    SOFT(t && imdbc_query(t, &k_all, 1, &e) == 0);
    SOFT(requests_past(s, c0.requests) && counts_of(s).spool_held > 0);
    reply l = {0};
    uint64_t victim = 0;
    if (list_of(a, &l))
        for (uint32_t i = 0; i < l.nsess && i < 16; i++) victim = l.sess[i].id; /* the newest: t */
    SOFT(victim && kill_of(a, IMDBW_KILL_TERMINATE, victim, IMDBW_KILLED));
    SOFT(spools_empty(s));
    imdbc_close(t);
    /* the stop with one unread */
    imdbc *u = login("admin", "pw-admin");
    c0 = counts_of(s);
    SOFT(u && imdbc_query(u, &k_all, 1, &e) == 0);
    SOFT(requests_past(s, c0.requests) && counts_of(s).spool_held > 0);
    imdbc_close(a);
    imdb_err se = {0};
    SOFT(imdbs_stop(s, &se) == 0);
    SOFT(imdbsp_live() == 0); /* the stop freed the unread spool */
    imdbc_close(u);
    imdb_close(db);
    SOFT(imdbw_live_blocks() == g_blocks);
}

/* a role's share of the spools (--role-copy-spool, 4 MiB): role plain's two connections each leave a 3 MB result unread:
 * the first spills within the share, the second crosses it and is refused by name; role other's 3 MB result spills
 * within its own share and is read whole while plain's are held; a superuser exempt */
static void t_server_res_role_share(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.conn_cap = 256u << 10;
    o.role_copy_spool = 4u << 20;
    imdbs *s = NULL;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    imdbc *a = login("admin", "pw-admin");
    CHECK(a);
    load_rows(a, 400);
    reply r = {0};
    static const char *const setup[] = {"GRANT SELECT ON big2 TO plain", "CREATE ROLE other LOGIN PASSWORD 'pw-o'",
                                        "GRANT SELECT ON big2 TO other"};
    for (size_t i = 0; i < sizeof setup / sizeof *setup; i++) SOFT(q1(a, setup[i], &r) == 0 && !r.nerr);
    imdbc *p0 = login("plain", "pw"), *p = login("plain", "pw"), *ot = login("other", "pw-o");
    CHECK(p0 && p && ot);
    imdb_err e = {0};
    imdbs_counts c0 = counts_of(s);
    SOFT(imdbc_query(p0, &k_all, 1, &e) == 0); /* spilled within the share, unread */
    SOFT(requests_past(s, c0.requests));
    SOFT(counts_of(s).res_refused == c0.res_refused);
    c0 = counts_of(s);
    SOFT(imdbc_query(p, &k_all, 1, &e) == 0); /* crosses the share */
    SOFT(requests_past(s, c0.requests));
    imdbs_counts c1 = counts_of(s);
    SOFT(c1.res_refused == c0.res_refused + 1 && c1.role_spool_limits == c0.role_spool_limits + 1);
    SOFT(q1(ot, "SELECT * FROM big2", &r) == 0 && r.nrows == 160000 && !r.nerr); /* another role's: its own share */
    if (r.nerr || r.nrows != 160000) fprintf(stderr, "    other's read: %u rows, rc %d, code %u: %s\n", r.nrows, r.rc, r.err_code, r.err);
    SOFT(q1(a, "SELECT * FROM big2", &r) == 0 && r.nrows == 160000 && !r.nerr);  /* a superuser's: exempt */
    SOFT(read_reply(p, &r) == 0 && r.nerr == 1 && r.err_code == (uint32_t)-IMDB_ERR_LIMIT && strstr(r.err, "--role-copy-spool") &&
         r.nrows < 160000 && r.state == IMDBW_IDLE);
    if (!strstr(r.err, "--role-copy-spool")) fprintf(stderr, "    plain's read: %u rows, %u errors: %s\n", r.nrows, r.nerr, r.err);
    SOFT(q1(p, "SELECT COUNT(*) FROM big2", &r) == 0 && !strcmp(r.text, "160000\n")); /* the session goes on */
    SOFT(read_reply(p0, &r) == 0 && !r.nerr && r.nrows == 160000); /* the first, within the share: whole */
    SOFT(spools_empty(s));
    imdbc_close(p);
    imdbc_close(ot);
    imdbc_close(p0);
    imdbc_close(a);
    unserve(db, s);
}

/* the server's spools full: a read past its room refused by name (ERROR 3, what was handed over before it kept), and a
 * write's RETURNING past every bound delivered whole with its commit (its rows are in the log: never refused) */
static void t_server_res_bounds(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.conn_cap = 256u << 10;
    o.copy_spool = 512u << 10;
    imdbs *s = NULL;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    imdbc *a = login("admin", "pw-admin"), *b = login("admin", "pw-admin");
    CHECK(a && b);
    load_rows(a, 400);
    reply r = {0};
    SOFT(q1(a, "CREATE TABLE w (id INT64 PRIMARY KEY, v INT64)", &r) == 0 && !r.nerr);
    imdb_err e = {0};
    imdbs_counts c0 = counts_of(s);
    SOFT(imdbc_query(b, &k_all, 1, &e) == 0);
    SOFT(requests_past(s, c0.requests));
    SOFT(read_reply(b, &r) == 0 && r.nerr == 1 && r.err_code == (uint32_t)-IMDB_ERR_LIMIT && strstr(r.err, "--copy-spool") &&
         r.nrows < 160000);
    imdbc_stmt ins = {"INSERT INTO w SELECT id, v FROM big2 RETURNING id, v", 52, NULL, 0};
    c0 = counts_of(s);
    SOFT(imdbc_query(a, &ins, 1, &e) == 0);
    SOFT(requests_past(s, c0.requests));
    imdbs_counts c1 = counts_of(s);
    SOFT(c1.res_spool_bytes - c0.res_spool_bytes > (512u << 10)); /* spooled past the server's bound */
    SOFT(read_reply(a, &r) == 0 && !r.nerr && r.nrows == 160000 && r.ndone == 1 && r.has_write && r.write_commit > 0);
    SOFT(q1(b, "SELECT COUNT(*) FROM w", &r) == 0 && !strcmp(r.text, "160000\n"));
    SOFT(spools_empty(s));
    imdbc_close(a);
    imdbc_close(b);
    unserve(db, s);
}

/* no spool directory: a read past its room refused by name; a write's RETURNING held in memory and delivered whole */
static void t_server_res_nospool(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.conn_cap = 256u << 10;
    g_nospool = true;
    imdbs *s = NULL;
    imdb_db *db = serve(&s, &o);
    g_nospool = false;
    CHECK(db);
    imdbc *a = login("admin", "pw-admin"), *b = login("admin", "pw-admin");
    CHECK(a && b);
    load_rows(a, 400);
    reply r = {0};
    SOFT(q1(a, "CREATE TABLE w (id INT64 PRIMARY KEY, v INT64)", &r) == 0 && !r.nerr);
    imdb_err e = {0};
    imdbs_counts c0 = counts_of(s);
    SOFT(imdbc_query(b, &k_all, 1, &e) == 0);
    SOFT(requests_past(s, c0.requests));
    SOFT(read_reply(b, &r) == 0 && r.nerr == 1 && r.err_code == (uint32_t)-IMDB_ERR_STATE && strstr(r.err, "spool directory"));
    imdbc_stmt ins = {"INSERT INTO w SELECT id, v FROM big2 RETURNING id, v", 52, NULL, 0};
    c0 = counts_of(s);
    SOFT(imdbc_query(a, &ins, 1, &e) == 0);
    SOFT(requests_past(s, c0.requests));
    SOFT(read_reply(a, &r) == 0 && !r.nerr && r.nrows == 160000 && r.has_write);
    imdbc_close(a);
    imdbc_close(b);
    unserve(db, s);
}

/* 2b-2a's measure (recorded, never asserted): IMDB_SRV_RES_ROWS rows (a multiple of 160,000) read by SELECT * through
 * the socket by a client that reads at once, three runs each: as before the spool (every frame in memory: the test
 * option), at the default room (32 MiB a connection) and at a room of 1 MiB; the time and what spilled. Skipped unless
 * IMDB_SRV_RES_ROWS is set */
static void t_server_res_measure(void)
{
    const char *env = getenv("IMDB_SRV_RES_ROWS");
    if (!env) return;
    long want = atol(env), mult = want / 160000 < 1 ? 1 : want / 160000;
    for (int mode = 1; mode < 3; mode++) { /* (2c: mode 0, every result in memory as before the spool, gone with its knob) */
        imdbs_opts o;
        memset(&o, 0, sizeof o);
        o.conn_cap = mode == 2 ? 1u << 20 : 0;
        imdbs *s = NULL;
        imdb_db *db = serve(&s, &o);
        CHECK(db);
        imdbc *c = login("admin", "pw-admin");
        CHECK(c);
        imdbc_set_timeout(c, 0);
        load_rows(c, 400);
        reply r = {0};
        char q[200];
        snprintf(q, sizeof q, "CREATE TABLE m (id INT64 PRIMARY KEY, v INT64)");
        SOFT(q1(c, q, &r) == 0 && !r.nerr);
        for (long k = 0; k < mult; k++) {
            snprintf(q, sizeof q, "INSERT INTO m SELECT id + %ld, v FROM big2", k * 1000000L);
            SOFT(q1(c, q, &r) == 0 && !r.nerr);
        }
        for (int run = 0; run < 3; run++) {
            imdbs_counts c0 = counts_of(s);
            uint64_t t0 = imdb_mono_ns();
            SOFT(q1(c, "SELECT * FROM m", &r) == 0 && !r.nerr && r.nrows == (uint32_t)(mult * 160000));
            uint64_t ms = (imdb_mono_ns() - t0) / 1000000u;
            imdbs_counts c1 = counts_of(s);
            fprintf(stderr, "    %s, run %d: %ld rows in %llu ms; spilled %.1f MB; memory peak %.1f MB\n",
                    mode == 0 ? "before (all in memory)" : mode == 1 ? "room 32 MiB" : "room 1 MiB", run, mult * 160000,
                    (unsigned long long)ms, (double)(c1.res_spool_bytes - c0.res_spool_bytes) / 1048576.0,
                    (double)c1.pend_peak / 1048576.0);
        }
        imdbc_close(c);
        unserve(db, s);
    }
}

/* 2b-2a's rule, 2b-2b's release: a spool is charged by the bytes of its file not given back. A client that has read all
 * but the tail of a spooled result: its sent bytes given back in 1 MiB steps (holes), so the charge is its unsent part
 * and a step at most; with releases refused (a file system without holes: imdbsp_no_release) the whole file stays charged
 * until it is freed, as before. The rest read, the file freed and every credit back, both ways */
static void t_server_res_tail(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.conn_cap = 256u << 10;
    o.test_sndbuf = 4096; /* (the kernel holds none of the unread tail: it stays the spool's) */
    imdbs *s = NULL;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    imdbc *a = login("admin", "pw-admin");
    CHECK(a);
    load_rows(a, 400);
    imdb_err e = {0};
    for (int keep = 0; keep < 2; keep++) {
        imdbsp_no_release(keep);
        imdbs_counts c0 = counts_of(s);
        SOFT(imdbc_query(a, &k_all, 1, &e) == 0);
        SOFT(requests_past(s, c0.requests));
        imdbs_counts c1 = counts_of(s);
        uint64_t file = c1.res_spool_bytes - c0.res_spool_bytes;
        SOFT(file > (2u << 20) && c1.spool_held == file);
        imdbw_msg m;
        uint64_t rows = 0;
        while (rows < 150000 && imdbc_next(a, &m, &e) == 0) /* all but the tail */
            if (m.type == IMDBW_ROWS) rows += m.nsets;
        /* the server's thread sends and gives back as the client reads: waited on by its counts (a fixed 200 ms was not
         * enough under load: sortpg's suite, 11-21), a fixed pause where nothing should move */
        imdbs_counts c2 = counts_of(s);
        if (keep) usleep(200000), c2 = counts_of(s);
        else
            for (int w = 0; w < 1000 && !(c2.spool_held < file / 2 && c2.spool_held <= (3u << 19)); w++)
                usleep(10000), c2 = counts_of(s);
        uint64_t unsent = c2.spool_held - (c2.spool_held > (1u << 20) ? (1u << 20) : 0); /* (a step at most not given back) */
        SOFT(rows >= 150000 && rows < 160000);
        if (keep) SOFT(c2.spool_held == file && c2.res_released == c1.res_released); /* the whole file still charged */
        else SOFT(c2.spool_held < file / 2 && unsent <= (512u << 10) && c2.res_released >= (1u << 20) &&
                  c2.res_released - c1.res_released + c2.spool_held >= file - (512u << 10));
        if (keep ? c2.spool_held != file : c2.spool_held >= file / 2)
            fprintf(stderr, "    release %s: after %llu rows read, %llu of %llu charged, %llu given back\n", keep ? "refused" : "on",
                    (unsigned long long)rows, (unsigned long long)c2.spool_held, (unsigned long long)file,
                    (unsigned long long)(c2.res_released - c1.res_released));
        reply r = {0};
        SOFT(read_reply(a, &r) == 0 && rows + r.nrows == 160000 && r.ndone == 1);
        SOFT(spools_empty(s));
    }
    imdbsp_no_release(false);
    imdbc_close(a);
    unserve(db, s);
}

/* a KILL's terminate of a session whose client still reads (a spooled result's backlog taking it over a second): the
 * whole result, then the ERROR (its deadline runs from the last byte its client took, never from the KILL) */
static void t_server_res_kill_reading(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.conn_cap = 256u << 10;
    imdbs *s = NULL;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    imdbc *a = login("admin", "pw-admin"), *t = login("admin", "pw-admin");
    CHECK(a && t);
    load_rows(a, 400);
    imdb_err e = {0};
    imdbs_counts c0 = counts_of(s);
    SOFT(imdbc_query(t, &k_all, 1, &e) == 0);
    SOFT(requests_past(s, c0.requests) && counts_of(s).spool_held > 0);
    reply l = {0};
    uint64_t victim = 0;
    if (list_of(a, &l))
        for (uint32_t i = 0; i < l.nsess && i < 16; i++) victim = l.sess[i].id; /* the newest: t */
    SOFT(victim && kill_of(a, IMDBW_KILL_TERMINATE, victim, IMDBW_KILLED));
    imdbw_msg m;
    uint64_t rows = 0, t0 = imdb_mono_ns();
    bool killed = false;
    while (imdbc_next(t, &m, &e) == 0) { /* a frame every 40 ms: the backlog takes it well over a second */
        if (m.type == IMDBW_ROWS) rows += m.nsets;
        if (m.type == IMDBW_ERROR && m.ntexts && memmem(m.texts[0].p, m.texts[0].len, "a KILL", 6)) killed = true;
        usleep(40000);
    }
    uint64_t ms = (imdb_mono_ns() - t0) / 1000000u;
    SOFT(rows == 160000 && killed && ms > 1000);
    if (rows != 160000 || !killed) fprintf(stderr, "    the killed reader: %llu rows, ERROR %d, %llu ms\n", (unsigned long long)rows, killed,
                                           (unsigned long long)ms);
    SOFT(spools_empty(s));
    imdbc_close(t);
    imdbc_close(a);
    unserve(db, s);
}

/* COPY's role share (--role-copy-spool, 1 MiB): a role's COPY FROM past it refused at once (the table unchanged); its
 * COPY TO (2b-2b) a result's, never a ring: past its room and the share refused at once by name, in parts whole (the
 * server's send buffer 4 KiB, test_sndbuf: the kernel holds no export) */
static void t_server_copy_role_share(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.role_copy_spool = 1u << 20;
    o.conn_cap = 128u << 10;
    o.test_sndbuf = 4096;
    imdbs *s = NULL;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    imdbc *a = login("admin", "pw-admin");
    CHECK(a);
    load_rows(a, 400);
    reply r = {0};
    static const char *const setup[] = {"CREATE TABLE cf (id INT64 PRIMARY KEY, v INT64)", "GRANT SELECT, INSERT ON cf TO plain",
                                        "GRANT SELECT ON big2 TO plain"};
    for (size_t i = 0; i < sizeof setup / sizeof *setup; i++) SOFT(q1(a, setup[i], &r) == 0 && !r.nerr);
    imdbc *p = login("plain", "pw"), *p2 = login("plain", "pw");
    CHECK(p && p2);
    imdb_err e = {0};
    /* COPY FROM: 2 MB of rows past the 1 MiB share */
    imdbc_stmt cf = {"COPY cf FROM STDIN", 18, NULL, 0};
    SOFT(imdbc_query(p, &cf, 1, &e) == 0 && read_reply(p, &r) == 0 && r.copy_in);
    char line[64];
    static char chunk[64u << 10];
    size_t n = 0;
    for (int i = 0; i < 100000; i++) {
        int k = snprintf(line, sizeof line, "%d,%d\n", i, i);
        if (n + (size_t)k > sizeof chunk) {
            SOFT(imdbc_copy_data(p, chunk, n, &e) == 0);
            n = 0;
        }
        memcpy(chunk + n, line, (size_t)k), n += (size_t)k;
    }
    SOFT(imdbc_copy_data(p, chunk, n, &e) == 0 && imdbc_copy_done(p, &e) == 0);
    SOFT(read_reply(p, &r) == 0 && r.nerr == 1 && r.err_code == (uint32_t)-IMDB_ERR_LIMIT && strstr(r.err, "--role-copy-spool"));
    SOFT(q1(a, "SELECT COUNT(*) FROM cf", &r) == 0 && !strcmp(r.text, "0\n"));
    SOFT(spools_empty(s));
    /* 2b-2b: a role's COPY TO is a result's, never a ring (no engine wait). Its client reading only after the engine
     * finished: the export (about 1.4 MB) past the room (128 KiB) and the share (1 MiB) fails at once by name, a prefix
     * then the ERROR, every credit back; the export in parts (the advised COPY (SELECT ... WHERE a key range) TO STDOUT,
     * as the role, under its statement_memory and caps), each within them, read after the engine finished: whole, the
     * parts' bytes the superuser's whole export's in key order; a superuser's COPY TO its ring still */
    size_t cap = 4u << 20;
    uint8_t *whole = malloc(cap), *pre = malloc(cap);
    CHECK(whole && pre);
    imdbs_counts c1 = counts_of(s);
    g_out = whole, g_outcap = cap, g_outlen = 0;
    SOFT(q1(a, "COPY (SELECT id, v FROM big2 ORDER BY id) TO STDOUT", &r) == 0 && !r.nerr && r.count == 160000 &&
         g_outlen == r.nout);
    size_t wlen = g_outlen;
    SOFT(wlen > (1u << 20) + (128u << 10)); /* past the room and the share together */
    SOFT(counts_of(s).copy_out == c1.copy_out + 1 && counts_of(s).copy_out_res == c1.copy_out_res); /* a superuser's ring */
    static const char cts[] = "COPY (SELECT id, v FROM big2 ORDER BY id) TO STDOUT";
    imdbc_stmt ct = {cts, sizeof cts - 1, NULL, 0};
    uint64_t req0 = counts_of(s).requests, t0 = imdb_mono_ns();
    SOFT(imdbc_query(p, &ct, 1, &e) == 0);
    SOFT(requests_past(s, req0)); /* the engine finished without its reader: never a wait */
    SOFT((imdb_mono_ns() - t0) / 1000000u < 5000);
    SOFT(counts_of(s).spool_held <= (1u << 20));
    g_out = pre, g_outcap = cap, g_outlen = 0;
    SOFT(read_reply(p, &r) == 0 && r.nerr == 1 && r.err_code == (uint32_t)-IMDB_ERR_LIMIT && !r.ndone &&
         strstr(r.err, "--role-copy-spool") && strstr(r.err, "export in parts"));
    if (!strstr(r.err, "export in parts")) fprintf(stderr, "    a role's export past its share: %s\n", r.err);
    SOFT(g_outlen > 0 && g_outlen < wlen && !memcmp(pre, whole, g_outlen)); /* a prefix, then the ERROR */
    SOFT(counts_of(s).copy_out_res == c1.copy_out_res + 1 && counts_of(s).copy_out == c1.copy_out + 1 &&
         counts_of(s).role_spool_limits == c1.role_spool_limits + 1);
    SOFT(spools_empty(s));
    static const char *const parts[] = {"COPY (SELECT id, v FROM big2 WHERE id < 200000 ORDER BY id) TO STDOUT",
                                        "COPY (SELECT id, v FROM big2 WHERE id >= 200000 ORDER BY id) TO STDOUT"};
    size_t got = 0;
    for (int k = 0; k < 2; k++) {
        imdbc_stmt pt = {parts[k], (uint32_t)strlen(parts[k]), NULL, 0};
        req0 = counts_of(s).requests;
        SOFT(imdbc_query(p, &pt, 1, &e) == 0 && requests_past(s, req0)); /* each part spooled whole, unread */
        g_out = pre + got, g_outcap = cap - got, g_outlen = 0;
        SOFT(read_reply(p, &r) == 0 && !r.nerr && r.ndone == 1 && r.count == 80000);
        if (r.nerr) fprintf(stderr, "    part %d: %s\n", k, r.err);
        got += g_outlen;
    }
    SOFT(got == wlen && !memcmp(pre, whole, wlen));
    g_out = NULL, g_outlen = 0, g_outcap = 0;
    free(whole);
    free(pre);
    SOFT(spools_empty(s));
    /* the share all but 100 bytes held by an upload kept open: another of the role's connections' COPY TO, unread, goes
     * to memory within its room and fails at once by name past it (no spool takes it), never waiting */
    SOFT(imdbc_query(p, &cf, 1, &e) == 0 && read_reply(p, &r) == 0 && r.copy_in);
    static char upl[(1u << 20) - 100];
    memset(upl, 'x', sizeof upl);
    SOFT(imdbc_copy_data(p, upl, sizeof upl, &e) == 0);
    for (int w = 0; w < 500 && counts_of(s).spool_held < sizeof upl; w++) usleep(10000);
    SOFT(counts_of(s).spool_held == sizeof upl);
    imdbs_counts c0 = counts_of(s);
    req0 = counts_of(s).requests, t0 = imdb_mono_ns();
    SOFT(imdbc_query(p2, &ct, 1, &e) == 0 && requests_past(s, req0));
    SOFT((imdb_mono_ns() - t0) / 1000000u < 5000); /* at once */
    SOFT(read_reply(p2, &r) == 0 && r.nerr == 1 && strstr(r.err, "--role-copy-spool") && !r.ndone);
    if (!strstr(r.err, "--role-copy-spool")) fprintf(stderr, "    COPY TO past its room, the share full: %u errors, %llu bytes: %s\n", r.nerr, (unsigned long long)r.nout, r.err);
    SOFT(r.nout > 0 && r.nout <= (128u << 10) + (128u << 10)); /* its room's frames (a chunk past it at most) */
    SOFT(counts_of(s).role_spool_limits == c0.role_spool_limits + 1 && counts_of(s).spool_held == sizeof upl);
    SOFT(imdbc_copy_fail(p, "done", &e) == 0 && read_reply(p, &r) == 0 && r.nerr == 1);
    SOFT(spools_empty(s));
    imdbc_close(p);
    imdbc_close(p2);
    imdbc_close(a);
    unserve(db, s);
}

/* 2b-2b: a role's export several times its spool share (about 5.8 MB against 3 MiB), its reader late by 150 ms and then
 * keeping up (the output slowed, 10 ms a write): spilled, its sent bytes given back as it goes, so it streams whole and
 * the share never refuses it (charged by extent, it would fail past the share) */
static void t_server_copy_role_stream(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.role_copy_spool = 3u << 20;
    o.conn_cap = 128u << 10;
    o.test_sndbuf = 4096;
    imdbs *s = NULL;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    imdbc *a = login("admin", "pw-admin");
    CHECK(a);
    load_rows(a, 400);
    reply r = {0};
    static const char *const setup[] = {"CREATE TABLE big3 (id INT64 PRIMARY KEY, v INT64)",
                                        "INSERT INTO big3 SELECT id * 4, v FROM big2", "INSERT INTO big3 SELECT id * 4 + 1, v FROM big2",
                                        "INSERT INTO big3 SELECT id * 4 + 2, v FROM big2", "INSERT INTO big3 SELECT id * 4 + 3, v FROM big2",
                                        "GRANT SELECT ON big3 TO plain"};
    for (size_t i = 0; i < sizeof setup / sizeof *setup; i++) SOFT(q1(a, setup[i], &r) == 0 && !r.nerr);
    imdbc *p = login("plain", "pw");
    CHECK(p);
    imdb_err e = {0};
    /* the spool's file system gives blocks back (tmpfs, ext4, xfs do): else the share bounds the export, 2b-2a's rule, and
     * this case is not tested here */
    int dfd = -1;
    imdbsp *sp = NULL;
    bool holes = !imdbsp_dir(g_spool, &dfd, &e) && !imdbsp_open(dfd, &sp, &e);
    static char blk[1u << 20];
    holes = holes && !imdbsp_write(sp, 0, blk, sizeof blk, &e) && imdbsp_release(sp, 0, sizeof blk);
    imdbsp_close(sp);
    if (dfd >= 0) close(dfd);
    if (!holes) {
        fprintf(stderr, "    the spool's file system punches no holes: a role's export past its share not tested here\n");
        imdbc_close(p);
        imdbc_close(a);
        unserve(db, s);
        return;
    }
    static const char cts[] = "COPY big3 TO STDOUT";
    imdbc_stmt ct = {cts, sizeof cts - 1, NULL, 0};
    imdbs_test_copy_hold(10);
    imdbs_counts c0 = counts_of(s);
    uint64_t before = started_now(s);
    SOFT(imdbc_query(p, &ct, 1, &e) == 0);
    wait_started(s, before);
    usleep(150000); /* its reader late: the room fills, the rest spills */
    SOFT(read_reply(p, &r) == 0 && !r.nerr && r.ndone == 1 && r.count == 640000 && r.nout > (5u << 20));
    if (r.nerr || r.count != 640000) fprintf(stderr, "    a role's export past its share: %u errors, count %llu: %s\n", r.nerr, (unsigned long long)r.count, r.err);
    imdbs_counts c1 = counts_of(s);
    SOFT(c1.res_spilled == c0.res_spilled + 1 && c1.role_spool_limits == c0.role_spool_limits &&
         c1.res_spool_bytes - c0.res_spool_bytes > (3u << 20) + (128u << 10) && c1.res_released - c0.res_released >= (2u << 20));
    if (c1.res_spool_bytes - c0.res_spool_bytes <= (3u << 20) + (128u << 10))
        fprintf(stderr, "    spooled %llu, given back %llu\n", (unsigned long long)(c1.res_spool_bytes - c0.res_spool_bytes),
                (unsigned long long)(c1.res_released - c0.res_released));
    imdbs_test_copy_hold(0);
    SOFT(spools_empty(s));
    imdbc_close(p);
    imdbc_close(a);
    unserve(db, s);
}

/* 2b-2b: the trickle floor: a client must take 1 KiB of its waiting replies within --send-timeout (3 s here), never just
 * a byte. Each plain write at most 64 bytes (test_write_max) and the server's send buffer 4 KiB, so the bytes the server
 * sees taken are its reader's own pace. One reading 64 bytes a second (kept by the old rule: a buffer freed every second)
 * is dropped within the timeout and a little; one reading 512 a second is kept for 8 s */
static void t_server_trickle(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.send_timeout_ms = 3000;
    o.test_write_max = 64;
    o.test_sndbuf = 4096;
    imdbs *s = NULL;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    imdbc *a = login("admin", "pw-admin");
    CHECK(a);
    load_rows(a, 400);
    imdb_err e = {0};
    for (int fast = 0; fast < 2; fast++) {
        imdbc *c = login("admin", "pw-admin");
        CHECK(c);
        imdbs_counts c0 = counts_of(s);
        SOFT(imdbc_query(c, &k_all, 1, &e) == 0);
        int fd = imdbc_fd(c);
        size_t want = fast ? 512 : 64, total = 0;
        /* the window from its first bytes: a statement slow to begin its rows (160,000 under TSan on a loaded machine took
         * seconds, 11-22) holds no reply waiting, so no clock of the server's runs before them either */
        struct pollfd pf0 = {fd, POLLIN, 0};
        (void)poll(&pf0, 1, 30000);
        uint64_t t0 = imdb_mono_ns(), dropped_ms = 0;
        while (imdb_mono_ns() - t0 < 8000000000u) {
            if (counts_of(s).dropped != c0.dropped) {
                dropped_ms = (imdb_mono_ns() - t0) / 1000000u;
                break;
            }
            char buf[512];
            size_t got = 0;
            while (got < want) { /* its second's bytes, then a second's pause */
                struct pollfd pf = {fd, POLLIN, 0};
                if (poll(&pf, 1, 200) <= 0) break;
                ssize_t k = recv(fd, buf, want - got, MSG_DONTWAIT);
                if (k <= 0) break;
                got += (size_t)k;
            }
            total += got;
            usleep(1000000);
        }
        if (fast) SOFT(counts_of(s).dropped == c0.dropped && total >= 3000);
        else SOFT(dropped_ms > 0 && dropped_ms < 6000 && total < 1024);
        if (fast ? counts_of(s).dropped != c0.dropped : !dropped_ms || dropped_ms >= 6000)
            fprintf(stderr, "    a reader of %zu bytes a second: %zu read, dropped after %llu ms (0: kept)\n", want, total,
                    (unsigned long long)dropped_ms);
        imdbc_close(c);
    }
    reply r = {0};
    SOFT(q1(a, "SELECT COUNT(*) FROM big", &r) == 0 && !strcmp(r.text, "400\n"));
    imdbc_close(a);
    unserve(db, s);
}

/* lines of the event log at path holding needle */
static int ev_count(const char *path, const char *needle)
{
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char line[4096];
    int n = 0;
    while (fgets(line, sizeof line, f)) n += strstr(line, needle) != NULL;
    fclose(f);
    return n;
}

/* 2b-2b: a role's defaults. --role-slow-statement-ms (1 ms here): a role's slow statement an event in the log, a
 * superuser's not; a superuser that SET slow_statement_ms and was then demoted returns to the role's default (not to
 * none). --role-idle-session (1 s): a role's session with nothing to do ended with an ERROR naming the option (a PING
 * every 300 ms keeps nothing; its open transaction rolled back), a role's running statement past it and a superuser's idle
 * session untouched */
static void t_server_role_defaults(void)
{
    char ev[300];
    snprintf(ev, sizeof ev, "%s/events", test_tmpdir());
    g_events = ev;
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.role_slow_ms = 1;
    o.role_sess_idle_ms = 1000;
    imdbs *s = NULL;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    imdbc *a = login("admin", "pw-admin");
    CHECK(a);
    load_rows(a, 400);
    reply r = {0};
    imdb_err e = {0};
    static const char *const setup[] = {"GRANT SELECT, INSERT ON big TO plain", "GRANT SELECT ON big2 TO plain",
                                        "CREATE ROLE su2 LOGIN SUPERUSER PASSWORD 'pw'", "GRANT SELECT ON big2 TO su2"};
    for (size_t i = 0; i < sizeof setup / sizeof *setup; i++) SOFT(q1(a, setup[i], &r) == 0 && !r.nerr);
    static const char slow[] = "COPY big2 TO STDOUT"; /* slowed by imdbs_test_copy_hold: past the idle bound in every build */
    /* the slow-statement default: a role's an event, a superuser's none */
    int ev0 = ev_count(ev, "\"slow\"");
    imdbc *p = login("plain", "pw");
    CHECK(p);
    SOFT(q1(p, "SELECT COUNT(*) FROM big2", &r) == 0 && !r.nerr);
    SOFT(ev_count(ev, "\"slow\"") == ev0 + 1);
    SOFT(q1(a, "SELECT COUNT(*) FROM big2", &r) == 0 && !r.nerr);
    SOFT(ev_count(ev, "\"slow\"") == ev0 + 1);
    /* a demoted superuser: its SET taken back to the role's default */
    imdbc *u = login("su2", "pw");
    CHECK(u);
    SOFT(q1(u, "SET slow_statement_ms = 100000", &r) == 0 && !r.nerr);
    SOFT(q1(u, "SELECT COUNT(*) FROM big2", &r) == 0 && !r.nerr && ev_count(ev, "\"slow\"") == ev0 + 1);
    SOFT(q1(a, "ALTER ROLE su2 NOSUPERUSER", &r) == 0 && !r.nerr);
    SOFT(q1(u, "SELECT COUNT(*) FROM big2", &r) == 0 && !r.nerr);
    SOFT(ev_count(ev, "\"slow\"") == ev0 + 2);
    if (ev_count(ev, "\"slow\"") != ev0 + 2) fprintf(stderr, "    slow events: %d after the demotion, %d before\n", ev_count(ev, "\"slow\""), ev0);
    imdbc_close(u); /* (a role's session now: left idle, the idle bound would end it) */
    /* a running statement past the idle bound is not idle (a COPY TO slowed to about two seconds in every build: 100 ms a
     * write); then its session idles and is ended. Its session logged in just before (one left waiting in a slow build
     * would be ended idle first) */
    imdbc_close(p);
    p = login("plain", "pw");
    CHECK(p);
    imdbs_counts c0 = counts_of(s);
    imdbs_test_copy_hold(100);
    uint64_t t0 = imdb_mono_ns();
    SOFT(q1(p, slow, &r) == 0 && !r.nerr && r.count == 160000);
    imdbs_test_copy_hold(0);
    uint64_t ran = (imdb_mono_ns() - t0) / 1000000u;
    if (ran < 1200) fprintf(stderr, "    the slow statement ran %llu ms: not past the idle bound\n", (unsigned long long)ran);
    SOFT(counts_of(s).idle_closed == c0.idle_closed);
    t0 = imdb_mono_ns();
    SOFT(read_reply(p, &r) != 0 && r.nerr == 1 && strstr(r.err, "--role-idle-session"));
    uint64_t idle_ms = (imdb_mono_ns() - t0) / 1000000u;
    SOFT(idle_ms >= 800 && idle_ms < 4000 && counts_of(s).idle_closed == c0.idle_closed + 1);
    if (!strstr(r.err, "--role-idle-session")) fprintf(stderr, "    idle: after %llu ms: %s\n", (unsigned long long)idle_ms, r.err);
    imdbc_close(p);
    /* pings keep nothing; an open transaction rolled back */
    p = login("plain", "pw");
    CHECK(p);
    SOFT(q1(p, "BEGIN", &r) == 0 && !r.nerr && q1(p, "INSERT INTO big VALUES (100000, 1)", &r) == 0 && !r.nerr);
    t0 = imdb_mono_ns();
    bool ended = false;
    while (!ended && imdb_mono_ns() - t0 < 4000000000u) {
        usleep(300000);
        if (imdbc_ping(p, &e) || read_reply(p, &r) || !r.pong) ended = true;
    }
    SOFT(ended && strstr(r.err, "--role-idle-session"));
    if (!strstr(r.err, "--role-idle-session")) fprintf(stderr, "    pinged: %s\n", r.err);
    SOFT(q1(a, "SELECT COUNT(*) FROM big WHERE id = 100000", &r) == 0 && !strcmp(r.text, "0\n"));
    imdbc_close(p);
    /* a superuser's idle session untouched */
    usleep(1500000);
    SOFT(q1(a, "SELECT 1", &r) == 0 && !strcmp(r.text, "1\n"));
    SOFT(counts_of(s).idle_closed == c0.idle_closed + 2 && counts_of(s).ends[IMDBS_END_IDLE] >= 2);
    imdbc_close(a);
    unserve(db, s);
}


/* 2b-3: --role-idle-session's busy by progress (D35: a frame only partly received; reads the server holds). A QUERY half
 * sent and then silent is idle: closed past the bound. The same frame arriving a KiB every 400 ms, past the bound three
 * times over, is not: answered once whole. A role's second connection whose request its role's queue share holds unread
 * (the first's result unread past its reply share, its three padded requests past the 1 MiB queue share) is not idle
 * either: answered once the first reads */
static void t_server_idle_busy(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.role_sess_idle_ms = 1000;
    o.role_reply_bytes = 1u << 20;
    o.role_queue_bytes = 1u << 20;
    imdbs *s = NULL;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    imdbc *a = login("admin", "pw-admin");
    CHECK(a);
    reply r = {0};
    imdb_err e = {0};
    static char text[16000]; /* (16 KiB: 16 pieces 200 ms apart, past the bound three times; five pieces a bound) */
    size_t n = (size_t)snprintf(text, sizeof text, "SELECT 7 -- ");
    memset(text + n, 'x', sizeof text - n - 1);
    text[sizeof text - 1] = 0;
    imdbw_text txt = {(const uint8_t *)text, (uint32_t)strlen(text)};
    imdbw_span none = {(const uint8_t *)"", 0, 0};
    imdbw_msg q;
    memset(&q, 0, sizeof q);
    q.type = IMDBW_QUERY, q.texts = &txt, q.ntexts = 1, q.params = &none;
    imdbw_buf b;
    imdbw_buf_init(&b);
    imdbw_msg_put(&b, &q, NULL);
    CHECK(!b.err);
    /* half, then silence: idle */
    imdbc *p = login("plain", "pw");
    CHECK(p);
    imdbs_counts c0 = counts_of(s);
    SOFT(imdbc_send_raw(p, b.p, b.len / 2, &e) == 0);
    uint64_t t0 = imdb_mono_ns();
    SOFT(read_reply(p, &r) != 0 && r.nerr == 1 && strstr(r.err, "--role-idle-session"));
    uint64_t ms = (imdb_mono_ns() - t0) / 1000000u;
    SOFT(ms >= 800 && ms < 4000 && counts_of(s).idle_closed == c0.idle_closed + 1);
    if (!strstr(r.err, "--role-idle-session")) fprintf(stderr, "    half a frame: after %llu ms: %s\n", (unsigned long long)ms, r.err);
    imdbc_close(p);
    /* a KiB every 200 ms: busy while it arrives */
    p = login("plain", "pw");
    CHECK(p);
    c0 = counts_of(s);
    for (size_t off = 0; off < b.len; off += 1024) {
        size_t k = b.len - off < 1024 ? b.len - off : 1024;
        SOFT(imdbc_send_raw(p, b.p + off, k, &e) == 0);
        if (off + k < b.len) usleep(200000);
    }
    SOFT(read_reply(p, &r) == 0 && !r.nerr && strstr(r.text, "7"));
    SOFT(counts_of(s).idle_closed == c0.idle_closed);
    if (r.nerr) fprintf(stderr, "    a frame arriving: %s\n", r.err);
    imdbc_close(p);
    imdbw_buf_free(&b);
    /* reads held by the role's queue share */
    load_rows(a, 400);
    SOFT(q1(a, "GRANT SELECT ON big2 TO plain", &r) == 0 && !r.nerr);
    imdbc *p1 = login("plain", "pw"), *p2 = NULL;
    CHECK(p1);
    imdbc_stmt all = {"SELECT * FROM big2", 18, NULL, 0}; /* about 3 MB unread: past the role's reply share */
    uint64_t before = started_now(s);
    SOFT(imdbc_query(p1, &all, 1, &e) == 0);
    wait_started(s, before);
    static char pad[400000];
    n = (size_t)snprintf(pad, sizeof pad, "SELECT 5 -- ");
    memset(pad + n, 'x', sizeof pad - n - 1);
    pad[sizeof pad - 1] = 0;
    imdbc_stmt big = {pad, strlen(pad), NULL, 0};
    for (int k = 0; k < 3; k++) SOFT(imdbc_query(p1, &big, 1, &e) == 0);
    imdbs_counts c1;
    for (int w = 0; w < 500; w++) {
        c1 = counts_of(s);
        if (c1.role_queue_waits > c0.role_queue_waits) break;
        usleep(10000);
    }
    SOFT(c1.role_queue_waits > c0.role_queue_waits);
    p2 = login("plain", "pw"); /* (logged in once the queue is held: its idle clock from here) */
    CHECK(p2);
    c0 = counts_of(s);
    imdbc_stmt eight = {"SELECT 8", 8, NULL, 0};
    SOFT(imdbc_query(p2, &eight, 1, &e) == 0); /* held unread: the role's queue is past its share */
    usleep(2500000); /* past the idle bound twice */
    SOFT(counts_of(s).idle_closed == c0.idle_closed);
    SOFT(read_reply(p1, &r) == 0 && !r.nerr && r.nrows == 160000);
    for (int k = 0; k < 3; k++) SOFT(read_reply(p1, &r) == 0 && !r.nerr);
    SOFT(read_reply(p2, &r) == 0 && !r.nerr && strstr(r.text, "8"));
    if (r.nerr) fprintf(stderr, "    held reads: %s\n", r.err);
    imdbc_close(p1);
    imdbc_close(p2);
    imdbc_close(a);
    unserve(db, s);
}

/* 2b-3: --disk-headroom, each cell of its table (the free bytes by the tests' hook alone: no file system filled). The
 * data disk below it: a role's INSERT, INSERT ... SELECT, UPDATE, DELETE and COPY FROM refused at their start by name
 * (COPY's data never asked), its SELECT and EXPLAIN run, a COMMIT of writes made above it commits, a superuser's writes
 * run, a superuser's statements that give space back run (the README's runbook), a superuser demoted refused at once (the
 * catalog decides, not the server's copy). The spool disk below it, everyone's (a superuser's too): a COPY FROM upload
 * refused and never run, a read past its connection's room refused by name, a write's RETURNING past its room kept in
 * memory with its commit, a superuser's COPY TO streaming through a ring held at its floor. Each crossing an event, either
 * way; the counts and the gauges */
static void t_server_disk_headroom(void)
{
    char ev[300];
    snprintf(ev, sizeof ev, "%s/events", test_tmpdir());
    g_events = ev;
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.conn_cap = 256u << 10;
    o.disk_headroom = 1ull << 30;
    imdbsp_test_free(IMDBSP_FREE_DATA, 2ll << 30);
    imdbsp_test_free(IMDBSP_FREE_SPOOL, 2ll << 30);
    imdbs *s = NULL;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    imdbc *a = login("admin", "pw-admin");
    CHECK(a);
    reply r = {0};
    imdb_err e = {0};
    load_rows(a, 400);
    static const char *const setup[] = {"CREATE TABLE w (id INT64 PRIMARY KEY, v INT64)", "INSERT INTO w VALUES (1, 1), (2, 2)",
                                        "GRANT SELECT, INSERT, UPDATE, DELETE ON w TO plain", "GRANT SELECT ON big2 TO plain",
                                        "CREATE ROLE boss LOGIN SUPERUSER PASSWORD 'pw-b'",
                                        "CREATE TABLE zz (id INT64 PRIMARY KEY)", "INSERT INTO zz VALUES (1)"};
    for (size_t i = 0; i < sizeof setup / sizeof *setup; i++) SOFT(q1(a, setup[i], &r) == 0 && !r.nerr);
    imdbc *p = login("plain", "pw"), *u = login("boss", "pw-b");
    CHECK(p && u);
    SOFT(q1(p, "INSERT INTO w VALUES (3, 3)", &r) == 0 && !r.nerr); /* above it: runs */
    SOFT(q1(p, "BEGIN", &r) == 0 && !r.nerr && q1(p, "INSERT INTO w VALUES (4, 4)", &r) == 0 && !r.nerr);
    int ev0 = ev_count(ev, "\"disk_headroom\"");
    /* the data disk below it */
    imdbsp_test_free(IMDBSP_FREE_DATA, 100ll << 20);
    SOFT(q1(p, "COMMIT", &r) == 0 && !r.nerr); /* admitted above it: a margin, not a quota */
    imdbs_counts c0 = counts_of(s);
    static const char *const refused[] = {"INSERT INTO w VALUES (5, 5)", "INSERT INTO w SELECT id + 10, v FROM w",
                                          "UPDATE w SET v = 9 WHERE id = 1", "DELETE FROM w WHERE id = 2"};
    for (size_t i = 0; i < sizeof refused / sizeof *refused; i++) {
        SOFT(q1(p, refused[i], &r) == 0 && r.nerr == 1 && r.err_code == (uint32_t)-IMDB_ERR_LIMIT &&
             strstr(r.err, "--disk-headroom"));
        if (!strstr(r.err, "--disk-headroom")) fprintf(stderr, "    %s: %s\n", refused[i], r.err);
    }
    static const char d[] = "6,6\n7,7\n";
    SOFT(copy_in(p, "COPY w FROM STDIN", d, sizeof d - 1, 0, &r) == 0 && r.nerr == 1 && strstr(r.err, "--disk-headroom") &&
         !r.copy_in); /* refused before its data is asked for */
    imdbs_counts c1 = counts_of(s);
    SOFT(c1.disk_refused == c0.disk_refused + 5 && c1.disk_low_data == 1 && c1.disk_free_data == (100ull << 20));
    SOFT(c1.copy_in == c0.copy_in);
    SOFT(q1(p, "SELECT id, v FROM w ORDER BY id", &r) == 0 && !r.nerr && !strcmp(r.text, "1|1\n2|2\n3|3\n4|4\n"));
    if (strcmp(r.text, "1|1\n2|2\n3|3\n4|4\n")) fprintf(stderr, "    w: %s\n", r.text);
    SOFT(q1(p, "EXPLAIN UPDATE w SET v = 9 WHERE id = 1", &r) == 0 && !r.nerr); /* (it writes nothing) */
    if (r.nerr) fprintf(stderr, "    EXPLAIN: %s\n", r.err);
    SOFT(q1(u, "INSERT INTO w VALUES (5, 5)", &r) == 0 && !r.nerr); /* a superuser's runs */
    /* and the statements that give space back, a superuser's (the runbook: README) */
    static const char *const freeing[] = {"ALTER TABLE zz SET RETENTION 1 HOURS", "CHECKPOINT", "COMPACT zz",
                                          "DROP TABLE zz RETENTION 1 HOURS"};
    for (size_t i = 0; i < sizeof freeing / sizeof *freeing; i++) {
        SOFT(q1(u, freeing[i], &r) == 0 && !r.nerr);
        if (r.nerr) fprintf(stderr, "    below the line, %s: %s\n", freeing[i], r.err);
    }
    SOFT(copy_in(u, "COPY w FROM STDIN", d, sizeof d - 1, 0, &r) == 0 && !r.nerr && r.count == 2);
    SOFT(q1(a, "ALTER ROLE boss NOSUPERUSER", &r) == 0 && !r.nerr);
    SOFT(q1(u, "INSERT INTO w VALUES (8, 8)", &r) == 0 && r.nerr == 1 && strstr(r.err, "--disk-headroom")); /* at once */
    SOFT(q1(a, "ALTER ROLE boss SUPERUSER", &r) == 0 && !r.nerr);
    /* the crossing, said once, then the way back */
    for (int w = 0; w < 500 && ev_count(ev, "\"disk_headroom\"") == ev0; w++) usleep(10000);
    SOFT(ev_count(ev, "\"disk_headroom\"") == ev0 + 1 && ev_count(ev, "\"below\":1") >= 1);
    imdbsp_test_free(IMDBSP_FREE_DATA, 2ll << 30);
    for (int w = 0; w < 1000 && ev_count(ev, "\"disk_headroom\"") == ev0 + 1; w++) usleep(10000); /* (5 s after the first) */
    SOFT(ev_count(ev, "\"disk_headroom\"") == ev0 + 2);
    SOFT(q1(p, "INSERT INTO w VALUES (9, 9)", &r) == 0 && !r.nerr && counts_of(s).disk_low_data == 0);
    /* a COPY whose gates change while its data arrives (the disk below the headroom, then a REVOKE): refused by its run,
     * its spool freed, and the next COPY on the connection its own (its data asked for, its rows alone) */
    for (int round = 0; round < 2; round++) {
        imdbc_stmt cp = {"COPY w FROM STDIN", 17, NULL, 0};
        char row[16];
        int rl = snprintf(row, sizeof row, "%d,1\n", 20 + round);
        SOFT(imdbc_query(p, &cp, 1, &e) == 0 && read_reply(p, &r) == 0 && r.copy_in);
        SOFT(imdbc_copy_data(p, row, (size_t)rl, &e) == 0);
        for (int w = 0; w < 1000 && spool_held(s) == 0; w++) usleep(10000);
        SOFT(spool_held(s) > 0);
        if (round == 0) imdbsp_test_free(IMDBSP_FREE_DATA, 100ll << 20);
        else SOFT(q1(a, "REVOKE INSERT ON w FROM plain", &r) == 0 && !r.nerr);
        SOFT(imdbc_copy_done(p, &e) == 0 && read_reply(p, &r) == 0 && r.nerr == 1 &&
             strstr(r.err, round ? "permission denied" : "--disk-headroom"));
        if (r.nerr != 1) fprintf(stderr, "    a COPY's gates changed, round %d: nerr %d %s\n", round, r.nerr, r.err);
        SOFT(spools_empty(s));
        if (round == 0) imdbsp_test_free(IMDBSP_FREE_DATA, 2ll << 30);
        else SOFT(q1(a, "GRANT INSERT ON w TO plain", &r) == 0 && !r.nerr);
        rl = snprintf(row, sizeof row, "%d,1\n", 30 + round);
        SOFT(copy_in(p, "COPY w FROM STDIN", row, (size_t)rl, 0, &r) == 0 && !r.nerr && r.count == 1);
    }
    SOFT(q1(p, "SELECT id FROM w WHERE id IN (20, 21, 30, 31) ORDER BY id", &r) == 0 && !strcmp(r.text, "30\n31\n"));
    if (strcmp(r.text, "30\n31\n")) fprintf(stderr, "    the COPYs' rows: %s\n", r.text);
    /* the spool disk below it */
    imdbsp_test_free(IMDBSP_FREE_SPOOL, 100ll << 20);
    c0 = counts_of(s);
    SOFT(copy_in(p, "COPY w FROM STDIN", d, sizeof d - 1, 0, &r) == 0 && r.nerr == 1 && strstr(r.err, "--disk-headroom"));
    if (!strstr(r.err, "--disk-headroom")) fprintf(stderr, "    a role's upload: %s\n", r.err);
    SOFT(q1(p, "SELECT COUNT(*) FROM w WHERE id IN (6, 7)", &r) == 0 && !strcmp(r.text, "2\n")); /* (the superuser's rows) */
    SOFT(copy_in(u, "COPY w FROM STDIN", "10,10\n", 6, 0, &r) == 0 && r.nerr == 1 && strstr(r.err, "--disk-headroom"));
    if (!strstr(r.err, "--disk-headroom")) fprintf(stderr, "    a superuser's upload: %s\n", r.err); /* (its spool's too) */
    c1 = counts_of(s);
    SOFT(imdbc_query(p, &k_all, 1, &e) == 0); /* a role's read past its room: refused by name */
    SOFT(requests_past(s, c1.requests));
    SOFT(read_reply(p, &r) == 0 && r.nerr == 1 && r.err_code == (uint32_t)-IMDB_ERR_LIMIT && strstr(r.err, "--disk-headroom") &&
         r.nrows < 160000);
    if (!strstr(r.err, "--disk-headroom")) fprintf(stderr, "    a role's read: %s\n", r.err);
    imdbs_counts c2 = counts_of(s);
    SOFT(c2.res_spool_bytes == c1.res_spool_bytes && c2.res_refused == c1.res_refused + 1);
    SOFT(q1(a, "CREATE TABLE w2 (id INT64 PRIMARY KEY, v INT64)", &r) == 0 && !r.nerr);
    SOFT(q1(a, "GRANT SELECT, INSERT ON w2 TO plain", &r) == 0 && !r.nerr);
    imdbc_stmt ins = {"INSERT INTO w2 SELECT id, v FROM big2 RETURNING id, v", 53, NULL, 0};
    c1 = counts_of(s);
    SOFT(imdbc_query(p, &ins, 1, &e) == 0); /* a role's write past its room: its reply in memory, its commit stands */
    SOFT(requests_past(s, c1.requests));
    c2 = counts_of(s);
    SOFT(read_reply(p, &r) == 0 && !r.nerr && r.nrows == 160000 && r.has_write && r.write_commit > 0);
    SOFT(c2.disk_kept == c1.disk_kept + 1 && c2.res_spool_bytes == c1.res_spool_bytes);
    if (c2.disk_kept != c1.disk_kept + 1 || c2.res_spool_bytes != c1.res_spool_bytes)
        fprintf(stderr, "    a write's reply: kept %llu -> %llu, spooled %llu -> %llu\n", (unsigned long long)c1.disk_kept,
                (unsigned long long)c2.disk_kept, (unsigned long long)c1.res_spool_bytes, (unsigned long long)c2.res_spool_bytes);
    c1 = counts_of(s);
    SOFT(imdbc_query(u, &k_all, 1, &e) == 0); /* a superuser's read past its room: refused too */
    SOFT(requests_past(s, c1.requests));
    c2 = counts_of(s);
    SOFT(read_reply(u, &r) == 0 && r.nerr == 1 && strstr(r.err, "--disk-headroom") && c2.res_spilled == c1.res_spilled);
    SOFT(c2.disk_refused == c0.disk_refused + 4 && c2.disk_low_spool == 1);
    /* a superuser's COPY TO streams through a ring held at its floor (a dump leaves a filling disk): unread for a while,
     * its spool no larger than the floor; read, whole */
    imdbs_test_copy_hold(20);
    imdbc_stmt dump = {"COPY big2 TO STDOUT", 19, NULL, 0};
    SOFT(imdbc_query(u, &dump, 1, &e) == 0);
    usleep(1500000);
    uint64_t held = spool_held(s);
    SOFT(held > 0 && held <= (64u << 10));
    if (held > (64u << 10)) fprintf(stderr, "    a superuser's ring below the line: %llu bytes\n", (unsigned long long)held);
    imdbs_test_copy_hold(0);
    SOFT(read_reply(u, &r) == 0 && !r.nerr && r.count == 160000);
    if (r.nerr) fprintf(stderr, "    a superuser's export below the line: %s\n", r.err);
    /* the bytes about to be written count: 32 KiB past the headroom takes a role's upload of 6 bytes, not a read's chunk
     * of 64 KiB */
    imdbsp_test_free(IMDBSP_FREE_SPOOL, (1ll << 30) + (32 << 10));
    SOFT(copy_in(p, "COPY w FROM STDIN", "11,11\n", 6, 0, &r) == 0 && !r.nerr && r.count == 1);
    c1 = counts_of(s);
    SOFT(imdbc_query(p, &k_all, 1, &e) == 0);
    SOFT(requests_past(s, c1.requests));
    SOFT(read_reply(p, &r) == 0 && r.nerr == 1 && strstr(r.err, "--disk-headroom"));
    SOFT(spools_empty(s));
    /* checked at every chunk: a role's COPY TO (a result's) already spilling when the spool disk falls below it stops at
     * the next chunk, by name, after the frames handed over, every credit back */
    imdbsp_test_free(IMDBSP_FREE_SPOOL, 2ll << 30);
    imdbs_test_copy_hold(50);
    c1 = counts_of(s);
    imdbc_stmt cto = {"COPY big2 TO STDOUT", 19, NULL, 0};
    SOFT(imdbc_query(p, &cto, 1, &e) == 0);
    for (int w = 0; w < 2000 && counts_of(s).res_spool_bytes == c1.res_spool_bytes; w++) usleep(10000);
    SOFT(counts_of(s).res_spool_bytes > c1.res_spool_bytes);
    imdbsp_test_free(IMDBSP_FREE_SPOOL, 100ll << 20);
    imdbs_test_copy_hold(0);
    SOFT(requests_past(s, c1.requests));
    SOFT(read_reply(p, &r) == 0 && r.nerr == 1 && strstr(r.err, "COPY TO") && strstr(r.err, "--disk-headroom"));
    if (!strstr(r.err, "--disk-headroom")) fprintf(stderr, "    a role's COPY TO: %s\n", r.err);
    SOFT(spools_empty(s));
    imdbc_close(p);
    imdbc_close(u);
    imdbc_close(a);
    unserve(db, s);
}

/* 2b-3's measure (recorded, never asserted; IMDB_SRV_DISK_MEASURE set, else skipped): the free-space read the headroom
 * adds before each statement (fstatvfs of the test directory and the server's lock, alone, 200,000 times), and pipelined
 * SELECT 1 through the socket in windows of 50 with the headroom off and at imagedb-server's 1 GiB, three interleaved
 * runs each of 20,000 statements */
static void t_server_disk_measure(void)
{
    if (!getenv("IMDB_SRV_DISK_MEASURE")) return;
    int dfd = open(test_tmpdir(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    CHECK(dfd >= 0);
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    uint64_t sink = 0, t0 = imdb_mono_ns();
    for (int k = 0; k < 200000; k++) {
        uint64_t fr = 0;
        (void)imdbsp_free(dfd, IMDBSP_FREE_DATA, &fr);
        pthread_mutex_lock(&mu);
        sink += fr & 1;
        pthread_mutex_unlock(&mu);
    }
    fprintf(stderr, "    the read alone: %.0f ns a call (%llu)\n", (double)(imdb_mono_ns() - t0) / 200000.0,
            (unsigned long long)(sink & 1));
    close(dfd);
    double us[2][3];
    for (int run = 0; run < 3; run++) {
        for (int mode = 0; mode < 2; mode++) {
            imdbs_opts o;
            memset(&o, 0, sizeof o);
            o.disk_headroom = mode ? 1ull << 30 : 0;
            imdbs *s = NULL;
            imdb_db *db = serve(&s, &o);
            CHECK(db);
            imdbc *a = login("admin", "pw-admin");
            CHECK(a);
            imdbc_stmt one = {"SELECT 1", 8, NULL, 0};
            imdb_err e = {0};
            reply r = {0};
            uint64_t t1 = imdb_mono_ns();
            bool good = true;
            for (int w = 0; w < 400 && good; w++) {
                for (int k = 0; k < 50; k++) good = good && imdbc_query(a, &one, 1, &e) == 0;
                for (int k = 0; k < 50 && good; k++) good = read_reply(a, &r) == 0 && !r.nerr;
            }
            us[mode][run] = (double)(imdb_mono_ns() - t1) / 20000.0 / 1000.0;
            SOFT(good);
            imdbc_close(a);
            unserve(db, s);
        }
    }
    for (int mode = 0; mode < 2; mode++)
        fprintf(stderr, "    headroom %s: %.2f %.2f %.2f us a statement\n", mode ? "1 GiB" : "off", us[mode][0], us[mode][1],
                us[mode][2]);
}

/* 2b-3, the COMMIT margin's premise (a commit admitted above the headroom may still meet a full disk): such a commit
 * fails alone through the server and the handle goes on (log_put_tagged: its sectors put back and synced; only a failed
 * put-back or its sync stops the handle). The log's next write refused once with ENOSPC by the fault hook (no file system
 * filled; installed before the server's threads, as fsio.h asks), synced as a production server: a role's autocommit
 * INSERT and then its COMMIT answer an error, and its next statements, a superuser's and the reads run, the failed
 * commits' rows nowhere */
static _Atomic int g_enospc_fd = -1;
static long enospc_write(imdb_io_call *c, void *ctx)
{
    (void)ctx;
    int fd = atomic_load(&g_enospc_fd);
    if (c->op == IMDB_IO_WRITE && fd >= 0 && c->fd == fd && atomic_compare_exchange_strong(&g_enospc_fd, &fd, -1)) {
        errno = ENOSPC;
        return -1;
    }
    return 0;
}
static const imdb_io_hooks g_enospc_hooks = {.before = enospc_write};

static void t_server_disk_enospc(void)
{
    imdb_io_set_hooks(&g_enospc_hooks);
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    g_sync = 1;
    imdbs *s = NULL;
    imdb_db *db = serve(&s, &o);
    imdbc *a = db ? login("admin", "pw-admin") : NULL;
    SOFT(db && a);
    reply r = {0};
    imdbc *p = NULL;
    if (a) {
        SOFT(q1(a, "CREATE TABLE w (id INT64 PRIMARY KEY, v INT64)", &r) == 0 && !r.nerr);
        SOFT(q1(a, "GRANT SELECT, INSERT ON w TO plain", &r) == 0 && !r.nerr);
        p = login("plain", "pw");
        SOFT(p);
    }
    if (p) {
        (void)counts_of(s); /* (the engine thread's last write of logfd seen through the server's lock) */
        int lfd = db->logfd;
        SOFT(lfd >= 0);
        atomic_store(&g_enospc_fd, lfd);
        SOFT(q1(p, "INSERT INTO w VALUES (1, 1)", &r) == 0 && r.nerr == 1);
        if (r.nerr != 1) fprintf(stderr, "    the commit meeting ENOSPC: nerr %d\n", r.nerr);
        SOFT(atomic_load(&g_enospc_fd) == -1); /* (the hook was reached) */
        SOFT(q1(p, "INSERT INTO w VALUES (2, 2)", &r) == 0 && !r.nerr);
        SOFT(q1(a, "INSERT INTO w VALUES (3, 3)", &r) == 0 && !r.nerr);
        SOFT(q1(p, "BEGIN", &r) == 0 && !r.nerr && q1(p, "INSERT INTO w VALUES (4, 4)", &r) == 0 && !r.nerr);
        atomic_store(&g_enospc_fd, lfd);
        SOFT(q1(p, "COMMIT", &r) == 0 && r.nerr == 1);
        SOFT(atomic_load(&g_enospc_fd) == -1);
        SOFT(q1(p, "INSERT INTO w VALUES (5, 5)", &r) == 0 && !r.nerr);
        SOFT(q1(p, "SELECT id FROM w ORDER BY id", &r) == 0 && !strcmp(r.text, "2\n3\n5\n"));
        if (strcmp(r.text, "2\n3\n5\n")) fprintf(stderr, "    after ENOSPC: %s\n", r.text);
        SOFT(!db->failed);
        imdbc_close(p);
    }
    atomic_store(&g_enospc_fd, -1);
    if (a) imdbc_close(a);
    if (db) unserve(db, s);
    imdb_io_set_hooks(NULL);
}

/* the KILL race (found 11-22 by the Java driver's rerun against 2b-3's binaries): a victim's next frame sent after its
 * KILL_DONE and in its socket before its thread reads (imdbs_test_wake_hold: 300 ms between the wake and the read) is
 * never answered: the victim is told why (by a KILL). A PING and a QUERY, held and not (before the fix, the held PING
 * was answered PONG: a session reported ended still answering) */
static void t_server_kill_wake(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    imdbs *s = NULL;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    imdbc *a = login("admin", "pw-admin");
    CHECK(a);
    reply r = {0};
    imdb_err e = {0};
    for (int k = 0; k < 4; k++) { /* 0 a PING held, 1 a QUERY held, 2 a PING, 3 a QUERY */
        imdbc *v = login("admin", "pw-admin");
        CHECK(v);
        uint64_t vid = 0;
        SOFT(list_of(a, &r));
        for (uint32_t i = 0; i < r.nsess && i < 16; i++)
            if (r.sess[i].id > vid) vid = r.sess[i].id; /* (the newest: the victim logged in last) */
        imdbs_test_wake_hold(k < 2 ? 300 : 0);
        SOFT(kill_of(a, IMDBW_KILL_TERMINATE, vid, IMDBW_KILLED));
        r.err[0] = 0;
        bool answered;
        if (k % 2 == 0) answered = imdbc_ping(v, &e) == 0 && read_reply(v, &r) == 0 && r.pong;
        else answered = q1(v, "SELECT 1", &r) == 0 && !r.nerr;
        imdbs_test_wake_hold(0);
        SOFT(!answered && strstr(r.err, "by a KILL"));
        if (answered || !strstr(r.err, "by a KILL"))
            fprintf(stderr, "    case %d: %s, %s\n", k, answered ? "answered" : "not answered", r.err[0] ? r.err : e.msg);
        imdbc_close(v);
    }
    /* mid-read (the advisor's 11-22 reviews: pull reads every frame its socket holds, so a wake's check alone missed a
     * frame read later in the same pull): a PING then a malformed frame (a PING with a body byte) in one write, the PING
     * taken and held by the victim's own thread (imdbs_test_frame_hold: waited for as a fact, never a sleep), the KILL
     * meanwhile, then the release: the PING answered (taken before the KILL); the malformed frame, read after it in the
     * same pull, neither answered nor decoded (decoded, it would be refused as a protocol error); then the KILL's ERROR */
    imdbc *v = login("admin", "pw-admin");
    CHECK(v);
    uint64_t vid = 0;
    SOFT(list_of(a, &r));
    for (uint32_t i = 0; i < r.nsess && i < 16; i++)
        if (r.sess[i].id > vid) vid = r.sess[i].id;
    imdbw_buf pb;
    imdbw_buf_init(&pb);
    imdbw_msg pm = {.type = IMDBW_PING};
    imdbw_msg_put(&pb, &pm, NULL);
    CHECK(!pb.err && pb.len == IMDBW_HEAD);
    uint8_t two[2 * IMDBW_HEAD + 1];
    memcpy(two, pb.p, IMDBW_HEAD);
    memcpy(two + IMDBW_HEAD, pb.p, IMDBW_HEAD);
    two[IMDBW_HEAD] = 2;     /* the second: its length (little-endian) the type and one byte, */
    two[2 * IMDBW_HEAD] = 0; /* which a PING's body refuses */
    imdbw_buf_free(&pb);
    imdbs_test_frame_hold(vid);
    SOFT(imdbc_send_raw(v, two, sizeof two, &e) == 0);
    for (int i = 0; i < 10000 && imdbs_test_frame_held() != vid; i++) usleep(1000);
    SOFT(vid && imdbs_test_frame_held() == vid); /* the victim's thread holds its PING, the malformed frame unread */
    SOFT(kill_of(a, IMDBW_KILL_TERMINATE, vid, IMDBW_KILLED));
    imdbs_test_frame_release();
    SOFT(read_reply(v, &r) == 0 && r.pong); /* the PING: before the KILL */
    r.err[0] = 0;
    bool second = read_reply(v, &r) == 0 && r.pong;
    SOFT(!second && strstr(r.err, "by a KILL"));
    if (second || !strstr(r.err, "by a KILL")) fprintf(stderr, "    mid-read: %s, %s\n", second ? "answered" : "not answered", r.err);
    imdbs_test_frame_hold(0);
    imdbc_close(v);
    /* pull's return at the dropped frame (the advisor's 22:2x review): the same frames, the victim's client closed while
     * its thread holds the PING, so its close is behind them in the socket: back at the loop's top at once, the session
     * ends as the KILL's (END_KILL, the first cause kept); read on, the thread would reach the close first and end it as
     * a client that left (END_LEFT) */
    imdbc *w = login("admin", "pw-admin");
    CHECK(w);
    uint64_t wid = 0;
    SOFT(list_of(a, &r));
    for (uint32_t i = 0; i < r.nsess && i < 16; i++)
        if (r.sess[i].id > wid) wid = r.sess[i].id;
    /* every earlier session's end counted first (ends[] moves at a connection thread's end, after its lingering close,
     * just before live: so live at 2, a and w, means v's END_KILL is in k0, never a late count this case would take) */
    for (int i = 0; i < 1000 && counts_of(s).live != 2; i++) usleep(10000);
    SOFT(counts_of(s).live == 2);
    uint64_t k0 = ends_of(s, IMDBS_END_KILL), l0 = ends_of(s, IMDBS_END_LEFT);
    imdbs_test_frame_hold(wid);
    SOFT(imdbc_send_raw(w, two, sizeof two, &e) == 0);
    for (int i = 0; i < 10000 && imdbs_test_frame_held() != wid; i++) usleep(1000);
    SOFT(wid && imdbs_test_frame_held() == wid);
    SOFT(kill_of(a, IMDBW_KILL_TERMINATE, wid, IMDBW_KILLED));
    imdbc_close(w); /* its client gone: the close behind the frames */
    imdbs_test_frame_release();
    for (int i = 0; i < 1000 && ends_of(s, IMDBS_END_KILL) + ends_of(s, IMDBS_END_LEFT) == k0 + l0; i++) usleep(10000);
    uint64_t k1 = ends_of(s, IMDBS_END_KILL), l1 = ends_of(s, IMDBS_END_LEFT);
    SOFT(k1 == k0 + 1 && l1 == l0);
    if (k1 != k0 + 1 || l1 != l0)
        fprintf(stderr, "    gone mid-read: ended by KILL %llu, LEFT %llu (want 1, 0)\n", (unsigned long long)(k1 - k0),
                (unsigned long long)(l1 - l0));
    imdbs_test_frame_hold(0);
    imdbc_close(a);
    unserve(db, s);
}

/* 2c, logins open: a role that is not a superuser logs in where the database has a memory budget (its bounds are charged
 * against it), and is refused without one on the one path a wrong password takes (an unknown name's, the same verdict),
 * a superuser logging in either way; with a budget, a role's privileges and caps hold it (a write it holds no privilege
 * for refused, its read of what it may read answered) */
static void t_server_logins_budget(void)
{
    for (int budget = 0; budget < 2; budget++) {
        g_nomem = !budget;
        imdbs *s = NULL;
        imdb_db *db = serve(&s, NULL);
        CHECK(db);
        imdbc *a = login("admin", "pw-admin");
        SOFT(a);
        imdbc *p = NULL;
        imdb_err e = {0};
        int rc = imdbc_connect(g_sock, "plain", "pw", 2, &p, &e);
        if (!budget) {
            SOFT(rc == IMDB_ERR_AUTH && !p);
            if (rc != IMDB_ERR_AUTH) fprintf(stderr, "    no budget: plain's login: %d %s\n", rc, e.msg);
        } else {
            SOFT(rc == 0 && p);
            if (rc) fprintf(stderr, "    a budget: plain's login: %d %s\n", rc, e.msg);
            reply r = {0};
            if (a && p) {
                SOFT(q1(a, "CREATE TABLE lb (id INT64 PRIMARY KEY)", &r) == 0 && !r.nerr);
                SOFT(q1(a, "INSERT INTO lb VALUES (1)", &r) == 0 && !r.nerr);
                SOFT(q1(p, "SELECT id FROM lb", &r) == 0 && r.nerr == 1 && strstr(r.err, "permission denied"));
                SOFT(q1(a, "GRANT SELECT ON lb TO plain", &r) == 0 && !r.nerr);
                SOFT(q1(p, "SELECT id FROM lb", &r) == 0 && !r.nerr && !strcmp(r.text, "1\n"));
                SOFT(q1(p, "INSERT INTO lb VALUES (2)", &r) == 0 && r.nerr == 1 && strstr(r.err, "permission denied"));
            }
        }
        imdbc_close(p);
        imdbc_close(a);
        unserve(db, s);
    }
}

/* the server's counters for an operator: SHOW STATS through the server carries server.* after the engine's rows, the
 * counts a known workload fixes exactly (one login, one refused, no KILL, no COPY), every row once (without a headroom the
 * four free-space rows left out, with one shown), each connection end's cause; the --stats export the same rows; a role
 * that is not a superuser refused SHOW STATS (a superuser's statement) */
static int srv_row(const char *text, const char *name, long long *v)
{
    char key[96];
    snprintf(key, sizeof key, "\n%s|", name);
    const char *p = strstr(text, key);
    if (!p) return -1;
    *v = atoll(p + strlen(key));
    return 0;
}

static int srv_rows(const char *text)
{
    int n = 0;
    for (const char *p = text; (p = strstr(p, "\nserver.")); p++) n++;
    return n;
}

static void t_server_stats(void)
{
    for (int headroom = 0; headroom < 2; headroom++) {
        char sp[300];
        snprintf(sp, sizeof sp, "%s/stats", test_tmpdir());
        g_stats = sp;
        imdbs_opts o;
        memset(&o, 0, sizeof o);
        o.disk_headroom = headroom ? 1ull << 20 : 0;
        if (headroom) imdbsp_test_free(IMDBSP_FREE_DATA, 1ll << 40), imdbsp_test_free(IMDBSP_FREE_SPOOL, 1ll << 40);
        imdbs *s = NULL;
        imdb_db *db = serve(&s, &o);
        CHECK(db);
        imdbc *a = login("admin", "pw-admin");
        CHECK(a);
        imdbc *x = NULL;
        imdb_err e = {0};
        SOFT(imdbc_connect(g_sock, "admin", "wrong", 5, &x, &e) == IMDB_ERR_AUTH); /* one refused */
        reply r = {0};
        SOFT(q1(a, "SELECT 1", &r) == 0 && !r.nerr);
        SOFT(q1(a, "SHOW STATS", &r) == 0 && !r.nerr);
        long long v = -1;
        SOFT(srv_row(r.text, "server.logins.ok", &v) == 0 && v == 1);
        SOFT(srv_row(r.text, "server.logins.refused", &v) == 0 && v == 1);
        SOFT(srv_row(r.text, "server.kills.done", &v) == 0 && v == 0);
        SOFT(srv_row(r.text, "server.copy.in", &v) == 0 && v == 0);
        SOFT(srv_row(r.text, "server.connections.ended.refused", &v) == 0);
        SOFT(srv_row(r.text, "server.disk.data_free_bytes", &v) == (headroom ? 0 : -1));
        int nr = srv_rows(r.text);
        SOFT(nr == 49 + (headroom ? 4 : 0) + IMDBS_END_N); /* (53 rows less the four free-space ones, then the ends; N2a: server.pg.portal_bytes; slice 3b: the three TLS logins') */
        if (nr != 49 + (headroom ? 4 : 0) + IMDBS_END_N) fprintf(stderr, "    headroom %d: %d server rows\n", headroom, nr);
        SOFT(srv_row(r.text, "wakeups", &v) < 0 && !strstr(r.text, "server.ticks"));
        /* the export: the same rows, written at most once a second while statements run */
        bool found = false;
        for (int w = 0; w < 300 && !found; w++) {
            SOFT(q1(a, "SELECT 1", &r) == 0);
            FILE *f = fopen(sp, "r");
            char buf[16384];
            size_t n = f ? fread(buf, 1, sizeof buf - 1, f) : 0;
            if (f) fclose(f);
            buf[n] = 0;
            found = strstr(buf, "\nserver.logins.ok 1\n") && strstr(buf, "\nserver.connections.ended.unauth ");
            if (!found) usleep(20000);
        }
        SOFT(found);
        /* a role's SHOW STATS: a superuser's statement */
        imdbc *p = login("plain", "pw");
        SOFT(p && q1(p, "SHOW STATS", &r) == 0 && r.nerr == 1 && strstr(r.err, "permission denied"));
        imdbc_close(p);
        imdbc_close(a);
        unserve(db, s);
        imdbsp_test_free(IMDBSP_FREE_DATA, -1), imdbsp_test_free(IMDBSP_FREE_SPOOL, -1);
    }
}
/* 2b-2b: state recorded before the reply that announces it, held to it by a pause at every point where a client may
 * already know (imdbs_test_reply_hold, 20 ms: after a verdict's write, around a READY's flush, after a push): a login
 * listed as soon as its verdict is read, a BEGIN's session IN_TXN and a query's request counted as soon as its READY is.
 * (Found by matrix mainm39's slowest modes: a listing missed a login, showed a finished request running, and a wait on
 * the count ended on the request before) */
static void t_server_state_order(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    imdbs *s = NULL;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    imdbc *a = login("admin", "pw-admin");
    CHECK(a);
    imdbs_test_reply_hold(20000);
    for (int k = 0; k < 3; k++) {
        imdbc *w = login("plain", "pw");
        CHECK(w);
        SOFT(counts_of(s).logins == (uint64_t)(k + 2)); /* counted as soon as its verdict is read (the admin's, then these) */
        reply r = {0};
        uint64_t id = 0;
        SOFT(list_of(a, &r));
        for (uint32_t i = 0; i < r.nsess && i < 16; i++)
            if (!strcmp(r.sname[i], "plain")) id = r.sess[i].id;
        SOFT(id != 0); /* listed as soon as its verdict is read */
        SOFT(q1(w, "BEGIN", &r) == 0 && !r.nerr);
        SOFT(counts_of(s).requests == (uint64_t)(3 * k + 1)); /* (absolute: the admin's SESSIONS are no requests) */
        int at = -1;
        SOFT(list_of(a, &r) && (at = sess_at(&r, id)) >= 0 && r.sess[at].state == IMDBW_SS_IN_TXN);
        if (at < 0 || r.sess[at].state != IMDBW_SS_IN_TXN) fprintf(stderr, "    round %d: after BEGIN, state %d\n", k, at >= 0 ? (int)r.sess[at].state : -1);
        SOFT(q1(w, "SELECT 1", &r) == 0 && !strcmp(r.text, "1\n"));
        SOFT(counts_of(s).requests == (uint64_t)(3 * k + 2)); /* counted as soon as its READY is read */
        SOFT(q1(w, "ROLLBACK", &r) == 0 && !r.nerr);
        SOFT(counts_of(s).requests == (uint64_t)(3 * k + 3));
        imdbc_close(w);
    }
    imdbs_test_reply_hold(0);
    imdbc_close(a);
    unserve(db, s);
}

/* 2b-2b: a connection's reply spools at most SPOOL_FILES (4) at once, each a descriptor: six COPY TOs pipelined unread
 * (each about 1.4 MB in its ring; the server's send buffer 4 KiB, so the kernel holds none of them) leave four rings
 * and the fifth waiting, never a fifth file; read, every export whole and in order, every credit back */
static void t_server_spool_files(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.test_sndbuf = 4096;
    imdbs *s = NULL;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    imdbc *a = login("admin", "pw-admin");
    CHECK(a);
    load_rows(a, 400);
    imdbc *c = login("admin", "pw-admin");
    CHECK(c);
    reply r = {0};
    imdb_err e = {0};
    static const char cts[] = "COPY big2 TO STDOUT";
    imdbc_stmt ct = {cts, sizeof cts - 1, NULL, 0};
    imdbs_counts c0 = counts_of(s);
    for (int k = 0; k < 6; k++) SOFT(imdbc_query(c, &ct, 1, &e) == 0);
    for (int w = 0; w < 2000 && counts_of(s).requests < c0.requests + 4; w++) usleep(10000);
    usleep(300000); /* the fifth would have run by now */
    imdbs_counts c1 = counts_of(s);
    SOFT(c1.requests == c0.requests + 4 && c1.copy_out == c0.copy_out + 4 && c1.files_peak == 4);
    if (c1.requests != c0.requests + 4 || c1.files_peak != 4)
        fprintf(stderr, "    six COPY TOs unread: %llu ran, %llu spools at most\n", (unsigned long long)(c1.requests - c0.requests),
                (unsigned long long)c1.files_peak);
    SOFT(q1(a, "SELECT COUNT(*) FROM big", &r) == 0 && !strcmp(r.text, "400\n")); /* another connection runs meanwhile */
    for (int k = 0; k < 6; k++) {
        SOFT(read_reply(c, &r) == 0 && !r.nerr && r.ndone == 1 && r.count == 160000 && r.nout > (1u << 20));
        if (r.nerr || r.count != 160000) fprintf(stderr, "    export %d: %u errors, count %llu: %s\n", k, r.nerr, (unsigned long long)r.count, r.err);
    }
    SOFT(counts_of(s).files_peak == 4);
    SOFT(spools_empty(s));
    imdbc_close(c);
    imdbc_close(a);
    unserve(db, s);
}

typedef struct churner {
    atomic_bool stop;
    atomic_uint opened;
} churner;

/* refused logins opened as fast as the slots allow, each held open 1.5 s (past its server's 1 s linger) */
static void *churn_main(void *arg)
{
    churner *ch = arg;
    imdbc *held[8] = {0};
    uint64_t at[8] = {0};
    while (!atomic_load(&ch->stop)) {
        uint64_t now = imdb_mono_ns();
        int slot = -1;
        for (int i = 0; i < 8; i++) {
            if (held[i] && now - at[i] > 1500000000u) imdbc_close(held[i]), held[i] = NULL;
            if (!held[i] && slot < 0) slot = i;
        }
        if (slot < 0) {
            usleep(1000);
            continue;
        }
        imdbc *c = held_login("plain", "pw");
        if (c) held[slot] = c, at[slot] = now, atomic_fetch_add(&ch->opened, 1);
        else usleep(1000);
    }
    for (int i = 0; i < 8; i++) imdbc_close(held[i]);
    return NULL;
}

/* 2b-2b: a refused login lingers out of the slots: three threads opening a capped role's logins without pause (each
 * answered, refused, then held open past its linger) never keep a superuser out: logins every 50 ms for 3 s each get in
 * at once. (Before, each lingering refusal held its slot, and the churn kept every slot full.) At most 64 linger */
static void t_server_refused_churn(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.role_conns = 1;
    o.max_conns = 8;
    o.su_reserve = 1;
    imdbs *s = NULL;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    imdbc *a = login("admin", "pw-admin"), *p1 = login("plain", "pw");
    CHECK(a && p1);
    churner ch;
    atomic_init(&ch.stop, false);
    atomic_init(&ch.opened, 0);
    pthread_t th[3];
    for (int i = 0; i < 3; i++) CHECK(pthread_create(&th[i], NULL, churn_main, &ch) == 0);
    usleep(500000);
    int in = 0, tries = 0;
    uint64_t worst = 0;
    for (uint64_t t0 = imdb_mono_ns(); imdb_mono_ns() - t0 < 3000000000u; tries++) {
        uint64_t t1 = imdb_mono_ns();
        imdbc *k = login("admin", "pw-admin");
        uint64_t ms = (imdb_mono_ns() - t1) / 1000000u;
        if (ms > worst) worst = ms;
        if (k) in++, imdbc_close(k);
        usleep(50000);
    }
    atomic_store(&ch.stop, true);
    for (int i = 0; i < 3; i++) pthread_join(th[i], NULL);
    imdbs_counts n = counts_of(s);
    SOFT(in == tries && atomic_load(&ch.opened) > 20 && n.linger_refused > 20 && n.lingering <= 64);
    if (in != tries || n.linger_refused <= 20)
        fprintf(stderr, "    superuser logins %d of %d (slowest %llu ms); refused logins opened %u, lingered %llu, skipped %llu\n", in,
                tries, (unsigned long long)worst, atomic_load(&ch.opened), (unsigned long long)n.linger_refused,
                (unsigned long long)n.linger_skipped);
    reply r = {0};
    SOFT(q1(p1, "SELECT 1", &r) == 0 && !strcmp(r.text, "1\n")); /* the role's own connection unharmed */
    imdbc_close(p1);
    imdbc_close(a);
    unserve(db, s);
}

/* 2b-2b: a role's COPY TO through a result's path, its output slowed (imdbs_test_copy_hold: 20 ms a write, the export
 * about half a second), ended part way: its client gone (the engine answers another at once, nothing held); its CANCEL
 * and a superuser's KILL (cancel) (ERROR 15 after a prefix, no DONE, the session going on); the stop (within 5 s, every
 * spool freed). Every credit back after each */
static void t_server_copy_role_paths(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.conn_cap = 128u << 10;
    o.test_sndbuf = 4096;
    imdbs *s = NULL;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    imdbc *a = login("admin", "pw-admin");
    CHECK(a);
    load_rows(a, 400);
    reply r = {0};
    imdb_err e = {0};
    SOFT(q1(a, "GRANT SELECT ON big2 TO plain", &r) == 0 && !r.nerr);
    static const char cts[] = "COPY big2 TO STDOUT";
    imdbc_stmt ct = {cts, sizeof cts - 1, NULL, 0};
    imdbs_test_copy_hold(50); /* (the export about a second) */
    /* its client gone: its statement ends at its next write (one hold), never running the export out */
    imdbc *p = login("plain", "pw");
    CHECK(p);
    imdbs_counts c0 = counts_of(s);
    uint64_t before = started_now(s);
    SOFT(imdbc_query(p, &ct, 1, &e) == 0);
    wait_started(s, before);
    usleep(150000);
    imdbc_close(p);
    uint64_t t0 = imdb_mono_ns();
    SOFT(requests_past(s, c0.requests));
    uint64_t end_ms = (imdb_mono_ns() - t0) / 1000000u;
    SOFT(end_ms < 500);
    if (end_ms >= 500) fprintf(stderr, "    a gone reader's export ended %llu ms after its close\n", (unsigned long long)end_ms);
    SOFT(q1(a, "SELECT COUNT(*) FROM big", &r) == 0 && !strcmp(r.text, "400\n"));
    imdbs_test_copy_hold(20);
    SOFT(counts_of(s).copy_out_res == c0.copy_out_res + 1 && counts_of(s).copy_out == c0.copy_out);
    SOFT(spools_empty(s));
    /* its CANCEL, then a superuser's KILL */
    p = login("plain", "pw");
    CHECK(p);
    uint64_t sid = 0;
    SOFT(list_of(a, &r));
    for (uint32_t i = 0; i < r.nsess && i < 16; i++)
        if (!strcmp(r.sname[i], "plain")) sid = r.sess[i].id;
    SOFT(sid != 0);
    for (int k = 0; k < 2; k++) {
        uint64_t sp0 = counts_of(s).res_spilled;
        before = started_now(s);
        SOFT(imdbc_query(p, &ct, 1, &e) == 0);
        wait_started(s, before);
        usleep(k ? 300000 : 150000); /* the KILL's: its reader not reading, so its frames spill first */
        if (k) {
            SOFT(counts_of(s).res_spilled == sp0 + 1); /* spilled, then cancelled: its ERROR after the spool, which ends */
            SOFT(kill_of(a, 1, sid, 0));
        } else {
            imdbc_cancel(p);
        }
        SOFT(read_reply(p, &r) == 0 && r.nerr == 1 && r.err_code == (uint32_t)-IMDB_ERR_CANCELLED && !r.ndone && r.nout > 0);
        if (r.err_code != (uint32_t)-IMDB_ERR_CANCELLED) fprintf(stderr, "    %s part way: %u errors, code %u: %s\n", k ? "KILL" : "CANCEL", r.nerr, r.err_code, r.err);
        SOFT(spools_empty(s)); /* before the next statement: the spool ended with its ERROR (never left to the next result's end) */
        SOFT(q1(p, "SELECT COUNT(*) FROM big2", &r) == 0 && !strcmp(r.text, "160000\n")); /* the session goes on */
    }
    /* the stop */
    before = started_now(s);
    SOFT(imdbc_query(p, &ct, 1, &e) == 0);
    wait_started(s, before);
    usleep(100000);
    imdbc_close(a);
    t0 = imdb_mono_ns();
    SOFT(imdbs_stop(s, &e) == 0);
    SOFT((imdb_mono_ns() - t0) / 1000000u < 5000);
    SOFT(imdbsp_live() == 0);
    imdbs_test_copy_hold(0);
    imdbc_close(p);
    imdb_close(db);
    SOFT(imdbw_live_blocks() == g_blocks);
}

/* 2b-2a (the advisor's 16:19 review): every spool call failed in turn (imdbsp_fail_at: an open, a write, a read). A read
 * ends whole, or in one ERROR with no DONE (the frames before it whole), or with its connection closed and no DONE (its
 * spool unreadable: never a stream cut short and then a DONE); a write's RETURNING arrives whole with its commit, or (a
 * read of its spool failing) its connection closes, never an ERROR for what committed; the open and the first write
 * failing, a write's reply falls back to memory, whole. Every credit back after each */
static void t_server_res_spool_faults(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.conn_cap = 256u << 10;
    imdbs *s = NULL;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    imdbc *a = login("admin", "pw-admin");
    CHECK(a);
    load_rows(a, 400);
    reply r = {0};
    imdb_err e = {0};
    for (int k = 1; k <= 8; k++) {
        for (int wr = 0; wr < 2; wr++) {
            char q[160];
            if (wr) {
                snprintf(q, sizeof q, "CREATE TABLE w%d_%d (id INT64 PRIMARY KEY, v INT64)", k, wr);
                SOFT(q1(a, q, &r) == 0 && !r.nerr);
                snprintf(q, sizeof q, "INSERT INTO w%d_%d SELECT id, v FROM big2 RETURNING id, v", k, wr);
            } else {
                snprintf(q, sizeof q, "SELECT * FROM big2");
            }
            imdbc *c = login("admin", "pw-admin");
            SOFT(c != NULL);
            if (!c) continue;
            imdbc_stmt st = {q, strlen(q), NULL, 0};
            imdbs_counts c0 = counts_of(s);
            imdbsp_fail_at(k);
            SOFT(imdbc_query(c, &st, 1, &e) == 0);
            SOFT(requests_past(s, c0.requests));
            reply x = {0};
            int rc = read_reply(c, &x);
            imdbsp_fail_at(0);
            bool whole = !rc && x.ndone == 1 && x.nrows == 160000 && !x.nerr;
            bool one_error = !rc && x.nerr == 1 && x.ndone == 0;
            bool closed = rc && x.ndone == 0 && !x.nerr;
            bool ok = wr ? (whole || (k > 2 && closed)) : (whole || one_error || closed);
            SOFT(ok);
            if (!ok) fprintf(stderr, "    fail at %d, %s: rc %d, %u rows, %u done, %u errors: %s\n", k, wr ? "write" : "read", rc,
                             x.nrows, x.ndone, x.nerr, x.err);
            if (wr) {
                snprintf(q, sizeof q, "SELECT COUNT(*) FROM w%d_%d", k, wr);
                SOFT(q1(a, q, &r) == 0 && !strcmp(r.text, "160000\n")); /* the write committed whatever its reply met */
            }
            imdbc_close(c);
            SOFT(spools_empty(s));
        }
    }
    imdbc_close(a);
    unserve(db, s);
}

/* a batch's earlier statements kept when a later one is refused mid-result: one request of SELECT 1 then a result past
 * the room and the spools, sent while an earlier reply is unread in the server (a small socket buffer: the first
 * statement's frames are then still the engine's when the second is refused): the reply is statement 0's DONE, then
 * the ERROR at index 1 */
static void t_server_res_batch_refused(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.test_sndbuf = 4096; /* the kernel holds a few KiB of a reply: the rest of the first stays the server's, unsent */
    o.conn_cap = 64u << 10;
    o.copy_spool = 64u << 10;
    imdbs *s = NULL;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    imdbc *a = login("admin", "pw-admin");
    CHECK(a);
    load_rows(a, 400);
    reply r = {0};
    imdb_err e = {0};
    /* about 40 KB: past the few KiB the kernel holds, under the connection's 64 KiB (the next request starts), and the next
     * statement's first chunk beside it past the room: it spills, finds the spools full and is refused at that chunk */
    imdbc_stmt first = {"SELECT * FROM big2 LIMIT 2000", 29, NULL, 0};
    imdbc_stmt two[2] = {{"SELECT 1", 8, NULL, 0}, {"SELECT * FROM big2", 18, NULL, 0}};
    imdbs_counts c0 = counts_of(s);
    SOFT(imdbc_query(a, &first, 1, &e) == 0 && imdbc_query(a, two, 2, &e) == 0);
    for (int w = 0; w < 2000 && counts_of(s).requests < c0.requests + 2; w++) usleep(10000);
    SOFT(read_reply(a, &r) == 0 && r.nrows == 2000 && r.ndone == 1);
    SOFT(read_reply(a, &r) == 0 && r.ndone == 1 && !strncmp(r.text, "1\n", 2) && r.nerr == 1 && r.err_index == 1 &&
         r.err_code == (uint32_t)-IMDB_ERR_LIMIT);
    if (r.ndone != 1 || r.err_index != 1) fprintf(stderr, "    the batch: %u done, %u errors at %u: %s\n", r.ndone, r.nerr, r.err_index, r.err);
    SOFT(spools_empty(s));
    imdbc_close(a);
    unserve(db, s);
}

/* 2b-2a (the advisor's 17:19 review): the two other bounds of mem_room, each alone binding. The server's budget (1 MiB)
 * with a connection's room of 64 MiB: a 3 MB result spills and the replies in memory stay within the budget and a chunk
 * before its client reads. A role's reply share (1 MiB) with the room and the budget large: a role's result spills */
static void t_server_res_mem_bounds(void)
{
    for (int k = 0; k < 2; k++) {
        imdbs_opts o;
        memset(&o, 0, sizeof o);
        o.conn_cap = 64u << 20;
        o.reply_budget = k ? (512u << 20) : (1u << 20);
        o.role_reply_bytes = k ? (1u << 20) : 0;
        imdbs *s = NULL;
        imdb_db *db = serve(&s, &o);
        CHECK(db);
        imdbc *a = login("admin", "pw-admin");
        CHECK(a);
        load_rows(a, 400);
        reply r = {0};
        SOFT(q1(a, "GRANT SELECT ON big2 TO plain", &r) == 0 && !r.nerr);
        imdbc *c = k ? login("plain", "pw") : login("admin", "pw-admin");
        CHECK(c);
        imdb_err e = {0};
        imdbs_counts c0 = counts_of(s);
        SOFT(imdbc_query(c, &k_all, 1, &e) == 0);
        SOFT(requests_past(s, c0.requests));
        imdbs_counts c1 = counts_of(s);
        SOFT(c1.res_spilled == c0.res_spilled + 1);
        SOFT(c1.pend_peak <= (1u << 20) + (192u << 10)); /* the bound and a chunk or two (the floor's): never the 3 MB */
        if (c1.res_spilled != c0.res_spilled + 1 || c1.pend_peak > (1u << 20) + (192u << 10))
            fprintf(stderr, "    %s: spilled %llu, peak %llu\n", k ? "the role's share" : "the budget",
                    (unsigned long long)(c1.res_spilled - c0.res_spilled), (unsigned long long)c1.pend_peak);
        SOFT(read_reply(c, &r) == 0 && r.nrows == 160000 && !r.nerr);
        SOFT(spools_empty(s));
        imdbc_close(c);
        imdbc_close(a);
        unserve(db, s);
    }
}
OVER_TCP(t_server_res_spill)

/* group commit (docs/txn-design.md §6), the server's half: four clients' deferred commits and a read pipelined behind
 * one of them answer nothing while their group's sync is held (imdb_test_group_hold), then all at once, each commit
 * durable (the watermark, read after the stop, names the last), the read seeing them, the replies counted as held and
 * the group's sync reported; a failed group sync: the held DONE never sent, the ERROR in its place, then the session's
 * end, the handle stopped (the fault hook installed before the server's threads start, armed by its flag). The engine's
 * fields are read only after the stop (the engine thread writes them) */
static void t_server_group_commit(void)
{
    static const imdb_io_hooks h = {fail_sync, NULL, NULL};
    atomic_store(&g_fail_sync, false);
    imdb_io_set_hooks(&h);
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.group_commit = true;
    g_sync = 1;
    imdbs *s = NULL;
    imdb_db *db = serve(&s, &o);
    if (!db) imdb_io_set_hooks(NULL);
    CHECK(db);
    imdbc *a = login("admin", "pw-admin");
    CHECK(a);
    reply r = {0};
    SOFT(q1(a, "CREATE TABLE gt (id INT64 PRIMARY KEY, v INT64)", &r) == 0 && !r.nerr);
    imdbc *c[4];
    for (int i = 0; i < 4; i++) {
        c[i] = login("admin", "pw-admin");
        CHECK(c[i]);
    }
    imdbs_counts c0, c1;
    imdbs_counts_get(s, &c0);
    imdb_test_group_hold(600);
    uint64_t t0 = imdb_mono_ns();
    imdb_err e = {0};
    for (int i = 0; i < 4; i++) {
        char sql[80];
        snprintf(sql, sizeof sql, "INSERT INTO gt VALUES (%d, %d)", i + 1, i);
        imdbc_stmt st = {sql, strlen(sql), NULL, 0};
        SOFT(imdbc_query(c[i], &st, 1, &e) == 0);
    }
    imdbc_stmt sel = {"SELECT COUNT(*) FROM gt", 23, NULL, 0};
    SOFT(imdbc_query(c[0], &sel, 1, &e) == 0); /* pipelined behind its commit: a read after a deferred commit */
    uint64_t last = 0;
    for (int i = 0; i < 4; i++) {
        SOFT(read_reply(c[i], &r) == 0 && r.ndone == 1 && !r.nerr && r.has_write);
        if (r.write_commit > last) last = r.write_commit;
    }
    SOFT(imdb_mono_ns() - t0 >= 500000000u); /* (they waited for the held sync) */
    SOFT(read_reply(c[0], &r) == 0 && !r.nerr && r.nrows == 1 && atoi(r.text) >= 1);
    imdbs_counts_get(s, &c1);
    SOFT(c1.group_held >= c0.group_held + 4 && c1.group_syncs > c0.group_syncs && c1.group_failed == c0.group_failed);
    if (c1.group_held < c0.group_held + 4)
        fprintf(stderr, "    held %llu replies (want 4 or more)\n", (unsigned long long)(c1.group_held - c0.group_held));
    /* a failed group sync: c[1]'s DONE is held, then dropped: the ERROR alone reaches it, then the session's end */
    atomic_store(&g_fail_sync, true);
    SOFT(q1(c[1], "INSERT INTO gt VALUES (100, 1)", &r) != 0 || r.nerr);
    SOFT(r.ndone == 0 && strstr(r.err, "could not be made durable"));
    if (!strstr(r.err, "could not be made durable")) fprintf(stderr, "    failed group: ndone %u, %s\n", r.ndone, r.err);
    atomic_store(&g_fail_sync, false);
    imdbs_counts_get(s, &c1);
    SOFT(c1.group_failed == c0.group_failed + 1);
    for (int i = 0; i < 4; i++) imdbc_close(c[i]);
    imdbc_close(a);
    SOFT(imdbs_stop(s, &e) != 0); /* (the stop reports the stopped handle) */
    SOFT(db->failed && db->dur.strict && db->dur.seq >= last); /* (the engine thread gone: its fields read now) */
    imdb_close(db);
    SOFT(imdbw_live_blocks() == g_blocks);
    imdb_io_set_hooks(NULL);
}

/* group commit: a write whose RETURNING spills (its reply past the connection's room) holds every frame of it, the
 * spooled rows and its DONE, until its group is durable: put_result encodes a reply only after the statement's commit,
 * so the spool's marker takes a hold covering it (the advisor's 14:18 review); the group kept pending until another
 * session's synced commit (imdbs_test_no_idle_sync) */
static void t_server_group_spill(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.conn_cap = 256u << 10;
    o.group_commit = true;
    g_sync = 1;
    imdbs *s = NULL;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    imdbc *a = login("admin", "pw-admin"), *b = login("admin", "pw-admin");
    CHECK(a && b);
    load_rows(a, 400);
    reply r = {0};
    SOFT(q1(a, "CREATE TABLE w (id INT64 PRIMARY KEY, v INT64)", &r) == 0 && !r.nerr);
    imdbs_counts c0 = counts_of(s);
    imdbs_test_no_idle_sync(true);
    imdb_err e = {0};
    /* 24,000 rows: past the connection's room (it spills), under the group's 4 MiB (a larger commit syncs at once) */
    const char *iq = "INSERT INTO w SELECT id, v FROM big2 WHERE id < 60000 RETURNING id, v";
    imdbc_stmt ins = {iq, strlen(iq), NULL, 0};
    SOFT(imdbc_query(a, &ins, 1, &e) == 0);
    SOFT(requests_past(s, c0.requests)); /* the statement ran and its reply was made */
    imdbs_counts c1 = counts_of(s);
    SOFT(c1.res_spilled > c0.res_spilled && c1.group_held > c0.group_held); /* spilled, and held */
    struct pollfd pf = {imdbc_fd(a), POLLIN, 0};
    SOFT(poll(&pf, 1, 300) == 0); /* not a byte of it while its group is pending */
    SOFT(q1(b, "CREATE TABLE w2 (id INT64 PRIMARY KEY)", &r) == 0 && !r.nerr); /* a synced commit: the group durable */
    imdbs_test_no_idle_sync(false);
    SOFT(read_reply(a, &r) == 0 && !r.nerr && r.nrows == 24000 && r.ndone == 1 && r.has_write);
    imdbc_close(a);
    imdbc_close(b);
    unserve(db, s);
}

/* each sync point the server half relies on, with the idle sync off (imdbs_test_no_idle_sync) and the age bound past
 * reach (imdb_test_group_age), so the point alone can release a held reply (the advisor's 15:1x review): a statement
 * of a non-neutral kind that commits nothing (SHOW TABLES) syncs at its start; a superuser's COPY TO past its ring syncs
 * before it waits for room (else its held ring never drains and --copy-wait refuses it); the stop syncs before it ends
 * the sessions (a held DONE read after imdbs_stop_begin) */
static void t_server_group_points(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.group_commit = true;
    o.copy_ring = 64u << 10;
    o.copy_wait_ms = 3000;
    g_sync = 1;
    imdbs *s = NULL;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    imdbc *a = login("admin", "pw-admin"), *b = login("admin", "pw-admin");
    CHECK(a && b);
    load_rows(a, 400);
    reply r = {0};
    SOFT(q1(a, "CREATE TABLE gp (id INT64 PRIMARY KEY)", &r) == 0 && !r.nerr);
    imdbs_test_no_idle_sync(true);
    imdb_test_group_age(60ull * 1000000u);
    imdb_err e = {0};
    imdbs_counts c0, c1;
    /* 1. a statement's start: SHOW TABLES, no commit of its own, releases a held DONE */
    imdbs_counts_get(s, &c0);
    imdbc_stmt i1 = {"INSERT INTO gp VALUES (1)", 25, NULL, 0};
    SOFT(imdbc_query(a, &i1, 1, &e) == 0);
    for (int i = 0; i < 5000; i++) {
        imdbs_counts_get(s, &c1);
        if (c1.group_held > c0.group_held) break;
        usleep(1000);
    }
    struct pollfd pf = {imdbc_fd(a), POLLIN, 0};
    SOFT(poll(&pf, 1, 300) == 0); /* held */
    SOFT(q1(b, "SHOW TABLES", &r) == 0 && !r.nerr);
    SOFT(poll(&pf, 1, 5000) == 1); /* released by SHOW TABLES' start */
    SOFT(read_reply(a, &r) == 0 && r.ndone == 1 && !r.nerr && r.has_write);
    /* 2. COPY TO past its ring, pipelined behind a deferred commit: the group synced before the wait for room */
    imdbc_stmt b2[2] = {{"INSERT INTO gp VALUES (2)", 25, NULL, 0}, {"COPY big2 TO STDOUT", 19, NULL, 0}};
    SOFT(imdbc_query(a, b2, 2, &e) == 0);
    SOFT(read_reply(a, &r) == 0 && r.ndone == 2 && !r.nerr && r.count == 160000);
    if (r.nerr || r.count != 160000) fprintf(stderr, "    group points, COPY TO: %llu rows, %s\n", (unsigned long long)r.count, r.err);
    /* 4. a PING behind a held DONE: its PONG goes ahead (it depends on no data: an operator's PING answered during a
     * disk's stall, the advisor's 16:46 review), the DONE once the group is durable */
    imdbs_counts_get(s, &c0);
    imdbc_stmt i4 = {"INSERT INTO gp VALUES (4)", 25, NULL, 0};
    SOFT(imdbc_query(a, &i4, 1, &e) == 0);
    for (int i = 0; i < 5000; i++) {
        imdbs_counts_get(s, &c1);
        if (c1.group_held > c0.group_held) break;
        usleep(1000);
    }
    SOFT(imdbc_ping(a, &e) == 0);
    SOFT(read_reply(a, &r) == 0 && r.pong && r.ndone == 0); /* the PONG first, the DONE still held */
    SOFT(q1(b, "SHOW TABLES", &r) == 0 && !r.nerr); /* its start syncs the group */
    SOFT(read_reply(a, &r) == 0 && r.ndone == 1 && !r.nerr && r.has_write);
    /* 3. the stop: a held DONE sent before the session ends */
    imdbs_counts_get(s, &c0);
    imdbc_stmt i3 = {"INSERT INTO gp VALUES (3)", 25, NULL, 0};
    SOFT(imdbc_query(a, &i3, 1, &e) == 0);
    for (int i = 0; i < 5000; i++) {
        imdbs_counts_get(s, &c1);
        if (c1.group_held > c0.group_held) break;
        usleep(1000);
    }
    imdbs_stop_begin(s);
    SOFT(read_reply(a, &r) == 0 && r.ndone == 1 && !r.nerr && r.has_write);
    imdbs_test_no_idle_sync(false);
    imdb_test_group_age(0);
    imdbc_close(a);
    imdbc_close(b);
    unserve(db, s);
}

/* a session KILLed (terminate) while its DONE is held behind its group: it still receives the DONE and its READY once
 * the group is durable, then the KILL's ERROR, never a close on held replies (the advisor's 13:46 review); the group
 * kept pending through the close (imdbs_test_no_idle_sync), the hold waited for as a fact (the held count) */
static void t_server_group_kill(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.group_commit = true;
    g_sync = 1;
    imdbs *s = NULL;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    imdbc *a = login("admin", "pw-admin");
    CHECK(a);
    reply r = {0};
    SOFT(q1(a, "CREATE TABLE gk (id INT64 PRIMARY KEY)", &r) == 0 && !r.nerr);
    imdbc *v = login("admin", "pw-admin");
    CHECK(v);
    uint64_t vid = 0;
    SOFT(list_of(a, &r));
    for (uint32_t i = 0; i < r.nsess && i < 16; i++)
        if (r.sess[i].id > vid) vid = r.sess[i].id;
    imdbs_counts c0, c1;
    imdbs_counts_get(s, &c0);
    imdbs_test_no_idle_sync(true); /* the group stays pending through the session's close: the window the rule guards */
    imdb_err e = {0};
    imdbc_stmt st = {"INSERT INTO gk VALUES (1)", 25, NULL, 0};
    SOFT(imdbc_query(v, &st, 1, &e) == 0);
    for (int i = 0; i < 5000; i++) { /* its DONE and READY held (the engine inside the held sync) */
        imdbs_counts_get(s, &c1);
        if (c1.group_held >= c0.group_held + 1) break;
        usleep(1000);
    }
    SOFT(c1.group_held >= c0.group_held + 1); /* (its DONE and READY: one outbuf) */
    SOFT(kill_of(a, IMDBW_KILL_TERMINATE, vid, IMDBW_KILLED));
    usleep(1500000); /* (the engine ran its close: a thread that closed on held replies would have closed by now; past a
                      * KILL's 1 KiB-a-second clock, 1 s, which must not close it either: nothing may be sent) */
    SOFT(q1(a, "CREATE TABLE gk2 (id INT64 PRIMARY KEY)", &r) == 0 && !r.nerr); /* a synced commit: the group durable */
    imdbs_test_no_idle_sync(false);
    SOFT(read_reply(v, &r) == 0 && r.ndone == 1 && !r.nerr && r.has_write); /* the held DONE, delivered */
    r.err[0] = 0;
    SOFT(read_reply(v, &r) != 0 && strstr(r.err, "by a KILL")); /* then the KILL's ERROR and the end */
    if (!strstr(r.err, "by a KILL")) fprintf(stderr, "    group kill: %s\n", r.err);
    imdbc_close(v);
    imdbc_close(a);
    unserve(db, s);
}

/* the latency hole (the advisor's 12:46 review): a commit whose request goes on into a long scan answers within the
 * age bound, not at the scan's end: the engine syncs a group older than IMDB_GROUP_AGE_US at xcheck (every TICK_ROWS
 * rows), and the hook wakes the connection mid-statement. One request, [INSERT, the scan]: no idle point between them */
static void t_server_group_scan(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.group_commit = true;
    g_sync = 1;
    imdbs *s = NULL;
    imdb_db *db = serve(&s, &o);
    CHECK(db);
    imdbc *a = login("admin", "pw-admin");
    CHECK(a);
    load_rows(a, 400);
    reply r = {0};
    SOFT(q1(a, "CREATE TABLE gs (id INT64 PRIMARY KEY)", &r) == 0 && !r.nerr);
    imdbc_set_timeout(a, 120000); /* (the scan runs ~1.5 s, ten times that under TSan: past login's 20 s) */
    const char *ins = "INSERT INTO gs VALUES (1)";
    const char *scan = "SELECT COUNT(*) FROM big2 AS a, big AS b WHERE b.id < 100 AND a.v + b.v = -1"; /* 16 million, none */
    imdbc_stmt st[2] = {{ins, strlen(ins), NULL, 0}, {scan, strlen(scan), NULL, 0}};
    imdb_err e = {0};
    uint64_t t0 = imdb_mono_ns(), t_ins = 0, t_end = 0;
    SOFT(imdbc_query(a, st, 2, &e) == 0);
    for (;;) {
        imdbw_msg m;
        if (imdbc_next(a, &m, &e)) break;
        if (m.type == IMDBW_ERROR) {
            fprintf(stderr, "    group scan: an ERROR\n");
            SOFT(0);
        }
        if (m.type == IMDBW_DONE && !t_ins) t_ins = imdb_mono_ns();
        else if (m.type == IMDBW_DONE) t_end = imdb_mono_ns();
        if (m.type == IMDBW_READY) break;
    }
    SOFT(t_ins && t_end && t_ins <= t_end);
    uint64_t ins_ms = (t_ins - t0) / 1000000u, scan_ms = (t_end - t0) / 1000000u;
    if (scan_ms < 200) {
        fprintf(stderr, "    group scan: the scan ran %llu ms, too short to show the bound\n", (unsigned long long)scan_ms);
    } else {
        SOFT(ins_ms * 4 < scan_ms); /* the commit's DONE long before the scan's end */
        if (ins_ms * 4 >= scan_ms)
            fprintf(stderr, "    group scan: the commit answered at %llu ms, the scan at %llu ms\n",
                    (unsigned long long)ins_ms, (unsigned long long)scan_ms);
    }
    imdbc_close(a);
    unserve(db, s);
}


/* ---- N2a slice 1: PostgreSQL's protocol 3.0 through the server (pg-slice1.md): a v3 client of the tests' own, as
 * libpq speaks it (the oracle's libpq and psql hold the same to PostgreSQL's), strict on what it reads ---- */
static char g_pgsock[220];
typedef struct pgc {
    int fd;
    uint32_t pid, key;
    char su[8]; /* the is_superuser ParameterStatus's value */
    int nps; /* slice 3a: every ParameterStatus, name and value (t_server_pg_ro: SHOW gives each back) */
    char psn[24][40], psv[24][64];
} pgc;

/* slice 2b: DataRow values in hex and RowDescription's format codes in the log */
static bool g_pg_hex;
static bool g_pg_dlog; /* integ I2: a CopyData logged with its bytes, d[...] (off: a bare d, as every test before it) */
/* the 11-24 review: called between the server's first SCRAM message and the client's proof (a role changed there) */
static void (*g_pg_mid)(void *);
static void *g_pg_mid_arg;

/* slice 3b: a v3 TCP connection's TLS session by its descriptor (a descriptor number reused by a socketpair, AF_UNIX,
 * never takes one); g_pg_alpn the ALPN a handshake offers (NULL: none, as libpq 14's) */
static SSL_CTX *g_pg_ctx;
static SSL *g_pg_ssl[1024];
static const char *g_pg_alpn;
static unsigned g_pg_tls_opens; /* handshakes made: each TLS twin made one at least (it ran over TLS, not the socket) */
/* slice 3b: the next pg_open's SCRAM (NULL: SCRAM-SHA-256 and n,,), a wrong endpoint in PLUS's c= (g_pg_badep), and the
 * mechanisms the server offered at the last pg_open (each name and a |) */
static const char *g_pg_mech, *g_pg_gs2;
static bool g_pg_badep;
static int g_pg_cshape; /* c='s other shapes: 1 the gs2 header alone, 2 a truncated endpoint, 3 n,, sent with y,,'s c= */
static char g_pg_mechs[96];
static SSL *pg_ssl(int fd)
{
    if (fd < 0 || fd >= 1024 || !g_pg_ssl[fd]) return NULL;
    int dom = 0;
    socklen_t l = sizeof dom;
    return getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &dom, &l) || dom != AF_INET ? NULL : g_pg_ssl[fd];
}

static void pg_ssl_drop(int fd)
{
    if (fd >= 0 && fd < 1024 && g_pg_ssl[fd]) SSL_free(g_pg_ssl[fd]), g_pg_ssl[fd] = NULL;
}

/* the handshake on a connected TCP socket the server answered S on: the CA verified (TLS 1.3 alone) */
static int pg_tls_start(int fd)
{
    if (!g_pg_ctx) {
        g_pg_ctx = SSL_CTX_new(TLS_client_method());
        if (!g_pg_ctx) return -1;
        SSL_CTX_set_min_proto_version(g_pg_ctx, TLS1_3_VERSION);
        SSL_CTX_set_verify(g_pg_ctx, SSL_VERIFY_PEER, NULL);
    }
    if (SSL_CTX_load_verify_locations(g_pg_ctx, g_pg_ca, NULL) != 1) return -1; /* (each server its own CA: the latest) */
    pg_ssl_drop(fd);
    SSL *t = SSL_new(g_pg_ctx);
    if (!t) return -1;
    SSL_set_fd(t, fd);
    if (g_pg_alpn) {
        unsigned char a[32];
        a[0] = (unsigned char)strlen(g_pg_alpn);
        memcpy(a + 1, g_pg_alpn, a[0]);
        SSL_set_alpn_protos(t, a, a[0] + 1u);
    }
    if (SSL_connect(t) != 1) {
        ERR_clear_error();
        SSL_free(t);
        return -1;
    }
    g_pg_ssl[fd] = t;
    g_pg_tls_opens++;
    return 0;
}

static int pg_wr(int fd, const void *p, size_t n)
{
    const uint8_t *b = p;
    SSL *t = pg_ssl(fd);
    while (n) {
        ssize_t k = t ? SSL_write(t, b, (int)(n > 65536 ? 65536 : n)) : send(fd, b, n, MSG_NOSIGNAL);
        if (k <= 0) return -1;
        b += k, n -= (size_t)k;
    }
    return 0;
}

/* exactly n bytes within 20 s (0), the peer's close (1), else -1; slow: a reader of a few KiB a turn */
static int pg_rd(int fd, void *p, size_t n, bool slow)
{
    uint8_t *b = p;
    SSL *t = pg_ssl(fd);
    while (n) {
        struct pollfd pf = {fd, POLLIN, 0};
        if ((!t || !SSL_pending(t)) && poll(&pf, 1, 20000) <= 0) return -1;
        size_t want = slow && n > 4096 ? 4096 : n;
        ssize_t k = t ? SSL_read(t, b, (int)(want > 65536 ? 65536 : want)) : recv(fd, b, want, 0);
        if (t && k <= 0) { /* the peer's close: its close_notify, or the socket's EOF without one */
            int er = SSL_get_error(t, (int)k);
            ERR_clear_error();
            if (er == SSL_ERROR_WANT_READ) continue;
            if (er == SSL_ERROR_ZERO_RETURN || er == SSL_ERROR_SYSCALL) return 1;
            return -1;
        }
        if (k == 0) return 1;
        if (k < 0) return -1;
        b += k, n -= (size_t)k;
        if (slow) usleep(200);
    }
    return 0;
}

static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static void put32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24), p[1] = (uint8_t)(v >> 16), p[2] = (uint8_t)(v >> 8), p[3] = (uint8_t)v; }

/* a v3 message: its type and body (malloc'd, NUL-terminated past its length); 1 at the peer's close */
static int pg_msg(int fd, char *type, uint8_t **body, uint32_t *n, bool slow)
{
    uint8_t h[5];
    int r = pg_rd(fd, h, 5, slow);
    if (r) return r;
    uint32_t len = be32(h + 1);
    if (len < 4 || len > (64u << 20)) return -1;
    *type = (char)h[0], *n = len - 4;
    *body = malloc(*n + 1);
    if (!*body) return -1;
    (*body)[*n] = 0;
    if (pg_rd(fd, *body, *n, slow)) {
        free(*body);
        return -1;
    }
    return 0;
}

static void pg_send(int fd, char type, const void *body, uint32_t n)
{
    uint8_t h[5] = {(uint8_t)type};
    put32(h + 1, n + 4);
    (void)pg_wr(fd, h, 5);
    if (n) (void)pg_wr(fd, body, n);
}

/* an ErrorResponse's field (its code letter's) into out */
static void pg_field(const uint8_t *body, uint32_t n, char code, char *out, size_t cap)
{
    out[0] = 0;
    for (uint32_t i = 0; i < n && body[i];) {
        char c = (char)body[i++];
        const char *v = (const char *)body + i;
        size_t vl = strnlen(v, n - i);
        if (c == code) snprintf(out, cap, "%.*s", (int)vl, v);
        i += (uint32_t)vl + 1;
    }
}

static const char B64T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static void b64e(const uint8_t *p, size_t n, char *out)
{
    size_t o = 0;
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)p[i] << 16 | (i + 1 < n ? (uint32_t)p[i + 1] << 8 : 0) | (i + 2 < n ? p[i + 2] : 0);
        out[o++] = B64T[v >> 18 & 63], out[o++] = B64T[v >> 12 & 63];
        out[o++] = i + 1 < n ? B64T[v >> 6 & 63] : '=', out[o++] = i + 2 < n ? B64T[v & 63] : '=';
    }
    out[o] = 0;
}
static size_t b64d(const char *s, size_t n, uint8_t *out)
{
    size_t o = 0;
    uint32_t acc = 0;
    int bits = 0;
    for (size_t i = 0; i < n && s[i] != '='; i++) {
        const char *q = strchr(B64T, s[i]);
        if (!q) return 0;
        acc = acc << 6 | (uint32_t)(q - B64T), bits += 6;
        if (bits >= 8) bits -= 8, out[o++] = (uint8_t)(acc >> bits);
    }
    return o;
}

/* connect and log in: a startup (an SSLRequest first when ssl), SCRAM-SHA-256 by RFC 5802 from the password, then
 * everything to the first ReadyForQuery; -1 with the server's message in err (its SQLSTATE in code) */
static const char *const *g_pg_set; /* N2a slice 3b: the next pg_open's startup settings (name, value, ...), g_pg_nset pairs */
static size_t g_pg_nset;

static int pg_open(pgc *c, const char *user, const char *pw, bool ssl, char *err, size_t en, char *code)
{
    memset(c, 0, sizeof *c);
    err[0] = code[0] = 0;
    uint8_t p[512];
    if (g_pg_tls) { /* slice 3b: --pg-tcp: an SSLRequest answered S, then TLS 1.3 */
        c->fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        struct sockaddr_in s4;
        memset(&s4, 0, sizeof s4);
        s4.sin_family = AF_INET, s4.sin_port = htons(g_pg_port), s4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (c->fd < 0 || connect(c->fd, (struct sockaddr *)&s4, sizeof s4)) return snprintf(err, en, "connect"), -1;
        pg_ssl_drop(c->fd);
        put32(p, 8), put32(p + 4, 80877103);
        uint8_t a = 0;
        if (pg_wr(c->fd, p, 8) || pg_rd(c->fd, &a, 1, false) || a != 'S' || pg_tls_start(c->fd))
            return snprintf(err, en, "SSLRequest over TCP (%c)", a ? a : '?'), -1;
    } else {
        c->fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        struct sockaddr_un sa;
        memset(&sa, 0, sizeof sa);
        sa.sun_family = AF_UNIX;
        snprintf(sa.sun_path, sizeof sa.sun_path, "%s", g_pgsock);
        if (c->fd < 0 || connect(c->fd, (struct sockaddr *)&sa, sizeof sa)) return snprintf(err, en, "connect"), -1;
    }
    if (ssl && !g_pg_tls) {
        put32(p, 8), put32(p + 4, 80877103);
        uint8_t a;
        if (pg_wr(c->fd, p, 8) || pg_rd(c->fd, &a, 1, false) || a != 'N') return snprintf(err, en, "SSLRequest"), -1;
    }
    size_t o = 8;
    put32(p + 4, 196608);
    const char *kv[6 + 2 * 8] = {"user", user, "database", "imagedb", "application_name", "t_server"};
    size_t nkv = g_pg_nset ? 4 : 6; /* slice 3b: a test's own startup settings in application_name's place */
    for (size_t i = 0; i < g_pg_nset && nkv + 2 <= sizeof kv / sizeof *kv; i++) kv[nkv++] = g_pg_set[2 * i], kv[nkv++] = g_pg_set[2 * i + 1];
    for (size_t i = 0; i < nkv; i++) memcpy(p + o, kv[i], strlen(kv[i]) + 1), o += strlen(kv[i]) + 1;
    p[o++] = 0;
    put32(p, (uint32_t)o);
    if (pg_wr(c->fd, p, o)) return -1;
    char t;
    uint8_t *b = NULL;
    uint32_t n;
    char cn[] = "fyko+d2lbbFgONRv9qkxdawL", bare[128], first[256], am[512];
    uint8_t sp[32], ck[32], sk[32], stored[32], cs[32], proof[32], salt[64];
    int rc = -1;
    const char *mech = g_pg_mech ? g_pg_mech : "SCRAM-SHA-256", *gs2 = g_pg_gs2 ? g_pg_gs2 : "n,,";
    if (pg_msg(c->fd, &t, &b, &n, false)) goto fail;
    if (t == 'E') {
        pg_field(b, n, 'M', err, en), pg_field(b, n, 'C', code, 8);
        goto fail;
    }
    if (t != 'R' || n < 4 || be32(b) != 10) goto fail;
    g_pg_mechs[0] = 0;
    for (uint32_t i = 4; i < n && b[i]; i += (uint32_t)strlen((const char *)b + i) + 1) {
        size_t gl = strlen(g_pg_mechs);
        snprintf(g_pg_mechs + gl, sizeof g_pg_mechs - gl, "%s|", (const char *)b + i);
    }
    free(b), b = NULL;
    snprintf(bare, sizeof bare, "n=,r=%s", cn);
    {
        char msg[200];
        int ml = snprintf(msg, sizeof msg, "%s%s", gs2, bare);
        uint8_t q[256];
        size_t qo = strlen(mech) + 1;
        memcpy(q, mech, qo);
        put32(q + qo, (uint32_t)ml), qo += 4;
        memcpy(q + qo, msg, (size_t)ml), qo += (size_t)ml;
        pg_send(c->fd, 'p', q, (uint32_t)qo);
    }
    if (pg_msg(c->fd, &t, &b, &n, false)) goto fail;
    if (t == 'E') { /* a refusal of the mechanism or the gs2 header */
        pg_field(b, n, 'M', err, en), pg_field(b, n, 'C', code, 8);
        goto fail;
    }
    if (t != 'R' || n < 4 || be32(b) != 11) goto fail;
    snprintf(first, sizeof first, "%.*s", (int)(n - 4), (const char *)b + 4);
    free(b), b = NULL;
    const char *rn = strstr(first, "r="), *sn = strstr(first, ",s="), *in = strstr(first, ",i=");
    if (!rn || !sn || !in || strncmp(rn + 2, cn, strlen(cn))) goto fail;
    char nonce[200];
    snprintf(nonce, sizeof nonce, "%.*s", (int)(sn - rn - 2), rn + 2);
    size_t saltn = b64d(sn + 3, (size_t)(in - sn - 3), salt);
    uint32_t iter = (uint32_t)atoi(in + 3);
    imdb_pbkdf2_sha256((const uint8_t *)pw, strlen(pw), salt, saltn, iter, sp);
    imdb_hmac_sha256(sp, 32, "Client Key", 10, ck);
    imdb_hmac_sha256(sp, 32, "Server Key", 10, sk);
    imdb_sha256(ck, 32, stored);
    uint8_t cbin[64]; /* c=: the gs2 header, and for p= the server certificate's SHA-256 (RFC 5929) */
    size_t cbl = strlen(gs2);
    memcpy(cbin, gs2, cbl);
    if (g_pg_cshape == 3) memcpy(cbin, "y,,", 3);
    if (gs2[0] == 'p' && g_pg_cshape != 1) {
        SSL *ts = pg_ssl(c->fd);
        X509 *x = ts ? SSL_get1_peer_certificate(ts) : NULL;
        unsigned int dl = 0;
        if (!x || X509_digest(x, EVP_sha256(), cbin + cbl, &dl) != 1 || dl != 32) {
            X509_free(x);
            goto fail;
        }
        X509_free(x);
        if (g_pg_badep) cbin[cbl] ^= 1;
        cbl += g_pg_cshape == 2 ? 31 : 32;
    }
    char c64[128], fwp[300];
    b64e(cbin, cbl, c64);
    snprintf(fwp, sizeof fwp, "c=%s,r=%s", c64, nonce);
    snprintf(am, sizeof am, "%s,%s,%s", bare, first, fwp);
    imdb_hmac_sha256(stored, 32, am, strlen(am), cs);
    for (int i = 0; i < 32; i++) proof[i] = ck[i] ^ cs[i];
    char pb[64], fin[400];
    b64e(proof, 32, pb);
    snprintf(fin, sizeof fin, "%s,p=%s", fwp, pb);
    if (g_pg_mid) g_pg_mid(g_pg_mid_arg);
    pg_send(c->fd, 'p', fin, (uint32_t)strlen(fin));
    if (pg_msg(c->fd, &t, &b, &n, false)) goto fail;
    if (t == 'E') {
        pg_field(b, n, 'M', err, en), pg_field(b, n, 'C', code, 8);
        goto fail;
    }
    uint8_t ss[32];
    char sv[64];
    imdb_hmac_sha256(sk, 32, am, strlen(am), ss);
    b64e(ss, 32, sv);
    if (t != 'R' || be32(b) != 12 || n != 4 + 2 + strlen(sv) || memcmp(b + 6, sv, strlen(sv))) goto fail; /* the server proven */
    free(b), b = NULL;
    for (;;) { /* AuthenticationOk, the ParameterStatus messages, BackendKeyData, then ReadyForQuery */
        if (pg_msg(c->fd, &t, &b, &n, false)) goto fail;
        if (t == 'E') {
            pg_field(b, n, 'M', err, en), pg_field(b, n, 'C', code, 8);
            goto fail;
        }
        if (t == 'K' && n == 8) c->pid = be32(b), c->key = be32(b + 4);
        if (t == 'S' && n > 13 && !memcmp(b, "is_superuser", 13)) snprintf(c->su, sizeof c->su, "%.*s", (int)(n - 14), (const char *)b + 13);
        if (t == 'S' && c->nps < 24 && memchr(b, 0, n)) { /* name NUL value NUL */
            size_t ln = strlen((const char *)b);
            if (ln + 1 < n) {
                snprintf(c->psn[c->nps], sizeof c->psn[0], "%s", (const char *)b);
                snprintf(c->psv[c->nps], sizeof c->psv[0], "%.*s", (int)(n - ln - 2), (const char *)b + ln + 1);
                c->nps++;
            }
        }
        if (t == 'Z') break;
        free(b), b = NULL;
    }
    rc = 0;
fail:
    free(b);
    if (rc) close(c->fd), c->fd = -1;
    return rc;
}

/* one Q, its replies to its ReadyForQuery as a log: T[name:oid ...] D[v|v|~] C[tag] E[sqlstate] N I Z[state]; an end of
 * the connection "EOF". slow: read a few KiB a turn (a reader behind its socket's buffer) */
static void pg_q(pgc *c, const char *sql, char *log, size_t cap, bool slow, uint64_t *drows)
{
    size_t o = 0;
    log[0] = 0;
    if (drows) *drows = 0;
    if (sql) pg_send(c->fd, 'Q', sql, (uint32_t)strlen(sql) + 1);
    for (;;) {
        char t;
        uint8_t *b = NULL;
        uint32_t n;
        int r = pg_msg(c->fd, &t, &b, &n, slow);
        if (r) {
            o += (size_t)snprintf(log + o, o < cap ? cap - o : 0, "%s", r == 1 ? "EOF" : "FAIL");
            return;
        }
        char f[300];
        if (t == 'T') {
            o += (size_t)snprintf(log + o, o < cap ? cap - o : 0, "T[");
            uint16_t nc = (uint16_t)(b[0] << 8 | b[1]);
            uint32_t i = 2;
            for (uint16_t k = 0; k < nc && i < n; k++) {
                const char *nm = (const char *)b + i;
                i += (uint32_t)strlen(nm) + 1;
                o += (size_t)snprintf(log + o, o < cap ? cap - o : 0, "%s%s:%u", k ? " " : "", nm, be32(b + i + 6));
                if (g_pg_hex) o += (size_t)snprintf(log + o, o < cap ? cap - o : 0, "/%u", (unsigned)(b[i + 16] << 8 | b[i + 17])); /* its format */
                i += 18;
            }
            o += (size_t)snprintf(log + o, o < cap ? cap - o : 0, "] ");
        } else if (t == 'D') {
            if (drows) {
                (*drows)++;
            } else {
                o += (size_t)snprintf(log + o, o < cap ? cap - o : 0, "D[");
                uint16_t nc = (uint16_t)(b[0] << 8 | b[1]);
                uint32_t i = 2;
                for (uint16_t k = 0; k < nc && i + 4 <= n; k++) {
                    uint32_t vl = be32(b + i);
                    i += 4;
                    if (vl == 0xffffffffu) o += (size_t)snprintf(log + o, o < cap ? cap - o : 0, "%s~", k ? "|" : "");
                    else if (g_pg_hex) { /* slice 2b: each value as x and its bytes in hex */
                        o += (size_t)snprintf(log + o, o < cap ? cap - o : 0, "%sx", k ? "|" : "");
                        for (uint32_t j = 0; j < vl && i + j < n; j++) o += (size_t)snprintf(log + o, o < cap ? cap - o : 0, "%02x", b[i + j]);
                        i += vl;
                    }
                    else o += (size_t)snprintf(log + o, o < cap ? cap - o : 0, "%s%.*s", k ? "|" : "", (int)vl, (const char *)b + i), i += vl;
                }
                o += (size_t)snprintf(log + o, o < cap ? cap - o : 0, "] ");
            }
        } else if (t == 'C') {
            o += (size_t)snprintf(log + o, o < cap ? cap - o : 0, "C[%s] ", (const char *)b);
        } else if (t == 'E' || t == 'N') {
            pg_field(b, n, 'C', f, sizeof f);
            o += (size_t)snprintf(log + o, o < cap ? cap - o : 0, "%c[%s] ", t, f);
        } else if (t == 'I') {
            o += (size_t)snprintf(log + o, o < cap ? cap - o : 0, "I ");
        } else if ((t == 'G' || t == 'H') && n >= 3) { /* PGCOPY: CopyIn/OutResponse, its overall format and column count */
            o += (size_t)snprintf(log + o, o < cap ? cap - o : 0, "%c[%u:%u] ", t, b[0], (unsigned)(b[1] << 8 | b[2]));
            if (t == 'G') { /* copy-in: the caller sends its data (no ReadyForQuery comes before it) */
                free(b);
                return;
            }
        } else if (t == 'Z') {
            o += (size_t)snprintf(log + o, o < cap ? cap - o : 0, "Z[%c]", n ? b[0] : '?');
            free(b);
            return;
        } else if (t == 'S' && memchr(b, 0, n)) { /* slice 3b: a ParameterStatus, at any time (the protocol's): noted, not logged */
            size_t ln = strlen((const char *)b);
            int at = -1;
            for (int k = 0; k < c->nps && at < 0; k++)
                if (!strcmp(c->psn[k], (const char *)b)) at = k;
            if (at < 0 && c->nps < 24) at = c->nps++;
            if (at >= 0 && ln + 1 < n) {
                snprintf(c->psn[at], sizeof c->psn[0], "%s", (const char *)b);
                snprintf(c->psv[at], sizeof c->psv[0], "%.*s", (int)(n - ln - 2), (const char *)b + ln + 1);
            }
        } else if (t == 'd' && g_pg_dlog) { /* integ I2: its bytes */
            o += (size_t)snprintf(log + o, o < cap ? cap - o : 0, "d[%.*s] ", (int)n, (const char *)b);
        } else if (t == 't' && g_pg_hex && n >= 2) { /* slice 2b: ParameterDescription's OIDs */
            uint16_t np = (uint16_t)(b[0] << 8 | b[1]);
            o += (size_t)snprintf(log + o, o < cap ? cap - o : 0, "t[");
            for (uint16_t k = 0; k < np && 2u + 4u * k + 4u <= n; k++)
                o += (size_t)snprintf(log + o, o < cap ? cap - o : 0, "%s%u", k ? " " : "", be32(b + 2 + 4 * k));
            o += (size_t)snprintf(log + o, o < cap ? cap - o : 0, "] ");
        } else {
            o += (size_t)snprintf(log + o, o < cap ? cap - o : 0, "%c ", t);
        }
        free(b);
    }
}

#define PGQ(c, sql, want)                                                                                          \
    do {                                                                                                           \
        char lg_[4096];                                                                                            \
        const char *sq_ = (sql);                                                                                   \
        pg_q((c), sq_, lg_, sizeof lg_, false, NULL);                                                              \
        if (strcmp(lg_, (want))) {                                                                                 \
            char m_[4600];                                                                                         \
            snprintf(m_, sizeof m_, "%s\n      want: %s\n      got:  %s", sq_ ? sq_ : "(reading)", (want), lg_);   \
            test_fail(__FILE__, __LINE__, m_);                                                                     \
        }                                                                                                          \
    } while (0)

/* a database served with the v3 socket beside the server's own */
static imdb_db *serve_pg(imdbs **s, imdbs_opts *extra)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    if (extra) o = *extra;
    snprintf(g_pgsock, sizeof g_pgsock, "%s/.s.PGSQL.5432", test_tmpdir());
    o.pg_socket = g_pgsock;
    return serve(s, &o);
}

/* the session: tags, OIDs and texts, NULLs, an error and its SQLSTATE, an empty query, a transaction block aborted by an
 * error (25P02, COMMIT its ROLLBACK, nothing committed) and recovered by ROLLBACK TO SAVEPOINT; a wrong password and an
 * unknown user one FATAL 28P01 in the same words; an SSLRequest answered N; the extended protocol refused, FATAL 0A000,
 * then the close */
static void t_server_pg_basic(void)
{
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, NULL);
    CHECK(db);
    if (!db) return;
    pgc c;
    char err[300], code[8];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0 && c.pid > 0);
    PGQ(&c, "CREATE TABLE pt (id INT64 PRIMARY KEY, s TEXT, d DECIMAL(10,2), g SMALLINT, b BOOL)", "C[CREATE TABLE] Z[I]");
    PGQ(&c, "INSERT INTO pt VALUES (1, 'a', 1.50, 7, TRUE), (2, NULL, -0.07, -1, FALSE)", "C[INSERT 0 2] Z[I]");
    PGQ(&c, "SELECT id, s, d, g, b FROM pt ORDER BY id",
        "T[id:20 s:25 d:1700 g:21 b:16] D[1|a|1.50|7|t] D[2|~|-0.07|-1|f] C[SELECT 2] Z[I]"); /* g SMALLINT: int2 (s101: its width) */
    PGQ(&c, "UPDATE pt SET s = 'z' WHERE id = 2", "C[UPDATE 1] Z[I]");
    PGQ(&c, "SELECT * FROM nosuch", "E[42P01] Z[I]");
    PGQ(&c, "", "I Z[I]");
    PGQ(&c, "SELECT 1 AS a; SELECT 2 AS b", "T[a:20] D[1] C[SELECT 1] T[b:20] D[2] C[SELECT 1] Z[I]");
    PGQ(&c, "SELECT * FROM nosuch; INSERT INTO pt VALUES (9, 'n', 0, 0, TRUE)", "E[42P01] Z[I]"); /* the batch stops */
    PGQ(&c, "BEGIN; INSERT INTO pt VALUES (3, 'c', 0, 0, TRUE); SELECT * FROM nosuch", "C[BEGIN] C[INSERT 0 1] E[42P01] Z[E]");
    PGQ(&c, "SELECT 1", "E[25P02] Z[E]");
    PGQ(&c, "COMMIT", "C[ROLLBACK] Z[I]");
    PGQ(&c, "SELECT COUNT(*) AS n FROM pt", "T[n:20] D[2] C[SELECT 1] Z[I]");
    PGQ(&c, "BEGIN; INSERT INTO pt VALUES (4, 'd', 0, 0, TRUE); SAVEPOINT s1; SELECT * FROM nosuch",
        "C[BEGIN] C[INSERT 0 1] C[SAVEPOINT] E[42P01] Z[E]");
    PGQ(&c, "ROLLBACK TO SAVEPOINT s1", "C[ROLLBACK] Z[T]");
    PGQ(&c, "INSERT INTO pt VALUES (5, 'e', 0, 0, TRUE); COMMIT", "C[INSERT 0 1] C[COMMIT] Z[I]");
    PGQ(&c, "SELECT COUNT(*) AS n FROM pt", "T[n:20] D[4] C[SELECT 1] Z[I]");
    pg_send(c.fd, 'X', NULL, 0);
    close(c.fd);
    char err2[300], code2[8];
    CHECK(pg_open(&c, "admin", "wrong", false, err, sizeof err, code) != 0 && !strcmp(code, "28P01"));
    CHECK(pg_open(&c, "nosuchrole", "wrong", false, err2, sizeof err2, code2) != 0 && !strcmp(code2, "28P01"));
    CHECK(strstr(err, "password authentication failed for user \"admin\"") && strstr(err2, "for user \"nosuchrole\""));
    CHECK(pg_open(&c, "admin", "pw-admin", true, err, sizeof err, code) == 0); /* an SSLRequest: N, then the startup */
    pg_send(c.fd, 'F', "\0\0\0\0", 4); /* the function call protocol: refused, FATAL 0A000 */
    char lg[512];
    pg_q(&c, NULL, lg, sizeof lg, false, NULL);
    CHECK(!strcmp(lg, "E[0A000] EOF"));
    close(c.fd);
    unserve(db, s);
}

/* the stream's cuts: two Qs in one write answered in order; a Q sent a byte at a time; a Q bigger than a read */
static void t_server_pg_pieces(void)
{
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, NULL);
    CHECK(db);
    if (!db) return;
    pgc c;
    char err[300], code[8];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    uint8_t two[64];
    size_t o = 0;
    const char *q1 = "SELECT 1 AS a", *q2 = "SELECT 2 AS b";
    for (int i = 0; i < 2; i++) {
        const char *q = i ? q2 : q1;
        two[o] = 'Q', put32(two + o + 1, (uint32_t)strlen(q) + 5), memcpy(two + o + 5, q, strlen(q) + 1), o += strlen(q) + 6;
    }
    CHECK(pg_wr(c.fd, two, o) == 0);
    PGQ(&c, NULL, "T[a:20] D[1] C[SELECT 1] Z[I]");
    PGQ(&c, NULL, "T[b:20] D[2] C[SELECT 1] Z[I]");
    const char *q3 = "SELECT 3 AS c";
    uint8_t one[32];
    one[0] = 'Q', put32(one + 1, (uint32_t)strlen(q3) + 5), memcpy(one + 5, q3, strlen(q3) + 1);
    for (size_t i = 0; i < strlen(q3) + 6; i++) {
        CHECK(pg_wr(c.fd, one + i, 1) == 0);
        usleep(500);
    }
    PGQ(&c, NULL, "T[c:20] D[3] C[SELECT 1] Z[I]");
    char *big = malloc(70000);
    CHECK(big != NULL);
    if (big) { /* past one 16 KiB read: the message gathered over several */
        int k = snprintf(big, 70000, "SELECT LENGTH('");
        for (int i = 0; i < 60000; i++) big[k++] = 'x';
        snprintf(big + k, (size_t)(70000 - k), "') AS x");
        PGQ(&c, big, "T[x:20] D[60000] C[SELECT 1] Z[I]");
        free(big);
    }
    close(c.fd);
    unserve(db, s);
}

/* a result far past the socket's buffer to a reader of a few KiB a turn: every row, then its tag, then ReadyForQuery */
static void t_server_pg_large(void)
{
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, NULL);
    CHECK(db);
    if (!db) return;
    pgc c;
    char err[300], code[8];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    char lg[512];
    uint64_t rows = 0;
    pg_q(&c, "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 20000) "
             "SELECT n, 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx' AS pad FROM r",
         lg, sizeof lg, true, &rows);
    CHECK(rows == 20000 && !strcmp(lg, "T[n:20 pad:25] C[SELECT 20000] Z[I]"));
    PGQ(&c, "SELECT 7 AS after", "T[after:20] D[7] C[SELECT 1] Z[I]");
    close(c.fd);
    unserve(db, s);
}

/* a KILL from a superuser's IMDBWIR1 session: the v3 session's id its BackendKeyData's; terminated, it reads its error
 * and the end */
static void t_server_pg_kill(void)
{
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, NULL);
    CHECK(db);
    if (!db) return;
    pgc c;
    char err[300], code[8];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    imdbc *a = login("admin", "pw-admin");
    CHECK(a != NULL);
    if (a) {
        CHECK(kill_of(a, IMDBW_KILL_TERMINATE, c.pid, IMDBW_KILLED));
        char lg[512];
        pg_q(&c, NULL, lg, sizeof lg, false, NULL);
        CHECK(!strncmp(lg, "E[", 2) && strstr(lg, "EOF"));
        imdbc_close(a);
    }
    close(c.fd);
    unserve(db, s);
}

/* a role past its connection cap: its v3 login answered, then refused by its FATAL (53300) */
static void t_server_pg_refused(void)
{
    imdbs *s = NULL;
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.role_conns = 1;
    imdb_db *db = serve_pg(&s, &o);
    CHECK(db);
    if (!db) return;
    pgc c1, c2;
    char err[300], code[8];
    CHECK(pg_open(&c1, "plain", "pw", false, err, sizeof err, code) == 0);
    CHECK(pg_open(&c2, "plain", "pw", false, err, sizeof err, code) != 0 && !strcmp(code, "53300"));
    close(c1.fd);
    unserve(db, s);
}


/* the 11-24 review's admission through the PostgreSQL front end (pg_login's admit_current): a v3 login whose role changes
 * between the server's first SCRAM message and the client's proof is refused (28P01, no session listed); a superuser
 * demoted there is admitted as it now stands (is_superuser off) */
static imdbc *g_pg_mid_admin;
static const char *g_pg_mid_sql;
static void pg_mid_change(void *arg)
{
    (void)arg;
    reply r = {0};
    SOFT(q1(g_pg_mid_admin, g_pg_mid_sql, &r) == 0 && !r.nerr);
}
static void t_server_pg_login_current(void)
{
    imdbs *s = NULL;
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.role_conns = 1;
    imdb_db *db = serve_pg(&s, &o);
    CHECK(db);
    if (!db) return;
    imdbc *a = login("admin", "pw-admin");
    CHECK(a);
    reply r = {0};
    SOFT(q1(a, "CREATE ROLE v1 LOGIN PASSWORD 'pw-v1'", &r) == 0 && !r.nerr);
    SOFT(q1(a, "CREATE ROLE v2 LOGIN SUPERUSER PASSWORD 'pw-v2'", &r) == 0 && !r.nerr);
    g_pg_mid_admin = a;
    g_pg_mid = pg_mid_change;
    pgc c;
    char err[300], code[8];
    g_pg_mid_sql = "ALTER ROLE v1 PASSWORD 'pw-v1b'";
    SOFT(pg_open(&c, "v1", "pw-v1", false, err, sizeof err, code) != 0 && !strcmp(code, "28P01"));
    SOFT(list_of(a, &r) && r.nsess == 1); /* admin alone: the refused login never listed */
    g_pg_mid_sql = "ALTER ROLE v2 NOSUPERUSER";
    SOFT(pg_open(&c, "v2", "pw-v2", false, err, sizeof err, code) == 0 && !strcmp(c.su, "off"));
    g_pg_mid = NULL;
    if (c.fd >= 0) close(c.fd);
    pgc d; /* v1 as it now stands logs in (role_conns 1: the refused login holds no place) */
    SOFT(pg_open(&d, "v1", "pw-v1b", false, err, sizeof err, code) == 0);
    if (d.fd >= 0) close(d.fd);
    imdbc_close(a);
    unserve(db, s);
}
/* the server stopped under an open v3 session: the client reads the end, the stop never waits on it */
static void t_server_pg_stop(void)
{
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, NULL);
    CHECK(db);
    if (!db) return;
    pgc c;
    char err[300], code[8];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    unserve(db, s);
    char lg[256];
    pg_q(&c, NULL, lg, sizeof lg, false, NULL);
    CHECK(strstr(lg, "EOF") != NULL);
    close(c.fd);
}

/* group commit: writes over v3 held to their group's durability, then answered (the server group's run under
 * IMDB_SRV_GROUP=1 holds every test here so; this one asks for it) */
static void t_server_pg_group(void)
{
    imdbs *s = NULL;
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.group_commit = true;
    g_sync = 1;
    imdb_db *db = serve_pg(&s, &o);
    CHECK(db);
    if (!db) return;
    pgc c;
    char err[300], code[8];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    PGQ(&c, "CREATE TABLE gt (id INT64 PRIMARY KEY)", "C[CREATE TABLE] Z[I]");
    for (int i = 0; i < 20; i++) {
        char q[64];
        snprintf(q, sizeof q, "INSERT INTO gt VALUES (%d)", i);
        PGQ(&c, q, "C[INSERT 0 1] Z[I]");
    }
    PGQ(&c, "SELECT COUNT(*) AS n FROM gt", "T[n:20] D[20] C[SELECT 1] Z[I]");
    close(c.fd);
    unserve(db, s);
}

/* an aborted block (err_abort) apart from a doom: another session's ALTER (or ERASE) dooms it while it is aborted, and
 * ROLLBACK TO SAVEPOINT never undoes that doom (refused 40001), its COMMIT its ROLLBACK, nothing committed; a doom
 * alone (no error the client saw) leaves COMMIT an error, 40001, never a silent ROLLBACK */
static void t_server_pg_doom(void)
{
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, NULL);
    CHECK(db);
    if (!db) return;
    pgc c;
    char err[300], code[8];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    PGQ(&c, "CREATE TABLE dt (id INT64 PRIMARY KEY, u BIGINT SUBJECT, v INT64)", "C[CREATE TABLE] Z[I]");
    PGQ(&c, "INSERT INTO dt VALUES (1, 7, 0)", "C[INSERT 0 1] Z[I]");
    imdbc *a = login("admin", "pw-admin");
    CHECK(a != NULL);
    if (!a) {
        close(c.fd);
        unserve(db, s);
        return;
    }
    reply r = {0};
    /* aborted, then doomed by an ALTER of the table it wrote */
    PGQ(&c, "BEGIN; INSERT INTO dt VALUES (2, 8, 0); SAVEPOINT s1; SELECT * FROM nosuch",
        "C[BEGIN] C[INSERT 0 1] C[SAVEPOINT] E[42P01] Z[E]");
    CHECK(q1(a, "ALTER TABLE dt ADD COLUMN z INT64", &r) == 0 && !r.err[0]);
    PGQ(&c, "ROLLBACK TO SAVEPOINT s1", "E[40001] Z[E]");
    PGQ(&c, "INSERT INTO dt (id, u, v) VALUES (3, 9, 0)", "E[25P02] Z[E]");
    PGQ(&c, "COMMIT", "C[ROLLBACK] Z[I]");
    PGQ(&c, "SELECT COUNT(*) AS n FROM dt", "T[n:20] D[1] C[SELECT 1] Z[I]");
    /* a doom alone: its COMMIT an error (a retry's 40001), never a ROLLBACK the client did not see coming */
    PGQ(&c, "BEGIN; INSERT INTO dt (id, u, v) VALUES (4, 10, 0)", "C[BEGIN] C[INSERT 0 1] Z[T]");
    memset(&r, 0, sizeof r);
    CHECK(q1(a, "ALTER TABLE dt ADD COLUMN y INT64", &r) == 0 && !r.err[0]);
    PGQ(&c, "COMMIT", "E[40001] Z[I]");
    PGQ(&c, "SELECT COUNT(*) AS n FROM dt", "T[n:20] D[1] C[SELECT 1] Z[I]");
    /* aborted, then doomed by an ERASE of the row it updated */
    PGQ(&c, "BEGIN; UPDATE dt SET v = 1 WHERE id = 1; SAVEPOINT s2; SELECT * FROM nosuch",
        "C[BEGIN] C[UPDATE 1] C[SAVEPOINT] E[42P01] Z[E]");
    memset(&r, 0, sizeof r);
    CHECK(q1(a, "ERASE SUBJECT 7", &r) == 0 && !r.err[0]);
    PGQ(&c, "ROLLBACK TO SAVEPOINT s2", "E[40001] Z[E]");
    PGQ(&c, "COMMIT", "C[ROLLBACK] Z[I]");
    PGQ(&c, "SELECT COUNT(*) AS n FROM dt", "T[n:20] D[0] C[SELECT 1] Z[I]");
    imdbc_close(a);
    close(c.fd);
    unserve(db, s);
}

/* N2a slice 2: the extended query protocol by the tests' own v3 client: Parse, Bind, Describe, Execute, Sync pipelined;
 * the unnamed statement and portal replaced; an error and the discard to Sync; Close; the refusals of slice 2 (binary
 * values and results, a row count past 0); a block's portal gone at its end */
static size_t px_cstr(uint8_t *p, const char *s)
{
    size_t n = strlen(s) + 1;
    memcpy(p, s, n);
    return n;
}
static void px_parse(int fd, const char *name, const char *q, int n, const uint32_t *oids)
{
    uint8_t b[1024];
    size_t o = px_cstr(b, name);
    o += px_cstr(b + o, q);
    b[o++] = (uint8_t)(n >> 8), b[o++] = (uint8_t)n;
    for (int i = 0; i < n; i++) put32(b + o, oids[i]), o += 4;
    pg_send(fd, 'P', b, (uint32_t)o);
}
static void px_bind(int fd, const char *portal, const char *stmt, int n, const char *const *v, int16_t fmt, int16_t rfmt)
{
    uint8_t b[2048];
    size_t o = px_cstr(b, portal);
    o += px_cstr(b + o, stmt);
    b[o++] = 0, b[o++] = (uint8_t)(fmt ? 1 : 0);
    if (fmt) b[o++] = 0, b[o++] = (uint8_t)fmt;
    b[o++] = (uint8_t)(n >> 8), b[o++] = (uint8_t)n;
    for (int i = 0; i < n; i++) {
        if (!v[i]) {
            put32(b + o, 0xffffffffu), o += 4;
            continue;
        }
        size_t l = strlen(v[i]);
        put32(b + o, (uint32_t)l), o += 4;
        memcpy(b + o, v[i], l), o += l;
    }
    b[o++] = 0, b[o++] = (uint8_t)(rfmt ? 1 : 0);
    if (rfmt) b[o++] = 0, b[o++] = (uint8_t)rfmt;
    pg_send(fd, 'B', b, (uint32_t)o);
}
static void px_named(int fd, char type, char kind, const char *name)
{
    uint8_t b[128];
    b[0] = (uint8_t)kind;
    size_t o = 1 + px_cstr(b + 1, name);
    pg_send(fd, type, b, (uint32_t)o);
}
static void px_exec(int fd, const char *portal, uint32_t max)
{
    uint8_t b[128];
    size_t o = px_cstr(b, portal);
    put32(b + o, max), o += 4;
    pg_send(fd, 'E', b, (uint32_t)o);
}

static void t_server_pg_ext(void)
{
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, NULL);
    CHECK(db);
    if (!db) return;
    pgc c;
    char err[300], code[8];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    PGQ(&c, "CREATE TABLE xt (id INT64 PRIMARY KEY, s TEXT, n DECIMAL(10,2))", "C[CREATE TABLE] Z[I]");
    /* Parse (declared INT64, then holes), Bind, Describe the portal, Execute, Sync: one pipeline */
    static const uint32_t oids[3] = {20, 0, 0};
    px_parse(c.fd, "ins", "INSERT INTO xt VALUES ($1, $2, $3)", 3, oids);
    const char *v1[3] = {"1", "one", "1.50"};
    px_bind(c.fd, "", "ins", 3, v1, 0, 0);
    px_named(c.fd, 'D', 'P', "");
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 n C[INSERT 0 1] Z[I]");
    /* a statement described: its parameters' OIDs and its row; run twice with other values */
    px_parse(c.fd, "sel", "SELECT id, s, n FROM xt WHERE id >= $1 ORDER BY id", 0, NULL);
    px_named(c.fd, 'D', 'S', "sel");
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 t T[id:20 s:25 n:1700] Z[I]");
    const char *v2[3] = {"2", NULL, "-0.07"};
    px_bind(c.fd, "", "ins", 3, v2, 0, 0);
    px_exec(c.fd, "", 0);
    const char *lo[1] = {"1"};
    px_bind(c.fd, "p1", "sel", 1, lo, 0, 0);
    px_exec(c.fd, "p1", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "2 C[INSERT 0 1] 2 D[1|one|1.50] D[2|~|-0.07] C[SELECT 2] Z[I]");
    /* p1 gone at the Sync (outside a block): its Execute refused, the rest discarded to the next Sync */
    px_exec(c.fd, "p1", 0);
    px_bind(c.fd, "", "sel", 1, lo, 0, 0);
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "E[34000] Z[I]");
    /* an error mid-pipeline (a value its type refuses): its ERROR, the rest discarded, then the Sync's ReadyForQuery */
    const char *bad[1] = {"x"};
    px_bind(c.fd, "", "sel", 1, bad, 0, 0);
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "E[22P02] Z[I]"); /* s90 (L1): PostgreSQL's for a bigint's text */
    /* after the Sync all goes on */
    px_bind(c.fd, "", "sel", 1, lo, 0, 0);
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "2 D[1|one|1.50] D[2|~|-0.07] C[SELECT 2] Z[I]");
    /* N (s91): a join of three relations through Parse, Describe, Bind and Execute ($1 in a later step's ON, $2 in WHERE) */
    PGQ(&c, "CREATE TABLE ya (id INT64 PRIMARY KEY, x INT64)", "C[CREATE TABLE] Z[I]");
    PGQ(&c, "CREATE TABLE yb (id INT64 PRIMARY KEY, y INT64)", "C[CREATE TABLE] Z[I]");
    PGQ(&c, "INSERT INTO ya VALUES (1, 10), (2, 20)", "C[INSERT 0 2] Z[I]");
    PGQ(&c, "INSERT INTO yb VALUES (10, 1), (20, 2)", "C[INSERT 0 2] Z[I]");
    px_parse(c.fd, "ch", "SELECT ya.id, xt.s, yb.y FROM ya JOIN yb ON yb.id = ya.x JOIN xt ON xt.id = ya.id AND xt.n > $1 "
                         "WHERE yb.y >= $2 ORDER BY ya.id", 0, NULL);
    px_named(c.fd, 'D', 'S', "ch");
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 t T[id:20 s:25 y:20] Z[I]");
    const char *cv1[2] = {"-1.00", "1"}, *cv2[2] = {"-1", "2"};
    px_bind(c.fd, "", "ch", 2, cv1, 0, 0);
    px_exec(c.fd, "", 0);
    px_bind(c.fd, "", "ch", 2, cv2, 0, 0);
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "2 D[1|one|1] D[2|~|2] C[SELECT 2] 2 D[2|~|2] C[SELECT 1] Z[I]");
    /* slice 2b: a binary value too short for its type refused (08P01, PostgreSQL's), one of its width taken; a binary
     * result format taken (the bytes: pgx/pqbin against PostgreSQL 14); then slice 2's refusals: a row count, a name taken,
     * a wrong count of values */
    px_bind(c.fd, "", "sel", 1, lo, 1, 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "E[08P01] Z[I]");
    static const char *const wide[1] = {"\x7f\x01\x01\x01\x01\x01\x01\x01"}; /* an int8 past every id */
    px_bind(c.fd, "", "sel", 1, wide, 1, 0);
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "2 C[SELECT 0] Z[I]");
    px_bind(c.fd, "", "sel", 1, lo, 0, 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "2 Z[I]");
    px_bind(c.fd, "", "sel", 1, lo, 0, 0);
    px_exec(c.fd, "", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "2 D[1|one|1.50] s Z[I]"); /* slice 2b: a row count suspends the portal (server_pg_susp) */
    px_parse(c.fd, "sel", "SELECT 1", 0, NULL);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "E[42P05] Z[I]");
    px_bind(c.fd, "", "sel", 0, NULL, 0, 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "E[08P01] Z[I]");
    /* the portals' bytes charged to the server: held while a block keeps a portal, given back at its end */
    imdbs_counts cn;
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    px_bind(c.fd, "held", "sel", 1, lo, 0, 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "2 Z[T]");
    imdbs_counts_get(s, &cn);
    CHECK(cn.pg_portal_bytes > 0);
    PGQ(&c, "COMMIT", "C[COMMIT] Z[I]");
    pg_send(c.fd, 'S', NULL, 0); /* the Sync that ends the block's portals (PostgreSQL's: a COMMIT by Query leaves them to it) */
    PGQ(&c, NULL, "Z[I]");
    imdbs_counts_get(s, &cn);
    CHECK(cn.pg_portal_bytes == 0);
    /* Close: the statement gone; closing one not there is no error (PostgreSQL's) */
    px_named(c.fd, 'C', 'S', "sel");
    px_named(c.fd, 'C', 'S', "nosuch");
    px_named(c.fd, 'D', 'S', "sel");
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "3 3 E[26000] Z[I]");
    /* the unnamed statement replaced: a portal bound to it runs its own statement (its engine statement kept, an orphan,
     * until its last portal goes: PostgreSQL 14's), never the new text with its values */
    px_parse(c.fd, "", "SELECT 1 AS a", 0, NULL);
    px_bind(c.fd, "p2", "", 0, NULL, 0, 0);
    px_parse(c.fd, "", "SELECT 2 AS a", 0, NULL);
    px_exec(c.fd, "p2", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 1 D[1] C[SELECT 1] Z[I]"); /* the portal runs its own statement (PostgreSQL 14's) */
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    px_parse(c.fd, "", "SELECT 1 AS a", 0, NULL);
    px_bind(c.fd, "p2", "", 0, NULL, 0, 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 Z[T]");
    px_parse(c.fd, "", "SELECT 2 AS a", 0, NULL); /* the portal outlives the Sync (a block) and its statement's replacement */
    px_exec(c.fd, "p2", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 D[1] C[SELECT 1] Z[T]");
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    /* Close of a statement: its portals live on (PostgreSQL 14's; the protocol's docs say otherwise) */
    px_parse(c.fd, "q", "SELECT 3 AS a", 0, NULL);
    px_bind(c.fd, "p3", "q", 0, NULL, 0, 0);
    px_named(c.fd, 'C', 'S', "q");
    px_exec(c.fd, "p3", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 3 D[3] C[SELECT 1] Z[I]"); /* Close S leaves its portals (PostgreSQL 14's, whatever the docs say) */
    /* DEALLOCATE ALL through a Query drops the protocol's statements too (PostgreSQL's): a Bind refused by the client's name */
    px_parse(c.fd, "q", "SELECT 4 AS a", 0, NULL);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 Z[I]");
    PGQ(&c, "DEALLOCATE ALL", "C[DEALLOCATE ALL] Z[I]");
    px_bind(c.fd, "", "q", 0, NULL, 0, 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "E[26000] Z[I]");
    /* a PREPARE through a Query never meets the protocol's statements (theirs are named $pg<k>, which SQL cannot spell; in
     * PostgreSQL the two share one name space: a deviation, pg-slice2.md) */
    px_parse(c.fd, "q", "SELECT 5 AS a", 0, NULL);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 Z[I]");
    PGQ(&c, "PREPARE q AS SELECT 6 AS a", "C[PREPARE] Z[I]");
    px_bind(c.fd, "", "q", 0, NULL, 0, 0);
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "2 D[5] C[SELECT 1] Z[I]");
    PGQ(&c, "EXECUTE q", "T[a:20] D[6] C[SELECT 1] Z[I]");
    /* names: one not UTF-8 refused as malformed (08P01), never echoed; one of 64 bytes past the bound */
    px_parse(c.fd, "\xff", "SELECT 1", 0, NULL);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "E[08P01] Z[I]");
    px_parse(c.fd, "nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnn", "SELECT 1", 0, NULL);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "E[08P01] Z[I]");
    /* kinds a prepared statement does not take, through Parse: run as written at their Execute */
    px_parse(c.fd, "", "BEGIN", 0, NULL);
    px_bind(c.fd, "", "", 0, NULL, 0, 0);
    px_named(c.fd, 'D', 'P', "");
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 n C[BEGIN] Z[T]");
    px_parse(c.fd, "", "COMMIT", 0, NULL);
    px_bind(c.fd, "", "", 0, NULL, 0, 0);
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 C[COMMIT] Z[I]");
    px_parse(c.fd, "", "", 0, NULL); /* an empty text: EmptyQueryResponse */
    px_bind(c.fd, "", "", 0, NULL, 0, 0);
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 I Z[I]");
    px_parse(c.fd, "", "SHOW TABLES", 0, NULL); /* rows, never prepared: refused for now */
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "E[0A000] Z[I]");
    px_parse(c.fd, "ins", "INSERT INTO xt VALUES ($1, $2, $3)", 3, oids); /* (the DEALLOCATE ALL above took it) */
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 Z[I]");
    /* inside a block: an error aborts it (25P02 after), as the simple protocol's */
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    px_bind(c.fd, "", "ins", 3, v1, 0, 0); /* id 1 again: a duplicate key */
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "2 E[23505] Z[E]"); /* s90 (L1): a duplicate key PostgreSQL's 23505 */
    PGQ(&c, "SELECT 1", "E[25P02] Z[E]");
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    PGQ(&c, "SELECT COUNT(*) AS n FROM xt", "T[n:20] D[2] C[SELECT 1] Z[I]");
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    px_bind(c.fd, "left", "ins", 3, v1, 0, 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "2 Z[T]");
    close(c.fd);
    for (int i = 0; i < 200; i++) { /* the session's end gives back what it held (a portal bound and left in a block) */
        imdbs_counts_get(s, &cn);
        if (!cn.pg_portal_bytes && !cn.live) break;
        usleep(10000);
    }
    CHECK(cn.pg_portal_bytes == 0);
    unserve(db, s);
}

/* the 11-25 finding (pgx/pqser.c): a SERIALIZABLE block's first statement through Parse. A describe before the block's first
 * statement holds the catalog rules to the snapshot its run takes (it had held them to snapshot 0: every table, view and
 * catalog view refused, 40001, at every Parse right after BEGIN); a table made after the run's snapshot still refused at
 * the run; a describe never dooms the block */
static void t_server_pg_serial(void)
{
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, NULL);
    CHECK(db);
    if (!db) return;
    pgc c, d;
    char err[300], code[8];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    CHECK(pg_open(&d, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    PGQ(&c, "CREATE TABLE st (id INT64 PRIMARY KEY)", "C[CREATE TABLE] Z[I]");
    PGQ(&c, "INSERT INTO st VALUES (1), (2)", "C[INSERT 0 2] Z[I]");
    PGQ(&c, "CREATE VIEW sv AS SELECT id FROM st", "C[CREATE VIEW] Z[I]");
    static const char *const q[] = {"SELECT COUNT(*) AS n FROM st", "SELECT COUNT(*) AS n FROM sv",
                                    "SELECT COUNT(*) AS n FROM information_schema.tables WHERE table_name = 'st'"};
    static const char *const want[] = {"1 2 T[n:20] D[2] C[SELECT 1] Z[T]", "1 2 T[n:20] D[2] C[SELECT 1] Z[T]",
                                     "1 2 T[n:20] D[1] C[SELECT 1] Z[T]"};
    for (int i = 0; i < 3; i++) {
        PGQ(&c, "BEGIN ISOLATION LEVEL SERIALIZABLE", "C[BEGIN] Z[T]");
        px_parse(c.fd, "", q[i], 0, NULL);
        px_bind(c.fd, "", "", 0, NULL, 0, 0);
        px_named(c.fd, 'D', 'P', ""); /* libpq's PQexecParams' Describe (Bind takes a describe's refusal as none) */
        px_exec(c.fd, "", 0);
        pg_send(c.fd, 'S', NULL, 0);
        PGQ(&c, NULL, want[i]);
        PGQ(&c, "COMMIT", "C[COMMIT] Z[I]");
    }
    /* a table made after the block's snapshot (its first statement took it): Parse and Bind pass (Bind takes a describe's
     * refusal as no describe), the run refuses it as a simple Query's */
    PGQ(&c, "BEGIN ISOLATION LEVEL SERIALIZABLE", "C[BEGIN] Z[T]");
    PGQ(&c, "SELECT COUNT(*) AS n FROM st", "T[n:20] D[2] C[SELECT 1] Z[T]");
    PGQ(&d, "CREATE TABLE st2 (id INT64 PRIMARY KEY)", "C[CREATE TABLE] Z[I]");
    px_parse(c.fd, "", "SELECT COUNT(*) AS n FROM st2", 0, NULL);
    px_bind(c.fd, "", "", 0, NULL, 0, 0);
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 E[40001] Z[E]"); /* Parse and Bind pass, the run refuses */
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    close(c.fd);
    close(d.fd);
    unserve(db, s);
}

/* N2a slice 3a through the front end (PostgreSQL 14's answers: .work/scratch/fe/pgro, pgx/pqro): a READ ONLY block's and
 * the session default's writes refused 25006 (a COPY FROM answered at once, no CopyInResponse, nothing spooled), START
 * TRANSACTION's tag, SET SESSION CHARACTERISTICS, BEGIN READ ONLY and a write through Parse; SHOW through Parse described
 * (one text column) and run, an unknown name refused at the Parse (42704); every ParameterStatus the startup sends is what
 * SHOW answers (but the startup's own: application_name, session_authorization); and over IMDBWIR1 the refusal is code 17 */
/* slice 3b: the value of the last ParameterStatus a connection heard for name ("" none) */
static const char *pg_ps(const pgc *c, const char *name)
{
    for (int i = 0; i < c->nps; i++)
        if (!strcmp(c->psn[i], name)) return c->psv[i];
    return "";
}

/* slice 3b: SHOW STATS's row name through a v3 session (-1: none) */
static int64_t pg_stat(pgc *c, const char *name)
{
    static char lg[1 << 16];
    pg_q(c, "SHOW STATS", lg, sizeof lg, false, NULL);
    char key[96];
    snprintf(key, sizeof key, "D[%s|", name);
    const char *at = strstr(lg, key);
    return at ? strtoll(at + strlen(key), NULL, 10) : -1;
}

/* slice 3b: a role's login, again until its place (role_conns) is given back by the connection before it (20 ms apart, 2 s) */
static int pg_open_retry(pgc *c, const char *user, const char *pw, char *err, size_t en, char *code)
{
    for (int w = 0; w < 100; w++) {
        if (!pg_open(c, user, pw, false, err, en, code)) return 0;
        usleep(20000);
    }
    return -1;
}

/* N2a slice 3b: a StartupMessage's settings, each its SET on the engine thread where the session opens (s3b/PLAN.md):
 * TimeZone, DateStyle, application_name and extra_float_digits applied, each reported setting's ParameterStatus what SHOW
 * answers; a bad zone, an unknown name and a superuser's setting from a role a FATAL at the first request, that request
 * never run, the session gone and its role's place given back (role_conns 1: the role logs in again) */
static void t_server_pg_startup(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.role_conns = 1;
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, &o);
    CHECK(db);
    if (!db) return;
    pgc c;
    char err[300], code[8];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    PGQ(&c, "CREATE ROLE ps LOGIN PASSWORD 'pw-ps'", "C[CREATE ROLE] Z[I]");
    PGQ(&c, "CREATE TABLE refused_p0 (id INT64 PRIMARY KEY)", "C[CREATE TABLE] Z[I]");
    close(c.fd);
    pgc adm;
    CHECK(pg_open(&adm, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    imdbs_counts k0;
    imdbs_counts_get(s, &k0);
    /* the advisor's 5: each startup setting a statement of SET's class (statements.other), counted as the SET it is */
    int64_t o0 = pg_stat(&adm, "statements.other");
    static const char *const three[] = {"TimeZone", "Europe/Oslo", "DateStyle", "ISO, YMD", "application_name", "counted"};
    g_pg_set = three, g_pg_nset = 3;
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    g_pg_set = NULL, g_pg_nset = 0;
    PGQ(&c, "SELECT 1 AS one", "T[one:20] D[1] C[SELECT 1] Z[I]");
    close(c.fd);
    int64_t o1 = pg_stat(&adm, "statements.other");
    CHECK(o0 >= 0 && o1 == o0 + 3);
    static const char *const good[] = {"TimeZone", "America/New_York", "datestyle", "ISO, DMY", "application_name",
                                       "caf\xc3\xa9-app", "EXTRA_FLOAT_DIGITS", "3"};
    g_pg_set = good, g_pg_nset = 4;
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    g_pg_set = NULL, g_pg_nset = 0;
    PGQ(&c, "SHOW TimeZone", "T[TimeZone:25] D[America/New_York] C[SHOW] Z[I]");
    PGQ(&c, "SHOW DateStyle", "T[DateStyle:25] D[ISO, DMY] C[SHOW] Z[I]");
    PGQ(&c, "SHOW application_name", "T[application_name:25] D[caf?\?-app] C[SHOW] Z[I]");
    PGQ(&c, "SHOW extra_float_digits", "T[extra_float_digits:25] D[3] C[SHOW] Z[I]");
    static const char *const rep[][2] = {{"TimeZone", "America/New_York"}, {"DateStyle", "ISO, DMY"},
                                         {"application_name", "caf?\?-app"}};
    for (int k = 0; k < 3; k++) { /* the ParameterStatus the engine sent after its apply: the values it decided */
        bool found = false;
        for (int i = 0; i < c.nps; i++) found |= !strcmp(c.psn[i], rep[k][0]) && !strcmp(c.psv[i], rep[k][1]);
        if (!found) test_fail(__FILE__, __LINE__, rep[k][0]);
    }
    /* a SET's ParameterStatus before its ReadyForQuery (PostgreSQL 14's ReportChangedGUCOptions): each reported setting */
    PGQ(&c, "SET TimeZone = 'Europe/Paris'", "C[SET] Z[I]");
    CHECK(!strcmp(pg_ps(&c, "TimeZone"), "Europe/Paris"));
    PGQ(&c, "SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY", "C[SET] Z[I]");
    CHECK(!strcmp(pg_ps(&c, "default_transaction_read_only"), "on"));
    PGQ(&c, "SET DateStyle = 'ISO, YMD'; SET application_name = 'two'", "C[SET] C[SET] Z[I]");
    CHECK(!strcmp(pg_ps(&c, "DateStyle"), "ISO, YMD") && !strcmp(pg_ps(&c, "application_name"), "two"));
    PGQ(&c, "SET application_name = DEFAULT", "C[SET] Z[I]"); /* s107: the startup's value (PostgreSQL's RESET) */
    CHECK(!strcmp(pg_ps(&c, "application_name"), "caf?\?-app"));
    PGQ(&c, "SET TIME ZONE DEFAULT", "C[SET] Z[I]"); /* s107: a RESET, the startup's zone (PostgreSQL's; to probe live) */
    CHECK(!strcmp(pg_ps(&c, "TimeZone"), "America/New_York"));
    close(c.fd);
    /* s97 (D40 #20): a POSIX offset at the startup (pgjdbc's for a JVM in a custom GMT+05:30 zone, written GMT-05:30): taken
     * as PostgreSQL 14 takes it, five and a half hours east, SHOW and ParameterStatus the string as given */
    static const char *const posix[] = {"TimeZone", "GMT-05:30"};
    g_pg_set = posix, g_pg_nset = 1;
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    g_pg_set = NULL, g_pg_nset = 0;
    PGQ(&c, "SHOW TimeZone", "T[TimeZone:25] D[GMT-05:30] C[SHOW] Z[I]");
    {
        bool found = false; /* the ParameterStatus the startup's apply sent */
        for (int i = 0; i < c.nps; i++) found |= !strcmp(c.psn[i], "TimeZone") && !strcmp(c.psv[i], "GMT-05:30");
        SOFT(found);
    }
    PGQ(&c, "SELECT CAST(CAST('2026-01-01 00:00:00+00' AS TIMESTAMPTZ) AS TIMESTAMP) AS w",
        "T[w:1114] D[2026-01-01 05:30:00] C[SELECT 1] Z[I]");
    PGQ(&c, "SET TimeZone = 'GMT+08:00'", "C[SET] Z[I]");
    CHECK(!strcmp(pg_ps(&c, "TimeZone"), "GMT+08:00"));
    PGQ(&c, "SELECT CAST(CAST('2026-01-01 00:00:00+00' AS TIMESTAMPTZ) AS TIMESTAMP) AS w",
        "T[w:1114] D[2025-12-31 16:00:00] C[SELECT 1] Z[I]");
    PGQ(&c, "SET TimeZone = 'CET-1CEST,M3.5.0,M10.5.0/3'", "E[0A000] Z[I]"); /* daylight time: refused by name */
    PGQ(&c, "SHOW TimeZone", "T[TimeZone:25] D[GMT+08:00] C[SHOW] Z[I]");
    close(c.fd);
    /* refusals: each a FATAL at the first request, that request never run (its table never made) */
    static const char *const bad[][2] = {{"timezone", "Nowhere/Bogus"}, {"nosuch_param", "1"}, {"DateStyle", "SQL"},
                                         {"extra_float_digits", "0"}, {"is_superuser", "on"}};
    for (int k = 0; k < 5; k++) {
        g_pg_set = bad[k], g_pg_nset = 1;
        CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
        g_pg_set = NULL, g_pg_nset = 0;
        char lg[512];
        pg_q(&c, "CREATE TABLE refused_t (id INT64 PRIMARY KEY)", lg, sizeof lg, false, NULL);
        if (strncmp(lg, "E[", 2) || !strstr(lg, "EOF")) test_fail(__FILE__, __LINE__, lg);
        close(c.fd);
    }
    /* a refused startup's pipeline in one write: no message after the FATAL runs, a Sync between them or not. Queued whole
     * behind another session's long statement (its client's bytes all read: TIOCOUTQ 0), so the engine meets every message
     * after the FATAL (unqueued, the FATAL's close could leave them unread and the run would pass unseen) */
    imdbc *busy = login_runs("admin", "pw-admin");
    CHECK(busy);
    if (busy) load_rows(busy, 400);
    reply br = {0};
    SOFT(busy && q1(busy, "SET statement_timeout = 30000", &br) == 0 && !br.nerr);
    static const char slow[] = "SELECT COUNT(*) FROM big2 AS a, big2 AS b WHERE a.v + b.v = 99"; /* 2.56e10 pairs: minutes */
    imdbc_stmt bst = {slow, sizeof slow - 1, NULL, 0};
    imdb_err be = {0};
    uint64_t before = started_now(s);
    SOFT(busy && imdbc_query(busy, &bst, 1, &be) == 0);
    wait_started(s, before);
    static const char *const bz[] = {"TimeZone", "Nowhere/Bogus"};
    g_pg_set = bz, g_pg_nset = 1;
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    g_pg_set = NULL, g_pg_nset = 0;
    {
        int fd = c.fd, sp[2];
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0); /* the messages gathered, then written to the server at once */
        c.fd = sp[0];
        const char *sqls[3] = {"CREATE TABLE refused_p1 (id INT64 PRIMARY KEY)", "CREATE TABLE refused_p2 (id INT64 PRIMARY KEY)",
                               "INSERT INTO refused_p0 VALUES (1)"};
        for (int k = 0; k < 3; k++) {
            px_parse(c.fd, "", sqls[k], 0, NULL);
            px_bind(c.fd, "", "", 0, NULL, 0, 0);
            px_exec(c.fd, "", 0);
            pg_send(c.fd, 'S', NULL, 0);
        }
        {
            static const char q3[] = "CREATE TABLE refused_p3 (id INT64 PRIMARY KEY)";
            pg_send(c.fd, 'Q', q3, sizeof q3);
        }
        uint8_t all[4096];
        ssize_t got = read(sp[1], all, sizeof all);
        CHECK(got > 0 && pg_wr(fd, all, (size_t)got) == 0);
        int unread = 1;
        for (int w = 0; w < 2000 && unread; w++)
            if (ioctl(fd, TIOCOUTQ, &unread) || unread) usleep(10000);
        SOFT(!unread);
        imdbs_test_wake_hold(300); /* its thread late to the FATAL's wake: the engine meets the rest still queued (the mutant's run certain) */
        canceller k = {.c = busy};
        atomic_store(&k.stop, false);
        pthread_t th;
        SOFT(pthread_create(&th, NULL, cancel_later, &k) == 0);
        SOFT(read_reply(busy, &br) == 0 && br.err_code == (uint32_t)-IMDB_ERR_CANCELLED); /* the engine free: the pipeline's turn */
        if (br.err_code != (uint32_t)-IMDB_ERR_CANCELLED) fprintf(stderr, "    the long statement: %u %s, %u rows %s\n", br.err_code, br.err, br.nrows, br.text);
        atomic_store(&k.stop, true);
        pthread_join(th, NULL);
        imdbc_close(busy);
        close(sp[0]), close(sp[1]);
        c.fd = fd;
        char lg[512];
        pg_q(&c, NULL, lg, sizeof lg, false, NULL);
        if (strncmp(lg, "E[", 2) || !strstr(lg, "EOF")) test_fail(__FILE__, __LINE__, lg);
        close(c.fd);
    }
    imdbs_test_wake_hold(0);
    /* a role's startup naming a superuser's setting: refused as its SET would be (42501), its place given back */
    static const char *const su[] = {"cross_check", "on"};
    g_pg_set = su, g_pg_nset = 1;
    CHECK(pg_open_retry(&c, "ps", "pw-ps", err, sizeof err, code) == 0);
    g_pg_set = NULL, g_pg_nset = 0;
    PGQ(&c, "SELECT 1 AS one", "E[42501] EOF");
    close(c.fd);
    CHECK(pg_open_retry(&c, "ps", "pw-ps", err, sizeof err, code) == 0); /* role_conns 1: the place comes back */
    PGQ(&c, "SELECT 1 AS one", "T[one:20] D[1] C[SELECT 1] Z[I]");
    close(c.fd);
    /* a role's startup name outside an identifier's characters: unknown (42704) before the role check (its 42501) */
    static const char *const dotted[] = {"my.param", "1"};
    g_pg_set = dotted, g_pg_nset = 1;
    CHECK(pg_open_retry(&c, "ps", "pw-ps", err, sizeof err, code) == 0);
    g_pg_set = NULL, g_pg_nset = 0;
    PGQ(&c, "SELECT 1 AS one", "E[42704] EOF");
    close(c.fd);
    /* the advisor's 6: a role's startup of the settings every role may SET: each taken */
    static const char *const rs[] = {"application_name", "rolecli", "DateStyle", "ISO, YMD", "extra_float_digits", "2",
                                     "TimeZone", "Asia/Tokyo", "client_encoding", "UTF8"};
    g_pg_set = rs, g_pg_nset = 5;
    CHECK(pg_open_retry(&c, "ps", "pw-ps", err, sizeof err, code) == 0);
    g_pg_set = NULL, g_pg_nset = 0;
    PGQ(&c, "SHOW application_name", "T[application_name:25] D[rolecli] C[SHOW] Z[I]");
    PGQ(&c, "SHOW DateStyle", "T[DateStyle:25] D[ISO, YMD] C[SHOW] Z[I]");
    PGQ(&c, "SHOW extra_float_digits", "T[extra_float_digits:25] D[2] C[SHOW] Z[I]");
    PGQ(&c, "SHOW TIME ZONE", "T[TimeZone:25] D[Asia/Tokyo] C[SHOW] Z[I]");
    close(c.fd);
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    PGQ(&c, "SELECT COUNT(*) AS n FROM information_schema.tables WHERE table_name LIKE 'refused%'", "T[n:20] D[1] C[SELECT 1] Z[I]");
    PGQ(&c, "SELECT COUNT(*) AS n FROM big", "T[n:20] D[400] C[SELECT 1] Z[I]");
    PGQ(&c, "SELECT COUNT(*) AS n FROM refused_p0", "T[n:20] D[0] C[SELECT 1] Z[I]");
    close(c.fd);
    imdbs_counts k1;
    for (int w = 0; w < 200; w++) { /* (each counted at its thread's end, after its client read the close) */
        imdbs_counts_get(s, &k1);
        if (k1.ends[IMDBS_END_STARTUP] >= k0.ends[IMDBS_END_STARTUP] + 8) break;
        usleep(10000);
    }
    CHECK(k1.ends[IMDBS_END_STARTUP] == k0.ends[IMDBS_END_STARTUP] + 8 && k1.ends[IMDBS_END_GONE] == k0.ends[IMDBS_END_GONE]); /* (a retried login of the role may be refused meanwhile: refused ends not counted here) */
    if (k1.ends[IMDBS_END_STARTUP] != k0.ends[IMDBS_END_STARTUP] + 8)
        fprintf(stderr, "    startup ends %llu (want 8), gone %llu\n",
                (unsigned long long)(k1.ends[IMDBS_END_STARTUP] - k0.ends[IMDBS_END_STARTUP]),
                (unsigned long long)(k1.ends[IMDBS_END_GONE] - k0.ends[IMDBS_END_GONE]));
    close(adm.fd);
    unserve(db, s);
}

/* slice 3b, the advisor's 4: under group commit, with a group pending (another session's INSERT; no idle sync, the age
 * bound past the test): a refused startup's FATAL is held with the rest, the session gone, and it still arrives at the
 * sync (a gone session's held reply waited for, never dropped); the startup's SET (group-neutral) syncs nothing */
static void t_server_pg_startup_group(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.group_commit = true;
    g_sync = 1;
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, &o);
    CHECK(db);
    if (!db) return;
    pgc a, f, d;
    char err[300], code[8];
    CHECK(pg_open(&a, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    PGQ(&a, "CREATE TABLE gt (id INT64 PRIMARY KEY)", "C[CREATE TABLE] Z[I]");
    imdb_test_group_age(60000000u);
    imdbs_test_no_idle_sync(true);
    imdbs_counts k0, k1;
    imdbs_counts_get(s, &k0);
    static const char ins[] = "INSERT INTO gt VALUES (1)";
    pg_send(a.fd, 'Q', ins, sizeof ins); /* deferred: its reply held to the group's sync */
    static const char *const bz[] = {"TimeZone", "Nowhere/Bogus"};
    g_pg_set = bz, g_pg_nset = 1;
    CHECK(pg_open(&f, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    g_pg_set = NULL, g_pg_nset = 0;
    static const char sel[] = "SELECT 1";
    pg_send(f.fd, 'Q', sel, sizeof sel);
    for (int w = 0; w < 2000; w++) { /* the INSERT's reply and the FATAL held (counted as each is made) */
        imdbs_counts_get(s, &k1);
        if (k1.group_held >= k0.group_held + 2) break;
        usleep(10000);
    }
    CHECK(k1.group_syncs == k0.group_syncs && k1.group_held >= k0.group_held + 2);
    struct pollfd pf = {f.fd, POLLIN, 0};
    CHECK(poll(&pf, 1, 300) == 0); /* the FATAL held, the session gone: nothing yet, not even its close */
    CHECK(pg_open(&d, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    char lg[4096];
    pg_q(&d, "SHOW TABLES", lg, sizeof lg, false, NULL); /* not group-neutral: its start syncs the group */
    CHECK(strstr(lg, "Z[I]") != NULL);
    PGQ(&a, NULL, "C[INSERT 0 1] Z[I]");
    pg_q(&f, NULL, lg, sizeof lg, false, NULL);
    if (strcmp(lg, "E[22000] EOF")) test_fail(__FILE__, __LINE__, lg);
    imdbs_counts_get(s, &k1);
    CHECK(k1.group_syncs == k0.group_syncs + 1);
    imdb_test_group_age(0);
    imdbs_test_no_idle_sync(false);
    close(a.fd), close(f.fd), close(d.fd);
    unserve(db, s);
}

/* N2a slice 3b: --pg-tcp's rules, each held to PostgreSQL 14's verdict, code and words (.work/scratch/fe/s3b/raw:
 * rawtls-pg.out against rawtls-im.out): a plaintext startup refused (28000) before any SASL; bytes behind an SSLRequest
 * refused before any S (08P01; never read as the TLS session's: no SASL, no login); an SSLRequest inside TLS (0A000); ALPN
 * "imdbwir1" refused at the handshake, "postgresql" or none taken; a CancelRequest in plaintext or inside TLS closed
 * silently; SCRAM-SHA-256-PLUS (tls-server-end-point) and n,, logged in, y,, while PLUS is offered (28000), a wrong
 * endpoint (28000), another binding type and p= under plain SCRAM (08P01) refused, each counted by binding; the crossings
 * (an IMDBWIR1 client on the v3 port, an SSLRequest on IMDBWIR1's); then --pg-channel-binding require: PLUS alone */
static int pg_tcp_raw(uint16_t port)
{
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in s4;
    memset(&s4, 0, sizeof s4);
    s4.sin_family = AF_INET, s4.sin_port = htons(port), s4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (fd >= 0 && connect(fd, (struct sockaddr *)&s4, sizeof s4)) close(fd), fd = -1;
    if (fd >= 0) pg_ssl_drop(fd);
    return fd;
}

static size_t pg_startup_pkt(uint8_t *p, const char *user)
{
    size_t o = 8;
    put32(p + 4, 196608);
    const char *kv[] = {"user", user, "database", "imagedb"};
    for (int i = 0; i < 4; i++) memcpy(p + o, kv[i], strlen(kv[i]) + 1), o += strlen(kv[i]) + 1;
    p[o++] = 0;
    put32(p, (uint32_t)o);
    return o;
}

/* the next message an ErrorResponse of code, then the close; anything else before it (an R: SASL) a failure */
static bool pg_fatal_then_eof(int fd, const char *code, char *msg, size_t mn)
{
    char t;
    uint8_t *b = NULL;
    uint32_t n;
    if (pg_msg(fd, &t, &b, &n, false) || t != 'E') return free(b), false;
    char c[8];
    pg_field(b, n, 'C', c, sizeof c), pg_field(b, n, 'M', msg, mn);
    free(b);
    uint8_t x;
    return !strcmp(c, code) && pg_rd(fd, &x, 1, false) == 1;
}

static void t_server_pg_tls_rules(void)
{
    g_tcp = true, g_pg_tls = true; /* both TCP listeners: the crossings */
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, NULL);
    g_tcp = false;
    CHECK(db);
    if (!db) {
        g_pg_tls = false;
        return;
    }
    imdbs_counts k0, k1;
    imdbs_counts_get(s, &k0);
    uint8_t p[600];
    char m[300], err[300], code[8];
    /* a plaintext startup on TCP: 28000 before any SASL */
    int fd = pg_tcp_raw(g_pg_port);
    size_t n = pg_startup_pkt(p, "admin");
    CHECK(fd >= 0 && !pg_wr(fd, p, n) && pg_fatal_then_eof(fd, "28000", m, sizeof m) &&
          strstr(m, "user \"admin\", database \"imagedb\", no encryption"));
    close(fd);
    /* bytes behind an SSLRequest: no S, 08P01, no SASL */
    fd = pg_tcp_raw(g_pg_port);
    put32(p, 8), put32(p + 4, 80877103);
    n = 8 + pg_startup_pkt(p + 8, "admin");
    CHECK(fd >= 0 && !pg_wr(fd, p, n) && pg_fatal_then_eof(fd, "08P01", m, sizeof m) &&
          !strcmp(m, "received unencrypted data after SSL request"));
    close(fd);
    imdbs_counts_get(s, &k1);
    CHECK(k1.logins == k0.logins); /* (with or without the peek: no login came of the bytes, no SASL was sent: R never read) */
    /* an SSLRequest inside TLS: 0A000 */
    fd = pg_tcp_raw(g_pg_port);
    uint8_t a = 0;
    put32(p, 8), put32(p + 4, 80877103);
    CHECK(fd >= 0 && !pg_wr(fd, p, 8) && !pg_rd(fd, &a, 1, false) && a == 'S' && !pg_tls_start(fd) && !pg_wr(fd, p, 8) &&
          pg_fatal_then_eof(fd, "0A000", m, sizeof m));
    close(fd);
    /* a GSSENCRequest inside TLS: 0A000, 1234.5680 (PostgreSQL 14's) */
    fd = pg_tcp_raw(g_pg_port);
    CHECK(fd >= 0 && !pg_wr(fd, p, 8) && !pg_rd(fd, &a, 1, false) && a == 'S' && !pg_tls_start(fd));
    put32(p, 8), put32(p + 4, 80877104);
    CHECK(fd >= 0 && !pg_wr(fd, p, 8) && pg_fatal_then_eof(fd, "0A000", m, sizeof m) && strstr(m, "1234.5680"));
    if (fd >= 0) close(fd);
    put32(p, 8), put32(p + 4, 80877103);
    /* CancelRequests, in plaintext and inside TLS: closed with nothing sent */
    put32(p, 16), put32(p + 4, 80877102), put32(p + 8, 12345), put32(p + 12, 678);
    fd = pg_tcp_raw(g_pg_port);
    CHECK(fd >= 0 && !pg_wr(fd, p, 16) && pg_rd(fd, &a, 1, false) == 1);
    close(fd);
    fd = pg_tcp_raw(g_pg_port);
    uint8_t q[8];
    put32(q, 8), put32(q + 4, 80877103);
    CHECK(fd >= 0 && !pg_wr(fd, q, 8) && !pg_rd(fd, &a, 1, false) && a == 'S' && !pg_tls_start(fd) && !pg_wr(fd, p, 16) &&
          pg_rd(fd, &a, 1, false) == 1);
    close(fd);
    /* ALPN: imdbwir1 refused at the handshake, postgresql taken */
    fd = pg_tcp_raw(g_pg_port);
    g_pg_alpn = "imdbwir1";
    CHECK(fd >= 0 && !pg_wr(fd, q, 8) && !pg_rd(fd, &a, 1, false) && a == 'S' && pg_tls_start(fd) != 0);
    close(fd);
    g_pg_alpn = "postgresql";
    pgc c;
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    close(c.fd);
    g_pg_alpn = NULL;
    /* the bindings */
    g_pg_mech = "SCRAM-SHA-256-PLUS", g_pg_gs2 = "p=tls-server-end-point,,";
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0 &&
          !strcmp(g_pg_mechs, "SCRAM-SHA-256-PLUS|SCRAM-SHA-256|"));
    PGQ(&c, "SELECT 1 AS one", "T[one:20] D[1] C[SELECT 1] Z[I]");
    close(c.fd);
    g_pg_mech = NULL, g_pg_gs2 = NULL; /* n,,: no binding, taken */
    CHECK(pg_open(&c, "plain", "pw", false, err, sizeof err, code) == 0);
    close(c.fd);
    static const struct { const char *mech, *gs2; bool bad; int shape; const char *code, *msg; } no[] = {
        {"SCRAM-SHA-256", "y,,", false, 0, "28000", "SCRAM channel binding negotiation error"},
        {"SCRAM-SHA-256-PLUS", "p=tls-server-end-point,,", true, 0, "28000", "SCRAM channel binding check failed"},
        {"SCRAM-SHA-256-PLUS", "p=tls-server-end-point,,", false, 1, "28000", "SCRAM channel binding check failed"},
        {"SCRAM-SHA-256-PLUS", "p=tls-server-end-point,,", false, 2, "28000", "SCRAM channel binding check failed"},
        {"SCRAM-SHA-256", "n,,", false, 3, "08P01", "unexpected SCRAM channel-binding attribute in client-final-message"},
        {"SCRAM-SHA-256-PLUS", "p=tls-unique,,", false, 0, "08P01", "unsupported SCRAM channel-binding type \"tls-unique\""},
        {"SCRAM-SHA-256", "p=tls-server-end-point,,", false, 0, "08P01", "malformed SCRAM message"},
        {"SCRAM-SHA-1", "n,,", false, 0, "08P01", "client selected an invalid SASL authentication mechanism"},
    };
    for (size_t i = 0; i < sizeof no / sizeof *no; i++) {
        g_pg_mech = no[i].mech, g_pg_gs2 = no[i].gs2, g_pg_badep = no[i].bad, g_pg_cshape = no[i].shape;
        int r = pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code);
        if (r == 0 || strcmp(code, no[i].code) || strcmp(err, no[i].msg)) {
            snprintf(m, sizeof m, "%s %s: rc %d, %s %s", no[i].mech, no[i].gs2, r, code, err);
            test_fail(__FILE__, __LINE__, m);
        }
        if (c.fd >= 0) close(c.fd);
    }
    g_pg_mech = NULL, g_pg_gs2 = NULL, g_pg_badep = false, g_pg_cshape = 0;
    /* the crossings: IMDBWIR1's client on the v3 port, an SSLRequest on IMDBWIR1's */
    char port[8];
    snprintf(port, sizeof port, "%u", (unsigned)g_pg_port);
    imdbc_tls tl = {NULL, g_pin};
    imdbc *ic = NULL;
    imdb_err e = {0};
    CHECK(imdbc_connect_tcp("127.0.0.1", port, &tl, "admin", "pw-admin", 8, &ic, &e) != 0);
    if (ic) imdbc_close(ic);
    fd = pg_tcp_raw(g_port);
    a = 0;
    CHECK(fd >= 0 && !pg_wr(fd, q, 8) && (pg_rd(fd, &a, 1, false) != 0 || a != 'S'));
    close(fd);
    for (int w = 0; w < 200; w++) { /* (a login is counted before its verdict is written; the refusals' too) */
        imdbs_counts_get(s, &k1);
        if (k1.pg_tls_plus >= k0.pg_tls_plus + 1 && k1.pg_cb_refused >= k0.pg_cb_refused + 4) break;
        usleep(10000);
    }
    CHECK(k1.pg_tls_plus == k0.pg_tls_plus + 1 && k1.pg_tls_unbound == k0.pg_tls_unbound + 2 &&
          k1.pg_cb_refused == k0.pg_cb_refused + 4); /* PLUS; n,, twice (ALPN postgresql's and plain's); y,, and three checks */
    unserve(db, s);
    /* --pg-channel-binding require: PLUS alone offered, plain SCRAM refused */
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.pg_cb_require = true;
    db = serve_pg(&s, &o);
    CHECK(db);
    if (db) {
        imdbs_counts_get(s, &k0);
        CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) != 0 && !strcmp(code, "08P01") &&
              !strcmp(g_pg_mechs, "SCRAM-SHA-256-PLUS|"));
        if (c.fd >= 0) close(c.fd);
        g_pg_mech = "SCRAM-SHA-256-PLUS", g_pg_gs2 = "p=tls-server-end-point,,";
        CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
        PGQ(&c, "SELECT 1 AS one", "T[one:20] D[1] C[SELECT 1] Z[I]");
        close(c.fd);
        g_pg_mech = NULL, g_pg_gs2 = NULL;
        imdbs_counts_get(s, &k1);
        CHECK(k1.pg_cb_refused == k0.pg_cb_refused + 1 && k1.pg_tls_plus == k0.pg_tls_plus + 1);
        unserve(db, s);
    }
    g_pg_tls = false;
}

/* N2a slice 3b: the binary's --pg-tcp and --pg-channel-binding: require without --pg-tcp refused at the start (exit 1, its
 * words on stderr), another value a usage error (exit 2); with --pg-tcp 127.0.0.1:0 its port printed on stdout, an
 * SSLRequest answered S, the handshake made, and under require SCRAM-SHA-256-PLUS alone offered */
static int bin_pg(const char *bin, const char *const *argv, char *out, size_t on)
{
    int pf[2];
    if (pipe(pf)) return -1;
    pid_t pid = fork();
    if (pid == 0) {
        dup2(pf[1], 1), dup2(pf[1], 2);
        close(pf[0]), close(pf[1]);
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        char *av[24];
        size_t i = 0;
        for (; argv[i] && i < 23; i++) memcpy(&av[i], &argv[i], sizeof av[i]); /* (execv's array: the pointers as they are) */
        av[i] = NULL;
        execv(bin, av);
        _exit(127);
    }
    close(pf[1]);
    size_t o = 0;
    out[0] = 0;
    for (int w = 0; w < 500 && o + 1 < on; w++) { /* its output until the port's line or its exit */
        struct pollfd p = {pf[0], POLLIN, 0};
        if (poll(&p, 1, 20) > 0) {
            ssize_t k = read(pf[0], out + o, on - 1 - o);
            if (k <= 0) break;
            o += (size_t)k, out[o] = 0;
        }
        if (strstr(out, "PostgreSQL's protocol on tcp port")) break;
    }
    close(pf[0]);
    return pid;
}

static void t_server_binary_pg(void)
{
    char exe[4096], bin[4200];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
    CHECK(n > 0);
    if (n <= 0) return;
    exe[n] = 0;
    char *slash = strrchr(exe, '/');
    if (!slash) return;
    *slash = 0;
    snprintf(bin, sizeof bin, "%s/imagedb-server", exe);
    const char *dir = test_tmpdir();
    char dbdir[300], sdir[300], sock[300];
    snprintf(dbdir, sizeof dbdir, "%s/db", dir);
    snprintf(sdir, sizeof sdir, "%s/sd", dir);
    snprintf(sock, sizeof sock, "%s/s", dir);
    snprintf(g_pg_ca, sizeof g_pg_ca, "%s/tls/ca.crt", sdir);
    imdb_err e = {0};
    CHECK(mkdir(sdir, 0700) == 0 && imdbt_cert_make(sdir, NULL, 0, g_pin, &e) == 0);
    CHECK_OK(imdb_init(dbdir, false, NULL, &e));
    char out[4096];
    int st = 0;
    const char *a1[] = {bin, dbdir, "--socket", sock, "--server-dir", sdir, "--nosync", "--pg-channel-binding", "require", NULL};
    pid_t pid = bin_pg(bin, a1, out, sizeof out);
    CHECK(pid > 0 && waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 1 && strstr(out, "needs --pg-tcp"));
    const char *a2[] = {bin, dbdir, "--socket", sock, "--server-dir", sdir, "--nosync", "--pg-channel-binding", "always", NULL};
    pid = bin_pg(bin, a2, out, sizeof out);
    CHECK(pid > 0 && waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 2);
    const char *a3[] = {bin, dbdir, "--socket", sock, "--server-dir", sdir, "--nosync", "--pg-tcp", "127.0.0.1:0",
                        "--pg-channel-binding", "require", NULL};
    pid = bin_pg(bin, a3, out, sizeof out);
    const char *at = strstr(out, "PostgreSQL's protocol on tcp port ");
    CHECK(pid > 0 && at);
    if (pid > 0 && at) {
        uint16_t port = (uint16_t)atoi(at + strlen("PostgreSQL's protocol on tcp port "));
        int fd = pg_tcp_raw(port);
        uint8_t q[8], a = 0, p[600];
        put32(q, 8), put32(q + 4, 80877103);
        CHECK(fd >= 0 && !pg_wr(fd, q, 8) && !pg_rd(fd, &a, 1, false) && a == 'S' && !pg_tls_start(fd));
        size_t pn = pg_startup_pkt(p, "nobody");
        char t;
        uint8_t *b = NULL;
        uint32_t bn = 0;
        CHECK(!pg_wr(fd, p, pn) && !pg_msg(fd, &t, &b, &bn, false) && t == 'R' && bn >= 4 && be32(b) == 10 &&
              bn == 4 + sizeof "SCRAM-SHA-256-PLUS" + 1 && !strcmp((const char *)b + 4, "SCRAM-SHA-256-PLUS"));
        free(b);
        if (fd >= 0) close(fd);
        SOFT(stop_with(pid, SIGTERM) == 0);
    }
}

/* N2a slice 3b: a certificate not signed with SHA-256 (tls-server-end-point cannot be computed, RFC 5929): PLUS never
 * offered, so y,, (a client that could bind) is taken and n,, too, both unbound; --pg-channel-binding require refused at
 * the start */
static void t_server_pg_tls_sha384(void)
{
    g_pg_tls = true, g_pg_sha384 = true;
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, NULL);
    CHECK(db);
    if (db) {
        imdbs_counts k0, k1;
        imdbs_counts_get(s, &k0);
        pgc c;
        char err[300], code[8];
        g_pg_gs2 = "y,,";
        CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0 && !strcmp(g_pg_mechs, "SCRAM-SHA-256|"));
        if (c.fd >= 0) close(c.fd);
        g_pg_gs2 = NULL;
        CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
        if (c.fd >= 0) close(c.fd);
        g_pg_mech = "SCRAM-SHA-256-PLUS", g_pg_gs2 = "p=tls-server-end-point,,"; /* not offered: an invalid mechanism */
        CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) != 0 && !strcmp(code, "08P01"));
        if (c.fd >= 0) close(c.fd);
        g_pg_mech = NULL, g_pg_gs2 = NULL;
        imdbs_counts_get(s, &k1);
        CHECK(k1.pg_tls_unbound == k0.pg_tls_unbound + 2 && k1.pg_tls_plus == k0.pg_tls_plus);
        unserve(db, s);
    }
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.pg_cb_require = true;
    g_pg_sha384 = true;
    db = serve_pg(&s, &o); /* require: the start refused (the certificate cannot bind) */
    CHECK(!db);
    if (db) unserve(db, s);
    g_pg_tls = false;
}

/* N2a slice 3b: --pg-tcp's pre-auth: a client stalled after the S, and one that sent nothing, each dropped at the pre-auth
 * timeout, their slots given back (tcp.authenticating 0); one address's authenticating bound shared by both TCP listeners
 * (--preauth-per-addr 2: two stalled on the v3 port, then one on IMDBWIR1's waits, and takes its turn once they go) */
static void t_server_pg_tls_preauth(void)
{
    g_tcp = true, g_pg_tls = true;
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.preauth_ms = 1500;
    o.preauth_per_addr = 2;
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, &o);
    g_tcp = false;
    CHECK(db);
    if (!db) {
        g_pg_tls = false;
        return;
    }
    uint8_t q[8], a = 0;
    put32(q, 8), put32(q + 4, 80877103);
    int f1 = pg_tcp_raw(g_pg_port); /* stalled after the S */
    CHECK(f1 >= 0 && !pg_wr(f1, q, 8) && !pg_rd(f1, &a, 1, false) && a == 'S');
    int f2 = pg_tcp_raw(g_pg_port); /* stalled before anything */
    imdbs_counts k;
    for (int w = 0; w < 200; w++) { /* both authenticating (their slots taken) */
        imdbs_counts_get(s, &k);
        if (k.tcp_authing == 2) break;
        usleep(10000);
    }
    CHECK(f2 >= 0 && k.tcp_authing == 2);
    int f3 = pg_tcp_raw(g_port); /* IMDBWIR1's TCP from the same address: waits for a slot */
    for (int w = 0; w < 200; w++) {
        imdbs_counts_get(s, &k);
        if (k.tcp_waiting == 1) break;
        usleep(10000);
    }
    CHECK(f3 >= 0 && k.tcp_waiting == 1 && k.tcp_authing == 2);
    uint64_t t0 = imdb_mono_ns();
    CHECK(pg_rd(f1, &a, 1, false) == 1 && pg_rd(f2, &a, 1, false) == 1); /* both dropped at the pre-auth timeout */
    uint64_t ms = (imdb_mono_ns() - t0) / 1000000u;
    CHECK(ms < 5000);
    for (int w = 0; w < 300; w++) { /* the waiting one took its turn: authenticating, then dropped in its own time */
        imdbs_counts_get(s, &k);
        if (k.tcp_waiting == 0) break;
        usleep(10000);
    }
    CHECK(k.tcp_waiting == 0);
    CHECK(pg_rd(f3, &a, 1, false) != 0); /* (it sent nothing: dropped at its own timeout, or its TLS refused) */
    for (int w = 0; w < 300; w++) {
        imdbs_counts_get(s, &k);
        if (k.tcp_authing == 0) break;
        usleep(10000);
    }
    CHECK(k.tcp_authing == 0); /* every slot given back */
    close(f1), close(f2), close(f3);
    pgc c;
    char err[300], code[8];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0); /* the listener serves on */
    if (c.fd >= 0) close(c.fd);
    unserve(db, s);
    g_pg_tls = false;
}

/* N2a slice 3b: PostgreSQL's CancelRequest: a long statement on one session; a CancelRequest naming it with another key
 * changes nothing (the statement runs on: no reply), with its BackendKeyData's key cancels it (57014, the session then
 * answering), each request closed unanswered; over TLS (the twin) the CancelRequest in plaintext on TCP, as pgjdbc and
 * libpq 14 send it */
static bool g_pg_cancel_tls; /* the next CancelRequests inside TLS (an SSLRequest, S, the handshake: libpq 17's cancel_safe) */
static unsigned g_pg_cancels_sent; /* CancelRequests the tests sent (each a connection ending as IMDBS_END_CANCEL) */
static void pg_cancel_req(uint32_t pid, uint32_t key)
{
    int fd;
    if (g_pg_tls) {
        fd = pg_tcp_raw(g_pg_port);
        if (fd >= 0 && g_pg_cancel_tls) {
            uint8_t q[8], a = 0;
            put32(q, 8), put32(q + 4, 80877103);
            CHECK(!pg_wr(fd, q, 8) && !pg_rd(fd, &a, 1, false) && a == 'S' && !pg_tls_start(fd));
        }
    } else {
        fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        struct sockaddr_un sa;
        memset(&sa, 0, sizeof sa);
        sa.sun_family = AF_UNIX;
        snprintf(sa.sun_path, sizeof sa.sun_path, "%s", g_pgsock);
        if (fd >= 0 && connect(fd, (struct sockaddr *)&sa, sizeof sa)) close(fd), fd = -1;
    }
    uint8_t p[16], a;
    put32(p, 16), put32(p + 4, 80877102), put32(p + 8, pid), put32(p + 12, key);
    CHECK(fd >= 0 && !pg_wr(fd, p, 16) && pg_rd(fd, &a, 1, false) == 1); /* never answered: closed */
    g_pg_cancels_sent++;
    if (fd >= 0) close(fd);
}

static void t_server_pg_cancel(void)
{
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, NULL);
    CHECK(db);
    if (!db) return;
    imdbc *loader = login_runs("admin", "pw-admin");
    CHECK(loader);
    if (loader) load_rows(loader, 400), imdbc_close(loader);
    pgc c;
    char err[300], code[8];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0 && c.pid > 0);
    PGQ(&c, "SET statement_timeout = 60000", "C[SET] Z[I]");
    imdbs_counts k0, k1;
    imdbs_counts_get(s, &k0);
    uint64_t before = started_now(s);
    static const char slow[] = "SELECT COUNT(*) FROM big2 AS a, big2 AS b WHERE a.v + b.v = 99"; /* minutes */
    pg_send(c.fd, 'Q', slow, sizeof slow);
    wait_started(s, before);
    unsigned sent0 = g_pg_cancels_sent;
    pg_cancel_req(c.pid, c.key ^ 1u); /* another key: nothing */
    pg_cancel_req(c.pid + 1000u, c.key); /* another session's id: nothing */
    struct pollfd pf = {c.fd, POLLIN, 0};
    CHECK(poll(&pf, 1, 300) == 0); /* still running: no reply */
    uint64_t t0 = imdb_mono_ns();
    pg_cancel_req(c.pid, c.key);
    PGQ(&c, NULL, "E[57014] Z[I]");
    CHECK((imdb_mono_ns() - t0) / 1000000u < 10000);
    PGQ(&c, "SELECT 1 AS one", "T[one:20] D[1] C[SELECT 1] Z[I]"); /* the session goes on */
    imdbs_counts_get(s, &k1);
    CHECK(k1.cancels == k0.cancels + 1 && k1.refusals == k0.refusals); /* (a CancelRequest is no refused login) */
    pg_cancel_req(c.pid, c.key); /* idle: nothing */
    PGQ(&c, "SELECT 2 AS two", "T[two:20] D[2] C[SELECT 1] Z[I]");
    if (g_pg_tls) { /* over TLS: a CancelRequest inside TLS too (libpq 17's cancel_safe; the one above in plaintext, pgjdbc's) */
        before = started_now(s);
        pg_send(c.fd, 'Q', slow, sizeof slow);
        wait_started(s, before);
        g_pg_cancel_tls = true;
        pg_cancel_req(c.pid, c.key ^ 1u); /* another key, inside TLS: nothing */
        CHECK(poll(&pf, 1, 300) == 0);
        pg_cancel_req(c.pid, c.key);
        g_pg_cancel_tls = false;
        PGQ(&c, NULL, "E[57014] Z[I]");
        imdbs_counts_get(s, &k1);
        CHECK(k1.cancels == k0.cancels + 2);
    }
    for (int w = 0; w < 300; w++) { /* (D40 #24) each CancelRequest's connection ends as a cancel, none as unauth */
        imdbs_counts_get(s, &k1);
        if (k1.ends[IMDBS_END_CANCEL] >= k0.ends[IMDBS_END_CANCEL] + (g_pg_cancels_sent - sent0)) break;
        usleep(10000);
    }
    CHECK(k1.ends[IMDBS_END_CANCEL] == k0.ends[IMDBS_END_CANCEL] + (g_pg_cancels_sent - sent0) && k1.ends[IMDBS_END_UNAUTH] == k0.ends[IMDBS_END_UNAUTH]);
    close(c.fd);
    unserve(db, s);
}

/* N2a slice 3b: a TIMESTAMP parameter's text
 with a numeric offset after the time (pgjdbc's setTimestamp: the JVM's
 * offset) taken as PostgreSQL's input takes it, the offset ignored; a TIMESTAMPTZ's applied; a zone's name refused */
static void t_server_pg_ts_offset(void)
{
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, NULL);
    CHECK(db);
    if (!db) return;
    pgc c;
    char err[300], code[8];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    PGQ(&c, "CREATE TABLE tt (id INT64 PRIMARY KEY, ts TIMESTAMP, tz TIMESTAMPTZ, d DATE, t TIME)", "C[CREATE TABLE] Z[I]");
    px_parse(c.fd, "ins", "INSERT INTO tt VALUES ($1, $2, $3, $4, $5)", 0, NULL);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 Z[I]");
    static const char *const rows[][5] = { /* pgjdbc's forms: setTimestamp's, setDate's (a space, then the offset), setTime's */
        {"1", "2026-11-11 12:34:56.789012+05", "2026-11-11 12:34:56.789012+05", "2026-11-11 +05", "12:34:56.789+05"},
        {"2", "2026-11-11 12:34:56+05:30", "2026-11-11 12:34:56+05:30", "2026-11-12 +05:30", "12:34:56+05:30"},
        {"3", "2026-11-11 12:34:56-03:30:15", "2026-11-11 12:34:56-03:30:15", "2026-11-13 -03:30:15", "23:59:59-03:30:15"},
        {"4", "2026-11-11 12:34:56", "2026-11-11 12:34:56", "2026-11-14", "00:00:00"},
    };
    for (int k = 0; k < 4; k++) {
        px_bind(c.fd, "", "ins", 5, rows[k], 0, 0);
        px_exec(c.fd, "", 0);
        pg_send(c.fd, 'S', NULL, 0);
        PGQ(&c, NULL, "2 C[INSERT 0 1] Z[I]");
    }
    PGQ(&c, "SELECT id, ts, tz, d, t FROM tt ORDER BY id",
        "T[id:20 ts:1114 tz:1184 d:1082 t:1083] D[1|2026-11-11 12:34:56.789012|2026-11-11 07:34:56.789012+00|2026-11-11|12:34:56.789] "
        "D[2|2026-11-11 12:34:56|2026-11-11 07:04:56+00|2026-11-12|12:34:56] D[3|2026-11-11 12:34:56|2026-11-11 16:05:11+00|2026-11-13|23:59:59] "
        "D[4|2026-11-11 12:34:56|2026-11-11 12:34:56+00|2026-11-14|00:00:00] C[SELECT 4] Z[I]");
    static const char *const bad[][5] = {{"5", "2026-11-11 12:34:56 Asia/Tokyo", "2026-11-11 12:34:56", "2026-11-11", "00:00:00"},
                                         {"6", "2026-11-11 12:34:56+05:", "2026-11-11 12:34:56", "2026-11-11", "00:00:00"},
                                         {"7", "2026-11-11 12:34:56+5", "2026-11-11 12:34:56", "2026-11-11", "00:00:00"},
                                         {"8", "2026-11-11 12:34:56", "2026-11-11 12:34:56", "2026-11-11  +05", "00:00:00"},
                                         {"9", "2026-11-11 12:34:56", "2026-11-11 12:34:56", "2026-11-11", "12:34:56 +05"}};
    for (int k = 0; k < 5; k++) {
        px_bind(c.fd, "", "ins", 5, bad[k], 0, 0);
        px_exec(c.fd, "", 0);
        pg_send(c.fd, 'S', NULL, 0);
        PGQ(&c, NULL, "E[22007] Z[I]"); /* s90 (L1): a date's or time's text (imagedb's rule: PostgreSQL ignores a zone) */
    }
    close(c.fd);
    unserve(db, s);
}

/* N2a slice 3b: a Parse's declared types answered as declared by ParameterDescription (PostgreSQL's: pgjdbc's setString
 * declares VARCHAR, 1043, for a TEXT column and refuses another OID back), the engine's for the undeclared */
/* s90 (L1): a failing statement of each condition through the v3 front end, its SQLSTATE PostgreSQL 14's for the same
 * statement (s90/errors2.sql and errors3.sql against a private postgres:14: errors2-pg.out, errors3-pg.out); every row its own check (a table: a
 * mismatch names its statement); then a condition never outlives its ERROR (the next failure of no condition the code's) */
/* L2 (s90): IMDBWIR1's ERROR carries PostgreSQL's SQLSTATE, the one the v3 front end gives (server_pg_errors' corpus, each
 * PostgreSQL 14's for the same statement): through the C client; a batch's failing statement's; a cancel's 57014; a
 * conflict's 40001 */
static void t_server_errors_sqlstate(void)
{
    imdbs *s = NULL;
    imdb_db *db = serve(&s, NULL);
    CHECK(db);
    if (!db) return;
    imdbc *c = login("admin", "pw-admin");
    SOFT(c);
    if (!c) {
        unserve(db, s);
        return;
    }
    reply r;
    static const char *const setup[] = {
        "CREATE TABLE p (id INT64 PRIMARY KEY, a INT64 UNIQUE, s VARCHAR(3), n INT64 NOT NULL DEFAULT 0, c INT64 CHECK (c > 0))",
        "CREATE TABLE ch (id INT64 PRIMARY KEY, pid INT64 REFERENCES p (id))",
        "INSERT INTO p (id, a) VALUES (1, 1)",
        "INSERT INTO ch VALUES (1, 1)",
    };
    for (size_t i = 0; i < sizeof setup / sizeof *setup; i++) SOFT(q1(c, setup[i], &r) == 0 && r.nerr == 0);
    static const struct {
        const char *sql, *state;
    } k[] = {
        {"INSERT INTO p (id) VALUES (1)", "23505"},          {"INSERT INTO ch VALUES (2, 99)", "23503"},
        {"DELETE FROM p WHERE id = 1", "23503"},             {"INSERT INTO p (id, n) VALUES (3, NULL)", "23502"},
        {"INSERT INTO p (id, c) VALUES (4, -1)", "23514"},   {"SELECT * FROM nosuch", "42P01"},
        {"SELECT nocol FROM p", "42703"},                    {"SELECT nofn(1)", "42883"},
        {"CREATE TABLE p (id INT64 PRIMARY KEY)", "42P07"}, {"SELECT 1 / 0", "22012"},
        {"SELECT 9223372036854775807 + 1", "22003"},         {"INSERT INTO p (id, s) VALUES (5, 'abcd')", "22001"},
        {"SELEC 1", "42601"},                                {"DROP ROLE norole", "42704"},
    };
    int bad = 0;
    for (size_t i = 0; i < sizeof k / sizeof *k; i++) {
        q1(c, k[i].sql, &r);
        if (r.nerr != 1 || strcmp(r.err_state, k[i].state)) {
            fprintf(stderr, "    %s: %u errors, %s, want %s\n", k[i].sql, r.nerr, r.err_state, k[i].state);
            bad++;
        }
    }
    SOFT(bad == 0);
    /* a batch: the failing statement's (its index), the earlier ones done */
    imdbc_stmt b[2] = {{"SELECT 1", 8, NULL, 0}, {"SELECT * FROM nosuch", 20, NULL, 0}};
    imdb_err e = {0};
    SOFT(imdbc_query(c, b, 2, &e) == 0 && read_reply(c, &r) == 0 && r.nerr == 1 && r.err_index == 1 &&
         !strcmp(r.err_state, "42P01"));
    imdbc_close(c);
    unserve(db, s);
}

static void t_server_pg_errors(void)
{
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, NULL);
    CHECK(db);
    if (!db) return;
    pgc c;
    char err[300], code[8];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    static const char *const setup[] = {
        "CREATE TABLE p (id BIGINT PRIMARY KEY, a BIGINT UNIQUE, s VARCHAR(3), n BIGINT NOT NULL DEFAULT 0, c BIGINT CHECK (c > 0), d DATE)",
        "CREATE TABLE ch (id BIGINT PRIMARY KEY, pid BIGINT REFERENCES p (id))",
        "CREATE VIEW pv AS SELECT id FROM p",
        "INSERT INTO p (id, a) VALUES (1, 1)",
        "INSERT INTO ch VALUES (1, 1)",
        "CREATE SEQUENCE sq",
        "CREATE TABLE sm (id BIGINT PRIMARY KEY, v SMALLINT)",
        "CREATE TYPE mood AS ENUM ('ok')",
        "CREATE TABLE du (id BIGINT PRIMARY KEY, x BIGINT)",
        "INSERT INTO du VALUES (1, 5), (2, 5)",
        "CREATE VIEW pva AS SELECT id, a FROM p",
    };
    for (size_t i = 0; i < sizeof setup / sizeof *setup; i++) {
        char lg[512];
        pg_q(&c, setup[i], lg, sizeof lg, false, NULL);
        SOFT(lg[0] == 'C');
    }
    static const struct {
        const char *sql, *state;
    } k[] = {
        {"INSERT INTO p (id) VALUES (1)", "23505"},
        {"INSERT INTO p (id, a) VALUES (2, 1)", "23505"},
        {"INSERT INTO ch VALUES (2, 99)", "23503"},
        {"DELETE FROM p WHERE id = 1", "23503"},
        {"INSERT INTO p (id, n) VALUES (3, NULL)", "23502"},
        {"INSERT INTO p (id, c) VALUES (4, -1)", "23514"},
        {"SELECT * FROM nosuch", "42P01"},
        {"INSERT INTO nosuch VALUES (1)", "42P01"},
        {"SELECT nocol FROM p", "42703"},
        {"SELECT nofn(1)", "42883"},
        {"DROP INDEX noix", "42704"},
        {"DROP SEQUENCE nosq", "42P01"},
        {"DROP VIEW nov", "42P01"},
        {"DROP TABLE nosuch", "42P01"},
        {"DROP ROLE norole", "42704"},
        {"DROP TYPE notype", "42704"},
        {"CREATE TABLE p (id BIGINT PRIMARY KEY)", "42P07"},
        {"CREATE VIEW p AS SELECT 1 AS x", "42P07"},
        {"CREATE INDEX p_a_key ON p (a)", "42P07"},
        {"CREATE SEQUENCE sq", "42P07"},
        {"CREATE TYPE mood AS ENUM ('x')", "42710"},
        {"ALTER TABLE p ADD COLUMN a BIGINT", "42701"},
        {"DROP TABLE p", "2BP01"},
        {"DROP TABLE pv", "42809"},
        {"SELECT 1 / 0", "22012"},
        {"SELECT 9223372036854775807 + 1", "22003"},
        {"INSERT INTO sm VALUES (1, 40000)", "22003"},
        {"SELECT CAST('abc' AS BIGINT)", "22P02"},
        {"SELECT CAST('2026-13-45' AS DATE)", "22008"},
        {"INSERT INTO p (id, s) VALUES (5, 'abcd')", "22001"},
        {"SELECT id FROM p JOIN ch ON p.id = ch.pid", "42702"},
        {"CREATE TABLE mood (id BIGINT PRIMARY KEY)", "42710"},
        {"ALTER TABLE p ADD CONSTRAINT p_c_check CHECK (c > 1)", "42710"},
        {"ALTER TABLE p DROP CONSTRAINT nosuch", "42704"},
        {"ALTER TABLE p ALTER COLUMN s SET NOT NULL", "23502"},
        {"CREATE UNIQUE INDEX du_x ON du (x)", "23505"},
        {"ALTER TABLE p ADD CONSTRAINT ck2 CHECK (id > 5)", "23514"},
        {"SET nosuch_setting = 1", "42704"},
        {"SELECT x.id FROM p", "42P01"},
        {"SELECT CAST('20x6-01-01' AS DATE)", "22007"},
        {"INSERT INTO p (id, d) VALUES (9, 'notadate')", "22007"},
        {"INSERT INTO p (id, a) VALUES (10, 'abc')", "22P02"},
        {"ALTER TABLE p DROP COLUMN a", "2BP01"},
        {"CREATE INDEX p_z ON p (zz)", "42703"},
        {"SELECT nextval('nosq')", "42P01"},
        {"DROP TABLE du, nosuch", "42P01"},
        {"UPDATE p SET n = NULL WHERE id = 1", "23502"},
        {"SELEC 1", "42601"},
        {"TRUNCATE nosuch", "42P01"}, /* s94: TRUNCATE's names and its FOREIGN KEY rule (ch references p) */
        {"TRUNCATE du, nosuch", "42P01"},
        {"TRUNCATE pv", "42809"},
        {"TRUNCATE sq", "42809"},
        {"TRUNCATE information_schema.tables", "42809"},
        {"TRUNCATE p", "0A000"},
    };
    int bad = 0;
    for (size_t i = 0; i < sizeof k / sizeof *k; i++) {
        char lg[512], want[64];
        pg_q(&c, k[i].sql, lg, sizeof lg, false, NULL);
        snprintf(want, sizeof want, "E[%s] Z[I]", k[i].state);
        if (strcmp(lg, want)) {
            fprintf(stderr, "    %s: got %s, want %s (PostgreSQL 14's)\n", k[i].sql, lg, want);
            bad++;
        }
    }
    SOFT(bad == 0);
    PGQ(&c, "SELECT 1 / 0", "E[22012] Z[I]"); /* a condition, then a failure of none: the code's (no stale one) */
    PGQ(&c, "SELECT * FROM p FOR UPDATE NOWAIT SKIP LOCKED", "E[42601] Z[I]");
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]"); /* inside a block: the condition, then 25P02 for the next */
    PGQ(&c, "INSERT INTO p (id) VALUES (1)", "E[23505] Z[E]");
    PGQ(&c, "SELECT 1", "E[25P02] Z[E]");
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    /* s94: TRUNCATE's tag (no count), in a block and out; refused in a READ ONLY one (25006) before its name */
    PGQ(&c, "BEGIN READ ONLY", "C[BEGIN] Z[T]");
    PGQ(&c, "TRUNCATE nosuch", "E[25006] Z[E]");
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    PGQ(&c, "TRUNCATE TABLE du", "C[TRUNCATE TABLE] Z[T]");
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    PGQ(&c, "TRUNCATE ONLY du *", "E[42601] Z[I]");
    PGQ(&c, "TRUNCATE du RESTART IDENTITY", "E[0A000] Z[I]");
    PGQ(&c, "TRUNCATE du", "C[TRUNCATE TABLE] Z[I]");
    PGQ(&c, "SELECT COUNT(*) FROM du", "T[count:20] D[0] C[SELECT 1] Z[I]");
    /* s97 (D40 #20): PostgreSQL's :: in a client's own statement, its columns named by PostgreSQL's rule; s100: ::regclass
     * and ::regtype an OID (int8: a deviation, PostgreSQL's prints the name), the other object identifier types refused by
     * name (0A000), a missing relation 42P01 and type 42704; a view's :: refused (0A000, format 1's binders read none) */
    PGQ(&c, "SELECT 1::int4 AS a, 'x'::text, id::text FROM p WHERE id = 1::int8", "T[a:20 text:25 id:25] D[1|x|1] C[SELECT 1] Z[I]");
    PGQ(&c, "SELECT 'pg_class'::regclass", "T[regclass:20] D[1259] C[SELECT 1] Z[I]");
    PGQ(&c, "SELECT 'int4'::regtype, 'character varying'::regtype AS v", "T[regtype:20 v:20] D[23|1043] C[SELECT 1] Z[I]");
    PGQ(&c, "SELECT 'nosuch'::regclass", "E[42P01] Z[I]");
    PGQ(&c, "SELECT 'nosuch'::regtype", "E[42704] Z[I]");
    PGQ(&c, "SELECT 1::oid", "E[0A000] Z[I]");
    /* s100 (0, 0b): a quoted alias's name as written in RowDescription; pg_catalog.f(...) the function */
    PGQ(&c, "SELECT 1 AS \"TABLE_CAT\", pg_catalog.lower('A') AS \"Low\"", "T[TABLE_CAT:20 Low:25] D[1|a] C[SELECT 1] Z[I]");
    PGQ(&c, "SELECT id AS \"K\" FROM p WHERE id = 1 ORDER BY \"K\"", "T[K:20] D[1] C[SELECT 1] Z[I]");
    PGQ(&c, "SELECT \"id\" FROM p", "E[0A000] Z[I]");
    /* s100 (2, 3): the regular expression operators (BOOL), a construct outside the subset refused by name (0A000);
     * current_schemas' two forms */
    PGQ(&c, "SELECT 'abc' ~ 'b' AS m, 'abc' !~* 'B' AS n", "T[m:16 n:16] D[t|f] C[SELECT 1] Z[I]");
    PGQ(&c, "SELECT 'a' ~ '\\w'", "E[0A000] Z[I]"); /* s104: \d is taken now; \w stays refused */
    PGQ(&c, "SELECT 'a' ~ '\\d' AS d", "T[d:16] D[f] C[SELECT 1] Z[I]");
    PGQ(&c, "SELECT 'public' = ANY (current_schemas(true)) AS a, (current_schemas(false))[1] AS b",
        "T[a:16 b:25] D[t|public] C[SELECT 1] Z[I]");
    PGQ(&c, "SELECT current_schemas(true)", "E[0A000] Z[I]");
    PGQ(&c, "CREATE VIEW pvc AS SELECT id::text FROM p", "E[0A000] Z[I]");
    PGQ(&c, "SELECT 1 : 2", "E[42601] Z[I]");
    /* s97: pgbench's statements: END (COMMIT's tag; an aborted block's ROLLBACK), VACUUM and ANALYZE (taken, of no effect;
     * VACUUM refused in a block: imagedb's 25000 for PostgreSQL's 25001) */
    PGQ(&c, "VACUUM", "C[VACUUM] Z[I]");
    PGQ(&c, "VACUUM ANALYZE du", "C[VACUUM] Z[I]");
    PGQ(&c, "ANALYZE du", "C[ANALYZE] Z[I]");
    PGQ(&c, "VACUUM nosuch", "E[42P01] Z[I]");
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    PGQ(&c, "VACUUM du", "E[25000] Z[E]");
    PGQ(&c, "END", "C[ROLLBACK] Z[I]");
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    PGQ(&c, "ANALYZE du", "C[ANALYZE] Z[T]");
    PGQ(&c, "END", "C[COMMIT] Z[I]");
    /* s97 (D40 #27): PostgreSQL's notices, each a NoticeResponse before the CommandComplete (00000 a NOTICE, 01000 a WARNING) */
    PGQ(&c, "DROP TABLE IF EXISTS nosuch_n", "N[00000] C[DROP TABLE] Z[I]");
    PGQ(&c, "DROP TABLE IF EXISTS nosuch_n, nosuch_m", "N[00000] N[00000] C[DROP TABLE] Z[I]");
    PGQ(&c, "DROP INDEX IF EXISTS nosuch_ix", "N[00000] C[DROP INDEX] Z[I]");
    PGQ(&c, "VACUUM pv", "N[01000] C[VACUUM] Z[I]");
    PGQ(&c, "CREATE VIEW pvd AS SELECT id FROM pv", "C[CREATE VIEW] Z[I]");
    PGQ(&c, "DROP VIEW pv CASCADE", "N[00000] C[DROP VIEW] Z[I]");
    PGQ(&c, "DROP VIEW IF EXISTS pva", "C[DROP VIEW] Z[I]"); /* a name dropped: no notice */
    /* s97: TRUNCATE ... CASCADE, PostgreSQL's closure and its NOTICE a table added */
    PGQ(&c, "CREATE TABLE tcp (id BIGINT PRIMARY KEY)", "C[CREATE TABLE] Z[I]");
    PGQ(&c, "CREATE TABLE tcc (id BIGINT PRIMARY KEY, pid BIGINT REFERENCES tcp)", "C[CREATE TABLE] Z[I]");
    PGQ(&c, "TRUNCATE tcp", "E[0A000] Z[I]");
    PGQ(&c, "TRUNCATE tcp CASCADE", "N[00000] C[TRUNCATE TABLE] Z[I]");
    static const uint32_t o0[1] = {0}; /* the extended protocol's ERROR carries it too */
    px_parse(c.fd, "", "INSERT INTO p (id) VALUES ($1)", 1, o0);
    const char *v1[1] = {"1"};
    px_bind(c.fd, "", "", 1, v1, 0, 0);
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 E[23505] Z[I]");
    close(c.fd);
    unserve(db, s);
}

/* format 2, slice 5: a parameter the client declares, through Parse, Bind and Execute, beside a CHAR(5) column (a format-2
 * copy) and beside a VARCHAR(5) column (format 1 and 2): varchar (1043, pgjdbc's String) and bpchar (1042) beside the
 * CHAR compared as a bpchar (stripped), text (25) as text; beside the VARCHAR, each as text (PostgreSQL 14's answers,
 * pg/c2j.out and c2m.out, but its bpchar there: c2m.out's m5 answers 1, 2, imagedb none, a difference recorded) */
static void t_server_pg_charn(void)
{
    for (int f2 = 0; f2 < 2; f2++) {
        imdbs *s = NULL;
        g_f2 = f2;
        imdb_db *db = serve_pg(&s, NULL);
        CHECK(db);
        if (!db) return;
        pgc c;
        char err[300], code[8];
        CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
        if (f2) {
            PGQ(&c, "CREATE TABLE pcn (id INT64 PRIMARY KEY, x CHAR(5), v VARCHAR(5))", "C[CREATE TABLE] Z[I]");
            PGQ(&c, "INSERT INTO pcn VALUES (1, 'ab', 'ab'), (2, 'ab', 'ab   ')", "C[INSERT 0 2] Z[I]");
        } else {
            PGQ(&c, "CREATE TABLE pcn (id INT64 PRIMARY KEY, v VARCHAR(5))", "C[CREATE TABLE] Z[I]");
            PGQ(&c, "INSERT INTO pcn VALUES (1, 'ab'), (2, 'ab   ')", "C[INSERT 0 2] Z[I]");
        }
        static const uint32_t oid[3] = {1043, 1042, 25};
        const char *ab2[1] = {"ab  "}, *ab3[1] = {"ab   "};
        for (int k = 0; k < 3; k++) {
            char nm[16];
            if (f2) {
                snprintf(nm, sizeof nm, "x%d", k);
                px_parse(c.fd, nm, "SELECT id FROM pcn WHERE x = $1 ORDER BY id", 1, &oid[k]);
                px_bind(c.fd, "", nm, 1, ab2, 0, 0);
                px_exec(c.fd, "", 0);
                pg_send(c.fd, 'S', NULL, 0);
                PGQ(&c, NULL, k < 2 ? "1 2 D[1] D[2] C[SELECT 2] Z[I]" : "1 2 C[SELECT 0] Z[I]"); /* c2j.out, c2m.out m1-m3 */
            }
            snprintf(nm, sizeof nm, "v%d", k);
            px_parse(c.fd, nm, "SELECT id FROM pcn WHERE v = $1 ORDER BY id", 1, &oid[k]);
            px_bind(c.fd, "", nm, 1, ab2, 0, 0);
            px_exec(c.fd, "", 0);
            pg_send(c.fd, 'S', NULL, 0);
            PGQ(&c, NULL, "1 2 C[SELECT 0] Z[I]"); /* m4, m6: none (m5, bpchar: PostgreSQL 1, 2; imagedb none) */
            px_bind(c.fd, "", nm, 1, ab3, 0, 0);
            px_exec(c.fd, "", 0);
            pg_send(c.fd, 'S', NULL, 0);
            PGQ(&c, NULL, "2 D[2] C[SELECT 1] Z[I]"); /* m4, m6 with 'ab   ': row 2 */
        }
        close(c.fd);
        unserve(db, s);
    }
}

static void t_server_pg_declared(void)
{
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, NULL);
    CHECK(db);
    if (!db) return;
    pgc c;
    char err[300], code[8];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    PGQ(&c, "CREATE TABLE dcl (id INT64 PRIMARY KEY, s TEXT, n DECIMAL(10,2))", "C[CREATE TABLE] Z[I]");
    g_pg_hex = true;
    static const uint32_t o1[3] = {20, 1043, 0};
    px_parse(c.fd, "d1", "INSERT INTO dcl VALUES ($1, $2, $3)", 3, o1);
    px_named(c.fd, 'D', 'S', "d1");
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 t[20 1043 1700] n Z[I]");
    px_parse(c.fd, "d2", "INSERT INTO dcl VALUES ($1, $2, $3)", 0, NULL);
    px_named(c.fd, 'D', 'S', "d2");
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 t[20 25 1700] n Z[I]");
    const char *v[3] = {"1", "varchar declared", "2.50"};
    px_bind(c.fd, "", "d1", 3, v, 0, 0);
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "2 C[INSERT 0 1] Z[I]");
    /* s89 (M5), the 00:1x review: an ORM's leading comment, a $9 in it and an $8 after -- no parameter */
    px_parse(c.fd, "d3", "/* $9 */ SELECT id FROM dcl WHERE id = $1 -- $8", 0, NULL);
    px_named(c.fd, 'D', 'S', "d3");
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 t[20] T[id:20/0] Z[I]");
    g_pg_hex = false;
    PGQ(&c, "SELECT s FROM dcl", "T[s:25] D[varchar declared] C[SELECT 1] Z[I]");
    px_parse(c.fd, "", "/* c */ BEGIN", 0, NULL); /* a commented BEGIN and COMMIT: READY's state theirs */
    px_bind(c.fd, "", "", 0, NULL, 0, 0);
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 C[BEGIN] Z[T]");
    PGQ(&c, "/* c */ INSERT INTO dcl VALUES (2, 'b', 1); /* ; */ SELECT COUNT(*) FROM dcl", "C[INSERT 0 1] T[count:20] D[2] C[SELECT 1] Z[T]");
    PGQ(&c, "/* c */ COMMIT", "C[COMMIT] Z[I]");
    close(c.fd);
    unserve(db, s);
}

/* s101: a base table's plain columns' declared widths and lengths in RowDescription (int2, int4, varchar(n)); and PostgreSQL's
 * cached plan: a statement described, then DDL that changes its result's shape (a SET TYPE widening SMALLINT to INTEGER, a
 * column added under its *), its Execute refused 0A000 before it runs, PostgreSQL 14's words; DDL that changes no shape (an
 * index) runs it; a statement never described runs; the statement Parsed again runs, described anew */
static void t_server_pg_cached_plan(void)
{
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, NULL);
    CHECK(db);
    if (!db) return;
    pgc c;
    char err[300], code[8];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    PGQ(&c, "CREATE TABLE cp (id INT64 PRIMARY KEY, g SMALLINT, n INTEGER, v VARCHAR(4), d DECIMAL(10,2))", "C[CREATE TABLE] Z[I]");
    PGQ(&c, "INSERT INTO cp VALUES (1, 2, 3, 'ab', 1.50)", "C[INSERT 0 1] Z[I]");
    PGQ(&c, "SELECT id, g, n, v, d, g + 1 AS e FROM cp", "T[id:20 g:21 n:23 v:1043 d:1700 e:20] D[1|2|3|ab|1.50|3] C[SELECT 1] Z[I]");
    px_parse(c.fd, "s1", "SELECT * FROM cp", 0, NULL);
    px_named(c.fd, 'D', 'S', "s1");
    px_parse(c.fd, "s2", "SELECT id FROM cp", 0, NULL); /* never described */
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 t T[id:20 g:21 n:23 v:1043 d:1700] 1 Z[I]");
    PGQ(&c, "CREATE INDEX cp_g ON cp (g)", "C[CREATE INDEX] Z[I]"); /* DDL that changes no shape */
    px_bind(c.fd, "", "s1", 0, NULL, 0, 0);
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "2 D[1|2|3|ab|1.50] C[SELECT 1] Z[I]");
    PGQ(&c, "DROP INDEX cp_g", "C[DROP INDEX] Z[I]");
    PGQ(&c, "ALTER TABLE cp ALTER COLUMN g TYPE INTEGER", "C[ALTER TABLE] Z[I]"); /* g int2 to int4 */
    px_bind(c.fd, "", "s1", 0, NULL, 0, 0);
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "2 E[0A000] Z[I]");
    px_bind(c.fd, "", "s1", 0, NULL, 0, 0); /* again: the statement keeps its shape until it is Parsed again */
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "2 E[0A000] Z[I]");
    px_bind(c.fd, "", "s2", 0, NULL, 0, 0); /* never described: no shape held, it runs */
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "2 D[1] C[SELECT 1] Z[I]");
    px_named(c.fd, 'C', 'S', "s1");
    px_parse(c.fd, "s1", "SELECT * FROM cp", 0, NULL);
    px_named(c.fd, 'D', 'S', "s1");
    px_bind(c.fd, "", "s1", 0, NULL, 0, 0);
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "3 1 t T[id:20 g:23 n:23 v:1043 d:1700] 2 D[1|2|3|ab|1.50] C[SELECT 1] Z[I]");
    PGQ(&c, "ALTER TABLE cp ADD COLUMN z INT64", "C[ALTER TABLE] Z[I]"); /* a column more under its * */
    px_bind(c.fd, "", "s1", 0, NULL, 0, 0);
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "2 E[0A000] Z[I]");
    close(c.fd);
    unserve(db, s);
}

/* s104 (D40 #7): EXPLAIN through the extended protocol, as pgjdbc sends a statement before its prepareThreshold: Parse,
 * Describe (its columns unrun: item and detail, text), Bind, Execute (its plan's rows, EXPLAIN's tag); in parts by an
 * Execute's row count; a $n refused at the Parse as a SHOW's is; VERIFY still refused there (PGCOPY: COPY ... FROM taken) */
static void t_server_pg_explain_ext(void)
{
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, NULL);
    CHECK(db);
    if (!db) return;
    pgc c;
    char err[300], code[8], lg[4096];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    PGQ(&c, "CREATE TABLE ex (id INT64 PRIMARY KEY, v TEXT)", "C[CREATE TABLE] Z[I]");
    px_parse(c.fd, "e1", "EXPLAIN SELECT v FROM ex WHERE id = 1", 0, NULL);
    px_named(c.fd, 'D', 'S', "e1");
    px_bind(c.fd, "", "e1", 0, NULL, 0, 0);
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    uint64_t rows = 0;
    pg_q(&c, NULL, lg, sizeof lg, false, &rows);
    CHECK(!strcmp(lg, "1 t T[item:25 detail:25] 2 C[EXPLAIN] Z[I]") && rows >= 1); /* D rows counted, not logged */
    if (strcmp(lg, "1 t T[item:25 detail:25] 2 C[EXPLAIN] Z[I]")) fprintf(stderr, "      explain: %s\n", lg);
    uint64_t all = rows;
    px_bind(c.fd, "", "e1", 0, NULL, 0, 0); /* in parts: one row an Execute, then the rest */
    px_exec(c.fd, "", 1);
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    rows = 0;
    pg_q(&c, NULL, lg, sizeof lg, false, &rows);
    CHECK(rows == all);
    CHECK(strstr(lg, " s ") != NULL); /* PortalSuspended after the first part */
    px_parse(c.fd, "e2", "EXPLAIN SELECT v FROM ex WHERE id = $1", 0, NULL);
    pg_send(c.fd, 'S', NULL, 0);
    pg_q(&c, NULL, lg, sizeof lg, false, NULL);
    CHECK(!strncmp(lg, "E[", 2) && strstr(lg, "Z[I]")); /* a $n refused at the Parse */
    px_parse(c.fd, "e3", "VERIFY", 0, NULL);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "E[0A000] Z[I]");
    close(c.fd);
    unserve(db, s);
}

static void t_server_pg_ro(void)
{
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, NULL);
    CHECK(db);
    if (!db) return;
    pgc c;
    char err[300], code[8], want[200], q[120];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    PGQ(&c, "CREATE TABLE rt (id INT64 PRIMARY KEY)", "C[CREATE TABLE] Z[I]");
    PGQ(&c, "BEGIN READ ONLY", "C[BEGIN] Z[T]");
    PGQ(&c, "INSERT INTO rt VALUES (1)", "E[25006] Z[E]");
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    PGQ(&c, "START TRANSACTION ISOLATION LEVEL SERIALIZABLE, READ ONLY", "C[START TRANSACTION] Z[T]");
    PGQ(&c, "SHOW TRANSACTION ISOLATION LEVEL", "T[transaction_isolation:25] D[serializable] C[SHOW] Z[T]");
    PGQ(&c, "COPY rt FROM STDIN", "E[25006] Z[E]"); /* no G: no data asked for */
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    SOFT(spool_held(s) == 0);
    PGQ(&c, "SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY", "C[SET] Z[I]");
    PGQ(&c, "DELETE FROM rt WHERE id = 99", "E[25006] Z[I]");
    PGQ(&c, "SELECT * FROM rt FOR UPDATE", "E[25006] Z[I]");
    PGQ(&c, "COPY rt FROM STDIN", "E[25006] Z[I]");
    PGQ(&c, "SHOW default_transaction_read_only", "T[default_transaction_read_only:25] D[on] C[SHOW] Z[I]");
    PGQ(&c, "SET SESSION CHARACTERISTICS AS TRANSACTION READ WRITE", "C[SET] Z[I]");
    PGQ(&c, "INSERT INTO rt VALUES (1)", "C[INSERT 0 1] Z[I]");
    /* SHOW through Parse: described, run; an unknown name refused at the Parse */
    px_parse(c.fd, "sh", "SHOW transaction_read_only", 0, NULL);
    px_named(c.fd, 'D', 'S', "sh");
    px_bind(c.fd, "", "sh", 0, NULL, 0, 0);
    px_named(c.fd, 'D', 'P', "");
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 t T[transaction_read_only:25] 2 T[transaction_read_only:25] D[off] C[SHOW] Z[I]");
    px_parse(c.fd, "", "SHOW nosuch_setting", 0, NULL);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "E[42704] Z[I]");
    /* the modes and a write through Parse */
    px_parse(c.fd, "", "BEGIN READ ONLY", 0, NULL);
    px_bind(c.fd, "", "", 0, NULL, 0, 0);
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 C[BEGIN] Z[T]");
    px_parse(c.fd, "", "INSERT INTO rt VALUES (2)", 0, NULL); /* Parse and Bind taken in the block, the run refused */
    px_bind(c.fd, "", "", 0, NULL, 0, 0);
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 E[25006] Z[E]");
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    px_parse(c.fd, "", "SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL READ COMMITTED", 0, NULL);
    px_bind(c.fd, "", "", 0, NULL, 0, 0);
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 C[SET] Z[I]");
    PGQ(&c, "SHOW default_transaction_isolation", "T[default_transaction_isolation:25] D[read committed] C[SHOW] Z[I]");
    /* each ParameterStatus of the startup, SHOW's answer */
    SOFT(c.nps >= 10);
    for (int i = 0; i < c.nps; i++) {
        if (!strcmp(c.psn[i], "application_name") || !strcmp(c.psn[i], "session_authorization")) continue;
        snprintf(q, sizeof q, "SHOW %s", c.psn[i]);
        snprintf(want, sizeof want, "T[%s:25] D[%s] C[SHOW] Z[I]", c.psn[i], c.psv[i]);
        PGQ(&c, q, want);
    }
    /* a pool's role (not a superuser) through Parse: the session statements its own, a granted read in its default READ
     * ONLY, a write refused by the mode before its privilege (25006, then 42501 read-write) */
    PGQ(&c, "CREATE ROLE pr LOGIN PASSWORD 'pw-pr'", "C[CREATE ROLE] Z[I]");
    PGQ(&c, "GRANT SELECT ON rt TO pr", "C[GRANT] Z[I]");
    pgc d;
    CHECK(pg_open(&d, "pr", "pw-pr", false, err, sizeof err, code) == 0);
    px_parse(d.fd, "", "SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY", 0, NULL);
    px_bind(d.fd, "", "", 0, NULL, 0, 0);
    px_exec(d.fd, "", 0);
    pg_send(d.fd, 'S', NULL, 0);
    PGQ(&d, NULL, "1 2 C[SET] Z[I]");
    px_parse(d.fd, "", "SHOW TRANSACTION ISOLATION LEVEL", 0, NULL);
    px_bind(d.fd, "", "", 0, NULL, 0, 0);
    px_named(d.fd, 'D', 'P', "");
    px_exec(d.fd, "", 0);
    pg_send(d.fd, 'S', NULL, 0);
    PGQ(&d, NULL, "1 2 T[transaction_isolation:25] D[repeatable read] C[SHOW] Z[I]");
    PGQ(&d, "SHOW is_superuser", "T[is_superuser:25] D[off] C[SHOW] Z[I]");
    PGQ(&d, "SELECT COUNT(*) AS n FROM rt", "T[n:20] D[1] C[SELECT 1] Z[I]");
    PGQ(&d, "INSERT INTO rt VALUES (5)", "E[25006] Z[I]");
    px_parse(d.fd, "", "START TRANSACTION READ WRITE", 0, NULL);
    px_bind(d.fd, "", "", 0, NULL, 0, 0);
    px_exec(d.fd, "", 0);
    pg_send(d.fd, 'S', NULL, 0);
    PGQ(&d, NULL, "1 2 C[START TRANSACTION] Z[T]");
    PGQ(&d, "INSERT INTO rt VALUES (5)", "E[42501] Z[E]");
    PGQ(&d, "ROLLBACK", "C[ROLLBACK] Z[I]");
    PGQ(&d, "SET default_transaction_read_only = off", "C[SET] Z[I]");
    PGQ(&d, "SHOW default_transaction_read_only", "T[default_transaction_read_only:25] D[off] C[SHOW] Z[I]");
    close(d.fd);
    close(c.fd);
    /* IMDBWIR1: code 17 */
    imdbc *w = login("admin", "pw-admin");
    CHECK(w);
    reply r = {0};
    uint32_t ro = (uint32_t)-IMDB_ERR_READ_ONLY;
    SOFT(ro == 17);
    SOFT(q1(w, "BEGIN READ ONLY", &r) == 0 && !r.nerr);
    SOFT(q1(w, "INSERT INTO rt VALUES (3)", &r) == 0 && r.nerr == 1 && r.err_code == ro && strstr(r.err, "read-only"));
    SOFT(q1(w, "ROLLBACK", &r) == 0 && !r.nerr);
    SOFT(q1(w, "SET default_transaction_read_only = on", &r) == 0 && !r.nerr);
    SOFT(q1(w, "COPY rt FROM STDIN", &r) == 0 && !r.copy_in && r.nerr == 1 && r.err_code == ro);
    SOFT(spool_held(s) == 0);
    SOFT(q1(w, "SELECT COUNT(*) FROM rt", &r) == 0 && !r.nerr && !strcmp(r.text, "1\n"));
    imdbc_close(w);
    unserve(db, s);
}


/* slice 2b: a Bind of raw values (len UINT32_MAX: NULL) with its parameters' formats and its results' (each list as given) */
static void px_bind_x(int fd, const char *portal, const char *stmt, uint16_t np, const uint8_t *const *v, const uint32_t *len,
                      uint16_t npf, const uint16_t *pf, uint16_t nrf, const uint16_t *rf)
{
    uint8_t b[4096];
    size_t o = px_cstr(b, portal);
    o += px_cstr(b + o, stmt);
    b[o++] = (uint8_t)(npf >> 8), b[o++] = (uint8_t)npf;
    for (uint16_t i = 0; i < npf; i++) b[o++] = (uint8_t)(pf[i] >> 8), b[o++] = (uint8_t)pf[i];
    b[o++] = (uint8_t)(np >> 8), b[o++] = (uint8_t)np;
    for (uint16_t i = 0; i < np; i++) {
        put32(b + o, len[i]), o += 4;
        if (len[i] != UINT32_MAX) memcpy(b + o, v[i], len[i]), o += len[i];
    }
    b[o++] = (uint8_t)(nrf >> 8), b[o++] = (uint8_t)nrf;
    for (uint16_t i = 0; i < nrf; i++) b[o++] = (uint8_t)(rf[i] >> 8), b[o++] = (uint8_t)rf[i];
    pg_send(fd, 'B', b, (uint32_t)o);
}

/* slice 2b: binary through the extended protocol, in the server (the bytes: pgx/pqbin against PostgreSQL 14). Results: one
 * code for every column, one a column mixed, a portal's Describe carrying its codes, another count refused (08P01).
 * Parameters by the OIDs the ParameterDescription gave (no types declared): SMALLINT, DECIMAL, an ENUM, an undecided $n.
 * Values PostgreSQL takes and imagedb's types do not (24:00:00, a date past 9999) refused by the Execute, the session
 * going on. (s101: a base table's plain SMALLINT and INTEGER columns go as int2 and int4; an expression over them still int8, OID 20) */
static void t_server_pg_bin(void)
{
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, NULL);
    CHECK(db);
    if (!db) return;
    pgc c;
    char err[300], code[8];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    PGQ(&c, "CREATE TYPE mood AS ENUM ('sad', 'ok')", "C[CREATE TYPE] Z[I]");
    PGQ(&c, "CREATE TABLE bx (id INT64 PRIMARY KEY, s TEXT, d DECIMAL(10,2), i2 SMALLINT, m mood, t TIME)", "C[CREATE TABLE] Z[I]");
    PGQ(&c, "INSERT INTO bx VALUES (1, 'ab', 1.50, -2, 'ok', '10:00:00'), (2, NULL, -0.07, 7, 'sad', NULL)", "C[INSERT 0 2] Z[I]");
    px_parse(c.fd, "q", "SELECT id, s, d FROM bx ORDER BY id", 0, NULL);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 Z[I]");
    g_pg_hex = true;
    static const uint16_t one[1] = {1}, mixed[3] = {0, 1, 0}, two[2] = {1, 1};
    px_bind_x(c.fd, "", "q", 0, NULL, NULL, 0, NULL, 1, one); /* every column binary */
    px_named(c.fd, 'D', 'P', "");
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "2 T[id:20/1 s:25/1 d:1700/1] D[x0000000000000001|x6162|x000200000000000200011388] "
                  "D[x0000000000000002|~|x0001ffff4000000202bc] C[SELECT 2] Z[I]");
    px_bind_x(c.fd, "", "q", 0, NULL, NULL, 0, NULL, 3, mixed); /* one a column */
    px_named(c.fd, 'D', 'P', "");
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "2 T[id:20/0 s:25/1 d:1700/0] D[x31|x6162|x312e3530] D[x32|~|x2d302e3037] C[SELECT 2] Z[I]");
    px_bind_x(c.fd, "", "q", 0, NULL, NULL, 0, NULL, 2, two); /* two codes for three columns */
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "E[08P01] Z[I]");
    g_pg_hex = false;
    /* parameters by the described OIDs: Describe S first, then each binary as that OID's form */
    px_parse(c.fd, "w", "SELECT id FROM bx WHERE i2 = $1 AND d > $2 AND m = $3", 0, NULL);
    px_named(c.fd, 'D', 'S', "w");
    pg_send(c.fd, 'S', NULL, 0);
    g_pg_hex = true;
    PGQ(&c, NULL, "1 t[21 1700 25] T[id:20/0] Z[I]"); /* SMALLINT int2, DECIMAL numeric, an ENUM text */
    g_pg_hex = false;
    char lg[512];
    static const uint8_t i2b[2] = {0xff, 0xfe}, d1[10] = {0, 1, 0, 0, 0, 0, 0, 2, 0, 1}; /* -2; 1.00 */
    static const uint8_t okb[2] = {'o', 'k'};
    const uint8_t *pv[3] = {i2b, d1, okb};
    static const uint32_t pl[3] = {2, 10, 2};
    static const uint16_t pf1[1] = {1};
    px_bind_x(c.fd, "", "w", 3, pv, pl, 1, pf1, 0, NULL);
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "2 D[1] C[SELECT 1] Z[I]");
    /* an undecided $n: described as text, its binary the text's bytes */
    px_parse(c.fd, "u", "SELECT $1 AS x", 0, NULL);
    static const uint8_t hi[2] = {'h', 'i'};
    const uint8_t *uv[1] = {hi};
    static const uint32_t ul[1] = {2};
    px_bind_x(c.fd, "", "u", 1, uv, ul, 1, pf1, 0, NULL);
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 D[hi] C[SELECT 1] Z[I]");
    /* PostgreSQL's values past imagedb's types: 24:00:00 and a date past 9999, refused by the Execute; the session on */
    static const uint32_t tdecl[1] = {1083}, ddecl[1] = {1082};
    static const uint8_t t24[8] = {0, 0, 0, 0x14, 0x1d, 0xd7, 0x60, 0}; /* 86400000000 */
    static const uint8_t dpast[4] = {0, 0x2c, 0x95, 0xd4};               /* 10000-01-01 */
    const uint8_t *tv[1] = {t24}, *dv[1] = {dpast};
    static const uint32_t tl[1] = {8}, dl[1] = {4};
    px_parse(c.fd, "", "SELECT id FROM bx WHERE t = $1", 1, tdecl);
    px_bind_x(c.fd, "", "", 1, tv, tl, 1, pf1, 0, NULL);
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    pg_q(&c, NULL, lg, sizeof lg, false, NULL);
    SOFT(!strncmp(lg, "1 ", 2) && strstr(lg, "E[") && strstr(lg, "Z[I]"));
    px_parse(c.fd, "", "SELECT CAST($1 AS DATE) AS d", 1, ddecl);
    px_bind_x(c.fd, "", "", 1, dv, dl, 1, pf1, 0, NULL);
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    pg_q(&c, NULL, lg, sizeof lg, false, NULL);
    SOFT(!strncmp(lg, "1 ", 2) && strstr(lg, "E[") && strstr(lg, "Z[I]"));
    PGQ(&c, "SELECT COUNT(*) AS n FROM bx", "T[n:20] D[2] C[SELECT 1] Z[I]");
    close(c.fd);
    unserve(db, s);
}

/* s88 (J): the spilled result's rows, quickly (two joins of small tables, not a recursion: TSan's minutes): b0 0..99, nb
 * its 10,000 pairs; the query 4 rows of tzz times nb's, each with a pad of 100 bytes (about 5 MB: past a 1 MiB room) */
static void tz_big_setup(pgc *c)
{
    char ins[1024];
    size_t o = (size_t)snprintf(ins, sizeof ins, "INSERT INTO b0 VALUES (0)");
    for (int k = 1; k < 100; k++) o += (size_t)snprintf(ins + o, sizeof ins - o, ", (%d)", k);
    PGQ(c, "CREATE TABLE b0 (id INT64 PRIMARY KEY)", "C[CREATE TABLE] Z[I]");
    PGQ(c, ins, "C[INSERT 0 100] Z[I]");
    PGQ(c, "CREATE TABLE nb (n INT64 PRIMARY KEY)", "C[CREATE TABLE] Z[I]");
    PGQ(c, "INSERT INTO nb SELECT a.id * 100 + b.id FROM b0 AS a, b0 AS b", "C[INSERT 0 10000] Z[I]");
}

/* s88 (J): a hex string of n bytes, and the hex of a v3 binary TIMESTAMPTZ (microseconds since 2000-01-01 UTC) */
static void hex_of(const void *p, size_t n, char *out)
{
    for (size_t i = 0; i < n; i++) snprintf(out + 2 * i, 3, "%02x", ((const uint8_t *)p)[i]);
}

static void hex_ts(int64_t unix_us, char *out)
{
    uint64_t v = (uint64_t)unix_us - 946684800000000ull;
    uint8_t b[8];
    for (int i = 0; i < 8; i++) b[i] = (uint8_t)(v >> (56 - 8 * i));
    hex_of(b, 8, out);
}

/* s88 (J): a TIMESTAMPTZ's text in the session's zone, PostgreSQL 14's (raw/tzone2.sh held imagedb's to postgres:14's byte
 * for byte: seconds of an LMT, both sides of a DST change, the POSIX rule in 2100, half hours): a Query's rows before and
 * after a SET; a binary column beside a text one (each value takes its offset in order); a portal fetched in parts, the
 * second part's rows a NULL alone; a result spilled past its connection's room, every row's text read after its end */
static void t_server_pg_tz(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.conn_cap = 1u << 20;
    o.reply_budget = 64u << 20;
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, &o);
    CHECK(db);
    if (!db) return;
    pgc c;
    char err[300], code[8];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    PGQ(&c, "CREATE TABLE tzz (id INT64 PRIMARY KEY, z TIMESTAMPTZ)", "C[CREATE TABLE] Z[I]");
    PGQ(&c, "INSERT INTO tzz VALUES (1, '2026-03-08 06:59:59.5+00'), (2, '2026-03-08 07:00:00+00'), (3, '1850-01-01 00:00:00+00'), (4, NULL)",
        "C[INSERT 0 4] Z[I]");
    PGQ(&c, "SELECT id, z FROM tzz ORDER BY id", "T[id:20 z:1184] D[1|2026-03-08 06:59:59.5+00] D[2|2026-03-08 07:00:00+00] "
                                                "D[3|1850-01-01 00:00:00+00] D[4|~] C[SELECT 4] Z[I]");
    imdbc *a = login("admin", "pw-admin"); /* IMDBWIR1's rows carry no offsets frame (its client refuses a frame of 123) */
    CHECK(a);
    reply rr = {0};
    SOFT(a && q1(a, "SELECT id, z FROM tzz ORDER BY id", &rr) == 0 && !rr.nerr && rr.nrows == 4);
    if (a) imdbc_close(a);
    PGQ(&c, "SET TimeZone = 'America/New_York'", "C[SET] Z[I]");
    PGQ(&c, "SELECT id, z FROM tzz ORDER BY id", "T[id:20 z:1184] D[1|2026-03-08 01:59:59.5-05] D[2|2026-03-08 03:00:00-04] "
                                                "D[3|1849-12-31 19:03:58-04:56:02] D[4|~] C[SELECT 4] Z[I]");
    /* binary then text: the text column's offsets its own rows' */
    px_parse(c.fd, "q", "SELECT z, z AS z2 FROM tzz WHERE id <= 2 ORDER BY id", 0, NULL);
    static const uint16_t bt[2] = {1, 0};
    px_bind_x(c.fd, "", "q", 0, NULL, NULL, 0, NULL, 2, bt);
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    char h1[17], h2[17], t1[64], t2[64], want[400];
    hex_ts(1772953199500000LL, h1), hex_ts(1772953200000000LL, h2);
    hex_of("2026-03-08 01:59:59.5-05", 24, t1), hex_of("2026-03-08 03:00:00-04", 22, t2);
    snprintf(want, sizeof want, "1 2 D[x%s|x%s] D[x%s|x%s] C[SELECT 2] Z[I]", h1, t1, h2, t2);
    g_pg_hex = true;
    PGQ(&c, NULL, want);
    g_pg_hex = false;
    /* a portal in two parts: the second's rows a NULL alone (an offsets frame of none) */
    px_parse(c.fd, "", "SELECT z FROM tzz ORDER BY id", 0, NULL);
    px_bind(c.fd, "p", "", 0, NULL, 0, 0);
    px_exec(c.fd, "p", 3);
    px_exec(c.fd, "p", 3);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 D[2026-03-08 01:59:59.5-05] D[2026-03-08 03:00:00-04] D[1849-12-31 19:03:58-04:56:02] s D[~] C[SELECT 1] Z[I]");
    PGQ(&c, "SET TimeZone = 'Asia/Kolkata'", "C[SET] Z[I]");
    /* spilled: 4 rows times nb's 10,000 with a pad (40,000, about 5 MB: past the 1 MiB room, the spill checked), read only after
     * the statement's end */
    tz_big_setup(&c);
    imdbs_counts c0 = counts_of(s);
    static const char big[] = "SELECT a.id, a.z, 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx' AS pad FROM tzz a, nb b";
    pg_send(c.fd, 'Q', big, (uint32_t)sizeof big);
    SOFT(requests_past(s, c0.requests));
    imdbs_counts c1 = counts_of(s);
    SOFT(c1.res_spilled > c0.res_spilled);
    static const char *const kz[5] = {NULL, "2026-03-08 12:29:59.5+05:30", "2026-03-08 12:30:00+05:30", "1850-01-01 05:53:28+05:53:28", NULL};
    uint64_t rows = 0, wrong = 0;
    for (;;) {
        char ty;
        uint8_t *bd = NULL;
        uint32_t n;
        if (pg_msg(c.fd, &ty, &bd, &n, false)) {
            wrong++;
            break;
        }
        if (ty == 'D' && n >= 2) {
            uint32_t i = 2, l0 = be32(bd + i);
            char idt[24] = {0};
            if (l0 < sizeof idt && i + 4 + l0 + 4 <= n) memcpy(idt, bd + i + 4, l0);
            i += 4 + (l0 == 0xffffffffu ? 0 : l0);
            uint32_t l1 = i + 4 <= n ? be32(bd + i) : 0;
            int k = atoi(idt);
            const char *w = k >= 1 && k <= 4 ? kz[k] : "?";
            bool ok = w ? l1 == strlen(w) && i + 4 + l1 <= n && !memcmp(bd + i + 4, w, l1) : l1 == 0xffffffffu;
            wrong += !ok, rows++;
        }
        free(bd);
        if (ty == 'Z') break;
    }
    if (rows != 40000 || wrong) fprintf(stderr, "    spilled: %llu rows, %llu wrong\n", (unsigned long long)rows, (unsigned long long)wrong);
    CHECK(rows == 40000 && !wrong);
    PGQ(&c, "SELECT 7 AS after", "T[after:20] D[7] C[SELECT 1] Z[I]");
    close(c.fd);
    unserve(db, s);
}

/* s88 (J, the 11:44 review's 2): the spilled TIMESTAMPTZ result read to its end: every DataRow's text its id's in
 * Asia/Kolkata, then what ended it (Z, an ErrorResponse's code, or EOF) */
static const char g_tz_big[] = "SELECT a.id, a.z, 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx' AS pad FROM tzz a, nb b";

static void tz_big_read(pgc *c, uint64_t *rows, uint64_t *wrong, char *end, size_t en, bool to_eof)
{
    static const char *const kz[5] = {NULL, "2026-03-08 12:29:59.5+05:30", "2026-03-08 12:30:00+05:30", "1850-01-01 05:53:28+05:53:28", NULL};
    *rows = *wrong = 0;
    for (;;) {
        char ty;
        uint8_t *bd = NULL;
        uint32_t n;
        if (pg_msg(c->fd, &ty, &bd, &n, false)) {
            size_t l = strlen(end);
            snprintf(end + l, en - l, "%sEOF", l ? " " : "");
            return;
        }
        if (ty == 'D' && n >= 2) {
            uint32_t i = 2, l0 = be32(bd + i);
            char idt[24] = {0};
            if (l0 < sizeof idt && i + 4 + l0 + 4 <= n) memcpy(idt, bd + i + 4, l0);
            i += 4 + (l0 == 0xffffffffu ? 0 : l0);
            uint32_t l1 = i + 4 <= n ? be32(bd + i) : 0;
            int k = atoi(idt);
            const char *w = k >= 1 && k <= 4 ? kz[k] : "?";
            bool ok = w ? l1 == strlen(w) && i + 4 + l1 <= n && !memcmp(bd + i + 4, w, l1) : l1 == 0xffffffffu;
            *wrong += !ok, ++*rows;
        } else if (ty == 'E') {
            char f[16];
            pg_field(bd, n, 'C', f, sizeof f);
            snprintf(end, en, "E[%s]", f);
        } else if (ty == 'Z') {
            size_t l = strlen(end);
            snprintf(end + l, en - l, "%sZ", l ? " " : "");
            if (!to_eof) {
                free(bd);
                return;
            }
        }
        free(bd);
    }
}

typedef struct { imdb_db *db; imdbs *s; } unserve_arg;
static void *unserve_thr(void *p)
{
    unserve_arg *a = p;
    unserve(a->db, a->s);
    return NULL;
}

/* s88 (J, the 11:44 review's 2): a PGO_TZ is its ROWS frame's alone, so no frame the server writes itself may come between
 * them: the spilled result unread, then a KILL's terminate (the rows, then its ErrorResponse, then the close), a group
 * commit server (the result behind a write's held reply: every row, then Z), and the stop (whole rows, then the close) */
static void t_server_pg_tz_paths(void)
{
    for (int shape = 0; shape < 3; shape++) {
        imdbs_opts o;
        memset(&o, 0, sizeof o);
        o.conn_cap = 1u << 20;
        o.reply_budget = 64u << 20;
        if (shape == 1) o.group_commit = true, g_sync = 1;
        imdbs *s = NULL;
        imdb_db *db = serve_pg(&s, &o);
        CHECK(db);
        if (!db) return;
        pgc c;
        char err[300], code[8];
        CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
        PGQ(&c, "CREATE TABLE tzz (id INT64 PRIMARY KEY, z TIMESTAMPTZ)", "C[CREATE TABLE] Z[I]");
        PGQ(&c, "INSERT INTO tzz VALUES (1, '2026-03-08 06:59:59.5+00'), (2, '2026-03-08 07:00:00+00'), (3, '1850-01-01 00:00:00+00'), (4, NULL)",
            "C[INSERT 0 4] Z[I]");
        tz_big_setup(&c);
        PGQ(&c, "SET TimeZone = 'Asia/Kolkata'", "C[SET] Z[I]");
        imdbs_counts c0 = counts_of(s);
        if (shape == 1) { /* a write first in the same Query: its reply and the rows behind it held to its group */
            char two[300];
            int tl = snprintf(two, sizeof two, "UPDATE tzz SET z = z WHERE id = 4; %s", g_tz_big);
            pg_send(c.fd, 'Q', two, (uint32_t)tl + 1);
        } else {
            pg_send(c.fd, 'Q', g_tz_big, (uint32_t)sizeof g_tz_big);
        }
        SOFT(requests_past(s, c0.requests));
        SOFT(counts_of(s).res_spilled > c0.res_spilled);
        uint64_t rows = 0, wrong = 0;
        char end[32] = {0};
        if (shape == 0) {
            imdbc *a = login("admin", "pw-admin");
            CHECK(a != NULL);
            if (a) {
                CHECK(kill_of(a, IMDBW_KILL_TERMINATE, c.pid, IMDBW_KILLED));
                tz_big_read(&c, &rows, &wrong, end, sizeof end, true);
                imdbc_close(a);
            }
            /* whole rows, each its text, then the close (read at full speed every row, then its ErrorResponse, 57014: three runs;
             * D40 #25, older than s88: a reader at about 325 KB/s got about 240 KB, then the close, without either) */
            if (!rows || rows > 40000 || wrong || !strstr(end, "EOF"))
                fprintf(stderr, "    KILL: %llu rows, %llu wrong, %s\n", (unsigned long long)rows, (unsigned long long)wrong, end);
            SOFT(rows && rows <= 40000 && !wrong && strstr(end, "EOF"));
        } else if (shape == 1) {
            tz_big_read(&c, &rows, &wrong, end, sizeof end, false);
            if (rows != 40000 || wrong || strcmp(end, "Z"))
                fprintf(stderr, "    group: %llu rows, %llu wrong, %s\n", (unsigned long long)rows, (unsigned long long)wrong, end);
            SOFT(rows == 40000 && !wrong && !strcmp(end, "Z"));
        } else {
            unserve_arg ua = {db, s};
            pthread_t th;
            CHECK(pthread_create(&th, NULL, unserve_thr, &ua) == 0);
            tz_big_read(&c, &rows, &wrong, end, sizeof end, false);
            pthread_join(th, NULL);
            if (wrong || rows > 40000 || (strcmp(end, "EOF") && strcmp(end, "Z")))
                fprintf(stderr, "    stop: %llu rows, %llu wrong, %s\n", (unsigned long long)rows, (unsigned long long)wrong, end);
            SOFT(!wrong && rows <= 40000 && (!strcmp(end, "EOF") || !strcmp(end, "Z")));
            close(c.fd);
            continue;
        }
        close(c.fd);
        unserve(db, s);
    }
}

/* slice 2b: a portal fetched in parts
 (an Execute's row count), held to PostgreSQL 14's own answers (pgx/pgsusp-pg.out, a
 * raw v3 client against a private postgres:14): each Execute's rows then PortalSuspended, the last its CommandComplete of
 * its own rows, an Execute past the end SELECT 0; a portal gone at a Sync outside a block, kept across one inside, gone
 * at COMMIT; 25P02 after an error in the block; another statement between two Executes of one portal; a portal run
 * whole executed again (SELECT 0; an INSERT's 55000); a named portal across a Query in a block; the held rows' bytes
 * charged while held and given back at the portal's end */
static void t_server_pg_susp(void)
{
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, NULL);
    CHECK(db);
    if (!db) return;
    pgc c;
    char err[300], code[8];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    PGQ(&c, "CREATE TABLE su (id INT64 PRIMARY KEY)", "C[CREATE TABLE] Z[I]");
    PGQ(&c, "INSERT INTO su VALUES (1), (2), (3), (4), (5)", "C[INSERT 0 5] Z[I]");
    static const char sel[] = "SELECT id FROM su ORDER BY id";
    px_parse(c.fd, "", sel, 0, NULL);
    px_bind(c.fd, "p", "", 0, NULL, 0, 0);
    for (int i = 0; i < 4; i++) px_exec(c.fd, "p", 2);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 D[1] D[2] s D[3] D[4] s D[5] C[SELECT 1] C[SELECT 0] Z[I]");
    px_exec(c.fd, "p", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "E[34000] Z[I]");
    px_parse(c.fd, "", sel, 0, NULL);
    px_bind(c.fd, "p", "", 0, NULL, 0, 0);
    px_exec(c.fd, "p", 2);
    px_exec(c.fd, "p", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 D[1] D[2] s D[3] D[4] D[5] C[SELECT 3] Z[I]");
    /* a block: across a Sync, gone at COMMIT; the held rows charged meanwhile */
    imdbs_counts cn;
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    px_parse(c.fd, "", sel, 0, NULL);
    px_bind(c.fd, "q", "", 0, NULL, 0, 0);
    px_exec(c.fd, "q", 2);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 D[1] D[2] s Z[T]");
    imdbs_counts_get(s, &cn);
    uint64_t held = cn.pg_portal_bytes;
    px_exec(c.fd, "q", 2);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "D[3] D[4] s Z[T]");
    PGQ(&c, "COMMIT", "C[COMMIT] Z[I]");
    px_exec(c.fd, "q", 2);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "E[34000] Z[I]");
    imdbs_counts_get(s, &cn);
    SOFT(held > 0 && cn.pg_portal_bytes == 0); /* the held rows charged, given back at the block's end */
    /* an error in the block after a suspension: the portal refused with the block (25P02) */
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    px_parse(c.fd, "", sel, 0, NULL);
    px_bind(c.fd, "r", "", 0, NULL, 0, 0);
    px_exec(c.fd, "r", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 D[1] s Z[T]");
    char lg[512];
    pg_q(&c, "SELECT 1 / 0 AS x", lg, sizeof lg, false, NULL);
    SOFT(!strncmp(lg, "E[", 2) && strstr(lg, "Z[E]"));
    px_exec(c.fd, "r", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "E[25P02] Z[E]");
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    /* another statement between two Executes of one portal */
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    px_parse(c.fd, "", sel, 0, NULL);
    px_bind(c.fd, "a", "", 0, NULL, 0, 0);
    px_exec(c.fd, "a", 2);
    px_parse(c.fd, "", "SELECT 42 AS x", 0, NULL);
    px_bind(c.fd, "", "", 0, NULL, 0, 0);
    px_exec(c.fd, "", 0);
    px_exec(c.fd, "a", 2);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 D[1] D[2] s 1 2 D[42] C[SELECT 1] D[3] D[4] s Z[T]");
    PGQ(&c, "COMMIT", "C[COMMIT] Z[I]");
    /* a portal run whole, executed again: SELECT 0; an INSERT's: 55000 */
    px_parse(c.fd, "", sel, 0, NULL);
    px_bind(c.fd, "w", "", 0, NULL, 0, 0);
    px_exec(c.fd, "w", 0);
    px_exec(c.fd, "w", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 D[1] D[2] D[3] D[4] D[5] C[SELECT 5] C[SELECT 0] Z[I]");
    px_parse(c.fd, "", "INSERT INTO su VALUES (6)", 0, NULL);
    px_bind(c.fd, "i", "", 0, NULL, 0, 0);
    px_exec(c.fd, "i", 0);
    px_exec(c.fd, "i", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 C[INSERT 0 1] E[55000] Z[I]");
    /* a named portal across a Query in a block; the named statement across COMMIT */
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    px_parse(c.fd, "n", sel, 0, NULL);
    px_bind(c.fd, "b", "n", 0, NULL, 0, 0);
    px_exec(c.fd, "b", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 D[1] s Z[T]");
    PGQ(&c, "SELECT 7 AS x", "T[x:20] D[7] C[SELECT 1] Z[T]");
    px_exec(c.fd, "b", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "D[2] s Z[T]");
    PGQ(&c, "COMMIT", "C[COMMIT] Z[I]");
    px_bind(c.fd, "c", "n", 0, NULL, 0, 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "2 Z[I]");
    /* a portal bound outside a block, BEGIN executed in the same pipeline, then the portal: it lives on (PostgreSQL 14's:
     * 1 2 1 2 C[BEGIN] D[1] s Z[T]) */
    px_parse(c.fd, "", sel, 0, NULL);
    px_bind(c.fd, "tb", "", 0, NULL, 0, 0);
    px_parse(c.fd, "bg", "BEGIN", 0, NULL);
    px_bind(c.fd, "", "bg", 0, NULL, 0, 0);
    px_exec(c.fd, "", 0);
    px_exec(c.fd, "tb", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 1 2 C[BEGIN] D[1] s Z[T]");
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    /* held rows at a close: given back by the session's end */
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    px_bind(c.fd, "h", "n", 0, NULL, 0, 0);
    px_exec(c.fd, "h", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "2 D[1] s Z[T]");
    close(c.fd);
    for (int w = 0; w < 300; w++) {
        imdbs_counts_get(s, &cn);
        if (!cn.pg_portal_bytes) break;
        usleep(10000);
    }
    SOFT(cn.pg_portal_bytes == 0);
    unserve(db, s);
}

/* P1 (D40 #6): a v3 reply read to its ReadyForQuery, each DataRow (its type, length and body) hashed (FNV-1a) and counted,
 * the rest logged as pg_q logs it (C[tag] E[sqlstate] s 1 2 3 Z[state]); an ErrorResponse's message kept in g_pg_emsg */
static char g_pg_emsg[512];
static uint64_t fnv64(uint64_t h, const void *p, size_t n)
{
    const uint8_t *b = p;
    for (size_t i = 0; i < n; i++) h = (h ^ b[i]) * 0x100000001b3ull;
    return h;
}
static void pg_hashed(pgc *c, char *log, size_t cap, uint64_t *rows, uint64_t *h)
{
    size_t o = 0;
    log[0] = 0;
    for (;;) {
        char t;
        uint8_t *b = NULL;
        uint32_t n;
        int r = pg_msg(c->fd, &t, &b, &n, false);
        if (r) {
            snprintf(log + o, o < cap ? cap - o : 0, "%s", r == 1 ? "EOF" : "FAIL");
            return;
        }
        if (t == 'D') {
            uint8_t hd[5] = {'D'};
            put32(hd + 1, n + 4);
            *h = fnv64(fnv64(*h, hd, 5), b, n);
            ++*rows;
        } else if (t == 'C') {
            o += (size_t)snprintf(log + o, o < cap ? cap - o : 0, "C[%s] ", (const char *)b);
        } else if (t == 'E') {
            char f[16];
            pg_field(b, n, 'C', f, sizeof f);
            pg_field(b, n, 'M', g_pg_emsg, sizeof g_pg_emsg);
            o += (size_t)snprintf(log + o, o < cap ? cap - o : 0, "E[%s] ", f);
        } else if (t == 'Z') {
            snprintf(log + o, o < cap ? cap - o : 0, "Z[%c]", n ? b[0] : '?');
            free(b);
            return;
        } else if (t != 'S' && t != 'N') {
            o += (size_t)snprintf(log + o, o < cap ? cap - o : 0, "%c ", t);
        }
        free(b);
    }
}
/* until imagedb's spool files open are want (the server's and every other's in this process: a test's own), 10 s */
static bool spool_files(int64_t want)
{
    for (int w = 0; w < 1000; w++) {
        if (imdbsp_live() == want) return true;
        usleep(10000);
    }
    fprintf(stderr, "    spool files: %d open, %d wanted\n", (int)imdbsp_live(), (int)want);
    return false;
}
/* the names in the server's spool directory (its files have none: O_TMPFILE, or a name unlinked at once) */
static int spool_dir_names(void)
{
    DIR *d = opendir(g_spool);
    if (!d) return -1;
    int n = 0;
    for (struct dirent *de; (de = readdir(d));) n += strcmp(de->d_name, ".") && strcmp(de->d_name, "..");
    closedir(d);
    return n;
}
/* a reply read to its ReadyForQuery whose log is want and whose DataRows are wrows, each folded into the running hash *wh */
#define PGH(c, want, wrows, wh)                                                                                    \
    do {                                                                                                           \
        char lg_[512];                                                                                             \
        uint64_t r_ = 0;                                                                                           \
        g_pg_emsg[0] = 0;                                                                                          \
        pg_hashed((c), lg_, sizeof lg_, &r_, (wh));                                                                \
        if (strcmp(lg_, (want)) || (uint64_t)(wrows) != r_) {                                                      \
            char m_[900];                                                                                          \
            snprintf(m_, sizeof m_, "want: %s, %llu rows\n      got:  %s, %llu rows (%s)", (want),                  \
                     (unsigned long long)(wrows), lg_, (unsigned long long)r_, g_pg_emsg);                         \
            test_fail(__FILE__, __LINE__, m_);                                                                     \
        }                                                                                                          \
    } while (0)
#define FNV0 0xcbf29ce484222325ull

/* P1: until the server has run k more v3 messages (each extended message is a request) than n0: a reply that comes only
 * after a long run (a sort, a spool written) read once it is all there, not against pg_rd's 20 s */
static void pg_ran(imdbs *s, uint64_t n0, unsigned k) { SOFT(requests_past(s, n0 + k - 1)); }

/* P1: portal p of statement w bound in its block and its first cnt rows fetched (its spool made), by its Sync */
static void spool_part(imdbs *s, pgc *c, const char *p, uint32_t cnt)
{
    uint64_t h = FNV0, n0 = counts_of(s).requests;
    px_bind(c->fd, p, "w", 0, NULL, 0, 0);
    px_exec(c->fd, p, cnt);
    pg_send(c->fd, 'S', NULL, 0);
    pg_ran(s, n0, 3);
    PGH(c, "2 s Z[T]", cnt, &h);
}

/* P1 (D40 #6): a portal's rows held between its Executes past PGX_BYTES (16 MiB, its connection's) or the server's reply
 * budget go to a spool file of the portal's own (spool.c's), held to PostgreSQL 14's answers (.work/scratch/portals/PGREF.md:
 * a portal fetched in parts in a block and outside one, Close midway): fetched by several row counts, every DataRow byte
 * for byte a whole fetch's, text and binary, a TIMESTAMPTZ in the session's zone (shape 0: 128,000 rows past 16 MiB at the
 * default budget; shape 1: 40,000 rows past a budget of 4 MiB); then, on shape 1's server, the file gone at each end
 * (Close, COMMIT, ROLLBACK, the Sync that ends the implicit transaction, the portal's replacement, a KILL's terminate, the
 * stop; the statement's Close keeps it, PostgreSQL's), counted as imagedb's spool files open and server.spool.held_bytes;
 * PGX_SPOOLS a connection's at once, the 5th refused by name (54000); a spool that cannot be made or read an error (58030),
 * the portal gone; a write's RETURNING held in a spool and delivered whole, its commit standing */
static void t_server_pg_spool(void)
{
    for (int shape = 0; shape < 2; shape++) {
        imdbs_opts o;
        memset(&o, 0, sizeof o);
        if (shape) o.reply_budget = 4u << 20;
        imdbs *s = NULL;
        imdb_db *db = serve_pg(&s, &o);
        CHECK(db);
        if (!db) return;
        imdbc *a = login("admin", "pw-admin");
        CHECK(a);
        if (!a) {
            unserve(db, s);
            return;
        }
        load_rows(a, 400); /* big2: 160,000 rows */
        int64_t base = imdbsp_live();
        pgc c;
        char err[300], code[8], tag[64];
        CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
        PGQ(&c, "SET TimeZone = 'Asia/Kolkata'", "C[SET] Z[I]");
        /* 3 cells of 48 bytes a row: 128,000 rows past 16 MiB, 40,000 past 4 MiB */
        const char *sel = shape ? "SELECT id, v, CAST('2026-03-08 06:59:59.5+00' AS TIMESTAMPTZ) AS z FROM big2 WHERE id < 100000 ORDER BY id"
                                : "SELECT id, v, CAST('2026-03-08 06:59:59.5+00' AS TIMESTAMPTZ) AS z FROM big2 WHERE id < 320000 ORDER BY id";
        uint64_t n = shape ? 40000 : 128000, n0;
        PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
        px_parse(c.fd, "w", sel, 0, NULL);
        pg_send(c.fd, 'S', NULL, 0);
        PGQ(&c, NULL, "1 Z[T]");
        /* (1) by several row counts, text then binary: the parts' rows the whole fetch's, byte for byte */
        for (int bin = 0; bin < 2; bin++) {
            uint64_t whole = FNV0, parts = FNV0;
            n0 = counts_of(s).requests;
            px_bind(c.fd, "", "w", 0, NULL, 0, (int16_t)bin);
            px_exec(c.fd, "", 0);
            pg_send(c.fd, 'S', NULL, 0);
            pg_ran(s, n0, 3);
            snprintf(tag, sizeof tag, "2 C[SELECT %llu] Z[T]", (unsigned long long)n);
            PGH(&c, tag, n, &whole);
            SOFT(spool_files(base)); /* (a whole fetch holds nothing) */
            static const uint32_t cnt[4] = {1, 7, 1000, 25000};
            uint64_t got = 0;
            for (int k = 0; k < 4; k++) {
                n0 = counts_of(s).requests;
                if (!k) px_bind(c.fd, "p", "w", 0, NULL, 0, (int16_t)bin);
                px_exec(c.fd, "p", cnt[k]);
                pg_send(c.fd, 'S', NULL, 0);
                pg_ran(s, n0, k ? 2 : 3);
                PGH(&c, k ? "s Z[T]" : "2 s Z[T]", cnt[k], &parts);
                got += cnt[k];
                if (!k) {
                    SOFT(spool_files(base + 1)); /* held in a spool file of its own */
                    SOFT(counts_of(s).spool_held > 0);
                }
            }
            px_exec(c.fd, "p", 0);
            pg_send(c.fd, 'S', NULL, 0);
            snprintf(tag, sizeof tag, "C[SELECT %llu] Z[T]", (unsigned long long)(n - got));
            PGH(&c, tag, n - got, &parts);
            if (whole != parts) fprintf(stderr, "    %s: the parts' rows differ from the whole fetch's\n", bin ? "binary" : "text");
            CHECK(whole == parts);
            SOFT(spool_files(base)); /* run to its end: its file gone */
            SOFT(counts_of(s).spool_held == 0);
            px_exec(c.fd, "p", 5); /* PostgreSQL's SELECT 0 past the end */
            px_named(c.fd, 'C', 'P', "p");
            pg_send(c.fd, 'S', NULL, 0);
            PGQ(&c, NULL, "C[SELECT 0] 3 Z[T]");
        }
        if (!shape) { /* the 16 MiB shape: its connection's end frees a held one */
            spool_part(s, &c, "q", 5);
            SOFT(spool_files(base + 1));
            close(c.fd);
            SOFT(spool_files(base));
            SOFT(spools_empty(s));
            imdbc_close(a);
            unserve(db, s);
            continue;
        }
        /* (2) the file gone at each end: Close midway (then the portal gone: 34000, PostgreSQL's), COMMIT, ROLLBACK */
        spool_part(s, &c, "q", 5);
        SOFT(spool_files(base + 1));
        px_named(c.fd, 'C', 'P', "q");
        px_exec(c.fd, "q", 5);
        pg_send(c.fd, 'S', NULL, 0);
        PGQ(&c, NULL, "3 E[34000] Z[E]");
        SOFT(spool_files(base));
        PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
        PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
        spool_part(s, &c, "q", 5);
        SOFT(spool_files(base + 1));
        PGQ(&c, "COMMIT", "C[COMMIT] Z[I]");
        SOFT(spool_files(base));
        SOFT(counts_of(s).spool_held == 0);
        PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
        spool_part(s, &c, "q", 5);
        SOFT(spool_files(base + 1));
        PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
        SOFT(spool_files(base));
        /* the Sync that ends the implicit transaction (outside a block): the portal made and gone in one pipeline */
        {
            uint64_t h = FNV0;
            n0 = counts_of(s).requests;
            px_bind(c.fd, "q", "w", 0, NULL, 0, 0);
            px_exec(c.fd, "q", 5);
            px_exec(c.fd, "q", 5);
            pg_send(c.fd, 'S', NULL, 0);
            pg_ran(s, n0, 4);
            PGH(&c, "2 s s Z[I]", 10, &h);
            SOFT(spool_files(base));
            px_exec(c.fd, "q", 5);
            pg_send(c.fd, 'S', NULL, 0);
            PGQ(&c, NULL, "E[34000] Z[I]");
        }
        /* the portal's replacement: the unnamed portal bound again */
        PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
        spool_part(s, &c, "", 5);
        SOFT(spool_files(base + 1));
        px_bind(c.fd, "", "w", 0, NULL, 0, 0);
        pg_send(c.fd, 'S', NULL, 0);
        PGQ(&c, NULL, "2 Z[T]");
        SOFT(spool_files(base));
        /* the statement Closed while its portal is held: the portal lives on (PostgreSQL 14's), its spool with it */
        spool_part(s, &c, "q", 5);
        px_named(c.fd, 'C', 'S', "w");
        px_exec(c.fd, "q", 3);
        pg_send(c.fd, 'S', NULL, 0);
        {
            uint64_t h = FNV0;
            PGH(&c, "3 s Z[T]", 3, &h);
        }
        SOFT(spool_files(base + 1));
        PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
        SOFT(spool_files(base));
        px_parse(c.fd, "w", sel, 0, NULL);
        pg_send(c.fd, 'S', NULL, 0);
        PGQ(&c, NULL, "1 Z[I]");
        /* (3) PGX_SPOOLS (4) a connection's at once: the 5th read refused by name, the block aborted; ROLLBACK frees all */
        PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
        static const char *const pn[4] = {"p1", "p2", "p3", "p4"};
        for (int k = 0; k < 4; k++) spool_part(s, &c, pn[k], 2);
        SOFT(spool_files(base + 4));
        {
            uint64_t h = FNV0;
            n0 = counts_of(s).requests;
            px_bind(c.fd, "p5", "w", 0, NULL, 0, 0);
            px_exec(c.fd, "p5", 2);
            pg_send(c.fd, 'S', NULL, 0);
            pg_ran(s, n0, 3);
            PGH(&c, "2 E[54000] Z[E]", 0, &h);
            SOFT(strstr(g_pg_emsg, "at most 4 portals' rows in spool files") != NULL);
        }
        PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
        SOFT(spool_files(base));
        /* (3b) a portal read to its last row gives back its file and its PGX_SPOOLS slot then, not at its Close: five in one
         * block, each read to its end in turn, none Closed, all five taken; no spool file open and the directory empty after
         * each (the named path too: O_TMPFILE refused, the name unlinked at once) */
        PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
        imdbsp_no_tmpfile(true);
        static const char *const p5[5] = {"e1", "e2", "e3", "e4", "e5"};
        for (int k = 0; k < 5; k++) {
            spool_part(s, &c, p5[k], 2);
            SOFT(spool_files(base + 1) && spool_dir_names() == 0);
            uint64_t h = FNV0;
            px_exec(c.fd, p5[k], 0);
            pg_send(c.fd, 'S', NULL, 0);
            snprintf(tag, sizeof tag, "C[SELECT %llu] Z[T]", (unsigned long long)(n - 2));
            PGH(&c, tag, n - 2, &h);
            SOFT(spool_files(base) && spool_dir_names() == 0);
        }
        imdbsp_no_tmpfile(false);
        PGQ(&c, "COMMIT", "C[COMMIT] Z[I]");
        SOFT(counts_of(s).spool_held == 0);
        /* (4) a spool that cannot be made (the next spool call fails), then one that cannot be read (its next Execute) */
        PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
        imdbsp_fail_at(1);
        {
            uint64_t h = FNV0;
            n0 = counts_of(s).requests;
            px_bind(c.fd, "q", "w", 0, NULL, 0, 0);
            px_exec(c.fd, "q", 2);
            pg_send(c.fd, 'S', NULL, 0);
            pg_ran(s, n0, 3);
            PGH(&c, "2 E[58030] Z[E]", 0, &h);
            SOFT(strstr(g_pg_emsg, "could not be given a spool file") != NULL);
        }
        imdbsp_fail_at(0);
        SOFT(spool_files(base));
        PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
        PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
        spool_part(s, &c, "q", 2);
        SOFT(spool_files(base + 1));
        imdbsp_fail_at(1);
        {
            uint64_t h = FNV0;
            px_exec(c.fd, "q", 2);
            pg_send(c.fd, 'S', NULL, 0);
            PGH(&c, "E[58030] Z[E]", 0, &h);
            SOFT(strstr(g_pg_emsg, "could not be read from its spool file") != NULL);
        }
        imdbsp_fail_at(0);
        SOFT(spool_files(base)); /* the portal gone with its file */
        PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
        /* (5) a write's RETURNING past the bounds: its rows in a spool, delivered whole in parts; its commit stands */
        PGQ(&c, "CREATE TABLE wr (id INT64 PRIMARY KEY, v INT64)", "C[CREATE TABLE] Z[I]");
        PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
        n0 = counts_of(s).requests;
        px_parse(c.fd, "", "INSERT INTO wr SELECT id, v FROM big2 WHERE id < 100000 RETURNING id, v, v AS v2", 0, NULL);
        px_bind(c.fd, "r", "", 0, NULL, 0, 0);
        px_exec(c.fd, "r", 100);
        pg_send(c.fd, 'S', NULL, 0);
        pg_ran(s, n0, 4);
        {
            uint64_t h = FNV0;
            PGH(&c, "1 2 s Z[T]", 100, &h);
            SOFT(spool_files(base + 1));
            px_exec(c.fd, "r", 0);
            pg_send(c.fd, 'S', NULL, 0);
            PGH(&c, "C[INSERT 0 39900] Z[T]", 39900, &h);
        }
        SOFT(spool_files(base));
        PGQ(&c, "COMMIT", "C[COMMIT] Z[I]");
        PGQ(&c, "SELECT COUNT(*) AS n FROM wr", "T[n:20] D[40000] C[SELECT 1] Z[I]");
        /* (6) a KILL's terminate: the session's portals' files gone with it */
        PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
        spool_part(s, &c, "q", 5);
        SOFT(spool_files(base + 1));
        CHECK(kill_of(a, IMDBW_KILL_TERMINATE, c.pid, IMDBW_KILLED));
        char lg[512];
        pg_q(&c, NULL, lg, sizeof lg, false, NULL);
        SOFT(strstr(lg, "EOF") != NULL);
        close(c.fd);
        SOFT(spool_files(base));
        /* (7) the stop: a held portal's file gone with the server (the engine's stop frees it under its lock) */
        CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
        PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
        px_parse(c.fd, "w", sel, 0, NULL);
        pg_send(c.fd, 'S', NULL, 0);
        PGQ(&c, NULL, "1 Z[T]");
        spool_part(s, &c, "q", 5);
        SOFT(spool_files(base + 1));
        imdbc_close(a);
        unserve(db, s);
        SOFT(imdbsp_live() == base);
        close(c.fd);
    }
}

/* P1: no spool directory: a portal's rows past the bounds refused by name, as before (fetch them whole); a spools' bound
 * too small for them (--copy-spool) refused by name; a write's RETURNING past both held all the same (in memory, then in
 * a spool past the bound: its commit stands). 40,000 rows of 3 cells past a reply budget of 4 MiB; a bound of 256 KiB */
static void t_server_pg_spool_refused(void)
{
    /* (over TLS the server directory holding the certificate gives the server its spool/: no shape without one there) */
    for (int shape = g_pg_tls ? 1 : 0; shape < 2; shape++) {
        imdbs_opts o;
        memset(&o, 0, sizeof o);
        o.reply_budget = 4u << 20;
        if (shape) o.copy_spool = 256u << 10; /* (well under the 40,000 rows' frames, about 1 MiB) */
        else g_nospool = true;
        imdbs *s = NULL;
        imdb_db *db = serve_pg(&s, &o);
        g_nospool = false;
        CHECK(db);
        if (!db) return;
        imdbc *a = login("admin", "pw-admin");
        CHECK(a);
        if (!a) {
            unserve(db, s);
            return;
        }
        load_rows(a, 400);
        int64_t base = imdbsp_live();
        pgc c;
        char err[300], code[8];
        CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
        PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
        uint64_t n0 = counts_of(s).requests;
        px_parse(c.fd, "w", "SELECT id, v, v AS v2 FROM big2 WHERE id < 100000 ORDER BY id", 0, NULL);
        px_bind(c.fd, "p", "w", 0, NULL, 0, 0);
        px_exec(c.fd, "p", 3);
        pg_send(c.fd, 'S', NULL, 0);
        pg_ran(s, n0, 4);
        uint64_t h = FNV0;
        PGH(&c, "1 2 E[54000] Z[E]", 0, &h);
        SOFT(strstr(g_pg_emsg, shape ? "the server's spools (--copy-spool)" : "fetch them whole") != NULL);
        PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
        SOFT(spool_files(base));
        PGQ(&c, "CREATE TABLE wr (id INT64 PRIMARY KEY, v INT64)", "C[CREATE TABLE] Z[I]");
        n0 = counts_of(s).requests;
        px_parse(c.fd, "", "INSERT INTO wr SELECT id, v FROM big2 WHERE id < 100000 RETURNING id, v, v AS v2", 0, NULL);
        px_bind(c.fd, "r", "", 0, NULL, 0, 0);
        px_exec(c.fd, "r", 100);
        px_exec(c.fd, "r", 0);
        pg_send(c.fd, 'S', NULL, 0);
        pg_ran(s, n0, 5);
        PGH(&c, "1 2 s C[INSERT 0 39900] Z[I]", 40000, &h);
        PGQ(&c, "SELECT COUNT(*) AS n FROM wr", "T[n:20] D[40000] C[SELECT 1] Z[I]");
        SOFT(spool_files(base));
        SOFT(spools_empty(s));
        close(c.fd);
        imdbc_close(a);
        unserve(db, s);
    }
}

/* P1 (the 23:5x review's 2): portals' spools share --copy-spool with COPY's: while a spooled portal holds part of it, a COPY
 * FROM that would pass the rest is refused by name at once (54000, --copy-spool), a small one taken; once the portal is
 * Closed the first is taken too */
static void t_server_pg_spool_copy(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.reply_budget = 4u << 20;
    o.copy_spool = 3u << 20;
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, &o);
    CHECK(db);
    if (!db) return;
    imdbc *a = login("admin", "pw-admin");
    CHECK(a);
    size_t cap = 4u << 20;
    char *d = malloc(cap);
    CHECK(d);
    if (!a || !d) {
        free(d);
        if (a) imdbc_close(a);
        unserve(db, s);
        return;
    }
    load_rows(a, 400);
    reply r = {0};
    SOFT(q1(a, "CREATE TABLE t (id INT64 PRIMARY KEY, name TEXT, v INT64)", &r) == 0 && !r.nerr);
    int64_t base = imdbsp_live();
    pgc c;
    char err[300], code[8];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    px_parse(c.fd, "w", "SELECT id, v, v AS v2 FROM big2 WHERE id < 100000 ORDER BY id", 0, NULL);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 Z[T]");
    spool_part(s, &c, "p", 2);
    SOFT(spool_files(base + 1));
    uint64_t held = spool_held(s), bound = 3u << 20;
    /* a COPY's data within the bound alone but past what the portal leaves of it */
    int rows = held < bound ? (int)((bound - held / 2) / 215) : 1000;
    size_t n = make_wide_rows(d, cap, 1000, 1000 + rows);
    fprintf(stderr, "    a portal's spool holds %llu bytes; a COPY of %zu bytes against a bound of %llu\n", (unsigned long long)held,
            n, (unsigned long long)bound);
    SOFT(held > 0 && n < bound && held + n > bound);
    SOFT(copy_in(a, "COPY t FROM STDIN", d, n, 65536, &r) == 0 && r.nerr == 1 && r.err_code == (uint32_t)-IMDB_ERR_LIMIT &&
         strstr(r.err, "--copy-spool"));
    size_t m = make_rows(d, cap, 0, 100);
    SOFT(copy_in(a, "COPY t FROM STDIN", d, m, 0, &r) == 0 && !r.nerr);
    SOFT(q1(a, "SELECT COUNT(*) FROM t", &r) == 0 && !strcmp(r.text, "100\n"));
    SOFT(spool_held(s) == held); /* (the COPYs' spools given back) */
    px_named(c.fd, 'C', 'P', "p");
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "3 Z[T]");
    SOFT(spool_files(base) && spool_held(s) == 0);
    n = make_wide_rows(d, cap, 1000, 1000 + rows);
    SOFT(copy_in(a, "COPY t FROM STDIN", d, n, 65536, &r) == 0 && !r.nerr);
    char want[32];
    snprintf(want, sizeof want, "%d\n", 100 + rows);
    SOFT(q1(a, "SELECT COUNT(*) FROM t", &r) == 0 && !strcmp(r.text, want));
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    SOFT(spools_empty(s));
    free(d);
    close(c.fd);
    imdbc_close(a);
    unserve(db, s);
}

/* P1 (the 00:2x review's 3): the descriptors a server's options need (main.c's RLIMIT_NOFILE check): 8 a connection and 448,
 * 12 a connection with a PostgreSQL listener (--pg-socket-dir or --pg-tcp) and a spool directory (--spool-dir or
 * --server-dir's spool/: a v3 connection's PGX_SPOOLS portal spools), the listener or the spool alone 8 (README's 2,496) */
static void t_server_fds_needed(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    CHECK(imdbs_fds_needed(&o) == 2496);
    o.server_dir = "sd";
    CHECK(imdbs_fds_needed(&o) == 2496);
    o.pg_socket = "pg/.s.PGSQL.5432";
    CHECK(imdbs_fds_needed(&o) == 3520);
    o.server_dir = NULL;
    CHECK(imdbs_fds_needed(&o) == 2496);
    o.spool_dir = "spool";
    CHECK(imdbs_fds_needed(&o) == 3520);
    o.pg_socket = NULL, o.pg_tcp = "127.0.0.1:0";
    CHECK(imdbs_fds_needed(&o) == 3520);
    o.max_conns = 10;
    CHECK(imdbs_fds_needed(&o) == 10 * 12 + 448);
    o.pg_tcp = NULL;
    CHECK(imdbs_fds_needed(&o) == 10 * 8 + 448);
}

/* P1 (the 23:5x review's 3): the stop racing a connection's end while that connection holds a spooled portal (the stop frees
 * it holding the server's lock, pgx_hold_free_locked; the connection's close unlocked, RQ_CLOSE's pgx_hold_free): the file
 * closed once, whichever comes first (TSan's run: build-tsan) */
static void t_server_pg_spool_race(void)
{
    for (int k = 0; k < 4; k++) {
        imdbs_opts o;
        memset(&o, 0, sizeof o);
        o.reply_budget = 1u << 20;
        imdbs *s = NULL;
        imdb_db *db = serve_pg(&s, &o);
        CHECK(db);
        if (!db) return;
        imdbc *a = login("admin", "pw-admin");
        CHECK(a);
        if (!a) {
            unserve(db, s);
            return;
        }
        load_rows(a, 100); /* big2: 10,000 rows, 3 cells each past a budget of 1 MiB */
        imdbc_close(a);
        int64_t base = imdbsp_live();
        pgc c;
        char err[300], code[8];
        CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
        PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
        px_parse(c.fd, "w", "SELECT id, v, v AS v2 FROM big2 ORDER BY id", 0, NULL);
        pg_send(c.fd, 'S', NULL, 0);
        PGQ(&c, NULL, "1 Z[T]");
        spool_part(s, &c, "q", 5);
        SOFT(spool_files(base + 1));
        unserve_arg ua = {db, s};
        pthread_t th;
        if (k & 1) close(c.fd); /* the close first (its RQ_CLOSE may still be queued at the stop), else the stop first */
        CHECK(pthread_create(&th, NULL, unserve_thr, &ua) == 0);
        if (!(k & 1)) {
            usleep((useconds_t)k * 500u);
            close(c.fd);
        }
        pthread_join(th, NULL);
        SOFT(imdbsp_live() == base);
    }
}

/* P1, the 23:5x review's 7, reshaped (12-01, BRIEF-ARRAYS-3: the first shape was refused by a cap before any spool was
 * written: the result cap; "a join of more than 4194304 rows"; the 1 GiB statement_memory): a measure, recorded, never
 * asserted on its times, skipped unless IMDB_PG_SPOOL_MEASURE is set. The engine thread writes a portal's whole spool in
 * its first Execute's turn, so another session's statement waits that out with the statement's own run. The shape now: a
 * plain table of 400,000 rows, no join (4 x 100,000 by INSERT ... SELECT FROM generate_series, pgbench's way), each row an
 * INT64 key, two INT64s and a TEXT of about 101 bytes; its SELECT's result 400,000 x 4 cells of 48 bytes (76,800,000) and
 * about 40,400,000 bytes of text, about 117 MB: past PGX_BYTES (16 MiB, its connection's) and this server's reply budget
 * (64 MiB, set here), so a portal fetched in parts holds it in a spool file; well under the statement's memory (no budget:
 * the 1 GiB result cap, whose check counts the cells' doubled capacity, 524,288 rows: 100,663,296 bytes, and the text's
 * buffer, at most 64 MiB: about 168 MB); no join (no 4,194,304-row cap). The portal fetches 10 rows (its run and its
 * spool's write, one engine turn), then the rest 50,000 at a time from its spool; apart, the same SELECT is fetched whole
 * (its replies past the budget spilled, read as they come); meanwhile an IMDBWIR1 session sends SELECT 1 again and again.
 * Printed: each phase's time and SELECT 1's longest wait in it, the spool's bytes held; the spool's write time is the first
 * part's less the whole fetch's run to its first row (the same statement's run), an estimate. CHECKED: a spool WAS written
 * (an imagedb spool file open and server.spool.held_bytes past 0 after the first part; the portal's parts' rows every row):
 * a run that wrote none says so and fails */
typedef struct {
    imdbc *b;
    _Atomic bool stop;
    uint64_t max_ms, n;
} sel1_arg;
static void *sel1_thr(void *p)
{
    sel1_arg *a = p;
    while (!atomic_load(&a->stop)) {
        reply r = {0};
        uint64_t t0 = imdb_mono_ns();
        if (q1(a->b, "SELECT 1", &r) || r.nerr) break;
        uint64_t ms = (imdb_mono_ns() - t0) / 1000000u;
        if (ms > a->max_ms) a->max_ms = ms;
        a->n++;
        usleep(1000);
    }
    return NULL;
}
static void t_server_pg_spool_measure(void)
{
    if (!getenv("IMDB_PG_SPOOL_MEASURE")) return;
    g_nomem = true; /* (no memory budget: the statement cap its 1 GiB, not a budget's quarter) */
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.reply_budget = 64u << 20; /* (the result past it too, as past its connection's 16 MiB) */
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, &o);
    CHECK(db);
    if (!db) return;
    imdbc *a = login("admin", "pw-admin");
    CHECK(a);
    if (!a) {
        unserve(db, s);
        return;
    }
    enum { NROWS = 400000, PART = 50000 };
    reply r = {0};
    SOFT(q1(a, "CREATE TABLE wide (id INT64 PRIMARY KEY, a INT64, b INT64, t TEXT)", &r) == 0 && !r.nerr);
    uint64_t tl = imdb_mono_ns();
    for (int k = 0; k < NROWS / 100000; k++) { /* (pgbench's load: 100,000 rows a statement) */
        char ins[512];
        snprintf(ins, sizeof ins, "INSERT INTO wide SELECT g.n, g.n * 7, g.n %% 1000, 'row ' || CAST(g.n AS TEXT) || ' %s' FROM "
                 "generate_series(%d, %d) AS g(n)", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
                 k * 100000 + 1, (k + 1) * 100000);
        memset(&r, 0, sizeof r);
        if (q1(a, ins, &r) || r.nerr) fprintf(stderr, "    load %d: rc %d, code %u: %s\n", k, r.rc, r.err_code, r.err);
        CHECK(!r.rc && !r.nerr);
    }
    fprintf(stderr, "    loaded %d rows in %llu ms\n", (int)NROWS, (unsigned long long)((imdb_mono_ns() - tl) / 1000000u));
    static const char sel[] = "SELECT id, a, b, t FROM wide ORDER BY id";
    int64_t base = imdbsp_live();
    pgc c;
    char err[300], code[8], lg[512];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    /* (1) whole: the statement's run (to its first DataRow), its replies sent past the budget as they come */
    uint64_t run_ms = 0;
    {
        sel1_arg sa = {.b = a};
        pthread_t th;
        CHECK(pthread_create(&th, NULL, sel1_thr, &sa) == 0);
        usleep(200000);
        uint64_t t0 = imdb_mono_ns(), rows = 0;
        px_parse(c.fd, "", sel, 0, NULL);
        px_bind(c.fd, "", "", 0, NULL, 0, 0);
        px_exec(c.fd, "", 0);
        pg_send(c.fd, 'S', NULL, 0);
        for (;;) {
            char t;
            uint8_t *mb = NULL;
            uint32_t n;
            if (pg_msg(c.fd, &t, &mb, &n, false)) break;
            if (t == 'D' && !rows++) run_ms = (imdb_mono_ns() - t0) / 1000000u;
            free(mb);
            if (t == 'Z') break;
        }
        uint64_t all_ms = (imdb_mono_ns() - t0) / 1000000u;
        atomic_store(&sa.stop, true);
        pthread_join(th, NULL);
        fprintf(stderr, "    whole: %llu rows, its first at %llu ms (the run), all at %llu ms; another session's SELECT 1: %llu "
                        "runs, its longest wait %llu ms\n", (unsigned long long)rows, (unsigned long long)run_ms,
                (unsigned long long)all_ms, (unsigned long long)sa.n, (unsigned long long)sa.max_ms);
        SOFT(rows == NROWS);
        SOFT(spool_files(base)); /* (its replies' spill, if any, gone with them) */
    }
    /* (2) a portal in a block: 10 rows (the run and the spool's write, one engine turn) */
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    sel1_arg s1 = {.b = a};
    pthread_t th1;
    CHECK(pthread_create(&th1, NULL, sel1_thr, &s1) == 0);
    usleep(200000);
    uint64_t t0 = imdb_mono_ns(), h = FNV0, rows = 0, n0 = counts_of(s).requests;
    px_parse(c.fd, "", sel, 0, NULL);
    px_bind(c.fd, "p", "", 0, NULL, 0, 0);
    px_exec(c.fd, "p", 10);
    pg_send(c.fd, 'S', NULL, 0);
    SOFT(requests_past(s, n0 + 3)); /* (a reader that waits: the spool's write is all in the Execute's turn) */
    pg_hashed(&c, lg, sizeof lg, &rows, &h);
    uint64_t first_ms = (imdb_mono_ns() - t0) / 1000000u;
    atomic_store(&s1.stop, true);
    pthread_join(th1, NULL);
    int64_t live = imdbsp_live();
    imdbs_counts cn = counts_of(s);
    bool wrote = live > base && cn.spool_held > 0 && !strcmp(lg, "1 2 s Z[T]") && rows == 10;
    if (!wrote)
        fprintf(stderr, "    NO SPOOL WRITTEN: the first part %s (%s), %llu rows; spool files %lld (before %lld), held %llu bytes\n",
                lg, g_pg_emsg, (unsigned long long)rows, (long long)live, (long long)base, (unsigned long long)cn.spool_held);
    CHECK(wrote);
    /* (3) the rest from its spool, PART rows an Execute */
    sel1_arg s2 = {.b = a};
    pthread_t th2;
    CHECK(pthread_create(&th2, NULL, sel1_thr, &s2) == 0);
    uint64_t t1 = imdb_mono_ns(), parts = 0;
    for (int k = 0; wrote && k < NROWS / PART + 1; k++) {
        uint64_t got = 0;
        px_exec(c.fd, "p", PART);
        pg_send(c.fd, 'S', NULL, 0);
        pg_hashed(&c, lg, sizeof lg, &got, &h);
        rows += got, parts++;
        if (strcmp(lg, "s Z[T]")) break; /* its last part: C[SELECT n] Z[T] */
    }
    uint64_t rest_ms = (imdb_mono_ns() - t1) / 1000000u;
    atomic_store(&s2.stop, true);
    pthread_join(th2, NULL);
    fprintf(stderr, "    a portal: its first 10 rows at %llu ms (the run and the spool's write; SELECT 1's longest wait %llu ms, "
                    "%llu runs), the spool %llu bytes held, its write about %lld ms (the first part less the whole fetch's run, "
                    "%llu ms); the rest, %llu parts of up to %d rows, in %llu ms (%s; SELECT 1's longest wait %llu ms, %llu runs); "
                    "%llu rows in all\n",
            (unsigned long long)first_ms, (unsigned long long)s1.max_ms, (unsigned long long)s1.n,
            (unsigned long long)cn.spool_held, (long long)first_ms - (long long)run_ms, (unsigned long long)run_ms,
            (unsigned long long)parts, (int)PART, (unsigned long long)rest_ms, lg, (unsigned long long)s2.max_ms,
            (unsigned long long)s2.n, (unsigned long long)rows);
    CHECK(!wrote || rows == NROWS); /* (every row through the spool's parts) */
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    SOFT(spool_files(base)); /* (its file gone with the portal) */
    close(c.fd);
    imdbc_close(a);
    unserve(db, s);
}

/* P2 (D40 #5): ROLLBACK TO a savepoint closes the portals made inside it, held to PostgreSQL 14's answers (.work/scratch/
 * portals/PGREF.md, pgref-p2.out, -p2b.out, -p2c.out: a raw v3 client against a private postgres:14): a portal bound and
 * first executed before the savepoint lives on; one bound inside it is gone (34000, its words), executed in part, never
 * executed, run to its end, the unnamed one; nested savepoints; RELEASE keeps them (and a ROLLBACK TO the savepoint it
 * merged into closes them); a name used twice; ROLLBACK TO through the extended protocol (the portal running it made inside
 * the savepoint gone too; the messages after the 34000 skipped to the Sync); an error inside the savepoint; a write's
 * portal. Where imagedb closes and PostgreSQL goes on, by decision (the coordinator's 00:2x, QUESTIONS.md Q1, option 2): a
 * portal whose held rows its first Execute computed inside a savepoint is closed at ROLLBACK TO it (imagedb computes them
 * there, PostgreSQL at the Bind), so no row a rolled-back savepoint wrote is delivered: P2.1, P2.1b, P2.6, P2.11, P2.12,
 * each asserted closed with PostgreSQL's answer beside it */
static void t_server_pg_savepoints(void)
{
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, NULL);
    CHECK(db);
    if (!db) return;
    pgc c;
    char err[300], code[8];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    PGQ(&c, "CREATE TABLE sv (id INT64 PRIMARY KEY)", "C[CREATE TABLE] Z[I]");
    PGQ(&c, "INSERT INTO sv VALUES (1), (2), (3), (4), (5)", "C[INSERT 0 5] Z[I]");
    static const char sel[] = "SELECT id FROM sv ORDER BY id";
    /* P2.1, the deciding case: bound before SAVEPOINT s, first executed inside s, then ROLLBACK TO s: closed (its rows
     * computed inside s; PostgreSQL's: D[2] s Z[T], its rows its Bind's) */
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    px_parse(c.fd, "", sel, 0, NULL);
    px_bind(c.fd, "p", "", 0, NULL, 0, 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 Z[T]");
    PGQ(&c, "SAVEPOINT s", "C[SAVEPOINT] Z[T]");
    px_exec(c.fd, "p", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "D[1] s Z[T]");
    PGQ(&c, "ROLLBACK TO s", "C[ROLLBACK] Z[T]");
    px_exec(c.fd, "p", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "E[34000] Z[E]");
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    /* P2.14: the same with RELEASE s and no ROLLBACK TO: it lives on (PostgreSQL's) */
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    px_parse(c.fd, "", sel, 0, NULL);
    px_bind(c.fd, "p", "", 0, NULL, 0, 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 Z[T]");
    PGQ(&c, "SAVEPOINT s", "C[SAVEPOINT] Z[T]");
    px_exec(c.fd, "p", 2);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "D[1] D[2] s Z[T]");
    PGQ(&c, "RELEASE s", "C[RELEASE] Z[T]");
    px_exec(c.fd, "p", 2);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "D[3] D[4] s Z[T]");
    PGQ(&c, "COMMIT", "C[COMMIT] Z[I]");
    /* P2.11 (the coordinator's (a)): bound before SAVEPOINT a; SAVEPOINT s; first executed inside s; RELEASE s (its rows now
     * a's); ROLLBACK TO a: closed (PostgreSQL's: D[3] s Z[T], the portal made before a) */
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    px_parse(c.fd, "", sel, 0, NULL);
    px_bind(c.fd, "p", "", 0, NULL, 0, 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 Z[T]");
    PGQ(&c, "SAVEPOINT a", "C[SAVEPOINT] Z[T]");
    PGQ(&c, "SAVEPOINT s", "C[SAVEPOINT] Z[T]");
    px_exec(c.fd, "p", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "D[1] s Z[T]");
    PGQ(&c, "RELEASE s", "C[RELEASE] Z[T]");
    px_exec(c.fd, "p", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "D[2] s Z[T]");
    PGQ(&c, "ROLLBACK TO a", "C[ROLLBACK] Z[T]");
    px_exec(c.fd, "p", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "E[34000] Z[E]");
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    /* P2.12 (the coordinator's (b)): a write's portal (INSERT ... RETURNING) bound before s, first run inside s, fetched in
     * part, then ROLLBACK TO s: its rows undone, the portal closed. PostgreSQL's goes on delivering the undone rows:
     * D[12] D[13] s, then D[14] C[INSERT 0 1], while count(*) says 5 */
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    px_parse(c.fd, "", "INSERT INTO sv VALUES (10), (11), (12), (13), (14) RETURNING id", 0, NULL);
    px_bind(c.fd, "w", "", 0, NULL, 0, 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 Z[T]");
    PGQ(&c, "SAVEPOINT s", "C[SAVEPOINT] Z[T]");
    px_exec(c.fd, "w", 2);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "D[10] D[11] s Z[T]");
    PGQ(&c, "ROLLBACK TO s", "C[ROLLBACK] Z[T]");
    PGQ(&c, "SELECT COUNT(*) AS n FROM sv", "T[n:20] D[5] C[SELECT 1] Z[T]");
    px_exec(c.fd, "w", 2);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "E[34000] Z[E]");
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    /* P2.1d: bound before s, first executed after ROLLBACK TO s */
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    px_parse(c.fd, "", sel, 0, NULL);
    px_bind(c.fd, "p", "", 0, NULL, 0, 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 Z[T]");
    PGQ(&c, "SAVEPOINT s", "C[SAVEPOINT] Z[T]");
    PGQ(&c, "ROLLBACK TO s", "C[ROLLBACK] Z[T]");
    px_exec(c.fd, "p", 2);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "D[1] D[2] s Z[T]");
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    /* P2.1b (QUESTIONS.md Q1): s writes 0 and 9 between the Bind and the first Execute. imagedb computes the rows at the
     * first Execute, so they hold s's rows (a difference older than P2: PostgreSQL's are its Bind's, D[1] D[2] s), and at
     * ROLLBACK TO s the portal is closed, never delivering 9 (PostgreSQL's goes on: D[3] D[4] D[5] C[SELECT 3]) */
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    px_parse(c.fd, "", sel, 0, NULL);
    px_bind(c.fd, "p", "", 0, NULL, 0, 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 Z[T]");
    PGQ(&c, "SAVEPOINT s", "C[SAVEPOINT] Z[T]");
    PGQ(&c, "INSERT INTO sv VALUES (0), (9)", "C[INSERT 0 2] Z[T]");
    px_exec(c.fd, "p", 2);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "D[0] D[1] s Z[T]");
    PGQ(&c, "ROLLBACK TO s", "C[ROLLBACK] Z[T]");
    px_exec(c.fd, "p", 10);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "E[34000] Z[E]");
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    /* P2.2: made before s, fetched in part before it and inside it, then ROLLBACK TO s: it lives on */
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    px_parse(c.fd, "", sel, 0, NULL);
    px_bind(c.fd, "p", "", 0, NULL, 0, 0);
    px_exec(c.fd, "p", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 D[1] s Z[T]");
    PGQ(&c, "SAVEPOINT s", "C[SAVEPOINT] Z[T]");
    px_exec(c.fd, "p", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "D[2] s Z[T]");
    PGQ(&c, "ROLLBACK TO s", "C[ROLLBACK] Z[T]");
    px_exec(c.fd, "p", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "D[3] s Z[T]");
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    /* P2.3: bound inside s and fetched in part; never executed; run to its end; the unnamed one: each gone at ROLLBACK TO s */
    static const struct {
        const char *portal;
        int32_t first; /* -1: not executed */
        const char *before;
    } in[4] = {{"a", 1, "1 2 D[1] s Z[T]"}, {"b", -1, "1 2 Z[T]"}, {"c", 0, "1 2 D[1] D[2] D[3] D[4] D[5] C[SELECT 5] Z[T]"},
               {"", 1, "1 2 D[1] s Z[T]"}};
    for (int k = 0; k < 4; k++) {
        PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
        PGQ(&c, "SAVEPOINT s", "C[SAVEPOINT] Z[T]");
        px_parse(c.fd, "", sel, 0, NULL);
        px_bind(c.fd, in[k].portal, "", 0, NULL, 0, 0);
        if (in[k].first >= 0) px_exec(c.fd, in[k].portal, (uint32_t)in[k].first);
        pg_send(c.fd, 'S', NULL, 0);
        PGQ(&c, NULL, in[k].before);
        PGQ(&c, "ROLLBACK TO s", "C[ROLLBACK] Z[T]");
        px_exec(c.fd, in[k].portal, 1);
        pg_send(c.fd, 'S', NULL, 0);
        char lg[512];
        g_pg_emsg[0] = 0;
        uint64_t r0 = 0, h = FNV0;
        pg_hashed(&c, lg, sizeof lg, &r0, &h);
        SOFT(!strcmp(lg, "E[34000] Z[E]"));
        char want[96];
        snprintf(want, sizeof want, "portal \"%s\" does not exist", in[k].portal); /* PostgreSQL's words */
        if (strcmp(g_pg_emsg, want)) fprintf(stderr, "    P2.3 %d: %s: %s\n", k, lg, g_pg_emsg);
        SOFT(!strcmp(g_pg_emsg, want));
        PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    }
    /* P2.4: nested: bound in s2 inside s1, ROLLBACK TO s1: gone; bound in s1, ROLLBACK TO s2 keeps it, TO s1 closes it */
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    PGQ(&c, "SAVEPOINT s1", "C[SAVEPOINT] Z[T]");
    PGQ(&c, "SAVEPOINT s2", "C[SAVEPOINT] Z[T]");
    px_parse(c.fd, "", sel, 0, NULL);
    px_bind(c.fd, "p", "", 0, NULL, 0, 0);
    px_exec(c.fd, "p", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 D[1] s Z[T]");
    PGQ(&c, "ROLLBACK TO s1", "C[ROLLBACK] Z[T]");
    px_exec(c.fd, "p", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "E[34000] Z[E]");
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    PGQ(&c, "SAVEPOINT s1", "C[SAVEPOINT] Z[T]");
    px_parse(c.fd, "", sel, 0, NULL);
    px_bind(c.fd, "p", "", 0, NULL, 0, 0);
    px_exec(c.fd, "p", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 D[1] s Z[T]");
    PGQ(&c, "SAVEPOINT s2", "C[SAVEPOINT] Z[T]");
    px_exec(c.fd, "p", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "D[2] s Z[T]");
    PGQ(&c, "ROLLBACK TO s2", "C[ROLLBACK] Z[T]");
    px_exec(c.fd, "p", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "D[3] s Z[T]");
    PGQ(&c, "ROLLBACK TO s1", "C[ROLLBACK] Z[T]");
    px_exec(c.fd, "p", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "E[34000] Z[E]");
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    /* P2.5: RELEASE keeps it; RELEASE s2 then ROLLBACK TO s1 closes it; bound in s1, RELEASE s1, SAVEPOINT s3, ROLLBACK TO
     * s3 keeps it */
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    PGQ(&c, "SAVEPOINT s", "C[SAVEPOINT] Z[T]");
    px_parse(c.fd, "", sel, 0, NULL);
    px_bind(c.fd, "p", "", 0, NULL, 0, 0);
    px_exec(c.fd, "p", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 D[1] s Z[T]");
    PGQ(&c, "RELEASE s", "C[RELEASE] Z[T]");
    px_exec(c.fd, "p", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "D[2] s Z[T]");
    PGQ(&c, "COMMIT", "C[COMMIT] Z[I]");
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    PGQ(&c, "SAVEPOINT s1", "C[SAVEPOINT] Z[T]");
    PGQ(&c, "SAVEPOINT s2", "C[SAVEPOINT] Z[T]");
    px_parse(c.fd, "", sel, 0, NULL);
    px_bind(c.fd, "p", "", 0, NULL, 0, 0);
    px_exec(c.fd, "p", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 D[1] s Z[T]");
    PGQ(&c, "RELEASE s2", "C[RELEASE] Z[T]");
    px_exec(c.fd, "p", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "D[2] s Z[T]");
    PGQ(&c, "ROLLBACK TO s1", "C[ROLLBACK] Z[T]");
    px_exec(c.fd, "p", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "E[34000] Z[E]");
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    PGQ(&c, "SAVEPOINT s1", "C[SAVEPOINT] Z[T]");
    px_parse(c.fd, "", sel, 0, NULL);
    px_bind(c.fd, "p", "", 0, NULL, 0, 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 Z[T]");
    PGQ(&c, "RELEASE s1", "C[RELEASE] Z[T]");
    PGQ(&c, "SAVEPOINT s3", "C[SAVEPOINT] Z[T]");
    PGQ(&c, "ROLLBACK TO s3", "C[ROLLBACK] Z[T]");
    px_exec(c.fd, "p", 2);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "D[1] D[2] s Z[T]");
    PGQ(&c, "COMMIT", "C[COMMIT] Z[I]");
    /* P2.6: a name used twice: bound in the first s, first executed after ROLLBACK TO s (the second): its rows computed
     * inside the second s, so ROLLBACK TO it again closes it (PostgreSQL's: D[2] s Z[T], bound in the first s) */
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    PGQ(&c, "SAVEPOINT s", "C[SAVEPOINT] Z[T]");
    px_parse(c.fd, "", sel, 0, NULL);
    px_bind(c.fd, "p", "", 0, NULL, 0, 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 Z[T]");
    PGQ(&c, "SAVEPOINT s", "C[SAVEPOINT] Z[T]");
    PGQ(&c, "ROLLBACK TO s", "C[ROLLBACK] Z[T]");
    px_exec(c.fd, "p", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "D[1] s Z[T]");
    PGQ(&c, "ROLLBACK TO s", "C[ROLLBACK] Z[T]");
    px_exec(c.fd, "p", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "E[34000] Z[E]");
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    /* P2.6b: the name used twice, the portal bound and first executed in the first s: ROLLBACK TO s (the second) keeps it,
     * twice; RELEASE s (the second), then ROLLBACK TO s (the first) closes it (PostgreSQL's, each) */
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    PGQ(&c, "SAVEPOINT s", "C[SAVEPOINT] Z[T]");
    px_parse(c.fd, "", sel, 0, NULL);
    px_bind(c.fd, "p", "", 0, NULL, 0, 0);
    px_exec(c.fd, "p", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 D[1] s Z[T]");
    PGQ(&c, "SAVEPOINT s", "C[SAVEPOINT] Z[T]");
    PGQ(&c, "ROLLBACK TO s", "C[ROLLBACK] Z[T]");
    px_exec(c.fd, "p", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "D[2] s Z[T]");
    PGQ(&c, "ROLLBACK TO s", "C[ROLLBACK] Z[T]");
    px_exec(c.fd, "p", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "D[3] s Z[T]");
    PGQ(&c, "RELEASE s", "C[RELEASE] Z[T]");
    PGQ(&c, "ROLLBACK TO s", "C[ROLLBACK] Z[T]");
    px_exec(c.fd, "p", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "E[34000] Z[E]");
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    /* P2.15 (the coordinator's 00:5x): one Query holding ROLLBACK TO a; SAVEPOINT c; ROLLBACK TO c, a portal made inside a
     * (before c): closed by the first (each statement of a Query its own marks: pgx_sp_before/after in run()'s loop, so the
     * last cut, c's, never hides a's); P2.16 the same three by Parse, Bind and Execute in one pipeline (PostgreSQL's, each) */
    for (int ext = 0; ext < 2; ext++) {
        PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
        PGQ(&c, "SAVEPOINT a", "C[SAVEPOINT] Z[T]");
        px_parse(c.fd, "", sel, 0, NULL);
        px_bind(c.fd, "p", "", 0, NULL, 0, 0);
        px_exec(c.fd, "p", 1);
        pg_send(c.fd, 'S', NULL, 0);
        PGQ(&c, NULL, "1 2 D[1] s Z[T]");
        if (!ext) {
            PGQ(&c, "ROLLBACK TO a; SAVEPOINT c; ROLLBACK TO c", "C[ROLLBACK] C[SAVEPOINT] C[ROLLBACK] Z[T]");
            px_exec(c.fd, "p", 1);
            pg_send(c.fd, 'S', NULL, 0);
            PGQ(&c, NULL, "E[34000] Z[E]");
        } else {
            static const char *const three[3][2] = {{"r1", "ROLLBACK TO a"}, {"s1", "SAVEPOINT c"}, {"r2", "ROLLBACK TO c"}};
            for (int k = 0; k < 3; k++) {
                px_parse(c.fd, three[k][0], three[k][1], 0, NULL);
                px_bind(c.fd, "", three[k][0], 0, NULL, 0, 0);
                px_exec(c.fd, "", 0);
            }
            px_exec(c.fd, "p", 1);
            pg_send(c.fd, 'S', NULL, 0);
            PGQ(&c, NULL, "1 2 C[ROLLBACK] 1 2 C[SAVEPOINT] 1 2 C[ROLLBACK] E[34000] Z[E]");
        }
        PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    }
    /* the coordinator's 01:2x: the block parked while another session takes its turns (an autocommit write and reads
     * between the SAVEPOINT and the ROLLBACK TO, the block's own write between them too: swap_out, swap_in): the serials
     * are the transaction's, so a portal made inside s still closes and one made before it lives on */
    {
        pgc d;
        CHECK(pg_open(&d, "admin", "pw-admin", false, err, sizeof err, code) == 0);
        PGQ(&d, "CREATE TABLE sv2 (id INT64 PRIMARY KEY)", "C[CREATE TABLE] Z[I]");
        PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
        PGQ(&c, "INSERT INTO sv VALUES (20)", "C[INSERT 0 1] Z[T]");
        px_parse(c.fd, "", sel, 0, NULL);
        px_bind(c.fd, "o", "", 0, NULL, 0, 0);
        px_exec(c.fd, "o", 1);
        pg_send(c.fd, 'S', NULL, 0);
        PGQ(&c, NULL, "1 2 D[1] s Z[T]");
        PGQ(&c, "SAVEPOINT s", "C[SAVEPOINT] Z[T]");
        px_parse(c.fd, "", sel, 0, NULL);
        px_bind(c.fd, "i", "", 0, NULL, 0, 0);
        px_exec(c.fd, "i", 1);
        pg_send(c.fd, 'S', NULL, 0);
        PGQ(&c, NULL, "1 2 D[1] s Z[T]");
        PGQ(&d, "INSERT INTO sv2 VALUES (1)", "C[INSERT 0 1] Z[I]");
        PGQ(&d, "SELECT COUNT(*) AS n FROM sv", "T[n:20] D[5] C[SELECT 1] Z[I]");
        PGQ(&c, "INSERT INTO sv VALUES (21)", "C[INSERT 0 1] Z[T]");
        PGQ(&d, "INSERT INTO sv2 VALUES (2)", "C[INSERT 0 1] Z[I]");
        PGQ(&c, "ROLLBACK TO s", "C[ROLLBACK] Z[T]");
        px_exec(c.fd, "o", 1);
        pg_send(c.fd, 'S', NULL, 0);
        PGQ(&c, NULL, "D[2] s Z[T]");
        px_exec(c.fd, "i", 1);
        pg_send(c.fd, 'S', NULL, 0);
        PGQ(&c, NULL, "E[34000] Z[E]");
        PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
        PGQ(&d, "SELECT COUNT(*) AS n FROM sv2", "T[n:20] D[2] C[SELECT 1] Z[I]");
        close(d.fd);
    }
    /* P2.17, P2.18 (the coordinator's 02:2x: a client's error recovery, pgjdbc's autosave, psql's ON_ERROR_ROLLBACK): o made
     * and fetched in part before s, i made inside s; an error inside s aborts the block; ROLLBACK TO s by a Query (P2.17) or
     * by Parse, Bind and Execute in the aborted block with o's and i's Executes behind it in one pipeline (P2.18): o's next
     * rows, i closed (PostgreSQL's, each) */
    for (int ext = 0; ext < 2; ext++) {
        PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
        px_parse(c.fd, "", sel, 0, NULL);
        px_bind(c.fd, "o", "", 0, NULL, 0, 0);
        px_exec(c.fd, "o", 2);
        pg_send(c.fd, 'S', NULL, 0);
        PGQ(&c, NULL, "1 2 D[1] D[2] s Z[T]");
        PGQ(&c, "SAVEPOINT s", "C[SAVEPOINT] Z[T]");
        px_parse(c.fd, "", sel, 0, NULL);
        px_bind(c.fd, "i", "", 0, NULL, 0, 0);
        px_exec(c.fd, "i", 1);
        pg_send(c.fd, 'S', NULL, 0);
        PGQ(&c, NULL, "1 2 D[1] s Z[T]");
        PGQ(&c, "SELECT 1 / 0 AS x", "E[22012] Z[E]");
        if (!ext) {
            PGQ(&c, "ROLLBACK TO s", "C[ROLLBACK] Z[T]");
            px_exec(c.fd, "o", 2);
            pg_send(c.fd, 'S', NULL, 0);
            PGQ(&c, NULL, "D[3] D[4] s Z[T]");
            px_exec(c.fd, "i", 1);
            pg_send(c.fd, 'S', NULL, 0);
            PGQ(&c, NULL, "E[34000] Z[E]");
        } else {
            px_parse(c.fd, "r", "ROLLBACK TO s", 0, NULL);
            px_bind(c.fd, "", "r", 0, NULL, 0, 0);
            px_exec(c.fd, "", 0);
            px_exec(c.fd, "o", 2);
            px_exec(c.fd, "i", 1);
            pg_send(c.fd, 'S', NULL, 0);
            PGQ(&c, NULL, "1 2 C[ROLLBACK] D[3] D[4] s E[34000] Z[E]");
        }
        PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    }
    /* P2.19: a Parse of a three-statement text: refused (42601: PostgreSQL's words "cannot insert multiple commands into a
     * prepared statement", imagedb's its parser's at the second statement), the block aborted */
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    px_parse(c.fd, "x", "ROLLBACK TO a; SAVEPOINT c; ROLLBACK TO c", 0, NULL);
    pg_send(c.fd, 'S', NULL, 0);
    {
        char lg[512];
        g_pg_emsg[0] = 0;
        uint64_t r0 = 0, h = FNV0;
        pg_hashed(&c, lg, sizeof lg, &r0, &h);
        fprintf(stderr, "    P2.19: %s (%s)\n", lg, g_pg_emsg);
        SOFT(!strcmp(lg, "E[42601] Z[E]"));
    }
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    /* P2.7: ROLLBACK TO through Parse, Bind and Execute (the unnamed portal running it made inside s), then a (made inside
     * s: 34000), then SELECT 1 (skipped to the Sync); the block aborted until ROLLBACK TO s recovers it */
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    PGQ(&c, "SAVEPOINT s", "C[SAVEPOINT] Z[T]");
    px_parse(c.fd, "", sel, 0, NULL);
    px_bind(c.fd, "a", "", 0, NULL, 0, 0);
    px_exec(c.fd, "a", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 D[1] s Z[T]");
    px_parse(c.fd, "rb", "ROLLBACK TO s", 0, NULL);
    px_bind(c.fd, "", "rb", 0, NULL, 0, 0);
    px_exec(c.fd, "", 0);
    px_exec(c.fd, "a", 1);
    px_parse(c.fd, "", "SELECT 1", 0, NULL);
    px_bind(c.fd, "", "", 0, NULL, 0, 0);
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 C[ROLLBACK] E[34000] Z[E]");
    PGQ(&c, "SELECT 2", "E[25P02] Z[E]");
    PGQ(&c, "ROLLBACK TO s", "C[ROLLBACK] Z[T]");
    PGQ(&c, "SELECT 3 AS x", "T[x:20] D[3] C[SELECT 1] Z[T]");
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    /* P2.8: an error inside s after o (made before s) and i (made inside it): o refused in the aborted block (25P02); after
     * ROLLBACK TO s o lives on, i is gone */
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    px_parse(c.fd, "", sel, 0, NULL);
    px_bind(c.fd, "o", "", 0, NULL, 0, 0);
    px_exec(c.fd, "o", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 D[1] s Z[T]");
    PGQ(&c, "SAVEPOINT s", "C[SAVEPOINT] Z[T]");
    px_parse(c.fd, "", sel, 0, NULL);
    px_bind(c.fd, "i", "", 0, NULL, 0, 0);
    px_exec(c.fd, "i", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 D[1] s Z[T]");
    {
        char lg[512];
        pg_q(&c, "SELECT 1 / 0 AS x", lg, sizeof lg, false, NULL);
        SOFT(strstr(lg, "E[22012]") && strstr(lg, "Z[E]"));
    }
    px_exec(c.fd, "o", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "E[25P02] Z[E]");
    PGQ(&c, "ROLLBACK TO s", "C[ROLLBACK] Z[T]");
    px_exec(c.fd, "o", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "D[2] s Z[T]");
    px_exec(c.fd, "i", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "E[34000] Z[E]");
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    /* P2.9: a write's portal (INSERT ... RETURNING) fetched in part inside s: gone at ROLLBACK TO s, its rows undone */
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    PGQ(&c, "SAVEPOINT s", "C[SAVEPOINT] Z[T]");
    px_parse(c.fd, "", "INSERT INTO sv VALUES (10), (11), (12), (13), (14) RETURNING id", 0, NULL);
    px_bind(c.fd, "w", "", 0, NULL, 0, 0);
    px_exec(c.fd, "w", 2);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 D[10] D[11] s Z[T]");
    PGQ(&c, "ROLLBACK TO s", "C[ROLLBACK] Z[T]");
    PGQ(&c, "SELECT COUNT(*) AS n FROM sv", "T[n:20] D[5] C[SELECT 1] Z[T]");
    px_exec(c.fd, "w", 2);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "E[34000] Z[E]");
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    /* P2.10: a portal's Execute after its Close, outside a block (34000, its words) */
    px_parse(c.fd, "", sel, 0, NULL);
    px_bind(c.fd, "q", "", 0, NULL, 0, 0);
    px_named(c.fd, 'C', 'P', "q");
    px_exec(c.fd, "q", 1);
    pg_send(c.fd, 'S', NULL, 0);
    {
        char lg[512];
        g_pg_emsg[0] = 0;
        uint64_t r0 = 0, h = FNV0;
        pg_hashed(&c, lg, sizeof lg, &r0, &h);
        SOFT(!strcmp(lg, "1 2 3 E[34000] Z[I]") && !strcmp(g_pg_emsg, "portal \"q\" does not exist"));
    }
    close(c.fd);
    unserve(db, s);
}

/* P2 with P1: a spooled portal made inside s (its rows past the reply budget) gone at ROLLBACK TO s, its file with it; one
 * bound before s and spooled inside it (its rows computed there) gone too (Q1, option 2); one bound and spooled before s
 * kept, its file too, until the block's end */
static void t_server_pg_savepoint_spool(void)
{
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.reply_budget = 4u << 20;
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, &o);
    CHECK(db);
    if (!db) return;
    imdbc *a = login("admin", "pw-admin");
    CHECK(a);
    if (!a) {
        unserve(db, s);
        return;
    }
    load_rows(a, 400);
    imdbc_close(a);
    int64_t base = imdbsp_live();
    pgc c;
    char err[300], code[8];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    px_parse(c.fd, "w", "SELECT id, v, v AS v2 FROM big2 WHERE id < 100000 ORDER BY id", 0, NULL);
    px_bind(c.fd, "pre", "w", 0, NULL, 0, 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 Z[T]");
    spool_part(s, &c, "old", 2); /* bound and spooled before s */
    PGQ(&c, "SAVEPOINT s", "C[SAVEPOINT] Z[T]");
    uint64_t h = FNV0, n0 = counts_of(s).requests;
    px_exec(c.fd, "pre", 2);
    pg_send(c.fd, 'S', NULL, 0);
    pg_ran(s, n0, 2);
    PGH(&c, "s Z[T]", 2, &h);
    spool_part(s, &c, "in", 2);
    SOFT(spool_files(base + 3));
    PGQ(&c, "ROLLBACK TO s", "C[ROLLBACK] Z[T]");
    SOFT(spool_files(base + 1)); /* in's and pre's files gone, old's kept */
    px_exec(c.fd, "old", 2);
    pg_send(c.fd, 'S', NULL, 0);
    PGH(&c, "s Z[T]", 2, &h);
    px_exec(c.fd, "pre", 2);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "E[34000] Z[E]");
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    SOFT(spool_files(base));
    SOFT(spools_empty(s));
    close(c.fd);
    unserve(db, s);
}

/* slice 2b, the advisor's 15:4x review: a portal's lifetime and the statements' table. (1) the table full and the unnamed
 * statement replaced while a portal holds it (an orphan frees no slot): refused (54000), never written past its end, the
 * session on; (2) a block the engine ends itself (idle_in_transaction_timeout), a block begun since: the old portal is
 * gone (34000), never the dead transaction's rows; (3) Parse and Bind in an aborted block refused (25P02) but ROLLBACK's
 * (PostgreSQL 14's, pgx/pgsusp-pg.out); (4) 600 replacements of a held unnamed statement: each orphan released with its
 * last portal (without the release its engine statements fill the session's 512) */
static void t_server_pg_lifetimes(void)
{
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, NULL);
    CHECK(db);
    if (!db) return;
    pgc c;
    char err[300], code[8], lg[1024];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    PGQ(&c, "CREATE TABLE lt (id INT64 PRIMARY KEY)", "C[CREATE TABLE] Z[I]");
    PGQ(&c, "INSERT INTO lt VALUES (1), (2), (3)", "C[INSERT 0 3] Z[I]");
    static const char sel[] = "SELECT id FROM lt ORDER BY id";
    /* (4) first, while the table is empty: 600 replacements, each portal held */
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    bool all = true;
    for (int i = 0; i < 600 && all; i++) {
        px_parse(c.fd, "", sel, 0, NULL);
        px_bind(c.fd, "", "", 0, NULL, 0, 0);
        px_exec(c.fd, "", 1);
        pg_send(c.fd, 'S', NULL, 0);
        pg_q(&c, NULL, lg, sizeof lg, false, NULL);
        all = !strcmp(lg, "1 2 D[1] s Z[T]");
        if (!all) fprintf(stderr, "    replacement %d: %s\n", i, lg);
    }
    SOFT(all);
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    /* (4b) 600 blocks, each ending with an orphan whose portal the block's end drops (pgx_portal_drop's release) */
    for (int i = 0; i < 600 && all; i++) {
        pg_q(&c, "BEGIN", lg, sizeof lg, false, NULL);
        all = !strcmp(lg, "C[BEGIN] Z[T]");
        px_parse(c.fd, "", sel, 0, NULL);
        px_bind(c.fd, "o", "", 0, NULL, 0, 0);
        px_exec(c.fd, "o", 1);
        px_parse(c.fd, "", "SELECT 8 AS y", 0, NULL); /* the held one an orphan */
        pg_send(c.fd, 'S', NULL, 0);
        pg_q(&c, NULL, lg, sizeof lg, false, NULL);
        all = all && !strcmp(lg, "1 2 D[1] s 1 Z[T]");
        if (!all) fprintf(stderr, "    block %d: %s\n", i, lg);
        pg_q(&c, "ROLLBACK", lg, sizeof lg, false, NULL);
        all = all && !strcmp(lg, "C[ROLLBACK] Z[I]");
    }
    SOFT(all);
    /* (1) the table full: 511 named statements of no engine slot and the unnamed one; a portal holds the unnamed */
    for (int i = 0; i < 511; i++) {
        char nm[16];
        snprintf(nm, sizeof nm, "s%d", i);
        px_parse(c.fd, nm, "SET statement_timeout = 0", 0, NULL);
    }
    pg_send(c.fd, 'S', NULL, 0);
    pg_q(&c, NULL, lg, sizeof lg, false, NULL);
    SOFT(!strstr(lg, "E["));
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    px_parse(c.fd, "", sel, 0, NULL);
    px_bind(c.fd, "h", "", 0, NULL, 0, 0);
    px_exec(c.fd, "h", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 D[1] s Z[T]");
    px_parse(c.fd, "", "SELECT 9 AS x", 0, NULL); /* would orphan the held one: no slot for the new */
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "E[54000] Z[E]");
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    for (int i = 0; i < 511; i++) { /* the named ones closed: room again */
        char nm[16];
        snprintf(nm, sizeof nm, "s%d", i);
        px_named(c.fd, 'C', 'S', nm);
    }
    pg_send(c.fd, 'S', NULL, 0);
    pg_q(&c, NULL, lg, sizeof lg, false, NULL);
    SOFT(!strstr(lg, "E["));
    /* (2) a block the engine ends itself, then another: the old portal gone */
    PGQ(&c, "SET idle_in_transaction_timeout = 200", "C[SET] Z[I]");
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    px_parse(c.fd, "", sel, 0, NULL);
    px_bind(c.fd, "old", "", 0, NULL, 0, 0);
    px_exec(c.fd, "old", 1);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 D[1] s Z[T]");
    usleep(800000); /* past the timeout: the tick ends the block (nothing the server is sent meanwhile) */
    px_exec(c.fd, "old", 1); /* the next message the old portal's: its transaction gone, never its rows */
    pg_send(c.fd, 'S', NULL, 0);
    pg_q(&c, NULL, lg, sizeof lg, false, NULL);
    fprintf(stderr, "    after the timeout: %s\n", lg);
    SOFT(!strcmp(lg, "E[25P02] Z[E]")); /* doomed by the timeout: its held rows refused as the engine refuses it */
    pg_q(&c, "ROLLBACK", lg, sizeof lg, false, NULL);
    PGQ(&c, "SET idle_in_transaction_timeout = 0", "C[SET] Z[I]");
    /* (3) Parse and Bind in an aborted block refused, ROLLBACK's taken */
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    pg_q(&c, "SELECT 1 / 0 AS x", lg, sizeof lg, false, NULL);
    SOFT(strstr(lg, "Z[E]") != NULL);
    px_parse(c.fd, "ab", "SELECT 1", 0, NULL);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "E[25P02] Z[E]");
    px_parse(c.fd, "", "ROLLBACK", 0, NULL);
    px_bind(c.fd, "", "", 0, NULL, 0, 0);
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 C[ROLLBACK] Z[I]");
    PGQ(&c, "SELECT COUNT(*) AS n FROM lt", "T[n:20] D[3] C[SELECT 1] Z[I]");
    close(c.fd);
    unserve(db, s);
}
/* a KILL against the extended protocol (the advisor's 11-25 backlog): an Execute running is cancelled (57014; the
 * messages after it to the Sync skipped, ReadyForQuery idle) and its session goes on; a terminate mid-Execute is its ERROR
 * then the close. (A KILL marks the session's head request: a Parse or a Bind there takes it with no effect, as
 * PostgreSQL's cancel with no query running does nothing.) */
static void t_server_pg_ext_kill(void)
{
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, NULL);
    CHECK(db);
    if (!db) return;
    imdbc *a = login("admin", "pw-admin");
    CHECK(a);
    if (!a) {
        unserve(db, s);
        return;
    }
    load_rows(a, 400);
    pgc c;
    char err[300], code[8];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    PGQ(&c, "SET statement_timeout = 30000", "C[SET] Z[I]");
    static const char slow[] = "SELECT COUNT(*) AS n FROM big2 AS a, big2 AS b WHERE a.v + b.v = 99"; /* minutes */
    for (int round = 0; round < 2; round++) { /* 0: cancel, 1: terminate */
        uint64_t before = started_now(s);
        px_parse(c.fd, "", slow, 0, NULL);
        px_bind(c.fd, "", "", 0, NULL, 0, 0);
        px_exec(c.fd, "", 0);
        px_parse(c.fd, "", "SELECT 1 AS one", 0, NULL); /* skipped: after the Execute's error, to the Sync */
        px_bind(c.fd, "", "", 0, NULL, 0, 0);
        px_exec(c.fd, "", 0);
        pg_send(c.fd, 'S', NULL, 0);
        wait_started(s, before);
        uint64_t t0 = imdb_mono_ns();
        SOFT(kill_of(a, round ? IMDBW_KILL_TERMINATE : IMDBW_KILL_CANCEL, c.pid, IMDBW_KILLED));
        char lg[512];
        if (!round) {
            PGQ(&c, NULL, "1 2 E[57014] Z[I]");
            SOFT((imdb_mono_ns() - t0) / 1000000u < 20000);
            PGQ(&c, "SELECT 2 AS two", "T[two:20] D[2] C[SELECT 1] Z[I]"); /* the session goes on */
        } else {
            pg_q(&c, NULL, lg, sizeof lg, false, NULL);
            SOFT(strstr(lg, "E[") && strstr(lg, "EOF"));
        }
    }
    close(c.fd);
    imdbc_close(a);
    unserve(db, s);
}

/* PGCOPY: COPY ... FROM STDIN through the v3 front end, by the tests' own v3 client, each against PostgreSQL 14's answers as
 * a raw client recorded them (.work/scratch/pgcopy/PGCOPY.md; but the column count of CopyIn/OutResponse, 0 here, and a bad
 * row's ERROR after CopyDone, the data spooled whole first: n1-design §8d) */
static void pg_data(pgc *c, const char *d) { pg_send(c->fd, 'd', d, (uint32_t)strlen(d)); }
static void pg_done(pgc *c) { pg_send(c->fd, 'c', NULL, 0); }

/* nothing arrives within ms */
static bool pg_quiet(pgc *c, int ms)
{
    SSL *t = pg_ssl(c->fd);
    if (t && SSL_pending(t)) return false;
    struct pollfd pf = {c->fd, POLLIN, 0};
    return poll(&pf, 1, ms) == 0;
}

/* the next message an ErrorResponse of this SQLSTATE and message (NULL: any), then (z) a ReadyForQuery of state z */
static bool pg_err_is(pgc *c, const char *code, const char *msg, char z)
{
    char t, f[300], m[300];
    uint8_t *b = NULL;
    uint32_t n;
    if (pg_msg(c->fd, &t, &b, &n, false)) return false;
    bool ok = t == 'E';
    if (ok) {
        pg_field(b, n, 'C', f, sizeof f), pg_field(b, n, 'M', m, sizeof m);
        ok = !strcmp(f, code) && (!msg || !strcmp(m, msg));
        if (!ok) fprintf(stderr, "      ErrorResponse %s \"%s\", want %s \"%s\"\n", f, m, code, msg ? msg : "(any)");
    }
    free(b);
    if (ok && z) {
        b = NULL;
        ok = !pg_msg(c->fd, &t, &b, &n, false) && t == 'Z' && n == 1 && b[0] == (uint8_t)z;
        free(b);
    }
    return ok;
}

static void t_server_pg_copy_in(void)
{
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, NULL);
    CHECK(db);
    if (!db) return;
    pgc c;
    char err[300], code[8], lg[4096];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    PGQ(&c, "CREATE TABLE c (a INT64 PRIMARY KEY, b TEXT)", "C[CREATE TABLE] Z[I]");
    imdbs_counts k0 = counts_of(s);
    /* (a): CopyData cutting rows and a quoted newline, nothing before CopyDone, then COPY n */
    PGQ(&c, "COPY c FROM STDIN (FORMAT csv)", "G[0:2] ");
    pg_data(&c, "1,o"), pg_data(&c, "ne\n2,tw"), pg_data(&c, "o\n3,\"th\nree\"\n");
    CHECK(pg_quiet(&c, 200));
    pg_done(&c);
    PGQ(&c, NULL, "C[COPY 3] Z[I]");
    PGQ(&c, "SELECT a, b FROM c ORDER BY a", "T[a:20 b:25] D[1|one] D[2|two] D[3|th\nree] C[SELECT 3] Z[I]");
    /* no data; an empty CopyData; the Query's statements after the COPY run after it */
    PGQ(&c, "COPY c (a) FROM STDIN (FORMAT csv)", "G[0:1] ");
    pg_send(c.fd, 'd', "", 0), pg_done(&c);
    PGQ(&c, NULL, "C[COPY 0] Z[I]");
    PGQ(&c, "COPY c FROM STDIN (FORMAT csv); SELECT COUNT(*) AS n FROM c", "G[0:2] ");
    pg_data(&c, "4,four\n"), pg_done(&c);
    PGQ(&c, NULL, "C[COPY 1] T[n:20] D[4] C[SELECT 1] Z[I]");
    /* in pieces: a byte a CopyData; then one CopyData of 30,000 rows (about 1 MB: many frames, never held whole) */
    PGQ(&c, "COPY c FROM STDIN (FORMAT csv)", "G[0:2] ");
    static const char row[] = "5,five\n";
    for (size_t i = 0; i < sizeof row - 1; i++) pg_send(c.fd, 'd', row + i, 1);
    pg_done(&c);
    PGQ(&c, NULL, "C[COPY 1] Z[I]");
    char *big = malloc(30000u * 40u);
    CHECK(big != NULL);
    if (big) {
        size_t bl = 0;
        for (int i = 0; i < 30000; i++) bl += (size_t)sprintf(big + bl, "%d,row %d of the big one\n", 100 + i, i);
        PGQ(&c, "COPY c FROM STDIN (FORMAT csv)", "G[0:2] ");
        pg_send(c.fd, 'd', big, (uint32_t)bl);
        pg_done(&c);
        PGQ(&c, NULL, "C[COPY 30000] Z[I]");
        free(big);
    }
    PGQ(&c, "SELECT COUNT(*) AS n FROM c", "T[n:20] D[30005] C[SELECT 1] Z[I]");
    imdbs_counts k1 = counts_of(s);
    CHECK(k1.copy_in == k0.copy_in + 5);
    CHECK(spools_empty(s));
    /* (d): Flush and Sync inside copy-in ignored, none a ReadyForQuery of its own */
    PGQ(&c, "COPY c FROM STDIN (FORMAT csv)", "G[0:2] ");
    pg_send(c.fd, 'H', NULL, 0), pg_send(c.fd, 'S', NULL, 0), pg_data(&c, "6,six\n"), pg_send(c.fd, 'S', NULL, 0);
    pg_send(c.fd, 'H', NULL, 0);
    CHECK(pg_quiet(&c, 200));
    pg_done(&c);
    PGQ(&c, NULL, "C[COPY 1] Z[I]");
    CHECK(pg_quiet(&c, 300));
    /* (e4): copy messages outside a COPY dropped */
    pg_data(&c, "99,stray\n"), pg_done(&c), pg_send(c.fd, 'f', "x", 2);
    PGQ(&c, "SELECT COUNT(*) AS n FROM c WHERE a = 99", "T[n:20] D[0] C[SELECT 1] Z[I]");
    /* pipelined (pgx's CopyFrom): the data behind its Query, before the CopyInResponse, behind another statement too: held,
     * unread past, until its COPY opens; behind a COPY refused before its data (no table): dropped */
    static const char one[] = "SELECT 1 AS one", q[] = "COPY c FROM STDIN (FORMAT csv)", q2[] = "COPY nosuch FROM STDIN (FORMAT csv)";
    pg_send(c.fd, 'Q', one, sizeof one), pg_send(c.fd, 'Q', q, sizeof q);
    pg_data(&c, "7,seven\n8,eight\n"), pg_done(&c);
    PGQ(&c, NULL, "T[one:20] D[1] C[SELECT 1] Z[I]");
    PGQ(&c, NULL, "G[0:2] ");
    PGQ(&c, NULL, "C[COPY 2] Z[I]");
    pg_send(c.fd, 'Q', q2, sizeof q2), pg_data(&c, "9,nine\n"), pg_done(&c);
    pg_q(&c, NULL, lg, sizeof lg, false, NULL);
    CHECK(!strncmp(lg, "E[", 2) && !strcmp(strchr(lg, ']'), "] Z[I]")); /* no CopyInResponse */
    PGQ(&c, "SELECT COUNT(*) AS n FROM c", "T[n:20] D[30008] C[SELECT 1] Z[I]");
    CHECK(spools_empty(s));
    close(c.fd);
    unserve(db, s);
}

/* (b) CopyFail, (c) a bad row, (e) another message inside copy-in */
static void t_server_pg_copy_errors(void)
{
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, NULL);
    CHECK(db);
    if (!db) return;
    pgc c, d;
    char err[300], code[8], lg[4096];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    PGQ(&c, "CREATE TABLE c (a INT64 PRIMARY KEY, b TEXT)", "C[CREATE TABLE] Z[I]");
    /* (b): 57014 in PostgreSQL's words; what the client sends after the ERROR dropped */
    PGQ(&c, "COPY c FROM STDIN (FORMAT csv)", "G[0:2] ");
    pg_data(&c, "1,one\n");
    pg_send(c.fd, 'f', "the client gave up", 19);
    CHECK(pg_err_is(&c, "57014", "COPY from stdin failed: the client gave up", 'I'));
    pg_data(&c, "2,two\n"), pg_done(&c);
    PGQ(&c, "SELECT COUNT(*) AS n FROM c", "T[n:20] D[0] C[SELECT 1] Z[I]");
    PGQ(&c, "COPY c FROM STDIN (FORMAT csv)", "G[0:2] ");
    pg_send(c.fd, 'f', "", 1);
    CHECK(pg_err_is(&c, "57014", "COPY from stdin failed: ", 'I'));
    /* (c): a bad row's ERROR after CopyDone (PostgreSQL's at once), the COPY one statement: nothing written */
    PGQ(&c, "COPY c FROM STDIN (FORMAT csv)", "G[0:2] ");
    pg_data(&c, "8,eight\nx,nine\n10,ten\n");
    CHECK(pg_quiet(&c, 200));
    pg_done(&c);
    pg_q(&c, NULL, lg, sizeof lg, false, NULL);
    CHECK(!strcmp(lg, "E[22P02] Z[I]"));
    if (strcmp(lg, "E[22P02] Z[I]")) fprintf(stderr, "      a bad row: %s\n", lg);
    PGQ(&c, "COPY c FROM STDIN (FORMAT csv)", "G[0:2] ");
    pg_data(&c, "12,twelve\n13,\"open quote\n"), pg_done(&c);
    pg_q(&c, NULL, lg, sizeof lg, false, NULL);
    CHECK(!strncmp(lg, "E[", 2) && strstr(lg, "] Z[I]"));
    PGQ(&c, "SELECT COUNT(*) AS n FROM c", "T[n:20] D[0] C[SELECT 1] Z[I]");
    /* (e): a Query, a Parse, a Terminate inside copy-in: PostgreSQL's ERROR and FATAL (not for a Terminate: no client
     * reads them), the close, nothing written; then a Query sent behind the COPY's before its CopyInResponse, the same */
    imdbs_counts k0 = counts_of(s);
    static const char q[] = "COPY c FROM STDIN (FORMAT csv)", one[] = "SELECT 1";
    for (int k = 0; k < 4; k++) {
        CHECK(pg_open(&d, "admin", "pw-admin", false, err, sizeof err, code) == 0);
        if (k < 3) {
            PGQ(&d, q, "G[0:2] ");
            pg_data(&d, "15,fifteen\n");
        }
        if (k == 0 || k == 3) {
            if (k == 3) pg_send(d.fd, 'Q', q, sizeof q);
            pg_send(d.fd, 'Q', one, sizeof one);
            if (k == 3) PGQ(&d, NULL, "G[0:2] ");
            CHECK(pg_err_is(&d, "08P01", "unexpected message type 0x51 during COPY from stdin", 0));
            CHECK(pg_err_is(&d, "08P01", "terminating connection because protocol synchronization was lost", 0));
            PGQ(&d, NULL, "EOF");
        } else if (k == 1) {
            px_parse(d.fd, "", one, 0, NULL);
            PGQ(&d, NULL, "E[08P01] E[08P01] EOF");
        } else {
            pg_send(d.fd, 'X', NULL, 0);
            PGQ(&d, NULL, "EOF");
        }
        close(d.fd);
    }
    PGQ(&c, "SELECT COUNT(*) AS n FROM c", "T[n:20] D[0] C[SELECT 1] Z[I]");
    imdbs_counts k1 = counts_of(s);
    for (int w = 0; w < 300 && k1.ends[IMDBS_END_PROTOCOL] < k0.ends[IMDBS_END_PROTOCOL] + 4; w++) usleep(10000), k1 = counts_of(s);
    CHECK(k1.ends[IMDBS_END_PROTOCOL] == k0.ends[IMDBS_END_PROTOCOL] + 4);
    CHECK(spools_empty(s));
    close(c.fd);
    unserve(db, s);
}

/* (f) the extended protocol: Parse, Bind, Describe, Execute of the COPY, the batch's Sync read inside the COPY (ignored), the
 * client's next one its ReadyForQuery; Describe S; a named statement again; CopyFail there: its ERROR, then the discard to
 * the Sync; COPY TO still refused at the Parse */
static void t_server_pg_copy_ext(void)
{
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, NULL);
    CHECK(db);
    if (!db) return;
    pgc c;
    char err[300], code[8];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    PGQ(&c, "CREATE TABLE c (a INT64 PRIMARY KEY, b TEXT)", "C[CREATE TABLE] Z[I]");
    static const char q[] = "COPY c FROM STDIN (FORMAT csv)";
    px_parse(c.fd, "", q, 0, NULL);
    px_bind(c.fd, "", "", 0, NULL, 0, 0);
    px_named(c.fd, 'D', 'P', "");
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 n G[0:2] ");
    pg_data(&c, "16,sixteen\n"), pg_done(&c), pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "C[COPY 1] Z[I]");
    CHECK(pg_quiet(&c, 300));
    px_parse(c.fd, "cs", q, 0, NULL);
    px_named(c.fd, 'D', 'S', "cs");
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 t n Z[I]");
    for (int k = 0; k < 2; k++) { /* the named statement twice, the second without a Sync before its data */
        px_bind(c.fd, "", "cs", 0, NULL, 0, 0);
        px_exec(c.fd, "", 0);
        if (!k) pg_send(c.fd, 'S', NULL, 0);
        PGQ(&c, NULL, "2 G[0:2] ");
        pg_data(&c, k ? "18,eighteen\n" : "17,seventeen\n"), pg_done(&c), pg_send(c.fd, 'S', NULL, 0);
        PGQ(&c, NULL, "C[COPY 1] Z[I]");
    }
    px_parse(c.fd, "", q, 0, NULL);
    px_bind(c.fd, "", "", 0, NULL, 0, 0);
    px_exec(c.fd, "", 0);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "1 2 G[0:2] ");
    pg_send(c.fd, 'f', "ext gave up", 12);
    CHECK(pg_err_is(&c, "57014", "COPY from stdin failed: ext gave up", 0));
    pg_data(&c, "19,x\n"), pg_done(&c); /* dropped */
    px_parse(c.fd, "", "SELECT 1 AS one", 0, NULL); /* skipped: to the Sync */
    px_bind(c.fd, "", "", 0, NULL, 0, 0);
    px_exec(c.fd, "", 0);
    CHECK(pg_quiet(&c, 200));
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "Z[I]");
    px_parse(c.fd, "", "COPY c TO STDOUT", 0, NULL);
    pg_send(c.fd, 'S', NULL, 0);
    PGQ(&c, NULL, "E[0A000] Z[I]");
    PGQ(&c, "SELECT a FROM c ORDER BY a", "T[a:20] D[16] D[17] D[18] C[SELECT 3] Z[I]");
    CHECK(spools_empty(s));
    close(c.fd);
    unserve(db, s);
}

/* (g) in a block: a COPY's failure aborts it (25P02 after, a COPY there refused at once, no CopyInResponse), ROLLBACK undoes
 * the one before; READ ONLY's 25006 at once */
static void t_server_pg_copy_block(void)
{
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, NULL);
    CHECK(db);
    if (!db) return;
    pgc c;
    char err[300], code[8], lg[4096];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    PGQ(&c, "CREATE TABLE c (a INT64 PRIMARY KEY, b TEXT)", "C[CREATE TABLE] Z[I]");
    static const char q[] = "COPY c FROM STDIN (FORMAT csv)";
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    PGQ(&c, q, "G[0:2] ");
    pg_data(&c, "19,nineteen\n"), pg_done(&c);
    PGQ(&c, NULL, "C[COPY 1] Z[T]");
    PGQ(&c, q, "G[0:2] ");
    pg_data(&c, "z,bad\n"), pg_done(&c);
    pg_q(&c, NULL, lg, sizeof lg, false, NULL);
    CHECK(!strncmp(lg, "E[", 2) && strstr(lg, "] Z[E]"));
    PGQ(&c, "SELECT 1 AS one", "E[25P02] Z[E]");
    PGQ(&c, q, "E[25P02] Z[E]");
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    PGQ(&c, "SELECT COUNT(*) AS n FROM c", "T[n:20] D[0] C[SELECT 1] Z[I]");
    PGQ(&c, "BEGIN READ ONLY", "C[BEGIN] Z[T]");
    PGQ(&c, q, "E[25006] Z[E]");
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    /* a CancelRequest in a block: the block aborted (Z E) */
    PGQ(&c, "BEGIN", "C[BEGIN] Z[T]");
    PGQ(&c, q, "G[0:2] ");
    pg_data(&c, "22,x\n");
    pg_cancel_req(c.pid, c.key);
    CHECK(pg_err_is(&c, "57014", "canceling statement due to user request", 'E'));
    pg_done(&c);
    PGQ(&c, "ROLLBACK", "C[ROLLBACK] Z[I]");
    CHECK(spools_empty(s));
    close(c.fd);
    unserve(db, s);
}

/* a role: refused by privilege at once (42501, no CopyInResponse), taken once granted INSERT; its spool share
 * (--role-copy-spool) passed: 54000 at once while it still sends, the rest dropped, the session going on */
static void t_server_pg_copy_priv(void)
{
    imdbs *s = NULL;
    imdbs_opts o;
    memset(&o, 0, sizeof o);
    o.role_copy_spool = 256u << 10;
    imdb_db *db = serve_pg(&s, &o);
    CHECK(db);
    if (!db) return;
    pgc a, p;
    char err[300], code[8], lg[4096];
    CHECK(pg_open(&a, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    CHECK(pg_open(&p, "plain", "pw", false, err, sizeof err, code) == 0);
    PGQ(&a, "CREATE TABLE c (a INT64 PRIMARY KEY, b TEXT)", "C[CREATE TABLE] Z[I]");
    static const char q[] = "COPY c FROM STDIN (FORMAT csv)";
    PGQ(&p, q, "E[42501] Z[I]");
    PGQ(&a, "GRANT INSERT ON c TO plain", "C[GRANT] Z[I]");
    PGQ(&p, q, "G[0:2] ");
    pg_data(&p, "1,one\n"), pg_done(&p);
    PGQ(&p, NULL, "C[COPY 1] Z[I]");
    imdbs_counts k0 = counts_of(s);
    PGQ(&p, q, "G[0:2] ");
    char *blk = malloc(65536);
    CHECK(blk != NULL);
    if (blk) {
        size_t bl = 0;
        for (int i = 0; bl + 40 < 65536; i++) bl += (size_t)sprintf(blk + bl, "%d,a row past the share\n", 1000 + i);
        for (int k = 0; k < 16; k++) pg_send(p.fd, 'd', blk, (uint32_t)bl); /* 1 MB: past 256 KiB */
        free(blk);
    }
    pg_done(&p);
    pg_q(&p, NULL, lg, sizeof lg, false, NULL);
    CHECK(!strcmp(lg, "E[54000] Z[I]"));
    if (strcmp(lg, "E[54000] Z[I]")) fprintf(stderr, "      past the share: %s\n", lg);
    imdbs_counts k1 = counts_of(s);
    CHECK(k1.role_spool_limits == k0.role_spool_limits + 1);
    PGQ(&a, "SELECT COUNT(*) AS n FROM c", "T[n:20] D[1] C[SELECT 1] Z[I]");
    PGQ(&p, q, "G[0:2] "); /* the session goes on, within the share */
    pg_data(&p, "2,two\n"), pg_done(&p);
    PGQ(&p, NULL, "C[COPY 1] Z[I]");
    CHECK(spools_empty(s));
    close(p.fd);
    close(a.fd);
    unserve(db, s);
}

/* (i) a KILL's cancel (IMDBWIR1's, a superuser's) and a CancelRequest mid-copy: 57014 at once, the COPY never run, the rest
 * dropped, the session going on; a KILL's terminate: an ERROR and the close; a client gone mid-copy: its spool freed,
 * nothing written */
static void t_server_pg_copy_kill(void)
{
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, NULL);
    CHECK(db);
    if (!db) return;
    imdbc *a = login("admin", "pw-admin");
    CHECK(a);
    pgc c;
    char err[300], code[8], lg[4096];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    PGQ(&c, "CREATE TABLE c (a INT64 PRIMARY KEY, b TEXT)", "C[CREATE TABLE] Z[I]");
    static const char q[] = "COPY c FROM STDIN (FORMAT csv)";
    imdbs_counts k0 = counts_of(s);
    PGQ(&c, q, "G[0:2] ");
    pg_data(&c, "20,twenty\n");
    pg_cancel_req(c.pid, c.key);
    CHECK(pg_err_is(&c, "57014", "canceling statement due to user request", 'I'));
    pg_data(&c, "21,x\n"), pg_done(&c);
    PGQ(&c, "SELECT COUNT(*) AS n FROM c", "T[n:20] D[0] C[SELECT 1] Z[I]");
    if (a) {
        PGQ(&c, q, "G[0:2] ");
        pg_data(&c, "22,x\n");
        SOFT(kill_of(a, IMDBW_KILL_CANCEL, c.pid, IMDBW_KILLED));
        CHECK(pg_err_is(&c, "57014", "canceling statement due to user request", 'I'));
        pg_done(&c);
        PGQ(&c, "SELECT COUNT(*) AS n FROM c", "T[n:20] D[0] C[SELECT 1] Z[I]");
        PGQ(&c, q, "G[0:2] ");
        pg_data(&c, "23,x\n");
        SOFT(kill_of(a, IMDBW_KILL_TERMINATE, c.pid, IMDBW_KILLED));
        pg_q(&c, NULL, lg, sizeof lg, false, NULL);
        CHECK(!strncmp(lg, "E[", 2) && strstr(lg, "EOF"));
        close(c.fd);
        CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    }
    imdbs_counts k1 = counts_of(s);
    CHECK(k1.cancels >= k0.cancels + 1 + (a != NULL) && k1.copy_in == k0.copy_in);
    PGQ(&c, q, "G[0:2] ");
    pg_data(&c, "24,x\n");
    CHECK(pg_quiet(&c, 100));
    close(c.fd); /* gone mid-copy */
    CHECK(spools_empty(s));
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    PGQ(&c, "SELECT COUNT(*) AS n FROM c", "T[n:20] D[0] C[SELECT 1] Z[I]");
    close(c.fd);
    if (a) imdbc_close(a);
    unserve(db, s);
}

/* (h) COPY TO STDOUT's CopyOutResponse: text, no columns listed (COPY_OUT carries data alone; PostgreSQL lists them) */
static void t_server_pg_copy_out(void)
{
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, NULL);
    CHECK(db);
    if (!db) return;
    pgc c;
    char err[300], code[8];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    PGQ(&c, "CREATE TABLE c (a INT64 PRIMARY KEY, b TEXT)", "C[CREATE TABLE] Z[I]");
    PGQ(&c, "INSERT INTO c VALUES (1, 'one'), (2, 'two')", "C[INSERT 0 2] Z[I]");
    PGQ(&c, "COPY c TO STDOUT (FORMAT csv)", "H[0:2] d c C[COPY 2] Z[I]");
    PGQ(&c, "COPY (SELECT a FROM c WHERE a > 5) TO STDOUT", "H[0:0] c C[COPY 0] Z[I]");
    close(c.fd);
    unserve(db, s);
}
/* integ I2 (the coordinator's 16:5x decision): a PostgreSQL client's bare COPY is text, PostgreSQL's default. pgbench -i's
 * `copy t from stdin` with tab-separated lines, \N and the \. line; a bare COPY TO written as text, its CopyOutResponse
 * listing its columns; FORMAT csv written stays CSV (a COPY (query) TO lists no columns: its query unbound here) */
static void t_server_pg_copy_text(void)
{
    imdbs *s = NULL;
    imdb_db *db = serve_pg(&s, NULL);
    CHECK(db);
    if (!db) return;
    pgc c;
    char err[300], code[8];
    CHECK(pg_open(&c, "admin", "pw-admin", false, err, sizeof err, code) == 0);
    PGQ(&c, "CREATE TABLE c (a INT64 PRIMARY KEY, b TEXT NULL)", "C[CREATE TABLE] Z[I]");
    PGQ(&c, "copy c from stdin", "G[0:2] ");
    pg_data(&c, "1\tone\n2\t\\N\n"), pg_data(&c, "3\tth\\tree\n\\.\n");
    pg_done(&c);
    PGQ(&c, NULL, "C[COPY 3] Z[I]");
    PGQ(&c, "SELECT a, b FROM c ORDER BY a", "T[a:20 b:25] D[1|one] D[2|~] D[3|th\tree] C[SELECT 3] Z[I]");
    g_pg_dlog = true;
    PGQ(&c, "COPY c TO STDOUT", "H[0:2] d[1\tone\n2\t\\N\n3\tth\\tree\n] c C[COPY 3] Z[I]");
    PGQ(&c, "COPY (SELECT a, b FROM c WHERE a < 3) TO STDOUT (FORMAT csv)", "H[0:0] d[1,one\n2,\n] c C[COPY 2] Z[I]");
    PGQ(&c, "COPY c (b, a) TO STDOUT", "H[0:2] d[one\t1\n\\N\t2\nth\\tree\t3\n] c C[COPY 3] Z[I]");
    /* a pool's reset (Npgsql's DISCARD ALL) leaves the session's default (copy_text_default is no setting): still text */
    PGQ(&c, "DISCARD ALL", "C[DISCARD ALL] Z[I]");
    PGQ(&c, "COPY (SELECT a, b FROM c WHERE a = 2) TO STDOUT", "H[0:0] d[2\t\\N\n] c C[COPY 1] Z[I]");
    /* refused before any data is asked, as its run refuses it (imdb_copy_in_open holds the session's format to its rules):
     * no CopyInResponse, nothing spooled */
    PGQ(&c, "copy c from stdin (HEADER)", "E[0A000] Z[I]");
    PGQ(&c, "copy c from stdin (DELIMITER 'a')", "E[22000] Z[I]");
    CHECK(spools_empty(s));
    /* a role's bare COPY TO goes out as a result (a superuser's through the ring): text too, its columns listed */
    PGQ(&c, "GRANT SELECT ON c TO plain", "C[GRANT] Z[I]");
    pgc p;
    CHECK(pg_open(&p, "plain", "pw", false, err, sizeof err, code) == 0);
    char lg[4096];
    pg_q(&p, "COPY c TO STDOUT", lg, sizeof lg, false, NULL);
    CHECK(!strncmp(lg, "H[0:2] ", 7) && strstr(lg, "1\tone\n") && strstr(lg, "2\t\\N\n") && strstr(lg, "3\tth\\tree\n") &&
          strstr(lg, "C[COPY 3] Z[I]"));
    if (strncmp(lg, "H[0:2] ", 7)) fprintf(stderr, "    a role's COPY TO: %.300s\n", lg);
    close(p.fd);
    g_pg_dlog = false;
    close(c.fd);
    unserve(db, s);
}

#define OVER_PG_TLS(name)                                                                                     \
    static void name##_tls(void)                                                                                       \
    {                                                                                                                  \
        g_pg_tls = true;                                                                                               \
        unsigned o_ = g_pg_tls_opens;                                                                                  \
        name();                                                                                                        \
        g_pg_tls = false;                                                                                              \
        CHECK(g_pg_tls_opens > o_);                                                                                    \
    }
/* N2a slice 3b: every v3 test again over TCP and TLS 1.3 (the client's SSLRequest, S, the handshake; plain SCRAM's n,,) */
OVER_PG_TLS(t_server_pg_basic)
OVER_PG_TLS(t_server_pg_pieces)
OVER_PG_TLS(t_server_pg_large)
OVER_PG_TLS(t_server_pg_kill)
OVER_PG_TLS(t_server_pg_refused)
OVER_PG_TLS(t_server_pg_login_current)
OVER_PG_TLS(t_server_pg_stop)
OVER_PG_TLS(t_server_pg_group)
OVER_PG_TLS(t_server_pg_doom)
OVER_PG_TLS(t_server_pg_ext)
OVER_PG_TLS(t_server_pg_serial)
OVER_PG_TLS(t_server_pg_ro)
OVER_PG_TLS(t_server_pg_startup)
OVER_PG_TLS(t_server_pg_startup_group)
OVER_PG_TLS(t_server_pg_ext_kill)
OVER_PG_TLS(t_server_pg_bin)
OVER_PG_TLS(t_server_pg_susp)
OVER_PG_TLS(t_server_pg_spool) /* P1 (D40 #6) */
OVER_PG_TLS(t_server_pg_spool_refused)
OVER_PG_TLS(t_server_pg_savepoints) /* P2 (D40 #5) */
OVER_PG_TLS(t_server_pg_lifetimes)
OVER_PG_TLS(t_server_pg_cancel)
/* PGCOPY: COPY through the v3 front end over TCP and TLS too */
OVER_PG_TLS(t_server_pg_copy_in)
OVER_PG_TLS(t_server_pg_copy_errors)
OVER_PG_TLS(t_server_pg_copy_ext)
OVER_PG_TLS(t_server_pg_copy_block)
OVER_PG_TLS(t_server_pg_copy_priv)
OVER_PG_TLS(t_server_pg_copy_kill)
OVER_PG_TLS(t_server_pg_copy_out)
OVER_PG_TLS(t_server_pg_copy_text) /* integ I2 */
const test_case server_tests[] = {
    {"server_pg_basic", t_server_pg_basic},
    {"server_pg_pieces", t_server_pg_pieces},
    {"server_pg_large", t_server_pg_large},
    {"server_pg_kill", t_server_pg_kill},
    {"server_pg_refused", t_server_pg_refused},
    {"server_pg_login_current", t_server_pg_login_current},
    {"server_pg_stop", t_server_pg_stop},
    {"server_pg_group", t_server_pg_group},
    {"server_pg_doom", t_server_pg_doom},
    {"server_pg_ext", t_server_pg_ext},
    {"server_pg_serial", t_server_pg_serial},
    {"server_pg_ro", t_server_pg_ro},
    {"server_pg_startup", t_server_pg_startup},
    {"server_pg_startup_group", t_server_pg_startup_group},
    {"server_pg_ext_kill", t_server_pg_ext_kill},
    {"server_pg_bin", t_server_pg_bin},
    {"server_pg_susp", t_server_pg_susp},
    {"server_pg_lifetimes", t_server_pg_lifetimes},
    {"server_pg_spool", t_server_pg_spool}, /* P1 (D40 #6) */
    {"server_pg_spool_refused", t_server_pg_spool_refused},
    {"server_pg_spool_copy", t_server_pg_spool_copy}, {"server_pg_spool_race", t_server_pg_spool_race},
    {"server_pg_savepoints", t_server_pg_savepoints}, /* P2 (D40 #5) */
    {"server_pg_savepoint_spool", t_server_pg_savepoint_spool},
    {"server_fds_needed", t_server_fds_needed}, /* P1 */
    {"server_pg_spool_measure", t_server_pg_spool_measure}, /* P1: a measure, skipped unless IMDB_PG_SPOOL_MEASURE */
    {"server_pg_tls_rules", t_server_pg_tls_rules},
    {"server_pg_cancel", t_server_pg_cancel},
    {"server_pg_tls_cancel", t_server_pg_cancel_tls},
    {"server_pg_ts_offset", t_server_pg_ts_offset},
    {"server_pg_tz", t_server_pg_tz},
    {"server_pg_tz_paths", t_server_pg_tz_paths},
    {"server_pg_declared", t_server_pg_declared},
    {"server_pg_charn", t_server_pg_charn}, /* format 2, slice 5 */
    {"server_pg_cached_plan", t_server_pg_cached_plan},
    {"server_pg_explain_ext", t_server_pg_explain_ext},
    {"server_pg_errors", t_server_pg_errors},
    {"server_errors_sqlstate", t_server_errors_sqlstate},
    {"server_pg_tls_sha384", t_server_pg_tls_sha384},
    {"server_pg_tls_preauth", t_server_pg_tls_preauth},
    {"server_binary_pg", t_server_binary_pg},
    {"server_pg_tls_basic", t_server_pg_basic_tls},
    {"server_pg_tls_pieces", t_server_pg_pieces_tls},
    {"server_pg_tls_large", t_server_pg_large_tls},
    {"server_pg_tls_kill", t_server_pg_kill_tls},
    {"server_pg_tls_refused", t_server_pg_refused_tls},
    {"server_pg_tls_login_current", t_server_pg_login_current_tls},
    {"server_pg_tls_stop", t_server_pg_stop_tls},
    {"server_pg_tls_group", t_server_pg_group_tls},
    {"server_pg_tls_doom", t_server_pg_doom_tls},
    {"server_pg_tls_ext", t_server_pg_ext_tls},
    {"server_pg_tls_serial", t_server_pg_serial_tls},
    {"server_pg_tls_ro", t_server_pg_ro_tls},
    {"server_pg_tls_startup", t_server_pg_startup_tls},
    {"server_pg_tls_startup_group", t_server_pg_startup_group_tls},
    {"server_pg_tls_ext_kill", t_server_pg_ext_kill_tls},
    {"server_pg_copy_in", t_server_pg_copy_in}, {"server_pg_tls_copy_in", t_server_pg_copy_in_tls}, /* PGCOPY */
    {"server_pg_copy_errors", t_server_pg_copy_errors}, {"server_pg_tls_copy_errors", t_server_pg_copy_errors_tls},
    {"server_pg_copy_ext", t_server_pg_copy_ext}, {"server_pg_tls_copy_ext", t_server_pg_copy_ext_tls},
    {"server_pg_copy_block", t_server_pg_copy_block}, {"server_pg_tls_copy_block", t_server_pg_copy_block_tls},
    {"server_pg_copy_priv", t_server_pg_copy_priv}, {"server_pg_tls_copy_priv", t_server_pg_copy_priv_tls},
    {"server_pg_copy_kill", t_server_pg_copy_kill}, {"server_pg_tls_copy_kill", t_server_pg_copy_kill_tls},
    {"server_pg_copy_out", t_server_pg_copy_out}, {"server_pg_tls_copy_out", t_server_pg_copy_out_tls},
    {"server_pg_copy_text", t_server_pg_copy_text}, {"server_pg_tls_copy_text", t_server_pg_copy_text_tls}, /* integ I2 */
    {"server_pg_tls_bin", t_server_pg_bin_tls},
    {"server_pg_tls_susp", t_server_pg_susp_tls},
    {"server_pg_tls_lifetimes", t_server_pg_lifetimes_tls},
    {"server_pg_tls_spool", t_server_pg_spool_tls}, /* P1 (D40 #6) */
    {"server_pg_tls_spool_refused", t_server_pg_spool_refused_tls},
    {"server_pg_tls_savepoints", t_server_pg_savepoints_tls}, /* P2 (D40 #5) */
    {"server_group_commit", t_server_group_commit},
    {"server_group_scan", t_server_group_scan},
    {"server_group_kill", t_server_group_kill},
    {"server_group_spill", t_server_group_spill},
    {"server_group_points", t_server_group_points},
    {"server_auth", t_server_auth},
    {"server_statements", t_server_statements},
    {"server_txn", t_server_txn},
    {"server_commit_stamp", t_server_commit_stamp},
    {"server_cancel", t_server_cancel},
    {"server_turns", t_server_turns},
    {"server_role_caps", t_server_role_caps},
    {"server_role_conns", t_server_role_conns},
    {"server_role_shares", t_server_role_shares},
    {"server_role_cap_cancel", t_server_role_cap_cancel},
    {"server_conns_churn", t_server_conns_churn},
    {"server_kill", t_server_kill},
    {"server_oot", t_server_oot},
    {"server_closed_reason", t_server_closed_reason},
    {"server_session_frame", t_server_session_frame},
    {"server_client_session", t_client_session},
    {"server_login_current", t_server_login_current},
    {"server_tcp_closed_reason", t_server_closed_reason_tcp},
    {"server_refused_slots", t_server_refused_slots},
    {"server_res_spill", t_server_res_spill},
    {"server_res_spill_paths", t_server_res_spill_paths},
    {"server_res_role_share", t_server_res_role_share},
    {"server_res_bounds", t_server_res_bounds},
    {"server_res_nospool", t_server_res_nospool},
    {"server_res_measure", t_server_res_measure},
    {"server_res_tail", t_server_res_tail},
    {"server_res_kill_reading", t_server_res_kill_reading},
    {"server_copy_role_share", t_server_copy_role_share},
    {"server_copy_role_paths", t_server_copy_role_paths},
    {"server_copy_role_stream", t_server_copy_role_stream},
    {"server_spool_files", t_server_spool_files},
    {"server_trickle", t_server_trickle},
    {"server_state_order", t_server_state_order},
    {"server_role_defaults", t_server_role_defaults},
    {"server_idle_busy", t_server_idle_busy},
    {"server_disk_headroom", t_server_disk_headroom},
    {"server_disk_measure", t_server_disk_measure},
    {"server_disk_enospc", t_server_disk_enospc},
    {"server_kill_wake", t_server_kill_wake},
    {"server_logins_budget", t_server_logins_budget},
    {"server_stats", t_server_stats},
    {"server_refused_churn", t_server_refused_churn},
    {"server_res_spool_faults", t_server_res_spool_faults},
    {"server_res_batch_refused", t_server_res_batch_refused},
    {"server_res_mem_bounds", t_server_res_mem_bounds},
    {"server_tcp_res_spill", t_server_res_spill_tcp},
    {"server_roles", t_server_roles},
    {"server_protocol", t_server_protocol},
    {"server_stop", t_server_stop},
    {"server_clients", t_server_clients},
    {"server_pause", t_server_pause},
    {"server_slow_reader", t_server_slow_reader},
    {"server_quiet", t_server_quiet},
    {"server_failed", t_server_failed},
    {"server_idle_timeout", t_server_idle_timeout},
    {"server_binary", t_server_binary},
    {"server_warning", t_server_warning},
    {"server_deep", t_server_deep},
    {"server_stop_two", t_server_stop_two},
    {"server_copy_in", t_server_copy_in},
    {"server_copy_out", t_server_copy_out},
    {"server_copy_refusals", t_server_copy_refusals},
    {"server_copy_txn", t_server_copy_txn},
    {"server_copy_gone", t_server_copy_gone},
    {"server_copy_idle", t_server_copy_idle},
    {"server_copy_fair", t_server_copy_fair},
    {"server_copy_bound", t_server_copy_bound},
    {"server_copy_slow_output", t_server_copy_slow_output},
    {"server_copy_full", t_server_copy_full},
    {"server_copy_measure", t_server_copy_measure},
    {"server_tick_load", t_server_tick_load},
    {"server_cancel_idle", t_server_cancel_idle},
    {"server_copy_cancel_upload", t_server_copy_cancel_upload},
    {"server_copy_idle_late", t_server_copy_idle_late},
    {"server_priv", t_server_priv},
    {"server_tcp_statements", t_server_statements_tcp},
    {"server_tcp_txn", t_server_txn_tcp},
    {"server_tcp_commit_stamp", t_server_commit_stamp_tcp},
    {"server_tcp_cancel", t_server_cancel_tcp},
    {"server_tcp_roles", t_server_roles_tcp},
    {"server_tcp_stop", t_server_stop_tcp},
    {"server_tcp_clients", t_server_clients_tcp},
    {"server_tcp_pause", t_server_pause_tcp},
    {"server_tcp_slow_reader", t_server_slow_reader_tcp},
    {"server_tcp_quiet", t_server_quiet_tcp},
    {"server_tcp_idle_timeout", t_server_idle_timeout_tcp},
    {"server_tcp_deep", t_server_deep_tcp},
    {"server_tcp_stop_two", t_server_stop_two_tcp},
    {"server_tcp_warning", t_server_warning_tcp},
    {"server_tcp_copy_in", t_server_copy_in_tcp},
    {"server_tcp_copy_out", t_server_copy_out_tcp},
    {"server_tcp_copy_refusals", t_server_copy_refusals_tcp},
    {"server_tcp_copy_fair", t_server_copy_fair_tcp},
};
const size_t server_ntests = sizeof server_tests / sizeof *server_tests;
