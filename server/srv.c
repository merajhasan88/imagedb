/* N1b: imagedb's server on a Unix-domain socket (srv.h; docs/n1-design.md §3-§5). Three kinds of thread:
 * - the engine thread owns the imdb_db and every imdb_session: it runs a connection's requests in order, a request's
 *   statements (or an EXECUTE's sets) in order, encodes each result into frames (conv.c) and frees it, and hands the
 *   frames to the connection; at a statement's boundary it may pause a request (its slice, its connection's unsent
 *   replies past their cap) and run another connection's, a session in a transaction running on within its slice;
 * - the acceptor takes connections (at most max_conns, at most preauth_max authenticating) and reaps ended ones;
 * - a thread per connection authenticates it against the logins the engine thread publishes (never engine state),
 *   then reads its frames, queues each request, answers PING itself, passes CANCEL to imdb_session_cancel at once, and
 *   sends the replies. A client that leaves cancels its running statement and its session ends as a queued request.
 * Every block the server allocates is the wire's (imdbw_alloc); the engine's blocks stay on the engine thread. */
#include "srv.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h> /* qsort */
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <time.h>
#include <unistd.h>

#include "../src/role.h"
#include "../src/scram.h"
#include "../src/sql.h"
#include "conv.h"
#include "pgfe.h"
#include "spool.h"
#include "tls.h"

#define RQ_CLOSE 0u               /* a request that is no frame: the connection's end, its session closed */
#define COPY_FRAME (1u << 20)     /* N1d: a COPY_OUT frame's bytes at most */
#define RING_FLOOR (64u << 10)    /* 2b-2a: a COPY TO ring the spools' bounds keep smaller fails at once (its own size if less) */
#define SPOOL_FILES 4              /* 2b-2b: a connection's reply spools at once (COPY TO rings, results'): its next statement waits */
#define LINGER_REFUSED 64          /* 2b-2b: refused logins lingering at once, out of the slots (their descriptors bounded) */
#define RELEASE_STEP (1u << 20)    /* 2b-2b: a result spool's sent bytes given back once this many have gone */
/* N1d: a COPY ... FROM STDIN's data, as its connection's thread takes it (docs/n1-design.md §8d) */
#define CIN_NONE 0u               /* no COPY's data expected */
#define CIN_OPEN 1u               /* its request paused at the COPY, COPY_IN sent: the data arrives into the spool */
#define CIN_DISCARD 2u            /* the COPY answered (refused part way): its frames dropped to the client's end */
#define FLUSH_AT (64u << 10)      /* the engine hands a connection its frames once this many are encoded */
#define ROWS_TARGET (64u << 10)   /* a ROWS frame cut at a row's end once past this */
#define QBYTES_MAX (64ull << 20)  /* a connection's queued request bytes before its socket is read again */
#define OOT_MAX (64u << 10)        /* N1e stage two: its out-of-turn answers unsent before its socket is read again */
#define BUDGET (256ull << 20)     /* every connection's unsent replies: past it, only a connection with none runs */
#define STOP_FLUSH_MS 1000        /* at a stop, a connection's last replies get this long */
#define TRICKLE_FLOOR 1024        /* 2b-2b: waiting replies a client must take within --send-timeout (or all of them) */

/* ---- the logins: an immutable snapshot the engine thread makes, a connection thread reads ---- */
typedef struct login {
    char name[IMDBW_USER];
    uint32_t id; /* N1e: its role, the session's (imdb_session.role) */
    bool super;  /* N1e stage two: a superuser when the snapshot was made (the role caps and the reserve exempt it) */
    imdb_scram v;
} login;
typedef struct logins {
    uint32_t refs, n; /* refs under imdbs.lmu */
    login e[];
} logins;

/* N1d: a COPY TO's ring (a spool file of at most copy_ring bytes, wrapping): the engine thread writes at w, the
 * connection's thread takes from r (both counted from the statement's start, the file at their remainder by size), done
 * once the statement ended; w - r its bytes held, counted in imdbs.spool_held */
typedef struct cring {
    struct cring *next;
    imdbsp *sp;
    uint64_t size, w, r;
    bool done;
    bool raw;            /* 2b-2a: a result's frames past its connection's room, sent as they are (append-only: no wrap) */
    uint64_t freed;      /* 2b-2b: a raw spool's [0, freed) given back (sent: imdbsp_release), no longer charged */
    bool keep;           /* 2b-2b: its file system gives no blocks back: charged by its extent until freed (2b-2a's rule) */
} cring;

typedef struct outbuf { /* whole frames, sent in order */
    struct outbuf *next;
    uint8_t *p;
    size_t len, off;
    cring *ring;         /* N1d: no frame but a COPY TO's place: its ring's bytes go out here as COPY_OUT frames */
    bool oot;            /* N1e stage two: a frame its connection's thread put (conn_put): counted in conn.oot */
    uint64_t hold;       /* group commit: the group's last commit when it was made (0: none); not sent before durable */
    bool pass;           /* group commit: an out-of-turn answer that depends on no data (PONG, SESSIONS_LIST, KILL_DONE): it
                          * may go ahead of held replies (an operator's PING or KILL answered during a disk's stall) */
} outbuf;

typedef struct conn conn;
struct pgx;
/* N1e stage two: a role's connections' queued request bytes and unsent reply bytes together (under mu), so one role's
 * shares (--role-queue-bytes, --role-reply-bytes) bound what all its connections hold; an entry a role with an
 * authenticated connection (imdbs.tal, max_conns of them), freed with its last */
typedef struct rtally {
    uint32_t role, conns;
    uint64_t qbytes, pending;
    uint64_t spool, spout; /* 2b-2a: its spooled bytes (every spool of its connections) and of them its unsent replies */
} rtally;
typedef struct rq {
    struct rq *next; /* its connection's, in arrival order */
    conn *c;
    uint8_t type;    /* IMDBW_QUERY, _PREPARE, _EXECUTE, _DEALLOCATE, or RQ_CLOSE */
    uint8_t *body;   /* the frame's body, the request's own: m points into it */
    uint32_t len;
    imdbw_msg m;
    uint32_t at;     /* the next statement or parameter set: a request pauses and resumes at a boundary */
    imdb_rd vals;    /* EXECUTE: its values from set at */
    bool begun;
    _Atomic bool killed; /* N1e stage two: a KILL's cancel holds for this request (its statements start cancelled) */
    bool readied;        /* 2b-2b (under mu): its READY is queued: SESSIONS lists it done (its client may already know) */
} rq;

struct conn {
    conn *next; /* imdbs.conns */
    imdbs *s;
    int fd, wake[2];
    bool held_reg;       /* group commit: in imdbs.held (under imdbs.hmu): woken when the engine reports a durable seq */
    conn *held_next;
    uint32_t role; /* N1e: its login's role, set (under mu) when it authenticates; its session acts as it */
    const char *refuse;  /* N1e stage two: its login was answered but refused (a role's cap, the reserve): an ERROR, then the close */
    rtally *tal;         /* N1e stage two (under mu): its role's tally, from its login to its end (NULL: none yet) */
    bool q_held;         /* N1e stage two (under mu): its reads held by its role's queue share (counted once a hold) */
    bool super;          /* N1e stage two (under mu): its role a superuser (at its login, then at each change of the roles)
                          * exempt from the role's shares */
    uint64_t served;     /* under mu: the engine thread's turn it was last served at (pick: a role's least recent first) */
    uint64_t id;         /* N1e stage two: its session's id, a counter at accept never reused (SESSIONS, KILL) */
    uint64_t login_ns;   /* N1e stage two (under mu): when it authenticated (SESSIONS' age) */
    uint8_t txstate;     /* N1e stage two (under mu): its READY's state at its last request's end (SESSIONS) */
    bool kill_term;      /* N1e stage two (under mu): a KILL ended it: its thread stops reading, says so, then closes */
    bool cin_kill;       /* N1e stage two (under mu): a KILL's cancel of the COPY whose data arrives (its thread refuses it) */
    bool cin_cxl;        /* PGCOPY (under mu): a CancelRequest's cancel of the COPY whose data arrives (its thread refuses it) */
    bool pghold;         /* PGCOPY (its thread's): a v3 COPY frame read whole and held, a request still before it and no COPY
                          * open: taken once its COPY opens, or dropped once nothing is before it (PostgreSQL reads in order) */
    _Atomic bool pgsync; /* PGCOPY: the engine thread ended it for a message its client sent inside a COPY (PostgreSQL's
                          * "protocol synchronization was lost"): its end IMDBS_END_PROTOCOL */
    uint64_t spool, spout; /* 2b-2a (under mu): its bytes in spools (COPY FROM's, its rings, its result spools) and of them
                            * its unsent replies (rings and result spools): runnable() counts spout with pending */
    uint64_t oot;        /* N1e stage two (under mu): its out-of-turn frames' bytes unsent (PONG, SESSIONS_LIST, KILL_DONE,
                          * its ERRORs): past OOT_MAX its socket is not read, so a client that asks and never reads holds
                          * at most that much (a frame each answer: one SESSIONS_LIST may pass it alone) */
    bool oot_held;       /* N1e stage two (under mu): reading paused for them (counted once a pause) */
    pthread_t th;
    bool started;
    /* under imdbs.mu */
    rq *rh, *rt;         /* its requests: the head runs next (or now) */
    uint32_t nq;
    uint64_t qbytes;
    outbuf *oh, *ot;     /* replies not yet sent */
    uint64_t pending;
    bool running;        /* the engine thread runs its head request now (CANCEL reaches imdb_session_cancel) */
    _Atomic bool gone;   /* its client left, broke the protocol or the server stops: no further reply, no request */
    _Atomic bool srefused; /* N2a slice 3b: its startup's setting refused (pg_startup): it ends by IMDBS_END_STARTUP */
    bool close_queued;
    bool closed;         /* its session ended (RQ_CLOSE ran, or the stop): its thread may end */
    bool linger_out;     /* 2b-2b: a refused login lingering out of the counts accept reads (nconns, ntcp): reap leaves them */
    bool authing;
    bool preauth;        /* N1c: not yet through authentication (waiting for a slot or authenticating) */
    bool tcp;            /* N1c: came by TCP (its TLS session freed at its end, this stays for the counts) */
    bool pgv;            /* N2a slice 1: came by the PostgreSQL protocol's socket: its login v3's, then pg its streams */
    pgfe *pg;            /* N2a slice 1: once logged in, its v3 translation (its thread's alone) */
    char rep[4][64];     /* slice 3b: the reported settings' values its client last heard (pg_report) */
    uint32_t pgkey;      /* slice 3b: its BackendKeyData's key (imdb_random's), set under mu once logged in (pgkey_set): a
                          * CancelRequest names the session by its id (BackendKeyData's pid) and this key */
    bool pgkey_set;
    bool cancelreq;      /* its connection a CancelRequest (pg_login): its end IMDBS_END_CANCEL */
    pgfe_startup *ps;    /* N2a slice 3b: its StartupMessage's settings (framed by its thread at the login, applied and
                          * freed by the engine thread where it opens the session: pg_startup) */
    struct pgx *px;      /* N2a slice 2: its extended protocol's statements and portals (the engine thread's alone) */
    bool done;           /* its thread ended: the acceptor joins and frees it */
    _Atomic bool ses_open; /* ses initialised (the engine thread sets it; a connection asks before a cancel) */
    imdbt *tls;          /* N1c: a TCP connection's TLS session (its thread's alone); NULL on the Unix socket */
    bool rd_wants_write, wr_wants_read; /* TLS: a read that needs the socket writable, a write that needs it readable */
    uint64_t sent_total; /* 2b-2b: bytes its thread handed the socket (its own: the trickle floor's count) */
    char addr[48];       /* N1c: a TCP peer's address, for the per-address cap on authenticating connections */
    imdb_session ses;    /* the engine thread's alone (imdb_session_cancel: any thread) */
    /* N1d: COPY FROM's spool (under imdbs.mu but the file's bytes): its connection's thread owns it while the data
     * arrives (cin OPEN, no end), writing at in_len; at the client's COPY_DONE it is the engine thread's, read from in_rd
     * by the statement; one the engine never took is freed by the connection's thread at its end */
    uint8_t cin;
    bool cin_end;        /* the client's COPY_DONE or COPY_FAIL arrived */
    int32_t cin_err;     /* the COPY refused before it runs (an IMDB_ERR_*: the bound, the spool, a CANCEL, COPY_FAIL) */
    char cin_msg[IMDBW_MESSAGE_MAX + 1];
    imdbsp *sp_in;
    uint64_t in_len, in_rd;
    uint64_t cin_last;   /* the last of its frames (copy_idle_ms) */
    struct cring *rings; /* N1d: its COPY TO rings (under mu): each freed once drained, or by its thread at its end */
    /* the engine thread's alone: */
    bool cin_run;        /* the running statement is a COPY FROM reading its spool */
    /* 2b-3, under mu: the request and statement whose COPY_IN opened the COPY (its resume is that COPY's, whatever a second
     * look at its gates would say: a disk below the headroom, a REVOKE or a DROP TABLE while its data arrived refused by
     * its run, its spool freed) */
    const void *cin_rq;
    uint32_t cin_i;
    bool dkept;          /* 2b-3, the engine thread's: the running statement's write reply kept in memory for the spool disk's
                          * headroom (disk_kept counted at its first chunk so kept: once a statement) */
    struct cring *ring;  /* the running statement's COPY TO ring (made at its first write) */
    struct cring *rsp;   /* 2b-2a: the running statement's result spool (its frames past the room: made at its first spill) */
    int32_t out_err;     /* a COPY TO's write refused (the wait's bound: LIMIT; the spool: IO; a spool directory: STATE) */
    uint64_t out_waited; /* the running statement's waits for room so far (ns): copy_wait_ms bounds their sum */
    uint8_t out_mode;    /* 2b-2b: the running statement's COPY TO: 0 none yet, 1 its ring (a superuser's), 2 a result's path (a role's) */
    size_t out_at;       /* 2b-2b: where its frames not yet handed over begin in run_b (a result's path) */
    char out_msg[sizeof(((imdb_err *)0)->msg)];
    imdbw_buf *run_b;    /* the running request's frames not yet handed over (a COPY TO's ring is queued after them) */
};

struct imdbs {
    imdb_db *db;
    imdbs_opts o;
    int lfd, stop[2];
    int tfd;             /* N1c: the TCP listener (-1: none) */
    int pfd;             /* N2a slice 1: the PostgreSQL protocol's Unix socket (-1: none) */
    int ptfd;            /* N2a slice 3b: the PostgreSQL protocol's TCP listener (-1: none) */
    char ppath[sizeof(((struct sockaddr_un *)0)->sun_path)];
    imdbt_ctx *tls;      /* its TLS context */
    imdbt_ctx *pgtls;    /* N2a slice 3b: the v3 listener's (tls.c's v3 context: the same certificate) */
    uint16_t tcp_port;
    uint16_t pg_tcp_port; /* N2a slice 3b */
    int cert_days;
    char path[sizeof(((struct sockaddr_un *)0)->sun_path)];
    pthread_t engine, acceptor;
    bool engine_started, acceptor_started;
    bool engine_done; /* under mu: the engine thread closed every session and left its loop */
    uint64_t portal_bytes; /* N2a slice 2, under mu: every v3 connection's portals' bytes (their pgx.bytes summed) */
    pthread_mutex_t mu;
    pthread_cond_t cv;   /* the engine waits for work; connections wait for their close; imdbs_wait_failed */
    pthread_cond_t pacv; /* the acceptor waits for a pre-auth slot */
    conn *conns;
    uint32_t nconns, npreauth; /* npreauth: the socket's pre-auth pool */
    uint32_t ntcp, npre_tcp;   /* N1c: TCP's connections and its own pre-auth pool */
    uint32_t nlinger;          /* 2b-2b: refused logins lingering out of the counts, until reaped (LINGER_REFUSED) */
    uint64_t pending;    /* every connection's unsent replies */
    conn *last;          /* the session run last and since when */
    uint32_t rr_role;    /* N1e stage two: the role served last (turns go by role, then by connection) */
    uint64_t serve_clock; /* each turn's number: a connection's served is its last turn's */
    uint64_t next_id;    /* N1e stage two: the last session id given (under mu) */
    uint64_t last_since;
    _Atomic bool stopping;
    bool failed;
    imdbs_counts n;
    pthread_mutex_t lmu;
    /* group commit: the durable seq the engine last reported (its hook, srv_durable), and the connections holding
     * output to wake then; hmu is a leaf lock (taken after mu, or alone by the hook on the engine thread, which may run
     * inside a statement: never mu there) */
    _Atomic uint64_t durable;
    _Atomic bool group_failed; /* a group's sync failed (the handle stopped): held replies become an ERROR, never sent */
    _Atomic uint64_t gsyncs;   /* the durable reports the hook took (server.group.syncs) */
    pthread_mutex_t hmu;
    conn *held;
    logins *lg;          /* NULL: no one may log in (the logins could not be made: fail closed) */
    uint64_t role_gen;   /* db->role_gen the logins were made at (the engine thread's) */
    int spool_dfd;       /* N1d: the spool directory (-1: none, COPY refused by name) */
    int obj_dfd;         /* 2b-3: the database's objects/ (the lake), its free space read with the data directory's and log/'s */
    rtally *tal;         /* N1e stage two: the roles' tallies (max_conns entries; role 0: free) */
    uint32_t ntal;
    uint64_t spool_held; /* under mu: every spool's bytes held now (copy_spool bounds it) */
    bool ev_disk[2];                /* 2b-3: the engine thread's: below the headroom at its last "disk_headroom" event, */
    uint64_t ev_disk_ns[2];         /* and that event's time (at most one in 5 s a directory: a disk at the line flaps) */
    uint64_t disk_ns[2];            /* 2b-3, under mu: when each directory's free bytes were last read (disk_low) */
    uint64_t ev_endpoint, ev_cbref; /* §8f: the engine thread's: the counts its last "channel_binding" event gave, and
                                     * when (an unauthenticated peer moves cb_refused: at most one event in 5 s) */
    uint64_t ev_cb_ns;
};

static uint64_t ms_since(uint64_t t0) { return (imdb_mono_ns() - t0) / 1000000u; }

static void wake(int fd)
{
    char x = 1;
    ssize_t n = write(fd, &x, 1); /* a full pipe already wakes its reader */
    (void)n;
}

static void drain(int fd)
{
    char b[64];
    while (read(fd, b, sizeof b) > 0) {
    }
}

/* ---- logins ---- */

/* N1e stage two: the caps a session of a role (not a superuser) is held to, from the options and their defaults */
static uint32_t cap_ms(uint32_t v, uint32_t dflt) { return v == IMDBS_NONE ? 0 : v ? v : dflt; }

static void role_caps(const imdbs_opts *o, imdb_caps *c)
{
    memset(c, 0, sizeof *c);
    c->stmt_ms = cap_ms(o->role_stmt_ms, 60000);
    c->txn_ms = cap_ms(o->role_txn_ms, 600000);
    c->idle_ms = cap_ms(o->role_idle_ms, 60000);
    c->row_limit = o->role_row_limit;
    /* a role's sessions together at most 64 MiB of prepared statements (one session's own bound): its share over its
     * connection cap, 2 MiB at the defaults, never under 64 KiB */
    uint32_t conns = o->role_conns == IMDBS_NONE ? (o->max_conns ? o->max_conns : 256) : o->role_conns ? o->role_conns : 32;
    uint64_t each = (64ull << 20) / conns;
    c->prep_bytes = o->role_prep_bytes ? o->role_prep_bytes : each < (64u << 10) ? (64u << 10) : each;
    c->slow_ms = o->role_slow_ms; /* 2b-2b */
}

/* open (2c, logins open): the database has a memory budget (--mem-limit): a role that is not a superuser logs in only
 * where the server's bounds hold it, and they are charged against the budget (a query's share, the replies' room, the
 * statement memory capped at the default); without one, superusers alone (the start says so) */
static bool login_ok(const imdb_role *r, bool open)
{
    return r && !r->dropped_at && (r->attrs & IMDB_RA_LOGIN) && (open || (r->attrs & IMDB_RA_SUPERUSER)) && r->has_ver &&
           r->vent.bytes && !r->vent.erased && !r->vent.doomed && !r->vent.pending && r->name[0];
}

static size_t logins_size(uint32_t n) { return offsetof(logins, e) + (size_t)n * sizeof(login); }

static logins *logins_make(const imdb_db *db, bool open)
{
    const imdb_rcat *c = &db->rc;
    uint32_t n = 0;
    for (uint32_t i = 0; i < c->n; i++) n += login_ok(c->roles[i], open);
    logins *l = imdbw_alloc(1, logins_size(n));
    if (!l) return NULL;
    l->refs = 1;
    for (uint32_t i = 0; i < c->n; i++) {
        const imdb_role *r = c->roles[i];
        imdb_err e = {0};
        if (!login_ok(r, open) || strlen(r->name) >= IMDBW_USER) continue;
        login *lo = &l->e[l->n];
        if (imdb_scram_decode(r->vent.bytes, r->vent.len, &lo->v, &e)) continue; /* the catalog's own bytes: never */
        memcpy(lo->name, r->name, strlen(r->name) + 1);
        lo->id = r->id;
        lo->super = (r->attrs & IMDB_RA_SUPERUSER) != 0;
        l->n++;
    }
    return l;
}

static void logins_put(imdbs *s, logins *l)
{
    if (!l) return;
    pthread_mutex_lock(&s->lmu);
    bool last = --l->refs == 0;
    pthread_mutex_unlock(&s->lmu);
    if (!last) return;
    size_t sz = logins_size(l->n);
    imdb_wipe(l, sz); /* the verifiers leave memory with their last reader (an ERASE ROLE's among them) */
    imdbw_free(l);
}

static logins *logins_take(imdbs *s)
{
    pthread_mutex_lock(&s->lmu);
    logins *l = s->lg;
    if (l) l->refs++;
    pthread_mutex_unlock(&s->lmu);
    return l;
}

/* the engine thread: the logins made again when a role changed, before any reply naming the change is sent, so the
 * next connection already sees it (a password, NOLOGIN, a rename, DROP, ERASE ROLE) */
static void logins_publish(imdbs *s, bool force)
{
    if (!force && s->db->role_gen == s->role_gen) return;
    logins *l = logins_make(s->db, s->db->mem_limit != 0); /* NULL: none may log in until the next change (fail closed) */
    /* Publish and update admitted sessions as one operation with respect to admit_current.
     * Readers which only copy a snapshot take lmu alone. No network I/O under either lock. */
    pthread_mutex_lock(&s->mu);
    pthread_mutex_lock(&s->lmu);
    logins *old = s->lg;
    s->lg = l;
    s->role_gen = s->db->role_gen;
    pthread_mutex_unlock(&s->lmu);
    s->n.logins_made++;
    for (conn *c = s->conns; c; c = c->next) /* N1e stage two: the shares follow a role's attributes now (this thread
                                               * owns the catalog) */
        if (c->role) c->super = imdb_role_superuser(&s->db->rc, c->role);
    pthread_mutex_unlock(&s->mu);
    logins_put(s, old);
}

/* ---- a role's tally (N1e stage two; under mu) ---- */
/* c's bytes moved by d (queued requests, or unsent replies with the server's total), its role's tally with them */
static void qb_move(conn *c, int64_t d)
{
    c->qbytes += (uint64_t)d;
    if (!c->tal) return;
    c->tal->qbytes += (uint64_t)d;
    if (d < 0) /* its role's share freed: a connection of it held by the share reads again now, not at its next poll */
        for (conn *o = c->s->conns; o; o = o->next)
            if (o != c && o->tal == c->tal && o->q_held) wake(o->wake[1]);
}

static void pend_move(imdbs *s, conn *c, int64_t d)
{
    c->pending += (uint64_t)d;
    s->pending += (uint64_t)d;
    if (s->pending > s->n.pend_peak) s->n.pend_peak = s->pending; /* 2b-2a */
    if (c->tal) c->tal->pending += (uint64_t)d;
}

/* c joins its role's tally at its login (an entry made for the role's first connection; there are max_conns entries, so
 * one is free for every authenticated connection) */
static void tal_join(imdbs *s, conn *c, uint32_t role)
{
    rtally *free_e = NULL;
    for (uint32_t i = 0; i < s->ntal; i++) {
        if (s->tal[i].conns && s->tal[i].role == role) {
            c->tal = &s->tal[i];
            break;
        }
        if (!s->tal[i].conns && !free_e) free_e = &s->tal[i];
    }
    if (!c->tal && free_e) {
        memset(free_e, 0, sizeof *free_e);
        free_e->role = role;
        c->tal = free_e;
    }
    if (c->tal) c->tal->conns++;
}

/* c leaves its tally at its end, what it still holds taken off */
static void tal_leave(conn *c)
{
    if (!c->tal) return;
    c->tal->qbytes -= c->qbytes;
    c->tal->pending -= c->pending;
    c->tal->spool -= c->spool; /* 2b-2a */
    c->tal->spout -= c->spout;
    if (!--c->tal->conns) c->tal->role = 0;
    c->tal = NULL;
}

static uint64_t share(uint64_t v, uint64_t dflt) { return v == IMDBS_NONE ? UINT64_MAX : v ? v : dflt; }

/* 2b-2a, under mu: dspool bytes of c's spool files charged (or credited): the server's, c's and its role's, each file by
 * its extent until it is freed (a byte sent stays on disk: an append-only result spool keeps its size, a COPY TO ring its
 * extent); dspout of a result spool's bytes not yet sent, which runnable() counts with pending (a COPY TO ring's backlog
 * is bounded by its own ring and wait, and its disk by the spools' bounds) */
static void spool_move(imdbs *s, conn *c, int64_t dspool, int64_t dspout)
{
    s->spool_held += (uint64_t)dspool;
    c->spool += (uint64_t)dspool;
    if (c->tal) c->tal->spool += (uint64_t)dspool;
    c->spout += (uint64_t)dspout;
    if (c->tal) c->tal->spout += (uint64_t)dspout;
}

/* a ring's file extent (what its spool charges): a result spool's every byte written but those given back (2b-2b: sent,
 * released in RELEASE_STEP pieces, so it charges its backlog and a step at most), a COPY TO ring's up to its size */
static uint64_t ring_extent(const struct cring *g) { return g->raw ? g->w - g->freed : g->w < g->size ? g->w : g->size; }

/* 2b-2a, under mu: n more spooled bytes within c's role's share (a superuser's exempt) */
static bool role_spool_room(const imdbs *s, const conn *c, uint64_t n)
{
    if (c->super || !c->tal) return true;
    uint64_t cs = s->o.copy_spool ? s->o.copy_spool : (4ull << 30);
    return c->tal->spool + n <= share(s->o.role_copy_spool, cs / 4);
}

/* 2b-3: kind's directory below --disk-headroom with n more bytes written there (none set: never): its free bytes read now
 * (fstatvfs, a failure 0: fail closed), the gauges set; outside mu (it takes mu). Either thread: the engine's per
 * statement and result chunk, a connection's per COPY frame */
#define DISK_EVERY_NS 2000000u /* 2b-3: a directory's free bytes read at most every 2 ms (about a microsecond each, on the one
                                * engine thread: a statement's check takes the last reading; the headroom is a margin) */
static bool disk_low(imdbs *s, int kind, uint64_t n)
{
    uint64_t h = s->o.disk_headroom, fr = 0;
    if (!h) return false;
    uint64_t now = imdb_mono_ns();
    pthread_mutex_lock(&s->mu);
    bool fresh = s->disk_ns[kind] && now - s->disk_ns[kind] < DISK_EVERY_NS && !imdbsp_free_hooked(kind);
    fr = kind == IMDBSP_FREE_DATA ? s->n.disk_free_data : s->n.disk_free_spool;
    pthread_mutex_unlock(&s->mu);
    if (!fresh) {
        if (kind == IMDBSP_FREE_DATA) { /* every file system the engine writes (log/ or objects/ may be a mount of its own):
                                         * the least */
            const int fds[3] = {s->db->dirfd, s->db->logdirfd, s->obj_dfd};
            fr = UINT64_MAX;
            for (int k = 0; k < 3; k++) {
                uint64_t f = 0;
                if (fds[k] < 0) continue;
                (void)imdbsp_free(fds[k], kind, &f);
                if (f < fr) fr = f;
            }
            if (fr == UINT64_MAX) fr = 0;
        } else {
            (void)imdbsp_free(s->spool_dfd, kind, &fr);
        }
        pthread_mutex_lock(&s->mu);
        if (kind == IMDBSP_FREE_DATA) s->n.disk_low_data = fr < h, s->n.disk_free_data = fr; /* (the gauges: below it now) */
        else s->n.disk_low_spool = fr < h, s->n.disk_free_spool = fr;
        s->disk_ns[kind] = now;
        pthread_mutex_unlock(&s->mu);
    }
    return fr < h || fr - h < n;
}

/* c's socket may be read for another request: its role's queued requests under --role-queue-bytes (a superuser's exempt);
 * a connection held by it counted once a hold (role_queue_waits) */
static bool q_room(imdbs *s, conn *c)
{
    bool ok = c->super || !c->tal || c->tal->qbytes < share(s->o.role_queue_bytes, 64ull << 20);
    if (!ok && !c->q_held) s->n.role_queue_waits++;
    c->q_held = !ok;
    return ok;
}

/* ---- the engine thread ---- */
/* N1e stage two: a role's statement starts only while its role's unsent replies are under --role-reply-bytes, and the
 * server's under its budget unless the role has none unsent (the escape a connection with none had before, now the
 * role's: a role that holds the server past its budget stops itself, never another role); so one statement adds at most
 * one result's encoding past them. A superuser's: the rule before, by its connection */
static uint64_t reply_budget(const imdbs *s) { return s->o.reply_budget ? s->o.reply_budget : BUDGET; }

/* 2b-2b, under mu: the reply spools c holds (COPY TO rings and results', each a file until sent and freed) */
static uint32_t out_files(const conn *c)
{
    uint32_t n = 0;
    for (const cring *g = c->rings; g; g = g->next) n++;
    return n;
}

/* 2b-2b, under mu: a reply spool just added to c: the most one connection held, noted */
static void files_note(imdbs *s, const conn *c)
{
    uint32_t n = out_files(c);
    if (n > s->n.files_peak) s->n.files_peak = n;
}

static bool runnable(const imdbs *s, const rq *r)
{
    if (r->type == RQ_CLOSE || r->c->gone) return true;
    if (r->c->cin == CIN_OPEN && !r->c->cin_end && !r->c->cin_err) return false; /* N1d: its COPY's data still arriving */
    if (out_files(r->c) >= SPOOL_FILES) return false; /* 2b-2b: its spools (a descriptor each) until its client reads one */
    uint64_t cap = s->o.conn_cap ? s->o.conn_cap : (32ull << 20);
    if (r->c->pending + r->c->spout >= cap) return false; /* 2b-2a: its spooled replies too */
    /* the server's unsent replies in memory past its budget (its resource is memory: the disk has its own two bounds,
     * and one result may spool to its role's share): only a connection (a role) with none in memory starts */
    bool under = s->pending < reply_budget(s);
    if (r->c->super || !r->c->tal) return under || !r->c->pending;
    const rtally *t = r->c->tal;
    return t->pending + t->spout < share(s->o.role_reply_bytes, 64ull << 20) && (under || !t->pending);
}

/* the session run last runs on while it is in a transaction and within its slice (no swap of its transaction); else
 * N1e stage two: turns go by role, then by connection: the next role after the last served (by id, cyclically) with a
 * runnable request, then that role's least recently served runnable connection. A role's many connections share one
 * turn among the roles, so a session waits one statement of each other active role, whatever their connection counts
 * (by connection, a role's 32 connections took 32 turns to another's one). Superusers' roles take turns like any other */
static rq *pick(imdbs *s)
{
    uint64_t slice = (uint64_t)(s->o.slice_ms ? s->o.slice_ms : 10) * 1000000u;
    conn *l = s->last;
    if (l && l->rh && l->ses_open && l->ses.txn.open && imdb_mono_ns() - s->last_since < slice && runnable(s, l->rh))
        return l->rh;
    bool any = false;
    uint32_t next = 0, key = 0; /* key: the role's distance after rr_role, cyclically (rr_role itself last) */
    for (conn *c = s->conns; c; c = c->next) {
        if (!c->rh || !runnable(s, c->rh)) continue;
        uint32_t k = c->role - s->rr_role - 1u;
        if (!any || k < key) any = true, key = k, next = c->role;
    }
    if (!any) return NULL;
    conn *best = NULL;
    for (conn *c = s->conns; c; c = c->next)
        if (c->role == next && c->rh && runnable(s, c->rh) && (!best || c->served < best->served)) best = c;
    s->rr_role = next;
    best->served = ++s->serve_clock;
    return best->rh;
}

static void rq_free(rq *r)
{
    if (!r) return;
    imdbw_msg_free(&r->m);
    imdbw_free(r->body);
    imdbw_free(r);
}

/* 2b-2a, the engine thread: c's result spool marked ended (its frames all written): its connection's thread sends what is
 * left of it, then the replies after it */
static void rsp_end(imdbs *s, conn *c)
{
    if (!c->rsp) return;
    pthread_mutex_lock(&s->mu);
    c->rsp->done = true;
    pthread_mutex_unlock(&s->mu);
    c->rsp = NULL;
    wake(c->wake[1]);
}

static int rsp_append(imdbs *s, conn *c, const imdbw_buf *b, imdb_err *e, bool reserved);

static _Atomic bool g_no_idle_sync; /* tests: engine_main never syncs a group at idle (it stays pending until a sync of the
                                     * engine's own: a synced commit, an age tick, the cap, the stop) */
void imdbs_test_no_idle_sync(bool on) { atomic_store(&g_no_idle_sync, on); }

/* group commit (the engine thread, under s->mu): an outbuf made while a group is pending is held until that group is
 * durable, and its connection registered for the wake (s->hmu, the leaf lock the durable hook takes alone) */
static void hold_mark(imdbs *s, conn *c, outbuf *o)
{
    uint64_t p = imdb_group_pending(s->db);
    if (!p || p <= atomic_load_explicit(&s->durable, memory_order_acquire)) return;
    if (atomic_load_explicit(&s->group_failed, memory_order_acquire)) return; /* made after the failure: it reports the
                                                                               * stopped handle, and depends on nothing unsynced */
    o->hold = p;
    s->n.group_held++;
    pthread_mutex_lock(&s->hmu);
    if (!c->held_reg) c->held_reg = true, c->held_next = s->held, s->held = c;
    pthread_mutex_unlock(&s->hmu);
}

/* group commit: the engine's hook, on the engine thread (inside commit_body, imdb_group_sync, perhaps mid-statement):
 * the durable seq published, every connection holding output woken (their wake pipes); s->hmu alone, never s->mu */
static void srv_durable(void *ctx, uint64_t seq)
{
    imdbs *s = ctx;
    atomic_store_explicit(&s->durable, seq, memory_order_release);
    atomic_fetch_add(&s->gsyncs, 1);
    pthread_mutex_lock(&s->hmu);
    for (conn *c = s->held; c;) {
        conn *n = c->held_next;
        c->held_reg = false, c->held_next = NULL;
        wake(c->wake[1]);
        c = n;
    }
    s->held = NULL;
    pthread_mutex_unlock(&s->hmu);
}

/* group commit: a group's sync failed (the handle stopped): every connection holding output woken, each to replace its
 * held replies by an ERROR (push, held_drop); the engine thread, under s->mu */
static void group_fail(imdbs *s)
{
    atomic_store_explicit(&s->group_failed, true, memory_order_release);
    s->n.group_failed++;
    pthread_mutex_lock(&s->hmu);
    for (conn *c = s->held; c;) {
        conn *n = c->held_next;
        c->held_reg = false, c->held_next = NULL;
        wake(c->wake[1]);
        c = n;
    }
    s->held = NULL;
    pthread_mutex_unlock(&s->hmu);
}

/* group commit: a connection leaving the registry before it is freed (under s->mu, then s->hmu) */
static void held_unlink(imdbs *s, conn *c)
{
    pthread_mutex_lock(&s->hmu);
    for (conn **p = &s->held; *p; p = &(*p)->held_next)
        if (*p == c) {
            *p = c->held_next;
            break;
        }
    c->held_reg = false, c->held_next = NULL;
    pthread_mutex_unlock(&s->hmu);
}

/* the engine thread: b's frames handed to c (dropped when its client is gone), b empty again */
static void flush(imdbs *s, conn *c, imdbw_buf *b)
{
    if (!b->len) return;
    if (c->rsp && !rsp_append(s, c, b, NULL, false)) { /* 2b-2a: a statement whose frames spill: every later one of it after them */
        imdbw_buf_reset(b);
        return;
    }
    if (c->rsp) rsp_end(s, c); /* (its spool unwritable: the rest in memory, after it) */
    outbuf *o = imdbw_alloc(1, sizeof *o);
    pthread_mutex_lock(&s->mu);
    if (c->gone || !o) { /* no memory to queue a reply: the client could wait for it for ever, so the connection ends */
        bool lost = !o && !c->gone;
        c->gone = true;
        pthread_mutex_unlock(&s->mu);
        imdbw_free(o);
        imdbw_buf_reset(b);
        if (lost) wake(c->wake[1]); /* its thread sees gone and ends it */
        return;
    }
    o->p = b->p, o->len = b->len;
    hold_mark(s, c, o); /* group commit: made after a deferred commit, held until its group is durable */
    if (c->ot) c->ot->next = o;
    else c->oh = o;
    c->ot = o;
    pend_move(s, c, (int64_t)o->len);
    pthread_mutex_unlock(&s->mu);
    imdbw_buf_init(b); /* its bytes are the queue's now */
    wake(c->wake[1]);
}

/* 2b-2a, the engine thread: b's frames appended to c's result spool (made at its first spill, its place in the replies
 * after those handed over before it); 0, or the write's error (a spool that cannot be made or written: the caller
 * decides). The bounds are the caller's (rows_flush); a client gone: the bytes dropped, 0. Its bytes charged before the
 * write (reserved: by rows_flush, under the lock it decided in), credited back when the write fails */
static int rsp_append(imdbs *s, conn *c, const imdbw_buf *b, imdb_err *e, bool reserved)
{
    imdb_err e2 = {0};
    if (!e) e = &e2;
    if (!b->len) return 0;
    if (!reserved) {
        pthread_mutex_lock(&s->mu);
        spool_move(s, c, (int64_t)b->len, (int64_t)b->len);
        pthread_mutex_unlock(&s->mu);
    }
    int rc = 0;
    if (c->gone) goto undo; /* (dropped: nothing written) */
    if (!c->rsp) {
        if (s->spool_dfd < 0) {
            rc = imdb_fail(e, IMDB_ERR_STATE, "no spool directory (--spool-dir, or --server-dir's spool/)");
            goto undo;
        }
        cring *g = imdbw_alloc(1, sizeof *g);
        outbuf *mk = g ? imdbw_alloc(1, sizeof *mk) : NULL;
        if (!mk || imdbsp_open(s->spool_dfd, &g->sp, e)) {
            rc = mk ? e->code : imdb_fail(e, IMDB_ERR_NOMEM, "out of memory for a result's spool");
            imdbw_free(mk);
            imdbw_free(g);
            goto undo;
        }
        g->size = UINT64_MAX, g->raw = true;
        mk->ring = g;
        pthread_mutex_lock(&s->mu);
        g->next = c->rings;
        c->rings = g;
        files_note(s, c);
        if (c->gone) {
            imdbw_free(mk); /* no reply reaches it: the spool is freed with the connection */
        } else {
            hold_mark(s, c, mk); /* group commit */
            if (c->ot) c->ot->next = mk;
            else c->oh = mk;
            c->ot = mk;
        }
        s->n.res_spilled++;
        pthread_mutex_unlock(&s->mu);
        c->rsp = g;
    }
    {
        cring *g = c->rsp;
        if (imdbsp_write(g->sp, g->w, b->p, b->len, e)) { /* [w, ...) the engine's alone */
            rc = e->code;
            goto undo;
        }
        pthread_mutex_lock(&s->mu);
        g->w += b->len;
        s->n.res_spool_bytes += b->len;
        pthread_mutex_unlock(&s->mu);
        wake(c->wake[1]);
        return 0;
    }
undo:
    pthread_mutex_lock(&s->mu);
    spool_move(s, c, -(int64_t)b->len, -(int64_t)b->len);
    pthread_mutex_unlock(&s->mu);
    return rc;
}

/* 2b-2a, under mu: a chunk of n more bytes of c's replies in memory: within its connection's room (conn_cap), its role's
 * (role_reply_bytes, a superuser's exempt) and the server's (reply_budget), with no start escape; or the floor, a chunk
 * while its connection holds none, so a small reply never goes to disk when the server's budget is full */
static bool mem_room(const imdbs *s, const conn *c, uint64_t n)
{
    if (!c->pending) return true;
    if (c->pending + n > (s->o.conn_cap ? s->o.conn_cap : (32ull << 20))) return false;
    if (s->pending + n > reply_budget(s)) return false;
    return c->super || !c->tal || c->tal->pending + n <= share(s->o.role_reply_bytes, 64ull << 20);
}

/* 2b-2a, the engine thread: a result's chunk of frames (b, at FLUSH_AT) to memory while there is room, else to its
 * spool, decided under mu before the next chunk is encoded, so its connection's, its role's and the server's unsent
 * replies in memory stay within their bounds and a slow reader never makes the engine wait. A read finds the spools full
 * (the server's, its role's share) or none at all: false, the chunk dropped from at on (the frames of earlier statements
 * kept), e set. A write's chunk (wrote: its rows already in the log or its transaction) is never refused: spooled past
 * the bounds, or held in memory when no spool takes it */
static bool rows_flush(imdbs *s, conn *c, imdbw_buf *b, size_t at, bool wrote, bool copy, imdb_err *e)
{
    uint64_t n = b->len;
    /* 2b-3: the spool disk below --disk-headroom: a read refused (as a full spool), a write's reply kept in memory (its
     * commit stands; bounded by the result the engine already holds); read at every chunk, so a result spilling as the
     * disk fills stops at the chunk that finds it. Everyone's, a superuser's too: a spool never takes the disk's last
     * space (PostgreSQL's temp_file_limit binds a superuser too; --copy-spool's 4 GiB is past the default reserve) */
    bool dlow = s->o.disk_headroom && s->spool_dfd >= 0 && disk_low(s, IMDBSP_FREE_SPOOL, n);
    if (wrote && c->dkept) dlow = true; /* a write's reply once kept in memory stays there to its end: free space hovering at
                                         * the line never alternates it between memory and new spool files (a descriptor each) */
    pthread_mutex_lock(&s->mu);
    bool gone = c->gone, mem = !c->rsp && mem_room(s, c, n);
    uint64_t bound = s->o.copy_spool ? s->o.copy_spool : (4ull << 30);
    bool sfull = s->spool_held + n > bound, rfull = !role_spool_room(s, c, n);
    bool spill = !gone && !mem && s->spool_dfd >= 0 && !dlow && (wrote || (!sfull && !rfull));
    if (spill) spool_move(s, c, (int64_t)n, (int64_t)n); /* reserved under the lock it was decided in */
    pthread_mutex_unlock(&s->mu);
    if (gone || mem) {
        flush(s, c, b);
        return true;
    }
    if (!wrote && (dlow || sfull || rfull || s->spool_dfd < 0)) {
        pthread_mutex_lock(&s->mu);
        s->n.res_refused++;
        s->n.disk_refused += dlow;
        s->n.role_spool_limits += !dlow && !sfull && rfull;
        pthread_mutex_unlock(&s->mu);
        rsp_end(s, c);
        b->len = at; /* this statement's unsent frames dropped: its ERROR follows what was handed over */
        imdb_fail(e, s->spool_dfd < 0 ? IMDB_ERR_STATE : IMDB_ERR_LIMIT, "%s",
                  s->spool_dfd < 0 ? "a result past its connection's room needs a spool directory (--spool-dir, or "
                                     "--server-dir's spool/)"
                  : dlow && copy ? "COPY TO: a role's export unread past its connection's room, the server's spool disk "
                                   "below its headroom (--disk-headroom), fails; read as it comes, or export in parts"
                  : dlow ? "a result unread past its connection's room, the server's spool disk below its headroom "
                           "(--disk-headroom), fails; read as it comes, or read it in parts (LIMIT, OFFSET or key ranges)"
                  : copy && sfull ? "COPY TO: a role's export unread past its connection's room and the server's spools "
                                    "(--copy-spool) fails (the server never waits for a reader); read as it comes, or export "
                                    "in parts (COPY (SELECT ... WHERE a key range) TO STDOUT)"
                  : copy ? "COPY TO: a role's export unread past its connection's room and its role's spool share "
                           "(--role-copy-spool) fails (the server never waits for a reader); read as it comes, or export in "
                           "parts (COPY (SELECT ... WHERE a key range) TO STDOUT)"
                  : sfull ? "a result unread past its connection's room and the server's spools (--copy-spool) fails (the "
                            "server never waits for a reader); read as it comes, or read it in parts (LIMIT, OFFSET or key "
                            "ranges)"
                          : "a result unread past its connection's room and its role's spool share (--role-copy-spool) fails "
                            "(the server never waits for a reader); read as it comes, or read it in parts (LIMIT, OFFSET or "
                            "key ranges)");
        return false;
    }
    imdb_err we = {0};
    if (spill && !rsp_append(s, c, b, &we, true)) {
        imdbw_buf_reset(b);
        return true;
    }
    if (wrote) { /* no spool takes it: a write's reply in memory (its commit reaches the client) */
        if (dlow && !c->dkept) { /* (once a statement) */
            pthread_mutex_lock(&s->mu);
            s->n.disk_kept++;
            pthread_mutex_unlock(&s->mu);
            c->dkept = true;
        }
        rsp_end(s, c);
        flush(s, c, b);
        return true;
    }
    rsp_end(s, c);
    b->len = at;
    pthread_mutex_lock(&s->mu);
    s->n.res_refused++;
    pthread_mutex_unlock(&s->mu);
    *e = we;
    return false;
}

static void put_error(imdbw_buf *b, uint32_t code, uint8_t cond, uint32_t index, const char *msg)
{
    imdbw_text t = {(const uint8_t *)msg, (uint32_t)imdbw_utf8_fit((const uint8_t *)msg, strlen(msg), IMDBW_MESSAGE_MAX)};
    imdbw_msg m;
    memset(&m, 0, sizeof m);
    m.type = IMDBW_ERROR;
    m.code = code ? code : (uint32_t)-IMDB_ERR_STATE;
    imdbw_sqlstate(m.code, cond, m.sqlstate); /* L2: every ERROR its SQLSTATE */
    m.index = index < IMDBW_BATCH_MAX ? index : 0;
    m.texts = &t;
    m.ntexts = 1;
    imdbw_msg_put(b, &m, NULL);
}

/* a message onto b, or b back to where it was and an ERROR in its place (an encoder's refusal: the server's own fault,
 * or memory); false then */
static bool put_msg(imdbw_buf *b, const imdbw_msg *m, const imdbw_msg *cols, uint32_t index)
{
    size_t at = b->len;
    imdbw_msg_put(b, m, cols);
    if (!b->err) return true;
    bool nomem = b->nomem;
    b->len = at, b->err = b->nomem = false;
    put_error(b, (uint32_t)-(nomem ? IMDB_ERR_NOMEM : IMDB_ERR_STATE), 0, index,
              nomem ? "out of memory encoding a reply" : "a reply the server could not encode");
    return false;
}

/* s97 (D40 #27): a v3 session's notices of one statement (imdb_result.notes: a severity byte, its message, a NUL, its detail,
 * a NUL, nnotes of them), each a NoticeResponse in a PGO_RAW frame before its DONE, as PostgreSQL sends them before its
 * CommandComplete; never an IMDBWIR1 client's (no frame of its contract carries one: the six drivers' §4 unchanged) */
static void put_notices(imdbw_buf *b, const imdb_result *r)
{
    size_t at = 0;
    for (uint16_t k = 0; k < r->nnotes && at < r->notes.len; k++) {
        bool warning = r->notes.p[at++] == 1;
        const char *msg = (const char *)r->notes.p + at;
        size_t ml = strnlen(msg, r->notes.len - at);
        if (at + ml >= r->notes.len) return; /* (the engine's layout: never) */
        at += ml + 1;
        const char *det = (const char *)r->notes.p + at;
        size_t dl = strnlen(det, r->notes.len - at);
        if (at + dl >= r->notes.len) return;
        at += dl + 1;
        imdbw_buf t;
        imdbw_buf_init(&t);
        pgfe_put_notice(&t, warning, msg, det);
        if (t.err) b->err = true;
        else pgfe_put_frame(b, PGO_RAW, t.p, t.len);
        imdbw_buf_free(&t);
    }
}

/* a WARNING: the handle's warning a statement raised (a publication left pending, a replica's lag), as the CLI shows it */
static void put_warning(imdbw_buf *b, const char *msg, uint32_t index)
{
    imdbw_text t = {(const uint8_t *)msg, (uint32_t)imdbw_utf8_fit((const uint8_t *)msg, strlen(msg), IMDBW_MESSAGE_MAX)};
    imdbw_msg m;
    memset(&m, 0, sizeof m);
    m.type = IMDBW_WARNING;
    m.texts = &t;
    m.ntexts = 1;
    put_msg(b, &m, NULL, index);
}

static uint8_t ready_state(const conn *c)
{
    if (!c->ses_open || !c->ses.txn.open) return IMDBW_IDLE;
    return c->ses.txn.doomed || c->ses.txn.err_abort ? IMDBW_DOOMED : IMDBW_IN_TXN; /* N2a slice 1: an aborted block too */
}

/* a statement's result: COLUMNS and its ROWS when it returns rows, then DONE; or an ERROR where a frame could not be
 * made (the rows before it are not the statement's answer, §4). false when it ended in an ERROR */
static bool put_result(imdbs *s, conn *c, imdbw_buf *b, const imdb_result *r, uint32_t index, const char *warn)
{
    imdb_err e = {0};
    if (r->has_rows && r->ncols) {
        imdbw_msg cols;
        memset(&cols, 0, sizeof cols);
        if (imdbw_columns_of(r, &cols, &e)) {
            put_error(b, (uint32_t)-e.code, e.cond, index, e.msg);
            return false;
        }
        size_t at = b->len; /* 2b-2a: where this statement's frames not yet handed over begin in b */
        bool wrote = r->has_count || r->has_commit; /* a write's RETURNING: its rows are in the log or its transaction */
        bool ok = put_msg(b, &cols, NULL, index);
        for (uint64_t next = 0; ok && next < r->nrows;) {
            if (imdbw_rows_of(r, &cols, &next, ROWS_TARGET, c->pgv ? PGO_TZ : 0, b, &e)) {
                put_error(b, (uint32_t)-e.code, e.cond, index, e.msg);
                ok = false;
            } else if (b->len >= FLUSH_AT) {
                if (!rows_flush(s, c, b, at, wrote, false, &e)) {
                    put_error(b, (uint32_t)-e.code, e.cond, index, e.msg);
                    ok = false;
                }
                at = 0;
                if (c->gone) ok = false; /* its client gone: no further row is encoded, no one would read it */
            }
        }
        imdbw_msg_free(&cols);
        if (!ok) {
            rsp_end(s, c);
            return false;
        }
    }
    imdbw_msg d;
    if (c->pgv && r->nnotes) put_notices(b, r); /* s97 (D40 #27): before its CommandComplete, as PostgreSQL's */
    if (warn) put_warning(b, warn, index);
    imdbw_done_of(r, &d);
    char tag[64]; /* N2a slice 1: a v3 connection's DONE carries PostgreSQL's CommandComplete tag (its verb: never its words) */
    if (c->pgv) {
        pgfe_tag(r->verb, d.count, tag, sizeof tag);
        d.status = (imdbw_text){(const uint8_t *)tag, (uint32_t)strlen(tag)};
    }
    bool done = put_msg(b, &d, NULL, index);
    if (c->rsp) { /* 2b-2a: its DONE after its spooled frames, then the spool ends with the statement */
        flush(s, c, b);
        rsp_end(s, c);
    }
    return done;
}

static bool put_status(imdbw_buf *b, const char *status, uint32_t index)
{
    imdbw_msg d;
    memset(&d, 0, sizeof d);
    d.type = IMDBW_DONE;
    d.status = (imdbw_text){(const uint8_t *)status, (uint32_t)strlen(status)};
    return put_msg(b, &d, NULL, index);
}

/* after each statement: a changed role's logins published before its reply leaves; a failed handle noted */
static void after_statement(imdbs *s)
{
    logins_publish(s, false);
    if (s->db->failed && !s->failed) {
        pthread_mutex_lock(&s->mu);
        s->failed = true;
        pthread_cond_broadcast(&s->cv);
        pthread_mutex_unlock(&s->mu);
    }
}

static const char k_failed[] = "the database handle failed (a failed sync): the server stops; reopen to recover";

/* a request's next set of values (EXECUTE) or a statement's (QUERY) as the engine's parameters */
static int params_of(imdb_rd *rd, uint32_t n, imdb_value *pv, imdb_err *e)
{
    for (uint32_t k = 0; k < n; k++) {
        imdbw_value w;
        if (!imdbw_span_next(rd, &w)) return imdb_fail(e, IMDB_ERR_STATE, "a request's values ended early");
        if (imdbw_param_of(&w, &pv[k], e)) return e->code;
    }
    return IMDB_OK;
}

/* ---- N1d: COPY's spools (docs/n1-design.md §8d) ---- */
/* under mu: a COPY FROM's spool closed, its bytes no longer held (by its owner: §8d's rule in conn's fields) */
static void cin_drop(imdbs *s, conn *c)
{
    if (!c->sp_in) return;
    imdbsp_close(c->sp_in);
    c->sp_in = NULL;
    spool_move(s, c, -(int64_t)c->in_len, 0);
}

/* PGCOPY: a v3 session in an aborted block (PostgreSQL's: a COPY there refused 25P02 at once, no CopyInResponse, no
 * data asked for; its run refuses it) */
static bool pg_aborted(const conn *c) { return c->pg && c->ses.txn.open && c->ses.txn.err_abort; }

/* PGCOPY: a request's v3 message type (what PostgreSQL's copy-in names in its refusal) */
static char pg_letter(uint8_t type)
{
    switch (type) {
    case IMDBW_QUERY: return 'Q';
    case PGI_PARSE: return 'P';
    case PGI_BIND: return 'B';
    case PGI_DESCRIBE: return 'D';
    case PGI_EXECUTE: return 'E';
    case PGI_SYNC: return 'S';
    case PGI_CLOSE: return 'C';
    case PGI_FLUSH: return 'H';
    case IMDBW_TERMINATE: return 'X';
    default: return '?';
    }
}

/* PGCOPY: PostgreSQL 14's answer to a message of another kind inside a COPY's data: its ERROR, the FATAL, then the close */
static void pg_sync_lost(imdbw_buf *t, char type)
{
    char m[96];
    snprintf(m, sizeof m, "unexpected message type 0x%02X during COPY from stdin", (unsigned)(uint8_t)type);
    pgfe_put_error(t, false, "08P01", m);
    pgfe_put_error(t, true, "08P01", "terminating connection because protocol synchronization was lost");
}

/* PGCOPY, under mu, the engine thread at a v3 COPY's start: PostgreSQL's copy-in reads every message after the COPY's in
 * order, so the requests queued behind r (each sent before the COPY's data) are read as sent inside it: a Sync or a Flush
 * ignored (libpq's PQexecParams sends a Sync behind its Execute; its PQputCopyEnd another), any other the connection's
 * end. Returns 0, or the v3 type of the first of another kind (the session's end, RQ_CLOSE, left alone) */
static char cin_pg_behind(conn *c, rq *r)
{
    rq *prev = r;
    for (rq *q = r->next; q;) {
        rq *nx = q->next;
        if (q->type == PGI_SYNC || q->type == PGI_FLUSH) {
            prev->next = nx;
            if (c->rt == q) c->rt = prev;
            c->nq--;
            qb_move(c, -(int64_t)q->len);
            rq_free(q);
        } else if (q->type != RQ_CLOSE) {
            return pg_letter(q->type);
        } else {
            prev = q;
        }
        q = nx;
    }
    return 0;
}

/* N1d: a COPY ... FROM STDIN at statement i of r: its data asked for (COPY_IN in b, true: the request pauses here, the
 * caller flushes b and returns) unless it was asked already (its data ended, or the COPY was refused while it arrived:
 * *cerr). PGCOPY: a v3 connection's requests queued behind it, as PostgreSQL's copy-in reads them (cin_pg_behind); one of
 * another kind: the CopyInResponse, PostgreSQL's ERROR and FATAL, the session gone */
/* integ I2 (pgcopy's copycols): a v3 COPY's column count for its CopyInResponse (dir 1) or CopyOutResponse (dir 2), as a
 * PGO_COPY frame ahead of its COPY_IN or its first COPY_OUT (a COPY TO's ring is queued after the run's frames). A statement
 * whose first word is not COPY is not parsed again; a failure, or another direction, leaves the count unsent (0 listed) */
static void pg_copy_cols(conn *c, const char *sql, size_t slen, int want, imdbw_buf *b)
{
    size_t k = 0;
    while (k < slen && (sql[k] == ' ' || sql[k] == '\t' || sql[k] == '\r' || sql[k] == '\n')) k++;
    if (slen - k < 5 || strncasecmp(sql + k, "copy", 4) || !(sql[k + 4] == ' ' || sql[k + 4] == '\t' || sql[k + 4] == '\r' ||
                                                            sql[k + 4] == '\n' || sql[k + 4] == '('))
        return;
    int dir = 0;
    uint16_t n = 0;
    if (imdb_copy_shape(&c->ses, sql, slen, &dir, &n) || dir != want) return;
    uint8_t fb[2] = {(uint8_t)(n >> 8), (uint8_t)n};
    pgfe_put_frame(b, PGO_COPY, fb, 2);
}

static bool cin_ask(imdbs *s, conn *c, rq *r, uint32_t i, const char *sql, size_t slen, imdbw_buf *b, int32_t *cerr)
{
    *cerr = 0;
    if (s->spool_dfd < 0) return false;
    pthread_mutex_lock(&s->mu);
    bool fresh = c->cin == CIN_NONE;
    char bad = 0;
    if (fresh) {
        c->cin = CIN_OPEN, c->cin_end = false, c->cin_err = 0, c->cin_msg[0] = 0;
        c->in_len = c->in_rd = 0, c->cin_last = imdb_mono_ns();
        c->cin_rq = r, c->cin_i = i;
        if (c->pg) bad = cin_pg_behind(c, r);
    } else if (c->cin != CIN_OPEN) {
        c->cin_err = IMDB_ERR_STATE; /* (never: a new COPY reaches the engine only after the last one's end) */
        snprintf(c->cin_msg, sizeof c->cin_msg, "a COPY while another's data is still read");
    }
    *cerr = c->cin_err;
    pthread_mutex_unlock(&s->mu);
    if (!fresh) return false;
    /* its data arriving is a statement under way, as PostgreSQL's COPY is: its transaction never idle
     * (idle_in_transaction_timeout), its age still counted (transaction_timeout) */
    if (c->ses.txn.open && !bad) c->ses.txn.busy = true;
    if (c->pg) pg_copy_cols(c, sql, slen, 1, b); /* integ I2: its CopyInResponse's columns */
    imdbw_msg ci;
    memset(&ci, 0, sizeof ci);
    ci.type = IMDBW_COPY_IN;
    put_msg(b, &ci, NULL, i);
    if (bad) {
        imdbw_buf t;
        imdbw_buf_init(&t);
        pg_sync_lost(&t, bad);
        if (t.err) b->err = true;
        else pgfe_put_frame(b, PGO_RAW, t.p, t.len);
        imdbw_buf_free(&t);
        flush(s, c, b); /* before gone: a gone connection's frames are dropped */
        atomic_store(&c->pgsync, true); /* (first: its thread reads gone, then it) */
        c->gone = true;
        wake(c->wake[1]);
    }
    return true;
}

/* N1d: after a COPY ... FROM STDIN ran (or was refused): its spool freed; a client still sending, the rest dropped to its
 * end. PGCOPY: a v3 client's later COPY messages are dropped as outside a COPY (PostgreSQL's rule: none need follow the
 * ERROR, so no end is waited for) */
static void cin_after(imdbs *s, conn *c)
{
    c->cin_run = false;
    pthread_mutex_lock(&s->mu);
    c->cin_rq = NULL;
    if (c->cin_end) {
        cin_drop(s, c);
        c->cin = CIN_NONE;
    } else {
        c->cin = c->pg ? CIN_NONE : CIN_DISCARD; /* (its spool was its thread's, closed when it set the refusal) */
    }
    pthread_mutex_unlock(&s->mu);
}

/* under mu: a COPY TO's ring closed and freed, its unsent bytes no longer held */
static void ring_free(imdbs *s, conn *c, cring *g)
{
    for (cring **pp = &c->rings; *pp; pp = &(*pp)->next)
        if (*pp == g) {
            *pp = g->next;
            break;
        }
    spool_move(s, c, -(int64_t)ring_extent(g), g->raw ? -(int64_t)(g->w - g->r) : 0);
    imdbsp_close(g->sp);
    imdbw_free(g);
}

/* the session's COPY reader (the engine thread): the spool its connection's thread filled, whole before the statement
 * ran, so it never waits on the network; -1 for a COPY that is not ours to read (the server sends COPY_IN first) */
static long copy_rd(void *arg, char *buf, size_t cap)
{
    conn *c = arg;
    if (!c->cin_run) return -1;
    if (!c->sp_in || c->in_rd >= c->in_len) return 0; /* (no COPY_DATA at all: no spool was made) */
    size_t n = cap < c->in_len - c->in_rd ? cap : (size_t)(c->in_len - c->in_rd);
    ssize_t k = imdbsp_read(c->sp_in, c->in_rd, buf, n);
    if (k <= 0) return -1;
    c->in_rd += (uint64_t)k;
    return (long)k;
}

static void out_fail(conn *c, int32_t code, const char *msg)
{
    if (c->out_err) return;
    c->out_err = code;
    snprintf(c->out_msg, sizeof c->out_msg, "%s", msg);
}

static _Atomic uint32_t g_copy_hold_ms; /* tests: copy_wr sleeps this long before each write of a statement but its first */
static _Atomic uint32_t g_wake_hold_ms; /* tests: a connection's thread sleeps this long after a wake, then polls again */
void imdbs_test_wake_hold(uint32_t ms) { atomic_store_explicit(&g_wake_hold_ms, ms, memory_order_relaxed); }
/* tests: once, the thread of the connection whose id is g_frame_hold_conn holds as it takes a frame, until released (at
 * most 10 s), its id in g_frame_held meanwhile: the KILL race mid-read made deterministic, by the victim's thread alone */
static _Atomic uint64_t g_frame_hold_conn, g_frame_held;
static _Atomic bool g_frame_release;
void imdbs_test_frame_hold(uint64_t id)
{
    atomic_store(&g_frame_held, 0);
    atomic_store(&g_frame_release, id == 0);
    atomic_store(&g_frame_hold_conn, id);
}
uint64_t imdbs_test_frame_held(void) { return atomic_load(&g_frame_held); }
void imdbs_test_frame_release(void) { atomic_store(&g_frame_release, true); }
void imdbs_test_copy_hold(uint32_t ms) { atomic_store_explicit(&g_copy_hold_ms, ms, memory_order_relaxed); }

/* 2b-2b, tests: a pause at each point where a client may already know what the server is about to record (after a
 * verdict's write, around a READY's flush, after a push), so state recorded after its announcement fails every time,
 * not under load alone (t_server's state_order; IMDB_SRV_HOLD_US runs a group with it) */
static _Atomic uint32_t g_reply_hold_us;
void imdbs_test_reply_hold(uint32_t us) { atomic_store_explicit(&g_reply_hold_us, us, memory_order_relaxed); }
static void test_hold(void)
{
    uint32_t us = atomic_load_explicit(&g_reply_hold_us, memory_order_relaxed);
    if (us) usleep(us);
}
static _Atomic uint32_t g_count_hold_us; /* tests: between a request's count and its READY's flush alone */
void imdbs_test_count_hold(uint32_t us) { atomic_store_explicit(&g_count_hold_us, us, memory_order_relaxed); }

/* 2b-2b, the engine thread: a role's COPY TO through a result's path, never a ring: its bytes made COPY_OUT frames in the
 * request's buffer, each FLUSH_AT chunk to memory while its connection's, its role's and the server's room hold it, else
 * to a result's spool (rows_flush), so a role's slow reader never makes the engine wait (a ring's wait held every session
 * for up to --copy-wait). An export past the room and the spools (--copy-spool, its role's --role-copy-spool) fails by
 * name, read or not (the server encodes faster than a client reads): a role exports in parts */
static int copy_res(imdbs *s, conn *c, const char *p, size_t n, bool first)
{
    imdbw_buf *b = c->run_b;
    if (!b) { /* (never: a statement runs with its request's buffer) */
        out_fail(c, IMDB_ERR_STATE, "a COPY TO outside a request");
        return -1;
    }
    if (s->spool_dfd < 0) { /* as a ring's: a role's export may need a spool, so it has one or none runs */
        out_fail(c, IMDB_ERR_STATE, "COPY through the server needs a spool directory (--spool-dir, or --server-dir's spool/)");
        return -1;
    }
    uint32_t hold = atomic_load_explicit(&g_copy_hold_ms, memory_order_relaxed);
    if (hold && !first) usleep(hold * 1000u); /* (tests: a statement whose output comes slowly) */
    while (n) {
        if (c->gone) { /* its client gone: no further frame is made, no one would read it */
            out_fail(c, IMDB_ERR_CANCELLED, "statement cancelled");
            return -1;
        }
        size_t k = n < COPY_FRAME ? n : COPY_FRAME, at0 = b->len;
        imdbw_msg m;
        memset(&m, 0, sizeof m);
        m.type = IMDBW_COPY_OUT;
        m.data = (const uint8_t *)p, m.dlen = (uint32_t)k;
        imdbw_msg_put(b, &m, NULL);
        if (b->err) {
            bool nomem = b->nomem;
            b->len = at0, b->err = b->nomem = false;
            out_fail(c, nomem ? IMDB_ERR_NOMEM : IMDB_ERR_STATE, nomem ? "out of memory encoding a reply"
                                                                       : "a reply the server could not encode");
            return -1;
        }
        p += k, n -= k;
        if (b->len >= FLUSH_AT) {
            imdb_err e = {0};
            if (!rows_flush(s, c, b, c->out_at, false, true, &e)) { /* its unsent frames dropped: the ERROR follows */
                out_fail(c, e.code, e.msg);
                return -1;
            }
            c->out_at = 0;
        }
    }
    return 0;
}

/* the session's COPY writer (the engine thread): a COPY TO's output into its ring, never waiting while the ring has
 * room; when its client reads slower than it fills, waiting for room (others then wait too), at most copy_wait_ms in all
 * for the statement before it fails with LIMIT; its client gone, the stop or a CANCEL end the wait at once */
static int copy_wr(void *arg, const char *p, size_t n)
{
    conn *c = arg;
    imdbs *s = c->s;
    imdb_err e = {0};
    uint64_t size = s->o.copy_ring ? s->o.copy_ring : (256ull << 20);
    uint64_t bound = s->o.copy_spool ? s->o.copy_spool : (4ull << 30);
    uint64_t wait_ns = (uint64_t)(s->o.copy_wait_ms ? s->o.copy_wait_ms : 60000) * 1000000u;
    bool first = !c->out_mode;
    if (first) { /* decided once a statement (a connection's super moves only between statements): a superuser's ring, a
                  * role's result path (2b-2b) */
        c->out_mode = c->super || !c->tal ? 1 : 2;
        if (c->out_mode == 2) {
            c->out_at = c->run_b ? c->run_b->len : 0; /* this statement's frames begin here: a refusal drops them alone */
            pthread_mutex_lock(&s->mu);
            s->n.copy_out_res++;
            pthread_mutex_unlock(&s->mu);
        }
    }
    if (c->out_mode == 2) return copy_res(s, c, p, n, first);
    if (!c->ring) { /* its first bytes: the request's replies before it are handed over, then the ring's place */
        rsp_end(s, c); /* 2b-2a: (never: a result's spool ends with its statement) */
        if (s->spool_dfd < 0) {
            out_fail(c, IMDB_ERR_STATE, "COPY through the server needs a spool directory (--spool-dir, or --server-dir's spool/)");
            return -1;
        }
        cring *g = imdbw_alloc(1, sizeof *g);
        outbuf *mk = g ? imdbw_alloc(1, sizeof *mk) : NULL;
        if (!mk || imdbsp_open(s->spool_dfd, &g->sp, &e)) {
            out_fail(c, mk ? e.code : IMDB_ERR_NOMEM, mk ? e.msg : "out of memory for a COPY's ring");
            imdbw_free(mk);
            imdbw_free(g);
            return -1;
        }
        g->size = size;
        mk->ring = g;
        flush(s, c, c->run_b);
        pthread_mutex_lock(&s->mu);
        g->next = c->rings;
        c->rings = g;
        files_note(s, c);
        if (c->gone) {
            imdbw_free(mk); /* no reply reaches it: the ring is freed at its thread's end */
        } else {
            hold_mark(s, c, mk); /* group commit */
            if (c->ot) c->ot->next = mk;
            else c->oh = mk;
            c->ot = mk;
        }
        s->n.copy_out++;
        pthread_mutex_unlock(&s->mu);
        c->ring = g;
    }
    uint32_t hold = atomic_load_explicit(&g_copy_hold_ms, memory_order_relaxed);
    if (hold && !first) usleep(hold * 1000u); /* (tests: a statement whose output comes slowly) */
    cring *g = c->ring;
    uint64_t *waited = &c->out_waited; /* the statement's, across its writes: copy_wait_ms bounds the sum */
    /* 2b-3: the spool disk below --disk-headroom: the ring grows to its floor and no further, then streams at its
     * reader's pace (a superuser's export runs on a filling disk: it is how data leaves one) */
    bool dlow = s->o.disk_headroom && disk_low(s, IMDBSP_FREE_SPOOL, n);
    while (n) {
        pthread_mutex_lock(&s->mu);
        uint64_t room = 0;
        for (;;) {
            if (c->gone || s->stopping || atomic_load_explicit(&c->ses.cancel, memory_order_relaxed)) {
                bool stop = s->stopping;
                pthread_mutex_unlock(&s->mu);
                out_fail(c, IMDB_ERR_CANCELLED, stop ? "the server stops: statement cancelled" : "statement cancelled");
                return -1;
            }
            uint64_t mine = g->w - g->r;
            room = g->size - mine;
            if (g->w < g->size) { /* 2b-2a: its file still grows, charged as it grows: the server's spool bound stops the
                                   * growth, and it wraps at the size it has: its reader's pace, never another's spools
                                   * freed (2b-3: a ring is a superuser's or a tally-less connection's alone, out_mode 1,
                                   * so no role's share binds here: a role's COPY TO is a result's, copy_res) */
                uint64_t sroom = bound > s->spool_held ? bound - s->spool_held : 0, grow = sroom;
                uint64_t floor = g->size < RING_FLOOR ? g->size : RING_FLOOR;
                if (dlow && grow > (g->w < floor ? floor - g->w : 0)) grow = g->w < floor ? floor - g->w : 0;
                if (g->w + grow < floor && grow < n) { /* a ring too small to stream through (an export that fits
                                                    * whole passes): a byte at a time, the engine waiting */
                    room = 0, mine = 0;
                } else if (!grow) {
                    g->size = g->w; /* [r, w) never wrapped: each byte stays where it is under the smaller size */
                    room = g->size - mine;
                } else if (room > grow) {
                    room = grow;
                }
            }
            if (room) break;
            if (!mine) { /* its ring empty, or kept under its floor, by the spools' bounds: others' bytes, no pace of its
                          * reader's, so no wait */
                s->n.copy_limits++;
                pthread_mutex_unlock(&s->mu);
                out_fail(c, IMDB_ERR_LIMIT, "COPY TO: the server's spools are full (every spool's bytes held at once: "
                                            "--copy-spool)");
                return -1;
            }
            if (*waited >= wait_ns) {
                s->n.copy_limits++;
                pthread_mutex_unlock(&s->mu);
                char msg[200];
                snprintf(msg, sizeof msg, "COPY TO: its client read the data too slowly (the server waited %u ms in all for "
                                          "room: --copy-ring, --copy-wait)", (unsigned)(wait_ns / 1000000u));
                out_fail(c, IMDB_ERR_LIMIT, msg);
                return -1;
            }
            if (imdb_group_pending(s->db) && !s->db->failed) { /* group commit: a ring held behind a pending group is one
                                                                * its client cannot drain: the group durable before any
                                                                * wait for room (the advisor's 12:46 review) */
                pthread_mutex_unlock(&s->mu);
                imdb_err eg = {0};
                bool bad = imdb_group_sync(s->db, &eg) != IMDB_OK;
                pthread_mutex_lock(&s->mu);
                if (bad) {
                    group_fail(s);
                    pthread_mutex_unlock(&s->mu);
                    out_fail(c, eg.code, eg.msg);
                    return -1;
                }
                continue;
            }
            s->n.copy_waits++;
            uint64_t t0 = imdb_mono_ns(), step = wait_ns - *waited < 100000000u ? wait_ns - *waited : 100000000u;
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_nsec += (long)step;
            ts.tv_sec += ts.tv_nsec / 1000000000L;
            ts.tv_nsec %= 1000000000L;
            pthread_cond_timedwait(&s->cv, &s->mu, &ts);
            *waited += imdb_mono_ns() - t0;
        }
        uint64_t off = g->w % g->size;
        size_t k = n;
        if (k > room) k = (size_t)room;
        if (k > g->size - off) k = (size_t)(g->size - off);
        pthread_mutex_unlock(&s->mu);
        if (imdbsp_write(g->sp, off, p, k, &e)) { /* [w, w + k) is the engine's alone: the reader takes [r, w) */
            out_fail(c, e.code, e.msg);
            return -1;
        }
        pthread_mutex_lock(&s->mu);
        uint64_t ext = ring_extent(g);
        g->w += k;
        spool_move(s, c, (int64_t)(ring_extent(g) - ext), 0); /* (the growth alone: a byte over an old one charged once) */
        pthread_mutex_unlock(&s->mu);
        wake(c->wake[1]);
        p += k, n -= k;
    }
    return 0;
}

/* the engine thread, at a statement's end: its COPY TO ring has all its bytes (its connection's thread sends the rest,
 * then the replies after it) */
static void ring_end(imdbs *s, conn *c)
{
    if (!c->ring) return;
    pthread_mutex_lock(&s->mu);
    c->ring->done = true;
    pthread_mutex_unlock(&s->mu);
    c->ring = NULL;
    wake(c->wake[1]);
}

/* the engine thread: r's statements from r->at on; true when the request ended (its READY sent), false when it pauses
 * at a statement's boundary and runs on later */

/* ---- N2a slice 2: the extended query protocol on the engine thread (pg-slice2.md) ----
 * A v3 connection's statements (its names; each Parse a fresh engine name "$pg<k>" a SQL text cannot spell, so a PREPARE
 * through a Query never meets one; a kind a prepared statement takes prepared, one that runs as written kept as its text)
 * and portals (a statement's, its values bound: dropped at their Close, their replacement, their statement's replacement
 * or Close, or the end of the transaction a Sync ends); after an error every extended message to the next Sync skipped,
 * PostgreSQL's rule, in the requests' order. The bodies are decoded by pgfe.c's strict decoders (fuzz_pgfe's) */
#define PGX_STMTS IMDB_MAX_PREPARED
#define PGX_PORTALS 64u
#define PGX_BYTES (16u << 20) /* a connection's portals' bytes together (their values' texts and bytes) */
/* P1 (D40 #6): a suspended portal whose held rows would pass PGX_BYTES or the server's reply budget is held in a spool
 * file of its own (pgsp) where the server has a spool directory: within the spools' bound and a role's share (--copy-spool,
 * --role-copy-spool: pgsp_write) and the spool disk's headroom, at most PGX_SPOOLS of a connection's portals at once (a
 * descriptor each: imdbs_fds_needed); its rows written PGX_SPOOL_CHUNK bytes at a time, each charged first */
#define PGX_SPOOLS 4u
#define PGX_SPOOL_CHUNK (256u << 10)
typedef struct pgstmt {
    char v3[64], eng[16];
    int klass;                /* IMDB_STMT_PREPARABLE, or _PLAIN or _SHOW (slice 3a): its text run as written at an Execute */
    char *text;               /* _PLAIN's and _SHOW's */
    uint32_t tlen;
    uint8_t *dtype, *dwidth;  /* Parse's declared types (a Bind's fallback where a describe is refused) */
    uint32_t *doid;           /* slice 2b: Parse's declared OIDs (a binary value's form) */
    bool orphan;              /* slice 2b: Closed or replaced while portals hold it: nameless, kept until its last portal goes */
    bool txexit;              /* COMMIT, ROLLBACK or ROLLBACK TO: what an aborted block takes (PostgreSQL's) */
    bool copyin;              /* PGCOPY: a COPY ... FROM STDIN (kept as text, _PLAIN): an Execute asks for its data first */
    bool has_sig;             /* s101: its result's shape as a Describe sent it (pg_shape), and db->last_ddl then: an Execute
                               * after DDL checks it (PostgreSQL's cached plan, 0A000) */
    uint64_t sig, sig_ddl;
    uint16_t ndecl;
} pgstmt;
typedef struct pgport {
    char name[64];
    int stmt;                 /* its statement's slot (dropped with it) */
    imdb_value *v;
    uint16_t nv;
    uint8_t *bytes;           /* the values' texts and bytes (every pointer in v into it) */
    size_t nbytes;
    uint16_t nrf;             /* slice 2b: its result formats as Bind gave them (none, one, or one a column) */
    uint8_t rfmt[IMDBW_VALUES_MAX];
    imdb_result *res;         /* slice 2b: a suspended portal's result between its Executes (the engine thread's block) */
    uint64_t sent;            /* its rows sent */
    size_t rbytes;            /* its result's bytes, charged as the values' are */
    bool ended;               /* run to its end: an Execute again is SELECT 0 (rows) or 55000 (PostgreSQL's) */
    uint64_t txid;            /* its transaction (a block's BEGIN time, 0 outside one): another, and it is gone (34000) */
    bool rows;                /* (ended) it returned rows */
    char verb[24];            /* (its result's) for the tag of each Execute */
    struct pgsp *sp;          /* P1: its held rows in a spool file of its own (res NULL then): the engine thread's */
    uint64_t spser;           /* P2 (D40 #5): the innermost savepoint's serial at its Bind (PostgreSQL's createSubid), raised to the
                               * one current at the Execute that computes and holds its rows (the coordinator's Q1, option 2:
                               * they may hold that savepoint's writes, never delivered after it is rolled back): a ROLLBACK TO
                               * a savepoint whose serial is at most this closes it (pgx_sp_after) */
} pgport;
/* P1 (D40 #6): a portal's held rows in a spool file (spool.c's: nameless, in the spool directory), from the row its first
 * Execute stopped at: each row its own ROWS frame, a PGO_TZ frame before it where the result may hold TIMESTAMPTZs, as
 * imdbw_rows_of encodes a whole fetch's (each value's offset its run's, conv.h), so a part sends the bytes a whole fetch
 * would; read in order at each Execute by the engine thread and handed over as pg_rows_part's are (never parked in the
 * reply queue) */
typedef struct pgsp {
    imdbsp *sp;
    uint64_t w;      /* its bytes written */
    uint64_t held;   /* its bytes charged to the spools (spool_move: imdbs.spool_held, its connection's, its role's), w and a
                      * failed write's: given back by pgsp_free */
    uint64_t off;    /* the next unsent row's frames */
    uint64_t nrows;  /* the result's rows (the portal's sent counts them from its first) */
    size_t mem;      /* its COLUMNS frame's bytes, charged as a held result's are (pgx.bytes, imdbs.portal_bytes) */
    bool wrote;      /* a write's rows (has_count or has_commit): each part's chunks never refused (rows_flush's rule) */
    char verb[24];
    imdbw_buf cols;  /* the result's COLUMNS frame, put before each part's rows (pg_rows_part's) */
    imdbw_msg done;  /* its DONE (imdbw_done_of's; the status and the count each last part's) */
} pgsp;
typedef struct pgx {
    pgstmt st[PGX_STMTS];
    uint16_t nst;
    uint32_t next;
    pgport po[PGX_PORTALS];
    uint16_t npo;
    imdbs *s;     /* its server (the portals' bytes charged to it) */
    struct conn *c; /* its connection (an orphan's engine statement deallocated in its session) */
    size_t bytes;
    bool err;
    char code[6]; /* the message's SQLSTATE where the front end itself refuses (PostgreSQL's: 26000, 34000, 42P05, 42P03, 08P01) */
} pgx;

/* P1: a portal's spool file closed (gone: it has no name) and its charges given back; locked: its caller holds the server's
 * mu (the engine's stop), else taken here (an ERRORCHECK mutex taken twice refuses, and the unlock after it would release
 * the caller's) */
static void pgsp_free(pgx *x, pgport *p, bool locked)
{
    pgsp *g = p->sp;
    if (!g) return;
    p->sp = NULL;
    imdbsp_close(g->sp);
    if (!locked) pthread_mutex_lock(&x->s->mu);
    spool_move(x->s, x->c, -(int64_t)g->held, 0);
    x->s->portal_bytes -= g->mem;
    if (!locked) pthread_mutex_unlock(&x->s->mu);
    x->bytes -= g->mem;
    imdbw_buf_free(&g->cols);
    imdbw_free(g);
}

/* slice 2b: a portal's held result freed and its charge given back: on the engine thread alone (an engine block) */
static void pgport_res_free(pgx *x, pgport *p)
{
    pgsp_free(x, p, false); /* P1: a spooled one's file */
    if (!p->res) return;
    imdb_result_free(p->res);
    imdbw_free(p->res); /* (the struct the wire's; its cells the engine's, freed above) */
    p->res = NULL;
    if (p->rbytes) {
        pthread_mutex_lock(&x->s->mu);
        x->s->portal_bytes -= p->rbytes;
        pthread_mutex_unlock(&x->s->mu);
        x->bytes -= p->rbytes;
        p->rbytes = 0;
    }
}

/* P1: the same where the caller holds the server's mu (the engine's stop: pgx_hold_free_locked) */
static void pgport_res_free_locked(pgx *x, pgport *p)
{
    pgsp_free(x, p, true);
    if (!p->res) return;
    imdb_result_free(p->res);
    imdbw_free(p->res);
    p->res = NULL;
    x->s->portal_bytes -= p->rbytes;
    x->bytes -= p->rbytes;
    p->rbytes = 0;
}

static void pgport_free(pgx *x, pgport *p)
{
    pgsp_free(x, p, false); /* P1: (a connection's end: freed by the engine thread before it, pgx_hold_free) */
    if (p->nbytes) { /* the charge given back (taken at its Bind) */
        pthread_mutex_lock(&x->s->mu);
        x->s->portal_bytes -= p->nbytes;
        pthread_mutex_unlock(&x->s->mu);
    }
    x->bytes -= p->nbytes;
    imdbw_free(p->v);
    imdbw_free(p->bytes);
    memset(p, 0, sizeof *p);
}

static void pgstmt_free(pgstmt *t)
{
    imdbw_free(t->text);
    imdbw_free(t->doid);
    imdbw_free(t->dtype);
    imdbw_free(t->dwidth);
    memset(t, 0, sizeof *t);
}

static void pgx_free(pgx *x)
{
    if (!x) return;
    for (uint16_t i = 0; i < x->npo; i++) pgport_free(x, &x->po[i]);
    for (uint16_t i = 0; i < x->nst; i++) pgstmt_free(&x->st[i]);
    imdbw_free(x);
}

static int pgx_stmt(const pgx *x, const char *v3) /* its slot, or -1 */
{
    for (uint16_t i = 0; i < x->nst; i++)
        if (!x->st[i].orphan && !strcmp(x->st[i].v3, v3)) return i;
    return -1;
}
/* statement v3's slot, or -1; one a DEALLOCATE ALL dropped from the engine forgotten here too (its portals with it) */
static void pgx_stmt_drop(conn *c, pgx *x, int k);
static int pgx_stmt_live(conn *c, pgx *x, const char *v3)
{
    int k = pgx_stmt(x, v3);
    if (k >= 0 && x->st[k].klass == IMDB_STMT_PREPARABLE && !imdb_prepared_has(&c->ses, x->st[k].eng)) {
        pgx_stmt_drop(c, x, k);
        k = -1;
    }
    return k;
}
static int pgx_portal(const pgx *x, const char *name)
{
    for (uint16_t i = 0; i < x->npo; i++)
        if (!strcmp(x->po[i].name, name)) return i;
    return -1;
}
static bool pgx_stmt_held(const pgx *x, int k) /* a portal holds statement k */
{
    for (uint16_t q = 0; q < x->npo; q++)
        if (x->po[q].stmt == k) return true;
    return false;
}
static void pgx_stmt_release(conn *c, pgx *x, int k);
static void pgx_portal_drop(pgx *x, int k)
{
    int st = x->po[k].stmt;
    pgport_res_free(x, &x->po[k]);
    pgport_free(x, &x->po[k]);
    x->po[k] = x->po[--x->npo];
    memset(&x->po[x->npo], 0, sizeof x->po[x->npo]);
    if (st >= 0 && st < (int)x->nst && x->st[st].orphan && !pgx_stmt_held(x, st)) pgx_stmt_release(x->c, x, st); /* its last */
}
/* statement k gone (its Close, its replacement, a DEALLOCATE ALL): its portals live on, PostgreSQL 14's: while one holds it,
 * an orphan (its name free at once, its engine statement kept until the last goes), else released now */
static void pgx_stmt_drop(conn *c, pgx *x, int k)
{
    if (pgx_stmt_held(x, k)) {
        x->st[k].orphan = true;
        x->st[k].v3[0] = 0;
        return;
    }
    pgx_stmt_release(c, x, k);
}
/* its engine statement deallocated, its slot the last one's (whose portals follow it) */
static void pgx_stmt_release(conn *c, pgx *x, int k)
{
    if (x->st[k].klass == IMDB_STMT_PREPARABLE) {
        imdb_err e2 = {0};
        (void)imdb_deallocate(&c->ses, x->st[k].eng, &e2);
    }
    pgstmt_free(&x->st[k]);
    int last = (int)x->nst - 1;
    if (k != last) {
        x->st[k] = x->st[last];
        memset(&x->st[last], 0, sizeof x->st[last]);
        for (uint16_t q = 0; q < x->npo; q++)
            if (x->po[q].stmt == last) x->po[q].stmt = k;
    }
    x->nst--;
}

/* a refusal of the front end's own: PostgreSQL's SQLSTATE for it (the message's error otherwise by its engine code) */
static int pgx_code(pgx *x, const char *code, int rc)
{
    memcpy(x->code, code, sizeof x->code);
    return rc;
}

static void pg_raw(imdbw_buf *b, char type, const void *body, size_t n) /* one v3 message, passed through whole */
{
    imdbw_buf t;
    imdbw_buf_init(&t);
    pgfe_put_msg(&t, type, body, n);
    if (t.err) b->err = true;
    else pgfe_put_frame(b, PGO_RAW, t.p, t.len);
    imdbw_buf_free(&t);
}

/* statement k's answer as v3: ParameterDescription (when params) and RowDescription or NoData; a plain one has no $n and
 * no rows */
/* s101: a result's shape as RowDescription names it (its column count, each column's type OID and typmod; NoData none),
 * hashed: what a client that described a statement holds and decodes its rows by. A collision misses a refusal only */
static int pg_shape(const imdb_result *d, uint64_t *h, imdb_err *e)
{
    uint64_t v = 0x9e3779b97f4a7c15ull;
    if (d->has_rows && d->ncols) {
        imdbw_msg cols;
        if (imdbw_columns_of(d, &cols, e)) return e->code;
        v = (v ^ cols.ncols) * 0x100000001b3ull;
        for (uint16_t i = 0; i < cols.ncols; i++) {
            int16_t size;
            int32_t typmod;
            uint32_t oid = pgfe_oid(&cols.cols[i], &size, &typmod);
            v = (v ^ oid) * 0x100000001b3ull, v ^= v >> 29;
            v = (v ^ (uint32_t)typmod) * 0x100000001b3ull, v ^= v >> 29;
        }
        imdbw_msg_free(&cols);
    }
    *h = v;
    return IMDB_OK;
}

static int pg_describe(conn *c, pgx *x, pgstmt *t, const pgport *po, bool params, imdbw_buf *b, imdb_err *e)
{
    imdb_result d;
    imdb_result_init(&d);
    if (t->klass == IMDB_STMT_PREPARABLE && !imdb_prepared_has(&c->ses, t->eng)) /* a DEALLOCATE ALL since its Bind */
        return pgx_code(x, "26000", imdb_fail(e, IMDB_ERR_NOTFOUND, "this portal's prepared statement was deallocated"));
    imdb_param_desc pd[IMDB_MAX_PARAMS];
    uint16_t np = 0;
    if (t->klass == IMDB_STMT_PREPARABLE && imdb_describe(&c->ses, t->eng, &d, pd, &np, e)) return e->code;
    if (t->klass == IMDB_STMT_PREPARABLE) { /* s101: the shape the client is about to hold, and the catalog's commit then */
        if (pg_shape(&d, &t->sig, e)) {
            imdb_result_free(&d);
            return e->code;
        }
        t->has_sig = true, t->sig_ddl = c->ses.db->last_ddl;
    }
    if (t->klass == IMDB_STMT_SHOW && imdb_show_describe(&c->ses, t->text, t->tlen, &d, e)) return e->code; /* slice 3a */
    if (t->klass == IMDB_STMT_EXPLAIN && imdb_explain_describe(&d, e)) return e->code; /* s104 */
    imdbw_buf o;
    imdbw_buf_init(&o);
    if (params) {
        uint8_t pb[2 + 4 * IMDB_MAX_PARAMS];
        pb[0] = (uint8_t)(np >> 8), pb[1] = (uint8_t)np;
        for (uint16_t i = 0; i < np; i++) {
            /* slice 3b: a type the Parse declared answered as declared (PostgreSQL's; pgjdbc's setString declares VARCHAR, 1043,
             * and refuses a ParameterDescription naming another for it), the type the engine gave otherwise */
            uint32_t oid = i < t->ndecl && t->doid && t->doid[i] ? t->doid[i] : pgfe_param_oid(pd[i].type, pd[i].width);
            pb[2 + 4 * i] = (uint8_t)(oid >> 24), pb[3 + 4 * i] = (uint8_t)(oid >> 16), pb[4 + 4 * i] = (uint8_t)(oid >> 8);
            pb[5 + 4 * i] = (uint8_t)oid;
        }
        pgfe_put_msg(&o, 't', pb, 2 + 4 * (size_t)np);
    }
    int rc = IMDB_OK;
    if (d.has_rows && d.ncols) {
        imdbw_msg cols;
        if (imdbw_columns_of(&d, &cols, e)) rc = e->code;
        else /* a portal's: its formats; s101: each column's origin, the describe's (D40 #22) */
            pgfe_put_rowdesc_orig(&o, &cols, po ? po->nrf : 0, po ? po->rfmt : NULL, d.corel, d.catt), imdbw_msg_free(&cols);
    } else {
        pgfe_put_msg(&o, 'n', NULL, 0);
    }
    imdb_result_free(&d);
    if (!rc && o.err) rc = imdb_fail(e, IMDB_ERR_NOMEM, "out of memory");
    if (!rc) pgfe_put_frame(b, PGO_RAW, o.p, o.len);
    imdbw_buf_free(&o);
    return rc;
}

static uint64_t pg_txid(const conn *c); /* below */
static uint64_t pg_spser(const conn *c); /* P2: below */
static int pg_parse(conn *c, pgx *x, const uint8_t *body, uint32_t n, imdbw_buf *b, imdb_err *e)
{
    pgfe_parse p;
    if (pgfe_parse_get(body, n, &p, e)) return pgx_code(x, "08P01", e->code);
    int klass = 0;
    uint16_t nparam = 0;
    bool txexit = false;
    if (imdb_stmt_probe(p.query, p.qlen, &klass, &nparam, &txexit, e)) return e->code;
    if (c->ses.txn.open && c->ses.txn.err_abort && !txexit) /* PostgreSQL's: an aborted block parses only its end */
        return pgx_code(x, "25P02", imdb_fail(e, IMDB_ERR_STATE, "current transaction is aborted, commands ignored until end of transaction block"));
    bool copyin = klass == IMDB_STMT_ROWS && imdb_copy_in_stmt(p.query, p.qlen); /* PGCOPY: COPY ... FROM STDIN, as text */
    if (klass == IMDB_STMT_ROWS && !copyin)
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "VERIFY, COPY ... TO and EXECUTE through the extended query protocol: "
                                                  "a later slice (send it as a simple Query)");
    if (copyin) klass = IMDB_STMT_PLAIN; /* (its run asks for its data: pg_execute) */
    if ((klass == IMDB_STMT_PLAIN || klass == IMDB_STMT_SHOW || klass == IMDB_STMT_EXPLAIN) && nparam) /* s104: EXPLAIN too */
        return imdb_fail(e, IMDB_ERR_INVALID, "a statement of this kind takes no $n");
    if (klass == IMDB_STMT_SHOW) { /* slice 3a: a name imagedb has not refused at the Parse, PostgreSQL 14's (pqro) */
        imdb_result d;
        imdb_result_init(&d);
        int src = imdb_show_describe(&c->ses, p.query, p.qlen, &d, e);
        imdb_result_free(&d);
        if (src) return src;
    }
    int k = pgx_stmt_live(c, x, p.name);
    if (k >= 0 && p.name[0]) return pgx_code(x, "42P05", imdb_fail(e, IMDB_ERR_INVALID, "prepared statement \"%s\" already exists", p.name));
    if (x->nst >= PGX_STMTS && (k < 0 || pgx_stmt_held(x, k))) /* (a replaced statement a portal holds stays, an orphan: no slot freed) */
        return imdb_fail(e, IMDB_ERR_LIMIT, "a session prepares at most %u statements", PGX_STMTS);
    pgstmt t;
    memset(&t, 0, sizeof t);
    snprintf(t.v3, sizeof t.v3, "%s", p.name);
    snprintf(t.eng, sizeof t.eng, "$pg%u", x->next++); /* fresh at every Parse: a replaced statement's portals never meet the new */
    t.klass = klass;
    t.txexit = txexit;
    t.copyin = copyin;
    imdb_param_desc types[IMDB_MAX_PARAMS];
    memset(types, 0, sizeof types);
    for (uint16_t i = 0; i < p.ntypes; i++) pgfe_oid_type(p.oids[i], &types[i].type, &types[i].width);
    int rc = IMDB_OK;
    if (p.ntypes && (!(t.dtype = imdbw_alloc(p.ntypes, 1)) || !(t.dwidth = imdbw_alloc(p.ntypes, 1)) ||
                       !(t.doid = imdbw_alloc(p.ntypes, sizeof *t.doid))))
        rc = imdb_fail(e, IMDB_ERR_NOMEM, "out of memory");
    for (uint16_t i = 0; !rc && i < p.ntypes; i++) t.dtype[i] = types[i].type, t.dwidth[i] = types[i].width, t.doid[i] = p.oids[i];
    t.ndecl = p.ntypes;
    if (!rc && (klass == IMDB_STMT_PLAIN || klass == IMDB_STMT_SHOW || klass == IMDB_STMT_EXPLAIN)) { /* slice 3a: a SHOW's text run as
                                                                                                         * written too; s104: an EXPLAIN's */
        if (!(t.text = imdbw_alloc(p.qlen ? p.qlen : 1, 1))) rc = imdb_fail(e, IMDB_ERR_NOMEM, "out of memory");
        else memcpy(t.text, p.query, p.qlen), t.tlen = p.qlen;
    } else if (!rc) {
        rc = imdb_prepare_ex(&c->ses, t.eng, p.query, p.qlen, types, p.ntypes, e);
    }
    if (rc) {
        pgstmt_free(&t);
        return rc;
    }
    if (k >= 0) pgx_stmt_drop(c, x, k); /* the unnamed statement replaced, its portals with it */
    x->st[x->nst++] = t;
    pg_raw(b, '1', NULL, 0); /* ParseComplete */
    return IMDB_OK;
}

static int pg_bind(conn *c, pgx *x, const uint8_t *body, uint32_t n, imdbw_buf *b, imdb_err *e)
{
    pgfe_bind *bd = imdbw_alloc(1, sizeof *bd);
    if (!bd) return imdb_fail(e, IMDB_ERR_NOMEM, "out of memory");
    int rc = pgfe_bind_get(body, n, bd, e) ? pgx_code(x, "08P01", e->code) : IMDB_OK;
    int k = rc ? -1 : pgx_stmt_live(c, x, bd->stmt);
    if (!rc && k < 0) rc = pgx_code(x, "26000", imdb_fail(e, IMDB_ERR_NOTFOUND, "prepared statement \"%s\" does not exist", bd->stmt));
    if (!rc && c->ses.txn.open && c->ses.txn.err_abort && !x->st[k].txexit) /* PostgreSQL's: an aborted block binds only its end */
        rc = pgx_code(x, "25P02", imdb_fail(e, IMDB_ERR_STATE, "current transaction is aborted, commands ignored until end of transaction block"));
    const pgstmt *t = k >= 0 ? &x->st[k] : NULL;
    imdb_param_desc pd[IMDB_MAX_PARAMS];
    memset(pd, 0, sizeof pd);
    int dcols = t && t->klass == IMDB_STMT_PLAIN ? 0 : t && t->klass == IMDB_STMT_SHOW ? 1 : t && t->klass == IMDB_STMT_EXPLAIN ? 2 : -1; /* its
                                                                                                    * result's columns (-1: no describe) */
    uint16_t np = 0;
    if (!rc && t->klass == IMDB_STMT_PREPARABLE) { /* the $n's types now, as its run binds; a describe refused: Parse's, else TEXT */
        imdb_result d;
        imdb_err ed = {0};
        if (imdb_describe(&c->ses, t->eng, &d, pd, &np, &ed) == 0) {
            dcols = d.has_rows ? (int)d.ncols : 0;
            imdb_result_free(&d);
        } else {
            np = bd->nv; /* (its run checks the count) */
            for (uint16_t i = 0; i < np; i++) pd[i].type = i < t->ndecl ? t->dtype[i] : 0, pd[i].width = i < t->ndecl ? t->dwidth[i] : 0;
        }
    }
    if (!rc && bd->nv != np)
        rc = pgx_code(x, "08P01", imdb_fail(e, IMDB_ERR_INVALID, "bind message supplies %u parameters, but prepared statement \"%s\" requires %u",
                                            (unsigned)bd->nv, bd->stmt, (unsigned)np));
    /* slice 2b: the result formats, PostgreSQL's rule: none, one for every column, or one a column */
    if (!rc && bd->nrf > 1 && dcols < 0)
        rc = imdb_fail(e, IMDB_ERR_UNSUPPORTED, "a result format a column for a statement imagedb cannot describe (one format for all)");
    else if (!rc && bd->nrf > 1 && bd->nrf != (unsigned)dcols)
        rc = pgx_code(x, "08P01", imdb_fail(e, IMDB_ERR_INVALID, "bind message has %u result formats but query has %d columns",
                                            (unsigned)bd->nrf, dcols));
    pgport p;
    memset(&p, 0, sizeof p);
    size_t need = 2u * (size_t)n + 1;
    /* its values' bytes: within its connection's bound and, with every v3 connection's, the server's reply budget (charged
     * under mu before the allocation, given back by pgport_free whichever way the Bind ends) */
    if (!rc && x->bytes + need > PGX_BYTES)
        rc = imdb_fail(e, IMDB_ERR_LIMIT, "a connection's portals hold at most %u MiB of values: Close one", PGX_BYTES >> 20);
    if (!rc) {
        pthread_mutex_lock(&x->s->mu);
        bool room = x->s->portal_bytes + need <= reply_budget(x->s);
        if (room) x->s->portal_bytes += need;
        pthread_mutex_unlock(&x->s->mu);
        if (!room)
            rc = imdb_fail(e, IMDB_ERR_LIMIT, "the server's portals hold at most %llu MiB of values together: Close one",
                           (unsigned long long)(reply_budget(x->s) >> 20));
        else p.nbytes = need, x->bytes += need;
    }
    if (!rc) {
        snprintf(p.name, sizeof p.name, "%s", bd->portal);
        p.stmt = k;
        p.nv = bd->nv;
        p.txid = pg_txid(c);
        p.spser = pg_spser(c); /* P2 */
        p.nrf = bd->nrf;
        memcpy(p.rfmt, bd->rfmt, bd->nrf);
        if ((p.nv && !(p.v = imdbw_alloc(p.nv, sizeof *p.v))) || !(p.bytes = imdbw_alloc(need, 1)))
            rc = imdb_fail(e, IMDB_ERR_NOMEM, "out of memory");
    }
    size_t bo = 0; /* each value's text copied, and a UUID's or BYTEA's bytes beside it */
    for (uint16_t i = 0; !rc && i < p.nv; i++) {
        if (bd->len[i] < 0) { /* NULL: of its described type */
            p.v[i].type = pd[i].type ? pd[i].type : IMDB_T_TEXT;
            p.v[i].null = true;
            continue;
        }
        size_t len = (size_t)bd->len[i];
        if (bd->pfmt[i]) { /* slice 2b: binary, by its OID: the Parse's declared one, else the one its ParameterDescription gave */
            uint32_t oid = i < t->ndecl && t->doid && t->doid[i] ? t->doid[i] : pgfe_param_oid(pd[i].type, pd[i].width);
            uint8_t *vb = p.bytes + bo;
            if (len) memcpy(vb, bd->val[i], len);
            bo += len;
            imdb_err e2 = {0};
            if (pgfe_bin_param(oid, vb, (uint32_t)len, &p.v[i], &e2))
                rc = pgx_code(x, e2.code == IMDB_ERR_UNSUPPORTED ? "0A000" : pgfe_bin_len(oid) && len < pgfe_bin_len(oid) ? "08P01" : "22P03",
                              imdb_fail_from(e, &e2, "parameter $%u: %s", i + 1u, e2.msg));
            continue;
        }
        char *txt = (char *)p.bytes + bo;
        if (len) memcpy(txt, bd->val[i], len);
        bo += len;
        uint8_t *buf = p.bytes + bo;
        bo += len;
        imdb_err e2 = {0};
        if (imdb_param_from_text(&c->ses, &pd[i], txt, (uint32_t)len, buf, &p.v[i], &e2))
            rc = imdb_fail_from(e, &e2, "parameter $%u: %s", i + 1u, e2.msg);
    }
    int q = rc ? -1 : pgx_portal(x, bd->portal);
    if (!rc && q >= 0 && bd->portal[0]) rc = pgx_code(x, "42P03", imdb_fail(e, IMDB_ERR_INVALID, "portal \"%s\" already exists", bd->portal));
    if (!rc && q < 0 && x->npo >= PGX_PORTALS) rc = imdb_fail(e, IMDB_ERR_LIMIT, "a session holds at most %u portals", PGX_PORTALS);
    imdbw_free(bd);
    if (rc) {
        pgport_free(x, &p);
        return rc;
    }
    int ost = -1; /* the replaced portal's statement: an orphan with no portal left is released (pgx_portal_drop's rule) */
    if (q >= 0) ost = x->po[q].stmt, pgport_res_free(x, &x->po[q]), pgport_free(x, &x->po[q]); /* the unnamed portal: replaced */
    else q = x->npo++;
    x->po[q] = p;
    if (ost >= 0 && ost < (int)x->nst && x->st[ost].orphan && !pgx_stmt_held(x, ost)) pgx_stmt_release(c, x, ost);
    pg_raw(b, '2', NULL, 0); /* BindComplete */
    return IMDB_OK;
}

/* slice 2b: the transaction a portal belongs to: a block's BEGIN time (CLOCK_MONOTONIC, one a session's block), 0 outside one.
 * A block the engine ends itself (a timeout) or one begun since leaves a portal of another: gone, as PostgreSQL's */
static uint64_t pg_txid(const conn *c) { return c->ses.txn.open ? c->ses.txn.begin_ns : 0; }

/* P2 (D40 #5): the innermost savepoint's serial now (0: none) */
static uint64_t pg_spser(const conn *c)
{
    uint64_t ser, cuts, cut;
    imdb_txn_sp_marks(&c->ses.txn, &ser, &cuts, &cut);
    return ser;
}
/* P2: a statement's savepoint marks before it runs: its transaction and the ROLLBACK TOs that transaction had run */
typedef struct pgspm {
    uint64_t tx, cuts;
} pgspm;
static pgspm pgx_sp_before(const conn *c)
{
    uint64_t ser, cuts, cut;
    imdb_txn_sp_marks(&c->ses.txn, &ser, &cuts, &cut);
    return (pgspm){pg_txid(c), cuts};
}
/* P2: and after it: a ROLLBACK TO it ran closes every portal of its transaction made at or after the savepoint it went back
 * to (PostgreSQL's AtSubCleanup_Portals; RELEASE closes none: a released savepoint's portals keep their serials, above its
 * parent's), a portal running it included, each with its held rows or spool file */
static void pgx_sp_after(conn *c, pgx *x, pgspm m)
{
    uint64_t ser, cuts, cut;
    if (!x || !m.tx || pg_txid(c) != m.tx) return;
    imdb_txn_sp_marks(&c->ses.txn, &ser, &cuts, &cut);
    if (cuts == m.cuts) return;
    for (int q = (int)x->npo - 1; q >= 0; q--) /* (a drop moves the last portal, already passed, into q) */
        if (x->po[q].txid == m.tx && x->po[q].spser >= cut) pgx_portal_drop(x, q);
}

/* slice 2b: every portal's held result freed (the engine thread, before its session closes: a close, the stop) */
static void pgx_hold_free(conn *c)
{
    for (uint16_t i = 0; c->px && i < c->px->npo; i++) pgport_res_free(c->px, &c->px->po[i]);
}
/* P1: the same where the caller holds the server's mu (the engine's stop) */
static void pgx_hold_free_locked(conn *c)
{
    for (uint16_t i = 0; c->px && i < c->px->npo; i++) pgport_res_free_locked(c->px, &c->px->po[i]);
}

/* slice 2b: the end of a transaction block drops every portal but keep (PostgreSQL's: portals live within their
 * transaction; a statement survives) */
static void pgx_block_end(pgx *x, const char *keep)
{
    char k[64];
    snprintf(k, sizeof k, "%s", keep); /* by name: a drop moves the last portal into its slot */
    for (int q = (int)x->npo - 1; q >= 0; q--)
        if (strcmp(x->po[q].name, k)) pgx_portal_drop(x, q);
}

static void pg_fmt(imdbw_buf *b, const pgport *p) /* its rows' formats, to the translator */
{
    if (!p->nrf) return;
    uint8_t fb[2 + IMDBW_VALUES_MAX];
    fb[0] = (uint8_t)(p->nrf >> 8), fb[1] = (uint8_t)p->nrf;
    memcpy(fb + 2, p->rfmt, p->nrf);
    pgfe_put_frame(b, PGO_FMT, fb, 2u + p->nrf);
}

/* P1: n more bytes of g's rows written at its end, charged first: within the spools' bound (--copy-spool) and its role's
 * share (--role-copy-spool), a write's rows past them (rows_flush's rule: its commit stands), never past the spool
 * disk's headroom; e set (by name) on a refusal or a failed write */
static int pgsp_write(imdbs *s, conn *c, pgsp *g, const imdbw_buf *b, imdb_err *e)
{
    uint64_t n = b->len;
    bool dlow = s->o.disk_headroom && disk_low(s, IMDBSP_FREE_SPOOL, n);
    pthread_mutex_lock(&s->mu);
    uint64_t bound = s->o.copy_spool ? s->o.copy_spool : (4ull << 30);
    bool sfull = s->spool_held + n > bound, rfull = !role_spool_room(s, c, n);
    bool ok = !dlow && (g->wrote || (!sfull && !rfull));
    if (ok) spool_move(s, c, (int64_t)n, 0), g->held += n;
    else if (!g->wrote) s->n.res_refused++, s->n.disk_refused += dlow, s->n.role_spool_limits += !dlow && !sfull && rfull;
    /* (a write's rows the disk refuses are held in memory: nothing refused) */
    pthread_mutex_unlock(&s->mu);
    if (!ok)
        return imdb_fail(e, IMDB_ERR_LIMIT, "%s",
                         dlow ? "a portal's rows held between its Executes past its connection's room, the server's spool disk "
                                "below its headroom (--disk-headroom), fail; fetch them whole (an Execute of no row count)"
                         : sfull ? "a portal's rows held between its Executes past its connection's room and the server's "
                                   "spools (--copy-spool) fail; fetch them whole (an Execute of no row count), or read them in "
                                   "parts (LIMIT, OFFSET or key ranges)"
                                 : "a portal's rows held between its Executes past its connection's room and its role's spool "
                                   "share (--role-copy-spool) fail; fetch them whole (an Execute of no row count), or read them "
                                   "in parts (LIMIT, OFFSET or key ranges)");
    imdb_err e2 = {0};
    if (imdbsp_write(g->sp, g->w, b->p, b->len, &e2))
        return imdb_fail(e, IMDB_ERR_IO, "a portal's rows held between its Executes could not be written to its spool file "
                                         "(%s); fetch them whole (an Execute of no row count)", e2.msg);
    g->w += n;
    return IMDB_OK;
}

/* P1: res's rows from want on held in a spool file of p's own (its first part sent from res by the caller): 1 held there;
 * 0 not (no spool directory, or a write's rows the spools or a failure refuse: held in memory, as before); < 0 a read's
 * refused, e set (by name), nothing sent and nothing kept */
static int pgsp_hold(imdbs *s, conn *c, pgx *x, pgport *p, const imdb_result *res, uint64_t want, bool wrote, imdb_err *e)
{
    if (s->spool_dfd < 0) return 0;
    uint32_t n = 0;
    for (uint16_t i = 0; i < x->npo; i++) n += x->po[i].sp != NULL;
    if (n >= PGX_SPOOLS)
        return wrote ? 0
                     : imdb_fail(e, IMDB_ERR_LIMIT, "a connection holds at most %u portals' rows in spool files at once: "
                                 "Close one, or fetch this one whole (an Execute of no row count)", PGX_SPOOLS);
    pgsp *g = imdbw_alloc(1, sizeof *g);
    if (!g) return wrote ? 0 : imdb_fail(e, IMDB_ERR_NOMEM, "out of memory");
    imdbw_buf_init(&g->cols);
    g->wrote = wrote, g->nrows = res->nrows;
    snprintf(g->verb, sizeof g->verb, "%s", res->verb);
    imdbw_done_of(res, &g->done);
    g->done.status = (imdbw_text){NULL, 0}; /* (res's: each last part's tag in its place) */
    p->sp = g; /* (pgsp_free from here on gives back whatever it took) */
    imdbw_msg cols;
    memset(&cols, 0, sizeof cols);
    imdb_err e2 = {0};
    int rc = imdbw_columns_of(res, &cols, &e2);
    if (!rc && (!put_msg(&g->cols, &cols, NULL, 0) || g->cols.err)) rc = imdb_fail(&e2, IMDB_ERR_NOMEM, "out of memory");
    if (!rc) {
        g->mem = g->cols.len;
        pthread_mutex_lock(&s->mu);
        s->portal_bytes += g->mem;
        pthread_mutex_unlock(&s->mu);
        x->bytes += g->mem;
        imdb_err eo = {0};
        if (imdbsp_open(s->spool_dfd, &g->sp, &eo))
            rc = imdb_fail(&e2, IMDB_ERR_IO, "a portal's rows held between its Executes could not be given a spool file (%s); "
                                             "fetch them whole (an Execute of no row count)", eo.msg);
    }
    imdbw_buf one, ch;
    imdbw_buf_init(&one);
    imdbw_buf_init(&ch);
    for (uint64_t next = want; !rc && next < res->nrows;) {
        imdbw_buf_reset(&one);
        if (imdbw_rows_of(res, &cols, &next, 1, PGO_TZ, &one, &e2)) { /* (one row: its frame cut at once) */
            rc = e2.code;
            break;
        }
        imdbw_put(&ch, one.p, one.len);
        if (ch.err) {
            rc = imdb_fail(&e2, IMDB_ERR_NOMEM, "out of memory");
        } else if (ch.len >= PGX_SPOOL_CHUNK || next >= res->nrows) {
            rc = pgsp_write(s, c, g, &ch, &e2);
            imdbw_buf_reset(&ch);
        }
    }
    imdbw_buf_free(&one);
    imdbw_buf_free(&ch);
    imdbw_msg_free(&cols);
    if (!rc) return 1;
    pgsp_free(x, p, false);
    if (wrote) return 0;
    *e = e2;
    return -1;
}

/* P1: a spooled portal's rows from p->sent to end, read from its spool in order: pg_rows_part's frames (its formats, no
 * RowDescription, COLUMNS, the rows, then PortalSuspended or this Execute's DONE); a frame of another kind, or one the
 * file ends inside, a failure (the caller drops the portal: never a part cut silently) */
static int pgsp_part(imdbs *s, conn *c, pgport *p, uint64_t end, imdbw_buf *b, imdb_err *e)
{
    pgsp *g = p->sp;
    pg_fmt(b, p);
    pgfe_put_frame(b, PGO_NOT, "", 0);
    size_t at = b->len;
    imdbw_put(b, g->cols.p, g->cols.len);
    int rc = b->err ? imdb_fail(e, IMDB_ERR_NOMEM, "out of memory") : IMDB_OK;
    size_t cap = 64u << 10;
    uint8_t *rb = rc ? NULL : imdbw_alloc(cap, 1);
    if (!rc && !rb) rc = imdb_fail(e, IMDB_ERR_NOMEM, "out of memory");
    uint64_t from = p->sent, sent = p->sent, off = g->off;
    while (!rc && sent < end) {
        size_t want = off < g->w && g->w - off < cap ? (size_t)(g->w - off) : cap;
        ssize_t k = off < g->w ? imdbsp_read(g->sp, off, rb, want) : 0;
        if (k <= 0) {
            rc = imdb_fail(e, IMDB_ERR_IO, "a portal's rows could not be read from its spool file (%s): the portal is closed",
                           k < 0 ? strerror(errno) : "it ends before its rows");
            break;
        }
        imdb_rd rd;
        imdb_rd_init(&rd, rb, (size_t)k);
        size_t used = 0, need = 0;
        while (sent < end && imdb_rd_left(&rd) >= IMDBW_HEAD) {
            uint32_t len = imdb_rd_u32(&rd);
            uint8_t ty = imdb_rd_u8(&rd);
            if (len < 1 || len > IMDBW_FRAME_MAX || (ty != IMDBW_ROWS && ty != PGO_TZ)) {
                rc = imdb_fail(e, IMDB_ERR_CORRUPT, "a portal's spool file holds a frame of another kind: the portal is closed");
                break;
            }
            size_t fl = 4u + (size_t)len;
            if (fl > (size_t)k - used) { /* the frame runs past this read */
                need = fl;
                break;
            }
            imdbw_put(b, rb + used, fl);
            used += fl;
            rd.off = used;
            if (b->err) {
                rc = imdb_fail(e, IMDB_ERR_NOMEM, "out of memory");
                break;
            }
            if (ty != IMDBW_ROWS) continue; /* a PGO_TZ frame: its ROWS frame next, never a flush between them */
            sent++;
            if (b->len >= FLUSH_AT) {
                if (!rows_flush(s, c, b, at, g->wrote, false, e)) rc = e->code;
                at = 0;
                if (!rc && c->gone) rc = imdb_fail(e, IMDB_ERR_IO, "the client left");
                if (rc) break;
            }
        }
        if (rc) break;
        if (!used) { /* no frame whole in this read: one longer than the buffer (grown to it), else the file ends inside one
                      * (a read of a regular file is whole to its end: want is its bytes left, or the buffer's) */
            if (need <= cap || off + need > g->w) {
                rc = imdb_fail(e, IMDB_ERR_CORRUPT, "a portal's spool file ends inside a frame: the portal is closed");
                break;
            }
            imdbw_free(rb);
            cap = need;
            if (!(rb = imdbw_alloc(cap, 1))) rc = imdb_fail(e, IMDB_ERR_NOMEM, "out of memory");
            continue;
        }
        off += used;
    }
    imdbw_free(rb);
    if (rc) {
        rsp_end(s, c);
        return rc;
    }
    p->sent = sent, g->off = off;
    if (end < g->nrows) {
        pg_raw(b, 's', NULL, 0); /* PortalSuspended */
    } else {
        imdbw_msg d = g->done;
        d.count = end - from;
        char tag[64];
        pgfe_tag(g->verb, d.count, tag, sizeof tag);
        d.status = (imdbw_text){(const uint8_t *)tag, (uint32_t)strlen(tag)};
        if (!put_msg(b, &d, NULL, 0)) rc = imdb_fail(e, IMDB_ERR_NOMEM, "out of memory");
    }
    if (c->rsp) {
        flush(s, c, b);
        rsp_end(s, c);
    }
    return rc;
}

/* slice 2b: a held result's rows from p->sent to end (COLUMNS for the translator, its RowDescription not sent), then
 * PortalSuspended, or at the result's end the DONE of this Execute's rows (PostgreSQL's tag counts them); e set on a
 * failure */
static int pg_rows_part(imdbs *s, conn *c, pgport *p, uint64_t end, imdbw_buf *b, imdb_err *e)
{
    if (!p->res && p->sp) return pgsp_part(s, c, p, end, b, e); /* P1 */
    const imdb_result *r = p->res;
    imdbw_msg cols;
    memset(&cols, 0, sizeof cols);
    if (imdbw_columns_of(r, &cols, e)) return e->code;
    pg_fmt(b, p);
    pgfe_put_frame(b, PGO_NOT, "", 0);
    size_t at = b->len;
    bool wrote = r->has_count || r->has_commit;
    int rc = put_msg(b, &cols, NULL, 0) ? IMDB_OK : imdb_fail(e, IMDB_ERR_NOMEM, "out of memory");
    imdb_result view = *r; /* the rows to end alone: imdbw_rows_of stops at its nrows */
    view.nrows = end;
    uint64_t from = p->sent;
    for (uint64_t next = p->sent; !rc && next < end;) {
        if (imdbw_rows_of(&view, &cols, &next, ROWS_TARGET, PGO_TZ, b, e)) {
            rc = e->code;
        } else if (b->len >= FLUSH_AT) {
            if (!rows_flush(s, c, b, at, wrote, false, e)) rc = e->code;
            at = 0;
            if (!rc && c->gone) rc = imdb_fail(e, IMDB_ERR_IO, "the client left");
        }
    }
    imdbw_msg_free(&cols);
    if (rc) {
        rsp_end(s, c);
        return rc;
    }
    p->sent = end;
    if (end < r->nrows) {
        pg_raw(b, 's', NULL, 0); /* PortalSuspended */
    } else {
        imdbw_msg d;
        imdbw_done_of(r, &d);
        d.count = end - from;
        char tag[64];
        pgfe_tag(r->verb, d.count, tag, sizeof tag);
        d.status = (imdbw_text){(const uint8_t *)tag, (uint32_t)strlen(tag)};
        if (!put_msg(b, &d, NULL, 0)) rc = imdb_fail(e, IMDB_ERR_NOMEM, "out of memory");
    }
    if (c->rsp) {
        flush(s, c, b);
        rsp_end(s, c);
    }
    return rc;
}

/* the portal at its end: its result freed, what a later Execute answers kept (SELECT 0, or 55000) */
static void pgport_end(pgx *x, pgport *p, const imdb_result *r)
{
    p->ended = true;
    p->rows = r ? r->has_rows && r->ncols : true; /* P1: a spooled one's (r NULL) held rows */
    snprintf(p->verb, sizeof p->verb, "%s", r ? r->verb : p->sp ? p->sp->verb : "");
    pgport_res_free(x, p);
}

/* 1 (PGCOPY): a COPY ... FROM STDIN's data asked for (COPY_IN in b): its request pauses, resumed once the data ends */
static int pg_execute(imdbs *s, conn *c, pgx *x, rq *r, const uint8_t *body, uint32_t n, imdbw_buf *b, imdb_err *e)
{
    char name[64];
    int32_t maxrows = 0;
    if (pgfe_execute_get(body, n, name, &maxrows, e)) return pgx_code(x, "08P01", e->code);
    int q = pgx_portal(x, name);
    if (q < 0) return pgx_code(x, "34000", imdb_fail(e, IMDB_ERR_NOTFOUND, "portal \"%s\" does not exist", name));
    uint64_t now_tx = pg_txid(c);
    if (!x->po[q].txid && now_tx) { /* bound outside a block and alive inside one: of the implicit transaction a BEGIN made this
                                     * block (a Sync outside a block drops every 0-stamped portal): PostgreSQL 14's, it lives on */
        x->po[q].txid = now_tx;
    } else if (x->po[q].txid != now_tx) { /* its transaction ended (a timeout, a block begun since): gone */
        pgx_portal_drop(x, q);
        return pgx_code(x, "34000", imdb_fail(e, IMDB_ERR_NOTFOUND, "portal \"%s\" does not exist", name));
    }
    pgport *p = &x->po[q];
    pgstmt *t = &x->st[p->stmt];
    uint64_t want = maxrows > 0 ? (uint64_t)maxrows : UINT64_MAX; /* (a negative count is PostgreSQL's 0: every row) */
    if ((p->res || p->sp || p->ended) && c->ses.txn.open && (c->ses.txn.err_abort || c->ses.txn.doomed)) /* a held portal in an aborted or
                                                                                        * doomed block (a timeout): its rows bypass the
                                                                                        * engine's refusal; the portal first */
        return pgx_code(x, "25P02", imdb_fail(e, IMDB_ERR_STATE, "current transaction is aborted, commands ignored until end of transaction block"));
    if (p->ended) { /* run to its end: no row again (PostgreSQL's SELECT 0), or a statement of no rows not run twice */
        if (!p->rows) return pgx_code(x, "55000", imdb_fail(e, IMDB_ERR_STATE, "portal \"%s\" cannot be run", name));
        imdbw_msg d;
        memset(&d, 0, sizeof d);
        d.type = IMDBW_DONE;
        char tag[64];
        pgfe_tag(p->verb, 0, tag, sizeof tag);
        d.status = (imdbw_text){(const uint8_t *)tag, (uint32_t)strlen(tag)};
        return put_msg(b, &d, NULL, 0) ? IMDB_OK : imdb_fail(e, IMDB_ERR_NOMEM, "out of memory");
    }
    if (p->res || p->sp) { /* suspended: its next rows (P1: from its spool file) */
        uint64_t total = p->res ? p->res->nrows : p->sp->nrows;
        uint64_t end = total - p->sent > want ? p->sent + want : total;
        int rc = pg_rows_part(s, c, p, end, b, e);
        if (rc && p->sp) pgx_portal_drop(x, q); /* P1: a part that failed (its spool, a refused reply): the portal gone */
        else if (!rc && end >= total) pgport_end(x, p, p->res);
        return rc;
    }
    if (t->klass == IMDB_STMT_PREPARABLE && !imdb_prepared_has(&c->ses, t->eng))
        return pgx_code(x, "26000", imdb_fail(e, IMDB_ERR_NOTFOUND, "portal \"%s\"'s prepared statement was deallocated", name));
    if (t->klass == IMDB_STMT_PREPARABLE && t->has_sig && t->sig_ddl != c->ses.db->last_ddl) {
        /* s101: DDL since its Describe (a column added under a *, a SET TYPE): the shape at this read point, before the run;
         * another is PostgreSQL's refusal (pgjdbc prepares again on it). A describe that fails leaves the run its verdict */
        imdb_result d;
        imdb_result_init(&d);
        imdb_err de = {0};
        uint64_t h = 0;
        bool known = !imdb_describe(&c->ses, t->eng, &d, NULL, NULL, &de) && !pg_shape(&d, &h, &de);
        imdb_result_free(&d);
        if (known && h != t->sig)
            return pgx_code(x, "0A000", imdb_fail(e, IMDB_ERR_UNSUPPORTED, "cached plan must not change result type"));
        if (known) t->sig_ddl = c->ses.db->last_ddl;
    }
    /* PGCOPY: a COPY ... FROM STDIN asks for its data first (COPY_IN), as the simple Query's does (run_request), its request
     * paused until the data's end; then run from its spool */
    bool cin = false;
    int32_t cerr = 0;
    c->ses.disk_low = disk_low(s, IMDBSP_FREE_DATA, 0);
    if (t->copyin) {
        pthread_mutex_lock(&s->mu);
        bool resumed = c->cin == CIN_OPEN && c->cin_rq == (const void *)r && c->cin_i == 0;
        pthread_mutex_unlock(&s->mu);
        cin = resumed || (!pg_aborted(c) && imdb_copy_in_open(&c->ses, t->text, t->tlen));
        if (cin && cin_ask(s, c, r, 0, t->text, t->tlen, b, &cerr)) return 1;
        if (cin && c->ses.txn.busy) { /* its upload over: idle from here unless the statement runs (its end stamps it) */
            c->ses.txn.busy = false;
            c->ses.txn.last_ns = imdb_mono_ns();
        }
    }
    char wb[sizeof s->db->warning];
    memcpy(wb, s->db->warning, sizeof wb);
    c->out_err = 0, c->out_waited = 0, c->out_mode = 0, c->out_at = 0;
    imdb_result *res = imdbw_alloc(1, sizeof *res); /* the struct the wire's allocator's (lint: the engine's ceiling is process-wide) */
    if (!res) {
        if (cin && s->spool_dfd >= 0) cin_after(s, c);
        return imdb_fail(e, IMDB_ERR_NOMEM, "out of memory");
    }
    imdb_result_init(res);
    pthread_mutex_lock(&s->mu);
    s->n.started++;
    pthread_mutex_unlock(&s->mu);
    bool was_open = c->ses.txn.open;
    pgspm m0 = pgx_sp_before(c);       /* P2 */
    uint64_t ser_run = pg_spser(c);    /* P2: the savepoint its rows are computed in (a held result takes its serial) */
    int rc = IMDB_OK;
    if (cin && s->spool_dfd < 0)
        rc = imdb_fail(e, IMDB_ERR_STATE, "COPY through the server needs a spool directory (--spool-dir, or --server-dir's spool/)");
    else if (cin && cerr)
        rc = imdb_fail(e, cerr, "%s", c->cin_msg); /* refused before it ran: its data never read */
    if (!rc && cin) {
        c->cin_run = true;
        pthread_mutex_lock(&s->mu);
        s->n.copy_in++;
        pthread_mutex_unlock(&s->mu);
    }
    if (!rc)
        rc = t->klass == IMDB_STMT_PLAIN || t->klass == IMDB_STMT_SHOW || t->klass == IMDB_STMT_EXPLAIN ? imdb_exec_one(&c->ses, t->text, t->tlen, NULL, 0, res, e)
                                         : imdb_execute(&c->ses, t->eng, p->nv ? p->v : NULL, p->nv, res, e);
    if (cin && s->spool_dfd >= 0) cin_after(s, c);
    pthread_mutex_lock(&s->mu);
    s->n.statements++;
    s->n.disk_refused += c->ses.disk_refused;
    pthread_mutex_unlock(&s->mu);
    c->ses.disk_refused = false;
    bool rows = res->has_rows && res->ncols;
    if (!rc && rows && res->nrows > want) { /* suspended: the result held, its rows sent want at a time */
        size_t rb = (size_t)res->nrows * res->ncols * sizeof(imdb_cell) + res->text.len;
        bool wrote = res->has_count || res->has_commit;
        bool room = x->bytes + rb <= PGX_BYTES;
        if (room) {
            pthread_mutex_lock(&s->mu);
            room = s->portal_bytes + rb <= reply_budget(s);
            pthread_mutex_unlock(&s->mu);
        }
        int sv = room ? 0 : pgsp_hold(s, c, x, p, res, want, wrote, e); /* P1: past them, a spool file of its own */
        if (sv < 0) { /* a read's refused by name (its spool's bound, its disk, a failed write): nothing sent, the portal gone */
            rc = e->code;
            pgx_portal_drop(x, q);
        } else if (sv > 0) { /* its first part from res, the rest from its spool */
            p->spser = p->spser > ser_run ? p->spser : ser_run; /* P2: its held rows may hold s's writes (QUESTIONS Q1, option 2) */
            p->res = res, p->sent = 0;
            rc = pg_rows_part(s, c, p, want, b, e);
            p->res = NULL; /* (res freed below) */
            if (rc) pgx_portal_drop(x, q);
        } else if (!room && !wrote) { /* a read refused by name (nothing it did stands); a write's rows held all the same */
            rc = imdb_fail(e, IMDB_ERR_LIMIT, "a portal's rows held between its Executes past %u MiB (its connection's) or the "
                           "server's reply budget: fetch them whole (an Execute of no row count)", PGX_BYTES >> 20);
        } else {
            pthread_mutex_lock(&s->mu);
            s->portal_bytes += rb;
            pthread_mutex_unlock(&s->mu);
            x->bytes += rb;
            p->spser = p->spser > ser_run ? p->spser : ser_run; /* P2: its held rows may hold s's writes (QUESTIONS Q1, option 2) */
            p->res = res, p->rbytes = rb, p->sent = 0;
            res = NULL;
            rc = pg_rows_part(s, c, p, want, b, e);
        }
    } else if (!rc) { /* whole: its rows (or none) and its DONE */
        const char *warn = s->db->warning[0] && strcmp(wb, s->db->warning) ? s->db->warning : NULL;
        pg_fmt(b, p);
        pgfe_put_frame(b, PGO_NOT, "", 0); /* its rows' RowDescription not sent: the portal's Describe's */
        put_result(s, c, b, res, 0, warn);
        pgport_end(x, p, res);
    }
    if (res) {
        imdb_result_free(res);
        imdbw_free(res);
    }
    if (!rc && was_open && !c->ses.txn.open) pgx_block_end(x, name); /* its block ended here (a COMMIT, a ROLLBACK) */
    pgx_sp_after(c, x, m0); /* P2: a ROLLBACK TO run here: the portals made since its savepoint gone (this one's too) */
    after_statement(s);
    return rc;
}

/* one extended message (PGI_*), whole; Sync's ReadyForQuery as a request's READY */
static void pg_report(conn *c, imdbw_buf *b); /* slice 3b: below */

static bool pg_run(imdbs *s, rq *r)
{
    conn *c = r->c;
    imdbw_buf b;
    imdbw_buf_init(&b);
    c->run_b = &b;
    imdb_err e = {0};
    if (!c->px && (c->px = imdbw_alloc(1, sizeof *c->px))) c->px->s = s, c->px->c = c;
    if (!c->px) {
        put_error(&b, (uint32_t)-IMDB_ERR_NOMEM, 0, 0, "out of memory");
        c->gone = true;
    }
    pgx *x = c->px;
    int rc = IMDB_OK;
    if (x) x->code[0] = 0;
    if (x && r->type != PGI_SYNC && !x->err && !c->gone) { /* slice 3b: a gone session runs nothing more (a refused
                                                            * startup's pipeline, as the IMDBWIR1 path's break) */
        char kind, name[64];
        switch (r->type) {
        case PGI_PARSE: rc = pg_parse(c, x, r->body, r->len, &b, &e); break;
        case PGI_BIND: rc = pg_bind(c, x, r->body, r->len, &b, &e); break;
        case PGI_EXECUTE:
            rc = pg_execute(s, c, x, r, r->body, r->len, &b, &e);
            if (rc == 1) { /* PGCOPY: its COPY's data asked for: the request paused here (runnable once the data ends) */
                flush(s, c, &b);
                imdbw_buf_free(&b);
                c->run_b = NULL;
                return false;
            }
            break;
        case PGI_DESCRIBE:
            if ((rc = pgfe_target_get(r->body, r->len, &kind, name, &e))) {
                pgx_code(x, "08P01", rc);
            } else {
                int k = kind == 'S' ? pgx_stmt_live(c, x, name) : pgx_portal(x, name);
                if (k < 0) rc = pgx_code(x, kind == 'S' ? "26000" : "34000",
                                         imdb_fail(&e, IMDB_ERR_NOTFOUND, kind == 'S' ? "prepared statement \"%s\" does not exist"
                                                                                    : "portal \"%s\" does not exist", name));
                else rc = pg_describe(c, x, kind == 'S' ? &x->st[k] : &x->st[x->po[k].stmt], kind == 'S' ? NULL : &x->po[k], kind == 'S', &b, &e);
            }
            break;
        case PGI_CLOSE: /* one not there: closed all the same (PostgreSQL's) */
            if ((rc = pgfe_target_get(r->body, r->len, &kind, name, &e))) {
                pgx_code(x, "08P01", rc);
            } else {
                int k = kind == 'S' ? pgx_stmt(x, name) : pgx_portal(x, name);
                if (k >= 0 && kind == 'S') pgx_stmt_drop(c, x, k);
                else if (k >= 0) pgx_portal_drop(x, k);
                pg_raw(&b, '3', NULL, 0);
            }
            break;
        default: break; /* PGI_FLUSH: every reply goes out as it is made */
        }
        if (rc) { /* its ERROR, then every extended message to the next Sync skipped; a block aborted (slice 1's rule) */
            if (x->code[0]) { /* the front end's own refusal, in PostgreSQL's SQLSTATE */
                imdbw_buf t;
                imdbw_buf_init(&t);
                pgfe_put_error(&t, false, x->code, e.msg);
                if (t.err) b.err = true;
                else pgfe_put_frame(&b, PGO_RAW, t.p, t.len);
                imdbw_buf_free(&t);
            } else {
                put_error(&b, (uint32_t)-rc, e.cond, 0, e.msg);
            }
            x->err = true;
            if (c->ses.txn.open) c->ses.txn.err_abort = true;
        }
    }
    bool sync = r->type == PGI_SYNC;
    if (sync && x) {
        x->err = false;
        if (!c->ses.txn.open) /* the end of the implicit transaction: its portals go (PostgreSQL's) */
            while (x->npo) pgx_portal_drop(x, (int)x->npo - 1);
    }
    if (sync) pg_report(c, &b); /* slice 3b: a SET's ParameterStatus before its ReadyForQuery */
    if (sync) {
        imdbw_msg rd;
        memset(&rd, 0, sizeof rd);
        rd.type = IMDBW_READY;
        rd.state = ready_state(c);
        put_msg(&b, &rd, NULL, 0);
    }
    pthread_mutex_lock(&s->mu);
    if (sync) c->txstate = ready_state(c);
    r->readied = true;
    s->n.requests++;
    pthread_mutex_unlock(&s->mu);
    flush(s, c, &b);
    imdbw_buf_free(&b);
    c->run_b = NULL;
    return true;
}

/* N2a slice 3b: PostgreSQL 14's ReportChangedGUCOptions: a ParameterStatus for each reported setting whose value moved
 * since its client last heard it (the login's defaults: pg_login), put before a ReadyForQuery and after the startup's
 * settings; a value the buffer could not take is reported at the next */
static const char *const pg_rep[4] = {"TimeZone", "DateStyle", "application_name", "default_transaction_read_only"};
static void pg_report(conn *c, imdbw_buf *b)
{
    imdbw_buf t;
    imdbw_buf_init(&t);
    bool moved[4] = {false};
    for (int k = 0; k < 4; k++) {
        const char *v = imdb_session_param(&c->ses, pg_rep[k]);
        if (v && strcmp(v, c->rep[k])) pgfe_put_param(&t, pg_rep[k], v), moved[k] = true;
    }
    if (!t.err && t.len) pgfe_put_frame(b, PGO_RAW, t.p, t.len);
    if (!t.err && !b->err)
        for (int k = 0; k < 4; k++)
            if (moved[k]) snprintf(c->rep[k], sizeof c->rep[k], "%s", imdb_session_param(&c->ses, pg_rep[k]));
    imdbw_buf_free(&t);
}

/* N2a slice 3b: a v3 session's StartupMessage settings, where the engine thread opens its session: each its SET (the
 * statement's own entry: Gate A, the role's caps, su_note), never taken unenforced; the reported ones (TimeZone, DateStyle,
 * application_name) then sent as ParameterStatus by the code that decided them. A refused one: PostgreSQL's FATAL, then
 * the session's end (gone: the connection's thread ends it, its slot and tally given back), its request never run */
static bool pg_startup(imdbs *s, conn *c)
{
    pgfe_startup *ps = c->ps;
    c->ps = NULL;
    imdbw_buf b, t;
    imdbw_buf_init(&b);
    imdbw_buf_init(&t);
    imdb_err e = {0};
    bool ok = true;
    for (uint8_t i = 0; ok && i < ps->nset; i++) {
        imdb_err_clear(&e);
        if (imdb_session_startup_set(&c->ses, ps->setn[i], strlen(ps->setn[i]), ps->setv[i], ps->setvl[i], &e)) {
            char sst[6] = {0}; /* L2: its SQLSTATE by the one table */
            imdbw_sqlstate((uint32_t)-e.code, e.cond, (uint8_t *)sst);
            pgfe_put_error(&t, true, sst, e.msg);
            ok = false;
        }
    }
    if (!ok && !t.err) pgfe_put_frame(&b, PGO_RAW, t.p, t.len);
    if (ok) pg_report(c, &b);
    flush(s, c, &b); /* before gone: a gone connection's frames are dropped */
    if (!ok) atomic_store(&c->srefused, true), c->gone = true; /* (srefused first: its thread reads gone, then it) */
    imdbw_buf_free(&t);
    imdbw_buf_free(&b);
    imdbw_free(ps);
    return ok;
}

static bool run(imdbs *s, rq *r)
{
    conn *c = r->c;
    if (r->type == RQ_CLOSE) {
        pgx_hold_free(c); /* slice 2b: its portals' held results, here on the engine thread */
        if (c->ses_open) imdb_session_close(&c->ses); /* an open transaction rolled back */
        c->ses_open = false;
        pthread_mutex_lock(&s->mu);
        if (c->cin_end) cin_drop(s, c); /* N1d: a spool the engine took (its data ended) but never ran: its client left */
        pthread_mutex_unlock(&s->mu);
        return true;
    }
    if (!c->ses_open) {
        imdb_session_init(&c->ses, s->db);
        imdb_session_copy_io(&c->ses, copy_rd, copy_wr, c); /* N1d: COPY through its spools */
        c->ses.copy_text_default = c->pgv; /* integ I2: a PostgreSQL client's bare COPY is text (PostgreSQL's); IMDBWIR1's CSV */
        c->ses.role = c->role; /* N1e: its privileges checked (docs/n1-design.md §8e) */
        c->ses.enforce = true;
        role_caps(&s->o, &c->ses.caps); /* N1e stage two: held while its role is not a superuser */
        if (!c->super) c->ses.slow_ms = c->ses.caps.slow_ms; /* 2b-2b: its role's default (a superuser's none, as SET leaves it) */
        c->ses_open = true;
    }
    if (c->ps && !pg_startup(s, c)) return true; /* N2a slice 3b: refused: a FATAL queued, the session ends, nothing run */
    if (atomic_load(&r->killed)) imdb_session_cancel_held(&c->ses, true); /* N1e stage two: a KILL before its session was */
    if (r->type >= PGI_PARSE && r->type <= PGI_LAST) return pg_run(s, r); /* N2a slice 2: an extended message */
    if (c->pg && c->px && r->type == IMDBW_QUERY && !r->begun) { /* slice 2b: a simple Query replaces the unnamed statement and
                                                                 * portal (PostgreSQL's); named ones live on */
        int k = pgx_portal(c->px, "");
        if (k >= 0) pgx_portal_drop(c->px, k);
        k = pgx_stmt(c->px, "");
        if (k >= 0) pgx_stmt_drop(c, c->px, k);
    }
    imdbw_buf b;
    imdbw_buf_init(&b);
    c->run_b = &b;
    uint64_t t0 = imdb_mono_ns(), slice = (uint64_t)(s->o.slice_ms ? s->o.slice_ms : 10) * 1000000u;
    imdb_value pv[IMDBW_VALUES_MAX];
    imdb_err e = {0};
    const imdbw_msg *m = &r->m;
    uint32_t n = r->type == IMDBW_QUERY ? m->ntexts : r->type == IMDBW_EXECUTE ? m->nsets : 1;
    if (r->type == IMDBW_EXECUTE && !r->begun) imdbw_span_begin(&m->vals, &r->vals);
    r->begun = true;
    while (r->at < n) {
        uint32_t i = r->at;
        imdb_err_clear(&e);
        if (c->gone || s->stopping) break;
        if (s->failed) {
            put_error(&b, (uint32_t)-IMDB_ERR_IO, 0, i, k_failed);
            break;
        }
        /* N1d: a COPY ... FROM STDIN: COPY_IN, then the request waits here (not runnable) until its data's end or its
         * refusal; it runs then from its spool, so the engine thread never waits on the network */
        /* 2b-3: the data disk read before each statement (a role's row writes refused below the headroom, by the engine's
         * gate: the catalog says who is a superuser now), so a COPY FROM is refused before its upload */
        c->ses.disk_low = disk_low(s, IMDBSP_FREE_DATA, 0);
        c->dkept = false;
        pthread_mutex_lock(&s->mu);
        bool resumed = c->cin == CIN_OPEN && c->cin_rq == (const void *)r && c->cin_i == i; /* 2b-3: its COPY's data ended */
        pthread_mutex_unlock(&s->mu);
        bool cin = resumed ||
                   (r->type == IMDBW_QUERY && !pg_aborted(c) && imdb_copy_in_open(&c->ses, (const char *)m->texts[i].p, m->texts[i].len));
        int32_t cerr = 0;
        if (cin && cin_ask(s, c, r, i, (const char *)m->texts[i].p, m->texts[i].len, &b, &cerr)) {
            flush(s, c, &b);
            imdbw_buf_free(&b);
            c->run_b = NULL;
            return false;
        }
        if (cin && c->ses.txn.busy) { /* its upload over: idle from here unless the statement runs (its end stamps it) */
            c->ses.txn.busy = false;
            c->ses.txn.last_ns = imdb_mono_ns();
        }
        pthread_mutex_lock(&s->mu);
        s->n.started++; /* before it runs: a test waiting for it to move knows this statement has begun */
        pthread_mutex_unlock(&s->mu);
        c->out_err = 0, c->out_waited = 0, c->out_mode = 0, c->out_at = 0;
        char wb[sizeof s->db->warning]; /* the handle's warning before: one this statement raised goes to its client */
        memcpy(wb, s->db->warning, sizeof wb);
        imdb_result res;
        imdb_result_init(&res);
        int rc = IMDB_OK;
        bool rows = false;
        pgspm spm = pgx_sp_before(c); /* P2 */
        switch (r->type) {
        case IMDBW_QUERY: {
            const imdbw_text *t = &m->texts[i];
            imdb_rd rd;
            imdbw_span_begin(&m->params[i], &rd);
            rc = params_of(&rd, m->params[i].n, pv, &e);
            if (!rc && cin && s->spool_dfd < 0)
                rc = imdb_fail(&e, IMDB_ERR_STATE, "COPY through the server needs a spool directory (--spool-dir, or "
                                                   "--server-dir's spool/)");
            else if (!rc && cerr)
                rc = imdb_fail(&e, cerr, "%s", c->cin_msg); /* refused before it ran: its data never read */
            if (!rc && cin) {
                c->cin_run = true;
                pthread_mutex_lock(&s->mu);
                s->n.copy_in++;
                pthread_mutex_unlock(&s->mu);
            }
            if (!rc && !cin && c->pg) pg_copy_cols(c, (const char *)t->p, t->len, 2, &b); /* integ I2: a COPY TO's columns */
            if (!rc) rc = imdb_exec_one(&c->ses, (const char *)t->p, t->len, m->params[i].n ? pv : NULL, m->params[i].n, &res, &e);
            if (cin && s->spool_dfd >= 0) cin_after(s, c); /* its spool freed; a client still sending: the rest dropped */
            rows = true;
            break;
        }
        case IMDBW_EXECUTE:
            rc = params_of(&r->vals, m->nvals, pv, &e);
            if (!rc) rc = imdb_execute(&c->ses, m->name, m->nvals ? pv : NULL, m->nvals, &res, &e);
            rows = true;
            break;
        case IMDBW_PREPARE:
            rc = imdb_prepare(&c->ses, m->name, (const char *)m->texts[0].p, m->texts[0].len, &e);
            if (!rc) put_status(&b, "PREPARE", i);
            break;
        case IMDBW_DEALLOCATE:
            rc = imdb_deallocate(&c->ses, m->name, &e);
            if (!rc) put_status(&b, "DEALLOCATE", i);
            break;
        default:
            rc = imdb_fail(&e, IMDB_ERR_STATE, "a request of no kind");
        }
        ring_end(s, c); /* N1d: a COPY TO's bytes all in its ring: its DONE (or ERROR) queued after them */
        if (rc && c->out_err) { /* its writer's refusal in its own words (the engine's says only that writing failed) */
            imdb_err_clear(&e);
            rc = imdb_fail(&e, c->out_err, "%s", c->out_msg);
        }
        pthread_mutex_lock(&s->mu);
        s->n.statements++;
        s->n.disk_refused += c->ses.disk_refused;
        pthread_mutex_unlock(&s->mu);
        c->ses.disk_refused = false;
        if (rc && c->pgv) { /* N2a slice 1: PostgreSQL's transaction block (pg-slice1.md): an error inside one aborts it */
            if (c->ses.txn.open) c->ses.txn.err_abort = true; /* aborted apart from doomed: an engine doom meanwhile stays one */
        }
        bool ok = !rc;
        const char *warn = s->db->warning[0] && strcmp(wb, s->db->warning) ? s->db->warning : NULL; /* as the CLI shows one */
        if (rc) {
            if (warn) put_warning(&b, warn, i);
            put_error(&b, (uint32_t)-rc, e.cond, i, e.msg);
            if (c->rsp) { /* 2b-2b: a role's COPY TO spilled, then failed: its ERROR after its spooled frames, the spool ended */
                flush(s, c, &b);
                rsp_end(s, c);
            }
        } else if (rows) {
            ok = put_result(s, c, &b, &res, i, warn);
        }
        imdb_result_free(&res);
        after_statement(s);
        if (c->pg) pgx_sp_after(c, c->px, spm); /* P2 (D40 #5): a ROLLBACK TO: the portals made since its savepoint gone */
        r->at = ok ? i + 1 : n; /* an ERROR ends its batch: the statements after it never run (§4) */
        if (r->at >= n) break;
        if (b.len >= FLUSH_AT) flush(s, c, &b); /* (and below, at once when its client has nothing to read) */
        pthread_mutex_lock(&s->mu);
        bool others = false;
        for (conn *o = s->conns; o && !others; o = o->next) others = o != c && o->rh && runnable(s, o->rh);
        bool pause = !runnable(s, r) || (others && imdb_mono_ns() - t0 >= slice);
        bool waiting = !c->pending; /* its client has nothing to read: this statement's replies go now, not at 64 KiB */
        pthread_mutex_unlock(&s->mu);
        if (waiting && !pause) flush(s, c, &b);
        if (pause) {
            flush(s, c, &b);
            imdbw_buf_free(&b);
            c->run_b = NULL;
            pthread_mutex_lock(&s->mu);
            s->n.pauses++;
            pthread_mutex_unlock(&s->mu);
            return false;
        }
    }
    if (c->pg && c->px && !c->ses.txn.open) /* slice 2b: no block open after a Query: its portals end (PostgreSQL's) */
        while (c->px->npo) pgx_portal_drop(c->px, (int)c->px->npo - 1);
    if (c->pg) pg_report(c, &b); /* slice 3b: a SET's ParameterStatus before its ReadyForQuery (PostgreSQL 14's) */
    imdbw_msg rd;
    memset(&rd, 0, sizeof rd);
    rd.type = IMDBW_READY;
    rd.state = ready_state(c);
    put_msg(&b, &rd, NULL, 0);
    pthread_mutex_lock(&s->mu); /* 2b-2b: SESSIONS' state from the READY on (a client that reads it, then lists, sees it) */
    c->txstate = rd.state;
    r->readied = true;
    s->n.requests++; /* 2b-2b: counted here, before its client can read the READY (a test that waits on it read it too soon) */
    pthread_mutex_unlock(&s->mu);
    test_hold();
    {
        uint32_t us = atomic_load_explicit(&g_count_hold_us, memory_order_relaxed);
        if (us) usleep(us);
    }
    flush(s, c, &b);
    test_hold();
    imdbw_buf_free(&b);
    c->run_b = NULL;
    return true;
}

/* the idle tick: transaction timeouts (an abandoned session's writes freed), due maintenance between transactions, a
 * role change another path made, a failed handle */
static void tick(imdbs *s)
{
    imdb_txn_timeouts(s->db, imdb_mono_ns(), NULL);
    if (!s->db->in_txn && !s->db->active) {
        imdb_err e = {0};
        imdb_maintain(s->db, &e); /* a failure is the handle's (db->failed) or a warning: the next statement says */
    }
    /* §8f: logins by the weaker binding, and hellos naming a type this server refuses, said in the event log (the
     * engine's: --events) when either has moved since the last tick, with both totals: an operator who allowed
     * tls-server-end-point sees it in use, and one who did not sees drivers asking for it; at most one in 5 s (a peer
     * that never authenticates moves cb_refused: no flood) */
    pthread_mutex_lock(&s->mu);
    uint64_t ep = s->n.logins_endpoint, cr = s->n.cb_refused;
    pthread_mutex_unlock(&s->mu);
    uint64_t now = imdb_mono_ns();
    if ((ep != s->ev_endpoint || cr != s->ev_cbref) && (!s->ev_cb_ns || now - s->ev_cb_ns >= 5000000000ull)) {
        imdb_event_begin(s->db, "channel_binding");
        imdb_event_int(s->db, "end_point_logins", (int64_t)ep);
        imdb_event_int(s->db, "refused_types", (int64_t)cr);
        imdb_event_end(s->db);
        s->ev_endpoint = ep, s->ev_cbref = cr, s->ev_cb_ns = now;
    }
    /* 2b-3: each directory's crossing of --disk-headroom, either way, said in the event log (read here too, so a crossing
     * is seen with no statement running): its state when it differs from the last event's, at most one in 5 s a
     * directory (a disk flapping at the line logs no more; the state it settles in is said) */
    for (int k = 0; k < 2 && s->o.disk_headroom; k++) {
        if (k == IMDBSP_FREE_SPOOL && s->spool_dfd < 0) continue;
        uint64_t fr = 0;
        bool low = disk_low(s, k, 0);
        pthread_mutex_lock(&s->mu);
        fr = k == IMDBSP_FREE_DATA ? s->n.disk_free_data : s->n.disk_free_spool;
        pthread_mutex_unlock(&s->mu);
        if (low == s->ev_disk[k] || (s->ev_disk_ns[k] && now - s->ev_disk_ns[k] < 5000000000ull)) continue;
        s->ev_disk_ns[k] = now;
        imdb_event_begin(s->db, "disk_headroom");
        imdb_event_str(s->db, "directory", k == IMDBSP_FREE_DATA ? "data" : "spool", k == IMDBSP_FREE_DATA ? 4 : 5);
        imdb_event_int(s->db, "below", low);
        imdb_event_int(s->db, "free_bytes", (int64_t)(fr > INT64_MAX ? INT64_MAX : fr));
        imdb_event_int(s->db, "headroom", (int64_t)(s->o.disk_headroom > INT64_MAX ? INT64_MAX : s->o.disk_headroom));
        imdb_event_end(s->db);
        if (s->o.say_disk) /* (an operator without --events sees it too) */
            fprintf(stderr, low ? "imagedb-server: warning: the %s directory's file system has %llu bytes free, below "
                                  "--disk-headroom (%llu): %s\n"
                                : "imagedb-server: the %s directory's file system has %llu bytes free, above --disk-headroom "
                                  "(%llu) again%s\n",
                    k == IMDBSP_FREE_DATA ? "data" : "spool", (unsigned long long)fr, (unsigned long long)s->o.disk_headroom,
                    !low ? ""
                    : k == IMDBSP_FREE_DATA ? "roles' row writes are refused (a superuser's statements run)"
                                            : "uploads and results past their connection's room are refused (a write's reply "
                                              "kept in memory), everyone's");
        s->ev_disk[k] = low;
    }
    after_statement(s);
}

static void *engine_main(void *arg)
{
    imdbs *s = arg;
    uint32_t tick_ms = s->o.tick_ms ? s->o.tick_ms : 100;
    pthread_mutex_lock(&s->mu);
    uint64_t last_tick = imdb_mono_ns();
    while (!s->stopping) {
        /* the tick on its own clock, whatever wakes this thread: a connection's every send broadcasts the condition
         * (a reader draining a large result or a COPY TO), and a wait that never timed out once starved the tick (the
         * transaction timeouts, maintenance, a role change's logins: N1d's review, 2026-11-17) */
        if (ms_since(last_tick) >= tick_ms) {
            pthread_mutex_unlock(&s->mu);
            tick(s);
            pthread_mutex_lock(&s->mu);
            s->n.ticks++;
            last_tick = imdb_mono_ns();
            continue;
        }
        rq *r = pick(s);
        /* group commit: nothing runnable: the group made durable before the wait (s->mu dropped: the sync is I/O) */
        if (!r && imdb_group_pending(s->db) && !s->db->failed && !atomic_load(&g_no_idle_sync)) {
            pthread_mutex_unlock(&s->mu);
            imdb_err eg = {0};
            bool bad = imdb_group_sync(s->db, &eg) != IMDB_OK;
            pthread_mutex_lock(&s->mu);
            if (bad) group_fail(s);
            continue;
        }
        if (s->db->failed && imdb_group_pending(s->db) && !atomic_load(&s->group_failed)) group_fail(s); /* an engine sync's */
        if (!r) { /* nothing runnable: wait for work, at most until the next tick is due */
            uint64_t due = last_tick + (uint64_t)tick_ms * 1000000u, now = imdb_mono_ns();
            uint64_t left = due > now ? due - now : 0;
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_sec += (time_t)(left / 1000000000u);
            ts.tv_nsec += (long)(left % 1000000000u);
            ts.tv_sec += ts.tv_nsec / 1000000000L;
            ts.tv_nsec %= 1000000000L;
            pthread_cond_timedwait(&s->cv, &s->mu, &ts);
            continue;
        }
        conn *c = r->c;
        c->running = true;
        if (s->last != c) s->last = c, s->last_since = imdb_mono_ns();
        pthread_mutex_unlock(&s->mu);
        bool ended = run(s, r);
        pthread_mutex_lock(&s->mu);
        c->running = false;
        if (ended) {
            if (r->type != RQ_CLOSE) c->txstate = ready_state(c); /* N1e stage two: SESSIONS' state */
            if (atomic_load(&r->killed) && c->ses_open) imdb_session_cancel_held(&c->ses, false); /* its hold ends with it */
            c->rh = r->next;
            if (!c->rh) c->rt = NULL;
            c->nq--;
            qb_move(c, -(int64_t)r->len);
            if (r->type == RQ_CLOSE) c->closed = true; /* (a request counted when its READY was queued: run) */
            rq_free(r);
            pthread_cond_broadcast(&s->cv); /* a connection waits for its close, or for room in its queue */
            wake(c->wake[1]);
        }
    }
    /* group commit: a pending group made durable before the stop (its held replies then go out with the rest) */
    if (imdb_group_pending(s->db) && !s->db->failed) {
        pthread_mutex_unlock(&s->mu);
        imdb_err eg = {0};
        bool bad = imdb_group_sync(s->db, &eg) != IMDB_OK;
        pthread_mutex_lock(&s->mu);
        if (bad) group_fail(s);
    } else if (s->db->failed && imdb_group_pending(s->db) && !atomic_load(&s->group_failed)) {
        group_fail(s);
    }
    /* the stop: queued requests dropped, every session closed (an open transaction rolled back) */
    for (conn *c = s->conns; c; c = c->next) {
        for (rq *r = c->rh, *nx; r; r = nx) nx = r->next, rq_free(r);
        qb_move(c, -(int64_t)c->qbytes);
        c->rh = c->rt = NULL, c->nq = 0;
        pgx_hold_free_locked(c); /* slice 2b; P1: mu held here */
        if (c->ses_open) imdb_session_close(&c->ses);
        c->ses_open = false;
        c->closed = true;
        wake(c->wake[1]);
    }
    s->engine_done = true;
    pthread_cond_broadcast(&s->cv);
    pthread_mutex_unlock(&s->mu);
    return NULL;
}

/* ---- a connection's thread ---- */
/* N1c: a connection's bytes over its socket or its TLS session alike: >0 bytes, 0 the peer closed, -1 a failure,
 * IMDBT_WANT_READ or IMDBT_WANT_WRITE for the poll (TLS may want either for either) */
static ssize_t raw_read(conn *c, void *p, size_t n)
{
    if (c->tls) return imdbt_read(c->tls, p, n);
    ssize_t k = recv(c->fd, p, n, 0);
    if (k < 0) return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR ? IMDBT_WANT_READ : -1;
    return k;
}

static ssize_t raw_write(conn *c, const void *p, size_t n)
{
    if (c->tls) return imdbt_write(c->tls, p, n);
    if (c->s->o.test_write_max && n > c->s->o.test_write_max) n = c->s->o.test_write_max; /* (tests: a reader's pace shown) */
    ssize_t k = send(c->fd, p, n, MSG_NOSIGNAL);
    if (k < 0) return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR ? IMDBT_WANT_WRITE : -1;
    return k;
}

/* N2a slice 1: a v3 connection's translated bytes written: >0 some went, 0 none waiting, IMDBT_WANT_* the socket full, -1 */
static ssize_t pg_flush(conn *c)
{
    ssize_t sent = 0;
    for (;;) {
        size_t n;
        const uint8_t *p = pgfe_out_peek(c->pg, &n);
        if (!n) return sent;
        ssize_t k = raw_write(c, p, n);
        if (k <= 0) return k == IMDBT_WANT_READ || k == IMDBT_WANT_WRITE ? (sent ? sent : k) : -1;
        pgfe_out_drop(c->pg, (size_t)k);
        c->sent_total += (uint64_t)k; /* the trickle floor's count: a v3 connection's written bytes, never the replies taken */
        sent += k;
    }
}

/* a connection's bytes: its socket's, or (N2a slice 1) once a v3 one has logged in, its translation's: IMDBWIR1 request
 * frames made of the v3 messages it reads, IMDBWIR1 replies taken into v3 messages it writes (pgfe.h) */
static ssize_t c_read(conn *c, void *p, size_t n)
{
    if (!c->pg) return raw_read(c, p, n);
    for (;;) {
        if (pgfe_in_pending(c->pg)) return (ssize_t)pgfe_in_take(c->pg, p, n);
        if (pgfe_failed(c->pg)) return -1;
        if (pgfe_in_closed(c->pg)) return IMDBT_WANT_READ; /* Terminate (or its error) served: nothing more is read */
        size_t room = pgfe_in_room(c->pg);
        uint8_t tmp[16384];
        if (room > sizeof tmp) room = sizeof tmp;
        if (!room) return IMDBT_WANT_READ;
        ssize_t k = raw_read(c, tmp, room);
        if (k <= 0) return k;
        pgfe_in_feed(c->pg, tmp, (size_t)k);
    }
}

static ssize_t c_write(conn *c, const void *p, size_t n)
{
    if (!c->pg) return raw_write(c, p, n);
    ssize_t f = pg_flush(c);
    if (f < 0 && f != IMDBT_WANT_READ && f != IMDBT_WANT_WRITE) return -1;
    size_t took = pgfe_out_feed(c->pg, p, n);
    if (pgfe_failed(c->pg)) return -1;
    f = pg_flush(c);
    if (f < 0 && f != IMDBT_WANT_READ && f != IMDBT_WANT_WRITE) return -1;
    return took ? (ssize_t)took : f == IMDBT_WANT_READ ? IMDBT_WANT_READ : IMDBT_WANT_WRITE;
}

/* until the socket can do what a want asks, the deadline, the stop or a wake-up; -1 past the deadline or at the stop */
static int c_wait(conn *c, ssize_t want, uint64_t deadline)
{
    uint64_t now = imdb_mono_ns();
    if (now >= deadline || c->s->stopping) return -1;
    struct pollfd pf[2] = {{c->fd, (short)(want == IMDBT_WANT_WRITE ? POLLOUT : POLLIN), 0}, {c->wake[0], POLLIN, 0}};
    if (poll(pf, 2, (int)((deadline - now) / 1000000u) + 1) < 0 && errno != EINTR) return -1;
    if (pf[1].revents) drain(c->wake[0]);
    return 0;
}

/* reads exactly n bytes before the deadline */
static int read_full(conn *c, uint8_t *p, size_t n, uint64_t deadline)
{
    size_t got = 0;
    while (got < n) {
        ssize_t k = c_read(c, p + got, n - got);
        if (k > 0) got += (size_t)k;
        else if (k == 0 || k == -1 || c_wait(c, k, deadline)) return -1;
    }
    return 0;
}

static int write_full(conn *c, const uint8_t *p, size_t n, uint64_t deadline)
{
    size_t put = 0;
    while (put < n) {
        ssize_t k = c_write(c, p + put, n - put);
        if (k > 0) put += (size_t)k;
        else if (k == 0 || k == -1 || c_wait(c, k, deadline)) return -1;
    }
    return 0;
}

/* N1c: a TCP connection's TLS handshake inside pre-auth's budget (ALPN, TLS 1.3 alone: tls.c) */
static bool handshake(conn *c, uint64_t deadline)
{
    for (;;) {
        imdb_err e = {0};
        int r = imdbt_handshake(c->tls, &e);
        if (r == IMDB_OK) return true;
        if (r != IMDBT_WANT_READ && r != IMDBT_WANT_WRITE) return false;
        if (c_wait(c, r, deadline)) return false;
    }
}

/* a login whose proof is good, admitted (under the lock it takes): a role's connections at once and the slots kept for
 * superusers (N1e stage two: past either, refused after its verdict: c->refuse), its role's tally, the role its session
 * acts as. Before its verdict is written (2b-2b), so whatever the client does on reading it finds the session listed */
static bool admit_current(imdbs *s, conn *c, uint32_t rid, const char *name,
                          const uint8_t stored[IMDBW_KEY], const uint8_t server_key[IMDBW_KEY])
{
    pthread_mutex_lock(&s->mu);
    /* The proof used a previous snapshot. Revalidate just this login, not an unrelated
     * role's change. logins_make preserves the role catalog's ascending id order. */
    const logins *l = s->lg; /* cannot be replaced while mu is held */
    uint32_t lo = 0, hi = l ? l->n : 0;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (l->e[mid].id < rid) lo = mid + 1;
        else hi = mid;
    }
    if (!l || lo == l->n || l->e[lo].id != rid || strcmp(l->e[lo].name, name) ||
        !imdb_ct_eq(l->e[lo].v.stored, stored, IMDBW_KEY) ||
        !imdb_ct_eq(l->e[lo].v.server, server_key, IMDBW_KEY)) {
        pthread_mutex_unlock(&s->mu);
        return false; /* the ordinary auth refusal; never enter a role tally */
    }
    bool super = l->e[lo].super;
    if (!super) {
        uint32_t mine = 0, cap = s->o.role_conns == IMDBS_NONE ? UINT32_MAX : s->o.role_conns ? s->o.role_conns : 32;
        uint32_t maxc = s->o.max_conns ? s->o.max_conns : 256;
        uint32_t keep = s->o.su_reserve == IMDBS_NONE ? 0 : s->o.su_reserve ? s->o.su_reserve : 4;
        for (conn *o = s->conns; o; o = o->next) mine += o != c && o->role == rid && !o->closed;
        if (mine >= cap) c->refuse = "too many connections for this role (--role-conns)";
        else if ((uint64_t)s->nconns + keep > maxc)
            c->refuse = "the remaining connection slots are reserved for superusers (--superuser-reserve)";
    }
    if (!c->refuse) {
        tal_join(s, c, rid); /* N1e stage two: its role's shares (an entry a connection: never short; if it were, the login
                              * is refused, never left outside its role's shares) */
        if (!c->tal) c->refuse = "the server could not account for this role's connection";
    }
    if (!c->refuse) { /* N1e: the role its session acts as (a refused login's acts as none) */
        c->role = rid;
        c->super = super;
        c->login_ns = imdb_mono_ns(); /* N1e stage two: SESSIONS' age */
    }
    pthread_mutex_unlock(&s->mu);
    return true; /* a correct, current login; a capacity refusal is still reported separately */
}

/* tests (the 11-24 review's checks/admission.c, in the suite): admit_current on a connection of the test's own (never in
 * the list) against the server's logins as they stand: 1 admitted (its superuser flag in *super), 2 proven but refused for
 * capacity, 0 the refusal; its tally left at once (under mu, as reap leaves it) */
int imdbs_test_admit(imdbs *s, uint32_t rid, const char *name, const uint8_t stored[IMDBW_KEY],
                     const uint8_t server_key[IMDBW_KEY], bool *super)
{
    conn *c = imdbw_alloc(1, sizeof *c);
    if (!c) return -1;
    c->s = s, c->fd = -1, c->wake[0] = c->wake[1] = -1;
    bool ok = admit_current(s, c, rid, name, stored, server_key);
    int rc = !ok ? 0 : c->refuse ? 2 : 1;
    if (super) *super = c->super;
    pthread_mutex_lock(&s->mu);
    if (c->tal) tal_leave(c);
    pthread_mutex_unlock(&s->mu);
    imdbw_free(c);
    return rc;
}

/* §3, §4: the hello's head (a later version answered with ours, then closed), the hello, the challenge (a known role's
 * salt and count, or an unknown name's from the secret: one path, the same work), the proof, the verdict */
static bool authenticate(conn *c)
{
    imdbs *s = c->s;
    uint64_t deadline = imdb_mono_ns() + (uint64_t)(s->o.preauth_ms ? s->o.preauth_ms : 10000) * 1000000u;
    uint8_t hello[IMDBW_HELLO_LEN], chb[IMDBW_CHALLENGE_LEN], proof[IMDBW_PROOF_LEN], am[IMDBW_AUTHMSG_LEN];
    uint8_t sig[IMDBW_KEY], vb[IMDBW_VERDICT_LEN];
    uint32_t version;
    imdb_err e = {0};
    /* N1c: on TCP, TLS first (nothing in the clear) */
    if (c->tls && !handshake(c, deadline)) return false;
    if (read_full(c, hello, IMDBW_PREAUTH_HEAD, deadline) || imdbw_preauth_head(hello, &version, &e)) return false;
    if (version != 1) { /* a version this server does not speak: its own head, then the close */
        uint8_t mine[IMDBW_PREAUTH_HEAD];
        imdbw_version_put(mine);
        write_full(c, mine, sizeof mine, deadline);
        return false;
    }
    imdbw_hello h;
    if (read_full(c, hello + IMDBW_PREAUTH_HEAD, IMDBW_HELLO_LEN - IMDBW_PREAUTH_HEAD, deadline) ||
        imdbw_hello_get(hello, &h, &e))
        return false;
    /* §8f (decided 2026-11-18): the AuthMessage's binding is the one the hello names (its type covered by the proof, the
     * hello's bytes in the AuthMessage): none on the socket; on TCP the TLS exporter (RFC 9266: a proof made over
     * another TLS session, a relay's, fails) or, where this server allows it (--channel-binding any), the hash of its
     * certificate (RFC 5929: a relay holding the server's key passes it). A type refused costs what a wrong password
     * does (the same messages, no login looked up) and is answered by name, the verdict's code 2, its proof unchecked */
    uint8_t cb = (uint8_t)h.flags, binding[IMDBW_KEY] = {0};
    bool cb_refused = c->tls ? cb == IMDBW_CB_NONE || (cb == IMDBW_CB_ENDPOINT && !s->o.cb_any) : cb != IMDBW_CB_NONE;
    if (c->tls && !cb_refused &&
        (cb == IMDBW_CB_EXPORTER ? imdbt_binding(c->tls, binding) : imdbt_endpoint(c->tls, binding)))
        return false;
    logins *l = cb_refused ? NULL : logins_take(s);
    const login *lo = NULL;
    for (uint32_t i = 0; l && i < l->n && !lo; i++)
        if (!strcmp(l->e[i].name, h.user)) lo = &l->e[i];
    imdbw_challenge ch;
    memset(&ch, 0, sizeof ch);
    ch.version = 1;
    uint8_t stored[IMDBW_KEY], server_key[IMDBW_KEY];
    uint8_t fake[16]; /* made on both paths: an unknown name costs what a known one does (the HMAC included) */
    imdbw_fake_salt(s->o.secret, h.user, fake);
    if (lo) {
        ch.salt_len = lo->v.salt_len;
        memcpy(ch.salt, lo->v.salt, lo->v.salt_len);
        ch.iter = lo->v.iter;
        memcpy(stored, lo->v.stored, IMDBW_KEY);
        memcpy(server_key, lo->v.server, IMDBW_KEY);
    } else { /* no such login (no role, no LOGIN, no verifier, no SUPERUSER until N1e): the same messages, the same work */
        ch.salt_len = 16;
        memcpy(ch.salt, fake, sizeof fake);
        ch.iter = IMDB_SCRAM_ITER_NEW;
        memset(stored, 0x5a, sizeof stored);
        memset(server_key, 0xa5, sizeof server_key);
    }
    uint32_t rid = lo ? lo->id : 0;
    logins_put(s, l); /* the keys are copied: the snapshot may go */
    bool ok = !imdb_random(ch.nonce, sizeof ch.nonce, &e) && !imdbw_challenge_put(&ch, chb) &&
              !write_full(c, chb, sizeof chb, deadline) && !read_full(c, proof, sizeof proof, deadline);
    bool decided = false; /* 2b-2b: a verdict decided: counted before it is written, as its admission is */
    if (ok) {
        imdbw_auth_message(c->tls ? IMDBW_EP_TCP : IMDBW_EP_UNIX, hello, chb, binding, am);
        bool proven = imdbw_scram_server(stored, server_key, am, proof, sig);
        ok = proven && rid != 0 && !cb_refused && admit_current(s, c, rid, h.user, stored, server_key);
        pthread_mutex_lock(&s->mu);
        if (ok) {
            s->n.logins++;
            s->n.logins_endpoint += cb == IMDBW_CB_ENDPOINT; /* §8f: the weaker binding's logins, counted */
            s->n.role_refused += c->refuse != NULL;
        } else {
            s->n.refusals++;
            s->n.cb_refused += cb_refused;
        }
        pthread_mutex_unlock(&s->mu);
        decided = true;
        imdbw_verdict v;
        memset(&v, 0, sizeof v);
        v.code = cb_refused ? IMDBW_VERDICT_BINDING : ok ? IMDBW_VERDICT_OK : IMDBW_VERDICT_REFUSED;
        if (ok) memcpy(v.sig, sig, IMDBW_KEY);
        if (imdbw_verdict_put(&v, vb) || write_full(c, vb, sizeof vb, deadline)) ok = false; /* (admitted: its end, as any) */
        test_hold();
    }
    imdb_wipe(stored, sizeof stored);
    imdb_wipe(server_key, sizeof server_key);
    imdb_wipe(sig, sizeof sig);
    if (!decided) { /* a login that ended before its verdict (the network, the nonce): a refusal, as before */
        pthread_mutex_lock(&s->mu);
        s->n.refusals++;
        pthread_mutex_unlock(&s->mu);
    }
    return ok;
}


/* N2a slice 1: a v3 connection's login (pg-slice1.md): its startup (SSLRequest and GSSENCRequest answered N, a
 * CancelRequest a later slice's: closed unanswered), then SCRAM-SHA-256 over SASL against the logins the engine thread
 * publishes, an unknown name the same messages and work with the mock salt (authenticate's rule), a wrong proof one
 * error; AuthenticationOk once admitted, its translation set (the SESSION frame brings the ParameterStatus messages,
 * BackendKeyData and ReadyForQuery) */
static int pg_read_msg(conn *c, uint8_t want, uint8_t *body, uint32_t cap, uint32_t *n, uint64_t deadline)
{
    uint8_t h[5];
    if (read_full(c, h, 5, deadline) || h[0] != want) return -1;
    uint32_t len = (uint32_t)h[1] << 24 | (uint32_t)h[2] << 16 | (uint32_t)h[3] << 8 | h[4];
    if (len < 4 || len - 4 > cap) return -1;
    *n = len - 4;
    return read_full(c, body, *n, deadline);
}

static bool pg_send(conn *c, imdbw_buf *b, uint64_t deadline)
{
    bool ok = !b->err && !write_full(c, b->p, b->len, deadline);
    imdbw_buf_reset(b);
    return ok;
}

/* N2a slice 3b: PostgreSQL's CancelRequest (in plaintext, as libpq 14's and pgjdbc's, or inside TLS): the v3 session whose
 * BackendKeyData it names (its id and key, the key compared in constant time) has its running statement cancelled, as
 * IMDBWIR1's CANCEL does; a statement only queued, an idle session or no match: nothing. Never
 * answered (PostgreSQL's: the connection closed) */
static void pg_cancel(imdbs *s, uint32_t pid, uint32_t key)
{
    pthread_mutex_lock(&s->mu);
    for (conn *o = s->conns; o; o = o->next) {
        if (!o->pgv || !o->pgkey_set || (uint32_t)o->id != pid) continue; /* (BackendKeyData's pid: the id's low 32 bits) */
        uint8_t a[4], b[4];
        memcpy(a, &o->pgkey, 4), memcpy(b, &key, 4);
        if (!imdb_ct_eq(a, b, 4)) break;
        if (o->cin == CIN_OPEN && !o->cin_end && !o->cin_err) { /* PGCOPY: a COPY whose data arrives: refused by its own
                                                                  * thread at its next turn (it writes the spool outside mu) */
            o->cin_cxl = true;
            wake(o->wake[1]);
        } else if (o->running && o->ses_open) {
            imdb_session_cancel(&o->ses);
            s->n.cancels++;
            pthread_cond_broadcast(&s->cv);
        }
        break;
    }
    pthread_mutex_unlock(&s->mu);
}

static bool pg_login(conn *c)
{
    imdbs *s = c->s;
    uint64_t deadline = imdb_mono_ns() + (uint64_t)(s->o.preauth_ms ? s->o.preauth_ms : 10000) * 1000000u;
    uint8_t *pkt = imdbw_alloc(PGFE_STARTUP_MAX, 1);
    if (!pkt) return false;
    imdbw_buf b;
    imdbw_buf_init(&b);
    pgfe_startup st;
    imdb_err e = {0};
    bool ok = false, decided = false;
    for (int tries = 0; tries < 3; tries++) { /* SSLRequest and GSSENCRequest each once at most before the startup */
        uint8_t lb[4];
        if (read_full(c, lb, 4, deadline)) goto out;
        uint32_t len = (uint32_t)lb[0] << 24 | (uint32_t)lb[1] << 16 | (uint32_t)lb[2] << 8 | lb[3];
        if (len < 8 || len > PGFE_STARTUP_MAX || read_full(c, pkt, len - 4, deadline)) goto out;
        if (pgfe_startup_get(pkt, len - 4, &st, &e)) {
            pgfe_put_error(&b, true, e.code == IMDB_ERR_UNSUPPORTED ? "0A000" : "08P01", e.msg);
            pg_send(c, &b, deadline);
            goto out;
        }
        if ((st.code == PGFE_SSL_REQUEST || st.code == PGFE_GSSENC_REQUEST) && c->tls) { /* inside TLS: PostgreSQL 14's
                                                                                          * refusal of either (raw/rawtls-pg.out) */
            pgfe_put_error(&b, true, "0A000", st.code == PGFE_SSL_REQUEST ? "unsupported frontend protocol 1234.5679: server supports 3.0 to 3.0"
                                                                          : "unsupported frontend protocol 1234.5680: server supports 3.0 to 3.0");
            pg_send(c, &b, deadline);
            goto out;
        }
        if (st.code == PGFE_SSL_REQUEST && c->tcp) { /* N2a slice 3b: S, then TLS 1.3 by the v3 context */
            uint8_t pk;
            if (recv(c->fd, &pk, 1, MSG_PEEK | MSG_DONTWAIT) > 0) { /* bytes sent before the answer (CVE-2021-23214's
                                                                       * rule): never read as the TLS session's */
                pgfe_put_error(&b, true, "08P01", "received unencrypted data after SSL request");
                pg_send(c, &b, deadline);
                goto out;
            }
            imdb_err te = {0};
            if (write_full(c, (const uint8_t *)"S", 1, deadline) || imdbt_new(s->pgtls, c->fd, NULL, &c->tls, &te)) goto out;
            if (!handshake(c, deadline)) goto out; /* (ALPN none or "postgresql", TLS 1.3 alone: tls.c) */
            continue;
        }
        if (st.code == PGFE_SSL_REQUEST || st.code == PGFE_GSSENC_REQUEST) { /* the socket: no TLS (nor GSSAPI) on it */
            if (write_full(c, (const uint8_t *)"N", 1, deadline)) goto out;
            continue;
        }
        break;
    }
    if (st.code == PGFE_CANCEL_REQUEST) { /* slice 3b: served, never answered (in plaintext or inside TLS: PostgreSQL's) */
        pg_cancel(s, st.cancel_pid, st.cancel_key);
        c->cancelreq = true; /* (its end its own cause, never unauth: D40 #24) */
        decided = true; /* (not a refused login) */
        goto out;
    }
    if (st.code != PGFE_PROTO_30) goto out; /* three requests in a row */
    if (c->tcp && !c->tls) { /* N2a slice 3b: a startup in plaintext on TCP refused before any SASL (PostgreSQL's hostssl rule
                              * and its words) */
        char m[300];
        snprintf(m, sizeof m, "no pg_hba.conf entry for host \"%s\", user \"%s\", database \"%s\", no encryption", c->addr, st.user,
                 st.database);
        pgfe_put_error(&b, true, "28000", m);
        pg_send(c, &b, deadline);
        goto out;
    }
    logins *l = logins_take(s);
    const login *lo = NULL;
    for (uint32_t i = 0; l && i < l->n && !lo; i++)
        if (!strcmp(l->e[i].name, st.user)) lo = &l->e[i];
    uint8_t stored[IMDBW_KEY], server_key[IMDBW_KEY], salt[IMDB_SCRAM_SALT_MAX], fake[16]; /* a verifier's salt: at most its bound */
    uint32_t iter = IMDB_SCRAM_ITER_NEW;
    size_t saltlen = 16;
    imdbw_fake_salt(s->o.secret, st.user, fake); /* made on both paths: an unknown name costs what a known one does */
    if (lo) {
        saltlen = lo->v.salt_len;
        if (saltlen > sizeof salt) saltlen = sizeof salt; /* (the decoder holds it within; never past the buffer) */
        memcpy(salt, lo->v.salt, saltlen);
        iter = lo->v.iter;
        memcpy(stored, lo->v.stored, IMDBW_KEY);
        memcpy(server_key, lo->v.server, IMDBW_KEY);
    } else {
        memcpy(salt, fake, sizeof fake);
        memset(stored, 0x5a, sizeof stored);
        memset(server_key, 0xa5, sizeof server_key);
    }
    uint32_t rid = lo ? lo->id : 0;
    logins_put(s, l); /* the keys are copied: the snapshot may go (lo with it) */
    /* the list, ended by an empty name; N2a slice 3b: over TLS SCRAM-SHA-256-PLUS first (tls-server-end-point: the
     * certificate's hash), alone under --pg-channel-binding require */
    static const char mechs[] = "SCRAM-SHA-256\0", mplus[] = "SCRAM-SHA-256-PLUS\0SCRAM-SHA-256\0", monly[] = "SCRAM-SHA-256-PLUS\0";
    uint8_t ep[32];
    bool plus = c->tls && imdbt_ctx_endpoint_ok(s->pgtls) && imdbt_endpoint(c->tls, ep) == 0;
    bool only = plus && s->o.pg_cb_require;
    if (only) pgfe_put_auth(&b, 10, monly, sizeof monly);
    else if (plus) pgfe_put_auth(&b, 10, mplus, sizeof mplus);
    else pgfe_put_auth(&b, 10, mechs, sizeof mechs);
    pgfe_scram sc;
    uint32_t n = 0;
    bool proven = false;
    char sfinal[64];
    memset(&sc, 0, sizeof sc);
    bool cbref = false;
    if (!pg_send(c, &b, deadline) || pg_read_msg(c, 'p', pkt, PGFE_SASL_MAX + 64, &n, deadline) ||
        (only && (n < 19 || memcmp(pkt, "SCRAM-SHA-256-PLUS", 19)) && /* (its NUL compared too) */
         (cbref = true, memcpy(sc.code, "08P01", 6), imdb_fail(&e, IMDB_ERR_AUTH, "client selected an invalid SASL authentication mechanism"))) ||
        pgfe_scram_first(&sc, pkt, n, salt, saltlen, iter, plus ? ep : NULL, &e)) {
        if (e.msg[0]) pgfe_put_error(&b, true, sc.code[0] ? sc.code : "28000", e.msg), pg_send(c, &b, deadline);
        if (cbref || sc.bindref) {
            pthread_mutex_lock(&s->mu);
            s->n.pg_cb_refused++;
            pthread_mutex_unlock(&s->mu);
        }
        goto wipe;
    }
    pgfe_put_auth(&b, 11, sc.first, sc.flen);
    if (!pg_send(c, &b, deadline) || pg_read_msg(c, 'p', pkt, PGFE_SASL_MAX, &n, deadline) ||
        pgfe_scram_final(&sc, pkt, n, stored, server_key, &proven, sfinal, &e)) {
        if (e.msg[0]) pgfe_put_error(&b, true, sc.code[0] ? sc.code : "28000", e.msg), pg_send(c, &b, deadline);
        if (sc.bindref) {
            pthread_mutex_lock(&s->mu);
            s->n.pg_cb_refused++;
            pthread_mutex_unlock(&s->mu);
        }
        goto wipe;
    }
    /* the 11-24 review's rule, as authenticate's: admitted against the logins as they stand, its superuser flag theirs */
    ok = proven && rid != 0 && admit_current(s, c, rid, st.user, stored, server_key);
    pthread_mutex_lock(&s->mu);
    if (ok) {
        s->n.logins++;
        s->n.role_refused += c->refuse != NULL;
        s->n.pg_tls_plus += c->tls && sc.plus; /* N2a slice 3b: over TLS, by binding */
        s->n.pg_tls_unbound += c->tls && !sc.plus;
    } else {
        s->n.refusals++;
    }
    pthread_mutex_unlock(&s->mu);
    decided = true;
    if (ok) {
        uint32_t key = 0;
        if (imdb_random(&key, sizeof key, &e)) ok = false; /* (slice 3b: never a key one could guess: the login fails) */
        if (ok) { /* (a CancelRequest finds it from here on) */
            pthread_mutex_lock(&s->mu);
            c->pgkey = key, c->pgkey_set = true;
            pthread_mutex_unlock(&s->mu);
        }
        pgfe_put_auth(&b, 12, sfinal, strlen(sfinal));
        pgfe_put_auth(&b, 0, NULL, 0);
        ok = ok && pg_send(c, &b, deadline);
        /* slice 3b: its settings applied by the engine thread at the session's open (pg_startup), which reports them */
        if (ok && st.nset && (c->ps = imdbw_alloc(1, sizeof st))) memcpy(c->ps, &st, sizeof st);
        else if (ok && st.nset) ok = false;
        if (ok && !(c->pg = pgfe_new((uint32_t)c->id, key, st.user, "", c->super))) ok = false;
        static const char *const rep0[4] = {"UTC", "ISO, MDY", "", "off"}; /* what the login's ParameterStatus says */
        for (int k = 0; k < 4; k++) snprintf(c->rep[k], sizeof c->rep[k], "%s", rep0[k]);
    } else {
        char m[160];
        snprintf(m, sizeof m, "password authentication failed for user \"%s\"", st.user);
        pgfe_put_error(&b, true, "28P01", m);
        pg_send(c, &b, deadline);
    }
    test_hold();
wipe:
    imdb_wipe(stored, sizeof stored), imdb_wipe(server_key, sizeof server_key), imdb_wipe(sfinal, sizeof sfinal);
    imdb_wipe(&sc, sizeof sc);
out:
    if (!decided) {
        pthread_mutex_lock(&s->mu);
        s->n.refusals++;
        pthread_mutex_unlock(&s->mu);
    }
    imdbw_buf_free(&b);
    imdbw_free(pkt);
    return ok;
}
/* under mu: the connection's end queued behind what runs (its queued requests dropped when its client is gone) */
static void queue_close(conn *c, bool drop)
{
    imdbs *s = c->s;
    if (drop) {
        rq *keep = c->running ? c->rh : NULL; /* the running one ends at its next boundary (gone) */
        for (rq *r = keep ? keep->next : c->rh, *nx; r; r = nx) {
            nx = r->next;
            c->nq--;
            qb_move(c, -(int64_t)r->len);
            rq_free(r);
        }
        if (keep) keep->next = NULL;
        c->rh = c->rt = keep;
    }
    if (c->close_queued) return;
    rq *r = imdbw_alloc(1, sizeof *r);
    if (!r) { /* no memory for the close: the session ends at the stop */
        c->gone = true;
        return;
    }
    r->c = c;
    r->type = RQ_CLOSE;
    if (c->rt) c->rt->next = r;
    else c->rh = r;
    c->rt = r;
    c->nq++;
    c->close_queued = true;
    pthread_cond_broadcast(&s->cv);
}

/* the client left or broke the protocol: its running statement cancelled, its queued requests dropped, its session's end
 * queued; no further reply is queued for it */
static void leave(conn *c)
{
    imdbs *s = c->s;
    pthread_mutex_lock(&s->mu);
    c->gone = true;
    if (c->cin == CIN_OPEN && !c->cin_end) cin_drop(s, c); /* N1d: its COPY's spool, still this thread's: freed at once */
    if (c->running && c->ses_open) {
        imdb_session_cancel(&c->ses);
        s->n.leave_cancels++;
    }
    queue_close(c, true);
    pthread_mutex_unlock(&s->mu);
}

/* a frame the connection itself answers or refuses, appended behind the replies queued */
static void conn_queue(conn *c, imdbw_buf *b, bool pass);
static void conn_put(conn *c, const imdbw_msg *m)
{
    imdbw_buf b;
    imdbw_buf_init(&b);
    imdbw_msg_put(&b, m, NULL);
    conn_queue(c, &b, m->type == IMDBW_PONG || m->type == IMDBW_SESSIONS_LIST || m->type == IMDBW_KILL_DONE ||
                          m->type == IMDBW_SESSION); /* (an ERROR never) */
}

/* PGCOPY: v3 bytes the connection itself answers with (PGO_RAW: pgfe passes them through whole), as conn_put's */
static void conn_put_raw(conn *c, const imdbw_buf *t)
{
    imdbw_buf b;
    imdbw_buf_init(&b);
    if (t->err) b.err = true;
    else pgfe_put_frame(&b, PGO_RAW, t->p, t->len);
    conn_queue(c, &b, false);
}

/* PGCOPY: the connection thread's answer to a message of another kind inside a COPY's data (PostgreSQL 14's ERROR and
 * FATAL); the caller ends the connection (a protocol error: leave(), the COPY's spool freed, never run) */
static void pg_conn_sync_lost(conn *c, char type)
{
    imdbw_buf t;
    imdbw_buf_init(&t);
    pg_sync_lost(&t, type);
    conn_put_raw(c, &t);
    imdbw_buf_free(&t);
}

/* conn_put's and conn_put_raw's frames, b's bytes taken (none when b failed) */
static void conn_queue(conn *c, imdbw_buf *b, bool pass)
{
    imdbs *s = c->s;
    outbuf *o = b->err ? NULL : imdbw_alloc(1, sizeof *o);
    if (!o) {
        imdbw_buf_free(b);
        return;
    }
    o->p = b->p, o->len = b->len, o->oot = true;
    o->pass = pass;
    pthread_mutex_lock(&s->mu);
    c->oot += o->len; /* N1e stage two */
    if (c->oot > s->n.oot_peak) s->n.oot_peak = c->oot;
    if (c->ot) c->ot->next = o;
    else c->oh = o;
    c->ot = o;
    pend_move(s, c, (int64_t)o->len);
    pthread_mutex_unlock(&s->mu);
}

/* N1d: a COPY frame from the client (its connection's thread): its data into the spool while it arrives, dropped while
 * the COPY's refusal reads it to its end; false when no COPY expects it (the stream no longer says whose bytes they are) */
static bool copy_frame(conn *c, const imdbw_msg *m)
{
    imdbs *s = c->s;
    uint64_t bound = s->o.copy_spool ? s->o.copy_spool : (4ull << 30);
    /* 2b-3: the spool disk read at every frame of data (everyone's: a spool never takes the disk's last space) */
    bool dlow = m->type == IMDBW_COPY_DATA && s->o.disk_headroom && s->spool_dfd >= 0 && disk_low(s, IMDBSP_FREE_SPOOL, m->dlen);
    pthread_mutex_lock(&s->mu);
    if (c->cin == CIN_NONE || (c->cin == CIN_OPEN && c->cin_end)) { /* (after its end: data no COPY expects) */
        pthread_mutex_unlock(&s->mu);
        return false;
    }
    c->cin_last = imdb_mono_ns();
    if (c->cin == CIN_DISCARD) { /* refused and answered: dropped to the client's end, then no COPY */
        if (m->type != IMDBW_COPY_DATA) c->cin = CIN_NONE;
        pthread_mutex_unlock(&s->mu);
        return true;
    }
    if (m->type != IMDBW_COPY_DATA) { /* the client's end: the request runnable again */
        if (m->type == IMDBW_COPY_FAIL && !c->cin_err) {
            const imdbw_text *t = m->ntexts ? &m->texts[0] : NULL;
            int keep = t ? (int)imdbw_utf8_fit(t->p, t->len, IMDBW_MESSAGE_MAX - 64) : 0;
            if (c->pg) /* PGCOPY: PostgreSQL 14's words (its 57014 too) */
                snprintf(c->cin_msg, sizeof c->cin_msg, "COPY from stdin failed: %.*s", keep, t ? (const char *)t->p : "");
            else
                snprintf(c->cin_msg, sizeof c->cin_msg, "COPY ... FROM STDIN failed by its client: %.*s", keep,
                         t ? (const char *)t->p : "");
            c->cin_err = IMDB_ERR_CANCELLED;
            cin_drop(s, c);
        }
        c->cin_end = true;
        pthread_cond_broadcast(&s->cv);
        pthread_mutex_unlock(&s->mu);
        return true;
    }
    if (c->cin_err) { /* refused, its answer not yet sent: dropped */
        pthread_mutex_unlock(&s->mu);
        return true;
    }
    if (dlow) { /* 2b-3: an upload past the spool disk's headroom, a superuser's too (its spool's): refused, never run */
        snprintf(c->cin_msg, sizeof c->cin_msg, "COPY ... FROM STDIN: the server's spool disk is below its headroom "
                 "(--disk-headroom): the upload is refused; the rest is read and dropped");
        c->cin_err = IMDB_ERR_LIMIT;
        s->n.copy_limits++;
        s->n.disk_refused++;
        cin_drop(s, c);
        pthread_cond_broadcast(&s->cv);
        pthread_mutex_unlock(&s->mu);
        return true;
    }
    if (s->spool_held + m->dlen <= bound && !role_spool_room(s, c, m->dlen)) { /* 2b-2a: its role's share */
        snprintf(c->cin_msg, sizeof c->cin_msg, "COPY ... FROM STDIN: its data passed its role's spool share (--role-copy-spool: "
                 "every spool of the role's connections at once); the rest is read and dropped");
        c->cin_err = IMDB_ERR_LIMIT;
        s->n.copy_limits++;
        s->n.role_spool_limits++;
        cin_drop(s, c);
        pthread_cond_broadcast(&s->cv);
        pthread_mutex_unlock(&s->mu);
        return true;
    }
    if (s->spool_held + m->dlen > bound) { /* answered at once, the rest dropped (§8d) */
        snprintf(c->cin_msg, sizeof c->cin_msg, "COPY ... FROM STDIN: its data passed the server's spool bound (%llu bytes "
                 "held at once: --copy-spool); the rest is read and dropped", (unsigned long long)bound);
        c->cin_err = IMDB_ERR_LIMIT;
        s->n.copy_limits++;
        cin_drop(s, c);
        pthread_cond_broadcast(&s->cv);
        pthread_mutex_unlock(&s->mu);
        return true;
    }
    spool_move(s, c, (int64_t)m->dlen, 0); /* reserved before the write: the bounds hold across connections */
    imdbsp *sp = c->sp_in;
    uint64_t off = c->in_len;
    pthread_mutex_unlock(&s->mu);
    imdb_err e = {0};
    int rc = sp ? IMDB_OK : imdbsp_open(s->spool_dfd, &sp, &e); /* this thread's while the data arrives */
    if (!rc) rc = imdbsp_write(sp, off, m->data, m->dlen, &e);
    pthread_mutex_lock(&s->mu);
    if (sp && !c->sp_in) c->sp_in = sp;
    if (rc) {
        spool_move(s, c, -(int64_t)m->dlen, 0);
        snprintf(c->cin_msg, sizeof c->cin_msg, "%s", e.msg);
        c->cin_err = e.code;
        cin_drop(s, c);
        pthread_cond_broadcast(&s->cv);
    } else {
        c->in_len += m->dlen;
    }
    pthread_mutex_unlock(&s->mu);
    return true;
}

/* under mu, by the connection's own thread (its spool is written outside mu): the COPY whose data arrives refused, never
 * run, the rest of its data read and dropped */
static void cin_cancel(imdbs *s, conn *c, const char *by)
{
    if (c->pg) /* PGCOPY: PostgreSQL 14's words for a cancel (a CancelRequest's or a KILL's), its 57014 */
        snprintf(c->cin_msg, sizeof c->cin_msg, "canceling statement due to user request");
    else
        snprintf(c->cin_msg, sizeof c->cin_msg, "statement cancelled%s: the COPY never ran (the rest of its data is read "
                                                "and dropped)", by);
    c->cin_err = IMDB_ERR_CANCELLED;
    cin_drop(s, c);
    s->n.cancels++;
    pthread_cond_broadcast(&s->cv);
}

/* N1e stage two: SESSIONS, answered here out of turn as PONG is (§4): a superuser's every session, a role's its own role's;
 * each its id, role, endpoint, state (at its last request's end, or running, or receiving a COPY's data), age since its
 * login, and its role's name as the logins give it now ("" for a role no longer among them: dropped, NOLOGIN, erased; a
 * session keeps no copy of a name, so ERASE ROLE's wipe reaches every one). false when no memory: the ERROR, then the close */
static int sess_by_id(const void *a, const void *b)
{
    uint64_t x = ((const imdbw_sess *)a)->id, y = ((const imdbw_sess *)b)->id;
    return x < y ? -1 : x > y;
}

/* a session SESSIONS lists to a caller: a superuser's every one, a role's its own role's (under mu) */
static bool sess_listed(const conn *o, bool su, uint32_t me) { return o->role && !o->closed && (su || o->role == me); }

static bool sessions_answer(conn *c)
{
    imdbs *s = c->s;
    logins *l = logins_take(s);
    pthread_mutex_lock(&s->mu);
    bool su = c->super;
    uint32_t me = c->role, n = 0, k = 0;
    for (conn *o = s->conns; o; o = o->next) n += sess_listed(o, su, me);
    imdbw_sess *v = n ? imdbw_alloc(n, sizeof *v) : NULL;
    uint64_t now = imdb_mono_ns();
    for (conn *o = s->conns; v && o && k < n; o = o->next) {
        if (!sess_listed(o, su, me)) continue;
        imdbw_sess *x = &v[k++];
        x->id = o->id, x->role = o->role, x->endpoint = o->tcp ? 1 : 2;
        const rq *h = o->rh && o->rh->readied ? o->rh->next : o->rh; /* 2b-2b: a request whose READY is out is done */
        bool busy = (o->running && !(o->rh && o->rh->readied)) || (h && h->type != RQ_CLOSE);
        x->state = o->cin == CIN_OPEN && !o->cin_end ? IMDBW_SS_COPY
                   : busy                            ? IMDBW_SS_RUNNING
                   : o->txstate != IMDBW_IDLE        ? IMDBW_SS_IN_TXN
                                                     : IMDBW_SS_IDLE;
        x->age_ms = now > o->login_ns ? (now - o->login_ns) / 1000000u : 0;
        x->name = (imdbw_text){(const uint8_t *)"", 0}; /* until the logins name it */
    }
    pthread_mutex_unlock(&s->mu);
    bool ok = !n || v;
    if (ok) {
        qsort(v, k, sizeof *v, sess_by_id); /* one order: ids increasing (the codec's rule) */
        for (uint32_t i = 0; i < k; i++)
            for (uint32_t j = 0; l && j < l->n; j++)
                if (l->e[j].id == v[i].role) {
                    v[i].name = (imdbw_text){(const uint8_t *)l->e[j].name, (uint32_t)strlen(l->e[j].name)};
                    break;
                }
        imdbw_msg r = {.type = IMDBW_SESSIONS_LIST, .sess = v, .nsess = k};
        conn_put(c, &r);
    } else {
        imdbw_text t = {(const uint8_t *)"out of memory listing the sessions: the connection closed", 57};
        imdbw_msg er = {.type = IMDBW_ERROR, .code = (uint32_t)-IMDB_ERR_NOMEM, .texts = &t, .ntexts = 1};
        imdbw_sqlstate(er.code, 0, er.sqlstate);
        conn_put(c, &er);
    }
    imdbw_free(v);
    logins_put(s, l);
    return ok;
}

/* N1e stage two: KILL, answered here (no engine turn: a superuser who logs in while the engine runs a long statement
 * reaches it): a superuser's, or a role's on its own role's sessions. Cancel holds for the request running now (or begun
 * and paused), so each of its statements starts cancelled, however close to its start the KILL lands; terminate also has
 * the session's thread stop reading, send an ERROR and close, as when its client leaves (its transaction rolled back) */
static void kill_answer(conn *c, const imdbw_msg *m)
{
    imdbs *s = c->s;
    uint32_t code = IMDBW_KILL_NONE;
    pthread_mutex_lock(&s->mu);
    conn *t = NULL;
    for (conn *o = s->conns; o && !t; o = o->next)
        if (o->id == m->sid && o->role && !o->closed) t = o;
    if (t && !c->super && t->role != c->role) t = NULL; /* another role's: none to a role, as SESSIONS shows it none */
    if (t) {
        code = IMDBW_KILLED;
        rq *r = t->rh; /* the request running, begun, or next to run (queued behind another connection's): it starts cancelled */
        if (r && r->type != RQ_CLOSE) {
            atomic_store(&r->killed, true);
            if (t->ses_open) imdb_session_cancel_held(&t->ses, true);
        }
        /* a COPY whose data arrives: refused by its own thread at its next turn (it writes the spool outside mu) */
        if (t->cin == CIN_OPEN && !t->cin_end && !t->cin_err) t->cin_kill = true;
        if (m->kill == IMDBW_KILL_TERMINATE) t->kill_term = true;
        pthread_cond_broadcast(&s->cv); /* a COPY TO waiting for room sees it */
        wake(t->wake[1]);
    }
    s->n.kills += code == IMDBW_KILLED;
    s->n.kills_refused += code != IMDBW_KILLED;
    pthread_mutex_unlock(&s->mu);
    imdbw_msg r = {.type = IMDBW_KILL_DONE, .code = code, .sid = m->sid};
    conn_put(c, &r);
}

/* a frame from the client: a request queued, CANCEL and PING answered here; false when the connection is to end (a
 * protocol error, after its ERROR) */
static bool take_frame(conn *c, uint8_t type, uint8_t *body, uint32_t len, bool *terminate, bool *killed_out)
{
    imdbs *s = c->s;
    imdb_err e = {0};
    imdbw_msg m;
    memset(&m, 0, sizeof m);
    pthread_mutex_lock(&s->mu);
    bool copying = (c->cin == CIN_OPEN && !c->cin_end) || c->cin == CIN_DISCARD;
    bool pgin = c->cin == CIN_OPEN && !c->cin_end && !c->cin_err; /* PGCOPY: a v3 COPY's data read (its refusal ends copy-in at once:
                                                                    * PostgreSQL's ERROR there, what follows read as after it) */
    bool killed = c->kill_term; /* (under mu, as kill_answer sets it before its KILL_DONE) */
    pthread_mutex_unlock(&s->mu);
    uint64_t hc = atomic_load(&g_frame_hold_conn);
    if (hc && hc == c->id && atomic_compare_exchange_strong(&g_frame_hold_conn, &hc, 0)) {
        atomic_store(&g_frame_held, c->id); /* (tests: this frame taken, the rest of the read after it: the KILL mid-read) */
        for (int i = 0; i < 10000 && !atomic_load(&g_frame_release); i++) usleep(1000);
    }
    if (killed) { /* a KILL's terminate set: no frame is decoded, answered or queued after it, wherever the read stands
                   * (pull reads every frame its socket holds, so a check at the wake alone left a frame read later in the
                   * same pull answered after the KILL_DONE: the advisor's 11-22 review; a malformed one would have been
                   * refused as a protocol error); pull returns to the loop's top, which ends the session, its ERROR the
                   * KILL's */
        *killed_out = true;
        imdbw_free(body);
        return true;
    }
    if (c->pg && type >= PGI_PARSE && type <= PGI_LAST) { /* N2a slice 2: an extended message, its v3 body whole, run by pg_run */
        rq *r = imdbw_alloc(1, sizeof *r);
        if (!r) {
            imdbw_free(body);
            static const char why[] = "out of memory queueing an extended message: the connection closed";
            imdbw_text t = {(const uint8_t *)why, (uint32_t)(sizeof why - 1)};
            imdbw_msg er = {.type = IMDBW_ERROR, .code = (uint32_t)-IMDB_ERR_NOMEM, .texts = &t, .ntexts = 1};
            imdbw_sqlstate(er.code, 0, er.sqlstate);
            conn_put(c, &er);
            return false;
        }
        r->c = c, r->type = type, r->body = body, r->len = len;
        pthread_mutex_lock(&s->mu);
        /* PGCOPY: inside a COPY's data (asked again under the lock that queues it: a COPY the engine opened since the look
         * above read it as sent inside, cin_pg_behind's rule) PostgreSQL's copy-in ignores a Sync and a Flush, and ends the
         * connection at any other message */
        if (c->cin == CIN_OPEN && !c->cin_end && !c->cin_err) {
            pthread_mutex_unlock(&s->mu);
            rq_free(r);
            if (type == PGI_SYNC || type == PGI_FLUSH) return true;
            pg_conn_sync_lost(c, pg_letter(type));
            return false;
        }
        if (c->rt) c->rt->next = r;
        else c->rh = r;
        c->rt = r;
        c->nq++;
        qb_move(c, (int64_t)len);
        pthread_cond_broadcast(&s->cv);
        pthread_mutex_unlock(&s->mu);
        return true;
    }
    if (imdbw_msg_get(type, body, len, NULL, &m, &e)) {
        imdbw_free(body);
        char msg[300];
        snprintf(msg, sizeof msg, "a frame refused, the connection closed: %s", e.msg);
        imdbw_text t = {(const uint8_t *)msg, (uint32_t)imdbw_utf8_fit((const uint8_t *)msg, strlen(msg), IMDBW_MESSAGE_MAX)};
        imdbw_msg er = {.type = IMDBW_ERROR, .code = (uint32_t)-e.code, .texts = &t, .ntexts = 1};
        imdbw_sqlstate(er.code, e.cond, er.sqlstate);
        conn_put(c, &er);
        return false;
    }
    if (c->pg && pgin && type != IMDBW_COPY_DATA && type != IMDBW_COPY_DONE && type != IMDBW_COPY_FAIL) {
        /* PGCOPY: a Query inside a COPY's data, PostgreSQL's ERROR and FATAL; a Terminate (the client's, or pgfe's own end
         * after its FATAL) read by no one: the close alone */
        imdbw_msg_free(&m);
        imdbw_free(body);
        if (type != IMDBW_TERMINATE) pg_conn_sync_lost(c, pg_letter(type));
        return false;
    }
    if (!c->pg && copying && type != IMDBW_COPY_DATA && type != IMDBW_COPY_DONE && type != IMDBW_COPY_FAIL && type != IMDBW_CANCEL &&
        type != IMDBW_PING) { /* N1d: §4: after COPY_IN, COPY's frames to its end (CANCEL and PING answered here) */
        imdbw_msg_free(&m);
        imdbw_free(body);
        imdbw_text t = {(const uint8_t *)"a request while a COPY's data was expected: the connection closed", 65};
        imdbw_msg er = {.type = IMDBW_ERROR, .code = (uint32_t)-IMDB_ERR_STATE, .texts = &t, .ntexts = 1};
        imdbw_sqlstate(er.code, 0, er.sqlstate);
        conn_put(c, &er);
        return false;
    }
    switch (type) {
    case IMDBW_QUERY:
    case IMDBW_PREPARE:
    case IMDBW_EXECUTE:
    case IMDBW_DEALLOCATE: {
        rq *r = imdbw_alloc(1, sizeof *r);
        if (!r) {
            imdbw_msg_free(&m);
            imdbw_free(body);
            imdbw_text t = {(const uint8_t *)"out of memory queueing a request", 32};
            imdbw_msg er = {.type = IMDBW_ERROR, .code = (uint32_t)-IMDB_ERR_NOMEM, .texts = &t, .ntexts = 1};
            imdbw_sqlstate(er.code, 0, er.sqlstate);
            conn_put(c, &er);
            return false;
        }
        r->c = c, r->type = type, r->body = body, r->len = len, r->m = m;
        pthread_mutex_lock(&s->mu);
        if (c->pg && c->cin == CIN_OPEN && !c->cin_end && !c->cin_err) { /* PGCOPY: a COPY the engine opened since the look above: this Query
                                                           * was sent inside it (PostgreSQL's copy-in refuses it) */
            pthread_mutex_unlock(&s->mu);
            rq_free(r);
            pg_conn_sync_lost(c, 'Q');
            return false;
        }
        if (c->rt) c->rt->next = r;
        else c->rh = r;
        c->rt = r;
        c->nq++;
        qb_move(c, (int64_t)len);
        pthread_cond_broadcast(&s->cv);
        pthread_mutex_unlock(&s->mu);
        return true;
    }
    case IMDBW_CANCEL: /* the statement running now, never one queued behind it (§4); no reply of its own */
        pthread_mutex_lock(&s->mu);
        if (c->cin == CIN_OPEN && !c->cin_end && !c->cin_err) { /* N1d: a COPY whose data arrives: refused, never run */
            cin_cancel(s, c, "");
        } else if (c->running && c->ses_open) {
            imdb_session_cancel(&c->ses);
            s->n.cancels++;
            pthread_cond_broadcast(&s->cv); /* N1d: a COPY TO waiting for room sees it */
        }
        pthread_mutex_unlock(&s->mu);
        break;
    case IMDBW_PING: {
        imdbw_msg pong = {.type = IMDBW_PONG};
        conn_put(c, &pong);
        break;
    }
    case IMDBW_SESSIONS: /* N1e stage two */
        if (sessions_answer(c)) break;
        imdbw_msg_free(&m);
        imdbw_free(body);
        return false;
    case IMDBW_KILL:
        kill_answer(c, &m);
        break;
    case IMDBW_TERMINATE:
        *terminate = true;
        break;
    case IMDBW_COPY_DATA:
    case IMDBW_COPY_DONE:
    case IMDBW_COPY_FAIL:
        if (copy_frame(c, &m)) break;
        if (c->pg) break; /* PGCOPY: outside a COPY, dropped (PostgreSQL's: what a client sends after the ERROR that ended
                           * its COPY, or with none; pull holds one while a request before it may yet open one) */
        /* fall through */
    default: { /* COPY_DATA, COPY_DONE, COPY_FAIL with no COPY running: the stream no longer says whose bytes they are */
        imdbw_msg_free(&m);
        imdbw_free(body);
        imdbw_text t = {(const uint8_t *)"COPY data with no COPY running: the connection closed", 53};
        imdbw_msg er = {.type = IMDBW_ERROR, .code = (uint32_t)-IMDB_ERR_STATE, .texts = &t, .ntexts = 1};
        imdbw_sqlstate(er.code, 0, er.sqlstate);
        conn_put(c, &er);
        return false;
    }
    }
    imdbw_msg_free(&m);
    imdbw_free(body);
    return true;
}

typedef struct inframe {
    uint8_t head[IMDBW_HEAD];
    uint32_t hgot, blen, bgot;
    uint8_t type;
    uint8_t *body;
} inframe;

/* whatever the socket holds now, as frames; -1 when the client left, 1 when the connection is to end (a protocol error
 * or TERMINATE), 0 to go on */
static int pull(conn *c, inframe *in)
{
    imdbs *s = c->s;
    uint32_t qmax = s->o.queue_max ? s->o.queue_max : 64;
    for (;;) {
        if (!c->pghold) { /* PGCOPY: a held frame is whole: only its turn is asked again, below */
            pthread_mutex_lock(&s->mu);
            /* N1d: while a COPY's frames arrive (its data, or its refusal's drop) they are never queued: always read */
            bool room = (c->nq < qmax && c->qbytes < QBYTES_MAX && q_room(s, c) && c->oot < OOT_MAX) || (c->cin == CIN_OPEN && !c->cin_end) ||
                        c->cin == CIN_DISCARD;
            pthread_mutex_unlock(&s->mu);
            if (!room && in->hgot == 0) return 0; /* its queue full: read again once the engine takes one */
            ssize_t k;
            if (in->hgot < IMDBW_HEAD) {
                k = c_read(c, in->head + in->hgot, IMDBW_HEAD - in->hgot);
            } else {
                k = c_read(c, in->body + in->bgot, in->blen - in->bgot);
            }
            if (k == 0) return -1;
            if (k == IMDBT_WANT_READ || k == IMDBT_WANT_WRITE) { /* nothing more now (TLS may want the socket writable) */
                c->rd_wants_write = k == IMDBT_WANT_WRITE;
                return 0;
            }
            if (k < 0) return -1;
            if (in->hgot < IMDBW_HEAD) {
                in->hgot += (uint32_t)k;
                if (in->hgot < IMDBW_HEAD) continue;
                uint32_t len;
                imdb_err e = {0};
                int hrc;
                if (c->pg && in->head[4] >= PGI_PARSE && in->head[4] <= PGI_LAST) { /* N2a slice 2: its translation's own (pgfe.h) */
                    len = (uint32_t)in->head[0] | (uint32_t)in->head[1] << 8 | (uint32_t)in->head[2] << 16 | (uint32_t)in->head[3] << 24;
                    in->type = in->head[4];
                    hrc = len < 1 || len > IMDBW_FRAME_MAX ? imdb_fail(&e, IMDB_ERR_INVALID, "an extended message past its bound") : 0;
                } else {
                    hrc = imdbw_head_get(in->head, false, &len, &in->type, &e);
                }
                if (hrc) {
                    char msg[300];
                    snprintf(msg, sizeof msg, "a frame refused, the connection closed: %s", e.msg);
                    imdbw_text t = {(const uint8_t *)msg, (uint32_t)imdbw_utf8_fit((const uint8_t *)msg, strlen(msg), IMDBW_MESSAGE_MAX)};
                    imdbw_msg er = {.type = IMDBW_ERROR, .code = (uint32_t)-e.code, .texts = &t, .ntexts = 1};
                    imdbw_sqlstate(er.code, e.cond, er.sqlstate);
                    conn_put(c, &er);
                    return 1;
                }
                in->blen = len - 1, in->bgot = 0;
                in->body = imdbw_alloc(in->blen ? in->blen : 1, 1);
                if (!in->body) return -1;
            } else {
                in->bgot += (uint32_t)k;
            }
            if (in->bgot < in->blen) continue;
        }
        if (c->pg && (in->type == IMDBW_COPY_DATA || in->type == IMDBW_COPY_DONE || in->type == IMDBW_COPY_FAIL)) {
            /* PGCOPY: PostgreSQL reads a connection's messages in order, so a COPY message a client sent behind a statement
             * not yet run (pgx-style: its data before the CopyInResponse) is that statement's COPY's if it opens one, else
             * dropped: held here, unread past, until its COPY opens or no request is before it */
            pthread_mutex_lock(&s->mu);
            bool hold = (c->cin == CIN_NONE || (c->cin == CIN_OPEN && c->cin_end)) && c->rh && !c->gone; /* (no COPY taking
                                                                                * data: none open, or one whose data ended) */
            pthread_mutex_unlock(&s->mu);
            c->pghold = hold;
            if (hold) return 0;
        }
        uint8_t *body = in->body;
        uint32_t blen = in->blen;
        in->body = NULL, in->hgot = in->bgot = in->blen = 0;
        bool terminate = false, killed = false;
        if (!take_frame(c, in->type, body, blen, &terminate, &killed)) return 1;
        if (terminate) return 2;
        if (killed) return 0; /* (a KILL's terminate: back to the loop's top, which ends the session, however fast its
                               * client still sends: never a read past it) */
    }
}

/* N1d: a COPY TO's place at the head of the replies (o): up to a frame of its ring's bytes made a COPY_OUT frame put
 * before it (1); its ring ended and sent whole, the place removed and the ring freed (1); no bytes yet (0); the ring
 * unreadable (-1: the connection ends, never a stream cut short and then a DONE) */
static int ring_take(conn *c, outbuf *o)
{
    imdbs *s = c->s;
    cring *g = o->ring;
    pthread_mutex_lock(&s->mu);
    uint64_t w = g->w, r = g->r;
    uint64_t size = g->size; /* (the engine may shrink a growing ring under mu: read with w and r) */
    bool done = g->done;
    if (w == r && done) { /* its bytes all sent: the replies after it go next */
        c->oh = o->next;
        if (!c->oh) c->ot = NULL;
        ring_free(s, c, g);
        pthread_cond_broadcast(&s->cv); /* 2b-2b: one spool fewer: a statement waiting for SPOOL_FILES may run */
        pthread_mutex_unlock(&s->mu);
        imdbw_free(o);
        return 1;
    }
    pthread_mutex_unlock(&s->mu);
    if (w == r) return 0;
    uint64_t off = r % size;
    size_t k = (size_t)(w - r);
    if (k > COPY_FRAME) k = COPY_FRAME;
    if (k > size - off) k = (size_t)(size - off);
    uint8_t *tmp = imdbw_alloc(k, 1);
    outbuf *f = tmp ? imdbw_alloc(1, sizeof *f) : NULL;
    ssize_t got = f ? imdbsp_read(g->sp, off, tmp, k) : -1; /* [r, w) is this thread's: the engine writes past w */
    imdbw_buf b;
    imdbw_buf_init(&b);
    if (g->raw && got == (ssize_t)k) { /* 2b-2a: a result's frames, as they are */
        b.p = tmp, b.len = k, tmp = NULL;
    } else if (got == (ssize_t)k) {
        imdbw_msg m;
        memset(&m, 0, sizeof m);
        m.type = IMDBW_COPY_OUT;
        m.data = tmp, m.dlen = (uint32_t)k;
        imdbw_msg_put(&b, &m, NULL);
    }
    imdbw_free(tmp);
    if (got != (ssize_t)k || b.err) {
        imdbw_buf_free(&b);
        imdbw_free(f);
        return -1;
    }
    f->p = b.p, f->len = b.len;
    pthread_mutex_lock(&s->mu);
    g->r += k;
    if (g->raw) spool_move(s, c, 0, -(int64_t)k); /* (its file keeps its bytes until given back or freed) */
    f->next = o; /* o is the head: this thread alone takes from it */
    c->oh = f;
    pend_move(s, c, (int64_t)f->len);
    pthread_cond_broadcast(&s->cv); /* room for the engine's writer */
    uint64_t from = g->freed, to = g->r & ~(uint64_t)4095; /* (whole 4 KiB blocks: a block given back in part stays allocated) */
    bool give = g->raw && !g->keep && to - from >= RELEASE_STEP;
    pthread_mutex_unlock(&s->mu);
    /* 2b-2b: a result spool's sent bytes given back once a step of them has gone, so its charge is its backlog (and a step):
     * a reader that keeps within its share streams a result of any size. [0, r) is never read again; the engine writes
     * past w; this thread alone moves r and freed, and alone frees the ring */
    if (give) {
        bool ok = imdbsp_release(g->sp, from, to - from);
        pthread_mutex_lock(&s->mu);
        if (ok) {
            g->freed = to;
            spool_move(s, c, -(int64_t)(to - from), 0);
            s->n.res_released += to - from;
            pthread_cond_broadcast(&s->cv); /* room in the spools */
        } else {
            g->keep = true; /* (its whole extent charged until it is freed: 2b-2a's rule) */
        }
        pthread_mutex_unlock(&s->mu);
    }
    return 1;
}

/* sends what is queued: 1 when bytes left, 0 when none could, -1 when the client is gone */
/* group commit (under s->mu): the first out-of-turn answer that may pass (outbuf.pass) with only held replies before it,
 * or NULL; prev its predecessor */
static outbuf *pass_find(imdbs *s, conn *c, outbuf **prev)
{
    uint64_t d = atomic_load_explicit(&s->durable, memory_order_acquire);
    *prev = NULL;
    for (outbuf *o = c->oh; o; *prev = o, o = o->next) {
        if (o->pass) return *prev ? o : NULL; /* (the head itself: nothing to move) */
        if (o->hold <= d) return NULL;      /* a reply that may go: nothing passes it */
    }
    return NULL;
}

/* group commit, a held head: an out-of-turn answer that depends on no data moved ahead of the held replies (never begun:
 * push stops at a held head before writing it), true if one was */
static bool pass_ahead(conn *c)
{
    imdbs *s = c->s;
    pthread_mutex_lock(&s->mu);
    outbuf *prev, *o = pass_find(s, c, &prev);
    if (o) {
        prev->next = o->next;
        if (c->ot == o) c->ot = prev;
        o->next = c->oh, c->oh = o;
    }
    pthread_mutex_unlock(&s->mu);
    return o != NULL;
}

/* group commit, the group's sync failed: every held outbuf (a DONE among them that would claim a commit durable) freed
 * and credited, unsent; one ERROR queued in their place (its connection's thread) */
static void held_drop(conn *c)
{
    imdbs *s = c->s;
    uint64_t d = atomic_load_explicit(&s->durable, memory_order_acquire);
    pthread_mutex_lock(&s->mu);
    outbuf **pp = &c->oh, *last = NULL;
    while (*pp) {
        outbuf *o = *pp;
        if (o->hold > d) { /* (never begun: push stops at a held head; a marker's ring is freed with the connection) */
            *pp = o->next;
            pend_move(s, c, -(int64_t)(o->len - o->off));
            imdbw_free(o->p);
            imdbw_free(o);
        } else {
            last = o, pp = &o->next;
        }
    }
    c->ot = last;
    c->gone = true; /* the handle stopped: this ERROR, then the session's end (its READY was held too: none comes) */
    pthread_mutex_unlock(&s->mu);
    static const char km[] = "a commit's group could not be made durable: the commit may or may not be there; the server's "
                             "handle is stopped: reopen";
    imdbw_text t = {(const uint8_t *)km, (uint32_t)(sizeof km - 1)};
    imdbw_msg er = {.type = IMDBW_ERROR, .code = (uint32_t)-IMDB_ERR_IO, .texts = &t, .ntexts = 1};
    imdbw_sqlstate(er.code, 0, er.sqlstate);
    conn_put(c, &er);
}

static int push(conn *c)
{
    imdbs *s = c->s;
    int sent = 0;
    if (c->pg) { /* N2a slice 1: the translation's bytes first, whatever the head holds (a group's hold, a ring still empty) */
        ssize_t f = pg_flush(c);
        if (f < 0 && f != IMDBT_WANT_READ && f != IMDBT_WANT_WRITE) return -1;
        if (f == IMDBT_WANT_READ) c->wr_wants_read = true;
        if (f > 0) sent = 1;
        if (pgfe_out_pending(c->pg)) return sent; /* the socket full: the rest at its next turn */
    }
    for (;;) {
        pthread_mutex_lock(&s->mu);
        outbuf *o = c->oh; /* this thread alone takes from the head; the engine appends at the tail */
        pthread_mutex_unlock(&s->mu);
        if (!o) { /* N2a slice 1: a v3 connection's translated bytes still waiting go out too (its last ReadyForQuery) */
            ssize_t f = c->pg ? pg_flush(c) : 0;
            if (f == IMDBT_WANT_READ) c->wr_wants_read = true;
            return f < 0 && f != IMDBT_WANT_READ && f != IMDBT_WANT_WRITE ? -1 : f > 0 ? 1 : sent;
        }
        /* group commit: made after a commit whose group is not durable yet: nothing from here on goes out (order kept;
         * the engine's hook wakes this thread when it is) */
        if (o->hold > atomic_load_explicit(&s->durable, memory_order_acquire)) {
            if (atomic_load_explicit(&s->group_failed, memory_order_acquire)) {
                held_drop(c); /* its group can never be durable now: the held replies become an ERROR */
                continue;
            }
            if (pass_ahead(c)) continue; /* a PONG, SESSIONS_LIST or KILL_DONE goes first; the KILL's ERROR stays behind */
            return sent;
        }
        if (o->ring) { /* N1d: a COPY TO's bytes go out here, as frames */
            int k = ring_take(c, o);
            if (k < 0) return -1;
            if (k == 0) return sent;
            continue;
        }
        ssize_t k = c_write(c, o->p + o->off, o->len - o->off); /* TLS: retried with these arguments (partial writes on) */
        if (k == IMDBT_WANT_READ || k == IMDBT_WANT_WRITE) {
            c->wr_wants_read = k == IMDBT_WANT_READ;
            return sent;
        }
        if (k <= 0) return -1;
        test_hold();
        sent = 1;
        o->off += (size_t)k;
        if (!c->pg) c->sent_total += (uint64_t)k; /* N2a slice 1: a v3 one's counted by pg_flush */
        pthread_mutex_lock(&s->mu);
        pend_move(s, c, -(int64_t)k);
        bool whole = o->off == o->len;
        if (whole) {
            if (o->oot) c->oot -= o->len; /* N1e stage two */
            c->oh = o->next;
            if (!c->oh) c->ot = NULL;
        }
        pthread_cond_broadcast(&s->cv); /* the engine may wait for this connection's room */
        pthread_mutex_unlock(&s->mu);
        if (!whole) return sent;
        imdbw_free(o->p);
        imdbw_free(o);
    }
}

/* the replies no one can receive now (the client left, or was dropped), freed */
static void drop_out(conn *c)
{
    imdbs *s = c->s;
    pthread_mutex_lock(&s->mu);
    for (outbuf *o = c->oh, *nx; o; o = nx) {
        nx = o->next;
        s->pending -= o->len - o->off;
        imdbw_free(o->p);
        imdbw_free(o);
    }
    if (c->tal) c->tal->pending -= c->pending; /* N1e stage two: its role's tally too */
    c->oh = c->ot = NULL, c->pending = 0, c->oot = 0;
    pthread_mutex_unlock(&s->mu);
}

/* N1c: a TCP connection authenticates once its address has room (preauth_per_addr authenticating at once from one
 * address, so one address cannot hold every slot), waiting for it within pre-auth's budget; true when it has a slot */
static bool addr_slot(conn *c)
{
    imdbs *s = c->s;
    uint32_t cap = s->o.preauth_per_addr ? s->o.preauth_per_addr : 8;
    uint64_t until = imdb_mono_ns() + (uint64_t)(s->o.preauth_ms ? s->o.preauth_ms : 10000) * 1000000u;
    pthread_mutex_lock(&s->mu);
    for (;;) {
        uint32_t same = 0;
        for (conn *o = s->conns; o; o = o->next) same += o != c && o->authing && o->tcp && !strcmp(o->addr, c->addr);
        uint32_t maxp = s->o.preauth_max ? s->o.preauth_max : 32;
        bool room = same < cap && s->npre_tcp < maxp; /* its address's share and TCP's pool */
        if (room || s->stopping || imdb_mono_ns() >= until) {
            bool ok = room && !s->stopping;
            if (ok) c->authing = true, s->npre_tcp++;
            pthread_mutex_unlock(&s->mu);
            return ok;
        }
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_nsec += 50 * 1000000L;
        ts.tv_sec += ts.tv_nsec / 1000000000L;
        ts.tv_nsec %= 1000000000L;
        pthread_cond_timedwait(&s->pacv, &s->mu, &ts);
    }
}

/* N1e stage two: Apache's lingering close. A server that closes a TCP socket while the client's bytes sit unread makes
 * the kernel answer with a reset, which discards what the server sent and the client has not yet received: the ERROR
 * saying why (a refused login's, a protocol error's) would be lost on a network with any delay. So the write side is
 * shut first (the client reads everything, then the end), and whatever the client still sends is read and dropped until
 * its own close, at most 1 s or 256 KiB, before the socket is closed */
static void linger_close(conn *c)
{
    shutdown(c->fd, SHUT_WR);
    uint64_t until = imdb_mono_ns() + 1000000000u;
    size_t got = 0;
    char buf[4096];
    for (;;) {
        uint64_t now = imdb_mono_ns();
        if (now >= until || got >= (256u << 10) || atomic_load(&c->s->stopping)) return; /* (a stop ends it: 100 ms) */
        struct pollfd pf = {c->fd, POLLIN, 0};
        uint64_t left = (until - now) / 1000000u + 1;
        int pr = poll(&pf, 1, left < 100 ? (int)left : 100);
        if (pr < 0 && errno == EINTR) continue;
        if (pr < 0) return;
        if (pr == 0) continue; /* (a slice: the stop and the second asked again) */
        ssize_t k = recv(c->fd, buf, sizeof buf, 0);
        if (k < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) continue;
        if (k <= 0) return; /* its close (or an error): done */
        got += (size_t)k;
    }
}

static void *conn_main(void *arg)
{
    conn *c = arg;
    imdbs *s = c->s;
    bool slot = !c->tcp || addr_slot(c); /* the socket's took its slot at the accept */
    if (slot && c->tcp && !c->pgv) { /* its TLS session made here, by this thread, once it has a slot: a refused connection
                                     * costs none (N2a slice 3b: v3's made by pg_login, after its plaintext SSLRequest) */
        imdb_err e = {0};
        if (imdbt_new(s->tls, c->fd, NULL, &c->tls, &e)) c->tls = NULL;
    }
    bool authed = slot && (!c->tcp || c->tls || c->pgv) && (c->pgv ? pg_login(c) : authenticate(c)); /* N2a slice 1: v3's */
    pthread_mutex_lock(&s->mu);
    c->preauth = false;
    if (slot) { /* a connection that never took a slot gives none back */
        c->authing = false;
        if (c->tcp) s->npre_tcp--;
        else s->npreauth--;
    }
    pthread_cond_broadcast(&s->pacv);
    pthread_mutex_unlock(&s->mu);
    inframe in;
    memset(&in, 0, sizeof in);
    bool reading = authed, peer = authed; /* peer: the socket can still be read or written (after it, poll it no more) */
    uint8_t why = IMDBS_END_N; /* D34: the first cause this connection ends by */
#define END_BY(w) \
    do { \
        if (why == IMDBS_END_N) why = (w); \
    } while (0)
    if (authed && !c->refuse) { /* the session's own id, its first frame (§4): queued before any request is read, so nothing
                                * of the session's precedes it; a KILL's ERROR is put by this thread, later */
        imdbw_msg ss = {.type = IMDBW_SESSION, .sid = c->id};
        conn_put(c, &ss);
    }
    if (authed && c->refuse) { /* N1e stage two: answered, then refused: its ERROR goes out, no request is read */
        if (c->pg) { /* N2a slice 1: a v3 login's refusal its FATAL, as PostgreSQL's server sends one */
            pgfe_refuse(c->pg, c->refuse);
        } else {
            imdbw_text t = {(const uint8_t *)c->refuse, (uint32_t)strlen(c->refuse)};
            imdbw_msg er = {.type = IMDBW_ERROR, .code = (uint32_t)-IMDB_ERR_LIMIT, .texts = &t, .ntexts = 1};
            imdbw_sqlstate(er.code, 0, er.sqlstate);
            conn_put(c, &er);
        }
        reading = false;
        END_BY(IMDBS_END_REFUSED);
        /* no session was made, nor any request read: closed now, never waiting for the engine thread's turn (a role at
         * its cap could otherwise fill --max-conns with refused logins while a long statement runs, and lock out the
         * superuser come to KILL it) */
        pthread_mutex_lock(&s->mu);
        c->closed = true;
        pthread_mutex_unlock(&s->mu);
    }
    uint64_t stop_at = 0, progress = imdb_mono_ns();
    uint64_t mark = 0; /* 2b-2b: sent_total when progress last moved: it moves again once TRICKLE_FLOOR more are taken */
    uint64_t idle_from = imdb_mono_ns(); /* 2b-2b: when its session last had something to do */
    uint32_t pmark = 0; /* 2b-3: the frame arriving's bytes when it last moved the idle clock */
    uint64_t idle_ns = (uint64_t)s->o.role_sess_idle_ms * 1000000u;
    uint64_t kill_at = 0; /* 2b-2a: when a KILL ended it */
    bool waiting = false; /* replies waited at the last turn too */
    uint64_t send_ns = (uint64_t)(s->o.send_timeout_ms ? s->o.send_timeout_ms : 30000) * 1000000u;
    uint64_t copy_idle_ns = (uint64_t)(s->o.copy_idle_ms ? s->o.copy_idle_ms : 30000) * 1000000u;
    if (!authed) {
        pthread_mutex_lock(&s->mu);
        c->gone = c->closed = true; /* no session was made */
        pthread_mutex_unlock(&s->mu);
    }
    for (;;) {
        pthread_mutex_lock(&s->mu);
        s->n.wakeups++;
        /* out: bytes to send (N1d: a COPY TO's place at the head counts once its ring holds bytes or has ended: a slow
         * statement's empty ring is no reply waiting, so send_timeout never drops a client for the engine's pace) */
        const cring *hg = c->oh ? c->oh->ring : NULL;
        bool closed = c->closed, out = c->oh != NULL && (!hg || hg->w > hg->r || hg->done), stopping = s->stopping;
        bool pgout = c->pg && pgfe_out_pending(c->pg); /* N2a slice 1: v3 bytes made and not yet written */
        /* group commit: a held head is nothing to send yet (the progress clocks, send timeout, trickle floor, a KILL's
         * hold and the idle bound never count it against the client) */
        bool held = out && c->oh->hold > atomic_load_explicit(&s->durable, memory_order_acquire) &&
                    !atomic_load_explicit(&s->group_failed, memory_order_acquire); /* (failed: push replaces it by the ERROR) */
        if (held) { /* an answer that may pass waiting behind it (a PONG, SESSIONS_LIST, KILL_DONE): push moves it ahead */
            outbuf *pv;
            if (pass_find(s, c, &pv)) held = false;
            else out = false;
        }
        if (pgout) out = true; /* N2a slice 1: made from replies already released: no hold is on them */
        /* its client gone and its statement still running: the cancel again (one that landed just before the statement
         * began was cleared by its start), every turn until the session's end runs */
        bool recancel = c->gone && c->running && c->ses_open && !closed;
        if (c->cin_kill) { /* N1e stage two: a KILL's cancel of the COPY whose data arrives */
            c->cin_kill = false;
            if (c->cin == CIN_OPEN && !c->cin_end && !c->cin_err) cin_cancel(s, c, " by a KILL");
        }
        if (c->cin_cxl) { /* PGCOPY: a CancelRequest's (pg_cancel) */
            c->cin_cxl = false;
            if (c->cin == CIN_OPEN && !c->cin_end && !c->cin_err) cin_cancel(s, c, "");
        }
        bool kterm = c->kill_term;
        if (recancel) imdb_session_cancel(&c->ses);
        uint32_t qmax = s->o.queue_max ? s->o.queue_max : 64;
        bool copying = (c->cin == CIN_OPEN && !c->cin_end) || c->cin == CIN_DISCARD; /* N1d: a COPY's frames arrive */
        if (copying && out) c->cin_last = imdb_mono_ns(); /* its client still has replies to read (COPY_IN among them, or a
                                                       * ring draining): its data cannot be due yet, so the idle clock waits */
        uint64_t cin_last = c->cin_last;
        bool oot_ok = c->oot < OOT_MAX; /* N1e stage two: its out-of-turn answers drained below the bound */
        if (!oot_ok && !c->oot_held) s->n.oot_waits++;
        c->oot_held = !oot_ok;
        bool qok = c->nq < qmax && c->qbytes < QBYTES_MAX && q_room(s, c);
        bool room = (qok && oot_ok) || copying; /* N1d: a COPY's frames never queued */
        /* 2b-2b: its session has something to do: a request queued or running, a reply waiting (a PING's or another
         * out-of-turn answer not counted, so a pool's pings never keep a session), a COPY's data due */
        bool busy = c->rh || c->running || c->cin != CIN_NONE || hg || c->pending + c->spout > c->oot;
        /* 2b-3: or its reads held by its queue's bounds (its own, or its role's share: the client's request waits in the
         * socket, on the server; an unread flood of out-of-turn answers is the send timeout's, so that bound is not here) */
        if (!copying && !qok) busy = true;
        bool role_sess = !c->super && c->role;
        pthread_mutex_unlock(&s->mu);
        uint64_t now = imdb_mono_ns();
        if (copying && reading && peer && now - cin_last > copy_idle_ns) { /* N1d: its data stopped: the connection ends */
            pthread_mutex_lock(&s->mu);
            s->n.copy_idle++;
            pthread_mutex_unlock(&s->mu);
            char msg[160];
            snprintf(msg, sizeof msg, "COPY's data stopped arriving for %u ms: the connection closed (--copy-idle)",
                     (unsigned)(copy_idle_ns / 1000000u));
            imdbw_text t = {(const uint8_t *)msg, (uint32_t)strlen(msg)};
            imdbw_msg er = {.type = IMDBW_ERROR, .code = (uint32_t)-IMDB_ERR_CANCELLED, .texts = &t, .ntexts = 1};
            imdbw_sqlstate(er.code, 0, er.sqlstate);
            conn_put(c, &er);
            reading = false;
            END_BY(IMDBS_END_COPY_IDLE);
            leave(c);
        }
        /* 2b-3: a frame still arriving counts while it gains a KiB a window (or comes whole, then it is a request): one
         * header and then silence, or a byte now and then, is idle. (Its body's buffer, allocated at its header, is not
         * charged to the role's queue share: at most a frame a connection, --role-conns the role's) */
        uint32_t pgot = in.hgot + in.bgot;
        if (!in.hgot || pgot < pmark) pmark = 0; /* (a new frame) */
        else if (pgot - pmark >= 1024) idle_from = now, pmark = pgot;
        if (busy || !reading) idle_from = now;
        if (idle_ns && role_sess && reading && peer && now - idle_from > idle_ns) { /* 2b-2b: a role's session idle past
                                                                                      * --role-idle-session: as a KILL's */
            pthread_mutex_lock(&s->mu);
            s->n.idle_closed++;
            pthread_mutex_unlock(&s->mu);
            char msg[160];
            snprintf(msg, sizeof msg, "the session was idle for %u ms: closed (--role-idle-session); its transaction, if any, "
                                      "rolled back", (unsigned)(idle_ns / 1000000u));
            imdbw_text t = {(const uint8_t *)msg, (uint32_t)strlen(msg)};
            imdbw_msg er = {.type = IMDBW_ERROR, .code = (uint32_t)-IMDB_ERR_CANCELLED, .texts = &t, .ntexts = 1};
            imdbw_sqlstate(er.code, 0, er.sqlstate);
            conn_put(c, &er);
            reading = false;
            END_BY(IMDBS_END_IDLE);
            leave(c);
        }
        if (stopping && reading) {
            reading = false;
            END_BY(IMDBS_END_STOP);
        }
        if (kterm && reading) { /* N1e stage two: a KILL's terminate: as a client that leaves, then its ERROR and the close */
            reading = false;
            END_BY(IMDBS_END_KILL);
            leave(c);
            kill_at = now; /* 2b-2a: what is queued then its ERROR, while its client takes a byte every second (whole
                            * frames: a spooled result part sent is never cut), then the close (its spools freed at its end) */
            static const char km[] = "the session was ended by a KILL: its transaction, if any, rolled back";
            imdbw_text t = {(const uint8_t *)km, (uint32_t)(sizeof km - 1)};
            imdbw_msg er = {.type = IMDBW_ERROR, .code = (uint32_t)-IMDB_ERR_CANCELLED, .texts = &t, .ntexts = 1};
            imdbw_sqlstate(er.code, 0, er.sqlstate);
            conn_put(c, &er);
        }
        if (c->gone && reading) { /* the engine could not queue a reply, or the server stops: no further request */
            reading = false;
            END_BY(atomic_load(&c->srefused) ? IMDBS_END_STARTUP : atomic_load(&c->pgsync) ? IMDBS_END_PROTOCOL : IMDBS_END_GONE); /* slice 3b: a refused startup's own */
            leave(c);
        }
        if (!out || !waiting) progress = now, mark = c->sent_total; /* the clock starts when replies begin to wait, never in an
                                                                      * idle sleep (a client that took them all: none wait) */
        waiting = out;
        if (kill_at && out && peer && (now - (progress > kill_at ? progress : kill_at) > 1000000000u || now - kill_at > send_ns)) {
            /* 2b-2a: a terminated one's client took nothing for 1 s (one still reading gets the rest, then its ERROR,
             * within send_timeout of the KILL: a byte a second never keeps it) */
            reading = peer = false;
            drop_out(c);
            out = false;
        }
        if (out && peer && now - progress > send_ns) { /* 2b-2b: it took fewer than TRICKLE_FLOOR bytes of its waiting replies
                                                         * in send_timeout (a byte a window kept one before): dropped, its
                                                         * statement cancelled */
            pthread_mutex_lock(&s->mu);
            s->n.dropped++;
            pthread_mutex_unlock(&s->mu);
            reading = peer = false;
            END_BY(IMDBS_END_SEND);
            leave(c);
            drop_out(c);
            out = false;
        }
        if (stopping && !stop_at) stop_at = now + (uint64_t)STOP_FLUSH_MS * 1000000u;
        /* group commit: a session that ends (a KILL, a protocol error, the stop, TERMINATE) with replies held waits for
         * their group (milliseconds) and sends them with its own ERROR after them, never closing on them unsent */
        if (closed && ((!out && !held) || !peer || (stop_at && now >= stop_at))) break;
        /* each side's events by its want (TLS may want the other); bytes OpenSSL already holds read without a poll, but
         * only while there is room for a request: a reader paused for a full queue never spins on them */
        bool want_in = peer && reading && room && !c->pghold, want_out = peer && out; /* PGCOPY: a held frame: no read past it */
        short in_ev = c->rd_wants_write ? POLLOUT : POLLIN, out_ev = c->wr_wants_read ? POLLIN : POLLOUT;
        bool pend = want_in && ((c->tls && imdbt_pending(c->tls) > 0) || (c->pg && pgfe_in_pending(c->pg))); /* N2a slice 1: frames made */
        struct pollfd pf[2] = {{peer ? c->fd : -1, (short)((want_in ? in_ev : 0) | (want_out ? out_ev : 0)), 0},
                               {c->wake[0], POLLIN, 0}};
        int wait_ms = stop_at ? 50 : (out && peer) || recancel || copying || c->pghold ? 100 : 1000;
        if (poll(pf, 2, pend ? 0 : wait_ms) < 0 && errno != EINTR) {
            END_BY(IMDBS_END_POLL);
            break;
        }
        uint32_t hold = atomic_load_explicit(&g_wake_hold_ms, memory_order_relaxed);
        if (hold && pf[1].revents) { /* tests: this thread scheduled late after a wake, so what its client sent meanwhile is
                                       * read in the same turn (the KILL race's shape, made certain) */
            usleep(hold * 1000u);
            (void)poll(pf, 2, 0);
        }
        if (pf[1].revents) drain(c->wake[0]);
        bool can_in = pend || (want_in && (pf[0].revents & in_ev)) || (peer && reading && c->pghold), can_out = want_out && (pf[0].revents & out_ev);
        if (pf[1].revents && can_in) { /* a KILL's wake: its terminate goes before any frame that came with it (a PING read
                                         * in this turn was answered after the KILL_DONE: a session reported ended answering;
                                         * found 11-22 by the Java driver's rerun). The read waits for the loop's top */
            pthread_mutex_lock(&s->mu);
            if (c->kill_term) can_in = false;
            pthread_mutex_unlock(&s->mu);
        }
        if (can_in) {
            c->rd_wants_write = false;
            errno = 0;
            int r = pull(c, &in);
            if (r < 0) { /* the client left: nothing more can reach it */
                END_BY(errno == EBADF ? IMDBS_END_EBADF : IMDBS_END_LEFT);
                reading = peer = false;
                leave(c);
                drop_out(c);
            } else if (r == 1) { /* a protocol error: its ERROR goes out, then the close */
                END_BY(IMDBS_END_PROTOCOL);
                reading = false;
                leave(c);
            } else if (r == 2) { /* TERMINATE: the requests before it run, then the session's end */
                END_BY(IMDBS_END_TERMINATE);
                reading = false;
                pthread_mutex_lock(&s->mu);
                queue_close(c, false);
                pthread_mutex_unlock(&s->mu);
            }
        } else if (!can_out && (pf[0].revents & (POLLHUP | POLLERR | POLLNVAL))) { /* hung up: neither read nor written again */
            END_BY(pf[0].revents & POLLNVAL ? IMDBS_END_NVAL : IMDBS_END_HUP);
            if (reading) leave(c);
            reading = peer = false;
            drop_out(c);
        }
        if (peer && can_out) {
            c->wr_wants_read = false;
            errno = 0;
            int k = push(c);
            if (k < 0) {
                END_BY(errno == EBADF ? IMDBS_END_EBADF : IMDBS_END_LEFT);
                if (reading) leave(c);
                reading = peer = false;
                drop_out(c);
            } else if (k > 0 && c->sent_total - mark >= TRICKLE_FLOOR) { /* 2b-2b: a floor, never a byte */
                progress = imdb_mono_ns();
                mark = c->sent_total;
            }
        }
        if (!reading) { /* a session's end must be queued once nothing more is read (an unauthenticated one has none) */
            pthread_mutex_lock(&s->mu);
            if (!c->closed && !c->close_queued) queue_close(c, false);
            pthread_mutex_unlock(&s->mu);
        }
    }
    imdbw_free(in.body);
    drop_out(c);
    imdbt_free(c->tls); /* a best-effort close_notify, then the session; its thread's alone (conn_free frees one never taken) */
    c->tls = NULL;
    /* N1e stage two: a connection this server ends while its client is still there (a login refused after its verdict,
     * a protocol error, a KILL, the end of COPY's data waited for): its replies all handed to the kernel, then a lingering
     * close, before the thread counts as ended (so the acceptor's reap never waits on it) */
    bool lg = peer && authed && !atomic_load(&s->stopping);
    if (lg && c->refuse) { /* 2b-2b: a refused login lingers out of the counts accept reads (its slot free at once: a role
                            * opening refused logins without pause never fills the slots), LINGER_REFUSED at most (their
                            * descriptors held until reaped); past it, closed at once */
        pthread_mutex_lock(&s->mu);
        if (s->nlinger < LINGER_REFUSED) {
            s->nlinger++, c->linger_out = true;
            s->nconns--, s->ntcp -= c->tcp;
            s->n.linger_refused++;
        } else {
            lg = false;
            s->n.linger_skipped++;
        }
        pthread_mutex_unlock(&s->mu);
    }
    if (lg) linger_close(c);
    pthread_mutex_lock(&s->mu);
    if (c->cin == CIN_OPEN && !c->cin_end) cin_drop(s, c); /* N1d: its spool still this thread's: freed at once */
    if (why == IMDBS_END_N) why = !authed ? (c->cancelreq ? IMDBS_END_CANCEL : IMDBS_END_UNAUTH) : stop_at ? IMDBS_END_STOP : IMDBS_END_LEFT;
    s->n.ends[why]++; /* D34 */
#undef END_BY
    c->done = true;
    s->n.live--;
    pthread_cond_broadcast(&s->pacv);
    pthread_mutex_unlock(&s->mu);
    shutdown(c->fd, SHUT_RDWR);
    return NULL;
}

/* ---- the acceptor ---- */
static void conn_free(conn *c)
{
    pthread_mutex_lock(&c->s->mu); /* N1d: its spools (the engine is done with it: no request, none running) */
    held_unlink(c->s, c); /* group commit: out of the wake registry before it is freed */
    cin_drop(c->s, c);
    while (c->rings) ring_free(c->s, c, c->rings);
    pthread_mutex_unlock(&c->s->mu);
    for (rq *r = c->rh, *nx; r; r = nx) nx = r->next, rq_free(r); /* a close queued after the engine's stop: every thread joined */
    imdbt_free(c->tls); /* one its thread never took (a limit refused it) */
    pgfe_free(c->pg); /* N2a slice 1 */
    imdbw_free(c->ps); /* slice 3b: a startup never applied (a session never opened) */
    pgx_free(c->px); /* N2a slice 2 */
    if (c->fd >= 0) close(c->fd);
    if (c->wake[0] >= 0) close(c->wake[0]);
    if (c->wake[1] >= 0) close(c->wake[1]);
    imdbw_free(c);
}

/* under mu: ended connections joined and freed (the engine thread never holds one: its requests and session are gone) */
static void reap(imdbs *s)
{
    for (conn **pp = &s->conns; *pp;) {
        conn *c = *pp;
        if (!c->done || c->rh || c->running) {
            pp = &c->next;
            continue;
        }
        *pp = c->next;
        if (s->last == c) s->last = NULL;
        if (c->linger_out) s->nlinger--; /* 2b-2b: out of the counts since its linger began */
        else s->nconns--, s->ntcp -= c->tcp;
        tal_leave(c); /* N1e stage two */
        pthread_mutex_unlock(&s->mu);
        pthread_join(c->th, NULL);
        conn_free(c);
        pthread_mutex_lock(&s->mu);
    }
}

/* N1c: a TCP connection's options: no Nagle delay (small pipelined frames), keepalive (a peer gone without a FIN found
 * in about two minutes: its session then ends as any leave's) */
static void tcp_opts(int fd)
{
    int one = 1, idle = 60, intvl = 10, cnt = 6;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one);
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof idle);
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, sizeof intvl);
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &cnt, sizeof cnt);
}

/* one connection from a ready listener: the socket's in its own pre-auth pool; TCP's below max_conns less the socket's
 * reserve, and from one address at most a quarter of max_conns (never under twice preauth_per_addr) before
 * authentication (waiting or authenticating); its TLS session made by its own thread once it has a slot (addr_slot) */
/* kind: 0 the socket, 1 TCP, 2 (N2a slice 1) the PostgreSQL protocol's socket (the socket's pool and room), 3 (slice 3b)
 * the PostgreSQL protocol's TCP (TCP's pool, room and per-address bound, shared with IMDBWIR1's) */
static void take(imdbs *s, int kind, pthread_attr_t *at)
{
    bool tcp = kind == 1 || kind == 3;
    uint32_t maxc = s->o.max_conns ? s->o.max_conns : 256;
    uint32_t reserve = s->o.socket_reserve ? s->o.socket_reserve : 16, per_addr = s->o.preauth_per_addr ? s->o.preauth_per_addr : 8;
    if (reserve > maxc / 2) reserve = maxc / 2;
    struct sockaddr_storage sa;
    socklen_t salen = sizeof sa;
    int fd = accept4(kind == 1 ? s->tfd : kind == 3 ? s->ptfd : kind == 2 ? s->pfd : s->lfd, tcp ? (struct sockaddr *)&sa : NULL, tcp ? &salen : NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
    if (fd < 0) return;
    conn *c = imdbw_alloc(1, sizeof *c);
    if (!c) {
        close(fd);
        return;
    }
    c->fd = fd, c->s = s, c->wake[0] = c->wake[1] = -1;
    if (s->o.test_sndbuf) setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &s->o.test_sndbuf, sizeof s->o.test_sndbuf);
    if (tcp) {
        tcp_opts(fd);
        const void *a = sa.ss_family == AF_INET6 ? (const void *)&((struct sockaddr_in6 *)&sa)->sin6_addr
                                                 : (const void *)&((struct sockaddr_in *)&sa)->sin_addr;
        if (!inet_ntop(sa.ss_family, a, c->addr, sizeof c->addr)) snprintf(c->addr, sizeof c->addr, "?");
    }
    pthread_mutex_lock(&s->mu);
    uint32_t same = 0;
    for (conn *o = s->conns; tcp && o; o = o->next) same += o->tcp && o->preauth && !strcmp(o->addr, c->addr);
    /* one address's connections before authentication (waiting for its slot or authenticating): a quarter of max_conns at
     * most (never under twice its cap), so a client's own pool waits and one address cannot hold every TCP connection */
    uint32_t wait_bound = maxc / 4 > 2 * per_addr ? maxc / 4 : 2 * per_addr;
    bool room = tcp ? s->ntcp < maxc - reserve && same < wait_bound : s->nconns < maxc;
    if (!room || s->stopping || pipe2(c->wake, O_CLOEXEC | O_NONBLOCK)) {
        pthread_mutex_unlock(&s->mu);
        conn_free(c); /* one past a limit is closed unread */
        return;
    }
    c->preauth = true, c->tcp = tcp, c->pgv = kind == 2 || kind == 3;
    c->id = ++s->next_id; /* N1e stage two */
    c->authing = !tcp; /* a TCP connection authenticates once its address and its pool have room (addr_slot) */
    c->next = s->conns;
    s->conns = c;
    s->nconns++;
    s->ntcp += tcp;
    s->npreauth += !tcp;
    s->n.accepted++;
    s->n.live++;
    if (pthread_create(&c->th, at, conn_main, c)) {
        s->conns = c->next;
        s->nconns--, s->ntcp -= tcp, s->npreauth -= !tcp, s->n.live--;
        pthread_mutex_unlock(&s->mu);
        conn_free(c);
        return;
    }
    c->started = true;
    pthread_mutex_unlock(&s->mu);
}

static void *accept_main(void *arg)
{
    imdbs *s = arg;
    uint32_t maxp = s->o.preauth_max ? s->o.preauth_max : 32;
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setstacksize(&at, 256u << 10);
    for (;;) {
        /* each listener polled while its own pre-auth pool has room: TCP's full never stops the socket's logins */
        pthread_mutex_lock(&s->mu);
        reap(s);
        bool unix_room = s->npreauth < maxp, tcp_room = (s->tfd >= 0 || s->ptfd >= 0) && s->npre_tcp < maxp;
        while (!unix_room && !tcp_room && !s->stopping) {
            pthread_cond_wait(&s->pacv, &s->mu);
            unix_room = s->npreauth < maxp, tcp_room = (s->tfd >= 0 || s->ptfd >= 0) && s->npre_tcp < maxp;
        }
        bool stopping = s->stopping;
        pthread_mutex_unlock(&s->mu);
        if (stopping) break;
        struct pollfd pf[5] = {{unix_room ? s->lfd : -1, POLLIN, 0}, {s->stop[0], POLLIN, 0}, {tcp_room ? s->tfd : -1, POLLIN, 0},
                               {unix_room ? s->pfd : -1, POLLIN, 0},  /* N2a slice 1: the v3 socket in the socket's pool */
                               {tcp_room ? s->ptfd : -1, POLLIN, 0}}; /* slice 3b: the v3 TCP listener in TCP's */
        if (poll(pf, 5, 200) < 0 && errno != EINTR) break;
        if (pf[1].revents) break;
        if (pf[0].revents & POLLIN) take(s, 0, &at); /* each ready listener served in a turn */
        if (pf[2].revents & POLLIN) take(s, 1, &at);
        if (pf[3].revents & POLLIN) take(s, 2, &at);
        if (pf[4].revents & POLLIN) take(s, 3, &at);
    }
    pthread_attr_destroy(&at);
    return NULL;
}

/* ---- start and stop ---- */
/* a Unix socket at path into *fd (its path kept in keep: removed at the stop); N2a slice 1: the v3 socket too */
static int listen_unix(const char *path, int *fd, char *keep, imdb_err *e)
{
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    if (!path || !*path || strlen(path) >= sizeof sa.sun_path)
        return imdb_fail(e, IMDB_ERR_INVALID, "the socket's path is empty or longer than %zu bytes", sizeof sa.sun_path - 1);
    memcpy(sa.sun_path, path, strlen(path) + 1);
    struct stat st;
    if (!lstat(path, &st)) { /* a socket left by a server that ended: taken only when no server answers on it */
        if (!S_ISSOCK(st.st_mode)) return imdb_fail(e, IMDB_ERR_STATE, "the socket's path names something else");
        int probe = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        bool live = probe >= 0 && !connect(probe, (struct sockaddr *)&sa, sizeof sa);
        if (probe >= 0) close(probe);
        if (live) return imdb_fail(e, IMDB_ERR_STATE, "a server already listens on the socket");
        if (unlink(path)) return imdb_fail(e, IMDB_ERR_IO, "the old socket could not be removed");
    }
    *fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (*fd < 0) return imdb_fail(e, IMDB_ERR_IO, "socket: %s", strerror(errno));
    if (bind(*fd, (struct sockaddr *)&sa, sizeof sa) || chmod(path, 0600) || listen(*fd, 128)) {
        int en = errno;
        close(*fd);
        *fd = -1;
        unlink(path);
        return imdb_fail(e, IMDB_ERR_IO, "the socket: %s", strerror(en));
    }
    memcpy(keep, path, strlen(path) + 1);
    return IMDB_OK;
}

/* N1c: "ADDR:PORT" ("[ADDR]:PORT" for IPv6) as a TCP listener; the port bound (an ephemeral one's number) */
static int listen_tcp(const char *spec, const char *opt, int *fdp, uint16_t *portp, imdb_err *e)
{
    char host[128], port[16];
    const char *colon = strrchr(spec, ':');
    if (!colon || colon == spec || strlen(colon + 1) >= sizeof port || !colon[1])
        return imdb_fail(e, IMDB_ERR_INVALID, "%s ADDR:PORT ([ADDR]:PORT for IPv6)", opt);
    size_t hl = (size_t)(colon - spec);
    const char *h = spec;
    if (spec[0] == '[' && hl >= 2 && spec[hl - 1] == ']') h = spec + 1, hl -= 2;
    if (hl >= sizeof host) return imdb_fail(e, IMDB_ERR_INVALID, "%s: an address too long", opt);
    memcpy(host, h, hl);
    host[hl] = 0;
    memcpy(port, colon + 1, strlen(colon + 1) + 1);
    struct addrinfo hints, *ai = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV | AI_PASSIVE; /* an address, never a name to resolve */
    if (getaddrinfo(host, port, &hints, &ai) || !ai) return imdb_fail(e, IMDB_ERR_INVALID, "%s: not an address and port", opt);
    int fd = socket(ai->ai_family, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0), one = 1;
    int rc = IMDB_OK;
    if (fd < 0 || setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) || bind(fd, ai->ai_addr, ai->ai_addrlen) ||
        listen(fd, 128))
        rc = imdb_fail(e, IMDB_ERR_IO, "%s %s: %s", opt, spec, strerror(errno));
    freeaddrinfo(ai);
    struct sockaddr_storage sa;
    socklen_t sl = sizeof sa;
    if (!rc && getsockname(fd, (struct sockaddr *)&sa, &sl)) rc = imdb_fail(e, IMDB_ERR_IO, "getsockname: %s", strerror(errno));
    if (rc) {
        if (fd >= 0) close(fd);
        return rc;
    }
    *fdp = fd;
    *portp = ntohs(sa.ss_family == AF_INET6 ? ((struct sockaddr_in6 *)&sa)->sin6_port : ((struct sockaddr_in *)&sa)->sin_port);
    return IMDB_OK;
}

static int srv_stats(void *arg, imdb_stat_fn fn, void *ctx); /* the server's rows (below, beside imdbs_counts_get) */

int imdbs_start(imdb_db *db, const imdbs_opts *o, imdbs **out, imdb_err *e)
{
    *out = NULL;
    if (db->failed) return imdb_fail(e, IMDB_ERR_STATE, "the database handle has failed: reopen it");
    imdbs *s = imdbw_alloc(1, sizeof *s);
    if (!s) return imdb_fail(e, IMDB_ERR_NOMEM, "out of memory");
    s->db = db, s->o = *o, s->lfd = -1, s->tfd = -1, s->pfd = -1, s->ptfd = -1, s->stop[0] = s->stop[1] = -1, s->spool_dfd = -1;
    s->obj_dfd = imdbsp_subdir(db->dirfd, "objects"); /* (-1: none yet, or none to read: the others are read) */
    s->o.socket_path = s->o.tcp = s->o.server_dir = s->o.spool_dir = NULL; /* the caller's strings: used here alone */
    pthread_mutexattr_t ma; /* error-checking: a relock by its holder answers EDEADLK (srv_stats leaves its rows out), never
                             * a hang of the one engine thread */
    pthread_mutexattr_init(&ma);
    pthread_mutexattr_settype(&ma, PTHREAD_MUTEX_ERRORCHECK);
    pthread_mutex_init(&s->mu, &ma);
    pthread_mutexattr_destroy(&ma);
    imdb_stats_source(db, srv_stats, s); /* the server's counters in SHOW STATS and the export (removed at the stop) */
    pthread_mutex_init(&s->lmu, NULL);
    pthread_mutex_init(&s->hmu, NULL); /* group commit's leaf lock */
    atomic_store(&s->durable, db->seq); /* every commit so far durable (a synchronous handle, or none deferred) */
    if (o->group_commit) { /* the engine's switch: its strict watermark published first; then the hook */
        imdb_err eg = {0};
        if (imdb_set_group_commit(db, true, &eg)) {
            imdb_stats_source(db, NULL, NULL);
            pthread_mutex_destroy(&s->mu);
            pthread_mutex_destroy(&s->lmu);
            pthread_mutex_destroy(&s->hmu);
            imdbw_free(s);
            return imdb_fail_from(e, &eg, "group commit: %s", eg.msg);
        }
        imdb_set_durable_hook(db, srv_durable, s);
    }
    pthread_cond_init(&s->cv, NULL);
    pthread_cond_init(&s->pacv, NULL);
    int rc = IMDB_OK;
    if (o->spool_dir || o->server_dir) { /* N1d: COPY's spool directory (neither: COPY refused by name) */
        char path[4096];
        if (o->spool_dir) {
            if ((size_t)snprintf(path, sizeof path, "%s", o->spool_dir) >= sizeof path)
                rc = imdb_fail(e, IMDB_ERR_INVALID, "the spool directory's path is too long");
        } else if ((size_t)snprintf(path, sizeof path, "%s/spool", o->server_dir) >= sizeof path) {
            rc = imdb_fail(e, IMDB_ERR_INVALID, "the server directory's path is too long");
        }
        if (!rc) rc = imdbsp_dir(path, &s->spool_dfd, e);
    }
    s->ntal = o->max_conns ? o->max_conns : 256; /* N1e stage two: an entry for every connection's role at worst */
    if (!rc && !(s->tal = imdbw_alloc(s->ntal, sizeof *s->tal))) rc = imdb_fail(e, IMDB_ERR_NOMEM, "out of memory");
    if (!rc) rc = listen_unix(o->socket_path, &s->lfd, s->path, e);
    if (!rc && o->pg_socket) rc = listen_unix(o->pg_socket, &s->pfd, s->ppath, e); /* N2a slice 1 */
    if (!rc && o->tcp) { /* N1c: TLS 1.3 on TCP, its key and certificate from the server directory */
        if (!o->server_dir) rc = imdb_fail(e, IMDB_ERR_INVALID, "--tcp needs the server directory's certificate");
        if (!rc) rc = imdbt_server_ctx(o->server_dir, &s->tls, &s->cert_days, e);
        if (!rc && o->cb_any && !imdbt_ctx_endpoint_ok(s->tls)) /* §8f: one hash, SHA-256, for every driver */
            rc = imdb_fail(e, IMDB_ERR_INVALID, "--channel-binding any: the server's certificate is not signed with SHA-256 "
                                                "(tls-server-end-point would need another hash)");
        if (!rc) rc = listen_tcp(o->tcp, "--tcp", &s->tfd, &s->tcp_port, e);
    }
    if (!rc && o->pg_cb_require && !o->pg_tcp) /* N2a slice 3b: a binding is TLS's */
        rc = imdb_fail(e, IMDB_ERR_INVALID, "--pg-channel-binding require needs --pg-tcp (a binding is TLS's: the socket has none)");
    if (!rc && o->pg_tcp) { /* N2a slice 3b: PostgreSQL's protocol on TCP: an SSLRequest, then TLS 1.3 (tls.c's v3 context) */
        if (!o->server_dir) rc = imdb_fail(e, IMDB_ERR_INVALID, "--pg-tcp needs the server directory's certificate");
        int days = 0;
        if (!rc) rc = imdbt_server_ctx_pg(o->server_dir, &s->pgtls, &days, e);
        if (!rc && !s->tls) s->cert_days = days; /* (the same certificate: one count to warn by) */
        if (!rc && o->pg_cb_require && !imdbt_ctx_endpoint_ok(s->pgtls))
            rc = imdb_fail(e, IMDB_ERR_INVALID, "--pg-channel-binding require: the server's certificate is not signed with SHA-256 "
                                                "(tls-server-end-point would need another hash)");
        if (!rc) rc = listen_tcp(o->pg_tcp, "--pg-tcp", &s->ptfd, &s->pg_tcp_port, e);
    }
    if (!rc && pipe2(s->stop, O_CLOEXEC | O_NONBLOCK)) rc = imdb_fail(e, IMDB_ERR_IO, "pipe: %s", strerror(errno));
    if (!rc) {
        logins_publish(s, true);
        /* its own stack, never the default: RLIMIT_STACK unlimited (a supervisor's) gives glibc's threads a small one, and
         * the engine's statements (parser, expressions, views, set operations) have only run on the CLI's main thread */
        pthread_attr_t at;
        pthread_attr_init(&at);
        pthread_attr_setstacksize(&at, 64u << 20);
        if (pthread_create(&s->engine, &at, engine_main, s)) rc = imdb_fail(e, IMDB_ERR_IO, "the engine thread did not start");
        else s->engine_started = true;
        pthread_attr_destroy(&at);
    }
    if (!rc) {
        if (pthread_create(&s->acceptor, NULL, accept_main, s)) rc = imdb_fail(e, IMDB_ERR_IO, "the acceptor did not start");
        else s->acceptor_started = true;
    }
    if (rc) {
        imdb_err ignored = {0};
        imdbs_stop(s, &ignored);
        return rc;
    }
    *out = s;
    return IMDB_OK;
}

void imdbs_stop_begin(imdbs *s)
{
    pthread_mutex_lock(&s->mu);
    s->stopping = true;
    pthread_cond_broadcast(&s->cv);
    pthread_cond_broadcast(&s->pacv);
    for (conn *c = s->conns; c; c = c->next) {
        c->gone = c->gone || !c->rh; /* a connection with nothing running gets no further reply */
        if (c->wake[1] >= 0) wake(c->wake[1]);
    }
    pthread_mutex_unlock(&s->mu);
    if (s->stop[1] >= 0) wake(s->stop[1]);
}

bool imdbs_stop_ready(imdbs *s)
{
    pthread_mutex_lock(&s->mu);
    bool r = s->engine_done || !s->engine_started;
    pthread_mutex_unlock(&s->mu);
    return r;
}

void imdbs_cancel_all(imdbs *s)
{
    pthread_mutex_lock(&s->mu);
    for (conn *c = s->conns; c; c = c->next)
        if (c->running && c->ses_open) imdb_session_cancel(&c->ses);
    pthread_mutex_unlock(&s->mu);
}

int imdbs_stop(imdbs *s, imdb_err *e)
{
    if (!s) return IMDB_OK;
    imdbs_stop_begin(s);
    if (s->engine_started) pthread_join(s->engine, NULL);
    imdb_stats_source(s->db, NULL, NULL); /* (the engine thread gone: no row of a server being freed is read) */
    imdb_set_durable_hook(s->db, NULL, NULL); /* group commit: the close's sync tells no server being freed */
    if (s->acceptor_started) pthread_join(s->acceptor, NULL);
    pthread_mutex_lock(&s->mu);
    while (s->conns) {
        conn *c = s->conns;
        s->conns = c->next;
        pthread_mutex_unlock(&s->mu);
        if (c->started) pthread_join(c->th, NULL);
        conn_free(c);
        pthread_mutex_lock(&s->mu);
    }
    bool failed = s->failed || s->db->failed;
    pthread_mutex_unlock(&s->mu);
    if (s->lfd >= 0) close(s->lfd);
    if (s->tfd >= 0) close(s->tfd);
    if (s->pfd >= 0) close(s->pfd);
    if (s->ptfd >= 0) close(s->ptfd); /* N2a slice 3b */
    if (s->spool_dfd >= 0) close(s->spool_dfd);
    if (s->obj_dfd >= 0) close(s->obj_dfd);
    imdbt_ctx_free(s->tls);
    imdbt_ctx_free(s->pgtls);
    if (s->path[0]) unlink(s->path);
    if (s->ppath[0]) unlink(s->ppath);
    if (s->stop[0] >= 0) close(s->stop[0]);
    if (s->stop[1] >= 0) close(s->stop[1]);
    logins_put(s, s->lg);
    imdbw_free(s->tal);
    pthread_mutex_destroy(&s->mu);
    pthread_mutex_destroy(&s->lmu);
    pthread_mutex_destroy(&s->hmu);
    pthread_cond_destroy(&s->cv);
    pthread_cond_destroy(&s->pacv);
    imdbw_free(s);
    return failed ? imdb_fail(e, IMDB_ERR_IO, "%s", k_failed) : IMDB_OK;
}

bool imdbs_failed(imdbs *s)
{
    pthread_mutex_lock(&s->mu);
    bool f = s->failed;
    pthread_mutex_unlock(&s->mu);
    return f;
}

bool imdbs_wait_failed(imdbs *s, uint32_t ms)
{
    pthread_mutex_lock(&s->mu);
    uint64_t until = imdb_mono_ns() + (uint64_t)ms * 1000000u;
    while (!s->failed && !s->stopping && (!ms || imdb_mono_ns() < until)) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_nsec += 100 * 1000000L;
        ts.tv_sec += ts.tv_nsec / 1000000000L;
        ts.tv_nsec %= 1000000000L;
        pthread_cond_timedwait(&s->cv, &s->mu, &ts);
    }
    bool f = s->failed;
    pthread_mutex_unlock(&s->mu);
    return f;
}

/* under mu: the counts and the gauges read from the server's state */
static void counts_take(const imdbs *s, imdbs_counts *c)
{
    *c = s->n;
    c->tcp_authing = c->tcp_waiting = 0;
    c->conns = s->nconns; /* D34 */
    c->lingering = s->nlinger; /* 2b-2b */
    c->spool_held = s->spool_held;
    c->pg_portal_bytes = s->portal_bytes;
    c->group_syncs = atomic_load(&s->gsyncs); /* (the hook's, which takes no s->mu) */
    for (conn *o = s->conns; o; o = o->next) {
        c->tcp_authing += o->tcp && o->preauth && o->authing;
        c->tcp_waiting += o->tcp && o->preauth && !o->authing;
    }
}

void imdbs_counts_get(imdbs *s, imdbs_counts *c)
{
    pthread_mutex_lock(&s->mu);
    counts_take(s, c);
    pthread_mutex_unlock(&s->mu);
}

/* the server's counters for an operator (counters-export, after 2c): SHOW STATS's rows and the --stats export beside the
 * engine's, as server.* (dotted names, units as suffixes, as the engine's), by imdb_stats_source: called on the engine
 * thread, a statement's check too (imdb_stats_tick), so the counts stay live through a long statement. Every field of
 * imdbs_counts is a row here or named left out (the static assert below: a field added fails the build until it is
 * placed); the free-space rows only with a headroom (with none they would read 0: a full disk) */
static const struct srv_row {
    const char *name;
    size_t off;
    bool headroom; /* shown only with --disk-headroom */
} k_srv_rows[] = {
#define R_(n, f) {n, offsetof(imdbs_counts, f), false}
#define RH(n, f) {n, offsetof(imdbs_counts, f), true}
    R_("server.connections.accepted", accepted), R_("server.connections.live", live),
    R_("server.connections.listed", conns), R_("server.connections.lingering", lingering),
    R_("server.logins.ok", logins), R_("server.logins.refused", refusals), R_("server.logins.role_refused", role_refused),
    R_("server.logins.endpoint_binding", logins_endpoint), R_("server.logins.binding_refused", cb_refused),
    R_("server.logins.rebuilt", logins_made), R_("server.logins.lingered", linger_refused),
    R_("server.logins.closed_unlingered", linger_skipped), R_("server.tcp.authenticating", tcp_authing),
    R_("server.tcp.waiting", tcp_waiting), R_("server.requests", requests), R_("server.requests.paused", pauses),
    R_("server.statements", statements), R_("server.cancels", cancels), R_("server.cancels.client_left", leave_cancels),
    R_("server.kills.done", kills), R_("server.kills.refused", kills_refused),
    R_("server.replies.dropped_slow", dropped), R_("server.replies.pending_peak_bytes", pend_peak),
    R_("server.queue.out_of_turn_waits", oot_waits), R_("server.queue.out_of_turn_peak_bytes", oot_peak),
    R_("server.queue.role_waits", role_queue_waits), R_("server.results.spilled", res_spilled),
    R_("server.results.spill_bytes", res_spool_bytes), R_("server.results.refused", res_refused),
    R_("server.results.released_bytes", res_released), R_("server.results.files_peak", files_peak),
    R_("server.roles.spool_limits", role_spool_limits), R_("server.roles.idle_closed", idle_closed),
    R_("server.copy.in", copy_in), R_("server.copy.out", copy_out), R_("server.copy.out_result", copy_out_res),
    R_("server.copy.limits", copy_limits), R_("server.copy.waits", copy_waits), R_("server.copy.idle_closed", copy_idle),
    R_("server.spool.held_bytes", spool_held), R_("server.pg.portal_bytes", pg_portal_bytes),
    R_("server.pg.logins_tls_plus", pg_tls_plus), R_("server.pg.logins_tls_unbound", pg_tls_unbound),
    R_("server.pg.binding_refused", pg_cb_refused), /* N2a slice 3b */
    R_("server.disk.refused", disk_refused),
    R_("server.disk.kept_in_memory", disk_kept), RH("server.disk.data_low", disk_low_data),
    RH("server.disk.spool_low", disk_low_spool), RH("server.disk.data_free_bytes", disk_free_data),
    RH("server.disk.spool_free_bytes", disk_free_spool), R_("server.group.syncs", group_syncs),
    R_("server.group.held_replies", group_held), R_("server.group.failed", group_failed),
#undef R_
#undef RH
};
/* left out: wakeups, started, ticks (the tests' instruments: a loop's turns, a statement's start, the tick's count) */
enum { SRV_ROWS_LEFT_OUT = 3 };
static const char *const k_srv_ends[] = {"unauth", "refused", "left", "hup", "nval", "ebadf", "protocol", "terminate",
                                         "send", "copy_idle", "gone", "kill", "stop", "poll", "idle", "startup", "cancel"};
_Static_assert(sizeof k_srv_ends / sizeof *k_srv_ends == IMDBS_END_N, "a connection's end cause without its row's name");
_Static_assert(sizeof k_srv_rows / sizeof *k_srv_rows + SRV_ROWS_LEFT_OUT + IMDBS_END_N ==
                   sizeof(imdbs_counts) / sizeof(uint64_t),
               "a field of imdbs_counts neither a row of k_srv_rows nor named left out");

static int srv_stats(void *arg, imdb_stat_fn fn, void *ctx)
{
    imdbs *s = arg;
    imdbs_counts c;
    if (pthread_mutex_lock(&s->mu)) return IMDB_OK; /* (EDEADLK: its holder re-entered: these rows left out, never a hang) */
    counts_take(s, &c);
    pthread_mutex_unlock(&s->mu);
    int rc = IMDB_OK;
    for (size_t i = 0; !rc && i < sizeof k_srv_rows / sizeof *k_srv_rows; i++) {
        if (k_srv_rows[i].headroom && !s->o.disk_headroom) continue;
        uint64_t v;
        memcpy(&v, (const char *)&c + k_srv_rows[i].off, sizeof v);
        rc = fn(ctx, k_srv_rows[i].name, v > INT64_MAX ? INT64_MAX : (int64_t)v);
    }
    char nm[64];
    for (int k = 0; !rc && k < IMDBS_END_N; k++) {
        snprintf(nm, sizeof nm, "server.connections.ended.%s", k_srv_ends[k]);
        rc = fn(ctx, nm, c.ends[k] > INT64_MAX ? INT64_MAX : (int64_t)c.ends[k]);
    }
    return rc;
}

uint16_t imdbs_tcp_port(const imdbs *s) { return s->tcp_port; }
uint16_t imdbs_pg_tcp_port(const imdbs *s) { return s->pg_tcp_port; }

int imdbs_cert_days(const imdbs *s) { return s->cert_days; }

uint64_t imdbs_fds_needed(const imdbs_opts *o)
{
    uint64_t maxc = o->max_conns ? o->max_conns : 256;
    /* P1: a v3 listener's connections hold their portals' spool files too (PGX_SPOOLS each) where there is a spool directory */
    uint64_t pgsf = (o->pg_socket || o->pg_tcp) && (o->spool_dir || o->server_dir) ? PGX_SPOOLS : 0;
    return maxc * (3 + SPOOL_FILES + 1 + pgsf) + (uint64_t)LINGER_REFUSED * 3 + 256; /* (256: the engine's, the listeners, the stop) */
}
