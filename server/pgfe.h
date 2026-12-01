/* N2a slice 1: PostgreSQL's protocol 3.0 for imagedb-server (.work/scratch/fe/pg-slice1.md; docs/n1-design.md §9): the
 * startup, SCRAM-SHA-256 over SASL as PostgreSQL's server speaks it, and a connection's two streams after the login,
 * each a translation at the connection thread's byte boundary so nothing between changes: v3 messages in become the
 * IMDBWIR1 request frames pull reads (a Q its statements, the splitter's); IMDBWIR1 reply frames out become v3 messages
 * (COLUMNS a RowDescription, ROWS DataRows, DONE a CommandComplete, ERROR an ErrorResponse, READY a ReadyForQuery).
 * Every block the wire's counted allocator's; every input bounded before it sizes anything; strict as wire.c. */
#ifndef IMDB_PGFE_H
#define IMDB_PGFE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../src/codec.h"
#include "../src/util.h"
#include "wire.h"

#define PGFE_STARTUP_MAX 10000u            /* a startup packet's bytes: PostgreSQL's MAX_STARTUP_PACKET_LENGTH */
#define PGFE_MSG_MAX (IMDBW_SQL_MAX + 1u)  /* a message's body: a Q's text and its NUL the longest */
#define PGFE_SMALL_MAX 65536u              /* every other message's body (slice 1 takes none past it) */
#define PGFE_COPY_DATA_MAX 0x3ffffffau     /* PGCOPY: a CopyData's body (PostgreSQL's PQ_LARGE_MESSAGE_LIMIT less its length
                                            * word): streamed a piece at a time, never held whole */
#define PGFE_SASL_MAX 1024u                /* a SASL message's data */
#define PGFE_OUT_CAP (256u << 10)          /* v3 bytes held before more of the reply is taken */
#define PGFE_NONCE_MAX 128u                /* a SCRAM nonce's characters (the client's; the combined one twice that) */

enum { PGFE_SSL_REQUEST = 80877103, PGFE_GSSENC_REQUEST = 80877104, PGFE_CANCEL_REQUEST = 80877102, PGFE_PROTO_30 = 196608 };

#define PGFE_STARTUP_SETS 16 /* N2a slice 3b: a StartupMessage's settings, at most (libpq sends 3, pgjdbc 3, npgsql 1) */
#define PGFE_SET_VALUE 256   /* slice 3b: a setting's value, at most its bytes (application_name's cut later, by its rule) */
typedef struct pgfe_startup {
    uint32_t code;                       /* the protocol (PGFE_PROTO_30) or one of the requests above */
    char user[IMDBW_USER];
    char database[64];
    uint8_t nset;                        /* slice 3b: its settings (all but user, database, client_encoding), as they came:
                                          * each the engine thread's, run as its SET (imdb_session_startup_set) */
    char setn[PGFE_STARTUP_SETS][64];
    char setv[PGFE_STARTUP_SETS][PGFE_SET_VALUE];
    uint16_t setvl[PGFE_STARTUP_SETS];
    uint32_t cancel_pid, cancel_key;     /* a CancelRequest's */
} pgfe_startup;
/* a startup packet's bytes after its length word (len of them: the code first), strict: a request exactly its fields, a
 * StartupMessage's parameters NUL-terminated pairs ending in a NUL, each name once (a setting's in any case), user
 * required, client_encoding UTF8 alone by PostgreSQL's clean rule ('utf-8' too: asyncpg's), options' -c settings
 * (opts_put: before the pairs, PostgreSQL's order), replication refused, every value UTF-8; slice 3b: every other pair a setting framed for the engine (nset: a name 1 to 63 bytes, a
 * value at most PGFE_SET_VALUE - 1, at most PGFE_STARTUP_SETS of them), its verdict SET's */
int pgfe_startup_get(const uint8_t *p, uint32_t len, pgfe_startup *st, imdb_err *e);

/* SCRAM-SHA-256 (RFC 5802, 7677) as PostgreSQL 14's server: the gs2 header "n,," or "y,,", or (N2a slice 3b, over TLS)
 * SCRAM-SHA-256-PLUS's "p=tls-server-end-point,," with the certificate's hash (RFC 5929) in c=; the user from the
 * startup (the message's n= ignored, as PostgreSQL does). A refusal's SQLSTATE PostgreSQL 14's (code: raw/rawtls-pg.out) */
typedef struct pgfe_scram {
    char bare[PGFE_SASL_MAX + 1];        /* the client's first message without its gs2 header */
    char first[PGFE_SASL_MAX + 1];       /* the server's first message */
    char nonce[2 * PGFE_NONCE_MAX + 1];  /* the client's nonce and the server's */
    char gs2[32];                        /* "n,,", "y,," or "p=tls-server-end-point,," */
    size_t blen, flen, glen;
    bool plus;                           /* slice 3b: SCRAM-SHA-256-PLUS: cbind its c= data after the gs2 header */
    uint8_t cbind[32];
    char code[6];                        /* a refusal's SQLSTATE (28000, 08P01) */
    bool bindref;                        /* refused for its binding: y,, while PLUS was offered, a failed check */
} pgfe_scram;
/* the SASLInitialResponse's body: its mechanism, then the client's first message; the server's first message made
 * (pgfe_scram.first) from the login's salt and iterations and a fresh nonce. endpoint: the server certificate's
 * tls-server-end-point hash when SCRAM-SHA-256-PLUS was offered (a TLS session whose certificate admits it), else NULL:
 * PLUS then refused, and y,, taken (no binding was offered); with it y,, refused (RFC 5802's downgrade rule) */
int pgfe_scram_first(pgfe_scram *st, const uint8_t *body, size_t len, const uint8_t *salt, size_t saltlen, uint32_t iter,
                     const uint8_t *endpoint, imdb_err *e);
/* the SASLResponse's body, the client's final message: proven when its proof matches stored; sfinal then the server's
 * final message ("v=" its signature by server_key). A malformed message is an error, a wrong proof not proven */
int pgfe_scram_final(pgfe_scram *st, const uint8_t *body, size_t len, const uint8_t stored[32], const uint8_t server_key[32],
                     bool *proven, char sfinal[64], imdb_err *e);

/* the v3 messages a login writes */
void pgfe_put_auth(imdbw_buf *b, uint32_t code, const void *data, size_t n); /* 'R' */
void pgfe_put_error(imdbw_buf *b, bool fatal, const char *sqlstate, const char *msg);
/* s97 (D40 #27): a NoticeResponse: severity NOTICE (00000) or WARNING (01000), its message and its detail (NULL or "": none) */
void pgfe_put_notice(imdbw_buf *b, bool warning, const char *msg, const char *detail);
/* an engine error code (IMDB_ERR_*, negative) as a SQLSTATE */

/* a connection's two streams after the login */
typedef struct pgfe pgfe;
pgfe *pgfe_new(uint32_t pid, uint32_t key, const char *user, const char *application_name, bool super);
void pgfe_free(pgfe *f);
/* inbound: v3 bytes read from the client in (as many as pgfe_in_room takes), IMDBWIR1 request bytes out for pull; a
 * message a slice does not take (or a malformed one) ends the stream: its ErrorResponse queued out, pgfe_in_closed true.
 * PGCOPY: CopyData is COPY_DATA frames, a piece each as it arrives (its body never held whole), CopyDone COPY_DONE (no
 * body), CopyFail COPY_FAIL with its text (one NUL-terminated UTF-8 string, cut to IMDBW_MESSAGE_MAX at a character),
 * whatever mode the connection is in: the server decides (srv.c: spooled in copy-in, dropped outside it, PostgreSQL's);
 * outbound, COPY_IN a CopyInResponse */
size_t pgfe_in_room(const pgfe *f);
void pgfe_in_feed(pgfe *f, const uint8_t *p, size_t n);
size_t pgfe_in_take(pgfe *f, uint8_t *p, size_t n); /* IMDBWIR1 bytes served to pull */
bool pgfe_in_pending(const pgfe *f);                /* bytes for pull waiting (the loop reads again) */
bool pgfe_in_closed(const pgfe *f);                 /* the client said Terminate, or its stream ended in an error */
/* outbound: IMDBWIR1 reply bytes in (returns those taken: none while PGFE_OUT_CAP of v3 bytes wait), v3 bytes out */
size_t pgfe_out_feed(pgfe *f, const uint8_t *p, size_t n);
const uint8_t *pgfe_out_peek(const pgfe *f, size_t *n);
void pgfe_out_drop(pgfe *f, size_t n);
bool pgfe_out_pending(const pgfe *f); /* v3 bytes not yet written (the loop polls for writing) */
bool pgfe_failed(const pgfe *f);      /* a reply frame it could not read, or its memory: the connection ends */
/* a login answered and then refused (a role's cap, the reserve): its FATAL (53300, PostgreSQL's too_many_connections), then the close */
void pgfe_refuse(pgfe *f, const char *msg);
/* N2a slice 2: the extended query protocol's messages as requests of a v3 connection's own (an IMDBWIR1 socket refuses each:
 * they lie past IMDBW_CLIENT_LAST), each its v3 body whole, run by the engine thread (srv.c pg_run); its replies of its own
 * v3 bytes passed through whole (PGO_RAW) and the mark before an Execute's rows (PGO_NOT: its RowDescription not sent,
 * PostgreSQL's Execute sends none) */
enum { PGI_PARSE = 40, PGI_BIND, PGI_DESCRIBE, PGI_EXECUTE, PGI_SYNC, PGI_CLOSE, PGI_FLUSH, PGI_LAST = PGI_FLUSH };
/* PGO_TZ (s88, J): the offsets of the next ROWS frame's TIMESTAMPTZ values in the session's zone (imdb_cell.tz_off: IMDBWIR1's
 * ROWS carry the instant alone), u32 n then n i32 seconds east, little-endian, each within a zone's bounds (RFC 8536's
 * -89999 to 93599): the engine thread's (imdbw_rows_of), immediately before its ROWS frame, which takes one a non-NULL
 * TIMESTAMPTZ value, text or binary, in order, all of them */
enum { PGO_RAW = 120, PGO_NOT = 121, PGO_FMT = 122, PGO_TZ = 123, PGO_COPY = 124 }; /* PGO_COPY (integ I2): the next CopyInResponse's or CopyOutResponse's column count, u16 */ /* PGO_FMT (slice 2b): the next rows' result formats, u16 n then n codes */
void pgfe_put_frame(imdbw_buf *b, uint8_t type, const void *body, size_t n); /* IMDBWIR1's head (u32 length, u8 type) */
void pgfe_put_rowdesc(imdbw_buf *b, const imdbw_msg *cols);             /* RowDescription of COLUMNS' columns */
/* slice 2b: RowDescription with result format codes (n 0: text; 1: that code for every column; else one a column) */
void pgfe_put_rowdesc_fmt(imdbw_buf *b, const imdbw_msg *cols, uint16_t n, const uint8_t *codes);
/* s101: the same, each column's origin (table OID, attribute number; rel NULL: none) */
void pgfe_put_rowdesc_orig(imdbw_buf *b, const imdbw_msg *cols, uint16_t n, const uint8_t *codes, const uint32_t *rel,
                           const uint16_t *att);
/* slice 2b: a Bind's binary value by its parameter's OID, PostgreSQL's send forms (its bytes b, borrowed by v); a DataRow's
 * binary value by its column (pgfe_oid's type). 0 or IMDB_ERR_* with e */
int pgfe_bin_param(uint32_t oid, const uint8_t *b, uint32_t n, imdb_value *v, imdb_err *e);
uint32_t pgfe_bin_len(uint32_t oid); /* a fixed-width OID's length in its binary form (0: of any length) */
void pgfe_bin(const imdbw_value *v, const imdbw_col *c, imdbw_buf *b);
void pgfe_put_msg(imdbw_buf *b, char type, const void *body, size_t n);  /* a v3 message */
void pgfe_put_param(imdbw_buf *b, const char *name, const char *value); /* slice 3b: a ParameterStatus */
/* a described $n's OID (ParameterDescription's: an undecided one text, as it binds) */
uint32_t pgfe_param_oid(uint8_t type, uint8_t width);
/* a Parse's OID as a declared type (imdb_prepare_ex's): 0, numeric (no typmod: its use's scale) and an OID of no type of
 * imagedb's a hole its uses decide */
void pgfe_oid_type(uint32_t oid, uint8_t *type, uint8_t *width);
_Static_assert((int)PGI_PARSE > (int)IMDBW_CLIENT_LAST && (int)PGI_LAST < (int)IMDBW_COLUMNS, "the extended messages past every client frame type");
_Static_assert((int)PGO_RAW > (int)IMDBW_SERVER_LAST && (int)PGO_NOT > (int)IMDBW_SERVER_LAST && (int)PGO_FMT > (int)IMDBW_SERVER_LAST && (int)PGO_TZ > (int)IMDBW_SERVER_LAST, "the pass-through past every server frame type");

/* the extended messages' bodies, decoded strictly through imdb_rd (every field, nothing after; a name UTF-8 of at most 63
 * bytes, a query's text UTF-8): pure, so fuzz_pgfe reaches them */
typedef struct pgfe_parse {
    char name[64];
    const char *query; /* into the body */
    uint32_t qlen;
    uint16_t ntypes;
    uint32_t oids[IMDB_MAX_PARAMS];
} pgfe_parse;
typedef struct pgfe_bind {
    char portal[64], stmt[64];
    bool binary_param, binary_result; /* a format 1 among the parameters' or the results' */
    uint8_t pfmt[IMDB_MAX_PARAMS];   /* slice 2b: each value's format, resolved (none: text; one: every value's) */
    uint16_t nrf;                    /* the result formats as given: 0, 1 (every column's) or one a column */
    uint8_t rfmt[IMDBW_VALUES_MAX];
    uint16_t nv;
    int32_t len[IMDB_MAX_PARAMS];     /* -1: NULL */
    const uint8_t *val[IMDB_MAX_PARAMS]; /* into the body */
} pgfe_bind;
int pgfe_parse_get(const uint8_t *b, uint32_t n, pgfe_parse *out, imdb_err *e);
int pgfe_bind_get(const uint8_t *b, uint32_t n, pgfe_bind *out, imdb_err *e);
int pgfe_target_get(const uint8_t *b, uint32_t n, char *kind, char name[64], imdb_err *e); /* Describe's, Close's: S or P */
int pgfe_execute_get(const uint8_t *b, uint32_t n, char portal[64], int32_t *maxrows, imdb_err *e);

/* a DONE's status for a v3 connection: PostgreSQL's CommandComplete tag from the statement's verb and count
 * (imdb_result.verb: never its status's words) */
void pgfe_tag(const char *verb, uint64_t count, char *out, size_t cap);
/* a wire value in PostgreSQL 14's text output (the session's zone UTC in slice 1) */
void pgfe_text(const imdbw_value *v, imdbw_buf *b);
/* s88 (J): a value's text with a TIMESTAMPTZ's offset east of UTC (its wall clock there and PostgreSQL's EncodeTimezone:
 * +HH, +HH:MM, +HH:MM:SS); pgfe_text is offset 0 */
void pgfe_text_at(const imdbw_value *v, int32_t tz_off, imdbw_buf *b);
/* a column's type OID, size and typmod (RowDescription's) */
uint32_t pgfe_oid(const imdbw_col *c, int16_t *size, int32_t *typmod);

#endif
