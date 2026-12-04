/*
 * Commit log: framing, commit-record codec, chain hashing, signatures.
 *
 * Frame:  u32 magic "ILG2" | u32 body_len | u32 body_crc | u32 head_crc | body
 *         (head_crc covers the first 12 bytes, so a corrupted length field is
 *          detected instead of silently swallowing the rest of the log)
 * Body:   descriptor (109 bytes, signed) | header | u32 payload_len | payload
 *   descriptor: u8 kind(2) | u32 header_len | u64 seq | commit_hash[32] | sig[64]
 *
 * header  (chained; never rewritten):
 *         u8 version(2) | u8 digest_alg (2, below: META's) | u64 seq | u64 time_us | prev[32] |
 *         u32 n_ops | ops... | state_digest[32]
 * commit_hash = SHA256("IMDBCHN2" || header)               -- hash(prev || transaction)
 * sig         = Ed25519(writer key, "IMDBSIG2" || u64 seq || u32 header_len || commit_hash)
 *
 * The descriptor comes first and carries everything the signature covers,
 * so a stream reader authenticates a frame after 125 bytes and before it
 * allocates or decodes anything; header_len and seq are signed, so a replayed
 * descriptor can neither inflate the read nor move a commit.
 *
 * payload (redactable): for each INSERT/UPDATE op, in op order:
 *         u8 kind (0 row | 1 redacted) [ salt[16] | u32 row_len | row ]
 * Row bytes are bound to the chain through the row commitment stored in the
 * op, so payloads can be erased later without breaking the chain or the
 * signature.
 *
 * Ops (all integers little-endian):
 *   1 CREATE_TABLE u32 table | schema
 *   2 INSERT       u32 table | u64 vid | commit[32]
 *   3 DELETE       u32 table | u64 vid | commit[32]          (precondition)
 *   4 UPDATE       u32 table | u64 old_vid | old_commit[32] | u64 new_vid | new_commit[32]
 *  10 CHECKPOINT   manifest[32]
 *  11 COMPACT      u32 table | u64 purge_before | manifest[32]
 *  12 ERASE        u32 n | n x (u32 table | u64 vid | commit[32]) sorted |
 *                  u32 m | m x (u32 table | old_seg[32] | new_seg[32]) sorted |
 *                  u32 k | k x (u32 role | u64 seq | u8 what | commit[32]) sorted (L stage 2: role entries,
 *                  never beside rows) | manifest[32]
 *  13 WRITER_KEY   u32 epoch | new_pk[32] | u8 how      (the only op of its commit)
 *                  how 1 (rotation, a planned handover): signed by the current key;
 *                  every later commit by new_pk.
 *                  how 2 (promotion: the old key is gone): signed by new_pk, in a
 *                  body of kind 3, whose descriptor is followed by
 *                  u32 epoch | new_pk[32] | root_sig[64]
 *                  root_sig = Ed25519(root key from META, "IMDBPRO1" || db_id ||
 *                             u32 epoch || u64 seq || prev[32] || new_pk)
 *                  so a stream reader authenticates it (root, then new key) before
 *                  decoding anything; the header's op must repeat epoch and new_pk.
 *                  Epochs count up from 0 (META's writer key) by one.
 *  14 CREATE_INDEX u32 table | u8 flags | u8 ncols | ncols x u16 column | u8 len | name  (alone)
 *  15 DROP_INDEX   u32 table | u8 len | name                                              (alone)
 *  16 SET_RETENTION u32 table | u64 microseconds (all ones: FOREVER)  (after each CREATE_TABLE, or alone)
 *  17 EXPIRE       u32 table | u64 before   (only EXPIREs in its commit, one a table, by table)
 *  18 RETIRE       u64 boundary | manifest[32]                        (alone)
 */
#ifndef IMDB_LOG_H
#define IMDB_LOG_H

#include <stdbool.h>
#include <stdint.h>

#include "codec.h"
#include "sha256.h"
#include "sign.h"
#include "util.h"

#define IMDB_FRAME_MAGIC 0x32474C49u /* "ILG2" */
#define IMDB_FRAME_HDR   16u
#define IMDB_BODY_KIND   2u
#define IMDB_BODY_KIND_PROMOTE 3u     /* a promotion commit: the descriptor and its root certificate */
#define IMDB_BODY_DESC   109u         /* kind + header_len + seq + commit_hash + sig */
#define IMDB_BODY_EXT    100u         /* kind 3: epoch + new_pk + root_sig */
#define IMDB_PROMOTE_MSG_LEN 100u     /* the root-signed bytes of a promotion */
#define IMDB_SIGMSG_LEN  52u
#define IMDB_HEADER_MIN  86u          /* header with no ops */
#define IMDB_LOG_VERSION 3 /* P2 (the format design, slice 1): 2 is refused by name, no reader kept before the freeze */
#define IMDB_LOG_VERSION_F2 4 /* format 2 (docs/format-2-step.md): commits from the FORMAT_STEP on (3 before it); a format-1
                                * binary refuses 4 by name; a schema is read by its commit's version */
/* The on-disk format (docs/format-1.md): format 1 is META 5, log version 3 (tagged segments version 1, ops 1 to
 * IMDB_OP_FORMAT1_LAST), manifest version 21, segments of imagedb.format "2", digest_alg 2; a later one is refused by
 * name. db.c asserts the versions it covers: a change to one is a format step (docs/format-1.md §4). */
#define IMDB_FORMAT 2u /* the newest format this binary writes (format 2 once a copy is upgraded: docs/format-2-step.md) */
#define IMDB_DIGEST_ALG_LTHASH16_TREE 2 /* elements by ChaCha20 keyed by the commitment; the digest a tree of eight leaves: format
                                         * 1's one algorithm (1, LtHash16 by MGF1-SHA256, dropped before the freeze, 2026-11-15) */

enum {
    IMDB_OP_CREATE_TABLE = 1,
    IMDB_OP_INSERT = 2,
    IMDB_OP_DELETE = 3,
    IMDB_OP_UPDATE = 4,
    IMDB_OP_CHECKPOINT = 10,
    IMDB_OP_COMPACT = 11,
    IMDB_OP_ERASE = 12,
    IMDB_OP_WRITER_KEY = 13,
    IMDB_OP_CREATE_INDEX = 14, /* alone in its commit: u32 table, u8 flags (IMDB_INDEX_UNIQUE), u8 ncols,
                                  ncols u16 columns, the index name */
    IMDB_OP_DROP_INDEX = 15,   /* alone in its commit: u32 table, the index name */
    IMDB_OP_SET_RETENTION = 16, /* u32 table, u64 retention_us: IMDB_RETAIN_FOREVER, or IMDB_RETAIN_MIN_US to
                                   IMDB_RETAIN_MAX_US (limits.h). Every CREATE_TABLE is followed at once by its table's,
                                   so a table's retention is always logged: a reader never supplies a default */
    IMDB_OP_EXPIRE = 17,        /* u32 table, u64 before (purge_before below): the table's new horizon, its history
                                   older than its retention no longer answered; nothing rewritten. A commit holding one
                                   holds only EXPIREs, at most one a table, by table; before is past the table's horizon,
                                   below the commit, and the first commit of a log segment at least the table's
                                   retention older than this one (VERIFY and the auditor check it: the log proves the
                                   retention was honoured) */
    IMDB_OP_RETIRE = 18,        /* u64 boundary (purge_before below) | manifest[32]: every version ended at or before
                                   the boundary leaves the version store, the lake and the indexes; alone in its
                                   commit, a publish. The boundary ends a log segment, is past the previous one and
                                   below every table's horizon (VERIFY and the auditor check it), so nothing a
                                   horizon still answers is dropped */
    IMDB_OP_DROP_TABLE = 19,    /* u32 table (1f): every live version of the table ends at this commit, and the table
                                   becomes a tombstone: its name free, its history kept for AS OF and ERASE until its
                                   retention expires it. Its commit holds only it, after at most one SET_RETENTION of
                                   the same table (DROP TABLE t RETENTION r); the table is live, and its retention,
                                   that op applied, is not FOREVER (replay, VERIFY and the auditor check both) */
    IMDB_OP_CREATE_VIEW = 20,   /* alone in its commit (P2 S7): a view's definition (imdb_viewdef below): the next view
                                   id (dense, never reused), a name no live table or view holds, its columns' names and
                                   types, the tables and views its query names (each live), its query's text as written.
                                   Replay re-binds the text against the catalog at the commit and wants exactly the
                                   logged columns and dependencies; the auditor, which has no parser, checks the rest */
    IMDB_OP_DROP_VIEW = 21,     /* alone in its commit (P2 S7): u32 view: live, and no live view names it; it becomes a
                                   tombstone (its id, name and the two commits), its name free */
    IMDB_OP_ALTER_TABLE = 22,   /* alone in its commit (F1): u32 table (live), u8 kind (IMDB_ALTER_*), the kind's
                                   payload: ADD COLUMN a column (u8 length, name, u8 type, precision, scale, flags:
                                   NULLABLE alone or none), u8 1 and its DEFAULT in the row encoding of one value
                                   (u8 0: none; a NOT NULL column has one), at the next position; RENAME COLUMN u16
                                   position (live) and the new name; RENAME TABLE the new name; F1 stage 4: DROP
                                   COLUMN, SET NOT NULL, DROP NOT NULL and DROP DEFAULT a u16 position (live); SET
                                   DEFAULT a u16 position, its column's u8 type, precision and scale, and the value
                                   in the row encoding of one NOT NULL value (never NULL: DROP DEFAULT is that);
                                   SET TYPE a u16 position and the new u8 type, precision and scale (widening
                                   alone). A position names a column for its life. Each makes the
                                   table's next schema version; no row is re-encoded (design.md §5, Schema versions) */
    IMDB_OP_COLUMN_DEFAULTS = 23, /* F2a: right after its table's CREATE_TABLE and SET_RETENTION, in their commit: u32
                                     table, u16 n (1 to the columns), each a u16 column (strictly increasing), u8 kind
                                     (IMDB_DEFK_*) and, for IMDB_DEFK_VALUE, the value in the row encoding of one NOT
                                     NULL value of the column; a clock kind suits its column's type (imdb_defk_fits);
                                     F2a-2: IMDB_DEFK_IDENTITY_ALWAYS, IMDB_DEFK_IDENTITY and IMDB_DEFK_NEXTVAL a u32
                                     sequence (an INT64 column's; an IDENTITY's sequence made in the same commit); F2c:
                                     IMDB_DEFK_GENERATED a u32 length and its expression's text (the generated ones'
                                     texts IMDB_MAX_CHECK_TEXT bytes together at most) */
    IMDB_OP_CREATE_SEQUENCE = 24, /* F2a-2: its definition (imdb_seqdef_encode: id, name, width, increment, bounds,
                                     start); in a commit that may create its table too, before that table's CREATE */
    IMDB_OP_DROP_SEQUENCE = 25,   /* F2a-2: u32 sequence (live, no live DEFAULT naming it); alone in its commit */
    IMDB_OP_SEQ_ADVANCE = 26,     /* F2a-2: u32 sequence, i64 mark: at or past every value nextval has handed out from
                                     the sequence (s117 part B: the exact last value in a commit of the transaction that
                                     drew it; a reserve, last plus IMDB_SEQ_RESERVE increments capped at the bound, for
                                     draws that lost their commit or wait in a block still open, in the next commit of
                                     row ops, marks or setvals, any session's, or a commit of marks alone; db.h
                                     imdb_sequence); last in the commit, by sequence, one each; marks only advance (in
                                     the increment's direction, from the last SEQ_SET or the start), within the bounds
                                     and aligned */
    IMDB_OP_SEQ_SET = 27,         /* F2a-2: setval: u32 sequence, i64 value, u8 called (0 or 1); in a commit of
                                     SEQ_SETs and SEQ_ADVANCEs alone. s117 part B: a clean close's commit of SEQ_SETs
                                     alone puts each sequence's exact state back below its reserve */
    IMDB_OP_TABLE_CHECKS = 28,    /* F2b-1: a CREATE's CHECK constraints, right after its CREATE_TABLE, SET_RETENTION and
                                     COLUMN_DEFAULTS (when it has one), in their commit: u32 table, then imdb_checks_put's
                                     list (1 to IMDB_MAX_CHECKS, by name). Catalog state, as a DEFAULT: no schema hash
                                     covers it; replay and VERIFY bind each text against the CREATE's schema */
    IMDB_OP_TABLE_FKS = 29,       /* F2b-2: a CREATE's FOREIGN KEYs, right after its CREATE_TABLE, SET_RETENTION and any
                                     COLUMN_DEFAULTS and TABLE_CHECKS, in their commit: u32 table, then imdb_fks_put's list
                                     (1 to IMDB_MAX_FKS, by name). Catalog state, as a CHECK (docs/fk-design.md) */
    IMDB_OP_CREATE_ENUM = 30,     /* F3g: an ENUM type's definition (imdb_enumdef_encode: id, name, labels); alone */
    IMDB_OP_DROP_ENUM = 31,       /* F3g: u32 type (live; no column, in any retained table's history, and no live view
                                     naming it): its tombstone keeps its labels; alone */
    IMDB_OP_ENUM_ADD = 32,        /* F3g: u32 type (live), a label (u8 length, bytes) it does not hold, appended; alone */
    IMDB_OP_CREATE_ROLE = 33,     /* L (N2's records): a role, one body with ALTER_ROLE: u32 id | u32 fields (IMDB_RF_*) |
                                     attributes u32 (field 1) | the name's commitment[32] (field 2) | the verifier (field
                                     4: u8 0 none, or 1 and its commitment[32]); CREATE has fields 1 and 2. The name and
                                     the verifier are payload entries (imdb_rpay), erasable; alone (docs/roles-design.md) */
    IMDB_OP_ALTER_ROLE = 34,      /* L: the same body, a live role, at least one field; alone */
    IMDB_OP_DROP_ROLE = 35,       /* L: u32 id (live; no grant or membership names it); alone */
    IMDB_OP_GRANT = 36,           /* L: u32 n | n records (imdb_grant_rec), strictly increasing, each exactly what it
                                     adds; alone */
    IMDB_OP_REVOKE = 37,          /* L: the same, each exactly what it removes; alone */
    IMDB_OP_FORMAT1_LAST = 37,    /* format 1's last op: one past it a later imagedb's, refused by name (docs/format-1.md) */
    /* 38: reserved (R1.1's records), refused by name */
    IMDB_OP_FORMAT_STEP = 39,     /* format 2 (docs/format-2-step.md): u32 the format reached (2 alone); alone in its commit; once */
    IMDB_OP_TABLE_KEY_NAME = 40,  /* format 2: u32 table | u8 length (1..63) | the name: a CREATE's key named other than its default
                                   * (<table>_pkey), last after its CREATE's ops (SET_RETENTION, COLUMN_DEFAULTS, TABLE_CHECKS,
                                   * TABLE_FKS); a log-version-4 commit's alone; its name in aname */
    IMDB_OP_FORMAT2_LAST = 40,    /* format 2's last op: past it a later imagedb's, refused by name */
};

/* op 22's kinds (F1) */
enum {
    IMDB_ALTER_ADD_COLUMN = 1,
    IMDB_ALTER_RENAME_COLUMN = 2,
    IMDB_ALTER_RENAME_TABLE = 3,
    IMDB_ALTER_DROP_COLUMN = 4,  /* F1 stage 4: the position stays consumed; the rows keep their bytes */
    IMDB_ALTER_SET_NOT_NULL = 5, /* every live row at the commit holds a value there (replay, VERIFY, the auditor) */
    IMDB_ALTER_DROP_NOT_NULL = 6,
    IMDB_ALTER_SET_DEFAULT = 7,  /* the column's write default (an INSERT or COPY leaving it out); the missing value
                                    the rows before its ADD read stays the ADD's */
    IMDB_ALTER_DROP_DEFAULT = 8,
    IMDB_ALTER_SET_TYPE = 9,     /* widening: every stored value stays valid as the new type */
    IMDB_ALTER_SET_DEFAULT_CLOCK = 10, /* F2a: a u16 position and a clock kind (IMDB_DEFK_* past VALUE) its type suits */
    IMDB_ALTER_ADD_CHECK = 11,   /* F2b-1: a CHECK constraint (imdb_check: its name, none of the table's live ones', and
                                    its text); every live row at the commit passes it (replay and the auditor) */
    IMDB_ALTER_DROP_CHECK = 12,  /* F2b-1: DROP CONSTRAINT: a live CHECK's name */
    IMDB_ALTER_ADD_FK = 13,      /* F2b-2: a FOREIGN KEY (imdb_fk: its name, none of the table's live constraints'); every
                                    live row at the commit references a live parent key (replay and the auditor) */
    IMDB_ALTER_DROP_FK = 14,     /* F2b-2: DROP CONSTRAINT: a live FOREIGN KEY's name */
    IMDB_ALTER_LAST = IMDB_ALTER_DROP_FK,
    /* format 2 (docs/format-2-step.md), in a format-2 container alone: */
    IMDB_ALTER_ADD_PRIMARY_KEY = 15, /* u8 n (1..8) | u16 positions, in key order, distinct | u8 name length (1..63) | name: the
                                      * columns NOT NULL in the same version (PostgreSQL's); a keyless table's alone */
    IMDB_ALTER_DROP_PRIMARY_KEY = 16, /* no body: the table keyless after, its columns NOT NULL still (PostgreSQL's) */
    IMDB_ALTER_LAST_F2 = IMDB_ALTER_DROP_PRIMARY_KEY,
};

/* F2b-1: a CHECK constraint: its name (an identifier, folded) and its text as written (strict UTF-8 without NUL, 1 to
 * IMDB_MAX_CHECK_TEXT bytes: a condition over its table's columns, bound by the engine's and the auditor's own binder,
 * design.md §5, CHECK constraints). A list (op 28, a manifest's version 1): u16 n (1 to IMDB_MAX_CHECKS; a manifest's
 * 0 too), each u8 name length, the name, u32 text length and the text, by name strictly increasing (so each once), the
 * texts IMDB_MAX_CHECK_TEXT bytes together at most. Op 22's kind 11 is one of them, kind 12 its name alone */
typedef struct imdb_check {
    char name[IMDB_MAX_IDENT + 1];
    uint32_t len;
    const char *text; /* len bytes and a NUL (the text holds none) */
} imdb_check;
bool imdb_check_text_ok(const char *s, uint32_t len);
/* put: IMDB_ERR_INVALID (the buffer's sticky error) unless the list is valid; get: strict, *out one allocation (the
 * array, then each text), the caller's to free whatever it returns */
void imdb_checks_put(imdb_buf *b, const imdb_check *c, uint16_t n);
int imdb_checks_get(imdb_rd *r, bool none_ok, imdb_check **out, uint16_t *n, const char *what, imdb_err *e);
bool imdb_checks_ok(const imdb_check *c, uint16_t n);

/* F2b-2: a FOREIGN KEY (docs/fk-design.md): its name (an identifier, folded; one name space with the table's CHECKs),
 * its columns by position (1 to IMDB_MAX_KEY_COLS, each once), the parent table's id and the parent's primary key
 * columns by position in its key order (as many), ON DELETE and ON UPDATE. A list (op 29, a manifest's version 1): u16 n
 * (1 to IMDB_MAX_FKS; a manifest's 0 too), each u8 name length, the name, u8 ncols, each u16 position, u32 parent,
 * each u16 parent position, u8 on_delete (IMDB_FK_*), u8 on_update (NO ACTION or RESTRICT: a key is never updated), by
 * name strictly increasing. Op 22's kind 13 is one of them, kind 14 its name alone. The positions' meaning (live
 * columns, the parent's key, the types) is the catalog's rule, not the codec's */
enum { IMDB_FK_NO_ACTION = 0, IMDB_FK_RESTRICT = 1, IMDB_FK_CASCADE = 2, IMDB_FK_SET_NULL = 3, IMDB_FK_SET_DEFAULT = 4 };
typedef struct imdb_fk {
    char name[IMDB_MAX_IDENT + 1];
    uint8_t ncols, on_delete, on_update;
    uint16_t cols[IMDB_MAX_KEY_COLS];
    uint32_t parent;
    uint16_t pcols[IMDB_MAX_KEY_COLS];
} imdb_fk;
bool imdb_fks_ok(const imdb_fk *f, uint16_t n);
void imdb_fks_put(imdb_buf *b, const imdb_fk *f, uint16_t n);
int imdb_fks_get(imdb_rd *r, bool none_ok, imdb_fk **out, uint16_t *n, const char *what, imdb_err *e);

/* F2a: a column default's kind: a constant, or the clock read when a row is written (PostgreSQL's: the transaction's
 * start, design.md §5, Clock values); a clock kind suits a column type by imdb_defk_fits */
enum {
    IMDB_DEFK_VALUE = 1,
    IMDB_DEFK_CURRENT_TIMESTAMP = 2, /* a TIMESTAMPTZ (the instant) or a TIMESTAMP (its wall clock in the session's zone) */
    IMDB_DEFK_LOCALTIMESTAMP = 3,    /* a TIMESTAMP */
    IMDB_DEFK_CURRENT_DATE = 4,      /* a DATE */
    IMDB_DEFK_LOCALTIME = 5,         /* a TIME */
    IMDB_DEFK_CLOCK_LAST = IMDB_DEFK_LOCALTIME,
    IMDB_DEFK_IDENTITY_ALWAYS = 6,   /* F2a-2: GENERATED ALWAYS AS IDENTITY: its own sequence, a value given refused */
    IMDB_DEFK_IDENTITY = 7,          /* GENERATED BY DEFAULT AS IDENTITY, SERIAL: its own sequence */
    IMDB_DEFK_NEXTVAL = 8,           /* DEFAULT nextval('s'): a sequence of its own life */
    IMDB_DEFK_GENERATED = 9,         /* F2c: GENERATED ALWAYS AS (expr) STORED: its text as written (op 28's texts' rules), the
                                        column's value on every row computed from the row: no key, SUBJECT or FLOAT64 column */
    IMDB_DEFK_RANDOM_UUID = 10,      /* F3d: DEFAULT gen_random_uuid(): a UUID column's, drawn at each write and logged in the row (a
                                        verifier never draws); a CREATE's or a SET DEFAULT's, never an ADD's (one value for every older
                                        row: PostgreSQL draws one a row) */
    IMDB_DEFK_LAST = IMDB_DEFK_RANDOM_UUID,
};
bool imdb_defk_fits(uint8_t kind, uint8_t type);

/* F2a: one of a CREATE TABLE's column defaults (op 23) */
typedef struct imdb_coldef {
    uint16_t col;  /* the column, by its index in the CREATE's schema (its position) */
    uint8_t kind;  /* IMDB_DEFK_* */
    imdb_value v;  /* IMDB_DEFK_VALUE: the value (a TEXT's bytes in the record) */
    uint32_t seq;  /* F2a-2: the IDENTITY and NEXTVAL kinds' sequence */
    const char *text; /* F2c: IMDB_DEFK_GENERATED's expression (tlen bytes, no NUL: in the record, or the owner's) */
    uint32_t tlen;
} imdb_coldef;
bool imdb_coldefs_ok(const imdb_schema *s, const imdb_coldef *defs, uint16_t ndefs);
/* op 23's body after its table, and a manifest's version 1 (lake.h): u16 n, each a u16 column (strictly increasing), u8
 * kind and, for a value, its row encoding; get: strict (none_ok: n may be 0), a TEXT pointing into r's bytes, *defs the
 * caller's to free whatever it returns */
void imdb_coldefs_put(imdb_buf *b, const imdb_schema *s, const imdb_coldef *defs, uint16_t n);
int imdb_coldefs_get(imdb_rd *r, const imdb_schema *s, bool none_ok, imdb_coldef **defs, uint16_t *n, const char *what,
                     imdb_err *e);

/* P2 S7: a view's definition, as op 20 logs it and a manifest keeps a live view's (imdb_viewdef_encode): u32 id, the
 * name (u8 length, bytes), u16 columns each a name, a type (IMDB_T_*) and a scale (a DECIMAL's, else 0), u16
 * dependencies each a kind (IMDB_VIEWDEP_*) and a u32 id, strictly increasing by kind then id, u32 text length and the
 * text: strict UTF-8 without NUL, 1 to IMDB_MAX_VIEW_TEXT bytes. Every name is an identifier folded to lowercase. */
#define IMDB_VIEWDEP_TABLE 1
#define IMDB_VIEWDEP_VIEW 2
#define IMDB_VIEWDEP_TYPE 3 /* F3g: an ENUM type the view uses (a column's, its text's): DROP TYPE's RESTRICT reads it */
typedef struct imdb_viewcol {
    char name[IMDB_MAX_IDENT + 1];
    uint8_t type, scale;
    uint16_t eid; /* F3g: an ENUM column's type id, logged where another type logs its scale byte (u16) */
} imdb_viewcol;
typedef struct imdb_viewdep {
    uint8_t kind;
    uint32_t id;
} imdb_viewdep;
/* F2a-2: a sequence's definition, as op 24 logs it and a manifest keeps it (imdb_seqdef_encode): u32 id, the name (u8
 * length, bytes), u8 width (an INT64 column's precision: 16, 32, or 0 for 64 bits), i64 increment (not 0), i64 min,
 * i64 max (min < max, both within the width), i64 start (within them) */
typedef struct imdb_seqdef {
    uint32_t id;
    char name[IMDB_MAX_IDENT + 1];
    uint8_t width;
    int64_t inc, min, max, start;
} imdb_seqdef;
bool imdb_seqdef_ok(const imdb_seqdef *d);
void imdb_seqdef_encode(const imdb_seqdef *d, imdb_buf *b);
int imdb_seqdef_decode(imdb_rd *r, imdb_seqdef *d, const char *what, imdb_err *e);

typedef struct imdb_viewdef {
    uint32_t id;
    char name[IMDB_MAX_IDENT + 1];
    uint16_t ncols, ndeps;
    uint32_t text_len;
    imdb_viewcol *cols; /* allocated: ncols */
    imdb_viewdep *deps; /* allocated: ndeps, NULL for none */
    char *text;         /* allocated: text_len bytes and a NUL (the text holds none) */
} imdb_viewdef;
void imdb_viewdef_free(imdb_viewdef *d); /* its arrays and itself; NULL is nothing */

/* F3g: an ENUM type's definition, as op 30 logs it and a manifest keeps it (imdb_enumdef_encode): u32 id (1 to
 * IMDB_MAX_ENUMS), the name (u8 length, bytes), u16 n (0 to IMDB_MAX_ENUM_LABELS), n labels (u8 length 0 to
 * IMDB_MAX_ENUM_LABEL, bytes: strict UTF-8 without NUL, each once). One allocation: the struct, the n + 1 offsets of its
 * labels in text, their bytes back to back */
typedef struct imdb_enumdef {
    uint32_t id;
    char name[IMDB_MAX_IDENT + 1];
    uint16_t n;
    uint64_t *at;   /* n: the commit that made label k (the CREATE's, or its ADD VALUE's; 0 until the install stamps it):
                     * not logged (the commit is the op's), in the manifest after the definition; an AS OF read sees a prefix */
    uint32_t *off;  /* n + 1: label k is text[off[k], off[k + 1]) */
    char *text;
} imdb_enumdef;
bool imdb_enum_label_ok(const char *s, size_t n);
/* a definition from n labels (each its bytes and length), checked; *out allocated (imdb_enumdef_free) */
int imdb_enumdef_make(uint32_t id, const char *name, const char *const *lab, const size_t *len, uint16_t n,
                      imdb_enumdef **out, imdb_err *e);
/* d with one label appended (ADD VALUE), checked: *out allocated */
int imdb_enumdef_append(const imdb_enumdef *d, const char *lab, size_t len, imdb_enumdef **out, imdb_err *e);
int imdb_enumdef_find(const imdb_enumdef *d, const char *lab, size_t len); /* its ordinal, or -1 */
void imdb_enumdef_encode(const imdb_enumdef *d, imdb_buf *b);
int imdb_enumdef_decode(imdb_rd *r, imdb_enumdef **out, const char *what, imdb_err *e);
void imdb_enumdef_free(imdb_enumdef *d);
int imdb_enumdef_copy(const imdb_enumdef *d, imdb_enumdef **out, imdb_err *e); /* one allocation, as made */
bool imdb_enumdef_same(const imdb_enumdef *a, const imdb_enumdef *b); /* the labels and their commits */
void imdb_enumdef_stamp(imdb_enumdef *d, uint16_t from, uint64_t seq);  /* labels from.. made at commit seq */
uint16_t imdb_enumdef_count_at(const imdb_enumdef *d, uint64_t snap);  /* the labels a read at snap sees */
bool imdb_enumdef_at_ok(const imdb_enumdef *d, uint64_t created_at);   /* the commits well formed (a manifest's) */
void imdb_viewdef_encode(const imdb_viewdef *d, imdb_buf *b);
int imdb_viewdef_decode(imdb_rd *r, imdb_viewdef **out, imdb_err *e); /* *out allocated; strict (above) */
int imdb_viewdef_check(const imdb_viewdef *d, imdb_err *e);           /* the decoder's rules, for the writer's side */
bool imdb_viewdep_less(const imdb_viewdep *a, const imdb_viewdep *b);

/* A table's retention (op 16): how long its history stays answerable (AS OF) after a version ends. */
#define IMDB_RETAIN_FOREVER UINT64_MAX
#define IMDB_RETAIN_DEFAULT_US (24ull * 3600 * 1000000) /* a table created without RETENTION (the user, 2026-10-28) */
static inline bool imdb_retention_ok(uint64_t us)
{
    return us == IMDB_RETAIN_FOREVER || (us >= IMDB_RETAIN_MIN_US && us <= IMDB_RETAIN_MAX_US);
}

enum { IMDB_WRITER_ROTATE = 1, IMDB_WRITER_PROMOTE = 2 };

enum { IMDB_PAYLOAD_ROW = 0, IMDB_PAYLOAD_REDACTED = 1 };

/* L: a role op's fields and a role's attributes (the rest of each u32 reserved: refused) */
enum { IMDB_RF_ATTRS = 1, IMDB_RF_NAME = 2, IMDB_RF_VERIFIER = 4, IMDB_RF_KNOWN = 7 };
enum { IMDB_RA_LOGIN = 1, IMDB_RA_SUPERUSER = 2, IMDB_RA_KNOWN = 3 };
/* L: privileges (the rest reserved: refused); object kinds (3 sequence and 4 type reserved); record kinds */
enum { IMDB_PRIV_SELECT = 1, IMDB_PRIV_INSERT = 2, IMDB_PRIV_UPDATE = 4, IMDB_PRIV_DELETE = 8, IMDB_PRIV_ALL = 15 };
enum { IMDB_OBJ_TABLE = 1, IMDB_OBJ_VIEW = 2 };
enum { IMDB_GRANT_PRIV = 1, IMDB_GRANT_MEMBER = 2 };
enum { IMDB_RPAY_NAME = 1, IMDB_RPAY_VERIFIER = 2 }; /* an entry's what, in its commitment */

/* L: a role op's payload entry (a name or a verifier), as a row's: its kind, salt and bytes in the payload, its
 * commitment in the header (imdb_role_commit). bytes point into the record, or into the writer's carrier (imdb_role) */
typedef struct imdb_rpay {
    uint8_t pkind; /* IMDB_PAYLOAD_ROW: its bytes are here; IMDB_PAYLOAD_REDACTED: erased */
    uint8_t salt[16];
    const uint8_t *bytes;
    uint32_t len;
    uint8_t commit[32];
} imdb_rpay;

/* L: a GRANT's or REVOKE's record. A privilege: grantee a, object (okind, b), privs; a membership: member a, group
 * b, privs its options. gopt, ncols and grantor are 0 in this format's first slice (WITH GRANT OPTION, column
 * privileges, grantors later); grantee 0 is PUBLIC, reserved */
typedef struct imdb_grant_rec {
    uint8_t kind, okind;
    uint32_t a, b, privs, gopt, grantor;
    uint16_t ncols;
} imdb_grant_rec;
#define IMDB_GRANT_REC_PRIV 24 /* encoded: u8 kind, u32 a, u8 okind, u32 b, privs, gopt, u16 ncols, u32 grantor */
#define IMDB_GRANT_REC_MEMBER 17 /* u8 kind, u32 member, group, options, grantor */

typedef struct imdb_erase_ent {
    uint32_t table;
    uint64_t vid;
    uint8_t commit[32];
} imdb_erase_ent;

/* L stage 2: ERASE ROLE's entry, op 12's third list: a role's name or verifier set at commit seq, by its commitment */
typedef struct imdb_rerase {
    uint32_t role;
    uint64_t seq;
    uint8_t what; /* IMDB_RPAY_* */
    uint8_t commit[32];
} imdb_rerase;
#define IMDB_RERASE_BYTES 45 /* encoded: u32 role | u64 seq | u8 what | commitment */
int imdb_rerase_cmp(const imdb_rerase *a, const imdb_rerase *b); /* by (role, seq, what) */

typedef struct imdb_rewrite {
    uint32_t table;
    uint8_t old_hash[32];
    uint8_t new_hash[32];
} imdb_rewrite;

#define IMDB_INDEX_UNIQUE 1u /* op 14's one flag (and manifest version 3's); the others are zero */
#define IMDB_INDEX_CONSTRAINT 2u /* format 2: a UNIQUE constraint (CREATE TABLE's UNIQUE), told from a CREATE UNIQUE INDEX;
                                  * with UNIQUE alone (docs/format-2-step.md) */
static inline bool imdb_index_flags_ok(unsigned flags, int format)
{
    return flags == 0 || flags == IMDB_INDEX_UNIQUE || (format >= 2 && flags == (IMDB_INDEX_UNIQUE | IMDB_INDEX_CONSTRAINT));
}

struct imdb_role; /* L: role.h, the carrier of a role op's change */

/* L: ops 33 to 37's fields, behind a pointer (most ops are rows: tx_push zeroes each op whole) */
typedef struct imdb_roleop {
    uint32_t rid, rfields, rattrs; /* CREATE_ROLE, ALTER_ROLE: the role, its fields, its attributes; DROP_ROLE: rid */
    imdb_rpay rname, rver;         /* the name's and the verifier's payload entries */
    bool rvnone;                   /* ALTER's PASSWORD NULL: a verifier field with no entry */
    imdb_grant_rec *grants;        /* GRANT and REVOKE: the records (allocated) */
    uint32_t ngrants;
    struct imdb_role *rnew;        /* the change, from the writer or the apply: the install takes it */
} imdb_roleop;

typedef struct imdb_op {
    uint8_t code;
    uint32_t table;
    uint64_t vid;              /* INSERT: new vid; DELETE/UPDATE: old vid  */
    uint8_t commit[32];        /* INSERT: new commit; DELETE/UPDATE: old  */
    uint64_t new_vid;          /* UPDATE */
    uint8_t new_commit[32];    /* UPDATE */
    /* payload of the new version (INSERT/UPDATE) */
    uint8_t pkind;
    uint8_t salt[16];
    const uint8_t *row;
    uint32_t row_len;
    /* CREATE_TABLE */
    imdb_schema *schema;
    /* CHECKPOINT / COMPACT; EXPIRE: purge_before is the new horizon; RETIRE: the boundary */
    uint8_t manifest[32];
    uint64_t purge_before;
    /* SET_RETENTION */
    uint64_t retention_us;
    /* ERASE */
    imdb_erase_ent *erase;
    uint32_t n_erase;
    imdb_rewrite *rewrites;
    uint32_t n_rewrites;
    imdb_rerase *rerase;       /* L stage 2: the role entries it erases (allocated), by (role, seq, what) */
    uint32_t n_rerase;
    /* FORMAT_STEP (format 2): the format reached */
    uint32_t format;
    /* CREATE_INDEX / DROP_INDEX (table above) */
    uint8_t iflags, incols;
    uint16_t icols[IMDB_MAX_INDEX_COLS];
    char *iname;               /* allocated: IMDB_MAX_IDENT + 1 */
    /* CREATE_VIEW: the definition (allocated; an install takes it); DROP_VIEW: the view (P2 S7) */
    imdb_viewdef *vdef;
    uint32_t view;
    /* ALTER_TABLE (F1): akind; ADD COLUMN: acol, adef (adef.null: no DEFAULT; a TEXT's bytes in the record); every
     * other kind but RENAME TO: apos, a position; RENAME COLUMN and TABLE: aname (allocated, IMDB_MAX_IDENT + 1); SET
     * DEFAULT: acol's type, precision and scale (the column's), adef; SET TYPE: acol's the new ones (stage 4) */
    uint8_t akind;
    imdb_column acol;
    imdb_value adef;
    uint16_t apos;
    char *aname;
    uint8_t aclock;            /* F2a: SET_DEFAULT_CLOCK's kind (IMDB_DEFK_*) */
    uint8_t akn;               /* format 2: ADD PRIMARY KEY's columns, akp[] their positions in key order; its name in aname */
    uint16_t akp[IMDB_MAX_KEY_COLS];
    /* COLUMN_DEFAULTS (F2a): its CREATE's defaults (allocated), in column order */
    imdb_coldef *defs;
    uint16_t ndefs;
    /* F2b-1: TABLE_CHECKS' list, ALTER's ADD CHECK's one (one allocation, imdb_checks_get's); DROP CHECK: aname */
    imdb_check *chk;
    uint16_t nchk;
    /* F2b-2: TABLE_FKS' list, ALTER's ADD FK's one (allocated); DROP FK: aname */
    imdb_fk *fk;
    uint16_t nfk;
    /* F2a-2: CREATE_SEQUENCE's definition (allocated); DROP_SEQUENCE, SEQ_ADVANCE and SEQ_SET: seq, sval (the mark or
     * the value) and scalled */
    imdb_seqdef *sdef;
    uint32_t seq;
    /* F3g: CREATE_ENUM's definition (allocated); DROP_ENUM's and ENUM_ADD's type; ENUM_ADD's label in aname */
    imdb_enumdef *edef;
    uint32_t eid;
    int64_t sval;
    uint8_t scalled;
    imdb_roleop *ro;           /* L: ops 33 to 37 (allocated) */
    /* WRITER_KEY */
    uint32_t epoch;
    uint8_t new_pk[IMDB_PUBKEY_LEN];
    uint8_t how;
} imdb_op;

typedef struct imdb_commit_rec {
    uint64_t seq;
    uint64_t time_us;
    uint8_t alg;               /* IMDB_DIGEST_ALG_*: the database's, which the digest below is computed by */
    uint8_t lver;              /* format 2: its log version, 3 or 4 (IMDB_LOG_VERSION_F2); 0 encoded as 3 */
    uint8_t prev[32];
    uint8_t digest[32];
    uint8_t hash[32];          /* computed, equal to the descriptor's */
    uint8_t sig[IMDB_SIG_LEN];
    uint32_t hlen;
    bool sig_ok;               /* signature (and a promotion's root certificate) already verified */
    bool promote;              /* body kind 3: its op is WRITER_KEY how 2, root_sig certifies it */
    uint8_t root_sig[IMDB_SIG_LEN];
    imdb_op *ops;
    uint32_t nops;
} imdb_commit_rec;

void imdb_commit_free(imdb_commit_rec *c);
void imdb_genesis_hash(const uint8_t db_id[16], uint8_t out[32]);

/* a row's payload entry (INSERT, UPDATE) */
static inline bool imdb_op_is_row(uint8_t code) { return code == IMDB_OP_INSERT || code == IMDB_OP_UPDATE; }
/* L: an op's payload entries, in op order: a row's one, a role op's name and verifier (each one it sets) */
static inline unsigned imdb_op_npayload(const imdb_op *o)
{
    if (imdb_op_is_row(o->code)) return 1;
    if ((o->code != IMDB_OP_CREATE_ROLE && o->code != IMDB_OP_ALTER_ROLE) || !o->ro) return 0;
    return ((o->ro->rfields & IMDB_RF_NAME) ? 1u : 0u) + ((o->ro->rfields & IMDB_RF_VERIFIER) && !o->ro->rvnone ? 1u : 0u);
}
/* L: a role entry's commitment: SHA-256("IMDBROL1" || u32 role || u8 what || salt16 || u32 len || bytes) */
void imdb_role_commit(uint32_t role, uint8_t what, const uint8_t salt[16], const uint8_t *bytes, uint32_t len,
                      uint8_t out[32]);
/* L: a role name's bytes: an identifier as the parser folds it (lower case), never a reserved role's */
bool imdb_role_name_ok(const uint8_t *p, size_t len);
bool imdb_role_name_reserved(const char *name);
/* L: GRANT's and REVOKE's records (a manifest's section 6 too): their order, 1 to IMDB_MAX_GRANT_RECORDS of them by
 * their rules and strictly increasing (one encoding of a change), one record's bytes */
int imdb_grant_cmp(const imdb_grant_rec *x, const imdb_grant_rec *y);
bool imdb_grants_ok(const imdb_grant_rec *g, uint32_t n);
void imdb_grant_put(imdb_buf *b, const imdb_grant_rec *g);
void imdb_grant_get(imdb_rd *r, imdb_grant_rec *g);
static inline bool imdb_op_publishes_manifest(uint8_t code)
{
    return code == IMDB_OP_CHECKPOINT || code == IMDB_OP_COMPACT || code == IMDB_OP_ERASE || code == IMDB_OP_RETIRE;
}

/* Encoding (writer side). */
void imdb_commit_encode_header(const imdb_commit_rec *c, imdb_buf *b);
/* f2keys (Q2): op i a CREATE_TABLE that, keyed in a version-4 commit, is followed by its TABLE_KEY_NAME (encoder and decoder) */
bool imdb_create_key_named(const imdb_commit_rec *c, uint32_t i);
void imdb_commit_hash(const uint8_t *header, size_t len, uint8_t out[32]);
/* The 52 signed bytes: "IMDBSIG2" || u64 seq || u32 header_len || commit_hash. */
void imdb_commit_sigmsg(uint64_t seq, uint32_t hlen, const uint8_t hash[32], uint8_t out[IMDB_SIGMSG_LEN]);
/* Format 1: a frame whose header a decode refused by name (UNSUPPORTED: a later imagedb's, or an earlier format) is
 * refused so only when it is a writer's: a plain commit's descriptor (kind 2), its header hashing to the descriptor's
 * hash, the signature over them valid under pk. Otherwise its signature is what fails (*seq: the descriptor's). */
bool imdb_frame_authentic(const uint8_t *frame, size_t len, const uint8_t pk[IMDB_PUBKEY_LEN], uint64_t *seq);
bool imdb_commit_sig_valid(const uint8_t writer_pk[IMDB_PUBKEY_LEN], uint64_t seq, uint32_t hlen,
                           const uint8_t hash[32], const uint8_t sig[IMDB_SIG_LEN]);
/* The root-signed bytes of a promotion: "IMDBPRO1" || db_id || u32 epoch || u64 seq || prev || new_pk. */
void imdb_promote_msg(const uint8_t db_id[16], uint32_t epoch, uint64_t seq, const uint8_t prev[32],
                      const uint8_t new_pk[IMDB_PUBKEY_LEN], uint8_t out[IMDB_PROMOTE_MSG_LEN]);
/* c's WRITER_KEY op, or NULL. */
const imdb_op *imdb_commit_writer_op(const imdb_commit_rec *c);
/* The key that signed c, given the one in effect before it: a promotion's new key, else that one. */
const uint8_t *imdb_commit_signer(const imdb_commit_rec *c, const uint8_t current[IMDB_PUBKEY_LEN]);
/* c's signature under the key it needs and, for a promotion, its root certificate (root NULL: the
 * database has no root key, so no promotion is authentic). */
bool imdb_commit_authentic(const imdb_commit_rec *c, const uint8_t current[IMDB_PUBKEY_LEN], const uint8_t db_id[16],
                           const uint8_t *root);
/* Sets sig_ok of n decoded commits in log order, checking them in batches of one key each: current
 * is the key in effect before recs[0] and ends as the one after recs[n-1] (WRITER_KEY ops followed). */
void imdb_commit_sigs_check(uint8_t current[IMDB_PUBKEY_LEN], const uint8_t db_id[16], const uint8_t *root,
                            imdb_commit_rec *const recs[], size_t n);
void imdb_commit_encode_payload(const imdb_commit_rec *c, imdb_buf *b);
/* Assembles a full frame from the encoded header (hash and signature already
 * computed over it) and the payload. ext: NULL, or a promotion's descriptor
 * extension (epoch, new key, root signature: body kind 3). */
void imdb_frame_build(const uint8_t *header, size_t hlen, uint64_t seq, const uint8_t hash[32],
                      const uint8_t sig[IMDB_SIG_LEN], const uint8_t *payload, size_t plen, imdb_buf *out);
void imdb_frame_build_ext(const uint8_t *header, size_t hlen, uint64_t seq, const uint8_t hash[32],
                          const uint8_t sig[IMDB_SIG_LEN], const uint8_t ext[IMDB_BODY_EXT], const uint8_t *payload,
                          size_t plen, imdb_buf *out);
/* Bytes before the header in a body: the descriptor (and a promotion's extension). */
static inline size_t imdb_body_desc_len(const uint8_t *body)
{
    return body[0] == IMDB_BODY_KIND_PROMOTE ? IMDB_BODY_DESC + IMDB_BODY_EXT : IMDB_BODY_DESC;
}

/* Writer epochs (deferred.md R2b): epoch 0 is META's writer key, each WRITER_KEY commit adds the
 * next. first: the first commit that key signs (a rotation's next commit, a promotion itself). */
typedef struct imdb_writer_epoch {
    uint32_t epoch;
    uint64_t first;
    uint8_t pk[IMDB_PUBKEY_LEN];
} imdb_writer_epoch;

/* Decoding (reader side). Strict: every field is range-checked, every list
 * length is bounded before allocation, trailing bytes are an error, and the
 * descriptor must agree with the header (seq, length, hash). The signature
 * is NOT checked here: callers hold the writer key. Row pointers reference
 * `body` (caller keeps it alive). */
int imdb_frame_decode_body(const uint8_t *body, size_t len, imdb_commit_rec *c, imdb_err *e);
int imdb_commit_decode_header(const uint8_t *h, size_t hlen, imdb_commit_rec *c, imdb_err *e);
/* F1: op 22's body after its table id: u8 kind, then ADD's column (u8 length, name, type, precision, scale, flags)
 * and DEFAULT, RENAME COLUMN's u16 position and new name, RENAME TO's new name, the other kinds' u16 position and
 * SET DEFAULT's type and value, SET TYPE's type (log.h's op 22). The commit's codec and a manifest's
 * schema history share it. put: IMDB_ERR_INVALID (the buffer's sticky error) unless the op is valid, nothing
 * written then; get: strict, its messages prefixed by `what` ("commit", "manifest"), a rename's aname allocated
 * (the caller frees it), a TEXT DEFAULT pointing into r's bytes; a truncation leaves r's error for the caller */
int imdb_alter_put(imdb_buf *b, const imdb_op *o);
int imdb_alter_get(imdb_rd *r, imdb_op *o, int format, const char *what, imdb_err *e); /* format 2: kinds 15 and 16 */
/* seq from a frame's descriptor (frame = prefix + body, at least prefix+13 bytes). */
static inline uint64_t imdb_frame_seq(const uint8_t *frame) { return imdb_get_le64(frame + IMDB_FRAME_HDR + 5); }
/* The commit hash from a frame's descriptor (the frame passed imdb_frame_scan). */
static inline const uint8_t *imdb_frame_hash(const uint8_t *frame) { return frame + IMDB_FRAME_HDR + 13; }
/* The commit's time from its header (a frame this process built, or one decoded whole). */
static inline uint64_t imdb_frame_time(const uint8_t *frame)
{
    const uint8_t *body = frame + IMDB_FRAME_HDR;
    return imdb_get_le64(body + imdb_body_desc_len(body) + 10); /* past the header's version, alg and seq */
}

typedef enum imdb_scan_status {
    IMDB_SCAN_FRAME = 0,   /* a valid frame at [off, off+len) */
    IMDB_SCAN_END = 1,     /* clean end of data */
    IMDB_SCAN_TORN = 2,    /* incomplete tail (short frame, or zeros): an unfinished append */
    IMDB_SCAN_DAMAGED = 3, /* a complete final frame failing its checksum (nothing but zeros after it):
                            * an unfinished append OR damage to a committed frame; imdb_tail_check decides */
    IMDB_SCAN_CORRUPT = 4, /* bad frame followed by non-zero data: hard error */
} imdb_scan_status;

/* Classifies the frame starting at off in buf[0..len). TORN and DAMAGED are
 * only ever the end of the data; anything else bad is CORRUPT. */
imdb_scan_status imdb_frame_scan(const uint8_t *buf, size_t len, size_t off, size_t *frame_len,
                                 imdb_err *e);

/* Tagged segments (design.md §3, "Tagged, preallocated segments"): 512-byte sectors, sector 0 the
 * header, every other one a u64 tag and 504 bytes of payload. A write group's sectors carry the
 * seq of its first frame, its first sector with the top bit too; their payloads are its frames back
 * to back, then zeros. An all-zero sector was never written. */
#define IMDB_TSEG_SECTOR 512u
#define IMDB_TSEG_PAYLOAD 504u
#define IMDB_TSEG_TOP (1ull << 63)
#define IMDB_TSEG_VERSION 1u

/* Sector 0 of the tagged segment named first. */
void imdb_tseg_header(uint64_t first, uint8_t out[IMDB_TSEG_SECTOR]);
/* A segment whose bytes begin "ILT1" is tagged; any other is untagged (frames back to back). */
bool imdb_tseg_is_tagged(const uint8_t *b, size_t n);
/* Format 1: a tagged segment of a later format (its magic ILTk past ILT1, or ILT1's header whole at a later version)
 * is refused by name (UNSUPPORTED), before any other check: never scanned as damage, whose repairs (recover's cut, the
 * open's drop of a torn tail) would cut a later imagedb's frames. IMDB_OK: not a later one. */
int imdb_tseg_later(const uint8_t *b, size_t n, uint64_t first, imdb_err *e);

/* A write group as the writer lays it out (every frame appended since the log's last fdatasync). */
typedef struct imdb_tgroup {
    uint64_t tag;    /* the seq of its first frame */
    uint64_t sector; /* the index of its first sector */
    uint64_t len;    /* payload bytes so far */
    uint8_t last[IMDB_TSEG_SECTOR]; /* the sector its bytes end in, as written, while len % 504 != 0 */
} imdb_tgroup;
void imdb_tgroup_begin(imdb_tgroup *g, uint64_t tag, uint64_t sector);
/* Adding frame[0..n) touches imdb_tgroup_sectors(g, n) sectors, from imdb_tgroup_at(g) on, each
 * written whole: the first one with the bytes the group already had in it. imdb_tgroup_fill builds
 * count of them, from the from-th, into dst (a large frame is written in pieces); imdb_tgroup_advance
 * then moves the group past the frame. */
uint64_t imdb_tgroup_at(const imdb_tgroup *g);
size_t imdb_tgroup_sectors(const imdb_tgroup *g, size_t n);
void imdb_tgroup_fill(const imdb_tgroup *g, const uint8_t *frame, size_t n, size_t from, size_t count, uint8_t *dst);
void imdb_tgroup_advance(imdb_tgroup *g, const uint8_t *frame, size_t n);
/* All of them in out (replaced), then the advance; on an allocation failure (out's sticky error)
 * the group is unchanged. */
void imdb_tgroup_put(imdb_tgroup *g, const uint8_t *frame, size_t n, imdb_buf *out);
/* The sector after the group's last: where the next group begins. */
uint64_t imdb_tgroup_end(const imdb_tgroup *g);
/* A whole segment for frames[0..len) (whole frames, the first one first): its header, the frames as
 * one group, no fill. Redaction writes a segment so, and tests build them. */
void imdb_tseg_build(uint64_t first, const uint8_t *frames, size_t len, imdb_buf *out);

/* Where a tagged segment's scan ended. E = (keep_sector, keep_bytes): the last kept frame ends after
 * keep_bytes payload bytes of sector keep_sector (keep_bytes 0: at that sector's start). */
typedef struct imdb_tseg_end {
    uint64_t frames; /* frames kept */
    uint64_t last;   /* the last kept frame's seq (first - 1 when none) */
    uint64_t keep_sector;
    uint32_t keep_bytes;
    uint64_t next;   /* the sector the next group begins at, once everything past E is zero */
    uint64_t dirty;  /* one past the last non-zero sector: what dropping a tail zeroes up to */
} imdb_tseg_end;
/* A tagged segment's frames, back to back, moved to the front of b (its untagged form, *len bytes:
 * a frame never lies further on than it was, so no second copy), and the verdict for what follows
 * them: END, TORN, DAMAGED or CORRUPT, by the scan's rules (design.md §3). first is the seq the
 * segment's name gives. b's bytes past *len are no longer the segment's: read the file again for
 * them (recover's saved tail). */
imdb_scan_status imdb_tseg_scan(uint8_t *b, size_t n, uint64_t first, size_t *len, imdb_tseg_end *end, imdb_err *e);

/* A reader that follows a tagged segment as it grows (ship): the next frame begins at payload byte
 * `byte` of sector `sector`, in group `tag` (0: at a sector, between groups); its seq is `next`. */
typedef struct imdb_tseg_pos {
    uint64_t sector;
    uint32_t byte;
    uint64_t tag;
    uint64_t next;
} imdb_tseg_pos;
/* b holds the segment's sectors from sector base on (n bytes, whole sectors). FRAME: the frame at pos,
 * whole and valid, copied to out (replaced), and pos moved past it. END: nothing whole there yet, as
 * far as b shows (a zero sector anywhere on the way, a sector still being rewritten); *more when
 * reading on past b might find it. Never a verdict on what follows: the watermark decides whether
 * stopping short of a commit is an error (a frame it names is never written again). */
imdb_scan_status imdb_tseg_next(const uint8_t *b, size_t n, uint64_t base, imdb_tseg_pos *pos, imdb_buf *out, bool *more);

/* The writer's durable watermark (the DURABLE file at the data directory root):
 * the last commit whose frame the writer saw persisted (fdatasync returned), and
 * that commit's hash. Written in place after every append without its own fsync
 * (it is fsynced at open and close), so after an OS crash it can be older than
 * the true durable point, never newer. synced = false: written under --nosync,
 * where it bounds shipping but proves nothing about durability. strict (--durable-ack): the
 * record was fsynced before any commit it names was acknowledged, so it cannot lag them, and a
 * frame past it was never acknowledged. Flags word: bit 0 synced, bit 1 strict (only with synced). */
#define IMDB_DURABLE_NAME "DURABLE"
#define IMDB_DURABLE_LEN 60
typedef struct imdb_durable {
    uint64_t seq;
    uint8_t head[32];
    bool synced;
    bool strict; /* --durable-ack: fsynced before the commit it names returned (synced too) */
} imdb_durable;
void imdb_durable_encode(const imdb_durable *w, uint8_t out[IMDB_DURABLE_LEN]);
int imdb_durable_decode(const uint8_t *b, size_t n, imdb_durable *w, imdb_err *e);

/* The end of the last segment is damaged or incomplete right after commit
 * `last`. IMDB_OK when that is an unfinished append that recovery may drop; an
 * error when it is damage to (or loss of) a commit the writer acknowledged as
 * durable, or when that cannot be ruled out (a complete frame failing its
 * checksum with no watermark to say it was never acknowledged). */
int imdb_tail_check(const imdb_durable *w, bool have_w, uint64_t last, imdb_scan_status st, const char *what,
                    imdb_err *e);

/* The external anchor (deferred.md R5): a file outside the data directory, on
 * another device or host, naming the latest commit the writer appended, so a
 * directory restored to an older, still valid state is detected at open.
 *   "IMDBANC1" | db id[16] | the commit's own signed descriptor: u64 seq, u32 header
 *   length, commit hash, Ed25519 signature | u32 epoch | u32 0 | CRC32C of the 140 bytes
 * The descriptor is the commit's own, so the writer key in META authenticates it
 * without a signature of its own; commit 0 is the genesis hash, length 0 and no
 * signature. The file holds two such records, at offsets 0 and IMDB_ANCHOR_SLOT: each
 * rewrite goes in place to the other one, so a torn write damages only the record being
 * written and the newest authentic one is the anchor (an older one is a lag, which is
 * safe). It is created atomically (temp, fsync, rename, fsync of its directory), and
 * rewritten after every durable append without an fsync of its own (fsynced at open and
 * close), so after an OS crash it can lag the log, never lead it. */
#define IMDB_ANCHOR_LEN 144
#define IMDB_ANCHOR_SLOT 512
#define IMDB_ANCHOR_FILE (IMDB_ANCHOR_SLOT + IMDB_ANCHOR_LEN)
typedef struct imdb_anchor {
    uint8_t db_id[16];
    uint64_t seq;
    uint32_t hlen;
    uint8_t hash[32];
    uint8_t sig[IMDB_SIG_LEN];
    uint32_t epoch; /* the writer epoch (0 until promotions exist, deferred.md R2) */
} imdb_anchor;
void imdb_anchor_encode(const imdb_anchor *a, uint8_t out[IMDB_ANCHOR_LEN]);
int imdb_anchor_decode(const uint8_t *b, size_t n, imdb_anchor *a, imdb_err *e);
/* The writer signed it (commit 0: the genesis hash of db_id). */
bool imdb_anchor_authentic(const imdb_anchor *a, const uint8_t writer_pk[IMDB_PUBKEY_LEN]);
/* key_of(ctx, epoch): the writer key of that epoch, or NULL when this history has not reached it. */
typedef const uint8_t *(*imdb_anchor_key_fn)(void *ctx, uint32_t epoch);
/* The anchor file's content (n bytes): the newest authentic record (*slot: which), each checked
 * under the key of the epoch it names; false with *bad set when a record decodes but fails
 * authentication, or when none decodes. *ahead: the newest names an epoch key_of does not know
 * (unverifiable here: a newer writer made it). */
bool imdb_anchor_pick(const uint8_t *b, size_t n, imdb_anchor_key_fn key_of, void *ctx, imdb_anchor *a, int *slot,
                      bool *bad, bool *ahead);

#endif
