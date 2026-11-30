/*
 * imagedb — memory-safety primitives shared by every module.
 *
 *   - imdb_err:   error code + message; messages never contain row values.
 *   - imdb_buf:   growable byte buffer with a sticky error flag.
 *   - imdb_rd:    bounded reader; every read is checked against the remaining
 *                 length with the overflow-safe idiom (n > len - off).
 *   - checked size arithmetic and array allocation.
 */
#ifndef IMDB_UTIL_H
#define IMDB_UTIL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "limits.h"

enum {
    IMDB_OK = 0,
    IMDB_ERR_IO = -1,          /* operating-system I/O failure               */
    IMDB_ERR_CORRUPT = -2,     /* stored bytes fail structural checks        */
    IMDB_ERR_LIMIT = -3,       /* input exceeds a limit from limits.h        */
    IMDB_ERR_INVALID = -4,     /* malformed input (bad UTF-8, bad literal)   */
    IMDB_ERR_NOMEM = -5,
    IMDB_ERR_CONSTRAINT = -6,  /* primary-key / schema constraint violated   */
    IMDB_ERR_VERIFY = -7,      /* hash, digest or chain verification failed  */
    IMDB_ERR_AUTH = -8,        /* MAC verification failed                    */
    IMDB_ERR_STATE = -9,       /* operation not valid in the current state   */
    IMDB_ERR_SYNTAX = -10,     /* SQL syntax error                           */
    IMDB_ERR_NOTFOUND = -11,
    IMDB_ERR_UNSUPPORTED = -12,
    IMDB_ERR_HISTORY = -13,    /* requested history was purged               */
    IMDB_ERR_CONFLICT = -14,   /* a concurrent commit won: retry the transaction */
    IMDB_ERR_CANCELLED = -15,  /* the statement was cancelled or ran past its timeout: nothing it did stays */
    IMDB_ERR_PRIVILEGE = -16,  /* N1e: the session's role lacks a privilege the statement needs: nothing it did stays */
    IMDB_ERR_READ_ONLY = -17,  /* N2a slice 3a: a write in a READ ONLY transaction (PostgreSQL's 25006): nothing it did stays; the
                                * wire's code 17 (additive: a client takes a code it does not know as an error of no class) */
};

/* L1 (s90): a failure's condition beside its code, by PostgreSQL's condition names (errcodes.txt): a class the code cannot
 * say (a unique violation and an FK's are both CONSTRAINT; a value's range is LIMIT where PostgreSQL's is a data
 * exception). Never a SQLSTATE here: the front end maps it (server/pgfe.c pgfe_cond_sqlstate). 0 none */
enum {
    IMDB_COND_NONE = 0,
    IMDB_COND_UNIQUE_VIOLATION,      /* 23505 */
    IMDB_COND_FOREIGN_KEY_VIOLATION, /* 23503 */
    IMDB_COND_NOT_NULL_VIOLATION,    /* 23502 */
    IMDB_COND_CHECK_VIOLATION,       /* 23514 */
    IMDB_COND_UNDEFINED_TABLE,       /* 42P01: any relation but an index (PostgreSQL's: a view's, a sequence's too) */
    IMDB_COND_UNDEFINED_COLUMN,      /* 42703 */
    IMDB_COND_UNDEFINED_FUNCTION,    /* 42883 */
    IMDB_COND_UNDEFINED_OBJECT,      /* 42704: an index, a role, a type */
    IMDB_COND_DUPLICATE_TABLE,       /* 42P07: a relation's name of any kind, an index's too (one name space) */
    IMDB_COND_DUPLICATE_OBJECT,      /* 42710: a role's, a type's */
    IMDB_COND_DEPENDENT_OBJECTS,     /* 2BP01: RESTRICT's dependents */
    IMDB_COND_WRONG_OBJECT_TYPE,     /* 42809: another kind's name */
    IMDB_COND_DIVISION_BY_ZERO,      /* 22012 */
    IMDB_COND_NUMERIC_RANGE,         /* 22003 */
    IMDB_COND_INVALID_TEXT,          /* 22P02: a number's or a value's text */
    IMDB_COND_STRING_TRUNCATION,     /* 22001: a VARCHAR's length */
    IMDB_COND_DATETIME_RANGE,        /* 22008: a date's or time's field or range */
    IMDB_COND_AMBIGUOUS_COLUMN,      /* 42702 */
    IMDB_COND_DUPLICATE_COLUMN,      /* 42701 */
    IMDB_COND_DATETIME_FORMAT,       /* 22007: a date's or time's text */
    IMDB_COND_DATATYPE_MISMATCH,     /* 42804: a value of another type for a column */
    IMDB_COND_INVALID_TABLE_DEFINITION, /* 42P16: a second PRIMARY KEY (a CREATE's; format 2: ADD PRIMARY KEY of a keyed table) */
    IMDB_COND_INVALID_FOREIGN_KEY,      /* 42830: no unique constraint matching a FOREIGN KEY's referenced columns */
    IMDB_COND_INVALID_COLUMN_REFERENCE, /* 42P10: ON CONFLICT's columns no unique constraint's */
    IMDB_COND_LAST = IMDB_COND_INVALID_COLUMN_REFERENCE
};

typedef struct imdb_err {
    int code;
    uint8_t cond; /* L1: IMDB_COND_*, set with the code by imdb_fail_c and imdb_fail_from, 0 by imdb_fail */
    char msg[256];
} imdb_err;

/* Records the first error only; returns code so callers can `return imdb_fail(...)`.
 * The format string must be a literal (enforced by -Wformat=2 -Werror). */
int imdb_fail(imdb_err *e, int code, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
/* L1: the same with a condition */
int imdb_fail_c(imdb_err *e, int code, int cond, const char *fmt, ...)
    __attribute__((format(printf, 4, 5)));
/* L1: an inner failure passed outward in new words (the caller's fmt names in's msg): its code and its condition kept */
int imdb_fail_from(imdb_err *e, const imdb_err *in, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
/* L1: e's message rewritten (its own msg may be among the arguments), its code and condition kept */
int imdb_err_rewrite(imdb_err *e, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));
void imdb_err_clear(imdb_err *e);
const char *imdb_err_name(int code);

/* ---- checked arithmetic --------------------------------------------- */
#define imdb_add_ovf(a, b, r) __builtin_add_overflow((a), (b), (r))
#define imdb_mul_ovf(a, b, r) __builtin_mul_overflow((a), (b), (r))
#define imdb_sub_ovf(a, b, r) __builtin_sub_overflow((a), (b), (r))

/* Allocation helpers: refuse overflowing or oversized requests. All returned
 * memory is zeroed so no uninitialised byte can reach a file or a hash. */
void *imdb_alloc(size_t n, imdb_err *e);
void *imdb_alloc_array(size_t count, size_t size, imdb_err *e);
void *imdb_realloc_array(void *p, size_t old_count, size_t new_count, size_t size, imdb_err *e);
/* Every block from these helpers is freed here, never by free() (make lint): the heap's counter
 * credits it. */
void imdb_free(void *p);
/* The heap's counter: the bytes malloc reserved for the blocks these helpers returned and
 * imdb_free has not freed, for the whole process (every handle and the pool's workers). */
uint64_t imdb_heap_bytes(void);
/* P0 R2: a read statement's ceiling on that counter (an absolute value; 0: none, the default). With one set, the
 * allocation helpers refuse a request that would take the counter past it, IMDB_ERR_LIMIT (an imdb_buf: its sticky
 * err). One for the process, as the counter is: the engine thread sets it around a read statement's execution only
 * (sql_exec.c), when nothing else allocates but the pool's workers for that statement. */
void imdb_heap_ceiling_set(uint64_t ceiling, uint64_t workspace); /* workspace: the bytes it allows, for messages */
uint64_t imdb_heap_ceiling(void);
uint64_t imdb_heap_ceiling_refusals(void); /* P2 S11: how many requests the ceiling has refused, ever */
/* This thread's allocations from here to the end are not the statement's workspace (a segment image's load, under
 * the segment cache's own budget): each raises the ceiling first, each free lowers it. Nests. */
void imdb_heap_exempt_begin(void);
void imdb_heap_exempt_end(void);
/* 32-byte aligned, zeroed (for SIMD-friendly arrays such as LtHash states). */
void *imdb_alloc_aligned(size_t count, size_t size, imdb_err *e);
char *imdb_strndup(const char *s, size_t n, imdb_err *e);

/* Wipe memory that held erased data or key material. */
void imdb_wipe(void *p, size_t n);

/* Kernel CSPRNG (getrandom); 0 on success. */
int imdb_random(void *out, size_t n, imdb_err *e);

/* ---- growable buffer -------------------------------------------------- */
typedef struct imdb_buf {
    uint8_t *p;
    size_t len;
    size_t cap;
    int err;        /* sticky: IMDB_OK or the first error code */
} imdb_buf;

void imdb_buf_init(imdb_buf *b);
void imdb_buf_free(imdb_buf *b);
void imdb_buf_wipe_free(imdb_buf *b);
bool imdb_buf_reserve(imdb_buf *b, size_t extra);
/* Bounds allocated capacity, including geometric growth; failure is sticky. */
bool imdb_buf_reserve_limit(imdb_buf *b, size_t extra, size_t limit);
void imdb_buf_put(imdb_buf *b, const void *src, size_t n);
void imdb_buf_put_u8(imdb_buf *b, uint8_t v);
void imdb_buf_put_u16(imdb_buf *b, uint16_t v);
void imdb_buf_put_u32(imdb_buf *b, uint32_t v);
void imdb_buf_put_u64(imdb_buf *b, uint64_t v);
void imdb_buf_put_zeros(imdb_buf *b, size_t n);
void imdb_buf_put_str(imdb_buf *b, const char *s); /* bytes without NUL */
/* printf-style append; format must be a literal. */
void imdb_buf_printf(imdb_buf *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
/* Returns IMDB_OK or the sticky error, filling e. */
int imdb_buf_check(const imdb_buf *b, imdb_err *e);

/* ---- bounded reader -------------------------------------------------- */
typedef struct imdb_rd {
    const uint8_t *p;
    size_t len;
    size_t off;     /* invariant: off <= len */
    bool err;       /* sticky: any short read sets it; later reads return 0 */
} imdb_rd;

static inline void imdb_rd_init(imdb_rd *r, const void *p, size_t len)
{
    r->p = (const uint8_t *)p;
    r->len = len;
    r->off = 0;
    r->err = false;
}

static inline size_t imdb_rd_left(const imdb_rd *r) { return r->len - r->off; }

static inline bool imdb_rd_need(imdb_rd *r, size_t n)
{
    if (r->err || n > r->len - r->off) {
        r->err = true;
        return false;
    }
    return true;
}

/* Returns NULL (and sets the sticky error) on a short read; callers must check. */
static inline const uint8_t *imdb_rd_bytes(imdb_rd *r, size_t n)
{
    if (!imdb_rd_need(r, n))
        return NULL;
    const uint8_t *q = r->p + r->off;
    r->off += n;
    return q;
}

static inline uint8_t imdb_rd_u8(imdb_rd *r)
{
    if (!imdb_rd_need(r, 1)) return 0;
    return r->p[r->off++];
}

static inline uint16_t imdb_rd_u16(imdb_rd *r)
{
    if (!imdb_rd_need(r, 2)) return 0;
    const uint8_t *q = r->p + r->off;
    r->off += 2;
    return (uint16_t)(q[0] | (uint16_t)q[1] << 8);
}

static inline uint32_t imdb_rd_u32(imdb_rd *r)
{
    if (!imdb_rd_need(r, 4)) return 0;
    const uint8_t *q = r->p + r->off;
    r->off += 4;
    return (uint32_t)q[0] | (uint32_t)q[1] << 8 | (uint32_t)q[2] << 16 | (uint32_t)q[3] << 24;
}

static inline uint64_t imdb_rd_u64(imdb_rd *r)
{
    if (!imdb_rd_need(r, 8)) return 0;
    const uint8_t *q = r->p + r->off;
    r->off += 8;
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = v << 8 | q[i];
    return v;
}

/* Copies n bytes into dst (zero-filled on short read). */
static inline void imdb_rd_copy(imdb_rd *r, void *dst, size_t n)
{
    if (!imdb_rd_need(r, n)) {
        memset(dst, 0, n);
        return;
    }
    memcpy(dst, r->p + r->off, n);
    r->off += n;
}

/* ---- little-endian helpers for fixed buffers -------------------------- */
static inline void imdb_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static inline void imdb_le64(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}
static inline uint32_t imdb_get_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static inline uint64_t imdb_get_le64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = v << 8 | p[i];
    return v;
}

/* ---- hex ----------------------------------------------------------- */
void imdb_hex(const uint8_t *in, size_t n, char *out /* 2n+1 */);
/* Strict: exactly 2n lowercase hex digits. */
bool imdb_unhex(const char *in, size_t inlen, uint8_t *out, size_t n);

/* CLOCK_MONOTONIC in nanoseconds: the statement timers, the stats' latencies */
uint64_t imdb_mono_ns(void);

/* P1 M1: a latency histogram, log-linear in microseconds (four buckets an octave, so a quantile read from it is
 * within 25% of the true one, and never below it: each bucket answers its upper bound). Per copy, never derived. */
#define IMDB_HIST_N 160
typedef struct imdb_hist {
    uint64_t n, sum_us, max_us;
    uint64_t b[IMDB_HIST_N];
} imdb_hist;
unsigned imdb_hist_bucket(uint64_t us);
uint64_t imdb_hist_upper(unsigned i);
void imdb_hist_add(imdb_hist *h, uint64_t us);        /* one thread */
void imdb_hist_add_atomic(imdb_hist *h, uint64_t us); /* any thread (relaxed: counters, not order) */
/* the q-th permille value's bucket bound, never above the largest seen; 0 when empty (copies taken by relaxed loads) */
uint64_t imdb_hist_quantile(const imdb_hist *h, unsigned permille);

/* Format 1's rule for a later version (docs/format-1.md): a structure naming itself and a version past format 1's is
 * refused by name (UNSUPPORTED), never taken for damage, so that no repair (recover's cut, a torn tail's drop, a
 * rewrite of DURABLE or LAKE_HEAD) ever runs over a later imagedb's file. imdb_later_magic: b begins with magic's
 * stem (all but its trailing digits) and as many digits, as a number greater than magic's. imdb_later_text: b begins
 * with prefix ("imagedb-meta ", say) and a decimal number greater than cur ended by a newline (*ver: that number). */
bool imdb_later_magic(const uint8_t *b, size_t n, const char *magic);
bool imdb_later_text(const uint8_t *b, size_t n, const char *prefix, unsigned long cur, unsigned long *ver);

/* Constant-time comparison for MACs. */
bool imdb_ct_eq(const void *a, const void *b, size_t n);

#endif
