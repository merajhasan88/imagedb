/* N1d: COPY's spool (docs/n1-design.md §8d): a nameless file per COPY in the server's spool directory, so the engine
 * thread never waits on a client's network: COPY ... FROM STDIN's data is written here whole before the statement runs,
 * and COPY ... TO STDOUT's output is written here as it runs while the connection's thread sends it. The one file of
 * server/ that makes its own file system calls: never fsio's imdb_io_* (whose fault hook is one pointer for the
 * process: a test failing the engine's calls while a server runs never sees a spool's), with a failure hook of its own. */
#ifndef IMDB_SPOOL_H
#define IMDB_SPOOL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "../src/util.h"

typedef struct imdbsp imdbsp;

/* the spool directory: made 0700 when missing, its descriptor returned (one refused when its group or the world may
 * enter it: the spool holds rows) */
int imdbsp_dir(const char *path, int *dfd, imdb_err *e);
/* a file in it with no name (O_TMPFILE; on a file system without it, created under a random name and unlinked at once):
 * a crash leaves nothing */
int imdbsp_open(int dfd, imdbsp **out, imdb_err *e);
/* n bytes at off, whole (a short write retried; a failure an error) */
int imdbsp_write(imdbsp *sp, uint64_t off, const void *p, size_t n, imdb_err *e);
/* up to n bytes at off: > 0 read, 0 past the end, < 0 a failure */
ssize_t imdbsp_read(imdbsp *sp, uint64_t off, void *p, size_t n);
/* 2b-2b: [off, off + n) never read again: its blocks given back to the file system (a hole, the file's size kept); false
 * when the file system cannot (the caller then keeps them counted). Never an error: nothing depends on it but a bound */
bool imdbsp_release(imdbsp *sp, uint64_t off, uint64_t n);
void imdbsp_close(imdbsp *sp);
/* P1 (fuzz_pgsp): the frame at the front of a spooled portal's bytes p[0..n) (srv.c's pgsp_part reads its spool file
 * through it, frame by frame): 1 a whole frame there, ROWS or kind tz (PGO_TZ: a ROWS frame's zone offsets, before it),
 * *flen its bytes (4 + its head's length) and *kind its type; 0 none whole: fewer bytes than a head (*flen 0), or a frame
 * running past n (*flen its length: the reader reads again from its start, into a buffer that holds it); negative a frame
 * of another kind, or a length of none or past IMDBW_FRAME_MAX, e set by name (the reader closes the portal). Pure: it
 * reads p[0..n) alone, nothing else (fuzz/fuzz_pgsp.c feeds it any bytes) */
int imdbsp_frame(const uint8_t *p, size_t n, uint8_t tz, size_t *flen, uint8_t *kind, imdb_err *e);

/* tests: the nth spool call from now fails (an open, a write, a read: ENOSPC, or EIO for a read; 0: none); spools open
 * now; the O_TMPFILE path refused, so the named fallback runs; releases refused */
void imdbsp_fail_at(int64_t n);
int64_t imdbsp_live(void);
void imdbsp_no_tmpfile(bool on);
/* tests: every release refused, as on a file system without holes */
void imdbsp_no_release(bool on);

/* 2b-3: the bytes an unprivileged writer may still use on dfd's file system (f_bavail * f_frsize), kind naming which
 * directory it is (the data's or the spool's) for the tests' hook; a failed fstatvfs reports 0 (the headroom fails
 * closed: a role's writes refused, said by name) and returns false */
enum { IMDBSP_FREE_DATA, IMDBSP_FREE_SPOOL };
bool imdbsp_free(int dfd, int kind, uint64_t *bytes);
/* 2b-3: dfd/name as a directory to read the free space of (O_NOFOLLOW: a mount there is read, a symlink refused); -1
 * when it cannot be opened */
int imdbsp_subdir(int dfd, const char *name);
/* tests: kind's free bytes reported as bytes (-1: the file system's own again); whether kind's are so reported now */
void imdbsp_test_free(int kind, int64_t bytes);
bool imdbsp_free_hooked(int kind);

#endif
