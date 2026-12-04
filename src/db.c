/* Engine core: lifecycle, version store, transactions, commit. */
#include "db.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "cpu.h"
#include "db_internal.h"
#include "fsio.h"
#include "iceberg.h"
#include "lake.h"
#include "oidx.h"
#include "logdir.h"
#include "pool.h"
#include "repl.h"
#include "seed.h"
#include "tz.h"
#include "writer.h"
#include "vendor/monocypher/monocypher.h"

/* ---- META / keys --------------------------------------------------------- */

#define META_NAME "META"
#define SIGNING_KEY_NAME "signing.key"

/* META pins the writer's public key (epoch 0): replicas and auditors verify every commit against
 * the keys that follow from it (log.h, WRITER_KEY), and only the primary holds signing.key. v3
 * adds the root key that may certify a promotion; without one META stays v2. */
/* Version 5, always: the db id, the role, epoch 0's writer key, the root key if any, and the digest algorithm, 2
 * alone in format 1 (the user's decision of 2026-11-15: digest_alg 1 dropped before the freeze). */
static int write_meta(int dirfd, const imdb_identity *id, bool replica, imdb_err *e)
{
    char hex[33], whex[65], rhex[65] = "", buf[300];
    imdb_hex(id->db_id, 16, hex);
    imdb_hex(id->writer, IMDB_PUBKEY_LEN, whex);
    if (id->has_root) imdb_hex(id->root, IMDB_PUBKEY_LEN, rhex);
    if (id->digest_alg != IMDB_DIGEST_ALG_LTHASH16_TREE)
        return imdb_fail(e, IMDB_ERR_STATE, "META: no digest algorithm to record");
    int n = snprintf(buf, sizeof buf, "imagedb-meta %u\ndb_id %s\nrole %s\nwriter %s\n%s%s%sdigest %u\n",
                     id->format == 2 ? 6u : 5u, hex, /* format 2: META 6 (docs/format-2-step.md) */
                     replica ? "replica" : "primary", whex, id->has_root ? "root " : "", rhex, id->has_root ? "\n" : "",
                     (unsigned)id->digest_alg);
    return imdb_write_file_atomic(dirfd, META_NAME, buf, (size_t)n, 0600, e);
}

/* "digest 2\n" at r, the last line of META 5 and identity 3 (1, dropped before the freeze, refused by name) */
static int meta_alg(const char **r, size_t *left, uint8_t *alg, imdb_err *e)
{
    if (*left != 9 || memcmp(*r, "digest ", 7) != 0 || (*r)[7] < '0' || (*r)[7] > '9' || (*r)[8] != '\n')
        return imdb_fail(e, IMDB_ERR_CORRUPT, "malformed digest line");
    int a = (*r)[7] - '0';
    if (a == 1)
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "digest algorithm 1: made by an imagedb before format 1 (2026-11-15), "
                         "which keeps digest_alg 2 alone; this version does not read it");
    if (a != IMDB_DIGEST_ALG_LTHASH16_TREE)
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "digest algorithm %d is not one this version knows", a);
    *alg = (uint8_t)a;
    *r += 9;
    *left = 0;
    return IMDB_OK;
}

/* "key <64 hex>\n" at r (left bytes there); advances past it */
static bool meta_key(const char **r, size_t *left, const char *key, uint8_t out[IMDB_PUBKEY_LEN])
{
    size_t kl = strlen(key);
    if (*left < kl + 1 + 64 + 1 || memcmp(*r, key, kl) != 0 || (*r)[kl] != ' ' ||
        !imdb_unhex(*r + kl + 1, 64, out, IMDB_PUBKEY_LEN) || (*r)[kl + 65] != '\n')
        return false;
    *r += kl + 66;
    *left -= kl + 66;
    return true;
}

static int read_meta(int dirfd, imdb_identity *id, bool *replica, imdb_err *e)
{
    uint8_t *p;
    size_t n;
    memset(id, 0, sizeof *id);
    if (imdb_read_file_at(dirfd, META_NAME, &p, &n, 4096, e)) return e->code;
    /* strict, fixed layout; 5 only: versions 1 to 4 are earlier formats (5: the retention's, 2026-10-29), and no
     * reader is kept for them before the format freeze */
    static const char old[] = "imagedb-meta ", a5[] = "imagedb-meta 5\ndb_id ", a6[] = "imagedb-meta 6\ndb_id ";
    const char *s = (const char *)p;
    int rc = IMDB_OK;
    size_t idend = sizeof a5 - 1 + 32;
    bool v6 = n >= sizeof a6 - 1 && memcmp(s, a6, sizeof a6 - 1) == 0; /* format 2 (docs/format-2-step.md) */
    bool v5 = v6 || (n >= sizeof a5 - 1 && memcmp(s, a5, sizeof a5 - 1) == 0);
    id->format = v6 ? 2 : 1;
    unsigned long later = 0;
    if (imdb_later_text(p, n, old, 6, &later)) { /* a later imagedb's (format 2 opens META 5 and 6): refused by name */
        imdb_free(p);
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "META: imagedb-meta %lu: made by a later imagedb, which format 2 "
                         "(META 5 and 6) does not open", later);
    }
    if (!v5 && n > sizeof old && memcmp(s, old, sizeof old - 1) == 0 && s[sizeof old - 1] >= '1' &&
        s[sizeof old - 1] <= '4' && s[sizeof old] == '\n') {
        rc = imdb_fail(e, IMDB_ERR_UNSUPPORTED,
                       "META: imagedb-meta %c: this directory was made by an imagedb before the retention format "
                       "(META 5), which this version does not open",
                       s[sizeof old - 1]);
    } else if (!v5 || n < idend + 1 || !imdb_unhex(s + sizeof a5 - 1, 32, id->db_id, 16) || s[idend] != '\n') {
        rc = imdb_fail(e, IMDB_ERR_CORRUPT, "META: malformed");
    } else {
        const char *r = s + idend + 1;
        size_t left = n - (idend + 1);
        if (left >= 13 && memcmp(r, "role primary\n", 13) == 0) *replica = false;
        else if (left >= 13 && memcmp(r, "role replica\n", 13) == 0) *replica = true;
        else rc = imdb_fail(e, IMDB_ERR_CORRUPT, "META: malformed role");
        r += 13;
        left = left >= 13 ? left - 13 : 0;
        if (!rc && !meta_key(&r, &left, "writer", id->writer)) rc = imdb_fail(e, IMDB_ERR_CORRUPT, "META: malformed writer key");
        /* a root line when its key begins the next line */
        bool root = left >= 5 && memcmp(r, "root ", 5) == 0;
        if (!rc && root && !(id->has_root = meta_key(&r, &left, "root", id->root)))
            rc = imdb_fail(e, IMDB_ERR_CORRUPT, "META: malformed root key");
        imdb_err ea = {0};
        if (!rc && meta_alg(&r, &left, &id->digest_alg, &ea)) rc = imdb_fail_from(e, &ea, "META: %s", ea.msg);
        if (!rc && left) rc = imdb_fail(e, IMDB_ERR_CORRUPT, "META: trailing bytes");
    }
    imdb_free(p);
    return rc;
}

/* signing.key: the writer's 32-byte Ed25519 seed. Only the primary has one (and
 * signing.key.next while a rotation or promotion is under way, writer.h). */
int imdb_seed_read(int dirfd, const char *name, imdb_signer *sg, bool *has, imdb_err *e)
{
    *has = false;
    int fd = imdb_io_openat(dirfd, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        if (errno == ENOENT) return IMDB_OK;
        return imdb_fail(e, IMDB_ERR_IO, "%s: %s", name, strerror(errno));
    }
    struct stat st;
    if (imdb_io_fstat(fd, &st) != 0) {
        int err = errno;
        close(fd);
        return imdb_fail(e, IMDB_ERR_IO, "%s: fstat failed: %s", name, strerror(err));
    }
    if (!S_ISREG(st.st_mode) || st.st_size != IMDB_SEED_LEN) {
        close(fd);
        return imdb_fail(e, IMDB_ERR_INVALID, "%s must be a 32-byte regular file", name);
    }
    if (st.st_mode & 077) {
        close(fd);
        return imdb_fail(e, IMDB_ERR_AUTH, "%s must not be accessible by group/others (chmod 600)", name);
    }
    uint8_t seed[IMDB_SEED_LEN];
    size_t got;
    int rc = imdb_read_all(fd, seed, sizeof seed, &got, e);
    close(fd);
    if (!rc && got != sizeof seed) rc = imdb_fail(e, IMDB_ERR_INVALID, "%s: short read", name);
    if (!rc) {
        imdb_signer_init(sg, seed);
        *has = true;
    }
    imdb_wipe(seed, sizeof seed);
    return rc;
}

/* "imagedb-identity 3\ndb_id <32 hex>\nwriter <64 hex>\n", a "root <64 hex>" line when the database
 * has a root key, then "digest 2\n": what a remote replica needs to know about its primary
 * (nothing secret), its digest algorithm included. Versions 1 (no root) and 2 (a root) predate the
 * algorithm and mean digest_alg 1: refused by name (format 1 keeps 2 alone). */
int imdb_identity_format(const imdb_identity *id, char *out, size_t cap)
{
    char hex[33], whex[65], rhex[65] = "";
    imdb_hex(id->db_id, 16, hex);
    imdb_hex(id->writer, IMDB_PUBKEY_LEN, whex);
    if (id->has_root) imdb_hex(id->root, IMDB_PUBKEY_LEN, rhex);
    int n = snprintf(out, cap, "imagedb-identity 3\ndb_id %s\nwriter %s\n%s%s%sdigest %u\n", hex, whex,
                     id->has_root ? "root " : "", rhex, id->has_root ? "\n" : "", (unsigned)id->digest_alg);
    return n > 0 && (size_t)n < cap ? n : -1;
}

int imdb_identity_parse(const char *s, size_t n, imdb_identity *id, imdb_err *e)
{
    static const char a1[] = "imagedb-identity 1\ndb_id ", a2[] = "imagedb-identity 2\ndb_id ",
                      a3[] = "imagedb-identity 3\ndb_id ";
    memset(id, 0, sizeof *id);
    bool v2 = n >= sizeof a2 - 1 && memcmp(s, a2, sizeof a2 - 1) == 0;
    bool v3 = n >= sizeof a3 - 1 && memcmp(s, a3, sizeof a3 - 1) == 0;
    unsigned long later = 0;
    if (imdb_later_text((const uint8_t *)s, n, "imagedb-identity ", 3, &later))
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "identity version %lu: made by a later imagedb, which format 1 "
                         "(identity 3) does not read", later);
    size_t idend = sizeof a1 - 1 + 32;
    const char *r = s + idend + 1;
    size_t left = n > idend + 1 ? n - (idend + 1) : 0;
    bool ok = n >= idend + 1 && (v2 || v3 || memcmp(s, a1, sizeof a1 - 1) == 0) &&
              imdb_unhex(s + sizeof a1 - 1, 32, id->db_id, 16) && s[idend] == '\n' && meta_key(&r, &left, "writer", id->writer);
    bool root = v2 || (v3 && left >= 5 && memcmp(r, "root ", 5) == 0);
    if (ok && root) ok = id->has_root = meta_key(&r, &left, "root", id->root);
    if (n >= sizeof a1 - 1 && !v3 && (v2 || memcmp(s, a1, sizeof a1 - 1) == 0)) /* digest_alg 1's, implied */
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "identity version %c: a primary of digest algorithm 1, made by an "
                         "imagedb before format 1 (2026-11-15); this version does not read it", v2 ? '2' : '1');
    imdb_err ea = {0};
    if (ok && v3 && meta_alg(&r, &left, &id->digest_alg, &ea))
        return imdb_fail(e, ea.code == IMDB_ERR_UNSUPPORTED ? ea.code : IMDB_ERR_INVALID, "identity: %s", ea.msg);
    if (!ok || left)
        return imdb_fail(e, IMDB_ERR_INVALID, "identity: malformed (expected imagedb-identity 1, 2 or 3: db_id, writer, root, digest)");
    return IMDB_OK;
}

int imdb_identity_read(const char *dir, imdb_identity *id, bool *replica, imdb_err *e)
{
    int dfd = imdb_io_open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dfd < 0) return imdb_fail(e, IMDB_ERR_IO, "open %s: %s", dir, strerror(errno));
    bool rep;
    int rc = read_meta(dfd, id, replica ? replica : &rep, e);
    close(dfd);
    return rc;
}

int imdb_read_identity(const char *dir, uint8_t db_id[16], uint8_t writer[IMDB_PUBKEY_LEN], imdb_err *e)
{
    imdb_identity id;
    int rc = imdb_identity_read(dir, &id, NULL, e);
    if (!rc) {
        memcpy(db_id, id.db_id, 16);
        memcpy(writer, id.writer, IMDB_PUBKEY_LEN);
    }
    return rc;
}

int imdb_read_role(const char *dir, bool *replica, imdb_err *e)
{
    imdb_identity id;
    return imdb_identity_read(dir, &id, replica, e);
}

static int init_dir(const char *path, bool replica, const imdb_identity *id, const uint8_t *seed, imdb_err *e)
{
    if (imdb_io_mkdir(path, 0700) != 0 && errno != EEXIST)
        return imdb_fail(e, IMDB_ERR_IO, "mkdir %s: %s", path, strerror(errno));
    int dirfd = imdb_io_open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dirfd < 0) return imdb_fail(e, IMDB_ERR_IO, "open %s: %s", path, strerror(errno));
    int rc = IMDB_OK;
    if (faccessat(dirfd, META_NAME, F_OK, AT_SYMLINK_NOFOLLOW) == 0) {
        rc = imdb_fail(e, IMDB_ERR_STATE, "%s is already an imagedb directory", path);
        goto out;
    }
    if (seed && (rc = imdb_create_file_excl(dirfd, SIGNING_KEY_NAME, seed, IMDB_SEED_LEN, 0600, e))) goto out;
    if (replica && (rc = imdb_replica_key_create(dirfd, e))) goto out; /* signs its acknowledgements (repl.h) */
    if (imdb_io_mkdirat(dirfd, IMDB_LOG_DIR, 0700) != 0) {
        rc = imdb_fail(e, IMDB_ERR_IO, "mkdir log: %s", strerror(errno));
        goto out;
    }
    if (imdb_io_mkdirat(dirfd, "objects", 0700) != 0 && errno != EEXIST) {
        rc = imdb_fail(e, IMDB_ERR_IO, "mkdir objects: %s", strerror(errno));
        goto out;
    }
    if (imdb_io_mkdirat(dirfd, IMDB_PINS_DIR, 0700) != 0 && errno != EEXIST) { /* lake readers' leases (lake.h) */
        rc = imdb_fail(e, IMDB_ERR_IO, "mkdir pins: %s", strerror(errno));
        goto out;
    }
    imdb_identity mid = *id; /* format 2: a replica begins at format 1, whatever its primary's: it reaches 2 by the FORMAT_STEP
                              * it applies or the manifest 22 it is seeded from (META 6 before either the open refuses) */
    if (replica) mid.format = 1;
    if ((rc = write_meta(dirfd, &mid, replica, e))) goto out;
    imdb_durable w = {.seq = 0, .synced = true}; /* nothing to ship, nothing acknowledged */
    imdb_genesis_hash(id->db_id, w.head);
    uint8_t wb[IMDB_DURABLE_LEN];
    imdb_durable_encode(&w, wb);
    if ((rc = imdb_create_file_excl(dirfd, IMDB_DURABLE_NAME, wb, sizeof wb, 0600, e))) goto out;
    rc = imdb_sync_dir(dirfd, e);
out:
    close(dirfd);
    return rc;
}

int imdb_init_primary(const char *path, const uint8_t *root, imdb_err *e)
{
    imdb_identity id;
    memset(&id, 0, sizeof id);
    id.digest_alg = IMDB_DIGEST_ALG_LTHASH16_TREE; /* format 1's one algorithm */
    if (root) {
        id.has_root = true;
        memcpy(id.root, root, IMDB_PUBKEY_LEN);
    }
    uint8_t seed[IMDB_SEED_LEN];
    int rc = imdb_random(id.db_id, sizeof id.db_id, e);
    if (!rc) rc = imdb_random(seed, sizeof seed, e);
    if (!rc) {
        imdb_signer sg;
        imdb_signer_init(&sg, seed);
        memcpy(id.writer, sg.pk, IMDB_PUBKEY_LEN);
        imdb_signer_wipe(&sg);
        rc = init_dir(path, false, &id, seed, e);
    }
    imdb_wipe(seed, sizeof seed);
    return rc;
}

int imdb_init(const char *path, bool replica, const char *from_primary, imdb_err *e)
{
    if (!replica) return imdb_init_primary(path, NULL, e);
    if (!from_primary) return imdb_fail(e, IMDB_ERR_INVALID, "a replica needs its primary's identity");
    imdb_identity id;
    if (imdb_identity_read(from_primary, &id, NULL, e)) return e->code;
    return init_dir(path, true, &id, NULL, e);
}

int imdb_init_replica(const char *path, const imdb_identity *id, imdb_err *e) { return init_dir(path, true, id, NULL, e); }

/* ---- tables ---------------------------------------------------------------- */

imdb_table *imdb_table_by_name(imdb_db *db, const char *name)
{
    for (uint32_t i = 0; i < db->nt; i++)
        if (!db->t[i]->dropped_at && strcmp(db->t[i]->s.name, name) == 0) return db->t[i];
    return NULL;
}

imdb_table *imdb_table_at(imdb_db *db, const char *name, uint64_t snap)
{
    for (uint32_t i = 0; i < db->nt; i++) { /* at most one: a name is reused only after its table's drop */
        imdb_table *t = db->t[i];
        if (t->created_at <= snap && (!t->dropped_at || snap < t->dropped_at) && strcmp(t->s.name, name) == 0) return t;
    }
    return NULL;
}

imdb_table *imdb_table_by_id(imdb_db *db, uint32_t id) { return id < db->nt ? db->t[id] : NULL; }

/* F1: version 1, the CREATE's: every column live at its own position */
int imdb_hist_first(imdb_schema_hist *h, const imdb_schema *s, imdb_err *e)
{
    h->vers = imdb_alloc_array(4, sizeof *h->vers, e);
    if (!h->vers) return e->code;
    h->capvers = 4;
    h->nvers = 1;
    imdb_sver *v = &h->vers[0];
    v->since = 0;
    v->s = *s;
    memset(v->at, -1, sizeof v->at);
    for (uint16_t p = 0; p < IMDB_MAX_COLS; p++) h->tcol[p].wver = -1; /* no SET DEFAULT has given any its bytes */
    for (uint16_t c = 0; c < s->ncols; c++) {
        v->pos[c] = c;
        v->at[c] = (int8_t)c;
        h->tcol[c].missing = (imdb_value){.type = s->cols[c].type, .scale = s->cols[c].scale, .null = true};
        h->tcol[c].wdef = h->tcol[c].cdef = h->tcol[c].missing; /* F2a: a CREATE's DEFAULTs after, by imdb_hist_create_defaults */
        h->tcol[c].cclock = h->tcol[c].wclock = 0;
        h->tcol[c].cseq = h->tcol[c].wseq = 0;
        h->tcol[c].wver = -1;
        h->tcol[c].added = 1;
    }
    h->ntcol = v->npos = s->ncols;
    if (imdb_sver_hash(&v->s, v->pos, v->hash, e)) {
        imdb_free(h->vers);
        h->vers = NULL;
        h->nvers = h->capvers = 0; /* nothing a free walks: hist_free reads each version's own bytes */
        return e->code;
    }
    return IMDB_OK;
}

int imdb_hist_create_defaults(imdb_schema_hist *h, const imdb_coldef *defs, uint16_t ndefs, imdb_err *e)
{
    for (uint16_t k = 0; k < ndefs; k++) {
        const imdb_coldef *d = &defs[k];
        imdb_tcol *tc = &h->tcol[d->col];
        if (d->kind == IMDB_DEFK_GENERATED) { /* F2c: its expression, the history's own copy; no DEFAULT */
            imdb_free(tc->gtext);
            if (!(tc->gtext = imdb_alloc((size_t)d->tlen + 1, e))) return e->code;
            memcpy(tc->gtext, d->text, d->tlen);
            tc->glen = d->tlen;
            h->ngen++;
            tc->cdef = tc->wdef = tc->missing;
            tc->cclock = tc->wclock = 0;
            tc->cseq = tc->wseq = 0;
            tc->wver = -1;
            continue;
        }
        if (d->kind == IMDB_DEFK_VALUE) {
            tc->cdef = d->v;
            if (imdb_type_bytes(d->v.type)) { /* its own bytes, as an ADD's DEFAULT keeps them */
                imdb_free(tc->missing_text);
                if (!(tc->missing_text = imdb_alloc(d->v.len ? d->v.len : 1, e))) return e->code;
                if (d->v.len) memcpy(tc->missing_text, d->v.s, d->v.len);
                tc->cdef.s = tc->missing_text;
            }
            tc->cclock = 0;
        } else {
            tc->cdef = tc->missing; /* NULL, of the column's type */
            tc->cclock = d->kind;
            tc->cseq = d->seq; /* F2a-2: the IDENTITY and NEXTVAL kinds' */
        }
        tc->wdef = tc->cdef;
        tc->wclock = tc->cclock;
        tc->wseq = tc->cseq;
        tc->wver = -1;
    }
    return IMDB_OK;
}

/* ---- F2b-1: a history's CHECKs: version 1's, then each ADD and DROP CHECK version's, the live ones by name ---- */

int imdb_hist_check(const imdb_schema_hist *h, const char *name)
{
    for (uint16_t i = 0; i < h->nchk; i++)
        if (!strcmp(h->chk[i].name, name)) return i;
    return -1;
}

static void chk_live_add(imdb_schema_hist *h, const char *name, const char *text, uint32_t len)
{
    uint16_t at = 0;
    while (at < h->nchk && strcmp(h->chk[at].name, name) < 0) at++;
    memmove(&h->chk[at + 1], &h->chk[at], (h->nchk - at) * sizeof *h->chk);
    snprintf(h->chk[at].name, sizeof h->chk[at].name, "%s", name);
    h->chk[at].text = text;
    h->chk[at].len = len;
    h->nchk++;
    h->chkbytes += len;
}

static void chk_live_drop(imdb_schema_hist *h, const char *name)
{
    int at = imdb_hist_check(h, name);
    if (at < 0) return; /* the rules (imdb_sver_next) keep this from happening */
    h->chkbytes -= h->chk[at].len;
    memmove(&h->chk[at], &h->chk[at + 1], (h->nchk - (uint16_t)at - 1) * sizeof *h->chk);
    h->nchk--;
}

/* the live set again from version 1's and the versions' (a copy's own texts) */
static void chk_live_rebuild(imdb_schema_hist *h)
{
    h->nchk = 0;
    h->chkbytes = 0;
    for (uint16_t i = 0; i < h->nchk0; i++) chk_live_add(h, h->chk0[i].name, h->chk0[i].text, h->chk0[i].len);
    for (uint32_t k = 1; k < h->nvers; k++) {
        const imdb_sver *v = &h->vers[k];
        if (v->akind == IMDB_ALTER_ADD_CHECK) chk_live_add(h, v->cname, v->ctext, v->clen);
        else if (v->akind == IMDB_ALTER_DROP_CHECK) chk_live_drop(h, v->cname);
    }
}

/* one allocation: the array, then each text and its NUL */
static imdb_check *checks_dup(const imdb_check *c, uint16_t n, imdb_err *e)
{
    size_t total = (size_t)n * sizeof *c;
    for (uint16_t i = 0; i < n; i++) total += (size_t)c[i].len + 1;
    imdb_check *d = imdb_alloc(total ? total : 1, e);
    if (!d) return NULL;
    char *tp = (char *)(d + n);
    for (uint16_t i = 0; i < n; i++) {
        d[i] = c[i];
        d[i].text = tp;
        memcpy(tp, c[i].text, c[i].len);
        tp[c[i].len] = 0;
        tp += c[i].len + 1;
    }
    return d;
}

int imdb_hist_create_checks(imdb_schema_hist *h, const imdb_check *c, uint16_t n, imdb_err *e)
{
    imdb_check *d = checks_dup(c, n, e);
    if (!d) return e->code;
    imdb_free(h->chk0);
    h->chk0 = d;
    h->nchk0 = n;
    chk_live_rebuild(h);
    return IMDB_OK;
}


/* ---- F2b-2: a history's FOREIGN KEYs: version 1's, then each ADD and DROP FK version's, the live ones by name ---- */

int imdb_hist_fk(const imdb_schema_hist *h, const char *name)
{
    for (uint16_t i = 0; i < h->nfk; i++)
        if (!strcmp(h->fk[i].name, name)) return i;
    return -1;
}

static void fk_live_add(imdb_schema_hist *h, const imdb_fk *f)
{
    if (h->nfk >= IMDB_MAX_FKS) return; /* the rules (imdb_sver_next) keep this from happening */
    uint16_t at = 0;
    while (at < h->nfk && strcmp(h->fk[at].name, f->name) < 0) at++;
    memmove(&h->fk[at + 1], &h->fk[at], (h->nfk - at) * sizeof *h->fk);
    h->fk[at] = *f;
    h->nfk++;
}

static void fk_live_drop(imdb_schema_hist *h, const char *name)
{
    int at = imdb_hist_fk(h, name);
    if (at < 0) return; /* the rules keep this from happening */
    memmove(&h->fk[at], &h->fk[at + 1], (h->nfk - (uint16_t)at - 1) * sizeof *h->fk);
    h->nfk--;
}

static void fk_live_rebuild(imdb_schema_hist *h)
{
    h->nfk = 0;
    for (uint16_t i = 0; i < h->nfk0; i++) fk_live_add(h, &h->fk0[i]);
    for (uint32_t k = 1; k < h->nvers; k++) {
        const imdb_sver *v = &h->vers[k];
        if (v->akind == IMDB_ALTER_ADD_FK) fk_live_add(h, &v->afk);
        else if (v->akind == IMDB_ALTER_DROP_FK) fk_live_drop(h, v->cname);
    }
}

/* format 2, slice 5: a FOREIGN KEY of a CHAR column is not taken yet (its maps' keys and the auditor's counts by the
 * stripped value: a later piece); by name, at the writer and at every reader of op 29 and op 22's kind 13 */
static int fk_char_refused(const imdb_sver *v, const imdb_fk *f, imdb_err *e)
{
    for (uint8_t i = 0; i < f->ncols && v; i++) {
        int c = f->cols[i] < v->npos ? v->at[f->cols[i]] : -1;
        if (c >= 0 && v->s.cols[c].type == IMDB_T_CHAR)
            return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "foreign key %s: column %s is a CHAR(n): a FOREIGN KEY of a CHAR "
                             "column is not in imagedb yet", f->name, v->s.cols[c].name);
    }
    return IMDB_OK;
}

int imdb_hist_create_fks(imdb_schema_hist *h, const imdb_fk *f, uint16_t n, imdb_err *e)
{
    for (uint16_t k = 0; k < n; k++)
        if (h->nvers && fk_char_refused(&h->vers[h->nvers - 1], &f[k], e)) return e->code;
    imdb_fk *d = imdb_alloc_array(n ? n : 1, sizeof *d, e);
    if (!d) return e->code;
    if (n) memcpy(d, f, (size_t)n * sizeof *d);
    imdb_free(h->fk0);
    h->fk0 = d;
    h->nfk0 = n;
    fk_live_rebuild(h);
    return IMDB_OK;
}

/* the first live FK (by name) whose columns hold position pos, or NULL: DROP COLUMN's RESTRICT */
const char *imdb_fks_name_pos(const imdb_schema_hist *h, uint16_t pos)
{
    for (uint16_t i = 0; i < h->nfk; i++)
        for (uint8_t c = 0; c < h->fk[i].ncols; c++)
            if (h->fk[i].cols[c] == pos) return h->fk[i].name;
    return NULL;
}
int imdb_checks_name_col(const imdb_schema_hist *h, const char *ident, const char **which, imdb_err *e)
{
    *which = NULL;
    for (uint16_t i = 0; i < h->nchk && !*which; i++) {
        bool has = false;
        if (imdb_sql_names_ident(h->chk[i].text, h->chk[i].len, ident, &has, e)) return e->code;
        if (has) *which = h->chk[i].name;
    }
    return IMDB_OK;
}

/* F2c: the first live generated column (but the one at position self) whose text holds ident, by its name in the last
 * version, or NULL (a RENAME's or DROP COLUMN's RESTRICT: the text names its columns as written) */
int imdb_gens_name_col(const imdb_schema_hist *h, const char *ident, uint16_t self, const char **which, imdb_err *e)
{
    *which = NULL;
    if (!h->ngen || !h->nvers) return IMDB_OK;
    const imdb_sver *v = &h->vers[h->nvers - 1];
    for (uint16_t c = 0; c < v->s.ncols && !*which; c++) {
        const imdb_tcol *tc = &h->tcol[v->pos[c]];
        bool has = false;
        if (!tc->gtext || v->pos[c] == self) continue;
        if (imdb_sql_names_ident(tc->gtext, tc->glen, ident, &has, e)) return e->code;
        if (has) *which = v->s.cols[c].name;
    }
    return IMDB_OK;
}

const imdb_sver *imdb_hist_at(const imdb_schema_hist *h, uint64_t at)
{
    uint32_t lo = 0, hi = h->nvers; /* the first version past at */
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (h->vers[mid].since <= at) lo = mid + 1;
        else hi = mid;
    }
    return lo ? &h->vers[lo - 1] : h->nvers ? &h->vers[0] : NULL; /* a row set's pseudo table has none */
}

void imdb_hist_map(const imdb_schema_hist *h, const imdb_sver *from, const imdb_value *src, imdb_value *dst)
{
    const imdb_sver *cur = &h->vers[h->nvers - 1];
    for (uint16_t c = 0; c < cur->s.ncols; c++) {
        uint16_t p = cur->pos[c];
        int k = from->at[p];
        dst[c] = k >= 0 ? src[k] : h->tcol[p].missing;
    }
}

/* format 2, slice 5: CHAR(n) is format 2's (docs/format-2-step.md, "CHAR(n)"): a format-1 copy's CREATE TABLE and ADD
 * COLUMN refuse it by name (0A000), the hint naming the upgrade only once it is reachable, as a keyless table's */
static int char_needs_format2(const char *col, imdb_err *e)
{
    const char *t2 = getenv("IMDB_FORMAT2_TESTS");
    return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "column %s: CHAR(n) is a type of format 2 (%s)", col,
                     t2 && !strcmp(t2, "1") ? "imagedb upgrade DIR --format 2" : "not yet released; VARCHAR(n) or TEXT");
}

int imdb_table_new(imdb_db *db, const imdb_schema *s, imdb_err *e)
{
    if (db->log_format < 2)
        for (int c = 0; c < s->ncols; c++)
            if (s->cols[c].type == IMDB_T_CHAR) return char_needs_format2(s->cols[c].name, e);
    if (db->nt >= IMDB_MAX_TABLES) return imdb_fail(e, IMDB_ERR_LIMIT, "too many tables");
    if (s->id != db->nt) return imdb_fail(e, IMDB_ERR_CORRUPT, "table id %u out of sequence", s->id);
    if (!s->npk && db->log_format < 2) { /* format 2, slice 2: a keyless table is format 2's (docs/format-2-step.md); the hint
                                          * names the upgrade only once it is reachable (IMDB_FORMAT2_TESTS until slice 3) */
        const char *t2 = getenv("IMDB_FORMAT2_TESTS");
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "table %s needs a PRIMARY KEY in format 1 (%s)", s->name,
                         t2 && !strcmp(t2, "1") ? "a table without one is format 2's: imagedb upgrade DIR --format 2"
                                              : "a table without one comes with format 2, not yet released");
    }
    if (imdb_schema_check(s, db->log_format, e)) return e->code;
    if (imdb_table_by_name(db, s->name)) return imdb_fail_c(e, IMDB_ERR_CONSTRAINT, IMDB_COND_DUPLICATE_TABLE, "table %s already exists", s->name);
    imdb_table **nt = imdb_realloc_array(db->t, db->nt, db->nt + 1, sizeof *nt, e);
    if (!nt) return e->code;
    db->t = nt;
    imdb_table *t = imdb_alloc(sizeof *t, e);
    if (!t) return e->code;
    t->s = *s;
    if (imdb_hist_first(&t->hist, &t->s, e)) {
        imdb_free(t);
        return e->code;
    }
    imdb_buf_init(&t->arena);
    if (imdb_hmap_init(&t->pk, imdb_pk_map_type(s), e) ||
        (s->subject >= 0 && imdb_hmap_init(&t->subj, s->cols[s->subject].type, e))) {
        imdb_hmap_free(&t->pk);
        imdb_free(t->hist.vers);
        imdb_free(t);
        return e->code;
    }
    imdb_lthash_zero(&t->digest);
    t->retention_us = IMDB_RETAIN_FOREVER; /* until its op 16, which the same commit carries (log.h) */
    t->segcache = &db->segcache; /* its segments' images are loaded and kept by the database's cache (stage 3c-1) */
    db->t[db->nt++] = t;
    return IMDB_OK;
}

static void unique_free(struct imdb_uidx *u);
static void ver_free(imdb_table *t);

void imdb_table_free(imdb_table *t)
{
    if (!t) return;
    if (t->pk_next_on) imdb_hmap_free(&t->pk_next); /* format 2: a rolled-back ADD or DROP PRIMARY KEY's staged map */
    imdb_lake_table_free(t);
    imdb_buf_wipe_free(&t->arena);
    imdb_hmap_free(&t->pk);
    imdb_hmap_free(&t->subj);
    for (uint32_t i = 0; i < t->nsubj; i++) imdb_free(t->subj_lists[i].v);
    imdb_free(t->subj_lists);
    for (uint32_t k = 0; k < t->nidx; k++) {
        if (t->idx[k].ox) {
            imdb_oidx_free(t->idx[k].ox);
            imdb_free(t->idx[k].ox);
        }
        if (t->idx[k].ux) {
            unique_free(t->idx[k].ux);
            imdb_free(t->idx[k].ux);
        }
    }
    ver_free(t);
    imdb_hist_free(&t->hist);
    imdb_check_free(t->chkc); /* F2b-1 */
    t->chkc = NULL;
    imdb_check_free(t->genc); /* F2c */
    t->genc = NULL;
    imdb_fk_free(t); /* F2b-2 */
    imdb_free(t);
}

/* ---- version store ---------------------------------------------------------- */

/* a chunk's bytes: its header and n hot parts (sparse: and n offsets) */
static uint64_t chunk_bytes_n(uint64_t n, bool sparse)
{
    return sizeof(imdb_vchunk) + n * (sizeof(imdb_version) + (sparse ? sizeof(uint16_t) : 0));
}

static uint64_t chunk_bytes(const imdb_vchunk *c)
{
    return chunk_bytes_n(c->n, c->off != NULL);
}

/* A chunk of n entries, zeroed, or NULL. Resident from its allocation (malloc and memset, as the doubling array
 * was), so RSS follows the accounting: calloc's fresh pages would become resident only as versions are written
 * (mem_churn). Sparse: room for n offsets after the hot parts. */
static imdb_vchunk *chunk_new(uint64_t n, bool sparse, imdb_err *e)
{
    imdb_vchunk *c = imdb_realloc_array(NULL, 0, chunk_bytes_n(n, sparse), 1, e);
    if (!c) return NULL;
    c->n = (uint32_t)n;
    if (sparse) c->off = (uint16_t *)(void *)(c->h + n);
    return c;
}

/* chunk k freed, wiped first (as the store always was) */
static void chunk_free(imdb_table *t, uint32_t k)
{
    imdb_vchunk *c = t->ch[k];
    if (!c) return;
    uint64_t bytes = chunk_bytes(c);
    t->vbytes -= bytes;
    imdb_wipe(c, bytes);
    imdb_free(c);
    t->ch[k] = NULL;
}

/* the memtable's cold parts go (wiped: they hold salts), at a flush and when the store is freed */
static void cold_free(imdb_table *t)
{
    if (t->mcold) imdb_wipe(t->mcold, t->capcold * sizeof *t->mcold);
    imdb_free(t->mcold);
    t->mcold = NULL;
    t->capcold = 0;
}

static void ver_free(imdb_table *t)
{
    for (uint32_t k = 0; k < t->capchunk; k++) chunk_free(t, k);
    imdb_free(t->ch);
    cold_free(t);
    t->ch = NULL;
    t->nchunk = t->capchunk = 0;
    t->nver = t->capver = t->nheld = t->vbytes = 0;
}

static int dir_room(imdb_table *t, imdb_err *e)
{
    if (t->nchunk < t->capchunk) return IMDB_OK;
    uint32_t nc = t->capchunk ? t->capchunk * 2 : 4;
    if (nc < t->capchunk) return imdb_fail(e, IMDB_ERR_LIMIT, "too many versions");
    imdb_vchunk **d = imdb_realloc_array(t->ch, t->capchunk, nc, sizeof *d, e);
    if (!d) return e->code;
    t->vbytes += (uint64_t)(nc - t->capchunk) * sizeof *d;
    t->ch = d;
    t->capchunk = nc;
    return IMDB_OK;
}

uint64_t imdb_ver_next_cap(const imdb_table *t)
{
    if (t->capver >= IMDB_VCHUNK) return t->capver + IMDB_VCHUNK;
    return t->capver ? (t->capver * 2 < IMDB_VCHUNK ? t->capver * 2 : IMDB_VCHUNK) : 64;
}

uint64_t imdb_ver_bytes(const imdb_table *t) { return t->vbytes + t->capcold * sizeof(imdb_version_cold); }

/* the memtable's cold parts after their next doubling */
static uint64_t cold_next_cap(const imdb_table *t)
{
    return t->capcold ? t->capcold * 2 : 64;
}

uint64_t imdb_ver_growth(const imdb_table *t)
{
    uint64_t g = 0;
    if (t->nver - t->mem_first == t->capcold) g += (cold_next_cap(t) - t->capcold) * sizeof(imdb_version_cold);
    if (t->nver < t->capver) return g;
    bool fresh = t->capver >= IMDB_VCHUNK || !t->nchunk; /* a new chunk, not chunk 0 grown */
    g += (imdb_ver_next_cap(t) - t->capver) * sizeof(imdb_version);
    if (fresh) g += sizeof(imdb_vchunk);
    if (fresh && t->nchunk == t->capchunk) g += (uint64_t)(t->capchunk ? t->capchunk : 4) * sizeof *t->ch;
    return g;
}

/* chunk 0 to ncap slots (growing it copies only chunk 0, and the old copy is wiped, as before); made before
 * anything moves, so a refused step leaves the store as it was */
static int chunk0_grow(imdb_table *t, uint64_t ncap, imdb_err *e)
{
    if (!t->nchunk && dir_room(t, e)) return e->code;
    imdb_vchunk *o = t->nchunk ? t->ch[0] : NULL, *c = chunk_new(ncap, false, e);
    if (!c) return e->code;
    if (o) {
        memcpy(c->h, o->h, (size_t)o->n * sizeof *o->h);
        chunk_free(t, 0);
    }
    t->ch[0] = c;
    t->vbytes += chunk_bytes(c);
    t->nchunk = 1;
    t->capver = ncap;
    return IMDB_OK;
}

static int chunk_add(imdb_table *t, imdb_err *e)
{
    if (dir_room(t, e)) return e->code;
    imdb_vchunk *c = chunk_new(IMDB_VCHUNK, false, e);
    if (!c) return e->code;
    t->ch[t->nchunk++] = c;
    t->vbytes += chunk_bytes(c);
    t->capver += IMDB_VCHUNK;
    return IMDB_OK;
}

int imdb_ver_reserve(imdb_table *t, uint64_t n, imdb_err *e)
{
    if (t->nchunk || t->nver) return imdb_fail(e, IMDB_ERR_STATE, "version store not empty");
    if (n <= IMDB_VCHUNK) return chunk0_grow(t, n ? n : 1, e);
    while (t->capver < n)
        if (chunk_add(t, e)) return e->code; /* chunk 0 whole first, then whole chunks: ver_free frees each */
    return IMDB_OK;
}

int imdb_ver_load_begin(imdb_table *t, uint64_t n, imdb_err *e)
{
    if (t->nchunk || t->nver || t->capchunk) return imdb_fail(e, IMDB_ERR_STATE, "version store not empty");
    if (n > IMDB_MAX_VERSIONS) return imdb_fail(e, IMDB_ERR_LIMIT, "a table of more than %llu versions", IMDB_MAX_VERSIONS);
    uint64_t nc = n <= IMDB_VCHUNK ? 1 : (n + IMDB_VCHUNK - 1) >> IMDB_VCHUNK_BITS;
    imdb_vchunk **d = imdb_realloc_array(NULL, 0, nc, sizeof *d, e);
    if (!d) return e->code;
    t->vbytes += nc * sizeof *d;
    t->ch = d;
    t->capchunk = t->nchunk = (uint32_t)nc;
    t->capver = n <= IMDB_VCHUNK ? (n ? n : 1) : nc << IMDB_VCHUNK_BITS;
    t->nver = n;
    return IMDB_OK;
}

int imdb_ver_load_chunk(imdb_table *t, uint32_t k, uint64_t cnt, imdb_err *e)
{
    if (k >= t->nchunk || t->ch[k]) return imdb_fail(e, IMDB_ERR_STATE, "version store: chunk %u loaded twice", k);
    bool sparse = k + 1 < t->nchunk && cnt < IMDB_VSPARSE;
    uint64_t n = sparse ? cnt : t->nchunk == 1 ? t->capver : IMDB_VCHUNK;
    imdb_vchunk *c = chunk_new(n, sparse, e);
    if (!c) return e->code;
    for (uint64_t i = 0; !sparse && i < n; i++) c->h[i].flags = IMDB_V_GONE; /* until a row fills it */
    t->ch[k] = c;
    t->vbytes += chunk_bytes(c);
    return IMDB_OK;
}

imdb_version *imdb_ver_load_put(imdb_table *t, uint64_t vid, uint32_t i)
{
    imdb_vchunk *c = t->ch[vid >> IMDB_VCHUNK_BITS];
    uint32_t o = (uint32_t)(vid & (IMDB_VCHUNK - 1)), at = c->off ? i : o;
    if (c->off) c->off[i] = (uint16_t)o;
    t->nheld++;
    return &c->h[at];
}

int imdb_ver_push(imdb_table *t, imdb_err *e)
{
    if (t->nver >= IMDB_MAX_VERSIONS) /* a manifest of more could not be loaded (lake.c) */
        return imdb_fail(e, IMDB_ERR_LIMIT, "table %s holds %llu versions, the most a table may", t->s.name, IMDB_MAX_VERSIONS);
    uint64_t m = t->nver - t->mem_first; /* its cold part's place */
    if (m == t->capcold) { /* the cold parts first: room they gain is no harm if the chunk is refused */
        imdb_version_cold *nc = imdb_realloc_array(t->mcold, t->capcold, cold_next_cap(t), sizeof *nc, e);
        if (!nc) return e->code;
        t->mcold = nc;
        t->capcold = cold_next_cap(t);
    }
    if (t->nver == t->capver) {
        int rc = t->capver < IMDB_VCHUNK ? chunk0_grow(t, imdb_ver_next_cap(t), e) : chunk_add(t, e);
        if (rc) return rc;
    }
    imdb_vchunk *c = t->ch[t->nver >> IMDB_VCHUNK_BITS]; /* the last chunk, always dense */
    uint32_t o = (uint32_t)(t->nver & (IMDB_VCHUNK - 1));
    memset(&c->h[o], 0, sizeof c->h[o]);
    memset(&t->mcold[m], 0, sizeof t->mcold[m]);
    c->h[o].end = IMDB_LIVE;
    c->h[o].pk_prev = IMDB_NONE;
    t->nver++;
    t->nheld++;
    return IMDB_OK;
}

void imdb_ver_pop(imdb_table *t)
{
    uint64_t vid = t->nver - 1;
    imdb_vchunk *c = t->ch[vid >> IMDB_VCHUNK_BITS];
    uint32_t o = (uint32_t)(vid & (IMDB_VCHUNK - 1));
    memset(&c->h[o], 0, sizeof c->h[o]);
    imdb_wipe(&t->mcold[vid - t->mem_first], sizeof *t->mcold); /* its salt */
    t->nver--;
    t->nheld--;
}

void imdb_ver_flushed(imdb_table *t)
{
    cold_free(t);
    t->mem_first = t->nver;
}

uint64_t imdb_v_next_slow(const imdb_table *t, uint64_t vid)
{
    while (vid < t->nver) {
        uint64_t base = vid & ~(IMDB_VCHUNK - 1), end = base + IMDB_VCHUNK;
        const imdb_vchunk *c = t->ch[vid >> IMDB_VCHUNK_BITS];
        if (end > t->nver) end = t->nver;
        if (c && !c->off) {
            for (; vid < end; vid++)
                if (!(c->h[vid - base].flags & IMDB_V_GONE)) return vid;
        } else if (c) {
            uint32_t o = (uint32_t)(vid - base), lo = 0, hi = c->n;
            while (lo < hi) {
                uint32_t mid = lo + (hi - lo) / 2;
                if (c->off[mid] < o) lo = mid + 1;
                else hi = mid;
            }
            for (; lo < c->n; lo++) /* an entry flagged gone is one RETIRE drops before it compacts the chunk */
                if (!(c->h[lo].flags & IMDB_V_GONE)) return base + c->off[lo];
        }
        vid = base + IMDB_VCHUNK;
    }
    return t->nver;
}

void imdb_v_misuse(const imdb_table *t, uint64_t vid, const char *what)
{
    fprintf(stderr, "imagedb: version %llu of table %s: %s\n", (unsigned long long)vid, t->s.name, what);
    abort();
}

int imdb_v_find(const imdb_table *t, uint64_t vid, imdb_vloc *at, imdb_err *e)
{
    memset(at, 0, sizeof *at);
    if (imdb_v_held(t, vid)) {
        at->v = imdb_vh(t, vid);
        if ((at->v->flags & IMDB_V_SEG) && at->v->seg < t->nseg) {
            at->g = t->seg[at->v->seg];
            at->row = at->v->seg_row;
        }
        return IMDB_VAT_HELD;
    }
    uint32_t k, r;
    bool found = false;
    if (vid >= t->nver) return IMDB_VAT_NONE;
    if (imdb_lake_find(t, vid, &k, &r, &found, e)) return e->code;
    if (!found) return IMDB_VAT_NONE;
    at->g = t->seg[k];
    at->row = r;
    return IMDB_VAT_LAKE;
}

/* A version's commitment (salt: its salt), wherever it is: the memtable's cold part, or its segment row's */
static int v_cold(const imdb_table *t, uint64_t vid, bool salt, const uint8_t **out, imdb_err *e)
{
    *out = NULL;
    if (vid >= t->mem_first && vid < t->nver) { /* the memtable's */
        *out = salt ? imdb_vc(t, vid)->salt : imdb_vc(t, vid)->commit;
        return IMDB_OK;
    }
    imdb_vloc at;
    int where = imdb_v_find(t, vid, &at, e);
    if (where < 0) return where;
    if (where != IMDB_VAT_NONE && at.g) {
        const imdb_segimg *gi = imdb_seg_pin(t, at.g, e);
        if (!gi) return e->code;
        *out = salt ? gi->salt + 16u * at.row : gi->commit + 32u * at.row;
    }
#ifdef IMDB_STORE_CHECKS
    if (!*out) imdb_v_misuse(t, vid, salt ? "the salt of a version that is nowhere" : "the commitment of a version that is nowhere");
#endif
    return IMDB_OK;
}

int imdb_v_commit(const imdb_table *t, uint64_t vid, const uint8_t **out, imdb_err *e)
{
    return v_cold(t, vid, false, out, e);
}

int imdb_v_salt(const imdb_table *t, uint64_t vid, const uint8_t **out, imdb_err *e)
{
    return v_cold(t, vid, true, out, e);
}

void imdb_ver_compact(imdb_table *t)
{
    for (uint32_t k = 0; k + 1 < t->nchunk; k++) { /* the last stays: vids are appended there */
        imdb_vchunk *c = t->ch[k];
        if (!c) continue;
        uint64_t held = 0;
        for (uint32_t i = 0; i < c->n; i++) held += !(c->h[i].flags & IMDB_V_GONE);
        if (!held) {
            chunk_free(t, k);
            continue;
        }
        if (held >= IMDB_VSPARSE || (c->off && held == c->n)) continue; /* dense enough, or sparse with no gap */
        imdb_err e2 = {0};
        imdb_vchunk *s = chunk_new(held, true, &e2);
        if (!s) continue; /* it stays as it is: every entry it does not hold is flagged, so nothing reads one */
        for (uint32_t i = 0, j = 0; i < c->n; i++) {
            if (c->h[i].flags & IMDB_V_GONE) continue;
            s->h[j] = c->h[i];
            s->off[j++] = c->off ? c->off[i] : (uint16_t)i;
        }
        chunk_free(t, k);
        t->ch[k] = s;
        t->vbytes += chunk_bytes(s);
    }
}

const uint8_t *imdb_mem_row(const imdb_table *t, const imdb_version *v)
{
    return t->arena.p + v->row_off;
}

int imdb_version_values(imdb_db *db, imdb_table *t, uint64_t vid, imdb_value *vals, imdb_err *e)
{
    (void)db;
    /* not held: the lake's alone (stage 3b), or none; a held one (every row a store walk reads) costs imdb_vh only */
    if (!imdb_v_held(t, vid)) {
        imdb_vloc at;
        int where = imdb_v_find(t, vid, &at, e);
        if (where < 0) return where;
        if (where == IMDB_VAT_NONE) return imdb_fail(e, IMDB_ERR_NOTFOUND, "no such version");
        const imdb_segimg *gi = imdb_seg_pin(t, at.g, e);
        if (!gi) return e->code;
        if (gi->flags[at.row]) return imdb_fail(e, IMDB_ERR_NOTFOUND, "version erased or purged");
        for (uint32_t c = 0; c < t->s.ncols; c++) imdb_seg_get(&t->s, gi, at.row, c, &vals[c]);
        return IMDB_OK;
    }
    return imdb_version_values_v(t, imdb_vh(t, vid), vals, e);
}

int imdb_version_values_v(imdb_table *t, const imdb_version *v, imdb_value *vals, imdb_err *e)
{
    if (v->flags & (IMDB_V_STUB | IMDB_V_PURGED)) return imdb_fail(e, IMDB_ERR_NOTFOUND, "version erased or purged");
    if (v->flags & IMDB_V_SEG) return imdb_seg_values(t, v, vals, e);
    const imdb_sver *rv = t->hist.nvers > 1 ? imdb_sver_at(t, v->begin) : NULL; /* F1: encoded under its begin's version */
    if (!rv || rv == &t->hist.vers[t->hist.nvers - 1]) return imdb_row_decode(&t->s, imdb_mem_row(t, v), v->row_len, vals, e);
    imdb_value tmp[IMDB_MAX_COLS];
    if (imdb_row_decode(&rv->s, imdb_mem_row(t, v), v->row_len, tmp, e)) return e->code;
    imdb_sver_map(t, rv, tmp, vals);
    return IMDB_OK;
}

int imdb_version_key(imdb_table *t, uint64_t vid, int col, imdb_value *out)
{
    if (!imdb_v_held(t, vid)) {
        imdb_vloc at;
        imdb_err e = {0};
        int where = imdb_v_find(t, vid, &at, &e);
        if (where < 0) return where;
        if (where == IMDB_VAT_NONE) return IMDB_ERR_NOTFOUND;
        const imdb_segimg *gi = imdb_seg_pin(t, at.g, &e);
        if (!gi) return e.code;
        if (gi->flags[at.row]) return IMDB_ERR_NOTFOUND;
        imdb_seg_get(&t->s, gi, at.row, (uint32_t)col, out);
        return IMDB_OK;
    }
    imdb_version *v = imdb_vh(t, vid);
    if (v->flags & (IMDB_V_STUB | IMDB_V_PURGED)) return IMDB_ERR_NOTFOUND;
    if (v->flags & IMDB_V_SEG) return imdb_seg_value(t, v, col, out);
    const imdb_sver *rv = t->hist.nvers > 1 ? imdb_sver_at(t, v->begin) : NULL; /* F1: its own version's layout */
    if (rv && rv != &t->hist.vers[t->hist.nvers - 1]) {
        uint16_t p = t->hist.vers[t->hist.nvers - 1].pos[col];
        if (rv->at[p] < 0) {
            *out = t->hist.tcol[p].missing;
            return IMDB_OK;
        }
        imdb_row_get(&rv->s, imdb_mem_row(t, v), v->row_len, rv->at[p], out);
        return IMDB_OK;
    }
    imdb_row_get(&t->s, imdb_mem_row(t, v), v->row_len, col, out);
    return IMDB_OK;
}

int imdb_pkey_make(const imdb_schema *s, imdb_pkey *k, imdb_err *e)
{
    k->heap = NULL;
    if (!s->npk) /* format 2, slice 2: a keyless table has no key, so none is made (every caller skips or refuses: the
                  * checked builds stop on an unguarded one) */
        return imdb_fail(e, IMDB_ERR_STATE, "a table without a PRIMARY KEY has no key");
    if (s->npk == 1) {
        k->v = k->kv[0];
        return IMDB_OK;
    }
    size_t n = imdb_key_len(s, k->kv);
    uint8_t *p = k->kbuf;
    if (n > sizeof k->kbuf) {
        if (!(k->heap = imdb_alloc(n, e))) return e->code;
        p = k->heap;
    }
    imdb_key_write(s, k->kv, p);
    memset(&k->v, 0, sizeof k->v); /* no column's type: the map reads its bytes alone (IMDB_HKEY_BYTES) */
    k->v.s = p;
    k->v.len = (uint32_t)n;
    return IMDB_OK;
}

int imdb_pkey_of_row(const imdb_schema *s, const uint8_t *row, size_t len, imdb_pkey *k, imdb_err *e)
{
    for (int i = 0; i < s->npk; i++) imdb_row_get(s, row, len, s->key[i], &k->kv[i]);
    return imdb_pkey_make(s, k, e);
}

int imdb_pkey_of_values(const imdb_schema *s, const imdb_value *vals, imdb_pkey *k, imdb_err *e)
{
    for (int i = 0; i < s->npk; i++) k->kv[i] = vals[s->key[i]];
    return imdb_pkey_make(s, k, e);
}

int imdb_version_pkey(imdb_table *t, uint64_t vid, imdb_pkey *k)
{
    k->heap = NULL;
    for (int i = 0; i < t->s.npk; i++) {
        int rc = imdb_version_key(t, vid, t->s.key[i], &k->kv[i]);
        if (rc) return rc;
    }
    imdb_err e = {0};
    return imdb_pkey_make(&t->s, k, &e);
}

void imdb_pkey_done(imdb_pkey *k)
{
    if (k->heap) {
        imdb_wipe(k->heap, k->v.len); /* an erased version's key is the erased value */
        imdb_free(k->heap);
        k->heap = NULL;
    }
}

const char *imdb_key_names(const imdb_schema *s, char *out, size_t cap)
{
    size_t o = 0;
    out[0] = 0;
    for (int i = 0; i < s->npk && o + 1 < cap; i++) {
        int n = snprintf(out + o, cap - o, "%s%s", i ? ", " : "", s->cols[s->key[i]].name);
        if (n < 0) break;
        o += (size_t)n < cap - o ? (size_t)n : cap - o - 1;
    }
    return out;
}

static uint32_t subj_list_new(imdb_table *t, imdb_err *e)
{
    if (t->nsubj == t->capsubj) {
        uint32_t ncap = t->capsubj ? t->capsubj * 2 : 64;
        imdb_vlist *nl = imdb_realloc_array(t->subj_lists, t->capsubj, ncap, sizeof *nl, e);
        if (!nl) return UINT32_MAX;
        t->subj_lists = nl;
        t->capsubj = ncap;
    }
    memset(&t->subj_lists[t->nsubj], 0, sizeof t->subj_lists[t->nsubj]);
    return t->nsubj++;
}

static int vlist_push(imdb_vlist *l, uint64_t vid, imdb_err *e)
{
    if (l->n == l->cap) {
        uint32_t ncap = l->cap ? l->cap * 2 : 4;
        uint64_t *nv = imdb_realloc_array(l->v, l->cap, ncap, sizeof *nv, e);
        if (!nv) return e->code;
        l->v = nv;
        l->cap = ncap;
    }
    l->v[l->n++] = vid;
    return IMDB_OK;
}

/* Adds a non-stub version to the key and subject indexes. */
static int unique_link(imdb_table *t, imdb_index *ix, uint64_t vid, imdb_err *e);
static void unique_unlink_newest(imdb_table *t, imdb_index *ix, uint64_t vid);

/* the key map and its chain, and the subject index */
static int index_key_subject(imdb_table *t, uint64_t vid, imdb_undo *u, imdb_err *e)
{
    imdb_version *v = imdb_vh(t, vid);
    uint64_t ks = t->s.npk ? imdb_key_since(t) : 0;
    if (!t->s.npk || (ks && v->end != IMDB_LIVE && v->end <= ks)) { /* format 2: a keyless table, no key map (its versions
                * linked by their ops' old vids); and a version ended before the key's ADD never in it, whichever builder runs (the
                * prepare's, a reindex, the open's load): it is never looked up, and kept out it keeps ev_pk's chain invariant */
        v->pk_prev = IMDB_NONE;
        if (u) u->prev_head = IMDB_NONE;
    } else {
    imdb_pkey key;
    if (imdb_version_pkey(t, vid, &key)) return imdb_fail(e, IMDB_ERR_STATE, "index: key unavailable");
    uint64_t *head = imdb_hmap_get(&t->pk, &key.v);
    uint64_t prev = head ? *head : IMDB_NONE;
    v->pk_prev = prev;
    if (u) u->prev_head = prev;
    int prc = imdb_hmap_put(&t->pk, &key.v, vid, e);
    imdb_pkey_done(&key);
    if (prc) return e->code;
    }
    if (u) {
        u->subj_list = UINT32_MAX;
        u->subj_created = false;
    }
    if (t->s.subject >= 0) {
        imdb_value sv;
        imdb_version_key(t, vid, t->s.subject, &sv);
        if (imdb_index_subject(t, vid, &sv, u, e)) return e->code;
    }
    return IMDB_OK;
}

int imdb_index_version(imdb_table *t, uint64_t vid, imdb_undo *u, imdb_err *e)
{
    if (index_key_subject(t, vid, u, e)) return e->code;
    for (uint32_t k = 0; k < t->nidx; k++) /* the unique chains (the ordered structures catch up after the commit) */
        if (t->idx[k].ux && unique_link(t, &t->idx[k], vid, e)) return e->code;
    return IMDB_OK;
}

/* 3c-2: in a vid-ordered walk, the segment of the version at hand (NULL: the memtable's); the walk has left the one
 * before for good (segments hold ascending vid ranges), so it may go while the open streams (lake.c). Each walk below
 * copies what it keeps (the maps own their keys, the ordered runs their words): no pointer into it outlives the step. */
static void walk_leave(imdb_table *t, uint64_t vid, imdb_segment **prev)
{
    const imdb_version *v = imdb_vh(t, vid);
    imdb_segment *g = (v->flags & IMDB_V_SEG) && v->seg < t->nseg ? t->seg[v->seg] : NULL;
    if (*prev && g != *prev) imdb_seg_release_one(*prev);
    *prev = g;
}

int imdb_table_reindex(imdb_table *t, imdb_err *e)
{
    imdb_hmap_free(&t->pk);
    imdb_hmap_free(&t->subj);
    for (uint32_t i = 0; i < t->nsubj; i++) imdb_free(t->subj_lists[i].v);
    imdb_free(t->subj_lists);
    t->subj_lists = NULL;
    t->nsubj = t->capsubj = 0;
    if (imdb_hmap_init(&t->pk, imdb_pk_map_type(&t->s), e) ||
        (t->s.subject >= 0 && imdb_hmap_init(&t->subj, t->s.cols[t->s.subject].type, e)))
        return e->code;
    int rc = IMDB_OK;
    imdb_segment *prev = NULL;
    for (uint64_t vid = imdb_v_next(t, 0); vid < t->nver && !rc; vid = imdb_v_next(t, vid + 1)) {
        imdb_version *v = imdb_vh(t, vid);
        walk_leave(t, vid, &prev);
        v->pk_prev = IMDB_NONE;
        if (!(v->flags & (IMDB_V_STUB | IMDB_V_PURGED))) {
            rc = index_key_subject(t, vid, NULL, e);
        } else if (!(v->flags & IMDB_V_STUB) && t->s.subject >= 0) {
            imdb_value sv; /* purged history: the tombstone names its subject */
            if (imdb_seg_value(t, v, t->s.subject, &sv) == IMDB_OK) rc = imdb_index_subject(t, vid, &sv, NULL, e);
        }
    }
    if (prev) imdb_seg_release_one(prev);
    return rc;
}

static void retire_prune(imdb_table *t);

int imdb_retire_table(imdb_table *t, uint64_t boundary, imdb_err *e)
{
    for (uint64_t vid = imdb_v_next(t, 0); vid < t->nver; vid = imdb_v_next(t, vid + 1)) {
        imdb_version *v = imdb_vh(t, vid);
        if (v->end == IMDB_LIVE || v->end > boundary) continue;
        memset(v, 0, sizeof *v); /* its row left the lake with the RETIRE's plan (its cold part with it): nothing stays */
        v->flags = IMDB_V_GONE;
        t->nheld--;
    }
    retire_prune(t); /* the PK map and the subject lists, by vid: no key read (stage 3c-1 (b2)) */
    imdb_ver_compact(t);
    (void)e;
    return IMDB_OK;
}

/* Appends vid to its subject's list (all versions ever written, for per-user
 * queries and ERASE SUBJECT; purged history is indexed from its tombstone). */
int imdb_index_subject(imdb_table *t, uint64_t vid, const imdb_value *sv, imdb_undo *u, imdb_err *e)
{
    uint64_t *li = imdb_hmap_get(&t->subj, sv);
    uint32_t idx;
    if (li) {
        idx = (uint32_t)*li;
    } else {
        idx = subj_list_new(t, e);
        if (idx == UINT32_MAX) return e->code;
        if (imdb_hmap_put(&t->subj, sv, idx, e)) return e->code;
        if (u) u->subj_created = true;
    }
    if (vlist_push(&t->subj_lists[idx], vid, e)) return e->code;
    if (u) u->subj_list = idx;
    return IMDB_OK;
}

/* Reverses imdb_index_version for the newest version (rollback). */
static void unindex_newest(imdb_table *t, uint64_t vid, const imdb_undo *u)
{
    imdb_pkey key;
    if (imdb_version_pkey(t, vid, &key) == IMDB_OK) {
        if (u->prev_head == IMDB_NONE) imdb_hmap_del(&t->pk, &key.v);
        else imdb_hmap_put(&t->pk, &key.v, u->prev_head, NULL);
        imdb_pkey_done(&key);
    }
    if (u->subj_list != UINT32_MAX) {
        imdb_vlist *l = &t->subj_lists[u->subj_list];
        if (l->n) l->n--;
        if (u->subj_created) {
            imdb_value sv;
            if (imdb_version_key(t, vid, t->s.subject, &sv) == IMDB_OK) imdb_hmap_del(&t->subj, &sv);
            if (u->subj_list == t->nsubj - 1) {
                imdb_free(l->v);
                memset(l, 0, sizeof *l);
                t->nsubj--;
            }
        }
    }
    for (uint32_t k = 0; k < t->nidx; k++)
        if (t->idx[k].ux) unique_unlink_newest(t, &t->idx[k], vid);
}

const imdb_vlist *imdb_subject_versions(imdb_table *t, const imdb_value *subject)
{
    /* NOT NULL column: a NULL never matches (its unused value bytes must not be read as a key) */
    if (t->s.subject < 0 || subject->null || subject->type != t->s.cols[t->s.subject].type) return NULL;
    uint64_t *li = imdb_hmap_get(&t->subj, subject);
    return li ? &t->subj_lists[*li] : NULL;
}

/* Removes a version from its key chain and subject list, then wipes its
 * payload. Used by ERASE (primary and replica alike). */
/* Takes vid out of its key's version chain; the last one out removes the
 * entry, which wipes the stored key. */
void imdb_pk_unlink(imdb_table *t, uint64_t vid, const imdb_value *key)
{
    imdb_version *v = imdb_vh(t, vid);
    uint64_t *head = imdb_hmap_get(&t->pk, key);
    if (head && *head == vid) {
        if (v->pk_prev == IMDB_NONE) imdb_hmap_del(&t->pk, key);
        else *head = v->pk_prev;
    } else if (head) {
        for (uint64_t p = *head; p != IMDB_NONE; p = imdb_vh(t, p)->pk_prev)
            if (imdb_vh(t, p)->pk_prev == vid) {
                imdb_vh(t, p)->pk_prev = v->pk_prev;
                break;
            }
    }
    v->pk_prev = IMDB_NONE;
}

/* Drops vid from its subject's list; the last one out removes the entry,
 * which wipes the stored subject value. */
static void subj_remove(imdb_table *t, const imdb_value *sv, uint64_t vid)
{
    uint64_t *li = imdb_hmap_get(&t->subj, sv);
    if (!li) return;
    imdb_vlist *l = &t->subj_lists[*li];
    for (uint32_t i = 0; i < l->n; i++)
        if (l->v[i] == vid) {
            memmove(&l->v[i], &l->v[i + 1], (l->n - i - 1) * sizeof *l->v);
            l->n--;
            break;
        }
    if (l->n == 0) {
        imdb_free(l->v);
        memset(l, 0, sizeof *l);
        imdb_hmap_del(&t->subj, sv); /* wipes the stored subject value */
    }
}

void imdb_stub_version(imdb_table *t, uint64_t vid)
{
    imdb_version *v = imdb_vh(t, vid);
    imdb_fk_free(t); /* F2b-2: an erased row blocks nothing: the FK maps are built again without it at their next use */
    if (v->flags & IMDB_V_STUB) {
        v->flags &= (uint8_t)~IMDB_V_PENDING_AUTH;
        return;
    }
    imdb_pkey key;
    if ((v->flags & IMDB_V_PURGED) && t->s.subject >= 0 && (v->flags & IMDB_V_SEG)) {
        /* purged history: its tombstone still names the subject */
        imdb_value sv;
        if (imdb_seg_value(t, v, t->s.subject, &sv) == IMDB_OK) subj_remove(t, &sv, vid);
    } else if (!(v->flags & IMDB_V_PURGED) && imdb_version_pkey(t, vid, &key) == IMDB_OK) {
        imdb_pk_unlink(t, vid, &key.v);
        imdb_pkey_done(&key);
        if (t->s.subject >= 0) {
            imdb_value sv;
            imdb_version_key(t, vid, t->s.subject, &sv);
            subj_remove(t, &sv, vid);
        }
    }
    if (!(v->flags & IMDB_V_SEG) && v->row_len) imdb_wipe(t->arena.p + v->row_off, v->row_len);
    /* a flushed version's salt is its segment row's, which the ERASE's rewrite drops (the old image wiped as it is freed) */
    if (vid >= t->mem_first) imdb_wipe(imdb_vc(t, vid)->salt, sizeof imdb_vc(t, vid)->salt);
    if (v->end == IMDB_LIVE && !(v->flags & IMDB_V_STUB)) t->live_stubs++; /* F2b-2 (an ERASE ends its live rows first) */
    v->pk_prev = IMDB_NONE;
    v->flags = (uint8_t)((v->flags | IMDB_V_STUB) & ~IMDB_V_PENDING_AUTH);
}

/* ---- digest helpers ----------------------------------------------------------- */
/* Work is split into parts of at least PART_MIN elements, a few per pool
 * thread so uneven parts balance; each part sums into its own accumulator and
 * the parts are added in part order. LtHash addition is exact and
 * commutative, so the split never changes the result. */
#define PART_MIN 256u

static size_t part_count(uint64_t elements)
{
    uint64_t by_size = elements / PART_MIN, by_threads = 4ull * imdb_pool_threads();
    uint64_t n = by_size < by_threads ? by_size : by_threads;
    return n ? (size_t)n : 1;
}

typedef struct dd_part {
    const imdb_op *ops;
    uint32_t lo, hi, nt;
    imdb_lthash **delta; /* per table, lazily allocated */
    uint8_t alg;
    int err;
} dd_part;

static imdb_lthash *dd_slot(dd_part *j, uint32_t table)
{
    if (table >= j->nt) return NULL;
    if (!j->delta[table]) {
        imdb_err ge = {0};
        j->delta[table] = imdb_alloc_aligned(1, sizeof(imdb_lthash), &ge);
        if (!j->delta[table]) return NULL;
        imdb_lthash_zero(j->delta[table]);
    }
    return j->delta[table];
}

static void dd_run(void *ctx, size_t w)
{
    dd_part *j = (dd_part *)ctx + w;
    imdb_lthash el;
    for (uint32_t i = j->lo; i < j->hi; i++) {
        const imdb_op *o = &j->ops[i];
        if (o->code != IMDB_OP_INSERT && o->code != IMDB_OP_DELETE && o->code != IMDB_OP_UPDATE) continue;
        imdb_lthash *d = dd_slot(j, o->table);
        if (!d) {
            j->err = 1;
            return;
        }
        imdb_lthash_element(j->alg, o->commit, &el);
        if (o->code == IMDB_OP_INSERT) imdb_lthash_add(d, &el);
        else imdb_lthash_sub(d, &el);
        if (o->code == IMDB_OP_UPDATE) {
            imdb_lthash_element(j->alg, o->new_commit, &el);
            imdb_lthash_add(d, &el);
        }
    }
}

/* Per-table digest deltas for a list of ops; out[t] valid when touched[t]. */
int imdb_digest_delta(uint8_t alg, const imdb_op *ops, uint32_t nops, uint32_t nt, imdb_lthash *out, bool *touched,
                      imdb_err *e)
{
    size_t np = part_count(nops);
    dd_part *parts = imdb_alloc_array(np, sizeof *parts, e);
    if (!parts) return e->code;
    int rc = IMDB_OK;
    for (size_t w = 0; w < np && !rc; w++) {
        parts[w].ops = ops;
        parts[w].lo = (uint32_t)((uint64_t)nops * w / np);
        parts[w].hi = (uint32_t)((uint64_t)nops * (w + 1) / np);
        parts[w].nt = nt;
        parts[w].alg = alg;
        parts[w].delta = imdb_alloc_array(nt ? nt : 1, sizeof(imdb_lthash *), e);
        if (!parts[w].delta) rc = e->code;
    }
    if (!rc) imdb_par_for(np, dd_run, parts);
    for (uint32_t t = 0; t < nt; t++) touched[t] = false;
    for (size_t w = 0; w < np && !rc; w++) {
        if (parts[w].err) rc = imdb_fail(e, IMDB_ERR_NOMEM, "digest: out of memory");
        for (uint32_t t = 0; t < nt && !rc; t++) {
            if (!parts[w].delta[t]) continue;
            if (!touched[t]) {
                imdb_lthash_zero(&out[t]);
                touched[t] = true;
            }
            imdb_lthash_add(&out[t], parts[w].delta[t]);
        }
    }
    for (size_t w = 0; w < np; w++) {
        if (!parts[w].delta) continue;
        for (uint32_t t = 0; t < nt; t++) imdb_free(parts[w].delta[t]);
        imdb_free(parts[w].delta);
    }
    imdb_free(parts);
    return rc;
}

void imdb_digest_drops(const imdb_db *db, const imdb_op *ops, uint32_t nops, uint32_t nt, imdb_lthash *delta, bool *touched)
{
    for (uint32_t i = 0; i < nops; i++) { /* its commit changes nothing else of the table (log.h): minus all it holds */
        uint32_t t = ops[i].table;
        if (ops[i].code != IMDB_OP_DROP_TABLE || t >= nt || t >= db->nt) continue;
        imdb_lthash_zero(&delta[t]);
        imdb_lthash_sub(&delta[t], &db->t[t]->digest);
        touched[t] = true;
    }
}

void imdb_state_digest(const imdb_db *db, const imdb_table *t, uint8_t out[32])
{
    imdb_lthash_digest(db->meta.digest_alg, t ? &t->digest : &db->global, out);
}

int imdb_view_token(const imdb_db *db, uint8_t out[32], imdb_err *e)
{
    imdb_sha256_ctx c;
    uint8_t b[16];
    imdb_sha256_init(&c);
    imdb_sha256_update(&c, "IMDBVIEW3", 9); /* 2: each table's created and dropped commits too (1f); 3: the views (P2 S7) */
    imdb_sha256_update(&c, db->db_id, 16);
    imdb_le64(b, db->seq);
    imdb_sha256_update(&c, b, 8);
    imdb_sha256_update(&c, db->head, 32);
    imdb_le32(b, db->nt);
    imdb_sha256_update(&c, b, 4);
    imdb_buf sb;
    imdb_buf_init(&sb);
    int rc = IMDB_OK;
    for (uint32_t i = 0; i < db->nt && !rc; i++) {
        const imdb_table *t = db->t[i];
        sb.len = 0;
        imdb_schema_encode(&t->s, &sb);
        if ((rc = imdb_buf_check(&sb, e))) break;
        imdb_le32(b, t->s.id);
        imdb_le32(b + 4, (uint32_t)sb.len);
        imdb_sha256_update(&c, b, 8);
        imdb_sha256_update(&c, sb.p, sb.len);
        imdb_le64(b, t->horizon);
        imdb_le64(b + 8, t->live);
        imdb_sha256_update(&c, b, 16);
        imdb_le64(b, t->created_at);
        imdb_le64(b + 8, t->dropped_at);
        imdb_sha256_update(&c, b, 16);
        uint8_t lanes[IMDB_LTHASH_BYTES];
        imdb_lthash_to_bytes(&t->digest, lanes);
        imdb_sha256_update(&c, lanes, sizeof lanes);
    }
    imdb_le32(b, db->nviews); /* P2 S7: each view by id: its name and commits, a live one's definition's SHA-256 */
    imdb_sha256_update(&c, b, 4);
    for (uint32_t i = 0; i < db->nviews && !rc; i++) {
        const imdb_view *v = &db->views[i];
        uint32_t nl = (uint32_t)strlen(v->name);
        imdb_le32(b, v->id);
        imdb_le32(b + 4, nl);
        imdb_sha256_update(&c, b, 8);
        imdb_sha256_update(&c, v->name, nl);
        imdb_le64(b, v->created_at);
        imdb_le64(b + 8, v->dropped_at);
        imdb_sha256_update(&c, b, 16);
        if (v->dropped_at) continue;
        sb.len = 0;
        imdb_viewdef_encode(v->def, &sb);
        if ((rc = imdb_buf_check(&sb, e))) break;
        uint8_t h[32];
        imdb_sha256(sb.p, sb.len, h);
        imdb_sha256_update(&c, h, 32);
    }
    imdb_buf_free(&sb);
    if (!rc) imdb_sha256_final(&c, out);
    return rc;
}

typedef struct rc_part {
    imdb_lthash acc; /* first: parts are 32-byte aligned and 2 KiB apart */
    const imdb_table *t;
    uint64_t lo, hi, snap;
    uint8_t alg;
    int rc;      /* 3c-1: a commitment's image that could not be had (e): reported in part order */
    imdb_err e;
} rc_part;

static void rc_run(void *ctx, size_t w)
{
    rc_part *j = (rc_part *)ctx + w;
    imdb_lthash el;
    imdb_lthash_zero(&j->acc);
    for (uint64_t vid = imdb_v_next(j->t, j->lo); vid < j->hi; vid = imdb_v_next(j->t, vid + 1)) {
        const imdb_version *v = imdb_vh(j->t, vid);
        if (v->flags & IMDB_V_PURGED) continue;
        if (v->begin <= j->snap && j->snap < v->end) { /* stubs count: their commitment stays in the digest */
            const uint8_t *cm;
            if ((j->rc = imdb_v_commit(j->t, vid, &cm, &j->e))) return;
            imdb_lthash_element(j->alg, cm, &el);
            imdb_lthash_add(&j->acc, &el);
        }
    }
}

/* Recomputes a table's digest from the version store alone (the apply-side
 * check: it does not trust the incremental digest maintained from headers). */
int imdb_recompute_digest(imdb_db *db, imdb_table *t, uint64_t snap, imdb_lthash *out, imdb_err *e)
{
    size_t np = part_count(t->nver);
    rc_part *parts = imdb_alloc_aligned(np, sizeof *parts, e);
    if (!parts) return e->code;
    for (size_t w = 0; w < np; w++) {
        parts[w].t = t;
        parts[w].snap = snap;
        parts[w].alg = db->meta.digest_alg;
        parts[w].lo = t->nver * w / np;
        parts[w].hi = t->nver * (w + 1) / np;
    }
    imdb_par_for(np, rc_run, parts);
    for (size_t w = 0; w < np; w++)
        if (parts[w].rc) {
            *e = parts[w].e;
            int rc = parts[w].rc;
            imdb_free(parts);
            return rc;
        }
    imdb_lthash_zero(out);
    for (size_t w = 0; w < np; w++) imdb_lthash_add(out, &parts[w].acc);
    imdb_free(parts);
    return IMDB_OK;
}

typedef struct cs_part {
    imdb_lthash acc;
    const uint8_t *const *ptrs;
    size_t lo, hi;
    uint8_t alg;
} cs_part;

static void cs_run(void *ctx, size_t w)
{
    cs_part *j = (cs_part *)ctx + w;
    imdb_lthash el;
    imdb_lthash_zero(&j->acc);
    for (size_t i = j->lo; i < j->hi; i++) {
        imdb_lthash_element(j->alg, j->ptrs[i], &el);
        imdb_lthash_add(&j->acc, &el);
    }
}

/* out += sum of the elements of n commitments (parallel; order-independent). */
int imdb_lthash_sum_commits(uint8_t alg, const uint8_t *const *ptrs, size_t n, imdb_lthash *out, imdb_err *e)
{
    size_t np = part_count(n);
    cs_part *parts = imdb_alloc_aligned(np, sizeof *parts, e);
    if (!parts) return e->code;
    for (size_t w = 0; w < np; w++) {
        parts[w].ptrs = ptrs;
        parts[w].alg = alg;
        parts[w].lo = n * w / np;
        parts[w].hi = n * (w + 1) / np;
    }
    imdb_par_for(np, cs_run, parts);
    for (size_t w = 0; w < np; w++) imdb_lthash_add(out, &parts[w].acc);
    imdb_free(parts);
    return IMDB_OK;
}

/* Every table's version store, recomputed, must equal its incremental digest. */
static int check_state_body(imdb_db *db, imdb_err *e)
{
    imdb_lthash re, sum;
    imdb_lthash_zero(&sum);
    for (uint32_t i = 0; i < db->nt; i++) {
        if (imdb_recompute_digest(db, db->t[i], db->seq, &re, e)) return e->code;
        if (memcmp(&re, &db->t[i]->digest, sizeof re) != 0)
            return imdb_fail(e, IMDB_ERR_VERIFY, "state check: table %s version store disagrees with its digest",
                             db->t[i]->s.name);
        imdb_lthash_add(&sum, &re);
    }
    if (memcmp(&sum, &db->global, sizeof sum) != 0)
        return imdb_fail(e, IMDB_ERR_VERIFY, "state check: tables do not sum to the database digest");
    return IMDB_OK;
}

/* one operation (stage 3c-1): the segment cache trims when the outermost ends */
int imdb_check_state(imdb_db *db, imdb_err *e)
{
    imdb_op_enter(db);
    int rc = check_state_body(db, e);
    imdb_op_leave(db);
    return rc;
}

/* ---- commit index -------------------------------------------------------------- */
/* ci[i] describes commit ci_first + i. A snapshot open starts the index at the
 * snapshot's commit; the older entries are read from the log headers only if
 * something asks for them (AS OF TIMESTAMP, SHOW LOG). */

void imdb_ci_retire(imdb_db *db, uint64_t boundary)
{
    if (boundary < db->ci_first || !db->nci) return;
    uint64_t drop = boundary + 1 - db->ci_first;
    if (drop > db->nci) drop = db->nci; /* a replay's RETIRE installs before its own commit joins */
    memmove(db->ci, db->ci + drop, (size_t)(db->nci - drop) * sizeof *db->ci);
    db->nci -= drop;
    db->ci_first += drop;
    if (db->capci > 4 * db->nci + 1024) { /* the memory back: commits at or below the boundary are not answered */
        uint64_t ncap = 2 * db->nci + 256;
        imdb_err e2 = {0};
        imdb_commit_info *n = imdb_realloc_array(db->ci, db->nci, ncap, sizeof *n, &e2);
        if (n) {
            db->ci = n;
            db->capci = ncap;
        } /* else it keeps its room, which is no error */
    }
}

int imdb_ci_push(imdb_db *db, uint64_t time_us, const uint8_t hash[32], const uint8_t digest[32], imdb_err *e)
{
    if (db->nci == db->capci) {
        uint64_t ncap = db->capci ? db->capci * 2 : 256;
        imdb_commit_info *n = imdb_realloc_array(db->ci, db->capci, ncap, sizeof *n, e);
        if (!n) return e->code;
        db->ci = n;
        db->capci = ncap;
    }
    if (db->nci == 0 && db->seq == 0) db->ci_first = 1;
    imdb_commit_info *c = &db->ci[db->nci++];
    c->time_us = time_us;
    memcpy(c->hash, hash, 32);
    memcpy(c->digest, digest, 32);
    return IMDB_OK;
}

typedef struct ci_load {
    imdb_commit_info *v;
    uint64_t n, want;
} ci_load;

/* Reads commits 1 .. ci_first-1 from the log and puts them in front. */
int imdb_ci_load_all(imdb_db *db, imdb_err *e)
{
    /* only the commits past the boundary (and this copy's floor) are kept: the others are retired, and imdb_ci_at
     * refuses them; the walk authenticates from the genesis, or past a cut from the floor's hash (FLOOR) */
    uint64_t base = db->boundary > db->log_floor ? db->boundary : db->log_floor;
    if (db->ci_first <= base + 1) return IMDB_OK;
    uint64_t want = db->ci_first - 1;
    imdb_commit_info *v = imdb_alloc_array(want - base + db->nci, sizeof *v, e);
    if (!v) return e->code;
    uint64_t got = db->log_floor; /* past a cut the walk begins at the floor's successor, chained from its hash */
    uint64_t last_time = 0;
    uint8_t prev[32];
    if (db->log_floor) memcpy(prev, db->floor_hash, 32);
    else imdb_genesis_hash(db->db_id, prev);
    int rc = IMDB_OK;
    /* The older headers are authenticated by the hash chain alone: c.hash is
     * recomputed from each header's bytes, each header names its predecessor, and
     * the walk ends at the snapshot commit, whose signature snapshot open checked
     * (ci[0]). Forging any older timestamp would need a SHA-256 second preimage,
     * so verifying every old signature here again would add ~50 us per commit to
     * the first AS OF TIMESTAMP and nothing else. */
    for (size_t si = 0; si < db->nsegs && got <= want && !rc; si++) {
        if (db->segs[si] > db->ci_first) break;
        if (si + 1 < db->nsegs && db->segs[si + 1] - 1 <= db->log_floor) continue; /* below the floor, not yet cut */
        imdb_logseg seg;
        if ((rc = imdb_logseg_load(db->logdirfd, db->segs[si], &seg, e))) break;
        const uint8_t *buf = seg.buf;
        for (size_t off = 0; got <= want;) {
            size_t flen = 0;
            imdb_err e2 = {0};
            if (imdb_logseg_scan(&seg, off, &flen, &e2) != IMDB_SCAN_FRAME) break;
            imdb_commit_rec c;
            if ((rc = imdb_frame_decode_body(buf + off + IMDB_FRAME_HDR, flen - IMDB_FRAME_HDR, &c, e))) break;
            if (c.seq != got + 1)
                rc = imdb_fail(e, IMDB_ERR_CORRUPT, "commit index: commit %llu out of sequence", (unsigned long long)c.seq);
            else if (memcmp(c.prev, prev, 32) != 0)
                rc = imdb_fail(e, IMDB_ERR_AUTH, "commit index: commit %llu is not part of the authenticated history "
                               "(hash chain broken)", (unsigned long long)c.seq);
            else if (c.time_us <= last_time)
                rc = imdb_fail(e, IMDB_ERR_CORRUPT, "commit index: commit %llu: time not increasing", (unsigned long long)c.seq);
            else if (got == want && (!db->nci || memcmp(c.hash, db->ci[0].hash, 32) != 0))
                rc = imdb_fail(e, IMDB_ERR_AUTH, "commit index: the log's history does not reach the signed snapshot commit");
            else {
                if (got >= base && got < want) {
                    v[got - base].time_us = c.time_us;
                    memcpy(v[got - base].hash, c.hash, 32);
                    memcpy(v[got - base].digest, c.digest, 32);
                }
                memcpy(prev, c.hash, 32);
                last_time = c.time_us;
                got++;
            }
            imdb_commit_free(&c);
            if (rc) break;
            off += flen;
        }
        imdb_logseg_free(&seg);
    }
    if (!rc && got != want + 1) rc = imdb_fail(e, IMDB_ERR_CORRUPT, "commit index: the log lacks commits through %llu",
                                            (unsigned long long)db->ci_first);
    if (rc) {
        imdb_free(v);
        return rc;
    }
    if (db->nci) memcpy(v + (want - base), db->ci, db->nci * sizeof *v);
    imdb_free(db->ci);
    db->ci = v;
    db->nci += want - base;
    db->capci = db->nci;
    db->ci_first = base + 1;
    return IMDB_OK;
}

int imdb_log_commit_header(imdb_db *db, uint64_t seq, imdb_buf *hdr, uint8_t sig[IMDB_SIG_LEN], imdb_err *e)
{
    size_t si = imdb_logseg_find(db->segs, db->nsegs, seq);
    if (si == db->nsegs) return imdb_fail(e, IMDB_ERR_NOTFOUND, "commit %llu is in no log segment", (unsigned long long)seq);
    imdb_logseg seg;
    int rc = imdb_logseg_load(db->logdirfd, db->segs[si], &seg, e);
    if (rc) return rc;
    bool found = false;
    for (size_t off = 0; !found && !rc;) {
        size_t flen = 0;
        imdb_err e2 = {0};
        if (imdb_logseg_scan(&seg, off, &flen, &e2) != IMDB_SCAN_FRAME) break;
        const uint8_t *frame = seg.buf + off;
        if (imdb_frame_seq(frame) == seq) {
            imdb_commit_rec c;
            if (!(rc = imdb_frame_decode_body(frame + IMDB_FRAME_HDR, flen - IMDB_FRAME_HDR, &c, e))) {
                const uint8_t *body = frame + IMDB_FRAME_HDR;
                hdr->len = 0;
                imdb_buf_put(hdr, body + imdb_body_desc_len(body), c.hlen);
                memcpy(sig, c.sig, IMDB_SIG_LEN);
                imdb_commit_free(&c);
                rc = imdb_buf_check(hdr, e);
            }
            found = true;
        }
        off += flen;
    }
    imdb_logseg_free(&seg);
    if (!rc && !found) rc = imdb_fail(e, IMDB_ERR_NOTFOUND, "commit %llu is not in its log segment", (unsigned long long)seq);
    return rc;
}

int imdb_log_cut(imdb_db *db, imdb_err *e)
{
    if (!db->log_floor || db->read_only) return IMDB_OK;
    /* a segment goes only below both the floor and the published snapshot: an open always replays the rest */
    uint64_t upto = db->log_floor < db->lake_seq ? db->log_floor : db->lake_seq;
    size_t n = 0;
    while (n + 1 < db->nsegs && db->segs[n + 1] - 1 <= upto) n++;
    if (!n) return IMDB_OK;
    size_t gone = 0;
    int rc = IMDB_OK;
    for (; gone < n; gone++) { /* oldest first: a crash leaves the log a contiguous suffix */
        char name[IMDB_LOGSEG_NAME + 1];
        imdb_logseg_name(db->segs[gone], name);
        if (imdb_io_unlinkat(db->logdirfd, name, 0) != 0 && errno != ENOENT) {
            rc = imdb_fail(e, IMDB_ERR_IO, "log segment %s: %s", name, strerror(errno));
            break;
        }
    }
    /* the list follows the disk, a cut stopped part way too: a redaction skips only what no file holds */
    memmove(db->segs, db->segs + gone, (db->nsegs - gone) * sizeof *db->segs);
    memmove(db->seg_time, db->seg_time + gone, (db->nsegs - gone) * sizeof *db->seg_time);
    db->nsegs -= gone;
    if (!rc && imdb_sync_dir(db->logdirfd, e)) rc = e->code;
    return rc;
}

static uint64_t seg_start_time(imdb_db *db, size_t i, uint64_t known);

/* Below the commit index (stage 3b: it keeps the commits past the memory floor, and a snapshot open's from its own):
 * the commits of the log segment holding seq, read from its frames into db->ci_old (one segment kept), each chained
 * to the one before, the chain tied to a commit already trusted: the index's own entry where the segment reaches it,
 * else the segment's last commit's signature under the key schedule. A promotion's commit is signed otherwise:
 * there, every commit is read up to the index (imdb_ci_load_all), as before. */
static int ci_old_load_body(imdb_db *db, uint64_t seq, imdb_err *e)
{
    if (seq < db->ci_old_first || seq - db->ci_old_first >= db->nci_old) {
        size_t si = imdb_logseg_find(db->segs, db->nsegs, seq);
        if (si == db->nsegs) return imdb_fail(e, IMDB_ERR_NOTFOUND, "commit %llu is in no log segment", (unsigned long long)seq);
        imdb_logseg seg;
        int rc = imdb_logseg_load(db->logdirfd, db->segs[si], &seg, e);
        if (rc) return rc;
        uint64_t first = db->segs[si], n = 0, cap = 0, last_time = 0, last_seq = 0;
        imdb_commit_info *v = NULL;
        uint8_t prev[32], last_sig[IMDB_SIG_LEN];
        uint32_t last_hlen = 0;
        bool tied = false, promote = false;
        for (size_t off = 0; !rc && !tied;) {
            size_t flen = 0;
            imdb_err e2 = {0};
            if (imdb_logseg_scan(&seg, off, &flen, &e2) != IMDB_SCAN_FRAME) break;
            imdb_commit_rec c;
            if ((rc = imdb_frame_decode_body(seg.buf + off + IMDB_FRAME_HDR, flen - IMDB_FRAME_HDR, &c, e))) break;
            if (c.seq != first + n)
                rc = imdb_fail(e, IMDB_ERR_CORRUPT, "commit index: commit %llu out of sequence", (unsigned long long)c.seq);
            else if (n && memcmp(c.prev, prev, 32) != 0)
                rc = imdb_fail(e, IMDB_ERR_AUTH, "commit index: commit %llu is not part of the authenticated history "
                               "(hash chain broken)", (unsigned long long)c.seq);
            else if (c.time_us <= last_time)
                rc = imdb_fail(e, IMDB_ERR_CORRUPT, "commit index: commit %llu: time not increasing", (unsigned long long)c.seq);
            else if (c.seq >= db->ci_first) { /* the index has it: the chain is tied to the trusted history here */
                if (c.seq - db->ci_first >= db->nci || memcmp(c.hash, db->ci[c.seq - db->ci_first].hash, 32) != 0)
                    rc = imdb_fail(e, IMDB_ERR_AUTH, "commit index: commit %llu is not part of the authenticated history",
                                   (unsigned long long)c.seq);
                tied = true;
            } else {
                if (n == cap) {
                    uint64_t nc = cap ? cap * 2 : 256;
                    imdb_commit_info *nv = imdb_realloc_array(v, cap, nc, sizeof *nv, e);
                    if (!nv) rc = e->code;
                    else v = nv, cap = nc;
                }
                if (!rc) {
                    v[n].time_us = c.time_us;
                    memcpy(v[n].hash, c.hash, 32);
                    memcpy(v[n].digest, c.digest, 32);
                    memcpy(prev, c.hash, 32);
                    last_time = c.time_us;
                    last_seq = c.seq;
                    last_hlen = c.hlen;
                    memcpy(last_sig, c.sig, IMDB_SIG_LEN);
                    promote = c.promote;
                    n++;
                }
            }
            imdb_commit_free(&c);
            off += flen;
        }
        imdb_logseg_free(&seg);
        if (!rc && seq >= first + n)
            rc = imdb_fail(e, IMDB_ERR_NOTFOUND, "commit %llu is not in its log segment", (unsigned long long)seq);
        if (!rc && !tied && promote) { /* signed by the root and the new key: the whole chain instead */
            imdb_free(v);
            return imdb_ci_load_all(db, e);
        }
        if (!rc && !tied && !imdb_commit_sig_valid(imdb_writer_key_at(db, last_seq), last_seq, last_hlen, prev, last_sig))
            rc = imdb_fail(e, IMDB_ERR_AUTH, "commit index: commit %llu: signature invalid (under the writer key of epoch %u)",
                           (unsigned long long)last_seq, imdb_writer_epoch_at(db, last_seq));
        if (rc) {
            imdb_free(v);
            return rc;
        }
        imdb_free(db->ci_old);
        db->ci_old = v;
        db->ci_old_first = first;
        db->nci_old = n;
    }
    return IMDB_OK;
}

/* The one segment's commits kept below the index are a cache, like a segment's image, and its read is bounded by the
 * log segment, not by the statement that needed one commit: exempt from a read statement's ceiling (P0 R2, util.h) */
static int ci_old_load(imdb_db *db, uint64_t seq, imdb_err *e)
{
    imdb_heap_exempt_begin();
    int rc = ci_old_load_body(db, seq, e);
    imdb_heap_exempt_end();
    return rc;
}

const imdb_commit_info *imdb_ci_at(imdb_db *db, uint64_t seq, imdb_err *e)
{
    if (seq == 0 || seq > db->seq) {
        imdb_fail(e, IMDB_ERR_NOTFOUND, "no commit %llu", (unsigned long long)seq);
        return NULL;
    }
    if (seq <= db->boundary) { /* the boundary's RETIRE dropped what it alone could answer */
        imdb_fail(e, IMDB_ERR_HISTORY, "commit %llu is retired (the boundary is commit %llu)", (unsigned long long)seq,
                  (unsigned long long)db->boundary);
        return NULL;
    }
    if (seq >= db->ci_first) return &db->ci[seq - db->ci_first];
    if (ci_old_load(db, seq, e)) return NULL;
    if (seq >= db->ci_first) return &db->ci[seq - db->ci_first]; /* a promotion's fallback: the whole index */
    return &db->ci_old[seq - db->ci_old_first];
}

int imdb_seq_at_time(imdb_db *db, uint64_t time_us, uint64_t *seq, imdb_err *e)
{
    if (db->nci && time_us >= db->ci[0].time_us) {
        uint64_t lo = 0, hi = db->nci; /* commits in the index with time <= time_us */
        while (lo < hi) {
            uint64_t mid = lo + (hi - lo) / 2;
            if (db->ci[mid].time_us <= time_us) lo = mid + 1;
            else hi = mid;
        }
        *seq = db->ci_first - 1 + lo;
        return IMDB_OK;
    }
    /* before the index: the log segment whose first commit is the last at or before the time (the starts' times,
     * which expiry reads too), then that segment's own; a time before every segment kept names the commit before
     * them, the boundary or the floor, which every horizon refuses (sql_exec.c checks the history next) */
    uint64_t base = db->boundary > db->log_floor ? db->boundary : db->log_floor;
    *seq = db->ci_first > base + 1 ? base : (db->ci_first > 1 ? db->ci_first - 1 : 0);
    if (db->ci_first <= base + 1 || !db->nsegs || !db->seg_time) return IMDB_OK;
    size_t k = imdb_logseg_find(db->segs, db->nsegs, db->ci_first - 1), lo = 0, hi = k + 1;
    if (k == db->nsegs) return IMDB_OK;
    while (lo < hi) { /* the segments up to k starting at or before the time */
        size_t mid = lo + (hi - lo) / 2;
        uint64_t t = seg_start_time(db, mid, db->seq);
        if (t && t != UINT64_MAX && t <= time_us) lo = mid + 1;
        else hi = mid;
    }
    if (!lo) return IMDB_OK;
    if (ci_old_load(db, db->segs[lo - 1], e)) return e->code;
    if (db->ci_first <= base + 1) /* a promotion's fallback loaded the whole index */
        return imdb_seq_at_time(db, time_us, seq, e);
    uint64_t a = 0, b = db->nci_old;
    if (db->ci_old_first != db->segs[lo - 1]) return imdb_fail(e, IMDB_ERR_STATE, "commit index: the wrong segment read");
    while (a < b) {
        uint64_t mid = a + (b - a) / 2;
        if (db->ci_old[mid].time_us <= time_us) a = mid + 1;
        else b = mid;
    }
    *seq = a ? db->ci_old_first - 1 + a : db->ci_old_first - 1;
    return IMDB_OK;
}

uint64_t imdb_read_snapshot(const imdb_db *db) { return db->in_txn ? db->seq + 1 : db->seq; }

int imdb_check_history(const imdb_db *db, const imdb_table *t, uint64_t snap, imdb_err *e)
{
    if (db->failed || db->pending_auth || db->lake_unverified)
        return imdb_fail(e, IMDB_ERR_STATE, "database state is not ready for reads; recover or resume replica apply");
    if (snap > db->seq + (db->in_txn ? 1 : 0))
        return imdb_fail(e, IMDB_ERR_INVALID, "AS OF %llu is in the future (latest commit is %llu)",
                         (unsigned long long)snap, (unsigned long long)db->seq);
    if (t && snap < t->horizon)
        return imdb_fail(e, IMDB_ERR_HISTORY,
                         "history of %s before commit %llu was purged; AS OF %llu cannot be answered exactly",
                         t->s.name, (unsigned long long)t->horizon, (unsigned long long)snap);
    return IMDB_OK;
}

/* the row of key visible at (snap, pend) among the lake's (stage 3b), or IMDB_NONE; a row is never the reader's
 * pending insert (the memtable holds those), but may be a version it ended itself (end == pend) */
static int lake_lookup_pk(const imdb_table *t, const imdb_value *kv, uint64_t snap, uint64_t pend, uint64_t *vid, imdb_err *e)
{
    *vid = IMDB_NONE;
    for (uint32_t k = 0; k < t->nseg; k++) {
        imdb_segment *g = t->seg[k];
        bool out = false;
        for (int c = 0; c < t->s.npk && !out; c++) { /* each key column's zone map (flag-0 rows), from the descriptor */
            imdb_segzone zt; /* F1: by the version that built the segment (a key column is in every version) */
            const imdb_segzone *z = imdb_seg_zone(t, g, (uint32_t)t->s.key[c], &zt);
            const imdb_column *kc = &t->s.cols[t->s.key[c]];
            /* the columns whose zone map bounds values (codec.h imdb_col_i64: lake.c's is_int_col too) */
            out = imdb_col_i64(kc) &&
                  (!z->has || kv[c].i < z->min || kv[c].i > z->max); /* kv in the columns' forms (imdb_lookup_pk_at) */
        }
        if (out) continue; /* no image read */
        const imdb_segimg *gi = imdb_seg_pin(t, g, e);
        if (!gi) return e->code;
        for (uint32_t r = 0; r < g->nrows; r++) {
            if (gi->flags[r] || gi->begin[r] > snap || gi->end[r] <= snap || (pend && gi->end[r] == pend)) continue;
            bool same = true;
            for (int c = 0; c < t->s.npk && same; c++) {
                imdb_value v;
                imdb_seg_get(&t->s, gi, r, t->s.key[c], &v);
                same = imdb_value_cmp(&v, &kv[c]) == 0;
            }
            if (same) {
                *vid = gi->vid[r];
                return IMDB_OK;
            }
        }
    }
    return IMDB_OK;
}

int imdb_lookup_pk_at(imdb_db *db, imdb_table *t, const imdb_value *kv, uint64_t snap, uint64_t pend, uint64_t *vid,
                      imdb_err *e)
{
    *vid = IMDB_NONE;
    if (!t->s.npk) { /* format 2, slice 2: a keyless table has no key to look up; every caller guards (keyless-design 2) */
#ifdef IMDB_STORE_CHECKS
        fprintf(stderr, "imagedb: imdb_lookup_pk_at on keyless table %s\n", t->s.name);
        abort();
#endif
        return imdb_fail(e, IMDB_ERR_STATE, "table %s has no PRIMARY KEY to look a row up by", t->s.name);
    }
    imdb_pkey k;
    for (int c = 0; c < t->s.npk; c++) { /* a key's columns are NOT NULL: another value names no row */
        const imdb_column *col = &t->s.cols[t->s.key[c]];
        if (kv[c].null || kv[c].type != col->type || (col->type == IMDB_T_DECIMAL && kv[c].scale != col->scale) ||
            (col->type == IMDB_T_ENUM && kv[c].eid != col->eid)) /* F3g: another type's value names no row */
            return IMDB_OK;
        k.kv[c] = kv[c];
        if (col->type == IMDB_T_DECIMAL) { /* F3e: in the column's form, so every search below reads one; a value past its
                                            * precision names no row */
            __int128 x = imdb_dec_value(&kv[c]);
            if (x >= imdb_pow10_128(col->precision) || x <= -imdb_pow10_128(col->precision)) return IMDB_OK;
            imdb_dec_set(&k.kv[c], x, imdb_dec_wide(col->precision));
        }
    }
    if (imdb_pkey_make(&t->s, &k, e)) return e->code;
    uint64_t *head = imdb_hmap_get(&t->pk, &k.v);
    imdb_pkey_done(&k);
    for (uint64_t v = head ? *head : IMDB_NONE; v != IMDB_NONE; v = imdb_vh(t, v)->pk_prev)
        if (imdb_visible_at(imdb_vh(t, v), snap, pend)) {
            *vid = v;
            return IMDB_OK;
        }
    /* below the memory floor a key's chain holds only its versions ended past it: the lake has the rest */
    return snap < db->mem_floor ? lake_lookup_pk(t, k.kv, snap, pend, vid, e) : IMDB_OK; /* F3e: the column-form key */
}

/* D42 9b (decided 12-01, the DELETE half): a write placing a key whose version its snapshot holds, when no version of the
 * key is live now, met a commit after its snapshot that freed the key (another session's committed DELETE): 40001 at
 * REPEATABLE READ and SERIALIZABLE (only their snapshot can be older than the newest commit), never a skip and never
 * "duplicate" for a free key. imdb_lookup_pk_at returns one version at a read point, so the two rows of the key
 * PostgreSQL's insert there shows inside its transaction cannot be read. A key left live (an UPDATE, a DELETE then an
 * INSERT) keeps its answers: the UPDATE half waits for D42 #7. */
static int pk_freed(const imdb_table *t, imdb_err *e)
{
    return imdb_fail(e, IMDB_ERR_CONFLICT, "could not serialize access: a concurrent commit deleted the row of this primary "
                     "key in table %s; retry the transaction", t->s.name);
}

/* ON CONFLICT's (sql_exec.c write_row), after imdb_lookup_pk_at found vid at the writer's (snap, pend): a live held version
 * answers at once; else the newest state as the writer sees it, at db->seq, from the key map and the held versions alone:
 * a live version is never evicted or retired, and the floor never passes db->seq, so this lookup never reads the lake */
int imdb_pk_freed_check(imdb_db *db, imdb_table *t, const imdb_value *kv, uint64_t vid, uint64_t pend, imdb_err *e)
{
    if (imdb_v_held(t, vid) && imdb_vh(t, vid)->end == IMDB_LIVE) return IMDB_OK;
#ifdef IMDB_STORE_CHECKS
    if (db->seq < db->mem_floor) {
        fprintf(stderr, "imagedb: the newest commit %llu below the memory floor %llu\n", (unsigned long long)db->seq,
                (unsigned long long)db->mem_floor);
        abort();
    }
#endif
    uint64_t now;
    if (imdb_lookup_pk_at(db, t, kv, db->seq, pend, &now, e)) return e->code;
    return now == IMDB_NONE ? pk_freed(t, e) : IMDB_OK;
}


uint64_t imdb_lookup_pk(imdb_db *db, imdb_table *t, const imdb_value *key, uint64_t snap)
{
    imdb_err e = {0};
    uint64_t vid;
    if (imdb_lookup_pk_at(db, t, key, snap, 0, &vid, &e)) {
        db->failed = true; /* no error to return here: the handle stops rather than answer "none" for a read it lost */
        snprintf(db->warning, sizeof db->warning, "a key's lookup below the memory floor failed: %s", e.msg);
        return IMDB_NONE;
    }
    return vid;
}

/* ---- transactions ----------------------------------------------------------------- */

static int writable(imdb_db *db, imdb_err *e)
{
    if (db->failed) return imdb_fail(e, IMDB_ERR_STATE, "database is in a failed state; reopen it to recover");
    if (db->replica) return imdb_fail(e, IMDB_ERR_STATE, "replicas are read-only; writes arrive through apply");
    if (db->read_only) return imdb_fail(e, IMDB_ERR_STATE, "database opened read-only");
    if (!db->can_sign) return imdb_fail(e, IMDB_ERR_STATE, "no signing.key: this copy cannot sign commits");
    return IMDB_OK;
}

int imdb_begin(imdb_db *db, imdb_err *e)
{
    if (writable(db, e)) return e->code;
    if (db->in_txn) return imdb_fail(e, IMDB_ERR_STATE, "transaction already open");
    db->in_txn = true;
    db->begin_seq = db->seq; /* E3 */
    db->ntxseq = 0; /* F2a-2 */
    db->ntx = 0;
    db->tx_bytes = 0;
    db->nundo = 0;
    return IMDB_OK;
}

static int undo_push(imdb_db *db, const imdb_undo *u, imdb_err *e)
{
    if (db->nundo == db->capundo) {
        size_t ncap = db->capundo ? db->capundo * 2 : 64;
        imdb_undo *n = imdb_realloc_array(db->undo, db->capundo, ncap, sizeof *n, e);
        if (!n) return e->code;
        db->undo = n;
        db->capundo = ncap;
    }
    db->undo[db->nundo++] = *u;
    return IMDB_OK;
}

static imdb_op *tx_push(imdb_db *db, imdb_err *e)
{
    if (db->ro_stmt) { /* N2a slice 3a: the backstop behind a read-only statement's gates (sql_exec.c): none may reach here */
        imdb_fail(e, IMDB_ERR_READ_ONLY, "cannot write in a read-only transaction");
        return NULL;
    }
    if (db->ntx >= db->lim_txn_ops) {
        imdb_fail(e, IMDB_ERR_LIMIT, "transaction exceeds %u operations", db->lim_txn_ops);
        return NULL;
    }
    if (db->ntx == db->captx) {
        uint32_t ncap = db->captx ? db->captx * 2 : 64;
        imdb_op *n = imdb_realloc_array(db->tx, db->captx, ncap, sizeof *n, e);
        if (!n) return NULL;
        db->tx = n;
        uint64_t *o = imdb_realloc_array(db->tx_row_off, db->captx, ncap, sizeof *o, e);
        if (!o) return NULL;
        db->tx_row_off = o;
        db->captx = ncap;
    }
    imdb_op *op = &db->tx[db->ntx];
    memset(op, 0, sizeof *op);
    db->tx_row_off[db->ntx] = 0;
    db->ntx++;
    return op;
}

imdb_op *imdb_tx_push(imdb_db *db, imdb_err *e) { return tx_push(db, e); }

/* Row bytes the pending commit may still take. The bound keeps every admitted commit
 * inside one frame: an UPDATE, the largest op, adds 85 header and 21 payload bytes. */
_Static_assert(IMDB_FORMAT == 2 && IMDB_LOG_VERSION == 3 && IMDB_TSEG_VERSION == 1 && IMDB_OP_FORMAT1_LAST == 37 &&
                   IMDB_OP_FORMAT2_LAST == 40 && IMDB_MANIFEST_VERSION == 21 && IMDB_DIGEST_ALG_LTHASH16_TREE == 2,
               "format 1's and 2's versions (docs/format-1.md, docs/format-2-step.md): a change to one is a format step");
_Static_assert((uint64_t)IMDB_MAX_TXN_BYTES + (uint64_t)IMDB_MAX_OPS_PER_COMMIT * (85 + 21) + (1u << 20) <=
                   IMDB_MAX_FRAME,
               "a transaction at its limits must fit one log frame");

static int tx_bytes_check(const imdb_db *db, size_t len, imdb_err *e)
{
    if (len > db->lim_txn_bytes - db->tx_bytes)
        return imdb_fail(e, IMDB_ERR_LIMIT, "transaction exceeds %llu bytes of row data",
                         (unsigned long long)db->lim_txn_bytes);
    return IMDB_OK;
}

static void tx_op_free(imdb_op *o)
{
    imdb_free(o->schema);
    imdb_free(o->erase);
    imdb_free(o->rewrites);
    imdb_free(o->rerase); /* L stage 2: ERASE ROLE's entries */
    o->rerase = NULL;
    o->n_rerase = 0;
    imdb_free(o->iname);
    imdb_free(o->aname); /* F1: op 22's new name */
    imdb_free(o->defs);  /* F2a: COLUMN_DEFAULTS' */
    imdb_free(o->chk);   /* F2b-1: TABLE_CHECKS' or ADD CHECK's */
    o->chk = NULL;
    o->nchk = 0;
    imdb_free(o->fk);    /* F2b-2: TABLE_FKS' or ADD FK's */
    o->fk = NULL;
    o->nfk = 0;
    imdb_free(o->sdef);  /* F2a-2: CREATE_SEQUENCE's */
    o->sdef = NULL;
    imdb_enumdef_free(o->edef); /* F3g: CREATE_ENUM's and ENUM_ADD's */
    if (o->ro) { /* L: a role op's fields, its carrier (its entries wiped) and records */
        imdb_role_free(o->ro->rnew);
        imdb_free(o->ro->grants);
        imdb_free(o->ro);
        o->ro = NULL;
    }
    o->edef = NULL;
    o->defs = NULL;
    imdb_viewdef_free(o->vdef);
    o->schema = NULL;
    o->erase = NULL;
    o->rewrites = NULL;
    o->iname = NULL;
    o->aname = NULL;
    o->vdef = NULL;
}

static int index_build(imdb_table *t, imdb_index *ix, imdb_err *e);
static imdb_index_def op_def(const imdb_op *o);

static void undo_one(imdb_db *db, const imdb_undo *u)
{
    switch (u->kind) {
    case UNDO_INSERT: {
        imdb_table *t = db->t[u->table];
        if (u->vid + 1 != t->nver) break; /* LIFO invariant */
        imdb_version *v = imdb_vh(t, u->vid);
        if (t->fkm) { /* F2b-2: out of the FK maps, its bytes still there */
            imdb_value fv[IMDB_MAX_COLS];
            imdb_err e2 = {0};
            if (v->row_len && !(v->flags & (IMDB_V_STUB | IMDB_V_SEG)) &&
                imdb_row_decode(&t->s, t->arena.p + v->row_off, v->row_len, fv, &e2) == IMDB_OK)
                imdb_fk_index_remove(db, t, u->vid, fv);
            else
                imdb_fk_free(t);
        }
        if (!(v->flags & IMDB_V_STUB)) unindex_newest(t, u->vid, u);
        imdb_wipe(t->arena.p + u->arena_len, t->arena.len - u->arena_len);
        t->arena.len = u->arena_len;
        imdb_ver_pop(t);
        t->live--;
        break;
    }
    case UNDO_END: {
        imdb_table *t = db->t[u->table];
        imdb_vh(t, u->vid)->end = IMDB_LIVE;
        imdb_seg_set_end(t, imdb_vh(t, u->vid), IMDB_LIVE);
        t->live++;
        break;
    }
    case UNDO_CREATE:
        if (u->table + 1 == db->nt) {
            imdb_table_free(db->t[u->table]);
            db->nt--;
        }
        break;
    case UNDO_INDEX: { /* this transaction's CREATE INDEX: the definition goes again */
        uint32_t pos = 0;
        if (imdb_index_find(db, db->tx[u->vid].iname, &pos) == db->t[u->table]) imdb_index_remove(db->t[u->table], pos);
        break;
    }
    case UNDO_SEQ_CREATE: /* F2a-2: this transaction's CREATE SEQUENCE (the newest) */
        if (u->table + 1 == db->nseqs) {
            db->nseqs--;
            for (uint32_t k = 0; k < db->ntxseq; k++) /* the transaction's nextval of it goes too (the advisor, 16:4x: a
                                                       * ROLLBACK TO SAVEPOINT before the CREATE) */
                if (db->txseq[k] == u->table) {
                    memmove(&db->txseq[k], &db->txseq[k + 1], (db->ntxseq - k - 1) * sizeof *db->txseq);
                    db->ntxseq--;
                    break;
                }
        }
        break;
    case UNDO_SEQ_SET: /* its setval: the state before it */
        if (u->table < db->nseqs) {
            db->seqs[u->table].last = (int64_t)u->vid;
            db->seqs[u->table].base = (int64_t)u->prev_head;
            db->seqs[u->table].called = u->subj_created;
        }
        break;
    case UNDO_UNINDEX: { /* its DROP INDEX: the definition comes back (it was there: there is room) */
        imdb_err e2 = {0};
        imdb_table *ut = db->t[u->table];
        uint32_t at = 0;
        imdb_index_def d = op_def(&db->tx[u->vid]);
        if (imdb_index_add(ut, &d, &e2) == IMDB_OK && imdb_index_find(db, d.name, &at) == ut &&
            (index_build(ut, &ut->idx[at], &e2) != IMDB_OK || imdb_index_unique_build(ut, &ut->idx[at], &e2) != IMDB_OK))
            db->failed = true; /* the definition is back but not its structures: reopen */
        break;
    }
    }
}

imdb_savepoint imdb_savepoint_take(const imdb_db *db)
{
    imdb_savepoint sp = {db->ntx, db->nundo};
    return sp;
}

void imdb_savepoint_restore(imdb_db *db, imdb_savepoint sp)
{
    while (db->nundo > sp.nundo) undo_one(db, &db->undo[--db->nundo]);
    while (db->ntx > sp.ntx) {
        imdb_op *o = &db->tx[--db->ntx];
        if (o->code == IMDB_OP_INSERT || o->code == IMDB_OP_UPDATE) db->tx_bytes -= o->row_len;
        tx_op_free(o);
    }
}

void imdb_rollback(imdb_db *db)
{
    imdb_savepoint sp = {0, 0};
    imdb_savepoint_restore(db, sp);
    db->in_txn = false;
    for (uint32_t k = 0; k < db->ntxseq && !db->seq_past; k++) /* s117 part B: its draws lost their commit (a parked */
        db->seq_past = db->txseq[k] < db->nseqs && imdb_seq_past(&db->seqs[db->txseq[k]]); /* block keeps them) */
    db->ntxseq = 0; /* F2a-2: what nextval handed out stays handed out (gaps) */
    db->tx_time = 0;
}

static int create_table_ops(imdb_db *db, imdb_schema *s, uint64_t retention_us, imdb_err *e);

int imdb_create_table(imdb_db *db, imdb_schema *s, imdb_err *e)
{
    /* f2keys K1 (format 2): the key named as PostgreSQL names it, a choice past the default its op 40 (the SQL layer names its
     * own, past its CHECKs and UNIQUEs too; a caller of _ex, _defs, _checks or _fks names its own, imdb_create_table_key_name) */
    char kn[IMDB_MAX_IDENT + 1];
    bool name = db->log_format >= 2 && s->npk && db->in_txn;
    if (name) imdb_key_choose_name(db, s->name, NULL, 0, kn);
    int rc = create_table_ops(db, s, IMDB_RETAIN_DEFAULT_US, e);
    return rc || !name ? rc : imdb_create_table_key_name(db, s->id, kn, e);
}

/* D42 9c: a keyed CREATE of a format-2 copy names its key (op 40: f2keys' Q2, one encoding, the default too), which _ex
 * pushes none of and cannot (the table is made by its commit): refused here by name, before anything is pushed, where
 * the commit's encoder refused it as "buffer: invalid". The ways that name it: imdb_create_table (the default), or
 * imdb_create_table_defs then imdb_create_table_key_name. Defaulting the name here instead is a decision (D42 9c), not
 * taken; a keyless CREATE, and every CREATE of a format-1 copy, as before */
int imdb_create_table_ex(imdb_db *db, imdb_schema *s, uint64_t retention_us, imdb_err *e)
{
    if (db->log_format >= 2 && s->npk)
        return imdb_fail(e, IMDB_ERR_INVALID, "a keyed CREATE in format 2 names its key: imdb_create_table_key_name (after "
                                              "imdb_create_table_defs), or imdb_create_table");
    return create_table_ops(db, s, retention_us, e);
}

/* the CREATE's ops and its retention's (its key's name, op 40, the caller's: imdb_create_table, SQL's CREATE through
 * imdb_create_table_defs) */
static int create_table_ops(imdb_db *db, imdb_schema *s, uint64_t retention_us, imdb_err *e)
{
    if (!db->in_txn) return imdb_fail(e, IMDB_ERR_STATE, "no transaction");
    if (!imdb_retention_ok(retention_us))
        return imdb_fail(e, IMDB_ERR_INVALID, "RETENTION is a second to a century, or FOREVER");
    if (imdb_view_by_name(db, s->name)) /* P2 S7: one name space for the live tables, views (and F2a-2's sequences) */
        return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DUPLICATE_TABLE, "view %s exists already", s->name);
    if (imdb_seq_by_name(db, s->name)) return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DUPLICATE_TABLE, "sequence %s exists already", s->name);
    if (imdb_enum_by_name(db, s->name)) return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DUPLICATE_OBJECT, "type %s exists already", s->name); /* F3g */
    if (db->log_format >= 2 && (imdb_index_find(db, s->name, NULL) || imdb_key_named(db, s->name))) /* f2keys K1: an index's or a */
        return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DUPLICATE_TABLE, "relation \"%s\" already exists", s->name); /* key's */
    if (imdb_enum_cols_live(db, s, e)) return e->code;
    s->id = db->nt;
    if (imdb_table_new(db, s, e)) return e->code;
    imdb_undo u = {.kind = UNDO_CREATE, .table = s->id};
    imdb_op *op = tx_push(db, e);
    if (!op || undo_push(db, &u, e)) {
        if (op) db->ntx--;
        imdb_table_free(db->t[--db->nt]);
        return e->code;
    }
    op->code = IMDB_OP_CREATE_TABLE;
    op->table = s->id;
    op->schema = imdb_alloc(sizeof *op->schema, e);
    if (!op->schema) {
        db->nundo--;
        db->ntx--;
        imdb_table_free(db->t[--db->nt]);
        return e->code;
    }
    *op->schema = *s;
    /* its retention at once after it (log.h); tx_push may move db->tx, so op is not used again */
    imdb_op *ro = tx_push(db, e);
    if (!ro) {
        tx_op_free(&db->tx[db->ntx - 1]);
        db->ntx--;
        db->nundo--;
        imdb_table_free(db->t[--db->nt]);
        return e->code;
    }
    ro->code = IMDB_OP_SET_RETENTION;
    ro->table = s->id;
    ro->retention_us = retention_us;
    return IMDB_OK;
}

/* F2a: CREATE TABLE with column DEFAULTs: the CREATE and its retention, then op 23 with the defaults (their TEXT in
 * the op's own block), applied to the new table's first version at once (the undo of the CREATE takes them too) */
int imdb_create_table_defs(imdb_db *db, imdb_schema *s, uint64_t retention_us, const imdb_coldef *defs, uint16_t ndefs,
                           imdb_err *e)
{
    if (ndefs && !imdb_coldefs_ok(s, defs, ndefs))
        return imdb_fail(e, IMDB_ERR_INVALID, "a column's DEFAULT is not a value of its type");
    /* F3g: an ENUM DEFAULT a label of its type, the replay's op 23 rule (labels are only appended, so one now is one at
     * the commit); SQL looks a label up, the API hands an ordinal (one past the labels was signed, then refused by the
     * next open) */
    if (ndefs && (imdb_enum_cols_live(db, s, e) || imdb_coldefs_enum_ok(db, s, defs, ndefs, e))) return e->code;
    if (create_table_ops(db, s, retention_us, e) || !ndefs) return e->code;
    size_t text = 0;
    for (uint16_t k = 0; k < ndefs; k++) {
        if (defs[k].kind == IMDB_DEFK_VALUE && imdb_type_bytes(defs[k].v.type)) text += defs[k].v.len;
        if (defs[k].kind == IMDB_DEFK_GENERATED) text += defs[k].tlen; /* F2c: its text, the op's own too */
    }
    imdb_coldef *own = imdb_alloc((size_t)ndefs * sizeof *own + text + 1, e);
    imdb_op *op = own ? tx_push(db, e) : NULL;
    if (!op) { /* the CREATE and its retention stay pushed: the statement's failure rolls the whole back */
        imdb_free(own);
        return e->code;
    }
    uint8_t *tb = (uint8_t *)(own + ndefs);
    for (uint16_t k = 0; k < ndefs; k++) {
        own[k] = defs[k];
        if (own[k].kind == IMDB_DEFK_VALUE && imdb_type_bytes(own[k].v.type)) {
            if (own[k].v.len) memcpy(tb, own[k].v.s, own[k].v.len);
            own[k].v.s = tb;
            tb += own[k].v.len;
        }
        if (own[k].kind == IMDB_DEFK_GENERATED) {
            memcpy(tb, own[k].text, own[k].tlen);
            own[k].text = (const char *)tb;
            tb += own[k].tlen;
        }
    }
    op->code = IMDB_OP_COLUMN_DEFAULTS;
    op->table = s->id;
    op->defs = own;
    op->ndefs = ndefs;
    if (imdb_hist_create_defaults(&db->t[s->id]->hist, own, ndefs, e)) return e->code;
    return imdb_seq_own(db, s->id, own, ndefs, 0, e); /* F2a-2: an IDENTITY's sequence, made in this transaction */
}

/* F2b-1: op 28 after the CREATE (and its op 23), its list the op's own block, installed into version 1 at once (the
 * CREATE's undo takes the table and them) */
int imdb_create_table_checks(imdb_db *db, uint32_t table, const imdb_check *c, uint16_t n, imdb_err *e)
{
    if (!n) return IMDB_OK;
    if (!imdb_checks_ok(c, n)) return imdb_fail(e, IMDB_ERR_INVALID, "a CREATE's CHECKs: names unique, texts within %u bytes",
                                                 IMDB_MAX_CHECK_TEXT);
    if (!db->ntx || db->tx[db->ntx - 1].table != table ||
        (db->tx[db->ntx - 1].code != IMDB_OP_SET_RETENTION && db->tx[db->ntx - 1].code != IMDB_OP_COLUMN_DEFAULTS))
        return imdb_fail(e, IMDB_ERR_STATE, "a CREATE's CHECKs follow it at once");
    imdb_check *own = checks_dup(c, n, e);
    imdb_op *op = own ? tx_push(db, e) : NULL;
    if (!op) {
        imdb_free(own);
        return e->code;
    }
    op->code = IMDB_OP_TABLE_CHECKS;
    op->table = table;
    op->chk = own;
    op->nchk = n;
    return imdb_hist_create_checks(&db->t[table]->hist, own, n, e);
}

int imdb_create_table_fks(imdb_db *db, uint32_t table, const imdb_fk *f, uint16_t n, imdb_err *e)
{
    if (!n) return IMDB_OK;
    if (!imdb_fks_ok(f, n)) return imdb_fail(e, IMDB_ERR_INVALID, "a CREATE's FOREIGN KEYs: names unique, 1 to %u columns", IMDB_MAX_KEY_COLS);
    uint8_t last = db->ntx ? db->tx[db->ntx - 1].code : 0;
    if (!db->ntx || db->tx[db->ntx - 1].table != table ||
        (last != IMDB_OP_SET_RETENTION && last != IMDB_OP_COLUMN_DEFAULTS && last != IMDB_OP_TABLE_CHECKS))
        return imdb_fail(e, IMDB_ERR_STATE, "a CREATE's FOREIGN KEYs follow it at once");
    imdb_fk *own = imdb_alloc_array(n, sizeof *own, e);
    imdb_op *op = own ? tx_push(db, e) : NULL;
    if (!op) {
        imdb_free(own);
        return e->code;
    }
    memcpy(own, f, (size_t)n * sizeof *own);
    op->code = IMDB_OP_TABLE_FKS;
    op->table = table;
    op->fk = own;
    op->nfk = n;
    return imdb_hist_create_fks(&db->t[table]->hist, own, n, e);
}

/* format 2: a CREATE's key named (op 40), last after the CREATE's ops, its default name too (f2keys, the coordinator's Q2 decision:
 * one encoding, a keyed CREATE of a version-4 commit always carries it: log.c imdb_create_key_named); in a format-1 copy the
 * name is not kept (D40 #28: format 1 has no place for it) */
int imdb_create_table_key_name(imdb_db *db, uint32_t table, const char *name, imdb_err *e)
{
    imdb_table *t = table < db->nt ? db->t[table] : NULL;
    char dn[IMDB_MAX_IDENT + 1];
    if (!t || !t->s.npk || db->log_format < 2) return IMDB_OK;
    imdb_key_default_name(t->s.name, dn);
    if (!name || !name[0]) name = dn; /* f2keys (Q2): every keyed CREATE of format 2 names its key, the default too */
    uint8_t last = db->ntx ? db->tx[db->ntx - 1].code : 0;
    if (!db->ntx || db->tx[db->ntx - 1].table != table ||
        (last != IMDB_OP_SET_RETENTION && last != IMDB_OP_COLUMN_DEFAULTS && last != IMDB_OP_TABLE_CHECKS && last != IMDB_OP_TABLE_FKS))
        return imdb_fail(e, IMDB_ERR_STATE, "a CREATE's key name follows it at once");
    char *own = imdb_alloc(IMDB_MAX_IDENT + 1, e);
    imdb_op *op = own ? tx_push(db, e) : NULL;
    if (!op) {
        imdb_free(own);
        return e->code;
    }
    snprintf(own, IMDB_MAX_IDENT + 1, "%s", name);
    op->code = IMDB_OP_TABLE_KEY_NAME;
    op->table = table;
    op->aname = own;
    snprintf(t->hist.kname0, sizeof t->hist.kname0, "%s", name);
    return IMDB_OK;
}

int imdb_set_retention(imdb_db *db, imdb_table *t, uint64_t retention_us, imdb_err *e)
{
    if (!db->in_txn) return imdb_fail(e, IMDB_ERR_STATE, "no transaction");
    if (!imdb_retention_ok(retention_us))
        return imdb_fail(e, IMDB_ERR_INVALID, "RETENTION is a second to a century, or FOREVER");
    imdb_op *op = tx_push(db, e);
    if (!op) return e->code;
    op->code = IMDB_OP_SET_RETENTION;
    op->table = t->s.id;
    op->retention_us = retention_us; /* the table's from the commit (install), so a rollback has nothing to undo */
    return IMDB_OK;
}


/* ---- ALTER TABLE (F1, op 22) ------------------------------------------------------- */

static int live_col(const imdb_schema *s, const char *name)
{
    for (uint16_t c = 0; c < s->ncols; c++)
        if (strcmp(s->cols[c].name, name) == 0) return c;
    return -1;
}

/* F1 stage 4: SET TYPE's one rule, a widening: every stored value stays valid as the new type and reads the same. A
 * DECIMAL to more digits of its scale within its form (to 18, or 19 to 38: F3e, each form one encoding), F3a's integers to a wider one (SMALLINT, INTEGER,
 * INT64: eight bytes each, so the width is the column's check alone) */
static unsigned int_rank(uint8_t width) { return width == 16 ? 1 : width == 32 ? 2 : 3; }

static bool alter_widens(const imdb_column *from, const imdb_column *to)
{
    if (from->type == IMDB_T_INT64 && to->type == IMDB_T_INT64) return int_rank(to->precision) > int_rank(from->precision);
    if (from->type == IMDB_T_TEXT && to->type == IMDB_T_TEXT) /* F3c: a VARCHAR longer, or a TEXT (unbounded) */
        return from->vlen && (!to->vlen || to->vlen > from->vlen);
    return from->type == IMDB_T_DECIMAL && to->type == IMDB_T_DECIMAL && to->scale == from->scale &&
           to->precision > from->precision && to->precision <= IMDB_DEC_MAX_DIGITS &&
           imdb_dec_wide(to->precision) == imdb_dec_wide(from->precision); /* F3e: within one form (the rows' encodings differ) */
}

int imdb_sver_next(const imdb_schema_hist *h, const imdb_sver *cur, const imdb_op *o, imdb_sver *out, imdb_err *e)
{
    *out = *cur;
    out->atext = NULL;
    memset(&out->adef, 0, sizeof out->adef);
    out->aclock = 0; /* F2a: the ALTER's own, set by the prepare */
    out->ctext = NULL; /* F2b-1: the ALTER's own, set by the prepare and the install */
    out->clen = 0;
    out->cname[0] = 0;
    imdb_schema *s = &out->s;
    int c = -1; /* the column the position names: every kind but ADD and RENAME TO names one, live */
    if (o->akind != IMDB_ALTER_ADD_COLUMN && o->akind != IMDB_ALTER_RENAME_TABLE && o->akind != IMDB_ALTER_ADD_CHECK &&
        o->akind != IMDB_ALTER_DROP_CHECK && o->akind != IMDB_ALTER_ADD_FK && o->akind != IMDB_ALTER_DROP_FK &&
        o->akind != IMDB_ALTER_ADD_PRIMARY_KEY && o->akind != IMDB_ALTER_DROP_PRIMARY_KEY) { /* F2b-1, F2b-2, format 2: a
                                                                                          * constraint names no position */
        if (o->apos >= cur->npos || cur->at[o->apos] < 0) return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_COLUMN, "no such column");
        c = cur->at[o->apos];
    }
    imdb_column *col = c >= 0 ? &s->cols[c] : NULL;
    if (h && col && h->tcol[o->apos].gtext &&
        (o->akind == IMDB_ALTER_SET_DEFAULT || o->akind == IMDB_ALTER_DROP_DEFAULT || o->akind == IMDB_ALTER_SET_DEFAULT_CLOCK))
        return imdb_fail(e, IMDB_ERR_INVALID, "column %s is generated: it takes no DEFAULT", col->name); /* F2c */
    switch (o->akind) {
    case IMDB_ALTER_ADD_COLUMN:
        if (cur->npos >= IMDB_MAX_COLS) /* positions are consumed: a dropped column keeps its own */
            return imdb_fail(e, IMDB_ERR_LIMIT, "table %s has used %u column positions: rewrite it (CREATE TABLE ... AS "
                             "SELECT)", cur->s.name, IMDB_MAX_COLS);
        if (o->aclock && (!imdb_defk_fits(o->aclock, o->acol.type) || o->adef.null)) /* F2a: the clock's value at the ALTER */
            return imdb_fail(e, IMDB_ERR_INVALID, "column %s: that clock value is not of its type", o->acol.name);
        if (live_col(&cur->s, o->acol.name) >= 0)
            return imdb_fail_c(e, IMDB_ERR_CONSTRAINT, IMDB_COND_DUPLICATE_COLUMN, "column %s of table %s already exists", o->acol.name, cur->s.name);
        s->cols[s->ncols] = o->acol;
        out->pos[s->ncols] = cur->npos;
        out->at[cur->npos] = (int8_t)s->ncols;
        s->ncols++;
        out->npos++;
        return IMDB_OK;
    case IMDB_ALTER_RENAME_COLUMN:
        if (live_col(&cur->s, o->aname) >= 0)
            return imdb_fail_c(e, IMDB_ERR_CONSTRAINT, IMDB_COND_DUPLICATE_COLUMN, "column %s of table %s already exists", o->aname, cur->s.name);
        snprintf(col->name, sizeof col->name, "%s", o->aname);
        return IMDB_OK;
    case IMDB_ALTER_RENAME_TABLE:
        snprintf(s->name, sizeof s->name, "%s", o->aname);
        return IMDB_OK;
    case IMDB_ALTER_DROP_COLUMN:
        if (col->flags & IMDB_COL_PK)
            return imdb_fail(e, IMDB_ERR_INVALID, "column %s is in the primary key of table %s", col->name, s->name);
        if (h && imdb_fks_name_pos(h, o->apos)) /* F2b-2: RESTRICT, as a CHECK's */
            return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DEPENDENT_OBJECTS, "foreign key %s names column %s: drop it first, then drop the column",
                             imdb_fks_name_pos(h, o->apos), col->name);
        if (c == s->subject)
            return imdb_fail(e, IMDB_ERR_INVALID, "column %s is the SUBJECT of table %s: erasure finds a subject by it",
                             col->name, s->name);
        for (int k = c; k + 1 < s->ncols; k++) { /* the columns after it close up; each keeps its position */
            s->cols[k] = s->cols[k + 1];
            out->pos[k] = out->pos[k + 1];
            out->at[out->pos[k]] = (int8_t)k;
        }
        s->ncols--;
        memset(&s->cols[s->ncols], 0, sizeof s->cols[0]);
        out->pos[s->ncols] = 0;
        out->at[o->apos] = -1;
        for (uint8_t k = 0; k < s->npk; k++)
            if (s->key[k] > c) s->key[k]--;
        if (s->subject > c) s->subject--;
        return IMDB_OK;
    case IMDB_ALTER_SET_NOT_NULL:
    case IMDB_ALTER_DROP_NOT_NULL: {
        bool set = o->akind == IMDB_ALTER_SET_NOT_NULL;
        if (col->flags & (IMDB_COL_PK | IMDB_COL_SUBJECT)) /* never NULL (codec.h), so its rule never changes */
            return imdb_fail(e, IMDB_ERR_INVALID, "column %s of table %s is %s: never NULL", col->name, s->name,
                             (col->flags & IMDB_COL_PK) ? "in the primary key" : "the SUBJECT");
        if (set != ((col->flags & IMDB_COL_NULLABLE) != 0))
            return imdb_fail(e, IMDB_ERR_INVALID, set ? "column %s is NOT NULL already" : "column %s takes NULL already",
                             col->name);
        col->flags = (uint8_t)(set ? col->flags & ~IMDB_COL_NULLABLE : col->flags | IMDB_COL_NULLABLE);
        return IMDB_OK;
    }
    case IMDB_ALTER_SET_DEFAULT: {
        if (h && (h->tcol[o->apos].cclock == IMDB_DEFK_IDENTITY_ALWAYS || h->tcol[o->apos].cclock == IMDB_DEFK_IDENTITY))
            return imdb_fail(e, IMDB_ERR_INVALID, "column %s is an IDENTITY: its values are its sequence's", col->name);
        imdb_err e2 = {0};
        if (o->acol.type != col->type || o->acol.precision != col->precision || o->acol.scale != col->scale ||
            o->acol.vlen != col->vlen || o->acol.eid != col->eid || /* F3c; F3g */
            o->adef.null || imdb_value_check(col, &o->adef, &e2))
            return imdb_fail(e, IMDB_ERR_INVALID, "column %s: its DEFAULT is not a value of its type", col->name);
        return IMDB_OK; /* catalog state: the schema and its positions stay, so the version's hash does */
    }
    case IMDB_ALTER_DROP_DEFAULT:
        if (h && (h->tcol[o->apos].cclock == IMDB_DEFK_IDENTITY_ALWAYS || h->tcol[o->apos].cclock == IMDB_DEFK_IDENTITY))
            return imdb_fail(e, IMDB_ERR_INVALID, "column %s is an IDENTITY: its values are its sequence's", col->name);
        if (h && h->tcol[o->apos].wdef.null && !h->tcol[o->apos].wclock) /* F2a: a clock default is one to drop */
            return imdb_fail(e, IMDB_ERR_INVALID, "column %s has no DEFAULT", col->name);
        return IMDB_OK;
    case IMDB_ALTER_SET_DEFAULT_CLOCK: /* F2a: a clock its column's type takes */
        if (h && (h->tcol[o->apos].cclock == IMDB_DEFK_IDENTITY_ALWAYS || h->tcol[o->apos].cclock == IMDB_DEFK_IDENTITY))
            return imdb_fail(e, IMDB_ERR_INVALID, "column %s is an IDENTITY: its values are its sequence's", col->name);
        if (!imdb_defk_fits(o->aclock, col->type))
            return imdb_fail(e, IMDB_ERR_INVALID, "column %s: that clock value is not of its type", col->name);
        return IMDB_OK;
    case IMDB_ALTER_ADD_CHECK: /* F2b-1: catalog state (no schema hash covers it): a name no live CHECK holds, within the
                                * limits; its text binds against the table and every live row passes it (imdb_alter_check) */
        if (!o->chk || o->nchk != 1 || !imdb_checks_ok(o->chk, 1))
            return imdb_fail(e, IMDB_ERR_INVALID, "ADD CHECK: a name and a text of 1 to %u bytes", IMDB_MAX_CHECK_TEXT);
        if (h && (imdb_hist_check(h, o->chk[0].name) >= 0 || imdb_hist_fk(h, o->chk[0].name) >= 0)) /* F2b-2: one name space */
            return imdb_fail_c(e, IMDB_ERR_CONSTRAINT, IMDB_COND_DUPLICATE_OBJECT, "constraint %s for table %s already exists", o->chk[0].name, cur->s.name);
        if (h && h->nchk >= IMDB_MAX_CHECKS)
            return imdb_fail(e, IMDB_ERR_LIMIT, "a table has at most %u CHECK constraints", IMDB_MAX_CHECKS);
        if (h && o->chk[0].len > IMDB_MAX_CHECK_TEXT - h->chkbytes)
            return imdb_fail(e, IMDB_ERR_LIMIT, "a table's CHECKs of more than %u bytes together", IMDB_MAX_CHECK_TEXT);
        return IMDB_OK;
    case IMDB_ALTER_DROP_CHECK:
        if (!o->aname || (h && imdb_hist_check(h, o->aname) < 0))
            return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_OBJECT, "constraint %s of table %s does not exist", o->aname ? o->aname : "?", cur->s.name);
        return IMDB_OK;
    case IMDB_ALTER_ADD_FK: /* F2b-2: catalog state: a name no live constraint holds, within the limit, its columns live
                             * (the parent, its key and the types: imdb_alter_check's, with the catalog; every live row
                             * referencing a live parent key: replay's and the auditor's) */
        if (!o->fk || o->nfk != 1 || !imdb_fks_ok(o->fk, 1))
            return imdb_fail(e, IMDB_ERR_INVALID, "ADD FOREIGN KEY: a name, 1 to %u columns, an action", IMDB_MAX_KEY_COLS);
        if (h && (imdb_hist_check(h, o->fk->name) >= 0 || imdb_hist_fk(h, o->fk->name) >= 0))
            return imdb_fail_c(e, IMDB_ERR_CONSTRAINT, IMDB_COND_DUPLICATE_OBJECT, "constraint %s for table %s already exists", o->fk->name, cur->s.name);
        if (h && h->nfk >= IMDB_MAX_FKS)
            return imdb_fail(e, IMDB_ERR_LIMIT, "a table has at most %u FOREIGN KEY constraints", IMDB_MAX_FKS);
        for (uint8_t k = 0; k < o->fk->ncols; k++)
            if (o->fk->cols[k] >= cur->npos || cur->at[o->fk->cols[k]] < 0)
                return imdb_fail(e, IMDB_ERR_INVALID, "ADD FOREIGN KEY of a column table %s does not have", cur->s.name);
        return IMDB_OK;
    case IMDB_ALTER_DROP_FK:
        if (!o->aname || (h && imdb_hist_fk(h, o->aname) < 0))
            return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_OBJECT, "constraint %s of table %s does not exist", o->aname ? o->aname : "?", cur->s.name);
        return IMDB_OK;
    case IMDB_ALTER_ADD_PRIMARY_KEY: { /* format 2: a keyless table's key, its columns NOT NULL in the same version (PostgreSQL's;
                                       * every live row's values present and unique: imdb_alter_check's, with the rows) */
        if (cur->s.npk)
            return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_INVALID_TABLE_DEFINITION, "multiple primary keys for table \"%s\" are "
                               "not allowed", cur->s.name);
        if (!o->akn || o->akn > IMDB_MAX_KEY_COLS || !o->aname)
            return imdb_fail(e, IMDB_ERR_INVALID, "ADD PRIMARY KEY: 1 to %u columns and a name", IMDB_MAX_KEY_COLS);
        for (uint8_t k = 0; k < o->akn; k++) {
            if (o->akp[k] >= cur->npos || cur->at[o->akp[k]] < 0)
                return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_COLUMN, "ADD PRIMARY KEY of a column table %s does not "
                                   "have", cur->s.name);
            int kc = cur->at[o->akp[k]];
            s->cols[kc].flags = (uint8_t)((s->cols[kc].flags | IMDB_COL_PK) & ~IMDB_COL_NULLABLE);
            s->key[k] = (uint16_t)kc;
        }
        s->npk = o->akn;
        snprintf(out->cname, sizeof out->cname, "%s", o->aname);
        imdb_err e2 = {0};
        if (imdb_schema_check(s, 2, &e2)) return imdb_fail_from(e, &e2, "ADD PRIMARY KEY: %s", e2.msg);
        return IMDB_OK;
    }
    case IMDB_ALTER_DROP_PRIMARY_KEY: /* format 2: the table keyless after, its columns NOT NULL still (PostgreSQL's) */
        if (!cur->s.npk) return imdb_fail(e, IMDB_ERR_INVALID, "table %s has no PRIMARY KEY", cur->s.name);
        for (int k = 0; k < s->npk; k++) s->cols[s->key[k]].flags &= (uint8_t)~IMDB_COL_PK;
        memset(s->key, 0, sizeof s->key);
        s->npk = 0;
        return IMDB_OK;
    case IMDB_ALTER_SET_TYPE:
        if (col->type == IMDB_T_DECIMAL && o->acol.type == IMDB_T_DECIMAL && o->acol.scale == col->scale &&
            o->acol.precision > col->precision && imdb_dec_wide(o->acol.precision) != imdb_dec_wide(col->precision))
            return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "column %s: a DECIMAL of 18 digits or fewer to one of more re-encodes every "
                             "row: not yet (deferred.md D25; rewrite the table, CREATE TABLE ... AS SELECT)", col->name);
        if (col->type == IMDB_T_CHAR || o->acol.type == IMDB_T_CHAR) /* format 2: every row's padding would change */
            return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "column %s: SET TYPE to, from or within CHAR(n) re-encodes every row: not in "
                             "imagedb (rewrite the table, CREATE TABLE ... AS SELECT)", col->name);
        if (!alter_widens(col, &o->acol))
            return imdb_fail(e, IMDB_ERR_INVALID, "column %s: only a widening keeps every stored value (a wider DECIMAL of its "
                             "scale, a wider integer, a longer VARCHAR or TEXT; another type: rewrite the table, CREATE TABLE "
                             "... AS SELECT)", col->name);
        col->precision = o->acol.precision;
        col->vlen = o->acol.vlen; /* F3c: a VARCHAR lengthened, or unbounded */
        return IMDB_OK;
    default:
        return imdb_fail(e, IMDB_ERR_INVALID, "unknown ALTER TABLE kind %u", o->akind);
    }
}

/* F1 stage 4: SET NOT NULL's rule, the one ALTER that reads every live row, a segment's too (so it is kept out of
 * (b2)'s load counts): each reads a value at column c as the table reads it now (a row older than the column's ADD
 * reads its missing value) */
static int alter_not_null_check(imdb_table *t, int c, imdb_err *e)
{
    for (uint64_t vid = imdb_v_next(t, 0); vid < t->nver; vid = imdb_v_next(t, vid + 1)) {
        const imdb_version *v = imdb_vh(t, vid);
        if (v->end != IMDB_LIVE || (v->flags & (IMDB_V_STUB | IMDB_V_PURGED))) continue;
        imdb_value x;
        int rc = imdb_version_key(t, vid, c, &x);
        if (rc) return imdb_fail(e, rc, "SET NOT NULL: a row of table %s could not be read", t->s.name);
        if (x.null)
            return imdb_fail_c(e, IMDB_ERR_CONSTRAINT, IMDB_COND_NOT_NULL_VIOLATION, "column %s of table %s is NULL in a row: give every row a value first",
                             t->s.cols[c].name, t->s.name);
    }
    return IMDB_OK;
}

/* format 2: ADD PRIMARY KEY's rule over every live row, in its new schema s (key columns NOT NULL, checked first): no two
 * live rows hold one key (PostgreSQL's 23505; no value in the message, imagedb's rule). A map of the keys' encodings, as
 * the key map makes them, its size the live rows' */
static int alter_pk_unique_check(imdb_table *t, const imdb_schema *s, const char *kname, imdb_err *e)
{
    imdb_hmap m;
    if (imdb_hmap_init(&m, IMDB_HKEY_BYTES, e)) return e->code;
    int rc = IMDB_OK;
    for (uint64_t vid = imdb_v_next(t, 0); vid < t->nver && !rc; vid = imdb_v_next(t, vid + 1)) {
        const imdb_version *v = imdb_vh(t, vid);
        if (v->end != IMDB_LIVE || (v->flags & (IMDB_V_STUB | IMDB_V_PURGED))) continue;
        imdb_value kv[IMDB_MAX_KEY_COLS];
        for (int k = 0; k < s->npk && !rc; k++)
            if ((rc = imdb_version_key(t, vid, s->key[k], &kv[k])))
                rc = imdb_fail(e, rc, "ADD PRIMARY KEY: a row of table %s could not be read", t->s.name);
        if (rc) break;
        size_t n = imdb_key_len(s, kv);
        uint8_t *p = imdb_alloc(n ? n : 1, e);
        if (!p) {
            rc = e->code;
            break;
        }
        imdb_key_write(s, kv, p);
        imdb_value k;
        memset(&k, 0, sizeof k);
        k.s = p;
        k.len = (uint32_t)n;
        if (imdb_hmap_get(&m, &k))
            rc = imdb_fail_c(e, IMDB_ERR_CONSTRAINT, IMDB_COND_UNIQUE_VIOLATION, "could not create unique index \"%s\": a key of "
                             "table %s is duplicated", kname, t->s.name);
        else
            rc = imdb_hmap_put(&m, &k, vid, e);
        imdb_wipe(p, n);
        imdb_free(p);
    }
    imdb_hmap_free(&m);
    return rc;
}

int imdb_alter_check(imdb_db *db, imdb_table *t, const imdb_op *o, imdb_err *e)
{
    if (t->dropped_at) return imdb_fail(e, IMDB_ERR_NOTFOUND, "table %s was dropped", t->s.name);
    if (t->hist.nvers >= IMDB_MAX_SCHEMA_VERSIONS)
        return imdb_fail(e, IMDB_ERR_LIMIT, "table %s has had %u schema versions: rewrite it (CREATE TABLE ... AS SELECT)",
                         t->s.name, IMDB_MAX_SCHEMA_VERSIONS);
    const imdb_sver *cur = &t->hist.vers[t->hist.nvers - 1];
    imdb_sver nx;
    if (o->akind == IMDB_ALTER_ADD_COLUMN && o->acol.type == IMDB_T_CHAR && db->log_format < 2) /* format 2, slice 5 */
        return char_needs_format2(o->acol.name, e);
    if (imdb_sver_next(&t->hist, cur, o, &nx, e)) return e->code; /* the schema's and the history's rules */
    if (o->akind == IMDB_ALTER_ADD_PRIMARY_KEY || o->akind == IMDB_ALTER_DROP_PRIMARY_KEY) { /* format 2: the key's rules */
        if (db->log_format < 2)
            return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "ALTER TABLE %s %s PRIMARY KEY: format 2's", t->s.name,
                             o->akind == IMDB_ALTER_ADD_PRIMARY_KEY ? "ADD" : "DROP");
        if (o->akind == IMDB_ALTER_ADD_PRIMARY_KEY) {
            for (int k = 0; k < nx.s.npk; k++) /* every live row's value present, then unique */
                if (!(t->s.cols[nx.s.key[k]].flags & IMDB_COL_NULLABLE) ? 0 : alter_not_null_check(t, nx.s.key[k], e))
                    return e->code;
            if (alter_pk_unique_check(t, &nx.s, o->aname, e)) return e->code;
        } else {
            const char *which = NULL; /* PostgreSQL's 2BP01 without CASCADE (imagedb takes none here) */
            if (imdb_fk_referenced(db, t->s.id, &which))
                return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DEPENDENT_OBJECTS, "cannot drop the PRIMARY KEY of table %s "
                                   "because FOREIGN KEY %s depends on it", t->s.name, which ? which : "?");
        }
    }
    if (o->akind == IMDB_ALTER_ADD_COLUMN && o->acol.type == IMDB_T_ENUM && !o->adef.null && !imdb_enum_ord_ok(db, o->acol.eid, o->adef.i))
        return imdb_fail(e, IMDB_ERR_INVALID, "column %s: its DEFAULT is no label of its ENUM type", o->acol.name); /* F3g */
    if (o->akind == IMDB_ALTER_SET_DEFAULT && o->apos < cur->npos && cur->at[o->apos] >= 0 && t->s.cols[cur->at[o->apos]].type == IMDB_T_ENUM &&
        !imdb_enum_ord_ok(db, t->s.cols[cur->at[o->apos]].eid, o->adef.i))
        return imdb_fail(e, IMDB_ERR_INVALID, "column %s: its DEFAULT is no label of its ENUM type", t->s.cols[cur->at[o->apos]].name);
    const char *name = o->akind == IMDB_ALTER_ADD_COLUMN ? o->acol.name
                       : o->akind == IMDB_ALTER_RENAME_TABLE || o->akind == IMDB_ALTER_ADD_CHECK || o->akind == IMDB_ALTER_DROP_CHECK ||
                               o->akind == IMDB_ALTER_ADD_FK || o->akind == IMDB_ALTER_DROP_FK ||
                               o->akind == IMDB_ALTER_ADD_PRIMARY_KEY || o->akind == IMDB_ALTER_DROP_PRIMARY_KEY
                           ? NULL
                           : t->s.cols[cur->at[o->apos]].name;
    if (o->akind == IMDB_ALTER_RENAME_COLUMN || o->akind == IMDB_ALTER_DROP_COLUMN) { /* F2b-1: a CHECK holds its
                                                                                        * column's name as written */
        const char *cn = NULL;
        if (imdb_checks_name_col(&t->hist, name, &cn, e)) return e->code;
        if (cn)
            return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DEPENDENT_OBJECTS, "check constraint %s names column %s: drop it first, then %s the column",
                             cn, name, o->akind == IMDB_ALTER_DROP_COLUMN ? "drop" : "rename");
        if (imdb_gens_name_col(&t->hist, name, o->apos, &cn, e)) return e->code; /* F2c: likewise a generated column's */
        if (cn)
            return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DEPENDENT_OBJECTS, "generated column %s names column %s: drop it first, then %s the column",
                             cn, name, o->akind == IMDB_ALTER_DROP_COLUMN ? "drop" : "rename");
    }
    switch (o->akind) {
    case IMDB_ALTER_ADD_CHECK: /* F2b-1: its text binds against the table, and every live row passes it */
        if (imdb_check_bind(&t->s, o->chk[0].text, o->chk[0].len, NULL, e)) return e->code;
        return imdb_check_rows(db, t, o->chk[0].name, o->chk[0].text, o->chk[0].len, e);
    case IMDB_ALTER_ADD_FK: { /* F2b-2: the parent live (or the table itself), its key, the types; every live row
                               * referencing a live parent key */
        const imdb_table *p = o->fk->parent < db->nt ? db->t[o->fk->parent] : NULL;
        const imdb_sver *ccur = &t->hist.vers[t->hist.nvers - 1], *pcur = p && p->hist.nvers ? &p->hist.vers[p->hist.nvers - 1] : NULL;
        if (imdb_fk_def_check(ccur, pcur, p && !p->dropped_at, o->fk, e) || fk_char_refused(ccur, o->fk, e)) return e->code;
        return imdb_fk_rows_check(db, t, o->fk, e);
    }
    case IMDB_ALTER_ADD_COLUMN:
        if (o->acol.type == IMDB_T_ENUM && (o->acol.eid < 1 || o->acol.eid > db->nenums || db->enums[o->acol.eid - 1].dropped_at))
            return imdb_fail(e, IMDB_ERR_INVALID, "column %s names an ENUM type that is not live", o->acol.name); /* F3g */
        /* fall through */
    case IMDB_ALTER_DROP_COLUMN: { /* a view that reads the table and holds the name: an ADD's column could capture it,
                                      a DROP's would leave its re-bind nothing (imdb_view_names_col) */
        const char *vn = NULL;
        int vrc = imdb_view_names_col(db, t->s.id, name, &vn, e);
        if (vrc) return vrc;
        if (vn)
            return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DEPENDENT_OBJECTS, "view %s reads table %s and names %s: drop it first, then %s the column",
                             vn, t->s.name, name, o->akind == IMDB_ALTER_ADD_COLUMN ? "add" : "drop");
        for (uint32_t k = 0; o->akind == IMDB_ALTER_DROP_COLUMN && k < t->nidx; k++)
            for (uint8_t j = 0; j < t->idx[k].d.ncols; j++)
                if (t->idx[k].d.cols[j] == (uint16_t)cur->at[o->apos])
                    return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DEPENDENT_OBJECTS, "index %s names column %s: drop it first, then the column",
                                     t->idx[k].d.name, name);
        return IMDB_OK;
    }
    case IMDB_ALTER_RENAME_TABLE:
        if (imdb_table_by_name(db, o->aname) || imdb_view_by_name(db, o->aname) || imdb_seq_by_name(db, o->aname) ||
            imdb_enum_by_name(db, o->aname)) /* F3g */
            return imdb_fail_c(e, IMDB_ERR_CONSTRAINT, IMDB_COND_DUPLICATE_TABLE, "a table or view %s already exists", o->aname);
        /* fall through */
    case IMDB_ALTER_RENAME_COLUMN: {
        /* a rename: a live view's text names the old name, so its re-bind would fail (PostgreSQL rewrites the view's
         * stored tree; imagedb keeps the text as written, so it refuses: RESTRICT, as DROP is) */
        const imdb_view *dv = imdb_view_dependent(db, IMDB_VIEWDEP_TABLE, t->s.id);
        if (dv)
            return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DEPENDENT_OBJECTS, "view %s names table %s: drop it first, then rename", dv->name,
                             t->s.name);
        return IMDB_OK;
    }
    case IMDB_ALTER_SET_NOT_NULL:
        return alter_not_null_check(t, cur->at[o->apos], e);
    default: /* DROP NOT NULL, SET and DROP DEFAULT, a widening: no view's columns or a row's validity change */
        return IMDB_OK;
    }
}

/* the room a version takes and a TEXT DEFAULT's own bytes, taken before the commit so the install allocates nothing:
 * an ADD's in the next position's slot, which only that ADD's install adopts; a SET DEFAULT's in the history's staging
 * slot, which its install gives the version (a rollback leaves either for the next prepare or the table's free) */
int imdb_hist_prepare(imdb_schema_hist *h, imdb_op *o, imdb_err *e)
{
    if (h->nvers == h->capvers) {
        uint32_t nc = h->capvers * 2;
        imdb_sver *nv = imdb_realloc_array(h->vers, h->capvers, nc, sizeof *nv, e);
        if (!nv) return e->code;
        h->vers = nv;
        h->capvers = nc;
    }
    const imdb_sver *cur = &h->vers[h->nvers - 1];
    imdb_sver nx;
    if (imdb_sver_next(h, cur, o, &nx, e)) return e->code; /* its callers checked it: never here but for a broken rule */
    bool text = imdb_type_bytes(o->acol.type) && !o->adef.null;
    if (o->akind == IMDB_ALTER_ADD_COLUMN && text) {
        imdb_tcol *tc = &h->tcol[cur->npos];
        imdb_free(tc->missing_text);
        tc->missing_text = imdb_alloc(o->adef.len ? o->adef.len : 1, e);
        if (!tc->missing_text) return e->code;
        if (o->adef.len) memcpy(tc->missing_text, o->adef.s, o->adef.len);
        o->adef.s = tc->missing_text;
    }
    if (o->akind == IMDB_ALTER_SET_DEFAULT && text) {
        imdb_free(h->staged);
        h->staged = imdb_alloc(o->adef.len ? o->adef.len : 1, e);
        if (!h->staged) return e->code;
        if (o->adef.len) memcpy(h->staged, o->adef.s, o->adef.len);
        o->adef.s = h->staged;
    }
    if (o->akind == IMDB_ALTER_ADD_CHECK) { /* F2b-1: its text, the version's own at the install */
        imdb_free(h->cstaged);
        if (!(h->cstaged = imdb_alloc((size_t)o->chk[0].len + 1, e))) return e->code;
        memcpy(h->cstaged, o->chk[0].text, o->chk[0].len);
    }
    /* the next version, whole but its since, in the room just made: the install adopts it */
    imdb_sver *nv = &h->vers[h->nvers];
    *nv = nx;
    nv->akind = o->akind;
    nv->apos = o->akind == IMDB_ALTER_ADD_COLUMN ? cur->npos : o->apos;
    if (o->akind == IMDB_ALTER_SET_DEFAULT) nv->adef = o->adef;
    if (o->akind == IMDB_ALTER_SET_DEFAULT_CLOCK || o->akind == IMDB_ALTER_ADD_COLUMN) nv->aclock = o->aclock; /* F2a */
    if (o->akind == IMDB_ALTER_ADD_CHECK) { /* F2b-1 */
        snprintf(nv->cname, sizeof nv->cname, "%s", o->chk[0].name);
        nv->clen = o->chk[0].len;
    } else if (o->akind == IMDB_ALTER_DROP_CHECK || o->akind == IMDB_ALTER_DROP_FK) { /* F2b-2 too */
        snprintf(nv->cname, sizeof nv->cname, "%s", o->aname);
    } else if (o->akind == IMDB_ALTER_ADD_FK) { /* F2b-2 */
        nv->afk = o->fk[0];
    }
    return imdb_sver_hash(&nv->s, nv->pos, nv->hash, e);
}

void imdb_hist_install(imdb_schema_hist *h, const imdb_op *o, uint64_t seq)
{
    imdb_sver *nv = &h->vers[h->nvers];
    nv->since = seq;
    uint32_t made = h->nvers + 1; /* the version this ALTER makes, numbered from 1 (the CREATE's) */
    imdb_tcol *tc = &h->tcol[o->akind == IMDB_ALTER_ADD_COLUMN ? h->ntcol : o->apos];
    switch (o->akind) {
    case IMDB_ALTER_ADD_COLUMN:
        h->ntcol++;
        tc->added = made;
        tc->dropped = 0;
        tc->missing = o->adef;
        tc->missing.type = o->acol.type;
        tc->missing.scale = o->acol.scale;
        if (imdb_type_bytes(o->acol.type) && !o->adef.null) tc->missing.s = tc->missing_text;
        tc->wdef = tc->missing; /* the ADD's DEFAULT is the column's for later writes too, as in every engine */
        tc->cdef = (imdb_value){.type = o->acol.type, .scale = o->acol.scale, .null = true}; /* F2a: a CREATE's alone */
        tc->cclock = 0;
        tc->wclock = o->aclock; /* F2a: DEFAULT now(): the older rows read the ALTER's value, a write the clock's */
        tc->wseq = tc->cseq = 0;
        if (o->aclock) tc->wdef = tc->cdef;
        tc->wver = -1;
        break;
    case IMDB_ALTER_DROP_COLUMN:
        tc->dropped = made;
        break;
    case IMDB_ALTER_SET_DEFAULT:
        if (imdb_type_bytes(nv->adef.type)) {
            nv->atext = h->staged; /* the version's own now */
            h->staged = NULL;
            nv->adef.s = nv->atext;
        }
        tc->wdef = nv->adef;
        tc->wver = (int16_t)h->nvers;
        tc->wclock = 0; /* F2a: a constant again */
        tc->wseq = 0;
        break;
    case IMDB_ALTER_SET_DEFAULT_CLOCK: /* F2a: the clock, read at each write */
        tc->wdef = (imdb_value){.type = tc->missing.type, .scale = tc->missing.scale, .null = true};
        tc->wver = -1;
        tc->wclock = o->aclock;
        tc->wseq = 0;
        break;
    case IMDB_ALTER_ADD_CHECK: /* F2b-1: its text the version's own now, a live CHECK by name */
        nv->ctext = h->cstaged;
        h->cstaged = NULL;
        chk_live_add(h, nv->cname, nv->ctext, nv->clen);
        break;
    case IMDB_ALTER_DROP_CHECK:
        chk_live_drop(h, nv->cname);
        break;
    case IMDB_ALTER_ADD_FK: /* F2b-2: a live FOREIGN KEY by name */
        fk_live_add(h, &nv->afk);
        break;
    case IMDB_ALTER_DROP_FK:
        fk_live_drop(h, nv->cname);
        break;
    case IMDB_ALTER_DROP_DEFAULT:
        tc->wdef = (imdb_value){.type = tc->missing.type, .scale = tc->missing.scale, .null = true};
        tc->wclock = 0;
        tc->wseq = 0;
        tc->wver = -1;
        break;
    default: /* a rename, a NULL rule, a widening (its scale, so its values' tag and scale, stay) */
        break;
    }
    h->nvers++;
}

/* F1 stage 4: index definitions by column index, carried from one version to the next by position (a DROP closes the
 * columns after it up; no index names the dropped column: imdb_alter_check, VERIFY and the auditor refuse it) */
void imdb_index_remap(imdb_index *ix, uint32_t n, const imdb_sver *from, const imdb_sver *to)
{
    for (uint32_t k = 0; k < n; k++)
        for (uint8_t j = 0; j < ix[k].d.ncols; j++) {
            int c = to->at[from->pos[ix[k].d.cols[j]]];
            ix[k].d.cols[j] = (uint16_t)(c >= 0 ? c : 0);
        }
}

int imdb_alter_table(imdb_db *db, imdb_table *t, const imdb_op *proto, imdb_err *e)
{
    if (!db->in_txn) return imdb_fail(e, IMDB_ERR_STATE, "no transaction");
    if (db->ntx || db->ntxseq) return imdb_fail(e, IMDB_ERR_STATE, "ALTER TABLE commits on its own");
    if (imdb_alter_check(db, t, proto, e)) return e->code;
    /* the 14:2x finding: an ADD past a live view's 64-column join, at the writer's entry (the statement's and an API
     * caller's), never in imdb_alter_check (replay's: an older binary's log may hold one) */
    if (proto->akind == IMDB_ALTER_ADD_COLUMN && imdb_view_add_check(db, t, e)) return e->code;
    /* f2keys K1 (format 2), the writer's entry alone (an older log may hold such names): a table renamed onto an index's or a
     * key's name is a relation's (42P07), a CHECK or FOREIGN KEY named as the table's key or a UNIQUE constraint of it a
     * constraint's of it (42710) */
    if (db->log_format >= 2 && proto->akind == IMDB_ALTER_RENAME_TABLE && proto->aname &&
        (imdb_index_find(db, proto->aname, NULL) || imdb_key_named(db, proto->aname)))
        return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DUPLICATE_TABLE, "relation \"%s\" already exists", proto->aname);
    if (db->log_format >= 2 && (proto->akind == IMDB_ALTER_ADD_CHECK || proto->akind == IMDB_ALTER_ADD_FK)) {
        const char *cn = proto->akind == IMDB_ALTER_ADD_CHECK ? (proto->chk ? proto->chk[0].name : NULL) : (proto->fk ? proto->fk->name : NULL);
        char kn[IMDB_MAX_IDENT + 1];
        uint32_t ux = 0; /* f2keys K2: a UNIQUE constraint's name too */
        if (cn && ((imdb_key_name(db, t, kn) && !strcmp(kn, cn)) ||
                   (imdb_index_find(db, cn, &ux) == t && (t->idx[ux].d.flags & IMDB_INDEX_CONSTRAINT))))
            return imdb_fail_c(e, IMDB_ERR_CONSTRAINT, IMDB_COND_DUPLICATE_OBJECT, "constraint \"%s\" for relation \"%s\" already exists", cn,
                               t->s.name);
    }
    imdb_op *op = tx_push(db, e);
    if (!op) return e->code;
    op->code = IMDB_OP_ALTER_TABLE;
    op->table = t->s.id;
    op->akind = proto->akind;
    op->acol = proto->acol;
    op->adef = proto->adef;
    op->apos = proto->apos;
    op->aclock = proto->aclock; /* F2a */
    op->akn = proto->akn; /* format 2: ADD PRIMARY KEY's columns */
    memcpy(op->akp, proto->akp, sizeof op->akp);
    if (proto->aname) {
        if (!(op->aname = imdb_alloc(IMDB_MAX_IDENT + 1, e))) {
            db->ntx--;
            return e->code;
        }
        snprintf(op->aname, IMDB_MAX_IDENT + 1, "%s", proto->aname);
    }
    if (proto->nchk == 1) { /* F2b-1: ADD CHECK's own copy */
        imdb_check *c = imdb_alloc(sizeof *c + proto->chk[0].len + 1, e);
        if (!c) {
            imdb_free(op->aname);
            op->aname = NULL;
            db->ntx--;
            return e->code;
        }
        *c = proto->chk[0];
        char *tp = (char *)(c + 1);
        memcpy(tp, proto->chk[0].text, proto->chk[0].len);
        tp[proto->chk[0].len] = 0;
        c->text = tp;
        op->chk = c;
        op->nchk = 1;
    }
    if (proto->nfk == 1) { /* F2b-2: ADD FK's own copy */
        imdb_fk *f = imdb_alloc(sizeof *f, e);
        if (!f) {
            imdb_free(op->aname);
            imdb_free(op->chk);
            op->aname = NULL;
            op->chk = NULL;
            op->nchk = 0;
            db->ntx--;
            return e->code;
        }
        *f = proto->fk[0];
        op->fk = f;
        op->nfk = 1;
    }
    if (imdb_alter_prepare(t, op, e)) {
        imdb_free(op->aname);
        imdb_free(op->chk);
        imdb_free(op->fk);
        op->fk = NULL;
        op->nfk = 0;
        op->chk = NULL;
        op->nchk = 0;
        op->aname = NULL;
        db->ntx--;
        return e->code;
    }
    return IMDB_OK;
}

int imdb_drop_table_check(const imdb_db *db, const imdb_table *t, uint64_t retention_us, const uint32_t *skip, uint32_t nskip,
                          bool restrict_deps, imdb_err *e)
{
    if (t->dropped_at) return imdb_fail(e, IMDB_ERR_NOTFOUND, "table %s was dropped already", t->s.name);
    const imdb_view *dv = restrict_deps ? imdb_view_dependent(db, IMDB_VIEWDEP_TABLE, t->s.id) : NULL; /* P2 S7: PostgreSQL's RESTRICT */
    if (dv) return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DEPENDENT_OBJECTS, "view %s names table %s: drop it first", dv->name, t->s.name);
    for (uint32_t ci = 0; restrict_deps && ci < db->nt; ci++) { /* F2b-2: RESTRICT, as a view's; s89 (M4): a listed child apart */
        const imdb_table *c = db->t[ci];
        if (!c || c->dropped_at || c->s.id == t->s.id) continue; /* a self-reference goes with its table */
        bool listed = false;
        for (uint32_t j = 0; j < nskip; j++) listed |= skip[j] == c->s.id;
        if (listed) continue;
        for (uint16_t i = 0; i < c->hist.nfk; i++)
            if (c->hist.fk[i].parent == t->s.id)
                return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DEPENDENT_OBJECTS, "foreign key %s references table %s: drop it first", c->hist.fk[i].name, t->s.name);
    }
    if (retention_us && !imdb_retention_ok(retention_us))
        return imdb_fail(e, IMDB_ERR_INVALID, "RETENTION is a second to a century, or FOREVER");
    uint64_t r = retention_us ? retention_us : t->retention_us;
    if (r == IMDB_RETAIN_FOREVER) /* a tombstone kept FOREVER would hold every RETIRE below its creation for good */
        return imdb_fail(e, IMDB_ERR_INVALID,
                         "table %s keeps its history FOREVER: give the drop a retention (DROP TABLE %s RETENTION 30 "
                         "DAYS) so its history can expire",
                         t->s.name, t->s.name);
    return IMDB_OK;
}

int imdb_drop_table(imdb_db *db, imdb_table *t, uint64_t retention_us, imdb_err *e)
{
    if (!db->in_txn) return imdb_fail(e, IMDB_ERR_STATE, "no transaction");
    if (db->ntx || db->ntxseq) return imdb_fail(e, IMDB_ERR_STATE, "DROP TABLE commits on its own");
    if (imdb_drop_table_check(db, t, retention_us, NULL, 0, true, e)) return e->code;
    if (retention_us && imdb_set_retention(db, t, retention_us, e)) return e->code;
    imdb_op *op = tx_push(db, e);
    if (!op) {
        if (db->ntx) db->ntx--; /* the retention pushed before it: nothing of the drop stays in the transaction */
        return e->code;
    }
    op->code = IMDB_OP_DROP_TABLE;
    op->table = t->s.id;
    return IMDB_OK;
}

void imdb_table_drop_install(imdb_db *db, imdb_table *t, uint64_t seq)
{
    uint64_t ended = 0;
    for (uint64_t vid = imdb_v_next(t, 0); vid < t->nver; vid = imdb_v_next(t, vid + 1)) {
        imdb_version *v = imdb_vh(t, vid); /* held: every live version is (only ended ones leave for the lake) */
        if (v->end != IMDB_LIVE) continue;
        v->end = seq;
        imdb_seg_set_end(t, v, seq); /* a resident image takes the end now; a gone one at its reload (lake.h) */
        ended++;
    }
    t->live = 0;
    t->live_stubs = 0;
    t->dropped_at = seq;
    imdb_grants_end_object(&db->rc, IMDB_OBJ_TABLE, t->s.id); /* L: its grants end with it */
    db->ended_pass += ended; /* the memory window's trigger, as DELETE's ends */
    imdb_check_free(t->chkc); /* F2b-1: a dropped table is written no more */
    t->chkc = NULL;
    imdb_check_free(t->genc); /* F2c */
    t->genc = NULL;
    imdb_fk_free(t); /* F2b-2 */
    imdb_txn_doom_dropped(db, t->s.id, seq);
}

/* ---- P2 S7: views (db.h) ---------------------------------------------------------------------------- */

imdb_view *imdb_view_by_name(imdb_db *db, const char *name)
{
    for (uint32_t i = 0; i < db->nviews; i++)
        if (!db->views[i].dropped_at && strcmp(db->views[i].name, name) == 0) return &db->views[i];
    return NULL;
}

imdb_view *imdb_view_at(imdb_db *db, const char *name, uint64_t snap)
{
    for (uint32_t i = 0; i < db->nviews; i++) { /* at most one: a name is reused only after its view's drop */
        imdb_view *v = &db->views[i];
        if (v->created_at <= snap && (!v->dropped_at || snap < v->dropped_at) && strcmp(v->name, name) == 0) return v;
    }
    return NULL;
}

const imdb_view *imdb_view_dependent(const imdb_db *db, uint8_t kind, uint32_t id)
{
    for (uint32_t i = 0; i < db->nviews; i++) {
        const imdb_view *v = &db->views[i];
        if (v->dropped_at || !v->def) continue; /* a live view always holds its definition */
        for (uint16_t k = 0; k < v->def->ndeps; k++)
            if (v->def->deps[k].kind == kind && v->def->deps[k].id == id) return v;
    }
    return NULL;
}

bool imdb_view_deps_live(const imdb_db *db, const imdb_viewdef *def)
{
    for (uint16_t k = 0; k < def->ndeps; k++) {
        const imdb_viewdep *p = &def->deps[k];
        bool live = p->kind == IMDB_VIEWDEP_TABLE ? p->id < db->nt && !db->t[p->id]->dropped_at
                    : p->kind == IMDB_VIEWDEP_TYPE ? p->id >= 1 && p->id <= db->nenums && !db->enums[p->id - 1].dropped_at /* F3g */
                    : p->kind == IMDB_VIEWDEP_VIEW && p->id < db->nviews &&
                                                        !db->views[p->id].dropped_at;
        if (!live) return false;
    }
    return true;
}

int imdb_view_reserve(imdb_db *db, imdb_err *e)
{
    if (db->nviews < db->capviews) return IMDB_OK;
    if (db->nviews >= IMDB_MAX_VIEWS)
        return imdb_fail(e, IMDB_ERR_LIMIT, "a database holds at most %u views, dropped ones counted", IMDB_MAX_VIEWS);
    uint32_t cap = db->capviews ? db->capviews * 2 : 8;
    if (cap > IMDB_MAX_VIEWS) cap = IMDB_MAX_VIEWS;
    imdb_view *n = imdb_alloc_array(cap, sizeof *n, e);
    if (!n) return e->code;
    if (db->nviews) memcpy(n, db->views, db->nviews * sizeof *n);
    imdb_free(db->views);
    db->views = n;
    db->capviews = cap;
    return IMDB_OK;
}

void imdb_view_install(imdb_db *db, imdb_viewdef *def, uint64_t seq)
{
    if (db->nviews >= db->capviews) { /* imdb_view_reserve made the room before the frame: never here */
        imdb_viewdef_free(def);
        db->failed = true;
        snprintf(db->warning, sizeof db->warning, "commit %llu created a view with no room reserved; reopen",
                 (unsigned long long)seq);
        return;
    }
    imdb_view *v = &db->views[db->nviews++];
    memset(v, 0, sizeof *v);
    v->def = def;
    v->id = def->id;
    memcpy(v->name, def->name, sizeof v->name);
    v->created_at = seq;
}

void imdb_view_drop_install(imdb_db *db, imdb_view *v, uint64_t seq)
{
    v->dropped_at = seq; /* its definition stays until the close: a transaction older than the drop still reads it */
    imdb_grants_end_object(&db->rc, IMDB_OBJ_VIEW, v->id); /* L: its grants end with it */
}

static void views_free(imdb_db *db)
{
    for (uint32_t i = 0; i < db->nviews; i++) imdb_viewdef_free(db->views[i].def);
    imdb_free(db->views);
    db->views = NULL;
    db->nviews = db->capviews = 0;
}

int imdb_create_view(imdb_db *db, imdb_viewdef *def, imdb_err *e)
{
    int rc = IMDB_OK;
    imdb_err e2 = {0};
    if (!db->in_txn) rc = imdb_fail(e, IMDB_ERR_STATE, "no transaction");
    else if (db->ntx || db->ntxseq) rc = imdb_fail(e, IMDB_ERR_STATE, "CREATE VIEW commits on its own");
    else if (imdb_table_by_name(db, def->name)) rc = imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DUPLICATE_TABLE, "table %s exists already", def->name);
    else if (imdb_view_by_name(db, def->name)) rc = imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DUPLICATE_TABLE, "view %s exists already", def->name);
    else if (imdb_seq_by_name(db, def->name)) rc = imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DUPLICATE_TABLE, "sequence %s exists already", def->name);
    else if (imdb_enum_by_name(db, def->name)) rc = imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DUPLICATE_OBJECT, "type %s exists already", def->name); /* F3g */
    else if (db->log_format >= 2 && (imdb_index_find(db, def->name, NULL) || imdb_key_named(db, def->name))) /* f2keys K1 */
        rc = imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DUPLICATE_TABLE, "relation \"%s\" already exists", def->name);
    else if (db->nviews >= IMDB_MAX_VIEWS)
        rc = imdb_fail(e, IMDB_ERR_LIMIT, "a database holds at most %u views, dropped ones counted", IMDB_MAX_VIEWS);
    if (!rc) {
        def->id = db->nviews;
        if (!imdb_view_deps_live(db, def))
            rc = imdb_fail(e, IMDB_ERR_STATE, "view %s names a table or view that is not live", def->name);
        else if (imdb_viewdef_check(def, &e2)) /* the decoder's rules: what the SQL layer built must pass them */
            rc = imdb_fail(e, IMDB_ERR_INVALID, "view %s: %s", def->name, e2.msg);
        else if ((rc = imdb_view_rebind(db, def, &e2))) /* replay's rule, before the log has it: never an unreplayable op */
            rc = rc == IMDB_ERR_CORRUPT ? imdb_fail(e, IMDB_ERR_INVALID, "view %s: its columns or dependencies are not what "
                                                    "its text yields", def->name)
                                        : imdb_fail(e, rc, "view %s: %s", def->name, e2.msg);
    }
    if (!rc) rc = imdb_view_reserve(db, e);
    imdb_op *op = rc ? NULL : tx_push(db, e);
    if (!op) {
        imdb_viewdef_free(def);
        return rc ? rc : e->code;
    }
    op->code = IMDB_OP_CREATE_VIEW;
    op->vdef = def; /* the install takes it */
    return IMDB_OK;
}

int imdb_drop_view(imdb_db *db, imdb_view *v, imdb_err *e)
{
    if (!db->in_txn) return imdb_fail(e, IMDB_ERR_STATE, "no transaction");
    if (db->ntx || db->ntxseq) return imdb_fail(e, IMDB_ERR_STATE, "DROP VIEW commits on its own");
    if (v->dropped_at) return imdb_fail(e, IMDB_ERR_NOTFOUND, "view %s was dropped already", v->name);
    const imdb_view *d = imdb_view_dependent(db, IMDB_VIEWDEP_VIEW, v->id);
    if (d) return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DEPENDENT_OBJECTS, "view %s names view %s: drop it first", d->name, v->name);
    imdb_op *op = tx_push(db, e);
    if (!op) return e->code;
    op->code = IMDB_OP_DROP_VIEW;
    op->view = v->id;
    return IMDB_OK;
}

/* ---- F3g: ENUM types (design.md §5, ENUM; docs/f3g-design.md) ------------------------------------------------------- */

static const char *const k_builtin_types[] = {"int64", "bigint", "int8", "integer", "int", "int4", "smallint", "int2", "text",
                                             "varchar", "character", "bool", "boolean", "timestamp", "timestamptz", "date",
                                             "time", "uuid", "bytea", "interval", "decimal", "numeric", "float64", "float8",
                                             "float", "double", "real", "float4", "serial", "bigserial", "smallserial"}; /* SERIAL's too: a column's type word */

bool imdb_enum_name_builtin(const char *name)
{
    for (size_t k = 0; k < sizeof k_builtin_types / sizeof *k_builtin_types; k++)
        if (!strcmp(name, k_builtin_types[k])) return true;
    return false;
}

imdb_enum *imdb_enum_by_name(imdb_db *db, const char *name)
{
    for (uint32_t i = 0; i < db->nenums; i++)
        if (!db->enums[i].dropped_at && db->enums[i].def && strcmp(db->enums[i].def->name, name) == 0) return &db->enums[i];
    return NULL;
}

imdb_enum *imdb_enum_at(imdb_db *db, const char *name, uint64_t snap)
{
    for (uint32_t i = 0; i < db->nenums; i++) { /* at most one: a name is free again only after its type's drop */
        imdb_enum *t = &db->enums[i];
        if (t->def && t->created_at <= snap && (!t->dropped_at || snap < t->dropped_at) && strcmp(t->def->name, name) == 0)
            return t;
    }
    return NULL;
}

const imdb_enumdef *imdb_enum_def(const imdb_db *db, uint32_t id)
{
    return id >= 1 && id <= db->nenums ? db->enums[id - 1].def : NULL;
}

int imdb_enum_reserve(imdb_db *db, imdb_err *e)
{
    if (db->nenums < db->capenums) return IMDB_OK;
    if (db->nenums >= IMDB_MAX_ENUMS)
        return imdb_fail(e, IMDB_ERR_LIMIT, "a database holds at most %u ENUM types, dropped ones counted", IMDB_MAX_ENUMS);
    uint32_t cap = db->capenums ? db->capenums * 2 : 8;
    if (cap > IMDB_MAX_ENUMS) cap = IMDB_MAX_ENUMS;
    imdb_enum *n = imdb_alloc_array(cap, sizeof *n, e);
    if (!n) return e->code;
    if (db->nenums) memcpy(n, db->enums, db->nenums * sizeof *n);
    imdb_free(db->enums);
    db->enums = n;
    db->capenums = cap;
    return IMDB_OK;
}

void imdb_enum_install(imdb_db *db, imdb_enumdef *def, uint64_t seq)
{
    if (db->nenums >= db->capenums || def->id != db->nenums + 1) { /* imdb_enum_reserve made the room before the frame */
        imdb_enumdef_free(def);
        db->failed = true;
        snprintf(db->warning, sizeof db->warning, "commit %llu created an ENUM type with no room reserved; reopen",
                 (unsigned long long)seq);
        return;
    }
    imdb_enumdef_stamp(def, 0, seq); /* each label made at this commit */
    imdb_enum *t = &db->enums[db->nenums++];
    memset(t, 0, sizeof *t);
    t->def = def;
    t->created_at = seq;
}

void imdb_enum_drop_install(imdb_db *db, uint32_t id, uint64_t seq)
{
    if (id >= 1 && id <= db->nenums) db->enums[id - 1].dropped_at = seq; /* its labels stay: older snapshots read them */
}

void imdb_enum_add_install(imdb_db *db, uint32_t id, imdb_enumdef *def, uint64_t seq)
{
    if (id < 1 || id > db->nenums) { /* the op's checks named a live type: never here */
        imdb_enumdef_free(def);
        return;
    }
    if (def->n) imdb_enumdef_stamp(def, (uint16_t)(def->n - 1), seq); /* the label it appended: this commit's */
    imdb_enumdef_free(db->enums[id - 1].def);
    db->enums[id - 1].def = def;
}

static void enums_free(imdb_db *db)
{
    for (uint32_t i = 0; i < db->nenums; i++) imdb_enumdef_free(db->enums[i].def);
    imdb_free(db->enums);
    db->enums = NULL;
    db->nenums = db->capenums = 0;
}

/* a table, live or dropped and still retained, one of whose schema versions has a column of type id */
static const imdb_table *enum_used_by(const imdb_db *db, uint32_t id)
{
    for (uint32_t i = 0; i < db->nt; i++) {
        const imdb_table *t = db->t[i];
        for (uint16_t c = 0; c < t->s.ncols; c++)
            if (t->s.cols[c].type == IMDB_T_ENUM && t->s.cols[c].eid == id) return t;
        for (uint32_t v = 0; v < t->hist.nvers; v++)
            for (uint16_t c = 0; c < t->hist.vers[v].s.ncols; c++)
                if (t->hist.vers[v].s.cols[c].type == IMDB_T_ENUM && t->hist.vers[v].s.cols[c].eid == id) return t;
    }
    return NULL;
}


/* DROP TYPE's RESTRICT (the statement's and the replay's one rule) */
static int enum_drop_rule(const imdb_db *db, const imdb_enumdef *d, imdb_err *e)
{
    const imdb_table *t = enum_used_by(db, d->id);
    if (t)
        return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DEPENDENT_OBJECTS, "table %s%s has a column of type %s: drop it first", t->s.name,
                         t->dropped_at ? " (dropped, its history still kept)" : "", d->name);
    const imdb_view *v = imdb_view_dependent(db, IMDB_VIEWDEP_TYPE, d->id);
    if (v) return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DEPENDENT_OBJECTS, "view %s uses type %s: drop it first", v->name, d->name);
    return IMDB_OK;
}

/* replay's ops 30 to 32, the catalog's rules: the next id, a free name not a built-in type's; a live type, its RESTRICT;
 * a live type, a label it does not hold (an op past a rule is CORRUPT: no writer signs it) */
int imdb_enum_apply(imdb_db *db, imdb_op *o, uint64_t seq, imdb_err *e)
{
    imdb_err e2 = {0};
    if (o->code == IMDB_OP_CREATE_ENUM) {
        const imdb_enumdef *d = o->edef;
        if (d->id != db->nenums + 1)
            return imdb_fail(e, IMDB_ERR_CORRUPT, "commit %llu: ENUM type id out of sequence", (unsigned long long)seq);
        if (imdb_enum_name_builtin(d->name) || imdb_table_by_name(db, d->name) || imdb_view_by_name(db, d->name) ||
            imdb_seq_by_name(db, d->name) || imdb_enum_by_name(db, d->name))
            return imdb_fail(e, IMDB_ERR_CORRUPT, "commit %llu: ENUM type %u takes a live name or a built-in type's",
                             (unsigned long long)seq, d->id);
        if (imdb_enum_reserve(db, e)) return e->code;
        imdb_enum_install(db, o->edef, seq);
        o->edef = NULL; /* the catalog's now */
        return IMDB_OK;
    }
    imdb_enum *en = o->eid >= 1 && o->eid <= db->nenums ? &db->enums[o->eid - 1] : NULL;
    if (!en || en->dropped_at)
        return imdb_fail(e, IMDB_ERR_CORRUPT, "commit %llu: ENUM type %u unknown or dropped", (unsigned long long)seq, o->eid);
    if (o->code == IMDB_OP_DROP_ENUM) {
        if (enum_drop_rule(db, en->def, &e2))
            return imdb_fail(e, IMDB_ERR_CORRUPT, "commit %llu: DROP of ENUM type %u: %s", (unsigned long long)seq, o->eid, e2.msg);
        imdb_enum_drop_install(db, o->eid, seq);
        return IMDB_OK;
    }
    size_t len = strlen(o->aname);
    if (imdb_enumdef_find(en->def, o->aname, len) >= 0)
        return imdb_fail(e, IMDB_ERR_CORRUPT, "commit %llu: ADD VALUE of a label ENUM type %u holds", (unsigned long long)seq,
                         o->eid);
    imdb_enumdef *nd = NULL;
    if (imdb_enumdef_append(en->def, o->aname, len, &nd, &e2))
        return e2.code == IMDB_ERR_NOMEM ? imdb_fail_from(e, &e2, "%s", e2.msg)
                                         : imdb_fail(e, IMDB_ERR_CORRUPT, "commit %llu: ADD VALUE: %s", (unsigned long long)seq, e2.msg);
    imdb_enum_add_install(db, o->eid, nd, seq);
    return IMDB_OK;
}

int imdb_enum_cols_live(const imdb_db *db, const imdb_schema *s, imdb_err *e)
{
    for (uint16_t c = 0; c < s->ncols; c++)
        if (s->cols[c].type == IMDB_T_ENUM && (s->cols[c].eid < 1 || s->cols[c].eid > db->nenums ||
                                                db->enums[s->cols[c].eid - 1].dropped_at))
            return imdb_fail(e, IMDB_ERR_INVALID, "column %s names an ENUM type that is not live", s->cols[c].name);
    return IMDB_OK;
}

static int enum_ddl_alone(imdb_db *db, const char *what, imdb_err *e)
{
    if (!db->in_txn) return imdb_fail(e, IMDB_ERR_STATE, "no transaction");
    if (db->ntx || db->ntxseq) return imdb_fail(e, IMDB_ERR_STATE, "%s commits on its own", what);
    return IMDB_OK;
}

int imdb_create_enum(imdb_db *db, const char *name, const char *const *lab, const size_t *len, uint16_t n, imdb_err *e)
{
    if (enum_ddl_alone(db, "CREATE TYPE", e)) return e->code;
    if (imdb_enum_name_builtin(name)) return imdb_fail(e, IMDB_ERR_INVALID, "type %s: a built-in type's name", name);
    if (imdb_table_by_name(db, name) || imdb_view_by_name(db, name) || imdb_seq_by_name(db, name) || imdb_enum_by_name(db, name))
        return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DUPLICATE_OBJECT, "a table, view, sequence or type %s exists already", name);
    if (db->nenums >= IMDB_MAX_ENUMS)
        return imdb_fail(e, IMDB_ERR_LIMIT, "a database holds at most %u ENUM types, dropped ones counted", IMDB_MAX_ENUMS);
    imdb_enumdef *def = NULL;
    if (imdb_enumdef_make(db->nenums + 1, name, lab, len, n, &def, e)) return e->code;
    imdb_op *op = imdb_enum_reserve(db, e) ? NULL : tx_push(db, e);
    if (!op) {
        imdb_enumdef_free(def);
        return e->code;
    }
    op->code = IMDB_OP_CREATE_ENUM;
    op->edef = def; /* the install takes it */
    return IMDB_OK;
}

int imdb_drop_enum(imdb_db *db, imdb_enum *en, imdb_err *e)
{
    if (enum_ddl_alone(db, "DROP TYPE", e)) return e->code;
    if (en->dropped_at) return imdb_fail(e, IMDB_ERR_NOTFOUND, "type %s was dropped already", en->def->name);
    if (enum_drop_rule(db, en->def, e)) return e->code;
    imdb_op *op = tx_push(db, e);
    if (!op) return e->code;
    op->code = IMDB_OP_DROP_ENUM;
    op->eid = en->def->id;
    return IMDB_OK;
}

int imdb_enum_add_value(imdb_db *db, imdb_enum *en, const char *lab, size_t len, bool if_not_exists, imdb_err *e)
{
    if (enum_ddl_alone(db, "ALTER TYPE", e)) return e->code;
    if (en->dropped_at) return imdb_fail(e, IMDB_ERR_NOTFOUND, "type %s was dropped", en->def->name);
    if (!imdb_enum_label_ok(lab, len))
        return imdb_fail(e, IMDB_ERR_INVALID, "an ENUM label is 0 to %u bytes of UTF-8 without NUL", IMDB_MAX_ENUM_LABEL);
    if (imdb_enumdef_find(en->def, lab, len) >= 0)
        return if_not_exists ? IMDB_OK : imdb_fail_c(e, IMDB_ERR_CONSTRAINT, IMDB_COND_DUPLICATE_OBJECT, "type %s holds that label already", en->def->name);
    imdb_enumdef *nd = NULL;
    if (imdb_enumdef_append(en->def, lab, len, &nd, e)) return e->code;
    char *a = imdb_alloc(len + 1, e);
    imdb_op *op = a ? tx_push(db, e) : NULL;
    if (!op) {
        imdb_free(a);
        imdb_enumdef_free(nd);
        return e->code;
    }
    if (len) memcpy(a, lab, len);
    op->code = IMDB_OP_ENUM_ADD;
    op->eid = en->def->id;
    op->aname = a;
    op->edef = nd; /* the install swaps it in */
    return IMDB_OK;
}

bool imdb_enum_ord_ok(const imdb_db *db, uint32_t eid, int64_t ord)
{
    const imdb_enumdef *d = imdb_enum_def(db, eid);
    return d && ord >= 0 && ord < d->n;
}

int imdb_coldefs_enum_ok(const imdb_db *db, const imdb_schema *s, const imdb_coldef *defs, uint16_t n, imdb_err *e)
{
    for (uint16_t k = 0; k < n; k++)
        if (defs[k].kind == IMDB_DEFK_VALUE && defs[k].col < s->ncols && s->cols[defs[k].col].type == IMDB_T_ENUM &&
            !imdb_enum_ord_ok(db, s->cols[defs[k].col].eid, defs[k].v.i))
            return imdb_fail(e, IMDB_ERR_INVALID, "column %s: its DEFAULT is no label of its ENUM type", s->cols[defs[k].col].name);
    return IMDB_OK;
}

bool imdb_hist_enum_ok(const imdb_schema_hist *h, uint64_t created_at, uint16_t (*count)(const void *arg, uint32_t eid, uint64_t at),
                       const void *arg)
{
    for (uint32_t v = 0; v < h->nvers; v++) {
        const imdb_sver *sv = &h->vers[v];
        for (uint16_t c = 0; c < sv->s.ncols; c++) {
            const imdb_column *col = &sv->s.cols[c];
            if (col->type != IMDB_T_ENUM) continue;
            const imdb_tcol *tc = &h->tcol[sv->pos[c]];
            const imdb_value *d = v == 0                                                            ? &tc->cdef
                                  : sv->akind == IMDB_ALTER_ADD_COLUMN && sv->apos == sv->pos[c] ? &tc->missing
                                  : sv->akind == IMDB_ALTER_SET_DEFAULT && sv->apos == sv->pos[c] ? &sv->adef
                                                                                                  : NULL;
            if (d && !d->null && (d->i < 0 || d->i >= count(arg, col->eid, v ? sv->since : created_at))) return false; /* version 1: since 0 */
        }
    }
    return true;
}

int imdb_enum_row_check(const imdb_db *db, const imdb_schema *s, const imdb_value *vals, imdb_err *e)
{
    for (uint16_t c = 0; c < s->ncols; c++) {
        if (s->cols[c].type != IMDB_T_ENUM || vals[c].null) continue;
        const imdb_enumdef *d = imdb_enum_def(db, s->cols[c].eid);
        if (!d || vals[c].i < 0 || vals[c].i >= d->n)
            return imdb_fail(e, IMDB_ERR_INVALID, "column %s: not a label of its ENUM type", s->cols[c].name);
    }
    return IMDB_OK;
}

/* ---- F2a-2: sequences (design.md §5, Sequences) --------------------------------------------------------------------- */

imdb_sequence *imdb_seq_by_name(imdb_db *db, const char *name)
{
    for (uint32_t i = 0; i < db->nseqs; i++)
        if (!db->seqs[i].dropped_at && strcmp(db->seqs[i].d.name, name) == 0) return &db->seqs[i];
    return NULL;
}

static int seq_reserve(imdb_db *db, imdb_err *e)
{
    if (db->nseqs < db->capseqs) return IMDB_OK;
    if (db->nseqs >= IMDB_MAX_SEQUENCES)
        return imdb_fail(e, IMDB_ERR_LIMIT, "a database holds at most %u sequences, dropped ones counted", IMDB_MAX_SEQUENCES);
    uint32_t cap = db->capseqs ? db->capseqs * 2 : 8;
    if (cap > IMDB_MAX_SEQUENCES) cap = IMDB_MAX_SEQUENCES;
    imdb_sequence *n = imdb_alloc_array(cap, sizeof *n, e);
    if (!n) return e->code;
    if (db->nseqs) memcpy(n, db->seqs, db->nseqs * sizeof *n);
    imdb_free(db->seqs);
    db->seqs = n;
    db->capseqs = cap;
    return IMDB_OK;
}

int imdb_seq_install(imdb_db *db, const imdb_seqdef *d, uint64_t seq, imdb_err *e)
{
    if (seq_reserve(db, e)) return e->code;
    imdb_sequence *s = &db->seqs[db->nseqs++];
    memset(s, 0, sizeof *s);
    s->d = *d;
    s->last = s->base = d->start;
    s->lg_last = s->lg_base = d->start; /* s117: the logged state, as the CREATE leaves it */
    s->created_at = seq;
    s->owner = UINT32_MAX;
    return IMDB_OK;
}

static void seqs_free(imdb_db *db)
{
    imdb_free(db->seqs);
    imdb_free(db->txseq);
    db->seqs = NULL;
    db->txseq = NULL;
    db->nseqs = db->capseqs = db->ntxseq = db->captxseq = 0;
}

int imdb_create_sequence(imdb_db *db, imdb_seqdef *d, imdb_err *e)
{
    if (!db->in_txn) return imdb_fail(e, IMDB_ERR_STATE, "no transaction");
    if (imdb_table_by_name(db, d->name) || imdb_view_by_name(db, d->name) || imdb_seq_by_name(db, d->name) ||
        imdb_enum_by_name(db, d->name)) /* F3g: one name space with the types */
        return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DUPLICATE_TABLE, "a table, view or sequence %s exists already", d->name);
    if (db->log_format >= 2 && (imdb_index_find(db, d->name, NULL) || imdb_key_named(db, d->name))) /* f2keys K1 */
        return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DUPLICATE_TABLE, "relation \"%s\" already exists", d->name);
    d->id = db->nseqs;
    if (!imdb_seqdef_ok(d))
        return imdb_fail(e, IMDB_ERR_INVALID, "sequence %s: MINVALUE below MAXVALUE, START between them, an INCREMENT, all "
                         "within its type", d->name);
    imdb_seqdef *own = imdb_alloc(sizeof *own, e);
    if (!own) return e->code;
    *own = *d;
    imdb_undo u = {.kind = UNDO_SEQ_CREATE, .table = d->id};
    if (imdb_seq_install(db, d, 0, e)) { /* created_at at the commit's install */
        imdb_free(own);
        return e->code;
    }
    imdb_op *op = tx_push(db, e);
    if (!op || undo_push(db, &u, e)) {
        if (op) db->ntx--;
        db->nseqs--;
        imdb_free(own);
        return e->code;
    }
    op->code = IMDB_OP_CREATE_SEQUENCE;
    op->sdef = own;
    op->seq = d->id;
    return IMDB_OK;
}

/* the live write default naming sequence id (IMDB_DEFK_NEXTVAL), or an owner: what DROP SEQUENCE's RESTRICT refuses */
static const imdb_table *seq_named_by(const imdb_db *db, uint32_t id, uint16_t *pos)
{
    for (uint32_t i = 0; i < db->nt; i++) {
        const imdb_table *t = db->t[i];
        if (t->dropped_at || !t->hist.nvers) continue;
        const imdb_sver *v = &t->hist.vers[t->hist.nvers - 1];
        for (uint16_t c = 0; c < v->s.ncols; c++) {
            const imdb_tcol *tc = &t->hist.tcol[v->pos[c]];
            if (tc->wclock >= IMDB_DEFK_IDENTITY_ALWAYS && tc->wclock <= IMDB_DEFK_NEXTVAL && tc->wseq == id) { /* F3d: kind 10 owns none */
                *pos = c;
                return t;
            }
        }
    }
    return NULL;
}

int imdb_drop_sequence(imdb_db *db, imdb_sequence *s, imdb_err *e)
{
    if (!db->in_txn) return imdb_fail(e, IMDB_ERR_STATE, "no transaction");
    if (db->ntx || db->ntxseq) return imdb_fail(e, IMDB_ERR_STATE, "DROP SEQUENCE commits on its own");
    if (s->dropped_at) return imdb_fail(e, IMDB_ERR_NOTFOUND, "sequence %s was dropped already", s->d.name);
    uint16_t c = 0;
    const imdb_table *t = seq_named_by(db, s->d.id, &c);
    if (s->owner != UINT32_MAX || t)
        return imdb_fail(e, IMDB_ERR_INVALID, "column %s of table %s takes its values from sequence %s: drop its DEFAULT, "
                         "the column or the table first", t ? t->s.cols[c].name : "?", t ? t->s.name : "?", s->d.name);
    imdb_op *op = tx_push(db, e);
    if (!op) return e->code;
    op->code = IMDB_OP_DROP_SEQUENCE;
    op->seq = s->d.id;
    return IMDB_OK;
}

static int txseq_add(imdb_db *db, uint32_t id, imdb_err *e)
{
    uint32_t lo = 0, hi = db->ntxseq;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (db->txseq[mid] < id) lo = mid + 1;
        else hi = mid;
    }
    if (lo < db->ntxseq && db->txseq[lo] == id) return IMDB_OK;
    if (db->ntxseq == db->captxseq) {
        uint32_t nc = db->captxseq ? db->captxseq * 2 : 4;
        uint32_t *n = imdb_realloc_array(db->txseq, db->captxseq, nc, sizeof *n, e);
        if (!n) return e->code;
        db->txseq = n;
        db->captxseq = nc;
    }
    memmove(&db->txseq[lo + 1], &db->txseq[lo], (db->ntxseq - lo) * sizeof *db->txseq);
    db->txseq[lo] = id;
    db->ntxseq++;
    return IMDB_OK;
}

int imdb_txseq_load(imdb_db *db, const uint32_t *ids, uint32_t n, imdb_err *e)
{
    for (uint32_t k = 0; k < n; k++)
        if (txseq_add(db, ids[k], e)) return e->code;
    return IMDB_OK;
}

int imdb_seq_next(imdb_db *db, imdb_sequence *s, int64_t *out, imdb_err *e)
{
    if (db->ro_stmt) return imdb_fail(e, IMDB_ERR_READ_ONLY, "cannot execute nextval() in a read-only transaction"); /* slice 3a */
    if (!db->in_txn) return imdb_fail(e, IMDB_ERR_STATE, "nextval outside a transaction");
    if (s->dropped_at) return imdb_fail(e, IMDB_ERR_NOTFOUND, "sequence %s was dropped", s->d.name);
    int64_t v = s->last;
    if (s->called && (__builtin_add_overflow(s->last, s->d.inc, &v) || v > s->d.max || v < s->d.min))
        return imdb_fail(e, IMDB_ERR_LIMIT, "nextval: sequence %s reached its %s value (%lld)", s->d.name,
                         s->d.inc > 0 ? "maximum" : "minimum", (long long)(s->d.inc > 0 ? s->d.max : s->d.min));
    if (txseq_add(db, s->d.id, e)) return e->code;
    s->last = v;
    s->called = true;
    if (db->active && imdb_seq_past(s)) /* s117 part B: a session's block holds it past the log: another's commit carries */
        db->seq_past = true;            /* it; an autocommit statement's own commit logs it, its rollback flags it */
    *out = v;
    return IMDB_OK;
}

int imdb_seq_set(imdb_db *db, imdb_sequence *s, int64_t v, bool called, imdb_err *e)
{
    if (db->ro_stmt) return imdb_fail(e, IMDB_ERR_READ_ONLY, "cannot execute setval() in a read-only transaction"); /* slice 3a */
    if (!db->in_txn) return imdb_fail(e, IMDB_ERR_STATE, "no transaction");
    if (s->dropped_at) return imdb_fail(e, IMDB_ERR_NOTFOUND, "sequence %s was dropped", s->d.name);
    if (v < s->d.min || v > s->d.max)
        return imdb_fail(e, IMDB_ERR_INVALID, "setval: %lld is outside sequence %s's bounds", (long long)v, s->d.name);
    for (uint32_t i = 0; i < db->ntx; i++) /* log.h: a commit of SEQ_SETs, by sequence, one each */
        if (db->tx[i].code != IMDB_OP_SEQ_SET || db->tx[i].seq == s->d.id)
            return imdb_fail(e, IMDB_ERR_STATE, "setval commits on its own, once a sequence");
    imdb_undo u = {.kind = UNDO_SEQ_SET, .table = s->d.id, .vid = (uint64_t)s->last, .prev_head = (uint64_t)s->base,
                   .subj_created = s->called};
    imdb_op *op = tx_push(db, e);
    if (!op || undo_push(db, &u, e)) {
        if (op) db->ntx--;
        return e->code;
    }
    op->code = IMDB_OP_SEQ_SET;
    op->seq = s->d.id;
    op->sval = v;
    op->scalled = called;
    for (uint32_t i = db->ntx - 1; i > 0 && db->tx[i - 1].seq > db->tx[i].seq; i--) { /* by sequence */
        imdb_op t = db->tx[i - 1];
        db->tx[i - 1] = db->tx[i];
        db->tx[i] = t;
    }
    s->last = s->base = v;
    s->called = called;
    return IMDB_OK;
}

bool imdb_seq_mark_ok(const imdb_sequence *s, int64_t mark)
{
    __int128 d = (__int128)mark - s->base;
    return mark >= s->d.min && mark <= s->d.max && (s->d.inc > 0 ? mark >= s->last : mark <= s->last) && d % s->d.inc == 0;
}

bool imdb_seq_past(const imdb_sequence *s)
{
    if (s->dropped_at || !s->called) return false;
    if (!s->lg_called) return true; /* the log's next value is its start (or a setval's), handed out now */
    return s->d.inc > 0 ? s->last > s->lg_last : s->last < s->lg_last;
}

/* s117 part B: the reserve a mark logs for s: IMDB_SEQ_RESERVE increments past the last value handed out, capped at the
 * last value within the bounds its base aligns (every reader takes a mark there: imdb_seq_mark_ok's alignment) */
static int64_t seq_reserve_of(const imdb_sequence *s)
{
    __int128 inc = s->d.inc, r = (__int128)s->last + inc * IMDB_SEQ_RESERVE;
    if (inc > 0) {
        __int128 top = (__int128)s->base + ((__int128)s->d.max - s->base) / inc * inc;
        return (int64_t)(r < top ? r : top);
    }
    __int128 bot = (__int128)s->base - ((__int128)s->base - s->d.min) / -inc * -inc;
    return (int64_t)(r > bot ? r : bot);
}

/* s117 part B: whether this commit logs a mark for s (called): only when a value handed out lies past what the log holds
 * once this commit's own SEQ_SET of s (when it has one) is applied. Its transaction's own draw (own) logs the exact last
 * value, as before part B: the commit exists anyway, and a clean close then has nothing to put back. Another's draw (a
 * block still open, a refused statement's, a rolled-back block's: own false, in a commit of marks alone too) logs the
 * reserve, covering the next IMDB_SEQ_RESERVE draws as well (PostgreSQL's carried record: its busy case, 1 then 34) */
static bool seq_mark_due(const imdb_db *db, const imdb_sequence *s, bool sets, bool own, int64_t *mark)
{
    int64_t lg = s->lg_last;
    bool lgc = s->lg_called;
    for (uint32_t i = 0; sets && i < db->ntx; i++)
        if (db->tx[i].code == IMDB_OP_SEQ_SET && db->tx[i].seq == s->d.id) lg = db->tx[i].sval, lgc = db->tx[i].scalled;
    if (lgc && (s->d.inc > 0 ? s->last <= lg : s->last >= lg)) return false;
    *mark = own ? s->last : seq_reserve_of(s);
    return true;
}

bool imdb_seq_any_past(imdb_db *db)
{
    if (!db->seq_past) return false;
    for (uint32_t i = 0; i < db->nseqs; i++)
        if (imdb_seq_past(&db->seqs[i])) return true;
    db->seq_past = false;
    return false;
}

int imdb_seq_log_reserve(imdb_db *db, imdb_err *e)
{
    if (db->in_txn || db->failed || db->replica || db->read_only || !db->can_sign || !imdb_seq_any_past(db)) return IMDB_OK;
    if (imdb_begin(db, e)) return e->code;
    return imdb_commit(db, e); /* commit_body marks every sequence past its reserve: a commit of marks alone */
}

/* s117 part B, the clean close: every live sequence whose state is not the log's (its reserve unspent, or a value handed
 * out past it) gets its exact state back by one commit of SEQ_SETs, setval(last, called) (op 27 takes a value below the
 * last mark; op 26 never does): a clean restart goes on at the next value, no gap (PostgreSQL's answer across its clean
 * restart). The writer's own state is left as it is (the handle closes). Never on a handle that cannot write (failed,
 * read-only, a replica, an open that failed: open_done); a fenced writer not yet told is refused by the commit's own
 * fence check before anything is written */
static bool seq_close_due(const imdb_db *db)
{
    if (!db->open_done || db->in_txn || db->failed || db->replica || db->read_only || !db->can_sign) return false;
    for (uint32_t i = 0; i < db->nseqs; i++) {
        const imdb_sequence *s = &db->seqs[i];
        if (!s->dropped_at && (s->last != s->lg_last || s->called != s->lg_called || s->base != s->lg_base)) return true;
    }
    return false;
}

static int seq_close_exact(imdb_db *db, imdb_err *e)
{
    if (imdb_begin(db, e)) return e->code;
    for (uint32_t i = 0; i < db->nseqs; i++) { /* by sequence, one each (log.h) */
        const imdb_sequence *s = &db->seqs[i];
        if (s->dropped_at || (s->last == s->lg_last && s->called == s->lg_called && s->base == s->lg_base)) continue;
        imdb_op *op = tx_push(db, e);
        if (!op) {
            imdb_rollback(db);
            return e->code;
        }
        op->code = IMDB_OP_SEQ_SET;
        op->seq = s->d.id;
        op->sval = s->last;
        op->scalled = s->called;
    }
    return imdb_commit(db, e);
}

/* op 23's sequence kinds (replay and the statement): an IDENTITY's sequence made in this commit (created_at == seq; 0
 * at the statement), live and not owned yet, becomes the column's; a NEXTVAL's live */
int imdb_seq_own(imdb_db *db, uint32_t table, const imdb_coldef *defs, uint16_t n, uint64_t seq, imdb_err *e)
{
    for (uint16_t k = 0; k < n; k++) {
        const imdb_coldef *d = &defs[k];
        if (d->kind < IMDB_DEFK_IDENTITY_ALWAYS || d->kind > IMDB_DEFK_NEXTVAL) continue; /* F2c: kind 9 names none */
        imdb_sequence *s = d->seq < db->nseqs ? &db->seqs[d->seq] : NULL;
        bool ident = d->kind != IMDB_DEFK_NEXTVAL;
        if (!s || s->dropped_at || (ident && (s->created_at != seq || s->owner != UINT32_MAX)))
            return imdb_fail(e, IMDB_ERR_CORRUPT, "a column DEFAULT of a sequence that is not %s",
                             ident ? "made with its table" : "live");
        if (ident) {
            s->owner = table;
            s->owner_pos = d->col;
        }
    }
    return IMDB_OK;
}

/* the sequences a table (pos UINT16_MAX: every column) or one of its columns owns die with it, at its commit */
void imdb_seq_drop_owned(imdb_db *db, uint32_t table, uint16_t pos, uint64_t seq)
{
    for (uint32_t i = 0; i < db->nseqs; i++) {
        imdb_sequence *s = &db->seqs[i];
        if (!s->dropped_at && s->owner == table && (pos == UINT16_MAX || s->owner_pos == pos)) s->dropped_at = seq;
    }
}

/* replay's ops 24 to 27: op 24 in id order with a free name, op 25 of a live sequence nothing names, op 26 a mark
 * within the bounds, from the last setval in the increment's direction and aligned, op 27 within the bounds */
int imdb_seq_apply(imdb_db *db, const imdb_op *o, uint64_t seq, imdb_err *e)
{
    unsigned long long sq = (unsigned long long)seq;
    if (o->code == IMDB_OP_CREATE_SEQUENCE) {
        const imdb_seqdef *d = o->sdef;
        if (d->id != db->nseqs || imdb_table_by_name(db, d->name) || imdb_view_by_name(db, d->name) ||
            imdb_seq_by_name(db, d->name))
            return imdb_fail(e, IMDB_ERR_CORRUPT, "commit %llu: CREATE SEQUENCE out of sequence or of a name taken", sq);
        return imdb_seq_install(db, d, seq, e);
    }
    imdb_sequence *s = o->seq < db->nseqs ? &db->seqs[o->seq] : NULL;
    if (!s || s->dropped_at) return imdb_fail(e, IMDB_ERR_CORRUPT, "commit %llu: a sequence op of no live sequence", sq);
    uint16_t c = 0;
    switch (o->code) {
    case IMDB_OP_DROP_SEQUENCE:
        if (s->owner != UINT32_MAX || seq_named_by(db, s->d.id, &c))
            return imdb_fail(e, IMDB_ERR_CORRUPT, "commit %llu: DROP SEQUENCE of a sequence a column takes values from", sq);
        s->dropped_at = seq;
        return IMDB_OK;
    case IMDB_OP_SEQ_ADVANCE:
        if (!imdb_seq_mark_ok(s, o->sval))
            return imdb_fail(e, IMDB_ERR_CORRUPT, "commit %llu: sequence %s's mark goes back, past its bounds or off its "
                             "increment", sq, s->d.name);
        s->last = o->sval;
        s->called = true;
        s->lg_last = o->sval, s->lg_called = true; /* s117: replayed, so logged */
        return IMDB_OK;
    default: /* SEQ_SET */
        if (o->sval < s->d.min || o->sval > s->d.max)
            return imdb_fail(e, IMDB_ERR_CORRUPT, "commit %llu: setval past sequence %s's bounds", sq, s->d.name);
        s->last = s->base = o->sval;
        s->called = o->scalled;
        s->lg_last = s->lg_base = o->sval, s->lg_called = o->scalled;
        return IMDB_OK;
    }
}

int imdb_expire_op(imdb_db *db, uint32_t table, uint64_t before, imdb_err *e)
{
    if (!db->in_txn) return imdb_fail(e, IMDB_ERR_STATE, "no transaction");
    if (table >= db->nt) return imdb_fail(e, IMDB_ERR_INVALID, "EXPIRE of table %u: no such table", table);
    imdb_op *op = tx_push(db, e);
    if (!op) return e->code;
    op->code = IMDB_OP_EXPIRE;
    op->table = table;
    op->purge_before = before; /* the horizon from the commit (install) */
    return IMDB_OK;
}

/* ---- CREATE INDEX / DROP INDEX: the definitions (the ordered structure is lake-independent and
 * derived, built from them) -------------------------------------------------------------------- */

imdb_table *imdb_index_find(const imdb_db *db, const char *name, uint32_t *pos)
{
    for (uint32_t i = 0; i < db->nt; i++) /* a dropped table's index names are free again (1f) */
        for (uint32_t k = 0; !db->t[i]->dropped_at && k < db->t[i]->nidx; k++)
            if (strcmp(db->t[i]->idx[k].d.name, name) == 0) {
                if (pos) *pos = k;
                return db->t[i];
            }
    return NULL;
}

bool imdb_index_def_ok(const imdb_index_def *d, const imdb_schema *s, int format)
{
    if (!d->name[0] || !imdb_index_flags_ok(d->flags, format) || !d->ncols || d->ncols > IMDB_MAX_INDEX_COLS) return false;
    for (uint8_t i = 0; i < d->ncols; i++) {
        if (d->cols[i] >= s->ncols) return false;
        const imdb_column *c = &s->cols[d->cols[i]]; /* F3e, F3f: no index on a 16-byte value yet (deferred.md D25, D26) */
        if (imdb_col_fixed16(c)) return false;
        for (uint8_t j = 0; j < i; j++)
            if (d->cols[i] == d->cols[j]) return false;
    }
    return true;
}

int imdb_index_add(imdb_table *t, const imdb_index_def *d, imdb_err *e)
{
    if (t->nidx >= IMDB_MAX_INDEXES)
        return imdb_fail(e, IMDB_ERR_LIMIT, "table %s has %u indexes already", t->s.name, IMDB_MAX_INDEXES);
    uint32_t p = 0;
    while (p < t->nidx && strcmp(t->idx[p].d.name, d->name) < 0) p++;
    memmove(&t->idx[p + 1], &t->idx[p], (t->nidx - p) * sizeof *t->idx);
    memset(&t->idx[p], 0, sizeof t->idx[p]);
    t->idx[p].d = *d;
    t->nidx++;
    return IMDB_OK;
}

/* ---- unique indexes: each full key's chain of versions (db.h imdb_index.ux) --------------------
 * The map holds a key's newest version, prev links each version to the one before it with the
 * same key. A chain holds the versions live when the structure was built (CREATE UNIQUE INDEX, the
 * replayed op, a snapshot open, the rebuild after ERASE or a purge) and every version indexed
 * after, so no two of its versions were ever live at once (any overlap would fall where the key
 * is enforced): the newest committed version is the only one that can be live. */
typedef struct imdb_uidx {
    imdb_hmap map;
    /* the links of the vids from base on: the version before each in its chain, or IMDB_NONE. A link is read only
     * for a version not yet committed (unique_check's walk stops at the first committed version it meets, and a
     * rollback unlinks only a pending one), so a version taking its link first drops those of the versions
     * committed before it: the links follow the open transaction's writes, not the history (stage 3b) */
    uint64_t *prev;
    uint64_t base, n, cap;
} imdb_uidx;

static bool uprev_has(const imdb_uidx *u, uint64_t vid)
{
    return vid >= u->base && vid - u->base < u->n;
}

static uint64_t *uprev(const imdb_uidx *u, uint64_t vid)
{
    return &u->prev[vid - u->base];
}

/* the next version in vid's chain (IMDB_NONE: none, or vid is committed and its link was dropped) */
static uint64_t uprev_next(const imdb_uidx *u, uint64_t vid)
{
    return uprev_has(u, vid) ? *uprev(u, vid) : IMDB_NONE;
}

static void unique_free(imdb_uidx *u)
{
    imdb_hmap_free(&u->map); /* wipes the key copies: a key may be an erased value */
    imdb_free(u->prev);
    memset(u, 0, sizeof *u);
}

void imdb_index_remove(imdb_table *t, uint32_t pos)
{
    imdb_index *ix = &t->idx[pos];
    if (ix->ox) {
        imdb_oidx_free(ix->ox);
        imdb_free(ix->ox);
    }
    if (ix->ux) {
        unique_free(ix->ux);
        imdb_free(ix->ux);
    }
    memmove(&t->idx[pos], &t->idx[pos + 1], (t->nidx - pos - 1) * sizeof *t->idx);
    t->nidx--;
    memset(&t->idx[t->nidx], 0, sizeof t->idx[t->nidx]);
}

/* the index's columns picked from a row's values (indexed by column); false: one is NULL, and a
 * NULL in any column exempts the row from the key (as SQL's UNIQUE) */
static bool ukey_vals(const imdb_index *ix, const imdb_value *row, imdb_value *v)
{
    for (uint8_t c = 0; c < ix->d.ncols; c++) {
        v[c] = row[ix->d.cols[c]];
        if (v[c].null) return false;
    }
    return true;
}

/* the same from version vid */
static bool ukey_vals_version(imdb_table *t, uint64_t vid, const imdb_index *ix, imdb_value *v)
{
    for (uint8_t c = 0; c < ix->d.ncols; c++)
        if (imdb_version_key(t, vid, ix->d.cols[c], &v[c]) != IMDB_OK || v[c].null) return false;
    return true;
}

/* The map's key for those values: one non-TEXT value as its int64, one TEXT as itself, several
 * as one byte string, their canonical encoding (each int64 in 8 bytes, each TEXT as a u32 length
 * and its bytes), built in b and checked (a short key would be another key). */
static int ukey(const imdb_index *ix, const imdb_value *v, imdb_buf *b, imdb_value *out, imdb_err *e)
{
    if (ix->d.ncols == 1) {
        *out = imdb_type_bytes(v[0].type) ? v[0] : (imdb_value){.type = IMDB_T_INT64, .i = v[0].i};
        return IMDB_OK;
    }
    b->len = 0;
    for (uint8_t c = 0; c < ix->d.ncols; c++) {
        if (imdb_type_bytes(v[c].type)) {
            uint32_t l = v[c].type == IMDB_T_CHAR ? imdb_char_strip(v[c].s, v[c].len) : v[c].len; /* format 2: stripped */
            imdb_buf_put_u32(b, l);
            imdb_buf_put(b, v[c].s, l);
        } else {
            imdb_buf_put_u64(b, (uint64_t)v[c].i);
        }
    }
    if (imdb_buf_check(b, e)) return e->code;
    *out = (imdb_value){.type = IMDB_T_TEXT, .s = b->p, .len = (uint32_t)b->len};
    return IMDB_OK;
}

/* a link slot for vid, the newest version (IMDB_NONE in every new slot): the links of the versions committed
 * before it go first (a version is pending while its begin is vid's; pending versions are the newest), then the
 * room doubles from 16 as needed */
static int unique_reserve(imdb_table *t, imdb_uidx *u, uint64_t vid, imdb_err *e)
{
    uint64_t pend = imdb_vh(t, vid)->begin, drop = 0;
    while (drop < u->n && u->base + drop < vid &&
           (!imdb_v_held(t, u->base + drop) || imdb_vh(t, u->base + drop)->begin != pend))
        drop++;
    if (drop) {
        memmove(u->prev, u->prev + drop, (size_t)(u->n - drop) * sizeof *u->prev);
        u->base += drop;
        u->n -= drop;
    }
    if (!u->n || vid < u->base) { /* below base: every slot left is a rolled-back vid's (vid is the newest) */
        u->base = vid;
        u->n = 0;
    }
    uint64_t need = vid - u->base + 1;
    if (need > u->cap) {
        uint64_t nc = u->cap ? u->cap * 2 : 16;
        if (nc < need) nc = need;
        uint64_t *p = imdb_realloc_array(u->prev, u->cap, nc, sizeof *p, e);
        if (!p) return e->code;
        u->prev = p;
        u->cap = nc;
    }
    for (; u->n < need; u->n++) u->prev[u->n] = IMDB_NONE;
    return IMDB_OK;
}

/* a unique index's map, into u, from the versions live now (a live one is never evicted, stage 3b) */
static int unique_build_into(imdb_table *t, const imdb_index *ix, imdb_uidx *u, imdb_err *e)
{
    unique_free(u);
    uint8_t kt = ix->d.ncols == 1 && !imdb_type_bytes(t->s.cols[ix->d.cols[0]].type) ? IMDB_T_INT64 : IMDB_T_TEXT;
    if (imdb_hmap_init(&u->map, kt, e)) return e->code;
    imdb_buf b;
    imdb_buf_init(&b);
    int rc = IMDB_OK;
    imdb_segment *prev = NULL;
    for (uint64_t vid = imdb_v_next(t, 0); vid < t->nver && !rc; vid = imdb_v_next(t, vid + 1)) {
        const imdb_version *v = imdb_vh(t, vid);
        walk_leave(t, vid, &prev);
        imdb_value vals[IMDB_MAX_INDEX_COLS], k;
        if (v->end != IMDB_LIVE || !ukey_vals_version(t, vid, ix, vals)) continue;
        if ((rc = ukey(ix, vals, &b, &k, e))) break;
        if (imdb_hmap_get(&u->map, &k))
            rc = imdb_fail_c(e, IMDB_ERR_CONSTRAINT, IMDB_COND_UNIQUE_VIOLATION, "table %s holds a key of unique index %s twice", t->s.name, ix->d.name);
        else /* committed: its chain begins with it, and no link of it is ever read */
            rc = imdb_hmap_put(&u->map, &k, vid, e);
    }
    imdb_buf_wipe_free(&b);
    if (prev) imdb_seg_release_one(prev);
    return rc;
}

int imdb_index_unique_build(imdb_table *t, imdb_index *ix, imdb_err *e)
{
    if (!(ix->d.flags & IMDB_INDEX_UNIQUE)) return IMDB_OK;
    if (!ix->ux && !(ix->ux = imdb_alloc(sizeof *ix->ux, e))) return e->code;
    return unique_build_into(t, ix, ix->ux, e);
}

/* version vid joins its key's chain (imdb_index_version) */
static int unique_link(imdb_table *t, imdb_index *ix, uint64_t vid, imdb_err *e)
{
    imdb_uidx *u = ix->ux;
    imdb_value vals[IMDB_MAX_INDEX_COLS], k;
    if (!ukey_vals_version(t, vid, ix, vals)) return IMDB_OK;
    if (unique_reserve(t, u, vid, e)) return e->code;
    imdb_buf b;
    imdb_buf_init(&b);
    int rc = ukey(ix, vals, &b, &k, e);
    if (!rc) {
        uint64_t *head = imdb_hmap_get(&u->map, &k);
        *uprev(u, vid) = head ? *head : IMDB_NONE;
        rc = imdb_hmap_put(&u->map, &k, vid, e);
    }
    imdb_buf_wipe_free(&b);
    return rc;
}

/* the newest version leaves its chain again (rollback) */
static void unique_unlink_newest(imdb_table *t, imdb_index *ix, uint64_t vid)
{
    imdb_uidx *u = ix->ux;
    imdb_value vals[IMDB_MAX_INDEX_COLS], k;
    if (!uprev_has(u, vid) || !ukey_vals_version(t, vid, ix, vals)) return;
    imdb_buf b;
    imdb_buf_init(&b);
    imdb_err e2 = {0};
    if (ukey(ix, vals, &b, &k, &e2) == IMDB_OK) {
        uint64_t *head = imdb_hmap_get(&u->map, &k);
        if (head && *head == vid) {
            if (*uprev(u, vid) == IMDB_NONE) imdb_hmap_del(&u->map, &k);
            else *head = *uprev(u, vid);
        }
    }
    *uprev(u, vid) = IMDB_NONE;
    imdb_buf_wipe_free(&b);
}

/* A write's new row against the table's unique indexes. Only live versions block: the writer's
 * own (CONSTRAINT), a committed one it can see (CONSTRAINT) or one committed after its snapshot
 * (CONFLICT, as for the primary key, so that a retry sees it). The walk stops at the first
 * committed version that is not live: no older one in the chain is. */
static int unique_check(imdb_db *db, imdb_table *t, const uint8_t *row, size_t len, imdb_err *e)
{
    uint64_t snap = 0, pend = 0;
    imdb_txn_write_view(db, &snap, &pend);
    imdb_value rv[IMDB_MAX_COLS];
    bool decoded = false;
    int rc = IMDB_OK;
    imdb_buf b;
    imdb_buf_init(&b);
    for (uint32_t k = 0; k < t->nidx && !rc; k++) {
        imdb_index *ix = &t->idx[k];
        if (!ix->ux) continue;
        if (!decoded) {
            for (uint16_t c = 0; c < t->s.ncols; c++) imdb_row_get(&t->s, row, len, c, &rv[c]);
            decoded = true;
        }
        imdb_value vals[IMDB_MAX_INDEX_COLS], key;
        if (!ukey_vals(ix, rv, vals)) continue;
        if ((rc = ukey(ix, vals, &b, &key, e))) break;
        uint64_t *head = imdb_hmap_get(&ix->ux->map, &key);
        for (uint64_t vid = head ? *head : IMDB_NONE; vid != IMDB_NONE && !rc; vid = uprev_next(ix->ux, vid)) {
            const imdb_version *v = imdb_vh(t, vid);
            bool own = v->begin > db->seq;
            if (v->end == IMDB_LIVE && (own || v->begin <= snap))
                rc = imdb_fail_c(e, IMDB_ERR_CONSTRAINT, IMDB_COND_UNIQUE_VIOLATION, "duplicate key in unique index %s (table %s)", ix->d.name,
                               t->s.name);
            else if (v->end == IMDB_LIVE)
                rc = imdb_fail(e, IMDB_ERR_CONFLICT,
                               "could not serialize access: a concurrent commit inserted the same key in unique index "
                               "%s; retry the transaction",
                               ix->d.name);
            else if (!own)
                break;
        }
    }
    imdb_buf_wipe_free(&b);
    return rc;
}

/* f2keys K3 (format 2): ON CONFLICT's arbiter on a keyless table, unique index ix: the live version holding row's key in it
 * (row by column). One the statement's view sees is *vid; one it does not (committed after its snapshot) a CONFLICT, as
 * unique_check's insert would meet it (a retry sees it). An ended version never arbitrates (PostgreSQL's: a deleted row's key
 * is free), so the rule reads live versions alone, which no eviction takes (stage 3b: invisible). A NULL in the key: none */
int imdb_unique_lookup(imdb_db *db, imdb_table *t, uint32_t ix, const imdb_value *row, uint64_t snap, uint64_t pend, uint64_t *vid,
                       imdb_err *e)
{
    *vid = IMDB_NONE;
    imdb_index *x = ix < t->nidx ? &t->idx[ix] : NULL;
    imdb_value vals[IMDB_MAX_INDEX_COLS], key;
    if (!x || !x->ux || !ukey_vals(x, row, vals)) return IMDB_OK;
    imdb_buf b;
    imdb_buf_init(&b);
    int rc = ukey(x, vals, &b, &key, e);
    uint64_t *head = rc ? NULL : imdb_hmap_get(&x->ux->map, &key);
    for (uint64_t v = head ? *head : IMDB_NONE; v != IMDB_NONE && !rc; v = uprev_next(x->ux, v)) {
        const imdb_version *ver = imdb_vh(t, v);
        if (ver->end != IMDB_LIVE) {
            if (ver->begin <= db->seq) break; /* committed and ended: no older one in the chain is live */
            continue;
        }
        if (imdb_visible_at(ver, snap, pend)) *vid = v;
        else rc = imdb_fail(e, IMDB_ERR_CONFLICT, "could not serialize access: a concurrent commit holds the key of unique index %s; "
                            "retry the transaction", x->d.name);
        break;
    }
    imdb_buf_wipe_free(&b);
    return rc;
}

int imdb_index_unique_replay(imdb_table *t, const imdb_value *row, uint64_t seq, imdb_err *e)
{
    int rc = IMDB_OK;
    imdb_buf b;
    imdb_buf_init(&b);
    for (uint32_t k = 0; k < t->nidx && !rc; k++) {
        imdb_index *ix = &t->idx[k];
        imdb_value vals[IMDB_MAX_INDEX_COLS], key;
        if (!ix->ux || !ukey_vals(ix, row, vals)) continue;
        if ((rc = ukey(ix, vals, &b, &key, e))) break;
        uint64_t *head = imdb_hmap_get(&ix->ux->map, &key);
        if (head && imdb_vh(t, *head)->end == IMDB_LIVE)
            rc = imdb_fail(e, IMDB_ERR_CORRUPT, "commit %llu: a duplicate key in unique index %s (table %s)",
                           (unsigned long long)seq, ix->d.name, t->s.name);
    }
    imdb_buf_wipe_free(&b);
    return rc;
}

uint64_t imdb_index_unique_bytes(const imdb_index *ix)
{
    const imdb_uidx *u = ix->ux;
    return u ? u->map.cap * sizeof *u->map.slots + u->map.key_bytes + u->cap * sizeof *u->prev : 0;
}

bool imdb_index_key_of(const imdb_value *v, uint64_t *key)
{
    if (v->null) return false;
    if (imdb_type_bytes(v->type)) { /* the prefix keeps the order (F3d: a BYTEA's NULs too: a shorter value pads with 0) */
        uint64_t k = 0;
        uint32_t l = v->type == IMDB_T_CHAR ? imdb_char_strip(v->s, v->len) : v->len; /* format 2: a CHAR's stripped prefix */
        for (uint32_t i = 0; i < 8; i++) k = k << 8 | (i < l ? v->s[i] : 0);
        *key = k;
    } else { /* every other type is an order-preserving int64 (FLOAT64's key included) */
        *key = (uint64_t)v->i ^ (1ull << 63);
    }
    return true;
}

/* Every read the index serves has an equality or a range on its first column, which a NULL never
 * satisfies, so a version whose first column is NULL is left out. Not one whose later column is:
 * a query on the first columns alone must find it. That NULL takes the lowest word, 0, which the
 * type's lowest value (or an empty TEXT prefix) shares, so the version may be an extra candidate,
 * checked against every predicate like a TEXT prefix's; index-only never reads such a word as a
 * value (in_key in sql_exec.c). */
bool imdb_index_version_key(imdb_table *t, uint64_t vid, const imdb_index *ix, uint64_t *key)
{
    for (uint8_t c = 0; c < ix->d.ncols; c++) {
        imdb_value v;
        if (imdb_version_key(t, vid, ix->d.cols[c], &v) != IMDB_OK) return false;
        if (!imdb_index_key_of(&v, &key[c])) {
            if (c == 0) return false;
            key[c] = 0;
        }
    }
    return true;
}
/* a held version the memory window lets go at floor (stage 3b): ended at or before it and in a segment (so the lake
 * holds its row), not a stub awaiting its ERASE (a replica's: its authorisation reads the store); floor 0: none */
static bool evictable(const imdb_version *v, uint64_t floor)
{
    return floor && v->end != IMDB_LIVE && v->end <= floor && (v->flags & IMDB_V_SEG) && !(v->flags & IMDB_V_PENDING_AUTH);
}

/* one index's ordered structure, into ox, over versions [0, idx_upto) held and not evictable at floor: not stubs,
 * not purged, no NULL first column */
static int oidx_build_from(imdb_table *t, const imdb_index *ix, uint64_t floor, imdb_oidx *ox, imdb_err *e)
{
    size_t w = (size_t)ix->d.ncols + 1;
    uint64_t held = 0; /* the versions still present, not every vid the table had (RETIRE) */
    for (uint64_t vid = imdb_v_next(t, 0); vid < t->idx_upto; vid = imdb_v_next(t, vid + 1))
        held += !evictable(imdb_vh(t, vid), floor);
    uint64_t *all = imdb_alloc_array(held ? held : 1, imdb_oidx_entry_bytes(ix->d.ncols), e);
    if (!all) return e->code;
    uint64_t n = 0;
    imdb_segment *prev = NULL;
    for (uint64_t vid = imdb_v_next(t, 0); vid < t->idx_upto; vid = imdb_v_next(t, vid + 1)) {
        walk_leave(t, vid, &prev);
        if (!evictable(imdb_vh(t, vid), floor) && imdb_index_version_key(t, vid, ix, all + n * w))
            all[n++ * w + ix->d.ncols] = vid;
    }
    if (prev) imdb_seg_release_one(prev);
    return imdb_oidx_build(ox, all, n, e); /* takes all over */
}

/* one index's ordered structure over versions [0, idx_upto): not stubs, not purged, no NULL column */
static int index_build(imdb_table *t, imdb_index *ix, imdb_err *e)
{
    if (!ix->ox) {
        if (!(ix->ox = imdb_alloc(sizeof *ix->ox, e))) return e->code;
        imdb_oidx_init(ix->ox, ix->d.ncols);
    }
    return oidx_build_from(t, ix, 0, ix->ox, e);
}

int imdb_index_build_all(imdb_db *db, imdb_err *e)
{
    for (uint32_t i = 0; i < db->nt; i++) {
        imdb_table *t = db->t[i];
        t->idx_upto = t->nver;
        for (uint32_t k = 0; k < t->nidx; k++)
            if (index_build(t, &t->idx[k], e)) return e->code;
    }
    return IMDB_OK;
}

void imdb_index_catch_up(imdb_db *db)
{
    if (db->replaying) return; /* the open builds them at its end */
    for (uint32_t i = 0; i < db->nt && !db->failed; i++) {
        imdb_table *t = db->t[i];
        for (uint64_t vid = t->idx_upto; vid < t->nver && t->nidx && !db->failed; vid++)
            for (uint32_t k = 0; k < t->nidx; k++) {
                uint64_t key[IMDB_MAX_INDEX_COLS];
                if (!imdb_index_version_key(t, vid, &t->idx[k], key)) continue;
                imdb_err e2 = {0};
                if (imdb_oidx_insert(t->idx[k].ox, key, vid, &e2)) {
                    db->failed = true;
                    snprintf(db->warning, sizeof db->warning, "index %s could not take a committed version (%s); reopen",
                             t->idx[k].d.name, e2.msg);
                    break;
                }
            }
        t->idx_upto = t->nver;
    }
}

void imdb_index_rebuild_table(imdb_db *db, imdb_table *t)
{
    /* the unique chains even in a replay: the checks after it need them, and their keys may be
     * erased values (the rebuild wipes the old map) */
    for (uint32_t k = 0; k < t->nidx && !db->failed; k++) {
        imdb_err e2 = {0};
        if (imdb_index_unique_build(t, &t->idx[k], &e2)) {
            db->failed = true;
            snprintf(db->warning, sizeof db->warning, "index %s could not be rebuilt (%s); reopen", t->idx[k].d.name,
                     e2.msg);
        }
    }
    if (db->replaying || !t->nidx) return; /* the ordered structures: the open builds them at its end */
    t->idx_upto = t->nver;
    for (uint32_t k = 0; k < t->nidx && !db->failed; k++) {
        imdb_err e2 = {0};
        if (index_build(t, &t->idx[k], &e2)) {
            db->failed = true;
            snprintf(db->warning, sizeof db->warning, "index %s could not be rebuilt (%s); reopen", t->idx[k].d.name,
                     e2.msg);
        }
    }
}

/* ---- the memory window (stage 3b) ------------------------------------------------------------- */

/* An eviction goes by vid alone (stage 3c-1 (b2)): no key is read, so no segment's image is loaded. */
typedef struct evict_ctx {
    const imdb_table *t;
    uint64_t floor;
} evict_ctx;

/* an ordered index entry stays while its version does: held and not leaving (what oidx_build_from makes) */
static bool ev_entry(void *ctx, uint64_t vid)
{
    const evict_ctx *c = ctx;
    return imdb_v_held(c->t, vid) && !evictable(imdb_vh(c->t, vid), c->floor);
}

/* A key of the PK map stays unless its newest version leaves; then its whole chain does: each older version of the
 * key ended at or before the newer one began (a key has one version at a time), so at or before the floor, and is in
 * a segment too (a CHECKPOINT flushes the whole memtable, so a flushed newest version means every older, smaller vid
 * is flushed). */
static bool ev_pk(void *ctx, uint64_t head)
{
    const evict_ctx *c = ctx;
    return !evictable(imdb_vh(c->t, head), c->floor);
}

/* a key of a unique map stays while its newest version is live: what unique_build_into makes from the live versions
 * (a key's live version is its newest; a live version never leaves) */
static bool ev_unique(void *ctx, uint64_t head)
{
    const evict_ctx *c = ctx;
    return imdb_v_held(c->t, head) && imdb_vh(c->t, head)->end == IMDB_LIVE;
}

/* a subject stays while its list holds a version, or was empty before this pass: a list this pass emptied keeps its
 * array until after the prune (an ERASE's rebuild keeps stubs out of the lists, so none is a stub's) */
static bool ev_subject(void *ctx, uint64_t idx)
{
    const evict_ctx *c = ctx;
    const imdb_vlist *l = &c->t->subj_lists[idx];
    return l->n || !l->v;
}

#ifdef IMDB_STORE_CHECKS
static bool oidx_same(const imdb_oidx *a, const imdb_oidx *b)
{
    uint64_t eb = imdb_oidx_entry_bytes(a->nk);
    if (a->nk != b->nk || a->nbuf != b->nbuf || (a->nbuf && memcmp(a->buf, b->buf, a->nbuf * eb) != 0)) return false;
    for (int i = 0; i < IMDB_OIDX_LEVELS; i++)
        if (!a->run[i] != !b->run[i] || (a->run[i] && memcmp(a->run[i], b->run[i], ((uint64_t)IMDB_OIDX_BASE << i) * eb)))
            return false;
    return true;
}

/* the checked builds: the filtered structure is the one the keys would make, where every held version's image is in
 * memory (never a load: the point of the filter) */
static void evict_check(imdb_table *t, uint64_t floor, imdb_oidx **nox)
{
    for (uint64_t vid = imdb_v_next(t, 0); vid < t->nver; vid = imdb_v_next(t, vid + 1)) {
        const imdb_version *v = imdb_vh(t, vid);
        if ((v->flags & IMDB_V_SEG) && (v->seg >= t->nseg || !imdb_seg_resident(t, t->seg[v->seg]))) return;
    }
    for (uint32_t k = 0; k < t->nidx; k++) {
        if (!nox[k]) continue;
        imdb_oidx chk;
        imdb_oidx_init(&chk, t->idx[k].d.ncols);
        imdb_err ce = {0};
        if (oidx_build_from(t, &t->idx[k], floor, &chk, &ce) == IMDB_OK && !oidx_same(&chk, nox[k])) {
            fprintf(stderr, "imagedb: eviction filtered index %s into what its keys do not make\n", t->idx[k].d.name);
            abort();
        }
        imdb_oidx_free(&chk);
    }
}
#endif

/* One table's versions evictable at floor leave memory. Its new ordered structures are made first, filtered from the
 * old ones by vid, so a failure leaves the table as it was; the rest allocates nothing and reads no key: the PK map's
 * keys whose newest version leaves go, so do the unique maps' keys whose newest version is not live (their links
 * too: only a pending write reads one, and none is), the versions leave the store, chains are cut where they reach
 * one gone, the subject lists drop them (a subject left with none leaves the index), the new structures replace the
 * old (wiped), the chunks are compacted. */
static int evict_table(imdb_table *t, uint64_t floor, imdb_err *e)
{
    uint64_t n = 0;
    for (uint64_t vid = imdb_v_next(t, 0); vid < t->nver; vid = imdb_v_next(t, vid + 1)) n += evictable(imdb_vh(t, vid), floor);
    if (!n) return IMDB_OK;
    evict_ctx c = {t, floor};
    imdb_oidx *nox[IMDB_MAX_INDEXES] = {0};
    int rc = IMDB_OK;
    for (uint32_t k = 0; k < t->nidx && !rc; k++) {
        const imdb_index *ix = &t->idx[k];
        if (!ix->ox) continue;
        if (!(nox[k] = imdb_alloc(sizeof *nox[k], e))) {
            rc = e->code;
        } else {
            imdb_oidx_init(nox[k], ix->d.ncols);
            rc = imdb_oidx_filter_into(ix->ox, ev_entry, &c, nox[k], e);
        }
    }
    if (rc) {
        for (uint32_t k = 0; k < IMDB_MAX_INDEXES; k++)
            if (nox[k]) {
                imdb_oidx_free(nox[k]);
                imdb_free(nox[k]);
            }
        return rc;
    }
#ifdef IMDB_STORE_CHECKS
    evict_check(t, floor, nox);
#endif
    imdb_hmap_prune(&t->pk, ev_pk, &c); /* before the versions leave: it reads their entries */
    for (uint32_t k = 0; k < t->nidx; k++) {
        imdb_uidx *u = t->idx[k].ux;
        if (!u) continue;
        imdb_hmap_prune(&u->map, ev_unique, &c);
        imdb_free(u->prev);
        u->prev = NULL;
        u->base = u->n = u->cap = 0;
    }
    for (uint64_t vid = imdb_v_next(t, 0); vid < t->nver; vid = imdb_v_next(t, vid + 1)) {
        imdb_version *v = imdb_vh(t, vid);
        if (!evictable(v, floor)) continue;
        memset(v, 0, sizeof *v); /* its row is the lake's: nothing of it stays here */
        v->flags = IMDB_V_GONE;
        t->nheld--;
    }
    for (uint64_t vid = imdb_v_next(t, 0); vid < t->nver; vid = imdb_v_next(t, vid + 1)) {
        imdb_version *v = imdb_vh(t, vid);
        if (v->pk_prev != IMDB_NONE && !imdb_v_held(t, v->pk_prev)) v->pk_prev = IMDB_NONE;
    }
    for (uint32_t i = 0; i < t->nsubj; i++) {
        imdb_vlist *l = &t->subj_lists[i];
        uint32_t m = 0;
        for (uint32_t j = 0; j < l->n; j++)
            if (imdb_v_held(t, l->v[j])) l->v[m++] = l->v[j];
        l->n = m;
    }
    imdb_hmap_prune(&t->subj, ev_subject, &c); /* wipes the stored subjects */
    for (uint32_t i = 0; i < t->nsubj; i++) {
        imdb_vlist *l = &t->subj_lists[i];
        if (l->n || !l->v) continue;
        imdb_free(l->v);
        memset(l, 0, sizeof *l);
    }
    for (uint32_t k = 0; k < t->nidx; k++) {
        imdb_index *ix = &t->idx[k];
        if (nox[k]) {
            imdb_oidx_free(ix->ox);
            imdb_free(ix->ox);
            ix->ox = nox[k];
        }
    }
    imdb_ver_compact(t);
    return IMDB_OK;
}

/* ---- RETIRE's indexes, by vid (stage 3c-1 (b2)) --------------------------------------------------------------- */

/* a key, an entry or a subject list's version stays while its version is held (RETIRE has marked its own gone) */
static bool rt_held(void *ctx, uint64_t vid)
{
    const evict_ctx *c = ctx;
    return imdb_v_held(c->t, vid);
}

/* After RETIRE marked its versions gone: the PK map's keys whose newest version went (RETIRE takes every version
 * ended at or before its boundary, so a key's gone versions are its oldest: one whose newest went has none left),
 * the chains cut where they reach a gone one, the subject lists without them and the subjects they emptied; by vid,
 * reading no key, so no segment's image (what imdb_table_reindex rebuilt from every held version's key and subject;
 * retain_retire compares the result with a reopen's reindex, a full replay and a replica) */
static void retire_prune(imdb_table *t)
{
    evict_ctx c = {t, 0};
    imdb_hmap_prune(&t->pk, rt_held, &c);
    for (uint64_t vid = imdb_v_next(t, 0); vid < t->nver; vid = imdb_v_next(t, vid + 1)) {
        imdb_version *v = imdb_vh(t, vid);
        if (v->pk_prev != IMDB_NONE && !imdb_v_held(t, v->pk_prev)) v->pk_prev = IMDB_NONE;
    }
    for (uint32_t i = 0; i < t->nsubj; i++) {
        imdb_vlist *l = &t->subj_lists[i];
        uint32_t m = 0;
        for (uint32_t j = 0; j < l->n; j++)
            if (imdb_v_held(t, l->v[j])) l->v[m++] = l->v[j];
        l->n = m;
    }
    imdb_hmap_prune(&t->subj, ev_subject, &c); /* wipes the stored subjects */
    for (uint32_t i = 0; i < t->nsubj; i++) {
        imdb_vlist *l = &t->subj_lists[i];
        if (l->n || !l->v) continue;
        imdb_free(l->v);
        memset(l, 0, sizeof *l);
    }
}

void imdb_index_after_retire(imdb_db *db, imdb_table *t)
{
    evict_ctx c = {t, 0}; /* floor 0: nothing is evictable, so ev_entry keeps what is held */
    for (uint32_t k = 0; k < t->nidx; k++) {
        imdb_uidx *u = t->idx[k].ux;
        if (!u) continue;
        imdb_hmap_prune(&u->map, ev_unique, &c); /* the live keys: RETIRE takes no live version */
        imdb_free(u->prev);
        u->prev = NULL;
        u->base = u->n = u->cap = 0;
    }
    if (db->replaying || !t->nidx) return; /* the ordered structures: the open builds them at its end */
    if (t->idx_upto != t->nver) { /* a version not yet in them: the rebuild takes it from its key */
        imdb_index_rebuild_table(db, t);
        return;
    }
    imdb_oidx *nox[IMDB_MAX_INDEXES] = {0};
    imdb_err e2 = {0};
    int rc = IMDB_OK;
    for (uint32_t k = 0; k < t->nidx && !rc; k++) {
        const imdb_index *ix = &t->idx[k];
        if (!ix->ox) continue;
        if (!(nox[k] = imdb_alloc(sizeof *nox[k], &e2))) {
            rc = e2.code;
        } else {
            imdb_oidx_init(nox[k], ix->d.ncols);
            rc = imdb_oidx_filter_into(ix->ox, ev_entry, &c, nox[k], &e2);
        }
    }
    if (rc) {
        for (uint32_t k = 0; k < IMDB_MAX_INDEXES; k++)
            if (nox[k]) {
                imdb_oidx_free(nox[k]);
                imdb_free(nox[k]);
            }
        db->failed = true; /* as the rebuild's failure: the store is retired, its structures are not */
        snprintf(db->warning, sizeof db->warning, "an index could not be filtered after RETIRE (%s); reopen", e2.msg);
        return;
    }
#ifdef IMDB_STORE_CHECKS
    evict_check(t, 0, nox);
#endif
    for (uint32_t k = 0; k < t->nidx; k++) {
        imdb_index *ix = &t->idx[k];
        if (!nox[k]) continue;
        imdb_oidx_free(ix->ox);
        imdb_free(ix->ox);
        ix->ox = nox[k];
    }
}

int imdb_evict(imdb_db *db, uint64_t floor, imdb_err *e)
{
    if (floor <= db->mem_floor || db->in_txn || db->active || db->failed) return IMDB_OK;
    uint64_t t0 = imdb_mono_ns(); /* P1 M1: a pass that moves the floor */
    int rc = IMDB_OK;
    for (uint32_t i = 0; i < db->nt; i++) {
        imdb_err e2 = {0};
        if (evict_table(db->t[i], floor, &e2) && !rc) rc = imdb_fail_from(e, &e2, "%s", e2.msg);
    }
    /* every version ended past the floor is still held, whatever a table's pass did: the floor is the reads' */
    db->mem_floor = floor;
    imdb_ci_retire(db, floor); /* the commit index too: an older commit is read from its segment (imdb_ci_at) */
    db->ended_pass = 0;
    imdb_stats_maint(db, IMDB_MT_EVICT, t0);
    return rc;
}

/* an index op with its undo; the definition changes now, like CREATE TABLE's, and comes back on
 * rollback (undo_one reads the definition from the op, still in db->tx then) */
static int index_op(imdb_db *db, uint8_t code, imdb_table *t, const imdb_index_def *d, imdb_err *e)
{
    imdb_op *op = tx_push(db, e);
    if (!op) return e->code;
    op->code = code;
    op->table = t->s.id;
    op->iflags = d->flags;
    op->incols = d->ncols;
    memcpy(op->icols, d->cols, sizeof op->icols);
    op->iname = imdb_alloc(IMDB_MAX_IDENT + 1, e);
    imdb_undo u = {.kind = code == IMDB_OP_CREATE_INDEX ? UNDO_INDEX : UNDO_UNINDEX, .table = t->s.id, .vid = db->ntx - 1};
    if (!op->iname || undo_push(db, &u, e)) {
        tx_op_free(op);
        db->ntx--;
        return e->code;
    }
    snprintf(op->iname, IMDB_MAX_IDENT + 1, "%s", d->name);
    return IMDB_OK;
}

/* the definition an index op carries */
static imdb_index_def op_def(const imdb_op *o)
{
    imdb_index_def d;
    memset(&d, 0, sizeof d);
    snprintf(d.name, sizeof d.name, "%s", o->iname ? o->iname : "");
    d.flags = o->iflags;
    d.ncols = o->incols;
    memcpy(d.cols, o->icols, sizeof d.cols);
    return d;
}

int imdb_index_check(const imdb_db *db, const imdb_schema *s, const imdb_index_def *d, imdb_err *e)
{
    size_t n = strlen(d->name);
    if (!imdb_ident_valid(d->name, n)) return imdb_fail(e, IMDB_ERR_INVALID, "invalid index name");
    for (size_t i = 0; i < n; i++)
        if (d->name[i] >= 'A' && d->name[i] <= 'Z') return imdb_fail(e, IMDB_ERR_INVALID, "index name not folded to lowercase");
    for (uint8_t i = 0; i < d->ncols && i < IMDB_MAX_INDEX_COLS; i++) /* F3e: its own words (D25), not yet */
        if (d->cols[i] < s->ncols && s->cols[d->cols[i]].type == IMDB_T_DECIMAL && imdb_dec_wide(s->cols[d->cols[i]].precision))
            return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "an index on %s, a DECIMAL of more than 18 digits: not yet",
                             s->cols[d->cols[i]].name);
    for (uint8_t i = 0; i < d->ncols && i < IMDB_MAX_INDEX_COLS; i++) /* F3f: an INTERVAL's order is its span (D26) */
        if (d->cols[i] < s->ncols && s->cols[d->cols[i]].type == IMDB_T_INTERVAL)
            return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "an index on %s, an INTERVAL: not yet", s->cols[d->cols[i]].name);
    if (!imdb_index_def_ok(d, s, db->log_format))
        return imdb_fail(e, IMDB_ERR_INVALID, "an index takes 1 to %u distinct columns of table %s", IMDB_MAX_INDEX_COLS,
                         s->name);
    if (imdb_index_find(db, d->name, NULL)) return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DUPLICATE_TABLE, "index %s exists already", d->name);
    if (db->log_format >= 2 && imdb_relation_named(db, d->name)) /* f2keys K1: a table's, view's, sequence's or key's (the writer's) */
        return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DUPLICATE_TABLE, "relation \"%s\" already exists", d->name);
    return IMDB_OK;
}

int imdb_create_index(imdb_db *db, imdb_table *t, const imdb_index_def *d, imdb_err *e)
{
    if (!db->in_txn) return imdb_fail(e, IMDB_ERR_STATE, "no transaction");
    if (db->ntx || db->ntxseq) return imdb_fail(e, IMDB_ERR_STATE, "CREATE INDEX commits on its own");
    if (imdb_index_check(db, &t->s, d, e)) return e->code;
    if (imdb_index_add(t, d, e)) return e->code;
    uint32_t at = 0;
    imdb_index_find(db, d->name, &at);
    t->idx_upto = t->nver; /* alone in its transaction: every version is committed */
    /* the build holds the entries twice at its peak (the list, then the runs); a unique index adds
     * its map (a slot a live version, at most twice over) and the links: admitted first */
    uint64_t need = 2 * (t->nver + IMDB_OIDX_BASE) * imdb_oidx_entry_bytes(d->ncols) + sizeof(imdb_oidx);
    if (d->flags & IMDB_INDEX_UNIQUE)
        need += 4 * (t->live + 16) * sizeof(imdb_hslot) + (t->capver + 1) * sizeof(uint64_t) + sizeof(imdb_uidx);
    if (imdb_mem_admit(db, need, e)) {
        imdb_index_remove(t, at);
        return e->code;
    }
    int rc = index_build(t, &t->idx[at], e);
    if (!rc && (rc = imdb_index_unique_build(t, &t->idx[at], e)) == IMDB_ERR_CONSTRAINT)
        rc = imdb_fail_c(e, IMDB_ERR_CONSTRAINT, IMDB_COND_UNIQUE_VIOLATION, "could not create unique index %s: two live rows of table %s share a key",
                       d->name, t->s.name);
    if (rc || index_op(db, IMDB_OP_CREATE_INDEX, t, d, e)) {
        uint32_t pos = 0;
        if (imdb_index_find(db, d->name, &pos)) imdb_index_remove(t, pos);
        return e->code;
    }
    return IMDB_OK;
}

int imdb_drop_index(imdb_db *db, const char *name, imdb_err *e)
{
    if (!db->in_txn) return imdb_fail(e, IMDB_ERR_STATE, "no transaction");
    if (db->ntx || db->ntxseq) return imdb_fail(e, IMDB_ERR_STATE, "DROP INDEX commits on its own");
    uint32_t pos = 0;
    imdb_table *t = imdb_index_find(db, name, &pos);
    if (!t) return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_UNDEFINED_OBJECT, "no index %s", name);
    imdb_index_def d = t->idx[pos].d;
    if (index_op(db, IMDB_OP_DROP_INDEX, t, &d, e)) return e->code;
    imdb_index_remove(t, pos);
    return IMDB_OK;
}

/* What one insert would grow, at the growth steps of the structures it appends to (a doubling
 * counts whole; conservative where a step may not come): the budget's admission (db.h). 0: it fits
 * what is held already. */
static uint64_t insert_growth(const imdb_db *db, const imdb_table *t, size_t len)
{
    uint64_t g = 0;
    if (t->nver == t->capver) g += imdb_ver_growth(t); /* chunk 0 to its next size, or a whole chunk */
    if (t->arena.len + len > t->arena.cap) {
        uint64_t c = t->arena.cap ? t->arena.cap : 256;
        while (c < (uint64_t)t->arena.len + len && c < (1ull << 62)) c *= 2;
        g += c - t->arena.cap;
    }
    if ((t->pk.count + 1) * 4 > t->pk.cap * 3) g += t->pk.cap * sizeof(imdb_hslot);
    if (t->s.subject >= 0 && (t->subj.count + 1) * 4 > t->subj.cap * 3) g += t->subj.cap * sizeof(imdb_hslot);
    if (db->nundo == db->capundo) g += (db->capundo ? db->capundo : 64) * sizeof(imdb_undo);
    if (db->ntx == db->captx) g += (db->captx ? db->captx : 16) * sizeof(imdb_op);
    for (uint32_t k = 0; k < t->nidx; k++) { /* a unique index: its links, its map, a TEXT key's copy */
        const imdb_uidx *u = t->idx[k].ux;
        if (!u) continue;
        if (!uprev_has(u, t->nver) && u->n == u->cap) /* the new vid's link: the room doubled */
            g += (u->cap ? u->cap : 16) * sizeof(uint64_t);
        if ((u->map.count + 1) * 4 > u->map.cap * 3) g += u->map.cap * sizeof(imdb_hslot);
        if (u->map.ktype == IMDB_T_TEXT) g += len + 4 * IMDB_MAX_INDEX_COLS;
    }
    return g;
}

/* Appends a new pending version holding row bytes; fills undo + op payload. salt: a replayed op's, or
 * the statement's (imdb_salt_next), or NULL to draw one here (the direct API, tests). */
static int add_version(imdb_db *db, imdb_table *t, const uint8_t *row, size_t len, const uint8_t *salt,
                       uint64_t *vid_out, imdb_err *e)
{
    int rc = imdb_mem_admit(db, insert_growth(db, t, len), e); /* refused before anything moves */
    if (rc) return rc;
    imdb_undo u = {.kind = UNDO_INSERT, .table = t->s.id, .arena_len = t->arena.len};
    if (imdb_ver_push(t, e)) return e->code;
    uint64_t vid = t->nver - 1;
    imdb_version *v = imdb_vh(t, vid);
    imdb_version_cold *c = imdb_vc(t, vid);
    v->begin = db->seq + 1;
    v->row_off = t->arena.len;
    v->row_len = (uint32_t)len;
    imdb_buf_put(&t->arena, row, len);
    if (imdb_buf_check(&t->arena, e)) goto fail;
    if (salt) memcpy(c->salt, salt, 16);
    else if (imdb_random(c->salt, 16, e)) goto fail;
    imdb_row_commit(t->s.id, c->salt, row, len, c->commit);
    u.vid = vid;
    if (imdb_index_version(t, vid, &u, e)) {
        /* indexes may be half-updated (OOM): fail-stop, replay rebuilds them */
        db->failed = true;
        goto fail;
    }
    if (undo_push(db, &u, e)) {
        unindex_newest(t, vid, &u);
        goto fail;
    }
    t->live++;
    if (t->fkm) { /* F2b-2: the FK maps (fk.c) take it, a derived structure: a failure only drops them */
        imdb_value fv[IMDB_MAX_COLS];
        imdb_err e2 = {0};
        if (imdb_row_decode(&t->s, row, len, fv, &e2) || imdb_fk_index_add(db, t, vid, fv, &e2)) imdb_fk_free(t);
    }
    *vid_out = vid;
    return IMDB_OK;
fail:
    t->arena.err = IMDB_OK;
    t->arena.len = u.arena_len;
    imdb_ver_pop(t);
    return e->code;
}

static int check_live_for_write(imdb_db *db, imdb_table *t, uint64_t vid, imdb_err *e)
{
    if (vid >= t->nver) return imdb_fail(e, IMDB_ERR_NOTFOUND, "no such row version");
    imdb_version *v = imdb_v_held(t, vid) ? imdb_vh(t, vid) : NULL; /* not held: it ended long since (stage 3b) */
    if (!v || (v->end != IMDB_LIVE && v->end <= db->seq)) /* a commit after the writer's snapshot got there first */
        return imdb_fail(e, IMDB_ERR_CONFLICT,
                         "could not serialize access: a concurrent commit changed the row; retry the transaction");
    if (v->end != IMDB_LIVE || (v->flags & (IMDB_V_STUB | IMDB_V_PURGED)))
        return imdb_fail(e, IMDB_ERR_STATE, "row version is not live");
    return IMDB_OK;
}

int imdb_salt_next(imdb_salts *s, uint8_t out[16], imdb_err *e)
{
    static const uint8_t nonce[12] = {'I', 'M', 'D', 'B', 'S', 'A', 'L', 'T', 0, 0, 0, 0};
    if (!s->seeded) {
        if (imdb_random(s->seed, sizeof s->seed, e)) return e->code;
        s->seeded = true;
        s->ctr = 0;
        s->taken = 4;
    }
    if (s->taken == 4) {
        if (s->ctr == UINT32_MAX) return imdb_fail(e, IMDB_ERR_LIMIT, "too many rows in one statement for its salts");
        crypto_chacha20_ietf(s->block, NULL, sizeof s->block, s->seed, nonce, s->ctr++);
        s->taken = 0;
    }
    memcpy(out, s->block + 16 * s->taken++, 16);
    return IMDB_OK;
}

void imdb_salts_wipe(imdb_salts *s) { imdb_wipe(s, sizeof *s); }

int imdb_insert(imdb_db *db, imdb_table *t, const imdb_value *vals, imdb_err *e)
{
    return imdb_insert_salt(db, t, vals, NULL, e);
}

int imdb_insert_salt(imdb_db *db, imdb_table *t, const imdb_value *vals, const uint8_t salt[16], imdb_err *e)
{
    if (!db->in_txn) return imdb_fail(e, IMDB_ERR_STATE, "no transaction");
    imdb_buf row;
    imdb_buf_init(&row);
    int rc = imdb_row_encode(&t->s, vals, &row, e);
    if (!rc) rc = imdb_insert_row(db, t, row.p, row.len, salt, e);
    imdb_buf_wipe_free(&row);
    return rc;
}

/* Inserts canonical row bytes (salt: as add_version's). */
/* F1: a write under a snapshot older than the table's last ALTER: its rows would be the old version's columns under
 * the new version's commit, so it conflicts (a transaction that wrote first is doomed at the ALTER: txn.c) */
static int altered_since(imdb_db *db, const imdb_table *t, imdb_err *e)
{
    if (t->hist.nvers <= 1) return IMDB_OK;
    uint64_t snap, pend;
    imdb_txn_write_view(db, &snap, &pend);
    if (t->hist.vers[t->hist.nvers - 1].since <= snap) return IMDB_OK;
    return imdb_fail(e, IMDB_ERR_CONFLICT,
                     "could not serialize access: table %s was altered after this transaction began; retry the "
                     "transaction", t->s.name);
}

/* F2b-1: a row about to be written against its table's live CHECKs; F2c: first its generated columns, each the value its
 * expression gives (the SQL layer computed them: the API's caller and a parked transaction's rows are held to it), as
 * PostgreSQL computes them before it checks. Neither: nothing decoded */
static int row_checks(imdb_db *db, imdb_table *t, const uint8_t *row, size_t len, imdb_err *e)
{
    bool en = false; /* F3g: an ENUM column's ordinal against its type's labels */
    for (uint16_t c = 0; c < t->s.ncols && !en; c++) en = t->s.cols[c].type == IMDB_T_ENUM;
    if (!t->hist.nchk && !t->hist.ngen && !en) return IMDB_OK;
    imdb_value vals[IMDB_MAX_COLS];
    if (imdb_row_decode(&t->s, row, len, vals, e)) return e->code;
    if (en && imdb_enum_row_check(db, &t->s, vals, e)) return e->code;
    if (!t->hist.nchk && !t->hist.ngen) return IMDB_OK;
    if (t->hist.ngen && imdb_gen_verify(db, t, vals, e)) return e->code;
    return imdb_check_row(db, t, vals, e);
}

static int insert_row_body(imdb_db *db, imdb_table *t, const uint8_t *row, size_t len, const uint8_t *salt, imdb_err *e)
{
    if (!db->in_txn) return imdb_fail(e, IMDB_ERR_STATE, "no transaction");
    if (altered_since(db, t, e)) return e->code;
    if (row_checks(db, t, row, len, e)) return e->code; /* F2b-1 */
    int rc = IMDB_OK;
    imdb_pkey key;
    memset(&key, 0, sizeof key);
    if (!t->s.npk) goto nokey; /* format 2, slice 2: a keyless table's rows never collide (its unique indexes still do) */
    if ((rc = imdb_pkey_of_row(&t->s, row, len, &key, e))) return rc;
    /* duplicate in the writer's own view (its snapshot and pending rows); held only by a
     * row committed after that snapshot: the concurrent insert won */
    uint64_t snap, pend;
    imdb_txn_write_view(db, &snap, &pend);
    uint64_t *head = imdb_hmap_get(&t->pk, &key.v);
    uint64_t dup;
    if ((rc = imdb_lookup_pk_at(db, t, key.kv, snap, pend, &dup, e))) goto out;
    if (dup != IMDB_NONE) {
        if (!head || imdb_vh(t, *head)->end != IMDB_LIVE) { /* D42 9b: no live version now: freed since (pk_freed) */
            rc = pk_freed(t, e);
            goto out;
        }
        char kn[IMDB_MAX_KEY_COLS * (IMDB_MAX_IDENT + 2) + 1];
        imdb_key_names(&t->s, kn, sizeof kn);
        if (t->s.npk == 1) rc = imdb_fail_c(e, IMDB_ERR_CONSTRAINT, IMDB_COND_UNIQUE_VIOLATION, "duplicate primary key in table %s (column %s)", t->s.name, kn);
        else rc = imdb_fail_c(e, IMDB_ERR_CONSTRAINT, IMDB_COND_UNIQUE_VIOLATION, "duplicate primary key in table %s (columns %s)", t->s.name, kn);
        goto out;
    }
    if (head && imdb_vh(t, *head)->end == IMDB_LIVE) {
        rc = imdb_fail(e, IMDB_ERR_CONFLICT,
                       "could not serialize access: a concurrent commit inserted the same primary key in table %s; "
                       "retry the transaction",
                       t->s.name);
        goto out;
    }
nokey:
    if ((rc = unique_check(db, t, row, len, e))) goto out;
    if ((rc = tx_bytes_check(db, len, e))) goto out;
    imdb_op *op = tx_push(db, e);
    if (!op) {
        rc = e->code;
        goto out;
    }
    uint64_t vid;
    if ((rc = add_version(db, t, row, len, salt, &vid, e))) {
        db->ntx--;
        goto out;
    }
    imdb_version *v = imdb_vh(t, vid);
    op->code = IMDB_OP_INSERT;
    op->table = t->s.id;
    op->vid = vid;
    memcpy(op->commit, imdb_vc(t, vid)->commit, 32); /* a new version: the memtable's */
    op->pkind = IMDB_PAYLOAD_ROW;
    memcpy(op->salt, imdb_vc(t, vid)->salt, 16);
    op->row_len = v->row_len;
    db->tx_row_off[db->ntx - 1] = v->row_off;
    db->tx_bytes += v->row_len;
out:
    imdb_pkey_done(&key);
    return rc;
}

/* one operation (stage 3c-1): the segment cache trims when the outermost ends */
int imdb_insert_row(imdb_db *db, imdb_table *t, const uint8_t *row, size_t len, const uint8_t *salt, imdb_err *e)
{
    imdb_op_enter(db);
    int rc = insert_row_body(db, t, row, len, salt, e);
    imdb_op_leave(db);
    return rc;
}

static int delete_body(imdb_db *db, imdb_table *t, uint64_t vid, imdb_err *e)
{
    if (!db->in_txn) return imdb_fail(e, IMDB_ERR_STATE, "no transaction");
    if (altered_since(db, t, e)) return e->code;
    if (check_live_for_write(db, t, vid, e)) return e->code;
    uint8_t oldc[32]; /* read before any change: a read that fails (3c-1: a lake image) leaves nothing half done; and
                       * copied, not pointed at: a memtable version's cold part moves when a push grows the array */
    {
        const uint8_t *cm;
        if (imdb_v_commit(t, vid, &cm, e)) return e->code;
        memcpy(oldc, cm, 32);
    }
    imdb_op *op = tx_push(db, e);
    if (!op) return e->code;
    imdb_undo u = {.kind = UNDO_END, .table = t->s.id, .vid = vid};
    if (undo_push(db, &u, e)) {
        db->ntx--;
        return e->code;
    }
    imdb_version *v = imdb_vh(t, vid);
    v->end = db->seq + 1;
    imdb_seg_set_end(t, v, v->end);
    t->live--;
    op->code = IMDB_OP_DELETE;
    op->table = t->s.id;
    op->vid = vid;
    memcpy(op->commit, oldc, 32);
    return IMDB_OK;
}

/* one operation (stage 3c-1): the segment cache trims when the outermost ends */
int imdb_delete(imdb_db *db, imdb_table *t, uint64_t vid, imdb_err *e)
{
    imdb_op_enter(db);
    int rc = delete_body(db, t, vid, e);
    imdb_op_leave(db);
    return rc;
}

int imdb_update(imdb_db *db, imdb_table *t, uint64_t vid, const imdb_value *vals, imdb_err *e)
{
    return imdb_update_salt(db, t, vid, vals, NULL, e);
}

int imdb_update_salt(imdb_db *db, imdb_table *t, uint64_t vid, const imdb_value *vals, const uint8_t salt[16], imdb_err *e)
{
    if (!db->in_txn) return imdb_fail(e, IMDB_ERR_STATE, "no transaction");
    imdb_buf row;
    imdb_buf_init(&row);
    int rc = imdb_row_encode(&t->s, vals, &row, e);
    if (!rc) rc = imdb_update_row(db, t, vid, row.p, row.len, salt, e);
    imdb_buf_wipe_free(&row);
    return rc;
}

/* Replaces live version vid by canonical row bytes with the same primary key. */
static int update_row_body(imdb_db *db, imdb_table *t, uint64_t vid, const uint8_t *row, size_t len, const uint8_t *salt,
                    imdb_err *e)
{
    if (!db->in_txn) return imdb_fail(e, IMDB_ERR_STATE, "no transaction");
    if (altered_since(db, t, e)) return e->code;
    if (check_live_for_write(db, t, vid, e)) return e->code;
    uint8_t oldc[32]; /* read before any change: a read that fails (3c-1: a lake image) leaves nothing half done; and
                       * copied, not pointed at: a memtable version's cold part moves when a push grows the array */
    {
        const uint8_t *cm;
        if (imdb_v_commit(t, vid, &cm, e)) return e->code;
        memcpy(oldc, cm, 32);
    }
    for (int c = 0; c < t->s.npk; c++) { /* no key column changes (F4: each of them) */
        imdb_value oldkey, newkey;
        int kr = imdb_version_key(t, vid, t->s.key[c], &oldkey);
        if (kr) return imdb_fail(e, kr, "the key of the version updated cannot be read");
        imdb_row_get(&t->s, row, len, t->s.key[c], &newkey);
        if (imdb_value_cmp(&oldkey, &newkey) != 0)
            return imdb_fail(e, IMDB_ERR_CONSTRAINT, "UPDATE cannot change the primary key (use DELETE + INSERT)");
    }
    int rc = IMDB_OK;
    if ((rc = row_checks(db, t, row, len, e))) return rc; /* F2b-1 */
    if ((rc = tx_bytes_check(db, len, e))) return rc;
    imdb_savepoint sp = imdb_savepoint_take(db);
    imdb_op *op = tx_push(db, e);
    if (!op) {
        rc = e->code;
        goto out;
    }
    imdb_undo u = {.kind = UNDO_END, .table = t->s.id, .vid = vid};
    if ((rc = undo_push(db, &u, e))) {
        db->ntx--;
        goto out;
    }
    imdb_version *old = imdb_vh(t, vid);
    old->end = db->seq + 1;
    imdb_seg_set_end(t, old, old->end);
    t->live--;
    uint64_t nvid;
    /* after the old version ended: a row that keeps its key does not collide with itself */
    if ((rc = unique_check(db, t, row, len, e)) || (rc = add_version(db, t, row, len, salt, &nvid, e))) {
        imdb_savepoint_restore(db, sp);
        goto out;
    }
    old = imdb_vh(t, vid); /* array may have moved */
    imdb_version *nv = imdb_vh(t, nvid);
    op = &db->tx[sp.ntx];
    op->code = IMDB_OP_UPDATE;
    op->table = t->s.id;
    op->vid = vid;
    memcpy(op->commit, oldc, 32);
    op->new_vid = nvid;
    memcpy(op->new_commit, imdb_vc(t, nvid)->commit, 32);
    op->pkind = IMDB_PAYLOAD_ROW;
    memcpy(op->salt, imdb_vc(t, nvid)->salt, 16);
    op->row_len = nv->row_len;
    db->tx_row_off[sp.ntx] = nv->row_off;
    db->tx_bytes += nv->row_len;
out:
    return rc;
}

/* one operation (stage 3c-1): the segment cache trims when the outermost ends */
int imdb_update_row(imdb_db *db, imdb_table *t, uint64_t vid, const uint8_t *row, size_t len, const uint8_t *salt,
                    imdb_err *e)
{
    imdb_op_enter(db);
    int rc = update_row_body(db, t, vid, row, len, salt, e);
    imdb_op_leave(db);
    return rc;
}

/* Adds an ERASE op (entries sorted) to the open transaction; ownership of
 * ents passes to the transaction. */
int imdb_tx_add_erase(imdb_db *db, imdb_erase_ent *ents, uint32_t n, imdb_rewrite *rw, uint32_t nrw,
                      const uint8_t manifest[32], imdb_err *e)
{
    imdb_op *op = tx_push(db, e);
    if (!op) return e->code;
    op->code = IMDB_OP_ERASE;
    memcpy(op->manifest, manifest, 32);
    op->erase = ents;
    op->n_erase = n;
    op->rewrites = rw;
    op->n_rewrites = nrw;
    return IMDB_OK;
}

int imdb_tx_add_physical(imdb_db *db, uint8_t code, uint32_t table, uint64_t purge_before,
                         const uint8_t manifest[32], imdb_err *e)
{
    imdb_op *op = tx_push(db, e);
    if (!op) return e->code;
    op->code = code;
    op->table = table;
    op->purge_before = purge_before;
    memcpy(op->manifest, manifest, 32);
    return IMDB_OK;
}

int imdb_tx_add_writer(imdb_db *db, uint32_t epoch, const uint8_t new_pk[IMDB_PUBKEY_LEN], uint8_t how, imdb_err *e)
{
    if (db->ntx || db->ntxseq) return imdb_fail(e, IMDB_ERR_STATE, "WRITER_KEY is the only op of its commit");
    imdb_op *op = tx_push(db, e);
    if (!op) return e->code;
    op->code = IMDB_OP_WRITER_KEY;
    op->epoch = epoch;
    memcpy(op->new_pk, new_pk, IMDB_PUBKEY_LEN);
    op->how = how;
    return IMDB_OK;
}

int imdb_meta_write(imdb_db *db, bool replica, imdb_err *e) { return write_meta(db->dirfd, &db->meta, replica, e); }

/* format 2 (docs/format-2-step.md): the step, an operator's act (imagedb upgrade), never automatic: a FORMAT_STEP to 2
 * committed alone, its frame synced, then META 6 (temp, fsync, rename, the directory's fsync). A crash between the two leaves
 * the op in the log and META 5: the next writable open finishes it. A primary's writable handle in format 1, no transaction
 * open; behind IMDB_FORMAT2_TESTS=1 until every slice of the step is built (a slice-1 copy would say META 6 without slice
 * 3's rules) */
int imdb_upgrade(imdb_db *db, uint32_t to, imdb_err *e)
{
    const char *t2 = getenv("IMDB_FORMAT2_TESTS");
    if (!t2 || strcmp(t2, "1")) return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "format 2 is not finished (docs/format-2-step.md)");
    if (to != 2) return imdb_fail(e, IMDB_ERR_INVALID, "format %u: this imagedb upgrades to format 2 alone", to);
    if (db->replica) return imdb_fail(e, IMDB_ERR_STATE, "a replica takes its format from its primary's log");
    if (db->read_only || db->failed) return imdb_fail(e, IMDB_ERR_STATE, "this handle cannot write");
    if (db->format >= 2) return imdb_fail(e, IMDB_ERR_STATE, "this copy is format %u already", (unsigned)db->format);
    if (db->in_txn) return imdb_fail(e, IMDB_ERR_STATE, "a transaction is open");
    if (imdb_begin(db, e)) return e->code;
    imdb_op *op = tx_push(db, e);
    if (!op) {
        imdb_rollback(db);
        return e->code;
    }
    op->code = IMDB_OP_FORMAT_STEP;
    op->format = 2;
    if (imdb_commit(db, e) || imdb_log_sync(db, e)) return e->code; /* (a failed commit is rolled back by imdb_commit) */
    db->format = 2, db->log_format = 2;
    db->meta.format = 2;
    imdb_err me = {0};
    if (write_meta(db->dirfd, &db->meta, false, &me)) /* committed: a warning, the next writable open finishes it */
        imdb_warn(db, "format 2 is committed, but META could not be rewritten (%s): the next writable open does it", me.msg);
    return IMDB_OK;
}
int imdb_meta_read_at(int dirfd, imdb_identity *id, bool *replica, imdb_err *e) { return read_meta(dirfd, id, replica, e); }
int imdb_meta_write_at(int dirfd, const imdb_identity *id, bool replica, imdb_err *e)
{
    return write_meta(dirfd, id, replica, e);
}

static int64_t g_clock_offset; /* imdb_clock_offset: tests only */
static uint64_t g_clock_frozen; /* imdb_clock_freeze: tests only; 0 the wall clock */

static uint64_t now_us(void)
{
    struct timespec ts;
    if (g_clock_frozen) return g_clock_frozen + (uint64_t)g_clock_offset; /* an offset moves a frozen clock exactly */
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u + (uint64_t)g_clock_offset;
}

void imdb_clock_offset(int64_t us) { g_clock_offset = us; }

void imdb_clock_freeze(uint64_t us) { g_clock_frozen = us; }

uint64_t imdb_clock_frozen(void) { return g_clock_frozen; }

uint64_t imdb_now_us(void) { return now_us(); }


/* n zero bytes at off: a tagged segment's fill. */
static int log_write_zeros(int fd, uint64_t off, uint64_t n, imdb_err *e)
{
    static uint8_t zeros[IMDB_LOG_FILL_CHUNK]; /* one write a chunk; not const: in .bss, not 1 MiB of the binary; only read */
    while (n) {
        size_t k = n < sizeof zeros ? (size_t)n : sizeof zeros;
        if (imdb_pwrite_all(fd, zeros, k, (int64_t)off, e)) return e->code;
        off += k;
        n -= k;
    }
    return IMDB_OK;
}

/* Every fdatasync of the last segment ends its open write group: the next append begins another at
 * the sector after it (design.md §3), so no flushed sector is ever rewritten. */
static void log_group_end(imdb_db *db)
{
    if (db->log_tagged && db->log_group) db->log_phys = imdb_tgroup_end(&db->log_tg);
    db->log_group = false;
}

/* Starts the segment named by the frame's seq (see logdir.h for the rule). */
static int log_new_segment(imdb_db *db, uint64_t seq, imdb_err *e)
{
    char name[IMDB_LOGSEG_NAME + 1];
    imdb_logseg_name(seq, name);
    if (db->nsegs == db->capsegs) {
        size_t nc = db->capsegs ? db->capsegs * 2 : 16;
        uint64_t *ns = imdb_realloc_array(db->segs, db->capsegs, nc, sizeof *ns, e);
        if (!ns) return e->code;
        db->segs = ns;
        uint64_t *nt = imdb_realloc_array(db->seg_time, db->capsegs, nc, sizeof *nt, e);
        if (!nt) return e->code; /* segs grew alone: harmless, capsegs still bounds both */
        db->seg_time = nt;
        db->capsegs = nc;
    }
    /* Only the last segment may end torn (log.h), so the one it follows must be whole on disk
     * first, also under --nosync: else an OS crash could keep a later segment while an earlier
     * one lost its tail, and no open could continue the chain. */
    if (db->logfd >= 0 && imdb_io_fdatasync(db->logfd) != 0) {
        db->failed = true; /* an uncertain sync: fail-stop */
        return imdb_fail(e, IMDB_ERR_IO, "fdatasync(log) before a new segment failed: %s", strerror(errno));
    }
    if (db->logfd >= 0 && db->log_tagged) {
        /* it ends: its fill goes (a truncate changes the size, so fsync); were this lost, zero sectors
         * to its end are allowed anywhere */
        log_group_end(db);
        if (imdb_io_ftruncate(db->logfd, (off_t)(db->log_phys * IMDB_TSEG_SECTOR)) != 0 || imdb_io_fsync(db->logfd) != 0) {
            db->failed = true;
            return imdb_fail(e, IMDB_ERR_IO, "cannot end log segment: %s", strerror(errno));
        }
    } else if (db->logfd < 0 && db->log_tagged && db->nsegs) {
        /* an open found it ended and left it closed (its replay synced it, durable_after_recovery): its
         * fill goes all the same, else every segment a later process ends keeps a chunk of zeros */
        char prev[IMDB_LOGSEG_NAME + 1];
        imdb_logseg_name(db->segs[db->nsegs - 1], prev);
        int pfd = imdb_io_openat(db->logdirfd, prev, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
        bool ended = pfd >= 0 && imdb_io_ftruncate(pfd, (off_t)(db->log_phys * IMDB_TSEG_SECTOR)) == 0 &&
                     imdb_io_fsync(pfd) == 0;
        int err = errno;
        if (pfd >= 0) close(pfd);
        if (!ended) {
            db->failed = true;
            return imdb_fail(e, IMDB_ERR_IO, "cannot end log segment: %s", strerror(err));
        }
    }
    int fd = imdb_io_openat(db->logdirfd, name,
                            O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return imdb_fail(e, IMDB_ERR_IO, "create log segment: %s", strerror(errno));
    int rc = IMDB_OK;
    { /* design.md §3: its header and the first fill, durable before any frame lands there (format 1: tagged alone) */
        uint8_t h[IMDB_TSEG_SECTOR];
        imdb_tseg_header(seq, h);
        rc = imdb_pwrite_all(fd, h, sizeof h, 0, e);
        if (!rc) rc = log_write_zeros(fd, IMDB_TSEG_SECTOR, IMDB_LOG_FILL_CHUNK, e);
        if (!rc && imdb_io_fdatasync(fd) != 0) {
            db->failed = true;
            rc = imdb_fail(e, IMDB_ERR_IO, "fdatasync of a new log segment failed: %s", strerror(errno));
        }
    }
    /* the segment's name must be durable before any commit relies on it */
    if (!rc) rc = imdb_sync_dir(db->logdirfd, e);
    if (rc) {
        close(fd);
        imdb_io_unlinkat(db->logdirfd, name, 0);
        return rc;
    }
    if (db->logfd >= 0) close(db->logfd);
    db->logfd = fd;
    db->log_size = 0;
    db->log_rotate = false;
    db->log_tagged = true;
    db->log_group = false;
    db->log_phys = 1;
    db->log_fill = IMDB_TSEG_SECTOR + IMDB_LOG_FILL_CHUNK;
    db->segs[db->nsegs++] = seq;
    return IMDB_OK;
}

/* Rewrites DURABLE (log.h) in place. Only ever after the frames it names are
 * persisted, so it can lag the log after an OS crash (it is not fsynced per
 * append) but never lead it. */
static int durable_publish(imdb_db *db, uint64_t seq, const uint8_t head[32], bool synced, bool sync_file,
                           imdb_err *e)
{
    /* a strict handle syncs every record before the commits it names are acknowledged, and says so. The first record
     * a handle syncs is fsynced (a DURABLE the open made: its size and inode); every later one rewrites the same bytes
     * in place, so fdatasync is enough, and it spares the journal commit an fsync makes for the mtime: a strict commit
     * asks the disk for two flushes, the log's and this one, not three (flushcount.sh, /proc/diskstats: 3.00 -> 2.00) */
    imdb_durable w = {.seq = seq, .synced = synced, .strict = synced && db->strict};
    if (db->strict) sync_file = true;
    memcpy(w.head, head, 32);
    uint8_t b[IMDB_DURABLE_LEN];
    imdb_durable_encode(&w, b);
    imdb_err ew = {0};
    if (imdb_pwrite_all(db->durfd, b, sizeof b, 0, &ew)) return imdb_fail(e, IMDB_ERR_IO, "DURABLE: %s", ew.msg);
    if (sync_file && db->dur_fsynced && imdb_io_fdatasync(db->durfd) != 0)
        return imdb_fail(e, IMDB_ERR_IO, "DURABLE: fdatasync failed: %s", strerror(errno));
    if (sync_file && !db->dur_fsynced) {
        if (imdb_io_fsync(db->durfd) != 0) return imdb_fail(e, IMDB_ERR_IO, "DURABLE: fsync failed: %s", strerror(errno));
        db->dur_fsynced = true;
    }
    db->dur = w;
    db->have_dur = true;
    return IMDB_OK;
}

/* Writable open, after replay: whatever the log holds now is accepted as
 * committed, so make it durable first (a frame a crashed writer left behind may
 * never have been synced, and --nosync segments never were), then publish. */
static int sync_log_segments(int logdirfd, const uint64_t *segs, size_t nsegs, uint64_t from, imdb_err *e)
{
    size_t start = imdb_logseg_find(segs, nsegs, from);
    for (size_t si = start < nsegs ? start : 0; si < nsegs; si++) {
        char name[IMDB_LOGSEG_NAME + 1];
        imdb_logseg_name(segs[si], name);
        int fd = imdb_io_openat(logdirfd, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        int err = fd < 0 || imdb_io_fdatasync(fd) != 0 ? errno : 0;
        if (fd >= 0) close(fd);
        if (err) return imdb_fail(e, IMDB_ERR_IO, "fdatasync(log) failed: %s", strerror(err));
    }
    return IMDB_OK;
}

int imdb_log_sync_segments(int logdirfd, const uint64_t *segs, size_t nsegs, uint64_t from, imdb_err *e)
{
    return sync_log_segments(logdirfd, segs, nsegs, from, e);
}

static int sync_segments_from(imdb_db *db, uint64_t from, imdb_err *e)
{
    return sync_log_segments(db->logdirfd, db->segs, db->nsegs, from, e);
}

static void anchor_record(const imdb_db *db, uint64_t seq, uint32_t hlen, const uint8_t hash[32], const uint8_t *sig,
                          uint8_t out[IMDB_ANCHOR_LEN])
{
    imdb_anchor a = {.seq = seq, .hlen = hlen, .epoch = imdb_writer_epoch_at(db, seq)};
    memcpy(a.db_id, db->db_id, 16);
    memcpy(a.hash, hash, 32);
    memcpy(a.sig, sig, IMDB_SIG_LEN);
    imdb_anchor_encode(&a, out);
}

/* Rewrites one record of the external anchor in place, the one the last rewrite did not touch, to
 * name commit seq (its descriptor), without an fsync of its own (sync: with one). Called only for
 * commits that are durable, so the anchor never names a commit the log could still lose: after each
 * fdatasync'd append, under --nosync at the sync points. */
static int anchor_write(imdb_db *db, uint64_t seq, uint32_t hlen, const uint8_t hash[32], const uint8_t *sig, bool sync,
                        imdb_err *e)
{
    if (db->anchorfd < 0) return IMDB_OK;
    uint8_t b[IMDB_ANCHOR_LEN];
    anchor_record(db, seq, hlen, hash, sig, b);
    imdb_err ew = {0};
    if (imdb_pwrite_all(db->anchorfd, b, sizeof b, (int64_t)db->anchor_slot * IMDB_ANCHOR_SLOT, &ew))
        return imdb_fail(e, IMDB_ERR_IO, "anchor: %s", ew.msg);
    db->anchor_slot ^= 1;
    if (sync && imdb_io_fsync(db->anchorfd) != 0) return imdb_fail(e, IMDB_ERR_IO, "anchor: fsync failed: %s", strerror(errno));
    return IMDB_OK;
}

static int anchor_publish(imdb_db *db, bool sync, imdb_err *e)
{
    return anchor_write(db, db->seq, db->last_hlen, db->head, db->last_sig, sync, e);
}

/* A new anchor, or one rewritten after an accepted rollback: both records name the current commit,
 * replaced atomically (temp, fsync, rename, fsync of the directory). */
static int anchor_create(imdb_db *db, const char *path, imdb_err *e)
{
    const char *base;
    int dfd = imdb_open_parent(path, &base, e);
    if (dfd < 0) return dfd;
    uint8_t b[IMDB_ANCHOR_FILE] = {0};
    anchor_record(db, db->seq, db->last_hlen, db->head, db->last_sig, b);
    memcpy(b + IMDB_ANCHOR_SLOT, b, IMDB_ANCHOR_LEN);
    int rc = imdb_write_file_atomic(dfd, base, b, sizeof b, 0600, e);
    close(dfd);
    return rc;
}

/* the key of an epoch this history has reached, for the anchor's records */
static const uint8_t *anchor_key(void *ctx, uint32_t epoch)
{
    const imdb_db *db = ctx;
    return epoch < db->nwep ? db->wep[epoch].k.pk : NULL;
}

/* An anchor file's n bytes: the length it must have (created whole, rewritten in place), the
 * database it must name, and its newest authentic record (log.h: epoch first), which *ahead marks
 * when its epoch is past this history. */
static int anchor_parse(imdb_db *db, const char *path, const uint8_t *b, ssize_t n, imdb_anchor *a, int *slot,
                        bool *ahead, imdb_err *e)
{
    if (n != IMDB_ANCHOR_FILE) return imdb_fail(e, IMDB_ERR_CORRUPT, "anchor %s has the wrong length (%zd bytes)", path, n);
    for (size_t off = 0; off < IMDB_ANCHOR_FILE; off += IMDB_ANCHOR_SLOT) {
        imdb_anchor r; /* first which database it names: the most useful refusal */
        imdb_err ed = {0};
        int dr = imdb_anchor_decode(b + off, IMDB_ANCHOR_LEN, &r, &ed);
        if (dr == IMDB_ERR_UNSUPPORTED) /* format 1: a later imagedb's record, by name, never overwritten as torn */
            return imdb_fail(e, dr, "anchor %s: %s", path, ed.msg);
        if (dr == IMDB_OK && memcmp(r.db_id, db->db_id, 16) != 0)
            return imdb_fail(e, IMDB_ERR_CORRUPT, "anchor %s belongs to another database", path);
    }
    bool bad = false;
    if (!imdb_anchor_pick(b, (size_t)n, anchor_key, db, a, slot, &bad, ahead))
        return imdb_fail(e, IMDB_ERR_CORRUPT, "anchor %s is damaged or not signed by this database's writer", path);
    return IMDB_OK;
}

/* The commit an anchor record names (seq <= db->seq) must be this history's: the same hash, signed
 * in the same epoch. A commit this directory cannot show fails closed. */
int imdb_anchor_in_history(imdb_db *db, const char *path, const imdb_anchor *a, imdb_err *e)
{
    uint8_t h[32];
    const imdb_commit_info *ci = a->seq ? imdb_ci_at(db, a->seq, e) : NULL;
    if (a->seq == 0) imdb_genesis_hash(db->db_id, h);
    else if (ci) memcpy(h, ci->hash, 32);
    if (a->seq && !ci)
        return e->code ? e->code
                       : imdb_fail(e, IMDB_ERR_CORRUPT, "the anchor %s names commit %llu, which cannot be checked", path,
                                   (unsigned long long)a->seq);
    if (a->epoch != imdb_writer_epoch_at(db, a->seq) || memcmp(h, a->hash, 32) != 0)
        return imdb_fail(e, IMDB_ERR_CORRUPT, "the anchor %s names commit %llu with another hash: a different history", path,
                         (unsigned long long)a->seq);
    return IMDB_OK;
}

/* A record naming a commit of an older epoch, past the cut the promotion to the next epoch made:
 * abandoned by that promotion, by design. */
bool imdb_anchor_abandoned(const imdb_db *db, const imdb_anchor *a)
{
    return a->epoch + 1 < db->nwep && db->wep[a->epoch + 1].promote && a->seq >= db->wep[a->epoch + 1].k.first;
}

/* Open, before recovery changes anything in the directory: the anchor, when one is given, must not
 * be ahead of the log (a directory restored from an older copy, or one that lost commits) nor name
 * another history; a record that decodes but is not the writer's is refused. *rewrite: the anchor
 * is new, or the operator accepted a rollback (anchor_start writes it whole). */
static int anchor_check(imdb_db *db, const imdb_open_opts *o, bool *rewrite, imdb_err *e)
{
    *rewrite = false;
    if (!o || !o->anchor) return IMDB_OK;
    int fd = imdb_io_open(o->anchor, (db->read_only ? O_RDONLY : O_RDWR) | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0 && errno != ENOENT) return imdb_fail(e, IMDB_ERR_IO, "anchor %s: %s", o->anchor, strerror(errno));
    uint8_t b[IMDB_ANCHOR_FILE + 1];
    ssize_t n = fd < 0 ? 0 : imdb_io_pread(fd, b, sizeof b, 0);
    int rc = n < 0 ? imdb_fail(e, IMDB_ERR_IO, "anchor %s: %s", o->anchor, strerror(errno)) : IMDB_OK;
    bool fresh = n == 0, ahead = false;
    imdb_anchor a;
    int slot = 0;
    if (!rc && !fresh) rc = anchor_parse(db, o->anchor, b, n, &a, &slot, &ahead, e);
    if (!rc && !fresh) {
        uint32_t cur = imdb_current_epoch(db);
        if (ahead && !o->accept_rollback) { /* fenced: another writer is past this copy */
            rc = imdb_fail(e, IMDB_ERR_CORRUPT,
                           "the anchor %s names commit %llu of writer epoch %u, but this directory is at epoch %u: a newer "
                           "writer (a promotion, or a rotation this copy lacks) holds it; restore the newer copy, or "
                           "continue from here with --accept-rollback", o->anchor, (unsigned long long)a.seq, a.epoch, cur);
        } else if (!ahead && imdb_anchor_abandoned(db, &a)) {
            /* the root-certified cut abandons old-epoch commits past this replica's tip; it need not catch up */
            imdb_warn(db, "the anchor named commit %llu of writer epoch %u, which the promotion at commit %llu abandoned: "
                      "the anchor follows this writer", (unsigned long long)a.seq, a.epoch,
                      (unsigned long long)db->wep[a.epoch + 1].seq);
            *rewrite = true;
        } else if ((ahead || a.seq > db->seq) && !o->accept_rollback) {
            rc = imdb_fail(e, IMDB_ERR_CORRUPT,
                           "the log ends at commit %llu, but the anchor %s names commit %llu: this directory is an older "
                           "copy or lost commits; restore the newer copy, or continue from here with --accept-rollback",
                           (unsigned long long)db->seq, o->anchor, (unsigned long long)a.seq);
        } else if (ahead || a.seq > db->seq) {
            imdb_warn(db, "rolled back from commit %llu (epoch %u) to %llu (epoch %u) (--accept-rollback): the anchor follows",
                      (unsigned long long)a.seq, a.epoch, (unsigned long long)db->seq, cur);
            *rewrite = true;
        } else {
            rc = imdb_anchor_in_history(db, o->anchor, &a, e);
        }
    }
    if (rc || db->read_only) {
        if (!rc && fresh) imdb_warn(db, "anchor %s holds nothing yet: nothing to check", o->anchor);
        if (fd >= 0) close(fd);
        return rc;
    }
    if (fresh) *rewrite = true;
    if (*rewrite) {
        if (fd >= 0) close(fd);
        return IMDB_OK;
    }
    db->anchorfd = fd;
    db->anchor_slot = slot ^ 1; /* the newest record stays intact until the next rewrite completes */
    return IMDB_OK;
}

int imdb_anchor_lock(const char *anchor, int *fd, imdb_err *e)
{
    char p[4200];
    *fd = -1;
    if (strlen(anchor) >= sizeof p - 6) return imdb_fail(e, IMDB_ERR_INVALID, "anchor path too long");
    snprintf(p, sizeof p, "%s.lock", anchor);
    int f = imdb_io_open(p, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (f < 0) return imdb_fail(e, IMDB_ERR_IO, "anchor lock %s: %s", p, strerror(errno));
    if (imdb_io_flock(f, LOCK_EX | LOCK_NB) != 0) {
        int err = errno;
        close(f);
        if (err == EWOULDBLOCK)
            return imdb_fail(e, IMDB_ERR_STATE, "%s is held: another writer of this database is running (stop it first)", p);
        return imdb_fail(e, IMDB_ERR_IO, "anchor lock %s: %s", p, strerror(err));
    }
    *fd = f;
    return IMDB_OK;
}

int imdb_anchor_load(imdb_db *db, const char *path, imdb_anchor *a, bool *present, bool *ahead, imdb_err *e)
{
    *present = *ahead = false;
    int fd = imdb_io_open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return errno == ENOENT ? IMDB_OK : imdb_fail(e, IMDB_ERR_IO, "anchor %s: %s", path, strerror(errno));
    uint8_t b[IMDB_ANCHOR_FILE + 1];
    ssize_t n = imdb_io_pread(fd, b, sizeof b, 0);
    int err = n < 0 ? errno : 0;
    close(fd);
    if (n < 0) return imdb_fail(e, IMDB_ERR_IO, "anchor %s: %s", path, strerror(err));
    if (n == 0) return IMDB_OK; /* created, nothing written yet */
    int slot;
    if (anchor_parse(db, path, b, n, a, &slot, ahead, e)) return e->code;
    *present = true;
    return IMDB_OK;
}

/* Both records name the current commit: in place, one after the other, so a torn write costs one
 * and the file stays the one every writer sharing it reads (fencing); created whole, atomically,
 * when there is none. Leaves db->anchorfd open on it. */
static int anchor_rewrite(imdb_db *db, const char *path, imdb_err *e)
{
    db->anchorfd = imdb_io_open(path, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (db->anchorfd < 0 && errno != ENOENT) return imdb_fail(e, IMDB_ERR_IO, "anchor %s: %s", path, strerror(errno));
    if (db->anchorfd < 0) {
        int rc = anchor_create(db, path, e);
        if (rc) return rc;
        db->anchorfd = imdb_io_open(path, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
        if (db->anchorfd < 0) return imdb_fail(e, IMDB_ERR_IO, "anchor %s: %s", path, strerror(errno));
    } else {
        db->anchor_slot = 0;
        int rc = anchor_publish(db, true, e);
        if (!rc) rc = anchor_publish(db, true, e);
        if (rc) return rc;
    }
    db->anchor_slot = 1;
    return IMDB_OK;
}

static int anchor_path_set(imdb_db *db, const char *path, imdb_err *e)
{
    size_t pl = strlen(path) + 1;
    imdb_free(db->anchor_path);
    if (!(db->anchor_path = imdb_alloc(pl, e))) return e->code;
    memcpy(db->anchor_path, path, pl);
    return IMDB_OK;
}

int imdb_anchor_adopt(imdb_db *db, const char *path, imdb_err *e)
{
    if (db->anchorfd >= 0) close(db->anchorfd);
    db->anchorfd = -1;
    if (anchor_path_set(db, path, e)) return e->code;
    return anchor_rewrite(db, path, e);
}

/* A writable open, once recovery has made every commit on disk durable (never before: the anchor
 * must not name a commit a power cut could still take): the anchor names the current commit. */
static int anchor_start(imdb_db *db, const imdb_open_opts *o, bool rewrite, imdb_err *e)
{
    if (!o || !o->anchor) return IMDB_OK;
    if (anchor_path_set(db, o->anchor, e)) return e->code;
    if (rewrite) { /* new, the operator's accepted rollback, or a commit a promotion abandoned */
        int rc = anchor_rewrite(db, o->anchor, e);
        if (!rc && !db->warning[0])
            imdb_warn(db, "anchor %s now names commit %llu", o->anchor, (unsigned long long)db->seq);
        return rc;
    }
    return anchor_publish(db, true, e);
}

int imdb_log_sync(imdb_db *db, imdb_err *e)
{
    if (db->group_last) return imdb_group_sync(db, e); /* group commit: its frames, DURABLE for db->seq, strict */
    if (!db->unsynced_from) return IMDB_OK;
    if (db->failed) return imdb_fail(e, IMDB_ERR_STATE, "database handle failed earlier; reopen to recover");
    if (sync_segments_from(db, db->unsynced_from, e)) {
        db->failed = true; /* an uncertain sync: fail-stop */
        return e->code;
    }
    log_group_end(db);
    db->unsynced_from = 0;
    imdb_err e2 = {0}; /* the commits are durable even if the watermark or the anchor cannot say so */
    if (db->have_dur) (void)durable_publish(db, db->dur.seq, db->dur.head, true, false, &e2);
    (void)anchor_publish(db, false, &e2);
    return IMDB_OK;
}

static int durable_after_recovery(imdb_db *db, imdb_err *e)
{
    int rc = sync_segments_from(db, db->have_dur && db->dur.synced ? db->dur.seq + 1 : 1, e);
    if (!rc) log_group_end(db);
    if (!rc) rc = durable_publish(db, db->seq, db->head, true, true, e);
    if (!rc) db->unsynced_from = 0;
    return rc;
}

/* A tagged segment (design.md §3): the frame's sectors overwrite the fill, the first rewritten with
 * the bytes the open group already had in it. A synchronous commit whose frame leaves less than the
 * low-water mark extends the fill before its own fdatasync (one flush for both). Nothing else does:
 * under --nosync a flush of its own would cost what the untagged log never paid (frames go past the
 * fill, as appends), and a frame larger than the low-water mark is not what the fill is for (its own
 * write dwarfs an append's metadata, and the next such frame would outgrow the fill again). A failed
 * write puts back what the sectors held. */
static int log_put_tagged(imdb_db *db, const uint8_t *frame, size_t len, imdb_err *e)
{
    uint64_t seq = imdb_frame_seq(frame);
    if (seq >= IMDB_TSEG_TOP) return imdb_fail(e, IMDB_ERR_LIMIT, "commit numbers end at 2^63");
    bool was_open = db->log_group;
    imdb_tgroup g = db->log_tg; /* as before this frame: what a failure puts back */
    if (!was_open) imdb_tgroup_begin(&g, seq, db->log_phys);
    uint64_t at = imdb_tgroup_at(&g);
    size_t ns = imdb_tgroup_sectors(&g, len), piece = ns < 2048 ? ns : 2048; /* a large frame: 1 MiB a write */
    uint64_t end = (at + ns) * IMDB_TSEG_SECTOR;
    uint8_t small[8 * IMDB_TSEG_SECTOR];
    uint8_t *buf = piece <= 8 ? small : imdb_alloc(piece * IMDB_TSEG_SECTOR, e);
    if (!buf) return e->code;
    int rc = IMDB_OK;
    for (size_t i = 0; i < ns && !rc; i += piece) {
        size_t k = ns - i < piece ? ns - i : piece;
        imdb_tgroup_fill(&g, frame, len, i, k, buf);
        rc = imdb_pwrite_all(db->logfd, buf, k * IMDB_TSEG_SECTOR, (int64_t)((at + i) * IMDB_TSEG_SECTOR), e);
    }
    uint64_t fill = end > db->log_fill ? end : db->log_fill; /* a frame past the fill grew the file */
    bool big = (uint64_t)ns * IMDB_TSEG_SECTOR > IMDB_LOG_FILL_LOW;
    /* group commit: a deferred frame takes --nosync's path for its own append (no fill extension, no fdatasync: the
     * group's sync does both, imdb_group_sync); db->sync itself is never flipped */
    bool now = db->sync && !db->deferring;
    bool extend = !rc && now && !big && fill - end < IMDB_LOG_FILL_LOW, synced = false, sync_failed = false;
    if (extend) rc = log_write_zeros(db->logfd, fill, IMDB_LOG_FILL_CHUNK, e);
    if (!rc && now) {
        if (imdb_io_fdatasync(db->logfd) != 0) {
            rc = imdb_fail(e, IMDB_ERR_IO, "fdatasync(log) failed: %s; reopen (the commit may or may not be there)",
                           strerror(errno));
            sync_failed = true;
        } else {
            synced = true;
        }
    }
    if (rc) {
        /* as in the untagged case, never a partial frame left behind, else fail-stop */
        bool back = true;
        for (size_t i = 0; i < ns && back; i += piece) {
            size_t k = ns - i < piece ? ns - i : piece;
            memset(buf, 0, k * IMDB_TSEG_SECTOR);
            if (i == 0 && was_open && g.len % IMDB_TSEG_PAYLOAD) memcpy(buf, g.last, IMDB_TSEG_SECTOR);
            imdb_err eb = {0};
            back = imdb_pwrite_all(db->logfd, buf, k * IMDB_TSEG_SECTOR, (int64_t)((at + i) * IMDB_TSEG_SECTOR), &eb) == 0;
        }
        /* (a deferred frame's put-back is not synced: an fdatasync mid-group would make durable the sectors the
         * group's next frame rewrites; the group's own sync makes the put-back durable with the rest) */
        if (!back || (now && imdb_io_fdatasync(db->logfd) != 0) || sync_failed) db->failed = true;
        else if (now && was_open) log_group_end(db); /* group commit: that fdatasync flushed the open group's sectors
                                                     * (the put-back restored its last): the group ends there, so no
                                                     * later frame rewrites a flushed sector; it stays pending (its
                                                     * watermark at the next sync), as none of it was acknowledged */
        if (buf != small) imdb_free(buf);
        return rc;
    }
    if (buf != small) imdb_free(buf);
    db->log_fill = extend ? fill + IMDB_LOG_FILL_CHUNK : fill;
    imdb_tgroup_advance(&g, frame, len);
    db->log_tg = g;
    db->log_group = true;
    if (synced) log_group_end(db);
    return IMDB_OK;
}

static void group_durable(imdb_db *db, uint64_t seq); /* (group commit: below)*/

int imdb_log_append(imdb_db *db, const uint8_t *frame, size_t len, imdb_err *e)
{
    if (db->logfd < 0 || db->log_rotate) {
        if (log_new_segment(db, imdb_frame_seq(frame), e)) return e->code;
        db->seg_time[db->nsegs - 1] = imdb_frame_time(frame); /* the segment's first commit: expiry reads it */
    }
    if (!db->log_tagged) /* format 1: a writable open made the last segment tagged, a new one is made tagged */
        return imdb_fail(e, IMDB_ERR_STATE, "log: an untagged segment to append to");
    int rc = log_put_tagged(db, frame, len, e);
    if (rc) return rc;
    db->log_size += len;
    db->stats.log_bytes += len; /* P1 M1 */
    if ((!db->sync || db->deferring) && !db->unsynced_from) db->unsynced_from = imdb_frame_seq(frame);
    if (db->deferring) return IMDB_OK; /* group commit: DURABLE and the anchor at the group's sync (imdb_group_sync) */
    bool grouped = db->sync && db->group_last; /* a synced append: the open group's frames are durable with it */
    /* the watermark moves only now: a shipper never sees a frame that could still be truncated */
    imdb_err e2 = {0};
    if (durable_publish(db, imdb_frame_seq(frame), imdb_frame_hash(frame), db->sync != 0, false, &e2)) {
        /* the commit stands (it is in the log, synced); shipping would stall behind a stale watermark */
        db->failed = true;
        /* Under --durable-ack the acknowledgement is the synced watermark: without it there is no OK.
         * The frame stays (cutting it would need the syncs that just failed); after a crash, damage
         * to it is dropped as an append never acknowledged, which this error makes true. */
        if (db->strict)
            return imdb_fail(e, IMDB_ERR_IO, "commit %llu reached the log but is not acknowledged: %s (a strict watermark: --durable-ack or group commit); the "
                             "handle is stopped: reopen, and the commit is there unless its frame is damaged first",
                             (unsigned long long)imdb_frame_seq(frame), e2.msg);
        snprintf(db->warning, sizeof db->warning, "commit %llu is durable, but %s; reopen to recover",
                 (unsigned long long)imdb_frame_seq(frame), e2.msg);
    }
    /* the anchor names only commits on disk: here when this one was synced, else at the next sync point */
    const uint8_t *d = frame + IMDB_FRAME_HDR;
    if (db->sync && anchor_write(db, imdb_frame_seq(frame), imdb_get_le32(d + 1), d + 13, d + 45, false, &e2)) {
        db->failed = true;
        snprintf(db->warning, sizeof db->warning, "commit %llu is durable, but %s; reopen to recover",
                 (unsigned long long)imdb_frame_seq(frame), e2.msg);
    }
    if (grouped) group_durable(db, db->seq); /* (this frame's commit is installed after: its own answer comes later) */
    return IMDB_OK;
}

/* group commit: the open group is durable (its sync, or a synced append after it): nothing pending, the host told
 * the seq the durability now reaches (everything installed by then) */
static void group_durable(imdb_db *db, uint64_t seq)
{
    db->group_n = 0, db->group_bytes = 0, db->group_last = 0, db->group_t0 = 0;
    db->unsynced_from = 0;
    if (db->durable_hook) db->durable_hook(db->durable_ctx, seq);
}

int imdb_set_group_commit(imdb_db *db, bool on, imdb_err *e)
{
    if (!on) { /* the group made durable, deferral off; the watermark stays strict (never a plain record after it) */
        if (db->group_last && imdb_group_sync(db, e)) return e->code;
        db->group_ok = false;
        return IMDB_OK;
    }
    if (!db->sync || db->read_only || db->replica) return IMDB_OK; /* nothing to defer: --nosync, a reader, a replica */
    if (db->failed) return imdb_fail(e, IMDB_ERR_STATE, "database handle failed earlier; reopen to recover");
    if (db->group_ok) return IMDB_OK;
    /* DURABLE strict from here on, the deferred commits' and every other's: a strict record followed by a plain one
     * (rewritten in place unsynced) could survive a crash alone, and a damaged frame of a commit acknowledged after it
     * would then be dropped as never acknowledged. The strict record is published now, synced, before any commit
     * defers (every commit to db->seq is durable: a synchronous handle with no group open), so the first group too
     * lies past a strict watermark (the advisor's 13:16 review: else a torn sector in it was DAMAGED past the open's
     * plain record, an operator's recover) */
    db->strict = true;
    if (durable_publish(db, db->seq, db->head, true, true, e)) {
        db->failed = true; /* a watermark it cannot vouch for: fail-stop, as a failed sync */
        return e->code;
    }
    db->group_ok = true;
    return IMDB_OK;
}

uint64_t imdb_group_pending(const imdb_db *db) { return db->group_last; }

void imdb_set_durable_hook(imdb_db *db, void (*fn)(void *ctx, uint64_t seq), void *ctx)
{
    db->durable_hook = fn, db->durable_ctx = ctx;
}

static _Atomic uint32_t g_group_hold_ms; /* tests: once, the next group's sync waits this long before its fdatasync */
void imdb_test_group_hold(uint32_t ms) { atomic_store(&g_group_hold_ms, ms); }
static _Atomic uint32_t g_group_delay_us; /* tests: every group's sync waits this long (0: none) */
void imdb_test_group_delay(uint32_t us) { atomic_store(&g_group_delay_us, us); }
static _Atomic uint64_t g_group_age_us; /* tests: the age bound in place of IMDB_GROUP_AGE_US (0: the constant) */
void imdb_test_group_age(uint64_t us) { atomic_store(&g_group_age_us, us); }
uint64_t imdb_group_age_us(void)
{
    uint64_t v = atomic_load(&g_group_age_us);
    return v ? v : IMDB_GROUP_AGE_US;
}

int imdb_group_sync(imdb_db *db, imdb_err *e)
{
    if (!db->group_last) return IMDB_OK;
    uint32_t hold = atomic_exchange(&g_group_hold_ms, 0);
    if (hold) usleep(hold * 1000u); /* (tests: a group pending, its answers held, for this long) */
    uint32_t delay = atomic_load(&g_group_delay_us);
    if (delay) usleep(delay); /* (tests: every group's sync this much slower, IMDB_SRV_GROUP_HOLD_US: held replies met) */
    if (db->failed) return imdb_fail(e, IMDB_ERR_STATE, "database handle failed earlier; reopen to recover");
    /* the fill: extended before the group's fdatasync when low (one flush for both), past the group's last sector and
     * the fill's end, so the next groups keep landing in durable zeros (an overwrite, not an append: 0.75 ms against
     * 1.73 ms a sync on the work disk's probe); a failed extension is no error (zeros past the end, unsynced) */
    if (db->log_tagged && db->logfd >= 0 && db->log_group) {
        uint64_t end = (db->log_tg.sector + (db->log_tg.len + IMDB_TSEG_PAYLOAD - 1) / IMDB_TSEG_PAYLOAD) * IMDB_TSEG_SECTOR;
        uint64_t fill = end > db->log_fill ? end : db->log_fill;
        imdb_err ez = {0};
        if (fill - end < IMDB_LOG_FILL_LOW && !log_write_zeros(db->logfd, fill, IMDB_LOG_FILL_CHUNK, &ez))
            db->log_fill = fill + IMDB_LOG_FILL_CHUNK;
    }
    if (sync_segments_from(db, db->unsynced_from ? db->unsynced_from : db->group_last, e)) {
        db->failed = true; /* an uncertain sync: fail-stop (none of the group was acknowledged) */
        return e->code;
    }
    log_group_end(db);
    uint64_t first = db->group_last - db->group_n + 1;
    imdb_err e2 = {0};
    if (durable_publish(db, db->seq, db->head, true, false, &e2)) { /* the acknowledgement is the strict watermark */
        db->failed = true;
        return imdb_fail(e, IMDB_ERR_IO, "commits %llu to %llu reached the log but are not acknowledged: %s; the handle is "
                         "stopped: reopen, and they are there unless a frame of theirs is damaged first",
                         (unsigned long long)first, (unsigned long long)db->group_last, e2.msg);
    }
    if (anchor_publish(db, false, &e2)) snprintf(db->warning, sizeof db->warning, "commit %llu is durable, but %s; reopen to "
                                                  "recover", (unsigned long long)db->seq, e2.msg);
    group_durable(db, db->seq);
    return IMDB_OK;
}

int imdb_group_tick(imdb_db *db, uint64_t us, imdb_err *e)
{
    if (!db->group_last || !us || imdb_mono_ns() - db->group_t0 < us * 1000u) return IMDB_OK;
    return imdb_group_sync(db, e);
}

/* Segment i's first commit time: recorded when this process began the segment, else read once from
 * its first frame. 0 when there is none yet (a segment begun for a commit not made, or past KNOWN, the last commit
 * known to be made: db->seq, or the snapshot an open loads before its replay sets it); UINT64_MAX when
 * it cannot be read (warned once). Expiry takes either as too recent to expire at. */
static uint64_t seg_start_time(imdb_db *db, size_t i, uint64_t known)
{
    if (!db->seg_time[i] && db->segs[i] <= known) {
        imdb_err e2 = {0};
        uint64_t t = 0;
        if (imdb_logseg_first_time(db->logdirfd, db->segs[i], &t, &e2) == IMDB_OK) {
            db->seg_time[i] = t;
        } else {
            db->seg_time[i] = UINT64_MAX;
            snprintf(db->warning, sizeof db->warning, "expiry cannot read when log segment %llu began (%s)",
                     (unsigned long long)db->segs[i], e2.msg);
        }
    }
    return db->seg_time[i];
}

/* The newest segment start at least r old at time now (0: none). Commit times only increase, so the
 * segments' first times do too: a binary search, each time it reads kept, after the oldest alone (a
 * database younger than its retentions reads one segment's first frame, once). */
static uint64_t expiry_point(imdb_db *db, uint64_t now, uint64_t r, uint64_t known)
{
    if (now <= r || !db->nsegs) return 0;
    uint64_t cut = now - r, t0 = seg_start_time(db, 0, known);
    if (!t0 || t0 == UINT64_MAX || t0 > cut) return 0;
    size_t lo = 1, hi = db->nsegs;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        uint64_t t = seg_start_time(db, mid, known);
        if (t && t != UINT64_MAX && t <= cut) lo = mid + 1;
        else hi = mid;
    }
    return lo ? db->segs[lo - 1] : 0;
}

uint64_t imdb_window_floor(imdb_db *db, uint64_t cap)
{
    if (db->evict_eager) return cap;
    if (db->mem_window_us == UINT64_MAX || !db->nsegs || !db->seg_time) return 0;
    uint64_t s = expiry_point(db, now_us(), db->mem_window_us, cap > db->seq ? cap : db->seq); /* an open: before seq */
    if (s < 2) return 0;
    return s - 1 < cap ? s - 1 : cap;
}

/* The memory window's policy (stage 3b), between transactions on every copy: once the versions ended since the last
 * pass reach IMDB_EVICT_MIN and an eighth of those held (a pass rebuilds the indexes: its work stays a constant share
 * of what it frees), the floor moves to the end of the newest log segment whose successor began at least the window
 * ago (expiry's segment starts, so a copy needs no commit index to find it; nothing derived reads the clock). */
void imdb_evict_policy(imdb_db *db)
{
    if (db->in_txn || db->active || db->failed) return;
    if (!db->evict_eager) { /* once enough have ended (the eager mode, the matrix's third pass, at every publish) */
        if (db->ended_pass < IMDB_EVICT_MIN) return;
        uint64_t held = 0;
        for (uint32_t i = 0; i < db->nt; i++) held += db->t[i]->nheld;
        if (db->ended_pass < held / 8) return;
    }
    uint64_t f = imdb_window_floor(db, db->lake_seq);
    imdb_err e2 = {0};
    if (f <= db->mem_floor) return;
    if (db->group_last && imdb_group_sync(db, &e2)) return; /* group commit: durable before the physical work (its answers wait on nothing long) */
    if (imdb_evict(db, f, &e2)) imdb_warn(db, "a table kept versions past the memory window (%s)", e2.msg);
}

/* Expiry by retention (primary only, between transactions): a table kept for R moves its horizon
 * to the newest log segment start at least R old, by one logged EXPIRE commit for every table due
 * (log.h). A segment start, because those are the commits a verifier keeps the times of, so the log
 * itself proves that R was honoured; it is also where RETIRE can cut the log. History is answered
 * for at least R, and up to one segment longer. No open transaction holds it back: one whose
 * snapshot is older than R has been open that long, and its next read of the table conflicts
 * (sql_exec.c). */
static void expire(imdb_db *db)
{
    if (!db->nsegs || !db->seg_time) return;
    uint64_t now = now_us();
    if (now <= db->last_time) now = db->last_time + 1; /* the EXPIRE commit's own time: its rule's */
    bool due = false;
    for (uint32_t i = 0; i < db->nt && !due; i++) {
        const imdb_table *t = db->t[i];
        due = t->retention_us != IMDB_RETAIN_FOREVER && expiry_point(db, now, t->retention_us, db->seq) > t->horizon;
    }
    if (!due) return;
    imdb_err eg = {0};
    if (db->group_last && imdb_group_sync(db, &eg)) return; /* group commit: durable before the pass */
    uint64_t t0 = imdb_mono_ns(); /* P1 M1: a pass that expires something, its commit included */
    imdb_err e2 = {0};
    int rc = imdb_begin(db, &e2);
    for (uint32_t i = 0; i < db->nt && !rc; i++) { /* by table: one op each */
        const imdb_table *t = db->t[i];
        uint64_t s = t->retention_us == IMDB_RETAIN_FOREVER ? 0 : expiry_point(db, now, t->retention_us, db->seq);
        if (s > t->horizon) rc = imdb_expire_op(db, t->s.id, s, &e2);
    }
    if (rc && db->in_txn) imdb_rollback(db);
    if (!rc) {
        db->tx_time = now;
        rc = imdb_commit(db, &e2);
    }
    if (rc) snprintf(db->warning, sizeof db->warning, "automatic expiry failed (%s)", e2.msg);
    imdb_stats_maint(db, IMDB_MT_EXPIRE, t0);
}

/* Retirement (primary only, between transactions, after expiry): the boundary is the lowest horizon less one,
 * lowered to the last commit of a log segment (a horizon set by COMPACT ... PURGE need not be a segment start);
 * a table kept FOREVER holds horizon 0, so there is none while one exists. RETIRE rewrites the segments that
 * straddle the boundary and rebuilds every index, so it waits until the versions it drops reach the live rows
 * and an eighth of those held: its work stays a constant share of what it frees. The count for a boundary never
 * changes (versions ending later end past it), so it is taken once, when the boundary moves. */
int imdb_seg_starts(imdb_db *db, uint64_t lo, uint64_t hi, imdb_buf *out, uint32_t *n, imdb_err *e)
{
    *n = 0;
    /* first those an earlier cut took from the disk: its FLOOR has them, below the first segment still here (a later
     * floor's range can reach below the earlier one: an EXPIRE after it may name one; found by the 10-30 smoke) */
    uint64_t first = db->nsegs ? db->segs[0] : UINT64_MAX;
    for (uint32_t i = 0; i < db->nfloor_starts; i++) {
        uint64_t s = imdb_get_le64(db->floor_starts + 16 * i);
        if (s <= lo || s > hi || s >= first) continue;
        imdb_buf_put(out, db->floor_starts + 16 * i, 16);
        (*n)++;
    }
    for (size_t i = 0; i < db->nsegs && db->segs[i] <= hi; i++) {
        if (db->segs[i] <= lo) continue;
        uint64_t t = seg_start_time(db, i, db->seq);
        if (!t || t == UINT64_MAX)
            return imdb_fail(e, IMDB_ERR_IO, "when log segment %llu began cannot be read", (unsigned long long)db->segs[i]);
        imdb_buf_put_u64(out, db->segs[i]);
        imdb_buf_put_u64(out, t);
        (*n)++;
    }
    return imdb_buf_check(out, e);
}

uint64_t imdb_retire_candidate(const imdb_db *db, uint64_t cap)
{
    uint64_t hmin = UINT64_MAX;
    for (uint32_t i = 0; i < db->nt; i++)
        if (db->t[i]->horizon < hmin) hmin = db->t[i]->horizon;
    if (!db->nt || hmin <= db->boundary + 1 || !db->nsegs) return 0;
    if (cap < hmin - 1) hmin = cap + 1; /* a protected replica's acknowledged commit caps it (retire_policy) */
    size_t si = imdb_logseg_find(db->segs, db->nsegs, hmin); /* the start at or below the lowest horizon */
    if (si == db->nsegs || db->segs[si] < 2) return 0;
    /* lowered to the latest keeper, the end of segment j - 1: its manifest is there for the FLOOR (lake.c) */
    for (size_t j = si; j >= 1; j--) {
        uint64_t B = db->segs[j] - 1;
        if (B <= db->boundary) return 0;
        if (B < db->seq && imdb_is_keeper(db->floor_stride, db->segs[j - 1], B)) return B;
    }
    return 0;
}

/* whether a RETIRE at B is due: the versions it would drop reach the live count and an eighth of those kept (each
 * RETIRE rewrites the segments holding them); the count, a walk of the lake's ends (every version it drops was
 * flushed, held in memory or not: stage 3b), is kept per candidate (slot 0 the policy's own, 1 one a replica
 * capped) until B moves or a RETIRE drops versions (lake.c resets both) */
static bool retire_due(imdb_db *db, uint64_t B, int slot)
{
    if (B != db->retire_cand[slot]) {
        uint64_t n = 0;
        imdb_err e = {0};
        for (uint32_t i = 0; i < db->nt; i++)
            for (uint32_t k = 0; k < db->t[i]->nseg; k++) {
                imdb_segment *g = db->t[i]->seg[k];
                int64_t m = imdb_seg_ended_by(g, B); /* (b2): by its marks; only a segment whose ends straddle B is read */
                if (m >= 0) {
                    n += (uint64_t)m;
                    continue;
                }
                const imdb_segimg *gi = imdb_seg_pin(db->t[i], g, &e);
                if (!gi) return false; /* not due: the next policy check counts again */
                for (uint32_t r = 0; r < g->nrows; r++) n += gi->end[r] != IMDB_LIVE && gi->end[r] <= B;
            }
        db->retire_cand[slot] = B;
        db->retire_cand_n[slot] = n;
    }
    uint64_t live = 0, kept = 0, n = db->retire_cand_n[slot];
    for (uint32_t i = 0; i < db->nt; i++) { /* the lake's rows and the memtable's versions */
        const imdb_table *t = db->t[i];
        live += t->live;
        kept += t->nver - t->mem_first;
        for (uint32_t k = 0; k < t->nseg; k++) kept += t->seg[k]->nrows;
    }
    return n && n >= live && n >= kept / 8;
}

static void retire_policy(imdb_db *db)
{
    if (db->no_auto_retire) return;
    uint64_t B = imdb_retire_candidate(db, UINT64_MAX);
    if (!B || !retire_due(db, B, 0)) return;
    /* due: first the replicas it would strand. One heard from within the hold keeps the log past its acknowledged
     * commit, which the cut would take from ship; one silent longer is seeded again (stage 3a (e)). Held back, the
     * policy looks again a second later, not at every statement (a backward clock looks at once). */
    uint64_t now = now_us();
    if (db->retire_held_us && now >= db->retire_held_us && now - db->retire_held_us < IMDB_RETIRE_RECHECK_US) return;
    db->retire_held_us = 0;
    uint64_t cap = UINT64_MAX;
    imdb_err re = {0};
    int hr = imdb_replicas_hold(db, &cap, &re);
    if (hr < 0) snprintf(db->warning, sizeof db->warning, "automatic RETIRE waits: %s", re.msg);
    if (hr || (cap < B && (!(B = imdb_retire_candidate(db, cap)) || !retire_due(db, B, 1)))) {
        db->retire_held_us = now ? now : 1;
        return;
    }
    imdb_err e2 = {0};
    if (db->group_last && imdb_group_sync(db, &e2)) return; /* group commit: durable before the physical work */
    if (imdb_retire(db, B, &e2)) snprintf(db->warning, sizeof db->warning, "automatic RETIRE failed (%s)", e2.msg);
}

/* Primary-only policy, but a logged op: once the segment passes the threshold a
 * CHECKPOINT ends it, so open replays at most about that much and replicas
 * rotate at the same commit. It runs between transactions, never inside a
 * commit, so a COMMIT reports its own commit number. */
static int maintain_body(imdb_db *db, imdb_err *e)
{
    (void)e;
    if (db->in_txn || db->active || db->replica || db->read_only || db->failed) return IMDB_OK;
    expire(db); /* a logical op: nothing published, so it changes no CHECKPOINT's timing */
    if (db->failed) return IMDB_OK;
    retire_policy(db); /* a publish: it ends the segment, as a CHECKPOINT would */
    if (db->failed) return IMDB_OK;
    /* synchronous publication: the lake files then answer at the latest commit too (one more commit and a
     * lake publication per change: the price is measured in docs/plan-round3.md) */
    bool due = db->checkpoint_bytes && db->log_size >= db->checkpoint_bytes && !db->log_rotate && db->nt;
    if (due || (db->lake_sync && db->lake_dirty && db->nt)) {
        imdb_err e2 = {0};
        /* group commit: the group durable before the CHECKPOINT builds (seconds, for a large one): no answer waits on it */
        if (db->group_last && imdb_group_sync(db, &e2)) return IMDB_OK;
        if (imdb_checkpoint(db, &e2))
            snprintf(db->warning, sizeof db->warning, "automatic CHECKPOINT failed (%s)", e2.msg);
    }
    imdb_evict_policy(db); /* last: a CHECKPOINT just now may let versions go */
    return IMDB_OK;
}

/* one operation (stage 3c-1): the segment cache trims when the outermost ends */
int imdb_maintain(imdb_db *db, imdb_err *e)
{
#ifdef IMDB_STORE_CHECKS
    if (db->ro_stmt) { /* N2a slice 3a: the policies run between statements: a read-only statement's flag never outlives it */
        fprintf(stderr, "imagedb: a read-only statement's backstop still set at the policies\n");
        abort();
    }
#endif
    imdb_op_enter(db);
    bool was = db->maintaining; /* N1b: its commits are not a statement's (db->stmt_seq) */
    db->maintaining = true;
    int rc = maintain_body(db, e);
    db->maintaining = was;
    imdb_op_leave(db);
    return rc;
}

/* Builds, appends and installs the open transaction as one commit. */
/* Before each commit, check that the anchor is readable and authentic for known epochs;
 * a newer epoch's unknown key makes us stop too. This detects an already published promotion,
 * but the read and commit are not atomic: exclusive fencing needs coordination outside this check. */
static int anchor_fenced(imdb_db *db, imdb_err *e)
{
    if (db->anchorfd < 0 || !db->anchor_path) return IMDB_OK;
    uint8_t b[IMDB_ANCHOR_FILE + 1];
    int fd = imdb_io_open(db->anchor_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW); /* whatever file is there now */
    ssize_t n = fd < 0 ? -1 : imdb_io_pread(fd, b, sizeof b, 0);
    if (fd >= 0) close(fd);
    if (n != IMDB_ANCHOR_FILE) {
        db->failed = true;
        return imdb_fail(e, IMDB_ERR_IO, "fenced: cannot read the complete anchor; reopen to recover");
    }
    uint32_t cur = imdb_current_epoch(db);
    bool valid = false;
    for (size_t off = 0; off < IMDB_ANCHOR_FILE; off += IMDB_ANCHOR_SLOT) {
        imdb_anchor a;
        imdb_err ed = {0};
        if (imdb_anchor_decode(b + off, IMDB_ANCHOR_LEN, &a, &ed)) continue; /* the other slot may be intact */
        if (memcmp(a.db_id, db->db_id, 16) != 0) {
            db->failed = true;
            return imdb_fail(e, IMDB_ERR_AUTH, "fenced: anchor belongs to another database");
        }
        if (a.epoch > cur) {
            db->failed = true;
            return imdb_fail(e, IMDB_ERR_STATE, "fenced: the anchor names writer epoch %u, newer than this writer's %u "
                             "(another writer was promoted); this handle stops", a.epoch, cur);
        }
        if (!imdb_anchor_authentic(&a, db->wep[a.epoch].k.pk)) {
            db->failed = true;
            return imdb_fail(e, IMDB_ERR_AUTH, "fenced: anchor signature is invalid");
        }
        valid = true;
    }
    if (!valid) {
        db->failed = true;
        return imdb_fail(e, IMDB_ERR_CORRUPT, "fenced: anchor has no intact record");
    }
    return IMDB_OK;
}

/* L stage 2: an erased role entry's commit, for the redaction (a note that fails stops the handle: reopen replays) */
static int erase_role_note(void *arg, const imdb_rerase *x, bool pending, imdb_err *e)
{
    imdb_db *db = arg;
    imdb_err e2 = {0};
    if (!pending && imdb_redact_note(db, x->seq, &e2)) db->failed = true;
    (void)e;
    return IMDB_OK;
}

/* group commit: a commit of row ops alone (and its sequence marks) defers its sync; every other kind (DDL, roles, an
 * ERASE, a writer key, a view) syncs as before, and its synced append makes the open group durable with it */
static bool group_deferrable(const imdb_db *db)
{
    if (!db->group_ok || !db->sync || db->failed || !db->ntx) return false;
    for (uint32_t i = 0; i < db->ntx; i++) {
        uint8_t k = db->tx[i].code;
        if (k != IMDB_OP_INSERT && k != IMDB_OP_DELETE && k != IMDB_OP_UPDATE && k != IMDB_OP_SEQ_ADVANCE) return false;
    }
    return true;
}

/* commit_body's mark for sequence id (own: its transaction's nextval touched it), when one is due; on an error the
 * transaction is rolled back (as commit_body's other refusals) */
static int seq_mark_one(imdb_db *db, uint32_t id, bool own, bool sets, imdb_err *e)
{
    if (id >= db->nseqs) { /* never: the undo of a CREATE SEQUENCE takes its id out (an internal error) */
        imdb_rollback(db);
        db->failed = true;
        return imdb_fail(e, IMDB_ERR_STATE, "commit: a transaction's sequence %u is not in the catalog; reopen", id);
    }
    const imdb_sequence *s = &db->seqs[id];
    if (!own && (s->dropped_at || !s->created_at)) return IMDB_OK; /* another's: live, its CREATE in the log already */
    if (s->dropped_at) {
        int src = imdb_fail(e, IMDB_ERR_CONFLICT, "sequence %s was dropped at commit %llu; roll back and retry the "
                            "transaction", s->d.name, (unsigned long long)s->dropped_at);
        imdb_rollback(db);
        return src;
    }
    if (!s->called) return IMDB_OK; /* a setval(..., false) since: its SEQ_SET states the whole state (the advisor) */
    int64_t mark = 0;
    if (!seq_mark_due(db, s, sets, own, &mark)) return IMDB_OK; /* s117 part B: within what the log holds */
    imdb_op *op = tx_push(db, e);
    if (!op) {
        imdb_rollback(db);
        return e->code;
    }
    op->code = IMDB_OP_SEQ_ADVANCE;
    op->seq = id;
    op->sval = mark;
    return IMDB_OK;
}

static int commit_body(imdb_db *db, imdb_err *e)
{
    if (!db->in_txn) return imdb_fail(e, IMDB_ERR_STATE, "no transaction");
    uint64_t tx_time = db->tx_time; /* this commit's alone */
    db->tx_time = 0;
    /* F2a-2: each sequence this transaction's nextval touched logs its mark, last and by sequence (log.h); one
     * dropped since (a parked transaction resumed after the drop) takes nothing. s117 part B: its own draws past what
     * the log holds log the exact last value (as before part B), within an outstanding reserve nothing; and while any
     * sequence is past the log outside this transaction (db->seq_past: a session's block still open, a refused
     * statement's or a rolled-back block's draws), a commit that may carry marks (row ops, marks and setvals alone: log.h
     * keeps every other kind alone, or its rows' kind) marks every live, committed one past the log too, with its reserve,
     * so any such commit makes every value handed out before it durable (PostgreSQL's busy case: fe/engines/
     * pg-openblock.out). The flag is raised only where draws can lose their commit (seq_next in a block, imdb_rollback),
     * so a commit of autocommit draws walks no sequence */
    bool entry_past = db->seq_past, sets = false, carry = entry_past; /* sets: a SEQ_SET here, seq_mark_due's to compare */
    for (uint32_t i = 0; (db->ntxseq || carry) && i < db->ntx; i++) {
        uint8_t c = db->tx[i].code;
        sets |= c == IMDB_OP_SEQ_SET;
        carry &= c == IMDB_OP_INSERT || c == IMDB_OP_DELETE || c == IMDB_OP_UPDATE || c == IMDB_OP_SEQ_SET;
    }
    int mrc = IMDB_OK;
    if (!carry) {
        for (uint32_t k = 0; !mrc && k < db->ntxseq; k++) mrc = seq_mark_one(db, db->txseq[k], true, sets, e);
    } else { /* every id in order, the transaction's own (sorted) merged in: the marks by sequence */
        uint32_t k = 0;
        for (uint32_t id = 0; !mrc && id < db->nseqs; id++) {
            bool own = k < db->ntxseq && db->txseq[k] == id;
            k += own;
            mrc = seq_mark_one(db, id, own, sets, e);
        }
        if (!mrc && k < db->ntxseq) mrc = seq_mark_one(db, db->txseq[k], true, sets, e); /* past the catalog: its error */
    }
    if (mrc) return mrc;
    for (uint32_t k = 0; k < db->ntxseq && !db->seq_past; k++) /* s117 part B: should this commit fail from here on, its */
        db->seq_past = imdb_seq_past(&db->seqs[db->txseq[k]]); /* draws are flagged (the rollbacks below see none) */
    db->ntxseq = 0;
    if (db->ntx == 0) {
        db->in_txn = false;
        db->nundo = 0;
        return IMDB_OK;
    }
    int frc = anchor_fenced(db, e);
    /* a table dropped since this transaction wrote it (a parked transaction, resumed after the drop) takes nothing */
    for (uint32_t i = 0; !frc && i < db->ntx; i++) {
        uint8_t code = db->tx[i].code;
        bool on_table = code == IMDB_OP_INSERT || code == IMDB_OP_DELETE || code == IMDB_OP_UPDATE || code == IMDB_OP_COMPACT ||
                        code == IMDB_OP_CREATE_INDEX || code == IMDB_OP_DROP_INDEX || code == IMDB_OP_SET_RETENTION ||
                        code == IMDB_OP_DROP_TABLE; /* not EXPIRE: a dropped table's history still expires */
        if (on_table && db->tx[i].table < db->nt && db->t[db->tx[i].table]->dropped_at)
            frc = imdb_fail(e, IMDB_ERR_CONFLICT, "table %s was dropped at commit %llu; roll back and retry the transaction",
                            db->t[db->tx[i].table]->s.name, (unsigned long long)db->t[db->tx[i].table]->dropped_at);
    }
    if (!frc) frc = imdb_fk_check(db, 0, e); /* F2b-2: every write against the state now (a parked transaction's replay
                                               * met the commits since; the API's writes have no statement end) */
    /* the commit index doubles now and then: a commit that writes rows is refused here, before
     * anything is logged; deletions and the physical ops (the ways down) never are */
    bool grows = false;
    for (uint32_t i = 0; i < db->ntx; i++) grows |= db->tx[i].code == IMDB_OP_INSERT || db->tx[i].code == IMDB_OP_UPDATE;
    if (!frc && grows && db->nci == db->capci)
        frc = imdb_mem_admit(db, (db->capci ? db->capci : 256) * sizeof(imdb_commit_info), e);
    /* the ordered indexes take the new versions once the commit is durable: what that allocates,
     * every carry counted whole, is admitted here instead, before anything is logged */
    for (uint32_t i = 0; !frc && grows && db->mem_limit && i < db->nt; i++) {
        const imdb_table *t = db->t[i];
        uint64_t k = t->nver > t->idx_upto ? t->nver - t->idx_upto : 0, g = 0;
        for (uint32_t j = 0; k && j < t->nidx; j++)
            if (t->idx[j].ox) g += imdb_oidx_growth(t->idx[j].ox, k);
        if (g) frc = imdb_mem_admit(db, g, e);
    }
    if (frc) {
        imdb_rollback(db);
        return frc;
    }
    int rc = IMDB_OK;
    imdb_buf hdr, pay, frame;
    imdb_buf_init(&hdr);
    imdb_buf_init(&pay);
    imdb_buf_init(&frame);
    imdb_lthash *delta = imdb_alloc_aligned(db->nt ? db->nt : 1, sizeof *delta, e);
    bool *touched = imdb_alloc_array(db->nt ? db->nt : 1, sizeof *touched, e);
    if (!delta || !touched) {
        rc = e->code;
        goto fail;
    }
    for (uint32_t i = 0; i < db->ntx; i++) {
        imdb_op *o = &db->tx[i];
        if (o->code == IMDB_OP_INSERT || o->code == IMDB_OP_UPDATE) o->row = db->t[o->table]->arena.p + db->tx_row_off[i];
    }
    if ((rc = imdb_digest_delta(db->meta.digest_alg, db->tx, db->ntx, db->nt, delta, touched, e))) goto fail;
    imdb_digest_drops(db, db->tx, db->ntx, db->nt, delta, touched); /* a DROP TABLE: minus its table's lanes */
    imdb_lthash global = db->global;
    for (uint32_t t = 0; t < db->nt; t++)
        if (touched[t]) imdb_lthash_add(&global, &delta[t]);

    imdb_commit_rec c;
    memset(&c, 0, sizeof c);
    c.seq = db->seq + 1;
    c.alg = db->meta.digest_alg;
    c.time_us = tx_time ? tx_time : now_us();
    if (c.time_us <= db->last_time) c.time_us = db->last_time + 1;
    memcpy(c.prev, db->head, 32);
    c.lver = db->log_format >= 2 || (db->ntx == 1 && db->tx[0].code == IMDB_OP_FORMAT_STEP) ? IMDB_LOG_VERSION_F2 : IMDB_LOG_VERSION;
    c.ops = db->tx;
    c.nops = db->ntx;
    imdb_lthash_digest(db->meta.digest_alg, &global, c.digest);
    imdb_commit_encode_header(&c, &hdr);
    imdb_commit_encode_payload(&c, &pay);
    if ((rc = imdb_buf_check(&hdr, e)) || (rc = imdb_buf_check(&pay, e))) goto fail;
    imdb_commit_hash(hdr.p, hdr.len, c.hash);
    if (hdr.len > IMDB_MAX_HEADER) {
        rc = imdb_fail(e, IMDB_ERR_LIMIT, "commit header exceeds %u bytes", IMDB_MAX_HEADER);
        goto fail;
    }
    c.hlen = (uint32_t)hdr.len;
    uint8_t msg[IMDB_SIGMSG_LEN];
    imdb_commit_sigmsg(c.seq, c.hlen, c.hash, msg);
    imdb_sign(&db->signer, msg, sizeof msg, c.sig);
    imdb_frame_build(hdr.p, hdr.len, c.seq, c.hash, c.sig, pay.p, pay.len, &frame);
    if ((rc = imdb_buf_check(&frame, e))) goto fail;
    db->deferring = group_deferrable(db); /* group commit: its append alone deferred (log_put_tagged, imdb_log_append) */
    rc = imdb_log_append(db, frame.p, frame.len, e);
    bool deferred = db->deferring;
    db->deferring = false;
    if (rc) goto fail;
    for (uint32_t i = 0; i < db->ntx; i++)
        if (imdb_op_publishes_manifest(db->tx[i].code)) db->log_rotate = true; /* the commit ends its segment */

    /* durable: install */
    for (uint32_t i = 0; i < db->ntx; i++) { /* s117: the marks and setvals this commit logged: the sequences' logged state */
        const imdb_op *so = &db->tx[i];
        if ((so->code == IMDB_OP_SEQ_ADVANCE || so->code == IMDB_OP_SEQ_SET) && so->seq < db->nseqs) {
            imdb_sequence *ls = &db->seqs[so->seq];
            ls->lg_last = so->sval;
            if (so->code == IMDB_OP_SEQ_SET) ls->lg_base = so->sval, ls->lg_called = so->scalled;
            else ls->lg_called = true;
        }
    }
    if (!entry_past || carry) db->seq_past = false; /* s117 part B: every sequence past the log has its mark in this commit
                                                      * (none but its own was past when the flag was down) */
    for (uint32_t i = 0; i < db->ntx; i++) {
        uint8_t code = db->tx[i].code;
        if (code == IMDB_OP_INSERT || code == IMDB_OP_DELETE || code == IMDB_OP_UPDATE || code == IMDB_OP_CREATE_TABLE ||
            code == IMDB_OP_CREATE_INDEX || code == IMDB_OP_DROP_INDEX || code == IMDB_OP_SET_RETENTION ||
            code == IMDB_OP_EXPIRE || code == IMDB_OP_DROP_TABLE || code == IMDB_OP_CREATE_VIEW || code == IMDB_OP_DROP_VIEW ||
            code == IMDB_OP_ALTER_TABLE || code == IMDB_OP_CREATE_SEQUENCE || code == IMDB_OP_DROP_SEQUENCE ||
            code == IMDB_OP_SEQ_ADVANCE || code == IMDB_OP_SEQ_SET || code == IMDB_OP_CREATE_ENUM || code == IMDB_OP_DROP_ENUM ||
            code == IMDB_OP_ENUM_ADD || (code >= IMDB_OP_CREATE_ROLE && code <= IMDB_OP_REVOKE)) /* F2a-2: the manifest keeps
                                                                                             sequences too; F3g: types; L: roles */
            db->lake_dirty = true; /* the manifest records the definitions, the retentions, the horizons, the drops,
                                    * the views (P2 S7) */
        /* E3: a write of a table (a row, or DDL changing what a reader of it sees) for SERIALIZABLE readers of it */
        if (code == IMDB_OP_INSERT || code == IMDB_OP_DELETE || code == IMDB_OP_UPDATE || code == IMDB_OP_CREATE_INDEX ||
            code == IMDB_OP_DROP_INDEX || code == IMDB_OP_SET_RETENTION || code == IMDB_OP_DROP_TABLE ||
            code == IMDB_OP_ALTER_TABLE || code == IMDB_OP_COLUMN_DEFAULTS || code == IMDB_OP_TABLE_CHECKS ||
            code == IMDB_OP_TABLE_FKS)
            db->t[db->tx[i].table]->last_write = c.seq;
        /* E3: the catalog, read by every statement at its snapshot (names, shapes, indexes, views, types); roles
         * change no statement's answer yet (no session carries one) */
        if (code == IMDB_OP_CREATE_TABLE || code == IMDB_OP_CREATE_INDEX || code == IMDB_OP_DROP_INDEX ||
            code == IMDB_OP_SET_RETENTION || code == IMDB_OP_DROP_TABLE || code == IMDB_OP_CREATE_VIEW ||
            code == IMDB_OP_DROP_VIEW || code == IMDB_OP_ALTER_TABLE || code == IMDB_OP_COLUMN_DEFAULTS ||
            code == IMDB_OP_CREATE_SEQUENCE || code == IMDB_OP_DROP_SEQUENCE || code == IMDB_OP_TABLE_CHECKS ||
            code == IMDB_OP_TABLE_FKS || code == IMDB_OP_CREATE_ENUM || code == IMDB_OP_DROP_ENUM || code == IMDB_OP_ENUM_ADD)
            db->last_ddl = c.seq;
        if (code == IMDB_OP_CREATE_TABLE) db->t[db->tx[i].table]->created_at = c.seq;
        if (code == IMDB_OP_CREATE_SEQUENCE) db->seqs[db->tx[i].seq].created_at = c.seq; /* F2a-2 */
        if (code == IMDB_OP_DROP_SEQUENCE) db->seqs[db->tx[i].seq].dropped_at = c.seq;
        if (code == IMDB_OP_DROP_TABLE) imdb_seq_drop_owned(db, db->tx[i].table, UINT16_MAX, c.seq);
        if (code == IMDB_OP_ALTER_TABLE && db->tx[i].akind == IMDB_ALTER_DROP_COLUMN)
            imdb_seq_drop_owned(db, db->tx[i].table, db->tx[i].apos, c.seq);
        if (code == IMDB_OP_SET_RETENTION) db->t[db->tx[i].table]->retention_us = db->tx[i].retention_us;
        if (code == IMDB_OP_EXPIRE) db->t[db->tx[i].table]->horizon = db->tx[i].purge_before;
        if (code == IMDB_OP_DROP_TABLE) imdb_table_drop_install(db, db->t[db->tx[i].table], c.seq);
        if (code == IMDB_OP_ALTER_TABLE) { /* F1 */
            imdb_alter_install(db->t[db->tx[i].table], &db->tx[i], c.seq);
            imdb_txn_doom_altered(db, db->tx[i].table, c.seq);
        }
        if (code == IMDB_OP_CREATE_VIEW) { /* P2 S7: the definition passes to the catalog */
            imdb_view_install(db, db->tx[i].vdef, c.seq);
            db->tx[i].vdef = NULL;
        }
        if (code == IMDB_OP_DROP_VIEW && db->tx[i].view < db->nviews) imdb_view_drop_install(db, &db->views[db->tx[i].view], c.seq);
        if (code == IMDB_OP_CREATE_ENUM) { /* F3g: the definition passes to the catalog */
            imdb_enum_install(db, db->tx[i].edef, c.seq);
            db->tx[i].edef = NULL;
        }
        if (code == IMDB_OP_DROP_ENUM) imdb_enum_drop_install(db, db->tx[i].eid, c.seq);
        if (code >= IMDB_OP_CREATE_ROLE && code <= IMDB_OP_REVOKE) db->role_gen++; /* N1b: the server's logins made again */
        if (code >= IMDB_OP_CREATE_ROLE && code <= IMDB_OP_REVOKE && !imdb_role_install(&db->rc, &db->tx[i], c.seq)) { /* L */
            db->failed = true;
            snprintf(db->warning, sizeof db->warning, "commit %llu changed a role with no room reserved; reopen",
                     (unsigned long long)c.seq);
        }
        if (code == IMDB_OP_ENUM_ADD) {
            imdb_enum_add_install(db, db->tx[i].eid, db->tx[i].edef, c.seq);
            db->tx[i].edef = NULL;
        }
    }
    db->seq = c.seq;
    if (deferred) { /* in the group until its sync: whoever answers for it holds the answer (imdb_group_pending) */
        if (!db->group_n++) db->group_t0 = imdb_mono_ns();
        db->group_bytes += frame.len;
        db->group_last = c.seq;
    }
    memcpy(db->head, c.hash, 32);
    if (!db->maintaining) { /* N1b: a statement's own (the server's DONE reads it) */
        db->stmt_seq = c.seq;
        memcpy(db->stmt_head, c.hash, 32);
    }
    db->last_hlen = c.hlen;
    memcpy(db->last_sig, c.sig, IMDB_SIG_LEN);
    db->last_time = c.time_us;
    if (db->ntx == 1 && db->tx[0].code == IMDB_OP_WRITER_KEY) { /* a rotation: the next commit is signed by the new key */
        imdb_err ew = {0};
        if (imdb_writer_apply(db, &c, &ew)) {
            db->failed = true;
            snprintf(db->warning, sizeof db->warning, "commit %llu rotated the writer key, but %s; reopen",
                     (unsigned long long)c.seq, ew.msg);
        }
    }
    for (uint32_t t = 0; t < db->nt; t++)
        if (touched[t]) imdb_lthash_add(&db->t[t]->digest, &delta[t]);
    db->global = global;
    if (imdb_ci_push(db, c.time_us, c.hash, c.digest, e)) db->failed = true;
    bool erased = false, erased_rows = false;
    for (uint32_t i = 0; i < db->ntx; i++) {
        imdb_op *o = &db->tx[i];
        if (o->code != IMDB_OP_ERASE) continue;
        for (uint32_t k = 0; k < o->n_erase; k++) {
            imdb_table *et = db->t[o->erase[k].table];
            imdb_vloc at; /* held, or (stage 3b) the lake's alone: the install rewrites its segment */
            imdb_err e3 = {0};
            int where = imdb_v_find(et, o->erase[k].vid, &at, &e3);
            const imdb_segimg *gi = where == IMDB_VAT_LAKE ? imdb_seg_pin(et, at.g, &e3) : NULL;
            if (where < 0 || (where == IMDB_VAT_LAKE && !gi)) { /* the commit is durable: fail-stop, reopen replays */
                db->failed = true;
                continue;
            }
            bool stub = where == IMDB_VAT_HELD ? (at.v->flags & IMDB_V_STUB) != 0
                                               : where == IMDB_VAT_LAKE && (gi->flags[at.row] & IMDB_SEG_STUB);
            uint64_t begin = where == IMDB_VAT_HELD ? at.v->begin : where == IMDB_VAT_LAKE ? gi->begin[at.row] : 0;
            if (where != IMDB_VAT_NONE && !stub && imdb_redact_note(db, begin, &e3)) db->failed = true;
            if (where == IMDB_VAT_HELD) imdb_stub_version(et, o->erase[k].vid);
        }
        /* L stage 2: the role entries erased (wiped; each one's commit noted for the redaction: the writer holds none
         * pending). Its own list meets every rule; a failure stops the handle (the commit is durable: reopen replays) */
        imdb_err e4 = {0};
        db->role_gen += o->n_rerase != 0; /* N1b: an erased verifier leaves the server's logins too */
        if (o->n_rerase && imdb_role_erase_apply(&db->rc, o->rerase, o->n_rerase, c.seq, erase_role_note, db, &e4))
            db->failed = true;
        imdb_txn_doom_erased(db, o->erase, o->n_erase, c.seq); /* suspended writes built on erased rows */
        erased_rows |= o->n_erase != 0;
        erased = true;
        db->last_erase = c.seq;
    }
    for (uint32_t i = 0; i < db->ntx; i++) {
        db->ended_pass += db->tx[i].code == IMDB_OP_DELETE || db->tx[i].code == IMDB_OP_UPDATE; /* the window's */
        tx_op_free(&db->tx[i]);
    }
    db->ntx = 0;
    db->tx_bytes = 0;
    db->nundo = 0;
    db->in_txn = false;
    rc = IMDB_OK;
    imdb_index_catch_up(db); /* the committed versions join the structures */
    for (uint32_t i = 0; erased_rows && i < db->nt; i++) imdb_index_rebuild_table(db, db->t[i]); /* stubs out, keys wiped */
    if (erased) {
        /* The ERASE is durable at this point, so the caller gets success even if
         * the physical rewrite fails; the rewrite is retried at the next open and
         * VERIFY reports "erasure incomplete" until it has happened. The lake
         * is installed in memory first; its objects and LAKE_HEAD are written
         * only after the log is redacted (lake_persist refuses before), so a
         * LAKE_HEAD at seq S always means every ERASE up to S is in the log. */
        db->needs_redaction = true;
        imdb_err e2 = {0};
        if (imdb_lake_after_erase(db, &e2) || imdb_redact_log(db, &e2))
            snprintf(db->warning, sizeof db->warning,
                     "erasure committed at %llu but physical redaction is pending (%s); it is retried at next open",
                     (unsigned long long)db->seq, e2.msg);
    }
    goto out; /* due maintenance (the size-triggered CHECKPOINT) runs in imdb_maintain */
fail:
    imdb_rollback(db);
out:
    imdb_free(delta);
    imdb_free(touched);
    imdb_buf_free(&hdr);
    imdb_buf_wipe_free(&pay);
    imdb_buf_wipe_free(&frame);
    return rc;
}

/* one operation (stage 3c-1): the segment cache trims when the outermost ends */
int imdb_commit(imdb_db *db, imdb_err *e)
{
    uint64_t t0 = imdb_mono_ns();
    imdb_op_enter(db);
#ifdef IMDB_STORE_CHECKS
    if (db->in_txn && db->seq != db->begin_seq) { /* E3: a commit inside an engine transaction would break autocommit's
                                                  * seriality (none open: commit_body's STATE) */
        fprintf(stderr, "imagedb: commit %llu landed inside an engine transaction begun at %llu\n",
                (unsigned long long)db->seq, (unsigned long long)db->begin_seq);
        abort();
    }
#endif
    int rc = commit_body(db, e);
    /* group commit's cap: a group of IMDB_GROUP_MAX commits or IMDB_GROUP_BYTES of frames synced here (COPY ... BATCH's
     * commits in one statement); a failure: this commit is not durable either, the handle stopped (imdb_group_sync) */
    if (!rc && db->group_last && (db->group_n >= IMDB_GROUP_MAX || db->group_bytes >= IMDB_GROUP_BYTES))
        rc = imdb_group_sync(db, e);
    if (!rc) { /* P1 M1 */
        db->stats.commits++;
        imdb_hist_add(&db->stats.commit_lat, (imdb_mono_ns() - t0) / 1000u);
    }
    imdb_op_leave(db);
    return rc;
}

/* ---- open / close ---------------------------------------------------------------- */

/* Drops everything a (failed) snapshot load built, back to the empty database
 * a full replay starts from; files and descriptors are untouched. */
void imdb_reset_state(imdb_db *db)
{
    db->log_format = 1; /* format 2: a dropped snapshot's manifest 22 says nothing of the replay from commit 1 */
    db->format = db->meta.format == 2 ? 2 : 1;
    imdb_lake_db_free(db);
    for (uint32_t i = 0; i < db->nt; i++) imdb_table_free(db->t[i]);
    views_free(db); /* P2 S7 */
    enums_free(db); /* F3g */
    imdb_rcat_free(&db->rc); /* L */
    seqs_free(db); /* F2a-2 */
#ifdef IMDB_STORE_CHECKS
    if (db->segcache.resident) { /* every image charged was credited as it left (lake.c: seg_img_bytes) */
        fprintf(stderr, "imagedb: the segment cache counts %llu bytes after every table left\n",
                (unsigned long long)db->segcache.resident);
        abort();
    }
#endif
    db->nt = 0;
    db->nci = 0;
    db->ci_first = 1;
    imdb_free(db->ci_old); /* the log is read again from the start */
    db->ci_old = NULL;
    db->nci_old = db->ci_old_first = 0;
    db->mem_floor = 0; /* every version loaded again is held until a pass (stage 3b) */
    db->ended_pass = 0;
    db->seq = 0;
    db->last_erase = 0;
    db->last_time = 0;
    imdb_genesis_hash(db->db_id, db->head);
    imdb_lthash_zero(&db->global);
    db->lake_seq = 0;
    memset(db->lake_manifest, 0, sizeof db->lake_manifest);
    db->lake_dirty = db->lake_unverified = db->lake_pending = db->gc_pending = false;
    db->pending_auth = 0;
    db->needs_redaction = false;
    db->nredact = 0;
    db->redact_known = false;
    imdb_writers_reset(db); /* a full replay re-derives every epoch from commit 1 */
}

int imdb_close(imdb_db *db)
{
    if (!db) return IMDB_OK;
#ifdef IMDB_STORE_CHECKS
    if (db->ro_stmt) { /* N2a slice 3a: no statement runs at the close */
        fprintf(stderr, "imagedb: a read-only statement's backstop still set at the close\n");
        abort();
    }
#endif
    int rc = IMDB_OK;
    bool synced = false; /* s117 part B: the close's log sync made before the sequences' commit: its verdict the close's */
    while (db->txns) imdb_txn_rollback(db, db->txns); /* sessions should be closed first; their writes are discarded */
    if (db->in_txn) imdb_rollback(db);
    if (seq_close_due(db)) {
        /* s117 part B: the sequences' exact state logged back, before the close's event and its stats' last word. The
         * close's own sync first (the 11-18 rule: the close's rc is its syncs', the durability of what was committed, a
         * deferred group's included), so this commit's failure, or its own sync's, is a warning and never the close's rc
         * (the reserve stays: after the next open a gap, never a value twice) */
        imdb_err e2 = {0};
        if (db->durfd >= 0 && imdb_log_sync(db, &e2)) {
            rc = IMDB_ERR_IO; /* as below: the committed work not shown durable; no commit after it */
        } else {
            synced = true;
            int src = seq_close_exact(db, &e2);
            if (!src && db->unsynced_from) src = imdb_log_sync(db, &e2); /* --nosync: its own sync, its verdict this one's */
            if (src)
                imdb_warn(db, "the sequences' exact state could not be logged at the close (%s): the next open goes on past "
                              "each one's reserve", e2.msg);
        }
    }
    if (db->failed) imdb_event_failed(db, db->warning); /* P1 M2: a failure no statement logged */
    imdb_event_begin(db, "close"); /* P1 M2 */
    imdb_event_int(db, "commit", (int64_t)db->seq);
    imdb_event_end(db);
    if (db->stats_fd >= 0) { /* P1 M1: the export's last word, then its file closed */
        imdb_stats_tick(db, true);
        close(db->stats_fd);
        db->stats_fd = -1;
    }
    imdb_lake_db_free(db);
    for (uint32_t i = 0; i < db->nt; i++) imdb_table_free(db->t[i]);
    views_free(db); /* P2 S7 */
    enums_free(db); /* F3g */
    imdb_rcat_free(&db->rc); /* L */
    seqs_free(db); /* F2a-2 */
    imdb_free(db->t);
    for (uint32_t i = 0; i < db->ntx; i++) tx_op_free(&db->tx[i]);
    imdb_free(db->tx);
    imdb_free(db->tx_row_off);
    imdb_free(db->undo);
    imdb_free(db->ci);
    imdb_free(db->ci_old);
    imdb_signer_wipe(&db->signer);
    if (db->durfd >= 0) {
        /* a clean close makes --nosync commits durable, and then the watermark says so (s117 part B: done above when
         * the sequences' commit followed it; this one then speaks for that commit alone, a warning there) */
        imdb_err e2 = {0};
        if (imdb_log_sync(db, &e2) && !synced) rc = IMDB_ERR_IO;
        if (imdb_io_fsync(db->durfd) != 0) rc = IMDB_ERR_IO;
        close(db->durfd);
    }
    if (db->anchorfd >= 0) {
        /* Every rewrite named a commit already durable (the closing imdb_log_sync published the last
         * one); only make it stay. Never publish here: a handle whose open or sync failed holds commits
         * the disk may not. */
        if (imdb_io_fsync(db->anchorfd) != 0) rc = IMDB_ERR_IO;
        close(db->anchorfd);
    }
    imdb_free(db->anchor_path);
    if (db->logfd >= 0) close(db->logfd);
    if (db->logdirfd >= 0) close(db->logdirfd);
    imdb_free(db->segs);
    imdb_free(db->seg_time);
    imdb_free(db->floor_starts);
    imdb_free(db->floor_man);
    imdb_free(db->floor_hdr);
    imdb_free(db->keep);
    imdb_free(db->redact_seqs);
    imdb_writers_free(db); /* after the closing sync: the anchor still names its commit's epoch */
    if (db->lockfd >= 0) close(db->lockfd);
    if (db->anchor_lockfd >= 0) close(db->anchor_lockfd); /* the lease goes last */
    if (db->dirfd >= 0) close(db->dirfd);
    imdb_free(db->path);
    imdb_free(db->location);
    imdb_free(db->ice_seen);
    if (db->events_fd >= 0) close(db->events_fd); /* P1 M2 */
    if (db->events_dirfd >= 0) close(db->events_dirfd);
    pthread_mutex_destroy(&db->events_lock);
    pthread_mutex_destroy(&db->segcache.lock);
    pthread_cond_destroy(&db->segcache.loaded); /* P2 S14 */
    for (uint32_t i = 0; i < db->ntz; i++) { /* P2: the zones */
        imdb_tz_free(db->tz[i]);
        imdb_free(db->tz[i]);
    }
    pthread_mutex_destroy(&db->tz_lock);
    imdb_free(db);
    return rc;
}

/* P1 M2: the event log, an operator's path (as the anchor and the stats export): appended, never overwritten; a FILE
 * that is neither empty nor events (its first bytes) is left as it is. Never the open's failure. */
static void events_open(imdb_db *db, const char *path)
{
    const char *base = NULL;
    imdb_err ee = {0};
    int pfd = imdb_open_parent(path, &base, &ee);
    bool foreign = false;
    int fd = -1;
    int oerr = 0;
    if (pfd >= 0 && strlen(base) < sizeof db->events_base) {
        fd = imdb_io_openat(pfd, base, O_RDWR | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0644);
        oerr = fd < 0 ? errno : 0;
        char h[11];
        ssize_t hn = fd < 0 ? 0 : imdb_io_pread(fd, h, sizeof h, 0);
        if (hn > 0 && (hn < (ssize_t)sizeof h || memcmp(h, "{\"time_us\":", sizeof h) != 0)) {
            close(fd);
            fd = -1;
            foreign = true;
        }
    }
    struct stat st;
    if (fd >= 0 && imdb_io_fstat(fd, &st) == 0) {
        db->events_fd = fd;
        db->events_dirfd = pfd;
        db->events_bytes = (uint64_t)st.st_size;
        snprintf(db->events_base, sizeof db->events_base, "%s", base);
        return;
    }
    if (fd >= 0) close(fd);
    if (pfd >= 0) close(pfd);
    db->events_errors++;
    if (foreign) imdb_warn(db, "the event log %s holds something else (not events): it is left as it is, none is kept", path);
    else
        imdb_warn(db, "the event log %s cannot be written (%s): none is kept", path,
                  pfd < 0 ? ee.msg : oerr ? strerror(oerr) : "its name is too long");
}

/* P1 M2: a maintenance op's event (imdb_stats_maint) */
void imdb_event_maint(imdb_db *db, int k, uint64_t ns)
{
    static const char *const mt[IMDB_MT_N] = {"checkpoint", "compact", "expire", "retire", "evict"};
    if (db->events_fd < 0 || k < 0 || k >= IMDB_MT_N) return;
    imdb_event_begin(db, mt[k]);
    imdb_event_int(db, "ms", (int64_t)(ns / 1000000u));
    imdb_event_int(db, "commit", (int64_t)db->seq);
    imdb_event_end(db);
}

int imdb_open(const char *path, const imdb_open_opts *o, imdb_db **out, imdb_err *e)
{
    uint64_t open_t0 = imdb_mono_ns(); /* P1 M1: the open's length (SHOW STATS) */
    *out = NULL;
    if (o && (o->txn_bytes > IMDB_MAX_TXN_BYTES || o->txn_ops > IMDB_MAX_OPS_PER_COMMIT ||
              o->txn_locks > IMDB_MAX_TXN_LOCKS))
        return imdb_fail(e, IMDB_ERR_INVALID, "transaction limits above the maxima in limits.h");
    if (o && o->durable_ack && (!o->sync || o->read_only))
        return imdb_fail(e, IMDB_ERR_INVALID, "--durable-ack needs a writable open with synchronous commits: it syncs the "
                                             "watermark as each durable commit returns");
    imdb_db *db = imdb_alloc(sizeof *db, e);
    if (!db) return e->code;
    if (pthread_mutex_init(&db->segcache.lock, NULL) != 0) { /* first: imdb_close destroys it */
        imdb_free(db);
        return imdb_fail(e, IMDB_ERR_NOMEM, "cannot make the segment cache's lock");
    }
    if (pthread_mutex_init(&db->events_lock, NULL) != 0) { /* P1 M2: second; imdb_close destroys it too */
        pthread_mutex_destroy(&db->segcache.lock);
        imdb_free(db);
        return imdb_fail(e, IMDB_ERR_NOMEM, "cannot make the event log's lock");
    }
    if (pthread_cond_init(&db->segcache.loaded, NULL) != 0) { /* P2 S14: third; imdb_close destroys it too */
        pthread_mutex_destroy(&db->events_lock);
        pthread_mutex_destroy(&db->segcache.lock);
        imdb_free(db);
        return imdb_fail(e, IMDB_ERR_NOMEM, "cannot make the segment cache's condition");
    }
    if (pthread_mutex_init(&db->tz_lock, NULL) != 0) { /* P2: fourth; imdb_close destroys it too */
        pthread_cond_destroy(&db->segcache.loaded);
        pthread_mutex_destroy(&db->events_lock);
        pthread_mutex_destroy(&db->segcache.lock);
        imdb_free(db);
        return imdb_fail(e, IMDB_ERR_NOMEM, "cannot make the zones' lock");
    }
    {
        const char *zr = o && o->zoneinfo ? o->zoneinfo : "/usr/share/zoneinfo";
        size_t zl = strlen(zr);
        if (!zl || zl >= sizeof db->tz_root) {
            pthread_mutex_destroy(&db->tz_lock);
            pthread_cond_destroy(&db->segcache.loaded);
            pthread_mutex_destroy(&db->events_lock);
            pthread_mutex_destroy(&db->segcache.lock);
            imdb_free(db);
            return imdb_fail(e, IMDB_ERR_LIMIT, "--zoneinfo: a path of 1 to %u bytes", IMDB_MAX_PATH - 1);
        }
        memcpy(db->tz_root, zr, zl + 1);
    }
    db->dirfd = db->logfd = db->lockfd = db->logdirfd = db->durfd = db->anchorfd = db->anchor_lockfd = -1;
    db->stats_fd = -1; /* P1 M1: 0 is a file descriptor */
    db->events_fd = db->events_dirfd = -1; /* P1 M2 */
    db->progress = o ? o->progress : NULL;
    db->progress_ctx = o ? o->progress_ctx : NULL;
    db->progress_last_ns = open_t0; /* the first report a second into the open */
    if (o && o->events_path) events_open(db, o->events_path);
    imdb_event_begin(db, "open");
    imdb_event_str(db, "path", path, strlen(path));
    imdb_event_int(db, "read_only", o && o->read_only);
    imdb_event_int(db, "pid", (int64_t)getpid());
    imdb_event_end(db);
    db->ci_first = 1;
    db->pin_max_lag = IMDB_PIN_MAX_LAG;
    db->sync = o ? o->sync : 1;
    db->strict = o && o->durable_ack;
    db->mem_limit = o ? o->mem_limit : 0;
    db->mem_reserve = db->mem_limit ? imdb_query_share(db->mem_limit) : 0;
    db->mem_window_us = o && o->mem_window_us ? o->mem_window_us : IMDB_MEM_WINDOW_US;
    const char *ev = getenv("IMDB_EVICT"); /* the matrix's third unit pass: every publish evicts to itself */
    db->evict_eager = ev && strcmp(ev, "eager") == 0 && db->mem_window_us != UINT64_MAX; /* "none leaves" wins */
    /* the lake's images in memory (stage 3c-1): IMDB_SEGCACHE=tiny keeps none between operations (the matrix's third
     * pass, with the eager window: every image is read again at its next use, so every path's load runs); the
     * opener's budget, and a window of none, win over it, as over the eager mode */
    const char *sc = getenv("IMDB_SEGCACHE");
    db->segcache.budget = o && o->seg_cache_bytes ? o->seg_cache_bytes
                          : sc && strcmp(sc, "tiny") == 0 && db->mem_window_us != UINT64_MAX ? 0
                                                                                      : IMDB_SEG_CACHE_BYTES;
    db->segcache.db = db;
    imdb_op_enter(db); /* the open is one operation: its end trims the snapshot's images to the budget */
    db->segcache.streaming = true; /* 3c-2: the open's passes let go of what they have left (lake.c) */
    db->full_replay = o && o->full_replay;
    db->lake_sync = o && o->lake_sync;
    db->floor_stride = !o || !o->floor_stride ? IMDB_FLOOR_STRIDE : o->floor_stride;
    db->checkpoint_bytes = !o || !o->checkpoint_bytes ? IMDB_CHECKPOINT_BYTES
                           : o->checkpoint_bytes == UINT64_MAX ? 0 : o->checkpoint_bytes;
    db->lim_txn_bytes = o && o->txn_bytes ? o->txn_bytes : IMDB_MAX_TXN_BYTES;
    db->lim_txn_ops = o && o->txn_ops ? o->txn_ops : IMDB_MAX_OPS_PER_COMMIT;
    db->lim_txn_locks = o && o->txn_locks ? o->txn_locks : IMDB_MAX_TXN_LOCKS;
    bool ro = o && o->read_only;
    imdb_lthash_zero(&db->global);
    int rc = IMDB_OK;
    db->path = imdb_strndup(path, strlen(path), e);
    if (!db->path) {
        rc = e->code;
        goto fail;
    }
    if (o && o->iceberg && !ro) { /* F5c: the layer names files by the directory's absolute path: resolved once, here */
        char loc[4096];
        if (imdb_io_realpath(path, loc, sizeof loc)) {
            db->location = imdb_strndup(loc, strlen(loc), e);
            if (!db->location) {
                rc = e->code;
                goto fail;
            }
        } else {
            imdb_warn(db, "the Iceberg layer is off: the directory's path could not be resolved (%s)", strerror(errno));
        }
    }
    db->dirfd = imdb_io_open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (db->dirfd < 0) {
        rc = imdb_fail(e, IMDB_ERR_IO, "open %s: %s", path, strerror(errno));
        goto fail;
    }
    /* format 1: a later imagedb's directory refused by name before this open creates anything in it (LOCK, DURABLE:
     * only when one is missing, so an open of a database it made reads META once, under LOCK, as before) */
    if (!ro && (faccessat(db->dirfd, "LOCK", F_OK, AT_SYMLINK_NOFOLLOW) != 0 ||
                faccessat(db->dirfd, IMDB_DURABLE_NAME, F_OK, AT_SYMLINK_NOFOLLOW) != 0)) {
        imdb_identity mid;
        bool mrep = false;
        imdb_err em = {0};
        if (read_meta(db->dirfd, &mid, &mrep, &em) == IMDB_ERR_UNSUPPORTED) {
            rc = imdb_fail_from(e, &em, "%s", em.msg);
            goto fail;
        }
    }
    if (!ro) {
        db->lockfd = imdb_io_openat(db->dirfd, "LOCK", O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (db->lockfd < 0 || imdb_io_flock(db->lockfd, LOCK_EX | LOCK_NB) != 0) {
            rc = imdb_fail(e, IMDB_ERR_STATE, "%s is in use by another process", path);
            goto fail;
        }
        /* one writer per anchor: the lease covers the check below and every commit after it */
        if (o && o->anchor && (rc = imdb_anchor_lock(o->anchor, &db->anchor_lockfd, e))) goto fail;
        db->durfd = imdb_io_openat(db->dirfd, IMDB_DURABLE_NAME, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
        struct stat st;
        if (db->durfd < 0 || imdb_io_fstat(db->durfd, &st) != 0 || !S_ISREG(st.st_mode)) {
            rc = imdb_fail(e, IMDB_ERR_IO, "DURABLE: cannot open it as a regular file");
            goto fail;
        }
    }
    imdb_err ed = {0};
    if (imdb_durable_read(db->dirfd, &db->dur, &db->have_dur, &ed)) {
        if (ed.code == IMDB_ERR_UNSUPPORTED) { /* format 1: a later imagedb's watermark, never republished over */
            rc = imdb_fail_from(e, &ed, "%s", ed.msg);
            goto fail;
        }
        db->have_dur = false; /* a damaged final frame then counts as damage, not as a torn append */
        snprintf(db->warning, sizeof db->warning, "%s: ignored", ed.msg);
    }
    if ((rc = read_meta(db->dirfd, &db->meta, &db->replica, e))) goto fail;
    db->format = db->meta.format == 2 ? 2 : 1; /* format 2: replay moves it at a FORMAT_STEP */
    db->log_format = 1;
    memcpy(db->db_id, db->meta.db_id, 16);
    if ((rc = imdb_writers_init(db, e))) goto fail; /* epoch 0 from META, the rest from WRITERS or the replay */
    if (db->replica && !ro && (rc = imdb_seed_leftovers(db, e))) goto fail; /* a seed cut short: empty again */
    if ((rc = imdb_floor_read(db, e))) goto fail; /* a copy whose log was cut: where it begins, and the keys to there */
    /* checked against the log's current key once the replay has found it (imdb_writer_settle) */
    if (!db->replica && !ro && (rc = imdb_seed_read(db->dirfd, SIGNING_KEY_NAME, &db->signer, &db->can_sign, e))) goto fail;
    imdb_genesis_hash(db->db_id, db->head);
    db->read_only = ro;
    db->logdirfd = imdb_open_dir_at(db->dirfd, IMDB_LOG_DIR, e);
    if (db->logdirfd < 0) {
        rc = e->code;
        goto fail;
    }
    if (!ro && (rc = imdb_logdir_cleanup_temps(db->logdirfd, e))) goto fail;
    if ((rc = imdb_lake_open(db, e))) goto fail;
    db->replaying = true;
    rc = imdb_replay(db, ro, e);
    if (!rc) { /* P1 M2: the replay's end, if it reported */
        uint64_t k = db->seq > db->snapshot_seq ? db->seq - db->snapshot_seq : db->seq;
        imdb_progress(db, "replay", k, k, true);
    }
    db->replaying = false;
    if (rc) goto fail;
    if (db->meta.format >= 2 && db->log_format < 2) { /* format 2: META 6 with nothing past format 1 in the log or the lake;
                                                      * asked before the open writes anything (the review of 15:38) */
        rc = imdb_fail(e, IMDB_ERR_CORRUPT, "META says format 2, but neither the log nor the lake has reached it (no FORMAT_STEP, "
                       "no manifest 22)");
        goto fail;
    }
    if ((rc = imdb_index_build_all(db, e))) goto fail; /* once, after the replay: one sort each */
    bool anchor_new;
    if ((rc = anchor_check(db, o, &anchor_new, e))) goto fail; /* before recovery changes anything in the directory */
    if (!ro && db->nsegs && !db->log_rotate) {
        /* appends continue the last segment (replay left it valid to its end) in place; one with no frame (a crash
         * before its header landed: imdb_logseg_blank, the one segment not tagged that format 1 opens) is made tagged,
         * as every new segment is */
        char name[IMDB_LOGSEG_NAME + 1];
        imdb_logseg_name(db->segs[db->nsegs - 1], name);
        if (!db->log_tagged && db->log_size != 0) {
            rc = imdb_fail(e, IMDB_ERR_CORRUPT, "log: the last segment is not tagged and holds frames");
            goto fail;
        }
        bool retag = !db->log_tagged;
        db->logfd = imdb_io_openat(db->logdirfd, name, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
        if (db->logfd < 0) {
            rc = imdb_fail(e, IMDB_ERR_IO, "open log segment: %s", strerror(errno));
            goto fail;
        }
        if (retag) {
            uint8_t h[IMDB_TSEG_SECTOR];
            imdb_tseg_header(db->segs[db->nsegs - 1], h);
            if (imdb_io_ftruncate(db->logfd, 0) != 0) rc = imdb_fail(e, IMDB_ERR_IO, "log segment: %s", strerror(errno));
            if (!rc) rc = imdb_pwrite_all(db->logfd, h, sizeof h, 0, e);
            if (!rc) rc = log_write_zeros(db->logfd, IMDB_TSEG_SECTOR, IMDB_LOG_FILL_CHUNK, e);
            if (!rc && imdb_io_fdatasync(db->logfd) != 0)
                rc = imdb_fail(e, IMDB_ERR_IO, "fdatasync(log) failed: %s", strerror(errno));
            if (!rc) rc = imdb_sync_dir(db->logdirfd, e);
            if (rc) goto fail;
            db->log_tagged = true;
            db->log_phys = 1;
            db->log_fill = IMDB_TSEG_SECTOR + IMDB_LOG_FILL_CHUNK;
        }
    }
    if (!ro) {
        if ((rc = durable_after_recovery(db, e))) goto fail;
        if ((rc = imdb_writer_settle(db, e))) goto fail; /* after the sync: an epoch change in the log is durable */
        imdb_err ew = {0};
        if (imdb_writers_publish(db, &ew)) imdb_warn(db, "WRITERS could not be written (%s)", ew.msg);
        if ((rc = anchor_start(db, o, anchor_new, e))) goto fail;
        if (db->needs_redaction && (rc = imdb_redact_log(db, e))) goto fail;
        /* lake readers' leases (lake.h): a database made before them gets the directory here;
         * without it readers read unpinned, so a failure only warns */
        if (imdb_io_mkdirat(db->dirfd, IMDB_PINS_DIR, 0700) == 0) {
            imdb_err ep = {0};
            if (imdb_sync_dir(db->dirfd, &ep)) imdb_warn(db, "pins/ made but not synced (%s)", ep.msg);
        } else if (errno != EEXIST) {
            imdb_warn(db, "pins/ could not be made (%s): lake readers read unpinned", strerror(errno));
        }
        if ((rc = imdb_lake_keepers_load(db, e))) goto fail; /* before the open's GC: a later FLOOR's manifests */
        if ((rc = imdb_lake_finish_open(db, e))) goto fail;
        imdb_err ce = {0}; /* a cut a crash left half done (lake.c lake_persist): cleanup, as GC */
        if (imdb_log_cut(db, &ce)) imdb_warn(db, "the log below commit %llu could not all be removed (%s)",
                                             (unsigned long long)db->log_floor + 1, ce.msg);
    }
    db->segcache.streaming = false; /* the open's end: from here an image leaves only as its operation ends */
    imdb_op_leave(db);
    db->stats.opened_us = imdb_now_us(); /* P1 M1 */
    db->stats.open_ns = imdb_mono_ns() - open_t0;
    db->stats.open_replayed = db->seq > db->lake_seq ? db->seq - db->lake_seq : 0; /* past its snapshot, or all */
    imdb_event_begin(db, "opened"); /* P1 M2 */
    imdb_event_int(db, "ms", (int64_t)(db->stats.open_ns / 1000000u));
    imdb_event_int(db, "commit", (int64_t)db->seq);
    imdb_event_int(db, "snapshot", (int64_t)db->lake_seq);
    imdb_event_int(db, "replayed", (int64_t)db->stats.open_replayed);
    imdb_event_end(db);
    if (o && o->stats_path) { /* P1 M1: the export, an operator's path (as the anchor): advisory, never the open's failure */
        const char *base = NULL;
        imdb_err se = {0};
        int pfd = imdb_open_parent(o->stats_path, &base, &se);
        db->stats_fd = pfd < 0 ? -1 : imdb_io_openat(pfd, base, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0644);
        bool foreign = false;
        char head[16];
        ssize_t hn = db->stats_fd < 0 ? 0 : imdb_io_pread(db->stats_fd, head, sizeof head, 0);
        if (hn > 0 && (hn < (ssize_t)sizeof head || memcmp(head, "imagedb.stats 1\n", sizeof head) != 0)) {
            close(db->stats_fd); /* another file at FILE (a typo, say): never overwritten */
            db->stats_fd = -1;
            foreign = true;
        }
        if (pfd >= 0) close(pfd);
        if (db->stats_fd < 0) {
            db->stats_errors++;
            if (foreign)
                imdb_warn(db, "the stats export %s holds something else (not an export): it is left as it is, none is kept",
                          o->stats_path);
            else
                imdb_warn(db, "the stats export %s cannot be written (%s): none is kept", o->stats_path,
                          pfd < 0 ? se.msg : strerror(errno));
        } else {
            imdb_stats_tick(db, true);
        }
    }
    if (db->location) { /* F5c: a stale layer (a write failed or cut short, the directory moved, the layer just turned on),
                         * written again; a warning, never the open's failure */
        imdb_err ie = {0};
        if (imdb_iceberg_refresh(db, &ie)) imdb_warn(db, "the Iceberg layer could not be written (%s); written again at the "
                                                         "next publication or open", ie.msg);
    }
    db->format = db->log_format;
    if (db->format > db->meta.format && !db->read_only) { /* format 2: a step committed, META not yet rewritten (a crash between
                                                         * them): the open finishes it, as it finishes a logged publish */
        db->meta.format = db->format;
        if ((rc = imdb_meta_write(db, db->replica, e))) goto fail;
    }
    db->open_done = true; /* s117 part B */
    *out = db;
    return IMDB_OK;
fail:
    imdb_event_begin(db, "open_failed"); /* P1 M2: the open's last word, before its handle goes */
    imdb_event_str(db, "error", e->msg, strlen(e->msg));
    imdb_event_end(db);
    if (db->events_fd >= 0) { /* the log's last line for this handle: no close follows an open that never was */
        close(db->events_fd);
        db->events_fd = -1;
    }
    imdb_close(db);
    return rc;
}

/* ---- recovery ----------------------------------------------------------------------- */

/* recover --save from a tagged segment: n raw bytes of it from offset from, to fd. */
static int save_sectors(int logfd, uint64_t first, uint64_t from, uint64_t n, int fd, imdb_err *e)
{
    char name[IMDB_LOGSEG_NAME + 1];
    imdb_logseg_name(first, name);
    int sfd = imdb_io_openat(logfd, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (sfd < 0) return imdb_fail(e, IMDB_ERR_IO, "cannot read the damaged tail: %s", strerror(errno));
    enum { PIECE = 65536 };
    uint8_t *b = imdb_alloc(PIECE, e);
    int rc = b ? IMDB_OK : e->code;
    while (!rc && n) {
        size_t k = n < PIECE ? (size_t)n : PIECE;
        if (imdb_io_pread(sfd, b, k, (off_t)from) != (ssize_t)k) rc = imdb_fail(e, IMDB_ERR_IO, "cannot read the damaged tail");
        else rc = imdb_write_all(fd, b, k, e);
        from += k;
        n -= k;
    }
    imdb_free(b);
    close(sfd);
    return rc;
}

/* Walks the frames of one segment: seq/hash enter as the commit before it and
 * leave as its last intact commit; *off is where the valid frames stop. */
static imdb_scan_status scan_tail(const imdb_logseg *s, uint64_t *seq, uint8_t hash[32], size_t *off, imdb_err *e2)
{
    *off = 0;
    for (;;) {
        size_t flen = 0;
        imdb_scan_status st = imdb_logseg_scan(s, *off, &flen, e2);
        if (st != IMDB_SCAN_FRAME) return st;
        if (flen < IMDB_FRAME_HDR + IMDB_BODY_DESC || imdb_frame_seq(s->buf + *off) != *seq + 1) {
            imdb_fail(e2, IMDB_ERR_CORRUPT, "frame at offset %zu is not commit %llu", *off, (unsigned long long)(*seq + 1));
            return IMDB_SCAN_CORRUPT;
        }
        *seq += 1;
        memcpy(hash, imdb_frame_hash(s->buf + *off), 32);
        *off += flen;
    }
}

int imdb_recover_tail(const char *path, bool apply, const char *save_path, imdb_recover_report *r, imdb_err *e)
{
    memset(r, 0, sizeof *r);
    int dirfd = imdb_io_open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW), lockfd = -1, logfd = -1, segfd = -1;
    uint64_t *segs = NULL;
    size_t nsegs = 0;
    imdb_logseg seg; /* the segment being read: in the end, the last */
    memset(&seg, 0, sizeof seg);
    bool tagged_before = false;
    int rc = IMDB_OK;
    if (dirfd < 0) return imdb_fail(e, IMDB_ERR_IO, "open %s: %s", path, strerror(errno));
    if (faccessat(dirfd, "LOCK", F_OK, AT_SYMLINK_NOFOLLOW) != 0) { /* format 1: a later one's, before LOCK is made */
        imdb_identity mid;
        bool mrep = false;
        if (read_meta(dirfd, &mid, &mrep, e) == IMDB_ERR_UNSUPPORTED) {
            rc = e->code;
            goto out;
        }
        imdb_err_clear(e);
    }
    lockfd = imdb_io_openat(dirfd, "LOCK", O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (lockfd < 0 || imdb_io_flock(lockfd, LOCK_EX | LOCK_NB) != 0) {
        rc = imdb_fail(e, IMDB_ERR_STATE, "%s is in use by another process", path);
        goto out;
    }
    imdb_identity id;
    bool replica;
    if ((rc = read_meta(dirfd, &id, &replica, e))) goto out;
    imdb_durable w;
    imdb_err ed = {0};
    if ((rc = imdb_durable_read(dirfd, &w, &r->have_durable, &ed))) {
        if (rc != IMDB_ERR_CORRUPT) { /* unreadable: no decision can be made */
            imdb_fail(e, rc, "%s", ed.msg);
            goto out;
        }
        rc = IMDB_OK; /* a torn or damaged record: decide as without one (the operator's call) */
        r->have_durable = false;
        r->durable_ignored = true;
    }
    r->durable = r->have_durable ? w.seq : 0;
    if ((logfd = imdb_open_dir_at(dirfd, IMDB_LOG_DIR, e)) < 0) {
        rc = e->code;
        goto out;
    }
    if ((rc = imdb_logdir_list(logfd, &segs, &nsegs, e))) goto out;
    uint64_t seq = 0;
    uint8_t hash[32];
    imdb_genesis_hash(id.db_id, hash);
    size_t off = 0;
    imdb_scan_status st = IMDB_SCAN_END;
    for (size_t si = 0; si < nsegs; si++) { /* earlier segments: only their last commit is needed */
        imdb_logseg_free(&seg);
        if ((rc = imdb_logseg_load(logfd, segs[si], &seg, e))) goto out;
        if (!seg.tagged && tagged_before && !(si + 1 == nsegs && imdb_logseg_blank(&seg))) {
            rc = imdb_fail(e, IMDB_ERR_CORRUPT, "log segment %llu is untagged, after a tagged one: restore it from a "
                           "replica", (unsigned long long)segs[si]);
            goto out;
        }
        tagged_before = seg.tagged;
        imdb_err e2 = {0};
        if (segs[si] != seq + 1) {
            rc = imdb_fail(e, IMDB_ERR_CORRUPT, "log segment %llu does not follow commit %llu: restore it from a replica",
                           (unsigned long long)segs[si], (unsigned long long)seq);
            goto out;
        }
        st = scan_tail(&seg, &seq, hash, &off, &e2);
        if (st == IMDB_SCAN_CORRUPT || (st != IMDB_SCAN_END && si + 1 < nsegs)) {
            rc = imdb_fail(e, IMDB_ERR_CORRUPT, "segment %llu: %s; this is not a damaged end of the log: restore the "
                           "segment from a replica", (unsigned long long)segs[si], e2.msg);
            goto out;
        }
        if (st != IMDB_SCAN_END) snprintf(r->what, sizeof r->what, "%s", e2.msg);
    }
    r->last = seq;
    r->damaged = st == IMDB_SCAN_TORN || st == IMDB_SCAN_DAMAGED;
    r->acked_lost = r->have_durable && w.synced && w.seq > seq; /* a --nosync watermark acknowledged nothing */
    r->durable_synced = r->have_durable && w.synced;
    r->durable_strict = r->have_durable && w.strict;
    r->maybe_acked = st == IMDB_SCAN_DAMAGED && !r->acked_lost && !r->durable_strict;
    bool lake_present = false;
    uint8_t lm[32];
    imdb_err el = {0};
    int lh = imdb_lake_head(dirfd, &lake_present, &r->lake_seq, lm, &el);
    if (lh == IMDB_ERR_UNSUPPORTED) { /* format 1: a later imagedb's lake, never cut beneath */
        rc = imdb_fail(e, lh, "%s", el.msg);
        goto out;
    }
    if (lh == IMDB_OK && lake_present && r->lake_seq > seq)
        r->lake_ahead = true;
    if (r->damaged) {
        r->segment = segs[nsegs - 1];
        /* tagged: from where the last kept frame ends (E) to the last non-zero sector */
        r->offset = seg.tagged ? seg.end.keep_sector * IMDB_TSEG_SECTOR + (seg.end.keep_bytes ? 8 + seg.end.keep_bytes : 0) : off;
        r->bytes = seg.tagged ? seg.end.dirty * IMDB_TSEG_SECTOR - r->offset : seg.len - off;
    }
    if (!apply || (!r->damaged && !r->acked_lost && !r->lake_ahead)) goto out;
    /* the lake is derived from the log: one past the kept commits goes first (the next writable
     * open rebuilds it from the log), so LAKE_HEAD never names a commit the log has dropped */
    if (r->lake_ahead && (imdb_io_unlinkat(dirfd, "LAKE_HEAD", 0) != 0 || imdb_sync_dir(dirfd, e))) {
        rc = imdb_fail(e, IMDB_ERR_IO, "cannot remove LAKE_HEAD: %s", strerror(errno));
        goto out;
    }
    if (r->damaged) {
        if (!save_path) {
            rc = imdb_fail(e, IMDB_ERR_INVALID, "discarding the damaged tail needs --save FILE for its bytes");
            goto out;
        }
        const char *sbase;
        int sdir = imdb_open_parent(save_path, &sbase, e);
        if (sdir < 0) {
            rc = sdir;
            goto out;
        }
        int sfd = imdb_io_openat(sdir, sbase, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (sfd < 0) {
            rc = imdb_fail(e, IMDB_ERR_IO, "create %s: %s", save_path, strerror(errno));
            close(sdir);
            goto out;
        }
        if (seg.tagged) { /* the raw sectors from the one E falls in: the scan compacted its copy */
            uint64_t from = seg.end.keep_sector * IMDB_TSEG_SECTOR, n = seg.end.dirty * IMDB_TSEG_SECTOR - from;
            rc = save_sectors(logfd, segs[nsegs - 1], from, n, sfd, e);
        } else {
            rc = imdb_write_all(sfd, seg.buf + off, seg.len - off, e);
        }
        if (!rc && imdb_io_fsync(sfd) != 0) rc = imdb_fail(e, IMDB_ERR_IO, "fsync %s: %s", save_path, strerror(errno));
        close(sfd);
        /* its name too, before the cut: else a power cut could keep the cut and lose the saved bytes */
        if (!rc) rc = imdb_sync_dir(sdir, e);
        if (rc) imdb_io_unlinkat(sdir, sbase, 0); /* the log still holds them: a retry may use the same name */
        close(sdir);
        if (rc) goto out;
        char name[IMDB_LOGSEG_NAME + 1];
        imdb_logseg_name(segs[nsegs - 1], name);
        if (seg.tagged) {
            if ((rc = imdb_logseg_drop_tail(logfd, &seg, e))) goto out;
        } else {
            segfd = imdb_io_openat(logfd, name, O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
            if (segfd < 0 || imdb_io_ftruncate(segfd, (off_t)off) != 0 || imdb_io_fsync(segfd) != 0) {
                rc = imdb_fail(e, IMDB_ERR_IO, "cannot cut log segment %s: %s", name, strerror(errno));
                goto out;
            }
        }
    }
    /* "synced" must be true of every kept commit: a --nosync writer or a crash may have left frames
     * past the old watermark that never reached the disk */
    if ((rc = sync_log_segments(logfd, segs, nsegs, r->have_durable && w.synced ? w.seq + 1 : 1, e))) goto out;
    if (imdb_io_fsync(logfd) != 0) {
        rc = imdb_fail(e, IMDB_ERR_IO, "fsync(log/) failed: %s", strerror(errno));
        goto out;
    }
    imdb_durable nw = {.seq = seq, .synced = true};
    memcpy(nw.head, hash, 32);
    uint8_t wb[IMDB_DURABLE_LEN];
    imdb_durable_encode(&nw, wb);
    if ((rc = imdb_write_file_atomic(dirfd, IMDB_DURABLE_NAME, wb, sizeof wb, 0600, e))) goto out;
    r->applied = true;
out:
    imdb_logseg_free(&seg);
    imdb_free(segs);
    if (segfd >= 0) close(segfd);
    if (logfd >= 0) close(logfd);
    if (lockfd >= 0) close(lockfd);
    close(dirfd);
    return rc;
}

void imdb_warn(imdb_db *db, const char *fmt, ...)
{
    char m[sizeof db->warning];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(m, sizeof m, fmt, ap);
    va_end(ap);
    if (strstr(db->warning, m)) return;
    imdb_event_begin(db, "warning"); /* P1 M2: each new warning, once */
    imdb_event_str(db, "message", m, strlen(m));
    imdb_event_end(db);
    size_t used = strlen(db->warning);
    snprintf(db->warning + used, sizeof db->warning - used, "%s%s", used ? "; " : "", m);
}

uint64_t imdb_cleanup_seq(imdb_db *db)
{
    /* every flag covers all outstanding work, whichever ERASE caused it: when none is set, nothing up
     * to db->seq is left; while one is, the claim stays at the last commit where none was */
    if (!db->failed && !db->in_txn && !db->needs_redaction && !db->nredact && !db->pending_auth &&
        !db->lake_unverified && !db->lake_pending && !db->gc_pending)
        db->clean_seq = db->seq;
    return db->clean_seq;
}

/* ---- the memory budget (db.h) ------------------------------------------------------- */

void imdb_mem(const imdb_db *db, imdb_mem_report *r)
{
    memset(r, 0, sizeof *r);
    for (uint32_t ti = 0; ti < db->nt; ti++) {
        const imdb_table *t = db->t[ti];
        r->versions += imdb_ver_bytes(t);
        r->rows += t->arena.cap;
        r->indexes += (t->pk.cap + t->subj.cap) * sizeof(imdb_hslot) + t->pk.key_bytes + t->subj.key_bytes +
                      (uint64_t)t->capsubj * sizeof(imdb_vlist);
        for (uint32_t k = 0; k < t->nsubj; k++) r->indexes += (uint64_t)t->subj_lists[k].cap * sizeof(uint64_t);
        for (uint32_t k = 0; k < t->nidx; k++) {
            if (t->idx[k].ox) r->indexes += imdb_oidx_bytes(t->idx[k].ox);
            r->indexes += imdb_index_unique_bytes(&t->idx[k]);
        }
        r->segments += (uint64_t)t->capseg * sizeof(imdb_segment *);
        r->segments += (uint64_t)t->nseg * sizeof(imdb_segment); /* the descriptors: every image is the cache's */
    }
    imdb_seg_cache_check(db); /* the checked builds: the cache's count is its images' */
    r->seg_images = db->segcache.resident;
    r->segments += r->seg_images;
    r->seg_budget = db->segcache.budget;
    r->seg_loads = db->segcache.loads;
    r->seg_load_bytes = db->segcache.load_bytes;
    r->commits = db->capci * sizeof(imdb_commit_info);
    r->txns = db->capundo * sizeof(imdb_undo) + (uint64_t)db->captx * sizeof(imdb_op);
    for (const imdb_txn *x = db->txns; x; x = x->next) {
        r->txns += (uint64_t)x->capops * sizeof(imdb_saved_op) + (uint64_t)x->caplocks * sizeof(imdb_txn_lock) +
                   (uint64_t)x->capsps * sizeof(imdb_txn_sp);
        for (uint32_t i = 0; i < x->nops; i++) r->txns += x->ops[i].row_len;
    }
    r->prepared = db->prep_bytes; /* P2 S9 */
    r->total = r->versions + r->rows + r->indexes + r->segments + r->commits + r->txns + r->prepared;
    r->limit = db->mem_limit;
    r->reserve = db->mem_reserve;
}

uint64_t imdb_query_share(uint64_t mem_limit)
{
    if (!mem_limit) return IMDB_MAX_RESULT_BYTES; /* no configured store budget */
    uint64_t share = mem_limit / 4;
    if (!share) return 1; /* B = 1..3: keep a positive ceiling, never the unconfigured 1 GiB */
    return share < IMDB_MAX_RESULT_BYTES ? share : IMDB_MAX_RESULT_BYTES;
}

int imdb_mem_admit(imdb_db *db, uint64_t growth, imdb_err *e)
{
    if (!db->mem_limit || !growth) return IMDB_OK;
    imdb_mem_report r;
    imdb_mem(db, &r);
    uint64_t room = db->mem_limit > db->mem_reserve ? db->mem_limit - db->mem_reserve : 0; /* D8 #2: a query's share */
    if (r.total + growth <= room) return IMDB_OK;
    if (db->mem_reserve)
        return imdb_fail(e, IMDB_ERR_LIMIT,
                         "memory budget: this write needs %llu more bytes at a growth step (%llu held, budget %llu, of "
                         "which %llu kept for queries): nothing was written; reopen with a larger budget, or hold less "
                         "(SHOW MEMORY)",
                         (unsigned long long)growth, (unsigned long long)r.total, (unsigned long long)r.limit,
                         (unsigned long long)db->mem_reserve);
    return imdb_fail(e, IMDB_ERR_LIMIT,
                     "memory budget: this write needs %llu more bytes at a growth step (%llu held, budget %llu): "
                     "nothing was written; reopen with a larger budget, or hold less (SHOW MEMORY)",
                     (unsigned long long)growth, (unsigned long long)r.total, (unsigned long long)r.limit);
}

/* ---- P1 M1: bytes on disk ---------------------------------------------------------------------------------------- */

int imdb_disk_bytes(imdb_db *db, uint64_t *log, uint64_t *lake, imdb_err *e)
{
    static const char *const dirs[2] = {"log", "objects"};
    uint64_t *out[2] = {log, lake};
    for (int i = 0; i < 2; i++) {
        *out[i] = 0;
        int fd = imdb_io_openat(db->dirfd, dirs[i], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) {
            if (errno == ENOENT) continue;
            return imdb_fail(e, IMDB_ERR_IO, "%s/: %s", dirs[i], strerror(errno));
        }
        DIR *d = imdb_io_fdopendir(fd);
        if (!d) {
            close(fd);
            return imdb_fail(e, IMDB_ERR_IO, "%s/: cannot list the directory", dirs[i]);
        }
        for (struct dirent *de; (de = imdb_io_readdir(d));) {
            struct stat st;
            if (de->d_name[0] == '.') continue;
            if (imdb_io_fstatat(fd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISREG(st.st_mode))
                *out[i] += (uint64_t)st.st_size;
        }
        closedir(d);
    }
    return IMDB_OK;
}

/* ---- P1 M1: the rows, the export, the directory's health ----------------------------------------------------------- */

int imdb_stats_each(imdb_db *db, imdb_stat_fn fn, void *ctx, bool walk_disk)
{
    static const char *const cls[IMDB_SC_N] = {"read", "write", "transaction", "ddl", "physical", "show", "other"};
    static const char *const fl[IMDB_SF_N] = {"conflict", "limit", "cancelled", "other"};
    static const char *const mt[IMDB_MT_N] = {"checkpoint", "compact", "expire", "retire", "evict"};
    const imdb_stats *s = &db->stats;
    imdb_hist syncs;
    imdb_io_sync_stats(&syncs);
    uint64_t log_b = db->stats_log_b, lake_b = db->stats_lake_b, now = imdb_mono_ns(), wall = imdb_now_us(), oldest = 0, open = 0;
    bool disk = db->stats_disk_ok;
    if (walk_disk) {
        imdb_err de = {0};
        disk = imdb_disk_bytes(db, &log_b, &lake_b, &de) == 0;
    }
    for (const imdb_txn *t = db->txns; t; t = t->next) {
        if (!t->open) continue;
        open++;
        if (now - t->begin_ns > oldest) oldest = now - t->begin_ns;
    }
    char nm[64];
    int rc;
#define STAT(n_, v_)                                                                                                   \
    do {                                                                                                               \
        if ((rc = fn(ctx, (n_), (int64_t)(v_)))) return rc;                                                            \
    } while (0)
    STAT("open.ms", s->open_ns / 1000000u);
    STAT("open.replayed_commits", s->open_replayed);
    STAT("uptime.s", wall > s->opened_us ? (wall - s->opened_us) / 1000000u : 0);
    STAT("statement.running", db->stmt_start_ns ? 1 : 0);
    STAT("statement.running_ms", db->stmt_start_ns ? (now - db->stmt_start_ns) / 1000000u : 0);
    for (int i = 0; i < IMDB_SC_N; i++) {
        snprintf(nm, sizeof nm, "statements.%s", cls[i]);
        STAT(nm, s->stmts[i]);
        snprintf(nm, sizeof nm, "statements.%s.p50_us", cls[i]);
        STAT(nm, imdb_hist_quantile(&s->stmt_lat[i], 500));
        snprintf(nm, sizeof nm, "statements.%s.p99_us", cls[i]);
        STAT(nm, imdb_hist_quantile(&s->stmt_lat[i], 990));
        snprintf(nm, sizeof nm, "statements.%s.max_us", cls[i]);
        STAT(nm, s->stmt_lat[i].max_us);
    }
    for (int i = 0; i < IMDB_SF_N; i++) {
        snprintf(nm, sizeof nm, "failures.%s", fl[i]);
        STAT(nm, s->fails[i]);
    }
    STAT("commits", s->commits);
    STAT("commits.p50_us", imdb_hist_quantile(&s->commit_lat, 500));
    STAT("commits.p99_us", imdb_hist_quantile(&s->commit_lat, 990));
    STAT("commits.max_us", s->commit_lat.max_us);
    STAT("commits.applied", s->applied);
    /* R1.2: how long a follower has not heard its primary (any record; before the first, since it began following) */
    STAT("replication.last_heard_ms", db->following && s->repl_heard_ns ? (int64_t)((now - s->repl_heard_ns) / 1000000u) : -1);
    STAT("replication.primary_seq", s->repl_primary_seq);
    STAT("rollbacks", s->rollbacks);
    STAT("rollbacks.serializable", s->ser_conflicts); /* E3: SERIALIZABLE commits refused (docs/e3-design.md) */
    STAT("privilege.refused.kind", s->priv_refused[0]); /* N1e stage two: the gates' refusals, and their events dropped */
    STAT("privilege.refused.read", s->priv_refused[1]);
    STAT("privilege.refused.write", s->priv_refused[2]);
    STAT("privilege.events_dropped", s->priv_events_dropped);
    STAT("log.bytes_appended", s->log_bytes);
    STAT("process.syncs", syncs.n);
    STAT("process.syncs.p50_us", imdb_hist_quantile(&syncs, 500));
    STAT("process.syncs.p99_us", imdb_hist_quantile(&syncs, 990));
    STAT("process.syncs.max_us", syncs.max_us);
    STAT("segments.hits", __atomic_load_n(&s->seg_hits, __ATOMIC_RELAXED));
    STAT("segments.loads", db->segcache.loads);
    STAT("segments.load_bytes", db->segcache.load_bytes);
    for (int i = 0; i < IMDB_MT_N; i++) {
        snprintf(nm, sizeof nm, "%s.count", mt[i]);
        STAT(nm, s->maint_n[i]);
        snprintf(nm, sizeof nm, "%s.total_ms", mt[i]);
        STAT(nm, s->maint_ns[i] / 1000000u);
        snprintf(nm, sizeof nm, "%s.max_ms", mt[i]);
        STAT(nm, s->maint_max_ns[i] / 1000000u);
        snprintf(nm, sizeof nm, "%s.last_ms", mt[i]);
        STAT(nm, s->maint_last_ns[i] / 1000000u);
    }
    STAT("transactions.open", open);
    STAT("transactions.oldest_ms", oldest / 1000000u);
    STAT("disk.log_bytes", disk ? (int64_t)log_b : -1);
    STAT("disk.lake_bytes", disk ? (int64_t)lake_b : -1);
    STAT("export.writes", db->stats_exports);
    STAT("export.errors", db->stats_errors);
    STAT("events.lines", db->events_lines); /* P1 M2 */
    STAT("events.errors", db->events_errors);
#undef STAT
    return db->stat_src ? db->stat_src(db->stat_src_ctx, fn, ctx) : 0; /* N1e: the server's rows after the engine's */
}

void imdb_stats_source(imdb_db *db, imdb_stat_source src, void *src_ctx)
{
    db->stat_src = src;
    db->stat_src_ctx = src ? src_ctx : NULL;
}

typedef struct stats_out {
    char *p;
    size_t cap, len;
    bool full;
} stats_out;

static void out_line(stats_out *o, const char *name, int64_t v)
{
    if (o->full) return;
    int n = snprintf(o->p + o->len, o->cap - o->len, "%s %lld\n", name, (long long)v);
    if (n < 0 || (size_t)n >= o->cap - o->len) o->full = true;
    else o->len += (size_t)n;
}

static int stats_out_row(void *ctx, const char *name, int64_t v)
{
    out_line(ctx, name, v);
    return 0;
}

void imdb_stats_tick(imdb_db *db, bool force)
{
    if (db->stats_fd < 0) return;
    uint64_t now = imdb_mono_ns();
    if (!force && db->stats_last_ns && now - db->stats_last_ns < 1000000000u) return;
    db->stats_last_ns = now;
    if (!db->stats_disk_ns || now - db->stats_disk_ns >= 60ull * 1000000000u) { /* a directory walk, once a minute */
        imdb_err de = {0};
        db->stats_disk_ok = imdb_disk_bytes(db, &db->stats_log_b, &db->stats_lake_b, &de) == 0;
        db->stats_disk_ns = now;
    }
    stats_out o = {db->stats_buf, sizeof db->stats_buf - 32, 0, false}; /* room kept for the CRC line */
    out_line(&o, "imagedb.stats", 1);
    out_line(&o, "pid", (int64_t)getpid());
    out_line(&o, "time_us", (int64_t)imdb_now_us());
    out_line(&o, "commit", (int64_t)db->seq);
    out_line(&o, "failed", db->failed ? 1 : 0);
    out_line(&o, "read_only", db->read_only ? 1 : 0);
    out_line(&o, "replica", db->replica ? 1 : 0);
    (void)imdb_stats_each(db, stats_out_row, &o, false);
    if (o.full) {
        db->stats_errors++;
        return;
    }
    int n = snprintf(o.p + o.len, sizeof db->stats_buf - o.len, "crc32c %08x\n", imdb_kern()->crc32c(0, o.p, o.len));
    if (n < 0 || (size_t)n >= sizeof db->stats_buf - o.len) {
        db->stats_errors++;
        return;
    }
    o.len += (size_t)n;
    imdb_err we = {0};
    if (imdb_pwrite_all(db->stats_fd, o.p, o.len, 0, &we) || imdb_io_ftruncate(db->stats_fd, (off_t)o.len) != 0)
        db->stats_errors++;
    else {
        db->stats_exports++;
        if (db->failed) db->stats_said_failed = true; /* the monitor knows */
    }
}

int imdb_health_dir(const char *path, imdb_err *e)
{
    int dfd = imdb_io_open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (dfd < 0) return imdb_fail(e, IMDB_ERR_IO, "%s: %s", path, strerror(errno));
    imdb_identity id;
    bool replica = false, present = false;
    imdb_durable w;
    int rc = read_meta(dfd, &id, &replica, e);
    if (!rc) rc = imdb_durable_read(dfd, &w, &present, e);
    if (!rc) { /* an incident a primary recorded about one of its replicas: another history, ahead, or gone back */
        int rfd = imdb_io_openat(dfd, "replicas", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        DIR *d = rfd >= 0 ? imdb_io_fdopendir(rfd) : NULL;
        if (rfd >= 0 && !d) close(rfd);
        for (struct dirent *de; !rc && d && (de = imdb_io_readdir(d));) {
            size_t n = strlen(de->d_name);
            if (n > 9 && strcmp(de->d_name + n - 9, ".diverged") == 0)
                rc = imdb_fail(e, IMDB_ERR_VERIFY, "replicas/%s: an incident is recorded (SHOW REPLICAS)", de->d_name);
        }
        if (d) closedir(d);
    }
    close(dfd);
    return rc;
}

/* ---- P1 M2: the event log ------------------------------------------------------------------------------------------- */

/* The engine thread logs every event (one engine thread a handle, db.h); the lock keeps a line whole all the same. */

static void ev_raw(imdb_db *db, const char *s, size_t n)
{
    if (db->ev_full) return;
    if (n > sizeof db->events_buf - db->ev_len) {
        db->ev_full = true;
        return;
    }
    memcpy(db->events_buf + db->ev_len, s, n);
    db->ev_len += n;
}

/* a JSON string: quotes and backslashes escaped, bytes below 0x20 as \u00XX, a sequence that is not UTF-8 as �;
 * cut between characters (with "...") to leave room for the line's end, so the line always parses */
static void ev_json(imdb_db *db, const char *s, size_t n)
{
    ev_raw(db, "\"", 1);
    const uint8_t *p = (const uint8_t *)s;
    for (size_t i = 0; i < n && !db->ev_full;) {
        char t[8];
        size_t k = 1, tl;
        uint8_t c = p[i];
        if (c == '"' || c == '\\') {
            t[0] = '\\';
            t[1] = (char)c;
            tl = 2;
        } else if (c < 0x20) {
            tl = (size_t)snprintf(t, sizeof t, "\\u%04x", c);
        } else if (c < 0x80) {
            t[0] = (char)c;
            tl = 1;
        } else {
            k = c >= 0xF0 ? 4 : c >= 0xE0 ? 3 : 2;
            size_t bad;
            if (k <= n - i && imdb_utf8_valid(p + i, k, &bad)) {
                memcpy(t, p + i, k);
                tl = k;
            } else {
                memcpy(t, "\\ufffd", 6);
                tl = 6;
                k = 1;
            }
        }
        if (tl + 8 > sizeof db->events_buf - db->ev_len) { /* room for ...", "}" and "\n" */
            ev_raw(db, "...", 3);
            break;
        }
        ev_raw(db, t, tl);
        i += k;
    }
    ev_raw(db, "\"", 1);
}

void imdb_event_begin(imdb_db *db, const char *ev)
{
    if (db->events_fd < 0) return;
    pthread_mutex_lock(&db->events_lock);
    db->ev_open = true;
    db->ev_full = false;
    db->ev_len = 0;
    char head[64];
    int k = snprintf(head, sizeof head, "{\"time_us\":%llu,\"ev\":", (unsigned long long)imdb_now_us());
    ev_raw(db, head, (size_t)k);
    ev_json(db, ev, strlen(ev));
}

void imdb_event_int(imdb_db *db, const char *key, int64_t v)
{
    if (db->events_fd < 0 || !db->ev_open) return;
    char t[96];
    int k = snprintf(t, sizeof t, ",\"%s\":%lld", key, (long long)v);
    if (k > 0 && (size_t)k < sizeof t) ev_raw(db, t, (size_t)k);
}

void imdb_event_str(imdb_db *db, const char *key, const char *s, size_t n)
{
    if (db->events_fd < 0 || !db->ev_open) return;
    ev_raw(db, ",\"", 2);
    ev_raw(db, key, strlen(key));
    ev_raw(db, "\":", 2);
    ev_json(db, s, n);
}

/* name in dirfd is an event log (its first bytes), empty, or missing: one this log may replace */
static bool events_ours(int dirfd, const char *name)
{
    int fd = imdb_io_openat(dirfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC, 0);
    if (fd < 0) return errno == ENOENT;
    char h[11];
    ssize_t hn = imdb_io_pread(fd, h, sizeof h, 0);
    close(fd);
    return hn == 0 || (hn == (ssize_t)sizeof h && memcmp(h, "{\"time_us\":", sizeof h) == 0);
}

void imdb_event_end(imdb_db *db)
{
    if (db->events_fd < 0 || !db->ev_open) return;
    db->ev_open = false;
    ev_raw(db, "}\n", 2);
    if (db->ev_full) { /* the strings are cut to fit: only a line of too many fields lands here */
        db->events_errors++;
        pthread_mutex_unlock(&db->events_lock);
        return;
    }
    uint64_t cap = db->events_cap ? db->events_cap : IMDB_EVENTS_CAP;
    if (db->events_bytes && db->events_bytes + db->ev_len > cap) { /* FILE becomes FILE.1, a new FILE begins */
        char old[sizeof db->events_base + 4];
        snprintf(old, sizeof old, "%s.1", db->events_base);
        if (events_ours(db->events_dirfd, old) &&
            imdb_io_renameat(db->events_dirfd, db->events_base, db->events_dirfd, old) == 0) {
            close(db->events_fd);
            db->events_fd = imdb_io_openat(db->events_dirfd, db->events_base, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW |
                                           O_CLOEXEC, 0644);
            db->events_bytes = 0;
            if (db->events_fd < 0) { /* no log from here: counted, as any failure */
                db->events_errors++;
                pthread_mutex_unlock(&db->events_lock);
                return;
            }
        } else {
            db->events_errors++; /* FILE.1 is someone else's, or the rename failed: this goes on, past its cap */
        }
    }
    imdb_err we = {0};
    if (imdb_write_all(db->events_fd, db->events_buf, db->ev_len, &we))
        db->events_errors++;
    else {
        db->events_bytes += db->ev_len;
        db->events_lines++;
    }
    pthread_mutex_unlock(&db->events_lock);
}

void imdb_event_failed(imdb_db *db, const char *reason)
{
    if (db->events_fd < 0 || db->events_said_failed) return;
    imdb_event_begin(db, "failed");
    imdb_event_str(db, "reason", reason, strlen(reason));
    imdb_event_end(db);
    db->events_said_failed = true;
}

uint64_t imdb_progress_every_ns = 1000000000u;

void imdb_progress(imdb_db *db, const char *phase, uint64_t done, uint64_t total, bool last)
{
    if (!db->progress && db->events_fd < 0) return;
    uint64_t now = imdb_mono_ns();
    /* a second since the open began or the last report; a phase's end only when the phase reported (no flood when
     * DURABLE lags the log, none for a short open) */
    if (last ? !db->progress_said : now - db->progress_last_ns < imdb_progress_every_ns) return;
    db->progress_last_ns = now;
    db->progress_said = done < total; /* short of the end: the phase's end is reported too */
    if (db->progress) db->progress(db->progress_ctx, phase, done, total);
    imdb_event_begin(db, "progress");
    imdb_event_str(db, "phase", phase, strlen(phase));
    imdb_event_int(db, "done", (int64_t)done);
    imdb_event_int(db, "total", (int64_t)total);
    imdb_event_end(db);
}

/* F1: the table's forms of the history's functions */
const imdb_sver *imdb_sver_at(const imdb_table *t, uint64_t at) { return imdb_hist_at(&t->hist, at); }

void imdb_sver_map(const imdb_table *t, const imdb_sver *from, const imdb_value *src, imdb_value *dst)
{
    imdb_hist_map(&t->hist, from, src, dst);
}

/* format 2: the key map an ADD or a DROP of the PRIMARY KEY installs, made before the commit (the install allocates nothing):
 * the versions live at the ADD alone, one a key (its uniqueness rule). A version that ended before the ADD is never looked
 * up (no key-based read below the key's commit: imdb_key_since), and kept out it keeps the map's invariant, which eviction's
 * prune (ev_pk) reads: each older version of a key ended at or before the newer began (pre-ADD duplicates overlap). The
 * versions after the ADD chain as index_key_subject chains them. A DROP's an empty map */
static int pk_next_make(imdb_table *t, const imdb_op *o, imdb_err *e)
{
    if (t->pk_next_on) {
        imdb_hmap_free(&t->pk_next);
        t->pk_next_on = false;
    }
    imdb_sver nx;
    if (imdb_sver_next(&t->hist, &t->hist.vers[t->hist.nvers - 1], o, &nx, e)) return e->code;
    if (imdb_hmap_init(&t->pk_next, imdb_pk_map_type(&nx.s), e)) return e->code;
    t->pk_next_on = true;
    for (uint64_t vid = imdb_v_next(t, 0); o->akind == IMDB_ALTER_ADD_PRIMARY_KEY && vid < t->nver; vid = imdb_v_next(t, vid + 1)) {
        imdb_version *v = imdb_vh(t, vid);
        v->pk_prev = IMDB_NONE;
        if (v->end != IMDB_LIVE || (v->flags & (IMDB_V_STUB | IMDB_V_PURGED))) continue;
        imdb_pkey key;
        bool null = false;
        for (int k = 0; k < nx.s.npk; k++) {
            if (imdb_version_key(t, vid, nx.s.key[k], &key.kv[k])) return imdb_fail(e, IMDB_ERR_IO, "ADD PRIMARY KEY: a row of table %s could not be read", t->s.name);
            null |= key.kv[k].null;
        }
        if (null) continue;
        if (imdb_pkey_make(&nx.s, &key, e)) return e->code;
        uint64_t *head = imdb_hmap_get(&t->pk_next, &key.v);
        v->pk_prev = head ? *head : IMDB_NONE;
        int prc = imdb_hmap_put(&t->pk_next, &key.v, vid, e);
        imdb_pkey_done(&key);
        if (prc) return e->code;
    }
    return IMDB_OK;
}

/* format 2: a PRIMARY KEY's default name, PostgreSQL's (ChooseRelationName with "pkey": the table's name cut so that the whole
 * holds in 63 bytes; identifiers are ASCII here) */
void imdb_key_default_name(const char *table, char out[IMDB_MAX_IDENT + 1])
{
    size_t n = strlen(table), room = IMDB_MAX_IDENT - 5;
    snprintf(out, IMDB_MAX_IDENT + 1, "%.*s_pkey", (int)(n < room ? n : room), table);
}

/* the table's key's name: the last ADD PRIMARY KEY's, else a CREATE's op 40's (a given name, or format 2's choice past a name
 * held: f2keys K1), else the catalogs' rule (sql_info.c key_name) over the relations as they stand: <the name now>_pkey, then
 * _pkey1, ... past a table's, view's, sequence's or index's name and the table's own CHECKs and FOREIGN KEYs, so DROP
 * CONSTRAINT takes the name the catalogs show (f2keys K1: version 1's name for a format-2 CREATE needs a byte, QUESTIONS.md Q2);
 * false for a keyless table */
/* format 2: the commit the table's key began at: its last ADD PRIMARY KEY's, or 0 (the CREATE's: every read point has it). A
 * read below it is of a keyless table there: no key-based read (the key path, a join's key probe) is made at it */
uint64_t imdb_key_since(const imdb_table *t)
{
    for (uint32_t k = t->hist.nvers; k-- > 0;)
        if (t->hist.vers[k].akind == IMDB_ALTER_ADD_PRIMARY_KEY) return t->hist.vers[k].since;
    return 0;
}

/* f2keys K1: a table's, view's, sequence's or index's name now (the catalogs' names_make's set: no key's) */
static bool rel_named_nokey(const imdb_db *db, const char *name)
{
    for (uint32_t i = 0; i < db->nt; i++)
        if (!db->t[i]->dropped_at && !strcmp(db->t[i]->s.name, name)) return true;
    for (uint32_t i = 0; i < db->nviews; i++)
        if (!db->views[i].dropped_at && !strcmp(db->views[i].name, name)) return true;
    for (uint32_t i = 0; i < db->nseqs; i++)
        if (!db->seqs[i].dropped_at && !strcmp(db->seqs[i].d.name, name)) return true;
    return imdb_index_find(db, name, NULL) != NULL;
}

/* f2keys K5: the key's stored name at read point snap (UINT64_MAX: now): the last ADD PRIMARY KEY's at or below it, else the
 * CREATE's op 40's; NULL where none is stored or the table is keyless there */
const char *imdb_key_stored(const imdb_table *t, uint64_t snap)
{
    const imdb_sver *v = t->hist.nvers ? imdb_sver_at(t, snap) : NULL;
    if (!v || !v->s.npk) return NULL;
    for (uint32_t k = (uint32_t)(v - t->hist.vers) + 1; k-- > 0;)
        if (t->hist.vers[k].akind == IMDB_ALTER_ADD_PRIMARY_KEY) return t->hist.vers[k].cname;
    return t->hist.kname0[0] ? t->hist.kname0 : NULL; /* format 2: the CREATE's named key (op 40) */
}

bool imdb_key_name(const imdb_db *db, const imdb_table *t, char out[IMDB_MAX_IDENT + 1])
{
    if (!t->s.npk) return false;
    const char *sn = imdb_key_stored(t, UINT64_MAX);
    if (sn) {
        snprintf(out, IMDB_MAX_IDENT + 1, "%s", sn);
        return true;
    }
    size_t tn = strlen(t->s.name);
    for (unsigned k = 0;; k++) { /* sql_info.c key_name's rule, each label cut for itself (ChooseRelationName) */
        char label[16];
        if (k) snprintf(label, sizeof label, "pkey%u", k);
        else snprintf(label, sizeof label, "pkey");
        size_t room = IMDB_MAX_IDENT - 1 - strlen(label);
        snprintf(out, IMDB_MAX_IDENT + 1, "%.*s_%s", (int)(tn < room ? tn : room), t->s.name, label);
        bool held = rel_named_nokey(db, out) || imdb_hist_check(&t->hist, out) >= 0 || imdb_hist_fk(&t->hist, out) >= 0;
        for (uint32_t i = 0; !held && i < db->nt; i++) { /* another table's stored key name (a RENAME onto its default) */
            const char *on = db->t[i] != t && !db->t[i]->dropped_at ? imdb_key_stored(db->t[i], UINT64_MAX) : NULL;
            held = on && !strcmp(on, out);
        }
        if (!held) return true;
    }
}

/* f2keys K1 (format 2): the live table whose key is named name, or NULL */
imdb_table *imdb_key_named(const imdb_db *db, const char *name)
{
    char kn[IMDB_MAX_IDENT + 1];
    for (uint32_t i = 0; i < db->nt; i++) {
        const imdb_table *t = db->t[i];
        if (t->dropped_at || !t->s.npk) continue;
        const char *sn = imdb_key_stored(t, UINT64_MAX);
        if (sn) {
            if (!strcmp(sn, name)) return db->t[i];
            continue;
        }
        /* a pre-step key's numbered name begins with its table's name, cut no shorter than 50 bytes (a label to pkey99999999):
         * any other name is not it, and the numbering's walk (every relation) is made for a candidate alone (the coordinator's
         * 16:5x measure: 1,022 pre-step tables) */
        size_t tn = strlen(t->s.name), pre = tn < 50 ? tn : 50;
        if (strncmp(name, t->s.name, pre) != 0) continue;
        if (imdb_key_name(db, t, kn) && !strcmp(kn, name)) return db->t[i];
    }
    return NULL;
}

/* f2keys K1 (format 2): name a live relation's now, PostgreSQL's one name space of relations: a table, a view, a sequence, an
 * index or a table's key (its index there). The writer's question at a statement's entry, never replay's, VERIFY's or the
 * auditor's: a format-1 log may hold two such names honestly (format 1 took them) */
bool imdb_relation_named(const imdb_db *db, const char *name)
{
    for (uint32_t i = 0; i < db->nt; i++)
        if (!db->t[i]->dropped_at && !strcmp(db->t[i]->s.name, name)) return true;
    for (uint32_t i = 0; i < db->nviews; i++)
        if (!db->views[i].dropped_at && !strcmp(db->views[i].name, name)) return true;
    for (uint32_t i = 0; i < db->nseqs; i++)
        if (!db->seqs[i].dropped_at && !strcmp(db->seqs[i].d.name, name)) return true;
    return imdb_index_find(db, name, NULL) || imdb_key_named(db, name);
}

/* f2keys K1 (format 2): PostgreSQL's choice of a key's name for a table named tname (ChooseRelationName, label "pkey", a
 * constraint's): <tname>_pkey, then _pkey1, _pkey2, ..., the table's name cut so that each holds in 63 bytes, past every
 * relation's name, every live table's CHECK and FOREIGN KEY names (its namespace's constraints) and taken[] (a CREATE's own) */
void imdb_key_choose_name(const imdb_db *db, const char *tname, const char (*taken)[IMDB_MAX_IDENT + 1], uint16_t ntaken,
                          char out[IMDB_MAX_IDENT + 1])
{
    size_t tn = strlen(tname);
    for (unsigned k = 0;; k++) {
        char label[16];
        if (k) snprintf(label, sizeof label, "pkey%u", k);
        else snprintf(label, sizeof label, "pkey");
        size_t room = IMDB_MAX_IDENT - 1 - strlen(label);
        snprintf(out, IMDB_MAX_IDENT + 1, "%.*s_%s", (int)(tn < room ? tn : room), tname, label);
        bool held = imdb_relation_named(db, out);
        for (uint16_t i = 0; !held && i < ntaken; i++) held = !strcmp(taken[i], out);
        for (uint32_t i = 0; !held && i < db->nt; i++)
            held = !db->t[i]->dropped_at && (imdb_hist_check(&db->t[i]->hist, out) >= 0 || imdb_hist_fk(&db->t[i]->hist, out) >= 0);
        if (!held) return;
    }
}

int imdb_alter_prepare(imdb_table *t, imdb_op *o, imdb_err *e)
{
    if ((o->akind == IMDB_ALTER_ADD_PRIMARY_KEY || o->akind == IMDB_ALTER_DROP_PRIMARY_KEY) && pk_next_make(t, o, e)) {
        if (t->pk_next_on) imdb_hmap_free(&t->pk_next);
        t->pk_next_on = false;
        return e->code;
    }
    return imdb_hist_prepare(&t->hist, o, e);
}

void imdb_alter_install(imdb_table *t, const imdb_op *o, uint64_t seq)
{
    imdb_hist_install(&t->hist, o, seq); /* the versions' room was made at the prepare: from stays where it is */
    const imdb_sver *to = &t->hist.vers[t->hist.nvers - 1], *from = to - 1;
    imdb_index_remap(t->idx, t->nidx, from, to);
    t->s = to->s;
    if (t->pk_next_on && (o->akind == IMDB_ALTER_ADD_PRIMARY_KEY || o->akind == IMDB_ALTER_DROP_PRIMARY_KEY)) {
        imdb_hmap_free(&t->pk); /* format 2: the key map made at the prepare (a free, no allocation) */
        t->pk = t->pk_next;
        memset(&t->pk_next, 0, sizeof t->pk_next);
        t->pk_next_on = false;
    }
}

void imdb_hist_free(imdb_schema_hist *h)
{
    for (uint16_t p = 0; p < IMDB_MAX_COLS; p++) {
        imdb_free(h->tcol[p].gtext); /* F2c */
        h->tcol[p].gtext = NULL;
    }
    h->ngen = 0;
    for (uint16_t p = 0; p < IMDB_MAX_COLS; p++) imdb_free(h->tcol[p].missing_text); /* a rolled-back ADD's staged slot too */
    for (uint32_t k = 0; h->vers && k < h->nvers; k++) {
        imdb_free(h->vers[k].atext);
        imdb_free(h->vers[k].ctext); /* F2b-1 */
    }
    imdb_free(h->chk0); /* F2b-1: version 1's CHECKs, an ADD CHECK's staged text */
    h->chk0 = NULL;
    h->nchk0 = h->nchk = 0;
    imdb_free(h->fk0); /* F2b-2 */
    h->fk0 = NULL;
    h->nfk0 = h->nfk = 0;
    h->chkbytes = 0;
    imdb_free(h->cstaged);
    h->cstaged = NULL;
    imdb_free(h->staged); /* a rolled-back SET DEFAULT's */
    h->staged = NULL;
    imdb_free(h->vers);
    h->vers = NULL;
    h->nvers = h->capvers = 0;
}

/* a copy of n bytes (one at least), or NULL with e set */
static uint8_t *bytes_dup(const uint8_t *s, uint32_t n, imdb_err *e)
{
    uint8_t *d = imdb_alloc(n ? n : 1, e);
    if (d && n) memcpy(d, s, n);
    return d;
}

int imdb_hist_copy(imdb_schema_hist *dst, const imdb_schema_hist *src, imdb_err *e)
{
    imdb_sver *v = imdb_alloc_array(src->capvers ? src->capvers : 1, sizeof *v, e);
    if (!v) return e->code;
    uint8_t *txt[IMDB_MAX_COLS] = {0};
    memcpy(v, src->vers, (size_t)src->nvers * sizeof *v);
    for (uint32_t k = 0; k < src->nvers; k++) {
        v[k].atext = NULL;
        v[k].ctext = NULL;
    }
    int rc = IMDB_OK;
    for (uint16_t p = 0; p < src->ntcol && !rc; p++)
        if (src->tcol[p].missing_text &&
            !(txt[p] = bytes_dup(src->tcol[p].missing_text, src->tcol[p].added == 1 ? src->tcol[p].cdef.len : src->tcol[p].missing.len, e)))
            rc = e->code;
    for (uint32_t k = 0; k < src->nvers && !rc; k++) /* F1 stage 4: each SET DEFAULT's TEXT, the version's own */
        if (src->vers[k].atext) {
            if (!(v[k].atext = bytes_dup(src->vers[k].atext, src->vers[k].adef.len, e))) rc = e->code;
            else v[k].adef.s = v[k].atext;
        }
    for (uint32_t k = 0; k < src->nvers && !rc; k++) /* F2b-1: each ADD CHECK's text, the version's own */
        if (src->vers[k].ctext) {
            if (!(v[k].ctext = imdb_alloc((size_t)src->vers[k].clen + 1, e))) rc = e->code;
            else memcpy(v[k].ctext, src->vers[k].ctext, src->vers[k].clen);
        }
    imdb_check *c0 = NULL;
    if (!rc && src->nchk0 && !(c0 = checks_dup(src->chk0, src->nchk0, e))) rc = e->code;
    imdb_fk *f0 = NULL; /* F2b-2 */
    if (!rc && !(f0 = imdb_alloc_array(src->nfk0 ? src->nfk0 : 1, sizeof *f0, e))) rc = e->code;
    if (f0 && src->nfk0) memcpy(f0, src->fk0, (size_t)src->nfk0 * sizeof *f0);
    char *gt[IMDB_MAX_COLS] = {0}; /* F2c: each generated column's text, the copy's own */
    for (uint16_t p = 0; p < src->ntcol && !rc; p++)
        if (src->tcol[p].gtext && !(gt[p] = (char *)bytes_dup((const uint8_t *)src->tcol[p].gtext, src->tcol[p].glen, e))) rc = e->code;
    if (rc) {
        for (uint16_t p = 0; p < IMDB_MAX_COLS; p++) imdb_free(txt[p]);
        for (uint32_t k = 0; k < src->nvers; k++) {
            imdb_free(v[k].atext);
            imdb_free(v[k].ctext);
        }
        imdb_free(c0);
        imdb_free(f0);
        for (uint16_t p = 0; p < IMDB_MAX_COLS; p++) imdb_free(gt[p]);
        imdb_free(v);
        return rc;
    }
    imdb_hist_free(dst);
    dst->vers = v;
    dst->nvers = src->nvers;
    dst->capvers = src->capvers ? src->capvers : 1;
    dst->ntcol = src->ntcol;
    memcpy(dst->kname0, src->kname0, sizeof dst->kname0); /* format 2: version 1's key name */
    dst->chk0 = c0; /* F2b-1: version 1's, then the live set from the versions' own texts */
    dst->fk0 = f0; /* F2b-2: likewise */
    dst->nfk0 = src->nfk0;
    dst->ngen = src->ngen; /* F2c */
    dst->nchk0 = src->nchk0;
    chk_live_rebuild(dst);
    fk_live_rebuild(dst);
    for (uint16_t p = 0; p < IMDB_MAX_COLS; p++) {
        imdb_tcol *tc = &dst->tcol[p];
        *tc = p < src->ntcol ? src->tcol[p] : (imdb_tcol){.wver = -1};
        tc->missing_text = txt[p];
        tc->gtext = gt[p]; /* F2c */
        if (txt[p]) tc->missing.s = txt[p];
        if (txt[p] && tc->added == 1) tc->cdef.s = txt[p]; /* F2a: a CREATE's TEXT DEFAULT, its bytes there */
        if (imdb_type_bytes(tc->wdef.type) && !tc->wdef.null) /* the copy's own bytes: an ADD's or a SET DEFAULT's */
            tc->wdef.s = tc->wver >= 0 ? v[tc->wver].atext : txt[p];
    }
    return IMDB_OK;
}

/* a loaded zone's name against a name of len bytes (not terminated): byte order, a prefix first */
static int tz_name_cmp(const char *a, const char *b, size_t blen)
{
    size_t al = strlen(a);
    int c = memcmp(a, b, al < blen ? al : blen);
    return c ? c : al < blen ? -1 : al > blen ? 1 : 0;
}

/* P2: a zone by name (db.h). The table holds what was ever named, each zone its own allocation, never moved or freed
 * before close, so a pointer handed out stays good while the handle lives; the load is exempt from a statement's memory
 * ceiling (the handle's, not the statement's: a 1 MiB statement naming its first zone is not refused for it) */
int imdb_db_zone(imdb_db *db, const char *name, size_t len, const struct imdb_tz **out, imdb_err *e)
{
    *out = NULL;
    if (imdb_tz_builtin_utc(name, len)) {
        *out = &imdb_tz_utc_zone;
        return IMDB_OK;
    }
    if (!imdb_tz_name_ok(name, len))
        return imdb_fail(e, IMDB_ERR_INVALID, "a time zone is named by letters, digits and / _ - + (at most %u bytes, no "
                                              "empty, . or .. part)", IMDB_MAX_TZ_NAME);
    pthread_mutex_lock(&db->tz_lock);
    /* the table sorted by name, searched by halves: a statement converting a column's zones looks one up a row, and the
     * table may hold every zone a tzdata names (IMDB_MAX_TZ_ZONES, N1e); a load inserts in place, moving pointers alone
     * (each zone stays where it was allocated, so a pointer handed out stays good) */
    uint32_t lo = 0, hi = db->ntz;
    while (lo < hi) {
        uint32_t m = lo + (hi - lo) / 2;
        if (tz_name_cmp(db->tz[m]->name, name, len) < 0) lo = m + 1;
        else hi = m;
    }
    if (lo < db->ntz && !tz_name_cmp(db->tz[lo]->name, name, len)) {
        *out = db->tz[lo];
        pthread_mutex_unlock(&db->tz_lock);
        return IMDB_OK;
    }
    int rc = IMDB_OK;
    if (db->ntz >= IMDB_MAX_TZ_ZONES) {
        rc = imdb_fail(e, IMDB_ERR_LIMIT, "more than %u time zones named in this database's life", IMDB_MAX_TZ_ZONES);
    } else {
        imdb_tz *z = NULL;
        imdb_heap_exempt_begin();
        rc = imdb_tz_load(db->tz_root, name, len, &z, e);
        imdb_heap_exempt_end();
        if (!rc) {
            memmove(&db->tz[lo + 1], &db->tz[lo], (size_t)(db->ntz - lo) * sizeof db->tz[0]);
            *out = db->tz[lo] = z;
            db->ntz++;
        }
    }
    pthread_mutex_unlock(&db->tz_lock);
    return rc;
}
