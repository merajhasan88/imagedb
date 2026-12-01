/* P2 S10: COPY's CSV reader (src/csv.c) on any bytes, read in pieces, against a reference that reads the whole input at
 * once by the same rules (csv.h): both must give the same records (each field's bytes and whether it was quoted) and
 * stop at the same record, refused or at the end. The first byte is a read's size (1..256), the second picks the
 * delimiter (bits 0-1: a comma, a semicolon, a tab, a bar; integ: bit 5, A instead) and, f2next task 6, PostgreSQL's text
 * format (bit 2: ref_text_next, the escapes, a NULL string of bits 3-4, the line \. that ends the data); the rest is the
 * stream. A disagreement aborts. */
#include <stdio.h>

#include "../src/csv.h"
#include "fuzz_common.h"

typedef struct src {
    const uint8_t *s;
    size_t n, i, piece;
} src;

static long src_rd(void *arg, char *buf, size_t cap)
{
    src *p = arg;
    size_t k = p->n - p->i;
    if (k > cap) k = cap;
    if (k > p->piece) k = p->piece;
    memcpy(buf, p->s + p->i, k);
    p->i += k;
    return (long)k;
}

/* the reference: a record from s at *i, its fields into fb (each followed by a NUL); 1, 0 at the end, -1 refused */
typedef struct ref {
    const uint8_t *s;
    size_t n, i;
    char d;
    int eol;
    uint64_t recs;
    char *fb;
    size_t fbl;
    uint32_t off[IMDB_MAX_COLS], len[IMDB_MAX_COLS];
    bool q[IMDB_MAX_COLS];
    uint16_t nf;
    bool ended; /* f2next task 6: text's \. line read */
} ref;

static int ref_next(ref *r)
{
    r->nf = 0;
    r->fbl = 0;
    if (r->i == r->n) return 0;
    bool first = r->recs == 0;
    for (;;) {
        if (r->nf == IMDB_MAX_COLS) return -1;
        uint16_t f = r->nf++;
        size_t start = r->fbl;
        r->off[f] = (uint32_t)start;
        r->q[f] = r->s[r->i] == '"';
        if (r->q[f]) {
            r->i++;
            for (;;) {
                if (r->i == r->n) return -1; /* the data ends inside quotes */
                uint8_t ch = r->s[r->i++];
                if (ch == '"') {
                    if (r->i < r->n && r->s[r->i] == '"') r->i++;
                    else break;
                }
                if (r->fbl - start >= IMDB_MAX_TEXT) return -1;
                r->fb[r->fbl++] = (char)ch;
            }
            if (r->i < r->n && r->s[r->i] != (uint8_t)r->d && r->s[r->i] != '\r' && r->s[r->i] != '\n') return -1;
        } else {
            while (r->i < r->n) {
                uint8_t ch = r->s[r->i];
                if (ch == (uint8_t)r->d || ch == '\r' || ch == '\n') break;
                if (ch == '"') return -1;
                if (r->fbl - start >= IMDB_MAX_TEXT) return -1;
                r->fb[r->fbl++] = (char)ch;
                r->i++;
            }
        }
        r->len[f] = (uint32_t)(r->fbl - start);
        r->fb[r->fbl++] = 0;
        if (first && f == 0 && !r->q[0] && r->len[0] >= 3 && memcmp(r->fb, "\xEF\xBB\xBF", 3) == 0) return -1;
        if (r->i == r->n) break; /* the end ends the record */
        uint8_t ch = r->s[r->i++];
        if (ch == (uint8_t)r->d) {
            if (r->i < r->n) continue;
            if (r->nf == IMDB_MAX_COLS) return -1; /* a delimiter, then the end: one empty field more */
            uint16_t g = r->nf++;
            r->off[g] = (uint32_t)r->fbl;
            r->len[g] = 0;
            r->q[g] = false;
            r->fb[r->fbl++] = 0;
            break;
        }
        int style = 1;
        if (ch == '\r') {
            if (r->i == r->n || r->s[r->i] != '\n') return -1;
            r->i++;
            style = 2;
        }
        if (r->eol && r->eol != style) return -1;
        r->eol = style;
        break;
    }
    r->recs++;
    return 1;
}

/* f2next task 6: the text format's reference, the whole input at once by csv.h's rules: a record a line, the escapes,
 * a field written as the NULL string NULL (q false, its bytes none), a line \. alone the end and nothing after it */
static int hexv(uint8_t ch)
{
    return ch >= '0' && ch <= '9' ? ch - '0' : ch >= 'a' && ch <= 'f' ? ch - 'a' + 10 : ch >= 'A' && ch <= 'F' ? ch - 'A' + 10 : -1;
}

static int ref_text_next(ref *r, const char *null, size_t nulllen)
{
    r->nf = 0;
    r->fbl = 0;
    if (r->i == r->n) return 0;
    if (r->ended) return -1; /* data after the \. line */
    bool first = r->recs == 0;
    if (r->s[r->i] == '\\' && r->i + 1 < r->n && r->s[r->i + 1] == '.') { /* the end-of-data line */
        size_t j = r->i + 2;
        if (j == r->n) {
            r->i = j;
            r->ended = true;
            return 0;
        }
        int style;
        if (r->s[j] == '\n') style = 1, j++;
        else if (r->s[j] == '\r' && j + 1 < r->n && r->s[j + 1] == '\n') style = 2, j += 2;
        else return -1;
        if (r->eol && r->eol != style) return -1;
        r->eol = style;
        r->i = j;
        r->ended = true;
        return j < r->n ? -1 : 0; /* data after the \. line: refused at the line itself */
    }
    for (;;) {
        if (r->nf == IMDB_MAX_COLS) return -1;
        uint16_t f = r->nf++;
        size_t start = r->fbl, raw0 = r->i, end = r->i;
        r->off[f] = (uint32_t)start;
        /* the field as written: to a delimiter or a line end outside an escape (a backslash before the data's end or a
         * line end refused here); NULL when it is the NULL string, its escapes then never read (PostgreSQL's order) */
        while (end < r->n && r->s[end] != (uint8_t)r->d && r->s[end] != '\r' && r->s[end] != '\n') {
            if (r->s[end] != '\\') {
                end++;
                continue;
            }
            if (end + 1 == r->n || r->s[end + 1] == '\r' || r->s[end + 1] == '\n') return -1;
            uint8_t x = r->s[end + 1];
            end += 2;
            /* \x's hex digits belong to it, a delimiter among them too (A to F: PostgreSQL 14 reads \x4A as J there) */
            for (int k = 0; x == 'x' && k < 2 && end < r->n && hexv(r->s[end]) >= 0; k++) end++;
        }
        r->q[f] = !(end - raw0 == nulllen && !memcmp(r->s + raw0, null, nulllen));
        if (!r->q[f]) r->i = end;
        while (r->q[f] && r->i < end) {
            uint8_t ch = r->s[r->i++];
            int b = ch;
            if (ch == '\\') {
                uint8_t x = r->s[r->i++];
                if (x == 'b') b = '\b';
                else if (x == 'f') b = '\f';
                else if (x == 'n') b = '\n';
                else if (x == 'r') b = '\r';
                else if (x == 't') b = '\t';
                else if (x == 'v') b = '\v';
                else if (x == '\\') b = '\\';
                else if (x == '.') return -1;
                else if (x == (uint8_t)r->d) b = x;
                else if (x >= '0' && x <= '7') {
                    b = x - '0';
                    for (int k = 1; k < 3 && r->i < end && r->s[r->i] >= '0' && r->s[r->i] <= '7'; k++) b = b * 8 + (r->s[r->i++] - '0');
                    if (b > 0377) return -1;
                } else if (x == 'x') {
                    int h = r->i < end ? hexv(r->s[r->i]) : -1;
                    if (h < 0) return -1;
                    b = h, r->i++;
                    if (r->i < end && (h = hexv(r->s[r->i])) >= 0) b = b * 16 + h, r->i++;
                } else {
                    return -1;
                }
            }
            if (r->fbl - start >= IMDB_MAX_TEXT) return -1;
            r->fb[r->fbl++] = (char)b;
        }
        r->len[f] = (uint32_t)(r->fbl - start);
        r->fb[r->fbl++] = 0;
        if (first && f == 0 && r->len[0] >= 3 && memcmp(r->fb, "\xEF\xBB\xBF", 3) == 0) return -1;
        if (r->i == r->n) break;
        uint8_t ch = r->s[r->i++];
        if (ch == (uint8_t)r->d) {
            if (r->i < r->n) continue;
            if (r->nf == IMDB_MAX_COLS) return -1; /* a delimiter, then the end: one empty field more */
            uint16_t g = r->nf++;
            r->off[g] = (uint32_t)r->fbl;
            r->len[g] = 0;
            r->q[g] = nulllen != 0;
            r->fb[r->fbl++] = 0;
            break;
        }
        int style = 1;
        if (ch == '\r') {
            if (r->i == r->n || r->s[r->i] != '\n') return -1;
            r->i++;
            style = 2;
        }
        if (r->eol && r->eol != style) return -1;
        r->eol = style;
        break;
    }
    r->recs++;
    return 1;
}

static char g_fb[IMDB_MAX_COLS * (IMDB_MAX_TEXT + 1) + 64];

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2) return 0;
    static const char D[] = {',', ';', '\t', '|'}; /* P2 S10's four (integ: the semicolon back beside f2next's A) */
    /* f2next task 6: the second byte's bit 2 picks PostgreSQL's text format, its bits 3-4 the NULL string; integ: bit 5 the
     * delimiter A in place of bits 0-1's (A, a hex digit too: the text format's \xNA reads it so) */
    static const char *const N[] = {"\\N", "", "NULL", "\\N"};
    bool text = data[1] & 4;
    char d = data[1] & 0x20 ? 'A' : D[data[1] & 3];
    const char *null = N[(data[1] >> 3) & 3];
    size_t nulllen = strlen(null);
    src p = {.s = data + 2, .n = size - 2, .piece = (size_t)data[0] + 1};
    ref r = {.s = data + 2, .n = size - 2, .d = d, .fb = g_fb};
    imdb_csv c;
    imdb_err e = {0};
    if (text ? imdb_csv_init_text(&c, src_rd, &p, d, null, nulllen, &e) : imdb_csv_init(&c, src_rd, &p, d, &e))
        return 0;
    for (;;) {
        imdb_err_clear(&e);
        int a = imdb_csv_next(&c, &e), b = text ? ref_text_next(&r, null, nulllen) : ref_next(&r);
        if ((a > 0) != (b > 0) || (a == 0) != (b == 0)) abort(); /* one read a record the other refused, or ended */
        if (a <= 0) break;
        if (c.nf != r.nf || c.records != r.recs || c.rec_line < 1 || c.rec_line > c.line) abort();
        for (uint16_t i = 0; i < c.nf; i++) {
            if (c.flen[i] != r.len[i] || c.fquoted[i] != r.q[i] || c.flen[i] > IMDB_MAX_TEXT) abort();
            if (memcmp(imdb_csv_field(&c, i), r.fb + r.off[i], c.flen[i]) != 0 || imdb_csv_field(&c, i)[c.flen[i]] != 0) abort();
        }
    }
    imdb_csv_free(&c);
    return 0;
}
