#include "csv.h"

#include <stdio.h>
#include <string.h>

int imdb_csv_init(imdb_csv *c, imdb_csv_read_fn rd, void *arg, char delim, imdb_err *e)
{
    memset(c, 0, sizeof *c);
    c->rd = rd;
    c->arg = arg;
    c->delim = delim;
    c->line = 1;
    if (!(c->in = imdb_alloc(IMDB_COPY_BUF, e))) return e->code;
    c->fbcap = 4096;
    if (!(c->fb = imdb_alloc(c->fbcap, e))) {
        imdb_free(c->in);
        c->in = NULL;
        return e->code;
    }
    return IMDB_OK;
}

void imdb_csv_free(imdb_csv *c)
{
    if (c->in) imdb_wipe(c->in, IMDB_COPY_BUF), imdb_free(c->in);
    if (c->fb) imdb_wipe(c->fb, c->fbcap), imdb_free(c->fb);
    c->in = c->fb = NULL;
}

static int bad(imdb_csv *c, imdb_err *e, const char *what)
{
    return imdb_fail(e, IMDB_ERR_INVALID, "COPY line %llu, field %u: %s", (unsigned long long)c->rec_line, c->nf, what);
}

/* f2next task 6: a refusal of a whole line (the text format's \. lines): its line alone */
static int bad_line(imdb_csv *c, imdb_err *e, const char *what)
{
    return imdb_fail(e, IMDB_ERR_INVALID, "COPY line %llu: %s", (unsigned long long)c->rec_line, what);
}

/* the next byte into *ch: 1, 0 at the stream's end, < 0 the stream failed */
static int get(imdb_csv *c, int *ch, imdb_err *e)
{
    if (c->ipos == c->ilen) {
        if (c->eof) return 0;
        long n = c->rd(c->arg, c->in, IMDB_COPY_BUF);
        if (n < 0) return imdb_fail(e, IMDB_ERR_IO, "COPY line %llu: reading the data failed", (unsigned long long)c->line);
        if (n == 0) {
            c->eof = true;
            return 0;
        }
        if ((unsigned long)n > IMDB_COPY_BUF)
            return imdb_fail(e, IMDB_ERR_STATE, "COPY: the data's reader returned more bytes than it had room for");
        c->ipos = 0;
        c->ilen = (size_t)n;
    }
    *ch = (unsigned char)c->in[c->ipos++];
    return 1;
}

/* the byte after, left unread: the one get just returned is still in the buffer */
static int peek(imdb_csv *c, int *ch, imdb_err *e)
{
    int r = get(c, ch, e);
    if (r == 1) c->ipos--;
    return r;
}

/* room for n more bytes: a record's fields at most (IMDB_MAX_COLS of IMDB_MAX_TEXT bytes and a NUL each) */
static int room(imdb_csv *c, size_t n, imdb_err *e)
{
    while (c->fblen + n > c->fbcap) {
        char *nb = imdb_realloc_array(c->fb, c->fbcap, c->fbcap * 2, 1, e); /* wipes the old block */
        if (!nb) return e->code;
        c->fb = nb;
        c->fbcap *= 2;
    }
    return IMDB_OK;
}

static int put(imdb_csv *c, int ch, size_t start, imdb_err *e)
{
    if (c->fblen - start >= IMDB_MAX_TEXT) {
        char what[64];
        snprintf(what, sizeof what, "a field longer than %u bytes", IMDB_MAX_TEXT);
        return bad(c, e, what);
    }
    if (room(c, 1, e)) return e->code;
    c->fb[c->fblen++] = (char)ch;
    return IMDB_OK;
}

static int end_field(imdb_csv *c, uint16_t f, size_t start, imdb_err *e)
{
    if (room(c, 1, e)) return e->code;
    c->flen[f] = (uint32_t)(c->fblen - start);
    c->fb[c->fblen++] = 0;
    return IMDB_OK;
}

static const char BOM_MSG[] = "the data begins with a byte-order mark (U+FEFF): write it without one";

/* ch, a CR or an LF outside quotes, ends the record: CR must be CR LF, and the stream keeps one style */
static int line_end(imdb_csv *c, int ch, imdb_err *e)
{
    uint8_t style = 1;
    if (ch == '\r') {
        int nx, r = get(c, &nx, e);
        if (r < 0) return r;
        if (r == 0 || nx != '\n') return bad(c, e, c->text ? "a CR not followed by LF" : "a CR outside quotes not followed by LF");
        style = 2;
    }
    if (c->eol && c->eol != style) return bad(c, e, "line ends mixed: CR LF and LF in one stream");
    c->eol = style;
    c->line++;
    return IMDB_OK;
}


/* ---- f2next task 6: PostgreSQL's text format (COPY ... (FORMAT text)) ------------------------------------------------
 * A record a line, its fields split by the delimiter (a tab by default), no quoting: a byte is data but for the delimiter,
 * a line end and the backslash, whose escapes are PostgreSQL 14's: \b \f \n \r \t \v, \\, the delimiter itself, one to
 * three octal digits (to \377) and \x with one or two hex digits. A field whose bytes as written equal the NULL string
 * (\N unless NULL says otherwise) is NULL, compared before its escapes are read, as PostgreSQL compares it. A line of
 * \. alone ends the data. Fields come out as the CSV reader's: fquoted false for a NULL alone, so the executor's one
 * rule reads both formats */
int imdb_csv_init_text(imdb_csv *c, imdb_csv_read_fn rd, void *arg, char delim, const char *null, size_t nulllen, imdb_err *e)
{
    if (nulllen > IMDB_COPY_NULL_MAX)
        return imdb_fail(e, IMDB_ERR_LIMIT, "COPY's NULL string is at most %u bytes", IMDB_COPY_NULL_MAX);
    if (imdb_csv_init(c, rd, arg, delim, e)) return e->code;
    c->text = true;
    if (nulllen) memcpy(c->nullstr, null, nulllen);
    c->nulllen = nulllen;
    return IMDB_OK;
}

/* the NULL string's comparison, one byte as written at a time */
static void text_raw(imdb_csv *c, int b)
{
    if (!c->raw_ok) return;
    if (c->raw_len < c->nulllen && (unsigned char)c->nullstr[c->raw_len] == (unsigned)b) c->raw_len++;
    else c->raw_ok = false;
}

static int hexval(int ch)
{
    return ch >= '0' && ch <= '9' ? ch - '0' : ch >= 'a' && ch <= 'f' ? ch - 'a' + 10 : ch >= 'A' && ch <= 'F' ? ch - 'A' + 10 : -1;
}

/* a malformed escape: refused now, or, while the field may still be the NULL string (compared as written, before its
 * escapes: PostgreSQL's order), once it cannot be (text_next) */
static int esc_bad(imdb_csv *c, int ch, int *out, imdb_err *e, const char *what)
{
    if (!c->raw_ok) return bad(c, e, what);
    if (!c->esc_err) c->esc_err = what;
    *out = ch;
    return IMDB_OK;
}

/* the escape after a backslash: its byte into *out */
static int text_esc(imdb_csv *c, int *out, imdb_err *e)
{
    int ch, r = get(c, &ch, e);
    if (r < 0) return r;
    if (r == 0) return bad(c, e, "a backslash the data ends with (\\\\ is a backslash)");
    text_raw(c, ch);
    switch (ch) {
    case 'b': *out = '\b'; return IMDB_OK;
    case 'f': *out = '\f'; return IMDB_OK;
    case 'n': *out = '\n'; return IMDB_OK;
    case 'r': *out = '\r'; return IMDB_OK;
    case 't': *out = '\t'; return IMDB_OK;
    case 'v': *out = '\v'; return IMDB_OK;
    case '\\': *out = '\\'; return IMDB_OK;
    case '\r':
    case '\n': return bad(c, e, "a backslash before a line end (a newline in data is \\n, a carriage return \\r)");
    case '.': return esc_bad(c, ch, out, e, "\\. inside a line (the end of the data is a line \\. of its own)");
    default: break;
    }
    if (ch == (unsigned char)c->delim) {
        *out = ch;
        return IMDB_OK;
    }
    if (ch >= '0' && ch <= '7') { /* one to three octal digits */
        int v = ch - '0';
        for (int k = 1; k < 3; k++) {
            int nx;
            if ((r = peek(c, &nx, e)) < 0) return r;
            if (r == 0 || nx < '0' || nx > '7') break;
            c->ipos++;
            text_raw(c, nx);
            v = v * 8 + (nx - '0');
        }
        if (v > 0377) return esc_bad(c, ch, out, e, "an octal escape past \\377");
        *out = v;
        return IMDB_OK;
    }
    if (ch == 'x') { /* one or two hex digits */
        int v = -1;
        for (int k = 0; k < 2; k++) {
            int nx;
            if ((r = peek(c, &nx, e)) < 0) return r;
            int h = r == 0 ? -1 : hexval(nx);
            if (h < 0) break;
            c->ipos++;
            text_raw(c, nx);
            v = (v < 0 ? 0 : v * 16) + h;
        }
        if (v < 0) return esc_bad(c, ch, out, e, "\\x without a hex digit");
        *out = v;
        return IMDB_OK;
    }
    return esc_bad(c, ch, out, e, "an escape the text format does not define (a backslash, then b, f, n, r, t, v, a backslash, the "
                     "delimiter, an octal digit or x)");
}

static int text_next(imdb_csv *c, imdb_err *e)
{
    int ch, r = get(c, &ch, e);
    if (r <= 0) return r; /* the end, between records */
    c->rec_line = c->line;
    if (c->ended) return bad_line(c, e, "data after the line \\. that ends it");
    bool first = c->records == 0;
    if (ch == '\\') { /* a line of \. alone: the data's end */
        int nx, pr = peek(c, &nx, e); /* (its own result: r stays the backslash's, which the field below reads) */
        if (pr < 0) return pr;
        if (pr == 1 && nx == '.') {
            c->ipos++;
            if ((r = get(c, &ch, e)) < 0) return r;
            if (r == 1 && ch != '\r' && ch != '\n')
                return bad_line(c, e, "\\. then more on its line (the end of the data is a line \\. of its own)");
            if (r == 1 && line_end(c, ch, e)) return e->code;
            c->ended = true;
            if ((r = get(c, &ch, e)) < 0) return r; /* the caller stops at the end: what follows is refused here */
            if (r == 1) {
                c->rec_line = c->line;
                return bad_line(c, e, "data after the line \\. that ends it");
            }
            return 0;
        }
    }
    for (;;) { /* a field, its first byte in ch (r 0: the data ended after a delimiter: an empty field) */
        if (c->nf == IMDB_MAX_COLS) {
            char what[64];
            snprintf(what, sizeof what, "more than %u fields", IMDB_MAX_COLS);
            return bad(c, e, what);
        }
        uint16_t f = c->nf++;
        size_t start = c->fblen;
        c->foff[f] = (uint32_t)start;
        c->raw_len = 0;
        c->raw_ok = true;
        c->esc_err = NULL;
        while (r == 1 && ch != c->delim && ch != '\r' && ch != '\n') {
            text_raw(c, ch);
            int b = ch;
            if (ch == '\\' && text_esc(c, &b, e)) return e->code;
            if (c->esc_err && !c->raw_ok) return bad(c, e, c->esc_err); /* a malformed escape the field can no longer excuse */
            if ((r = put(c, b, start, e))) return r;
            if ((r = get(c, &ch, e)) < 0) return r;
        }
        if (end_field(c, f, start, e)) return e->code;
        c->fquoted[f] = !(c->raw_ok && c->raw_len == c->nulllen); /* NULL: the field as written is the NULL string */
        if (c->esc_err && c->fquoted[f]) return bad(c, e, c->esc_err);
        if (!c->fquoted[f]) c->flen[f] = 0, c->fb[start] = 0;
        if (first && f == 0 && c->flen[0] >= 3 && memcmp(c->fb, "\xEF\xBB\xBF", 3) == 0) return bad(c, e, BOM_MSG);
        if (r == 0) break; /* the stream ended the record */
        if (ch != c->delim) {
            if (line_end(c, ch, e)) return e->code;
            break;
        }
        if ((r = get(c, &ch, e)) < 0) return r; /* a delimiter: another field */
    }
    c->records++;
    return 1;
}

int imdb_csv_next(imdb_csv *c, imdb_err *e)
{
    c->nf = 0;
    c->fblen = 0;
    if (c->text) return text_next(c, e); /* f2next task 6 */
    int ch, r = get(c, &ch, e);
    if (r <= 0) return r; /* the end, between records */
    c->rec_line = c->line;
    bool first = c->records == 0;
    for (;;) { /* a field, its first byte in ch */
        if (c->nf == IMDB_MAX_COLS) {
            char what[64];
            snprintf(what, sizeof what, "more than %u fields", IMDB_MAX_COLS);
            return bad(c, e, what);
        }
        uint16_t f = c->nf++;
        size_t start = c->fblen;
        c->foff[f] = (uint32_t)start;
        c->fquoted[f] = ch == '"';
        bool more = false; /* a delimiter ended the field: another follows */
        if (ch == '"') {
            for (;;) {
                if ((r = get(c, &ch, e)) < 0) return r;
                if (r == 0) return bad(c, e, "a quoted field the data ends inside");
                if (ch == '"') {
                    int nx;
                    if ((r = peek(c, &nx, e)) < 0) return r;
                    if (r == 0 || nx != '"') break; /* the closing quote */
                    c->ipos++;                      /* "" inside quotes: a quote */
                } else if (ch == '\n') {
                    c->line++;
                }
                if ((r = put(c, ch, start, e))) return r;
            }
            if ((r = get(c, &ch, e)) < 0) return r;
            if (r == 1 && ch != c->delim && ch != '\r' && ch != '\n')
                return bad(c, e, "a byte after a closing quote (a delimiter or a line end must follow it)");
        } else {
            while (r == 1 && ch != c->delim && ch != '\r' && ch != '\n') {
                if (ch == '"') {
                    if (first && f == 0 && c->fblen == 3 && memcmp(c->fb, "\xEF\xBB\xBF", 3) == 0) return bad(c, e, BOM_MSG);
                    return bad(c, e, "a quote inside an unquoted field (quote the whole field)");
                }
                if ((r = put(c, ch, start, e))) return r;
                if ((r = get(c, &ch, e)) < 0) return r;
            }
        }
        if (end_field(c, f, start, e)) return e->code;
        if (first && f == 0 && !c->fquoted[0] && c->flen[0] >= 3 && memcmp(c->fb, "\xEF\xBB\xBF", 3) == 0)
            return bad(c, e, BOM_MSG);
        if (r == 0) break; /* the stream ended the record */
        if (ch == c->delim) more = true;
        else if ((r = line_end(c, ch, e))) return r;
        if (!more) break;
        if ((r = get(c, &ch, e)) < 0) return r;
        if (r == 0) { /* a delimiter, then the end: one empty field more */
            if (c->nf == IMDB_MAX_COLS) {
                char what[64];
                snprintf(what, sizeof what, "more than %u fields", IMDB_MAX_COLS);
                return bad(c, e, what);
            }
            uint16_t g = c->nf++;
            c->foff[g] = (uint32_t)c->fblen;
            c->fquoted[g] = false;
            if (end_field(c, g, c->fblen, e)) return e->code;
            break;
        }
    }
    c->records++;
    return 1;
}
