/* Arithmetic expressions (docs/plan-p0.md 1b, design.md "Expressions"): the type of each operation, the operation
 * itself, checked, the comparisons and the assignment of a result to a column. No engine state: the executor binds a
 * statement's trees (sql_exec.c) and calls these on its rows.
 *
 * INT64 is computed in __int128 and every result checked against int64, so INT64_MIN / -1 never reaches an idiv (it
 * would trap) and an operand past int64 (a SUM's result) is still exact. DECIMAL is a scaled __int128 of at most 38
 * digits: + - % at the larger scale, * at the scales' sum, / at the larger scale plus six, rounded half away from
 * zero. FLOAT64 is IEEE: a zero divisor and a non-finite result are errors, % is not defined; an INT64 joins it only
 * when exact (|v| <= 2^53), a DECIMAL correctly rounded. Comparisons are exact and never fail; a NULL operand makes
 * an operation NULL. Messages never carry a value (the rule for every error the engine reports). */
#include <math.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

#include "sql_internal.h"
#include "tz.h"

#define U128_MAX (~(unsigned __int128)0)

#define XTS_MIN (-62135596800000000LL) /* 0001-01-01 00:00:00 */
#define XTS_MAX (253402300799999999LL) /* 9999-12-31 23:59:59.999999 */

static unsigned __int128 p10(int n) /* n in 0..38: the codec's one table (F3e); past it, as before, by multiplying */
{
    if (n >= 0 && n <= IMDB_DEC_MAX_DIGITS) return (unsigned __int128)imdb_pow10_128(n);
    unsigned __int128 r = 1;
    while (n-- > 0) r *= 10;
    return r;
}

static bool is_num(uint8_t t) { return t == IMDB_T_INT64 || t == IMDB_T_DECIMAL || t == IMDB_T_FLOAT64; }

static unsigned __int128 mag(__int128 v) { return v < 0 ? (unsigned __int128)0 - (unsigned __int128)v : (unsigned __int128)v; }

static int overflow(imdb_err *e, uint8_t t)
{
    return imdb_fail_c(e, IMDB_ERR_LIMIT, IMDB_COND_NUMERIC_RANGE, t == IMDB_T_INT64 ? "INT64 overflow in an expression"
                                                          : "a DECIMAL result of more than 38 digits in an expression");
}

static int div0(imdb_err *e) { return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DIVISION_BY_ZERO, "division by zero"); }

int imdb_x_type(uint8_t op, uint8_t ta, uint8_t sa, uint8_t tb, uint8_t sb, uint8_t *rt, uint8_t *rs, imdb_err *e)
{
    /* F3f: INTERVAL + or - INTERVAL, a TIMESTAMP or a DATE (its midnight) + or - an INTERVAL (a TIMESTAMP), a TIMESTAMP
     * minus a TIMESTAMP (an INTERVAL; a TIMESTAMPTZ's too, no zone in it), as PostgreSQL 14 computes them; * and / of an
     * INTERVAL, a TIMESTAMPTZ's or a TIME's with one wait (deferred.md D26) */
    if (ta == IMDB_T_INTERVAL || tb == IMDB_T_INTERVAL ||
        (op == EX_SUB && ta == tb && (ta == IMDB_T_TIMESTAMP || ta == IMDB_T_TIMESTAMPTZ))) {
        bool da = ta == IMDB_T_TIMESTAMP || ta == IMDB_T_DATE, db = tb == IMDB_T_TIMESTAMP || tb == IMDB_T_DATE;
        *rs = 0;
        if (ta == IMDB_T_INTERVAL && tb == IMDB_T_INTERVAL && (op == EX_ADD || op == EX_SUB)) *rt = IMDB_T_INTERVAL;
        else if ((op == EX_ADD || op == EX_SUB) && da && tb == IMDB_T_INTERVAL) *rt = IMDB_T_TIMESTAMP;
        else if (op == EX_ADD && ta == IMDB_T_INTERVAL && db) *rt = IMDB_T_TIMESTAMP;
        else if (op == EX_SUB && ta == tb && ta != IMDB_T_INTERVAL) *rt = IMDB_T_INTERVAL;
        else
            return imdb_fail(e, IMDB_ERR_INVALID, "interval arithmetic: INTERVAL + or - INTERVAL, a TIMESTAMP or DATE + or - an "
                                                  "INTERVAL, TIMESTAMP - TIMESTAMP (* and / of an INTERVAL, and a TIMESTAMPTZ or "
                                                  "TIME with one, are not in imagedb yet)");
        return IMDB_OK;
    }
    /* F3b: a DATE plus or minus days (an INT64), a DATE minus a DATE (the days between), a DATE plus a TIME (a TIMESTAMP),
     * as PostgreSQL computes them (F3f: a DATE and an INTERVAL above) */
    if (ta == IMDB_T_DATE || tb == IMDB_T_DATE || ta == IMDB_T_TIME || tb == IMDB_T_TIME) {
        *rs = 0;
        if (op == EX_ADD && ((ta == IMDB_T_DATE && tb == IMDB_T_INT64) || (ta == IMDB_T_INT64 && tb == IMDB_T_DATE))) *rt = IMDB_T_DATE;
        else if (op == EX_SUB && ta == IMDB_T_DATE && tb == IMDB_T_INT64) *rt = IMDB_T_DATE;
        else if (op == EX_SUB && ta == IMDB_T_DATE && tb == IMDB_T_DATE) *rt = IMDB_T_INT64;
        else if (op == EX_ADD && ((ta == IMDB_T_DATE && tb == IMDB_T_TIME) || (ta == IMDB_T_TIME && tb == IMDB_T_DATE)))
            *rt = IMDB_T_TIMESTAMP;
        else
            return imdb_fail(e, IMDB_ERR_INVALID, "date arithmetic: a DATE + or - an INT64 of days, DATE - DATE, DATE + TIME, "
                                                  "a DATE + or - an INTERVAL");
        return IMDB_OK;
    }
    if (!is_num(ta) || !is_num(tb))
        return imdb_fail(e, IMDB_ERR_INVALID, "arithmetic takes INT64, DECIMAL and FLOAT64 values");
    *rs = 0;
    if (ta == IMDB_T_FLOAT64 || tb == IMDB_T_FLOAT64) {
        if (op == EX_MOD) return imdb_fail(e, IMDB_ERR_INVALID, "%% is not defined on FLOAT64");
        *rt = IMDB_T_FLOAT64;
        return IMDB_OK;
    }
    if (ta == IMDB_T_INT64 && tb == IMDB_T_INT64) {
        *rt = IMDB_T_INT64;
        return IMDB_OK;
    }
    int s1 = ta == IMDB_T_DECIMAL ? sa : 0, s2 = tb == IMDB_T_DECIMAL ? sb : 0, big = s1 > s2 ? s1 : s2, s;
    switch (op) {
    case EX_MUL: s = s1 + s2; break;
    case EX_DIV: s = big + 6; break; /* no standard fixes it: PostgreSQL's depends on the values, MySQL's is s1 + 4 */
    default: s = big; break;
    }
    if (s > IMDB_X_MAX_SCALE)
        return imdb_fail(e, IMDB_ERR_LIMIT, "a DECIMAL result of more than %u decimal places", IMDB_X_MAX_SCALE);
    *rt = IMDB_T_DECIMAL;
    *rs = (uint8_t)s;
    return IMDB_OK;
}

void imdb_x_from_value(const imdb_value *v, imdb_xval *out)
{
    memset(out, 0, sizeof *out);
    out->type = v->type;
    out->scale = v->scale;
    out->null = v->null;
    if (v->type == IMDB_T_ENUM) out->eid = v->eid; /* F3g: a NULL keeps its type's id too */
    if (v->null) return;
    if (v->type == IMDB_T_FLOAT64) out->f = imdb_f64_value(v->i);
    else if (imdb_type_bytes(v->type)) out->s = v->s, out->len = v->len; /* F3d: UUID and BYTEA too */
    else if (v->type == IMDB_T_DECIMAL) out->i = imdb_dec_value(v); /* F3e: either form */
    else if (v->type == IMDB_T_INTERVAL) out->i = v->i, out->mon = v->iv.mon, out->day = v->iv.day; /* F3f */
    else if (v->type == IMDB_T_ENUM) out->i = v->i, out->eid = v->eid; /* F3g: its ordinal and its type's id */
    else out->i = v->i;
}

/* F3f: an INTERVAL's value into a stored one (its microseconds within int64: every operation checks them) */
void imdb_x_to_iv(const imdb_xval *v, imdb_value *out)
{
    imdb_iv_set(out, v->mon, v->day, (int64_t)v->i);
}

/* ---- F3f: INTERVAL arithmetic, PostgreSQL 14's (timestamp.c: interval_pl, interval_mi, interval_um, timestamp_mi with
 * interval_justify_hours, timestamp_pl_interval); its answers checked against a postgres:14 container
 * (docs/f3f-design.md). Each field's result past its int32 or int64 is PostgreSQL's "interval out of range" ---- */

static int iv_range(imdb_err *e) { return imdb_fail_c(e, IMDB_ERR_LIMIT, IMDB_COND_DATETIME_RANGE, "an INTERVAL out of range in an expression"); }

static int iv_out(__int128 mon, __int128 day, __int128 us, imdb_xval *out, imdb_err *e)
{
    if (mon < INT32_MIN || mon > INT32_MAX || day < INT32_MIN || day > INT32_MAX || us < INT64_MIN || us > INT64_MAX)
        return iv_range(e);
    out->mon = (int32_t)mon;
    out->day = (int32_t)day;
    out->i = us;
    return IMDB_OK;
}

static int ts_out(imdb_err *e) { return imdb_fail(e, IMDB_ERR_LIMIT, "a timestamp before 0001-01-01 or past 9999-12-31"); }

/* timestamp_pl_interval: the months moved through the year and month, the day clamped to that month's last; then the
 * days through the calendar; then the time added; sign -1 subtracts each (timestamp_mi_interval). A step past
 * PostgreSQL's own bounds (4714-11-24 BC to 294276-12-31) is its error; the result is held to TIMESTAMP's range */
static int ts_plus_iv(__int128 ts, const imdb_xval *iv, int sign, __int128 *out, imdb_err *e)
{
    const int64_t lo = imdb_days_from_civil(-4713, 11, 24), hi = imdb_days_from_civil(294277, 1, 1);
    __int128 mon = (__int128)iv->mon * sign, day = (__int128)iv->day * sign, us = iv->i * sign;
    int64_t t = (int64_t)ts, days = t / IMDB_DAY_US - (t % IMDB_DAY_US < 0), tod = t - days * IMDB_DAY_US;
    __int128 dd = days;
    if (mon) {
        int64_t y;
        int m, d;
        imdb_civil_from_days(days, &y, &m, &d);
        __int128 at = (__int128)y * 12 + (m - 1) + mon, yy = at / 12 - (at % 12 < 0);
        if (yy < -4714 || yy > 294277) return ts_out(e);
        int mm = (int)(at - yy * 12) + 1;
        static const int dim[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
        bool leap = ((int64_t)yy % 4 == 0 && (int64_t)yy % 100 != 0) || (int64_t)yy % 400 == 0;
        int last = mm == 2 && leap ? 29 : dim[mm - 1];
        dd = imdb_days_from_civil((int64_t)yy, mm, d > last ? last : d);
        if (dd < lo || dd >= hi) return ts_out(e);
    }
    if (day) {
        dd += day;
        if (dd < lo || dd >= hi) return ts_out(e);
    }
    __int128 r = dd * IMDB_DAY_US + tod + us;
    if (r < XTS_MIN || r > XTS_MAX) return ts_out(e);
    *out = r;
    return IMDB_OK;
}

static int iv_arith(uint8_t op, const imdb_xval *a, const imdb_xval *b, uint8_t rt, imdb_xval *out, imdb_err *e)
{
    if (rt == IMDB_T_INTERVAL && a->type == IMDB_T_INTERVAL) { /* field by field */
        int s = op == EX_ADD ? 1 : -1;
        return iv_out((__int128)a->mon + s * (__int128)b->mon, (__int128)a->day + s * (__int128)b->day, a->i + s * b->i, out, e);
    }
    if (rt == IMDB_T_INTERVAL) { /* a TIMESTAMP minus a TIMESTAMP: the time, then interval_justify_hours (both in range) */
        __int128 t = a->i - b->i, wd = t / IMDB_DAY_US;
        t -= wd * IMDB_DAY_US;
        if (wd > 0 && t < 0) t += IMDB_DAY_US, wd--;
        else if (wd < 0 && t > 0) t -= IMDB_DAY_US, wd++;
        return iv_out(0, wd, t, out, e);
    }
    /* a TIMESTAMP (or a DATE's midnight) + or - an INTERVAL, either side for + */
    const imdb_xval *ts = a->type == IMDB_T_INTERVAL ? b : a, *iv = a->type == IMDB_T_INTERVAL ? a : b;
    __int128 t = ts->type == IMDB_T_DATE ? ts->i * IMDB_DAY_US : ts->i;
    return ts_plus_iv(t, iv, op == EX_SUB ? -1 : 1, &out->i, e);
}

/* a DECIMAL (or INT64, scale 0) as the nearest double: one rounding (strtod's, through the literal parser) */
static double dec_f64(__int128 v, int scale)
{
    static const double P10D[23] = {1e0,  1e1,  1e2,  1e3,  1e4,  1e5,  1e6,  1e7,  1e8,  1e9,  1e10, 1e11,
                                    1e12, 1e13, 1e14, 1e15, 1e16, 1e17, 1e18, 1e19, 1e20, 1e21, 1e22}; /* exact */
    unsigned __int128 m = mag(v);
    if (m <= ((unsigned __int128)1 << 53) && scale <= 22) { /* both exact doubles: IEEE division rounds once */
        double d = (double)(int64_t)m / P10D[scale];
        return v < 0 ? -d : d;
    }
    char b[64]; /* digits, then e-scale: the grammar imdb_parse_float64 takes */
    char t[48];
    int n = 0, k = 0;
    do {
        t[n++] = (char)('0' + (int)(m % 10));
        m /= 10;
    } while (m);
    if (v < 0) b[k++] = '-';
    while (n) b[k++] = t[--n];
    k += snprintf(b + k, sizeof b - (size_t)k, "e-%d", scale);
    int64_t key;
    imdb_err e2 = {0};
    if (imdb_parse_float64(b, (size_t)k, &key, &e2)) return 0; /* unreachable: under 10^38 and over 10^-38 */
    return imdb_f64_value(key);
}

static int to_f64(const imdb_xval *v, double *out, imdb_err *e)
{
    if (v->type == IMDB_T_FLOAT64) {
        *out = v->f;
        return IMDB_OK;
    }
    if (v->type == IMDB_T_INT64) {
        if (v->i > ((__int128)1 << 53) || v->i < -((__int128)1 << 53))
            return imdb_fail(e, IMDB_ERR_LIMIT, "an INT64 beyond 2^53 is not exact as a FLOAT64");
        *out = (double)(int64_t)v->i;
        return IMDB_OK;
    }
    *out = dec_f64(v->i, v->scale);
    return IMDB_OK;
}

/* v at scale s raised to scale t (t >= s), or false past 38 digits */
static bool rescale(__int128 v, int s, int t, __int128 *out)
{
    __int128 r;
    if (__builtin_mul_overflow(v, (__int128)p10(t - s), &r) || mag(r) >= p10(IMDB_X_MAX_SCALE)) return false;
    *out = r;
    return true;
}

/* |a| * 10^k / |b| rounded half away from zero, signed: the quotient at its scale */
static int dec_div(__int128 a, __int128 b, int k, __int128 *out, imdb_err *e)
{
    if (!b) return div0(e);
    unsigned __int128 ua = mag(a), ub = mag(b), q, r, lim = p10(IMDB_X_MAX_SCALE);
    if (k <= IMDB_X_MAX_SCALE && ua <= U128_MAX / p10(k)) { /* the common case: scaled in one step (k reaches 70) */
        unsigned __int128 n = ua * p10(k);
        q = n / ub;
        r = n % ub;
    } else { /* long division, a digit at a time, so a large dividend does not overflow */
        if (ub > U128_MAX / 10) return imdb_fail(e, IMDB_ERR_LIMIT, "a DECIMAL division by a value of more than 37 digits");
        q = ua / ub;
        r = ua % ub;
        for (int i = 0; i < k; i++) {
            if (q > (lim - 1) / 10) return overflow(e, IMDB_T_DECIMAL);
            r *= 10;
            q = q * 10 + r / ub;
            r %= ub;
        }
    }
    if (r >= ub - r) q++; /* 2r >= |b| without overflow */
    if (q >= lim) return overflow(e, IMDB_T_DECIMAL);
    *out = (a < 0) != (b < 0) ? -(__int128)q : (__int128)q;
    return IMDB_OK;
}

int imdb_x_arith(uint8_t op, const imdb_xval *a, const imdb_xval *b, uint8_t rt, uint8_t rs, imdb_xval *out,
                 imdb_err *e)
{
    memset(out, 0, sizeof *out);
    out->type = rt;
    out->scale = rs;
    if (a->null || b->null) {
        out->null = true;
        return IMDB_OK;
    }
    if (rt == IMDB_T_INTERVAL || a->type == IMDB_T_INTERVAL || b->type == IMDB_T_INTERVAL) return iv_arith(op, a, b, rt, out, e);
    if (rt == IMDB_T_FLOAT64) {
        double x, y, r = 0;
        if (to_f64(a, &x, e) || to_f64(b, &y, e)) return e->code;
        switch (op) {
        case EX_ADD: r = x + y; break;
        case EX_SUB: r = x - y; break;
        case EX_MUL: r = x * y; break;
        case EX_DIV:
            if (y == 0) return div0(e);
            r = x / y;
            break;
        default: return imdb_fail(e, IMDB_ERR_INVALID, "%% is not defined on FLOAT64");
        }
        if (!isfinite(r)) return imdb_fail_c(e, IMDB_ERR_LIMIT, IMDB_COND_NUMERIC_RANGE, "a FLOAT64 result out of range in an expression");
        out->f = r;
        return IMDB_OK;
    }
    __int128 x = a->i, y = b->i, r = 0;
    if (rt == IMDB_T_DATE) { /* F3b: days added or taken away; a day past 0001-01-01 or 9999-12-31 an error */
        r = op == EX_ADD ? x + y : x - y; /* both within int64: no overflow in __int128 */
        if (r < IMDB_DATE_MIN || r > IMDB_DATE_MAX) return imdb_fail_c(e, IMDB_ERR_LIMIT, IMDB_COND_DATETIME_RANGE, "a DATE result out of range");
        out->i = r;
        return IMDB_OK;
    }
    if (rt == IMDB_T_TIMESTAMP) { /* F3b: a DATE + a TIME: within TIMESTAMP's range by DATE's */
        out->i = a->type == IMDB_T_DATE ? x * IMDB_DAY_US + y : y * IMDB_DAY_US + x;
        return IMDB_OK;
    }
    if (rt == IMDB_T_INT64) { /* operands within 2^103 (a SUM's bound): only * can leave __int128 */
        switch (op) {
        case EX_ADD: r = x + y; break;
        case EX_SUB: r = x - y; break;
        case EX_MUL:
            if (__builtin_mul_overflow(x, y, &r)) return overflow(e, rt);
            break;
        case EX_DIV:
            if (!y) return div0(e);
            /* both within int64 and y not -1 (INT64_MIN / -1, the one quotient past int64): the same quotient by a
             * 64-bit division, without __divti3 (the speed step); the rest by __int128 as before */
            if (x >= INT64_MIN && x <= INT64_MAX && y >= INT64_MIN && y <= INT64_MAX && y != -1)
                r = (int64_t)x / (int64_t)y;
            else
                r = x / y; /* truncates toward zero, as C, PostgreSQL and SQL Server do */
            break;
        default:
            if (!y) return div0(e);
            if (x >= INT64_MIN && x <= INT64_MAX && y >= INT64_MIN && y <= INT64_MAX && y != -1)
                r = (int64_t)x % (int64_t)y; /* the same remainder by 64 bits (int64's % traps only at -1) */
            else
                r = x % y; /* the dividend's sign; INT64_MIN % -1 is 0 here, no trap */
            break;
        }
        if (r < INT64_MIN || r > INT64_MAX) return overflow(e, rt);
        out->i = r;
        return IMDB_OK;
    }
    int sa = a->type == IMDB_T_DECIMAL ? a->scale : 0, sb = b->type == IMDB_T_DECIMAL ? b->scale : 0;
    switch (op) {
    case EX_MUL:
        if (__builtin_mul_overflow(x, y, &r) || mag(r) >= p10(IMDB_X_MAX_SCALE)) return overflow(e, rt);
        break;
    case EX_DIV:
        if (dec_div(x, y, rs - sa + sb, &r, e)) return e->code;
        break;
    default:
        if (!rescale(x, sa, rs, &x) || !rescale(y, sb, rs, &y)) return overflow(e, rt);
        if (op == EX_MOD) {
            if (!y) return div0(e);
            r = x % y;
        } else { /* two operands under 10^38 may still sum past __int128 (1.7 * 10^38): checked */
            if (op == EX_ADD ? __builtin_add_overflow(x, y, &r) : __builtin_sub_overflow(x, y, &r)) return overflow(e, rt);
            if (mag(r) >= p10(IMDB_X_MAX_SCALE)) return overflow(e, rt);
        }
        break;
    }
    out->i = r;
    return IMDB_OK;
}

int imdb_x_neg(const imdb_xval *a, imdb_xval *out, imdb_err *e)
{
    *out = *a;
    if (a->null) return IMDB_OK;
    if (a->type == IMDB_T_INTERVAL) return iv_out(-(__int128)a->mon, -(__int128)a->day, -a->i, out, e); /* F3f: interval_um */
    if (a->type == IMDB_T_FLOAT64) out->f = -a->f;
    else out->i = -a->i;
    if (a->type == IMDB_T_INT64 && (out->i > INT64_MAX || out->i < INT64_MIN)) /* -INT64_MIN; -SUM past int64 */
        return overflow(e, IMDB_T_INT64);
    return IMDB_OK;
}

bool imdb_x_comparable(imdb_xty a, imdb_xty b)
{
    if (a.type == IMDB_T_I2ARRAY || b.type == IMDB_T_I2ARRAY) return false; /* D42 #6: a catalog array compares with nothing
                                                                              * (its elements do: a[i]); every caller's
                                                                              * refusal names its type */
    if (a.type == b.type) return a.type != IMDB_T_ENUM || a.eid == b.eid; /* F3g: two ENUMs of one type alone */
    if ((a.type == IMDB_T_CHAR && b.type == IMDB_T_TEXT) || (a.type == IMDB_T_TEXT && b.type == IMDB_T_CHAR)) return true; /* format 2 */
    return is_num(a.type) && is_num(b.type);
}

/* an integer against a double, exactly: no conversion that could round or fail */
static int cmp_i_f(__int128 i, double d)
{
    if (d >= 0x1p127) return -1;
    if (d < -0x1p127) return 1;
    double t = trunc(d);
    __int128 ti = (__int128)t; /* |t| <= 2^127 and integral: exact */
    if (i != ti) return i < ti ? -1 : 1;
    double fr = d - t; /* exact */
    return fr > 0 ? -1 : fr < 0 ? 1 : 0;
}

/* x at scale sx against y at scale sy: the smaller scale raised; if that overflows, its magnitude decides */
static int cmp_dec(__int128 x, int sx, __int128 y, int sy)
{
    __int128 r;
    if (sx < sy) {
        if (__builtin_mul_overflow(x, (__int128)p10(sy - sx), &r)) return x < 0 ? -1 : 1;
        x = r;
    } else if (sy < sx) {
        if (__builtin_mul_overflow(y, (__int128)p10(sx - sy), &r)) return y < 0 ? 1 : -1;
        y = r;
    }
    return x < y ? -1 : x > y;
}

int imdb_x_cmp(const imdb_xval *a, const imdb_xval *b)
{
#ifdef IMDB_STORE_CHECKS
    if ((a->type == IMDB_T_ENUM || b->type == IMDB_T_ENUM) && (a->type != b->type || a->eid != b->eid || !a->eid))
        abort(); /* F3g: the binder lets two ENUMs meet within one type alone: a site that compares across types is a bug */
#endif
    if (imdb_type_bytes(a->type)) { /* F3d: memcmp, then the shorter first, for each byte string */
        /* format 2: a CHAR stripped of its trailing blanks (bpcharcmp; against a TEXT, PostgreSQL's text comparison:
         * the CHAR's blanks dropped, the TEXT's kept) */
        uint32_t la = a->type == IMDB_T_CHAR ? imdb_char_strip(a->s, a->len) : a->len;
        uint32_t lb = b->type == IMDB_T_CHAR ? imdb_char_strip(b->s, b->len) : b->len;
        uint32_t n = la < lb ? la : lb;
        int c = n ? memcmp(a->s, b->s, n) : 0;
        if (c) return c < 0 ? -1 : 1;
        return la < lb ? -1 : la > lb;
    }
    if (a->type == IMDB_T_INTERVAL) { /* F3f: SQL's order, the span (PostgreSQL 14's interval_cmp): equal spans tie */
        __int128 x = imdb_iv_span(a->mon, a->day, (int64_t)a->i), y = imdb_iv_span(b->mon, b->day, (int64_t)b->i);
        return x < y ? -1 : x > y;
    }
    if (a->type == IMDB_T_FLOAT64 || b->type == IMDB_T_FLOAT64) {
        if (a->type == IMDB_T_INT64) return cmp_i_f(a->i, b->f);
        if (b->type == IMDB_T_INT64) return -cmp_i_f(b->i, a->f);
        double x = a->type == IMDB_T_FLOAT64 ? a->f : dec_f64(a->i, a->scale); /* as PostgreSQL compares them */
        double y = b->type == IMDB_T_FLOAT64 ? b->f : dec_f64(b->i, b->scale);
        return x < y ? -1 : x > y;
    }
    if (a->type == IMDB_T_DECIMAL || b->type == IMDB_T_DECIMAL)
        return cmp_dec(a->i, a->type == IMDB_T_DECIMAL ? a->scale : 0, b->i, b->type == IMDB_T_DECIMAL ? b->scale : 0);
    return a->i < b->i ? -1 : a->i > b->i; /* INT64, BOOL, TIMESTAMP */
}

/* format 2, slice 5: s (valid UTF-8) into CHAR(n)'s form, PostgreSQL's bpchar input (bpchar(), its typmod coercion):
 * the characters past n cut when every one is a blank, else 22001 (a cast cuts them whatever they are); *keep the bytes
 * kept, *pad the blanks that make n characters */
int imdb_char_fit(uint32_t n, const uint8_t *s, uint32_t len, bool cast, uint32_t *keep, uint32_t *pad, imdb_err *e)
{
    uint32_t chars = 0, i = 0;
    for (; i < len; i++)
        if ((s[i] & 0xC0) != 0x80) { /* a character's first byte */
            if (chars == n) break;   /* the (n+1)-th: the excess begins here */
            chars++;
        }
    if (i < len) {
        for (uint32_t j = i; j < len && !cast; j++)
            if (s[j] != ' ')
                return imdb_fail_c(e, IMDB_ERR_LIMIT, IMDB_COND_STRING_TRUNCATION, "value too long for type character(%u)", n);
        *keep = i;
        *pad = 0;
        return IMDB_OK;
    }
    *keep = len;
    *pad = n - chars;
    return IMDB_OK;
}

/* the same, then padded: *os the bytes themselves when nothing is added, else a copy in ar with the blanks after it */
int imdb_char_make(uint32_t n, const uint8_t *s, uint32_t len, bool cast, imdb_xarena *ar, const uint8_t **os, uint32_t *ol,
                   imdb_err *e)
{
    uint32_t keep, pad;
    if (imdb_char_fit(n, s, len, cast, &keep, &pad, e)) return e->code;
    if (!pad) {
        *os = s;
        *ol = keep;
        return IMDB_OK;
    }
    if ((uint64_t)keep + pad > IMDB_MAX_TEXT) /* TEXT's byte bound: CHAR(65535) of a 2-byte character */
        return imdb_fail(e, IMDB_ERR_LIMIT, "a CHAR(%u) value longer than %u bytes once padded", n, IMDB_MAX_TEXT);
    if (!ar) return imdb_fail(e, IMDB_ERR_STATE, "a CHAR(%u) value to pad with no statement memory", n);
    uint8_t *p = imdb_xarena_alloc(ar, (size_t)keep + pad, e);
    if (!p) return e->code;
    if (keep) memcpy(p, s, keep);
    memset(p + keep, ' ', pad);
    *os = p;
    *ol = keep + pad;
    return IMDB_OK;
}

int imdb_x_assign(const imdb_column *c, const imdb_xval *v, imdb_value *out, imdb_err *e)
{
    memset(out, 0, sizeof *out);
    out->type = c->type;
    out->scale = c->scale;
    if (c->type == IMDB_T_ENUM) out->eid = c->eid; /* F3g */
    if (v->type == IMDB_T_I2ARRAY) /* D42 #6: a catalog array (its NULL too) goes into no column: none has its type */
        return imdb_fail_c(e, IMDB_ERR_UNSUPPORTED, IMDB_COND_DATATYPE_MISMATCH, "column %s takes no %s: a later step (its "
                           "elements a[i] are integers)", c->name, imdb_type_name(v->type));
    if (v->null) {
        out->null = true;
        return imdb_value_check(c, out, e);
    }
    switch (c->type) {
    case IMDB_T_INT64:
        if (v->type != IMDB_T_INT64)
            return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DATATYPE_MISMATCH, "column %s expects an integer: a DECIMAL or FLOAT64 value is not converted", c->name);
        if (v->i < INT64_MIN || v->i > INT64_MAX) return overflow(e, IMDB_T_INT64);
        out->i = (int64_t)v->i;
        break;
    case IMDB_T_DECIMAL: {
        if (v->type != IMDB_T_INT64 && v->type != IMDB_T_DECIMAL)
            return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DATATYPE_MISMATCH, "column %s expects a DECIMAL: a FLOAT64 value is not converted", c->name);
        int s = v->type == IMDB_T_DECIMAL ? v->scale : 0;
        __int128 r = v->i;
        if (s < c->scale) {
            if (!rescale(r, s, c->scale, &r))
                return imdb_fail_c(e, IMDB_ERR_LIMIT, IMDB_COND_NUMERIC_RANGE, "column %s: value exceeds DECIMAL(%u,%u)", c->name, c->precision, c->scale);
        } else if (s > c->scale) { /* PostgreSQL's assignment: half away from zero */
            unsigned __int128 d = p10(s - c->scale), m = mag(r), q = m / d, rem = m % d;
            if (rem >= d - rem) q++;
            r = r < 0 ? -(__int128)q : (__int128)q;
        }
        /* F3e: the precision before the form is taken, so a narrow column's value is never cut to 64 bits */
        if (mag(r) >= p10(c->precision))
            return imdb_fail_c(e, IMDB_ERR_LIMIT, IMDB_COND_NUMERIC_RANGE, "column %s: value exceeds DECIMAL(%u,%u)", c->name, c->precision, c->scale);
        imdb_dec_set(out, r, imdb_dec_wide(c->precision));
        break;
    }
    case IMDB_T_ENUM: /* F3g: a value of its own type alone (a label is read at binding, values are not converted) */
        if (v->type != IMDB_T_ENUM || v->eid != c->eid)
            return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DATATYPE_MISMATCH, "column %s expects a value of its ENUM type", c->name);
        out->i = (int64_t)v->i;
        out->eid = c->eid;
        break;
    case IMDB_T_FLOAT64: {
        double d;
        if (!is_num(v->type))
            return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DATATYPE_MISMATCH, "column %s expects a number", c->name);
        if (to_f64(v, &d, e)) return e->code;
        out->i = imdb_f64_key(d); /* -0.0 becomes 0.0: one encoding per value */
        break;
    }
    case IMDB_T_CHAR: { /* format 2: a string fitted to n (excess blanks cut, else 22001); every write pads it after
                         * (imdb_char_pad_row: the row codec takes n characters alone), so its own check is TEXT's */
        size_t bad;
        if (v->type != IMDB_T_TEXT && v->type != IMDB_T_CHAR)
            return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DATATYPE_MISMATCH, "column %s expects a string", c->name);
        if (v->len > IMDB_MAX_TEXT || (v->len && !imdb_utf8_valid(v->s, v->len, &bad)))
            return imdb_fail(e, IMDB_ERR_INVALID, "column %s: not a string of TEXT's rules", c->name);
        uint32_t keep, pad;
        if (imdb_char_fit(c->vlen, v->s, v->len, false, &keep, &pad, e)) return e->code;
        out->s = v->s;
        out->len = keep;
        return IMDB_OK;
    }
    default:
        if (c->type == IMDB_T_TEXT && v->type == IMDB_T_CHAR) { /* format 2: bpchar to text drops the padding */
            out->s = v->s;
            out->len = imdb_char_strip(v->s, v->len);
            break;
        }
        if (v->type != c->type)
            return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DATATYPE_MISMATCH, "column %s expects a %s", c->name, imdb_type_name(c->type));
        if (imdb_type_bytes(c->type)) out->s = v->s, out->len = v->len;
        else if (c->type == IMDB_T_INTERVAL) imdb_x_to_iv(v, out); /* F3f */
        else out->i = (int64_t)v->i;
        break;
    }
    return imdb_value_check(c, out, e);
}

/* PostgreSQL's assignment cast between the two (its timestamptz_timestamp and timestamp_timestamptz, in the session's
 * TimeZone): a TIMESTAMPTZ's wall clock in the writing session's zone into a TIMESTAMP column, a TIMESTAMP read as that
 * zone's wall clock (imdb_tz_utc_of_local: a gap's time by the offset before it, an overlap's the later instant) into a
 * TIMESTAMPTZ column; CAST's one rule. The statement that writes converts, so the log holds the column's own value */
int imdb_x_assign_env(const imdb_column *c, const imdb_xval *v, imdb_xenv *env, imdb_value *out, imdb_err *e)
{
    if (!v->null && ((c->type == IMDB_T_TIMESTAMP && v->type == IMDB_T_TIMESTAMPTZ) ||
                     (c->type == IMDB_T_TIMESTAMPTZ && v->type == IMDB_T_TIMESTAMP))) {
        imdb_xval cv;
        if (imdb_x_cast(v, c, env, &cv, e)) return e->code;
        return imdb_x_assign(c, &cv, out, e);
    }
    return imdb_x_assign(c, v, out, e);
}

int imdb_x_parse_decimal(const char *s, size_t n, imdb_xval *out, imdb_err *e)
{
    memset(out, 0, sizeof *out);
    out->type = IMDB_T_DECIMAL;
    size_t i = 0, digits = 0;
    bool neg = false, point = false, any = false;
    if (i < n && (s[i] == '-' || s[i] == '+')) neg = s[i++] == '-';
    unsigned __int128 m = 0;
    for (; i < n; i++) {
        if (s[i] == '.' && !point) {
            point = true;
            continue;
        }
        if (s[i] < '0' || s[i] > '9') return imdb_fail(e, IMDB_ERR_INVALID, "invalid DECIMAL literal");
        any = true;
        if (point) out->scale++;
        if (m || s[i] != '0') digits++; /* significant digits: leading zeros are not */
        if (digits > IMDB_X_MAX_SCALE || out->scale > IMDB_X_MAX_SCALE)
            return imdb_fail(e, IMDB_ERR_LIMIT, "a DECIMAL literal of more than %u digits", IMDB_X_MAX_SCALE);
        m = m * 10 + (unsigned)(s[i] - '0');
    }
    if (!any) return imdb_fail(e, IMDB_ERR_INVALID, "invalid DECIMAL literal");
    out->i = neg ? -(__int128)m : (__int128)m;
    return IMDB_OK;
}

/* a BOOL that is TRUE, FALSE, or UNKNOWN (NULL) */
static void truth(imdb_xval *out, int t) /* 1, 0, -1 */
{
    memset(out, 0, sizeof *out);
    out->type = IMDB_T_BOOL;
    out->null = t < 0;
    out->i = t > 0;
}

static int tv(const imdb_xval *v) { return v->null ? -1 : v->i != 0; }

bool imdb_x_true(const imdb_xval *v) { return !v->null && v->type == IMDB_T_BOOL && v->i != 0; }

/* a cmp b, both computed and comparable (the binder's check): UNKNOWN when either is NULL */
static int cmp3(uint8_t op, const imdb_xval *a, const imdb_xval *b)
{
    if (a->null || b->null) return -1;
    int c = imdb_x_cmp(a, b);
    switch (op) {
    case CMP_EQ: return c == 0;
    case CMP_NE: return c != 0;
    case CMP_LT: return c < 0;
    case CMP_LE: return c <= 0;
    case CMP_GT: return c > 0;
    default: return c >= 0; /* CMP_GE */
    }
}

/* ---- P2 S1: the statement's arena for computed TEXT -------------------------------------------------------------- */

uint8_t *imdb_xarena_alloc(imdb_xarena *a, size_t n, imdb_err *e)
{
    imdb_xchunk *c = a->head;
    if (!n) n = 1;
    if (!c || c->cap - c->used < n) {
        size_t cap = n > 65536 ? n : 65536; /* n is a TEXT's bytes at most: computed results are held to IMDB_MAX_TEXT */
        c = imdb_alloc(sizeof *c + cap, e);
        if (!c) return NULL;
        c->cap = cap;
        c->next = a->head;
        a->head = c;
    }
    uint8_t *p = c->data + c->used;
    c->used += n;
    return p;
}

imdb_xmark imdb_xarena_mark(const imdb_xarena *a)
{
    imdb_xmark m = {a->head, a->head ? a->head->used : 0};
    return m;
}

void imdb_xarena_reset(imdb_xarena *a, imdb_xmark m)
{
    while (a->head && a->head != m.head) {
        imdb_xchunk *n = a->head->next;
        imdb_free(a->head);
        a->head = n;
    }
    if (a->head) a->head->used = m.used;
}

void imdb_xarena_free(imdb_xarena *a)
{
    imdb_xmark none = {NULL, 0};
    imdb_xarena_reset(a, none);
}

/* n bytes of computed TEXT from the statement's arena: refused past IMDB_MAX_TEXT, as a stored TEXT would be */
static uint8_t *x_text(imdb_xenv *env, size_t n, imdb_xval *out, imdb_err *e)
{
    if (n > IMDB_MAX_TEXT) {
        imdb_fail(e, IMDB_ERR_LIMIT, "a computed TEXT of more than %u bytes", IMDB_MAX_TEXT);
        return NULL;
    }
    if (!env || !env->arena) {
        imdb_fail(e, IMDB_ERR_STATE, "a computed TEXT where no statement memory is given");
        return NULL;
    }
    uint8_t *p = imdb_xarena_alloc(env->arena, n, e);
    if (p) {
        out->s = p;
        out->len = (uint32_t)n;
    }
    return p;
}

/* LOWER, UPPER (ASCII letters: every other byte, UTF-8's included, is kept), REPLACE, || */
static int fn_text(uint8_t fn, const imdb_xval *a, imdb_xenv *env, imdb_xval *out, imdb_err *e)
{
    if (fn == FN_LOWER || fn == FN_UPPER) {
        uint8_t *p = x_text(env, a[0].len, out, e);
        if (!p) return e->code;
        for (uint32_t i = 0; i < a[0].len; i++) {
            uint8_t c = a[0].s[i];
            p[i] = fn == FN_LOWER && c >= 'A' && c <= 'Z' ? (uint8_t)(c + 32) : fn == FN_UPPER && c >= 'a' && c <= 'z' ? (uint8_t)(c - 32) : c;
        }
        return IMDB_OK;
    }
    if (fn == FN_CONCAT) {
        uint8_t *p = x_text(env, (size_t)a[0].len + a[1].len, out, e);
        if (!p) return e->code;
        if (a[0].len) memcpy(p, a[0].s, a[0].len);
        if (a[1].len) memcpy(p + a[0].len, a[1].s, a[1].len);
        return IMDB_OK;
    }
    /* REPLACE(s, from, to): every occurrence, left to right, never overlapping; an empty from changes nothing */
    if (!a[1].len) {
        *out = a[0];
        return IMDB_OK;
    }
    size_t hits = 0;
    for (uint32_t i = 0; i + a[1].len <= a[0].len;) {
        const uint8_t *h = memmem(a[0].s + i, a[0].len - i, a[1].s, a[1].len);
        if (!h) break;
        hits++;
        i = (uint32_t)(h - a[0].s) + a[1].len;
    }
    size_t n = (size_t)a[0].len - hits * a[1].len + hits * a[2].len;
    uint8_t *p = x_text(env, n, out, e);
    if (!p) return e->code;
    size_t o = 0;
    for (uint32_t i = 0; i < a[0].len;) {
        const uint8_t *h = i + a[1].len <= a[0].len ? memmem(a[0].s + i, a[0].len - i, a[1].s, a[1].len) : NULL;
        uint32_t upto = h ? (uint32_t)(h - a[0].s) : a[0].len;
        memcpy(p + o, a[0].s + i, upto - i);
        o += upto - i;
        if (!h) break;
        if (a[2].len) memcpy(p + o, a[2].s, a[2].len);
        o += a[2].len;
        i = upto + a[1].len;
    }
    return IMDB_OK;
}

/* CAST(v AS TEXT): the CLI's own rendering of the value (imdb_format_value; a DECIMAL past 18 digits by its 128 bits) */
static int cast_to_text(const imdb_xval *v, imdb_xenv *env, imdb_xval *out, imdb_err *e)
{
    if (v->type == IMDB_T_CHAR) { /* format 2: bpchar to text drops the padding */
        *out = *v;
        out->type = IMDB_T_TEXT;
        out->len = imdb_char_strip(v->s, v->len);
        return IMDB_OK;
    }
    if (v->type == IMDB_T_TEXT) {
        *out = *v;
        return IMDB_OK;
    }
    imdb_buf b;
    imdb_buf_init(&b);
    if (v->type == IMDB_T_DECIMAL || v->type == IMDB_T_INT64) {
        imdb_format_i128(v->i, v->type == IMDB_T_DECIMAL ? v->scale : 0, &b);
    } else if (v->type == IMDB_T_TIMESTAMPTZ) { /* P2: in the session's zone, its offset written */
        imdb_format_timestamptz((int64_t)v->i, imdb_x_tz_off(env, env ? env->zone : NULL, (int64_t)v->i), &b);
    } else if (v->type == IMDB_T_UUID || v->type == IMDB_T_BYTEA) { /* F3d: the text forms */
        imdb_value iv = {.type = v->type, .s = v->s, .len = v->len};
        imdb_format_value(&iv, &b);
    } else if (v->type == IMDB_T_ENUM) { /* F3g: its label */
        const imdb_enumdef *d = env && env->edb ? imdb_enum_def(env->edb, v->eid) : NULL;
        if (!d || v->i < 0 || v->i >= d->n) {
            imdb_buf_free(&b);
            return imdb_fail(e, IMDB_ERR_STATE, "an ENUM value with no labels to read it by");
        }
        imdb_buf_put(&b, d->text + d->off[v->i], d->off[v->i + 1] - d->off[v->i]);
    } else if (v->type == IMDB_T_INTERVAL) { /* F3f: PostgreSQL's IntervalStyle postgres */
        imdb_format_interval(v->mon, v->day, (int64_t)v->i, &b);
    } else {
        imdb_value iv = {.type = v->type};
        iv.i = v->type == IMDB_T_FLOAT64 ? imdb_f64_key(v->f) : (int64_t)v->i;
        imdb_format_value(&iv, &b);
    }
    int rc = imdb_buf_check(&b, e);
    if (!rc) {
        uint8_t *p = x_text(env, b.len, out, e);
        if (!p) rc = e->code;
        else if (b.len) memcpy(p, b.p, b.len);
    }
    imdb_buf_free(&b);
    out->type = IMDB_T_TEXT;
    return rc;
}

/* ---- P2 S1: functions, CASE, CAST, IN, LIKE (design.md §5, Functions) ---------------------------------------- */

int imdb_x_unify(imdb_xty *t, imdb_xty t2, const char *what, imdb_err *e)
{
    if (!t2.type) return IMDB_OK; /* an untyped NULL: the others' type */
    if (!t->type) {
        *t = t2;
        return IMDB_OK;
    }
    if (t->type == t2.type && t2.type == IMDB_T_ENUM && t->eid != t2.eid) /* F3g: one ENUM type, or none */
        return imdb_fail(e, IMDB_ERR_INVALID, "%s two ENUM types: values are not converted", what);
    if (t->type == IMDB_T_I2ARRAY || t2.type == IMDB_T_I2ARRAY) /* D42 #6: no COALESCE, CASE or LAG over one (a later step) */
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "%s a catalog array (int2vector, smallint[]): read its elements (a[i])", what);
    if (t->type == t2.type) {
        if (t2.type == IMDB_T_DECIMAL && t2.scale > t->scale) t->scale = t2.scale;
        if (t2.type == IMDB_T_CHAR && t2.eid != t->eid) t->eid = 0; /* format 2: CHARs of other n: a CHAR of none */
        return IMDB_OK;
    }
    if ((t->type == IMDB_T_INT64 && t2.type == IMDB_T_DECIMAL) || (t->type == IMDB_T_DECIMAL && t2.type == IMDB_T_INT64)) {
        uint8_t a = t->type == IMDB_T_DECIMAL ? t->scale : 0, b = t2.type == IMDB_T_DECIMAL ? t2.scale : 0;
        t->type = IMDB_T_DECIMAL;
        t->scale = a > b ? a : b;
        return IMDB_OK;
    }
    return imdb_fail(e, IMDB_ERR_INVALID, "%s %s and %s: values are not converted", what, imdb_type_name(t->type),
                     imdb_type_name(t2.type));
}

int imdb_x_widen(imdb_xval *v, uint8_t rt, uint8_t rs, imdb_err *e)
{
    if (v->null || v->type == rt) {
        if (v->null || rt != IMDB_T_DECIMAL || v->scale == rs) {
            v->type = rt;
            v->scale = rs;
            return IMDB_OK;
        }
    }
    if (rt == IMDB_T_DECIMAL && (v->type == IMDB_T_INT64 || v->type == IMDB_T_DECIMAL)) {
        int s = v->type == IMDB_T_DECIMAL ? v->scale : 0;
        if (s > rs || !rescale(v->i, s, rs, &v->i)) return overflow(e, IMDB_T_DECIMAL);
        v->type = IMDB_T_DECIMAL;
        v->scale = rs;
        return IMDB_OK;
    }
    return imdb_fail(e, IMDB_ERR_STATE, "a value of another type than its CASE's or COALESCE's"); /* the binder unified */
}

static const char *fn_name(uint8_t fn)
{
    static const char *const n[] = {"?",     "ABS",    "SIGN",  "ROUND", "CEIL",     "FLOOR",    "MOD",    "LENGTH",
                                    "SUBSTR", "TRIM",  "LTRIM", "RTRIM", "POSITION", "COALESCE", "NULLIF",
                                    "LOWER",  "UPPER", "REPLACE", "||",     "DATE_TRUNC", "TIMEZONE", "NOW",
                                    "LOCALTIMESTAMP", "CURRENT_DATE", "LOCALTIME", /* F2a */
                                    "NEXTVAL", "CURRVAL", "SETVAL", "LASTVAL", /* F2a-2 */
                                    "GEN_RANDOM_UUID", "OCTET_LENGTH", /* F3d */
                                    "CURRENT_SCHEMA", "CURRENT_DATABASE", "VERSION", /* s89 (C) */
                                    "PG_GET_EXPR", /* N (s96) */
                                    "CURRENT_SCHEMAS", /* s100 (3) */
                                    "&", "PG_GET_INDEXDEF", /* D42 #6 (arrays A4, A5) */
                                    "SUBSCRIPT", /* (catalog arrays, stage 1) */
                                    "PG_TABLE_IS_VISIBLE", "PG_RELATION_IS_PUBLISHABLE", "FORMAT_TYPE", /* psql4 */
                                    "PG_GET_CONSTRAINTDEF", "::REGCLASS::TEXT", "::REGTYPE::TEXT", "COLLATE"};
    _Static_assert(sizeof n / sizeof *n == FN_COLLATE + 1, "a name for every function, in its place"); /* psql4 */
    return fn < sizeof n / sizeof *n ? n[fn] : "?";
}

static int fn_args(uint8_t fn, uint8_t nargs, unsigned lo, unsigned hi, imdb_err *e)
{
    if (nargs >= lo && nargs <= hi) return IMDB_OK;
    if (lo == hi) return imdb_fail(e, IMDB_ERR_INVALID, "%s takes %u argument%s", fn_name(fn), lo, lo == 1 ? "" : "s");
    return imdb_fail(e, IMDB_ERR_INVALID, "%s takes %u to %u arguments", fn_name(fn), lo, hi);
}

int imdb_x_fn_type(uint8_t fn, uint8_t nargs, const uint8_t *ta, const uint8_t *sa, const uint16_t *ea, const imdb_xval *const *kv,
                   uint8_t *rt, uint8_t *rs, uint16_t *re, imdb_err *e)
{
    *re = 0;
    *rt = 0;
    *rs = 0;
    uint8_t tc[3]; /* format 2: a CHAR argument is its text without the padding (bpchar to text) to every function but
                    * OCTET_LENGTH (the padding counted), COALESCE and NULLIF (the value itself); imdb_x_fn strips it alike */
    if (nargs <= 3 && fn != FN_OCTET_LENGTH && fn != FN_COALESCE && fn != FN_NULLIF) {
        for (unsigned i = 0; i < nargs; i++) tc[i] = ta[i] == IMDB_T_CHAR ? IMDB_T_TEXT : ta[i];
        ta = tc;
    }
    switch (fn) {
    case FN_NOW: /* F2a: the clock: now() and CURRENT_TIMESTAMP an instant, the rest the session zone's wall clock */
    case FN_LOCALTIMESTAMP:
    case FN_CURRENT_DATE:
    case FN_LOCALTIME:
        if (fn_args(fn, nargs, 0, 0, e)) return e->code;
        *rt = fn == FN_NOW ? IMDB_T_TIMESTAMPTZ : fn == FN_LOCALTIMESTAMP ? IMDB_T_TIMESTAMP : fn == FN_CURRENT_DATE ? IMDB_T_DATE : IMDB_T_TIME;
        return IMDB_OK;
    case FN_NEXTVAL: /* F2a-2: a sequence by its name; setval's value and its called flag */
    case FN_CURRVAL:
        if (fn_args(fn, nargs, 1, 1, e)) return e->code;
        if (ta[0] != IMDB_T_TEXT && ta[0]) return imdb_fail(e, IMDB_ERR_INVALID, "%s takes a sequence's name", fn_name(fn));
        *rt = IMDB_T_INT64;
        return IMDB_OK;
    case FN_SETVAL:
        if (fn_args(fn, nargs, 2, 3, e)) return e->code;
        if ((ta[0] != IMDB_T_TEXT && ta[0]) || (ta[1] != IMDB_T_INT64 && ta[1]) || (nargs == 3 && ta[2] != IMDB_T_BOOL && ta[2]))
            return imdb_fail(e, IMDB_ERR_INVALID, "setval takes a sequence's name, a BIGINT and a BOOL");
        *rt = IMDB_T_INT64;
        return IMDB_OK;
    case FN_LASTVAL:
        if (fn_args(fn, nargs, 0, 0, e)) return e->code;
        *rt = IMDB_T_INT64;
        return IMDB_OK;
    case FN_GEN_RANDOM_UUID: /* F3d */
        if (fn_args(fn, nargs, 0, 0, e)) return e->code;
        *rt = IMDB_T_UUID;
        return IMDB_OK;
    case FN_CURRENT_SCHEMA: /* s89 (C): PostgreSQL's, a constant: the one schema, the one database, its version */
    case FN_CURRENT_DATABASE:
    case FN_VERSION:
        if (fn_args(fn, nargs, 0, 0, e)) return e->code;
        *rt = IMDB_T_TEXT;
        return IMDB_OK;
    case FN_CURRENT_SCHEMAS: /* s100 (3): an element of current_schemas' list (its index the node's), TEXT or NULL */
        if (fn_args(fn, nargs, 0, 0, e)) return e->code;
        *rt = IMDB_T_TEXT;
        return IMDB_OK;
    case FN_PG_GET_EXPR: /* N (s96): pg_attrdef's adbin (its text here) and the relation's OID; PostgreSQL's pretty flag taken */
        if (fn_args(fn, nargs, 2, 3, e)) return e->code;
        if ((ta[0] && ta[0] != IMDB_T_TEXT) || (ta[1] && ta[1] != IMDB_T_INT64) || (nargs == 3 && ta[2] && ta[2] != IMDB_T_BOOL))
            /* (an untyped NULL, 0, taken anywhere: strict, its answer NULL) */
            return imdb_fail(e, IMDB_ERR_INVALID, "PG_GET_EXPR takes a TEXT, an INT64 (an OID) and a BOOL");
        *rt = IMDB_T_TEXT;
        return IMDB_OK;
    case FN_PG_GET_INDEXDEF: /* D42 #6 (arrays A5): (oid) or (oid, column, pretty), PostgreSQL's two forms; its (oid, column)
                              * none (42883) */
        if (fn_args(fn, nargs, 1, 3, e)) return e->code;
        if (nargs == 2)
            return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_FUNCTION, "function pg_get_indexdef of 2 arguments "
                               "does not exist (oid, or oid, column, pretty)");
        if ((ta[0] && ta[0] != IMDB_T_INT64) || (nargs == 3 && ((ta[1] && ta[1] != IMDB_T_INT64) || (ta[2] && ta[2] != IMDB_T_BOOL))))
            return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_FUNCTION, "function pg_get_indexdef takes an INT64 (an "
                               "index's OID), or that, an INT64 (a column's place) and a BOOL (pretty)");
        *rt = IMDB_T_TEXT;
        return IMDB_OK;
    case FN_SUBSCRIPT: /* D42 #6 (catalog arrays, stage 1): a catalog array's element, an INT64 (PostgreSQL's int2); the index
                        * an integer (PostgreSQL's 42804 for any other: a DECIMAL or a FLOAT64, which PostgreSQL rounds, too,
                        * as imagedb converts no value) */
        if (fn_args(fn, nargs, 2, 2, e)) return e->code;
        if (ta[0] != IMDB_T_I2ARRAY)
            return imdb_fail_c(e, IMDB_ERR_UNSUPPORTED, IMDB_COND_DATATYPE_MISMATCH, "cannot subscript type %s: imagedb has no "
                               "arrays (a catalog array's element alone: pg_index.indkey, indoption; pg_constraint.conkey, "
                               "confkey)", ta[0] ? imdb_type_name(ta[0]) : "unknown");
        if (ta[1] != IMDB_T_INT64)
            return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_DATATYPE_MISMATCH, "array subscript must have type integer, not %s",
                               ta[1] ? imdb_type_name(ta[1]) : "unknown");
        *rt = IMDB_T_INT64;
        return IMDB_OK;
    case FN_PG_TABLE_IS_VISIBLE: /* psql4: (oid) a BOOL, NULL where the OID names no relation (PostgreSQL's) */
    case FN_PG_RELATION_IS_PUBLISHABLE:
        if (fn_args(fn, nargs, 1, 1, e)) return e->code;
        if (ta[0] && ta[0] != IMDB_T_INT64)
            return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_FUNCTION, "function %s(%s) does not exist (it takes an "
                               "OID: an INT64, or a string literal of its digits)",
                               fn == FN_PG_TABLE_IS_VISIBLE ? "pg_table_is_visible" : "pg_relation_is_publishable",
                               imdb_type_name(ta[0]));
        *rt = IMDB_T_BOOL;
        return IMDB_OK;
    case FN_FORMAT_TYPE: /* psql4: (type's OID, typmod) a TEXT */
        if (fn_args(fn, nargs, 2, 2, e)) return e->code;
        if ((ta[0] && ta[0] != IMDB_T_INT64) || (ta[1] && ta[1] != IMDB_T_INT64))
            return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_FUNCTION, "function format_type takes an INT64 (a "
                               "type's OID) and an INT64 (its typmod)");
        *rt = IMDB_T_TEXT;
        return IMDB_OK;
    case FN_PG_GET_CONSTRAINTDEF: /* psql4: (oid [, pretty]) a TEXT */
        if (fn_args(fn, nargs, 1, 2, e)) return e->code;
        if ((ta[0] && ta[0] != IMDB_T_INT64) || (nargs == 2 && ta[1] && ta[1] != IMDB_T_BOOL))
            return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_FUNCTION, "function pg_get_constraintdef takes an INT64 "
                               "(a constraint's OID) and a BOOL (pretty)");
        *rt = IMDB_T_TEXT;
        return IMDB_OK;
    case FN_REGCLASS_TEXT: /* psql4: x::regclass::text, x::regtype::text of an OID */
    case FN_REGTYPE_TEXT:
        if (fn_args(fn, nargs, 1, 1, e)) return e->code;
        if (ta[0] && ta[0] != IMDB_T_INT64)
            return imdb_fail(e, IMDB_ERR_INVALID, "cannot cast type %s to %s: an OID (an INT64) is", imdb_type_name(ta[0]),
                             fn == FN_REGCLASS_TEXT ? "regclass" : "regtype");
        *rt = IMDB_T_TEXT;
        return IMDB_OK;
    case FN_COLLATE: /* psql4: a TEXT's own value (imagedb's one collation, C's); a CHAR's its text (ta: stripped, as every
                      * function but three takes one: bpchar to text, a difference from PostgreSQL's bpchar kept) */
        if (fn_args(fn, nargs, 1, 1, e)) return e->code;
        if (ta[0] && ta[0] != IMDB_T_TEXT)
            return imdb_fail(e, IMDB_ERR_INVALID, "collations are not supported by type %s", imdb_type_name(ta[0]));
        *rt = IMDB_T_TEXT;
        return IMDB_OK;
    case FN_BITAND: /* D42 #6 (arrays A4): PostgreSQL's integer & integer; every other pair none (its 42883), a value never
                     * converted to an integer */
        if (fn_args(fn, nargs, 2, 2, e)) return e->code;
        if ((ta[0] && ta[0] != IMDB_T_INT64) || (ta[1] && ta[1] != IMDB_T_INT64))
            return imdb_fail_c(e, IMDB_ERR_NOTFOUND, IMDB_COND_UNDEFINED_FUNCTION, "operator does not exist: %s & %s (& takes "
                               "integers)", ta[0] ? imdb_type_name(ta[0]) : "unknown", ta[1] ? imdb_type_name(ta[1]) : "unknown");
        *rt = IMDB_T_INT64;
        return IMDB_OK;
    case FN_OCTET_LENGTH: /* F3d: bytes, of a TEXT or a BYTEA */
        if (fn_args(fn, nargs, 1, 1, e)) return e->code;
        if (ta[0] != IMDB_T_TEXT && ta[0] != IMDB_T_BYTEA && ta[0] != IMDB_T_CHAR) /* format 2: a CHAR's padding counted */
            return imdb_fail(e, IMDB_ERR_INVALID, "OCTET_LENGTH takes a TEXT or a BYTEA");
        *rt = IMDB_T_INT64;
        return IMDB_OK;
    case FN_ABS:
    case FN_SIGN:
    case FN_CEIL:
    case FN_FLOOR:
        if (fn_args(fn, nargs, 1, 1, e)) return e->code;
        if (!is_num(ta[0])) return imdb_fail(e, IMDB_ERR_INVALID, "%s takes a number", fn_name(fn));
        *rt = fn == FN_SIGN ? IMDB_T_INT64 : ta[0];
        *rs = fn == FN_ABS && ta[0] == IMDB_T_DECIMAL ? sa[0] : 0; /* CEIL and FLOOR: a DECIMAL at scale 0 */
        return IMDB_OK;
    case FN_ROUND: {
        if (fn_args(fn, nargs, 1, 2, e)) return e->code;
        if (!is_num(ta[0])) return imdb_fail(e, IMDB_ERR_INVALID, "ROUND takes a number");
        __int128 d = 0;
        if (nargs == 2) { /* the places fix the result's scale: a constant, known when the statement is bound */
            if (ta[1] != IMDB_T_INT64 || !kv[1] || kv[1]->null)
                return imdb_fail(e, IMDB_ERR_INVALID, "ROUND's places are an integer constant");
            d = kv[1]->i;
            if (d < 0 || d > IMDB_X_MAX_SCALE)
                return imdb_fail(e, IMDB_ERR_INVALID, "ROUND's places are 0 to %u", IMDB_X_MAX_SCALE);
        }
        if (ta[0] == IMDB_T_FLOAT64 && d)
            return imdb_fail(e, IMDB_ERR_INVALID, "ROUND of a FLOAT64 rounds to an integer: CAST it to a DECIMAL to keep places");
        *rt = ta[0];
        *rs = ta[0] == IMDB_T_DECIMAL ? (uint8_t)(sa[0] < d ? sa[0] : d) : 0;
        return IMDB_OK;
    }
    case FN_MOD:
        if (fn_args(fn, nargs, 2, 2, e)) return e->code;
        return imdb_x_type(EX_MOD, ta[0], sa[0], ta[1], sa[1], rt, rs, e);
    case FN_TRIM: /* D42 #6: and PostgreSQL's (x, chars): btrim, ltrim, rtrim of a set of characters (TRIM(... FROM ...)) */
    case FN_LTRIM:
    case FN_RTRIM:
        if (fn_args(fn, nargs, 1, 2, e)) return e->code;
        if (ta[0] != IMDB_T_TEXT) return imdb_fail(e, IMDB_ERR_INVALID, "%s takes a TEXT value", fn_name(fn)); /* (as before) */
        if (nargs == 2 && ta[1] != IMDB_T_TEXT)
            return imdb_fail(e, IMDB_ERR_INVALID, "%s takes its characters as a TEXT value", fn_name(fn));
        *rt = IMDB_T_TEXT;
        return IMDB_OK;
    case FN_LOWER:
    case FN_UPPER:
    case FN_LENGTH:
        if (fn_args(fn, nargs, 1, 1, e)) return e->code;
        if (fn == FN_LENGTH && ta[0] == IMDB_T_BYTEA) { /* F3d: a BYTEA's bytes, PostgreSQL's */
            *rt = IMDB_T_INT64;
            return IMDB_OK;
        }
        if (ta[0] != IMDB_T_TEXT) return imdb_fail(e, IMDB_ERR_INVALID, "%s takes a TEXT value", fn_name(fn));
        *rt = fn == FN_LENGTH ? IMDB_T_INT64 : IMDB_T_TEXT;
        return IMDB_OK;
    case FN_REPLACE:
    case FN_CONCAT: /* || : TEXT alone, as values are not converted (CAST(x AS TEXT) first) */
        if (fn_args(fn, nargs, fn == FN_REPLACE ? 3 : 2, fn == FN_REPLACE ? 3 : 2, e)) return e->code;
        if (fn == FN_CONCAT && ta[0] == IMDB_T_BYTEA && ta[1] == IMDB_T_BYTEA) { /* F3d: BYTEA || BYTEA */
            *rt = IMDB_T_BYTEA;
            return IMDB_OK;
        }
        for (unsigned i = 0; i < nargs; i++)
            if (ta[i] == IMDB_T_ENUM) /* F3g: PostgreSQL's anynonarray || text, not taken: values are not converted */
                return imdb_fail(e, IMDB_ERR_INVALID, "%s of an ENUM: CAST it to TEXT first", fn_name(fn));
            else if (ta[i] != IMDB_T_TEXT) return imdb_fail(e, IMDB_ERR_INVALID, "%s takes TEXT values", fn_name(fn));
        *rt = IMDB_T_TEXT;
        return IMDB_OK;
    case FN_SUBSTR:
        if (fn_args(fn, nargs, 2, 3, e)) return e->code;
        if (ta[0] != IMDB_T_TEXT || ta[1] != IMDB_T_INT64 || (nargs == 3 && ta[2] != IMDB_T_INT64))
            return imdb_fail(e, IMDB_ERR_INVALID, "SUBSTR takes a TEXT value, a start and a length (integers)");
        *rt = IMDB_T_TEXT;
        return IMDB_OK;
    case FN_POSITION:
        if (fn_args(fn, nargs, 2, 2, e)) return e->code;
        if (ta[0] != IMDB_T_TEXT || ta[1] != IMDB_T_TEXT) return imdb_fail(e, IMDB_ERR_INVALID, "POSITION takes TEXT values");
        *rt = IMDB_T_INT64;
        return IMDB_OK;
    case FN_DATE_TRUNC: { /* P2: date_trunc(unit, x [, zone]): x's type */
        if (fn_args(fn, nargs, 2, 3, e)) return e->code;
        uint8_t u;
        if (ta[0] != IMDB_T_TEXT || !kv[0] || kv[0]->null)
            return imdb_fail(e, IMDB_ERR_INVALID, "date_trunc's unit is a string constant ('day', 'hour', ...)");
        if (imdb_x_trunc_unit(kv[0]->s, kv[0]->len, &u, e)) return e->code;
        if (ta[1] != IMDB_T_TIMESTAMP && ta[1] != IMDB_T_TIMESTAMPTZ)
            return imdb_fail(e, IMDB_ERR_INVALID, ta[1] == IMDB_T_DATE ? "date_trunc of a DATE: CAST it to TIMESTAMP first (PostgreSQL "
                                                                         "would make it a TIMESTAMPTZ in the session's zone)"
                                                                       : "date_trunc takes a TIMESTAMP or a TIMESTAMPTZ");
        if (nargs == 3 && (ta[1] != IMDB_T_TIMESTAMPTZ || ta[2] != IMDB_T_TEXT))
            return imdb_fail(e, IMDB_ERR_INVALID, "date_trunc's third argument is a TIMESTAMPTZ's zone: date_trunc(unit, x, zone)");
        *rt = ta[1];
        return IMDB_OK;
    }
    case FN_TIMEZONE: /* P2: x AT TIME ZONE z: a TIMESTAMPTZ's wall clock in z (a TIMESTAMP), a TIMESTAMP's instant in z */
        if (fn_args(fn, nargs, 2, 2, e)) return e->code;
        if (ta[0] != IMDB_T_TEXT) return imdb_fail(e, IMDB_ERR_INVALID, "AT TIME ZONE takes a zone's name (TEXT)");
        if (ta[1] != IMDB_T_TIMESTAMP && ta[1] != IMDB_T_TIMESTAMPTZ)
            return imdb_fail(e, IMDB_ERR_INVALID, "AT TIME ZONE converts a TIMESTAMP or a TIMESTAMPTZ (a string: write "
                                                  "TIMESTAMP '...' or TIMESTAMPTZ '...')");
        *rt = ta[1] == IMDB_T_TIMESTAMP ? IMDB_T_TIMESTAMPTZ : IMDB_T_TIMESTAMP;
        return IMDB_OK;
    case FN_COALESCE:
        if (fn_args(fn, nargs, 1, 255, e)) return e->code;
        imdb_xty u = imdb_xty_of(0, 0, 0);
        for (unsigned i = 0; i < nargs; i++)
            if (imdb_x_unify(&u, imdb_xty_of(ta[i], sa[i], ea[i]), "COALESCE of", e)) return e->code;
        *rt = u.type;
        *rs = u.scale;
        *re = u.eid;
        if (!*rt) return imdb_fail(e, IMDB_ERR_INVALID, "COALESCE of NULL alone has no type");
        return IMDB_OK;
    case FN_NULLIF:
        if (fn_args(fn, nargs, 2, 2, e)) return e->code;
        if (!ta[0]) return imdb_fail(e, IMDB_ERR_INVALID, "NULLIF of NULL has no type");
        if (ta[1] && !imdb_x_comparable(imdb_xty_of(ta[0], sa[0], ea[0]), imdb_xty_of(ta[1], sa[1], ea[1])))
            return imdb_fail(e, IMDB_ERR_INVALID, "NULLIF of %s and %s: values are not converted", imdb_type_name(ta[0]),
                             imdb_type_name(ta[1]));
        *rt = ta[0];
        *rs = sa[0];
        *re = ea[0];
        return IMDB_OK;
    default: return imdb_fail(e, IMDB_ERR_STATE, "an unknown function");
    }
}

/* FLOAT64 to an integral value without libm: exact under 2^52, and integral already past it */
static double f64_trunc(double f) { return f > -4503599627370496.0 && f < 4503599627370496.0 ? (double)(int64_t)f : f; }
static double f64_floor(double f)
{
    double t = f64_trunc(f);
    return t > f ? t - 1.0 : t;
}
static double f64_ceil(double f)
{
    double t = f64_trunc(f);
    return t < f ? t + 1.0 : t;
}
static double f64_round(double f) /* half away from zero: f - t is exact here */
{
    double t = f64_trunc(f), d = f - t;
    return d >= 0.5 ? t + 1.0 : d <= -0.5 ? t - 1.0 : t;
}

/* UTF-8 (valid: TEXT always is): the next character's start after i, its code point in *cp */
static uint32_t u8_next(const uint8_t *s, uint32_t n, uint32_t i, uint32_t *cp)
{
    uint8_t c = s[i];
    uint32_t k = c < 0x80 ? 1 : c < 0xE0 ? 2 : c < 0xF0 ? 3 : 4, v = k == 1 ? c : k == 2 ? c & 0x1Fu : k == 3 ? c & 0x0Fu : c & 0x07u;
    if (k > n - i) k = n - i; /* never for valid UTF-8 */
    for (uint32_t j = 1; j < k; j++) v = v << 6 | (s[i + j] & 0x3Fu);
    *cp = v;
    return i + k;
}

static uint32_t u8_chars(const uint8_t *s, uint32_t n) /* the characters in n bytes: every byte but a continuation */
{
    uint32_t c = 0;
    for (uint32_t i = 0; i < n; i++) c += (s[i] & 0xC0) != 0x80;
    return c;
}

static uint32_t u8_byte(const uint8_t *s, uint32_t n, uint64_t ch) /* the byte where character ch (0-based) starts */
{
    uint32_t i = 0, cp;
    while (ch-- && i < n) i = u8_next(s, n, i, &cp);
    return i;
}

int imdb_x_clock(imdb_xenv *env, uint8_t kind, uint8_t type, int64_t *out, imdb_err *e)
{
    if (!env || !env->has_now) return imdb_fail(e, IMDB_ERR_STATE, "a clock value outside a statement's run");
    if (!imdb_defk_fits(kind, type)) return imdb_fail(e, IMDB_ERR_INVALID, "that clock value is not of the column's type");
    int64_t u = (int64_t)env->now_us;
    if (type == IMDB_T_TIMESTAMPTZ) {
        *out = u;
        return IMDB_OK;
    }
    int64_t l = u + (int64_t)imdb_x_tz_off(env, env->zone, u) * 1000000; /* the session zone's wall clock */
    int64_t day = l / IMDB_DAY_US - (l % IMDB_DAY_US < 0), tod = l - day * IMDB_DAY_US;
    *out = type == IMDB_T_TIMESTAMP ? l : type == IMDB_T_DATE ? day : tod;
    return IMDB_OK;
}

/* D42 #6: is the character s[0..k) one of set's (both valid UTF-8, k its encoding's length): an ASCII one by its bit, any
 * other by its bytes in set's (a whole encoding found in valid UTF-8 begins at a lead byte and is that character) */
static bool trim_in(const uint64_t bm[2], const imdb_xval *set, const uint8_t *s, uint32_t k)
{
    if (k == 1 && s[0] < 0x80) return (bm[s[0] >> 6] >> (s[0] & 63)) & 1;
    return set->len >= k && memmem(set->s, set->len, s, k) != NULL;
}

/* D42 #6 (pgjdbc's trim(both '"' from ...)): PostgreSQL's btrim (TRIM), ltrim and rtrim of x by a set of characters: the
 * longest run of the set's characters off the start (TRIM, LTRIM) and the end (TRIM, RTRIM), by characters, not bytes; an
 * empty set takes nothing. out points into x */
static int trim_set(uint8_t fn, const imdb_xval *x, const imdb_xval *set, imdb_xval *out)
{
    uint64_t bm[2] = {0, 0};
    for (uint32_t i = 0; i < set->len; i++)
        if (set->s[i] < 0x80) bm[set->s[i] >> 6] |= 1ull << (set->s[i] & 63);
    uint32_t b0 = 0, b1 = x->len;
    if (fn != FN_RTRIM)
        while (b0 < b1) {
            uint8_t c = x->s[b0];
            uint32_t k = c < 0x80 ? 1 : c < 0xE0 ? 2 : c < 0xF0 ? 3 : 4;
            if (k > b1 - b0) k = b1 - b0; /* never for valid UTF-8 */
            if (!trim_in(bm, set, x->s + b0, k)) break;
            b0 += k;
        }
    if (fn != FN_LTRIM)
        while (b1 > b0) {
            uint32_t j = b1 - 1;
            while (j > b0 && (x->s[j] & 0xC0) == 0x80) j--; /* the last character's lead byte */
            if (!trim_in(bm, set, x->s + j, b1 - j)) break;
            b1 = j;
        }
    out->s = x->s + b0;
    out->len = b1 - b0;
    return IMDB_OK;
}

static int fn_eval(uint8_t fn, const imdb_xval *a, uint8_t nargs, uint8_t rt, uint8_t rs, imdb_xenv *env, imdb_xval *out,
              imdb_err *e)
{
    memset(out, 0, sizeof *out);
    out->type = rt;
    out->scale = rs;
    for (unsigned i = 0; i < nargs; i++) /* each of these is NULL on a NULL argument (COALESCE and NULLIF: the caller's) */
        if (a[i].null) {
            out->null = true;
            return IMDB_OK;
        }
    switch (fn) {
    case FN_NEXTVAL: /* F2a-2: the executor's (the session's currval and lastval, the db's sequences) */
    case FN_CURRVAL:
    case FN_SETVAL:
    case FN_LASTVAL:
        if (!env || !env->seqfn) return imdb_fail(e, IMDB_ERR_STATE, "%s outside a statement's run", fn_name(fn));
        return env->seqfn(env->ctx, fn, a, nargs, out, e);
    case FN_PG_GET_EXPR: /* N (s96): pg_attrdef's adbin is the expression's text already (PostgreSQL's a node tree it deparses) */
        *out = a[0];
        out->type = rt;
        return IMDB_OK;
    case FN_PG_GET_INDEXDEF: /* D42 #6 (arrays A5): the executor's (the catalog at the statement's read point) */
    case FN_PG_TABLE_IS_VISIBLE: /* psql4 */
    case FN_PG_RELATION_IS_PUBLISHABLE:
    case FN_FORMAT_TYPE:
    case FN_PG_GET_CONSTRAINTDEF:
    case FN_REGCLASS_TEXT:
    case FN_REGTYPE_TEXT:
        if (!env || !env->catfn) return imdb_fail(e, IMDB_ERR_STATE, "%s outside a statement's run", fn_name(fn));
        return env->catfn(env->ctx, fn, a, nargs, out, e);
    case FN_COLLATE: /* psql4: the value itself */
        *out = a[0];
        out->type = rt;
        return IMDB_OK;
    case FN_BITAND: /* D42 #6 (arrays A4): two's complement AND of two int64s (an argument may be a SUM's wider INT64: past
                     * int64, the overflow arithmetic gives) */
        if (a[0].i < INT64_MIN || a[0].i > INT64_MAX || a[1].i < INT64_MIN || a[1].i > INT64_MAX) return overflow(e, IMDB_T_INT64);
        out->i = (int64_t)a[0].i & (int64_t)a[1].i;
        return IMDB_OK;
    case FN_SUBSCRIPT: { /* D42 #6 (catalog arrays, stage 1): PostgreSQL's: the index an int4 (past one 22003), outside
                          * [lower bound, upper bound] NULL (pgjdbc's con.conkey[pos.n] past a key's end); the lower bound the
                          * value's scale (int2vector 0, smallint[] 1), its elements little-endian int16s */
        if (a[1].i < INT32_MIN || a[1].i > INT32_MAX)
            return imdb_fail_c(e, IMDB_ERR_LIMIT, IMDB_COND_NUMERIC_RANGE, "integer out of range (an array subscript)");
        if (a[0].type != IMDB_T_I2ARRAY || (a[0].len & 1)) return imdb_fail(e, IMDB_ERR_STATE, "a subscript of no catalog array");
        int64_t at = (int64_t)a[1].i - a[0].scale, n = a[0].len / 2;
        if (at < 0 || at >= n) {
            out->null = true;
            return IMDB_OK;
        }
        out->i = (int16_t)(uint16_t)(a[0].s[2 * at] | (unsigned)a[0].s[2 * at + 1] << 8);
        return IMDB_OK;
    }
    /* s89 (C): public (the one schema: E4's catalog views), imagedb (the one database), the front end's server_version */
    case FN_CURRENT_SCHEMA:
    case FN_CURRENT_DATABASE:
    case FN_VERSION: {
        const char *c = fn == FN_CURRENT_SCHEMA ? "public" : fn == FN_CURRENT_DATABASE ? "imagedb" : "PostgreSQL 14.0 (imagedb)";
        size_t cl = strlen(c);
        uint8_t *p = x_text(env, (uint32_t)cl, out, e);
        if (!p) return e->code;
        memcpy(p, c, cl);
        return IMDB_OK;
    }
    case FN_GEN_RANDOM_UUID: { /* F3d: 16 bytes from the engine's random source, RFC 9562's version 4 */
        uint8_t *p = x_text(env, IMDB_UUID_LEN, out, e);
        if (!p || imdb_uuid_v4(p, e)) return e->code;
        return IMDB_OK;
    }
    case FN_NOW: /* F2a: the transaction's start (an autocommit statement's), PostgreSQL's now(); never read in a probe */
    case FN_LOCALTIMESTAMP:
    case FN_CURRENT_DATE:
    case FN_LOCALTIME: {
        uint8_t k = fn == FN_NOW ? IMDB_DEFK_CURRENT_TIMESTAMP : fn == FN_LOCALTIMESTAMP ? IMDB_DEFK_LOCALTIMESTAMP
                  : fn == FN_CURRENT_DATE ? IMDB_DEFK_CURRENT_DATE : IMDB_DEFK_LOCALTIME;
        int64_t cv = 0;
        if (imdb_x_clock(env, k, out->type, &cv, e)) return e->code;
        out->i = cv;
        return IMDB_OK;
    }
    case FN_ABS:
        if (a[0].type == IMDB_T_FLOAT64) {
            out->f = a[0].f < 0 ? -a[0].f : a[0].f + 0.0; /* -0.0 becomes 0.0 */
            return IMDB_OK;
        }
        out->i = a[0].i < 0 ? -a[0].i : a[0].i;
        return a[0].type == IMDB_T_INT64 && out->i > INT64_MAX ? overflow(e, IMDB_T_INT64) : IMDB_OK;
    case FN_SIGN:
        out->i = a[0].type == IMDB_T_FLOAT64 ? (a[0].f > 0) - (a[0].f < 0) : (a[0].i > 0) - (a[0].i < 0);
        return IMDB_OK;
    case FN_ROUND:
        if (a[0].type == IMDB_T_FLOAT64) out->f = f64_round(a[0].f) + 0.0;
        else if (a[0].type == IMDB_T_INT64 || rs >= a[0].scale) out->i = a[0].i;
        else { /* a DECIMAL to fewer places, half away from zero (as PostgreSQL, MySQL and SQL Server round DECIMAL) */
            unsigned __int128 d = p10(a[0].scale - rs), m = mag(a[0].i), q = m / d, rem = m % d;
            if (rem >= d - rem) q++;
            out->i = a[0].i < 0 ? -(__int128)q : (__int128)q;
        }
        return IMDB_OK;
    case FN_CEIL:
    case FN_FLOOR:
        if (a[0].type == IMDB_T_FLOAT64) out->f = (fn == FN_CEIL ? f64_ceil(a[0].f) : f64_floor(a[0].f)) + 0.0;
        else if (a[0].type == IMDB_T_INT64 || !a[0].scale) out->i = a[0].i;
        else {
            __int128 d = (__int128)p10(a[0].scale), q = a[0].i / d, r = a[0].i % d; /* C truncates toward zero */
            out->i = fn == FN_FLOOR ? q - (r < 0) : q + (r > 0);
        }
        return IMDB_OK;
    case FN_MOD: return imdb_x_arith(EX_MOD, &a[0], &a[1], rt, rs, out, e);
    case FN_LOWER:
    case FN_UPPER:
    case FN_REPLACE:
    case FN_CONCAT: return fn_text(fn, a, env, out, e);
    case FN_LENGTH: out->i = a[0].type == IMDB_T_BYTEA ? a[0].len : u8_chars(a[0].s, a[0].len); return IMDB_OK; /* F3d: bytes */
    case FN_OCTET_LENGTH: out->i = a[0].len; return IMDB_OK;
    case FN_SUBSTR: { /* characters [start, start + length), clipped to the text (PostgreSQL's: a start below 1 is
                       * outside it, so it shortens what is left) */
        __int128 st = a[1].i, en = nargs == 3 ? a[1].i + a[2].i : (__int128)UINT32_MAX + 1;
        if (nargs == 3 && a[2].i < 0) return imdb_fail(e, IMDB_ERR_INVALID, "SUBSTR's length is negative");
        __int128 n = u8_chars(a[0].s, a[0].len);
        if (st < 1) st = 1;
        if (en > n + 1) en = n + 1;
        out->s = a[0].s;
        if (en <= st) return IMDB_OK; /* the empty text */
        uint32_t b0 = u8_byte(a[0].s, a[0].len, (uint64_t)(st - 1)), b1 = u8_byte(a[0].s, a[0].len, (uint64_t)(en - 1));
        out->s = a[0].s + b0;
        out->len = b1 - b0;
        return IMDB_OK;
    }
    case FN_TRIM:
    case FN_LTRIM:
    case FN_RTRIM: { /* spaces only (U+0020), as every engine's one-argument form */
        uint32_t b0 = 0, b1 = a[0].len;
        if (nargs == 2) return trim_set(fn, &a[0], &a[1], out); /* D42 #6: PostgreSQL's btrim, ltrim, rtrim (x, chars) */
        if (fn != FN_RTRIM)
            while (b0 < b1 && a[0].s[b0] == ' ') b0++;
        if (fn != FN_LTRIM)
            while (b1 > b0 && a[0].s[b1 - 1] == ' ') b1--;
        out->s = a[0].s + b0;
        out->len = b1 - b0;
        return IMDB_OK;
    }
    case FN_POSITION: { /* the needle's first character's place in the haystack (1-based), 0 when absent; an empty
                         * needle is at 1. A byte match is a character match: UTF-8 synchronises */
        if (!a[0].len) {
            out->i = 1;
            return IMDB_OK;
        }
        const uint8_t *hit = a[1].len ? memmem(a[1].s, a[1].len, a[0].s, a[0].len) : NULL;
        out->i = hit ? (__int128)u8_chars(a[1].s, (uint32_t)(hit - a[1].s)) + 1 : 0;
        return IMDB_OK;
    }
    default: return imdb_fail(e, IMDB_ERR_STATE, "an unknown function");
    }
}

/* an INT64 result within int64, as arithmetic's is: an argument may be a SUM's wider INT64 (checked under 10^38), which
 * ROUND, CEIL and FLOOR would otherwise pass on unchanged (found by fuzz_expr) */
int imdb_x_fn(uint8_t fn, const imdb_xval *a, uint8_t nargs, uint8_t rt, uint8_t rs, imdb_xenv *env, imdb_xval *out,
              imdb_err *e)
{
    imdb_xval sv[3]; /* format 2: a CHAR argument stripped, as imdb_x_fn_type typed it */
    if (nargs <= 3 && fn != FN_OCTET_LENGTH && fn != FN_COALESCE && fn != FN_NULLIF) {
        bool any = false;
        for (unsigned i = 0; i < nargs; i++) any |= a[i].type == IMDB_T_CHAR;
        for (unsigned i = 0; any && i < nargs; i++) {
            sv[i] = a[i];
            if (a[i].type == IMDB_T_CHAR) sv[i].type = IMDB_T_TEXT, sv[i].len = a[i].null ? 0 : imdb_char_strip(a[i].s, a[i].len);
        }
        if (any) a = sv;
    }
    if (fn_eval(fn, a, nargs, rt, rs, env, out, e)) return e->code;
    if (out->type == IMDB_T_INT64 && !out->null && (out->i < INT64_MIN || out->i > INT64_MAX)) return overflow(e, IMDB_T_INT64);
    return IMDB_OK;
}

/* f's exact value rounded half away from zero to scale s, as an integer scaled by 10^s: false past 10^38 */
static bool f64_dec(double f, int s, __int128 *out)
{
    uint64_t bits;
    memcpy(&bits, &f, sizeof bits);
    int ex = (int)(bits >> 52 & 0x7FF);
    unsigned __int128 m = bits & 0xFFFFFFFFFFFFFull, q;
    if (ex) m |= (unsigned __int128)1 << 52;
    int e2 = (ex ? ex : 1) - 1075; /* f = m * 2^e2 */
    unsigned __int128 num = m * p10(s); /* m < 2^53, 10^s <= 10^38: checked below for s past 22 */
    if (s > 22 && m && num / m != p10(s)) return false;
    if (e2 >= 0) {
        if (e2 > 127 || (num >> (127 - e2)) != 0) return false;
        q = num << e2;
    } else {
        int k = -e2;
        if (k >= 128) q = 0; /* num < 2^126 < half of 2^k */
        else {
            q = num >> k;
            unsigned __int128 rem = num & (((unsigned __int128)1 << k) - 1), half = (unsigned __int128)1 << (k - 1);
            if (rem >= half) q++;
        }
    }
    if (q >= p10(IMDB_X_MAX_SCALE)) return false;
    *out = (bits >> 63) ? -(__int128)q : (__int128)q;
    return true;
}

/* a DECIMAL r at scale s, to scale t of precision p: rounded half away from zero, or refused past p digits */
static int dec_fit(__int128 r, int s, const imdb_column *c, __int128 *out, imdb_err *e)
{
    if (s < c->scale) {
        if (!rescale(r, s, c->scale, &r)) return imdb_fail_c(e, IMDB_ERR_LIMIT, IMDB_COND_NUMERIC_RANGE, "CAST: the value exceeds DECIMAL(%u,%u)", c->precision, c->scale);
    } else if (s > c->scale) {
        unsigned __int128 d = p10(s - c->scale), m = mag(r), q = m / d, rem = m % d;
        if (rem >= d - rem) q++;
        r = r < 0 ? -(__int128)q : (__int128)q;
    }
    if (mag(r) >= p10(c->precision ? c->precision : 18))
        return imdb_fail_c(e, IMDB_ERR_LIMIT, IMDB_COND_NUMERIC_RANGE, "CAST: the value exceeds DECIMAL(%u,%u)", c->precision, c->scale);
    *out = r;
    return IMDB_OK;
}

/* P2: time zones (the end of this file) */
static int ts_range(int64_t v, imdb_err *e);
static int x_zone_fn(uint8_t fn, const imdb_xnode *b, const imdb_xval *a, unsigned n, imdb_xenv *env, imdb_xval *out,
                     imdb_err *e);

/* never the text itself: a row's value (design.md §5); L1: the parser's condition where it gave one (a date's field out of
 * range 22008, its shape 22007, a number past its range 22003), else a text of no value of the type (22P02) */
static int cast_bad(const imdb_column *c, const imdb_err *pe, imdb_err *e)
{
    int cond = pe && pe->cond ? pe->cond : IMDB_COND_INVALID_TEXT;
    return imdb_fail_c(e, IMDB_ERR_INVALID, cond, "CAST: a text that is not a valid %s", imdb_type_name(c->type));
}

/* F3a: a CAST's integer within its target's width (SMALLINT, INTEGER), refused past it as PostgreSQL does */
static int int_width(const imdb_column *c, int64_t v, imdb_err *e)
{
    if (imdb_int_fits(c->precision, v)) return IMDB_OK;
    return imdb_fail_c(e, IMDB_ERR_LIMIT, IMDB_COND_NUMERIC_RANGE, "CAST: the value exceeds %s", imdb_int_name(c->precision));
}

int imdb_x_cast(const imdb_xval *v, const imdb_column *c, imdb_xenv *env, imdb_xval *out, imdb_err *e)
{
    memset(out, 0, sizeof *out);
    out->type = c->type;
    out->scale = c->type == IMDB_T_DECIMAL ? c->scale : 0;
    if (c->type == IMDB_T_ENUM) out->eid = c->eid; /* F3g */
    if (v->null) {
        out->null = true;
        return IMDB_OK;
    }
    imdb_xval vt; /* format 2: a CHAR cast to another type is its text without the padding (bpchar to text), as a TEXT's */
    if (v->type == IMDB_T_CHAR && c->type != IMDB_T_CHAR) {
        vt = *v;
        vt.type = IMDB_T_TEXT;
        vt.len = imdb_char_strip(v->s, v->len);
        v = &vt;
    }
    if (c->type == IMDB_T_ENUM) { /* F3g: a TEXT by its label at the statement's read point, an ENUM of the type itself */
        if (v->type == IMDB_T_ENUM && v->eid == c->eid) {
            out->i = v->i;
            return IMDB_OK;
        }
        if (v->type != IMDB_T_TEXT) return imdb_fail(e, IMDB_ERR_INVALID, "CAST to an ENUM type takes a TEXT or that type");
        const imdb_enumdef *d = env && env->edb ? imdb_enum_def(env->edb, c->eid) : NULL;
        if (!d) return imdb_fail(e, IMDB_ERR_STATE, "a CAST to an ENUM type with no labels to read it by");
        int k = imdb_enumdef_find(d, (const char *)v->s, v->len);
        if (k < 0 || k >= imdb_enumdef_count_at(d, env->enum_snap)) /* never the text: a row's value (design.md §5) */
            return imdb_fail_c(e, IMDB_ERR_INVALID, IMDB_COND_INVALID_TEXT, "CAST: a text that is not a label of type %s", d->name);
        out->i = k;
        return IMDB_OK;
    }
    if (v->type == IMDB_T_TEXT && c->type != IMDB_T_TEXT) { /* the literal's own syntax, no spaces around it */
        const char *s = (const char *)v->s;
        imdb_err pe = {0};
        int64_t i;
        switch (c->type) {
        case IMDB_T_INT64:
            if (imdb_parse_int64(s, v->len, &i, &pe)) return cast_bad(c, &pe, e);
            out->i = i;
            return int_width(c, (int64_t)out->i, e); /* F3a: SMALLINT's and INTEGER's ranges, as PostgreSQL's */
        case IMDB_T_DECIMAL: {
            imdb_xval d;
            if (!imdb_parse_int64(s, v->len, &i, &pe)) {
                memset(&d, 0, sizeof d);
                d.i = i;
            } else if (imdb_x_parse_decimal(s, v->len, &d, &pe)) {
                return cast_bad(c, NULL, e);
            }
            return dec_fit(d.i, d.scale, c, &out->i, e);
        }
        case IMDB_T_FLOAT64:
            if (imdb_parse_float64(s, v->len, &i, &pe)) return cast_bad(c, &pe, e);
            out->f = imdb_f64_value(i);
            return IMDB_OK;
        case IMDB_T_BOOL:
            if (v->len == 4 && !strncasecmp(s, "true", 4)) out->i = 1;
            else if (v->len == 5 && !strncasecmp(s, "false", 5)) out->i = 0;
            else return cast_bad(c, NULL, e);
            return IMDB_OK;
        case IMDB_T_TIMESTAMP:
            if (imdb_parse_timestamp(s, v->len, &i, &pe)) return cast_bad(c, &pe, e);
            out->i = i;
            return IMDB_OK;
        case IMDB_T_DATE: /* F3b: the literal's rules */
            if (imdb_parse_date(s, v->len, &i, &pe)) return cast_bad(c, &pe, e);
            out->i = i;
            return IMDB_OK;
        case IMDB_T_TIME:
            if (imdb_parse_time(s, v->len, &i, &pe)) return cast_bad(c, &pe, e);
            out->i = i;
            return IMDB_OK;
        case IMDB_T_TIMESTAMPTZ: /* P2: the literal's rules: its offset, its zone, or the session's zone */
            if (imdb_x_tstz_text(s, v->len, env, &i, e)) return e->code;
            out->i = i;
            return IMDB_OK;
        case IMDB_T_UUID: { /* F3d: the text forms (a malformed one is its parse's error, as a DATE's) */
            uint8_t u[IMDB_UUID_LEN];
            if (imdb_parse_uuid(s, v->len, u, e)) return e->code;
            uint8_t *p = x_text(env, IMDB_UUID_LEN, out, e);
            if (!p) return e->code;
            memcpy(p, u, IMDB_UUID_LEN);
            return IMDB_OK;
        }
        case IMDB_T_BYTEA: {
            size_t m = v->len >= 2 ? (v->len - 2) / 2 : 0, got = 0;
            uint8_t *p = x_text(env, m, out, e);
            if (!p && m) return e->code;
            if (imdb_parse_bytea(s, v->len, p, m, &got, e)) return e->code;
            out->len = (uint32_t)got;
            return IMDB_OK;
        }
        case IMDB_T_INTERVAL: { /* F3f: PostgreSQL 14's verbose form (its parse's error, as a DATE's) */
            int64_t us;
            if (imdb_parse_interval(s, v->len, &out->mon, &out->day, &us, e)) return e->code;
            out->i = us;
            return IMDB_OK;
        }
        default: break;
        }
    }
    switch (c->type) {
    case IMDB_T_INT64:
        if (v->type == IMDB_T_INT64) out->i = v->i;
        else if (v->type == IMDB_T_DECIMAL) {
            __int128 d = (__int128)p10(v->scale);
            if (v->i % d) /* PostgreSQL and MySQL round it, SQL Server and SQLite truncate: refused, never guessed */
                return imdb_fail(e, IMDB_ERR_INVALID, "CAST to INT64 of a value with a fraction: ROUND, FLOOR or CEIL it first");
            out->i = v->i / d;
        } else if (v->type == IMDB_T_FLOAT64) {
            if (!(v->f >= -9223372036854775808.0 && v->f < 9223372036854775808.0)) return overflow(e, IMDB_T_INT64);
            if (v->f != f64_trunc(v->f))
                return imdb_fail(e, IMDB_ERR_INVALID, "CAST to INT64 of a value with a fraction: ROUND, FLOOR or CEIL it first");
            out->i = (int64_t)v->f;
        } else break;
        return out->i < INT64_MIN || out->i > INT64_MAX ? overflow(e, IMDB_T_INT64) : int_width(c, (int64_t)out->i, e);
    case IMDB_T_DECIMAL:
        if (v->type == IMDB_T_INT64 || v->type == IMDB_T_DECIMAL)
            return dec_fit(v->i, v->type == IMDB_T_DECIMAL ? v->scale : 0, c, &out->i, e);
        if (v->type == IMDB_T_FLOAT64) {
            __int128 r;
            if (!f64_dec(v->f, c->scale, &r)) return imdb_fail_c(e, IMDB_ERR_LIMIT, IMDB_COND_NUMERIC_RANGE, "CAST: the value exceeds DECIMAL(%u,%u)", c->precision, c->scale);
            return dec_fit(r, c->scale, c, &out->i, e);
        }
        break;
    case IMDB_T_FLOAT64:
        if (!is_num(v->type)) break;
        if (to_f64(v, &out->f, e)) return e->code;
        out->f += 0.0;
        return IMDB_OK;
    case IMDB_T_BOOL:
        if (v->type != c->type) break;
        out->i = v->i;
        return IMDB_OK;
    case IMDB_T_TIMESTAMP:
        if (v->type == IMDB_T_DATE) { /* F3b: its midnight */
            out->i = v->i * IMDB_DAY_US;
            return IMDB_OK;
        }
        if (v->type == IMDB_T_TIMESTAMPTZ) { /* P2: its wall clock in the session's zone (PostgreSQL's cast) */
            out->i = v->i + (__int128)imdb_x_tz_off(env, env ? env->zone : NULL, (int64_t)v->i) * 1000000;
            return ts_range((int64_t)out->i, e);
        }
        if (v->type != c->type) break;
        out->i = v->i;
        return IMDB_OK;
    case IMDB_T_TIMESTAMPTZ:
        if (v->type == IMDB_T_DATE) { /* F3b: its midnight in the session's zone (PostgreSQL's cast) */
            out->i = imdb_tz_utc_of_local(env && env->zone ? env->zone : &imdb_tz_utc_zone, (int64_t)v->i * IMDB_DAY_US);
            return ts_range((int64_t)out->i, e);
        }
        if (v->type == IMDB_T_TIMESTAMP) { /* P2: the session zone's wall clock read as an instant (its rule) */
            out->i = imdb_tz_utc_of_local(env && env->zone ? env->zone : &imdb_tz_utc_zone, (int64_t)v->i);
            return ts_range((int64_t)out->i, e);
        }
        if (v->type != c->type) break;
        out->i = v->i;
        return IMDB_OK;
    case IMDB_T_DATE: /* F3b: a TIMESTAMP's day; a TIMESTAMPTZ's in the session's zone (PostgreSQL's cast) */
        if (v->type == IMDB_T_TIMESTAMP || v->type == IMDB_T_TIMESTAMPTZ) {
            int64_t l = (int64_t)v->i;
            if (v->type == IMDB_T_TIMESTAMPTZ) l += (int64_t)imdb_x_tz_off(env, env ? env->zone : NULL, l) * 1000000;
            out->i = l / IMDB_DAY_US - (l % IMDB_DAY_US < 0); /* the floor: a day before 1970 too */
            return out->i < IMDB_DATE_MIN || out->i > IMDB_DATE_MAX ? imdb_fail_c(e, IMDB_ERR_LIMIT, IMDB_COND_DATETIME_RANGE, "a DATE out of range") : IMDB_OK;
        }
        if (v->type != c->type) break;
        out->i = v->i;
        return IMDB_OK;
    case IMDB_T_TIME: /* F3b: a TIMESTAMP's time of day; a TIMESTAMPTZ's in the session's zone */
        if (v->type == IMDB_T_TIMESTAMP || v->type == IMDB_T_TIMESTAMPTZ) {
            int64_t l = (int64_t)v->i;
            if (v->type == IMDB_T_TIMESTAMPTZ) l += (int64_t)imdb_x_tz_off(env, env ? env->zone : NULL, l) * 1000000;
            int64_t r = l % IMDB_DAY_US;
            out->i = r < 0 ? r + IMDB_DAY_US : r;
            return IMDB_OK;
        }
        if (v->type != c->type) break;
        out->i = v->i;
        return IMDB_OK;
    case IMDB_T_UUID: /* F3d: from itself (or TEXT, above) alone */
    case IMDB_T_BYTEA:
        if (v->type != c->type) break;
        out->s = v->s;
        out->len = v->len;
        return IMDB_OK;
    case IMDB_T_INTERVAL: /* F3f: from itself (or TEXT, above) alone this slice (TIME's: deferred.md D26) */
        if (v->type != c->type) break;
        out->i = v->i;
        out->mon = v->mon;
        out->day = v->day;
        return IMDB_OK;
    case IMDB_T_CHAR: { /* format 2: a value's text (a CHAR's without its padding), cut to n characters silently (PostgreSQL's
                         * explicit cast) and padded */
        int rc = cast_to_text(v, env, out, e);
        const uint8_t *s;
        uint32_t l;
        if (rc || imdb_char_make(c->vlen, out->s, out->len, true, env ? env->arena : NULL, &s, &l, e)) return e->code;
        out->type = IMDB_T_CHAR;
        out->s = s;
        out->len = l;
        return IMDB_OK;
    }
    case IMDB_T_TEXT: { /* F3c: CAST(x AS VARCHAR(n)) refuses a longer value (PostgreSQL's cuts it: never guessed here) */
        int rc = cast_to_text(v, env, out, e);
        if (!rc && c->vlen && !out->null && imdb_utf8_chars(out->s, out->len) > c->vlen)
            return imdb_fail_c(e, IMDB_ERR_LIMIT, IMDB_COND_STRING_TRUNCATION, "CAST: the value is longer than VARCHAR(%u)", c->vlen);
        return rc;
    }
    default: break;
    }
    return imdb_fail(e, IMDB_ERR_INVALID, "CAST of %s to %s is not defined", imdb_type_name(v->type), imdb_type_name(c->type));
}

/* the pattern's next item from byte j: a wildcard ('%' or '_' unescaped: *wild) or a literal character (*cp); -1 when
 * it ends in its escape character */
static int pat_item(const uint8_t *p, uint32_t m, uint32_t j, uint32_t esc, uint32_t *cp, int *wild, uint32_t *next)
{
    uint32_t c, k = u8_next(p, m, j, &c);
    *wild = 0;
    if (esc && c == esc) {
        if (k >= m) return -1;
        *next = u8_next(p, m, k, cp);
        return 0;
    }
    if (c == '%' || c == '_') *wild = (int)c;
    *cp = c;
    *next = k;
    return 0;
}

int imdb_x_like(const uint8_t *s, uint32_t n, const uint8_t *p, uint32_t m, uint32_t esc, imdb_xenv *env, bool *match,
                imdb_err *e)
{
    /* the two-pointer match with one backtrack point (the last %): characters, not bytes, for _ and literals */
    uint32_t i = 0, j = 0, star_j = UINT32_MAX, star_i = 0, cp, tc, next;
    int wild;
    /* a pattern ending in its escape is refused whatever the text, before any match: an error never depends on the
     * row (PostgreSQL's and MySQL's depend on how far the match got) */
    for (uint32_t k = 0; k < m;) {
        if (pat_item(p, m, k, esc, &cp, &wild, &next)) return imdb_fail(e, IMDB_ERR_INVALID, "a LIKE pattern ends in its escape character");
        k = next;
    }
    while (i < n) {
        if (env && !(++env->steps & 0xFFFF) && env->check && env->check(env->ctx, e)) return e->code;
        if (j < m) {
            if (pat_item(p, m, j, esc, &cp, &wild, &next))
                return imdb_fail(e, IMDB_ERR_INVALID, "a LIKE pattern ends in its escape character");
            if (wild == '%') {
                star_j = next;
                star_i = i;
                j = next;
                continue;
            }
            uint32_t ni = u8_next(s, n, i, &tc);
            if (wild == '_' || cp == tc) {
                i = ni;
                j = next;
                continue;
            }
        }
        if (star_j == UINT32_MAX) {
            *match = false;
            return IMDB_OK;
        }
        star_i = u8_next(s, n, star_i, &tc); /* the last % takes one more character */
        i = star_i;
        j = star_j;
    }
    while (j < m) { /* what is left must be % alone */
        if (pat_item(p, m, j, esc, &cp, &wild, &next))
            return imdb_fail(e, IMDB_ERR_INVALID, "a LIKE pattern ends in its escape character");
        if (wild != '%') break;
        j = next;
    }
    *match = j >= m;
    return IMDB_OK;
}

/* ---- s100 (2): the regular expression operators ~, ~*, !~ and !~* (design.md §5, Regular expressions) ----------------
 * imagedb's own matcher, never libc's regex.h (regexec cannot be ticked, allocates outside the heap counter and reads the
 * thread's locale and bytes): the subset PostgreSQL's ARE and POSIX ERE share, compiled to a Thompson NFA over code points
 * and simulated a state set a character, so nothing backtracks and a match costs at most (characters + 1) x states x 2
 * state visits, each counted into env->steps (the statement's timeout and cancel asked every 2^16, as LIKE's); a pattern
 * of m bytes makes at most 2m + 2 states (an empty branch and its ALT a | each) and its bounds' copies at most
 * IMDB_MAX_REGEX_STATES more (s104: a bound copies its atom m times and n - m optional ones, refused past them); every
 * array the counted heap's, freed before it returns. Neither the pattern's parser nor the closure recurses: the paren
 * stack and the closure's work list are arrays bounded by the pattern */
enum { RX_CHAR = 1, RX_ANY, RX_SET, RX_BOL, RX_EOL, RX_NOP, RX_SPLIT, RX_MATCH };
enum { RP_CHAR = 1, RP_ANY, RP_SET, RP_BOL, RP_EOL, RP_EMPTY, RP_CAT, RP_ALT, RP_STAR, RP_PLUS, RP_QUEST }; /* postfix items */

typedef struct {
    uint8_t op;
    uint32_t c; /* RP_CHAR's code point; RP_SET's set */
} rx_item;

typedef struct {
    uint8_t op;
    uint32_t c;        /* RX_CHAR's code point, RX_SET's set */
    int32_t out, out1; /* the next states (RX_SPLIT both); while dangling, the next slot of a patch list, -1 its end */
} rx_state;

typedef struct {
    uint32_t lo, hi;
} rx_range;

typedef struct {
    uint32_t first, n;
    bool neg;
} rx_set;

typedef struct {
    rx_item *it;
    uint32_t nit;
    rx_state *s;
    uint32_t ns, start;
    rx_range *rg;
    uint32_t nrg;
    rx_set *set;
    uint32_t nset;
    uint32_t capit; /* s104: it's and s's room (a bound's copies checked against it) */
} rx_prog;

static void rx_free(rx_prog *g)
{
    imdb_free(g->it);
    imdb_free(g->s);
    imdb_free(g->rg);
    imdb_free(g->set);
}

static bool rx_alnum(uint32_t c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'); }

/* a bracket expression from p[j], just past its [: its set appended, *end just past its ] */
static int rx_bracket(rx_prog *g, const uint8_t *p, uint32_t m, uint32_t j, uint32_t at, uint32_t *end, imdb_err *e)
{
    rx_set *t = &g->set[g->nset];
    t->first = g->nrg;
    if (j < m && p[j] == '^') t->neg = true, j++;
    for (bool first = true;; first = false) {
        if (j >= m) return imdb_fail(e, IMDB_ERR_INVALID, "a regular expression's [ at offset %u is not closed", at);
        uint32_t lo, j1 = u8_next(p, m, j, &lo);
        if (lo == ']' && !first) { /* (a ] first, or after ^, is the character) */
            *end = j1;
            break;
        }
        uint32_t hi = lo, q = j;
        for (int side = 0; side < 2; side++) { /* the character, then a range's end when a - not last follows it */
            uint32_t c, nq = u8_next(p, m, q, &c);
            if (c == '\\')
                return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "a \\ inside a regular expression's bracket (offset %u): an escape in "
                                 "PostgreSQL's dialect, not taken", q);
            if (c == '[' && nq < m && (p[nq] == ':' || p[nq] == '.' || p[nq] == '='))
                return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "[:class:], [.x.] and [=x=] in a regular expression (offset %u) are "
                                 "not taken: their meaning past ASCII is the server's locale's", q);
            if (side) {
                if (c < lo) return imdb_fail(e, IMDB_ERR_INVALID, "a regular expression's range out of order (offset %u)", j);
                hi = c;
                j1 = nq;
            }
            if (side || !(j1 + 1 < m && p[j1] == '-' && p[j1 + 1] != ']')) break;
            q = j1 + 1;
        }
        g->rg[g->nrg].lo = lo;
        g->rg[g->nrg].hi = hi;
        g->nrg++;
        j = j1;
    }
    t->n = g->nrg - t->first;
    g->nset++;
    return IMDB_OK;
}

/* s104: a one-range set, \d's [0-9] or \D's [^0-9] (PostgreSQL's [[:digit:]] is iswdigit's: C's 0-9 alone, past
 * every locale): its index */
static uint32_t rx_digits(rx_prog *g, bool neg)
{
    rx_set *t = &g->set[g->nset];
    t->first = g->nrg, t->n = 1, t->neg = neg;
    g->rg[g->nrg].lo = '0', g->rg[g->nrg].hi = '9';
    g->nrg++;
    return g->nset++;
}

/* s104: the last atom's items, it[a, nit), bounded: {lo} lo copies, {lo,} lo copies and a starred one, {lo,hi} lo copies and
 * hi - lo optional ones ({0} and {0,0}: the empty string), each copy concatenated; room: the items it may reach (what the
 * rest of the pattern needs kept), a refusal by name past it */
static int rx_bound(rx_prog *g, uint32_t a, uint32_t lo, uint32_t hi, bool inf, uint32_t room, imdb_err *e)
{
    uint32_t len = g->nit - a, copies = lo + (inf ? 1 : hi - lo);
    if (!copies) {
        g->nit = a;
        g->it[g->nit].op = RP_EMPTY, g->it[g->nit].c = 0, g->nit++;
        return IMDB_OK;
    }
    if ((uint64_t)a + (uint64_t)copies * (len + 2) > room)
        return imdb_fail(e, IMDB_ERR_LIMIT, "a regular expression's bound makes more than %u states", IMDB_MAX_REGEX_STATES);
    rx_item *s = imdb_alloc_array(len, sizeof *s, e);
    if (!s) return e->code;
    memcpy(s, &g->it[a], (size_t)len * sizeof *s);
    g->nit = a;
    for (uint32_t k = 0; k < copies; k++) {
        memcpy(&g->it[g->nit], s, (size_t)len * sizeof *s);
        g->nit += len;
        if (k >= lo) g->it[g->nit].op = inf ? RP_STAR : RP_QUEST, g->it[g->nit].c = 0, g->nit++;
        if (k) g->it[g->nit].op = RP_CAT, g->it[g->nit].c = 0, g->nit++;
    }
    imdb_free(s);
    return IMDB_OK;
}

/* the pattern to postfix items (an explicit CAT between atoms, Thompson's form) through a paren stack, every refusal by
 * name: what is not in the subset is never read another way */
static int rx_postfix(rx_prog *g, const uint8_t *p, uint32_t m, imdb_err *e)
{
    int32_t *pa = imdb_alloc_array(m + 1, sizeof *pa, e), *pl = pa ? imdb_alloc_array(m + 1, sizeof *pl, e) : NULL;
    int32_t *pst = pl ? imdb_alloc_array(m + 1, sizeof *pst, e) : NULL; /* s104: each open group's first item */
    int rc = pst ? IMDB_OK : e->code;
    uint32_t astart = 0; /* s104: the last atom's first item (a bound copies it[astart, nit)) */
    int32_t natom = 0, nalt = 0;
    uint32_t depth = 0, i = 0;
    uint8_t last = 0; /* 0 nothing to quantify (the start, after ( or |), 1 an atom or ), 2 an anchor, 3 a quantifier */
#define RX_EMIT(o, v) (g->it[g->nit].op = (o), g->it[g->nit].c = (v), g->nit++)
    while (!rc && i < m) {
        uint32_t c, ni = u8_next(p, m, i, &c), at = i;
        if (c == '(') {
            if (ni < m && p[ni] == '?') {
                rc = imdb_fail(e, IMDB_ERR_UNSUPPORTED, "a regular expression's (? at offset %u: PostgreSQL's lookarounds, "
                               "non-capturing groups and embedded options are not taken", at);
                break;
            }
            if (natom > 1) natom--, RX_EMIT(RP_CAT, 0);
            pst[depth] = (int32_t)g->nit;
            pa[depth] = natom, pl[depth] = nalt, depth++;
            natom = nalt = 0, last = 0, i = ni;
            continue;
        }
        if (c == '|' || c == ')') {
            if (c == ')' && !depth) {
                rc = imdb_fail(e, IMDB_ERR_INVALID, "a regular expression's ) at offset %u closes no (", at);
                break;
            }
            if (!natom) RX_EMIT(RP_EMPTY, 0), natom = 1; /* an empty branch or group matches the empty string */
            while (--natom > 0) RX_EMIT(RP_CAT, 0);
            if (c == '|') {
                nalt++, last = 0, i = ni;
                continue;
            }
            for (; nalt > 0; nalt--) RX_EMIT(RP_ALT, 0);
            depth--, natom = pa[depth] + 1, nalt = pl[depth], last = 1, i = ni;
            astart = (uint32_t)pst[depth];
            continue;
        }
        if (c == '*' || c == '+' || c == '?') {
            if (last != 1) {
                rc = last == 3 ? imdb_fail(e, IMDB_ERR_UNSUPPORTED, "a regular expression's quantifier after a quantifier "
                                           "(offset %u: PostgreSQL's non-greedy *? +? ?? are not taken)", at)
                               : imdb_fail(e, IMDB_ERR_INVALID, "a regular expression's quantifier at offset %u quantifies "
                                           "nothing (a start, a ( or |, or an anchor before it)", at);
                break;
            }
            RX_EMIT(c == '*' ? RP_STAR : c == '+' ? RP_PLUS : RP_QUEST, 0);
            last = 3, i = ni;
            continue;
        }
        if (c == '{') { /* s104: a bound {m}, {m,} or {m,n} of the last atom (PostgreSQL's ARE and POSIX ERE alike) */
            if (last != 1) {
                rc = last == 3 ? imdb_fail(e, IMDB_ERR_UNSUPPORTED, "a regular expression's bound after a quantifier (offset %u)", at)
                               : imdb_fail(e, IMDB_ERR_INVALID, "a regular expression's bound at offset %u bounds nothing (a start, "
                                           "a ( or |, or an anchor before it)", at);
                break;
            }
            uint32_t lo = 0, hi = 0, q = ni;
            bool d1 = false, d2 = false, inf = false;
            for (; q < m && p[q] >= '0' && p[q] <= '9'; q++, d1 = true)
                if (lo <= IMDB_MAX_REGEX_DUP) lo = lo * 10 + (uint32_t)(p[q] - '0');
            hi = lo;
            if (d1 && q < m && p[q] == ',') {
                hi = 0;
                for (q++; q < m && p[q] >= '0' && p[q] <= '9'; q++, d2 = true)
                    if (hi <= IMDB_MAX_REGEX_DUP) hi = hi * 10 + (uint32_t)(p[q] - '0');
                inf = !d2;
            }
            if (!d1 || q >= m || p[q] != '}') {
                rc = imdb_fail(e, IMDB_ERR_INVALID, "a regular expression's bound at offset %u is not {m}, {m,} or {m,n} "
                               "(\\{ for a brace)", at);
                break;
            }
            if (lo > IMDB_MAX_REGEX_DUP || (!inf && hi > IMDB_MAX_REGEX_DUP)) {
                rc = imdb_fail(e, IMDB_ERR_INVALID, "a regular expression's bound past %u (offset %u)", IMDB_MAX_REGEX_DUP, at);
                break;
            }
            if (!inf && lo > hi) {
                rc = imdb_fail(e, IMDB_ERR_INVALID, "a regular expression's bound {m,n} with m past n (offset %u)", at);
                break;
            }
            uint32_t keep = 2 * (m - q) + 4; /* what the rest of the pattern may still emit */
            if ((rc = rx_bound(g, astart, lo, hi, inf, g->capit > keep ? g->capit - keep : 0, e))) break;
            last = 3, i = q + 1;
            continue;
        }
        uint8_t op = RP_CHAR;
        uint32_t v = c;
        if (c == '\\') {
            if (ni >= m) {
                rc = imdb_fail(e, IMDB_ERR_INVALID, "a regular expression ends in \\");
                break;
            }
            ni = u8_next(p, m, ni, &v);
            if (v == 'd' || v == 'D') { /* s104 */
                op = RP_SET;
                v = rx_digits(g, v == 'D');
            } else if (rx_alnum(v)) {
                rc = imdb_fail(e, IMDB_ERR_UNSUPPORTED, "a regular expression's \\ before a letter or a digit (offset %u): "
                               "PostgreSQL's escapes and back-references are not taken", at);
                break;
            }
        } else if (c == '.') op = RP_ANY;
        else if (c == '^') op = RP_BOL;
        else if (c == '$') op = RP_EOL;
        else if (c == '[') {
            op = RP_SET;
            v = g->nset;
            if ((rc = rx_bracket(g, p, m, ni, at, &ni, e))) break;
        }
        if (natom > 1) natom--, RX_EMIT(RP_CAT, 0);
        astart = g->nit;
        RX_EMIT(op, v);
        natom++;
        last = op == RP_BOL || op == RP_EOL ? 2 : 1, i = ni;
    }
    if (!rc && depth) rc = imdb_fail(e, IMDB_ERR_INVALID, "a regular expression's ( is not closed");
    if (!rc) {
        if (!natom) RX_EMIT(RP_EMPTY, 0), natom = 1;
        while (--natom > 0) RX_EMIT(RP_CAT, 0);
        for (; nalt > 0; nalt--) RX_EMIT(RP_ALT, 0);
    }
#undef RX_EMIT
    imdb_free(pa);
    imdb_free(pl);
    imdb_free(pst);
    return rc;
}

static int32_t *rx_slot(rx_state *s, int32_t id) { return id & 1 ? &s[id >> 1].out1 : &s[id >> 1].out; }

static void rx_patch(rx_state *s, int32_t l, int32_t to)
{
    while (l >= 0) {
        int32_t *f = rx_slot(s, l);
        l = *f;
        *f = to;
    }
}

static int32_t rx_append(rx_state *s, int32_t a, int32_t b)
{
    if (a < 0) return b;
    int32_t l = a;
    while (*rx_slot(s, l) >= 0) l = *rx_slot(s, l);
    *rx_slot(s, l) = b;
    return a;
}

/* a pattern into its NFA: the subset's checks (rx_postfix, rx_bracket), then Thompson's construction over a fragment
 * stack. ~* takes an ASCII pattern alone (PostgreSQL folds the rest by its collation) */
static int rx_compile(const uint8_t *p, uint32_t m, bool icase, rx_prog *g, imdb_err *e)
{
    memset(g, 0, sizeof *g);
    if (m > IMDB_MAX_REGEX) return imdb_fail(e, IMDB_ERR_LIMIT, "a regular expression of more than %u bytes", IMDB_MAX_REGEX);
    for (uint32_t i = 0; icase && i < m; i++)
        if (p[i] >= 0x80)
            return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "a ~* or !~* pattern holds ASCII alone (folding past ASCII is "
                             "PostgreSQL's collation's)");
    if (m >= 3 && p[0] == '*' && p[1] == '*' && p[2] == '*')
        return imdb_fail(e, IMDB_ERR_UNSUPPORTED, "a regular expression's *** director (PostgreSQL's) is not taken");
    /* items: at most m + 1 atoms (each a byte, or an empty branch's: one a | or ) and one at the end), as many CATs,
     * an ALT a |, a quantifier a byte; states: one an atom, an ALT or a quantifier (at most 2m + 1: an empty branch and
     * its ALT share a |), and the MATCH */
    uint32_t cap = 2 * m + 4 + IMDB_MAX_REGEX_STATES; /* s104: and the bounds' copies */
    g->capit = cap;
    g->it = imdb_alloc_array(cap, sizeof *g->it, e);
    g->s = g->it ? imdb_alloc_array(cap, sizeof *g->s, e) : NULL;
    g->rg = g->s ? imdb_alloc_array(m + 1, sizeof *g->rg, e) : NULL;
    g->set = g->rg ? imdb_alloc_array(m + 1, sizeof *g->set, e) : NULL;
    if (!g->set) return e->code;
    if (rx_postfix(g, p, m, e)) return e->code;
    int32_t *fs = imdb_alloc_array(g->nit + 1, sizeof *fs, e), *fo = fs ? imdb_alloc_array(g->nit + 1, sizeof *fo, e) : NULL;
    if (!fo) {
        imdb_free(fs);
        return e->code;
    }
    uint32_t top = 0;
    int rc = IMDB_OK;
    for (uint32_t i = 0; !rc && i < g->nit; i++) {
        uint8_t op = g->it[i].op;
        bool bin = op == RP_CAT || op == RP_ALT, un = op == RP_STAR || op == RP_PLUS || op == RP_QUEST;
        if (top < (bin ? 2u : un ? 1u : 0u) || g->ns + 2 > cap) { /* never for rx_postfix's items */
            rc = imdb_fail(e, IMDB_ERR_STATE, "a regular expression's NFA past its bound");
            break;
        }
        int32_t k = (int32_t)g->ns;
        rx_state *s = &g->s[k];
        s->out = s->out1 = -1;
        if (op == RP_CAT) {
            top--;
            rx_patch(g->s, fo[top - 1], fs[top]);
            fo[top - 1] = fo[top];
            continue;
        }
        g->ns++;
        if (op == RP_ALT) {
            top--;
            s->op = RX_SPLIT, s->out = fs[top - 1], s->out1 = fs[top];
            fs[top - 1] = k, fo[top - 1] = rx_append(g->s, fo[top - 1], fo[top]);
        } else if (un) {
            s->op = RX_SPLIT, s->out = fs[top - 1];
            if (op == RP_QUEST) fs[top - 1] = k, fo[top - 1] = rx_append(g->s, fo[top - 1], 2 * k + 1);
            else {
                rx_patch(g->s, fo[top - 1], k);
                if (op == RP_STAR) fs[top - 1] = k;
                fo[top - 1] = 2 * k + 1;
            }
        } else {
            s->op = op == RP_CHAR ? RX_CHAR : op == RP_ANY ? RX_ANY : op == RP_SET ? RX_SET : op == RP_BOL ? RX_BOL
                  : op == RP_EOL ? RX_EOL : RX_NOP;
            s->c = g->it[i].c;
            fs[top] = k, fo[top] = 2 * k, top++;
        }
    }
    if (!rc && top != 1) rc = imdb_fail(e, IMDB_ERR_STATE, "a regular expression's NFA left %u fragments", top);
    if (!rc) {
        int32_t k = (int32_t)g->ns++;
        g->s[k].op = RX_MATCH, g->s[k].out = g->s[k].out1 = -1;
        rx_patch(g->s, fo[0], k);
        g->start = (uint32_t)fs[0];
    }
    imdb_free(fs);
    imdb_free(fo);
    return rc;
}

static uint32_t rx_other(uint32_t c) { return c >= 'a' && c <= 'z' ? c - 32 : c >= 'A' && c <= 'Z' ? c + 32 : c; }

static bool rx_in(const rx_prog *g, const rx_set *t, uint32_t c)
{
    for (uint32_t r = t->first; r < t->first + t->n; r++)
        if (c >= g->rg[r].lo && c <= g->rg[r].hi) return true;
    return false;
}

/* a consuming state against character c: under ~* the character or its other ASCII case against the set as written
 * (a negated set's complement taken after: [^a] meets neither a nor A, PostgreSQL's rule) */
static bool rx_takes(const rx_prog *g, const rx_state *s, uint32_t c, bool icase)
{
    if (s->op == RX_ANY) return true;
    if (s->op == RX_CHAR) return s->c == c || (icase && s->c == rx_other(c));
    const rx_set *t = &g->set[s->c];
    bool in = rx_in(g, t, c) || (icase && rx_other(c) != c && rx_in(g, t, rx_other(c)));
    return t->neg ? !in : in;
}

/* s0's closure at position pos (of n characters' bytes) into list: an explicit work list, each state once a generation,
 * each visit counted; *hit at the MATCH state */
static int rx_add(const rx_prog *g, uint32_t s0, uint32_t pos, uint32_t n, uint32_t gen, uint32_t *mark, uint32_t *stk,
                  uint32_t *list, uint32_t *nl, bool *hit, imdb_xenv *env, imdb_err *e)
{
    uint32_t top = 0;
    stk[top++] = s0;
    while (top) {
        uint32_t k = stk[--top];
        if (mark[k] == gen) continue;
        mark[k] = gen;
        if (env && !(++env->steps & 0xFFFF) && env->check && env->check(env->ctx, e)) return e->code;
        const rx_state *t = &g->s[k];
        switch (t->op) {
        case RX_SPLIT: stk[top++] = (uint32_t)t->out1, stk[top++] = (uint32_t)t->out; break;
        case RX_NOP: stk[top++] = (uint32_t)t->out; break;
        case RX_BOL: if (pos == 0) stk[top++] = (uint32_t)t->out; break;
        case RX_EOL: if (pos == n) stk[top++] = (uint32_t)t->out; break;
        case RX_MATCH: *hit = true; return IMDB_OK;
        default: list[(*nl)++] = k; break;
        }
    }
    return IMDB_OK;
}

/* does the pattern match anywhere in s (PostgreSQL's ~: a search, not a whole-string match): every position a thread
 * may start at, all threads advanced one character at a time */
static int rx_run(const rx_prog *g, const uint8_t *s, uint32_t n, bool icase, imdb_xenv *env, bool *match, imdb_err *e)
{
    uint32_t ns = g->ns, *cl = imdb_alloc_array(ns, sizeof *cl, e), *nl = cl ? imdb_alloc_array(ns, sizeof *nl, e) : NULL,
             *mark = nl ? imdb_alloc_array(ns, sizeof *mark, e) : NULL,
             *stk = mark ? imdb_alloc_array(2 * (size_t)ns + 2, sizeof *stk, e) : NULL; /* a state's two pushes, and s0 */
    int rc = stk ? IMDB_OK : e->code;
    uint32_t gen = 1, ncl = 0;
    bool hit = false;
    if (!rc) rc = rx_add(g, g->start, 0, n, gen, mark, stk, cl, &ncl, &hit, env, e);
    for (uint32_t i = 0; !rc && !hit && i < n;) {
        uint32_t c, ni = u8_next(s, n, i, &c), nnl = 0;
        gen++;
        for (uint32_t q = 0; !rc && !hit && q < ncl; q++) {
            if (env && !(++env->steps & 0xFFFF) && env->check && env->check(env->ctx, e)) rc = e->code;
            else if (rx_takes(g, &g->s[cl[q]], c, icase))
                rc = rx_add(g, (uint32_t)g->s[cl[q]].out, ni, n, gen, mark, stk, nl, &nnl, &hit, env, e);
        }
        if (!rc && !hit) rc = rx_add(g, g->start, ni, n, gen, mark, stk, nl, &nnl, &hit, env, e); /* a match from here */
        uint32_t *t = cl;
        cl = nl, nl = t, ncl = nnl, i = ni;
    }
    *match = hit;
    imdb_free(cl);
    imdb_free(nl);
    imdb_free(mark);
    imdb_free(stk);
    return rc;
}

int imdb_x_regex(const uint8_t *s, uint32_t n, const uint8_t *p, uint32_t m, bool icase, imdb_xenv *env, bool *match,
                 imdb_err *e)
{
    rx_prog g;
    int rc = rx_compile(p, m, icase, &g, e);
    if (!rc && match) rc = rx_run(&g, s, n, icase, env, match, e);
    rx_free(&g);
    return rc;
}

int imdb_x_eval(const sql_stmt *st, const imdb_xnode *xn, uint16_t k, const imdb_value *row, const imdb_xval *slots,
                imdb_xenv *env, imdb_xval *out, imdb_err *e)
{
    const sql_expr *x = &st->ex[k];
    const imdb_xnode *b = &xn[k];
    imdb_xval l, r, h;
    imdb_xlist it;
    if (slots && b->gslot) { /* P2 S2: a GROUP BY key over its group (per row, slots is NULL: it is computed) */
        *out = slots[b->gslot - 1];
        return IMDB_OK;
    }
    switch (x->op) {
    case EX_LIT: *out = b->k; return IMDB_OK;
    case EX_SUBQ: /* P2 S4: a subquery's value or EXISTS, computed once; P2 S4b: a correlated one's, per row */
        if (!b->corr) {
            *out = b->k;
            return IMDB_OK;
        }
        if (!env || !env->subq) return imdb_fail(e, IMDB_ERR_STATE, "a correlated subquery computed without its statement");
        return env->subq(env->ctx, k, row, out, NULL, e);
    case EX_WIN: /* P2 S6: computed after the rows are (exec_window); in the rows' own run, a typed NULL */
        *out = (imdb_xval){.type = b->type, .scale = b->scale, .null = true};
        return IMDB_OK;
    case EX_COL:
        if (b->outer) *out = b->k; /* P2 S4b: a column of a statement around this one, fixed for the run */
        else imdb_x_from_value(&row[b->col], out);
        if (b->type == IMDB_T_CHAR && out->type == IMDB_T_TEXT) out->type = IMDB_T_CHAR; /* format 2: a VARCHAR beside a CHAR (ts_lit) */
        return IMDB_OK;
    case EX_AGG: *out = slots[b->slot]; return IMDB_OK;
    case EX_NEG:
        if (imdb_x_eval(st, xn, x->l, row, slots, env, &l, e)) return e->code; /* the height bounds the recursion */
        return imdb_x_neg(&l, out, e);
    case EX_NOT: {
        if (imdb_x_eval(st, xn, x->l, row, slots, env, &l, e)) return e->code;
        int t = tv(&l);
        truth(out, t < 0 ? -1 : !t);
        return IMDB_OK;
    }
    case EX_AND:
    case EX_OR: { /* left to right, stopping once decided (AND at FALSE, OR at TRUE), as PostgreSQL, MySQL and SQLite
                   * do inside an expression: the tree fixes the order, never the plan */
        if (imdb_x_eval(st, xn, x->l, row, slots, env, &l, e)) return e->code;
        int a = tv(&l), stop = x->op == EX_AND ? 0 : 1;
        if (a == stop) {
            truth(out, stop);
            return IMDB_OK;
        }
        if (imdb_x_eval(st, xn, x->r, row, slots, env, &r, e)) return e->code;
        int c = tv(&r);
        truth(out, c == stop ? stop : a < 0 || c < 0 ? -1 : !stop);
        return IMDB_OK;
    }
    case EX_CMP: {
        if (imdb_x_eval(st, xn, x->l, row, slots, env, &l, e)) return e->code;
        if (x->cmp == CMP_ISNULL || x->cmp == CMP_NOTNULL) {
            truth(out, l.null == (x->cmp == CMP_ISNULL));
            return IMDB_OK;
        }
        if (x->cmp == CMP_IN || x->cmp == CMP_NOTIN) { /* P2 S1: TRUE at a match, else UNKNOWN past a NULL, else FALSE */
            if (st->ex[x->r].op == EX_SUBQ) { /* P2 S4: a subquery's values, sorted: an empty set is FALSE, even for NULL */
                const imdb_xset *s = xn[x->r].set;
                if (xn[x->r].corr) { /* P2 S4b: the set for this row */
                    if (!env || !env->subq)
                        return imdb_fail(e, IMDB_ERR_STATE, "a correlated subquery computed without its statement");
                    if (env->subq(env->ctx, x->r, row, NULL, &s, e)) return e->code;
                }
                int t = 0;
                if (!s) return imdb_fail(e, IMDB_ERR_STATE, "IN's subquery unbound");
                if (s->n || s->has_null) {
                    uint64_t lo = 0, hi = s->n;
                    while (!l.null && lo < hi) {
                        uint64_t mid = lo + (hi - lo) / 2;
                        int c = imdb_x_cmp(&l, &s->v[mid]);
                        if (!c) {
                            t = 1;
                            break;
                        }
                        if (c > 0) lo = mid + 1;
                        else hi = mid;
                    }
                    if (t != 1 && (l.null || s->has_null)) t = -1;
                }
                truth(out, x->cmp == CMP_IN ? t : t < 0 ? -1 : !t);
                return IMDB_OK;
            }
            int t = l.null ? -1 : 0;
            imdb_xlist_start(&it, st, x->r);
            for (uint16_t a = imdb_xlist_next(&it); a && !l.null; a = imdb_xlist_next(&it)) {
                if (imdb_x_eval(st, xn, a, row, slots, env, &r, e)) return e->code;
                if (r.null) t = -1;
                else if (imdb_x_cmp(&l, &r) == 0) {
                    t = 1;
                    break;
                }
            }
            truth(out, x->cmp == CMP_IN ? t : t < 0 ? -1 : !t);
            return IMDB_OK;
        }
        if (imdb_x_eval(st, xn, x->r, row, slots, env, &r, e)) return e->code;
        if (x->cmp == CMP_LIKE || x->cmp == CMP_NOTLIKE) { /* P2 S1 */
            uint32_t esc = 0;
            if (x->x3) {
                if (imdb_x_eval(st, xn, x->x3, row, slots, env, &h, e)) return e->code;
                if (h.null) l.null = true;
                else if (h.len) {
                    uint32_t k2 = u8_next(h.s, h.len, 0, &esc);
                    if (k2 != h.len) return imdb_fail(e, IMDB_ERR_INVALID, "a LIKE's ESCAPE is one character");
                }
            }
            if (l.null || r.null) {
                truth(out, -1);
                return IMDB_OK;
            }
            bool m;
            if (imdb_x_like(l.s, l.len, r.s, r.len, esc, env, &m, e)) return e->code;
            truth(out, (x->cmp == CMP_LIKE) == m);
            return IMDB_OK;
        }
        if (x->cmp >= CMP_RX && x->cmp <= CMP_NRXI) { /* s100 (2): NULL in, NULL out */
            if (l.null || r.null) {
                truth(out, -1);
                return IMDB_OK;
            }
            bool m;
            if (imdb_x_regex(l.s, l.len, r.s, r.len, x->cmp == CMP_RXI || x->cmp == CMP_NRXI, env, &m, e)) return e->code;
            truth(out, (x->cmp == CMP_RX || x->cmp == CMP_RXI) == m);
            return IMDB_OK;
        }
        if (x->cmp != CMP_BETWEEN) {
            truth(out, cmp3(x->cmp, &l, &r));
            return IMDB_OK;
        }
        /* its three operands all computed; l >= r AND l <= x3, three-valued (5 BETWEEN 10 AND NULL is FALSE) */
        if (imdb_x_eval(st, xn, x->x3, row, slots, env, &h, e)) return e->code;
        int lo = cmp3(CMP_GE, &l, &r), hi = cmp3(CMP_LE, &l, &h);
        truth(out, lo == 0 || hi == 0 ? 0 : lo < 0 || hi < 0 ? -1 : 1);
        return IMDB_OK;
    }
    case EX_FN: { /* P2 S1 */
        imdb_xlist_start(&it, st, x->l);
        if (x->fn == FN_COALESCE) { /* left to right, stopping at the first value (later ones are not computed) */
            for (uint16_t a = imdb_xlist_next(&it); a; a = imdb_xlist_next(&it)) {
                if (imdb_x_eval(st, xn, a, row, slots, env, out, e)) return e->code;
                if (!out->null) return imdb_x_widen(out, b->type, b->scale, e);
            }
            memset(out, 0, sizeof *out);
            out->null = true;
            out->type = b->type;
            out->scale = b->scale;
            return IMDB_OK;
        }
        imdb_xval a[3]; /* the binder holds every other function to three arguments */
        unsigned n = 0;
        for (uint16_t ak = imdb_xlist_next(&it); ak && n < 3; ak = imdb_xlist_next(&it))
            if (imdb_x_eval(st, xn, ak, row, slots, env, &a[n++], e)) return e->code;
        if (x->fn == FN_NULLIF) { /* NULL when the two are equal, else the first */
            *out = a[0];
            if (!a[0].null && !a[1].null && imdb_x_cmp(&a[0], &a[1]) == 0) out->null = true;
            out->type = b->type;
            out->scale = b->scale;
            return IMDB_OK;
        }
        if (x->fn == FN_CURRENT_SCHEMAS) { /* s100 (3): PostgreSQL 14's current_schemas(TRUE) {pg_catalog, public}, (FALSE)
                                            * {public} (search_path "$user", public, no schema of a user's name), element k */
            static const char *const all[] = {"pg_catalog", "public"};
            unsigned ix = x->sub & 0x7Fu, from = x->sub & 0x80u ? 0u : 1u;
            memset(out, 0, sizeof *out);
            out->type = IMDB_T_TEXT;
            if (ix < 1 || from + ix > 2) out->null = true; /* past the list: NULL, an array's rule */
            else out->s = (const uint8_t *)all[from + ix - 1], out->len = (uint32_t)strlen(all[from + ix - 1]);
            return IMDB_OK;
        }
        if (x->fn == FN_DATE_TRUNC || x->fn == FN_TIMEZONE) return x_zone_fn(x->fn, b, a, n, env, out, e); /* P2 */
        return imdb_x_fn(x->fn, a, (uint8_t)n, b->type, b->scale, env, out, e);
    }
    case EX_CASE: { /* P2 S1: the first WHEN that holds (a simple CASE's: equal to its operand), else ELSE, else NULL */
        if (x->l && imdb_x_eval(st, xn, x->l, row, slots, env, &l, e)) return e->code;
        imdb_xlist_start(&it, st, x->r);
        for (uint16_t w = imdb_xlist_next(&it); w; w = imdb_xlist_next(&it)) {
            const sql_expr *wx = &st->ex[w];
            if (imdb_x_eval(st, xn, wx->l, row, slots, env, &r, e)) return e->code;
            bool hit = x->l ? !l.null && !r.null && imdb_x_cmp(&l, &r) == 0 : imdb_x_true(&r);
            if (hit) {
                if (imdb_x_eval(st, xn, wx->r, row, slots, env, out, e)) return e->code;
                return imdb_x_widen(out, b->type, b->scale, e);
            }
        }
        if (x->x3) {
            if (imdb_x_eval(st, xn, x->x3, row, slots, env, out, e)) return e->code;
            return imdb_x_widen(out, b->type, b->scale, e);
        }
        memset(out, 0, sizeof *out);
        out->null = true;
        out->type = b->type;
        out->scale = b->scale;
        return IMDB_OK;
    }
    case EX_CAST: { /* P2 S1 */
        if (x->oidk) { /* s100 (1): ::regclass, ::regtype: the OID its bind resolved */
            *out = b->k;
            return IMDB_OK;
        }
        if (imdb_x_eval(st, xn, x->l, row, slots, env, &l, e)) return e->code;
        imdb_column c;
        memset(&c, 0, sizeof c);
        c.type = x->ctype;
        c.scale = x->cscale;
        c.precision = x->cprec;
        c.vlen = x->cvlen; /* F3c: CAST(x AS VARCHAR(n)) refuses a longer value */
        c.eid = b->eid; /* F3g: CAST(x AS an ENUM type): the binder's id for its name */
        if (imdb_x_cast(&l, &c, env, out, e)) return e->code;
        if (b->type == IMDB_T_CHAR && out->type == IMDB_T_TEXT) out->type = IMDB_T_CHAR; /* format 2: a VARCHAR cast beside a CHAR */
        return IMDB_OK;
    }
    default:
        if (imdb_x_eval(st, xn, x->l, row, slots, env, &l, e) || imdb_x_eval(st, xn, x->r, row, slots, env, &r, e))
            return e->code;
        return imdb_x_arith(x->op, &l, &r, b->type, b->scale, out, e);
    }
}

/* ---- P2: time zones (design.md §5, Time zones) ------------------------------------------------------------------- */


static int ts_range(int64_t v, imdb_err *e)
{
    if (v < XTS_MIN || v > XTS_MAX) return imdb_fail(e, IMDB_ERR_LIMIT, "a timestamp before 0001-01-01 or past 9999-12-31");
    return IMDB_OK;
}

static int64_t fdiv64(int64_t a, int64_t b) { return a / b - ((a % b != 0) && ((a < 0) != (b < 0))); }

int imdb_x_trunc_unit(const uint8_t *s, uint32_t n, uint8_t *unit, imdb_err *e)
{
    static const struct {
        const char *a, *b;
        uint8_t u;
    } U[] = {{"microseconds", "microsecond", IMDB_TRUNC_US}, {"milliseconds", "millisecond", IMDB_TRUNC_MS},
             {"second", "seconds", IMDB_TRUNC_SECOND},      {"minute", "minutes", IMDB_TRUNC_MINUTE},
             {"hour", "hours", IMDB_TRUNC_HOUR},            {"day", "days", IMDB_TRUNC_DAY},
             {"week", "weeks", IMDB_TRUNC_WEEK},            {"month", "months", IMDB_TRUNC_MONTH},
             {"quarter", "quarters", IMDB_TRUNC_QUARTER},   {"year", "years", IMDB_TRUNC_YEAR},
             {"decade", "decades", IMDB_TRUNC_DECADE},      {"century", "centuries", IMDB_TRUNC_CENTURY},
             {"millennium", "millennia", IMDB_TRUNC_MILLENNIUM}};
    for (size_t i = 0; i < sizeof U / sizeof *U; i++)
        if ((strlen(U[i].a) == n && !strncasecmp(U[i].a, (const char *)s, n)) ||
            (strlen(U[i].b) == n && !strncasecmp(U[i].b, (const char *)s, n))) {
            *unit = U[i].u;
            return IMDB_OK;
        }
    return imdb_fail(e, IMDB_ERR_INVALID, "date_trunc's unit: microseconds, milliseconds, second, minute, hour, day, week, "
                                          "month, quarter, year, decade, century or millennium");
}

/* z's offset at t and its span, through env's cache (the four zones last read) */
static int32_t x_off_span(imdb_xenv *env, const imdb_tz *z, int64_t t, int64_t *lo, int64_t *hi)
{
    if (env)
        for (int i = 0; i < 4; i++) {
            const imdb_xtzc *c = &env->tzc[i];
            if (c->z == z && c->lo <= t && t < c->hi) {
                *lo = c->lo, *hi = c->hi;
                return c->off;
            }
        }
    int32_t o = imdb_tz_offset_span(z, t, lo, hi);
    if (env) {
        imdb_xtzc *c = &env->tzc[env->tzc_next++ & 3];
        c->z = z, c->lo = *lo, c->hi = *hi, c->off = o;
    }
    return o;
}

int32_t imdb_x_tz_off(imdb_xenv *env, const struct imdb_tz *z, int64_t t_us)
{
    int64_t lo, hi;
    return x_off_span(env, z ? z : &imdb_tz_utc_zone, t_us, &lo, &hi);
}

/* the wall-clock unit holding l: [*s, *en), microseconds (PostgreSQL's: ISO weeks from Monday; a century and a millennium
 * from their year 1, 2001 and 2001) */
static void unit_span(uint8_t unit, int64_t l, int64_t *s, int64_t *en)
{
    static const int64_t width[] = {0, 1, 1000, 1000000, 60000000, 3600000000LL, 86400000000LL};
    if (unit <= IMDB_TRUNC_DAY) {
        *s = fdiv64(l, width[unit]) * width[unit];
        *en = *s + width[unit];
        return;
    }
    int64_t days = fdiv64(l, 86400000000LL);
    if (unit == IMDB_TRUNC_WEEK) {
        int64_t dow = ((days % 7) + 7 + 3) % 7; /* Monday 0: 1970-01-01 was a Thursday */
        *s = (days - dow) * 86400000000LL;
        *en = *s + 7 * 86400000000LL;
        return;
    }
    int64_t y, y0, y1;
    int m, d, m0 = 1, m1 = 1;
    imdb_civil_from_days(days, &y, &m, &d);
    y0 = y, y1 = y + 1;
    switch (unit) {
    case IMDB_TRUNC_MONTH:
        m0 = m, m1 = m == 12 ? 1 : m + 1, y1 = m == 12 ? y + 1 : y;
        break;
    case IMDB_TRUNC_QUARTER:
        m0 = (m - 1) / 3 * 3 + 1, m1 = m0 + 3 > 12 ? 1 : m0 + 3, y1 = m0 + 3 > 12 ? y + 1 : y;
        break;
    case IMDB_TRUNC_YEAR: break;
    case IMDB_TRUNC_DECADE: y0 = fdiv64(y, 10) * 10, y1 = y0 + 10; break;
    case IMDB_TRUNC_CENTURY: y0 = fdiv64(y - 1, 100) * 100 + 1, y1 = y0 + 100; break;
    default: y0 = fdiv64(y - 1, 1000) * 1000 + 1, y1 = y0 + 1000; break; /* MILLENNIUM */
    }
    *s = imdb_days_from_civil(y0, m0, 1) * 86400000000LL;
    *en = imdb_days_from_civil(y1, m1, 1) * 86400000000LL;
}

int imdb_x_trunc(uint8_t unit, bool tz, const struct imdb_tz *z, imdb_xenv *env, int64_t v, int64_t *out, int64_t *lo,
                 int64_t *hi, imdb_err *e)
{
    int64_t s, en;
    if (!tz) {
        unit_span(unit, v, &s, &en);
        *out = s;
        if (lo) *lo = s, *hi = en;
        return ts_range(s, e);
    }
    if (!z) z = &imdb_tz_utc_zone;
    int64_t olo, ohi;
    int64_t off = (int64_t)x_off_span(env, z, v, &olo, &ohi) * 1000000;
    unit_span(unit, v + off, &s, &en);
    /* a day or longer: the wall-clock start's instant by the zone's rule (its offset may differ from v's); shorter: v's
     * own offset kept, so an overlap's second hour stays the second */
    *out = unit >= IMDB_TRUNC_DAY ? imdb_tz_utc_of_local(z, s) : s - off;
    if (lo) { /* v's offset and v's wall-clock unit both hold: the instants that map alike */
        *lo = olo > s - off ? olo : s - off;
        *hi = ohi < en - off ? ohi : en - off;
    }
    return ts_range(*out, e);
}

int imdb_x_tstz_text(const char *s, size_t n, imdb_xenv *env, int64_t *out, imdb_err *e)
{
    imdb_tzlit t;
    if (imdb_parse_timestamptz(s, n, &t, e)) return e->code;
    const imdb_tz *z = env && env->zone ? env->zone : &imdb_tz_utc_zone;
    if (t.has_off) {
        *out = t.local - (int64_t)t.off * 1000000;
        return ts_range(*out, e);
    }
    if (t.zlen) {
        if (!imdb_tz_builtin_utc(s + t.zoff, t.zlen) && !imdb_tz_name_ok(s + t.zoff, t.zlen))
            return imdb_fail(e, IMDB_ERR_INVALID, "a TIMESTAMPTZ's zone is named by letters, digits and / _ - +");
        if (!env || !env->zone_get) { /* a bind-only pass: the type alone is asked for, no zone file is read */
            *out = 0;
            return IMDB_OK;
        }
        if (env->zone_get(env->ctx, (const uint8_t *)s + t.zoff, t.zlen, &z, e)) return e->code;
    }
    *out = imdb_tz_utc_of_local(z, t.local);
    return ts_range(*out, e);
}

/* a zone a value names (AT TIME ZONE col, date_trunc's third argument from a row) */
static int x_zone_named(imdb_xenv *env, const imdb_xval *v, const imdb_tz **z, imdb_err *e)
{
    if (!env || !env->zone_get) return imdb_fail(e, IMDB_ERR_STATE, "a time zone named where none can be read");
    return env->zone_get(env->ctx, v->s, v->len, z, e);
}

/* timezone(z, x) (x AT TIME ZONE z) and date_trunc(unit, x [, z]), on their arguments' values */
static int x_zone_fn(uint8_t fn, const imdb_xnode *b, const imdb_xval *a, unsigned n, imdb_xenv *env, imdb_xval *out,
                     imdb_err *e)
{
    memset(out, 0, sizeof *out);
    out->type = b->type;
    const imdb_tz *z = b->tz;
    if (fn == FN_TIMEZONE) {
        if (a[0].null || a[1].null) {
            out->null = true;
            return IMDB_OK;
        }
        if (!z && x_zone_named(env, &a[0], &z, e)) return e->code;
        int64_t v = (int64_t)a[1].i;
        out->i = a[1].type == IMDB_T_TIMESTAMPTZ ? v + (int64_t)imdb_x_tz_off(env, z, v) * 1000000 /* its wall clock in z */
                                                  : imdb_tz_utc_of_local(z, v);                     /* z's wall clock's instant */
        return ts_range((int64_t)out->i, e);
    }
    if (a[1].null || (n == 3 && a[2].null)) {
        out->null = true;
        return IMDB_OK;
    }
    bool tz = a[1].type == IMDB_T_TIMESTAMPTZ;
    if (tz && n == 3 && !z && x_zone_named(env, &a[2], &z, e)) return e->code;
    if (tz && n == 2) z = env && env->zone ? env->zone : &imdb_tz_utc_zone; /* the session's zone */
    int64_t r;
    if (imdb_x_trunc(b->unit, tz, z, env, (int64_t)a[1].i, &r, NULL, NULL, e)) return e->code;
    out->i = r;
    return IMDB_OK;
}

int imdb_x_trunc_local(uint8_t unit, const struct imdb_tz *z, imdb_xenv *env, int64_t v, int64_t *out, int64_t *lo,
                       int64_t *hi, imdb_err *e)
{
    if (!z) z = &imdb_tz_utc_zone;
    int64_t olo, ohi, s, en;
    int64_t off = (int64_t)x_off_span(env, z, v, &olo, &ohi) * 1000000;
    if (ts_range(v + off, e)) return e->code; /* the wall clock itself, as AT TIME ZONE's result */
    unit_span(unit, v + off, &s, &en);
    *out = s; /* a TIMESTAMP: the wall clock's unit */
    *lo = olo > s - off ? olo : s - off;
    *hi = ohi < en - off ? ohi : en - off;
    return ts_range(s, e);
}
