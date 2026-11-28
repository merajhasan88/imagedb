#!/bin/sh
# make lint's check (s90, L1): an inner failure passed outward keeps its condition. A call of the form
#   imdb_fail(E, X.code, "...", ..., X.msg)    (or X->code ... X->msg)
# formats the inner error's words under its code and drops its condition (imdb_err.cond, PostgreSQL's SQLSTATE at the v3
# front end); imdb_fail_from(E, &X, "...", ...) keeps both. The check reads one line a call, as the calls are written;
# a call spread over lines with both on other lines than its first is the reviewer's (t_sql's sql_conditions and t_server's
# server_pg_errors hold the common sites by their SQLSTATEs).
status=0
for f in "$@"; do
    awk -v f="$f" '
    /imdb_fail\(/ {
        line = $0
        while (match(line, /imdb_fail\([^,]+, *[A-Za-z_][A-Za-z0-9_]*(\.|->)code *,/)) {
            call = substr(line, RSTART, RLENGTH)
            rest = substr(line, RSTART + RLENGTH)
            v = call
            sub(/^imdb_fail\([^,]+, */, "", v)
            sub(/(\.|->)code *,$/, "", v)
            if (index(rest, v ".msg") || index(rest, v "->msg")) {
                printf "%s:%d: an inner error passed outward by imdb_fail drops its condition: imdb_fail_from (util.h)\n", f, NR
                bad = 1
            }
            line = rest
        }
    }
    END { exit bad }' "$f" || status=1
done
exit $status
