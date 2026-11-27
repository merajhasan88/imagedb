"""N2a slice 3b: PostgreSQL's Python drivers against a PostgreSQL server or imagedb's front end (test-only).
  startup.py HOST psycopg|asyncpg            a connect a listener (dumpstart) records; the connect fails once it closes
  startup.py HOST psycopg|asyncpg connect    a session: SELECT 1, a bound parameter, the startup's settings (TimeZone,
                                             application_name), SHOW and the server's ParameterStatus, each printed
USER and PASSWORD from IMDB_PG_USER and IMDB_PG_PASSWORD (alice, pw by default). HOST a Unix socket's directory, or (step 2)
with IMDB_PG_PORT an address over TCP and TLS: IMDB_PG_CA the CA certificate (verify-full), IMDB_PG_CB psycopg's
channel_binding (require, prefer, disable; unset: libpq's own default; asyncpg has none)."""
import asyncio
import os
import ssl
import sys

host, which = sys.argv[1], sys.argv[2]
mode = sys.argv[3] if len(sys.argv) > 3 else "startup"
user = os.environ.get("IMDB_PG_USER", "alice")
password = os.environ.get("IMDB_PG_PASSWORD", "pw")
port = os.environ.get("IMDB_PG_PORT")
ca = os.environ.get("IMDB_PG_CA")
cb = os.environ.get("IMDB_PG_CB")  # unset: the driver's own default (none passed)

if which == "psycopg":
    import psycopg
    if mode == "startup":
        try:
            psycopg.connect(host=host, dbname="imagedb", user=user, password=password, connect_timeout=3)
        except Exception as e:  # the listener closes after the startup
            print("psycopg:", type(e).__name__)
    elif mode == "connect":
        kw = {}
        if port:
            kw = {"port": int(port), "sslmode": "verify-full", "sslrootcert": ca}
            if cb:
                kw["channel_binding"] = cb
        try:
            c = psycopg.connect(host=host, dbname="imagedb", user=user, password=password, connect_timeout=5,
                                application_name="psy-app", options="-c TimeZone=Asia/Tokyo", **kw)
        except Exception as e:
            print("psycopg refused: %s" % str(e).strip().splitlines()[-1])
            sys.exit(0)
        with c:
            if port:
                print("psycopg tls=%s" % c.pgconn.ssl_in_use)
            with c.cursor() as cur:
                cur.execute("SELECT 1 AS one")
                print("psycopg select=%s" % cur.fetchone()[0])
                cur.execute("SELECT CAST(%s AS TEXT) AS t", ("bound",))  # a parameter: the extended protocol
                print("psycopg param=%s" % cur.fetchone()[0])
                for n in ("TimeZone", "application_name", "DateStyle"):
                    cur.execute("SHOW " + n)
                    print("psycopg show %s=%s status=%s" % (n, cur.fetchone()[0], c.info.parameter_status(n)))
            c.rollback()
elif which == "asyncpg":
    import asyncpg

    async def go():
        if mode == "startup":
            try:
                await asyncpg.connect(host=host, database="imagedb", user=user, password=password, timeout=3)
            except Exception as e:
                print("asyncpg:", type(e).__name__)
            return
        if mode != "connect":
            return
        kw = {}
        if port:
            ctx = ssl.create_default_context(cafile=ca)  # verify-full: the certificate and its name or address
            kw = {"port": int(port), "ssl": ctx}
        try:
            c = await asyncpg.connect(host=host, database="imagedb", user=user, password=password, timeout=5,
                                      server_settings={"application_name": "apg-app", "TimeZone": "Europe/Oslo"}, **kw)
        except Exception as e:
            print("asyncpg refused: %s" % str(e).strip().splitlines()[-1])
            return
        try:
            if port:
                t = c._transport.get_extra_info("ssl_object")
                print("asyncpg tls=%s version=%s" % (t is not None, t.version() if t else "-"))
            print("asyncpg select=%s" % await c.fetchval("SELECT 1 AS one"))
            print("asyncpg param=%s" % await c.fetchval("SELECT CAST($1 AS TEXT) AS t", "bound"))
            for n in ("TimeZone", "application_name", "DateStyle"):
                print("asyncpg show %s=%s status=%s" % (n, await c.fetchval("SHOW " + n), getattr(c.get_settings(), n, None)))
        finally:
            await c.close()
    asyncio.run(go())

# slice 3b, the advisor's 09:14: each driver's own cancel of a long statement (a table big of 6,000 rows made by the
# runner): psycopg by cancel_safe (libpq 17's encrypted cancel) or cancel from a timer thread, asyncpg by wait_for's timeout;
# what each raises, then SELECT 1 on the same session
SLOW = "SELECT COUNT(*) FROM big AS a, big AS b WHERE a.v + b.v = -1"
if mode == "cancel" and which == "psycopg":
    import threading
    import time
    import psycopg
    kw = {}
    if port:
        kw = {"port": int(port), "sslmode": "verify-full", "sslrootcert": ca}
    c = psycopg.connect(host=host, dbname="imagedb", user=user, password=password, connect_timeout=5, autocommit=True, **kw)
    how = "cancel_safe" if hasattr(c, "cancel_safe") else "cancel"
    print("psycopg libpq=%s cancel_by=%s" % (psycopg.pq.version(), how))
    threading.Timer(1.0, getattr(c, how)).start()
    t0 = time.time()
    try:
        c.execute(SLOW)
        print("psycopg cancel=none (a result)")
    except Exception as e:
        print("psycopg cancel=%s %s" % (type(e).__name__, getattr(e, "sqlstate", None)))
    print("psycopg cancel_after=%s" % ("1 s or more" if time.time() - t0 >= 0.9 else "under 0.9 s"))
    print("psycopg after_cancel=%s" % c.execute("SELECT 1").fetchone()[0])
    c.close()
elif mode == "cancel" and which == "asyncpg":
    import time

    async def go2():
        kw = {}
        if port:
            kw = {"port": int(port), "ssl": ssl.create_default_context(cafile=ca)}
        c = await asyncpg.connect(host=host, database="imagedb", user=user, password=password, timeout=5, **kw)
        t0 = time.time()
        try:
            await asyncio.wait_for(c.fetchval(SLOW), timeout=1.0)
            print("asyncpg cancel=none (a result)")
        except Exception as e:
            print("asyncpg cancel=%s %s" % (type(e).__name__, getattr(e, "sqlstate", None)))
        print("asyncpg cancel_after=%s" % ("1 s or more" if time.time() - t0 >= 0.9 else "under 0.9 s"))
        t1 = time.time()
        print("asyncpg after_cancel=%s (in %s)" % (await c.fetchval("SELECT 1"), "under 5 s" if time.time() - t1 < 5 else "5 s or more"))
        await c.close()
    asyncio.run(go2())

# slice 3b's client survey (the advisor's 10:2x: what each driver sends at its defaults, logged by a postgres:14 with
# log_statement=all, then replayed against imagedb): each operation a line, its result or its error
def _say(drv, op, f):
    try:
        print("%s %s ok %s" % (drv, op, f()))
    except Exception as e:
        print("%s %s FAILED %s: %s" % (drv, op, type(e).__name__, str(e).strip().splitlines()[0][:160]))

if mode == "survey" and which == "psycopg":
    import datetime
    import decimal
    import uuid
    import psycopg
    kw = {"port": int(port), "sslmode": "verify-full", "sslrootcert": ca} if port else {}
    c = psycopg.connect(host=host, dbname="imagedb", user=user, password=password, connect_timeout=5, **kw)
    _say("psycopg", "create", lambda: (c.execute("CREATE TABLE sv_p (id BIGINT PRIMARY KEY, s TEXT, d NUMERIC(10,2), ts TIMESTAMPTZ, u UUID)"), c.commit()))
    _say("psycopg", "params", lambda: c.execute("SELECT %s, %s, %s", (1, "x", None)).fetchone())
    _say("psycopg", "insert_types", lambda: (c.execute("INSERT INTO sv_p VALUES (%s, %s, %s, %s, %s)", (1, "a", decimal.Decimal("1.25"),
         datetime.datetime(2026, 11, 26, 10, 0, tzinfo=datetime.timezone.utc), uuid.UUID(int=7))), c.commit()))
    _say("psycopg", "select_types", lambda: c.execute("SELECT * FROM sv_p").fetchall())
    _say("psycopg", "executemany", lambda: (c.cursor().executemany("INSERT INTO sv_p (id, s) VALUES (%s, %s)", [(k, "m%d" % k) for k in range(2, 12)]), c.commit()))
    def tx():
        with c.transaction():
            c.execute("INSERT INTO sv_p (id, s) VALUES (20, 'tx')")
            with c.transaction():  # a nested block: a SAVEPOINT
                c.execute("INSERT INTO sv_p (id, s) VALUES (21, 'sp')")
        return c.execute("SELECT COUNT(*) FROM sv_p").fetchone()
    _say("psycopg", "transaction_savepoint", tx)
    def named():
        with c.cursor(name="sv_cur") as cur:  # a server-side cursor: DECLARE
            cur.execute("SELECT id FROM sv_p ORDER BY id")
            return len(cur.fetchall())
    _say("psycopg", "server_cursor", named)
    try:
        c.rollback()
    except Exception as e:  # a refused SAVEPOINT name (imagedb: quoted names, BLOCKERS.md A) leaves psycopg's block state
        print("psycopg rollback %s: a new connection for the rest" % type(e).__name__)  # broken: the rest needs a session
        c.close()
        c = psycopg.connect(host=host, dbname="imagedb", user=user, password=password, connect_timeout=5, **kw)
    def copy_in():
        with c.cursor().copy("COPY sv_p (id, s) FROM STDIN") as cp:
            cp.write_row((100, "copied"))
        c.commit()
        return "1 row"
    _say("psycopg", "copy_from", copy_in)
    c.rollback()
    def copy_out():
        with c.cursor().copy("COPY sv_p TO STDOUT") as cp:
            return len(b"".join(bytes(x) for x in cp))
    _say("psycopg", "copy_to", copy_out)
    c.rollback()
    _say("psycopg", "typeinfo", lambda: psycopg.types.TypeInfo.fetch(c, "uuid"))
    _say("psycopg", "server_version", lambda: c.info.server_version)
    c.close()
elif mode == "survey" and which == "asyncpg":
    import datetime
    import decimal
    import uuid

    async def go3():
        kw = {"port": int(port), "ssl": ssl.create_default_context(cafile=ca)} if port else {}
        c = await asyncpg.connect(host=host, database="imagedb", user=user, password=password, timeout=5, **kw)
        async def say(op, coro):
            try:
                print("asyncpg %s ok %s" % (op, await coro))
            except Exception as e:
                print("asyncpg %s FAILED %s: %s" % (op, type(e).__name__, str(e).strip().splitlines()[0][:160]))
        await say("create", c.execute("CREATE TABLE sv_a (id BIGINT PRIMARY KEY, s TEXT, d NUMERIC(10,2), ts TIMESTAMPTZ, u UUID, j TEXT)"))
        await say("insert_types", c.execute("INSERT INTO sv_a VALUES ($1, $2, $3, $4, $5, $6)", 1, "a", decimal.Decimal("1.25"),
                  datetime.datetime(2026, 11, 26, 10, 0, tzinfo=datetime.timezone.utc), uuid.UUID(int=7), "{}"))
        await say("fetch_types", c.fetch("SELECT * FROM sv_a"))
        await say("executemany", c.executemany("INSERT INTO sv_a (id, s) VALUES ($1, $2)", [(k, "m%d" % k) for k in range(2, 12)]))
        async def tx():
            async with c.transaction():
                await c.execute("INSERT INTO sv_a (id, s) VALUES (20, 'tx')")
                async with c.transaction():  # nested: a SAVEPOINT
                    await c.execute("INSERT INTO sv_a (id, s) VALUES (21, 'sp')")
            return await c.fetchval("SELECT COUNT(*) FROM sv_a")
        await say("transaction_savepoint", tx())
        async def prep():
            st = await c.prepare("SELECT id, s FROM sv_a WHERE id = $1")
            return await st.fetchrow(1)
        await say("prepare", prep())
        await say("copy_records", c.copy_records_to_table("sv_a", records=[(200, "cp")], columns=["id", "s"]))
        await say("json_param", c.fetchval("SELECT CAST($1 AS TEXT)", '{"a": 1}'))
        await say("array", c.fetchval("SELECT $1::int[]", [1, 2]))
        await c.close()
    asyncio.run(go3())

# the advisor's 10:44 #4: what each driver raises for the errors clients act on (a unique violation, a foreign key's, a
# missing table, a serialization conflict between two SERIALIZABLE sessions): its class and its SQLSTATE
def _err(drv, op, f):
    try:
        f()
        print("%s %s no error" % (drv, op))
    except Exception as e:
        print("%s %s %s %s" % (drv, op, type(e).__name__, getattr(e, "sqlstate", None)))

if mode == "errors" and which == "psycopg":
    import psycopg
    kw = {"port": int(port), "sslmode": "verify-full", "sslrootcert": ca} if port else {}
    c = psycopg.connect(host=host, dbname="imagedb", user=user, password=password, connect_timeout=5, autocommit=True, **kw)
    c2 = psycopg.connect(host=host, dbname="imagedb", user=user, password=password, connect_timeout=5, autocommit=True, **kw)
    for st in ("CREATE TABLE er_p (id BIGINT PRIMARY KEY, v BIGINT)", "CREATE TABLE er_c (id BIGINT PRIMARY KEY, p BIGINT REFERENCES er_p (id))",
               "INSERT INTO er_p VALUES (1, 10), (2, 20)"):
        c.execute(st)
    _err("psycopg", "unique", lambda: c.execute("INSERT INTO er_p VALUES (1, 11)"))
    _err("psycopg", "foreign_key", lambda: c.execute("INSERT INTO er_c VALUES (1, 99)"))
    _err("psycopg", "missing_table", lambda: c.execute("SELECT * FROM er_nosuch"))
    def ser():
        c.execute("BEGIN ISOLATION LEVEL SERIALIZABLE")
        c2.execute("BEGIN ISOLATION LEVEL SERIALIZABLE")
        c.execute("SELECT SUM(v) FROM er_p").fetchone()
        c2.execute("SELECT SUM(v) FROM er_p").fetchone()
        c.execute("UPDATE er_p SET v = v + 1 WHERE id = 1")
        c2.execute("UPDATE er_p SET v = v + 1 WHERE id = 2")
        c.execute("COMMIT")
        c2.execute("COMMIT")
    _err("psycopg", "serialization", ser)
    for x in (c, c2):
        try:
            x.execute("ROLLBACK")
        except Exception:
            pass
    def aborted():
        c.execute("BEGIN")
        try:
            c.execute("SELECT * FROM er_nosuch")
        except Exception:
            pass
        c.execute("SELECT 1")
    _err("psycopg", "in_failed_block", aborted)
    c.close(), c2.close()
elif mode == "errors" and which == "asyncpg":
    import asyncpg
    async def go4():
        kw = {"port": int(port), "ssl": ssl.create_default_context(cafile=ca)} if port else {}
        c = await asyncpg.connect(host=host, database="imagedb", user=user, password=password, timeout=5, **kw)
        c2 = await asyncpg.connect(host=host, database="imagedb", user=user, password=password, timeout=5, **kw)
        async def err(op, coro):
            try:
                await coro
                print("asyncpg %s no error" % op)
            except Exception as e:
                print("asyncpg %s %s %s" % (op, type(e).__name__, getattr(e, "sqlstate", None)))
        for st in ("CREATE TABLE er_pa (id BIGINT PRIMARY KEY, v BIGINT)", "CREATE TABLE er_ca (id BIGINT PRIMARY KEY, p BIGINT REFERENCES er_pa (id))",
                   "INSERT INTO er_pa VALUES (1, 10), (2, 20)"):
            await c.execute(st)
        await err("unique", c.execute("INSERT INTO er_pa VALUES (1, 11)"))
        await err("foreign_key", c.execute("INSERT INTO er_ca VALUES (1, 99)"))
        await err("missing_table", c.fetch("SELECT * FROM er_nosuch"))
        async def ser():
            await c.execute("BEGIN ISOLATION LEVEL SERIALIZABLE")
            await c2.execute("BEGIN ISOLATION LEVEL SERIALIZABLE")
            await c.fetchval("SELECT SUM(v) FROM er_pa")
            await c2.fetchval("SELECT SUM(v) FROM er_pa")
            await c.execute("UPDATE er_pa SET v = v + 1 WHERE id = 1")
            await c2.execute("UPDATE er_pa SET v = v + 1 WHERE id = 2")
            await c.execute("COMMIT")
            await c2.execute("COMMIT")
        await err("serialization", ser())
        await c.close()
        await c2.close()
    asyncio.run(go4())

# s88 (J, the 11:14 review's 4): a TIMESTAMPTZ's text through psycopg (text results) under a session zone: LMT seconds,
# both sides of a DST change, the range's ends (1 BC west of UTC), a NULL, a RETURNING
if mode == "tz" and which == "psycopg":
    import psycopg
    kw = {"port": int(port), "sslmode": "verify-full", "sslrootcert": ca} if port else {}
    c = psycopg.connect(host=host, dbname="imagedb", user=user, password=password, connect_timeout=5, autocommit=True,
                        options="-c TimeZone=America/New_York", **kw)
    c.execute("CREATE TABLE tzp (id BIGINT PRIMARY KEY, z TIMESTAMPTZ)")
    c.execute("INSERT INTO tzp VALUES (1, '2026-03-08 06:59:59.5+00'), (2, '2026-03-08 07:00:00+00'), "
              "(3, '1850-01-01 00:00:00+00'), (4, NULL), (5, '9999-12-31 23:59:59.999999+00'), (6, '0001-01-01 00:00:00+00')")
    for i in range(1, 7):
        try:
            v = c.execute("SELECT z FROM tzp WHERE id = %s", (i,)).fetchone()[0]
            print("psycopg tz %d %s" % (i, v.isoformat() if v is not None else None))
        except Exception as e:
            print("psycopg tz %d %s" % (i, type(e).__name__))
    try:
        r = c.execute("INSERT INTO tzp VALUES (7, '2026-11-26 10:11:12.345678+00') RETURNING z").fetchone()[0]
        print("psycopg returning %s" % r.isoformat())
    except Exception as e:
        print("psycopg returning %s" % type(e).__name__)
    c.close()

# s88 (J, the 11:44 review's 5): the front end's new texts fed back as Bind text parameters (psycopg's str) into a
# TIMESTAMPTZ column: an offset with seconds, a BC suffix, a five-digit year, each read back as an instant
if mode == "tzin" and which == "psycopg":
    import psycopg
    kw = {"port": int(port), "sslmode": "verify-full", "sslrootcert": ca} if port else {}
    c = psycopg.connect(host=host, dbname="imagedb", user=user, password=password, connect_timeout=5, autocommit=True,
                        options="-c TimeZone=UTC", **kw)
    c.execute("CREATE TABLE tzi (id BIGINT PRIMARY KEY, z TIMESTAMPTZ)")
    texts = ["2026-03-08 01:59:59.5-05", "1849-12-31 19:03:58-04:56:02", "1850-01-01 05:53:28+05:53:28",
             "10000-01-01 05:29:59.999999+05:30", "0001-12-31 19:03:58-04:56:02 BC", "9999-12-31 18:59:59.999999-05"]
    for i, tx in enumerate(texts, 1):
        try:
            c.execute("INSERT INTO tzi VALUES (%s, %s)", (i, tx))
            v = c.execute("SELECT z FROM tzi WHERE id = %s", (i,)).fetchone()[0]
            print("psycopg tzin %d %s" % (i, v.isoformat()))
        except Exception as e:
            print("psycopg tzin %d %s %s" % (i, type(e).__name__, getattr(e, "sqlstate", None)))
    c.close()
