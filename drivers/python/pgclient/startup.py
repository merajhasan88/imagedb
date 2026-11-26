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
