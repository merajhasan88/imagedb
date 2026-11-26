"""N2a slice 3b: PostgreSQL's Python drivers against a PostgreSQL server or imagedb's front end (test-only).
  startup.py HOST psycopg|asyncpg            a connect a listener (dumpstart) records; the connect fails once it closes
  startup.py HOST psycopg|asyncpg connect    a session: SELECT 1, the startup's settings (TimeZone, application_name),
                                             SHOW and the server's ParameterStatus, each printed as name=value
USER and PASSWORD from IMDB_PG_USER and IMDB_PG_PASSWORD (alice, pw by default)."""
import asyncio
import os
import sys

host, which = sys.argv[1], sys.argv[2]
mode = sys.argv[3] if len(sys.argv) > 3 else "startup"
user = os.environ.get("IMDB_PG_USER", "alice")
password = os.environ.get("IMDB_PG_PASSWORD", "pw")

if which == "psycopg":
    import psycopg
    if mode == "startup":
        try:
            psycopg.connect(host=host, dbname="imagedb", user=user, password=password, connect_timeout=3)
        except Exception as e:  # the listener closes after the startup
            print("psycopg:", type(e).__name__)
    else:
        with psycopg.connect(host=host, dbname="imagedb", user=user, password=password, connect_timeout=5,
                             application_name="psy-app", options="-c TimeZone=Asia/Tokyo") as c:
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
        c = await asyncpg.connect(host=host, database="imagedb", user=user, password=password, timeout=5,
                                  server_settings={"application_name": "apg-app", "TimeZone": "Europe/Oslo"})
        try:
            print("asyncpg select=%s" % await c.fetchval("SELECT 1 AS one"))
            print("asyncpg param=%s" % await c.fetchval("SELECT CAST($1 AS TEXT) AS t", "bound"))
            for n in ("TimeZone", "application_name", "DateStyle"):
                print("asyncpg show %s=%s status=%s" % (n, await c.fetchval("SHOW " + n), getattr(c.get_settings(), n, None)))
        finally:
            await c.close()
    asyncio.run(go())
