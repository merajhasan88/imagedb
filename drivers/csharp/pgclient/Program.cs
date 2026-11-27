// N2a slice 3b: Npgsql against a PostgreSQL server or imagedb's front end (test-only).
//   startup HOST   a connect a listener (dumpstart) records
//   connect HOST   a session (HOST a socket directory, or with IMDB_PG_PORT an address over TCP and TLS: IMDB_PG_CA the
//                  CA certificate, VerifyFull; IMDB_PG_CB Channel Binding, unset Npgsql's own default): SELECT 1, a bound parameter, SHOW of the startup's settings (Timezone, Application Name,
//                  Options) and the server's ParameterStatus; type loading off (imagedb has no pg_type: deferred.md D40)
// USER and PASSWORD from IMDB_PG_USER and IMDB_PG_PASSWORD (alice, pw by default).
using System;
using Npgsql;

internal static class Program
{
    private static int Main(string[] args)
    {
        if (args.Length < 2) return 2;
        string mode = args[0], host = args[1];
        string user = Environment.GetEnvironmentVariable("IMDB_PG_USER") ?? "alice";
        string pw = Environment.GetEnvironmentVariable("IMDB_PG_PASSWORD") ?? "pw";
        var cs = $"Host={host};Username={user};Password={pw};Database=imagedb;Timeout=5;Pooling=false";
        if (mode == "startup") {
            try {
                using var c = new NpgsqlConnection(cs);
                c.Open();
            } catch (Exception e) {
                Console.WriteLine("npgsql: " + e.GetType().Name);
            }
            return 0;
        }
        if (mode == "connect") {
            cs += ";Server Compatibility Mode=NoTypeLoading;Application Name=npg-app;Timezone=America/Chicago;" +
                  "Options=-c extra_float_digits=2";
            string? port = Environment.GetEnvironmentVariable("IMDB_PG_PORT"); // step 2: TCP and TLS
            if (!string.IsNullOrEmpty(port))
            {
                cs += $";Port={port};SSL Mode=VerifyFull;Root Certificate={Environment.GetEnvironmentVariable("IMDB_PG_CA")}";
                string? cbv = Environment.GetEnvironmentVariable("IMDB_PG_CB"); // unset: Npgsql's own default
                if (cbv != null) cs += $";Channel Binding={cbv}";
            }
            using var c = new NpgsqlConnection(cs);
            try {
                c.Open();
            } catch (Exception e) {
                Console.WriteLine("npgsql refused: " + e.Message.Split('\n')[0]);
                return 0;
            }
            if (!string.IsNullOrEmpty(port)) Console.WriteLine("npgsql tls=True (SSL Mode=VerifyFull: TLS or no session)");
            using (var q = new NpgsqlCommand("SELECT 1 AS one", c)) Console.WriteLine("npgsql select=" + q.ExecuteScalar());
            using (var q = new NpgsqlCommand("SELECT CAST(@p AS TEXT) AS t", c)) {
                q.Parameters.AddWithValue("p", "bound");
                Console.WriteLine("npgsql param=" + q.ExecuteScalar());
            }
            foreach (var n in new[] { "TimeZone", "application_name", "DateStyle", "extra_float_digits" }) {
                using var q = new NpgsqlCommand("SHOW " + n, c);
                Console.WriteLine($"npgsql show {n}={q.ExecuteScalar()} status={c.PostgreSqlVersion}/{c.Timezone}");
            }
            return 0;
        }
        if (mode == "errors") { // the advisor's 10:44 #4: what Npgsql raises for the errors clients act on
            cs += ";Server Compatibility Mode=NoTypeLoading";
            string? ep = Environment.GetEnvironmentVariable("IMDB_PG_PORT");
            if (!string.IsNullOrEmpty(ep)) cs += $";Port={ep};SSL Mode=VerifyFull;Root Certificate={Environment.GetEnvironmentVariable("IMDB_PG_CA")}";
            using var c = new NpgsqlConnection(cs);
            using var c2 = new NpgsqlConnection(cs);
            c.Open();
            c2.Open();
            void Run(NpgsqlConnection k, string sql) { using var q = new NpgsqlCommand(sql, k); q.ExecuteNonQuery(); }
            void Err(string op, Action f) {
                try { f(); Console.WriteLine("npgsql " + op + " no error"); }
                catch (Exception e) {
                    string st = e is PostgresException pe ? pe.SqlState : "-";
                    Console.WriteLine("npgsql " + op + " " + e.GetType().Name + " " + st + (e is NpgsqlException ne ? " transient=" + ne.IsTransient : ""));
                }
            }
            Run(c, "CREATE TABLE er_pn (id BIGINT PRIMARY KEY, v BIGINT)");
            Run(c, "CREATE TABLE er_cn (id BIGINT PRIMARY KEY, p BIGINT REFERENCES er_pn (id))");
            Run(c, "INSERT INTO er_pn VALUES (1, 10), (2, 20)");
            Err("unique", () => Run(c, "INSERT INTO er_pn VALUES (1, 11)"));
            Err("foreign_key", () => Run(c, "INSERT INTO er_cn VALUES (1, 99)"));
            Err("missing_table", () => Run(c, "SELECT * FROM er_nosuch"));
            Err("serialization", () => {
                Run(c, "BEGIN ISOLATION LEVEL SERIALIZABLE"); Run(c2, "BEGIN ISOLATION LEVEL SERIALIZABLE");
                Run(c, "SELECT SUM(v) FROM er_pn"); Run(c2, "SELECT SUM(v) FROM er_pn");
                Run(c, "UPDATE er_pn SET v = v + 1 WHERE id = 1"); Run(c2, "UPDATE er_pn SET v = v + 1 WHERE id = 2");
                Run(c, "COMMIT"); Run(c2, "COMMIT");
            });
            return 0;
        }
        if (mode == "survey") { // slice 3b's client survey: Npgsql at its defaults (type loading on), then the usual operations
            string? sp = Environment.GetEnvironmentVariable("IMDB_PG_PORT");
            string tls = string.IsNullOrEmpty(sp) ? "" : $";Port={sp};SSL Mode=VerifyFull;Root Certificate={Environment.GetEnvironmentVariable("IMDB_PG_CA")}";
            void Say(string op, Func<object?> f) {
                try { Console.WriteLine("npgsql " + op + " ok " + f()); }
                catch (Exception e) { Console.WriteLine("npgsql " + op + " FAILED " + e.GetType().Name + ": " + e.Message.Split('\n')[0]); }
            }
            Say("open_type_loading", () => { using var c0 = new NpgsqlConnection(cs + tls); c0.Open(); return c0.PostgreSqlVersion; });
            using var c = new NpgsqlConnection(cs + tls + ";Server Compatibility Mode=NoTypeLoading");
            c.Open();
            Say("create", () => new NpgsqlCommand("CREATE TABLE sv_n (id BIGINT PRIMARY KEY, s TEXT, d NUMERIC(10,2), ts TIMESTAMPTZ, u UUID)", c).ExecuteNonQuery());
            Say("insert_types", () => {
                using var q = new NpgsqlCommand("INSERT INTO sv_n VALUES (@a, @b, @c, @d, @e)", c);
                q.Parameters.AddWithValue("a", 1L); q.Parameters.AddWithValue("b", "a"); q.Parameters.AddWithValue("c", 1.25m);
                q.Parameters.AddWithValue("d", new DateTime(2026, 11, 26, 10, 0, 0, DateTimeKind.Utc)); q.Parameters.AddWithValue("e", Guid.Parse("00000000-0000-0000-0000-000000000007"));
                return q.ExecuteNonQuery();
            });
            Say("select_types", () => {
                using var q = new NpgsqlCommand("SELECT id, s, d, ts, u FROM sv_n", c);
                using var r = q.ExecuteReader();
                r.Read();
                return r.GetInt64(0) + "/" + r.GetString(1) + "/" + r.GetDecimal(2) + "/" + r.GetDateTime(3).ToString("o") + "/" + r.GetGuid(4);
            });
            Say("transaction_savepoint", () => {
                using var tx = c.BeginTransaction();
                new NpgsqlCommand("INSERT INTO sv_n (id, s) VALUES (20, 'tx')", c, tx).ExecuteNonQuery();
                tx.Save("sp1");
                new NpgsqlCommand("INSERT INTO sv_n (id, s) VALUES (21, 'sp')", c, tx).ExecuteNonQuery();
                tx.Rollback("sp1");
                tx.Commit();
                return new NpgsqlCommand("SELECT COUNT(*) FROM sv_n", c).ExecuteScalar();
            });
            Say("batch", () => {
                using var b = new NpgsqlBatch(c);
                for (int k = 30; k < 33; k++) b.BatchCommands.Add(new NpgsqlBatchCommand($"INSERT INTO sv_n (id, s) VALUES ({k}, 'b')"));
                return b.ExecuteNonQuery();
            });
            Say("binary_copy", () => {
                using var w = c.BeginBinaryImport("COPY sv_n (id, s) FROM STDIN (FORMAT BINARY)");
                w.StartRow(); w.Write(100L); w.Write("copied");
                return w.Complete();
            });
            Say("text_export", () => { using var r = c.BeginTextExport("COPY sv_n TO STDOUT"); return r.ReadToEnd().Length; });
            return 0;
        }
        if (mode == "cancel") { // slice 3b: Npgsql's own cancel, CommandTimeout 1 s (a table big of 6,000 rows made by the runner)
            cs += ";Server Compatibility Mode=NoTypeLoading";
            string? port = Environment.GetEnvironmentVariable("IMDB_PG_PORT");
            if (!string.IsNullOrEmpty(port)) cs += $";Port={port};SSL Mode=VerifyFull;Root Certificate={Environment.GetEnvironmentVariable("IMDB_PG_CA")}";
            using var c = new NpgsqlConnection(cs);
            c.Open();
            var t0 = DateTime.UtcNow;
            try {
                using var q = new NpgsqlCommand("SELECT COUNT(*) FROM big AS a, big AS b WHERE a.v + b.v = -1", c);
                q.CommandTimeout = 1;
                Console.WriteLine("npgsql cancel=none (" + q.ExecuteScalar() + ")");
            } catch (Exception e) {
                string st = e is PostgresException pe ? pe.SqlState : (e.InnerException is PostgresException ie ? ie.SqlState : "-");
                Console.WriteLine("npgsql cancel=" + e.GetType().Name + " " + st + " inner=" + (e.InnerException?.GetType().Name ?? "-"));
            }
            Console.WriteLine("npgsql cancel_after=" + ((DateTime.UtcNow - t0).TotalSeconds >= 0.9 ? "1 s or more" : "under 0.9 s"));
            Console.WriteLine("npgsql state=" + c.State);
            if (c.State == System.Data.ConnectionState.Open) {
                using var q2 = new NpgsqlCommand("SELECT 1", c);
                Console.WriteLine("npgsql after_cancel=" + q2.ExecuteScalar());
            }
            return 0;
        }
        return 2;
    }
}
