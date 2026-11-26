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
