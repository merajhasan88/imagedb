// N2a slice 3b: Npgsql against a PostgreSQL server or imagedb's front end (test-only).
//   startup HOST   a connect a listener (dumpstart) records
//   connect HOST   a session: SELECT 1, a bound parameter, SHOW of the startup's settings (Timezone, Application Name,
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
            using var c = new NpgsqlConnection(cs);
            c.Open();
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
        return 2;
    }
}
