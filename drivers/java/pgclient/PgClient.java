// N2a slice 3b: pgjdbc against a PostgreSQL server or imagedb's front end over TCP and TLS (test-only).
//   tls HOST PORT CA USER PASSWORD [CB]   a session (sslmode=verify-full, sslrootcert=CA; CB pgjdbc's channelBinding,
//                                         disable, prefer or require; unset: pgjdbc's own default): the server's version,
//                                         SELECT 1, a bound parameter, getTransactionIsolation and setTransactionIsolation
//                                         (SHOW and SET SESSION CHARACTERISTICS), setReadOnly in a transaction (BEGIN READ
//                                         ONLY: a write refused, 25006), isValid, the session's TimeZone; each printed as
//                                         name=value. A refused login prints its SQLState and message. CB then deep:
//                                         a PreparedStatement past prepareThreshold with typed values, a batch, a
//                                         query timeout (the advisor's 08:44); fetch (portals P1): a result past 16 MiB by
//                                         setFetchSize with autocommit off against the same read whole
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Properties;

public class PgClient {
    private static String one(Connection c, String sql) throws SQLException {
        try (Statement s = c.createStatement(); ResultSet r = s.executeQuery(sql)) {
            return r.next() ? r.getString(1) : "(no row)";
        }
    }

    /* the advisor's 08:44: a PreparedStatement past prepareThreshold (5: then a named server statement, binary results
     * by binaryTransfer's default), typed parameters and getters; a batch; a query timeout whose cancel the server closes */
    private static void deep(Connection c) {
        try { deep1(c); } catch (SQLException e) { System.out.println("pgjdbc deep_setup=" + e.getSQLState() + ": " + e.getMessage().split("\n")[0]); }
        try { deep2(c); } catch (SQLException e) { System.out.println("pgjdbc deep_insert=" + e.getSQLState() + ": " + e.getMessage().split("\n")[0]); }
        try { deep3(c); } catch (SQLException e) { System.out.println("pgjdbc deep_select=" + e.getSQLState() + ": " + e.getMessage().split("\n")[0]); }
        try { deep4(c); } catch (SQLException e) { System.out.println("pgjdbc deep_batch=" + e.getSQLState() + ": " + e.getMessage().split("\n")[0]); }
        try { deep5(c); } catch (SQLException e) { System.out.println("pgjdbc deep_timeout=" + e.getSQLState() + ": " + e.getMessage().split("\n")[0]); }
        try { deep6(c); } catch (SQLException e) { System.out.println("pgjdbc deep_types=" + e.getSQLState() + ": " + e.getMessage().split("\n")[0]); }
        deep7(c);
    }

    /* the advisor's 09:14: every other setter and its getter, past prepareThreshold (a named statement, binary results), a
     * NULL of each type; each row printed, its values as the getters give them */
    private static void deep6(Connection c) throws SQLException {
        try (Statement s = c.createStatement()) {
            s.executeUpdate("CREATE TABLE jt2 (id BIGINT PRIMARY KEY, dt DATE, tm TIME, b BOOLEAN, f DOUBLE PRECISION, bt BYTEA, "
                            + "u UUID, ldt TIMESTAMP, odt TIMESTAMPTZ, n INTEGER)");
        }
        try (PreparedStatement ins = c.prepareStatement("INSERT INTO jt2 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")) {
            for (int k = 1; k <= 12; k++) {
                ins.setLong(1, k);
                if (k == 12) {
                    for (int j = 2; j <= 10; j++) ins.setNull(j, java.sql.Types.NULL);
                } else {
                    ins.setDate(2, java.sql.Date.valueOf("2026-01-" + (10 + k)));
                    ins.setTime(3, java.sql.Time.valueOf("0" + (k % 10) + ":2" + (k % 10) + ":3" + (k % 10)));
                    ins.setBoolean(4, k % 2 == 0);
                    ins.setDouble(5, k / 3.0);
                    ins.setBytes(6, new byte[] {(byte) k, 0, (byte) 0xff, (byte) (k * 7)});
                    ins.setObject(7, java.util.UUID.fromString("00000000-0000-4000-8000-0000000000" + (10 + k)));
                    ins.setObject(8, java.time.LocalDateTime.of(2026, 2, k, 13, 14, 15, k * 1000000));
                    ins.setObject(9, java.time.OffsetDateTime.of(2026, 3, k, 16, 17, 18, 0, java.time.ZoneOffset.ofHours(k % 5)));
                    ins.setObject(10, k * 100, java.sql.Types.INTEGER);
                }
                ins.executeUpdate();
            }
        }
        StringBuilder sb = new StringBuilder();
        try (PreparedStatement q = c.prepareStatement("SELECT id, dt, tm, b, f, bt, u, ldt, odt, n FROM jt2 WHERE id = ?")) {
            for (int k = 1; k <= 12; k++) {
                q.setLong(1, k);
                try (ResultSet r = q.executeQuery()) {
                    if (!r.next()) continue;
                    byte[] bt = r.getBytes(6);
                    String hex = "";
                    if (bt != null) for (byte x : bt) hex += String.format("%02x", x);
                    java.time.OffsetDateTime o = r.getObject(9, java.time.OffsetDateTime.class);
                    sb.append(r.getLong(1)).append('/').append(r.getDate(2)).append('/').append(r.getTime(3)).append('/')
                      .append(r.getObject(4)).append('/').append(r.getObject(5)).append('/').append(bt == null ? "null" : hex).append('/')
                      .append(r.getObject(7)).append('/').append(r.getObject(8, java.time.LocalDateTime.class)).append('/')
                      .append(o == null ? "null" : o.toInstant().toString()).append('/').append(r.getObject(10)).append(k == 12 ? "" : " ");
                }
            }
        }
        System.out.println("pgjdbc deep_types=" + sb);
    }

    /* the advisor's 09:44: slice 2b's portal path by pgjdbc (setFetchSize with autocommit off: a named portal fetched in
     * parts), getGeneratedKeys, setTimestamp into a TIMESTAMPTZ read back by getTimestamp, then getSchema, getTables and
     * isNullable: each its answer or what it throws */
    private static String err(Exception e) {
        return e instanceof SQLException ? "ERROR " + ((SQLException) e).getSQLState() + ": " + e.getMessage().split("\n")[0]
                                         : "THROWS " + e.getClass().getSimpleName() + ": " + String.valueOf(e.getMessage()).split("\n")[0];
    }

    private static void deep7(Connection c) {
        try {
            c.setAutoCommit(false);
            long sum = 0, n = 0;
            try (PreparedStatement q = c.prepareStatement("SELECT id FROM big WHERE id <= ? ORDER BY id")) {
                q.setFetchSize(100);
                q.setLong(1, 2500);
                try (ResultSet r = q.executeQuery()) {
                    while (r.next()) { sum += r.getLong(1); n++; }
                }
            }
            c.commit();
            c.setAutoCommit(true);
            System.out.println("pgjdbc fetch=" + n + " rows, sum " + sum);
        } catch (Exception e) {
            System.out.println("pgjdbc fetch=" + err(e));
            try { c.rollback(); c.setAutoCommit(true); } catch (SQLException e2) { }
        }
        try (Statement s = c.createStatement()) {
            s.executeUpdate("CREATE TABLE gk (id BIGINT PRIMARY KEY, v TEXT)");
            try (PreparedStatement p = c.prepareStatement("INSERT INTO gk VALUES (?, ?)", Statement.RETURN_GENERATED_KEYS)) {
                p.setLong(1, 7);
                p.setString(2, "seven");
                p.executeUpdate();
                try (ResultSet k = p.getGeneratedKeys()) {
                    System.out.println("pgjdbc generated_keys=" + (k.next() ? k.getString(1) + "/" + k.getString(2) : "(none)"));
                }
            }
        } catch (Exception e) {
            System.out.println("pgjdbc generated_keys=" + err(e));
        }
        try (Statement s = c.createStatement()) {
            s.executeUpdate("CREATE TABLE tzt (id BIGINT PRIMARY KEY, z TIMESTAMPTZ)");
            java.sql.Timestamp ts = java.sql.Timestamp.valueOf("2026-11-26 10:11:12.345678");
            try (PreparedStatement p = c.prepareStatement("INSERT INTO tzt VALUES (?, ?)")) {
                p.setLong(1, 1);
                p.setTimestamp(2, ts);
                p.executeUpdate();
            }
            try (ResultSet r = s.executeQuery("SELECT z FROM tzt WHERE id = 1")) {
                java.sql.Timestamp back = r.next() ? r.getTimestamp(1) : null;
                System.out.println("pgjdbc timestamptz=" + back + " equal=" + ts.equals(back));
            }
        } catch (Exception e) {
            System.out.println("pgjdbc timestamptz=" + err(e));
        }
        try {
            System.out.println("pgjdbc schema=" + c.getSchema());
        } catch (Exception e) {
            System.out.println("pgjdbc schema=" + err(e));
        }
        try (ResultSet r = c.getMetaData().getTables(null, null, "gk", new String[] {"TABLE"})) {
            StringBuilder sb = new StringBuilder();
            while (r.next()) sb.append(r.getString("TABLE_SCHEM")).append('.').append(r.getString("TABLE_NAME")).append(' ');
            System.out.println("pgjdbc tables=" + sb.toString().trim());
        } catch (Exception e) {
            System.out.println("pgjdbc tables=" + err(e));
        }
        try (Statement s = c.createStatement(); ResultSet r = s.executeQuery("SELECT id, v FROM gk")) {
            java.sql.ResultSetMetaData m = r.getMetaData();
            System.out.println("pgjdbc nullable=" + m.isNullable(1) + "," + m.isNullable(2) + " (columnNoNulls 0, columnNullable 1)");
        } catch (Exception e) {
            System.out.println("pgjdbc nullable=" + err(e));
        }
    }

    /* slice 3b's client survey: pgjdbc's metadata and the usual operations an ORM makes, each its answer or its error */
    interface Op { Object run() throws Exception; }
    private static void say(String op, Op f) {
        try {
            System.out.println("pgjdbc " + op + " ok " + f.run());
        } catch (Exception e) {
            System.out.println("pgjdbc " + op + " FAILED " + err(e));
        }
    }

    private static String rows(ResultSet r, String... cols) throws SQLException {
        StringBuilder sb = new StringBuilder();
        int n = 0;
        while (r.next() && n++ < 6) {
            for (String col : cols) sb.append(r.getString(col)).append('/');
            sb.append(' ');
        }
        r.close();
        return sb.toString().trim();
    }

    private static void survey(Connection c) {
        say("create", () -> { try (Statement s = c.createStatement()) { return s.executeUpdate("CREATE TABLE sv_j (id BIGINT PRIMARY KEY, s VARCHAR(20) NOT NULL, d DECIMAL(10,2))"); } });
        say("schema", c::getSchema);
        say("catalogs", () -> rows(c.getMetaData().getCatalogs(), "TABLE_CAT"));
        say("schemas", () -> rows(c.getMetaData().getSchemas(), "TABLE_SCHEM"));
        say("tables", () -> rows(c.getMetaData().getTables(null, "public", "sv_%", new String[] {"TABLE"}), "TABLE_SCHEM", "TABLE_NAME"));
        say("columns", () -> rows(c.getMetaData().getColumns(null, "public", "sv_j", "%"), "COLUMN_NAME", "TYPE_NAME", "NULLABLE"));
        say("primary_keys", () -> rows(c.getMetaData().getPrimaryKeys(null, "public", "sv_j"), "COLUMN_NAME", "PK_NAME"));
        say("index_info", () -> rows(c.getMetaData().getIndexInfo(null, "public", "sv_j", false, false), "INDEX_NAME", "COLUMN_NAME"));
        say("type_info", () -> rows(c.getMetaData().getTypeInfo(), "TYPE_NAME"));
        say("savepoint", () -> {
            c.setAutoCommit(false);
            try (Statement s = c.createStatement()) {
                s.executeUpdate("INSERT INTO sv_j VALUES (1, 'a', 1.25)");
                java.sql.Savepoint sp = c.setSavepoint("sp1");
                s.executeUpdate("INSERT INTO sv_j VALUES (2, 'b', 2.5)");
                c.rollback(sp);
                c.commit();
                return one(c, "SELECT COUNT(*) FROM sv_j");
            } finally {
                c.setAutoCommit(true);
            }
        });
        say("batch_keys", () -> {
            try (PreparedStatement p = c.prepareStatement("INSERT INTO sv_j VALUES (?, ?, ?)", Statement.RETURN_GENERATED_KEYS)) {
                for (int k = 10; k < 13; k++) { p.setLong(1, k); p.setString(2, "k" + k); p.setBigDecimal(3, new java.math.BigDecimal("0.5")); p.addBatch(); }
                p.executeBatch();
                return rows(p.getGeneratedKeys(), "id");
            }
        });
        say("rs_metadata", () -> {
            try (Statement s = c.createStatement(); ResultSet r = s.executeQuery("SELECT id, s, d FROM sv_j")) {
                java.sql.ResultSetMetaData m = r.getMetaData();
                return m.getColumnTypeName(1) + "," + m.getColumnTypeName(2) + "," + m.getColumnTypeName(3) + " precision " + m.getPrecision(3)
                       + " scale " + m.getScale(3) + " nullable " + m.isNullable(2) + " table " + m.getTableName(1);
            }
        });
    }

    /* the advisor's 10:44 #4: what pgjdbc raises for the errors clients act on, its class and SQLSTATE */
    private static void errors(Connection c, Connection c2) {
        say("errors_setup", () -> {
            try (Statement s = c.createStatement()) {
                s.executeUpdate("CREATE TABLE er_pj (id BIGINT PRIMARY KEY, v BIGINT)");
                s.executeUpdate("CREATE TABLE er_cj (id BIGINT PRIMARY KEY, p BIGINT REFERENCES er_pj (id))");
                return s.executeUpdate("INSERT INTO er_pj VALUES (1, 10), (2, 20)");
            }
        });
        String[][] one = {{"unique", "INSERT INTO er_pj VALUES (1, 11)"}, {"foreign_key", "INSERT INTO er_cj VALUES (1, 99)"},
                          {"missing_table", "SELECT * FROM er_nosuch"}};
        for (String[] o : one) {
            try (Statement s = c.createStatement()) {
                s.execute(o[1]);
                System.out.println("pgjdbc " + o[0] + " no error");
            } catch (SQLException e) {
                System.out.println("pgjdbc " + o[0] + " " + e.getClass().getSimpleName() + " " + e.getSQLState());
            }
        }
        try {
            c.setAutoCommit(false); c2.setAutoCommit(false);
            c.setTransactionIsolation(Connection.TRANSACTION_SERIALIZABLE); c2.setTransactionIsolation(Connection.TRANSACTION_SERIALIZABLE);
            one(c, "SELECT SUM(v) FROM er_pj"); one(c2, "SELECT SUM(v) FROM er_pj");
            try (Statement s = c.createStatement()) { s.executeUpdate("UPDATE er_pj SET v = v + 1 WHERE id = 1"); }
            try (Statement s = c2.createStatement()) { s.executeUpdate("UPDATE er_pj SET v = v + 1 WHERE id = 2"); }
            c.commit();
            c2.commit();
            System.out.println("pgjdbc serialization no error");
        } catch (SQLException e) {
            System.out.println("pgjdbc serialization " + e.getClass().getSimpleName() + " " + e.getSQLState());
        }
    }

    /* s88 (J, the 11:14 review's 4): a TIMESTAMPTZ read by pgjdbc in the JVM's zone (its session's): each value by getString,
     * getTimestamp and getObject(OffsetDateTime), LMT seconds, a DST change, the range's ends, a NULL; RETURNING through
     * getGeneratedKeys */
    private static void tzcheck(Connection c) {
        try (Statement s = c.createStatement()) {
            s.executeUpdate("CREATE TABLE tzj (id BIGINT PRIMARY KEY, z TIMESTAMPTZ)");
            s.executeUpdate("INSERT INTO tzj VALUES (1, '2026-03-08 06:59:59.5+00'), (2, '2026-03-08 07:00:00+00'), "
                            + "(3, '1850-01-01 00:00:00+00'), (4, NULL), (5, '9999-12-31 23:59:59.999999+00'), (6, '0001-01-01 00:00:00+00')");
        } catch (SQLException e) {
            System.out.println("pgjdbc tz setup " + err(e));
            return;
        }
        for (int i = 1; i <= 6; i++) {
            try (PreparedStatement p = c.prepareStatement("SELECT z FROM tzj WHERE id = ?")) {
                p.setLong(1, i);
                try (ResultSet r = p.executeQuery()) {
                    r.next();
                    String st = r.getString(1);
                    java.sql.Timestamp ts = r.getTimestamp(1);
                    Object od = r.getObject(1, java.time.OffsetDateTime.class);
                    System.out.println("pgjdbc tz " + i + " string=" + st + " ts=" + ts + " ms=" + (ts == null ? "-" : ts.getTime() + "/" + ts.getNanos())
                                       + " odt=" + od);
                }
            } catch (Exception e) {
                System.out.println("pgjdbc tz " + i + " " + err(e));
            }
        }
        try (PreparedStatement p = c.prepareStatement("INSERT INTO tzj VALUES (7, ?)", Statement.RETURN_GENERATED_KEYS)) {
            p.setTimestamp(1, java.sql.Timestamp.valueOf("2026-11-26 10:11:12.345678"));
            p.executeUpdate();
            try (ResultSet k = p.getGeneratedKeys()) {
                k.next();
                System.out.println("pgjdbc returning string=" + k.getString(2) + " ts=" + k.getTimestamp(2));
            }
        } catch (Exception e) {
            System.out.println("pgjdbc returning " + err(e));
        }
    }

    private static void deep1(Connection c) throws SQLException {
        try (Statement s = c.createStatement()) {
            s.executeUpdate("CREATE TABLE jt (id BIGINT PRIMARY KEY, i INTEGER, d DECIMAL(10,2), ts TIMESTAMP, s TEXT)");
            s.executeUpdate("CREATE TABLE big (id BIGINT PRIMARY KEY, v BIGINT)");
        }
    }

    private static void deep2(Connection c) throws SQLException {
        try (PreparedStatement ins = c.prepareStatement("INSERT INTO jt VALUES (?, ?, ?, ?, ?)")) {
            for (int k = 1; k <= 12; k++) {
                ins.setLong(1, k);
                ins.setInt(2, k * 1000 - 7);
                ins.setBigDecimal(3, new java.math.BigDecimal(k + ".25").negate());
                ins.setTimestamp(4, java.sql.Timestamp.valueOf("2026-11-" + (10 + k) + " 12:34:56.789012"));
                ins.setString(5, "row " + k + " caf\u00e9");
                ins.executeUpdate();
            }
        }
    }

    private static void deep3(Connection c) throws SQLException {
        StringBuilder sb = new StringBuilder();
        try (PreparedStatement q = c.prepareStatement("SELECT id, i, d, ts, s FROM jt WHERE id = ?")) {
            for (int k = 1; k <= 12; k++) {
                q.setLong(1, k);
                try (ResultSet r = q.executeQuery()) {
                    if (r.next()) sb.append(r.getLong(1)).append('/').append(r.getInt(2)).append('/').append(r.getBigDecimal(3)).append('/')
                                   .append(r.getTimestamp(4)).append('/').append(r.getString(5)).append(k == 12 ? "" : " ");
                }
            }
        }
        System.out.println("pgjdbc deep_rows=" + sb);
    }

    private static void deep4(Connection c) throws SQLException {
        try (PreparedStatement b = c.prepareStatement("INSERT INTO big VALUES (?, ?)")) {
            for (int k = 1; k <= 6000; k++) {
                b.setLong(1, k);
                b.setLong(2, k % 97);
                b.addBatch();
            }
            int[] n = b.executeBatch();
            int sum = 0;
            for (int x : n) sum += x;
            System.out.println("pgjdbc batch=" + n.length + " rows=" + sum);
        }
        System.out.println("pgjdbc big=" + one(c, "SELECT COUNT(*) FROM big"));
    }

    private static void deep5(Connection c) throws SQLException {
        try (Statement s = c.createStatement()) {
            s.setQueryTimeout(1);
            long t0 = System.nanoTime();
            try (ResultSet r = s.executeQuery("SELECT COUNT(*) FROM big AS a, big AS b WHERE a.v + b.v = -1")) {
                System.out.println("pgjdbc timeout=none (a result: " + (r.next() ? r.getString(1) : "?") + ")");
            } catch (SQLException e) {
                System.out.println("pgjdbc timeout=" + e.getSQLState() + " (" + e.getMessage().split("\n")[0] + ")");
            }
            System.out.println("pgjdbc timeout_after_ms=" + ((System.nanoTime() - t0) / 1000000 > 900 ? "1000 or more" : "under 900"));
            System.out.println("pgjdbc after_timeout=" + one(c, "SELECT 1 AS one"));
        }
    }


    /* portals (P1, D40 #6): a result past 16 MiB (160,000 rows of 3 cells) read by setFetchSize with autocommit off (pgjdbc's
     * named portal, Executes of a row count) against the same read whole (fetch size 0): each read's row count and a hash
     * (FNV-1a) of every value's text */
    private static void fetch(Connection c) throws SQLException {
        try (Statement s = c.createStatement()) {
            s.executeUpdate("CREATE TABLE jf0 (id BIGINT PRIMARY KEY, v BIGINT)");
            s.executeUpdate("CREATE TABLE jf (id BIGINT PRIMARY KEY, v BIGINT)");
        }
        try (PreparedStatement ins = c.prepareStatement("INSERT INTO jf0 VALUES (?, ?)")) {
            for (int k = 0; k < 400; k++) {
                ins.setLong(1, k);
                ins.setLong(2, k % 7);
                ins.addBatch();
            }
            ins.executeBatch();
        }
        try (Statement s = c.createStatement()) {
            s.executeUpdate("INSERT INTO jf SELECT a.id * 1000 + b.id, a.v FROM jf0 AS a, jf0 AS b");
        }
        String q = "SELECT id, v, CAST('2026-03-08 06:59:59.5+00' AS TIMESTAMPTZ) AS z FROM jf ORDER BY id";
        for (int fs : new int[] {0, 1000, 33333}) {
            c.setAutoCommit(fs == 0);
            long n = 0, h = 0xcbf29ce484222325L;
            try (Statement s = c.createStatement()) {
                s.setFetchSize(fs);
                try (ResultSet r = s.executeQuery(q)) {
                    while (r.next()) {
                        n++;
                        for (int k = 1; k <= 3; k++) {
                            String v = r.getString(k);
                            for (byte b : (v == null ? "~" : v).getBytes(java.nio.charset.StandardCharsets.UTF_8))
                                h = (h ^ (b & 0xff)) * 0x100000001b3L;
                            h = (h ^ '|') * 0x100000001b3L;
                        }
                    }
                }
            } catch (SQLException e) {
                System.out.println("pgjdbc fetch_" + fs + "=" + e.getSQLState() + ": " + e.getMessage().split("\n")[0]);
                if (fs != 0) c.rollback();
                continue;
            }
            if (fs != 0) c.commit();
            System.out.println("pgjdbc fetch_" + fs + "=" + n + " rows, hash " + Long.toHexString(h));
        }
        c.setAutoCommit(true);
    }
    public static void main(String[] a) throws Exception {
        if (a.length < 6 || !a[0].equals("tls")) {
            System.out.println("usage: tls HOST PORT CA USER PASSWORD [CB]");
            System.exit(2);
        }
        String url = "jdbc:postgresql://" + a[1] + ":" + a[2] + "/imagedb";
        Properties p = new Properties();
        p.setProperty("user", a[4]);
        p.setProperty("password", a[5]);
        p.setProperty("sslmode", "verify-full");
        p.setProperty("sslrootcert", a[3]);
        p.setProperty("ApplicationName", "jdbc-app");
        if (a.length > 6) p.setProperty("channelBinding", a[6]);
        Connection c;
        try {
            c = DriverManager.getConnection(url, p);
        } catch (SQLException e) {
            System.out.println("pgjdbc refused: " + e.getSQLState() + ": " + e.getMessage().split("\n")[0]);
            return;
        }
        try (c) {
            System.out.println("pgjdbc version=" + c.getMetaData().getDatabaseProductVersion());
            System.out.println("pgjdbc select=" + one(c, "SELECT 1 AS one"));
            try (PreparedStatement ps = c.prepareStatement("SELECT CAST(? AS TEXT) AS t")) {
                ps.setString(1, "bound");
                try (ResultSet r = ps.executeQuery()) {
                    System.out.println("pgjdbc param=" + (r.next() ? r.getString(1) : "(no row)"));
                }
            }
            System.out.println("pgjdbc isolation=" + c.getTransactionIsolation());
            c.setTransactionIsolation(Connection.TRANSACTION_SERIALIZABLE);
            System.out.println("pgjdbc isolation_after=" + c.getTransactionIsolation());
            System.out.println("pgjdbc application_name=" + one(c, "SHOW application_name"));
            System.out.println("pgjdbc timezone=" + one(c, "SHOW TimeZone") + " (the JVM's " + java.util.TimeZone.getDefault().getID() + ")");
            c.setAutoCommit(false);
            c.setReadOnly(true);
            System.out.println("pgjdbc read_only=" + one(c, "SHOW transaction_read_only"));
            try (Statement s = c.createStatement()) {
                s.executeUpdate("CREATE TABLE jdbc_t (id BIGINT PRIMARY KEY)");
                System.out.println("pgjdbc write_in_read_only=taken");
            } catch (SQLException e) {
                System.out.println("pgjdbc write_in_read_only=" + e.getSQLState());
            }
            c.rollback();
            c.setReadOnly(false);
            c.setAutoCommit(true);
            System.out.println("pgjdbc valid=" + c.isValid(2));
            if (a.length > 7 && a[7].equals("deep")) deep(c);
            if (a.length > 7 && a[7].equals("survey")) survey(c);
            if (a.length > 7 && a[7].equals("tz")) tzcheck(c);
            if (a.length > 7 && a[7].equals("fetch")) fetch(c); /* portals P1 */
            if (a.length > 7 && a[7].equals("errors")) {
                try (Connection c2 = DriverManager.getConnection(url, p)) { errors(c, c2); }
            }
        }
    }
}
