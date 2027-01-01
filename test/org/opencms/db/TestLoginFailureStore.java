/*
 * This library is part of OpenCms -
 * the Open Source Content Management System
 *
 * Copyright (c) Alkacon Software GmbH & Co. KG (https://www.alkacon.com)
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * Lesser General Public License for more details.
 *
 * For further information about Alkacon Software GmbH & Co. KG, please see the
 * company website: https://www.alkacon.com
 *
 * For further information about OpenCms, please see the
 * project website: https://www.opencms.org
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 */

package org.opencms.db;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Exercise real transactions and reopen a disk-backed database with no process-local counters. */
public class TestLoginFailureStore {

    private static final String USER = "shop/visitor";
    private static final String IP = "2001:db8::1";
    private CmsLoginFailureStore.Connections connections;

    @Test
    void concurrentFailures() throws Exception {

        var gate = new CountDownLatch(1);
        try (var executor = Executors.newFixedThreadPool(4)) {
            var results = new ArrayList<Future<CmsLoginFailureStore.Result>>();
            for (int i = 0; i < 10; i++) {
                String ip = "192.0.2." + i;
                results.add(executor.submit(() -> {
                    gate.await();
                    return new CmsLoginFailureStore(15, connections).failure(USER, ip, 5, 900000);
                }));
            }
            gate.countDown();
            int locks = 0;
            for (var result : results) {
                if (result.get(15, TimeUnit.SECONDS) == CmsLoginFailureStore.Result.ACCOUNT) {
                    locks++;
                }
            }
            assertEquals(1, locks);
        }
        var store = new CmsLoginFailureStore(15, connections);
        assertEquals(10, store.find(USER, IP, System.currentTimeMillis()).count());
    }

    @BeforeEach
    void create(@TempDir Path temp) throws Exception {

        String url = "jdbc:hsqldb:file:" + temp.resolve("locks") + ";hsqldb.tx=mvcc";
        connections = () -> DriverManager.getConnection(url, "SA", "");
        String schema = Files.readString(Path.of("webapp/WEB-INF/setupdata/database/hsqldb/create_tables.sql"));
        try (var db = connections.open(); var sql = db.createStatement()) {
            sql.execute(
                "CREATE TABLE CMS_USERS (USER_ID VARCHAR(36) PRIMARY KEY, USER_NAME VARCHAR(128), USER_OU VARCHAR(128))");
            sql.execute("INSERT INTO CMS_USERS VALUES ('1','visitor','/shop/'), ('2','visitor','/')");
            for (String ddl : schema.split(";")) {
                if (ddl.contains("CMS_LOGIN_FAILURES")) {
                    sql.execute(ddl);
                }
            }
        }
    }

    @Test
    void expiryAndSuccess() throws Exception {

        var store = new CmsLoginFailureStore(15, connections);
        store.failure(USER, IP, 2, 900000);
        store.failure(USER, IP, 2, 900000);
        store.reset(USER, "192.0.2.1", false);
        assertEquals(2, store.find(USER, IP, System.currentTimeMillis()).count());
        try (var db = connections.open(); var sql = db.createStatement()) {
            sql.executeUpdate("UPDATE CMS_LOGIN_FAILURES SET LOCKED_UNTIL=1");
        }
        assertEquals(CmsLoginFailureStore.Result.COUNTED, store.failure(USER, IP, 2, 900000));
        assertNull(store.find(USER, null, System.currentTimeMillis()));
        try (var db = connections.open(); var sql = db.createStatement()) {
            sql.executeUpdate("UPDATE CMS_LOGIN_FAILURES SET LAST_FAILURE=1");
        }
        assertEquals(CmsLoginFailureStore.Result.COUNTED, store.failure(USER, IP, 2, 900000));
        store.reset(USER, IP, false);
        assertEquals(CmsLoginFailureStore.Result.COUNTED, store.failure(USER, IP, 2, 900000));
    }

    @Test
    void failedPairUpdateRollsBackAccount() throws Exception {

        var store = new CmsLoginFailureStore(15, connections);
        assertThrows(SQLException.class, () -> store.failure(USER, "a".repeat(100), 5, 900000));
        try (var db = connections.open();
        var sql = db.createStatement();
        var rows = sql.executeQuery("SELECT COUNT(*) FROM CMS_LOGIN_FAILURES")) {
            assertTrue(rows.next());
            assertEquals(0, rows.getInt(1));
        }
    }

    @Test
    void restartAndUnlock() throws Exception {

        var first = new CmsLoginFailureStore(15, connections);
        first.failure(USER, IP, 2, 900000);
        shutdown();
        var second = new CmsLoginFailureStore(15, connections);
        assertEquals(CmsLoginFailureStore.Result.PAIR, second.failure(USER, IP, 2, 900000));
        shutdown();
        var third = new CmsLoginFailureStore(15, connections);
        var pair = third.find(USER, IP, System.currentTimeMillis());
        assertEquals(2, pair.count());
        assertNull(third.find(USER, IP, pair.until()));
        assertNull(third.find(USER, "192.0.2.1", System.currentTimeMillis()));
        assertEquals(CmsLoginFailureStore.Result.BLOCKED, third.failure(USER, IP, 2, 900000));
        assertEquals(pair, third.find(USER, IP, System.currentTimeMillis()));
        third.failure(USER, "192.0.2.1", 2, 900000);
        assertEquals(CmsLoginFailureStore.Result.ACCOUNT, third.failure(USER, "192.0.2.2", 2, 900000));
        shutdown();
        var restarted = new CmsLoginFailureStore(15, connections);
        long now = System.currentTimeMillis();
        assertEquals(4, restarted.find(USER, "192.0.2.3", now).count());
        assertNull(restarted.find("visitor", IP, now));
        restarted.reset(USER, IP, false);
        assertEquals(4, restarted.find(USER, "192.0.2.3", now).count());
        try (var db = connections.open(); var sql = db.createStatement()) {
            sql.executeUpdate("UPDATE CMS_USERS SET USER_NAME='renamed' WHERE USER_ID='1'");
        }
        assertEquals(4, restarted.find("shop/renamed", "192.0.2.3", now).count());
        restarted.reset("shop/renamed", null, true);
        assertNull(first.find("shop/renamed", null, now));
    }

    @AfterEach
    void shutdown() throws Exception {

        try (var db = connections.open(); var sql = db.createStatement()) {
            sql.execute("SHUTDOWN");
        }
    }
}
