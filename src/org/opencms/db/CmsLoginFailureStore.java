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

import org.opencms.main.OpenCms;
import org.opencms.security.CmsOrganizationalUnit;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicLong;

/** Durable login counters. Each account has a total (*) and one row per failing address. */
final class CmsLoginFailureStore {

    @FunctionalInterface
    interface Connections {

        Connection open() throws SQLException;
    }

    enum Result {
        COUNTED, PAIR, ACCOUNT, BLOCKED
    }

    private static final String ACCOUNT = "*";
    private static final String USER = "SELECT USER_ID FROM CMS_USERS WHERE USER_NAME=? AND USER_OU=?";
    private static final String BY_USER = " WHERE USER_ID=(" + USER + ")";
    private static final String BY_KEY = " WHERE USER_ID=? AND IP_ADDRESS=?";

    private final Connections connections;
    private final long idleMillis;

    private final AtomicLong nextCleanup = new AtomicLong();

    CmsLoginFailureStore(int minutes) {

        this(minutes, () -> OpenCms.getSqlManager().getUserConnection());
    }

    CmsLoginFailureStore(int minutes, Connections connections) {

        this.connections = connections;
        idleMillis = Duration.ofMinutes(Math.max(60L, minutes + 1L)).toMillis();
    }

    private static String address(String ip) {

        return ip == null || ip.isBlank() || ACCOUNT.equals(ip) ? "unknown" : ip;
    }

    private static void bindUser(PreparedStatement sql, String user) throws SQLException {

        String name = CmsOrganizationalUnit.removeLeadingSeparator(user);
        sql.setString(1, CmsOrganizationalUnit.getSimpleName(name));
        sql.setString(2, "/" + CmsOrganizationalUnit.getParentFqn(name));
    }

    private static String userId(Connection db, String user) throws SQLException {

        try (PreparedStatement sql = db.prepareStatement(USER)) {
            bindUser(sql, user);
            try (var rows = sql.executeQuery()) {
                if (!rows.next()) {
                    throw new SQLException("Unable to resolve login account");
                }
                return rows.getString(1);
            }
        }
    }

    /** Both counters commit together. Retry a competing first insert or transaction conflict. */
    Result failure(String user, String ip, int limit, long duration) throws SQLException {

        for (int attempt = 0;; attempt++) {
            try (Connection db = connections.open()) {
                db.setAutoCommit(false);
                try {
                    String id = userId(db, user);
                    long now = System.currentTimeMillis();
                    cleanup(db, now);
                    // Always take the account row first, even for attempts from different addresses.
                    Result account = increment(db, id, ACCOUNT, 2L * limit, duration, now);
                    Result pair = account == Result.BLOCKED
                    ? Result.BLOCKED
                    : increment(db, id, address(ip), limit, duration, now);
                    if (pair == Result.BLOCKED) {
                        db.rollback();
                        return Result.BLOCKED;
                    }
                    db.commit();
                    return account == Result.ACCOUNT ? account : pair;
                } catch (SQLException | RuntimeException e) {
                    db.rollback();
                    throw e;
                }
            } catch (SQLException e) {
                String state = e.getSQLState();
                if (attempt >= 4 || state == null || !(state.startsWith("23") || state.startsWith("40"))) {
                    throw e;
                }
            }
        }
    }

    /** Null address selects any active lock for the administrative user list. */
    Lock find(String user, String ip, long now) throws SQLException {

        String query = "SELECT FAILURE_COUNT, LOCKED_UNTIL FROM CMS_LOGIN_FAILURES"
            + BY_USER
            + " AND LOCKED_UNTIL>?"
            + (ip == null ? "" : " AND IP_ADDRESS IN ('*',?)")
            + " ORDER BY LOCKED_UNTIL DESC";
        try (Connection db = connections.open(); PreparedStatement sql = db.prepareStatement(query)) {
            bindUser(sql, user);
            sql.setLong(3, now);
            if (ip != null) {
                sql.setString(4, address(ip));
            }
            try (var rows = sql.executeQuery()) {
                return rows.next() ? new Lock(rows.getInt(1), rows.getLong(2)) : null;
            }
        }
    }

    record Lock(int count, long until) {}

    void reset(String user, String ip, boolean admin) throws SQLException {

        String query = "DELETE FROM CMS_LOGIN_FAILURES"
            + BY_USER
            + (admin ? "" : " AND IP_ADDRESS IN ('*',?) AND LOCKED_UNTIL<=?");
        try (Connection db = connections.open(); PreparedStatement sql = db.prepareStatement(query)) {
            bindUser(sql, user);
            if (!admin) {
                sql.setString(3, address(ip));
                sql.setLong(4, System.currentTimeMillis());
            }
            sql.executeUpdate();
        }
    }

    /** Expiry is enforced on access even if no cleanup has run. */
    private void cleanup(Connection db, long now) throws SQLException {

        long next = nextCleanup.get();
        if (now >= next && nextCleanup.compareAndSet(next, now + Duration.ofHours(1).toMillis())) {
            try (
            var sql = db.prepareStatement("DELETE FROM CMS_LOGIN_FAILURES WHERE LAST_FAILURE<? AND LOCKED_UNTIL<=?")) {
                sql.setLong(1, now - idleMillis);
                sql.setLong(2, now);
                sql.executeUpdate();
            }
        }
    }

    private Result increment(Connection db, String id, String ip, long threshold, long duration, long now)
    throws SQLException {

        // A write serializes concurrent increments on all supported databases.
        boolean exists;
        try (var sql = db.prepareStatement("UPDATE CMS_LOGIN_FAILURES SET FAILURE_COUNT=FAILURE_COUNT+1" + BY_KEY)) {
            sql.setString(1, id);
            sql.setString(2, ip);
            exists = sql.executeUpdate() == 1;
        }
        int count = 1;
        if (exists) {
            try (var sql = db.prepareStatement(
                "SELECT FAILURE_COUNT, LAST_FAILURE, LOCKED_UNTIL FROM CMS_LOGIN_FAILURES" + BY_KEY)) {
                sql.setString(1, id);
                sql.setString(2, ip);
                try (var rows = sql.executeQuery()) {
                    if (!rows.next()) {
                        throw new SQLException("Login counter disappeared");
                    }
                    long until = rows.getLong(3);
                    if (until > now) {
                        return Result.BLOCKED;
                    }
                    if (until == 0 && now - rows.getLong(2) < idleMillis) {
                        count = rows.getInt(1);
                    }
                }
            }
        }
        boolean locked = count >= threshold;
        String query = exists
        ? "UPDATE CMS_LOGIN_FAILURES SET FAILURE_COUNT=?, LAST_FAILURE=?, LOCKED_UNTIL=?" + BY_KEY
        : "INSERT INTO CMS_LOGIN_FAILURES (FAILURE_COUNT,LAST_FAILURE,LOCKED_UNTIL,USER_ID,IP_ADDRESS) VALUES (?,?,?,?,?)";
        try (var sql = db.prepareStatement(query)) {
            sql.setInt(1, count);
            sql.setLong(2, now);
            sql.setLong(3, locked ? now + duration : 0);
            sql.setString(4, id);
            sql.setString(5, ip);
            sql.executeUpdate();
        }
        return locked ? (ACCOUNT.equals(ip) ? Result.ACCOUNT : Result.PAIR) : Result.COUNTED;
    }
}
