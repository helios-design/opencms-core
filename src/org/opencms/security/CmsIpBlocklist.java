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
 * For further information about Alkacon Software, please see the
 * company website: https://www.alkacon.com
 *
 * For further information about OpenCms, please see the
 * project website: https://www.opencms.org
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 */

package org.opencms.security;

import org.opencms.file.CmsObject;
import org.opencms.main.CmsLog;
import org.opencms.main.OpenCms;

import java.sql.Connection;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

import org.apache.commons.logging.Log;

import com.google.common.net.InetAddresses;

/** Persistent restrictions on password authentication and recovery. */
public final class CmsIpBlocklist {

    /** The database modification timestamp also serves as the optimistic edit version. */
    public record Rule(
        String id,
        String address,
        int prefix,
        String reason,
        boolean enabled,
        long created,
        long expires,
        long modified,
        String creator,
        String editor)
    implements java.io.Serializable {

        public String network() {

            return address + "/" + prefix;
        }

        public boolean active(long now) {

            return enabled && (expires == 0 || expires > now);
        }
    }

    private record Match(CmsIpNetwork network, Rule rule) {}

    private record Snapshot(List<Rule> rules, List<Match> matches) {}

    private static final Log LOG = CmsLog.getLog(CmsIpBlocklist.class);
    private static final String COLUMNS = "BLOCK_ID, IP_ADDRESS, PREFIX_LENGTH, REASON, ENABLED, DATE_CREATED, "
        + "DATE_EXPIRES, DATE_MODIFIED, CREATED_BY, MODIFIED_BY";
    public static final String AUTOMATIC_ACTOR = "00000000-0000-0000-0000-000000000000";
    private final boolean enabled;
    private final CmsWorkplaceAccess allowlist;
    final boolean automatic;
    final long automaticDuration;
    final int refreshSeconds;
    private volatile Snapshot snapshot;
    private String pool;

    CmsIpBlocklist(
        boolean enabled,
        int refreshSeconds,
        boolean automatic,
        long duration,
        CmsWorkplaceAccess allowlist) {

        this.automatic = enabled && automatic;
        automaticDuration = duration;
        this.allowlist = allowlist;

        this.enabled = enabled;
        this.refreshSeconds = refreshSeconds;
    }

    /** Called once per OpenCms lifecycle, after the user database pool is available. */
    public synchronized void start(ScheduledExecutorService executor, String userPool) {

        if (!enabled || pool != null) {
            return;
        }
        pool = userPool;
        reload();
        executor.scheduleWithFixedDelay(this::reload, refreshSeconds, refreshSeconds, TimeUnit.SECONDS);
    }

    public boolean enabled() {

        return enabled;
    }

    /** No account lookups, rate counters or password hashing for denied requests. */
    public void checkLogin(String user, String ip) throws CmsAuthentificationException {

        if (denied("blocked_ip_login", user, ip)) {
            throw new CmsAuthentificationException(Messages.get().container(Messages.ERR_LOGIN_FAILED_2, user, ip));
        }
    }

    public boolean resetTokenAllowed(String user, String ip) {

        return !denied("blocked_ip_reset_token", user, ip);
    }

    boolean resetAllowed(String user, String ip) {

        return !denied("blocked_ip_password_reset", user, ip);
    }

    public List<Rule> list(CmsObject cms, boolean refresh) throws CmsRoleViolationException {

        authorize(cms);
        if (refresh && !reload()) {
            throw new IllegalStateException("Could not refresh the IP blocklist. Check the OpenCms log.");
        }
        return current().rules();
    }

    /** Matches are ordered from the most specific to the broadest. */
    public List<Rule> test(CmsObject cms, String ip) throws CmsRoleViolationException {

        authorize(cms);
        if (!InetAddresses.isInetAddress(ip.trim()) || ip.contains("%")) {
            throw new IllegalArgumentException("Enter one IPv4 or IPv6 address.");
        }
        byte[] address = InetAddresses.forString(ip.trim()).getAddress();
        long now = System.currentTimeMillis();
        return current().matches().stream().filter(m -> m.rule.active(now) && m.network.contains(address)).map(
            Match::rule).toList();
    }

    public static String normalized(String input) {

        CmsIpNetwork range = network(input);
        return range.address() + "/" + range.prefix();
    }

    public static boolean broad(String input) {

        return broad(network(input));
    }

    private static boolean broad(CmsIpNetwork network) {

        return network.prefix() < (network.bytes().length == 4 ? 16 : 48);
    }

    /** Only the client of the current HTTP request can be automatically blocked. */
    synchronized boolean autoBlock(String ip, String reason) {

        if (!automatic
            || snapshot == null
            || ip == null
            || !ip.equals(CmsHeliosSecurityFilter.clientIp())
            || !InetAddresses.isInetAddress(ip)
            || (allowlist != null && allowlist.allows(ip))) {
            return false;
        }
        var address = InetAddresses.forString(ip);
        if (address.isLoopbackAddress() || address.isAnyLocalAddress() || address.isMulticastAddress()) {
            return false;
        }
        String host = InetAddresses.toAddrString(address);
        int prefix = address.getAddress().length * 8;
        long now = System.currentTimeMillis();
        for (Match match : snapshot.matches) {
            if (match.rule.active(now) && match.network.contains(address.getAddress())) {
                return true;
            }
        }
        Rule previous = snapshot.rules.stream().filter(
            r -> r.prefix == prefix && r.address.equals(host)).findFirst().orElse(null);
        // Preserve manual rules, including paused entries and administrator edits.
        if (previous != null && (!previous.enabled || !AUTOMATIC_ACTOR.equals(previous.editor))) {
            return false;
        }
        Rule rule = new Rule(
            previous == null ? UUID.randomUUID().toString() : previous.id,
            host,
            prefix,
            reason,
            true,
            previous == null ? now : previous.created,
            now + automaticDuration,
            now,
            AUTOMATIC_ACTOR,
            AUTOMATIC_ACTOR);
        try {
            write(previous, rule);
        } catch (SQLException | IllegalStateException e) {
            // A concurrent node may already have inserted or renewed this address.
            if (reload()
                && snapshot.rules.stream().anyMatch(
                    r -> r.prefix == prefix && r.address.equals(host) && !r.equals(previous))) {
                return snapshot.rules.stream().anyMatch(
                    r -> r.prefix == prefix && r.address.equals(host) && r.active(now));
            }
            LOG.error("Could not save an automatic IP block.", e);
            CmsSecurityIncidentLog.report("ip_blocklist_auto_failed", null, host, reason);
            return false;
        }
        CmsSecurityIncidentLog.report(
            "ip_blocklist_auto_added",
            null,
            host,
            rule.id + " " + rule.network() + " " + reason + " until " + Instant.ofEpochMilli(rule.expires));
        return true;
    }

    /** A null previous rule means insert. All checks also run for re-enabling and editing. */
    public synchronized void save(
        CmsObject cms,
        Rule previous,
        String input,
        String reason,
        boolean active,
        long expires,
        boolean confirmed)
    throws CmsSecurityException, SQLException {

        authorize(cms);
        CmsHeliosSecurityFilter.requireRecentLogin();
        CmsIpNetwork network = network(input);
        String ip = client(cms);
        if (active && network.contains(InetAddresses.forString(ip).getAddress())) {
            throw new IllegalArgumentException("This network contains your current IP address.");
        }
        if (active && broad(network) && !confirmed) {
            throw new IllegalArgumentException("Confirm the large network before enabling this rule.");
        }
        String text = reason.strip();
        if (text.isEmpty() || text.length() > 500 || text.chars().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("Enter a single-line reason of 1 to 500 characters.");
        }
        long now = System.currentTimeMillis();
        if (expires != 0 && expires <= now && (active || previous == null || previous.expires != expires)) {
            throw new IllegalArgumentException("Choose a future expiration date.");
        }
        String actor = cms.getRequestContext().getCurrentUser().getId().toString();
        String id = previous == null ? UUID.randomUUID().toString() : previous.id;
        String normalized = network.address();
        if (current().rules.stream().anyMatch(
            r -> r.address.equals(normalized) && r.prefix == network.prefix() && !r.id.equals(id))) {
            throw new IllegalArgumentException("This address or network is already listed.");
        }
        Rule rule = new Rule(
            id,
            normalized,
            network.prefix(),
            text,
            active,
            previous == null ? now : previous.created,
            expires,
            previous == null ? now : Math.max(now, previous.modified + 1),
            previous == null ? actor : previous.creator,
            actor);
        write(previous, rule);
        String event = previous == null
        ? "ip_blocklist_added"
        : previous.enabled && !active ? "ip_blocklist_disabled" : "ip_blocklist_modified";
        audit(cms, ip, event, rule);
    }

    public synchronized void delete(CmsObject cms, Rule rule) throws CmsSecurityException, SQLException {

        authorize(cms);
        CmsHeliosSecurityFilter.requireRecentLogin();
        String ip = client(cms);
        write(rule, null);
        audit(cms, ip, "ip_blocklist_deleted", rule);
    }

    private static void audit(CmsObject cms, String ip, String event, Rule rule) {

        CmsSecurityIncidentLog.report(
            event,
            cms.getRequestContext().getCurrentUser().getName(),
            ip,
            rule.id
                + " "
                + rule.network()
                + (!rule.enabled
                ? " disabled"
                : rule.expires == 0 ? " permanent" : " until " + Instant.ofEpochMilli(rule.expires)));
    }

    private static String client(CmsObject cms) {

        String ip = CmsHeliosSecurityFilter.clientIp();
        if (ip == null) {
            ip = cms.getRequestContext().getRemoteAddress();
        }
        if (ip == null || !InetAddresses.isInetAddress(ip)) {
            throw new IllegalStateException("Cannot determine your client IP address.");
        }
        return ip;
    }

    private static CmsIpNetwork network(String input) {

        CmsIpNetwork network = CmsIpNetwork.parse(input.trim());
        if (network.prefix() == 0) {
            throw new IllegalArgumentException("A rule cannot cover every address.");
        }
        return network;
    }

    private void authorize(CmsObject cms) throws CmsRoleViolationException {

        OpenCms.getRoleManager().checkRole(cms, CmsRole.ROOT_ADMIN);
        if (!enabled) {
            throw new IllegalStateException("IP blocklist enforcement is disabled in the system configuration.");
        }
    }

    private Snapshot current() {

        Snapshot result = snapshot;
        if (result == null) {
            throw new IllegalStateException("The IP blocklist is unavailable. Check the OpenCms log.");
        }
        return result;
    }

    private boolean denied(String event, String user, String ip) {

        if (!enabled) {
            return false;
        }
        Snapshot policy = snapshot;
        if (policy == null) {
            return true;
        }
        if (ip == null || !InetAddresses.isInetAddress(ip)) {
            return false;
        }
        byte[] address = InetAddresses.forString(ip).getAddress();
        long now = System.currentTimeMillis();
        for (Match match : policy.matches) {
            if (match.rule.active(now) && match.network.contains(address)) {
                CmsSecurityIncidentLog.report(event, user, ip, match.rule.id);
                return true;
            }
        }
        return false;
    }

    /** Only publish a complete replacement. Keep the last valid snapshot on refresh failure. */
    synchronized boolean reload() {

        try (Connection db = connect()) {
            if (snapshot == null) {
                ensureTable(db);
            }
            snapshot = read(db);
            return true;
        } catch (Exception e) {
            LOG.error("Cannot load CMS_IP_BLOCKLIST. Check the user database and permissions.", e);
            CmsSecurityIncidentLog.report(
                "ip_blocklist_load_failed",
                null,
                null,
                snapshot == null ? "authentication unavailable" : "using previous rules");
            return false;
        }
    }

    private Connection connect() throws SQLException {

        return OpenCms.getSqlManager().getConnectionByUrl(pool);
    }

    private static Snapshot read(Connection db) throws SQLException {

        List<Rule> rules = new ArrayList<>();
        List<Match> matches = new ArrayList<>();
        try (var sql = db.createStatement();
        var rows = sql.executeQuery("SELECT " + COLUMNS + " FROM CMS_IP_BLOCKLIST ORDER BY DATE_MODIFIED DESC")) {
            while (rows.next()) {
                Rule rule = new Rule(
                    rows.getString(1),
                    rows.getString(2),
                    rows.getInt(3),
                    rows.getString(4),
                    rows.getInt(5) != 0,
                    rows.getLong(6),
                    rows.getLong(7),
                    rows.getLong(8),
                    rows.getString(9),
                    rows.getString(10));
                rules.add(rule);
                if (rule.enabled) {
                    matches.add(new Match(network(rule.network()), rule));
                }
            }
        }
        matches.sort(Comparator.comparingInt((Match m) -> m.network.prefix()).reversed());
        return new Snapshot(List.copyOf(rules), List.copyOf(matches));
    }

    private void write(Rule previous, Rule rule) throws SQLException {

        String query = rule == null
        ? "DELETE FROM CMS_IP_BLOCKLIST WHERE BLOCK_ID=? AND DATE_MODIFIED=?"
        : previous == null
        ? "INSERT INTO CMS_IP_BLOCKLIST (" + COLUMNS + ") VALUES (?,?,?,?,?,?,?,?,?,?)"
        : "UPDATE CMS_IP_BLOCKLIST SET IP_ADDRESS=?, PREFIX_LENGTH=?, REASON=?, ENABLED=?, DATE_EXPIRES=?, "
            + "DATE_MODIFIED=?, MODIFIED_BY=? WHERE BLOCK_ID=? AND DATE_MODIFIED=?";
        try (Connection db = connect()) {
            db.setAutoCommit(false);
            try (var sql = db.prepareStatement(query)) {
                int i = 1;
                if (rule != null) {
                    if (previous == null) {
                        sql.setString(i++, rule.id);
                    }
                    sql.setString(i++, rule.address);
                    sql.setInt(i++, rule.prefix);
                    sql.setString(i++, rule.reason);
                    sql.setInt(i++, rule.enabled ? 1 : 0);
                    if (previous == null) {
                        sql.setLong(i++, rule.created);
                    }
                    sql.setLong(i++, rule.expires);
                    sql.setLong(i++, rule.modified);
                    if (previous == null) {
                        sql.setString(i++, rule.creator);
                    }
                    sql.setString(i++, rule.editor);
                }
                if (previous != null) {
                    sql.setString(i++, previous.id);
                    sql.setLong(i, previous.modified);
                }
                if (sql.executeUpdate() != 1) {
                    throw new IllegalStateException("The rule changed on another node. Refresh and try again.");
                }
                Snapshot updated = read(db);
                db.commit();
                snapshot = updated;
            } catch (SQLException | RuntimeException e) {
                db.rollback();
                throw e;
            }
        }
    }

    /** Existing installations need CREATE only on first use. Another node may win the creation race. */
    static void ensureTable(Connection db) throws SQLException {

        try (var sql = db.createStatement()) {
            String probe = "SELECT " + COLUMNS + " FROM CMS_IP_BLOCKLIST WHERE 1=0";
            try (var ignored = sql.executeQuery(probe)) {
                return;
            } catch (SQLException missing) {
                String product = db.getMetaData().getDatabaseProductName();
                String ddl = "CREATE TABLE CMS_IP_BLOCKLIST (BLOCK_ID VARCHAR(36) NOT NULL, IP_ADDRESS VARCHAR(45) NOT NULL, "
                    + "PREFIX_LENGTH INTEGER NOT NULL, REASON VARCHAR(500) NOT NULL, ENABLED INTEGER NOT NULL, "
                    + "DATE_CREATED BIGINT NOT NULL, DATE_EXPIRES BIGINT NOT NULL, DATE_MODIFIED BIGINT NOT NULL, "
                    + "CREATED_BY VARCHAR(36) NOT NULL, MODIFIED_BY VARCHAR(36) NOT NULL, "
                    + "PRIMARY KEY (BLOCK_ID), UNIQUE (IP_ADDRESS, PREFIX_LENGTH))";
                if (product.contains("MySQL") || product.contains("MariaDB")) {
                    ddl += " ENGINE=InnoDB DEFAULT CHARSET=utf8mb4";
                } else if (product.contains("Oracle")) {
                    ddl = ddl.replace("BIGINT", "NUMBER(19)").replaceAll("VARCHAR[(]([0-9]+)[)]", "VARCHAR2($1 CHAR)");
                } else if (product.contains("SQL Server")) {
                    ddl = ddl.replace("VARCHAR", "NVARCHAR");
                } else if (product.contains("AS/400") || product.contains("DB2 UDB for i")) {
                    ddl = ddl.replaceAll("VARCHAR[(]([0-9]+)[)]", "VARCHAR($1) CCSID 1208");
                }
                try {
                    sql.executeUpdate(ddl);
                } catch (SQLException create) {
                    try (var ignored = sql.executeQuery(probe)) {
                        return;
                    } catch (SQLException unavailable) {
                        create.addSuppressed(unavailable);
                        throw create;
                    }
                }
            }
        }
    }
}
