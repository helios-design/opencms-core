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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.opencms.file.CmsObject;
import org.opencms.main.CmsUIServlet;
import org.opencms.main.OpenCms;
import org.opencms.test.OpenCmsTestRunner;
import org.opencms.test.mock.CmsMockHttpServletRequest;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.DriverManager;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

import org.apache.logging.log4j.core.appender.OpenCmsTestLogAppender;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInfo;
import org.junit.jupiter.api.io.TempDir;

import com.vaadin.server.VaadinService;
import com.vaadin.server.VaadinServlet;
import com.vaadin.server.VaadinServletService;
import com.vaadin.ui.Grid;
import com.vaadin.ui.VerticalLayout;
import com.vaadin.util.CurrentInstance;

import jakarta.servlet.http.HttpServletRequest;

public class TestIpBlocklist extends OpenCmsTestRunner {

    // The servlet filter normally binds this request at run level 4. Tests run without a container.
    @SuppressWarnings("unchecked")
    private static AutoCloseable client(String ip) throws Exception {

        var field = CmsHeliosSecurityFilter.class.getDeclaredField("CURRENT");
        field.setAccessible(true);
        var current = (ThreadLocal<HttpServletRequest>)field.get(null);
        current.set(new CmsMockHttpServletRequest().withRemoteAddr(ip));
        return current::remove;
    }

    @Override
    @BeforeAll
    public void $openCmsSetUp(TestInfo testInfo) {

        setupOpenCms(testInfo, "simpletest", "/");
    }

    @Test
    public void testAutomaticBlockExceptions(@TempDir Path config) throws Exception {

        Files.writeString(
            config.resolve("helios-workplace-allowlist.xml"),
            "<workplace-allowlist><allow>198.51.100.0/24</allow></workplace-allowlist>");
        var settings = new CmsHeliosSecurity(
            Map.of("ip-auto-block-enabled", "true", "workplace-allowlist", "true", "failures-per-ip-minute", "2"),
            config);
        var policy = settings.blocklist();
        var admin = getCmsObject();
        String ip = "192.0.2.75";
        try (var executor = new ScheduledThreadPoolExecutor(1)) {
            policy.start(executor, "opencms:default");
            assertFalse(policy.autoBlock(ip, "internal"));
            for (String exempt : List.of("127.0.0.1", "::1", "198.51.100.25")) {
                try (var request = client(exempt)) {
                    assertFalse(policy.autoBlock(exempt, "exempt"));
                    assertFalse(policy.autoBlock(ip, "different address"));
                }
            }
            policy.save(admin, null, ip, "Manual exception", false, 0, false);
            var original = policy.list(admin, false).stream().filter(
                r -> r.address().equals(ip)).findFirst().orElseThrow();
            try (var request = client(ip)) {
                settings.limits().failure("first", ip);
                settings.limits().failure("second", ip);
                assertTrue(policy.list(admin, true).contains(original));
                assertTrue(policy.test(admin, ip).isEmpty());
            } finally {
                policy.delete(admin, original);
            }
        }
    }

    @Test
    public void testAutomaticLoginBlock() throws Exception {

        var admin = getCmsObject();
        var config = new CmsHeliosSecurity(Map.of("ip-auto-block-enabled", "true"), Path.of("."));
        var policy = config.blocklist();
        var limits = config.limits();
        String ip = "192.0.2.178";
        try (var executor = new ScheduledThreadPoolExecutor(1); var request = client(ip)) {
            policy.start(executor, "opencms:default");
            for (int i = 0; i < 20; i++) {
                assertTrue(policy.test(admin, ip).isEmpty());
                try {
                    limits.check("user" + i, ip);
                    limits.failure("user" + i, ip);
                } catch (CmsAuthentificationException retry) {
                    assertTrue(i >= 5);
                }
            }
            var block = policy.test(admin, ip).getFirst();
            try {
                assertEquals(32, block.prefix());
                assertEquals(TimeUnit.HOURS.toMillis(24), block.expires() - block.created());
                assertEquals(CmsIpBlocklist.AUTOMATIC_ACTOR, block.creator());
                assertFalse(limits.resetAllowed("another", ip));
                assertFalse(policy.resetTokenAllowed("another", ip));
                assertTrue(policy.test(admin, "192.0.2.179").isEmpty());
                assertTrue(policy.autoBlock(ip, "duplicate"));
                assertTrue(policy.reload());
                assertEquals(List.of(block), policy.test(admin, ip));
            } finally {
                policy.delete(admin, block);
            }
        }
    }

    @Test
    public void testAutomaticResetBlock() throws Exception {

        var admin = getCmsObject();
        var config = new CmsHeliosSecurity(
            Map.of("ip-auto-block-enabled", "true", "ip-auto-block-hours", "2"),
            Path.of("."));
        var policy = config.blocklist();
        String ip = "2001:db8:feed::34";
        try (var executor = new ScheduledThreadPoolExecutor(1); var request = client(ip)) {
            policy.start(executor, "opencms:default");
            for (int i = 0; i < 30; i++) {
                assertEquals(i < 3, config.limits().resetAllowed("recovery", ip));
            }
            assertTrue(policy.test(admin, ip).isEmpty());
            assertFalse(config.limits().resetAllowed("recovery", ip));
            var block = policy.test(admin, ip).getFirst();
            try {
                assertEquals(128, block.prefix());
                assertEquals(TimeUnit.HOURS.toMillis(2), block.expires() - block.created());
                assertThrows(CmsAuthentificationException.class, () -> config.limits().check("another", ip));
                try (var db = OpenCms.getSqlManager().getConnection("default");
                var sql = db.prepareStatement("UPDATE CMS_IP_BLOCKLIST SET DATE_EXPIRES=1 WHERE BLOCK_ID=?")) {
                    sql.setString(1, block.id());
                    assertEquals(1, sql.executeUpdate());
                }
                assertTrue(policy.reload());
                assertTrue(policy.test(admin, ip).isEmpty());
                assertTrue(policy.autoBlock(ip, "new abuse"));
                var renewed = policy.test(admin, ip).getFirst();
                assertEquals(block.id(), renewed.id());
                assertEquals("new abuse", renewed.reason());
            } finally {
                policy.delete(
                    admin,
                    policy.list(admin, false).stream().filter(
                        r -> r.id().equals(block.id())).findFirst().orElseThrow());
            }
        }
    }

    @Test
    public void testConcurrentNodeBlock() throws Exception {

        var admin = getCmsObject();
        var values = Map.of("ip-auto-block-enabled", "true");
        var first = new CmsHeliosSecurity(values, Path.of(".")).blocklist();
        var second = new CmsHeliosSecurity(values, Path.of(".")).blocklist();
        String ip = "192.0.2.140";
        try (var executor = new ScheduledThreadPoolExecutor(1); var request = client(ip)) {
            first.start(executor, "opencms:default");
            second.start(executor, "opencms:default");
            assertTrue(first.autoBlock(ip, "original"));
            var rule = first.test(admin, ip).getFirst();
            try {
                // Node two still has the old snapshot when it attempts the same insert.
                assertTrue(second.test(admin, ip).isEmpty());
                assertTrue(second.autoBlock(ip, "duplicate"));
                assertEquals(List.of(rule), second.test(admin, ip));
                assertTrue(first.reload());
                assertEquals(List.of(rule), first.test(admin, ip));
            } finally {
                first.delete(admin, rule);
            }
        }
    }

    @Test
    public void testConfiguration() throws Exception {

        var config = new CmsHeliosSecurity(Map.of(), Path.of("."));
        var defaults = config.blocklist();
        assertEquals(300, defaults.refreshSeconds);
        assertFalse(defaults.automatic);
        assertFalse(
            new CmsHeliosSecurity(
                Map.of("ip-blocklist-enabled", "false", "ip-auto-block-enabled", "true"),
                Path.of(".")).blocklist().automatic);
        assertThrows(
            IllegalArgumentException.class,
            () -> new CmsHeliosSecurity(Map.of("ip-auto-block-hours", "0"), Path.of(".")));
        assertThrows(
            IllegalArgumentException.class,
            () -> new CmsHeliosSecurity(Map.of("ip-auto-block-enabled", "yes"), Path.of(".")));
        assertTrue(defaults.enabled());
        assertThrows(CmsAuthentificationException.class, () -> config.limits().check("admin", "192.0.2.4"));
        assertFalse(config.limits().resetAllowed("admin", "192.0.2.4"));
        var disabled = new CmsHeliosSecurity(Map.of("ip-blocklist-enabled", "false"), Path.of(".")).blocklist();
        disabled.checkLogin("admin", "192.0.2.4");
        assertTrue(disabled.resetAllowed("admin", "192.0.2.4"));
        assertThrows(
            IllegalArgumentException.class,
            () -> new CmsHeliosSecurity(Map.of("ip-blocklist-refresh-seconds", "0"), Path.of(".")));
    }

    @Test
    public void testIPv6AndRefresh() throws Exception {

        var admin = getCmsObject();
        var primary = CmsHeliosSecurity.get().blocklist();
        var other = new CmsHeliosSecurity(Map.of("ip-blocklist-refresh-seconds", "1"), Path.of(".")).blocklist();
        String ip = "2001:db8:abcd:7::5";
        try (var executor = new ScheduledThreadPoolExecutor(1)) {
            other.start(executor, "opencms:default");
            assertTrue(other.test(admin, ip).isEmpty());
            primary.save(admin, null, "2001:db8:abcd:7::f/63", "network", true, 0, false);
            var range = primary.test(admin, ip).getFirst();
            try {
                assertEquals("2001:db8:abcd:6::/63", range.network());
                assertTrue(primary.test(admin, "2001:db8:abcd:8::1").isEmpty());
                long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
                while (other.test(admin, ip).isEmpty() && System.nanoTime() < end) {
                    Thread.sleep(50);
                }
                assertEquals(range, other.test(admin, ip).getFirst());
                primary.save(admin, null, ip, "single", true, System.currentTimeMillis() + 60000, false);
                var matches = primary.test(admin, ip);
                var single = matches.getFirst();
                try {
                    assertEquals(2, matches.size());
                    assertEquals(128, single.prefix());
                    assertFalse(single.active(single.expires()));
                    assertTrue(single.active(single.expires() - 1));
                } finally {
                    primary.delete(admin, single);
                }
            } finally {
                primary.delete(admin, range);
            }
            assertTrue(other.list(admin, true).stream().noneMatch(r -> r.id().equals(range.id())));
        }
    }

    @Test
    public void testLoginAndRecovery() throws Exception {

        var admin = getCmsObject();
        var rules = CmsHeliosSecurity.get().blocklist();
        String ip = "198.51.100.1";
        String name = "blocklistLogin";
        var user = admin.createUser(name, "testPassword", "", null);
        var guest = OpenCms.initCmsObject("Guest");
        rules.save(admin, null, "198.51.100.91/24", "Testing", true, 0, false);
        var rule = rules.test(admin, ip).getFirst();
        try {
            assertEquals("198.51.100.0/24", rule.network());
            assertEquals(admin.getRequestContext().getCurrentUser().getId().toString(), rule.creator());
            assertThrows(
                IllegalArgumentException.class,
                () -> rules.save(admin, null, "198.51.100.0/24", "duplicate", true, 0, false));
            for (int i = 0; i < 12; i++) {
                assertThrows(CmsAuthentificationException.class, () -> guest.loginUser(name, "testPassword", ip));
                assertFalse(CmsHeliosSecurity.get().limits().resetAllowed(name, ip));
            }
            assertFalse(OpenCms.getLoginManager().isUserLocked(user));
            assertFalse(rules.resetTokenAllowed(name, ip));
            assertTrue(rules.resetTokenAllowed(name, "198.51.101.1"));
            rules.save(admin, rule, rule.network(), "Paused", false, 0, false);
            assertTrue(rules.test(admin, ip).isEmpty());
            assertThrows(IllegalStateException.class, () -> rules.delete(admin, rule));
            assertTrue(CmsHeliosSecurity.get().limits().resetAllowed(name, ip));
            assertEquals(name, guest.loginUser(name, "testPassword", ip));
        } finally {
            rules.delete(
                admin,
                rules.list(admin, false).stream().filter(r -> r.id().equals(rule.id())).findFirst().orElseThrow());
        }
        assertFalse(rules.list(admin, true).contains(rule));
    }

    @Test
    public void testPermissionsAndValidation() throws Exception {

        var app = OpenCms.getWorkplaceAppManager().getAppConfiguration("ipblocklist");
        CmsObject admin = getCmsObject();
        CmsObject guest = OpenCms.initCmsObject("Guest");
        assertNotNull(app);
        assertTrue(app.getVisibility(admin).isActive());
        assertFalse(app.getVisibility(guest).isVisible());
        var rules = CmsHeliosSecurity.get().blocklist();
        assertThrows(CmsRoleViolationException.class, () -> rules.list(guest, true));
        assertThrows(CmsRoleViolationException.class, () -> rules.test(guest, "192.0.2.1"));
        assertThrows(
            CmsRoleViolationException.class,
            () -> rules.save(guest, null, "192.0.2.1", "test", true, 0, false));
        assertThrows(CmsRoleViolationException.class, () -> rules.delete(guest, null));
        for (String invalid : List.of(
            "0.0.0.0/0",
            "::/0",
            "192.0.2.1/33",
            "2001:db8::/129",
            "localhost",
            "bad",
            "192.0.2.1/-1",
            "192.0.2.1/",
            "192.0.2.1/24/32",
            "fe80::1%eth0",
            "127.0.0.0/8")) {
            assertThrows(IllegalArgumentException.class, () -> rules.save(admin, null, invalid, "test", true, 0, true));
        }
        assertThrows(
            IllegalArgumentException.class,
            () -> rules.save(admin, null, "10.0.0.0/8", "test", true, 0, false));
        assertThrows(IllegalArgumentException.class, () -> rules.save(admin, null, "192.0.2.1", " ", true, 0, false));
        assertThrows(
            IllegalArgumentException.class,
            () -> rules.save(admin, null, "192.0.2.1", "test", true, 1, false));
    }

    @Test
    public void testRefreshFailureKeepsLastPolicy() throws Exception {

        CmsObject admin = getCmsObject();
        var rules = CmsHeliosSecurity.get().blocklist();
        String ip = "192.0.2.86";
        rules.save(admin, null, ip, "refresh test", true, 0, false);
        var original = rules.test(admin, ip).getFirst();
        try (var db = OpenCms.getSqlManager().getConnection("default");
        var sql = db.prepareStatement("UPDATE CMS_IP_BLOCKLIST SET PREFIX_LENGTH=? WHERE BLOCK_ID=?")) {
            sql.setString(2, original.id());
            try {
                sql.setInt(1, 99);
                assertEquals(1, sql.executeUpdate());
                OpenCmsTestLogAppender.setBreakOnError(false);
                try {
                    assertFalse(rules.reload());
                } finally {
                    OpenCmsTestLogAppender.setBreakOnError(true);
                }
                assertFalse(rules.resetAllowed("test", ip));
                assertEquals(original, rules.test(admin, ip).getFirst());
            } finally {
                sql.setInt(1, 32);
                sql.executeUpdate();
            }
        } finally {
            rules.delete(admin, original);
        }
        assertTrue(rules.reload());
    }

    @Test
    public void testUpgradeAndRestart() throws Exception {

        try (var db = DriverManager.getConnection("jdbc:hsqldb:mem:blocklistUpgrade", "SA", "");
        var sql = db.createStatement()) {
            CmsIpBlocklist.ensureTable(db);
            sql.executeUpdate(
                "INSERT INTO CMS_IP_BLOCKLIST VALUES ('rule','192.0.2.0',24,'test',1,1,0,1,'admin','admin')");
            CmsIpBlocklist.ensureTable(db);
            try (var rows = sql.executeQuery("SELECT COUNT(*) FROM CMS_IP_BLOCKLIST")) {
                assertTrue(rows.next());
                assertEquals(1, rows.getInt(1));
            }
            sql.execute("SHUTDOWN");
        }
    }

    @Test
    public void testWorkplacePanel() throws Exception {

        CmsObject admin = getCmsObject();
        var previous = VaadinService.getCurrent();
        try {
            var app = OpenCms.getWorkplaceAppManager().getAppConfiguration("ipblocklist").getAppInstance();
            var servlet = new CmsUIServlet() {

                @Override
                public CmsObject getCmsObject() {

                    return admin;
                }
            };
            var service = new VaadinServletService() {

                @Override
                public VaadinServlet getServlet() {

                    return servlet;
                }
            };
            CurrentInstance.set(VaadinService.class, service);
            var render = app.getClass().getDeclaredMethod("getComponentForState", String.class);
            render.setAccessible(true);
            var panel = (VerticalLayout)render.invoke(app, "");
            assertTrue(panel.iterator().hasNext());
            var grid = (Grid<?>)panel.getComponent(2);
            assertEquals(4, grid.getColumns().size());
        } finally {
            CurrentInstance.set(VaadinService.class, previous);
        }
    }
}
