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
import org.opencms.file.CmsUser;
import org.opencms.file.types.CmsResourceTypeJsp;
import org.opencms.mail.CmsSimpleMail;
import org.opencms.main.CmsContextInfo;
import org.opencms.main.CmsException;
import org.opencms.main.CmsSessionInfo;
import org.opencms.main.OpenCms;
import org.opencms.test.OpenCmsTestRunner;
import org.opencms.test.mock.CmsMockHttpServletRequest;
import org.opencms.test.mock.CmsMockHttpServletResponse;
import org.opencms.ui.login.CmsTokenValidator;
import org.opencms.util.CmsRequestUtil;
import org.opencms.workplace.CmsWorkplaceManager;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.apache.logging.log4j.core.appender.OpenCmsTestLogAppender;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInfo;
import org.junit.jupiter.api.io.TempDir;

import com.dumbster.smtp.SimpleSmtpServer;

/** Helios controls exercised with a local OpenCms instance. */
public class TestHeliosSecurity extends OpenCmsTestRunner {

    private static class UnboundReader {

        static CmsObject open() throws CmsException {

            return OpenCms.initServiceCmsObject();
        }
    }

    @Override
    @BeforeAll
    public void $openCmsSetUp(TestInfo testInfo) {

        setupOpenCms(testInfo, "simpletest", "/");
    }

    @Test
    public void testAdminOnlyJsp(@TempDir Path temp) throws Exception {

        CmsObject admin = getCmsObject();
        CmsUser other = admin.createUser("otherAdmin", "otherPassword", "", null);
        OpenCms.getRoleManager().addUserToRole(admin, CmsRole.ROOT_ADMIN, other.getName());
        CmsObject cms = OpenCms.initCmsObject("Guest");
        cms.loginUser(other.getName(), "otherPassword");
        cms.getRequestContext().setCurrentProject(admin.getRequestContext().getCurrentProject());
        cms.getRequestContext().setSiteRoot(admin.getRequestContext().getSiteRoot());
        int jsp = CmsResourceTypeJsp.getJSPTypeId();
        var original = admin.createResource("/allowed.jsp", jsp);
        var page = admin.readFile(original);
        page.setContents("original".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        admin.writeFile(page);
        admin.unlockResource("/allowed.jsp");
        List<String> incidents = new ArrayList<>();
        OpenCmsTestLogAppender.setHandler(event -> {
            if (CmsSecurityIncidentLog.class.getName().equals(event.getLoggerName())) {
                incidents.add(event.getMessage().getFormattedMessage());
            }
        });
        try {
            Assertions.assertThrows(CmsException.class, () -> cms.createResource("/denied.html", jsp));
            Assertions.assertThrows(CmsException.class, () -> cms.createResource("/denied.JSP", 1));
            Assertions.assertThrows(
                CmsException.class,
                () -> cms.importResource("/denied.jsp", original, new byte[0], null));
            assertTrue(
                incidents.stream().anyMatch(line -> line.contains("jsp_write_denied") && line.contains("otherAdmin")));
            assertFalse(admin.existsResource("/denied.jsp"));
            cms.lockResource("/allowed.jsp");
            var edit = cms.readFile("/allowed.jsp");
            edit.setContents(new byte[0]);
            incidents.clear();
            Assertions.assertThrows(CmsSecurityException.class, () -> cms.writeFile(edit));
            assertTrue(incidents.stream().anyMatch(line -> line.contains("jsp_write_denied")));
            assertEquals(
                "original",
                new String(admin.readFile("/allowed.jsp").getContents(), java.nio.charset.StandardCharsets.UTF_8));
            Path module = temp.resolve("incoming.zip");
            try (var zip = new java.util.zip.ZipOutputStream(Files.newOutputStream(module))) {
                zip.putNextEntry(new java.util.zip.ZipEntry("manifest.xml"));
                zip.write(
                    ("<export><files><file><destination>system/modules/test/page.html</destination>"
                        + "<type>jsp</type></file></files></export>").getBytes(
                            java.nio.charset.StandardCharsets.UTF_8));
            }
            Assertions.assertThrows(
                CmsSecurityException.class,
                () -> OpenCms.getModuleManager().replaceModule(cms, module.toString(), null));
        } finally {
            OpenCmsTestLogAppender.setHandler((org.opencms.test.I_CmsLogHandler)null);
        }
    }

    @Test
    public void testBoundServiceContext() throws Exception {

        CmsObject admin = getCmsObject();
        CmsUser user = admin.createUser("readerJob", "existingPassword", "", null);
        Assertions.assertThrows(CmsSecurityException.class, () -> OpenCms.initServiceCmsObject());
        user.setServiceAccount(true);
        admin.writeUser(user);
        Assertions.assertThrows(CmsSecurityException.class, UnboundReader::open);
        CmsObject reader = OpenCms.initServiceCmsObject();
        assertEquals(user.getId(), reader.getRequestContext().getCurrentUser().getId());
        assertTrue(reader.getRequestContext().getCurrentProject().isOnlineProject());
        assertFalse(reader.getRequestContext().isUpdateSessionEnabled());
        reader.getRequestContext().setSiteRoot("/sites/africa");
        CmsObject another = OpenCms.initServiceCmsObject();
        Assertions.assertNotSame(reader, another);
        assertEquals("", another.getRequestContext().getSiteRoot());
        user.setEnabled(false);
        admin.writeUser(user);
        Assertions.assertThrows(CmsSecurityException.class, () -> OpenCms.initServiceCmsObject());
        user.setEnabled(true);
        user.setServiceAccount(false);
        admin.writeUser(user);
        Assertions.assertThrows(CmsSecurityException.class, () -> OpenCms.initServiceCmsObject());
    }

    @Test
    public void testLimits() throws Exception {

        CmsAuthenticationLimits limits = new CmsAuthenticationLimits(2, 3, 60000, 1);
        limits.failure("one", "a");
        limits.failure("two", "a");
        Assertions.assertThrows(CmsAuthentificationException.class, () -> limits.check("three", "a"));
        limits.check("three", "b");
        limits.failure("ONE", "b");
        limits.failure("/one", "c");
        Assertions.assertThrows(CmsAuthentificationException.class, () -> limits.check("one", "d"));
        assertTrue(limits.resetAllowed("One", "b"));
        assertFalse(limits.resetAllowed("/one", "z"));
        getCmsObject().createUser("testBusy", "firstPassword", "", null);
        CmsObject guest = OpenCms.initCmsObject("Guest");
        var pool = CmsHeliosSecurity.get().hashes;
        int available = pool.drainPermits();
        try {
            Assertions.assertThrows(
                CmsPasswordEncryptionException.class,
                () -> OpenCms.getPasswordHandler().digest("unused"));
            CmsException failure = Assertions.assertThrows(
                CmsException.class,
                () -> guest.loginUser("testBusy", "firstPassword"));
            assertEquals(Messages.ERR_AUTH_BUSY_0, failure.getMessageContainer().getKey());
        } finally {
            pool.release(available);
        }
        assertNotNull(OpenCms.getPasswordHandler().digest("unused"));
        guest.loginUser("testBusy", "firstPassword");
        assertEquals(available, pool.availablePermits());
    }

    @Test
    public void testLocalAlerts() throws Exception {

        assertTrue(CmsSecurityAlerts.reserve("test_event", 1000, 100));
        assertFalse(CmsSecurityAlerts.reserve("test_event", 1000, 200));
        assertTrue(CmsSecurityAlerts.reserve("test_event", 1000, 1100));
        SimpleSmtpServer server = SimpleSmtpServer.start(2526);
        try {
            CmsSimpleMail mail = new CmsSimpleMail();
            mail.setHostName("127.0.0.1");
            mail.setSmtpPort(2526);
            CmsSecurityAlerts.send(mail, "security@example.invalid", "Local test", "Test incident");
            assertEquals(1, server.getReceivedEmailSize());
        } finally {
            server.stop();
        }
    }

    @Test
    public void testLocalHttpOverride() {

        var request = new CmsMockHttpServletRequest() {

            @Override
            public boolean isSecure() {

                return false;
            }
        }.withHost("http", "localhost", 8080).withRemoteAddr("127.0.0.1");
        assertFalse(CmsHeliosSecurityFilter.localHttp(false, request));
        assertTrue(CmsHeliosSecurityFilter.localHttp(true, request));
        request.withRemoteAddr("192.0.2.3");
        assertFalse(CmsHeliosSecurityFilter.localHttp(true, request));
        request.withHost("http", "public.example", 8080).withRemoteAddr("::1");
        assertFalse(CmsHeliosSecurityFilter.localHttp(true, request));
        request.withHost("http", "[::1]", 8080);
        assertTrue(CmsHeliosSecurityFilter.localHttp(true, request));
    }

    @Test
    public void testNetworks(@TempDir Path temp) throws Exception {

        Path file = temp.resolve("helios-workplace-allowlist.xml");
        Files.writeString(
            file,
            "<workplace-allowlist><allow>10.1.2.0/25</allow><allow>2001:db8::/48</allow><allow>192.0.2.1</allow></workplace-allowlist>");
        CmsHeliosSecurity settings = new CmsHeliosSecurity(Map.of("workplace-allowlist", "true"), temp);
        assertTrue(settings.allowlist.allows("10.1.2.127"));
        assertFalse(settings.allowlist.allows("10.1.2.128"));
        assertTrue(settings.allowlist.allows("2001:db8::15"));
        assertFalse(settings.allowlist.allows("2001:db8:1::1"));
        assertTrue(settings.allowlist.allows("192.0.2.1"));
        assertFalse(settings.allowlist.allows("localhost"));
        assertNull(new CmsHeliosSecurity(Map.of(), temp).allowlist);
        Files.writeString(file, "<workplace-allowlist><allow>10.0.0.1/33</allow></workplace-allowlist>");
        Assertions.assertThrows(IllegalArgumentException.class, () -> CmsWorkplaceAccess.load(file));
    }

    @Test
    public void testResetAndSessions() throws Exception {

        CmsObject cms = getCmsObject();
        CmsUser user = cms.createUser("resetTest", "firstPassword", "", null);
        long now = System.currentTimeMillis();
        String expired = CmsTokenValidator.createToken(cms, user, now - 3600000);
        CmsTokenValidator validator = new CmsTokenValidator();
        assertNotNull(validator.validateToken(cms, expired, 1800000));
        String first = CmsTokenValidator.createToken(cms, user, now);
        assertNull(validator.validateToken(cms, first, 1800000));
        CmsUser stale = validator.getUser();
        String second = CmsTokenValidator.createToken(cms, user, now);
        assertNotNull(validator.validateToken(cms, first, 1800000));
        Assertions.assertThrows(CmsSecurityException.class, () -> CmsTokenValidator.consume(cms, stale));
        assertNull(validator.validateToken(cms, second, 1800000));
        CmsUser current = validator.getUser();
        CmsTokenValidator.consume(cms, current);
        Assertions.assertThrows(CmsSecurityException.class, () -> CmsTokenValidator.consume(cms, current));
        CmsObject login = OpenCms.initCmsObject("Guest");
        login.loginUser(user.getName(), "firstPassword");
        CmsMockHttpServletRequest request = new CmsMockHttpServletRequest().withRemoteAddr("192.0.2.15");
        request.getSession(true);
        OpenCms.getSessionManager().updateSessionInfo(login, request);
        CmsSessionInfo info = OpenCms.getSessionManager().getSessionInfo(request);
        assertNotNull(info);
        assertFalse(CmsHeliosSecurityFilter.expired(info, info.getTimeCreated()));
        assertTrue(CmsHeliosSecurityFilter.expired(info, info.getTimeCreated() + 3600000));
        String third = CmsTokenValidator.createToken(cms, user, now);
        cms.setPassword(user.getName(), "secondPassword");
        assertNull(OpenCms.getSessionManager().getSessionInfo(request));
        assertNotNull(validator.validateToken(cms, third, 1800000));
    }

    @Test
    public void testServiceAccounts() throws Exception {

        CmsObject admin = getCmsObject();
        var defaults = OpenCms.getDefaultUsers();
        assertFalse(admin.readUser(defaults.getUserAdmin()).isServiceAccount());
        for (String id : List.of(defaults.getUserGuest(), defaults.getUserExport())) {
            CmsUser builtin = OpenCms.initCmsObject(id).getRequestContext().getCurrentUser();
            assertTrue(builtin.isServiceAccount());
            Assertions.assertThrows(IllegalArgumentException.class, () -> builtin.setServiceAccount(false));
        }
        CmsUser service = admin.createServiceAccount("jobExport", "Scheduled job");
        assertTrue(admin.readUser(service.getId()).isServiceAccount());
        CmsObject guest = OpenCms.initCmsObject(defaults.getUserGuest());
        CmsContextInfo info = new CmsContextInfo(service.getName());
        Assertions.assertThrows(CmsException.class, () -> OpenCms.initCmsObject(guest, info));
        CmsObject job = OpenCms.initCmsObject(admin, info);
        assertEquals(service.getId(), job.getRequestContext().getCurrentUser().getId());
        var request = new CmsMockHttpServletRequest().withRemoteAddr("192.0.2.90");
        request.getSession(true);
        OpenCms.getSessionManager().updateSessionInfo(job, request);
        assertNull(OpenCms.getSessionManager().getSessionInfo(request));
        Assertions.assertThrows(
            CmsSecurityException.class,
            () -> new CmsPersistentLoginTokenHandler().createToken(job));
        Assertions.assertThrows(
            CmsSecurityException.class,
            () -> CmsTokenValidator.createToken(admin, service, System.currentTimeMillis()));
        assertTrue(OpenCms.getLoginManager().isExcludedFromPasswordReset(admin, service));
        service.setEnabled(false);
        admin.writeUser(service);
        Assertions.assertThrows(CmsException.class, () -> OpenCms.initCmsObject(admin, info));
        CmsOrganizationalUnit webOu = OpenCms.getOrgUnitManager().createOrganizationalUnit(
            admin,
            "/webService",
            "Website service accounts",
            CmsOrganizationalUnit.FLAG_WEBUSERS,
            null);
        CmsUser web = admin.createUser(webOu.getName() + "agent", "existingPassword", "", null);
        web.setServiceAccount(true);
        admin.writeUser(web);
        assertTrue(admin.readUser(web.getId()).isWebuser());
        Assertions.assertThrows(
            CmsAuthentificationException.class,
            () -> guest.loginUser(web.getName(), "existingPassword", "192.0.2.92"));
        CmsUser account = admin.createUser("convertedUser", "existingPassword", "", null);
        String name = account.getName();
        CmsObject login = OpenCms.initCmsObject(defaults.getUserGuest());
        login.loginUser(name, "existingPassword", "192.0.2.90");
        OpenCms.getSessionManager().updateSessionInfo(login, request);
        assertNotNull(OpenCms.getSessionManager().getSessionInfo(request));
        String reset = CmsTokenValidator.createToken(admin, account, System.currentTimeMillis());
        account = admin.readUser(name);
        account.setServiceAccount(true);
        admin.writeUser(account);
        assertNull(OpenCms.getSessionManager().getSessionInfo(request));
        assertNotNull(new CmsTokenValidator().validateToken(admin, reset, 1800000));
        var pool = CmsHeliosSecurity.get().hashes;
        int available = pool.drainPermits();
        try {
            Assertions.assertThrows(
                CmsAuthentificationException.class,
                () -> guest.checkLoginUser(name, "existingPassword"));
            Assertions.assertThrows(
                CmsAuthentificationException.class,
                () -> guest.loginUser(name, "existingPassword", "192.0.2.91"));
        } finally {
            pool.release(available);
        }
        assertTrue(admin.readUser(name).isServiceAccount());
        account.setServiceAccount(false);
        admin.writeUser(account);
        assertFalse(admin.readUser(name).isServiceAccount());
    }

    @Test
    public void testUploadLimit(@TempDir Path temp) throws Exception {

        String key = "max-file-upload-mb";
        assertEquals(536870912L, new CmsHeliosSecurity(Map.of(), temp).maxUploadBytes());
        assertEquals(4294967296L, new CmsHeliosSecurity(Map.of(key, "4096"), temp).maxUploadBytes());
        for (String invalid : List.of("0", "-1", "512MB", "100001")) {
            Assertions.assertThrows(
                IllegalArgumentException.class,
                () -> new CmsHeliosSecurity(Map.of(key, invalid), temp));
        }

        var policy = CmsHeliosSecurity.class.getDeclaredField("current");
        policy.setAccessible(true);
        var original = CmsHeliosSecurity.get();
        try {
            CmsHeliosSecurity.configure(Map.of(key, "1", "email-alerts", "false"), temp.toString());
            int limit = 1024 * 1024;
            CmsWorkplaceManager workplace = new CmsWorkplaceManager();
            CmsObject guest = OpenCms.initCmsObject("Guest");
            assertEquals(limit, workplace.getFileBytesMaxUploadSize(guest));
            workplace.setFileMaxUploadSize("32");
            assertEquals(32768L, workplace.getFileBytesMaxUploadSize(guest));
            assertEquals(limit, workplace.getFileBytesMaxUploadSize(getCmsObject()));
            workplace.setFileMaxUploadSize("4194304");
            assertEquals(limit, workplace.getFileBytesMaxUploadSize(guest));

            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            try (var upload = new CmsUploadOutputStream(bytes)) {
                upload.write(new byte[limit - 1]);
                upload.write(1);
                Assertions.assertThrows(IOException.class, () -> upload.write(1));
                assertEquals(limit, bytes.size());
            }
            Path file = temp.resolve("oversize.zip");
            Files.writeString(file, "previous");
            try (var upload = new CmsUploadOutputStream(file.toFile())) {
                upload.write(1);
                Assertions.assertThrows(IOException.class, () -> upload.write(new byte[limit]));
            }
            assertEquals("previous", Files.readString(file));
            try (var upload = new CmsUploadOutputStream(file.toFile())) {
                upload.write(new byte[limit]);
            }
            assertEquals(limit, Files.size(file));

            String part = "--upload\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n\r\n";
            String exact = part + "x".repeat(limit) + "\r\n";
            String end = "--upload--\r\n";
            var request = new CmsMockHttpServletRequest() {

                @Override
                public int getContentLength() {

                    return -1;
                }

                @Override
                public long getContentLengthLong() {

                    return -1;
                }

                @Override
                public String getContentType() {

                    return "multipart/form-data; boundary=upload";
                }
            }.withMethod("POST");
            request.withJsonBody(exact + exact + end);
            var items = CmsRequestUtil.readMultipartFileItems(request, temp.toString());
            assertEquals(2, items.size());
            for (var item : items) {
                assertEquals(limit, item.getSize());
                item.delete();
            }
            request.withJsonBody(part + "x".repeat(limit + 1) + "\r\n" + end);
            assertTrue(CmsRequestUtil.readMultipartFileItems(request, temp.toString()).isEmpty());
        } finally {
            policy.set(null, original);
        }
    }

    @Test
    public void testVersionDisclosure(@TempDir Path temp) {

        var response = new CmsMockHttpServletResponse();
        new CmsHeliosSecurity(Map.of(), temp).applyServerHeader(response);
        assertNull(response.getHeader("Server"));
        response.setHeader("Server", "Frontend");
        String key = "disclose-opencms-version";
        new CmsHeliosSecurity(Map.of(key, "false"), temp).applyServerHeader(response);
        assertEquals("Frontend", response.getHeader("Server"));
        new CmsHeliosSecurity(Map.of(key, "true"), temp).applyServerHeader(response);
        assertEquals(OpenCms.getSystemInfo().getVersion(), response.getHeader("Server"));
    }

    @Test
    public void testWorkplacePolicy() {

        assertTrue(CmsSecurityIncidentLog.isWorkplacePath("/handleBuiltinService/unlock"));
        assertFalse(CmsSecurityIncidentLog.isWorkplacePath("/public/index.html"));

        CmsMockHttpServletRequest request = new CmsMockHttpServletRequest() {

            @Override
            public boolean isSecure() {

                return true;
            }
        };
        request.withHost("http", "localhost", 8080).withRemoteAddr("198.51.100.1");
        assertTrue(CmsSecurityIncidentLog.permitsWorkplace(request, false));
        var insecure = new CmsMockHttpServletRequest() {

            @Override
            public boolean isSecure() {

                return false;
            }
        }.withHost("http", "localhost", 8080);
        assertFalse(CmsSecurityIncidentLog.permitsWorkplace(insecure, false));
        request.withHost("https", "public.example", 443);
        assertFalse(CmsSecurityIncidentLog.permitsWorkplace(request, false));
    }
}
