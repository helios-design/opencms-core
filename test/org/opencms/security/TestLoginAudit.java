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
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.opencms.json.JSONObject;
import org.opencms.test.mock.CmsMockHttpServletRequest;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Duration;
import java.time.Instant;

import org.apache.logging.log4j.core.LoggerContext;
import org.apache.logging.log4j.core.appender.RollingFileAppender;
import org.apache.logging.log4j.core.impl.Log4jLogEvent;
import org.apache.logging.log4j.message.SimpleMessage;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Tests the login event format and the log routing shipped in the web application. */
public class TestLoginAudit {

    private static LoggerContext context(Path temp) throws Exception {

        Path source = Path.of("webapp/WEB-INF/classes/log4j2.xml");
        Path config = temp.resolve("log4j2.xml");
        Files.writeString(
            config,
            Files.readString(source).replace("${sys:opencms.logfolder}", temp + "/").replace(
                "${sys:opencms.logfile}",
                temp.resolve("main.log").toString()));
        return new LoggerContext("audit-test", null, config.toUri());
    }

    @Test
    void archiveRetention(@TempDir Path temp) throws Exception {

        var directories = new java.util.HashSet<Path>();
        Instant now = Instant.now();
        try (LoggerContext context = context(temp)) {
            context.start();
            var event = Log4jLogEvent.newBuilder().setMessage(new SimpleMessage("retention test")).build();
            for (var appender : context.getConfiguration().getAppenders().values()) {
                if (appender instanceof RollingFileAppender rolling) {
                    Path directory = Files.createDirectories(Path.of(rolling.getFileName() + ".archives"));
                    directories.add(directory);
                    Path old = Files.createFile(directory.resolve("2000-01-01-1.log.gz"));
                    Path recent = Files.createFile(directory.resolve("2000-01-01-2.log.gz"));
                    Path unrelated = Files.createFile(directory.resolve("other.log.gz"));
                    Files.setLastModifiedTime(old, FileTime.from(now.minus(Duration.ofDays(91))));
                    Files.setLastModifiedTime(recent, FileTime.from(now.minus(Duration.ofDays(89))));
                    Files.setLastModifiedTime(unrelated, Files.getLastModifiedTime(old));
                    // Cross the former 20-archive limit for every appender.
                    for (int i = 0; i < 22; i++) {
                        rolling.append(event);
                        rolling.getManager().rollover();
                    }
                }
            }
        }
        assertEquals(8, directories.size());
        for (Path directory : directories) {
            assertFalse(Files.exists(directory.resolve("2000-01-01-1.log.gz")));
            assertTrue(Files.exists(directory.resolve("2000-01-01-2.log.gz")));
            assertTrue(Files.exists(directory.resolve("other.log.gz")));
            try (var files = Files.list(directory)) {
                assertEquals(
                    24,
                    files.filter(path -> path.toString().endsWith(".log.gz")).count(),
                    directory.toString());
            }
        }
    }

    @Test
    void failureDetailsAreNotLogged() throws Exception {

        String user = "site/test\"\r\nfake_event\u2028";
        CmsAuthentificationException failure = new CmsAuthentificationException(
            Messages.get().container(Messages.ERR_LOGIN_FAILED_2, "private-data", "sensitive-detail"));
        String event = CmsLoginAudit.WEB.event(user, "2001:db8::1", CmsLoginAudit.reason(failure));
        assertEquals(1, event.lines().count());
        assertFalse(event.contains("\u2028"));
        assertFalse(event.contains("private-data"));
        assertFalse(event.contains("sensitive-detail"));
        JSONObject parsed = new JSONObject(event);
        assertEquals(user, parsed.getString("user"));
        assertEquals("2001:db8::1", parsed.getString("ip"));
        assertEquals("invalid_credentials", parsed.getString("reason"));
        assertEquals("failure", parsed.getString("outcome"));
        Instant.parse(parsed.getString("timestamp"));
        assertEquals(
            "locked",
            CmsLoginAudit.reason(
                new CmsAuthentificationException(Messages.get().container(Messages.ERR_LOGIN_FAILED_TEMP_DISABLED_4))));
        assertEquals(
            "second_factor",
            CmsLoginAudit.reason(
                new CmsAuthentificationException(Messages.get().container(Messages.ERR_VERIFICATION_FAILED_1))));
        assertTrue(CmsLoginAudit.WEB.event("A".repeat(10000), null, "rejected").length() < 500);
    }

    @Test
    void separateFiles(@TempDir Path temp) throws Exception {

        try (LoggerContext context = context(temp)) {
            context.start();
            CmsMockHttpServletRequest request = new CmsMockHttpServletRequest().withHost(
                "https",
                "public.example",
                443).withRemoteAddr("192.0.2.10").withRequestUri("/system/login/\"\r\nfake");
            context.getLogger(CmsSecurityIncidentLog.class.getName()).warn(CmsSecurityIncidentLog.event(request));
            for (CmsLoginAudit audit : CmsLoginAudit.values()) {
                String channel = audit.name().toLowerCase(java.util.Locale.ROOT);
                var logger = context.getLogger(CmsLoginAudit.class.getName() + "." + channel);
                logger.info(audit.event("test", "192.0.2.1", "invalid_credentials"));
                logger.info(audit.event("test", "192.0.2.1", null));
            }
        }
        for (String channel : new String[] {"workplace", "web"}) {
            var lines = Files.readAllLines(temp.resolve("opencms-" + channel + "-login.log"));
            assertEquals(2, lines.size());
            assertEquals("failure", new JSONObject(lines.get(0)).getString("outcome"));
            assertEquals("success", new JSONObject(lines.get(1)).getString("outcome"));
            for (String line : lines) {
                assertEquals(channel, new JSONObject(line).getString("channel"));
            }
        }
        var incidents = Files.readAllLines(temp.resolve("opencms-security-incidents.log"));
        assertEquals(1, incidents.size());
        assertEquals("/system/login/\"\r\nfake", new JSONObject(incidents.get(0)).getString("path"));
        assertEquals(0, Files.size(temp.resolve("main.log")));
        assertEquals(0, Files.size(temp.resolve("opencms-user.log")));
    }

    @Test
    void workplacePaths() {

        assertTrue(CmsSecurityIncidentLog.isWorkplacePath("/system/login"));
        assertTrue(CmsSecurityIncidentLog.isWorkplacePath("/system/login/editors/"));
        assertTrue(CmsSecurityIncidentLog.isWorkplacePath("/system/workplace/views/top_foot.jsp"));
        assertFalse(CmsSecurityIncidentLog.isWorkplacePath("/system/workplace/resources/logo.png"));
        assertFalse(CmsSecurityIncidentLog.isWorkplacePath("/system/login-example"));
        assertFalse(CmsSecurityIncidentLog.isWorkplacePath("/index.html"));
    }
}
