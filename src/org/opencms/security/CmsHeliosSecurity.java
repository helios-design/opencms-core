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

import org.opencms.main.OpenCms;
import org.opencms.util.CmsRequestUtil;

import java.nio.file.Path;
import java.util.Map;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

import jakarta.mail.internet.AddressException;
import jakarta.mail.internet.InternetAddress;
import jakarta.servlet.http.HttpServletResponse;

/** Application-scoped policy loaded with the OpenCms system configuration. */
public final class CmsHeliosSecurity {

    private static volatile CmsHeliosSecurity current = new CmsHeliosSecurity(Map.of(), Path.of("."));

    private final boolean discloseOpenCmsVersion;
    private final boolean enforceWebUserLoginStrength;
    final boolean strict;
    final boolean email;
    final String recipient;
    final String sender;
    final long interval;
    final long idle;
    final long lifetime;
    final long reauth;
    final CmsWorkplaceAccess allowlist;
    final CmsAuthenticationLimits limits;
    private final CmsIpBlocklist blocklist;
    final Semaphore hashes;

    CmsHeliosSecurity(Map<String, String> values, Path config) {

        discloseOpenCmsVersion = flag(values, "disclose-opencms-version", false);
        enforceWebUserLoginStrength = flag(values, "enforce-web-user-login-strength", false);
        strict = flag(values, "strict-workplace", true);
        email = flag(values, "email-alerts", true);
        recipient = values.getOrDefault("alert-recipient", "opsec@heliosdesign.co.za");
        if (!recipient.matches("[^\\s,;@]+@[^\\s,;@]+")) {
            throw new IllegalArgumentException("Invalid security alert recipient");
        }
        sender = validateSender(values.get("alert-sender"));
        interval = minutes(values, "alert-interval-minutes", 15);
        idle = minutes(values, "workplace-idle-minutes", 20);
        lifetime = minutes(values, "workplace-lifetime-minutes", 480);
        reauth = minutes(values, "reauth-minutes", 15);
        hashes = new Semaphore(number(values, "max-concurrent-hashes", 8), true);
        allowlist = flag(values, "workplace-allowlist", false)
        ? CmsWorkplaceAccess.load(config.resolve("helios-workplace-allowlist.xml"))
        : null;
        blocklist = new CmsIpBlocklist(
            flag(values, "ip-blocklist-enabled", true),
            number(values, "ip-blocklist-refresh-seconds", 300),
            flag(values, "ip-auto-block-enabled", false),
            TimeUnit.HOURS.toMillis(number(values, "ip-auto-block-hours", 24)),
            allowlist);
        limits = new CmsAuthenticationLimits(
            number(values, "failures-per-ip-minute", 20),
            number(values, "failures-per-account-quarter-hour", 15),
            minutes(values, "ip-block-minutes", 30),
            number(values, "resets-per-hour", 3),
            blocklist);
    }

    public static void configure(Map<String, String> values, String config) {

        current = new CmsHeliosSecurity(values, Path.of(config));
    }

    public static CmsHeliosSecurity get() {

        return current;
    }

    static Semaphore acquireHash() throws CmsPasswordEncryptionException {

        Semaphore pool = current.hashes;
        try {
            if (pool.tryAcquire(250, TimeUnit.MILLISECONDS)) {
                return pool;
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        CmsSecurityIncidentLog.report("hash_capacity_reached", null, CmsHeliosSecurityFilter.clientIp(), null);
        throw new CmsPasswordEncryptionException(Messages.get().container(Messages.ERR_AUTH_BUSY_0));
    }

    private static boolean flag(Map<String, String> values, String key, boolean fallback) {

        return switch (values.getOrDefault(key, Boolean.toString(fallback))) {
            case "true" -> true;
            case "false" -> false;
            default -> throw new IllegalArgumentException("Invalid " + key);
        };
    }

    private static long minutes(Map<String, String> values, String key, int fallback) {

        return TimeUnit.MINUTES.toMillis(number(values, key, fallback));
    }

    private static int number(Map<String, String> values, String key, int fallback) {

        int n = Integer.parseInt(values.getOrDefault(key, Integer.toString(fallback)));
        if (n < 1 || n > 100000) {
            throw new IllegalArgumentException("Invalid " + key);
        }
        return n;
    }

    private static String validateSender(String address) {

        if (address == null) {
            return null;
        }
        // Accept a single bare mailbox, never display names, lists or header text.
        if (address.length() <= 254 && address.matches("[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9.-]+")) {
            try {
                new InternetAddress(address, true).validate();
                for (String label : address.substring(address.indexOf('@') + 1).split("[.]", -1)) {
                    if (label.isEmpty() || label.length() > 63 || label.startsWith("-") || label.endsWith("-")) {
                        throw new IllegalArgumentException("Invalid security alert sender");
                    }
                }
                return address;
            } catch (AddressException e) {
                // Do not echo untrusted configuration text.
            }
        }
        throw new IllegalArgumentException("Invalid security alert sender");
    }

    /** Only advertise OpenCms when explicitly enabled. Leave other server headers untouched. */
    public void applyServerHeader(HttpServletResponse response) {

        if (discloseOpenCmsVersion) {
            response.setHeader(CmsRequestUtil.HEADER_SERVER, OpenCms.getSystemInfo().getVersion());
        }
    }

    public CmsIpBlocklist blocklist() {

        return blocklist;
    }

    /** Whether web users must meet the Workplace password policy when signing in. */
    public boolean enforceWebUserLoginStrength() {

        return enforceWebUserLoginStrength;
    }

    public CmsAuthenticationLimits limits() {

        return limits;
    }
}
