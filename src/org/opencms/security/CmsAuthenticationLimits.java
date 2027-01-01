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

import java.time.Duration;
import java.util.Locale;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;

/** Node-local, bounded counters. Concurrent requests for a key update its window atomically. */
public final class CmsAuthenticationLimits {

    private final Cache<String, Window> windows;
    private final Cache<String, String> adminAddresses = Caffeine.newBuilder().maximumSize(4096).expireAfterAccess(
        Duration.ofDays(30)).build();

    private final int ipLimit;

    private final int accountLimit;
    private final long block;
    private final int resets;
    private final CmsIpBlocklist blocklist;

    CmsAuthenticationLimits(int ipLimit, int accountLimit, long block, int resets, CmsIpBlocklist blocklist) {

        this.blocklist = blocklist;

        this.ipLimit = ipLimit;
        this.accountLimit = accountLimit;
        this.block = block;
        this.resets = resets;
        windows = Caffeine.newBuilder().maximumSize(50000).expireAfterWrite(
            Duration.ofMillis(Math.max(block, 3600000))).build();
    }

    private static String key(String user) {

        return user == null ? "" : user.trim().replaceFirst("^/+", "").toLowerCase(Locale.ROOT);
    }

    /** Use the first successful login as a baseline on each node. */
    public void administratorLogin(String user, String ip) {

        if (ip != null && !ip.isBlank()) {
            String previous = adminAddresses.asMap().put(user, ip);
            if (previous != null && !previous.equals(ip)) {
                CmsSecurityIncidentLog.report("administrator_address_changed", user, ip, null);
            }
        }
    }

    public void check(String user, String ip) throws CmsAuthentificationException {

        blocklist.checkLogin(user, ip);

        boolean retry = blocked("retry:" + ip);
        if (retry && user != null && user.length() <= 512) {
            recordLoginAbuse(ip);
        }
        if (user == null || user.length() > 512 || retry || blocked("ip:" + ip) || blocked("account:" + key(user))) {
            throw new CmsAuthentificationException(Messages.get().container(Messages.ERR_AUTH_BUSY_0));
        }
    }

    public void denied(String user, String ip) {

        if (hit("denied:" + ip + ":" + key(user), 5, 60000, 60000).count == 5) {
            CmsSecurityIncidentLog.report("repeated_permission_denial", user, ip, null);
        }
    }

    public void failure(String user, String ip) {

        if (user == null || user.length() > 512) {
            return;
        }
        recordLoginAbuse(ip);
        Window byIp = hit("ip:" + ip, ipLimit, 60000, block);
        Window account = hit("account:" + key(user), accountLimit, 900000, 900000);
        if (byIp.count >= 5 && byIp.count < ipLimit) {
            // Reject rapid retries without sleeping on servlet worker threads.
            hit("retry:" + ip, 1, 1000, 250L << Math.min(5, byIp.count - 5));
        }
        if (byIp.count == ipLimit || account.count == accountLimit) {
            CmsSecurityIncidentLog.report("login_rate_limited", user, ip, null);
        } else if (byIp.count == 5 || account.count == 5) {
            CmsSecurityIncidentLog.report("repeated_login_failures", user, ip, null);
        }
    }

    public boolean resetAllowed(String user, String ip) {

        if (!blocklist.resetAllowed(user, ip)) {
            return false;
        }

        if (blocklist.automatic
            && user != null
            && user.length() <= 512
            && ip != null
            && ip.equals(CmsHeliosSecurityFilter.clientIp())) {
            // Include requests rejected by the per-account limit, without changing ordinary reset counters.
            String key = "auto-reset:" + ip;
            int threshold = 10 * resets + 1;
            if (!blocked(key) && hit(key, threshold, 3600000, 3600000).count == threshold) {
                if (blocklist.autoBlock(ip, threshold + " password reset requests in one hour")) {
                    return false;
                }
            }
        }
        if (user == null
            || user.length() > 512
            || blocked("reset-ip:" + ip)
            || blocked("reset:" + key(user))
            || hit("reset-ip:" + ip, 10 * resets + 1, 3600000, 3600000).count > 10 * resets
            || hit("reset:" + key(user), resets + 1, 3600000, 3600000).count > resets) {
            CmsSecurityIncidentLog.report("password_reset_rate_limited", user, ip, null);
            return false;
        }
        return true;
    }

    private boolean blocked(String key) {

        Window w = windows.getIfPresent(key);
        return w != null && w.until > System.currentTimeMillis();
    }

    private Window hit(String key, int max, long period, long penalty) {

        long now = System.currentTimeMillis();
        return windows.asMap().compute(key, (k, w) -> {
            if (w != null && w.until > now) {
                return w;
            }
            if (w == null || w.until > 0 || now - w.start >= period) {
                w = new Window(now, 0, 0);
            }
            return new Window(w.start, w.count + 1, w.count + 1 >= max ? now + penalty : 0);
        });
    }

    private void recordLoginAbuse(String ip) {

        if (blocklist.automatic && ip != null && ip.equals(CmsHeliosSecurityFilter.clientIp())) {
            // Backoff rejects rapid retries before password verification. Count these only for IP abuse.
            String key = "auto-login:" + ip;
            if (!blocked(key) && hit(key, ipLimit, 60000, 60000).count == ipLimit) {
                blocklist.autoBlock(ip, ipLimit + " login failures or rapid retries in one minute");
            }
        }
    }

    private record Window(long start, int count, long until) {}
}
