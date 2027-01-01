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

import org.opencms.mail.CmsSimpleMail;
import org.opencms.main.CmsLog;
import org.opencms.main.OpenCms;

import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

import org.apache.commons.logging.Log;
import org.apache.commons.mail2.core.EmailException;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;

/** Bounded asynchronous delivery. Alert subjects and aggregation keys never contain request data. */
public final class CmsSecurityAlerts {

    private static final Log LOG = CmsLog.getLog(CmsSecurityAlerts.class);
    private static final Cache<String, Long> sent = Caffeine.newBuilder().maximumSize(256).build();
    private static final ThreadPoolExecutor queue = executor();
    private static final ThreadPoolExecutor alerts = executor();
    private static final java.util.Map<String, Integer> suppressed = new java.util.HashMap<>();

    private CmsSecurityAlerts() {}

    public static void send(String recipient, String subject, String body) {

        send(new CmsSimpleMail(), recipient, subject, body);
    }

    public static void submit(Runnable action) {

        enqueue(queue, action);
    }

    static synchronized void notify(String type, String body) {

        CmsHeliosSecurity settings = CmsHeliosSecurity.get();
        if (!settings.email || OpenCms.getRunLevel() != OpenCms.RUNLEVEL_4_SERVLET_ACCESS) {
            return;
        }
        if (reserve(type, settings.interval, System.currentTimeMillis())) {
            int count = suppressed.getOrDefault(type, 0);
            suppressed.remove(type);
            String summary = count == 0 ? body : body + "\nAdditional events since previous alert: " + count;
            enqueue(alerts, () -> sendIncident(new CmsSimpleMail(), settings, type, summary));
        } else {
            suppressed.merge(type, 1, Integer::sum);
        }
    }

    static synchronized boolean reserve(String type, long interval, long now) {

        // Each committed blocklist addition warrants its own notification, even during a burst.
        if ("ip_blocklist_added".equals(type) || "ip_blocklist_auto_added".equals(type)) {
            return true;
        }
        Long last = sent.getIfPresent(type);
        if (last != null && now - last < interval) {
            return false;
        }
        sent.put(type, now);
        return true;
    }

    static void send(CmsSimpleMail mail, String recipient, String subject, String body) {

        try {
            mail.setCharset("UTF-8");
            mail.setSocketConnectionTimeout(java.time.Duration.ofSeconds(5));
            mail.setSocketTimeout(java.time.Duration.ofSeconds(10));
            mail.addTo(recipient);
            mail.setSubject(subject);
            mail.setMsg(body);
            mail.send();
        } catch (Exception e) {
            LOG.error("Security email delivery failed. Check OpenCms SMTP configuration.");
        }
    }

    static void sendIncident(CmsSimpleMail mail, CmsHeliosSecurity settings, String type, String body) {

        if (settings.sender != null) {
            try {
                mail.setFrom(settings.sender);
                mail.setBounceAddress(settings.sender);
            } catch (EmailException e) {
                LOG.error("Unable to set security alert sender.");
                return;
            }
        }
        send(mail, settings.recipient, "OpenCms security incident - " + type, body);
    }

    private static void enqueue(ThreadPoolExecutor executor, Runnable action) {

        try {
            executor.execute(() -> {
                try {
                    action.run();
                } catch (Exception e) {
                    LOG.error("Security mail processing failed. Check mail settings and the security incident log.");
                }
            });
        } catch (java.util.concurrent.RejectedExecutionException e) {
            LOG.error("Security mail queue full");
        }
    }

    private static ThreadPoolExecutor executor() {

        return new ThreadPoolExecutor(
            0,
            1,
            15,
            TimeUnit.SECONDS,
            new ArrayBlockingQueue<>(128),
            Thread.ofPlatform().daemon().name("opencms-security-mail").factory());
    }
}
