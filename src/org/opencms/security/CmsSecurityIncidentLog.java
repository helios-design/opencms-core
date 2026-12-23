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

import static org.opencms.security.CmsLoginAudit.quote;

import org.opencms.main.CmsLog;
import org.opencms.main.OpenCms;
import org.opencms.main.OpenCmsServlet;
import org.opencms.site.CmsSiteManagerImpl;
import org.opencms.workplace.CmsWorkplace;
import org.opencms.workplace.CmsWorkplaceLoginHandler;

import java.time.Instant;

import org.apache.commons.logging.Log;

import jakarta.servlet.http.HttpServletRequest;

/** Security incidents from access to Workplace endpoints. */
public final class CmsSecurityIncidentLog {

    private static final String LOGGED = CmsSecurityIncidentLog.class.getName() + ".domainMismatch";
    private static final Log LOG = CmsLog.getLog(CmsSecurityIncidentLog.class);

    private CmsSecurityIncidentLog() {

        // Static methods only.
    }

    /**
     * Checks the configured Workplace servers and records a mismatch once per request.
     * Callers retain their own access policy, including any single-site exceptions.
     *
     * @param request the incoming Workplace request
     * @return whether the request matches a Workplace server
     */
    public static boolean checkWorkplaceDomain(HttpServletRequest request) {

        CmsSiteManagerImpl sites = OpenCms.getSiteManager();
        boolean matches = sites.isWorkplaceRequest(request);
        if (!matches
            && request != null
            && (sites.getWorkplaceSiteMatcher() != null || CmsHeliosSecurity.get().strict)
            && request.getAttribute(LOGGED) == null) {
            request.setAttribute(LOGGED, Boolean.TRUE);
            String body = event(request);
            LOG.warn(body);
            CmsSecurityAlerts.notify("workplace_domain_mismatch", body);
        }
        return matches;
    }

    /**
     * @param path the OpenCms servlet path, without the servlet mapping
     * @return whether the request targets a login or legacy Workplace feature
     */
    public static boolean isWorkplacePath(String path) {

        String login = CmsWorkplaceLoginHandler.LOGIN_HANDLER;
        String workplace = CmsWorkplace.VFS_PATH_WORKPLACE;
        return path.startsWith(OpenCmsServlet.HANDLE_BUILTIN_SERVICE)
            || path.equals(login)
            || path.startsWith(login + "/")
            || path.equals(workplace.substring(0, workplace.length() - 1))
            || (path.startsWith(workplace) && !path.startsWith(CmsWorkplace.VFS_PATH_RESOURCES));
    }

    /** Enforces the same policy for UI, legacy and RPC entry points. */
    public static boolean permitsWorkplace(HttpServletRequest request, boolean multiSite) {

        CmsHeliosSecurity policy = CmsHeliosSecurity.get();
        if (!checkWorkplaceDomain(request) && (policy.strict || multiSite)) {
            return false;
        }
        if (!request.isSecure() && !CmsHeliosSecurityFilter.localHttp(request)) {
            report("workplace_insecure_transport", null, request.getRemoteAddr(), request.getServerName());
            return false;
        }
        if (policy.allowlist != null && !policy.allowlist.allows(request.getRemoteAddr())) {
            report("workplace_ip_denied", null, request.getRemoteAddr(), request.getServerName());
            return false;
        }
        return CmsHeliosSecurityFilter.markWorkplace(request);
    }

    public static void report(String type, org.opencms.file.CmsRequestContext context, String detail) {

        report(type, context.getCurrentUser().getName(), context.getRemoteAddress(), detail);
    }

    /** Records a fixed event name and bounded fields, never request parameters or exception text. */
    public static void report(String type, String user, String ip, String detail) {

        String body = "{\"timestamp\":\""
            + Instant.now()
            + "\",\"event\":"
            + quote(type)
            + ",\"user\":"
            + quote(user)
            + ",\"ip\":"
            + quote(ip)
            + ",\"detail\":"
            + quote(detail)
            + "}";
        LOG.warn(body);
        CmsSecurityAlerts.notify(type, body);
    }

    static String event(HttpServletRequest request) {

        // Never log query strings or URL-rewritten session IDs.
        String path = request.getRequestURI();
        int end = path.indexOf(';');
        if (end >= 0) {
            path = path.substring(0, end);
        }
        return "{\"timestamp\":\""
            + Instant.now()
            + "\",\"event\":\"workplace_domain_mismatch\",\"ip\":"
            + quote(request.getRemoteAddr())
            + ",\"host\":"
            + quote(request.getServerName())
            + ",\"scheme\":"
            + quote(request.getScheme())
            + ",\"port\":"
            + request.getServerPort()
            + ",\"method\":"
            + quote(request.getMethod())
            + ",\"path\":"
            + quote(path)
            + "}";
    }
}
