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

import org.opencms.main.CmsSessionInfo;
import org.opencms.main.OpenCms;

import java.io.IOException;

import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

/** Checks revoked sessions before servlet dispatch, including Vaadin callbacks. */
public final class CmsHeliosSecurityFilter implements Filter {

    /** Fixed at startup, before the container finalizes its session cookie settings. */
    private static final boolean LOCAL_HTTP = Boolean.getBoolean("opencms.helios.localHttp");

    private static final ThreadLocal<HttpServletRequest> CURRENT = new ThreadLocal<>();

    private static final String WORKPLACE = CmsHeliosSecurityFilter.class.getName() + ".workplace";

    public static String clientIp() {

        HttpServletRequest request = CURRENT.get();
        return request == null ? null : request.getRemoteAddr();
    }

    /** Only a directly addressed local developer instance may use HTTP cookies. */
    public static boolean localHttp(HttpServletRequest request) {

        return localHttp(LOCAL_HTTP, request);
    }

    public static boolean localHttpEnabled() {

        return LOCAL_HTTP;
    }

    public static boolean markWorkplace(HttpServletRequest request) {

        HttpSession session = request.getSession(false);
        if (session != null) {
            CmsSessionInfo info = OpenCms.getSessionManager().getSessionInfo(session);
            if (info != null && expired(info, System.currentTimeMillis())) {
                session.invalidate();
                return false;
            }
            session.setAttribute(WORKPLACE, Boolean.TRUE);
        }
        return true;
    }

    /** Require a new interactive login before a sensitive operation on an older session. */
    public static void requireRecentLogin() throws CmsSecurityException {

        HttpServletRequest request = CURRENT.get();
        if (request != null) {
            CmsSessionInfo info = OpenCms.getSessionManager().getSessionInfo(request);
            if (info != null && System.currentTimeMillis() - info.getTimeCreated() >= CmsHeliosSecurity.get().reauth) {
                HttpSession session = request.getSession(false);
                if (session != null) {
                    session.invalidate();
                }
                throw new CmsSecurityException(Messages.get().container(Messages.ERR_REAUTH_0));
            }
        }
    }

    static boolean expired(CmsSessionInfo info, long now) {

        CmsHeliosSecurity policy = CmsHeliosSecurity.get();
        return now - info.getTimeCreated() >= policy.lifetime || now - info.getTimeLastAction() >= policy.idle;
    }

    static boolean localHttp(boolean enabled, HttpServletRequest request) {

        if (!enabled || request.isSecure() || !"http".equalsIgnoreCase(request.getScheme())) {
            return false;
        }
        String host = request.getServerName();
        return ("localhost".equalsIgnoreCase(host) || "[::1]".equals(host) || loopback(host))
            && loopback(request.getRemoteAddr());
    }

    private static boolean loopback(String address) {

        return address != null
            && com.google.common.net.InetAddresses.isInetAddress(address)
            && com.google.common.net.InetAddresses.forString(address).isLoopbackAddress();
    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
    throws IOException, ServletException {

        HttpServletRequest req = (HttpServletRequest)request;
        HttpServletResponse res = (HttpServletResponse)response;
        // The container cookie policy is application-wide, including the setup servlet.
        if (LOCAL_HTTP && !req.isSecure() && !localHttp(req)) {
            res.sendError(HttpServletResponse.SC_NOT_FOUND);
            return;
        }
        if (OpenCms.getRunLevel() != OpenCms.RUNLEVEL_4_SERVLET_ACCESS) {
            chain.doFilter(req, res);
            return;
        }
        CURRENT.set(req);
        try {
            String path = req.getServletPath();
            if ("/setup".equals(path)
                || "/update".equals(path)
                || "/webdav".equals(path)
                || path.startsWith("/webdav/")) {
                CmsSecurityIncidentLog.report("maintenance_endpoint_access", null, req.getRemoteAddr(), path);
            }
            HttpSession session = req.getSession(false);
            if (session != null && session.getAttribute(CmsSessionInfo.ATTRIBUTE_SESSION_ID) != null) {
                CmsSessionInfo info = OpenCms.getSessionManager().getSessionInfo(session);
                if (info == null
                    || (session.getAttribute(WORKPLACE) != null && expired(info, System.currentTimeMillis()))) {
                    session.invalidate();
                    res.sendError(HttpServletResponse.SC_UNAUTHORIZED);
                    return;
                }
            }
            chain.doFilter(req, res);
        } finally {
            CURRENT.remove();
        }
    }
}
