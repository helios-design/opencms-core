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

import org.opencms.db.CmsDbEntryNotFoundException;
import org.opencms.json.JSONObject;
import org.opencms.main.CmsException;
import org.opencms.main.CmsLog;

import java.time.Instant;

import org.apache.commons.logging.Log;

/** Login audit channels, selected by entry point even for unknown accounts. */
public enum CmsLoginAudit {

    /** Workplace login dialogs. */
    WORKPLACE("workplace"),
    /** Website login forms and HTTP authentication. */
    WEB("web");

    private final String m_channel;
    private final Log m_log;

    CmsLoginAudit(String channel) {

        m_channel = channel;
        m_log = CmsLog.getLog(CmsLoginAudit.class.getName() + "." + channel);
    }

    static String quote(String value) {

        if (value == null) {
            return "null";
        }
        // Bound untrusted input before JSON escaping, without splitting surrogate pairs.
        int end = Math.min(value.length(), 256);
        if (end > 0 && Character.isHighSurrogate(value.charAt(end - 1))) {
            end--;
        }
        return JSONObject.quote(value.substring(0, end));
    }

    static String reason(CmsException failure) {

        String key = failure.getMessageContainer() == null ? null : failure.getMessageContainer().getKey();
        if (Messages.ERR_AUTH_BUSY_0.equals(key)) {
            return "rate_limited";
        }
        if (Messages.ERR_LOGIN_FAILED_TEMP_DISABLED_4.equals(key)) {
            return "locked";
        }
        if (Messages.ERR_LOGIN_FAILED_DISABLED_2.equals(key)) {
            return "disabled";
        }
        if (Messages.ERR_VERIFICATION_FAILED_1.equals(key)) {
            return "second_factor";
        }
        if (Messages.ERR_LOGIN_FAILED_WITH_MESSAGE_1.equals(key)) {
            return "logins_disabled";
        }
        if (failure instanceof CmsDbEntryNotFoundException
            || Messages.ERR_LOGIN_FAILED_2.equals(key)
            || Messages.ERR_LOGIN_FAILED_NO_USER_2.equals(key)) {
            return "invalid_credentials";
        }
        return "login_error";
    }

    /** Records a rejection before authentication, such as a missing field or inactive account. */
    public void rejected(String user, String ip) {

        write(user, ip, "rejected");
    }

    /** Records the final outcome. A null failure denotes success. Never include exception text or parameters. */
    public void result(String user, String ip, CmsException failure) {

        write(user, ip, failure == null ? null : reason(failure));
    }

    String event(String user, String ip, String reason) {

        return "{\"timestamp\":\""
            + Instant.now()
            + "\",\"channel\":\""
            + m_channel
            + "\",\"outcome\":\""
            + (reason == null ? "success" : "failure")
            + "\",\"user\":"
            + quote(user)
            + ",\"ip\":"
            + quote(ip)
            + ",\"reason\":"
            + quote(reason)
            + "}";
    }

    private void write(String user, String ip, String reason) {

        if (m_log.isInfoEnabled()) {
            m_log.info(event(user, ip, reason));
        }
    }
}
