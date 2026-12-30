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
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.opencms.file.CmsUser;
import org.opencms.jsp.userdata.CmsJspUserDataRequestBean;
import org.opencms.jsp.userdata.CmsUserDataRequestManager;
import org.opencms.jsp.userdata.CmsUserDataResourceHandler;
import org.opencms.repository.CmsRepository;
import org.opencms.test.mock.CmsMockHttpServletRequest;
import org.opencms.test.mock.CmsMockHttpServletResponse;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.xpath.XPathFactory;

import org.junit.jupiter.api.Test;

/** Verify entry points reject requests before credential checks, storage or mail delivery. */
public class TestDisabledInterfaces {

    @Test
    void publicDataRequests() throws Exception {

        var bean = new CmsJspUserDataRequestBean();
        for (String action : List.of("request", "view", "viewauth")) {
            assertEquals("error", bean.action(null, Map.of("action", new String[] {action})));
            assertTrue(bean.isError());
            assertNull(bean.getInfoHtml());
        }
        var manager = new CmsUserDataRequestManager();
        assertThrows(IllegalStateException.class, () -> manager.startUserDataRequest(null, null, (CmsUser)null));
        assertThrows(
            IllegalStateException.class,
            () -> manager.startUserDataRequest(null, null, "user@example.invalid"));

        // An upgraded installation can still have the old resource handler registered.
        var handler = new CmsUserDataResourceHandler();
        assertFalse(CmsUserDataResourceHandler.isInitialized());
        assertNull(handler.initResource(null, null, new CmsMockHttpServletRequest(), new CmsMockHttpServletResponse()));
    }

    @Test
    void repositorySessions() {

        var repository = new CmsRepository();
        assertFalse(CmsRepository.REPOSITORY_ACCESS_ENABLED);
        CmsSecurityException denied = assertThrows(
            CmsSecurityException.class,
            () -> repository.login("user", "unused"));
        assertEquals("ERR_REPOSITORY_DISABLED_0", denied.getMessageContainer().getKey());
    }

    @Test
    void servletRestrictions() throws Exception {

        var descriptor = Path.of("webapp/WEB-INF/web.xml").toFile();
        var document = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(descriptor);
        var xpath = XPathFactory.newInstance().newXPath();
        for (String path : List.of("/services/*", "/cmisatom/*", "/webdav/*")) {
            assertEquals("0", xpath.evaluate("count(/web-app/servlet-mapping[url-pattern='" + path + "'])", document));
        }
        for (String path : List.of("/services/*", "/cmisatom/*")) {
            String rule = "/web-app/security-constraint[auth-constraint[not(role-name)]]"
                + "/web-resource-collection[not(http-method or http-method-omission) and url-pattern='"
                + path
                + "']";
            assertEquals("1", xpath.evaluate("count(" + rule + ")", document));
        }
    }
}
