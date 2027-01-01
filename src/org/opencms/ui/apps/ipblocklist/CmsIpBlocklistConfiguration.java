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

package org.opencms.ui.apps.ipblocklist;

import org.opencms.security.CmsRole;
import org.opencms.ui.CmsCssIcon;
import org.opencms.ui.apps.A_CmsWorkplaceApp;
import org.opencms.ui.apps.A_CmsWorkplaceAppConfiguration;
import org.opencms.ui.apps.CmsWorkplaceAppManager;
import org.opencms.ui.apps.I_CmsWorkplaceApp;
import org.opencms.ui.components.OpenCmsTheme;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;

import com.vaadin.server.Resource;
import com.vaadin.ui.Component;

/** Root administrators manage authentication restrictions in the Administration category. */
public class CmsIpBlocklistConfiguration extends A_CmsWorkplaceAppConfiguration {

    @Override
    public String getAppCategory() {

        return CmsWorkplaceAppManager.ADMINISTRATION_CATEGORY_ID;
    }

    @Override
    public I_CmsWorkplaceApp getAppInstance() {

        return new A_CmsWorkplaceApp() {

            @Override
            protected LinkedHashMap<String, String> getBreadCrumbForState(String state) {

                return null;
            }

            @Override
            protected Component getComponentForState(String state) {

                return new CmsIpBlocklistPanel();
            }

            @Override
            protected List<NavEntry> getSubNavEntries(String state) {

                return List.of();
            }
        };
    }

    @Override
    public Resource getIcon() {

        return new CmsCssIcon(OpenCmsTheme.ICON_ROLE);
    }

    @Override
    public String getId() {

        return "ipblocklist";
    }

    @Override
    public String getName(Locale locale) {

        return "IP Blocklist";
    }

    @Override
    public CmsRole getRequiredRole() {

        return CmsRole.ROOT_ADMIN;
    }
}
