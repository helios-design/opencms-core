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

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import javax.xml.parsers.DocumentBuilderFactory;

import org.w3c.dom.Element;

import com.google.common.net.InetAddresses;

/** Numeric IPv4 and IPv6 networks. Never resolve host names from the policy or request. */
final class CmsWorkplaceAccess {

    private final List<CmsIpNetwork> networks = new ArrayList<>();

    static CmsWorkplaceAccess load(Path path) {

        CmsWorkplaceAccess policy = new CmsWorkplaceAccess();
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newDefaultInstance();
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setXIncludeAware(false);
            Element root = factory.newDocumentBuilder().parse(path.toFile()).getDocumentElement();
            if (!"workplace-allowlist".equals(root.getTagName())) {
                throw new IllegalArgumentException("Expected workplace-allowlist");
            }
            for (var child = root.getFirstChild(); child != null; child = child.getNextSibling()) {
                if (child instanceof Element entry) {
                    if (!"allow".equals(entry.getTagName())) {
                        throw new IllegalArgumentException("Expected allow");
                    }
                    policy.networks.add(CmsIpNetwork.parse(entry.getTextContent().trim()));
                }
            }
            if (policy.networks.isEmpty()) {
                throw new IllegalArgumentException("Empty allowlist");
            }
            return policy;
        } catch (Exception e) {
            throw new IllegalArgumentException("Cannot load Workplace allowlist " + path, e);
        }
    }

    boolean allows(String ip) {

        if (ip == null || !InetAddresses.isInetAddress(ip)) {
            return false;
        }
        byte[] address = InetAddresses.forString(ip).getAddress();
        return networks.stream().anyMatch(network -> network.contains(address));
    }
}
