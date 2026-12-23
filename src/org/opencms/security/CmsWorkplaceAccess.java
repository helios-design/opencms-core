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

    private record Network(byte[] bytes, int prefix) {

        boolean contains(byte[] address) {

            if (bytes.length != address.length) {
                return false;
            }
            for (int bit = 0; bit < prefix; bit++) {
                if (((bytes[bit / 8] ^ address[bit / 8]) & (128 >> (bit % 8))) != 0) {
                    return false;
                }
            }
            return true;
        }
    }

    private final List<Network> networks = new ArrayList<>();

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
                    String[] parts = entry.getTextContent().trim().split("/", -1);
                    byte[] address = InetAddresses.forString(parts[0]).getAddress();
                    int bits = address.length * 8;
                    int prefix = parts.length == 1 ? bits : Integer.parseInt(parts[1]);
                    if (parts.length > 2 || prefix < 0 || prefix > bits) {
                        throw new IllegalArgumentException("Invalid network prefix");
                    }
                    policy.networks.add(new Network(address, prefix));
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
