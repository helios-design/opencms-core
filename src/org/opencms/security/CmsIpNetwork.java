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

import java.net.InetAddress;
import java.net.UnknownHostException;

import com.google.common.net.InetAddresses;

/** Numeric network shared by the Workplace allowlist and the authentication blocklist. */
record CmsIpNetwork(byte[] bytes, int prefix) {

    static CmsIpNetwork parse(String input) {

        String[] parts = input.split("/", -1);
        if (parts.length > 2
            || parts[0].contains("%")
            || !InetAddresses.isInetAddress(parts[0])
            || (parts.length == 2 && !parts[1].matches("[0-9]{1,3}"))) {
            throw new IllegalArgumentException("Enter a numeric IPv4 or IPv6 address or CIDR network.");
        }
        byte[] bytes = InetAddresses.forString(parts[0]).getAddress();
        int bits = bytes.length * 8;
        int prefix = parts.length == 1 ? bits : Integer.parseInt(parts[1]);
        if (prefix > bits) {
            throw new IllegalArgumentException("Invalid network prefix.");
        }
        for (int bit = prefix; bit < bits; bit++) {
            bytes[bit / 8] &= ~(128 >> (bit % 8));
        }
        return new CmsIpNetwork(bytes, prefix);
    }

    String address() {

        try {
            return InetAddresses.toAddrString(InetAddress.getByAddress(bytes));
        } catch (UnknownHostException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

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
