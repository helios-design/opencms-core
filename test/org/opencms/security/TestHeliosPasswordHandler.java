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
 * For further information about Alkacon Software GmbH & Co. KG, please see the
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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.opencms.security.I_CmsPasswordSecurityEvaluator.SecurityLevel;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;

import org.apache.commons.codec.digest.DigestUtils;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Tests validation independently of the legacy OpenCms test site's password configuration. */
public class TestHeliosPasswordHandler {

    private static final String VALID = "Cobalt hazel!7 voyage";

    @Test
    void configurationAndGeneration() throws Exception {

        CmsHeliosPasswordHandler handler = new CmsHeliosPasswordHandler();
        handler.addConfigurationParameter("helios.minLength", "16");
        handler.addConfigurationParameter("helios.maxLength", "16");
        handler.addConfigurationParameter("helios.minSpecial", "2");
        handler.addConfigurationParameter("helios.minScore", "0");
        handler.initConfiguration();
        handler.validatePassword("A".repeat(14) + "!€");
        handler.validatePassword("A".repeat(14) + "!\uD83C\uDF1E");
        assertThrows(CmsSecurityException.class, () -> handler.validatePassword("A".repeat(15) + "!"));
        assertThrows(CmsSecurityException.class, () -> handler.validatePassword("A".repeat(13) + "!!"));
        assertThrows(CmsSecurityException.class, () -> handler.validatePassword("A".repeat(15) + "!!"));
        for (int i = 0; i < 10; i++) {
            String generated = handler.getRandomPassword();
            assertEquals(16, generated.length());
            handler.validatePassword(generated);
        }
    }

    @Test
    void defaults() throws Exception {

        CmsHeliosPasswordHandler handler = new CmsHeliosPasswordHandler();
        handler.initConfiguration();
        for (String password : new String[] {
            null,
            "",
            "xQ7!hY94wzL0pe",
            "Cobalt hazel 7 voyage",
            "Cobalt hazel\u200B7 voyage",
            "passwordpassword!",
            "a".repeat(128) + "!"}) {
            assertThrows(CmsSecurityException.class, () -> handler.validatePassword(password));
            assertEquals(SecurityLevel.invalid, handler.evaluatePasswordSecurity(password));
        }
        handler.validatePassword(VALID);
        assertEquals(SecurityLevel.strong, handler.evaluatePasswordSecurity(VALID));
        assertTrue(handler.getPasswordSecurityHint(Locale.ENGLISH).contains("15"));
        assertTrue(handler.getPasswordSecurityHint(Locale.ENGLISH).contains("128"));
        assertThrows(
            CmsSecurityException.class,
            () -> handler.validatePassword(VALID, "site/" + VALID.toUpperCase(Locale.ROOT)));
    }

    @Test
    void localBlocklist(@TempDir Path temp) throws Exception {

        Path file = Files.writeString(temp.resolve("blocked"), DigestUtils.sha256Hex(VALID));
        CmsHeliosPasswordHandler handler = new CmsHeliosPasswordHandler();
        handler.addConfigurationParameter("helios.blocklistFile", file.toString());
        handler.initConfiguration();
        assertThrows(CmsSecurityException.class, () -> handler.validatePassword(VALID));
        handler.validatePassword(handler.getRandomPassword());
        Files.writeString(file, "bad entry");
        CmsHeliosPasswordHandler invalid = new CmsHeliosPasswordHandler();
        invalid.addConfigurationParameter("helios.blocklistFile", file.toString());
        assertThrows(IllegalArgumentException.class, invalid::initConfiguration);
    }

    @Test
    void lowLevelVerificationStillSupportsLegacyHashes() throws Exception {

        CmsDefaultPasswordHandler old = new CmsDefaultPasswordHandler();
        old.initConfiguration();
        CmsHeliosPasswordHandler handler = new CmsHeliosPasswordHandler();
        handler.initConfiguration();
        assertTrue(handler.checkPassword("short", old.digest("short"), false));
    }

    @Test
    void rejectInvalidConfiguration() {

        for (String key : new String[] {
            "helios.minLength",
            "helios.maxLength",
            "helios.minSpecial",
            "helios.minScore"}) {
            CmsHeliosPasswordHandler handler = new CmsHeliosPasswordHandler();
            handler.addConfigurationParameter(key, "-1");
            assertThrows(IllegalArgumentException.class, handler::initConfiguration);
        }
    }
}
