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

package org.opencms.ui.login;

import org.opencms.file.CmsDataAccessException;
import org.opencms.file.CmsObject;
import org.opencms.file.CmsUser;
import org.opencms.i18n.CmsEncoder;
import org.opencms.main.CmsException;
import org.opencms.main.OpenCms;
import org.opencms.security.CmsSecurityException;
import org.opencms.ui.Messages;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import org.apache.commons.codec.digest.DigestUtils;

/**
 * Helper class for dealing with authorization tokens for the 'forgot password' functionality.<p>
 *
 * When a user requests a link to change his password, an authorization token is generated and also stored in the user's
 * additional info (in a slightly different form). When the user opens the 'change password' link sent to him, the authentication
 * token is validated by comparing it to the token in the user's additional info. Additionally, the system checks whether the age
 * of the token stored in the additional infos is older than the maximum age, which can also be configured.
 *
 */
public class CmsTokenValidator {

    /** Additional info key to store the authorization data. */
    public static final String ADDINFO_KEY = "RESET_AUTH";

    private static final SecureRandom RANDOM = new SecureRandom();

    /** The user. */
    private CmsUser m_user;

    /**
     * Removes an authorization token from the user's additional information.<p>
     *
     * @param cms the CMS context
     * @param user the user
     * @throws CmsException if something goes wrong
     */
    public static void clearToken(CmsObject cms, CmsUser user) throws CmsException {

        user.getAdditionalInfo().remove(ADDINFO_KEY);
        cms.writeUser(user);
    }

    /** Recheck expiry, current credentials and token replacement at submission, including already-open tabs. */
    public static synchronized CmsUser consume(CmsObject cms, CmsUser expected) throws CmsException {

        CmsUser user = cms.readUser(expected.getId());
        Object state = expected.getAdditionalInfo(ADDINFO_KEY);
        if (state == null
            || !state.equals(user.getAdditionalInfo(ADDINFO_KEY))
            || !java.util.Objects.equals(user.getEmail(), expected.getEmail())
            || !java.util.Objects.equals(user.getPassword(), expected.getPassword())
            || user.isServiceAccount()
            || !user.isEnabled()
            || user.isManaged()
            || user.isWebuser()
            || expired((String)state, OpenCms.getLoginManager().getTokenLifetime())) {
            throw new CmsSecurityException(Messages.get().container(Messages.GUI_PWCHANGE_INVALID_TOKEN_0));
        }
        clearToken(cms, user);
        return user;
    }

    /**
     * Creates a new token for the given user and stores it in the user's additional info.<p>
     *
     * @param cms the CMS context
     * @param user the user
     * @param currentTime the current time
     * @return the authorization token
     * @throws CmsException if something goes wrong
     */
    public static synchronized String createToken(CmsObject cms, CmsUser user, long currentTime) throws CmsException {

        user = cms.readUser(user.getId());
        if (user.isServiceAccount()) {
            throw new CmsSecurityException(Messages.get().container(Messages.GUI_PWCHANGE_INVALID_TOKEN_0));
        }
        byte[] random = new byte[32];
        RANDOM.nextBytes(random);
        String randomKey = HexFormat.of().formatHex(random);
        String value = CmsEncoder.encodeStringsAsBase64Parameter(
            Arrays.asList(fingerprint(user, randomKey), "" + currentTime));
        user.setAdditionalInfo(ADDINFO_KEY, value);
        cms.writeUser(user);
        return CmsEncoder.encodeStringsAsBase64Parameter(Arrays.asList(user.getName(), randomKey));
    }

    private static boolean expired(String state, long maxAge) {

        List<String> parts = CmsEncoder.decodeStringsFromBase64Parameter(state);
        if (parts.size() != 2) {
            return true;
        }
        long created = Long.parseLong(parts.get(1));
        long age = System.currentTimeMillis() - created;
        return age < 0 || age >= maxAge;
    }

    private static String fingerprint(CmsUser user, String secret) {

        return DigestUtils.sha256Hex(
            user.getId().toString() + ":" + user.getEmail() + ":" + user.getPassword() + ":" + secret);
    }

    /**
     * Gets the user.<p>
     *
     * @return the user
     */
    public CmsUser getUser() {

        return m_user;
    }

    /**
     * Validates the authentication token against the token stored in the user's additional info.<p>
     *
     * @param cms the CMS context
     * @param token the authentication token
     * @param maxAgeMillis the maximum token age in milliseconds
     *
     * @return null if the validation is succesfull, or a string containing the error message if not
     * @throws CmsException if something goes wrong
     */
    public String validateToken(CmsObject cms, String token, long maxAgeMillis) throws CmsException {

        m_user = null;
        if (token == null || token.length() > 4096) {
            return "Invalid token";
        }
        try {
            List<String> tokenValues = CmsEncoder.decodeStringsFromBase64Parameter(token);

            if (tokenValues.size() != 2 || tokenValues.get(1).length() != 64) {
                return "Invalid token";
            }
            CmsUser user = cms.readUser(tokenValues.get(0));
            String userValue = (String)user.getAdditionalInfo(ADDINFO_KEY);
            if (userValue == null) {
                return "no additional infos found";
            }
            List<String> userValues = CmsEncoder.decodeStringsFromBase64Parameter(userValue);
            if (!user.isServiceAccount()
                && user.isEnabled()
                && !user.isManaged()
                && !user.isWebuser()
                && userValues.size() == 2
                && MessageDigest.isEqual(
                    userValues.get(0).getBytes(StandardCharsets.UTF_8),
                    fingerprint(user, tokenValues.get(1)).getBytes(StandardCharsets.UTF_8))) {
                if (expired(userValue, maxAgeMillis)) {
                    return "Auth token too old";
                }
                m_user = user;
                return null;
            } else {
                return "Key mismatch";
            }
        } catch (IllegalArgumentException e) {
            return "Token parse error";
        } catch (CmsDataAccessException e) {
            return "User not found";
        }
    }

}
