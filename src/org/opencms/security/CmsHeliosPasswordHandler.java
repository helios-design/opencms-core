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

import java.io.BufferedReader;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

import org.apache.commons.codec.digest.DigestUtils;

import com.nulabinc.zxcvbn.Zxcvbn;

/** Helios strength policy for password creation, changes and login attempts. */
public class CmsHeliosPasswordHandler extends CmsDefaultPasswordHandler {

    private static final String ALPHABET = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Pattern SPECIAL = Pattern.compile("[\\p{P}\\p{S}]");
    private static final String SYMBOLS = "!#$%&*+-=?@^_~";
    private static final Zxcvbn ESTIMATOR = new Zxcvbn();

    private Set<String> m_blocked = Set.of();
    private int m_maxLength = 128;
    private int m_minLength = 15;
    private int m_minScore = 3;
    private int m_minSpecial = 1;

    /** Load a local, curated list once. Fail startup if a configured list cannot be used. */
    private static Set<String> readBlocklist(Path path) {

        Set<String> hashes = new HashSet<>();
        Pattern digest = Pattern.compile("[0-9a-f]{64}");
        try (BufferedReader reader = Files.newBufferedReader(path)) {
            String line;
            while ((line = reader.readLine()) != null) {
                String hash = line.strip().toLowerCase(Locale.ROOT);
                if (!digest.matcher(hash).matches()) {
                    throw new IllegalArgumentException("Invalid SHA-256 entry in " + path);
                }
                hashes.add(hash);
            }
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot read Helios password blocklist " + path, e);
        }
        if (hashes.isEmpty()) {
            throw new IllegalArgumentException("Empty Helios password blocklist " + path);
        }
        return hashes;
    }

    @Override
    public SecurityLevel evaluatePasswordSecurity(String password) {

        try {
            return checkPolicy(password, null) >= 3 ? SecurityLevel.strong : SecurityLevel.weak;
        } catch (CmsSecurityException e) {
            return SecurityLevel.invalid;
        }
    }

    @Override
    public String getPasswordSecurityHint(Locale locale) {

        return Messages.get().getBundle(
            locale).key(Messages.GUI_HELIOS_PASSWORD_HINT_3, m_minLength, m_maxLength, m_minSpecial);
    }

    @Override
    public String getRandomPassword() {

        int length = Math.clamp(20, m_minLength, m_maxLength);
        for (int attempt = 0; attempt < 32; attempt++) {
            char[] chars = new char[length];
            for (int i = 0; i < length; i++) {
                String alphabet = i < m_minSpecial ? SYMBOLS : ALPHABET;
                int index = RANDOM.nextInt(i + 1);
                chars[i] = chars[index];
                chars[index] = alphabet.charAt(RANDOM.nextInt(alphabet.length()));
            }
            String password = new String(chars);
            if (evaluatePasswordSecurity(password) != SecurityLevel.invalid) {
                return password;
            }
        }
        throw new IllegalStateException("Could not generate a password satisfying the Helios policy");
    }

    @Override
    public void initConfiguration() {

        super.initConfiguration();
        // Bound the work done by the strength estimator on untrusted input.
        m_minLength = setting("helios.minLength", m_minLength, 8, 128);
        m_maxLength = setting("helios.maxLength", m_maxLength, m_minLength, 128);
        m_minSpecial = setting("helios.minSpecial", m_minSpecial, 1, m_minLength);
        m_minScore = setting("helios.minScore", m_minScore, 0, 4);
        String file = getConfiguration().get("helios.blocklistFile");
        if (file != null) {
            m_blocked = readBlocklist(Path.of(file));
        }
    }

    @Override
    public void validatePassword(String password) throws CmsSecurityException {

        validatePassword(password, null);
    }

    @Override
    public void validatePassword(String password, String username) throws CmsSecurityException {

        checkPolicy(password, username);
    }

    private int checkPolicy(String password, String username) throws CmsSecurityException {

        int length = password == null || password.length() > 2 * m_maxLength
        ? 0
        : password.codePointCount(0, password.length());
        if (length < m_minLength
            || length > m_maxLength
            || SPECIAL.matcher(password).results().limit(m_minSpecial).count() < m_minSpecial) {
            throw new CmsSecurityException(
                Messages.get().container(Messages.GUI_HELIOS_PASSWORD_HINT_3, m_minLength, m_maxLength, m_minSpecial));
        }
        if (username != null
            && (password.equalsIgnoreCase(username)
                || password.equalsIgnoreCase(CmsOrganizationalUnit.getSimpleName(username)))) {
            throw new CmsSecurityException(Messages.get().container(Messages.ERR_HELIOS_PASSWORD_WEAK_0));
        }
        int score = ESTIMATOR.measure(password).getScore();
        // Only consult the optional digest blocklist after all strength checks pass.
        if (score < m_minScore || (!m_blocked.isEmpty() && m_blocked.contains(DigestUtils.sha256Hex(password)))) {
            throw new CmsSecurityException(Messages.get().container(Messages.ERR_HELIOS_PASSWORD_WEAK_0));
        }
        return score;
    }

    private int setting(String key, int fallback, int min, int max) {

        String configured = getConfiguration().get(key);
        int value = configured == null ? fallback : Integer.parseInt(configured.trim());
        if (value < min || value > max) {
            throw new IllegalArgumentException(key + " must be between " + min + " and " + max);
        }
        return value;
    }
}
