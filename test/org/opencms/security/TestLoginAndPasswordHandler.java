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

import static com.lambdaworks.codec.Base64.decode;

import org.opencms.db.CmsLoginManager;
import org.opencms.db.CmsLoginMessage;
import org.opencms.file.CmsObject;
import org.opencms.file.CmsUser;
import org.opencms.i18n.CmsEncoder;
import org.opencms.main.CmsContextInfo;
import org.opencms.main.CmsException;
import org.opencms.main.OpenCms;
import org.opencms.main.OpenCmsCore;
import org.opencms.security.twofactor.CmsSecondFactorInfo;
import org.opencms.security.twofactor.CmsSecondFactorSetupInfo;
import org.opencms.test.OpenCmsTestRunner;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.HashMap;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInfo;
import org.junit.jupiter.api.TestMethodOrder;

import com.lambdaworks.crypto.SCryptUtil;

import dev.samstevens.totp.code.DefaultCodeGenerator;
import dev.samstevens.totp.time.SystemTimeProvider;

/**
 * Tests login and password related functions.<p>
 *
 *
 * @since 6.0
 */
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
public class TestLoginAndPasswordHandler extends OpenCmsTestRunner {

    @Override
    @BeforeAll
    public void $openCmsSetUp(TestInfo testInfo) {

        setupOpenCms(testInfo, "simpletest", "/");
    }

    @Test
    @Order(13)
    public void testAccountCounterResetOnSuccess() throws Exception {

        String name = "distributedReset";
        String password = "testPassword";
        getCmsObject().createUser(name, password, "", new HashMap<>());
        int limit = OpenCms.getLoginManager().getMaxBadAttempts();
        for (int round = 0; round < 2; round++) {
            CmsObject guest = OpenCms.initCmsObject(OpenCms.getDefaultUsers().getUserGuest());
            for (int i = 1; i <= limit; i++) {
                String address = "198.51.100." + (round * limit + i);
                Assertions.assertThrows(
                    CmsAuthentificationException.class,
                    () -> guest.loginUser(name, "wrong", address));
            }
            assertEquals(name, guest.loginUser(name, password, "198.51.100.200"));
        }
    }

    @Test
    @Order(12)
    public void testAccountLockAcrossAddresses() throws Exception {

        CmsObject admin = getCmsObject();
        CmsObject guest = OpenCms.initCmsObject(OpenCms.getDefaultUsers().getUserGuest());
        String name = "distributedLock";
        String password = "testPassword";
        CmsUser user = admin.createUser(name, password, "", new HashMap<>());
        var manager = OpenCms.getLoginManager();
        int threshold = 2 * manager.getMaxBadAttempts();
        try {
            for (int i = 1; i < threshold; i++) {
                String address = "192.0.2." + i;
                Assertions.assertThrows(
                    CmsAuthentificationException.class,
                    () -> guest.loginUser(name, "wrong", address));
                assertFalse(manager.isUserLocked(user));
            }
            Assertions.assertThrows(
                CmsUserDisabledException.class,
                () -> guest.loginUser(name, "wrong", "192.0.2.100"));
            assertTrue(manager.isUserLocked(user));
            assertTrue(manager.isUserTempDisabled(name));
            Assertions.assertThrows(
                CmsUserDisabledException.class,
                () -> guest.loginUser("/" + name, password, "192.0.2.101"));
        } finally {
            manager.unlockUser(admin, user);
        }
        assertFalse(manager.isUserTempDisabled(name));
        assertEquals(name, guest.loginUser(name, password, "192.0.2.102"));
    }

    /**
     * Tests if the password is digested and stored correctly.<p>
     *
     * @throws Throwable if something goes wrong
     */
    @Test
    @Order(3)
    public void testCheckPasswordDigest() throws Throwable {

        echo("Testing if the password is digested and stored correctly");
        String adminUsername = OpenCms.getDefaultUsers().getUserAdmin();

        CmsObject cms = getCmsObject();

        // change password of admin
        String newPassword = "theNewPassword01";
        String newPasswordDigested = OpenCms.getPasswordHandler().digest(newPassword);
        cms.setPassword("Admin", "admin", newPassword);

        CmsUser adminUser = cms.readUser(adminUsername);
        String adminUserPassword = adminUser.getPassword();

        // change password back, otherwise further tests would fail
        cms.setPassword(adminUsername, newPassword, "admin");

        echo("Digested password: " + newPasswordDigested);
        echo("User password    : " + adminUserPassword);

        assertTrue(
            OpenCms.getPasswordHandler().checkPassword(newPassword, newPasswordDigested, false),
            "Passwords do not validate");
        assertEquals(
            adminUserPassword.length(),
            newPasswordDigested.length(),
            "Password length for Admin user not equal to expected digested password length");
    }

    @Test
    @Order(14)
    public void testFiveFailuresPerAddressAndTenOverall() throws Exception {

        String name = "twoAddressLock";
        getCmsObject().createUser(name, "testPassword", "", new HashMap<>());
        var manager = new CmsLoginManager(15, 5, false, "30m", null, null, null, false, null, false) {

            void failLogin(String ip) throws CmsAuthentificationException {

                checkInvalidLogins(name, ip);
                addInvalidLogin(name, ip);
            }
        };
        String first = "203.0.113.10";
        String second = "203.0.113.11";
        String third = "203.0.113.12";
        try {
            for (int i = 0; i < 5; i++) {
                manager.failLogin(first);
            }
            Assertions.assertThrows(CmsUserDisabledException.class, () -> manager.checkInvalidLogins(name, first));
            for (int i = 0; i < 4; i++) {
                manager.failLogin(second);
            }
            manager.checkInvalidLogins(name, third);
            manager.failLogin(second);
            Assertions.assertThrows(CmsUserDisabledException.class, () -> manager.checkInvalidLogins(name, third));
            manager.checkInvalidLogins("otherAccount", third);
        } finally {
            manager.resetUserTempDisable(name);
        }
        manager.checkInvalidLogins(name, first);
        manager.checkInvalidLogins(name, third);
    }

    /** A correct but weak legacy password must fail without reaching the password verifier. */
    @Test
    @Order(11)
    public void testHeliosLoginPolicyBeforeHashing() throws Exception {

        CmsObject admin = getCmsObject();
        String root = OpenCms.getDefaultUsers().getUserAdmin();
        String name = "weakLegacyAdmin";
        CmsOrganizationalUnit webOu = OpenCms.getOrgUnitManager().createOrganizationalUnit(
            admin,
            "/loginWeb",
            "Web login policy test",
            CmsOrganizationalUnit.FLAG_WEBUSERS,
            null);
        CmsUser web = admin.createUser(webOu.getName() + "visitor", "weak", "", new HashMap<>());
        assertTrue(web.isWebuser());
        String strong = "Cobalt hazel!7 voyage";
        CmsUser legacy = admin.createUser(name, "weak", "", new HashMap<>());
        OpenCms.getRoleManager().addUserToRole(admin, CmsRole.ROOT_ADMIN, name);
        CmsContextInfo context = new CmsContextInfo(OpenCms.getDefaultUsers().getUserGuest());
        context.setRemoteAddr("192.0.2.40");
        CmsObject guest = OpenCms.initCmsObject(admin, context);
        var checks = new java.util.concurrent.atomic.AtomicInteger();
        CmsHeliosPasswordHandler handler = new CmsHeliosPasswordHandler() {

            @Override
            public boolean checkPassword(String plainPassword, String digestedPassword, boolean useFallback) {

                checks.incrementAndGet();
                return super.checkPassword(plainPassword, digestedPassword, useFallback);
            }
        };
        handler.addConfigurationParameter("scrypt.settings", "1024,8,1");
        handler.initConfiguration();
        Method getInstance = OpenCmsCore.class.getDeclaredMethod("getInstance");
        getInstance.setAccessible(true);
        Object core = getInstance.invoke(null);
        Field field = OpenCmsCore.class.getDeclaredField("m_passwordHandler");
        field.setAccessible(true);
        I_CmsPasswordHandler original = OpenCms.getPasswordHandler();
        Field policy = CmsHeliosSecurity.class.getDeclaredField("current");
        policy.setAccessible(true);
        CmsHeliosSecurity originalPolicy = CmsHeliosSecurity.get();
        try {
            field.set(core, handler);
            Assertions.assertFalse(originalPolicy.enforceWebUserLoginStrength());
            guest.checkLoginUser(web.getName(), "weak");
            CmsObject visitor = OpenCms.initCmsObject(admin, context);
            assertEquals(web.getName(), visitor.loginUser(web.getName(), "weak"));
            assertTrue(checks.get() > 0);
            checks.set(0);
            Assertions.assertThrows(CmsAuthentificationException.class, () -> guest.checkLoginUser(name, "weak"));
            Assertions.assertThrows(
                CmsAuthentificationException.class,
                () -> guest.loginUser(name, "weak", "192.0.2.41"));
            Assertions.assertThrows(CmsException.class, () -> guest.readUser(name, "weak"));
            Assertions.assertThrows(
                CmsAuthentificationException.class,
                () -> guest.loginUser(name, "Cobalt hazel 7 voyage", "192.0.2.42"));
            Assertions.assertThrows(
                CmsAuthentificationException.class,
                () -> guest.loginUser(name, "passwordpassword!", "192.0.2.43"));
            for (int i = 1; i < OpenCms.getLoginManager().getMaxBadAttempts() - 1; i++) {
                Assertions.assertThrows(
                    CmsAuthentificationException.class,
                    () -> guest.loginUser(name, "weak", "192.0.2.41"));
            }
            Assertions.assertThrows(CmsUserDisabledException.class, () -> guest.loginUser(name, "weak", "192.0.2.41"));
            assertTrue(OpenCms.getLoginManager().isUserLocked(legacy));
            assertEquals(0, checks.get());
            OpenCms.getLoginManager().unlockUser(admin, legacy);
            Assertions.assertThrows(
                CmsAuthentificationException.class,
                () -> guest.loginUser(root, "bad", "192.0.2.44"));
            assertTrue(checks.get() > 0);
            guest.checkLoginUser("/" + root, "admin");
            CmsObject setup = OpenCms.initCmsObject(admin, context);
            assertEquals(root, setup.loginUser(root, "admin"));
            Assertions.assertThrows(CmsException.class, () -> admin.setPassword(root, "weak"));
            admin.setPassword(name, strong);
            CmsHeliosSecurity.configure(
                java.util.Map.of("enforce-web-user-login-strength", "true", "ip-blocklist-enabled", "false"),
                ".");
            checks.set(0);
            Assertions.assertThrows(
                CmsAuthentificationException.class,
                () -> guest.checkLoginUser(web.getName(), "weak"));
            Assertions.assertThrows(CmsAuthentificationException.class, () -> guest.loginUser(web.getName(), "weak"));
            assertEquals(0, checks.get());
            admin.setPassword(web.getName(), strong);
            assertEquals(web.getName(), OpenCms.initCmsObject(admin, context).loginUser(web.getName(), strong));
            guest.checkLoginUser(name, strong);
            assertEquals(name, guest.loginUser(name, strong));
        } finally {
            policy.set(null, originalPolicy);
            field.set(core, original);
            OpenCms.getLoginManager().unlockUser(admin, legacy);
        }
    }

    @Test
    @Order(10)
    public void testLockedLoginSkipsPasswordVerification() throws Exception {

        CmsObject admin = getCmsObject();
        CmsObject guest = OpenCms.initCmsObject(OpenCms.getDefaultUsers().getUserGuest());
        String name = "lockoutTest";
        String password = "testPassword";
        CmsUser user = admin.createUser(name, password, "", new HashMap<>());
        int limit = OpenCms.getLoginManager().getMaxBadAttempts();
        assertTrue(limit > 0);
        Method getInstance = OpenCmsCore.class.getDeclaredMethod("getInstance");
        getInstance.setAccessible(true);
        Object core = getInstance.invoke(null);
        Field field = OpenCmsCore.class.getDeclaredField("m_passwordHandler");
        field.setAccessible(true);
        I_CmsPasswordHandler original = OpenCms.getPasswordHandler();
        try {
            for (int i = 1; i < limit; i++) {
                Assertions.assertThrows(
                    CmsAuthentificationException.class,
                    () -> guest.checkLoginUser(name, "incorrect"));
            }
            Assertions.assertThrows(CmsUserDisabledException.class, () -> guest.checkLoginUser(name, "incorrect"));
            assertTrue(OpenCms.getLoginManager().isUserLocked(user));
            CmsObject otherGuest = OpenCms.initCmsObject(OpenCms.getDefaultUsers().getUserGuest());
            assertEquals(name, otherGuest.loginUser(name, password, "192.0.2.10"));

            // Fail on any hash attempt, even if a later lockout check would reject the login.
            field.set(core, new CmsDefaultPasswordHandler() {

                @Override
                public boolean checkPassword(String plainPassword, String digestedPassword, boolean useFallback) {

                    throw new AssertionError("Password verification invoked for a locked account");
                }
            });
            Assertions.assertThrows(CmsUserDisabledException.class, () -> guest.checkLoginUser(name, password));
            Assertions.assertThrows(CmsUserDisabledException.class, () -> guest.loginUser("/" + name, "incorrect"));
        } finally {
            field.set(core, original);
            OpenCms.getLoginManager().unlockUser(admin, user);
        }
        assertEquals(name, guest.loginUser(name, password));
    }

    /**
     * Tests the login message functions.<p>
     *
     * @throws Exception if the test fails
     */
    @Test
    @Order(6)
    public void testLoginMessage() throws Exception {

        echo("Testing login messages");

        // this will be initialized as "Admin"
        CmsObject cms = getCmsObject();

        String adminUser = OpenCms.getDefaultUsers().getUserAdmin();
        String test1User = "test1";

        // initial the login message must be null
        assertNull(OpenCms.getLoginManager().getLoginMessage());

        String message = "This is the test login message";

        // check a "blocking" login message
        CmsLoginMessage loginMessage = new CmsLoginMessage(message, true);
        OpenCms.getLoginManager().setLoginMessage(cms, loginMessage);

        CmsException error = null;
        try {
            cms.loginUser(test1User, "test1");
        } catch (CmsAuthentificationException e) {
            error = e;
        }
        assertNotNull(error);
        if (error != null) {
            assertSame(Messages.ERR_LOGIN_FAILED_WITH_MESSAGE_1, error.getMessageContainer().getKey());
            assertTrue(error.getMessage().indexOf(message) > 0);
        }

        cms.loginUser(adminUser, "admin");

        // remove message and try again
        OpenCms.getLoginManager().removeLoginMessage(cms);
        cms.loginUser(test1User, "test1");

        cms.loginUser(adminUser, "admin");

        // check a "non blocking" login message
        loginMessage = new CmsLoginMessage(message, false);
        OpenCms.getLoginManager().setLoginMessage(cms, loginMessage);
        cms.loginUser(test1User, "test1");

        cms.loginUser(adminUser, "admin");

        // check an expired login message
        loginMessage = new CmsLoginMessage(0, System.currentTimeMillis(), message, true);
        OpenCms.getLoginManager().setLoginMessage(cms, loginMessage);
        cms.loginUser(test1User, "test1");

        cms.loginUser(adminUser, "admin");

        // check a login message in the far future
        loginMessage = new CmsLoginMessage(System.currentTimeMillis() + 100000, Long.MAX_VALUE, message, true);
        OpenCms.getLoginManager().setLoginMessage(cms, loginMessage);
        cms.loginUser(test1User, "test1");

        cms.loginUser(adminUser, "admin");
        loginMessage = new CmsLoginMessage(message, true);
        OpenCms.getLoginManager().setLoginMessage(cms, loginMessage);
        error = null;
        try {
            cms.loginUser(test1User, "test1");
        } catch (CmsAuthentificationException e) {
            error = e;
        }
        assertNotNull(error);
        if (error != null) {
            assertSame(Messages.ERR_LOGIN_FAILED_WITH_MESSAGE_1, error.getMessageContainer().getKey());
            assertTrue(error.getMessage().indexOf(message) > 0);
        }

        cms.loginUser(adminUser, "admin");
        OpenCms.getLoginManager().removeLoginMessage(cms);
    }

    /**
     * Tests logging in as a user (checking for different kind of exceptions).<p>
     *
     * @throws Exception if the test fails
     */
    @Test
    @Order(5)
    public void testLoginUser() throws Exception {

        echo("Testing Exception behaviour during login");

        // this will be initialized as "Admin"
        CmsObject cms = getCmsObject();

        String adminUser = OpenCms.getDefaultUsers().getUserAdmin();

        // stupid test to just make sure everything is set up correctly
        cms.loginUser(adminUser, "admin");
        assertTrue(OpenCms.getDefaultUsers().isUserAdmin(cms.getRequestContext().getCurrentUser().getName()));

        CmsException error = null;
        try {
            // try to login with a valid username but a wrong password
            cms.loginUser(adminUser, "imamwrong");
        } catch (CmsAuthentificationException e) {
            error = e;
        }
        assertNotNull(error);
        if (error != null) {
            assertSame(Messages.ERR_LOGIN_FAILED_2, error.getMessageContainer().getKey());
        }

        error = null;
        try {
            // try to login with an invlaid username
            cms.loginUser("idontexist", "imnotimportant");
        } catch (CmsAuthentificationException e) {
            error = e;
        }
        assertNotNull(error);
        if (error != null) {
            assertSame(Messages.ERR_LOGIN_FAILED_NO_USER_2, error.getMessageContainer().getKey());
        }

        String test1User = "test1";
        // now try a different user
        cms.loginUser(test1User, "test1");
        assertEquals(test1User, cms.getRequestContext().getCurrentUser().getName());

        // back to admin (to change the test1 user)
        cms.loginUser(adminUser, "admin");
        assertEquals(adminUser, cms.getRequestContext().getCurrentUser().getName());

        // disable the test1 user
        CmsUser test1 = cms.readUser(test1User);
        test1.setEnabled(false);
        cms.writeUser(test1);

        error = null;
        try {
            // try to login with an invalid username
            cms.loginUser(test1User, "test1");
        } catch (CmsAuthentificationException e) {
            error = e;
        }
        assertNotNull(error);
        if (error != null) {
            assertSame(Messages.ERR_LOGIN_FAILED_DISABLED_2, error.getMessageContainer().getKey());
        }

        // enable the test1 user again
        test1.setEnabled(true);
        cms.writeUser(test1);

        // try again to login
        cms.loginUser(test1User, "test1");
        assertEquals(test1User, cms.getRequestContext().getCurrentUser().getName());
    }

    /**
     * Tests if the password is automatically converted from the old to the new hash algorithm.<p>
     *
     * @throws Throwable if something goes wrong
     */
    @Test
    @Order(4)
    public void testPasswordConvesion() throws Throwable {

        echo("Testing if the password is automatically converted from the old to the new hash algorithm");
        String testData = "test1";

        CmsObject cms = getCmsObject();
        CmsUser testUser = cms.readUser(testData);

        // because of old setup data, this should be MD5 encoded but the new standard is SCRYPT
        echo("Old stored password hash: " + testUser.getPassword());
        assertEquals(
            testUser.getPassword(),
            OpenCms.getPasswordHandler().digest(
                testData,
                I_CmsPasswordHandler.DIGEST_TYPE_MD5,
                CmsEncoder.ENCODING_UTF_8),
            "Password of user 'test1' not as expected");

        // now login the user, this should update the password to the new hash algorithm
        cms.loginUser(testData, testData);
        testUser = cms.readUser(testData);

        echo("New stored password hash: " + testUser.getPassword());
        assertTrue(
            OpenCms.getPasswordHandler().checkPassword(testData, testUser.getPassword(), false),
            "Password validation with new hash algorithm failed");
    }

    /**
     * Tests the static "validatePassword" method of the password handler.<p>
     *
     * @throws Throwable if something goes wrong
     */
    @Test
    @Order(7)
    public void testPasswordValidation() throws Throwable {

        echo("Testing password validation handler");

        I_CmsPasswordHandler passwordHandler = OpenCms.getPasswordHandler();
        boolean failure = false;

        // passwords must have a minimal length of 4 charaters
        try {
            passwordHandler.validatePassword("1*3");
            failure = true;
        } catch (CmsSecurityException exc) {
            // noop
        }

        if (failure) {
            fail("Invalid password 1*3 validated.");
        }

        // try some valid passwords
        try {
            passwordHandler.validatePassword("zyz*nowski");
        } catch (Exception exc) {
            echo("zyznowski invalid:" + exc.getMessage());
        }

        try {
            passwordHandler.validatePassword("Alfa99");
        } catch (Exception exc) {
            echo("alfa invalid:" + exc.getMessage());
        }

        try {
            passwordHandler.validatePassword("ca%Dill");
        } catch (Exception exc) {
            echo("ferrar invalid:" + exc.getMessage());
        }

        try {
            passwordHandler.validatePassword("#ulary");
        } catch (Exception exc) {
            echo("ulary invalid:" + exc.getMessage());
        }
    }

    @Test
    @Order(15)
    public void testPersistentWebUserLock() throws Exception {

        CmsObject admin = getCmsObject();
        var ou = OpenCms.getOrgUnitManager().createOrganizationalUnit(
            admin,
            "/lockWeb",
            "Lockout test",
            CmsOrganizationalUnit.FLAG_WEBUSERS,
            null);
        String password = "testPassword";
        CmsUser user = admin.createUser(ou.getName() + "visitor", password, "", new HashMap<>());
        String name = user.getName();
        assertTrue(user.isWebuser());
        CmsObject guest = OpenCms.initCmsObject(OpenCms.getDefaultUsers().getUserGuest());
        var manager = OpenCms.getLoginManager();
        int limit = manager.getMaxBadAttempts();
        var restarted = new CmsLoginManager(15, limit, false, "30m", null, null, null, false, null, false);
        try {
            for (int i = 0; i < 2 * limit; i++) {
                String address = "203.0.113." + (100 + i);
                Assertions.assertThrows(
                    CmsAuthentificationException.class,
                    () -> guest.loginUser(name, "incorrect", address));
            }
            assertTrue(restarted.isUserLocked(user));
            Assertions.assertThrows(
                CmsUserDisabledException.class,
                () -> restarted.checkInvalidLogins(name, "192.0.2.130"));
            Assertions.assertThrows(
                CmsUserDisabledException.class,
                () -> guest.loginUser(name, password, "192.0.2.130"));
            assertTrue(admin.readUser(name).isEnabled());
        } finally {
            restarted.unlockUser(admin, user);
        }
        assertFalse(manager.isUserLocked(user));
        assertEquals(name, guest.loginUser(name, password, "192.0.2.130"));
    }

    /**
     * Tests basic functionality and availability of the SCrypt algorithm.<p>
     *
     * @throws Throwable if something goes wrong
     */
    @Test
    @Order(1)
    public void testSCrypt() throws Throwable {

        // Iteration count
        int demos = 5;

        // Iteration count
        int iterations = 5;

        // Password to use for hash tests
        String pwd = "p\r\nassw0Rd!";

        int N = 16384; // CPU cost
        int r = 8; // Memory cost
        int p = 1; // Parallelization parameter

        // Print out some hashes
        echo("\nCreating " + demos + " demo hashes with SCrpyt:");
        for (int i = 0; i < demos; i++) {
            System.out.println(SCryptUtil.scrypt(pwd, N, r, p));
        }

        // Test password validation
        echo("Testing " + iterations + " hashes with SCrpyt");
        long startTime = System.currentTimeMillis();
        for (int i = 0; i < iterations; i++) {
            String password = pwd + i;
            String wrongPassword = pwd + (i + 1);
            String hash = SCryptUtil.scrypt(password, N, r, p);
            String secondHash = SCryptUtil.scrypt(password, N, r, p);
            assertNotEquals("FAILURE: TWO HASHES ARE EQUAL!", hash, secondHash);
            assertFalse(SCryptUtil.check(wrongPassword, hash), "FAILURE: WRONG PASSWORD ACCEPTED!");
            assertTrue(SCryptUtil.check(password, hash), "FAILURE: GOOD PASSWORD NOT ACCEPTED!");
        }
        echo("Test took " + (System.currentTimeMillis() - startTime) + " msec.");

        // Verify production defaults independently of the cheaper integration-test configuration.
        CmsDefaultPasswordHandler defaultHandler = new CmsDefaultPasswordHandler();
        defaultHandler.initConfiguration();
        assertScryptParameters(defaultHandler, pwd, 16384);
        assertScryptParameters(OpenCms.getPasswordHandler(), pwd, 1024);

        // Verification must honor the parameters in an existing hash, not the fixture's lower cost.
        String productionHash = defaultHandler.digest(pwd);
        assertTrue(OpenCms.getPasswordHandler().checkPassword(pwd, productionHash, false));
        assertFalse(OpenCms.getPasswordHandler().checkPassword(pwd + "wrong", productionHash, false));
    }

    /**
     * Tests the setPassword and resetPassword methods.<p>
     *
     * @throws Throwable if something goes wrong
     */
    @Test
    @Order(8)
    public void testSetResetPassword() throws Throwable {

        echo("Testing setting the password as admin");
        CmsObject cms = getCmsObject();
        String adminUsername = OpenCms.getDefaultUsers().getUserAdmin();

        // change password of admin
        cms.setPassword(adminUsername, "admin", "password1");

        // login with the new password
        cms.loginUser(adminUsername, "password1");

        // change password again
        cms.setPassword(adminUsername, "password2");

        // login with the new password
        cms.loginUser(adminUsername, "password2");

        // change password back, otherwise further tests would fail
        cms.setPassword(adminUsername, "password2", "admin");

        // verify that the password was changed to the expected default
        cms.loginUser(adminUsername, "admin");
    }

    /**
     * Checks two-factor authentication.
     *
     * @throws Exception if something goes wrong
     */
    @Test
    @Order(9)
    public void testTwoFactorAuthentication() throws Exception {

        CmsObject cms = getCmsObject();
        String userName = "testTwoFactorAuthentication2";
        String password = "password";
        CmsUser user = cms.createUser(userName, password, "", new HashMap<>());
        String groupName = "TwoFactorAuthentication";
        try {
            cms.readGroup(groupName);
        } catch (Exception e) {
            cms.createGroup(groupName, "", 0, null);
        }
        cms.addUserToGroup(userName, groupName);
        CmsObject loginCms = OpenCms.initCmsObject("Guest");
        boolean caughtException = false;
        try {
            loginCms.loginUser(userName, password);
        } catch (Exception e) {
            caughtException = true;
        }
        assertTrue(caughtException, "should not be able to log in without second factor");

        caughtException = false;
        try {
            loginCms.loginUser(userName, password, new CmsSecondFactorInfo("123456"));
        } catch (Exception e) {
            caughtException = true;
        }
        assertTrue(caughtException, "should not be able to log in with dummy verification code");

        caughtException = false;
        try {
            loginCms.loginUser(userName, password, new CmsSecondFactorInfo("$%& // ---!", "123456"));
        } catch (Exception e) {
            caughtException = true;
        }
        assertTrue(caughtException, "should not be able to log in with dummy verification code and secret");

        String code;
        DefaultCodeGenerator generator = new DefaultCodeGenerator();

        CmsSecondFactorSetupInfo info = OpenCms.getTwoFactorAuthenticationHandler().generateSetupInfo(user);
        String secret = info.getSecret();

        code = generator.generate(secret, new SystemTimeProvider().getTime() / 30);
        CmsSecondFactorInfo secretAndVerificationCode = new CmsSecondFactorInfo(secret, code);
        loginCms.loginUser(userName, password, secretAndVerificationCode);
        loginCms = OpenCms.initCmsObject("Guest");
        code = generator.generate(secret, new SystemTimeProvider().getTime() / 30);
        loginCms.loginUser(userName, password, new CmsSecondFactorInfo(code));

    }

    /**
     * Tests if the user passwords are imported / set correctly.<p>
     *
     * @throws Exception if something goes wrong
     */
    @Test
    @Order(2)
    public void testUserDefaultPasswords() throws Exception {

        CmsObject cms = getCmsObject();

        echo("Testing the user import.");
        I_CmsPasswordHandler passwordHandler = OpenCms.getPasswordHandler();
        CmsUser user;

        // check if passwords will be converted
        echo("Testing passwords of imported users");

        // check the admin user
        user = cms.readUser(OpenCms.getDefaultUsers().getUserAdmin());
        assertTrue(
            passwordHandler.checkPassword("admin", user.getPassword(), false),
            "Admin user password does not check");

        // check the guest user
        user = cms.readUser(OpenCms.getDefaultUsers().getUserGuest());
        assertFalse(
            passwordHandler.checkPassword("", user.getPassword(), true),
            "Guest user password does check with old default (empty String) but should fail becasue it is now a random UUID");
        try {
            SCryptUtil.check("{random-value}", user.getPassword());
        } catch (IllegalArgumentException e) {
            fail("Guest user password not a valid SCrypt password");
        }

        // check the export user
        user = cms.readUser(OpenCms.getDefaultUsers().getUserExport());
        try {
            SCryptUtil.check("{random-value}", user.getPassword());
        } catch (IllegalArgumentException e) {
            fail("Export user password not a valid SCrypt password");
        }

        // check the deleted resource user
        user = cms.readUser(OpenCms.getDefaultUsers().getUserDeletedResource());
        try {
            // check should fail, but if we get an exception then the password does not have the right format
            SCryptUtil.check("{random-value}", user.getPassword());
        } catch (IllegalArgumentException e) {
            fail("Deleted resource user password not a valid SCrypt password");
        }

        // check the test1 user
        user = cms.readUser("test1");
        assertFalse(
            passwordHandler.checkPassword("test1", user.getPassword(), false),
            "test1 user password does check with default SCrypt but should fail becasuse it is encoded in MD5");
        assertTrue(
            passwordHandler.checkPassword("test1", user.getPassword(), true),
            "test1 user password does not check with fallback to MD5");

        // check the test2 user
        user = cms.readUser("test2");
        assertFalse(
            passwordHandler.checkPassword("test2", user.getPassword(), false),
            "test2 user password does check with default SCrypt but should fail becasuse it is encoded in MD5");
        assertTrue(
            passwordHandler.checkPassword("test2", user.getPassword(), true),
            "test2 user password does not check with fallback to MD5");
    }

    /**
     * Checks the algorithm and parameters encoded in a password handler's digest.
     *
     * @param handler the handler to check
     * @param password the password to digest
     * @param expectedN the expected CPU cost
     * @throws Exception if digesting fails
     */
    private void assertScryptParameters(I_CmsPasswordHandler handler, String password, int expectedN) throws Exception {

        if ("scrypt".equals(handler.getDigestType())) {
            String hashed = handler.digest(password);
            String[] parts = hashed.split("\\$");

            if ((parts.length != 5) || !parts[1].equals("s0")) {
                fail("OpenCms produced an invalid hashed SCrypt value");
            }

            long params = Long.parseLong(parts[2], 16);
            byte[] salt = decode(parts[3].toCharArray());
            byte[] derived = decode(parts[4].toCharArray());

            int N = (int)Math.pow(2, (params >> 16) & 0xffff);
            int r = ((int)params >> 8) & 0xff;
            int p = (int)params & 0xff;

            echo("Parsed SCrpyt digest as N:" + N + " r:" + r + " p:" + p + " salt:" + salt + " derived:" + derived);

            assertEquals(expectedN, N, "Unexpected SCrypt value for N");
            assertEquals(8, r, "Unexpected SCrypt value for r");
            assertEquals(1, p, "Unexpected SCrypt value for p");

        } else {
            fail("Expected SCrypt algorithm not configured as password digester");
        }
    }

}
