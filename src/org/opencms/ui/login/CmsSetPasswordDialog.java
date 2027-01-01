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

import org.opencms.file.CmsObject;
import org.opencms.file.CmsUser;
import org.opencms.main.CmsException;
import org.opencms.main.CmsLog;
import org.opencms.main.OpenCms;
import org.opencms.security.CmsAuthentificationException;
import org.opencms.security.CmsHeliosSecurity;
import org.opencms.security.CmsHeliosSecurityFilter;
import org.opencms.security.CmsSecurityIncidentLog;
import org.opencms.security.CmsUserLog;
import org.opencms.security.twofactor.CmsSecondFactorInfo;
import org.opencms.security.twofactor.CmsTwoFactorAuthenticationHandler;
import org.opencms.ui.A_CmsUI;
import org.opencms.ui.CmsVaadinUtils;
import org.opencms.ui.Messages;
import org.opencms.ui.components.OpenCmsTheme;
import org.opencms.workplace.CmsWorkplaceLoginHandler;

import java.util.Locale;

import org.apache.commons.logging.Log;

import com.vaadin.server.UserError;

/**
 * Dialog used to change the password.<p>
 */
public class CmsSetPasswordDialog extends CmsChangePasswordDialog {

    /** Logger instance for this class. */
    private static final Log LOG = CmsLog.getLog(CmsSetPasswordDialog.class);

    /** Serial version id. */
    private static final long serialVersionUID = 1L;

    /**
     * Creates a new instance.<p>
     *
     * @param cms the CMS context
     * @param user the user
     * @param locale the locale
     */
    public CmsSetPasswordDialog(final CmsObject cms, CmsUser user, Locale locale) {

        super(cms, user, locale);
        // hide the old password field, it's not required
        m_form.hideOldPassword();
    }

    /**
     * Submits the password.<p>
     */
    @Override
    void submit() {

        if ((m_user == null) || m_user.isManaged()) {
            return;
        }
        if (!allowed()) {
            return;
        }
        String password1 = m_form.getPassword1();
        String password2 = m_form.getPassword2();
        if (validatePasswords(password1, password2)) {
            maybeCheckSecondFactor((CmsSecondFactorInfo secondFactorInfo) -> {
                try {
                    if (!allowed()) {
                        return;
                    }
                    CmsTwoFactorAuthenticationHandler twoFactorHandler = OpenCms.getTwoFactorAuthenticationHandler();
                    CmsUser latest = m_cms.readUser(m_user.getId());
                    if (twoFactorHandler.needsTwoFactorAuthentication(latest)
                        && twoFactorHandler.hasSecondFactor(latest)) {
                        if (!twoFactorHandler.verifySecondFactor(latest, secondFactorInfo)) {
                            throw new CmsAuthentificationException(
                                org.opencms.security.Messages.get().container(
                                    org.opencms.security.Messages.ERR_VERIFICATION_FAILED_1,
                                    m_user.getName()));
                        }
                    }
                    CmsUser current;
                    try {
                        current = CmsTokenValidator.consume(m_cms, m_user);
                    } catch (org.opencms.security.CmsSecurityException e) {
                        CmsSecurityIncidentLog.report(
                            "invalid_reset_token",
                            m_user.getName(),
                            CmsHeliosSecurityFilter.clientIp(),
                            null);
                        throw e;
                    }
                    m_cms.setPassword(current.getName(), password1);
                    CmsUserLog.logPasswordChange(m_cms, m_user.getName());
                    showSetPasswordSuccess();
                } catch (CmsException e) {
                    String error = e.getLocalizedMessage(m_locale);
                    m_form.setErrorPassword1(new UserError(error), OpenCmsTheme.SECURITY_INVALID);
                    LOG.debug(e.getLocalizedMessage(), e);
                } catch (Exception e) {
                    String error = e.getLocalizedMessage();
                    m_form.setErrorPassword1(new UserError(error), OpenCmsTheme.SECURITY_INVALID);
                    LOG.error(e.getLocalizedMessage(), e);
                }
            });
        }
    }

    private boolean allowed() {

        if (CmsHeliosSecurity.get().blocklist().resetTokenAllowed(
            m_user.getName(),
            CmsVaadinUtils.getRequest().getRemoteAddr())) {
            return true;
        }
        m_form.setErrorPassword1(
            new UserError(Messages.get().getBundle(m_locale).key(Messages.GUI_PWCHANGE_INVALID_TOKEN_0)),
            OpenCmsTheme.SECURITY_INVALID);
        return false;
    }

    /**
     * Shows that setting the password was successful.
     */
    private void showSetPasswordSuccess() {

        CmsVaadinUtils.showAlert(
            Messages.get().getBundle(A_CmsUI.get().getLocale()).key(Messages.GUI_PWCHANGE_SUCCESS_HEADER_0),
            Messages.get().getBundle(A_CmsUI.get().getLocale()).key(
                Messages.GUI_PWCHANGE_GUI_PWCHANGE_SUCCESS_CONTENT_0),
            new Runnable() {

                public void run() {

                    String target = OpenCms.getLinkManager().substituteLinkForUnknownTarget(
                        CmsLoginUI.m_adminCms,
                        CmsWorkplaceLoginHandler.LOGIN_HANDLER,
                        false);
                    target += "?" + CmsLoginHelper.PARAM_OUFQN + "=" + m_user.getOuFqn();
                    A_CmsUI.get().getPage().setLocation(target);
                }
            });
    }
}
