
package org.opencms.security.twofactor;

import org.opencms.security.CmsNullSecretStore;

import org.dom4j.DocumentHelper;
import org.dom4j.Element;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

/** Checks secret handling during two-factor authentication startup. */
public class TestTwoFactorSecrets {

    @Test
    public void testDisabled() {

        Assertions.assertFalse(new CmsTwoFactorAuthenticationHandler(null, null, null).isEnabled());
        Assertions.assertFalse(new CmsTwoFactorAuthenticationHandler(null, config(false), null).isEnabled());
    }

    @Test
    public void testRequiredSecret() {

        CmsTwoFactorAuthenticationConfig config = config(true);
        Assertions.assertNull(config.getConfigElement().element("secret"));
        for (String value : new String[] {null, "", "  "}) {
            CmsNullSecretStore store = new CmsNullSecretStore() {

                @Override
                public String getSecret(String key) {

                    Assertions.assertEquals("opencms.2fa.secret", key);
                    return value;
                }
            };
            IllegalStateException error = Assertions.assertThrows(
                IllegalStateException.class,
                () -> new CmsTwoFactorAuthenticationHandler(null, config, store));
            Assertions.assertTrue(error.getMessage().contains("opencms.2fa.secret"));
        }
    }

    private CmsTwoFactorAuthenticationConfig config(boolean enabled) {

        Element element = DocumentHelper.createElement("two-factor-authentication");
        element.addElement("enabled").setText(Boolean.toString(enabled));
        element.addElement("secret").setText("legacy");
        element.addElement("issuer").setText("OpenCms");
        return new CmsTwoFactorAuthenticationConfig(element);
    }
}
