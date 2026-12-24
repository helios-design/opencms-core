
package org.opencms.security;

import org.opencms.configuration.CmsSystemConfiguration;
import org.opencms.db.CmsDbPoolV11;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Tests credential lookup before OpenCms has a database or VFS. */
public class TestMariaDbTlsSecrets {

    @Test
    public void testBootstrap(@TempDir Path directory) throws Exception {

        Path file = directory.resolve("secrets.properties");
        Files.writeString(
            directory.resolve("opencms-system.xml"),
            "<opencms><system><secret-store class=\"org.opencms.security.CmsRfsSecretStore\">"
                + "<param name=\"path\">"
                + file
                + "</param></secret-store></system></opencms>");
        String url = "jdbc:mariadb://db.example.invalid:3306/opencms";
        String password = UUID.randomUUID().toString();
        Files.writeString(file, "db.tls.trustStorePassword=" + password + "\n");
        var store = CmsSystemConfiguration.readSecretStore(directory);
        var properties = CmsDbPoolV11.getMariaDbTlsProperties(url, store);
        Assertions.assertTrue(password.equals(properties.getProperty("trustStorePassword")));
        Assertions.assertEquals("/etc/opencms/rds/roots.p12", properties.getProperty("trustStore"));
        Assertions.assertEquals("verify-full", properties.getProperty("sslMode"));
        Assertions.assertFalse(properties.containsKey("user"));
        Assertions.assertFalse(properties.containsKey("password"));

        Files.writeString(file, "db.tls.trustStorePassword=" + password + "\ndb.tls.trustStore=/test/roots.p12\n");
        Assertions.assertEquals(
            "/test/roots.p12",
            CmsDbPoolV11.getMariaDbTlsProperties(url, CmsSystemConfiguration.readSecretStore(directory)).getProperty(
                "trustStore"));
        Files.writeString(file, "");
        Assertions.assertThrows(
            IllegalStateException.class,
            () -> CmsDbPoolV11.getMariaDbTlsProperties(url, CmsSystemConfiguration.readSecretStore(directory)));
    }
}
