# Helios security deployment guide

## Before enabling traffic

1. Set the external HTTPS Workplace origin in `WEB-INF/config/opencms-sites.xml`. The template uses `https://localhost:8443`. Setup may replace this value. Make sure reset emails point to the intended origin. Configure TLS at the server or proxy. The template does not install a certificate or listener. Secure session cookies apply to the entire application, including web users.
2. OpenCms takes the client address from the servlet container. If using a proxy, allow only that proxy to reach Tomcat, discard incoming spoofed forwarding headers and configure [RemoteIpValve](https://tomcat.apache.org/tomcat-11.0-doc/config/valve.html) with the actual proxy addresses and forwarded protocol. Check the effective host, port, secure flag and client IP before enabling IP restrictions. A loopback proxy without this configuration can make every user look local.
3. Replace the sample SMTP host and sender in the system configuration. Test delivery in staging with an internal test recipient. Protect the incident log and mailbox because they contain names, addresses and resource paths. Review proxy, servlet and APM logs separately. Omit query parameters, Authorization, cookies and form bodies.
4. Merge the new settings into existing installations, including the updated system DTD, web.xml and Tomcat context. Restart each node. Review existing explicit Basic authentication and reset lifetimes. Older recovery links must be reissued. Test interactive login, logout, recovery, publishing and same-site integration in staging.

## Database TLS trust store and password

Configure database TLS on each node **before running setup, upgrading OpenCms or starting Tomcat**. OpenCms reads the trust store settings from its secret store. No TLS environment variables are required. Continue using the usual OpenCms fields for the database username and password.

1. **Provision the trust store.** Place the dedicated PKCS12 file containing the approved AWS RDS root CAs for `eu-west-1` at `/etc/opencms/rds/roots.p12`. Keep it outside the WAR. Use the actual RDS instance DNS endpoint in the JDBC URL so the driver can verify the hostname.
2. **Select the OpenCms secret provider.** Keep your existing provider if it can read secrets during `initConfiguration()`, before database or VFS access. If you have an empty `<secret-store />` in `WEB-INF/config/opencms-system.xml`, replace it under `<system>` with the following built-in file provider.

   ```xml
   <secret-store class="org.opencms.security.CmsRfsSecretStore">
       <param name="path">/etc/opencms/secrets.properties</param>
   </secret-store>
   ```

3. **Set the password and path.** Add the following keys through your provider. For the file provider above, create or edit `/etc/opencms/secrets.properties` with a protected editor. Replace the placeholder with the password used to create the PKCS12 file. Omit `db.tls.trustStore` if you use the default path shown here.

   ```properties
   db.tls.trustStorePassword=<PKCS12_PASSWORD>
   db.tls.trustStore=/etc/opencms/rds/roots.p12
   ```

   The example file provider stores values in plaintext. Follow Java properties escaping rules for backslashes and leading spaces. Keep both files readable only by authorized operators and the service account. For example, use root ownership, a dedicated service group, directory mode `0750` and file mode `0640`. Keep the password out of JDBC URLs, XML, command lines and source control.

4. **Verify a fresh connection.** Restart Tomcat after changing either file. In staging, run `SHOW SESSION STATUS LIKE 'Ssl_version'` through the OpenCms database connection and confirm `TLSv1.3` or `TLSv1.2`. If the connection fails, check the secret key, password, file permissions, trusted roots and endpoint hostname. Leave `sslMode=verify-full` enabled.

## Two-factor authentication encryption key

Before upgrading, move the encryption key for stored 2FA enrollments into the OpenCms secret store described above.

1. On every node, set `opencms.2fa.secret` to the existing value of `<two-factor-authentication><secret>`, excluding surrounding XML whitespace. Changing the key makes existing enrollments unreadable. For a new installation, generate a strong random value and use the same value on all nodes.
2. Remove the `<secret>` child from `<two-factor-authentication>` in `WEB-INF/config/opencms-system.xml`, even if 2FA is disabled. The updated DTD no longer accepts it. Preserve the key for any existing enrollments.
3. Restart each node and verify sign-in with an enrolled account. OpenCms reads the key at startup when 2FA is enabled. A missing or blank key prevents startup. Disabled or unconfigured 2FA requires no key.

## Local development over HTTP

Use a dedicated local Tomcat instance, bound to loopback without a forwarding proxy. In its JVM options add `-Dopencms.helios.localHttp=true`. In the local deployment of `WEB-INF/config/opencms-sites.xml`, set the Workplace server to the exact origin you will open, for example `<workplace-server>http://localhost:8080</workplace-server>`. Restart Tomcat. Use a fresh browser session if switching from HTTPS.

This opt-in affects all Helios applications in the JVM. HTTP requests require both a localhost or numeric loopback host and a loopback client. The Workplace origin and optional IP allowlist still apply. The session cookie setting must be applied during [servlet context initialization](https://tomcat.apache.org/tomcat-11.0-doc/servletapi/jakarta/servlet/SessionCookieConfig.html). The JVM option replaces the earlier workplace-https XML switch. Leave the option unset in production. To revert locally, remove the option, restore the HTTPS origin and restart.

## Authentication and Workplace access

Settings below are children of `<helios-security>` in `WEB-INF/config/opencms-system.xml`. For example, to enable the optional network restriction after preparing the file, change the existing entry to `<setting name="workplace-allowlist">true</setting>`.

| Control | Default behavior |
| --- | --- |
| 2.1 and 2.2 | Use the servlet client address. Login audit records contain outcomes and reason codes. Sensitive session, persistent credential and recovery diagnostics have been removed from the reviewed paths. |
| 2.5 | With the shipped login manager settings, five failed attempts lock the user/IP pair and ten failures across all IPs lock the account. Both locks last 15 minutes. Rapid retries from one IP encounter increasing delays enforced by rejection. Twenty failures within a minute block the IP for 30 minutes. Helios independently rate-limits an account after 15 failures in 15 minutes. Eight simultaneous scrypt calculations per JVM, with a 250 ms wait. Tune according to heap, CPU and scrypt cost. |
| 2.6 | Strict host checks and HTTPS are on by default for Workplace requests, including Workplace RPC. Rejections return 404. Public services such as UGC remain separate. The optional helios-workplace-allowlist.xml accepts numeric IPv4, IPv6 and CIDR entries. It ships with loopback only. An invalid or empty enabled file prevents policy initialization. |
| 2.7 | A generic reply and background processing conceal whether the username and email match. Three requests per account and 30 per IP per hour by default. The newest random link replaces older links. A stored fingerprint ties it to current credentials and email. It expires after 30 minutes under loginmanager/tokenLifetime and is consumed at submission. Password changes revoke sessions and persistent credentials and queue a notice to the account email. |
| 2.8 | Browser Basic authentication is off by default. Disable unused credential paths to keep sign-ins on the intended interactive flow. Check integrations before explicitly re-enabling Basic. WebDAV remains disabled by default. |
| 3.1 | Workplace idle timeout 20 minutes, absolute lifetime eight hours. Selected sensitive changes including role membership and JSP writes require a login within 15 minutes. A stale session requires signing in again and retrying. Password changes, disabling an account and removal from a group revoke sessions. Session cookies use Secure, HttpOnly and cookie-only tracking. Tomcat sets SameSite=Lax. |

The login manager persists account totals and account/IP counters in [CMS_LOGIN_FAILURES](MYSQL-LOGIN-FAILURES.md). Helios rate limits, administrator IP comparisons and email throttling remain in memory per JVM. Recovery consumption is synchronized within one JVM. For clusters, use shared rate limiting and coordinate recovery through one node or add transactional cross-node token consumption. Confirm session revocation with the deployed session store.

## Password strength at sign-in

With the default Helios handler, Workplace accounts must meet the configured password policy before OpenCms checks the stored hash. OpenCms uses the account’s web-user flag to determine which policy applies, regardless of the login page. Defaults require 15 to 128 characters, at least one punctuation mark or symbol and a zxcvbn score of at least 3. Length, symbol, username and strength failures skip hashing. If configured, the local blocklist uses SHA-256 to look up otherwise qualifying passwords. Blocklisted attempts skip scrypt too. Rejected logins follow normal failure accounting.

Existing weak Workplace passwords stop working immediately. Arrange password resets for affected accounts before rollout.

Web users can still sign in with existing passwords by default. To extend strength checks to them, set `<setting name="enforce-web-user-login-strength">true</setting>` under `<helios-security>` in `opencms-system.xml` and restart OpenCms. Omitting the setting is equivalent to `false`. This setting only affects login. Password creation and change rules remain unchanged. Before enabling it, ensure web users can reset their passwords through their site or an administrator.

Only the configured root Admin identity skips the strength check at login, including after setup. Admin still needs valid credentials and any required second factor. Admin password changes must pass the policy. Change the initial Admin password immediately after setup.

## Service accounts

In Accounts, create or edit a user and select **Service account** on the **Authentication** tab. Assign only the roles and groups the job needs. The flag is stored with the user, independently of web-user status. A new service account receives an internal random password that is never displayed or mailed. Converting a user ends registered sessions and clears persistent login and recovery credentials. To restore interactive use in the dialog, clear the checkbox and supply a new password.

The configured Guest and Export identities and any separate deleted-resource identity are automatically treated as service accounts, including in existing databases. The built-in Admin remains interactive even when it also owns deleted resources. Anonymous browsing and internal exports continue to work. Review custom automation users and mark them individually.

Password sign-in, persistent login, browser user switching and password recovery are blocked for service accounts. Sign-in denials emit `service_account_login_denied` through the security incident log and the existing throttled email alerts. Creation and classification changes are also logged.

### Java integrations without an administrator context

Mark the user as a service account, enable it, and give it only the access needed by the integration. In the deployed `WEB-INF/config/opencms-system.xml` place one optional `<service-accounts>` block after the ordinary `<setting>` entries inside `<helios-security>`. Add one entry per trusted class and restart OpenCms.

```xml
<service-accounts>
    <service-account class="com.dlapiper.africa.CmsReader" user="africa-manager" />
    <service-account class="com.example.SearchIndexer" user="automation/indexer" />
</service-accounts>
```

The `class` attribute is the exact binary name of the class directly calling `OpenCms.initServiceCmsObject()`. The `user` attribute is the exact OpenCms account name, including any organizational unit. Each class gets one identity. Deploy the caller in the same web application class loader as OpenCms. There are no production bindings by default. This is a safeguard for trusted server code, not isolation from hostile code running inside the JVM. Keep the XML and deployed classes under administrative control.

Only `<service-account>` entries inside `<service-accounts>` authorize Java callers. Duplicate classes and blank names are rejected.

For CmsReader, replace both getters with the following code. Remove the cached privateCmsobj field and its update block in setProject, leaving the project assignment. Remove the old password key, login constants and unused imports.

```java
public synchronized CmsObject getCmsObject() {
    try {
        CmsObject cms = OpenCms.initServiceCmsObject();
        cms.getRequestContext().setCurrentProject(cms.readProject(getProject()));
        cms.getRequestContext().setSiteRoot(SITE_ROOT);
        return cms;
    } catch (CmsException e) {
        throw new IllegalStateException("Cannot initialize the Africa reader", e);
    }
}

public synchronized CmsObject getCmsObject(boolean reset) {
    return getCmsObject();
}
```

Each call starts with a fresh Online context, with HTTP session updates disabled. Reuse it within one operation. Long-lived cached objects can retain access after a service account is disabled. Keep the returned context internal and validate any caller-supplied paths. Site root is a path prefix and permissions must be restricted independently.

### Existing privileged contexts

Trusted server code with an existing root administrator context can run as a service account without its password. Use a fixed, fully qualified account name. Never accept a caller-supplied identity for this operation.

```java
import org.opencms.file.CmsObject;
import org.opencms.main.CmsContextInfo;
import org.opencms.main.CmsException;
import org.opencms.main.OpenCms;

public static CmsObject jobContext(CmsObject adminCms) throws CmsException {
    CmsObject job = OpenCms.initCmsObject(adminCms, new CmsContextInfo("automation/reportJob"));
    if (!job.getRequestContext().getCurrentUser().isServiceAccount()) {
        throw new IllegalStateException("Expected a service account");
    }
    return job;
}
```

The example assumes the account exists in the automation organizational unit. The default project is Online and the site root is `/`. The privileged initialization API can initialize ordinary accounts as well, so the example checks the flag before returning. Disabled service accounts cannot start new contexts by name. Already-running jobs may retain their context. For an OpenCms scheduled job, configure the job user and use the CmsObject supplied to the job.

## JSP and incident handling

Only the configured built-in Admin identity may create or change JSP resources, including through module installation. A second account with the root administrator role is still denied. Standard module manifests are inspected before replacement. VFS checks also cover copies, imports, type changes, writes and restores. Custom module repository callers must pass the initiating CmsObject to importModule. Review service accounts and automated deployments. This control does not validate Java code in installed modules.

The incident log is `opencms-security-incidents.log`. Monitor denied JSP writes, Workplace origin, transport and IP denials, setup, update and WebDAV access, repeated authentication or permission failures, lockouts, reset abuse, hash saturation, administrator password and IP changes, role grants, membership removals, account disablement, second-factor changes, configuration writes and upload incidents. Grants cover new administrators when assigned their role. IP changes use the previous successful administrator login on the node, with no geographic lookup. Configuration events cover writes through the OpenCms configuration manager. Monitor filesystem edits separately. There is no new default-credential check.

The optional [`alert-sender` setting](README-HELIOS-SECURITY.md) overrides the SMTP envelope sender and From header for incident alerts only. It accepts a single bare email address. Omission preserves the configured OpenCms mail sender.

The defaults are `email-alerts=true`, `alert-recipient=opsec@heliosdesign.co.za` and `alert-interval-minutes=15`. Every denied JSP operation is logged. Each [IP blocklist addition or automatic renewal](README-HELIOS-SECURITY.md#automatically-block-abusive-addresses) queues its own email in servlet mode. For other types, the first event in each alert interval queues email. The next eligible event includes the count suppressed since the previous alert. There is no scheduled digest. Delivery is best effort. Monitor queue and SMTP errors. No real recipient is contacted by the local SMTP test.

## Upload review (3.3)

The Workplace upload path checks the destination folder and supports a per-file limit and pluggable scanning. The distributed opencms-workplace.xml enables all types at the root, sets maxfileuploadsize to -1 and has no scanner. VFS managers are exempt from the application file size limit. With a scanner configured, the upload bean checks files and ZIP entries selected for extraction. Scanner errors and unreadable archives during inspection now stop the upload. A working production scanner has not been verified.

Set a positive file limit in KB and an independent request limit at the proxy. Use server-side type allowlists and content validation. Reject or sanitize active SVG. Limit expanded archive bytes, nesting, paths and entry count. Confirm these controls independently for module imports, custom endpoints and other upload paths. The review did not establish comprehensive enforcement of these limits or content checks.

## Response headers (recommendation only)

HSTS tells browsers to keep using HTTPS. Enable it once all affected hosts support HTTPS. X-Content-Type-Options nosniff reduces content-type confusion. Referrer-Policy no-referrer on reset pages helps keep tokens out of outbound links. Cache-Control no-store protects sensitive responses. A Content Security Policy limits which scripts can run and which sites can frame a page. Start in report-only mode and exercise Vaadin, GWT and embedded editors before enforcing restrictions.

See [OWASP password recovery](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html), [file uploads](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html), and [response headers](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html).
