# Enable and verify Helios security features

Use this checklist for OpenCms 22 on Apache HTTP Server and Tomcat. The examples assume Apache terminates HTTPS on port 443, Tomcat runs on the same machine and OpenCms is deployed at `/opencms`. Substitute your own domains, paths, networks and mail addresses.

**Before rollout** back up the deployed configuration and keep console access to Tomcat. Test in staging first. Verify the client address and HTTPS detection before enabling IP restrictions. Keep a working administrator session open while testing a second browser.

Paths below are relative to the deployed web application. Source templates are under [webapp](webapp/). Keep environment-specific values in your deployment configuration so a WAR replacement does not erase them. Edit existing settings in [WEB-INF/config/opencms-system.xml](webapp/WEB-INF/config/opencms-system.xml) under `<opencms><system><helios-security>`. Put ordinary settings before the optional `<service-accounts>` block. Restart each Tomcat instance after changing XML, bindings or blocklist files. Reload Apache after checking its configuration with `apachectl configtest`.

## OpenCms version disclosure

**Off by default**, including when the setting is absent. Both website and Workplace servlets omit the OpenCms version from the HTTP `Server` header.

```xml
<setting name="disclose-opencms-version">false</setting>
```

For temporary diagnostics, change the value to `true`, restart and revert after testing. Check both endpoints with GET requests, adjusting paths for your deployment.

```sh
curl -sS -D - -o /dev/null https://www.example.org/opencms/opencms/
curl -sS -D - -o /dev/null https://workplace.example.org/opencms/workplace/
```

Use URLs served by OpenCms. Inspect the final response if redirected. Neither response should identify the OpenCms version. Apache or Tomcat can supply their own `Server` value. Compare with the local backend if results differ. This switch only controls the application header.

## 1. Trusted proxy IP detection

**Container configuration required behind a proxy.** For a single Apache edge proxy with no upstream load balancer, enable `mod_proxy`, `mod_proxy_http`, `mod_headers` and TLS. Add these directives inside the existing HTTPS virtual host for each proxied domain. Adapt existing proxy mappings in place.

```apache
ProxyRequests Off
ProxyPreserveHost On
ProxyAddHeaders On
RequestHeader unset X-Forwarded-For
RequestHeader set X-Forwarded-Proto "https"
ProxyPass        /opencms/ http://127.0.0.1:8080/opencms/
ProxyPassReverse /opencms/ http://127.0.0.1:8080/opencms/
```

Apache replaces untrusted client forwarding information and supplies the connecting address. For a CDN or multi-hop deployment, establish the trusted client address at the edge first. See [Apache proxy headers](https://httpd.apache.org/docs/2.4/mod/mod_proxy.html#x-headers).

In `$CATALINA_BASE/conf/server.xml`, bind the existing backend HTTP Connector to `address="127.0.0.1"`. Add this Valve inside the existing Engine. Use a Tomcat release supporting CIDR syntax, as described in the [Tomcat Remote IP Valve reference](https://tomcat.apache.org/tomcat-11.0-doc/config/valve.html#Remote_IP_Valve).

```xml
<Valve className="org.apache.catalina.valves.RemoteIpValve"
       internalProxies="127.0.0.1/32"
       remoteIpHeader="X-Forwarded-For"
       protocolHeader="X-Forwarded-Proto"
       protocolHeaderHttpsValue="https"
       httpsServerPort="443" />
```

For separate hosts, restrict the connector by firewall to the exact Apache host, trust only its address and protect the backend transport. Verify that a test login from a known external address logs that address. Stop before enabling the allowlist if every request appears local.

## 2. Workplace HTTPS and domain enforcement

**On by default.** Install a valid certificate on Apache, redirect HTTP to HTTPS and restrict the virtual host to the intended hostname. In [opencms-sites.xml](webapp/WEB-INF/config/opencms-sites.xml), set the Workplace server under `<sites>` to the external origin, including any nonstandard port.

```xml
<workplace-server>https://workplace.example.org</workplace-server>
```

Keep `strict-workplace` set to `true`. Leave `-Dopencms.helios.localHttp=true` unset in production. Test sign-in over HTTPS, then check that the Workplace path on a public website domain returns 404. If the correct origin also returns 404, verify the host, scheme and port seen by Tomcat and inspect the incident log. See [local development instructions](HELIOS-SECURITY.md#local-development-over-http).

## 3. Secure session cookies

**On by default.** Preserve the shipped cookie settings in [web.xml](webapp/WEB-INF/web.xml) and the [Tomcat context](webapp/META-INF/context.xml). For an existing deployment, merge these into the existing elements.

```xml
<!-- Inside session-config in WEB-INF/web.xml -->
<cookie-config>
    <http-only>true</http-only>
    <secure>true</secure>
</cookie-config>
<tracking-mode>COOKIE</tracking-mode>
```

```xml
<!-- Inside Context in the effective Tomcat context descriptor -->
<CookieProcessor sameSiteCookies="lax" />
```

Check any external context descriptor under `$CATALINA_BASE/conf/Catalina/localhost/`. In browser developer tools, inspect the session cookie after a fresh login. Confirm Secure, HttpOnly and SameSite=Lax, then test logout and any embedded editor or sign-in integration. Use HTTPS for web users too. See [Tomcat Cookie Processor](https://tomcat.apache.org/tomcat-11.0-doc/config/cookie-processor.html).

### Temporary account locks

Under `<loginmanager>`, `maxBadAttempts` sets the limit for one account from one IP. Twice that value locks the same account across all IPs. The shipped values are 5 and 10 respectively. Both locks use `disableMinutes` (15 by default). For example, five failures from one IP and five from another block login even from a third IP. Requests rejected before credential verification do not add another failure.

A successful standard login clears the account total and the successful IP’s counter. Other IP locks remain in effect. An administrator can unlock the account early. The incident log uses `account_locked` with detail `all_ips` for the account-wide lock. Separate Helios IP and account rate limits still apply.

**Before upgrading an existing MySQL installation, apply the [CMS_LOGIN_FAILURES migration](MYSQL-LOGIN-FAILURES.md).** Fresh setups create the table automatically. Account and account/IP counters and lock expiry survive restarts and are shared by instances using the same user database. Unfinished counts expire after an hour without another failure under the shipped settings. A database error during a lock check prevents login. Separate Helios traffic limits remain local to each JVM.

## 4. Security logs and retention

**Enabled by default.** Deploy [log4j2.xml](webapp/WEB-INF/classes/log4j2.xml). The following files appear on the first corresponding event in `WEB-INF/logs/` or the folder specified by `-Dopencms.logfolder=/var/log/opencms/`.

| File | Verification |
| --- | --- |
| `opencms-workplace-login.log` | Sign in with a test editor and check the outcome and client IP. |
| `opencms-web-login.log` | Perform a test website login through the OpenCms login bean. |
| `opencms-security-incidents.log` | Request the Workplace on a non-Workplace domain. |

If using an external directory, create it before startup, grant the Tomcat service user write access and restrict readers to authorized operators. On Unix, a directory mode of 0750 and a service umask of 0027 are a starting point. Verify effective permissions on both active and rotated files. Prevent HTTP access. Keep secrets and session cookies out of forwarded logs.

### Production rollout for 90-day retention

All eight OpenCms file appenders in [log4j2.xml](webapp/WEB-INF/classes/log4j2.xml) rotate on the first write after midnight or when the size threshold is reached. The three logs above use 100 MB. The main, search, user, virus scan and memory logs use 5 MB. Each active file has a sibling archive directory, for example `opencms-web-login.log.archives/2026-12-27-1.log.gz`. There is no archive count limit. At rollover, Log4j only removes matching archives whose last modification time is at least 90 days old. Quiet logs can retain data longer. Tomcat, proxy and console logs have separate policies.

1. Back up the current configuration and logs. Merge the new rolling file settings into the effective `WEB-INF/classes/log4j2.xml` or custom Log4j configuration. Preserve site-specific loggers and filters. Include the changes in the deployment source so a WAR update preserves them.
2. Use persistent storage outside the deployed application. For a single instance, set both JVM options in the Tomcat service configuration and retain the trailing slash on the folder. Give each JVM its own paths.

   ```text
   -Dopencms.logfolder=/var/log/opencms/
   -Dopencms.logfile=/var/log/opencms/opencms.log
   ```

3. Allow Tomcat to create directories, rename, compress and delete files there. Keep the system clock synchronized. Exclude these paths from competing rotation or cleanup jobs. Update archive collectors for the new subdirectories. Keep existing numbered archives separately for at least 90 days after migration. The new cleanup rule leaves those files untouched.
4. Provision space for at least 90 days of peak daily volume across all logs, plus active files, temporary compression space and headroom for traffic spikes. Monitor free space, inodes, ingestion gaps and rollover errors. A full disk can stop logging.
5. For guaranteed recovery after host loss, deletion or redeployment, continuously ship records to independent storage with enforced immutable retention of at least 90 days from ingestion. Verify delivery and test retrieval. Local rotation alone cannot provide this guarantee.
6. Restart Tomcat after applying the configuration. Verify all active file paths, check startup for Log4j errors and confirm dated GZIP archives after rollover. Validate retention and restore procedures in staging.

## 5. Security email notifications

**Enabled by default, SMTP required.** Replace the sample `<mail>` section under `<system>` with your approved SMTP relay and sender. This example assumes a local relay accepting messages from Tomcat.

```xml
<mail>
    <mailfrom>opencms@example.org</mailfrom>
    <mailhost name="127.0.0.1" port="25" protocol="smtp" />
</mail>
```

For a remote relay use its required transport, such as `security="SSL"` on port 465 for implicit TLS. Provision any required credentials through protected deployment configuration. Remove unused sample hosts. In `<helios-security>`, review the shipped defaults.

```xml
<setting name="email-alerts">true</setting>
<setting name="alert-recipient">opsec@heliosdesign.co.za</setting>
<setting name="alert-interval-minutes">15</setting>
```

To override the sender for incident alerts only, add this optional setting inside `<helios-security>` before `<service-accounts>`.

```xml
<setting name="alert-sender">dla-secure-server@opencms.co.za</setting>
```

Use one bare email address without display names, surrounding whitespace or line breaks. Invalid values fail configuration initialization. Omit the setting to keep the usual OpenCms sender. The configured SMTP relay must permit the address for both the envelope sender (`MAIL FROM`) and the visible `From` header. Password recovery, password confirmations and other mail keep their existing senders.

Use a test mailbox in staging. Trigger one Workplace domain denial, confirm the incident file entry and check delivery. Repeated events of the same type are throttled per JVM, except for individual blocklist additions. Check application logs for delivery or queue errors. Restore the intended production recipient before rollout.

## 6. Workplace IP allowlist

**Off by default.** Edit [helios-workplace-allowlist.xml](webapp/WEB-INF/config/helios-workplace-allowlist.xml) first. Use the actual public office or VPN exit addresses seen in the audit logs. Replace these documentation-only examples.

```xml
<workplace-allowlist>
    <allow>192.0.2.10</allow>
    <allow>198.51.100.0/24</allow>
    <allow>2001:db8:1234::/48</allow>
</workplace-allowlist>
```

Include your own management address and an emergency access route. The template contains only loopback addresses. Empty or malformed enabled lists prevent policy startup. Then enable the setting.

```xml
<setting name="workplace-allowlist">true</setting>
```

Confirm access from an allowed network and a 404 with a `workplace_ip_denied` event from another network. To recover from lockout, set the value to `false` on disk and restart Tomcat.

### Login and password recovery IP blocklist

The blocklist is enabled by default and starts empty. It applies to password logins for Workplace and web users, forgot-password requests and use of recovery links. Blocked requests do not spend login attempts or queue recovery mail. The recovery request still shows the generic response. Rules leave public browsing, existing sessions and persistent login tokens alone. The Workplace allowlist remains a separate restriction.

**Upgrade.** Install the updated `WEB-INF/lib/opencms.jar` on each node and restart Tomcat. Fresh setup creates `CMS_IP_BLOCKLIST`. On an existing installation, OpenCms checks the user database at startup and creates the table if missing. No manual SQL or XML edit is required for this feature. Grant the user pool account `CREATE` for initial creation and retain `SELECT`, `INSERT`, `UPDATE` and `DELETE` on the table. Check the logs for `ip_blocklist_load_failed` before directing traffic to a node.

To override the defaults, edit these entries under `<helios-security>` in `WEB-INF/config/opencms-system.xml` and restart each node.

```xml
<setting name="ip-blocklist-enabled">true</setting>
<setting name="ip-blocklist-refresh-seconds">300</setting>
```

**Manage rules.** Verify that Tomcat supplies the actual client IP first. A proxy address shared by users could block everyone. Sign in as a root administrator and open **Workplace → Administration → IP Blocklist**. Enter a numeric IP or CIDR such as `192.0.2.45`, `198.51.100.0/24` or `2001:db8:1234::/48`. Review the normalized network, supply a reason and choose a duration, UTC expiry or permanent block. The app rejects /0 and prevents enabling a rule that includes your current address. Networks broader than IPv4 /16 or IPv6 /48 require confirmation. Use **Test IP address** to find all active matches, including overlapping rules. Changes require a recent login.

**Refresh and recovery.** Saves take effect locally immediately. Other nodes read the shared table every five minutes by default. **Refresh** reloads the current node. Expired rules stop matching without waiting for a refresh. If a reload fails, the node keeps its last valid rules. If it has never loaded a valid list, it denies password login and recovery until a retry succeeds. Correct database access or invalid rules and verify the next refresh. For an accidental lockout, use an unaffected admin address to disable the rule. As an emergency measure, setting `ip-blocklist-enabled` to `false` and restarting suspends enforcement and the admin app while preserving the table. Correct the offending row before re-enabling and restarting.

### Automatically block abusive addresses

Automatic blocking is **off by default**. Verify that Tomcat supplies the real client IP and consider users behind a shared VPN or office gateway before enabling it. Install the updated JAR, keep `ip-blocklist-enabled` set to `true`, add or update these entries under `<helios-security>` in `WEB-INF/config/opencms-system.xml` and restart each node. The existing `CMS_IP_BLOCKLIST` table needs no migration.

```xml
<setting name="ip-auto-block-enabled">true</setting>
<setting name="ip-auto-block-hours">24</setting>
```

The duration defaults to 24 hours. An individual address qualifies when either condition occurs on one node.

- The IP reaches `failures-per-ip-minute` (default 20) within one minute. Failed logins and rapid retries rejected during login backoff both count. An account lock by itself does not qualify.
- The IP exceeds ten times `resets-per-hour` within one hour (default trigger on request 31). This includes requests already rejected by the per-account recovery limit.

Only the current HTTP client can trigger an automatic block. Helios skips loopback, unspecified and multicast addresses and addresses covered by an enabled Workplace allowlist. It adds only a single IPv4 /32 or IPv6 /128. It leaves exact rules created or edited by administrators alone, including disabled or expired entries. Existing active blocks are never extended by denied requests. New abuse after expiry can renew an untouched automatic entry. These rules display **Helios (automatic)** in the Workplace.

With `email-alerts` enabled, each committed manual addition (`ip_blocklist_added`) and each automatic addition or renewal (`ip_blocklist_auto_added`) queues its own email to `alert-recipient`, even within the usual alert interval. The automatic event includes the address, reason and UTC expiry. A duplicate attempt does not send another addition email. Delivery uses the existing best-effort security mail queue. Monitor SMTP and queue errors and check for `ip_blocklist_auto_failed` if a write fails.

Setting `ip-auto-block-enabled` to `false` stops new automatic additions after restart. Existing blocks remain until expiry or administrative removal. Ordinary login and recovery rate limits continue independently.

## 7. Service accounts

**No Java callers are authorized by default.** In Accounts, create or edit an enabled user, open Authentication and select **Service account**. Review its roles and groups. Conversion revokes sessions and tokens and stops password sign-in. Coordinate deployment with any library that previously used a password.

For direct Java initialization, put the binding inside the existing `<helios-security>` section after the settings. Replace the sample identity and class with your own.

```xml
<service-accounts>
    <service-account class="com.dlapiper.africa.CmsReader" user="africa-manager" />
</service-accounts>
```

Deploy the caller in the OpenCms web application class loader and call `OpenCms.initServiceCmsObject()` directly from that class. Verify the returned user, project and permissions. Confirm a browser login fails and creates an incident. Scheduled jobs can use the context supplied by the scheduler. See the [Java example and account lifecycle](HELIOS-SECURITY.md#service-accounts).

## 8. Compromised password blocklist

**Off by default.** Obtain a maintained list of SHA-256 digests of UTF-8 passwords. Use one 64-character hexadecimal digest per line with no prefixes, counts or comments. A SHA-1 list is incompatible. Store the nonempty file outside the web root, readable by Tomcat and writable only by trusted administrators.

Uncomment and edit the parameter inside the existing `<passwordhandler class="org.opencms.security.CmsHeliosPasswordHandler">` element in `opencms-system.xml`.

```xml
<param name="helios.blocklistFile">/etc/opencms/passwords.sha256</param>
```

Validate file format and memory use in staging. The handler loads the list into memory and rejects unreadable, malformed or empty files at startup. Test with a disposable password that otherwise meets policy and whose digest is in the test list. Confirm a different compliant password succeeds. Replace the file atomically and restart on updates. Remove the parameter and restart to disable it.

## 9. Web-user password strength at login

**Off by default for web users.** Arrange a website password reset process before enabling this. Existing weak passwords will fail at the next login. The Workplace recovery form excludes web users.

```xml
<setting name="enforce-web-user-login-strength">true</setting>
```

Test with separate web accounts using a known weak legacy password and a compliant password. Expect only the compliant login to succeed. Change the setting back to `false` and restart to restore the previous login behavior. Workplace enforcement, the root Admin login exception and password creation rules are independent of this setting.

## Disabled public interfaces

Track rollout in [SECURITY-PRIORITIES.md](SECURITY-PRIORITIES.md). For existing installations, deploy the rebuilt core JAR and merge the descriptor changes below. Preserve site-specific configuration. Restart each instance and verify in staging before production.

- Public personal data requests are disabled in the JSP bean, both request creation methods and the download handler. Remove the `org.opencms.jsp.userdata.CmsUserDataResourceHandler` entry from `<resourceinit>` in `WEB-INF/config/opencms-system.xml`. The guard also applies if an older configuration still registers it. Existing self-service links stop working. Remove VFS forms and provide a replacement contact channel. Keep `<userdata>` for authorized Workplace reports. Existing request files retain their normal expiry cleanup.
- `CmsRepository.REPOSITORY_ACCESS_ENABLED` is a build-time flag set to `false`. This denies new sessions before cache lookup for `webdav_root`, `standard` and `extended`. Keep the WebDAV servlet and mapping disabled. This flag does not control JLAN or CMIS.
- Merge the CMIS security constraint from [web.xml](webapp/WEB-INF/web.xml) into the deployed `WEB-INF/web.xml`. Keep the CMIS listener and servlets commented out. The rule denies every method on `/cmisatom/*` and `/services/*` for all roles. Review any custom use of `/services/*` before deploying. This change leaves CMIS libraries and repository definitions in place.

## Production setup and update verification

After initial installation, set `wizard.enabled=false` explicitly in deployed `WEB-INF/config/opencms.properties`. The installer template enables it for first use. [OpenCms startup](src/org/opencms/main/OpenCmsCore.java#L2062) stops if it is enabled. The [setup UI](src-setup/org/opencms/setup/CmsSetupUI.java#L131) and [update UI](src-setup/org/opencms/setup/CmsUpdateUI.java#L76) also check the flag. The Helios filter logs maintenance access during normal operation. A wizard-disabled page alone does not demonstrate HTTP denial.

1. In the **production-only** deployment descriptor, add this sibling of the CMIS constraint inside `<web-app>`. Keep the shared installer descriptor usable for initial installation. An [empty authorization constraint](https://jakarta.ee/specifications/servlet/6.1/jakarta-servlet-spec-6.1#specifying-security-constraints) denies every role. Omitting method selectors covers every HTTP method.

   ```xml
   <security-constraint>
       <web-resource-collection>
           <web-resource-name>Closed maintenance interfaces</web-resource-name>
           <url-pattern>/setup/*</url-pattern>
           <url-pattern>/update/*</url-pattern>
       </web-resource-collection>
       <auth-constraint />
   </security-constraint>
   ```

2. Block the public routes at every Apache virtual host, including aliases and rewritten paths. Adapt the context prefix below to the actual URL. Keep the Tomcat connector private. See [Apache authorization](https://httpd.apache.org/docs/2.4/mod/mod_authz_core.html#require).

   ```apache
   <LocationMatch "^/opencms/(setup|update)(/|$)">
       Require all denied
   </LocationMatch>
   ```

3. Validate and reload Apache, then restart the application with the updated descriptor. Check the normal site and Workplace still load. From an external client, run the following against each public hostname. Repeat from the host against each private Tomcat connector using its actual scheme, context and virtual host. Do not open connector access to the Internet.

   ```sh
   base=https://www.example.org/opencms
   for path in setup setup/ update update/ services/ cmisatom/; do
       curl -sS -o /dev/null -w "%{http_code} %{url_effective}\\n" "$base/$path"
   done
   ```

4. Expect 403 or a deliberate 404. Investigate any 200, challenge, redirect or server error. Check both logs and the effective configuration to confirm the intended layer denied access. A proxy rejection may only appear in the proxy log. Record the host, date, path, status and layer checked. Repeat after upgrades and configuration changes.
5. For an authorized upgrade, keep public access blocked, isolate the instance, and open only the required maintenance route internally for the maintenance window. Enable the wizard only for that window. Restore `wizard.enabled=false`, reinstate the denial, restart and repeat the checks before returning the instance to service.
