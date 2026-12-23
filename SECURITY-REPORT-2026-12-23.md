# OpenCms Helios security enhancement report

**23 December 2026** · OpenCms 22.0.1 Helios · `helios/opencms-22.0.1`

## Executive summary

Helios strengthened password requirements, reduced the cost of repeated login attempts against locked accounts, and added three dedicated logs for investigating suspicious activity. WebDAV is now disabled by default. The branch also incorporates security fixes from Alkacon.

**Status** — All five Helios changes and the upstream merge are committed. Across the focused test runs, 23 tests passed. Production deployment has not been verified.

## 1. Stronger passwords

The [Helios password handler](src/org/opencms/security/CmsHeliosPasswordHandler.java) is the default in [opencms-system.xml](webapp/WEB-INF/config/opencms-system.xml). It applies when accounts are created and passwords are changed or reset. Existing passwords remain valid until changed.

| Policy | Previous default | Helios default |
|---|---|---|
| Minimum length | 4 characters | 15 characters |
| Maximum length | No limit in the handler | 128 characters |
| Required special characters | None | At least one punctuation mark or symbol |
| Strength assessment | Length alone | Minimum zxcvbn score of 3 out of 4 |
| Username as password | Allowed | Rejected when the account name is available |
| Compromised password screening | None | Optional local blocklist, disabled until configured |

Passphrases can contain spaces. Spaces and digits do not satisfy the symbol requirement. The strength estimator checks for common passwords, predictable sequences and repeated patterns. The Workplace generator and validation messages follow the configured policy.

Password checks run locally. The implementation retains scrypt for password storage. Administrators can configure the length limits, minimum symbol count and strength threshold through `helios.minLength`, `helios.maxLength`, `helios.minSpecial` and `helios.minScore`. The optional `helios.blocklistFile` accepts one SHA-256 hexadecimal digest per line, calculated from the UTF-8 password.

## 2. Earlier lockout checks

OpenCms already temporarily locked a username and IP address combination after five failed attempts for 15 minutes. Previously, further attempts could still trigger memory-intensive password verification.

The [login flow](src/org/opencms/db/CmsDriverManager.java) now checks the lockout before verifying the password for unauthenticated Workplace and website requests. This reduces CPU and memory use during repeated attempts. Automatic expiry and administrative unlocking remain available.

The check applies to the locked username and IP pair. Attempts from other addresses and requests already in progress can still consume resources.

## 3. Workplace authentication logging

`opencms-workplace-login.log` records successful and failed sign-ins through the Workplace dialogs and Workplace HTTP authentication. Entries include the UTC timestamp, submitted username, source IP address, outcome and failure category. Categories distinguish invalid credentials, locked or disabled accounts, second-factor failures and other login errors.

## 4. Website authentication logging

`opencms-web-login.log` records the same information for standard website login forms and web HTTP authentication. Separate files help administrators identify whether repeated attempts target editors or website users.

The [login audit implementation](src/org/opencms/security/CmsLoginAudit.java) classifies attempts by entry point. Custom applications calling `CmsObject.loginUser()` directly need separate integration. The existing `opencms-user.log` remains in place.

## 5. Workplace domain incident monitoring

`opencms-security-incidents.log` records requests for Workplace features through a host, protocol or port that does not match a configured Workplace server. The [incident logger](src/org/opencms/security/CmsSecurityIncidentLog.java) uses OpenCms server matching and records one incident per request.

Coverage includes login pages, the administrative interface, legacy Workplace features, sitemap management and editor services. Public form services and designated static resource paths are excluded.

Each entry includes the UTC timestamp, incident type, source IP, requested host, protocol, port, HTTP method and path. A domain mismatch indicates an access attempt. It does not establish that access succeeded. Existing access rules are unchanged.

## 6. Log protection and retention

The three new logs share the following [Log4j configuration](webapp/WEB-INF/classes/log4j2.xml).

| Setting | Value |
|---|---|
| Format | One JSON record per line, UTC timestamps |
| Source address | IPv4 or IPv6 from the servlet request |
| Rotation | 100 MB per active file |
| Retention | Up to 20 compressed GZIP archives per log |
| Input handling | Bounded and escaped fields to prevent forged log lines |
| Sensitive data | No password fields, query strings or URL session IDs |

Excluding attempted passwords protects users who accidentally enter a valid password for the wrong account. The structured records support analysis by monitoring tools. Alerting and log collection still require operational configuration.

## 7. WebDAV disabled by default

The default [web.xml](webapp/WEB-INF/web.xml) disables the WebDAV servlet and its `/webdav/*` mapping. This removes a remote file management endpoint from the default deployment. Installations that require WebDAV can explicitly enable both entries.

## 8. Security fixes incorporated from Alkacon

| Area | Change |
|---|---|
| Legacy Git integration | Fixed shell command injection. |
| Static export on Windows | Fixed handling of filenames that could be exported as executable JSP files. |
| GWT services | Improved handling of malformed service names. |
| Dependencies | Updated Jackson Core, Databind and JAXB annotations support from 2.21.5 to 2.21.8. |
| Secret management | Updated the filesystem secret store to reload secrets when file modification times change. |
| Workplace domain checks | Updated the login check to use the number of configured sites so aliases do not inflate the count. |

## 9. Verification

| Focused test suite | Tests passed |
|---|---:|
| Helios password policy | 5 |
| Authentication, password handling and lockout protection | 10 |
| Audit logging and file separation | 3 |
| Site configuration and Workplace domain matching | 5 |
| **Total across focused runs** | **23** |

Java compilation, Spotless formatting checks and XML configuration checks passed. The lockout regression test reproduced the original issue and verified that locked requests now skip password verification. The WebDAV check confirmed that only its servlet and mapping were disabled in the deployment descriptor.

The full regression suite, penetration tests and production load tests were not run.

## 10. Deployment checklist

- [ ] Deploy the updated application, dependencies and configuration files. Verify any site-specific overrides.
- [ ] Confirm the Workplace server list and trusted reverse proxy settings. Check that the logs show the expected client IP addresses.
- [ ] Review existing passwords and decide whether to require a password change. Supply a maintained local blocklist if compromised-password screening is required.
- [ ] Check custom sign-in flows for audit coverage and confirm that WebDAV is disabled where expected.
- [ ] Restrict log access, review retention requirements and configure monitoring for repeated failures and domain mismatches.

## Change record

| Commit | Change |
|---|---|
| `4b9b541952` | Alkacon upstream merge |
| `979cc4676e` | Helios password policy |
| `d64a9ab68b` | Workplace and website login logs |
| `033bd116be` | Early lockout check |
| `41003bce0b` | Workplace domain incident logging |
| `50075682a5` | WebDAV disabled by default |
