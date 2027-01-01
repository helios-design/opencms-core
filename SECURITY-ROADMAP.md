# Helios OpenCms security roadmap

Last reviewed on 23 December 2026 against `helios/opencms-22.0.1` at `29ddfa9ee2`.

Use this file to track proposed security work across Helios installations. Priorities are recommendations. Status reflects the repository and shipped configuration. Individual deployments may have additional controls.

For settings available today, see the [deployment checklist](README-HELIOS-SECURITY.md) and [implementation guide](HELIOS-SECURITY.md). Keep credentials, client-specific incidents and sensitive evidence out of this file.

See the [current authentication and interface priorities](SECURITY-PRIORITIES.md) for implementation and deployment status.

## Open recommendations

| ID | Priority | Recommendation | Current status |
|---|---|---|---|
| SEC-01 | High | [Require 2FA for Workplace accounts](#sec-01-workplace-only-2fa) | Proposed policy extension. Enrollment already supported |
| SEC-02 | High | [Validate files and limit archive extraction](#sec-02-file-uploads-and-archives) | Partial |
| SEC-03 | High | [Integrate ClamAV](#sec-03-antivirus-integration) | Scanner interface available |
| SEC-04 | High | [Restrict setup and update endpoints](#sec-04-maintenance-endpoints) | Access monitoring implemented |
| SEC-05 | Medium | [Expand HTTP response headers](#sec-05-http-response-headers) | Partial |
| SEC-06 | Medium | [Maintain a compromised-password blocklist](#sec-06-compromised-password-screening) | Local lookup available |
| SEC-07 | Medium | [Centralize incident monitoring and improve alert delivery](#sec-07-monitoring-and-alert-delivery) | Local logs and throttled email available |
| SEC-08 | High for clusters | [Coordinate authentication across nodes](#sec-08-multi-node-authentication) | Several controls are local to each JVM |
| SEC-09 | Medium | [Detect direct configuration changes](#sec-09-configuration-integrity) | Selected OpenCms configuration writes logged |

### SEC-01 Workplace-only 2FA

**Deferred by request.** The current [OpenCms policy](src/org/opencms/security/twofactor/CmsTwoFactorAuthenticationUserPolicy.java) supports groups, organizational units and username patterns. Omitting inclusion rules selects everyone unless explicitly excluded. This can affect website logins. See the [OpenCms configuration guide](https://documentation.opencms.org/opencms-documentation/system-configuration-guide/workplace).

Propose an optional `<workplace-only>true</workplace-only>` child of `<two-factor-authentication>` in `opencms-system.xml`. **This element is not supported yet.** Leave it out of deployed XML. Preserve existing behavior when omitted.

- [ ] Require authenticator enrollment and a valid code for every interactive Workplace account, including root Admin, administrators, editors and users in child organizational units. The initial Admin password-strength exception must not exempt Admin from 2FA.
- [ ] Use the account's web-user and service-account flags. Keep website users outside this policy and continue blocking interactive service-account login. Preserve scheduled jobs and trusted Java contexts.
- [ ] Define how the new option interacts with include and exclude rules. Document the precedence and test conflicting rules, configuration round trips and newly created organizational units.
- [ ] Provide single-use recovery codes and an audited lost-device procedure. Verify existing notifications for enrollment, reset and removal. Plan administrator recovery before enforcing the policy.

**Acceptance test** — Exercise initial enrollment, subsequent login, invalid codes and recovery with a root administrator and a child-unit editor. Confirm ordinary website login still works and service accounts cannot sign in. See [OWASP MFA guidance](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html).

### SEC-02 File uploads and archives

The [shipped Workplace configuration](webapp/WEB-INF/config/opencms-workplace.xml) allows all file types at the root and sets the per-file limit to `-1`. VFS managers are exempt from the application size limit. Existing JSP restrictions and scan-error handling remain in place.

- [ ] Define per-file, total request and file-count limits. Set independent proxy limits and review privileged exemptions.
- [ ] Enforce server-side type allowlists. Check extensions, detected content and file signatures. Reject or sanitize active SVG and restrict executable content.
- [ ] Limit expanded bytes, compression ratio, nesting depth and archive entry count. Reject absolute paths, traversal and unsafe links before writing files.
- [ ] Check Workplace uploads, ZIP extraction, module imports and custom endpoints. Record rejection reasons without logging file contents.

**Acceptance test** — Verify valid files still upload and rejected files or archives leave no unsafe or partial content behind. Cover ordinary and privileged users. See [OWASP file upload guidance](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html).

### SEC-03 Antivirus integration

OpenCms exposes a [scanner interface](src/org/opencms/ade/upload/I_CmsVirusScanner.java). The supplied configuration has no active scanner.

- [ ] Implement a ClamAV adapter with configurable endpoint, timeouts, scan limits and documented coverage. Monitor service health and signature freshness.
- [ ] Check uploads before storage. Apply the same policy to extracted content and module imports. Review and audit any exclusions.
- [ ] Preserve rejection on scanner errors when scanning is enabled. Distinguish detections from scanner outages in incident logs and notifications.

**Acceptance test** — In staging, verify a clean upload, a standard harmless antivirus test file, an archive containing that test file, a timeout and an unavailable scanner. Confirm storage outcomes and alert delivery.

### SEC-04 Maintenance endpoints

Follow the [production denial and verification procedure](README-HELIOS-SECURITY.md#production-setup-and-update-verification).

- [ ] Block public access to `/setup/*` and `/update/*` after installation. Keep access-attempt monitoring. WebDAV is already disabled by default.
- [ ] Provide an explicit, time-limited maintenance procedure restricted to authorized management networks. Document how to restore the normal restrictions.

**Acceptance test** — Verify first installation, normal production denial, an authorized upgrade and denial again after maintenance. Check both Apache and the Tomcat connector.

### SEC-05 HTTP response headers

- [ ] Configure HSTS at the HTTPS edge after validating all affected hosts. Review `X-Content-Type-Options`, `Referrer-Policy` and `Permissions-Policy` for public and Workplace responses.
- [ ] Extend existing frame protections with a Content Security Policy. Begin in report-only mode and test Vaadin, GWT, embedded editors and client templates before enforcement.
- [ ] Check `Cache-Control: no-store` on sensitive responses and `Referrer-Policy: no-referrer` on recovery pages. Avoid conflicting headers from Apache and OpenCms.

**Acceptance test** — Inspect final browser responses for normal pages, login, reset, redirects and errors. Verify the editing and publishing workflows still work. See [OWASP header guidance](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html).

### SEC-06 Compromised password screening

- [ ] Select a maintained source compatible with the existing SHA-256 lookup. Automate integrity checks, atomic updates, rollback and freshness monitoring.
- [ ] Measure startup memory and reload requirements. Alert on stale, malformed or missing data.

**Acceptance test** — Verify a listed password is rejected, a compliant unlisted password succeeds and a failed update preserves the last verified file. See [blocklist setup](README-HELIOS-SECURITY.md#8-compromised-password-blocklist).

### SEC-07 Monitoring and alert delivery

- [ ] Forward Workplace, website and incident logs to a central platform with restricted access, tamper-resistant retention and separation between clients.
- [ ] Correlate suspicious activity across installations. Add daily summaries and scheduled digests for suppressed alerts. Current email counts appear only when another eligible event occurs.
- [ ] Add durable alert delivery, bounded retries and monitoring for queue saturation and delivery failures. Review custom authentication paths and proxy logs for missing events or sensitive data.

**Acceptance test** — Simulate a mail outage, restart and recovery. Confirm critical alerts arrive, duplicates remain bounded and no credentials, recovery links or session identifiers reach the central store. See [OWASP logging guidance](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html).

### SEC-08 Multi-node authentication

- [x] Persist account and account/IP login counters and temporary locks in the [user database](MYSQL-LOGIN-FAILURES.md).
- [ ] Share separate Helios rate limits, IP-wide blocks, reset quotas, administrator login history and alert throttling across nodes serving the same installation.
- [ ] Make recovery-token consumption atomic across nodes. Verify session revocation after password changes, account disablement, role removal and conversion to a service account.
- [ ] Document shared-store outage behavior. Preserve local password-hashing concurrency limits to protect each JVM.

**Acceptance test** — Alternate requests between two nodes. Confirm one combined rate limit, exactly one successful redemption of a recovery link and rejection of revoked sessions on both nodes.

### SEC-09 Configuration integrity

- [ ] Monitor direct filesystem edits to `opencms-system.xml`, `opencms-workplace.xml`, `opencms-sites.xml`, `opencms-vfs.xml`, `helios-workplace-allowlist.xml`, `web.xml` and `log4j2.xml`.
- [ ] Track approved deployment baselines and alert on unexpected edits, deletion or permission changes. Record the actor and file path where available. Keep configuration contents and secrets out of alerts.

**Acceptance test** — Compare an approved release with an unexpected staging edit. Confirm the latter produces an incident even when the file is changed outside OpenCms.

## Deployment checks

These features already exist. Track completion separately for each installation using the [deployment README](README-HELIOS-SECURITY.md).

- [ ] Verify trusted proxy addresses, Workplace HTTPS and secure session cookies.
- [ ] Verify log permissions, retention, SMTP delivery and the alert recipient.
- [ ] Decide whether to enable the Workplace IP allowlist, local password blocklist and web-user login strength checks.
- [ ] Review service-account privileges and Java class bindings. Test the Accounts checkbox, conversion and revocation in a live browser.

## Decisions and completed work

| Item | Disposition |
|---|---|
| Default administrator credential detection | Deliberately excluded by request. Revisit only if that decision changes. |
| OpenCms version in the HTTP Server header | Disabled by default in `1b5e616139`. Check Apache and Tomcat headers separately. |
| Deployment instructions for existing security controls | Added in `29ddfa9ee2`. |

## Adding future recommendations

Assign the next unused SEC number and add a row to the open recommendations table. Keep the ID when priorities change. Record the current behavior, proposed change, affected installations, acceptance test and any rollout or recovery steps. When completed, move the entry to the decisions table with its commit and verification result. Keep deployment tasks open until verified in the target environment.
