# OpenCms authentication and interface security priorities

Reviewed 1 January 2027. This list tracks the current authentication work alongside the [security roadmap](SECURITY-ROADMAP.md). Implementation status refers to this repository. Production deployment and verification are separate.

| Priority | Work | Status |
|---|---|---|
| High | Persist account and account/IP lockouts across restarts | Implemented. [MySQL migration](MYSQL-LOGIN-FAILURES.md) required before upgrade. |
| High | Manage persistent IP and CIDR blocks for login and password recovery | Implemented. [Rollout and administration](README-HELIOS-SECURITY.md#login-and-password-recovery-ip-blocklist). Verify MySQL permissions and the trusted client IP in staging. |
| High | Automatically block abusive login and recovery clients | Implemented as an [opt-in setting](README-HELIOS-SECURITY.md#automatically-block-abusive-addresses). Verify proxy handling, shared client networks and alert delivery before enabling. |
| High | Share separate IP-wide and other Helios rate limits across nodes | Open. These counters remain in memory. |
| High | Make public login failures consistent for unknown, incorrect, disabled and locked accounts | Open. Check response body, status and timing. |
| High | Disable public personal data requests and existing download links | Implemented and tested locally. Authorized Workplace reports retained. |
| High | Disable CmsRepository login and keep WebDAV unmapped | Implemented and tested locally. |
| High | Deny CMIS web services and AtomPub access | Implemented and tested locally. |
| High | Verify setup and update interfaces are unavailable in production | Pending deployment verification. Use the [production checklist](README-HELIOS-SECURITY.md#production-setup-and-update-verification). |
| High | Verify Tomcat receives the correct client IP from trusted Cloudflare infrastructure | Deployment task. Discard client-supplied forwarding headers. |
| Medium | Locate personal data request pages and links in deployed sites | Pending VFS review. Remove obsolete forms and publish an alternate request channel. |
| Medium | Rate-limit and audit incorrect current-password checks during password changes | Open. |
| Medium | Assess an authentication concurrency cap in addition to the scrypt limit | Open. Measure resource use under load. |
| Low | Review removal of unused CMIS libraries and repository definitions | Open. Check compatibility first. |
| Deferred | Change persistent login token behavior during temporary account lockouts | Leave unchanged. |

## Verification history

**1 January 2027** — Built `opencms.jar` and passed 51 tests across seven suites. HSQLDB tests covered automatic login and recovery blocks, expiry and renewal, duplicate inserts from a second node, administrator exceptions and allowlisted addresses. Local SMTP tests checked the automatic block alert subject, recipient and sender. Production delivery remains unverified.

**1 January 2027** — Built `opencms.jar` and passed 47 targeted tests across seven suites. [Blocklist tests](test/org/opencms/security/TestIpBlocklist.java) cover automatic creation on HSQLDB, administrator permissions, panel construction, IP matching, login and recovery restrictions, cross-node refresh and failed reloads. Live MySQL and browser verification remain pending.

**30 December 2026** — Built `opencms.jar` with persistent account and account/IP lockouts. All 40 tests passed across TestLoginFailureStore, TestLoginAndPasswordHandler, TestConfiguration, TestHeliosSecurity, TestLoginAudit and TestDisabledInterfaces. [Persistence tests](test/org/opencms/db/TestLoginFailureStore.java) reopened a disk-backed HSQLDB database and covered concurrent updates, transaction rollback, expiry and reset. The MySQL migration matches the setup SQL. Run it in MySQL staging before production. Existing memory-only counts cannot be migrated.

**30 December 2026** — Built `opencms.jar`. All 31 tests passed across TestDisabledInterfaces, TestConfiguration, TestHeliosSecurity and TestLoginAndPasswordHandler. [Interface tests](test/org/opencms/security/TestDisabledInterfaces.java) cover public request denial, repository login denial and the shipped servlet descriptor. XML checks do not establish live HTTP behavior. Follow the [rollout instructions](README-HELIOS-SECURITY.md#disabled-public-interfaces) before marking any deployment verified.

When a priority changes, update its row and record the date, test evidence and remaining deployment checks here. Keep credentials and personal data out of this file.
