# MySQL migration for persistent OpenCms account lockouts

**Existing installations must create this table before deploying the new core JAR.** Use the writable MySQL database containing `CMS_USERS` in the OpenCms `db.user.pool`. New installations create it during setup from [create_tables.sql](webapp/WEB-INF/setupdata/database/mysql/create_tables.sql).

## Before deployment

Back up the database, test the change in staging and confirm the selected schema. Use a migration account authorized to create tables and indexes. Keep a working management connection during the rollout.

```sql
SELECT DATABASE();
SHOW TABLES LIKE 'CMS_LOGIN_FAILURES';
```

If the table already exists, compare its structure and indexes with the definition below. Do not drop or truncate existing counters. The migration deliberately stops on a duplicate table name.

## Run once on MySQL

```sql
CREATE TABLE CMS_LOGIN_FAILURES (
    USER_ID VARCHAR(36) BINARY NOT NULL,
    IP_ADDRESS VARCHAR(64) BINARY NOT NULL,
    FAILURE_COUNT INTEGER NOT NULL,
    LAST_FAILURE BIGINT NOT NULL,
    LOCKED_UNTIL BIGINT NOT NULL,
    PRIMARY KEY (USER_ID, IP_ADDRESS)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE INDEX CMS_LOGIN_FAIL_TS ON CMS_LOGIN_FAILURES (LAST_FAILURE);
```

The [MySQL table definition](https://dev.mysql.com/doc/refman/8.4/en/create-table.html) uses InnoDB so the two counter updates commit or roll back together. The OpenCms runtime account needs SELECT, INSERT, UPDATE and DELETE on this table and its existing read access to CMS_USERS. No additional application credentials are required.

## Verify and roll out

```sql
SHOW CREATE TABLE CMS_LOGIN_FAILURES;
SHOW INDEX FROM CMS_LOGIN_FAILURES;
SELECT COUNT(*) AS active_locks
FROM CMS_LOGIN_FAILURES
WHERE LOCKED_UNTIL > UNIX_TIMESTAMP(CURRENT_TIMESTAMP(3)) * 1000;
```

1. Check for the composite primary key and the last-failure index. A new empty table has zero locks. If deployments share a database, synchronize their clocks and deploy the same login settings to each node.
2. Drain old instances and restart them with the updated `WEB-INF/lib/opencms.jar`. Pre-upgrade memory-only counters cannot be recovered. Avoid routing sign-ins to older builds that ignore the table.
3. In staging, use a disposable account. With the shipped limits, verify that five failures block that address. Restart with the same database and confirm the lock remains. Five more failures from a second address should lock the account even from a third address. Verify administrative unlock and a successful login. Check a separate account remains unaffected.
4. If the table is missing or inaccessible, standard guest authentication fails closed. Check logs for `CMS_LOGIN_FAILURES` and correct the schema or permissions. If a rollback is necessary, restore the previous JAR and leave the table intact. The old version will ignore its locks.

## Stored state

Each row identifies an OpenCms user UUID and either a source address or `*` for the whole account. Counts and lock expiry survive restarts. Timestamps are Unix milliseconds. Zero in `LOCKED_UNTIL` means the row is still counting. No passwords, tokens or email addresses are stored.

A successful standard login clears the account total and the matching address counter, preserving other address locks. Administrator unlock clears all rows for that account. The administrative enabled flag is unchanged. Expired locks no longer block login even before cleanup. Inactive counts expire after at least an hour (the greater of 60 minutes and `disableMinutes + 1`). The next failed login periodically removes stale rows. Restrict access to the stored IP addresses.

The separate Helios IP-wide traffic limits, account rate limits and reset quotas remain local to each JVM. This table is temporary enforcement state, not the audit log.
