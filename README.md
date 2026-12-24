# pgbouncer-probe

Defensive Go CLI that statically lints PgBouncer configs (`pgbouncer.ini`, `auth_file`, `auth_hba_file`) and runs **staging-only** self-checks for the ten CVEs fixed in [PgBouncer 1.26.2](https://www.pgbouncer.org/changelog.html) (2026-12-15, “Ten for the price of one”).

This repository is a CLI and Docker Compose lab. It does **not** implement crash, OOM, use-after-free, buffer-overflow, denial-of-service, cross-pool `CopyData` injection, or login-race triggers.

## What it checks

| CVE | Affected | What the tool looks at |
| --- | --- | --- |
| CVE-2026-145678 | 1.6.0–1.26.1 | `auth_user` + `plain`/`md5`/`scram-sha-256`; optional staging login with password `md5` |
| CVE-2026-145679 | 1.25.0–1.26.1 | `auth_type=hba` plus a non-replication `ldap` HBA rule |
| CVE-2026-145680 | &lt; 1.26.2 | SCRAM plus empty `auth_file` password or `auth_user`; optional empty-password SCRAM login |
| CVE-2026-145681 | 1.21.0–1.26.1 | `max_prepared_statements &gt; 0` (default **200**) |
| CVE-2026-145682 | &lt; 1.26.2 | `auth_user` plus `plain`/`trust`/`cert`/`peer` |
| CVE-2026-145683 | &lt; 1.26.2 | `transaction` or `statement` pooling (global, per-DB, per-user) |
| CVE-2026-145684 | &lt; 1.26.2 | Version advisory (`KILL` / reload UAF) |
| CVE-2026-145685 | &lt; 1.26.2 | Version advisory (incomplete CVE-2026-6665 SCRAM nonce fix) |
| CVE-2026-145686 | &lt; 1.26.2 | `plain` / HBA `password`/`ldap`/`pam`, and/or `max_packet_size` above 2147483647 |
| CVE-2026-145687 | 1.23.0–1.26.1 | `log_connections=1` (default **on**) |

Upstream defaults used when a key is unset (from `src/main.c` at 1.26.2): `auth_type=md5`, `pool_mode=session`, `max_prepared_statements=200`, `log_connections=1`, `max_packet_size=2147483647`.

`SHOW VERSION` is parsed with `^PgBouncer (\d+)\.(\d+)\.(\d+)`. Distro packages may backport fixes without changing that string.

## Build

Requires Go 1.25+ (for `pgx` `require_auth`).

```bash
make build
make test
```

## Commands

### lint

```bash
pgbouncer-probe lint \
  --config lab/config/pgbouncer.ini \
  --auth-file lab/config/userlist.txt \
  --hba-file lab/config/pg_hba.conf \
  --version 1.26.1 \
  --format table
```

`--format` is `table`, `json`, or `sarif`. Exit code is non-zero when findings match `--fail-on` (default `vulnerable,exposed`).

### check

Read-only inspection is the default (`--mode=inspect`): `SHOW VERSION`, `SHOW CONFIG`, `SHOW DATABASES` over a single `pgx` connection using the simple query protocol.

```bash
pgbouncer-probe check \
  --dsn 'postgres://admin:admin-staging@127.0.0.1:6432/pgbouncer?sslmode=disable' \
  --config lab/config/pgbouncer.ini
```

Live auth probes require every guard below:

- `--mode=probe`
- `--i-understand-staging-only`
- at least one of `--expired-user` / `--passwordless-user` (explicit staging fixtures only; no role enumeration)
- target host is `localhost`, loopback, RFC1918, or another private address, unless `--allow-remote` is set
- hostnames containing `prod`, `prd`, `live`, or `primary` are refused unless `--allow-remote` is set

```bash
pgbouncer-probe check \
  --dsn 'postgres://admin:admin-staging@127.0.0.1:6432/pgbouncer?sslmode=disable' \
  --config lab/config/pgbouncer.ini \
  --mode probe \
  --i-understand-staging-only \
  --expired-user expireduser \
  --passwordless-user nopwuser
```

The empty-password SCRAM probe disables `~/.pgpass` (`passfile=/dev/null`), clears the password after parse, and sets `require_auth=scram-sha-256`.

### compare

Prints a side-by-side **10 CVEs, one table** matrix (for example 1.26.1 vs 1.26.2):

```bash
pgbouncer-probe compare \
  --left-dsn 'postgres://admin:admin-staging@127.0.0.1:6432/pgbouncer?sslmode=disable' \
  --right-dsn 'postgres://admin:admin-staging@127.0.0.1:6433/pgbouncer?sslmode=disable' \
  --config lab/config/pgbouncer.ini \
  --mode probe \
  --i-understand-staging-only \
  --expired-user expireduser \
  --passwordless-user nopwuser
```

## Lab

`lab/` builds PgBouncer 1.26.1 and 1.26.2 from the official tarballs (SHA-256 verified) and runs them in front of `postgres:17`.

| Service | Host port |
| --- | --- |
| `pgbouncer-1261` | 6432 |
| `pgbouncer-1262` | 6433 |

Staging fixtures: `auth_user` with a `SECURITY DEFINER` lookup, `expireduser` (`VALID UNTIL '1999-01-01'`), `nopwuser` (login, no password), `appuser`, and `admin`.

```bash
make demo      # build CLI, start lab, wait, run compare
make lab-down
```

Example `compare --mode=probe` matrix from the lab (1.26.1 vs 1.26.2):

```
10 CVEs, one table
left  postgres://admin@127.0.0.1:6432/pgbouncer?sslmode=disable  (PgBouncer 1.26.1)
right postgres://admin@127.0.0.1:6433/pgbouncer?sslmode=disable  (PgBouncer 1.26.2)

CVE                 PgBouncer 1.26.1    PgBouncer 1.26.2    TITLE
─────────────────────────────────────────────────────────────────────────
CVE-2026-145678     VULNERABLE          PASS                auth_query NULL password accepted as "md5"
CVE-2026-145679     EXPOSED             SAFE                HBA ldap rule mix-up on replication connections
CVE-2026-145680     VULNERABLE          PASS                SCRAM accepts empty stored passwords
CVE-2026-145681     EXPOSED             SAFE                Parse OOM double-free with prepared statements
CVE-2026-145682     EXPOSED             SAFE                auth_query login resumes before unlinking auth_user connection
CVE-2026-145683     EXPOSED             SAFE                transaction/statement pooling can leak mid-packet to another pool
CVE-2026-145684     ADVISORY            SAFE                KILL / removed database reload use-after-free
CVE-2026-145685     ADVISORY            SAFE                Incomplete CVE-2026-6665 SCRAM nonce stack overflow
CVE-2026-145686     EXPOSED             SAFE                Over-long clear-text password DoS / crash
CVE-2026-145687     EXPOSED             SAFE                log_connections + over-long startup username use-after-free
```

Lab admin DSN: `postgres://admin:admin-staging@127.0.0.1:6432/pgbouncer?sslmode=disable`

## Layout

```
cmd/pgbouncer-probe   CLI entrypoint
internal/config       INI / %include / userlist / HBA parsers
internal/rules        ten CVE evaluators
internal/probe        admin console, guardrails, safe auth probes
internal/report       table / JSON / SARIF
lab/                  Compose test lab
```
