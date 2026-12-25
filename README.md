# pgbouncer-probe

[![CI](https://github.com/MohamedBenTaher/pgbouncer-probe/actions/workflows/ci.yml/badge.svg)](https://github.com/MohamedBenTaher/pgbouncer-probe/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/MohamedBenTaher/pgbouncer-probe)](https://github.com/MohamedBenTaher/pgbouncer-probe/releases)
[![Go](https://img.shields.io/github/go-mod/go-version/MohamedBenTaher/pgbouncer-probe)](https://github.com/MohamedBenTaher/pgbouncer-probe/blob/main/go.mod)
[![License](https://img.shields.io/github/license/MohamedBenTaher/pgbouncer-probe)](https://github.com/MohamedBenTaher/pgbouncer-probe)

> **Defensive scope.** Static lint of `pgbouncer.ini` / `auth_file` / `auth_hba_file`, plus **staging-only** self-checks for the ten CVEs fixed in [PgBouncer 1.26.2](https://www.pgbouncer.org/changelog.html). This tool does **not** crash, overflow, inject packets, or enumerate roles.

![pgbouncer-probe compare: 10 CVEs, one table — PgBouncer 1.26.1 vs 1.26.2](docs/assets/compare-demo.svg)

## Quickstart

Requires Docker Compose and Go 1.25+.

```bash
make demo      # build CLI, start 1.26.1 + 1.26.2 lab, run compare --mode=probe
make lab-down
```

`make demo` prints the **10 CVEs, one table** matrix: live `VULNERABLE`/`PASS` on the two auth CVEs, plus config exposure on the rest.

## Install

### GitHub Releases

Download a binary for your OS/arch from [Releases](https://github.com/MohamedBenTaher/pgbouncer-probe/releases), then verify `checksums.txt` (SHA-256).

```bash
tar -xzf pgbouncer-probe_*_linux_amd64.tar.gz
./pgbouncer-probe --version
```

Windows archives are `.zip`. Builds are published for `linux`, `darwin`, and `windows` on `amd64` and `arm64`.

### go install

```bash
go install github.com/MohamedBenTaher/pgbouncer-probe/cmd/pgbouncer-probe@latest
```

### From source

```bash
git clone https://github.com/MohamedBenTaher/pgbouncer-probe.git
cd pgbouncer-probe
make build     # writes bin/pgbouncer-probe with version, commit, and date
make test
```

## Commands

| Command | Purpose |
| --- | --- |
| `lint` | Static CVE posture from config files |
| `check` | Live inspect (`SHOW VERSION` / `CONFIG` / `DATABASES`); optional staging auth probes |
| `compare` | Side-by-side **10 CVEs, one table** for two admin DSNs |
| `version` | Print `version`, `commit`, and `date` (`--version` also works) |

`--format` is `table`, `json`, or `sarif`. `lint` / `check` exit non-zero when findings match `--fail-on` (default `vulnerable,exposed`).

### lint

```bash
pgbouncer-probe lint \
  --config lab/config/pgbouncer.ini \
  --auth-file lab/config/userlist.txt \
  --hba-file lab/config/pg_hba.conf \
  --version 1.26.1 \
  --format table
```

### check

Default `--mode=inspect` is read-only.

```bash
pgbouncer-probe check \
  --dsn 'postgres://admin:admin-staging@127.0.0.1:6432/pgbouncer?sslmode=disable' \
  --config lab/config/pgbouncer.ini
```

Live auth probes require **all** of:

- `--mode=probe`
- `--i-understand-staging-only`
- at least one of `--expired-user` / `--passwordless-user` (explicit staging fixtures only)
- target host is loopback, RFC1918, or another private address, unless `--allow-remote` is set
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

## Lab

`lab/` builds PgBouncer 1.26.1 and 1.26.2 from the official tarballs (SHA-256 verified) and runs them in front of `postgres:17`.

| Service | Host port |
| --- | --- |
| `pgbouncer-1261` | 6432 |
| `pgbouncer-1262` | 6433 |

Staging fixtures: `auth_user` with a `SECURITY DEFINER` lookup, `expireduser` (`VALID UNTIL '1999-01-01'`), `nopwuser` (login, no password), `appuser`, and `admin`.

Lab admin DSN: `postgres://admin:admin-staging@127.0.0.1:6432/pgbouncer?sslmode=disable`

## Layout

```
cmd/pgbouncer-probe   CLI entrypoint
internal/config       INI / %include / userlist / HBA parsers
internal/rules        ten CVE evaluators
internal/probe        admin console, guardrails, safe auth probes
internal/report       table / JSON / SARIF
internal/buildinfo    version / commit / date (ldflags)
lab/                  Compose test lab
```
