package probe

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/MohamedBenTaher/pgbouncer-probe/internal/config"
	"github.com/MohamedBenTaher/pgbouncer-probe/internal/version"
	"github.com/jackc/pgx/v5"
)

// Snapshot is the read-only admin console view of a running PgBouncer.
type Snapshot struct {
	VersionRaw string
	Version    version.Version
	Config     map[string]string
	Defaults   map[string]string
	Databases  []DatabaseRow
	Caveat     string
}

// DatabaseRow is one SHOW DATABASES record. PoolMode is nil when the database
// inherits the global pool_mode.
type DatabaseRow struct {
	Name     string
	PoolMode *string
}

// Inspect connects to the pgbouncer admin database and runs SHOW VERSION,
// SHOW CONFIG, and SHOW DATABASES using the simple query protocol.
func Inspect(ctx context.Context, dsn string) (*Snapshot, error) {
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse DSN: %w", err)
	}
	cfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	cfg.RuntimeParams = map[string]string{}

	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect admin console: %w", err)
	}
	defer conn.Close(ctx)

	snap := &Snapshot{
		Config:   map[string]string{},
		Defaults: map[string]string{},
		Caveat:   version.DistroBackportCaveat,
	}

	ver, err := querySingleText(ctx, conn, "SHOW VERSION")
	if err != nil {
		return nil, fmt.Errorf("SHOW VERSION: %w", err)
	}
	snap.VersionRaw = ver
	parsed, err := version.ParseShowVersion(ver)
	if err != nil {
		return nil, err
	}
	snap.Version = parsed

	if err := readShowConfig(ctx, conn, snap); err != nil {
		return nil, err
	}
	if err := readShowDatabases(ctx, conn, snap); err != nil {
		return nil, err
	}
	return snap, nil
}

func querySingleText(ctx context.Context, conn *pgx.Conn, sql string) (string, error) {
	rows, err := conn.Query(ctx, sql)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return "", err
		}
		return "", fmt.Errorf("%s returned no rows", sql)
	}
	vals, err := rows.Values()
	if err != nil {
		return "", err
	}
	if len(vals) == 0 || vals[0] == nil {
		return "", fmt.Errorf("%s returned an empty value", sql)
	}
	return stringify(vals[0]), rows.Err()
}

func readShowConfig(ctx context.Context, conn *pgx.Conn, snap *Snapshot) error {
	rows, err := conn.Query(ctx, "SHOW CONFIG")
	if err != nil {
		return fmt.Errorf("SHOW CONFIG: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		vals, err := rows.Values()
		if err != nil {
			return err
		}
		if len(vals) < 2 {
			return fmt.Errorf("SHOW CONFIG: expected 4 columns, got %d", len(vals))
		}
		key := strings.ToLower(stringify(vals[0]))
		snap.Config[key] = stringify(vals[1])
		if len(vals) >= 3 {
			snap.Defaults[key] = stringify(vals[2])
		}
	}
	return rows.Err()
}

func readShowDatabases(ctx context.Context, conn *pgx.Conn, snap *Snapshot) error {
	rows, err := conn.Query(ctx, "SHOW DATABASES")
	if err != nil {
		return fmt.Errorf("SHOW DATABASES: %w", err)
	}
	defer rows.Close()
	fds := rows.FieldDescriptions()
	nameIdx, poolIdx := 0, -1
	for i, fd := range fds {
		switch strings.ToLower(string(fd.Name)) {
		case "name":
			nameIdx = i
		case "pool_mode":
			poolIdx = i
		}
	}
	if poolIdx < 0 && len(fds) >= 17 {
		poolIdx = 9 // documented SHOW DATABASES layout
	}
	for rows.Next() {
		vals, err := rows.Values()
		if err != nil {
			return err
		}
		if len(vals) < 17 && poolIdx < 0 {
			return fmt.Errorf("SHOW DATABASES: expected 17 columns, got %d", len(vals))
		}
		row := DatabaseRow{Name: stringify(vals[nameIdx])}
		if poolIdx >= 0 && poolIdx < len(vals) && vals[poolIdx] != nil {
			s := stringify(vals[poolIdx])
			if s != "" {
				row.PoolMode = &s
			}
		}
		snap.Databases = append(snap.Databases, row)
	}
	return rows.Err()
}

func stringify(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case []byte:
		return string(t)
	default:
		return fmt.Sprint(t)
	}
}

// ConfigFileFromSnapshot builds a config.File from live SHOW output.
func ConfigFileFromSnapshot(snap *Snapshot) *config.File {
	f := config.NewFile()
	f.Path = "(runtime)"
	dbModes := map[string]*string{}
	for _, db := range snap.Databases {
		if strings.EqualFold(db.Name, "pgbouncer") {
			continue
		}
		dbModes[db.Name] = db.PoolMode
	}
	return config.ApplyRuntime(f, snap.Config, dbModes)
}

// DefaultTimeout is used when the caller does not supply a context deadline.
const DefaultTimeout = 15 * time.Second
