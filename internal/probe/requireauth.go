package probe

import "github.com/jackc/pgx/v5"

func setRequireAuth(cfg *pgx.ConnConfig) {
	cfg.RequireAuth = "scram-sha-256"
}
