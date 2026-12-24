-- Staging fixtures for pgbouncer-probe. Not for production use.

CREATE ROLE auth_user LOGIN PASSWORD 'auth-user-staging';
CREATE ROLE admin LOGIN PASSWORD 'admin-staging';
CREATE ROLE appuser LOGIN PASSWORD 'app-staging';
CREATE ROLE expireduser LOGIN PASSWORD 'expired-staging' VALID UNTIL '1999-01-01';
CREATE ROLE nopwuser LOGIN;
CREATE ROLE querynopw LOGIN;

GRANT CONNECT ON DATABASE postgres TO auth_user, admin, appuser, expireduser, nopwuser, querynopw;

CREATE SCHEMA pgbouncer AUTHORIZATION postgres;
REVOKE ALL ON SCHEMA pgbouncer FROM PUBLIC;
GRANT USAGE ON SCHEMA pgbouncer TO auth_user;

CREATE OR REPLACE FUNCTION pgbouncer.user_lookup(i_username text, OUT uname text, OUT phash text)
RETURNS record
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
BEGIN
  SELECT r.rolname,
         CASE
           WHEN r.rolvaliduntil IS NOT NULL AND r.rolvaliduntil < now() THEN NULL
           ELSE r.rolpassword
         END
    INTO uname, phash
    FROM pg_authid r
   WHERE r.rolname = i_username
     AND r.rolcanlogin;
END;
$$;

REVOKE ALL ON FUNCTION pgbouncer.user_lookup(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION pgbouncer.user_lookup(text) TO auth_user;
