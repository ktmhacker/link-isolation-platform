-- The role the application connects as — and, from M3, the reason SR-AUD-03 is
-- a control rather than a comment.
--
-- Until now the API connected as the database *owner*. Every grant in
-- 001_audit_append_only.sql applies to `ilip_app`, so an API connecting as the
-- owner had the append-only restriction applied to a role it was not using: the
-- tests passed, the migration was correct, and the running system was
-- unprotected. The role has to be able to log in, and the application has to be
-- pointed at it, or none of the rest of this directory does anything.
--
-- Applied by `make migrate`, as the schema owner, along with every other file
-- here. It was briefly a shell script mounted into the image's
-- /docker-entrypoint-initdb.d, which is the idiomatic arrangement and does not
-- survive this repository: a bind mount carries the *host's* file modes, git
-- tracks only the executable bit, and a checkout whose umask produced 0770 on
-- the directory is one the container's unprivileged postgres user cannot read.
-- The container then reports `Permission denied` on the directory and never
-- becomes healthy. An explicit step that reads the file from the host, where it
-- is readable by definition, has no such dependency.
--
-- The password arrives as a psql variable, never interpolated into SQL text and
-- never placed in an argv that `ps` can read. With ON_ERROR_STOP set, an unset
-- variable stops the run rather than silently creating a role nobody can use.

BEGIN;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ilip_app') THEN
        CREATE ROLE ilip_app LOGIN;
    END IF;
END;
$$;

-- Set on every run, not only at creation: rotating the generated password must
-- take effect, and a role created earlier as NOLOGIN must gain LOGIN.
ALTER ROLE ilip_app WITH LOGIN PASSWORD :'app_password';

-- Explicitly, rather than relying on what PUBLIC happens to hold. Postgres 15
-- already narrowed the default grants on `public`, and a deployment should not
-- depend on which side of that change its server is.
GRANT CONNECT ON DATABASE :"db_name" TO ilip_app;
GRANT USAGE ON SCHEMA public TO ilip_app;

-- No CREATE. A role that can create a table can drop the trigger that makes the
-- audit log append-only, and then every guarantee built on it is a preference.
REVOKE CREATE ON SCHEMA public FROM ilip_app;

COMMIT;
