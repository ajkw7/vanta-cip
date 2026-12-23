-- Prepares the role that cip-api and cip-worker connect as. Superusers ignore
-- row-level security, so the application must not be one. Run this as a superuser
-- in the application's database, then give the role a password:
--
--     ALTER ROLE cip_app PASSWORD '...';
--
-- It can be run again at any time. Docker Compose runs it on every start, which
-- also covers databases whose tables an older version created as a superuser.
-- The role must own the tables, because the application runs the migrations.
DO $$
DECLARE
    obj TEXT;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cip_app') THEN
        CREATE ROLE cip_app;
    END IF;
    ALTER ROLE cip_app LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
    GRANT USAGE, CREATE ON SCHEMA public TO cip_app;

    FOR obj IN
        SELECT format('TABLE %s', c.oid::regclass)
        FROM pg_class c
        WHERE c.relnamespace = 'public'::regnamespace
          AND c.relkind IN ('r', 'p')
          AND c.relowner <> 'cip_app'::regrole
          AND NOT EXISTS (
              SELECT 1 FROM pg_depend d
              WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e'
          )
        UNION ALL
        SELECT format('ROUTINE %s', p.oid::regprocedure)
        FROM pg_proc p
        WHERE p.pronamespace = 'public'::regnamespace
          AND p.proowner <> 'cip_app'::regrole
          AND NOT EXISTS (
              SELECT 1 FROM pg_depend d
              WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e'
          )
    LOOP
        EXECUTE format('ALTER %s OWNER TO cip_app', obj);
    END LOOP;
END $$;
