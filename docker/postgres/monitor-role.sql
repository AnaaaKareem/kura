-- Create the read-only alloy monitoring login if it does not already exist; pg_hba.conf restricts it to CN=alloy mTLS.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'alloy') THEN
        CREATE ROLE alloy WITH LOGIN NOINHERIT;
    END IF;
END $$;

-- pg_monitor = read PostgreSQL's statistics views; nothing else.
GRANT pg_monitor TO alloy WITH INHERIT TRUE;
GRANT CONNECT ON DATABASE kura TO alloy;

-- Re-read pg_hba.conf so the certificate login rule applies straight away.
SELECT pg_reload_conf();
