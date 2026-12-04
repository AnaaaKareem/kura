-- Prevent direct login as kura_app so Django must authenticate with short-lived Vault kura_dyn_* roles.
ALTER ROLE kura_app WITH NOLOGIN;

-- 2. Create vault_admin if it does not exist yet.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vault_admin') THEN
        CREATE ROLE vault_admin WITH LOGIN CREATEROLE NOINHERIT;
    END IF;
END $$;

-- vault_admin may grant kura_app to the users it creates, but may not use kura_app's permissions itself.
GRANT kura_app TO vault_admin WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;

-- vault_admin must be able to connect to the kura database to run its commands.
GRANT CONNECT ON DATABASE kura TO vault_admin;

-- Re-read pg_hba.conf, so the login rules for vault_admin and the kura_dyn_ users apply straight away on a database that was already running.
SELECT pg_reload_conf();
