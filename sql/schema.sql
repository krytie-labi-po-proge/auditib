CREATE TABLE IF NOT EXISTS auth_users (
    id SERIAL PRIMARY KEY,
    login VARCHAR(80) NOT NULL UNIQUE,
    password_hash VARCHAR(128) NOT NULL
);

CREATE TABLE IF NOT EXISTS controls (
    slot_id SMALLINT PRIMARY KEY CHECK (slot_id >= 0 AND slot_id < 96),
    domain_id SMALLINT NOT NULL CHECK (domain_id BETWEEN 1 AND 8),
    control_number SMALLINT NOT NULL CHECK (control_number >= 1),
    weight SMALLINT NOT NULL CHECK (weight BETWEEN 1 AND 3),
    is_measurable SMALLINT NOT NULL DEFAULT 0 CHECK (is_measurable IN (0, 1)),
    is_custom SMALLINT NOT NULL DEFAULT 0 CHECK (is_custom IN (0, 1)),
    higher_is_better SMALLINT NOT NULL DEFAULT 1 CHECK (higher_is_better IN (0, 1)),
    partial_threshold INTEGER NOT NULL DEFAULT 0,
    yes_threshold INTEGER NOT NULL DEFAULT 0,
    added_version SMALLINT NOT NULL DEFAULT 1,
    archived_version SMALLINT NOT NULL DEFAULT 0,
    name VARCHAR(320) NOT NULL,
    how_to_check VARCHAR(800) NOT NULL,
    source VARCHAR(240) NOT NULL,
    recommendation VARCHAR(800) NOT NULL,
    measure_prompt VARCHAR(160) NOT NULL DEFAULT '',
    UNIQUE (domain_id, control_number)
);

CREATE TABLE IF NOT EXISTS companies (
    inn CHAR(10) PRIMARY KEY,
    name VARCHAR(180) NOT NULL
);

CREATE TABLE IF NOT EXISTS audits (
    id SERIAL PRIMARY KEY,
    catalog_version SMALLINT NOT NULL CHECK (catalog_version >= 1),
    status SMALLINT NOT NULL CHECK (status IN (0, 1)),
    is_archived SMALLINT NOT NULL DEFAULT 0 CHECK (is_archived IN (0, 1)),
    company_inn CHAR(10) NOT NULL REFERENCES companies(inn) ON UPDATE CASCADE,
    start_date CHAR(10) NOT NULL,
    end_date VARCHAR(10) NOT NULL DEFAULT '',
    auditor VARCHAR(120) NOT NULL,
    comment VARCHAR(240) NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS audit_answers (
    id SERIAL PRIMARY KEY,
    audit_id INTEGER NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
    control_slot_id SMALLINT NOT NULL REFERENCES controls(slot_id),
    answer_value SMALLINT NOT NULL CHECK (answer_value BETWEEN 1 AND 5),
    UNIQUE (audit_id, control_slot_id)
);

CREATE TABLE IF NOT EXISTS selections (
    name VARCHAR(256) PRIMARY KEY,
    kind VARCHAR(16) NOT NULL CHECK (kind IN ('selection', 'archive')),
    condition_text TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS selection_items (
    id SERIAL PRIMARY KEY,
    selection_name VARCHAR(256) NOT NULL REFERENCES selections(name) ON DELETE CASCADE,
    audit_id INTEGER NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
    UNIQUE (selection_name, audit_id)
);

CREATE TABLE IF NOT EXISTS server_scans (
    id SERIAL PRIMARY KEY,
    audit_id INTEGER NOT NULL REFERENCES audits(id) ON DELETE CASCADE,
    scanned_at VARCHAR(32) NOT NULL,
    target_host VARCHAR(128) NOT NULL,
    connection_mode VARCHAR(64) NOT NULL,
    os_info VARCHAR(240) NOT NULL DEFAULT '',
    summary_text TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS server_scan_ports (
    id SERIAL PRIMARY KEY,
    scan_id INTEGER NOT NULL REFERENCES server_scans(id) ON DELETE CASCADE,
    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    UNIQUE (scan_id, port)
);

DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = 'public' AND table_name = 'auth_users' AND column_name = 'salt_hex'
    ) THEN
        DROP TABLE auth_users;
        CREATE TABLE auth_users (
            id SERIAL PRIMARY KEY,
            login VARCHAR(80) NOT NULL UNIQUE,
            password_hash VARCHAR(128) NOT NULL
        );
    END IF;
END $$;
