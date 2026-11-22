-- Local fixture prerequisites copied from Roles and TLD schemas. No deployment migration.
CREATE TABLE IF NOT EXISTS roles_authority_head(singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),revision integer NOT NULL DEFAULT 0,digest text);
CREATE TABLE IF NOT EXISTS roles_authority_policies(digest text PRIMARY KEY,revision integer NOT NULL UNIQUE,document jsonb NOT NULL,signature text NOT NULL,approved_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS roles_audit(id uuid PRIMARY KEY,actor text NOT NULL,action text NOT NULL,created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS tld_proposals (id uuid PRIMARY KEY,actor text NOT NULL,payload jsonb NOT NULL,message text NOT NULL,digest text NOT NULL,safe_tx_hash text NOT NULL,transaction_data jsonb NOT NULL,status text NOT NULL DEFAULT 'prepared',proof jsonb,created_at timestamptz NOT NULL DEFAULT now());
