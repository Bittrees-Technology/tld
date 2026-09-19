CREATE TABLE IF NOT EXISTS tld_state (singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),revision integer NOT NULL DEFAULT 0,document jsonb NOT NULL);
CREATE TABLE IF NOT EXISTS tld_challenges (hash text PRIMARY KEY,address text NOT NULL,message text NOT NULL,expires_at timestamptz NOT NULL);
CREATE TABLE IF NOT EXISTS tld_sessions (hash text PRIMARY KEY,principal text NOT NULL,expires_at timestamptz NOT NULL);
CREATE TABLE IF NOT EXISTS tld_audit (id uuid PRIMARY KEY,actor text NOT NULL,action jsonb NOT NULL,revision integer NOT NULL UNIQUE,created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS tld_limits (key text PRIMARY KEY,count integer NOT NULL,expires_at timestamptz NOT NULL);
CREATE TABLE IF NOT EXISTS tld_proposals (id uuid PRIMARY KEY,actor text NOT NULL,payload jsonb NOT NULL,message text NOT NULL,digest text NOT NULL,safe_tx_hash text NOT NULL,transaction_data jsonb NOT NULL,status text NOT NULL DEFAULT 'prepared',proof jsonb,created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS tld_safe_activity (id uuid PRIMARY KEY DEFAULT gen_random_uuid(),actor text NOT NULL,action text NOT NULL,safe text NOT NULL,reference text,created_at timestamptz NOT NULL DEFAULT now());
ALTER TABLE tld_proposals ADD COLUMN IF NOT EXISTS checked_at timestamptz;
