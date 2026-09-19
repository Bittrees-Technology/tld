CREATE TABLE IF NOT EXISTS tld_state (singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),revision integer NOT NULL DEFAULT 0,document jsonb NOT NULL);
CREATE TABLE IF NOT EXISTS tld_challenges (hash text PRIMARY KEY,address text NOT NULL,message text NOT NULL,expires_at timestamptz NOT NULL);
CREATE TABLE IF NOT EXISTS tld_sessions (hash text PRIMARY KEY,principal text NOT NULL,expires_at timestamptz NOT NULL);
CREATE TABLE IF NOT EXISTS tld_audit (id uuid PRIMARY KEY,actor text NOT NULL,action jsonb NOT NULL,revision integer NOT NULL UNIQUE,created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS tld_limits (key text PRIMARY KEY,count integer NOT NULL,expires_at timestamptz NOT NULL);
