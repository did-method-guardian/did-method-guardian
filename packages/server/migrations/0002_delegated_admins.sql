-- Delegated admin access: lets the root identity grant another named
-- account the same /admin console capabilities (list accounts, create
-- accounts, manage OAuth apps) without sharing or switching to root's own
-- login. Granting and revoking stays root-only; this table only widens who
-- can use the console, never who can decide that.
CREATE TABLE admins (
  did TEXT PRIMARY KEY REFERENCES names(did),
  granted_by TEXT NOT NULL,
  created_at TEXT NOT NULL
);
