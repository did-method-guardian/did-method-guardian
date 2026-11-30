-- Item 3 (how-to review follow-up): held-ward recovery. A registrar-
-- generated key, in escrow for a pending recovery proposal
-- (profile.ts's own recoverHeldWard) until it finalizes (becomes the
-- ward's new held key) or is withdrawn/expires (deleted outright, same
-- as a rotation that never completes leaves nothing behind). Keyed by
-- pending_id, not ward_did: "at most one open per ward" is enforced in
-- application code (recoverHeldWard looks up the existing row for a
-- ward and cancels it first), not by a uniqueness constraint here.
CREATE TABLE pending_recovery_keys (
  pending_id TEXT PRIMARY KEY,
  ward_did TEXT NOT NULL,
  public_key TEXT NOT NULL,
  private_key_enc TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX idx_pending_recovery_keys_ward ON pending_recovery_keys(ward_did);
