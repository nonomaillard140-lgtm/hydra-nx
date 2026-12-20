ALTER TABLE hits ADD COLUMN rechecked_at TEXT;
CREATE INDEX IF NOT EXISTS idx_hits_recheck ON hits(status, rechecked_at);
