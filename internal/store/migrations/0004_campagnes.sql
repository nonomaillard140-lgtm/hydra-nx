CREATE TABLE IF NOT EXISTS campagnes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    adresse TEXT NOT NULL,
    expediteur TEXT NOT NULL,
    sujet TEXT NOT NULL,
    corps TEXT NOT NULL,
    repetitions INTEGER NOT NULL,
    total INTEGER NOT NULL,
    envoyes INTEGER NOT NULL DEFAULT 0,
    echecs INTEGER NOT NULL DEFAULT 0,
    statut TEXT NOT NULL DEFAULT 'en_cours',
    cree_le DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS campagnes_user_idx ON campagnes(user_id, cree_le);
ALTER TABLE sends ADD COLUMN campagne_id INTEGER REFERENCES campagnes(id);
