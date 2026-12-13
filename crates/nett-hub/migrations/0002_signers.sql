-- Several signing computers (ADR 0036, design/hub.md section 4).

-- One token per signing computer, stored as its hash: the one issued when the site linked belongs
-- to no signer until a push it makes is signed by one; a signer's goes when an update removes that
-- signer. At most one per signer and the one issued at link time, so the table stays small
CREATE TABLE tokens (
    id TEXT PRIMARY KEY NOT NULL,
    hash BLOB NOT NULL,
    signer_id TEXT
);
INSERT INTO tokens (id, hash)
    SELECT owner_token_id, owner_token_hash FROM hub
    WHERE owner_token_id IS NOT NULL AND owner_token_hash IS NOT NULL;
ALTER TABLE hub DROP COLUMN owner_token_id;
ALTER TABLE hub DROP COLUMN owner_token_hash;

-- The signer the current link code is for; empty for the code that links the site
ALTER TABLE hub ADD COLUMN link_signer TEXT;

-- The site state as a signing computer pushed it, the signature over it and the revision it made
-- (all empty for a site pushed before signatures), and whether the Hub was restored from a backup
-- and has taken no push since
ALTER TABLE site ADD COLUMN pushed TEXT;
ALTER TABLE site ADD COLUMN signature TEXT;
ALTER TABLE site ADD COLUMN revision INTEGER;
ALTER TABLE site ADD COLUMN restored INTEGER NOT NULL DEFAULT 0;
