-- 005: findings from a package-lock.json, checked against OSV.
-- On its own, because Postgres cannot use a new enum value in the transaction that adds it.

ALTER TYPE scan_source ADD VALUE 'osv';
