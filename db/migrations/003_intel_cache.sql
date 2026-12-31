-- 003: answers from outside threat intelligence sources, kept so pages load
-- quickly and still work when a source is down. Safe to empty at any time.

CREATE TABLE intel_cache (
  source     text NOT NULL,
  key        text NOT NULL,
  payload    jsonb NOT NULL,
  fetched_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (source, key)
);

CREATE INDEX intel_cache_fetched_at_idx ON intel_cache (fetched_at);
