CREATE TABLE events (
  run TEXT NOT NULL,
  seq INTEGER NOT NULL,
  received_at TEXT NOT NULL,   -- UTC, 'AAAA-MM-DDTHH:MM:SSZ', hora del Worker
  product TEXT NOT NULL,
  version TEXT NOT NULL,
  t_ms INTEGER NOT NULL,
  kind TEXT NOT NULL,
  name TEXT NOT NULL,
  data TEXT NOT NULL,          -- JSON de `data` ya validado, depurado y truncado
  PRIMARY KEY (run, seq)
);
CREATE INDEX events_received_at ON events (received_at);
CREATE TABLE daily (
  day TEXT PRIMARY KEY,        -- UTC, 'AAAA-MM-DD'
  count INTEGER NOT NULL
);
