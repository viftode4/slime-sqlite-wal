import sqlite3, os, shutil, sys
out = sys.argv[1]; os.makedirs(out, exist_ok=True)
def make(name, ps, big, idx, text):
    for f in ("s.db","s.db-wal","s.db-shm"):
        if os.path.exists(f): os.unlink(f)
    c = sqlite3.connect("s.db", isolation_level=None)
    c.execute(f"PRAGMA page_size={ps}")
    c.execute("PRAGMA journal_mode=WAL"); c.execute("PRAGMA wal_autocheckpoint=0")
    c.execute("CREATE TABLE t(a INTEGER PRIMARY KEY, b TEXT, c BLOB)")
    if idx: c.execute("CREATE INDEX ti ON t(b)")
    c.execute("BEGIN")
    for i in range(60 if big else 8):
        c.execute("INSERT INTO t(b,c) VALUES(?,?)", ("x%d"%i * text, os.urandom(40*(i%7))))
    c.execute("COMMIT")
    c.execute("UPDATE t SET b='u' WHERE a%3=0")
    c.execute("DELETE FROM t WHERE a%5=0")
    shutil.copy("s.db-wal", f"{out}/{name}")
    c.close()
make("w4k", 4096, True, True, 1)
make("w1k", 1024, True, True, 30)
make("w512", 512, True, False, 5)
make("w4kbig", 4096, True, True, 600)
