// libFuzzer harness: input = SQLite WAL file. Custom mutator mutates then re-seals header salts/checksums
// so recovery gets past the checksum gate and the pages/btree code behind it sees mutated frames.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include "sqlite3.h"

size_t LLVMFuzzerMutate(uint8_t *Data, size_t Size, size_t MaxSize);
static char dbp[64], walp[80], shmp[80];

static uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }
static void wr32(uint8_t *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }
static void cksum(int big, const uint8_t *d, size_t n, uint32_t *s) {
	uint32_t s1 = s[0], s2 = s[1];
	for (size_t i = 0; i + 8 <= n; i += 8) {
		uint32_t a, b;
		if (big) { a = rd32 (d + i); b = rd32 (d + i + 4); }
		else { a = d[i] | d[i+1] << 8 | d[i+2] << 16 | (uint32_t)d[i+3] << 24; b = d[i+4] | d[i+5] << 8 | d[i+6] << 16 | (uint32_t)d[i+7] << 24; }
		s1 += a + s2; s2 += b + s1;
	}
	s[0] = s1; s[1] = s2;
}
// re-seal: valid magic/version/pagesize, frame salts = header salts, cumulative checksums
static void reseal(uint8_t *w, size_t n) {
	if (n < 32) return;
	uint32_t magic = rd32 (w);
	if (magic != 0x377f0682 && magic != 0x377f0683) { magic = 0x377f0682 + (w[3] & 1); wr32 (w, magic); }
	wr32 (w + 4, 3007000);
	uint32_t ps = rd32 (w + 8);
	if (ps < 512 || ps > 65536 || (ps & (ps - 1))) { ps = 4096; wr32 (w + 8, ps); }
	int big = magic & 1;
	uint32_t s[2] = {0, 0};
	cksum (big, w, 24, s);
	wr32 (w + 24, s[0]); wr32 (w + 28, s[1]);
	size_t fs = 24 + ps;
	for (size_t off = 32; off + fs <= n; off += fs) {
		memcpy (w + off + 8, w + 16, 8);
		cksum (big, w + off, 8, s);
		cksum (big, w + off + 24, ps, s);
		wr32 (w + off + 16, s[0]); wr32 (w + off + 20, s[1]);
	}
}
size_t LLVMFuzzerCustomMutator(uint8_t *Data, size_t Size, size_t MaxSize, unsigned int Seed) {
	size_t n = LLVMFuzzerMutate (Data, Size, MaxSize);
	reseal (Data, n);
	return n;
}
int LLVMFuzzerInitialize(int *argc, char ***argv) {
	snprintf (dbp, sizeof dbp, "/dev/shm/wf.%d.db", (int)getpid ());
	snprintf (walp, sizeof walp, "%s-wal", dbp);
	snprintf (shmp, sizeof shmp, "%s-shm", dbp);
	sqlite3_config (SQLITE_CONFIG_LOOKASIDE, 0, 0);
	return 0;
}
static int cb(void *a, int n, char **v, char **c) { return 0; }
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 32 + 512 || size > (1 << 20)) return 0;
	FILE *f = fopen (walp, "wb"); if (!f) return 0; fwrite (data, 1, size, f); fclose (f);
	f = fopen (dbp, "wb"); if (f) fclose (f);
	unlink (shmp);
	sqlite3 *db = 0;
	if (sqlite3_open_v2 (dbp, &db, SQLITE_OPEN_READWRITE, 0) == SQLITE_OK) {
		sqlite3_busy_timeout (db, 0);
		sqlite3_exec (db, "SELECT count(*) FROM sqlite_master;", cb, 0, 0);
		sqlite3_exec (db, "PRAGMA integrity_check;", cb, 0, 0);
		sqlite3_exec (db, "SELECT name FROM sqlite_master;", cb, 0, 0);
		sqlite3_exec (db, "PRAGMA wal_checkpoint(TRUNCATE);", cb, 0, 0);
		sqlite3_exec (db, "PRAGMA integrity_check;", cb, 0, 0);
	}
	sqlite3_close (db);
	unlink (dbp); unlink (walp); unlink (shmp);
	return 0;
}
