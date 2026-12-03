import type { Database } from 'bun:sqlite';

/** Better Auth owns keys/rules and schema; this adapter owns atomic fixed-window accounting. */
export function createIdentityRateLimitStorage(database: Database) {
  let longestWindowMs = 60_000;
  return {
    async consume(key: string, rule: { window: number; max: number }) {
      const now = Date.now(), windowMs = rule.window * 1000;
      longestWindowMs = Math.max(longestWindowMs, windowMs);
      return database.transaction(() => {
        // Statements are prepared lazily: Better Auth runs its migrations after configuration.
        database.query('DELETE FROM rateLimit WHERE lastRequest <= ?').run(now - longestWindowMs);
        const row = database.query<{ lastRequest: number }, [string, string, number, number, number, number, number]>(`
          INSERT INTO rateLimit (id, key, count, lastRequest) VALUES (?, ?, 1, ?)
          ON CONFLICT(key) DO UPDATE SET
            count = CASE WHEN lastRequest <= ? THEN 1 ELSE count + 1 END,
            lastRequest = CASE WHEN lastRequest <= ? THEN excluded.lastRequest ELSE lastRequest END
          WHERE lastRequest <= ? OR count < ?
          RETURNING lastRequest
        `).get(crypto.randomUUID(), key, now, now - windowMs, now - windowMs, now - windowMs, rule.max);
        if (row) return { allowed: true, retryAfter: null };
        const current = database.query<{ lastRequest: number }, [string]>('SELECT lastRequest FROM rateLimit WHERE key = ?').get(key);
        if (!current) throw new Error('Identity rate counter unavailable');
        return { allowed: false, retryAfter: Math.max(1, Math.ceil((current.lastRequest + windowMs - now) / 1000)) };
      }).immediate();
    },
  };
}
