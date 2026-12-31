// Passwords, session tokens and the keys of machines. Of each only a hash is stored.
import { createHash, randomBytes, scrypt, timingSafeEqual } from "node:crypto";

const COST = { N: 2 ** 17, r: 8, p: 1, maxmem: 256 * 1024 * 1024 };

const derive = (password: string, salt: Buffer) =>
  new Promise<Buffer>((resolve, reject) =>
    scrypt(password.normalize("NFKC"), salt, 32, COST, (error, key) => (error ? reject(error) : resolve(key))),
  );

export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(16);
  return `${salt.toString("base64url")}.${(await derive(password, salt)).toString("base64url")}`;
}

// Checked for a name that does not exist, so that the time of the answer does not tell.
const NOBODY = `${Buffer.alloc(16).toString("base64url")}.${Buffer.alloc(32).toString("base64url")}`;

export async function passwordMatches(password: string, stored: string | undefined): Promise<boolean> {
  const [salt = "", key = ""] = (stored ?? NOBODY).split(".");
  const same = timingSafeEqual(await derive(password, Buffer.from(salt, "base64url")), Buffer.from(key, "base64url"));
  return same && stored !== undefined;
}

export const newToken = (): string => randomBytes(32).toString("base64url");

// These tokens are random and long, so a fast hash is enough.
export const hashToken = (token: string): string => createHash("sha256").update(token).digest("base64url");

/** Counts failed logins and says when there were too many. Kept in memory: a restart forgets them. */
export class Attempts {
  #failed = new Map<string, { count: number; until: number }>();
  readonly #most: number;
  readonly #windowMs: number;

  constructor(most = 10, windowMs = 15 * 60_000) {
    this.#most = most;
    this.#windowMs = windowMs;
  }

  tooMany(key: string, now = Date.now()): boolean {
    const entry = this.#failed.get(key);
    return entry !== undefined && entry.until > now && entry.count >= this.#most;
  }

  /** Call before the password is checked, so that many at once do not get around the limit. */
  add(key: string, now = Date.now()): void {
    const entry = this.#failed.get(key);
    if (entry && entry.until > now) {
      entry.count += 1;
      return;
    }
    if (this.#failed.size >= 10_000) {
      for (const [other, { until }] of this.#failed) if (until <= now) this.#failed.delete(other);
      if (this.#failed.size >= 10_000) this.#failed.clear();
    }
    this.#failed.set(key, { count: 1, until: now + this.#windowMs });
  }

  clear(key: string): void {
    this.#failed.delete(key);
  }
}
