/**
 * db.ts — SQLite connection lifecycle, symlink containment for DB paths,
 * retryable BEGIN IMMEDIATE transactions, and hardened read-only handles.
 */

import { DatabaseSync } from "node:sqlite";
import * as fs from "node:fs";
import * as path from "node:path";
import { FORBIDDEN_FUNCTIONS } from "./query.ts";

export const O_NOFOLLOW = fs.constants.O_NOFOLLOW ?? 0;

const SLEEP_BUF = new Int32Array(new SharedArrayBuffer(4));

export function sleepSyncMs(ms: number): void {
  Atomics.wait(SLEEP_BUF, 0, 0, Math.max(1, ms));
}

export function isBusyError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return /database is locked|database table is locked|SQLITE_BUSY|SQLITE_LOCKED/i.test(msg);
}

export function isCorruptDbError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return /not a database|database disk image is malformed|file is encrypted|SQLITE_NOTADB|SQLITE_CORRUPT/i.test(
    msg,
  );
}

/** Throw if `targetPath` exists (even as a dangling symlink) and is a symbolic link. */
export function assertNotSymlink(targetPath: string, label = "path"): void {
  try {
    const st = fs.lstatSync(targetPath);
    if (st.isSymbolicLink()) {
      throw new Error(`refusing symbolic link for ${label}: ${targetPath}`);
    }
  } catch (e) {
    if ((e as NodeJS.ErrnoException)?.code === "ENOENT") return;
    throw e;
  }
}

const SYSTEM_ROOT_SYMLINKS = new Set(["/tmp", "/var", "/etc"]);

export function isSystemRootSymlink(targetPath: string, st: fs.Stats): boolean {
  return process.platform === "darwin" && st.uid === 0 && SYSTEM_ROOT_SYMLINKS.has(targetPath);
}

/**
 * Refuse symlinks on dbPath, its -wal/-shm sidecars, and its parent directory
 * (or nearest existing ancestor if the parent directory does not yet exist).
 * Allows macOS root-owned OS symlinks (/tmp, /var) without ever chmodding them.
 */
export function assertSafeDbPaths(dbPath: string): void {
  const resolved = path.resolve(dbPath);
  const dir = path.dirname(resolved);
  let cur = dir;
  while (true) {
    try {
      const st = fs.lstatSync(cur);
      if (st.isSymbolicLink() && !isSystemRootSymlink(cur, st)) {
        throw new Error(`refusing symbolic link for DB directory: ${cur}`);
      }
      break;
    } catch (e) {
      if ((e as NodeJS.ErrnoException)?.code !== "ENOENT") throw e;
      const parent = path.dirname(cur);
      if (parent === cur) break;
      cur = parent;
    }
  }
  assertNotSymlink(resolved, "dbPath");
  assertNotSymlink(`${resolved}-wal`, "dbPath-wal");
  assertNotSymlink(`${resolved}-shm`, "dbPath-shm");
}

export function withImmediateTx<T>(db: DatabaseSync, fn: () => T, maxAttempts = 20): T {
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    try {
      db.exec("BEGIN IMMEDIATE");
    } catch (e) {
      if (isBusyError(e) && attempt + 1 < maxAttempts) {
        sleepSyncMs(15 + Math.floor(Math.random() * 35) + attempt * 10);
        continue;
      }
      throw e;
    }
    try {
      const result = fn();
      db.exec("COMMIT");
      return result;
    } catch (e) {
      try {
        db.exec("ROLLBACK");
      } catch {
        /* ignore rollback error */
      }
      if (isBusyError(e) && attempt + 1 < maxAttempts) {
        sleepSyncMs(15 + Math.floor(Math.random() * 35) + attempt * 10);
        continue;
      }
      throw e;
    }
  }
  throw new Error("database is locked after retries");
}

const SQLITE_ALLOW = 0;
const SQLITE_DENY = 1;
const SQLITE_PRAGMA = 19;
const SQLITE_READ = 20;
const SQLITE_SELECT = 21;
const SQLITE_FUNCTION = 31;

/** Open a hardened read-only DatabaseSync connection (Layer 1 of SQL enforcement). */
export function openHardenedReadOnlyDb(dbPath: string): DatabaseSync {
  assertSafeDbPaths(dbPath);
  const ro = new DatabaseSync(dbPath, {
    readOnly: true,
    timeout: 5000,
    allowExtension: false,
    defensive: true,
  });
  ro.exec("PRAGMA busy_timeout = 5000;");
  ro.exec("PRAGMA query_only = ON;");
  ro.exec("PRAGMA trusted_schema = OFF;");
  ro.exec("PRAGMA temp_store = MEMORY;");

  // Feature-detect SQLite authorizer (available on newer Node 22.x/24+ builds)
  // for an additional engine-level allowlist beyond query_only & Layer 2/3.
  const maybeAuthorizable = ro as DatabaseSync & {
    setAuthorizer?: (
      cb: (actionCode: number, arg1: string | null, arg2: string | null) => number,
    ) => void;
  };
  if (typeof maybeAuthorizable.setAuthorizer === "function") {
    maybeAuthorizable.setAuthorizer((actionCode, arg1, arg2) => {
      if (actionCode === SQLITE_SELECT || actionCode === SQLITE_READ) {
        return SQLITE_ALLOW;
      }
      if (actionCode === SQLITE_FUNCTION) {
        const fn = (arg2 ?? "").toUpperCase();
        return FORBIDDEN_FUNCTIONS.has(fn) ? SQLITE_DENY : SQLITE_ALLOW;
      }
      // Allow read-only inspection of hardening pragmas (no value argument)
      if (actionCode === SQLITE_PRAGMA && arg2 === null) {
        const p = (arg1 ?? "").toLowerCase();
        if (p === "query_only" || p === "trusted_schema") return SQLITE_ALLOW;
      }
      return SQLITE_DENY;
    });
  }

  return ro;
}
