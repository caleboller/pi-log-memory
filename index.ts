/**
 * pi-log-memory — pi extension entry point (Hybrid Merge).
 *
 * Gives the agent FTS5/SQL search over its own past session logs
 * (~/.pi/agent/sessions JSONL), per the "bitter lesson for agent memory"
 * design: immutable event log as source of truth, derived SQLite index,
 * closed-loop retrieval at query time.
 *
 * Privacy: everything local, zero network calls, no telemetry. Derived index
 * is secret-scrubbed; sessions_read remains verbatim. See PLAN.md & README.md.
 */

import * as path from "node:path";
import * as os from "node:os";
import { fileURLToPath } from "node:url";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { LogIndex } from "./src/indexer.ts";
import { registerLogMemoryCommand, registerLogMemoryTools } from "./src/tools.ts";

/**
 * Default DB location: next to this extension (data/pi-log-memory.sqlite),
 * overridable with PI_LOG_MEMORY_DB (or PI_LOG_MEMORY_DB_PATH). Deliberately
 * NOT inside the user's pi config, so loading the extension never mutates
 * ~/.pi settings.
 */
function defaultDbPath(): string {
  if (process.env.PI_LOG_MEMORY_DB) return process.env.PI_LOG_MEMORY_DB;
  if (process.env.PI_LOG_MEMORY_DB_PATH) return process.env.PI_LOG_MEMORY_DB_PATH;
  try {
    const dir = path.dirname(fileURLToPath(import.meta.url));
    return path.join(dir, "data", "pi-log-memory.sqlite");
  } catch {
    return path.join(os.homedir(), ".pi-log-memory", "index.sqlite");
  }
}

function defaultSessionsDir(): string {
  // Override exists for tests; production default is pi's real session dir.
  return (
    process.env.PI_LOG_MEMORY_SESSIONS_DIR ?? path.join(os.homedir(), ".pi", "agent", "sessions")
  );
}

function defaultSessionFallbackEnabled(): boolean {
  const raw = process.env.PI_LOG_MEMORY_SESSION_FALLBACK;
  if (raw === undefined || raw.trim() === "") return true;
  return !/^(?:0|false|off|no)$/i.test(raw.trim());
}

function defaultSessionFallbackMinHits(): number | undefined {
  const raw = process.env.PI_LOG_MEMORY_SESSION_FALLBACK_MIN_HITS;
  if (!raw) return undefined;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed >= 1 ? parsed : undefined;
}

export default function (pi: ExtensionAPI) {
  const index = new LogIndex({
    dbPath: defaultDbPath(),
    sessionsDir: defaultSessionsDir(),
    sessionFallback: defaultSessionFallbackEnabled(),
    sessionFallbackMinHits: defaultSessionFallbackMinHits(),
  });

  let initialScanRunning = false;

  pi.on("session_start", () => {
    if (initialScanRunning) return;
    initialScanRunning = true;
    // Background initial scan: yields to the event loop between files so a
    // large session tree can't stall the TUI. Tool calls also run a cheap
    // delta sync on demand, so nothing is lost if this is slow.
    void index
      .syncAllAsync()
      .catch((e) => console.error(`[pi-log-memory] initial sync failed: ${(e as Error).message}`))
      .finally(() => {
        initialScanRunning = false;
      });
  });

  pi.on("session_shutdown", () => {
    index.close();
    index.reopen();
  });

  registerLogMemoryTools(pi, index);
  registerLogMemoryCommand(pi, index);
}
