/**
 * parse.ts — pure extraction of indexable text from a session JSONL line.
 *
 * Handles Pi session formats v1 (linear, no id/parentId -> synthetic v1-<seq>
 * IDs chained sequentially), v2 (hookMessage role normalized to custom), and
 * v3 (tree structure with id/parentId).
 *
 * Only node built-ins are imported here so the whole core is testable
 * outside pi (Node 22 strips TS types natively).
 */

export const MAX_CONTENT_CHARS = 256 * 1024; // per-entry cap; tail is kept

export interface ParseLineContext {
  /** 0-based line sequence in the JSONL file (used for synthetic v1 IDs) */
  seq?: number;
  /** previous entry_id in the file (used to chain legacy v1 parentId) */
  prevEntryId?: string | null;
  /** when true, skip tail truncation so the caller can scrub secrets BEFORE truncating */
  skipTruncate?: boolean;
}

export interface ParsedLine {
  /** true when the line was valid JSON of a known/unknown session entry */
  ok: boolean;
  /** raw error reason when ok=false (malformed JSON / missing type) */
  error?: string;
  type: string; // entry type: message | compaction | label | ...
  entryId: string | null;
  parentId: string | null;
  ts: string | null; // ISO timestamp from the entry (or derived from message.timestamp)
  role: string | null; // message role, when type=message (hookMessage normalized -> custom)
  toolName: string | null; // toolResult / bash tool name
  /** extracted searchable text (NOT yet scrubbed); "" when nothing to index */
  content: string;
  /** true when content is FTS-worthy (non-empty, not system-message noise) */
  searchable: boolean;
  /** session-level side effects for the indexer (name changes etc.) */
  sessionUpdate?: { name?: string };
  /** header info, only for type=session */
  header?: {
    id: string;
    version: number | null;
    timestamp: string | null;
    cwd: string | null;
    parentSession: string | null;
  };
}

type Json = unknown;

function isObject(v: Json): v is Record<string, Json> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function asString(v: Json): string | null {
  return typeof v === "string" ? v : null;
}

function normalizeTimestamp(entryTs: Json, messageTs: Json): string | null {
  if (typeof entryTs === "string" && entryTs.length > 0) return entryTs;
  if (typeof messageTs === "number" && Number.isFinite(messageTs)) {
    return new Date(messageTs).toISOString();
  }
  return null;
}

/** Flatten message content (string | blocks[]) to searchable text. */
export function flattenContent(content: Json): string {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return "";
  const parts: string[] = [];
  for (const block of content) {
    if (!isObject(block)) continue;
    switch (block.type) {
      case "text": {
        const t = asString(block.text);
        if (t) parts.push(t);
        break;
      }
      case "image": {
        // Never index base64 payloads; keep the scent marker.
        const mime = asString(block.mimeType) ?? "image";
        parts.push(`(image: ${mime})`);
        break;
      }
      case "thinking": {
        // Skip provider-redacted thinking blocks (opaque encrypted payloads only).
        if (block.redacted === true) break;
        const t = asString(block.thinking);
        if (t) parts.push(`[thinking] ${t}`);
        break;
      }
      case "toolCall": {
        const name = asString(block.name) ?? "?";
        let argsDigest = "";
        try {
          argsDigest = JSON.stringify(block.arguments ?? {});
        } catch {
          argsDigest = "<unserializable args>";
        }
        parts.push(`[tool-call ${name} ${argsDigest}]`);
        break;
      }
      default:
        break;
    }
  }
  return parts.join("\n");
}

/** Keep the tail of oversized content (recent context matters more), avoiding split UTF-16 surrogate pairs. */
export function truncateContent(text: string): string {
  if (text.length <= MAX_CONTENT_CHARS) return text;
  let start = text.length - MAX_CONTENT_CHARS;
  // If start lands on a UTF-16 low surrogate (0xDC00..0xDFFF), advance by 1 to avoid a lone surrogate.
  const code = text.charCodeAt(start);
  if (code >= 0xdc00 && code <= 0xdfff && start + 1 < text.length) {
    start += 1;
  }
  return text.slice(start);
}

/**
 * Parse one JSONL line into a ParsedLine. Never throws: malformed lines
 * come back with ok=false so a corrupt line can't wedge a sync.
 */
export function parseLine(line: string, ctx?: ParseLineContext): ParsedLine {
  const base: ParsedLine = {
    ok: false,
    type: "unknown",
    entryId: null,
    parentId: null,
    ts: null,
    role: null,
    toolName: null,
    content: "",
    searchable: false,
  };
  let entry: Json;
  try {
    entry = JSON.parse(line);
  } catch (e) {
    return { ...base, error: `malformed JSON: ${(e as Error).message}` };
  }
  if (!isObject(entry) || typeof entry.type !== "string") {
    return { ...base, error: "not a session entry object" };
  }
  const type = entry.type;
  const rawId = asString(entry.id);
  const hasExplicitId = rawId !== null && rawId.length > 0;

  let entryId: string | null = hasExplicitId ? rawId : null;
  if (!hasExplicitId && type !== "session" && ctx?.seq !== undefined) {
    // Legacy v1 sessions omit id/parentId; synthesize deterministic IDs by line seq.
    entryId = `v1-${ctx.seq}`;
  }

  let parentId: string | null = null;
  if ("parentId" in entry) {
    const rawParent = asString(entry.parentId);
    parentId = rawParent !== null && rawParent.length > 0 ? rawParent : null;
  } else if (!hasExplicitId && type !== "session" && ctx?.prevEntryId !== undefined) {
    // Legacy v1 linear sessions chain sequentially.
    parentId = ctx.prevEntryId;
  }

  const msgObj = type === "message" && isObject(entry.message) ? entry.message : null;

  const p: ParsedLine = {
    ...base,
    ok: true,
    type,
    entryId,
    parentId,
    ts: normalizeTimestamp(entry.timestamp, msgObj?.timestamp),
  };

  switch (type) {
    case "session": {
      p.header = {
        id: asString(entry.id) ?? "",
        version: typeof entry.version === "number" && Number.isFinite(entry.version) ? entry.version : 1,
        timestamp: asString(entry.timestamp),
        cwd: asString(entry.cwd),
        parentSession: asString(entry.parentSession),
      };
      p.content = "";
      break;
    }
    case "message": {
      const msg = msgObj;
      const rawRole = msg && typeof msg.role === "string" ? msg.role : null;
      // Legacy v2 renamed hookMessage -> custom in v3.
      const role = rawRole === "hookMessage" ? "custom" : rawRole;
      p.role = role;
      if (!msg) {
        p.error = "message entry without message object";
        break;
      }
      switch (role) {
        case "system": {
          // Prompt sections / tool loadouts: huge, duplicated, low recall
          // value. Row exists for honest counts; nothing is indexed.
          p.content = "";
          p.searchable = false;
          break;
        }
        case "user": {
          p.content = flattenContent(msg.content);
          p.searchable = p.content.length > 0;
          break;
        }
        case "assistant": {
          p.content = flattenContent(msg.content);
          p.searchable = p.content.length > 0;
          break;
        }
        case "toolResult": {
          const toolName = asString(msg.toolName) ?? null;
          p.toolName = toolName;
          const body = flattenContent(msg.content);
          p.content = body.length > 0 ? (toolName ? `[tool-result ${toolName}]\n${body}` : body) : "";
          p.searchable = body.length > 0;
          break;
        }
        case "bashExecution": {
          const command = asString(msg.command) ?? "";
          const output = asString(msg.output) ?? "";
          const hasText = command.length > 0 || output.length > 0;
          p.content = hasText ? `[bash-exec] ${command}\n${output}` : "";
          p.searchable = hasText;
          break;
        }
        case "custom": {
          p.content = flattenContent(msg.content);
          p.searchable = p.content.length > 0;
          break;
        }
        case "compactionSummary":
        case "branchSummary": {
          p.content = asString(msg.summary) ?? flattenContent(msg.content);
          p.searchable = p.content.length > 0;
          break;
        }
        default: {
          // Unknown/custom roles: index whatever text is there.
          p.content = flattenContent((msg as Record<string, Json>).content);
          p.searchable = p.content.length > 0;
        }
      }
      break;
    }
    case "compaction": {
      const summary = asString(entry.summary) ?? "";
      p.content = summary ? `[compaction-summary]\n${summary}` : "";
      p.searchable = p.content.length > 0;
      break;
    }
    case "branch_summary": {
      const summary = asString(entry.summary) ?? "";
      p.content = summary ? `[branch-summary]\n${summary}` : "";
      p.searchable = p.content.length > 0;
      break;
    }
    case "label": {
      const label = asString(entry.label);
      const targetId = asString(entry.targetId);
      if (label !== null) {
        p.content = `[label "${label}"]${targetId ? ` on ${targetId}` : ""}`;
        p.searchable = true;
      }
      break;
    }
    case "session_info": {
      const name = asString(entry.name);
      if (name !== null && name !== undefined) {
        p.content = `[session-name] ${name}`;
        p.searchable = true;
        p.sessionUpdate = { name };
      }
      break;
    }
    case "model_change": {
      const provider = asString(entry.provider) ?? "?";
      const modelId = asString(entry.modelId) ?? "?";
      p.content = `[model-change] ${provider}/${modelId}`;
      p.searchable = false;
      break;
    }
    case "thinking_level_change": {
      p.content = `[thinking-level] ${asString(entry.thinkingLevel) ?? "?"}`;
      p.searchable = false;
      break;
    }
    case "usage": {
      const usage = isObject(entry.usage) ? entry.usage : {};
      const kind = asString(entry.kind) ?? "?";
      p.content = `[usage ${kind}] input=${String(usage.input ?? 0)} output=${String(
        usage.output ?? 0,
      )} cacheRead=${String(usage.cacheRead ?? 0)}`;
      p.searchable = false;
      break;
    }
    case "context_edit": {
      const target = asString(entry.targetId) ?? "?";
      p.content = `[context-edit] target ${target} ${
        entry.replacement === null || entry.replacement === undefined ? "omitted" : "replaced"
      }`;
      p.searchable = false;
      break;
    }
    case "custom": {
      const customType = asString(entry.customType) ?? "?";
      let dataDigest = "";
      try {
        dataDigest = JSON.stringify(entry.data ?? {});
      } catch {
        dataDigest = "<unserializable>";
      }
      p.content = `[custom ${customType}] ${dataDigest}`;
      p.searchable = true;
      break;
    }
    case "custom_message": {
      const customType = asString(entry.customType) ?? "?";
      p.content = flattenContent(entry.content);
      if (p.content) p.content = `[custom-message ${customType}] ${p.content}`;
      p.searchable = p.content.length > 0;
      break;
    }
    default: {
      // Unknown entry type: keep a bounded digest so nothing silently vanishes.
      let digest = "";
      try {
        digest = JSON.stringify(entry);
      } catch {
        digest = "<unserializable>";
      }
      p.content = `[unknown-entry ${type}] ${digest}`;
      p.searchable = true;
    }
  }

  // Replace embedded NUL bytes with space (FIND-14: prevents SQLite SELECT display truncation while preserving token boundaries).
  if (p.content.includes("\u0000")) {
    p.content = p.content.replace(/\u0000/g, " ");
  }
  if (!ctx?.skipTruncate) {
    p.content = truncateContent(p.content);
  }
  return p;
}
