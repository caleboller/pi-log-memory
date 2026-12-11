/**
 * fts.ts — FTS5 query builders, relaxed session-fallback term extraction,
 * surrogate-safe snippet slicing, and numeric/LIKE helpers.
 */

export const HIGHLIGHT_OPEN = "\uE000";
export const HIGHLIGHT_CLOSE = "\uE001";

/** Slice the prefix of a string without splitting a UTF-16 surrogate pair. */
export function sliceUtf16HeadSafe(text: string, maxChars: number): string {
  if (text.length <= maxChars) return text;
  let end = maxChars;
  if (end > 0) {
    const code = text.charCodeAt(end - 1);
    if (code >= 0xd800 && code <= 0xdbff) {
      end -= 1;
    }
  }
  return text.slice(0, end);
}

/** Slice a string range without splitting a UTF-16 surrogate pair at either boundary. */
export function sliceUtf16RangeSafe(text: string, from: number, to: number): string {
  let start = Math.max(0, from);
  let end = Math.min(text.length, to);
  if (start > 0 && start < text.length) {
    const code = text.charCodeAt(start);
    if (code >= 0xdc00 && code <= 0xdfff) start += 1;
  }
  if (end > start && end < text.length) {
    const code = text.charCodeAt(end - 1);
    if (code >= 0xd800 && code <= 0xdbff) end -= 1;
  }
  return text.slice(start, end);
}

/**
 * Compute a ~context window around the first unambiguous highlight sentinel,
 * then render sentinels as `[` / `]`. Immune to literal `[` prefixes such as
 * `[tool-result ...]`, `[thinking]`, `[compaction-summary]`, and code arrays.
 */
export function makeSnippet(highlighted: string, radiusBefore = 130, radiusAfter = 220): string {
  const idx = highlighted.indexOf(HIGHLIGHT_OPEN);
  let windowText: string;
  if (idx === -1) {
    const maxLen = radiusBefore + radiusAfter;
    windowText =
      highlighted.length > maxLen
        ? `${sliceUtf16HeadSafe(highlighted, maxLen)}…`
        : highlighted;
  } else {
    const from = Math.max(0, idx - radiusBefore);
    const to = Math.min(highlighted.length, idx + radiusAfter);
    const body = sliceUtf16RangeSafe(highlighted, from, to);
    windowText = `${from > 0 ? "…" : ""}${body}${to < highlighted.length ? "…" : ""}`;
  }
  return windowText.replaceAll(HIGHLIGHT_OPEN, "[").replaceAll(HIGHLIGHT_CLOSE, "]");
}

export function escapeLikePattern(value: string): string {
  return value.replace(/[\\%_]/g, "\\$&");
}

export function clampFiniteInt(
  value: number | undefined,
  fallback: number,
  min: number,
  max: number,
): number {
  const n = value !== undefined && Number.isFinite(value) ? Math.floor(value) : fallback;
  return Math.min(Math.max(min, n), max);
}

/**
 * Build a neutralized FTS5 MATCH expression where every token becomes a
 * double-quoted literal phrase (implicit AND). Exported for explicit callers
 * and backwards compatibility.
 */
export function buildFtsQuery(input: string): string {
  const tokens: string[] = [];
  const re = /"([^"]*)"|(\S+)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(input)) !== null) {
    if (m[1] !== undefined) {
      if (m[1].length > 0) tokens.push(`"${m[1].replace(/"/g, '""')}"`);
    } else if (m[2] !== undefined) {
      tokens.push(`"${m[2].replace(/"/g, '""')}"`);
    }
  }
  return tokens.join(" ");
}

/**
 * Fallback FTS5 query builder when a raw agent query contains punctuation or
 * syntax that SQLite FTS5 rejects (e.g. `test/auth_spec.rb`, `src/index.ts:42`,
 * `route-based`, unbalanced quotes, or bare operators). Strips FTS-special
 * syntax punctuation and double-quotes each remaining literal token.
 */
export function buildFallbackFtsQuery(raw: string): string | null {
  const tokens = raw
    .replace(/\u0000/g, " ")
    .replace(/["'()*:^~]/g, " ")
    .split(/\s+/)
    .map((t) => t.trim())
    .filter((t) => t.length > 0 && !/^(?:AND|OR|NOT|NEAR)$/i.test(t));
  if (tokens.length === 0) return null;
  return tokens.map((t) => `"${t.replace(/"/g, '""')}"`).join(" ");
}

const FALLBACK_STOP_WORDS = new Set([
  "a", "an", "the", "of", "in", "on", "at", "to", "for", "with", "by", "from",
  "is", "are", "was", "were", "be", "been", "being", "do", "does", "did", "done",
  "have", "has", "had", "this", "that", "these", "those", "it", "its", "as",
  "if", "but", "so", "than", "too", "very", "just", "about", "into", "through",
  "during", "before", "after", "when", "where", "why", "how", "what", "which",
  "who", "whom", "whose", "i", "me", "my", "we", "our", "you", "your", "he",
  "him", "his", "she", "her", "hers", "they", "them", "their", "can", "could",
  "will", "would", "shall", "should", "may", "might", "must", "any", "all",
  "some", "no", "nor", "only", "own", "same", "then", "there", "here",
]);

/**
 * Extract deduplicated content tokens from a raw query for relaxed session-level
 * OR matching. Filters FTS boolean operators and English stopwords (falling back
 * to unfiltered tokens if all tokens were stopwords).
 */
export function extractRelaxedTerms(raw: string): string[] {
  const cleaned = raw
    .replace(/['’]s\b/gi, "")
    .replace(/["'’():^~,?!;]/g, " ");

  const allTokens: string[] = [];
  const seenAll = new Set<string>();
  for (const part of cleaned.split(/\s+/)) {
    // Strip leading stars (prevents FTS5 "unknown special query") and outer hyphens
    let tok = part.replace(/^\*+/, "").replace(/^-+|-+$/g, "").trim();
    if (!tok) continue;
    // Allow trailing '*' only on valid prefix tokens (>= 2 stem chars)
    if (tok.includes("*")) {
      const prefixMatch = /^([A-Za-z0-9_-]{2,})\*+$/.exec(tok);
      if (prefixMatch) {
        tok = `${prefixMatch[1]}*`;
      } else {
        tok = tok.replace(/\*+/g, "").trim();
        if (!tok) continue;
      }
    }
    if (/^(?:AND|OR|NOT|NEAR)$/i.test(tok)) continue;
    const key = tok.toLowerCase();
    if (seenAll.has(key)) continue;
    seenAll.add(key);
    allTokens.push(tok);
  }

  if (allTokens.length === 0) return [];
  const filtered = allTokens.filter((t) => {
    const bare = t.endsWith("*") ? t.slice(0, -1).toLowerCase() : t.toLowerCase();
    return bare.length >= 2 && !FALLBACK_STOP_WORDS.has(bare);
  });
  const chosen = filtered.length > 0 ? filtered : allTokens;
  return chosen.slice(0, 12);
}

function formatFtsTerm(term: string): string {
  if (/^[A-Za-z0-9_]{2,}\*$/.test(term)) return term;
  return `"${term.replace(/"/g, '""')}"`;
}

/**
 * Build a relaxed OR FTS5 query for session-level rollup from a raw agent query.
 */
export function buildSessionFallbackQuery(
  raw: string,
): { query: string; terms: string[]; ftsTerms: string[] } | null {
  const terms = extractRelaxedTerms(raw);
  if (terms.length === 0) return null;
  const ftsTerms = terms.map(formatFtsTerm);
  return { query: ftsTerms.join(" OR "), terms, ftsTerms };
}
