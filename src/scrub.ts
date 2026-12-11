/**
 * scrub.ts — conservative secret redaction for the derived index.
 *
 * Stance (see README.md & docs/audit/FIXES.md): the SQLite/FTS index is a broad, automatic
 * copy of conversation text, so common secrets are redacted there BEFORE
 * truncation and BEFORE insertion into turns, turns_fts, and sessions metadata.
 * `sessions_read` stays verbatim (explicit read of the user's own source-of-truth file).
 *
 * Inherent non-goals of stateless regex scrubbing: secrets split across turns,
 * base64-encoded secrets, mixed-case variants of case-sensitive prefixes, and
 * bare unlabeled word lists.
 */

export interface ScrubResult {
  text: string;
  /** kinds of secrets redacted, for logging/tests */
  redactions: string[];
}

interface Rule {
  kind: string;
  /** optional fast substring precheck to avoid unnecessary regex scans / ReDoS */
  precheck?: string;
  re: RegExp;
  replace: (match: string, ...args: unknown[]) => string;
}

const PLACEHOLDER_VALUE_RE =
  /^(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|<[^>]+>|(?:your|my|example|sample|dummy_placeholder|placeholder|changeme)[_ -].*|true|false|null|undefined|none|\d+(?:\.\d+)?|\*{4,}|x{4,}|\[redacted:[a-z-]+\])$/i;

function isPlaceholderOrProse(val: string, isQuoted: boolean): boolean {
  const trimmed = val.trim();
  if (!trimmed) return true;
  if (PLACEHOLDER_VALUE_RE.test(trimmed)) return true;
  // Quoted multi-word natural-language descriptions (e.g., "must be at least 12 characters")
  if (isQuoted && /\s/.test(trimmed)) {
    const words = trimmed.split(/\s+/);
    if (words.length >= 3 && /^[A-Za-z0-9 ,.;:!?()'-]+$/.test(trimmed)) {
      const hasSecretToken = words.some(
        (w) => w.length >= 16 || (/[A-Za-z]/.test(w) && /\d/.test(w) && /[^A-Za-z0-9]/.test(w)),
      );
      if (!hasSecretToken) return true;
    }
  }
  return false;
}

const rules: Rule[] = [
  // PEM private-key blocks (whole block; prechecked on END marker for O(n) safety)
  {
    kind: "private-key",
    precheck: "-----END ",
    re: /-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replace: () => "[redacted:private-key]",
  },
  // PGP private-key blocks
  {
    kind: "pgp-private-key",
    precheck: "-----END PGP PRIVATE KEY BLOCK-----",
    re: /-----BEGIN PGP PRIVATE KEY BLOCK-----[\s\S]*?-----END PGP PRIVATE KEY BLOCK-----/g,
    replace: () => "[redacted:pgp-private-key]",
  },
  // AWS access key IDs
  {
    kind: "aws-access-key",
    re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    replace: () => "[redacted:aws-access-key]",
  },
  // GitHub tokens
  {
    kind: "github-token",
    re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
    replace: () => "[redacted:github-token]",
  },
  // Slack tokens
  {
    kind: "slack-token",
    re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
    replace: () => "[redacted:slack-token]",
  },
  // Google / Gemini API keys
  {
    kind: "google-api-key",
    precheck: "AIza",
    re: /\bAIza[0-9A-Za-z_-]{30,}\b/g,
    replace: () => "[redacted:google-api-key]",
  },
  // Stripe live/test secret & restricted keys
  {
    kind: "stripe-key",
    re: /\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}\b/g,
    replace: () => "[redacted:stripe-key]",
  },
  // Hugging Face tokens
  {
    kind: "hf-token",
    precheck: "hf_",
    re: /\bhf_[A-Za-z0-9]{20,}\b/g,
    replace: () => "[redacted:hf-token]",
  },
  // npm tokens
  {
    kind: "npm-token",
    precheck: "npm_",
    re: /\bnpm_[A-Za-z0-9]{20,}\b/g,
    replace: () => "[redacted:npm-token]",
  },
  // PyPI tokens
  {
    kind: "pypi-token",
    precheck: "pypi-",
    re: /\bpypi-[A-Za-z0-9_-]{20,}\b/g,
    replace: () => "[redacted:pypi-token]",
  },
  // OpenAI / Anthropic style API keys (sk-..., sk-ant-..., sk-proj-...)
  {
    kind: "api-key",
    precheck: "sk-",
    re: /\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}\b/g,
    replace: () => "[redacted:api-key]",
  },
  // JWTs
  {
    kind: "jwt",
    precheck: "eyJ",
    re: /\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b/g,
    replace: () => "[redacted:jwt]",
  },
  // Authorization: Bearer / Basic / Token <opaque>
  {
    kind: "bearer-token",
    re: /\b(Authorization\s*[:=]\s*["']?(?:Bearer|Basic|Token)\s+)([A-Za-z0-9._~+/=-]{16,})/gi,
    replace: (_m, prefix) => `${String(prefix)}[redacted:bearer-token]`,
  },
  // URLs with embedded credentials: keep user, redact password
  {
    kind: "url-password",
    precheck: "://",
    re: /\b([a-z][a-z0-9+.\-]*):\/\/([^/\s:@]+):([^/\s@]+)@/gi,
    replace: (_m, scheme, user) => `${String(scheme)}://${String(user)}:[redacted:url-password]@`,
  },
  // Context-anchored BIP-39 / wallet mnemonic phrases (12-24 lowercase words after seed/mnemonic label)
  {
    kind: "mnemonic",
    re: /\b((?:seed|mnemonic|recovery|backup|wallet|bip-?39)(?:\s+(?:phrase|words?))?\s*[:=]\s*["']?)((?:[a-z]{3,8}\s+){11,23}[a-z]{3,8})\b/gi,
    replace: (_m, prefix) => `${String(prefix)}[redacted:mnemonic]`,
  },
  // Assignment-style secrets: supports env-var prefixes (OPENAI_API_KEY=, DB_PASSWORD=,
  // AWS_SECRET_ACCESS_KEY=, CLOUDFLARE_API_TOKEN=), JSON-keyed secrets ({"password": "..."}),
  // JSON-escaped secrets inside serialized toolCall args (OPENAI_API_KEY=\"...\",
  // {\"password\":\"...\"}), quoted values, and unquoted passwords with punctuation
  // while skipping placeholders.
  {
    kind: "secret-assignment",
    re: /(^|[^A-Za-z0-9_])((?:\\?["'])?)([A-Za-z0-9_-]*(?:api[_-]?key|apikey|api[_-]?token|bot[_-]?token|session[_-]?token|bearer[_-]?token|oauth[_-]?token|private[_-]?key|password|passwd|pwd|secret[_-]?access[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|client[_-]?secret|credential|secret)s?)((?:\\?["'])?)(\s*[:=]\s*)(?:\\"([^"\\\n]{8,})\\"|"(?!\[redacted:)([^"\n]{8,})"|'([^'\n]{8,})'|([^\s"'`,;{}[\]\\]{8,}))/gi,
    replace: (match, lead, openQ, rawKey, closeQ, sep, escDqVal, dqVal, sqVal, unqVal) => {
      const key = String(rawKey);
      const isEscDq = escDqVal !== undefined;
      const isQuoted = isEscDq || dqVal !== undefined || sqVal !== undefined;
      const valQuote = isEscDq ? '\\"' : dqVal !== undefined ? '"' : sqVal !== undefined ? "'" : "";
      const innerVal = String(escDqVal ?? dqVal ?? sqVal ?? unqVal ?? "");

      if (isPlaceholderOrProse(innerVal, isQuoted)) {
        return match;
      }

      if (!isQuoted) {
        const isExplicitPassword = /(?:password|passwd|pwd)$/i.test(key);
        const minLen = isExplicitPassword ? 8 : 12;
        if (innerVal.length < minLen) {
          return match;
        }
      }

      if (isQuoted) {
        return `${String(lead)}${String(openQ)}${key}${String(closeQ)}${String(sep)}${valQuote}[redacted:secret-assignment]${valQuote}`;
      }
      return `${String(lead)}${String(openQ)}${key}${String(closeQ)}${String(sep)}"[redacted:secret-assignment]"`;
    },
  },
];

/**
 * Apply all secret-redaction rules to `text`.
 * Order matters: block/structural patterns first, generic assignments last.
 */
export function scrubSecrets(text: string): ScrubResult {
  let out = text;
  const redactions: string[] = [];
  for (const rule of rules) {
    if (rule.precheck && !out.includes(rule.precheck)) continue;
    rule.re.lastIndex = 0;
    let changed = false;
    const next = out.replace(rule.re, (...args) => {
      const fullMatch = String(args[0]);
      const replaced = rule.replace(fullMatch, ...args.slice(1));
      if (replaced !== fullMatch) changed = true;
      return replaced;
    });
    if (changed) {
      redactions.push(rule.kind);
      out = next;
    }
  }
  return { text: out, redactions };
}
