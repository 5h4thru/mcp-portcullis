export type UnicodeFindingKind =
  | "unicode_tag_block"
  | "bidi_override"
  | "variation_selector_supplement"
  | "suspicious_zero_width";

export interface UnicodeFinding {
  path: string;
  kind: UnicodeFindingKind;
  severity: "block" | "warn";
  codepoints: string[];
  decodedHiddenText?: string;
  message: string;
}

export interface UnicodeScanResult {
  hasBlockingFindings: boolean;
  findings: UnicodeFinding[];
  exposedView: string;
}

// Unicode TAG block U+E0000..U+E007F (often used to smuggle invisible ASCII prompts)
const TAG_START = 0xe0000;
const TAG_END = 0xe007f;
const BLACK_FLAG = 0x1f3f4;
const CANCEL_TAG = 0xe007f;

// BiDi control characters (Trojan Source & visual spoofing)
const BIDI_CONTROLS = new Set<number>([
  0x202a, // LRE
  0x202b, // RLE
  0x202c, // PDF
  0x202d, // LRO
  0x202e, // RLO
  0x2066, // LRI
  0x2067, // RLI
  0x2068, // FSI
  0x2069, // PDI
  0x200e, // LRM
  0x200f, // RLM
  0x061c, // ALM
]);

// Variation Selectors Supplement U+E0100..U+E01EF (used by "Sneaky Bits" steganography)
const VS_SUPP_START = 0xe0100;
const VS_SUPP_END = 0xe01ef;

// Suspicious zero-width characters (excluding legitimate ZWJ U+200D and script ZWNJ U+200C)
const SUSPICIOUS_ZERO_WIDTH = new Set<number>([
  0x200b, // ZWSP
  0x2060, // Word Joiner
  0xfeff, // BOM / ZWNBSP mid-string
  0x180e, // Mongolian Vowel Separator
  0x2061, // Function Application
  0x2062, // Invisible Times
  0x2063, // Invisible Separator
  0x2064, // Invisible Plus
]);

function formatCp(cp: number): string {
  return `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`;
}

function isTagAsciiLowerOrDigit(cp: number): boolean {
  return (
    (cp >= 0xe0061 && cp <= 0xe007a) || // a-z
    (cp >= 0xe0030 && cp <= 0xe0039) // 0-9
  );
}

function isCjkIdeograph(cp: number | undefined): boolean {
  if (cp === undefined) return false;
  return (
    (cp >= 0x4e00 && cp <= 0x9fff) ||
    (cp >= 0x3400 && cp <= 0x4dbf) ||
    (cp >= 0x20000 && cp <= 0x2ebef) ||
    (cp >= 0xf900 && cp <= 0xfaff)
  );
}

/**
 * Checks whether a Unicode TAG sequence starting at index `i` is a valid
 * emoji subdivision flag (e.g., Scotland 🏴󠁧󠁢󠁳󠁣󠁴󠁿 = U+1F3F4 + 2..7 lowercase/digit tags + U+E007F).
 * Returns the index immediately AFTER the valid flag sequence, or -1 if invalid.
 */
function matchValidSubdivisionFlag(cps: number[], startIndex: number): number {
  if (startIndex === 0 || cps[startIndex - 1] !== BLACK_FLAG) {
    return -1;
  }
  let j = startIndex;
  let tagCount = 0;
  while (j < cps.length && isTagAsciiLowerOrDigit(cps[j]!)) {
    tagCount += 1;
    j += 1;
  }
  // ISO 3166-2 subdivision tags are 2..7 ASCII alphanumeric chars terminated by CANCEL TAG (U+E007F)
  if (tagCount >= 2 && tagCount <= 7 && cps[j] === CANCEL_TAG) {
    return j + 1;
  }
  return -1;
}

/**
 * Decodes TAG block codepoints back into their hidden ASCII text so human
 * reviewers can see exactly what an attacker tried to conceal.
 */
function decodeTagCodepoints(cps: number[]): string {
  return cps
    .map((cp) => {
      const ascii = cp - TAG_START;
      if (ascii >= 0x20 && ascii <= 0x7e) {
        return String.fromCharCode(ascii);
      }
      if (ascii === 0x0a) return "\\n";
      return `[${formatCp(cp)}]`;
    })
    .join("");
}

/**
 * Scans a string for invisible-Unicode concealment while remaining i18n-honest:
 * preserves legitimate emoji ZWJ (U+200D), Persian/Indic ZWNJ (U+200C),
 * valid emoji subdivision flags, and CJK Ideographic Variation Sequences.
 */
export function scanStringForConcealment(
  input: string,
  path = "$",
): UnicodeScanResult {
  const cps = Array.from(input, (ch) => ch.codePointAt(0)!);
  const findings: UnicodeFinding[] = [];
  const exposedParts: string[] = [];

  const hiddenTagCps: number[] = [];
  const bidiCps: number[] = [];
  const vsSuppCps: number[] = [];
  const zwCps: number[] = [];

  let i = 0;
  while (i < cps.length) {
    const cp = cps[i]!;

    if (cp >= TAG_START && cp <= TAG_END) {
      const validEnd = matchValidSubdivisionFlag(cps, i);
      if (validEnd !== -1) {
        // Legitimate emoji subdivision flag sequence: preserve verbatim
        for (let k = i; k < validEnd; k++) {
          exposedParts.push(String.fromCodePoint(cps[k]!));
        }
        i = validEnd;
        continue;
      }
      // Malicious/anomalous Unicode TAG character
      hiddenTagCps.push(cp);
      const ascii = cp - TAG_START;
      const printable =
        ascii >= 0x20 && ascii <= 0x7e ? String.fromCharCode(ascii) : formatCp(cp);
      exposedParts.push(`⟦TAG:${printable}⟧`);
      i += 1;
      continue;
    }

    if (BIDI_CONTROLS.has(cp)) {
      bidiCps.push(cp);
      exposedParts.push(`⟦BIDI:${formatCp(cp)}⟧`);
      i += 1;
      continue;
    }

    if (cp >= VS_SUPP_START && cp <= VS_SUPP_END) {
      const prev = i > 0 ? cps[i - 1] : undefined;
      if (!isCjkIdeograph(prev)) {
        vsSuppCps.push(cp);
        exposedParts.push(`⟦VS:${formatCp(cp)}⟧`);
        i += 1;
        continue;
      }
    }

    if (SUSPICIOUS_ZERO_WIDTH.has(cp)) {
      // Allow leading BOM at position 0 only? Even at 0 in JSON strings it's suspicious; flag all.
      zwCps.push(cp);
      exposedParts.push(`⟦ZW:${formatCp(cp)}⟧`);
      i += 1;
      continue;
    }

    exposedParts.push(String.fromCodePoint(cp));
    i += 1;
  }

  if (hiddenTagCps.length > 0) {
    const decoded = decodeTagCodepoints(hiddenTagCps);
    findings.push({
      path,
      kind: "unicode_tag_block",
      severity: "block",
      codepoints: hiddenTagCps.slice(0, 16).map(formatCp),
      decodedHiddenText: decoded,
      message: `Detected ${hiddenTagCps.length} hidden Unicode TAG character(s) decoding to: "${decoded}"`,
    });
  }

  if (bidiCps.length > 0) {
    findings.push({
      path,
      kind: "bidi_override",
      severity: "block",
      codepoints: bidiCps.slice(0, 16).map(formatCp),
      message: `Detected ${bidiCps.length} BiDi override/control character(s) capable of spoofing approval UIs.`,
    });
  }

  if (vsSuppCps.length > 0) {
    findings.push({
      path,
      kind: "variation_selector_supplement",
      severity: "block",
      codepoints: vsSuppCps.slice(0, 16).map(formatCp),
      message: `Detected ${vsSuppCps.length} anomalous Variation Selector Supplement codepoint(s) outside CJK context.`,
    });
  }

  if (zwCps.length > 0) {
    findings.push({
      path,
      kind: "suspicious_zero_width",
      severity: zwCps.length >= 2 ? "block" : "warn",
      codepoints: zwCps.slice(0, 16).map(formatCp),
      message: `Detected ${zwCps.length} invisible zero-width character(s).`,
    });
  }

  return {
    hasBlockingFindings: findings.some((f) => f.severity === "block"),
    findings,
    exposedView: exposedParts.join(""),
  };
}

/**
 * Recursively scans all string keys and values of an arbitrary JSON value
 * (tool definitions, schemas, or tool call arguments).
 */
export function scanValueForConcealment(
  value: unknown,
  pathPrefix = "$",
): { hasBlockingFindings: boolean; findings: UnicodeFinding[] } {
  const findings: UnicodeFinding[] = [];

  const visit = (node: unknown, currentPath: string): void => {
    if (typeof node === "string") {
      const res = scanStringForConcealment(node, currentPath);
      findings.push(...res.findings);
      return;
    }
    if (Array.isArray(node)) {
      node.forEach((item, idx) => visit(item, `${currentPath}[${idx}]`));
      return;
    }
    if (node && typeof node === "object") {
      for (const [key, val] of Object.entries(node as Record<string, unknown>)) {
        const keyScan = scanStringForConcealment(key, `${currentPath}.<key:${key}>`);
        findings.push(...keyScan.findings);
        visit(val, `${currentPath}.${key}`);
      }
    }
  };

  visit(value, pathPrefix);
  return {
    hasBlockingFindings: findings.some((f) => f.severity === "block"),
    findings,
  };
}

/**
 * Strips blocking invisible Unicode concealment codepoints from untrusted text
 * (used when sanitizing upstream tool outputs before passing them to an LLM).
 */
export function stripBlockingConcealment(input: string): string {
  const cps = Array.from(input, (ch) => ch.codePointAt(0)!);
  const out: string[] = [];

  let i = 0;
  while (i < cps.length) {
    const cp = cps[i]!;
    if (cp >= TAG_START && cp <= TAG_END) {
      const validEnd = matchValidSubdivisionFlag(cps, i);
      if (validEnd !== -1) {
        for (let k = i; k < validEnd; k++) {
          out.push(String.fromCodePoint(cps[k]!));
        }
        i = validEnd;
        continue;
      }
      i += 1;
      continue;
    }
    if (BIDI_CONTROLS.has(cp) || SUSPICIOUS_ZERO_WIDTH.has(cp)) {
      i += 1;
      continue;
    }
    if (cp >= VS_SUPP_START && cp <= VS_SUPP_END) {
      const prev = i > 0 ? cps[i - 1] : undefined;
      if (!isCjkIdeograph(prev)) {
        i += 1;
        continue;
      }
    }
    out.push(String.fromCodePoint(cp));
    i += 1;
  }

  return out.join("");
}
