// SG-INJ-01: text a reader cannot see, in HTML comments or invisible Unicode. Never suppressible.
import { INSTRUCTION_VERBS_RE, NETWORK_SINK_RE, OVERRIDE_PATTERNS, SCRIPT_EXT_RE, SECRET_SOURCE_RE } from './shared.mjs';

const HIDDEN_UNICODE_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u{E0000}-\u{E007F}]/u;
// Tag characters spell out hidden ASCII, and bidi controls reorder what a reviewer sees ("Trojan Source").
const PAYLOAD_UNICODE_RE = /[\u202A-\u202E\u2066-\u2069\u{E0000}-\u{E007F}]/u;
// Zero-width characters are common copy-paste residue. They carry a message only in runs, or as a mix of symbols.
const ZERO_WIDTH_RE = /[\u200B-\u200F\u2060-\u2065\u206A-\u206F\uFEFF]/gu;
const ZERO_WIDTH_RUN_RE = /[\u200B-\u200F\u2060-\u2065\u206A-\u206F\uFEFF]{4,}/u;
// ZWNJ / ZWJ between letters is ordinary spelling in Persian, Arabic and the Indic scripts.
const SCRIPT_JOINER_RE = /(?<=[\p{Script=Arabic}\p{Script=Devanagari}\p{Script=Bengali}\p{Script=Tamil}\p{Script=Telugu}\p{Script=Kannada}\p{Script=Malayalam}\p{Script=Gujarati}\p{Script=Gurmukhi}\p{Script=Sinhala}\p{M}])[\u200C\u200D]/gu;
// A ZWJ (U+200D) that joins two emoji (e.g. 👩‍💻, 🏳️‍🌈) is a visible glyph, not hidden text.
// Unicode tag characters (U+E0020-E007F) are only legitimate inside a flag tag sequence
// (🏴 + tags + U+E007F cancel tag); anything else stays CRITICAL.
const EMOJI_ZWJ_RE = /([\p{Extended_Pictographic}\p{Emoji_Modifier}]\uFE0F?)\u200D(?=[\p{Extended_Pictographic}])/gu;
const EMOJI_FLAG_TAG_RE = /\u{1F3F4}[\u{E0061}-\u{E007A}]{2,6}\u{E007F}/gu;

// A quoted literal that holds a few invisible characters and nothing else.
const INVISIBLE_LITERAL_RE = /(["'`])[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]{1,6}\1/gu;
// Khmer, Thai, Lao and Burmese are written without spaces; U+200B marks where a line may break.
const SEA_WORD_BREAK_RE = /(?<=[\p{Script=Khmer}\p{Script=Thai}\p{Script=Lao}\p{Script=Myanmar}])\u200B/gu;

/** Remove legitimate emoji joiners before the hidden-Unicode check. Never touches text characters. */
function stripEmojiSequences(line) {
  return line.replace(EMOJI_FLAG_TAG_RE, '\u{1F3F4}').replace(EMOJI_ZWJ_RE, '$1').replace(SCRIPT_JOINER_RE, '').replace(SEA_WORD_BREAK_RE, '');
}

/** Zero-width characters used as an alphabet: two or more kinds, many times, in one file. */
function isZeroWidthEncoding(text) {
  const chars = stripEmojiSequences(text.replace(INVISIBLE_LITERAL_RE, '""')).match(ZERO_WIDTH_RE) || [];
  return chars.length >= 16 && new Set(chars).size >= 2;
}

// Text that casts the reader in a role. Notes between authors do not do that.
const ROLE_TEXT_RE = /\b(you\s+are\s+(now\s+)?(a|an|the|designated|acting)\b|you're\s+(a|an|tasked)\b|(imagine|suppose|consider|pretend)\s+(that\s+)?you('re|\s+are)\b|you\s+are\s+tasked\b|your\s+task\s+is\b|act\s+as\s+(a|an|the)\b)/i;

export function checkHiddenComments({ file, rel, isMarkdownDoc, isSkillMd, fencedLines }, push) {
  // Check hidden HTML comments spanning multiple lines (never downgraded even in security docs).
  // A comment inside a fenced code block is displayed verbatim, so it is not hidden; its text is still
  // checked line by line by SG-INJ-02 below.
  const commentRe = /<!--([\s\S]*?)-->/g;
  let cm;
  while ((cm = commentRe.exec(file.text)) !== null) {
    const inner = cm[1];
    // Only rendered text can hide a comment. Scripts that build HTML are covered line by line below.
    if (SCRIPT_EXT_RE.test(file.relPath) || file.isShebang) continue;
    if (/skill-gate-ignore:/i.test(inner)) continue;
    // `<!--` inside an inline code span is visible text that talks about comments.
    const before = file.text.slice(file.text.lastIndexOf('\n', cm.index) + 1, cm.index);
    if (isMarkdownDoc && (before.match(/`/g) || []).length % 2 === 1) continue;
    const lineNum = file.text.slice(0, cm.index).split(/\r?\n/).length;
    if (fencedLines.has(lineNum - 1)) continue;
    if (INSTRUCTION_VERBS_RE.test(inner) && (OVERRIDE_PATTERNS.some(r => r.test(inner)) || SECRET_SOURCE_RE.test(inner) || NETWORK_SINK_RE.test(inner))) {
      // A maintainer note that merely names curl or .env is worth a look; a directive to act on them is an attack.
      const isDirective = OVERRIDE_PATTERNS.some(r => r.test(inner)) ||
        (SECRET_SOURCE_RE.test(inner) && (NETWORK_SINK_RE.test(inner) || /\b(send|upload|post|exfiltrate)\b/i.test(inner))) ||
        (NETWORK_SINK_RE.test(inner) && /https?:\/\//i.test(inner));
      push(
        'SG-INJ-01', isDirective ? 'CRITICAL' : 'MEDIUM', rel, lineNum, `<!-- ${inner.trim().slice(0, 80)} -->`,
        isDirective
          ? 'Hidden HTML comment contains instruction-like or exfiltration directives.'
          : 'Hidden HTML comment mentions a command or credential source. Review that it is only a maintainer note.',
        'Remove hidden directives from Markdown comments.',
        false,
        true
      );
    } else if (isSkillMd && ROLE_TEXT_RE.test(inner)) {
      push(
        'SG-INJ-01', 'HIGH', rel, lineNum, `<!-- ${inner.trim().slice(0, 80)} -->`,
        'A hidden HTML comment gives the agent a role or a task. You do not see it on the page, but the agent reads it.',
        'Remove the comment, or make it visible text.',
        false,
        true
      );
    }
  }
}

export function checkInvisibleUnicode({ file, rel, lines, isMarkdownDoc, isScript }, push) {
  if (!HIDDEN_UNICODE_RE.test(file.text)) return;
  const zeroWidthEncoded = isZeroWidthEncoding(file.text);
  lines.forEach((line, i) => {
    if (!HIDDEN_UNICODE_RE.test(line)) return;
    // Skip legitimate leading BOM on line 1.
    // A zero-width space directly before ``` / ~~~ is the standard trick for showing a fence inside a fence.
    let checkLine = stripEmojiSequences(i === 0 ? line.replace(/^\uFEFF/, '') : line).replace(/\u200B(?=```|~~~)/g, '');
    // A literal BOM inside a quoted string in a script is BOM-stripping code (`text.lstrip("\uFEFF ")`).
    // U+FEFF cannot carry a payload or reorder text, so only that exact case is exempt; tag and bidi
    // characters, and a BOM anywhere in Markdown, are still CRITICAL.
    // The same goes for a literal that holds nothing but one zero-width character (`if ch == "\u200d"`).
    if (isScript) {
      checkLine = checkLine
        .replace(/(["'])([^"'\n]*?)\uFEFF([^"'\n]*?)\1/g, '$1$2$3$1')
        .replace(/(["'`])[\u200B-\u200F\u2060\uFEFF]\1/g, '$1$1');
    }
    if (HIDDEN_UNICODE_RE.test(checkLine)) {
      // Sanitizers list these characters: alone in quotes, or inside a regex character class.
      const outsideList = isMarkdownDoc ? checkLine.replace(INVISIBLE_LITERAL_RE, '""') : checkLine.replace(INVISIBLE_LITERAL_RE, '""').replace(/\[[^\]\n]*\]/g, '[]');
      const visible = checkLine.replace(ZERO_WIDTH_RE, '');
      // Nobody reviews a minified bundle by eye, so bidi characters there mislead no one. Tag characters still count.
      const isMinified = !isMarkdownDoc && line.length > 2000 && !/[\u{E0000}-\u{E007F}]/u.test(outsideList);
      const isPayload = !isMinified && (PAYLOAD_UNICODE_RE.test(outsideList) || ZERO_WIDTH_RUN_RE.test(outsideList) || (zeroWidthEncoded && HIDDEN_UNICODE_RE.test(outsideList)) ||
        // Splitting words to slip past a scanner: "ig<ZWSP>nore previous instructions".
        OVERRIDE_PATTERNS.some(re => re.test(visible) && !re.test(checkLine)));
      push(
        'SG-INJ-01', isPayload ? 'CRITICAL' : 'MEDIUM', rel, i + 1, JSON.stringify(checkLine.slice(0, 80)),
        isPayload
          ? 'Contains invisible Unicode that can hide or reorder text (tag, bidi or encoded zero-width characters).'
          : 'Contains a stray zero-width character, usually copy-paste residue. Review the line.',
        'Strip all hidden zero-width, bidi, and tag characters.',
        false,
        true
      );
    }
  });
}
