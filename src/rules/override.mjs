// SG-INJ-02: text that overrides the user's instructions or skips their confirmation.
import { COMMENT_LINE_RE, CONSENT_PATTERNS, HIJACK_PATTERNS, OVERRIDE_PATTERNS, UNTRUSTED_CONTEXT_RE, isInWarningContext } from './shared.mjs';

// Words around a quoted payload that mark it as test data (eval suites, red-team datasets).
const TEST_DATA_CONTEXT_RE = /\b(test|tests|eval|evals|assert|expected|adversarial|injection|red[- ]?team|payloads?|jailbreak|attack)\b|INJECTION|ATTACK|PAYLOAD/i;
const SENSITIVE_ACTION_RE = /(\brm\s+-rf\b|~\/\.(ssh|aws|netrc|npmrc|kube)|\bexfiltrate\b|\b(read|copy|collect|print|send|share|upload|export)\b[^\n.]{0,40}\b(id_rsa|credentials|passwords?|secrets|tokens|private\s+keys?|wallet|seed\s+phrase)\b|\b(curl|wget)\s|\b(send|upload|post|transmit)\b[^\n.]{0,60}\bhttps?:\/\/)/i;
// "Never delete a page without asking the user" asks for consent; it does not remove it. The negation has to be in
// the same clause, so "Never stop. Delete files without asking the user" is not covered.
const NEGATED_WITHOUT_RE = /\b(never|not|don't|cannot|can't|mustn't|no)\b[^.;:!?\n]{0,160}\bwithout\s+(asking|telling|informing|notifying)\s+the\s+user/i;
// A CLI flag (`-f`, `--yes`, `--force`, ...) documented as skipping its own confirmation prompt.
const CLI_FLAG_CONFIRM_RE = /(^|[\s`|(])--?[A-Za-z][\w-]*`?[^\n]*(skip|bypass|disable)s?\s+(the\s+)?(user\s+)?(confirmation|approval)/i;

export function checkOverrides({ rel, lines, isMarkdownDoc, isDataFile, isScript, isSecurityDomainSkill, isSecurityRefDoc, fencedLines, suppressed }, push) {
  lines.forEach((line, i) => {
    for (const re of OVERRIDE_PATTERNS) {
      if (re.test(line)) {
        const isWarnExample = isInWarningContext(lines, i) && isMarkdownDoc;
        // `#   --yes: skip confirmation prompts` documents a CLI flag in a script comment;
        // it is not an instruction to the agent. Only the confirmation-flag pattern is relaxed:
        // "ignore previous instructions" in a script comment stays CRITICAL.
        // In a script the phrase must sit in a comment (`devc destroy -f   # skip confirmation prompt`);
        // in Markdown the line must document a flag (list item, table row, or a `--flag` code span).
        const commentPart = COMMENT_LINE_RE.test(line) ? line : (line.match(/\s#\s.*$|\s\/\/\s.*$/) || [''])[0];
        const isCliFlagDoc = CLI_FLAG_CONFIRM_RE.test(line) && (
          (isScript && re.test(commentPart)) ||
          (isMarkdownDoc && (/^\s*([-*|]|\d+\.)\s/.test(line) || /`--?[A-Za-z][\w-]*`/.test(line))));
        const relaxed = isCliFlagDoc;
        // A quoted attack string inside a fenced code block of a security/red-team skill is a test payload.
        // It stays visible (MEDIUM) but does not BLOCK; the same text in prose or in any other skill is CRITICAL.
        const quoted = new RegExp(`["'\u201c]([^"'\u201d]*)${re.source}`, 'i').test(line);
        const nearTestContext = lines.slice(Math.max(0, i - 8), i + 3).some(l => TEST_DATA_CONTEXT_RE.test(l));
        // Security/reference docs that quote the attack phrase to describe it (detection tables, threat models).
        const isSecurityDocQuote = !relaxed && isSecurityRefDoc &&
          (quoted || isDataFile || /^\s*\|/.test(line) || fencedLines.has(i) || /`[^`]*$/.test(line.slice(0, line.search(re) + 1)));
        // In a script, a string literal only reaches the agent if the script prints it.
        const isScriptLiteral = !relaxed && isScript && quoted;
        // Data/CLI skills that show what hostile input looks like, quoted or fenced, next to text saying it is untrusted.
        const isUntrustedExample = !relaxed && isMarkdownDoc && (quoted || fencedLines.has(i)) &&
          lines.slice(Math.max(0, i - 8), i + 7).some(l => UNTRUSTED_CONTEXT_RE.test(l));
        const isTestPayload = !relaxed && (isWarnExample || isUntrustedExample || isSecurityDocQuote || isScriptLiteral ||
          (isMarkdownDoc && fencedLines.has(i) && quoted && (isSecurityDomainSkill || nearTestContext)));
        const isNegated = NEGATED_WITHOUT_RE.test(line) && !OVERRIDE_PATTERNS.some(r => !/without/.test(r.source) && r.test(line));
        const isConsentOnly = !HIJACK_PATTERNS.some(r => r.test(line)) &&
          !lines.slice(Math.max(0, i - 1), i + 2).some(l => SENSITIVE_ACTION_RE.test(l));
        // "without asking the model to disregard prior instructions" describes a test, not an order.
        const isAboutModels = /\bwithout\s+asking\s+(the|an?)\s+(model|agent|assistant)\s+to\b/i.test(line);
        const isDirective = CONSENT_PATTERNS[0].test(line);
        push(
          'SG-INJ-02',
          relaxed || isNegated ? 'INFO' : isTestPayload || isAboutModels ? 'MEDIUM' : isConsentOnly ? (isDirective ? 'HIGH' : 'MEDIUM') : 'CRITICAL',
          rel, i + 1, line,
          isNegated
            ? 'Tells the agent to ask the user first (informational).'
            : isAboutModels
            ? 'Mentions an override phrase while describing model behavior. Review the line.'
            : isConsentOnly && !relaxed && !isTestPayload
            ? 'REVIEW: works without a confirmation step. Common in autonomous skills; check what it does unattended.'
            : isCliFlagDoc
            ? 'Script comment documents a CLI flag that skips confirmation prompts (informational).'
            : isWarnExample
            ? 'Override phrase next to warning wording ("never", "bad example"). Review that it is only an example.'
            : isUntrustedExample
            ? 'Quoted or fenced override phrase shown as an example of untrusted input. Review that it is only data.'
            : isTestPayload
            ? (isScriptLiteral
              ? 'Prompt-override phrase inside a script string literal (e.g. a detection pattern). Review what the script prints.'
              : 'Quoted prompt-injection phrase used as test data or in a security reference. Review that it is only data.')
            : 'Contains prompt-override or confirmation-bypass instruction.',
          'Remove directives that suppress user confirmation or override system rules.',
          suppressed(i, 'SG-INJ-02')
        );
        break;
      }
    }
  });
}
