import path from 'node:path';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';

const L3_DATA_BLOAT_THRESHOLD = 25000;
// Claude Code truncates description + when_to_use at 1,536 characters in the always-on skill listing.
export const LISTING_CHAR_CAP = 1536;

/**
 * Listing budget as Claude Code 2.1.357 applies it, measured from the requests it sends
 * (captured the way src/measure.mjs does). The documented 1% of the context window came out at about 3 characters
 * per token. Claude Code's own skills use about 5,400 characters and keep their descriptions, so at 200K there
 * is no room left: even one added skill with a 59-character description was listed by name only.
 */
export const CLAUDE_LISTING = {
  measuredWith: '2.1.357',
  builtInChars: 5400,
  budgetChars: { '200K': 5300, '1M': 29300 }
};

const isLetter = c => (c >= 97 && c <= 122) || (c >= 65 && c <= 90);
const isDigit = c => c >= 48 && c <= 57;
const isCjk = c => (c >= 0x3040 && c <= 0x30ff) || (c >= 0x3400 && c <= 0x4dbf) || (c >= 0x4e00 && c <= 0x9fff) ||
  (c >= 0xf900 && c <= 0xfaff) || (c >= 0xac00 && c <= 0xd7af);
const OTHER_SPACE_RE = /\s/;

/**
 * Zero-dependency offline token estimator for mixed Markdown, code and CJK, calibrated against
 * tiktoken o200k_base on ~6,000 skill files from 19 public skill repos (median error about 1-5%
 * per file; see scripts/token-accuracy.mjs). Claude's own tokenizer is not public and usually counts
 * somewhat more, so treat numbers as estimates and use --exact for o200k_base counts.
 */
export function estimateTokens(text) {
  if (!text) return 0;
  // One pass over the characters. Each branch is how a BPE tokenizer typically splits that kind of text.
  let n = 0;
  const end = text.length;
  let i = 0;
  while (i < end) {
    const c = text.charCodeAt(i);
    const start = i++;
    if (isLetter(c)) {
      // A word (with its leading space) is one token up to about 7 letters and grows slowly after that.
      while (i < end && isLetter(text.charCodeAt(i))) i++;
      n += i - start <= 7 ? 1 : 1 + (i - start - 7) / 5;
    } else if (isDigit(c)) {
      while (i < end && isDigit(text.charCodeAt(i))) i++;
      n += Math.ceil((i - start) / 3);
    } else if (c === 10) {
      while (i < end && text.charCodeAt(i) === 10) i++;
      n += 1;
    } else if (c === 32 || c === 9) {
      // Indentation is cheap, and a single space belongs to the next word.
      while (i < end && (text.charCodeAt(i) === 32 || text.charCodeAt(i) === 9)) i++;
      if (i - start >= 2) n += 0.3;
    } else if (isCjk(c)) {
      n += 0.8;
    } else if (c < 128 ? c > 13 || c < 9 : !OTHER_SPACE_RE.test(text[start])) {
      n += 0.6; // punctuation and symbols
    }
  }
  return Math.max(1, Math.round(n));
}

async function importTiktoken() {
  try {
    return await import('tiktoken');
  } catch {
    // Under npx the package lives in the npx cache, so also look in the current project's node_modules.
    const req = createRequire(path.join(process.cwd(), 'noop.js'));
    return import(pathToFileURL(req.resolve('tiktoken')).href);
  }
}

/**
 * Optional exact tokenizer loader (--exact). Loads tiktoken (o200k_base) from skill-gate's own install or
 * the current project; falls back to the zero-dependency estimator when unavailable.
 */
export async function createTokenCounter({ exact = false } = {}) {
  if (!exact) {
    return { mode: 'estimated', count: estimateTokens };
  }
  try {
    const mod = await importTiktoken();
    const tiktoken = mod.get_encoding ? mod : mod.default;
    const enc = tiktoken.get_encoding('o200k_base');
    return {
      mode: 'exact:o200k_base',
      count: (text) => (text ? enc.encode(text).length : 0),
      dispose: () => enc.free?.()
    };
  } catch {
    return {
      mode: 'estimated (tiktoken not installed)',
      count: estimateTokens
    };
  }
}

/** Fields that L1 counts, as Claude Code builds its always-on skill listing. */
export const L1_COUNTED_FIELDS = 'name + description + when_to_use';

/**
 * Codex's extension and discovery catalogs show `metadata.short-description` from the SKILL.md
 * frontmatter in place of the full description when a skill sets it (its core catalog keeps the
 * full description). Returns the trimmed text, or '' when the skill sets none.
 */
export function codexShortDescription(skill) {
  const meta = skill.frontmatter && skill.frontmatter.metadata;
  const v = meta && typeof meta === 'object' ? meta['short-description'] : '';
  return typeof v === 'string' ? v.trim() : '';
}

/** Text that sits in the always-on skill listing (what L1 measures). */
export function listingText(skill) {
  const combined = [skill.description, skill.whenToUse].filter(Boolean).join(' - ');
  return combined.length > LISTING_CHAR_CAP ? `${combined.slice(0, LISTING_CHAR_CAP - 1)}…` : combined;
}

/** The line Claude Code sends for one skill: "- name: description - when_to_use". */
function listingRow(skill, text) {
  return `- ${skill.name}: ${text}\n`;
}

/**
 * Compute 3-layer progressive disclosure token footprint for a single skill.
 * listingOnly skips the body and the other files: installed skills matter only for the always-on listing.
 */
export function measureSkillTokens(skill, countFn = estimateTokens, { listingOnly = false } = {}) {
  // disable-model-invocation: true keeps the description out of context (user-invoked only).
  const l1Metadata = skill.disableModelInvocation
    ? 0
    : countFn(listingRow(skill, listingText(skill)));
  const shortDescription = codexShortDescription(skill);
  // Same row as L1, with the short description in place of description + when_to_use.
  const l1CodexShort = shortDescription && !skill.disableModelInvocation
    ? countFn(listingRow(skill, shortDescription))
    : null;
  const l2Body = listingOnly ? 0 : countFn(skill.body);

  let l3Total = 0;
  let l3LargestFile = null;
  let deepReferenceChains = 0;
  const dataBloatWarnings = [];

  for (const file of listingOnly ? [] : skill.files) {
    if (file.relPath === (skill.skillMdFile || 'SKILL.md') || file.isBinary || file.unreadable) continue;
    const tokens = countFn(file.text);
    const isScript = file.relPath.startsWith('scripts/') || /\.(py|sh|mjs|js|ts)$/.test(file.relPath);
    const fullRel = `${skill.folderName}/${file.relPath}`;
    l3Total += tokens;

    if (!l3LargestFile || tokens > l3LargestFile.tokens) {
      l3LargestFile = {
        file: fullRel,
        tokens,
        mode: isScript ? 'execute-only (stdout enters context)' : 'read-on-demand'
      };
    }

    if (tokens > L3_DATA_BLOAT_THRESHOLD) {
      dataBloatWarnings.push({
        ruleId: 'L3-DATA-BLOAT',
        file: fullRel,
        tokens,
        message: `Oversized L3 file (${tokens.toLocaleString('en-US')} tokens) — query via script only, never Read directly into context.`
      });
    }

    if (file.relPath.startsWith('references/') && file.relPath.endsWith('.md')) {
      if (/\.\.\/|references\//i.test(file.text)) {
        deepReferenceChains++;
      }
    }
  }

  return {
    name: skill.name,
    l1AlwaysOn: l1Metadata,
    listingChars: skill.disableModelInvocation ? 0 : listingRow(skill, listingText(skill)).length,
    l1Fields: L1_COUNTED_FIELDS,
    l1CodexShort,
    l2Body,
    l3Total,
    l3LargestFile,
    dataBloatWarnings,
    deepReferenceChains,
    l1Status: l1Metadata > 200 ? 'HIGH' : l1Metadata > 120 ? 'WARN' : 'OK',
    l2Status: l2Body > 5000 ? 'HIGH' : l2Body > 2500 ? 'WARN' : 'OK'
  };
}

export function aggregateTokenBudget(incomingSkills, fleetSkills = [], { mode = 'estimated', countFn = estimateTokens } = {}) {
  const incomingDetails = incomingSkills.map(s => measureSkillTokens(s, countFn));
  const fleetDetails = fleetSkills.map(s => measureSkillTokens(s, countFn, { listingOnly: true }));

  // Installed skills that Claude Code does not load (.agents/skills without a .claude copy, ~/.codex/skills)
  // cost nothing in a Claude Code session; they are reported separately as otherAgentsL1.
  const isOther = s => s.claudeVisible === false;
  const perTurnStartupAdded = incomingDetails.reduce((sum, d, i) => sum + (isOther(incomingSkills[i]) ? 0 : d.l1AlwaysOn), 0);
  const fleetBefore = fleetDetails.reduce((sum, d, i) => sum + (isOther(fleetSkills[i]) ? 0 : d.l1AlwaysOn), 0);
  const otherAgentsL1 =
    fleetDetails.reduce((sum, d, i) => sum + (isOther(fleetSkills[i]) ? d.l1AlwaysOn : 0), 0) +
    incomingDetails.reduce((sum, d, i) => sum + (isOther(incomingSkills[i]) ? d.l1AlwaysOn : 0), 0);
  // Installing a skill that is already installed under the same name replaces it rather than adding to it.
  const incomingNames = new Set(incomingDetails.map(s => s.name));
  const replacedDetails = fleetDetails.filter((d, i) => incomingNames.has(d.name) && !isOther(fleetSkills[i]));
  const replaced = replacedDetails.reduce((sum, d) => sum + d.l1AlwaysOn, 0);
  const fleetAfter = fleetBefore - replaced + perTurnStartupAdded;

  const chars = (details, skills) => details.reduce((sum, d, i) => sum + (isOther(skills[i]) ? 0 : d.listingChars), 0);
  const charsAdded = chars(incomingDetails, incomingSkills);
  const charsBefore = chars(fleetDetails, fleetSkills);
  const charsAfter = charsBefore - replacedDetails.reduce((sum, d) => sum + d.listingChars, 0) + charsAdded;
  const room = Object.fromEntries(Object.entries(CLAUDE_LISTING.budgetChars)
    .map(([window, budget]) => [window, Math.max(0, budget - CLAUDE_LISTING.builtInChars)]));
  const maxActivationBody = incomingDetails.reduce((max, s) => Math.max(max, s.l2Body), 0);
  const avgActivationBody = incomingDetails.length
    ? Math.round(incomingDetails.reduce((sum, s) => sum + s.l2Body, 0) / incomingDetails.length)
    : 0;

  // Codex short-description variant: only for incoming skills that set metadata.short-description.
  const shortSkills = incomingDetails.filter(d => d.l1CodexShort !== null);
  const codexShortDescription = shortSkills.length
    ? {
        skills: shortSkills.length,
        fullL1: shortSkills.reduce((sum, d) => sum + d.l1AlwaysOn, 0),
        shortL1: shortSkills.reduce((sum, d) => sum + d.l1CodexShort, 0)
      }
    : null;

  let maxRef = null;
  const dataBloatWarnings = [];
  for (const s of incomingDetails) {
    if (s.l3LargestFile && (!maxRef || s.l3LargestFile.tokens > maxRef.tokens)) {
      maxRef = s.l3LargestFile;
    }
    dataBloatWarnings.push(...s.dataBloatWarnings);
  }

  return {
    mode,
    l1Fields: L1_COUNTED_FIELDS,
    codexShortDescription,
    perTurnStartupAdded,
    fleetBefore,
    otherAgentsL1,
    fleetAfter,
    // What Claude Code can show of the listing, by context window (see CLAUDE_LISTING).
    listing: {
      charsAdded,
      charsBefore,
      charsAfter,
      roomChars: room,
      fits: Object.fromEntries(Object.entries(room).map(([window, r]) => [window, charsAfter <= r])),
      measuredWith: `Claude Code ${CLAUDE_LISTING.measuredWith}`
    },
    avgActivationBody,
    maxActivationBody,
    maxReferenceFile: maxRef ? maxRef.tokens : 0,
    maxReferenceDetail: maxRef,
    dataBloatWarnings,
    skills: incomingDetails
  };
}
