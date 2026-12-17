const HOST_WRAPPER_OVERHEAD_TOKENS = 18;
const CJK_RE = /[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\uac00-\ud7af]/g;
const L3_DATA_BLOAT_THRESHOLD = 25000;

/**
 * Zero-dependency offline token estimator tailored for mixed code, Markdown, and CJK.
 * Roughly within ~8% of modern BPE tokenizers (cl100k_base / o200k_base).
 */
export function estimateTokens(text) {
  if (!text) return 0;
  const cjkMatches = text.match(CJK_RE);
  const cjkCount = cjkMatches ? cjkMatches.length : 0;
  const nonCjk = cjkCount > 0 ? text.replace(CJK_RE, '') : text;
  const asciiTokens = Math.ceil(nonCjk.length / 3.8);
  const cjkTokens = Math.ceil(cjkCount * 1.15);
  return asciiTokens + cjkTokens;
}

/**
 * Optional exact tokenizer loader (--exact). Attempts to load tiktoken if installed locally;
 * falls back gracefully to the zero-dependency estimator when unavailable.
 */
export async function createTokenCounter({ exact = false } = {}) {
  if (!exact) {
    return { mode: 'estimated', count: estimateTokens };
  }
  try {
    const tiktoken = await import('tiktoken');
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

/**
 * Compute 3-layer progressive disclosure token footprint for a single skill.
 */
export function measureSkillTokens(skill, countFn = estimateTokens) {
  const l1Metadata = countFn(skill.name) + countFn(skill.description) + HOST_WRAPPER_OVERHEAD_TOKENS;
  const l2Body = countFn(skill.body);

  let l3Total = 0;
  let l3LargestFile = null;
  let deepReferenceChains = 0;
  const dataBloatWarnings = [];

  for (const file of skill.files) {
    if (file.relPath === 'SKILL.md' || file.isBinary) continue;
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
  const fleetDetails = fleetSkills.map(s => measureSkillTokens(s, countFn));

  const perTurnStartupAdded = incomingDetails.reduce((sum, s) => sum + s.l1AlwaysOn, 0);
  const fleetBefore = fleetDetails.reduce((sum, s) => sum + s.l1AlwaysOn, 0);
  const fleetAfter = fleetBefore + perTurnStartupAdded;
  const maxActivationBody = incomingDetails.reduce((max, s) => Math.max(max, s.l2Body), 0);
  const avgActivationBody = incomingDetails.length
    ? Math.round(incomingDetails.reduce((sum, s) => sum + s.l2Body, 0) / incomingDetails.length)
    : 0;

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
    perTurnStartupAdded,
    fleetBefore,
    fleetAfter,
    avgActivationBody,
    maxActivationBody,
    maxReferenceFile: maxRef ? maxRef.tokens : 0,
    maxReferenceDetail: maxRef,
    dataBloatWarnings,
    skills: incomingDetails
  };
}
