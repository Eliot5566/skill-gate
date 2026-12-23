import crypto from 'node:crypto';
import { discoverSkills, inspectLocalFleet } from './parser.mjs';
import { scanSkillSecurity, computeTrustScore } from './security.mjs';
import { aggregateTokenBudget, createTokenCounter } from './tokens.mjs';
import { detectCollisions } from './collisions.mjs';

export const VERSION = '0.7.0';

/** What the scan read and what it did not, plus a hash of the content, so a result can be tied to exact files. */
function scanCoverage(skills) {
  const files = skills.flatMap(s => [...s.files, ...(s.variants || []).flatMap(v => v.files)]);
  return {
    files: files.length,
    textFiles: files.filter(f => !f.isBinary && !f.unreadable).length,
    binaryFiles: files.filter(f => f.isBinary).length,
    unreadableFiles: files.filter(f => f.unreadable).length,
    skippedFolders: skills.reduce((n, s) => n + (s.vendoredDirs?.length || 0), 0),
    contentSha256: crypto.createHash('sha256').update(skills.map(s => `${s.relDir}:${s.contentHash}`).sort().join('\n')).digest('hex')
  };
}

/**
 * Run a full skill-gate audit against a local path or the installed local fleet.
 */
export async function scanSkills({
  targetPath = null,
  localOnly = false,
  scope = 'all',
  customFleetDir = null,
  strict = false,
  exact = false,
  dedupByName = false,
  selectedSkills = [],
  honorIgnores = true
} = {}) {
  const startedAt = Date.now();
  const counter = await createTokenCounter({ exact });

  try {
    const fleet = inspectLocalFleet({ scope, customFleetDir });
    let incomingSkills = [];
    let comparisonFleet = fleet.skills;
    let sourceLabel = targetPath || 'local-fleet';

    if (localOnly) {
      incomingSkills = fleet.skills;
      comparisonFleet = [];
      sourceLabel = fleet.searchedPaths.length
        ? fleet.searchedPaths.join(', ')
        : '(no local skills found)';
    } else if (targetPath) {
      incomingSkills = discoverSkills(targetPath, { deduplicateMirrors: true, dedupByName });
      if (selectedSkills.length) {
        // `add --skill x`: only the selected skills get installed, so only they are gated.
        const wanted = new Set(selectedSkills);
        const missing = selectedSkills.filter(n => !incomingSkills.some(s => s.name === n || s.folderName === n));
        if (missing.length) {
          const available = incomingSkills.map(s => s.name).slice(0, 30).join(', ');
          throw new Error(`skill(s) not found in target: ${missing.join(', ')}. Available: ${available}`);
        }
        incomingSkills = incomingSkills.filter(s => wanted.has(s.name) || wanted.has(s.folderName));
      }
    }

    const collapsedMirrors = incomingSkills.reduce((sum, s) => sum + Math.max(0, (s.mirrors || 1) - 1), 0);

    const allFindings = [];
    for (const skill of incomingSkills) {
      // Every copy of a multi-host skill is scanned; a finding repeated verbatim in several copies is reported once.
      const seen = new Set();
      const copies = [{ relDir: skill.relDir, files: skill.files }, ...(skill.variants || [])];
      for (const copy of copies) {
        const view = copy.files === skill.files ? skill : { ...skill, files: copy.files, vendoredDirs: [] };
        for (const f of scanSkillSecurity(view, { honorIgnores })) {
          const inner = f.file.slice(skill.folderName.length + 1);
          const key = `${f.ruleId}::${f.severity}::${inner}::${f.evidence}`;
          if (seen.has(key)) continue;
          seen.add(key);
          // Repo-relative path, used by SARIF so GitHub can map the alert to the file.
          f.path = copy.relDir === '.' ? inner : `${copy.relDir}/${inner}`;
          if (copy !== copies[0]) f.file = `${copy.relDir}/${inner}`;
          allFindings.push(f);
        }
      }
    }

    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
    for (const f of allFindings) {
      if (!f.suppressed && counts[f.severity] !== undefined) {
        counts[f.severity]++;
      }
    }

    const score = computeTrustScore(allFindings);
    const tokens = aggregateTokenBudget(incomingSkills, comparisonFleet, {
      mode: counter.mode,
      countFn: counter.count
    });
    const { collisions, collisionsTotal, highCollisionsTotal, greedyWarnings } = detectCollisions(incomingSkills, comparisonFleet);

    const hasHighCollision = collisions.some(c => c.level === 'HIGH');
    const hasAnyWarning =
      counts.HIGH > 0 ||
      counts.MEDIUM > 0 ||
      collisions.some(c => c.level !== 'INFO') ||
      greedyWarnings.length > 0 ||
      tokens.dataBloatWarnings.length > 0 ||
      // L1 budget: warn when this target alone is very large, or when it pushes the fleet past 5,000 tokens.
      // An already-large fleet is reported in the table but does not turn every scan into WARN.
      tokens.perTurnStartupAdded > 5000 ||
      (tokens.fleetBefore <= 5000 && tokens.fleetAfter > 5000);

    let verdict = 'PASS';
    let exitCode = 0;

    if (counts.CRITICAL > 0) {
      verdict = 'BLOCK';
      exitCode = 2;
    } else if (hasHighCollision || hasAnyWarning) {
      verdict = 'WARN';
      exitCode = strict ? 2 : 1;
    }

    return {
      schemaVersion: '1.1.0',
      version: VERSION,
      durationMs: Date.now() - startedAt,
      target: {
        source: sourceLabel,
        skillsCount: incomingSkills.length,
        collapsedMirrors
      },
      fleetCount: comparisonFleet.length,
      fleetIsTarget: localOnly,
      verdict,
      exitCode,
      score,
      coverage: scanCoverage(incomingSkills),
      summary: { counts, suppressed: allFindings.filter(f => f.suppressed && f.severity !== 'INFO').length },
      findings: allFindings,
      tokens,
      collisions,
      collisionsTotal,
      highCollisionsTotal,
      greedyWarnings,
      visibilityIssues: fleet.visibilityIssues
    };
  } finally {
    counter.dispose?.();
  }
}
