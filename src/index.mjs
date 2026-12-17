import { discoverSkills, inspectLocalFleet } from './parser.mjs';
import { scanSkillSecurity, computeTrustScore } from './security.mjs';
import { aggregateTokenBudget, createTokenCounter } from './tokens.mjs';
import { detectCollisions } from './collisions.mjs';

export const VERSION = '0.3.0';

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
  dedupByName = false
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
    }

    const collapsedMirrors = incomingSkills.reduce((sum, s) => sum + Math.max(0, (s.mirrors || 1) - 1), 0);

    const allFindings = [];
    for (const skill of incomingSkills) {
      allFindings.push(...scanSkillSecurity(skill));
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
    const { collisions, greedyWarnings } = detectCollisions(incomingSkills, comparisonFleet);

    const hasHighCollision = collisions.some(c => c.level === 'HIGH');
    const hasAnyWarning =
      counts.HIGH > 0 ||
      counts.MEDIUM > 0 ||
      collisions.length > 0 ||
      greedyWarnings.length > 0 ||
      tokens.dataBloatWarnings.length > 0 ||
      tokens.fleetAfter > 5000;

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
      verdict,
      exitCode,
      score,
      summary: { counts },
      findings: allFindings,
      tokens,
      collisions,
      greedyWarnings,
      visibilityIssues: fleet.visibilityIssues
    };
  } finally {
    counter.dispose?.();
  }
}
