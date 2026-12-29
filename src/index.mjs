import crypto from 'node:crypto';
import { describeCapabilities } from './capabilities.mjs';
import { discover, selectSkills } from './discovery.mjs';
import { inspectLocalFleet } from './fleet.mjs';
import { scanSkillSecurity, computeTrustScore } from './security.mjs';
import { aggregateTokenBudget, createTokenCounter } from './tokens.mjs';
import { detectCollisions } from './collisions.mjs';

export const VERSION = '0.9.0';

/** What the scan read and what it did not, plus a hash of the content, so a result can be tied to exact files. */
function scanCoverage(skills, gaps) {
  const files = skills.flatMap(s => [s, ...s.variants]).flatMap(s => [...s.files, ...s.vendoredFiles]);
  return {
    files: files.length,
    textFiles: files.filter(f => !f.isBinary && !f.unreadable).length,
    binaryFiles: files.filter(f => f.isBinary).length,
    unreadableFiles: files.filter(f => f.unreadable).length,
    skippedFolders: skills.filter(s => s.vendoredUnread).length,
    missingSubmodules: gaps.map(g => g.path),
    contentSha256: crypto.createHash('sha256').update(skills.flatMap(s => [s, ...s.variants]).map(s => `${s.relDir}:${s.contentHash}`).sort().join('\n')).digest('hex')
  };
}

/**
 * Security findings of one skill. Every copy of a multi-host skill is scanned as a skill of its own, with its own
 * frontmatter; a finding repeated verbatim in several copies is reported once.
 */
function scanAllCopies(skill, honorIgnores) {
  const findings = [];
  const seen = new Set();
  for (const copy of [skill, ...skill.variants]) {
    for (const f of scanSkillSecurity(copy, { honorIgnores })) {
      const inner = f.file.slice(copy.folderName.length + 1);
      const key = `${f.ruleId}::${f.severity}::${inner}::${f.evidence}`;
      if (seen.has(key)) continue;
      seen.add(key);
      // Repo-relative path, used by SARIF so GitHub can map the alert to the file.
      f.path = copy.relDir === '.' ? inner : `${copy.relDir}/${inner}`;
      if (copy !== skill) f.file = `${copy.relDir}/${inner}`;
      findings.push(f);
    }
  }
  return findings;
}

/** A submodule that was not fetched where an installer looks for skills: the installer fetches it, we did not see it. */
function gapFindings(gaps) {
  return gaps.filter(g => g.relevant).map(g => ({
    ruleId: 'SG-SCOPE-01', severity: 'MEDIUM', skill: '', file: g.path, path: g.path, line: 0, evidence: 'git submodule',
    message: 'This folder is a git submodule that is not in this copy, so the skills in it were not scanned.',
    remediation: 'Run `git submodule update --init`, then scan again.', suppressed: false
  }));
}

/** Run a full skill-gate audit against a local path or the installed local fleet, and return the report. */
export async function scanSkills(options) {
  return (await runScan(options)).report;
}

/**
 * The same audit, returning { report, skills } for callers that go on to work with the scanned skills.
 * @param {object} [options]
 * @param {string} [options.targetPath] local folder to scan
 * @param {boolean} [options.localOnly] audit the installed skills instead of a target
 * @param {string[]} [options.selectedSkills] scan only these skills of the target
 * @param {boolean} [options.honorIgnores] false when the target is someone else's: its ignore comments count for nothing
 * @param {string} [options.linkRoot] root of the clone that holds the target; links are followed inside it only
 */
export async function runScan({
  targetPath = null,
  localOnly = false,
  scope = 'all',
  customFleetDir = null,
  strict = false,
  exact = false,
  dedupByName = false,
  selectedSkills = [],
  honorIgnores = true,
  linkRoot = null
} = {}) {
  const startedAt = Date.now();
  const counter = await createTokenCounter({ exact });

  try {
    const fleet = inspectLocalFleet({ scope, customFleetDir });
    let incomingSkills = [];
    let gaps = [];
    let comparisonFleet = fleet.skills;
    let sourceLabel = targetPath || 'local-fleet';

    if (localOnly) {
      incomingSkills = fleet.skills;
      comparisonFleet = [];
      sourceLabel = fleet.searchedPaths.length
        ? fleet.searchedPaths.join(', ')
        : '(no local skills found)';
    } else if (targetPath) {
      const found = discover(targetPath, { dedupByName, linkRoot, followOutside: !linkRoot });
      // `--skill x`: only the selected skills would be installed, so only they are judged.
      incomingSkills = selectSkills(found.skills, selectedSkills);
      gaps = found.gaps;
    }

    const collapsedMirrors = incomingSkills.reduce((sum, s) => sum + Math.max(0, (s.mirrors || 1) - 1), 0);

    const allFindings = [...incomingSkills.flatMap(s => scanAllCopies(s, honorIgnores)), ...gapFindings(gaps)];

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
    } else if (hasAnyWarning) {
      verdict = 'WARN';
      exitCode = strict ? 2 : 1;
    }

    const report = {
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
      coverage: scanCoverage(incomingSkills, gaps),
      capabilities: describeCapabilities(incomingSkills),
      summary: { counts, suppressed: allFindings.filter(f => f.suppressed && f.severity !== 'INFO').length },
      findings: allFindings,
      tokens,
      collisions,
      collisionsTotal,
      highCollisionsTotal,
      greedyWarnings,
      visibilityIssues: fleet.visibilityIssues
    };
    return { report, skills: incomingSkills };
  } finally {
    counter.dispose?.();
  }
}
