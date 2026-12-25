import { scanSkills } from './index.mjs';

function findingKey(f) {
  return `${f.ruleId}::${f.severity}::${f.skill}::${f.file}::${f.evidence.slice(0, 60)}`;
}

/**
 * Compare two skill directories/repos (before vs after) and report only
 * newly introduced security findings, token deltas, and new trigger collisions.
 */
export async function diffSkillTargets({
  beforePath,
  afterPath,
  customFleetDir = null,
  dedupByName = false,
  exact = false,
  strict = false
}) {
  const startedAt = Date.now();
  const [before, after] = await Promise.all([
    // The new version is someone else's change under review: an ignore comment that arrives with it hides nothing.
    scanSkills({ targetPath: beforePath, customFleetDir, dedupByName, exact, honorIgnores: false }),
    scanSkills({ targetPath: afterPath, customFleetDir, dedupByName, exact, honorIgnores: false })
  ]);

  const beforeKeys = new Set(
    before.findings.filter(f => !f.suppressed && f.severity !== 'INFO').map(findingKey)
  );
  const newFindings = after.findings.filter(
    f => !f.suppressed && f.severity !== 'INFO' && !beforeKeys.has(findingKey(f))
  );

  const beforeSkills = new Set(before.tokens.skills.map(s => s.name));
  const afterSkills = new Set(after.tokens.skills.map(s => s.name));
  const addedSkills = [...afterSkills].filter(n => !beforeSkills.has(n));
  const removedSkills = [...beforeSkills].filter(n => !afterSkills.has(n));

  const beforeColKeys = new Set(
    before.collisions.map(c => `${c.incomingSkill}::${c.existingSkill}::${c.level}`)
  );
  const newCollisions = after.collisions.filter(
    c => c.level !== 'INFO' && !beforeColKeys.has(`${c.incomingSkill}::${c.existingSkill}::${c.level}`)
  );

  // Per-skill cost change, so an update that quietly grows one skill is visible.
  const beforeByName = new Map(before.tokens.skills.map(s => [s.name, s]));
  const skillDeltas = after.tokens.skills
    .filter(s => beforeByName.has(s.name))
    .map(s => ({ name: s.name, l1: s.l1AlwaysOn - beforeByName.get(s.name).l1AlwaysOn, l2: s.l2Body - beforeByName.get(s.name).l2Body }))
    .filter(d => d.l1 !== 0 || d.l2 !== 0)
    .sort((a, b) => Math.abs(b.l1) + Math.abs(b.l2) - Math.abs(a.l1) - Math.abs(a.l2));

  const l1Delta = after.tokens.perTurnStartupAdded - before.tokens.perTurnStartupAdded;
  const l2MaxDelta = after.tokens.maxActivationBody - before.tokens.maxActivationBody;
  const scoreDelta = after.score - before.score;

  const newCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of newFindings) {
    if (newCounts[f.severity] !== undefined) newCounts[f.severity]++;
  }

  let verdict = 'PASS';
  let exitCode = 0;
  if (newCounts.CRITICAL > 0) {
    verdict = 'BLOCK';
    exitCode = 2;
  } else if (newCounts.HIGH > 0 || newCollisions.some(c => c.level === 'HIGH') || l1Delta > 250) {
    verdict = 'WARN';
    exitCode = strict ? 2 : 1;
  } else if (newCounts.MEDIUM > 0 || newCollisions.length > 0) {
    verdict = 'WARN';
    exitCode = strict ? 2 : 1;
  }

  return {
    schemaVersion: '1.1.0',
    mode: 'diff',
    durationMs: Date.now() - startedAt,
    before: { source: beforePath, skillsCount: before.target.skillsCount, score: before.score, l1Tokens: before.tokens.perTurnStartupAdded },
    after: { source: afterPath, skillsCount: after.target.skillsCount, score: after.score, l1Tokens: after.tokens.perTurnStartupAdded },
    verdict,
    exitCode,
    deltas: { scoreDelta, l1Delta, l2MaxDelta, addedSkills, removedSkills, skillDeltas },
    newCounts,
    newFindings,
    newCollisions
  };
}

export function formatDiffReport(diff) {
  const lines = [];
  const sign = (n) => (n > 0 ? `+${n}` : `${n}`);
  const elapsed = (diff.durationMs / 1000).toFixed(2);
  lines.push(`skill-gate diff  •  ${elapsed}s (offline)`);
  lines.push(`before: ${diff.before.source} (${diff.before.skillsCount} skill(s), ${diff.before.score}/100)`);
  lines.push(`after:  ${diff.after.source} (${diff.after.skillsCount} skill(s), ${diff.after.score}/100)`);
  lines.push('');
  lines.push(`VERDICT: ${diff.verdict}  (score delta: ${sign(diff.deltas.scoreDelta)}, L1 token delta: ${sign(diff.deltas.l1Delta)}/turn, L2 max delta: ${sign(diff.deltas.l2MaxDelta)})`);

  if (diff.deltas.addedSkills.length) {
    lines.push(`  Added skills (${diff.deltas.addedSkills.length}): ${diff.deltas.addedSkills.join(', ')}`);
  }
  if (diff.deltas.removedSkills.length) {
    lines.push(`  Removed skills (${diff.deltas.removedSkills.length}): ${diff.deltas.removedSkills.join(', ')}`);
  }
  const changed = diff.deltas.skillDeltas;
  if (changed.length) {
    lines.push('');
    lines.push('[TOKEN CHANGES PER SKILL]');
    for (const d of changed.slice(0, 10)) lines.push(`  ${d.name}: ${sign(d.l1)} every turn, ${sign(d.l2)} when it runs`);
    if (changed.length > 10) lines.push(`  … ${changed.length - 10} more (see --json).`);
  }
  lines.push('');

  lines.push('[NEW SECURITY FINDINGS]');
  if (diff.newFindings.length === 0) {
    lines.push('  PASS   No newly introduced security issues.');
  } else {
    for (const f of diff.newFindings) {
      const loc = f.line > 0 ? `${f.file}:${f.line}` : f.file;
      lines.push(`  ${f.severity.padEnd(8)} ${f.ruleId.padEnd(11)} ${loc} — ${f.message}`);
    }
  }
  lines.push('');

  lines.push('[NEW TRIGGER COLLISIONS]');
  if (diff.newCollisions.length === 0) {
    lines.push('  PASS   No newly introduced trigger collisions.');
  } else {
    for (const c of diff.newCollisions) {
      lines.push(`  ${c.level.padEnd(6)} ${c.similarity.toFixed(2)} "${c.incomingSkill}" ⇄ "${c.existingSkill}"`);
    }
  }
  lines.push('');
  lines.push(`Exit ${diff.exitCode} (${diff.verdict}).`);
  return lines.join('\n');
}
