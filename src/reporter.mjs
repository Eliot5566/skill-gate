import { formatCapabilities } from './capabilities.mjs';

const ANSI = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  yellow: '\x1b[33m',
  green: '\x1b[32m',
  cyan: '\x1b[36m'
};

const MAX_SKILL_ROWS = 10;

function c(color, text, useColor) {
  return useColor ? `${ANSI[color]}${text}${ANSI.reset}` : text;
}

function fmtNum(n) {
  return Number(n || 0).toLocaleString('en-US');
}

function padRight(str, len) {
  const s = String(str);
  return s.length >= len ? s : s + ' '.repeat(len - s.length);
}

/** The matched text comes from an untrusted file: spell out characters that could hide text or control the terminal. */
export function safeEvidence(text, max = 110) {
  const shown = [...String(text || '').trim()].slice(0, max)
    .map(ch => (/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Co}]/u.test(ch) && ch !== '\t' ? `<U+${ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}>` : ch)).join('');
  return shown.length > max * 2 ? `${shown.slice(0, max * 2)}…` : shown;
}

/** One plain-language line under the verdict: what the result means and what to do next. */
export function verdictHint(report) {
  if (report.verdict === 'BLOCK') {
    return '→ Do not install. A CRITICAL finding below matches a known attack pattern (see file:line).';
  }
  if (report.verdict === 'WARN') {
    return '→ Review before installing. HIGH means "read this file", not "malware"; collisions mean skills may fight over the same requests.';
  }
  return report.target.skillsCount > 0
    ? report.summary.counts.LOW > 0
      ? '→ No known attack pattern found, only LOW spec notes. A static scan cannot prove a skill is safe.'
      : '→ No known attack pattern found. That is not proof of safety: attacks written as ordinary-looking advice get past any pattern scan. With --ai-review your own Claude reads the skill for those.'
    : '→ Nothing to report.';
}

/**
 * Render human-readable terminal report.
 */
export function formatTerminalReport(report, { useColor = process.stdout.isTTY } = {}) {
  const lines = [];
  const elapsed = (report.durationMs / 1000).toFixed(2);
  const mirrorNote = report.target.collapsedMirrors > 0
    ? `, ${report.target.collapsedMirrors} per-host cop${report.target.collapsedMirrors === 1 ? 'y' : 'ies'} folded`
    : '';
  lines.push(
    `${c('bold', `skill-gate v${report.version}`, useColor)}  •  scanned ${report.target.skillsCount} skill(s)${mirrorNote} (${elapsed}s, ${report.target.cloned ? 'git clone + local analysis' : 'offline'})`
  );
  lines.push(`target: ${report.target.source}`);
  lines.push('');

  const verdictColor =
    report.verdict === 'BLOCK' ? 'red' :
    report.verdict === 'WARN' ? 'yellow' : 'green';
  const verdictIcon =
    report.verdict === 'BLOCK' ? '✖ BLOCK' :
    report.verdict === 'WARN' ? '⚠ WARN' : '✔ PASS';

  const counts = report.summary.counts;
  lines.push(
    `${c('bold', 'VERDICT:', useColor)} ${c(verdictColor, verdictIcon, useColor)}  ` +
    `(Score: ${c('bold', `${report.score}/100`, useColor)}  •  ` +
    `${counts.CRITICAL} critical, ${counts.HIGH} high, ${counts.MEDIUM} medium, ${counts.LOW} low)`
  );
  lines.push(`  ${c('dim', verdictHint(report), useColor)}`);
  lines.push('');

  // [1] SECURITY
  lines.push(c('bold', '[1] SECURITY', useColor));
  const visibleFindings = report.findings.filter(f => !f.suppressed && f.severity !== 'INFO');
  if (visibleFindings.length === 0) {
    lines.push(`  ${c('green', 'PASS', useColor)}   No active security issues detected.`);
  } else {
    const order = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
    visibleFindings.sort((a, b) => (order[a.severity] ?? 9) - (order[b.severity] ?? 9));
    for (const f of visibleFindings) {
      const sevColor =
        f.severity === 'CRITICAL' ? 'red' :
        f.severity === 'HIGH' ? 'red' :
        f.severity === 'MEDIUM' ? 'yellow' : 'dim';
      const loc = f.line > 0 ? `${f.file}:${f.line}` : f.file;
      lines.push(`  ${c(sevColor, padRight(f.severity, 8), useColor)} ${padRight(f.ruleId, 11)} ${loc}`);
      lines.push(`           ${f.message}`);
      if (f.evidence) lines.push(`           ${c('dim', `Found: ${safeEvidence(f.evidence)}`, useColor)}`);
      if (f.remediation) {
        lines.push(`           ${c('dim', `→ ${f.remediation}`, useColor)}`);
      }
    }
  }
  if (report.capabilities) {
    for (const line of formatCapabilities(report.capabilities)) lines.push(`  ${safeEvidence(line, 600)}`);
  }
  if (report.aiReview) {
    const ai = report.aiReview;
    lines.push(`  AI review: ${ai.skills - ai.failed} of ${ai.skills} skill(s) read by ${ai.model || 'Claude'}, ${ai.findings} finding(s), ${fmtNum(ai.tokens)} tokens used${ai.filesNotRead ? `, ${fmtNum(ai.filesNotRead)} file(s) not read (binary or too large)` : ''}.`);
    lines.push(`  ${c('dim', 'It can miss things and be wrong. It only adds findings: it never removes one or turns a warning into a pass.', useColor)}`);
  }
  const cov = report.coverage;
  if (cov) {
    const notRead = [
      cov.binaryFiles ? `${fmtNum(cov.binaryFiles)} binary file(s) checked by type only` : '',
      cov.unreadableFiles ? `${fmtNum(cov.unreadableFiles)} file(s) not read (links out of the skill, or files that could not be opened)` : '',
      cov.skippedFolders ? `${fmtNum(cov.skippedFolders)} dependency folder(s) not fully read` : '',
      cov.missingSubmodules?.length ? `${fmtNum(cov.missingSubmodules.length)} git submodule(s) not present` : ''
    ].filter(Boolean);
    lines.push(`  ${c('dim', `Read ${fmtNum(cov.textFiles)} of ${fmtNum(cov.files)} files${notRead.length ? ` (${notRead.join(', ')})` : ''}. Content hash ${cov.contentSha256.slice(0, 12)}${cov.commit ? `, commit ${cov.commit.slice(0, 12)}` : ''}.`, useColor)}`);
  }
  if (counts.INFO > 0) {
    lines.push(`  ${c('dim', `${counts.INFO} informational note(s) not shown (listed in --json).`, useColor)}`);
  }
  if (report.summary.suppressed > 0) {
    lines.push(`  ${c('yellow', `${report.summary.suppressed} finding(s) hidden by skill-gate-ignore comments inside the scanned files (listed in --json).`, useColor)}`);
  }
  lines.push('');

  // [2] TOKEN COST
  const t = report.tokens;
  const installed = report.fleetIsTarget; // --local-only: the target is what is already installed
  lines.push(c('bold', `[2] TOKEN COST${installed ? '' : ', BEFORE AND AFTER INSTALL'}  (${t.mode})`, useColor));
  const l1Badge = t.fleetAfter > 5000 ? '🔴 (very high)' : t.fleetAfter > 2500 ? '🟡 (high)' : '🟢';
  const l2Badge = t.maxActivationBody > 5000 ? '🔴 (>5k spec)' : t.maxActivationBody > 2500 ? '🟡' : '🟢';
  if (installed) {
    lines.push(`  ${padRight('L1 In context every turn', 28)} ${fmtNum(t.fleetAfter)} ${l1Badge}`);
  } else {
    const pctUp = t.fleetBefore > 0 ? ` (${t.fleetAfter >= t.fleetBefore ? '+' : ''}${Math.round((t.fleetAfter / t.fleetBefore - 1) * 100)}%)` : '';
    lines.push(`  ${padRight('', 28)} ${padRight('Before', 9)} ${padRight('Change', 9)} After`);
    const change = t.fleetAfter - t.fleetBefore;
    lines.push(
      `  ${padRight('L1 In context every turn', 28)} ${padRight(fmtNum(t.fleetBefore), 9)} ${padRight(`${change >= 0 ? '+' : ''}${fmtNum(change)}`, 9)} ${fmtNum(t.fleetAfter)}${pctUp} ${l1Badge}`
    );
  }
  lines.push(`  ${padRight('L2 Added when a skill runs', 28)} avg ${fmtNum(t.avgActivationBody)}, max ${fmtNum(t.maxActivationBody)} ${l2Badge}`);
  if (t.maxReferenceDetail) {
    const l3Badge = t.maxReferenceDetail.tokens > 25000 ? '🔴 (L3-DATA-BLOAT)' : t.maxReferenceDetail.tokens > 8000 ? '🟡 (split recommended)' : '🟢';
    lines.push(`  ${padRight('L3 Largest file it can read', 28)} ${fmtNum(t.maxReferenceDetail.tokens)}  ${t.maxReferenceDetail.file} ${l3Badge}`);
  }
  lines.push('');
  const bySize = [...t.skills].sort((a, b) => (b.l1AlwaysOn + b.l2Body) - (a.l1AlwaysOn + a.l2Body));
  const nameWidth = Math.min(40, Math.max(5, ...bySize.slice(0, MAX_SKILL_ROWS).map(s => s.name.length)));
  if (bySize.length) {
    lines.push(`  ${padRight('Skill', nameWidth)}  ${padRight('Every turn', 11)} ${padRight('When it runs', 13)} Its other files, if read`);
    for (const s of bySize.slice(0, MAX_SKILL_ROWS)) {
      const name = s.name.length > nameWidth ? `${s.name.slice(0, nameWidth - 1)}…` : s.name;
      lines.push(`  ${padRight(name, nameWidth)}  ${padRight(fmtNum(s.l1AlwaysOn), 11)} ${padRight(`+${fmtNum(s.l2Body)}`, 13)} ${s.l3Total ? `up to ${fmtNum(s.l3Total)}` : 'none'}`);
    }
    if (bySize.length > MAX_SKILL_ROWS) {
      lines.push(`  ${c('dim', `… ${bySize.length - MAX_SKILL_ROWS} smaller skill(s) not shown (all are in --json).`, useColor)}`);
    }
    lines.push('');
    // Break-even: the one thing a static scan can say about value.
    lines.push(`  ${c('bold', 'Worth it?', useColor)} A session that uses one of these skills carries about ${fmtNum(t.fleetAfter - t.fleetBefore + t.avgActivationBody)} extra tokens, before any files it reads.`);
    lines.push(`  ${c('dim', 'It pays off when the skill saves you more than that in retries and explaining. A scan cannot measure the benefit: run a', useColor)}`);
    lines.push(`  ${c('dim', "few of your own tasks with and without it (Anthropic's skill-creator compares pass rate and tokens for you).", useColor)}`);
  }
  lines.push(`  ${c('dim', `L1 counts ${t.l1Fields || 'name + description + when_to_use'}, as Claude Code lists them. L1 and L2 stay in context for later turns.`, useColor)}`);
  lines.push(`  ${c('dim', "Claude's own count can be clearly higher than these estimates. For its exact number: skill-gate measure <target> --live", useColor)}`);
  const l = t.listing;
  if (l && l.charsAfter > l.roomChars['1M']) {
    lines.push(`  ${c('yellow', `Too large for Claude Code's skill listing even at a 1M context: ${fmtNum(l.charsAfter)} characters for about ${fmtNum(l.roomChars['1M'])} of room.`, useColor)}`);
    lines.push(`  ${c('dim', 'The skills you use least then show by name only, so they cost less than L1 says but rarely trigger on their own.', useColor)}`);
  } else if (l && l.charsAdded > 0 && l.charsAfter > l.roomChars['200K']) {
    lines.push(`  ${c('dim', `Fits Claude Code's skill listing at a 1M context (${fmtNum(l.charsAfter)} of about ${fmtNum(l.roomChars['1M'])} characters). At 200K its built-in skills already`, useColor)}`);
    lines.push(`  ${c('dim', 'fill the default budget, so new skills show by name only until you raise skillListingBudgetFraction (0.02 or more).', useColor)}`);
  }
  if (t.codexShortDescription) {
    const cs = t.codexShortDescription;
    lines.push(`  ${c('dim', `${cs.skills} skill(s) set metadata.short-description, which some Codex catalogs show instead of the full description: ${fmtNum(cs.shortL1)} tokens/turn vs ${fmtNum(cs.fullL1)} with full descriptions.`, useColor)}`);
  }
  if (t.otherAgentsL1 > 0) {
    lines.push(`  ${c('dim', `L1 counts skills Claude Code loads. Another ${fmtNum(t.otherAgentsL1)} tokens/turn are in skills only other agents load (.agents/skills without a .claude copy, ~/.codex/skills).`, useColor)}`);
  }
  for (const w of t.dataBloatWarnings || []) {
    lines.push(`  ${c('yellow', w.ruleId, useColor)} ${w.file} — ${w.message}`);
  }
  if (report.target.skillsCount > 3 && t.perTurnStartupAdded > 400) {
    lines.push(`  ${c('cyan', 'Tip:', useColor)} Install selectively → npx @eliot5566/skill-gate add ${report.target.source} --skill <name>`);
  }
  lines.push('');

  // [3] TRIGGER COLLISIONS
  lines.push(c('bold', `[3] TRIGGER COLLISIONS  (vs ${report.fleetCount} installed skill(s))`, useColor));
  if (report.collisions.length === 0 && report.greedyWarnings.length === 0) {
    lines.push(`  ${c('green', 'PASS', useColor)}   No shadowing or trigger collisions found.`);
  } else {
    for (const col of report.collisions) {
      if (col.type === 'INSTALLED') {
        lines.push(`  ${c('dim', 'SAME  ', useColor)} ${padRight('1.00', 5)} "${col.incomingSkill}" is already installed with identical content`);
        continue;
      }
      const colColor = col.level === 'HIGH' ? 'red' : 'yellow';
      const label = col.type === 'SHADOW' ? 'SHADOW' : col.level;
      lines.push(
        `  ${c(colColor, padRight(label, 6), useColor)} ${padRight(col.similarity.toFixed(2), 5)} ` +
        `"${col.incomingSkill}"  ⇄  ${col.relation === 'fleet' ? 'installed' : 'sibling'} "${col.existingSkill}"`
      );
      if (col.sharedTokens.length) {
        lines.push(`         Shared triggers: ${col.sharedTokens.join(', ')}`);
      }
      lines.push(`         ${c('dim', col.type === 'SHADOW' ? '→ Rename one skill, or keep only one copy installed.' : '→ Narrow description or add "Do NOT use for..." boundary.', useColor)}`);
    }
    if (report.collisionsTotal > report.collisions.length) {
      lines.push(`  … ${fmtNum(report.collisionsTotal - report.collisions.length)} more pair(s) not shown (${fmtNum(report.collisionsTotal)} total; --json lists the top ${report.collisions.length}).`);
    }
    for (const gw of report.greedyWarnings) {
      lines.push(`  ${c('yellow', 'GREEDY', useColor)} "${gw.incomingSkill}" — ${gw.message}`);
    }
  }
  lines.push('');

  if (report.visibilityIssues.length > 0) {
    lines.push(c('bold', '[4] VISIBILITY CHECK', useColor));
    for (const issue of report.visibilityIssues) {
      lines.push(`  ℹ ${issue.message}`);
    }
    lines.push('');
  }

  lines.push(
    `Exit ${report.exitCode} (${report.verdict}). Run with --json for CI, --sarif for GitHub Security, --exact for tiktoken, or --badge for README.`
  );
  return lines.join('\n');
}

const SECURITY_SEVERITY = { CRITICAL: '9.5', HIGH: '7.5', MEDIUM: '5.0', LOW: '2.0', INFO: '0.0' };

export function formatSarif(report) {
  const levelMap = {
    CRITICAL: 'error',
    HIGH: 'error',
    MEDIUM: 'warning',
    LOW: 'note',
    INFO: 'none'
  };

  const ruleIds = new Map();
  for (const f of report.findings) {
    if (!ruleIds.has(f.ruleId)) {
      ruleIds.set(f.ruleId, {
        id: f.ruleId,
        shortDescription: { text: f.message.slice(0, 120) },
        help: { text: f.remediation || 'Review this skill file before installing.' },
        properties: { 'security-severity': SECURITY_SEVERITY[f.severity] || '0.0' }
      });
    } else {
      const r = ruleIds.get(f.ruleId);
      if (Number(SECURITY_SEVERITY[f.severity] || 0) > Number(r.properties['security-severity'])) {
        r.properties['security-severity'] = SECURITY_SEVERITY[f.severity];
      }
    }
  }

  const sarif = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'skill-gate',
            version: report.version,
            informationUri: 'https://github.com/Eliot5566/skill-gate',
            rules: [...ruleIds.values()]
          }
        },
        results: report.findings
          .filter(f => !f.suppressed && f.severity !== 'INFO')
          .map(f => ({
            ruleId: f.ruleId,
            level: levelMap[f.severity] || 'warning',
            message: { text: `${f.message}${f.remediation ? ` Remediation: ${f.remediation}` : ''}` },
            locations: [
              {
                physicalLocation: {
                  // Repo-relative path (e.g. skills/foo/scripts/x.py) so GitHub code scanning can map the alert.
                  artifactLocation: { uri: f.path || f.file },
                  region: { startLine: Math.max(1, f.line || 1) }
                }
              }
            ]
          }))
      }
    ]
  };
  return JSON.stringify(sarif, null, 2);
}

export function formatBadge(report) {
  const color =
    report.verdict === 'BLOCK' ? 'critical' :
    report.verdict === 'WARN' ? 'yellow' : 'brightgreen';
  // shields.io static badges split label-message-color on '-': a literal dash must be written as '--'.
  const esc = t => encodeURIComponent(t).replace(/-/g, '--').replace(/_/g, '__');
  const label = esc('skill-gate');
  const msg = esc(`${report.score}/100 ${report.verdict}`);
  return `[![skill-gate](https://img.shields.io/badge/${label}-${msg}-${color})](https://github.com/Eliot5566/skill-gate)`;
}
