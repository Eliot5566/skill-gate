import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { discoverSkills } from './discovery.mjs';

const OTHER_AGENT_HOSTS = ['.codex', '.cursor', '.gemini'];

const realOr = p => {
  try { return fs.realpathSync(p); } catch { return p; }
};

/** The skills already installed on this machine, for every agent whose folders we know. */
export function inspectLocalFleet({ scope = 'all', customFleetDir = null } = {}) {
  if (customFleetDir) {
    return {
      skills: discoverSkills(customFleetDir),
      visibilityIssues: [],
      searchedPaths: [path.resolve(customFleetDir)]
    };
  }

  const home = os.homedir();
  const cwd = process.cwd();
  const candidatePairs = [];

  if (scope === 'global' || scope === 'all') {
    candidatePairs.push({
      agents: path.join(home, '.agents', 'skills'),
      claude: path.join(home, '.claude', 'skills'),
      label: '~/'
    });
  }
  if (scope === 'project' || scope === 'all') {
    // Claude Code loads project skills from the start directory and every parent up to the repository root.
    for (const dir of projectDirsUpToRepoRoot(cwd, home)) {
      const rel = path.relative(cwd, dir).replace(/\\/g, '/');
      candidatePairs.push({
        agents: path.join(dir, '.agents', 'skills'),
        claude: path.join(dir, '.claude', 'skills'),
        label: rel ? `${rel}/` : './'
      });
    }
  }

  const seenDirs = new Set();
  const seenContent = new Set();
  const skills = [];
  const visibilityIssues = [];
  const searchedPaths = [];

  for (const pair of candidatePairs) {
    const agentsExists = fs.existsSync(pair.agents);
    const claudeExists = fs.existsSync(pair.claude);
    if (agentsExists) searchedPaths.push(pair.agents);
    if (claudeExists) searchedPaths.push(pair.claude);

    const agentsSkills = agentsExists ? discoverSkills(pair.agents) : [];
    const claudeSkills = claudeExists ? discoverSkills(pair.claude) : [];
    const claudeNames = new Set(claudeSkills.map(s => s.folderName));
    // Claude Code loads only .claude/skills; .agents/skills is read by Codex, Cursor, Gemini CLI, Copilot.
    for (const s of claudeSkills) s.claudeVisible = true;
    for (const s of agentsSkills) s.claudeVisible = claudeNames.has(s.folderName);

    for (const s of [...agentsSkills, ...claudeSkills]) {
      const real = realOr(s.dir);
      // Symlinked installs share a realpath; copied installs (e.g. Windows without symlink rights) share content.
      const contentKey = `${pair.label}::${s.name}::${s.contentHash}`;
      if (!seenDirs.has(real) && !seenContent.has(contentKey)) {
        seenDirs.add(real);
        seenContent.add(contentKey);
        skills.push(s);
      }
    }

    if (agentsExists) {
      const missingInClaude = agentsSkills.filter(s => !claudeNames.has(s.folderName));
      if (missingInClaude.length > 0) {
        visibilityIssues.push({
          scope: pair.label,
          count: missingInClaude.length,
          names: missingInClaude.map(s => s.name),
          message: `${missingInClaude.length} skill(s) in ${pair.label}.agents/skills have no copy or symlink in ${pair.label}.claude/skills, so Claude Code will not load them (Codex, Cursor, Gemini CLI and Copilot read .agents/skills directly): ${missingInClaude.map(s => s.name).slice(0, 8).join(', ')}${missingInClaude.length > 8 ? ', ...' : ''}.`
        });
      }
    }
  }

  // Folders only other agents load: Codex (~/.codex/skills, including its bundled .system skills), Cursor, Gemini CLI.
  const otherAgentDirs = [];
  if (scope === 'global' || scope === 'all') {
    for (const host of OTHER_AGENT_HOSTS) otherAgentDirs.push(path.join(home, host, 'skills'));
  }
  if (scope === 'project' || scope === 'all') {
    for (const dir of projectDirsUpToRepoRoot(cwd, home)) {
      for (const host of OTHER_AGENT_HOSTS) otherAgentDirs.push(path.join(dir, host, 'skills'));
    }
  }
  const seenCopies = new Set(skills.map(s => `${s.name}::${s.contentHash}`));
  for (const agentDir of otherAgentDirs) {
    if (!fs.existsSync(agentDir)) continue;
    searchedPaths.push(agentDir);
    for (const s of discoverSkills(agentDir)) {
      const real = realOr(s.dir);
      // The same skill copied into several agents' folders is one skill, not a collision with itself.
      const copyKey = `${s.name}::${s.contentHash}`;
      if (seenDirs.has(real) || seenCopies.has(copyKey)) continue;
      seenDirs.add(real);
      seenCopies.add(copyKey);
      s.claudeVisible = false;
      skills.push(s);
    }
  }

  return { skills, visibilityIssues, searchedPaths };
}

function projectDirsUpToRepoRoot(cwd, home) {
  const dirs = [];
  let dir = path.resolve(cwd);
  for (let i = 0; i < 40; i++) {
    if (dir !== path.resolve(home)) dirs.push(dir);
    if (fs.existsSync(path.join(dir, '.git'))) break;
    const parent = path.dirname(dir);
    if (parent === dir || dir === path.resolve(home)) {
      // Not inside a repository: only the start directory counts.
      return dirs.slice(0, 1);
    }
    dir = parent;
  }
  return dirs;
}
