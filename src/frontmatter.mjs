// A small reader for the YAML subset that SKILL.md frontmatter uses. No dependency, never throws.

export function parseFrontmatter(content) {
  const normalized = content.replace(/^\uFEFF/, '');
  const match = normalized.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$/);
  if (!match) {
    return { data: {}, body: normalized, frontmatterRaw: '', hasFrontmatter: false };
  }
  const frontmatterRaw = match[1];
  const body = match[2];
  const data = {};
  const lines = frontmatterRaw.split(/\r?\n/);

  let currentKey = null;
  let blockMode = null;
  let mapParent = null;
  let pendingEmpty = false; // `key:` with an empty value; the next indented line decides map / list / plain scalar

  for (const line of lines) {
    if (!line.trim() || (line.trim().startsWith('#') && !blockMode)) continue;

    if (/^\s+/.test(line) && currentKey) {
      const trimmed = line.trim();
      if (pendingEmpty) {
        pendingEmpty = false;
        if (/^-(\s|$)/.test(trimmed)) {
          data[currentKey] = [];
          blockMode = 'list';
        } else if (/^([A-Za-z0-9_.-]+):(\s|$)/.test(trimmed)) {
          data[currentKey] = {};
          mapParent = data[currentKey];
        } else {
          // YAML plain multi-line scalar: `description:` followed by indented prose
          data[currentKey] = '';
          blockMode = 'plain';
        }
      }
      if (blockMode === 'list') {
        const item = trimmed.replace(/^-\s*/, '');
        if (Array.isArray(data[currentKey]) && item) data[currentKey].push(stripQuotes(item));
        continue;
      }
      if (blockMode) {
        data[currentKey] = (data[currentKey] ? data[currentKey] + ' ' : '') + trimmed;
        continue;
      }
      const kv = trimmed.match(/^([A-Za-z0-9_.-]+):\s*(.*)$/);
      if (kv && mapParent) {
        mapParent[kv[1]] = stripQuotes(kv[2]);
        continue;
      }
      if (typeof data[currentKey] === 'string') {
        data[currentKey] = (data[currentKey] + ' ' + trimmed).trim();
      }
      continue;
    }

    if (pendingEmpty) data[currentKey] = {};
    pendingEmpty = false;
    blockMode = null;
    mapParent = null;

    const kv = line.match(/^([A-Za-z0-9_.-]+):\s*(.*)$/);
    if (!kv) continue;

    const key = kv[1];
    const val = kv[2].trim();
    currentKey = key;

    if (val === '') {
      data[key] = {};
      pendingEmpty = true;
    } else if (/^[>|][+-]?$/.test(val)) {
      data[key] = '';
      blockMode = val;
    } else {
      data[key] = stripQuotes(val);
    }
  }

  // Lists such as `allowed-tools:\n  - Bash\n  - Read` are exposed as a comma-separated string.
  for (const [k, v] of Object.entries(data)) {
    if (Array.isArray(v)) data[k] = v.join(', ');
  }

  return { data, body, frontmatterRaw, hasFrontmatter: true };
}

function stripQuotes(s) {
  const t = s.trim();
  if ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'"))) {
    return t.slice(1, -1);
  }
  return t;
}
