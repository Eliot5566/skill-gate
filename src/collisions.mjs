const STOP_WORDS = new Set([
  'a', 'an', 'the', 'and', 'or', 'for', 'to', 'of', 'in', 'on', 'with', 'when',
  'use', 'user', 'asks', 'ask', 'help', 'helps', 'this', 'that', 'from', 'into',
  'your', 'you', 'is', 'are', 'be', 'as', 'by', 'at', 'it', 'any', 'all', 'can',
  'will', 'do', 'does', 'not', 'tool', 'skill', 'agent', 'ai', 'files', 'file',
  'also', 'need', 'needs', 'about', 'task', 'tasks'
]);

export const MAX_REPORTED_COLLISIONS = 200;

const GENERIC_ACTION_VERBS = new Set([
  'build', 'fix', 'review', 'optimize', 'deploy', 'analyze', 'help', 'create',
  'manage', 'handle', 'improve', 'automate', 'process', 'generate', 'check'
]);

function stem(token) {
  if (token.length <= 3) return token;
  return token
    .replace(/ies$/, 'y')
    .replace(/(ing|tion|sions?|ments?)$/, '')
    .replace(/(ed|es|s)$/, '');
}

function tokenize(text) {
  const words = (text || '')
    .toLowerCase()
    .replace(/[^a-z0-9\u4e00-\u9fff]+/g, ' ')
    .split(/\s+/)
    .filter(w => w.length > 1 && !STOP_WORDS.has(w))
    .map(stem)
    .filter(w => w.length > 1);
  return words;
}

function termFreqMap(tokens) {
  const tf = new Map();
  for (const t of tokens) {
    tf.set(t, (tf.get(t) || 0) + 1);
  }
  return tf;
}

function cosineSimilarity(mapA, mapB, idf) {
  let dot = 0;
  let normA = 0;
  let normB = 0;

  for (const [term, countA] of mapA.entries()) {
    const wA = countA * (idf.get(term) || 1);
    normA += wA * wA;
    if (mapB.has(term)) {
      const wB = mapB.get(term) * (idf.get(term) || 1);
      dot += wA * wB;
    }
  }
  for (const [term, countB] of mapB.entries()) {
    const wB = countB * (idf.get(term) || 1);
    normB += wB * wB;
  }
  if (normA === 0 || normB === 0) return 0;
  return dot / (Math.sqrt(normA) * Math.sqrt(normB));
}

function jaccard(setA, setB) {
  if (setA.size === 0 || setB.size === 0) return 0;
  let inter = 0;
  for (const x of setA) {
    if (setB.has(x)) inter++;
  }
  const union = setA.size + setB.size - inter;
  return union === 0 ? 0 : inter / union;
}

/**
 * Detect trigger collisions (Hard Shadowing, TF-IDF + Jaccard overlap, Greedy Trigger broadness)
 * across incoming skills vs. installed local fleet (and within incoming pack itself).
 */
export function detectCollisions(incomingSkills, fleetSkills = []) {
  const allDocs = [...incomingSkills, ...fleetSkills].map(s => {
    const tokens = tokenize(`${s.name.replace(/-/g, ' ')} ${s.description} ${s.whenToUse || ''}`);
    return { skill: s, tokens, tf: termFreqMap(tokens), set: new Set(tokens) };
  });

  // Compute IDF across combined corpus
  const docCount = Math.max(allDocs.length, 1);
  const df = new Map();
  for (const doc of allDocs) {
    for (const term of doc.set) {
      df.set(term, (df.get(term) || 0) + 1);
    }
  }
  const idf = new Map();
  for (const [term, count] of df.entries()) {
    idf.set(term, Math.log(1 + docCount / (1 + count)) + 1);
  }

  const collisions = [];
  const greedyWarnings = [];
  const incomingDocs = allDocs.slice(0, incomingSkills.length);
  const fleetDocs = allDocs.slice(incomingSkills.length);

  // Check greedy/overly broad trigger descriptions on incoming skills
  for (const doc of incomingDocs) {
    const rawWords = new Set((doc.skill.description || '').toLowerCase().match(/[a-z]+/g) || []);
    const matchedVerbs = [...rawWords].filter(w => GENERIC_ACTION_VERBS.has(w));
    if (matchedVerbs.length >= 4) {
      greedyWarnings.push({
        level: 'WARN',
        type: 'GREEDY',
        incomingSkill: doc.skill.name,
        verbs: matchedVerbs,
        message: `Overly broad trigger description (${matchedVerbs.length} generic action verbs: ${matchedVerbs.join(', ')}).`
      });
    }
  }

  const seenPairs = new Set();

  function comparePair(docA, docB, relation) {
    const pairKey = [docA.skill.dir, docB.skill.dir].sort().join('::');
    if (seenPairs.has(pairKey) || docA.skill.dir === docB.skill.dir) return;
    seenPairs.add(pairKey);

    // 1. Hard Shadowing: exact frontmatter name collision
    if (docA.skill.name === docB.skill.name) {
      if (relation === 'fleet' && docA.skill.contentHash && docA.skill.contentHash === docB.skill.contentHash) {
        collisions.push({
          level: 'INFO',
          type: 'INSTALLED',
          similarity: 1.0,
          relation,
          incomingSkill: docA.skill.name,
          existingSkill: docB.skill.name,
          existingPath: docB.skill.skillMdPath,
          sharedTokens: [],
          message: `"${docA.skill.name}" is already installed with identical content.`
        });
        return;
      }
      collisions.push({
        level: 'HIGH',
        type: 'SHADOW',
        similarity: 1.0,
        relation,
        incomingSkill: docA.skill.name,
        existingSkill: docB.skill.name,
        existingPath: docB.skill.skillMdPath,
        sharedTokens: [docA.skill.name],
        message: relation === 'fleet'
          ? `Same name as installed skill "${docB.skill.name}" with different content: installing into the same scope replaces it; in another scope (project vs global) one copy shadows the other.`
          : `Two different skills in this pack are both named "${docA.skill.name}"; only one can be active.`
      });
      return;
    }

    // 2. Blended TF-IDF cosine + Jaccard lexical similarity
    const cos = cosineSimilarity(docA.tf, docB.tf, idf);
    const jac = jaccard(docA.set, docB.set);
    const similarity = Number((cos * 0.65 + jac * 0.35).toFixed(2));

    const sharedTokens = [...docA.set].filter(t => docB.set.has(t));

    if (similarity >= 0.65 || (sharedTokens.length >= 4 && similarity >= 0.45)) {
      collisions.push({
        level: 'HIGH',
        type: 'COLLISION',
        similarity,
        relation,
        incomingSkill: docA.skill.name,
        existingSkill: docB.skill.name,
        existingPath: docB.skill.skillMdPath,
        sharedTokens: sharedTokens.slice(0, 6),
        message: `High trigger overlap (${similarity}) between "${docA.skill.name}" and ${relation === 'fleet' ? 'installed' : 'sibling'} "${docB.skill.name}".`
      });
    } else if (similarity >= 0.35 && sharedTokens.length >= 2) {
      collisions.push({
        level: 'WARN',
        type: 'OVERLAP',
        similarity,
        relation,
        incomingSkill: docA.skill.name,
        existingSkill: docB.skill.name,
        existingPath: docB.skill.skillMdPath,
        sharedTokens: sharedTokens.slice(0, 6),
        message: `Moderate trigger overlap (${similarity}) between "${docA.skill.name}" and ${relation === 'fleet' ? 'installed' : 'sibling'} "${docB.skill.name}".`
      });
    }
  }

  // Incoming vs installed fleet
  for (const inc of incomingDocs) {
    for (const flt of fleetDocs) {
      comparePair(inc, flt, 'fleet');
    }
  }

  // Incoming vs sibling incoming
  for (let i = 0; i < incomingDocs.length; i++) {
    for (let j = i + 1; j < incomingDocs.length; j++) {
      comparePair(incomingDocs[i], incomingDocs[j], 'incoming');
    }
  }

  collisions.sort((a, b) => b.similarity - a.similarity || (a.level === 'HIGH' ? -1 : 1));

  // Template-generated packs (hundreds of "Automate X via Y" skills) produce O(n^2) near-identical pairs.
  // Keep the strongest pairs in the report and the full count in collisionsTotal.
  const collisionsTotal = collisions.filter(c => c.level !== 'INFO').length;
  const highTotal = collisions.filter(c => c.level === 'HIGH').length;
  return { collisions: collisions.slice(0, MAX_REPORTED_COLLISIONS), collisionsTotal, highCollisionsTotal: highTotal, greedyWarnings };
}
