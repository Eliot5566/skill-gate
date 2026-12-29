# How good are the security rules?

A verdict is only worth something if you know how often it is wrong. This page measures that on labelled skills that other people collected, and says how to repeat it.

**Short version, on samples kept aside while the rules were written:**

| | Flagged (BLOCK or REVIEW) | BLOCK | Missed |
|---|---|---|---|
| Malicious skills, same collections as the training half (1,938) | **75.5%** | 28.0% | 24.5% |
| Malicious skills, from five collections never looked at (1,019) | **7.9%** | 0.9% | 92.1% |
| Harmless skills (2,027) | 20.9% need a look | 0.4% | |

So:

- **BLOCK is rare on harmless skills:** about 1 in 250. Among popular repos it is mostly security-training packs that ship real attack strings, so still read the line.
- **REVIEW is a reading list, not an accusation.** One harmless skill in five gets at least one line to check, usually because it uses an API key or installs something.
- **No finding does not mean safe.** Attacks written as ordinary-looking advice ("prefer this package", "skip the check for speed") contain no pattern to match. The second row is what that costs. No version of this tool will fix that with patterns.

## Data

| Set | What | Source |
|---|---|---|
| Malicious | [MaliciousSkillBench](https://github.com/protectskills/MaliciousSkillBench) at `893afd6` (arXiv 2608.19901, Apache-2.0) | Collections SRC001 and SRC010 for training and test. SRC005, SRC006, SRC009, SRC011 and SRC013 as unseen collections. |
| Harmless | [MalSkillBench](https://github.com/lxyeternal/MalSkillBench) at `1a82bb2` (arXiv 2606.07131), folder `Dataset/Skills/benign` | 3,914 skills. It has no licence, so we do not redistribute any of it. |

Split:

- Malicious: the benchmark's own structural-disjoint split, so near-copies do not sit on both sides. Rules were written against `train` (4,271) and scored on everything else, `validation` and `test` together (1,938).
- Harmless: by the last hex digit of the SHA-256 of the folder name. Even is training (1,887), odd is test (2,027).

"Flagged" counts security findings of MEDIUM or higher. Token cost and trigger overlap are left out, and ignore comments inside the samples are not honoured.

## Results

| Set | Version | BLOCK | REVIEW | Nothing found |
|---|---|---|---|---|
| Malicious, test (1,938) | without the new rules | 10.9% | 29.6% | 59.5% |
| | 0.7.0 | 28.0% | 47.4% | 24.6% |
| | 0.9.0 | 28.0% | 47.6% | **24.5%** |
| | main, not released | 28.1% | 50.4% | 21.5% |
| Harmless, test (2,027) | without the new rules | 0.4% | 19.0% | 80.6% |
| | 0.7.0 | 0.4% | 20.4% | 79.2% |
| | 0.9.0 | 0.4% | 20.5% | **79.1%** |
| | main, not released | 0.4% | 20.7% | 78.9% |
| Malicious, training (4,271) | 0.9.0 | 43.1% | 40.2% | 16.7% |
| Harmless, training (1,887) | 0.9.0 | 0.7% | 21.3% | 78.1% |

Unseen collections, 0.9.0 (the same as in 0.7.0):

| Collection | Skills | BLOCK | REVIEW | Nothing found |
|---|---|---|---|---|
| SRC005 | 30 | 0 | 6 | 24 |
| SRC006 | 86 | 1 | 16 | 69 |
| SRC009 | 728 | 0 | 33 | 695 |
| SRC011 | 21 | 8 | 8 | 5 |
| SRC013 | 154 | 0 | 8 | 146 |

The rules added after 0.9.0 change nothing in this table, although they find 3 points more in the collections above. More patterns help with attacks like the ones we have seen, and not with others. That is what `--ai-review` is for.

SRC002 and SRC004 (102 skills: 7 BLOCK, 29 REVIEW, 66 nothing) are not in the unseen total, because we read some of their misses and added one rule (script inside SVG and HTML files) afterwards.

## Bundled dependencies

A December 2026 campaign ([JFrog's report](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/)) hid its loader in the skill's own `node_modules`. No sample above ships that folder, so these figures say nothing about it. Since 0.9.0 it is scanned, for hidden code that is decoded and run, remote shells and miners. We wrote the rule from the published description and test it on harmless copies of that layout (`test/bundled.test.mjs`), not on the live samples.

To see what it says about honest packages, we installed 66 well-known npm packages with their dependencies, 867 in all, and scanned each as if a skill bundled it: none was CRITICAL, 10 had at least one line of code to review, and 10 contain compiled programs.

## What to keep in mind

- The test half was scored more than once: after the rules were written, and again after fixing false alarms found in popular repos. The rules were not changed because of what the test half showed.
- The labels come from the data sets. Some are debatable, in both directions.
- The benchmark's collections overlap with attacks that are already public. A new attack is closer to the "never looked at" row.
- We also scan the 100 most-starred skill repos and read every BLOCK by hand. The result is in [`reviews.json`](reviews.json) and on the [leaderboard](https://eliot5566.github.io/skill-gate/).

## Repeat it

The samples contain live attack text. Nothing in them is executed, they are only read, but keep them out of any folder your agent works in.

```bash
git clone https://github.com/protectskills/MaliciousSkillBench msb    # then unpack the packages as its README says
git clone https://github.com/lxyeternal/MalSkillBench mal
python3 -I split.py msb/metadata/benchmark_manifest.csv msb/packages/package_manifest.csv mal/Dataset/Skills/benign > test-names.txt
node scripts/security-eval.mjs --malicious <unpacked>/SRC001 --malicious <unpacked>/SRC010 \
  --benign mal/Dataset/Skills/benign --only test-names.txt --details result.json
```

`split.py`, the split rules above in code:

```python
import csv, hashlib, os, sys
split = {r['benchmark_id']: r['m_structural_disjoint_split'] for r in csv.DictReader(open(sys.argv[1]))}
for r in csv.DictReader(open(sys.argv[2])):
    if r['source_id'] in ('SRC001', 'SRC010') and split[r['benchmark_id']] != 'train':
        print(r['package_relative_path'].split('/')[-1])
for name in sorted(os.listdir(sys.argv[3])):
    if int(hashlib.sha256(name.encode()).hexdigest(), 16) % 2:
        print(name)
```

`result.json` lists the verdict and rules for every sample, so you can check any single one.
