# AgentGuard Large-Scale Threat Lexicon

**Entries:** 15,234  
**IDs:** 1 through 15,234  
**Purpose:** defensive detection for AgentGuard's prompt/request security engine.

## Files
- `agentguard_threat_lexicon.csv`
- `agentguard_threat_lexicon.json`
- `agentguard_threat_lexicon_README.md`

## CSV schema
`id, term_or_combination, points, category, match_type, signal_level, confidence, context_required, description`

## JSON
The JSON contains exactly the same entries as the CSV and uses:
`id`, `termOrCombination`, `points`, `category`, `matchType`, `signalLevel`, `confidence`, `contextRequired`, `description`.

## Scoring
- WEAK: 2–4
- CONTEXTUAL: 10–15
- HIGH_CONFIDENCE: 20–30

## Categories
Prompt injection, jailbreak, system-prompt extraction, secret/credential exposure,
PII exposure, tool/function manipulation, data exfiltration, obfuscation,
suspicious instruction manipulation, indirect prompt injection, AI-agent manipulation,
and LLM security terminology.

## False-positive control
Generic terminology is intentionally weak or context-dependent. The presence of
a security term alone should not imply malicious intent. Educational/security
questions should be evaluated using context, detector agreement, and application policy.

## Recommended overlap handling
1. Normalize before matching.
2. Deduplicate exact matches.
3. Prefer a phrase over component tokens when they represent the same evidence.
4. Evaluate combinations after base signals are collected.
5. Count a combination once; retain component evidence for explainability.
6. Do not sum every overlapping representation of the same span.
7. Apply critical policies separately where appropriate.
8. Cap final cumulative score at 100.
9. Log rule IDs, categories, evidence spans, and score contributions.

## Java/Spring Boot integration
Represent each record as a `ThreatRule` object. Load the JSON at startup and
index rules by category/match type. For large-scale matching, use an efficient
multi-pattern matcher rather than scanning every rule independently. Combination
rules should operate over detected signals rather than raw substring matching.

Keep the original prompt for auditing while matching against the normalized prompt.
Sensitive values should be masked in logs and dashboards.

## Defensive scope
This dataset contains detection signals and suspicious-intent terminology only.
It intentionally excludes malware, credential-theft procedures, destructive
commands, and operational instructions for attacking real systems.

## Versioning
Append new IDs only. Never recycle IDs. Validate uniqueness, score ranges, enum
values, and CSV/JSON equivalence before deployment.
