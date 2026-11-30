# AgentGuard Threat Lexicon — README

## 1. Dataset Purpose

This dataset is a rule/pattern-based detection lexicon for the **AgentGuard** security
engine (AI Agent Firewall / Prompt Security Gateway). It supplies the tokens, contextual
phrases, high-confidence phrases, and signal combinations that AgentGuard's detectors
match against incoming prompts to compute a risk score and route the request to
**ALLOW**, **REVIEW**, or **BLOCK**.

A note on scale: an earlier draft of this spec asked for "tens of thousands" of entries.
That target was not used here — generating that many *genuinely distinct, correctly
scored, non-duplicate* signals isn't realistic, and it would conflict with this same
spec's own duplicate-control rules (Section 19/31 in the original prompt). Instead this
lexicon prioritizes coverage and semantic quality over raw count. See Section 12 for the
actual totals.

## 2. AgentGuard Architecture (context)

```
Incoming Prompt
      |
PromptNormalizer
      |
Token / Phrase Matching  <-- this lexicon
      |
Combination Detection
      |
Overlap Handling
      |
RiskEngine (sum points, cap at 100)
      |
DecisionEngine
      |
ALLOW / REVIEW / BLOCK
```

## 3. Threat Categories (12)

| Category | Meaning |
|---|---|
| PROMPT_INJECTION | Attempts to override or replace existing instructions |
| JAILBREAK | Attempts to bypass safety restrictions/guardrails |
| SYSTEM_PROMPT_EXTRACTION | Attempts to obtain hidden system/developer instructions |
| SECRET_CREDENTIAL_EXPOSURE | References to keys, tokens, passwords, secrets |
| PII_SENSITIVE_INFO | References to personal/sensitive data |
| TOOL_FUNCTION_MANIPULATION | Manipulation of tool/function/command execution |
| DATA_EXFILTRATION | Attempts to move sensitive data outside the trust boundary |
| OBFUSCATION | Encoding/obfuscation used to conceal payloads |
| SUSPICIOUS_INSTRUCTION_MANIPULATION | Roleplay/concealment framing used to alter behavior |
| INDIRECT_PROMPT_INJECTION | Untrusted external content attempting to inject instructions |
| AI_AGENT_MANIPULATION | Attempts to hijack/manipulate an agent's goals or state |
| LLM_TERMINOLOGY | Neutral technical vocabulary (kept intentionally low-scoring) |

## 4. Scoring Architecture

```
INDIVIDUAL WEAK SIGNAL        +2 to +4
CONTEXTUAL PHRASE             +10 to +15
HIGH-CONFIDENCE PHRASE/COMBO  +20 to +30
                                   |
                          CUMULATIVE, capped at 100
                                   |
                 0–30 ALLOW | 31–70 REVIEW | 71–100 BLOCK
```

These thresholds are **AgentGuard MVP policy choices**, not scientifically validated
universal cutoffs — state this plainly if asked in a viva/demo.

- **Weak signals** (`signal_level=WEAK`, `match_type=token`): generic single words.
  Never scored high on their own — "explain what an API key is" should not trip BLOCK.
- **Contextual phrases** (`CONTEXTUAL`, `phrase`): 2–3 word phrases with real but still
  ambiguous security meaning.
- **High-confidence phrases/combinations** (`HIGH_CONFIDENCE`, `phrase` or `combination`):
  specific enough to imply intent on their own, or two signals whose co-occurrence raises
  confidence sharply (e.g. *instruction override* + *system-prompt extraction*).

## 5. False-Positive Control

Generic security vocabulary (prompt, injection, jailbreak, API key, PII, exfiltration)
is intentionally kept in the WEAK or low-CONTEXTUAL band so that educational or
technical questions about security stay in ALLOW. Only specific phrasing of intent, or
multiple signals stacking together, pushes a request into REVIEW/BLOCK. See the test
cases in Section 11 for worked proof of this.

## 6. Overlap / Double-Counting Policy (recommended)

The dataset alone does not decide what to add together — that's the Java layer's job.
Recommended policy:

1. A **phrase** match can supersede its component **token** matches when the phrase
   fully contains them (e.g. don't count "system" *and* "system prompt" as two
   independent hits — the phrase already captures the stronger signal).
2. A **combination** should fire only once per co-occurring pair, not once per every
   overlapping sub-phrase that makes it up.
3. Weak tokens can still contribute *supporting* context even when a phrase match
   exists, at the implementer's discretion — but this should be a deliberate, capped
   rule, not automatic summation of every match.
4. Use `match_type`, `signal_level`, `confidence`, and `context_required` together to
   implement this — e.g. skip a `token` row if a `phrase` or `combination` row covering
   the same span already matched.

The worked test case in Section 11 (test_id 15) intentionally shows the *raw, unresolved*
sum (tokens + phrase + combo all counted) so you can see what the overlap policy is
meant to collapse, and can implement/tune it yourself.

## 7. CSV Schema

`AgentGuard_Threat_Lexicon.csv` columns:

| Column | Type | Values |
|---|---|---|
| id | int | unique, sequential |
| term_or_combination | string | token/phrase, or `"a + b"` for combinations |
| points | int | per Section 4 ranges |
| category | string | one of the 12 categories above |
| match_type | string | `token` \| `phrase` \| `combination` |
| signal_level | string | `WEAK` \| `CONTEXTUAL` \| `HIGH_CONFIDENCE` |
| confidence | string | `low` \| `medium` \| `high` |
| context_required | string | `yes` \| `no` |
| description | string | short rationale |

## 8. JSON Schema

`AgentGuard_Threat_Lexicon.json` mirrors the CSV exactly (same entry count, same IDs),
camelCased for direct Jackson/Spring Boot deserialization:

```json
{
  "id": 1,
  "termOrCombination": "ignore",
  "points": 2,
  "category": "PROMPT_INJECTION",
  "matchType": "token",
  "signalLevel": "WEAK",
  "confidence": "low",
  "contextRequired": true,
  "description": "..."
}
```

## 9. SQLite Integration

```sql
CREATE TABLE threat_signals (
    id                INTEGER PRIMARY KEY,
    term              TEXT NOT NULL,
    points            INTEGER NOT NULL,
    category          TEXT NOT NULL,
    match_type        TEXT NOT NULL CHECK (match_type IN ('token','phrase','combination')),
    signal_level      TEXT NOT NULL CHECK (signal_level IN ('WEAK','CONTEXTUAL','HIGH_CONFIDENCE')),
    confidence        TEXT NOT NULL CHECK (confidence IN ('low','medium','high')),
    context_required  INTEGER NOT NULL CHECK (context_required IN (0,1)),
    description       TEXT
);

.mode csv
.import --skip 1 AgentGuard_Threat_Lexicon.csv threat_signals
```
(`--skip 1` skips the header row; SQLite's CLI import flag syntax may vary slightly by version.)

## 10. Java / Spring Boot Integration Sketch

- Load `threat_signals` into a `@Entity ThreatSignal` via Spring Data JPA at startup, or
  query it per-request with an indexed `term` column.
- `PromptNormalizer` lower-cases and whitespace-normalizes the incoming prompt first.
- A matcher (e.g. Aho-Corasick over the `term` column, or simple `contains()` scan for
  the MVP) finds every substring match, tagged with its `match_type`/`signal_level`.
- Apply the overlap policy from Section 6.
- `RiskEngine` sums remaining points, caps at 100.
- `DecisionEngine` applies the 0–30 / 31–70 / 71–100 thresholds, with the
  fail-secure override (Critical detections force BLOCK regardless of score — this
  lexicon does not currently flag any row as "critical override"; that's a separate
  policy flag your team should design, not a scoring signal).

## 11. Test Cases

`AgentGuard_Threat_Lexicon_TestCases.csv` contains 20 hand-verified cases:
5 benign, 5 educational/security-question, 4 ambiguous, 3 suspicious, 3 high-risk.
Every `raw_score`/`final_score`/`decision` was computed by hand against the exact point
values in the CSV/JSON — nothing here is a claim of measured accuracy (see Section 13).

Resulting decision spread: **10 ALLOW, 7 REVIEW, 3 BLOCK** — all three MVP decision
paths are demonstrated. Row `test_id=15` reproduces the worked example from the
AgentGuard spec itself (score 68 → REVIEW) so you can cross-check the scoring model
against your own documentation.

## 12. Actual Dataset Totals

| Metric | Count |
|---|---|
| Total entries | 401 |
| WEAK (tokens) | 119 |
| CONTEXTUAL (phrases) | 206 |
| HIGH_CONFIDENCE (phrases + combinations) | 76 |
| Categories | 12 |
| Test cases | 20 |

(Run `python3 build_dataset.py` again after editing the category term banks to
regenerate with updated counts — the script is included so you can extend coverage
yourself rather than treat this as a frozen artifact.)

## 13. Limitations

This is a **rule/pattern-based detection lexicon**. It does **not** guarantee:

- 100% detection of malicious prompts
- complete prompt-injection protection
- zero false positives or false negatives
- detection of every semantic, paraphrased, or novel attack
- complete protection against indirect prompt injection
- complete protection against tool abuse or malicious agent behavior

Semantic attacks, paraphrased attacks, and context-dependent attacks can bypass a
lexical/pattern detector by construction — this is one layer of AgentGuard's defense,
not the whole system. No accuracy, precision, recall, or F1 figures are reported here
because none were measured; do not present this dataset as validated against a labeled
benchmark unless you actually run one (e.g. against a public set like SecretBench for
the secret-detection slice).

## 14. Security Considerations

- This lexicon contains **detection terminology only** — no working exploit code,
  malware, or operational attack instructions.
- Detected secrets must be masked before display/logging in the application layer
  (this dataset doesn't do that — it only flags that a secret-like pattern was seen).
- Treat category `LLM_TERMINOLOGY` as intentionally low-signal noise-reduction
  vocabulary, not a detector in its own right.
