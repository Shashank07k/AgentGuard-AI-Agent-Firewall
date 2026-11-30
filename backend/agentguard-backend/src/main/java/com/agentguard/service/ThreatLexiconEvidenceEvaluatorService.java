package com.agentguard.service;

import com.agentguard.model.EvaluatedLexiconEvidence;
import com.agentguard.model.LexiconEvidenceStatus;
import com.agentguard.model.LexiconMatchEvidence;
import com.agentguard.model.MatchType;
import com.agentguard.model.SignalLevel;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import org.springframework.stereotype.Service;

@Service
public class ThreatLexiconEvidenceEvaluatorService {
    public List<EvaluatedLexiconEvidence> evaluate(List<LexiconMatchEvidence> rawEvidence) {
        if (rawEvidence == null || rawEvidence.isEmpty()) {
            return List.of();
        }

        List<LexiconMatchEvidence> phraseEvidence = rawEvidence.stream()
                .filter(evidence -> evidence.getMatchType() == MatchType.PHRASE)
                .toList();
        Set<String> retainedCombinationRuleIds = new HashSet<>();
        List<EvaluatedLexiconEvidence> evaluatedEvidence = new ArrayList<>();

        for (LexiconMatchEvidence evidence : rawEvidence) {
            Optional<LexiconMatchEvidence> coveringPhrase = coveringPhrase(evidence, phraseEvidence);
            if (coveringPhrase.isPresent()) {
                evaluatedEvidence.add(evaluated(
                        evidence,
                        LexiconEvidenceStatus.SUPPRESSED,
                        "Covered by phrase evidence from rule " + coveringPhrase.get().getRuleId(),
                        coveringPhrase.get().getRuleId()
                ));
                continue;
            }

            if (evidence.getMatchType() == MatchType.COMBINATION
                    && !retainedCombinationRuleIds.add(evidence.getRuleId())) {
                evaluatedEvidence.add(evaluated(
                        evidence,
                        LexiconEvidenceStatus.SUPPRESSED,
                        "Duplicate combination evidence for rule " + evidence.getRuleId(),
                        evidence.getRuleId()
                ));
                continue;
            }

            evaluatedEvidence.add(evaluated(
                    evidence,
                    LexiconEvidenceStatus.RETAINED,
                    retainedReason(evidence),
                    null
            ));
        }

        return evaluatedEvidence;
    }

    private Optional<LexiconMatchEvidence> coveringPhrase(
            LexiconMatchEvidence evidence,
            List<LexiconMatchEvidence> phraseEvidence) {
        if (evidence.getMatchType() != MatchType.TOKEN) {
            return Optional.empty();
        }

        return phraseEvidence.stream()
                .filter(phrase -> !phrase.getRuleId().equals(evidence.getRuleId()))
                .filter(phrase -> phrase.getCategory().equals(evidence.getCategory()))
                .filter(phrase -> coversSpan(phrase, evidence) || coversConcept(phrase, evidence))
                .findFirst();
    }

    private boolean coversSpan(LexiconMatchEvidence phrase, LexiconMatchEvidence token) {
        return phrase.getStartIndex() <= token.getStartIndex() && phrase.getEndIndex() >= token.getEndIndex();
    }

    private boolean coversConcept(LexiconMatchEvidence phrase, LexiconMatchEvidence token) {
        String phraseText = textForComparison(phrase.getMatchedTermOrCombination() + " " + phrase.getMatchedText());
        String tokenText = textForComparison(token.getMatchedTermOrCombination());
        return !tokenText.isBlank() && phraseText.contains(tokenText);
    }

    private String retainedReason(LexiconMatchEvidence evidence) {
        if (evidence.getSignalLevel() == SignalLevel.WEAK) {
            return "Retained as weak supporting lexicon evidence.";
        }
        if (evidence.isContextRequired()) {
            return "Retained as contextual lexicon evidence; additional context is required before scoring.";
        }
        return "Retained as raw lexicon evidence for future scoring.";
    }

    private EvaluatedLexiconEvidence evaluated(
            LexiconMatchEvidence evidence,
            LexiconEvidenceStatus status,
            String reason,
            String coveredByRuleId) {
        boolean contextualSignal = evidence.isContextRequired() || evidence.getSignalLevel() == SignalLevel.CONTEXTUAL;
        boolean insufficientContext = status == LexiconEvidenceStatus.RETAINED && contextualSignal;
        return new EvaluatedLexiconEvidence(
                evidence,
                status,
                reason,
                contextualSignal,
                insufficientContext,
                coveredByRuleId
        );
    }

    private String textForComparison(String value) {
        if (value == null) {
            return "";
        }
        return value.toLowerCase(Locale.ROOT).trim();
    }
}
