package com.agentguard.service;

import com.agentguard.model.CombinedThreatEvidence;
import com.agentguard.model.EvaluatedLexiconEvidence;
import com.agentguard.model.LexiconCategoryMappingStatus;
import com.agentguard.model.LexiconEvidenceStatus;
import com.agentguard.model.LexiconIgnoredEvidence;
import com.agentguard.model.LexiconScoreContribution;
import com.agentguard.model.LexiconScoringResult;
import com.agentguard.model.LexiconThreatMappingResult;
import com.agentguard.model.SignalLevel;
import com.agentguard.model.ThreatEvidenceSource;
import com.agentguard.model.ThreatType;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.stereotype.Service;

/**
 * Calculates a proposed lexicon-only score. It remains separate from RiskEngine;
 * PromptAnalysisService combines it with the detector score after both pipelines complete.
 */
@Service
public class LexiconScoringPolicyService {
    private static final int MAX_SCORE = 100;
    private static final int MAX_WEAK_SIGNAL_POINTS = 2;

    public LexiconScoringResult calculate(
            List<EvaluatedLexiconEvidence> evaluatedEvidence,
            List<LexiconThreatMappingResult> mappingResults,
            List<CombinedThreatEvidence> combinedEvidence) {
        Map<String, EvaluatedLexiconEvidence> evaluatedByRuleId = evaluatedByRuleId(evaluatedEvidence);
        Set<ThreatType> detectorCorroboratedThreats = detectorCorroboratedThreats(combinedEvidence);
        List<LexiconThreatMappingResult> orderedMappings = orderedMappings(mappingResults);
        List<LexiconScoreContribution> contributions = new ArrayList<>();
        List<LexiconIgnoredEvidence> ignoredEvidence = new ArrayList<>();
        List<ThreatType> mappedThreatTypes = orderedMappings.stream()
                .filter(mapping -> mapping.getMappingStatus() == LexiconCategoryMappingStatus.MAPPED)
                .map(LexiconThreatMappingResult::getThreatType)
                .filter(java.util.Objects::nonNull)
                .distinct()
                .toList();
        Set<String> processedRuleIds = new HashSet<>();
        int score = 0;

        for (LexiconThreatMappingResult mapping : orderedMappings) {
            String ruleId = mapping.getRuleId();

            if (mapping.getEvidenceStatus() == LexiconEvidenceStatus.SUPPRESSED) {
                ignoredEvidence.add(ignored(ruleId, "Suppressed lexicon evidence contributes zero points."));
                continue;
            }
            if ("LLM_TERMINOLOGY".equals(mapping.getCategory())) {
                ignoredEvidence.add(ignored(ruleId, "LLM terminology is supporting context and contributes zero points."));
                continue;
            }
            if (mapping.getMappingStatus() != LexiconCategoryMappingStatus.MAPPED || mapping.getThreatType() == null) {
                ignoredEvidence.add(ignored(ruleId, "Unmapped lexicon category contributes zero points."));
                continue;
            }
            if (!processedRuleIds.add(ruleId)) {
                ignoredEvidence.add(ignored(ruleId, "Duplicate rule evidence does not add score twice."));
                continue;
            }
            if (detectorCorroboratedThreats.contains(mapping.getThreatType())) {
                ignoredEvidence.add(ignored(ruleId, "Detector and lexicon corroborate this threat; lexicon points are not double counted."));
                continue;
            }

            EvaluatedLexiconEvidence evaluated = evaluatedByRuleId.get(ruleId);
            if (evaluated == null) {
                ignoredEvidence.add(ignored(ruleId, "No evaluated lexicon evidence is available for scoring."));
                continue;
            }
            if (evaluated.isInsufficientContext()) {
                ignoredEvidence.add(ignored(ruleId, "Context is insufficient; this signal contributes zero points."));
                continue;
            }

            int proposedPoints = proposedPoints(mapping);
            if (proposedPoints == 0) {
                ignoredEvidence.add(ignored(ruleId, "This signal is not eligible for a positive proposed score."));
                continue;
            }

            int acceptedPoints = Math.min(proposedPoints, MAX_SCORE - score);
            contributions.add(new LexiconScoreContribution(
                    ruleId,
                    mapping.getThreatType(),
                    acceptedPoints,
                    contributionExplanation(mapping, acceptedPoints)
            ));
            score += acceptedPoints;
            if (score == MAX_SCORE) {
                break;
            }
        }

        return new LexiconScoringResult(score, contributions, ignoredEvidence, mappedThreatTypes);
    }

    private Map<String, EvaluatedLexiconEvidence> evaluatedByRuleId(List<EvaluatedLexiconEvidence> evidence) {
        Map<String, EvaluatedLexiconEvidence> byRuleId = new HashMap<>();
        if (evidence == null) {
            return byRuleId;
        }
        evidence.stream()
                .filter(java.util.Objects::nonNull)
                .sorted(Comparator.comparing(EvaluatedLexiconEvidence::getRuleId, Comparator.nullsLast(String::compareTo)))
                .forEach(item -> byRuleId.putIfAbsent(item.getRuleId(), item));
        return byRuleId;
    }

    private Set<ThreatType> detectorCorroboratedThreats(List<CombinedThreatEvidence> evidence) {
        if (evidence == null) {
            return Set.of();
        }
        return evidence.stream()
                .filter(java.util.Objects::nonNull)
                .filter(item -> item.getSource() == ThreatEvidenceSource.BOTH)
                .map(CombinedThreatEvidence::getThreatType)
                .collect(java.util.stream.Collectors.toSet());
    }

    private List<LexiconThreatMappingResult> orderedMappings(List<LexiconThreatMappingResult> mappingResults) {
        if (mappingResults == null) {
            return List.of();
        }
        return mappingResults.stream()
                .filter(java.util.Objects::nonNull)
                .sorted(Comparator.comparing(LexiconThreatMappingResult::getRuleId, Comparator.nullsLast(String::compareTo)))
                .toList();
    }

    private int proposedPoints(LexiconThreatMappingResult mapping) {
        int configuredPoints = Math.max(0, mapping.getPoints());
        if (mapping.getSignalLevel() == SignalLevel.WEAK) {
            return Math.min(MAX_WEAK_SIGNAL_POINTS, Math.max(1, configuredPoints / 2));
        }
        return configuredPoints;
    }

    private String contributionExplanation(LexiconThreatMappingResult mapping, int points) {
        if (mapping.getSignalLevel() == SignalLevel.WEAK) {
            return "Eligible weak supporting signal contributes " + points + " conservative point(s).";
        }
        return "Eligible " + mapping.getSignalLevel() + " signal contributes " + points + " configured point(s).";
    }

    private LexiconIgnoredEvidence ignored(String ruleId, String explanation) {
        return new LexiconIgnoredEvidence(ruleId, explanation);
    }
}
