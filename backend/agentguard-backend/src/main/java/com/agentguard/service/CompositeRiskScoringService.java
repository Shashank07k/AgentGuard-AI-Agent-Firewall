package com.agentguard.service;

import com.agentguard.model.CombinedThreatEvidence;
import com.agentguard.model.CompositeRiskScoringResult;
import com.agentguard.model.LexiconIgnoredEvidence;
import com.agentguard.model.LexiconScoreContribution;
import com.agentguard.model.LexiconScoringResult;
import com.agentguard.model.ThreatEvidenceSource;
import com.agentguard.model.ThreatType;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.springframework.stereotype.Service;

/**
 * Combines already-calculated detector and lexicon scores for policy evaluation.
 * PromptAnalysisService supplies the result to DecisionEngine in production.
 */
@Service
public class CompositeRiskScoringService {
    private static final int MAX_RISK_SCORE = 100;

    public CompositeRiskScoringResult calculate(
            int detectorScore,
            LexiconScoringResult lexiconScoringResult,
            List<CombinedThreatEvidence> combinedEvidence) {
        int normalizedDetectorScore = clamp(detectorScore);
        int proposedLexiconScore = lexiconScoringResult == null
                ? 0
                : clamp(lexiconScoringResult.getProposedScoreContribution());
        List<CombinedThreatEvidence> relevantEvidence = combinedEvidence == null ? List.of() : List.copyOf(combinedEvidence);
        Set<ThreatType> corroboratedThreatTypes = relevantEvidence.stream()
                .filter(java.util.Objects::nonNull)
                .filter(evidence -> evidence.getSource() == ThreatEvidenceSource.BOTH)
                .map(CombinedThreatEvidence::getThreatType)
                .collect(java.util.stream.Collectors.toSet());
        List<LexiconScoreContribution> acceptedContributions = new ArrayList<>();
        List<LexiconIgnoredEvidence> ignoredContributions = new ArrayList<>();
        if (lexiconScoringResult != null) {
            ignoredContributions.addAll(lexiconScoringResult.getIgnoredEvidence());
        }
        if (detectorScore != normalizedDetectorScore) {
            ignoredContributions.add(new LexiconIgnoredEvidence(
                    null,
                    "Detector score was normalized to the supported 0-100 range."
            ));
        }

        int acceptedLexiconScore = 0;
        boolean lexiconContributionCapped = false;
        if (lexiconScoringResult != null) {
            for (LexiconScoreContribution contribution : lexiconScoringResult.getContributions()) {
                if (contribution == null || contribution.proposedPoints() <= 0) {
                    continue;
                }
                if (corroboratedThreatTypes.contains(contribution.threatType())) {
                    ignoredContributions.add(new LexiconIgnoredEvidence(
                            contribution.ruleId(),
                            "Detector and lexicon evidence are BOTH for this threat; detector scoring remains authoritative."
                    ));
                    continue;
                }

                int remainingCapacity = MAX_RISK_SCORE - normalizedDetectorScore - acceptedLexiconScore;
                if (remainingCapacity <= 0) {
                    ignoredContributions.add(new LexiconIgnoredEvidence(
                            contribution.ruleId(),
                            "Lexicon contribution was not accepted because the combined score is already capped at 100."
                    ));
                    continue;
                }

                int acceptedPoints = Math.min(contribution.proposedPoints(), remainingCapacity);
                acceptedContributions.add(new LexiconScoreContribution(
                        contribution.ruleId(),
                        contribution.threatType(),
                        acceptedPoints,
                        acceptedPoints == contribution.proposedPoints()
                                ? contribution.explanation()
                                : contribution.explanation() + " Contribution was reduced by the 100-point combined-score cap."
                ));
                acceptedLexiconScore += acceptedPoints;
                if (acceptedPoints < contribution.proposedPoints()) {
                    lexiconContributionCapped = true;
                    ignoredContributions.add(new LexiconIgnoredEvidence(
                            contribution.ruleId(),
                            "Remaining lexicon points were not accepted because the combined score is capped at 100."
                    ));
                }
            }
        }

        int rawCombinedScore = normalizedDetectorScore + acceptedLexiconScore;
        int combinedScore = clamp(rawCombinedScore);
        boolean capped = detectorScore != normalizedDetectorScore
                || rawCombinedScore != combinedScore
                || lexiconContributionCapped;

        return new CompositeRiskScoringResult(
                normalizedDetectorScore,
                proposedLexiconScore,
                acceptedLexiconScore,
                combinedScore,
                capped,
                acceptedContributions,
                ignoredContributions,
                relevantEvidence
        );
    }

    private int clamp(int score) {
        return Math.max(0, Math.min(score, MAX_RISK_SCORE));
    }
}
