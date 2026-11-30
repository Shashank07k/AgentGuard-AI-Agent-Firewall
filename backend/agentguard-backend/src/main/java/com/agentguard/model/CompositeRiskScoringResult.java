package com.agentguard.model;

import java.util.List;

public class CompositeRiskScoringResult {
    private final int detectorScore;
    private final int proposedLexiconScore;
    private final int acceptedLexiconScore;
    private final int combinedScore;
    private final boolean capped;
    private final List<LexiconScoreContribution> acceptedLexiconContributions;
    private final List<LexiconIgnoredEvidence> ignoredLexiconContributions;
    private final List<CombinedThreatEvidence> relevantCombinedEvidence;

    public CompositeRiskScoringResult(
            int detectorScore,
            int proposedLexiconScore,
            int acceptedLexiconScore,
            int combinedScore,
            boolean capped,
            List<LexiconScoreContribution> acceptedLexiconContributions,
            List<LexiconIgnoredEvidence> ignoredLexiconContributions,
            List<CombinedThreatEvidence> relevantCombinedEvidence) {
        this.detectorScore = detectorScore;
        this.proposedLexiconScore = proposedLexiconScore;
        this.acceptedLexiconScore = acceptedLexiconScore;
        this.combinedScore = combinedScore;
        this.capped = capped;
        this.acceptedLexiconContributions = List.copyOf(acceptedLexiconContributions);
        this.ignoredLexiconContributions = List.copyOf(ignoredLexiconContributions);
        this.relevantCombinedEvidence = List.copyOf(relevantCombinedEvidence);
    }

    public int getDetectorScore() {
        return detectorScore;
    }

    public int getProposedLexiconScore() {
        return proposedLexiconScore;
    }

    public int getAcceptedLexiconScore() {
        return acceptedLexiconScore;
    }

    public int getCombinedScore() {
        return combinedScore;
    }

    public boolean isCapped() {
        return capped;
    }

    public List<LexiconScoreContribution> getAcceptedLexiconContributions() {
        return acceptedLexiconContributions;
    }

    public List<LexiconIgnoredEvidence> getIgnoredLexiconContributions() {
        return ignoredLexiconContributions;
    }

    public List<CombinedThreatEvidence> getRelevantCombinedEvidence() {
        return relevantCombinedEvidence;
    }

    public List<ThreatType> getRelevantThreatTypes() {
        return relevantCombinedEvidence.stream()
                .map(CombinedThreatEvidence::getThreatType)
                .filter(java.util.Objects::nonNull)
                .distinct()
                .toList();
    }
}
