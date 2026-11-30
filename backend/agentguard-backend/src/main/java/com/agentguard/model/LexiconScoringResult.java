package com.agentguard.model;

import java.util.List;

public class LexiconScoringResult {
    private final int proposedScoreContribution;
    private final List<LexiconScoreContribution> contributions;
    private final List<LexiconIgnoredEvidence> ignoredEvidence;
    private final List<ThreatType> mappedThreatTypes;

    public LexiconScoringResult(
            int proposedScoreContribution,
            List<LexiconScoreContribution> contributions,
            List<LexiconIgnoredEvidence> ignoredEvidence,
            List<ThreatType> mappedThreatTypes) {
        this.proposedScoreContribution = proposedScoreContribution;
        this.contributions = List.copyOf(contributions);
        this.ignoredEvidence = List.copyOf(ignoredEvidence);
        this.mappedThreatTypes = List.copyOf(mappedThreatTypes);
    }

    public int getProposedScoreContribution() {
        return proposedScoreContribution;
    }

    public List<LexiconScoreContribution> getContributions() {
        return contributions;
    }

    public List<String> getContributingRuleIds() {
        return contributions.stream().map(LexiconScoreContribution::ruleId).toList();
    }

    public List<LexiconIgnoredEvidence> getIgnoredEvidence() {
        return ignoredEvidence;
    }

    public List<String> getIgnoredRuleIds() {
        return ignoredEvidence.stream().map(LexiconIgnoredEvidence::ruleId).toList();
    }

    public List<ThreatType> getMappedThreatTypes() {
        return mappedThreatTypes;
    }
}
