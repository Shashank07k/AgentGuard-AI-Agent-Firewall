package com.agentguard.lexicon.model;

import java.util.Objects;

public class ThreatLexiconRule {
    private final String ruleId;
    private final String termOrCombination;
    private final int points;
    private final String category;
    private final LexiconMatchType matchType;
    private final LexiconSignalLevel signalLevel;
    private final double confidence;
    private final boolean contextRequired;
    private final String description;

    public ThreatLexiconRule(
            String ruleId,
            String termOrCombination,
            int points,
            String category,
            LexiconMatchType matchType,
            LexiconSignalLevel signalLevel,
            double confidence,
            boolean contextRequired,
            String description) {
        this.ruleId = Objects.requireNonNull(ruleId, "ruleId");
        this.termOrCombination = Objects.requireNonNull(termOrCombination, "termOrCombination");
        this.points = points;
        this.category = Objects.requireNonNull(category, "category");
        this.matchType = Objects.requireNonNull(matchType, "matchType");
        this.signalLevel = Objects.requireNonNull(signalLevel, "signalLevel");
        this.confidence = confidence;
        this.contextRequired = contextRequired;
        this.description = Objects.requireNonNull(description, "description");
    }

    public String getRuleId() {
        return ruleId;
    }

    public String getTermOrCombination() {
        return termOrCombination;
    }

    public int getPoints() {
        return points;
    }

    public String getCategory() {
        return category;
    }

    public LexiconMatchType getMatchType() {
        return matchType;
    }

    public LexiconSignalLevel getSignalLevel() {
        return signalLevel;
    }

    public double getConfidence() {
        return confidence;
    }

    public boolean isContextRequired() {
        return contextRequired;
    }

    public String getDescription() {
        return description;
    }
}
