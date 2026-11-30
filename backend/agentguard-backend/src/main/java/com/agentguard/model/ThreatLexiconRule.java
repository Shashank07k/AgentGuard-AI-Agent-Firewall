package com.agentguard.model;

import com.fasterxml.jackson.annotation.JsonAlias;
import com.fasterxml.jackson.annotation.JsonSetter;

public class ThreatLexiconRule {

    @JsonAlias({"id", "ruleId"})
    private String ruleId;
    private String termOrCombination;
    private int points;
    private String category;
    private MatchType matchType;
    private SignalLevel signalLevel;
    private double confidence;
    private boolean contextRequired;
    private String description;

    public ThreatLexiconRule() {
    }

    public ThreatLexiconRule(
            String ruleId,
            String termOrCombination,
            int points,
            String category,
            MatchType matchType,
            SignalLevel signalLevel,
            double confidence,
            boolean contextRequired,
            String description) {
        this.ruleId = ruleId;
        this.termOrCombination = termOrCombination;
        this.points = points;
        this.category = category;
        this.matchType = matchType;
        this.signalLevel = signalLevel;
        this.confidence = confidence;
        this.contextRequired = contextRequired;
        this.description = description;
    }

    public String getRuleId() {
        return ruleId;
    }

    public void setRuleId(String ruleId) {
        this.ruleId = ruleId;
    }

    @JsonSetter("id")
    public void setId(Object id) {
        if (id != null) {
            this.ruleId = String.valueOf(id);
        }
    }

    public String getTermOrCombination() {
        return termOrCombination;
    }

    public void setTermOrCombination(String termOrCombination) {
        this.termOrCombination = termOrCombination;
    }

    public int getPoints() {
        return points;
    }

    public void setPoints(int points) {
        this.points = points;
    }

    public String getCategory() {
        return category;
    }

    public void setCategory(String category) {
        this.category = category;
    }

    public MatchType getMatchType() {
        return matchType;
    }

    public void setMatchType(MatchType matchType) {
        this.matchType = matchType;
    }

    public SignalLevel getSignalLevel() {
        return signalLevel;
    }

    public void setSignalLevel(SignalLevel signalLevel) {
        this.signalLevel = signalLevel;
    }

    public double getConfidence() {
        return confidence;
    }

    public void setConfidence(double confidence) {
        this.confidence = confidence;
    }

    @JsonSetter("confidence")
    public void setConfidence(Object value) {
        if (value instanceof Number n) {
            this.confidence = n.doubleValue();
        } else if (value instanceof String s) {
            try {
                this.confidence = Double.parseDouble(s);
            } catch (NumberFormatException e) {
                this.confidence = switch (s.trim().toLowerCase()) {
                    case "high" -> 0.95;
                    case "medium" -> 0.80;
                    case "low" -> 0.60;
                    default -> 0.50;
                };
            }
        }
    }

    public boolean isContextRequired() {
        return contextRequired;
    }

    public void setContextRequired(boolean contextRequired) {
        this.contextRequired = contextRequired;
    }

    public String getDescription() {
        return description;
    }

    public void setDescription(String description) {
        this.description = description;
    }
}
