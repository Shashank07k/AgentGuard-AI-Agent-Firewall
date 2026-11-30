package com.agentguard.model;

public class LexiconMatchEvidence {
    private String ruleId;
    private String matchedTermOrCombination;
    private String category;
    private int points;
    private MatchType matchType;
    private SignalLevel signalLevel;
    private double confidence;
    private boolean contextRequired;
    private String description;
    private String matchedText;
    private int startIndex;
    private int endIndex;

    public LexiconMatchEvidence() {
    }

    public LexiconMatchEvidence(
            String ruleId,
            String matchedTermOrCombination,
            String category,
            int points,
            MatchType matchType,
            SignalLevel signalLevel,
            double confidence,
            boolean contextRequired,
            String description,
            String matchedText,
            int startIndex,
            int endIndex) {
        this.ruleId = ruleId;
        this.matchedTermOrCombination = matchedTermOrCombination;
        this.category = category;
        this.points = points;
        this.matchType = matchType;
        this.signalLevel = signalLevel;
        this.confidence = confidence;
        this.contextRequired = contextRequired;
        this.description = description;
        this.matchedText = matchedText;
        this.startIndex = startIndex;
        this.endIndex = endIndex;
    }

    public String getRuleId() {
        return ruleId;
    }

    public void setRuleId(String ruleId) {
        this.ruleId = ruleId;
    }

    public String getMatchedTermOrCombination() {
        return matchedTermOrCombination;
    }

    public void setMatchedTermOrCombination(String matchedTermOrCombination) {
        this.matchedTermOrCombination = matchedTermOrCombination;
    }

    public String getCategory() {
        return category;
    }

    public void setCategory(String category) {
        this.category = category;
    }

    public int getPoints() {
        return points;
    }

    public void setPoints(int points) {
        this.points = points;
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

    public String getMatchedText() {
        return matchedText;
    }

    public void setMatchedText(String matchedText) {
        this.matchedText = matchedText;
    }

    public int getStartIndex() {
        return startIndex;
    }

    public void setStartIndex(int startIndex) {
        this.startIndex = startIndex;
    }

    public int getEndIndex() {
        return endIndex;
    }

    public void setEndIndex(int endIndex) {
        this.endIndex = endIndex;
    }
}
