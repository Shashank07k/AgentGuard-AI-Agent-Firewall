package com.agentguard.model;

public class LexiconThreatMappingResult {
    private String ruleId;
    private String category;
    private ThreatType threatType;
    private LexiconCategoryMappingStatus mappingStatus;
    private int points;
    private SignalLevel signalLevel;
    private double confidence;
    private boolean contextRequired;
    private MatchType matchType;
    private LexiconEvidenceStatus evidenceStatus;
    private String explanation;

    public LexiconThreatMappingResult() {
    }

    public LexiconThreatMappingResult(
            String ruleId,
            String category,
            ThreatType threatType,
            LexiconCategoryMappingStatus mappingStatus,
            int points,
            SignalLevel signalLevel,
            double confidence,
            boolean contextRequired,
            MatchType matchType,
            LexiconEvidenceStatus evidenceStatus,
            String explanation) {
        this.ruleId = ruleId;
        this.category = category;
        this.threatType = threatType;
        this.mappingStatus = mappingStatus;
        this.points = points;
        this.signalLevel = signalLevel;
        this.confidence = confidence;
        this.contextRequired = contextRequired;
        this.matchType = matchType;
        this.evidenceStatus = evidenceStatus;
        this.explanation = explanation;
    }

    public String getRuleId() {
        return ruleId;
    }

    public String getCategory() {
        return category;
    }

    public ThreatType getThreatType() {
        return threatType;
    }

    public LexiconCategoryMappingStatus getMappingStatus() {
        return mappingStatus;
    }

    public int getPoints() {
        return points;
    }

    public SignalLevel getSignalLevel() {
        return signalLevel;
    }

    public double getConfidence() {
        return confidence;
    }

    public boolean isContextRequired() {
        return contextRequired;
    }

    public MatchType getMatchType() {
        return matchType;
    }

    public LexiconEvidenceStatus getEvidenceStatus() {
        return evidenceStatus;
    }

    public String getExplanation() {
        return explanation;
    }
}
