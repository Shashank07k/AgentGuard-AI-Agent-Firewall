package com.agentguard.model;

public class EvaluatedLexiconEvidence {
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
    private LexiconEvidenceStatus status;
    private String evaluationReason;
    private boolean contextualSignal;
    private boolean insufficientContext;
    private String coveredByRuleId;

    public EvaluatedLexiconEvidence() {
    }

    public EvaluatedLexiconEvidence(
            LexiconMatchEvidence evidence,
            LexiconEvidenceStatus status,
            String evaluationReason,
            boolean contextualSignal,
            boolean insufficientContext,
            String coveredByRuleId) {
        this.ruleId = evidence.getRuleId();
        this.matchedTermOrCombination = evidence.getMatchedTermOrCombination();
        this.category = evidence.getCategory();
        this.points = evidence.getPoints();
        this.matchType = evidence.getMatchType();
        this.signalLevel = evidence.getSignalLevel();
        this.confidence = evidence.getConfidence();
        this.contextRequired = evidence.isContextRequired();
        this.description = evidence.getDescription();
        this.matchedText = evidence.getMatchedText();
        this.startIndex = evidence.getStartIndex();
        this.endIndex = evidence.getEndIndex();
        this.status = status;
        this.evaluationReason = evaluationReason;
        this.contextualSignal = contextualSignal;
        this.insufficientContext = insufficientContext;
        this.coveredByRuleId = coveredByRuleId;
    }

    public String getRuleId() {
        return ruleId;
    }

    public String getMatchedTermOrCombination() {
        return matchedTermOrCombination;
    }

    public String getCategory() {
        return category;
    }

    public int getPoints() {
        return points;
    }

    public MatchType getMatchType() {
        return matchType;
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

    public String getDescription() {
        return description;
    }

    public String getMatchedText() {
        return matchedText;
    }

    public int getStartIndex() {
        return startIndex;
    }

    public int getEndIndex() {
        return endIndex;
    }

    public LexiconEvidenceStatus getStatus() {
        return status;
    }

    public String getEvaluationReason() {
        return evaluationReason;
    }

    public boolean isContextualSignal() {
        return contextualSignal;
    }

    public boolean isInsufficientContext() {
        return insufficientContext;
    }

    public String getCoveredByRuleId() {
        return coveredByRuleId;
    }
}
