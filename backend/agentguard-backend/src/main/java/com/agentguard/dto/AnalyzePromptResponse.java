package com.agentguard.dto;

import com.agentguard.model.LexiconIgnoredEvidence;
import com.agentguard.model.LexiconScoreContribution;
import java.util.List;

public class AnalyzePromptResponse {

    private String requestId;
    private Integer riskScore;
    private String decision;
    private List<String> threats;
    private Boolean llmContacted;
    private Integer detectorRiskScore;
    private Integer proposedLexiconScore;
    private Integer acceptedLexiconScore;
    private List<LexiconScoreContribution> acceptedLexiconContributions;
    private List<LexiconIgnoredEvidence> ignoredLexiconContributions;
    private Boolean lexiconProcessingFailed;
    private List<String> triggeredDetectors;
    private Boolean obfuscationDetected;
    private Integer suspiciousSegmentCount;

    public AnalyzePromptResponse(
            String requestId,
            Integer riskScore,
            String decision,
            List<String> threats,
            Boolean llmContacted
    ) {
        this(requestId, riskScore, decision, threats, llmContacted, riskScore, 0, 0, List.of(), List.of(), false);
    }

    public AnalyzePromptResponse(
            String requestId,
            Integer riskScore,
            String decision,
            List<String> threats,
            Boolean llmContacted,
            Integer detectorRiskScore,
            Integer proposedLexiconScore,
            Integer acceptedLexiconScore,
            List<LexiconScoreContribution> acceptedLexiconContributions,
            List<LexiconIgnoredEvidence> ignoredLexiconContributions,
            Boolean lexiconProcessingFailed
    ) {
        this(
                requestId,
                riskScore,
                decision,
                threats,
                llmContacted,
                detectorRiskScore,
                proposedLexiconScore,
                acceptedLexiconScore,
                acceptedLexiconContributions,
                ignoredLexiconContributions,
                lexiconProcessingFailed,
                List.of(),
                false,
                0
        );
    }

    public AnalyzePromptResponse(
            String requestId,
            Integer riskScore,
            String decision,
            List<String> threats,
            Boolean llmContacted,
            Integer detectorRiskScore,
            Integer proposedLexiconScore,
            Integer acceptedLexiconScore,
            List<LexiconScoreContribution> acceptedLexiconContributions,
            List<LexiconIgnoredEvidence> ignoredLexiconContributions,
            Boolean lexiconProcessingFailed,
            List<String> triggeredDetectors,
            Boolean obfuscationDetected,
            Integer suspiciousSegmentCount
    ) {
        this.requestId = requestId;
        this.riskScore = riskScore;
        this.decision = decision;
        this.threats = threats;
        this.llmContacted = llmContacted;
        this.detectorRiskScore = detectorRiskScore;
        this.proposedLexiconScore = proposedLexiconScore;
        this.acceptedLexiconScore = acceptedLexiconScore;
        this.acceptedLexiconContributions = List.copyOf(acceptedLexiconContributions);
        this.ignoredLexiconContributions = List.copyOf(ignoredLexiconContributions);
        this.lexiconProcessingFailed = lexiconProcessingFailed;
        this.triggeredDetectors = triggeredDetectors != null ? List.copyOf(triggeredDetectors) : List.of();
        this.obfuscationDetected = obfuscationDetected;
        this.suspiciousSegmentCount = suspiciousSegmentCount;
    }

    public String getRequestId() {
        return requestId;
    }

    public Integer getRiskScore() {
        return riskScore;
    }

    public String getDecision() {
        return decision;
    }

    public List<String> getThreats() {
        return threats;
    }

    public Boolean getLlmContacted() {
        return llmContacted;
    }

    public Integer getDetectorRiskScore() {
        return detectorRiskScore;
    }

    public Integer getProposedLexiconScore() {
        return proposedLexiconScore;
    }

    public Integer getAcceptedLexiconScore() {
        return acceptedLexiconScore;
    }

    public List<LexiconScoreContribution> getAcceptedLexiconContributions() {
        return acceptedLexiconContributions;
    }

    public List<LexiconIgnoredEvidence> getIgnoredLexiconContributions() {
        return ignoredLexiconContributions;
    }

    public Boolean getLexiconProcessingFailed() {
        return lexiconProcessingFailed;
    }

    public List<String> getTriggeredDetectors() {
        return triggeredDetectors;
    }

    public Boolean getObfuscationDetected() {
        return obfuscationDetected;
    }

    public Integer getSuspiciousSegmentCount() {
        return suspiciousSegmentCount;
    }
}
