package com.agentguard.dto;

import java.util.List;

public class AgentChatResponse {

    private final String requestId;
    private final Integer riskScore;
    private final String decision;
    private final List<String> threats;
    private final Boolean llmContacted;
    private final String response;
    private final List<String> triggeredDetectors;
    private final Boolean obfuscationDetected;
    private final Integer suspiciousSegmentCount;

    public AgentChatResponse(
            String requestId,
            Integer riskScore,
            String decision,
            List<String> threats,
            Boolean llmContacted,
            String response
    ) {
        this(requestId, riskScore, decision, threats, llmContacted, response, List.of(), false, 0);
    }

    public AgentChatResponse(
            String requestId,
            Integer riskScore,
            String decision,
            List<String> threats,
            Boolean llmContacted,
            String response,
            List<String> triggeredDetectors,
            Boolean obfuscationDetected,
            Integer suspiciousSegmentCount
    ) {
        this.requestId = requestId;
        this.riskScore = riskScore;
        this.decision = decision;
        this.threats = threats != null ? List.copyOf(threats) : List.of();
        this.llmContacted = llmContacted;
        this.response = response;
        this.triggeredDetectors = triggeredDetectors != null ? List.copyOf(triggeredDetectors) : List.of();
        this.obfuscationDetected = obfuscationDetected != null ? obfuscationDetected : false;
        this.suspiciousSegmentCount = suspiciousSegmentCount != null ? suspiciousSegmentCount : 0;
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

    public String getResponse() {
        return response;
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
