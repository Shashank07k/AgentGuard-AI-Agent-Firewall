package com.agentguard.model;

public record LexiconScoreContribution(
        String ruleId,
        ThreatType threatType,
        int proposedPoints,
        String explanation
) {
}
