package com.agentguard.service;

import org.springframework.stereotype.Service;

@Service
public class DecisionEngine {

    private static final int DEFAULT_ALLOW_THRESHOLD = 30;
    private static final int DEFAULT_BLOCK_THRESHOLD = 71;

    private final int allowThreshold;
    private final int blockThreshold;

    public DecisionEngine(
            @org.springframework.beans.factory.annotation.Value("${agentguard.risk.allow-threshold:30}") int allowThreshold,
            @org.springframework.beans.factory.annotation.Value("${agentguard.risk.block-threshold:71}") int blockThreshold
    ) {
        this.allowThreshold = allowThreshold;
        this.blockThreshold = blockThreshold;
    }

    public DecisionEngine() {
        this(DEFAULT_ALLOW_THRESHOLD, DEFAULT_BLOCK_THRESHOLD);
    }

    public String decide(int riskScore) {
        if (riskScore <= allowThreshold) {
            return "ALLOW";
        }
        if (riskScore < blockThreshold) {
            return "REVIEW";
        }
        return "BLOCK";
    }

    public int getAllowThreshold() {
        return allowThreshold;
    }

    public int getBlockThreshold() {
        return blockThreshold;
    }
}
