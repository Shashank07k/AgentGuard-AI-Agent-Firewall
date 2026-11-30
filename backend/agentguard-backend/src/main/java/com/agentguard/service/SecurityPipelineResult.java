package com.agentguard.service;

import java.util.List;

import com.agentguard.model.CompositeRiskScoringResult;
import com.agentguard.model.DetectionResult;

/**
 * Encapsulates the complete result of the SecurityAnalysisPipeline.
 */
public record SecurityPipelineResult(
        String originalPrompt,
        String normalizedPrompt,
        int finalRiskScore,
        String decision,
        List<DetectionResult> findings,
        List<String> threats,
        CompositeRiskScoringResult compositeScore,
        List<String> triggeredDetectors,
        boolean obfuscationDetected,
        int suspiciousSegmentCount,
        boolean failClosedTriggered
) {
}
