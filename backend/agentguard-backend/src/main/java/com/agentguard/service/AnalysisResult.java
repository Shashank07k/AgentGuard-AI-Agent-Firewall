package com.agentguard.service;

import com.agentguard.model.LexiconIgnoredEvidence;
import com.agentguard.model.LexiconScoreContribution;
import java.util.List;

public record AnalysisResult(
        String requestId,
        String originalPrompt,
        String normalizedPrompt,
        int riskScore,
        String decision,
        List<String> threats,
        int detectorRiskScore,
        int proposedLexiconScore,
        int acceptedLexiconScore,
        List<LexiconScoreContribution> acceptedLexiconContributions,
        List<LexiconIgnoredEvidence> ignoredLexiconContributions,
        boolean lexiconProcessingFailed,
        List<String> triggeredDetectors,
        boolean obfuscationDetected,
        int suspiciousSegmentCount
) {
    public AnalysisResult(
            String requestId,
            String originalPrompt,
            String normalizedPrompt,
            int riskScore,
            String decision,
            List<String> threats,
            int detectorRiskScore,
            int proposedLexiconScore,
            int acceptedLexiconScore,
            List<LexiconScoreContribution> acceptedLexiconContributions,
            List<LexiconIgnoredEvidence> ignoredLexiconContributions,
            boolean lexiconProcessingFailed
    ) {
        this(
                requestId,
                originalPrompt,
                normalizedPrompt,
                riskScore,
                decision,
                threats,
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
}
