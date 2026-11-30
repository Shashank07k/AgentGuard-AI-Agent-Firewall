package com.agentguard.model;

import java.util.List;

public class LexiconIntegrationResult {
    private final String normalizedPrompt;
    private final List<DetectionResult> detectorResults;
    private final List<EvaluatedLexiconEvidence> evaluatedLexiconEvidence;
    private final List<LexiconThreatMappingResult> mappedLexiconEvidence;
    private final List<LexiconThreatMappingResult> unmappedLexiconEvidence;
    private final List<CombinedThreatEvidence> combinedThreatEvidence;
    private final int detectorRiskScore;
    private final String decision;

    public LexiconIntegrationResult(
            String normalizedPrompt,
            List<DetectionResult> detectorResults,
            List<EvaluatedLexiconEvidence> evaluatedLexiconEvidence,
            List<LexiconThreatMappingResult> mappedLexiconEvidence,
            List<LexiconThreatMappingResult> unmappedLexiconEvidence,
            List<CombinedThreatEvidence> combinedThreatEvidence,
            int detectorRiskScore,
            String decision) {
        this.normalizedPrompt = normalizedPrompt;
        this.detectorResults = List.copyOf(detectorResults);
        this.evaluatedLexiconEvidence = List.copyOf(evaluatedLexiconEvidence);
        this.mappedLexiconEvidence = List.copyOf(mappedLexiconEvidence);
        this.unmappedLexiconEvidence = List.copyOf(unmappedLexiconEvidence);
        this.combinedThreatEvidence = List.copyOf(combinedThreatEvidence);
        this.detectorRiskScore = detectorRiskScore;
        this.decision = decision;
    }

    public String getNormalizedPrompt() {
        return normalizedPrompt;
    }

    public List<DetectionResult> getDetectorResults() {
        return detectorResults;
    }

    public List<EvaluatedLexiconEvidence> getEvaluatedLexiconEvidence() {
        return evaluatedLexiconEvidence;
    }

    public List<LexiconThreatMappingResult> getMappedLexiconEvidence() {
        return mappedLexiconEvidence;
    }

    public List<LexiconThreatMappingResult> getUnmappedLexiconEvidence() {
        return unmappedLexiconEvidence;
    }

    public List<CombinedThreatEvidence> getCombinedThreatEvidence() {
        return combinedThreatEvidence;
    }

    public int getDetectorRiskScore() {
        return detectorRiskScore;
    }

    public String getDecision() {
        return decision;
    }
}
