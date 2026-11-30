package com.agentguard.model;

import java.util.List;

public class CombinedThreatEvidence {
    private final ThreatType threatType;
    private final ThreatEvidenceSource source;
    private final List<DetectionResult> detectorEvidence;
    private final List<LexiconThreatMappingResult> lexiconEvidence;

    public CombinedThreatEvidence(
            ThreatType threatType,
            ThreatEvidenceSource source,
            List<DetectionResult> detectorEvidence,
            List<LexiconThreatMappingResult> lexiconEvidence) {
        this.threatType = threatType;
        this.source = source;
        this.detectorEvidence = List.copyOf(detectorEvidence);
        this.lexiconEvidence = List.copyOf(lexiconEvidence);
    }

    public ThreatType getThreatType() {
        return threatType;
    }

    public ThreatEvidenceSource getSource() {
        return source;
    }

    public List<DetectionResult> getDetectorEvidence() {
        return detectorEvidence;
    }

    public List<LexiconThreatMappingResult> getLexiconEvidence() {
        return lexiconEvidence;
    }
}
