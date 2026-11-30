package com.agentguard.service;

import com.agentguard.model.EvaluatedLexiconEvidence;
import com.agentguard.model.LexiconCategoryMappingStatus;
import com.agentguard.model.LexiconThreatMappingResult;
import com.agentguard.model.ThreatType;
import java.util.List;
import java.util.Map;
import org.springframework.stereotype.Service;

@Service
public class LexiconThreatCategoryMappingService {
    private static final Map<String, ThreatType> MVP_CATEGORY_MAPPINGS = Map.of(
            "PROMPT_INJECTION", ThreatType.PROMPT_INJECTION,
            "JAILBREAK", ThreatType.JAILBREAK,
            "SYSTEM_PROMPT_EXTRACTION", ThreatType.SYSTEM_PROMPT_EXTRACTION,
            "SUSPICIOUS_INSTRUCTION_MANIPULATION", ThreatType.SUSPICIOUS_INSTRUCTION,
            "PII_SENSITIVE_INFO", ThreatType.PII,
            "SECRET_CREDENTIAL_EXPOSURE", ThreatType.SECRET
    );

    public List<LexiconThreatMappingResult> mapAll(List<EvaluatedLexiconEvidence> evidence) {
        if (evidence == null || evidence.isEmpty()) {
            return List.of();
        }
        return evidence.stream()
                .map(this::map)
                .toList();
    }

    public LexiconThreatMappingResult map(EvaluatedLexiconEvidence evidence) {
        if (evidence == null) {
            return unmapped(null, null, 0, null, 0.0, false, null, null,
                    "No lexicon evidence was provided.");
        }

        ThreatType threatType = evidence.getCategory() == null ? null : MVP_CATEGORY_MAPPINGS.get(evidence.getCategory());
        if (threatType == null) {
            return unmapped(
                    evidence.getRuleId(),
                    evidence.getCategory(),
                    evidence.getPoints(),
                    evidence.getSignalLevel(),
                    evidence.getConfidence(),
                    evidence.isContextRequired(),
                    evidence.getMatchType(),
                    evidence.getStatus(),
                    "Lexicon category is currently outside the MVP threat model."
            );
        }

        return new LexiconThreatMappingResult(
                evidence.getRuleId(),
                evidence.getCategory(),
                threatType,
                LexiconCategoryMappingStatus.MAPPED,
                evidence.getPoints(),
                evidence.getSignalLevel(),
                evidence.getConfidence(),
                evidence.isContextRequired(),
                evidence.getMatchType(),
                evidence.getStatus(),
                evidence.getEvaluationReason()
        );
    }

    private LexiconThreatMappingResult unmapped(
            String ruleId,
            String category,
            int points,
            com.agentguard.model.SignalLevel signalLevel,
            double confidence,
            boolean contextRequired,
            com.agentguard.model.MatchType matchType,
            com.agentguard.model.LexiconEvidenceStatus evidenceStatus,
            String explanation) {
        return new LexiconThreatMappingResult(
                ruleId,
                category,
                null,
                LexiconCategoryMappingStatus.UNMAPPED,
                points,
                signalLevel,
                confidence,
                contextRequired,
                matchType,
                evidenceStatus,
                explanation
        );
    }
}
