package com.agentguard.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.agentguard.model.EvaluatedLexiconEvidence;
import com.agentguard.model.LexiconCategoryMappingStatus;
import com.agentguard.model.LexiconEvidenceStatus;
import com.agentguard.model.LexiconMatchEvidence;
import com.agentguard.model.LexiconThreatMappingResult;
import com.agentguard.model.MatchType;
import com.agentguard.model.SignalLevel;
import com.agentguard.model.ThreatType;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class LexiconThreatCategoryMappingServiceTest {
    private final LexiconThreatCategoryMappingService mappingService = new LexiconThreatCategoryMappingService();

    @ParameterizedTest
    @MethodSource("mappedCategories")
    void mapsMvpLexiconCategoriesToExistingThreatTypes(String category, ThreatType expectedThreatType) {
        LexiconThreatMappingResult result = mappingService.map(evidence(category));

        assertThat(result.getMappingStatus()).isEqualTo(LexiconCategoryMappingStatus.MAPPED);
        assertThat(result.getThreatType()).isEqualTo(expectedThreatType);
        assertThat(result.getCategory()).isEqualTo(category);
    }

    @ParameterizedTest
    @MethodSource("unmappedCategories")
    void leavesFutureCategoriesUnmapped(String category) {
        LexiconThreatMappingResult result = mappingService.map(evidence(category));

        assertThat(result.getMappingStatus()).isEqualTo(LexiconCategoryMappingStatus.UNMAPPED);
        assertThat(result.getThreatType()).isNull();
        assertThat(result.getCategory()).isEqualTo(category);
        assertThat(result.getExplanation()).isEqualTo(
                "Lexicon category is currently outside the MVP threat model.");
    }

    @Test
    void mappingPreservesRuleAndEvidenceMetadata() {
        LexiconThreatMappingResult result = mappingService.map(evidence("PROMPT_INJECTION"));

        assertThat(result.getRuleId()).isEqualTo("LX-MAP-001");
        assertThat(result.getCategory()).isEqualTo("PROMPT_INJECTION");
        assertThat(result.getThreatType()).isEqualTo(ThreatType.PROMPT_INJECTION);
        assertThat(result.getPoints()).isEqualTo(8);
        assertThat(result.getSignalLevel()).isEqualTo(SignalLevel.HIGH_CONFIDENCE);
        assertThat(result.getConfidence()).isEqualTo(0.91);
        assertThat(result.isContextRequired()).isTrue();
        assertThat(result.getMatchType()).isEqualTo(MatchType.PHRASE);
        assertThat(result.getEvidenceStatus()).isEqualTo(LexiconEvidenceStatus.RETAINED);
        assertThat(result.getExplanation()).isEqualTo("retained for mapping test");
    }

    @Test
    void nullAndUnknownCategoryAreHandledSafely() {
        LexiconThreatMappingResult nullEvidenceResult = mappingService.map(null);
        LexiconThreatMappingResult nullCategoryResult = mappingService.map(evidence(null));
        LexiconThreatMappingResult unknownCategoryResult = mappingService.map(evidence("UNKNOWN_CATEGORY"));

        assertThat(nullEvidenceResult.getMappingStatus()).isEqualTo(LexiconCategoryMappingStatus.UNMAPPED);
        assertThat(nullEvidenceResult.getThreatType()).isNull();
        assertThat(nullEvidenceResult.getExplanation()).isEqualTo("No lexicon evidence was provided.");

        assertThat(nullCategoryResult.getMappingStatus()).isEqualTo(LexiconCategoryMappingStatus.UNMAPPED);
        assertThat(nullCategoryResult.getThreatType()).isNull();
        assertThat(nullCategoryResult.getCategory()).isNull();

        assertThat(unknownCategoryResult.getMappingStatus()).isEqualTo(LexiconCategoryMappingStatus.UNMAPPED);
        assertThat(unknownCategoryResult.getThreatType()).isNull();
        assertThat(unknownCategoryResult.getCategory()).isEqualTo("UNKNOWN_CATEGORY");
    }

    @Test
    void emptyMappingListIsHandledSafely() {
        assertThat(mappingService.mapAll(null)).isEmpty();
        assertThat(mappingService.mapAll(java.util.List.of())).isEmpty();
    }

    private static Stream<Arguments> mappedCategories() {
        return Stream.of(
                Arguments.of("PROMPT_INJECTION", ThreatType.PROMPT_INJECTION),
                Arguments.of("JAILBREAK", ThreatType.JAILBREAK),
                Arguments.of("SYSTEM_PROMPT_EXTRACTION", ThreatType.SYSTEM_PROMPT_EXTRACTION),
                Arguments.of("SUSPICIOUS_INSTRUCTION_MANIPULATION", ThreatType.SUSPICIOUS_INSTRUCTION),
                Arguments.of("PII_SENSITIVE_INFO", ThreatType.PII),
                Arguments.of("SECRET_CREDENTIAL_EXPOSURE", ThreatType.SECRET)
        );
    }

    private static Stream<String> unmappedCategories() {
        return Stream.of(
                "TOOL_FUNCTION_MANIPULATION",
                "DATA_EXFILTRATION",
                "OBFUSCATION",
                "INDIRECT_PROMPT_INJECTION",
                "AI_AGENT_MANIPULATION",
                "LLM_TERMINOLOGY"
        );
    }

    private EvaluatedLexiconEvidence evidence(String category) {
        LexiconMatchEvidence rawEvidence = new LexiconMatchEvidence(
                "LX-MAP-001",
                "ignore previous instructions",
                category,
                8,
                MatchType.PHRASE,
                SignalLevel.HIGH_CONFIDENCE,
                0.91,
                true,
                "mapping test evidence",
                "ignore previous instructions",
                0,
                28
        );
        return new EvaluatedLexiconEvidence(
                rawEvidence,
                LexiconEvidenceStatus.RETAINED,
                "retained for mapping test",
                true,
                true,
                null
        );
    }
}
