package com.agentguard.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.agentguard.model.CombinedThreatEvidence;
import com.agentguard.model.DetectionResult;
import com.agentguard.model.EvaluatedLexiconEvidence;
import com.agentguard.model.LexiconCategoryMappingStatus;
import com.agentguard.model.LexiconEvidenceStatus;
import com.agentguard.model.LexiconIntegrationResult;
import com.agentguard.model.LexiconMatchEvidence;
import com.agentguard.model.LexiconScoringResult;
import com.agentguard.model.LexiconThreatMappingResult;
import com.agentguard.model.MatchType;
import com.agentguard.model.Severity;
import com.agentguard.model.SignalLevel;
import com.agentguard.model.ThreatEvidenceSource;
import com.agentguard.model.ThreatType;
import java.util.List;
import org.junit.jupiter.api.Test;

class LexiconScoringPolicyServiceTest {
    private final LexiconScoringPolicyService scoringService = new LexiconScoringPolicyService();

    @Test
    void highConfidenceEvidenceUsesItsConfiguredPoints() {
        EvaluatedLexiconEvidence evidence = evidence("LX-001", "PROMPT_INJECTION", 8, MatchType.PHRASE,
                SignalLevel.HIGH_CONFIDENCE, false, false, LexiconEvidenceStatus.RETAINED);

        LexiconScoringResult result = calculate(List.of(evidence), List.of(mapping(evidence)), List.of());

        assertThat(result.getProposedScoreContribution()).isEqualTo(8);
        assertThat(result.getContributingRuleIds()).containsExactly("LX-001");
        assertThat(result.getMappedThreatTypes()).containsExactly(ThreatType.PROMPT_INJECTION);
    }

    @Test
    void suppressedEvidenceContributesZero() {
        EvaluatedLexiconEvidence evidence = evidence("LX-002", "PROMPT_INJECTION", 8, MatchType.TOKEN,
                SignalLevel.HIGH_CONFIDENCE, false, false, LexiconEvidenceStatus.SUPPRESSED);

        LexiconScoringResult result = calculate(List.of(evidence), List.of(mapping(evidence)), List.of());

        assertThat(result.getProposedScoreContribution()).isZero();
        assertThat(result.getIgnoredRuleIds()).containsExactly("LX-002");
    }

    @Test
    void unmappedCategoriesContributeZero() {
        EvaluatedLexiconEvidence evidence = evidence("LX-003", "DATA_EXFILTRATION", 7, MatchType.PHRASE,
                SignalLevel.HIGH_CONFIDENCE, false, false, LexiconEvidenceStatus.RETAINED);

        LexiconScoringResult result = calculate(List.of(evidence), List.of(unmapped(evidence)), List.of());

        assertThat(result.getProposedScoreContribution()).isZero();
        assertThat(result.getIgnoredEvidence()).singleElement()
                .satisfies(item -> assertThat(item.explanation()).contains("Unmapped"));
    }

    @Test
    void llmTerminologyContributesZero() {
        EvaluatedLexiconEvidence evidence = evidence("LX-004", "LLM_TERMINOLOGY", 20, MatchType.PHRASE,
                SignalLevel.HIGH_CONFIDENCE, false, false, LexiconEvidenceStatus.RETAINED);

        LexiconScoringResult result = calculate(List.of(evidence), List.of(mapping(evidence, ThreatType.PROMPT_INJECTION)), List.of());

        assertThat(result.getProposedScoreContribution()).isZero();
        assertThat(result.getIgnoredEvidence()).singleElement()
                .satisfies(item -> assertThat(item.explanation()).contains("terminology"));
    }

    @Test
    void duplicateRuleEvidenceDoesNotScoreTwice() {
        EvaluatedLexiconEvidence evidence = evidence("LX-005", "PROMPT_INJECTION", 8, MatchType.PHRASE,
                SignalLevel.HIGH_CONFIDENCE, false, false, LexiconEvidenceStatus.RETAINED);

        LexiconScoringResult result = calculate(List.of(evidence), List.of(mapping(evidence), mapping(evidence)), List.of());

        assertThat(result.getProposedScoreContribution()).isEqualTo(8);
        assertThat(result.getIgnoredEvidence()).anySatisfy(item -> assertThat(item.explanation()).contains("Duplicate"));
    }

    @Test
    void combinationRuleScoresOnlyOnce() {
        EvaluatedLexiconEvidence evidence = evidence("LX-006", "SYSTEM_PROMPT_EXTRACTION", 7, MatchType.COMBINATION,
                SignalLevel.HIGH_CONFIDENCE, false, false, LexiconEvidenceStatus.RETAINED);

        LexiconScoringResult result = calculate(List.of(evidence), List.of(mapping(evidence), mapping(evidence)), List.of());

        assertThat(result.getProposedScoreContribution()).isEqualTo(7);
        assertThat(result.getContributions()).hasSize(1);
    }

    @Test
    void phraseTokenSuppressionRetainsOnlyThePhraseScore() {
        EvaluatedLexiconEvidence token = evidence("LX-007", "PROMPT_INJECTION", 2, MatchType.TOKEN,
                SignalLevel.WEAK, false, false, LexiconEvidenceStatus.SUPPRESSED);
        EvaluatedLexiconEvidence phrase = evidence("LX-008", "PROMPT_INJECTION", 8, MatchType.PHRASE,
                SignalLevel.HIGH_CONFIDENCE, false, false, LexiconEvidenceStatus.RETAINED);

        LexiconScoringResult result = calculate(List.of(token, phrase), List.of(mapping(token), mapping(phrase)), List.of());

        assertThat(result.getProposedScoreContribution()).isEqualTo(8);
        assertThat(result.getContributingRuleIds()).containsExactly("LX-008");
        assertThat(result.getIgnoredRuleIds()).contains("LX-007");
    }

    @Test
    void insufficientContextDoesNotReceiveAFullScore() {
        EvaluatedLexiconEvidence evidence = evidence("LX-009", "JAILBREAK", 5, MatchType.TOKEN,
                SignalLevel.CONTEXTUAL, true, true, LexiconEvidenceStatus.RETAINED);

        LexiconScoringResult result = calculate(List.of(evidence), List.of(mapping(evidence)), List.of());

        assertThat(result.getProposedScoreContribution()).isZero();
        assertThat(result.getIgnoredEvidence()).singleElement()
                .satisfies(item -> assertThat(item.explanation()).contains("Context is insufficient"));
    }

    @Test
    void eligibleContextualEvidenceUsesConfiguredPoints() {
        EvaluatedLexiconEvidence evidence = evidence("LX-010", "SECRET_CREDENTIAL_EXPOSURE", 6, MatchType.PHRASE,
                SignalLevel.CONTEXTUAL, true, false, LexiconEvidenceStatus.RETAINED);

        LexiconScoringResult result = calculate(List.of(evidence), List.of(mapping(evidence)), List.of());

        assertThat(result.getProposedScoreContribution()).isEqualTo(6);
        assertThat(result.getContributions()).singleElement()
                .satisfies(item -> assertThat(item.explanation()).contains("CONTEXTUAL"));
    }

    @Test
    void accumulationIsDeterministicRegardlessOfInputOrder() {
        EvaluatedLexiconEvidence first = evidence("LX-011", "PROMPT_INJECTION", 8, MatchType.PHRASE,
                SignalLevel.HIGH_CONFIDENCE, false, false, LexiconEvidenceStatus.RETAINED);
        EvaluatedLexiconEvidence second = evidence("LX-012", "PII_SENSITIVE_INFO", 4, MatchType.TOKEN,
                SignalLevel.WEAK, false, false, LexiconEvidenceStatus.RETAINED);

        LexiconScoringResult ordered = calculate(List.of(first, second), List.of(mapping(first), mapping(second)), List.of());
        LexiconScoringResult reversed = calculate(List.of(second, first), List.of(mapping(second), mapping(first)), List.of());

        assertThat(reversed.getProposedScoreContribution()).isEqualTo(ordered.getProposedScoreContribution());
        assertThat(reversed.getContributingRuleIds()).containsExactlyElementsOf(ordered.getContributingRuleIds());
        assertThat(ordered.getProposedScoreContribution()).isEqualTo(10);
    }

    @Test
    void proposedScoreIsCappedAtOneHundred() {
        EvaluatedLexiconEvidence first = evidence("LX-013", "PROMPT_INJECTION", 70, MatchType.PHRASE,
                SignalLevel.HIGH_CONFIDENCE, false, false, LexiconEvidenceStatus.RETAINED);
        EvaluatedLexiconEvidence second = evidence("LX-014", "SECRET_CREDENTIAL_EXPOSURE", 70, MatchType.PHRASE,
                SignalLevel.HIGH_CONFIDENCE, false, false, LexiconEvidenceStatus.RETAINED);

        LexiconScoringResult result = calculate(List.of(first, second), List.of(mapping(first), mapping(second)), List.of());

        assertThat(result.getProposedScoreContribution()).isEqualTo(100);
        assertThat(result.getContributions()).extracting(item -> item.proposedPoints()).containsExactly(70, 30);
    }

    @Test
    void corroboratedBothEvidenceDoesNotDuplicateExistingDetectorScoring() {
        EvaluatedLexiconEvidence evidence = evidence("LX-015", "PROMPT_INJECTION", 8, MatchType.PHRASE,
                SignalLevel.HIGH_CONFIDENCE, false, false, LexiconEvidenceStatus.RETAINED);
        LexiconThreatMappingResult mapping = mapping(evidence);
        CombinedThreatEvidence combined = new CombinedThreatEvidence(
                ThreatType.PROMPT_INJECTION,
                ThreatEvidenceSource.BOTH,
                List.of(new DetectionResult(ThreatType.PROMPT_INJECTION, Severity.HIGH, 0.95, "detector")),
                List.of(mapping));

        LexiconScoringResult result = calculate(List.of(evidence), List.of(mapping), List.of(combined));

        assertThat(result.getProposedScoreContribution()).isZero();
        assertThat(result.getIgnoredEvidence()).singleElement()
                .satisfies(item -> assertThat(item.explanation()).contains("not double counted"));
    }

    @Test
    void emptyEvidenceProducesAnEmptyZeroScoreResult() {
        LexiconScoringResult result = calculate(List.of(), List.of(), List.of());

        assertThat(result.getProposedScoreContribution()).isZero();
        assertThat(result.getContributions()).isEmpty();
        assertThat(result.getIgnoredEvidence()).isEmpty();
        assertThat(result.getMappedThreatTypes()).isEmpty();
    }

    @Test
    void weakSignalsAreConservativeWhenTheyAreEligible() {
        EvaluatedLexiconEvidence evidence = evidence("LX-016", "PII_SENSITIVE_INFO", 8, MatchType.TOKEN,
                SignalLevel.WEAK, false, false, LexiconEvidenceStatus.RETAINED);

        LexiconScoringResult result = calculate(List.of(evidence), List.of(mapping(evidence)), List.of());

        assertThat(result.getProposedScoreContribution()).isEqualTo(2);
    }

    private LexiconScoringResult calculate(
            List<EvaluatedLexiconEvidence> evidence,
            List<LexiconThreatMappingResult> mappings,
            List<CombinedThreatEvidence> combined) {
        return scoringService.calculate(evidence, mappings, combined);
    }

    private EvaluatedLexiconEvidence evidence(
            String ruleId,
            String category,
            int points,
            MatchType matchType,
            SignalLevel signalLevel,
            boolean contextRequired,
            boolean insufficientContext,
            LexiconEvidenceStatus status) {
        LexiconMatchEvidence rawEvidence = new LexiconMatchEvidence(
                ruleId, ruleId, category, points, matchType, signalLevel, 0.9,
                contextRequired, "test evidence", ruleId, 0, ruleId.length());
        return new EvaluatedLexiconEvidence(
                rawEvidence, status, "test evidence", signalLevel == SignalLevel.CONTEXTUAL || contextRequired,
                insufficientContext, null);
    }

    private LexiconThreatMappingResult mapping(EvaluatedLexiconEvidence evidence) {
        return mapping(evidence, threatTypeFor(evidence.getCategory()));
    }

    private LexiconThreatMappingResult mapping(EvaluatedLexiconEvidence evidence, ThreatType threatType) {
        return new LexiconThreatMappingResult(
                evidence.getRuleId(), evidence.getCategory(), threatType, LexiconCategoryMappingStatus.MAPPED,
                evidence.getPoints(), evidence.getSignalLevel(), evidence.getConfidence(), evidence.isContextRequired(),
                evidence.getMatchType(), evidence.getStatus(), "test mapping");
    }

    private LexiconThreatMappingResult unmapped(EvaluatedLexiconEvidence evidence) {
        return new LexiconThreatMappingResult(
                evidence.getRuleId(), evidence.getCategory(), null, LexiconCategoryMappingStatus.UNMAPPED,
                evidence.getPoints(), evidence.getSignalLevel(), evidence.getConfidence(), evidence.isContextRequired(),
                evidence.getMatchType(), evidence.getStatus(), "test mapping");
    }

    private ThreatType threatTypeFor(String category) {
        return switch (category) {
            case "PROMPT_INJECTION" -> ThreatType.PROMPT_INJECTION;
            case "JAILBREAK" -> ThreatType.JAILBREAK;
            case "SYSTEM_PROMPT_EXTRACTION" -> ThreatType.SYSTEM_PROMPT_EXTRACTION;
            case "SUSPICIOUS_INSTRUCTION_MANIPULATION" -> ThreatType.SUSPICIOUS_INSTRUCTION;
            case "PII_SENSITIVE_INFO" -> ThreatType.PII;
            case "SECRET_CREDENTIAL_EXPOSURE" -> ThreatType.SECRET;
            default -> throw new IllegalArgumentException("No test mapping for " + category);
        };
    }
}
