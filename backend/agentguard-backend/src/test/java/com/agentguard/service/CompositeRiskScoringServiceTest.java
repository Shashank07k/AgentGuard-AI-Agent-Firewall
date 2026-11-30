package com.agentguard.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.agentguard.model.CombinedThreatEvidence;
import com.agentguard.model.CompositeRiskScoringResult;
import com.agentguard.model.DetectionResult;
import com.agentguard.model.LexiconIgnoredEvidence;
import com.agentguard.model.LexiconScoreContribution;
import com.agentguard.model.LexiconScoringResult;
import com.agentguard.model.Severity;
import com.agentguard.model.ThreatEvidenceSource;
import com.agentguard.model.ThreatType;
import java.util.List;
import org.junit.jupiter.api.Test;

class CompositeRiskScoringServiceTest {
    private final CompositeRiskScoringService compositeScoringService = new CompositeRiskScoringService();

    @Test
    void zeroDetectorAndZeroLexiconScoreProducesZero() {
        CompositeRiskScoringResult result = calculate(0, score(0), List.of());

        assertThat(result.getCombinedScore()).isZero();
        assertThat(result.getAcceptedLexiconScore()).isZero();
    }

    @Test
    void detectorOnlyScoreIsRetained() {
        CompositeRiskScoringResult result = calculate(40, score(0), List.of());

        assertThat(result.getDetectorScore()).isEqualTo(40);
        assertThat(result.getCombinedScore()).isEqualTo(40);
    }

    @Test
    void independentLexiconScoreIsAcceptedWithoutDetectorScore() {
        CompositeRiskScoringResult result = calculate(0, score(20, contribution("LX-001", ThreatType.SECRET, 20)), List.of());

        assertThat(result.getAcceptedLexiconScore()).isEqualTo(20);
        assertThat(result.getCombinedScore()).isEqualTo(20);
    }

    @Test
    void independentDetectorAndLexiconScoresAccumulate() {
        CompositeRiskScoringResult result = calculate(40, score(20, contribution("LX-002", ThreatType.SECRET, 20)), List.of());

        assertThat(result.getCombinedScore()).isEqualTo(60);
        assertThat(result.getAcceptedLexiconContributions()).hasSize(1);
    }

    @Test
    void combinedScoreIsCappedAtOneHundred() {
        CompositeRiskScoringResult result = calculate(90, score(30, contribution("LX-003", ThreatType.SECRET, 30)), List.of());

        assertThat(result.getAcceptedLexiconScore()).isEqualTo(10);
        assertThat(result.getCombinedScore()).isEqualTo(100);
        assertThat(result.isCapped()).isTrue();
    }

    @Test
    void bothProvenancePreventsDuplicateLexiconContribution() {
        LexiconScoreContribution contribution = contribution("LX-004", ThreatType.PROMPT_INJECTION, 8);
        CompositeRiskScoringResult result = calculate(40, score(8, contribution), List.of(both(ThreatType.PROMPT_INJECTION)));

        assertThat(result.getAcceptedLexiconScore()).isZero();
        assertThat(result.getCombinedScore()).isEqualTo(40);
        assertThat(result.getIgnoredLexiconContributions()).anySatisfy(
                ignored -> assertThat(ignored.explanation()).contains("detector scoring remains authoritative"));
    }

    @Test
    void detectorPromptInjectionAndIndependentLexiconSecretCanCoexist() {
        CompositeRiskScoringResult result = calculate(40,
                score(20, contribution("LX-005", ThreatType.SECRET, 20)),
                List.of(both(ThreatType.PROMPT_INJECTION)));

        assertThat(result.getCombinedScore()).isEqualTo(60);
        assertThat(result.getAcceptedLexiconContributions())
                .extracting(LexiconScoreContribution::threatType)
                .containsExactly(ThreatType.SECRET);
    }

    @Test
    void suppressedEvidenceAlreadyIgnoredByTheLexiconPolicyRemainsAtZero() {
        CompositeRiskScoringResult result = calculate(40,
                score(0, List.of(), List.of(new LexiconIgnoredEvidence("LX-006", "Suppressed lexicon evidence contributes zero points."))),
                List.of());

        assertThat(result.getCombinedScore()).isEqualTo(40);
        assertThat(result.getIgnoredLexiconContributions()).singleElement()
                .satisfies(ignored -> assertThat(ignored.explanation()).contains("Suppressed"));
    }

    @Test
    void unmappedEvidenceAlreadyIgnoredByTheLexiconPolicyRemainsAtZero() {
        CompositeRiskScoringResult result = calculate(0,
                score(0, List.of(), List.of(new LexiconIgnoredEvidence("LX-007", "Unmapped lexicon category contributes zero points."))),
                List.of());

        assertThat(result.getCombinedScore()).isZero();
        assertThat(result.getIgnoredLexiconContributions()).singleElement()
                .satisfies(ignored -> assertThat(ignored.explanation()).contains("Unmapped"));
    }

    @Test
    void llmTerminologyAlreadyIgnoredByTheLexiconPolicyRemainsAtZero() {
        CompositeRiskScoringResult result = calculate(0,
                score(0, List.of(), List.of(new LexiconIgnoredEvidence("LX-008", "LLM terminology is supporting context and contributes zero points."))),
                List.of());

        assertThat(result.getCombinedScore()).isZero();
        assertThat(result.getIgnoredLexiconContributions()).singleElement()
                .satisfies(ignored -> assertThat(ignored.explanation()).contains("LLM terminology"));
    }

    @Test
    void insufficientContextEvidenceAlreadyIgnoredByTheLexiconPolicyRemainsAtZero() {
        CompositeRiskScoringResult result = calculate(0,
                score(0, List.of(), List.of(new LexiconIgnoredEvidence("LX-009", "Context is insufficient; this signal contributes zero points."))),
                List.of());

        assertThat(result.getCombinedScore()).isZero();
        assertThat(result.getIgnoredLexiconContributions()).singleElement()
                .satisfies(ignored -> assertThat(ignored.explanation()).contains("Context is insufficient"));
    }

    @Test
    void duplicateRuleProducesOnlyTheSingleContributionPreparedByTheLexiconPolicy() {
        CompositeRiskScoringResult result = calculate(0,
                score(8, contribution("LX-010", ThreatType.PROMPT_INJECTION, 8)), List.of());

        assertThat(result.getAcceptedLexiconScore()).isEqualTo(8);
        assertThat(result.getAcceptedLexiconContributions()).hasSize(1);
    }

    @Test
    void phraseCoveredTokenRemainsIgnoredByTheLexiconPolicy() {
        CompositeRiskScoringResult result = calculate(0,
                score(8,
                        List.of(contribution("LX-012", ThreatType.PROMPT_INJECTION, 8)),
                        List.of(new LexiconIgnoredEvidence("LX-011", "Suppressed lexicon evidence contributes zero points."))),
                List.of());

        assertThat(result.getCombinedScore()).isEqualTo(8);
        assertThat(result.getIgnoredLexiconContributions())
                .extracting(LexiconIgnoredEvidence::ruleId)
                .contains("LX-011");
    }

    @Test
    void emptyEvidenceLeavesTheDetectorScoreUntouched() {
        CompositeRiskScoringResult result = calculate(40, null, List.of());

        assertThat(result.getCombinedScore()).isEqualTo(40);
        assertThat(result.getAcceptedLexiconContributions()).isEmpty();
    }

    @Test
    void invalidDetectorScoresAreNormalizedToTheSupportedRange() {
        CompositeRiskScoringResult negative = calculate(-5, score(20, contribution("LX-013", ThreatType.SECRET, 20)), List.of());
        CompositeRiskScoringResult oversized = calculate(130, score(20, contribution("LX-014", ThreatType.SECRET, 20)), List.of());

        assertThat(negative.getCombinedScore()).isEqualTo(20);
        assertThat(oversized.getCombinedScore()).isEqualTo(100);
        assertThat(negative.isCapped()).isTrue();
        assertThat(oversized.isCapped()).isTrue();
    }

    @Test
    void allCombinedScoresStayWithinTheSupportedRange() {
        assertThat(calculate(-20, score(0), List.of()).getCombinedScore()).isBetween(0, 100);
        assertThat(calculate(50, score(60, contribution("LX-015", ThreatType.SECRET, 60)), List.of()).getCombinedScore())
                .isBetween(0, 100);
        assertThat(calculate(150, score(60, contribution("LX-016", ThreatType.SECRET, 60)), List.of()).getCombinedScore())
                .isBetween(0, 100);
    }

    private CompositeRiskScoringResult calculate(
            int detectorScore,
            LexiconScoringResult lexiconScore,
            List<CombinedThreatEvidence> evidence) {
        return compositeScoringService.calculate(detectorScore, lexiconScore, evidence);
    }

    private LexiconScoringResult score(int points, LexiconScoreContribution... contributions) {
        return score(points, List.of(contributions), List.of());
    }

    private LexiconScoringResult score(
            int points,
            List<LexiconScoreContribution> contributions,
            List<LexiconIgnoredEvidence> ignoredEvidence) {
        return new LexiconScoringResult(points, contributions, ignoredEvidence, List.of());
    }

    private LexiconScoreContribution contribution(String ruleId, ThreatType threatType, int points) {
        return new LexiconScoreContribution(ruleId, threatType, points, "Eligible lexicon evidence.");
    }

    private CombinedThreatEvidence both(ThreatType threatType) {
        return new CombinedThreatEvidence(
                threatType,
                ThreatEvidenceSource.BOTH,
                List.of(new DetectionResult(threatType, Severity.HIGH, 0.9, "Detector evidence.")),
                List.of());
    }
}
