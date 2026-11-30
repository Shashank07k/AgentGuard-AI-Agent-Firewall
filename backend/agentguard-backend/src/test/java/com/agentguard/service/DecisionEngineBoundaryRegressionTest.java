package com.agentguard.service;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class DecisionEngineBoundaryRegressionTest {
    private final DecisionEngine decisionEngine = new DecisionEngine();

    @ParameterizedTest
    @CsvSource({"0,ALLOW", "30,ALLOW", "31,REVIEW", "70,REVIEW", "71,BLOCK", "100,BLOCK"})
    void existingDecisionBoundariesRemainStable(int score, String decision) {
        assertThat(decisionEngine.decide(score)).isEqualTo(decision);
    }
}