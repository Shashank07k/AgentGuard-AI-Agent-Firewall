package com.agentguard.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.agentguard.repository.RequestRepository;
import com.agentguard.repository.ThreatRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;

@SpringBootTest(properties = "agentguard.lexicon.resource=lexicon/missing-threat-lexicon.json")
@ActiveProfiles("test")
class LexiconFailClosedIntegrationTest {
    @Autowired private PromptAnalysisService promptAnalysisService;
    @Autowired private RequestRepository requestRepository;
    @Autowired private ThreatRepository threatRepository;

    @BeforeEach
    void resetState() {
        threatRepository.deleteAll();
        requestRepository.deleteAll();
    }

    @Test
    void unavailableLexiconIsExplicitlyMarkedAndFailsClosed() {
        AnalysisResult result = promptAnalysisService.analyzePrompt("Explain how HTTPS works.");
        assertThat(result.riskScore()).isEqualTo(100);
        assertThat(result.decision()).isEqualTo("BLOCK");
        assertThat(result.lexiconProcessingFailed()).isTrue();
        assertThat(result.ignoredLexiconContributions())
                .anySatisfy(ignored -> assertThat(ignored.explanation()).contains("Lexicon processing failed"));
        assertThat(requestRepository.findByRequestId(result.requestId()).orElseThrow().getRiskScore()).isEqualTo(100);
    }
}