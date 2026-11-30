package com.agentguard.service;

import java.util.List;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.agentguard.dto.AnalyzePromptResponse;
import com.agentguard.model.Request;
import com.agentguard.model.Threat;
import com.agentguard.repository.RequestRepository;
import com.agentguard.repository.ThreatRepository;

/**
 * Service responsible for processing prompt analysis requests.
 * Uses SecurityAnalysisPipeline as the central orchestration layer
 * and manages persistence of requests and threat audit records.
 */
@Service
public class PromptAnalysisService {

    private static final Logger LOGGER = LoggerFactory.getLogger(PromptAnalysisService.class);
    private static final boolean DEFAULT_LLM_CONTACTED = false;

    private final RequestRepository requestRepository;
    private final ThreatRepository threatRepository;
    private final SecurityAnalysisPipeline securityAnalysisPipeline;

    public PromptAnalysisService(
            RequestRepository requestRepository,
            ThreatRepository threatRepository,
            SecurityAnalysisPipeline securityAnalysisPipeline
    ) {
        this.requestRepository = requestRepository;
        this.threatRepository = threatRepository;
        this.securityAnalysisPipeline = securityAnalysisPipeline;
    }

    @Transactional
    public AnalyzePromptResponse analyze(String prompt) {
        AnalysisResult analysisResult = analyzePrompt(prompt);

        return new AnalyzePromptResponse(
                analysisResult.requestId(),
                analysisResult.riskScore(),
                analysisResult.decision(),
                analysisResult.threats(),
                DEFAULT_LLM_CONTACTED,
                analysisResult.detectorRiskScore(),
                analysisResult.proposedLexiconScore(),
                analysisResult.acceptedLexiconScore(),
                analysisResult.acceptedLexiconContributions(),
                analysisResult.ignoredLexiconContributions(),
                analysisResult.lexiconProcessingFailed(),
                analysisResult.triggeredDetectors(),
                analysisResult.obfuscationDetected(),
                analysisResult.suspiciousSegmentCount()
        );
    }

    @Transactional
    public AnalysisResult analyzePrompt(String prompt) {
        String requestId = nextRequestId();
        SecurityPipelineResult pipelineResult = securityAnalysisPipeline.analyze(prompt);

        Request request = new Request(
                requestId,
                prompt,
                pipelineResult.normalizedPrompt(),
                pipelineResult.finalRiskScore(),
                pipelineResult.decision(),
                DEFAULT_LLM_CONTACTED
        );
        requestRepository.save(request);

        threatRepository.saveAll(pipelineResult.findings().stream()
                .map(finding -> new Threat(
                        requestId,
                        finding.threatType(),
                        finding.severity(),
                        finding.confidence(),
                        finding.description()
                ))
                .toList());

        return new AnalysisResult(
                requestId,
                prompt,
                pipelineResult.normalizedPrompt(),
                pipelineResult.finalRiskScore(),
                pipelineResult.decision(),
                pipelineResult.threats(),
                pipelineResult.compositeScore().getDetectorScore(),
                pipelineResult.compositeScore().getProposedLexiconScore(),
                pipelineResult.compositeScore().getAcceptedLexiconScore(),
                pipelineResult.compositeScore().getAcceptedLexiconContributions(),
                pipelineResult.compositeScore().getIgnoredLexiconContributions(),
                pipelineResult.failClosedTriggered(),
                pipelineResult.triggeredDetectors(),
                pipelineResult.obfuscationDetected(),
                pipelineResult.suspiciousSegmentCount()
        );
    }

    @Transactional
    public void markDemoAgentContacted(String requestId) {
        Request request = requestRepository.findByRequestId(requestId)
                .orElseThrow(() -> new IllegalArgumentException("Unknown request ID: " + requestId));
        request.setLlmContacted(true);
    }

    private String nextRequestId() {
        long nextNumber = requestRepository.count() + 1;
        return "AG-%06d".formatted(nextNumber);
    }
}
