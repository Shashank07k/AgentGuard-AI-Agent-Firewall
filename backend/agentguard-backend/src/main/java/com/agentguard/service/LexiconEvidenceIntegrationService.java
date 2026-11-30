package com.agentguard.service;

import com.agentguard.model.CombinedThreatEvidence;
import com.agentguard.model.DetectionResult;
import com.agentguard.model.EvaluatedLexiconEvidence;
import com.agentguard.model.LexiconCategoryMappingStatus;
import com.agentguard.model.LexiconEvidenceStatus;
import com.agentguard.model.LexiconIntegrationResult;
import com.agentguard.model.LexiconMatchEvidence;
import com.agentguard.model.LexiconThreatMappingResult;
import com.agentguard.model.ThreatEvidenceSource;
import com.agentguard.model.ThreatLexiconRule;
import com.agentguard.model.ThreatType;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.stereotype.Service;

@Service
public class LexiconEvidenceIntegrationService {
    private final PromptNormalizer promptNormalizer;
    private final SecurityEngine securityEngine;
    private final RiskEngine riskEngine;
    private final DecisionEngine decisionEngine;
    private final ThreatLexiconLoaderService threatLexiconLoaderService;
    private final ThreatLexiconMatcherService threatLexiconMatcherService;
    private final ThreatLexiconEvidenceEvaluatorService threatLexiconEvidenceEvaluatorService;
    private final LexiconThreatCategoryMappingService lexiconThreatCategoryMappingService;

    public LexiconEvidenceIntegrationService(
            PromptNormalizer promptNormalizer,
            SecurityEngine securityEngine,
            RiskEngine riskEngine,
            DecisionEngine decisionEngine,
            ThreatLexiconLoaderService threatLexiconLoaderService,
            ThreatLexiconMatcherService threatLexiconMatcherService,
            ThreatLexiconEvidenceEvaluatorService threatLexiconEvidenceEvaluatorService,
            LexiconThreatCategoryMappingService lexiconThreatCategoryMappingService) {
        this.promptNormalizer = promptNormalizer;
        this.securityEngine = securityEngine;
        this.riskEngine = riskEngine;
        this.decisionEngine = decisionEngine;
        this.threatLexiconLoaderService = threatLexiconLoaderService;
        this.threatLexiconMatcherService = threatLexiconMatcherService;
        this.threatLexiconEvidenceEvaluatorService = threatLexiconEvidenceEvaluatorService;
        this.lexiconThreatCategoryMappingService = lexiconThreatCategoryMappingService;
    }

    public LexiconIntegrationResult analyze(String prompt, String lexiconResourcePath) {
        String normalizedPrompt = promptNormalizer.normalize(prompt);
        List<DetectionResult> detectorResults = securityEngine.analyze(normalizedPrompt);
        return analyzeNormalized(normalizedPrompt, detectorResults, lexiconResourcePath);
    }

    public LexiconIntegrationResult analyzeNormalized(
            String normalizedPrompt,
            List<DetectionResult> detectorResults,
            String lexiconResourcePath) {
        List<DetectionResult> detectorResultsForScoring = distinctByThreatType(detectorResults);

        List<ThreatLexiconRule> rules = threatLexiconLoaderService.loadRules(lexiconResourcePath);
        List<LexiconMatchEvidence> rawLexiconEvidence = threatLexiconMatcherService.match(normalizedPrompt, rules);
        List<EvaluatedLexiconEvidence> evaluatedLexiconEvidence =
                threatLexiconEvidenceEvaluatorService.evaluate(rawLexiconEvidence);
        List<LexiconThreatMappingResult> mappedResults =
                lexiconThreatCategoryMappingService.mapAll(evaluatedLexiconEvidence);

        List<LexiconThreatMappingResult> mappedLexiconEvidence = mappedResults.stream()
                .filter(result -> result.getMappingStatus() == LexiconCategoryMappingStatus.MAPPED)
                .toList();
        List<LexiconThreatMappingResult> unmappedLexiconEvidence = mappedResults.stream()
                .filter(result -> result.getMappingStatus() == LexiconCategoryMappingStatus.UNMAPPED)
                .toList();

        int detectorRiskScore = riskEngine.calculateRiskScore(detectorResultsForScoring);
        String decision = decisionEngine.decide(detectorRiskScore);

        return new LexiconIntegrationResult(
                normalizedPrompt,
                detectorResults,
                evaluatedLexiconEvidence,
                mappedLexiconEvidence,
                unmappedLexiconEvidence,
                combineEvidence(detectorResults, mappedLexiconEvidence),
                detectorRiskScore,
                decision
        );
    }

    private List<DetectionResult> distinctByThreatType(List<DetectionResult> detectorResults) {
        Map<ThreatType, DetectionResult> distinctResults = new LinkedHashMap<>();
        for (DetectionResult detectorResult : detectorResults) {
            distinctResults.putIfAbsent(detectorResult.threatType(), detectorResult);
        }
        return new ArrayList<>(distinctResults.values());
    }

    private List<CombinedThreatEvidence> combineEvidence(
            List<DetectionResult> detectorResults,
            List<LexiconThreatMappingResult> mappedLexiconEvidence) {
        Map<ThreatType, List<DetectionResult>> detectorEvidenceByThreatType = new LinkedHashMap<>();
        for (DetectionResult detectorResult : detectorResults) {
            detectorEvidenceByThreatType
                    .computeIfAbsent(detectorResult.threatType(), ignored -> new ArrayList<>())
                    .add(detectorResult);
        }

        Map<ThreatType, List<LexiconThreatMappingResult>> lexiconEvidenceByThreatType = new LinkedHashMap<>();
        for (LexiconThreatMappingResult lexiconEvidence : mappedLexiconEvidence) {
            if (lexiconEvidence.getEvidenceStatus() != LexiconEvidenceStatus.RETAINED) {
                continue;
            }
            lexiconEvidenceByThreatType
                    .computeIfAbsent(lexiconEvidence.getThreatType(), ignored -> new ArrayList<>())
                    .add(lexiconEvidence);
        }

        Map<ThreatType, CombinedThreatEvidence> combinedEvidence = new LinkedHashMap<>();
        for (ThreatType threatType : detectorEvidenceByThreatType.keySet()) {
            List<LexiconThreatMappingResult> lexiconEvidence = lexiconEvidenceByThreatType.getOrDefault(threatType, List.of());
            combinedEvidence.put(
                    threatType,
                    new CombinedThreatEvidence(
                            threatType,
                            lexiconEvidence.isEmpty() ? ThreatEvidenceSource.EXISTING_DETECTOR : ThreatEvidenceSource.BOTH,
                            detectorEvidenceByThreatType.get(threatType),
                            lexiconEvidence
                    )
            );
        }
        for (ThreatType threatType : lexiconEvidenceByThreatType.keySet()) {
            if (!combinedEvidence.containsKey(threatType)) {
                combinedEvidence.put(
                        threatType,
                        new CombinedThreatEvidence(
                                threatType,
                                ThreatEvidenceSource.LEXICON,
                                List.of(),
                                lexiconEvidenceByThreatType.get(threatType)
                        )
                );
            }
        }
        return new ArrayList<>(combinedEvidence.values());
    }
}
