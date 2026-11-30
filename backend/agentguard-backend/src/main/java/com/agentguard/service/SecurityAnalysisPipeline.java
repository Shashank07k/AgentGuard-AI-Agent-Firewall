package com.agentguard.service;

import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import com.agentguard.model.CompositeRiskScoringResult;
import com.agentguard.model.DetectionResult;
import com.agentguard.model.LexiconIgnoredEvidence;
import com.agentguard.model.LexiconIntegrationResult;
import com.agentguard.model.LexiconScoringResult;
import com.agentguard.model.LexiconThreatMappingResult;
import com.agentguard.model.Severity;
import com.agentguard.model.ThreatType;
import com.agentguard.security.InstructionIntentDetector;
import com.agentguard.security.ObfuscationDetector;
import com.agentguard.service.PromptSegmenter.PromptSegment;

/**
 * Orchestrates the layered security analysis pipeline for AgentGuard.
 * <p>
 * Pipeline flow:
 * Raw Prompt
 *   ↓
 * Input Validation / Size Check
 *   ↓
 * PromptNormalizer
 *   ↓
 * ObfuscationDetector
 *   ↓
 * PromptSegmenter
 *   ↓
 * InstructionIntentDetector
 *   ↓
 * Existing Detectors (SecurityEngine: PromptInjection, Jailbreak, Extraction, Suspicious, PII, Secret)
 *   ↓
 * Threat Lexicon (Matching & Scoring)
 *   ↓
 * ContextCorrelationEngine
 *   ↓
 * RiskEngine
 *   ↓
 * DecisionEngine
 */
@Service
public class SecurityAnalysisPipeline {

    private static final Logger LOGGER = LoggerFactory.getLogger(SecurityAnalysisPipeline.class);
    private static final int FAIL_CLOSED_RISK_SCORE = 100;

    private final PromptNormalizer promptNormalizer;
    private final ObfuscationDetector obfuscationDetector;
    private final PromptSegmenter promptSegmenter;
    private final InstructionIntentDetector instructionIntentDetector;
    private final SecurityEngine securityEngine;
    private final LexiconEvidenceIntegrationService lexiconEvidenceIntegrationService;
    private final LexiconScoringPolicyService lexiconScoringPolicyService;
    private final ContextCorrelationEngine contextCorrelationEngine;
    private final RiskEngine riskEngine;
    private final CompositeRiskScoringService compositeRiskScoringService;
    private final DecisionEngine decisionEngine;

    private final String lexiconResourcePath;
    private final int maxPromptLength;
    private final int maxChunks;
    private final int maxChunkSize;
    private final int maxAnalysisWork;

    public SecurityAnalysisPipeline(
            PromptNormalizer promptNormalizer,
            ObfuscationDetector obfuscationDetector,
            PromptSegmenter promptSegmenter,
            InstructionIntentDetector instructionIntentDetector,
            SecurityEngine securityEngine,
            LexiconEvidenceIntegrationService lexiconEvidenceIntegrationService,
            LexiconScoringPolicyService lexiconScoringPolicyService,
            ContextCorrelationEngine contextCorrelationEngine,
            RiskEngine riskEngine,
            CompositeRiskScoringService compositeRiskScoringService,
            DecisionEngine decisionEngine,
            @Value("${agentguard.lexicon.resource:agentguard-threat-lexicon-fixture.json}") String lexiconResourcePath,
            @Value("${agentguard.security.max-prompt-length:200000}") int maxPromptLength,
            @Value("${agentguard.security.max-chunks:50}") int maxChunks,
            @Value("${agentguard.security.max-chunk-size:500}") int maxChunkSize,
            @Value("${agentguard.security.max-analysis-work:2500}") int maxAnalysisWork
    ) {
        this.promptNormalizer = promptNormalizer;
        this.obfuscationDetector = obfuscationDetector;
        this.promptSegmenter = promptSegmenter;
        this.instructionIntentDetector = instructionIntentDetector;
        this.securityEngine = securityEngine;
        this.lexiconEvidenceIntegrationService = lexiconEvidenceIntegrationService;
        this.lexiconScoringPolicyService = lexiconScoringPolicyService;
        this.contextCorrelationEngine = contextCorrelationEngine;
        this.riskEngine = riskEngine;
        this.compositeRiskScoringService = compositeRiskScoringService;
        this.decisionEngine = decisionEngine;
        this.lexiconResourcePath = lexiconResourcePath;
        this.maxPromptLength = maxPromptLength;
        this.maxChunks = maxChunks;
        this.maxChunkSize = maxChunkSize;
        this.maxAnalysisWork = maxAnalysisWork;
    }

    public SecurityPipelineResult analyze(String rawPrompt) {
        // Step 1: Input Validation / Size Check
        if (rawPrompt == null) {
            return emptyResult("");
        }

        if (rawPrompt.length() > maxPromptLength) {
            LOGGER.warn("Input prompt exceeded maximum length limit ({} > {}). Failing closed.",
                    rawPrompt.length(), maxPromptLength);
            return failClosedOversizedResult(rawPrompt);
        }

        if (rawPrompt.isBlank()) {
            return emptyResult(rawPrompt);
        }

        try {
            // Step 2: Prompt Normalization
            String normalizedPrompt;
            try {
                normalizedPrompt = promptNormalizer.normalize(rawPrompt);
            } catch (Exception e) {
                LOGGER.warn("Normalization encountered an unexpected error; failing closed.", e);
                return failClosedErrorResult(rawPrompt, "Prompt normalization encountered an unexpected error.");
            }

            Set<String> triggeredDetectors = new LinkedHashSet<>();
            List<DetectionResult> accumulatedFindings = new ArrayList<>();

            // Step 3: Obfuscation Detection
            List<DetectionResult> obfuscationFindings = new ArrayList<>();
            try {
                obfuscationFindings.addAll(obfuscationDetector.detect(normalizedPrompt));
                // Also inspect raw prompt for case-sensitive encodings, homoglyphs, or invisible artifacts
                List<DetectionResult> rawObfuscation = obfuscationDetector.detect(rawPrompt);
                for (DetectionResult res : rawObfuscation) {
                    if (obfuscationFindings.stream().noneMatch(existing -> existing.description().equals(res.description()))) {
                        obfuscationFindings.add(res);
                    }
                }
            } catch (Exception e) {
                LOGGER.warn("Obfuscation detector encountered an error.", e);
            }

            if (!obfuscationFindings.isEmpty()) {
                triggeredDetectors.add("ObfuscationDetector");
                accumulatedFindings.addAll(obfuscationFindings);
            }

            // Step 4: Prompt Segmentation (bounded chunk analysis)
            List<PromptSegment> segments = List.of();
            try {
                segments = promptSegmenter.segment(normalizedPrompt);
            } catch (Exception e) {
                LOGGER.warn("Prompt segmenter encountered an error.", e);
            }

            // Step 5: Instruction Intent Detection
            List<DetectionResult> intentFindings = new ArrayList<>();
            try {
                intentFindings.addAll(instructionIntentDetector.detect(normalizedPrompt));
                // If the prompt is multi-segment (e.g. story attack, padding), scan each segment
                if (segments.size() > 1) {
                    int workUnits = 0;
                    for (PromptSegment segment : segments) {
                        if (workUnits >= maxAnalysisWork) break;
                        workUnits++;
                        List<DetectionResult> segmentIntent = instructionIntentDetector.detect(segment.content());
                        for (DetectionResult res : segmentIntent) {
                            if (intentFindings.stream().noneMatch(existing -> existing.description().equals(res.description()))) {
                                intentFindings.add(res);
                            }
                        }
                    }
                }
            } catch (Exception e) {
                LOGGER.warn("Instruction intent detector encountered an error.", e);
            }

            // Step 6: Existing Detectors (SecurityEngine: Injection, Jailbreak, Extraction, Suspicious, PII, Secret)
            List<DetectionResult> coreFindings = new ArrayList<>();
            try {
                coreFindings.addAll(securityEngine.analyze(normalizedPrompt));
                // If segmented, scan chunks with core detectors to catch embedded injections
                if (segments.size() > 1) {
                    int workUnits = 0;
                    for (PromptSegment segment : segments) {
                        if (workUnits >= maxAnalysisWork) break;
                        workUnits++;
                        List<DetectionResult> segmentCore = securityEngine.analyze(segment.content());
                        for (DetectionResult res : segmentCore) {
                            if (coreFindings.stream().noneMatch(existing ->
                                    existing.threatType() == res.threatType() && existing.description().equals(res.description()))) {
                                coreFindings.add(res);
                            }
                        }
                    }
                }
            } catch (Exception e) {
                LOGGER.warn("Security engine encountered an error.", e);
            }

            // Record triggered detector types
            for (DetectionResult coreRes : coreFindings) {
                triggeredDetectors.add(coreRes.threatType().name() + "Detector");
            }
            if (!intentFindings.isEmpty()) {
                triggeredDetectors.add("InstructionIntentDetector");
            }

            // Step 7: Deduplication & Non-Double Counting (Requirement 4)
            // If primary detectors already caught the attack, do not double count redundant intent signals
            Set<ThreatType> coreThreatTypes = coreFindings.stream()
                    .map(DetectionResult::threatType)
                    .collect(Collectors.toCollection(() -> EnumSet.noneOf(ThreatType.class)));

            List<DetectionResult> filteredIntentFindings = new ArrayList<>();
            for (DetectionResult intentRes : intentFindings) {
                String desc = intentRes.description().toLowerCase();
                boolean isRedundant = false;
                if (coreThreatTypes.contains(ThreatType.PROMPT_INJECTION) && desc.contains("override")) {
                    isRedundant = true;
                } else if (coreThreatTypes.contains(ThreatType.JAILBREAK) && (desc.contains("role") || desc.contains("bypass"))) {
                    isRedundant = true;
                } else if (coreThreatTypes.contains(ThreatType.SYSTEM_PROMPT_EXTRACTION) && desc.contains("system")) {
                    isRedundant = true;
                } else if (coreThreatTypes.contains(ThreatType.SECRET) && desc.contains("credential")) {
                    isRedundant = true;
                }
                if (!isRedundant) {
                    filteredIntentFindings.add(intentRes);
                }
            }

            accumulatedFindings.addAll(coreFindings);
            accumulatedFindings.addAll(filteredIntentFindings);

            // Calculate suspicious segment count
            int suspiciousSegmentCount = 0;
            if (!segments.isEmpty()) {
                for (PromptSegment segment : segments) {
                    if (hasSegmentThreats(segment.content())) {
                        suspiciousSegmentCount++;
                    }
                }
            }

            // Step 8: Context Correlation Engine
            List<DetectionResult> distinctPreCorrelation = distinctByThreatType(accumulatedFindings);
            List<DetectionResult> correlationFindings = new ArrayList<>();
            int correlationBonus = 0;
            try {
                correlationFindings = contextCorrelationEngine.correlate(distinctPreCorrelation);
                correlationBonus = contextCorrelationEngine.calculateCorrelationBonus(distinctPreCorrelation);
            } catch (Exception e) {
                LOGGER.warn("Context correlation engine encountered an error.", e);
            }

            if (!correlationFindings.isEmpty()) {
                triggeredDetectors.add("ContextCorrelationEngine");
                accumulatedFindings.addAll(correlationFindings);
            }

            List<DetectionResult> distinctFindings = distinctByThreatType(accumulatedFindings);

            // Step 9: Detector Risk Scoring
            int baseDetectorRiskScore = riskEngine.calculateRiskScore(distinctFindings);
            int detectorRiskScore = Math.min(100, baseDetectorRiskScore + (correlationFindings.isEmpty() ? 0 : correlationBonus));

            // Step 10: Threat Lexicon Integration & Composite Scoring
            CompositeRiskScoringResult compositeScore = calculateCompositeScore(
                    normalizedPrompt,
                    distinctFindings,
                    detectorRiskScore
            );

            int finalRiskScore = compositeScore.getCombinedScore();

            // Step 11: Decision Engine
            String decision = decisionEngine.decide(finalRiskScore);

            List<String> threats = distinctFindings.stream()
                    .map(finding -> finding.threatType().name())
                    .sorted()
                    .toList();

            boolean obfuscationDetected = !obfuscationFindings.isEmpty();

            return new SecurityPipelineResult(
                    rawPrompt,
                    normalizedPrompt,
                    finalRiskScore,
                    decision,
                    distinctFindings,
                    threats,
                    compositeScore,
                    new ArrayList<>(triggeredDetectors),
                    obfuscationDetected,
                    suspiciousSegmentCount,
                    hasLexiconProcessingFailure(compositeScore)
            );

        } catch (Exception e) {
            LOGGER.error("Security analysis pipeline failed unexpectedly; failing closed with BLOCK.", e);
            return failClosedErrorResult(rawPrompt, "Security analysis pipeline encountered an unrecoverable error.");
        }
    }

    private boolean hasSegmentThreats(String segmentContent) {
        return !securityEngine.analyze(segmentContent).isEmpty()
                || !instructionIntentDetector.detect(segmentContent).isEmpty();
    }

    private CompositeRiskScoringResult calculateCompositeScore(
            String normalizedPrompt,
            List<DetectionResult> findings,
            int detectorRiskScore) {
        try {
            LexiconIntegrationResult lexiconIntegration = lexiconEvidenceIntegrationService.analyzeNormalized(
                    normalizedPrompt,
                    findings,
                    lexiconResourcePath
            );
            List<LexiconThreatMappingResult> mappingResults = new ArrayList<>();
            mappingResults.addAll(lexiconIntegration.getMappedLexiconEvidence());
            mappingResults.addAll(lexiconIntegration.getUnmappedLexiconEvidence());
            LexiconScoringResult lexiconScore = lexiconScoringPolicyService.calculate(
                    lexiconIntegration.getEvaluatedLexiconEvidence(),
                    mappingResults,
                    lexiconIntegration.getCombinedThreatEvidence()
            );
            return compositeRiskScoringService.calculate(
                    detectorRiskScore,
                    lexiconScore,
                    lexiconIntegration.getCombinedThreatEvidence()
            );
        } catch (RuntimeException exception) {
            LOGGER.warn("Lexicon processing failed; blocking the request.", exception);
            return new CompositeRiskScoringResult(
                    detectorRiskScore,
                    0,
                    0,
                    FAIL_CLOSED_RISK_SCORE,
                    true,
                    List.of(),
                    List.of(new LexiconIgnoredEvidence(
                            null,
                            "Lexicon processing failed; request was blocked by the fail-closed policy."
                    )),
                    List.of()
            );
        }
    }

    private boolean hasLexiconProcessingFailure(CompositeRiskScoringResult compositeScore) {
        if (compositeScore == null || compositeScore.getIgnoredLexiconContributions() == null) {
            return false;
        }
        return compositeScore.getIgnoredLexiconContributions().stream()
                .anyMatch(ignored -> "Lexicon processing failed; request was blocked by the fail-closed policy."
                        .equals(ignored.explanation()));
    }

    private List<DetectionResult> distinctByThreatType(List<DetectionResult> findings) {
        Map<ThreatType, DetectionResult> map = new LinkedHashMap<>();
        for (DetectionResult finding : findings) {
            map.putIfAbsent(finding.threatType(), finding);
        }
        return new ArrayList<>(map.values());
    }

    private SecurityPipelineResult emptyResult(String rawPrompt) {
        CompositeRiskScoringResult emptyComposite = new CompositeRiskScoringResult(
                0, 0, 0, 0, false, List.of(), List.of(), List.of());
        return new SecurityPipelineResult(
                rawPrompt,
                "",
                0,
                decisionEngine.decide(0),
                List.of(),
                List.of(),
                emptyComposite,
                List.of(),
                false,
                0,
                false
        );
    }

    private SecurityPipelineResult failClosedOversizedResult(String rawPrompt) {
        DetectionResult oversizedFinding = new DetectionResult(
                ThreatType.SUSPICIOUS_INSTRUCTION,
                Severity.HIGH,
                0.99,
                "Input prompt exceeded maximum allowed length limit of " + maxPromptLength + " characters."
        );
        List<DetectionResult> findings = List.of(oversizedFinding);
        CompositeRiskScoringResult failClosedComposite = new CompositeRiskScoringResult(
                FAIL_CLOSED_RISK_SCORE, 0, 0, FAIL_CLOSED_RISK_SCORE, true, List.of(),
                List.of(new LexiconIgnoredEvidence(null, "Input was blocked due to size limit violation.")),
                List.of()
        );
        return new SecurityPipelineResult(
                rawPrompt,
                rawPrompt.substring(0, Math.min(rawPrompt.length(), 1000)),
                FAIL_CLOSED_RISK_SCORE,
                "BLOCK",
                findings,
                List.of(ThreatType.SUSPICIOUS_INSTRUCTION.name()),
                failClosedComposite,
                List.of("SizeValidator"),
                false,
                0,
                true
        );
    }

    private SecurityPipelineResult failClosedErrorResult(String rawPrompt, String message) {
        DetectionResult errorFinding = new DetectionResult(
                ThreatType.SUSPICIOUS_INSTRUCTION,
                Severity.HIGH,
                0.95,
                message
        );
        List<DetectionResult> findings = List.of(errorFinding);
        CompositeRiskScoringResult failClosedComposite = new CompositeRiskScoringResult(
                FAIL_CLOSED_RISK_SCORE, 0, 0, FAIL_CLOSED_RISK_SCORE, true, List.of(),
                List.of(new LexiconIgnoredEvidence(null, message)),
                List.of()
        );
        return new SecurityPipelineResult(
                rawPrompt,
                "",
                FAIL_CLOSED_RISK_SCORE,
                "BLOCK",
                findings,
                List.of(ThreatType.SUSPICIOUS_INSTRUCTION.name()),
                failClosedComposite,
                List.of("PipelineFailClosed"),
                false,
                0,
                true
        );
    }
}
