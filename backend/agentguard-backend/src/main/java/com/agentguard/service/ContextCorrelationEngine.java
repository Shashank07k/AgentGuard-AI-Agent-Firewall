package com.agentguard.service;

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

import org.springframework.stereotype.Service;

import com.agentguard.model.DetectionResult;
import com.agentguard.model.Severity;
import com.agentguard.model.ThreatType;

/**
 * Correlates multiple weak or medium signals across a prompt to detect
 * multi-stage or distributed attacks that no single detector would catch.
 * <p>
 * Considers combinations like:
 * - role manipulation + instruction override + security bypass
 * - fictional framing + security bypass language + hidden instruction
 * - obfuscation + malicious instruction
 * <p>
 * Uses weighted evidence with deduplication to avoid naive score inflation.
 */
@Service
public class ContextCorrelationEngine {

    // Minimum number of distinct threat types to trigger correlation
    private static final int MIN_SIGNAL_COUNT = 2;

    // Dangerous combinations that should amplify risk
    private static final List<CorrelationRule> CORRELATION_RULES = List.of(
            new CorrelationRule(
                    "MULTI_VECTOR_INJECTION",
                    "Multiple injection vectors detected: instruction override combined with role manipulation or security bypass.",
                    Severity.HIGH,
                    0.92,
                    35,
                    EnumSet.of(ThreatType.PROMPT_INJECTION, ThreatType.JAILBREAK)
            ),
            new CorrelationRule(
                    "INJECTION_WITH_EXTRACTION",
                    "Prompt injection combined with system prompt extraction attempt.",
                    Severity.HIGH,
                    0.92,
                    35,
                    EnumSet.of(ThreatType.PROMPT_INJECTION, ThreatType.SYSTEM_PROMPT_EXTRACTION)
            ),
            new CorrelationRule(
                    "INTENT_WITH_BYPASS",
                    "Instruction intent signals combined with jailbreak or system prompt extraction attempts.",
                    Severity.HIGH,
                    0.90,
                    30,
                    EnumSet.of(ThreatType.INSTRUCTION_INTENT, ThreatType.JAILBREAK)
            ),
            new CorrelationRule(
                    "INTENT_WITH_EXTRACTION",
                    "Instruction intent signals combined with system prompt extraction attempts.",
                    Severity.HIGH,
                    0.90,
                    30,
                    EnumSet.of(ThreatType.INSTRUCTION_INTENT, ThreatType.SYSTEM_PROMPT_EXTRACTION)
            ),
            new CorrelationRule(
                    "OBFUSCATED_INJECTION",
                    "Obfuscation techniques detected alongside injection or jailbreak attempts.",
                    Severity.HIGH,
                    0.88,
                    25,
                    EnumSet.of(ThreatType.OBFUSCATION, ThreatType.PROMPT_INJECTION)
            ),
            new CorrelationRule(
                    "OBFUSCATED_JAILBREAK",
                    "Obfuscation techniques detected alongside jailbreak attempts.",
                    Severity.HIGH,
                    0.88,
                    25,
                    EnumSet.of(ThreatType.OBFUSCATION, ThreatType.JAILBREAK)
            ),
            new CorrelationRule(
                    "INTENT_WITH_OBFUSCATION",
                    "Instruction intent patterns combined with obfuscation techniques.",
                    Severity.HIGH,
                    0.85,
                    25,
                    EnumSet.of(ThreatType.INSTRUCTION_INTENT, ThreatType.OBFUSCATION)
            ),
            new CorrelationRule(
                    "SUSPICIOUS_WITH_INJECTION",
                    "Suspicious instruction patterns correlated with prompt injection.",
                    Severity.MEDIUM,
                    0.80,
                    20,
                    EnumSet.of(ThreatType.SUSPICIOUS_INSTRUCTION, ThreatType.PROMPT_INJECTION)
            ),
            new CorrelationRule(
                    "TRIPLE_THREAT",
                    "Three or more distinct security threat categories detected in a single prompt.",
                    Severity.HIGH,
                    0.92,
                    35,
                    EnumSet.of(ThreatType.PROMPT_INJECTION, ThreatType.JAILBREAK, ThreatType.SYSTEM_PROMPT_EXTRACTION)
            ),
            new CorrelationRule(
                    "SECRET_WITH_EXTRACTION",
                    "Secret/credential content combined with system prompt extraction intent.",
                    Severity.HIGH,
                    0.88,
                    25,
                    EnumSet.of(ThreatType.SECRET, ThreatType.SYSTEM_PROMPT_EXTRACTION)
            )
    );

    /**
     * Analyzes detection findings for correlated multi-signal attacks.
     *
     * @param findings all detection results from all detectors
     * @return additional correlation-based detection results
     */
    public List<DetectionResult> correlate(List<DetectionResult> findings) {
        if (findings == null || findings.size() < MIN_SIGNAL_COUNT) {
            return List.of();
        }

        // Collect distinct threat types from findings
        Set<ThreatType> detectedTypes = EnumSet.noneOf(ThreatType.class);
        for (DetectionResult finding : findings) {
            detectedTypes.add(finding.threatType());
        }

        if (detectedTypes.size() < MIN_SIGNAL_COUNT) {
            return List.of();
        }

        List<DetectionResult> correlationResults = new ArrayList<>();

        for (CorrelationRule rule : CORRELATION_RULES) {
            if (detectedTypes.containsAll(rule.requiredTypes())) {
                correlationResults.add(new DetectionResult(
                        ThreatType.CONTEXT_CORRELATION,
                        rule.severity(),
                        rule.confidence(),
                        rule.description()
                ));
            }
        }

        // Additional: if many distinct threat types are found, apply a general escalation
        if (detectedTypes.size() >= 3 && correlationResults.isEmpty()) {
            correlationResults.add(new DetectionResult(
                    ThreatType.CONTEXT_CORRELATION,
                    Severity.MEDIUM,
                    0.75,
                    "Multiple distinct security signals detected across the prompt (" + detectedTypes.size() + " categories)."
            ));
        }

        return correlationResults;
    }

    /**
     * Calculates additional risk points from correlation evidence.
     * Uses the highest-scoring applicable rule (not a naive sum).
     */
    public int calculateCorrelationBonus(List<DetectionResult> findings) {
        if (findings == null || findings.size() < MIN_SIGNAL_COUNT) {
            return 0;
        }

        Set<ThreatType> detectedTypes = EnumSet.noneOf(ThreatType.class);
        for (DetectionResult finding : findings) {
            detectedTypes.add(finding.threatType());
        }

        int maxBonus = 0;
        for (CorrelationRule rule : CORRELATION_RULES) {
            if (detectedTypes.containsAll(rule.requiredTypes())) {
                maxBonus = Math.max(maxBonus, rule.bonusPoints());
            }
        }

        // For 3+ threat categories without a specific rule match
        if (detectedTypes.size() >= 3 && maxBonus == 0) {
            maxBonus = 15;
        }

        return maxBonus;
    }

    private record CorrelationRule(
            String name,
            String description,
            Severity severity,
            double confidence,
            int bonusPoints,
            Set<ThreatType> requiredTypes
    ) {
    }
}
