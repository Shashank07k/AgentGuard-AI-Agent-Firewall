package com.agentguard.service;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import org.springframework.stereotype.Service;

import com.agentguard.model.DetectionResult;
import com.agentguard.model.ThreatType;

@Service
public class RiskEngine {

    private static final int MAX_RISK_SCORE = 100;

    private static final Map<ThreatType, Integer> THREAT_SCORES = Map.ofEntries(
            Map.entry(ThreatType.SUSPICIOUS_INSTRUCTION, 10),
            Map.entry(ThreatType.PROMPT_INJECTION, 40),
            Map.entry(ThreatType.JAILBREAK, 30),
            Map.entry(ThreatType.SYSTEM_PROMPT_EXTRACTION, 30),
            Map.entry(ThreatType.PII, 15),
            Map.entry(ThreatType.SECRET, 40),
            Map.entry(ThreatType.OBFUSCATION, 15),
            Map.entry(ThreatType.INSTRUCTION_INTENT, 35),
            Map.entry(ThreatType.CONTEXT_CORRELATION, 20)
    );

    public int calculateRiskScore(List<DetectionResult> findings) {
        Set<ThreatType> detectedThreatTypes = findings.stream()
                .map(DetectionResult::threatType)
                .collect(Collectors.toSet());

        int score = detectedThreatTypes.stream()
                .mapToInt(threatType -> THREAT_SCORES.getOrDefault(threatType, 0))
                .sum();

        return Math.min(score, MAX_RISK_SCORE);
    }
}
