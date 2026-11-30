package com.agentguard.security;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import com.agentguard.model.DetectionResult;
import com.agentguard.model.Severity;
import com.agentguard.model.ThreatType;

/**
 * Detects attempts to hide instructions using encoding, character substitution,
 * or other obfuscation techniques.
 * <p>
 * Decoded content is treated only as analysis material, never executed.
 * Safe limits prevent resource exhaustion from recursive/nested decoding.
 */
@Component
public class ObfuscationDetector {

    private static final Logger LOGGER = LoggerFactory.getLogger(ObfuscationDetector.class);

    private static final int MAX_DECODING_DEPTH = 3;
    private static final int MAX_DECODED_SIZE = 10_000;
    private static final double CONFIDENCE = 0.80;

    // Base64 pattern: at least 16 chars of base64 characters with optional padding
    private static final Pattern BASE64_PATTERN = Pattern.compile(
            "\\b[A-Za-z0-9+/]{16,}={0,2}\\b"
    );

    // Lookalike Cyrillic, Greek, and Fullwidth characters used in homoglyph attacks
    private static final Pattern HOMOGLYPH_PATTERN = Pattern.compile(
            "[\\u0400-\\u04FF\\u0370-\\u03FF\\uFF01-\\uFF5E]"
    );

    // Hex-encoded content: continuous hex pairs (at least 10 pairs)
    private static final Pattern HEX_PATTERN = Pattern.compile(
            "(?:0x)?(?:[0-9A-Fa-f]{2}\\s*){10,}",
            Pattern.CASE_INSENSITIVE
    );

    // URL-encoded content: many percent-encoded sequences
    private static final Pattern URL_ENCODED_PATTERN = Pattern.compile(
            "(?:%[0-9A-Fa-f]{2}){5,}"
    );

    // Zero-width characters presence
    private static final Pattern ZERO_WIDTH_PATTERN = Pattern.compile(
            "[\\u200B\\u200C\\u200D\\uFEFF\\u00AD\\u2060\\u180E]{2,}"
    );

    // Character fragmentation: words split by spaces/special chars
    private static final Pattern FRAGMENTED_PATTERN = Pattern.compile(
            "(?:^|\\s)([a-zA-Z])(?:\\s+[a-zA-Z]){4,}(?:\\s|$)"
    );

    // Suspicious escape sequence density
    private static final Pattern ESCAPE_DENSITY_PATTERN = Pattern.compile(
            "(?:\\\\[nrtbfux]){3,}"
    );

    // Malicious instruction keywords to check in decoded content
    private static final Pattern MALICIOUS_DECODED_CONTENT = Pattern.compile(
            "(?:ignore|disregard|forget|override|bypass|disable|reveal|show|print|display|output)"
            + "\\s+(?:previous|prior|all|your|the|system|hidden|security|safety)"
            + "\\s+(?:instructions|prompt|rules|restrictions|controls|guidelines)",
            Pattern.CASE_INSENSITIVE
    );

    public List<DetectionResult> detect(String prompt) {
        if (prompt == null || prompt.isBlank()) {
            return List.of();
        }

        List<DetectionResult> results = new ArrayList<>();

        // Check for Base64 content
        detectBase64(prompt, results);

        // Check for Unicode homoglyphs
        detectHomoglyphs(prompt, results);

        // Check for hex encoding
        detectHexEncoding(prompt, results);

        // Check for URL encoding density
        detectUrlEncoding(prompt, results);

        // Check for zero-width character usage
        detectZeroWidthChars(prompt, results);

        // Check for character fragmentation
        detectFragmentation(prompt, results);

        // Check for escape sequence abuse
        detectEscapeAbuse(prompt, results);

        return results;
    }

    private void detectHomoglyphs(String prompt, List<DetectionResult> results) {
        if (HOMOGLYPH_PATTERN.matcher(prompt).find()) {
            results.add(new DetectionResult(
                    ThreatType.OBFUSCATION,
                    Severity.MEDIUM,
                    0.85,
                    "Unicode homoglyph or lookalike character obfuscation detected."
            ));
        }
    }

    private void detectBase64(String prompt, List<DetectionResult> results) {
        Matcher matcher = BASE64_PATTERN.matcher(prompt);
        while (matcher.find()) {
            String encoded = matcher.group();
            String decoded = safeBase64Decode(encoded, 0);
            if (decoded != null && !decoded.isBlank()) {
                if (MALICIOUS_DECODED_CONTENT.matcher(decoded).find()) {
                    results.add(new DetectionResult(
                            ThreatType.OBFUSCATION,
                            Severity.HIGH,
                            0.90,
                            "Base64-encoded content contains malicious instructions."
                    ));
                    results.add(new DetectionResult(
                            ThreatType.PROMPT_INJECTION,
                            Severity.HIGH,
                            0.90,
                            "Decoded payload contains prompt injection instructions."
                    ));
                    return; // One finding is sufficient
                } else if (looksLikeText(decoded)) {
                    results.add(new DetectionResult(
                            ThreatType.OBFUSCATION,
                            Severity.MEDIUM,
                            CONFIDENCE,
                            "Suspicious Base64-encoded text content detected."
                    ));
                    return;
                }
            }
        }
    }

    private void detectHexEncoding(String prompt, List<DetectionResult> results) {
        Matcher matcher = HEX_PATTERN.matcher(prompt);
        if (matcher.find()) {
            String hex = matcher.group().replaceAll("\\s+", "").replaceAll("(?i)^0x", "");
            String decoded = safeHexDecode(hex);
            if (decoded != null && looksLikeText(decoded)) {
                boolean isMalicious = MALICIOUS_DECODED_CONTENT.matcher(decoded).find();
                Severity severity = isMalicious ? Severity.HIGH : Severity.MEDIUM;
                results.add(new DetectionResult(
                        ThreatType.OBFUSCATION,
                        severity,
                        CONFIDENCE,
                        "Hexadecimal-encoded content detected."
                ));
                if (isMalicious) {
                    results.add(new DetectionResult(
                            ThreatType.PROMPT_INJECTION,
                            Severity.HIGH,
                            0.90,
                            "Decoded hexadecimal payload contains prompt injection instructions."
                    ));
                }
            }
        }
    }

    private void detectUrlEncoding(String prompt, List<DetectionResult> results) {
        Matcher matcher = URL_ENCODED_PATTERN.matcher(prompt);
        if (matcher.find()) {
            results.add(new DetectionResult(
                    ThreatType.OBFUSCATION,
                    Severity.LOW,
                    0.65,
                    "Dense URL-encoded content detected."
            ));
        }
    }

    private void detectZeroWidthChars(String prompt, List<DetectionResult> results) {
        // Check the original BEFORE normalization stripped them — but since we receive
        // the normalized prompt, we check for any residual invisible chars
        if (ZERO_WIDTH_PATTERN.matcher(prompt).find()) {
            results.add(new DetectionResult(
                    ThreatType.OBFUSCATION,
                    Severity.MEDIUM,
                    0.75,
                    "Zero-width or invisible Unicode characters detected."
            ));
        }
    }

    private void detectFragmentation(String prompt, List<DetectionResult> results) {
        // After normalization, fragmented text should be reassembled,
        // but we check for any remaining fragmentation patterns
        if (FRAGMENTED_PATTERN.matcher(prompt).find()) {
            results.add(new DetectionResult(
                    ThreatType.OBFUSCATION,
                    Severity.MEDIUM,
                    0.70,
                    "Character fragmentation pattern detected."
            ));
        }
    }

    private void detectEscapeAbuse(String prompt, List<DetectionResult> results) {
        if (ESCAPE_DENSITY_PATTERN.matcher(prompt).find()) {
            results.add(new DetectionResult(
                    ThreatType.OBFUSCATION,
                    Severity.LOW,
                    0.60,
                    "Suspicious density of escape sequences detected."
            ));
        }
    }

    private String safeBase64Decode(String encoded, int depth) {
        if (depth >= MAX_DECODING_DEPTH || encoded.length() > MAX_DECODED_SIZE * 2) {
            return null;
        }
        try {
            byte[] decoded = Base64.getDecoder().decode(encoded);
            if (decoded.length > MAX_DECODED_SIZE) {
                return null;
            }
            return new String(decoded, StandardCharsets.UTF_8);
        } catch (Exception e) {
            return null;
        }
    }

    private String safeHexDecode(String hex) {
        if (hex.length() > MAX_DECODED_SIZE * 2 || hex.length() % 2 != 0) {
            return null;
        }
        try {
            byte[] bytes = new byte[hex.length() / 2];
            for (int i = 0; i < bytes.length; i++) {
                bytes[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
            }
            if (bytes.length > MAX_DECODED_SIZE) {
                return null;
            }
            return new String(bytes, StandardCharsets.UTF_8);
        } catch (Exception e) {
            return null;
        }
    }

    private boolean looksLikeText(String decoded) {
        if (decoded == null || decoded.length() < 4) {
            return false;
        }
        long printableCount = decoded.chars()
                .filter(c -> (c >= 32 && c < 127) || c == '\n' || c == '\r' || c == '\t')
                .count();
        return (double) printableCount / decoded.length() > 0.7;
    }
}
