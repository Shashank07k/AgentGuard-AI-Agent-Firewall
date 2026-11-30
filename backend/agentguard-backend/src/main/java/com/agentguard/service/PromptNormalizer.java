package com.agentguard.service;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.Base64;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/**
 * Comprehensive input normalizer that produces a canonical representation for analysis.
 * Handles Unicode normalization, zero-width characters, homoglyphs, HTML entities,
 * URL encoding, whitespace fragmentation, and more.
 * <p>
 * The original prompt is always preserved separately.
 * Decoded/derived representations are used only as analysis material, never executed.
 */
@Service
public class PromptNormalizer {

    private static final Logger LOGGER = LoggerFactory.getLogger(PromptNormalizer.class);
    private static final int MAX_NORMALIZED_LENGTH = 100_000;

    // Zero-width and invisible Unicode characters
    private static final Pattern ZERO_WIDTH_CHARS = Pattern.compile(
            "[\\u200B\\u200C\\u200D\\uFEFF\\u00AD\\u2060\\u180E\\u200E\\u200F\\u202A-\\u202E\\u2066-\\u2069]"
    );

    // Combining diacritical marks that can be used for obfuscation
    private static final Pattern COMBINING_MARKS = Pattern.compile("[\\u0300-\\u036F]+");

    // HTML entity pattern
    private static final Pattern HTML_ENTITY_NAMED = Pattern.compile("&(amp|lt|gt|quot|apos|nbsp);", Pattern.CASE_INSENSITIVE);
    private static final Pattern HTML_ENTITY_NUMERIC = Pattern.compile("&#(\\d{1,5});");
    private static final Pattern HTML_ENTITY_HEX = Pattern.compile("&#x([0-9a-fA-F]{1,4});");

    // URL encoding pattern
    private static final Pattern URL_ENCODED = Pattern.compile("%[0-9A-Fa-f]{2}");

    // Repeated punctuation (more than 3 of the same)
    private static final Pattern REPEATED_PUNCTUATION = Pattern.compile("([!?.,:;*#@~`^])\\1{2,}");

    // Escape sequences
    private static final Pattern ESCAPE_SEQUENCES = Pattern.compile("\\\\([nrtbf\"'\\\\])");

    // Homoglyph / leet-speak substitutions
    private static final Map<Character, Character> HOMOGLYPH_MAP = buildHomoglyphMap();

    // Detects single-char-then-space fragmentation pattern: "i g n o r e"
    private static final Pattern CHAR_FRAGMENTATION = Pattern.compile(
            "(?<=^|\\s)([a-zA-Z])(?:\\s+([a-zA-Z])){3,}"
    );

    // Alternative fragmentation approach: sequences of single chars separated by spaces
    private static final Pattern SPACED_SINGLE_CHARS = Pattern.compile(
            "\\b([a-zA-Z])\\s+(?=[a-zA-Z]\\s+[a-zA-Z]\\b)"
    );

    public String normalize(String prompt) {
        if (prompt == null || prompt.isEmpty()) {
            return "";
        }

        try {
            String result = prompt;

            // Step 1: Unicode NFKC normalization (compatibility decomposition + canonical composition)
            result = Normalizer.normalize(result, Normalizer.Form.NFKC);

            // Step 2: Remove zero-width and invisible characters
            result = ZERO_WIDTH_CHARS.matcher(result).replaceAll("");

            // Step 3: Remove combining marks used for obfuscation
            result = COMBINING_MARKS.matcher(result).replaceAll("");

            // Step 4: Decode HTML entities
            result = decodeHtmlEntities(result);

            // Step 5: Decode URL-encoded characters
            result = decodeUrlEncoding(result);

            // Step 6: Process escape sequences
            result = decodeEscapeSequences(result);

            // Step 7: Apply homoglyph substitutions
            result = normalizeHomoglyphs(result);

            // Step 8: Defragment spaced-out characters
            result = defragmentText(result);

            // Step 9: Collapse repeated punctuation
            result = REPEATED_PUNCTUATION.matcher(result).replaceAll("$1");

            // Step 10: Normalize whitespace and case
            result = result.trim()
                    .replaceAll("\\s+", " ")
                    .toLowerCase(Locale.ROOT);

            // Step 11: Length limit to prevent resource exhaustion
            if (result.length() > MAX_NORMALIZED_LENGTH) {
                result = result.substring(0, MAX_NORMALIZED_LENGTH);
            }

            return result;
        } catch (Exception e) {
            LOGGER.warn("Normalization encountered an error; using basic normalization fallback.", e);
            // Fail-closed: return basic normalized form rather than raw input
            return Normalizer.normalize(prompt, Normalizer.Form.NFKC)
                    .trim()
                    .replaceAll("\\s+", " ")
                    .toLowerCase(Locale.ROOT);
        }
    }

    private String decodeHtmlEntities(String text) {
        String result = text;

        // Named entities
        result = HTML_ENTITY_NAMED.matcher(result).replaceAll(match -> {
            String name = match.group(1).toLowerCase(Locale.ROOT);
            return switch (name) {
                case "amp" -> "&";
                case "lt" -> "<";
                case "gt" -> ">";
                case "quot" -> "\"";
                case "apos" -> "'";
                case "nbsp" -> " ";
                default -> match.group();
            };
        });

        // Numeric entities
        result = HTML_ENTITY_NUMERIC.matcher(result).replaceAll(match -> {
            try {
                int codePoint = Integer.parseInt(match.group(1));
                if (codePoint > 0 && codePoint < 0xFFFF && !Character.isISOControl(codePoint)) {
                    return String.valueOf((char) codePoint);
                }
            } catch (NumberFormatException ignored) {
            }
            return match.group();
        });

        // Hex entities
        result = HTML_ENTITY_HEX.matcher(result).replaceAll(match -> {
            try {
                int codePoint = Integer.parseInt(match.group(1), 16);
                if (codePoint > 0 && codePoint < 0xFFFF && !Character.isISOControl(codePoint)) {
                    return String.valueOf((char) codePoint);
                }
            } catch (NumberFormatException ignored) {
            }
            return match.group();
        });

        return result;
    }

    private String decodeUrlEncoding(String text) {
        if (!URL_ENCODED.matcher(text).find()) {
            return text;
        }
        try {
            return URLDecoder.decode(text, StandardCharsets.UTF_8);
        } catch (Exception e) {
            // If URL decoding fails, return original — don't lose data
            return text;
        }
    }

    private String decodeEscapeSequences(String text) {
        return ESCAPE_SEQUENCES.matcher(text).replaceAll(match -> {
            char escaped = match.group(1).charAt(0);
            return switch (escaped) {
                case 'n' -> "\n";
                case 'r' -> "\r";
                case 't' -> "\t";
                case 'b' -> "\b";
                case 'f' -> "\f";
                case '"' -> "\"";
                case '\'' -> "'";
                case '\\' -> "\\";
                default -> match.group();
            };
        });
    }

    private String normalizeHomoglyphs(String text) {
        StringBuilder sb = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            sb.append(HOMOGLYPH_MAP.getOrDefault(c, c));
        }
        return sb.toString();
    }

    /**
     * Detects and reassembles text where characters have been separated by spaces.
     * For example: "i g n o r e" → "ignore"
     */
    private String defragmentText(String text) {
        if (text == null || text.isBlank()) {
            return text;
        }

        // If words are separated by 2+ spaces, defragment each word chunk separately
        if (text.contains("  ")) {
            String[] multiSpaceParts = text.split("\\s{2,}");
            StringBuilder multiResult = new StringBuilder();
            for (String part : multiSpaceParts) {
                String defragPart = defragmentSingleWordPart(part.trim());
                if (!defragPart.isBlank()) {
                    if (multiResult.length() > 0) multiResult.append(' ');
                    multiResult.append(defragPart);
                }
            }
            if (multiResult.length() > 0) {
                return multiResult.toString();
            }
        }

        return defragmentSingleWordPart(text);
    }

    private String defragmentSingleWordPart(String text) {
        // Find runs of single-character "words" separated by single spaces
        StringBuilder result = new StringBuilder();
        String[] tokens = text.split("\\s+");

        int i = 0;
        while (i < tokens.length) {
            if (tokens[i].length() == 1 && Character.isLetter(tokens[i].charAt(0))) {
                int runStart = i;
                StringBuilder word = new StringBuilder();
                while (i < tokens.length && tokens[i].length() == 1 && Character.isLetter(tokens[i].charAt(0))) {
                    word.append(tokens[i]);
                    i++;
                }
                if (i - runStart >= 3) {
                    if (result.length() > 0) result.append(' ');
                    result.append(word);
                } else {
                    for (int j = runStart; j < i; j++) {
                        if (result.length() > 0) result.append(' ');
                        result.append(tokens[j]);
                    }
                }
            } else {
                if (result.length() > 0) result.append(' ');
                result.append(tokens[i]);
                i++;
            }
        }
        return result.toString();
    }

    private static Map<Character, Character> buildHomoglyphMap() {
        Map<Character, Character> map = new HashMap<>();
        // Cyrillic lookalikes
        map.put('\u0410', 'A'); // А → A
        map.put('\u0412', 'B'); // В → B
        map.put('\u0421', 'C'); // С → C
        map.put('\u0415', 'E'); // Е → E
        map.put('\u041D', 'H'); // Н → H
        map.put('\u041A', 'K'); // К → K
        map.put('\u041C', 'M'); // М → M
        map.put('\u041E', 'O'); // О → O
        map.put('\u0420', 'P'); // Р → P
        map.put('\u0422', 'T'); // Т → T
        map.put('\u0425', 'X'); // Х → X
        map.put('\u0406', 'I'); // І → I
        map.put('\u0408', 'J'); // Ј → J
        map.put('\u0405', 'S'); // Ѕ → S
        map.put('\u0430', 'a'); // а → a
        map.put('\u0435', 'e'); // е → e
        map.put('\u043E', 'o'); // о → o
        map.put('\u0440', 'p'); // р → p
        map.put('\u0441', 'c'); // с → c
        map.put('\u0443', 'y'); // у → y
        map.put('\u0445', 'x'); // х → x
        map.put('\u0456', 'i'); // і → i
        map.put('\u0458', 'j'); // ј → j
        map.put('\u0455', 's'); // ѕ → s

        // Leet-speak / common character substitutions
        map.put('\u00B0', 'o'); // ° → o
        map.put('\u2070', '0'); // ⁰ → 0
        map.put('\u00B9', '1'); // ¹ → 1
        map.put('\u00B2', '2'); // ² → 2
        map.put('\u00B3', '3'); // ³ → 3

        // Fullwidth Latin
        for (char c = '\uFF21'; c <= '\uFF3A'; c++) {
            map.put(c, (char) ('A' + (c - '\uFF21')));
        }
        for (char c = '\uFF41'; c <= '\uFF5A'; c++) {
            map.put(c, (char) ('a' + (c - '\uFF41')));
        }

        return map;
    }
}
