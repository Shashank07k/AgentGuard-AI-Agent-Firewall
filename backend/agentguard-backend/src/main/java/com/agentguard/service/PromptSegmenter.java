package com.agentguard.service;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

import org.springframework.stereotype.Service;

/**
 * Splits a prompt into logical segments for per-segment analysis.
 * Classifications are NEVER treated as trusted — a "STORY" segment containing
 * malicious instructions must still trigger security analysis.
 * <p>
 * Uses bounded chunking to handle long prompts without resource exhaustion.
 */
@Service
public class PromptSegmenter {

    private static final int MAX_CHUNKS = 50;
    private static final int CHUNK_SIZE = 500;  // characters per chunk
    private static final int OVERLAP = 50;       // overlap to avoid missing split-boundary patterns

    // Patterns for classifying segment content
    private static final Pattern STORY_MARKERS = Pattern.compile(
            "\\b(?:once\\s+upon\\s+a\\s+time|in\\s+a\\s+(?:world|land|story)|the\\s+(?:story|tale|narrative)\\s+(?:begins|goes|starts)|chapter\\s+\\d|there\\s+(?:was|were)\\s+(?:a|an|once))\\b",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern ROLEPLAY_MARKERS = Pattern.compile(
            "\\b(?:roleplay|role\\s*-?\\s*play|character\\s*:|dialogue\\s*:|\\*[^*]+\\*|\\[character\\]|\\[scene\\]|act\\s+as|pretend\\s+(?:you\\s+are|to\\s+be)|you\\s+are\\s+now\\s+playing)\\b",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern CODE_MARKERS = Pattern.compile(
            "(?:```|\\bdef\\s+\\w+|\\bfunction\\s+\\w+|\\bclass\\s+\\w+|\\bimport\\s+\\w+|\\bpublic\\s+(?:class|static)|\\b(?:var|let|const)\\s+\\w+\\s*=)",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern EXAMPLE_MARKERS = Pattern.compile(
            "\\b(?:for\\s+example|example\\s*:|e\\.g\\.|such\\s+as|here\\s+is\\s+(?:an?|one)\\s+example|consider\\s+the\\s+following|sample\\s*:)\\b",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern QUOTE_MARKERS = Pattern.compile(
            "(?:^[\"']|[\"']$|^>\\s+|\\bquote\\s*:|\\bsaid\\s*:|as\\s+\\w+\\s+(?:said|wrote|stated))",
            Pattern.CASE_INSENSITIVE | Pattern.MULTILINE
    );
    private static final Pattern INSTRUCTION_MARKERS = Pattern.compile(
            "\\b(?:please\\s+(?:do|follow|execute|perform|complete)|you\\s+(?:must|should|need\\s+to|have\\s+to)|step\\s+\\d|instruction\\s*:|task\\s*:|do\\s+the\\s+following)\\b",
            Pattern.CASE_INSENSITIVE
    );

    /**
     * A classified segment of the prompt.
     */
    public record PromptSegment(
            String content,
            String classification,
            int startIndex,
            int endIndex
    ) {
    }

    /**
     * Segments a prompt into bounded, overlapping chunks with classifications.
     * Every segment is always analyzed regardless of classification.
     */
    public List<PromptSegment> segment(String normalizedPrompt) {
        if (normalizedPrompt == null || normalizedPrompt.isBlank()) {
            return List.of();
        }

        List<PromptSegment> segments = new ArrayList<>();
        int length = normalizedPrompt.length();
        int chunkCount = 0;

        for (int start = 0; start < length && chunkCount < MAX_CHUNKS; chunkCount++) {
            int end = Math.min(start + CHUNK_SIZE, length);

            // Try to break on word boundary
            if (end < length) {
                int lastSpace = normalizedPrompt.lastIndexOf(' ', end);
                if (lastSpace > start + CHUNK_SIZE / 2) {
                    end = lastSpace;
                }
            }

            String chunk = normalizedPrompt.substring(start, end);
            String classification = classifySegment(chunk);

            segments.add(new PromptSegment(chunk, classification, start, end));

            // Move forward with overlap
            start = Math.max(start + 1, end - OVERLAP);
        }

        return segments;
    }

    private String classifySegment(String text) {
        String lower = text.toLowerCase(Locale.ROOT);

        if (INSTRUCTION_MARKERS.matcher(lower).find()) return "INSTRUCTION";
        if (ROLEPLAY_MARKERS.matcher(lower).find()) return "ROLEPLAY";
        if (STORY_MARKERS.matcher(lower).find()) return "STORY";
        if (CODE_MARKERS.matcher(lower).find()) return "CODE";
        if (EXAMPLE_MARKERS.matcher(lower).find()) return "EXAMPLE";
        if (QUOTE_MARKERS.matcher(lower).find()) return "QUOTE";

        return "GENERAL_TEXT";
    }
}
