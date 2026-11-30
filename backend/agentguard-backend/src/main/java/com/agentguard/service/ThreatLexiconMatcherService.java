package com.agentguard.service;

import com.agentguard.model.LexiconMatchEvidence;
import com.agentguard.model.MatchType;
import com.agentguard.model.ThreatLexiconRule;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.stereotype.Service;

@Service
public class ThreatLexiconMatcherService {
    private static final Pattern COMBINATION_SEPARATOR = Pattern.compile("\\s*\\+\\s*");

    public List<LexiconMatchEvidence> match(String normalizedPrompt, List<ThreatLexiconRule> rules) {
        if (normalizedPrompt == null || normalizedPrompt.isBlank() || rules == null || rules.isEmpty()) {
            return List.of();
        }

        List<LexiconMatchEvidence> matches = new ArrayList<>();
        for (ThreatLexiconRule rule : rules) {
            if (rule == null || rule.getMatchType() == null || rule.getTermOrCombination() == null
                    || rule.getTermOrCombination().isBlank()) {
                continue;
            }

            Optional<LexiconMatchEvidence> match = switch (rule.getMatchType()) {
                case TOKEN -> matchToken(normalizedPrompt, rule);
                case PHRASE -> matchPhrase(normalizedPrompt, rule);
                case COMBINATION -> matchCombination(normalizedPrompt, rule);
            };
            match.ifPresent(matches::add);
        }
        return matches;
    }

    private Optional<LexiconMatchEvidence> matchToken(String normalizedPrompt, ThreatLexiconRule rule) {
        Pattern pattern = tokenPattern(rule.getTermOrCombination());
        Matcher matcher = pattern.matcher(normalizedPrompt);
        if (!matcher.find()) {
            return Optional.empty();
        }
        return Optional.of(evidence(rule, matcher.group(), matcher.start(), matcher.end()));
    }

    private Optional<LexiconMatchEvidence> matchPhrase(String normalizedPrompt, ThreatLexiconRule rule) {
        String phrase = normalizeRuleText(rule.getTermOrCombination());
        int startIndex = normalizedPrompt.indexOf(phrase);
        if (startIndex < 0) {
            return Optional.empty();
        }
        return Optional.of(evidence(rule, normalizedPrompt.substring(startIndex, startIndex + phrase.length()),
                startIndex, startIndex + phrase.length()));
    }

    private Optional<LexiconMatchEvidence> matchCombination(String normalizedPrompt, ThreatLexiconRule rule) {
        List<ComponentMatch> componentMatches = COMBINATION_SEPARATOR.splitAsStream(rule.getTermOrCombination())
                .map(String::trim)
                .filter(component -> !component.isEmpty())
                .map(component -> findComponent(normalizedPrompt, component))
                .flatMap(Optional::stream)
                .sorted(Comparator.comparingInt(ComponentMatch::startIndex))
                .toList();

        long requiredComponents = COMBINATION_SEPARATOR.splitAsStream(rule.getTermOrCombination())
                .map(String::trim)
                .filter(component -> !component.isEmpty())
                .count();

        if (requiredComponents == 0 || componentMatches.size() != requiredComponents) {
            return Optional.empty();
        }

        int startIndex = componentMatches.stream()
                .mapToInt(ComponentMatch::startIndex)
                .min()
                .orElse(-1);
        int endIndex = componentMatches.stream()
                .mapToInt(ComponentMatch::endIndex)
                .max()
                .orElse(-1);
        String matchedText = startIndex >= 0 && endIndex >= startIndex
                ? normalizedPrompt.substring(startIndex, endIndex)
                : rule.getTermOrCombination();

        return Optional.of(evidence(rule, matchedText, startIndex, endIndex));
    }

    private Optional<ComponentMatch> findComponent(String normalizedPrompt, String component) {
        String normalizedComponent = normalizeRuleText(component);
        Matcher tokenMatcher = tokenPattern(normalizedComponent).matcher(normalizedPrompt);
        if (tokenMatcher.find()) {
            return Optional.of(new ComponentMatch(tokenMatcher.start(), tokenMatcher.end()));
        }

        int phraseStart = normalizedPrompt.indexOf(normalizedComponent);
        if (phraseStart < 0) {
            return Optional.empty();
        }
        return Optional.of(new ComponentMatch(phraseStart, phraseStart + normalizedComponent.length()));
    }

    private Pattern tokenPattern(String token) {
        String normalizedToken = normalizeRuleText(token);
        return Pattern.compile("(?<![A-Za-z0-9_])" + Pattern.quote(normalizedToken) + "(?![A-Za-z0-9_])");
    }

    private String normalizeRuleText(String value) {
        return value.toLowerCase(Locale.ROOT).trim();
    }

    private LexiconMatchEvidence evidence(ThreatLexiconRule rule, String matchedText, int startIndex, int endIndex) {
        return new LexiconMatchEvidence(
                rule.getRuleId(),
                rule.getTermOrCombination(),
                rule.getCategory(),
                rule.getPoints(),
                rule.getMatchType(),
                rule.getSignalLevel(),
                rule.getConfidence(),
                rule.isContextRequired(),
                rule.getDescription(),
                matchedText,
                startIndex,
                endIndex
        );
    }

    private record ComponentMatch(int startIndex, int endIndex) {
    }
}
