package com.agentguard.lexicon.service;

import com.agentguard.lexicon.model.LexiconMatchType;
import com.agentguard.lexicon.model.LexiconSignalLevel;
import com.agentguard.lexicon.model.ThreatLexiconRule;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Service;

@Service
public class ThreatLexiconService {
    public static final String DEFAULT_RESOURCE = "agentguard-threat-lexicon-fixture.json";

    private final ObjectMapper objectMapper;

    public ThreatLexiconService(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    public List<ThreatLexiconRule> loadDefaultLexicon() {
        return loadLexicon(DEFAULT_RESOURCE);
    }

    public List<ThreatLexiconRule> loadLexicon(String classpathResource) {
        ClassPathResource resource = new ClassPathResource(classpathResource);

        try (InputStream inputStream = resource.getInputStream()) {
            List<ThreatLexiconRuleDocument> documents =
                    objectMapper.readValue(inputStream, new TypeReference<List<ThreatLexiconRuleDocument>>() {});
            return documents.stream()
                    .map(this::toRuleOrNull)
                    .filter(rule -> rule != null)
                    .toList();
        } catch (IOException ex) {
            throw new IllegalStateException("Unable to load threat lexicon resource: " + classpathResource, ex);
        }
    }

    private ThreatLexiconRule toRuleOrNull(ThreatLexiconRuleDocument document) {
        try {
            return new ThreatLexiconRule(
                    document.ruleId(),
                    document.termOrCombination(),
                    document.points(),
                    document.category(),
                    LexiconMatchType.valueOf(document.matchType()),
                    LexiconSignalLevel.valueOf(document.signalLevel()),
                    document.confidence(),
                    document.contextRequired(),
                    document.description());
        } catch (IllegalArgumentException | NullPointerException ex) {
            return null;
        }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    private record ThreatLexiconRuleDocument(
            String ruleId,
            String termOrCombination,
            int points,
            String category,
            String matchType,
            String signalLevel,
            double confidence,
            boolean contextRequired,
            String description) {}
}
