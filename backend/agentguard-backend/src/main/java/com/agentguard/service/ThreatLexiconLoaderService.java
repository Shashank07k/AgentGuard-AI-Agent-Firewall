package com.agentguard.service;

import com.agentguard.model.ThreatLexiconRule;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonMappingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.InputStream;
import java.util.List;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Service;

@Service
public class ThreatLexiconLoaderService {
    private final ObjectMapper objectMapper;

    public ThreatLexiconLoaderService(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    public List<ThreatLexiconRule> loadRules(String resourcePath) {
        ClassPathResource resource = new ClassPathResource(resourcePath);

        if (!resource.exists()) {
            throw new LexiconLoadException("Threat lexicon resource not found: " + resourcePath);
        }

        try (InputStream inputStream = resource.getInputStream()) {
            return objectMapper.readValue(inputStream, new TypeReference<List<ThreatLexiconRule>>() {
            });
        } catch (JsonMappingException exception) {
            throw new LexiconLoadException("Invalid threat lexicon JSON in resource: " + resourcePath, exception);
        } catch (JsonProcessingException exception) {
            throw new LexiconLoadException("Unable to parse threat lexicon JSON from resource: " + resourcePath, exception);
        } catch (IOException exception) {
            throw new LexiconLoadException("Unable to load threat lexicon resource: " + resourcePath, exception);
        }
    }

    public static class LexiconLoadException extends RuntimeException {
        public LexiconLoadException(String message) {
            super(message);
        }

        public LexiconLoadException(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
