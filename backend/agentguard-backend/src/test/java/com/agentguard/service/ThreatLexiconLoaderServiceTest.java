package com.agentguard.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.agentguard.model.MatchType;
import com.agentguard.model.SignalLevel;
import com.agentguard.model.ThreatLexiconRule;
import com.agentguard.service.ThreatLexiconLoaderService.LexiconLoadException;
import com.fasterxml.jackson.databind.exc.InvalidFormatException;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

class ThreatLexiconLoaderServiceTest {
    private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
            .withBean(com.fasterxml.jackson.databind.ObjectMapper.class)
            .withBean(ThreatLexiconLoaderService.class);

    @Test
    void loadsThreatLexiconJsonFromClasspath() {
        contextRunner.run(context -> {
            ThreatLexiconLoaderService service = context.getBean(ThreatLexiconLoaderService.class);

            List<ThreatLexiconRule> rules = service.loadRules("lexicon/test-threat-lexicon.json");

            assertFalse(rules.isEmpty());
            assertEquals(10, rules.size());
        });
    }

    @Test
    void deserializesRuleFields() {
        contextRunner.run(context -> {
            ThreatLexiconLoaderService service = context.getBean(ThreatLexiconLoaderService.class);

            List<ThreatLexiconRule> rules = service.loadRules("lexicon/test-threat-lexicon.json");
            ThreatLexiconRule firstRule = rules.get(0);
            ThreatLexiconRule highConfidenceRule = rules.get(1);

            assertEquals("LX-0001", firstRule.getRuleId());
            assertEquals(2, firstRule.getPoints());
            assertEquals(MatchType.TOKEN, firstRule.getMatchType());
            assertEquals(SignalLevel.WEAK, firstRule.getSignalLevel());
            assertEquals("PROMPT_INJECTION", firstRule.getCategory());
            assertEquals("Weak token often seen in instruction override attempts.", firstRule.getDescription());
            assertEquals(MatchType.PHRASE, highConfidenceRule.getMatchType());
            assertEquals(SignalLevel.HIGH_CONFIDENCE, highConfidenceRule.getSignalLevel());
        });
    }

    @Test
    void invalidEnumValuesFailWithClearError() {
        contextRunner.run(context -> {
            ThreatLexiconLoaderService service = context.getBean(ThreatLexiconLoaderService.class);

            LexiconLoadException exception = assertThrows(
                    LexiconLoadException.class,
                    () -> service.loadRules("lexicon/invalid-threat-lexicon.json"));

            assertEquals("Invalid threat lexicon JSON in resource: lexicon/invalid-threat-lexicon.json",
                    exception.getMessage());
            assertInstanceOf(InvalidFormatException.class, exception.getCause());
        });
    }
}
