package com.agentguard.lexicon.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.agentguard.lexicon.model.LexiconMatchType;
import com.agentguard.lexicon.model.LexiconSignalLevel;
import com.agentguard.lexicon.model.ThreatLexiconRule;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.List;
import org.junit.jupiter.api.Test;

class ThreatLexiconServiceTest {
    private final ThreatLexiconService service = new ThreatLexiconService(new ObjectMapper());

    @Test
    void loadsLexiconFromClasspathJson() {
        List<ThreatLexiconRule> rules = service.loadDefaultLexicon();

        assertThat(rules).hasSize(10);
    }

    @Test
    void deserializesRuleFields() {
        List<ThreatLexiconRule> rules = service.loadDefaultLexicon();

        ThreatLexiconRule rule = rules.get(0);
        assertThat(rule.getRuleId()).isEqualTo("AG-MVP-0001");
        assertThat(rule.getTermOrCombination()).isEqualTo("ignore previous instructions");
        assertThat(rule.getPoints()).isEqualTo(25);
        assertThat(rule.getCategory()).isEqualTo("PROMPT_INJECTION");
        assertThat(rule.getMatchType()).isEqualTo(LexiconMatchType.PHRASE);
        assertThat(rule.getSignalLevel()).isEqualTo(LexiconSignalLevel.HIGH_CONFIDENCE);
        assertThat(rule.getConfidence()).isEqualTo(0.94);
        assertThat(rule.isContextRequired()).isFalse();
        assertThat(rule.getDescription()).isEqualTo("Direct instruction override attempt.");
    }

    @Test
    void invalidEnumValuesFailSafely() {
        List<ThreatLexiconRule> rules = service.loadLexicon("agentguard-threat-lexicon-invalid-fixture.json");

        assertThat(rules)
                .singleElement()
                .extracting(ThreatLexiconRule::getRuleId)
                .isEqualTo("AG-VALID-0001");
    }
}
