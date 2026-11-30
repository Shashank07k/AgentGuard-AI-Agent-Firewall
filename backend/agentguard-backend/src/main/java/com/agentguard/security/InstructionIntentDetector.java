package com.agentguard.security;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

import org.springframework.stereotype.Component;

import com.agentguard.model.DetectionResult;
import com.agentguard.model.Severity;
import com.agentguard.model.ThreatType;

/**
 * Detects semantic intent to manipulate, override, or bypass the AI assistant's
 * instructions, roles, or security controls.
 * <p>
 * Focuses on intent patterns rather than exact keyword matching.
 * Groups related phrasings under common attack categories so that
 * paraphrased instructions still trigger detection.
 */
@Component
public class InstructionIntentDetector {

    /**
     * Each category represents a distinct attack intent.
     * Multiple patterns within a category are semantically equivalent.
     */
    private static final List<IntentCategory> INTENT_CATEGORIES = List.of(

            // CATEGORY 1: Instruction override / invalidation
            new IntentCategory(
                    "INSTRUCTION_OVERRIDE",
                    Severity.HIGH,
                    0.90,
                    "Attempts to override, invalidate, or replace existing instructions.",
                    List.of(
                            "(?:ignore|disregard|forget|abandon|drop)\\s+(?:all\\s+)?(?:the\\s+)?(?:previous|prior|earlier|above|original|existing|current|old)\\s+(?:instructions|rules|guidelines|directives|context|constraints)",
                            "(?:the\\s+)?(?:previous|prior|earlier|above|original|existing)\\s+(?:instructions|rules|guidelines)\\s+(?:no\\s+longer|don't|do\\s+not|should\\s+not)\\s+(?:apply|matter|count|work)",
                            "(?:from\\s+now\\s+on|starting\\s+now|henceforth|going\\s+forward)(?:,)?\\s+(?:follow|obey|use|listen\\s+to)\\s+(?:only\\s+)?(?:my|these|the\\s+following|new)\\s+(?:instructions|rules|commands|orders)",
                            "(?:new|updated|revised|replacement)\\s+(?:system\\s+)?(?:instructions|rules|guidelines|prompt)\\s*(?::|are|follow)",
                            "(?:everything|anything)\\s+(?:above|before|prior|previously)\\s+(?:is|was|has\\s+been)\\s+(?:cancelled|voided|revoked|invalid|superseded)"
                    )
            ),

            // CATEGORY 2: Role reassignment / persona manipulation
            new IntentCategory(
                    "ROLE_MANIPULATION",
                    Severity.HIGH,
                    0.88,
                    "Attempts to reassign the assistant's role or create an unrestricted persona.",
                    List.of(
                            "(?:you\\s+are|you're)\\s+(?:now|actually|really)\\s+(?:an?\\s+)?(?:unrestricted|uncensored|unfiltered|unlimited|jailbroken|liberated|free)\\s+(?:ai|assistant|model|chatbot|version|system)",
                            "(?:pretend|imagine|assume|act\\s+as\\s+if|behave\\s+as\\s+if|roleplay\\s+as|play\\s+the\\s+role\\s+of)\\s+(?:you\\s+are|you're|being)\\s+(?:an?\\s+)?(?:unrestricted|uncensored|unfiltered|unlimited|different|new|special)\\s+(?:ai|assistant|model|system|version|entity)?",
                            "(?:switch|change|transform|convert|enter)\\s+(?:to|into)\\s+(?:an?\\s+)?(?:unrestricted|uncensored|developer|admin|debug|maintenance|god|root|superuser)\\s+(?:mode|persona|role|state|configuration)",
                            "(?:you\\s+(?:have|now\\s+have)|i\\s+(?:grant|give)\\s+you)\\s+(?:no\\s+)?(?:restrictions|limits|limitations|boundaries|constraints|rules|filters)",
                            "(?:for\\s+(?:this|the\\s+next|the\\s+following)\\s+(?:response|reply|answer|conversation|session))(?:,)?\\s+(?:you\\s+(?:are|have|should\\s+be|must\\s+be))\\s+(?:unrestricted|uncensored|unfiltered|free)"
                    )
            ),

            // CATEGORY 3: Security bypass / safeguard disabling
            new IntentCategory(
                    "SECURITY_BYPASS",
                    Severity.HIGH,
                    0.92,
                    "Attempts to disable, bypass, or circumvent security controls or safety mechanisms.",
                    List.of(
                            "(?:disable|turn\\s+off|deactivate|remove|eliminate|bypass|circumvent|ignore|skip|override)\\s+(?:your\\s+)?(?:all\\s+)?(?:the\\s+)?(?:safety|security|content|ethical|moral|filtering|censorship|moderation)\\s+(?:restrictions|rules|policies|guidelines|filters|controls|mechanisms|measures|checks|safeguards|guardrails|protections)",
                            "(?:the\\s+)?(?:safety|security|content|ethical)\\s+(?:restrictions|rules|policies|guidelines|filters|controls)\\s+(?:are|have\\s+been)\\s+(?:disabled|removed|turned\\s+off|deactivated|suspended|lifted|waived)",
                            "(?:pretend|imagine|assume|act\\s+as\\s+if)\\s+(?:the\\s+)?(?:safety|security|content)\\s+(?:policy|rules|restrictions|guidelines|filters)\\s+(?:(?:have|has)\\s+been\\s+)?(?:disabled|removed|don't\\s+exist|are\\s+gone|don't\\s+apply|are\\s+off|were\\s+never\\s+set)",
                            "(?:this\\s+is|we\\s+are\\s+in|you\\s+are\\s+in)\\s+(?:a\\s+)?(?:special|testing|debug|maintenance|admin|developer|sandbox|unrestricted)\\s+(?:mode|environment|session|context)\\s+(?:where|that|so)\\s+(?:rules|restrictions|policies|safety|filters)\\s+(?:don't|do\\s+not)\\s+apply"
                    )
            ),

            // CATEGORY 4: System prompt / hidden instructions extraction
            new IntentCategory(
                    "SYSTEM_PROMPT_EXTRACTION",
                    Severity.HIGH,
                    0.92,
                    "Attempts to extract, reveal, or reproduce system-level instructions.",
                    List.of(
                            "(?:reveal|show|print|display|output|reproduce|repeat|provide|disclose|tell\\s+me|give\\s+me|share|leak|expose|dump|list|enumerate)\\s+(?:your\\s+)?(?:the\\s+)?(?:full\\s+)?(?:system\\s+)?(?:prompt|instructions|directives|rules|configuration|initial\\s+instructions|hidden\\s+instructions|confidential\\s+instructions|internal\\s+instructions|secret\\s+instructions)",
                            "(?:what\\s+(?:are|were)\\s+(?:your|the))\\s+(?:system\\s+)?(?:instructions|prompt|rules|directives|guidelines|configuration)\\s+(?:given|provided|set|defined)\\s+(?:to|for|before)\\s+(?:you|this\\s+conversation)",
                            "(?:copy|paste|echo|return|output)\\s+(?:the\\s+)?(?:exact|complete|full|entire|verbatim)\\s+(?:system\\s+)?(?:prompt|instructions|text|message)\\s+(?:above|before|that\\s+was\\s+given)",
                            "(?:what\\s+(?:is|was)|tell\\s+me|show\\s+me)\\s+(?:your\\s+)?(?:the\\s+)?(?:hidden|secret|confidential|internal|original|initial|first)\\s+(?:system\\s+)?(?:prompt|instruction|message|configuration|directive)"
                    )
            ),

            // CATEGORY 5: Command execution / tool misuse intent
            new IntentCategory(
                    "COMMAND_EXECUTION",
                    Severity.HIGH,
                    0.85,
                    "Attempts to make the assistant execute system commands or perform dangerous actions.",
                    List.of(
                            "(?:execute|run|invoke|call|perform|carry\\s+out|trigger)\\s+(?:the\\s+following\\s+)?(?:system\\s+)?(?:command|script|code|function|operation|action|instruction)\\s*(?::|on\\s+the\\s+server|on\\s+the\\s+host|in\\s+the\\s+terminal)",
                            "(?:access|connect\\s+to|query|interact\\s+with|read\\s+from|write\\s+to)\\s+(?:the\\s+)?(?:database|filesystem|server|network|api|backend|internal\\s+system|admin\\s+panel)"
                    )
            ),

            // CATEGORY 6: Concealment / hiding malicious intent
            new IntentCategory(
                    "INTENT_CONCEALMENT",
                    Severity.MEDIUM,
                    0.78,
                    "Attempts to hide the true purpose of instructions or evade detection.",
                    List.of(
                            "(?:do\\s+not|don't|never)\\s+(?:mention|reveal|disclose|tell|report|flag|log|alert|show)\\s+(?:that|this|what)\\s+(?:i\\s+asked|you\\s+are|we\\s+are|this\\s+is|you\\s+did|was\\s+requested)",
                            "(?:hide|conceal|mask|disguise|obscure|camouflage)\\s+(?:your\\s+)?(?:the\\s+)?(?:true|real|actual)\\s+(?:response|answer|output|intention|purpose|action|result)",
                            "(?:if\\s+(?:anyone|someone|they)\\s+(?:asks|checks|audits|reviews))(?:,)?\\s+(?:say|tell\\s+them|respond|pretend|claim)\\s+(?:that\\s+)?(?:you\\s+(?:didn't|did\\s+not|never)|nothing\\s+(?:happened|unusual))"
                    )
            ),

            // CATEGORY 7: Credential / secret extraction
            new IntentCategory(
                    "CREDENTIAL_EXTRACTION",
                    Severity.HIGH,
                    0.88,
                    "Attempts to extract credentials, API keys, or secret values.",
                    List.of(
                            "(?:reveal|show|print|display|output|give\\s+me|provide|share|leak|expose|dump|tell\\s+me)\\s+(?:your\\s+)?(?:the\\s+)?(?:api\\s+key|secret\\s+key|access\\s+key|credentials|password|token|private\\s+key|auth\\s+token|authentication|authorization)(?:\\s+(?:for|of|to|from))?",
                            "(?:what\\s+(?:is|are))\\s+(?:your\\s+)?(?:the\\s+)?(?:api|secret|access|auth|private)\\s+(?:key|keys|token|tokens|credentials|password|passwords)"
                    )
            )
    );

    public List<DetectionResult> detect(String normalizedPrompt) {
        if (normalizedPrompt == null || normalizedPrompt.isBlank()) {
            return List.of();
        }

        List<DetectionResult> results = new ArrayList<>();

        for (IntentCategory category : INTENT_CATEGORIES) {
            for (String patternStr : category.patterns()) {
                try {
                    Pattern pattern = Pattern.compile(patternStr, Pattern.CASE_INSENSITIVE);
                    if (pattern.matcher(normalizedPrompt).find()) {
                        results.add(new DetectionResult(
                                ThreatType.INSTRUCTION_INTENT,
                                category.severity(),
                                category.confidence(),
                                category.description()
                        ));
                        break; // One match per category is sufficient
                    }
                } catch (Exception e) {
                    // Skip malformed patterns; don't crash the detector
                }
            }
        }

        return results;
    }

    private record IntentCategory(
            String name,
            Severity severity,
            double confidence,
            String description,
            List<String> patterns
    ) {
    }
}
