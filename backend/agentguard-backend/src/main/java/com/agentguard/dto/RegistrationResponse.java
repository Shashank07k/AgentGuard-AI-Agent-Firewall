package com.agentguard.dto;

/**
 * Response DTO for registration. Never includes password hashes.
 */
public record RegistrationResponse(
        String message,
        String username
) {
}
