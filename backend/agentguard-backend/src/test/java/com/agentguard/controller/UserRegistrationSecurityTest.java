package com.agentguard.controller;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import com.agentguard.model.AppUser;
import com.agentguard.repository.UserRepository;

@SpringBootTest(properties = "agentguard.security.enabled=true")
@AutoConfigureMockMvc
@ActiveProfiles("test")
class UserRegistrationSecurityTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @org.junit.jupiter.api.BeforeEach
    void setUp() {
        userRepository.deleteAll();
    }

    @Test
    void successfulRegistrationCreatesAnalystUserAndNeverExposesPasswordHash() throws Exception {
        String payload = """
            {
                "fullName": "Alice Analyst",
                "username": "alice_test",
                "email": "alice@example.com",
                "password": "SecurePass99!",
                "confirmPassword": "SecurePass99!"
            }
            """;

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.message").value("Account created successfully."))
                .andExpect(jsonPath("$.username").value("alice_test"))
                .andExpect(jsonPath("$.password").doesNotExist())
                .andExpect(jsonPath("$.passwordHash").doesNotExist());

        // Verify stored user in DB
        AppUser savedUser = userRepository.findByUsername("alice_test").orElseThrow();
        assertThat(savedUser.getRole()).isEqualTo("ANALYST");
        assertThat(savedUser.getPasswordHash()).startsWith("$2a$");
        assertThat(savedUser.getPasswordHash()).isNotEqualTo("SecurePass99!");

        // Test login with newly created user
        mockMvc.perform(get("/api/auth/status")
                        .header(HttpHeaders.AUTHORIZATION, basic("alice_test", "SecurePass99!")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authenticated").value(true))
                .andExpect(jsonPath("$.username").value("alice_test"))
                .andExpect(jsonPath("$.roles[0]").value("ROLE_ANALYST"));
    }

    @Test
    void attemptedAdminPrivilegeEscalationIsIgnoredAndForcesAnalystRole() throws Exception {
        String payload = """
            {
                "fullName": "Bob Attacker",
                "username": "bob_attacker",
                "email": "bob@example.com",
                "password": "SecurePass99!",
                "confirmPassword": "SecurePass99!",
                "role": "ADMIN",
                "authorities": ["ROLE_ADMIN"]
            }
            """;

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.username").value("bob_attacker"));

        AppUser savedUser = userRepository.findByUsername("bob_attacker").orElseThrow();
        assertThat(savedUser.getRole()).isEqualTo("ANALYST");

        // Verify Bob cannot access admin endpoints
        mockMvc.perform(get("/api/dashboard/stats")
                        .header(HttpHeaders.AUTHORIZATION, basic("bob_attacker", "SecurePass99!")))
                .andExpect(status().isForbidden());
    }

    @Test
    void duplicateUsernameReturnsConflict() throws Exception {
        // First register initial user
        String initialPayload = """
            {
                "fullName": "Alice Analyst",
                "username": "alice_test",
                "email": "alice@example.com",
                "password": "SecurePass99!",
                "confirmPassword": "SecurePass99!"
            }
            """;
        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(initialPayload))
                .andExpect(status().isCreated());

        String duplicatePayload = """
            {
                "fullName": "Duplicate User",
                "username": "alice_test",
                "email": "other_email@example.com",
                "password": "SecurePass99!",
                "confirmPassword": "SecurePass99!"
            }
            """;

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(duplicatePayload))
                .andExpect(status().isConflict());
    }

    @Test
    void duplicateEmailReturnsConflict() throws Exception {
        // First register initial user
        String initialPayload = """
            {
                "fullName": "Alice Analyst",
                "username": "alice_test",
                "email": "alice@example.com",
                "password": "SecurePass99!",
                "confirmPassword": "SecurePass99!"
            }
            """;
        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(initialPayload))
                .andExpect(status().isCreated());

        String duplicatePayload = """
            {
                "fullName": "Duplicate Email User",
                "username": "unique_username",
                "email": "alice@example.com",
                "password": "SecurePass99!",
                "confirmPassword": "SecurePass99!"
            }
            """;

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(duplicatePayload))
                .andExpect(status().isConflict());
    }

    @Test
    void passwordMismatchReturnsBadRequest() throws Exception {
        String payload = """
            {
                "fullName": "Mismatch User",
                "username": "mismatch_user",
                "email": "mismatch@example.com",
                "password": "SecurePass99!",
                "confirmPassword": "DifferentSecurePass99!"
            }
            """;

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isBadRequest());
    }

    @Test
    void weakPasswordReturnsBadRequest() throws Exception {
        String payload = """
            {
                "fullName": "Weak Password User",
                "username": "weak_user",
                "email": "weak@example.com",
                "password": "password",
                "confirmPassword": "password"
            }
            """;

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isBadRequest());
    }

    private String basic(String username, String password) {
        return "Basic " + Base64.getEncoder().encodeToString((username + ":" + password).getBytes(StandardCharsets.UTF_8));
    }
}
