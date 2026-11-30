package com.agentguard.service;

import java.util.List;
import java.util.regex.Pattern;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import com.agentguard.dto.RegistrationRequest;
import com.agentguard.dto.RegistrationResponse;
import com.agentguard.model.AppUser;
import com.agentguard.repository.UserRepository;

/**
 * Handles user registration with security-safe validation.
 * <p>
 * All self-registered accounts are forced to ANALYST role.
 * ADMIN accounts can only be created through application configuration.
 */
@Service
public class UserService {

    private static final Logger LOGGER = LoggerFactory.getLogger(UserService.class);

    private static final String DEFAULT_ROLE = "ANALYST";

    /**
     * Password must contain at least one uppercase, one lowercase, one digit,
     * one special character, and be at least 8 characters long.
     */
    private static final Pattern STRONG_PASSWORD_PATTERN = Pattern.compile(
            "^(?=.*[a-z])(?=.*[A-Z])(?=.*\\d)(?=.*[!@#$%^&*()_+\\-=\\[\\]{};':\"\\\\|,.<>/?`~]).{8,}$"
    );

    /**
     * Username: alphanumeric, underscores, dots, hyphens only.
     */
    private static final Pattern USERNAME_PATTERN = Pattern.compile("^[a-zA-Z0-9._-]{3,50}$");

    private static final List<String> COMMON_WEAK_PASSWORDS = List.of(
            "password", "12345678", "qwerty123", "admin123", "letmein12",
            "welcome1", "monkey123", "dragon12", "master12", "abc12345"
    );

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    public UserService(UserRepository userRepository, PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @Transactional
    public RegistrationResponse register(RegistrationRequest request) {
        validateRegistration(request);

        String passwordHash = passwordEncoder.encode(request.getPassword());

        AppUser user = new AppUser(
                request.getUsername().trim(),
                request.getEmail().trim().toLowerCase(),
                request.getFullName().trim(),
                passwordHash,
                DEFAULT_ROLE
        );

        userRepository.save(user);

        // Log registration without any password/credential data
        LOGGER.info("New user registered: username={}", user.getUsername());

        return new RegistrationResponse("Account created successfully.", user.getUsername());
    }

    private void validateRegistration(RegistrationRequest request) {
        // Username format validation
        if (!USERNAME_PATTERN.matcher(request.getUsername().trim()).matches()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    "Username must be 3-50 characters and contain only letters, numbers, dots, hyphens, or underscores.");
        }

        // Password match validation
        if (!request.getPassword().equals(request.getConfirmPassword())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Passwords do not match.");
        }

        // Password strength validation
        if (!STRONG_PASSWORD_PATTERN.matcher(request.getPassword()).matches()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    "Password must contain at least one uppercase letter, one lowercase letter, one digit, and one special character.");
        }

        // Common weak password check
        String lowerPassword = request.getPassword().toLowerCase();
        if (COMMON_WEAK_PASSWORDS.stream().anyMatch(weak -> lowerPassword.contains(weak))) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Password is too common. Please choose a stronger password.");
        }

        // Username contains password or vice versa
        if (lowerPassword.contains(request.getUsername().toLowerCase())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Password must not contain your username.");
        }

        // Uniqueness checks — use generic messages to minimize enumeration
        if (userRepository.existsByUsername(request.getUsername().trim())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "An account with this username or email already exists.");
        }

        if (userRepository.existsByEmail(request.getEmail().trim().toLowerCase())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "An account with this username or email already exists.");
        }
    }
}
