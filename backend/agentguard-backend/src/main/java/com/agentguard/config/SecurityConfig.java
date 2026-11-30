package com.agentguard.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;

import com.agentguard.model.AppUser;
import com.agentguard.repository.UserRepository;

@Configuration
@EnableWebSecurity
@ConditionalOnProperty(prefix = "agentguard.security", name = "enabled", havingValue = "true", matchIfMissing = true)
public class SecurityConfig {


    /**
     * Composite UserDetailsService: first checks in-memory admin/analyst accounts,
     * then falls through to the database-persisted users from registration.
     * This preserves the existing admin/analyst mechanism while supporting dynamic registration.
     */
    @Bean
    UserDetailsService userDetailsService(
            @Value("${agentguard.security.admin.username}") String adminUsername,
            @Value("${agentguard.security.admin.password-hash}") String adminPasswordHash,
            @Value("${agentguard.security.analyst.username}") String analystUsername,
            @Value("${agentguard.security.analyst.password-hash}") String analystPasswordHash,
            UserRepository userRepository) {
        return username -> {
            // Check in-memory users first (rebuilt per call to prevent credentials erasure)
            if (adminUsername.equals(username)) {
                return User.withUsername(adminUsername)
                        .password(adminPasswordHash)
                        .roles("ADMIN")
                        .build();
            }
            if (analystUsername.equals(username)) {
                return User.withUsername(analystUsername)
                        .password(analystPasswordHash)
                        .roles("ANALYST")
                        .build();
            }

            // Fall through to database
            AppUser appUser = userRepository.findByUsername(username)
                    .orElseThrow(() -> new UsernameNotFoundException("User not found."));

            return User.withUsername(appUser.getUsername())
                    .password(appUser.getPasswordHash())
                    .roles(appUser.getRole())
                    .build();
        };
    }

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        return http
                .csrf(csrf -> csrf.disable())
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .httpBasic(Customizer.withDefaults())
                .exceptionHandling(exceptions -> exceptions
                        .authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED))
                        .accessDeniedHandler((request, response, exception) -> response.sendError(HttpStatus.FORBIDDEN.value())))
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers("/api/health", "/api/auth/**").permitAll()
                        .requestMatchers("/api/dashboard/**", "/api/threats/**").hasRole("ADMIN")
                        .requestMatchers(HttpMethod.POST, "/api/prompts/**", "/api/agent/**").authenticated()
                        .requestMatchers("/api/requests/**", "/api/reviews/**").authenticated()
                        .anyRequest().authenticated())
                .build();
    }
}