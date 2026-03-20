## Project Structure
```
src/main/java/com/example/
├── Application.java
├── config/
│   ├── KeycloakProperties.java
│   ├── SecurityConfig.java
│   ├── OpenApiConfig.java
│   └── MultiRealmJwtDecoderFactory.java
├── security/
│   ├── RealmAwareJwtDecoder.java
│   ├── RealmContextHolder.java
│   ├── RealmResolutionFilter.java
│   └── KeycloakRoleConverter.java
├── realm/
│   ├── KeycloakRealmEntity.java
│   ├── KeycloakRealmRepository.java
│   └── RealmValidationService.java
├── exception/
│   ├── RealmValidationException.java
│   └── GlobalExceptionHandler.java
└── controller/
    └── ApiController.java


//// build.gradle 

plugins {
    id 'java'
    id 'org.springframework.boot' version '3.3.0'
    id 'io.spring.dependency-management' version '1.1.5'
}

group = 'com.example'
version = '0.0.1-SNAPSHOT'

java {
    toolchain {
        languageVersion = JavaLanguageVersion.of(21)
    }
}

repositories {
    mavenCentral()
}

dependencies {
    // Core
    implementation 'org.springframework.boot:spring-boot-starter-web'
    implementation 'org.springframework.boot:spring-boot-starter-security'
    implementation 'org.springframework.boot:spring-boot-starter-oauth2-resource-server'

    // Database — for Keycloak realm validation
    implementation 'org.springframework.boot:spring-boot-starter-data-jpa'
    runtimeOnly 'org.postgresql:postgresql'           // swap for your DB driver

    // SpringDoc OpenAPI (Swagger UI)
    implementation 'org.springdoc:springdoc-openapi-starter-webmvc-ui:2.5.0'

    // Config processor for @ConfigurationProperties records
    annotationProcessor 'org.springframework.boot:spring-boot-configuration-processor'

    // Test
    testImplementation 'org.springframework.boot:spring-boot-starter-test'
    testImplementation 'org.springframework.security:spring-security-test'
}

tasks.named('test') {
    useJUnitPlatform()
}

/// application.properties

# Keycloak
keycloak.base-url=http://localhost:8080

# DataSource — Keycloak DB
spring.datasource.url=jdbc:postgresql://localhost:5432/keycloak
spring.datasource.username=keycloak
spring.datasource.password=keycloak
spring.datasource.driver-class-name=org.postgresql.Driver

# JPA — never let Hibernate touch Keycloak's schema
spring.jpa.hibernate.ddl-auto=none
spring.jpa.show-sql=false
spring.jpa.properties.hibernate.default_schema=public

# SpringDoc
springdoc.api-docs.path=/api-docs
springdoc.swagger-ui.path=/swagger-ui.html
springdoc.swagger-ui.tags-sorter=alpha
springdoc.swagger-ui.operations-sorter=alpha
springdoc.show-actuator=false

//// KeycloakProperties
package com.example.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "keycloak")
public record KeycloakProperties(String baseUrl) {

    public KeycloakProperties {
        if (baseUrl == null || baseUrl.isBlank()) {
            throw new IllegalStateException("keycloak.base-url must be configured");
        }
    }

    public String jwksUri(String realm) {
        return "%s/realms/%s/protocol/openid-connect/certs".formatted(baseUrl, realm);
    }

    public String issuerUri(String realm) {
        return "%s/realms/%s".formatted(baseUrl, realm);
    }
}

/// KeycloakRealmEntity
package com.example.realm;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

/**
 * Read-only mapping of Keycloak's built-in `realm` table.
 * We never write to this — Keycloak owns it entirely.
 *
 * Relevant columns from Keycloak's schema:
 *   id          VARCHAR(36)  — realm internal ID (e.g. "abc-123")
 *   name        VARCHAR(255) — realm name used in URLs (e.g. "realm-a")
 *   enabled     BOOLEAN      — whether the realm is active in Keycloak
 */
@Entity
@Table(name = "realm")
public class KeycloakRealmEntity {

    @Id
    @Column(name = "id", nullable = false, updatable = false)
    private String id;

    @Column(name = "name", nullable = false, updatable = false)
    private String name;

    @Column(name = "enabled", nullable = false, updatable = false)
    private boolean enabled;

    protected KeycloakRealmEntity() {}

    public String getId()     { return id; }
    public String getName()   { return name; }
    public boolean isEnabled(){ return enabled; }
}

/// KeycloakRealmRepository
package com.example.realm;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;

public interface KeycloakRealmRepository extends JpaRepository<KeycloakRealmEntity, String> {

    /**
     * Find a realm by its URL-friendly name, only if it is enabled.
     * Uses Keycloak's actual column names.
     */
    @Query("SELECT r FROM KeycloakRealmEntity r WHERE r.name = :name AND r.enabled = true")
    Optional<KeycloakRealmEntity> findEnabledByName(@Param("name") String name);

    boolean existsByNameAndEnabledTrue(String name);
}

/// RealmValidationService
package com.example.realm;

import com.example.exception.RealmValidationException;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@Transactional(readOnly = true)
public class RealmValidationService {

    private final KeycloakRealmRepository realmRepository;

    public RealmValidationService(KeycloakRealmRepository realmRepository) {
        this.realmRepository = realmRepository;
    }

    /**
     * Validates that the realm exists and is enabled in Keycloak's database.
     * Result is cached to avoid hitting the DB on every request.
     *
     * @param realm the realm name from the X-Realm request header
     * @throws RealmValidationException.UnknownRealm  if not found or disabled
     */
    @Cacheable(value = "realmValidation", key = "#realm", unless = "#result == false")
    public boolean isValid(String realm) {
        return realmRepository.existsByNameAndEnabledTrue(realm);
    }

    /**
     * Returns the full entity — used when you need realm metadata (e.g. ID).
     */
    public KeycloakRealmEntity getValidatedRealm(String realm) {
        return realmRepository.findEnabledByName(realm)
                .orElseThrow(() -> new RealmValidationException.UnknownRealm(realm));
    }
}

/// RealmValidationException
package com.example.exception;

public sealed class RealmValidationException extends RuntimeException
        permits RealmValidationException.MissingRealm,
                RealmValidationException.UnknownRealm {

    private RealmValidationException(String message) {
        super(message);
    }

    public static final class MissingRealm extends RealmValidationException {
        public MissingRealm() {
            super("X-Realm header is missing or blank");
        }
    }

    public static final class UnknownRealm extends RealmValidationException {
        private final String realm;

        public UnknownRealm(String realm) {
            super("Realm '%s' not found or is disabled".formatted(realm));
            this.realm = realm;
        }

        public String realm() { return realm; }
    }
}

/// GlobalExceptionHandler
package com.example.exception;

import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.net.URI;

/**
 * Maps security/realm exceptions to RFC 7807 ProblemDetail responses.
 * ProblemDetail is natively supported in Spring 6+ / Spring Boot 3+.
 */
@RestControllerAdvice
public class GlobalExceptionHandler {

    @ExceptionHandler(RealmValidationException.MissingRealm.class)
    public ProblemDetail handleMissingRealm(RealmValidationException.MissingRealm ex) {
        var problem = ProblemDetail.forStatusAndDetail(HttpStatus.BAD_REQUEST, ex.getMessage());
        problem.setTitle("Missing Realm Header");
        problem.setType(URI.create("https://api.example.com/errors/missing-realm"));
        return problem;
    }

    @ExceptionHandler(RealmValidationException.UnknownRealm.class)
    public ProblemDetail handleUnknownRealm(RealmValidationException.UnknownRealm ex) {
        var problem = ProblemDetail.forStatusAndDetail(HttpStatus.UNAUTHORIZED, ex.getMessage());
        problem.setTitle("Invalid Realm");
        problem.setType(URI.create("https://api.example.com/errors/invalid-realm"));
        problem.setProperty("realm", ex.realm());
        return problem;
    }
}


/// RealmContextHolder

package com.example.security;

import java.util.Optional;

public final class RealmContextHolder {

    private static final ThreadLocal<String> HOLDER = new ThreadLocal<>();

    private RealmContextHolder() {}

    public static void set(String realm)       { HOLDER.set(realm); }
    public static Optional<String> get()       { return Optional.ofNullable(HOLDER.get()); }
    public static void clear()                 { HOLDER.remove(); }
}

//// RealmResolutionFilter
package com.example.security;

import com.example.realm.RealmValidationService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

@Component
@Order(1)
public class RealmResolutionFilter extends OncePerRequestFilter {

    public static final String REALM_HEADER = "X-Realm";

    private final RealmValidationService realmValidationService;

    public RealmResolutionFilter(RealmValidationService realmValidationService) {
        this.realmValidationService = realmValidationService;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain chain
    ) throws ServletException, IOException {

        String realm = request.getHeader(REALM_HEADER);

        try {
            if (realm != null && !realm.isBlank()) {
                // DB validation happens HERE — before JWT decode even starts
                if (realmValidationService.isValid(realm.trim())) {
                    RealmContextHolder.set(realm.trim());
                }
                // If invalid, context stays empty → JwtDecoder will throw MissingRealm
                // which is caught and returned as 401
            }
            chain.doFilter(request, response);
        } finally {
            RealmContextHolder.clear(); // Always clean up
        }
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        // Skip realm resolution for public/health endpoints
        String path = request.getRequestURI();
        return path.startsWith("/public/")
                || path.startsWith("/actuator/health")
                || path.startsWith("/swagger-ui")
                || path.startsWith("/api-docs");
    }
}

/// MultiRealmJwtDecoderFactory
package com.example.config;

import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.stereotype.Component;

import java.util.concurrent.ConcurrentHashMap;

@Component
public class MultiRealmJwtDecoderFactory {

    private final KeycloakProperties properties;
    private final ConcurrentHashMap<String, JwtDecoder> cache = new ConcurrentHashMap<>();

    public MultiRealmJwtDecoderFactory(KeycloakProperties properties) {
        this.properties = properties;
    }

    public JwtDecoder forRealm(String realm) {
        // Realm already DB-validated by the filter — just build/cache the decoder
        return cache.computeIfAbsent(realm, this::buildDecoder);
    }

    private JwtDecoder buildDecoder(String realm) {
        var decoder = NimbusJwtDecoder
                .withJwkSetUri(properties.jwksUri(realm))
                .build();

        decoder.setJwtValidator(
                JwtValidators.createDefaultWithIssuer(properties.issuerUri(realm))
        );

        return decoder;
    }
}

/// RealmAwareJwtDecoder

package com.example.security;

import com.example.config.MultiRealmJwtDecoderFactory;
import com.example.exception.RealmValidationException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.stereotype.Component;

@Component
public class RealmAwareJwtDecoder implements JwtDecoder {

    private final MultiRealmJwtDecoderFactory decoderFactory;

    public RealmAwareJwtDecoder(MultiRealmJwtDecoderFactory decoderFactory) {
        this.decoderFactory = decoderFactory;
    }

    @Override
    public Jwt decode(String token) throws JwtException {
        String realm = RealmContextHolder.get()
                .orElseThrow(RealmValidationException.MissingRealm::new);

        try {
            return decoderFactory.forRealm(realm).decode(token);
        } catch (RealmValidationException e) {
            throw new JwtException(e.getMessage(), e);
        }
    }
}

// KeycloakRoleConverter

package com.example.security;

import org.springframework.core.convert.converter.Converter;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;

import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Map;

@Component
public class KeycloakRoleConverter implements Converter<Jwt, Collection<GrantedAuthority>> {

    @Override
    public Collection<GrantedAuthority> convert(Jwt jwt) {
        if (jwt.getClaim("realm_access") instanceof Map<?, ?> realmAccess
                && realmAccess.get("roles") instanceof List<?> roles) {

            return roles.stream()
                    .filter(String.class::isInstance)
                    .map(String.class::cast)
                    .map(role -> (GrantedAuthority) new SimpleGrantedAuthority("ROLE_" + role.toUpperCase()))
                    .toList();
        }
        return Collections.emptyList();
    }
}



///SecurityConfig

package com.example.config;

import com.example.security.KeycloakRoleConverter;
import com.example.security.RealmAwareJwtDecoder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@EnableWebSecurity
@EnableMethodSecurity(
    securedEnabled = true,   // enables @Secured
    prePostEnabled = false   // disable @PreAuthorize / @PostAuthorize since we're not using them
)
public class SecurityConfig {

    private final RealmAwareJwtDecoder realmAwareJwtDecoder;
    private final KeycloakRoleConverter keycloakRoleConverter;

    public SecurityConfig(RealmAwareJwtDecoder realmAwareJwtDecoder,
                          KeycloakRoleConverter keycloakRoleConverter) {
        this.realmAwareJwtDecoder = realmAwareJwtDecoder;
        this.keycloakRoleConverter = keycloakRoleConverter;
    }

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        return http
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(
                                "/public/**",
                                "/actuator/health",
                                "/swagger-ui/**",
                                "/swagger-ui.html",
                                "/api-docs/**"
                        ).permitAll()
                        .anyRequest().authenticated()
                )
                .oauth2ResourceServer(oauth2 -> oauth2
                        .jwt(jwt -> jwt
                                .decoder(realmAwareJwtDecoder)
                                .jwtAuthenticationConverter(jwtAuthenticationConverter())
                        )
                )
                .build();
    }

    private JwtAuthenticationConverter jwtAuthenticationConverter() {
        var converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(keycloakRoleConverter);
        return converter;
    }
}

/// OpenApiConfig
package com.example.config;

import io.swagger.v3.oas.models.Components;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Contact;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.security.SecurityRequirement;
import io.swagger.v3.oas.models.security.SecurityScheme;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class OpenApiConfig {

    private static final String BEARER_SCHEME = "bearerAuth";
    private static final String REALM_HEADER  = "realmHeader";

    @Bean
    public OpenAPI openAPI() {
        return new OpenAPI()
                .info(new Info()
                        .title("Multi-Realm Keycloak API")
                        .version("1.0.0")
                        .description("Spring Boot 3 REST API secured with Keycloak multi-realm JWT validation")
                        .contact(new Contact()
                                .name("Your Team")
                                .email("team@example.com")))
                // Global security — every endpoint requires both
                .addSecurityItem(new SecurityRequirement()
                        .addList(BEARER_SCHEME)
                        .addList(REALM_HEADER))
                .components(new Components()
                        // JWT Bearer token
                        .addSecuritySchemes(BEARER_SCHEME,
                                new SecurityScheme()
                                        .name(BEARER_SCHEME)
                                        .type(SecurityScheme.Type.HTTP)
                                        .scheme("bearer")
                                        .bearerFormat("JWT")
                                        .description("Keycloak JWT access token"))
                        // X-Realm custom header
                        .addSecuritySchemes(REALM_HEADER,
                                new SecurityScheme()
                                        .name("X-Realm")
                                        .type(SecurityScheme.Type.APIKEY)
                                        .in(SecurityScheme.In.HEADER)
                                        .description("Keycloak realm name (validated against the auth.realm DB table)")));
    }
}

/////// RealmResolutionFilter.java
 
package com.example.security;

import com.example.realm.RealmValidationService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

@Component
@Order(1)
public class RealmResolutionFilter extends OncePerRequestFilter {

    // Both headers the UI must send on every protected request
    public static final String REALM_HEADER         = "X-Realm";
    public static final String AUTHORIZATION_HEADER = "Authorization";
    public static final String BEARER_PREFIX        = "Bearer ";

    private final RealmValidationService realmValidationService;

    public RealmResolutionFilter(RealmValidationService realmValidationService) {
        this.realmValidationService = realmValidationService;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain chain
    ) throws ServletException, IOException {

        String realm       = request.getHeader(REALM_HEADER);
        String authHeader  = request.getHeader(AUTHORIZATION_HEADER);

        try {
            boolean hasRealm  = realm != null && !realm.isBlank();
            boolean hasBearer = authHeader != null
                                && authHeader.startsWith(BEARER_PREFIX);

            // Only set realm context if BOTH headers are present and realm is valid in DB
            if (hasRealm && hasBearer && realmValidationService.isValid(realm.trim())) {
                RealmContextHolder.set(realm.trim());
            }
            // If either header is absent or realm is invalid, context stays empty.
            // RealmAwareJwtDecoder will throw → Spring Security returns 401.

            chain.doFilter(request, response);
        } finally {
            RealmContextHolder.clear(); // Always clean up ThreadLocal
        }
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();
        return path.startsWith("/public/")
                || path.startsWith("/actuator/health")
                || path.startsWith("/swagger-ui")
                || path.startsWith("/api-docs");
    }
}

//// ApiController

package com.example.controller;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.enums.ParameterIn;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.annotation.Secured;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
@Tag(name = "API", description = "Protected endpoints — requires Authorization: Bearer <token> and X-Realm header")
public class ApiController {

    @Operation(
        summary = "Admin only endpoint",
        description = "Requires ROLE_ADMIN in JWT realm_access.roles",
        parameters = {
            @Parameter(
                name = "Authorization", in = ParameterIn.HEADER, required = true,
                description = "Bearer JWT token from Keycloak",
                schema = @Schema(type = "string", example = "Bearer eyJhbGci...")
            ),
            @Parameter(
                name = "X-Realm", in = ParameterIn.HEADER, required = true,
                description = "Keycloak realm name — validated against the realm DB table",
                schema = @Schema(type = "string", example = "realm-a")
            )
        },
        responses = {
            @ApiResponse(responseCode = "200", description = "Access granted"),
            @ApiResponse(responseCode = "401", description = "Missing/invalid token or realm"),
            @ApiResponse(responseCode = "403", description = "Insufficient role")
        }
    )
    @GetMapping("/admin")
    @Secured("ROLE_ADMIN")                          // single role
    public ResponseEntity<String> adminOnly() {
        return ResponseEntity.ok("Admin access granted");
    }

    @Operation(
        summary = "Reports — Manager or Admin",
        parameters = {
            @Parameter(
                name = "Authorization", in = ParameterIn.HEADER, required = true,
                schema = @Schema(type = "string", example = "Bearer eyJhbGci...")
            ),
            @Parameter(
                name = "X-Realm", in = ParameterIn.HEADER, required = true,
                schema = @Schema(type = "string", example = "realm-b")
            )
        },
        responses = {
            @ApiResponse(responseCode = "200", description = "Access granted"),
            @ApiResponse(responseCode = "401", description = "Missing/invalid token or realm"),
            @ApiResponse(responseCode = "403", description = "Insufficient role")
        }
    )
    @GetMapping("/reports")
    @Secured({"ROLE_ADMIN", "ROLE_MANAGER"})        // multiple roles — any one is sufficient
    public ResponseEntity<String> reports() {
        return ResponseEntity.ok("Reports access granted");
    }

    @Operation(summary = "Current authenticated user info extracted from JWT claims")
    @GetMapping("/me")
    @Secured({"ROLE_ADMIN", "ROLE_MANAGER", "ROLE_USER"})
    public ResponseEntity<UserInfo> me(@AuthenticationPrincipal Jwt jwt) {
        return ResponseEntity.ok(new UserInfo(
                jwt.getClaimAsString("preferred_username"),
                jwt.getClaimAsString("email"),
                extractRealm(jwt.getClaimAsString("iss"))
        ));
    }

    private String extractRealm(String issuer) {
        if (issuer == null) return "unknown";
        int idx = issuer.lastIndexOf("/realms/");
        return idx >= 0 ? issuer.substring(idx + 8) : "unknown";
    }

    record UserInfo(String username, String email, String realm) {}
}


/// Application.java
package com.example;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;
import org.springframework.cache.annotation.EnableCaching;

@SpringBootApplication
@ConfigurationPropertiesScan
@EnableCaching  // Required for @Cacheable on RealmValidationService
public class Application {
    public static void main(String[] args) {
        SpringApplication.run(Application.class, args);
    }
}

