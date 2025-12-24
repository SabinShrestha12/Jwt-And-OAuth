package com.security.security;

import com.security.authenticationRequests.AuthResponse;

import com.security.model.Token;
import com.security.model.User;
import com.security.model.enums.AuthProviderType;
import com.security.model.enums.TokenType;
import com.security.repositories.jwtTokenRepository.TokenRepository;
import com.security.repositories.jwtTokenRepository.UserRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.util.List;
import java.util.Map;

@Component
@RequiredArgsConstructor
@Slf4j
public class AuthUtil {
    private final TokenRepository tokenRepository;
    private final SecurityService securityService;
    private final UserRepository userRepository;

    public static String getJwtTokenFromHeader(HttpServletRequest request) {
        final String authorizationHeader = request.getHeader("Authorization");

        if (authorizationHeader == null || !authorizationHeader.startsWith("Bearer ")) {
            return null;
        }

        return authorizationHeader.substring(7);
    }

    public void refreshToken(
            HttpServletRequest request,
            HttpServletResponse response
    ) throws IOException {
        final String token;
        final String userEmail;
        token = AuthUtil.getJwtTokenFromHeader(request);

        userEmail = securityService.getUserName(token);
        if (userEmail != null) {
            var user = this.userRepository.findByEmail(userEmail)
                    .orElseThrow();
            if (securityService.isTokenValid(token, user)) {
                var accessToken = securityService.generateToken(user);
                revokeAllUserTokens(user);
                saveUserToken(user, accessToken);
                var authResponse = AuthResponse.builder()
                        .accessToken(accessToken)
                        .refreshToken(token)
                        .build();
                new ObjectMapper().writeValue(response.getOutputStream(), authResponse);
            }
        }
    }

    private void revokeAllUserTokens(User user) {
        List<Token> validUserTokens = tokenRepository.findAllValidTokenByUser(user.getId());
        if (validUserTokens == null || validUserTokens.isEmpty()) {
            log.info("No any valid user token found...");
            return;
        }

        validUserTokens.forEach(token -> {
            token.setExpired(true);
            token.setRevoked(true);
        });

        tokenRepository.saveAll(validUserTokens);
    }

    public void saveUserToken(User user, String jwtToken) {
        var token = Token.builder()
                .user(user)
                .token(jwtToken)
                .tokenType(TokenType.BEARER)
                .expired(false)
                .revoked(false)
                .build();
        tokenRepository.save(token);
    }

    public void validateUser(Map<String, Object> requestBody, String userEmail) {
        if (isUserInvalid(requestBody, userEmail)) {
            log.error("Invalid user {}", userEmail);
            throw new UsernameNotFoundException("No Such User Exist With user Email: " + userEmail);
        }
    }

    public Token getToken(String token) {
        return tokenRepository.findByToken(token)
                .orElseThrow(() -> new RuntimeException("Invalid Token"));
    }

    public boolean isUserInvalid(Map<String, Object> requestBody, String userEmail) {
        return userEmail != null && !userEmail.equals(requestBody.getOrDefault("email", "").toString());
    }

    public AuthProviderType getAuthProviderType(String registrationId) {
        return switch (registrationId) {
            case "google" -> AuthProviderType.GOOGLE;
            case "facebook" -> AuthProviderType.FACEBOOK;
            case "github" -> AuthProviderType.GITHUB;
            default -> {
                log.error("Unsupported Provider Type: {}", registrationId);
                throw new RuntimeException("Unsupported Provider Type " + registrationId);
            }
        };
    }

    public String determineProviderIdFromOAuth2User(OAuth2User oAuth2User, String registrationId) {
        String providerId = switch (registrationId.toLowerCase()) {
            case "google" -> oAuth2User.getAttribute("sub");
            case "github" -> oAuth2User.getAttribute("id").toString();

            default -> {
                log.error("Unsupported OAuth2 provider: {}", registrationId);
                throw new IllegalArgumentException("Unsupported OAuth2 provider: " + registrationId);
            }
        };

        if (providerId == null || providerId.isBlank()) {
            log.error("Unable to determine providerId for provider: {}", registrationId);
            throw new IllegalArgumentException("Unable to determine providerId for OAuth2 login");
        }

        return providerId;
    }

    public String determineUsernameFromOAuth2User(OAuth2User oAuth2User, String registrationId, String providerId) {
        String email = oAuth2User.getAttribute("email");
        if (email != null && !email.isBlank()) {
            return email;
        }
        return switch (registrationId.toLowerCase()) {
            case "google", "facebook" -> oAuth2User.getAttribute("sub");
            case "github" -> oAuth2User.getAttribute("login");
            default -> providerId;
        };
    }
}
