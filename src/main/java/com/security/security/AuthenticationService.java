package com.security.security;

import com.security.authenticationRequests.AuthResponse;
import com.security.authenticationRequests.LoginRequest;
import com.security.authenticationRequests.RegisterRequest;

import com.security.model.Token;
import com.security.model.User;
import com.security.model.enums.AuthProviderType;
import com.security.model.enums.Role;
import com.security.repositories.jwtTokenRepository.TokenRepository;
import com.security.repositories.jwtTokenRepository.UserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;
import java.util.Set;

@Slf4j
@Service
@RequiredArgsConstructor
public class AuthenticationService {
    private final UserRepository userRepository;
    private final SecurityService securityService;
    private final PasswordEncoder passwordEncoder;
    private final TokenRepository tokenRepository;
    private final AuthUtil authUtil;

    public AuthResponse register(RegisterRequest request) {
        User user = User.builder()
                .firstName(request.getFirstName())
                .email(request.getEmail())
                .password(passwordEncoder.encode(request.getPassword()))
                .roles(Set.of(Role.USER))
                .build();

        Optional<User> userFromDb = this.userRepository.findByEmail(request.getEmail());
        String jwtToken;
        String refreshToken;

        if (userFromDb.isEmpty()) {
            log.info("Registering User...");
            this.userRepository.save(user);
            jwtToken = securityService.generateToken(user);
            authUtil.saveUserToken(user, jwtToken);
        } else {
            log.info("User is already present...");
            Token userToken = userFromDb.get().getToken();
            jwtToken = userToken.getToken();
            if (userToken.isRevoked() && userToken.isExpired()) {
                String newToken = securityService.generateToken(user);
                Token token = this.tokenRepository.findTokenByUserId(userFromDb.get().getId());
                token.setToken(newToken);
                token.setExpired(false);
                token.setRevoked(false);
                this.tokenRepository.save(token);
                jwtToken = newToken;
            }
        }

        refreshToken = securityService.generateRefreshToken(user);
        return getAuthenticateResponse(jwtToken, refreshToken);
    }

    public AuthResponse getAuthenticateResponse(String jwtToken, String refreshToken) {
        return AuthResponse
                .builder()
                .accessToken(jwtToken)
                .refreshToken(refreshToken)
                .build();
    }

    public AuthResponse authenticate(LoginRequest request) {
        User user = userRepository.findByEmail(request.getEmail()).orElseThrow();
        Token userToken = user.getToken();
        if (userToken.isRevoked() && userToken.isExpired()) {
            log.error("Token is expired or Revoked. Please refresh the token again");
            throw new BadCredentialsException("Token is Expired");
        }

        return getAuthenticateResponse(userToken.getToken(), securityService.generateRefreshToken(user));
    }

    public User signUpInternal(RegisterRequest registerRequest, AuthProviderType authProviderType, String providerId) {
        User user = userRepository.findByUserName(registerRequest.getUserName()).orElse(null);

        if (user != null) throw new RuntimeException("User already exists");

        user = User.builder()
                .userName(registerRequest.getUserName())
                .email(registerRequest.getUserName())
                .providerId(providerId)
                .authProviderType(authProviderType)
                .build();

        if (authProviderType == AuthProviderType.EMAIL) {
            user.setPassword(passwordEncoder.encode(registerRequest.getPassword()));
        }

        user = userRepository.save(user);
        return user;
    }

    @Transactional
    public ResponseEntity<AuthResponse> handleOAuth2LoginRequest(OAuth2User oAuth2User, String registrationId) {
        AuthProviderType providerType = authUtil.getAuthProviderType(registrationId);
        String providerId = authUtil.determineProviderIdFromOAuth2User(oAuth2User, registrationId);

        User user = userRepository.findByProviderIdAndAuthProviderType(providerId, providerType).orElse(null);
        String email = oAuth2User.getAttribute("email");
        User emailUser = userRepository.findByEmail(email).orElse(null);

        if (emailUser == null && user == null) {
            /* Signup/register flow */
            String userEmail = authUtil.determineUsernameFromOAuth2User(oAuth2User, registrationId, providerId);
            RegisterRequest registerRequest = RegisterRequest
                    .builder()
                    .userName(userEmail)
                    .email(userEmail)
                    .password(null)
                    .build();
            user = signUpInternal(registerRequest, providerType, providerId);

        } else if (user != null) {
            if (email != null && !email.isBlank() && !email.equals(user.getUsername())) {
                user.setEmail(email);
                user.setUserName(email);
                userRepository.save(user);
            }
        } else {
            throw new BadCredentialsException("This email is already registered with provider " + emailUser.getAuthProviderType());
        }

        AuthResponse authResponse = AuthResponse
                .builder()
                .accessToken(securityService.generateToken(user))
                .refreshToken(securityService.generateRefreshToken(user))
                .build();

        return ResponseEntity.ok(authResponse);
    }
}
