package com.security.security;


import com.security.model.User;
import com.security.repositories.jwtTokenRepository.TokenRepository;
import com.security.repositories.jwtTokenRepository.UserRepository;
import jakarta.annotation.Nonnull;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/* this is annotated in order to create a bean of this class and managed by spring itself */
@Component
/**
 * This annotation @RequiredArgsConstructor manages the constructor injection of dependencies by itself.
 * No need to write code for constructor injection
 */
@RequiredArgsConstructor
public class JwtAuthFilter extends OncePerRequestFilter {
    private final SecurityService securityService;
    private final UserRepository userRepository;
    private final TokenRepository tokenRepository;

    @Override
    protected void doFilterInternal(@Nonnull HttpServletRequest request,
                                    @Nonnull HttpServletResponse response,
                                    @Nonnull FilterChain filterChain
    ) throws ServletException, IOException {

        final String userEmail;
        final String jwtToken = AuthUtil.getJwtTokenFromHeader(request);

        if (jwtToken == null) {
            filterChain.doFilter(request, response);
            return;
        }

        userEmail = securityService.getUserName(jwtToken);

        if (userEmail != null && SecurityContextHolder.getContext().getAuthentication() == null) {
            User userDetails = this.userRepository
                    .findByEmail(userEmail)
                    .orElseThrow(() -> new RuntimeException("Email: " + userEmail + " Not Found"));

            var isTokenValid = tokenRepository.findByToken(jwtToken)
                    .map(token -> !token.isExpired() && !token.isRevoked())
                    .orElse(false);

            if (!securityService.isTokenValid(jwtToken, userDetails) && !isTokenValid) {
                throw new RuntimeException("Invalid Token");
            }

            UsernamePasswordAuthenticationToken authenticationToken =
                    new UsernamePasswordAuthenticationToken(userDetails, null, userDetails.getAuthorities());

            authenticationToken
                    .setDetails(new WebAuthenticationDetailsSource()
                            .buildDetails(request));

            SecurityContextHolder
                    .getContext()
                    .setAuthentication(authenticationToken);
        }

        filterChain.doFilter(request, response);
    }
}
