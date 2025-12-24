package com.security.security;

import com.security.model.enums.Role;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.servlet.HandlerExceptionResolver;

@Configuration
@EnableWebSecurity
@RequiredArgsConstructor
@Slf4j
public class SecurityConfig {
    private final JwtAuthFilter jwtAuthFilter;
    private final OAuthSuccessHandler oAuthSuccessHandler;
    private final AuthenticationProvider authenticationProvider;
    private final HandlerExceptionResolver handlerExceptionResolver;

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity httpSecurity) throws Exception {

        return
                httpSecurity
                        .csrf(AbstractHttpConfigurer::disable)
                        .authorizeHttpRequests(requests -> requests
                                .requestMatchers("/auth/**", "/genAi/**").permitAll()
                                .requestMatchers("/*")
                                .hasAnyAuthority(Role.ADMIN.name(), Role.MANAGER.name())
                                .anyRequest()
                                .authenticated()
                        )
                        .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                        .authenticationProvider(authenticationProvider)
                        .addFilterBefore(jwtAuthFilter, UsernamePasswordAuthenticationFilter.class)
                        .oauth2Login(oAuth2 -> oAuth2
                                .failureHandler(
                                        (request, response, exception) -> log.error("OAuth2 Error {}", exception.getMessage())
                                )
                                .successHandler(oAuthSuccessHandler)
                        )
                        .exceptionHandling(exceptionHandler -> exceptionHandler.accessDeniedHandler(
                                        (request, response, accessDeniedException) ->
                                                handlerExceptionResolver
                                                        .resolveException(request, response, new Object(), accessDeniedException)
                                )
                        )
                        .build();
    }
}
