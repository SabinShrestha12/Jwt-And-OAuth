package com.security.security;

import com.security.model.User;
import com.security.repositories.jwtTokenRepository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Bean;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class CustomUserDetailsService implements UserDetailsService {
    private final UserRepository userRepository;

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        return
                this.userRepository
                        .findByUserName(username)
                        .orElseThrow(() -> new RuntimeException("Username: " + username + "Not Found"));
    }

    @Bean
    public UserDetailsService userDetailsService() {
        return username -> userRepository
                .findByEmail(username)
                .orElseThrow(() -> new RuntimeException("Username: " + username + "Not Found"));

    }

    public User loadUserByEmail(String email) throws UsernameNotFoundException {
        return
                this.userRepository
                        .findByEmail(email)
                        .orElseThrow(() -> new RuntimeException("Email: " + email + "Not Found"));
    }

    public void saveUser(User userDetails) {
        userRepository.save(userDetails);
    }
}
