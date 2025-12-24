package com.security.controller.authController;

import com.security.authenticationRequests.AuthResponse;
import com.security.security.UserSecurityService;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/user")
@RequiredArgsConstructor
@Slf4j
public class UserController {
    private final UserSecurityService userSecurityService;

    @PostMapping("/login")
    public ResponseEntity<AuthResponse> login(@RequestBody Map<String, Object> requestBody, HttpServletRequest request) {
        return ResponseEntity.ok(userSecurityService.login(requestBody, request));
    }

    @PostMapping("/logout")
    public ResponseEntity<String> logout(@RequestBody Map<String, Object> requestBody, HttpServletRequest request) {
        userSecurityService.logout(requestBody, request);
        return ResponseEntity.ok("Logged out successfully");
    }

    @PostMapping("/forgot-password")
    public ResponseEntity<String> forgotPassword(@RequestBody Map<String, Object> requestBody, HttpServletRequest request) {
        userSecurityService.forgotPassword(requestBody, request);
        return ResponseEntity.ok("Email Sent Successfully!!!");
    }

    @PostMapping("/reset-password")
    public ResponseEntity<String> resetPassword(@RequestBody Map<String, Object> requestBody, HttpServletRequest request) {
        userSecurityService.resetPassword(requestBody, request);
        return ResponseEntity.ok("Password Reset Successfully");
    }

    @PostMapping("/verify-otp")
    public ResponseEntity<String> verifyOtp(@RequestBody Map<String, Object> requestBody, HttpServletRequest request) {
        userSecurityService.verifyOtp(requestBody, request);
        return ResponseEntity.ok("OTP verified Successfully");
    }
}
