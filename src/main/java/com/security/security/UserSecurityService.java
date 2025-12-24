package com.security.security;

import com.security.authenticationRequests.AuthResponse;
import com.security.dto.MailBody;
import com.security.model.ForgotPassword;
import com.security.model.Token;
import com.security.model.User;
import com.security.repositories.jwtTokenRepository.ForgotPasswordRepository;
import com.security.repositories.jwtTokenRepository.TokenRepository;
import com.security.service.mailService.GMailService;
import com.security.utils.OtpGeneratorUtils;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.mail.MailException;
import org.springframework.mail.MailSendException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.Date;
import java.util.Map;

@Service
@Slf4j
@RequiredArgsConstructor
public class UserSecurityService {
    private final ForgotPasswordRepository forgotPasswordRepository;
    private final CustomUserDetailsService customUserDetailsService;
    private final TokenRepository tokenRepository;
    private final SecurityService securityService;
    private final PasswordEncoder passwordEncoder;
    private final GMailService gMailService;
    private final AuthUtil authUtil;

    public AuthResponse login(Map<String, Object> requestBody, HttpServletRequest request) {
        String token = AuthUtil.getJwtTokenFromHeader(request);
        String userEmail = securityService.getUserName(token);

        authUtil.validateUser(requestBody, userEmail);
        Token userToken = authUtil.getToken(token);

        if (userToken.isRevoked() && userToken.isExpired() && !authUtil.isUserInvalid(requestBody, userEmail)) {
            token = saveUserToken(userToken);
        }

        String requestPassword = requestBody.getOrDefault("password", "").toString();
        if (!passwordEncoder.matches(requestPassword, userToken.getUser().getPassword())) {
            throw new RuntimeException("Invalid Password");
        }

        log.info("User Logged In Successfully");
        return getLoginAuthResponse(userToken, token);
    }

    public void logout(Map<String, Object> requestBody, HttpServletRequest request) {
        String token = AuthUtil.getJwtTokenFromHeader(request);
        String userEmail = securityService.getUserName(token);
        authUtil.validateUser(requestBody, userEmail);

        Token userToken = authUtil.getToken(token);
        userToken.setRevoked(true);
        userToken.setExpired(true);

        tokenRepository.save(userToken);
    }

    public void forgotPassword(Map<String, Object> requestBody, HttpServletRequest request) {
        String token = AuthUtil.getJwtTokenFromHeader(request);
        String userEmail = securityService.getUserName(token);
        authUtil.validateUser(requestBody, userEmail);

        User user = customUserDetailsService.loadUserByEmail(userEmail);
        long otp = OtpGeneratorUtils.generateOtp();

        sendPasswordResetEmail(requestBody, otp);
        saveForgotPassword(user, userEmail, otp);
    }

    public void resetPassword(Map<String, Object> requestBody, HttpServletRequest request) {
        String token = AuthUtil.getJwtTokenFromHeader(request);
        String userEmail = securityService.getUserName(token);

        authUtil.validateUser(requestBody, userEmail);
        resetPassword(passwordEncoder.encode(requestBody.get("newPassword").toString()), userEmail);
    }

    public void verifyOtp(Map<String, Object> requestBody, HttpServletRequest request) {
        String token = AuthUtil.getJwtTokenFromHeader(request);
        String userEmail = securityService.getUserName(token);
        authUtil.validateUser(requestBody, userEmail);

        String requestEmail = requestBody.get("email").toString();
        long otp = Long.parseLong(requestBody.get("otp").toString());


        ForgotPassword forgotPassword = forgotPasswordRepository
                .findForgotPasswordByEmailAndOtp(requestEmail, otp)
                .orElseThrow(()-> new RuntimeException("No Such User Exists"));

        if (forgotPassword.getExpirationTime().before(Date.from(Instant.now()))) {
            forgotPasswordRepository.deleteById(forgotPassword.getId());
            throw new RuntimeException("Otp has expired");
        }
    }

    public void sendPasswordResetEmail(Map<String, Object> requestBody, long otp) {
        String resetEmailAddress = requestBody.get("emailAddress").toString();
        String body = "Your otp <b>" + otp + "</b>";
        String subject = "Please Reset Your Password";
        MailBody mailBody = gMailService.getMailBody(resetEmailAddress, body, subject);
        try {
            this.gMailService.sendMail(mailBody);
        } catch (MailException e) {
            log.error("Unable to send email: Error {} ", e.getMessage());
            throw new MailSendException("Unable to send email");
        }
    }

    public void resetPassword(String newPassword, String userEmail) {
        User user = customUserDetailsService.loadUserByEmail(userEmail);
        user.setPassword(newPassword);
        user.getForgotPassword()
                .setPasswordResetCount(user.getForgotPassword().getPasswordResetCount() + 1);
        this.customUserDetailsService.saveUser(user);
    }

    public void saveForgotPassword(User user, String email, long otp) {
        ForgotPassword savedForgotPassword = forgotPasswordRepository.findForgotPasswordByUser(user);

        if (savedForgotPassword != null) {
            savedForgotPassword.setOtp(otp);

            savedForgotPassword
                    .setExpirationTime(new Date(System.currentTimeMillis() + 70 * 1000));

            this.forgotPasswordRepository.save(savedForgotPassword);
        } else {
            ForgotPassword forgotPassword = ForgotPassword
                    .builder()
                    .user(user)
                    .email(email)
                    .otp(otp)
                    .expirationTime(new Date(System.currentTimeMillis() + 70 * 1000))
                    .build();

            this.forgotPasswordRepository.save(forgotPassword);
        }
    }

    public String saveUserToken(Token userToken) {
        String newToken = securityService.generateToken(userToken.getUser());
        Token tokenFromDb = this.tokenRepository.findTokenByUserId(userToken.getUser().getId());

        tokenFromDb.setToken(newToken);
        tokenFromDb.setExpired(false);
        tokenFromDb.setRevoked(false);

        this.tokenRepository.save(tokenFromDb);
        return newToken;
    }

    public AuthResponse getLoginAuthResponse(Token userToken, String token) {
        return AuthResponse
                .builder()
                .userId(userToken.getId())
                .accessToken(token)
                .refreshToken(securityService.generateRefreshToken(userToken.getUser()))
                .build();

    }
}
