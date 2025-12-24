package com.security.repositories.jwtTokenRepository;

import com.security.model.ForgotPassword;
import com.security.model.User;
import org.springframework.data.repository.CrudRepository;

import java.util.Optional;

public interface ForgotPasswordRepository extends CrudRepository<ForgotPassword, Long> {
    ForgotPassword findForgotPasswordByUser(User user);

    Optional<ForgotPassword> findForgotPasswordByEmailAndOtp(String email, long otp);
}
