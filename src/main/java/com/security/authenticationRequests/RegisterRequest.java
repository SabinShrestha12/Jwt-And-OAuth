package com.security.authenticationRequests;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;

@Data
@Builder
@AllArgsConstructor
public class RegisterRequest {
    private String email;
    private String password;
    private String userName;
    private String firstName;
    private String middleName;
    private String surname;
}
