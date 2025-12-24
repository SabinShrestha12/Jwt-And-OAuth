package com.security.globalExceptionHandler;

import lombok.Getter;
import lombok.Setter;
import org.springframework.http.HttpStatus;

import java.time.LocalDateTime;

@Setter
@Getter
public class ErrorResponse {
    private LocalDateTime timeStamp;
    private String error;
    private HttpStatus statusCode;

    public ErrorResponse() {
        this.timeStamp = LocalDateTime.now();
    }

    public ErrorResponse(String message, HttpStatus statusCode) {
        this();
        this.error = message;
        this.statusCode = statusCode;
    }

}
