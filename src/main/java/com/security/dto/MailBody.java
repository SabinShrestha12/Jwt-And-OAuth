package com.security.dto;

import lombok.*;

@Setter
@Getter
@AllArgsConstructor
@NoArgsConstructor
@Builder
public class MailBody {
    private String to;
    private String subject;
    private String body;
}
