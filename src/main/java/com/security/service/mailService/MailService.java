package com.security.service.mailService;

import com.security.dto.MailBody;
import org.springframework.mail.MailException;

public interface MailService {
    void sendMail(MailBody mailBody) throws MailException;
}
