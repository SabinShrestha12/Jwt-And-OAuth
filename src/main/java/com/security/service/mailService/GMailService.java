package com.security.service.mailService;

import com.security.dto.MailBody;
import com.security.model.MessageAcknowledgement;
import com.security.repositories.jwtTokenRepository.MessageAcknowledgementRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;

@Service
public class GMailService implements MailService {

    private final MessageAcknowledgementRepository messageAcknowledgementRepository;
    private final JavaMailSender mailSender;
    @Value("${spring.user_email}")
    private String userEmail;

    public GMailService(MessageAcknowledgementRepository messageAcknowledgementRepository, JavaMailSender mailSender) {
        this.messageAcknowledgementRepository = messageAcknowledgementRepository;
        this.mailSender = mailSender;
    }

    public void sendMessageAcknowledgement(MessageAcknowledgement message) {
        MailBody mailBody = getMailBody(message.getSendTo(), message.getMessage(), message.getSubject());
        sendMail(mailBody);
        this.messageAcknowledgementRepository.save(message);
    }

    @Override
    public void sendMail(MailBody mailBody) {
        SimpleMailMessage mailMessage = new SimpleMailMessage();

        mailMessage.setTo(mailBody.getTo());
        mailMessage.setSubject(mailBody.getSubject());
        mailMessage.setText(mailBody.getBody());
        mailMessage.setFrom(userEmail);

        /**
         * to make this code run,
         * please follow the following link to set up google account for yourself
         * and update username and password likewise in app.yml file
         * <link>https://www.geeksforgeeks.org/spring-boot-sending-email-via-smtp/<link/>
         */

        mailSender.send(mailMessage);
    }

    public MailBody getMailBody(String email, String body, String subject) {
        return MailBody
                .builder()
                .to(email)
                .body(body)
                .subject(subject)
                .build();
    }
}
