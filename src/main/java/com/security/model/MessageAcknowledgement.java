package com.security.model;

import jakarta.persistence.*;
import lombok.*;

import java.time.LocalDateTime;

@Entity
@Getter
@Setter
@AllArgsConstructor
@NoArgsConstructor
@Builder
public class MessageAcknowledgement {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column
    private String sendTo;
    @Column
    private String message;
    @Column
    private String subject;
    @Column
    private String senderName;
    @Column
    private String senderPosition;
    @Column
    private String companyName;

    @Lob
    private byte[] fileContent;
    @Column
    private String originalFileName;
    @Column
    private String contentType;
    @Column(name = "sent_date", nullable = false, updatable = false)
    private LocalDateTime sentDate;
    @PrePersist
    protected void onCreate() {
        this.sentDate = LocalDateTime.now();
    }
}
