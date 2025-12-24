package com.security.repositories.jwtTokenRepository;

import com.security.model.MessageAcknowledgement;
import org.springframework.data.jpa.repository.JpaRepository;

public interface MessageAcknowledgementRepository extends JpaRepository<MessageAcknowledgement, Integer> {
}
