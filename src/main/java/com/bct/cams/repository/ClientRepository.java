package com.bct.cams.repository;
import com.bct.cams.model.ClientRequest;

import org.springframework.data.jpa.repository.JpaRepository;


public interface ClientRepository extends JpaRepository<ClientRequest, Long> {
	ClientRequest findByClientName(String clientName);
}