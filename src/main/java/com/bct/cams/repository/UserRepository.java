package com.bct.cams.repository;
import org.springframework.data.jpa.repository.JpaRepository;

import com.bct.cams.model.User;


public interface UserRepository extends JpaRepository<User, Long> {
	User findByClientName(String clientName);
}