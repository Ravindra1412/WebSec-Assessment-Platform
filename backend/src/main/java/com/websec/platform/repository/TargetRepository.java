package com.websec.platform.repository;

import com.websec.platform.entity.Target;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

/**
 * Spring Data JPA repository for managing {@link Target} entities in MySQL.
 */
@Repository
public interface TargetRepository extends JpaRepository<Target, Long> {

    List<Target> findAllByOrderByCreatedAtDesc();

    boolean existsByTargetUrlIgnoreCase(String targetUrl);

    boolean existsByTargetUrlIgnoreCaseAndIdNot(String targetUrl, Long id);
}
