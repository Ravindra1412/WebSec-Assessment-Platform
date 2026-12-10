package com.websec.platform.repository;

import com.websec.platform.entity.Report;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

/**
 * Spring Data JPA repository for managing {@link Report} metadata in MySQL.
 */
@Repository
public interface ReportRepository extends JpaRepository<Report, Long> {

    List<Report> findByAssessmentIdOrderByUploadedAtDescIdDesc(Long assessmentId);

    boolean existsByAssessmentId(Long assessmentId);
}
