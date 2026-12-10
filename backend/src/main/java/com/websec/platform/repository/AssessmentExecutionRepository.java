package com.websec.platform.repository;

import com.websec.platform.entity.AssessmentExecution;
import com.websec.platform.entity.AssessmentStatus;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

/**
 * Spring Data JPA repository for managing {@link AssessmentExecution} history records.
 */
@Repository
public interface AssessmentExecutionRepository extends JpaRepository<AssessmentExecution, Long> {

    @EntityGraph(attributePaths = {"assessment", "generatedReport"})
    List<AssessmentExecution> findByAssessmentIdOrderByCreatedAtDescIdDesc(Long assessmentId);

    @EntityGraph(attributePaths = {"assessment", "generatedReport"})
    Optional<AssessmentExecution> findWithRelationsById(Long id);

    boolean existsByAssessmentIdAndStatusIn(Long assessmentId, Collection<AssessmentStatus> statuses);

    boolean existsByAssessmentId(Long assessmentId);

    boolean existsByGeneratedReportId(Long reportId);
}
