package com.websec.platform.repository;

import com.websec.platform.entity.Finding;
import com.websec.platform.entity.FindingSeverity;
import com.websec.platform.entity.FindingSourceType;
import com.websec.platform.entity.FindingStatus;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

/**
 * Spring Data JPA repository for managing {@link Finding} entities in MySQL.
 */
@Repository
public interface FindingRepository extends JpaRepository<Finding, Long> {

    @EntityGraph(attributePaths = {"assessment", "report"})
    @Query("""
            SELECT f FROM Finding f
            WHERE (:assessmentId IS NULL OR f.assessment.id = :assessmentId)
              AND (:reportId IS NULL OR f.report.id = :reportId)
              AND (:severity IS NULL OR f.severity = :severity)
              AND (:status IS NULL OR f.status = :status)
              AND (:sourceType IS NULL OR f.sourceType = :sourceType)
              AND (:category IS NULL OR LOWER(COALESCE(f.category, '')) = LOWER(:category))
              AND (:search IS NULL
                   OR LOWER(f.title) LIKE LOWER(CONCAT('%', :search, '%'))
                   OR LOWER(COALESCE(f.affectedAsset, '')) LIKE LOWER(CONCAT('%', :search, '%'))
                   OR LOWER(COALESCE(f.cveId, '')) LIKE LOWER(CONCAT('%', :search, '%'))
                   OR LOWER(COALESCE(f.category, '')) LIKE LOWER(CONCAT('%', :search, '%'))
                   OR LOWER(f.description) LIKE LOWER(CONCAT('%', :search, '%')))
            ORDER BY f.createdAt DESC, f.id DESC
            """)
    List<Finding> findFiltered(
            @Param("assessmentId") Long assessmentId,
            @Param("reportId") Long reportId,
            @Param("severity") FindingSeverity severity,
            @Param("status") FindingStatus status,
            @Param("sourceType") FindingSourceType sourceType,
            @Param("category") String category,
            @Param("search") String search
    );

    @EntityGraph(attributePaths = {"assessment", "report"})
    Optional<Finding> findWithRelationsById(Long id);

    boolean existsByReportId(Long reportId);

    boolean existsByAssessmentId(Long assessmentId);

    boolean existsByAssessmentIdAndReportIdAndFingerprint(Long assessmentId, Long reportId, String fingerprint);

    boolean existsByAssessmentIdAndReportIsNullAndFingerprint(Long assessmentId, String fingerprint);
}
