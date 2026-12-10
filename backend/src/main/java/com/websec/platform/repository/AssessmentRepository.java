package com.websec.platform.repository;

import com.websec.platform.entity.Assessment;
import com.websec.platform.entity.AssessmentStatus;
import com.websec.platform.entity.AssessmentTool;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

/**
 * Spring Data JPA repository for managing {@link Assessment} entities in MySQL.
 */
@Repository
public interface AssessmentRepository extends JpaRepository<Assessment, Long> {

    @EntityGraph(attributePaths = "target")
    @Query("""
            SELECT a FROM Assessment a
            WHERE (:targetId IS NULL OR a.target.id = :targetId)
              AND (:tool IS NULL OR a.assessmentTool = :tool)
              AND (:status IS NULL OR a.status = :status)
            ORDER BY a.createdAt DESC, a.id DESC
            """)
    List<Assessment> findFiltered(
            @Param("targetId") Long targetId,
            @Param("tool") AssessmentTool tool,
            @Param("status") AssessmentStatus status
    );

    @EntityGraph(attributePaths = "target")
    Optional<Assessment> findWithTargetById(Long id);

    boolean existsByTargetId(Long targetId);
}
