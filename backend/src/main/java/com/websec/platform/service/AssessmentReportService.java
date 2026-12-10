package com.websec.platform.service;

import com.websec.platform.dto.AssessmentSummaryResponse;
import com.websec.platform.dto.AssessmentSummaryResponse.AssessmentInfo;
import com.websec.platform.dto.AssessmentSummaryResponse.FindingStatistics;
import com.websec.platform.dto.AssessmentSummaryResponse.FindingSummaryItem;
import com.websec.platform.dto.AssessmentSummaryResponse.TargetSummary;
import com.websec.platform.dto.AssessmentSummaryResponse.UploadedReportSummary;
import com.websec.platform.entity.Assessment;
import com.websec.platform.entity.Finding;
import com.websec.platform.entity.FindingStatus;
import com.websec.platform.entity.Report;
import com.websec.platform.entity.ReportParsingStatus;
import com.websec.platform.entity.Target;
import com.websec.platform.exception.AssessmentNotFoundException;
import com.websec.platform.repository.AssessmentRepository;
import com.websec.platform.repository.FindingRepository;
import com.websec.platform.repository.ReportRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.List;

/**
 * Read-only service assembling consolidated assessment summaries from existing MySQL records.
 * Never alters target, assessment, report, or finding records during report generation.
 */
@Service
public class AssessmentReportService {

    public static final String REPORT_DISCLAIMER =
            "Findings originate from manually uploaded scanner reports, automatically generated reports produced by controlled direct tool execution, and analyst-entered manual observations. "
                    + "Results require manual analyst verification and do not guarantee complete vulnerability coverage. "
                    + "Target authorization confirmation records the user's declaration only and is not independently verified.";

    private final AssessmentRepository assessmentRepository;
    private final ReportRepository reportRepository;
    private final FindingRepository findingRepository;

    public AssessmentReportService(
            AssessmentRepository assessmentRepository,
            ReportRepository reportRepository,
            FindingRepository findingRepository
    ) {
        this.assessmentRepository = assessmentRepository;
        this.reportRepository = reportRepository;
        this.findingRepository = findingRepository;
    }

    @Transactional(readOnly = true)
    public AssessmentSummaryResponse buildSummary(Long assessmentId) {
        Assessment assessment = assessmentRepository.findWithTargetById(assessmentId)
                .orElseThrow(() -> new AssessmentNotFoundException(assessmentId));

        Target target = assessment.getTarget();
        List<Report> reports = reportRepository.findByAssessmentIdOrderByUploadedAtDescIdDesc(assessmentId);
        List<Finding> findings = findingRepository.findFiltered(
                assessmentId, null, null, null, null, null, null);

        TargetSummary targetSummary = new TargetSummary(
                target.getId(),
                target.getTargetName(),
                target.getTargetUrl(),
                target.getEnvironmentType(),
                target.getAuthorizationConfirmed(),
                "User-declared authorization status only; not independently verified."
        );

        AssessmentInfo assessmentInfo = new AssessmentInfo(
                assessment.getId(),
                assessment.getAssessmentName(),
                assessment.getAssessmentTool(),
                assessment.getAssessmentMode(),
                assessment.getStatus(),
                assessment.getDescription(),
                assessment.getCreatedAt(),
                assessment.getUpdatedAt(),
                assessment.getStartedAt(),
                assessment.getCompletedAt()
        );

        List<UploadedReportSummary> uploadedReports = reports.stream()
                .map(r -> new UploadedReportSummary(
                        r.getId(),
                        r.getOriginalFilename(),
                        r.getFileExtension(),
                        r.getContentType(),
                        r.getFileSize(),
                        r.getUploadedAt(),
                        r.getParsingStatus() != null ? r.getParsingStatus() : ReportParsingStatus.NOT_APPLICABLE,
                        r.getParsingMessage(),
                        r.getExtractedFindingCount() != null ? r.getExtractedFindingCount() : 0
                ))
                .toList();

        FindingStatistics statistics = computeStatistics(findings);

        List<FindingSummaryItem> findingItems = findings.stream()
                .map(f -> new FindingSummaryItem(
                        f.getId(),
                        f.getTitle(),
                        f.getSeverity(),
                        f.getStatus(),
                        f.getCategory(),
                        f.getAffectedAsset(),
                        f.getDescription(),
                        f.getEvidence(),
                        f.getRecommendation(),
                        f.getCveId(),
                        f.getSourceType(),
                        f.getReport() != null ? f.getReport().getId() : null,
                        f.getReport() != null ? f.getReport().getOriginalFilename() : null,
                        f.getCreatedAt()
                ))
                .toList();

        return new AssessmentSummaryResponse(
                LocalDateTime.now(),
                REPORT_DISCLAIMER,
                targetSummary,
                assessmentInfo,
                uploadedReports,
                statistics,
                findingItems
        );
    }

    private FindingStatistics computeStatistics(List<Finding> findings) {
        long critical = 0;
        long high = 0;
        long medium = 0;
        long low = 0;
        long informational = 0;

        long open = 0;
        long confirmed = 0;
        long falsePositive = 0;
        long fixed = 0;
        long acceptedRisk = 0;

        for (Finding finding : findings) {
            switch (finding.getSeverity()) {
                case CRITICAL -> critical++;
                case HIGH -> high++;
                case MEDIUM -> medium++;
                case LOW -> low++;
                case INFORMATIONAL -> informational++;
            }

            FindingStatus status = finding.getStatus();
            switch (status) {
                case OPEN -> open++;
                case CONFIRMED -> confirmed++;
                case FALSE_POSITIVE -> falsePositive++;
                case FIXED -> fixed++;
                case ACCEPTED_RISK -> acceptedRisk++;
            }
        }

        // Map domain triage statuses cleanly to summary buckets:
        // In-progress = Confirmed (verified and awaiting/undergoing remediation)
        // Resolved = Fixed + Accepted Risk
        long inProgress = confirmed;
        long resolved = fixed + acceptedRisk;

        return new FindingStatistics(
                findings.size(),
                critical,
                high,
                medium,
                low,
                informational,
                open,
                inProgress,
                resolved,
                falsePositive,
                confirmed,
                fixed,
                acceptedRisk
        );
    }
}
