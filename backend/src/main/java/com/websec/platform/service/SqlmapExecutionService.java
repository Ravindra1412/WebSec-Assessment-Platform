package com.websec.platform.service;

import com.websec.platform.dto.ReportResponse;
import com.websec.platform.dto.SqlmapExecutionRequest;
import com.websec.platform.dto.SqlmapExecutionResponse;
import com.websec.platform.dto.SqlmapStatusResponse;
import com.websec.platform.entity.Assessment;
import com.websec.platform.entity.AssessmentExecution;
import com.websec.platform.entity.AssessmentStatus;
import com.websec.platform.entity.AssessmentTool;
import com.websec.platform.entity.Report;
import com.websec.platform.entity.ReportParsingStatus;
import com.websec.platform.exception.AssessmentNotFoundException;
import com.websec.platform.exception.ConcurrentExecutionException;
import com.websec.platform.exception.ExecutionNotFoundException;
import com.websec.platform.exception.InvalidExecutionException;
import com.websec.platform.exception.InvalidExecutionStateException;
import com.websec.platform.exception.ToolUnavailableException;
import com.websec.platform.repository.AssessmentExecutionRepository;
import com.websec.platform.repository.AssessmentRepository;
import com.websec.platform.repository.ReportRepository;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Coordinates controlled, Local-Lab-only asynchronous SQLmap scans via Ubuntu-D WSL
 * using a conservative fixed scan profile (--batch --risk=1 --level=1 --ignore-redirects)
 * and routes generated JSON outputs through {@link ReportService} and {@code SqlmapReportParser}.
 */
@Service
public class SqlmapExecutionService {

    public static final String FIXED_SCAN_PROFILE = "--batch --risk=1 --level=1 --ignore-redirects";

    private static final Logger log = LoggerFactory.getLogger(SqlmapExecutionService.class);
    private static final List<AssessmentStatus> ACTIVE_STATUSES =
            List.of(AssessmentStatus.PENDING, AssessmentStatus.RUNNING);

    private static final Pattern QUERY_PARAM_VALUE = Pattern.compile("([?&][A-Za-z0-9_.-]+=)[^\\s&]+");
    private static final Pattern SENSITIVE_HEADER_OR_TOKEN = Pattern.compile(
            "(?i)\\b(cookie|set-cookie|authorization|x-api-key|sessionid|jsessionid|phpsessid|token|password|passwd|secret)\\b\\s*[:=]\\s*[^\\s,;]+"
    );

    private final AssessmentRepository assessmentRepository;
    private final AssessmentExecutionRepository executionRepository;
    private final ReportRepository reportRepository;
    private final ReportService reportService;
    private final SqlmapTargetValidator targetValidator;
    private final SqlmapProcessRunner processRunner;
    private final TransactionTemplate transactionTemplate;
    private final long timeoutSeconds;
    private final ExecutorService executorService;

    private final Map<Long, Object> assessmentLocks = new ConcurrentHashMap<>();
    private final Map<Long, ActiveExecutionHandle> activeHandles = new ConcurrentHashMap<>();

    public SqlmapExecutionService(
            AssessmentRepository assessmentRepository,
            AssessmentExecutionRepository executionRepository,
            ReportRepository reportRepository,
            ReportService reportService,
            SqlmapTargetValidator targetValidator,
            SqlmapProcessRunner processRunner,
            PlatformTransactionManager transactionManager,
            @Value("${app.tools.sqlmap.timeout-seconds:300}") long timeoutSeconds
    ) {
        this.assessmentRepository = assessmentRepository;
        this.executionRepository = executionRepository;
        this.reportRepository = reportRepository;
        this.reportService = reportService;
        this.targetValidator = targetValidator;
        this.processRunner = processRunner;
        this.transactionTemplate = new TransactionTemplate(transactionManager);
        this.timeoutSeconds = Math.max(5L, timeoutSeconds);
        this.executorService = Executors.newFixedThreadPool(2, r -> {
            Thread thread = new Thread(r, "websec-sqlmap-worker");
            thread.setDaemon(true);
            return thread;
        });
    }

    @PreDestroy
    public void shutdownExecutor() {
        activeHandles.values().forEach(ActiveExecutionHandle::requestCancel);
        executorService.shutdownNow();
    }

    public SqlmapStatusResponse getSqlmapStatus() {
        return processRunner.checkAvailability();
    }

    public SqlmapExecutionResponse startSqlmapExecution(Long assessmentId, SqlmapExecutionRequest request) {
        if (request == null || !Boolean.TRUE.equals(request.authorizationConfirmed())) {
            throw new InvalidExecutionException("Explicit authorization confirmation is required before running SQLmap.");
        }

        Object lock = assessmentLocks.computeIfAbsent(assessmentId, id -> new Object());
        final AssessmentExecution createdExecution;

        synchronized (lock) {
            createdExecution = transactionTemplate.execute(status -> {
                Assessment assessment = assessmentRepository.findWithTargetById(assessmentId)
                        .orElseThrow(() -> new AssessmentNotFoundException(assessmentId));

                SqlmapTargetValidator.ValidatedSqlmapTarget validated =
                        targetValidator.validateForExecution(assessment, request.authorizationConfirmed());

                if (executionRepository.existsByAssessmentIdAndStatusIn(assessmentId, ACTIVE_STATUSES)
                        || assessment.getStatus() == AssessmentStatus.RUNNING) {
                    throw new ConcurrentExecutionException(assessmentId);
                }

                SqlmapStatusResponse availability = processRunner.checkAvailability();
                if (!availability.available()) {
                    throw new ToolUnavailableException(availability.message());
                }

                LocalDateTime now = LocalDateTime.now();
                assessment.setStatus(AssessmentStatus.RUNNING);
                assessment.setStartedAt(now);
                assessment.setCompletedAt(null);
                assessmentRepository.save(assessment);

                AssessmentExecution execution = new AssessmentExecution();
                execution.setAssessment(assessment);
                execution.setTool(AssessmentTool.SQLMAP);
                execution.setStatus(AssessmentStatus.PENDING);
                // Persist only the validated host name, avoiding query strings or credentials.
                execution.setTargetHost(safeTruncate(validated.host(), 255));
                execution.setScanProfile(FIXED_SCAN_PROFILE);
                execution.setStartedAt(now);
                execution.setSummaryMessage(
                        "SQLmap execution queued with conservative Local Lab profile (" + FIXED_SCAN_PROFILE + ")."
                );
                return executionRepository.save(execution);
            });
        }

        if (createdExecution == null) {
            throw new IllegalStateException("Failed to create SQLmap execution record.");
        }

        ActiveExecutionHandle handle = new ActiveExecutionHandle();
        activeHandles.put(createdExecution.getId(), handle);
        executorService.submit(() -> executeAsync(createdExecution.getId(), handle));

        return SqlmapExecutionResponse.fromEntity(createdExecution);
    }

    @Transactional(readOnly = true)
    public List<SqlmapExecutionResponse> getExecutionsForAssessment(Long assessmentId) {
        if (!assessmentRepository.existsById(assessmentId)) {
            throw new AssessmentNotFoundException(assessmentId);
        }
        return executionRepository.findByAssessmentIdOrderByCreatedAtDescIdDesc(assessmentId).stream()
                .filter(e -> e.getTool() == AssessmentTool.SQLMAP)
                .map(SqlmapExecutionResponse::fromEntity)
                .toList();
    }

    @Transactional(readOnly = true)
    public SqlmapExecutionResponse getExecutionById(Long executionId) {
        AssessmentExecution execution = executionRepository.findWithRelationsById(executionId)
                .filter(e -> e.getTool() == AssessmentTool.SQLMAP)
                .orElseThrow(() -> new ExecutionNotFoundException(executionId));
        return SqlmapExecutionResponse.fromEntity(execution);
    }

    public SqlmapExecutionResponse cancelExecution(Long executionId) {
        ActiveExecutionHandle handle = activeHandles.get(executionId);

        AssessmentExecution cancelled = transactionTemplate.execute(status -> {
            AssessmentExecution execution = executionRepository.findWithRelationsById(executionId)
                    .filter(e -> e.getTool() == AssessmentTool.SQLMAP)
                    .orElseThrow(() -> new ExecutionNotFoundException(executionId));

            if (!ACTIVE_STATUSES.contains(execution.getStatus())) {
                throw new InvalidExecutionStateException(
                        "Execution " + executionId + " cannot be cancelled because its status is "
                                + execution.getStatus().getDisplayName() + "."
                );
            }

            if (handle != null) {
                handle.requestCancel();
            }

            LocalDateTime now = LocalDateTime.now();
            execution.setStatus(AssessmentStatus.CANCELLED);
            execution.setCompletedAt(now);
            execution.setSummaryMessage("SQLmap execution cancelled by user.");

            Assessment assessment = execution.getAssessment();
            assessment.setStatus(AssessmentStatus.CANCELLED);
            assessment.setCompletedAt(now);
            assessmentRepository.save(assessment);

            return executionRepository.save(execution);
        });

        return SqlmapExecutionResponse.fromEntity(cancelled);
    }

    private void executeAsync(Long executionId, ActiveExecutionHandle handle) {
        Path tempWorkDir = null;
        Path reportJsonFile = null;
        Path wslOutputDir = null;
        String wslOutputDirStr = null;
        String wslReportJsonStr = null;

        try {
            if (handle.isCancelled()) {
                finalizeCancelledIfStillActive(executionId);
                return;
            }

            ExecutionLaunchContext launchContext = markRunningAndRevalidateTarget(executionId, handle);
            if (launchContext == null) {
                return;
            }

            tempWorkDir = Files.createTempDirectory("websec-sqlmap-" + executionId + "-");
            wslOutputDir = Files.createDirectory(tempWorkDir.resolve("output"));
            reportJsonFile = tempWorkDir.resolve("report.json");
            wslOutputDirStr = processRunner.toWslPath(wslOutputDir);
            wslReportJsonStr = processRunner.toWslPath(reportJsonFile);

            List<String> fixedArguments = List.of(
                    "-u", launchContext.sanitizedUrl(),
                    "--batch",
                    "--risk=1",
                    "--level=1",
                    "--ignore-redirects",
                    "--flush-session",
                    "--disable-coloring",
                    "--timeout=10",
                    "--retries=1",
                    "--output-dir", wslOutputDirStr,
                    "--report-json", wslReportJsonStr
            );

            if (handle.isCancelled()) {
                finalizeCancelledIfStillActive(executionId);
                return;
            }

            SqlmapProcessRunner.RunningProcess process = processRunner.startScan(fixedArguments, reportJsonFile);
            handle.attachProcess(process);

            boolean finished = process.waitFor(timeoutSeconds, TimeUnit.SECONDS);

            if (handle.isCancelled()) {
                process.destroyForcibly();
                finalizeCancelledIfStillActive(executionId);
                return;
            }

            if (!finished) {
                process.destroyForcibly();
                finalizeFailure(
                        executionId,
                        null,
                        "SQLmap execution timed out after " + timeoutSeconds + " seconds and was terminated."
                );
                return;
            }

            int exitCode = process.exitValue();
            if (handle.isCancelled()) {
                finalizeCancelledIfStillActive(executionId);
                return;
            }

            if (exitCode != 0) {
                String sanitized = sanitizeOutput(
                        process.getSanitizedOutputSummary(), tempWorkDir, wslOutputDirStr, wslReportJsonStr
                );
                String summary = sanitized.isBlank()
                        ? "SQLmap exited with non-zero status code " + exitCode + "."
                        : "SQLmap exited with code " + exitCode + ": " + sanitized;
                finalizeFailure(executionId, exitCode, summary);
                return;
            }

            if (!Files.exists(reportJsonFile) || Files.size(reportJsonFile) <= 0) {
                finalizeFailure(
                        executionId,
                        exitCode,
                        "SQLmap finished cleanly, but no non-empty JSON report file was produced."
                );
                return;
            }

            String displayFilename = "sqlmap-execution-" + executionId + ".json";
            ReportResponse reportResponse;
            try {
                reportResponse = reportService.storeAndParseGeneratedReport(
                        launchContext.assessmentId(),
                        reportJsonFile,
                        displayFilename
                );
            } catch (RuntimeException ex) {
                String safeReason = sanitizeOutput(
                        ex.getMessage(), tempWorkDir, wslOutputDirStr, wslReportJsonStr
                );
                finalizeFailure(
                        executionId,
                        exitCode,
                        "SQLmap completed, but JSON report validation or storage failed: " + safeReason
                );
                return;
            }

            if (handle.isCancelled()) {
                finalizeCancelledIfStillActive(executionId);
                return;
            }

            if (reportResponse.parsingStatus() == ReportParsingStatus.FAILED) {
                finalizeParsingFailure(executionId, exitCode, reportResponse);
                return;
            }

            finalizeSuccess(executionId, exitCode, reportResponse);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            if (handle.isCancelled()) {
                finalizeCancelledIfStillActive(executionId);
            } else {
                finalizeFailure(executionId, null, "SQLmap execution thread was interrupted.");
            }
        } catch (IOException ex) {
            log.warn("SQLmap I/O failure for execution {}: {}", executionId, ex.getMessage());
            if (handle.isCancelled()) {
                finalizeCancelledIfStillActive(executionId);
            } else {
                finalizeFailure(executionId, null, "Failed to launch SQLmap via WSL or prepare temporary report output.");
            }
        } catch (RuntimeException ex) {
            log.error("Unexpected failure in SQLmap execution {}", executionId, ex);
            if (handle.isCancelled()) {
                finalizeCancelledIfStillActive(executionId);
            } else {
                finalizeFailure(executionId, null, "SQLmap execution failed due to an unexpected internal error.");
            }
        } finally {
            activeHandles.remove(executionId);
            deleteDirectoryQuietly(tempWorkDir);
        }
    }

    private ExecutionLaunchContext markRunningAndRevalidateTarget(Long executionId, ActiveExecutionHandle handle) {
        return transactionTemplate.execute(status -> {
            AssessmentExecution execution = executionRepository.findWithRelationsById(executionId)
                    .orElse(null);
            if (execution == null) {
                return null;
            }
            if (handle.isCancelled() || execution.getStatus() == AssessmentStatus.CANCELLED) {
                markCancelledInternal(execution);
                return null;
            }

            Assessment assessment = execution.getAssessment();
            SqlmapTargetValidator.ValidatedSqlmapTarget revalidated;
            try {
                revalidated = targetValidator.revalidateBeforeLaunch(assessment);
                SqlmapStatusResponse availability = processRunner.checkAvailability();
                if (!availability.available()) {
                    throw new ToolUnavailableException(availability.message());
                }
            } catch (RuntimeException ex) {
                markFailedInternal(execution, null, ex.getMessage());
                return null;
            }

            LocalDateTime now = LocalDateTime.now();
            execution.setStatus(AssessmentStatus.RUNNING);
            execution.setStartedAt(now);
            execution.setTargetHost(safeTruncate(revalidated.host(), 255));
            execution.setSummaryMessage(
                    "Running controlled SQLmap scan (" + FIXED_SCAN_PROFILE + ") against validated Local Lab target."
            );
            executionRepository.save(execution);

            return new ExecutionLaunchContext(assessment.getId(), revalidated.sanitizedUrl());
        });
    }

    private void finalizeSuccess(Long executionId, int exitCode, ReportResponse reportResponse) {
        transactionTemplate.executeWithoutResult(status -> {
            AssessmentExecution execution = executionRepository.findWithRelationsById(executionId)
                    .orElse(null);
            if (execution == null || execution.getStatus() == AssessmentStatus.CANCELLED) {
                return;
            }

            LocalDateTime now = LocalDateTime.now();
            int findingCount = reportResponse.extractedFindingCount() != null
                    ? reportResponse.extractedFindingCount()
                    : 0;

            Report reportRef = reportRepository.getReferenceById(reportResponse.id());
            execution.setStatus(AssessmentStatus.COMPLETED);
            execution.setCompletedAt(now);
            execution.setExitCode(exitCode);
            execution.setGeneratedReport(reportRef);
            execution.setExtractedFindingCount(findingCount);
            execution.setSummaryMessage(
                    "SQLmap scan completed (" + reportResponse.parsingStatus().getDisplayName()
                            + "): " + findingCount + " potential finding(s) extracted into Report #"
                            + reportResponse.id() + "."
            );

            Assessment assessment = execution.getAssessment();
            assessment.setStatus(AssessmentStatus.COMPLETED);
            assessment.setCompletedAt(now);
            assessmentRepository.save(assessment);
            executionRepository.save(execution);
        });
    }

    private void finalizeParsingFailure(Long executionId, int exitCode, ReportResponse reportResponse) {
        transactionTemplate.executeWithoutResult(status -> {
            AssessmentExecution execution = executionRepository.findWithRelationsById(executionId)
                    .orElse(null);
            if (execution == null || execution.getStatus() == AssessmentStatus.CANCELLED) {
                return;
            }

            LocalDateTime now = LocalDateTime.now();
            Report reportRef = reportRepository.getReferenceById(reportResponse.id());
            execution.setStatus(AssessmentStatus.FAILED);
            execution.setCompletedAt(now);
            execution.setExitCode(exitCode);
            execution.setGeneratedReport(reportRef);
            execution.setExtractedFindingCount(0);
            execution.setSummaryMessage(
                    "SQLmap JSON was stored (Report #" + reportResponse.id() + "), but parsing failed: "
                            + safeTruncate(reportResponse.parsingMessage(), 350)
            );

            Assessment assessment = execution.getAssessment();
            assessment.setStatus(AssessmentStatus.FAILED);
            assessment.setCompletedAt(now);
            assessmentRepository.save(assessment);
            executionRepository.save(execution);
        });
    }

    private void finalizeFailure(Long executionId, Integer exitCode, String message) {
        transactionTemplate.executeWithoutResult(status -> {
            AssessmentExecution execution = executionRepository.findWithRelationsById(executionId)
                    .orElse(null);
            if (execution == null || execution.getStatus() == AssessmentStatus.CANCELLED) {
                return;
            }
            markFailedInternal(execution, exitCode, message);
        });
    }

    private void finalizeCancelledIfStillActive(Long executionId) {
        transactionTemplate.executeWithoutResult(status -> {
            AssessmentExecution execution = executionRepository.findWithRelationsById(executionId)
                    .orElse(null);
            if (execution == null) {
                return;
            }
            if (execution.getStatus() != AssessmentStatus.CANCELLED) {
                markCancelledInternal(execution);
            }
        });
    }

    private void markFailedInternal(AssessmentExecution execution, Integer exitCode, String message) {
        LocalDateTime now = LocalDateTime.now();
        execution.setStatus(AssessmentStatus.FAILED);
        execution.setCompletedAt(now);
        execution.setExitCode(exitCode);
        execution.setSummaryMessage(safeTruncate(message, 480));

        Assessment assessment = execution.getAssessment();
        assessment.setStatus(AssessmentStatus.FAILED);
        assessment.setCompletedAt(now);
        assessmentRepository.save(assessment);
        executionRepository.save(execution);
    }

    private void markCancelledInternal(AssessmentExecution execution) {
        LocalDateTime now = LocalDateTime.now();
        execution.setStatus(AssessmentStatus.CANCELLED);
        execution.setCompletedAt(now);
        execution.setSummaryMessage("SQLmap execution cancelled by user.");

        Assessment assessment = execution.getAssessment();
        assessment.setStatus(AssessmentStatus.CANCELLED);
        assessment.setCompletedAt(now);
        assessmentRepository.save(assessment);
        executionRepository.save(execution);
    }

    static String sanitizeOutput(String raw, Path tempWorkDir, String wslOutputDir, String wslReportJson) {
        if (raw == null || raw.isBlank()) {
            return "";
        }
        String sanitized = raw;
        if (tempWorkDir != null) {
            sanitized = sanitized.replace(tempWorkDir.toAbsolutePath().toString(), "<sqlmap-temp>");
            if (tempWorkDir.getFileName() != null) {
                sanitized = sanitized.replace(tempWorkDir.getFileName().toString(), "<sqlmap-temp>");
            }
        }
        if (wslOutputDir != null) {
            sanitized = sanitized.replace(wslOutputDir, "<sqlmap-output>");
        }
        if (wslReportJson != null) {
            sanitized = sanitized.replace(wslReportJson, "<sqlmap-report.json>");
        }
        sanitized = QUERY_PARAM_VALUE.matcher(sanitized).replaceAll("$1<redacted>");
        sanitized = SENSITIVE_HEADER_OR_TOKEN.matcher(sanitized).replaceAll("$1=<redacted>");
        return safeTruncate(sanitized.replaceAll("[\\r\\n]+", " ").trim(), 400);
    }

    private static String safeTruncate(String text, int maxLength) {
        if (text == null) {
            return "";
        }
        if (text.length() <= maxLength) {
            return text;
        }
        return text.substring(0, Math.max(0, maxLength - 3)) + "...";
    }

    private static void deleteDirectoryQuietly(Path directory) {
        if (directory == null || !Files.exists(directory)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(directory)) {
            walk.sorted(Comparator.reverseOrder()).forEach(path -> {
                try {
                    Files.deleteIfExists(path);
                } catch (IOException ignored) {
                    // Best-effort temporary file cleanup.
                }
            });
        } catch (IOException ignored) {
            // Best-effort temporary file cleanup.
        }
    }

    private record ExecutionLaunchContext(Long assessmentId, String sanitizedUrl) {
    }

    private static final class ActiveExecutionHandle {
        private final AtomicBoolean cancelled = new AtomicBoolean(false);
        private final AtomicReference<SqlmapProcessRunner.RunningProcess> processRef = new AtomicReference<>();

        private void attachProcess(SqlmapProcessRunner.RunningProcess process) {
            processRef.set(process);
            if (cancelled.get() && process != null) {
                process.destroyForcibly();
            }
        }

        private void requestCancel() {
            cancelled.set(true);
            SqlmapProcessRunner.RunningProcess process = processRef.get();
            if (process != null) {
                process.destroyForcibly();
            }
        }

        private boolean isCancelled() {
            return cancelled.get();
        }
    }
}
