package com.websec.platform.service;

import com.websec.platform.dto.NmapExecutionRequest;
import com.websec.platform.dto.NmapExecutionResponse;
import com.websec.platform.dto.NmapStatusResponse;
import com.websec.platform.dto.ReportResponse;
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
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Coordinates controlled, Local-Lab-only asynchronous Nmap executions and routes verified XML
 * outputs into the existing secure report-storage and findings-extraction pipeline.
 */
@Service
public class NmapExecutionService {

    public static final String FIXED_SCAN_PROFILE = "-sV -T3 --top-ports 100";

    private static final Logger log = LoggerFactory.getLogger(NmapExecutionService.class);
    private static final List<AssessmentStatus> ACTIVE_STATUSES =
            List.of(AssessmentStatus.PENDING, AssessmentStatus.RUNNING);

    private final AssessmentRepository assessmentRepository;
    private final AssessmentExecutionRepository executionRepository;
    private final ReportRepository reportRepository;
    private final ReportService reportService;
    private final NmapTargetValidator targetValidator;
    private final NmapProcessRunner processRunner;
    private final TransactionTemplate transactionTemplate;
    private final long timeoutSeconds;
    private final ExecutorService executorService;

    private final Map<Long, Object> assessmentLocks = new ConcurrentHashMap<>();
    private final Map<Long, ActiveExecutionHandle> activeHandles = new ConcurrentHashMap<>();

    public NmapExecutionService(
            AssessmentRepository assessmentRepository,
            AssessmentExecutionRepository executionRepository,
            ReportRepository reportRepository,
            ReportService reportService,
            NmapTargetValidator targetValidator,
            NmapProcessRunner processRunner,
            PlatformTransactionManager transactionManager,
            @Value("${app.tools.nmap.timeout-seconds:300}") long timeoutSeconds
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
            Thread thread = new Thread(r, "websec-nmap-worker");
            thread.setDaemon(true);
            return thread;
        });
    }

    @PreDestroy
    public void shutdownExecutor() {
        activeHandles.values().forEach(ActiveExecutionHandle::requestCancel);
        executorService.shutdownNow();
    }

    public NmapStatusResponse getNmapStatus() {
        return processRunner.checkAvailability();
    }

    public NmapExecutionResponse startNmapExecution(Long assessmentId, NmapExecutionRequest request) {
        if (request == null || !Boolean.TRUE.equals(request.authorizationConfirmed())) {
            throw new InvalidExecutionException("Explicit authorization confirmation is required before running Nmap.");
        }

        Object lock = assessmentLocks.computeIfAbsent(assessmentId, id -> new Object());
        final AssessmentExecution createdExecution;

        synchronized (lock) {
            createdExecution = transactionTemplate.execute(status -> {
                Assessment assessment = assessmentRepository.findWithTargetById(assessmentId)
                        .orElseThrow(() -> new AssessmentNotFoundException(assessmentId));

                NmapTargetValidator.ValidatedNmapTarget validated =
                        targetValidator.validateForExecution(assessment, request.authorizationConfirmed());

                if (executionRepository.existsByAssessmentIdAndStatusIn(assessmentId, ACTIVE_STATUSES)
                        || assessment.getStatus() == AssessmentStatus.RUNNING) {
                    throw new ConcurrentExecutionException(assessmentId);
                }

                NmapStatusResponse availability = processRunner.checkAvailability();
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
                execution.setTool(AssessmentTool.NMAP);
                execution.setStatus(AssessmentStatus.PENDING);
                execution.setTargetHost(validated.host());
                execution.setScanProfile(FIXED_SCAN_PROFILE);
                execution.setStartedAt(now);
                execution.setSummaryMessage("Nmap execution queued with fixed Local Lab profile (" + FIXED_SCAN_PROFILE + ").");
                return executionRepository.save(execution);
            });
        }

        if (createdExecution == null) {
            throw new IllegalStateException("Failed to create Nmap execution record.");
        }

        ActiveExecutionHandle handle = new ActiveExecutionHandle();
        activeHandles.put(createdExecution.getId(), handle);
        executorService.submit(() -> executeAsync(createdExecution.getId(), handle));

        return NmapExecutionResponse.fromEntity(createdExecution);
    }

    @Transactional(readOnly = true)
    public List<NmapExecutionResponse> getExecutionsForAssessment(Long assessmentId) {
        if (!assessmentRepository.existsById(assessmentId)) {
            throw new AssessmentNotFoundException(assessmentId);
        }
        return executionRepository.findByAssessmentIdOrderByCreatedAtDescIdDesc(assessmentId).stream()
                .map(NmapExecutionResponse::fromEntity)
                .toList();
    }

    @Transactional(readOnly = true)
    public NmapExecutionResponse getExecutionById(Long executionId) {
        AssessmentExecution execution = executionRepository.findWithRelationsById(executionId)
                .orElseThrow(() -> new ExecutionNotFoundException(executionId));
        return NmapExecutionResponse.fromEntity(execution);
    }

    public NmapExecutionResponse cancelExecution(Long executionId) {
        ActiveExecutionHandle handle = activeHandles.get(executionId);

        AssessmentExecution cancelled = transactionTemplate.execute(status -> {
            AssessmentExecution execution = executionRepository.findWithRelationsById(executionId)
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
            execution.setSummaryMessage("Nmap execution cancelled by user.");

            Assessment assessment = execution.getAssessment();
            assessment.setStatus(AssessmentStatus.CANCELLED);
            assessment.setCompletedAt(now);
            assessmentRepository.save(assessment);

            return executionRepository.save(execution);
        });

        return NmapExecutionResponse.fromEntity(cancelled);
    }

    private void executeAsync(Long executionId, ActiveExecutionHandle handle) {
        Path tempXmlFile = null;
        try {
            if (handle.isCancelled()) {
                finalizeCancelledIfStillActive(executionId);
                return;
            }

            ExecutionLaunchContext launchContext = markRunningAndRevalidateTarget(executionId, handle);
            if (launchContext == null) {
                return;
            }

            tempXmlFile = Files.createTempFile("websec-nmap-" + executionId + "-", ".xml");

            List<String> fixedArguments = List.of(
                    "-sV",
                    "-T3",
                    "--top-ports",
                    "100",
                    "-oX",
                    tempXmlFile.toAbsolutePath().toString(),
                    launchContext.resolvedLocalIp()
            );

            if (handle.isCancelled()) {
                finalizeCancelledIfStillActive(executionId);
                return;
            }

            NmapProcessRunner.RunningProcess process = processRunner.startScan(fixedArguments, tempXmlFile);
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
                        "Nmap execution timed out after " + timeoutSeconds + " seconds and was terminated."
                );
                return;
            }

            int exitCode = process.exitValue();
            if (handle.isCancelled()) {
                finalizeCancelledIfStillActive(executionId);
                return;
            }

            if (exitCode != 0) {
                String sanitizedOutput = sanitizeProcessOutput(process.getSanitizedOutputSummary(), tempXmlFile);
                String summary = sanitizedOutput.isBlank()
                        ? "Nmap exited with non-zero status code " + exitCode + "."
                        : "Nmap exited with code " + exitCode + ": " + sanitizedOutput;
                finalizeFailure(executionId, exitCode, summary);
                return;
            }

            if (!Files.exists(tempXmlFile) || Files.size(tempXmlFile) <= 0) {
                finalizeFailure(
                        executionId,
                        exitCode,
                        "Nmap finished with exit code 0, but no non-empty XML report file was produced."
                );
                return;
            }

            String displayFilename = "nmap-execution-" + executionId + ".xml";
            ReportResponse reportResponse;
            try {
                reportResponse = reportService.storeAndParseGeneratedReport(
                        launchContext.assessmentId(),
                        tempXmlFile,
                        displayFilename
                );
            } catch (RuntimeException ex) {
                String safeReason = sanitizeProcessOutput(ex.getMessage(), tempXmlFile);
                finalizeFailure(
                        executionId,
                        exitCode,
                        "Nmap completed, but XML report validation or storage failed: " + safeReason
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
                finalizeFailure(executionId, null, "Nmap execution thread was interrupted.");
            }
        } catch (IOException ex) {
            log.warn("Nmap I/O failure for execution {}: {}", executionId, ex.getMessage());
            if (handle.isCancelled()) {
                finalizeCancelledIfStillActive(executionId);
            } else {
                finalizeFailure(executionId, null, "Failed to launch Nmap or prepare temporary XML output.");
            }
        } catch (RuntimeException ex) {
            log.error("Unexpected failure in Nmap execution {}", executionId, ex);
            if (handle.isCancelled()) {
                finalizeCancelledIfStillActive(executionId);
            } else {
                finalizeFailure(executionId, null, "Nmap execution failed due to an unexpected internal error.");
            }
        } finally {
            activeHandles.remove(executionId);
            deleteQuietly(tempXmlFile);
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
            NmapTargetValidator.ValidatedNmapTarget revalidated;
            try {
                revalidated = targetValidator.revalidateBeforeLaunch(assessment);
                NmapStatusResponse availability = processRunner.checkAvailability();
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
            execution.setTargetHost(revalidated.host());
            execution.setSummaryMessage("Running controlled Nmap scan (" + FIXED_SCAN_PROFILE + ") against validated Local Lab host.");
            executionRepository.save(execution);

            return new ExecutionLaunchContext(assessment.getId(), revalidated.resolvedIp());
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
                    "Nmap scan completed (" + reportResponse.parsingStatus().getDisplayName()
                            + "): " + findingCount + " finding(s) extracted into Report #" + reportResponse.id() + "."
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
                    "Nmap XML was stored (Report #" + reportResponse.id() + "), but parsing failed: "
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
        execution.setSummaryMessage("Nmap execution cancelled by user.");

        Assessment assessment = execution.getAssessment();
        assessment.setStatus(AssessmentStatus.CANCELLED);
        assessment.setCompletedAt(now);
        assessmentRepository.save(assessment);
        executionRepository.save(execution);
    }

    private static String sanitizeProcessOutput(String raw, Path tempXmlFile) {
        if (raw == null || raw.isBlank()) {
            return "";
        }
        String sanitized = raw;
        if (tempXmlFile != null) {
            sanitized = sanitized.replace(tempXmlFile.toAbsolutePath().toString(), "<scan-output.xml>");
            if (tempXmlFile.getFileName() != null) {
                sanitized = sanitized.replace(tempXmlFile.getFileName().toString(), "<scan-output.xml>");
            }
        }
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

    private static void deleteQuietly(Path path) {
        if (path == null) {
            return;
        }
        try {
            Files.deleteIfExists(path);
        } catch (IOException ignored) {
            // Best-effort temporary file cleanup.
        }
    }

    private record ExecutionLaunchContext(Long assessmentId, String resolvedLocalIp) {
    }

    private static final class ActiveExecutionHandle {
        private final AtomicBoolean cancelled = new AtomicBoolean(false);
        private final AtomicReference<NmapProcessRunner.RunningProcess> processRef = new AtomicReference<>();

        private void attachProcess(NmapProcessRunner.RunningProcess process) {
            processRef.set(process);
            if (cancelled.get() && process != null) {
                process.destroyForcibly();
            }
        }

        private void requestCancel() {
            cancelled.set(true);
            NmapProcessRunner.RunningProcess process = processRef.get();
            if (process != null) {
                process.destroyForcibly();
            }
        }

        private boolean isCancelled() {
            return cancelled.get();
        }
    }
}
