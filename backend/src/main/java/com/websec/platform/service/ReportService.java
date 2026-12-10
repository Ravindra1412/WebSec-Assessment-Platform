package com.websec.platform.service;

import com.websec.platform.dto.ReportResponse;
import com.websec.platform.entity.Assessment;
import com.websec.platform.entity.Report;
import com.websec.platform.exception.AssessmentNotFoundException;
import com.websec.platform.exception.InvalidReportException;
import com.websec.platform.exception.ReportInUseException;
import com.websec.platform.exception.ReportNotFoundException;
import com.websec.platform.exception.ReportStorageException;
import com.websec.platform.exception.ReportTooLargeException;
import com.websec.platform.parser.ReportParserService;
import com.websec.platform.repository.AssessmentExecutionRepository;
import com.websec.platform.repository.AssessmentRepository;
import com.websec.platform.repository.FindingRepository;
import com.websec.platform.repository.ReportRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.Resource;
import org.springframework.core.io.UrlResource;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.MalformedURLException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.List;
import java.util.UUID;

/**
 * Manages secure upload, validation, metadata storage, download, and deletion of tool reports.
 * Never executes uploaded files, parses findings, or modifies assessment status.
 */
@Service
public class ReportService {

    public record ReportDownload(ReportResponse metadata, Resource resource) {
    }

    private final ReportRepository reportRepository;
    private final AssessmentRepository assessmentRepository;
    private final FindingRepository findingRepository;
    private final AssessmentExecutionRepository executionRepository;
    private final ReportContentValidator contentValidator;
    private final ReportParserService reportParserService;
    private final Path storageRoot;
    private final long maxFileSizeBytes;

    public ReportService(
            ReportRepository reportRepository,
            AssessmentRepository assessmentRepository,
            FindingRepository findingRepository,
            AssessmentExecutionRepository executionRepository,
            ReportContentValidator contentValidator,
            ReportParserService reportParserService,
            @Value("${app.reports.storage-dir:./uploads/reports}") String storageDir,
            @Value("${app.reports.max-file-size-bytes:10485760}") long maxFileSizeBytes
    ) {
        this.reportRepository = reportRepository;
        this.assessmentRepository = assessmentRepository;
        this.findingRepository = findingRepository;
        this.executionRepository = executionRepository;
        this.contentValidator = contentValidator;
        this.reportParserService = reportParserService;
        this.storageRoot = Paths.get(storageDir).toAbsolutePath().normalize();
        this.maxFileSizeBytes = maxFileSizeBytes;
    }

    @Transactional
    public ReportResponse uploadReport(Long assessmentId, MultipartFile file) {
        Assessment assessment = assessmentRepository.findById(assessmentId)
                .orElseThrow(() -> new AssessmentNotFoundException(assessmentId));

        if (file == null || file.isEmpty() || file.getSize() <= 0) {
            throw new InvalidReportException("Uploaded report file cannot be empty.");
        }

        if (file.getSize() > maxFileSizeBytes) {
            throw new ReportTooLargeException(maxFileSizeBytes);
        }

        String originalFilename = contentValidator.sanitizeOriginalFilename(file.getOriginalFilename());
        String extension = contentValidator.validateAndExtractExtension(
                assessment.getAssessmentTool(),
                originalFilename
        );

        ensureStorageDirectoryExists();

        Path tempPath = resolveSafeStoragePath("staging-" + UUID.randomUUID() + ".tmp");
        try {
            long writtenBytes = streamBoundedFile(file, tempPath);
            if (writtenBytes <= 0) {
                throw new InvalidReportException("Uploaded report file cannot be empty.");
            }
            return persistValidatedStagedFileAndParse(assessment, originalFilename, extension, tempPath, writtenBytes);
        } catch (IOException ex) {
            throw new ReportStorageException("Failed to store uploaded report safely.", ex);
        } finally {
            cleanupQuietly(tempPath);
        }
    }

    /**
     * Validates, stores, and parses a server-generated report file (e.g. from controlled tool execution)
     * using the exact same security validation, storage, and finding-parser pipeline as manual uploads.
     */
    @Transactional
    public ReportResponse storeAndParseGeneratedReport(Long assessmentId, Path sourceFile, String displayFilename) {
        Assessment assessment = assessmentRepository.findById(assessmentId)
                .orElseThrow(() -> new AssessmentNotFoundException(assessmentId));

        if (sourceFile == null || !Files.exists(sourceFile) || !Files.isRegularFile(sourceFile)) {
            throw new InvalidReportException("Generated report file is missing.");
        }

        final long fileSize;
        try {
            fileSize = Files.size(sourceFile);
        } catch (IOException ex) {
            throw new ReportStorageException("Unable to inspect generated report file size.", ex);
        }

        if (fileSize <= 0) {
            throw new InvalidReportException("Generated report file cannot be empty.");
        }
        if (fileSize > maxFileSizeBytes) {
            throw new ReportTooLargeException(maxFileSizeBytes);
        }

        String originalFilename = contentValidator.sanitizeOriginalFilename(displayFilename);
        String extension = contentValidator.validateAndExtractExtension(
                assessment.getAssessmentTool(),
                originalFilename
        );

        ensureStorageDirectoryExists();

        Path tempPath = resolveSafeStoragePath("staging-" + UUID.randomUUID() + ".tmp");
        try {
            Files.copy(sourceFile, tempPath, StandardCopyOption.REPLACE_EXISTING);
            return persistValidatedStagedFileAndParse(assessment, originalFilename, extension, tempPath, fileSize);
        } catch (IOException ex) {
            throw new ReportStorageException("Failed to store generated report safely.", ex);
        } finally {
            cleanupQuietly(tempPath);
        }
    }

    private ReportResponse persistValidatedStagedFileAndParse(
            Assessment assessment,
            String originalFilename,
            String extension,
            Path tempPath,
            long fileSize
    ) throws IOException {
        contentValidator.validateContent(tempPath, extension);

        String storedFilename = UUID.randomUUID() + "." + extension;
        Path finalPath = resolveSafeStoragePath(storedFilename);
        boolean movedToFinal = false;

        try {
            Files.move(tempPath, finalPath, StandardCopyOption.REPLACE_EXISTING);
            movedToFinal = true;

            Report report = new Report();
            report.setAssessment(assessment);
            report.setOriginalFilename(originalFilename);
            report.setStoredFilename(storedFilename);
            report.setTool(assessment.getAssessmentTool());
            report.setFileExtension(extension);
            report.setContentType(contentValidator.deriveSafeContentType(extension));
            report.setFileSize(fileSize);
            report.setStorageKey(storedFilename);

            Report saved = reportRepository.save(report);
            saved = reportParserService.parseAndPersistFindings(saved, finalPath);
            return ReportResponse.fromEntity(saved);
        } catch (IOException | RuntimeException ex) {
            if (movedToFinal) {
                cleanupQuietly(finalPath);
            }
            throw ex;
        }
    }

    @Transactional(readOnly = true)
    public List<ReportResponse> getReportsForAssessment(Long assessmentId) {
        if (!assessmentRepository.existsById(assessmentId)) {
            throw new AssessmentNotFoundException(assessmentId);
        }
        return reportRepository.findByAssessmentIdOrderByUploadedAtDescIdDesc(assessmentId).stream()
                .map(ReportResponse::fromEntity)
                .toList();
    }

    @Transactional(readOnly = true)
    public ReportResponse getReportMetadata(Long reportId) {
        Report report = reportRepository.findById(reportId)
                .orElseThrow(() -> new ReportNotFoundException(reportId));
        return ReportResponse.fromEntity(report);
    }

    @Transactional(readOnly = true)
    public ReportDownload loadReportForDownload(Long reportId) {
        Report report = reportRepository.findById(reportId)
                .orElseThrow(() -> new ReportNotFoundException(reportId));

        Path filePath = resolveSafeStoragePath(report.getStorageKey());
        if (!Files.exists(filePath) || !Files.isRegularFile(filePath)) {
            throw new ReportStorageException("Stored report file could not be located.");
        }

        try {
            Resource resource = new UrlResource(filePath.toUri());
            if (!resource.exists() || !resource.isReadable()) {
                throw new ReportStorageException("Stored report file is not readable.");
            }
            return new ReportDownload(ReportResponse.fromEntity(report), resource);
        } catch (MalformedURLException ex) {
            throw new ReportStorageException("Failed to resolve stored report resource.", ex);
        }
    }

    @Transactional
    public void deleteReport(Long reportId) {
        Report report = reportRepository.findById(reportId)
                .orElseThrow(() -> new ReportNotFoundException(reportId));

        if (findingRepository.existsByReportId(reportId) || executionRepository.existsByGeneratedReportId(reportId)) {
            throw new ReportInUseException(reportId);
        }

        Path filePath = resolveSafeStoragePath(report.getStorageKey());

        // Delete DB record inside transaction, then remove the backing file.
        // If file deletion fails with IOException, the transaction rolls back to prevent orphaned files.
        reportRepository.delete(report);
        reportRepository.flush();

        try {
            Files.deleteIfExists(filePath);
        } catch (IOException ex) {
            throw new ReportStorageException("Failed to delete stored report file from disk.", ex);
        }
    }

    private void ensureStorageDirectoryExists() {
        try {
            Files.createDirectories(storageRoot);
        } catch (IOException ex) {
            throw new ReportStorageException("Unable to initialize report storage directory.", ex);
        }
    }

    private Path resolveSafeStoragePath(String relativeKey) {
        if (relativeKey == null || relativeKey.isBlank()
                || relativeKey.contains("..") || relativeKey.contains("/") || relativeKey.contains("\\")) {
            throw new ReportStorageException("Invalid report storage identifier.");
        }
        Path resolved = storageRoot.resolve(relativeKey).normalize();
        if (!resolved.startsWith(storageRoot)) {
            throw new ReportStorageException("Rejected unsafe report storage path.");
        }
        return resolved;
    }

    private long streamBoundedFile(MultipartFile file, Path destination) throws IOException {
        byte[] buffer = new byte[8192];
        long totalBytes = 0;

        try (InputStream in = file.getInputStream();
             OutputStream out = Files.newOutputStream(destination)) {
            int bytesRead;
            while ((bytesRead = in.read(buffer)) != -1) {
                totalBytes += bytesRead;
                if (totalBytes > maxFileSizeBytes) {
                    throw new ReportTooLargeException(maxFileSizeBytes);
                }
                out.write(buffer, 0, bytesRead);
            }
        }
        return totalBytes;
    }

    private void cleanupQuietly(Path path) {
        if (path == null) {
            return;
        }
        try {
            Files.deleteIfExists(path);
        } catch (IOException ignored) {
            // Best-effort cleanup of staging/orphan file
        }
    }
}
