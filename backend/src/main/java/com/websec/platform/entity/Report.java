package com.websec.platform.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.ForeignKey;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;

import java.time.LocalDateTime;

/**
 * Represents metadata for a securely uploaded security-tool report linked to an {@link Assessment}.
 * Actual file bytes are stored outside the classpath and frontend public folders using a server-generated UUID key.
 */
@Entity
@Table(
        name = "reports",
        uniqueConstraints = @UniqueConstraint(name = "uk_reports_stored_filename", columnNames = "stored_filename"),
        indexes = {
                @Index(name = "idx_reports_assessment_id", columnList = "assessment_id"),
                @Index(name = "idx_reports_uploaded_at", columnList = "uploaded_at")
        }
)
public class Report {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(
            name = "assessment_id",
            nullable = false,
            foreignKey = @ForeignKey(name = "fk_reports_assessment")
    )
    private Assessment assessment;

    @Column(name = "original_filename", nullable = false, length = 255)
    private String originalFilename;

    @Column(name = "stored_filename", nullable = false, length = 100)
    private String storedFilename;

    @Enumerated(EnumType.STRING)
    @Column(name = "tool", nullable = false, length = 30)
    private AssessmentTool tool;

    @Column(name = "file_extension", nullable = false, length = 16)
    private String fileExtension;

    @Column(name = "content_type", nullable = false, length = 100)
    private String contentType;

    @Column(name = "file_size", nullable = false)
    private Long fileSize;

    // Safe relative identifier within the configured upload root; never exposed through API responses.
    @Column(name = "storage_key", nullable = false, length = 120)
    private String storageKey;

    @Column(name = "uploaded_at", nullable = false, updatable = false)
    private LocalDateTime uploadedAt;

    @Enumerated(EnumType.STRING)
    @Column(name = "parsing_status", length = 30)
    private ReportParsingStatus parsingStatus;

    @Column(name = "parsing_message", length = 500)
    private String parsingMessage;

    @Column(name = "parsed_at")
    private LocalDateTime parsedAt;

    @Column(name = "extracted_finding_count")
    private Integer extractedFindingCount;

    public Report() {
    }

    @PrePersist
    protected void onUpload() {
        if (this.uploadedAt == null) {
            this.uploadedAt = LocalDateTime.now();
        }
        if (this.parsingStatus == null) {
            this.parsingStatus = ReportParsingStatus.PENDING;
        }
        if (this.extractedFindingCount == null) {
            this.extractedFindingCount = 0;
        }
    }

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public Assessment getAssessment() {
        return assessment;
    }

    public void setAssessment(Assessment assessment) {
        this.assessment = assessment;
    }

    public String getOriginalFilename() {
        return originalFilename;
    }

    public void setOriginalFilename(String originalFilename) {
        this.originalFilename = originalFilename;
    }

    public String getStoredFilename() {
        return storedFilename;
    }

    public void setStoredFilename(String storedFilename) {
        this.storedFilename = storedFilename;
    }

    public AssessmentTool getTool() {
        return tool;
    }

    public void setTool(AssessmentTool tool) {
        this.tool = tool;
    }

    public String getFileExtension() {
        return fileExtension;
    }

    public void setFileExtension(String fileExtension) {
        this.fileExtension = fileExtension;
    }

    public String getContentType() {
        return contentType;
    }

    public void setContentType(String contentType) {
        this.contentType = contentType;
    }

    public Long getFileSize() {
        return fileSize;
    }

    public void setFileSize(Long fileSize) {
        this.fileSize = fileSize;
    }

    public String getStorageKey() {
        return storageKey;
    }

    public void setStorageKey(String storageKey) {
        this.storageKey = storageKey;
    }

    public LocalDateTime getUploadedAt() {
        return uploadedAt;
    }

    public ReportParsingStatus getParsingStatus() {
        return parsingStatus;
    }

    public void setParsingStatus(ReportParsingStatus parsingStatus) {
        this.parsingStatus = parsingStatus;
    }

    public String getParsingMessage() {
        return parsingMessage;
    }

    public void setParsingMessage(String parsingMessage) {
        this.parsingMessage = parsingMessage;
    }

    public LocalDateTime getParsedAt() {
        return parsedAt;
    }

    public void setParsedAt(LocalDateTime parsedAt) {
        this.parsedAt = parsedAt;
    }

    public Integer getExtractedFindingCount() {
        return extractedFindingCount;
    }

    public void setExtractedFindingCount(Integer extractedFindingCount) {
        this.extractedFindingCount = extractedFindingCount;
    }
}
