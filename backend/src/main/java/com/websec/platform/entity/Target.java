package com.websec.platform.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;

import java.time.LocalDateTime;

/**
 * Represents an authorized web application testing target stored in MySQL.
 */
@Entity
@Table(
        name = "targets",
        uniqueConstraints = @UniqueConstraint(name = "uk_targets_target_url", columnNames = "target_url")
)
public class Target {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "target_name", nullable = false, length = 150)
    private String targetName;

    @Column(name = "target_url", nullable = false, length = 500)
    private String targetUrl;

    @Enumerated(EnumType.STRING)
    @Column(name = "environment_type", nullable = false, length = 30)
    private EnvironmentType environmentType;

    // Records the user's declaration of testing permission; not independent verification.
    @Column(name = "authorization_confirmed", nullable = false)
    private Boolean authorizationConfirmed;

    @Column(name = "authorization_notes", length = 1000)
    private String authorizationNotes;

    @Column(name = "created_at", nullable = false, updatable = false)
    private LocalDateTime createdAt;

    @Column(name = "updated_at", nullable = false)
    private LocalDateTime updatedAt;

    public Target() {
    }

    @PrePersist
    protected void onCreate() {
        LocalDateTime now = LocalDateTime.now();
        this.createdAt = now;
        this.updatedAt = now;
    }

    @PreUpdate
    protected void onUpdate() {
        this.updatedAt = LocalDateTime.now();
    }

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public String getTargetName() {
        return targetName;
    }

    public void setTargetName(String targetName) {
        this.targetName = targetName;
    }

    public String getTargetUrl() {
        return targetUrl;
    }

    public void setTargetUrl(String targetUrl) {
        this.targetUrl = targetUrl;
    }

    public EnvironmentType getEnvironmentType() {
        return environmentType;
    }

    public void setEnvironmentType(EnvironmentType environmentType) {
        this.environmentType = environmentType;
    }

    public Boolean getAuthorizationConfirmed() {
        return authorizationConfirmed;
    }

    public void setAuthorizationConfirmed(Boolean authorizationConfirmed) {
        this.authorizationConfirmed = authorizationConfirmed;
    }

    public String getAuthorizationNotes() {
        return authorizationNotes;
    }

    public void setAuthorizationNotes(String authorizationNotes) {
        this.authorizationNotes = authorizationNotes;
    }

    public LocalDateTime getCreatedAt() {
        return createdAt;
    }

    public LocalDateTime getUpdatedAt() {
        return updatedAt;
    }
}
