package com.websec.platform.entity;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

/**
 * Parsing outcome recorded for an uploaded security report.
 */
public enum ReportParsingStatus {
    NOT_APPLICABLE("Not Applicable"),
    PENDING("Pending"),
    PARSED("Parsed"),
    PARTIAL("Partial"),
    FAILED("Failed");

    private final String displayName;

    ReportParsingStatus(String displayName) {
        this.displayName = displayName;
    }

    @JsonValue
    public String getDisplayName() {
        return displayName;
    }

    @JsonCreator
    public static ReportParsingStatus fromValue(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        String normalized = value.trim();
        for (ReportParsingStatus status : values()) {
            if (status.displayName.equalsIgnoreCase(normalized) || status.name().equalsIgnoreCase(normalized)) {
                return status;
            }
        }
        throw new IllegalArgumentException("Invalid report parsing status '" + value + "'.");
    }
}
