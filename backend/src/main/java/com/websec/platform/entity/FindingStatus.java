package com.websec.platform.entity;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

/**
 * Triage and remediation lifecycle statuses for a vulnerability finding.
 */
public enum FindingStatus {
    OPEN("Open"),
    CONFIRMED("Confirmed"),
    FALSE_POSITIVE("False Positive"),
    FIXED("Fixed"),
    ACCEPTED_RISK("Accepted Risk");

    private final String displayName;

    FindingStatus(String displayName) {
        this.displayName = displayName;
    }

    @JsonValue
    public String getDisplayName() {
        return displayName;
    }

    @JsonCreator
    public static FindingStatus fromValue(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        String normalized = value.trim();
        for (FindingStatus status : values()) {
            if (status.displayName.equalsIgnoreCase(normalized) || status.name().equalsIgnoreCase(normalized)) {
                return status;
            }
        }
        throw new IllegalArgumentException(
                "Invalid finding status '" + value
                        + "'. Allowed values: Open, Confirmed, False Positive, Fixed, Accepted Risk.");
    }
}
