package com.websec.platform.entity;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

/**
 * Standardized vulnerability finding severity levels.
 */
public enum FindingSeverity {
    CRITICAL("Critical"),
    HIGH("High"),
    MEDIUM("Medium"),
    LOW("Low"),
    INFORMATIONAL("Informational");

    private final String displayName;

    FindingSeverity(String displayName) {
        this.displayName = displayName;
    }

    @JsonValue
    public String getDisplayName() {
        return displayName;
    }

    @JsonCreator
    public static FindingSeverity fromValue(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        String normalized = value.trim();
        for (FindingSeverity severity : values()) {
            if (severity.displayName.equalsIgnoreCase(normalized) || severity.name().equalsIgnoreCase(normalized)) {
                return severity;
            }
        }
        throw new IllegalArgumentException(
                "Invalid finding severity '" + value
                        + "'. Allowed values: Critical, High, Medium, Low, Informational.");
    }
}
