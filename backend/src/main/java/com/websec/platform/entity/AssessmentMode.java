package com.websec.platform.entity;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

/**
 * Supported assessment workflow modes for future tool integration.
 */
public enum AssessmentMode {
    DIRECT_EXECUTION("Direct Execution"),
    REPORT_IMPORT("Report Import");

    private final String displayName;

    AssessmentMode(String displayName) {
        this.displayName = displayName;
    }

    @JsonValue
    public String getDisplayName() {
        return displayName;
    }

    @JsonCreator
    public static AssessmentMode fromValue(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        String normalized = value.trim();
        for (AssessmentMode mode : values()) {
            if (mode.displayName.equalsIgnoreCase(normalized) || mode.name().equalsIgnoreCase(normalized)) {
                return mode;
            }
        }
        throw new IllegalArgumentException(
                "Invalid assessment mode '" + value + "'. Allowed values: Direct Execution, Report Import.");
    }
}
