package com.websec.platform.entity;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

/**
 * Indicates whether a finding was automatically imported from a report or entered manually.
 */
public enum FindingSourceType {
    IMPORTED("Imported"),
    MANUAL("Manual");

    private final String displayName;

    FindingSourceType(String displayName) {
        this.displayName = displayName;
    }

    @JsonValue
    public String getDisplayName() {
        return displayName;
    }

    @JsonCreator
    public static FindingSourceType fromValue(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        String normalized = value.trim();
        for (FindingSourceType sourceType : values()) {
            if (sourceType.displayName.equalsIgnoreCase(normalized) || sourceType.name().equalsIgnoreCase(normalized)) {
                return sourceType;
            }
        }
        throw new IllegalArgumentException(
                "Invalid source type '" + value + "'. Allowed values: Imported, Manual.");
    }
}
