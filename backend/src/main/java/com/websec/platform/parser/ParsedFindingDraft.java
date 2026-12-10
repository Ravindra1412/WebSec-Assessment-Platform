package com.websec.platform.parser;

import com.websec.platform.entity.FindingSeverity;

/**
 * Normalized finding data extracted by a tool-specific report parser before persistence.
 */
public record ParsedFindingDraft(
        String title,
        String description,
        FindingSeverity severity,
        String category,
        String affectedAsset,
        String evidence,
        String recommendation,
        String cveId,
        String externalFindingId
) {
}
