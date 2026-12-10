package com.websec.platform.service;

import com.websec.platform.entity.AssessmentTool;
import com.websec.platform.entity.FindingSourceType;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Locale;

/**
 * Generates deterministic SHA-256 fingerprints for duplicate finding prevention.
 */
public final class FingerprintUtils {

    private FingerprintUtils() {
    }

    public static String computeImportedFingerprint(
            AssessmentTool tool,
            String externalFindingId,
            String category,
            String title,
            String affectedAsset,
            String evidence
    ) {
        String raw = String.join("|",
                FindingSourceType.IMPORTED.name(),
                tool != null ? tool.name() : "",
                normalize(externalFindingId),
                normalize(category),
                normalize(title),
                normalize(affectedAsset),
                normalize(evidence)
        );
        return sha256Hex(raw);
    }

    public static String computeManualFingerprint(
            String category,
            String title,
            String affectedAsset,
            String evidence
    ) {
        String raw = String.join("|",
                FindingSourceType.MANUAL.name(),
                normalize(category),
                normalize(title),
                normalize(affectedAsset),
                normalize(evidence)
        );
        return sha256Hex(raw);
    }

    private static String normalize(String value) {
        if (value == null) {
            return "";
        }
        return value.trim().replaceAll("\\s+", " ").toLowerCase(Locale.ROOT);
    }

    private static String sha256Hex(String input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(input.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 algorithm is unavailable", ex);
        }
    }
}
