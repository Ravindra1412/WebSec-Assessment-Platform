package com.websec.platform.exception;

/**
 * Thrown when attempting to delete an uploaded report that still has extracted or linked findings.
 */
public class ReportInUseException extends RuntimeException {

    public ReportInUseException(Long reportId) {
        super("Cannot delete report with ID " + reportId
                + " because vulnerability findings still reference it. Delete those findings first.");
    }
}
