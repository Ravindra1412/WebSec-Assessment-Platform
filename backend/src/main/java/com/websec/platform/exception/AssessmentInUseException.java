package com.websec.platform.exception;

/**
 * Thrown when attempting to delete an assessment that still has uploaded reports.
 */
public class AssessmentInUseException extends RuntimeException {

    public AssessmentInUseException(Long assessmentId) {
        super("Cannot delete assessment with ID " + assessmentId
                + " because it has uploaded reports. Delete its reports first.");
    }
}
