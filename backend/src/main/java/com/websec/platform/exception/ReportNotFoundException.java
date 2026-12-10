package com.websec.platform.exception;

/**
 * Thrown when a requested report ID does not exist in the database.
 */
public class ReportNotFoundException extends RuntimeException {

    public ReportNotFoundException(Long id) {
        super("Report with ID " + id + " was not found.");
    }
}
