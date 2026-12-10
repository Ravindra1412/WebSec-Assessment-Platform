package com.websec.platform.exception;

/**
 * Thrown when a requested assessment ID does not exist in the database.
 */
public class AssessmentNotFoundException extends RuntimeException {

    public AssessmentNotFoundException(Long id) {
        super("Assessment with ID " + id + " was not found.");
    }
}
