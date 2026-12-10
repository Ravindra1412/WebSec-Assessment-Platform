package com.websec.platform.exception;

/**
 * Thrown when a requested target ID does not exist in the database.
 */
public class TargetNotFoundException extends RuntimeException {

    public TargetNotFoundException(Long id) {
        super("Target with ID " + id + " was not found.");
    }
}
