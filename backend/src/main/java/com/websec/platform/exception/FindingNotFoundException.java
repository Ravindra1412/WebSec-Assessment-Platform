package com.websec.platform.exception;

/**
 * Thrown when a requested finding ID does not exist in the database.
 */
public class FindingNotFoundException extends RuntimeException {

    public FindingNotFoundException(Long id) {
        super("Finding with ID " + id + " was not found.");
    }
}
