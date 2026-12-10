package com.websec.platform.exception;

/**
 * Thrown when a finding references an invalid or mismatched report/assessment association.
 */
public class InvalidFindingReferenceException extends RuntimeException {

    public InvalidFindingReferenceException(String message) {
        super(message);
    }
}
