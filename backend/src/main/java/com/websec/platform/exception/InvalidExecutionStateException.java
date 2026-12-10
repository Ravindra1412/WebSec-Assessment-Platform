package com.websec.platform.exception;

/**
 * Thrown when an execution state transition (such as cancellation) is not permitted.
 */
public class InvalidExecutionStateException extends RuntimeException {

    public InvalidExecutionStateException(String message) {
        super(message);
    }
}
