package com.websec.platform.exception;

/**
 * Thrown when attempting to delete a target that still has assessment history.
 */
public class TargetInUseException extends RuntimeException {

    public TargetInUseException(Long targetId) {
        super("Cannot delete target with ID " + targetId
                + " because it has existing assessment history. Delete its assessments first.");
    }
}
