package com.websec.platform.service;

import com.websec.platform.dto.SqlmapStatusResponse;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * Abstraction around executing SQLmap inside Ubuntu-D WSL so command construction, timeouts,
 * cancellation, and output handling can be verified cleanly without running live scans in tests.
 */
public interface SqlmapProcessRunner {

    SqlmapStatusResponse checkAvailability();

    String toWslPath(Path windowsPath) throws IOException;

    RunningProcess startScan(List<String> fixedArguments, Path reportJsonFile) throws IOException;

    interface RunningProcess {

        boolean waitFor(long timeout, TimeUnit unit) throws InterruptedException;

        int exitValue();

        void destroyForcibly();

        String getSanitizedOutputSummary();
    }
}
