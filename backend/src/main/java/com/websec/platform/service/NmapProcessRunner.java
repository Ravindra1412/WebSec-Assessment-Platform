package com.websec.platform.service;

import com.websec.platform.dto.NmapStatusResponse;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * Abstraction around executing the Nmap binary so process invocation can be tested safely without running real scans.
 */
public interface NmapProcessRunner {

    NmapStatusResponse checkAvailability();

    RunningProcess startScan(List<String> fixedArguments, Path outputXmlFile) throws IOException;

    interface RunningProcess {

        boolean waitFor(long timeout, TimeUnit unit) throws InterruptedException;

        int exitValue();

        void destroyForcibly();

        String getSanitizedOutputSummary();
    }
}
