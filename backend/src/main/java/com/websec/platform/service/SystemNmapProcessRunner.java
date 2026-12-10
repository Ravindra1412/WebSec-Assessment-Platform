package com.websec.platform.service;

import com.websec.platform.dto.NmapStatusResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Launches Nmap directly via {@link ProcessBuilder} without any intermediate OS shell.
 * Enforces bounded stdout/stderr capture and graceful availability checking.
 */
@Component
public class SystemNmapProcessRunner implements NmapProcessRunner {

    private static final int VERSION_CHECK_TIMEOUT_SECONDS = 10;
    private static final Pattern VERSION_LINE_PATTERN = Pattern.compile("(Nmap version [^\\r\\n]+)");

    private final String configuredExecutable;
    private final int maxOutputBytes;

    public SystemNmapProcessRunner(
            @Value("${app.tools.nmap.executable:nmap}") String configuredExecutable,
            @Value("${app.tools.nmap.max-output-bytes:65536}") int maxOutputBytes
    ) {
        this.configuredExecutable = (configuredExecutable == null || configuredExecutable.isBlank())
                ? "nmap"
                : configuredExecutable.trim();
        this.maxOutputBytes = Math.max(4096, maxOutputBytes);
    }

    @Override
    public NmapStatusResponse checkAvailability() {
        String executable = resolveExecutableCommand();
        if (looksLikeExplicitPath(executable) && !Files.isRegularFile(Paths.get(executable))) {
            return new NmapStatusResponse(
                    false,
                    null,
                    "Configured Nmap executable was not found. Verify NMAP_EXECUTABLE or system PATH."
            );
        }

        Process process = null;
        try {
            ProcessBuilder builder = new ProcessBuilder(executable, "--version");
            builder.redirectErrorStream(true);
            process = builder.start();

            BoundedOutputCollector collector = new BoundedOutputCollector(process.getInputStream(), maxOutputBytes);
            Thread readerThread = Thread.ofVirtual().start(collector);

            boolean finished = process.waitFor(VERSION_CHECK_TIMEOUT_SECONDS, TimeUnit.SECONDS);
            if (!finished) {
                process.destroyForcibly();
                return new NmapStatusResponse(false, null, "Timed out while checking Nmap availability.");
            }
            readerThread.join(1000);

            String output = collector.getContent();
            if (process.exitValue() != 0) {
                return new NmapStatusResponse(
                        false,
                        null,
                        "Nmap executable returned non-zero status during availability check."
                );
            }

            Matcher matcher = VERSION_LINE_PATTERN.matcher(output);
            String version = matcher.find() ? matcher.group(1).trim() : "Nmap detected";
            return new NmapStatusResponse(
                    true,
                    version,
                    "Nmap is available for Local Lab assessments (" + version + ")."
            );
        } catch (IOException ex) {
            return new NmapStatusResponse(
                    false,
                    null,
                    "Nmap executable is unavailable. Configure NMAP_EXECUTABLE or add nmap to PATH."
            );
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            if (process != null) {
                process.destroyForcibly();
            }
            return new NmapStatusResponse(false, null, "Nmap availability check was interrupted.");
        }
    }

    @Override
    public RunningProcess startScan(List<String> fixedArguments, Path outputXmlFile) throws IOException {
        String executable = resolveExecutableCommand();
        if (looksLikeExplicitPath(executable) && !Files.isRegularFile(Paths.get(executable))) {
            throw new IOException("Configured Nmap executable does not exist.");
        }

        List<String> command = new ArrayList<>();
        command.add(executable);
        command.addAll(fixedArguments);

        ProcessBuilder builder = new ProcessBuilder(command);
        builder.redirectErrorStream(true);
        Process process = builder.start();

        BoundedOutputCollector collector = new BoundedOutputCollector(process.getInputStream(), maxOutputBytes);
        Thread outputThread = Thread.ofVirtual().start(collector);

        return new SystemRunningProcess(process, collector, outputThread);
    }

    String getConfiguredExecutable() {
        return configuredExecutable;
    }

    private String resolveExecutableCommand() {
        return configuredExecutable.isBlank() ? "nmap" : configuredExecutable;
    }

    private static boolean looksLikeExplicitPath(String executable) {
        return executable.contains("\\") || executable.contains("/");
    }

    private static final class SystemRunningProcess implements RunningProcess {
        private final Process process;
        private final BoundedOutputCollector collector;
        private final Thread outputThread;

        private SystemRunningProcess(Process process, BoundedOutputCollector collector, Thread outputThread) {
            this.process = process;
            this.collector = collector;
            this.outputThread = outputThread;
        }

        @Override
        public boolean waitFor(long timeout, TimeUnit unit) throws InterruptedException {
            boolean finished = process.waitFor(timeout, unit);
            if (finished) {
                outputThread.join(1000);
            }
            return finished;
        }

        @Override
        public int exitValue() {
            return process.exitValue();
        }

        @Override
        public void destroyForcibly() {
            process.descendants().forEach(ProcessHandle::destroyForcibly);
            process.destroyForcibly();
            outputThread.interrupt();
        }

        @Override
        public String getSanitizedOutputSummary() {
            String raw = collector.getContent();
            if (raw.isBlank()) {
                return "";
            }
            String collapsed = raw.replaceAll("[\\r\\n]+", " ").replaceAll("\\s{2,}", " ").trim();
            return collapsed.length() > 350 ? collapsed.substring(0, 350) + "..." : collapsed;
        }
    }

    private static final class BoundedOutputCollector implements Runnable {
        private final InputStream inputStream;
        private final int maxBytes;
        private final ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        private volatile boolean truncated;

        private BoundedOutputCollector(InputStream inputStream, int maxBytes) {
            this.inputStream = inputStream;
            this.maxBytes = maxBytes;
        }

        @Override
        public void run() {
            byte[] chunk = new byte[1024];
            try (InputStream stream = inputStream) {
                int read;
                while ((read = stream.read(chunk)) != -1) {
                    int remaining = maxBytes - buffer.size();
                    if (remaining > 0) {
                        buffer.write(chunk, 0, Math.min(read, remaining));
                        if (read > remaining) {
                            truncated = true;
                        }
                    } else {
                        truncated = true;
                    }
                }
            } catch (IOException ignored) {
                // Stream closed when process terminates or is destroyed.
            }
        }

        private String getContent() {
            String text = buffer.toString(StandardCharsets.UTF_8);
            return truncated ? text + " [output truncated]" : text;
        }
    }
}
