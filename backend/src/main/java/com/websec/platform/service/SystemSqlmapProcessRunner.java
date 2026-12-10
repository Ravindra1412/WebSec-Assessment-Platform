package com.websec.platform.service;

import com.websec.platform.dto.SqlmapStatusResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Launches SQLmap cleanly inside the configured WSL distribution via {@link ProcessBuilder}
 * with discrete argument tokens (never through an OS shell).
 */
@Component
public class SystemSqlmapProcessRunner implements SqlmapProcessRunner {

    private static final int VERSION_CHECK_TIMEOUT_SECONDS = 10;
    private static final Pattern SAFE_CONFIG_TOKEN = Pattern.compile("^[A-Za-z0-9._:/~-]+$");
    private static final Pattern VERSION_PATTERN = Pattern.compile("([0-9]+\\.[0-9]+[^\\s\\r\\n]*)");
    private static final Pattern WINDOWS_DRIVE_PATH = Pattern.compile("^([A-Za-z]):\\\\(.*)$");

    private final String wslExecutable;
    private final String wslDistro;
    private final String pythonExecutable;
    private final String scriptPath;
    private final int maxOutputBytes;

    public SystemSqlmapProcessRunner(
            @Value("${app.tools.sqlmap.wsl-executable:wsl.exe}") String wslExecutable,
            @Value("${app.tools.sqlmap.wsl-distro:Ubuntu-D}") String wslDistro,
            @Value("${app.tools.sqlmap.python-executable:python3}") String pythonExecutable,
            @Value("${app.tools.sqlmap.script-path:/home/ravindra/sqlmap/sqlmap.py}") String scriptPath,
            @Value("${app.tools.sqlmap.max-output-bytes:65536}") int maxOutputBytes
    ) {
        this.wslExecutable = isBlank(wslExecutable) ? "wsl.exe" : wslExecutable.trim();
        this.wslDistro = isBlank(wslDistro) ? "Ubuntu-D" : wslDistro.trim();
        this.pythonExecutable = isBlank(pythonExecutable) ? "python3" : pythonExecutable.trim();
        this.scriptPath = isBlank(scriptPath) ? "/home/ravindra/sqlmap/sqlmap.py" : scriptPath.trim();
        this.maxOutputBytes = Math.max(4096, maxOutputBytes);
    }

    @Override
    public SqlmapStatusResponse checkAvailability() {
        if (!hasSafeConfigTokens()) {
            return new SqlmapStatusResponse(
                    false,
                    null,
                    "SQLmap WSL configuration contains invalid characters."
            );
        }

        Process process = null;
        try {
            List<String> command = buildBaseCommand();
            command.add("--version");

            ProcessBuilder builder = new ProcessBuilder(command);
            builder.redirectErrorStream(true);
            process = builder.start();

            BoundedOutputCollector collector = new BoundedOutputCollector(process.getInputStream(), maxOutputBytes);
            Thread readerThread = Thread.ofVirtual().start(collector);

            boolean finished = process.waitFor(VERSION_CHECK_TIMEOUT_SECONDS, TimeUnit.SECONDS);
            if (!finished) {
                process.destroyForcibly();
                return new SqlmapStatusResponse(false, null, "Timed out checking SQLmap availability in WSL.");
            }
            readerThread.join(1000);

            String output = collector.getContent().trim();
            if (process.exitValue() != 0) {
                return new SqlmapStatusResponse(
                        false,
                        null,
                        "SQLmap is unavailable in WSL distro '" + wslDistro + "'."
                );
            }

            Matcher matcher = VERSION_PATTERN.matcher(output);
            String version = matcher.find() ? "sqlmap " + matcher.group(1) : "sqlmap (WSL)";
            return new SqlmapStatusResponse(
                    true,
                    version,
                    "SQLmap is available in WSL distro '" + wslDistro + "' (" + version + ")."
            );
        } catch (IOException ex) {
            return new SqlmapStatusResponse(
                    false,
                    null,
                    "Unable to invoke WSL/SQLmap. Verify '" + wslDistro + "' and SQLMAP_SCRIPT_PATH."
            );
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            if (process != null) {
                process.destroyForcibly();
            }
            return new SqlmapStatusResponse(false, null, "SQLmap availability check was interrupted.");
        }
    }

    @Override
    public String toWslPath(Path windowsPath) throws IOException {
        if (windowsPath == null) {
            throw new IOException("Path must not be null.");
        }
        String normalized = windowsPath.toAbsolutePath().normalize().toString();
        if (normalized.startsWith("/")) {
            return normalized;
        }
        Matcher matcher = WINDOWS_DRIVE_PATH.matcher(normalized);
        if (!matcher.matches()) {
            throw new IOException("Cannot translate non-local path into WSL mount path.");
        }
        String drive = matcher.group(1).toLowerCase(Locale.ROOT);
        String tail = matcher.group(2).replace('\\', '/');
        return "/mnt/" + drive + "/" + tail;
    }

    @Override
    public RunningProcess startScan(List<String> fixedArguments, Path reportJsonFile) throws IOException {
        if (!hasSafeConfigTokens()) {
            throw new IOException("Invalid SQLmap WSL configuration.");
        }

        List<String> command = buildBaseCommand();
        command.addAll(fixedArguments);

        ProcessBuilder builder = new ProcessBuilder(command);
        builder.redirectErrorStream(true);
        Process process = builder.start();

        BoundedOutputCollector collector = new BoundedOutputCollector(process.getInputStream(), maxOutputBytes);
        Thread outputThread = Thread.ofVirtual().start(collector);

        return new SystemRunningProcess(process, collector, outputThread);
    }

    private List<String> buildBaseCommand() {
        List<String> command = new ArrayList<>();
        command.add(wslExecutable);
        command.add("-d");
        command.add(wslDistro);
        command.add("--");
        command.add(pythonExecutable);
        command.add(scriptPath);
        return command;
    }

    private boolean hasSafeConfigTokens() {
        return SAFE_CONFIG_TOKEN.matcher(wslDistro).matches()
                && SAFE_CONFIG_TOKEN.matcher(pythonExecutable).matches()
                && SAFE_CONFIG_TOKEN.matcher(scriptPath).matches();
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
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
                // Stream closed when process terminates.
            }
        }

        private String getContent() {
            String text = buffer.toString(StandardCharsets.UTF_8);
            return truncated ? text + " [output truncated]" : text;
        }
    }
}
