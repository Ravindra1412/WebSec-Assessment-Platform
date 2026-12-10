package com.websec.platform.parser;

import com.websec.platform.entity.AssessmentTool;
import com.websec.platform.entity.FindingSeverity;
import com.websec.platform.entity.ReportParsingStatus;
import org.springframework.stereotype.Component;
import org.xml.sax.Attributes;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;
import org.xml.sax.XMLReader;
import org.xml.sax.helpers.DefaultHandler;

import javax.xml.parsers.ParserConfigurationException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Streaming SAX parser for Nmap XML (-oX) reports rooted at &lt;nmaprun&gt;.
 * Classifies open ports as Informational exposure records; NSE scripts reporting
 * "State: VULNERABLE" are classified as Medium for analyst review.
 */
@Component
public class NmapReportParser implements ToolReportParser {

    @Override
    public AssessmentTool getSupportedTool() {
        return AssessmentTool.NMAP;
    }

    @Override
    public ReportParseOutcome parse(Path reportFile, ReportParseLimits limits) {
        NmapHandler handler = new NmapHandler(limits);
        try {
            XMLReader reader = ParserUtils.createSecureXmlReader();
            reader.setContentHandler(handler);
            try (InputStream in = Files.newInputStream(reportFile)) {
                reader.parse(new InputSource(in));
            }

            if (!handler.validRoot) {
                return new ReportParseOutcome(
                        ReportParsingStatus.FAILED,
                        "Unsupported Nmap XML structure: expected <nmaprun> root element.",
                        List.of()
                );
            }

            List<ParsedFindingDraft> extracted = handler.findings;
            if (handler.truncatedByLimit || handler.skippedRecords > 0) {
                String msg = "Nmap XML parsed partially (" + extracted.size() + " findings extracted"
                        + (handler.truncatedByLimit ? "; max findings limit reached" : "")
                        + (handler.skippedRecords > 0 ? "; " + handler.skippedRecords + " incomplete entries skipped" : "")
                        + ").";
                return new ReportParseOutcome(ReportParsingStatus.PARTIAL, msg, extracted);
            }

            String msg = extracted.isEmpty()
                    ? "Nmap XML parsed successfully; no open ports or NSE script findings reported."
                    : "Nmap XML parsed successfully (" + extracted.size() + " findings extracted).";
            return new ReportParseOutcome(ReportParsingStatus.PARSED, msg, extracted);
        } catch (SAXException | ParserConfigurationException | IOException ex) {
            return new ReportParseOutcome(
                    ReportParsingStatus.FAILED,
                    "Failed to parse Nmap XML report: " + ex.getMessage(),
                    List.of()
            );
        }
    }

    private static class NmapHandler extends DefaultHandler {
        private final ReportParseLimits limits;
        private final List<ParsedFindingDraft> findings = new ArrayList<>();
        private boolean checkedRoot = false;
        private boolean validRoot = false;
        private boolean truncatedByLimit = false;
        private int skippedRecords = 0;

        private boolean inHost = false;
        private String hostAddress;
        private String hostName;

        private boolean inPort = false;
        private String portProtocol;
        private String portId;
        private String portState;
        private String portReason;
        private String serviceName;
        private String serviceProduct;
        private String serviceVersion;
        private String serviceExtraInfo;

        NmapHandler(ReportParseLimits limits) {
            this.limits = limits;
        }

        @Override
        public void startElement(String uri, String localName, String qName, Attributes attrs) {
            String tag = localName != null && !localName.isEmpty() ? localName : qName;

            if (!checkedRoot) {
                checkedRoot = true;
                validRoot = "nmaprun".equalsIgnoreCase(tag);
                return;
            }
            if (!validRoot) {
                return;
            }

            switch (tag) {
                case "host" -> resetHost();
                case "address" -> {
                    if (inHost && hostAddress == null) {
                        hostAddress = attrs.getValue("addr");
                    }
                }
                case "hostname" -> {
                    if (inHost && hostName == null) {
                        hostName = attrs.getValue("name");
                    }
                }
                case "port" -> {
                    if (inHost) {
                        inPort = true;
                        portProtocol = attrs.getValue("protocol");
                        portId = attrs.getValue("portid");
                        portState = null;
                        portReason = null;
                        serviceName = null;
                        serviceProduct = null;
                        serviceVersion = null;
                        serviceExtraInfo = null;
                    }
                }
                case "state" -> {
                    if (inPort) {
                        portState = attrs.getValue("state");
                        portReason = attrs.getValue("reason");
                    }
                }
                case "service" -> {
                    if (inPort) {
                        serviceName = attrs.getValue("name");
                        serviceProduct = attrs.getValue("product");
                        serviceVersion = attrs.getValue("version");
                        serviceExtraInfo = attrs.getValue("extrainfo");
                    }
                }
                case "script" -> handleScript(attrs);
                default -> {
                    // Other tags are ignored safely
                }
            }
        }

        @Override
        public void endElement(String uri, String localName, String qName) {
            if (!validRoot) {
                return;
            }
            String tag = localName != null && !localName.isEmpty() ? localName : qName;
            if ("port".equals(tag) && inPort) {
                finalizePort();
                inPort = false;
            } else if ("host".equals(tag) && inHost) {
                inHost = false;
            }
        }

        private void resetHost() {
            inHost = true;
            hostAddress = null;
            hostName = null;
            inPort = false;
        }

        private void finalizePort() {
            if (portState == null) {
                return;
            }
            String normalizedState = portState.trim().toLowerCase(Locale.ROOT);
            if (!"open".equals(normalizedState) && !"open|filtered".equals(normalizedState)) {
                return;
            }
            if (portId == null || portId.isBlank()) {
                skippedRecords++;
                return;
            }

            String proto = ParserUtils.nonBlank(portProtocol, "tcp");
            String svc = ParserUtils.nonBlank(serviceName, "unknown");
            String hostDisplay = buildHostDisplay();

            String title = ParserUtils.truncate(
                    "Open Port Detected: " + portId + "/" + proto + " (" + svc + ")",
                    255
            );
            StringBuilder desc = new StringBuilder("Nmap reported port ")
                    .append(portId).append("/").append(proto)
                    .append(" in state '").append(normalizedState).append("'");
            if (serviceProduct != null && !serviceProduct.isBlank()) {
                desc.append(" running ").append(serviceProduct.trim());
                if (serviceVersion != null && !serviceVersion.isBlank()) {
                    desc.append(" ").append(serviceVersion.trim());
                }
            }
            desc.append(" on ").append(hostDisplay).append(".");

            StringBuilder evidence = new StringBuilder("state=").append(normalizedState);
            if (portReason != null && !portReason.isBlank()) {
                evidence.append("; reason=").append(portReason.trim());
            }
            evidence.append("; service=").append(svc);
            if (serviceProduct != null && !serviceProduct.isBlank()) {
                evidence.append("; product=").append(serviceProduct.trim());
            }
            if (serviceVersion != null && !serviceVersion.isBlank()) {
                evidence.append("; version=").append(serviceVersion.trim());
            }
            if (serviceExtraInfo != null && !serviceExtraInfo.isBlank()) {
                evidence.append("; extrainfo=").append(serviceExtraInfo.trim());
            }

            addDraft(new ParsedFindingDraft(
                    title,
                    ParserUtils.truncate(desc.toString(), limits.maxFieldLength()),
                    FindingSeverity.INFORMATIONAL,
                    "Network / Service Exposure",
                    ParserUtils.truncate(hostDisplay + ":" + portId + "/" + proto, 500),
                    ParserUtils.truncate(evidence.toString(), limits.maxEvidenceLength()),
                    ParserUtils.truncate(
                            "Confirm that port " + portId + "/" + proto
                                    + " is required for authorized functionality and restrict unnecessary exposure.",
                            limits.maxFieldLength()),
                    null,
                    "port-" + hostDisplay + "-" + proto + "-" + portId
            ));
        }

        private void handleScript(Attributes attrs) {
            if (!inHost) {
                return;
            }
            String scriptId = attrs.getValue("id");
            String output = attrs.getValue("output");
            if (scriptId == null || scriptId.isBlank() || output == null || output.isBlank()) {
                return;
            }

            String hostDisplay = buildHostDisplay();
            String asset = inPort && portId != null
                    ? hostDisplay + ":" + portId + "/" + ParserUtils.nonBlank(portProtocol, "tcp")
                    : hostDisplay;

            boolean looksVulnerable = output.toUpperCase(Locale.ROOT).contains("STATE: VULNERABLE");
            FindingSeverity severity = looksVulnerable ? FindingSeverity.MEDIUM : FindingSeverity.INFORMATIONAL;
            String cve = ParserUtils.extractFirstCve(output);

            addDraft(new ParsedFindingDraft(
                    ParserUtils.truncate("Nmap Script Finding: " + scriptId.trim(), 255),
                    ParserUtils.truncate(
                            "Nmap NSE script '" + scriptId.trim() + "' reported output on " + asset + ".",
                            limits.maxFieldLength()),
                    severity,
                    looksVulnerable ? "NSE Vulnerability Check" : "NSE Script Observation",
                    ParserUtils.truncate(asset, 500),
                    ParserUtils.truncate(output, limits.maxEvidenceLength()),
                    ParserUtils.truncate(
                            looksVulnerable
                                    ? "Review NSE script evidence manually and apply vendor patches or configuration hardening if confirmed."
                                    : "Review NSE script output to verify service configuration matches expected baseline.",
                            limits.maxFieldLength()),
                    cve,
                    "script-" + scriptId.trim() + "-" + asset
            ));
        }

        private String buildHostDisplay() {
            if (hostAddress != null && !hostAddress.isBlank() && hostName != null && !hostName.isBlank()) {
                return hostAddress.trim() + " (" + hostName.trim() + ")";
            }
            return ParserUtils.nonBlank(hostAddress, ParserUtils.nonBlank(hostName, "unknown-host"));
        }

        private void addDraft(ParsedFindingDraft draft) {
            if (findings.size() >= limits.maxFindings()) {
                truncatedByLimit = true;
                return;
            }
            findings.add(draft);
        }
    }
}
