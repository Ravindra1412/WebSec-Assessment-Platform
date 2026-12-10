package com.websec.platform.parser;

import com.websec.platform.entity.FindingSeverity;
import com.websec.platform.entity.ReportParsingStatus;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;

class ReportParserTest {

    private static final ReportParseLimits DEFAULT_LIMITS = new ReportParseLimits(500, 2000, 4000);

    private final NmapReportParser nmapParser = new NmapReportParser();
    private final BurpReportParser burpParser = new BurpReportParser();
    private final OpenVasReportParser openVasParser = new OpenVasReportParser();
    private final SqlmapReportParser sqlmapParser = new SqlmapReportParser();

    @TempDir
    Path tempDir;

    @Test
    void parsesValidNmapXmlWithOpenPortsAndNseVulnScript() throws Exception {
        Path file = tempDir.resolve("nmap.xml");
        Files.writeString(file, """
                <?xml version="1.0" encoding="UTF-8"?>
                <!DOCTYPE nmaprun>
                <nmaprun scanner="nmap">
                  <host>
                    <address addr="127.0.0.1" addrtype="ipv4"/>
                    <hostnames><hostname name="localhost"/></hostnames>
                    <ports>
                      <port protocol="tcp" portid="80">
                        <state state="open" reason="syn-ack"/>
                        <service name="http" product="Apache httpd" version="2.4.49"/>
                        <script id="http-vuln-cve2021-41773" output="State: VULNERABLE (CVE-2021-41773) Path traversal"/>
                      </port>
                      <port protocol="tcp" portid="22">
                        <state state="closed" reason="reset"/>
                        <service name="ssh"/>
                      </port>
                    </ports>
                  </host>
                </nmaprun>
                """, StandardCharsets.UTF_8);

        ReportParseOutcome outcome = nmapParser.parse(file, DEFAULT_LIMITS);
        assertThat(outcome.status()).isEqualTo(ReportParsingStatus.PARSED);
        assertThat(outcome.findings()).hasSize(2);

        ParsedFindingDraft openPort = outcome.findings().stream()
                .filter(f -> f.title().contains("80/tcp"))
                .findFirst()
                .orElseThrow();
        assertThat(openPort.severity()).isEqualTo(FindingSeverity.INFORMATIONAL);
        assertThat(openPort.affectedAsset()).contains("127.0.0.1 (localhost):80/tcp");

        ParsedFindingDraft scriptFinding = outcome.findings().stream()
                .filter(f -> f.title().contains("http-vuln-cve2021-41773"))
                .findFirst()
                .orElseThrow();
        assertThat(scriptFinding.severity()).isEqualTo(FindingSeverity.MEDIUM);
        assertThat(scriptFinding.cveId()).isEqualTo("CVE-2021-41773");
    }

    @Test
    void parsesValidBurpXmlReport() throws Exception {
        String rawReq = "GET /search?q=test HTTP/1.1\r\nHost: localhost";
        String encodedReq = Base64.getEncoder().encodeToString(rawReq.getBytes(StandardCharsets.UTF_8));
        Path file = tempDir.resolve("burp.xml");
        Files.writeString(file, """
                <?xml version="1.0"?>
                <issues burpVersion="2024.1">
                  <issue>
                    <serialNumber>101</serialNumber>
                    <type>2097408</type>
                    <name>Cross-site scripting (reflected)</name>
                    <host>http://localhost:3000</host>
                    <path>/search</path>
                    <location>/search [q parameter]</location>
                    <severity>High</severity>
                    <confidence>Certain</confidence>
                    <issueBackground>&lt;p&gt;Reflected XSS occurs when input is echoed.&lt;/p&gt;</issueBackground>
                    <remediationBackground>&lt;p&gt;Encode untrusted output.&lt;/p&gt;</remediationBackground>
                    <requestresponse>
                      <request base64="true">%s</request>
                    </requestresponse>
                  </issue>
                </issues>
                """.formatted(encodedReq), StandardCharsets.UTF_8);

        ReportParseOutcome outcome = burpParser.parse(file, DEFAULT_LIMITS);
        assertThat(outcome.status()).isEqualTo(ReportParsingStatus.PARSED);
        assertThat(outcome.findings()).hasSize(1);

        ParsedFindingDraft issue = outcome.findings().get(0);
        assertThat(issue.title()).isEqualTo("Cross-site scripting (reflected)");
        assertThat(issue.severity()).isEqualTo(FindingSeverity.HIGH);
        assertThat(issue.affectedAsset()).isEqualTo("http://localhost:3000/search");
        assertThat(issue.description()).contains("Reflected XSS occurs");
        assertThat(issue.recommendation()).contains("Encode untrusted output.");
        assertThat(issue.evidence()).contains("GET /search?q=test");
        assertThat(issue.externalFindingId()).isEqualTo("101");
    }

    @Test
    void parsesValidOpenVasXmlReport() throws Exception {
        Path file = tempDir.resolve("openvas.xml");
        Files.writeString(file, """
                <?xml version="1.0"?>
                <report id="rep-1">
                  <results>
                    <result id="res-1">
                      <name>Apache HTTP Server Path Traversal</name>
                      <host>192.168.56.10</host>
                      <port>80/tcp</port>
                      <nvt oid="1.3.6.1.4.1.25623.1.0.146816">
                        <name>Apache HTTP Server Path Traversal</name>
                        <family>Web Servers</family>
                        <cve>CVE-2021-41773</cve>
                        <tags>summary=Apache 2.4.49 is prone to path traversal.|solution=Update to 2.4.51 or later.</tags>
                      </nvt>
                      <threat>High</threat>
                      <severity>9.3</severity>
                      <description>Vulnerable version detected on port 80/tcp.</description>
                    </result>
                    <result id="res-2">
                      <name>TLS Weak Cipher Note</name>
                      <host>192.168.56.10</host>
                      <port>443/tcp</port>
                      <nvt oid="1.3.6.1.4.1.25623.1.0.100001">
                        <family>SSL and TLS</family>
                        <cve>NOCVE</cve>
                      </nvt>
                      <threat>Log</threat>
                      <severity>0.0</severity>
                      <description>Informational TLS note.</description>
                    </result>
                  </results>
                </report>
                """, StandardCharsets.UTF_8);

        ReportParseOutcome outcome = openVasParser.parse(file, DEFAULT_LIMITS);
        assertThat(outcome.status()).isEqualTo(ReportParsingStatus.PARSED);
        assertThat(outcome.findings()).hasSize(2);

        ParsedFindingDraft first = outcome.findings().get(0);
        assertThat(first.severity()).isEqualTo(FindingSeverity.CRITICAL);
        assertThat(first.cveId()).isEqualTo("CVE-2021-41773");
        assertThat(first.category()).isEqualTo("Web Servers");
        assertThat(first.recommendation()).contains("Update to 2.4.51");

        ParsedFindingDraft second = outcome.findings().get(1);
        assertThat(second.severity()).isEqualTo(FindingSeverity.INFORMATIONAL);
        assertThat(second.cveId()).isNull();
    }

    @Test
    void parsesSupportedSqlmapJsonAndIgnoresMetadataEntries() throws Exception {
        Path file = tempDir.resolve("sqlmap.json");
        Files.writeString(file, """
                {
                  "success": true,
                  "target": "http://localhost:3000/rest/products/search?q=test",
                  "data": [
                    {
                      "status": 1,
                      "type": 0,
                      "value": { "url": "http://localhost:3000/rest/products/search?q=test" }
                    },
                    {
                      "status": 1,
                      "type": 1,
                      "value": [
                        {
                          "place": "GET",
                          "parameter": "q",
                          "dbms": "SQLite",
                          "data": {
                            "1": {
                              "title": "AND boolean-based blind - WHERE or HAVING clause",
                              "payload": "q=test' AND 1234=1234 AND 'a'='a"
                            }
                          }
                        }
                      ]
                    }
                  ]
                }
                """, StandardCharsets.UTF_8);

        ReportParseOutcome outcome = sqlmapParser.parse(file, DEFAULT_LIMITS);
        assertThat(outcome.status()).isEqualTo(ReportParsingStatus.PARSED);
        assertThat(outcome.findings()).hasSize(1);

        ParsedFindingDraft sqli = outcome.findings().get(0);
        assertThat(sqli.title()).contains("SQL Injection (q)");
        assertThat(sqli.severity()).isEqualTo(FindingSeverity.HIGH);
        assertThat(sqli.evidence()).contains("SQLite").contains("1234=1234");
    }

    @Test
    void parsesSqlmapReportJsonArrayFormatAndIgnoresPassiveMetadata() throws Exception {
        Path file = tempDir.resolve("sqlmap-report-json.json");
        Files.writeString(file, """
                {
                  "success": true,
                  "data": [
                    {
                      "status": 1,
                      "type": 0,
                      "type_name": "TARGET",
                      "value": { "url": "http://127.0.0.1:8080/items?id=1" }
                    },
                    {
                      "status": 1,
                      "type": 2,
                      "type_name": "DBMS_FINGERPRINT",
                      "value": "MySQL 8.0"
                    },
                    {
                      "status": 1,
                      "type": 1,
                      "type_name": "TECHNIQUES",
                      "value": [
                        {
                          "place": "GET",
                          "parameter": "id",
                          "dbms": "MySQL",
                          "data": [
                            {
                              "technique": "boolean-based blind",
                              "title": "AND boolean-based blind - WHERE or HAVING clause",
                              "payload": "id=1 AND 4321=4321"
                            }
                          ]
                        },
                        {
                          "place": "GET",
                          "parameter": "empty_only"
                        }
                      ]
                    }
                  ],
                  "error": [],
                  "meta": {
                    "api_version": 1,
                    "sqlmap_version": "1.10.12.28#dev",
                    "url": "http://127.0.0.1:8080/items?id=1"
                  }
                }
                """, StandardCharsets.UTF_8);

        ReportParseOutcome outcome = sqlmapParser.parse(file, DEFAULT_LIMITS);
        assertThat(outcome.status()).isEqualTo(ReportParsingStatus.PARTIAL);
        assertThat(outcome.findings()).hasSize(1);

        ParsedFindingDraft draft = outcome.findings().get(0);
        assertThat(draft.title()).isEqualTo("SQL Injection (id): AND boolean-based blind - WHERE or HAVING clause");
        assertThat(draft.description()).contains("Requires manual analyst confirmation.");
        assertThat(draft.evidence()).contains("Technique: boolean-based blind").contains("id=1 AND 4321=4321");
        assertThat(draft.affectedAsset()).isEqualTo("http://127.0.0.1:8080/items?id=1 [GET id]");
    }

    @Test
    void handlesMalformedUnsupportedXxeIncompleteAndExcessiveLimitsSafely() throws Exception {
        // 1. Malformed XML
        Path malformedXml = tempDir.resolve("malformed.xml");
        Files.writeString(malformedXml, "<nmaprun><host></nmaprun>", StandardCharsets.UTF_8);
        assertThat(nmapParser.parse(malformedXml, DEFAULT_LIMITS).status()).isEqualTo(ReportParsingStatus.FAILED);

        // 2. Malformed JSON
        Path malformedJson = tempDir.resolve("malformed.json");
        Files.writeString(malformedJson, "{not valid json", StandardCharsets.UTF_8);
        assertThat(sqlmapParser.parse(malformedJson, DEFAULT_LIMITS).status()).isEqualTo(ReportParsingStatus.FAILED);

        // 3. Unsupported root XML & unrelated JSON
        Path wrongXml = tempDir.resolve("wrong-root.xml");
        Files.writeString(wrongXml, "<customReport><item/></customReport>", StandardCharsets.UTF_8);
        assertThat(burpParser.parse(wrongXml, DEFAULT_LIMITS).status()).isEqualTo(ReportParsingStatus.FAILED);

        Path wrongJson = tempDir.resolve("wrong.json");
        Files.writeString(wrongJson, "{\"unrelated\":\"structure\"}", StandardCharsets.UTF_8);
        assertThat(sqlmapParser.parse(wrongJson, DEFAULT_LIMITS).status()).isEqualTo(ReportParsingStatus.FAILED);

        // 4. XXE protection: secret file must NEVER be read or reflected
        Path secretFile = tempDir.resolve("xxe-secret.txt");
        Files.writeString(secretFile, "TOP_SECRET_XXE_MARKER", StandardCharsets.UTF_8);
        Path xxeXml = tempDir.resolve("xxe-burp.xml");
        Files.writeString(xxeXml, """
                <?xml version="1.0"?>
                <!DOCTYPE issues [ <!ENTITY secret SYSTEM "%s"> ]>
                <issues>
                  <issue>
                    <name>XXE Probe</name>
                    <host>http://localhost</host>
                    <severity>Low</severity>
                    <issueDetail>&secret;</issueDetail>
                  </issue>
                </issues>
                """.formatted(secretFile.toUri().toString()), StandardCharsets.UTF_8);
        ReportParseOutcome xxeOutcome = burpParser.parse(xxeXml, DEFAULT_LIMITS);
        for (ParsedFindingDraft d : xxeOutcome.findings()) {
            if (d.description() != null) {
                assertThat(d.description()).doesNotContain("TOP_SECRET_XXE_MARKER");
            }
            if (d.evidence() != null) {
                assertThat(d.evidence()).doesNotContain("TOP_SECRET_XXE_MARKER");
            }
        }

        // 5. Incomplete record + maxFindings + maxFieldLength bounds
        Path partialBurp = tempDir.resolve("partial-burp.xml");
        Files.writeString(partialBurp, """
                <issues>
                  <issue><severity>High</severity></issue>
                  <issue><name>Issue 1</name><host>http://localhost</host><severity>Medium</severity><issueDetail>%s</issueDetail></issue>
                  <issue><name>Issue 2</name><host>http://localhost</host><severity>Low</severity></issue>
                </issues>
                """.formatted("X".repeat(200)), StandardCharsets.UTF_8);
        ReportParseLimits tightLimits = new ReportParseLimits(1, 50, 50);
        ReportParseOutcome partialOutcome = burpParser.parse(partialBurp, tightLimits);
        assertThat(partialOutcome.status()).isEqualTo(ReportParsingStatus.PARTIAL);
        assertThat(partialOutcome.findings()).hasSize(1);
        assertThat(partialOutcome.findings().get(0).description().length()).isLessThanOrEqualTo(50);
    }
}
