package com.websec.platform.service;

import com.websec.platform.entity.AssessmentTool;
import com.websec.platform.exception.InvalidReportException;
import org.springframework.stereotype.Component;
import org.xml.sax.Attributes;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;
import org.xml.sax.XMLReader;
import org.xml.sax.helpers.DefaultHandler;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonParser;
import tools.jackson.core.JsonToken;
import tools.jackson.core.json.JsonFactory;

import javax.xml.XMLConstants;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.parsers.SAXParser;
import javax.xml.parsers.SAXParserFactory;
import java.io.IOException;
import java.io.InputStream;
import java.io.StringReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Validates report extensions and inspects file signatures/structure safely on the server side.
 * Does not parse vulnerability findings or trust client-supplied MIME types.
 */
@Component
public class ReportContentValidator {

    private static final Map<AssessmentTool, Set<String>> ALLOWED_EXTENSIONS = Map.of(
            AssessmentTool.NMAP, Set.of("xml"),
            AssessmentTool.BURP_SUITE, Set.of("xml"),
            AssessmentTool.OPENVAS, Set.of("xml"),
            AssessmentTool.SQLMAP, Set.of("json"),
            AssessmentTool.WIRESHARK, Set.of("pcap", "pcapng")
    );

    private static final Map<String, String> SAFE_CONTENT_TYPES = Map.of(
            "xml", "application/xml",
            "json", "application/json",
            "pcap", "application/vnd.tcpdump.pcap",
            "pcapng", "application/x-pcapng"
    );

    private static final JsonFactory JSON_FACTORY = JsonFactory.builder().build();

    public String sanitizeOriginalFilename(String rawFilename) {
        if (rawFilename == null || rawFilename.isBlank()) {
            throw new InvalidReportException("Uploaded filename is missing.");
        }

        // Strip directory segments from both Windows and POSIX style paths
        String baseName = rawFilename.replace('\\', '/');
        int lastSlash = baseName.lastIndexOf('/');
        if (lastSlash >= 0) {
            baseName = baseName.substring(lastSlash + 1);
        }

        // Remove control characters, quotes, and path-like characters
        String cleaned = baseName
                .replaceAll("[\\p{Cntrl}\"'<>|*?:/\\\\]", "_")
                .trim();

        if (cleaned.isEmpty() || ".".equals(cleaned) || "..".equals(cleaned)) {
            throw new InvalidReportException("Uploaded filename is invalid.");
        }

        return cleaned.length() > 255 ? cleaned.substring(0, 255) : cleaned;
    }

    public String validateAndExtractExtension(AssessmentTool tool, String sanitizedFilename) {
        int lastDot = sanitizedFilename.lastIndexOf('.');
        if (lastDot <= 0 || lastDot == sanitizedFilename.length() - 1) {
            throw new InvalidReportException("Report file must include a supported file extension.");
        }

        String extension = sanitizedFilename.substring(lastDot + 1).toLowerCase(Locale.ROOT);
        Set<String> allowed = ALLOWED_EXTENSIONS.getOrDefault(tool, Set.of());
        if (!allowed.contains(extension)) {
            String allowedDisplay = String.join(", .", allowed);
            throw new InvalidReportException(
                    "Unsupported file extension '." + extension + "' for " + tool.getDisplayName()
                            + ". Allowed format(s): ." + allowedDisplay + ".");
        }
        return extension;
    }

    public String deriveSafeContentType(String extension) {
        return SAFE_CONTENT_TYPES.getOrDefault(extension, "application/octet-stream");
    }

    public void validateContent(Path stagedFile, String extension) {
        switch (extension) {
            case "xml" -> validateXml(stagedFile);
            case "json" -> validateJson(stagedFile);
            case "pcap" -> validatePcapSignature(stagedFile);
            case "pcapng" -> validatePcapngSignature(stagedFile);
            default -> throw new InvalidReportException("Unsupported report format: ." + extension);
        }
    }

    private void validateXml(Path stagedFile) {
        try {
            SAXParserFactory factory = SAXParserFactory.newInstance();
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
            factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
            factory.setXIncludeAware(false);
            factory.setNamespaceAware(true);

            SAXParser parser = factory.newSAXParser();
            XMLReader reader = parser.getXMLReader();
            // Never allow external DTD or entity resolution over filesystem or network
            reader.setEntityResolver((publicId, systemId) -> new InputSource(new StringReader("")));

            AtomicBoolean sawRootElement = new AtomicBoolean(false);
            reader.setContentHandler(new DefaultHandler() {
                @Override
                public void startElement(String uri, String localName, String qName, Attributes attributes) {
                    sawRootElement.set(true);
                }
            });

            try (InputStream in = Files.newInputStream(stagedFile)) {
                reader.parse(new InputSource(in));
            }

            if (!sawRootElement.get()) {
                throw new InvalidReportException("Uploaded XML file does not contain a root XML element.");
            }
        } catch (InvalidReportException ex) {
            throw ex;
        } catch (SAXException | ParserConfigurationException | IOException ex) {
            throw new InvalidReportException("Uploaded file is not valid XML: " + ex.getMessage());
        }
    }

    private void validateJson(Path stagedFile) {
        try (InputStream in = Files.newInputStream(stagedFile);
             JsonParser parser = JSON_FACTORY.createParser(in)) {
            JsonToken firstToken = parser.nextToken();
            if (firstToken != JsonToken.START_OBJECT && firstToken != JsonToken.START_ARRAY) {
                throw new InvalidReportException("Uploaded JSON report must contain a JSON object or array.");
            }
            while (parser.nextToken() != null) {
                // Stream through tokens to validate full JSON structure without building a DOM in memory
            }
        } catch (InvalidReportException ex) {
            throw ex;
        } catch (JacksonException | IOException ex) {
            throw new InvalidReportException("Uploaded file is not valid JSON.");
        }
    }

    private void validatePcapSignature(Path stagedFile) {
        byte[] header = readHeaderBytes(stagedFile, 24);
        if (header.length < 24) {
            throw new InvalidReportException("Uploaded file is too small to be a valid PCAP capture.");
        }

        int b0 = header[0] & 0xFF;
        int b1 = header[1] & 0xFF;
        int b2 = header[2] & 0xFF;
        int b3 = header[3] & 0xFF;

        boolean bigEndianMicro = (b0 == 0xA1 && b1 == 0xB2 && b2 == 0xC3 && b3 == 0xD4);
        boolean littleEndianMicro = (b0 == 0xD4 && b1 == 0xC3 && b2 == 0xB2 && b3 == 0xA1);
        boolean bigEndianNano = (b0 == 0xA1 && b1 == 0xB2 && b2 == 0x3C && b3 == 0x4D);
        boolean littleEndianNano = (b0 == 0x4D && b1 == 0x3C && b2 == 0xB2 && b3 == 0xA1);

        if (!bigEndianMicro && !littleEndianMicro && !bigEndianNano && !littleEndianNano) {
            throw new InvalidReportException("Uploaded file does not have a valid PCAP file signature.");
        }
    }

    private void validatePcapngSignature(Path stagedFile) {
        byte[] header = readHeaderBytes(stagedFile, 28);
        if (header.length < 28) {
            throw new InvalidReportException("Uploaded file is too small to be a valid PCAPNG capture.");
        }

        // Section Header Block (SHB) type must be 0x0A0D0D0A
        boolean validBlockType = (header[0] & 0xFF) == 0x0A
                && (header[1] & 0xFF) == 0x0D
                && (header[2] & 0xFF) == 0x0D
                && (header[3] & 0xFF) == 0x0A;

        // Byte-order magic at bytes 8..11 must be 0x1A2B3C4D or 0x4D3C2B1A
        int m0 = header[8] & 0xFF;
        int m1 = header[9] & 0xFF;
        int m2 = header[10] & 0xFF;
        int m3 = header[11] & 0xFF;
        boolean bigEndianMagic = (m0 == 0x1A && m1 == 0x2B && m2 == 0x3C && m3 == 0x4D);
        boolean littleEndianMagic = (m0 == 0x4D && m1 == 0x3C && m2 == 0x2B && m3 == 0x1A);

        if (!validBlockType || (!bigEndianMagic && !littleEndianMagic)) {
            throw new InvalidReportException("Uploaded file does not have a valid PCAPNG file signature.");
        }
    }

    private byte[] readHeaderBytes(Path file, int maxBytes) {
        try (InputStream in = Files.newInputStream(file)) {
            return in.readNBytes(maxBytes);
        } catch (IOException ex) {
            throw new InvalidReportException("Unable to inspect uploaded capture file.");
        }
    }
}
