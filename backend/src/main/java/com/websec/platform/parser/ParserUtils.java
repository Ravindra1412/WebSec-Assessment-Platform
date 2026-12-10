package com.websec.platform.parser;

import org.xml.sax.InputSource;
import org.xml.sax.SAXException;
import org.xml.sax.XMLReader;

import javax.xml.XMLConstants;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.parsers.SAXParser;
import javax.xml.parsers.SAXParserFactory;
import java.io.StringReader;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Shared safe XML, text normalization, and CVE extraction helpers for report parsers.
 */
public final class ParserUtils {

    private static final Pattern CVE_PATTERN = Pattern.compile("\\b(CVE-\\d{4}-\\d{4,})\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern HTML_BLOCK_TAG = Pattern.compile("(?i)</?(p|br|li|ul|ol|div|h[1-6])[^>]*>");
    private static final Pattern HTML_TAG = Pattern.compile("<[^>]+>");

    private ParserUtils() {
    }

    public static XMLReader createSecureXmlReader() throws ParserConfigurationException, SAXException {
        SAXParserFactory factory = SAXParserFactory.newInstance();
        factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
        factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
        factory.setXIncludeAware(false);
        factory.setNamespaceAware(true);

        SAXParser parser = factory.newSAXParser();
        XMLReader reader = parser.getXMLReader();
        reader.setEntityResolver((publicId, systemId) -> new InputSource(new StringReader("")));
        return reader;
    }

    public static String truncate(String value, int maxLength) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        if (trimmed.isEmpty()) {
            return null;
        }
        if (trimmed.length() <= maxLength) {
            return trimmed;
        }
        return trimmed.substring(0, Math.max(0, maxLength - 3)) + "...";
    }

    public static String stripHtml(String rawHtml) {
        if (rawHtml == null || rawHtml.isBlank()) {
            return null;
        }
        String withSpaces = HTML_BLOCK_TAG.matcher(rawHtml).replaceAll("\n");
        String stripped = HTML_TAG.matcher(withSpaces).replaceAll(" ");
        String unescaped = stripped
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&amp;", "&")
                .replace("&quot;", "\"")
                .replace("&#39;", "'")
                .replace("&nbsp;", " ");
        String collapsed = unescaped.replaceAll("[ \\t]+", " ").replaceAll("\\n{3,}", "\n\n").trim();
        return collapsed.isEmpty() ? null : collapsed;
    }

    public static String extractFirstCve(String text) {
        if (text == null || text.isBlank()) {
            return null;
        }
        Matcher matcher = CVE_PATTERN.matcher(text);
        if (matcher.find()) {
            return matcher.group(1).toUpperCase(Locale.ROOT);
        }
        return null;
    }

    public static String nonBlank(String primary, String fallback) {
        if (primary != null && !primary.isBlank()) {
            return primary.trim();
        }
        if (fallback != null && !fallback.isBlank()) {
            return fallback.trim();
        }
        return null;
    }
}
