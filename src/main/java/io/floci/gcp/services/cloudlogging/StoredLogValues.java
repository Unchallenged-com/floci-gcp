package io.floci.gcp.services.cloudlogging;

import com.google.logging.type.LogSeverity;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.DateTimeException;
import java.time.Instant;
import java.util.Locale;

/**
 * Reads the severity, timestamp and log ID of a stored entry for listing and export. Writes check severities and
 * timestamps, but entries stored before they did can hold values that are neither, and the log ID of a log name is
 * not checked; such a value is read as a fallback instead of failing the whole list or export.
 */
final class StoredLogValues {

    private StoredLogValues() {}

    /**
     * The LogSeverity number of a stored severity: a level, in any case as the filter reads it, or a number, kept
     * since "The effect of using numeric values other than those listed is undefined"
     * (https://cloud.google.com/logging/docs/reference/v2/rest/v2/LogEntry#logseverity). Anything else is DEFAULT,
     * "The log entry has no assigned severity level".
     */
    static int severity(String stored) {
        if (stored == null) {
            return LogSeverity.DEFAULT_VALUE;
        }
        if (stored.matches("-?[0-9]{1,10}")) {
            try {
                return Integer.parseInt(stored);
            } catch (NumberFormatException outOfRange) {
                return LogSeverity.DEFAULT_VALUE;
            }
        }
        for (LogSeverity level : LogSeverity.values()) {
            if (level != LogSeverity.UNRECOGNIZED && level.name().equals(stored.toUpperCase(Locale.ROOT))) {
                return level.getNumber();
            }
        }
        return LogSeverity.DEFAULT_VALUE;
    }

    /** A stored RFC 3339 timestamp, or the epoch, where listing orders an entry whose timestamp is not one. */
    static Instant instant(String stored) {
        if (stored == null) {
            return Instant.EPOCH;
        }
        try {
            return Instant.parse(stored);
        } catch (DateTimeException unreadable) {
            return Instant.EPOCH;
        }
    }

    /**
     * The log ID of a log name, URL-decoded, or null when it has none or does not decode. "[LOG_ID] must be
     * URL-encoded within logName" (https://cloud.google.com/logging/docs/reference/v2/rest/v2/LogEntry), and URL
     * encoding keeps a literal plus sign, which {@link URLDecoder} would read as a space.
     */
    static String decodedLogId(String logName) {
        String encoded = encodedLogId(logName);
        if (encoded == null) {
            return null;
        }
        try {
            return URLDecoder.decode(encoded.replace("+", "%2B"), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException malformed) {
            return null;
        }
    }

    /**
     * The log ID of a log name as exports name it: URL-decoded, or as written when it does not decode, since the
     * reference does not say what Logging does with such a log name.
     */
    static String exportedLogId(String logName) {
        String decoded = decodedLogId(logName);
        if (decoded != null) {
            return decoded;
        }
        String encoded = encodedLogId(logName);
        return encoded != null ? encoded : logName;
    }

    private static String encodedLogId(String logName) {
        int marker = logName == null ? -1 : logName.indexOf("/logs/");
        return marker < 0 ? null : logName.substring(marker + "/logs/".length());
    }
}
