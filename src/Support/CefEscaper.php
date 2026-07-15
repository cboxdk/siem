<?php

declare(strict_types=1);

namespace Cbox\Siem\Support;

/**
 * The CEF escaping rules, isolated and tested on their own because they are the
 * security-critical surface of the CEF formatter. A CEF record is a single line
 * with a pipe-delimited header and a `key=value` extension:
 *
 *     CEF:0|Vendor|Product|Version|SignatureId|Name|Severity|key=value key2=value2
 *
 * Two escaping contexts, per the ArcSight CEF specification:
 *
 * - **Header fields** — the pipe `|` is the field delimiter and the backslash
 *   `\` is the escape character, so both are escaped (`\|`, `\\`). `=` is *not*
 *   special in the header and is left alone.
 * - **Extension values** — fields are separated by ` <key>=`, so within a value
 *   the `=` and the backslash `\` are escaped (`\=`, `\\`). The `|` is *not*
 *   special in the extension and is left alone.
 *
 * In **both** contexts a raw carriage return or line feed is escaped to its
 * literal `\r` / `\n` form. This is the injection-critical rule: a CEF record is
 * one line over syslog, so an un-neutralized newline embedded in any field would
 * terminate the record and let attacker-controlled text be parsed as a *second*
 * forged CEF/syslog event. No method here ever emits a raw 0x0A or 0x0D.
 */
final class CefEscaper
{
    /**
     * Escape a value for use in a CEF **header** field (vendor, product, version,
     * signature id, name). Escapes `\` and `|`, and neutralizes newlines.
     */
    public static function header(string $value): string
    {
        // Backslash first, so the escapes we introduce below are not re-escaped.
        $value = str_replace('\\', '\\\\', $value);
        $value = str_replace('|', '\\|', $value);

        return self::neutralizeNewlines($value);
    }

    /**
     * Escape a value for use in a CEF **extension** value. Escapes `\` and `=`,
     * and neutralizes newlines.
     */
    public static function extensionValue(string $value): string
    {
        // Backslash first, so the escapes we introduce below are not re-escaped.
        $value = str_replace('\\', '\\\\', $value);
        $value = str_replace('=', '\\=', $value);

        return self::neutralizeNewlines($value);
    }

    /**
     * Replace raw CR/LF with their two-character literal escapes so no field can
     * inject a record boundary. Runs after backslash-escaping, so the backslash
     * introduced here is intentional and final.
     */
    private static function neutralizeNewlines(string $value): string
    {
        return str_replace(["\r", "\n"], ['\\r', '\\n'], $value);
    }
}
