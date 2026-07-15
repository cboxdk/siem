<?php

declare(strict_types=1);

use Cbox\Siem\Support\CefEscaper;

it('escapes backslash and pipe in a header, but not equals', function (): void {
    expect(CefEscaper::header('a|b\\c=d'))->toBe('a\\|b\\\\c=d');
});

it('escapes backslash and equals in an extension value, but not pipe', function (): void {
    expect(CefEscaper::extensionValue('a|b\\c=d'))->toBe('a|b\\\\c\\=d');
});

it('escapes backslash before delimiters so nothing is double-escaped', function (): void {
    // A lone backslash must become exactly one escaped backslash, not interfere
    // with the pipe/equals escaping that follows it.
    expect(CefEscaper::header('\\|'))->toBe('\\\\\\|')
        ->and(CefEscaper::extensionValue('\\='))->toBe('\\\\\\=');
});

it('never emits a raw newline in a header (encodes CR/LF)', function (): void {
    $escaped = CefEscaper::header("line1\r\nline2");

    expect($escaped)->toBe('line1\\r\\nline2')
        ->and($escaped)->not->toContain("\n")
        ->and($escaped)->not->toContain("\r");
});

it('never emits a raw newline in an extension value (encodes CR/LF)', function (): void {
    $escaped = CefEscaper::extensionValue("line1\r\nline2");

    expect($escaped)->toBe('line1\\r\\nline2')
        ->and($escaped)->not->toContain("\n")
        ->and($escaped)->not->toContain("\r");
});
