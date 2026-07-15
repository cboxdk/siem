<?php

declare(strict_types=1);

use Cbox\Siem\Formatters\CefFormatter;
use Cbox\Siem\Tests\Fixtures\SiemEventFixture;

/**
 * Reverse the CEF header escaping so a parsed field can be compared to the
 * original input (`\\` -> `\`, `\|` -> `|`, `\=` -> `=`, `\r`/`\n` -> CR/LF).
 */
function cefUnescape(string $value): string
{
    return (string) preg_replace_callback(
        '/\\\\(.)/',
        static fn (array $m): string => match ($m[1]) {
            'n' => "\n",
            'r' => "\r",
            default => $m[1],
        },
        $value,
    );
}

it('produces the documented header for a full event', function (): void {
    $cef = (new CefFormatter)->format(SiemEventFixture::full());

    expect($cef)->toStartWith('CEF:0|Cbox|SIEM|0.1.0|user-login|User 42 signed in|5|')
        ->and($cef)->toContain('suser=42')
        ->and($cef)->toContain('actorType=user')
        ->and($cef)->toContain('targetType=session')
        ->and($cef)->toContain('targetId=sess_9')
        ->and($cef)->toContain('src=203.0.113.7')
        ->and($cef)->toContain('cat=authentication')
        ->and($cef)->toContain('outcome=success')
        ->and($cef)->toContain('cbox_method=password')
        ->and($cef)->toContain('cbox_mfa=true');
});

it('maps severity to the CEF 0-10 header slot', function (): void {
    // Fixture::full() uses Severity::Medium -> 5.
    $cef = (new CefFormatter)->format(SiemEventFixture::full());
    $header = explode('|', $cef);

    expect($header[6])->toBe('5');
});

/**
 * The mandatory adversarial escaping proof. The event's action, message, and a
 * context value each contain `|`, `=`, `\`, and a CR/LF. The output must be
 * escaped so that (a) no unescaped `|` forges a header field, (b) no unescaped
 * `=` forges an extension key, and (c) no raw newline injects a second record.
 */
it('escapes an injection attempt to the exact documented output', function (): void {
    $event = SiemEventFixture::cefInjection();
    $cef = (new CefFormatter)->format($event);

    $rt = $event->occurredAt->format('Uv');
    $headerEscaped = 'a\\|b=c\\\\d\\r\\nfoo=bar';       // header: escape \ | and CR/LF, NOT =
    $extEscaped = 'a|b\\=c\\\\d\\r\\nfoo\\=bar';        // extension: escape \ = and CR/LF, NOT |

    $expected = "CEF:0|Cbox|SIEM|0.1.0|{$headerEscaped}|{$headerEscaped}|10|"
        ."rt={$rt} cat=threat act={$extEscaped} outcome=failure externalId=evt_inj "
        ."msg={$extEscaped} cbox_note={$extEscaped}";

    expect($cef)->toBe($expected);
});

it('keeps the parsed field count stable under an injection attempt', function (): void {
    $event = SiemEventFixture::cefInjection();
    $cef = (new CefFormatter)->format($event);

    // (c) No raw newline: the record is a single syslog line.
    expect($cef)->not->toContain("\n")->and($cef)->not->toContain("\r");

    // Split into the 7 header fields + 1 raw extension, on *unescaped* pipes only.
    $fields = preg_split('/(?<!\\\\)\|/', $cef, 8);

    expect($fields)->toBeArray()->toHaveCount(8);
    /** @var list<string> $fields */
    // (a) The attacker's `|` did not shift the header: severity is still slot 6,
    //     and the signature/name fields round-trip back to the original payload.
    expect($fields[0])->toBe('CEF:0')
        ->and($fields[6])->toBe('10')
        ->and(cefUnescape($fields[4]))->toBe($event->action)
        ->and(cefUnescape($fields[5]))->toBe($event->message);

    // (b) The extension still parses to exactly the 7 keys we emitted — the
    //     injected `foo=bar` did not become an 8th key.
    $keys = array_map(
        static fn (string $token): string => explode('=', $token, 2)[0],
        explode(' ', $fields[7]),
    );

    expect($keys)->toBe(['rt', 'cat', 'act', 'outcome', 'externalId', 'msg', 'cbox_note']);
});

it('is configurable in vendor, product, and version', function (): void {
    $cef = (new CefFormatter('Acme', 'Guard', '2.3'))->format(SiemEventFixture::minimal());

    expect($cef)->toStartWith('CEF:0|Acme|Guard|2.3|config-changed|config-changed|');
});

it('reports its name and content type', function (): void {
    $formatter = new CefFormatter;

    expect($formatter->name())->toBe('cef')
        ->and($formatter->contentType())->toBe('text/plain');
});
