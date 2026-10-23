<?php

namespace Tests\Unit;

use App\Support\ClientInfo;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * `X-Client-Info` (01R-T3): texto curto e ASCII que ajuda a pessoa a reconhecer a sessão na lista. Só navegador e
 * sistema; nunca o User-Agent inteiro, endereço IP ou qualquer identificador.
 */
class ClientInfoTest extends TestCase
{
    public static function agents(): array
    {
        return [
            'firefox no windows' => ['Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:130.0) Gecko/20100101 Firefox/130.0', 'Firefox 130 em Windows'],
            'chrome no linux' => ['Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36', 'Chrome 126 em Linux'],
            'edge vence chrome' => ['Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 Edg/126.0.2592.87', 'Edge 126 em Windows'],
            'safari no mac' => ['Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15', 'Safari 17 em macOS'],
            'chrome no android vence linux' => ['Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36', 'Chrome 126 em Android'],
            'safari no iphone' => ['Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1', 'Safari 17 em iOS'],
        ];
    }

    #[DataProvider('agents')]
    public function test_it_reports_only_browser_and_system(string $userAgent, string $expected): void
    {
        $this->assertSame($expected, ClientInfo::fromUserAgent($userAgent));
    }

    public function test_it_reports_nothing_when_the_agent_is_missing_or_unrecognized(): void
    {
        $this->assertNull(ClientInfo::fromUserAgent(null));
        $this->assertNull(ClientInfo::fromUserAgent(''));
        $this->assertNull(ClientInfo::fromUserAgent('curl/8.5.0'));
    }

    public function test_the_value_is_short_printable_ascii_and_carries_no_identifier(): void
    {
        $hostile = "Mozilla/5.0 (Windows NT 10.0; \u{0}token=abc123; 10.1.2.3) Firefox/130.0\r\nX-Injected: 1 \u{202E}";
        $value = ClientInfo::fromUserAgent($hostile);

        $this->assertSame('Firefox 130 em Windows', $value);
        $this->assertMatchesRegularExpression('/^[\x20-\x7E]{1,200}$/D', (string) $value);
        $this->assertStringNotContainsString('10.1.2.3', (string) $value);
        $this->assertStringNotContainsString('token', (string) $value);
    }
}
