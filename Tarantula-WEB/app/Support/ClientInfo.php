<?php

namespace App\Support;

/**
 * Texto do cabeçalho `X-Client-Info` do login (01R-T3): só navegador, versão principal e sistema, em ASCII curto.
 * O SERVER o guarda com a sessão apenas para a pessoa reconhecê-la na lista; é informativo e não verificado, então
 * nada do User-Agent além destes rótulos (nem IP, nem tokens) é repassado.
 */
final class ClientInfo
{
    /** Ordem importa: Edge e Opera também dizem "Chrome"; Chrome também diz "Safari". */
    private const BROWSERS = [
        'Edge' => '/\bEdg(?:e|A|iOS)?\/(\d+)/',
        'Opera' => '/\bOPR\/(\d+)/',
        'Firefox' => '/\bFirefox\/(\d+)/',
        'Chrome' => '/\b(?:Chrome|CriOS)\/(\d+)/',
        'Safari' => '/\bVersion\/(\d+)[^)]*\bSafari\//',
    ];

    /** Android e iOS dizem também "Linux" e "Mac OS X". */
    private const SYSTEMS = [
        'Windows' => '/Windows NT/',
        'Android' => '/Android/',
        'iOS' => '/iPhone|iPad|iPod/',
        'macOS' => '/Macintosh|Mac OS X/',
        'ChromeOS' => '/CrOS/',
        'Linux' => '/Linux|X11/',
    ];

    public static function fromUserAgent(?string $userAgent): ?string
    {
        if ($userAgent === null || $userAgent === '') {
            return null;
        }
        $browser = null;
        foreach (self::BROWSERS as $name => $pattern) {
            if (preg_match($pattern, $userAgent, $match) === 1) {
                $browser = $name.' '.$match[1];
                break;
            }
        }
        if ($browser === null) {
            return null;
        }
        foreach (self::SYSTEMS as $name => $pattern) {
            if (preg_match($pattern, $userAgent) === 1) {
                return $browser.' em '.$name;
            }
        }

        return $browser;
    }
}
