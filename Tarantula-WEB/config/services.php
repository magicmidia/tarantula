<?php

return [

    /*
    |--------------------------------------------------------------------------
    | Third Party Services
    |--------------------------------------------------------------------------
    |
    | This file is for storing the credentials for third party services such
    | as Mailgun, Postmark, AWS and more. This file provides the de facto
    | location for this type of information, allowing packages to have
    | a conventional file to locate the various service credentials.
    |
    */

    'postmark' => [
        'key' => env('POSTMARK_API_KEY'),
    ],

    'resend' => [
        'key' => env('RESEND_API_KEY'),
    ],

    'ses' => [
        'key' => env('AWS_ACCESS_KEY_ID'),
        'secret' => env('AWS_SECRET_ACCESS_KEY'),
        'region' => env('AWS_DEFAULT_REGION', 'us-east-1'),
    ],

    'slack' => [
        'notifications' => [
            'bot_user_oauth_token' => env('SLACK_BOT_USER_OAUTH_TOKEN'),
            'channel' => env('SLACK_BOT_USER_DEFAULT_CHANNEL'),
        ],
    ],

    'tarantula' => [
        'url' => env('TARANTULA_SERVER_URL', 'http://127.0.0.1:8080'),
        // Segundos. A chamada comum é curta; login, criar conta e trocar senha/TOTP esperam o Argon2id do SERVER.
        'timeout' => (int) env('TARANTULA_SERVER_TIMEOUT', 5),
        'slow_timeout' => (int) env('TARANTULA_SERVER_SLOW_TIMEOUT', 20),
        // Limites de POST /login (DEC-101), provisórios até os rate limits do G2. O bloqueio por conta é do SERVER.
        'login_per_user_per_minute' => (int) env('LOGIN_THROTTLE_PER_USER', 5),
        'login_per_ip_per_minute' => (int) env('LOGIN_THROTTLE_PER_IP', 20),
        // Proxies confiáveis (IPs/CIDR, separados por vírgula; `*` só se escrito). Vazio = nenhum: X-Forwarded-* é ignorado.
        'trusted_proxies' => env('TRUSTED_PROXIES'),
        // Cabeçalhos X-Forwarded-* aceitos desses proxies (FOR,HOST,PORT,PROTO,PREFIX). Padrão FOR,PORT,PROTO: Host e Prefix
        // só por configuração explícita, para um cliente não escolher o host das URLs geradas.
        'trusted_proxy_headers' => env('TRUSTED_PROXY_HEADERS'),
    ],

];
