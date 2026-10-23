<?php

return [
    'pages' => [
        'ensure_pages_exist' => true,
        'paths' => [resource_path('js/Pages')],
        'extensions' => ['js', 'jsx', 'ts', 'tsx', 'vue'],
    ],
    'testing' => ['ensure_pages_exist' => true],
    'expose_shared_prop_keys' => true,
    'ssr' => ['enabled' => false],
    // DEC-104: em produção (HTTPS obrigatório) o estado de página guardado no histórico do navegador é cifrado e o
    // logout/expiração o descartam (Inertia::clearHistory()). Fora dela fica desligado: a cifra usa crypto.subtle,
    // que só existe em contexto seguro, e o desenvolvimento pode rodar em HTTP.
    'history' => ['encrypt' => env('APP_ENV') === 'production'],
];
