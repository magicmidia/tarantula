<?php

return [
    'pages' => [
        'ensure_pages_exist' => true,
        'paths' => [resource_path('js')],
        'extensions' => ['js', 'jsx', 'ts', 'tsx', 'vue'],
    ],
    'testing' => ['ensure_pages_exist' => true],
    'expose_shared_prop_keys' => true,
    'ssr' => ['enabled' => false],
    'history' => ['encrypt' => false],
];
