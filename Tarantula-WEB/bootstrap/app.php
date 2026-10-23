<?php

use App\Http\Middleware\HandleInertiaRequests;
use App\Http\Middleware\SecurityHeaders;
use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Exceptions;
use Illuminate\Foundation\Configuration\Middleware;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        web: __DIR__.'/../routes/web.php',
        commands: __DIR__.'/../routes/console.php',
        health: '/up',
    )
    ->withMiddleware(function (Middleware $middleware): void {
        // Global (não só o grupo web): erros 404/419/429/503 também levam os cabeçalhos.
        $middleware->prepend(SecurityHeaders::class);
        $middleware->web(append: [HandleInertiaRequests::class]);
        // Senhas e segredos chegam ao SERVER exatamente como digitados: espaços nas pontas fazem parte da frase-senha.
        $middleware->trimStrings(except: ['*password*', '*secret*']);
    })
    ->withExceptions(function (Exceptions $exceptions): void {
        // Nada disto volta ao formulário por withInput(): senhas, códigos TOTP e segredos Base32.
        $exceptions->dontFlash([
            'password', 'password_confirmation', 'current_password', 'new_password', 'new_password_confirmation',
            'totp', 'current_totp', 'new_totp', 'totp_code', 'totp_secret_base32', 'new_secret_base32',
        ]);
    })->create();
