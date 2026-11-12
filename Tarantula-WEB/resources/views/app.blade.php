<!DOCTYPE html>
<html lang="pt-BR" data-theme="light" data-density="confortavel">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <meta name="color-scheme" content="light dark">
        <meta name="csrf-token" content="{{ csrf_token() }}">
        {{-- Nonce da CSP (SecurityHeaders): o Inertia e o xterm o leem para os <style> que criam por código. --}}
        <meta property="csp-nonce" nonce="{{ Vite::cspNonce() }}">
        <title>Tarantula — Network Config Manager</title>
        {{-- Tema e densidade salvos são aplicados antes da primeira pintura (sem flash). Falha de storage mantém os padrões acima. --}}
        <script nonce="{{ Vite::cspNonce() }}">
            try {
                var root = document.documentElement;
                if (localStorage.getItem('tarantula-theme') === 'dark') root.dataset.theme = 'dark';
                if (localStorage.getItem('tarantula-density') === 'compact') root.dataset.density = 'compact';
            } catch (e) {}
        </script>
        @vite(['resources/css/app.css', 'resources/js/app.ts'])
        @inertiaHead
    </head>
    <body>
        {{-- No lugar do @inertia: o JSON da página sai com os escapes HEX (App\Support\PageJson); um texto com "<!--<script>" não engole a página. --}}
        @pageData
    </body>
</html>
