<!DOCTYPE html>
<html lang="pt-BR" data-theme="light" data-density="confortavel">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <meta name="color-scheme" content="light dark">
        <title>@yield('title') — Tarantula</title>
        <script nonce="{{ Vite::cspNonce() }}">
            try {
                var root = document.documentElement;
                if (localStorage.getItem('tarantula-theme') === 'dark') root.dataset.theme = 'dark';
                if (localStorage.getItem('tarantula-density') === 'compact') root.dataset.density = 'compact';
            } catch (e) {}
        </script>
        @vite(['resources/css/app.css'])
    </head>
    <body>
        <main class="error-page">
            <section class="panel error-panel" role="alert" aria-labelledby="error-title">
                <span class="mono error-code">@yield('code')</span>
                <h1 id="error-title" class="panel-title">@yield('title')</h1>
                <p class="panel-desc">@yield('message')</p>
                <a class="ui-btn ui-btn-primary ui-btn-lg" href="/">Voltar ao início</a>
            </section>
        </main>
    </body>
</html>
