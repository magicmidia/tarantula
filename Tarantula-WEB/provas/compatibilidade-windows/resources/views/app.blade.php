<!DOCTYPE html>
<html lang="pt-BR">
    <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <meta name="color-scheme" content="light dark">
        <title>Tarantula — prova WEB</title>
        @vite(['resources/css/app.css', 'resources/js/app.ts'])
        @inertiaHead
    </head>
    <body>
        @inertia
        <div id="probe-details" class="overlay hidden" role="dialog" aria-modal="true" aria-labelledby="probe-details-title" tabindex="-1">
            <div class="modal-content">
                <header class="modal-header">
                    <h3 id="probe-details-title" class="modal-title">Detalhes da prova</h3>
                    <button class="theme-button" type="button" aria-label="Fechar detalhes" data-probe-overlay-close="#probe-details">Fechar</button>
                </header>
                <div class="modal-body">
                    <p>A tela confirma a navegação Inertia e o comportamento do componente FlyonUI.</p>
                    <nav class="navigation" aria-label="Navegação com detalhes abertos">
                        <a class="nav-link" href="/probe?state=unavailable" data-probe-inertia>Ver indisponível com detalhes abertos</a>
                        <a class="nav-link" href="/probe?state=ready" data-probe-inertia>Voltar ao pronto com detalhes abertos</a>
                        <a class="nav-link" href="/probe/status" data-probe-inertia>Abrir status com detalhes abertos</a>
                    </nav>
                </div>
            </div>
        </div>
    </body>
</html>
