<?php

namespace App\Support;

/**
 * O JSON da página do Inertia dentro de `<script type="application/json">` (diretiva `@pageData`, revisão do Sênior B6). O `@inertia` padrão
 * usa `json_encode($page)` sem as opções HEX: um texto vindo do equipamento ou do SERVER com `<!--<script>` colocaria o analisador de HTML
 * no estado "script data double escaped", em que o `</script>` que fecha o bloco não fecha, e o resto da página seria engolido. Com
 * `JSON_HEX_TAG|JSON_HEX_AMP|JSON_HEX_APOS|JSON_HEX_QUOT` nenhum `<`, `>`, `&`, `'` ou `"` de DADO sai literal (a estrutura do JSON mantém as
 * aspas); o cliente do Inertia lê o texto do bloco com `JSON.parse`, que desfaz os escapes. Falha de codificação é erro (500), nunca página vazia.
 */
final class PageJson
{
    public const FLAGS = JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_THROW_ON_ERROR;

    /** @param  array<string,mixed>  $page */
    public static function encode(array $page): string
    {
        return json_encode($page, self::FLAGS);
    }

    /** O marcador raiz do Inertia 3 (`<script data-page>` + `<div id="app">`), sem o ramo de SSR (desligado em `config/inertia.php`). */
    public static function markup(): string
    {
        return '<script data-page="app" type="application/json"><?php echo \\'.self::class.'::encode($page); ?></script><div id="app"></div>';
    }
}
