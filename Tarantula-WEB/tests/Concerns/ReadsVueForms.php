<?php

namespace Tests\Concerns;

/**
 * Leitura dos formulários do código Vue para os testes de contrato Vue -> PHP (lição de A1/A2: o corpo que o componente
 * REALMENTE envia tem de ser aceito pelo PHP). Mesma técnica de VueContractTest, em um trait para a trilha W1.
 */
trait ReadsVueForms
{
    /** Chaves do N-ésimo `useForm({...})` do componente (primeiro nível), em ordem alfabética. */
    protected function vueFormKeys(string $file, int $nth = 0): array
    {
        $source = (string) file_get_contents(resource_path('js/'.$file));
        $offset = 0;
        for ($i = 0; $i <= $nth; $i++) {
            $start = strpos($source, 'useForm({', $offset);
            $this->assertNotFalse($start, "useForm #$nth ausente em $file");
            $offset = $start + 9;
        }
        $depth = 1;
        $body = '';
        for ($i = $offset; $i < strlen($source) && $depth > 0; $i++) {
            $char = $source[$i];
            $depth += match ($char) {
                '{', '(', '[' => 1, '}', ')', ']' => -1, default => 0
            };
            if ($depth > 0) {
                $body .= $char;
            }
        }
        $keys = [];
        $level = 0;
        $piece = '';
        foreach (str_split($body.',') as $char) {
            $level += match ($char) {
                '{', '(', '[' => 1, '}', ')', ']' => -1, default => 0
            };
            if ($char === ',' && $level === 0) {
                if (preg_match('/^\s*(\w+)\s*:/', $piece, $match)) {
                    $keys[] = $match[1];
                }
                $piece = '';
            } else {
                $piece .= $char;
            }
        }
        sort($keys);

        return $keys;
    }

    /** O corpo do formulário do teste tem as MESMAS chaves do `useForm` do componente. */
    protected function assertSameKeysAsVue(array $payload, string $file, int $nth = 0): void
    {
        $actual = array_keys($payload);
        sort($actual);
        $this->assertSame($this->vueFormKeys($file, $nth), $actual, "O payload do teste diverge do useForm #$nth de $file");
    }

    /** Envia como o Inertia envia (JSON + X-Inertia), com a sessão do SERVER. */
    protected function inertiaRequest(string $method, string $uri, array $payload, string $token)
    {
        return $this->withSession(['server_token' => $token])
            ->json($method, $uri, $payload, ['X-Inertia' => 'true', 'X-Requested-With' => 'XMLHttpRequest', 'Accept' => 'text/html, application/xhtml+xml']);
    }
}
