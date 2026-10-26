<?php

namespace Tests;

use Illuminate\Foundation\Testing\TestCase as BaseTestCase;
use Illuminate\Http\Middleware\TrustProxies;
use Illuminate\Support\Env;
use Illuminate\Support\Facades\Http;

abstract class TestCase extends BaseTestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        // Chamada ao SERVER que o teste não simulou falha na hora (a WEB trata como SERVER fora), em vez de esperar a recusa de
        // conexão do sistema (~2 s por requisição no Windows). Só vale depois de um `Http::fake()`.
        Http::preventStrayRequests();
    }

    /**
     * Roda `$test` com variáveis de ambiente trocadas e a aplicação recriada: o caminho inteiro env -> config -> boot().
     * Troca $_ENV, $_SERVER e putenv (o leitor do Laravel consulta os três) e restaura tudo ao fim.
     *
     * @param  array<string,string>  $env
     */
    protected function withEnvironment(array $env, callable $test): void
    {
        $previous = [];
        foreach ($env as $name => $value) {
            $previous[$name] = [getenv($name), $_ENV[$name] ?? null, $_SERVER[$name] ?? null];
            putenv("$name=$value");
            $_ENV[$name] = $_SERVER[$name] = $value;
        }
        try {
            // Zera o repositório estático do Dotenv: ele deixa o .env sobrescrever o que ele mesmo já carregou (ex.: APP_URL).
            Env::enablePutenv();
            $this->refreshApplication();
            $this->withoutVite();
            $test();
        } finally {
            Env::enablePutenv();
            foreach ($previous as $name => [$process, $envValue, $serverValue]) {
                $process === false ? putenv($name) : putenv("$name=$process");
                $envValue === null ? $this->forget($_ENV, $name) : $_ENV[$name] = $envValue;
                $serverValue === null ? $this->forget($_SERVER, $name) : $_SERVER[$name] = $serverValue;
            }
            // Volta ao perfil de teste: o que vier depois do callback não deve rodar na aplicação trocada
            // (nem herdar os proxies confiáveis, que o middleware guarda em estado estático).
            TrustProxies::flushState();
            $this->refreshApplication();
            $this->withoutVite();
        }
    }

    private function forget(array &$bag, string $name): void
    {
        unset($bag[$name]);
    }

    /** Corpo da função `function nome(...) { ... }` de um componente Vue (fecha em `}` na coluna 0, ou numa linha só). */
    protected function vueFunction(string $file, string $name): string
    {
        $source = (string) file_get_contents(resource_path('js/'.$file));
        $name = preg_quote($name, '/');
        $found = preg_match('/^(?:async )?function '.$name.'\([^\n]*\{[^\n]*\}\s*$/m', $source, $match) || preg_match('/function '.$name.'\(.*?\n}/s', $source, $match);
        $this->assertTrue((bool) $found, "$name ausente em $file");

        return $match[0];
    }
}
