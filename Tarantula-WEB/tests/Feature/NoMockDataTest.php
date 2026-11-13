<?php

namespace Tests\Feature;

use App\Http\Middleware\HandleInertiaRequests;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * Guarda 07-T13 (roadmap 5.2, DEC-113): nenhum marcador de "ainda não existe" nem dado do mockup no código do produto, e nenhuma
 * página Inertia devolve valor fixo: tudo que aparece vem do SERVER (ServerApi falso com valores sentinela).
 *
 * Três camadas: (1) varredura estática de resources/js, resources/views, app, lang, routes e config; (2) censo de rotas, que
 * abre toda página Inertia (GET) com um SERVER que responde "vazio" e confere o JSON de props; (3) sentinelas, que provam que o
 * número e o nome renderizados são os da API. A varredura tem controle positivo (planta o proibido e exige que seja acusado) e
 * a lista de exceções é curta, justificada e conferida contra obsolescência (exceção sem ocorrência falha).
 */
class NoMockDataTest extends TestCase
{
    private const TOKEN = 'no-mock-data-token-0123456789abcdef0123456789abcdef0123456789abcdef';

    /** Marcadores de funcionalidade futura ou texto de enchimento: nome => regex. */
    private const MARKERS = [
        'em breve' => '/em breve/iu',
        'coming soon' => '/coming soon/i',
        'TODO' => '/\bTODO\b/',
        'FIXME' => '/\bFIXME\b/',
        'lorem ipsum' => '/\blorem ipsum\b|\bdolor sit amet\b/i',
        'aria-disabled' => '/aria-disabled="true"/',
    ];

    /**
     * Literais do mockup `Tarantula App.dc.html` (nomes, ativos, pessoas, políticas e números de demonstração), na fonte única
     * tests/e2e/support/mockup-literals.json (o guarda E2E lê o mesmo arquivo). A WEB nunca os tem: toda ocorrência no produto é
     * dado fictício. Cada um existe no mockup (conferido por test_the_blocked_list_is_still_in_the_mockup).
     *
     * @return list<string>
     */
    private static function mockupLiterals(): array
    {
        return json_decode((string) file_get_contents(__DIR__.'/../e2e/support/mockup-literals.json'), true, 512, JSON_THROW_ON_ERROR);
    }

    /**
     * Exceções conhecidas: [sufixo do arquivo, marcador, motivo]. Cada uma é dívida declarada, não permissão: some quando o item é
     * corrigido (a exceção sem ocorrência falha o teste). Dono da correção: Gerente.
     */
    private const KNOWN_DEBT = [
        // Vazia desde a busca global real (07-T15, DEC-134): a exceção do "Buscar (em breve)" saiu.
    ];

    /** aria-disabled que não é "Em breve": item de Configurações que depende de organização escolhida (selo "Selecione" e dica). */
    private const KNOWN_DISABLED = [
        ['resources/js/Components/SettingsLayout.vue', 'aria-disabled', 'seção por organização sem organização ativa: o selo diz "Selecione" e a dica diz o que fazer; não é promessa futura'],
    ];

    private const ROOTS = ['resources/js', 'resources/views', 'app', 'lang', 'routes', 'config'];

    // ---------------------------------------------------------------- varredura estática

    /** @return list<array{string,string,int}> [arquivo relativo, nome do marcador/literal, linha] */
    private function scan(string $base, array $roots): array
    {
        $found = [];
        $literals = self::mockupLiterals();
        foreach ($roots as $root) {
            if (! is_dir($base.'/'.$root)) {
                continue;
            }
            $files = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($base.'/'.$root, \FilesystemIterator::SKIP_DOTS));
            foreach ($files as $file) {
                if (! preg_match('/\.(vue|ts|js|php|json|html)$/', $file->getFilename())) {
                    continue;
                }
                $relative = str_replace('\\', '/', substr($file->getPathname(), strlen($base) + 1));
                foreach (preg_split('/\R/u', (string) file_get_contents($file->getPathname())) as $index => $line) {
                    foreach (self::MARKERS as $name => $regex) {
                        if (preg_match($regex, $line) === 1) {
                            $found[] = [$relative, $name, $index + 1];
                        }
                    }
                    foreach ($literals as $literal) {
                        if (str_contains($line, $literal)) {
                            $found[] = [$relative, $literal, $index + 1];
                        }
                    }
                }
            }
        }

        return $found;
    }

    /** Ocorrências que não são exceção declarada. */
    private function violations(array $found): array
    {
        $allowed = array_merge(self::KNOWN_DEBT, self::KNOWN_DISABLED);

        return array_values(array_filter($found, function (array $hit) use ($allowed): bool {
            foreach ($allowed as [$suffix, $name]) {
                if ($hit[1] === $name && str_ends_with($hit[0], $suffix)) {
                    return false;
                }
            }

            return true;
        }));
    }

    public function test_the_product_sources_carry_no_placeholder_marker_and_no_mockup_data(): void
    {
        $violations = $this->violations($this->scan(base_path(), self::ROOTS));

        $this->assertSame([], $violations, 'Marcador de "em breve"/dado fictício no produto (arquivo, marcador, linha): '.json_encode($violations, JSON_UNESCAPED_UNICODE));
    }

    public function test_every_declared_exception_still_has_an_occurrence(): void
    {
        $found = $this->scan(base_path(), self::ROOTS);
        foreach (array_merge(self::KNOWN_DEBT, self::KNOWN_DISABLED) as [$suffix, $name, $reason]) {
            $hits = array_filter($found, fn (array $hit): bool => $hit[1] === $name && str_ends_with($hit[0], $suffix));
            $this->assertNotEmpty($hits, "Exceção obsoleta (o item foi corrigido: apague a exceção): $suffix / $name / $reason");
        }
    }

    public function test_the_exception_lists_stay_short(): void
    {
        $this->assertLessThanOrEqual(4, count(self::KNOWN_DEBT) + count(self::KNOWN_DISABLED));
    }

    public function test_the_blocked_list_is_still_in_the_mockup(): void
    {
        $path = base_path('../docs/referencias/mockups/Tarantula App.dc.html');
        if (! is_file($path)) {
            $this->markTestSkipped('Mockup ausente (execução fora do repositório): a lista não pôde ser conferida.');
        }
        $mockup = (string) file_get_contents($path);
        foreach (self::mockupLiterals() as $literal) {
            $this->assertStringContainsString($literal, $mockup, "Literal bloqueado que não está mais no mockup (lista obsoleta): $literal");
        }
    }

    /** Controle positivo: o guarda acusa o que é plantado e deixa passar o que é limpo (senão ele passaria por erro de montagem). */
    public function test_the_scanner_flags_planted_text_and_passes_clean_text(): void
    {
        $dir = sys_get_temp_dir().'/nomock-'.bin2hex(random_bytes(4));
        mkdir($dir.'/resources/js', 0777, true);
        try {
            file_put_contents($dir.'/resources/js/Planted.vue', "<template>\n<p>Em breve</p>\n<p>Coming Soon</p>\n<!-- TODO ligar -->\n<p>Lorem ipsum dolor</p>\n<p>core-sw-01 e Ana Souza</p>\n<a aria-disabled=\"true\">x</a>\n</template>\n");
            file_put_contents($dir.'/resources/js/Clean.vue', "<template>\n<p>Nenhum dispositivo cadastrado.</p>\n<button type=\"button\" @click=\"go\">Ir</button>\n</template>\n");

            $found = $this->scan($dir, ['resources/js']);
            $names = array_map(fn (array $hit): string => $hit[1], array_filter($found, fn (array $hit): bool => str_ends_with($hit[0], 'Planted.vue')));

            foreach (['em breve', 'coming soon', 'TODO', 'lorem ipsum', 'core-sw-01', 'Ana Souza', 'aria-disabled'] as $expected) {
                $this->assertContains($expected, $names, "O guarda não acusou o texto plantado: $expected");
            }
            $this->assertSame([], array_filter($found, fn (array $hit): bool => str_ends_with($hit[0], 'Clean.vue')), 'O guarda acusou texto limpo');
        } finally {
            array_map('unlink', glob($dir.'/resources/js/*'));
            rmdir($dir.'/resources/js');
            rmdir($dir.'/resources');
            rmdir($dir);
        }
    }

    /** A exceção vale só para o arquivo e o marcador declarados: o mesmo texto em outro arquivo, ou outro marcador no arquivo da exceção, é violação. */
    public function test_a_declared_exception_covers_only_its_own_file_and_marker(): void
    {
        $dir = sys_get_temp_dir().'/nomock-exc-'.bin2hex(random_bytes(4));
        mkdir($dir.'/resources/js/Components', 0777, true);
        mkdir($dir.'/resources/js/Pages', 0777, true);
        try {
            // A única exceção que resta (KNOWN_DISABLED): aria-disabled em SettingsLayout.vue.
            file_put_contents($dir.'/resources/js/Components/SettingsLayout.vue', '<a aria-disabled="true">x</a>');
            file_put_contents($dir.'/resources/js/Pages/Other.vue', '<a aria-disabled="true">x</a>');
            $this->assertSame([['resources/js/Pages/Other.vue', 'aria-disabled', 1]], $this->violations($this->scan($dir, ['resources/js'])), 'Só o arquivo da exceção pode ter o marcador');

            file_put_contents($dir.'/resources/js/Components/SettingsLayout.vue', '<p>Em breve</p><p>core-sw-01</p>');
            $names = array_map(fn (array $hit): string => $hit[1], $this->violations($this->scan($dir, ['resources/js'])));
            $this->assertContains('em breve', $names, 'A exceção de aria-disabled não cobre "em breve" no mesmo arquivo');
            $this->assertContains('core-sw-01', $names, 'A exceção de aria-disabled não cobre dado do mockup no mesmo arquivo');
        } finally {
            array_map('unlink', glob($dir.'/resources/js/*/*'));
            rmdir($dir.'/resources/js/Components');
            rmdir($dir.'/resources/js/Pages');
            rmdir($dir.'/resources/js');
            rmdir($dir.'/resources');
            rmdir($dir);
        }
    }

    /** A busca global é real (07-T15): sem exceção de "em breve" e sem o rótulo antigo no campo do topo. */
    public function test_the_global_search_has_no_exception_and_no_coming_soon_label(): void
    {
        $this->assertSame([], self::KNOWN_DEBT, 'A lista de dívidas de "em breve" ficou vazia com a busca real: não reabra sem decisão');
        $layout = (string) file_get_contents(resource_path('js/Components/AppLayout.vue'));
        $this->assertStringNotContainsString('em breve', mb_strtolower($layout));
        $this->assertStringContainsString('<GlobalSearch', $layout);
    }

    /** Botão inerte: type="button" sem @click/v-on/v-bind, ou <button> solto sem tipo e sem manipulador, não faz nada. */
    public function test_no_button_in_the_vue_pages_is_inert(): void
    {
        $inert = $this->inertButtons(resource_path('js'));

        $this->assertSame([], $inert, 'Botão sem ação: '.implode(' | ', $inert));
    }

    public function test_the_inert_button_rule_flags_a_planted_inert_button(): void
    {
        $dir = sys_get_temp_dir().'/nomock-btn-'.bin2hex(random_bytes(4));
        mkdir($dir);
        try {
            file_put_contents($dir.'/A.vue', "<template>\n<button class=\"ui-btn\" type=\"button\">Salvar</button>\n<button type=\"button\" :disabled=\"a.length > 0\" @click=\"go\">Ok</button>\n<button type=\"submit\">Enviar</button>\n</template>\n");

            $inert = $this->inertButtons($dir);

            $this->assertCount(1, $inert);
            $this->assertStringContainsString('Salvar', $inert[0]);
        } finally {
            unlink($dir.'/A.vue');
            rmdir($dir);
        }
    }

    /** @return list<string> */
    private function inertButtons(string $dir): array
    {
        $inert = [];
        foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS)) as $file) {
            if (! str_ends_with($file->getFilename(), '.vue')) {
                continue;
            }
            // O corpo do botão: aspas podem conter ">" (ex.: `:disabled="a.length > 0"`).
            preg_match_all('/<button\b((?:"[^"]*"|\'[^\']*\'|[^>"\'])*)>([^<]*)/s', (string) file_get_contents($file->getPathname()), $buttons, PREG_SET_ORDER);
            foreach ($buttons as [$all, $attributes, $text]) {
                if (preg_match('/@click|v-on[:=]|@keydown|@submit|v-bind="|type="submit"|type="reset"|:type=/', $attributes) !== 1) {
                    $inert[] = $file->getFilename().': <button'.preg_replace('/\s+/', ' ', $attributes).'>'.trim($text);
                }
            }
        }

        return $inert;
    }

    // ---------------------------------------------------------------- censo de rotas e sentinelas

    private const SENTINEL_ORG = 'Sentinela-Org-7f3a9c';

    private const SENTINEL_USER = 'Sentinela-Usuario-2b8e41';

    private function genericServer(bool $global, array $first = []): void
    {
        $user = ['id' => 'u-sentinel', 'username' => 'sentinela', 'display_name' => self::SENTINEL_USER, 'is_global_administrator' => $global];
        $organization = ['id' => 'org-sentinel', 'name' => self::SENTINEL_ORG, 'status' => 'active', 'revision' => 1];
        Http::fake($first + ['*' => function (Request $request) use ($user, $organization) {
            $url = $request->url();

            return match (true) {
                str_ends_with($url, '/auth/me') => Http::response($user),
                str_contains($url, '/api/v1/organizations?') => Http::response(['data' => [$organization], 'next_cursor' => null]),
                str_ends_with($url, '/instance') => Http::response(['instance_name' => 'Instancia-Sentinela', 'revision' => 1]),
                default => Http::response(['data' => [], 'next_cursor' => null]),
            };
        }]);
    }

    private function inertiaGet(string $uri): TestResponse
    {
        return $this->withoutVite()->withSession(['server_token' => self::TOKEN, 'active_organization_id' => 'org-sentinel'])
            ->withHeaders(['X-Inertia' => 'true', 'X-Inertia-Version' => (string) app(HandleInertiaRequests::class)->version(request()), 'X-Requested-With' => 'XMLHttpRequest'])->get($uri);
    }

    /** Páginas Inertia (GET) da WEB: uri com parâmetros preenchidos. @return list<string> */
    private function inertiaGetUris(): array
    {
        $uris = [];
        foreach (Route::getRoutes()->getRoutes() as $route) {
            if (! in_array('GET', $route->methods(), true)) {
                continue;
            }
            $uri = preg_replace('/\{[^}?]+\??\}/', 'x1', $route->uri());
            if (preg_match('#^(_|up$|storage|sanctum)#', $uri) === 1) {
                continue;
            }
            $uris[] = '/'.ltrim((string) $uri, '/');
        }

        return array_values(array_unique($uris));
    }

    /** @return array<string,array{component:string,props:array}> uri => página Inertia (as demais respostas não são página) */
    private function renderAllPages(bool $global): array
    {
        $this->genericServer($global);
        $pages = [];
        foreach ($this->inertiaGetUris() as $uri) {
            $response = $this->inertiaGet($uri);
            $this->assertLessThan(500, $response->getStatusCode(), "GET $uri respondeu ".$response->getStatusCode());
            $body = json_decode((string) $response->getContent(), true);
            if (is_array($body) && isset($body['component'], $body['props'])) {
                $pages[$uri] = ['component' => $body['component'], 'props' => $body['props']];
            }
        }

        return $pages;
    }

    public static function roles(): array
    {
        return ['administrador global' => [true], 'leitor' => [false]];
    }

    /** Literais do mockup e marcadores de "em breve" presentes no JSON de props. @return list<string> */
    private function mockHits(string $encoded): array
    {
        $hits = array_values(array_filter(self::mockupLiterals(), fn (string $literal): bool => str_contains($encoded, $literal)));
        foreach (['em breve', 'coming soon', 'lorem ipsum'] as $marker) {
            if (stripos($encoded, $marker) !== false) {
                $hits[] = $marker;
            }
        }

        return $hits;
    }

    #[DataProvider('roles')]
    public function test_no_inertia_page_returns_fixed_mockup_data_when_the_server_has_nothing_to_say(bool $global): void
    {
        $pages = $this->renderAllPages($global);

        // O censo não pode passar vazio: as telas principais precisam ter sido renderizadas e conferidas.
        $components = array_column($pages, 'component');
        foreach (['Overview/Index', 'Assets/Index', 'Credentials/Index', 'Alerts/Index', 'Schedules/Index', 'Settings/General', 'Topology/Index', 'Tools/Index'] as $expected) {
            $this->assertContains($expected, $components, "A tela $expected não foi renderizada pelo censo (rota nova sem cobertura ou erro de montagem)");
        }
        $this->assertGreaterThanOrEqual(20, count($pages), 'Censo pequeno demais: '.implode(', ', array_keys($pages)));

        foreach ($pages as $uri => $page) {
            $encoded = json_encode($page['props'], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
            $this->assertSame([], $this->mockHits($encoded), "$uri ({$page['component']}) devolve dado do mockup ou marcador de \"em breve\" nas props");
            // O que a casca mostra vem do SERVER: a organização sentinela chega ao seletor de toda página autenticada.
            if (isset($page['props']['shell'])) {
                $this->assertStringContainsString(self::SENTINEL_ORG, $encoded, "$uri não leva a organização do SERVER ao seletor");
            }
        }
    }

    /** Controle positivo do censo: o verificador de props acusa o plantado (literal do mockup, "Em breve") e aceita o limpo. */
    public function test_the_props_check_flags_planted_mockup_data_and_passes_clean_props(): void
    {
        $planted = json_encode(['rows' => [['hostname' => 'core-sw-01'], ['note' => 'Em breve · sem dados']]]);

        $this->assertSame(['core-sw-01', 'em breve'], $this->mockHits($planted));
        $this->assertSame([], $this->mockHits(json_encode(['rows' => [['hostname' => 'host-sentinela.invalid']], 'note' => 'Nenhum dispositivo cadastrado.'])));
    }

    /** Sentinelas: número e nomes renderizados são os que o SERVER devolveu (nunca valor fixo do código). */
    public function test_overview_numbers_and_names_come_from_the_server_sentinels(): void
    {
        $this->genericServer(true, ['*/organizations/org-sentinel/assets/summary' => Http::response([
            'total' => 987654, 'by_status' => ['planned' => 0, 'active' => 987654, 'maintenance' => 0, 'decommissioning' => 0, 'decommissioned' => 0],
            'by_observed_status' => ['unknown' => 0, 'reachable' => 987654, 'unreachable' => 0, 'degraded' => 0, 'auth_failed' => 0, 'collection_failed' => 0],
            'by_vendor' => ['top' => [['vendor' => 'Fabricante-Sentinela', 'count' => 987654]], 'other_count' => 0, 'unspecified_count' => 0],
        ])]);

        $props = $this->inertiaGet('/')->json('props');

        $this->assertSame(987654, $props['summary']['total']);
        $this->assertSame('Fabricante-Sentinela', $props['summary']['by_vendor']['top'][0]['vendor']);
        $this->assertSame(self::SENTINEL_ORG, $props['scope']['organization']['name']);
        $this->assertSame(self::SENTINEL_USER, $props['user']['display_name']);
    }

    public function test_the_asset_list_shows_only_what_the_server_returned(): void
    {
        $asset = ['id' => 'asset-sentinel', 'organization_id' => 'org-sentinel', 'hostname' => 'host-sentinela.invalid', 'display_name' => null, 'management_ip' => '192.0.2.77', 'vendor' => 'Fabricante-Sentinela', 'platform' => null, 'model' => 'M-Sentinela',
            'serial_number' => null, 'os_version' => null, 'site' => null, 'site_id' => null, 'rack' => null, 'tenant' => null, 'asset_role' => null, 'environment' => null, 'criticality' => null,
            'status' => 'active', 'observed_status' => 'unknown', 'tags' => [], 'custom_fields' => (object) [], 'revision' => 1, 'deleted_at_unix_seconds' => null];
        $this->genericServer(false, ['*/organizations/org-sentinel/assets*' => Http::response(['data' => [$asset], 'next_cursor' => null])]);

        $response = $this->inertiaGet('/organizations/org-sentinel/assets');
        $encoded = json_encode($response->json('props'), JSON_UNESCAPED_UNICODE);

        $this->assertStringContainsString('host-sentinela.invalid', $encoded);
        $this->assertStringContainsString('192.0.2.77', $encoded);
        $this->assertSame([], $this->mockHits($encoded));
    }
}
