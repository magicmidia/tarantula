<?php

namespace App\Http\Controllers;

use App\Services\ServerApi;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;

/**
 * Notas da versão (01R-T10): `GET /changelog` devolve o CHANGELOG embutido no executável do SERVER e a versão do build.
 * Nada é consultado fora do SERVER e nenhuma atualização é procurada. A WEB só confere a forma e mostra o texto
 * (sempre como texto, nunca como HTML).
 */
class ChangelogController extends Controller
{
    public function index(Request $request, ServerApi $api): Response|RedirectResponse
    {
        $token = (string) $request->session()->get('server_token');
        try {
            $identity = $api->request($token)->get('/api/v1/auth/me');
            $changelog = $api->request($token)->get('/api/v1/changelog');
        } catch (\Throwable) {
            return $this->render($request, ['serverState' => 'unavailable']);
        }
        if ($identity->unauthorized() || $changelog->unauthorized()) {
            return $this->expired($request);
        }
        $user = $identity->successful() ? $identity->json() : $request->session()->get('server_user');
        $notes = $changelog->successful() ? self::notes($changelog->json()) : null;
        if ($notes === null) {
            return $this->render($request, ['user' => $user, 'serverState' => 'unavailable']);
        }

        return $this->render($request, ['user' => $user] + $notes);
    }

    /**
     * Forma do contrato (`Changelog`); qualquer divergência descarta a resposta inteira (nunca meia lista de notas).
     *
     * @return array{version:string,releases:list<array<string,mixed>>}|null
     */
    public static function notes(mixed $json): ?array
    {
        if (! is_array($json) || ! is_string($json['version'] ?? null) || ! is_array($json['releases'] ?? null)) {
            return null;
        }
        $releases = [];
        foreach ($json['releases'] as $release) {
            if (! is_array($release) || ! is_string($release['version'] ?? null) || ! is_array($release['sections'] ?? null)
                || ! (is_string($release['date'] ?? null) || ($release['date'] ?? null) === null)) {
                return null;
            }
            $sections = [];
            foreach ($release['sections'] as $section) {
                if (! is_array($section) || ! is_string($section['title'] ?? null) || ! is_array($section['items'] ?? null)
                    || array_filter($section['items'], fn ($item) => ! is_string($item)) !== []) {
                    return null;
                }
                $sections[] = ['title' => $section['title'], 'items' => array_values($section['items'])];
            }
            $releases[] = ['version' => $release['version'], 'date' => $release['date'] ?? null, 'sections' => $sections];
        }

        return ['version' => $json['version'], 'releases' => $releases];
    }

    /** @param array<string,mixed> $props */
    private function render(Request $request, array $props): Response
    {
        return Inertia::render('Changelog/Index', $props + [
            'user' => $request->session()->get('server_user'),
            'serverState' => 'ready',
            'version' => null,
            'releases' => [],
        ]);
    }
}
