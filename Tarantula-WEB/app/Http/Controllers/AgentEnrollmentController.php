<?php

namespace App\Http\Controllers;

use App\Services\ServerApi;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Crypt;
use Inertia\Inertia;
use Inertia\Response;

class AgentEnrollmentController extends Controller
{
    public function index(Request $request, string $organizationId, ServerApi $api): Response|RedirectResponse
    {
        $token = (string) $request->session()->get('server_token');
        try {
            $identity = $api->request($token)->get('/api/v1/auth/me');
            $query = array_filter(
                ['cursor' => $request->query('cursor'), 'limit' => $request->query('limit')],
                fn (mixed $value): bool => $value !== null
            );
            $grants = $api->request($token)->get('/api/v1/organizations/'.rawurlencode($organizationId).'/agent-enrollment-grants'.($query ? '?'.http_build_query($query) : ''));
        } catch (\Throwable) {
            return $this->unavailable($request, $organizationId);
        }
        if ($identity->unauthorized() || $grants->unauthorized()) {
            return $this->expired($request);
        }
        if ($grants->status() === 403 || $grants->status() === 404) {
            abort($grants->status());
        }
        if (! $identity->successful() || ! $grants->successful()) {
            return $this->unavailable($request, $organizationId, $identity->successful() ? $identity->json() : null);
        }

        $request->session()->put('server_user', $identity->json());
        $encryptedGrantToken = $request->session()->pull('issuedGrantToken');
        $issuedGrantToken = null;
        $grantTokenError = null;
        if (is_string($encryptedGrantToken)) {
            try {
                $issuedGrantToken = Crypt::decryptString($encryptedGrantToken);
            } catch (DecryptException) {
                $grantTokenError = 'O token não pôde ser recuperado. Revogue o grant ativo e emita outro.';
            }
        }
        if ($issuedGrantToken !== null) {
            Inertia::flash('issuedGrantToken', $issuedGrantToken);
        }

        return Inertia::render('AgentEnrollment/Index', [
            'user' => $identity->json(),
            'organizationId' => $organizationId,
            'grants' => $grants->json('data') ?? [],
            'nextCursor' => $grants->json('next_cursor'),
            'serverState' => 'ready',
            'success' => $request->session()->get('success'),
            'grantTokenError' => $grantTokenError,
        ]);
    }

    public function store(Request $request, string $organizationId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate([
            // A faixa de validade do grant é política do SERVER (DEC-034); aqui só o tipo.
            'expires_in_seconds' => ['required', 'integer'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        try {
            $response = $api->request((string) $request->session()->get('server_token'))
                ->withHeaders(['Idempotency-Key' => $input['idempotency_key']])
                ->post('/api/v1/organizations/'.rawurlencode($organizationId).'/agent-enrollment-grants', [
                    'expires_in_seconds' => (int) $input['expires_in_seconds'],
                ]);
        } catch (\Throwable) {
            return $this->uncertain('grant');
        }
        if ($response->unauthorized()) {
            return $this->expired($request);
        }
        if ($response->serverError()) {
            return $this->uncertain('grant');
        }
        if (! $response->successful()) {
            $message = $this->errorMessage($response->status());

            // 409: a tela troca a Idempotency-Key guardada, que não serve mais (ver AgentEnrollment/Index.vue).
            return back()->withErrors($response->status() === 409 ? ['grant' => $message, 'idempotency_key' => $message] : ['grant' => $message]);
        }

        $grantId = $response->json('grant_id');
        if (! is_string($grantId) || ! preg_match('/^[0-9a-f]{32}$/D', $grantId)) {
            return back()->withErrors(['grant' => 'O SERVER respondeu com dados inválidos. Consulte os grants antes de tentar novamente.']);
        }
        $issuedToken = $response->json('enrollment_token');
        if ($response->status() === 201) {
            if (! is_string($issuedToken) || ! preg_match('/^TARENR_[0-9a-f]{64}$/D', $issuedToken)) {
                return back()->withErrors(['grant' => 'O SERVER criou o grant, mas não retornou um segredo válido. Revogue o grant antes de emitir outro.']);
            }

            return redirect()->route('organizations.agent-enrollment.index', $organizationId)
                ->with('issuedGrantToken', Crypt::encryptString($issuedToken))
                ->with('success', 'Grant criado. Copie o token agora; ele não será exibido novamente.');
        }

        return redirect()->route('organizations.agent-enrollment.index', $organizationId)
            ->with('success', 'A solicitação já foi aceita. O token não é reapresentado; se perdeu o segredo, revogue este grant e emita outro.');
    }

    public function destroy(Request $request, string $organizationId, string $grantId, ServerApi $api): RedirectResponse
    {
        abort_unless(preg_match('/^[0-9a-fA-F]{32}$/D', $grantId), 404);
        try {
            $response = $api->request((string) $request->session()->get('server_token'))
                ->delete('/api/v1/organizations/'.rawurlencode($organizationId).'/agent-enrollment-grants/'.rawurlencode($grantId));
        } catch (\Throwable) {
            return $this->uncertain('grant', sameKey: false);
        }
        if ($response->unauthorized()) {
            return $this->expired($request);
        }
        if ($response->status() === 403 || $response->status() === 404) {
            abort($response->status());
        }
        if ($response->serverError()) {
            return $this->uncertain('grant', sameKey: false);
        }
        if (! $response->successful()) {
            return back()->withErrors(['grant' => $this->errorMessage($response->status())]);
        }

        return redirect()->route('organizations.agent-enrollment.index', $organizationId)
            ->with('success', 'Revogação confirmada pelo SERVER.');
    }

    private function unavailable(Request $request, string $organizationId, ?array $user = null): Response
    {
        return Inertia::render('AgentEnrollment/Index', [
            'user' => $user ?? $request->session()->get('server_user'),
            'organizationId' => $organizationId,
            'grants' => [],
            'nextCursor' => null,
            'serverState' => 'unavailable',
            'success' => $request->session()->get('success'),
            'grantTokenError' => null,
        ]);
    }

    private function errorMessage(int $status): string
    {
        return match ($status) {
            400, 422 => 'O SERVER recusou a validade informada. Ajuste o prazo e tente de novo.',
            403 => 'Seu papel não permite administrar grants nesta organização.',
            404 => 'Organização ou grant não encontrado.',
            409 => 'A chave de operação já foi usada com outros dados.',
            default => 'O SERVER não confirmou a operação. Consulte o estado antes de tentar novamente.',
        };
    }
}
