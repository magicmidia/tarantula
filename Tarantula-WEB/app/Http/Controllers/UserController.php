<?php

namespace App\Http\Controllers;

use App\Services\ServerApi;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Validator;
use Inertia\Inertia;
use Inertia\Response;
use Symfony\Component\HttpKernel\Exception\HttpExceptionInterface;

class UserController extends Controller
{
    public function index(Request $request, ServerApi $api): Response|RedirectResponse
    {
        try {
            $client = $api->request((string) $request->session()->get('server_token'));
            $identity = $client->get('/api/v1/auth/me');
            if ($identity->unauthorized()) {
                return $this->expired($request);
            }
            if (! $identity->successful()) {
                throw new \RuntimeException('Identity service unavailable.');
            }
            $request->session()->put('server_user', $identity->json());
            // Sem checagem de papel aqui (DEC-034): quem decide é o SERVER, e o 403 dele vira a página 403.
            $query = ['limit' => 50];
            if (is_string($request->query('cursor')) && $request->query('cursor') !== '') {
                $query['cursor'] = $request->query('cursor');
            }
            $users = $client->get('/api/v1/users?'.http_build_query($query));
            if ($users->unauthorized()) {
                return $this->expired($request);
            }
            if ($users->status() === 403) {
                abort(403);
            }

            $page = $users->successful() ? ($users->json() ?? []) : [];

            return Inertia::render('Users/Index', [
                'user' => $identity->json(),
                'users' => $page['data'] ?? [],
                'nextCursor' => $page['next_cursor'] ?? null,
                // A contagem de administradores globais só vale quando esta página cobre todas as contas.
                'listComplete' => $users->successful() && ! isset($query['cursor']) && ($page['next_cursor'] ?? null) === null,
                'serverState' => $users->successful() ? 'ready' : 'unavailable',
                'success' => $request->session()->get('success'),
            ]);
        } catch (HttpExceptionInterface $exception) {
            throw $exception;
        } catch (\Throwable) {
            return Inertia::render('Users/Index', [
                'user' => $request->session()->get('server_user'),
                'users' => [],
                'nextCursor' => null,
                'listComplete' => false,
                'serverState' => 'unavailable',
                'success' => $request->session()->get('success'),
            ]);
        }
    }

    public function store(Request $request, ServerApi $api): RedirectResponse
    {
        // Só forma e tamanho de transporte (DEC-034): formato do login, política de senha, e-mail e segredo TOTP
        // são decididos pelo SERVER, que também normaliza o login (DEC-095).
        // Nada disto volta ao formulário (senha, segredo TOTP): ver dontFlash em bootstrap/app.php.
        $validator = Validator::make($request->all(), [
            'username' => ['required', 'string', 'max:64'],
            'email' => ['nullable', 'string', 'max:254'],
            'display_name' => ['required', 'string', 'max:120'],
            // Em BYTES, como o SERVER (DEC-053): "max:1024" mediria caracteres e deixaria passar senha acentuada longa demais.
            'password' => [...self::passwordRules(), 'confirmed'],
            'totp_secret_base32' => ['required', 'string', 'max:128'],
            'totp_code' => ['required', 'string', 'regex:/^\d{6}$/'],
            'is_global_administrator' => ['nullable', 'boolean'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        if ($validator->fails()) {
            return back()->withErrors($validator);
        }
        $input = $validator->validated();
        try {
            $response = $api->request((string) $request->session()->get('server_token'), slow: true)
                ->withHeaders(['Idempotency-Key' => $input['idempotency_key']])
                ->post('/api/v1/users', [
                    'username' => $input['username'],
                    'email' => $input['email'] ?? null,
                    'display_name' => $input['display_name'],
                    'password' => $input['password'],
                    'totp_secret_base32' => $input['totp_secret_base32'],
                    'totp_code' => $input['totp_code'],
                    'is_global_administrator' => (bool) ($input['is_global_administrator'] ?? false),
                ]);
        } catch (\Throwable) {
            return $this->uncertain('user');
        }
        if ($response->unauthorized()) {
            return $this->expired($request);
        }
        if ($response->serverError()) {
            return $this->uncertain('user');
        }
        if (! $response->successful()) {
            return back()->withErrors($this->createError($response));
        }

        return redirect()->route('users.index')->with('success', 'Conta criada com TOTP validado pelo SERVER.');
    }

    public function updateStatus(Request $request, string $userId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate([
            'status' => ['required', 'in:active,suspended'],
            'revision' => ['required', 'integer', 'min:1'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        try {
            $response = $api->request((string) $request->session()->get('server_token'))
                ->withHeaders([
                    'If-Match' => '"'.$input['revision'].'"',
                    'Idempotency-Key' => $input['idempotency_key'],
                ])
                ->patch('/api/v1/users/'.rawurlencode($userId), ['status' => $input['status']]);
        } catch (\Throwable) {
            return $this->uncertain('user', sameKey: false);
        }
        if ($response->unauthorized()) {
            return $this->expired($request);
        }
        if ($response->serverError()) {
            return $this->uncertain('user', sameKey: false);
        }
        if ($response->status() === 400 && ($fields = self::serverFieldErrors($response, [], 'user')) !== []) {
            return back()->withErrors($fields);
        }
        if (! $response->successful()) {
            $message = match ($response->status()) {
                403 => 'Somente um administrador global pode alterar contas.',
                404 => 'A conta não existe nesta instalação.',
                409 => 'A última conta administradora global não pode ser suspensa.',
                412 => 'A conta foi alterada desde a leitura. Atualize a lista antes de tentar novamente.',
                default => 'Não foi possível alterar o estado da conta.',
            };

            return back()->withErrors(['user' => $message]);
        }
        if ($input['status'] === 'suspended' && $request->session()->get('server_user.id') === $userId) {
            return $this->expired($request);
        }

        return redirect()->route('users.index')->with('success', 'Estado da conta atualizado pelo SERVER.');
    }

    /** Problema do SERVER (400/403/409/422) -> campo da tela, em pt-BR: o membro `errors` do 400 e os códigos de domínio. */
    private function createError(\Illuminate\Http\Client\Response $response): array
    {
        $status = $response->status();
        $code = $response->json('code');
        if ($status === 400) {
            $fields = self::serverFieldErrors($response, ['username', 'display_name', 'email', 'totp_code'], 'user');
            if ($fields !== []) {
                return $fields;
            }
        }

        return match (true) {
            $status === 403 => ['user' => 'Somente um administrador global pode criar contas.'],
            $code === 'username_exists' => ['username' => 'Este nome de usuário já está cadastrado nesta instalação.'],
            $code === 'password_blocked' => ['password' => 'Esta senha consta na lista de senhas bloqueadas. Escolha outra.'],
            $code === 'password_policy' => ['password' => 'A senha é curta demais para a política de senhas do SERVER. Use uma frase-senha mais longa.'],
            $status === 413 => ['password' => 'A senha é longa demais: o limite é de 1024 bytes (letras acentuadas contam mais de um). Use uma frase-senha mais curta.'],
            $status === 409 => ['user' => 'A chave de operação foi reutilizada com dados diferentes. Recarregue a página e tente de novo.'],
            default => ['user' => 'O SERVER recusou os dados. Confira o nome de usuário, o e-mail, a senha (use uma frase-senha longa) e o código atual do autenticador.'],
        };
    }
}
