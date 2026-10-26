<?php

namespace Tests\Feature;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Factory;
use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use Tests\TestCase;

/** Changelog (01R-T10): as notas e a versão são as do build do SERVER; a WEB só confere a forma e as mostra. */
class ChangelogScreenTest extends TestCase
{
    private const TOKEN = 'changelog-token-0123456789abcdef0123456789abcdef0123456789abcdef0123';

    private function notes(): array
    {
        return ['version' => '9.8.7', 'releases' => [
            ['version' => '9.8.7', 'date' => '2026-10-22', 'sections' => [['title' => 'Adicionado', 'items' => ['Item <b>um</b>', 'Item dois']]]],
            ['version' => '9.8.6', 'date' => null, 'sections' => []],
        ]];
    }

    private function fake(mixed $changelog, int $status = 200): void
    {
        Http::swap(new Factory);
        Http::preventStrayRequests(); // as respostas de Http::fake acumulam; cada chamada começa do zero
        Http::fake([
            '*/api/v1/auth/me' => Http::response(['id' => 'u1', 'username' => 'qa', 'display_name' => 'QA', 'is_global_administrator' => false]),
            '*/api/v1/changelog' => Http::response($changelog, $status),
            '*' => Http::response(['data' => [], 'next_cursor' => null]),
        ]);
    }

    private function authed()
    {
        return $this->withoutVite()->withSession(['server_token' => self::TOKEN]);
    }

    public function test_it_shows_the_notes_of_the_build_exactly_as_the_server_sent_them(): void
    {
        $this->fake($this->notes());

        $this->authed()->get('/changelog')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->component('Changelog/Index')->where('serverState', 'ready')->where('version', '9.8.7')
            ->where('releases.0.sections.0.items.0', 'Item <b>um</b>')->where('releases.1.date', null));
    }

    public function test_a_server_that_fails_or_answers_in_the_wrong_shape_is_unavailable_not_a_made_up_page(): void
    {
        foreach ([[['code' => 'unavailable'], 503], [['version' => 1, 'releases' => []], 200], [['version' => '1', 'releases' => [['version' => '1', 'date' => 5, 'sections' => []]]], 200],
            [['version' => '1', 'releases' => [['version' => '1', 'date' => null, 'sections' => [['title' => 't', 'items' => [1]]]]]], 200]] as [$body, $status]) {
            $this->fake($body, $status);
            $this->authed()->get('/changelog')->assertOk()->assertInertia(fn (Assert $page) => $page
                ->where('serverState', 'unavailable')->where('version', null)->where('releases', []));
        }

        Http::fake(fn () => throw new ConnectionException('down'));
        $this->authed()->get('/changelog')->assertOk()->assertInertia(fn (Assert $page) => $page->where('serverState', 'unavailable'));
    }

    public function test_an_expired_session_goes_to_login_and_the_page_needs_a_session(): void
    {
        $this->fake(['code' => 'unauthorized'], 401);
        $this->authed()->get('/changelog')->assertRedirect('/login');

        $this->flushSession();
        $this->get('/changelog')->assertRedirect('/login');
    }

    public function test_the_page_renders_the_notes_as_text_never_as_html(): void
    {
        $source = (string) file_get_contents(resource_path('js/Pages/Changelog/Index.vue'));

        $this->assertStringNotContainsString('v-html', $source);
    }

    public function test_the_footer_version_opens_the_changelog(): void
    {
        $layout = (string) file_get_contents(resource_path('js/Components/AppLayout.vue'));

        $this->assertMatchesRegularExpression('~<Link[^>]*class="footer-version"[^>]*href="/changelog"~', $layout);
        $this->assertSame('/changelog', route('changelog.index', absolute: false));
    }
}
