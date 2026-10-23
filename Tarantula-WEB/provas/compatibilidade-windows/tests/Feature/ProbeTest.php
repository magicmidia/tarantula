<?php

namespace Tests\Feature;

use Inertia\Testing\AssertableInertia as Assert;
use Tests\TestCase;

class ProbeTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        $this->withoutVite();
    }

    public function test_probe_exposes_the_typed_ready_view_model(): void
    {
        $this->get('/probe')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page
                ->component('Pages/Probe')
                ->where('organizationLabel', 'Laboratório Tarantula')
                ->where('state', 'ready')
            );
    }

    public function test_probe_exposes_a_legible_unavailable_state(): void
    {
        $this->get('/probe?state=unavailable')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page
                ->component('Pages/Probe')
                ->where('organizationLabel', 'Laboratório Tarantula')
                ->where('state', 'unavailable')
            );
    }

    public function test_status_route_renders_a_distinct_inertia_component(): void
    {
        $this->get('/probe/status')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page
                ->component('Pages/Status')
            );
    }
}
