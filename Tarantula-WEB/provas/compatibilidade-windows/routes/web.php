<?php

use Illuminate\Support\Facades\Route;
use Inertia\Inertia;

Route::redirect('/', '/probe');

Route::get('/probe', function () {
    $state = request()->query('state') === 'unavailable' ? 'unavailable' : 'ready';

    return Inertia::render('Pages/Probe', [
        'organizationLabel' => 'Laboratório Tarantula',
        'state' => $state,
    ]);
});

Route::get('/probe/status', function () {
    return Inertia::render('Pages/Status');
});
