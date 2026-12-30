<?php

/**
 * A Laravel application with Spatie's package, for the tests in `crates/waxjack/tests/php.rs`. They run it as
 *
 *     DB_URL=.. CIPHERSWEET_KEY=.. APP_STORAGE=.. php laravel.php <action> [<model>]
 *
 * It reads JSON from the standard input and writes JSON to the standard output. APP_STORAGE is an empty directory for
 * the files that Laravel keeps.
 */

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use Illuminate\Contracts\Console\Kernel;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Schema\Builder;
use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Facades\Validator;
use Illuminate\Validation\Rule;

$storage = getenv('APP_STORAGE') ?: throw new RuntimeException('APP_STORAGE must name a directory');
foreach (['PACKAGES', 'SERVICES'] as $cache) {
    putenv("APP_{$cache}_CACHE={$storage}/" . strtolower($cache) . '.php');
}

// Laravel finds Spatie's provider by itself, as in any application.
$app = Application::configure(basePath: __DIR__)->withExceptions()->create()->useStoragePath($storage);
$app->make(Kernel::class)->bootstrap();
// The names of the drivers are those of the URLs.
config(['database.default' => 'tests', 'database.connections.tests' => ['url' => getenv('DB_URL'), 'prefix' => '']]);

$model = isset($argv[2]) ? 'App\\Models\\' . $argv[2] : null;
$input = json_decode(stream_get_contents(STDIN) ?: 'null', true, flags: JSON_THROW_ON_ERROR);

$output = match ($argv[1]) {
    'migrate' => migrate($input),
    'create' => array_map(fn (array $row) => $model::create($row)->getKey(), $input),
    'update' => $model::findOrFail($input['id'])->update($input['changes']),
    'delete' => $model::findOrFail($input)->delete(),
    'read' => $model::orderBy('id')->get()->map(fn (Model $row) => $row->getAttributes()),
    'find' => array_map(
        fn (array $search) => $model::whereBlind($search['column'], $search['index'], $search['value'])->orderBy('id')->pluck('id'),
        $input,
    ),
    'validate' => Validator::make($input['data'], [
        $input['column'] => [Rule::{$input['rule']}($model, $input['index'])],
    ])->passes(),
    'encrypt' => Artisan::call('ciphersweet:encrypt', ['model' => $model, 'newKey' => $input]),
};

/** Runs Spatie's own migration, for models with keys of a type. */
function migrate(string $keyType): void
{
    match ($keyType) {
        'bigint' => null,
        'ulid' => Builder::morphUsingUlids(),
    };
    (require __DIR__ . '/vendor/spatie/laravel-ciphersweet/database/migrations/create_blind_indexes_table.php')->up();
}

echo json_encode($output, JSON_THROW_ON_ERROR | JSON_PRESERVE_ZERO_FRACTION);
