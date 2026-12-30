<?php

/**
 * Writes the test vectors of the engine: what paragonie/ciphersweet produces for known input.
 *
 *     composer install
 *     php vectors.php ../../crates/engine/testdata/php.json
 *
 * Every nonce is random, so each run gives other ciphertexts. The key is fake.
 */

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use Composer\InstalledVersions;
use ParagonIE\CipherSweet\AAD;
use ParagonIE\CipherSweet\Backend\BoringCrypto;
use ParagonIE\CipherSweet\Backend\FIPSCrypto;
use ParagonIE\CipherSweet\Backend\ModernCrypto;
use ParagonIE\CipherSweet\BlindIndex;
use ParagonIE\CipherSweet\CipherSweet;
use ParagonIE\CipherSweet\CompoundIndex;
use ParagonIE\CipherSweet\Contract\StaticBlindIndexKeyProviderInterface;
use ParagonIE\CipherSweet\EncryptedField;
use ParagonIE\CipherSweet\EncryptedJsonField;
use ParagonIE\CipherSweet\EncryptedRow;
use ParagonIE\CipherSweet\JsonFieldMap;
use ParagonIE\CipherSweet\KeyProvider\MultiTenantProvider;
use ParagonIE\CipherSweet\KeyProvider\StringProvider;
use ParagonIE\CipherSweet\Transformation\AlphaCharactersOnly;
use ParagonIE\CipherSweet\Transformation\AlphaNumericCharactersOnly;
use ParagonIE\CipherSweet\Transformation\DigitsOnly;
use ParagonIE\CipherSweet\Transformation\FirstCharacter;
use ParagonIE\CipherSweet\Transformation\LastFourDigits;
use ParagonIE\CipherSweet\Transformation\Lowercase;
use ParagonIE\CipherSweet\Util;
use ParagonIE\ConstantTime\Base64UrlSafe;

const ROOT_KEY = 'FAKE-TEST-KEY-NOT-FOR-PRODUCTION';

$backends = ['nacl' => new ModernCrypto(), 'boring' => new BoringCrypto(), 'fips' => new FIPSCrypto()];

function engine(object $backend): CipherSweet
{
    return new CipherSweet(new StringProvider(ROOT_KEY), $backend);
}

/** Keys don't depend on the backend. */
function keys(CipherSweet $engine): array
{
    $keys = ['roots' => [], 'fields' => [], 'indexes' => [], 'json_leaves' => []];

    // Every text that a StringProvider takes, including base64url that doesn't stand for 32 bytes.
    $texts = [
        ROOT_KEY,
        bin2hex(ROOT_KEY),
        strtoupper(bin2hex(ROOT_KEY)),
        Base64UrlSafe::encode(ROOT_KEY),
        str_repeat('FAKE', 11),
        str_repeat('FAKE', 10) . 'FA==',
        str_repeat('FAKE', 10) . 'FAK=',
        str_repeat('FAKE', 10) . 'FA-_',
    ];
    foreach ($texts as $text) {
        $root = (new StringProvider($text))->getSymmetricKey()->getRawKey();
        $keys['roots'][] = [
            'text' => $text,
            'key' => bin2hex($root),
            // Our own label for a key, computed here a second time.
            'id' => bin2hex(hash_hkdf('sha384', $root, 4, 'laravel-waxjack key id')),
        ];
    }

    foreach ([['contacts', 'ssn'], ['contacts', 'email'], ['users', 'ssn']] as [$table, $column]) {
        $keys['fields'][] = [
            'table' => $table,
            'column' => $column,
            'key' => bin2hex($engine->getFieldSymmetricKey($table, $column)->getRawKey()),
        ];
    }

    foreach ([['contacts', 'ssn', 'ssn_index'], ['contacts', 'special__compound__indexes', 'name_ssn']] as [$table, $column, $index]) {
        $root = $engine->getBlindIndexRootKey($table, $column)->getRawKey();
        $keys['indexes'][] = [
            'table' => $table,
            'column' => $column,
            'index' => $index,
            'key' => hash_hmac('sha256', Util::pack([$table, $column, $index]), $root),
        ];
    }

    $map = (new JsonFieldMap())->addTextField(['name'])->addIntegerField(['tags', 0, 'n'])->addTextField(['tags', 258]);
    $field = EncryptedJsonField::create($engine, $map, 'contacts', 'profile');
    foreach ($map->getMapping() as $leaf) {
        $keys['json_leaves'][] = [
            'table' => 'contacts',
            'column' => 'profile',
            'path' => $leaf['path'],
            'key' => bin2hex($field->deriveKey($leaf['flat'])->getRawKey()),
        ];
    }

    return $keys;
}

/** Each way an application can bind `users.email` to its row. */
function bindings(CipherSweet $engine): array
{
    $forms = [
        'none' => fn (EncryptedRow $row) => $row,
        'source_field' => fn (EncryptedRow $row) => $row->setAadSourceField('email', 'id'),
        'literal' => fn (EncryptedRow $row) => $row->setAadSourceField('email', AAD::literal('v2')),
        'primary_key' => fn (EncryptedRow $row) => $row->setPrimaryKeyColumnName('id'),
        'auto_bind' => fn (EncryptedRow $row) => $row->setAutoBindContext(true),
        'auto_bind_and_primary_key' => fn (EncryptedRow $row) => $row->setAutoBindContext(true)->setPrimaryKeyColumnName('id'),
        'two_columns_and_literal' => fn (EncryptedRow $row) => $row->setAadSourceField('email', new AAD(['id', 'clinic'], ['v2'])),
        'auto_bind_two_columns_and_literal' => fn (EncryptedRow $row) => $row
            ->setAutoBindContext(true)
            ->setAadSourceField('email', new AAD(['id', 'clinic'], ['v2'])),
        'repeated_names_and_literals' => fn (EncryptedRow $row) => $row
            ->setAutoBindContext(true)
            ->setAadSourceField('email', new AAD(['id', 'id'], ['v2', 'table=users;field=email', 'v2'])),
    ];

    $canonicalize = new ReflectionMethod(EncryptedRow::class, 'canonicalizeAADForField');
    $values = ['id' => 42, 'clinic' => 'Zürich', 'email' => 'rob@example.com'];
    $bindings = [];
    foreach ($forms as $form => $configure) {
        $row = $configure((new EncryptedRow($engine, 'users'))->addTextField('email'));
        $bindings[$form] = [
            'aad' => bin2hex($canonicalize->invoke($row, 'email', $values)),
            'ciphertext' => $row->encryptRow($values)['email'],
        ];
    }

    return $bindings;
}

function ciphertexts(CipherSweet $engine): array
{
    $field = new EncryptedField($engine, 'contacts', 'ssn');
    $values = ['', 'a', '123-45-6789', "Zo\u{00eb} \u{1F512}", "\x00\xff\x00\x80"];
    // Around the block sizes of the ciphers and hashes.
    foreach ([15, 16, 17, 63, 64, 65, 127, 128, 129, 1000] as $length) {
        $values[] = str_repeat('A', $length);
    }

    $ciphertexts = [];
    foreach ($values as $value) {
        foreach (['', '0', 'tenant-1'] as $aad) {
            $ciphertexts[] = [
                'plaintext' => bin2hex($value),
                'aad' => bin2hex($aad),
                'ciphertext' => $field->encryptValue($value, $aad),
            ];
        }
    }

    return $ciphertexts;
}

/** Values that aren't text. Floats are shown by their bits, because their decimal form depends on php.ini. */
function typed(CipherSweet $engine): array
{
    $values = [
        'integer' => [0, 1, -1, 1337, PHP_INT_MAX, PHP_INT_MIN],
        'float' => [0.0, -0.0, 3.1415, -1.5e300, INF],
        'boolean' => [true, false, null],
    ];

    $typed = [];
    foreach ($values as $type => $list) {
        foreach ($list as $value) {
            $row = new EncryptedRow($engine, 'contacts');
            match ($type) {
                'integer' => $row->addIntegerField('ssn'),
                'float' => $row->addFloatField('ssn'),
                'boolean' => $row->addBooleanField('ssn'),
            };
            $typed[] = [
                'type' => $type,
                'value' => $type === 'float' ? bin2hex(pack('E', $value)) : json_encode($value),
                'ciphertext' => $row->encryptRow(['ssn' => $value])['ssn'],
            ];
        }
    }

    return $typed;
}

function indexes(CipherSweet $engine): array
{
    $index = fn (string $value, int $bits, bool $fast, array $config = []): array => [
        'value' => bin2hex($value),
        'bits' => $bits,
        'fast' => $fast,
        'config' => (object) $config,
        'index' => (new EncryptedField($engine, 'contacts', 'ssn'))
            ->addBlindIndex(new BlindIndex('ssn_index', [], $bits, $fast, $config))
            ->getBlindIndex($value, 'ssn_index'),
    ];

    $indexes = [];
    // Around whole bytes, and on both sides of 256 bits, where the hash changes.
    foreach ([...range(1, 17), 31, 32, 33, 63, 64, 127, 128, 129, 255, 256, 257, 263, ...range(264, 512, 8), 511] as $bits) {
        $indexes[] = $index('123-45-6789', $bits, true);
    }
    foreach ([1, 4, 8, 12, 64, 127, 128, 136, 256, 257, 512] as $bits) {
        $indexes[] = $index('123-45-6789', $bits, false);
    }
    foreach (['', "Zo\u{00eb}", str_repeat('A', 1000)] as $value) {
        $indexes[] = $index($value, 256, true);
        $indexes[] = $index($value, 256, false);
    }
    // A higher cost than the default changes the index, and a lower one is raised to it.
    $higher = ['opslimit' => 5, 'memlimit' => 64 * 1024 * 1024, 'iterations' => 60_000];
    // Argon2id works with blocks of 1 KiB, in groups of four.
    $uneven = ['memlimit' => 32 * 1024 * 1024 + 7 * 1024 + 1];
    $lower = ['opslimit' => 1, 'memlimit' => 8 * 1024 * 1024, 'iterations' => 1_000];
    foreach ([$higher, $uneven, $lower] as $config) {
        $indexes[] = $index('123-45-6789', 256, false, $config);
    }

    return $indexes;
}

function compoundIndexes(CipherSweet $engine): array
{
    $rows = [
        ['name' => 'Ann', 'age' => 42, 'member' => true],
        ['name' => "Zo\u{00eb} \"/\\", 'age' => -1, 'member' => false],
        ['name' => '', 'age' => 0, 'member' => null],
        ['name' => null, 'age' => null, 'member' => null],
        ['name' => '42', 'age' => 42, 'member' => true],
        // PHP leaves out a column that isn't in the row.
        ['name' => 'Ann'],
        ['name' => 'Ann', 'member' => true],
    ];

    $indexes = [];
    foreach ($rows as $values) {
        $index = new CompoundIndex('name_age_member', ['name', 'age', 'member'], 64, true);
        $row = (new EncryptedRow($engine, 'contacts'))
            ->addOptionalTextField('name')
            ->addOptionalIntegerField('age')
            ->addOptionalBooleanField('member')
            ->addCompoundIndex($index);
        $indexes[] = compoundIndex($row, $index, $values);
    }

    // PHP escapes these names in the JSON that it hashes.
    $values = ['a/b' => 'x', "gr\u{00f6}\u{00df}e \u{1f511}" => 'y', "\"\\\x08\f\n\r\t\x1f\x7f<&'" => 'z'];
    $index = new CompoundIndex('odd_names', array_keys($values), 64, true);
    $row = new EncryptedRow($engine, 'contacts');
    foreach (array_keys($values) as $column) {
        $row->addTextField($column);
    }
    $indexes[] = compoundIndex($row->addCompoundIndex($index), $index, $values);

    return $indexes;
}

function compoundIndex(EncryptedRow $row, CompoundIndex $index, array $values): array
{
    return [
        'name' => $index->getName(),
        'columns' => array_map(null, array_keys($values), array_values($values)),
        'input' => $index->getPacked($values),
        'index' => $row->getBlindIndex($index->getName(), $values),
    ];
}

function transformations(): array
{
    $transformations = [
        new AlphaCharactersOnly(),
        new AlphaNumericCharactersOnly(),
        new DigitsOnly(),
        new FirstCharacter(),
        new LastFourDigits(),
        new Lowercase(),
    ];
    $inputs = ['', 'x', '12', '123-45-6789', 'Rob.Lane+1@Example.COM', "\u{00c9}COLE Zo\u{00eb} 7", "\xff\x00A9"];

    $results = [];
    foreach ($transformations as $transformation) {
        foreach ($inputs as $input) {
            $results[] = [
                'transformation' => (new ReflectionClass($transformation))->getShortName(),
                'input' => bin2hex($input),
                'output' => bin2hex($transformation($input)),
            ];
        }
    }

    return $results;
}

/** The same value for two tenants with keys of their own. All tenants have the index keys of a third one. */
function tenants(object $backend): array
{
    $keys = [
        'north' => 'FAKE-TEST-KEY-OF-TENANT-NORTH-00',
        'south' => 'FAKE-TEST-KEY-OF-TENANT-SOUTH-00',
        'indexes' => ROOT_KEY,
    ];
    $provider = new class(array_map(fn (string $key) => new StringProvider($key), $keys)) extends MultiTenantProvider implements StaticBlindIndexKeyProviderInterface {
        public function getStaticBlindIndexTenant(): string
        {
            return 'indexes';
        }

        public function setStaticBlindIndexTenant(string|int|null $tenant = null): void
        {
            throw new LogicException('The tenant is always the same');
        }
    };
    $engine = new CipherSweet($provider, $backend);
    if (!$engine->isMultiTenantSupported()) {
        return [];
    }

    $tenants = [];
    foreach (['north', 'south'] as $tenant) {
        $provider->setActiveTenant($tenant);
        $field = new EncryptedField($engine, 'contacts', 'ssn');
        $field->addBlindIndex(new BlindIndex('ssn_index', [], 128, true));
        [$ciphertext, $indexes] = $field->prepareForStorage('123-45-6789', $tenant);
        $tenants[] = [
            'key' => bin2hex($keys[$tenant]),
            'aad' => bin2hex($tenant),
            'ciphertext' => $ciphertext,
            'index' => $indexes['ssn_index'],
        ];
    }

    return $tenants;
}

$vectors = [
    'library' => 'paragonie/ciphersweet ' . InstalledVersions::getPrettyVersion('paragonie/ciphersweet'),
    'root_key' => bin2hex(ROOT_KEY),
    'keys' => keys(engine($backends['nacl'])),
    'transformations' => transformations(),
    'backends' => [],
];

foreach ($backends as $name => $backend) {
    $vectors['backends'][$name] = [
        'ciphertexts' => ciphertexts(engine($backend)),
        'bindings' => bindings(engine($backend)),
        'typed' => typed(engine($backend)),
        'indexes' => indexes(engine($backend)),
        'compound_indexes' => compoundIndexes(engine($backend)),
        'tenants' => tenants($backend),
    ];
}

file_put_contents($argv[1], json_encode($vectors, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n")
    ?: throw new RuntimeException("can't write {$argv[1]}");
