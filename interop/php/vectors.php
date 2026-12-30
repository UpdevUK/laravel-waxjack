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
use ParagonIE\CipherSweet\CipherSweet;
use ParagonIE\CipherSweet\EncryptedField;
use ParagonIE\CipherSweet\EncryptedJsonField;
use ParagonIE\CipherSweet\EncryptedRow;
use ParagonIE\CipherSweet\JsonFieldMap;
use ParagonIE\CipherSweet\KeyProvider\StringProvider;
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

$vectors = [
    'library' => 'paragonie/ciphersweet ' . InstalledVersions::getPrettyVersion('paragonie/ciphersweet'),
    'root_key' => bin2hex(ROOT_KEY),
    'keys' => keys(engine($backends['nacl'])),
    'backends' => [],
];

foreach ($backends as $name => $backend) {
    $vectors['backends'][$name] = [
        'ciphertexts' => ciphertexts(engine($backend)),
        'bindings' => bindings(engine($backend)),
    ];
}

file_put_contents($argv[1], json_encode($vectors, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n");
