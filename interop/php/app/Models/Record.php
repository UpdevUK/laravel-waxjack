<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use ParagonIE\CipherSweet\AAD;
use ParagonIE\CipherSweet\EncryptedRow;
use ParagonIE\CipherSweet\JsonFieldMap;
use Spatie\LaravelCipherSweet\Concerns\UsesCipherSweet;
use Spatie\LaravelCipherSweet\Contracts\CipherSweetEncrypted;

/** Every way to bind one column to its row. */
class Record extends Model implements CipherSweetEncrypted
{
    use HasUlids;
    use UsesCipherSweet;

    public $timestamps = false;

    protected $guarded = [];

    public static function configureCipherSweet(EncryptedRow $encryptedRow): void
    {
        $aad = [
            'free' => '',
            'by_key' => new AAD(['id'], ['table=records;field=by_key']),
            'by_two' => new AAD(['clinic', 'id'], ['table=records;field=by_two']),
            'by_place' => new AAD([], ['table=records;field=by_place']),
            'by_fields' => new AAD(['id']),
            'by_raw_key' => 'id',
            'by_literal' => AAD::literal('v2'),
            'by_key_and_literal' => new AAD(['id'], ['table=records;field=by_key_and_literal', 'v2']),
        ];
        foreach ($aad as $column => $source) {
            $encryptedRow->addTextField($column, $source);
        }
        $encryptedRow
            ->addOptionalIntegerField('beds', new AAD(['ward'], ['table=records;field=beds']))
            ->addJsonField(
                'round',
                (new JsonFieldMap())->addTextField('doctor'),
                new AAD(['ward'], ['table=records;field=round']),
                strict: false,
            );
    }
}
