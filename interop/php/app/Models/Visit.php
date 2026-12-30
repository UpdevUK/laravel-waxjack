<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use ParagonIE\CipherSweet\BlindIndex;
use ParagonIE\CipherSweet\EncryptedRow;
use Spatie\LaravelCipherSweet\Concerns\UsesCipherSweet;
use Spatie\LaravelCipherSweet\Contracts\CipherSweetEncrypted;

/** The settings that bind a whole row. */
class Visit extends Model implements CipherSweetEncrypted
{
    use HasUlids;
    use UsesCipherSweet;

    public $timestamps = false;

    protected $guarded = [];

    public static function configureCipherSweet(EncryptedRow $encryptedRow): void
    {
        $encryptedRow
            ->setAutoBindContext(true)
            ->setPrimaryKeyColumnName('id')
            ->addTextField('doctor')
            ->addBlindIndex('doctor', new BlindIndex('doctor_index', [], 128, true))
            ->addOptionalTextField('note');
    }
}
