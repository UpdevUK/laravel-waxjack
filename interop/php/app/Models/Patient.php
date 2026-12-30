<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use ParagonIE\CipherSweet\BlindIndex;
use ParagonIE\CipherSweet\CompoundIndex;
use ParagonIE\CipherSweet\EncryptedRow;
use ParagonIE\CipherSweet\JsonFieldMap;
use ParagonIE\CipherSweet\Transformation\DigitsOnly;
use ParagonIE\CipherSweet\Transformation\LastFourDigits;
use ParagonIE\CipherSweet\Transformation\Lowercase;
use Spatie\LaravelCipherSweet\Concerns\UsesCipherSweet;
use Spatie\LaravelCipherSweet\Contracts\CipherSweetEncrypted;

/** Every type of field and every kind of blind index. The Rust model is in `crates/waxjack/tests/php.rs`. */
class Patient extends Model implements CipherSweetEncrypted
{
    use UsesCipherSweet;

    public $timestamps = false;

    protected $guarded = [];

    public static function configureCipherSweet(EncryptedRow $encryptedRow): void
    {
        $profile = (new JsonFieldMap())
            ->addTextField('ssn')
            ->addTextField(['contact', 'phone'])
            ->addTextField('home.phone')
            ->addIntegerField('age')
            ->addFloatField('weight')
            ->addBooleanField('smoker')
            ->addTextField(['visits', 0, 'note'])
            ->addTextField(['visits', 1, 'note']);

        $encryptedRow
            ->addTextField('name')
            ->addBlindIndex('name', new BlindIndex('name_index', [new Lowercase()]))
            ->addBlindIndex('name', new BlindIndex('name_short', [], 12, true))
            ->addTextField('ssn')
            ->addBlindIndex('ssn', new BlindIndex('ssn_index', [new DigitsOnly()], 128, true))
            ->addBlindIndex('ssn', new BlindIndex('ssn_last_four', [new LastFourDigits()], 32))
            ->addOptionalTextField('nickname')
            ->addBlindIndex('nickname', new BlindIndex('nickname_index', [], 512, true))
            ->addIntegerField('age')
            ->addBlindIndex('age', new BlindIndex('age_index', [], 64, true))
            ->addOptionalIntegerField('visits')
            ->addFloatField('weight')
            ->addOptionalFloatField('height')
            ->addBooleanField('is_smoker')
            ->addBlindIndex('is_smoker', new BlindIndex('is_smoker_index', [], 256, true))
            ->addOptionalBooleanField('is_insured')
            ->addJsonField('profile', $profile, strict: false)
            ->addNullableJsonField('history', (new JsonFieldMap())->addTextField('allergy'), strict: false)
            ->addCompoundIndex(
                (new CompoundIndex('name_and_clinic', ['name', 'clinic'], 64, true))->addTransform('name', new Lowercase())
            )
            ->addCompoundIndex(new CompoundIndex('nickname_and_ssn', ['nickname', 'ssn']))
            ->addCompoundIndex(new CompoundIndex('name_smoker_and_age', ['name', 'is_smoker', 'age'], 256, true));
    }
}
