<?php

declare(strict_types=1);

namespace BenjaminFavre\OAuthHttpClient\Tests\Fixtures;

use RuntimeException;

/** Synthetic keys generated in memory; no application keys or files are read. */
class KeyPair
{
    private static array $pairs = [];

    public static function rsa(int $bits = 2048, string $passphrase = ''): array
    {
        $id = $bits . ':' . $passphrase;
        if (isset(self::$pairs[$id])) {
            return self::$pairs[$id];
        }

        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => $bits]);
        if ($key === false || !openssl_pkey_export($key, $privateKey, $passphrase, ['encrypt_key_cipher' => OPENSSL_CIPHER_AES_256_CBC])) {
            throw new RuntimeException('Unable to generate a synthetic RSA key.');
        }
        $details = openssl_pkey_get_details($key);
        if ($details === false) {
            throw new RuntimeException('Unable to extract the synthetic public key.');
        }

        return self::$pairs[$id] = [$privateKey, $details['key']];
    }

    public static function ec(string $curve = 'prime256v1', string $passphrase = ''): string
    {
        return self::ecPair($curve, $passphrase)[0];
    }

    public static function ecPair(string $curve = 'prime256v1', string $passphrase = ''): array
    {
        $id = 'ec:' . $curve . ':' . $passphrase;
        if (isset(self::$pairs[$id])) {
            return self::$pairs[$id];
        }

        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => $curve]);
        if ($key === false || !openssl_pkey_export($key, $privateKey, $passphrase, ['encrypt_key_cipher' => OPENSSL_CIPHER_AES_256_CBC])) {
            throw new RuntimeException('Unable to generate a synthetic EC key.');
        }
        $details = openssl_pkey_get_details($key);
        if ($details === false) {
            throw new RuntimeException('Unable to extract the synthetic public key.');
        }

        return self::$pairs[$id] = [$privateKey, $details['key']];
    }
}
