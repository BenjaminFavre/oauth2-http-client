<?php

declare(strict_types=1);

namespace BenjaminFavre\OAuthHttpClient\ClientAuthentication;

use BenjaminFavre\OAuthHttpClient\Exception\OAuthException;
use InvalidArgumentException;
use OpenSSLAsymmetricKey;

/**
 * Creates signed client authentication assertions as defined in RFC 7523.
 *
 * @psalm-api
 */
class PrivateKeyJwtAssertion
{
    private OpenSSLAsymmetricKey $privateKey;

    private ?string $keyId;

    private int $lifetime;

    private string $algorithm;

    private int $digestAlgorithm;

    private int $signaturePartLength;

    /**
     * @param string $privateKey The PEM-encoded RSA or EC private key.
     * @param string $passphrase The passphrase of the private key, if encrypted.
     * @param string|null $keyId An optional key identifier registered with the OAuth server.
     * @param int $lifetime The assertion lifetime in seconds.
     * @param string $algorithm The JWS signing algorithm: RS256, RS384, RS512, ES256, ES384 or ES512.
     *
     * @throws InvalidArgumentException When the key, algorithm or lifetime is invalid.
     */
    public function __construct(
        string $privateKey,
        string $passphrase = '',
        ?string $keyId = null,
        int $lifetime = 60,
        string $algorithm = 'RS256',
    ) {
        if ($lifetime < 1) {
            throw new InvalidArgumentException('The JWT assertion lifetime must be positive.');
        }

        [$digestAlgorithm, $keyType, $curveName, $signaturePartLength] = match ($algorithm) {
            'RS256' => [\OPENSSL_ALGO_SHA256, \OPENSSL_KEYTYPE_RSA, null, 0],
            'RS384' => [\OPENSSL_ALGO_SHA384, \OPENSSL_KEYTYPE_RSA, null, 0],
            'RS512' => [\OPENSSL_ALGO_SHA512, \OPENSSL_KEYTYPE_RSA, null, 0],
            'ES256' => [\OPENSSL_ALGO_SHA256, \OPENSSL_KEYTYPE_EC, 'prime256v1', 32],
            'ES384' => [\OPENSSL_ALGO_SHA384, \OPENSSL_KEYTYPE_EC, 'secp384r1', 48],
            'ES512' => [\OPENSSL_ALGO_SHA512, \OPENSSL_KEYTYPE_EC, 'secp521r1', 66],
            default => throw new InvalidArgumentException('Unsupported JWT signing algorithm.'),
        };
        $key = @openssl_pkey_get_private($privateKey, $passphrase);
        if ($key === false) {
            throw new InvalidArgumentException('Unable to load the JWT private key.');
        }

        $details = openssl_pkey_get_details($key);
        if ($details === false || $details['type'] !== $keyType) {
            throw new InvalidArgumentException('The private key type does not match the JWT signing algorithm.');
        }
        if ($keyType === \OPENSSL_KEYTYPE_RSA && $details['bits'] < 2048) {
            throw new InvalidArgumentException('JWT assertions require an RSA private key of at least 2048 bits.');
        }
        if ($curveName !== null && ($details['ec']['curve_name'] ?? null) !== $curveName) {
            throw new InvalidArgumentException('The EC private key curve does not match the JWT signing algorithm.');
        }

        $this->privateKey = $key;
        $this->keyId = $keyId;
        $this->lifetime = $lifetime;
        $this->algorithm = $algorithm;
        $this->digestAlgorithm = $digestAlgorithm;
        $this->signaturePartLength = $signaturePartLength;
    }

    /**
     * Creates a fresh, signed assertion for one token request.
     *
     * @param string $clientId The OAuth client ID, used as both issuer and subject.
     * @param string $audience The audience agreed with the OAuth server, usually its token URL.
     *
     * @throws InvalidArgumentException When the client ID or audience is empty.
     * @throws OAuthException When the assertion cannot be created.
     */
    public function create(string $clientId, string $audience): string
    {
        if ($clientId === '' || $audience === '') {
            throw new InvalidArgumentException('The JWT client ID and audience must not be empty.');
        }

        $issuedAt = time();
        if ($issuedAt > \PHP_INT_MAX - $this->lifetime) {
            throw new OAuthException('The JWT assertion lifetime is too large.');
        }

        $header = ['alg' => $this->algorithm, 'typ' => 'JWT'];
        if ($this->keyId !== null && $this->keyId !== '') {
            $header['kid'] = $this->keyId;
        }

        try {
            $payload = [
                'iss' => $clientId,
                'sub' => $clientId,
                'aud' => $audience,
                'jti' => bin2hex(random_bytes(16)),
                'iat' => $issuedAt,
                'exp' => $issuedAt + $this->lifetime,
            ];
            $input = self::base64Url(json_encode($header, \JSON_THROW_ON_ERROR)) . '.'
                . self::base64Url(json_encode($payload, \JSON_THROW_ON_ERROR));
        } catch (\Exception $exception) {
            throw new OAuthException('Unable to encode the JWT client assertion.', 0, $exception);
        }

        if (!@openssl_sign($input, $signature, $this->privateKey, $this->digestAlgorithm)) {
            throw new OAuthException('Unable to sign the JWT client assertion.');
        }

        if ($this->signaturePartLength > 0) {
            $signature = self::encodeEcSignature($signature, $this->signaturePartLength);
        }

        return $input . '.' . self::base64Url($signature);
    }

    /** Convert OpenSSL's DER ECDSA signature to the fixed-width R || S representation required by JWS. */
    private static function encodeEcSignature(string $signature, int $partLength): string
    {
        $offset = 0;
        $sequence = self::readDerValue($signature, $offset, 0x30);
        if ($offset !== strlen($signature)) {
            throw new OAuthException('Invalid OpenSSL ECDSA signature.');
        }

        $offset = 0;
        $result = '';
        for ($i = 0; $i < 2; ++$i) {
            $integer = self::readDerValue($sequence, $offset, 0x02);
            if ((ord($integer[0]) & 0x80) !== 0) {
                throw new OAuthException('Invalid OpenSSL ECDSA signature.');
            }
            $integer = ltrim($integer, "\x00");
            if (strlen($integer) > $partLength) {
                throw new OAuthException('Invalid OpenSSL ECDSA signature.');
            }
            $result .= str_pad($integer, $partLength, "\x00", \STR_PAD_LEFT);
        }
        if ($offset !== strlen($sequence)) {
            throw new OAuthException('Invalid OpenSSL ECDSA signature.');
        }

        return $result;
    }

    /** Read the short or one-byte long DER lengths used by OpenSSL ECDSA signatures. */
    private static function readDerValue(string $der, int &$offset, int $tag): string
    {
        $size = strlen($der);
        if ($offset + 2 > $size || ord($der[$offset++]) !== $tag) {
            throw new OAuthException('Invalid OpenSSL ECDSA signature.');
        }

        $length = ord($der[$offset++]);
        if ($length === 0x81) {
            if ($offset >= $size) {
                throw new OAuthException('Invalid OpenSSL ECDSA signature.');
            }
            $length = ord($der[$offset++]);
        } elseif ($length >= 0x80) {
            throw new OAuthException('Invalid OpenSSL ECDSA signature.');
        }
        if ($length === 0 || $length > $size - $offset) {
            throw new OAuthException('Invalid OpenSSL ECDSA signature.');
        }

        $value = substr($der, $offset, $length);
        $offset += $length;

        return $value;
    }

    private static function base64Url(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }
}
