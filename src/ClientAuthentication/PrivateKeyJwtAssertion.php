<?php

declare(strict_types=1);

namespace BenjaminFavre\OAuthHttpClient\ClientAuthentication;

use BenjaminFavre\OAuthHttpClient\Exception\OAuthException;
use InvalidArgumentException;
use OpenSSLAsymmetricKey;

/**
 * Creates RS256 client authentication assertions as defined in RFC 7523.
 *
 * @psalm-api
 */
class PrivateKeyJwtAssertion
{
    private OpenSSLAsymmetricKey $privateKey;

    private ?string $keyId;

    private int $lifetime;

    /**
     * @param string $privateKey The PEM-encoded RSA private key.
     * @param string $passphrase The passphrase of the private key, if encrypted.
     * @param string|null $keyId An optional key identifier registered with the OAuth server.
     * @param int $lifetime The assertion lifetime in seconds.
     *
     * @throws InvalidArgumentException When the key or lifetime is invalid.
     */
    public function __construct(
        string $privateKey,
        string $passphrase = '',
        ?string $keyId = null,
        int $lifetime = 60,
    ) {
        if ($lifetime < 1) {
            throw new InvalidArgumentException('The JWT assertion lifetime must be positive.');
        }

        $key = @openssl_pkey_get_private($privateKey, $passphrase);
        if ($key === false) {
            throw new InvalidArgumentException('Unable to load the JWT private key.');
        }

        $details = openssl_pkey_get_details($key);
        if ($details === false || $details['type'] !== \OPENSSL_KEYTYPE_RSA || $details['bits'] < 2048) {
            throw new InvalidArgumentException('JWT assertions require an RSA private key of at least 2048 bits.');
        }

        $this->privateKey = $key;
        $this->keyId = $keyId;
        $this->lifetime = $lifetime;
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

        $header = ['alg' => 'RS256', 'typ' => 'JWT'];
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

        if (!@openssl_sign($input, $signature, $this->privateKey, \OPENSSL_ALGO_SHA256)) {
            throw new OAuthException('Unable to sign the JWT client assertion.');
        }

        return $input . '.' . self::base64Url($signature);
    }

    private static function base64Url(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }
}
