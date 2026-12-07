<?php

declare(strict_types=1);

namespace BenjaminFavre\OAuthHttpClient\Tests\ClientAuthentication;

use BenjaminFavre\OAuthHttpClient\ClientAuthentication\PrivateKeyJwtAssertion;
use BenjaminFavre\OAuthHttpClient\Exception\OAuthException;
use BenjaminFavre\OAuthHttpClient\Tests\Fixtures\KeyPair;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;

class PrivateKeyJwtAssertionTest extends TestCase
{
    public function testClaimsEncodingAndSignature(): void
    {
        [$privateKey, $publicKey] = KeyPair::rsa();
        $before = time();
        $jwt = (new PrivateKeyJwtAssertion($privateKey))->create('client-id', 'https://oauth.example/token');
        $after = time();
        $parts = explode('.', $jwt);

        self::assertCount(3, $parts);
        foreach ($parts as $part) {
            self::assertMatchesRegularExpression('/^[A-Za-z0-9_-]+$/D', $part);
        }
        self::assertSame(['alg' => 'RS256', 'typ' => 'JWT'], $this->decodeJson($parts[0]));

        $claims = $this->decodeJson($parts[1]);
        self::assertSame(['iss', 'sub', 'aud', 'jti', 'iat', 'exp'], array_keys($claims));
        self::assertSame('client-id', $claims['iss']);
        self::assertSame('client-id', $claims['sub']);
        self::assertSame('https://oauth.example/token', $claims['aud']);
        self::assertIsInt($claims['iat']);
        self::assertIsInt($claims['exp']);
        self::assertGreaterThanOrEqual($before, $claims['iat']);
        self::assertLessThanOrEqual($after, $claims['iat']);
        self::assertSame(60, $claims['exp'] - $claims['iat']);
        self::assertMatchesRegularExpression('/^[0-9a-f]{32}$/D', $claims['jti']);
        self::assertSame(1, openssl_verify($parts[0] . '.' . $parts[1], $this->decode($parts[2]), $publicKey, OPENSSL_ALGO_SHA256));
        self::assertSame(0, openssl_verify($parts[0] . '.' . $parts[1] . 'x', $this->decode($parts[2]), $publicKey, OPENSSL_ALGO_SHA256));
    }

    public function testEncrypted4096BitKeyAndOptionalSettings(): void
    {
        [$privateKey, $publicKey] = KeyPair::rsa(4096, 'synthetic passphrase');
        $assertion = new PrivateKeyJwtAssertion($privateKey, 'synthetic passphrase', 'registered-key-id', 120);
        $parts = explode('.', $assertion->create('client-id', 'https://oauth.example/issuer'));

        self::assertSame('registered-key-id', $this->decodeJson($parts[0])['kid']);
        $claims = $this->decodeJson($parts[1]);
        self::assertSame('https://oauth.example/issuer', $claims['aud']);
        self::assertSame(120, $claims['exp'] - $claims['iat']);
        self::assertSame(1, openssl_verify($parts[0] . '.' . $parts[1], $this->decode($parts[2]), $publicKey, OPENSSL_ALGO_SHA256));
    }

    public function testEveryAssertionHasANewIdentifier(): void
    {
        [$privateKey] = KeyPair::rsa();
        $assertion = new PrivateKeyJwtAssertion($privateKey);
        $identifiers = [];
        for ($i = 0; $i < 5; ++$i) {
            $parts = explode('.', $assertion->create('client-id', 'https://oauth.example/token'));
            $identifiers[] = $this->decodeJson($parts[1])['jti'];
        }

        self::assertCount(5, array_unique($identifiers));
    }

    public function testEmptyKeyIdIsOmitted(): void
    {
        [$privateKey] = KeyPair::rsa();
        $parts = explode('.', (new PrivateKeyJwtAssertion($privateKey, '', ''))->create('client', 'audience'));

        self::assertArrayNotHasKey('kid', $this->decodeJson($parts[0]));
    }

    public function testLifetimeHasNoProviderSpecificMaximum(): void
    {
        [$privateKey] = KeyPair::rsa();
        $parts = explode('.', (new PrivateKeyJwtAssertion($privateKey, '', null, 600))->create('client', 'audience'));
        $claims = $this->decodeJson($parts[1]);

        self::assertSame(600, $claims['exp'] - $claims['iat']);
    }

    /** @dataProvider invalidLifetimes */
    public function testRejectsNonPositiveLifetime(int $lifetime): void
    {
        [$privateKey] = KeyPair::rsa();
        $this->expectException(InvalidArgumentException::class);

        new PrivateKeyJwtAssertion($privateKey, '', null, $lifetime);
    }

    public static function invalidLifetimes(): array
    {
        return [[0], [-1]];
    }

    public function testRejectsTimestampOverflow(): void
    {
        [$privateKey] = KeyPair::rsa();
        $assertion = new PrivateKeyJwtAssertion($privateKey, '', null, PHP_INT_MAX);
        $this->expectException(OAuthException::class);

        $assertion->create('client', 'audience');
    }

    /** @dataProvider emptyIdentities */
    public function testRejectsEmptyIdentity(string $clientId, string $audience): void
    {
        [$privateKey] = KeyPair::rsa();
        $this->expectException(InvalidArgumentException::class);

        (new PrivateKeyJwtAssertion($privateKey))->create($clientId, $audience);
    }

    public static function emptyIdentities(): array
    {
        return [['', 'audience'], ['client', '']];
    }

    public function testRejectsInvalidJsonInput(): void
    {
        [$privateKey] = KeyPair::rsa();
        $this->expectException(OAuthException::class);

        (new PrivateKeyJwtAssertion($privateKey))->create("\xB1", 'audience');
    }

    public function testRejectsInvalidKeyWithoutExposingIt(): void
    {
        try {
            new PrivateKeyJwtAssertion('synthetic invalid key material', 'synthetic secret passphrase');
            self::fail('An invalid private key was accepted.');
        } catch (InvalidArgumentException $exception) {
            self::assertStringNotContainsString('synthetic', $exception->getMessage());
            self::assertNull($exception->getPrevious());
        }
    }

    public function testRejectsWrongPassphrase(): void
    {
        [$privateKey] = KeyPair::rsa(4096, 'synthetic passphrase');
        $this->expectException(InvalidArgumentException::class);

        new PrivateKeyJwtAssertion($privateKey, 'incorrect passphrase');
    }

    public function testRejectsPublicKey(): void
    {
        [, $publicKey] = KeyPair::rsa();
        $this->expectException(InvalidArgumentException::class);

        new PrivateKeyJwtAssertion($publicKey);
    }

    /** @dataProvider rsaAlgorithms */
    public function testRejectsSmallRsaKey(string $algorithm): void
    {
        [$privateKey] = KeyPair::rsa(1024);
        $this->expectException(InvalidArgumentException::class);

        new PrivateKeyJwtAssertion($privateKey, '', null, 60, $algorithm);
    }

    public function testRejectsEcKeyForRs256(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new PrivateKeyJwtAssertion(KeyPair::ec());
    }

    /** @dataProvider rsaSignatures */
    public function testRsaAlgorithms(string $algorithm, int $digest, int $bits): void
    {
        [$privateKey, $publicKey] = KeyPair::rsa($bits);
        $parts = explode('.', (new PrivateKeyJwtAssertion($privateKey, '', null, 60, $algorithm))->create('client', 'audience'));

        self::assertSame($algorithm, $this->decodeJson($parts[0])['alg']);
        self::assertSame(intdiv($bits, 8), strlen($this->decode($parts[2])));
        self::assertSame(1, openssl_verify($parts[0] . '.' . $parts[1], $this->decode($parts[2]), $publicKey, $digest));
        self::assertSame(0, openssl_verify($parts[0] . '.' . $parts[1], $this->decode($parts[2]), $publicKey, $digest === OPENSSL_ALGO_SHA256 ? OPENSSL_ALGO_SHA384 : OPENSSL_ALGO_SHA256));
    }

    public static function rsaAlgorithms(): array
    {
        return [['RS256'], ['RS384'], ['RS512']];
    }

    public static function rsaSignatures(): array
    {
        $cases = [];
        foreach (['RS256' => OPENSSL_ALGO_SHA256, 'RS384' => OPENSSL_ALGO_SHA384, 'RS512' => OPENSSL_ALGO_SHA512] as $algorithm => $digest) {
            foreach ([2048, 4096] as $bits) {
                $cases[$algorithm . '-' . $bits] = [$algorithm, $digest, $bits];
            }
        }

        return $cases;
    }

    /** @dataProvider ecSignatures */
    public function testEcAlgorithms(string $algorithm, string $curve, int $digest, int $signatureLength, string $passphrase): void
    {
        [$privateKey, $publicKey] = KeyPair::ecPair($curve, $passphrase);
        $assertion = new PrivateKeyJwtAssertion($privateKey, $passphrase, 'ec-key', 60, $algorithm);

        // Multiple signatures exercise DER sign padding and fixed-width integer padding.
        for ($i = 0; $i < 16; ++$i) {
            $parts = explode('.', $assertion->create('client', 'audience'));
            self::assertSame(['alg' => $algorithm, 'typ' => 'JWT', 'kid' => 'ec-key'], $this->decodeJson($parts[0]));
            $signature = $this->decode($parts[2]);
            self::assertSame($signatureLength, strlen($signature));
            $der = self::ecSignatureToDer($signature);
            self::assertSame(1, openssl_verify($parts[0] . '.' . $parts[1], $der, $publicKey, $digest));
            self::assertSame(0, openssl_verify($parts[0] . '.' . $parts[1] . 'x', $der, $publicKey, $digest));
        }
    }

    public static function ecSignatures(): array
    {
        $cases = [];
        foreach ([['ES256', 'prime256v1', OPENSSL_ALGO_SHA256, 64], ['ES384', 'secp384r1', OPENSSL_ALGO_SHA384, 96], ['ES512', 'secp521r1', OPENSSL_ALGO_SHA512, 132]] as $settings) {
            foreach (['', 'synthetic EC passphrase'] as $passphrase) {
                $cases[$settings[0] . ($passphrase === '' ? '-plain' : '-encrypted')] = [...$settings, $passphrase];
            }
        }

        return $cases;
    }

    /** @dataProvider mismatchedKeys */
    public function testRejectsMismatchedKeyOrCurve(string $algorithm, ?string $curve): void
    {
        $privateKey = $curve === null ? KeyPair::rsa()[0] : KeyPair::ec($curve);
        $this->expectException(InvalidArgumentException::class);

        new PrivateKeyJwtAssertion($privateKey, '', null, 60, $algorithm);
    }

    public static function mismatchedKeys(): array
    {
        return [
            ['RS256', 'prime256v1'],
            ['RS384', 'secp384r1'],
            ['RS512', 'secp521r1'],
            ['ES256', null],
            ['ES384', null],
            ['ES512', null],
            ['ES256', 'secp384r1'],
            ['ES384', 'prime256v1'],
            ['ES512', 'secp384r1'],
            ['ES256', 'secp256k1'],
        ];
    }

    /** @dataProvider unsupportedAlgorithms */
    public function testRejectsUnsupportedAlgorithm(string $algorithm): void
    {
        [$privateKey] = KeyPair::rsa();
        $this->expectException(InvalidArgumentException::class);

        new PrivateKeyJwtAssertion($privateKey, '', null, 60, $algorithm);
    }

    public static function unsupportedAlgorithms(): array
    {
        return [['none'], ['HS256'], ['PS256'], ['rs256'], ['SHA256'], ['']];
    }

    /** Independently encode the two fixed-width JWS integers for verification by OpenSSL. */
    private static function ecSignatureToDer(string $signature): string
    {
        $partLength = intdiv(strlen($signature), 2);
        $sequence = '';
        foreach (str_split($signature, $partLength) as $integer) {
            $integer = ltrim($integer, "\x00");
            if ($integer === '' || (ord($integer[0]) & 0x80) !== 0) {
                $integer = "\x00" . $integer;
            }
            $sequence .= "\x02" . chr(strlen($integer)) . $integer;
        }

        return "\x30" . (strlen($sequence) >= 128 ? "\x81" : '') . chr(strlen($sequence)) . $sequence;
    }

    private function decodeJson(string $value): array
    {
        return json_decode($this->decode($value), true, 512, JSON_THROW_ON_ERROR);
    }

    private function decode(string $value): string
    {
        $decoded = base64_decode(strtr($value, '-_', '+/'), true);
        self::assertNotFalse($decoded);

        return $decoded;
    }
}
