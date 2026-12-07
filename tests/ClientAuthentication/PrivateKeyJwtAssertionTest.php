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

    public function testRejectsSmallRsaKey(): void
    {
        [$privateKey] = KeyPair::rsa(1024);
        $this->expectException(InvalidArgumentException::class);

        new PrivateKeyJwtAssertion($privateKey);
    }

    public function testRejectsEcKeyForRs256(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new PrivateKeyJwtAssertion(KeyPair::ec());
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
