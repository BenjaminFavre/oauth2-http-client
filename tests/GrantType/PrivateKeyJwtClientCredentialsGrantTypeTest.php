<?php

declare(strict_types=1);

namespace BenjaminFavre\OAuthHttpClient\Tests\GrantType;

use BenjaminFavre\OAuthHttpClient\ClientAuthentication\PrivateKeyJwtAssertion;
use BenjaminFavre\OAuthHttpClient\Exception\OAuthException;
use BenjaminFavre\OAuthHttpClient\GrantType\PrivateKeyJwtClientCredentialsGrantType;
use BenjaminFavre\OAuthHttpClient\OAuthHttpClient;
use BenjaminFavre\OAuthHttpClient\Tests\Fixtures\KeyPair;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Contracts\HttpClient\Exception\ClientExceptionInterface;

class PrivateKeyJwtClientCredentialsGrantTypeTest extends TestCase
{
    public function testFormRequestTokensAndFreshAssertions(): void
    {
        [$privateKey, $publicKey] = KeyPair::rsa();
        $assertions = [];
        $clientId = 'client+:& café';
        $client = new MockHttpClient(function (string $method, string $url, array $options) use (&$assertions, $clientId, $publicKey): MockResponse {
            self::assertSame('POST', $method);
            self::assertSame('https://oauth.example/token', $url);
            self::assertContains('Content-Type: application/x-www-form-urlencoded', $options['headers']);
            self::assertContains('Accept: application/json', $options['headers']);
            self::assertStringNotContainsString('authorization:', strtolower(implode("\n", $options['headers'])));
            parse_str($options['body'], $body);
            self::assertSame(['grant_type', 'client_id', 'client_assertion_type', 'client_assertion'], array_keys($body));
            self::assertSame('client_credentials', $body['grant_type']);
            self::assertSame($clientId, $body['client_id']);
            self::assertSame('urn:ietf:params:oauth:client-assertion-type:jwt-bearer', $body['client_assertion_type']);
            $assertions[] = $body['client_assertion'];
            [$header, $payload, $signature] = explode('.', $body['client_assertion']);
            self::assertSame(1, openssl_verify($header . '.' . $payload, base64_decode(strtr($signature, '-_', '+/')), $publicKey, OPENSSL_ALGO_SHA256));
            $claims = json_decode(base64_decode(strtr($payload, '-_', '+/')), true, 512, JSON_THROW_ON_ERROR);
            self::assertSame($clientId, $claims['iss']);
            self::assertSame($clientId, $claims['sub']);
            self::assertSame('https://oauth.example/token', $claims['aud']);

            return new MockResponse('{"access_token":"access-token","refresh_token":"refresh-token","token_type":"Bearer"}');
        });
        $grant = new PrivateKeyJwtClientCredentialsGrantType($client, 'https://oauth.example/token', $clientId, new PrivateKeyJwtAssertion($privateKey));

        $tokens = $grant->getTokens();
        self::assertSame('access-token', $tokens->getAccessToken());
        self::assertSame('refresh-token', $tokens->getRefreshToken());
        $grant->getTokens();
        self::assertCount(2, $assertions);
        self::assertNotSame($assertions[0], $assertions[1]);
        self::assertSame(2, $client->getRequestsCount());
    }

    public function testCustomAudience(): void
    {
        [$privateKey] = KeyPair::rsa();
        $client = new MockHttpClient(function (string $method, string $url, array $options): MockResponse {
            parse_str($options['body'], $body);
            $parts = explode('.', $body['client_assertion']);
            $claims = json_decode(base64_decode(strtr($parts[1], '-_', '+/')), true, 512, JSON_THROW_ON_ERROR);
            self::assertSame('https://oauth.example/issuer', $claims['aud']);

            return new MockResponse('{"access_token":"access-token"}');
        });
        $grant = new PrivateKeyJwtClientCredentialsGrantType($client, 'https://oauth.example/token', 'client', new PrivateKeyJwtAssertion($privateKey), 'https://oauth.example/issuer');

        self::assertNull($grant->getTokens()->getRefreshToken());
    }

    public function testClientCredentialsWithEcAssertion(): void
    {
        $client = new MockHttpClient(function (string $method, string $url, array $options): MockResponse {
            parse_str($options['body'], $body);
            self::assertSame('POST', $method);
            self::assertSame(['grant_type', 'client_id', 'client_assertion_type', 'client_assertion'], array_keys($body));
            self::assertSame('client_credentials', $body['grant_type']);
            self::assertSame('client', $body['client_id']);
            $parts = explode('.', $body['client_assertion']);
            $header = json_decode(base64_decode(strtr($parts[0], '-_', '+/')), true, 512, JSON_THROW_ON_ERROR);
            self::assertSame('ES256', $header['alg']);
            self::assertSame(64, strlen(base64_decode(strtr($parts[2], '-_', '+/'))));

            return new MockResponse('{"access_token":"ec-access-token"}');
        });
        $assertion = new PrivateKeyJwtAssertion(KeyPair::ec(), '', null, 60, 'ES256');
        $grant = new PrivateKeyJwtClientCredentialsGrantType($client, 'https://oauth.example/token', 'client', $assertion);

        self::assertSame('ec-access-token', $grant->getTokens()->getAccessToken());
    }

    public function testDecoratorCachesAndRenewsUsingAFreshAssertion(): void
    {
        [$privateKey] = KeyPair::rsa();
        $assertions = [];
        $apiCalls = 0;
        $client = new MockHttpClient(function (string $method, string $url, array $options) use (&$assertions, &$apiCalls): MockResponse {
            if ($url === 'https://oauth.example/token') {
                parse_str($options['body'], $body);
                $assertions[] = $body['client_assertion'];

                return new MockResponse(json_encode(['access_token' => 'token-' . count($assertions)], JSON_THROW_ON_ERROR));
            }
            ++$apiCalls;
            self::assertContains('Authorization: Bearer token-' . count($assertions), $options['headers']);

            return new MockResponse('{}', ['http_code' => $apiCalls === 1 ? 401 : 200]);
        });
        $grant = new PrivateKeyJwtClientCredentialsGrantType($client, 'https://oauth.example/token', 'client', new PrivateKeyJwtAssertion($privateKey));
        $oauthClient = new OAuthHttpClient($client, $grant);

        self::assertSame(200, $oauthClient->request('GET', 'https://api.example/resource')->getStatusCode());
        self::assertCount(2, $assertions);
        self::assertNotSame($assertions[0], $assertions[1]);
        self::assertSame(200, $oauthClient->request('GET', 'https://api.example/resource')->getStatusCode());
        self::assertCount(2, $assertions);
        self::assertSame(3, $apiCalls);
    }

    /** @dataProvider invalidResponses */
    public function testUsesExistingTokenResponseValidation(string $body): void
    {
        [$privateKey] = KeyPair::rsa();
        $grant = new PrivateKeyJwtClientCredentialsGrantType(new MockHttpClient(new MockResponse($body)), 'https://oauth.example/token', 'client', new PrivateKeyJwtAssertion($privateKey));
        $this->expectException(OAuthException::class);

        $grant->getTokens();
    }

    public static function invalidResponses(): array
    {
        return [['not JSON'], ['{}'], ['{"access_token":123}']];
    }

    public function testTokenEndpointErrorsAreNotRetried(): void
    {
        [$privateKey] = KeyPair::rsa();
        $client = new MockHttpClient(new MockResponse('{"error":"invalid_client"}', ['http_code' => 400]));
        $grant = new PrivateKeyJwtClientCredentialsGrantType($client, 'https://oauth.example/token', 'client', new PrivateKeyJwtAssertion($privateKey));

        try {
            $grant->getTokens();
            self::fail('The failed token request was accepted.');
        } catch (OAuthException $exception) {
            $previous = $exception->getPrevious();
            self::assertInstanceOf(ClientExceptionInterface::class, $previous);
            self::assertSame(400, $previous->getResponse()->getStatusCode());
            self::assertSame(1, $client->getRequestsCount());
        }
    }
}
