<?php

declare(strict_types=1);

namespace BenjaminFavre\OAuthHttpClient\Tests\GrantType;

use BenjaminFavre\OAuthHttpClient\GrantType\AuthorizationCodeGrantType;
use BenjaminFavre\OAuthHttpClient\GrantType\ClientCredentialsGrantType;
use BenjaminFavre\OAuthHttpClient\GrantType\PasswordGrantType;
use BenjaminFavre\OAuthHttpClient\GrantType\RefreshTokenGrantType;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;

class ExistingGrantTypesTest extends TestCase
{
    public function testClientCredentialsKeepsBasicAuthentication(): void
    {
        $client = new MockHttpClient(function (string $method, string $url, array $options): MockResponse {
            self::assertSame('POST', $method);
            self::assertSame('https://oauth.example/token', $url);
            self::assertContains('Authorization: Basic ' . base64_encode('client:secret'), $options['headers']);
            self::assertSame('grant_type=client_credentials', $options['body']);

            return new MockResponse('{"access_token":"access"}');
        });

        self::assertSame('access', (new ClientCredentialsGrantType($client, 'https://oauth.example/token', 'client', 'secret'))->getTokens()->getAccessToken());
    }

    public function testAuthorizationCodeAndRefreshKeepTheirParameters(): void
    {
        $bodies = [];
        $client = new MockHttpClient(function (string $method, string $url, array $options) use (&$bodies): MockResponse {
            parse_str($options['body'], $body);
            $bodies[] = $body;

            return new MockResponse('{"access_token":"access","refresh_token":"refresh"}');
        });
        $grant = new AuthorizationCodeGrantType($client, 'https://oauth.example/token', 'code', 'client', 'secret');
        self::assertSame('access', $grant->getTokens()->getAccessToken());
        $refreshGrant = $grant->getRefreshTokenGrant('refresh');
        self::assertInstanceOf(RefreshTokenGrantType::class, $refreshGrant);
        self::assertSame('access', $refreshGrant->getTokens()->getAccessToken());
        self::assertSame([
            ['grant_type' => 'authorization_code', 'client_id' => 'client', 'client_secret' => 'secret', 'code' => 'code'],
            ['grant_type' => 'refresh_token', 'client_id' => 'client', 'client_secret' => 'secret', 'refresh_token' => 'refresh'],
        ], $bodies);
    }

    public function testPasswordGrantKeepsItsOptionalClientCredentials(): void
    {
        $bodies = [];
        $client = new MockHttpClient(function (string $method, string $url, array $options) use (&$bodies): MockResponse {
            parse_str($options['body'], $body);
            $bodies[] = $body;

            return new MockResponse('{"access_token":"access"}');
        });
        (new PasswordGrantType($client, 'https://oauth.example/token', 'user', 'password'))->getTokens();
        (new PasswordGrantType($client, 'https://oauth.example/token', 'user', 'password', 'client', 'secret'))->getTokens();

        self::assertSame([
            ['grant_type' => 'password', 'username' => 'user', 'password' => 'password'],
            ['grant_type' => 'password', 'username' => 'user', 'password' => 'password', 'client_id' => 'client', 'client_secret' => 'secret'],
        ], $bodies);
    }
}
