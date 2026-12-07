# OAuth 2 decorator for the Symfony HTTP Client

A decorator for the [Symfony HTTP Client](https://symfony.com/doc/current/http_client.html) that helps you call APIs endpoints protected with OAuth 2.
It handles all the authentication protocol with the OAuth 2 server and let you focus solely on making your business API calls.

Designed to be minimalist and lightweight, it depends only on the Symfony Contracts and the PHP JSON and OpenSSL extensions.

OAuth 2 is a relatively complex protocol which offers to authenticate in a wide variety of manners (called Grant Types in the OAuth jargon).
This decorator aims to provide all standard Grant Types out of the box. Too often however, the OAuth 2 server you will have to authenticate to will not follow strict OAuth 2 standard.
This is why the decorator has been designed such a way that every step of the authentication process is customizable.

## Installation

    composer require benjaminfavre/oauth2-http-client

## Usage

```php
use Symfony\Component\HttpClient\HttpClient;
use BenjaminFavre\OAuthHttpClient\OAuthHttpClient;
use BenjaminFavre\OAuthHttpClient\GrantType\ClientCredentialsGrantType;

$httpClient = HttpClient::create(); 

// Here we will use the client credentials grant type but it could be any other grant type
$grantType = new ClientCredentialsGrantType(
    $httpClient,
    'https://github.com/login/oauth/access_token', // The OAuth server token URL
    'the-client-id',
    'the-client-password'
);

$httpClient = new OAuthHttpClient($httpClient, $grantType);

// Then use $httpClient to make your API calls:
// $httpClient->request(...);
```

### Private key JWT client authentication

Use `PrivateKeyJwtClientCredentialsGrantType` for the client credentials flow with private key JWT authentication.
It implements the client authentication profile from [RFC 7523, sections 2.2 and 3](https://www.rfc-editor.org/rfc/rfc7523.html#section-2.2).
The grant remains `client_credentials`; the signed JWT replaces the client secret.

```php
use BenjaminFavre\OAuthHttpClient\ClientAuthentication\PrivateKeyJwtAssertion;
use BenjaminFavre\OAuthHttpClient\GrantType\PrivateKeyJwtClientCredentialsGrantType;
use BenjaminFavre\OAuthHttpClient\OAuthHttpClient;
use Symfony\Component\HttpClient\HttpClient;

$httpClient = HttpClient::create();
$privateKey = file_get_contents('/secure/path/private_key.pem');
if ($privateKey === false) {
    throw new RuntimeException('Unable to read the private key.');
}

$assertion = new PrivateKeyJwtAssertion(
    $privateKey,
    'the-private-key-passphrase', // Empty string for an unencrypted key
    'the-registered-key-id',      // Optional; no fingerprint is calculated automatically
    60,                          // Assertion lifetime in seconds; defaults to 60
    'RS256'                      // Signing algorithm; defaults to RS256
);
$grantType = new PrivateKeyJwtClientCredentialsGrantType(
    $httpClient,
    'https://oauth.example.com/token',
    'the-client-id',
    $assertion
);
$httpClient = new OAuthHttpClient($httpClient, $grantType);
```

Register the corresponding public key or certificate with the OAuth server according to its requirements.
The signing algorithm must match the private key and be supported by the OAuth server:

| Algorithm | Private key requirement |
| --- | --- |
| `RS256`, `RS384`, `RS512` | RSA with at least 2048 bits |
| `ES256` | EC P-256 (`prime256v1`) |
| `ES384` | EC P-384 (`secp384r1`) |
| `ES512` | EC P-521 (`secp521r1`) |

RS256 remains the default. The optional fifth `$algorithm` argument selects the algorithm; for example,
`new PrivateKeyJwtAssertion($ecPrivateKey, algorithm: 'ES256')` uses a P-256 private key.
The key type and EC curve are validated against the selected algorithm. RSA keys below 2048 bits are always rejected.
All six algorithms work with PHP 8.0 and later; no additional runtime package is needed.
Assertions use `iss` and `sub` equal to the client ID, an optional `kid`, integer `iat` and `exp` values,
and a fresh random `jti` on every token request. ECDSA signatures use the fixed-width JWS format required by RFC 7518.
The token URL is used as `aud` by default; pass a fifth `$audience` argument to the grant when your server requires a different value.
Only `client_id`, `client_assertion_type`, `client_assertion` and `grant_type` are sent in the form body; no client secret or Basic authentication is added.
Use an HTTPS token endpoint and a token HTTP client without preconfigured client-secret authentication.

This implementation targets the original RFC 7523 profile (`typ: JWT`). The JWT is a client assertion, not the access token returned by the OAuth server.
It does not implement the JWT bearer authorization grant from section 2.1 or change the decorator's caching, refresh or retry behavior.
The assertion signer can also be used from a custom `GrantTypeInterface` implementation.

## How it works

Each time you make an HTTP request, the decorator will:
- Fetch an access token from cache or from the OAuth server if none is in cache;
- Modify your request to add the access token (usually in a header);
- Make the API call and return the response;
- Optionally, try again with a new access token if the first API call failed because of token expiration.

## Customization

Implement any of the following interfaces in order to customize the relevant authentication step, and pass an instance of your class via the relevant Decorator setter.

### GrantTypeInterface

A class in charge of fetching an access token from the OAuth server.
The decorator comes with the following grant implementations:
- AuthorizationCodeGrantType;
- ClientCredentialsGrantType;
- PrivateKeyJwtClientCredentialsGrantType (client credentials with private key JWT authentication);
- PasswordGrantType;
- RefreshTokenGrantType.

### TokensCacheInterface

A class in charge of storing and fetching tokens from cache.
By default, the decorator uses MemoryTokensCache that caches the tokens in memory.

### RequestSignerInterface

A class in charge of modifying the API request in order to add the access token.
By default, the decorator uses BearerHeaderRequestSigner that adds the access token in the Authorization header.
You can use the HeaderRequestSigner to add the access token in another header, or you can implement the interface for more customization.

### ResponseCheckerInterface

A class in charge of checking if the API call failed because of a token expiration.
By default, the decorator uses StatusCode401ResponseChecker that identifies 401 response codes as the signal the access token needs to be renewed.
It can lead to false positives (401 response code can be returned for other reasons than token expiration), so you can implement the interface if your OAuth server returns exploitable fine-grained error reasons.

## Full Symfony-specific example

Here is a full example of how to use this library inside a Symfony application.

- with custom Grant Type
- with Redis as a cache layer
- with [scoped](https://symfony.com/doc/current/http_client.html#scoping-client) HTTP Client definition
- with different URLs for the OAuth server and the API

First of all, we need to define 2 HTTP Clients: one for the OAuth server and one for the API.

```yaml
framework:
    http_client:
        scoped_clients:
            sharepoint_oauth.client:
                scope: '%env(resolve:SHAREPOINT_OAUTH_URL)%'
                headers:
                    Accept: 'application/json;odata=verbose'
                # other specific headers or settings if needed
            sharepoint_api.client:
                scope: '%env(resolve:SHAREPOINT_API_URL)%'
                headers:
                    Accept: 'application/json;odata=verbose'
                # other specific headers or settings if needed
```

Second, we need to define a custom Grant Type that will fetch the access token from the OAuth server to connect to SharePoint and will use `sharepoint_oauth.client` defined above. 

It differs from a built-in `ClientCredentialsGrantType` on purpose, to show how we can customize the authentication process:

```php
<?php

declare(strict_types=1);

namespace App\Sharepoint;

use BenjaminFavre\OAuthHttpClient\GrantType\GrantTypeInterface;
use BenjaminFavre\OAuthHttpClient\GrantType\Tokens;
use BenjaminFavre\OAuthHttpClient\GrantType\TokensExtractor;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Contracts\HttpClient\HttpClientInterface;

final class CustomClientCredentialsGrantType implements GrantTypeInterface
{
    use TokensExtractor;

    public function __construct(
        private HttpClientInterface $client,
        private string $sharepointOauthClientId,
        private string $sharepointOauthClientSecret,
        private string $sharepointOauthUrl,
        private string $sharepointOauthResource,
    ) {
    }

    public function getTokens(): Tokens
    {
        $response = $this->client->request(Request::METHOD_POST, $this->sharepointOauthUrl, [
            'body' => http_build_query([
                'grant_type' => 'client_credentials',
                'client_id' => $this->sharepointOauthClientId,
                'client_secret' => $this->sharepointOauthClientSecret,
                'resource' => $this->sharepointOauthResource,
            ]),
        ]);

        return $this->extractTokens($response);
    }
}
```

In order to pass the required parameters to the Grant Type, we need to define the service in `service.yaml` and bind parameters:

```yaml
services:
    App\Sharepoint\CustomClientCredentialsGrantType:
        bind:
            $client: '@sharepoint_oauth.client'
            string $sharepointOauthClientId: '%env(SHAREPOINT_OAUTH_CLIENT_ID)%'
            string $sharepointOauthClientSecret: '%env(SHAREPOINT_OAUTH_CLIENT_SECRET)%'
            string $sharepointOauthResource: '%env(SHAREPOINT_OAUTH_RESOURCE)%'
            string $sharepointOauthUrl: '%env(SHAREPOINT_OAUTH_URL)%'
```

Then, we need to define our cache layer instead of default `in-memory`, by adding the following service definition to `services.yaml`:

```yaml
BenjaminFavre\OAuthHttpClient\TokensCache\SymfonyTokensCacheAdapter:
    bind:
        $cache: '@cache.app'
        $cacheKey: 'sharepoint'
```

`@cache.app` is an application cache, configured in your system. In our example, this is a Redis cache:

```yaml
framework:
    cache:
        app: cache.adapter.redis
        default_redis_provider: '%env(REDIS_URL)%'
```

Finally, we can define our `OAuthHttpClient` service in `services.yaml` that uses `sharepoint_api.client` and sets configured Redis cache:

```yaml
BenjaminFavre\OAuthHttpClient\OAuthHttpClient:
    bind:
        $client: '@sharepoint_api.client'
        $grant: '@App\Sharepoint\CustomClientCredentialsGrantType'
    calls:
        - [ setCache, [ '@BenjaminFavre\OAuthHttpClient\TokensCache\SymfonyTokensCacheAdapter' ] ]
```

After this, `OAuthHttpClient` service is ready to be used in your application in any other classes:

```php
public function __construct(
    private OAuthHttpClient $sharepointClient,
) {
}
```

## Development

Run `composer install`, then `composer test` and `composer analyse`.
The JWT tests generate synthetic RSA and EC keys, verify signatures independently with the public key, and use Symfony's mock HTTP client; they do not contact an OAuth server.
