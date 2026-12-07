<?php

declare(strict_types=1);

namespace BenjaminFavre\OAuthHttpClient\GrantType;

use BenjaminFavre\OAuthHttpClient\ClientAuthentication\PrivateKeyJwtAssertion;
use Symfony\Contracts\HttpClient\Exception\TransportExceptionInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;

/**
 * Client credentials grant with RFC 7523 private key JWT authentication.
 *
 * @psalm-api
 */
class PrivateKeyJwtClientCredentialsGrantType implements GrantTypeInterface
{
    use TokensExtractor;

    private HttpClientInterface $client;

    private string $tokenUrl;

    private string $clientId;

    private PrivateKeyJwtAssertion $assertion;

    private string $audience;

    /**
     * @param HttpClientInterface $client A HTTP client to communicate with the OAuth server.
     * @param string $tokenUrl The full URL of the token endpoint of the OAuth server.
     * @param string $clientId The OAuth client ID.
     * @param PrivateKeyJwtAssertion $assertion The signer used to create a fresh assertion per request.
     * @param string|null $audience An optional audience agreed with the OAuth server; defaults to the token URL.
     */
    public function __construct(
        HttpClientInterface $client,
        string $tokenUrl,
        string $clientId,
        PrivateKeyJwtAssertion $assertion,
        ?string $audience = null,
    ) {
        $this->client = $client;
        $this->tokenUrl = $tokenUrl;
        $this->clientId = $clientId;
        $this->assertion = $assertion;
        $this->audience = $audience ?? $tokenUrl;
    }

    /**
     * @inheritDoc
     *
     * @throws TransportExceptionInterface
     */
    #[\Override]
    public function getTokens(): Tokens
    {
        $response = $this->client->request('POST', $this->tokenUrl, [
            'headers' => ['Content-Type' => 'application/x-www-form-urlencoded', 'Accept' => 'application/json'],
            'body' => http_build_query([
                'grant_type' => 'client_credentials',
                'client_id' => $this->clientId,
                'client_assertion_type' => 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
                'client_assertion' => $this->assertion->create($this->clientId, $this->audience),
            ]),
        ]);

        return $this->extractTokens($response);
    }
}
