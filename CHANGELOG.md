CHANGELOG
=========

Unreleased
----------

* Add RFC 7523 private key JWT client authentication for the client credentials grant using OpenSSL.
* Support RS256 (default), RS384, RS512, ES256, ES384 and ES512 with algorithm-specific key validation.
* Add configurable assertion lifetime, key ID and audience without changing the existing grant types.

2.0
---

* Bump PHP version to `>.8.0`
* Compatibility with Symfony 6 :
  * Bump `symfony/http-client-contracts` to `^3.0`
  * Bump `symfony/cache-contracts` to `^3.0`

