<?php

/*
 * This file is part of the Austral Security Bundle package.
 *
 * (c) Austral <support@austral.dev>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

declare(strict_types=1);

namespace Austral\SecurityBundle\Passkey;

use Austral\SecurityBundle\Exception\InvalidPasskeyException;
use Cose\Algorithm\Manager;
use Cose\Algorithm\Signature\ECDSA\ES256;
use Cose\Algorithm\Signature\RSA\RS256;
use Symfony\Component\Serializer\Normalizer\AbstractObjectNormalizer;
use Symfony\Component\Serializer\SerializerInterface;
use Webauthn\AttestationStatement\AttestationStatementSupportManager;
use Webauthn\AttestationStatement\NoneAttestationStatementSupport;
use Webauthn\AttestationStatement\PackedAttestationStatementSupport;
use Webauthn\AuthenticatorAssertionResponse;
use Webauthn\AuthenticatorAssertionResponseValidator;
use Webauthn\AuthenticatorAttestationResponse;
use Webauthn\AuthenticatorAttestationResponseValidator;
use Webauthn\AuthenticatorSelectionCriteria;
use Webauthn\CeremonyStep\CeremonyStepManagerFactory;
use Webauthn\CredentialRecord;
use Webauthn\Denormalizer\WebauthnSerializerFactory;
use Webauthn\PublicKeyCredential;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialDescriptor;
use Webauthn\PublicKeyCredentialParameters;
use Webauthn\PublicKeyCredentialRequestOptions;
use Webauthn\PublicKeyCredentialRpEntity;
use Webauthn\PublicKeyCredentialUserEntity;

/**
 * Austral Passkey Ceremony.
 *
 * The WebAuthn part of the passkeys, with web-auth/webauthn-lib: the options given to the browser, and the check of its
 * responses (challenge, origin, relying party, signature, presence and verification of the user, counter). It knows
 * neither the session nor the database.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class PasskeyCeremony
{
  /**
   * Bytes of a response of the browser: a real one has a few thousand.
   */
  public const int RESPONSE_LENGTH = 65536;

  /**
   * creationOptions
   *
   * @param string       $challenge
   * @param string       $relyingPartyId
   * @param string       $relyingPartyName
   * @param string       $userId
   * @param string       $userName
   * @param string       $userDisplayName
   * @param list<string> $credentials      Credential records already saved: the same device is not registered twice
   *
   * @return PublicKeyCredentialCreationOptions
   */
  public function creationOptions(string $challenge, string $relyingPartyId, string $relyingPartyName, string $userId, string $userName, string $userDisplayName, array $credentials = []): PublicKeyCredentialCreationOptions
  {
    $relyingParty = PublicKeyCredentialRpEntity::create('', $relyingPartyId);
    // The argument is deprecated by webauthn-lib, but WebAuthn needs a name and some browsers show it
    $relyingParty->name = $relyingPartyName;
    $serializer = $this->serializer();

    return PublicKeyCredentialCreationOptions::create(
      $relyingParty,
      PublicKeyCredentialUserEntity::create($userName, $userId, $userDisplayName),
      $challenge,
      [PublicKeyCredentialParameters::createPk(ES256::ID), PublicKeyCredentialParameters::createPk(RS256::ID)],
      AuthenticatorSelectionCriteria::create(
        userVerification: AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_REQUIRED,
        residentKey: AuthenticatorSelectionCriteria::RESIDENT_KEY_REQUIREMENT_REQUIRED,
      ),
      PublicKeyCredentialCreationOptions::ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
      array_map(fn (string $credential): PublicKeyCredentialDescriptor => $this->record($serializer, $credential)->getPublicKeyCredentialDescriptor(), $credentials),
      PasskeyChallenges::LIFETIME * 1000,
    );
  }

  /**
   * requestOptions
   * No credential in the options: they tell nothing about the users.
   *
   * @param string $challenge
   * @param string $relyingPartyId
   *
   * @return PublicKeyCredentialRequestOptions
   */
  public function requestOptions(string $challenge, string $relyingPartyId): PublicKeyCredentialRequestOptions
  {
    return PublicKeyCredentialRequestOptions::create(
      $challenge,
      $relyingPartyId,
      [],
      PublicKeyCredentialRequestOptions::USER_VERIFICATION_REQUIREMENT_REQUIRED,
      PasskeyChallenges::LIFETIME * 1000,
    );
  }

  /**
   * json
   *
   * @param PublicKeyCredentialCreationOptions|PublicKeyCredentialRequestOptions|CredentialRecord $data
   *
   * @return string
   */
  public function json(PublicKeyCredentialCreationOptions|PublicKeyCredentialRequestOptions|CredentialRecord $data): string
  {
    return $this->serializer()->serialize($data, 'json', [AbstractObjectNormalizer::SKIP_NULL_VALUES => true]);
  }

  /**
   * load
   * Reads the response of the browser, not checked yet.
   *
   * @param string $response JSON of the PublicKeyCredential
   *
   * @return PublicKeyCredential
   *
   * @throws InvalidPasskeyException
   */
  public function load(string $response): PublicKeyCredential
  {
    if ('' === $response || \strlen($response) > self::RESPONSE_LENGTH)
    {
      throw new InvalidPasskeyException('The response of the browser is empty or too long.');
    }
    try
    {
      return $this->serializer()->deserialize($response, PublicKeyCredential::class, 'json');
    }
    // Any error, also a type error: the response is what the browser sent
    catch (\Throwable $exception)
    {
      throw new InvalidPasskeyException('The response of the browser cannot be read.', $exception);
    }
  }

  /**
   * checkRegistration
   *
   * @param PublicKeyCredential                $credential
   * @param PublicKeyCredentialCreationOptions $options    Options made by the server
   * @param string                             $origin     Origin of the request (scheme, host and port)
   *
   * @return CredentialRecord
   *
   * @throws InvalidPasskeyException
   */
  public function checkRegistration(PublicKeyCredential $credential, PublicKeyCredentialCreationOptions $options, string $origin): CredentialRecord
  {
    $response = $credential->response;
    if (!$response instanceof AuthenticatorAttestationResponse || $response->clientDataJSON->crossOrigin)
    {
      throw new InvalidPasskeyException('The response is not the one of a registration on this page.');
    }
    try
    {
      return AuthenticatorAttestationResponseValidator::create($this->ceremonies($origin)->creationCeremony())
        ->check($response, $options, (string) $options->rp->id);
    }
    catch (\Throwable $exception)
    {
      throw new InvalidPasskeyException('The registration is refused.', $exception);
    }
  }

  /**
   * checkLogin
   *
   * @param PublicKeyCredential               $credential
   * @param PublicKeyCredentialRequestOptions $options    Options made by the server
   * @param string                            $origin     Origin of the request (scheme, host and port)
   * @param string                            $saved      Credential record saved, in JSON
   * @param string                            $userId     User of the passkey
   *
   * @return CredentialRecord With its new counter
   *
   * @throws InvalidPasskeyException
   */
  public function checkLogin(PublicKeyCredential $credential, PublicKeyCredentialRequestOptions $options, string $origin, string $saved, string $userId): CredentialRecord
  {
    $response = $credential->response;
    if (!$response instanceof AuthenticatorAssertionResponse || $response->clientDataJSON->crossOrigin)
    {
      throw new InvalidPasskeyException('The response is not the one of a login on this page.');
    }
    // webauthn-lib accepts a response without a user when it is given one: the login does not know the user before
    if (null === $response->userHandle || !hash_equals($userId, $response->userHandle))
    {
      throw new InvalidPasskeyException('The passkey is not the one of the user of the response.');
    }
    try
    {
      return AuthenticatorAssertionResponseValidator::create($this->ceremonies($origin)->requestCeremony())
        ->check($this->record($this->serializer(), $saved), $response, $options, (string) $options->rpId, $userId);
    }
    catch (\Throwable $exception)
    {
      throw new InvalidPasskeyException('The login is refused.', $exception);
    }
  }

  /**
   * record
   *
   * @param SerializerInterface $serializer
   * @param string              $credential Credential record saved, in JSON
   *
   * @return CredentialRecord
   */
  private function record(SerializerInterface $serializer, string $credential): CredentialRecord
  {
    return $serializer->deserialize($credential, CredentialRecord::class, 'json');
  }

  /**
   * ceremonies
   *
   * @param string $origin The only one accepted: not its subdomains
   *
   * @return CeremonyStepManagerFactory
   */
  private function ceremonies(string $origin): CeremonyStepManagerFactory
  {
    $factory = new CeremonyStepManagerFactory();
    $factory->setAllowedOrigins([$origin]);
    $factory->setAlgorithmManager($this->algorithms());
    $factory->setAttestationStatementSupportManager($this->attestations());

    return $factory;
  }

  /**
   * serializer
   *
   * @return SerializerInterface
   */
  private function serializer(): SerializerInterface
  {
    return new WebauthnSerializerFactory($this->attestations())->create();
  }

  /**
   * attestations
   * No attestation is asked. A browser can still give the one that a device signs with the passkey itself ("packed"):
   * WebAuthn lets it as it is.
   *
   * @return AttestationStatementSupportManager
   */
  private function attestations(): AttestationStatementSupportManager
  {
    return AttestationStatementSupportManager::create([
      NoneAttestationStatementSupport::create(),
      PackedAttestationStatementSupport::create($this->algorithms()),
    ]);
  }

  /**
   * algorithms
   * Those of the platforms: ES256 everywhere, RS256 for Windows.
   *
   * @return Manager
   */
  private function algorithms(): Manager
  {
    return Manager::create()->add(ES256::create(), RS256::create());
  }
}
