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

namespace Austral\SecurityBundle\Entity\Interfaces;

use Austral\Contracts\Entity\EntityInterface;

/**
 * Austral Passkey Interface.
 *
 * The passkeys are written by PasskeyManager only: no setter here.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 *
 * @extends EntityInterface<object>
 */
interface PasskeyInterface extends EntityInterface
{
  /**
   * register
   * The values of a new passkey, written once by PasskeyManager.
   *
   * @param UserInterface      $user
   * @param string             $credentialHash SHA-256 of the id of the credential
   * @param string             $credential     Credential record of webauthn-lib, in JSON
   * @param string             $relyingPartyId
   * @param string             $name
   * @param \DateTimeImmutable $createdAt
   *
   * @return self
   *
   * @throws \LogicException when the passkey already has a user
   */
  public function register(UserInterface $user, string $credentialHash, string $credential, string $relyingPartyId, string $name, \DateTimeImmutable $createdAt): self;

  /**
   * getUser
   *
   * @return UserInterface
   *
   * @throws \LogicException before register()
   */
  public function getUser(): UserInterface;

  /**
   * getCredentialHash
   *
   * @return string SHA-256 of the id of the credential: an id can be too long for a unique index
   */
  public function getCredentialHash(): string;

  /**
   * getCredential
   *
   * @return string Credential record of webauthn-lib, in JSON: the public key and the counter, no secret
   */
  public function getCredential(): string;

  /**
   * getRelyingPartyId
   *
   * @return string Domain of the passkey: it works on this domain and its subdomains only
   */
  public function getRelyingPartyId(): string;

  /**
   * getName
   *
   * @return string Name given by the user
   */
  public function getName(): string;

  /**
   * getCreatedAt
   *
   * @return \DateTimeImmutable
   */
  public function getCreatedAt(): \DateTimeImmutable;

  /**
   * getLastUsedAt
   *
   * @return \DateTimeImmutable|null Null until the first login
   */
  public function getLastUsedAt(): ?\DateTimeImmutable;
}
