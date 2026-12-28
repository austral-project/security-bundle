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

namespace Austral\SecurityBundle\EntityManager;

use Austral\EntityBundle\EntityManager\EntityManager;
use Austral\SecurityBundle\Entity\Interfaces\PasskeyInterface;
use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Austral\SecurityBundle\Repository\PasskeyRepository;
use Doctrine\DBAL\Types\Types;

/**
 * Austral Passkey Entity Manager.
 *
 * Reads the passkeys. PasskeyManager adds and removes them: with this entity manager alone, the other sessions of the user
 * stay open.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 *
 * @extends EntityManager<object>
 */
class PasskeyEntityManager extends EntityManager
{
  /**
   * {@inheritDoc}
   */
  public function getRepository(?string $entity = null): ?PasskeyRepository
  {
    return $this->repository instanceof PasskeyRepository ? $this->repository : null;
  }

  /**
   * create
   *
   * @param array<string, mixed> $values
   *
   * @return PasskeyInterface
   *
   * @throws \LogicException when the class of the application does not implement PasskeyInterface
   */
  public function create(array $values = []): PasskeyInterface
  {
    $passkey = parent::create($values);
    if (!$passkey instanceof PasskeyInterface)
    {
      throw new \LogicException(\sprintf('The passkey class must implement "%s".', PasskeyInterface::class));
    }

    return $passkey;
  }

  /**
   * retrieveByCredentialHash
   *
   * @param string $credentialHash
   *
   * @return PasskeyInterface|null
   */
  public function retrieveByCredentialHash(string $credentialHash): ?PasskeyInterface
  {
    return $this->passkeyRepository()->retrieveByCredentialHash($credentialHash);
  }

  /**
   * selectByUser
   *
   * @param UserInterface $user
   *
   * @return list<PasskeyInterface> The oldest first
   */
  public function selectByUser(UserInterface $user): array
  {
    return $this->passkeyRepository()->selectByUser($user->getId());
  }

  /**
   * retrieveByUser
   *
   * @param UserInterface $user
   * @param string        $id
   *
   * @return PasskeyInterface|null Null too when it is the passkey of another user
   */
  public function retrieveByUser(UserInterface $user, string $id): ?PasskeyInterface
  {
    return $this->passkeyRepository()->retrieveByUser($user->getId(), $id);
  }

  /**
   * hasPasskey
   *
   * @param UserInterface $user
   *
   * @return bool
   */
  public function hasPasskey(UserInterface $user): bool
  {
    return $this->passkeyRepository()->hasPasskey($user->getId());
  }

  /**
   * saveUse
   * Saves the credential after a login (counter) and the date, with a conditional update of the database and not with the
   * entity: two logins at the same time cannot both use the same counter, and a login is not a change of the entity (no
   * event).
   *
   * @param PasskeyInterface   $passkey
   * @param string             $credential
   * @param \DateTimeImmutable $usedAt
   *
   * @return bool False when another login changed the credential since it was read, or when the passkey was removed
   */
  public function saveUse(PasskeyInterface $passkey, string $credential, \DateTimeImmutable $usedAt): bool
  {
    $previous = $passkey->getCredential();
    $saved = 1 === $this->getDoctrineEntityManager()->createQueryBuilder()
      ->update($this->passkeyClass(), 'root')
      ->set('root.credential', ':credential')
      ->set('root.lastUsedAt', ':usedAt')
      ->where('root.id = :id')
      ->andWhere('root.credential = :previous')
      ->setParameter('credential', $credential, Types::TEXT)
      ->setParameter('usedAt', $usedAt, Types::DATETIME_IMMUTABLE)
      ->setParameter('id', $passkey->getId())
      ->setParameter('previous', $previous, Types::TEXT)
      ->getQuery()
      ->execute();
    // MySQL does not count a row written with the same values: a synced passkey has no counter, its credential does not
    // change, and two logins can have the same second. The row is then still there with this credential
    if (!$saved && ($credential !== $previous || !$this->passkeyRepository()->hasCredential($passkey->getId(), $credential)))
    {
      return false;
    }
    if ($this->getDoctrineEntityManager()->contains($passkey))
    {
      $this->getDoctrineEntityManager()->refresh($passkey);
    }

    return true;
  }

  /**
   * passkeyClass
   *
   * @return class-string
   *
   * @throws \LogicException when the entity manager has no class
   */
  private function passkeyClass(): string
  {
    return $this->getClass() ?? throw new \LogicException('The entity manager of the passkeys has no class.');
  }

  /**
   * passkeyRepository
   *
   * @return PasskeyRepository
   *
   * @throws \LogicException when the entity of the application has another repository
   */
  private function passkeyRepository(): PasskeyRepository
  {
    return $this->getRepository() ?? throw new \LogicException(\sprintf('The repository of the entity "%s" must be "%s" or a class that extends it.', $this->getClass(), PasskeyRepository::class));
  }
}
