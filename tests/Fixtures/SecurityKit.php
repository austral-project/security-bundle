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

namespace Austral\SecurityBundle\Tests\Fixtures;

use Austral\EntityBundle\EventSubscriber\EntityManagerEventSubscriber;
use Austral\SecurityBundle\Entity\Interfaces\GroupInterface;
use Austral\SecurityBundle\Entity\Interfaces\PasskeyInterface;
use Austral\SecurityBundle\Entity\Interfaces\RoleInterface;
use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Austral\SecurityBundle\EntityManager\GroupEntityManager;
use Austral\SecurityBundle\EntityManager\PasskeyEntityManager;
use Austral\SecurityBundle\EntityManager\RoleEntityManager;
use Austral\SecurityBundle\EntityManager\UserEntityManager;
use Austral\SecurityBundle\Listener\PasswordListener;
use Austral\SecurityBundle\Passkey\PasskeyCeremony;
use Austral\SecurityBundle\Passkey\PasskeyChallenges;
use Austral\SecurityBundle\Passkey\PasskeyManager;
use Austral\SecurityBundle\Password\PasswordUpdater;
use Austral\SecurityBundle\Tests\Fixtures\Entity\Group;
use Austral\SecurityBundle\Tests\Fixtures\Entity\Passkey;
use Austral\SecurityBundle\Tests\Fixtures\Entity\Role;
use Austral\SecurityBundle\Tests\Fixtures\Entity\User;
use Austral\SecurityBundle\TwoFactor\TwoFactorCipher;
use Austral\SecurityBundle\TwoFactor\TwoFactorManager;
use Austral\SecurityBundle\TwoFactor\TwoFactorStorage;
use Doctrine\Common\EventManager;
use Doctrine\DBAL\DriverManager;
use Doctrine\ORM\Configuration;
use Doctrine\ORM\EntityManager;
use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\Events;
use Doctrine\ORM\Mapping\Driver\AttributeDriver;
use Doctrine\ORM\Tools\ResolveTargetEntityListener;
use Doctrine\ORM\Tools\SchemaTool;
use OTPHP\TOTP;
use Psr\Clock\ClockInterface;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\PasswordHasher\Hasher\PasswordHasherFactory;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasher;
use Symfony\Component\Security\Core\Role\RoleHierarchy;

/**
 * The services of the bundle on an in-memory SQLite database, as the container wires them.
 */
final class SecurityKit
{
  /**
   * 32 bytes in base64, for the tests only.
   */
  public const string ENCRYPTION_KEY = 'a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2s=';

  public readonly EntityManagerInterface $doctrine;
  public readonly EventDispatcher $dispatcher;
  public readonly UserPasswordHasher $hasher;
  public readonly PasswordUpdater $passwordUpdater;
  public readonly UserEntityManager $users;
  public readonly RoleEntityManager $roles;
  public readonly GroupEntityManager $groups;
  public readonly PasskeyEntityManager $passkeys;

  public function __construct()
  {
    $config = new Configuration();
    $config->setMetadataDriverImpl(new AttributeDriver([__DIR__.'/Entity']));
    $config->enableNativeLazyObjects(true);

    $resolver = new ResolveTargetEntityListener();
    $resolver->addResolveTargetEntity(UserInterface::class, User::class, []);
    $resolver->addResolveTargetEntity(RoleInterface::class, Role::class, []);
    $resolver->addResolveTargetEntity(GroupInterface::class, Group::class, []);
    $resolver->addResolveTargetEntity(PasskeyInterface::class, Passkey::class, []);
    $eventManager = new EventManager();
    $eventManager->addEventListener([Events::loadClassMetadata, Events::onClassMetadataNotFound], $resolver);

    $connection = DriverManager::getConnection(['driver' => 'pdo_sqlite', 'memory' => true], $config);
    $this->doctrine = new EntityManager($connection, $config, $eventManager);
    new SchemaTool($this->doctrine)->createSchema($this->doctrine->getMetadataFactory()->getAllMetadata());

    // Cheap hasher for the tests; the applications use "auto".
    $this->hasher = new UserPasswordHasher(new PasswordHasherFactory([
      UserInterface::class => ['algorithm' => 'bcrypt', 'cost' => 4],
    ]));
    $this->passwordUpdater = new PasswordUpdater($this->hasher);

    $this->dispatcher = new EventDispatcher();
    $this->dispatcher->addSubscriber(new EntityManagerEventSubscriber());
    $this->dispatcher->addListener('austral.entity_manager.update', new PasswordListener($this->passwordUpdater)->update(...));

    $this->users = new UserEntityManager($this->doctrine, $this->dispatcher, User::class);
    $this->roles = new RoleEntityManager($this->doctrine, $this->dispatcher, Role::class);
    $this->groups = new GroupEntityManager($this->doctrine, $this->dispatcher, Group::class);
    $this->passkeys = new PasskeyEntityManager($this->doctrine, $this->dispatcher, Passkey::class);
  }

  /**
   * An active user saved with this password.
   */
  public function user(string $email = 'jane@austral.dev', string $password = 'secret', ?string $username = null): User
  {
    $user = new User();
    $user->setEmail($email)->setUsername($username ?? $email)->setIsActive(true)->setPlainPassword($password);
    $this->users->updateUser($user);

    return $user;
  }

  public function role(string $role, ?string $name = null): Role
  {
    $entity = new Role();
    $entity->setRole($role)->setName($name ?? $role);
    $this->roles->update($entity);

    return $entity;
  }

  public function group(string $keyname): Group
  {
    $entity = new Group();
    $entity->setKeyname($keyname)->setName($keyname);
    $this->groups->update($entity);

    return $entity;
  }

  /**
   * twoFactor
   * The two-factor authentication of the users of the kit.
   *
   * @param ClockInterface       $clock
   * @param array<string, mixed> $options Other arguments of TwoFactorManager, by name
   * @param string|null          $key
   *
   * @return TwoFactorManager
   */
  public function twoFactor(ClockInterface $clock, array $options = [], ?string $key = self::ENCRYPTION_KEY): TwoFactorManager
  {
    $roleHierarchy = new RoleHierarchy([UserInterface::ROLE_ROOT => [UserInterface::ROLE_ADMIN_ACCESS, UserInterface::ROLE_USER_ACCESS]]);

    return new TwoFactorManager(new TwoFactorStorage($this->users), new TwoFactorCipher($key), $this->dispatcher, $roleHierarchy, $clock, ...$options);
  }

  /**
   * passkeyManager
   * The passkeys of the users of the kit.
   *
   * @param ClockInterface $clock
   * @param string|null    $relyingPartyId
   *
   * @return PasskeyManager
   */
  public function passkeyManager(ClockInterface $clock, ?string $relyingPartyId = null): PasskeyManager
  {
    return new PasskeyManager($this->passkeys, new TwoFactorStorage($this->users), new PasskeyCeremony(), new PasskeyChallenges($clock), $this->dispatcher, $clock, $relyingPartyId);
  }

  /**
   * passkey
   * A passkey saved without the browser, whose credential is never read.
   *
   * @param User                    $user
   * @param string                  $name
   * @param \DateTimeImmutable|null $createdAt
   *
   * @return PasskeyInterface
   */
  public function passkey(User $user, string $name = 'Phone', ?\DateTimeImmutable $createdAt = null): PasskeyInterface
  {
    $passkey = $this->passkeys->create()->register($user, hash('sha256', $name), '{"counter":1}', 'www.austral-docs.test', $name, $createdAt ?? new \DateTimeImmutable('2026-12-28 10:00:00'));
    $this->passkeys->update($passkey);

    return $passkey;
  }

  /**
   * totp
   * The code an authenticator application shows.
   *
   * @param string         $secret
   * @param ClockInterface $clock
   * @param int            $offset Seconds
   *
   * @return string
   */
  public function totp(string $secret, ClockInterface $clock, int $offset = 0): string
  {
    if ('' === $secret)
    {
      throw new \InvalidArgumentException('The secret is empty.');
    }

    return TOTP::createFromSecret($secret, $clock)->at(max(0, $clock->now()->getTimestamp() + $offset));
  }

  /**
   * The next reads come from the database, not from the identity map.
   */
  public function clear(): void
  {
    $this->doctrine->clear();
  }
}
