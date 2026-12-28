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

namespace Austral\SecurityBundle\Entity;

use Austral\EntityBundle\Entity\Entity;
use Austral\SecurityBundle\Entity\Interfaces\PasskeyInterface;
use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use Symfony\Component\Uid\Uuid;

/**
 * Austral Passkey.
 *
 * A passkey (WebAuthn) of a user: he logs in with it instead of his password.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 *
 * @extends Entity<object>
 */
#[ORM\MappedSuperclass]
abstract class Passkey extends Entity implements PasskeyInterface
{
  /**
   * @var string
   */
  #[ORM\Column(name: 'id', type: Types::STRING, length: 40)]
  #[ORM\Id]
  protected string $id;

  /**
   * @var UserInterface|null
   */
  #[ORM\ManyToOne(targetEntity: UserInterface::class)]
  #[ORM\JoinColumn(name: 'user_id', referencedColumnName: 'id', nullable: false, onDelete: 'CASCADE')]
  protected ?UserInterface $user = null;

  /**
   * @var string
   */
  #[ORM\Column(name: 'credential_hash', type: Types::STRING, length: 64, unique: true)]
  protected string $credentialHash = '';

  /**
   * @var string
   */
  #[ORM\Column(name: 'credential', type: Types::TEXT)]
  protected string $credential = '';

  /**
   * @var string
   */
  #[ORM\Column(name: 'relying_party_id', type: Types::STRING, length: 255)]
  protected string $relyingPartyId = '';

  /**
   * @var string
   */
  #[ORM\Column(name: 'name', type: Types::STRING, length: 255)]
  protected string $name = '';

  /**
   * @var \DateTimeImmutable
   */
  #[ORM\Column(name: 'created_at', type: Types::DATETIME_IMMUTABLE)]
  protected \DateTimeImmutable $createdAt;

  /**
   * @var \DateTimeImmutable|null
   */
  #[ORM\Column(name: 'last_used_at', type: Types::DATETIME_IMMUTABLE, nullable: true)]
  protected ?\DateTimeImmutable $lastUsedAt = null;

  /**
   * Passkey constructor
   */
  public function __construct()
  {
    parent::__construct();
    $this->id = Uuid::v4()->toRfc4122();
    $this->createdAt = new \DateTimeImmutable();
  }

  /**
   * {@inheritDoc}
   */
  public function __toString(): string
  {
    return $this->name;
  }

  /**
   * arrayObject
   *
   * @return array<string, mixed>
   */
  public function arrayObject(): array
  {
    return [
      'id' => $this->getId(),
      'user' => $this->user?->getId(),
      'name' => $this->name,
      'relyingPartyId' => $this->relyingPartyId,
      'createdAt' => $this->createdAt->format('Y-m-d H:i:s'),
      'lastUsedAt' => $this->lastUsedAt?->format('Y-m-d H:i:s'),
    ];
  }

  /**
   * {@inheritDoc}
   */
  public function register(UserInterface $user, string $credentialHash, string $credential, string $relyingPartyId, string $name, \DateTimeImmutable $createdAt): self
  {
    if (null !== $this->user)
    {
      throw new \LogicException('The passkey already has a user.');
    }
    $this->user = $user;
    $this->credentialHash = $credentialHash;
    $this->credential = $credential;
    $this->relyingPartyId = $relyingPartyId;
    $this->name = $name;
    $this->createdAt = $createdAt;

    return $this;
  }

  /**
   * {@inheritDoc}
   */
  public function getUser(): UserInterface
  {
    return $this->user ?? throw new \LogicException('The passkey has no user.');
  }

  /**
   * {@inheritDoc}
   */
  public function getCredentialHash(): string
  {
    return $this->credentialHash;
  }

  /**
   * {@inheritDoc}
   */
  public function getCredential(): string
  {
    return $this->credential;
  }

  /**
   * {@inheritDoc}
   */
  public function getRelyingPartyId(): string
  {
    return $this->relyingPartyId;
  }

  /**
   * {@inheritDoc}
   */
  public function getName(): string
  {
    return $this->name;
  }

  /**
   * {@inheritDoc}
   */
  public function getCreatedAt(): \DateTimeImmutable
  {
    return $this->createdAt;
  }

  /**
   * {@inheritDoc}
   */
  public function getLastUsedAt(): ?\DateTimeImmutable
  {
    return $this->lastUsedAt;
  }
}
