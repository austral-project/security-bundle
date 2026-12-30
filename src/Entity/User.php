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

use Austral\Contracts\File\CropperInterface;
use Austral\EntityBundle\Entity\Entity;
use Austral\EntityBundle\Entity\Traits\EntityTimestampableTrait;
use Austral\EntityFileBundle\Attribute as AustralFile;
use Austral\EntityFileBundle\Entity\Traits\EntityFileCropperTrait;
use Austral\EntityFileBundle\Entity\Traits\EntityFileTrait;
use Austral\SecurityBundle\Entity\Interfaces\GroupInterface;
use Austral\SecurityBundle\Entity\Interfaces\RoleInterface;
use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Doctrine\Common\Collections\ArrayCollection;
use Doctrine\Common\Collections\Collection;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use Symfony\Component\Security\Core\User\UserInterface as SymfonyUserInterface;
use Symfony\Component\Uid\Uuid;

/**
 * Austral User.
 *
 * Mapped superclass of the user of the application (App\Entity\Austral\SecurityBundle\User).
 *
 * In the session, the user keeps only its id, its identifiers, its type, its status, its roles and a fingerprint of
 * its password: isEqualTo() logs the user out when its password, its roles or its two-factor method change, or when it is
 * disabled. Only the version of the two-factor columns is in the session; only TwoFactorStorage writes them.
 *
 * The identifier of the user (getUserIdentifier()) is its id, never a value the user chooses: the session, the "remember me"
 * cookies, the login links and the trusted devices give back this account only, whatever the username or the email of the
 * others.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 *
 * @extends Entity<object>
 *
 * @implements CropperInterface<object>
 */
#[ORM\MappedSuperclass]
abstract class User extends Entity implements UserInterface, CropperInterface
{
  /** @use EntityFileTrait<object> */
  use EntityFileTrait;

  /** @use EntityFileCropperTrait<object> */
  use EntityFileCropperTrait;

  use EntityTimestampableTrait;

  #[ORM\Column(name: 'id', type: Types::STRING, length: 40)]
  #[ORM\Id]
  protected string $id;

  /**
   * @var Collection<int, RoleInterface>
   */
  #[ORM\ManyToMany(targetEntity: RoleInterface::class, inversedBy: 'users', cascade: ['persist'])]
  #[ORM\JoinTable(name: 'austral_security_user_role')]
  #[ORM\JoinColumn(name: 'user_id', referencedColumnName: 'id', onDelete: 'CASCADE')]
  #[ORM\InverseJoinColumn(name: 'role_id', referencedColumnName: 'id', onDelete: 'CASCADE')]
  protected Collection $securityRoles;

  /**
   * @var Collection<int, GroupInterface>
   */
  #[ORM\ManyToMany(targetEntity: GroupInterface::class, inversedBy: 'users', cascade: ['persist'])]
  #[ORM\JoinTable(name: 'austral_security_user_group')]
  #[ORM\JoinColumn(name: 'user_id', referencedColumnName: 'id', onDelete: 'CASCADE')]
  #[ORM\InverseJoinColumn(name: 'group_id', referencedColumnName: 'id', onDelete: 'CASCADE')]
  protected Collection $groups;

  /**
   * @var string
   */
  #[ORM\Column(name: 'username', type: Types::STRING, length: 255, unique: true)]
  protected string $username = '';

  /**
   * @var string
   */
  #[ORM\Column(name: 'email', type: Types::STRING, length: 255, unique: true)]
  protected string $email = '';

  /**
   * @var string|null
   */
  #[ORM\Column(name: 'firstname', type: Types::STRING, length: 255, nullable: true)]
  protected ?string $firstname = null;

  /**
   * @var string|null
   */
  #[ORM\Column(name: 'lastname', type: Types::STRING, length: 255, nullable: true)]
  protected ?string $lastname = null;

  /**
   * @var string|null
   */
  #[ORM\Column(name: 'avatar', type: Types::STRING, length: 255, nullable: true)]
  #[AustralFile\UploadParameters(configName: 'avatar')]
  #[AustralFile\ImageSize]
  #[AustralFile\Croppers(croppers: [new AustralFile\Cropper(name: 'avatar', ratio: '1/1')])]
  protected ?string $avatar = null;

  /**
   * @var string|null
   */
  #[ORM\Column(name: 'avatar_color', type: Types::STRING, length: 34, nullable: true)]
  protected ?string $avatarColor = null;

  /**
   * @var string|null
   */
  #[ORM\Column(name: 'language', type: Types::STRING, length: 20, nullable: true)]
  protected ?string $language = null;

  /**
   * @var string
   */
  #[ORM\Column(name: 'password', type: Types::STRING, length: 255)]
  protected string $password = '';

  /**
   * @var string|null
   */
  protected ?string $plainPassword = null;

  /**
   * @var bool
   */
  #[ORM\Column(name: 'is_active', type: Types::BOOLEAN)]
  protected bool $isActive = false;

  /**
   * @var string|null
   */
  #[ORM\Column(name: 'type_user', type: Types::STRING, length: 255, nullable: true)]
  protected ?string $typeUser = null;

  /**
   * @var string|null
   */
  #[ORM\Column(name: 'interface_theme', type: Types::STRING, length: 255, nullable: true)]
  protected ?string $interfaceTheme = null;

  /**
   * @var string|null
   */
  #[ORM\Column(name: 'password_reset_selector', type: Types::STRING, length: 32, unique: true, nullable: true)]
  protected ?string $passwordResetSelector = null;

  /**
   * @var string|null
   */
  #[ORM\Column(name: 'password_reset_hash', type: Types::STRING, length: 128, nullable: true)]
  protected ?string $passwordResetHash = null;

  /**
   * @var \DateTimeImmutable|null
   */
  #[ORM\Column(name: 'password_reset_expires_at', type: Types::DATETIME_IMMUTABLE, nullable: true)]
  protected ?\DateTimeImmutable $passwordResetExpiresAt = null;

  /**
   * @var string|null
   */
  #[ORM\Column(name: 'two_factor_method', type: Types::STRING, length: 16, nullable: true)]
  protected ?string $twoFactorMethod = null;

  /**
   * Encrypted key of the authenticator application.
   *
   * @var string|null
   */
  #[ORM\Column(name: 'two_factor_secret', type: Types::STRING, length: 255, nullable: true)]
  protected ?string $twoFactorSecret = null;

  /**
   * Encrypted key of an application not confirmed yet.
   *
   * @var string|null
   */
  #[ORM\Column(name: 'two_factor_pending_secret', type: Types::STRING, length: 255, nullable: true)]
  protected ?string $twoFactorPendingSecret = null;

  /**
   * @var \DateTimeImmutable|null
   */
  #[ORM\Column(name: 'two_factor_enabled_at', type: Types::DATETIME_IMMUTABLE, nullable: true)]
  protected ?\DateTimeImmutable $twoFactorEnabledAt = null;

  /**
   * Fingerprints of the recovery codes left.
   *
   * @var list<string>|null
   */
  #[ORM\Column(name: 'two_factor_recovery_codes', type: Types::JSON, nullable: true)]
  protected ?array $twoFactorRecoveryCodes = null;

  /**
   * @var string|null
   */
  #[ORM\Column(name: 'two_factor_email_code_hash', type: Types::STRING, length: 64, nullable: true)]
  protected ?string $twoFactorEmailCodeHash = null;

  /**
   * @var \DateTimeImmutable|null
   */
  #[ORM\Column(name: 'two_factor_email_code_expires_at', type: Types::DATETIME_IMMUTABLE, nullable: true)]
  protected ?\DateTimeImmutable $twoFactorEmailCodeExpiresAt = null;

  /**
   * Codes given since twoFactorAttemptsStartedAt.
   *
   * @var int
   */
  #[ORM\Column(name: 'two_factor_attempts', type: Types::INTEGER, options: ['default' => 0])]
  protected int $twoFactorAttempts = 0;

  /**
   * @var \DateTimeImmutable|null
   */
  #[ORM\Column(name: 'two_factor_attempts_started_at', type: Types::DATETIME_IMMUTABLE, nullable: true)]
  protected ?\DateTimeImmutable $twoFactorAttemptsStartedAt = null;

  /**
   * Time step of the last code of the application used: a code is used once.
   *
   * @var int|null
   */
  #[ORM\Column(name: 'two_factor_totp_step', type: Types::INTEGER, nullable: true)]
  protected ?int $twoFactorTotpStep = null;

  /**
   * Changes with the method: trusted devices, sessions and "remember me" cookies.
   *
   * @var int
   */
  #[ORM\Column(name: 'two_factor_version', type: Types::INTEGER, options: ['default' => 0])]
  protected int $twoFactorVersion = 0;

  /**
   * Fingerprint of the password of a user read from the session (the hash itself is not stored there).
   */
  private ?string $passwordFingerprint = null;

  /**
   * Roles of the login, read from the session (the associations are not stored there) and given by isEqualTo() to the user
   * reloaded from the database.
   *
   * @var list<string>|null
   */
  private ?array $rolesInSession = null;

  public function __construct()
  {
    parent::__construct();
    $this->id = Uuid::v4()->toRfc4122();
    $this->securityRoles = new ArrayCollection();
    $this->groups = new ArrayCollection();
    $this->typeUser = self::USER_TYPE_USER;
  }

  /**
   * @return string
   */
  public function __toString(): string
  {
    $name = trim("{$this->lastname} {$this->firstname}");

    return '' !== $name ? $name : $this->email;
  }

  /**
   * Initials of the user (avatar without image): the first letter of the firstname and of the lastname, in
   * uppercase, accents kept ("Élodie Martin" gives "ÉM").
   *
   * @return string
   */
  public function getInitial(): string
  {
    $initials = '';
    foreach ([$this->firstname, $this->lastname] as $name)
    {
      $name = trim((string) $name);
      if ('' !== $name)
      {
        $initials .= mb_strtoupper(mb_substr($name, 0, 1));
      }
    }

    return $initials;
  }

  /**
   * What the session keeps of the user: never the password hash nor the reset token.
   *
   * @return array<string, mixed>
   */
  public function __serialize(): array
  {
    return [
      'id' => $this->id,
      'username' => $this->username,
      'email' => $this->email,
      'typeUser' => $this->typeUser,
      'isActive' => $this->isActive,
      'passwordFingerprint' => $this->fingerprint($this->password),
      'twoFactorVersion' => $this->twoFactorVersion,
      'roles' => $this->rolesInSession ?? $this->getRoles(),
    ];
  }

  /**
   * @param array<string, mixed> $data
   *
   * @return void
   */
  public function __unserialize(array $data): void
  {
    $this->id = (string) ($data['id'] ?? '');
    $this->username = (string) ($data['username'] ?? '');
    $this->email = (string) ($data['email'] ?? '');
    $this->typeUser = isset($data['typeUser']) ? (string) $data['typeUser'] : null;
    $this->isActive = (bool) ($data['isActive'] ?? false);
    $this->passwordFingerprint = isset($data['passwordFingerprint']) ? (string) $data['passwordFingerprint'] : null;
    // Not in the sessions opened before this column: 0, the version of a user who never enabled a method
    $this->twoFactorVersion = (int) ($data['twoFactorVersion'] ?? 0);
    // Not in the sessions opened before the roles were kept: the role of the type, a user who has others logs in again
    $this->rolesInSession = \is_array($data['roles'] ?? null) ? array_values(array_filter($data['roles'], \is_string(...))) : [$this->typeRole()];
    $this->securityRoles = new ArrayCollection();
    $this->groups = new ArrayCollection();
  }

  /**
   * Same user, same identifier, same password, same roles (in any order), same two-factor version and still active:
   * otherwise the user is logged out. Symfony keeps the roles of the login in the session: a role given or removed needs a
   * new login.
   *
   * @param SymfonyUserInterface $user The user reloaded from the database
   *
   * @return bool
   */
  public function isEqualTo(SymfonyUserInterface $user): bool
  {
    if (!$user instanceof UserInterface)
    {
      return false;
    }

    $isEqual = $user->getId() === $this->id
      && $user->getUserIdentifier() === $this->getUserIdentifier()
      && $user->getIsActive()
      && $user->getTrustedTokenVersion() === $this->twoFactorVersion
      && $this->hasSameRoles($user)
      && hash_equals($this->passwordFingerprint ?? $this->fingerprint($this->password), $this->fingerprint($user->getPassword()));
    // The session keeps the roles of the login: a user who removes his own right during this request is logged out too
    if ($isEqual && $user instanceof self)
    {
      $user->rolesInSession = $this->rolesInSession;
    }

    return $isEqual;
  }

  /**
   * renewSessionRoles
   * The next session is written with the current roles: called by LoginListener at each login.
   *
   * @return void
   */
  public function renewSessionRoles(): void
  {
    $this->rolesInSession = null;
  }

  /**
   * hasSameRoles
   *
   * @param UserInterface $user The user reloaded from the database
   *
   * @return bool
   */
  private function hasSameRoles(UserInterface $user): bool
  {
    $roles = array_unique($this->rolesInSession ?? $this->getRoles());
    $current = array_unique($user->getRoles());
    sort($roles);
    sort($current);

    return $roles === $current;
  }

  /**
   * @param string|null $password
   *
   * @return string
   */
  private function fingerprint(?string $password): string
  {
    return hash('sha256', (string) $password);
  }

  /**
   * @return array<string, mixed>
   */
  public function arrayObject(): array
  {
    return [
      'id' => $this->getId(),
      'firstname' => $this->getFirstname(),
      'lastname' => $this->getLastname(),
      'created' => $this->getCreated()->format('Y-m-d'),
    ];
  }

  public function isSuperAdmin(): bool
  {
    return self::USER_TYPE_ROOT === $this->getTypeUser();
  }

  public function isAdmin(): bool
  {
    return self::USER_TYPE_ADMIN === $this->getTypeUser();
  }

  public function isUser(): bool
  {
    return self::USER_TYPE_USER === $this->getTypeUser();
  }

  /**
   * Role of the type of user, roles of the user and roles of its groups.
   *
   * @return list<string>
   */
  public function getRoles(): array
  {
    $roles = [$this->typeRole()];
    foreach ($this->securityRoles as $securityRole)
    {
      $roles[] = $securityRole->getRole();
    }
    foreach ($this->groups as $group)
    {
      // With the roles of its parents
      array_push($roles, ...$group->getRolesArray());
    }

    return array_values(array_unique($roles));
  }

  /**
   * typeRole
   *
   * @return string Role of the type of user
   */
  private function typeRole(): string
  {
    return match ($this->getTypeUser())
    {
      self::USER_TYPE_ROOT => self::ROLE_ROOT,
      self::USER_TYPE_ADMIN => self::ROLE_ADMIN_ACCESS,
      default => self::ROLE_USER_ACCESS,
    };
  }

  public function addSecurityRole(RoleInterface $role): self
  {
    if (!$this->securityRoles->contains($role))
    {
      $this->securityRoles->add($role);
      $role->addUser($this);
    }

    return $this;
  }

  public function removeSecurityRole(RoleInterface $role): self
  {
    if ($this->securityRoles->removeElement($role))
    {
      $role->removeUser($this);
    }

    return $this;
  }

  /**
   * @return Collection<int, RoleInterface>
   */
  public function getSecurityRoles(): Collection
  {
    return $this->securityRoles;
  }

  public function addGroup(GroupInterface $group): self
  {
    if (!$this->groups->contains($group))
    {
      $this->groups->add($group);
      $group->addUser($this);
    }

    return $this;
  }

  public function removeGroup(GroupInterface $group): self
  {
    if ($this->groups->removeElement($group))
    {
      $group->removeUser($this);
    }

    return $this;
  }

  /**
   * @return Collection<int, GroupInterface>
   */
  public function getGroups(): Collection
  {
    return $this->groups;
  }

  /**
   * getUserIdentifier
   * The id: a username or an email can be chosen by the user, the id cannot. The login of the form stays the email or the
   * username (UserProvider::loadUserByIdentifier()).
   *
   * @return non-empty-string
   *
   * @throws \LogicException when the id is empty
   */
  public function getUserIdentifier(): string
  {
    $identifier = $this->id;
    if ('' === $identifier)
    {
      throw new \LogicException('A user has no identifier: its id is empty.');
    }

    return $identifier;
  }

  /**
   * The plain password is cleared by the PasswordUpdater once hashed.
   */
  #[\Deprecated]
  public function eraseCredentials(): void
  {
  }

  public function getUsername(): string
  {
    return $this->username;
  }

  public function setUsername(string $username): self
  {
    $this->username = $username;

    return $this;
  }

  public function getEmail(): string
  {
    return $this->email;
  }

  public function setEmail(string $email): self
  {
    $this->email = $email;

    return $this;
  }

  public function getFirstname(): ?string
  {
    return $this->firstname;
  }

  public function setFirstname(?string $firstname): self
  {
    $this->firstname = $firstname;

    return $this;
  }

  public function getLastname(): ?string
  {
    return $this->lastname;
  }

  public function setLastname(?string $lastname): self
  {
    $this->lastname = $lastname;

    return $this;
  }

  public function getAvatar(): ?string
  {
    return $this->avatar;
  }

  public function setAvatar(?string $avatar): self
  {
    $this->avatar = $avatar;

    return $this;
  }

  /**
   * {@inheritDoc}
   */
  public function getAvatarColor(): ?string
  {
    // A value saved before this check, or written without the setter, is not given either
    return $this->validAvatarColor($this->avatarColor);
  }

  /**
   * {@inheritDoc}
   */
  public function setAvatarColor(?string $avatarColor): self
  {
    $this->avatarColor = $this->validAvatarColor($avatarColor);

    return $this;
  }

  /**
   * validAvatarColor
   *
   * @param string|null $avatarColor
   *
   * @return string|null The color when it matches AVATAR_COLOR_PATTERN, null otherwise
   */
  private function validAvatarColor(?string $avatarColor): ?string
  {
    return null !== $avatarColor && 1 === preg_match(self::AVATAR_COLOR_PATTERN, $avatarColor) ? $avatarColor : null;
  }

  public function getLanguage(): ?string
  {
    return $this->language;
  }

  public function setLanguage(?string $language): self
  {
    $this->language = $language;

    return $this;
  }

  public function getPassword(): ?string
  {
    return $this->password;
  }

  public function setPassword(string $password): self
  {
    $this->password = $password;

    return $this;
  }

  public function getPlainPassword(): ?string
  {
    return $this->plainPassword;
  }

  public function setPlainPassword(?string $plainPassword): self
  {
    $this->plainPassword = $plainPassword;

    return $this;
  }

  public function getIsActive(): bool
  {
    return $this->isActive;
  }

  public function setIsActive(bool $isActive): self
  {
    $this->isActive = $isActive;

    return $this;
  }

  public function getTypeUser(): string
  {
    return $this->typeUser ?? self::USER_TYPE_USER;
  }

  public function setTypeUser(string $typeUser): self
  {
    if (!\in_array($typeUser, [self::USER_TYPE_ROOT, self::USER_TYPE_ADMIN, self::USER_TYPE_USER], true))
    {
      throw new \InvalidArgumentException(\sprintf('Unknown type of user "%s".', $typeUser));
    }
    $this->typeUser = $typeUser;

    return $this;
  }

  public function getInterfaceTheme(): string
  {
    return $this->interfaceTheme ?? self::USER_INTERFACE_AUTO;
  }

  public function setInterfaceTheme(?string $interfaceTheme): self
  {
    $this->interfaceTheme = $interfaceTheme;

    return $this;
  }

  public function getPasswordResetSelector(): ?string
  {
    return $this->passwordResetSelector;
  }

  public function getPasswordResetHash(): ?string
  {
    return $this->passwordResetHash;
  }

  public function getPasswordResetExpiresAt(): ?\DateTimeImmutable
  {
    return $this->passwordResetExpiresAt;
  }

  public function setPasswordReset(string $selector, string $hash, \DateTimeImmutable $expiresAt): self
  {
    $this->passwordResetSelector = $selector;
    $this->passwordResetHash = $hash;
    $this->passwordResetExpiresAt = $expiresAt;

    return $this;
  }

  public function clearPasswordReset(): self
  {
    $this->passwordResetSelector = null;
    $this->passwordResetHash = null;
    $this->passwordResetExpiresAt = null;

    return $this;
  }

  /**
   * {@inheritDoc}
   */
  public function getTwoFactorMethod(): ?string
  {
    return $this->twoFactorMethod;
  }

  /**
   * {@inheritDoc}
   */
  public function getTwoFactorSecret(): ?string
  {
    return $this->twoFactorSecret;
  }

  /**
   * {@inheritDoc}
   */
  public function getTwoFactorPendingSecret(): ?string
  {
    return $this->twoFactorPendingSecret;
  }

  /**
   * {@inheritDoc}
   */
  public function getTwoFactorEnabledAt(): ?\DateTimeImmutable
  {
    return $this->twoFactorEnabledAt;
  }

  /**
   * {@inheritDoc}
   */
  public function getTwoFactorRecoveryCodes(): array
  {
    return $this->twoFactorRecoveryCodes ?? [];
  }

  /**
   * getTrustedTokenVersion
   * Changes with the two-factor method: the trusted devices, the other sessions and the "remember me" cookies
   * (remember_me.signature_properties of the firewall) of the user stop working.
   *
   * @return int
   */
  public function getTrustedTokenVersion(): int
  {
    return $this->twoFactorVersion;
  }
}
