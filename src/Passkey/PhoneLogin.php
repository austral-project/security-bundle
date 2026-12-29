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

/**
 * Austral Phone Login: a computer that asks to be logged in with the passkey of a phone (PhoneLoginManager).
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final readonly class PhoneLogin
{
  public const string STATUS_PENDING = 'pending';
  public const string STATUS_APPROVED = 'approved';
  public const string STATUS_REFUSED = 'refused';

  /**
   * PhoneLogin constructor
   *
   * @param string             $id        Random, in the URL that the phone opens
   * @param int                $number    Number shown by the computer
   * @param list<int>          $choices   Numbers offered by the phone, the one of the computer among them
   * @param string|null        $ip        Address of the computer, null when it is not reliable
   * @param string             $userAgent Browser of the computer, as it says
   * @param \DateTimeImmutable $createdAt
   * @param \DateTimeImmutable $expiresAt
   * @param string             $status    One of the constants STATUS_*
   * @param string|null        $userId    User of the passkey, once approved
   */
  public function __construct(
    #[\SensitiveParameter] public string $id,
    public int $number,
    public array $choices,
    public ?string $ip,
    public string $userAgent,
    public \DateTimeImmutable $createdAt,
    public \DateTimeImmutable $expiresAt,
    public string $status = self::STATUS_PENDING,
    public ?string $userId = null,
  ) {
  }

  /**
   * approve
   *
   * @param string $userId User of the passkey
   *
   * @return self
   */
  public function approve(string $userId): self
  {
    return $this->close(self::STATUS_APPROVED, $userId);
  }

  /**
   * refuse
   *
   * @return self
   */
  public function refuse(): self
  {
    return $this->close(self::STATUS_REFUSED);
  }

  /**
   * close
   * The end of the login does not change: an answer never makes it longer.
   *
   * @param string      $status
   * @param string|null $userId
   *
   * @return self
   */
  private function close(string $status, ?string $userId = null): self
  {
    return new self($this->id, $this->number, $this->choices, $this->ip, $this->userAgent, $this->createdAt, $this->expiresAt, $status, $userId);
  }
}
