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
 * Austral Phone Registration: a passkey that a user logged in on a computer adds on a phone (PhoneRegistrationManager).
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final readonly class PhoneRegistration
{
  /**
   * No phone yet.
   */
  public const string STATUS_PENDING = 'pending';

  /**
   * A phone shows its number: the user has to recognize it on the computer.
   */
  public const string STATUS_CLAIMED = 'claimed';

  /**
   * The user has recognized the phone, which can make the passkey.
   */
  public const string STATUS_CONFIRMED = 'confirmed';

  /**
   * The phone has made the passkey, not saved yet.
   */
  public const string STATUS_COMPLETED = 'completed';
  public const string STATUS_REFUSED = 'refused';

  /**
   * PhoneRegistration constructor
   *
   * @param string             $id            Random, in the URL that the phone opens
   * @param string             $userId        User of the computer
   * @param string             $account       His email, or his username: shown by the phone
   * @param string|null        $ip            Address of the computer, null when it is not reliable
   * @param \DateTimeImmutable $expiresAt     End of the step
   * @param string             $status        One of the constants STATUS_*
   * @param string|null        $claim         Random, in the session of the phone
   * @param int|null           $number        Number shown by the phone
   * @param list<int>          $choices       Numbers offered by the computer, the one of the phone among them
   * @param string             $userAgent     Browser of the phone, as it says
   * @param bool               $isSameNetwork The phone is on the network of the computer, or its user has accepted it
   * @param string|null        $options       Options of navigator.credentials.create(), in JSON, once confirmed
   * @param string|null        $response      JSON of the PublicKeyCredential given by the phone, once completed
   */
  public function __construct(
    #[\SensitiveParameter] public string $id,
    public string $userId,
    public string $account,
    public ?string $ip,
    public \DateTimeImmutable $expiresAt,
    public string $status = self::STATUS_PENDING,
    #[\SensitiveParameter] public ?string $claim = null,
    public ?int $number = null,
    public array $choices = [],
    public string $userAgent = '',
    public bool $isSameNetwork = false,
    public ?string $options = null,
    public ?string $response = null,
  ) {
  }

  /**
   * claim
   *
   * @param string    $claim
   * @param int       $number
   * @param list<int> $choices
   * @param string    $userAgent
   * @param bool      $isSameNetwork
   *
   * @return self
   */
  public function claim(#[\SensitiveParameter] string $claim, int $number, array $choices, string $userAgent, bool $isSameNetwork): self
  {
    return new self($this->id, $this->userId, $this->account, $this->ip, $this->expiresAt, self::STATUS_CLAIMED, $claim, $number, $choices, $userAgent, $isSameNetwork);
  }

  /**
   * unlock
   *
   * @return self
   */
  public function unlock(): self
  {
    return $this->change($this->status, $this->expiresAt, isSameNetwork: true);
  }

  /**
   * confirm
   *
   * @param string             $options
   * @param \DateTimeImmutable $expiresAt End of the step of the phone
   *
   * @return self
   */
  public function confirm(string $options, \DateTimeImmutable $expiresAt): self
  {
    return $this->change(self::STATUS_CONFIRMED, $expiresAt, options: $options);
  }

  /**
   * complete
   *
   * @param string             $response
   * @param \DateTimeImmutable $expiresAt End of the last step of the computer
   *
   * @return self
   */
  public function complete(string $response, \DateTimeImmutable $expiresAt): self
  {
    return $this->change(self::STATUS_COMPLETED, $expiresAt, response: $response);
  }

  /**
   * refuse
   *
   * @return self
   */
  public function refuse(): self
  {
    return $this->change(self::STATUS_REFUSED, $this->expiresAt);
  }

  /**
   * change
   *
   * @param string             $status
   * @param \DateTimeImmutable $expiresAt
   * @param bool|null          $isSameNetwork
   * @param string|null        $options
   * @param string|null        $response
   *
   * @return self
   */
  private function change(string $status, \DateTimeImmutable $expiresAt, ?bool $isSameNetwork = null, ?string $options = null, ?string $response = null): self
  {
    return new self($this->id, $this->userId, $this->account, $this->ip, $expiresAt, $status, $this->claim, $this->number, $this->choices, $this->userAgent, $isSameNetwork ?? $this->isSameNetwork, $options, $response);
  }
}
