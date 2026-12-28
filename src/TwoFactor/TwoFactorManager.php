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

namespace Austral\SecurityBundle\TwoFactor;

use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Austral\SecurityBundle\EntityManager\PasskeyEntityManager;
use Austral\SecurityBundle\Event\SecurityEvents;
use Austral\SecurityBundle\Event\TwoFactorEmailCodeRequestedEvent;
use Austral\SecurityBundle\Event\TwoFactorEvent;
use Austral\SecurityBundle\Exception\InvalidTwoFactorCodeException;
use Austral\SecurityBundle\Exception\TooManyTwoFactorAttemptsException;
use OTPHP\TOTP;
use Psr\Clock\ClockInterface;
use Symfony\Component\EventDispatcher\EventDispatcherInterface;
use Symfony\Component\Security\Core\Role\RoleHierarchyInterface;

/**
 * Austral Two Factor Manager.
 *
 * The second step of the login of a user: an authenticator application (TOTP) or a code sent by email, never both,
 * enabled once a first code is confirmed; and the recovery codes. The attempts are those of the user, not of a session.
 * The pages ask for the current password before start*(), regenerateRecoveryCodes() and disable().
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class TwoFactorManager
{
  public const string METHOD_TOTP = 'totp';
  public const string METHOD_EMAIL = 'email';
  public const array METHODS = [self::METHOD_TOTP, self::METHOD_EMAIL];

  /**
   * Seconds a code of an application is valid; the previous and the next codes are accepted (clock of the phone).
   */
  private const int TOTP_PERIOD = 30;
  private const int TOTP_WINDOW = 1;

  /**
   * Letters and digits of the recovery codes, without those that look alike (0 O, 1 I L).
   */
  private const string RECOVERY_ALPHABET = '23456789ABCDEFGHJKMNPQRSTUVWXYZ';
  private const int RECOVERY_LENGTH = 12;

  /**
   * TwoFactorManager constructor
   *
   * @param TwoFactorStorage          $storage
   * @param TwoFactorCipher           $cipher
   * @param EventDispatcherInterface  $dispatcher
   * @param RoleHierarchyInterface    $roleHierarchy
   * @param ClockInterface            $clock
   * @param list<string>              $methods           Methods a user can enable
   * @param string                    $issuer            Name of the account in the application
   * @param list<string>              $requiredRoles     The users with one of these roles must enable a method
   * @param int                       $recoveryCodes     Number of recovery codes
   * @param int                       $emailCodeLifetime Seconds a code sent by email is valid
   * @param int                       $emailCodeInterval Seconds before a new code can be sent
   * @param int                       $attemptsLimit     Codes a user can give in the interval
   * @param int                       $attemptsInterval  Seconds
   * @param PasskeyEntityManager|null $passkeys          Null without the entity Passkey
   */
  public function __construct(
    private readonly TwoFactorStorage $storage,
    private readonly TwoFactorCipher $cipher,
    private readonly EventDispatcherInterface $dispatcher,
    private readonly RoleHierarchyInterface $roleHierarchy,
    private readonly ClockInterface $clock,
    private readonly array $methods = self::METHODS,
    private readonly string $issuer = 'Austral',
    private readonly array $requiredRoles = [],
    private readonly int $recoveryCodes = 10,
    private readonly int $emailCodeLifetime = 600,
    private readonly int $emailCodeInterval = 60,
    private readonly int $attemptsLimit = 5,
    private readonly int $attemptsInterval = 900,
    private readonly ?PasskeyEntityManager $passkeys = null,
  ) {
  }

  /**
   * getMethods
   * The methods a user can enable: those of the configuration, the email only when something sends its codes (a
   * listener of SecurityEvents::TWO_FACTOR_EMAIL_CODE_REQUESTED).
   *
   * @return list<string>
   */
  public function getMethods(): array
  {
    return array_values(array_filter($this->methods, fn (string $method): bool => self::METHOD_EMAIL !== $method || $this->dispatcher->hasListeners(SecurityEvents::TWO_FACTOR_EMAIL_CODE_REQUESTED)));
  }

  /**
   * isRequired
   *
   * @param UserInterface $user
   *
   * @return bool True when a role of the user (role hierarchy included) needs the two-factor authentication
   */
  public function isRequired(UserInterface $user): bool
  {
    return [] !== array_intersect($this->requiredRoles, $this->roleHierarchy->getReachableRoleNames($user->getRoles()));
  }

  /**
   * isSetupRequired
   *
   * @param UserInterface $user
   *
   * @return bool True when the user must enable a method before anything else: he has none, or his method is no longer
   *              one of the configuration, and he has no passkey (isPasskeyRequired())
   */
  public function isSetupRequired(UserInterface $user): bool
  {
    return $this->isMethodMissing($user) && true !== $this->passkeys?->hasPasskey($user);
  }

  /**
   * isPasskeyRequired
   * Someone who only knows the password would enable his own method: this user logs in with his passkey, or an administrator
   * removes it.
   *
   * @param UserInterface $user
   *
   * @return bool True when the user must log in with his passkey: a role needs the two-factor authentication and he has a
   *              passkey but no method of the configuration
   */
  public function isPasskeyRequired(UserInterface $user): bool
  {
    return $this->isMethodMissing($user) && true === $this->passkeys?->hasPasskey($user);
  }

  /**
   * startTotp
   * Makes a new key for an application; the current method of the user stays until confirm().
   *
   * @param UserInterface $user
   *
   * @return TotpSetup
   */
  public function startTotp(UserInterface $user): TotpSetup
  {
    $this->assertMethod(self::METHOD_TOTP);
    $secret = TOTP::generate($this->clock, 20)->getSecret();
    $this->storage->savePendingSecret($user, $this->cipher->encrypt($secret));

    return $this->totpSetup($user, $secret);
  }

  /**
   * getPendingTotp
   *
   * @param UserInterface $user
   *
   * @return TotpSetup|null The key made by startTotp(), not confirmed yet
   */
  public function getPendingTotp(UserInterface $user): ?TotpSetup
  {
    $secret = $user->getTwoFactorPendingSecret();

    return null !== $secret ? $this->totpSetup($user, $this->cipher->decrypt($secret)) : null;
  }

  /**
   * startEmail
   * Sends a code to the email of the user; his current method stays until confirm().
   *
   * @param UserInterface $user
   *
   * @return bool False when the previous code was sent too recently: it is still valid
   */
  public function startEmail(UserInterface $user): bool
  {
    $this->assertMethod(self::METHOD_EMAIL);

    return $this->sendEmailCode($user);
  }

  /**
   * sendEmailCode
   * Saves the fingerprint of a new code and dispatches SecurityEvents::TWO_FACTOR_EMAIL_CODE_REQUESTED.
   *
   * @param UserInterface $user
   *
   * @return bool False when the previous code was sent too recently: it is still valid
   */
  public function sendEmailCode(UserInterface $user): bool
  {
    $code = str_pad((string) random_int(0, 999999), 6, '0', \STR_PAD_LEFT);
    $now = $this->clock->now();
    $expiresAt = $now->modify("+{$this->emailCodeLifetime} seconds");
    $previousExpiresAt = $expiresAt->modify("-{$this->emailCodeInterval} seconds");
    if (!$this->storage->saveEmailCode($user, $this->emailCodeHash($user, $code), $expiresAt, $previousExpiresAt))
    {
      return false;
    }
    $this->dispatcher->dispatch(new TwoFactorEmailCodeRequestedEvent($user, $code, $expiresAt), SecurityEvents::TWO_FACTOR_EMAIL_CODE_REQUESTED);

    return true;
  }

  /**
   * confirm
   * Enables the method with its first code: it replaces the previous method, the recovery codes and the trusted
   * devices.
   *
   * @param UserInterface $user
   * @param string        $method
   * @param string        $code
   *
   * @return list<string> The recovery codes, given this time only
   *
   * @throws InvalidTwoFactorCodeException
   */
  public function confirm(UserInterface $user, string $method, #[\SensitiveParameter] string $code): array
  {
    $this->assertMethod($method);
    $previousMethod = $user->getTwoFactorMethod();
    $secret = self::METHOD_TOTP === $method ? $user->getTwoFactorPendingSecret() : null;
    if (!$this->checkCode($user, $method, $secret, $code))
    {
      throw new InvalidTwoFactorCodeException();
    }
    $codes = $this->newRecoveryCodes();
    $this->storage->enable($user, $method, $secret, array_map(fn (string $recoveryCode): string => $this->recoveryCodeHash($user, $recoveryCode), $codes), $this->clock->now());
    $this->dispatcher->dispatch(new TwoFactorEvent($user, $method, $previousMethod), SecurityEvents::TWO_FACTOR_ENABLED);

    return $codes;
  }

  /**
   * verify
   * Checks a code of the method of the user, at the login.
   *
   * @param UserInterface $user
   * @param string        $code
   *
   * @return bool
   */
  public function verify(UserInterface $user, #[\SensitiveParameter] string $code): bool
  {
    $method = $user->getTwoFactorMethod();

    return null !== $method && $this->checkCode($user, $method, $user->getTwoFactorSecret(), $code);
  }

  /**
   * useRecoveryCode
   *
   * @param UserInterface $user
   * @param string        $code Spaces, hyphens and lowercase letters are accepted
   *
   * @return bool False when the code is not a recovery code left of the user
   */
  public function useRecoveryCode(UserInterface $user, #[\SensitiveParameter] string $code): bool
  {
    $code = $this->normalizeRecoveryCode($code);
    // Not a recovery code, but maybe a code of the method: not an attempt here
    if (self::RECOVERY_LENGTH !== \strlen($code) || null === $user->getTwoFactorMethod())
    {
      return false;
    }
    $this->reserveAttempt($user);
    if (!$this->storage->useRecoveryCode($user, $this->recoveryCodeHash($user, $code)))
    {
      return false;
    }
    $this->storage->clearAttempts($user);

    return true;
  }

  /**
   * regenerateRecoveryCodes
   *
   * @param UserInterface $user
   *
   * @return list<string> The new codes, given this time only; the previous ones no longer work
   *
   * @throws \LogicException when the user has no method
   */
  public function regenerateRecoveryCodes(UserInterface $user): array
  {
    if (null === $user->getTwoFactorMethod())
    {
      throw new \LogicException('The two-factor authentication of the user is not enabled.');
    }
    $codes = $this->newRecoveryCodes();
    $this->storage->saveRecoveryCodes($user, array_map(fn (string $code): string => $this->recoveryCodeHash($user, $code), $codes));

    return $codes;
  }

  /**
   * forgetTrustedDevices
   * Every device asks for the code at the next login; the other sessions of the user are closed. The user is saved
   * before: his values are read again from the database.
   *
   * @param UserInterface $user
   *
   * @return void
   */
  public function forgetTrustedDevices(UserInterface $user): void
  {
    $this->storage->forgetTrustedDevices($user);
  }

  /**
   * disable
   * Disabled by the user himself.
   *
   * @param UserInterface $user
   *
   * @return void
   *
   * @throws \LogicException when a role of the user needs the two-factor authentication
   */
  public function disable(UserInterface $user): void
  {
    if ($this->isRequired($user))
    {
      throw new \LogicException('The two-factor authentication is required for this user: he cannot disable it.');
    }
    $this->reset($user);
  }

  /**
   * reset
   * Removes the method of a user who lost it (administrator, command). When it is required, he has to enable a method
   * at his next login.
   *
   * @param UserInterface $user
   *
   * @return void
   */
  public function reset(UserInterface $user): void
  {
    $previousMethod = $user->getTwoFactorMethod();
    $this->storage->disable($user);
    if (null !== $previousMethod)
    {
      $this->dispatcher->dispatch(new TwoFactorEvent($user, null, $previousMethod), SecurityEvents::TWO_FACTOR_DISABLED);
    }
  }

  /**
   * isMethodMissing
   *
   * @param UserInterface $user
   *
   * @return bool True when a role of the user needs the two-factor authentication and he has no method of the configuration
   */
  private function isMethodMissing(UserInterface $user): bool
  {
    return !\in_array($user->getTwoFactorMethod(), $this->methods, true) && $this->isRequired($user);
  }

  /**
   * checkCode
   *
   * @param UserInterface $user
   * @param string        $method
   * @param string|null   $secret Encrypted key of the application
   * @param string        $code
   *
   * @return bool
   */
  private function checkCode(UserInterface $user, string $method, ?string $secret, #[\SensitiveParameter] string $code): bool
  {
    $code = (string) preg_replace('/\s+/', '', $code);
    if (1 !== preg_match('/^\d{6}$/D', $code))
    {
      return false;
    }
    $this->reserveAttempt($user);
    $valid = match ($method)
    {
      self::METHOD_TOTP => null !== $secret && $this->checkTotp($user, $this->cipher->decrypt($secret), $code),
      self::METHOD_EMAIL => $this->storage->useEmailCode($user, $this->emailCodeHash($user, $code), $this->clock->now()),
      default => false,
    };
    if ($valid)
    {
      $this->storage->clearAttempts($user);
    }

    return $valid;
  }

  /**
   * checkTotp
   *
   * @param UserInterface $user
   * @param string        $secret
   * @param string        $code
   *
   * @return bool False too when the code was already used
   */
  private function checkTotp(UserInterface $user, #[\SensitiveParameter] string $secret, #[\SensitiveParameter] string $code): bool
  {
    $totp = $this->totp($secret);
    $current = intdiv($this->clock->now()->getTimestamp(), self::TOTP_PERIOD);
    for ($step = $current - self::TOTP_WINDOW; $step <= $current + self::TOTP_WINDOW; ++$step)
    {
      if (hash_equals($totp->at($step * self::TOTP_PERIOD), $code))
      {
        return $this->storage->useTotpStep($user, $step);
      }
    }

    return false;
  }

  /**
   * reserveAttempt
   *
   * @param UserInterface $user
   *
   * @return void
   *
   * @throws TooManyTwoFactorAttemptsException
   */
  private function reserveAttempt(UserInterface $user): void
  {
    $now = $this->clock->now();
    if (!$this->storage->reserveAttempt($user, $this->attemptsLimit, $now, $now->modify("-{$this->attemptsInterval} seconds")))
    {
      throw new TooManyTwoFactorAttemptsException($this->attemptsInterval);
    }
  }

  /**
   * assertMethod
   *
   * @param string $method
   *
   * @return void
   *
   * @throws \InvalidArgumentException
   */
  private function assertMethod(string $method): void
  {
    if (!\in_array($method, $this->getMethods(), true))
    {
      throw new \InvalidArgumentException(\sprintf('The two-factor method "%s" is not available.', $method));
    }
  }

  /**
   * totpSetup
   *
   * @param UserInterface $user
   * @param string        $secret
   *
   * @return TotpSetup
   */
  private function totpSetup(UserInterface $user, #[\SensitiveParameter] string $secret): TotpSetup
  {
    $totp = $this->totp($secret);
    // ":" separates the issuer and the label in the content of the QR code
    $totp->setIssuer(str_replace(':', ' ', $this->issuer));
    $totp->setLabel(str_replace(':', ' ', '' !== $user->getEmail() ? $user->getEmail() : $user->getUserIdentifier()));

    return new TotpSetup($secret, $totp->getProvisioningUri());
  }

  /**
   * totp
   *
   * @param string $secret
   *
   * @return TOTP
   *
   * @throws \LogicException when the secret is empty
   */
  private function totp(#[\SensitiveParameter] string $secret): TOTP
  {
    if ('' === $secret)
    {
      throw new \LogicException('The two-factor secret of the user is empty.');
    }

    return TOTP::createFromSecret($secret, $this->clock);
  }

  /**
   * newRecoveryCodes
   *
   * @return list<string> Codes in three groups of four characters
   */
  private function newRecoveryCodes(): array
  {
    $codes = [];
    while (\count($codes) < $this->recoveryCodes)
    {
      $code = '';
      for ($i = 0; $i < self::RECOVERY_LENGTH; ++$i)
      {
        $code .= self::RECOVERY_ALPHABET[random_int(0, \strlen(self::RECOVERY_ALPHABET) - 1)];
      }
      $codes[] = implode('-', str_split($code, 4));
    }

    return $codes;
  }

  /**
   * normalizeRecoveryCode
   *
   * @param string $code
   *
   * @return string
   */
  private function normalizeRecoveryCode(#[\SensitiveParameter] string $code): string
  {
    return (string) preg_replace('/[^A-Z0-9]+/', '', strtoupper($code));
  }

  /**
   * recoveryCodeHash
   *
   * @param UserInterface $user
   * @param string        $code
   *
   * @return string
   */
  private function recoveryCodeHash(UserInterface $user, #[\SensitiveParameter] string $code): string
  {
    return $this->cipher->fingerprint("recovery|{$user->getId()}|{$this->normalizeRecoveryCode($code)}");
  }

  /**
   * emailCodeHash
   * With the email: a code sent to an address does not confirm another one.
   *
   * @param UserInterface $user
   * @param string        $code
   *
   * @return string
   */
  private function emailCodeHash(UserInterface $user, #[\SensitiveParameter] string $code): string
  {
    return $this->cipher->fingerprint("email|{$user->getId()}|{$user->getEmail()}|{$code}");
  }
}
