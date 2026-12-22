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

namespace Austral\SecurityBundle\Security;

use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Austral\SecurityBundle\Exception\TooManyTwoFactorAttemptsException;
use Austral\SecurityBundle\Exception\TwoFactorKeyException;
use Austral\SecurityBundle\TwoFactor\TwoFactorManager;
use Psr\Log\LoggerInterface;
use Scheb\TwoFactorBundle\Security\TwoFactor\Backup\BackupCodeManagerInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationServiceException;
use Symfony\Component\Security\Core\Exception\TooManyLoginAttemptsAuthenticationException;

/**
 * Austral Recovery Code Manager: the recovery codes at the login (backup codes of scheb/2fa-bundle).
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class RecoveryCodeManager implements BackupCodeManagerInterface
{
  /**
   * RecoveryCodeManager constructor
   *
   * @param TwoFactorManager     $twoFactor
   * @param LoggerInterface|null $logger
   */
  public function __construct(
    private readonly TwoFactorManager $twoFactor,
    private readonly ?LoggerInterface $logger = null,
  ) {
  }

  /**
   * isBackupCode
   * The code is used here, in one update of the database: checked then used, two requests at the same time would both
   * accept it.
   *
   * @param object $user
   * @param string $code
   *
   * @return bool
   *
   * @throws TooManyLoginAttemptsAuthenticationException
   * @throws AuthenticationServiceException              when the encryption key is missing or was changed
   */
  public function isBackupCode(object $user, #[\SensitiveParameter] string $code): bool
  {
    try
    {
      return $user instanceof UserInterface && $this->twoFactor->useRecoveryCode($user, $code);
    }
    catch (TooManyTwoFactorAttemptsException $exception)
    {
      throw new TooManyLoginAttemptsAuthenticationException((int) ceil($exception->getInterval() / 60));
    }
    catch (TwoFactorKeyException $exception)
    {
      $this->logger?->critical('The two-factor code cannot be checked: '.$exception->getMessage());

      throw new AuthenticationServiceException('The two-factor authentication is not available.');
    }
  }

  /**
   * invalidateBackupCode
   * Nothing: isBackupCode() used the code.
   *
   * @param object $user
   * @param string $code
   *
   * @return void
   */
  public function invalidateBackupCode(object $user, #[\SensitiveParameter] string $code): void
  {
  }
}
