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
use Scheb\TwoFactorBundle\Security\TwoFactor\AuthenticationContextInterface;
use Scheb\TwoFactorBundle\Security\TwoFactor\Provider\TwoFactorFormRendererInterface;
use Scheb\TwoFactorBundle\Security\TwoFactor\Provider\TwoFactorProviderInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationServiceException;
use Symfony\Component\Security\Core\Exception\TooManyLoginAttemptsAuthenticationException;

/**
 * Austral Two Factor Provider.
 *
 * The second step of the firewalls with "two_factor" in security.yaml (scheb/2fa-bundle), for the users who enabled a
 * method, whatever it is: TwoFactorManager knows the method of the user.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class TwoFactorProvider implements TwoFactorProviderInterface
{
  /**
   * TwoFactorProvider constructor
   *
   * @param TwoFactorManager               $twoFactor
   * @param TwoFactorFormRendererInterface $formRenderer Page of scheb/2fa-bundle, for a firewall without its own page
   * @param LoggerInterface|null           $logger
   */
  public function __construct(
    private readonly TwoFactorManager $twoFactor,
    private readonly TwoFactorFormRendererInterface $formRenderer,
    private readonly ?LoggerInterface $logger = null,
  ) {
  }

  /**
   * {@inheritDoc}
   */
  public function beginAuthentication(AuthenticationContextInterface $context): bool
  {
    $user = $context->getUser();

    return $user instanceof UserInterface && null !== $user->getTwoFactorMethod();
  }

  /**
   * needsPreparation
   *
   * @return bool
   */
  public function needsPreparation(): bool
  {
    return true;
  }

  /**
   * {@inheritDoc}
   */
  public function prepareAuthentication(object $user): void
  {
    if (!$user instanceof UserInterface || TwoFactorManager::METHOD_EMAIL !== $user->getTwoFactorMethod())
    {
      return;
    }
    try
    {
      $this->twoFactor->sendEmailCode($user);
    }
    catch (TwoFactorKeyException $exception)
    {
      // The page of the code is already rendered: the user gets the error with his first code
      $this->logger?->critical('The two-factor code cannot be sent: '.$exception->getMessage());
    }
  }

  /**
   * {@inheritDoc}
   *
   * @throws TooManyLoginAttemptsAuthenticationException
   * @throws AuthenticationServiceException              when the encryption key is missing or was changed
   */
  public function validateAuthenticationCode(object $user, #[\SensitiveParameter] string $authenticationCode): bool
  {
    try
    {
      return $user instanceof UserInterface && $this->twoFactor->verify($user, $authenticationCode);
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
   * {@inheritDoc}
   */
  public function getFormRenderer(): TwoFactorFormRendererInterface
  {
    return $this->formRenderer;
  }
}
