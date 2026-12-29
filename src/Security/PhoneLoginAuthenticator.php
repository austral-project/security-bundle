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

use Austral\SecurityBundle\Passkey\PhoneLoginManager;
use Psr\Log\LoggerInterface;
use Scheb\TwoFactorBundle\Security\Http\Authenticator\TwoFactorAuthenticator;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Core\Exception\CustomUserMessageAuthenticationException;
use Symfony\Component\Security\Core\Exception\UserNotFoundException;
use Symfony\Component\Security\Core\User\UserInterface as SymfonyUserInterface;
use Symfony\Component\Security\Core\User\UserProviderInterface;
use Symfony\Component\Security\Http\Authentication\AuthenticationFailureHandlerInterface;
use Symfony\Component\Security\Http\Authentication\AuthenticationSuccessHandlerInterface;
use Symfony\Component\Security\Http\Authenticator\AbstractAuthenticator;
use Symfony\Component\Security\Http\Authenticator\InteractiveAuthenticatorInterface;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\CsrfTokenBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\RememberMeBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Passport;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;
use Symfony\Component\Security\Http\HttpUtils;

/**
 * Austral Phone Login Authenticator.
 *
 * The login of a computer with the passkey of a phone, on the firewalls with "passkey_phone" in security.yaml
 * (PhoneLoginFactory): once the phone has approved the login (PhoneLoginManager), the page of the computer posts to check_path,
 * with a CSRF token. The user logs in as with a passkey (PasskeyAuthenticator): the two-factor code is not asked.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class PhoneLoginAuthenticator extends AbstractAuthenticator implements InteractiveAuthenticatorInterface
{
  /**
   * Field of the request: the CSRF token, whose id is CSRF_TOKEN_ID.
   */
  public const string CSRF_PARAMETER = '_csrf_token';
  public const string CSRF_TOKEN_ID = 'passkey_phone';

  /**
   * PhoneLoginAuthenticator constructor
   *
   * @param PhoneLoginManager                           $phoneLogins
   * @param HttpUtils                                   $httpUtils
   * @param UserProviderInterface<SymfonyUserInterface> $userProvider   The one of the firewall
   * @param AuthenticationSuccessHandlerInterface       $successHandler
   * @param AuthenticationFailureHandlerInterface       $failureHandler
   * @param string                                      $checkPath      Path or route
   * @param LoggerInterface|null                        $logger
   */
  public function __construct(
    private readonly PhoneLoginManager $phoneLogins,
    private readonly HttpUtils $httpUtils,
    private readonly UserProviderInterface $userProvider,
    private readonly AuthenticationSuccessHandlerInterface $successHandler,
    private readonly AuthenticationFailureHandlerInterface $failureHandler,
    private readonly string $checkPath,
    private readonly ?LoggerInterface $logger = null,
  ) {
  }

  /**
   * {@inheritDoc}
   */
  public function supports(Request $request): bool
  {
    return $request->isMethod('POST') && $this->httpUtils->checkRequestPath($request, $this->checkPath);
  }

  /**
   * {@inheritDoc}
   *
   * The login is used when Symfony asks for the user: after the login throttling and after the CSRF token.
   */
  public function authenticate(Request $request): Passport
  {
    $csrfToken = $request->request->all()[self::CSRF_PARAMETER] ?? null;
    $userId = $this->phoneLogins->current($request)->userId ?? throw $this->refuse('The phone has not approved the login of this session.');
    $passport = new SelfValidatingPassport(
      new UserBadge($userId, fn (string $identifier): SymfonyUserInterface => $this->loadUser($request, $identifier)),
      [new CsrfTokenBadge(self::CSRF_TOKEN_ID, \is_string($csrfToken) ? $csrfToken : ''), new RememberMeBadge()],
    );
    $passport->setAttribute(PasskeyAuthenticator::ATTRIBUTE, true);

    return $passport;
  }

  /**
   * {@inheritDoc}
   *
   * The same token as PasskeyAuthenticator, for the passport of authenticate() only.
   */
  public function createToken(Passport $passport, string $firewallName): TokenInterface
  {
    $token = parent::createToken($passport, $firewallName);
    if (true === $passport->getAttribute(PasskeyAuthenticator::ATTRIBUTE))
    {
      $token->setAttribute(PasskeyAuthenticator::ATTRIBUTE, true);
      $token->setAttribute(TwoFactorAuthenticator::FLAG_2FA_COMPLETE, true);
    }

    return $token;
  }

  /**
   * {@inheritDoc}
   */
  public function onAuthenticationSuccess(Request $request, TokenInterface $token, string $firewallName): ?Response
  {
    return $this->successHandler->onAuthenticationSuccess($request, $token);
  }

  /**
   * {@inheritDoc}
   */
  public function onAuthenticationFailure(Request $request, AuthenticationException $exception): Response
  {
    return $this->failureHandler->onAuthenticationFailure($request, $exception);
  }

  /**
   * {@inheritDoc}
   */
  public function isInteractive(): bool
  {
    return true;
  }

  /**
   * loadUser
   *
   * @param Request $request
   * @param string  $identifier Id of the user of the passkey
   *
   * @return SymfonyUserInterface
   *
   * @throws CustomUserMessageAuthenticationException when the login was used meanwhile or the user no longer exists
   */
  private function loadUser(Request $request, string $identifier): SymfonyUserInterface
  {
    if ($identifier !== $this->phoneLogins->consume($request))
    {
      throw $this->refuse('The login has expired or was already used.');
    }
    try
    {
      return $this->userProvider->loadUserByIdentifier($identifier);
    }
    catch (UserNotFoundException $exception)
    {
      throw $this->refuse($exception->getMessage(), $exception);
    }
  }

  /**
   * refuse
   * The same message for every reason, given in the log only.
   *
   * @param string          $reason
   * @param \Throwable|null $previous
   *
   * @return CustomUserMessageAuthenticationException
   */
  private function refuse(string $reason, ?\Throwable $previous = null): CustomUserMessageAuthenticationException
  {
    $this->logger?->warning('Login of the computer with the phone refused: '.$reason);

    return new CustomUserMessageAuthenticationException('The login with the passkey of your phone was not accepted.', [], 0, $previous);
  }
}
