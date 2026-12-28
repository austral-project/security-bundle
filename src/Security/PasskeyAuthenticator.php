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

use Austral\SecurityBundle\Exception\InvalidPasskeyException;
use Austral\SecurityBundle\Passkey\PasskeyCeremony;
use Austral\SecurityBundle\Passkey\PasskeyManager;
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
 * Austral Passkey Authenticator.
 *
 * The login with a passkey of the firewalls with "passkey" in security.yaml (PasskeyFactory): the page of the login posts
 * the response of the browser to check_path, with a CSRF token. The two-factor code is not asked: a passkey is a device
 * unlocked by its user. The page that asks for a login stays the one of the firewall (form_login).
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class PasskeyAuthenticator extends AbstractAuthenticator implements InteractiveAuthenticatorInterface
{
  /**
   * Attribute of the security token of a login with a passkey.
   */
  public const string ATTRIBUTE = 'austral_passkey';

  /**
   * Fields of the request: the JSON of the browser and the CSRF token, whose id is CSRF_TOKEN_ID.
   */
  public const string PARAMETER = '_passkey';
  public const string CSRF_PARAMETER = '_csrf_token';
  public const string CSRF_TOKEN_ID = 'passkey';

  /**
   * PasskeyAuthenticator constructor
   *
   * @param PasskeyManager                              $passkeys
   * @param HttpUtils                                   $httpUtils
   * @param UserProviderInterface<SymfonyUserInterface> $userProvider   The one of the firewall
   * @param AuthenticationSuccessHandlerInterface       $successHandler
   * @param AuthenticationFailureHandlerInterface       $failureHandler
   * @param string                                      $checkPath      Path or route
   * @param LoggerInterface|null                        $logger
   */
  public function __construct(
    private readonly PasskeyManager $passkeys,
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
   * The passkey is checked when Symfony asks for the user: after the login throttling, which counts the attempts of the
   * account named by the response, and after the CSRF token.
   */
  public function authenticate(Request $request): Passport
  {
    $response = $request->request->all()[self::PARAMETER] ?? null;
    $csrfToken = $request->request->all()[self::CSRF_PARAMETER] ?? null;
    $response = \is_string($response) ? $response : '';
    $passport = new SelfValidatingPassport(
      new UserBadge($this->userIdentifier($response), fn (string $identifier): SymfonyUserInterface => $this->loadUser($request, $response, $identifier)),
      [new CsrfTokenBadge(self::CSRF_TOKEN_ID, \is_string($csrfToken) ? $csrfToken : ''), new RememberMeBadge()],
    );
    $passport->setAttribute(self::ATTRIBUTE, true);

    return $passport;
  }

  /**
   * {@inheritDoc}
   *
   * Only the passport of authenticate() makes the login with a passkey: Security::login() in the code of the application
   * gives another one.
   */
  public function createToken(Passport $passport, string $firewallName): TokenInterface
  {
    $token = parent::createToken($passport, $firewallName);
    if (true === $passport->getAttribute(self::ATTRIBUTE))
    {
      $token->setAttribute(self::ATTRIBUTE, true);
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
   * @param string  $response
   * @param string  $identifier Id of the user in the response: the one of the passkey, once checked
   *
   * @return SymfonyUserInterface
   *
   * @throws CustomUserMessageAuthenticationException when the passkey is refused
   */
  private function loadUser(Request $request, string $response, string $identifier): SymfonyUserInterface
  {
    try
    {
      $this->passkeys->verify($request, $response);

      return $this->userProvider->loadUserByIdentifier($identifier);
    }
    catch (InvalidPasskeyException|UserNotFoundException $exception)
    {
      throw $this->refuse($exception->getMessage(), $exception);
    }
  }

  /**
   * userIdentifier
   *
   * @param string $response
   *
   * @return string Id of the user in the response, not checked yet
   *
   * @throws CustomUserMessageAuthenticationException when the response gives no user
   */
  private function userIdentifier(string $response): string
  {
    $data = \strlen($response) <= PasskeyCeremony::RESPONSE_LENGTH ? json_decode($response, true) : null;
    $userHandle = \is_array($data) && \is_array($data['response'] ?? null) ? $data['response']['userHandle'] ?? null : null;
    $identifier = \is_string($userHandle) ? base64_decode(strtr($userHandle, '-_', '+/'), true) : false;
    if (false === $identifier || '' === $identifier)
    {
      throw $this->refuse('The response of the browser cannot be read or gives no user.');
    }

    return $identifier;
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
    $this->logger?->warning('Login with a passkey refused: '.$reason, ['cause' => $previous?->getPrevious()?->getMessage()]);

    return new CustomUserMessageAuthenticationException('Invalid passkey.', [], 0, $previous);
  }
}
