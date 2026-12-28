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

use Austral\SecurityBundle\Entity\Interfaces\PasskeyInterface;
use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Austral\SecurityBundle\EntityManager\PasskeyEntityManager;
use Austral\SecurityBundle\Event\PasskeyEvent;
use Austral\SecurityBundle\Event\SecurityEvents;
use Austral\SecurityBundle\Exception\InvalidPasskeyException;
use Austral\SecurityBundle\TwoFactor\TwoFactorStorage;
use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Psr\Clock\ClockInterface;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Contracts\EventDispatcher\EventDispatcherInterface;
use Webauthn\PublicKeyCredentialCreationOptions;

/**
 * Austral Passkey Manager.
 *
 * The passkeys of a user: he logs in with one of them instead of his password, and without a two-factor code. A passkey
 * works on the domain where it was added (the relying party) and on its subdomains.
 * Adding or removing one closes the other sessions of the user, and forgets his trusted devices and his "remember me"
 * cookies (remember_me.signature_properties of the firewall). The user is saved before: his values are read again from
 * the database.
 * The pages ask for the current password before startRegistration(), and find the passkey to remove with retrieveByUser(),
 * which only gives those of the user.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class PasskeyManager
{
  /**
   * Characters of the name of a passkey.
   */
  public const int NAME_LENGTH = 255;

  /**
   * PasskeyManager constructor
   *
   * @param PasskeyEntityManager     $passkeys
   * @param TwoFactorStorage         $storage          Version of the user: sessions, trusted devices, "remember me" cookies
   * @param PasskeyCeremony          $ceremony
   * @param PasskeyChallenges        $challenges
   * @param EventDispatcherInterface $dispatcher
   * @param ClockInterface           $clock
   * @param string|null              $relyingPartyId   Domain of the passkeys, null for the host of the request
   * @param string                   $relyingPartyName
   */
  public function __construct(
    private readonly PasskeyEntityManager $passkeys,
    private readonly TwoFactorStorage $storage,
    private readonly PasskeyCeremony $ceremony,
    private readonly PasskeyChallenges $challenges,
    private readonly EventDispatcherInterface $dispatcher,
    private readonly ClockInterface $clock,
    private readonly ?string $relyingPartyId = null,
    private readonly string $relyingPartyName = 'Austral',
  ) {
  }

  /**
   * selectByUser
   *
   * @param UserInterface $user
   *
   * @return list<PasskeyInterface> The oldest first
   */
  public function selectByUser(UserInterface $user): array
  {
    return $this->passkeys->selectByUser($user);
  }

  /**
   * retrieveByUser
   *
   * @param UserInterface $user
   * @param string        $id   Id of the passkey, as given by a page
   *
   * @return PasskeyInterface|null Null too when it is the passkey of another user
   */
  public function retrieveByUser(UserInterface $user, string $id): ?PasskeyInterface
  {
    return $this->passkeys->retrieveByUser($user, $id);
  }

  /**
   * hasPasskey
   *
   * @param UserInterface $user
   *
   * @return bool
   */
  public function hasPasskey(UserInterface $user): bool
  {
    return $this->passkeys->hasPasskey($user);
  }

  /**
   * startRegistration
   * The page is in HTTPS (or on localhost), on the domain of the configuration when it has one: a \LogicException says it.
   *
   * @param UserInterface $user
   * @param Request       $request
   *
   * @return string Options of navigator.credentials.create(), in JSON
   */
  public function startRegistration(UserInterface $user, Request $request): string
  {
    $relyingPartyId = $this->relyingPartyId($request);
    $challenge = $this->challenges->create($request->getSession(), PasskeyChallenges::REGISTRATION, $request->getSchemeAndHttpHost(), $relyingPartyId, $user->getId());
    $credentials = [];
    foreach ($this->passkeys->selectByUser($user) as $passkey)
    {
      if ($passkey->getRelyingPartyId() === $relyingPartyId)
      {
        $credentials[] = $passkey->getCredential();
      }
    }

    return $this->ceremony->json($this->creationOptions($user, $challenge, $relyingPartyId, $credentials));
  }

  /**
   * register
   * Saves the passkey made by the browser with the options of startRegistration().
   *
   * @param UserInterface $user
   * @param Request       $request
   * @param string        $response JSON of the PublicKeyCredential given by the browser
   * @param string        $name     Name of the passkey for the user
   *
   * @return PasskeyInterface
   *
   * @throws InvalidPasskeyException   when the response is not accepted or the passkey is already registered
   * @throws \InvalidArgumentException when the name is empty or too long
   */
  public function register(UserInterface $user, Request $request, string $response, string $name): PasskeyInterface
  {
    $name = trim($name);
    if ('' === $name || mb_strlen($name) > self::NAME_LENGTH)
    {
      throw new \InvalidArgumentException(\sprintf('The name of a passkey has 1 to %d characters.', self::NAME_LENGTH));
    }
    $origin = $request->getSchemeAndHttpHost();
    $credential = $this->ceremony->load($response);
    $challenge = $credential->response->clientDataJSON->challenge;
    $relyingPartyId = $this->challenges->take($request->getSession(), PasskeyChallenges::REGISTRATION, $origin, $challenge, $user->getId())
      ?? throw new InvalidPasskeyException('The challenge of the registration is unknown, expired, already used or of another origin.');
    $record = $this->ceremony->checkRegistration($credential, $this->creationOptions($user, $challenge, $relyingPartyId), $origin);
    $hash = $this->credentialHash($record->publicKeyCredentialId);
    // Before the unique index: an error of the database closes the entity manager
    if (null !== $this->passkeys->retrieveByCredentialHash($hash))
    {
      throw new InvalidPasskeyException('The passkey is already registered.');
    }
    $passkey = $this->passkeys->create()->register($user, $hash, $this->ceremony->json($record), $relyingPartyId, $name, $this->clock->now());
    try
    {
      $this->passkeys->getDoctrineEntityManager()->getConnection()->transactional(function () use ($user, $passkey): void {
        $this->passkeys->update($passkey);
        $this->storage->forgetTrustedDevices($user);
      });
    }
    catch (UniqueConstraintViolationException $exception)
    {
      throw new InvalidPasskeyException('The passkey is already registered.', $exception);
    }
    $this->dispatcher->dispatch(new PasskeyEvent($user, $passkey), SecurityEvents::PASSKEY_ADDED);

    return $passkey;
  }

  /**
   * startLogin
   * The options are the same for everyone: they do not tell who has a passkey. Same conditions as startRegistration()
   * (HTTPS, domain).
   *
   * @param Request $request
   *
   * @return string Options of navigator.credentials.get(), in JSON
   */
  public function startLogin(Request $request): string
  {
    $relyingPartyId = $this->relyingPartyId($request);
    $challenge = $this->challenges->create($request->getSession(), PasskeyChallenges::LOGIN, $request->getSchemeAndHttpHost(), $relyingPartyId);

    return $this->ceremony->json($this->ceremony->requestOptions($challenge, $relyingPartyId));
  }

  /**
   * verify
   * Checks a login with the options of startLogin(). The user can be disabled: UserChecker refuses him.
   *
   * @param Request $request
   * @param string  $response JSON of the PublicKeyCredential given by the browser
   *
   * @return PasskeyInterface With its user
   *
   * @throws InvalidPasskeyException
   */
  public function verify(Request $request, string $response): PasskeyInterface
  {
    $origin = $request->getSchemeAndHttpHost();
    $credential = $this->ceremony->load($response);
    $challenge = $credential->response->clientDataJSON->challenge;
    $relyingPartyId = $this->challenges->take($request->getSession(), PasskeyChallenges::LOGIN, $origin, $challenge)
      ?? throw new InvalidPasskeyException('The challenge of the login is unknown, expired, already used or of another origin.');
    $passkey = $this->passkeys->retrieveByCredentialHash($this->credentialHash($credential->rawId))
      ?? throw new InvalidPasskeyException('The passkey is unknown.');
    $record = $this->ceremony->checkLogin($credential, $this->ceremony->requestOptions($challenge, $relyingPartyId), $origin, $passkey->getCredential(), $passkey->getUser()->getId());
    if (!$this->passkeys->saveUse($passkey, $this->ceremony->json($record), $this->clock->now()))
    {
      throw new InvalidPasskeyException('The passkey was used by another login at the same time.');
    }

    return $passkey;
  }

  /**
   * remove
   *
   * @param PasskeyInterface $passkey
   *
   * @return void
   */
  public function remove(PasskeyInterface $passkey): void
  {
    $this->removePasskeys($passkey->getUser(), [$passkey]);
  }

  /**
   * removeAll
   * Removes the passkeys of a user who lost them (administrator, command).
   *
   * @param UserInterface $user
   *
   * @return void
   */
  public function removeAll(UserInterface $user): void
  {
    $this->removePasskeys($user, $this->passkeys->selectByUser($user));
  }

  /**
   * removePasskeys
   *
   * @param UserInterface          $user
   * @param list<PasskeyInterface> $passkeys
   *
   * @return void
   */
  private function removePasskeys(UserInterface $user, array $passkeys): void
  {
    if ([] === $passkeys)
    {
      return;
    }
    $this->passkeys->getDoctrineEntityManager()->getConnection()->transactional(function () use ($user, $passkeys): void {
      foreach ($passkeys as $passkey)
      {
        $this->passkeys->delete($passkey);
      }
      $this->storage->forgetTrustedDevices($user);
    });
    foreach ($passkeys as $passkey)
    {
      $this->dispatcher->dispatch(new PasskeyEvent($user, $passkey), SecurityEvents::PASSKEY_REMOVED);
    }
  }

  /**
   * creationOptions
   * The passkey holds the id of the user, never his email: the id does not change and says nothing about him.
   *
   * @param UserInterface $user
   * @param string        $challenge
   * @param string        $relyingPartyId
   * @param list<string>  $credentials    Passkeys already registered, for the browser only
   *
   * @return PublicKeyCredentialCreationOptions
   */
  private function creationOptions(UserInterface $user, string $challenge, string $relyingPartyId, array $credentials = []): PublicKeyCredentialCreationOptions
  {
    $login = '' !== $user->getEmail() ? $user->getEmail() : $user->getUsername();
    $name = trim("{$user->getFirstname()} {$user->getLastname()}");

    return $this->ceremony->creationOptions($challenge, $relyingPartyId, $this->relyingPartyName, $user->getId(), $login, '' !== $name ? $name : $login, $credentials);
  }

  /**
   * relyingPartyId
   *
   * @param Request $request
   *
   * @return string
   *
   * @throws \LogicException when the request is not in HTTPS, its host is not the one of the configuration, or the application
   *                         does not say its hosts
   */
  private function relyingPartyId(Request $request): string
  {
    $host = $request->getHost();
    if (!$request->isSecure() && 'localhost' !== $host && !str_ends_with($host, '.localhost'))
    {
      throw new \LogicException(\sprintf('The passkeys need HTTPS (host "%s"): the browsers refuse them without it, except on localhost. Behind a proxy, check "framework.trusted_proxies".', $host));
    }
    if (null === $this->relyingPartyId || '' === $this->relyingPartyId)
    {
      return $host;
    }
    // The host is given by the client: with a domain shared by several hosts, the page of a subdomain that is not in this
    // application could ask for a passkey and send its response here as if it were a page of this application
    if ([] === Request::getTrustedHosts())
    {
      throw new \LogicException('"austral_security.passkey.relying_party_id" needs "framework.trusted_hosts": give the hosts of the application, and them only.');
    }
    if ($host !== $this->relyingPartyId && !str_ends_with($host, ".{$this->relyingPartyId}"))
    {
      throw new \LogicException(\sprintf('The host "%s" is neither "austral_security.passkey.relying_party_id" (%s) nor one of its subdomains: the passkeys cannot work on it.', $host, $this->relyingPartyId));
    }

    return $this->relyingPartyId;
  }

  /**
   * credentialHash
   *
   * @param string $credentialId
   *
   * @return string
   */
  private function credentialHash(string $credentialId): string
  {
    return hash('sha256', $credentialId);
  }
}
