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
use Austral\SecurityBundle\Exception\InvalidPasskeyException;
use Austral\SecurityBundle\Exception\InvalidPhoneRegistrationException;
use Austral\SecurityBundle\Exception\TooManyPhoneRegistrationsException;
use Psr\Cache\CacheItemPoolInterface;
use Psr\Clock\ClockInterface;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\Request;

/**
 * Austral Phone Registration Manager.
 *
 * A user logged in on a computer adds a passkey on his phone, which is not logged in, for a browser that cannot do it itself:
 *  1. the computer shows a QR code (start()), once the application has checked the password of the user;
 *  2. the first phone that takes it shows a number (claim()), the others are refused;
 *  3. the user chooses this number on the computer (confirm()), which gives the options of the passkey to this phone;
 *  4. the phone makes the passkey (complete()), and the computer saves it (register()).
 * Someone who sees the QR code can take it with his own phone, to add his passkey to the account: the phone shows the number,
 * and the computer, already logged in, decides. A number shown next to the QR code would be seen with it.
 *
 * The computer saves the passkey, with its challenge in its session: the phone writes nothing in the account, and the session
 * of the computer stays open while the others are closed.
 *
 * A phone on another network has to be accepted on the computer (unlock()); it is always refused when
 * austral_security.passkey.phone.unlock_network is false.
 *
 * The registrations are in the cache of the application (cache.app), shared by its servers.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class PhoneRegistrationManager
{
  /**
   * Kind of its attempts (PhoneGuard).
   */
  private const string KIND = 'registration';

  /**
   * Session of the computer: the id. Session of the phone: the id and the claim.
   */
  private const string SESSION_KEY = '_austral_security_phone_registration';
  private const string SESSION_KEY_CLAIM = '_austral_security_phone_registration_claim';
  private const string CACHE_PREFIX = 'austral_security.phone_registration.';

  private const int ID_BYTES = 16;
  private const int USER_AGENT_LENGTH = 512;

  /**
   * PhoneRegistrationManager constructor
   *
   * @param PasskeyManager         $passkeys
   * @param PhoneGuard             $guard
   * @param CacheItemPoolInterface $cache
   * @param ClockInterface         $clock
   * @param int                    $lifetime      Seconds to scan the QR code and choose the number, then to make the passkey
   * @param bool                   $unlockNetwork The user can accept a phone that is on another network
   * @param LoggerInterface|null   $logger
   */
  public function __construct(
    private readonly PasskeyManager $passkeys,
    private readonly PhoneGuard $guard,
    private readonly CacheItemPoolInterface $cache,
    private readonly ClockInterface $clock,
    private readonly int $lifetime = 120,
    private readonly bool $unlockNetwork = true,
    private readonly ?LoggerInterface $logger = null,
  ) {
  }

  /**
   * start
   * The previous registration of the session no longer works. Check the current password of the user before.
   *
   * @param Request       $request Of the computer
   * @param UserInterface $user    The one of its session
   *
   * @return PhoneRegistration
   *
   * @throws TooManyPhoneRegistrationsException
   */
  public function start(Request $request, UserInterface $user): PhoneRegistration
  {
    if (!$this->guard->reserve($request, self::KIND))
    {
      throw new TooManyPhoneRegistrationsException(PhoneGuard::ATTEMPTS_INTERVAL);
    }
    $this->cancel($request);
    $registration = new PhoneRegistration(
      bin2hex(random_bytes(self::ID_BYTES)),
      $user->getId(),
      '' !== $user->getEmail() ? $user->getEmail() : $user->getUsername(),
      $this->guard->ip($request),
      $this->end($this->lifetime),
    );
    $this->save($registration);
    $request->getSession()->set(self::SESSION_KEY, $registration->id);

    return $registration;
  }

  /**
   * current
   *
   * @param Request       $request Of the computer
   * @param UserInterface $user    The one of its session
   *
   * @return PhoneRegistration|null The registration of its session, null when there is none, when it has expired or when it is
   *                                the one of another user
   *
   * @phpstan-impure the phone can change it between two calls
   */
  public function current(Request $request, UserInterface $user): ?PhoneRegistration
  {
    $id = $request->getSession()->get(self::SESSION_KEY);
    $registration = \is_string($id) ? $this->read($id) : null;

    return $registration?->userId === $user->getId() ? $registration : null;
  }

  /**
   * cancel
   *
   * @param Request $request Of the computer
   *
   * @return void
   */
  public function cancel(Request $request): void
  {
    $id = $request->getSession()->remove(self::SESSION_KEY);
    if (\is_string($id))
    {
      $this->cache->deleteItem($this->key($id));
    }
  }

  /**
   * retrieve
   *
   * @param string $id Id in the URL opened by the phone
   *
   * @return PhoneRegistration|null Null when it is unknown, expired or already taken by a phone
   *
   * @phpstan-impure another phone can take it between two calls
   */
  public function retrieve(#[\SensitiveParameter] string $id): ?PhoneRegistration
  {
    $registration = $this->read($id);

    return PhoneRegistration::STATUS_PENDING === $registration?->status ? $registration : null;
  }

  /**
   * isAccepted
   *
   * @param PhoneRegistration $registration
   * @param Request           $request      Of the phone
   *
   * @return bool False when the phone is on another network and nobody can accept it
   */
  public function isAccepted(PhoneRegistration $registration, Request $request): bool
  {
    return $this->unlockNetwork || $this->guard->isSameNetwork($registration->ip, $request);
  }

  /**
   * claim
   * The phone takes the registration for its session, which gets a new id, and has the number to show. Call it in POST: a preview of the link
   * must not take it.
   *
   * @param Request $request Of the phone
   * @param string  $id      Id in the URL
   *
   * @return PhoneRegistration
   *
   * @throws InvalidPhoneRegistrationException
   */
  public function claim(Request $request, #[\SensitiveParameter] string $id): PhoneRegistration
  {
    $registration = $this->retrieve($id) ?? throw $this->invalid('it is unknown, expired or already taken by a phone.');
    if (!$this->isAccepted($registration, $request))
    {
      throw $this->invalid('the phone is not on the network of the computer.');
    }
    $claim = bin2hex(random_bytes(self::ID_BYTES));
    [$number, $choices] = $this->guard->numbers();
    $userAgent = substr((string) $request->headers->get('User-Agent'), 0, self::USER_AGENT_LENGTH);
    $registration = $registration->claim($claim, $number, $choices, $userAgent, $this->guard->isSameNetwork($registration->ip, $request));
    // Two phones at the same time: the last one saved has the claim, the other one gets nothing more
    $this->save($registration);
    // Someone who gave his session to the phone before (session fixation) does not get the options
    $request->getSession()->migrate(true);
    $request->getSession()->set(self::SESSION_KEY_CLAIM, ['id' => $id, 'claim' => $claim]);

    return $registration;
  }

  /**
   * claimed
   *
   * @param Request $request Of the phone
   * @param string  $id      Id in the URL
   *
   * @return PhoneRegistration|null Null when it is unknown or expired, or when another phone has taken it
   *
   * @phpstan-impure the computer can change it between two calls
   */
  public function claimed(Request $request, #[\SensitiveParameter] string $id): ?PhoneRegistration
  {
    $values = $request->getSession()->get(self::SESSION_KEY_CLAIM);
    if (!\is_array($values) || ($values['id'] ?? null) !== $id || !\is_string($values['claim'] ?? null))
    {
      return null;
    }
    $registration = $this->read($id);

    return null !== $registration?->claim && hash_equals($registration->claim, $values['claim']) ? $registration : null;
  }

  /**
   * unlock
   * The user accepts a phone that is on another network.
   *
   * @param Request       $request Of the computer
   * @param UserInterface $user    The one of its session
   *
   * @return void
   *
   * @throws InvalidPhoneRegistrationException
   */
  public function unlock(Request $request, UserInterface $user): void
  {
    $registration = $this->step($this->current($request, $user), PhoneRegistration::STATUS_CLAIMED);
    if (!$this->unlockNetwork)
    {
      throw $this->invalid('a phone on another network is never accepted.');
    }
    $this->save($registration->unlock());
  }

  /**
   * confirm
   * The number chosen by the user. A wrong one ends the registration: there is no second try.
   *
   * @param Request       $request Of the computer
   * @param UserInterface $user    The one of its session
   * @param int           $number
   *
   * @return void
   *
   * @throws InvalidPhoneRegistrationException
   * @throws \LogicException                   when the passkeys do not work on this page (PasskeyManager::startRegistration())
   */
  public function confirm(Request $request, UserInterface $user, int $number): void
  {
    $registration = $this->step($this->current($request, $user), PhoneRegistration::STATUS_CLAIMED);
    if (!$registration->isSameNetwork)
    {
      throw $this->invalid('the phone is on another network and is not accepted yet.');
    }
    if ($registration->number !== $number)
    {
      $this->save($registration->refuse());

      throw $this->invalid('the number is not the one of the phone.');
    }
    $this->save($registration->confirm($this->passkeys->startRegistration($user, $request), $this->end($this->lifetime)));
  }

  /**
   * refuse
   * The user does not know the phone.
   *
   * @param Request       $request Of the computer
   * @param UserInterface $user    The one of its session
   *
   * @return void
   */
  public function refuse(Request $request, UserInterface $user): void
  {
    $registration = $this->current($request, $user);
    if (null !== $registration)
    {
      $this->save($registration->refuse());
      $this->logger?->warning('Passkey not added on a phone: the user of the computer does not know this phone.');
    }
  }

  /**
   * complete
   * The passkey made by the phone with the options of the registration. The computer checks it: register().
   *
   * @param Request $request  Of the phone
   * @param string  $id       Id in the URL
   * @param string  $response JSON of the PublicKeyCredential given by the browser
   *
   * @return void
   *
   * @throws InvalidPhoneRegistrationException
   */
  public function complete(Request $request, #[\SensitiveParameter] string $id, string $response): void
  {
    $registration = $this->step($this->claimed($request, $id), PhoneRegistration::STATUS_CONFIRMED);
    if ('' === $response || \strlen($response) > PasskeyCeremony::RESPONSE_LENGTH)
    {
      throw $this->invalid('the response of the browser is empty or too long.');
    }
    $this->save($registration->complete($response, $this->end(PasskeyChallenges::LIFETIME)));
  }

  /**
   * register
   * Saves the passkey made by the phone, on the computer. The registration is used once, whatever comes next.
   *
   * @param Request       $request Of the computer
   * @param UserInterface $user    The one of its session
   * @param string        $name    Name of the passkey for the user, with the conditions of PasskeyManager::register()
   *
   * @return PasskeyInterface
   *
   * @throws InvalidPhoneRegistrationException when the phone has not made the passkey
   * @throws InvalidPasskeyException           when the passkey is not accepted
   */
  public function register(Request $request, UserInterface $user, string $name): PasskeyInterface
  {
    $registration = $this->step($this->current($request, $user), PhoneRegistration::STATUS_COMPLETED);
    $this->cancel($request);

    return $this->passkeys->register($user, $request, (string) $registration->response, $name);
  }

  /**
   * step
   *
   * @param PhoneRegistration|null $registration
   * @param string                 $status
   *
   * @return PhoneRegistration
   *
   * @throws InvalidPhoneRegistrationException when the registration is not at this step
   */
  private function step(?PhoneRegistration $registration, string $status): PhoneRegistration
  {
    return $registration?->status === $status ? $registration : throw $this->invalid("it is unknown, expired or not {$status}.");
  }

  /**
   * read
   *
   * @param string $id
   *
   * @return PhoneRegistration|null Null when it is unknown or expired
   */
  private function read(#[\SensitiveParameter] string $id): ?PhoneRegistration
  {
    $item = $this->cache->getItem($this->key($id));
    $registration = $item->isHit() ? $item->get() : null;

    return $registration instanceof PhoneRegistration && $registration->expiresAt > $this->clock->now() ? $registration : null;
  }

  /**
   * save
   *
   * @param PhoneRegistration $registration
   *
   * @return void
   */
  private function save(PhoneRegistration $registration): void
  {
    $item = $this->cache->getItem($this->key($registration->id))->set($registration);
    $this->cache->save($item->expiresAfter($registration->expiresAt->getTimestamp() - $this->clock->now()->getTimestamp()));
  }

  /**
   * end
   *
   * @param int $seconds
   *
   * @return \DateTimeImmutable
   */
  private function end(int $seconds): \DateTimeImmutable
  {
    return $this->clock->now()->modify("+{$seconds} seconds");
  }

  /**
   * key
   * The id is hashed: it comes from a URL, and a cache key does not accept every character.
   *
   * @param string $id
   *
   * @return string
   */
  private function key(#[\SensitiveParameter] string $id): string
  {
    return self::CACHE_PREFIX.hash('sha256', $id);
  }

  /**
   * invalid
   * The reason is given in the log only.
   *
   * @param string $reason
   *
   * @return InvalidPhoneRegistrationException
   */
  private function invalid(string $reason): InvalidPhoneRegistrationException
  {
    $this->logger?->warning('Passkey not added on a phone: '.$reason);

    return new InvalidPhoneRegistrationException($reason);
  }
}
