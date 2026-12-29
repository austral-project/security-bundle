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

use Austral\SecurityBundle\Exception\InvalidPasskeyException;
use Austral\SecurityBundle\Exception\InvalidPhoneLoginException;
use Austral\SecurityBundle\Exception\TooManyPhoneLoginsException;
use Psr\Cache\CacheItemPoolInterface;
use Psr\Clock\ClockInterface;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\IpUtils;
use Symfony\Component\HttpFoundation\Request;

/**
 * Austral Phone Login Manager.
 *
 * Logs a computer in with the passkey of a phone, without Bluetooth: the computer shows a QR code and a number (start()), the
 * phone opens the URL of the QR code, its user chooses the same number and unlocks his passkey (approve()), then the computer
 * is logged in by its firewall (PhoneLoginAuthenticator, consume()). The phone is not logged in.
 * A login belongs to the session of the computer, one at a time, and works once. The id in the QR code does not log in: only
 * the session that started the login gets the user.
 *
 * Someone can show his own QR code to a user, to be logged in as him: the phone must be on the network of the computer. The
 * user can unlock another network himself, unless austral_security.passkey.phone.unlock_network is false. When the address of
 * one of them is not reliable (ip()), the networks are not the same.
 *
 * The logins are in the cache of the application (cache.app), shared by its servers.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class PhoneLoginManager
{
  private const string SESSION_KEY = '_austral_security_phone_login';
  private const string CACHE_PREFIX = 'austral_security.phone_login.';
  private const string ATTEMPTS_PREFIX = 'austral_security.phone_login_attempts.';

  private const int ID_BYTES = 16;
  private const int CHOICES = 3;
  private const int USER_AGENT_LENGTH = 512;

  /**
   * Logins that a network can start in the interval, and its seconds.
   */
  private const int ATTEMPTS_LIMIT = 30;
  private const int ATTEMPTS_INTERVAL = 600;

  /**
   * Headers that a proxy adds: without a trusted proxy, one of them says that the address is the one of a proxy.
   */
  private const array PROXY_HEADERS = ['X-Forwarded-For', 'Forwarded', 'X-Real-IP', 'X-Forwarded-Proto', 'X-Forwarded-Host', 'Via'];

  /**
   * First bytes of an IPv4 address written in IPv6: ::ffff:0:0/96, and 64:ff9b::/96 (NAT64).
   */
  private const array IPV4_PREFIXES = ["\0\0\0\0\0\0\0\0\0\0\xff\xff", "\0\x64\xff\x9b\0\0\0\0\0\0\0\0"];

  /**
   * PhoneLoginManager constructor
   *
   * @param PasskeyManager         $passkeys
   * @param CacheItemPoolInterface $cache
   * @param ClockInterface         $clock
   * @param int                    $lifetime      Seconds to answer with the phone
   * @param bool                   $unlockNetwork The user can accept a phone that is on another network
   * @param LoggerInterface|null   $logger
   */
  public function __construct(
    private readonly PasskeyManager $passkeys,
    private readonly CacheItemPoolInterface $cache,
    private readonly ClockInterface $clock,
    private readonly int $lifetime = 120,
    private readonly bool $unlockNetwork = true,
    private readonly ?LoggerInterface $logger = null,
  ) {
  }

  /**
   * start
   * Starts the login of a computer, in a session with a new id; the previous login of its session no longer works.
   *
   * @param Request $request Of the computer
   *
   * @return PhoneLogin
   *
   * @throws TooManyPhoneLoginsException
   */
  public function start(Request $request): PhoneLogin
  {
    if (!$this->reserve($request))
    {
      throw new TooManyPhoneLoginsException(self::ATTEMPTS_INTERVAL);
    }
    $this->forget($request);
    $choices = [];
    while (\count($choices) < self::CHOICES)
    {
      $choices[random_int(10, 99)] = true;
    }
    $choices = array_keys($choices);
    $now = $this->clock->now();
    $login = new PhoneLogin(
      bin2hex(random_bytes(self::ID_BYTES)),
      $choices[random_int(0, self::CHOICES - 1)],
      $choices,
      $this->ip($request),
      substr((string) $request->headers->get('User-Agent'), 0, self::USER_AGENT_LENGTH),
      $now,
      $now->modify("+{$this->lifetime} seconds"),
    );
    $this->save($login);
    // Someone who gave his session to the computer before (session fixation) does not get the user
    $request->getSession()->migrate(true);
    $request->getSession()->set(self::SESSION_KEY, $login->id);

    return $login;
  }

  /**
   * current
   *
   * @param Request $request Of the computer
   *
   * @return PhoneLogin|null The login of its session, answered or not, null when there is none or when it has expired
   */
  public function current(Request $request): ?PhoneLogin
  {
    $id = $request->getSession()->get(self::SESSION_KEY);

    return \is_string($id) ? $this->read($id) : null;
  }

  /**
   * retrieve
   *
   * @param string $id Id in the URL opened by the phone
   *
   * @return PhoneLogin|null Null when the login is unknown, expired or already answered
   *
   * @phpstan-impure another request can answer the login between two calls
   */
  public function retrieve(#[\SensitiveParameter] string $id): ?PhoneLogin
  {
    $login = $this->read($id);

    return PhoneLogin::STATUS_PENDING === $login?->status ? $login : null;
  }

  /**
   * isSameNetwork
   *
   * @param PhoneLogin $login
   * @param Request    $request Of the phone
   *
   * @return bool True with the same IPv4 address, or the same /64 in IPv6; false when one of the addresses is not reliable
   */
  public function isSameNetwork(PhoneLogin $login, Request $request): bool
  {
    $ip = $this->ip($request);

    return null !== $login->ip && null !== $ip && $this->network($login->ip) === $this->network($ip);
  }

  /**
   * isUnlockAllowed
   *
   * @return bool False when a phone on another network is always refused
   */
  public function isUnlockAllowed(): bool
  {
    return $this->unlockNetwork;
  }

  /**
   * approve
   * The answer of the phone, with the options of PasskeyManager::startLogin(). A wrong number ends the login: there is no
   * second try. A refused passkey does not.
   *
   * @param Request $request  Of the phone
   * @param string  $id       Id in the URL
   * @param int     $number   Number chosen by the user
   * @param string  $response JSON of the PublicKeyCredential given by the browser
   * @param bool    $unlock   The user accepts another network
   *
   * @return void
   *
   * @throws InvalidPhoneLoginException
   */
  public function approve(Request $request, #[\SensitiveParameter] string $id, int $number, string $response, bool $unlock = false): void
  {
    $login = $this->retrieve($id) ?? throw $this->invalid('the login is unknown, expired or already answered.');
    if (!$this->isSameNetwork($login, $request) && !($unlock && $this->unlockNetwork))
    {
      throw $this->invalid('the phone is not on the network of the computer.');
    }
    if ($login->number !== $number)
    {
      $this->save($login->refuse());

      throw $this->invalid('the number is not the one of the computer.');
    }
    try
    {
      $user = $this->passkeys->verify($request, $response)->getUser();
    }
    catch (InvalidPasskeyException $exception)
    {
      throw $this->invalid($exception->getMessage(), $exception);
    }
    // Answered or replaced by another request meanwhile
    $login = $this->retrieve($id) ?? throw $this->invalid('the login has expired or was answered meanwhile.');
    $this->save($login->approve($user->getId()));
  }

  /**
   * refuse
   *
   * @param string $id Id in the URL opened by the phone
   *
   * @return void
   */
  public function refuse(#[\SensitiveParameter] string $id): void
  {
    $login = $this->retrieve($id);
    if (null !== $login)
    {
      $this->save($login->refuse());
      $this->logger?->warning('Login with the phone refused: the user of the phone did not ask for it.');
    }
  }

  /**
   * consume
   * Removes the login before anything else: it is never used twice.
   *
   * @param Request $request Of the computer
   *
   * @return string|null Id of the user to log in, null when the login of the session is not approved
   */
  public function consume(Request $request): ?string
  {
    $login = $this->current($request);
    if (PhoneLogin::STATUS_APPROVED !== $login?->status)
    {
      return null;
    }
    $this->forget($request);

    return $login->userId;
  }

  /**
   * reserve
   * Counts the logins started from a network.
   *
   * @param Request $request
   *
   * @return bool False over the limit
   */
  private function reserve(Request $request): bool
  {
    $now = $this->clock->now()->getTimestamp();
    $ip = $this->ip($request);
    $item = $this->cache->getItem(self::ATTEMPTS_PREFIX.hash('sha256', null !== $ip ? $this->network($ip) : (string) $request->getClientIp()));
    /** @var array{count: int, expiresAt: int}|null $attempts */
    $attempts = $item->isHit() ? $item->get() : null;
    if (null === $attempts || $attempts['expiresAt'] <= $now)
    {
      $attempts = ['count' => 0, 'expiresAt' => $now + self::ATTEMPTS_INTERVAL];
    }
    if ($attempts['count'] >= self::ATTEMPTS_LIMIT)
    {
      return false;
    }
    ++$attempts['count'];
    $this->cache->save($item->set($attempts)->expiresAfter($attempts['expiresAt'] - $now));

    return true;
  }

  /**
   * forget
   *
   * @param Request $request Of the computer
   *
   * @return void
   */
  private function forget(Request $request): void
  {
    $id = $request->getSession()->remove(self::SESSION_KEY);
    if (\is_string($id))
    {
      $this->cache->deleteItem($this->key($id));
    }
  }

  /**
   * read
   *
   * @param string $id
   *
   * @return PhoneLogin|null Null when the login is unknown or expired
   */
  private function read(#[\SensitiveParameter] string $id): ?PhoneLogin
  {
    $item = $this->cache->getItem($this->key($id));
    $login = $item->isHit() ? $item->get() : null;

    return $login instanceof PhoneLogin && $login->expiresAt > $this->clock->now() ? $login : null;
  }

  /**
   * save
   *
   * @param PhoneLogin $login
   *
   * @return void
   */
  private function save(PhoneLogin $login): void
  {
    $item = $this->cache->getItem($this->key($login->id))->set($login);
    $this->cache->save($item->expiresAfter($login->expiresAt->getTimestamp() - $this->clock->now()->getTimestamp()));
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
   * ip
   * Behind a proxy that is not in framework.trusted_proxies, everyone has the address of the proxy: an address is reliable
   * when it is public and when no header of a proxy that is not trusted says otherwise.
   *
   * @param Request $request
   *
   * @return string|null Null when the address is not reliable
   */
  private function ip(Request $request): ?string
  {
    $ips = $request->getClientIps();
    $ip = $ips[0] ?? null;
    if (!\is_string($ip) || false === filter_var($ip, \FILTER_VALIDATE_IP))
    {
      return null;
    }
    if ($request->isFromTrustedProxy())
    {
      // Several addresses: a proxy before the trusted ones is not trusted. The one of the connection: the trusted proxy does
      // not give the one of its client
      $isReliable = 1 === \count($ips) && $ip !== $request->server->get('REMOTE_ADDR');
    }
    else
    {
      $isReliable = !array_any(self::PROXY_HEADERS, static fn (string $header): bool => $request->headers->has($header));
    }
    if (!$isReliable)
    {
      return null;
    }
    // An IPv4 address written in IPv6: all of them share the same /64
    $packed = (string) inet_pton($ip);
    if (\in_array(substr($packed, 0, 12), self::IPV4_PREFIXES, true))
    {
      $ip = (string) inet_ntop(substr($packed, 12));
    }

    return IpUtils::isPrivateIp($ip) ? null : $ip;
  }

  /**
   * network
   *
   * @param string $ip Address of ip()
   *
   * @return string The address in IPv4, its /64 in IPv6: a device changes the end of its address
   */
  private function network(string $ip): string
  {
    $packed = (string) inet_pton($ip);

    return 16 === \strlen($packed) ? substr($packed, 0, 8) : $packed;
  }

  /**
   * invalid
   * The reason is given in the log only.
   *
   * @param string          $reason
   * @param \Throwable|null $previous
   *
   * @return InvalidPhoneLoginException
   */
  private function invalid(string $reason, ?\Throwable $previous = null): InvalidPhoneLoginException
  {
    $this->logger?->warning('Login with the phone refused: '.$reason, ['cause' => $previous?->getPrevious()?->getMessage()]);

    return new InvalidPhoneLoginException($reason, $previous);
  }
}
