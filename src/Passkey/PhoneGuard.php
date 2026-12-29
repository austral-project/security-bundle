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

use Psr\Cache\CacheItemPoolInterface;
use Psr\Clock\ClockInterface;
use Symfony\Component\HttpFoundation\IpUtils;
use Symfony\Component\HttpFoundation\Request;

/**
 * Austral Phone Guard.
 *
 * What a computer and a phone linked by a QR code have in common (PhoneLoginManager, PhoneRegistrationManager): their
 * networks, the number shown by one and chosen on the other, and the limit of the QR codes of a network.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class PhoneGuard
{
  private const string ATTEMPTS_PREFIX = 'austral_security.phone_attempts.';
  private const int CHOICES = 3;

  /**
   * QR codes of a kind that a network can start in the interval, and its seconds.
   */
  private const int ATTEMPTS_LIMIT = 30;
  public const int ATTEMPTS_INTERVAL = 600;

  /**
   * Headers that a proxy adds: without a trusted proxy, one of them says that the address is the one of a proxy.
   */
  private const array PROXY_HEADERS = ['X-Forwarded-For', 'Forwarded', 'X-Real-IP', 'X-Forwarded-Proto', 'X-Forwarded-Host', 'Via'];

  /**
   * First bytes of an IPv4 address written in IPv6: ::ffff:0:0/96, and 64:ff9b::/96 (NAT64).
   */
  private const array IPV4_PREFIXES = ["\0\0\0\0\0\0\0\0\0\0\xff\xff", "\0\x64\xff\x9b\0\0\0\0\0\0\0\0"];

  /**
   * PhoneGuard constructor
   *
   * @param CacheItemPoolInterface $cache
   * @param ClockInterface         $clock
   */
  public function __construct(
    private readonly CacheItemPoolInterface $cache,
    private readonly ClockInterface $clock,
  ) {
  }

  /**
   * reserve
   * Counts the QR codes started from a network.
   *
   * @param Request $request
   * @param string  $kind    What the QR codes are for: each kind has its own limit
   *
   * @return bool False over the limit
   */
  public function reserve(Request $request, string $kind): bool
  {
    $now = $this->clock->now()->getTimestamp();
    $ip = $this->ip($request);
    $item = $this->cache->getItem(self::ATTEMPTS_PREFIX.$kind.'.'.hash('sha256', null !== $ip ? $this->network($ip) : (string) $request->getClientIp()));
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
   * numbers
   *
   * @return array{int, list<int>} The number to recognize, and the numbers offered, the first one among them
   */
  public function numbers(): array
  {
    $choices = [];
    while (\count($choices) < self::CHOICES)
    {
      $choices[random_int(10, 99)] = true;
    }
    $choices = array_keys($choices);

    return [$choices[random_int(0, self::CHOICES - 1)], $choices];
  }

  /**
   * isSameNetwork
   *
   * @param string|null $ip      Address of the first device, given by ip()
   * @param Request     $request Of the second one
   *
   * @return bool True with the same IPv4 address, or the same /64 in IPv6; false when one of the addresses is not reliable
   */
  public function isSameNetwork(?string $ip, Request $request): bool
  {
    $other = $this->ip($request);

    return null !== $ip && null !== $other && $this->network($ip) === $this->network($other);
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
  public function ip(Request $request): ?string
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
}
