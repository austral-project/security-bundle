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

use Psr\Clock\ClockInterface;
use Symfony\Component\HttpFoundation\Session\SessionInterface;

/**
 * Austral Passkey Challenges.
 *
 * The challenges given to the browser, in the session: used once, for a few minutes, several at once (tabs). A challenge is
 * the one of a registration, for one user, or the one of a login; it works on the origin of the page that asked for it.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class PasskeyChallenges
{
  public const string REGISTRATION = 'registration';
  public const string LOGIN = 'login';

  /**
   * Seconds a challenge is valid.
   */
  public const int LIFETIME = 600;

  private const string SESSION_KEY = '_austral_security_passkey_challenges';
  private const int LENGTH = 32;
  private const int LIMIT = 10;

  /**
   * PasskeyChallenges constructor
   *
   * @param ClockInterface $clock
   */
  public function __construct(private readonly ClockInterface $clock)
  {
  }

  /**
   * create
   * The oldest challenges of the session are forgotten over the limit.
   *
   * @param SessionInterface $session
   * @param string           $kind           REGISTRATION or LOGIN
   * @param string           $origin         Scheme, host and port of the request
   * @param string           $relyingPartyId
   * @param string|null      $userId         User of a registration
   *
   * @return string Random bytes
   */
  public function create(SessionInterface $session, string $kind, string $origin, string $relyingPartyId, ?string $userId = null): string
  {
    $now = $this->clock->now()->getTimestamp();
    $challenge = random_bytes(self::LENGTH);
    $challenges = array_filter($this->read($session), static fn (array $values): bool => $values['expiresAt'] > $now);
    $challenges[bin2hex($challenge)] = [
      'kind' => $kind,
      'origin' => $origin,
      'relyingPartyId' => $relyingPartyId,
      'userId' => $userId,
      'expiresAt' => $now + self::LIFETIME,
    ];
    $session->set(self::SESSION_KEY, \array_slice($challenges, -self::LIMIT, null, true));

    return $challenge;
  }

  /**
   * take
   * Removes the challenge from the session, whatever comes next: it is never used twice.
   *
   * @param SessionInterface $session
   * @param string           $kind      REGISTRATION or LOGIN
   * @param string           $origin    Scheme, host and port of the request
   * @param string           $challenge Random bytes
   * @param string|null      $userId    User of a registration
   *
   * @return string|null Id of the relying party of the challenge, null when the challenge is unknown, expired, already used,
   *                     of another kind, of another origin or of another user
   */
  public function take(SessionInterface $session, string $kind, string $origin, string $challenge, ?string $userId = null): ?string
  {
    $challenges = $this->read($session);
    $key = bin2hex($challenge);
    if (!isset($challenges[$key]))
    {
      return null;
    }
    $values = $challenges[$key];
    unset($challenges[$key]);
    $session->set(self::SESSION_KEY, $challenges);

    $isValid = $values['expiresAt'] > $this->clock->now()->getTimestamp()
      && $values['kind'] === $kind
      && $values['origin'] === $origin
      && $values['userId'] === $userId;

    return $isValid ? $values['relyingPartyId'] : null;
  }

  /**
   * read
   *
   * @param SessionInterface $session
   *
   * @return array<string, array{kind: string, origin: string, relyingPartyId: string, userId: string|null, expiresAt: int}>
   */
  private function read(SessionInterface $session): array
  {
    /** @var array<string, array{kind: string, origin: string, relyingPartyId: string, userId: string|null, expiresAt: int}> $challenges */
    $challenges = $session->get(self::SESSION_KEY, []);

    return $challenges;
  }
}
