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

namespace Austral\SecurityBundle\Event;

/**
 * Austral Security Events.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class SecurityEvents
{
  /**
   * PasswordResetRequestedEvent: a password reset was requested, the link must be sent to the user.
   */
  public const string PASSWORD_RESET_REQUESTED = 'austral.security.password_reset.requested';

  /**
   * PasswordResetEvent: the password was reset with a valid token.
   */
  public const string PASSWORD_RESET = 'austral.security.password_reset.done';

  /**
   * LoginLinkRequestedEvent: a login link was requested, it must be sent to the user.
   */
  public const string LOGIN_LINK_REQUESTED = 'austral.security.login_link.requested';

  /**
   * TwoFactorEmailCodeRequestedEvent: a two-factor code must be sent to the email of the user.
   */
  public const string TWO_FACTOR_EMAIL_CODE_REQUESTED = 'austral.security.two_factor.email_code_requested';

  /**
   * TwoFactorEvent: a user enabled the two-factor authentication or changed its method.
   */
  public const string TWO_FACTOR_ENABLED = 'austral.security.two_factor.enabled';

  /**
   * TwoFactorEvent: the two-factor authentication of a user was disabled, by himself or by an administrator.
   */
  public const string TWO_FACTOR_DISABLED = 'austral.security.two_factor.disabled';

  /**
   * PasskeyEvent: a user added a passkey.
   */
  public const string PASSKEY_ADDED = 'austral.security.passkey.added';

  /**
   * PasskeyEvent: a passkey of a user was removed, by himself or by an administrator.
   */
  public const string PASSKEY_REMOVED = 'austral.security.passkey.removed';

  private function __construct()
  {
  }
}
