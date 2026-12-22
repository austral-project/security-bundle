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

namespace Austral\SecurityBundle\Exception;

/**
 * Austral Two Factor Key Exception: the encryption key is missing, invalid, or not the one that encrypted a secret.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class TwoFactorKeyException extends \LogicException
{
}
