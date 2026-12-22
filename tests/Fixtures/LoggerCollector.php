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

namespace Austral\SecurityBundle\Tests\Fixtures;

use Psr\Log\AbstractLogger;

/**
 * Keeps the messages logged, "level: message", with the context when there is one.
 */
final class LoggerCollector extends AbstractLogger
{
  /**
   * @var list<string>
   */
  public array $messages = [];

  /**
   * {@inheritDoc}
   *
   * @param mixed              $level
   * @param string|\Stringable $message
   * @param array<mixed>       $context
   */
  public function log($level, $message, array $context = []): void
  {
    $this->messages[] = (\is_string($level) ? $level : '').": {$message}".([] !== $context ? ' '.json_encode($context) : '');
  }
}
