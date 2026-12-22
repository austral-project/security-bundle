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

namespace Austral\SecurityBundle\Command;

use Austral\SecurityBundle\EntityManager\Interfaces\UserEntityManagerInterface;
use Austral\SecurityBundle\TwoFactor\TwoFactorManager;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;

/**
 * Austral Two Factor Command: shows the two-factor authentication of a user, or removes it when he lost his phone and
 * his recovery codes.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class TwoFactorCommand extends Command
{
  public const string NAME = 'austral:security:two-factor';

  /**
   * TwoFactorCommand constructor
   *
   * @param UserEntityManagerInterface $users
   * @param TwoFactorManager           $twoFactor
   */
  public function __construct(
    private readonly UserEntityManagerInterface $users,
    private readonly TwoFactorManager $twoFactor,
  ) {
    parent::__construct(self::NAME);
  }

  /**
   * {@inheritDoc}
   */
  protected function configure(): void
  {
    $this->setDescription('Show or remove the two-factor authentication of a user')
      ->addOption('email', null, InputOption::VALUE_REQUIRED, 'Email of the user')
      ->addOption('reset', null, InputOption::VALUE_NONE, 'Remove the two-factor authentication of the user')
      ->setHelp(<<<'HELP'
        The <info>%command.name%</info> command shows the two-factor authentication of a user:

          <info>php %command.full_name% --email=support@austral.dev</info>

        With <comment>--reset</comment>, it is removed with its recovery codes and its trusted devices:

          <info>php %command.full_name% --email=support@austral.dev --reset</info>
        HELP);
  }

  /**
   * {@inheritDoc}
   */
  protected function execute(InputInterface $input, OutputInterface $output): int
  {
    $io = new SymfonyStyle($input, $output);
    $email = trim((string) $input->getOption('email'));
    if ('' === $email)
    {
      $io->error('The option --email is required.');

      return self::INVALID;
    }
    $user = $this->users->retrieveByEmail($email);
    if (null === $user)
    {
      $io->error("No user {$email}.");

      return self::FAILURE;
    }
    if ($input->getOption('reset'))
    {
      $this->twoFactor->reset($user);
      $io->success("The two-factor authentication of {$email} is removed.");

      return self::SUCCESS;
    }
    $io->definitionList(
      ['Method' => $user->getTwoFactorMethod() ?? 'none'],
      ['Enabled at' => $user->getTwoFactorEnabledAt()?->format('Y-m-d H:i') ?? '-'],
      ['Recovery codes left' => (string) \count($user->getTwoFactorRecoveryCodes())],
      ['Required' => $this->twoFactor->isRequired($user) ? 'yes' : 'no'],
    );

    return self::SUCCESS;
  }
}
