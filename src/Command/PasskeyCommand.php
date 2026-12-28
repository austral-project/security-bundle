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

use Austral\SecurityBundle\Entity\Interfaces\PasskeyInterface;
use Austral\SecurityBundle\EntityManager\Interfaces\UserEntityManagerInterface;
use Austral\SecurityBundle\Passkey\PasskeyManager;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;

/**
 * Austral Passkey Command: shows the passkeys of a user, or removes them when he lost his devices.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class PasskeyCommand extends Command
{
  public const string NAME = 'austral:security:passkey';

  /**
   * PasskeyCommand constructor
   *
   * @param UserEntityManagerInterface $users
   * @param PasskeyManager             $passkeys
   */
  public function __construct(
    private readonly UserEntityManagerInterface $users,
    private readonly PasskeyManager $passkeys,
  ) {
    parent::__construct(self::NAME);
  }

  /**
   * {@inheritDoc}
   */
  protected function configure(): void
  {
    $this->setDescription('Show or remove the passkeys of a user')
      ->addArgument('login', InputArgument::REQUIRED, 'Email or username of the user')
      ->addOption('remove', null, InputOption::VALUE_NONE, 'Remove all the passkeys of the user')
      ->setHelp(<<<'HELP'
        The <info>%command.name%</info> command shows the passkeys of a user:

          <info>php %command.full_name% support@austral.dev</info>

        With <comment>--remove</comment>, they are all removed and the sessions of the user are closed: he logs in with his password.

          <info>php %command.full_name% support@austral.dev --remove</info>
        HELP);
  }

  /**
   * {@inheritDoc}
   */
  protected function execute(InputInterface $input, OutputInterface $output): int
  {
    $io = new SymfonyStyle($input, $output);
    $login = trim((string) $input->getArgument('login'));
    $user = $this->users->retrieveByLogin($login);
    if (null === $user)
    {
      $io->error("No user {$login}.");

      return self::FAILURE;
    }
    $passkeys = $this->passkeys->selectByUser($user);
    if ([] === $passkeys)
    {
      $io->note("{$login} has no passkey.");

      return self::SUCCESS;
    }
    if ($input->getOption('remove'))
    {
      $this->passkeys->removeAll($user);
      $io->success("The passkeys of {$login} are removed.");

      return self::SUCCESS;
    }
    $io->table(['Name', 'Domain', 'Added at', 'Last used at'], array_map(static fn (PasskeyInterface $passkey): array => [
      $passkey->getName(),
      $passkey->getRelyingPartyId(),
      $passkey->getCreatedAt()->format('Y-m-d H:i'),
      $passkey->getLastUsedAt()?->format('Y-m-d H:i') ?? '-',
    ], $passkeys));

    return self::SUCCESS;
  }
}
