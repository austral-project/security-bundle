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

use Austral\SecurityBundle\Entity\Interfaces\UserInterface;
use Austral\SecurityBundle\EntityManager\Interfaces\UserEntityManagerInterface;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Question\Question;
use Symfony\Component\Console\Style\SymfonyStyle;

/**
 * Austral User Command: creates a user or updates its password, its type and its status.
 *
 * Without --password, the password is asked (hidden): it stays out of the shell history. Without interaction, --password is
 * required to create a user or to change a password, and --create to create a user. The username and the email of a new user
 * must not be the id, the email or the username of another account.
 *
 * @author Matthieu Beurel <matthieu@austral.dev>
 */
final class UserCommand extends Command
{
  public const string NAME = 'austral:security:user';

  /**
   * @param UserEntityManagerInterface $users
   */
  public function __construct(private readonly UserEntityManagerInterface $users)
  {
    parent::__construct(self::NAME);
  }

  /**
   * @return void
   */
  protected function configure(): void
  {
    $this->setDescription('Create a user or update its password')
      ->addOption('email', null, InputOption::VALUE_REQUIRED, 'Email of the user')
      ->addOption('username', 'u', InputOption::VALUE_REQUIRED, 'Username of a new user (the email by default)')
      ->addOption('password', 'p', InputOption::VALUE_REQUIRED, 'Password (asked, hidden, when not given; required with --no-interaction)')
      ->addOption('root', null, InputOption::VALUE_NONE, 'The user is root (all the rights)')
      ->addOption('admin', null, InputOption::VALUE_NONE, 'The user is an administrator')
      ->addOption('create', 'c', InputOption::VALUE_NONE, 'Create the user of this email: an error when the email exists')
      ->addOption('if-not-exist', null, InputOption::VALUE_NONE, 'With --create: do nothing when the email exists')
      ->addOption('disabled', 'd', InputOption::VALUE_NONE, 'Disable the user (enabled otherwise)')
      ->setHelp(<<<'HELP'
        The <info>%command.name%</info> command creates the user of an email (<comment>--create</comment>), or updates its password:

          <info>php %command.full_name% --email=support@austral.dev --root --create</info>
          <info>php %command.full_name% --email=support@austral.dev</info>

        Without <comment>--password</comment>, the password is asked and not displayed. With <comment>--no-interaction</comment>, it is
        required to create a user, and the password of an existing user is not changed without it.

        Without <comment>--create</comment>, an unknown email is an error, or a confirmation when the command is interactive.
        HELP);
  }

  /**
   * @param InputInterface  $input
   * @param OutputInterface $output
   *
   * @return int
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
    if ($input->getOption('root') && $input->getOption('admin'))
    {
      $io->error('Choose --root or --admin, not both.');

      return self::INVALID;
    }

    $user = $this->users->retrieveByEmail($email);
    $create = (bool) $input->getOption('create');
    if ($create && null !== $user)
    {
      if ($input->getOption('if-not-exist'))
      {
        $io->success("The user {$email} already exists.");

        return self::SUCCESS;
      }
      $io->error("The user {$email} already exists.");

      return self::FAILURE;
    }
    if (null === $user && false === filter_var($email, \FILTER_VALIDATE_EMAIL))
    {
      $io->error("The email {$email} is not valid.");

      return self::INVALID;
    }
    if (null === $user && !$create)
    {
      if (!$input->isInteractive())
      {
        $io->error("The user {$email} does not exist: add --create to create it.");

        return self::FAILURE;
      }
      if (!$io->confirm("The user {$email} does not exist. Create it?", false))
      {
        $io->warning('No user is created.');

        return self::FAILURE;
      }
    }
    $username = $input->getOption('username');
    $username = \is_string($username) && '' !== trim($username) ? trim($username) : $email;
    // The username and the email of a new user are not the id, the email or the username of another account
    if (null === $user)
    {
      foreach (array_unique([$username, $email]) as $login)
      {
        if (null !== $this->users->retrieveLoginConflict($login, ''))
        {
          $io->error("The login {$login} is already used by another account.");

          return self::FAILURE;
        }
      }
    }

    $password = $input->getOption('password');
    if ('' === $password)
    {
      $io->error('The password cannot be empty.');

      return self::INVALID;
    }
    if (!\is_string($password) && $input->isInteractive())
    {
      $question = new Question('Password')
        ->setHidden(true)
        ->setMaxAttempts(3)
        ->setValidator(static function (mixed $value): string {
          if (!\is_string($value) || '' === $value)
          {
            throw new \InvalidArgumentException('The password cannot be empty.');
          }

          return $value;
        });
      $password = $io->askQuestion($question);
    }

    $created = null === $user;
    if (null === $user)
    {
      if (!\is_string($password))
      {
        $io->error('The option --password is required to create a user without interaction.');

        return self::INVALID;
      }
      $user = $this->users->create([
        'username' => $username,
        'email' => $email,
        'firstname' => 'Firstname',
        'lastname' => 'Lastname',
      ]);
    }
    $type = $user->getTypeUser();
    $active = $user->getIsActive();
    if ($input->getOption('root'))
    {
      $user->setTypeUser(UserInterface::USER_TYPE_ROOT);
    }
    elseif ($input->getOption('admin'))
    {
      $user->setTypeUser(UserInterface::USER_TYPE_ADMIN);
    }
    $user->setIsActive(!$input->getOption('disabled'));
    if (!\is_string($password))
    {
      $changed = $type !== $user->getTypeUser() || $active !== $user->getIsActive();

      return $this->updateWithoutPassword($io, $user, $changed, $input->getOption('root') || $input->getOption('admin') || $input->getOption('disabled'));
    }
    $user->setPlainPassword($password);
    $this->users->updateUser($user);

    $io->success(\sprintf('The user %s is %s.', $email, $created ? 'created' : 'updated'));

    return self::SUCCESS;
  }

  /**
   * updateWithoutPassword
   * Without interaction and without --password: only the type and the status of an existing user are saved.
   *
   * @param SymfonyStyle  $io
   * @param UserInterface $user
   * @param bool          $changed   The type or the status changes
   * @param bool          $requested --root, --admin or --disabled is given
   *
   * @return int
   */
  private function updateWithoutPassword(SymfonyStyle $io, UserInterface $user, bool $changed, bool $requested): int
  {
    if (!$changed && $requested)
    {
      $io->success("The user {$user->getEmail()} is already up to date.");

      return self::SUCCESS;
    }
    if (!$changed)
    {
      $io->error("Nothing changes for the user {$user->getEmail()}: the option --password is required to change its password without interaction.");

      return self::INVALID;
    }
    $this->users->updateUser($user);
    $io->success("The user {$user->getEmail()} is updated, its password is not changed.");

    return self::SUCCESS;
  }
}
