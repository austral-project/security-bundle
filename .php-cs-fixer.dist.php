<?php

declare(strict_types=1);

// Header name from the package name: austral/entity-file-bundle -> "EntityFile Bundle", austral/contracts -> "Contracts".
$package = json_decode((string) file_get_contents(__DIR__.'/composer.json'), true)['name'] ?? 'austral/unknown';
$words = explode('-', substr($package, strlen('austral/')));
$isBundle = 'bundle' === end($words);
$headerName = implode('', array_map('ucfirst', $isBundle ? array_slice($words, 0, -1) : $words)).($isBundle ? ' Bundle' : '');

$finder = (new PhpCsFixer\Finder())
    ->in(array_filter([__DIR__.'/src', __DIR__.'/tests'], 'is_dir'))
    ->ignoreDotFiles(true)
    ->ignoreVCS(true);

return (new PhpCsFixer\Config())
    // Austral code style: 2-space indentation (same as .editorconfig)
    ->setIndent('  ')
    ->setLineEnding("\n")
    // Risky rules change runtime behaviour: only those listed below are allowed (no risky set).
    // declare_strict_types: every PHP file of src/ and tests/ is in strict mode (Austral rule).
    ->setRiskyAllowed(true)
    ->setRules([
        '@Symfony' => true,
        '@PHP8x4Migration' => true,
        'nullable_type_declaration_for_default_null_value' => true,
        // Austral brace style: control structure braces on their own line, else/elseif/catch too
        'braces_position' => [
            'control_structures_opening_brace' => 'next_line_unless_newline_at_signature_end',
        ],
        'control_structure_continuation_position' => ['position' => 'next_line'],
        // Attributes of an argument stay on the same line as the argument (constructor promotion):
        //   #[Autowire(service: 'x')] private Foo $foo,
        'method_argument_space' => [
            'on_multiline' => 'ensure_fully_multiline',
            'after_heredoc' => true,
            'attribute_placement' => 'same_line',
        ],
        // Keep the existing docblocks (@param / @return) and do not force a final period
        'no_superfluous_phpdoc_tags' => false,
        'phpdoc_summary' => false,
        'ordered_imports' => ['imports_order' => ['class', 'function', 'const']],
        'declare_strict_types' => true,
        'header_comment' => [
            'header' => <<<TXT
                This file is part of the Austral {$headerName} package.

                (c) Austral <support@austral.dev>

                For the full copyright and license information, please view the LICENSE
                file that was distributed with this source code.
                TXT,
            'comment_type' => 'comment',
            'location' => 'after_open',
        ],
    ])
    ->setFinder($finder);
