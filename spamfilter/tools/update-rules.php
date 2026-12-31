#!/usr/bin/env php
<?php
declare(strict_types=1);

/**
 * Thin CLI wrapper for SpamAssassin rule updates.
 * Delegates to JobRunner::run('update-rules') and returns the exit code.
 *
 * Usage: php tools/update-rules.php
 */

// Base directory (project root)
$projectRoot = __DIR__ . '/..';
if (!is_dir($projectRoot)) {
    die("Fehler: Projektverzeichnis nicht gefunden: $projectRoot\n");
}

// Include the bootstrap (loads config, logger etc.)
require_once $projectRoot . '/src/bootstrap.php';

// Call the cron job runner with the job
$result = \App\Cron\JobRunner::run('update-rules');

// Print the lines
foreach ($result['lines'] ?? [] as $line) {
    echo $line . "\n";
}

// Print the summary
echo "Zusammenfassung: " . ($result['summary'] ?? 'keine Zusammenfassung') . "\n";

// Set the exit code: 0 if ok, 1 on error
$exitCode = $result['ok'] ? 0 : 1;

exit($exitCode);