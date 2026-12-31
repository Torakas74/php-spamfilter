<?php

declare(strict_types=1);

require __DIR__ . '/../src/bootstrap.php';

use App\Cron\JobRunner;
use App\Cron\WebCron;
use App\Security\RateLimiter;
use App\Support\Audit;
use App\Support\Logger;
use App\Support\Request;

/**
 * Cron jobs over HTTP (for hosts where cron jobs can only be called as a
 * URL).
 *
 * Call:
 *   POST https://your-domain.example/spamfilter/public/cron.php?job=cron
 *        Header: X-Cron-Key: <key>
 *   (or POST field `key`, or ?token=<key> as a fallback)
 *
 * Jobs: cron (main run), update-lists, daily-report, maintenance.
 *
 * Security:
 *  - Without a valid key nothing happens (HTTP 403).
 *  - Sending the key as POST header/field is recommended – that way it does not
 *    end up in server logs. The ?token= fallback is offered for hosts that can
 *    only call a URL without headers/POST data.
 *  - Rate limit per IP (login_attempts): after 10 failed attempts within
 *    15 minutes requests are rejected with HTTP 429.
 *  - A job never runs twice at the same time (flock in JobRunner).
 *  - The response is plain text (no HTML interface, no session).
 *
 * Return: HTTP 200 on success (output ends with “OK”), HTTP 500 on error
 * (“FEHLER: …”), HTTP 400 for an unknown job, HTTP 403 for a missing/wrong
 * key, HTTP 429 for too many failed attempts.
 */

// No session cookie, no HTML, no login needed – the key is enough.
header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store, no-cache, must-revalidate');
header('X-Robots-Tag: noindex, nofollow');

/**
 * @param int $status
 */
$respond = static function (int $status, string $text): void {
    http_response_code($status);
    echo $text . "\n";
    exit;
};

$job = (string) Request::get('job', 'cron');
if (!WebCron::isValidJob($job)) {
    Logger::warning('log.webcron_unknown', ['job' => substr($job, 0, 40), 'ip' => Request::ip()]);
    $respond(400, sprintf(\App\Support\Lang::t('x.unknown_job_allowed', 'Unknown job. Allowed: %s'), implode(', ', array_keys(WebCron::JOBS))));
}

$ip = Request::ip();
$action = 'cron_key';

// 1) Too many failed attempts? Then do not even check.
if (RateLimiter::tooMany($action, $ip, WebCron::MAX_FAILURES, WebCron::FAILURE_WINDOW_MINUTES)) {
    Logger::warning('log.webcron_blocked', ['job' => $job, 'ip' => $ip]);
    $respond(429, \App\Support\Lang::t('x.too_many_failed_attempts_please_try_again_la', 'Too many failed attempts. Please try again later.'));
}

// 2) Check the key.
$key = WebCron::keyFromRequest($_SERVER, $_POST, $_GET);
if (!WebCron::verify($key)) {
    RateLimiter::record($action, $ip, false);
    Logger::warning('log.webcron_key', ['job' => $job, 'ip' => $ip]);
    $respond(403, \App\Support\Lang::t('x.access_denied_invalid_or_missing_key', 'Access denied: invalid or missing key.'));
}

RateLimiter::clear($action, $ip);

// 3) Run the job.
@ignore_user_abort(true);
@set_time_limit(0);

WebCron::noteTrigger($job, 'url');
Logger::info('log.webcron_start', ['job' => $job, 'ip' => $ip, 'sapi' => PHP_SAPI]);

$started = microtime(true);
// &force=1 sends the daily report immediately, regardless of the time of day.
$result = JobRunner::run($job, Request::get('force') === '1');
$elapsed = (int) round(microtime(true) - $started);

Audit::log('cron.web', 'job', $job, [
    'ok'      => $result['ok'],
    'ip'      => $ip,
    'seconds' => $elapsed,
    'summary' => $result['summary'],
]);

// Note: if JobRunner::run() itself fails unexpectedly, the global exception
// handler from bootstrap.php takes over (HTML 500, logged). That only happens
// with a programming error, not with normal run-time errors (JobRunner catches
// those and returns “FEHLER: …”).

$output = [];
foreach ($result['lines'] as $line) {
    $output[] = (string) $line;
}
if ($output === [] || end($output) !== $result['summary']) {
    $output[] = $result['summary'];
}
$output[] = sprintf('Dauer: %d s', $elapsed);
$output[] = $result['ok'] ? 'OK' : \App\Support\Lang::t('x.error_3', 'ERROR');

$respond($result['ok'] ? 200 : 500, implode("\n", $output));
