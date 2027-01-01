<?php

declare(strict_types=1);

namespace App\Report;

use App\Config\Database;
use App\Config\Settings;
use App\Security\Crypto;
use App\Spam\ReleaseToken;
use App\Support\Lang;
use App\Support\Logger;
use App\Support\MailboxErrors;
use App\Support\Mailer;

/**
 * Daily report: overview of the mails moved as spam since the last report,
 * including a release link per mail.
 *
 * The report goes to the owner's confirmed address. So that the filter does not
 * rate the report mail as spam itself, it carries a signed marker (see OwnMail).
 */
final class DailyReport
{
    public const SUBJECT_PREFIX = '[Spamfilter-Tagesreport]';

    /**
     * @param array<string,mixed> $mailbox
     * @return array<int,array<string,mixed>>
     */
    public static function collect(array $mailbox): array
    {
        $mailboxId = (int) ($mailbox['id'] ?? 0);
        $since = (string) ($mailbox['last_report_at'] ?? '');
        if ($since === '') {
            $since = date('Y-m-d H:i:s', time() - 86400);
        }

        return Database::fetchAll(
            'SELECT `id`, `uid`, `subject`, `from_addr`, `score`, `points`, `sent_at`, `created_at`, `reason`, `action` '
            . 'FROM `spam_log` WHERE `mailbox_id` = ? AND `created_at` > ? AND `action` IN (\'moved\',\'marked\',\'observed\') '
            . 'ORDER BY `created_at` DESC LIMIT 300',
            [$mailboxId, $since]
        );
    }

    /**
     * Is the report due now?
     *
     * @param int|null $age seconds since the last report, null = never yet
     */
    public static function isDue(int $reportHour, ?int $age, int $now): bool
    {
        $due = (int) strtotime(date('Y-m-d', $now) . sprintf(' %02d:00:00', $reportHour));

        return $now >= $due && ($age === null || $now - $age < $due);
    }

    /**
     * Creates the report and sends it.
     *
     * @param array<string,mixed> $mailbox
     */
    public static function send(array $mailbox): bool
    {
        // The owner's language and settings apply.
        return \App\Config\UserSettings::runAs((int) ($mailbox['user_id'] ?? 0), static fn (): bool => self::sendAsOwner($mailbox));
    }

    private static function sendAsOwner(array $mailbox): bool
    {
        $recipient = \App\Security\Users::verifiedEmail((int) ($mailbox['user_id'] ?? 0));
        if ($recipient === null) {
            Logger::debug('log.report_no_address', ['mailbox' => $mailbox['id'] ?? 0]);

            return false;
        }

        $entries = self::collect($mailbox);

        // Send the report even without entries, as a "sign of life".
        $subject = Lang::t('report.subject_prefix', self::SUBJECT_PREFIX) . ' ' . (string) ($mailbox['name'] ?? Lang::t('x.mailbox', 'Mailbox')) . ' – ' . date('d.m.Y');
        $html = self::renderHtml($mailbox, $entries);
        $text = self::renderText($mailbox, $entries);

        $ok = Mailer::send($recipient, $subject, $html, $text, self::smtpConfig($mailbox));

        if ($ok) {
            Database::execute('UPDATE `mailboxes` SET `last_report_at` = NOW() WHERE `id` = ?', [(int) $mailbox['id']]);
            MailboxErrors::clear((int) $mailbox['id'], MailboxErrors::SEND);
            Logger::info('log.report_sent', ['mailbox' => $mailbox['id'] ?? 0, 'entries' => count($entries)]);
        } else {
            MailboxErrors::record((int) $mailbox['id'], MailboxErrors::SEND, Mailer::lastError());
            Logger::error('log.report_send_failed', ['mailbox' => $mailbox['id'] ?? 0, 'error' => Mailer::lastError()]);
        }

        return $ok;
    }

    /**
     * @param array<string,mixed> $mailbox
     * @param array<int,array<string,mixed>> $entries
     */
    private static function renderHtml(array $mailbox, array $entries): string
    {
        $baseUrl = rtrim(Settings::getString('app.base_url', ''), '/');
        if ($baseUrl === '') {
            $baseUrl = rtrim(\App\Config\Config::baseUrl(), '/');
        }

        $rows = '';
        $markedCount = 0;
        $observedCount = 0;
        foreach ($entries as $entry) {
            $uid = (int) $entry['uid'];
            $isMarked = (string) ($entry['action'] ?? 'moved') === 'marked';
            if ($isMarked) {
                $markedCount++;
            }
            $isObserved = (string) ($entry['action'] ?? '') === 'observed';
            if ($isObserved) {
                $observedCount++;
            }
            $actionCell = match (true) {
                $isMarked => Lang::t('x.marked_in_subject_learning_mode', 'marked in subject (learning mode)'),
                $isObserved => Lang::t('report.observed', 'only observed, still in the inbox'),
                default => '<a href="' . self::e($baseUrl . '/release.php?token=' . ReleaseToken::create((int) $mailbox['id'], $uid, '', (int) $entry['id'])) . '">' . Lang::t('report.release', 'release') . '</a>',
            };

            $rows .= '<tr>'
                . '<td>' . self::e((string) $entry['from_addr']) . '</td>'
                . '<td>' . self::e((string) $entry['subject']) . '</td>'
                . '<td>' . self::e(self::formatDate($entry['sent_at'] ?? null, $entry['created_at'] ?? null)) . '</td>'
                . '<td>' . number_format((float) $entry['score'], 3) . '</td>'
                . '<td>' . $actionCell . '</td>'
                . '</tr>';
        }

        $html = '<p>' . Lang::t('report.hello', 'Hello,') . '</p>';
        $count = count($entries);
        $intro = match (true) {
            $entries === [] => Lang::t('report.none', '<strong>No</strong> mails have been detected as spam since the last report.'),
            $observedCount === $count => sprintf(Lang::t('report.all_observed', 'Since the last report, <strong>%d</strong> mails would have been treated as spam. The mailbox is in <strong>observation mode</strong>: nothing was changed.'), $count),
            $observedCount > 0 => sprintf(Lang::t('report.detected', 'Since the last report, <strong>%d</strong> mails were detected as spam:'), $count),
            $markedCount === $count => sprintf(Lang::t('report.all_marked', 'Since the last report, <strong>%d</strong> mails were detected as spam. The mailbox is in <strong>learning mode</strong>: the mails stay in the inbox and only carry the subject prefix.'), $count),
            $markedCount > 0 => sprintf(Lang::t('report.mixed', 'Since the last report, <strong>%d</strong> mails were detected as spam (%d only marked in learning mode, %d moved):'), $count, $markedCount, $count - $markedCount),
            default => sprintf(Lang::t('report.moved', 'Since the last report, <strong>%d</strong> mails were detected as spam and moved to the spam folder:'), $count),
        };
        $html .= '<p>' . $intro . '</p>';
        $html .= '<table cellpadding="6" cellspacing="0" border="1" style="border-collapse:collapse;font-size:13px">';
        $html .= '<tr style="background:#eee"><th>' . Lang::t('report.sender', 'Sender') . '</th><th>' . Lang::t('report.subject', 'Subject') . '</th><th>'
            . Lang::t('report.date', 'Date') . '</th><th>Score</th><th>' . Lang::t('report.action', 'Action') . '</th></tr>';
        $html .= $rows;
        $html .= '</table>';
        $html .= '<p style="color:#666;font-size:12px">' . Lang::t('report.release_info', 'The “release” link brings this one mail back to the inbox and reports it as ham. It can be used once and expires after 7 days.') . '</p>';

        return $html;
    }

    /**
     * @param array<string,mixed> $mailbox
     * @param array<int,array<string,mixed>> $entries
     */
    private static function renderText(array $mailbox, array $entries): string
    {
        if ($entries === []) {
            return Lang::t('report.none_text', 'No mails have been detected as spam since the last report.');
        }
        $lines = [Lang::t('report.list_heading', 'Detected as spam since the last report:'), ''];
        foreach ($entries as $entry) {
            $lines[] = '- ' . $entry['from_addr'] . ' | ' . $entry['subject']
                . ' | ' . self::formatDate($entry['sent_at'] ?? null, $entry['created_at'] ?? null)
                . ' | Score ' . number_format((float) $entry['score'], 3)
                . ((string) ($entry['action'] ?? 'moved') === 'marked' ? ' | ' . Lang::t('report.learning', 'learning mode (marked only)') : '')
                . ((string) ($entry['action'] ?? '') === 'observed' ? ' | ' . Lang::t('report.observed', 'only observed, still in the inbox') : '');
        }

        return implode("\n", $lines);
    }

    private static function formatDate(mixed $sentAt, mixed $createdAt): string
    {
        if ($sentAt !== null && $sentAt !== '') {
            $timestamp = is_numeric($sentAt) ? (int) $sentAt : strtotime((string) $sentAt);
            if ($timestamp !== false) {
                return date('d.m.Y H:i', $timestamp);
            }
        }
        if ($createdAt !== null && $createdAt !== '') {
            $timestamp = strtotime((string) $createdAt);
            if ($timestamp !== false) {
                return date('d.m.Y H:i', $timestamp);
            }
        }

        return '–';
    }

    /**
     * SMTP configuration of a mailbox. With its own server only the mailbox's
     * details count: the global credentials must never go to a server that a user
     * has entered.
     *
     * @param array<string,mixed> $mailbox
     * @return array<string,mixed>
     */
    public static function smtpConfig(array $mailbox): array
    {
        $host = trim((string) ($mailbox['smtp_host'] ?? ''));
        $username = (string) ($mailbox['smtp_username'] ?? '');
        $encrypted = (string) ($mailbox['smtp_password_enc'] ?? '');
        $password = $encrypted !== '' ? (Crypto::tryDecrypt($encrypted, 'smtp:' . (int) ($mailbox['id'] ?? 0)) ?? '') : '';
        $from = (string) ($mailbox['smtp_from_addr'] ?? '');
        $blocked = null;

        if ($host !== '') {
            $port = (int) ($mailbox['smtp_port'] ?? 0) ?: 465;
            $encryption = (string) ($mailbox['smtp_encryption'] ?? '') ?: 'ssl';
            $blocked = \App\Security\HostGuard::check($host, $port, 'smtp');
        } else {
            $host = Settings::getString('smtp.global.host', '');
            $port = Settings::getInt('smtp.global.port', 465);
            $encryption = Settings::getString('smtp.global.encryption', 'ssl') ?: 'ssl';
            // An own account on the global server only works if complete, otherwise the
            // account and sender of the global setting apply.
            if ($username === '' || $password === '') {
                $username = Settings::getString('smtp.global.username', '');
                $password = Crypto::tryDecrypt(Settings::getString('smtp.global.password_enc', ''), 'smtp:global') ?? '';
                $from = Settings::getString('smtp.global.from_addr', '');
            }
        }

        return [
            'host'       => $host,
            'port'       => $port,
            'encryption' => $encryption,
            'username'   => $username,
            'password'   => $password,
            'from'       => $from !== '' ? $from : $username,
            'blocked'    => $blocked,
        ];
    }

    private static function e(string $value): string
    {
        return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE | ENT_HTML5, 'UTF-8');
    }
}
