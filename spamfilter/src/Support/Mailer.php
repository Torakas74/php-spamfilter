<?php

declare(strict_types=1);

namespace App\Support;

use PHPMailer\PHPMailer\PHPMailer;

/**
 * Sending mail for the daily report and emergency access.
 *
 * SMTP (port 465/SSL) via PHPMailer is preferred, because mail() is often
 * disabled on shared hosting. Without PHPMailer it falls back to mail().
 */
final class Mailer
{
    private static string $lastError = '';

    /** Reason of the last failed delivery, otherwise empty. */
    public static function lastError(): string
    {
        return self::$lastError;
    }

    /**
     * @param array{host?:string,port?:int,encryption?:string,username?:string,password?:string,from?:string} $smtp
     */
    public static function send(string $to, string $subject, string $htmlBody, string $textBody = '', array $smtp = [], bool $ownMail = true): bool
    {
        self::$lastError = '';
        if (($smtp['blocked'] ?? null) !== null) {
            self::$lastError = (string) $smtp['blocked'];
            Logger::warning('log.smtp_failed', ['error' => self::$lastError]);

            return false;
        }
        $htmlBody = $htmlBody !== '' ? $htmlBody : '<p>' . nl2br(htmlspecialchars($textBody, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')) . '</p>';
        $textBody = $textBody !== '' ? $textBody : trim(strip_tags($htmlBody));

        $host = trim((string) ($smtp['host'] ?? ''));
        $from = trim((string) ($smtp['from'] ?? $smtp['username'] ?? ''));

        // The program's own mails carry a signed marker, so that the filter does not
        // rate them. Test mails go without.
        $messageId = OwnMail::newMessageId($from);
        $marker = $ownMail ? OwnMail::headerName() : '';
        $signature = $ownMail ? OwnMail::sign($messageId) : '';

        if ($host !== '' && self::available()) {
            try {
                $mail = new PHPMailer(true);
                $mail->isSMTP();
                $mail->Host = $host;
                $mail->Port = (int) ($smtp['port'] ?? 465);
                $mail->CharSet = 'UTF-8';

                $encryption = strtolower((string) ($smtp['encryption'] ?? 'ssl'));
                if ($encryption === 'ssl') {
                    $mail->SMTPSecure = PHPMailer::ENCRYPTION_SMTPS;
                } elseif ($encryption === 'tls') {
                    $mail->SMTPSecure = PHPMailer::ENCRYPTION_STARTTLS;
                } else {
                    $mail->SMTPSecure = '';
                    $mail->SMTPAutoTLS = false;
                }

                $username = (string) ($smtp['username'] ?? '');
                if ($username !== '') {
                    $mail->SMTPAuth = true;
                    $mail->Username = $username;
                    $mail->Password = (string) ($smtp['password'] ?? '');
                }

                $mail->setFrom($from !== '' ? $from : $username, 'Spamfilter');
                $mail->addAddress($to);
                $mail->Subject = $subject;
                $mail->isHTML(true);
                $mail->Body = $htmlBody;
                $mail->AltBody = $textBody;
                $mail->MessageID = $messageId;
                if ($marker !== '') {
                    $mail->addCustomHeader($marker, $signature);
                }

                return (bool) $mail->send();
            } catch (\Throwable $e) {
                self::$lastError = $e->getMessage();
                Logger::error('log.smtp_failed', ['error' => $e->getMessage(),
                    'host' => $host,
                    'port' => $smtp['port'] ?? 465,
                    'encryption' => $smtp['encryption'] ?? 'ssl',
                    'username' => $smtp['username'] ?? ''
                ]);
                return false;
            }
        }

        // Fallback to mail()
        if ($from !== '' && function_exists('mail')) {
            $headers = [
                'MIME-Version: 1.0',
                'Content-Type: text/html; charset=UTF-8',
                'From: ' . $from,
                'Message-ID: ' . $messageId,
            ];
            if ($marker !== '') {
                $headers[] = $marker . ': ' . $signature;
            }
            error_clear_last();
            $ok = @mail($to, $subject, $htmlBody, implode("\r\n", $headers));
            if (!$ok) {
                self::$lastError = 'mail(): ' . (error_get_last()['message'] ?? 'false');
            }

            return (bool) $ok;
        }

        self::$lastError = $from === '' ? 'no sender address' : 'neither PHPMailer nor mail() available';
        Logger::warning('log.mail_impossible', ['to' => $to, 'subject' => $subject]);

        return false;
    }

    public static function available(): bool
    {
        return class_exists(PHPMailer::class);
    }
}
