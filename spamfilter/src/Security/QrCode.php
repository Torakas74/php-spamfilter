<?php

declare(strict_types=1);

namespace App\Security;

/**
 * QR code for the 2FA setup.
 *
 * bacon/bacon-qr-code is used if present; otherwise the otpauth:// URI is shown
 * as text (the code can be typed into the app manually).
 */
final class QrCode
{
    public static function isAvailable(): bool
    {
        return class_exists(\BaconQrCode\Writer::class)
            && class_exists(\BaconQrCode\Renderer\Image\SvgImageBackEnd::class);
    }

    public static function svg(string $content, int $size = 220): ?string
    {
        if (!self::isAvailable()) {
            return null;
        }

        try {
            $writer = new \BaconQrCode\Writer(new \BaconQrCode\Renderer\ImageRenderer(
                new \BaconQrCode\Renderer\RendererStyle\RendererStyle($size, 4),
                new \BaconQrCode\Renderer\Image\SvgImageBackEnd()
            ));

            // Without the XML header: the SVG is placed directly in the HTML page.
            return (string) preg_replace('/^<\?xml[^>]*>\s*/', '', $writer->writeString($content));
        } catch (\Throwable) {
            return null;
        }
    }
}
