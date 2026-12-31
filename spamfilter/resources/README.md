# Key for the SpamAssassin rule updates

`sa-update-pubkey.asc` is the public GPG key of the channel
`updates.spamassassin.org`. Every downloaded rule archive is verified with it.
The file has to be on the server.

## Updating from the application

**Status → "Signing key for rule updates" → "Check for update"**. If the official version
differs, "Replace key file" appears; the previous file is kept as `.bak`. An
unknown primary key has to be confirmed explicitly. Uploading the application
again later overwrites the file with the version shipped with it.

## Updating manually

Only needed if the SpamAssassin project changes its key. A sign of this is a
failed signature check although the file is present.

1. Download the official file: <https://spamassassin.apache.org/updates/GPG.KEY>
2. Show the fingerprints:

       gpg --show-keys --with-subkey-fingerprints GPG.KEY

3. Compare them with the project's information. The expected values are in the
   SpamAssassin source code in `sa-update.raw` (`valid_GPG`). As of 30 December 2026:

   | Key | Fingerprint |
   |---|---|
   | Primary key | `5E54 1DC9 59CB 8BAC 7C78 DFDC 4056 A61A 5244 EC45` |
   | Signing subkey | `0C2B 1D71 75B8 52C6 4B3C DC71 6C55 3978 24F4 34CE` |

4. Save the file as `resources/sa-update-pubkey.asc`, upload it to the server and
   start the rule update.

If the fingerprints differ without the project having announced a change: do
**not** use the file.

## Other channels

A separate key is set in `storage/sa-rules/sources.json` for the channel with
`"pubkey_file": "/full/path/key.asc"`. `"gpg": false` turns off signature
verification for the channel; then only HTTPS and the checksum apply.
