# kitscan: find copies of your 1Password Secret Key

On 25 November 2026 1Password [disclosed](https://1password.com/blog/update-on-nov-2026-security-incident) that an
attacker used an employee's GitHub account to push code to its backend and download account records for a subset of
customers: names, email addresses, account IDs, public keys and "Secure Remote Password protocol parameters". Its
defence is the Secret Key: 1Password's [Security Design white paper](https://1passwordstatic.com/files/security/1password-white-paper.pdf)
says server data can't be used to test password guesses "without also having the user's Secret Key".

That makes every copy of your Secret Key matter, and the usual copy is the **Emergency Kit** PDF. 1Password's help
pages tell people to "look in your Downloads folder for a PDF file named '1Password Emergency Kit'" and to "Save it
to your personal cloud storage". Info-stealing malware sweeps Downloads, Desktop and Documents for PDFs
([Jamf, August 2026](https://www.jamf.com/blog/amnesia-stealer-macos-infostealer-clickfix/);
[Kaspersky, December 2025](https://www.kaspersky.com/blog/share-chatgpt-chat-clickfix-macos-amos-infostealer/54928/)).

kitscan looks in those places and tells you where your Secret Key is, without printing it.

- **Read-only.** It opens files for reading. It writes, renames, moves and deletes nothing, and sends nothing over the
  network. On Linux it asks the system not to update files' access times.
- **Masked.** It shows only `A3-XXXXXX`, the eight characters 1Password's support page says "are known to us", plus a
  fingerprint (10 hex digits of SHA-256) so you can tell copies of the same key apart. `--hide-id` masks those too.
- **Cloud-aware.** Files a cloud client keeps online only (macOS dataless files, Windows "Files On-Demand", iCloud
  `.icloud` placeholders) are judged by name, because reading them would download them. `--include-online-only`
  reads them anyway.
- Python 3.10 or newer, standard library only. This is the code behind the TrickyWorld article
  [1Password Breach: Is Your Emergency Kit Exposed?](https://www.trickyworld.in/computer-tricks/cyber-security/1password-breach-emergency-kit/)

Not affiliated with 1Password.

## Run it

```
git clone https://github.com/vishal1610kamal/trickyworld_emergency_kit_scan.git
cd trickyworld_emergency_kit_scan
python3 -m kitscan                 # the default places (see --list-roots)
python3 -m kitscan ~/Archive /Volumes/USB      # or any files and folders
python3 -m kitscan --json --hide-id            # for a script; keys still masked
```

Exit code 0 means nothing was found, 1 means at least one finding, 2 means a bad argument. On Windows use `py -m
kitscan`.

Example ([results/demo-scan.txt](results/demo-scan.txt)): a kit made by pdfkit 0.8.3 with a fake key, the same kit
copied into Dropbox, and the key pasted into a notes file.

```
[2] ~/Downloads/1Password Emergency Kit A3-EXAMPL-example-team.pdf
    where: Downloads (this computer only)
    why:   named like an Emergency Kit; Secret Key in the PDF's document properties; Secret Key on the page; Setup Code link with the Secret Key
    key:   A3-EXAMPL-******-*****-*****-*****-*****  (fingerprint b313a731ab, same key as [1])

[3] ~/Dropbox/Backups/1Password Emergency Kit.pdf
    where: Dropbox (synced to the cloud)
    ...
```

## What it checks

| | |
|---|---|
| **Places** | Downloads, Desktop, Documents and the Trash; Dropbox, OneDrive (personal and work), Google Drive, iCloud Drive, Box, pCloud, MEGA, Nextcloud, ownCloud, Sync.com, Synology Drive, Proton Drive, Tresorit and Yandex Disk folders; on macOS `~/Library/CloudStorage/*` and Apple Mail's downloads; on Windows the `%OneDrive%` folders, Google Drive's `My Drive` drive and the Recycle Bin. A Documents or Desktop folder that really lives inside a synced one counts as synced. |
| **Kit names** | The names 1Password's web app gives the PDF, from its own string tables: "1Password Emergency Kit" (English, German, Dutch, Japanese, Korean, Chinese), "Emergency Kit de 1Password" (Spanish), "Emergency Kit 1Password" (French, Italian, Russian) and "Emergency Kit do 1Password" (Brazilian Portuguese), with or without `A3-XXXXXX-<sign-in name>` (family and team accounts), `(1)` suffixes, hyphens or underscores. |
| **PDFs** | The document properties, where 1Password's web app stores the Setup Code link `onepassword://team-account/add?email=...&key=<Secret Key>&server=...` as `/OnePasswordURL`, in plain text; the page text (hex or literal strings, Flate, ASCIIHex or ASCII85, split across operators); compressed object streams and UTF-16 strings that other programs write when they re-save a kit; text typed onto the PDF (counted, never shown). Images, fonts and colour profiles are skipped. |
| **Other files** | Text files (UTF-8 or UTF-16), Word, Excel, PowerPoint and OpenDocument files, saved emails (`.eml`, attachments decoded) and zip archives, one level deep. `--all-files` reads every file. |
| **Key format** | `A3`, a six-character Account ID, then 26 characters from {2-9, A-H, J-N, P-T, V-Z} (the white paper's section 3.2 and 8.1), with dashes, spaces, line breaks or nothing between the groups, in either case. |

Why the document properties matter: the kit holds the Secret Key three times, as text on the page, inside the
QR code and in the file's properties. Blacking out the key on the page before you share or upload the file leaves
the other two.

## If it finds something

1. **A copy in a cloud folder, an email or an archive**, or anywhere you can't vouch for: regenerate your Secret Key.
   Sign in on 1Password.com, select your name > **Manage Account** > **Regenerate Secret Key**, enter your account
   password, and save the new Emergency Kit. Every device will ask for the new key once. 1Password's own order
   when both may be known is to regenerate the Secret Key, then **Change Password**, and keep one of the two new kits.
2. **Delete the old copies**, including the cloud service's deleted files and version history, and empty the Trash.
3. **Keep one printed kit.** If you write your password on it, write it on paper only.
4. **Turn on two-factor authentication** (Manage Account > More Actions > Manage Two-Factor Authentication), ideally
   with a security key: then a stolen kit and password still can't add your account to a new device.

## Limits

- It can't read photos, screenshots or scans of a kit, or the QR code image.
- It only sees this computer: not your phone, your email account online, or the copies a cloud service keeps.
- Encrypted PDFs, files over `--max-mb` (25 MB by default) and online-only files are checked by name only.
- Tested on Linux. The macOS and Windows folders and file flags follow those systems' documentation; they were not
  run on a Mac or a Windows PC.

## Tests

```
python3 -m unittest discover -s tests -t .
```

62 tests, offline, building every fixture at run time (fake keys are generated, never stored here). They pass on
Python 3.10.12, 3.11.14, 3.12.12 and 3.13.11. One more test reads a PDF made by the real pdfkit 0.8.3, the library
1Password's web app bundles for the kit, with [tools/make_sample.js](tools/make_sample.js):

```
mkdir /tmp/pk && cd /tmp/pk && npm install pdfkit@0.8.3 --ignore-scripts && cd -
KITSCAN_PDFKIT_DIR=/tmp/pk python3 -m unittest tests.test_live_pdfkit
```

It confirms that such a file holds the key as plain text in its document properties, and that kitscan finds it
there and on the page. A run on a real home folder on 26 November 2026 read 606 files in 139 folders in about
12 seconds and wrote nothing.
