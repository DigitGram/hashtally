# HashTally in detail

Reference for the things the [README](../README.md) only sums up.

## Verify window

The window puts the verdict first: a ring shows how many files match (green), differ (red) or could not be checked
(yellow), with a one-line summary below it, and the signature right under it. While it runs, the ring shows the progress,
with speed and time left, and the file being checked. Problems are grouped by kind (*Mismatch*, *Unknown*, *Error*); a
mismatch shows the expected and the found hash in blocks of eight, one below the other, so they are easy to compare. The
files that are fine are folded into one row that lists them when unfolded.

Files the list names but the folder lacks are folded the same way, as long as any file of the list was found: a
distribution's `SHA256SUMS` lists all its images, and you usually download one. The summary still counts them, so a file
missing from a backup does not go unnoticed: the ring then shows a yellow part and a figure such as 2/3 instead of the check.
When every file matches but the signature could not be checked (public key missing, key expired, gpg failed), the check
carries a small warning triangle. A plain green check means there is nothing left to read. Only when none of the files is
there is that the verdict.

In the list of files, Ctrl+F or the magnifier searches the names, folders included. The tabs then count the hits; the footer still
sums up the whole check.

The window is as tall as its content needs (a clean result stays small) and keeps the size you give it.

**Not listed.** Off by default; switch on *Look for files not in the list* in the settings. A search for moved files (below) shows it too. When a list names several files, a further row counts the files that lie in the folders it covers (next to
the list, and below every top-level folder it lists a file in) but are not in it, so a file added to a backup since the list
was made does not go unnoticed. It is a hint and has no say in the verdict. Other hash files and signatures are left out, and
a list of a single file (a download's `.sha256`) never gets the row: its folder holds other things.

**Moved files.** When files are missing, *Search* reads the files that are not in the list, in the folder of the hash file and
all folders below it except the trash, and compares their content with the missing ones. A hit counts as *Moved*: its checksum matches, only its
name or location is different. It is blue in the ring. A click on *Moved* lists these files with their place before and now,
with the changes in bold. An empty file must also have kept its name, as all empty files are alike, and so must every file in an SFV: a CRC32
is too short to tell many files apart. Links are left out. The search is not offered for a list of a single file.

**Restore.** If the list is right and the files were moved by mistake, the arrow in a line gives that file its old name and folder back, and
*Restore all …* does so for every file in sight (a tab or a search narrows them down). Missing folders are created, folders left empty are not removed.
Nothing is overwritten or copied: a file stays where it is, with the reason in its line, if something else is at its old location, if that location is
on another drive, if either location is outside the folder of the hash file, or if the file was changed since the search. This works for signed lists too, as it does not touch the list.

**Update list.** After a check, *Update list …* writes what it found into the hash file: the new place of moved files (their checksums stay),
the files that are not listed yet (in the folders the list covers, see *Not listed*), and, only if you switch it on, the removal of missing files. A file that differs keeps its old
checksum, so the next check reports it again. As with *Update* below, the list is written again as a plain one. The button is there only for a list of one algorithm that is not signed and lies
in a folder you can write to. If the hash file was changed since the check, nothing is written.

**Long checks.** While a window reads files, the computer won't suspend automatically (the screen may still turn off; the terminal mode leaves this to you).
If the work took five seconds or more and the window is not in front when it ends, a notification gives the verdict; a click on it brings the window back.

## Create and compare

- **Create** names the hash file after the selection: `name.sha256` for a single file or folder (a folder gives
  `Folder.sha256` next to it), `SHA256SUMS` for several items (`checksums.sfv` for CRC32).
- **Compare** accepts a pasted hash, a whole line copied from a hash file, or a BLAKE2b sum from `b2sum` (as long as SHA-512
  is switched on). Eight digits on the clipboard are often a date, so they are only filled in if they are the file's CRC32. If nothing useful is on the clipboard, the hash that a file next to it lists for it (`SHA256SUMS`,
  `file.iso.sha256`, ...; SHA-256 before MD5) is filled in, and a hash copied later replaces it; the signature is not checked there.

**Compare two files.** Select two files and choose *Compare files* (*Show or compare hash* does the same when two files are selected): both are hashed with SHA-256 and the window says
whether they are identical (`hashtally --compare-files a b` in a terminal). The result shows the two files; the hashes are folded away and open by themselves when the files differ. Files of different sizes differ without being read.

**Update.** If the hash file you are about to create exists and is a plain list of one algorithm (not clear-signed, not a link),
the window offers *Update* next to *Overwrite*. An update hashes only files that no entry names yet and files that were changed or put in place since the
hash file was written (so an older version restored from a backup counts, and after copying the whole folder every file does). Every other entry stays as it is and is **not checked again**, so use Verify for that. Use it too after replacing a folder by renaming another one: its files keep their dates, so an update does not notice. The file keeps its
algorithm. Entries of files that no longer exist stay unless you switch on *Remove entries of deleted files*. The file is written again as a plain list: comments and the BSD style are not kept. It is not offered for a list with a detached signature next to it. The hash file does
not store dates, so its own date is the cut-off: a copy of it made later hides an edit made before the copy. In a terminal:
`hashtally --create --update` (and `--prune`).

**Files in use.** A file that is written to while it is hashed (a running log, a download) has no checksum that fits it. Create then stops, names the file and leaves an existing hash file as it was; Verify lists the file as an error, and *Retry failed* checks it again.

**Algorithm speed.** In the settings, *Test* measures how fast this computer calculates each algorithm (about a second, from memory, one core) and opens a window with a bar for each, fastest first, marked secure or not, and a recommendation: the fastest secure one, with a note if CRC32, MD5 or SHA-1 is faster but not secure against deliberate changes. Only advice, it changes no setting; a drive is often slower than the algorithm.

## Settings

Language, default algorithm, whether a hash found on the clipboard is compared automatically, whether verifying looks for files the list does not name, which algorithms the compare
window calculates (fewer is faster for large files), and whether the right-click entries sit directly under *Scripts* or in a
*HashTally* submenu (one more click). After changing the menu style HashTally offers to restart the running file managers
(Files, and Nemo or Caja when they get entries), which is needed for the new entries to show up; their windows close and a
file operation still running there may be cancelled. The settings page can also reset everything to the defaults, and shows
the version and an About dialog.

The *Context menu* tab can switch the right-click entries from the *Scripts* folder to a **separate entry** that Files loads from a
`python3-nautilus` extension (the switch stays grey until that package is installed; HashTally never installs it, as that needs root).
The entry is always a submenu, named *HashTally* unless you rename it, and it lists only what fits the selection: *Create* for any
selection (and for an open folder's background), *Show or compare hash* for one file, *Compare files* for two, *Verify* when every
selected file is a hash file. There is no limit on the number of files, and the *Scripts* entries are removed while it is on, so nothing shows twice.
It is Files only (Nemo and Caja keep their scripts); switching it on or off needs `nautilus -q` once.

## Command line

The output follows the installer: a banner, then one line per step marked `[✓]`, `[✗]`, `[!]` or `[i]`, without colours.

```sh
hashtally --verify ubuntu.iso.sha256       # one line per file, then the GPG verdict
```

`--verify --strict` treats a missing file as a failure (exit code 1), which is what you want for a backup; without it a list may name files you did
not download. It always answers as text, even without a terminal, so a script or a timer can use the exit code.
Without a display every command answers as text.

A hash you pass to `--compare` is checked with the algorithm its length stands for, even if that one is switched off in the settings.

## Signature check

When you open a hash file and a signature lies next to it (`SHA256SUMS.gpg`, `.sig`, `.asc` or `.sign`) or the file itself is
clear-signed, HashTally runs `gpg --verify` and shows the result right below the verdict. An invalid signature or a revoked
key decides the verdict; the files then only *match* the list (shown grey), since nobody vouches for it.

A signature file opened on its own (`install.sh.asc`, `.sig`, `.gpg`, `.sign`) checks the file it belongs to, the one with the
same name next to it. If that file is a hash list, the list opens instead. Otherwise the window says whether the file is unchanged since it was
signed, with the same signature row and details as above; a missing file is reported by name.

| Result | Meaning |
| --- | --- |
| Good signature | Made by the key shown. **Compare the fingerprint** with the one on the publisher's website: a valid signature only proves which key signed, not whose key it is. |
| Public key missing | Not checked. The key's fingerprint is shown, and a button fetches the key from a keyserver after a confirmation (a ready-to-copy `gpg --recv-keys` command is there too). |
| Key expired | The signature is valid, but the key should no longer be trusted blindly. |
| Key revoked | The signature is valid, but its owner has revoked the key. That can mean it was stolen and the signature forged: shown in red, do not trust the hash file. |
| Invalid signature | The hash file was changed after signing or is not authentic. Do not trust it. |

HashTally reports what `gpg` says. It changes your keyring only when you press "Import key" and confirm. Example for
Ubuntu ISOs: import the keys listed on ubuntu.com once, then open `SHA256SUMS` from the download folder.

## Supported hash files

GNU (`hash  file`, as written by `sha256sum`), BSD (`SHA256 (file) = hash`), SFV (`file crc32`) and files that contain only a
digest (`file.iso.sha256`). Windows paths with backslashes, UTF-8 BOMs and CRLF line endings are handled. File names are kept exactly, including blanks at their ends, backslashes and bytes that are not UTF-8. SFV has no escaping: a name with a line break or with `;` or `#` at the start is refused when creating one. Algorithms:
SHA-256, SHA-512, SHA-1, MD5, CRC32 (plus SHA-224/384 and BLAKE2b from `b2sum` for verifying). Where digests are as long as
SHA-512 or SHA-256 but come from another algorithm, the hash file's name decides: `b2sums.txt` is BLAKE2b, a name with
`sha3` is shown as *Unknown* instead of failing.

A line in none of these formats is listed as *Unknown* instead of being skipped. In a clear-signed file only the signed part
is read, so text added behind the signature is ignored. Anything in front of the signature armor, even a BOM, means the file
is not treated as clear-signed: it is listed as a plain checksum list and gets no verdict (gpg would skip that text and check
a later block).

## Limits

A hash file can be up to 256 MiB, enough for about a million files. Two windows check at the same time; further ones wait for their turn.

Files hands individually selected files to a script in one environment variable, which Linux caps at 128 KiB (about
1,500 files of typical path length). Beyond that the entry silently does not start; select the folder instead, which has no limit.
