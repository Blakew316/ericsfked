# Private workspace

A passcode-locked, single-page dashboard served from `index.html`.

Everything private in this repository is encrypted (AES-256-GCM, keys derived from the passcode with PBKDF2-SHA256 and HKDF). Without the passcode the files are unreadable.

| Path | What it is |
| --- | --- |
| `index.html` | The unlock screen and the encrypted page |
| `source.enc` | The encrypted sources of the page |
| `vault/` | Encrypted documents, one file each, fetched and decrypted when opened |
| `lib/` | Two open-source PDF libraries, unmodified (licences in `lib/README.txt`) |
| `sw.js`, `manifest.webmanifest`, `icons/` | Installable-app files with no private content |

## Editing

```bash
pip install cryptography pillow   # plus poppler (pdftoppm) when a PDF is added
```

```bash
python3 build.py unpack   # source.enc -> src/, vault/ -> casefiles/
```

```bash
python3 build.py build    # src/ -> index.html and source.enc, casefiles/ -> vault/
```

Both commands ask for the passcode, or read it from `CASE_PASSCODE`. `src/` and `casefiles/` are git-ignored: never commit them.

## Read-only passcode

Set `CASE_COUNSEL_PASSCODE` for one build to issue a second passcode that opens everything and can change nothing. Later builds keep it without the variable; `CASE_COUNSEL_PASSCODE=off` removes it.

The read-only passcode unlocks the keys that read, never the main key, and the sync server refuses writes made with its token. Removing it does not recall a copy that is already open: to cut someone off for good, change the main passcode.
