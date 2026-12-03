# Private workspace

A passcode-locked, single-page dashboard served from `index.html`.

Everything in this repository is encrypted (AES-256-GCM, key derived with PBKDF2-SHA256). Without the passcode the files are unreadable.

## Editing

```bash
pip install cryptography pillow   # plus poppler (pdftoppm) when a PDF is added
python3 build.py unpack   # restores src/ and assets/ from source.enc
python3 build.py build    # re-encrypts into index.html and source.enc
```

Both commands ask for the passcode (or read `CASE_PASSCODE`). `src/` and `assets/` are git-ignored: never commit them.
