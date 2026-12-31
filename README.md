# secret-guard

Block API keys and passwords before they are committed.

## Use

Needs Python 3.8 or newer. No packages to install.

From inside the repo you want to protect:
```
python /path/to/secret_guard.py --install
python /path/to/secret_guard.py .
```
Pattern matching can't catch everything. If a secret was already pushed, revoke it.
