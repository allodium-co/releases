# Production release metadata (reserved)

This directory is intentionally empty until the production key ceremony is
complete.

Per ALL-803:

- Production `root` (2-of-3 offline hardware tokens, third key in escrow) and
  `targets` (2-of-3 offline hardware tokens) are initialized during the key
  ceremony before the first customer install.
- Production online `snapshot` and `timestamp` keys will live in a Swedish
  key service, never in GitHub Actions secrets.
- Until the key ceremony completes, U1 verification and integration testing run
  exclusively against [`../staging/`](../staging/).
