# inbox/

Put **encrypted sample archives** here (`.zip`, password usually `infected`),
exactly as downloaded from MalwareBazaar or similar. Never put unpacked
executables in this folder.

The folder is mounted read-only into the container at `/data/inbox`:

```bash
docker compose exec app python main.py analyze /data/inbox/<file>.zip --report pdf
```

Or upload the zip on the dashboard - the password field appears automatically.

Contents of this folder are ignored by git.
