# Deploying the InsiEDR agent

Nothing here needs extra servers. Use the package that CI publishes as `unsigned-windows-agent`.
Sign the programs with your own certificate before a wide rollout.

## Install at scale

| Method | Install command | Detection | Uninstall command |
|---|---|---|---|
| Intune (Win32 app) | `install.bat --enrollment-token "TOKEN"` with `site.key` (the base64 AES key) beside it; `--server-url`/`--aes-key "KEY"` override (quotes required: keys end in `=`) | `detect.ps1` | `uninstall.bat --silent` |
| GPO startup script | the same command from a share only administrators can write to | `detect.ps1` | the same |

- Exit code 0 means the service is installed, running and answering. Any other code is a failure.
- Command lines can be logged by other tools. Rotate the enrollment token after a rollout.
- An upgrade keeps the configuration and unsent data.

## Other security products

The agent does not disable, exclude or change Microsoft Defender or any other product, and does not
need an exclusion. It registers its own AMSI provider next to existing ones. Its memory scan and file
hashing read other processes and files, so watch CPU use on PCs that run a second EDR.

## Check after installing

1. `status.bat` shows `health=healthy` and `etw_active=true`.
2. The PC appears online on the server within five minutes.
3. `insiedr-service.log` has no repeating errors.
4. `insiedr-updater.exe --export-diagnostics --out diag.json` writes a report without secrets.

## Staged rollout

| Stage | PCs | Wait | Stop if |
|---|---|---|---|
| Pilot | 5 | 2 to 4 weeks | any crash loop, or a user notices the agent |
| 1 | 25 | 3 days | more than one PC is `degraded` or `error` |
| 2 | 50 | 3 days | CPU above 3 % or memory above 100 MB in normal use |
| 3 | 125 | 1 week | the server falls behind, or events are dropped |
| 4 | 250 | 1 week | as above |
| 5 | 500 | | as above |

- Keep `autonomous_containment_enabled` at `false` until its alerts have been reviewed for weeks. It ends
  processes and cuts PCs off the network.
- `"event_telemetry_enabled": false` in `agent_config.json` sends only the 3-minute summaries, if the
  server cannot keep up.
- Set `INSIEDR_REPLAY_WINDOW_HOURS` on the server to the longest time a PC may be offline. The server
  confirms older events but does not store them.

## Update and roll back

`insiedr-updater.exe --manifest m.json --payload insiedr-service.exe --target "C:\Program Files\InsiEDR\insiedr-service.exe"`
checks the signature, replaces the program, tests it and restores the previous one if the test fails.
`--rollback <target>` restores it by hand. With `ed25519_public_key_hex` configured, only updates signed
with that publisher key are accepted. The agent does not download updates by itself.

## Secrets in the configuration file

Ten minutes after the service starts, it encrypts `aes_key_base64`, `agent_token` and `enrollment_token`
for this PC (values starting with `dpapi:`). To change one, write the plain value or run `install.bat`
with the option; the service encrypts it again.

- Any program on the same PC could decrypt the values, so the folder permissions still matter. Encryption
  protects backups and copied disks.
- Do not clone a PC with the agent configured. The copy may not be able to decrypt the values, and it
  would use the same identity.
- Before going back to an agent older than this feature, stop the service and run
  `insiedr-service.exe --unseal-config`.
- To encrypt at once instead of after ten minutes, run `insiedr-service.exe --seal-config` and restart
  the service.

## Remove a PC

1. Wait until the PC has sent its data (`queue_depth` 0 in the diagnostics report).
2. Run `uninstall.bat --silent`. It also lifts a network isolation and deletes the local data and key.
3. Remove the agent on the server, so its token stops working.
4. If the PC was lost or stolen, replace the AES key. Every agent holds the same key.
