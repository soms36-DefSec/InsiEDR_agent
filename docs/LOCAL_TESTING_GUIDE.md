# InsiEDR Agent — Simple Local Testing Guide (For Testing Team)

This guide explains how to run the InsiEDR agent on your own test computer (**isolated environment**), collect logs locally without sending them to the live server, and review the results after running a test attack.

> **Important:** Always run attack tests only inside an isolated lab computer or virtual machine (VM) that is not connected to the company network.

---

## Step 1: Switch the Agent to Local Mode (Do This First)

Before starting the agent, point it to your local computer instead of the remote server.

1. Open the folder:
   `deploy\InsiEDR-Package\`
2. Right-click `agent_config.json` and open it with **Notepad**.
3. Find the line that starts with `"server_url"`:
   ```json
   "server_url": "http://172.16.22.198:80",
   ```
4. Change the address to your local computer:
   ```json
   "server_url": "http://127.0.0.1:8000",
   ```
   *(If you already have a local test server running on a different port, use that port number instead.)*
5. Save the file (`Ctrl + S`) and close Notepad.

*(No enrollment token is needed. The agent uses only the encryption key in `site.key`.)*

---

## Step 2: Check That Your Test Folder Is Ready

Make sure these files are together inside `deploy\InsiEDR-Package\`:
- `install.bat`
- `start.bat`
- `status.bat`
- `stop.bat`
- `uninstall.bat`
- `insiedr-service.exe`
- `insiedr-broker.exe`
- `insiedr-updater.exe`
- `agent_config.json` (the file you just updated in Step 1)
- `site.key`

Create a simple folder on your computer where you will save your test logs, for example:
`C:\InsiEDR_Test_Logs\`

---

## Step 3: Install and Start the Agent

1. Press the **Windows key**, type **cmd**.
2. Right-click **Command Prompt** and choose **Run as administrator**.
3. Go to the package folder by typing:
   ```cmd
   cd /d D:\Projects\AISH\InsiEDR-agent\deploy\InsiEDR-Package
   ```
   *(Change the drive/folder path if you copied the package somewhere else.)*
4. Run the installer:
   ```cmd
   install.bat
   ```
5. Wait until it finishes and says the agent is installed and running.
6. Check that it is healthy by running:
   ```cmd
   status.bat
   ```

---

## Step 4: Run Your Attack Test

1. Note the **current time** (for example: `2:15 PM`).
2. Perform your planned attack or test activity inside the isolated test machine.
3. Wait **2 to 3 minutes** after the test finishes so the agent has time to capture and save all events.

---

## Step 5: Collect and Save the Logs to Your Local Directory

While the agent runs locally, all captured events are stored safely on the computer in:
`C:\ProgramData\InsiEDR\`

To copy the logs to your test log folder (`C:\InsiEDR_Test_Logs\`):

1. Stop the agent first so the files are safe to copy:
   ```cmd
   stop.bat
   ```
2. Copy the log database files to your local folder:
   ```cmd
   copy /Y C:\ProgramData\InsiEDR\spool.db* C:\InsiEDR_Test_Logs\
   ```
3. You can also copy the current configuration file for reference:
   ```cmd
   copy /Y C:\ProgramData\InsiEDR\agent_config.json C:\InsiEDR_Test_Logs\
   ```
4. Rename or zip `C:\InsiEDR_Test_Logs\` with the test name and date (for example: `Test01_2026-12-19.zip`) and share it with the development team.

### Optional: Export Logs to Readable CSV Files (With Baseline)
If you want to open the logs in **Excel** or share them as **CSV** files:
1. Run your normal **`S00` baseline** test first and save it to `C:\InsiEDR_Test_Logs\S00_baseline\`.
2. Run your attack test (for example `S02`) and save it to `C:\InsiEDR_Test_Logs\S02_run01\`.
3. Convert each `spool.db` into CSV files using Python (no extra install needed):
   ```cmd
   python -c "import sqlite3, csv, os; db=sqlite3.connect(r'C:\InsiEDR_Test_Logs\S02_run01\spool.db'); [csv.writer(open(rf'C:\InsiEDR_Test_Logs\S02_run01\{t}.csv','w',newline='',encoding='utf-8')).writerows([[c[0] for c in db.execute(f'SELECT * FROM {t}').description]] + db.execute(f'SELECT * FROM {t}').fetchall()) for (t,) in db.execute(\"SELECT name FROM sqlite_master WHERE type='table'\").fetchall()]"
   ```
   *(Replace `S02_run01` with `S00_baseline` to export your baseline CSVs the same way.)*
4. Keep the **baseline CSV** (`S00_baseline\`) next to each **attack CSV** (`S02_run01\`) so the team can easily compare normal activity vs. attack activity.

---

## Step 6: Clean Up After Testing

- To run another test cleanly:
  1. Keep the agent stopped (`stop.bat`).
  2. Delete the old `spool.db*` files inside `C:\ProgramData\InsiEDR\`.
  3. Run `start.bat` to start collecting fresh logs.
- To completely remove the agent from the test computer:
  ```cmd
  uninstall.bat
  ```

---

## Quick Command Summary

| Action | Command (in Administrator Command Prompt) |
| :--- | :--- |
| Install & start agent | `install.bat` |
| Check if agent is working | `status.bat` |
| Stop agent | `stop.bat` |
| Start agent again | `start.bat` |
| Copy logs to local folder | `copy /Y C:\ProgramData\InsiEDR\spool.db* C:\InsiEDR_Test_Logs\` |
| Remove agent | `uninstall.bat` |
