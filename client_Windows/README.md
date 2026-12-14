# Windows Client

Install dependencies with `py -m pip install -r requirements.txt`. Run from an elevated PowerShell prompt for the broadest listener/process and certificate-store visibility:

```powershell
py .\windows_client.py --timeout 3
```

Additional filesystem roots can be supplied repeatedly with `--path C:\custom\certs`. These are additive to the built-in Windows roots. Output is written beside the script (or beside the executable when frozen), then copied into `transfer-HOSTNAME/{observations,discoveries}/`.

Build the standalone executable on Windows by running `build_windows.bat`. PyInstaller builds for the operating system on which it runs; use Windows for a Windows `.exe`.
