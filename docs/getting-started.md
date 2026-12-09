# First steps

## Download

1. Open the [latest release](https://github.com/Dantdmnl/Network_Configuration_Script/releases/latest).
2. Download `Network_Configuration.ps1` and save it in a folder you keep, such as `Documents\Scripts`.

Windows may mark the downloaded file as coming from the internet. If PowerShell refuses to run it,
allow local scripts once for your account:

```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

## Run

1. Right-click `Network_Configuration.ps1` and choose **Run with PowerShell**.
2. Allow the administrator prompt. Changing network settings needs administrator rights; the
   script asks for them itself.
3. Choose how to continue:

    | Choice | What happens |
    | --- | --- |
    | 1 | Open the window this time |
    | 2 | Open the console menu this time |
    | 3 | Always open the window |
    | 4 | Always open the console menu |

4. The first time, the script asks whether to keep a log. Logging is optional; the script works
   the same without it. See [Privacy and data](privacy.md).

## Make a change

In the window:

1. Select the adapter in the list on the left.
2. Choose **Configure IP**.
3. Choose **Get settings automatically (DHCP)**, or **Use these settings** and fill in the address,
   subnet mask or prefix, gateway and DNS servers.
4. Choose **Apply**. The Activity pane shows the result; the details on the right show the new
   settings.

In the console menu, press `6` to choose the adapter, then `1` for a static address or `2` for
DHCP. More in [IP settings and DHCP](ip-settings.md).

**Remote sessions:** changing the address of the adapter you are connected through ends a Remote
Desktop or SSH session. Make such changes from the console of the machine or virtual machine.

## Start in one mode

From a shortcut or another script, skip the question:

```powershell
.\Network_Configuration.ps1 -StartupMode GUI   # the window
.\Network_Configuration.ps1 -StartupMode CLI   # the console menu
```

To change a remembered choice, open **Preferences** in the window (`Ctrl+,`).
