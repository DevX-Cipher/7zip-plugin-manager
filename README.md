# 7-Zip Plugin Manager

A small Windows app to install, update and remove extra [7-Zip](https://www.7-zip.org/) format plugins. Written in pure C and Win32.

## Features

- One-click **Install**, **Update**, **Remove** and **Update all**
- Sits in the tray, checks daily and tells you about updates and new plugins
- Verifies each download's SHA-256 before installing it
- Follows the Windows light or dark theme

## Using it

1. Install [7-Zip](https://www.7-zip.org/download.html).
2. Run the plugin manager and accept the admin prompt.
3. Click **Install** next to the plugins you want, then restart 7-Zip.

Close 7-Zip before updating or removing a plugin. Closing the manager's window keeps it in the tray; right-click the tray icon and choose **Exit** to quit.

## Plugins and source code

Plugins are downloaded from the [latest release](https://github.com/DevX-Cipher/7zip-plugin/releases/latest) of [DevX-Cipher/7zip-plugin](https://github.com/DevX-Cipher/7zip-plugin).

| Plugin | What it does | Source |
|---|---|---|
| ClickTeamHandlerX64 | Open ClickTeam installers | [View source](https://github.com/DevX-Cipher/7zip-plugin/tree/main/ClickTeam/src) |
| Exfat | Open exFAT disk images | [View source](https://github.com/DevX-Cipher/7zip-plugin/tree/main/Exfat/src) |
| InnoSetupX64 | Open Inno Setup installers | [View source](https://github.com/DevX-Cipher/7zip-plugin/tree/main/InnoSetup/src) |
| InstallShield | Open InstallShield packages | [View source](https://github.com/DevX-Cipher/7zip-plugin/tree/main/InstallShield/src) |
| PSX | Open PlayStation files | [View source](https://github.com/DevX-Cipher/7zip-plugin/tree/main/PSX/src) |
| PyInstaller | Open, edit and build Python executables | [View source](https://github.com/DevX-Cipher/7zip-plugin/tree/main/PyInstaller/src) |
| RPAHandler | Open Ren'Py RPA archives | [View source](https://github.com/DevX-Cipher/7zip-plugin/tree/main/RPAHandler/src) |
| UPXX64 | Open UPX-packed executables | [View source](https://github.com/DevX-Cipher/7zip-plugin/tree/main/UPXHandler/src) |
| Switch | Open switch files xci nro nca nsp | [View source](https://github.com/DevX-Cipher/7zip-plugin/tree/main/Switch/src) |
