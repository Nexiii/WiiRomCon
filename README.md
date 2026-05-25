# WiiRomCon

WiiRomCon is a small Windows GUI for converting legally owned Wii disc dumps
from Dolphin's `.rvz` format to USB-loader-ready `.wbfs` files.

The conversion pipeline is intentionally simple:

```text
RVZ -> ISO -> WBFS
```

The final output is written in the common USB Loader folder layout:

```text
wbfs\Game Title [GAMEID]\GAMEID.wbfs
```

Example:

```text
wbfs\New Super Mario Bros. Wii (Europe) (Rev 2) [SMNP01]\SMNP01.wbfs
```

## Features

- Simple Windows GUI
- Only two visible choices: input and output
- Accepts a single `.rvz` file or a folder of `.rvz` files
- Recursively scans input folders
- Converts `.rvz` to `.iso` first, then `.iso` to `.wbfs`
- Reads the Wii game ID from the generated ISO
- Creates USB-loader-friendly folders automatically
- Uses a local staging folder for WBFS output to avoid network-drive issues
- Logs all conversion steps in the GUI

## Portable Release

WiiRomCon is intended to be released as a portable ZIP package.

Download, extract, and run:

```text
Launch-RvzToWbfs-Python.cmd
```

The release package includes the required converter tools in the `bin` folder,
so users do not have to install or search for them separately.

Do not delete or move the `bin` folder.

## Requirements

- Windows
- Python 3.10 or newer

Bundled in the release package:

```text
bin\DolphinTool.exe
bin\wit.exe
bin\cygcrypto-1.1.dll
bin\cygncursesw-10.dll
bin\cygwin1.dll
bin\cygz.dll
```

These bundled binaries come from Dolphin Emulator and Wiimms ISO Tools. Their
licenses and ownership remain with their respective projects.

## Download

Download the latest release ZIP from the GitHub Releases page, then extract it
to any writable folder. Everything needed by the converter is already included
in the extracted folder.

Do not run the tool from inside the ZIP file.

## Usage

Start the GUI by double-clicking:

```text
Launch-RvzToWbfs-Python.cmd
```

Or run it from a terminal:

```powershell
python -B .\Convert-RvzToWbfs.py
```

In the GUI:

1. Select `Input`.
   This can be one `.rvz` file or a folder containing `.rvz` files.
2. Select `Output`.
   This is where the final `wbfs\Game Title [GAMEID]\GAMEID.wbfs` library will be created.
3. Click `Start`.

## How It Works

For each RVZ file, WiiRomCon:

1. Converts the RVZ file to a temporary ISO with `DolphinTool.exe`.
2. Reads the game ID from the ISO with `wit.exe ID6`.
3. Converts the ISO to WBFS with `wit.exe COPY --wbfs`.
4. Writes WBFS output to a local staging folder first.
5. Copies the finished WBFS into the selected output folder.
6. Deletes temporary ISO and staging files.

Temporary folders:

```text
.rvz-to-wbfs-temp
%TEMP%\WiiRomCon-wit-stage
```

## Project Layout

```text
WiiRomCon\
  Convert-RvzToWbfs.py
  Launch-RvzToWbfs-Python.cmd
  README.md
  bin\
    DolphinTool.exe
    wit.exe
    cyg*.dll
```

Generated folders such as `wbfs\`, `.rvz-to-wbfs-temp\`, and Python
`__pycache__\` should not be committed.

## Troubleshooting

### `wit.exe runtime missing`

The `bin` folder is incomplete or has been modified. Re-extract the release ZIP
and keep all files in `bin`.

### `STATUS_DLL_NOT_FOUND` or `STATUS_INVALID_IMAGE_FORMAT`

The `bin` folder is incomplete, mismatched, or has been modified. Re-extract
the release ZIP.

### Network drive or NAS output fails

WiiRomCon already stages WBFS files locally before copying them to the output
folder. If copying still fails, check write permissions on the selected output
folder.

### Output already exists

Existing WBFS files are skipped. Delete the existing target folder/file if you
want to rebuild that game.

## Legal Notice

This tool is intended only for converting disc dumps you legally own. It does
not download, include, bypass, or distribute Wii games. Do not use this project
to share copyrighted game files.

## Credits

WiiRomCon is a GUI wrapper around:

- Dolphin Emulator's `DolphinTool.exe`
- Wiimms ISO Tools `wit.exe`

All trademarks and third-party tools belong to their respective owners.
