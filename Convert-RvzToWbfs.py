from __future__ import annotations

import hashlib
import ctypes
import os
import queue
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from tkinter import StringVar, Tk, filedialog, messagebox
from tkinter import ttk
import tkinter as tk


APP_DIR = Path(os.path.abspath(__file__)).parent
BIN_DIR = APP_DIR / "bin"
DEFAULT_DOLPHIN_TOOL = BIN_DIR / "DolphinTool.exe"
DEFAULT_WIT = BIN_DIR / "wit.exe"
DEFAULT_OUTPUT_DIR = APP_DIR / "wbfs"
DEFAULT_TEMP_DIR = APP_DIR / ".rvz-to-wbfs-temp"
DEFAULT_WIT_STAGE_DIR = Path(tempfile.gettempdir()) / "WiiRomCon-wit-stage"
WIT_RUNTIME_PREFIXES = ("cyg",)
DISC_ID_PATTERN = re.compile(r"\b[A-Z0-9]{6}\b")
INVALID_PATH_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
WINDOWS_RUNTIME_ERRORS = {
    0xC000007B: "STATUS_INVALID_IMAGE_FORMAT: wrong or incompatible DLL/EXE architecture.",
    0xC0000135: "STATUS_DLL_NOT_FOUND: a required DLL is missing.",
    0xC0000142: "STATUS_DLL_INIT_FAILED: a DLL could not be initialized.",
}


class ConversionCancelled(Exception):
    pass


def is_unc_path(path: Path) -> bool:
    text = str(path)
    return text.startswith("\\\\") or text.startswith("//")


def get_remote_drive_mappings() -> list[tuple[str, str]]:
    if os.name != "nt":
        return []

    mappings: list[tuple[str, str]] = []
    kernel32 = ctypes.windll.kernel32
    mpr = ctypes.windll.mpr

    for code in range(ord("A"), ord("Z") + 1):
        drive = f"{chr(code)}:"
        drive_root = f"{drive}\\"
        if kernel32.GetDriveTypeW(ctypes.c_wchar_p(drive_root)) != 4:
            continue

        size = ctypes.c_ulong(1024)
        buffer = ctypes.create_unicode_buffer(size.value)
        result = mpr.WNetGetConnectionW(
            ctypes.c_wchar_p(drive),
            buffer,
            ctypes.byref(size),
        )
        if result == 0 and buffer.value:
            mappings.append((drive, buffer.value.rstrip("\\/")))

    mappings.sort(key=lambda item: len(item[1]), reverse=True)
    return mappings


def prefer_mapped_drive_path(path: Path) -> Path:
    if os.name != "nt" or not is_unc_path(path):
        return path

    text = str(path).replace("/", "\\")
    lower_text = text.casefold()
    for drive, remote in get_remote_drive_mappings():
        normalized_remote = remote.replace("/", "\\").rstrip("\\")
        lower_remote = normalized_remote.casefold()
        if lower_text == lower_remote:
            return Path(f"{drive}\\")
        if lower_text.startswith(lower_remote + "\\"):
            suffix = text[len(normalized_remote) :].lstrip("\\")
            return Path(f"{drive}\\{suffix}")

    return path


def has_drive_letter(path: Path) -> bool:
    drive = path.drive
    return len(drive) == 2 and drive[1] == ":"


def short_hash(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8")).hexdigest()[:12]


def sanitize_path_component(text: str) -> str:
    sanitized = INVALID_PATH_CHARS.sub("_", text).strip(" .")
    while "  " in sanitized:
        sanitized = sanitized.replace("  ", " ")
    return sanitized or "Unknown"


def find_tool(default_path: Path, names: tuple[str, ...]) -> Path:
    if default_path.is_file():
        return default_path

    for name in names:
        found = shutil.which(name)
        if found:
            return Path(found)

    return default_path


def quote_args(args: list[str]) -> str:
    return subprocess.list2cmdline(args)


def wbfs_family(path: Path) -> list[Path]:
    return sorted(path.parent.glob(f"{path.stem}.wbf*"))


def delete_wbfs_family(path: Path) -> None:
    for candidate in wbfs_family(path):
        if candidate.is_file():
            candidate.unlink(missing_ok=True)


def copy_wbfs_family(source: Path, target: Path, overwrite: bool) -> list[Path]:
    source_files = wbfs_family(source)
    if not source_files:
        raise FileNotFoundError(f"wit.exe did not create a WBFS file: {source}")

    if overwrite:
        delete_wbfs_family(target)

    target.parent.mkdir(parents=True, exist_ok=True)
    copied: list[Path] = []
    for source_file in source_files:
        if source_file == source:
            target_file = target
        else:
            target_file = target.with_suffix(source_file.suffix)

        if target_file.exists() and not overwrite:
            raise FileExistsError(f"Target already exists: {target_file}")

        shutil.copy2(source_file, target_file)
        copied.append(target_file)

    for source_file in source_files:
        source_file.unlink(missing_ok=True)

    return copied


def normalize_windows_exit_code(code: int) -> int:
    return code + (1 << 32) if code < 0 else code


def describe_windows_exit_code(code: int) -> str:
    normalized = normalize_windows_exit_code(code)
    description = WINDOWS_RUNTIME_ERRORS.get(normalized)
    if description:
        return f"{code} / 0x{normalized:08X} ({description})"
    return f"{code} / 0x{normalized:08X}"


def pe_imports(exe_path: Path) -> list[str]:
    data = exe_path.read_bytes()
    if len(data) < 0x40:
        return []

    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe_offset : pe_offset + 4] != b"PE\0\0":
        return []

    _, section_count, _, _, _, optional_header_size, _ = struct.unpack_from(
        "<HHIIIHH", data, pe_offset + 4
    )
    optional_header_offset = pe_offset + 24
    magic = struct.unpack_from("<H", data, optional_header_offset)[0]
    data_directory_offset = optional_header_offset + (112 if magic == 0x20B else 96)
    import_rva, _ = struct.unpack_from("<II", data, data_directory_offset + 8)
    if import_rva == 0:
        return []

    section_offset = optional_header_offset + optional_header_size
    sections: list[tuple[int, int, int]] = []
    for index in range(section_count):
        offset = section_offset + index * 40
        virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from(
            "<IIII", data, offset + 8
        )
        sections.append((virtual_address, max(virtual_size, raw_size), raw_pointer))

    def rva_to_offset(rva: int) -> int | None:
        for virtual_address, size, raw_pointer in sections:
            if virtual_address <= rva < virtual_address + size:
                return raw_pointer + (rva - virtual_address)
        return None

    import_offset = rva_to_offset(import_rva)
    if import_offset is None:
        return []

    imports: list[str] = []
    for index in range(512):
        descriptor_offset = import_offset + index * 20
        if descriptor_offset + 20 > len(data):
            break
        descriptor = struct.unpack_from("<IIIII", data, descriptor_offset)
        if descriptor == (0, 0, 0, 0, 0):
            break
        name_offset = rva_to_offset(descriptor[3])
        if name_offset is None:
            continue
        end = data.index(b"\0", name_offset)
        imports.append(data[name_offset:end].decode("ascii", errors="replace"))
    return imports


def path_contains_file(directory: Path, file_name: str) -> bool:
    try:
        return (directory / file_name).is_file()
    except OSError:
        return False


def dll_available_near_or_in_path(exe_path: Path, dll_name: str) -> bool:
    if path_contains_file(exe_path.parent, dll_name):
        return True

    for entry in os.environ.get("PATH", "").split(os.pathsep):
        if entry and path_contains_file(Path(entry), dll_name):
            return True
    return False


def missing_wit_runtime_dlls(wit_path: Path) -> list[str]:
    if not wit_path.is_file():
        return []

    try:
        imports = pe_imports(wit_path)
    except Exception:
        return []

    runtime_imports = sorted(
        name
        for name in imports
        if name.lower().endswith(".dll")
        and name.lower().startswith(WIT_RUNTIME_PREFIXES)
    )
    return [
        name
        for name in runtime_imports
        if not path_contains_file(wit_path.parent, name)
    ]


def format_missing_wit_runtime_message(wit_path: Path, missing: list[str]) -> str:
    missing_text = "\n".join(f"- {name}" for name in missing)
    return (
        f"wit.exe cannot start because runtime DLLs are missing:\n"
        f"{missing_text}\n\n"
        f"Copy the complete Windows/bin folder from Wiimms ISO Tools to:\n"
        f"{wit_path.parent}\n\n"
        f"wit.exe alone is not enough."
    )


def kill_process_tree(process: subprocess.Popen[str]) -> None:
    if process.poll() is not None:
        return

    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/PID", str(process.pid), "/T", "/F"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    else:
        process.terminate()


class Converter:
    def __init__(self, log_queue: queue.Queue[str], cancel_event: threading.Event) -> None:
        self.log_queue = log_queue
        self.cancel_event = cancel_event
        self.current_process: subprocess.Popen[str] | None = None

    def log(self, message: str = "") -> None:
        self.log_queue.put(message)

    def check_cancelled(self) -> None:
        if self.cancel_event.is_set():
            raise ConversionCancelled()

    def run_process(self, args: list[str], step: str) -> None:
        self.check_cancelled()
        self.log(f"==> {step}")
        self.log(quote_args(args))

        creationflags = 0
        if os.name == "nt":
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)

        process = subprocess.Popen(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=creationflags,
        )
        self.current_process = process

        try:
            assert process.stdout is not None
            for line in process.stdout:
                self.check_cancelled()
                self.log(line.rstrip())

            exit_code = process.wait()
            self.check_cancelled()
            if exit_code != 0:
                raise RuntimeError(
                    f"{step} failed. Exit code: {describe_windows_exit_code(exit_code)}"
                )
        except ConversionCancelled:
            kill_process_tree(process)
            raise
        finally:
            self.current_process = None

    def run_dolphin_rvz_to_iso(self, dolphin_tool: Path, rvz_path: Path, iso_path: Path) -> None:
        self.run_process(
            [
                str(dolphin_tool),
                "convert",
                "-i",
                str(rvz_path),
                "-o",
                str(iso_path),
                "-f",
                "iso",
            ],
            "Step 1/2: RVZ -> ISO",
        )

    def run_wit_iso_to_wbfs(
        self,
        wit: Path,
        iso_path: Path,
        wbfs_path: Path,
        overwrite: bool,
        split_4gb: bool,
    ) -> None:
        if os.name == "nt" and (is_unc_path(iso_path) or is_unc_path(wbfs_path)):
            raise RuntimeError(
                "wit.exe cannot use UNC paths here. "
                "Use a mapped drive letter for temporary ISO and output paths."
            )

        args = [str(wit), "COPY", "--wbfs"]
        if overwrite:
            args.append("--overwrite")
        if split_4gb:
            args.append("--split")
        args.extend([str(iso_path), str(wbfs_path)])
        self.run_process(args, "Step 2/2: ISO -> WBFS")

    def run_wit_verify(self, wit: Path, wbfs_path: Path) -> None:
        if os.name == "nt" and is_unc_path(wbfs_path):
            raise RuntimeError(
                "wit.exe cannot use UNC paths here. "
                "Use a mapped drive letter for the output path."
            )
        self.run_process([str(wit), "VERIFY", str(wbfs_path)], "Verify WBFS")

    def read_disc_id(self, wit: Path, iso_path: Path) -> str:
        self.log("Reading game ID from ISO...")
        try:
            result = subprocess.run(
                [str(wit), "ID6", str(iso_path)],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("Could not read game ID: timeout.") from exc
        except OSError as exc:
            raise RuntimeError(f"Could not read game ID: {exc}") from exc

        output = (result.stdout or "").strip()
        if result.returncode != 0:
            raise RuntimeError(
                "Could not read game ID. "
                f"Exit code: {describe_windows_exit_code(result.returncode)}. Output: {output}"
            )

        match = DISC_ID_PATTERN.search(output.upper())
        if not match:
            raise RuntimeError(f"Could not parse game ID from wit output: {output}")

        disc_id = match.group(0)
        self.log(f"Game ID: {disc_id}")
        return disc_id

    def preflight_tool(self, args: list[str], label: str) -> None:
        self.log(f"Checking {label}...")
        try:
            result = subprocess.run(
                args,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"{label} did not respond within 10 seconds.") from exc
        except OSError as exc:
            raise RuntimeError(f"{label} could not be started: {exc}") from exc

        if result.returncode != 0:
            output = (result.stdout or "").strip()
            details = f" Output: {output}" if output else ""
            raise RuntimeError(
                f"{label} does not start cleanly. Exit code: "
                f"{describe_windows_exit_code(result.returncode)}.{details}"
            )

    def preflight_tools(self, dolphin_tool: Path, wit: Path) -> None:
        missing = missing_wit_runtime_dlls(wit)
        if missing:
            raise RuntimeError(format_missing_wit_runtime_message(wit, missing))

        self.preflight_tool([str(dolphin_tool), "convert", "-h"], "DolphinTool")
        self.preflight_tool([str(wit), "--version"], "wit.exe")

    def collect_rvz_files(self, input_path: Path, recurse: bool) -> tuple[Path, list[Path]]:
        if input_path.is_file():
            if input_path.suffix.lower() != ".rvz":
                raise ValueError(f"Input must be an .rvz file or a folder: {input_path}")
            return input_path.parent, [input_path]

        if not input_path.is_dir():
            raise ValueError(f"Input was not found: {input_path}")

        pattern = "**/*.rvz" if recurse else "*.rvz"
        files = sorted(path for path in input_path.glob(pattern) if path.is_file())
        return input_path, files

    def convert_all(
        self,
        input_path: Path,
        output_dir: Path,
        temp_dir: Path,
        dolphin_tool: Path,
        wit: Path,
        recurse: bool,
        keep_iso: bool,
        overwrite: bool,
        split_4gb: bool,
        verify: bool,
        stop_on_error: bool,
    ) -> int:
        input_path = prefer_mapped_drive_path(input_path)
        output_dir = prefer_mapped_drive_path(output_dir)
        temp_dir = prefer_mapped_drive_path(temp_dir)
        dolphin_tool = prefer_mapped_drive_path(dolphin_tool)
        wit = prefer_mapped_drive_path(wit)
        wit_stage_dir = DEFAULT_WIT_STAGE_DIR

        if not dolphin_tool.is_file():
            raise FileNotFoundError(f"DolphinTool is missing: {dolphin_tool}")
        if not wit.is_file():
            raise FileNotFoundError(f"wit.exe is missing: {wit}")

        if os.name == "nt":
            for label, path in (("Output", output_dir), ("Temp ISO", temp_dir)):
                if is_unc_path(path):
                    raise RuntimeError(
                        f"{label} is a UNC path: {path}\n"
                        "wit.exe cannot create WBFS files there. "
                        "Select the same folder through a drive letter, for example Z:\\..."
                    )

        self.preflight_tools(dolphin_tool, wit)

        source_root, rvz_files = self.collect_rvz_files(input_path, recurse)
        if not rvz_files:
            self.log(f"No .rvz files found: {input_path}")
            return 0

        output_dir.mkdir(parents=True, exist_ok=True)
        temp_dir.mkdir(parents=True, exist_ok=True)
        wit_stage_dir.mkdir(parents=True, exist_ok=True)

        self.log(f"DolphinTool: {dolphin_tool}")
        self.log(f"wit.exe:     {wit}")
        self.log(f"Input:       {input_path}")
        self.log(f"Output:      {output_dir}")
        self.log(f"WBFS Stage:  {wit_stage_dir}")
        self.log(f"Files:       {len(rvz_files)}")
        self.log()

        converted = 0
        skipped = 0
        failed = 0

        for index, rvz_path in enumerate(rvz_files, start=1):
            self.check_cancelled()
            self.log(f"[{index}/{len(rvz_files)}] Processing: {rvz_path}")

            relative_dir = Path()
            if input_path.is_dir():
                relative_dir = rvz_path.parent.relative_to(source_root)

            output_group_dir = output_dir / relative_dir
            iso_root = output_group_dir / "iso" if keep_iso else temp_dir
            item_hash = short_hash(str(rvz_path.absolute()))
            iso_path = iso_root / f"{rvz_path.stem}.{item_hash}.iso"
            staged_wbfs_path = wit_stage_dir / f"{item_hash}.wbfs"

            try:
                output_group_dir.mkdir(parents=True, exist_ok=True)
                iso_root.mkdir(parents=True, exist_ok=True)

                if overwrite and iso_path.exists():
                    iso_path.unlink()

                delete_wbfs_family(staged_wbfs_path)

                if iso_path.exists() and iso_path.stat().st_size > 0:
                    self.log(f"ISO already exists, reusing it: {iso_path}")
                else:
                    if iso_path.exists():
                        iso_path.unlink()
                    self.run_dolphin_rvz_to_iso(dolphin_tool, rvz_path, iso_path)

                disc_id = self.read_disc_id(wit, iso_path)
                folder_name = f"{sanitize_path_component(rvz_path.stem)} [{disc_id}]"
                game_dir = output_group_dir / folder_name
                wbfs_path = game_dir / f"{disc_id}.wbfs"

                if wbfs_family(wbfs_path) and not overwrite:
                    skipped += 1
                    self.log(f"Skipped, target already exists: {wbfs_path}")
                    self.log()
                    continue

                game_dir.mkdir(parents=True, exist_ok=True)
                if overwrite:
                    delete_wbfs_family(wbfs_path)

                self.run_wit_iso_to_wbfs(wit, iso_path, staged_wbfs_path, True, split_4gb)
                copied_files = copy_wbfs_family(staged_wbfs_path, wbfs_path, overwrite)
                for copied_file in copied_files:
                    self.log(f"Copied to output: {copied_file}")

                if verify:
                    self.run_wit_verify(wit, wbfs_path)

                converted += 1
                self.log(f"Done: {wbfs_path}")
            except ConversionCancelled:
                raise
            except Exception as exc:
                failed += 1
                self.log(f"Error: {exc}")
                if stop_on_error:
                    break
            finally:
                try:
                    delete_wbfs_family(staged_wbfs_path)
                except OSError as exc:
                    self.log(f"Could not delete WBFS staging file: {exc}")
                if not keep_iso and iso_path.exists():
                    try:
                        iso_path.unlink()
                    except OSError as exc:
                        self.log(f"Could not delete temporary ISO: {exc}")

            self.log()

        self.log("Summary:")
        self.log(f"  Converted: {converted}")
        self.log(f"  Skipped:   {skipped}")
        self.log(f"  Failed:    {failed}")
        return 1 if failed else 0


class App(Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("RVZ to WBFS Converter")
        self.geometry("940x620")
        self.minsize(820, 560)

        self.log_queue: queue.Queue[str] = queue.Queue()
        self.cancel_event = threading.Event()
        self.worker: threading.Thread | None = None
        self.converter: Converter | None = None

        self.input_var = StringVar(value=str(APP_DIR))
        self.output_var = StringVar(value=str(DEFAULT_OUTPUT_DIR))
        self.temp_path = DEFAULT_TEMP_DIR
        self.dolphin_tool = find_tool(DEFAULT_DOLPHIN_TOOL, ("DolphinTool.exe", "dolphin-tool.exe"))
        self.wit_tool = find_tool(DEFAULT_WIT, ("wit.exe",))

        self.create_widgets()
        self.poll_log_queue()
        self.log("Ready. Select input and output, then start the conversion.")
        self.log(f"DolphinTool: {self.dolphin_tool}")
        self.log(f"wit.exe:     {self.wit_tool}")

    def create_widgets(self) -> None:
        self.columnconfigure(0, weight=1)
        self.rowconfigure(3, weight=1)

        title = ttk.Label(self, text="RVZ to WBFS Converter", font=("Segoe UI", 16, "bold"))
        title.grid(row=0, column=0, sticky="ew", padx=14, pady=(14, 8))

        paths = ttk.Frame(self)
        paths.grid(row=1, column=0, sticky="ew", padx=14)
        paths.columnconfigure(1, weight=1)

        self.add_path_row(paths, 0, "Input", self.input_var, self.browse_input)
        self.add_path_row(paths, 1, "Output", self.output_var, self.browse_output)

        actions = ttk.Frame(self)
        actions.grid(row=2, column=0, sticky="ew", padx=14, pady=10)
        actions.columnconfigure(0, weight=1)
        ttk.Button(actions, text="Open Output Folder", command=self.open_output).grid(
            row=0, column=1, sticky="e"
        )

        log_frame = ttk.Frame(self)
        log_frame.grid(row=3, column=0, sticky="nsew", padx=14, pady=(0, 10))
        log_frame.columnconfigure(0, weight=1)
        log_frame.rowconfigure(0, weight=1)

        self.log_text = tk.Text(log_frame, wrap="none", font=("Consolas", 9), height=20)
        self.log_text.grid(row=0, column=0, sticky="nsew")
        yscroll = ttk.Scrollbar(log_frame, orient="vertical", command=self.log_text.yview)
        xscroll = ttk.Scrollbar(log_frame, orient="horizontal", command=self.log_text.xview)
        yscroll.grid(row=0, column=1, sticky="ns")
        xscroll.grid(row=1, column=0, sticky="ew")
        self.log_text.configure(yscrollcommand=yscroll.set, xscrollcommand=xscroll.set)

        bottom = ttk.Frame(self)
        bottom.grid(row=4, column=0, sticky="ew", padx=14, pady=(0, 14))
        bottom.columnconfigure(0, weight=1)

        self.status_var = StringVar(value="Ready")
        ttk.Label(bottom, textvariable=self.status_var).grid(row=0, column=0, sticky="w")
        self.progress = ttk.Progressbar(bottom, mode="indeterminate")
        self.progress.grid(row=1, column=0, sticky="ew", pady=(4, 0))

        self.start_button = ttk.Button(bottom, text="Start", command=self.start_conversion)
        self.start_button.grid(row=0, column=1, rowspan=2, padx=(12, 8), ipadx=36, ipady=8)
        self.stop_button = ttk.Button(bottom, text="Stop", command=self.stop_conversion, state="disabled")
        self.stop_button.grid(row=0, column=2, rowspan=2, padx=(0, 8), ipadx=22, ipady=8)
        ttk.Button(bottom, text="Close", command=self.on_close).grid(
            row=0, column=3, rowspan=2, ipadx=20, ipady=8
        )

        self.protocol("WM_DELETE_WINDOW", self.on_close)

    def add_path_row(
        self,
        parent: ttk.Frame,
        row: int,
        label: str,
        variable: StringVar,
        command,
    ) -> None:
        ttk.Label(parent, text=label, width=13).grid(row=row, column=0, sticky="w", pady=3)
        ttk.Entry(parent, textvariable=variable).grid(row=row, column=1, sticky="ew", padx=8, pady=3)
        ttk.Button(parent, text="Browse", command=command).grid(row=row, column=2, sticky="ew", pady=3)

    def log(self, message: str = "") -> None:
        self.log_queue.put(message)

    def append_log(self, message: str) -> None:
        self.log_text.insert("end", message + "\n")
        self.log_text.see("end")

    def poll_log_queue(self) -> None:
        while True:
            try:
                message = self.log_queue.get_nowait()
            except queue.Empty:
                break
            self.append_log(message)
        self.after(100, self.poll_log_queue)

    def browse_input(self) -> None:
        file_path = filedialog.askopenfilename(
            title="Select RVZ file",
            filetypes=[("RVZ files", "*.rvz"), ("All files", "*.*")],
            initialdir=self.input_var.get() if Path(self.input_var.get()).is_dir() else str(APP_DIR),
        )
        if file_path:
            self.input_var.set(file_path)
            return

        folder = filedialog.askdirectory(title="Select folder with RVZ files", initialdir=str(APP_DIR))
        if folder:
            self.input_var.set(folder)

    def browse_output(self) -> None:
        folder = filedialog.askdirectory(title="Select output folder", initialdir=self.output_var.get())
        if folder:
            self.output_var.set(folder)

    def open_output(self) -> None:
        output = Path(self.output_var.get())
        output.mkdir(parents=True, exist_ok=True)
        os.startfile(output) if os.name == "nt" else subprocess.Popen(["xdg-open", str(output)])

    def set_running(self, running: bool) -> None:
        self.start_button.configure(state="disabled" if running else "normal")
        self.stop_button.configure(state="normal" if running else "disabled")
        self.status_var.set("Running" if running else "Ready")
        if running:
            self.progress.start(12)
        else:
            self.progress.stop()

    def validate_inputs(self) -> bool:
        input_path = Path(self.input_var.get())
        dolphin_tool = self.dolphin_tool
        wit = self.wit_tool

        if not input_path.exists():
            messagebox.showwarning("Input missing", "Select an .rvz file or a folder.")
            return False
        if not dolphin_tool.is_file():
            messagebox.showwarning("Tool missing", f"DolphinTool is missing:\n{dolphin_tool}")
            return False
        if not wit.is_file():
            messagebox.showwarning("Tool missing", f"wit.exe is missing:\n{wit}")
            return False
        missing = missing_wit_runtime_dlls(wit)
        if missing:
            messagebox.showwarning(
                "wit.exe runtime missing",
                format_missing_wit_runtime_message(wit, missing),
            )
            return False
        return True

    def start_conversion(self) -> None:
        if self.worker and self.worker.is_alive():
            return
        if not self.validate_inputs():
            return

        self.log_text.delete("1.0", "end")
        self.cancel_event.clear()
        self.converter = Converter(self.log_queue, self.cancel_event)
        self.set_running(True)

        def worker_main() -> None:
            exit_code = 1
            try:
                assert self.converter is not None
                exit_code = self.converter.convert_all(
                    input_path=Path(self.input_var.get()),
                    output_dir=Path(self.output_var.get()),
                    temp_dir=self.temp_path,
                    dolphin_tool=self.dolphin_tool,
                    wit=self.wit_tool,
                    recurse=True,
                    keep_iso=False,
                    overwrite=False,
                    split_4gb=False,
                    verify=False,
                    stop_on_error=False,
                )
            except ConversionCancelled:
                self.log("Conversion was cancelled.")
                exit_code = 1
            except Exception as exc:
                self.log(f"Error: {exc}")
                exit_code = 1
            finally:
                self.log(f"Finished. Exit code: {exit_code}")
                self.after(0, lambda: self.set_running(False))

        self.worker = threading.Thread(target=worker_main, daemon=True)
        self.worker.start()

    def stop_conversion(self) -> None:
        self.cancel_event.set()
        if self.converter and self.converter.current_process:
            kill_process_tree(self.converter.current_process)
        self.log("Stop requested.")

    def on_close(self) -> None:
        if self.worker and self.worker.is_alive():
            if not messagebox.askyesno("Close", "A conversion is still running. Close anyway?"):
                return
            self.stop_conversion()
        self.destroy()


def main() -> int:
    app = App()
    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
