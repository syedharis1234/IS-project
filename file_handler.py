"""File handling utilities for reading .txt files and saving scan reports."""

import os


MAX_FILE_SIZE_BYTES = 5 * 1024 * 1024  # 5 MB safety limit for GUI responsiveness


def read_text_file(file_path: str) -> str:
    """Validate and read a .txt file, returning its contents as a string."""
    if not file_path:
        raise ValueError("No file path provided.")

    if not os.path.exists(file_path):
        raise FileNotFoundError(f"File not found: {file_path}")

    if not os.path.isfile(file_path):
        raise ValueError(f"Path is not a file: {file_path}")

    _, ext = os.path.splitext(file_path)
    if ext.lower() != ".txt":
        raise ValueError("Only .txt files are supported.")

    size = os.path.getsize(file_path)
    if size > MAX_FILE_SIZE_BYTES:
        raise ValueError(
            f"File is too large ({size / (1024 * 1024):.1f} MB). Maximum supported size is 5 MB."
        )

    for encoding in ("utf-8", "utf-8-sig", "cp1252", "latin-1"):
        try:
            with open(file_path, "r", encoding=encoding) as f:
                return f.read()
        except UnicodeDecodeError:
            continue

    raise ValueError("Unable to decode file as text.")


def save_report_file(file_path: str, report_content: str) -> str:
    """Save a generated report string to a .txt file and return the path."""
    if not file_path:
        raise ValueError("No destination path provided.")

    parent_dir = os.path.dirname(os.path.abspath(file_path))
    if parent_dir and not os.path.exists(parent_dir):
        os.makedirs(parent_dir, exist_ok=True)

    with open(file_path, "w", encoding="utf-8") as f:
        f.write(report_content)

    return file_path
