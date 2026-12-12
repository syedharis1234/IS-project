# Data Privacy Guardian – Sensitive Information Leak Detector

A Python + Tkinter desktop application that scans text and `.txt` files for sensitive information (email addresses, phone numbers, and possible passwords), highlights detected entries, displays security warnings, and generates an exportable privacy report with actionable security suggestions.

## Project Structure

- `main.py` — Application entry point.
- `gui.py` — Tkinter graphical user interface with color-coded text highlighting, warning banners, summary metrics, and report viewer.
- `detector.py` — Regular-expression-based sensitive data detection (`Email Address`, `Phone Number`, `Possible Password`) with false-positive filtering.
- `file_handler.py` — Safe `.txt` file validation, reading, and report export utilities using `os`.
- `report_generator.py` — Scan report formatting, value masking, and security recommendations.
- `samples/` — Sample `.txt` files (`sample_leak.txt`, `sample_clean.txt`) for testing and demonstration.
- `tests/` — Unit tests (`test_detector.py`).

## How to Run

1. Ensure Python 3.10+ (with Tkinter) is installed.
2. Run the application:
   ```powershell
   python main.py
   ```
3. Paste text directly or click **Open .txt File** (try `samples/sample_leak.txt`), then click **Scan Text**.
4. Click **Export Report** to save the findings as a `.txt` report.

## How to Run Tests

```powershell
python -m unittest discover -s tests -v
```
