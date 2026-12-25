"""Reads .xlsx sheets as plain rows of text. Macros, links and formulas are never evaluated."""
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import date, datetime
from pathlib import Path

from openpyxl import load_workbook

MAX_UNPACKED = 150 * 1024 * 1024  # a small archive can unpack to something enormous
MAX_ROWS = 1_048_576  # Excel's own limit; also bounds the gaps a crafted row number could open
MAX_COLUMNS = 201


class ExcelError(ValueError):
    pass


def is_excel(path: Path) -> bool:
    """True for a workbook, whatever the file is called. Other archives stay refused."""
    try:
        with zipfile.ZipFile(path) as archive:
            return "xl/workbook.xml" in archive.namelist()
    except (zipfile.BadZipFile, OSError, ValueError):
        return False


def _text(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    if isinstance(value, datetime | date):
        return value.isoformat()
    text = str(value)
    return "" if text.startswith("#") and text in ("#N/A", "#REF!", "#VALUE!", "#NAME?", "#DIV/0!", "#NULL!") else text


@contextmanager
def _workbook(path: Path):
    try:
        with zipfile.ZipFile(path) as archive:
            if sum(i.file_size for i in archive.infolist()) > MAX_UNPACKED:
                raise ExcelError("The workbook is too large once unpacked. Export the sheet as CSV instead.")
        with path.open("rb") as fh:
            book = load_workbook(fh, read_only=True, data_only=True, keep_links=False)
            try:
                yield book
            finally:
                book.close()
    except ExcelError:
        raise
    except Exception as exc:  # the reader raises many different types for damaged files
        raise ExcelError("The Excel workbook is damaged or not supported.") from exc


def rows(path: Path) -> Iterator[tuple[int, list[str]]]:
    """Rows of the first visible sheet that has a table. The first item is its header row.

    Reports often start with a title, so the header is the first row with at least two filled cells.
    """
    with _workbook(path) as book:
        for sheet in book.worksheets:
            if sheet.sheet_state != "visible":
                continue
            width = 0
            for number, cells in enumerate(sheet.iter_rows(max_row=MAX_ROWS, max_col=MAX_COLUMNS, values_only=True), 1):
                values = [_text(c) for c in cells]
                if not width:
                    if sum(bool(v.strip()) for v in values) < 2:
                        continue
                    width = max(i for i, v in enumerate(values, 1) if v.strip())
                    yield number, values[:width]
                elif any(v.strip() for v in values[:width]):
                    yield number, (values + [""] * width)[:width]
            if width:
                return
    raise ExcelError("The workbook has no visible sheet with a header row.")
