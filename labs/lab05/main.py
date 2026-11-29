from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from labs.lab05.analysis import (
    VARIANT_CONFIG,
    AnalysisCalculationError,
    analyze_records,
)
from labs.lab05.parsing import HtmlStructureError, parse_page
from shared.student import VARIANT_NUMBER

INPUT_FILES = ("page_1.html", "page_2.html")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Парсинг HTML-сторінок та формування аналітичного звіту (Лабораторна робота №5)."
    )
    parser.add_argument(
        "--input-dir",
        type=Path,
        required=True,
        help="Шлях до каталогу з файлами page_1.html та page_2.html.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        required=True,
        help="Шлях до нового або порожнього каталогу для збереження результатів.",
    )
    return parser.parse_args(argv)


def _read_html_file(file_path: Path) -> str:
    if not file_path.is_file():
        msg = f"Відсутній обов'язковий вхідний файл: '{file_path}'."
        raise FileNotFoundError(msg)
    try:
        return file_path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        msg = f"Помилка декодування UTF-8 у файлі '{file_path}': {exc}."
        raise ValueError(msg) from exc


def _prepare_output_dir(output_dir: Path) -> None:
    if output_dir.exists():
        if not output_dir.is_dir():
            msg = f"Цільовий шлях '{output_dir}' існує, але не є каталогом."
            raise FileExistsError(msg)
        if any(output_dir.iterdir()):
            msg = (
                f"Цільовий каталог '{output_dir}' непорожній. "
                "Запуск зупинено для захисту попередніх результатів."
            )
            raise FileExistsError(msg)
    else:
        output_dir.mkdir(parents=True, exist_ok=True)


def run_pipeline(input_dir: Path, output_dir: Path) -> None:
    expected_variant = VARIANT_CONFIG["variant"]
    if VARIANT_NUMBER != expected_variant:
        msg = (
            f"Невідповідність варіанта у shared/student.py: "
            f"очікувався {expected_variant}, отримано {VARIANT_NUMBER}."
        )
        raise ValueError(msg)

    if not input_dir.is_dir():
        msg = f"Каталог вхідних даних не знайдено: '{input_dir}'."
        raise FileNotFoundError(msg)

    all_records = []
    for filename in INPUT_FILES:
        file_path = input_dir / filename
        html_content = _read_html_file(file_path)
        page_records = parse_page(html_content, source_file=filename)
        all_records.extend(page_records)

    clean_df, rejected_df, group_summary_df, summary_report = analyze_records(
        records=all_records,
        variant=expected_variant,
        threshold=VARIANT_CONFIG["threshold"],
    )

    _prepare_output_dir(output_dir)

    try:
        clean_df.to_csv(output_dir / "clean.csv", index=False, encoding="utf-8")
        rejected_df.to_csv(output_dir / "rejected.csv", index=False, encoding="utf-8")
        group_summary_df.to_csv(
            output_dir / "group_summary.csv", index=False, encoding="utf-8"
        )
        summary_json_text = json.dumps(
            summary_report, ensure_ascii=False, indent=2, allow_nan=False
        )
        (output_dir / "summary.json").write_text(
            f"{summary_json_text}\n", encoding="utf-8"
        )
    except OSError as exc:
        msg = (
            f"Помилка запису вихідних файлів у '{output_dir}' "
            f"(результат може бути неповним): {exc}."
        )
        raise OSError(msg) from exc


def main(argv: list[str] | None = None) -> int:
    try:
        args = parse_args(argv)
        run_pipeline(input_dir=args.input_dir, output_dir=args.output_dir)
    except (
        FileNotFoundError,
        FileExistsError,
        HtmlStructureError,
        AnalysisCalculationError,
        ValueError,
        OSError,
    ) as exc:
        print(f"Помилка виконання: {exc}", file=sys.stderr)
        return 1

    print(f"Успішно сформовано аналітичний звіт у '{args.output_dir}'.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
