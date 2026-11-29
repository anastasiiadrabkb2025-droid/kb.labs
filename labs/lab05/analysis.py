from __future__ import annotations

import math
import re
from datetime import date
from typing import Any

import numpy as np
import pandas as pd
from scipy.stats import pearsonr

VARIANT_CONFIG: dict[str, Any] = {
    "variant": 10,
    "domain": "Енергоспоживання: добове спостереження будівлі",
    "x_label": "Кількість активних приладів",
    "y_label": "Споживання, кВт·год",
    "threshold": 20,
}

ALLOWED_GROUPS = ("group-1", "group-2", "group-3", "group-4")
ALLOWED_MISSING_TOKENS = {"", "-", "—", "–"}
DATE_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}$")
RAW_COLUMNS = [
    "source_file",
    "card_index",
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
]
REJECTED_COLUMNS = [*RAW_COLUMNS, "reason"]
GROUP_SUMMARY_COLUMNS = [
    "group",
    "rows",
    "known_y",
    "missing_y",
    "mean_y",
    "median_y",
    "above_count",
]


class AnalysisCalculationError(RuntimeError):
    """Помилка числових обчислень (NaN або нескінченність)."""


def _is_valid_date(date_str: str) -> bool:
    if not DATE_PATTERN.match(date_str):
        return False
    try:
        date.fromisoformat(date_str)
    except ValueError:
        return False
    return True


def _parse_non_negative_float(raw_value: Any) -> float | None:
    if isinstance(raw_value, (int, float)) and not isinstance(raw_value, bool):
        val = float(raw_value)
        return val if math.isfinite(val) and val >= 0 else None

    if not isinstance(raw_value, str):
        return None

    normalized = raw_value.strip().replace(",", ".")
    if not normalized:
        return None

    try:
        val = float(normalized)
    except ValueError:
        return None

    if not math.isfinite(val) or val < 0:
        return None
    return val


def _is_allowed_missing_y(raw_value: Any) -> bool:
    if raw_value is None:
        return True
    if isinstance(raw_value, float) and math.isnan(raw_value):
        return True
    if isinstance(raw_value, str):
        return raw_value.strip() in ALLOWED_MISSING_TOKENS
    return False


def _validate_row(row: pd.Series) -> tuple[bool, str, float | None, float | None]:
    record_id = str(row["record_id"]).strip() if pd.notna(row["record_id"]) else ""
    if not record_id:
        return False, "Порожній обов'язковий ідентифікатор record_id", None, None

    observed_at = (
        str(row["observed_at"]).strip() if pd.notna(row["observed_at"]) else ""
    )
    if not _is_valid_date(observed_at):
        return False, f"Некоректна дата observed_at: '{observed_at}'", None, None

    group = str(row["group"]).strip() if pd.notna(row["group"]) else ""
    if group not in ALLOWED_GROUPS:
        return False, f"Неприпустима група group: '{group}'", None, None

    x_parsed = _parse_non_negative_float(row["x"])
    if x_parsed is None:
        return False, f"Некоректне або відсутнє значення x: '{row['x']}'", None, None

    raw_y = row["y"]
    if _is_allowed_missing_y(raw_y):
        y_parsed = None
    else:
        y_parsed = _parse_non_negative_float(raw_y)
        if y_parsed is None:
            return False, f"Некоректне значення y: '{raw_y}'", None, None

    return True, "", x_parsed, y_parsed


def clean_records(
    raw_df: pd.DataFrame,
) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, int]]:
    """Очищує первинну таблицю за правилами розділу 3.3 і повертає clean_df, rejected_df та метрики якості."""
    if raw_df.empty:
        empty_clean = pd.DataFrame(columns=RAW_COLUMNS)
        empty_rejected = pd.DataFrame(columns=REJECTED_COLUMNS)
        quality = {
            "raw_count": 0,
            "rejected_count": 0,
            "duplicate_count": 0,
            "clean_count": 0,
            "missing_y_count": 0,
        }
        return empty_clean, empty_rejected, quality

    df = raw_df.copy()
    valid_rows: list[dict[str, Any]] = []
    rejected_rows: list[dict[str, Any]] = []

    for _, row in df.iterrows():
        is_valid, reason, x_val, y_val = _validate_row(row)
        if not is_valid:
            rejected_entry = {col: row[col] for col in RAW_COLUMNS}
            rejected_entry["reason"] = reason
            rejected_rows.append(rejected_entry)
        else:
            valid_rows.append(
                {
                    "source_file": str(row["source_file"]).strip(),
                    "card_index": int(row["card_index"]),
                    "record_id": str(row["record_id"]).strip(),
                    "observed_at": str(row["observed_at"]).strip(),
                    "group": str(row["group"]).strip(),
                    "x": float(x_val),
                    "y": float(y_val) if y_val is not None else np.nan,
                }
            )

    rejected_df = pd.DataFrame(rejected_rows, columns=REJECTED_COLUMNS)

    if not valid_rows:
        clean_df = pd.DataFrame(columns=RAW_COLUMNS)
        duplicate_count = 0
    else:
        valid_df = pd.DataFrame(valid_rows, columns=RAW_COLUMNS)
        valid_df["x"] = pd.to_numeric(valid_df["x"], errors="raise")
        valid_df["y"] = pd.to_numeric(valid_df["y"], errors="coerce")

        before_dedup = len(valid_df)
        clean_df = valid_df.drop_duplicates(
            subset=["record_id"], keep="first"
        ).reset_index(drop=True)
        duplicate_count = before_dedup - len(clean_df)

    raw_count = len(df)
    rejected_count = len(rejected_df)
    clean_count = len(clean_df)
    missing_y_count = int(clean_df["y"].isna().sum()) if clean_count > 0 else 0

    if raw_count != rejected_count + duplicate_count + clean_count:
        msg = "Порушено баланс контролю якості: raw_count != rejected + duplicate + clean."
        raise AnalysisCalculationError(msg)

    quality = {
        "raw_count": raw_count,
        "rejected_count": rejected_count,
        "duplicate_count": duplicate_count,
        "clean_count": clean_count,
        "missing_y_count": missing_y_count,
    }
    return clean_df, rejected_df, quality


def build_group_summary(clean_df: pd.DataFrame, threshold: float) -> pd.DataFrame:
    """Формує групове зведення за стовпцем group."""
    if clean_df.empty:
        return pd.DataFrame(columns=GROUP_SUMMARY_COLUMNS)

    summary_rows: list[dict[str, Any]] = []
    for group_name, grp in clean_df.groupby("group", sort=True):
        rows_count = len(grp)
        known_series = grp["y"].dropna()
        known_y = int(known_series.count())
        missing_y = rows_count - known_y

        if known_y == 0:
            mean_y: float | None = None
            median_y: float | None = None
            above_count = 0
        else:
            mean_y = float(known_series.mean())
            median_y = float(known_series.median())
            above_count = int((known_series >= threshold).sum())

        summary_rows.append(
            {
                "group": str(group_name),
                "rows": rows_count,
                "known_y": known_y,
                "missing_y": missing_y,
                "mean_y": mean_y,
                "median_y": median_y,
                "above_count": above_count,
            }
        )

    summary_df = pd.DataFrame(summary_rows, columns=GROUP_SUMMARY_COLUMNS)
    return summary_df.sort_values("group", ascending=True).reset_index(drop=True)


def compute_numpy_summary(clean_df: pd.DataFrame) -> dict[str, float | None]:
    """Обчислює середнє та стандартне відхилення (ddof=0) для всіх відомих y через NumPy."""
    known_y = clean_df["y"].dropna().to_numpy(dtype=float)
    if known_y.size == 0:
        return {"mean_y": None, "std_y": None}

    if not np.all(np.isfinite(known_y)):
        msg = "Масив значень y містить нескінченні або невизначені числа."
        raise AnalysisCalculationError(msg)

    mean_val = float(np.mean(known_y))
    std_val = float(np.std(known_y, ddof=0))

    if not (math.isfinite(mean_val) and math.isfinite(std_val)):
        msg = "Результат обчислення NumPy (mean_y або std_y) є NaN або нескінченністю."
        raise AnalysisCalculationError(msg)

    return {"mean_y": mean_val, "std_y": std_val}


def _compute_pair_correlation(df_subset: pd.DataFrame) -> dict[str, Any]:
    paired = df_subset[df_subset["x"].notna() & df_subset["y"].notna()]
    pairs_count = len(paired)

    if pairs_count < 3:
        return {"pairs": pairs_count, "r": None, "status": "insufficient_data"}

    x_arr = paired["x"].to_numpy(dtype=float)
    y_arr = paired["y"].to_numpy(dtype=float)

    if np.ptp(x_arr) == 0.0 or np.ptp(y_arr) == 0.0:
        return {"pairs": pairs_count, "r": None, "status": "constant_input"}

    result = pearsonr(x_arr, y_arr)
    r_val = float(result.statistic)

    if not math.isfinite(r_val):
        msg = "Коефіцієнт кореляції Пірсона набув нескінченного або NaN значення."
        raise AnalysisCalculationError(msg)

    return {"pairs": pairs_count, "r": r_val, "status": "ok"}


def compute_correlations(clean_df: pd.DataFrame) -> dict[str, Any]:
    """Обчислює кореляцію Пірсона для всього набору та окремо для кожної групи."""
    overall = _compute_pair_correlation(clean_df)
    by_group: dict[str, Any] = {}

    for group_name, grp in clean_df.groupby("group", sort=True):
        by_group[str(group_name)] = _compute_pair_correlation(grp)

    return {"overall": overall, "by_group": by_group}


def analyze_records(
    records: list[dict[str, Any]],
    variant: int = VARIANT_CONFIG["variant"],
    threshold: float = VARIANT_CONFIG["threshold"],
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, dict[str, Any]]:
    """Повний аналітичний конвеєр: від первинних записів до вихідних таблиць і звіту."""
    raw_df = pd.DataFrame(records, columns=RAW_COLUMNS)
    clean_df, rejected_df, quality = clean_records(raw_df)

    if clean_df.empty:
        msg = "Після очищення не залишилося жодного придатного запису."
        raise ValueError(msg)

    group_summary_df = build_group_summary(clean_df, threshold=threshold)
    numpy_summary = compute_numpy_summary(clean_df)
    correlation = compute_correlations(clean_df)

    summary_report: dict[str, Any] = {
        "variant": int(variant),
        "threshold": threshold,
        "quality": quality,
        "numpy_summary": numpy_summary,
        "correlation": correlation,
    }
    return clean_df, rejected_df, group_summary_df, summary_report
