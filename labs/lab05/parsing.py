from __future__ import annotations

from bs4 import BeautifulSoup


class HtmlStructureError(ValueError):
    """Помилка структури вхідного HTML-документа."""


def parse_page(html: str, source_file: str) -> list[dict[str, str | int]]:
    """Розбирає HTML-сторінку та повертає список первинних записів карток."""
    soup = BeautifulSoup(html, "html.parser")
    container = soup.select_one("main#measurements")
    if container is None:
        msg = f"У файлі '{source_file}' відсутній контейнер main#measurements."
        raise HtmlStructureError(msg)

    cards = container.select("article.measurement")
    if not cards:
        msg = f"У файлі '{source_file}' не знайдено жодної картки article.measurement."
        raise HtmlStructureError(msg)

    records: list[dict[str, str | int]] = []
    for index, card in enumerate(cards, start=1):
        raw_id = card.get("data-id")
        record_id = raw_id.strip() if isinstance(raw_id, str) else ""

        time_el = card.select_one("time")
        raw_dt = time_el.get("datetime") if time_el is not None else None
        observed_at = raw_dt.strip() if isinstance(raw_dt, str) else ""

        group_el = card.select_one(".group")
        group = group_el.get_text(" ", strip=True) if group_el is not None else ""

        x_el = card.select_one(".x")
        x_val = x_el.get_text(" ", strip=True) if x_el is not None else ""

        y_el = card.select_one(".y")
        y_val = y_el.get_text(" ", strip=True) if y_el is not None else ""

        records.append(
            {
                "source_file": source_file,
                "card_index": index,
                "record_id": record_id,
                "observed_at": observed_at,
                "group": group,
                "x": x_val,
                "y": y_val,
            }
        )

    return records
