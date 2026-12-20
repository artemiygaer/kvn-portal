"""Двоичные единицы для показателей сервера и трафика."""


def byte_size(amount):
    if amount is None:
        return "—"
    value = max(0, amount)
    for unit in ("Б", "КиБ", "МиБ", "ГиБ", "ТиБ", "ПиБ", "ЭиБ"):
        if round(value, 1) < 1024 or unit == "ЭиБ":
            text = f"{value:,.1f}".removesuffix(".0").replace(",", "\u202f").replace(".", ",")
            return f"{text} {unit}"
        value /= 1024
