"""Découpage de noms en mots."""

import re


def words(name: str) -> tuple[str, ...]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return tuple(part.lower() for part in re.split(r"[^A-Za-z0-9]+", spaced) if part)


def snake(name: str) -> str:
    return "_".join(words(name))
