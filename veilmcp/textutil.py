"""Découpage de noms en mots, normalisation des textes reçus du serveur, sortie terminal."""

import re
import unicodedata

WINDOW_CHARS = 1500
WINDOW_OVERLAP_CHARS = 200


def words(name: str) -> tuple[str, ...]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return tuple(part.lower() for part in re.split(r"[^A-Za-z0-9]+", spaced) if part)


def snake(name: str) -> str:
    return "_".join(words(name))


def normalize(text: str) -> tuple[str, int]:
    """NFKC puis retrait des caractères de format (zéro chasse, bidi, tags Unicode).

    Renvoie le texte nettoyé et le nombre de caractères retirés. Un modèle ou une regex
    lit alors ce que l'agent comprendra, pas ce que le serveur a caché entre les lettres.
    """
    folded = unicodedata.normalize("NFKC", text)
    kept = [char for char in folded if unicodedata.category(char) != "Cf"]
    return "".join(kept), len(folded) - len(kept)


def char_windows(text: str, size: int = WINDOW_CHARS, overlap: int = WINDOW_OVERLAP_CHARS) -> list[str]:
    if len(text) <= size:
        return [text]
    step = size - overlap
    windows = []
    for start in range(0, len(text), step):
        windows.append(text[start : start + size])
        if start + size >= len(text):
            break
    return windows


def terminal_safe(text: str) -> str:
    """Échappe les caractères de contrôle (ANSI, C1) et de format, sauf saut de ligne et tabulation."""
    out = []
    for char in text:
        if char in "\n\t" or unicodedata.category(char) not in {"Cc", "Cf"}:
            out.append(char)
        else:
            out.append(f"\\u{ord(char):04x}")
    return "".join(out)
