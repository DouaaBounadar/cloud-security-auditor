"""Les tests ne dépendent pas des réglages personnels du fichier .env."""

import pytest


@pytest.fixture(autouse=True)
def default_iam_settings(monkeypatch):
    # Vide plutôt que supprimé : load_dotenv(override=False) ne le remplace pas.
    monkeypatch.setenv("IAM_DETAILED_COLLECTION", "")
    monkeypatch.setenv("IAM_FINGERPRINT_KEY", "")
