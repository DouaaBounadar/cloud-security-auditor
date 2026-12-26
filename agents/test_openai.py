
import os
from dotenv import load_dotenv
from google import genai

load_dotenv(override=True)

api_key = os.getenv("GEMINI_API_KEY")

if not api_key:
    raise ValueError("GEMINI_API_KEY introuvable dans .env")

try:
    client = genai.Client(api_key=api_key)

    response = client.models.generate_content(
        model="gemini-3.5-flash-lite",
        contents="Réponds uniquement : TEST GEMINI REUSSI"
    )

    print("SUCCÈS : API Gemini opérationnelle.")
    print("Réponse :", response.text)

except Exception as e:
    print("ÉCHEC DE L'APPEL API")
    print("Type :", type(e).__name__)
    print("Détail :", str(e))
