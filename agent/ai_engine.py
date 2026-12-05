
import requests

OLLAMA_URL = "http://localhost:11434/api/chat"
MODEL = "deepseek-r1:1.5b"


def ask_ai(prompt):
    payload = {
        "model": MODEL,
        "messages": [
            {
                "role": "system",
                "content": (
                    "You are a cybersecurity evidence analyst. "
                    "Analyse only the evidence provided. "
                    "Never invent findings. "
                    "Clearly distinguish confirmed findings, "
                    "suspected issues, and missing evidence. "
                    "Do not recommend unauthorised exploitation."
                )
            },
            {
                "role": "user",
                "content": prompt
            }
        ],
        "stream": False
    }

    try:
        response = requests.post(
            OLLAMA_URL,
            json=payload,
            timeout=180
        )
        response.raise_for_status()

        result = response.json()
        return result["message"]["content"]

    except requests.exceptions.RequestException as error:
        return f"AI connection error: {error}"


if __name__ == "__main__":
    question = (
        "Explain what an HTTP security header is. "
        "Give three examples and their purpose."
    )

    print("\nConnecting to local DeepSeek...\n")
    answer = ask_ai(question)
    print(answer)
