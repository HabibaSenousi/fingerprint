"""Help chat: the topic model and its API."""
from chatbot import top_intents


def test_chat_returns_two_topics(client):
    r = client.post("/api/chat", json={"text": "what are the symptoms"})
    assert r.status_code == 200 and "symptoms" in r.get_json()["intents"] and len(r.get_json()["intents"]) == 2


def test_chat_rejects_bad_input(client):
    assert client.post("/api/chat", json=[1]).status_code == 400
    assert client.post("/api/chat", json={"text": "   "}).status_code == 400
    assert client.post("/api/chat", data="text=hi").status_code == 415          # JSON only, like every write


def test_topics_make_sense():
    assert top_intents("is there a cure")[0] == "treatment"
    assert "diagnosis" in top_intents("how do doctors test for parkinsons")


def test_chat_page_is_served_and_linked(client):
    page = client.get("/chat").get_data(as_text=True)
    assert "/api/chat" in page and "123" in page                               # emergency number for urgent messages
    assert '"/chat"' in client.get("/static/common.js").get_data(as_text=True)
