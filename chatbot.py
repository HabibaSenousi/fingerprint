"""Intent classifier for the help chat: TF-IDF (character n-grams) + Multinomial Naive Bayes.
It only picks a topic; answers are fixed text. chat_intents.csv is hand-written, not real patient data."""
from pathlib import Path
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import make_pipeline

_d = pd.read_csv(Path(__file__).resolve().parent / "chat_intents.csv")
MODEL = make_pipeline(TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True), MultinomialNB(alpha=0.5)).fit(_d.text, _d.intent)


def top_intents(text, n=2):
    p = MODEL.predict_proba([text])[0]
    return [str(MODEL.classes_[i]) for i in p.argsort()[::-1][:n]]
