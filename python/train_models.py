"""
Train and save the NervePing DGA ML model (RandomForestClassifier).
Run: python python/train_models.py
"""

import math
import random
import string
from collections import Counter
from pathlib import Path
from typing import List

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split

VOWELS = set("aeiou")
CONSONANTS = set("bcdfghjklmnpqrstvwxyz")


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def extract_domain_features(domain: str) -> List[float]:
    """Extract lexical & statistical features from a domain's SLD."""
    label = domain.lower().strip().split(".")[0]
    if not label:
        return [0.0] * 8

    length = len(label)
    entropy = _shannon_entropy(label)
    digits = sum(1 for c in label if c.isdigit())
    vowels = sum(1 for c in label if c in VOWELS)
    consonants = sum(1 for c in label if c in CONSONANTS)
    hyphens = label.count("-")
    unique_ratio = len(set(label)) / length

    max_cons = 0
    cur_cons = 0
    for c in label:
        if c in CONSONANTS:
            cur_cons += 1
            if cur_cons > max_cons:
                max_cons = cur_cons
        else:
            cur_cons = 0

    return [
        float(length),
        float(entropy),
        digits / length,
        vowels / length,
        consonants / length,
        float(hyphens),
        unique_ratio,
        float(max_cons),
    ]


def _build_dataset(seed: int = 42):
    rng = random.Random(seed)
    benign_seeds = [
        "google", "github", "example", "microsoft", "cloudflare", "wikipedia",
        "python", "amazon", "stackoverflow", "openai", "mozilla", "ubuntu",
        "debian", "docker", "kubernetes", "nginx", "apache", "netflix",
        "spotify", "reddit", "linkedin", "twitter", "instagram", "facebook",
        "apple", "oracle", "redhat", "gitlab", "bitbucket", "digitalocean",
        "heroku", "vercel", "netlify", "stripe", "paypal", "shopify",
        "wordpress", "medium", "substack", "notion", "figma", "slack",
        "discord", "zoom", "dropbox", "box", "atlassian", "jira",
        "confluence", "trello", "asana", "salesforce", "hubspot", "zendesk",
        "datadog", "grafana", "prometheus", "elastic", "mongodb", "postgres",
        "redis", "mysql", "sqlite", "anaconda", "jupyter", "pytorch",
        "tensorflow", "kaggle", "huggingface", "arxiv", "ieee", "acm",
        "mit", "stanford", "harvard", "berkeley", "oxford", "cambridge",
        "bbc", "cnn", "reuters", "nytimes", "theguardian", "bloomberg",
    ]
    benign_prefixes = ["api", "cdn", "mail", "docs", "blog", "dev", "app", "auth", "status", "portal"]

    X, y = [], []

    for word in benign_seeds:
        X.append(extract_domain_features(f"{word}.com"))
        y.append(0)
        for _ in range(3):
            p = rng.choice(benign_prefixes)
            X.append(extract_domain_features(f"{p}-{word}.org"))
            y.append(0)

    # Generate diverse DGA-like domains (random alphanumeric, hex, consonant-heavy)
    alnum = string.ascii_lowercase + string.digits
    hex_chars = "0123456789abcdef"
    for _ in range(len(X)):
        kind = rng.choice(["alnum", "hex", "consonants"])
        if kind == "alnum":
            ln = rng.randint(10, 24)
            s = "".join(rng.choice(alnum) for _ in range(ln))
        elif kind == "hex":
            ln = rng.randint(12, 28)
            s = "".join(rng.choice(hex_chars) for _ in range(ln))
        else:
            ln = rng.randint(9, 18)
            s = "".join(rng.choice(list(CONSONANTS)) for _ in range(ln))
        X.append(extract_domain_features(f"{s}.com"))
        y.append(1)

    return np.array(X, dtype=np.float64), np.array(y, dtype=np.int64)


def main():
    X, y = _build_dataset()
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)

    clf = RandomForestClassifier(n_estimators=120, max_depth=10, random_state=42)
    clf.fit(X_train, y_train)
    acc = clf.score(X_test, y_test)

    models_dir = Path(__file__).resolve().parent / "models"
    models_dir.mkdir(parents=True, exist_ok=True)
    out_path = models_dir / "dga_model.joblib"
    joblib.dump(clf, out_path)
    print(f"Saved DGA model to {out_path} (test accuracy: {acc:.4f})")


if __name__ == "__main__":
    main()
