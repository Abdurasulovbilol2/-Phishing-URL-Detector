from detector import analyse_url


def test_labelled_example_metrics():
    labelled_examples = [
        ("https://www.google.com", False),
        ("https://github.com", False),
        ("https://www.microsoft.com", False),
        ("https://openai.com", False),
        ("https://example.com/products", False),
        ("https://www.bbc.co.uk/news", False),
        ("http://secure-login.example.com/verify-account", True),
        ("http://192.168.1.10/login/confirm-password", True),
        ("http://account-update.verify.example.com/signin", True),
        ("http://bank-login-secure-wallet.example.com/invoice", True),
        ("https://suspicious.example.com/login/verify-password@account", True),
        ("http://credential-reset.example.com/suspend-account", True),
    ]

    predicted = [analyse_url(url)["classification"] != "Low Risk" for url, _ in labelled_examples]
    actual = [label for _, label in labelled_examples]

    true_positive = sum(p and a for p, a in zip(predicted, actual))
    false_positive = sum(p and not a for p, a in zip(predicted, actual))
    true_negative = sum(not p and not a for p, a in zip(predicted, actual))
    false_negative = sum(not p and a for p, a in zip(predicted, actual))

    precision = true_positive / (true_positive + false_positive) if true_positive + false_positive else 0
    recall = true_positive / (true_positive + false_negative) if true_positive + false_negative else 0
    f1_score = 2 * precision * recall / (precision + recall) if precision + recall else 0
    accuracy = (true_positive + true_negative) / len(labelled_examples)
    false_positive_rate = false_positive / (false_positive + true_negative) if false_positive + true_negative else 0

    assert accuracy >= 0.75
    assert precision >= 0.75
    assert recall >= 0.75
    assert f1_score >= 0.75
    assert false_positive_rate <= 0.25
